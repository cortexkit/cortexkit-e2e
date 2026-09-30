// Entry point of the chaos-aimock Bun listener (`chaos-aimock-listener`).
//
// With no arguments the process serves: it binds its readiness probe socket,
// checks its TLS material, waits for the sidecar's authority socket, sets up
// the authority session, binds port 8080 (provider traffic, answered through
// the authority) and port 7445 (control; for now every connection is closed
// unread), and reports ready only while serving. With exactly `readiness` it
// runs the readiness probe client. Anything else is a usage error.
//
// Every path, port and limit is a compiled constant: the listener reads no
// configuration. The pure pieces (argument and exit-code classification, the
// shutdown gate, the per-connection port logic) are exported for unit tests;
// the process itself runs only when this file is the program's entry module.

import { createPrivateKey, createPublicKey, X509Certificate } from "node:crypto";
import { readFileSync, writeSync } from "node:fs";
import { join } from "node:path";

import {
  AuthorityFailure,
  awaitAuthority,
  type AuthorityChannel,
  connectUnixChannel,
  openAuthoritySession,
  type AuthorityClient,
} from "./authority-client.js";
import { handleConnection, type ByteSource, type Clock, type Forward } from "./http-provider.js";
import { bindProbeServer, runProbeClient } from "./probe.js";

export const AUTHORITY_SOCKET_PATH = "/run/cortexkit/chaos-aimock/authority.sock";
export const TLS_DIRECTORY = "/etc/cortexkit/chaos-aimock-listener-tls";
export const PROVIDER_PORT = 8080;
export const CONTROL_PORT = 7445;
const BIND_HOSTNAME = "0.0.0.0";

/** Process exit codes. */
export const EXIT_CODES = {
  /** SIGTERM drain finished (or SIGTERM before serving). */
  clean: 0,
  usage: 64,
  /** The authority connection ended without a frame outside a drain. */
  authorityLost: 69,
  /** TLS material invalid, probe name taken, or a port bind failed. */
  internal: 70,
  /** A frame received from the sidecar was malformed or miscorrelated. */
  protocolViolation: 76,
} as const;

/** The single stderr line written for each failing exit. */
export const STDERR_LINES = {
  usage: "chaos-aimock-listener: usage: chaos-aimock-listener [readiness]\n",
  tls: "chaos-aimock-listener: tls material missing or invalid\n",
  probeName: "chaos-aimock-listener: probe name in use\n",
  portBind: "chaos-aimock-listener: port bind failed\n",
  authorityLost: "chaos-aimock-listener: authority session lost\n",
  protocolViolation: "chaos-aimock-listener: sidecar protocol violation\n",
} as const;

export type Phase = "Starting" | "AwaitingAuthority" | "Authenticating" | "Binding" | "Serving" | "Draining" | "Failed";

export type Command = "serve" | "probe" | "usage";

/**
 * The execve arguments after argv[0]. Observed with Bun 1.4.2 on Linux: a
 * `bun build --compile` binary sees ["bun", "/$bunfs/root/<name>", ...args]
 * and `bun main.ts` sees [<bun path>, <main.ts path>, ...args], so in both
 * shapes the user's arguments start at index 2. This layout is observed Bun
 * behaviour, not a documented guarantee; the S2-U1 tests in
 * tests/chaos/aimock-listener-authority-client.test.ts pin both shapes, so a
 * Bun change that moves the arguments fails loudly there.
 */
export function userArguments(argv: readonly string[]): readonly string[] | undefined {
  if (argv.length < 2) return undefined;
  return argv.slice(2);
}

/** Closed argument set: no arguments serves, exactly `readiness` probes, anything else is usage. */
export function classifyArguments(argv: readonly string[]): Command {
  const args = userArguments(argv);
  if (args === undefined) return "usage";
  if (args.length === 0) return "serve";
  if (args.length === 1 && args[0] === "readiness") return "probe";
  return "usage";
}

export type ExitDecision = { code: number; line: string };

/**
 * How the process ends once the authority session has failed. The cause
 * decides first: a received frame that was wrong is a protocol violation in
 * every phase. A frameless loss is the expected end of a drain (the sidecar
 * closing the session releases the listener) and an outage otherwise.
 */
export function exitForAuthorityFailure(phase: Phase, failure: AuthorityFailure): ExitDecision {
  if (failure.kind === "protocol") {
    return { code: EXIT_CODES.protocolViolation, line: STDERR_LINES.protocolViolation };
  }
  if (phase === "Draining") return { code: EXIT_CODES.clean, line: "" };
  return { code: EXIT_CODES.authorityLost, line: STDERR_LINES.authorityLost };
}

/**
 * Whether the TLS directory holds a usable certificate, key and CA: all three
 * files readable, both certificates parsable X.509, the key a parsable private
 * key, and the key's public half equal to the certificate's. Expiry and chain
 * are deliberately not checked while port 7445 does not use them.
 */
export function tlsMaterialIsValid(directory: string): boolean {
  try {
    const certificate = new X509Certificate(readFileSync(join(directory, "tls.crt")));
    new X509Certificate(readFileSync(join(directory, "ca.crt")));
    const key = createPrivateKey(readFileSync(join(directory, "tls.key")));
    const certificateKey = certificate.publicKey.export({ type: "spki", format: "der" });
    const privateKeyPublicHalf = createPublicKey(key).export({ type: "spki", format: "der" });
    return Buffer.compare(certificateKey, privateKeyPublicHalf) === 0;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Shutdown gate

/**
 * Process-wide shutdown state that port-8080 connections consult while they
 * read. Once draining, a connection that has not received a byte closes at
 * once; one mid-request keeps reading under its own idle deadline. Once the
 * authority connection has closed, any connection still reading closes at
 * once, because nothing can be forwarded any more.
 */
export class DrainGate {
  private isDraining = false;
  private isAuthorityClosed = false;
  private signalChange!: () => void;
  private nextChange = this.freshChange();

  get draining(): boolean {
    return this.isDraining;
  }

  get authorityClosed(): boolean {
    return this.isAuthorityClosed;
  }

  startDraining(): void {
    this.isDraining = true;
    this.notify();
  }

  markAuthorityClosed(): void {
    this.isAuthorityClosed = true;
    this.notify();
  }

  /** Settles the next time either flag is set. */
  changed(): Promise<void> {
    return this.nextChange;
  }

  private notify(): void {
    const signal = this.signalChange;
    this.nextChange = this.freshChange();
    signal();
  }

  private freshChange(): Promise<void> {
    return new Promise((resolve) => {
      this.signalChange = resolve;
    });
  }
}

const GATE_CHANGED: unique symbol = Symbol("gate changed");

/**
 * Wraps a connection's byte source so the shutdown gate can end it: reports
 * "eof" (close with nothing written, nothing forwarded) as soon as the gate
 * says this connection must not continue, even while a read is waiting.
 */
export function gatedByteSource(source: ByteSource, gate: DrainGate): ByteSource {
  let receivedAnyByte = false;
  let pending: Promise<Uint8Array | "timeout" | "eof"> | undefined;
  const mustClose = () => gate.authorityClosed || (gate.draining && !receivedAnyByte);
  return {
    async read(timeoutMs) {
      if (mustClose()) return "eof";
      pending ??= source.read(timeoutMs);
      for (;;) {
        const result = await Promise.race([pending, gate.changed().then((): typeof GATE_CHANGED => GATE_CHANGED)]);
        if (result === GATE_CHANGED) {
          if (mustClose()) return "eof";
          continue;
        }
        pending = undefined;
        if (result instanceof Uint8Array && result.length > 0) receivedAnyByte = true;
        return result;
      }
    },
  };
}

// ---------------------------------------------------------------------------
// Port connections

/** Where a connection's reply goes. `close` flushes anything written, then closes. */
export interface ClientSink {
  write(bytes: Uint8Array): void;
  close(): void;
}

/** One accepted connection, fed by the socket layer. */
export interface PortConnection {
  receive(bytes: Uint8Array): void;
  /** The client closed, reset or failed. */
  peerClosed(): void;
  /** Settles once the connection has been answered (or not) and closed. */
  readonly done: Promise<void>;
}

/** A byte source fed by socket callbacks, with the timed reads `handleConnection` expects. */
export class TimedChunkSource implements ByteSource {
  private readonly chunks: Uint8Array[] = [];
  private finished = false;
  private waiter: ((value: Uint8Array | "timeout" | "eof") => void) | undefined;
  private timer: ReturnType<typeof setTimeout> | undefined;

  push(chunk: Uint8Array): void {
    if (this.finished || chunk.length === 0) return;
    if (this.waiter) this.settle(chunk);
    else this.chunks.push(chunk);
  }

  end(): void {
    if (this.finished) return;
    this.finished = true;
    if (this.waiter) this.settle("eof");
  }

  read(timeoutMs: number): Promise<Uint8Array | "timeout" | "eof"> {
    const next = this.chunks.shift();
    if (next) return Promise.resolve(next);
    if (this.finished) return Promise.resolve("eof");
    // A caller that stopped waiting on an earlier read gets that read's answer
    // replaced: only the newest read is live.
    if (this.waiter) this.settle("timeout");
    return new Promise((resolve) => {
      this.waiter = resolve;
      this.timer = setTimeout(() => this.settle("timeout"), Math.max(0, timeoutMs));
    });
  }

  private settle(value: Uint8Array | "timeout" | "eof"): void {
    const waiter = this.waiter;
    this.waiter = undefined;
    clearTimeout(this.timer);
    this.timer = undefined;
    waiter?.(value);
  }
}

/**
 * The per-connection behavior of both ports, independent of sockets.
 *
 * Port 8080: bytes feed the port-8080 module through the shutdown gate; its
 * reply is written and the connection closed. If the client goes away after
 * its request was forwarded, the forward still runs to completion (the
 * authority client must read and check that response before it may send the
 * next request) and only the reply is discarded. A failed authority session
 * closes the connection with nothing written; the process decides the exit.
 *
 * Port 7445: closed at once with nothing written; received bytes are ignored.
 */
export function createListenerPorts(forward: Forward, gate: DrainGate, clock: Clock) {
  return {
    provider(sink: ClientSink): PortConnection {
      const source = new TimedChunkSource();
      let peerGone = false;
      const done = (async () => {
        let reply: Uint8Array = new Uint8Array(0);
        try {
          reply = (await handleConnection(gatedByteSource(source, gate), forward, clock)).write;
        } catch {
          reply = new Uint8Array(0);
        }
        if (!peerGone && reply.length > 0) sink.write(reply);
        sink.close();
      })();
      return {
        receive: (bytes) => source.push(bytes),
        peerClosed: () => {
          peerGone = true;
          source.end();
        },
        done,
      };
    },
    control(sink: ClientSink): PortConnection {
      sink.close();
      return { receive() {}, peerClosed() {}, done: Promise.resolve() };
    },
  };
}

type ListenerSocket = {
  write(bytes: Uint8Array): number;
  end(): void;
  data: SocketState;
};

type SocketState = { connection: PortConnection; sink: SocketSink } | undefined;

/** Writes a reply to a Bun socket across partial writes, then closes it. */
class SocketSink implements ClientSink {
  private pending: Uint8Array[] = [];
  private closeRequested = false;
  private finished = false;

  constructor(private readonly socket: ListenerSocket) {}

  write(bytes: Uint8Array): void {
    if (this.finished || this.closeRequested) return;
    this.pending.push(bytes);
    this.flush();
  }

  close(): void {
    this.closeRequested = true;
    this.flush();
  }

  /** Closes at once, dropping anything not yet written. */
  abort(): void {
    this.pending = [];
    this.closeRequested = true;
    this.flush();
  }

  flush(): void {
    if (this.finished) return;
    while (this.pending.length > 0) {
      const next = this.pending[0]!;
      const written = this.socket.write(next);
      if (written < 0) {
        this.pending = [];
        break;
      }
      if (written < next.length) {
        this.pending[0] = next.subarray(written);
        return;
      }
      this.pending.shift();
    }
    if (this.closeRequested) {
      this.finished = true;
      this.socket.end();
    }
  }
}

// ---------------------------------------------------------------------------
// Process

function exitWith(code: number, line: string): never {
  if (line.length > 0) writeSync(2, line);
  process.exit(code);
}

async function serve(): Promise<void> {
  let phase: Phase = "Starting";
  let authorityChannelClose: (() => void) | undefined;
  let client: AuthorityClient | undefined;
  const gate = new DrainGate();
  const clock: Clock = { now: () => performance.now() };
  const listeners: { stop(closeActiveConnections?: boolean): void }[] = [];
  const sinks = new Set<SocketSink>();

  const closeAllClients = () => {
    for (const sink of sinks) sink.abort();
    sinks.clear();
  };

  process.on("SIGTERM", () => {
    switch (phase) {
      case "Starting":
      case "AwaitingAuthority":
        exitWith(EXIT_CODES.clean, "");
        break;
      case "Authenticating":
      case "Binding":
        authorityChannelClose?.();
        exitWith(EXIT_CODES.clean, "");
        break;
      case "Serving":
        phase = "Draining";
        // Closing the listen sockets refuses new connections; accepted ones
        // keep going under the gate until the authority session closes.
        for (const listener of listeners) listener.stop(false);
        gate.startDraining();
        break;
      default:
        break;
    }
  });

  // Starting: the probe name first, so a second copy fails before touching anything else.
  try {
    bindProbeServer(() => phase);
  } catch {
    exitWith(EXIT_CODES.internal, STDERR_LINES.probeName);
  }
  if (!tlsMaterialIsValid(TLS_DIRECTORY)) exitWith(EXIT_CODES.internal, STDERR_LINES.tls);

  phase = "AwaitingAuthority";
  let channel: AuthorityChannel;
  try {
    channel = await awaitAuthority(
      () => connectUnixChannel(AUTHORITY_SOCKET_PATH),
      (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    );
  } catch (error) {
    const failure = error instanceof AuthorityFailure ? error : new AuthorityFailure("lost", String(error));
    const decision = exitForAuthorityFailure(phase, failure);
    exitWith(decision.code, decision.line);
  }
  authorityChannelClose = () => channel.close();

  phase = "Authenticating";
  try {
    client = await openAuthoritySession(channel);
  } catch (error) {
    const failure = error instanceof AuthorityFailure ? error : new AuthorityFailure("lost", String(error));
    const decision = exitForAuthorityFailure(phase, failure);
    exitWith(decision.code, decision.line);
  }
  authorityChannelClose = () => client?.close();
  void client.failed.then((failure) => {
    const decision = exitForAuthorityFailure(phase, failure);
    if (phase !== "Draining") phase = "Failed";
    gate.markAuthorityClosed();
    for (const listener of listeners) listener.stop(false);
    closeAllClients();
    exitWith(decision.code, decision.line);
  });

  phase = "Binding";
  const ports = createListenerPorts(client.forward, gate, clock);
  const handlers = (open: (sink: ClientSink) => PortConnection) => ({
    open(socket: ListenerSocket) {
      const sink = new SocketSink(socket);
      sinks.add(sink);
      const connection = open(sink);
      socket.data = { connection, sink };
      void connection.done.finally(() => sinks.delete(sink));
    },
    data(socket: ListenerSocket, bytes: Uint8Array) {
      socket.data?.connection.receive(new Uint8Array(bytes));
    },
    drain(socket: ListenerSocket) {
      socket.data?.sink.flush();
    },
    end(socket: ListenerSocket) {
      socket.data?.connection.peerClosed();
    },
    close(socket: ListenerSocket) {
      socket.data?.connection.peerClosed();
    },
    error(socket: ListenerSocket) {
      socket.data?.connection.peerClosed();
    },
  });
  try {
    listeners.push(
      Bun.listen<SocketState>({
        hostname: BIND_HOSTNAME,
        port: PROVIDER_PORT,
        socket: handlers((sink) => ports.provider(sink)) as never,
      }),
    );
    listeners.push(
      Bun.listen<SocketState>({
        hostname: BIND_HOSTNAME,
        port: CONTROL_PORT,
        socket: handlers((sink) => ports.control(sink)) as never,
      }),
    );
  } catch {
    for (const listener of listeners) listener.stop(true);
    exitWith(EXIT_CODES.internal, STDERR_LINES.portBind);
  }

  phase = "Serving";
}

async function runCommand(): Promise<void> {
  switch (classifyArguments(process.argv)) {
    case "usage":
      exitWith(EXIT_CODES.usage, STDERR_LINES.usage);
      break;
    case "probe": {
      const result = await runProbeClient();
      if (result.stdout.length > 0) writeSync(1, result.stdout);
      exitWith(result.exitCode, result.stderr);
      break;
    }
    case "serve":
      await serve();
      break;
  }
}

if (import.meta.main) void runCommand();
