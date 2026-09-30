import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";

import {
  assembleProviderIngressFrame,
  AuthorityFailure,
  awaitAuthority,
  ChunkQueue,
  connectUnixChannel,
  openAuthoritySession,
  type AuthorityChannel,
  type AuthorityClient,
  type SessionBindings,
} from "../../src/chaos/aimock/production/listener/authority-client.js";
import {
  estimateCanonicalFrameBytes,
  handleConnection,
  MAX_CANONICAL_FRAME_BYTES,
  type ByteSource,
  type Clock,
  type Forward,
  type HeaderPair,
  type IngressOutcome,
  type IngressRequest,
} from "../../src/chaos/aimock/production/listener/http-provider.js";
import {
  classifyArguments,
  createListenerPorts,
  DrainGate,
  EXIT_CODES,
  exitForAuthorityFailure,
  gatedByteSource,
  STDERR_LINES,
  type ClientSink,
} from "../../src/chaos/aimock/production/listener/main.js";
import { canonicalJson } from "../../src/chaos/durable.js";

// Expected reply bytes, spelled out literally so the oracle shares no code
// with the modules under test.
const PINNED_404 =
  "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 24\r\nConnection: close\r\n\r\nchaos-aimock: Unmatched\n";
const REJECTED_400 =
  "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: 23\r\nConnection: close\r\n\r\nchaos-aimock: Rejected\n";

const B = "ingress-body";
const E1_REQUEST = `POST /v1 HTTP/1.1\r\nHost: h\r\nX-A: v\r\nContent-Length: ${B.length}\r\n\r\n${B}`;

const CHALLENGE = "0c".repeat(32);
// Distinct values, so a member copied from the wrong source is visible.
const SESSION: SessionBindings = {
  authoritySessionId: "5e".repeat(32),
  receiverEnrollmentDigest: "11".repeat(32),
  processActivationDigest: "22".repeat(32),
  freshnessHeadDigest: "33".repeat(32),
  admissionHeadDigest: "44".repeat(32),
  volumeEnrollmentHeadDigest: "55".repeat(32),
};
const CONFLICT = "cf".repeat(32);

// How long a test waits to be confident that something did NOT happen.
const QUIET_MS = 150;

const encoder = new TextEncoder();

function raw(text: string): Uint8Array {
  return new Uint8Array(Buffer.from(text, "latin1"));
}

function text(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("latin1");
}

function frame(payload: string | Uint8Array): Uint8Array {
  const body = typeof payload === "string" ? encoder.encode(payload) : payload;
  const framed = new Uint8Array(8 + body.length);
  new DataView(framed.buffer).setBigUint64(0, BigInt(body.length), false);
  framed.set(body, 8);
  return framed;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

const NEVER = Symbol("still pending");

async function settledWithin<T>(promise: Promise<T>, ms: number): Promise<T | typeof NEVER> {
  return Promise.race([promise, sleep(ms).then((): typeof NEVER => NEVER)]);
}

async function rejectionOf(promise: Promise<unknown>): Promise<AuthorityFailure> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(AuthorityFailure);
    return error as AuthorityFailure;
  }
  throw new Error("expected the promise to reject");
}

// ---------------------------------------------------------------------------
// Scripted sidecar: a real Unix socket peer the client connects to.

const temporaryDirectories: string[] = [];
const cleanups: (() => void)[] = [];

afterEach(() => {
  for (const cleanup of cleanups.splice(0)) cleanup();
  for (const directory of temporaryDirectories.splice(0)) rmSync(directory, { recursive: true, force: true });
});

class ScriptedPeer {
  private buffer = new Uint8Array(0);
  private waiters: (() => void)[] = [];
  private socket: { write(bytes: Uint8Array): number; end(): void } | undefined;
  received = 0;

  static async start(): Promise<{ peer: ScriptedPeer; channel: AuthorityChannel }> {
    // A short fixed prefix keeps the socket path under the platform's limit.
    const directory = mkdtempSync("/tmp/ckl-");
    temporaryDirectories.push(directory);
    const path = join(directory, "a.sock");
    const peer = new ScriptedPeer();
    let accepted!: () => void;
    const acceptedOnce = new Promise<void>((resolve) => {
      accepted = resolve;
    });
    const listener = Bun.listen({
      unix: path,
      socket: {
        open(socket) {
          peer.socket = socket;
          accepted();
        },
        data(_socket, bytes) {
          peer.take(new Uint8Array(bytes));
        },
      },
    });
    cleanups.push(() => listener.stop(true));
    const channel = await connectUnixChannel(path);
    cleanups.push(() => channel.close());
    await acceptedOnce;
    return { peer, channel };
  }

  private take(bytes: Uint8Array): void {
    const grown = new Uint8Array(this.buffer.length + bytes.length);
    grown.set(this.buffer);
    grown.set(bytes, this.buffer.length);
    this.buffer = grown;
    this.received += bytes.length;
    for (const waiter of this.waiters.splice(0)) waiter();
  }

  /** Waits for the next complete frame from the client and returns its payload text. */
  async nextFrame(): Promise<string> {
    for (;;) {
      if (this.buffer.length >= 8) {
        const length = Number(new DataView(this.buffer.buffer, this.buffer.byteOffset).getBigUint64(0, false));
        if (this.buffer.length >= 8 + length) {
          const payload = this.buffer.slice(8, 8 + length);
          this.buffer = this.buffer.slice(8 + length);
          return new TextDecoder().decode(payload);
        }
      }
      await new Promise<void>((resolve) => this.waiters.push(resolve));
    }
  }

  sendRaw(bytes: Uint8Array): void {
    this.socket!.write(bytes);
  }

  send(value: unknown): void {
    this.sendRaw(frame(canonicalJson(value)));
  }

  close(): void {
    this.socket!.end();
  }
}

/** Runs session setup against the scripted peer and returns the established client. */
async function establish(): Promise<{ peer: ScriptedPeer; client: AuthorityClient }> {
  const { peer, channel } = await ScriptedPeer.start();
  const opening = openAuthoritySession(channel);
  peer.send({ schemaVersion: "chaos.aimock-bun-session-challenge/v1", tag: "BunSessionChallenge", challenge: CHALLENGE });
  expect(await peer.nextFrame()).toBe(
    `{"challenge":"${CHALLENGE}","schemaVersion":"chaos.aimock-bun-session-hello/v1","tag":"BunSessionHello"}`,
  );
  peer.send({ schemaVersion: "chaos.aimock-bun-session-established/v1", tag: "BunSessionEstablished", ...SESSION });
  const client = await opening;
  cleanups.push(() => client.close());
  return { peer, client };
}

const E1_INGRESS: IngressRequest = {
  method: "POST",
  rawTarget: "/v1",
  normalizedHeaders: [
    ["content-length", String(B.length)],
    ["host", "h"],
    ["x-a", "v"],
  ],
  body: encoder.encode(B),
};

const UNMATCHED = { tag: "Unmatched", reason: "NoArmedMatcher" };

function ingressResult(matcherOutcome: unknown, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    tag: "ProviderIngressResult",
    ingressOrdinal: "1",
    providerRequestIdentitySha256: "ab".repeat(32),
    matcherOutcome,
    auditReceipt: { receiptSha256: "cd".repeat(32) },
    episodeReceipt: null,
    ...extra,
  };
}

function response(requestId: string, result: unknown, overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schemaVersion: "chaos.aimock-provider-ingress-response/v1",
    operation: "ProviderIngress",
    requestId,
    authoritySessionId: SESSION.authoritySessionId,
    result,
    ...overrides,
  };
}

function operationError(code: string, message: string, conflictSha256: string | null, retryable: unknown = false) {
  return { tag: "OperationError", code, message, conflictSha256, retryable };
}

/** Forwards E1 and answers it with `answer`; returns the forward's promise. */
async function forwardAnswered(peer: ScriptedPeer, client: AuthorityClient, answer: (requestId: string) => void) {
  const forwarded = client.forward(E1_INGRESS);
  const sent = JSON.parse(await peer.nextFrame()) as { requestId: string };
  answer(sent.requestId);
  return forwarded;
}

async function expectProtocolViolation(peer: ScriptedPeer, client: AuthorityClient, answer: (requestId: string) => void) {
  const failure = await rejectionOf(forwardAnswered(peer, client, answer));
  expect(failure.kind).toBe("protocol");
  expect(exitForAuthorityFailure("Serving", failure)).toEqual({
    code: 76,
    line: "chaos-aimock-listener: sidecar protocol violation\n",
  });
  expect(await client.failed).toBe(failure);
}

// An in-memory source whose reads wait (ignoring the timeout) until the test
// pushes bytes or ends it.
class PushSource implements ByteSource {
  private readonly queue = new ChunkQueue();
  reads = 0;

  push(bytes: string): void {
    this.queue.push(raw(bytes));
  }

  async read(): Promise<Uint8Array | "timeout" | "eof"> {
    this.reads += 1;
    return this.queue.read();
  }
}

const frozenClock: Clock = { now: () => 0 };

class RecordingSink implements ClientSink {
  readonly writes: Uint8Array[] = [];
  closed = false;

  write(bytes: Uint8Array): void {
    this.writes.push(bytes);
  }

  close(): void {
    this.closed = true;
  }

  get written(): string {
    return this.writes.map(text).join("");
  }
}

function recordingForward(outcome: IngressOutcome = { tag: "Unmatched" }): { forward: Forward; calls: IngressRequest[] } {
  const calls: IngressRequest[] = [];
  return {
    calls,
    forward: async (request) => {
      calls.push(request);
      return outcome;
    },
  };
}

// ---------------------------------------------------------------------------

describe("S2-U1 argv and exit codes", () => {
  // The two process.argv shapes Bun produces, as observed on Linux: a
  // `bun build --compile` binary and `bun main.ts`.
  const compiled = (args: string[]) => ["bun", "/$bunfs/root/chaos-aimock-listener", ...args];
  const interpreted = (args: string[]) => ["/usr/local/bin/bun", "/app/src/chaos/aimock/production/listener/main.ts", ...args];

  for (const [shape, argv] of [
    ["compiled", compiled],
    ["bun main.ts", interpreted],
  ] as const) {
    test(`S2-U1 classifies user arguments for the ${shape} argv shape`, () => {
      expect(classifyArguments(argv([]))).toBe("serve");
      expect(classifyArguments(argv(["readiness"]))).toBe("probe");
      expect(classifyArguments(argv(["serve"]))).toBe("usage");
      expect(classifyArguments(argv(["liveness"]))).toBe("usage");
      expect(classifyArguments(argv(["readiness", "extra"]))).toBe("usage");
    });
  }

  test("S2-U1 exit-code table and stderr lines", () => {
    expect(EXIT_CODES).toEqual({ clean: 0, usage: 64, authorityLost: 69, internal: 70, protocolViolation: 76 });
    expect(STDERR_LINES).toEqual({
      usage: "chaos-aimock-listener: usage: chaos-aimock-listener [readiness]\n",
      tls: "chaos-aimock-listener: tls material missing or invalid\n",
      probeName: "chaos-aimock-listener: probe name in use\n",
      portBind: "chaos-aimock-listener: port bind failed\n",
      authorityLost: "chaos-aimock-listener: authority session lost\n",
      protocolViolation: "chaos-aimock-listener: sidecar protocol violation\n",
    });
  });
});

describe("S2-U2 received-frame violations", () => {
  test("S2-U2 non-canonical JSON is a protocol violation", async () => {
    const { peer, client } = await establish();
    await expectProtocolViolation(peer, client, (id) => {
      // Valid content, but members in insertion order instead of sorted.
      peer.sendRaw(frame(JSON.stringify(response(id, ingressResult(UNMATCHED)))));
    });
  });

  test("S2-U2 wrong schemaVersion is a protocol violation", async () => {
    const { peer, client } = await establish();
    await expectProtocolViolation(peer, client, (id) =>
      peer.send(response(id, ingressResult(UNMATCHED), { schemaVersion: "chaos.aimock-inspect-response/v1" })),
    );
  });

  test("S2-U2 Matched outcome is a protocol violation", async () => {
    const { peer, client } = await establish();
    await expectProtocolViolation(peer, client, (id) =>
      peer.send(
        response(id, ingressResult({ tag: "Matched", actionId: "1", episode: "1", matcherSha256: "ab".repeat(32) })),
      ),
    );
  });

  test("S2-U2 non-null episodeReceipt is a protocol violation", async () => {
    const { peer, client } = await establish();
    await expectProtocolViolation(peer, client, (id) =>
      peer.send(response(id, ingressResult(UNMATCHED, { episodeReceipt: { receiptSha256: "ef".repeat(32) } }))),
    );
  });

  test("S2-U2 wrong requestId is a protocol violation", async () => {
    const { peer, client } = await establish();
    await expectProtocolViolation(peer, client, () => peer.send(response("2", ingressResult(UNMATCHED))));
  });

  test("S2-U2 wrong operation is a protocol violation", async () => {
    const { peer, client } = await establish();
    await expectProtocolViolation(peer, client, (id) =>
      peer.send(response(id, ingressResult(UNMATCHED), { operation: "Inspect" })),
    );
  });

  test("S2-U2 wrong authoritySessionId is a protocol violation", async () => {
    const { peer, client } = await establish();
    await expectProtocolViolation(peer, client, (id) =>
      peer.send(response(id, ingressResult(UNMATCHED), { authoritySessionId: "6f".repeat(32) })),
    );
  });

  test("S2-U2 peer close with no frame is a loss, exit 69", async () => {
    const { peer, client } = await establish();
    const failure = await rejectionOf(forwardAnswered(peer, client, () => peer.close()));
    expect(failure.kind).toBe("lost");
    expect(exitForAuthorityFailure("Serving", failure)).toEqual({
      code: 69,
      line: "chaos-aimock-listener: authority session lost\n",
    });
  });
});

describe("S2-U3 matcherOutcome arms", () => {
  for (const [name, outcome] of [
    ["Unmatched without reason", { tag: "Unmatched" }],
    ["Unmatched with a non-string reason", { tag: "Unmatched", reason: 7 }],
    ["Unmatched with reason Other", { tag: "Unmatched", reason: "Other" }],
    ["Unmatched with an extra member", { tag: "Unmatched", reason: "NoArmedMatcher", extra: "x" }],
    ["Rejected with an unknown reason", { tag: "Rejected", reason: "Other" }],
  ] as const) {
    test(`S2-U3 ${name} is a protocol violation, never a 404`, async () => {
      const { peer, client } = await establish();
      await expectProtocolViolation(peer, client, (id) => peer.send(response(id, ingressResult(outcome))));
    });
  }

  test("S2-U3 valid Unmatched answers the pinned 404", async () => {
    const { peer, client } = await establish();
    const connection = handleConnection(new StaticSource(E1_REQUEST), client.forward, frozenClock);
    const sent = JSON.parse(await peer.nextFrame()) as { requestId: string };
    peer.send(response(sent.requestId, ingressResult(UNMATCHED)));
    expect(text((await connection).write)).toBe(PINNED_404);
  });

  test("S2-U3 valid Rejected answers the body-bearing 400", async () => {
    const { peer, client } = await establish();
    const connection = handleConnection(new StaticSource(E1_REQUEST), client.forward, frozenClock);
    const sent = JSON.parse(await peer.nextFrame()) as { requestId: string };
    peer.send(response(sent.requestId, ingressResult({ tag: "Rejected", reason: "HeaderPolicyRejected" })));
    expect(text((await connection).write)).toBe(REJECTED_400);
  });
});

// A source that delivers one fixed request and then waits forever.
class StaticSource implements ByteSource {
  private delivered = false;

  constructor(private readonly request: string) {}

  read(): Promise<Uint8Array | "timeout" | "eof"> {
    if (this.delivered) return new Promise(() => {});
    this.delivered = true;
    return Promise.resolve(raw(this.request));
  }
}

describe("S2-U4 valid OperationError", () => {
  for (const [code, message, conflict] of [
    ["AuthorityUnavailable", "authority unavailable", null],
    ["FreshnessExpired", "freshness expired", null],
    ["AdmissionMismatch", "admission mismatch", null],
    ["PriorStateConflict", "prior state conflict", null],
    ["NonceConflict", "nonce conflict", CONFLICT],
    ["Corruption", "corruption detected", CONFLICT],
  ] as const) {
    test(`S2-U4 ${code} closes the connection with zero bytes and keeps the session`, async () => {
      const { peer, client } = await establish();
      const first = handleConnection(new StaticSource(E1_REQUEST), client.forward, frozenClock);
      const sent = JSON.parse(await peer.nextFrame()) as { requestId: string };
      expect(sent.requestId).toBe("1");
      peer.send(response("1", operationError(code, message, conflict)));
      expect(await first).toEqual({ write: new Uint8Array(0), forwarded: true });
      expect(await settledWithin(client.failed, QUIET_MS)).toBe(NEVER);

      const second = handleConnection(new StaticSource(E1_REQUEST), client.forward, frozenClock);
      expect((JSON.parse(await peer.nextFrame()) as { requestId: string }).requestId).toBe("2");
      peer.send(response("2", ingressResult(UNMATCHED)));
      expect(text((await second).write)).toBe(PINNED_404);
    });
  }
});

describe("S2-U5 malformed OperationError", () => {
  for (const [name, result] of [
    ["unknown code Other", operationError("Other", "other", null)],
    ["message not the code's literal", operationError("FreshnessExpired", "freshness is expired", null)],
    ["retryable true", operationError("AdmissionMismatch", "admission mismatch", null, true)],
    ["conflictSha256 on FreshnessExpired", operationError("FreshnessExpired", "freshness expired", CONFLICT)],
    ["null conflictSha256 on Corruption", operationError("Corruption", "corruption detected", null)],
    ["null conflictSha256 on NonceConflict", operationError("NonceConflict", "nonce conflict", null)],
  ] as const) {
    test(`S2-U5 ${name} is a protocol violation`, async () => {
      const { peer, client } = await establish();
      await expectProtocolViolation(peer, client, (id) => peer.send(response(id, result)));
    });
  }
});

describe("S2-U6 cause before phase", () => {
  const frameless = new AuthorityFailure("lost", "peer closed");
  const malformed = new AuthorityFailure("protocol", "bad frame");

  test("S2-U6 Draining with a frameless loss exits 0", () => {
    expect(exitForAuthorityFailure("Draining", frameless).code).toBe(0);
  });

  test("S2-U6 Draining with a malformed frame exits 76", () => {
    expect(exitForAuthorityFailure("Draining", malformed).code).toBe(76);
  });

  test("S2-U6 Serving with a frameless loss exits 69", () => {
    expect(exitForAuthorityFailure("Serving", frameless).code).toBe(69);
  });

  test("S2-U6 Serving with a malformed frame exits 76", () => {
    expect(exitForAuthorityFailure("Serving", malformed).code).toBe(76);
  });
});

describe("S2-U7 one outstanding request", () => {
  test("S2-U7 frame 2 is written only after response 1, and each waiter gets its own outcome", async () => {
    const { peer, client } = await establish();
    const first = client.forward(E1_INGRESS);
    const second = client.forward({ ...E1_INGRESS, rawTarget: "/v2" });

    const frame1 = JSON.parse(await peer.nextFrame()) as { requestId: string; rawTarget: string };
    expect(frame1).toMatchObject({ requestId: "1", rawTarget: "/v1" });
    const afterFrame1 = peer.received;
    await sleep(QUIET_MS);
    expect(peer.received).toBe(afterFrame1);

    peer.send(response("1", ingressResult({ tag: "Rejected", reason: "InvalidTarget" })));
    const frame2 = JSON.parse(await peer.nextFrame()) as { requestId: string; rawTarget: string };
    expect(frame2).toMatchObject({ requestId: "2", rawTarget: "/v2" });
    peer.send(response("2", ingressResult(UNMATCHED)));

    expect(await first).toEqual({ tag: "Rejected" });
    expect(await second).toEqual({ tag: "Unmatched" });
  });
});

describe("S2-U8 client abort", () => {
  test("S2-U8 a reset client's response is still read before the next request is written", async () => {
    const { peer, client } = await establish();
    const ports = createListenerPorts(client.forward, new DrainGate(), frozenClock);

    const sink1 = new RecordingSink();
    const connection1 = ports.provider(sink1);
    connection1.receive(raw(E1_REQUEST));
    expect((JSON.parse(await peer.nextFrame()) as { requestId: string }).requestId).toBe("1");
    connection1.peerClosed();

    const sink2 = new RecordingSink();
    const connection2 = ports.provider(sink2);
    connection2.receive(raw(E1_REQUEST));
    const afterFrame1 = peer.received;
    await sleep(QUIET_MS);
    expect(peer.received).toBe(afterFrame1);

    peer.send(response("1", ingressResult(UNMATCHED)));
    await connection1.done;
    expect(sink1.writes).toHaveLength(0);
    expect(sink1.closed).toBe(true);

    expect((JSON.parse(await peer.nextFrame()) as { requestId: string }).requestId).toBe("2");
    peer.send(response("2", ingressResult(UNMATCHED)));
    await connection2.done;
    expect(sink2.written).toBe(PINNED_404);
    expect(await settledWithin(client.failed, QUIET_MS)).toBe(NEVER);
  });

  test("S2-U8 a reset client's miscorrelated response is still a protocol violation", async () => {
    const { peer, client } = await establish();
    const ports = createListenerPorts(client.forward, new DrainGate(), frozenClock);
    const sink = new RecordingSink();
    const connection = ports.provider(sink);
    connection.receive(raw(E1_REQUEST));
    await peer.nextFrame();
    connection.peerClosed();
    peer.send(response("7", ingressResult(UNMATCHED)));
    const failure = await client.failed;
    expect(failure.kind).toBe("protocol");
    expect(exitForAuthorityFailure("Serving", failure).code).toBe(76);
    await connection.done;
    expect(sink.writes).toHaveLength(0);
  });
});

describe("S2-U9 drain gate", () => {
  const head = "POST /v1 HTTP/1.1\r\nHost: h\r\nContent-Length: 12\r\n\r\n";

  test("S2-U9 (c1) draining with the authority open: a request in progress completes and is forwarded", async () => {
    const gate = new DrainGate();
    const source = new PushSource();
    const { forward, calls } = recordingForward();
    const connection = handleConnection(gatedByteSource(source, gate), forward, frozenClock);
    source.push(head);
    await sleep(10);
    gate.startDraining();
    source.push(B);
    const result = await connection;
    expect(calls).toHaveLength(1);
    expect(text(result.write)).toBe(PINNED_404);
  });

  test("S2-U9 (c2) draining with the authority closed: an incomplete request closes unforwarded", async () => {
    const gate = new DrainGate();
    const source = new PushSource();
    const { forward, calls } = recordingForward();
    const connection = handleConnection(gatedByteSource(source, gate), forward, frozenClock);
    source.push(head);
    await sleep(10);
    gate.startDraining();
    gate.markAuthorityClosed();
    source.push(B);
    const result = await connection;
    expect(result.write).toHaveLength(0);
    expect(calls).toHaveLength(0);
  });

  test("S2-U9 (c3) draining: a connection with no byte yet closes at once", async () => {
    const gate = new DrainGate();
    const source = new PushSource();
    const { forward, calls } = recordingForward();
    const connection = handleConnection(gatedByteSource(source, gate), forward, frozenClock);
    await sleep(10);
    gate.startDraining();
    const result = await settledWithin(connection, QUIET_MS);
    expect(result).not.toBe(NEVER);
    expect((result as Awaited<typeof connection>).write).toHaveLength(0);
    expect(calls).toHaveLength(0);
  });
});

// An authority channel whose writes are recorded and whose incoming bytes the
// test supplies.
class RecordingChannel implements AuthorityChannel {
  readonly writes: Uint8Array[] = [];
  readonly incoming = new ChunkQueue();

  write(bytes: Uint8Array): void {
    this.writes.push(bytes);
  }

  read(): Promise<Uint8Array | "eof"> {
    return this.incoming.read();
  }

  close(): void {
    this.incoming.end();
  }
}

async function recordedSession(): Promise<{ channel: RecordingChannel; client: AuthorityClient }> {
  const channel = new RecordingChannel();
  channel.incoming.push(
    frame(canonicalJson({ schemaVersion: "chaos.aimock-bun-session-challenge/v1", tag: "BunSessionChallenge", challenge: CHALLENGE })),
  );
  channel.incoming.push(
    frame(canonicalJson({ schemaVersion: "chaos.aimock-bun-session-established/v1", tag: "BunSessionEstablished", ...SESSION })),
  );
  const client = await openAuthoritySession(channel);
  cleanups.push(() => client.close());
  expect(channel.writes).toHaveLength(1);
  return { channel, client };
}

function recordedFrame(bytes: Uint8Array): { declared: number; payload: string } {
  const declared = Number(new DataView(bytes.buffer, bytes.byteOffset).getBigUint64(0, false));
  return { declared, payload: new TextDecoder().decode(bytes.subarray(8)) };
}

async function waitFor(condition: () => boolean): Promise<void> {
  for (let attempt = 0; attempt < 200 && !condition(); attempt += 1) await sleep(5);
  expect(condition()).toBe(true);
}

// Distinct header names matching [a-z0-9]{3}.
function threeCharNames(count: number): string[] {
  const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
  return Array.from(
    { length: count },
    (_, index) => `${alphabet[Math.floor(index / 1296)]}${alphabet[Math.floor(index / 36) % 36]}${alphabet[index % 36]}`,
  );
}

// A request whose frame estimate is exactly MAX_CANONICAL_FRAME_BYTES: a
// 4 MiB body, empty three-character headers to come within 102 bytes of the
// budget, and an x-pad value that closes the gap.
function boundaryRequest(): IngressRequest {
  const body = new Uint8Array(4 * 1024 * 1024).fill(0x62);
  const build = (count: number, padLength: number): IngressRequest => ({
    method: "POST",
    rawTarget: "/",
    normalizedHeaders: [
      ...threeCharNames(count).map((name): HeaderPair => [name, ""]),
      ["content-length", String(body.length)],
      ["x-pad", "p".repeat(padLength)],
    ].sort(([left], [right]) => (left! < right! ? -1 : left! > right! ? 1 : 0)) as HeaderPair[],
    body,
  });
  const count = Math.floor((MAX_CANONICAL_FRAME_BYTES - estimateCanonicalFrameBytes(build(0, 0))) / 102);
  const request = build(count, MAX_CANONICAL_FRAME_BYTES - estimateCanonicalFrameBytes(build(count, 0)));
  expect(estimateCanonicalFrameBytes(request)).toBe(6_291_456);
  return request;
}

describe("S2-U10 authority writes", () => {
  test("S2-U10 port 7445 bytes never reach the authority; each 8080 request is one prefixed write", async () => {
    const { channel, client } = await recordedSession();
    const ports = createListenerPorts(client.forward, new DrainGate(), frozenClock);

    const controlSink = new RecordingSink();
    const control = ports.control(controlSink);
    control.receive(new Uint8Array(64).fill(0x41));
    await control.done;
    await sleep(10);
    expect(controlSink.writes).toHaveLength(0);
    expect(controlSink.closed).toBe(true);
    expect(channel.writes).toHaveLength(1);

    for (const requestId of ["1", "2"]) {
      const sink = new RecordingSink();
      const provider = ports.provider(sink);
      provider.receive(raw(E1_REQUEST));
      await waitFor(() => channel.writes.length === Number(requestId) + 1);
      const { declared, payload } = recordedFrame(channel.writes.at(-1)!);
      expect(declared).toBe(channel.writes.at(-1)!.length - 8);
      expect(JSON.parse(payload)).toMatchObject({
        schemaVersion: "chaos.aimock-provider-ingress/v1",
        operation: "ProviderIngress",
        requestId,
        ...SESSION,
      });
      channel.incoming.push(frame(canonicalJson(response(requestId, ingressResult(UNMATCHED)))));
      await provider.done;
      expect(sink.written).toBe(PINNED_404);
    }
  });

  test("S2-U10 the frame for a request estimated at exactly 6291456 bytes is within 6291456 bytes", async () => {
    const { channel, client } = await recordedSession();
    const forwarded = client.forward(boundaryRequest());
    await waitFor(() => channel.writes.length === 2);
    const { declared } = recordedFrame(channel.writes[1]!);
    expect(declared).toBeLessThanOrEqual(6_291_456);
    channel.incoming.push(frame(canonicalJson(response("1", ingressResult(UNMATCHED)))));
    expect(await forwarded).toEqual({ tag: "Unmatched" });
    // The reserve covers a request ID at its 20-character maximum.
    const longest = assembleProviderIngressFrame(SESSION, "9".repeat(20), boundaryRequest());
    expect(longest.length - 8).toBeLessThanOrEqual(6_291_456);
  });
});

describe("S2-U11 assembled frame bytes", () => {
  test("S2-U11 the E1 request at requestId 1 assembles to the expected bytes", () => {
    const element = (name: string, value: string) =>
      `{"name":"${name}","schemaVersion":"chaos.aimock-provider-evidence/v1","tag":"ProviderHeader","value":"${value}"}`;
    const expected =
      `{"admissionHeadDigest":"${"44".repeat(32)}","authoritySessionId":"${"5e".repeat(32)}",` +
      '"bodyByteLength":"12","bodyBytesBase64":"aW5ncmVzcy1ib2R5",' +
      '"bodySha256":"23548fc3c2f0c923555f6738803cca13cccf32bedf87bf2024a88b8ba7488f02",' +
      `"freshnessHeadDigest":"${"33".repeat(32)}","method":"POST",` +
      `"normalizedHeaders":[${element("content-length", "12")},${element("host", "h")},${element("x-a", "v")}],` +
      `"operation":"ProviderIngress","processActivationDigest":"${"22".repeat(32)}","rawTarget":"/v1",` +
      `"receiverEnrollmentDigest":"${"11".repeat(32)}","requestId":"1",` +
      `"schemaVersion":"chaos.aimock-provider-ingress/v1","volumeEnrollmentHeadDigest":"${"55".repeat(32)}"}`;
    const assembled = assembleProviderIngressFrame(SESSION, "1", E1_INGRESS);
    expect(text(assembled.subarray(8))).toBe(expected);
    expect(Array.from(assembled.subarray(0, 8))).toEqual([0, 0, 0, 0, 0, 0, (expected.length >> 8) & 0xff, expected.length & 0xff]);
  });

  test("S2-U11 digests come from BunSessionEstablished and request IDs are decimal strings", async () => {
    const { channel, client } = await recordedSession();
    void client.forward(E1_INGRESS);
    await waitFor(() => channel.writes.length === 2);
    expect(text(channel.writes[1]!.subarray(8))).toBe(text(assembleProviderIngressFrame(SESSION, "1", E1_INGRESS).subarray(8)));
    expect(text(channel.writes[1]!)).toContain('"requestId":"1"');
  });
});

describe("AwaitingAuthority connect errors (beyond the spec's rows)", () => {
  test("a connect error other than ENOENT or ECONNREFUSED ends the wait as a loss, exit 69, with no retry", async () => {
    let attempts = 0;
    const pauses: number[] = [];
    const waiting = awaitAuthority(
      async () => {
        attempts += 1;
        if (attempts === 1) throw Object.assign(new Error("permission denied"), { code: "EACCES" });
        return new RecordingChannel();
      },
      async (ms) => {
        pauses.push(ms);
      },
    );
    const failure = await rejectionOf(waiting);
    expect(attempts).toBe(1);
    expect(pauses).toEqual([]);
    expect(exitForAuthorityFailure("AwaitingAuthority", failure)).toEqual({
      code: 69,
      line: "chaos-aimock-listener: authority session lost\n",
    });
  });

  test("ENOENT and ECONNREFUSED retry every 250 ms until the socket accepts", async () => {
    let attempts = 0;
    const pauses: number[] = [];
    const channel = new RecordingChannel();
    const connected = await awaitAuthority(
      async () => {
        attempts += 1;
        if (attempts === 1) throw Object.assign(new Error("missing"), { code: "ENOENT" });
        if (attempts === 2) throw Object.assign(new Error("refused"), { code: "ECONNREFUSED" });
        return channel;
      },
      async (ms) => {
        pauses.push(ms);
      },
    );
    expect(connected).toBe(channel);
    expect(pauses).toEqual([250, 250]);
  });
});
