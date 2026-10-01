// Readiness probe endpoint of the chaos-aimock Bun listener.
//
// The kubelet runs `chaos-aimock-listener readiness` inside the container; that
// client connects to an abstract Unix socket the serving process holds and
// prints the one status line the server writes. Both ends check the other's
// kernel-reported credentials (SO_PEERCRED) so that only the listener's own
// UID can ask for, or answer with, readiness. No request is ever read.
//
// SO_PEERCRED is read through `bun:ffi`. The C library is opened on first use
// only, so importing this module (or the listener's entry module) on a
// platform without it has no effect until a probe socket is actually used.

import { dlopen, FFIType, ptr } from "bun:ffi";

/** Abstract-namespace name (leading NUL) of the probe socket. */
export const PROBE_SOCKET_NAME = "\0cortexkit-chaos-aimock-listener-probe";

/** The only UID allowed on either end of the probe socket: the listener's own. */
export const LISTENER_UID = 65531;

/** How long the readiness client waits for the complete status line. */
export const PROBE_CLIENT_TIMEOUT_MS = 1000;

/** Longest status line the server may write, terminator included. */
export const MAX_STATUS_LINE_BYTES = 64;

/**
 * How long the server keeps an answered connection open waiting for the client to close
 * first. The client closes as soon as it has the line, so this bounds only a client that
 * never does.
 */
export const PROBE_SERVER_LINGER_MS = PROBE_CLIENT_TIMEOUT_MS;

const SOL_SOCKET = 1;
const SO_PEERCRED = 17;
// struct ucred { pid_t pid; uid_t uid; gid_t gid; }
const UCRED_BYTES = 12;

let libc: ReturnType<typeof openLibc> | undefined;

function openLibc() {
  if (process.platform !== "linux") throw new Error(`SO_PEERCRED requires Linux, got ${process.platform}`);
  return dlopen("libc.so.6", {
    getsockopt: {
      args: [FFIType.i32, FFIType.i32, FFIType.i32, FFIType.ptr, FFIType.ptr],
      returns: FFIType.i32,
    },
  });
}

function linuxLibc(): ReturnType<typeof openLibc> {
  libc ??= openLibc();
  return libc;
}

/**
 * The UID of the process on the other end of connected Unix socket `fd`, as
 * the kernel recorded it at connect time, or undefined when it cannot be read.
 */
export function peerUid(fd: number): number | undefined {
  if (!Number.isInteger(fd) || fd < 0) return undefined;
  const credentials = new Uint32Array(UCRED_BYTES / 4);
  const length = new Uint32Array([UCRED_BYTES]);
  let status: number;
  try {
    status = linuxLibc().symbols.getsockopt(fd, SOL_SOCKET, SO_PEERCRED, ptr(credentials), ptr(length));
  } catch {
    return undefined;
  }
  if (status !== 0 || length[0] !== UCRED_BYTES) return undefined;
  return credentials[1];
}

/** The status line the probe server writes for `phase`. */
export function statusLine(phase: string): string {
  return phase === "Serving" ? "ready Serving\n" : `not-ready ${phase}\n`;
}

type ProbeSocket = { readonly fd?: number; write(bytes: string): number; end(): void };

/**
 * Binds the probe socket. Each accepted connection from LISTENER_UID gets the
 * status line for the phase `currentPhase` reports at that moment; a connection
 * from any other UID is closed with nothing written. Throws the bind error
 * (EADDRINUSE when the name is taken).
 *
 * After writing, the server waits for the client to close before closing its own
 * end, and closes anyway after PROBE_SERVER_LINGER_MS. Closing straight after the
 * write loses the answer: when the server's close reaches a Bun client before
 * `Bun.connect` has finished connecting, the client's connect rejects with
 * "Failed to connect" and the line already in its receive buffer is never read.
 * Measured on Linux with Bun 1.4.2: 35 of 50 probes failed that way against a
 * live listener that had answered all 50.
 */
export function bindProbeServer(currentPhase: () => string): { stop(): void } {
  const lingering = new Map<object, ReturnType<typeof setTimeout>>();
  const release = (socket: object) => {
    const timer = lingering.get(socket);
    if (timer !== undefined) clearTimeout(timer);
    lingering.delete(socket);
  };
  return Bun.listen({
    unix: PROBE_SOCKET_NAME,
    socket: {
      open(socket) {
        if (!answerProbe(socket as unknown as ProbeSocket, currentPhase)) return;
        lingering.set(
          socket,
          setTimeout(() => {
            lingering.delete(socket);
            socket.end();
          }, PROBE_SERVER_LINGER_MS),
        );
      },
      data() {},
      end(socket) {
        release(socket);
        socket.end();
      },
      close(socket) {
        release(socket);
      },
    },
  });
}

/** Writes the status line if the peer is LISTENER_UID; otherwise closes. Returns whether it wrote. */
function answerProbe(socket: ProbeSocket, currentPhase: () => string): boolean {
  if (socket.fd === undefined || peerUid(socket.fd) !== LISTENER_UID) {
    socket.end();
    return false;
  }
  socket.write(statusLine(currentPhase()));
  return true;
}

export type ProbeResult = { exitCode: 0 | 1; stdout: string; stderr: string };

const PROBE_CONNECT_FAILED = "chaos-aimock-listener: readiness probe connect failed\n";

/**
 * The `readiness` command: connects to the probe socket, requires the server
 * to be LISTENER_UID, and waits at most PROBE_CLIENT_TIMEOUT_MS for one
 * LF-terminated status line. The line is copied to stdout verbatim; the exit
 * code is 0 only for `ready Serving`. Every failure to obtain a line (no
 * server, wrong server UID, timeout, over-long or unterminated line) writes
 * the connect-failed line to stderr, nothing to stdout, and exits 1.
 */
export async function runProbeClient(): Promise<ProbeResult> {
  const failed: ProbeResult = { exitCode: 1, stdout: "", stderr: PROBE_CONNECT_FAILED };
  let received = "";
  let rejected = false;
  let finish!: () => void;
  const finished = new Promise<void>((resolve) => {
    finish = resolve;
  });
  let socket: { end(): void } | undefined;
  try {
    socket = await Bun.connect({
      unix: PROBE_SOCKET_NAME,
      socket: {
        open(opened) {
          const fd = (opened as unknown as { fd?: number }).fd;
          if (fd === undefined || peerUid(fd) !== LISTENER_UID) {
            rejected = true;
            opened.end();
            finish();
          }
        },
        data(_socket, bytes) {
          received += Buffer.from(bytes).toString("latin1");
          // Stop at the first complete line: the server waits for this side to close.
          if (received.includes("\n") || received.length > MAX_STATUS_LINE_BYTES) finish();
        },
        end: () => finish(),
        close: () => finish(),
        error: () => finish(),
      },
    });
  } catch {
    return failed;
  }
  const timer = setTimeout(finish, PROBE_CLIENT_TIMEOUT_MS);
  await finished;
  clearTimeout(timer);
  socket.end();

  if (rejected) return failed;
  const newline = received.indexOf("\n");
  if (newline !== received.length - 1 || received.length > MAX_STATUS_LINE_BYTES) return failed;
  return { exitCode: received === "ready Serving\n" ? 0 : 1, stdout: received, stderr: "" };
}
