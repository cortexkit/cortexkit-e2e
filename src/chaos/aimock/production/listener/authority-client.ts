// The chaos-aimock Bun listener's side of the sidecar authority session.
//
// The listener is an untrusted protocol client: it connects to the sidecar's
// authority socket, answers the session challenge, then sends one
// ProviderIngress request per accepted port-8080 request and turns each
// response into the disposition the port-8080 module answers with. It never
// interprets authority state beyond checking that every received frame is
// exactly one of the shapes the sidecar may send.
//
// Wire format, both directions: an 8-byte big-endian length, then that many
// bytes of canonical UTF-8 JSON. Every received frame is re-serialized with
// `canonicalJson` and must match byte for byte.
//
// Failures are reported by cause, never by phase: a received frame that is
// malformed, of the wrong shape or answers a different request is a protocol
// violation; a connection that ends or errors without delivering a frame is a
// loss. The process maps the cause (and its own phase) to an exit code.

import { canonicalJson } from "../../../durable.js";
import { providerIngressFields, type IngressOutcome, type IngressRequest } from "./http-provider.js";

/** Largest frame the listener accepts from the sidecar. */
export const MAX_RECEIVED_FRAME_BYTES = 1024 * 1024;

/** How long `awaitAuthority` waits between connect attempts while the socket is not ready. */
export const AUTHORITY_RETRY_MS = 250;

const FRAME_PREFIX_BYTES = 8;

const CHALLENGE_SCHEMA = "chaos.aimock-bun-session-challenge/v1";
const HELLO_SCHEMA = "chaos.aimock-bun-session-hello/v1";
const ESTABLISHED_SCHEMA = "chaos.aimock-bun-session-established/v1";
const INGRESS_SCHEMA = "chaos.aimock-provider-ingress/v1";
const INGRESS_RESPONSE_SCHEMA = "chaos.aimock-provider-ingress-response/v1";
const INGRESS_OPERATION = "ProviderIngress";

const LOWER_HEX_64 = /^[0-9a-f]{64}$/;

// The five session digests the sidecar binds into the session and checks on
// every request, in the order BunSessionEstablished lists them. That frame is
// built by `serve_connection` in native/chaos-wire/src/aimock_v3_bun_session.rs;
// the per-request check is `receive_request` in
// native/chaos-wire/src/aimock_v3_transport.rs.
const SESSION_DIGEST_MEMBERS = [
  "receiverEnrollmentDigest",
  "processActivationDigest",
  "freshnessHeadDigest",
  "admissionHeadDigest",
  "volumeEnrollmentHeadDigest",
] as const;

const REJECTED_REASONS: ReadonlySet<string> = new Set([
  "InvalidMethod",
  "InvalidTarget",
  "HeaderPolicyRejected",
  "BodyIdentityMismatch",
  "LockedProviderIdentityConflict",
]);

// Every OperationError code the sidecar defines, with the fixed message it
// always sends for that code and whether the error carries a conflict digest.
// The source of truth is `ERROR_RULES` and `error()` in
// native/chaos-wire/src/aimock_v3_operations.rs.
const OPERATION_ERRORS: ReadonlyMap<string, { message: string; hasConflict: boolean }> = new Map([
  ["AuthorityUnavailable", { message: "authority unavailable", hasConflict: false }],
  ["FreshnessExpired", { message: "freshness expired", hasConflict: false }],
  ["AdmissionMismatch", { message: "admission mismatch", hasConflict: false }],
  ["PriorStateConflict", { message: "prior state conflict", hasConflict: false }],
  ["NonceConflict", { message: "nonce conflict", hasConflict: true }],
  ["Corruption", { message: "corruption detected", hasConflict: true }],
]);

const strictUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const encoder = new TextEncoder();

/** Why the authority session ended. */
export type AuthorityFailureKind = "lost" | "protocol";

/**
 * The authority session has ended. `kind` is "protocol" when a received frame
 * was malformed or miscorrelated and "lost" when the connection ended or
 * failed without delivering one.
 */
export class AuthorityFailure extends Error {
  constructor(
    readonly kind: AuthorityFailureKind,
    detail: string,
  ) {
    super(`authority session ${kind === "lost" ? "lost" : "protocol violation"}: ${detail}`);
    this.name = "AuthorityFailure";
  }
}

function lost(detail: string): AuthorityFailure {
  return new AuthorityFailure("lost", detail);
}

function violation(detail: string): AuthorityFailure {
  return new AuthorityFailure("protocol", detail);
}

/**
 * A connected byte stream to the sidecar. `read` has a single consumer and
 * resolves with the next received bytes, or "eof" once the connection has
 * ended for any reason. `write` queues bytes in order; it never throws.
 */
export interface AuthorityChannel {
  write(bytes: Uint8Array): void;
  read(): Promise<Uint8Array | "eof">;
  close(): void;
}

/** Values copied from BunSessionEstablished into every request. */
export type SessionBindings = {
  readonly authoritySessionId: string;
  readonly receiverEnrollmentDigest: string;
  readonly processActivationDigest: string;
  readonly freshnessHeadDigest: string;
  readonly admissionHeadDigest: string;
  readonly volumeEnrollmentHeadDigest: string;
};

// ---------------------------------------------------------------------------
// Unix socket channel

/**
 * Connects to the Unix socket at `path`. Rejects with the connect error
 * (carrying its `code`, for example ENOENT) when no connection is made.
 */
export async function connectUnixChannel(path: string): Promise<AuthorityChannel> {
  const channel = new SocketChannel();
  const socket = await Bun.connect({
    unix: path,
    socket: {
      open: (opened) => channel.attach(opened),
      data: (_socket, bytes) => channel.received(bytes),
      drain: () => channel.flush(),
      end: () => channel.ended(),
      close: () => channel.ended(),
      error: () => channel.ended(),
    },
  });
  channel.attach(socket);
  return channel;
}

type WritableSocket = { write(bytes: Uint8Array): number; end(): void };

class SocketChannel implements AuthorityChannel {
  private socket: WritableSocket | undefined;
  private readonly inbound = new ChunkQueue();
  private outbound: Uint8Array[] = [];
  private closed = false;

  attach(socket: WritableSocket): void {
    this.socket ??= socket;
    this.flush();
  }

  received(bytes: Uint8Array): void {
    // Copied because the runtime may reuse the buffer it delivered.
    this.inbound.push(new Uint8Array(bytes));
  }

  ended(): void {
    this.closed = true;
    this.outbound = [];
    this.inbound.end();
  }

  write(bytes: Uint8Array): void {
    if (this.closed || bytes.length === 0) return;
    this.outbound.push(bytes);
    if (this.outbound.length === 1) this.flush();
  }

  // Writes queued bytes until the socket stops accepting them; the socket's
  // drain event calls this again for the rest.
  flush(): void {
    const socket = this.socket;
    if (!socket || this.closed) return;
    while (this.outbound.length > 0) {
      const next = this.outbound[0]!;
      const written = socket.write(next);
      if (written < 0) {
        this.ended();
        return;
      }
      if (written < next.length) {
        this.outbound[0] = next.subarray(written);
        return;
      }
      this.outbound.shift();
    }
  }

  read(): Promise<Uint8Array | "eof"> {
    return this.inbound.read();
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.outbound = [];
    this.socket?.end();
    this.inbound.end();
  }
}

/** An in-order queue of received chunks with one reader at a time. */
export class ChunkQueue {
  private readonly chunks: Uint8Array[] = [];
  private finished = false;
  private waiter: ((value: Uint8Array | "eof") => void) | undefined;

  push(chunk: Uint8Array): void {
    if (this.finished || chunk.length === 0) return;
    const waiter = this.waiter;
    if (waiter) {
      this.waiter = undefined;
      waiter(chunk);
      return;
    }
    this.chunks.push(chunk);
  }

  end(): void {
    if (this.finished) return;
    this.finished = true;
    const waiter = this.waiter;
    this.waiter = undefined;
    waiter?.("eof");
  }

  read(): Promise<Uint8Array | "eof"> {
    const next = this.chunks.shift();
    if (next) return Promise.resolve(next);
    if (this.finished) return Promise.resolve("eof");
    if (this.waiter) throw new Error("ChunkQueue supports one pending read at a time");
    return new Promise((resolve) => {
      this.waiter = resolve;
    });
  }
}

// ---------------------------------------------------------------------------
// Connecting to the authority socket

/** Connect error codes that mean the sidecar has not created its socket yet. */
const NOT_READY_CONNECT_CODES: ReadonlySet<string> = new Set(["ENOENT", "ECONNREFUSED"]);

/**
 * Connects to the authority socket, retrying every AUTHORITY_RETRY_MS for as
 * long as the socket is merely not ready (no file yet, or nobody listening).
 * There is no attempt cap and no deadline. Any other connect error ends the
 * wait with a "lost" failure instead of retrying, so a socket the listener can
 * never use does not look like a sidecar that is still starting.
 */
export async function awaitAuthority(
  connect: () => Promise<AuthorityChannel>,
  pause: (ms: number) => Promise<void>,
): Promise<AuthorityChannel> {
  for (;;) {
    try {
      return await connect();
    } catch (error) {
      const code = (error as { code?: unknown } | null)?.code;
      if (typeof code === "string" && NOT_READY_CONNECT_CODES.has(code)) {
        await pause(AUTHORITY_RETRY_MS);
        continue;
      }
      throw lost(`authority connect failed${typeof code === "string" ? ` with ${code}` : ""}`);
    }
  }
}

// ---------------------------------------------------------------------------
// Length-prefixed frames

/** Prefixes `payload` with its length as an 8-byte big-endian integer. */
export function frameBytes(payload: Uint8Array): Uint8Array {
  const framed = new Uint8Array(FRAME_PREFIX_BYTES + payload.length);
  new DataView(framed.buffer).setBigUint64(0, BigInt(payload.length), false);
  framed.set(payload, FRAME_PREFIX_BYTES);
  return framed;
}

function encodeFrame(value: unknown): Uint8Array {
  return frameBytes(encoder.encode(canonicalJson(value)));
}

/** Reads length-prefixed frames from a channel and decodes them as canonical JSON. */
class FrameReader {
  private buffer = new Uint8Array(0);

  constructor(private readonly channel: AuthorityChannel) {}

  async next(): Promise<Record<string, unknown>> {
    const length = await this.prefix();
    const payload = await this.take(length);
    return decodeCanonicalObject(payload);
  }

  private async prefix(): Promise<number> {
    const bytes = await this.take(FRAME_PREFIX_BYTES);
    const length = new DataView(bytes.buffer, bytes.byteOffset, FRAME_PREFIX_BYTES).getBigUint64(0, false);
    if (length === 0n) throw violation("received a zero-length frame");
    if (length > BigInt(MAX_RECEIVED_FRAME_BYTES)) throw violation(`received a ${length}-byte frame`);
    return Number(length);
  }

  private async take(count: number): Promise<Uint8Array> {
    while (this.buffer.length < count) {
      const chunk = await this.channel.read();
      if (chunk === "eof") throw lost("connection ended without a complete frame");
      const grown = new Uint8Array(this.buffer.length + chunk.length);
      grown.set(this.buffer, 0);
      grown.set(chunk, this.buffer.length);
      this.buffer = grown;
    }
    const taken = this.buffer.slice(0, count);
    this.buffer = this.buffer.slice(count);
    return taken;
  }
}

function decodeCanonicalObject(payload: Uint8Array): Record<string, unknown> {
  let text: string;
  let value: unknown;
  try {
    text = strictUtf8.decode(payload);
    value = JSON.parse(text);
  } catch {
    throw violation("received a frame that is not UTF-8 JSON");
  }
  let canonical: string;
  try {
    canonical = canonicalJson(value);
  } catch {
    throw violation("received a frame that cannot be canonicalized");
  }
  if (canonical !== text) throw violation("received a frame that is not canonical JSON");
  if (!isObject(value)) throw violation("received a frame that is not a JSON object");
  return value;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasExactMembers(value: Record<string, unknown>, members: readonly string[]): boolean {
  const keys = Object.keys(value);
  return keys.length === members.length && members.every((member) => Object.hasOwn(value, member));
}

// ---------------------------------------------------------------------------
// Session setup

/**
 * Runs session setup on a freshly connected channel: reads
 * BunSessionChallenge, answers with BunSessionHello echoing only the
 * challenge, reads BunSessionEstablished, and returns a client bound to the
 * established session. Rejects with an AuthorityFailure on any setup failure.
 */
export async function openAuthoritySession(channel: AuthorityChannel): Promise<AuthorityClient> {
  const reader = new FrameReader(channel);
  try {
    const challenge = await reader.next();
    if (
      !hasExactMembers(challenge, ["schemaVersion", "tag", "challenge"]) ||
      challenge.schemaVersion !== CHALLENGE_SCHEMA ||
      challenge.tag !== "BunSessionChallenge" ||
      typeof challenge.challenge !== "string" ||
      !LOWER_HEX_64.test(challenge.challenge)
    ) {
      throw violation("received an invalid BunSessionChallenge");
    }
    channel.write(encodeFrame({ schemaVersion: HELLO_SCHEMA, tag: "BunSessionHello", challenge: challenge.challenge }));

    const established = await reader.next();
    if (
      !hasExactMembers(established, ["schemaVersion", "tag", "authoritySessionId", ...SESSION_DIGEST_MEMBERS]) ||
      established.schemaVersion !== ESTABLISHED_SCHEMA ||
      established.tag !== "BunSessionEstablished" ||
      !["authoritySessionId", ...SESSION_DIGEST_MEMBERS].every(
        (member) => typeof established[member] === "string" && LOWER_HEX_64.test(established[member]),
      )
    ) {
      throw violation("received an invalid BunSessionEstablished");
    }
    const bindings: SessionBindings = Object.freeze({
      authoritySessionId: established.authoritySessionId as string,
      receiverEnrollmentDigest: established.receiverEnrollmentDigest as string,
      processActivationDigest: established.processActivationDigest as string,
      freshnessHeadDigest: established.freshnessHeadDigest as string,
      admissionHeadDigest: established.admissionHeadDigest as string,
      volumeEnrollmentHeadDigest: established.volumeEnrollmentHeadDigest as string,
    });
    return new AuthorityClient(channel, reader, bindings);
  } catch (error) {
    channel.close();
    throw error instanceof AuthorityFailure ? error : lost(String(error));
  }
}

// ---------------------------------------------------------------------------
// ProviderIngress requests and responses

/**
 * The complete framed ProviderIngress request: the nine session members
 * (schema, operation, request ID and the values copied from
 * BunSessionEstablished) plus the six members the port-8080 module owns.
 */
export function assembleProviderIngressFrame(
  session: SessionBindings,
  requestId: string,
  request: IngressRequest,
): Uint8Array {
  return encodeFrame({
    schemaVersion: INGRESS_SCHEMA,
    operation: INGRESS_OPERATION,
    requestId,
    authoritySessionId: session.authoritySessionId,
    receiverEnrollmentDigest: session.receiverEnrollmentDigest,
    processActivationDigest: session.processActivationDigest,
    freshnessHeadDigest: session.freshnessHeadDigest,
    admissionHeadDigest: session.admissionHeadDigest,
    volumeEnrollmentHeadDigest: session.volumeEnrollmentHeadDigest,
    ...providerIngressFields(request),
  });
}

type Outstanding = {
  readonly requestId: string;
  resolve(outcome: IngressOutcome): void;
  reject(failure: AuthorityFailure): void;
};

/**
 * An established authority session. `forward` sends one ProviderIngress
 * request and resolves with its disposition. The sidecar serves one request
 * at a time, so concurrent calls queue: request N+1 is written only after
 * response N has been read and checked, whatever happened to the client that
 * asked for request N. `failed` settles once, with the failure that ended the
 * session; every pending and later `forward` rejects with that same failure.
 */
export class AuthorityClient {
  readonly failed: Promise<AuthorityFailure>;
  private failure: AuthorityFailure | undefined;
  private reportFailure!: (failure: AuthorityFailure) => void;
  private outstanding: Outstanding | undefined;
  private queueTail: Promise<unknown> = Promise.resolve();
  private nextRequestId = 1;

  constructor(
    private readonly channel: AuthorityChannel,
    private readonly reader: FrameReader,
    readonly session: SessionBindings,
  ) {
    this.failed = new Promise((resolve) => {
      this.reportFailure = resolve;
    });
    void this.receiveResponses();
  }

  readonly forward = (request: IngressRequest): Promise<IngressOutcome> => {
    const sent = this.queueTail.then(() => this.send(request));
    this.queueTail = sent.catch(() => undefined);
    return sent;
  };

  /** Closes the authority connection; the session ends as "lost". */
  close(): void {
    this.channel.close();
  }

  private send(request: IngressRequest): Promise<IngressOutcome> {
    if (this.failure) return Promise.reject(this.failure);
    const requestId = String(this.nextRequestId);
    const frame = assembleProviderIngressFrame(this.session, requestId, request);
    this.nextRequestId += 1;
    return new Promise((resolve, reject) => {
      this.outstanding = { requestId, resolve, reject };
      this.channel.write(frame);
    });
  }

  private async receiveResponses(): Promise<void> {
    try {
      for (;;) {
        const response = await this.reader.next();
        const pending = this.outstanding;
        if (!pending) throw violation("received a frame with no request outstanding");
        const outcome = interpretIngressResponse(response, pending.requestId, this.session.authoritySessionId);
        this.outstanding = undefined;
        pending.resolve(outcome);
      }
    } catch (error) {
      this.fail(error instanceof AuthorityFailure ? error : violation(String(error)));
    }
  }

  private fail(failure: AuthorityFailure): void {
    if (this.failure) return;
    this.failure = failure;
    const pending = this.outstanding;
    this.outstanding = undefined;
    pending?.reject(failure);
    this.channel.close();
    this.reportFailure(failure);
  }
}

/**
 * Checks one ProviderIngress response against the request it answers and
 * returns the disposition. Throws a "protocol" AuthorityFailure for any frame
 * that is not a well-formed answer to exactly that request.
 */
export function interpretIngressResponse(
  response: Record<string, unknown>,
  requestId: string,
  authoritySessionId: string,
): IngressOutcome {
  if (!hasExactMembers(response, ["schemaVersion", "operation", "requestId", "authoritySessionId", "result"])) {
    throw violation("response members are not the ProviderIngress response members");
  }
  if (response.schemaVersion !== INGRESS_RESPONSE_SCHEMA) throw violation("response has the wrong schemaVersion");
  if (response.operation !== INGRESS_OPERATION) throw violation("response answers a different operation");
  if (response.requestId !== requestId) throw violation("response answers a different requestId");
  if (response.authoritySessionId !== authoritySessionId) throw violation("response names a different session");

  const result = response.result;
  if (!isObject(result)) throw violation("response result is not an object");
  switch (result.tag) {
    case "ProviderIngressResult":
      return interpretIngressResult(result);
    case "OperationError":
      checkOperationError(result);
      return { tag: "Error" };
    default:
      throw violation("response result has an unknown tag");
  }
}

function interpretIngressResult(result: Record<string, unknown>): IngressOutcome {
  if (
    !hasExactMembers(result, [
      "tag",
      "ingressOrdinal",
      "providerRequestIdentitySha256",
      "matcherOutcome",
      "auditReceipt",
      "episodeReceipt",
    ])
  ) {
    throw violation("ProviderIngressResult members are wrong");
  }
  // Before any episode exists there is nothing to deliver, so an episode
  // receipt or a Matched outcome means the sidecar and listener disagree.
  if (result.episodeReceipt !== null) throw violation("ProviderIngressResult carries an episode receipt");
  const outcome = result.matcherOutcome;
  if (!isObject(outcome)) throw violation("matcherOutcome is not an object");
  switch (outcome.tag) {
    case "Unmatched":
      if (!hasExactMembers(outcome, ["tag", "reason"]) || outcome.reason !== "NoArmedMatcher") {
        throw violation("Unmatched outcome is malformed");
      }
      return { tag: "Unmatched" };
    case "Rejected":
      if (
        !hasExactMembers(outcome, ["tag", "reason"]) ||
        typeof outcome.reason !== "string" ||
        !REJECTED_REASONS.has(outcome.reason)
      ) {
        throw violation("Rejected outcome is malformed");
      }
      return { tag: "Rejected" };
    default:
      throw violation("matcherOutcome is neither Unmatched nor Rejected");
  }
}

function checkOperationError(result: Record<string, unknown>): void {
  if (!hasExactMembers(result, ["tag", "code", "message", "conflictSha256", "retryable"])) {
    throw violation("OperationError members are wrong");
  }
  const rule = typeof result.code === "string" ? OPERATION_ERRORS.get(result.code) : undefined;
  if (!rule) throw violation("OperationError has an unknown code");
  if (result.message !== rule.message) throw violation("OperationError message does not match its code");
  if (result.retryable !== false) throw violation("OperationError is not marked non-retryable");
  const conflict = result.conflictSha256;
  const conflictValid = rule.hasConflict ? typeof conflict === "string" && LOWER_HEX_64.test(conflict) : conflict === null;
  if (!conflictValid) throw violation("OperationError conflictSha256 does not match its code");
}
