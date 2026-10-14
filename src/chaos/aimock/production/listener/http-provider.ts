// Port 8080 of the chaos-aimock Bun listener: the pure request side.
//
// This module reads one HTTP/1.1 request from an injected byte source, applies
// the listener's rejection table, hands a normalized request to an injected
// `forward` (the authority client), and returns the exact bytes to write back
// before the caller closes the connection. It opens no socket and reads no
// clock of its own, so every behavior here is deterministic under test.
//
// The parser and writer are hand-rolled over bytes on purpose: Bun's
// Request/Headers/Response types normalize, merge and add headers, and the
// listener must control every byte it accepts and emits.
//
// The full rejection table, with the status each rule answers, is in the
// campaign spec, section C-HTTP. That spec is kept outside git, at
// .cortexkit/internal-docs/designs/chaos-bun-listener-campaign-spec.md.

import { createHash } from "node:crypto";

import { canonicalJson } from "../../../durable.js";

/** Upper bound, in bytes, on the canonical ProviderIngress frame the listener may send. */
export const MAX_CANONICAL_FRAME_BYTES = 6291456;

export type HeaderPair = readonly [name: string, value: string];

/**
 * A request accepted by the rejection table. `normalizedHeaders` holds every
 * header (framing headers included) with lower-cased names and OWS-trimmed
 * values, sorted by (name, value) in UTF-8 byte order. `body` is the decoded
 * body: de-chunked for chunked requests, empty when no body was declared.
 */
export type IngressRequest = {
  method: string;
  rawTarget: string;
  normalizedHeaders: readonly HeaderPair[];
  body: Uint8Array;
};

export type IngressOutcome = { tag: "Unmatched" } | { tag: "Rejected" } | { tag: "Error" };

/**
 * Sends one request to the authority and resolves with its disposition. A
 * rejection means the authority session itself failed; `handleConnection`
 * passes that rejection through unchanged so the caller can classify its cause.
 */
export type Forward = (request: IngressRequest) => Promise<IngressOutcome>;

/**
 * One client connection's incoming bytes. `read` waits at most `timeoutMs`
 * and resolves with the next bytes, "timeout" when none arrived in time, or
 * "eof" when the peer finished sending.
 */
export type ByteSource = { read(timeoutMs: number): Promise<Uint8Array | "timeout" | "eof"> };

export type Clock = { now(): number };

/**
 * What to do with the connection: write `write` (possibly empty) and close.
 * `forwarded` is true exactly when `forward` was called and resolved.
 */
export type ConnectionResult = { write: Uint8Array; forwarded: boolean };

// A connection is closed without a reply once this long passes with no new
// request byte. Every received byte restarts the wait.
const IDLE_DEADLINE_MS = 5000;

const MAX_TARGET_BYTES = 8192;
const MAX_HEADER_NAME_BYTES = 128;
const MAX_HEADER_VALUE_BYTES = 8192;
// Sum of the trimmed names and values of every header in the request.
const MAX_HEADER_VECTOR_BYTES = 65536;
const MAX_BODY_BYTES = 4 * 1024 * 1024;
// A declared length or chunk total with more significant digits than this is
// over MAX_BODY_BYTES whatever the digits are (4194304 has 7 decimal digits,
// and 0x400000 has 7 hex digits).
const MAX_BODY_DIGITS = 7;

const METHODS: ReadonlySet<string> = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);

const PROVIDER_HEADER_SCHEMA_VERSION = "chaos.aimock-provider-evidence/v1";
const PROVIDER_HEADER_TAG = "ProviderHeader";

const BAD_REQUEST = "400 Bad Request";
const NOT_FOUND = "404 Not Found";
const CONTENT_TOO_LARGE = "413 Content Too Large";
const URI_TOO_LONG = "414 URI Too Long";
const HEADER_FIELDS_TOO_LARGE = "431 Request Header Fields Too Large";
const NOT_IMPLEMENTED = "501 Not Implemented";

const UNMATCHED_BODY = "chaos-aimock: Unmatched\n";
const REJECTED_BODY = "chaos-aimock: Rejected\n";

const CR = 0x0d;
const LF = 0x0a;
const SP = 0x20;
const HTAB = 0x09;
const COLON = 0x3a;
const SLASH = 0x2f;

// Size line of one chunk: hex digits, optional whitespace, then optional chunk
// extensions, which are accepted and ignored.
const CHUNK_SIZE_LINE = /^([0-9A-Fa-f]+)[ \t]*(;.*)?$/;
const PLAIN_DECIMAL = /^[0-9]+$/;

const EMPTY = new Uint8Array(0);
const encoder = new TextEncoder();
// `ignoreBOM` keeps a leading U+FEFF as data instead of silently dropping it.
const strictUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

const TOKEN_BYTES = (() => {
  const table = new Uint8Array(256);
  for (const character of "!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") {
    table[character.charCodeAt(0)] = 1;
  }
  return table;
})();

type More = { tag: "more" };
type Rejection = { tag: "reject"; write: Uint8Array };
type Step = More | Rejection | { tag: "done"; request: IngressRequest };
type BodyStep = More | Rejection | { tag: "done"; body: Uint8Array };

const MORE: More = { tag: "more" };

type Framing = { kind: "none" } | { kind: "length"; length: number } | { kind: "chunked" };

type ParsedHead = {
  method: string;
  rawTarget: string;
  normalizedHeaders: readonly HeaderPair[];
  framing: Framing;
  bodyStart: number;
};

type FieldLine = {
  name: string;
  value: string;
  valueBytes: Uint8Array;
};

/**
 * Reads one request from `source`, answers it, and returns the bytes to write
 * before closing. Bytes after the first complete request are never parsed.
 * A rejected `forward` promise is not caught: `handleConnection` rejects with
 * the same reason.
 */
export async function handleConnection(source: ByteSource, forward: Forward, clock: Clock): Promise<ConnectionResult> {
  const buffer = new ByteAccumulator();
  const request = new RequestReader();
  let lastByteAt = clock.now();

  for (;;) {
    const waited = clock.now() - lastByteAt;
    if (waited >= IDLE_DEADLINE_MS) return closeSilently();
    const chunk = await source.read(IDLE_DEADLINE_MS - waited);
    if (chunk === "eof") return closeSilently();
    if (chunk === "timeout") continue;
    // Bytes that only show up once the idle deadline has passed are too late:
    // the connection was already due to close.
    if (clock.now() - lastByteAt >= IDLE_DEADLINE_MS) return closeSilently();
    if (chunk.length === 0) continue;
    lastByteAt = clock.now();

    buffer.append(chunk);
    const step = request.advance(buffer.view());
    if (step.tag === "more") continue;
    if (step.tag === "reject") return { write: step.write, forwarded: false };
    return answer(step.request, forward);
  }
}

async function answer(request: IngressRequest, forward: Forward): Promise<ConnectionResult> {
  try {
    providerIngressFields(request);
  } catch (error) {
    if (error instanceof RangeError) return { write: emptyReply(CONTENT_TOO_LARGE), forwarded: false };
    throw error;
  }

  const outcome = await forward(request);
  const isHead = request.method === "HEAD";
  switch (outcome.tag) {
    case "Unmatched":
      return { write: textReply(NOT_FOUND, UNMATCHED_BODY, isHead), forwarded: true };
    case "Rejected":
      return { write: textReply(BAD_REQUEST, REJECTED_BODY, isHead), forwarded: true };
    case "Error":
      return { write: EMPTY, forwarded: true };
    default: {
      const unknown: never = outcome;
      throw new TypeError(`unknown ingress outcome ${JSON.stringify(unknown)}`);
    }
  }
}

function closeSilently(): ConnectionResult {
  return { write: EMPTY, forwarded: false };
}

// A HEAD answer carries the same status line and headers as the body-bearing
// answer, including that body's Content-Length, but no body bytes.
function textReply(status: string, body: string, isHead: boolean): Uint8Array {
  const bodyBytes = encoder.encode(body);
  const head = `HTTP/1.1 ${status}\r\nContent-Type: text/plain\r\nContent-Length: ${bodyBytes.length}\r\nConnection: close\r\n\r\n`;
  return isHead ? encoder.encode(head) : concatenate([encoder.encode(head), bodyBytes]);
}

function emptyReply(status: string): Uint8Array {
  return textReply(status, "", false);
}

function rejectWith(status: string): Rejection {
  return { tag: "reject", write: emptyReply(status) };
}

function closeWithoutReply(): Rejection {
  return { tag: "reject", write: EMPTY };
}

/**
 * Estimated size in bytes of the canonical ProviderIngress frame for
 * `request`, compared once against MAX_CANONICAL_FRAME_BYTES.
 *
 * The frame is one JSON object with fifteen members. Six are owned by this
 * module (method, rawTarget, normalizedHeaders, bodyBytesBase64,
 * bodyByteLength, bodySha256); the other nine are added by the authority
 * client. The estimate is
 *
 *   estimate = 700 + 5 + O + n
 *
 * where:
 * - 700 is a fixed reserve for the nine members this module does not own,
 *   the object's two braces and their commas. With requestId at its
 *   20-character maximum those nine "key":value texts are at most
 *   50 + 29 + 34 + 87 + 93 + 92 + 88 + 88 + 95 = 656 bytes; adding one comma
 *   per member (9) and the two braces gives 656 + 11 = 667, rounded up to 700.
 * - 5 is the commas joining the six owned members to each other.
 * - O is the exact byte length of the six owned "key":value texts in
 *   canonical JSON. Inside normalizedHeaders each ProviderHeader element
 *   serializes to exactly 97 + name + value bytes, with one comma between
 *   elements.
 * - n is the number of headers: each header is charged one byte above its
 *   exact size (98 + name + value instead of 97 + name + value).
 *
 * The code computes the same integer as
 *
 *   utf8Length(canonicalJson(ownedSixMembers)) + n + 698
 *
 * because the canonical text of the six-member object is exactly
 * O + 5 (its commas) + 2 (its braces) = O + 7 bytes, and
 * (O + 7) + n + 698 = 700 + 5 + O + n.
 */
export function estimateCanonicalFrameBytes(request: IngressRequest): number {
  return estimateFromOwnedMembers(ownedMembers(request), request.normalizedHeaders.length);
}

/**
 * The six ProviderIngress members this module owns. Throws RangeError when
 * the request's estimated frame is over MAX_CANONICAL_FRAME_BYTES.
 */
export function providerIngressFields(request: IngressRequest): Record<string, string | readonly object[]> {
  const members = ownedMembers(request);
  const estimate = estimateFromOwnedMembers(members, request.normalizedHeaders.length);
  if (estimate > MAX_CANONICAL_FRAME_BYTES) {
    throw new RangeError(`ProviderIngress frame estimate ${estimate} exceeds ${MAX_CANONICAL_FRAME_BYTES} bytes`);
  }
  return members;
}

function estimateFromOwnedMembers(members: Record<string, string | readonly object[]>, headerCount: number): number {
  return Buffer.byteLength(canonicalJson(members), "utf8") + headerCount + 698;
}

function ownedMembers(request: IngressRequest): Record<string, string | readonly object[]> {
  const body = Buffer.from(request.body.buffer, request.body.byteOffset, request.body.byteLength);
  return {
    method: request.method,
    rawTarget: request.rawTarget,
    normalizedHeaders: request.normalizedHeaders.map(([name, value]) => ({
      schemaVersion: PROVIDER_HEADER_SCHEMA_VERSION,
      tag: PROVIDER_HEADER_TAG,
      name,
      value,
    })),
    bodyBytesBase64: body.toString("base64"),
    bodyByteLength: String(body.byteLength),
    bodySha256: createHash("sha256").update(body).digest("hex"),
  };
}

/**
 * Incremental reader for one request. It is fed the whole accumulated buffer
 * after every read and remembers how far it got.
 */
class RequestReader {
  private readonly headScanner = new HeadScanner();
  private head: ParsedHead | undefined;
  private chunked: ChunkedBodyReader | undefined;

  advance(bytes: Uint8Array): Step {
    if (this.head === undefined) {
      const headEnd = this.headScanner.scan(bytes);
      if (headEnd === "more") return MORE;
      if (headEnd === "malformed") return rejectWith(BAD_REQUEST);
      const parsed = parseHead(bytes, headEnd);
      if ("tag" in parsed) return parsed;
      this.head = parsed;
      if (parsed.framing.kind === "chunked") this.chunked = new ChunkedBodyReader(parsed.bodyStart);
    }

    const head = this.head;
    let body: Uint8Array;
    if (head.framing.kind === "length") {
      const end = head.bodyStart + head.framing.length;
      if (bytes.length < end) return MORE;
      body = bytes.slice(head.bodyStart, end);
    } else if (this.chunked !== undefined) {
      const step = this.chunked.advance(bytes);
      if (step.tag !== "done") return step;
      body = step.body;
    } else {
      body = EMPTY;
    }

    return {
      tag: "done",
      request: { method: head.method, rawTarget: head.rawTarget, normalizedHeaders: head.normalizedHeaders, body },
    };
  }
}

/**
 * Finds the blank line that ends the request head, rejecting any CR or LF in
 * the head that is not part of a CRLF pair as soon as it is seen.
 */
class HeadScanner {
  private scanned = 0;

  /** Index just past the head's terminating CRLFCRLF, "more", or "malformed". */
  scan(bytes: Uint8Array): number | "more" | "malformed" {
    for (let index = this.scanned; index < bytes.length; index += 1) {
      const byte = bytes[index];
      if (byte === LF) {
        if (index === 0 || bytes[index - 1] !== CR) return "malformed"; // bare LF
        if (index >= 3 && bytes[index - 2] === LF && bytes[index - 3] === CR) return index + 1;
      } else if (byte === CR) {
        if (index + 1 === bytes.length) {
          // The byte after this CR has not arrived yet; look at it again next time.
          this.scanned = index;
          return "more";
        }
        if (bytes[index + 1] !== LF) return "malformed"; // bare CR
      }
    }
    this.scanned = bytes.length;
    return "more";
  }
}

function parseHead(bytes: Uint8Array, headEnd: number): ParsedHead | Rejection {
  const lines = splitCrlfLines(bytes.subarray(0, headEnd - 4));
  const requestLine = lines[0] ?? EMPTY;

  const parts = splitOnSpace(requestLine);
  if (parts.length !== 3) return rejectWith(BAD_REQUEST); // malformed request line
  const [methodBytes = EMPTY, targetBytes = EMPTY, versionBytes = EMPTY] = parts;
  if (!isToken(methodBytes)) return rejectWith(BAD_REQUEST);
  if (latin1(versionBytes) !== "HTTP/1.1") return rejectWith(BAD_REQUEST);
  const method = latin1(methodBytes);
  if (!METHODS.has(method)) return rejectWith(NOT_IMPLEMENTED);

  if (targetBytes.length > MAX_TARGET_BYTES) return rejectWith(URI_TOO_LONG);
  const rawTarget = decodeUtf8(targetBytes);
  if (rawTarget === undefined) return rejectWith(BAD_REQUEST); // target not UTF-8
  // The target must be origin-form, that is start with "/" (no absolute URL,
  // no "*"). This also rejects an empty target with 400: it has no first
  // byte, so no separate empty-target guard is needed.
  if (targetBytes[0] !== SLASH) return rejectWith(BAD_REQUEST);
  if (targetBytes.some(isTargetControlByte)) return rejectWith(BAD_REQUEST); // control byte in target

  const fieldLineBytes = lines.slice(1);
  // Obsolete line folding is judged on the raw lines before any other header
  // rule, so a folded line is never read as a header of its own.
  for (const line of fieldLineBytes) {
    if (line[0] === SP || line[0] === HTAB) return rejectWith(BAD_REQUEST); // obs-fold
  }

  const fields: FieldLine[] = [];
  let vectorBytes = 0;
  for (const line of fieldLineBytes) {
    const colon = line.indexOf(COLON);
    if (colon < 0) return rejectWith(BAD_REQUEST); // header line without ':'
    const nameBytes = line.subarray(0, colon);
    if (nameBytes.length > MAX_HEADER_NAME_BYTES) return rejectWith(HEADER_FIELDS_TOO_LARGE);
    if (!isToken(nameBytes)) return rejectWith(HEADER_FIELDS_TOO_LARGE); // name not a token
    const rawValueBytes = line.subarray(colon + 1);
    const valueBytes = trimOws(rawValueBytes);
    if (valueBytes.length > MAX_HEADER_VALUE_BYTES) return rejectWith(HEADER_FIELDS_TOO_LARGE);
    const value = decodeUtf8(valueBytes);
    if (value === undefined) return rejectWith(BAD_REQUEST); // value not UTF-8
    if (valueBytes.some(isValueControlByte)) return rejectWith(BAD_REQUEST); // control byte in value
    fields.push({ name: asciiLower(latin1(nameBytes)), value, valueBytes });
    vectorBytes += nameBytes.length + valueBytes.length;
  }
  // The sum of every header's name bytes plus its OWS-trimmed value bytes.
  if (vectorBytes > MAX_HEADER_VECTOR_BYTES) return rejectWith(HEADER_FIELDS_TOO_LARGE);

  // Framing checks run before the generic duplicate-name check.
  const lengthFields = fields.filter((field) => field.name === "content-length");
  const codingFields = fields.filter((field) => field.name === "transfer-encoding");
  if (lengthFields.length > 0 && codingFields.length > 0) return rejectWith(BAD_REQUEST); // both Content-Length and Transfer-Encoding
  for (const field of lengthFields) {
    if (!PLAIN_DECIMAL.test(field.value)) return rejectWith(BAD_REQUEST); // Content-Length not plain decimal digits
  }
  for (const field of codingFields) {
    if (asciiLower(field.value) !== "chunked") return rejectWith(BAD_REQUEST); // coding other than chunked
  }
  // No header may repeat: the set of headers that may be comma-joined is empty.
  const seenNames = new Set<string>();
  for (const field of fields) {
    if (seenNames.has(field.name)) return rejectWith(BAD_REQUEST); // repeated header name
    seenNames.add(field.name);
  }

  let framing: Framing = { kind: "none" };
  const lengthField = lengthFields[0];
  if (lengthField !== undefined) {
    const digits = lengthField.value.replace(/^0+/, "");
    const length = digits.length > MAX_BODY_DIGITS ? Number.POSITIVE_INFINITY : Number(digits);
    if (length > MAX_BODY_BYTES) return rejectWith(CONTENT_TOO_LARGE); // declared body over 4 MiB
    framing = { kind: "length", length };
  } else if (codingFields.length > 0) {
    framing = { kind: "chunked" };
  }

  const sorted = [...fields].sort(compareFields);
  const normalizedHeaders = sorted.map((field): HeaderPair => [field.name, field.value]);

  return { method, rawTarget, normalizedHeaders, framing, bodyStart: headEnd };
}

/**
 * Incremental decoder for a chunked body starting at `start`. Chunk data is
 * collected until the zero-size chunk; any trailer field is refused.
 */
class ChunkedBodyReader {
  private position: number;
  private expecting: "size" | "data" | "trailer" = "size";
  private chunkSize = 0;
  private total = 0;
  private readonly parts: Uint8Array[] = [];

  constructor(start: number) {
    this.position = start;
  }

  advance(bytes: Uint8Array): BodyStep {
    for (;;) {
      if (this.expecting === "data") {
        const end = this.position + this.chunkSize;
        if (bytes.length < end + 2) return MORE;
        if (bytes[end] !== CR || bytes[end + 1] !== LF) return rejectWith(BAD_REQUEST); // data not followed by CRLF
        this.parts.push(bytes.slice(this.position, end));
        this.position = end + 2;
        this.expecting = "size";
        continue;
      }

      const lineFeed = bytes.indexOf(LF, this.position);
      if (lineFeed < 0) return MORE;
      if (lineFeed === this.position || bytes[lineFeed - 1] !== CR) return rejectWith(BAD_REQUEST); // bare LF
      const line = bytes.subarray(this.position, lineFeed - 1);
      this.position = lineFeed + 1;

      if (this.expecting === "trailer") {
        // A trailer is a header field sent after the body. The ProviderIngress
        // frame has no place for it and the sidecar's header policy never sees
        // it, so it is refused with 400 rather than silently dropped.
        if (line.length > 0) return rejectWith(BAD_REQUEST);
        return { tag: "done", body: concatenate(this.parts) };
      }

      const match = CHUNK_SIZE_LINE.exec(latin1(line));
      if (match === null) return rejectWith(BAD_REQUEST); // chunk size not hex
      const digits = (match[1] ?? "").replace(/^0+/, "");
      const size = digits.length > MAX_BODY_DIGITS ? Number.POSITIVE_INFINITY : Number.parseInt(digits || "0", 16);
      // A chunked body whose decoded size passes 4 MiB is closed with no reply
      // at all, not a 413: the body is not yet known to be complete, so the
      // listener stops reading instead of answering a request it never received
      // in full.
      if (this.total + size > MAX_BODY_BYTES) return closeWithoutReply();
      this.total += size;
      if (size === 0) {
        this.expecting = "trailer";
      } else {
        this.chunkSize = size;
        this.expecting = "data";
      }
    }
  }
}

/** Growable byte buffer; `view` exposes the bytes appended so far. */
class ByteAccumulator {
  private storage = new Uint8Array(4096);
  private length = 0;

  append(chunk: Uint8Array): void {
    const needed = this.length + chunk.length;
    if (needed > this.storage.length) {
      let capacity = this.storage.length;
      while (capacity < needed) capacity *= 2;
      const grown = new Uint8Array(capacity);
      grown.set(this.storage.subarray(0, this.length));
      this.storage = grown;
    }
    this.storage.set(chunk, this.length);
    this.length = needed;
  }

  view(): Uint8Array {
    return this.storage.subarray(0, this.length);
  }
}

function compareFields(left: FieldLine, right: FieldLine): number {
  if (left.name !== right.name) return left.name < right.name ? -1 : 1;
  return compareBytes(left.valueBytes, right.valueBytes);
}

// Compares raw UTF-8 bytes rather than JavaScript UTF-16 code units, because
// the Rust sidecar orders header strings by their bytes and the two orders
// differ for some non-ASCII characters.
function compareBytes(left: Uint8Array, right: Uint8Array): number {
  const shared = Math.min(left.length, right.length);
  for (let index = 0; index < shared; index += 1) {
    const difference = (left[index] ?? 0) - (right[index] ?? 0);
    if (difference !== 0) return difference;
  }
  return left.length - right.length;
}

// Splits on CRLF pairs only. The head scanner has already refused any lone CR
// or LF, so no other line break can be present.
function splitCrlfLines(bytes: Uint8Array): Uint8Array[] {
  const lines: Uint8Array[] = [];
  let start = 0;
  let search = 0;
  for (;;) {
    const carriageReturn = bytes.indexOf(CR, search);
    if (carriageReturn < 0) {
      lines.push(bytes.subarray(start));
      return lines;
    }
    if (bytes[carriageReturn + 1] !== LF) {
      search = carriageReturn + 1;
      continue;
    }
    lines.push(bytes.subarray(start, carriageReturn));
    start = carriageReturn + 2;
    search = start;
  }
}

function splitOnSpace(bytes: Uint8Array): Uint8Array[] {
  const parts: Uint8Array[] = [];
  let start = 0;
  for (let index = 0; index <= bytes.length; index += 1) {
    if (index === bytes.length || bytes[index] === SP) {
      parts.push(bytes.subarray(start, index));
      start = index + 1;
    }
  }
  return parts;
}

function trimOws(bytes: Uint8Array): Uint8Array {
  let start = 0;
  let end = bytes.length;
  while (start < end && (bytes[start] === SP || bytes[start] === HTAB)) start += 1;
  while (end > start && (bytes[end - 1] === SP || bytes[end - 1] === HTAB)) end -= 1;
  return bytes.subarray(start, end);
}

function isToken(bytes: Uint8Array): boolean {
  return bytes.length > 0 && bytes.every((byte) => TOKEN_BYTES[byte] === 1);
}

function isTargetControlByte(byte: number): boolean {
  return byte <= 0x1f || byte === 0x7f;
}

// HTAB is allowed inside a value; CR and LF cannot reach here.
function isValueControlByte(byte: number): boolean {
  return byte <= 0x08 || byte === 0x0b || byte === 0x0c || (byte >= 0x0e && byte <= 0x1f) || byte === 0x7f;
}

function decodeUtf8(bytes: Uint8Array): string | undefined {
  try {
    return strictUtf8.decode(bytes);
  } catch {
    return undefined;
  }
}

function latin1(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("latin1");
}

// ASCII-only lower-casing: String.prototype.toLowerCase would also fold
// non-ASCII characters such as U+212A KELVIN SIGN into "k".
function asciiLower(text: string): string {
  return text.replace(/[A-Z]/g, (letter) => String.fromCharCode(letter.charCodeAt(0) + 32));
}

function concatenate(parts: readonly Uint8Array[]): Uint8Array {
  let length = 0;
  for (const part of parts) length += part.length;
  const joined = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    joined.set(part, offset);
    offset += part.length;
  }
  return joined;
}
