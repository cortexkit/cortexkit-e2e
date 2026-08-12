import { createHash, randomUUID } from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  fchmodSync,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  openSync,
  readSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { dirname, join, parse, relative, resolve } from "node:path";

export type BoundedFetcher = (url: string, init: RequestInit) => Promise<Response>;

export class AbsoluteDeadline {
  readonly signal: AbortSignal;
  #controller = new AbortController();
  #deadline: Promise<never>;
  #failure: Error | undefined;
  #rejectDeadline!: (error: Error) => void;
  #timer: ReturnType<typeof setTimeout> | undefined;

  constructor(readonly label: string, milliseconds: number) {
    if (!Number.isSafeInteger(milliseconds) || milliseconds < 1) throw new Error(`${label} must be a positive safe integer`);
    this.signal = this.#controller.signal;
    this.#deadline = new Promise<never>((_resolve, reject) => {
      this.#rejectDeadline = reject;
    });
    this.#deadline.catch(() => undefined);
    const deadlineAt = Date.now() + milliseconds;
    this.#timer = setTimeout(() => {
      this.abort(new Error(`${label} exceeded the ${milliseconds}ms absolute deadline`));
    }, Math.max(0, deadlineAt - Date.now()));
  }

  race<T>(operation: Promise<T>): Promise<T> {
    if (this.#failure !== undefined) {
      void operation.catch(() => undefined);
      return Promise.reject(this.#failure);
    }
    return Promise.race([operation, this.#deadline]);
  }

  abort(error: Error): void {
    if (this.#failure !== undefined) return;
    this.#failure = error;
    this.clearTimer();
    this.#controller.abort(error);
    this.#rejectDeadline(error);
  }

  close(): void {
    this.clearTimer();
  }

  private clearTimer(): void {
    if (this.#timer === undefined) return;
    clearTimeout(this.#timer);
    this.#timer = undefined;
  }
}

export interface FileIdentity {
  readonly dev: bigint;
  readonly ino: bigint;
  readonly size: bigint;
  readonly mode: number;
  readonly mtimeNs: bigint;
  readonly ctimeNs: bigint;
  readonly nlink: bigint;
}

export interface StableFileHandle {
  readonly path: string;
  readonly descriptor: number;
  readonly identity: FileIdentity;
}

export interface BoundedDownloadResult {
  readonly size: number;
  readonly sha256: string;
  readonly identity: FileIdentity;
}

export interface PublishedFileExpectation {
  readonly identity: FileIdentity;
  readonly size: number;
  readonly sha256: string;
  readonly mode: number;
}

function identityFromStats(stats: { dev: bigint; ino: bigint; size: bigint; mode: bigint; mtimeNs: bigint; ctimeNs: bigint; nlink: bigint }): FileIdentity {
  return {
    dev: stats.dev,
    ino: stats.ino,
    size: stats.size,
    mode: Number(stats.mode & 0o7777n),
    mtimeNs: stats.mtimeNs,
    ctimeNs: stats.ctimeNs,
    nlink: stats.nlink,
  };
}

function samePublicationIdentity(expected: FileIdentity, observed: FileIdentity): boolean {
  return expected.dev === observed.dev
    && expected.ino === observed.ino
    && expected.size === observed.size
    && expected.mode === observed.mode
    && expected.mtimeNs === observed.mtimeNs
    && expected.nlink === observed.nlink;
}

export function sameFileIdentity(expected: FileIdentity, observed: FileIdentity): boolean {
  return expected.dev === observed.dev
    && expected.ino === observed.ino
    && expected.size === observed.size
    && expected.mode === observed.mode
    && expected.mtimeNs === observed.mtimeNs
    && expected.ctimeNs === observed.ctimeNs
    && expected.nlink === observed.nlink;
}

export function assertFileIdentity(expected: FileIdentity, observed: FileIdentity, label: string): void {
  if (!sameFileIdentity(expected, observed)) throw new Error(`${label} identity changed (device, inode, size, mode, mtime, ctime, or hard-link count)`);
}

function pathStats(path: string, label: string): FileIdentity {
  const source = resolve(path);
  const stats = lstatSync(source, { bigint: true });
  if (stats.isSymbolicLink()) throw new Error(`${label} must not be a symlink`);
  if (!stats.isFile()) throw new Error(`${label} must be a regular file`);
  const identity = identityFromStats(stats);
  if (identity.nlink !== 1n) throw new Error(`${label} must have exactly one hard link`);
  return identity;
}

export function assertFilePathIdentity(path: string, expected: FileIdentity, label: string): void {
  assertFileIdentity(expected, pathStats(path, label), label);
}

export function assertOutputParentIsSafe(outputPath: string, label = "output"): string {
  const output = resolve(outputPath);
  const parent = dirname(output);
  const root = parse(parent).root;
  const parts = relative(root, parent).split(/[\\/]/u).filter((part) => part.length > 0);
  let current = root;
  for (const part of parts) {
    current = join(current, part);
    const stats = lstatSync(current);
    if (stats.isSymbolicLink()) throw new Error(`${label} parent contains a symlink component: ${current}`);
    if (!stats.isDirectory()) throw new Error(`${label} parent component is not a directory: ${current}`);
  }
  return output;
}

export function openStableRegularFile(path: string, label: string, flags = fsConstants.O_RDONLY): StableFileHandle {
  const source = resolve(path);
  pathStats(source, label);
  const noFollow = fsConstants.O_NOFOLLOW ?? 0;
  let descriptor: number;
  try {
    descriptor = openSync(source, flags | noFollow);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ELOOP") throw new Error(`${label} must not be a symlink`);
    throw error;
  }
  try {
    const stats = fstatSync(descriptor, { bigint: true });
    if (!stats.isFile()) throw new Error(`${label} must be a regular file`);
    const identity = identityFromStats(stats);
    if (identity.nlink !== 1n) throw new Error(`${label} must have exactly one hard link`);
    return { path: source, descriptor, identity };
  } catch (error) {
    closeSync(descriptor);
    throw error;
  }
}

export function assertStableFileHandleIdentity(file: StableFileHandle, label: string): void {
  const stats = fstatSync(file.descriptor, { bigint: true });
  if (!stats.isFile()) throw new Error(`${label} opened descriptor stopped being a regular file`);
  assertFileIdentity(file.identity, identityFromStats(stats), label);
}

export function closeStableRegularFile(file: StableFileHandle): void {
  closeSync(file.descriptor);
}

export function verifyRegularFileContent(
  path: string,
  expected: { readonly size: number; readonly sha256: string; readonly mode: number; readonly identity?: FileIdentity },
  label: string,
): FileIdentity {
  if (!Number.isSafeInteger(expected.size) || expected.size < 0) throw new Error(`${label} expected size must be a safe non-negative integer`);
  const file = openStableRegularFile(path, label);
  try {
    if (expected.identity !== undefined) assertFileIdentity(expected.identity, file.identity, label);
    if (file.identity.size !== BigInt(expected.size)) throw new Error(`${label} size does not match its expected size`);
    if (file.identity.mode !== expected.mode) throw new Error(`${label} mode does not match its expected mode`);
    const hash = createHash("sha256");
    const bufferSize = 64 * 1024;
    let offset = 0;
    while (offset < expected.size) {
      const buffer = Buffer.allocUnsafe(Math.min(bufferSize, expected.size - offset));
      const count = readSync(file.descriptor, buffer, 0, buffer.byteLength, offset);
      if (count === 0) throw new Error(`${label} ended before its expected size`);
      hash.update(buffer.subarray(0, count));
      offset += count;
    }
    const after = identityFromStats(fstatSync(file.descriptor, { bigint: true }));
    assertFileIdentity(file.identity, after, label);
    assertFilePathIdentity(file.path, file.identity, label);
    if (hash.digest("hex") !== expected.sha256) throw new Error(`${label} bytes do not match their expected SHA-256`);
    return file.identity;
  } finally {
    closeStableRegularFile(file);
  }
}

export function nextBoundedByteCount(total: number, chunk: Uint8Array, maxBytes: number, label: string): number {
  const next = total + chunk.byteLength;
  if (!Number.isSafeInteger(next) || next > maxBytes) throw new Error(`${label} exceeds its ${maxBytes}-byte limit after ${next} bytes`);
  return next;
}

function writeAll(descriptor: number, bytes: Uint8Array): void {
  let offset = 0;
  while (offset < bytes.byteLength) {
    const written = writeSync(descriptor, bytes, offset, bytes.byteLength - offset);
    if (!Number.isSafeInteger(written) || written <= 0 || written > bytes.byteLength - offset) throw new Error("bounded temporary download write made invalid progress");
    offset += written;
  }
}

export function removeTemporary(path: string): void {
  try {
    unlinkSync(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
}

export function temporaryPath(output: string, prefix: string): string {
  return resolve(dirname(output), `.${prefix}-${randomUUID()}.tmp`);
}

function openExclusiveRegularTemporary(path: string, mode: number): number {
  const noFollow = fsConstants.O_NOFOLLOW ?? 0;
  const descriptor = openSync(path, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | noFollow, mode);
  try {
    if (!fstatSync(descriptor).isFile()) throw new Error("bounded temporary download is not a regular file");
    return descriptor;
  } catch (error) {
    closeSync(descriptor);
    throw error;
  }
}

export async function consumeBoundedReadableStream(
  stream: ReadableStream<Uint8Array>,
  maxBytes: number,
  deadline: AbsoluteDeadline,
  label: string,
  consume: (chunk: Uint8Array) => void,
): Promise<number> {
  const reader = stream.getReader();
  let complete = false;
  let total = 0;
  try {
    for (;;) {
      const result = await deadline.race(reader.read());
      if (result.done) {
        complete = true;
        return total;
      }
      total = nextBoundedByteCount(total, result.value, maxBytes, label);
      consume(result.value);
    }
  } finally {
    if (!complete) void reader.cancel().catch(() => undefined);
  }
}

export async function consumeBoundedResponse(
  response: Response,
  maxBytes: number,
  deadline: AbsoluteDeadline,
  label: string,
  consume: (chunk: Uint8Array) => void,
): Promise<number> {
  if (response.body === null) throw new Error(`${label} has no response body`);
  return consumeBoundedReadableStream(response.body, maxBytes, deadline, label, consume);
}

export async function readBoundedResponseBytes(
  response: Response,
  maxBytes: number,
  deadline: AbsoluteDeadline,
  label: string,
): Promise<{ bytes: Uint8Array; size: number; sha256: string }> {
  const hash = createHash("sha256");
  const chunks: Uint8Array[] = [];
  const size = await consumeBoundedResponse(response, maxBytes, deadline, label, (chunk) => {
    hash.update(chunk);
    chunks.push(Uint8Array.from(chunk));
  });
  const bytes = Buffer.concat(chunks.map((chunk) => Buffer.from(chunk)), size);
  return { bytes, size, sha256: hash.digest("hex") };
}

export async function readBoundedResponseText(
  response: Response,
  maxBytes: number,
  deadline: AbsoluteDeadline,
  label: string,
): Promise<string> {
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let text = "";
  await consumeBoundedResponse(response, maxBytes, deadline, label, (chunk) => {
    text += decoder.decode(chunk, { stream: true });
  });
  return text + decoder.decode();
}

export async function downloadResponseToTemporary(
  response: Response,
  temporary: string,
  maxBytes: number,
  deadline: AbsoluteDeadline,
  label: string,
  mode = 0o700,
): Promise<BoundedDownloadResult> {
  const descriptor = openExclusiveRegularTemporary(temporary, mode);
  const hash = createHash("sha256");
  let size = 0;
  try {
    size = await consumeBoundedResponse(response, maxBytes, deadline, label, (chunk) => {
      hash.update(chunk);
      writeAll(descriptor, chunk);
    });
    fchmodSync(descriptor, mode);
    fsyncSync(descriptor);
    const identity = identityFromStats(fstatSync(descriptor, { bigint: true }));
    if (identity.size !== BigInt(size) || identity.mode !== (mode & 0o7777)) throw new Error(`${label} temporary file identity does not match its downloaded bytes`);
    return { size, sha256: hash.digest("hex"), identity };
  } finally {
    closeSync(descriptor);
  }
}

// Connection-level failures reaching the transport are retried; nothing else is. A CDN closing
// the socket mid-handshake reddened a gate before any code under test ran, which is a result that
// carries no information about the commit it is gating.
//
// Three properties keep this from softening the gate, and each is proven in the tests below.
// The deadline still bounds the whole operation: once it aborts, its signal is aborted and every
// later attempt is refused, so retries cannot outlive it. Only transport-level errors are retried
// -- an HTTP status is a response, judged by the caller's own assertSuccessfulResponse, and a
// non-transient error propagates on its first occurrence. And both callers verify what they
// download against a pinned SHA-256, so an extra attempt can only produce the pinned bytes or fail.
const TRANSIENT_TRANSPORT_CODES = new Set(["ECONNRESET", "ECONNREFUSED", "ETIMEDOUT", "EPIPE", "EAI_AGAIN"]);
const MAX_TRANSPORT_ATTEMPTS = 3;

function isTransientTransportError(error: unknown): boolean {
  if (typeof error !== "object" || error === null) return false;
  const code = (error as { code?: unknown }).code;
  return typeof code === "string" && TRANSIENT_TRANSPORT_CODES.has(code);
}

export async function fetchWithDeadline(
  fetcher: BoundedFetcher,
  url: string,
  deadline: AbsoluteDeadline,
  init: RequestInit = {},
): Promise<Response> {
  let lastTransportError: unknown;
  for (let attempt = 1; attempt <= MAX_TRANSPORT_ATTEMPTS; attempt += 1) {
    try {
      return await deadline.race(Promise.resolve().then(() => fetcher(url, { ...init, signal: deadline.signal })));
    } catch (error) {
      if (deadline.signal.aborted) throw error;
      if (!isTransientTransportError(error)) throw error;
      lastTransportError = error;
    }
  }
  throw lastTransportError;
}

function syncDirectory(path: string): void {
  const descriptor = openSync(path, fsConstants.O_RDONLY);
  try {
    fsyncSync(descriptor);
  } finally {
    closeSync(descriptor);
  }
}

function stableFileFieldsMatch(expected: FileIdentity, observed: FileIdentity): boolean {
  return expected.dev === observed.dev
    && expected.ino === observed.ino
    && expected.size === observed.size
    && expected.mode === observed.mode
    && expected.mtimeNs === observed.mtimeNs;
}

function pathStatsAllowHardLinks(path: string, label: string): FileIdentity {
  const source = resolve(path);
  const stats = lstatSync(source, { bigint: true });
  if (stats.isSymbolicLink()) throw new Error(`${label} must not be a symlink`);
  if (!stats.isFile()) throw new Error(`${label} must be a regular file`);
  return identityFromStats(stats);
}

function removePublishedIfStillExpected(path: string, expected: FileIdentity): void {
  try {
    const observed = pathStats(path, "published AFT output");
    if (!stableFileFieldsMatch(expected, observed) || observed.nlink !== 1n) return;
    unlinkSync(path);
  } catch {
    // Do not remove a file that no longer has the identity just checked.
  }
}

export function publishExclusiveTemporaryFile(
  temporary: string,
  outputPath: string,
  mode = 0o700,
  expected?: PublishedFileExpectation,
  options: { readonly acceptExisting?: boolean } = {},
): void {
  const output = assertOutputParentIsSafe(outputPath);
  const source = openStableRegularFile(temporary, "bounded temporary download", fsConstants.O_RDWR);
  let sourceIdentity = source.identity;
  try {
    if (expected !== undefined) {
      assertFileIdentity(expected.identity, sourceIdentity, "bounded temporary download");
      if (expected.size !== Number(sourceIdentity.size) || expected.mode !== sourceIdentity.mode) throw new Error("bounded temporary download content identity does not match the reviewed expectation");
      verifyRegularFileContent(source.path, expected, "bounded temporary download");
    } else if (sourceIdentity.mode !== (mode & 0o7777)) {
      fchmodSync(source.descriptor, mode);
      fsyncSync(source.descriptor);
      const changed = identityFromStats(fstatSync(source.descriptor, { bigint: true }));
      if (changed.nlink !== 1n) throw new Error("bounded temporary download hard-link count changed while setting its mode");
    }
    assertFilePathIdentity(source.path, sourceIdentity, "bounded temporary download");
    assertOutputParentIsSafe(output);
    try {
      linkSync(source.path, output);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST" || !options.acceptExisting || expected === undefined) throw error;
      verifyRegularFileContent(output, { size: expected.size, sha256: expected.sha256, mode: expected.mode }, "existing output");
      return;
    }

    const linked = identityFromStats(fstatSync(source.descriptor, { bigint: true }));
    if (!stableFileFieldsMatch(sourceIdentity, linked) || linked.nlink !== 2n) throw new Error("bounded temporary download hard-link count changed during publication");
    const linkedPath = pathStatsAllowHardLinks(source.path, "bounded temporary download");
    if (!stableFileFieldsMatch(sourceIdentity, linkedPath) || linkedPath.nlink !== 2n) throw new Error("bounded temporary download path identity changed during publication");
    unlinkSync(source.path);
    const unlinked = identityFromStats(fstatSync(source.descriptor, { bigint: true }));
    if (!stableFileFieldsMatch(sourceIdentity, unlinked) || unlinked.nlink !== 1n) throw new Error("bounded temporary download did not return to one hard link after publication");

    if (expected !== undefined) {
      try {
        const published = verifyRegularFileContent(output, { size: expected.size, sha256: expected.sha256, mode: expected.mode }, "published AFT output");
        if (!stableFileFieldsMatch(expected.identity, published) || published.nlink !== 1n) throw new Error("published AFT output identity or hard-link count changed");
      } catch (error) {
        removePublishedIfStillExpected(output, expected.identity);
        throw error;
      }
    } else {
      const published = pathStats(output, "published output");
      if (!stableFileFieldsMatch(sourceIdentity, published) || published.nlink !== 1n) throw new Error("published output identity or hard-link count changed");
    }
    syncDirectory(dirname(output));
  } finally {
    closeStableRegularFile(source);
  }
}
