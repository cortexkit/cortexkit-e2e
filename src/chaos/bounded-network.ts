import { createHash } from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  fchmodSync,
  fstatSync,
  fsyncSync,
  linkSync,
  openSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { dirname, resolve } from "node:path";
import { randomUUID } from "node:crypto";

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

export interface BoundedDownloadResult {
  readonly size: number;
  readonly sha256: string;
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
    return { size, sha256: hash.digest("hex") };
  } finally {
    closeSync(descriptor);
  }
}

export async function fetchWithDeadline(
  fetcher: BoundedFetcher,
  url: string,
  deadline: AbsoluteDeadline,
  init: RequestInit = {},
): Promise<Response> {
  return deadline.race(Promise.resolve().then(() => fetcher(url, { ...init, signal: deadline.signal })));
}

function syncDirectory(path: string): void {
  const descriptor = openSync(path, fsConstants.O_RDONLY);
  try {
    fsyncSync(descriptor);
  } finally {
    closeSync(descriptor);
  }
}

export function publishExclusiveTemporaryFile(temporary: string, outputPath: string, mode = 0o700): void {
  const output = resolve(outputPath);
  const noFollow = fsConstants.O_NOFOLLOW ?? 0;
  const descriptor = openSync(temporary, fsConstants.O_RDWR | noFollow);
  try {
    if (!fstatSync(descriptor).isFile()) throw new Error("bounded temporary download stopped being a regular file");
    fchmodSync(descriptor, mode);
    fsyncSync(descriptor);
  } finally {
    closeSync(descriptor);
  }
  linkSync(temporary, output);
  syncDirectory(dirname(output));
  removeTemporary(temporary);
  syncDirectory(dirname(output));
}
