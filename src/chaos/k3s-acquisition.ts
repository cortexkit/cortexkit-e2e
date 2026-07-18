import { createHash } from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  createReadStream,
  createWriteStream,
  fstatSync,
  openSync,
  readSync,
} from "node:fs";
import { dirname, resolve } from "node:path";
import { Transform } from "node:stream";
import { pipeline } from "node:stream/promises";

import {
  AbsoluteDeadline,
  assertOutputParentIsSafe,
  closeStableRegularFile,
  downloadResponseToTemporary,
  fetchWithDeadline,
  nextBoundedByteCount,
  openStableRegularFile,
  publishExclusiveTemporaryFile,
  readBoundedResponseText,
  removeTemporary,
  temporaryPath,
  verifyRegularFileContent,
} from "./bounded-network.js";
import { loadVersionedFile } from "./schema.js";

export const K3S_NETWORK_DEADLINE_MS = 120_000;
export const MAX_K3S_CHECKSUM_BYTES = 64 * 1024;
export const MAX_K3S_PINNED_BINARY_BYTES = 512 * 1024 * 1024;

export interface PinnedK3sBinary {
  target: "x86_64-unknown-linux-gnu";
  assetUrl: string;
  sha256: string;
  checksumUrl: string;
  maxBytes: number;
}

function asError(error: unknown): Error {
  return error instanceof Error ? error : new Error(String(error));
}

function requiredMaxBytes(pin: PinnedK3sBinary): number {
  if (!Number.isSafeInteger(pin.maxBytes) || pin.maxBytes < 1 || pin.maxBytes > MAX_K3S_PINNED_BINARY_BYTES) {
    throw new Error(`pinned k3s maxBytes must be a positive safe integer no larger than ${MAX_K3S_PINNED_BINARY_BYTES}`);
  }
  return pin.maxBytes;
}

interface StableLocalFileMetadata {
  dev: bigint;
  ino: bigint;
  size: bigint;
  mtimeNs: bigint;
  ctimeNs: bigint;
  nlink: bigint;
}

interface StableLocalFile {
  path: string;
  descriptor: number;
  metadata: StableLocalFileMetadata;
}

function stableLocalFileMetadata(stats: { dev: bigint; ino: bigint; size: bigint; mtimeNs: bigint; ctimeNs: bigint; nlink: bigint }): StableLocalFileMetadata {
  return {
    dev: stats.dev,
    ino: stats.ino,
    size: stats.size,
    mtimeNs: stats.mtimeNs,
    ctimeNs: stats.ctimeNs,
    nlink: stats.nlink,
  };
}

function openStableLocalFile(path: string, maxBytes: number, label: string): StableLocalFile {
  const source = resolve(path);
  let descriptor: number;
  try {
    descriptor = openSync(source, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ELOOP") throw new Error(`${label} must be a regular non-symlink file`);
    throw error;
  }
  try {
    const stats = fstatSync(descriptor, { bigint: true });
    if (!stats.isFile()) throw new Error(`${label} must be a regular file`);
    const metadata = stableLocalFileMetadata(stats);
    if (metadata.nlink !== 1n) throw new Error(`${label} must have exactly one hard link`);
    if (metadata.size > BigInt(maxBytes)) throw new Error(`${label} exceeds its ${maxBytes}-byte maxBytes policy`);
    return { path: source, descriptor, metadata };
  } catch (error) {
    closeSync(descriptor);
    throw error;
  }
}

function assertStableLocalFileMetadata(expected: StableLocalFileMetadata, observed: StableLocalFileMetadata, label: string): void {
  const fields = ["dev", "ino", "size", "mtimeNs", "ctimeNs", "nlink"] as const;
  if (fields.some((field) => expected[field] !== observed[field])) throw new Error(`${label} metadata changed while it was being verified`);
}

async function consumeStableLocalFile<T>(
  path: string,
  maxBytes: number,
  label: string,
  consume: (source: StableLocalFile) => T | Promise<T>,
): Promise<T> {
  const source = openStableLocalFile(path, maxBytes, label);
  let result: T | undefined;
  let operationError: unknown;
  try {
    result = await consume(source);
  } catch (error) {
    operationError = error;
  }
  let driftError: unknown;
  try {
    const after = fstatSync(source.descriptor, { bigint: true });
    if (!after.isFile()) throw new Error(`${label} opened descriptor stopped being a regular file`);
    assertStableLocalFileMetadata(source.metadata, stableLocalFileMetadata(after), label);
  } catch (error) {
    driftError = error;
  } finally {
    closeSync(source.descriptor);
  }
  if (driftError !== undefined) throw driftError;
  if (operationError !== undefined) throw operationError;
  return result!;
}

async function readBoundedChecksumResponse(response: Response, deadline: AbsoluteDeadline): Promise<string> {
  return readBoundedResponseText(response, MAX_K3S_CHECKSUM_BYTES, deadline, "k3s checksum response");
}

function assertSuccessfulResponse(response: Response, label: string): void {
  if (!response.ok) throw new Error(`${label} failed with HTTP ${response.status}`);
}

export function loadPinnedK3sBinary(platformPath: string): PinnedK3sBinary {
  const platform = loadVersionedFile(platformPath, "chaos.platform-dependencies/v1");
  const k3s = platform.k3s as { binary: PinnedK3sBinary };
  return k3s.binary;
}

export function verifyOfficialK3sChecksumRecord(record: string, pin: PinnedK3sBinary): void {
  const matches = record
    .split(/\r?\n/)
    .map((line) => /^([a-f0-9]{64})\s+\*?(\S+)$/.exec(line))
    .filter((match): match is RegExpExecArray => match !== null && match[2] === "k3s");
  if (matches.length !== 1) throw new Error("official checksum record must contain exactly one k3s entry");
  if (matches[0]![1] !== pin.sha256) throw new Error("official checksum record disagrees with pinned k3s SHA-256");
}

export async function verifyAndPublishK3sBinary(
  sourcePath: string,
  outputPath: string,
  pin: PinnedK3sBinary,
  officialChecksumRecord: string,
): Promise<void> {
  const maxBytes = requiredMaxBytes(pin);
  verifyOfficialK3sChecksumRecord(officialChecksumRecord, pin);
  const output = assertOutputParentIsSafe(outputPath, "k3s output");
  const temporary = temporaryPath(output, "k3s-verified");
  try {
    const observed = await consumeStableLocalFile(sourcePath, maxBytes, "k3s source", async (source) => {
      const hash = createHash("sha256");
      let copiedBytes = 0;
      const hashingStream = new Transform({
        transform(chunk: Buffer, _encoding, callback) {
          try {
            copiedBytes = nextBoundedByteCount(copiedBytes, chunk, maxBytes, "k3s source");
            hash.update(chunk);
            callback(null, chunk);
          } catch (error) {
            callback(asError(error));
          }
        },
      });
      // Supplying the descriptor makes createReadStream read the checked file without reopening its path.
      await pipeline(
        createReadStream(source.path, { fd: source.descriptor, autoClose: false }),
        hashingStream,
        createWriteStream(temporary, { flags: "wx", mode: 0o700 }),
      );
      return hash.digest("hex");
    });
    if (observed !== pin.sha256) throw new Error(`k3s binary SHA-256 mismatch: expected ${pin.sha256}, observed ${observed}`);
    const verifiedTemporary = openStableRegularFile(temporary, "k3s verified temporary binary");
    try {
      const size = Number(verifiedTemporary.identity.size);
      verifyRegularFileContent(temporary, { identity: verifiedTemporary.identity, size, sha256: pin.sha256, mode: 0o700 }, "k3s verified temporary binary");
      publishExclusiveTemporaryFile(temporary, output, 0o700, { identity: verifiedTemporary.identity, size, sha256: pin.sha256, mode: 0o700 });
    } finally {
      closeStableRegularFile(verifiedTemporary);
    }
  } finally {
    removeTemporary(temporary);
  }
}

export async function downloadAndVerifyAndPublishK3sBinary(
  outputPath: string,
  pin: PinnedK3sBinary,
): Promise<void> {
  const maxBytes = requiredMaxBytes(pin);
  const deadline = new AbsoluteDeadline("k3s network acquisition", K3S_NETWORK_DEADLINE_MS);
  const output = assertOutputParentIsSafe(outputPath, "k3s output");
  const temporary = temporaryPath(output, "k3s-download");
  const fetcher = (url: string, init: RequestInit) => fetch(url, init);
  const bodyTasks: Promise<unknown>[] = [];
  try {
    const [binaryResponse, checksumResponse] = await Promise.all([
      fetchWithDeadline(fetcher, pin.assetUrl, deadline).then((response) => {
        assertSuccessfulResponse(response, "k3s download");
        return response;
      }),
      fetchWithDeadline(fetcher, pin.checksumUrl, deadline).then((response) => {
        assertSuccessfulResponse(response, "k3s checksum download");
        return response;
      }),
    ]);

    const binaryDownload = downloadResponseToTemporary(binaryResponse, temporary, maxBytes, deadline, "k3s binary response");
    const checksumRecord = readBoundedChecksumResponse(checksumResponse, deadline);
    bodyTasks.push(binaryDownload, checksumRecord);
    const [, officialChecksumRecord] = await Promise.all([binaryDownload, checksumRecord]);
    await verifyAndPublishK3sBinary(temporary, output, pin, officialChecksumRecord);
  } catch (error) {
    deadline.abort(asError(error));
    await Promise.allSettled(bodyTasks);
    throw error;
  } finally {
    deadline.close();
    removeTemporary(temporary);
  }
}

export async function readChecksumRecord(path: string): Promise<string> {
  return consumeStableLocalFile(path, MAX_K3S_CHECKSUM_BYTES, "k3s checksum source", (source) => {
    const expectedSize = Number(source.metadata.size);
    const chunk = Buffer.allocUnsafe(Math.max(1, Math.min(64 * 1024, expectedSize)));
    const chunks: Buffer[] = [];
    let total = 0;
    while (total < expectedSize) {
      const read = readSync(source.descriptor, chunk, 0, Math.min(chunk.byteLength, expectedSize - total), null);
      if (read === 0) throw new Error("k3s checksum source has a short read");
      total = nextBoundedByteCount(total, chunk.subarray(0, read), MAX_K3S_CHECKSUM_BYTES, "k3s checksum source");
      chunks.push(Buffer.from(chunk.subarray(0, read)));
    }
    return Buffer.concat(chunks, total).toString("utf8");
  });
}
