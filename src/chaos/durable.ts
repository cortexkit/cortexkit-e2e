import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  existsSync,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  readSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import type { BigIntStats } from "node:fs";
import { dirname, join } from "node:path";

import { dlopen, FFIType, read, type Pointer } from "bun:ffi";

export type JsonRecord = Record<string, unknown>;

export interface JournalRecord extends JsonRecord {
  readonly seq: number;
  readonly at: string;
  readonly kind: string;
}

export interface JournalFileIdentity {
  /** Canonical unsigned decimal device identifier from fstat(2). */
  readonly device: string;
  /** Canonical unsigned decimal inode identifier from fstat(2). */
  readonly inode: string;
}

export interface DurableJournalPosition {
  readonly fileIdentity: JournalFileIdentity;
  readonly sequence: number;
  /** Inclusive byte offset of the committed frame. */
  readonly startOffset: number;
  /** Exclusive byte offset immediately after the committed frame. */
  readonly endOffset: number;
  /** SHA-256 of the exact framed bytes, including the trailing newline. */
  readonly frameDigest: string;
  /** Integrity-chain digest committed inside the frame. */
  readonly headDigest: string;
  readonly framedLength: number;
}

export interface DurableJournalAppendResult {
  readonly record: JournalRecord;
  readonly position: DurableJournalPosition;
}

export interface DurableJournalEntry {
  readonly record: JournalRecord;
  readonly position: DurableJournalPosition;
  /** True for the current v1 integrity frame; false for a record imported from the older unframed format. */
  readonly integrityFramed: boolean;
}

const fsyncConfirmedAppendResults = new WeakSet<object>();

export function assertFsyncConfirmedDurableAppendResult(result: DurableJournalAppendResult): DurableJournalAppendResult {
  if (result === null || typeof result !== "object" || !fsyncConfirmedAppendResults.has(result)) throw new Error("durable append result is not an issued fsync-confirmed result");
  return result;
}

/** Reviewed hard limits keep corrupt or hostile journals from exhausting the harness. */
export const MAX_DURABLE_JOURNAL_BYTES = 64 * 1024 * 1024;
export const MAX_DURABLE_RECORD_BYTES = 1024 * 1024;

const FRAME_KEY = "_journal";
const FORMAT_KEY = "_journalFormat";
const FRAME_VERSION = 1;
const GENESIS_HASH = "0".repeat(64);
const LOCK_EX = 2;
const LOCK_NB = 4;
const EINTR = 4;
const F_GETFD = 1;
const FD_CLOEXEC = 1;

export interface DurableJournalDecodeOptions {
  maxJournalBytes?: number;
  maxRecordBytes?: number;
}

export type DurableJournalOptions = DurableJournalDecodeOptions;

interface JournalFrame {
  version: number;
  previous: string;
  checksum: string;
}

interface DecodedFramePosition extends Omit<DurableJournalPosition, "fileIdentity"> {}

interface ReadResult {
  records: JournalRecord[];
  framePositions: DecodedFramePosition[];
  frameFormats: boolean[];
  headHash: string;
  size: number;
}

interface OpenReadResult extends ReadResult {
  metadata: BigIntStats;
}

interface StableJournalBytes {
  bytes: Buffer;
  metadata: BigIntStats;
}

interface PosixLocking {
  flock(fd: number, operation: number): number;
  fcntl(fd: number, command: number): number;
  errno(): number;
}

export class DurableJournalCorruptionError extends Error {
  readonly journalPath: string;
  readonly recordNumber?: number;

  constructor(path: string, reason: string, recordNumber?: number, options?: ErrorOptions) {
    super(
      `corrupt durable journal${recordNumber === undefined ? "" : ` record ${recordNumber}`}: ${path}: ${reason}`,
      options,
    );
    this.name = "DurableJournalCorruptionError";
    this.journalPath = path;
    this.recordNumber = recordNumber;
  }
}

export class DurableJournalOwnershipError extends Error {
  readonly journalPath: string;

  constructor(path: string) {
    super(`durable journal already has an active writer: ${path}`);
    this.name = "DurableJournalOwnershipError";
    this.journalPath = path;
  }
}

function positiveLimit(value: number | undefined, fallback: number, label: string): number {
  const selected = value ?? fallback;
  if (!Number.isSafeInteger(selected) || selected <= 0) throw new Error(`${label} must be a positive safe integer`);
  return selected;
}

function validateJournalOptions(options: DurableJournalOptions): void {
  const unexpected = Object.keys(options).filter((key) => key !== "maxJournalBytes" && key !== "maxRecordBytes");
  if (unexpected.length > 0) throw new Error(`unsupported DurableJournal option: ${unexpected.join(", ")}`);
}

function writeAll(fd: number, bytes: Uint8Array): void {
  let offset = 0;
  while (offset < bytes.byteLength) {
    const written = writeSync(fd, bytes, offset, bytes.byteLength - offset);
    if (!Number.isSafeInteger(written) || written <= 0 || written > bytes.byteLength - offset) {
      throw new Error("durable write made invalid progress");
    }
    offset += written;
  }
}

function readExact(fd: number, length: number, position: number): Buffer {
  const bytes = Buffer.alloc(length);
  let offset = 0;
  while (offset < length) {
    const count = readSync(fd, bytes, offset, length - offset, position + offset);
    if (count <= 0) throw new Error("durable read did not return the expected committed bytes");
    offset += count;
  }
  return bytes;
}

function syncDirectory(path: string): void {
  const fd = openSync(path, "r");
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === "string" || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("canonical JSON rejects non-finite numbers");
    return JSON.stringify(value);
  }
  if (value === undefined || typeof value === "bigint" || typeof value === "function" || typeof value === "symbol") {
    throw new Error(`canonical JSON rejects ${typeof value}`);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;

  const object = value as Record<string, unknown>;
  return `{${Object.keys(object)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(object[key])}`)
    .join(",")}}`;
}

export function sha256(value: string | Uint8Array): string {
  return createHash("sha256").update(value).digest("hex");
}

export function fileSha256(path: string): string {
  return sha256(readFileSync(path));
}

function immutableMode(metadata: BigIntStats): number {
  return Number(metadata.mode & 0o777n);
}

function assertImmutableMetadata(path: string, metadata: BigIntStats, expectedLinks: bigint): void {
  const uid = typeof process.geteuid === "function" ? BigInt(process.geteuid()) : -1n;
  if (!metadata.isFile() || metadata.isSymbolicLink() || metadata.uid !== uid || immutableMode(metadata) !== 0o600 || metadata.nlink !== expectedLinks) {
    throw new Error(`immutable durable file has unsafe owner, mode, type, or link count: ${path}`);
  }
}

function immutableMetadataEqual(left: BigIntStats, right: BigIntStats): boolean {
  return left.dev === right.dev && left.ino === right.ino && left.mode === right.mode && left.uid === right.uid && left.gid === right.gid && left.nlink === right.nlink && left.size === right.size && left.mtimeNs === right.mtimeNs && left.ctimeNs === right.ctimeNs;
}

interface StableImmutableBytes {
  readonly bytes: Uint8Array;
  readonly metadata: BigIntStats;
}

function readStableImmutableBytes(path: string, expectedLinks: bigint, maximumBytes = Number.MAX_SAFE_INTEGER): StableImmutableBytes {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const before = fstatSync(fd, { bigint: true });
    assertImmutableMetadata(path, before, expectedLinks);
    if (before.size > BigInt(maximumBytes)) throw new Error(`immutable durable file is too large to inspect: ${path}`);
    const bytes = readExact(fd, Number(before.size), 0);
    const after = fstatSync(fd, { bigint: true });
    assertImmutableMetadata(path, after, expectedLinks);
    const pathMetadata = lstatSync(path, { bigint: true });
    if (!immutableMetadataEqual(before, after) || !immutableMetadataEqual(after, pathMetadata)) throw new Error(`immutable durable file changed while inspected: ${path}`);
    return { bytes: Uint8Array.from(bytes), metadata: after };
  } finally {
    closeSync(fd);
  }
}

function readImmutableBytes(path: string): Uint8Array {
  return readStableImmutableBytes(path, 1n).bytes;
}

/** Atomically publish bytes without replacing an existing path; exact existing bytes are idempotent. */
export function publishDurableBytesNoReplace(path: string, bytes: Uint8Array): "published" | "existing" {
  const exactBytes = Uint8Array.from(bytes);
  const parent = dirname(path);
  const temporary = join(parent, `.${process.pid}-${randomBytes(16).toString("hex")}.tmp`);
  const fd = openSync(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  let temporaryMetadata: BigIntStats;
  try {
    writeAll(fd, exactBytes);
    fsyncSync(fd);
    const descriptorMetadata = fstatSync(fd, { bigint: true });
    assertImmutableMetadata(temporary, descriptorMetadata, 1n);
    if (descriptorMetadata.size !== BigInt(exactBytes.byteLength)) throw new Error(`immutable durable file changed before publication: ${path}`);
    const pathMetadata = lstatSync(temporary, { bigint: true });
    if (!immutableMetadataEqual(descriptorMetadata, pathMetadata)) throw new Error(`immutable durable temporary path changed before publication: ${path}`);
    temporaryMetadata = descriptorMetadata;
  } catch (error) {
    try { unlinkSync(temporary); } catch { /* preserve the persistence error */ }
    throw error;
  } finally {
    closeSync(fd);
  }

  try {
    const beforeLink = lstatSync(temporary, { bigint: true });
    if (!immutableMetadataEqual(temporaryMetadata, beforeLink)) throw new Error(`immutable durable temporary path changed before linking: ${path}`);
    linkSync(temporary, path);
    const linkedTemporary = lstatSync(temporary, { bigint: true });
    const linkedTarget = lstatSync(path, { bigint: true });
    assertImmutableMetadata(temporary, linkedTemporary, 2n);
    if (!immutableMetadataEqual(linkedTemporary, linkedTarget) || linkedTemporary.dev !== temporaryMetadata.dev || linkedTemporary.ino !== temporaryMetadata.ino) {
      throw new Error(`immutable durable target changed during no-replace publication: ${path}`);
    }
  } catch (error) {
    const code = typeof error === "object" && error !== null && "code" in error && typeof error.code === "string" ? error.code : undefined;
    if (code === "EEXIST") {
      try { unlinkSync(temporary); } finally { syncDirectory(parent); }
      const existing = readImmutableBytes(path);
      if (!Buffer.from(existing).equals(exactBytes)) throw new Error(`immutable durable target contains different bytes: ${path}`);
      return "existing";
    }
    if (existsSync(path)) {
      try {
        const targetMetadata = lstatSync(path, { bigint: true });
        if (targetMetadata.dev === temporaryMetadata.dev && targetMetadata.ino === temporaryMetadata.ino) unlinkSync(path);
      } catch { /* preserve the publication error */ }
    }
    try { unlinkSync(temporary); } catch { /* preserve the publication error */ }
    try { syncDirectory(parent); } catch { /* preserve the publication error */ }
    throw error;
  }

  try {
    unlinkSync(temporary);
    syncDirectory(parent);
    const persisted = readImmutableBytes(path);
    if (!Buffer.from(persisted).equals(exactBytes)) throw new Error(`published immutable durable bytes differ: ${path}`);
    return "published";
  } catch (error) {
    if (existsSync(path)) {
      try {
        const targetMetadata = lstatSync(path, { bigint: true });
        if (targetMetadata.dev === temporaryMetadata.dev && targetMetadata.ino === temporaryMetadata.ino) unlinkSync(path);
      } catch { /* preserve the publication verification error */ }
    }
    if (existsSync(temporary)) {
      try { unlinkSync(temporary); } catch { /* preserve the publication verification error */ }
    }
    try { syncDirectory(parent); } catch { /* preserve the publication verification error */ }
    throw error;
  }
}

export interface DurableSha256JsonOrphanOptions {
  readonly digestPrefix: string;
  readonly maximumBytes: number;
  readonly validateBytes: (bytes: Uint8Array, digest: string) => void;
}

export interface DurableSha256JsonOrphanInspection {
  readonly disposition: "discard-uncommitted-temp" | "discard-stale-exact-temp" | "unlink-linked-temp";
  readonly temporaryName: string;
  readonly targetName: string;
  readonly digest: string;
  readonly temporaryFileIdentity: JournalFileIdentity;
  readonly targetFileIdentity: JournalFileIdentity | null;
}

function lstatIfPresent(path: string): BigIntStats | undefined {
  try {
    return lstatSync(path, { bigint: true });
  } catch (error) {
    const code = typeof error === "object" && error !== null && "code" in error && typeof error.code === "string" ? error.code : undefined;
    if (code === "ENOENT") return undefined;
    throw error;
  }
}

function assertCurrentImmutableMetadata(path: string, expected: BigIntStats): void {
  const current = lstatSync(path, { bigint: true });
  if (!immutableMetadataEqual(expected, current)) throw new Error(`immutable durable orphan changed during inspection: ${path}`);
}

/** Inspect canonical no-replace publisher remnants without mutating the shard. */
export function inspectDurableSha256JsonOrphans(
  directory: string,
  options: DurableSha256JsonOrphanOptions,
): readonly DurableSha256JsonOrphanInspection[] {
  if (!/^[a-f0-9]{2}$/.test(options.digestPrefix)) throw new Error("durable orphan digest prefix must be two lowercase hex characters");
  if (!Number.isSafeInteger(options.maximumBytes) || options.maximumBytes <= 0) throw new Error("durable orphan byte limit must be a positive safe integer");
  const inspections: DurableSha256JsonOrphanInspection[] = [];
  for (const name of readdirSync(directory).sort()) {
    if (!/^\.[1-9][0-9]*-[a-f0-9]{32}\.tmp$/.test(name)) continue;
    const temporary = join(directory, name);
    const initial = lstatSync(temporary, { bigint: true });
    if (initial.nlink !== 1n && initial.nlink !== 2n) throw new Error(`immutable durable orphan has an unexpected hardlink count: ${temporary}`);
    const temp = readStableImmutableBytes(temporary, initial.nlink, options.maximumBytes);
    const digest = sha256(temp.bytes);
    if (!digest.startsWith(options.digestPrefix)) throw new Error(`immutable durable orphan digest does not match its shard: ${temporary}`);
    options.validateBytes(Uint8Array.from(temp.bytes), digest);
    const targetName = `${digest}.json`;
    const target = join(directory, targetName);
    const targetMetadata = lstatIfPresent(target);
    const temporaryFileIdentity = Object.freeze({ device: temp.metadata.dev.toString(), inode: temp.metadata.ino.toString() });

    if (temp.metadata.nlink === 1n) {
      if (targetMetadata === undefined) {
        assertCurrentImmutableMetadata(temporary, temp.metadata);
        if (lstatIfPresent(target) !== undefined) throw new Error(`immutable durable orphan target appeared during inspection: ${target}`);
        inspections.push(Object.freeze({
          disposition: "discard-uncommitted-temp",
          temporaryName: name,
          targetName,
          digest,
          temporaryFileIdentity,
          targetFileIdentity: null,
        }));
        continue;
      }
      const stableTarget = readStableImmutableBytes(target, 1n, options.maximumBytes);
      if (stableTarget.metadata.dev === temp.metadata.dev && stableTarget.metadata.ino === temp.metadata.ino) {
        throw new Error(`single-link immutable durable orphan aliases its target: ${temporary}`);
      }
      if (!Buffer.from(stableTarget.bytes).equals(temp.bytes) || sha256(stableTarget.bytes) !== digest) {
        throw new Error(`immutable durable orphan conflicts with its content-addressed target: ${temporary}`);
      }
      options.validateBytes(Uint8Array.from(stableTarget.bytes), digest);
      assertCurrentImmutableMetadata(temporary, temp.metadata);
      assertCurrentImmutableMetadata(target, stableTarget.metadata);
      inspections.push(Object.freeze({
        disposition: "discard-stale-exact-temp",
        temporaryName: name,
        targetName,
        digest,
        temporaryFileIdentity,
        targetFileIdentity: Object.freeze({ device: stableTarget.metadata.dev.toString(), inode: stableTarget.metadata.ino.toString() }),
      }));
      continue;
    }

    if (targetMetadata === undefined) throw new Error(`linked immutable durable orphan has no content-addressed target: ${temporary}`);
    const linkedTarget = readStableImmutableBytes(target, 2n, options.maximumBytes);
    if (linkedTarget.metadata.dev !== temp.metadata.dev || linkedTarget.metadata.ino !== temp.metadata.ino) {
      throw new Error(`linked immutable durable orphan does not share its target inode: ${temporary}`);
    }
    if (!Buffer.from(linkedTarget.bytes).equals(temp.bytes) || sha256(linkedTarget.bytes) !== digest) {
      throw new Error(`linked immutable durable orphan bytes differ from its target: ${temporary}`);
    }
    options.validateBytes(Uint8Array.from(linkedTarget.bytes), digest);
    assertCurrentImmutableMetadata(temporary, temp.metadata);
    assertCurrentImmutableMetadata(target, linkedTarget.metadata);
    inspections.push(Object.freeze({
      disposition: "unlink-linked-temp",
      temporaryName: name,
      targetName,
      digest,
      temporaryFileIdentity,
      targetFileIdentity: Object.freeze({ device: linkedTarget.metadata.dev.toString(), inode: linkedTarget.metadata.ino.toString() }),
    }));
  }
  return Object.freeze(inspections);
}

/** Create an immutable byte file, syncing both contents and the parent entry. */
export function writeDurableBytes(path: string, bytes: Uint8Array): void {
  mkdirSync(dirname(path), { recursive: true });
  if (publishDurableBytesNoReplace(path, bytes) === "existing") throw new Error(`refusing to replace immutable evidence file: ${path}`);
}

/** Create an immutable JSON file with the same durable publication contract. */
export function writeDurableJson(path: string, value: unknown): void {
  writeDurableBytes(path, Buffer.from(`${JSON.stringify(value, null, 2)}\n`));
}

let locking: PosixLocking | undefined;

function unsupportedPlatform(): Error {
  return new Error(`DurableJournal requires POSIX flock ownership on Linux or macOS, got ${process.platform}`);
}

function linuxLocking(): PosixLocking {
  const libraries = process.arch === "arm64"
    ? ["libc.so.6", "libc.musl-aarch64.so.1"]
    : ["libc.so.6", "libc.musl-x86_64.so.1"];
  let failure: unknown;
  for (const library of libraries) {
    try {
      const handle = dlopen(library, {
        flock: { args: [FFIType.i32, FFIType.i32], returns: FFIType.i32 },
        fcntl: { args: [FFIType.i32, FFIType.i32], returns: FFIType.i32 },
        __errno_location: { args: [], returns: FFIType.ptr },
      });
      return {
        flock: (fd, operation) => handle.symbols.flock(fd, operation),
        fcntl: (fd, command) => handle.symbols.fcntl(fd, command),
        errno: () => read.i32(handle.symbols.__errno_location() as Pointer, 0),
      };
    } catch (error) {
      failure = error;
    }
  }
  throw new Error("DurableJournal could not load Linux libc flock(2)", { cause: failure });
}

function darwinLocking(): PosixLocking {
  try {
    const handle = dlopen("/usr/lib/libSystem.B.dylib", {
      flock: { args: [FFIType.i32, FFIType.i32], returns: FFIType.i32 },
      fcntl: { args: [FFIType.i32, FFIType.i32], returns: FFIType.i32 },
      __error: { args: [], returns: FFIType.ptr },
    });
    return {
      flock: (fd, operation) => handle.symbols.flock(fd, operation),
      fcntl: (fd, command) => handle.symbols.fcntl(fd, command),
      errno: () => read.i32(handle.symbols.__error() as Pointer, 0),
    };
  } catch (error) {
    throw new Error("DurableJournal could not load macOS flock(2)", { cause: error });
  }
}

function posixLocking(): PosixLocking {
  if (locking !== undefined) return locking;
  if (process.platform === "linux") locking = linuxLocking();
  else if (process.platform === "darwin") locking = darwinLocking();
  else throw unsupportedPlatform();
  return locking;
}

function closeOnExecFlag(): number {
  if (process.platform === "linux") return 0x8_0000;
  if (process.platform === "darwin") return 0x100_0000;
  throw unsupportedPlatform();
}

function requireCloseOnExec(fd: number, path: string): void {
  const kernel = posixLocking();
  for (;;) {
    const flags = kernel.fcntl(fd, F_GETFD);
    if (flags >= 0) {
      if ((flags & FD_CLOEXEC) === 0) {
        throw new Error(`durable journal descriptor is missing FD_CLOEXEC: ${path}`);
      }
      return;
    }
    const errno = kernel.errno();
    if (errno === EINTR) continue;
    throw new Error(`fcntl(F_GETFD) failed for durable journal ${path} with errno ${errno}`);
  }
}

function acquireKernelOwnership(fd: number, path: string): void {
  const kernel = posixLocking();
  for (;;) {
    if (kernel.flock(fd, LOCK_EX | LOCK_NB) === 0) return;
    const errno = kernel.errno();
    if (errno === EINTR) continue;
    const busy = process.platform === "linux" ? errno === 11 : errno === 35;
    if (busy) throw new DurableJournalOwnershipError(path);
    throw new Error(`flock(LOCK_EX | LOCK_NB) failed for durable journal ${path} with errno ${errno}`);
  }
}

function deepFreezeJson<T>(value: T): T {
  if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) deepFreezeJson(child);
    Object.freeze(value);
  }
  return value;
}

function corruption(path: string, reason: string, recordNumber?: number, cause?: unknown): DurableJournalCorruptionError {
  return new DurableJournalCorruptionError(
    path,
    reason,
    recordNumber,
    cause === undefined ? undefined : { cause },
  );
}

function legacyHead(previous: string, rawLine: Uint8Array): string {
  return sha256(Buffer.concat([Buffer.from("durable-journal-legacy-v1\0"), Buffer.from(previous), Buffer.from("\0"), rawLine]));
}

function framedChecksum(previous: string, payload: Uint8Array): string {
  return sha256(Buffer.concat([Buffer.from("durable-journal-frame-v1\0"), Buffer.from(previous), Buffer.from("\0"), payload]));
}

function isCanonicalTimestamp(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const milliseconds = Date.parse(value);
  if (!Number.isFinite(milliseconds)) return false;
  try {
    return new Date(milliseconds).toISOString() === value;
  } catch {
    return false;
  }
}

function parseRecordLine(path: string, rawLine: Buffer, index: number, expectedPrevious: string): {
  record: JournalRecord;
  headHash: string;
  framed: boolean;
} {
  let line: string;
  let parsed: unknown;
  try {
    line = new TextDecoder("utf-8", { fatal: true }).decode(rawLine);
    parsed = JSON.parse(line) as unknown;
  } catch (error) {
    throw corruption(path, "record is not strict UTF-8 JSON", index, error);
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw corruption(path, "record must be a JSON object", index);
  }

  const object = parsed as Record<string, unknown>;
  const frameValue = object[FRAME_KEY];
  const formatValue = object[FORMAT_KEY];
  let headHash = expectedPrevious;
  let framed = false;
  if (frameValue === undefined && formatValue === FRAME_VERSION) {
    throw corruption(path, "integrity frame is missing", index);
  }
  if (frameValue !== undefined) {
    framed = true;
    if (frameValue === null || typeof frameValue !== "object" || Array.isArray(frameValue)) {
      throw corruption(path, "invalid integrity frame", index);
    }
    const frame = frameValue as unknown as JournalFrame;
    if (
      Object.keys(frameValue as object).sort().join(",") !== "checksum,previous,version" ||
      frame.version !== FRAME_VERSION ||
      formatValue !== FRAME_VERSION ||
      typeof frame.previous !== "string" ||
      !/^[a-f0-9]{64}$/.test(frame.previous) ||
      typeof frame.checksum !== "string" ||
      !/^[a-f0-9]{64}$/.test(frame.checksum)
    ) {
      throw corruption(path, "invalid integrity frame", index);
    }
    if (frame.previous !== expectedPrevious) throw corruption(path, "hash-chain predecessor mismatch", index);

    const delimiter = `,${JSON.stringify(FRAME_KEY)}:`;
    const frameOffset = line.lastIndexOf(delimiter);
    if (frameOffset < 1 || !line.endsWith(`}`)) throw corruption(path, "integrity frame is not the final field", index);
    const payloadText = `${line.slice(0, frameOffset)}}`;
    const { [FRAME_KEY]: _frame, ...payloadObject } = object;
    if (JSON.stringify(payloadObject) !== payloadText) throw corruption(path, "record encoding is not canonical", index);
    if (framedChecksum(frame.previous, Buffer.from(payloadText)) !== frame.checksum) {
      throw corruption(path, "checksum mismatch", index);
    }
    const { [FORMAT_KEY]: _format, ...recordObject } = payloadObject;
    headHash = frame.checksum;
    parsed = recordObject;
  } else {
    if (JSON.stringify(object) !== line) throw corruption(path, "legacy record encoding is not canonical", index);
    headHash = legacyHead(expectedPrevious, rawLine);
  }

  const record = parsed as JournalRecord;
  if (
    record.seq !== index ||
    !Number.isSafeInteger(record.seq) ||
    !isCanonicalTimestamp(record.at) ||
    typeof record.kind !== "string" ||
    record.kind.length === 0
  ) {
    throw corruption(path, "invalid or duplicate/gapped sequence, timestamp, or kind", index);
  }
  return { record, headHash, framed };
}

function decodeJournalBytes(
  bytes: Uint8Array,
  label: string,
  options: DurableJournalDecodeOptions = {},
): ReadResult {
  const maxJournalBytes = positiveLimit(options.maxJournalBytes, MAX_DURABLE_JOURNAL_BYTES, "maxJournalBytes");
  const maxRecordBytes = positiveLimit(options.maxRecordBytes, MAX_DURABLE_RECORD_BYTES, "maxRecordBytes");
  if (bytes.byteLength > maxJournalBytes) throw corruption(label, `journal exceeds ${maxJournalBytes} bytes`);
  if (bytes.byteLength === 0) return { records: [], framePositions: [], frameFormats: [], headHash: GENESIS_HASH, size: 0 };

  const buffer = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (buffer.at(-1) !== 0x0a) throw corruption(label, "torn or truncated final record");
  const records: JournalRecord[] = [];
  const framePositions: DecodedFramePosition[] = [];
  const frameFormats: boolean[] = [];
  let lineStart = 0;
  let headHash = GENESIS_HASH;
  let sawFramed = false;
  for (let offset = 0; offset < buffer.byteLength; offset += 1) {
    if (buffer[offset] !== 0x0a) continue;
    const rawLine = buffer.subarray(lineStart, offset);
    const recordNumber = records.length + 1;
    if (rawLine.byteLength === 0) throw corruption(label, "empty record", recordNumber);
    if (rawLine.byteLength > maxRecordBytes) {
      throw corruption(label, `record exceeds ${maxRecordBytes} bytes`, recordNumber);
    }
    const parsed = parseRecordLine(label, rawLine, recordNumber, headHash);
    if (sawFramed && !parsed.framed) throw corruption(label, "legacy record follows integrity-framed data", recordNumber);
    sawFramed ||= parsed.framed;
    headHash = parsed.headHash;
    const endOffset = offset + 1;
    const framedBytes = buffer.subarray(lineStart, endOffset);
    records.push(parsed.record);
    frameFormats.push(parsed.framed);
    framePositions.push(Object.freeze({
      sequence: recordNumber,
      startOffset: lineStart,
      endOffset,
      frameDigest: sha256(framedBytes),
      headDigest: parsed.headHash,
      framedLength: framedBytes.byteLength,
    }));
    lineStart = endOffset;
  }
  return { records, framePositions, frameFormats, headHash, size: buffer.byteLength };
}

/** Decode an exact journal snapshot without trusting external chain state or path metadata. */
export function decodeDurableJournalBytes(
  bytes: Uint8Array,
  label: string,
  options: DurableJournalDecodeOptions = {},
): JournalRecord[] {
  return decodeJournalBytes(bytes, label, options).records;
}

function metadataChanged(before: BigIntStats, after: BigIntStats): boolean {
  return (
    before.dev !== after.dev ||
    before.ino !== after.ino ||
    before.mode !== after.mode ||
    before.nlink !== after.nlink ||
    before.size !== after.size ||
    before.mtimeNs !== after.mtimeNs ||
    before.ctimeNs !== after.ctimeNs
  );
}

function validateJournalMetadata(path: string, metadata: BigIntStats): void {
  if (!metadata.isFile()) throw corruption(path, "journal is not a regular file");
  if (metadata.nlink !== 1n) throw corruption(path, "journal must have exactly one hard link");
}

function assertJournalPathBinding(path: string, expected: BigIntStats): void {
  let current: BigIntStats;
  try {
    current = lstatSync(path, { bigint: true });
  } catch (error) {
    throw corruption(path, "journal path no longer resolves to the opened file", undefined, error);
  }
  validateJournalMetadata(path, current);
  if (current.isSymbolicLink() || metadataChanged(expected, current)) {
    throw corruption(path, "journal path no longer resolves to the opened file");
  }
}

function readStableJournalBytes(
  fd: number,
  path: string,
  options: DurableJournalDecodeOptions,
): StableJournalBytes {
  const maxJournalBytes = positiveLimit(options.maxJournalBytes, MAX_DURABLE_JOURNAL_BYTES, "maxJournalBytes");
  const before = fstatSync(fd, { bigint: true });
  validateJournalMetadata(path, before);
  if (before.size > BigInt(maxJournalBytes)) throw corruption(path, `journal exceeds ${maxJournalBytes} bytes`);

  const bytes = Buffer.alloc(Number(before.size));
  let offset = 0;
  while (offset < bytes.byteLength) {
    const count = readSync(fd, bytes, offset, bytes.byteLength - offset, offset);
    if (count === 0) throw corruption(path, "journal changed while being read");
    offset += count;
  }
  const after = fstatSync(fd, { bigint: true });
  validateJournalMetadata(path, after);
  if (metadataChanged(before, after)) throw corruption(path, "journal changed while being read");
  return { bytes, metadata: after };
}

function readJournalFromFd(
  fd: number,
  path: string,
  options: DurableJournalDecodeOptions = {},
): OpenReadResult {
  const stable = readStableJournalBytes(fd, path, options);
  const decoded = decodeJournalBytes(stable.bytes, path, options);
  return { ...decoded, metadata: stable.metadata };
}

function openJournalForAppend(path: string): number {
  const flags =
    constants.O_RDWR |
    constants.O_APPEND |
    constants.O_CREAT |
    constants.O_NOFOLLOW |
    closeOnExecFlag();
  return openSync(path, flags, 0o600);
}

function readJournalPath(path: string, options: DurableJournalDecodeOptions = {}): JournalRecord[] {
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw error;
  }
  try {
    const stable = readStableJournalBytes(fd, path, options);
    return decodeDurableJournalBytes(stable.bytes, path, options);
  } finally {
    closeSync(fd);
  }
}

/** Append-only JSONL with kernel-exclusive ownership and fsync-confirmed append positions. */
export class DurableJournal {
  readonly path: string;
  private readonly fd: number;
  private readonly maxJournalBytes: number;
  private readonly maxRecordBytes: number;
  private nextSeq: number;
  private headHash: string;
  private currentSize: number;
  private currentMetadata: BigIntStats;
  private closed = false;
  private poisonReason: string | undefined;

  constructor(path: string, options: DurableJournalOptions = {}) {
    this.path = path;
    validateJournalOptions(options);
    this.maxJournalBytes = positiveLimit(options.maxJournalBytes, MAX_DURABLE_JOURNAL_BYTES, "maxJournalBytes");
    this.maxRecordBytes = positiveLimit(options.maxRecordBytes, MAX_DURABLE_RECORD_BYTES, "maxRecordBytes");
    closeOnExecFlag();
    mkdirSync(dirname(path), { recursive: true });

    let fd: number | undefined;
    try {
      fd = openJournalForAppend(path);
      requireCloseOnExec(fd, path);
      acquireKernelOwnership(fd, path);
      const result = readJournalFromFd(fd, path, {
        maxJournalBytes: this.maxJournalBytes,
        maxRecordBytes: this.maxRecordBytes,
      });
      assertJournalPathBinding(path, result.metadata);
      fsyncSync(fd);
      const synced = fstatSync(fd, { bigint: true });
      validateJournalMetadata(path, synced);
      if (metadataChanged(result.metadata, synced)) {
        throw corruption(path, "journal metadata changed while initial contents were synced");
      }
      syncDirectory(dirname(path));
      const stable = fstatSync(fd, { bigint: true });
      validateJournalMetadata(path, stable);
      if (metadataChanged(synced, stable)) throw corruption(path, "journal changed while ownership was established");
      assertJournalPathBinding(path, stable);

      this.nextSeq = result.records.length + 1;
      this.headHash = result.headHash;
      this.currentSize = result.size;
      this.currentMetadata = stable;
      this.fd = fd;
    } catch (error) {
      if (fd !== undefined) closeSync(fd);
      throw error;
    }
  }

  append(kind: string, fields: JsonRecord = {}): DurableJournalAppendResult {
    if (this.closed) throw new Error(`journal is closed: ${this.path}`);
    if (this.poisonReason !== undefined) {
      throw new Error(`journal writer is poisoned after ${this.poisonReason}: ${this.path}`);
    }
    if (typeof kind !== "string" || kind.length === 0) throw new Error("journal kind must be a non-empty string");
    if (fields === null || typeof fields !== "object" || Array.isArray(fields)) {
      throw new Error("journal fields must be a JSON object");
    }
    if ("seq" in fields || "at" in fields || "kind" in fields || FRAME_KEY in fields || FORMAT_KEY in fields) {
      throw new Error(`journal fields may not override seq, at, kind, ${FORMAT_KEY}, or ${FRAME_KEY}`);
    }

    let before: BigIntStats;
    try {
      before = fstatSync(this.fd, { bigint: true });
      validateJournalMetadata(this.path, before);
      if (metadataChanged(this.currentMetadata, before) || before.size !== BigInt(this.currentSize)) {
        throw corruption(this.path, "journal identity or metadata changed outside the active writer");
      }
      assertJournalPathBinding(this.path, before);
    } catch (error) {
      this.poisonReason = "journal identity or metadata changed";
      throw error;
    }

    const sequence = this.nextSeq;
    const at = new Date().toISOString();
    const candidate: JsonRecord = { seq: sequence, at, kind, ...fields };
    candidate.seq = sequence;
    candidate.at = at;
    candidate.kind = kind;
    candidate[FORMAT_KEY] = FRAME_VERSION;
    const payload = JSON.stringify(candidate);
    if (payload === undefined) throw new Error("journal record is not JSON serializable");
    const decodedPayload = JSON.parse(payload) as unknown;
    if (decodedPayload === null || typeof decodedPayload !== "object" || Array.isArray(decodedPayload)) {
      throw new Error("journal serialization must produce a JSON object");
    }
    const { [FORMAT_KEY]: format, ...persistedFields } = decodedPayload as Record<string, unknown>;
    if (
      format !== FRAME_VERSION ||
      FRAME_KEY in persistedFields ||
      persistedFields.seq !== sequence ||
      persistedFields.at !== at ||
      persistedFields.kind !== kind
    ) {
      throw new Error("journal serialization changed seq, at, kind, or integrity format");
    }
    const persistedRecord = persistedFields as JournalRecord;
    const checksum = framedChecksum(this.headHash, Buffer.from(payload));
    const frame: JournalFrame = { version: FRAME_VERSION, previous: this.headHash, checksum };
    const line = Buffer.from(`${payload.slice(0, -1)},${JSON.stringify(FRAME_KEY)}:${JSON.stringify(frame)}}\n`);
    if (line.byteLength - 1 > this.maxRecordBytes) {
      throw new Error(`durable journal record exceeds ${this.maxRecordBytes} bytes: ${this.path}`);
    }
    const startOffset = this.currentSize;
    const endOffset = startOffset + line.byteLength;
    if (endOffset > this.maxJournalBytes) {
      throw new Error(`durable journal exceeds ${this.maxJournalBytes} bytes: ${this.path}`);
    }

    const writeBytes = Buffer.from(line);
    let committedMetadata: BigIntStats;
    let committedFrame: Buffer;
    try {
      writeAll(this.fd, writeBytes);
      fsyncSync(this.fd);
      const afterSync = fstatSync(this.fd, { bigint: true });
      validateJournalMetadata(this.path, afterSync);
      if (
        afterSync.dev !== before.dev ||
        afterSync.ino !== before.ino ||
        afterSync.mode !== before.mode ||
        afterSync.nlink !== before.nlink ||
        afterSync.size !== BigInt(endOffset) ||
        afterSync.mtimeNs < before.mtimeNs ||
        afterSync.ctimeNs < before.ctimeNs
      ) {
        throw corruption(this.path, "fsync-confirmed journal metadata does not match the committed frame");
      }
      committedFrame = readExact(this.fd, line.byteLength, startOffset);
      if (!committedFrame.equals(line)) {
        throw corruption(this.path, "fsync-confirmed frame bytes differ from the requested append");
      }
      committedMetadata = fstatSync(this.fd, { bigint: true });
      validateJournalMetadata(this.path, committedMetadata);
      if (metadataChanged(afterSync, committedMetadata)) {
        throw corruption(this.path, "journal metadata did not remain stable after fsync");
      }
      assertJournalPathBinding(this.path, committedMetadata);
    } catch (error) {
      this.poisonReason = "an uncertain persistence outcome";
      throw new Error(`durable journal append persistence became uncertain: ${this.path}`, { cause: error });
    }

    this.nextSeq = sequence + 1;
    this.headHash = checksum;
    this.currentSize = endOffset;
    this.currentMetadata = committedMetadata;

    const record = deepFreezeJson(persistedRecord);
    const fileIdentity = Object.freeze({
      device: committedMetadata.dev.toString(),
      inode: committedMetadata.ino.toString(),
    });
    const position: DurableJournalPosition = Object.freeze({
      fileIdentity,
      sequence,
      startOffset,
      endOffset,
      frameDigest: sha256(committedFrame),
      headDigest: checksum,
      framedLength: line.byteLength,
    });
    const result = Object.freeze({ record, position });
    fsyncConfirmedAppendResults.add(result);
    return result;
  }

  /** Return each record with byte offsets and digests measured from this open journal file. */
  entries(): DurableJournalEntry[] {
    if (this.closed) throw new Error(`journal is closed: ${this.path}`);
    if (this.poisonReason !== undefined) {
      throw new Error(`journal writer is poisoned after ${this.poisonReason}: ${this.path}`);
    }
    try {
      const before = fstatSync(this.fd, { bigint: true });
      validateJournalMetadata(this.path, before);
      if (metadataChanged(this.currentMetadata, before)) {
        throw corruption(this.path, "journal identity or metadata changed outside the active writer");
      }
      assertJournalPathBinding(this.path, before);
      const result = readJournalFromFd(this.fd, this.path, {
        maxJournalBytes: this.maxJournalBytes,
        maxRecordBytes: this.maxRecordBytes,
      });
      if (
        metadataChanged(before, result.metadata) ||
        result.size !== this.currentSize ||
        result.headHash !== this.headHash ||
        result.records.length + 1 !== this.nextSeq ||
        result.framePositions.length !== result.records.length ||
        result.frameFormats.length !== result.records.length
      ) {
        throw corruption(this.path, "journal changed while positioned records were read");
      }
      const fileIdentity = Object.freeze({ device: before.dev.toString(), inode: before.ino.toString() });
      return result.records.map((record, index) => {
        const frame = result.framePositions[index];
        if (frame === undefined) throw corruption(this.path, "journal frame position is missing", index + 1);
        const integrityFramed = result.frameFormats[index];
        if (integrityFramed === undefined) throw corruption(this.path, "journal frame format is missing", index + 1);
        return Object.freeze({ record, position: Object.freeze({ ...frame, fileIdentity }), integrityFramed });
      });
    } catch (error) {
      this.poisonReason = "journal identity or metadata changed";
      throw error;
    }
  }

  /** Return this journal file's device and inode, including when the file is newly created and empty. */
  fileIdentity(): JournalFileIdentity {
    if (this.closed) throw new Error(`journal is closed: ${this.path}`);
    const metadata = fstatSync(this.fd, { bigint: true });
    validateJournalMetadata(this.path, metadata);
    if (metadataChanged(this.currentMetadata, metadata)) throw corruption(this.path, "journal identity changed");
    assertJournalPathBinding(this.path, metadata);
    return Object.freeze({ device: metadata.dev.toString(), inode: metadata.ino.toString() });
  }

  records(): JournalRecord[] {
    if (this.closed) throw new Error(`journal is closed: ${this.path}`);
    if (this.poisonReason !== undefined) {
      throw new Error(`journal writer is poisoned after ${this.poisonReason}: ${this.path}`);
    }
    try {
      const before = fstatSync(this.fd, { bigint: true });
      validateJournalMetadata(this.path, before);
      if (metadataChanged(this.currentMetadata, before)) {
        throw corruption(this.path, "journal identity or metadata changed outside the active writer");
      }
      assertJournalPathBinding(this.path, before);
      const result = readJournalFromFd(this.fd, this.path, {
        maxJournalBytes: this.maxJournalBytes,
        maxRecordBytes: this.maxRecordBytes,
      });
      if (
        metadataChanged(before, result.metadata) ||
        result.size !== this.currentSize ||
        result.headHash !== this.headHash ||
        result.records.length + 1 !== this.nextSeq
      ) {
        throw corruption(this.path, "journal changed while records were read");
      }
      return result.records;
    } catch (error) {
      this.poisonReason = "journal identity or metadata changed";
      throw error;
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    const errors: unknown[] = [];
    if (this.poisonReason === undefined) {
      try {
        fsyncSync(this.fd);
      } catch (error) {
        this.poisonReason = "an uncertain persistence outcome";
        errors.push(error);
      }
    }
    try {
      closeSync(this.fd);
    } catch (error) {
      errors.push(error);
    }
    if (errors.length > 0) throw new AggregateError(errors, `failed to close durable journal: ${this.path}`);
  }

  static read(path: string, options: DurableJournalDecodeOptions = {}): JournalRecord[] {
    return readJournalPath(path, options);
  }
}
