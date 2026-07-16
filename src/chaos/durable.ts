import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  existsSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import type { BigIntStats } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";

export type JsonRecord = Record<string, unknown>;

export interface JournalRecord extends JsonRecord {
  seq: number;
  at: string;
  kind: string;
}

/** Reviewed hard limits keep corrupt or hostile journals from exhausting the harness. */
export const MAX_DURABLE_JOURNAL_BYTES = 64 * 1024 * 1024;
export const MAX_DURABLE_RECORD_BYTES = 1024 * 1024;

const FRAME_KEY = "_journal";
const FORMAT_KEY = "_journalFormat";
const FRAME_VERSION = 1;
const GENESIS_HASH = "0".repeat(64);
const LOCK_ROOT = join(tmpdir(), "cortexkit-durable-journal-locks");
const ACTIVE_JOURNALS = new Set<string>();

type WriteOperation = (fd: number, bytes: Uint8Array, offset: number, length: number) => number;
type SyncOperation = (fd: number) => void;

export interface DurableJournalDecodeOptions {
  maxJournalBytes?: number;
  maxRecordBytes?: number;
}

export interface DurableJournalOptions extends DurableJournalDecodeOptions {
  write?: WriteOperation;
  sync?: SyncOperation;
}

interface JournalFrame {
  version: number;
  previous: string;
  checksum: string;
}

interface ReadResult {
  records: JournalRecord[];
  headHash: string;
  size: number;
}

interface Ownership {
  key: string;
  lockPath: string;
  token: string;
}

interface LockOwner {
  version: 1;
  pid: number;
  token: string;
  path: string;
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

function writeAll(fd: number, bytes: Uint8Array, write: WriteOperation = writeSync): void {
  let offset = 0;
  while (offset < bytes.byteLength) {
    const written = write(fd, bytes, offset, bytes.byteLength - offset);
    if (!Number.isSafeInteger(written) || written <= 0 || written > bytes.byteLength - offset) {
      throw new Error("durable write made invalid progress");
    }
    offset += written;
  }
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

/** Create an immutable byte file, syncing both contents and the parent entry. */
export function writeDurableBytes(path: string, bytes: Uint8Array): void {
  mkdirSync(dirname(path), { recursive: true });
  if (existsSync(path)) throw new Error(`refusing to replace immutable evidence file: ${path}`);

  const temporary = join(dirname(path), `.${process.pid}-${Date.now()}-${sha256(path).slice(0, 8)}.tmp`);
  const fd = openSync(temporary, "wx", 0o600);
  try {
    writeAll(fd, bytes);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(temporary, path);
  syncDirectory(dirname(path));
}

/** Create an immutable JSON file with the same durable publication contract. */
export function writeDurableJson(path: string, value: unknown): void {
  writeDurableBytes(path, Buffer.from(`${JSON.stringify(value, null, 2)}\n`));
}

function ensureLockRoot(): void {
  mkdirSync(LOCK_ROOT, { recursive: true, mode: 0o700 });
  const root = lstatSync(LOCK_ROOT);
  const wrongOwner = typeof process.getuid === "function" && root.uid !== process.getuid();
  if (root.isSymbolicLink() || !root.isDirectory() || wrongOwner || (root.mode & 0o077) !== 0) {
    throw new Error(`durable journal lock root is not a private real directory: ${LOCK_ROOT}`);
  }
}

function readLockOwner(lockPath: string, expectedPath: string): LockOwner | undefined {
  let fd: number | undefined;
  try {
    fd = openSync(lockPath, constants.O_RDONLY | constants.O_NOFOLLOW);
    const before = fstatSync(fd, { bigint: true });
    const wrongOwner = typeof process.getuid === "function" && before.uid !== BigInt(process.getuid());
    if (
      !before.isFile() ||
      before.nlink !== 1n ||
      wrongOwner ||
      (before.mode & 0o077n) !== 0n ||
      before.size <= 0n ||
      before.size > 4_096n
    ) return undefined;
    const bytes = Buffer.alloc(Number(before.size));
    let offset = 0;
    while (offset < bytes.byteLength) {
      const count = readSync(fd, bytes, offset, bytes.byteLength - offset, offset);
      if (count === 0) return undefined;
      offset += count;
    }
    const after = fstatSync(fd, { bigint: true });
    if (
      before.dev !== after.dev ||
      before.ino !== after.ino ||
      before.mode !== after.mode ||
      before.nlink !== after.nlink ||
      before.size !== after.size ||
      before.mtimeNs !== after.mtimeNs ||
      before.ctimeNs !== after.ctimeNs
    ) {
      return undefined;
    }
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    const parsed = JSON.parse(text) as unknown;
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed) || JSON.stringify(parsed) !== text) {
      return undefined;
    }
    const owner = parsed as Record<string, unknown>;
    if (
      Object.keys(owner).sort().join(",") !== "path,pid,token,version" ||
      owner.version !== 1 ||
      !Number.isSafeInteger(owner.pid) ||
      (owner.pid as number) <= 0 ||
      (owner.pid as number) > 2_147_483_647 ||
      owner.path !== expectedPath ||
      typeof owner.token !== "string" ||
      !new RegExp(`^${String(owner.pid)}-[a-f0-9]{32}$`).test(owner.token)
    ) {
      return undefined;
    }
    return owner as unknown as LockOwner;
  } catch {
    return undefined;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

function acquireOwnership(path: string): Ownership {
  const key = resolve(path);
  if (ACTIVE_JOURNALS.has(key)) throw new DurableJournalOwnershipError(path);
  ensureLockRoot();
  const lockPath = join(LOCK_ROOT, `${sha256(key)}.lock`);

  const token = `${process.pid}-${randomBytes(16).toString("hex")}`;
  let fd: number | undefined;
  try {
    fd = openSync(
      lockPath,
      constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
      0o600,
    );
    const owner: LockOwner = { version: 1, pid: process.pid, token, path: key };
    writeAll(fd, Buffer.from(JSON.stringify(owner)));
    fsyncSync(fd);
    closeSync(fd);
    fd = undefined;
    ensureLockRoot();
    ACTIVE_JOURNALS.add(key);
    return { key, lockPath, token };
  } catch (error) {
    if (fd !== undefined) {
      closeSync(fd);
      try {
        unlinkSync(lockPath);
      } catch {
        // A malformed ownership file remains fail-closed if cleanup cannot remove it.
      }
    }
    if ((error as NodeJS.ErrnoException).code === "EEXIST") {
      readLockOwner(lockPath, key);
      throw new DurableJournalOwnershipError(path);
    }
    throw error;
  }
}

function releaseOwnership(ownership: Ownership): void {
  ACTIVE_JOURNALS.delete(ownership.key);
  ensureLockRoot();
  const owner = readLockOwner(ownership.lockPath, ownership.key);
  if (owner?.token !== ownership.token) return;
  try {
    unlinkSync(ownership.lockPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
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
  if (bytes.byteLength === 0) return { records: [], headHash: GENESIS_HASH, size: 0 };

  const buffer = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (buffer.at(-1) !== 0x0a) throw corruption(label, "torn or truncated final record");
  const records: JournalRecord[] = [];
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
    records.push(parsed.record);
    lineStart = offset + 1;
  }
  return { records, headHash, size: buffer.byteLength };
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

function readStableJournalBytes(
  fd: number,
  path: string,
  options: DurableJournalDecodeOptions,
): Buffer {
  const maxJournalBytes = positiveLimit(options.maxJournalBytes, MAX_DURABLE_JOURNAL_BYTES, "maxJournalBytes");
  const before = fstatSync(fd, { bigint: true });
  if (!before.isFile()) throw corruption(path, "journal is not a regular file");
  if (before.nlink !== 1n) throw corruption(path, "journal must have exactly one hard link");
  if (before.size > BigInt(maxJournalBytes)) throw corruption(path, `journal exceeds ${maxJournalBytes} bytes`);

  const bytes = Buffer.alloc(Number(before.size));
  let offset = 0;
  while (offset < bytes.byteLength) {
    const count = readSync(fd, bytes, offset, bytes.byteLength - offset, offset);
    if (count === 0) throw corruption(path, "journal changed while being read");
    offset += count;
  }
  const after = fstatSync(fd, { bigint: true });
  if (!after.isFile() || after.nlink !== 1n || metadataChanged(before, after)) {
    throw corruption(path, "journal changed while being read");
  }
  return bytes;
}

function validatedHeadHash(bytes: Buffer): string {
  if (bytes.byteLength === 0) return GENESIS_HASH;
  const lastStart = bytes.lastIndexOf(0x0a, bytes.byteLength - 2) + 1;
  const lastLine = bytes.subarray(lastStart, bytes.byteLength - 1);
  const last = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(lastLine)) as Record<string, unknown>;
  const frame = last[FRAME_KEY] as JournalFrame | undefined;
  if (frame) return frame.checksum;

  let headHash = GENESIS_HASH;
  let lineStart = 0;
  for (let offset = 0; offset < bytes.byteLength; offset += 1) {
    if (bytes[offset] !== 0x0a) continue;
    headHash = legacyHead(headHash, bytes.subarray(lineStart, offset));
    lineStart = offset + 1;
  }
  return headHash;
}

function readJournalFromFd(fd: number, path: string, options: DurableJournalDecodeOptions = {}): ReadResult {
  const bytes = readStableJournalBytes(fd, path, options);
  const records = decodeDurableJournalBytes(bytes, path, options);
  return { records, headHash: validatedHeadHash(bytes), size: bytes.byteLength };
}

function openJournalForAppend(path: string): number {
  const baseFlags = constants.O_RDWR | constants.O_APPEND | constants.O_CREAT | constants.O_NOFOLLOW;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      return openSync(path, baseFlags | constants.O_EXCL, 0o600);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      try {
        return openSync(path, baseFlags, 0o600);
      } catch (openError) {
        if ((openError as NodeJS.ErrnoException).code !== "ENOENT") throw openError;
      }
    }
  }
  throw new Error(`journal path did not remain stable while opening: ${path}`);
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
    const bytes = readStableJournalBytes(fd, path, options);
    return decodeDurableJournalBytes(bytes, path, options);
  } finally {
    closeSync(fd);
  }
}

/** Append-only JSONL where every returned record is already on stable storage. */
export class DurableJournal {
  readonly path: string;
  private readonly fd: number;
  private readonly ownership: Ownership;
  private readonly maxJournalBytes: number;
  private readonly maxRecordBytes: number;
  private readonly write: WriteOperation;
  private readonly sync: SyncOperation;
  private nextSeq: number;
  private headHash: string;
  private currentSize: number;
  private closed = false;
  private poisoned = false;

  constructor(path: string, options: DurableJournalOptions = {}) {
    this.path = path;
    this.maxJournalBytes = positiveLimit(options.maxJournalBytes, MAX_DURABLE_JOURNAL_BYTES, "maxJournalBytes");
    this.maxRecordBytes = positiveLimit(options.maxRecordBytes, MAX_DURABLE_RECORD_BYTES, "maxRecordBytes");
    this.write = options.write ?? writeSync;
    this.sync = options.sync ?? fsyncSync;
    mkdirSync(dirname(path), { recursive: true });
    this.ownership = acquireOwnership(path);

    let fd: number | undefined;
    try {
      fd = openJournalForAppend(path);
      const result = readJournalFromFd(fd, path, {
        maxJournalBytes: this.maxJournalBytes,
        maxRecordBytes: this.maxRecordBytes,
      });
      this.nextSeq = result.records.length + 1;
      this.headHash = result.headHash;
      this.currentSize = result.size;
      this.sync(fd);
      syncDirectory(dirname(path));
      this.fd = fd;
    } catch (error) {
      if (fd !== undefined) closeSync(fd);
      releaseOwnership(this.ownership);
      throw error;
    }
  }

  append(kind: string, fields: JsonRecord = {}): JournalRecord {
    if (this.closed) throw new Error(`journal is closed: ${this.path}`);
    if (this.poisoned) throw new Error(`journal writer is poisoned after an uncertain persistence outcome: ${this.path}`);
    if (typeof kind !== "string" || kind.length === 0) throw new Error("journal kind must be a non-empty string");
    if ("seq" in fields || "at" in fields || "kind" in fields || FRAME_KEY in fields || FORMAT_KEY in fields) {
      throw new Error(`journal fields may not override seq, at, kind, ${FORMAT_KEY}, or ${FRAME_KEY}`);
    }

    const record: JournalRecord = {
      seq: this.nextSeq,
      at: new Date().toISOString(),
      kind,
      ...fields,
    };
    const payload = JSON.stringify({ ...record, [FORMAT_KEY]: FRAME_VERSION });
    if (payload === undefined) throw new Error("journal record is not JSON serializable");
    const decodedPayload = JSON.parse(payload) as unknown;
    if (decodedPayload === null || typeof decodedPayload !== "object" || Array.isArray(decodedPayload)) {
      throw new Error("journal serialization must produce a JSON object");
    }
    const { [FORMAT_KEY]: format, ...persistedFields } = decodedPayload as Record<string, unknown>;
    if (
      format !== FRAME_VERSION ||
      FRAME_KEY in persistedFields ||
      persistedFields.seq !== record.seq ||
      persistedFields.at !== record.at ||
      persistedFields.kind !== record.kind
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
    if (this.currentSize + line.byteLength > this.maxJournalBytes) {
      throw new Error(`durable journal exceeds ${this.maxJournalBytes} bytes: ${this.path}`);
    }

    try {
      writeAll(this.fd, line, this.write);
      this.sync(this.fd);
    } catch (error) {
      this.poisoned = true;
      throw new Error(`durable journal append persistence became uncertain: ${this.path}`, { cause: error });
    }
    this.nextSeq += 1;
    this.headHash = checksum;
    this.currentSize += line.byteLength;
    return persistedRecord;
  }

  records(): JournalRecord[] {
    return readJournalFromFd(this.fd, this.path, {
      maxJournalBytes: this.maxJournalBytes,
      maxRecordBytes: this.maxRecordBytes,
    }).records;
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    const errors: unknown[] = [];
    if (!this.poisoned) {
      try {
        this.sync(this.fd);
      } catch (error) {
        this.poisoned = true;
        errors.push(error);
      }
    }
    try {
      closeSync(this.fd);
    } catch (error) {
      errors.push(error);
    }
    try {
      releaseOwnership(this.ownership);
    } catch (error) {
      errors.push(error);
    }
    if (errors.length > 0) throw new AggregateError(errors, `failed to close durable journal: ${this.path}`);
  }

  static read(path: string, options: DurableJournalDecodeOptions = {}): JournalRecord[] {
    return readJournalPath(path, options);
  }
}
