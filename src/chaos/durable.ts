import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  writeSync,
} from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";

export type JsonRecord = Record<string, unknown>;

export interface JournalRecord extends JsonRecord {
  seq: number;
  at: string;
  kind: string;
}

function writeAll(fd: number, bytes: Uint8Array): void {
  let offset = 0;
  while (offset < bytes.byteLength) {
    const written = writeSync(fd, bytes, offset, bytes.byteLength - offset);
    if (written === 0) throw new Error("durable write made no progress");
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

/** Append-only JSONL where every returned record is already on stable storage. */
export class DurableJournal {
  readonly path: string;
  private readonly fd: number;
  private nextSeq: number;
  private closed = false;

  constructor(path: string) {
    this.path = path;
    mkdirSync(dirname(path), { recursive: true });
    const existed = existsSync(path);
    const records = existed ? DurableJournal.read(path) : [];
    this.nextSeq = records.length === 0 ? 1 : records.at(-1)!.seq + 1;
    this.fd = openSync(path, "a", 0o600);
    if (!existed) syncDirectory(dirname(path));
  }

  append(kind: string, fields: JsonRecord = {}): JournalRecord {
    if (this.closed) throw new Error(`journal is closed: ${this.path}`);
    if ("seq" in fields || "at" in fields || "kind" in fields) {
      throw new Error("journal fields may not override seq, at, or kind");
    }

    const record: JournalRecord = {
      seq: this.nextSeq,
      at: new Date().toISOString(),
      kind,
      ...fields,
    };
    writeAll(this.fd, Buffer.from(`${JSON.stringify(record)}\n`));
    fsyncSync(this.fd);
    this.nextSeq += 1;
    return record;
  }

  records(): JournalRecord[] {
    return DurableJournal.read(this.path);
  }

  close(): void {
    if (this.closed) return;
    fsyncSync(this.fd);
    closeSync(this.fd);
    this.closed = true;
  }

  static read(path: string): JournalRecord[] {
    if (!existsSync(path)) return [];
    const text = readFileSync(path, "utf8");
    if (text.length === 0) return [];
    if (!text.endsWith("\n")) throw new Error(`truncated durable journal: ${path}`);

    return text
      .slice(0, -1)
      .split("\n")
      .map((line, index) => {
        const parsed = JSON.parse(line) as JournalRecord;
        if (parsed.seq !== index + 1 || typeof parsed.at !== "string" || typeof parsed.kind !== "string") {
          throw new Error(`invalid durable journal record ${index + 1}: ${path}`);
        }
        return parsed;
      });
  }
}
