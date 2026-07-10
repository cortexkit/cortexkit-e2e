import { createHash } from "node:crypto";

import { type JsonRecord } from "./durable.js";

const HEADER_LEN = 53;
const FRAMING_VERSION = 1;
const MAX_PAYLOAD_LEN = 64 * 1024 * 1024;

export interface DecodedWalRecord {
  seq: bigint;
  fence: bigint;
  record: JsonRecord;
}

function readU64Le(bytes: Buffer, offset: number): bigint {
  return bytes.readBigUInt64LE(offset);
}

export function decodeRunnerWal(bytes: Buffer): DecodedWalRecord[] {
  const records: DecodedWalRecord[] = [];
  let offset = 0;
  while (offset < bytes.length) {
    if (bytes.length - offset < HEADER_LEN) throw new Error(`torn WAL header at byte ${offset}`);
    const length = bytes.readUInt32LE(offset);
    if (length > MAX_PAYLOAD_LEN) throw new Error(`WAL payload length ${length} exceeds ${MAX_PAYLOAD_LEN}`);
    const version = bytes[offset + 4]!;
    if (version !== FRAMING_VERSION) throw new Error(`unsupported WAL framing version ${version}`);
    const seq = readU64Le(bytes, offset + 5);
    const fence = readU64Le(bytes, offset + 13);
    const expectedDigest = bytes.subarray(offset + 21, offset + 53);
    const total = HEADER_LEN + length;
    if (bytes.length - offset < total) throw new Error(`torn WAL payload at byte ${offset}`);
    const payload = bytes.subarray(offset + HEADER_LEN, offset + total);
    const seqBytes = bytes.subarray(offset + 5, offset + 13);
    const fenceBytes = bytes.subarray(offset + 13, offset + 21);
    const actualDigest = createHash("sha256")
      .update(Buffer.from([version]))
      .update(seqBytes)
      .update(fenceBytes)
      .update(payload)
      .digest();
    if (!actualDigest.equals(expectedDigest)) throw new Error(`WAL digest mismatch at sequence ${seq}`);
    const parsed: unknown = JSON.parse(payload.toString("utf8"));
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error(`WAL record ${seq} is not a JSON object`);
    }
    records.push({ seq, fence, record: parsed as JsonRecord });
    offset += total;
  }
  return records;
}

export function summarizeRunnerWal(bytes: Buffer): JsonRecord {
  const records = decodeRunnerWal(bytes);
  const recordTypes = records.map(({ record }) => String(record.type));
  const runStarted = records.filter(({ record }) => record.type === "run_started");
  const runFinished = records.filter(({ record }) => record.type === "run_finished");
  return {
    frameCount: records.length,
    firstSeq: records[0]?.seq.toString() ?? null,
    lastSeq: records.at(-1)?.seq.toString() ?? null,
    recordTypes,
    runStartedCount: runStarted.length,
    runFinishedCount: runFinished.length,
    runIds: runStarted.map(({ record }) => record.run_id),
    runFinishReasons: runFinished.map(({ record }) => record.reason),
  };
}
