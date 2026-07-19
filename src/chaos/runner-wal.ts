import { createHash } from "node:crypto";

import { type JsonRecord } from "./durable.js";

const HEADER_LEN = 53;
const FRAMING_VERSION = 1;
export const MAX_RUNNER_WAL_BYTES = 64 * 1024 * 1024;
export const MAX_RUNNER_WAL_FRAMES = 10_000;
export const MAX_RUNNER_WAL_PAYLOAD_BYTES = 8 * 1024 * 1024;

export interface DecodedWalRecord {
  seq: bigint;
  fence: bigint;
  record: JsonRecord;
}

export type RunnerWalLifecycle = "active" | "settled";

const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function readU64Le(bytes: Buffer, offset: number): bigint {
  return bytes.readBigUInt64LE(offset);
}

function canonicalText(value: unknown, field: string, maxBytes: number): string {
  if (typeof value !== "string" || value.length === 0 || value !== value.trim() || value !== value.normalize("NFC")) {
    throw new Error(`WAL record has invalid ${field}`);
  }
  if (Buffer.byteLength(value, "utf8") > maxBytes || /[\u0000-\u001f\u007f]/u.test(value)) {
    throw new Error(`WAL record has invalid ${field}`);
  }
  return value;
}

function validateRecord(parsed: unknown, seq: bigint): JsonRecord {
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`WAL record ${seq} is not a JSON object`);
  }
  const record = parsed as JsonRecord;
  const type = canonicalText(record.type, `type at sequence ${seq}`, 128);
  if (Object.hasOwn(record, "run_id")) canonicalText(record.run_id, `run_id at sequence ${seq}`, 1_024);
  if (Object.hasOwn(record, "reason")) canonicalText(record.reason, `reason at sequence ${seq}`, 256);
  if (type === "run_started") canonicalText(record.run_id, `run_id at sequence ${seq}`, 1_024);
  if (type === "run_finished") canonicalText(record.reason, `reason at sequence ${seq}`, 256);
  return record;
}

/** Decode a complete WAL. Sequences start at 1; lease-epoch fences may stay equal or increase, but never decrease. */
export function decodeRunnerWal(bytes: Buffer): DecodedWalRecord[] {
  if (bytes.byteLength > MAX_RUNNER_WAL_BYTES) {
    throw new Error(`WAL size ${bytes.byteLength} exceeds ${MAX_RUNNER_WAL_BYTES}`);
  }

  const records: DecodedWalRecord[] = [];
  let offset = 0;
  let expectedSeq = 1n;
  let previousFence: bigint | undefined;
  while (offset < bytes.length) {
    if (records.length >= MAX_RUNNER_WAL_FRAMES) {
      throw new Error(`WAL frame count exceeds ${MAX_RUNNER_WAL_FRAMES}`);
    }
    if (bytes.length - offset < HEADER_LEN) throw new Error(`torn WAL header at byte ${offset}`);
    const length = bytes.readUInt32LE(offset);
    if (length > MAX_RUNNER_WAL_PAYLOAD_BYTES) {
      throw new Error(`WAL payload length ${length} exceeds ${MAX_RUNNER_WAL_PAYLOAD_BYTES}`);
    }
    const version = bytes[offset + 4]!;
    if (version !== FRAMING_VERSION) throw new Error(`unsupported WAL framing version ${version}`);
    const seq = readU64Le(bytes, offset + 5);
    const fence = readU64Le(bytes, offset + 13);
    if (seq !== expectedSeq) {
      throw new Error(`WAL sequence ${seq} is not contiguous; expected ${expectedSeq}`);
    }
    if (previousFence !== undefined && fence < previousFence) {
      throw new Error(`WAL fence regressed from ${previousFence} to ${fence} at sequence ${seq}`);
    }
    previousFence = fence;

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

    let text: string;
    try {
      text = utf8Decoder.decode(payload);
    } catch {
      throw new Error(`WAL payload at sequence ${seq} is not valid UTF-8`);
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(text) as unknown;
    } catch {
      throw new Error(`WAL payload at sequence ${seq} is not valid JSON`);
    }
    records.push({ seq, fence, record: validateRecord(parsed, seq) });
    expectedSeq += 1n;
    offset += total;
  }
  return records;
}

function verifySingleRunLifecycle(
  records: DecodedWalRecord[],
  expectedRunId: string,
  expected: RunnerWalLifecycle,
): { runId: string; finishReason?: string } {
  let runId: string | undefined;
  let finishReason: string | undefined;
  let started = false;
  let finished = false;

  for (const { seq, record } of records) {
    const recordRunId = Object.hasOwn(record, "run_id") ? (record.run_id as string) : undefined;
    if (record.type === "run_started") {
      if (started) throw new Error("single-run WAL has more than one run_started record");
      runId = record.run_id as string;
      started = true;
      if (runId !== expectedRunId) {
        throw new Error(`single-run WAL started run ${runId} does not match expected run ${expectedRunId}`);
      }
      continue;
    }

    if (record.type === "run_finished") {
      if (finished) throw new Error(`WAL has a post-finish lifecycle record at sequence ${seq}`);
      if (!started || runId === undefined) throw new Error(`WAL run_finished precedes run_started at sequence ${seq}`);
      finishReason = record.reason as string;
      finished = true;
    }

    if (recordRunId !== undefined) {
      if (!started || runId === undefined) {
        throw new Error(`WAL record with run_id precedes run_started at sequence ${seq}`);
      }
      if (recordRunId !== runId) {
        throw new Error(`WAL record ID ${recordRunId} does not match active run ${runId} at sequence ${seq}`);
      }
    }
  }

  if (!started || runId === undefined) throw new Error("single-run WAL must contain exactly one run_started record with a run ID");
  if (expected === "active" && finished) throw new Error("active WAL must not contain run_finished");
  if (expected === "settled" && !finished) throw new Error("settled WAL must contain exactly one run_finished record for the started run");
  return { runId, finishReason };
}

export function summarizeSingleRunWal(
  bytes: Buffer,
  expectedRunId: string,
  expected: RunnerWalLifecycle = "settled",
): JsonRecord {
  const records = decodeRunnerWal(bytes);
  const lifecycle = verifySingleRunLifecycle(records, expectedRunId, expected);
  const recordTypes = records.map(({ record }) => record.type as string);
  const runStarted = records.filter(({ record }) => record.type === "run_started");
  const runFinished = records.filter(({ record }) => record.type === "run_finished");
  const fenceEpochs: string[] = [];
  const fenceTransitions: JsonRecord[] = [];
  let previousFence: bigint | undefined;
  for (const { seq, fence } of records) {
    if (previousFence === undefined || fence !== previousFence) {
      fenceEpochs.push(fence.toString());
      if (previousFence !== undefined) {
        fenceTransitions.push({ sequence: seq.toString(), fromFence: previousFence.toString(), toFence: fence.toString() });
      }
    }
    previousFence = fence;
  }
  return {
    frameCount: records.length,
    firstSeq: records[0]?.seq.toString() ?? null,
    lastSeq: records.at(-1)?.seq.toString() ?? null,
    firstFence: records[0]?.fence.toString() ?? null,
    lastFence: records.at(-1)?.fence.toString() ?? null,
    fenceEpochs,
    fenceTransitionCount: fenceTransitions.length,
    fenceTransitions,
    recordTypes,
    runStartedCount: runStarted.length,
    runFinishedCount: runFinished.length,
    runId: lifecycle.runId,
    runIds: [lifecycle.runId],
    runFinishReasons: lifecycle.finishReason === undefined ? [] : [lifecycle.finishReason],
  };
}
