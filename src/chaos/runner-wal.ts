import { createHash } from "node:crypto";

import { type JsonRecord } from "./durable.js";

const HEADER_LEN = 53;
const FRAMING_VERSION = 1;
// Broca writes a SECOND frame kind into the same stream, added by broca 424f88d6 "add durable
// session lineage identity". It is NOT a bump of the record framing: FRAMING_VERSION is still 1
// upstream, and version 2 marks a distinct fixed-shape frame carrying a 16-byte WalLineageId that
// consumes no record sequence number (broca crates/broca-wal/src/framing.rs, LINEAGE_FRAMING_VERSION
// and encode_lineage).
//
// THE OBVIOUS FIX WAS THE WRONG ONE. The failure reads "unsupported WAL framing version 2", which
// invites bumping FRAMING_VERSION to 2 -- and that would decode every lineage frame as a record and
// every record as an unknown version. The version byte here selects a frame SHAPE, not a revision.
const LINEAGE_FRAMING_VERSION = 2;
const LINEAGE_PAYLOAD_LEN = 16;
// A third frame kind (broca crates/broca-wal/src/framing.rs, GATED_FRAMING_VERSION): an ordinary
// record, consuming a sequence number exactly like version 1, whose payload wraps the record as
// {"requires": [...], "record": ...}. Broca writes it only when a record needs a feature an older
// reader lacks (a record with nothing required is still written as version 1), and a broca reader
// that does not know every name in `requires` refuses the frame instead of misreading it.
//
// This reader does not mirror broca's table of known feature names. That table changes with every
// broca release, and a copy here would go stale without anything noticing, turning each new broca
// feature into a failure of the chaos run that reads this WAL, for a reason unrelated to what that
// run checks. What this reader interprets is narrow
// (record type, run_id, reason and the run lifecycle), so it decodes the wrapped record, checks the
// envelope's shape as broca writes it, and returns `requires` with the record so any evidence built
// from it shows which features the writer declared.
const GATED_FRAMING_VERSION = 3;
// Broca's capability grammar for a feature name (framing.rs is_feature_name): [a-z0-9-]+/v<number>.
const FEATURE_NAME = /^[a-z0-9-]+\/v[0-9]+$/;
export const MAX_RUNNER_WAL_BYTES = 64 * 1024 * 1024;
export const MAX_RUNNER_WAL_FRAMES = 10_000;
export const MAX_RUNNER_WAL_PAYLOAD_BYTES = 8 * 1024 * 1024;

export interface DecodedWalRecord {
  seq: bigint;
  fence: bigint;
  record: JsonRecord;
  /** The feature names a version-3 (gated) frame declared; absent for a version-1 frame. */
  requires?: string[];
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

// Broca writes a gated payload's names sorted and deduplicated, and never writes a gated frame with
// nothing required (that record is written as version 1), so any other shape is not broca's.
function unwrapGatedPayload(parsed: unknown, seq: bigint): { requires: string[]; record: unknown } {
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`WAL gated frame at sequence ${seq} is not a JSON object`);
  }
  const envelope = parsed as Record<string, unknown>;
  const requires = envelope.requires;
  if (!Array.isArray(requires) || requires.length === 0) {
    throw new Error(`WAL gated frame at sequence ${seq} has no requires list`);
  }
  for (const [index, name] of requires.entries()) {
    if (typeof name !== "string" || !FEATURE_NAME.test(name)) {
      throw new Error(`WAL gated frame at sequence ${seq} has an invalid feature name at requires[${index}]`);
    }
    if (index > 0 && !((requires[index - 1] as string) < name)) {
      throw new Error(`WAL gated frame at sequence ${seq} requires list is not sorted and unique`);
    }
  }
  if (!Object.hasOwn(envelope, "record")) {
    throw new Error(`WAL gated frame at sequence ${seq} has no record`);
  }
  return { requires: requires as string[], record: envelope.record };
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
  // Broca writes a copy of the lineage frame after every record, so one file holds many of them.
  // They must all name the same lineage: a file carrying two different ids mixes two sessions'
  // histories, and broca itself refuses to open such a file (ConflictingLineageIds).
  let lineageId: Buffer | undefined;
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
    if (version === LINEAGE_FRAMING_VERSION) {
      // Skipped rather than returned: a lineage frame carries session identity, not a run record,
      // and it deliberately holds seq 0 and fence 0 so it consumes no sequence number. It must
      // therefore be handled BEFORE the contiguity and fence checks below, which those zeroes would
      // otherwise trip.
      //
      // Skipped is not the same as unvalidated. Its shape is fixed by construction upstream, so
      // every field is checked and its digest is verified with version 2 as the first hashed byte --
      // hashing 1 here would silently accept a forged frame. A skip that validates nothing is a hole
      // an attacker picks the version byte to reach.
      if (length !== LINEAGE_PAYLOAD_LEN) {
        throw new Error(`WAL lineage frame at byte ${offset} has payload length ${length}, expected ${LINEAGE_PAYLOAD_LEN}`);
      }
      const lineageSeq = readU64Le(bytes, offset + 5);
      const lineageFence = readU64Le(bytes, offset + 13);
      if (lineageSeq !== 0n || lineageFence !== 0n) {
        throw new Error(`WAL lineage frame at byte ${offset} carries seq ${lineageSeq} fence ${lineageFence}, expected 0/0`);
      }
      const lineageTotal = HEADER_LEN + length;
      if (bytes.length - offset < lineageTotal) throw new Error(`torn WAL lineage frame at byte ${offset}`);
      const lineageDigest = createHash("sha256")
        .update(Buffer.from([version]))
        .update(bytes.subarray(offset + 5, offset + 13))
        .update(bytes.subarray(offset + 13, offset + 21))
        .update(bytes.subarray(offset + HEADER_LEN, offset + lineageTotal))
        .digest();
      if (!lineageDigest.equals(bytes.subarray(offset + 21, offset + 53))) {
        throw new Error(`WAL lineage digest mismatch at byte ${offset}`);
      }
      const frameLineageId = bytes.subarray(offset + HEADER_LEN, offset + lineageTotal);
      if (lineageId === undefined) {
        lineageId = Buffer.from(frameLineageId);
      } else if (!lineageId.equals(frameLineageId)) {
        throw new Error(
          `WAL lineage frame at byte ${offset} names lineage ${frameLineageId.toString("hex")}, but the file already named ${lineageId.toString("hex")}`,
        );
      }
      offset += lineageTotal;
      continue;
    }
    if (version !== FRAMING_VERSION && version !== GATED_FRAMING_VERSION) {
      throw new Error(`unsupported WAL framing version ${version}`);
    }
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
    if (version === GATED_FRAMING_VERSION) {
      const { requires, record } = unwrapGatedPayload(parsed, seq);
      records.push({ seq, fence, record: validateRecord(record, seq), requires });
    } else {
      records.push({ seq, fence, record: validateRecord(parsed, seq) });
    }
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

    if (!started || runId === undefined) {
      if (record.type === "run_finished") throw new Error(`WAL run_finished precedes run_started at sequence ${seq}`);
      throw new Error(`single-run WAL has a pre-start record at sequence ${seq}`);
    }
    if (finished) throw new Error(`single-run WAL has a post-finish record at sequence ${seq}`);

    if (record.type === "run_finished") {
      finishReason = record.reason as string;
      finished = true;
    }

    if (recordRunId !== undefined && recordRunId !== runId) {
      throw new Error(`WAL record ID ${recordRunId} does not match active run ${runId} at sequence ${seq}`);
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
