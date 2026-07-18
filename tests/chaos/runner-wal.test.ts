import { createHash } from "node:crypto";
import { describe, expect, test } from "bun:test";

import {
  decodeRunnerWal,
  MAX_RUNNER_WAL_BYTES,
  MAX_RUNNER_WAL_FRAMES,
  MAX_RUNNER_WAL_PAYLOAD_BYTES,
  summarizeRunnerWal,
} from "../../src/chaos/runner-wal.js";

function framePayload(seq: bigint, fence: bigint, payload: Buffer): Buffer {
  const header = Buffer.alloc(53);
  header.writeUInt32LE(payload.length, 0);
  header[4] = 1;
  header.writeBigUInt64LE(seq, 5);
  header.writeBigUInt64LE(fence, 13);
  const digest = createHash("sha256")
    .update(Buffer.from([1]))
    .update(header.subarray(5, 13))
    .update(header.subarray(13, 21))
    .update(payload)
    .digest();
  digest.copy(header, 21);
  return Buffer.concat([header, payload]);
}

function frame(seq: bigint, fence: bigint, record: Record<string, unknown>): Buffer {
  return framePayload(seq, fence, Buffer.from(JSON.stringify(record)));
}

function settled(runId = "run-1"): Buffer {
  return Buffer.concat([
    frame(1n, 7n, { type: "run_started", run_id: runId }),
    frame(2n, 7n, { type: "model_step_finished", run_id: runId }),
    frame(3n, 7n, { type: "run_finished", run_id: runId, reason: "completed" }),
  ]);
}

describe("runner WAL decoder", () => {
  test("verifies frames and derives one same-run settlement", () => {
    const bytes = settled();
    expect(decodeRunnerWal(bytes)).toHaveLength(3);
    expect(summarizeRunnerWal(bytes)).toMatchObject({
      frameCount: 3,
      firstSeq: "1",
      lastSeq: "3",
      firstFence: "7",
      lastFence: "7",
      fenceEpochs: ["7"],
      fenceTransitionCount: 0,
      fenceTransitions: [],
      runStartedCount: 1,
      runFinishedCount: 1,
      runIds: ["run-1"],
      runFinishReasons: ["completed"],
    });
  });

  test("accepts increasing lease epochs while preserving one run and global sequence", () => {
    const bytes = Buffer.concat([
      frame(1n, 7n, { type: "run_started", run_id: "run-1" }),
      frame(2n, 7n, { type: "model_step_started", run_id: "run-1" }),
      frame(3n, 11n, { type: "model_step_finished", run_id: "run-1" }),
      frame(4n, 11n, { type: "run_finished", run_id: "run-1", reason: "completed" }),
    ]);
    expect(decodeRunnerWal(bytes).map(({ fence }) => fence)).toEqual([7n, 7n, 11n, 11n]);
    expect(summarizeRunnerWal(bytes)).toMatchObject({
      firstFence: "7",
      lastFence: "11",
      fenceEpochs: ["7", "11"],
      fenceTransitionCount: 1,
      fenceTransitions: [{ sequence: "3", fromFence: "7", toFence: "11" }],
      runIds: ["run-1"],
    });
  });

  test("accepts an explicitly active lifecycle without a finish", () => {
    const bytes = Buffer.concat([
      frame(1n, 7n, { type: "run_started", run_id: "run-1" }),
      frame(2n, 7n, { type: "model_step_started", run_id: "run-1" }),
    ]);
    expect(summarizeRunnerWal(bytes, "active")).toMatchObject({
      runStartedCount: 1,
      runFinishedCount: 0,
      runIds: ["run-1"],
      runFinishReasons: [],
    });
    expect(() => summarizeRunnerWal(bytes)).toThrow("settled WAL must contain exactly one run_finished");
  });

  test("rejects a corrupt payload and a torn tail", () => {
    const bytes = frame(1n, 7n, { type: "run_started", run_id: "run-1" });
    const corrupt = Buffer.from(bytes);
    corrupt[corrupt.length - 1] = corrupt[corrupt.length - 1]! ^ 1;
    expect(() => decodeRunnerWal(corrupt)).toThrow("digest mismatch");
    expect(() => decodeRunnerWal(bytes.subarray(0, bytes.length - 1))).toThrow("torn WAL payload");
  });

  test("rejects total, per-payload, and frame-count max plus one", () => {
    expect(() => decodeRunnerWal(Buffer.alloc(MAX_RUNNER_WAL_BYTES + 1))).toThrow("WAL size");

    const oversizedHeader = Buffer.alloc(53);
    oversizedHeader.writeUInt32LE(MAX_RUNNER_WAL_PAYLOAD_BYTES + 1, 0);
    oversizedHeader[4] = 1;
    expect(() => decodeRunnerWal(oversizedHeader)).toThrow("WAL payload length");

    const frames = Array.from({ length: MAX_RUNNER_WAL_FRAMES + 1 }, (_, index) =>
      frame(BigInt(index + 1), 7n, { type: "event" }),
    );
    expect(() => decodeRunnerWal(Buffer.concat(frames))).toThrow("WAL frame count exceeds");
  });

  test("rejects malformed UTF-8 before JSON parsing", () => {
    expect(() => decodeRunnerWal(framePayload(1n, 7n, Buffer.from([0x7b, 0x22, 0xc3, 0x28, 0x22, 0x7d])))).toThrow(
      "not valid UTF-8",
    );
  });

  test("rejects a sequence gap, duplicate, reorder, and reset at a higher fence", () => {
    expect(() => decodeRunnerWal(Buffer.concat([
      frame(1n, 7n, { type: "event" }),
      frame(3n, 7n, { type: "event" }),
    ]))).toThrow("expected 2");
    expect(() => decodeRunnerWal(Buffer.concat([
      frame(1n, 7n, { type: "event" }),
      frame(1n, 7n, { type: "event" }),
    ]))).toThrow("expected 2");
    expect(() => decodeRunnerWal(Buffer.concat([
      frame(2n, 7n, { type: "event" }),
      frame(1n, 7n, { type: "event" }),
    ]))).toThrow("expected 1");
    expect(() => decodeRunnerWal(Buffer.concat([
      frame(1n, 7n, { type: "event" }),
      frame(1n, 8n, { type: "event" }),
    ]))).toThrow("expected 2");
  });

  test("rejects decreasing and stale lower lease epochs", () => {
    expect(() => decodeRunnerWal(Buffer.concat([
      frame(1n, 8n, { type: "event" }),
      frame(2n, 7n, { type: "event" }),
    ]))).toThrow("fence regressed from 8 to 7");
    expect(() => decodeRunnerWal(Buffer.concat([
      frame(1n, 7n, { type: "event" }),
      frame(2n, 11n, { type: "event" }),
      frame(3n, 9n, { type: "event" }),
    ]))).toThrow("fence regressed from 11 to 9");
  });

  test("rejects missing lifecycle IDs and malformed settlement fields", () => {
    expect(() => summarizeRunnerWal(frame(1n, 7n, { type: "run_started" }), "active")).toThrow("invalid run_id");
    expect(() => summarizeRunnerWal(Buffer.concat([
      frame(1n, 7n, { type: "run_started", run_id: "run-1" }),
      frame(2n, 7n, { type: "run_finished", reason: "completed" }),
    ]))).toThrow("invalid run_id");
    expect(() => summarizeRunnerWal(Buffer.concat([
      frame(1n, 7n, { type: "run_started", run_id: " run-1" }),
      frame(2n, 7n, { type: "run_finished", run_id: " run-1", reason: "completed" }),
    ]))).toThrow("invalid run_id");
    expect(() => decodeRunnerWal(frame(1n, 7n, { type: 42 }))).toThrow("invalid type");
  });

  test("rejects an unrelated finish before any start", () => {
    expect(() => summarizeRunnerWal(frame(1n, 7n, {
      type: "run_finished",
      run_id: "run-2",
      reason: "completed",
    }))).toThrow("run_finished precedes run_started");
  });

  test("rejects duplicate lifecycle records and post-finish lifecycle records", () => {
    expect(() => summarizeRunnerWal(Buffer.concat([
      frame(1n, 7n, { type: "run_started", run_id: "run-1" }),
      frame(2n, 7n, { type: "run_started", run_id: "run-1" }),
      frame(3n, 7n, { type: "run_finished", run_id: "run-1", reason: "completed" }),
    ]))).toThrow("more than one run_started");
    expect(() => summarizeRunnerWal(Buffer.concat([
      settled(),
      frame(4n, 7n, { type: "run_finished", run_id: "run-1", reason: "completed" }),
    ]))).toThrow("post-finish lifecycle");
  });

  test("rejects mixed runs and an unrelated finish", () => {
    expect(() => summarizeRunnerWal(Buffer.concat([
      frame(1n, 7n, { type: "run_started", run_id: "run-1" }),
      frame(2n, 7n, { type: "model_step_finished", run_id: "run-2" }),
      frame(3n, 7n, { type: "run_finished", run_id: "run-1", reason: "completed" }),
    ]))).toThrow("mixes run IDs");
    expect(() => summarizeRunnerWal(Buffer.concat([
      frame(1n, 7n, { type: "run_started", run_id: "run-1" }),
      frame(2n, 7n, { type: "run_finished", run_id: "run-2", reason: "completed" }),
    ]))).toThrow("does not match started run");
  });
});

test("accepts Broca additive timestamps without changing WAL semantics", () => {
  const records = (withTimestamps: boolean): Buffer => {
    const timestamp = withTimestamps ? { ts_ms: 1_700_000_000_000 } : {};
    return Buffer.concat([
      frame(1n, 7n, { type: "run_started", run_id: "run-1", ...timestamp }),
      frame(2n, 7n, { type: "run_paused", run_id: "run-1", ...timestamp }),
      frame(3n, 11n, { type: "run_config_refrozen", ...timestamp }),
      frame(4n, 11n, { type: "run_finished", run_id: "run-1", reason: "completed", ...timestamp }),
    ]);
  };

  const legacy = records(false);
  const enriched = records(true);
  const decoded = decodeRunnerWal(enriched);
  expect(decoded.map(({ seq, fence }) => [seq, fence])).toEqual([
    [1n, 7n],
    [2n, 7n],
    [3n, 11n],
    [4n, 11n],
  ]);
  expect(decoded.map(({ record }) => record.ts_ms)).toEqual([
    1_700_000_000_000,
    1_700_000_000_000,
    1_700_000_000_000,
    1_700_000_000_000,
  ]);
  expect(summarizeRunnerWal(enriched)).toEqual(summarizeRunnerWal(legacy));
  expect(summarizeRunnerWal(enriched)).toMatchObject({
    frameCount: 4,
    firstSeq: "1",
    lastSeq: "4",
    firstFence: "7",
    lastFence: "11",
    fenceEpochs: ["7", "11"],
    fenceTransitionCount: 1,
    fenceTransitions: [{ sequence: "3", fromFence: "7", toFence: "11" }],
    recordTypes: ["run_started", "run_paused", "run_config_refrozen", "run_finished"],
    runStartedCount: 1,
    runFinishedCount: 1,
    runIds: ["run-1"],
    runFinishReasons: ["completed"],
  });

  const corrupt = Buffer.from(enriched);
  corrupt[corrupt.length - 1] = corrupt[corrupt.length - 1]! ^ 1;
  expect(() => decodeRunnerWal(corrupt)).toThrow("digest mismatch");
  expect(() => decodeRunnerWal(Buffer.concat([
    frame(1n, 7n, { type: "run_started", run_id: "run-1", ts_ms: 1_700_000_000_000 }),
    frame(3n, 7n, { type: "run_finished", run_id: "run-1", reason: "completed", ts_ms: 1_700_000_000_000 }),
  ]))).toThrow("expected 2");
  expect(() => decodeRunnerWal(Buffer.concat([
    frame(1n, 7n, { type: "run_started", run_id: "run-1", ts_ms: 1_700_000_000_000 }),
    frame(2n, 11n, { type: "run_paused", run_id: "run-1", ts_ms: 1_700_000_000_000 }),
    frame(3n, 9n, { type: "run_finished", run_id: "run-1", reason: "completed", ts_ms: 1_700_000_000_000 }),
  ]))).toThrow("fence regressed from 11 to 9");
  expect(() => summarizeRunnerWal(Buffer.concat([
    frame(1n, 7n, { type: "run_started", run_id: "run-1", ts_ms: 1_700_000_000_000 }),
    frame(2n, 7n, { type: "run_finished", run_id: "run-2", reason: "completed", ts_ms: 1_700_000_000_000 }),
  ]))).toThrow("does not match started run");
});
