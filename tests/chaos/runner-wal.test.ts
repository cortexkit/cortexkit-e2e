import { createHash } from "node:crypto";
import { describe, expect, test } from "bun:test";

import { decodeRunnerWal, summarizeRunnerWal } from "../../src/chaos/runner-wal.js";

function frame(seq: bigint, fence: bigint, record: Record<string, unknown>): Buffer {
  const payload = Buffer.from(JSON.stringify(record));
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

describe("runner WAL decoder", () => {
  test("verifies frames and derives run cardinality", () => {
    const bytes = Buffer.concat([
      frame(1n, 7n, { type: "run_started", run_id: "run-1" }),
      frame(2n, 7n, { type: "model_step_finished" }),
      frame(3n, 7n, { type: "run_finished", reason: "completed" }),
    ]);
    expect(decodeRunnerWal(bytes)).toHaveLength(3);
    expect(summarizeRunnerWal(bytes)).toMatchObject({
      frameCount: 3,
      firstSeq: "1",
      lastSeq: "3",
      runStartedCount: 1,
      runFinishedCount: 1,
      runIds: ["run-1"],
      runFinishReasons: ["completed"],
    });
  });

  test("rejects a corrupt payload and a torn tail", () => {
    const bytes = frame(1n, 7n, { type: "run_started", run_id: "run-1" });
    const corrupt = Buffer.from(bytes);
    corrupt[corrupt.length - 1] = corrupt[corrupt.length - 1]! ^ 1;
    expect(() => decodeRunnerWal(corrupt)).toThrow("digest mismatch");
    expect(() => decodeRunnerWal(bytes.subarray(0, bytes.length - 1))).toThrow("torn WAL payload");
  });
});
