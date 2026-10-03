import { createHash } from "node:crypto";
import { describe, expect, test } from "bun:test";

import {
  decodeRunnerWal,
  MAX_RUNNER_WAL_BYTES,
  MAX_RUNNER_WAL_FRAMES,
  MAX_RUNNER_WAL_PAYLOAD_BYTES,
  summarizeSingleRunWal,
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
    frame(3n, 7n, {
      type: "run_finished",
      reason: "completed",
      ts_ms: 1_700_000_000_000,
      usage: { input_tokens: 1, output_tokens: 1 },
      retries_used: 0,
    }),
  ]);
}

describe("runner WAL decoder and single-run summarizer", () => {
  test("accepts the shipped Broca settlement where run_finished omits run_id", () => {
    const bytes = settled();
    const decoded = decodeRunnerWal(bytes);
    expect(decoded).toHaveLength(3);
    expect(decoded[2]?.record).toEqual({
      type: "run_finished",
      reason: "completed",
      ts_ms: 1_700_000_000_000,
      usage: { input_tokens: 1, output_tokens: 1 },
      retries_used: 0,
    });
    expect(summarizeSingleRunWal(bytes, "run-1")).toMatchObject({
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
      runId: "run-1",
      runIds: ["run-1"],
      runFinishReasons: ["completed"],
    });
  });

  test("accepts Broca's per-attempt evidence record inside a settled run", () => {
    // Copied verbatim from a production Broca WAL (broca v0.3.122), not typed by hand. Broca
    // began writing one of these per transport attempt in that release, before the step's
    // model_step_finished. C03 reads real Broca WALs, so a decoder or summarizer that rejected
    // an unfamiliar record type would break on every WAL Broca writes from that release on.
    const attemptRecord =
      '{"type":"model_attempt_finished","step_id":1,"attempt":0,"request_body_len":535,' +
      '"request_body_sha256":"0befd72024af63efa6ae4825f16bf95f5213669c1208c7ed0d4dcffa74406b6d",' +
      '"http_status":200,"content_type":"text/event-stream; charset=utf-8","response_body_len":2647,' +
      '"response_body_sha256":"4079a8d6d1839d108b38204989420f51f1e229b38f0bf627269f055eb3ff8a96",' +
      '"outcome":"complete","ts_ms":1790283054891}';
    const bytes = Buffer.concat([
      frame(1n, 7n, { type: "run_started", run_id: "run-1" }),
      framePayload(2n, 7n, Buffer.from(attemptRecord)),
      frame(3n, 7n, { type: "model_step_finished", run_id: "run-1" }),
      frame(4n, 7n, { type: "run_finished", reason: "completed" }),
    ]);
    expect(decodeRunnerWal(bytes)[1]?.record).toEqual(JSON.parse(attemptRecord));
    expect(summarizeSingleRunWal(bytes, "run-1")).toMatchObject({
      frameCount: 4,
      runId: "run-1",
      runFinishReasons: ["completed"],
    });
  });

  test("accepts a matching optional run_id on an additive run_finished record", () => {
    const bytes = Buffer.concat([
      frame(1n, 7n, { type: "run_started", run_id: "run-1" }),
      frame(2n, 7n, { type: "run_finished", run_id: "run-1", reason: "completed" }),
    ]);
    expect(summarizeSingleRunWal(bytes, "run-1")).toMatchObject({ runId: "run-1", runFinishReasons: ["completed"] });
  });

  test("decodes valid multi-episode WALs while the C03 summarizer rejects them", () => {
    const bytes = Buffer.concat([
      frame(1n, 7n, { type: "run_started", run_id: "run-1" }),
      frame(2n, 7n, { type: "model_step_finished", run_id: "run-1" }),
      frame(3n, 7n, { type: "run_finished", reason: "completed" }),
      frame(4n, 11n, { type: "run_started", run_id: "run-2" }),
      frame(5n, 11n, { type: "model_step_finished", run_id: "run-2" }),
      frame(6n, 11n, { type: "run_finished", reason: "completed" }),
    ]);
    expect(decodeRunnerWal(bytes).map(({ record }) => record.type)).toEqual([
      "run_started",
      "model_step_finished",
      "run_finished",
      "run_started",
      "model_step_finished",
      "run_finished",
    ]);
    expect(() => summarizeSingleRunWal(bytes, "run-1")).toThrow("single-run WAL has more than one run_started");
  });

  test("accepts increasing lease epochs while preserving one run and global sequence", () => {
    const bytes = Buffer.concat([
      frame(1n, 7n, { type: "run_started", run_id: "run-1" }),
      frame(2n, 7n, { type: "model_step_started", run_id: "run-1" }),
      frame(3n, 11n, { type: "model_step_finished", run_id: "run-1" }),
      frame(4n, 11n, { type: "run_finished", reason: "completed" }),
    ]);
    expect(decodeRunnerWal(bytes).map(({ fence }) => fence)).toEqual([7n, 7n, 11n, 11n]);
    expect(summarizeSingleRunWal(bytes, "run-1")).toMatchObject({
      firstFence: "7",
      lastFence: "11",
      fenceEpochs: ["7", "11"],
      fenceTransitionCount: 1,
      fenceTransitions: [{ sequence: "3", fromFence: "7", toFence: "11" }],
      runIds: ["run-1"],
    });
  });

  test("accepts an explicitly active single-run lifecycle without a finish", () => {
    const bytes = Buffer.concat([
      frame(1n, 7n, { type: "run_started", run_id: "run-1" }),
      frame(2n, 7n, { type: "model_step_started", run_id: "run-1" }),
    ]);
    expect(summarizeSingleRunWal(bytes, "run-1", "active")).toMatchObject({
      runStartedCount: 1,
      runFinishedCount: 0,
      runIds: ["run-1"],
      runFinishReasons: [],
    });
    expect(() => summarizeSingleRunWal(bytes, "run-1")).toThrow("settled WAL must contain exactly one run_finished");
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

  test("rejects missing or invalid run_started IDs and finish reasons", () => {
    expect(() => summarizeSingleRunWal(frame(1n, 7n, { type: "run_started" }), "run-1", "active")).toThrow("invalid run_id");
    expect(() => summarizeSingleRunWal(frame(1n, 7n, { type: "run_started", run_id: " run-1" }), "run-1", "active")).toThrow(
      "invalid run_id",
    );
    expect(() => summarizeSingleRunWal(Buffer.concat([
      frame(1n, 7n, { type: "run_started", run_id: "run-1" }),
      frame(2n, 7n, { type: "run_finished" }),
    ]), "run-1")).toThrow("invalid reason");
    expect(() => summarizeSingleRunWal(Buffer.concat([
      frame(1n, 7n, { type: "run_started", run_id: "run-1" }),
      frame(2n, 7n, { type: "run_finished", reason: " completed" }),
    ]), "run-1")).toThrow("invalid reason");
    expect(() => decodeRunnerWal(frame(1n, 7n, { type: 42 }))).toThrow("invalid type");
  });

  test("rejects a finish before any start and an unexpected started run", () => {
    expect(() => summarizeSingleRunWal(frame(1n, 7n, {
      type: "run_finished",
      reason: "completed",
    }), "run-1")).toThrow("run_finished precedes run_started");
    expect(() => summarizeSingleRunWal(settled(), "run-2")).toThrow("does not match expected run");
  });

  test("rejects duplicate lifecycle records and records outside the single-run episode", () => {
    expect(() => summarizeSingleRunWal(Buffer.concat([
      frame(1n, 7n, { type: "run_started", run_id: "run-1" }),
      frame(2n, 7n, { type: "run_started", run_id: "run-1" }),
      frame(3n, 7n, { type: "run_finished", reason: "completed" }),
    ]), "run-1")).toThrow("single-run WAL has more than one run_started");
    expect(() => summarizeSingleRunWal(Buffer.concat([
      frame(1n, 7n, { type: "model_step_started" }),
      frame(2n, 7n, { type: "run_started", run_id: "run-1" }),
      frame(3n, 7n, { type: "run_finished", reason: "completed" }),
    ]), "run-1")).toThrow("single-run WAL has a pre-start record");
    expect(() => summarizeSingleRunWal(Buffer.concat([
      settled(),
      frame(4n, 7n, { type: "model_step_finished" }),
    ]), "run-1")).toThrow("single-run WAL has a post-finish record");
  });

  test("rejects invalid or mismatched optional run IDs", () => {
    expect(() => decodeRunnerWal(Buffer.concat([
      frame(1n, 7n, { type: "run_started", run_id: "run-1" }),
      frame(2n, 7n, { type: "run_finished", run_id: " run-1", reason: "completed" }),
    ]))).toThrow("invalid run_id");
    expect(() => summarizeSingleRunWal(Buffer.concat([
      frame(1n, 7n, { type: "run_started", run_id: "run-1" }),
      frame(2n, 7n, { type: "model_step_finished", run_id: "run-2" }),
      frame(3n, 7n, { type: "run_finished", reason: "completed" }),
    ]), "run-1")).toThrow("does not match active run");
    expect(() => summarizeSingleRunWal(Buffer.concat([
      frame(1n, 7n, { type: "run_started", run_id: "run-1" }),
      frame(2n, 7n, { type: "run_finished", run_id: "run-2", reason: "completed" }),
    ]), "run-1")).toThrow("does not match active run");
  });

  test("accepts additive timestamps without changing single-run WAL semantics", () => {
    const records = (withTimestamps: boolean): Buffer => {
      const timestamp = withTimestamps ? { ts_ms: 1_700_000_000_000 } : {};
      return Buffer.concat([
        frame(1n, 7n, { type: "run_started", run_id: "run-1", ...timestamp }),
        frame(2n, 7n, { type: "model_step_started", run_id: "run-1", ...timestamp }),
        frame(3n, 11n, { type: "run_config_refrozen", ...timestamp }),
        frame(4n, 11n, { type: "run_finished", reason: "completed", ...timestamp }),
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
    expect(summarizeSingleRunWal(enriched, "run-1")).toEqual(summarizeSingleRunWal(legacy, "run-1"));
    expect(summarizeSingleRunWal(enriched, "run-1")).toMatchObject({
      frameCount: 4,
      firstSeq: "1",
      lastSeq: "4",
      firstFence: "7",
      lastFence: "11",
      fenceEpochs: ["7", "11"],
      fenceTransitionCount: 1,
      fenceTransitions: [{ sequence: "3", fromFence: "7", toFence: "11" }],
      recordTypes: ["run_started", "model_step_started", "run_config_refrozen", "run_finished"],
      runStartedCount: 1,
      runFinishedCount: 1,
      runId: "run-1",
      runIds: ["run-1"],
      runFinishReasons: ["completed"],
    });

    const corrupt = Buffer.from(enriched);
    corrupt[corrupt.length - 1] = corrupt[corrupt.length - 1]! ^ 1;
    expect(() => decodeRunnerWal(corrupt)).toThrow("digest mismatch");
    expect(() => decodeRunnerWal(Buffer.concat([
      frame(1n, 7n, { type: "run_started", run_id: "run-1", ts_ms: 1_700_000_000_000 }),
      frame(3n, 7n, { type: "run_finished", reason: "completed", ts_ms: 1_700_000_000_000 }),
    ]))).toThrow("expected 2");
    expect(() => decodeRunnerWal(Buffer.concat([
      frame(1n, 7n, { type: "run_started", run_id: "run-1", ts_ms: 1_700_000_000_000 }),
      frame(2n, 11n, { type: "model_step_started", run_id: "run-1", ts_ms: 1_700_000_000_000 }),
      frame(3n, 9n, { type: "run_finished", reason: "completed", ts_ms: 1_700_000_000_000 }),
    ]))).toThrow("fence regressed from 11 to 9");
  });
});

// Broca writes a second frame kind into the same stream: a fixed 16-byte session lineage identity
// marked with version 2, added upstream by broca 424f88d6. The floating cross-module gate caught it
// as `unsupported WAL framing version 2` after broca moved, which is the decoder failing CLOSED and
// therefore correct -- but it made every C03 run unreadable.
//
// These pin the two halves that matter. The frame must be SKIPPED rather than decoded as a record,
// because version 2 selects a frame SHAPE and not a format revision: bumping FRAMING_VERSION to 2
// would have made the error disappear while decoding every lineage frame as a record and every
// record as an unknown version. And skipping must not mean trusting -- an unvalidated skip is a hole
// whose entry condition an attacker chooses by setting one byte.
function lineageFrame(id: Buffer, seq = 0n, fence = 0n, declaredLen = id.length): Buffer {
  const header = Buffer.alloc(53);
  header.writeUInt32LE(declaredLen, 0);
  header[4] = 2;
  header.writeBigUInt64LE(seq, 5);
  header.writeBigUInt64LE(fence, 13);
  const digest = createHash("sha256")
    .update(Buffer.from([2]))
    .update(header.subarray(5, 13))
    .update(header.subarray(13, 21))
    .update(id)
    .digest();
  digest.copy(header, 21);
  return Buffer.concat([header, id]);
}

describe("broca lineage frames", () => {
  const lineageId = Buffer.alloc(16, 0xab);

  test("a lineage frame is skipped without consuming a record sequence number", () => {
    // Interleaved deliberately: upstream writes it on every append, so it can precede, follow or
    // sit between records. If it consumed a sequence number the contiguity check would reject the
    // records that follow it, which is the failure this ordering would expose.
    const wal = Buffer.concat([
      lineageFrame(lineageId),
      frame(1n, 7n, { type: "run_started", run_id: "run-1" }),
      lineageFrame(lineageId),
      frame(2n, 7n, { type: "model_step_finished", run_id: "run-1" }),
    ]);
    const decoded = decodeRunnerWal(wal);
    expect(decoded.map((entry) => entry.seq)).toEqual([1n, 2n]);
    expect(decoded.map((entry) => (entry.record as { type: string }).type)).toEqual([
      "run_started",
      "model_step_finished",
    ]);
  });

  test("a lineage frame with a forged digest is rejected", () => {
    const wal = lineageFrame(lineageId);
    wal[25] = wal[25]! ^ 0xff;
    expect(() => decodeRunnerWal(wal)).toThrow(/lineage digest mismatch/);
  });

  test("a lineage frame claiming a record sequence number is rejected", () => {
    // seq and fence are zero BY CONSTRUCTION upstream. A frame carrying nonzero values is either
    // corruption or an attempt to influence the sequence checks from a frame that skips them.
    expect(() => decodeRunnerWal(lineageFrame(lineageId, 4n, 0n))).toThrow(/expected 0\/0/);
    expect(() => decodeRunnerWal(lineageFrame(lineageId, 0n, 9n))).toThrow(/expected 0\/0/);
  });

  test("a lineage frame of the wrong length is rejected", () => {
    expect(() => decodeRunnerWal(lineageFrame(Buffer.alloc(24, 0xab)))).toThrow(/expected 16/);
  });

  test("a file whose lineage frames name two different sessions is rejected", () => {
    // Each frame here is individually valid (right length, zero seq/fence, correct digest), so only a
    // comparison ACROSS frames can catch this. Broca refuses such a file as ConflictingLineageIds; a
    // decoder that accepted it would splice two sessions' records into one run.
    const otherId = Buffer.alloc(16, 0xcd);
    const wal = Buffer.concat([
      lineageFrame(lineageId),
      frame(1n, 7n, { type: "run_started", run_id: "run-1" }),
      lineageFrame(otherId),
    ]);
    expect(() => decodeRunnerWal(wal)).toThrow(/names lineage cdcd.*already named abab/);
  });
});

// A third frame kind (broca framing.rs, GATED_FRAMING_VERSION = 3): an ordinary record that
// consumes a sequence number like version 1, with its payload wrapped as
// {"requires": [...], "record": ...}. Before this decoder knew it, every WAL broca wrote with one
// was refused as `unsupported WAL framing version 3`, which made the local chaos run (C03) that
// reads broca's WAL fail.
function gatedFrame(
  seq: bigint,
  fence: bigint,
  envelope: unknown,
  digestVersion = 3,
): Buffer {
  const payload = Buffer.from(JSON.stringify(envelope));
  const header = Buffer.alloc(53);
  header.writeUInt32LE(payload.length, 0);
  header[4] = 3;
  header.writeBigUInt64LE(seq, 5);
  header.writeBigUInt64LE(fence, 13);
  const digest = createHash("sha256")
    .update(Buffer.from([digestVersion]))
    .update(header.subarray(5, 13))
    .update(header.subarray(13, 21))
    .update(payload)
    .digest();
  digest.copy(header, 21);
  return Buffer.concat([header, payload]);
}

describe("broca gated frames", () => {
  const requires = ["dispatch-module/v1", "scope/v1"];

  test("a gated record is unwrapped, keeps its sequence slot and reports what it requires", () => {
    // Interleaved with version-1 records: if a gated frame did not consume a sequence number, or
    // consumed two, the contiguity check would reject the record after it.
    const wal = Buffer.concat([
      gatedFrame(1n, 7n, { requires, record: { type: "run_started", run_id: "run-1" } }),
      frame(2n, 7n, { type: "model_step_finished", run_id: "run-1" }),
      frame(3n, 7n, {
        type: "run_finished",
        reason: "completed",
        ts_ms: 1_700_000_000_000,
        usage: { input_tokens: 1, output_tokens: 1 },
        retries_used: 0,
      }),
    ]);
    const decoded = decodeRunnerWal(wal);
    expect(decoded.map((entry) => entry.seq)).toEqual([1n, 2n, 3n]);
    expect(decoded[0]!.record).toEqual({ type: "run_started", run_id: "run-1" });
    expect(decoded[0]!.requires).toEqual(requires);
    expect(decoded[1]!.requires).toBeUndefined();
    // The run lifecycle is read from the unwrapped record, so a gated run_started still opens it.
    expect(summarizeSingleRunWal(wal, "run-1")).toMatchObject({ runId: "run-1", runFinishReasons: ["completed"] });
  });

  test("a gated frame whose digest was computed as version 1 is rejected", () => {
    // Version 3 is the first hashed byte. A decoder hashing 1 would accept a frame whose version
    // byte was changed after signing, so the digest must be checked with the frame's own version.
    const wal = gatedFrame(1n, 7n, { requires, record: { type: "run_started", run_id: "run-1" } }, 1);
    expect(() => decodeRunnerWal(wal)).toThrow(/digest mismatch at sequence 1/);
  });

  test("gated envelopes that broca never writes are rejected", () => {
    const record = { type: "run_started", run_id: "run-1" };
    const cases: Array<[unknown, RegExp]> = [
      [{ requires: [], record }, /no requires list/],
      [{ record }, /no requires list/],
      [{ requires: ["scope/v1", "dispatch-module/v1"], record }, /not sorted and unique/],
      [{ requires: ["scope/v1", "scope/v1"], record }, /not sorted and unique/],
      [{ requires: ["Scope"], record }, /invalid feature name at requires\[0\]/],
      [{ requires }, /has no record/],
      [[requires, record], /is not a JSON object/],
    ];
    for (const [envelope, error] of cases) {
      expect(() => decodeRunnerWal(gatedFrame(1n, 7n, envelope))).toThrow(error);
    }
  });

  test("an unwrapped record still gets the version-1 record checks", () => {
    expect(() => decodeRunnerWal(gatedFrame(1n, 7n, { requires, record: ["not", "an", "object"] }))).toThrow(
      /WAL record 1 is not a JSON object/,
    );
  });
});
