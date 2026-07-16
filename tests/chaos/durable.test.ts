import { afterEach, describe, expect, test } from "bun:test";
import {
  appendFileSync,
  fsyncSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import {
  decodeDurableJournalBytes,
  DurableJournal,
  DurableJournalCorruptionError,
  DurableJournalOwnershipError,
  sha256,
} from "../../src/chaos/durable.js";

const roots: string[] = [];

function freshPath(name = "journal.jsonl"): string {
  const root = mkdtempSync(join(tmpdir(), "cke2e-durable-"));
  roots.push(root);
  return join(root, name);
}

function legacyRecord(seq: number, kind: string, fields: Record<string, unknown> = {}): string {
  return JSON.stringify({ seq, at: "2026-01-01T00:00:00.000Z", kind, ...fields });
}

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe("durable journal hardening", () => {
  test("loops until a short-writing syscall persists the complete integrity-framed record", () => {
    const path = freshPath();
    let writes = 0;
    const journal = new DurableJournal(path, {
      write(fd, bytes, offset, length) {
        writes += 1;
        return writeSync(fd, bytes, offset, Math.min(length, 7));
      },
    });
    journal.append("Alpha", { value: "complete" });
    journal.close();

    expect(writes).toBeGreaterThan(1);
    expect(readFileSync(path, "utf8")).toContain('"_journal":{"version":1');
    expect(DurableJournal.read(path)).toMatchObject([{ seq: 1, kind: "Alpha", value: "complete" }]);
  });

  test("returns the exact plain record represented by persisted JSON", () => {
    const path = freshPath();
    const journal = new DurableJournal(path);
    const appended = journal.append("Serialized", {
      nonFinite: Number.NaN,
      omitted: undefined,
      transformed: {
        original: true,
        toJSON() {
          return { persisted: true };
        },
      },
    });
    const persisted = journal.records().at(-1)!;

    expect(appended).toEqual(persisted);
    expect(appended).toMatchObject({
      kind: "Serialized",
      nonFinite: null,
      transformed: { persisted: true },
    });
    expect("omitted" in appended).toBe(false);
    journal.close();
  });

  test("rejects torn tails and same-length bit flips without modifying the evidence", () => {
    const tornPath = freshPath("torn.jsonl");
    const torn = new DurableJournal(tornPath);
    torn.append("Alpha");
    torn.close();
    appendFileSync(tornPath, '{"seq":2');
    const tornBytes = readFileSync(tornPath);
    expect(() => DurableJournal.read(tornPath)).toThrow(DurableJournalCorruptionError);
    expect(readFileSync(tornPath)).toEqual(tornBytes);

    const flippedPath = freshPath("flipped.jsonl");
    const flipped = new DurableJournal(flippedPath);
    flipped.append("Alpha");
    flipped.close();
    const original = readFileSync(flippedPath, "utf8");
    const corrupted = original.replace('"kind":"Alpha"', '"kind":"Omega"');
    expect(corrupted.length).toBe(original.length);
    writeFileSync(flippedPath, corrupted);
    expect(() => DurableJournal.read(flippedPath)).toThrow("checksum mismatch");

    const downgradedPath = freshPath("downgraded-frame.jsonl");
    const downgraded = new DurableJournal(downgradedPath);
    downgraded.append("Alpha");
    downgraded.close();
    const downgradedBytes = readFileSync(downgradedPath, "utf8").replace(',"_journal":', ',"ajournal":');
    writeFileSync(downgradedPath, downgradedBytes);
    expect(() => DurableJournal.read(downgradedPath)).toThrow("integrity frame is missing");
  });

  test("rejects oversized journals, oversized records, and invalid UTF-8 before JSON use", () => {
    const oversizedJournal = freshPath("oversized-journal.jsonl");
    writeFileSync(oversizedJournal, Buffer.alloc(65, 0x20));
    expect(() => DurableJournal.read(oversizedJournal, { maxJournalBytes: 64 })).toThrow("exceeds 64 bytes");

    const oversizedRecord = freshPath("oversized-record.jsonl");
    writeFileSync(oversizedRecord, `${legacyRecord(1, "Alpha", { value: "x".repeat(100) })}\n`);
    expect(() =>
      DurableJournal.read(oversizedRecord, { maxJournalBytes: 1_024, maxRecordBytes: 64 }),
    ).toThrow("record exceeds 64 bytes");

    const invalidUtf8 = freshPath("invalid-utf8.jsonl");
    writeFileSync(invalidUtf8, Buffer.from([0x7b, 0xff, 0x7d, 0x0a]));
    expect(() => DurableJournal.read(invalidUtf8)).toThrow("strict UTF-8 JSON");
  });

  test("rejects duplicate and gapped legacy sequences", () => {
    for (const [name, secondSequence] of [["duplicate", 1], ["gap", 3]] as const) {
      const path = freshPath(`${name}.jsonl`);
      writeFileSync(path, `${legacyRecord(1, "Alpha")}\n${legacyRecord(secondSequence, "Beta")}\n`);
      expect(() => DurableJournal.read(path)).toThrow("duplicate/gapped sequence");
    }
  });

  test("migrates existing JSONL append-only and anchors its exact legacy prefix", () => {
    const path = freshPath();
    writeFileSync(path, `${legacyRecord(1, "legacy")}\n`);
    const journal = new DurableJournal(path);
    journal.append("framed");
    journal.close();
    expect(DurableJournal.read(path).map((record) => record.kind)).toEqual(["legacy", "framed"]);

    const raw = readFileSync(path, "utf8");
    writeFileSync(path, raw.replace('"kind":"legacy"', '"kind":"tamper"'));
    expect(() => DurableJournal.read(path)).toThrow("hash-chain predecessor mismatch");
  });

  test("exact-byte decoding matches path decoding and rejects the same mutation", () => {
    const path = freshPath();
    const journal = new DurableJournal(path);
    journal.append("Alpha", { value: "one" });
    journal.append("Beta", { value: "two" });
    journal.close();

    const bytes = readFileSync(path);
    const fromPath = DurableJournal.read(path);
    const fromBytes = decodeDurableJournalBytes(bytes, "retained journal snapshot");
    expect(fromBytes).toEqual(fromPath);
    expect(fromBytes.every((record) => !("_journal" in record) && !("_journalFormat" in record))).toBe(true);

    const mutated = Buffer.from(bytes.toString("utf8").replace('"kind":"Alpha"', '"kind":"Omega"'));
    expect(() => decodeDurableJournalBytes(mutated, "mutated journal snapshot")).toThrow("checksum mismatch");
    writeFileSync(path, mutated);
    expect(() => DurableJournal.read(path)).toThrow("checksum mismatch");
  });

  test("rejects journals with alternate hard-link paths", () => {
    const path = freshPath();
    const journal = new DurableJournal(path);
    journal.append("Linked");
    journal.close();
    const alias = `${path}.alias`;
    linkSync(path, alias);

    expect(() => DurableJournal.read(path)).toThrow("exactly one hard link");
    expect(() => new DurableJournal(alias)).toThrow("exactly one hard link");
  });

  test("rejects symlinks and keeps using the validated descriptor after path substitution", () => {
    const target = freshPath("target.jsonl");
    const targetJournal = new DurableJournal(target);
    targetJournal.append("Target");
    targetJournal.close();
    const link = join(target, "..", "journal-link.jsonl");
    symlinkSync(target, link);
    expect(() => DurableJournal.read(link)).toThrow();
    expect(() => new DurableJournal(link)).toThrow();
    const special = freshPath("special-directory");
    mkdirSync(special);
    expect(() => DurableJournal.read(special)).toThrow("not a regular file");
    expect(() => new DurableJournal(special)).toThrow();

    const path = freshPath("substitution.jsonl");
    const journal = new DurableJournal(path);
    journal.append("BeforeRename");
    const retainedPath = `${path}.retained`;
    renameSync(path, retainedPath);
    writeFileSync(path, "replacement bytes");
    journal.append("AfterRename");
    expect(journal.records().map((record) => record.kind)).toEqual(["BeforeRename", "AfterRename"]);
    expect(readFileSync(path, "utf8")).toBe("replacement bytes");
    journal.close();
    expect(DurableJournal.read(retainedPath).map((record) => record.kind)).toEqual(["BeforeRename", "AfterRename"]);
  });

  test("poisons a writer after partial-write or fsync failure and preserves uncertain bytes", () => {
    const partialPath = freshPath("partial-write.jsonl");
    let writeCalls = 0;
    const partial = new DurableJournal(partialPath, {
      write(fd, bytes, offset, length) {
        writeCalls += 1;
        if (writeCalls > 1) throw new Error("injected write failure");
        return writeSync(fd, bytes, offset, Math.min(length, 8));
      },
    });
    expect(() => partial.append("Partial")).toThrow("persistence became uncertain");
    const partialBytes = readFileSync(partialPath);
    expect(partialBytes.byteLength).toBe(8);
    expect(() => partial.append("Retry")).toThrow("writer is poisoned");
    partial.close();
    expect(readFileSync(partialPath)).toEqual(partialBytes);
    expect(() => DurableJournal.read(partialPath)).toThrow("torn or truncated");

    const syncPath = freshPath("sync-failure.jsonl");
    let syncCalls = 0;
    const unsynced = new DurableJournal(syncPath, {
      sync(fd) {
        syncCalls += 1;
        if (syncCalls === 2) throw new Error("injected fsync failure");
        fsyncSync(fd);
      },
    });
    expect(() => unsynced.append("Unsynced")).toThrow("persistence became uncertain");
    expect(() => unsynced.append("Retry")).toThrow("writer is poisoned");
    expect(() => unsynced.close()).not.toThrow();
  });

  test("requires append's exact canonical timestamp format", () => {
    const path = freshPath();
    writeFileSync(path, `${JSON.stringify({ seq: 1, at: "2026-01-01T00:00:00Z", kind: "Alpha" })}\n`);
    expect(() => DurableJournal.read(path)).toThrow("timestamp");
  });

  test("treats malformed and stale ownership files as busy instead of stealing them", () => {
    const path = freshPath();
    const lockRoot = join(tmpdir(), "cortexkit-durable-journal-locks");
    mkdirSync(lockRoot, { recursive: true, mode: 0o700 });
    const lockPath = join(lockRoot, `${sha256(resolve(path))}.lock`);
    writeFileSync(lockPath, JSON.stringify({
      version: 1,
      pid: process.pid,
      token: `${process.pid}-${"a".repeat(32)}`,
      path: resolve(path),
      unexpected: true,
    }), { mode: 0o600 });
    try {
      expect(() => new DurableJournal(path)).toThrow(DurableJournalOwnershipError);
      unlinkSync(lockPath);
      const stalePid = 2_147_483_647;
      writeFileSync(lockPath, JSON.stringify({
        version: 1,
        pid: stalePid,
        token: `${stalePid}-${"b".repeat(32)}`,
        path: resolve(path),
      }), { mode: 0o600 });
      expect(() => new DurableJournal(path)).toThrow(DurableJournalOwnershipError);
    } finally {
      rmSync(lockPath, { force: true });
    }
  });

  test("excludes simultaneous writers in one process and releases ownership on close", () => {
    const path = freshPath();
    const first = new DurableJournal(path);
    expect(() => new DurableJournal(path)).toThrow(DurableJournalOwnershipError);
    first.close();
    const reopened = new DurableJournal(path);
    reopened.close();
  });

  test("excludes a writer held by another process", async () => {
    const path = freshPath();
    const modulePath = join(process.cwd(), "src/chaos/durable.ts");
    const script = `
      const { DurableJournal } = await import(process.env.DURABLE_MODULE);
      const journal = new DurableJournal(process.env.JOURNAL_PATH);
      console.log("ready");
      await Bun.stdin.text();
      journal.close();
    `;
    const child = Bun.spawn([process.execPath, "-e", script], {
      env: { ...process.env, DURABLE_MODULE: modulePath, JOURNAL_PATH: path },
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
    });
    const reader = child.stdout.getReader();
    try {
      const ready = await reader.read();
      expect(Buffer.from(ready.value ?? []).toString("utf8")).toContain("ready");
      expect(() => new DurableJournal(path)).toThrow(DurableJournalOwnershipError);
    } finally {
      child.stdin.end();
      await child.exited;
      reader.releaseLock();
    }
    const reopened = new DurableJournal(path);
    reopened.close();
  });
});
