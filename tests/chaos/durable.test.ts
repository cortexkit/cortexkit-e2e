import { afterEach, describe, expect, test } from "bun:test";
import {
  appendFileSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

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

const processTimeoutMs = 5_000;
const durableModuleUrl = pathToFileURL(join(process.cwd(), "src/chaos/durable.ts")).href;

async function bounded<T>(promise: Promise<T>, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<T>((_resolve, reject) => {
        timer = setTimeout(() => reject(new Error(`${label} timed out after ${processTimeoutMs}ms`)), processTimeoutMs);
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

async function readChildLine(stream: ReadableStream<Uint8Array>, label: string): Promise<string> {
  const reader = stream.getReader();
  let bytes = Buffer.alloc(0);
  try {
    for (;;) {
      const next = await bounded(reader.read(), label);
      if (next.done) throw new Error(`${label} exited before producing a complete line`);
      bytes = Buffer.concat([bytes, Buffer.from(next.value)]);
      const newline = bytes.indexOf(0x0a);
      if (newline >= 0) return bytes.subarray(0, newline).toString("utf8");
    }
  } finally {
    reader.releaseLock();
  }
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
      infinity: Number.POSITIVE_INFINITY,
      omitted: undefined,
      transformed: {
        original: true,
        toJSON() {
          return { persisted: true };
        },
      },
    });
    const persisted = journal.records().at(-1)!;

    expect(appended.record).toEqual(persisted);
    expect(appended.record).toMatchObject({
      kind: "Serialized",
      nonFinite: null,
      infinity: null,
      transformed: { persisted: true },
    });
    expect("omitted" in appended.record).toBe(false);
    const serializedResult = JSON.stringify(appended);
    expect(Object.isFrozen(appended)).toBe(true);
    expect(Object.isFrozen(appended.record)).toBe(true);
    expect(Object.isFrozen(appended.record.transformed)).toBe(true);
    expect(Object.isFrozen(appended.position)).toBe(true);
    expect(Object.isFrozen(appended.position.fileIdentity)).toBe(true);
    expect(() => {
      (appended.record.transformed as { persisted: boolean }).persisted = false;
    }).toThrow(TypeError);
    expect(() => {
      (appended.position as { sequence: number }).sequence = 99;
    }).toThrow(TypeError);
    expect(JSON.stringify(appended)).toBe(serializedResult);

    const prototypeFields = JSON.parse('{"__proto__":{"polluted":true}}') as Record<string, unknown>;
    const prototypeResult = journal.append("Prototype", prototypeFields);
    expect(prototypeResult.record).toEqual(journal.records().at(-1)!);
    expect(Object.hasOwn(prototypeResult.record, "__proto__")).toBe(true);
    expect(({} as { polluted?: boolean }).polluted).toBeUndefined();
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
    const legacy = legacyRecord(1, "legacy");
    writeFileSync(path, `${legacy}\n`);
    const journal = new DurableJournal(path);
    const appended = journal.append("framed");
    journal.close();
    expect(DurableJournal.read(path).map((record) => record.kind)).toEqual(["legacy", "framed"]);

    const lines = readFileSync(path, "utf8").trimEnd().split("\n");
    const frame = (JSON.parse(lines[1]!) as { _journal: { previous: string; checksum: string } })._journal;
    const expectedLegacyHead = sha256(Buffer.concat([
      Buffer.from("durable-journal-legacy-v1\0"),
      Buffer.from("0".repeat(64)),
      Buffer.from("\0"),
      Buffer.from(legacy),
    ]));
    expect(frame.previous).toBe(expectedLegacyHead);
    expect(appended.position.startOffset).toBe(Buffer.byteLength(`${legacy}\n`));
    expect(appended.position.headDigest).toBe(frame.checksum);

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

  test("returns a position matching exact framed bytes, decoder output, and file identity", () => {
    const path = freshPath();
    const journal = new DurableJournal(path);
    const first = journal.append("Alpha", { value: "one" });
    const second = journal.append("Beta", { value: "two" });
    journal.close();

    const bytes = readFileSync(path);
    const metadata = lstatSync(path, { bigint: true });
    const framedBytes = bytes.subarray(second.position.startOffset, second.position.endOffset);
    const frameObject = JSON.parse(framedBytes.subarray(0, -1).toString("utf8")) as {
      _journal: { checksum: string };
    };
    expect(first.position.startOffset).toBe(0);
    expect(first.position.endOffset).toBe(second.position.startOffset);
    expect(second.position.endOffset).toBe(bytes.byteLength);
    expect(second.position.framedLength).toBe(framedBytes.byteLength);
    expect(second.position.frameDigest).toBe(sha256(framedBytes));
    expect(second.position.headDigest).toBe(frameObject._journal.checksum);
    expect(second.position.fileIdentity).toEqual({
      device: metadata.dev.toString(),
      inode: metadata.ino.toString(),
    });
    expect(() => decodeDurableJournalBytes(framedBytes, "isolated second frame")).toThrow();
    expect(decodeDurableJournalBytes(bytes, "position snapshot").at(-1)).toEqual(second.record);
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

  test("rejects symlinks and path substitution after opening the validated descriptor", () => {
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
    expect(() => journal.append("AfterRename")).toThrow("identity or metadata changed");
    expect(readFileSync(path, "utf8")).toBe("replacement bytes");
    journal.close();
    expect(DurableJournal.read(retainedPath).map((record) => record.kind)).toEqual(["BeforeRename"]);
  });

  test("poisons a writer after partial, altered, or unsynced writes and preserves uncertain bytes", () => {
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

    const alteredPath = freshPath("altered-write.jsonl");
    let alteredOnce = false;
    const altered = new DurableJournal(alteredPath, {
      write(fd, bytes, offset, length) {
        if (!alteredOnce) {
          bytes[offset] = 0x5b;
          alteredOnce = true;
        }
        return writeSync(fd, bytes, offset, length);
      },
    });
    expect(() => altered.append("Altered")).toThrow("persistence became uncertain");
    expect(() => altered.append("Retry")).toThrow("writer is poisoned");
    altered.close();
    expect(readFileSync(alteredPath).at(0)).toBe(0x5b);
  });

  test("requires append's exact canonical timestamp format", () => {
    const path = freshPath();
    writeFileSync(path, `${JSON.stringify({ seq: 1, at: "2026-01-01T00:00:00Z", kind: "Alpha" })}\n`);
    expect(() => DurableJournal.read(path)).toThrow("timestamp");
  });

  test("excludes simultaneous writers in one process and releases ownership on close", () => {
    const path = freshPath();
    const first = new DurableJournal(path);
    expect(() => new DurableJournal(path)).toThrow(DurableJournalOwnershipError);
    first.close();
    const reopened = new DurableJournal(path);
    reopened.close();
  });

  test("rejects a cross-process competitor and releases ownership after normal close", async () => {
    const path = freshPath();
    const script = `
      const { DurableJournal } = await import(process.env.DURABLE_MODULE);
      const journal = new DurableJournal(process.env.JOURNAL_PATH);
      console.log("ready");
      await Bun.stdin.text();
      journal.close();
    `;
    const child = Bun.spawn([process.execPath, "-e", script], {
      env: { ...process.env, DURABLE_MODULE: durableModuleUrl, JOURNAL_PATH: path },
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
    });
    try {
      expect(await readChildLine(child.stdout, "active journal owner")).toBe("ready");
      expect(() => new DurableJournal(path)).toThrow(DurableJournalOwnershipError);
    } finally {
      child.stdin.end();
      try {
        await bounded(child.exited, "normal journal owner exit");
      } catch (error) {
        child.kill("SIGKILL");
        await bounded(child.exited, "forced journal owner cleanup");
        throw error;
      }
    }
    const reopened = new DurableJournal(path);
    reopened.close();
  });

  test("SIGKILL releases ownership without deleting lock artifacts or committed bytes", async () => {
    const path = freshPath();
    const sentinel = `${path}.lock`;
    writeFileSync(sentinel, "not journal ownership");
    const script = `
      const { DurableJournal } = await import(process.env.DURABLE_MODULE);
      const journal = new DurableJournal(process.env.JOURNAL_PATH);
      const appended = journal.append("BeforeCrash");
      console.log(JSON.stringify({ sequence: appended.position.sequence }));
      await Bun.stdin.text();
    `;
    const child = Bun.spawn([process.execPath, "-e", script], {
      env: { ...process.env, DURABLE_MODULE: durableModuleUrl, JOURNAL_PATH: path },
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
    });
    try {
      expect(JSON.parse(await readChildLine(child.stdout, "crashing journal owner"))).toEqual({ sequence: 1 });
      child.kill("SIGKILL");
      await bounded(child.exited, "crashing journal owner exit");
    } finally {
      if (child.exitCode === null) {
        child.kill("SIGKILL");
        await bounded(child.exited, "crashing journal owner cleanup");
      }
    }

    const reopened = new DurableJournal(path);
    const appended = reopened.append("AfterCrash");
    reopened.close();
    expect(appended.position.sequence).toBe(2);
    expect(DurableJournal.read(path).map((record) => record.kind)).toEqual(["BeforeCrash", "AfterCrash"]);
    expect(readFileSync(sentinel, "utf8")).toBe("not journal ownership");
  });

  test("two released contenders cannot both append the same sequence", async () => {
    const path = freshPath();
    const script = `
      const input = Bun.stdin.stream().getReader();
      await input.read();
      let journal;
      try {
        const { DurableJournal } = await import(process.env.DURABLE_MODULE);
        journal = new DurableJournal(process.env.JOURNAL_PATH);
        const result = journal.append("Contender", { contender: process.env.CONTENDER });
        console.log(JSON.stringify({ status: "appended", sequence: result.position.sequence }));
        await input.read();
        journal.close();
      } catch (error) {
        try { journal?.close(); } catch {}
        console.log(JSON.stringify({ status: error.name }));
      }
    `;
    const spawn = (contender: string) => Bun.spawn([process.execPath, "-e", script], {
      env: { ...process.env, DURABLE_MODULE: durableModuleUrl, JOURNAL_PATH: path, CONTENDER: contender },
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
    });
    const first = spawn("first");
    const second = spawn("second");
    try {
      first.stdin.write("go\n");
      second.stdin.write("go\n");
      await Promise.all([first.stdin.flush(), second.stdin.flush()]);
      const outcomes = await Promise.all([
        readChildLine(first.stdout, "first journal contender"),
        readChildLine(second.stdout, "second journal contender"),
      ]).then((lines) => lines.map((line) => JSON.parse(line) as { status: string; sequence?: number }));
      expect(outcomes.filter((outcome) => outcome.status === "appended")).toEqual([
        expect.objectContaining({ status: "appended", sequence: 1 }),
      ]);
      expect(outcomes.filter((outcome) => outcome.status === "DurableJournalOwnershipError")).toHaveLength(1);
    } finally {
      try {
        first.stdin.end();
      } catch {
        // A losing contender may already have closed its input pipe.
      }
      try {
        second.stdin.end();
      } catch {
        // A losing contender may already have closed its input pipe.
      }
      const cleanupErrors: unknown[] = [];
      for (const [child, label] of [[first, "first"], [second, "second"]] as const) {
        try {
          await bounded(child.exited, `${label} contender exit`);
        } catch (error) {
          child.kill("SIGKILL");
          try {
            await bounded(child.exited, `${label} contender cleanup`);
          } catch (cleanupError) {
            cleanupErrors.push(cleanupError);
          }
          cleanupErrors.push(error);
        }
      }
      if (cleanupErrors.length > 0) throw new AggregateError(cleanupErrors, "failed to clean up journal contenders");
    }
    expect(DurableJournal.read(path).map((record) => record.seq)).toEqual([1]);
  });

  test("an exec child cannot retain ownership after the close-on-exec descriptor closes", async () => {
    const path = freshPath();
    const journal = new DurableJournal(path);
    journal.append("Parent");
    const child = Bun.spawn([process.execPath, "-e", 'console.log("ready"); await Bun.stdin.text();'], {
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
    });
    try {
      expect(await readChildLine(child.stdout, "exec child")).toBe("ready");
      journal.close();
      const reopened = new DurableJournal(path);
      reopened.close();
    } finally {
      journal.close();
      child.stdin.end();
      try {
        await bounded(child.exited, "exec child exit");
      } catch (error) {
        child.kill("SIGKILL");
        await bounded(child.exited, "exec child cleanup");
        throw error;
      }
    }
  });
});
