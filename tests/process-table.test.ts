import { expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { cachedLibrary, confirmNativeProcess, confirmProcess, nativeStartTime, readNativeProcessSnapshot, readNativeProcessTable } from "../src/process-table.js";

// ps presents controls as octal escapes on macOS, and '?' or spaces on Linux.
// Fold ordinary spaces into the same placeholder so a rendered newline also
// matches. This is presentation-only normalization, never argv parsing.
function comparableArgs(value: string): string {
  return value.replace(/\\([0-7]{3})/g, (escape, octal: string) => {
    const byte = Number.parseInt(octal, 8);
    return byte < 0x20 || byte === 0x7f ? "?" : escape;
  }).replace(/[\x00-\x20\x7f]/g, "?");
}

// This cross-check sends no signals. Its child exits when stdin closes (with
// a timer backstop). On macOS only the operator opts in outside the sandbox.
test.if(process.platform === "linux" || process.env.CKE2E_MAC_PROCESS_CROSSCHECK === "1")(
  "both native readers match ps for self, parent and a recorded child in epoch milliseconds",
  async () => {
    const marker = `cke2e-process-table-${crypto.randomUUID()}\nsecond-line`;
    const child = Bun.spawn([process.execPath, "-e", 'process.stdin.resume(); process.stdin.on("end", () => process.exit(0)); console.log("ready"); setTimeout(() => process.exit(0), 30000)', marker], {
      detached: true, stdin: "pipe", stdout: "pipe", stderr: "inherit",
      env: { ...process.env, CKE2E_ARGV_ENV_ONLY: "not-an-argument" },
    });
    let recorded: string | undefined;
    try {
      const reader = child.stdout.getReader();
      try { expect((await reader.read()).done).toBe(false); } finally { reader.releaseLock(); }
      recorded = nativeStartTime(child.pid);
      expect(recorded).toBeDefined();
      const snapshot = readNativeProcessSnapshot();
      expect(snapshot.rows.length).toBe(snapshot.kernelPids.length);
      expect(snapshot.rows.map((row) => row.pid)).toEqual(snapshot.kernelPids);
      const rows = snapshot.rows;
      for (const pid of [process.pid, process.ppid, child.pid]) {
        const result = spawnSync("ps", ["-ww", "-o", `pid=,ppid=,pgid=,uid=,lstart=,${process.platform === "darwin" ? "comm" : "exe"}=`, "-p", String(pid)], {
          encoding: "utf8", env: { ...process.env, LC_ALL: "C", TZ: "UTC" },
        });
        expect(result.error).toBeUndefined();
        expect(result.status).toBe(0);
        const words = result.stdout.trim().split(/\s+/);
        expect(words.length).toBeGreaterThanOrEqual(10);
        const expected = {
          pid: Number(words[0]), ppid: Number(words[1]), pgid: Number(words[2]), uid: Number(words[3]),
          startedAt: Date.parse(`${words.slice(4, 9).join(" ")} GMT`),
          executablePath: realpathSync(words.slice(9).join(" ")),
        };
        expect(Number.isFinite(expected.startedAt)).toBe(true);
        expect(expected.startedAt % 1000).toBe(0);
        const row = rows.find((candidate) => candidate.pid === pid);
        expect(row).toBeDefined();
        for (const key of ["pid", "ppid", "pgid", "uid", "startedAt", "executablePath"] as const) {
          expect(row![key]).toBe(expected[key]);
        }
        expect(confirmNativeProcess(pid)).toEqual(expected);
        expect(confirmProcess(pid)).toEqual(expected);
        const argv = spawnSync("ps", ["-ww", "-o", "args=", "-p", String(pid)], { encoding: "utf8" });
        expect(argv.status).toBe(0);
        expect(comparableArgs(row!.args.trim())).toBe(comparableArgs(argv.stdout.trim()));
        console.log(`cross-check pid ${pid}: ${JSON.stringify(expected)}`);
      }
      const row = rows.find((candidate) => candidate.pid === child.pid)!;
      expect(row.pgid).toBe(child.pid);
      expect(row.ppid).toBe(process.pid);
      expect(row.args).toContain(marker);
      expect(row.args).not.toContain("not-an-argument");
      const oldFormat = spawnSync("ps", ["-o", "lstart=", "-p", String(child.pid)], { encoding: "utf8", env: { ...process.env, LC_ALL: "C" } });
      expect(oldFormat.status).toBe(0);
      expect(recorded).toBe(oldFormat.stdout.trim().replace(/\s+/g, " "));
    } finally {
      await child.stdin.end();
      expect(await child.exited).toBe(0);
    }
  },
  45_000,
);

test("an empty native table is a fatal reader failure", () => {
  expect(() => readNativeProcessTable(() => [])).toThrow("no readable processes");
});

test("a successful ps confirmation never consults the native fallback", () => {
  const result = confirmProcess(process.pid, () => ({
    status: 0, stdout: `${process.pid} 1 123 501 Sun Oct 25 00:00:00 2026 ${process.execPath}\n`,
  }), () => { throw new Error("native fallback must not run"); });
  expect(result).toEqual({ pid: process.pid, ppid: 1, pgid: 123, uid: 501, startedAt: Date.UTC(2026, 9, 25), executablePath: realpathSync(process.execPath) });
});

test("only ps execution denial enables native confirmation", () => {
  const facts = { pid: 10, ppid: 1, pgid: 10, uid: 501, startedAt: 1_000, executablePath: "/bin/probe" };
  for (const code of ["EPERM", "EACCES"]) {
    const error = Object.assign(new Error(code), { code });
    expect(confirmProcess(10, () => ({ status: null, stdout: "", error }), () => facts)).toEqual(facts);
  }
  for (const result of [
    { status: 1, stdout: "" },
    { status: 0, stdout: "malformed" },
    { status: null, stdout: "", error: Object.assign(new Error("ENOENT"), { code: "ENOENT" }) },
  ]) {
    expect(confirmProcess(10, () => result, () => { throw new Error("native fallback must not run"); })).toBeUndefined();
  }
});

for (const platform of ["darwin", "linux"]) {
  test.if(process.platform === platform && (platform !== "darwin" || process.env.CKE2E_MAC_PROCESS_CROSSCHECK === "1"))(
    `${platform} snapshot preserves every kernel-listed pid even when all commands are unreadable`,
    () => {
      const snapshot = readNativeProcessSnapshot(() => { throw Object.assign(new Error("denied"), { code: "EPERM" }); });
      expect(snapshot.kernelPids.length).toBeGreaterThan(0);
      expect(snapshot.rows.length).toBe(snapshot.kernelPids.length);
      expect(snapshot.rows.map((row) => row.pid)).toEqual(snapshot.kernelPids);
      for (const row of snapshot.rows) {
        expect(row.args).toBe("");
        expect(row.executablePath).toBe("");
        for (const field of ["pid", "ppid", "pgid", "uid", "startedAt"] as const) expect(Number.isFinite(row[field])).toBe(true);
      }
    },
  );
}

test("library cache reuses one compiled inode for a source and compiler key", () => {
  const root = mkdtempSync(join(tmpdir(), "cke2e-reader-cache-"));
  let compiles = 0;
  const build = (_source: string, output: string) => { compiles++; writeFileSync(output, "test-library"); };
  try {
    const first = cachedLibrary(root, "source", "compiler-v1", build);
    expect(readFileSync(first, "utf8")).toBe("test-library");
    expect(cachedLibrary(root, "source", "compiler-v1", build)).toBe(first);
    expect(compiles).toBe(1);
    expect(cachedLibrary(root, "changed-source", "compiler-v1", build)).not.toBe(first);
    expect(cachedLibrary(root, "source", "compiler-v2", build)).not.toBe(first);
    expect(compiles).toBe(3);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test("library cache refuses changed bytes before dlopen without recompiling", () => {
  const root = mkdtempSync(join(tmpdir(), "cke2e-reader-cache-"));
  let compiles = 0;
  const build = (_source: string, output: string) => { compiles++; writeFileSync(output, "test-library"); };
  try {
    const path = cachedLibrary(root, "source", "compiler", build);
    writeFileSync(path, "tampered-library");
    expect(() => cachedLibrary(root, "source", "compiler", build)).toThrow("digest mismatch");
    expect(compiles).toBe(1);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

// macOS's periodic /tmp cleanup deleted the digest file from a live cache entry, and every
// later run then failed on the missing file. A partly deleted entry must be rebuilt.
test("library cache rebuilds an entry that lost its digest or library file", () => {
  const root = mkdtempSync(join(tmpdir(), "cke2e-reader-cache-"));
  let compiles = 0;
  const build = (_source: string, output: string) => { compiles++; writeFileSync(output, "test-library"); };
  try {
    const path = cachedLibrary(root, "source", "compiler", build);
    rmSync(join(dirname(path), "sha256"));
    expect(readFileSync(cachedLibrary(root, "source", "compiler", build), "utf8")).toBe("test-library");
    rmSync(path);
    expect(readFileSync(cachedLibrary(root, "source", "compiler", build), "utf8")).toBe("test-library");
    expect(compiles).toBe(3);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test("argv comparison normalizes newline and every control byte across ps renderings", () => {
  const native = `probe first\nsecond\tthird${String.fromCharCode(0x7f)}`;
  expect(comparableArgs(native)).toBe("probe?first?second?third?");
  expect(comparableArgs(String.raw`probe first\012second\011third\177`)).toBe(comparableArgs(native));
  expect(comparableArgs("probe first?second?third?")).toBe(comparableArgs(native));
  expect(comparableArgs("probe first second third ")).toBe(comparableArgs(native));
  for (const byte of [...Array.from({ length: 0x20 }, (_, i) => i), 0x7f]) {
    expect(comparableArgs(`before${String.fromCharCode(byte)}after`)).toBe("before?after");
    expect(comparableArgs(`before\\${byte.toString(8).padStart(3, "0")}after`)).toBe("before?after");
  }
  expect(comparableArgs(String.raw`literal\101`)).toBe(String.raw`literal\101`);
});
