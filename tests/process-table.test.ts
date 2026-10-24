import { expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { realpathSync } from "node:fs";

import { confirmNativeProcess, confirmProcess, nativeStartTime, readNativeProcessTable } from "../src/process-table.js";
import { killRigProcesses } from "../src/rig.js";

// This test owns one detached child and cleans it up only through the guard.
// On macOS only the operator may opt in, outside the worker sandbox.
test.if(process.platform === "linux" || process.env.CKE2E_MAC_PROCESS_CROSSCHECK === "1")(
  "both native readers match ps for self, parent and a recorded child in epoch milliseconds",
  async () => {
    const marker = `cke2e-process-table-${crypto.randomUUID()}`;
    const child = Bun.spawn([process.execPath, "-e", 'console.log("ready"); setTimeout(() => {}, 30000)', marker], {
      detached: true, stdout: "pipe", stderr: "inherit",
      env: { ...process.env, CKE2E_ARGV_ENV_ONLY: "not-an-argument" },
    });
    let recorded: string | undefined;
    try {
      const reader = child.stdout.getReader();
      try { expect((await reader.read()).done).toBe(false); } finally { reader.releaseLock(); }
      recorded = nativeStartTime(child.pid);
      expect(recorded).toBeDefined();
      const rows = readNativeProcessTable();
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
        expect(row!.args.trim()).toBe(argv.stdout.trim());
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
      if (recorded) {
        const outcome = await killRigProcesses({ dirs: [], roots: [{ pid: child.pid, startTime: recorded }], maxProcesses: 1 });
        expect(outcome.status).toBe("killed");
      }
      // If identity recording or guarded cleanup fails, the child exits by its
      // own timer. Never fall back to a raw signal, even during test failure.
      await child.exited;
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
