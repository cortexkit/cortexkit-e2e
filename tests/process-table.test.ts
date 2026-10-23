import { expect, test } from "bun:test";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { listProcesses, readProcessInfo } from "../src/process-table.js";
import { processIsAlive, processStartTime } from "../src/rig.js";

test("process table contains the test process with its identity", () => {
  const self = listProcesses().find((row) => row.pid === process.pid);
  expect(self).toBeDefined();
  expect(self!.ppid).toBe(process.ppid);
  // A PID namespace can hide this runner's external process-group leader as 0.
  expect(self!.pgid).toBeGreaterThanOrEqual(0);
  expect(self!.args).toContain("bun");
  expect(self!.startTime).toBe(processStartTime(process.pid));
  expect(self!.startTime).toBeDefined();
});

test("process table contains a detached child with its full argv and process group", async () => {
  const root = mkdtempSync(join(tmpdir(), "cke2e-process-table-"));
  // The executable name exercises /proc/stat's comm field with spaces and ')'.
  const executable = join(root, "probe ) (child");
  symlinkSync(process.execPath, executable);
  const marker = `cke2e-argv-${process.pid}-${crypto.randomUUID()} with spaces`;
  const child = spawn(executable, ["-e", 'console.log("ready"); setInterval(() => {}, 1000)', marker, "tail-argument"], {
    detached: true,
    stdio: ["ignore", "pipe", "inherit"],
    env: { ...process.env, CKE2E_PROCESS_TABLE_ENV_ONLY: "not-an-argv-value" },
  });
  try {
    await new Promise<void>((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error("process table child did not become ready")), 5_000);
      child.once("error", (error) => { clearTimeout(timeout); reject(error); });
      child.once("exit", (code) => { clearTimeout(timeout); reject(new Error(`process table child exited early: ${code}`)); });
      child.stdout!.once("data", () => { clearTimeout(timeout); resolve(); });
    });
    const row = listProcesses().find((candidate) => candidate.pid === child.pid);
    expect(row).toBeDefined();
    expect(row!.pgid).toBe(child.pid!);
    expect(row!.ppid).toBe(process.pid);
    expect(row!.args).toContain(marker);
    expect(row!.args).toEndWith("tail-argument");
    expect(row!.args).not.toContain("not-an-argv-value");
    expect(processIsAlive({ pid: row!.pid, startTime: row!.startTime! })).toBe(true);
  } finally {
    if (child.pid) {
      const exited = new Promise<void>((resolve) => child.once("exit", () => resolve()));
      try { process.kill(-child.pid, "SIGKILL"); } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ESRCH") throw error;
      }
      if (child.exitCode === null && child.signalCode === null) await exited;
      expect(readProcessInfo(child.pid)).toBeUndefined();
    }
    rmSync(root, { recursive: true, force: true });
  }
});

test("process table rejects an empty reader instead of silently disabling reaping", () => {
  expect(() => listProcesses(() => [])).toThrow("listing processes returned no readable processes");
});

// macOS ps is setuid and cannot run in the worker sandbox. Enable this same
// compatibility check explicitly when running outside it; Linux always runs it.
test.if(process.platform === "linux" || process.env.CKE2E_COMPARE_PS === "1")(
  "native start times match existing owner records written with ps lstart",
  () => {
    const result = spawnSync("ps", ["-o", "lstart=", "-p", String(process.pid)], {
      encoding: "utf8",
      env: { ...process.env, LC_ALL: "C" },
    });
    expect(result.error).toBeUndefined();
    expect(result.status).toBe(0);
    expect(processStartTime(process.pid)).toBe(result.stdout.trim().replace(/\s+/g, " "));
  },
);
