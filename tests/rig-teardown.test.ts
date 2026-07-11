import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { aftBin, binExists, subcCoreBin } from "../src/bin.js";
import { Rig } from "../src/rig.js";

const SUBC_CORE = subcCoreBin();
const AFT = aftBin();
const available = binExists(SUBC_CORE) && binExists(AFT);

if (!available && process.env.CKE2E_REQUIRE_BINS === "1") {
  throw new Error(`rig teardown test requires subc-core (${SUBC_CORE}) and AFT (${AFT})`);
}

function processExists(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ESRCH") return false;
    if (code === "EPERM") return true;
    throw error;
  }
}

function processGroupMembers(processGroupId: number): number[] {
  const result = spawnSync("ps", ["-e", "-o", "pid=,pgid="], { encoding: "utf8" });
  if (result.status !== 0) throw new Error(`ps failed: ${result.stderr}`);
  return result.stdout
    .trim()
    .split("\n")
    .map((line) => line.trim().split(/\s+/).map(Number))
    .filter(([, group]) => group === processGroupId)
    .map(([pid]) => pid!);
}

describe.if(available)("Rig teardown", () => {
  test("returns only after the daemon and supervised child process group are gone", async () => {
    const rig = await Rig.start({
      tag: "teardown-proof",
      modules: [{ moduleId: "aft", program: AFT }],
    });
    const pid = rig.daemonPid;
    const processGroupId = rig.processGroupId;
    const members = processGroupId === undefined ? [pid] : processGroupMembers(processGroupId);
    expect(members).toContain(pid);
    if (processGroupId !== undefined) expect(members.filter((member) => member !== pid).length).toBeGreaterThan(0);
    let stopped = false;
    try {
      await rig.stop({ removeFiles: false });
      await rig.stop({ removeFiles: false });
      stopped = true;
      for (const member of members) expect(processExists(member)).toBe(false);
      if (processGroupId !== undefined) expect(processExists(-processGroupId)).toBe(false);
      expect(existsSync(rig.dir)).toBe(true);
    } finally {
      if (stopped) rig.removeFiles();
    }
  }, 30_000);

  test.if(process.platform !== "win32")("preserves an asynchronous spawn error as the cause", async () => {
    const root = mkdtempSync(join(tmpdir(), "cke2e-spawn-error-"));
    const program = join(root, "not-executable");
    writeFileSync(program, "not executable\n");
    chmodSync(program, 0o644);
    const prior = process.env.SUBC_CORE_BIN;
    process.env.SUBC_CORE_BIN = program;
    try {
      let failure: Error | undefined;
      try {
        await Rig.start({ tag: "spawn-error-proof", modules: [] });
      } catch (error) {
        failure = error as Error;
      }
      expect(failure).toBeDefined();
      expect((failure?.cause as NodeJS.ErrnoException | undefined)?.code).toBe("EACCES");
      expect(existsSync(join(tmpdir(), `cke2e-${process.pid}-spawn-error-proof`))).toBe(false);
    } finally {
      if (prior === undefined) delete process.env.SUBC_CORE_BIN;
      else process.env.SUBC_CORE_BIN = prior;
      rmSync(root, { recursive: true, force: true });
    }
  });
});
