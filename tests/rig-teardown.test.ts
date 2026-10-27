import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { aftBin, subcCoreBin } from "../src/bin.js";
import { killRigProcesses, Rig } from "../src/rig.js";
import { requiredBinsAvailable } from "./helpers/required-bins.js";
import { announceSignallingSkip, SIGNALLING_SUITES_ALLOWED } from "./helpers/signalling-suites.js";

const SUBC_CORE = subcCoreBin();
const AFT = aftBin();
const available = requiredBinsAvailable(
  "rig teardown",
  [["ck-subc", SUBC_CORE], ["AFT", AFT]],
  "Build the subc and AFT sibling binaries before running the signalling suites.",
);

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

// This suite SIGKILLs real processes: it runs only where tests/helpers/signalling-suites.ts allows.
announceSignallingSkip("Rig teardown");
describe.if(available && SIGNALLING_SUITES_ALLOWED)("Rig teardown", () => {
  test("returns only after the daemon and every module process group are gone, including a descendant that ignores EOF", async () => {
    // The module is real AFT, started through a wrapper that first leaves a background
    // `sleep` in the module's process group. AFT registers and exits when the daemon's
    // connection closes, but the sleep never looks at that connection, so it survives the
    // daemon unless teardown kills the module's group itself. That is the case the rig must
    // cover now that subconscious runs each module in its own process group.
    const root = mkdtempSync(join(tmpdir(), "cke2e-teardown-"));
    const wrapper = join(root, "aft-with-straggler");
    writeFileSync(wrapper, `#!/bin/sh\nsleep 600 &\nexec ${JSON.stringify(AFT)} "$@"\n`);
    chmodSync(wrapper, 0o755);
    const rig = await Rig.start({
      tag: "teardown-proof",
      modules: [{ moduleId: "aft", program: wrapper }],
    });
    const pid = rig.daemonPid;
    const processGroupId = rig.processGroupId;
    const groups = rig.processGroups();
    const members = processGroupId === undefined ? [pid] : groups.flatMap(processGroupMembers);
    expect(members).toContain(pid);
    if (processGroupId !== undefined) {
      // Upstream invariant this teardown depends on: the module leads a group of its own,
      // separate from the daemon's, and the straggler lives in it alongside AFT.
      const moduleGroups = groups.filter((group) => group !== processGroupId);
      expect(moduleGroups).toHaveLength(1);
      expect(processGroupMembers(moduleGroups[0]!).length).toBeGreaterThanOrEqual(2);
    }
    let stopped = false;
    try {
      await rig.stop({ removeFiles: false });
      await rig.stop({ removeFiles: false });
      stopped = true;
      for (const member of members) expect(processExists(member)).toBe(false);
      for (const group of groups) expect(processExists(-group)).toBe(false);
      expect(existsSync(rig.dir)).toBe(true);
    } finally {
      // A failed assertion above must not leave the straggler running for ten minutes. The
      // cleanup goes through the guard, so it can only kill processes tied to this rig.
      if (!stopped) await killRigProcesses({ dirs: [rig.dir], roots: [] });
      rig.removeFiles();
      rmSync(root, { recursive: true, force: true });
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
