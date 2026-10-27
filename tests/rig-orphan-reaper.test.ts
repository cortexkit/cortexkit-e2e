import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { aftBin, subcCoreBin } from "../src/bin.js";
import { killRigProcesses, processIsAlive, processStartTime, reapOrphanedRigs, Rig, type RigOwnerRecord } from "../src/rig.js";
import { requiredBinsAvailable } from "./helpers/required-bins.js";
import { announceSignallingSkip, SIGNALLING_SUITES_ALLOWED } from "./helpers/signalling-suites.js";

const SUBC_CORE = subcCoreBin();
const AFT = aftBin();
const available = requiredBinsAvailable(
  "rig orphan reaper",
  [["ck-subc", SUBC_CORE], ["AFT", AFT]],
  "Build the subc and AFT sibling binaries before running the signalling suites.",
);
const OWNER_FIXTURE = join(import.meta.dir, "fixtures", "orphan-rig-owner.ts");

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

async function waitUntil(condition: () => boolean, timeoutMs: number, what: string): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!condition()) {
    if (Date.now() >= deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
}

/**
 * A module program that is real AFT plus a straggler in the module's process group, as in
 * rig-teardown.test.ts. The straggler is a shell that carries the module's arguments (so its
 * command line names the rig's connection file) and waits on a `sleep`, which does not. AFT
 * exits once the daemon's connection closes; the straggler does not, which is the shape of a
 * module left running after its daemon died.
 */
function writeModuleWrapper(root: string): string {
  const wrapper = join(root, "aft-with-straggler");
  writeFileSync(wrapper, `#!/bin/sh\nsh -c 'sleep 600; :' straggler "$@" &\nexec ${JSON.stringify(AFT)} "$@"\n`);
  chmodSync(wrapper, 0o755);
  return wrapper;
}

interface OrphanedRig {
  dir: string;
  daemonPid: number;
  daemonGroup: number;
  groups: number[];
  /** Every process in the daemon's and the modules' groups while the owner was alive. */
  members: number[];
}

/**
 * Start a rig from a separate bun process, then SIGKILL that process so its rig is orphaned
 * exactly as when a test run is killed by a timeout: stop() never runs.
 */
async function orphanRig(tag: string, wrapper: string, recorded: OrphanedRig[]): Promise<OrphanedRig> {
  const owner = Bun.spawn([process.execPath, OWNER_FIXTURE, tag, wrapper], {
    // Passed explicitly: Bun.spawn otherwise hands the child the environment this process
    // started with, not the private TMPDIR set by the suite.
    env: { ...process.env },
    stdout: "pipe",
    stderr: "inherit",
  });
  try {
    const reader = owner.stdout.getReader();
    const decoder = new TextDecoder();
    let text = "";
    const deadline = Date.now() + 45_000;
    while (!text.includes("\n")) {
      if (Date.now() >= deadline) throw new Error("owner process never reported its rig");
      const chunk = await Promise.race([
        reader.read(),
        new Promise<never>((_, reject) => setTimeout(() => reject(new Error("owner stdout read timed out")), 45_000)),
      ]);
      if (chunk.done) throw new Error(`owner process exited before reporting its rig (exit ${await owner.exited})`);
      text += decoder.decode(chunk.value);
    }
    reader.releaseLock();
    const reported = JSON.parse(text.slice(0, text.indexOf("\n"))) as Omit<OrphanedRig, "members">;
    const rig: OrphanedRig = { ...reported, members: reported.groups.flatMap(processGroupMembers) };
    recorded.push(rig);
    return rig;
  } finally {
    owner.kill("SIGKILL");
    // Wait for the exit so the owner is reaped rather than lingering as a zombie.
    await owner.exited;
  }
}

/**
 * Kill whatever a failed test left of its rigs. It goes through killRigProcesses, the same
 * guard the reaper uses, so cleanup can only kill processes proven to be the rig's: the
 * daemon recorded in owner.json, if it is still the same process, and processes tied to the
 * rig directory. It never kills by group membership read from a process table.
 */
async function killLeftovers(rigs: OrphanedRig[]): Promise<void> {
  for (const rig of rigs) {
    const ownerPath = join(rig.dir, "owner.json");
    const record = existsSync(ownerPath) ? (JSON.parse(readFileSync(ownerPath, "utf8")) as RigOwnerRecord) : undefined;
    await killRigProcesses({ dirs: [rig.dir], roots: record?.daemon ? [record.daemon] : [] });
    rmSync(rig.dir, { recursive: true, force: true });
  }
}

describe("process liveness", () => {
  test("a live pid whose recorded start time does not match is treated as dead", () => {
    const startTime = processStartTime(process.pid);
    expect(startTime).toBeDefined();
    expect(processIsAlive({ pid: process.pid, startTime: startTime! })).toBe(true);
    // The pid exists, but a different process started at this time: pid reuse, not the owner.
    expect(processIsAlive({ pid: process.pid, startTime: "Thu Jan 1 00:00:00 1970" })).toBe(false);
  });
});

// This suite SIGKILLs real processes: it runs only where tests/helpers/signalling-suites.ts allows.
announceSignallingSkip("orphaned rig reaper");
describe.if(available && SIGNALLING_SUITES_ALLOWED)("orphaned rig reaper", () => {
  // Rigs live under tmpdir(), and the reaper scans all of it. Point TMPDIR (which tmpdir()
  // reads on every call, and which the owner processes inherit) at a private directory, so
  // these tests, and a deliberately broken reaper, can only ever see this file's rigs and
  // never a live rig of another test process on the machine.
  const priorTmpdir = process.env.TMPDIR;
  let privateTmp = "";
  beforeAll(() => {
    privateTmp = mkdtempSync(join(tmpdir(), "cke2e-reaper-"));
    process.env.TMPDIR = privateTmp;
  });
  afterAll(() => {
    if (priorTmpdir === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = priorTmpdir;
    if (privateTmp) rmSync(privateTmp, { recursive: true, force: true });
  });

  test("kills the daemon and every module group of a rig whose owner was SIGKILLed, and keeps its directory", async () => {
    const root = mkdtempSync(join(tmpdir(), "cke2e-reaper-"));
    const recorded: OrphanedRig[] = [];
    try {
      const rig = await orphanRig("orphan-daemon-alive", writeModuleWrapper(root), recorded);
      expect(rig.dir.startsWith(`${privateTmp}/`)).toBe(true);
      expect(rig.groups.length).toBe(2);
      // The leak itself: with the owner dead, the daemon and its module are still running.
      await new Promise((resolve) => setTimeout(resolve, 500));
      expect(processExists(rig.daemonPid)).toBe(true);
      for (const group of rig.groups) expect(processExists(-group)).toBe(true);

      const reaped = await reapOrphanedRigs();
      expect(reaped.map((entry) => entry.dir)).toContain(rig.dir);
      expect(processExists(rig.daemonPid)).toBe(false);
      for (const member of rig.members) expect(processExists(member)).toBe(false);
      for (const group of rig.groups) expect(processExists(-group)).toBe(false);
      expect(existsSync(rig.dir)).toBe(true);
      expect(existsSync(join(rig.dir, "owner.json"))).toBe(true);
    } finally {
      await killLeftovers(recorded);
      rmSync(root, { recursive: true, force: true });
    }
  }, 90_000);

  test("kills a module still running after both its owner and its daemon died", async () => {
    const root = mkdtempSync(join(tmpdir(), "cke2e-reaper-"));
    const recorded: OrphanedRig[] = [];
    try {
      const rig = await orphanRig("orphan-daemon-dead", writeModuleWrapper(root), recorded);
      const moduleGroups = rig.groups.filter((group) => group !== rig.daemonGroup);
      expect(moduleGroups).toHaveLength(1);
      // Kill only the daemon process, not the module groups: what remains is a module
      // reparented away from any daemon, which only its command line ties to this rig.
      // Only after checking it is still the recorded daemon, so a reused pid is never hit.
      const daemon = (JSON.parse(readFileSync(join(rig.dir, "owner.json"), "utf8")) as RigOwnerRecord).daemon;
      expect(daemon?.pid).toBe(rig.daemonPid);
      expect(processIsAlive(daemon!)).toBe(true);
      process.kill(rig.daemonPid, "SIGKILL");
      await waitUntil(() => !processExists(rig.daemonPid), 5_000, "the daemon to exit");
      await new Promise((resolve) => setTimeout(resolve, 500));
      expect(processExists(-moduleGroups[0]!)).toBe(true);

      const reaped = await reapOrphanedRigs();
      expect(reaped.map((entry) => entry.dir)).toContain(rig.dir);
      for (const member of rig.members) expect(processExists(member)).toBe(false);
      expect(processExists(-moduleGroups[0]!)).toBe(false);
      expect(existsSync(rig.dir)).toBe(true);
    } finally {
      await killLeftovers(recorded);
      rmSync(root, { recursive: true, force: true });
    }
  }, 90_000);

  test("leaves a rig whose owner is alive untouched", async () => {
    const root = mkdtempSync(join(tmpdir(), "cke2e-reaper-"));
    let rig: Rig | undefined;
    let members: number[] = [];
    try {
      rig = await Rig.start({ tag: "reaper-live-owner", modules: [{ moduleId: "aft", program: writeModuleWrapper(root) }] });
      const groups = rig.processGroups();
      members = groups.flatMap(processGroupMembers);
      expect(groups.length).toBe(2);

      const reaped = await reapOrphanedRigs();
      expect(reaped.map((entry) => entry.dir)).not.toContain(rig.dir);
      expect(processExists(rig.daemonPid)).toBe(true);
      for (const member of members) expect(processExists(member)).toBe(true);
      for (const group of groups) expect(processExists(-group)).toBe(true);
    } finally {
      if (rig) {
        await rig.stop({ removeFiles: false }).catch(() => {});
        // Through the guard: only processes tied to this rig's directory can be killed.
        await killRigProcesses({ dirs: [rig.dir], roots: [] });
        rmSync(rig.dir, { recursive: true, force: true });
      }
      rmSync(root, { recursive: true, force: true });
    }
  }, 90_000);
});
