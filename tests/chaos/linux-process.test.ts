import { describe, expect, test } from "bun:test";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { readdirSync, readlinkSync } from "node:fs";

import {
  isTerminalProcessState,
  openProcessHandle,
  parseVerifiedContainerId,
  processIdentityKey,
  readProcessState,
  readVerifiedContainerId,
  signalHandle,
  signalStoppedHandle,
  verifyStableProcessContext,
  verifyStoppedProcess,
  waitForDead,
  waitForStopped,
  ProcessHandle,
  StoppedProcessHandle,
  type ProcessIdentity,
  type ProcessState,
} from "../../src/chaos/linux-process.js";
import { stopAndKillExactProcess } from "../../src/chaos/workload.js";

const CONTAINERD_ID = "a".repeat(64);
const CRIO_ID = "b".repeat(64);
const DOCKER_ID = "c".repeat(64);
const REQUIRE_LINUX = process.env.CKE2E_CHAOS_FOUNDATION_LINUX === "required";
const SIGKILL_EXCLUDED_FROM_SIGNAL_HANDLE: "SIGKILL" extends Parameters<typeof signalHandle>[1] ? false : true = true;

function spawnVictim(): ChildProcessWithoutNullStreams {
  return spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], {
    stdio: ["pipe", "pipe", "pipe"],
  });
}

function assertVictimAlive(handle: ProcessHandle): void {
  const current = readProcessState(handle.identity.pid);
  expect(current?.startTicks).toBe(handle.identity.startTicks);
  expect(current && isTerminalProcessState(current)).toBe(false);
}

async function killAndClose(child: ChildProcessWithoutNullStreams, handle: ProcessHandle): Promise<void> {
  try {
    const current = readProcessState(handle.identity.pid);
    if (current?.startTicks === handle.identity.startTicks && !isTerminalProcessState(current)) {
      signalHandle(handle, "SIGSTOP");
      await waitForStopped(handle, 2_000);
      signalStoppedHandle(verifyStoppedProcess(handle), "SIGKILL");
    }
    await waitForDead(handle, 2_000);
  } catch {
    child.kill("SIGKILL");
    await waitForDead(handle, 2_000);
  } finally {
    handle.close();
  }
}

function openPidfds(): Set<number> {
  const descriptors = new Set<number>();
  for (const name of readdirSync("/proc/self/fd")) {
    if (!/^\d+$/.test(name)) continue;
    try {
      if (readlinkSync(`/proc/self/fd/${name}`) === "anon_inode:[pidfd]") descriptors.add(Number(name));
    } catch {
      // The directory scan itself briefly owns an FD that may disappear before readlink.
    }
  }
  return descriptors;
}

test("foundation Linux contract is explicit when CI requires Linux conformance", () => {
  if (REQUIRE_LINUX) expect(process.platform).toBe("linux");
});

function processIdentity(verifiedContainerId: string | null): ProcessIdentity {
  return {
    pid: 42,
    startTicks: "123",
    executable: "/usr/bin/example",
    executableDevice: "1",
    executableInode: "2",
    executableSize: 3,
    executableSha256: "d".repeat(64),
    verifiedContainerId,
  };
}

describe("verified container identity parsing", () => {
  test.each([
    ["host root", "0::/\n", null],
    [
      "containerd scope",
      `0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-${CONTAINERD_ID}.scope\n`,
      `containerd://${CONTAINERD_ID}`,
    ],
    ["cri-o scope", `0::/kubepods.slice/cri-o-${CRIO_ID}.scope\n`, `cri-o://${CRIO_ID}`],
    ["docker hierarchy", `1:name=systemd:/docker/${DOCKER_ID}\n`, `docker://${DOCKER_ID}`],
    [
      "identical v1 candidates",
      `11:memory:/docker/${DOCKER_ID}\n10:cpu,cpuacct:/docker/${DOCKER_ID}\n`,
      `docker://${DOCKER_ID}`,
    ],
  ])("parses %s", (_name, cgroup, expected) => {
    expect(parseVerifiedContainerId(cgroup)).toBe(expected);
  });

  test.each([
    ["empty bytes", ""],
    ["empty record", "\n"],
    ["extra empty record", "0::/\n\n"],
    ["relative path", "0::relative\n"],
    ["noncanonical hierarchy", "01:cpu:/\n"],
    ["v2 controllers", "0:cpu:/\n"],
    ["v1 without controllers", "1::/\n"],
    ["malformed controller list", "1:cpu,,memory:/\n"],
    ["malformed named controller", "1:cpu=memory:/\n"],
    ["token-substring spoof", `0::/system.slice/notdocker-${DOCKER_ID}.scope\n`],
    ["short ID", `0::/docker-${"a".repeat(63)}.scope\n`],
    ["uppercase ID", `0::/docker-${"A".repeat(64)}.scope\n`],
    ["uppercase ID without runtime", `0::/kubepods.slice/${"A".repeat(64)}\n`],
    ["runtime without ID", "0::/system.slice/containerd.service\n"],
    ["ID without runtime", `0::/kubepods.slice/${CONTAINERD_ID}\n`],
    ["cross-record synthesis", `2:cpu:/docker\n3:memory:/${DOCKER_ID}\n`],
    [
      "conflicting IDs",
      `2:cpu:/docker/${CONTAINERD_ID}\n3:memory:/docker/${DOCKER_ID}\n`,
    ],
    [
      "conflicting runtimes",
      `2:cpu:/docker/${CONTAINERD_ID}\n3:memory:/cri-containerd-${CONTAINERD_ID}.scope\n`,
    ],
    ["ambiguous runtimes", `0::/docker/containerd-${CONTAINERD_ID}.scope\n`],
    ["ambiguous IDs", `0::/docker/${CONTAINERD_ID}/${DOCKER_ID}\n`],
  ])("rejects %s", (_name, cgroup) => {
    expect(() => parseVerifiedContainerId(cgroup)).toThrow();
  });

  test("propagates cgroup read errors", () => {
    expect(() => readVerifiedContainerId(2_147_483_647)).toThrow();
  });
});

describe("process context identity", () => {
  const state: ProcessState = { pid: 42, startTicks: "123", state: "S", processGroup: 42 };
  const containerA = `containerd://${CONTAINERD_ID}`;
  const containerB = `containerd://${CRIO_ID}`;

  test.each([
    [null, containerA],
    [containerA, null],
    [containerA, containerB],
  ])("rejects two-read container drift from %p to %p", (before, after) => {
    expect(() => verifyStableProcessContext(42, state.startTicks, before, state, after)).toThrow(
      "changed while reading executable or container identity",
    );
  });

  test("accepts strict null and string equality across both reads", () => {
    expect(() => verifyStableProcessContext(42, state.startTicks, null, state, null)).not.toThrow();
    expect(() => verifyStableProcessContext(42, state.startTicks, containerA, state, containerA)).not.toThrow();
  });

  test("serializes null as a distinct canonical tuple element", () => {
    const nullKey = processIdentityKey(processIdentity(null));
    const stringKey = processIdentityKey(processIdentity("docker://" + DOCKER_ID));
    expect(nullKey).not.toBe(stringKey);
    expect(JSON.parse(nullKey).at(-1)).toBeNull();
    expect(JSON.parse(stringKey).at(-1)).toBe(`docker://${DOCKER_ID}`);
  });
});


describe.if(process.platform === "linux")("opaque pidfd capabilities", () => {
  test("rejects a prototype-perfect fake without signaling its victim", async () => {
    const child = spawnVictim();
    if (!child.pid) throw new Error("fake-handle fixture has no PID");
    const handle = openProcessHandle(child.pid);
    try {
      expect("pidfd" in handle).toBe(false);
      expect(Reflect.ownKeys(handle)).toEqual([]);
      expect(SIGKILL_EXCLUDED_FROM_SIGNAL_HANDLE).toBe(true);
      expect(() => Reflect.apply(signalHandle, undefined, [handle, "SIGKILL"])).toThrow(
        "only supports SIGSTOP and SIGCONT",
      );
      assertVictimAlive(handle);
      expect(() => Reflect.construct(ProcessHandle, [handle.identity, 3])).toThrow("without pidfd authority");
      const fake = Object.create(Object.getPrototypeOf(handle));
      expect(() => Reflect.apply(signalHandle, undefined, [fake, "SIGKILL"])).toThrow(
        "unknown process handle capability",
      );
      assertVictimAlive(handle);
    } finally {
      await killAndClose(child, handle);
    }
  });

  test("rejects fake and cross-process stopped proofs without signaling either victim", async () => {
    const childA = spawnVictim();
    const childB = spawnVictim();
    if (!childA.pid || !childB.pid) throw new Error("stopped-proof fixture has no PID");
    const handleA = openProcessHandle(childA.pid);
    const handleB = openProcessHandle(childB.pid);
    let resumedA = false;
    try {
      signalHandle(handleA, "SIGSTOP");
      await waitForStopped(handleA, 2_000);
      const stoppedA = verifyStoppedProcess(handleA);
      expect(Reflect.ownKeys(stoppedA)).toEqual([]);
      expect(() => Reflect.construct(StoppedProcessHandle, [handleA, handleB])).toThrow(
        "without stopped proof authority",
      );

      const mixed = Object.create(Object.getPrototypeOf(stoppedA));
      Object.defineProperties(mixed, {
        handle: { value: handleB },
        identity: { value: handleA.identity },
      });
      expect(() => Reflect.apply(signalStoppedHandle, undefined, [mixed, "SIGKILL"])).toThrow(
        "unknown stopped-process capability",
      );
      expect(readProcessState(handleA.identity.pid)?.state).toMatch(/T|t/);
      assertVictimAlive(handleB);

      signalHandle(handleA, "SIGCONT");
      resumedA = true;
    } finally {
      if (!resumedA && readProcessState(handleA.identity.pid)?.state.match(/T|t/)) {
        signalHandle(handleA, "SIGCONT");
      }
      await killAndClose(childA, handleA);
      await killAndClose(childB, handleB);
    }
  });

  test("rejects reuse of a destructive stopped-process capability", async () => {
    const child = spawnVictim();
    if (!child.pid) throw new Error("single-use stopped-proof fixture has no PID");
    const handle = openProcessHandle(child.pid);
    try {
      signalHandle(handle, "SIGSTOP");
      await waitForStopped(handle, 2_000);
      const stopped = verifyStoppedProcess(handle);
      signalStoppedHandle(stopped, "SIGKILL");
      expect(() => signalStoppedHandle(stopped, "SIGKILL")).toThrow("already used");
      await waitForDead(handle, 2_000);
    } finally {
      await killAndClose(child, handle);
    }
  });

  test("reconciles an owned workload exiting after stdin closes", async () => {
    const child = spawn(
      process.execPath,
      [
        "-e",
        'process.stdout.write("ready\\n"); process.stdin.resume(); process.stdin.on("end", () => process.exit(0)); setInterval(() => {}, 1000)',
      ],
      { stdio: ["pipe", "pipe", "pipe"] },
    );
    await new Promise<void>((resolve, reject) => {
      child.stdout.once("data", () => resolve());
      child.once("error", reject);
    });
    if (!child.pid) throw new Error("stdin-close reconciliation fixture has no PID");
    const handle = openProcessHandle(child.pid);
    try {
      child.stdin.end();
      const proof = await stopAndKillExactProcess(handle);
      expect(proof.outcome).toMatch(/gone|zombie/);
      const current = readProcessState(handle.identity.pid);
      expect(current === null || isTerminalProcessState(current)).toBe(true);
    } finally {
      await killAndClose(child, handle);
    }
  });

  test("a closed token cannot signal after its numeric FD is reused", async () => {
    const childA = spawnVictim();
    const childB = spawnVictim();
    if (!childA.pid || !childB.pid) throw new Error("fd-reuse fixture has no PID");

    const before = openPidfds();
    const closedHandle = openProcessHandle(childA.pid);
    const openedA = [...openPidfds()].filter((descriptor) => !before.has(descriptor));
    expect(openedA).toHaveLength(1);
    const reusedDescriptor = openedA[0]!;
    closedHandle.close();
    expect(() => closedHandle.close()).not.toThrow();
    await expect(waitForDead(closedHandle, 10)).rejects.toThrow("capability is closed");

    const beforeB = openPidfds();
    const handleB = openProcessHandle(childB.pid);
    const openedB = [...openPidfds()].filter((descriptor) => !beforeB.has(descriptor));
    expect(openedB).toEqual([reusedDescriptor]);
    const handleA = openProcessHandle(childA.pid);
    try {
      expect(() => signalHandle(closedHandle, "SIGSTOP")).toThrow("capability is closed");
      assertVictimAlive(handleA);
      assertVictimAlive(handleB);
    } finally {
      await killAndClose(childA, handleA);
      await killAndClose(childB, handleB);
    }
  });
});
