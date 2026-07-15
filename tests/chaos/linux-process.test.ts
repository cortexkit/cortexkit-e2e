import { describe, expect, test } from "bun:test";

import {
  parseVerifiedContainerId,
  processIdentityKey,
  readVerifiedContainerId,
  verifyStableProcessContext,
  type ProcessIdentity,
  type ProcessState,
} from "../../src/chaos/linux-process.js";

const CONTAINERD_ID = "a".repeat(64);
const CRIO_ID = "b".repeat(64);
const DOCKER_ID = "c".repeat(64);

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
