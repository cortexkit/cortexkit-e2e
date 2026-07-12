import { describe, expect, test } from "bun:test";

import { compileNetworkContract } from "../../src/chaos/network-compiler.js";
import { loadVersionedFile, validateCapabilityManifest } from "../../src/chaos/schema.js";

const capabilities = validateCapabilityManifest(loadVersionedFile("chaos/capabilities.yaml"));

function input(scenarioId: string, networkClass: string, executionProfile: string, provider: string, declaredEdges: string[]): unknown {
  return {
    schemaVersion: "chaos.network-compiler-input/v1",
    scenarioId,
    networkClass,
    executionProfile,
    provider,
    declaredEdges,
  };
}

describe("closed scenario network compiler", () => {
  test("compiles immutable classes with explicit enforcement and wrong-identity probes", () => {
    const c12f = compileNetworkContract(input("C12F", "federation-direct-aimock", "process-deterministic", "aimock", [
      "control-to-kubernetes-api", "federation-direct-peer", "stack-to-aimock", "stateful-reply",
    ]), capabilities);
    expect(c12f.allowlist).toMatchObject({
      networkClass: "federation-direct-aimock",
      enforcement: { hook: "output", dnatOrder: "post-dnat", identityMatch: "cgroup-v2", statefulReplies: true },
      requiredWrongIdentityProbes: ["wrong-source-pod", "wrong-source-cgroup", "wrong-destination", "wrong-port", "stale-generation"],
    });

    const c16 = compileNetworkContract(input("C16", "federation-direct-only", "platform-real", "none", [
      "control-to-kubernetes-api", "federation-direct-peer", "stateful-reply",
    ]), capabilities);
    expect(c16.forbidden).toMatchObject({ edges: [
      { edge: "stack-to-aimock", reason: "not-listed-by-immutable-network-class" },
      { edge: "stack-to-free-provider", reason: "not-listed-by-immutable-network-class" },
    ] });

    expect(compileNetworkContract(input("C15O", "free-provider-observe", "platform-real", "free-provider", [
      "control-to-kubernetes-api", "stack-to-free-provider", "stateful-reply",
    ]), capabilities).allowlist).toMatchObject({ networkClass: "free-provider-observe" });
  });

  test("rejects wrong class/profile/provider, C16 aimock or relay edges, and unknown edges", () => {
    expect(() => compileNetworkContract(input("C12F", "aimock-only", "process-deterministic", "aimock", [
      "control-to-kubernetes-api", "stack-to-aimock", "stateful-reply",
    ]), capabilities)).toThrow("immutable network class");
    expect(() => compileNetworkContract(input("C12F", "federation-direct-aimock", "platform-real", "aimock", [
      "control-to-kubernetes-api", "federation-direct-peer", "stack-to-aimock", "stateful-reply",
    ]), capabilities)).toThrow("process-deterministic");
    expect(() => compileNetworkContract(input("C16", "federation-direct-only", "platform-real", "aimock", [
      "control-to-kubernetes-api", "federation-direct-peer", "stateful-reply",
    ]), capabilities)).toThrow("no alternate provider");
    expect(() => compileNetworkContract(input("C16", "federation-direct-only", "platform-real", "none", [
      "control-to-kubernetes-api", "federation-direct-peer", "stack-to-aimock", "stateful-reply",
    ]), capabilities)).toThrow("exactly match");
    expect(() => compileNetworkContract(input("C16", "federation-direct-only", "platform-real", "none", [
      "control-to-kubernetes-api", "federation-direct-peer", "federation-relay", "stateful-reply",
    ]), capabilities)).toThrow("validation failed");
    expect(() => compileNetworkContract(input("C19", "aimock-only", "process-deterministic", "aimock", [
      "control-to-kubernetes-api", "stack-to-aimock", "stateful-reply",
    ]), capabilities)).toThrow("validation failed");
  });
});
