import { describe, expect, test } from "bun:test";

import { compileNetworkContract, validateCompiledNetworkContract } from "../../src/chaos/network-compiler.js";
import { loadVersionedFile, validateCapabilityManifest } from "../../src/chaos/schema.js";

const capabilities = validateCapabilityManifest(loadVersionedFile("chaos/capabilities.yaml"));
const HASH = "a".repeat(64);

function role(name: string) { return { podUid: `${name}-uid`, podIp: `10.42.0.${name.length + 1}`, cgroupId: `${name}-cgroup`, selectorSha256: HASH }; }
function service(name: string, port: number, targetPodUids: string[]) { return { name, uid: `${name}-uid`, clusterIp: `10.43.0.${port % 250}`, selectorSha256: HASH, endpointSliceUid: `${name}-slice`, targetPodUids, port }; }
function input(scenarioId = "C01", securityProfile = "process-deterministic", networkClass = "aimock-only"): Record<string, unknown> {
  const roles = { controller: role("controller"), effectExecutor: role("executor"), chaosAimock: role("aimock"), stackA: role("stack-a"), stackB: role("stack-b"), denyOnlyPreflight: role("preflight") };
  return {
    schemaVersion: "chaos.network-compiler-input/v1", scenarioId, securityProfile, networkClass,
    namespace: { name: "chaos-campaign", uid: "namespace-uid", defaultDenyIngressPolicyUid: "deny-ingress-uid", defaultDenyEgressPolicyUid: "deny-egress-uid" },
    installation: { denyOnlyPreflightProven: true, order: ["namespace", "default-denies", "services", "role-policies", "clusterips-bound", "host-firewall", "harness-pods"], controllerFirewallGeneration: 7 },
    roles,
    runner: { hostPrefix: "192.0.2.10/32", cgroupId: "runner-cgroup", spkiSha256: "b".repeat(64) }, hostWitness: { hostPrefix: "192.0.2.20/32", cgroupId: "witness-cgroup", spkiSha256: "c".repeat(64) },
    apiServer: { hostPrefix: "192.0.2.30/32", port: 6443 }, dns: { namespaceUid: "kube-system-uid", serviceUid: "dns-service-uid", clusterIp: "10.43.0.10", endpointSliceUid: "dns-slice-uid", endpointIps: ["10.42.0.10"], selectorSha256: HASH },
    services: {
      controller: service("chaos-controller-control", 7443, [roles.controller.podUid]), effectExecutor: service("effect-executor", 7444, [roles.effectExecutor.podUid]),
      aimockControl: service("chaos-aimock-control", 7445, [roles.chaosAimock.podUid]), aimockData: service("chaos-aimock-data", 8080, [roles.chaosAimock.podUid]),
      fedA: service("fed-peer-a", 17443, [roles.stackA.podUid]), fedB: service("fed-peer-b", 17443, [roles.stackB.podUid]),
    },
    providerEndpoints: [], firewall: { nodeOriginBaselineRuleId: "node-origin-baseline", runnerExceptionsRuleId: "runner-exceptions", hostWitnessIngressRuleId: "host-witness-ingress", identityMatch: "cgroup-v2" },
  };
}

function clone<T>(value: T): T { return structuredClone(value); }

describe("closed network compiler", () => {
  test("renders every concrete global lane and treats stateful reply as metadata", () => {
    const source = input(); const compiled = compileNetworkContract(source, capabilities); const rows = compiled.allowlist.rows as Array<Record<string, unknown>>; const ids = rows.map((row) => row.id);
    for (const id of ["runner-controller-7443", "controller-executor-7444", "controller-aimock-control-7445", "controller-host-witness-7446", "controller-api", "controller-dns-53-udp", "controller-dns-53-tcp", "runner-executor-7444", "controller-executor-ingress-7444", "stackA-executor-ingress-7444", "stackB-executor-ingress-7444", "executor-api", "runner-aimock-control-7445", "stackA-aimock-data-egress-8080", "stackB-aimock-data-ingress-8080"]) expect(ids).toContain(id);
    expect(compiled.allowlist).toMatchObject({ namespaceDenies: { podSelector: {}, allowRules: [] }, enforcement: { statefulReplies: true }, hostFirewall: { identityMatch: "cgroup-v2" } });
    expect(rows.some((row) => String(row.id).includes("stateful"))).toBe(false);
    expect((compiled.forbidden.rows as unknown[]).length).toBeGreaterThan(500);
  });

  test("supports storage-deterministic and enforces exact scenario profile/class combinations", () => {
    expect(() => compileNetworkContract(input("C09", "storage-deterministic", "aimock-only"), capabilities)).not.toThrow();
    expect(() => compileNetworkContract(input("C09", "process-deterministic", "aimock-only"), capabilities)).toThrow("security profile");
    expect(() => compileNetworkContract(input("C16", "platform-real", "aimock-only"), capabilities)).toThrow("network class");
  });

  test("renders four exact federation rows and forbids C16 aimock/provider/proxy/relay/rendezvous lanes", () => {
    const compiled = compileNetworkContract(input("C16", "platform-real", "federation-direct-only"), capabilities); const rows = compiled.allowlist.rows as Array<Record<string, unknown>>;
    expect(rows.filter((row) => String(row.id).startsWith("federation-")).map((row) => row.id)).toEqual(["federation-a-ingress-b-17443", "federation-a-egress-b-17443", "federation-b-ingress-a-17443", "federation-b-egress-a-17443"]);
    expect(rows.some((row) => /aimock-data|provider|proxy|relay|rendezvous/.test(String(row.id)))).toBe(false);
    const sentinels = new Set((compiled.forbidden.rows as Array<Record<string, unknown>>).map((row) => row.destinationSentinel));
    for (const sentinel of ["aimock-data", "external-provider", "proxy", "relay", "rendezvous"]) expect(sentinels.has(sentinel)).toBe(true);
  });

  test("keeps C15O exact provider /32 or /128:443 plus aimock baseline", () => {
    const source = input("C15O", "platform-real", "free-provider-observe"); source.providerEndpoints = [{ fqdn: "provider.example", hostPrefix: "203.0.113.8/32", port: 443 }];
    const rows = compileNetworkContract(source, capabilities).allowlist.rows as Array<Record<string, unknown>>;
    expect(rows.some((row) => row.hostPrefix === "203.0.113.8/32" && row.port === 443)).toBe(true); expect(rows.some((row) => String(row.id).includes("aimock-data"))).toBe(true);
    const wildcard = clone(source); wildcard.providerEndpoints = [{ fqdn: "provider.example", hostPrefix: "0.0.0.0/0", port: 443 }]; expect(() => compileNetworkContract(wildcard, capabilities)).toThrow();
  });

  test("rejects omission or substitution of every lane, deny, selector, endpoint, cgroup, firewall, direction, port, and probe", () => {
    const source = input(); const compiled = compileNetworkContract(source, capabilities); const rows = compiled.allowlist.rows as Array<Record<string, unknown>>;
    for (let index = 0; index < rows.length; index += 1) { const changed = clone(compiled.allowlist); (changed.rows as unknown[]).splice(index, 1); expect(() => validateCompiledNetworkContract(source, capabilities, changed, compiled.forbidden), String(rows[index]?.id)).toThrow("allowlist"); }
    const mutations: Array<(value: Record<string, unknown>) => void> = [
      (value) => { ((value.namespaceDenies as Record<string, unknown>).allowRules as unknown[]).push({}); },
      (value) => { (value.installation as Record<string, unknown>).denyOnlyPreflightProven = false; },
      (value) => { ((value.denyOnlyPreflight as Record<string, unknown>).listeners as unknown[]).push(7444); },
      (value) => { (value.hostFirewall as Record<string, unknown>).identityMatch = "uid"; },
      (value) => { value.controllerFirewallGeneration = 8; },
      (value) => { ((value.rows as Array<Record<string, unknown>>)[0]!).direction = "egress"; },
      (value) => { ((value.rows as Array<Record<string, unknown>>)[0]!).port = 7444; },
      (value) => { ((value.rows as Array<Record<string, unknown>>)[0]!).sourceSelectorSha256 = "f".repeat(64); },
      (value) => { ((value.rows as Array<Record<string, unknown>>)[0]!).endpointSliceUid = "wrong-slice"; },
      (value) => { ((value.rows as Array<Record<string, unknown>>)[0]!).sourceCgroupId = "wrong-cgroup"; },
      (value) => { ((value.rows as Array<Record<string, unknown>>)[0]!).firewallRuleId = "wrong-rule"; },
      (value) => { ((value.rows as Array<Record<string, unknown>>)[0]!).requiredProbeIdentity = "wrong-probe"; },
    ];
    for (const mutate of mutations) { const changed = clone(compiled.allowlist); mutate(changed); expect(() => validateCompiledNetworkContract(source, capabilities, changed, compiled.forbidden)).toThrow(); }
    const missingForbidden = clone(compiled.forbidden); (missingForbidden.rows as unknown[]).pop(); expect(() => validateCompiledNetworkContract(source, capabilities, compiled.allowlist, missingForbidden)).toThrow("forbidden");
  });

  test("rejects wrong Service/EndpointSlice joins and unknown edges", () => {
    const wrongEndpoint = input(); (((wrongEndpoint.services as Record<string, unknown>).effectExecutor as Record<string, unknown>).targetPodUids as string[])[0] = "wrong-pod"; expect(() => compileNetworkContract(wrongEndpoint, capabilities)).toThrow("Service/EndpointSlice");
    const extra = compileNetworkContract(input(), capabilities); (extra.allowlist.rows as unknown[]).push({ edge: "unknown" }); expect(() => validateCompiledNetworkContract(input(), capabilities, extra.allowlist, extra.forbidden)).toThrow();
  });
});
