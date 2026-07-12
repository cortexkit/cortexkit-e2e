import { describe, expect, test } from "bun:test";

import { compileNetworkContract, validateCompiledNetworkContract } from "../../src/chaos/network-compiler.js";
import { loadVersionedFile, validateCapabilityManifest } from "../../src/chaos/schema.js";

const capabilities = validateCapabilityManifest(loadVersionedFile("chaos/capabilities.yaml"));
const HASH = "a".repeat(64);

function role(name: string) { const ordinal = ({ controller: 1, executor: 2, aimock: 3, "stack-a": 4, "stack-b": 5, preflight: 6, wrong: 99 } as Record<string, number>)[name] ?? 100; return { podUid: `${name}-uid`, podIp: `10.42.0.${ordinal}`, cgroupId: `${name}-cgroup`, selectorSha256: ordinal.toString(16).padStart(64, "0") }; }
function service(name: string, port: number, target: { podUid: string; podIp: string; selectorSha256: string }, headless = false) { return { name, uid: `${name}-uid`, clusterIp: headless ? "None" : `10.43.0.${port % 250}`, headless, selectorSha256: target.selectorSha256, endpointSliceUid: `${name}-slice`, endpointIps: [(target as { podIp?: string }).podIp ?? "10.42.0.250"], targetPodUids: [target.podUid], port }; }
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
      controller: service("chaos-controller-control", 7443, roles.controller), effectExecutor: service("effect-executor", 7444, roles.effectExecutor),
      aimockControl: service("chaos-aimock-control", 7445, roles.chaosAimock),
      ...(networkClass !== "federation-direct-only" ? { aimockData: service("chaos-aimock-data", 8080, roles.chaosAimock) } : {}),
      ...(["federation-direct-aimock", "federation-direct-only"].includes(networkClass) ? { fedA: service("fed-peer-a", 17443, roles.stackA, true), fedB: service("fed-peer-b", 17443, roles.stackB, true) } : {}),
    },
    providerEndpoints: [], wrongIdentities: { pod: { podUid: "wrong-pod", podIp: "10.42.99.1", cgroupId: "wrong-pod-cgroup", selectorSha256: "d".repeat(64) }, host: { hostPrefix: "198.51.100.9/32", cgroupId: "wrong-host-cgroup", spkiSha256: "e".repeat(64) }, staleFirewallGeneration: 6 }, firewall: { nodeOriginBaselineRuleId: "node-origin-baseline", runnerExceptionsRuleId: "runner-exceptions", hostWitnessIngressRuleId: "host-witness-ingress", identityMatch: "cgroup-v2" },
  };
}

function clone<T>(value: T): T { return structuredClone(value); }

describe("closed network compiler", () => {
  test("renders every concrete global lane and treats stateful reply as metadata", () => {
    const source = input(); const compiled = compileNetworkContract(source, capabilities); const rows = compiled.allowlist.rows as Array<Record<string, unknown>>; const ids = rows.map((row) => row.id);
    for (const id of ["runner-controller-7443", "controller-executor-7444", "controller-aimock-control-7445", "controller-host-witness-7446", "controller-api", "controller-dns-53-udp", "controller-dns-53-tcp", "runner-executor-7444", "controller-executor-ingress-7444", "stackA-executor-ingress-7444", "stackB-executor-ingress-7444", "executor-api", "runner-aimock-control-7445", "stackA-aimock-data-egress-8080", "stackB-aimock-data-ingress-8080"]) expect(ids).toContain(id);
    expect(compiled.allowlist).toMatchObject({ namespaceDenies: { podSelector: {}, allowRules: [] }, enforcement: { statefulReplies: true }, hostFirewall: { identityMatch: "cgroup-v2" } });
    expect(rows.some((row) => String(row.id).includes("stateful"))).toBe(false);
    const witnessLanes = rows.filter((row) => row.port === 7446 && ((row.subjectRole === "controller" && row.peerRole === "host-witness") || (row.subjectRole === "host-witness" && row.peerRole === "controller"))); expect(witnessLanes).toHaveLength(2); expect(witnessLanes.every((row) => row.policyRuleId === null)).toBeTrue();
    const forbiddenRows = compiled.forbidden.rows as Array<Record<string, unknown>>;
    for (const allowed of witnessLanes) expect(forbiddenRows.some((row) => row.subjectRole === allowed.subjectRole && row.subjectIdentity === allowed.subjectIdentity && row.direction === allowed.direction && row.peerRole === allowed.peerRole && row.peerType === allowed.peerType && row.peerIdentity === allowed.peerIdentity && row.protocol === allowed.protocol && row.port === allowed.port && row.subjectPodIp === allowed.subjectPodIp && row.subjectSelectorSha256 === allowed.subjectSelectorSha256 && row.subjectCgroupId === allowed.subjectCgroupId && row.peerPodIp === allowed.peerPodIp && row.peerSelectorSha256 === allowed.peerSelectorSha256 && row.hostPrefix === allowed.hostPrefix && row.serviceClusterIp === allowed.serviceClusterIp && JSON.stringify(row.endpointIps) === JSON.stringify(allowed.endpointIps) && row.serviceUid === allowed.serviceUid && row.endpointSliceUid === allowed.endpointSliceUid && row.policyRuleId === allowed.policyRuleId && row.firewallRuleId === allowed.firewallRuleId && row.requiredProbeIdentity === allowed.requiredProbeIdentity)).toBeFalse();
    expect(forbiddenRows.length + rows.length).toBe(Number(compiled.forbidden.universeCardinality));
    expect(compiled.forbidden.allowlistCardinality).toBe(rows.length);
    expect(forbiddenRows.some((row) => row.subjectRole === "controller" && row.peerRole === "effect-executor" && row.direction === "egress" && row.port === 8080 && row.protocol === "TCP")).toBe(true);
    expect(compiled.allowlist.wrongIdentityProbes).toEqual([
      { id: "wrong-pod-identity", podUid: "wrong-pod", selectorSha256: "d".repeat(64), cgroupId: "wrong-pod-cgroup", hostPrefix: null, spkiSha256: null, firewallGeneration: 7, expectedResult: "FORBIDDEN" },
      { id: "wrong-host-identity", podUid: null, selectorSha256: null, cgroupId: "wrong-host-cgroup", hostPrefix: "198.51.100.9/32", spkiSha256: "e".repeat(64), firewallGeneration: 7, expectedResult: "FORBIDDEN" },
      { id: "stale-firewall-generation", podUid: null, selectorSha256: null, cgroupId: "controller-cgroup", hostPrefix: null, spkiSha256: null, firewallGeneration: 6, expectedResult: "FORBIDDEN" },
    ]);
    expect(compiled.forbidden.wrongIdentityProbes).toEqual(compiled.allowlist.wrongIdentityProbes);
  });

  test("uses the policy subject as row subject and traffic origin/destination as peer for every global lane", () => {
    const rows = compileNetworkContract(input(), capabilities).allowlist.rows as Array<Record<string, unknown>>;
    const expected: Record<string, [string, string, string]> = {
      "runner-controller-egress-7443": ["external-runner", "controller", "egress"],
      "runner-controller-7443": ["controller", "external-runner", "ingress"],
      "controller-executor-7444": ["controller", "effect-executor", "egress"],
      "controller-aimock-control-7445": ["controller", "chaos-aimock", "egress"],
      "host-witness-controller-ingress-7446": ["host-witness", "controller", "ingress"],
      "controller-host-witness-7446": ["controller", "host-witness", "egress"],
      "controller-api": ["controller", "api-server", "egress"],
      "controller-dns-53-udp": ["controller", "coredns", "egress"], "controller-dns-53-tcp": ["controller", "coredns", "egress"],
      "runner-executor-egress-7444": ["external-runner", "effect-executor", "egress"],
      "runner-executor-7444": ["effect-executor", "external-runner", "ingress"],
      "controller-executor-ingress-7444": ["effect-executor", "controller", "ingress"],
      "stackA-executor-ingress-7444": ["effect-executor", "cortexkit-stack-a", "ingress"], "stackB-executor-ingress-7444": ["effect-executor", "cortexkit-stack-b", "ingress"],
      "stackA-executor-egress-7444": ["cortexkit-stack-a", "effect-executor", "egress"], "stackB-executor-egress-7444": ["cortexkit-stack-b", "effect-executor", "egress"],
      "stackA-dns-53-udp": ["cortexkit-stack-a", "coredns", "egress"], "stackA-dns-53-tcp": ["cortexkit-stack-a", "coredns", "egress"],
      "stackB-dns-53-udp": ["cortexkit-stack-b", "coredns", "egress"], "stackB-dns-53-tcp": ["cortexkit-stack-b", "coredns", "egress"],
      "executor-api": ["effect-executor", "api-server", "egress"],
      "runner-aimock-control-egress-7445": ["external-runner", "chaos-aimock", "egress"],
      "runner-aimock-control-7445": ["chaos-aimock", "external-runner", "ingress"], "controller-aimock-ingress-7445": ["chaos-aimock", "controller", "ingress"],
      "stackA-aimock-data-egress-8080": ["cortexkit-stack-a", "chaos-aimock", "egress"], "stackB-aimock-data-egress-8080": ["cortexkit-stack-b", "chaos-aimock", "egress"],
      "stackA-aimock-data-ingress-8080": ["chaos-aimock", "cortexkit-stack-a", "ingress"], "stackB-aimock-data-ingress-8080": ["chaos-aimock", "cortexkit-stack-b", "ingress"],
    };
    expect(rows).toHaveLength(Object.keys(expected).length);
    for (const row of rows) expect([row.subjectRole, row.peerRole, row.direction]).toEqual(expected[String(row.id)]!);
  });

  test("supports storage-deterministic and enforces exact scenario profile/class combinations", () => {
    expect(() => compileNetworkContract(input("C02I", "platform-real", "aimock-only"), capabilities)).not.toThrow();
    expect(() => compileNetworkContract(input("C02T", "platform-real", "aimock-only"), capabilities)).not.toThrow();
    expect(() => compileNetworkContract(input("C09", "storage-deterministic", "aimock-only"), capabilities)).not.toThrow();
    expect(() => compileNetworkContract(input("C09", "process-deterministic", "aimock-only"), capabilities)).toThrow("security profile");
    expect(() => compileNetworkContract(input("C16", "platform-real", "aimock-only"), capabilities)).toThrow("network class");
  });

  test("renders four exact federation rows and forbids C16 aimock/provider/proxy/relay/rendezvous lanes", () => {
    const compiled = compileNetworkContract(input("C16", "platform-real", "federation-direct-only"), capabilities); const rows = compiled.allowlist.rows as Array<Record<string, unknown>>;
    const federation = rows.filter((row) => String(row.id).startsWith("federation-"));
    expect(federation.map((row) => row.id)).toEqual(["federation-a-ingress-b-17443", "federation-a-egress-b-17443", "federation-b-ingress-a-17443", "federation-b-egress-a-17443"]);
    expect(federation.map((row) => [row.subjectRole, row.peerRole, row.direction])).toEqual([
      ["cortexkit-stack-a", "cortexkit-stack-b", "ingress"], ["cortexkit-stack-a", "cortexkit-stack-b", "egress"],
      ["cortexkit-stack-b", "cortexkit-stack-a", "ingress"], ["cortexkit-stack-b", "cortexkit-stack-a", "egress"],
    ]);
    expect(rows.some((row) => /aimock-data|provider|proxy|relay|rendezvous/.test(String(row.id)))).toBe(false);
    const sentinels = new Set((compiled.forbidden.rows as Array<Record<string, unknown>>).map((row) => row.peerRole));
    for (const sentinel of ["aimock-data", "external-provider", "proxy", "relay", "rendezvous"]) expect(sentinels.has(sentinel)).toBe(true);
  });

  test("keeps C15O exact provider /32 or /128:443 plus aimock baseline", () => {
    const source = input("C15O", "platform-real", "free-provider-observe"); source.providerEndpoints = [{ fqdn: "provider.example", hostPrefix: "203.0.113.8/32", port: 443 }];
    const rows = compileNetworkContract(source, capabilities).allowlist.rows as Array<Record<string, unknown>>;
    const providers = rows.filter((row) => row.hostPrefix === "203.0.113.8/32" && row.port === 443);
    expect(providers.map((row) => [row.subjectRole, row.peerRole, row.direction])).toEqual([["cortexkit-stack-a", "free-provider", "egress"], ["cortexkit-stack-b", "free-provider", "egress"]]);
    expect(rows.some((row) => String(row.id).includes("aimock-data"))).toBe(true);
    const wildcard = clone(source); wildcard.providerEndpoints = [{ fqdn: "provider.example", hostPrefix: "0.0.0.0/0", port: 443 }]; expect(() => compileNetworkContract(wildcard, capabilities)).toThrow();
  });

  test("rejects omission or substitution of every lane, deny, selector, endpoint, cgroup, firewall, direction, port, and probe", () => {
    const source = input(); const compiled = compileNetworkContract(source, capabilities); const rows = compiled.allowlist.rows as Array<Record<string, unknown>>;
    for (let index = 0; index < rows.length; index += 1) { const changed = clone(compiled.allowlist); (changed.rows as unknown[]).splice(index, 1); expect(() => validateCompiledNetworkContract(source, capabilities, changed, compiled.forbidden), String(rows[index]?.id)).toThrow("allowlist"); }
    for (let index = 0; index < rows.length; index += 1) { const changed = clone(compiled.allowlist); const row = (changed.rows as Array<Record<string, unknown>>)[index]!; [row.subjectRole, row.peerRole] = [row.peerRole, row.subjectRole]; expect(() => validateCompiledNetworkContract(source, capabilities, changed, compiled.forbidden), `swapped ${String(row.id)}`).toThrow(); }
    const mutations: Array<(value: Record<string, unknown>) => void> = [
      (value) => { ((value.namespaceDenies as Record<string, unknown>).allowRules as unknown[]).push({}); },
      (value) => { (value.installation as Record<string, unknown>).denyOnlyPreflightProven = false; },
      (value) => { ((value.denyOnlyPreflight as Record<string, unknown>).listeners as unknown[]).push(7444); },
      (value) => { (value.hostFirewall as Record<string, unknown>).identityMatch = "uid"; },
      (value) => { value.controllerFirewallGeneration = 8; },
      (value) => { const row = (value.rows as Array<Record<string, unknown>>)[0]!; row.direction = row.direction === "egress" ? "ingress" : "egress"; },
      (value) => { ((value.rows as Array<Record<string, unknown>>)[0]!).port = 7444; },
      (value) => { ((value.rows as Array<Record<string, unknown>>)[0]!).subjectSelectorSha256 = "f".repeat(64); },
      (value) => { ((value.rows as Array<Record<string, unknown>>)[0]!).endpointSliceUid = "wrong-slice"; },
      (value) => { ((value.rows as Array<Record<string, unknown>>)[0]!).subjectCgroupId = "wrong-cgroup"; },
      (value) => { ((value.rows as Array<Record<string, unknown>>)[0]!).firewallRuleId = "wrong-rule"; },
      (value) => { ((value.rows as Array<Record<string, unknown>>)[0]!).requiredProbeIdentity = "wrong-probe"; },
      (value) => { ((value.wrongIdentityProbes as Array<Record<string, unknown>>)[0]!).podUid = "substituted"; },
    ];
    for (const mutate of mutations) { const changed = clone(compiled.allowlist); mutate(changed); expect(() => validateCompiledNetworkContract(source, capabilities, changed, compiled.forbidden)).toThrow(); }
    const wrongPodProbe = input(); ((wrongPodProbe.wrongIdentities as Record<string, Record<string, unknown>>).pod!).podUid = "controller-uid"; expect(() => compileNetworkContract(wrongPodProbe, capabilities)).toThrow("wrong Pod probe");
    const staleGeneration = input(); ((staleGeneration.wrongIdentities as Record<string, unknown>).staleFirewallGeneration) = 7; expect(() => compileNetworkContract(staleGeneration, capabilities)).toThrow("must precede");
    const missingForbidden = clone(compiled.forbidden); (missingForbidden.rows as unknown[]).pop(); expect(() => validateCompiledNetworkContract(source, capabilities, compiled.allowlist, missingForbidden)).toThrow("forbidden");
  }, 90_000);

  test("requires only class-eligible Services and exact selectors/headless joins", () => {
    const base = input();
    expect((base.services as Record<string, unknown>).fedA).toBeUndefined();
    const forbiddenFederation = input(); const baseRoles = forbiddenFederation.roles as Record<string, ReturnType<typeof role>>; (forbiddenFederation.services as Record<string, unknown>).fedA = service("fed-peer-a", 17443, baseRoles.stackA!, true); expect(() => compileNetworkContract(forbiddenFederation, capabilities)).toThrow("federation Services");
    const c16 = input("C16", "platform-real", "federation-direct-only"); expect((c16.services as Record<string, unknown>).aimockData).toBeUndefined();
    const forbiddenAimock = clone(c16); const c16Roles = forbiddenAimock.roles as Record<string, ReturnType<typeof role>>; (forbiddenAimock.services as Record<string, unknown>).aimockData = service("chaos-aimock-data", 8080, c16Roles.chaosAimock!); expect(() => compileNetworkContract(forbiddenAimock, capabilities)).toThrow("chaos-aimock-data");
    const missingFed = clone(c16); delete (missingFed.services as Record<string, unknown>).fedA; expect(() => compileNetworkContract(missingFed, capabilities)).toThrow("federation Services");
    const nonHeadless = clone(c16); ((nonHeadless.services as Record<string, unknown>).fedA as Record<string, unknown>).headless = false; expect(() => compileNetworkContract(nonHeadless, capabilities)).toThrow("headless");
  });

  test("rejects malformed, noncanonical, ambiguous, and family-mismatched addresses", () => {
    for (const prefix of ["999.999.999.999/32", "10.0.0.1/24", "2001:0db8::1/128", "::ffff:10.0.0.1/128", "2001:db8::1/64"]) {
      const changed = input(); (changed.runner as Record<string, unknown>).hostPrefix = prefix; expect(() => compileNetworkContract(changed, capabilities)).toThrow();
    }
    const badPod = input(); ((badPod.roles as Record<string, Record<string, unknown>>).controller!).podIp = "010.42.0.10"; expect(() => compileNetworkContract(badPod, capabilities)).toThrow();
    const badService = input(); ((badService.services as Record<string, Record<string, unknown>>).controller!).clusterIp = "999.1.1.1"; expect(() => compileNetworkContract(badService, capabilities)).toThrow();
    const badEndpoint = input(); (((badEndpoint.services as Record<string, Record<string, unknown>>).controller!).endpointIps as string[])[0] = "2001:db8::10"; expect(() => compileNetworkContract(badEndpoint, capabilities)).toThrow();
    const badDns = input(); (badDns.dns as Record<string, unknown>).clusterIp = "300.43.0.10"; expect(() => compileNetworkContract(badDns, capabilities)).toThrow("DNS ClusterIP");
  });

  test("rejects wrong Service/EndpointSlice joins and unknown edges", () => {
    const wrongEndpoint = input(); (((wrongEndpoint.services as Record<string, unknown>).effectExecutor as Record<string, unknown>).targetPodUids as string[])[0] = "wrong-pod"; expect(() => compileNetworkContract(wrongEndpoint, capabilities)).toThrow("Service/EndpointSlice");
    const wrongSelector = input(); ((wrongSelector.services as Record<string, Record<string, unknown>>).effectExecutor!).selectorSha256 = "f".repeat(64); expect(() => compileNetworkContract(wrongSelector, capabilities)).toThrow("selector");
    const wrongEndpointIp = input(); (((wrongEndpointIp.services as Record<string, unknown>).effectExecutor as Record<string, unknown>).endpointIps as string[])[0] = "10.42.0.250"; expect(() => compileNetworkContract(wrongEndpointIp, capabilities)).toThrow("Service/EndpointSlice");
    const aliasedPodIp = input(); ((aliasedPodIp.roles as Record<string, Record<string, unknown>>).effectExecutor!).podIp = ((aliasedPodIp.roles as Record<string, Record<string, unknown>>).controller!).podIp; expect(() => compileNetworkContract(aliasedPodIp, capabilities)).toThrow("Pod IPs");
    const extra = compileNetworkContract(input(), capabilities); (extra.allowlist.rows as unknown[]).push({ edge: "unknown" }); expect(() => validateCompiledNetworkContract(input(), capabilities, extra.allowlist, extra.forbidden)).toThrow();
  });
});
