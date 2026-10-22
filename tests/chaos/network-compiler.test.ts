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
    providerEndpoints: [], wrongCandidates: { pod: { podUid: "wrong-pod", podIp: "10.42.99.1", cgroupId: "wrong-pod-cgroup", selectorSha256: "d".repeat(64) }, host: { hostPrefix: "198.51.100.9/32", cgroupId: "wrong-host-cgroup", spkiSha256: "e".repeat(64) }, service: { uid: "wrong-service-uid", clusterIp: "10.43.99.1" }, endpointSlice: { uid: "wrong-slice-uid", endpointIps: ["10.42.99.2"] }, selectorSha256: "f".repeat(64), cgroupId: "wrong-cgroup", staleFirewallGeneration: 6 }, firewall: { nodeOriginBaselineRuleId: "node-origin-baseline", runnerExceptionsRuleId: "runner-exceptions", hostWitnessIngressRuleId: "host-witness-ingress", identityMatch: "cgroup-v2" },
  };
}

function clone<T>(value: T): T { return structuredClone(value); }
const ROUTE_FIELDS = ["subjectRole", "subjectType", "subjectIdentity", "subjectPodUid", "subjectPodIp", "subjectSelectorSha256", "subjectHostSpkiSha256", "subjectHostPrefix", "subjectCgroupId", "firewallGeneration", "securityProfile", "networkClass", "direction", "peerRole", "peerType", "peerIdentity", "peerPodUid", "peerPodIp", "peerSelectorSha256", "peerHostSpkiSha256", "peerCgroupId", "hostPrefix", "serviceClusterIp", "endpointIps", "serviceUid", "endpointSliceUid", "protocol", "port"] as const;
const routeKey = (row: Record<string, unknown>) => JSON.stringify(Object.fromEntries(ROUTE_FIELDS.map((field) => [field, row[field]])));

describe("closed network compiler", () => {
  test("renders every concrete global lane and treats stateful reply as metadata", () => {
    const source = input(); const compiled = compileNetworkContract(source, capabilities); const rows = compiled.allowlist.rows as Array<Record<string, unknown>>; const ids = rows.map((row) => row.id);
    for (const id of ["runner-controller-7443", "controller-executor-7444", "controller-aimock-control-7445", "controller-host-witness-7446", "controller-api", "controller-dns-53-udp", "controller-dns-53-tcp", "runner-executor-7444", "controller-executor-ingress-7444", "stackA-executor-ingress-7444", "stackB-executor-ingress-7444", "executor-api", "controller-aimock-ingress-7445", "stackA-aimock-data-egress-8080", "stackB-aimock-data-ingress-8080"]) expect(ids).toContain(id);
    // The design admits only the controller on 7445; the external runner reaches chaos-aimock through the host runner socket instead.
    for (const id of ["runner-aimock-control-7445", "runner-aimock-control-egress-7445"]) expect(ids).not.toContain(id);
    expect(compiled.allowlist).toMatchObject({ namespaceDenies: { podSelector: {}, allowRules: [] }, enforcement: { statefulReplies: true }, hostFirewall: { identityMatch: "cgroup-v2" } });
    expect(rows.some((row) => String(row.id).includes("stateful"))).toBe(false);
    const witnessLanes = rows.filter((row) => row.port === 7446 && ((row.subjectRole === "controller" && row.peerRole === "host-witness") || (row.subjectRole === "host-witness" && row.peerRole === "controller"))); expect(witnessLanes).toHaveLength(2); expect(witnessLanes.every((row) => row.policyRuleId === null)).toBeTrue();
    const forbiddenRows = compiled.forbidden.rows as Array<Record<string, unknown>>;
    for (const allowed of witnessLanes) expect(forbiddenRows.some((row) => row.subjectRole === allowed.subjectRole && row.subjectIdentity === allowed.subjectIdentity && row.direction === allowed.direction && row.peerRole === allowed.peerRole && row.peerType === allowed.peerType && row.peerIdentity === allowed.peerIdentity && row.protocol === allowed.protocol && row.port === allowed.port && row.subjectPodIp === allowed.subjectPodIp && row.subjectSelectorSha256 === allowed.subjectSelectorSha256 && row.subjectCgroupId === allowed.subjectCgroupId && row.peerPodIp === allowed.peerPodIp && row.peerSelectorSha256 === allowed.peerSelectorSha256 && row.hostPrefix === allowed.hostPrefix && row.serviceClusterIp === allowed.serviceClusterIp && JSON.stringify(row.endpointIps) === JSON.stringify(allowed.endpointIps) && row.serviceUid === allowed.serviceUid && row.endpointSliceUid === allowed.endpointSliceUid && row.policyRuleId === allowed.policyRuleId && row.firewallRuleId === allowed.firewallRuleId && row.requiredProbeIdentity === allowed.requiredProbeIdentity)).toBeFalse();
    expect(forbiddenRows.length + rows.length).toBe(Number(compiled.forbidden.universeCardinality));
    expect(compiled.forbidden.allowlistCardinality).toBe(rows.length);
    expect(forbiddenRows.some((row) => row.subjectRole === "controller" && row.peerRole === "effect-executor" && row.direction === "egress" && row.port === 8080 && row.protocol === "TCP")).toBe(true);
    expect((compiled.allowlist.wrongIdentityProbes as Array<Record<string, unknown>>).map((probe) => probe.id)).toEqual(["controller-wrong-pod-uid", "controller-wrong-pod-ip", "controller-wrong-selector", "controller-wrong-cgroup", "controller-stale-firewall-generation", "external-runner-wrong-spki", "external-runner-wrong-prefix", "external-runner-wrong-cgroup", "controller-service-wrong-uid", "controller-service-wrong-cluster-ip", "controller-service-wrong-selector", "controller-service-wrong-endpoint-slice-uid", "controller-service-wrong-endpoint-slice-ips"]);
    expect(compiled.forbidden.wrongIdentityProbes).toEqual(compiled.allowlist.wrongIdentityProbes);
  });

  test("equals an independently enumerated full-dimensional fixture universe minus allowed routes", () => {
    const source = input(); const compiled = compileNetworkContract(source, capabilities); const generation = 7;
    const roles = source.roles as Record<string, ReturnType<typeof role>>; const services = source.services as Record<string, ReturnType<typeof service>>; const wrong = source.wrongCandidates as Record<string, any>;
    const podSubject = (subjectRole: string, value: ReturnType<typeof role>, firewallGeneration = generation) => ({ subjectRole, subjectType: "pod", subjectIdentity: value.podUid, subjectPodUid: value.podUid, subjectPodIp: value.podIp, subjectSelectorSha256: value.selectorSha256, subjectHostSpkiSha256: null, subjectHostPrefix: null, subjectCgroupId: value.cgroupId, firewallGeneration });
    const hostSubject = (subjectRole: string, value: Record<string, string>) => ({ subjectRole, subjectType: "host", subjectIdentity: value.spkiSha256, subjectPodUid: null, subjectPodIp: null, subjectSelectorSha256: null, subjectHostSpkiSha256: value.spkiSha256, subjectHostPrefix: value.hostPrefix, subjectCgroupId: value.cgroupId, firewallGeneration: generation });
    const podPeer = (peerRole: string, value: ReturnType<typeof role>) => ({ peerRole, peerType: "pod", peerIdentity: value.podUid, peerPodUid: value.podUid, peerPodIp: value.podIp, peerSelectorSha256: value.selectorSha256, peerHostSpkiSha256: null, peerCgroupId: value.cgroupId, hostPrefix: null, serviceClusterIp: null, endpointIps: [value.podIp], serviceUid: null, endpointSliceUid: null });
    const servicePeer = (peerRole: string, value: ReturnType<typeof service>, target: ReturnType<typeof role>) => ({ peerRole, peerType: "service-endpoints", peerIdentity: target.podUid, peerPodUid: target.podUid, peerPodIp: target.podIp, peerSelectorSha256: value.selectorSha256, peerHostSpkiSha256: null, peerCgroupId: target.cgroupId, hostPrefix: null, serviceClusterIp: value.clusterIp, endpointIps: value.endpointIps, serviceUid: value.uid, endpointSliceUid: value.endpointSliceUid });
    const hostPeer = (peerRole: string, peerType: string, identity: string, prefix: string, value?: Record<string, string>) => ({ peerRole, peerType, peerIdentity: identity, peerPodUid: null, peerPodIp: null, peerSelectorSha256: null, peerHostSpkiSha256: value?.spkiSha256 ?? null, peerCgroupId: value?.cgroupId ?? null, hostPrefix: prefix, serviceClusterIp: null, endpointIps: [], serviceUid: null, endpointSliceUid: null });
    const roleRows: Array<[string, ReturnType<typeof role>]> = [["controller", roles.controller!], ["effect-executor", roles.effectExecutor!], ["chaos-aimock", roles.chaosAimock!], ["cortexkit-stack-a", roles.stackA!], ["cortexkit-stack-b", roles.stackB!], ["deny-only-preflight", roles.denyOnlyPreflight!]];
    const controller = podSubject("controller", roles.controller!); const runner = hostSubject("external-runner", source.runner as Record<string, string>);
    const subjectVariants = [{ ...controller, subjectPodUid: wrong.pod.podUid }, { ...controller, subjectPodIp: wrong.pod.podIp }, { ...controller, subjectSelectorSha256: wrong.selectorSha256 }, { ...controller, subjectCgroupId: wrong.cgroupId }, { ...controller, firewallGeneration: wrong.staleFirewallGeneration }, { ...runner, subjectHostSpkiSha256: wrong.host.spkiSha256 }, { ...runner, subjectHostPrefix: wrong.host.hostPrefix }, { ...runner, subjectCgroupId: wrong.host.cgroupId }];
    const subjects = roleRows.map(([name, value]) => podSubject(name, value)); subjects.push(runner as any, hostSubject("host-witness", source.hostWitness as Record<string, string>) as any, podSubject("wrong-pod", wrong.pod), hostSubject("wrong-host", wrong.host) as any, ...subjectVariants as any);
    const peers: Array<Record<string, unknown>> = roleRows.map(([name, value]) => podPeer(name, value)); peers.push(hostPeer("external-runner", "host-prefix", (source.runner as any).spkiSha256, (source.runner as any).hostPrefix, source.runner as any), hostPeer("host-witness", "host-prefix", (source.hostWitness as any).spkiSha256, (source.hostWitness as any).hostPrefix, source.hostWitness as any), hostPeer("api-server", "api-endpoint", (source.apiServer as any).hostPrefix, (source.apiServer as any).hostPrefix), podPeer("wrong-pod", wrong.pod), hostPeer("wrong-host", "host-prefix", wrong.host.spkiSha256, wrong.host.hostPrefix, wrong.host));
    for (const [name, serviceValue, target] of [["controller", services.controller!, roles.controller!], ["effect-executor", services.effectExecutor!, roles.effectExecutor!], ["chaos-aimock", services.aimockControl!, roles.chaosAimock!], ["chaos-aimock", services.aimockData!, roles.chaosAimock!]] as const) peers.push(servicePeer(name, serviceValue, target));
    const dns = source.dns as any; peers.push({ peerRole: "coredns", peerType: "dns-endpoints", peerIdentity: dns.serviceUid, peerPodUid: null, peerPodIp: null, peerSelectorSha256: dns.selectorSha256, peerHostSpkiSha256: null, peerCgroupId: null, hostPrefix: null, serviceClusterIp: dns.clusterIp, endpointIps: dns.endpointIps, serviceUid: dns.serviceUid, endpointSliceUid: dns.endpointSliceUid });
    const controllerService = servicePeer("controller", services.controller!, roles.controller!); const peerVariants = [{ ...controllerService, serviceUid: wrong.service.uid }, { ...controllerService, serviceClusterIp: wrong.service.clusterIp }, { ...controllerService, peerSelectorSha256: wrong.selectorSha256 }, { ...controllerService, endpointSliceUid: wrong.endpointSlice.uid }, { ...controllerService, endpointIps: wrong.endpointSlice.endpointIps }]; peers.push(...peerVariants);
    for (const name of ["aimock-data", "external-provider", "proxy", "relay", "rendezvous"]) peers.push({ ...hostPeer(name, "host-prefix", wrong.host.spkiSha256, wrong.host.hostPrefix, wrong.host), peerRole: name });
    const ports = [53, 443, 6443, 7443, 7444, 7445, 7446, 8080, 17443]; const expected = new Set<string>();
    for (const subject of subjects) for (const peer of peers) for (const direction of ["ingress", "egress"]) for (const protocol of ["TCP", "UDP"]) for (const port of ports) expected.add(routeKey({ ...subject, ...peer, securityProfile: "process-deterministic", networkClass: "aimock-only", direction, protocol, port }));
    const emitted = new Set([...(compiled.allowlist.rows as Array<Record<string, unknown>>), ...(compiled.forbidden.rows as Array<Record<string, unknown>>)].map(routeKey));
    expect(subjects).toHaveLength(18); expect(peers).toHaveLength(26); expect(ports).toHaveLength(9);
    expect(compiled.forbidden.subjectCandidateCount).toBe(18); expect(compiled.forbidden.peerCandidateCount).toBe(26); expect(compiled.forbidden.universeCardinality).toBe(18 * 26 * 2 * 2 * 9);
    expect(emitted).toEqual(expected); expect(expected.size).toBe(18 * 26 * 2 * 2 * 9);
  }, 90_000);

  test("keeps admitted role/type/identity semantics while mutating one authenticated dimension per adverse probe", () => {
    const source = input(); const compiled = compileNetworkContract(source, capabilities); const probes = compiled.allowlist.wrongIdentityProbes as Array<{ id: string; candidate: Record<string, unknown>; expectedResult: string }>;
    const rows = compiled.allowlist.rows as Array<Record<string, unknown>>; const forbiddenRows = compiled.forbidden.rows as Array<Record<string, unknown>>; const allowedKeys = new Set(rows.map(routeKey)); const forbiddenKeys = new Set(forbiddenRows.map(routeKey));
    const controller = rows.find((row) => row.id === "controller-executor-7444")!; const runner = rows.find((row) => row.id === "runner-controller-egress-7443")!;
    const subjectFields = ROUTE_FIELDS.slice(0, 10); const peerFields = ROUTE_FIELDS.slice(13, 26);
    const subjectBase = Object.fromEntries(subjectFields.map((field) => [field, controller[field]])); const runnerBase = Object.fromEntries(subjectFields.map((field) => [field, runner[field]])); const serviceBase = Object.fromEntries(peerFields.map((field) => [field, runner[field]]));
    const wrong = source.wrongCandidates as Record<string, any>;
    const expected = new Map<string, { base: Record<string, unknown>; field: string; candidate: Record<string, unknown>; routeBase: Record<string, unknown> }>([
      ["controller-wrong-pod-uid", { base: subjectBase, field: "subjectPodUid", candidate: { ...subjectBase, subjectPodUid: wrong.pod.podUid }, routeBase: controller }],
      ["controller-wrong-pod-ip", { base: subjectBase, field: "subjectPodIp", candidate: { ...subjectBase, subjectPodIp: wrong.pod.podIp }, routeBase: controller }],
      ["controller-wrong-selector", { base: subjectBase, field: "subjectSelectorSha256", candidate: { ...subjectBase, subjectSelectorSha256: wrong.selectorSha256 }, routeBase: controller }],
      ["controller-wrong-cgroup", { base: subjectBase, field: "subjectCgroupId", candidate: { ...subjectBase, subjectCgroupId: wrong.cgroupId }, routeBase: controller }],
      ["controller-stale-firewall-generation", { base: subjectBase, field: "firewallGeneration", candidate: { ...subjectBase, firewallGeneration: wrong.staleFirewallGeneration }, routeBase: controller }],
      ["external-runner-wrong-spki", { base: runnerBase, field: "subjectHostSpkiSha256", candidate: { ...runnerBase, subjectHostSpkiSha256: wrong.host.spkiSha256 }, routeBase: runner }],
      ["external-runner-wrong-prefix", { base: runnerBase, field: "subjectHostPrefix", candidate: { ...runnerBase, subjectHostPrefix: wrong.host.hostPrefix }, routeBase: runner }],
      ["external-runner-wrong-cgroup", { base: runnerBase, field: "subjectCgroupId", candidate: { ...runnerBase, subjectCgroupId: wrong.host.cgroupId }, routeBase: runner }],
      ["controller-service-wrong-uid", { base: serviceBase, field: "serviceUid", candidate: { ...serviceBase, serviceUid: wrong.service.uid }, routeBase: runner }],
      ["controller-service-wrong-cluster-ip", { base: serviceBase, field: "serviceClusterIp", candidate: { ...serviceBase, serviceClusterIp: wrong.service.clusterIp }, routeBase: runner }],
      ["controller-service-wrong-selector", { base: serviceBase, field: "peerSelectorSha256", candidate: { ...serviceBase, peerSelectorSha256: wrong.selectorSha256 }, routeBase: runner }],
      ["controller-service-wrong-endpoint-slice-uid", { base: serviceBase, field: "endpointSliceUid", candidate: { ...serviceBase, endpointSliceUid: wrong.endpointSlice.uid }, routeBase: runner }],
      ["controller-service-wrong-endpoint-slice-ips", { base: serviceBase, field: "endpointIps", candidate: { ...serviceBase, endpointIps: wrong.endpointSlice.endpointIps }, routeBase: runner }],
    ]);
    expect(probes).toHaveLength(13);
    const variantKeys: string[] = [];
    for (const probe of probes) {
      const contract = expected.get(probe.id)!; expect(probe.candidate).toEqual(contract.candidate); expect(probe.expectedResult).toBe("FORBIDDEN");
      const differences = Object.keys(contract.base).filter((field) => JSON.stringify(contract.base[field]) !== JSON.stringify(probe.candidate[field])); expect(differences).toEqual([contract.field]);
      const candidateRoute = { ...contract.routeBase, ...probe.candidate }; const key = routeKey(candidateRoute); variantKeys.push(key); expect(forbiddenKeys.has(key)).toBeTrue(); expect(allowedKeys.has(key)).toBeFalse();
    }
    for (let index = 0; index < probes.length; index += 1) {
      const removed = clone(compiled); (removed.allowlist.wrongIdentityProbes as unknown[]).splice(index, 1); expect(() => validateCompiledNetworkContract(source, capabilities, removed.allowlist, removed.forbidden)).toThrow();
      const mutated = clone(compiled); (mutated.allowlist.wrongIdentityProbes as Array<Record<string, unknown>>)[index]!.candidate = {}; (mutated.forbidden.wrongIdentityProbes as Array<Record<string, unknown>>)[index]!.candidate = {}; expect(() => validateCompiledNetworkContract(source, capabilities, mutated.allowlist, mutated.forbidden)).toThrow();
      const missingVariant = clone(compiled); const missingRows = missingVariant.forbidden.rows as Array<Record<string, unknown>>; const rowIndex = missingRows.findIndex((row) => routeKey(row) === variantKeys[index]); expect(rowIndex).toBeGreaterThanOrEqual(0); missingRows.splice(rowIndex, 1); expect(() => validateCompiledNetworkContract(source, capabilities, missingVariant.allowlist, missingVariant.forbidden)).toThrow();
    }
  }, 180_000);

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
      "controller-aimock-ingress-7445": ["chaos-aimock", "controller", "ingress"],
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
    const dimensionalMutations: Record<string, unknown> = { subjectRole: "other-role", subjectType: "host", subjectIdentity: "other-identity", subjectPodUid: "other-uid", subjectPodIp: "10.42.88.1", subjectSelectorSha256: "8".repeat(64), subjectHostSpkiSha256: "8".repeat(64), subjectHostPrefix: "203.0.113.88/32", subjectCgroupId: "other-cgroup", firewallGeneration: 6, securityProfile: "storage-deterministic", networkClass: "federation-direct-aimock", direction: "ingress", peerRole: "other-peer", peerType: "pod", peerIdentity: "other-peer-id", peerPodUid: "other-peer-uid", peerPodIp: "10.42.88.2", peerSelectorSha256: "9".repeat(64), peerHostSpkiSha256: "9".repeat(64), peerCgroupId: "other-peer-cgroup", hostPrefix: "203.0.113.89/32", serviceClusterIp: "10.43.88.1", endpointIps: ["10.42.88.3"], serviceUid: "other-service", endpointSliceUid: "other-slice", protocol: "UDP", port: 65535 };
    for (const [field, replacement] of Object.entries(dimensionalMutations)) { const changed = clone(compiled.allowlist); const row = (changed.rows as Array<Record<string, unknown>>).find((candidate) => candidate.id === "controller-executor-7444")!; row[field] = replacement; expect(() => validateCompiledNetworkContract(source, capabilities, changed, compiled.forbidden), field).toThrow(); }
    const admitted = input(); const admittedRoles = admitted.roles as Record<string, ReturnType<typeof role>>; const admittedServices = admitted.services as Record<string, ReturnType<typeof service>>;
    const candidateMutations: Array<(wrong: Record<string, any>) => void> = [
      (wrong) => { wrong.pod.podUid = admittedRoles.controller!.podUid; }, (wrong) => { wrong.pod.podIp = admittedRoles.controller!.podIp; }, (wrong) => { wrong.pod.selectorSha256 = admittedRoles.controller!.selectorSha256; }, (wrong) => { wrong.pod.cgroupId = admittedRoles.controller!.cgroupId; },
      (wrong) => { wrong.host.spkiSha256 = (admitted.runner as any).spkiSha256; }, (wrong) => { wrong.host.hostPrefix = (admitted.runner as any).hostPrefix; }, (wrong) => { wrong.host.cgroupId = (admitted.runner as any).cgroupId; },
      (wrong) => { wrong.service.uid = admittedServices.controller!.uid; }, (wrong) => { wrong.service.clusterIp = admittedServices.controller!.clusterIp; }, (wrong) => { wrong.endpointSlice.uid = admittedServices.controller!.endpointSliceUid; }, (wrong) => { wrong.endpointSlice.endpointIps = admittedServices.controller!.endpointIps; },
      (wrong) => { wrong.selectorSha256 = admittedRoles.controller!.selectorSha256; }, (wrong) => { wrong.cgroupId = admittedRoles.controller!.cgroupId; }, (wrong) => { wrong.staleFirewallGeneration = 7; },
    ];
    for (const mutate of candidateMutations) { const changed = input(); mutate(changed.wrongCandidates as Record<string, any>); expect(() => compileNetworkContract(changed, capabilities)).toThrow(); }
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

  // validateCompiledNetworkContract reuses its last compile when the input's content is
  // unchanged. This proves the reuse is keyed on content: validating one input primes the
  // cache, and a different input must not then accept the first input's contract.
  test("validates each input against its own compile, never a cached one from another input", () => {
    const first = input();
    const second = input(); (second.runner as Record<string, unknown>).cgroupId = "other-runner-cgroup";
    const firstContract = compileNetworkContract(first, capabilities);
    const secondContract = compileNetworkContract(second, capabilities);
    // Control: the two inputs really compile to different contracts.
    expect(JSON.stringify(firstContract.allowlist)).not.toBe(JSON.stringify(secondContract.allowlist));
    validateCompiledNetworkContract(first, capabilities, firstContract.allowlist, firstContract.forbidden);
    expect(() => validateCompiledNetworkContract(second, capabilities, firstContract.allowlist, firstContract.forbidden)).toThrow("network allowlist");
    validateCompiledNetworkContract(second, capabilities, secondContract.allowlist, secondContract.forbidden);
    // The same input object changed in place after a validation gets a fresh compile too.
    const reused = input(); validateCompiledNetworkContract(reused, capabilities, firstContract.allowlist, firstContract.forbidden);
    (reused.runner as Record<string, unknown>).cgroupId = "other-runner-cgroup";
    expect(() => validateCompiledNetworkContract(reused, capabilities, firstContract.allowlist, firstContract.forbidden)).toThrow("network allowlist");
  });
});
