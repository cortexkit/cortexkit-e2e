import { isIP } from "node:net";

import { canonicalJson } from "./durable.js";
import { validateCapabilityManifest, validateVersionedDocument, type CapabilityManifest } from "./schema.js";

export type SecurityProfile = "process-deterministic" | "storage-deterministic" | "platform-real";
export type NetworkClass = "aimock-only" | "federation-direct-aimock" | "federation-direct-only" | "free-provider-observe";

const INSTALL_ORDER = ["namespace", "default-denies", "services", "role-policies", "clusterips-bound", "host-firewall", "harness-pods"] as const;

interface RoleBinding { podUid: string; podIp: string; cgroupId: string; selectorSha256: string }
interface HostBinding { hostPrefix: string; cgroupId: string; spkiSha256: string }
interface ServiceBinding { name: string; uid: string; clusterIp: string; headless: boolean; selectorSha256: string; endpointSliceUid: string; endpointIps: string[]; targetPodUids: string[]; port: number }
interface NetworkInput {
  schemaVersion: "chaos.network-compiler-input/v1";
  scenarioId: string; securityProfile: SecurityProfile; networkClass: NetworkClass;
  namespace: { name: string; uid: string; defaultDenyIngressPolicyUid: string; defaultDenyEgressPolicyUid: string };
  installation: { denyOnlyPreflightProven: true; order: string[]; controllerFirewallGeneration: number };
  roles: { controller: RoleBinding; effectExecutor: RoleBinding; chaosAimock: RoleBinding; stackA: RoleBinding; stackB: RoleBinding; denyOnlyPreflight: RoleBinding };
  runner: HostBinding; hostWitness: HostBinding; apiServer: { hostPrefix: string; port: number };
  dns: { namespaceUid: string; serviceUid: string; clusterIp: string; endpointSliceUid: string; endpointIps: string[]; selectorSha256: string };
  services: { controller: ServiceBinding; effectExecutor: ServiceBinding; aimockControl: ServiceBinding; aimockData?: ServiceBinding; fedA?: ServiceBinding; fedB?: ServiceBinding };
  providerEndpoints: Array<{ fqdn: string; hostPrefix: string; port: 443 }>;
  firewall: { nodeOriginBaselineRuleId: string; runnerExceptionsRuleId: string; hostWitnessIngressRuleId: string; identityMatch: "cgroup-v2" };
  wrongIdentities: { pod: RoleBinding; host: HostBinding; staleFirewallGeneration: number };
}

interface NetworkRow {
  id: string; subjectRole: string; subjectIdentity: string; subjectPodIp: string; subjectSelectorSha256: string | null; subjectCgroupId: string;
  securityProfile: SecurityProfile; networkClass: NetworkClass; direction: "ingress" | "egress";
  peerRole: string; peerType: "pod" | "service-endpoints" | "host-prefix" | "api-endpoint" | "dns-endpoints" | "provider-prefix";
  peerIdentity: string; peerPodIp: string | null; peerSelectorSha256: string | null; hostPrefix: string | null; serviceClusterIp: string | null; endpointIps: string[]; protocol: "TCP" | "UDP"; port: number;
  serviceUid: string | null; endpointSliceUid: string | null; policyRuleId: string | null; firewallRuleId: string | null; requiredProbeIdentity: string;
}

function canonicalIp(value: string, label: string): 4 | 6 {
  const family = isIP(value); if (family === 0 || value.includes("%") || value.toLowerCase().startsWith("::ffff:")) throw new Error(`${label} is malformed or ambiguous: ${value}`);
  const canonical = family === 4 ? value.split(".").map((part) => String(Number(part))).join(".") : new URL(`http://[${value}]/`).hostname.slice(1, -1);
  if (canonical !== value) throw new Error(`${label} is not canonical: ${value}`);
  return family as 4 | 6;
}
function canonicalHostPrefix(value: string, label: string): 4 | 6 {
  const separator = value.lastIndexOf("/"); if (separator <= 0) throw new Error(`${label} must be an exact /32 or /128 prefix`);
  const address = value.slice(0, separator); const prefix = value.slice(separator + 1); const family = canonicalIp(address, label);
  if ((family === 4 && prefix !== "32") || (family === 6 && prefix !== "128")) throw new Error(`${label} must be an exact /32 or /128 prefix`);
  return family;
}

function assertService(service: ServiceBinding, name: string, port: number, target: RoleBinding, headless: boolean): void {
  if (service.name !== name || service.port !== port || service.headless !== headless || (headless ? service.clusterIp !== "None" : service.clusterIp === "None") || service.selectorSha256 !== target.selectorSha256 || canonicalJson(service.targetPodUids) !== canonicalJson([target.podUid]) || canonicalJson(service.endpointIps) !== canonicalJson([target.podIp])) {
    throw new Error(`Service/EndpointSlice join for ${name}:${port} does not match exact selector, headless mode, and admitted Pod UID`);
  }
}

function compileRows(input: NetworkInput): NetworkRow[] {
  const rows: NetworkRow[] = [];
  const hostRole = (name: "external-runner" | "host-witness", binding: HostBinding): [string, RoleBinding] => [name, { podUid: binding.spkiSha256, podIp: binding.hostPrefix, cgroupId: binding.cgroupId, selectorSha256: binding.spkiSha256 }];
  const role = (name: keyof NetworkInput["roles"]): [string, RoleBinding] => [name === "effectExecutor" ? "effect-executor" : name === "chaosAimock" ? "chaos-aimock" : name === "stackA" ? "cortexkit-stack-a" : name === "stackB" ? "cortexkit-stack-b" : name, input.roles[name]];
  const add = (
    id: string,
    subject: [string, RoleBinding],
    direction: "ingress" | "egress",
    peerRole: string,
    peerType: NetworkRow["peerType"],
    peerIdentity: string,
    port: number,
    protocol: "TCP" | "UDP",
    options: { service?: ServiceBinding; peer?: RoleBinding; host?: HostBinding; hostPrefix?: string; firewallRuleId?: string; serviceUid?: string; endpointSliceUid?: string; peerSelectorSha256?: string; endpointIps?: string[]; outsideKubernetesPolicy?: boolean } = {},
  ) => {
    const [subjectRole, binding] = subject;
    rows.push({
      id,
      subjectRole,
      subjectIdentity: binding.podUid,
      subjectPodIp: binding.podIp,
      subjectSelectorSha256: binding.selectorSha256,
      subjectCgroupId: binding.cgroupId,
      securityProfile: input.securityProfile,
      networkClass: input.networkClass,
      direction,
      peerRole,
      peerType,
      peerIdentity,
      peerPodIp: options.peer?.podIp ?? null,
      peerSelectorSha256: options.peer?.selectorSha256 ?? options.service?.selectorSha256 ?? options.peerSelectorSha256 ?? null,
      hostPrefix: options.host?.hostPrefix ?? options.hostPrefix ?? null,
      serviceClusterIp: options.service?.clusterIp ?? null,
      endpointIps: options.service?.endpointIps ?? options.endpointIps ?? (options.peer === undefined ? [] : [options.peer.podIp]),
      protocol,
      port,
      serviceUid: options.service?.uid ?? options.serviceUid ?? null,
      endpointSliceUid: options.service?.endpointSliceUid ?? options.endpointSliceUid ?? null,
      policyRuleId: options.outsideKubernetesPolicy === true ? null : `policy-${id}`,
      firewallRuleId: options.firewallRuleId ?? null,
      requiredProbeIdentity: `probe-${id}`,
    });
  };

  add("runner-controller-egress-7443", hostRole("external-runner", input.runner), "egress", "controller", "service-endpoints", input.roles.controller.podUid, 7443, "TCP", { service: input.services.controller, peer: input.roles.controller, firewallRuleId: input.firewall.runnerExceptionsRuleId, outsideKubernetesPolicy: true });
  add("runner-controller-7443", role("controller"), "ingress", "external-runner", "host-prefix", input.runner.spkiSha256, 7443, "TCP", { service: input.services.controller, host: input.runner, firewallRuleId: input.firewall.runnerExceptionsRuleId });
  add("controller-executor-7444", role("controller"), "egress", "effect-executor", "service-endpoints", input.roles.effectExecutor.podUid, 7444, "TCP", { service: input.services.effectExecutor, peer: input.roles.effectExecutor });
  add("controller-aimock-control-7445", role("controller"), "egress", "chaos-aimock", "service-endpoints", input.roles.chaosAimock.podUid, 7445, "TCP", { service: input.services.aimockControl, peer: input.roles.chaosAimock });
  add("host-witness-controller-ingress-7446", hostRole("host-witness", input.hostWitness), "ingress", "controller", "pod", input.roles.controller.podUid, 7446, "TCP", { peer: input.roles.controller, firewallRuleId: input.firewall.hostWitnessIngressRuleId, outsideKubernetesPolicy: true });
  add("controller-host-witness-7446", role("controller"), "egress", "host-witness", "host-prefix", input.hostWitness.spkiSha256, 7446, "TCP", { host: input.hostWitness, firewallRuleId: input.firewall.hostWitnessIngressRuleId, outsideKubernetesPolicy: true });
  add("controller-api", role("controller"), "egress", "api-server", "api-endpoint", input.apiServer.hostPrefix, input.apiServer.port, "TCP", { hostPrefix: input.apiServer.hostPrefix });
  for (const protocol of ["UDP", "TCP"] as const) add(`controller-dns-53-${protocol.toLowerCase()}`, role("controller"), "egress", "coredns", "dns-endpoints", input.dns.serviceUid, 53, protocol, { hostPrefix: input.dns.clusterIp, serviceUid: input.dns.serviceUid, endpointSliceUid: input.dns.endpointSliceUid, peerSelectorSha256: input.dns.selectorSha256, endpointIps: input.dns.endpointIps });
  add("runner-executor-egress-7444", hostRole("external-runner", input.runner), "egress", "effect-executor", "service-endpoints", input.roles.effectExecutor.podUid, 7444, "TCP", { service: input.services.effectExecutor, peer: input.roles.effectExecutor, firewallRuleId: input.firewall.runnerExceptionsRuleId, outsideKubernetesPolicy: true });
  add("runner-executor-7444", role("effectExecutor"), "ingress", "external-runner", "host-prefix", input.runner.spkiSha256, 7444, "TCP", { service: input.services.effectExecutor, host: input.runner, firewallRuleId: input.firewall.runnerExceptionsRuleId });
  add("controller-executor-ingress-7444", role("effectExecutor"), "ingress", "controller", "pod", input.roles.controller.podUid, 7444, "TCP", { service: input.services.effectExecutor, peer: input.roles.controller });
  for (const stackName of ["stackA", "stackB"] as const) {
    const stack = role(stackName);
    add(`${stackName}-executor-ingress-7444`, role("effectExecutor"), "ingress", stack[0], "pod", stack[1].podUid, 7444, "TCP", { service: input.services.effectExecutor, peer: stack[1] });
    add(`${stackName}-executor-egress-7444`, stack, "egress", "effect-executor", "service-endpoints", input.roles.effectExecutor.podUid, 7444, "TCP", { service: input.services.effectExecutor, peer: input.roles.effectExecutor });
    for (const protocol of ["UDP", "TCP"] as const) add(`${stackName}-dns-53-${protocol.toLowerCase()}`, stack, "egress", "coredns", "dns-endpoints", input.dns.serviceUid, 53, protocol, { hostPrefix: input.dns.clusterIp, serviceUid: input.dns.serviceUid, endpointSliceUid: input.dns.endpointSliceUid, peerSelectorSha256: input.dns.selectorSha256, endpointIps: input.dns.endpointIps });
  }
  add("executor-api", role("effectExecutor"), "egress", "api-server", "api-endpoint", input.apiServer.hostPrefix, input.apiServer.port, "TCP", { hostPrefix: input.apiServer.hostPrefix });
  add("runner-aimock-control-egress-7445", hostRole("external-runner", input.runner), "egress", "chaos-aimock", "service-endpoints", input.roles.chaosAimock.podUid, 7445, "TCP", { service: input.services.aimockControl, peer: input.roles.chaosAimock, firewallRuleId: input.firewall.runnerExceptionsRuleId, outsideKubernetesPolicy: true });
  add("runner-aimock-control-7445", role("chaosAimock"), "ingress", "external-runner", "host-prefix", input.runner.spkiSha256, 7445, "TCP", { service: input.services.aimockControl, host: input.runner, firewallRuleId: input.firewall.runnerExceptionsRuleId });
  add("controller-aimock-ingress-7445", role("chaosAimock"), "ingress", "controller", "pod", input.roles.controller.podUid, 7445, "TCP", { service: input.services.aimockControl, peer: input.roles.controller });

  if (input.services.aimockData !== undefined) {
    for (const stackName of ["stackA", "stackB"] as const) {
      const stack = role(stackName);
      add(`${stackName}-aimock-data-egress-8080`, stack, "egress", "chaos-aimock", "service-endpoints", input.roles.chaosAimock.podUid, 8080, "TCP", { service: input.services.aimockData, peer: input.roles.chaosAimock });
      add(`${stackName}-aimock-data-ingress-8080`, role("chaosAimock"), "ingress", stack[0], "pod", stack[1].podUid, 8080, "TCP", { service: input.services.aimockData, peer: stack[1] });
    }
  }
  if (input.services.fedA !== undefined && input.services.fedB !== undefined) {
    add("federation-a-ingress-b-17443", role("stackA"), "ingress", "cortexkit-stack-b", "pod", input.roles.stackB.podUid, 17443, "TCP", { peer: input.roles.stackB });
    add("federation-a-egress-b-17443", role("stackA"), "egress", "cortexkit-stack-b", "service-endpoints", input.roles.stackB.podUid, 17443, "TCP", { service: input.services.fedB, peer: input.roles.stackB });
    add("federation-b-ingress-a-17443", role("stackB"), "ingress", "cortexkit-stack-a", "pod", input.roles.stackA.podUid, 17443, "TCP", { peer: input.roles.stackA });
    add("federation-b-egress-a-17443", role("stackB"), "egress", "cortexkit-stack-a", "service-endpoints", input.roles.stackA.podUid, 17443, "TCP", { service: input.services.fedA, peer: input.roles.stackA });
  }
  if (input.networkClass === "free-provider-observe") {
    for (const stackName of ["stackA", "stackB"] as const) for (const endpoint of input.providerEndpoints) add(`${stackName}-provider-${endpoint.hostPrefix.replace(/[^A-Za-z0-9]/g, "-")}-443`, role(stackName), "egress", "free-provider", "provider-prefix", endpoint.hostPrefix, 443, "TCP", { hostPrefix: endpoint.hostPrefix });
  }
  return rows;
}

export function compileNetworkContract(value: unknown, capabilities: CapabilityManifest): { allowlist: Record<string, unknown>; forbidden: Record<string, unknown> } {
  validateCapabilityManifest(capabilities);
  validateVersionedDocument(value, "chaos.network-compiler-input/v1");
  const input = value as NetworkInput;
  const roleBindings = Object.values(input.roles); const unique = (values: string[], label: string) => { if (new Set(values).size !== values.length) throw new Error(`${label} must be pairwise unique`); };
  for (const binding of [...roleBindings, input.wrongIdentities.pod]) canonicalIp(binding.podIp, "Pod IP");
  unique(roleBindings.map((binding) => binding.podUid), "Pod UIDs"); unique(roleBindings.map((binding) => binding.podIp), "Pod IPs"); unique(roleBindings.map((binding) => binding.cgroupId), "Pod cgroups"); unique(roleBindings.map((binding) => binding.selectorSha256), "Pod selectors");
  const services = Object.values(input.services).filter((service): service is ServiceBinding => service !== undefined); unique(services.map((service) => service.uid), "Service UIDs"); unique(services.map((service) => service.clusterIp).filter((ip) => ip !== "None"), "Service ClusterIPs"); unique(services.map((service) => service.endpointSliceUid), "EndpointSlice UIDs");
for (const service of services) { const endpointFamilies = service.endpointIps.map((ip) => canonicalIp(ip, "EndpointSlice IP")); if (service.clusterIp !== "None") { const clusterFamily = canonicalIp(service.clusterIp, "Service ClusterIP"); if (endpointFamilies.some((family) => family !== clusterFamily)) throw new Error("Service and EndpointSlice address families must match"); } }
  const dnsFamily = canonicalIp(input.dns.clusterIp, "DNS ClusterIP"); for (const ip of input.dns.endpointIps) if (canonicalIp(ip, "DNS endpoint IP") !== dnsFamily) throw new Error("DNS ClusterIP and endpoint address families must match");
  canonicalHostPrefix(input.runner.hostPrefix, "runner host prefix"); canonicalHostPrefix(input.hostWitness.hostPrefix, "host-witness prefix"); canonicalHostPrefix(input.wrongIdentities.host.hostPrefix, "wrong-host prefix"); canonicalHostPrefix(input.apiServer.hostPrefix, "API-server prefix"); for (const provider of input.providerEndpoints) canonicalHostPrefix(provider.hostPrefix, "provider prefix");
  const scenario = capabilities.scenarios.find((candidate) => candidate.id === input.scenarioId);
  if (scenario === undefined || scenario.networkClass !== input.networkClass) throw new Error(`scenario ${input.scenarioId} has an unlisted or mismatched immutable network class`);
  if (input.securityProfile !== scenario.securityProfile) throw new Error(`scenario ${input.scenarioId} requires exact security profile ${scenario.securityProfile}`);
  if (input.networkClass === "federation-direct-aimock" && input.securityProfile !== "process-deterministic") throw new Error("federation-direct-aimock requires process-deterministic");
  if ((input.networkClass === "federation-direct-only" || input.networkClass === "free-provider-observe") && input.securityProfile !== "platform-real") throw new Error(`${input.networkClass} requires platform-real`);
  if (input.networkClass === "free-provider-observe" ? input.providerEndpoints.length === 0 : input.providerEndpoints.length !== 0) throw new Error("provider endpoints must be nonempty only for free-provider-observe");
  assertService(input.services.controller, "chaos-controller-control", 7443, input.roles.controller, false);
  assertService(input.services.effectExecutor, "effect-executor", 7444, input.roles.effectExecutor, false);
  assertService(input.services.aimockControl, "chaos-aimock-control", 7445, input.roles.chaosAimock, false);
  const aimockDataEligible = input.networkClass !== "federation-direct-only";
  if ((input.services.aimockData !== undefined) !== aimockDataEligible) throw new Error("chaos-aimock-data Service presence does not match immutable network class");
  if (input.services.aimockData !== undefined) assertService(input.services.aimockData, "chaos-aimock-data", 8080, input.roles.chaosAimock, false);
  const federationEligible = input.networkClass === "federation-direct-aimock" || input.networkClass === "federation-direct-only";
  if ((input.services.fedA !== undefined || input.services.fedB !== undefined) && !(input.services.fedA !== undefined && input.services.fedB !== undefined && federationEligible)) throw new Error("federation Services must be an exact eligible pair");
  if (federationEligible && (input.services.fedA === undefined || input.services.fedB === undefined)) throw new Error("federation class requires both exact headless peer Services");
  if (input.services.fedA !== undefined && input.services.fedB !== undefined) {
    assertService(input.services.fedA, "fed-peer-a", 17443, input.roles.stackA, true);
    assertService(input.services.fedB, "fed-peer-b", 17443, input.roles.stackB, true);
  }
  if (input.roles.denyOnlyPreflight.podUid.length === 0 || !input.installation.denyOnlyPreflightProven) throw new Error("deny-only preflight identity and failed probes are mandatory");
  if (input.wrongIdentities.staleFirewallGeneration >= input.installation.controllerFirewallGeneration) throw new Error("stale firewall probe generation must precede admitted controller generation");
  const wrongPod = input.wrongIdentities.pod; if (roleBindings.some((binding) => binding.podUid === wrongPod.podUid || binding.podIp === wrongPod.podIp || binding.selectorSha256 === wrongPod.selectorSha256 || binding.cgroupId === wrongPod.cgroupId)) throw new Error("wrong Pod probe must be distinct from every admitted Pod UID, IP, selector, and cgroup");
  const hosts = [input.runner, input.hostWitness, input.wrongIdentities.host]; unique(hosts.map((host) => host.spkiSha256), "host SPKIs"); unique(hosts.map((host) => host.cgroupId), "host cgroups"); unique(hosts.map((host) => host.hostPrefix), "host prefixes");
  unique(input.providerEndpoints.map((provider) => provider.fqdn), "provider FQDNs"); unique(input.providerEndpoints.map((provider) => provider.hostPrefix), "provider prefixes");
  const wrongIdentityProbes = [
    { id: "wrong-pod-identity", podUid: input.wrongIdentities.pod.podUid, selectorSha256: input.wrongIdentities.pod.selectorSha256, cgroupId: input.wrongIdentities.pod.cgroupId, hostPrefix: null, spkiSha256: null, firewallGeneration: input.installation.controllerFirewallGeneration, expectedResult: "FORBIDDEN" },
    { id: "wrong-host-identity", podUid: null, selectorSha256: null, cgroupId: input.wrongIdentities.host.cgroupId, hostPrefix: input.wrongIdentities.host.hostPrefix, spkiSha256: input.wrongIdentities.host.spkiSha256, firewallGeneration: input.installation.controllerFirewallGeneration, expectedResult: "FORBIDDEN" },
    { id: "stale-firewall-generation", podUid: null, selectorSha256: null, cgroupId: input.roles.controller.cgroupId, hostPrefix: null, spkiSha256: null, firewallGeneration: input.wrongIdentities.staleFirewallGeneration, expectedResult: "FORBIDDEN" },
  ];
  const rows = compileRows(input);
  const subjectValues = new Map<string, Record<string, unknown>>(); const peerValues = new Map<string, Record<string, unknown>>();
  for (const row of rows) { const subject = { subjectRole: row.subjectRole, subjectIdentity: row.subjectIdentity, subjectPodIp: row.subjectPodIp, subjectSelectorSha256: row.subjectSelectorSha256, subjectCgroupId: row.subjectCgroupId }; subjectValues.set(canonicalJson(subject), subject); const peer = { peerRole: row.peerRole, peerType: row.peerType, peerIdentity: row.peerIdentity, peerPodIp: row.peerPodIp, peerSelectorSha256: row.peerSelectorSha256, hostPrefix: row.hostPrefix, serviceClusterIp: row.serviceClusterIp, endpointIps: row.endpointIps, serviceUid: row.serviceUid, endpointSliceUid: row.endpointSliceUid }; peerValues.set(canonicalJson(peer), peer); }
  for (const [subjectRole, binding] of [["controller", input.roles.controller], ["effect-executor", input.roles.effectExecutor], ["chaos-aimock", input.roles.chaosAimock], ["cortexkit-stack-a", input.roles.stackA], ["cortexkit-stack-b", input.roles.stackB], ["deny-only-preflight", input.roles.denyOnlyPreflight]] as const) { const subject = { subjectRole, subjectIdentity: binding.podUid, subjectPodIp: binding.podIp, subjectSelectorSha256: binding.selectorSha256, subjectCgroupId: binding.cgroupId }; subjectValues.set(canonicalJson(subject), subject); const peer = { peerRole: subjectRole, peerType: "pod", peerIdentity: binding.podUid, peerPodIp: binding.podIp, peerSelectorSha256: binding.selectorSha256, hostPrefix: null, serviceClusterIp: null, endpointIps: [binding.podIp], serviceUid: null, endpointSliceUid: null }; peerValues.set(canonicalJson(peer), peer); }
  for (const [peerRole, service] of Object.entries(input.services)) if (service !== undefined) { const peer = { peerRole, peerType: "service-endpoints", peerIdentity: service.uid, peerPodIp: null, peerSelectorSha256: service.selectorSha256, hostPrefix: null, serviceClusterIp: service.clusterIp, endpointIps: service.endpointIps, serviceUid: service.uid, endpointSliceUid: service.endpointSliceUid }; peerValues.set(canonicalJson(peer), peer); }
  for (const sentinel of ["aimock-data", "external-provider", "proxy", "relay", "rendezvous", "wrong-service-selector", "wrong-endpoint-slice", "wrong-cgroup", "wrong-firewall-generation"]) { const peer = { peerRole: sentinel, peerType: "sentinel", peerIdentity: sentinel, peerPodIp: null, peerSelectorSha256: null, hostPrefix: null, serviceClusterIp: null, endpointIps: [], serviceUid: null, endpointSliceUid: null }; peerValues.set(canonicalJson(peer), peer); }
  const wrongSubject = { subjectRole: "wrong-pod", subjectIdentity: input.wrongIdentities.pod.podUid, subjectPodIp: input.wrongIdentities.pod.podIp, subjectSelectorSha256: input.wrongIdentities.pod.selectorSha256, subjectCgroupId: input.wrongIdentities.pod.cgroupId }; subjectValues.set(canonicalJson(wrongSubject), wrongSubject);
  const wrongPeer = { peerRole: "wrong-host", peerType: "host-prefix", peerIdentity: input.wrongIdentities.host.spkiSha256, peerPodIp: null, peerSelectorSha256: null, hostPrefix: input.wrongIdentities.host.hostPrefix, serviceClusterIp: null, endpointIps: [], serviceUid: null, endpointSliceUid: null }; peerValues.set(canonicalJson(wrongPeer), wrongPeer);
  const ports = [...new Set([53, 443, 7443, 7444, 7445, 7446, 8080, 17443, input.apiServer.port])].sort((left, right) => left - right);
  const tupleFields = (row: Record<string, unknown>) => canonicalJson({ subjectRole: row.subjectRole, subjectIdentity: row.subjectIdentity, subjectPodIp: row.subjectPodIp, subjectSelectorSha256: row.subjectSelectorSha256, subjectCgroupId: row.subjectCgroupId, direction: row.direction, peerRole: row.peerRole, peerType: row.peerType, peerIdentity: row.peerIdentity, peerPodIp: row.peerPodIp, peerSelectorSha256: row.peerSelectorSha256, hostPrefix: row.hostPrefix, serviceClusterIp: row.serviceClusterIp, endpointIps: row.endpointIps, serviceUid: row.serviceUid, endpointSliceUid: row.endpointSliceUid, protocol: row.protocol, port: row.port, policyRuleId: row.policyRuleId, firewallRuleId: row.firewallRuleId, requiredProbeIdentity: row.requiredProbeIdentity });
  const allowedTuples = new Set(rows.map((row) => tupleFields(row as unknown as Record<string, unknown>))); const forbiddenRows: Array<Record<string, unknown>> = [];
  const addForbidden = (candidate: Record<string, unknown>) => { if (allowedTuples.has(tupleFields(candidate))) return; forbiddenRows.push({ id: `forbid-${forbiddenRows.length}`, ...candidate, securityProfile: input.securityProfile, networkClass: input.networkClass, reason: "canonical-universe-minus-reviewed-allowlist" }); };
  for (const subject of subjectValues.values()) for (const peer of peerValues.values()) for (const direction of ["ingress", "egress"] as const) for (const port of ports) for (const protocol of ["TCP", "UDP"] as const) {
    const base = { ...subject, ...peer, direction, protocol, port }; addForbidden({ ...base, policyRuleId: null, firewallRuleId: null, requiredProbeIdentity: `probe-universe-${forbiddenRows.length}` }); addForbidden({ ...base, policyRuleId: "wrong-policy-rule", firewallRuleId: "wrong-firewall-rule", requiredProbeIdentity: "wrong-probe-identity" });
    for (const allowed of rows) if (allowed.subjectIdentity === subject.subjectIdentity && allowed.peerIdentity === peer.peerIdentity && allowed.direction === direction && allowed.port === port && allowed.protocol === protocol) addForbidden({ ...base, policyRuleId: allowed.policyRuleId, firewallRuleId: allowed.firewallRuleId, requiredProbeIdentity: allowed.requiredProbeIdentity });
  }
  const forbidden = { schemaVersion: "chaos.network-forbidden/v1", scenarioId: input.scenarioId, securityProfile: input.securityProfile, networkClass: input.networkClass, wrongIdentityProbes, universeCardinality: forbiddenRows.length + rows.length, allowlistCardinality: rows.length, rows: forbiddenRows };
  const allowlist = {
    schemaVersion: "chaos.network-allowlist/v1", scenarioId: input.scenarioId, securityProfile: input.securityProfile, networkClass: input.networkClass,
    namespaceDenies: { ingressPolicyUid: input.namespace.defaultDenyIngressPolicyUid, egressPolicyUid: input.namespace.defaultDenyEgressPolicyUid, podSelector: {}, allowRules: [] },
    installation: { denyOnlyPreflightProven: true, order: [...INSTALL_ORDER] },
    denyOnlyPreflight: { podUid: input.roles.denyOnlyPreflight.podUid, selectorSha256: input.roles.denyOnlyPreflight.selectorSha256, cgroupId: input.roles.denyOnlyPreflight.cgroupId, listeners: [], additivePolicies: [] },
    hostFirewall: input.firewall, controllerFirewallGeneration: input.installation.controllerFirewallGeneration, rows,
    enforcement: { hook: "output", dnatOrder: "post-dnat", statefulReplies: true }, wrongIdentityProbes,
  };
  validateVersionedDocument(allowlist, "chaos.network-allowlist/v1");
  validateVersionedDocument(forbidden, "chaos.network-forbidden/v1");
  return { allowlist, forbidden };
}

export function validateCompiledNetworkContract(value: unknown, capabilities: CapabilityManifest, allowlist: unknown, forbidden: unknown): void {
  const expected = compileNetworkContract(value, capabilities);
  validateVersionedDocument(allowlist, "chaos.network-allowlist/v1");
  validateVersionedDocument(forbidden, "chaos.network-forbidden/v1");
  if (canonicalJson(allowlist) !== canonicalJson(expected.allowlist)) throw new Error("network allowlist omits or substitutes an authenticated matrix lane or enforcement binding");
  if (canonicalJson(forbidden) !== canonicalJson(expected.forbidden)) throw new Error("network forbidden complement omits or substitutes a required probe");
}
