import { isIP } from "node:net";

import { canonicalJson } from "./durable.js";
import { validateCapabilityManifest, validateVersionedDocument, type CapabilityManifest } from "./schema.js";

export type SecurityProfile = "process-deterministic" | "storage-deterministic" | "platform-real";
export type NetworkClass = "aimock-only" | "federation-direct-aimock" | "federation-direct-only" | "free-provider-observe";

const INSTALL_ORDER = ["namespace", "default-denies", "services", "role-policies", "clusterips-bound", "host-firewall", "harness-pods"] as const;
const LISTENER_PORTS = [53, 443, 6443, 7443, 7444, 7445, 7446, 8080, 17443] as const;

type Direction = "ingress" | "egress";
type Protocol = "TCP" | "UDP";
interface RoleBinding { podUid: string; podIp: string; cgroupId: string; selectorSha256: string }
interface HostBinding { hostPrefix: string; cgroupId: string; spkiSha256: string }
interface ServiceBinding { name: string; uid: string; clusterIp: string; headless: boolean; selectorSha256: string; endpointSliceUid: string; endpointIps: string[]; targetPodUids: string[]; port: number }
interface WrongCandidates {
  pod: RoleBinding;
  host: HostBinding;
  service: { uid: string; clusterIp: string };
  endpointSlice: { uid: string; endpointIps: string[] };
  selectorSha256: string;
  cgroupId: string;
  staleFirewallGeneration: number;
}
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
  wrongCandidates: WrongCandidates;
}

interface SubjectCandidate {
  subjectRole: string;
  subjectType: "pod" | "host";
  subjectIdentity: string;
  subjectPodUid: string | null;
  subjectPodIp: string | null;
  subjectSelectorSha256: string | null;
  subjectHostSpkiSha256: string | null;
  subjectHostPrefix: string | null;
  subjectCgroupId: string;
  firewallGeneration: number;
}
interface PeerCandidate {
  peerRole: string;
  peerType: "pod" | "service-endpoints" | "host-prefix" | "api-endpoint" | "dns-endpoints" | "provider-prefix";
  peerIdentity: string;
  peerPodUid: string | null;
  peerPodIp: string | null;
  peerSelectorSha256: string | null;
  peerHostSpkiSha256: string | null;
  peerCgroupId: string | null;
  hostPrefix: string | null;
  serviceClusterIp: string | null;
  endpointIps: string[];
  serviceUid: string | null;
  endpointSliceUid: string | null;
}
interface NetworkRow extends SubjectCandidate, PeerCandidate {
  id: string;
  securityProfile: SecurityProfile;
  networkClass: NetworkClass;
  direction: Direction;
  protocol: Protocol;
  port: number;
  policyRuleId: string | null;
  firewallRuleId: string | null;
  requiredProbeIdentity: string;
}

function canonicalIp(value: string, label: string): 4 | 6 {
  const family = isIP(value);
  if (family === 0 || value.includes("%") || value.toLowerCase().startsWith("::ffff:")) throw new Error(`${label} is malformed or ambiguous: ${value}`);
  const canonical = family === 4 ? value.split(".").map((part) => String(Number(part))).join(".") : new URL(`http://[${value}]/`).hostname.slice(1, -1);
  if (canonical !== value) throw new Error(`${label} is not canonical: ${value}`);
  return family as 4 | 6;
}
function canonicalHostPrefix(value: string, label: string): 4 | 6 {
  const separator = value.lastIndexOf("/");
  if (separator <= 0) throw new Error(`${label} must be an exact /32 or /128 prefix`);
  const family = canonicalIp(value.slice(0, separator), label);
  const prefix = value.slice(separator + 1);
  if ((family === 4 && prefix !== "32") || (family === 6 && prefix !== "128")) throw new Error(`${label} must be an exact /32 or /128 prefix`);
  return family;
}
function unique(values: string[], label: string): void {
  if (new Set(values).size !== values.length) throw new Error(`${label} must be pairwise unique`);
}
function assertService(service: ServiceBinding, name: string, port: number, target: RoleBinding, headless: boolean): void {
  if (service.name !== name || service.port !== port || service.headless !== headless || (headless ? service.clusterIp !== "None" : service.clusterIp === "None") || service.selectorSha256 !== target.selectorSha256 || canonicalJson(service.targetPodUids) !== canonicalJson([target.podUid]) || canonicalJson(service.endpointIps) !== canonicalJson([target.podIp])) {
    throw new Error(`Service/EndpointSlice join for ${name}:${port} does not match exact selector, headless mode, and admitted Pod UID`);
  }
}

const podSubject = (role: string, binding: RoleBinding, generation: number): SubjectCandidate => ({
  subjectRole: role, subjectType: "pod", subjectIdentity: binding.podUid, subjectPodUid: binding.podUid, subjectPodIp: binding.podIp, subjectSelectorSha256: binding.selectorSha256, subjectHostSpkiSha256: null, subjectHostPrefix: null, subjectCgroupId: binding.cgroupId, firewallGeneration: generation,
});
const hostSubject = (role: string, binding: HostBinding, generation: number): SubjectCandidate => ({
  subjectRole: role, subjectType: "host", subjectIdentity: binding.spkiSha256, subjectPodUid: null, subjectPodIp: null, subjectSelectorSha256: null, subjectHostSpkiSha256: binding.spkiSha256, subjectHostPrefix: binding.hostPrefix, subjectCgroupId: binding.cgroupId, firewallGeneration: generation,
});
const podPeer = (role: string, binding: RoleBinding): PeerCandidate => ({
  peerRole: role, peerType: "pod", peerIdentity: binding.podUid, peerPodUid: binding.podUid, peerPodIp: binding.podIp, peerSelectorSha256: binding.selectorSha256, peerHostSpkiSha256: null, peerCgroupId: binding.cgroupId, hostPrefix: null, serviceClusterIp: null, endpointIps: [binding.podIp], serviceUid: null, endpointSliceUid: null,
});
const servicePeer = (role: string, service: ServiceBinding, target: RoleBinding): PeerCandidate => ({
  peerRole: role, peerType: "service-endpoints", peerIdentity: target.podUid, peerPodUid: target.podUid, peerPodIp: target.podIp, peerSelectorSha256: service.selectorSha256, peerHostSpkiSha256: null, peerCgroupId: target.cgroupId, hostPrefix: null, serviceClusterIp: service.clusterIp, endpointIps: [...service.endpointIps], serviceUid: service.uid, endpointSliceUid: service.endpointSliceUid,
});
const hostPeer = (role: string, type: PeerCandidate["peerType"], identity: string, prefix: string, host?: HostBinding): PeerCandidate => ({
  peerRole: role, peerType: type, peerIdentity: identity, peerPodUid: null, peerPodIp: null, peerSelectorSha256: null, peerHostSpkiSha256: host?.spkiSha256 ?? null, peerCgroupId: host?.cgroupId ?? null, hostPrefix: prefix, serviceClusterIp: null, endpointIps: [], serviceUid: null, endpointSliceUid: null,
});

function compileRows(input: NetworkInput): NetworkRow[] {
  const generation = input.installation.controllerFirewallGeneration;
  const roles = {
    controller: podSubject("controller", input.roles.controller, generation),
    effectExecutor: podSubject("effect-executor", input.roles.effectExecutor, generation),
    chaosAimock: podSubject("chaos-aimock", input.roles.chaosAimock, generation),
    stackA: podSubject("cortexkit-stack-a", input.roles.stackA, generation),
    stackB: podSubject("cortexkit-stack-b", input.roles.stackB, generation),
  };
  const rows: NetworkRow[] = [];
  const add = (id: string, subject: SubjectCandidate, direction: Direction, peer: PeerCandidate, port: number, protocol: Protocol, options: { policy?: boolean; firewallRuleId?: string } = {}) => rows.push({
    id, ...subject, ...peer, securityProfile: input.securityProfile, networkClass: input.networkClass, direction, protocol, port,
    policyRuleId: options.policy === false ? null : `policy-${id}`, firewallRuleId: options.firewallRuleId ?? null, requiredProbeIdentity: `probe-${id}`,
  });
  const runner = hostSubject("external-runner", input.runner, generation);
  const witness = hostSubject("host-witness", input.hostWitness, generation);
  add("runner-controller-egress-7443", runner, "egress", servicePeer("controller", input.services.controller, input.roles.controller), 7443, "TCP", { policy: false, firewallRuleId: input.firewall.runnerExceptionsRuleId });
  add("runner-controller-7443", roles.controller, "ingress", hostPeer("external-runner", "host-prefix", input.runner.spkiSha256, input.runner.hostPrefix, input.runner), 7443, "TCP", { firewallRuleId: input.firewall.runnerExceptionsRuleId });
  add("controller-executor-7444", roles.controller, "egress", servicePeer("effect-executor", input.services.effectExecutor, input.roles.effectExecutor), 7444, "TCP");
  add("controller-aimock-control-7445", roles.controller, "egress", servicePeer("chaos-aimock", input.services.aimockControl, input.roles.chaosAimock), 7445, "TCP");
  add("host-witness-controller-ingress-7446", witness, "ingress", podPeer("controller", input.roles.controller), 7446, "TCP", { policy: false, firewallRuleId: input.firewall.hostWitnessIngressRuleId });
  add("controller-host-witness-7446", roles.controller, "egress", hostPeer("host-witness", "host-prefix", input.hostWitness.spkiSha256, input.hostWitness.hostPrefix, input.hostWitness), 7446, "TCP", { policy: false, firewallRuleId: input.firewall.hostWitnessIngressRuleId });
  add("controller-api", roles.controller, "egress", hostPeer("api-server", "api-endpoint", input.apiServer.hostPrefix, input.apiServer.hostPrefix), input.apiServer.port, "TCP");
  const dnsPeer: PeerCandidate = { peerRole: "coredns", peerType: "dns-endpoints", peerIdentity: input.dns.serviceUid, peerPodUid: null, peerPodIp: null, peerSelectorSha256: input.dns.selectorSha256, peerHostSpkiSha256: null, peerCgroupId: null, hostPrefix: null, serviceClusterIp: input.dns.clusterIp, endpointIps: [...input.dns.endpointIps], serviceUid: input.dns.serviceUid, endpointSliceUid: input.dns.endpointSliceUid };
  for (const protocol of ["UDP", "TCP"] as const) add(`controller-dns-53-${protocol.toLowerCase()}`, roles.controller, "egress", dnsPeer, 53, protocol);
  add("runner-executor-egress-7444", runner, "egress", servicePeer("effect-executor", input.services.effectExecutor, input.roles.effectExecutor), 7444, "TCP", { policy: false, firewallRuleId: input.firewall.runnerExceptionsRuleId });
  add("runner-executor-7444", roles.effectExecutor, "ingress", hostPeer("external-runner", "host-prefix", input.runner.spkiSha256, input.runner.hostPrefix, input.runner), 7444, "TCP", { firewallRuleId: input.firewall.runnerExceptionsRuleId });
  add("controller-executor-ingress-7444", roles.effectExecutor, "ingress", podPeer("controller", input.roles.controller), 7444, "TCP");
  for (const stackName of ["stackA", "stackB"] as const) {
    const stackRole = stackName === "stackA" ? "cortexkit-stack-a" : "cortexkit-stack-b";
    add(`${stackName}-executor-ingress-7444`, roles.effectExecutor, "ingress", podPeer(stackRole, input.roles[stackName]), 7444, "TCP");
    add(`${stackName}-executor-egress-7444`, roles[stackName], "egress", servicePeer("effect-executor", input.services.effectExecutor, input.roles.effectExecutor), 7444, "TCP");
    for (const protocol of ["UDP", "TCP"] as const) add(`${stackName}-dns-53-${protocol.toLowerCase()}`, roles[stackName], "egress", dnsPeer, 53, protocol);
  }
  add("executor-api", roles.effectExecutor, "egress", hostPeer("api-server", "api-endpoint", input.apiServer.hostPrefix, input.apiServer.hostPrefix), input.apiServer.port, "TCP");
  add("controller-aimock-ingress-7445", roles.chaosAimock, "ingress", podPeer("controller", input.roles.controller), 7445, "TCP");
  if (input.services.aimockData !== undefined) for (const stackName of ["stackA", "stackB"] as const) {
    const stackRole = stackName === "stackA" ? "cortexkit-stack-a" : "cortexkit-stack-b";
    add(`${stackName}-aimock-data-egress-8080`, roles[stackName], "egress", servicePeer("chaos-aimock", input.services.aimockData, input.roles.chaosAimock), 8080, "TCP");
    add(`${stackName}-aimock-data-ingress-8080`, roles.chaosAimock, "ingress", podPeer(stackRole, input.roles[stackName]), 8080, "TCP");
  }
  if (input.services.fedA !== undefined && input.services.fedB !== undefined) {
    add("federation-a-ingress-b-17443", roles.stackA, "ingress", podPeer("cortexkit-stack-b", input.roles.stackB), 17443, "TCP");
    add("federation-a-egress-b-17443", roles.stackA, "egress", servicePeer("cortexkit-stack-b", input.services.fedB, input.roles.stackB), 17443, "TCP");
    add("federation-b-ingress-a-17443", roles.stackB, "ingress", podPeer("cortexkit-stack-a", input.roles.stackA), 17443, "TCP");
    add("federation-b-egress-a-17443", roles.stackB, "egress", servicePeer("cortexkit-stack-a", input.services.fedA, input.roles.stackA), 17443, "TCP");
  }
  if (input.networkClass === "free-provider-observe") for (const stackName of ["stackA", "stackB"] as const) for (const endpoint of input.providerEndpoints) add(`${stackName}-provider-${endpoint.hostPrefix.replace(/[^A-Za-z0-9]/g, "-")}-443`, roles[stackName], "egress", hostPeer("free-provider", "provider-prefix", endpoint.fqdn, endpoint.hostPrefix), 443, "TCP");
  return rows;
}

function routeIdentity(row: Record<string, unknown>): string {
  const { id: _id, policyRuleId: _policy, firewallRuleId: _firewall, requiredProbeIdentity: _probe, reason: _reason, ...route } = row;
  return canonicalJson(route);
}

function validateInput(input: NetworkInput, capabilities: CapabilityManifest): void {
  const admittedRoles = Object.values(input.roles);
  for (const binding of [...admittedRoles, input.wrongCandidates.pod]) canonicalIp(binding.podIp, "Pod IP");
  unique(admittedRoles.map((binding) => binding.podUid), "Pod UIDs"); unique(admittedRoles.map((binding) => binding.podIp), "Pod IPs"); unique(admittedRoles.map((binding) => binding.cgroupId), "Pod cgroups"); unique(admittedRoles.map((binding) => binding.selectorSha256), "Pod selectors");
  const services = Object.values(input.services).filter((service): service is ServiceBinding => service !== undefined);
  unique(services.map((service) => service.uid), "Service UIDs"); unique(services.map((service) => service.clusterIp).filter((ip) => ip !== "None"), "Service ClusterIPs"); unique(services.map((service) => service.endpointSliceUid), "EndpointSlice UIDs");
  for (const service of services) { const endpointFamilies = service.endpointIps.map((ip) => canonicalIp(ip, "EndpointSlice IP")); if (service.clusterIp !== "None") { const family = canonicalIp(service.clusterIp, "Service ClusterIP"); if (endpointFamilies.some((candidate) => candidate !== family)) throw new Error("Service and EndpointSlice address families must match"); } }
  const dnsFamily = canonicalIp(input.dns.clusterIp, "DNS ClusterIP"); for (const ip of input.dns.endpointIps) if (canonicalIp(ip, "DNS endpoint IP") !== dnsFamily) throw new Error("DNS ClusterIP and endpoint address families must match");
  canonicalHostPrefix(input.runner.hostPrefix, "runner host prefix"); canonicalHostPrefix(input.hostWitness.hostPrefix, "host-witness prefix"); canonicalHostPrefix(input.apiServer.hostPrefix, "API-server prefix"); canonicalHostPrefix(input.wrongCandidates.host.hostPrefix, "wrong-host prefix"); for (const provider of input.providerEndpoints) canonicalHostPrefix(provider.hostPrefix, "provider prefix");
  canonicalIp(input.wrongCandidates.service.clusterIp, "wrong Service ClusterIP"); for (const ip of input.wrongCandidates.endpointSlice.endpointIps) canonicalIp(ip, "wrong EndpointSlice IP");
  const scenario = capabilities.scenarios.find((candidate) => candidate.id === input.scenarioId);
  if (scenario === undefined || scenario.networkClass !== input.networkClass) throw new Error(`scenario ${input.scenarioId} has an unlisted or mismatched immutable network class`);
  if (scenario.securityProfile !== input.securityProfile) throw new Error(`scenario ${input.scenarioId} requires exact security profile ${scenario.securityProfile}`);
  if (input.networkClass === "federation-direct-aimock" && input.securityProfile !== "process-deterministic") throw new Error("federation-direct-aimock requires process-deterministic");
  if ((input.networkClass === "federation-direct-only" || input.networkClass === "free-provider-observe") && input.securityProfile !== "platform-real") throw new Error(`${input.networkClass} requires platform-real`);
  if (input.networkClass === "free-provider-observe" ? input.providerEndpoints.length === 0 : input.providerEndpoints.length !== 0) throw new Error("provider endpoints must be nonempty only for free-provider-observe");
  assertService(input.services.controller, "chaos-controller-control", 7443, input.roles.controller, false); assertService(input.services.effectExecutor, "effect-executor", 7444, input.roles.effectExecutor, false); assertService(input.services.aimockControl, "chaos-aimock-control", 7445, input.roles.chaosAimock, false);
  const aimockEligible = input.networkClass !== "federation-direct-only"; if ((input.services.aimockData !== undefined) !== aimockEligible) throw new Error("chaos-aimock-data Service presence does not match immutable network class"); if (input.services.aimockData !== undefined) assertService(input.services.aimockData, "chaos-aimock-data", 8080, input.roles.chaosAimock, false);
  const federationEligible = input.networkClass === "federation-direct-aimock" || input.networkClass === "federation-direct-only"; if ((input.services.fedA !== undefined || input.services.fedB !== undefined) && !(input.services.fedA !== undefined && input.services.fedB !== undefined && federationEligible)) throw new Error("federation Services must be an exact eligible pair"); if (federationEligible && (input.services.fedA === undefined || input.services.fedB === undefined)) throw new Error("federation class requires both exact headless peer Services"); if (input.services.fedA !== undefined && input.services.fedB !== undefined) { assertService(input.services.fedA, "fed-peer-a", 17443, input.roles.stackA, true); assertService(input.services.fedB, "fed-peer-b", 17443, input.roles.stackB, true); }
  if (!input.installation.denyOnlyPreflightProven || input.roles.denyOnlyPreflight.podUid.length === 0) throw new Error("deny-only preflight identity and failed probes are mandatory");
  const wrong = input.wrongCandidates;
  if (wrong.staleFirewallGeneration >= input.installation.controllerFirewallGeneration) throw new Error("stale firewall candidate must precede admitted controller generation");
  if (admittedRoles.some((role) => role.podUid === wrong.pod.podUid || role.podIp === wrong.pod.podIp || role.selectorSha256 === wrong.pod.selectorSha256 || role.cgroupId === wrong.pod.cgroupId)) throw new Error("wrong Pod candidate must be distinct from every admitted Pod UID, IP, selector, and cgroup");
  if (admittedRoles.some((role) => role.selectorSha256 === wrong.selectorSha256 || role.cgroupId === wrong.cgroupId)) throw new Error("wrong selector/cgroup candidates must be distinct from every admitted value");
  if (services.some((service) => service.uid === wrong.service.uid || service.clusterIp === wrong.service.clusterIp || service.endpointSliceUid === wrong.endpointSlice.uid || canonicalJson(service.endpointIps) === canonicalJson(wrong.endpointSlice.endpointIps))) throw new Error("wrong Service and EndpointSlice candidates must be distinct from every admitted value");
  const hosts = [input.runner, input.hostWitness, wrong.host]; unique(hosts.map((host) => host.spkiSha256), "host SPKIs"); unique(hosts.map((host) => host.cgroupId), "host cgroups"); unique(hosts.map((host) => host.hostPrefix), "host prefixes");
  unique(input.providerEndpoints.map((provider) => provider.fqdn), "provider FQDNs"); unique(input.providerEndpoints.map((provider) => provider.hostPrefix), "provider prefixes");
}

function oneFieldAdverseCandidates(input: NetworkInput): { subjects: Array<{ id: string; candidate: SubjectCandidate }>; peers: Array<{ id: string; candidate: PeerCandidate }> } {
  const generation = input.installation.controllerFirewallGeneration;
  const controller = podSubject("controller", input.roles.controller, generation);
  const runner = hostSubject("external-runner", input.runner, generation);
  const service = servicePeer("controller", input.services.controller, input.roles.controller);
  return {
    subjects: [
      { id: "controller-wrong-pod-uid", candidate: { ...controller, subjectPodUid: input.wrongCandidates.pod.podUid } },
      { id: "controller-wrong-pod-ip", candidate: { ...controller, subjectPodIp: input.wrongCandidates.pod.podIp } },
      { id: "controller-wrong-selector", candidate: { ...controller, subjectSelectorSha256: input.wrongCandidates.selectorSha256 } },
      { id: "controller-wrong-cgroup", candidate: { ...controller, subjectCgroupId: input.wrongCandidates.cgroupId } },
      { id: "controller-stale-firewall-generation", candidate: { ...controller, firewallGeneration: input.wrongCandidates.staleFirewallGeneration } },
      { id: "external-runner-wrong-spki", candidate: { ...runner, subjectHostSpkiSha256: input.wrongCandidates.host.spkiSha256 } },
      { id: "external-runner-wrong-prefix", candidate: { ...runner, subjectHostPrefix: input.wrongCandidates.host.hostPrefix } },
      { id: "external-runner-wrong-cgroup", candidate: { ...runner, subjectCgroupId: input.wrongCandidates.host.cgroupId } },
    ],
    peers: [
      { id: "controller-service-wrong-uid", candidate: { ...service, serviceUid: input.wrongCandidates.service.uid } },
      { id: "controller-service-wrong-cluster-ip", candidate: { ...service, serviceClusterIp: input.wrongCandidates.service.clusterIp } },
      { id: "controller-service-wrong-selector", candidate: { ...service, peerSelectorSha256: input.wrongCandidates.selectorSha256 } },
      { id: "controller-service-wrong-endpoint-slice-uid", candidate: { ...service, endpointSliceUid: input.wrongCandidates.endpointSlice.uid } },
      { id: "controller-service-wrong-endpoint-slice-ips", candidate: { ...service, endpointIps: [...input.wrongCandidates.endpointSlice.endpointIps] } },
    ],
  };
}

function universeCandidates(input: NetworkInput, allowed: NetworkRow[]): { subjects: SubjectCandidate[]; peers: PeerCandidate[] } {
  const subjects = new Map<string, SubjectCandidate>(); const peers = new Map<string, PeerCandidate>();
  const addSubject = (candidate: SubjectCandidate) => subjects.set(canonicalJson(candidate), candidate);
  const addPeer = (candidate: PeerCandidate) => peers.set(canonicalJson(candidate), candidate);
  for (const row of allowed) {
    const { subjectRole, subjectType, subjectIdentity, subjectPodUid, subjectPodIp, subjectSelectorSha256, subjectHostSpkiSha256, subjectHostPrefix, subjectCgroupId, firewallGeneration } = row;
    addSubject({ subjectRole, subjectType, subjectIdentity, subjectPodUid, subjectPodIp, subjectSelectorSha256, subjectHostSpkiSha256, subjectHostPrefix, subjectCgroupId, firewallGeneration });
    const { peerRole, peerType, peerIdentity, peerPodUid, peerPodIp, peerSelectorSha256, peerHostSpkiSha256, peerCgroupId, hostPrefix, serviceClusterIp, endpointIps, serviceUid, endpointSliceUid } = row;
    addPeer({ peerRole, peerType, peerIdentity, peerPodUid, peerPodIp, peerSelectorSha256, peerHostSpkiSha256, peerCgroupId, hostPrefix, serviceClusterIp, endpointIps, serviceUid, endpointSliceUid });
  }
  const generation = input.installation.controllerFirewallGeneration; const wrong = input.wrongCandidates;
  const roleCandidates: Array<[string, RoleBinding]> = [["controller", input.roles.controller], ["effect-executor", input.roles.effectExecutor], ["chaos-aimock", input.roles.chaosAimock], ["cortexkit-stack-a", input.roles.stackA], ["cortexkit-stack-b", input.roles.stackB], ["deny-only-preflight", input.roles.denyOnlyPreflight]];
  for (const [role, binding] of roleCandidates) { addSubject(podSubject(role, binding, generation)); addPeer(podPeer(role, binding)); }
  addSubject(hostSubject("external-runner", input.runner, generation)); addSubject(hostSubject("host-witness", input.hostWitness, generation));
  addPeer(hostPeer("external-runner", "host-prefix", input.runner.spkiSha256, input.runner.hostPrefix, input.runner)); addPeer(hostPeer("host-witness", "host-prefix", input.hostWitness.spkiSha256, input.hostWitness.hostPrefix, input.hostWitness)); addPeer(hostPeer("api-server", "api-endpoint", input.apiServer.hostPrefix, input.apiServer.hostPrefix));
  const serviceCandidates: Array<[string, ServiceBinding | undefined, RoleBinding]> = [["controller", input.services.controller, input.roles.controller], ["effect-executor", input.services.effectExecutor, input.roles.effectExecutor], ["chaos-aimock", input.services.aimockControl, input.roles.chaosAimock], ["chaos-aimock", input.services.aimockData, input.roles.chaosAimock], ["cortexkit-stack-a", input.services.fedA, input.roles.stackA], ["cortexkit-stack-b", input.services.fedB, input.roles.stackB]];
  for (const [role, service, target] of serviceCandidates) if (service !== undefined) addPeer(servicePeer(role, service, target));
  addPeer({ peerRole: "coredns", peerType: "dns-endpoints", peerIdentity: input.dns.serviceUid, peerPodUid: null, peerPodIp: null, peerSelectorSha256: input.dns.selectorSha256, peerHostSpkiSha256: null, peerCgroupId: null, hostPrefix: null, serviceClusterIp: input.dns.clusterIp, endpointIps: [...input.dns.endpointIps], serviceUid: input.dns.serviceUid, endpointSliceUid: input.dns.endpointSliceUid });
  for (const provider of input.providerEndpoints) addPeer(hostPeer("free-provider", "provider-prefix", provider.fqdn, provider.hostPrefix));
  addSubject(podSubject("wrong-pod", wrong.pod, generation)); addSubject(hostSubject("wrong-host", wrong.host, generation));
  addPeer(podPeer("wrong-pod", wrong.pod)); addPeer(hostPeer("wrong-host", "host-prefix", wrong.host.spkiSha256, wrong.host.hostPrefix, wrong.host));
  const adverse = oneFieldAdverseCandidates(input);
  for (const { candidate } of adverse.subjects) addSubject(candidate);
  for (const { candidate } of adverse.peers) addPeer(candidate);
  for (const role of ["aimock-data", "external-provider", "proxy", "relay", "rendezvous"]) addPeer({ ...hostPeer(role, "host-prefix", wrong.host.spkiSha256, wrong.host.hostPrefix, wrong.host), peerRole: role });
  return { subjects: [...subjects.values()], peers: [...peers.values()] };
}

export function compileNetworkContract(value: unknown, capabilities: CapabilityManifest): { allowlist: Record<string, unknown>; forbidden: Record<string, unknown> } {
  validateCapabilityManifest(capabilities); validateVersionedDocument(value, "chaos.network-compiler-input/v1"); const input = value as NetworkInput; validateInput(input, capabilities);
  const rows = compileRows(input); const allowedIdentities = new Set(rows.map((row) => routeIdentity(row as unknown as Record<string, unknown>))); if (allowedIdentities.size !== rows.length) throw new Error("reviewed allowlist contains duplicate full-dimensional routes");
  const { subjects, peers } = universeCandidates(input, rows); const ports = [...new Set([...LISTENER_PORTS, input.apiServer.port])].sort((left, right) => left - right);
  const forbiddenRows: Array<Record<string, unknown>> = []; let universeCardinality = 0;
  for (const subject of subjects) for (const peer of peers) for (const direction of ["ingress", "egress"] as const) for (const protocol of ["TCP", "UDP"] as const) for (const port of ports) {
    const route = { ...subject, ...peer, securityProfile: input.securityProfile, networkClass: input.networkClass, direction, protocol, port }; universeCardinality += 1;
    if (!allowedIdentities.has(routeIdentity(route))) forbiddenRows.push({ id: `forbid-${forbiddenRows.length}`, ...route, policyRuleId: null, firewallRuleId: null, requiredProbeIdentity: `probe-forbid-${forbiddenRows.length}`, reason: "canonical-universe-minus-reviewed-allowlist" });
  }
  if (forbiddenRows.length + rows.length !== universeCardinality) throw new Error("allowlist is not an exact subset of the authenticated finite universe");
  const adverse = oneFieldAdverseCandidates(input);
  const wrongIdentityProbes = [...adverse.subjects, ...adverse.peers].map(({ id, candidate }) => ({ id, candidate, expectedResult: "FORBIDDEN" }));
  const allowlist = { schemaVersion: "chaos.network-allowlist/v1", scenarioId: input.scenarioId, securityProfile: input.securityProfile, networkClass: input.networkClass, namespaceDenies: { ingressPolicyUid: input.namespace.defaultDenyIngressPolicyUid, egressPolicyUid: input.namespace.defaultDenyEgressPolicyUid, podSelector: {}, allowRules: [] }, installation: { denyOnlyPreflightProven: true, order: [...INSTALL_ORDER] }, denyOnlyPreflight: { podUid: input.roles.denyOnlyPreflight.podUid, selectorSha256: input.roles.denyOnlyPreflight.selectorSha256, cgroupId: input.roles.denyOnlyPreflight.cgroupId, listeners: [], additivePolicies: [] }, hostFirewall: input.firewall, controllerFirewallGeneration: input.installation.controllerFirewallGeneration, rows, enforcement: { hook: "output", dnatOrder: "post-dnat", statefulReplies: true }, wrongIdentityProbes };
  const forbidden = { schemaVersion: "chaos.network-forbidden/v1", scenarioId: input.scenarioId, securityProfile: input.securityProfile, networkClass: input.networkClass, wrongIdentityProbes, subjectCandidateCount: subjects.length, peerCandidateCount: peers.length, reviewedPorts: ports, universeCardinality, allowlistCardinality: rows.length, rows: forbiddenRows };
  validateVersionedDocument(allowlist, "chaos.network-allowlist/v1"); validateVersionedDocument(forbidden, "chaos.network-forbidden/v1"); return { allowlist, forbidden };
}

// Validation compiles the full contract from the reviewed input and compares. A caller that
// checks many candidate allowlists against one input, as the falsification tests do once per
// mutated row, would otherwise pay a full compile per candidate. The compile depends only on
// the input and capabilities, so the last result is reused, keyed on their canonical content,
// never on object identity: an input object changed in place gets a fresh compile.
let lastExpected: { key: string; allowlist: string; forbidden: string } | undefined;

function expectedCanonicalContract(value: unknown, capabilities: CapabilityManifest): { allowlist: string; forbidden: string } {
  let key: string | undefined;
  try {
    key = `${canonicalJson(value)}\0${canonicalJson(capabilities)}`;
  } catch {
    // Input that can't be canonicalised isn't cached; the compile below rejects it with
    // its own error, exactly as without the cache.
  }
  if (key !== undefined && lastExpected?.key === key) return lastExpected;
  const expected = compileNetworkContract(value, capabilities);
  const canonical = { allowlist: canonicalJson(expected.allowlist), forbidden: canonicalJson(expected.forbidden) };
  if (key !== undefined) lastExpected = { key, ...canonical };
  return canonical;
}

// A document whose canonical JSON equals the compiled one is the same JSON value, and the
// compile already schema-validated that value, so the (large) schema check is skipped only
// then. Any other document is schema-checked first, so an invalid one still gets the schema
// error rather than the substitution error, exactly as before.
function matchesExpected(
  document: unknown,
  expected: string,
  schema: "chaos.network-allowlist/v1" | "chaos.network-forbidden/v1",
): boolean {
  let canonical: string | undefined;
  try {
    canonical = canonicalJson(document);
  } catch {
    // Not canonicalisable: fall through to the schema check, which reports why.
  }
  if (canonical === expected) return true;
  validateVersionedDocument(document, schema);
  return false;
}

export function validateCompiledNetworkContract(value: unknown, capabilities: CapabilityManifest, allowlist: unknown, forbidden: unknown): void {
  const expected = expectedCanonicalContract(value, capabilities);
  const allowlistMatches = matchesExpected(allowlist, expected.allowlist, "chaos.network-allowlist/v1");
  const forbiddenMatches = matchesExpected(forbidden, expected.forbidden, "chaos.network-forbidden/v1");
  if (!allowlistMatches) throw new Error("network allowlist omits or substitutes an authenticated route or enforcement binding");
  if (!forbiddenMatches) throw new Error("network forbidden complement omits or substitutes a full-dimensional route decision");
}
