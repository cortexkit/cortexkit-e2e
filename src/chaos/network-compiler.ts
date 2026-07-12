import { canonicalJson } from "./durable.js";
import { validateCapabilityManifest, validateVersionedDocument, type CapabilityManifest } from "./schema.js";

export type NetworkEdge = "stack-to-aimock" | "control-to-kubernetes-api" | "federation-direct-peer" | "stack-to-free-provider" | "stateful-reply";
export type NetworkClass = "aimock-only" | "federation-direct-aimock" | "federation-direct-only" | "free-provider-observe";

const ALL_EDGES: NetworkEdge[] = ["control-to-kubernetes-api", "federation-direct-peer", "stack-to-aimock", "stack-to-free-provider", "stateful-reply"];
const CLASS_EDGES: Record<NetworkClass, NetworkEdge[]> = {
  "aimock-only": ["control-to-kubernetes-api", "stack-to-aimock", "stateful-reply"],
  "federation-direct-aimock": ["control-to-kubernetes-api", "federation-direct-peer", "stack-to-aimock", "stateful-reply"],
  "federation-direct-only": ["control-to-kubernetes-api", "federation-direct-peer", "stateful-reply"],
  "free-provider-observe": ["control-to-kubernetes-api", "stack-to-free-provider", "stateful-reply"],
};

interface NetworkCompilerInput {
  schemaVersion: "chaos.network-compiler-input/v1";
  scenarioId: string;
  networkClass: NetworkClass;
  executionProfile: "process-deterministic" | "platform-real";
  provider: "aimock" | "free-provider" | "none";
  declaredEdges: NetworkEdge[];
}

export function compileNetworkContract(value: unknown, capabilities: CapabilityManifest): { allowlist: Record<string, unknown>; forbidden: Record<string, unknown> } {
  validateCapabilityManifest(capabilities);
  validateVersionedDocument(value, "chaos.network-compiler-input/v1");
  const input = value as NetworkCompilerInput;
  const scenario = capabilities.scenarios.find((candidate) => candidate.id === input.scenarioId);
  if (scenario === undefined) throw new Error(`unlisted scenario ${input.scenarioId}`);
  if (scenario.networkClass !== input.networkClass) throw new Error(`scenario ${input.scenarioId} has immutable network class ${scenario.networkClass}`);
  if (input.networkClass === "federation-direct-aimock" && (input.executionProfile !== "process-deterministic" || input.provider !== "aimock")) {
    throw new Error("federation-direct-aimock requires process-deterministic profile and aimock provider");
  }
  if (input.networkClass === "federation-direct-only" && (input.executionProfile !== "platform-real" || input.provider !== "none")) {
    throw new Error("federation-direct-only requires platform-real profile with no alternate provider");
  }
  if (input.networkClass === "free-provider-observe" && (input.executionProfile !== "platform-real" || input.provider !== "free-provider")) {
    throw new Error("free-provider-observe requires platform-real profile and free-provider");
  }
  if (input.networkClass === "aimock-only" && input.provider !== "aimock") throw new Error("aimock-only requires aimock provider");
  const allowed = [...CLASS_EDGES[input.networkClass]].sort();
  const declared = [...input.declaredEdges].sort();
  if (canonicalJson(allowed) !== canonicalJson(declared)) throw new Error(`declared edges do not exactly match immutable network class ${input.networkClass}`);
  const allowlist = {
    schemaVersion: "chaos.network-allowlist/v1",
    scenarioId: input.scenarioId,
    networkClass: input.networkClass,
    edges: allowed,
    enforcement: { hook: "output", dnatOrder: "post-dnat", identityMatch: "cgroup-v2", statefulReplies: true },
    requiredWrongIdentityProbes: ["wrong-source-pod", "wrong-source-cgroup", "wrong-destination", "wrong-port", "stale-generation"],
  };
  const forbidden = {
    schemaVersion: "chaos.network-forbidden/v1",
    scenarioId: input.scenarioId,
    edges: ALL_EDGES.filter((edge) => !allowed.includes(edge)).map((edge) => ({ edge, reason: "not-listed-by-immutable-network-class" })),
  };
  validateVersionedDocument(allowlist, "chaos.network-allowlist/v1");
  validateVersionedDocument(forbidden, "chaos.network-forbidden/v1");
  return { allowlist, forbidden };
}
