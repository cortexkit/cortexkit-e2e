import { afterEach, describe, expect, test } from "bun:test";
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { canonicalJson } from "../../src/chaos/durable.js";
import {
  compileArtifactManifest,
  extractDeterministicReleaseBundle,
  measureRuntimeArtifacts,
  verifyCampaignProvenanceAdmission,
  verifyGitHubReleaseEvidence,
  verifyReleaseManifest,
  type CampaignAdmissionBindings,
  type GitHubReleaseEvidence,
  type RuntimeImagePolicy,
} from "../../src/chaos/provenance.js";
import { validateVersionedDocument } from "../../src/chaos/schema.js";

const roots: string[] = [];
const HEAD = "b".repeat(40);
const HASH = "a".repeat(64);
const WORKFLOW_BYTES = Buffer.from("name: chaos release\non: workflow_dispatch\n");
const SEED = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const SCENARIO_IDS = ["C01", "C02I", "C02T", "C03", "C04", "C05", "C06", "C07", "C08D", "C08C", "C09", "C10", "C11", "C12", "C12F", "C13", "C14", "C15N", "C15R", "C15O", "C16", "C17", "C18"];
const CONTENT = {
  chart: Buffer.from("chart"),
  values: Buffer.from("replicaCount: 1\nimage:\n  pullPolicy: IfNotPresent\n"),
  capability: readFileSync("chaos/capabilities.yaml"),
  scenarioTemplates: Object.fromEntries(SCENARIO_IDS.map((id) => [id, Buffer.from(`template:${id}\n`)])) as Record<string, Buffer>,
  workloadCommand: Buffer.from("run-fixture --deterministic\n"),
  scenario: Buffer.alloc(0), workload: Buffer.alloc(0), valuesDescriptor: Buffer.alloc(0),
  hostWitness: Buffer.from("host-witness"), model: Buffer.from("model"),
};
CONTENT.scenario = Buffer.from(JSON.stringify({ schemaVersion: "chaos.scenario-catalog/v1", scenarios: SCENARIO_IDS.map((id) => ({ id, templateSha256: sha256(CONTENT.scenarioTemplates[id]!), workloadId: "fixture-workload" })) }));
CONTENT.workload = Buffer.from(JSON.stringify({ schemaVersion: "chaos.workload-catalog/v1", workloads: [{ id: "fixture-workload", artifactId: "fixture-model", commandSha256: sha256(CONTENT.workloadCommand) }] }));
CONTENT.valuesDescriptor = Buffer.from(JSON.stringify({ schemaVersion: "chaos.helm-values-descriptor/v1", securityProfile: "process-deterministic", networkClass: "aimock-only", valuesMemberPath: "values/deterministic.yaml", valuesSha256: sha256(CONTENT.values), packagingValidatorContract: "chart-aware-validation-required-before-deployment" }));

function temporaryRoot(): string { const path = mkdtempSync(join(tmpdir(), "chaos-provenance-")); roots.push(path); return path; }
function sha256(bytes: Uint8Array | string): string { return createHash("sha256").update(bytes).digest("hex"); }
function jsonBytes(value: unknown): Buffer { return Buffer.from(`${JSON.stringify(value)}\n`); }
function signingKey() { return createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(SEED, "hex")]), format: "der", type: "pkcs8" }); }

function runtimePolicy(runtimeArtifacts: RuntimeImagePolicy["runtimeArtifacts"] = [{
  id: "fixture-model", kind: "model", runtimeRelativePath: "models/fixture.onnx", probe: null,
  join: { originUrl: "https://models.example/fixture.onnx", originSha256: sha256(CONTENT.model), format: "onnx" },
}]): RuntimeImagePolicy {
  return {
    schemaVersion: "chaos.runtime-image-policy/v1",
    release: { repository: "cortexkit/cortexkit-e2e", workflowPath: ".github/workflows/chaos-image-release.yml", workflowBlobSha256: sha256(WORKFLOW_BYTES), environment: "chaos-release", artifactName: "chaos-release-bundle", allowedHeadRefs: ["refs/heads/full-chaos-suite"] },
    platform: "linux/amd64", recipeSha256: "2".repeat(64), sourceRepositories: ["https://github.com/cortexkit/cortexkit-e2e"], toolchains: { bun: "1.4.0", rustc: "1.96.0" }, runtimeArtifacts,
    archiveMembers: { runtimePolicy: "chaos/runtime-image.v1.json", releaseManifest: "release-manifest.json", sourceLock: "opt/source-lock.json", artifacts: "opt/artifacts.json", chart: "chart.tgz", valuesVariants: { deterministic: "values/deterministic.yaml" }, valuesDescriptors: { deterministic: "values/deterministic.descriptor.json" }, capability: "chaos/capabilities.yaml", scenario: "chaos/scenarios.json", scenarioTemplates: Object.fromEntries(SCENARIO_IDS.map((id) => [id, `scenarios/${id}.template.json`])), workload: "chaos/workload.json", workloadCommands: { "fixture-workload": "workloads/fixture-workload.command" }, hostWitnessBundle: "host-witness/bundle.tar" },
    archiveLimits: { maxArchiveBytes: 1024 * 1024, maxEntries: 100, maxExpandedBytes: 1024 * 1024, maxCompressionRatio: 20 },
    contentDigests: { chartSha256: sha256(CONTENT.chart), valuesVariants: { deterministic: sha256(CONTENT.values) }, valuesDescriptors: { deterministic: sha256(CONTENT.valuesDescriptor) }, capabilitySha256: sha256(CONTENT.capability), scenarioSha256: sha256(CONTENT.scenario), workloadSha256: sha256(CONTENT.workload), hostWitnessBundleSha256: sha256(CONTENT.hostWitness) },
  };
}

function sourceLock(policyBytes: Uint8Array, policy: RuntimeImagePolicy): Record<string, unknown> {
  return { schemaVersion: "chaos.source-lock/v1", runtimeImagePolicySha256: sha256(policyBytes), recipeSha256: policy.recipeSha256, repositories: [{ repository: policy.sourceRepositories[0], headSha: HEAD, treeSha: "c".repeat(40), clean: true }], toolchains: policy.toolchains };
}

function artifactManifest(policyBytes: Uint8Array, policy: RuntimeImagePolicy, sourceLockBytes: Uint8Array): Record<string, unknown> {
  return { schemaVersion: "chaos.artifact-manifest/v1", runtimeImagePolicySha256: sha256(policyBytes), sourceLockSha256: sha256(sourceLockBytes), recipeSha256: policy.recipeSha256, platform: "linux/amd64", artifacts: [{ id: "fixture-model", kind: "model", runtimeRelativePath: "models/fixture.onnx", sha256: sha256(CONTENT.model), size: CONTENT.model.byteLength, mode: 0o444, originUrl: "https://models.example/fixture.onnx", originSha256: sha256(CONTENT.model), format: "onnx" }] };
}

const CRC_TABLE = Array.from({ length: 256 }, (_, index) => { let value = index; for (let bit = 0; bit < 8; bit += 1) value = (value & 1) === 1 ? 0xedb88320 ^ (value >>> 1) : value >>> 1; return value >>> 0; });
function crc32(bytes: Uint8Array): number { let value = 0xffffffff; for (const byte of bytes) value = CRC_TABLE[(value ^ byte) & 0xff]! ^ (value >>> 8); return (value ^ 0xffffffff) >>> 0; }
function u16(value: number): Buffer { const bytes = Buffer.alloc(2); bytes.writeUInt16LE(value); return bytes; }
function u32(value: number): Buffer { const bytes = Buffer.alloc(4); bytes.writeUInt32LE(value >>> 0); return bytes; }
interface ZipMember { name: string; bytes: Uint8Array; flags?: number; method?: number; externalAttributes?: number; declaredSize?: number }
function storedZip(members: ZipMember[], trailing = Buffer.alloc(0)): Buffer {
  const locals: Buffer[] = []; const central: Buffer[] = []; let localOffset = 0;
  for (const member of members) {
    const name = Buffer.from(member.name); const content = Buffer.from(member.bytes); const flags = member.flags ?? 0; const method = member.method ?? 0; const crc = crc32(content); const size = member.declaredSize ?? content.byteLength;
    const local = Buffer.concat([u32(0x04034b50), u16(20), u16(flags), u16(method), u16(0), u16(0), u32(crc), u32(content.byteLength), u32(size), u16(name.byteLength), u16(0), name, content]);
    locals.push(local); central.push(Buffer.concat([u32(0x02014b50), u16(0x0314), u16(20), u16(flags), u16(method), u16(0), u16(0), u32(crc), u32(content.byteLength), u32(size), u16(name.byteLength), u16(0), u16(0), u16(0), u16(0), u32(member.externalAttributes ?? (0x8000 << 16)), u32(localOffset), name])); localOffset += local.byteLength;
  }
  const centralBytes = Buffer.concat(central); const eocd = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(members.length), u16(members.length), u32(centralBytes.byteLength), u32(localOffset), u16(0)]);
  return Buffer.concat([...locals, centralBytes, eocd, trailing]);
}

function retainedResponse(url: string, value: unknown): GitHubReleaseEvidence["apiResponses"]["run"] { const bytes = Buffer.from(JSON.stringify(value)); return { method: "GET", url, status: 200, responseHeaders: { "content-type": "application/vnd.github+json", "x-github-api-version": "2022-11-28", etag: `\"${sha256(bytes)}\"` }, bodyBase64: bytes.toString("base64"), bodySha256: sha256(bytes) }; }
function evidence(archive: Uint8Array, policy: RuntimeImagePolicy): GitHubReleaseEvidence {
  const digest = sha256(archive); const api = `https://api.github.com/repos/${policy.release.repository}`; const branch = policy.release.allowedHeadRefs[0]!.replace("refs/heads/", "");
  return {
    schemaVersion: "chaos.github-release-evidence/v1", repository: policy.release.repository, workflowPath: policy.release.workflowPath, workflowBlobSha256: policy.release.workflowBlobSha256,
    event: "workflow_dispatch", runId: 42, runAttempt: 1, headSha: HEAD, headRef: policy.release.allowedHeadRefs[0]!, conclusion: "success",
    environmentApproval: { environment: "chaos-release", approved: true, reviewerLogin: "reviewer", reviewerType: "User", approvedHeadSha: HEAD, approvedHeadRef: policy.release.allowedHeadRefs[0]!, deploymentId: 77 },
    artifact: { id: 99, name: policy.release.artifactName, runId: 42, runAttempt: 1, expired: false, apiDigest: `sha256:${digest}` }, downloadedArchiveSha256: digest,
    apiResponses: {
      run: retainedResponse(`${api}/actions/runs/42`, { id: 42, run_attempt: 1, event: "workflow_dispatch", head_sha: HEAD, head_branch: branch, head_repository: { full_name: policy.release.repository }, path: policy.release.workflowPath, conclusion: "success" }),
      workflowBlob: retainedResponse(`${api}/contents/${policy.release.workflowPath}?ref=${HEAD}`, { type: "file", encoding: "base64", content: WORKFLOW_BYTES.toString("base64"), path: policy.release.workflowPath, sha: "git-blob-sha" }),
      deployment: retainedResponse(`${api}/deployments/77`, { id: 77, ref: policy.release.allowedHeadRefs[0], sha: HEAD, environment: "chaos-release", payload: { run_id: 42, run_attempt: 1 } }),
      deploymentStatus: retainedResponse(`${api}/deployments/77/statuses`, [{ id: 701, state: "success", environment: "chaos-release", deployment_url: `${api}/deployments/77` }]),
      approval: retainedResponse(`${api}/actions/runs/42/approvals`, [{ environments: [{ id: 9, name: "chaos-release" }], state: "approved", user: { login: "reviewer", type: "User" }, comment: "approved" }]),
      artifact: retainedResponse(`${api}/actions/artifacts/99`, { id: 99, name: policy.release.artifactName, expired: false, digest: `sha256:${digest}`, workflow_run: { id: 42, head_sha: HEAD, head_branch: branch } }),
    },
  };
}

interface Fixture { policy: RuntimeImagePolicy; policyBytes: Buffer; sourceLockBytes: Buffer; artifactBytes: Buffer; manifestBytes: Buffer; archive: Buffer; evidence: GitHubReleaseEvidence }
function fixture(memberOverrides: Record<string, Uint8Array> = {}): Fixture {
  const policy = runtimePolicy(); const policyBytes = jsonBytes(policy); const sourceLockBytes = jsonBytes(sourceLock(policyBytes, policy)); const artifactBytes = jsonBytes(artifactManifest(policyBytes, policy, sourceLockBytes));
  const manifest = { schemaVersion: "chaos.release-manifest/v1", runtimeImagePolicySha256: sha256(policyBytes), runtimeImage: { repository: "ghcr.io/cortexkit/runtime", platform: "linux/amd64", manifestDigest: `sha256:${"9".repeat(64)}`, configDigest: `sha256:${"a".repeat(64)}`, layerDigests: [`sha256:${"b".repeat(64)}`] }, pauseImage: { repository: "registry.k8s.io/pause", platform: "linux/amd64", manifestDigest: `sha256:${"c".repeat(64)}`, configDigest: `sha256:${"d".repeat(64)}`, layerDigests: [`sha256:${"e".repeat(64)}`] }, sourceLockSha256: sha256(sourceLockBytes), artifactsSha256: sha256(artifactBytes), chartSha256: policy.contentDigests.chartSha256, valuesVariants: policy.contentDigests.valuesVariants, valuesDescriptors: policy.contentDigests.valuesDescriptors, capabilitySha256: policy.contentDigests.capabilitySha256, scenarioSha256: policy.contentDigests.scenarioSha256, workloadSha256: policy.contentDigests.workloadSha256, hostWitnessBundleSha256: policy.contentDigests.hostWitnessBundleSha256, producer: { repository: policy.release.repository, workflowPath: policy.release.workflowPath, workflowBlobSha256: policy.release.workflowBlobSha256, headSha: HEAD, headRef: policy.release.allowedHeadRefs[0], runId: 42, runAttempt: 1 } };
  const manifestBytes = jsonBytes(manifest); const members: Record<string, Uint8Array> = { [policy.archiveMembers.runtimePolicy]: policyBytes, [policy.archiveMembers.releaseManifest]: manifestBytes, [policy.archiveMembers.sourceLock]: sourceLockBytes, [policy.archiveMembers.artifacts]: artifactBytes, [policy.archiveMembers.chart]: CONTENT.chart, [policy.archiveMembers.valuesVariants.deterministic!]: CONTENT.values, [policy.archiveMembers.valuesDescriptors.deterministic!]: CONTENT.valuesDescriptor, [policy.archiveMembers.capability]: CONTENT.capability, [policy.archiveMembers.scenario]: CONTENT.scenario, ...Object.fromEntries(Object.entries(policy.archiveMembers.scenarioTemplates).map(([id, path]) => [path, CONTENT.scenarioTemplates[id]!])), [policy.archiveMembers.workload]: CONTENT.workload, [policy.archiveMembers.workloadCommands["fixture-workload"]!]: CONTENT.workloadCommand, [policy.archiveMembers.hostWitnessBundle]: CONTENT.hostWitness, ...memberOverrides };
  const archive = storedZip(Object.entries(members).map(([name, bytes]) => ({ name, bytes }))); return { policy, policyBytes, sourceLockBytes, artifactBytes, manifestBytes, archive, evidence: evidence(archive, policy) };
}

function minimalNetworkBytes(): { allowlist: Buffer; forbidden: Buffer } {
  const row = { id: "lane", subjectRole: "controller", subjectIdentity: "pod", subjectSelectorSha256: HASH, subjectCgroupId: "cg", securityProfile: "process-deterministic", networkClass: "aimock-only", direction: "egress", peerRole: "effect-executor", peerType: "pod", peerIdentity: "executor", peerSelectorSha256: HASH, hostPrefix: null, protocol: "TCP", port: 7444, serviceUid: null, endpointSliceUid: null, policyRuleId: "policy", firewallRuleId: null, requiredProbeIdentity: "probe" };
  const allowlist = { schemaVersion: "chaos.network-allowlist/v1", scenarioId: "C01", securityProfile: "process-deterministic", networkClass: "aimock-only", namespaceDenies: { ingressPolicyUid: "in", egressPolicyUid: "out", podSelector: {}, allowRules: [] }, installation: { denyOnlyPreflightProven: true, order: ["namespace", "default-denies", "services", "role-policies", "clusterips-bound", "host-firewall", "harness-pods"] }, denyOnlyPreflight: { podUid: "preflight", selectorSha256: HASH, cgroupId: "preflight-cgroup", listeners: [], additivePolicies: [] }, hostFirewall: { nodeOriginBaselineRuleId: "base", runnerExceptionsRuleId: "runner", hostWitnessIngressRuleId: "witness", identityMatch: "cgroup-v2" }, controllerFirewallGeneration: 1, rows: [row], enforcement: { hook: "output", dnatOrder: "post-dnat", statefulReplies: true }, wrongIdentityProbes: [{ id: "wrong-pod-identity", podUid: "wrong", selectorSha256: HASH, cgroupId: "wrong-cg", hostPrefix: null, spkiSha256: null, firewallGeneration: 1, expectedResult: "FORBIDDEN" }, { id: "wrong-host-identity", podUid: null, selectorSha256: null, cgroupId: "wrong-host", hostPrefix: "192.0.2.1/32", spkiSha256: HASH, firewallGeneration: 1, expectedResult: "FORBIDDEN" }, { id: "stale-firewall-generation", podUid: null, selectorSha256: null, cgroupId: "cg", hostPrefix: null, spkiSha256: null, firewallGeneration: 0, expectedResult: "FORBIDDEN" }] };
  const forbidden = { schemaVersion: "chaos.network-forbidden/v1", scenarioId: "C01", securityProfile: "process-deterministic", networkClass: "aimock-only", wrongIdentityProbes: [{ id: "wrong-pod-identity", podUid: "wrong", selectorSha256: HASH, cgroupId: "wrong-cg", hostPrefix: null, spkiSha256: null, firewallGeneration: 1, expectedResult: "FORBIDDEN" }, { id: "wrong-host-identity", podUid: null, selectorSha256: null, cgroupId: "wrong-host", hostPrefix: "192.0.2.1/32", spkiSha256: HASH, firewallGeneration: 1, expectedResult: "FORBIDDEN" }, { id: "stale-firewall-generation", podUid: null, selectorSha256: null, cgroupId: "cg", hostPrefix: null, spkiSha256: null, firewallGeneration: 0, expectedResult: "FORBIDDEN" }], rows: [{ id: "deny", sourceRole: "controller", sourceIdentity: "pod", destinationSentinel: "relay", protocol: "TCP", port: 7444, reason: "not-listed-by-authenticated-network-matrix", requiredProbeIdentity: "deny-probe" }] };
  return { allowlist: jsonBytes(allowlist), forbidden: jsonBytes(forbidden) };
}

afterEach(() => { for (const path of roots.splice(0)) rmSync(path, { recursive: true, force: true }); });

describe("acyclic release authority", () => {
  test("joins retained API bytes, exact archive, every fixed member, and release manifest", () => {
    const item = fixture(); const verifiedGitHub = verifyGitHubReleaseEvidence(item.evidence, item.policy, item.archive); const extracted = extractDeterministicReleaseBundle(item.archive, item.policy); const released = verifyReleaseManifest(extracted, verifiedGitHub, item.policy);
    expect(released.memberSha256[item.policy.archiveMembers.hostWitnessBundle]).toBe(sha256(CONTENT.hostWitness));
    expect(released.manifest.schemaVersion).toBe("chaos.release-manifest/v1");
  });

  test("rejects wrong run/ref/attempt/approval/artifact and retained API response substitutions", () => {
    const item = fixture();
    const mutations: Array<(changed: GitHubReleaseEvidence) => void> = [
      (changed) => { changed.event = "pull_request" as "workflow_dispatch"; }, (changed) => { changed.runAttempt = 2 as 1; },
      (changed) => { changed.headRef = "refs/heads/unapproved"; }, (changed) => { changed.environmentApproval.approved = false as true; },
      (changed) => { changed.artifact.runId += 1; }, (changed) => { changed.artifact.apiDigest = null as unknown as string; },
      (changed) => { changed.apiResponses.approval.bodyBase64 = Buffer.from("{}").toString("base64"); },
      (changed) => { changed.apiResponses.run.url = "https://api.github.com/repos/cortexkit/other/actions/runs/42"; },
      (changed) => { changed.apiResponses.deployment = retainedResponse(changed.apiResponses.deployment.url, { id: 77, ref: changed.headRef, sha: "f".repeat(40), environment: "chaos-release", payload: { run_id: 42, run_attempt: 1 } }); },
      (changed) => { changed.apiResponses.artifact = retainedResponse(changed.apiResponses.artifact.url, { id: 99, name: changed.artifact.name, expired: false, digest: changed.artifact.apiDigest, workflow_run: { id: 999, head_sha: HEAD, head_branch: "full-chaos-suite" } }); },
    ];
    for (const mutate of mutations) { const changed = structuredClone(item.evidence); mutate(changed); expect(() => verifyGitHubReleaseEvidence(changed, item.policy, item.archive)).toThrow(); }
  });

  test("rejects archive limits, flags, ambiguity, unsafe members, and every fixed-member substitution", () => {
    const item = fixture(); const manifest = item.manifestBytes;
    const malformed = [
      storedZip([{ name: "release-manifest.json", bytes: manifest, flags: 0x800 }]),
      storedZip([{ name: "release-manifest.json", bytes: manifest }, { name: "RELEASE-MANIFEST.JSON", bytes: manifest }]),
      storedZip([{ name: "../release-manifest.json", bytes: manifest }]),
      storedZip([{ name: "release-manifest.json", bytes: manifest, externalAttributes: (0xa000 << 16) >>> 0 }]),
      storedZip([{ name: "release-manifest.json", bytes: manifest, method: 12 }]),
      storedZip([{ name: "release-manifest.json", bytes: manifest }], Buffer.from("trailing")),
    ];
    for (const archive of malformed) expect(() => extractDeterministicReleaseBundle(archive, item.policy)).toThrow();
    for (const path of [item.policy.archiveMembers.chart, ...Object.values(item.policy.archiveMembers.valuesVariants), ...Object.values(item.policy.archiveMembers.valuesDescriptors), item.policy.archiveMembers.capability, item.policy.archiveMembers.scenario, ...Object.values(item.policy.archiveMembers.scenarioTemplates), item.policy.archiveMembers.workload, ...Object.values(item.policy.archiveMembers.workloadCommands), item.policy.archiveMembers.hostWitnessBundle]) {
      const changed = fixture({ [path]: Buffer.from("substitution") }); const verified = verifyGitHubReleaseEvidence(changed.evidence, changed.policy, changed.archive); const extracted = extractDeterministicReleaseBundle(changed.archive, changed.policy); expect(() => verifyReleaseManifest(extracted, verified, changed.policy), path).toThrow();
    }
  });

  test("rejects unresolved scenario templates, workload commands, workload IDs, and artifact IDs", () => {
    const reject = (overrides: Record<string, Uint8Array>, message: string) => { const changed = fixture(overrides); const verified = verifyGitHubReleaseEvidence(changed.evidence, changed.policy, changed.archive); const extracted = extractDeterministicReleaseBundle(changed.archive, changed.policy); expect(() => verifyReleaseManifest(extracted, verified, changed.policy)).toThrow(message); };
    reject({ "scenarios/C01.template.json": Buffer.from("substituted") }, "template digest");
    const extraMember = fixture({ "scenarios/extra.template.json": Buffer.from("extra") }); expect(() => extractDeterministicReleaseBundle(extraMember.archive, extraMember.policy)).toThrow("exactly match");
    const unknownWorkload = JSON.parse(CONTENT.scenario.toString()) as { scenarios: Array<Record<string, unknown>> }; unknownWorkload.scenarios[0]!.workloadId = "missing"; reject({ "chaos/scenarios.json": Buffer.from(JSON.stringify(unknownWorkload)) }, "unknown workload");
    const unknownArtifact = JSON.parse(CONTENT.workload.toString()) as { workloads: Array<Record<string, unknown>> }; unknownArtifact.workloads[0]!.artifactId = "missing"; reject({ "chaos/workload.json": Buffer.from(JSON.stringify(unknownArtifact)) }, "unknown released artifact");
    const extraWorkload = JSON.parse(CONTENT.workload.toString()) as { workloads: Array<Record<string, unknown>> }; extraWorkload.workloads.push({ id: "extra", artifactId: "fixture-model", commandSha256: sha256(CONTENT.workloadCommand) }); reject({ "chaos/workload.json": Buffer.from(JSON.stringify(extraWorkload)) }, "command digest");
  });

  test("rejects obsolete self-issued image authority", () => {
    expect(() => validateVersionedDocument({ schemaVersion: "chaos.provenance-context/v1", observedImageDigest: `sha256:${HASH}` })).toThrow("unknown schema version");
  });
});

describe("artifact compiler and campaign admission", () => {
  test("derives source-lock digest/head from exact validated bytes and rejects unjoined claims", () => {
    const directory = temporaryRoot(); const binary = join(directory, "fixture"); writeFileSync(binary, '#!/bin/sh\necho fixture-1\n'); chmodSync(binary, 0o755);
    const joinPolicy = { sourceRepository: "https://github.com/cortexkit/cortexkit-e2e", commandSha256: HASH, profile: "release", target: "x86_64-unknown-linux-gnu", compiler: "rustc 1.96.0", elfMachine: "x86-64" };
    const policy = runtimePolicy([{ id: "fixture", kind: "source-built-binary", runtimeRelativePath: "fixture", probe: { argv: ["--version"], timeoutMs: 2000 }, join: joinPolicy }]); const policyBytes = jsonBytes(policy); const lockBytes = jsonBytes(sourceLock(policyBytes, policy));
    const measurements = { schemaVersion: "chaos.artifact-measurements/v1", runtimeImagePolicySha256: sha256(policyBytes), recipeSha256: policy.recipeSha256, platform: "linux/amd64", artifacts: [{ id: "fixture", kind: "source-built-binary", stagingPath: binary, runtimeRelativePath: "fixture", mode: 0o755, join: { ...joinPolicy, probe: { argv: ["--version"], timeoutMs: 2000 } } }] };
    const manifest = compileArtifactManifest(measurements, policyBytes, lockBytes, directory); expect(manifest.sourceLockSha256).toBe(sha256(lockBytes)); expect(manifest.artifacts[0]).toMatchObject({ sourceHeadSha: HEAD }); expect(measureRuntimeArtifacts(manifest, directory)[0]?.probeOutput).toBe("fixture-1");
    const wrongLock = JSON.parse(new TextDecoder().decode(lockBytes)) as Record<string, unknown>; (wrongLock.repositories as Array<Record<string, unknown>>)[0]!.headSha = "d".repeat(40); expect(compileArtifactManifest(measurements, policyBytes, jsonBytes(wrongLock), directory).artifacts[0]).toMatchObject({ sourceHeadSha: "d".repeat(40) });
    const wrongTools = JSON.parse(new TextDecoder().decode(lockBytes)) as Record<string, unknown>; (wrongTools.toolchains as Record<string, unknown>).rustc = "other"; expect(() => compileArtifactManifest(measurements, policyBytes, jsonBytes(wrongTools), directory)).toThrow("toolchains");
    const missingRepository = JSON.parse(new TextDecoder().decode(lockBytes)) as Record<string, unknown>; missingRepository.repositories = [{ repository: "https://github.com/cortexkit/other", headSha: HEAD, treeSha: "c".repeat(40), clean: true }]; expect(() => compileArtifactManifest(measurements, policyBytes, jsonBytes(missingRepository), directory)).toThrow("coverage");
    const duplicateRepository = JSON.parse(new TextDecoder().decode(lockBytes)) as Record<string, unknown>; (duplicateRepository.repositories as unknown[]).push(structuredClone((duplicateRepository.repositories as unknown[])[0])); expect(() => compileArtifactManifest(measurements, policyBytes, jsonBytes(duplicateRepository), directory)).toThrow("duplicate repositories");
    const wrongRecipe = JSON.parse(new TextDecoder().decode(lockBytes)) as Record<string, unknown>; wrongRecipe.recipeSha256 = "f".repeat(64); expect(() => compileArtifactManifest(measurements, policyBytes, jsonBytes(wrongRecipe), directory)).toThrow("recipe");
    const duplicatePolicy = structuredClone(policy); duplicatePolicy.sourceRepositories.push(policy.sourceRepositories[0]!); expect(() => compileArtifactManifest(measurements, jsonBytes(duplicatePolicy), lockBytes, directory)).toThrow("duplicate");
    const claimed = structuredClone(measurements) as Record<string, unknown>; ((claimed.artifacts as Array<Record<string, unknown>>)[0]!.join as Record<string, unknown>).sourceHeadSha = HEAD; expect(() => compileArtifactManifest(claimed, policyBytes, lockBytes, directory)).toThrow();
  });

  test("compares every campaign admission join after real Ed25519 verification", () => {
    const item = fixture(); const verifiedGitHub = verifyGitHubReleaseEvidence(item.evidence, item.policy, item.archive); const extracted = extractDeterministicReleaseBundle(item.archive, item.policy); const released = verifyReleaseManifest(extracted, verifiedGitHub, item.policy); const githubEvidenceBytes = jsonBytes(item.evidence); const extractionIndexBytes = jsonBytes(extracted.index); const networks = minimalNetworkBytes();
    const key = signingKey(); const signerSpki = createPublicKey(key).export({ format: "der", type: "spki" }); const caSpki = Buffer.from("campaign-ca-spki");
    const bindings: CampaignAdmissionBindings = { expectedCampaignId: "campaign-1", githubEvidenceBytes, verifiedGitHubRelease: verifiedGitHub, extractionIndexBytes, extractedBundle: extracted, verifiedReleaseManifest: released, runtimePolicyBytes: item.policyBytes, valuesVariant: "deterministic", networkAllowlistBytes: networks.allowlist, networkForbiddenBytes: networks.forbidden, campaignCaSpkiDer: caSpki, admissionSignerKeyId: "admission-campaign-1", admissionSignerSpkiDer: signerSpki };
    const manifest = released.manifest; const payload = { schemaVersion: "chaos.campaign-provenance-payload/v1", campaignId: "campaign-1", githubReleaseEvidenceSha256: sha256(githubEvidenceBytes), archiveSha256: verifiedGitHub.archiveSha256, extractionIndexSha256: sha256(extractionIndexBytes), releaseManifestSha256: sha256(released.manifestBytes), runtimeImagePolicySha256: sha256(item.policyBytes), sourceLockSha256: sha256(released.sourceLockBytes), artifactManifestSha256: sha256(released.artifactManifestBytes), runtimeImageManifestDigest: (manifest.runtimeImage as Record<string, unknown>).manifestDigest, pauseImageManifestDigest: (manifest.pauseImage as Record<string, unknown>).manifestDigest, chartSha256: manifest.chartSha256, valuesSha256: (manifest.valuesVariants as Record<string, unknown>).deterministic, capabilitySha256: manifest.capabilitySha256, scenarioSha256: manifest.scenarioSha256, workloadSha256: manifest.workloadSha256, hostWitnessBundleSha256: manifest.hostWitnessBundleSha256, networkAllowlistSha256: sha256(networks.allowlist), networkForbiddenSha256: sha256(networks.forbidden), campaignCaSpkiSha256: sha256(caSpki), admissionSignerSpkiSha256: sha256(signerSpki) };
    const makeAdmission = (body: Record<string, unknown>) => { const payloadBytes = Buffer.from(JSON.stringify(body)); return { schemaVersion: "chaos.campaign-provenance-admission/v1", payloadBase64: payloadBytes.toString("base64"), payloadSha256: sha256(payloadBytes), admissionSignerKeyId: "admission-campaign-1", admissionSignerSpkiSha256: sha256(signerSpki), signatureBase64: sign(null, Buffer.concat([Buffer.from("cortexkit-chaos-campaign-provenance\0"), payloadBytes]), key).toString("base64") }; };
    expect(verifyCampaignProvenanceAdmission(makeAdmission(payload), bindings).campaignId).toBe("campaign-1");
    expect(() => verifyCampaignProvenanceAdmission(makeAdmission({ ...payload, campaignId: "campaign-2" }), bindings)).toThrow("expected campaign identity");
    for (const field of Object.keys(payload).filter((field) => field.endsWith("Sha256") || field.endsWith("Digest"))) { const changed = { ...payload, [field]: field.endsWith("Digest") ? `sha256:${"f".repeat(64)}` : "f".repeat(64) }; expect(() => verifyCampaignProvenanceAdmission(makeAdmission(changed), bindings), field).toThrow("binding mismatch"); }
  });
});
