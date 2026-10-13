import { afterEach, describe, expect, test } from "bun:test";
import { stringify as stringifyYaml } from "yaml";
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { chmodSync, linkSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { deflateRawSync } from "node:zlib";

import { runIsolatedJson } from "../helpers/isolated-process.js";
import { canonicalJson } from "../../src/chaos/durable.js";
import {
  assertArtifactMetadataStable,
  compileArtifactManifest,
  extractDeterministicReleaseBundle,
  inspectVerifiedGitHubRelease,
  inspectVerifiedReleaseManifest,
  MAX_ELF_PROGRAM_HEADER_BYTES,
  MAX_ELF_PROGRAM_HEADER_COUNT,
  measureRuntimeArtifacts,
  verifyCampaignProvenanceAdmission,
  retrieveVerifiedGitHubRelease,
  validateActiveCampaignMarkerBytes,
  verifyReleaseManifest,
  verifySandboxProbeResults,
  type ArtifactMetadataSnapshot,
  type CampaignAdmissionBindings,
  type GitHubReleaseEvidence,
  type RuntimeImagePolicy,
  type VerifiedActiveCampaignMarker,
} from "../../src/chaos/provenance.js";
import { loadVersionedFile, validateCapabilityManifest, validateReviewedSourcePins, validateVersionedDocument } from "../../src/chaos/schema.js";
import { compileNetworkContract } from "../../src/chaos/network-compiler.js";

const roots: string[] = [];
const provenanceModuleUrl = pathToFileURL(join(process.cwd(), "src/chaos/provenance.ts")).href;
const HEAD = "b".repeat(40);
const HASH = "a".repeat(64);
const WORKFLOW_BYTES = Buffer.from("name: chaos release\non: workflow_dispatch\n");
const SEED = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const SCENARIO_IDS = ["C01", "C02I", "C02T", "C03", "C04", "C05", "C06", "C07", "C08D", "C08C", "C09", "C10", "C11", "C12", "C12F", "C13", "C14", "C15N", "C15R", "C15O", "C16", "C17", "C18"];
const BROCA_BYTES = readFileSync("chaos/broca-provenance.yaml");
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
function linuxAmd64Elf(): Buffer {
  const elf = Buffer.alloc(120);
  elf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0, 0], 0);
  elf.writeUInt16LE(2, 16); elf.writeUInt16LE(0x3e, 18); elf.writeUInt32LE(1, 20);
  elf.writeBigUInt64LE(64n, 32); elf.writeUInt16LE(64, 52); elf.writeUInt16LE(56, 54); elf.writeUInt16LE(1, 56);
  elf.writeUInt32LE(1, 64); elf.writeUInt32LE(5, 68); elf.writeBigUInt64LE(0n, 72);
  elf.writeBigUInt64LE(0x400000n, 80); elf.writeBigUInt64LE(120n, 96); elf.writeBigUInt64LE(120n, 104); elf.writeBigUInt64LE(4096n, 112);
  return elf;
}
function signingKey() { return createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(SEED, "hex")]), format: "der", type: "pkcs8" }); }

const BROCA_OUTPUTS = { "ck-broca": "ck-broca 0.3.0", "broca-run": "broca-run 0.3.0", "broca-session": "broca-session 0.3.0" } as const;
const SOURCE_BUILT_OUTPUTS = { ...BROCA_OUTPUTS, "ck-mc": "ck-mc 0.1.0" } as const;
const SOURCE_BUILT_REPOSITORIES = {
  "ck-broca": "https://github.com/cortexkit/broca",
  "broca-run": "https://github.com/cortexkit/broca",
  "broca-session": "https://github.com/cortexkit/broca",
  "ck-mc": "https://github.com/cortexkit/magic-context",
} as const satisfies Record<keyof typeof SOURCE_BUILT_OUTPUTS, string>;

function sourceBuiltPolicyArtifacts(): RuntimeImagePolicy["runtimeArtifacts"] {
  return Object.entries(SOURCE_BUILT_OUTPUTS).map(([id, expectedOutput], index) => {
    const sourceRepository = SOURCE_BUILT_REPOSITORIES[id as keyof typeof SOURCE_BUILT_REPOSITORIES];
    const source = SOURCE_PROVENANCE.repositories.find((pin) => pin.repository === sourceRepository);
    if (source === undefined) throw new Error(`missing source pin for ${id}`);
    return {
      id,
      kind: "source-built-binary",
      runtimeRelativePath: `bin/${id}`,
      maxBytes: 16 * 1024 * 1024,
      probe: { argv: ["--version"], timeoutMs: 2000, expectedOutput },
      join: { sourceRepository, sourceHeadSha: source.headSha, commandSha256: String(index + 3).repeat(64), profile: "release", target: "x86_64-unknown-linux-gnu", compiler: "rustc 1.96.0", elfMachine: "x86-64" },
    };
  });
}

function runtimePolicy(runtimeArtifacts: RuntimeImagePolicy["runtimeArtifacts"] = [...sourceBuiltPolicyArtifacts(), {
  id: "fixture-model", kind: "model", runtimeRelativePath: "models/fixture.onnx", maxBytes: 1024 * 1024, probe: null,
  join: { originUrl: "https://models.example/fixture.onnx", originSha256: sha256(CONTENT.model), format: "onnx" },
}]): RuntimeImagePolicy {
  return {
    schemaVersion: "chaos.runtime-image-policy/v1",
    release: { repository: "cortexkit/cortexkit-e2e", workflowPath: ".github/workflows/chaos-image-release.yml", workflowBlobSha256: sha256(WORKFLOW_BYTES), environment: "chaos-release", artifactName: "chaos-release-bundle", allowedHeadRefs: ["refs/heads/full-chaos-suite"] },
    platform: "linux/amd64", recipeSha256: "2".repeat(64), sourceRepositories: [{ kind: "harness-self", repository: "https://github.com/cortexkit/cortexkit-e2e" }, ...SOURCE_PROVENANCE.repositories.map((source) => ({ kind: "dependency" as const, ...source }))], toolchains: { bun: "1.3.14", rustc: "1.96.0" }, runtimeArtifacts,
    archiveMembers: { runtimePolicy: "chaos/runtime-image.v1.json", releaseManifest: "release-manifest.json", sourceLock: "opt/source-lock.json", checkoutProvenance: "opt/checkout-record.json", brocaProvenance: "opt/broca-provenance.yaml", artifacts: "opt/artifacts.json", chart: "chart.tgz", valuesVariants: { deterministic: "values/deterministic.yaml" }, valuesDescriptors: { deterministic: "values/deterministic.descriptor.json" }, capability: "chaos/capabilities.yaml", scenario: "chaos/scenarios.json", scenarioTemplates: Object.fromEntries(SCENARIO_IDS.map((id) => [id, `scenarios/${id}.template.json`])), workload: "chaos/workload.json", workloadCommands: { "fixture-workload": "workloads/fixture-workload.command" }, hostWitnessBundle: "host-witness/bundle.tar" },
    archiveMediaTypes: ["application/zip", "application/octet-stream"],
    archiveLimits: { maxArchiveBytes: 1024 * 1024, maxEntries: 100, maxExpandedBytes: 1024 * 1024, maxCompressionRatio: 20 },
    contentDigests: { chartSha256: sha256(CONTENT.chart), brocaProvenanceSha256: sha256(BROCA_BYTES), valuesVariants: { deterministic: sha256(CONTENT.values) }, valuesDescriptors: { deterministic: sha256(CONTENT.valuesDescriptor) }, capabilitySha256: sha256(CONTENT.capability), scenarioSha256: sha256(CONTENT.scenario), workloadSha256: sha256(CONTENT.workload), hostWitnessBundleSha256: sha256(CONTENT.hostWitness) },
  };
}

const SOURCE_PROVENANCE = validateReviewedSourcePins(JSON.parse(readFileSync("chaos/reviewed-source-pins.json", "utf8")));
function sourceLock(policyBytes: Uint8Array, policy: RuntimeImagePolicy, checkoutBytes: Uint8Array): Record<string, unknown> {
  return { schemaVersion: "chaos.source-lock/v1", runtimeImagePolicySha256: sha256(policyBytes), recipeSha256: policy.recipeSha256, checkoutRecordSha256: sha256(checkoutBytes), sourceProvenance: structuredClone(SOURCE_PROVENANCE), repositories: policy.sourceRepositories.map((source) => ({ repository: source.repository, headSha: source.kind === "harness-self" ? HEAD : source.headSha, treeSha: source.kind === "harness-self" ? "c".repeat(40) : "d".repeat(40), ...(source.kind === "dependency" && source.tag !== undefined ? { tag: source.tag, tagCommitSha: source.headSha } : {}), clean: true })), toolchains: policy.toolchains };
}

function artifactManifest(policyBytes: Uint8Array, policy: RuntimeImagePolicy, sourceLockBytes: Uint8Array): Record<string, unknown> {
  const artifacts = policy.runtimeArtifacts.map((declared, index) => {
    if (declared.kind === "model") return { id: declared.id, kind: declared.kind, runtimeRelativePath: declared.runtimeRelativePath, sha256: sha256(CONTENT.model), size: CONTENT.model.byteLength, mode: 0o444, ...declared.join };
    const digest = String(index + 3).repeat(64);
    return { id: declared.id, kind: declared.kind, runtimeRelativePath: declared.runtimeRelativePath, sha256: digest, size: 100 + index, mode: 0o755, ...declared.join, sourceHeadSha: declared.join.sourceHeadSha, probe: { argv: ["--version"], timeoutMs: declared.probe!.timeoutMs, measuredOutput: declared.probe!.expectedOutput } };
  }).sort((left, right) => left.id.localeCompare(right.id));
  return { schemaVersion: "chaos.artifact-manifest/v1", runtimeImagePolicySha256: sha256(policyBytes), sourceLockSha256: sha256(sourceLockBytes), recipeSha256: policy.recipeSha256, platform: "linux/amd64", releaseBuildInputs: Object.fromEntries(Object.keys(BROCA_OUTPUTS).map((id) => [`${id}.sha256`, { artifactId: id, sha256: (artifacts.find((artifact) => artifact.id === id) as Record<string, unknown>).sha256 }])), artifacts };
}

const CRC_TABLE = Array.from({ length: 256 }, (_, index) => { let value = index; for (let bit = 0; bit < 8; bit += 1) value = (value & 1) === 1 ? 0xedb88320 ^ (value >>> 1) : value >>> 1; return value >>> 0; });
function crc32(bytes: Uint8Array): number { let value = 0xffffffff; for (const byte of bytes) value = CRC_TABLE[(value ^ byte) & 0xff]! ^ (value >>> 8); return (value ^ 0xffffffff) >>> 0; }
function u16(value: number): Buffer { const bytes = Buffer.alloc(2); bytes.writeUInt16LE(value); return bytes; }
function u32(value: number): Buffer { const bytes = Buffer.alloc(4); bytes.writeUInt32LE(value >>> 0); return bytes; }
interface ZipMember { name: string; bytes: Uint8Array; flags?: number; method?: number; externalAttributes?: number; declaredSize?: number }
function storedZip(members: ZipMember[], trailing = Buffer.alloc(0)): Buffer {
  const locals: Buffer[] = []; const central: Buffer[] = []; let localOffset = 0;
  for (const member of members) {
    const name = Buffer.from(member.name); const content = Buffer.from(member.bytes); const flags = member.flags ?? 0; const method = member.method ?? 0; const compressed = method === 8 ? deflateRawSync(content) : content; const crc = crc32(content); const size = member.declaredSize ?? content.byteLength;
    const local = Buffer.concat([u32(0x04034b50), u16(20), u16(flags), u16(method), u16(0), u16(0), u32(crc), u32(compressed.byteLength), u32(size), u16(name.byteLength), u16(0), name, compressed]);
    locals.push(local); central.push(Buffer.concat([u32(0x02014b50), u16(0x0314), u16(20), u16(flags), u16(method), u16(0), u16(0), u32(crc), u32(compressed.byteLength), u32(size), u16(name.byteLength), u16(0), u16(0), u16(0), u16(0), u32(member.externalAttributes ?? (0x8000 << 16)), u32(localOffset), name])); localOffset += local.byteLength;
  }
  const centralBytes = Buffer.concat(central); const eocd = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(members.length), u16(members.length), u32(centralBytes.byteLength), u32(localOffset), u16(0)]);
  return Buffer.concat([...locals, centralBytes, eocd, trailing]);
}

function retainedResponse(url: string, value: unknown): GitHubReleaseEvidence["apiResponses"]["run"] { const bytes = Buffer.from(JSON.stringify(value)); return { method: "GET", url, status: 200, requestHeaders: { accept: "application/vnd.github+json", "x-github-api-version": "2022-11-28" }, responseHeaders: { "content-type": "application/vnd.github+json", "x-github-api-version-selected": "2022-11-28", etag: `\"${sha256(bytes)}\"` }, bodyBase64: bytes.toString("base64"), bodySha256: sha256(bytes) }; }
function replaceResponseBody(response: GitHubReleaseEvidence["apiResponses"]["run"], value: unknown): void { const bytes = Buffer.from(JSON.stringify(value)); response.bodyBase64 = bytes.toString("base64"); response.bodySha256 = sha256(bytes); }
function evidence(archive: Uint8Array, policy: RuntimeImagePolicy): GitHubReleaseEvidence {
  const digest = sha256(archive); const api = `https://api.github.com/repos/${policy.release.repository}`; const branch = policy.release.allowedHeadRefs[0]!.replace("refs/heads/", "");
  return {
    schemaVersion: "chaos.github-release-evidence/v1", repository: policy.release.repository, workflowPath: policy.release.workflowPath, workflowBlobSha256: policy.release.workflowBlobSha256,
    event: "workflow_dispatch", runId: 42, runAttempt: 1, headSha: HEAD, headRef: policy.release.allowedHeadRefs[0]!, conclusion: "success",
    environmentApproval: { environment: "chaos-release", approved: true, reviewerLogin: "reviewer", reviewerType: "User" }, deploymentId: 77,
    artifact: { id: 99, name: policy.release.artifactName, runId: 42, expired: false, apiDigest: `sha256:${digest}` }, downloadedArchiveSha256: digest, archiveDownload: { apiEndpoint: `${api}/actions/artifacts/99/zip`, redirectStatus: 302, redirectOrigin: "https://blob.example", locationHeaderSha256: sha256(Buffer.from("https://blob.example/archive.zip?sig=secret")), blobStatus: 200, blobContentType: "application/zip", responseSha256: digest, size: archive.byteLength },
    apiResponses: {
      run: retainedResponse(`${api}/actions/runs/42`, { id: 42, run_attempt: 1, event: "workflow_dispatch", head_sha: HEAD, head_branch: branch, head_repository: { full_name: policy.release.repository }, path: policy.release.workflowPath, conclusion: "success" }),
      attempt: retainedResponse(`${api}/actions/runs/42/attempts/1`, { id: 42, run_attempt: 1, event: "workflow_dispatch", head_sha: HEAD, head_branch: branch, head_repository: { full_name: policy.release.repository }, path: policy.release.workflowPath, conclusion: "success" }),
      workflowBlob: retainedResponse(`${api}/contents/${policy.release.workflowPath}?ref=${HEAD}`, { type: "file", encoding: "base64", content: WORKFLOW_BYTES.toString("base64"), path: policy.release.workflowPath, sha: "git-blob-sha" }),
      deployment: retainedResponse(`${api}/deployments/77`, { id: 77, ref: branch, sha: HEAD, environment: "chaos-release", performed_via_github_app: { slug: "github-actions" }, payload: {} }),
      deploymentStatus: retainedResponse(`${api}/deployments/77/statuses?per_page=100`, [{ id: 701, state: "success", environment: "chaos-release", deployment_url: `${api}/deployments/77` }]),
      approval: retainedResponse(`${api}/actions/runs/42/approvals`, [{ environments: [{ id: 9, name: "chaos-release" }], state: "approved", user: { login: "reviewer", type: "User" }, comment: "approved" }]),
      artifact: retainedResponse(`${api}/actions/artifacts/99`, { id: 99, name: policy.release.artifactName, expired: false, digest: `sha256:${digest}`, workflow_run: { id: 42, head_sha: HEAD, head_branch: branch } }),
    },
  };
}

async function retrieve(item: Fixture, retained = item.evidence, options: { redirectStatus?: number; location?: string | null; blobBytes?: Uint8Array; blobContentLength?: string; blobContentType?: string | null; leakAuthorization?: boolean } = {}): Promise<Awaited<ReturnType<typeof retrieveVerifiedGitHubRelease>>> {
  const prior = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input); if (url.endsWith("/actions/artifacts/99/zip")) { if (!new Headers(init?.headers).has("authorization")) throw new Error("archive endpoint lacks authentication"); return new Response(null, { status: options.redirectStatus ?? 302, headers: options.location === null ? {} : { location: options.location ?? "https://blob.example/archive" } }); } if (url === (options.location ?? "https://blob.example/archive")) { if (!options.leakAuthorization && new Headers(init?.headers).has("authorization")) throw new Error("authorization leaked across artifact redirect"); const headers: Record<string, string> = {}; if (options.blobContentType !== null) headers["content-type"] = options.blobContentType ?? "application/zip"; if (options.blobContentLength !== undefined) headers["content-length"] = options.blobContentLength; return new Response(options.blobBytes ?? item.archive, { status: 200, headers }); } const exchange = Object.values(retained.apiResponses).find((candidate) => candidate.url === url); if (exchange === undefined) return new Response("not found", { status: 404 });
    return new Response(Buffer.from(exchange.bodyBase64, "base64"), { status: exchange.status, headers: { "content-type": exchange.responseHeaders["content-type"], "x-github-api-version-selected": exchange.responseHeaders["x-github-api-version-selected"], etag: exchange.responseHeaders.etag, ...(exchange.responseHeaders.link === undefined ? {} : { link: exchange.responseHeaders.link }) } });
  }) as typeof fetch;
  try { return await retrieveVerifiedGitHubRelease(item.policy, { runId: 42, artifactId: 99, deploymentId: 77, token: "fixture-token" }); } finally { globalThis.fetch = prior; }
}

interface Fixture { policy: RuntimeImagePolicy; policyBytes: Buffer; checkoutBytes: Buffer; sourceLockBytes: Buffer; artifactBytes: Buffer; manifestBytes: Buffer; archive: Buffer; evidence: GitHubReleaseEvidence }
function fixture(memberOverrides: Record<string, Uint8Array> = {}, mutateCheckout?: (rows: Array<Record<string, unknown>>) => void): Fixture {
  const policy = runtimePolicy(); const policyBytes = jsonBytes(policy); const checkoutRecord = { schemaVersion: "chaos.checkout-record/v1", checkouts: policy.sourceRepositories.map((source, index) => ({ sourceRepository: source.repository, expectedGitSha: source.kind === "harness-self" ? HEAD : source.headSha, observedGitSha: source.kind === "harness-self" ? HEAD : source.headSha, originUrl: source.repository, headTreeSha: source.kind === "harness-self" ? "c".repeat(40) : "d".repeat(40), detachedHead: true, cleanTrackedAndUntracked: true, recursiveSubmodulesClean: true, checkoutPath: `/tmp/source-${index}`, ...(source.kind === "dependency" && source.tag !== undefined ? { declaredTag: source.tag, observedTagCommitSha: source.headSha } : {}) })) }; mutateCheckout?.(checkoutRecord.checkouts); const checkoutBytes = jsonBytes(checkoutRecord); const sourceLockBytes = jsonBytes(sourceLock(policyBytes, policy, checkoutBytes)); const artifactBytes = jsonBytes(artifactManifest(policyBytes, policy, sourceLockBytes));
  const manifest = { schemaVersion: "chaos.release-manifest/v1", runtimeImagePolicySha256: sha256(policyBytes), runtimeImage: { repository: "ghcr.io/cortexkit/runtime", platform: "linux/amd64", manifestDigest: `sha256:${"9".repeat(64)}`, configDigest: `sha256:${"a".repeat(64)}`, layerDigests: [`sha256:${"b".repeat(64)}`] }, pauseImage: { repository: "registry.k8s.io/pause", platform: "linux/amd64", manifestDigest: `sha256:${"c".repeat(64)}`, configDigest: `sha256:${"d".repeat(64)}`, layerDigests: [`sha256:${"e".repeat(64)}`] }, sourceLockSha256: sha256(sourceLockBytes), checkoutRecordSha256: sha256(checkoutBytes), brocaProvenanceSha256: sha256(BROCA_BYTES), artifactsSha256: sha256(artifactBytes), chartSha256: policy.contentDigests.chartSha256, valuesVariants: policy.contentDigests.valuesVariants, valuesDescriptors: policy.contentDigests.valuesDescriptors, capabilitySha256: policy.contentDigests.capabilitySha256, scenarioSha256: policy.contentDigests.scenarioSha256, workloadSha256: policy.contentDigests.workloadSha256, hostWitnessBundleSha256: policy.contentDigests.hostWitnessBundleSha256, producer: { repository: policy.release.repository, workflowPath: policy.release.workflowPath, workflowBlobSha256: policy.release.workflowBlobSha256, headSha: HEAD, headRef: policy.release.allowedHeadRefs[0], runId: 42, runAttempt: 1 } };
  const manifestBytes = jsonBytes(manifest); const members: Record<string, Uint8Array> = { [policy.archiveMembers.runtimePolicy]: policyBytes, [policy.archiveMembers.releaseManifest]: manifestBytes, [policy.archiveMembers.sourceLock]: sourceLockBytes, [policy.archiveMembers.checkoutProvenance]: checkoutBytes, [policy.archiveMembers.brocaProvenance]: BROCA_BYTES, [policy.archiveMembers.artifacts]: artifactBytes, [policy.archiveMembers.chart]: CONTENT.chart, [policy.archiveMembers.valuesVariants.deterministic!]: CONTENT.values, [policy.archiveMembers.valuesDescriptors.deterministic!]: CONTENT.valuesDescriptor, [policy.archiveMembers.capability]: CONTENT.capability, [policy.archiveMembers.scenario]: CONTENT.scenario, ...Object.fromEntries(Object.entries(policy.archiveMembers.scenarioTemplates).map(([id, path]) => [path, CONTENT.scenarioTemplates[id]!])), [policy.archiveMembers.workload]: CONTENT.workload, [policy.archiveMembers.workloadCommands["fixture-workload"]!]: CONTENT.workloadCommand, [policy.archiveMembers.hostWitnessBundle]: CONTENT.hostWitness, ...memberOverrides };
  const archive = storedZip(Object.entries(members).map(([name, bytes]) => ({ name, bytes }))); return { policy, policyBytes, checkoutBytes, sourceLockBytes, artifactBytes, manifestBytes, archive, evidence: evidence(archive, policy) };
}

interface BinaryCompilerFixture {
  root: string;
  policy: RuntimeImagePolicy;
  policyBytes: Buffer;
  sourceLockBytes: Buffer;
  measurements: Record<string, unknown>;
  probeResults: { schemaVersion: string; results: Array<{ id: string; sha256: string; argv: ["--version"]; output: string }> };
}

function binaryCompilerFixture(): BinaryCompilerFixture {
  const root = temporaryRoot();
  mkdirSync(join(root, "bin"), { recursive: true });
  const elf = linuxAmd64Elf();
  const runtimeArtifacts = sourceBuiltPolicyArtifacts().filter((artifact) => artifact.id in BROCA_OUTPUTS);
  for (const artifact of runtimeArtifacts) {
    writeFileSync(join(root, artifact.runtimeRelativePath), elf);
    chmodSync(join(root, artifact.runtimeRelativePath), 0o755);
  }
  const policy = runtimePolicy(runtimeArtifacts);
  const policyBytes = jsonBytes(policy);
  const sourceLockBytes = jsonBytes(sourceLock(policyBytes, policy, Buffer.from("checkout-record")));
  const measurements = {
    schemaVersion: "chaos.artifact-measurements/v1",
    runtimeImagePolicySha256: sha256(policyBytes),
    recipeSha256: policy.recipeSha256,
    platform: policy.platform,
    artifacts: runtimeArtifacts.map((artifact) => ({
      id: artifact.id,
      kind: artifact.kind,
      stagingPath: artifact.runtimeRelativePath,
      runtimeRelativePath: artifact.runtimeRelativePath,
      mode: 0o755,
      join: { ...artifact.join, probe: { argv: ["--version"], timeoutMs: artifact.probe!.timeoutMs } },
    })),
  };
  const probeResults = {
    schemaVersion: "chaos.sandbox-probe-results/v1",
    results: runtimeArtifacts.map((artifact) => ({ id: artifact.id, sha256: sha256(elf), argv: ["--version"] as ["--version"], output: artifact.probe!.expectedOutput })),
  };
  return { root, policy, policyBytes, sourceLockBytes, measurements, probeResults };
}

function minimalNetworkBytes(): { input: Buffer; allowlist: Buffer; forbidden: Buffer } {
  const role = (name: string, octet: number) => ({ podUid: `${name}-uid`, podIp: `10.42.0.${octet}`, cgroupId: `${name}-cgroup`, selectorSha256: sha256(Buffer.from(name)) });
  const roles = { controller: role("controller", 2), effectExecutor: role("executor", 3), chaosAimock: role("aimock", 4), stackA: role("stack-a", 5), stackB: role("stack-b", 6), denyOnlyPreflight: role("preflight", 7) };
  const service = (name: string, port: number, target: typeof roles.controller) => ({ name, uid: `${name}-uid`, clusterIp: `10.43.0.${port % 250}`, headless: false, selectorSha256: target.selectorSha256, endpointSliceUid: `${name}-slice`, endpointIps: [target.podIp], targetPodUids: [target.podUid], port });
  const input = { schemaVersion: "chaos.network-compiler-input/v1", scenarioId: "C01", securityProfile: "process-deterministic", networkClass: "aimock-only", namespace: { name: "chaos", uid: "namespace", defaultDenyIngressPolicyUid: "deny-in", defaultDenyEgressPolicyUid: "deny-out" }, installation: { denyOnlyPreflightProven: true, order: ["namespace", "default-denies", "services", "role-policies", "clusterips-bound", "host-firewall", "harness-pods"], controllerFirewallGeneration: 2 }, roles, runner: { hostPrefix: "192.0.2.1/32", cgroupId: "runner-cgroup", spkiSha256: HASH }, hostWitness: { hostPrefix: "192.0.2.2/32", cgroupId: "witness-cgroup", spkiSha256: "b".repeat(64) }, apiServer: { hostPrefix: "192.0.2.3/32", port: 6443 }, dns: { namespaceUid: "kube-system", serviceUid: "dns-service", clusterIp: "10.43.0.10", endpointSliceUid: "dns-slice", endpointIps: ["10.42.0.10"], selectorSha256: "c".repeat(64) }, services: { controller: service("chaos-controller-control", 7443, roles.controller), effectExecutor: service("effect-executor", 7444, roles.effectExecutor), aimockControl: service("chaos-aimock-control", 7445, roles.chaosAimock), aimockData: service("chaos-aimock-data", 8080, roles.chaosAimock) }, providerEndpoints: [], wrongCandidates: { pod: role("wrong", 99), host: { hostPrefix: "198.51.100.1/32", cgroupId: "wrong-host", spkiSha256: "d".repeat(64) }, service: { uid: "wrong-service", clusterIp: "10.43.99.1" }, endpointSlice: { uid: "wrong-slice", endpointIps: ["10.42.99.2"] }, selectorSha256: "e".repeat(64), cgroupId: "wrong-cgroup", staleFirewallGeneration: 1 }, firewall: { nodeOriginBaselineRuleId: "base", runnerExceptionsRuleId: "runner", hostWitnessIngressRuleId: "witness", identityMatch: "cgroup-v2" } };
  const capabilities = validateCapabilityManifest(loadVersionedFile("chaos/capabilities.yaml"));
  const compiled = compileNetworkContract(input, capabilities);
  return { input: jsonBytes(input), allowlist: jsonBytes(compiled.allowlist), forbidden: jsonBytes(compiled.forbidden) };
}

afterEach(() => { for (const path of roots.splice(0)) rmSync(path, { recursive: true, force: true }); });

describe("acyclic release authority", () => {
  test("consumer accepts the exact Broca alias at the reviewed SHA", async () => {
    const item = fixture({}, (rows) => {
      rows.find((row) => row.sourceRepository === "https://github.com/cortexkit/broca")!.originUrl = "https://github.com/cortexkit/broca-private";
    });
    const verified = await retrieve(item);
    expect(() => verifyReleaseManifest(verified, item.policy)).not.toThrow();
  });

  test("consumer refuses an alias origin whose sourceRepository is not the aliased pin", async () => {
    const item = fixture({}, (rows) => {
      rows.find((row) => row.sourceRepository === "https://github.com/cortexkit/synapse")!.originUrl = "https://github.com/cortexkit/broca-private";
    });
    const verified = await retrieve(item);
    expect(() => verifyReleaseManifest(verified, item.policy)).toThrow("checkout https://github.com/cortexkit/synapse lacks exact clean detached origin authority");
  });

  test("consumer refuses an origin not in the alias table", async () => {
    const item = fixture({}, (rows) => {
      rows.find((row) => row.sourceRepository === "https://github.com/cortexkit/broca")!.originUrl = "https://github.com/cortexkit/unlisted";
    });
    const verified = await retrieve(item);
    expect(() => verifyReleaseManifest(verified, item.policy)).toThrow("checkout https://github.com/cortexkit/broca lacks exact clean detached origin authority");
  });

  test("joins retained API bytes, exact archive, every fixed member, and release manifest", async () => {
    const item = fixture(); const verifiedGitHub = await retrieve(item); const extracted = extractDeterministicReleaseBundle(item.archive, item.policy); const released = verifyReleaseManifest(verifiedGitHub, item.policy); const inspection = inspectVerifiedReleaseManifest(released);
    expect(inspection.memberSha256[item.policy.archiveMembers.hostWitnessBundle]).toBe(sha256(CONTENT.hostWitness));
    expect(inspection.manifest.schemaVersion).toBe("chaos.release-manifest/v1");
    (inspection.manifest.runtimeImage as Record<string, unknown>).manifestDigest = "sha256:mutated"; inspection.manifestBytes[0] = 0; expect((inspectVerifiedReleaseManifest(released).manifest.runtimeImage as Record<string, unknown>).manifestDigest).not.toBe("sha256:mutated");
    const githubInspection = inspectVerifiedGitHubRelease(verifiedGitHub); githubInspection.evidence.headSha = "f".repeat(40); expect(inspectVerifiedGitHubRelease(verifiedGitHub).evidence.headSha).toBe(HEAD);
    const firstPath = extracted.index.entries[0]!.path; extracted.archiveBytes[0] = 0; extracted.members.get(firstPath)![0] = 0;
    expect(extracted.archiveBytes[0]).toBe(item.archive[0]!); expect(extracted.members.get(firstPath)![0]).not.toBe(0);
    expect(() => { (extracted.members as Map<string, Uint8Array>).set("added", Buffer.from("added")); }).toThrow();
    expect(() => { extracted.index.entries[0]!.path = "mutated"; }).toThrow();
  });

  test("bounds authenticated archive streaming and redirect handling", async () => {
    const item = fixture(); await expect(retrieve(item, item.evidence, { location: null })).rejects.toThrow("lacks signed blob location");
    await expect(retrieve(item, item.evidence, { location: "https://api.github.com/blob" })).rejects.toThrow("distinct HTTPS blob origin");
    await expect(retrieve(item, item.evidence, { blobContentLength: String(item.policy.archiveLimits.maxArchiveBytes + 1) })).rejects.toThrow("declared length");
    await expect(retrieve(item, item.evidence, { blobBytes: Buffer.alloc(item.policy.archiveLimits.maxArchiveBytes + 1) })).rejects.toThrow("stream exceeds");
    await expect(retrieve(item, item.evidence, { blobContentType: null })).rejects.toThrow("lacks Content-Type");
    await expect(retrieve(item, item.evidence, { blobContentType: "text/plain" })).rejects.toThrow("not reviewed");
    await expect(retrieve(item, item.evidence, { blobContentType: "Application/Zip; charset=binary" })).resolves.toBeDefined();
    const changed = Buffer.from(item.archive); changed[0] = changed[0]! ^ 1; await expect(retrieve(item, item.evidence, { blobBytes: changed })).rejects.toThrow("digest");
  });

  test("rejects wrong run/attempt/approval/deployment/status/artifact retained REST responses", async () => {
    const item = fixture(); const branch = "full-chaos-suite";
    const mutations: Array<(changed: GitHubReleaseEvidence) => void> = [
      (changed) => replaceResponseBody(changed.apiResponses.run, { id: 42, run_attempt: 2, event: "workflow_dispatch", head_sha: HEAD, head_branch: branch, head_repository: { full_name: changed.repository }, path: changed.workflowPath, conclusion: "success" }),
      (changed) => replaceResponseBody(changed.apiResponses.attempt, { id: 42, run_attempt: 2, event: "workflow_dispatch", head_sha: HEAD, head_branch: branch, head_repository: { full_name: changed.repository }, path: changed.workflowPath, conclusion: "success" }),
      (changed) => replaceResponseBody(changed.apiResponses.attempt, { id: 42, run_attempt: 1, event: "workflow_dispatch", head_sha: "f".repeat(40), head_branch: branch, head_repository: { full_name: changed.repository }, path: changed.workflowPath, conclusion: "success" }),
      (changed) => replaceResponseBody(changed.apiResponses.approval, [{ environments: [{ name: "chaos-release" }], state: "approved", user: { login: "bot", type: "Bot" } }]),
      (changed) => replaceResponseBody(changed.apiResponses.deployment, { id: 77, ref: branch, sha: "f".repeat(40), environment: "chaos-release", performed_via_github_app: { slug: "other" }, payload: {} }),
      (changed) => { changed.apiResponses.deploymentStatus.responseHeaders.link = '<next>; rel="next"'; },
      (changed) => replaceResponseBody(changed.apiResponses.artifact, { id: 99, name: changed.artifact.name, expired: false, digest: changed.artifact.apiDigest, workflow_run: { id: 999, head_sha: HEAD, head_branch: branch } }),
    ];
    for (const mutate of mutations) { const changed = structuredClone(item.evidence); mutate(changed); await expect(retrieve(item, changed)).rejects.toThrow(); }
    const rerun = structuredClone(item.evidence); replaceResponseBody(rerun.apiResponses.run, { id: 42, run_attempt: 2, event: "workflow_dispatch", head_sha: HEAD, head_branch: branch, head_repository: { full_name: rerun.repository }, path: rerun.workflowPath, conclusion: "success" });
    await expect(retrieve(item, rerun)).rejects.toThrow("has been rerun");
  });

  test("rejects archive limits, flags, ambiguity, unsafe members, and every fixed-member substitution", async () => {
    const item = fixture(); const manifest = item.manifestBytes; const nonzeroDisk = storedZip([{ name: "release-manifest.json", bytes: manifest }]); nonzeroDisk.writeUInt16LE(1, nonzeroDisk.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02])) + 34);
    const malformed = [
      nonzeroDisk,
      storedZip([{ name: "release-manifest.json", bytes: manifest, flags: 0x800 }]),
      storedZip([{ name: "release-manifest.json", bytes: manifest }, { name: "RELEASE-MANIFEST.JSON", bytes: manifest }]),
      storedZip([{ name: "../release-manifest.json", bytes: manifest }]),
      storedZip([{ name: "release-manifest.json", bytes: manifest, externalAttributes: (0xa000 << 16) >>> 0 }]),
      storedZip([{ name: "release-manifest.json", bytes: manifest, method: 12 }]),
      storedZip([{ name: "release-manifest.json", bytes: Buffer.alloc(item.policy.archiveLimits.maxExpandedBytes + 1, 0x41), method: 8, declaredSize: 16 }]),
      storedZip([{ name: "release-manifest.json", bytes: manifest }], Buffer.from("trailing")),
    ];
    for (const archive of malformed) expect(() => extractDeterministicReleaseBundle(archive, item.policy)).toThrow();
    for (const path of [item.policy.archiveMembers.chart, ...Object.values(item.policy.archiveMembers.valuesVariants), ...Object.values(item.policy.archiveMembers.valuesDescriptors), item.policy.archiveMembers.capability, item.policy.archiveMembers.scenario, ...Object.values(item.policy.archiveMembers.scenarioTemplates), item.policy.archiveMembers.workload, ...Object.values(item.policy.archiveMembers.workloadCommands), item.policy.archiveMembers.hostWitnessBundle]) {
      const changed = fixture({ [path]: Buffer.from("substitution") }); const verified = await retrieve(changed); const extracted = extractDeterministicReleaseBundle(changed.archive, changed.policy); expect(() => verifyReleaseManifest(verified, changed.policy), path).toThrow();
    }
  }, 30_000);

  test("rejects unresolved scenario templates, workload commands, workload IDs, and artifact IDs", async () => {
    const reject = async (overrides: Record<string, Uint8Array>, message: string) => { const changed = fixture(overrides); const verified = await retrieve(changed); const extracted = extractDeterministicReleaseBundle(changed.archive, changed.policy); expect(() => verifyReleaseManifest(verified, changed.policy)).toThrow(message); };
    await reject({ "scenarios/C01.template.json": Buffer.from("substituted") }, "template digest");
    const extraMember = fixture({ "scenarios/extra.template.json": Buffer.from("extra") }); expect(() => extractDeterministicReleaseBundle(extraMember.archive, extraMember.policy)).toThrow("exactly match");
    const unknownWorkload = JSON.parse(CONTENT.scenario.toString()) as { scenarios: Array<Record<string, unknown>> }; unknownWorkload.scenarios[0]!.workloadId = "missing"; await reject({ "chaos/scenarios.json": Buffer.from(JSON.stringify(unknownWorkload)) }, "unknown workload");
    const unknownArtifact = JSON.parse(CONTENT.workload.toString()) as { workloads: Array<Record<string, unknown>> }; unknownArtifact.workloads[0]!.artifactId = "missing"; await reject({ "chaos/workload.json": Buffer.from(JSON.stringify(unknownArtifact)) }, "unknown released artifact");
    const extraWorkload = JSON.parse(CONTENT.workload.toString()) as { workloads: Array<Record<string, unknown>> }; extraWorkload.workloads.push({ id: "extra", artifactId: "fixture-model", commandSha256: sha256(CONTENT.workloadCommand) }); await reject({ "chaos/workload.json": Buffer.from(JSON.stringify(extraWorkload)) }, "exactly match workload command policy keys");
    const duplicateScenario = JSON.parse(CONTENT.scenario.toString()) as { scenarios: Array<Record<string, unknown>> }; duplicateScenario.scenarios.at(-1)!.id = "C01"; await reject({ "chaos/scenarios.json": jsonBytes(duplicateScenario) }, "exact approved 23 rows");
    const substitutedScenario = JSON.parse(CONTENT.scenario.toString()) as { scenarios: Array<Record<string, unknown>> }; substitutedScenario.scenarios.at(-1)!.id = "C99"; await reject({ "chaos/scenarios.json": jsonBytes(substitutedScenario) }, "validation failed");
    const renamedWorkload = JSON.parse(CONTENT.workload.toString()) as { workloads: Array<Record<string, unknown>> }; renamedWorkload.workloads[0]!.id = "substitute"; await reject({ "chaos/workload.json": jsonBytes(renamedWorkload) }, "exactly match workload command policy keys");
    const duplicateCheckout = fixture(); const checkout = JSON.parse(duplicateCheckout.checkoutBytes.toString()) as { checkouts: Array<Record<string, unknown>> }; checkout.checkouts.push(structuredClone(checkout.checkouts[0]!)); await reject({ [duplicateCheckout.policy.archiveMembers.checkoutProvenance]: jsonBytes(checkout) }, "duplicate sourceRepository");
    const wrongTemplatePolicy = runtimePolicy(); const c18 = wrongTemplatePolicy.archiveMembers.scenarioTemplates.C18!; delete wrongTemplatePolicy.archiveMembers.scenarioTemplates.C18; wrongTemplatePolicy.archiveMembers.scenarioTemplates.C99 = c18; expect(() => validateVersionedDocument(wrongTemplatePolicy, "chaos.runtime-image-policy/v1")).toThrow("validation failed");
    const missingMaxBytes = structuredClone(runtimePolicy()) as unknown as { runtimeArtifacts: Array<Record<string, unknown>> }; delete missingMaxBytes.runtimeArtifacts[0]!.maxBytes; expect(() => validateVersionedDocument(missingMaxBytes, "chaos.runtime-image-policy/v1")).toThrow("maxBytes");
  });

  test("enforces every source-built measured output and Broca release build-input digest binding", async () => {
    const base = fixture();
    const magicContextSource = SOURCE_PROVENANCE.repositories.find((pin) => pin.repository === "https://github.com/cortexkit/magic-context")!;
    const magicContextPolicy = base.policy.runtimeArtifacts.find((artifact) => artifact.id === "ck-mc")!;
    expect(magicContextPolicy.probe).toEqual({ argv: ["--version"], timeoutMs: 2000, expectedOutput: "ck-mc 0.1.0" });
    expect(magicContextPolicy.join).toMatchObject({ sourceRepository: magicContextSource.repository, sourceHeadSha: magicContextSource.headSha });

    for (const id of Object.keys(SOURCE_BUILT_OUTPUTS)) {
      const manifest = JSON.parse(base.artifactBytes.toString()) as Record<string, unknown>;
      const artifact = (manifest.artifacts as Array<Record<string, unknown>>).find((candidate) => candidate.id === id)!;
      (artifact.probe as Record<string, unknown>).measuredOutput = `${id} 9.9.9`;
      const changed = fixture({ [base.policy.archiveMembers.artifacts]: jsonBytes(manifest) });
      const verified = await retrieve(changed);
      expect(() => verifyReleaseManifest(verified, changed.policy), id).toThrow("measured --version output");
    }
    const oldMagicContextHead = "4dc23a9101395ffc65b7a0432a391cefd3c2e1f1";
    const oldMagicContextManifest = JSON.parse(base.artifactBytes.toString()) as Record<string, unknown>;
    const oldMagicContextArtifact = (oldMagicContextManifest.artifacts as Array<Record<string, unknown>>).find((candidate) => candidate.id === "ck-mc")!;
    oldMagicContextArtifact.sourceHeadSha = oldMagicContextHead;
    const oldMagicContext = fixture({ [base.policy.archiveMembers.artifacts]: jsonBytes(oldMagicContextManifest) });
    const oldMagicContextVerified = await retrieve(oldMagicContext);
    expect(() => verifyReleaseManifest(oldMagicContextVerified, oldMagicContext.policy)).toThrow("exact reviewed artifact policy");

    for (const input of ["ck-broca.sha256", "broca-run.sha256", "broca-session.sha256"]) {
      const manifest = JSON.parse(base.artifactBytes.toString()) as Record<string, unknown>;
      ((manifest.releaseBuildInputs as Record<string, Record<string, unknown>>)[input]!).sha256 = "f".repeat(64);
      const changed = fixture({ [base.policy.archiveMembers.artifacts]: jsonBytes(manifest) });
      const verified = await retrieve(changed);
      expect(() => verifyReleaseManifest(verified, changed.policy), input).toThrow("does not bind exact artifact manifest digest");
    }
  });

  test("rejects obsolete self-issued image authority", () => {
    expect(() => validateVersionedDocument({ schemaVersion: "chaos.provenance-context/v1", observedImageDigest: `sha256:${HASH}` })).toThrow("unknown schema version");
  });
});

// measureRuntimeArtifacts is what scripts/verify-chaos-manifest.ts runs INSIDE the
// chaos runtime image to prove the baked artifacts still match their manifest. It
// was imported by this file and never called -- an unused import reads as coverage
// to anything counting references, so the function had none at all. Its only other
// caller is the in-image script, which cannot run here (/opt/cortexkit does not
// exist on a dev box), so these are the only tests it will ever have.
describe("runtime artifact measurement", () => {
  // Only model artifacts can be measured by this path: the binary arm refuses
  // outright, since a binary's probe requires enrolled host-witness sandbox
  // authority the runtime verifier does not hold (provenance.ts:1086).
  function modelManifest(overrides: Record<string, unknown> = {}): Record<string, unknown> {
    return {
      schemaVersion: "chaos.artifact-manifest/v1",
      runtimeImagePolicySha256: HASH, sourceLockSha256: HASH, recipeSha256: HASH, platform: "linux/amd64",
      releaseBuildInputs: Object.fromEntries(Object.keys(BROCA_OUTPUTS).map((id) => [`${id}.sha256`, { artifactId: id, sha256: HASH }])),
      artifacts: [{
        id: "fixture-model", kind: "model", runtimeRelativePath: "models/fixture.onnx",
        sha256: sha256(CONTENT.model), size: CONTENT.model.byteLength, mode: 0o444,
        originUrl: "https://models.example/fixture.onnx", originSha256: sha256(CONTENT.model), format: "onnx",
        ...overrides,
      }],
    };
  }

  function stagedRoot(bytes: Uint8Array = CONTENT.model, mode = 0o444): string {
    const root = temporaryRoot();
    mkdirSync(join(root, "models"), { recursive: true });
    const path = join(root, "models", "fixture.onnx");
    writeFileSync(path, bytes);
    chmodSync(path, mode);
    return root;
  }

  test("reports the measured identity of an artifact matching its manifest", () => {
    const observations = measureRuntimeArtifacts(modelManifest(), stagedRoot());
    // Asserting the measured VALUES, not merely that it returned: a function that
    // ignored the file entirely would satisfy a "did not throw" check.
    expect(observations).toEqual([{
      artifactId: "fixture-model", sha256: sha256(CONTENT.model), size: CONTENT.model.byteLength, mode: 0o444, probeOutput: null,
    }]);
  });

  test("rejects bytes or mode drifting from the manifest", () => {
    // The whole point of the in-image check: the image is measured, so a runtime
    // artifact that no longer matches what was baked is a supply-chain event.
    // Same LENGTH, different bytes -- the manifest's size doubles as the read bound,
    // so a longer file is refused by the bound before any digest is compared, and
    // this arm would then prove the bound rather than the digest.
    const sameLength = Buffer.from("MODEL");
    expect(sameLength.byteLength).toBe(CONTENT.model.byteLength);
    expect(() => measureRuntimeArtifacts(modelManifest(), stagedRoot(sameLength)))
      .toThrow("runtime artifact bytes or mode mismatch for fixture-model");
    expect(() => measureRuntimeArtifacts(modelManifest(), stagedRoot(CONTENT.model, 0o644)))
      .toThrow("runtime artifact bytes or mode mismatch for fixture-model");
  });

  test("rejects a file longer than the manifest declares before reading it whole", () => {
    // The declared size is also the read bound, so an oversized artifact is refused
    // on the bound. Asserted separately from the digest cases above so the two
    // rejections cannot be confused for one another.
    expect(() => measureRuntimeArtifacts(modelManifest(), stagedRoot(Buffer.from("model-and-then-some"))))
      .toThrow("artifact fixture-model size exceeds reviewed maxBytes policy");
  });

  test("refuses to measure a binary, which needs sandbox probe authority it does not hold", () => {
    const root = temporaryRoot();
    // A real ELF: the binary arm inspects the header before it reaches the refusal,
    // so a stub file would fail as "truncated ELF" and prove nothing about authority.
    const elf = Buffer.alloc(120);
    elf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0, 0], 0);
    elf.writeUInt16LE(2, 16); elf.writeUInt16LE(0x3e, 18); elf.writeUInt32LE(1, 20);
    elf.writeBigUInt64LE(64n, 32); elf.writeUInt16LE(64, 52); elf.writeUInt16LE(56, 54); elf.writeUInt16LE(1, 56);
    elf.writeUInt32LE(1, 64); elf.writeUInt32LE(5, 68); elf.writeBigUInt64LE(0n, 72);
    elf.writeBigUInt64LE(0x400000n, 80); elf.writeBigUInt64LE(120n, 96); elf.writeBigUInt64LE(120n, 104); elf.writeBigUInt64LE(4096n, 112);
    writeFileSync(join(root, "tool"), elf);
    chmodSync(join(root, "tool"), 0o755);
    const manifest = modelManifest();
    (manifest.artifacts as Array<Record<string, unknown>>)[0] = {
      id: "tool", kind: "released-binary", runtimeRelativePath: "tool",
      sha256: sha256(elf), size: elf.byteLength, mode: 0o755,
      releaseAssetId: 1, releaseAssetUrl: "https://api.github.com/repos/cortexkit/aft/releases/assets/1",
      releaseAssetSha256: HASH, target: "x86_64-unknown-linux-gnu", elfMachine: "x86-64",
      probe: { argv: ["--version"], timeoutMs: 2000, measuredOutput: "aft 0.47.0" },
    };
    expect(() => measureRuntimeArtifacts(manifest, root)).toThrow("requires enrolled host-witness sandbox probe authority");
  });

  test("refuses a runtime path that escapes the trusted root through a symlink", () => {
    const root = stagedRoot();
    const outside = temporaryRoot();
    writeFileSync(join(outside, "planted.onnx"), CONTENT.model);
    rmSync(join(root, "models", "fixture.onnx"));
    symlinkSync(join(outside, "planted.onnx"), join(root, "models", "fixture.onnx"));
    // The bytes match, so every digest check would pass. Only the path check
    // separates "the right content" from "content the image actually contains".
    expect(() => measureRuntimeArtifacts(modelManifest(), root)).toThrow("artifact fixture-model uses symlinked staging/runtime path component");
  });

  test("rejects a document that is not an artifact manifest", () => {
    // Matching the exact schema-validation message, not a bare toThrow(): with the
    // validation call removed this input still throws, because reading .artifacts
    // off the wrong document type crashes. A bare toThrow() passes either way and
    // would certify the guard while proving only that something went wrong.
    expect(() => measureRuntimeArtifacts({ schemaVersion: "chaos.source-lock/v1" }, stagedRoot()))
      .toThrow("expected schema version chaos.artifact-manifest/v1, got chaos.source-lock/v1");
  });
});

describe("artifact compiler and campaign admission", () => {
  test("compiles binary artifacts through re-derived sandbox probe digests", () => {
    const item = binaryCompilerFixture();
    const verifiedProbes = verifySandboxProbeResults(jsonBytes(item.probeResults), item.policyBytes, item.root);
    const manifest = compileArtifactManifest(item.measurements, item.policyBytes, item.sourceLockBytes, BROCA_BYTES, verifiedProbes, item.root);
    expect(verifiedProbes.size).toBe(Object.keys(BROCA_OUTPUTS).length);
    expect(manifest.artifacts.map((artifact) => ({ id: artifact.id, sha256: artifact.sha256, output: (artifact.probe as Record<string, unknown> | undefined)?.measuredOutput }))).toEqual(
      Object.entries(BROCA_OUTPUTS).map(([id, output]) => ({ id, sha256: sha256(linuxAmd64Elf()), output })).sort((left, right) => left.id.localeCompare(right.id)),
    );

    const policyPath = join(item.root, "runtime-image-policy.yaml");
    const sourceLockPath = join(item.root, "source-lock.json");
    const measurementsPath = join(item.root, "artifact-measurements.yaml");
    const probesPath = join(item.root, "sandbox-probe-results.json");
    const outputPath = join(item.root, "artifacts.json");
    writeFileSync(policyPath, item.policyBytes);
    writeFileSync(sourceLockPath, item.sourceLockBytes);
    writeFileSync(measurementsPath, stringifyYaml(item.measurements));
    writeFileSync(probesPath, jsonBytes(item.probeResults));
    const cli = Bun.spawnSync(["bun", "scripts/compile-chaos-manifest.ts", policyPath, sourceLockPath, measurementsPath, probesPath, outputPath], { env: process.env });
    expect({ exitCode: cli.exitCode, stderr: cli.stderr.toString() }).toEqual({ exitCode: 0, stderr: "" });
    expect(JSON.parse(readFileSync(outputPath, "utf8"))).toEqual(manifest);
  });

  test("refuses a probe digest that does not match staged binary bytes", () => {
    const item = binaryCompilerFixture();
    item.probeResults.results[0]!.sha256 = "f".repeat(64);
    expect(() => verifySandboxProbeResults(jsonBytes(item.probeResults), item.policyBytes, item.root))
      .toThrow(`sandbox probe result ${item.probeResults.results[0]!.id} digest does not match re-derived staged bytes`);
  });

  test("refuses a verified probe token when the compiler measures different staged bytes", () => {
    const item = binaryCompilerFixture();
    const verifiedProbes = verifySandboxProbeResults(jsonBytes(item.probeResults), item.policyBytes, item.root);
    const differentElf = linuxAmd64Elf();
    differentElf[9] = 1;
    writeFileSync(join(item.root, "bin/different"), differentElf);
    chmodSync(join(item.root, "bin/different"), 0o755);
    const firstMeasurement = (item.measurements.artifacts as Array<Record<string, unknown>>)[0]!;
    firstMeasurement.stagingPath = "bin/different";
    expect(() => compileArtifactManifest(item.measurements, item.policyBytes, item.sourceLockBytes, BROCA_BYTES, verifiedProbes, item.root))
      .toThrow(`artifact ${String(firstMeasurement.id)} requires protected sandbox probe authority`);
  });

  test("refuses a probe record for an artifact absent from reviewed policy", () => {
    const item = binaryCompilerFixture();
    item.probeResults.results.push({ id: "absent-binary", sha256: sha256(linuxAmd64Elf()), argv: ["--version"], output: "absent 1.0.0" });
    expect(() => verifySandboxProbeResults(jsonBytes(item.probeResults), item.policyBytes, item.root))
      .toThrow("sandbox probe result absent-binary is not a reviewed binary artifact");
  });

  test("probe minter runs the reviewed binary with exact argv and records staged bytes", () => {
    const root = temporaryRoot();
    mkdirSync(join(root, "bin"), { recursive: true });
    const scriptBytes = Buffer.from("#!/bin/sh\n[ \"$#\" -eq 1 ] && [ \"$1\" = \"--version\" ] || exit 19\nprintf 'fixture 0.1.0\\n'\n");
    writeFileSync(join(root, "bin/fixture"), scriptBytes);
    chmodSync(join(root, "bin/fixture"), 0o755);
    const source = SOURCE_PROVENANCE.repositories.find((pin) => pin.repository === "https://github.com/cortexkit/broca")!;
    const policy = runtimePolicy([{
      id: "fixture", kind: "source-built-binary", runtimeRelativePath: "bin/fixture", maxBytes: 1024,
      probe: { argv: ["--version"], timeoutMs: 2000, expectedOutput: "fixture 0.1.0" },
      join: { sourceRepository: source.repository, sourceHeadSha: source.headSha, commandSha256: HASH, profile: "release", target: "x86_64-unknown-linux-gnu", compiler: "rustc 1.96.0", elfMachine: "x86-64" },
    }]);
    const policyPath = join(root, "runtime-image-policy.yaml");
    const outputPath = join(root, "sandbox-probe-results.json");
    writeFileSync(policyPath, stringifyYaml(policy));
    const minterPath = join(process.cwd(), "scripts/mint-chaos-sandbox-probes.ts");
    const minter = Bun.spawnSync(["bun", minterPath, policyPath, outputPath], { env: process.env, cwd: root });
    expect({ exitCode: minter.exitCode, stderr: minter.stderr.toString() }).toEqual({ exitCode: 0, stderr: "" });
    expect(JSON.parse(readFileSync(outputPath, "utf8"))).toEqual({
      schemaVersion: "chaos.sandbox-probe-results/v1",
      results: [{ id: "fixture", sha256: sha256(scriptBytes), argv: ["--version"], output: "fixture 0.1.0" }],
    });
  });

  test("compares every immutable artifact metadata field deterministically", () => {
    const metadata: ArtifactMetadataSnapshot = { dev: 1n, ino: 2n, size: 4096n, mtimeNs: 3n, ctimeNs: 4n, modePermissions: 0o755n, nlink: 1n, blocks: 8n, sparse: false };
    expect(() => assertArtifactMetadataStable(metadata, { ...metadata }, "fixture", "during test")).not.toThrow();
    const changed = { ...metadata, blocks: 16n, modePermissions: 0o700n, ctimeNs: 5n, dev: 10n };
    let message = "";
    try { assertArtifactMetadataStable(metadata, changed, "fixture", "during test"); } catch (error) { message = (error as Error).message; }
    expect(message).toBe("artifact fixture metadata changed during test: dev expected=1 observed=10, ctimeNs expected=4 observed=5, modePermissions expected=493 observed=448, blocks expected=8 observed=16");
    for (const changed of [
      { ...metadata, modePermissions: 0o700n },
      { ...metadata, ctimeNs: 5n },
      { ...metadata, nlink: 2n },
      { ...metadata, blocks: 9n },
      { ...metadata, sparse: true },
    ]) expect(() => assertArtifactMetadataStable(metadata, changed, "fixture", "during test")).toThrow();
  });

  test("derives source-lock digest/head from exact validated bytes and rejects unjoined claims", async () => {
    const directory = temporaryRoot(); const binary = join(directory, "fixture"); const elf = Buffer.alloc(120); elf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0, 0], 0); elf.writeUInt16LE(2, 16); elf.writeUInt16LE(0x3e, 18); elf.writeUInt32LE(1, 20); elf.writeBigUInt64LE(64n, 32); elf.writeUInt16LE(64, 52); elf.writeUInt16LE(56, 54); elf.writeUInt16LE(1, 56); elf.writeUInt32LE(1, 64); elf.writeUInt32LE(5, 68); elf.writeBigUInt64LE(0n, 72); elf.writeBigUInt64LE(0x400000n, 80); elf.writeBigUInt64LE(120n, 96); elf.writeBigUInt64LE(120n, 104); elf.writeBigUInt64LE(4096n, 112); writeFileSync(binary, elf); chmodSync(binary, 0o755);
    const joinPolicy = { sourceRepository: "https://github.com/cortexkit/broca", sourceHeadSha: SOURCE_PROVENANCE.repositories.find((pin) => pin.repository === "https://github.com/cortexkit/broca")!.headSha, commandSha256: HASH, profile: "release", target: "x86_64-unknown-linux-gnu", compiler: "rustc 1.96.0", elfMachine: "x86-64" };
    const policy = runtimePolicy([{ id: "fixture", kind: "source-built-binary", runtimeRelativePath: "fixture", maxBytes: 64 * 1024 * 1024, probe: { argv: ["--version"], timeoutMs: 2000, expectedOutput: "fixture 0.1.0" }, join: joinPolicy }]); const policyBytes = jsonBytes(policy);
    const checkoutBytes = jsonBytes({ schemaVersion: "chaos.checkout-record/v1", checkouts: policy.sourceRepositories.map((source, index) => ({ sourceRepository: source.repository, expectedGitSha: source.kind === "harness-self" ? HEAD : source.headSha, observedGitSha: source.kind === "harness-self" ? HEAD : source.headSha, originUrl: source.repository, headTreeSha: "c".repeat(40), detachedHead: true, cleanTrackedAndUntracked: true, recursiveSubmodulesClean: true, checkoutPath: source.repository === joinPolicy.sourceRepository ? directory : `/tmp/source-${index}`, ...(source.kind === "dependency" && source.tag !== undefined ? { declaredTag: source.tag, observedTagCommitSha: source.headSha } : {}) })) }); const lockBytes = jsonBytes(sourceLock(policyBytes, policy, checkoutBytes));
    const measurements = { schemaVersion: "chaos.artifact-measurements/v1", runtimeImagePolicySha256: sha256(policyBytes), recipeSha256: policy.recipeSha256, platform: "linux/amd64", artifacts: [{ id: "fixture", kind: "source-built-binary", stagingPath: binary, runtimeRelativePath: "fixture", mode: 0o755, join: { ...joinPolicy, probe: { argv: ["--version"], timeoutMs: 2000 } } }] };
    expect(() => compileArtifactManifest(measurements, policyBytes, lockBytes, BROCA_BYTES, new Map(), directory)).toThrow("protected sandbox probe authority");
    const exactCapElf = Buffer.alloc(policy.runtimeArtifacts[0]!.maxBytes, 0x5a); elf.copy(exactCapElf); writeFileSync(binary, exactCapElf); chmodSync(binary, 0o755);
    expect(() => compileArtifactManifest(measurements, policyBytes, lockBytes, BROCA_BYTES, new Map(), directory)).toThrow("protected sandbox probe authority");
    truncateSync(binary, policy.runtimeArtifacts[0]!.maxBytes + 1); expect(() => compileArtifactManifest(measurements, policyBytes, lockBytes, BROCA_BYTES, new Map(), directory)).toThrow("size exceeds reviewed maxBytes");
    const sparse = join(directory, "sparse"); writeFileSync(sparse, elf); truncateSync(sparse, policy.runtimeArtifacts[0]!.maxBytes); chmodSync(sparse, 0o755); (measurements.artifacts[0] as Record<string, unknown>).stagingPath = sparse; expect(() => compileArtifactManifest(measurements, policyBytes, lockBytes, BROCA_BYTES, new Map(), directory)).toThrow("sparse allocation");
    const badProgramHeaders = Buffer.from(elf); badProgramHeaders.writeBigUInt64LE(BigInt(elf.byteLength), 32); writeFileSync(binary, badProgramHeaders); chmodSync(binary, 0o755); (measurements.artifacts[0] as Record<string, unknown>).stagingPath = binary; expect(() => compileArtifactManifest(measurements, policyBytes, lockBytes, BROCA_BYTES, new Map(), directory)).toThrow("program-header table is invalid or truncated");
    const elfWithProgramHeaders = (count: number): Buffer => { const bytes = Buffer.alloc(64 + count * 56); elf.copy(bytes); bytes.writeUInt16LE(count, 56); return bytes; };
    writeFileSync(binary, elfWithProgramHeaders(MAX_ELF_PROGRAM_HEADER_COUNT)); chmodSync(binary, 0o755); expect(() => compileArtifactManifest(measurements, policyBytes, lockBytes, BROCA_BYTES, new Map(), directory)).toThrow("protected sandbox probe authority");
    writeFileSync(binary, elfWithProgramHeaders(MAX_ELF_PROGRAM_HEADER_COUNT + 1)); chmodSync(binary, 0o755); expect(() => compileArtifactManifest(measurements, policyBytes, lockBytes, BROCA_BYTES, new Map(), directory)).toThrow("program-header table exceeds reviewed absolute cap");
    const firstOverProgramHeaderBytes = Buffer.alloc(64 + MAX_ELF_PROGRAM_HEADER_BYTES + 1); elf.copy(firstOverProgramHeaderBytes); firstOverProgramHeaderBytes.writeUInt16LE(1, 56); firstOverProgramHeaderBytes.writeUInt16LE(MAX_ELF_PROGRAM_HEADER_BYTES + 1, 54); writeFileSync(binary, firstOverProgramHeaderBytes); chmodSync(binary, 0o755); expect(() => compileArtifactManifest(measurements, policyBytes, lockBytes, BROCA_BYTES, new Map(), directory)).toThrow("program-header table exceeds reviewed absolute cap");
    writeFileSync(binary, elf); chmodSync(binary, 0o755); const hardLink = join(directory, "hard-link"); linkSync(binary, hardLink); expect(() => compileArtifactManifest(measurements, policyBytes, lockBytes, BROCA_BYTES, new Map(), directory)).toThrow("exactly one hard link"); rmSync(hardLink);
    writeFileSync(binary, exactCapElf); const mutation = await runIsolatedJson(`
       import { mock } from "bun:test";
       const actualFs = await import("node:fs");
       const realOpenSync = actualFs.openSync;
       const realReadSync = actualFs.readSync;
       const realTruncateSync = actualFs.truncateSync;
       const targetPath = process.env.TARGET_PATH;
       let targetFd = -1;
       let targetReadCalls = 0;
       let mutationObserved = false;
       mock.module("node:fs", () => ({
         ...actualFs,
         openSync(path, ...args) {
           const fd = realOpenSync(path, ...args);
           if (String(path) === targetPath) targetFd = fd;
           return fd;
         },
         readSync(fd, buffer, offset, length, position) {
           const count = realReadSync(fd, buffer, offset, length, position);
           if (fd === targetFd) {
             targetReadCalls += 1;
             if (!mutationObserved) {
               realTruncateSync(targetPath, 64);
               mutationObserved = true;
             }
           }
           return count;
         },
       }));
       const { inspectUntrustedBoundedArtifact } = await import(process.env.PROVENANCE_MODULE);
       let error = null;
       try {
         inspectUntrustedBoundedArtifact(targetPath, "fixture", Number(process.env.MAX_BYTES), true);
       } catch (failure) {
         error = failure instanceof Error ? failure.message : String(failure);
       }
       console.log(JSON.stringify({ error, targetFd, targetReadCalls, mutationObserved }));
     `, "isolated bounded artifact mutation", { PROVENANCE_MODULE: provenanceModuleUrl, TARGET_PATH: binary, MAX_BYTES: String(policy.runtimeArtifacts[0]!.maxBytes) });
     expect(mutation.targetFd).toBeGreaterThan(0); expect(mutation.targetReadCalls).toBeGreaterThan(0); expect(mutation.mutationObserved).toBe(true); expect(mutation.error).toEqual(expect.any(String)); expect(mutation.error as string).toMatch(/^artifact fixture (content has a short read|metadata changed during bounded inspection: .+)$/);
    writeFileSync(binary, elf); chmodSync(binary, 0o755);
    const yamlMeasurements = join(directory, "measurements.yaml"); const sandboxResults = join(directory, "sandbox-results.json"); const policyPath = join(directory, "policy.json"); const sourceLockPath = join(directory, "source-lock.json"); writeFileSync(policyPath, policyBytes); writeFileSync(sourceLockPath, lockBytes); writeFileSync(yamlMeasurements, stringifyYaml(measurements)); writeFileSync(sandboxResults, "{}\n"); const cli = Bun.spawnSync(["bun", "scripts/compile-chaos-manifest.ts", policyPath, sourceLockPath, yamlMeasurements, sandboxResults, join(directory, "artifacts.json")], { env: process.env }); expect(cli.exitCode).not.toBe(0); expect(cli.stderr.toString()).toContain("sandbox probe results");
    const wrongLock = JSON.parse(new TextDecoder().decode(lockBytes)) as Record<string, unknown>; (wrongLock.repositories as Array<Record<string, unknown>>).find((repository) => repository.repository === joinPolicy.sourceRepository)!.headSha = "d".repeat(40); expect(() => compileArtifactManifest(measurements, policyBytes, jsonBytes(wrongLock), BROCA_BYTES, new Map(), directory)).toThrow("reviewed source pin");
    const wrongProvenance = JSON.parse(new TextDecoder().decode(lockBytes)) as Record<string, unknown>; ((wrongProvenance.sourceProvenance as Record<string, unknown>).repositories as Array<Record<string, unknown>>)[1]!.headSha = "f".repeat(40); expect(() => compileArtifactManifest(measurements, policyBytes, jsonBytes(wrongProvenance), BROCA_BYTES, new Map(), directory)).toThrow("reviewed source pin");
    const script = join(directory, "script"); writeFileSync(script, "#!/bin/sh\n"); chmodSync(script, 0o755); (measurements.artifacts[0] as Record<string, unknown>).stagingPath = script; expect(() => compileArtifactManifest(measurements, policyBytes, lockBytes, BROCA_BYTES, new Map(), directory)).toThrow("ELF header");
    const outside = temporaryRoot(); const linkedElf = join(outside, "fixture"); writeFileSync(linkedElf, readFileSync(binary)); chmodSync(linkedElf, 0o755); const linkedParent = join(directory, "linked-parent"); symlinkSync(outside, linkedParent, "dir"); (measurements.artifacts[0] as Record<string, unknown>).stagingPath = join(linkedParent, "fixture"); expect(() => compileArtifactManifest(measurements, policyBytes, lockBytes, BROCA_BYTES, new Map(), directory)).toThrow("symlinked staging/runtime path component");
    const finalLink = join(directory, "final-link"); symlinkSync(binary, finalLink); (measurements.artifacts[0] as Record<string, unknown>).stagingPath = finalLink; expect(() => compileArtifactManifest(measurements, policyBytes, lockBytes, BROCA_BYTES, new Map(), directory)).toThrow("symlinked staging/runtime path component");
    const rootLink = join(temporaryRoot(), "staging-link"); symlinkSync(directory, rootLink, "dir"); (measurements.artifacts[0] as Record<string, unknown>).stagingPath = join(rootLink, "fixture"); expect(() => compileArtifactManifest(measurements, policyBytes, lockBytes, BROCA_BYTES, new Map(), rootLink)).toThrow("symlinked staging root");
  }, 20_000);

  test("defers campaign admission until native active-campaign lease authority exists", async () => {
    const item = fixture(); const verifiedGitHub = await retrieve(item); const extracted = extractDeterministicReleaseBundle(item.archive, item.policy); const released = verifyReleaseManifest(verifiedGitHub, item.policy); const githubEvidenceBytes = jsonBytes(item.evidence); const networks = minimalNetworkBytes();
    const key = signingKey(); const signerSpki = createPublicKey(key).export({ format: "der", type: "spki" }); const caSpki = Buffer.from("campaign-ca-spki");
    const position = (sequence: number) => ({ sourceId: "runner-authority", fileId: "active.wal", executorTerm: 1, sequence, offset: 0, recordSha256: String(sequence).repeat(64).slice(0, 64) });
    const marker = { schemaVersion: "chaos.active-campaign-marker/v1", campaignId: "campaign-1", hostLease: { leaseId: "host-lease", hostIncarnation: "host-1", rootGeneration: 1, exclusive: true, acquiredPosition: position(1) }, campaignCaSpkiBase64: caSpki.toString("base64"), campaignCaSpkiSha256: sha256(caSpki), admissionSignerKeyId: "admission-campaign-1", admissionSignerSpkiBase64: signerSpki.toString("base64"), admissionSignerSpkiSha256: sha256(signerSpki), releaseManifestSha256: sha256(inspectVerifiedReleaseManifest(released).manifestBytes), runtimeImagePolicySha256: sha256(item.policyBytes), releaseIdentity: { repository: item.policy.release.repository, runId: 42, runAttempt: 1, headSha: HEAD, headRef: item.policy.release.allowedHeadRefs[0] }, campaignCaCreatedPosition: position(2), admissionSignerCreatedPosition: position(3), capabilityEvaluationPosition: position(4), networkCompilationPosition: position(5), admissionPosition: position(6) };
    const missingLease = structuredClone(marker) as Record<string, unknown>; delete missingLease.hostLease; expect(() => validateActiveCampaignMarkerBytes(jsonBytes(missingLease))).toThrow("hostLease");
    const signerAfterCapability = structuredClone(marker); signerAfterCapability.admissionSignerCreatedPosition = position(5); expect(() => validateActiveCampaignMarkerBytes(jsonBytes(signerAfterCapability))).toThrow("created before");
    const activeCampaign = marker as unknown as CampaignAdmissionBindings["activeCampaign"];
    const bindings: CampaignAdmissionBindings = { activeCampaign, githubEvidenceBytes, verifiedGitHubRelease: verifiedGitHub, verifiedReleaseManifest: released, valuesVariant: "deterministic", networkCompilerInputBytes: networks.input, networkAllowlistBytes: networks.allowlist, networkForbiddenBytes: networks.forbidden };
    expect(() => verifyCampaignProvenanceAdmission({}, bindings)).toThrow("native exclusive-host-lease authority");
  }, 30_000);
});
