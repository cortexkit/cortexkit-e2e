import { createHash, createPublicKey, verify as verifySignature } from "node:crypto";
import { lstatSync, readFileSync, realpathSync, statSync } from "node:fs";
import { isAbsolute, posix, resolve, sep } from "node:path";
import { spawnSync } from "node:child_process";
import { inflateRawSync } from "node:zlib";

import { canonicalJson, fileSha256 } from "./durable.js";
import { parseVersionedText, validateCapabilityManifest, validateVersionedDocument } from "./schema.js";

const SHA256_PATTERN = /^[a-f0-9]{64}$/;
const ADMISSION_DOMAIN = Buffer.from("cortexkit-chaos-campaign-provenance\0", "utf8");
const MAX_ADMISSION_PAYLOAD_BYTES = 1024 * 1024;

export interface RuntimeImagePolicy {
  schemaVersion: "chaos.runtime-image-policy/v1";
  release: {
    repository: string;
    workflowPath: string;
    workflowBlobSha256: string;
    environment: "chaos-release";
    artifactName: string;
    allowedHeadRefs: string[];
  };
  platform: "linux/amd64";
  recipeSha256: string;
  sourceRepositories: string[];
  toolchains: Record<string, string>;
  runtimeArtifacts: Array<{
    id: string;
    kind: "source-built-binary" | "released-binary" | "model";
    runtimeRelativePath: string;
    probe: { argv: ["--version"]; timeoutMs: number } | null;
    join: Record<string, unknown>;
  }>;
  archiveMembers: {
    runtimePolicy: string; releaseManifest: string; sourceLock: string; artifacts: string; chart: string;
    valuesVariants: Record<string, string>; valuesDescriptors: Record<string, string>; capability: string; scenario: string; scenarioTemplates: Record<string, string>; workload: string; workloadCommands: Record<string, string>; hostWitnessBundle: string;
  };
  archiveLimits: { maxArchiveBytes: number; maxEntries: number; maxExpandedBytes: number; maxCompressionRatio: number };
  contentDigests: {
    chartSha256: string;
    valuesVariants: Record<string, string>;
    valuesDescriptors: Record<string, string>;
    capabilitySha256: string;
    scenarioSha256: string;
    workloadSha256: string;
    hostWitnessBundleSha256: string;
  };
}

export interface GitHubReleaseEvidence {
  schemaVersion: "chaos.github-release-evidence/v1";
  repository: string;
  workflowPath: string;
  workflowBlobSha256: string;
  event: "workflow_dispatch";
  runId: number;
  runAttempt: 1;
  headSha: string;
  headRef: string;
  conclusion: "success";
  environmentApproval: {
    environment: "chaos-release";
    approved: true;
    reviewerLogin: string;
    reviewerType: "User";
    approvedHeadSha: string;
    approvedHeadRef: string;
    deploymentId: number;
  };
  artifact: {
    id: number;
    name: string;
    runId: number;
    runAttempt: 1;
    expired: false;
    apiDigest: string;
  };
  downloadedArchiveSha256: string;
  apiResponses: Record<"run" | "workflowBlob" | "deployment" | "deploymentStatus" | "approval" | "artifact", { method: "GET"; url: string; status: 200; responseHeaders: { "content-type": string; "x-github-api-version": "2022-11-28"; etag: string }; bodyBase64: string; bodySha256: string }>;
}

const VERIFIED_GITHUB_RELEASE = Symbol("verified-github-release");
export interface VerifiedGitHubRelease {
  readonly [VERIFIED_GITHUB_RELEASE]: true;
  readonly evidence: GitHubReleaseEvidence;
  readonly archiveSha256: string;
  readonly apiResponseSha256: Readonly<Record<string, string>>;
}

export interface ExtractionEntry {
  path: string;
  size: number;
  sha256: string;
  compression: "stored" | "deflate";
  localHeaderOffset: number;
}

export interface ExtractionIndex {
  schemaVersion: "chaos.extraction-index/v1";
  archiveSha256: string;
  entries: ExtractionEntry[];
}

export interface ExtractedReleaseBundle {
  archiveBytes: Uint8Array;
  index: ExtractionIndex;
  members: ReadonlyMap<string, Uint8Array>;
}

export interface ArtifactManifest {
  schemaVersion: "chaos.artifact-manifest/v1";
  runtimeImagePolicySha256: string;
  sourceLockSha256: string;
  recipeSha256: string;
  platform: "linux/amd64";
  artifacts: Array<Record<string, unknown> & {
    id: string;
    kind: "source-built-binary" | "released-binary" | "model";
    runtimeRelativePath: string;
    sha256: string;
    size: number;
    mode: number;
  }>;
}

export interface CampaignProvenancePayload {
  schemaVersion: "chaos.campaign-provenance-payload/v1";
  campaignId: string;
  githubReleaseEvidenceSha256: string;
  archiveSha256: string;
  extractionIndexSha256: string;
  releaseManifestSha256: string;
  runtimeImagePolicySha256: string;
  sourceLockSha256: string;
  artifactManifestSha256: string;
  runtimeImageManifestDigest: string;
  pauseImageManifestDigest: string;
  chartSha256: string;
  valuesSha256: string;
  capabilitySha256: string;
  scenarioSha256: string;
  workloadSha256: string;
  hostWitnessBundleSha256: string;
  networkAllowlistSha256: string;
  networkForbiddenSha256: string;
  campaignCaSpkiSha256: string;
  admissionSignerSpkiSha256: string;
}

function sha256(bytes: Uint8Array | string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function exactObjectDigest(value: unknown): string {
  return sha256(canonicalJson(value));
}

function normalizeProbeOutput(output: string): string {
  return output.replace(/\r\n/g, "\n").replace(/\n$/, "");
}

function runVersionProbe(path: string, timeoutMs: number, id: string): string {
  const result = spawnSync(path, ["--version"], { encoding: "utf8", timeout: timeoutMs, maxBuffer: 1024 * 1024 });
  if (result.error !== undefined) throw new Error(`version probe for ${id} failed: ${result.error.message}`);
  if (result.status !== 0) throw new Error(`version probe for ${id} exited ${String(result.status)}`);
  const output = normalizeProbeOutput(result.stdout);
  if (output.length === 0) throw new Error(`version probe for ${id} produced no output`);
  return output;
}

function assertRuntimeRelativePath(path: string, id: string): void {
  if (isAbsolute(path) || path.includes("\\") || path.split("/").some((segment) => segment === "" || segment === "." || segment === "..") || posix.normalize(path) !== path) {
    throw new Error(`artifact ${id} runtime path must be normalized and relative`);
  }
}

function resolveRuntimeArtifact(root: string, relativePath: string, id: string): string {
  assertRuntimeRelativePath(relativePath, id);
  const canonicalRoot = realpathSync(resolve(root));
  const candidate = resolve(canonicalRoot, relativePath);
  const canonicalCandidate = realpathSync(candidate);
  if (!canonicalCandidate.startsWith(`${canonicalRoot}${sep}`)) throw new Error(`artifact ${id} escapes trusted root`);
  const direct = lstatSync(candidate);
  if (direct.isSymbolicLink() || canonicalCandidate !== candidate) throw new Error(`artifact ${id} uses a symlinked runtime path`);
  if (!direct.isFile()) throw new Error(`artifact ${id} is not a regular file`);
  return candidate;
}

export function verifyGitHubReleaseEvidence(value: unknown, policy: RuntimeImagePolicy, archiveBytes: Uint8Array): VerifiedGitHubRelease {
  validateVersionedDocument(policy, "chaos.runtime-image-policy/v1");
  validateVersionedDocument(value, "chaos.github-release-evidence/v1");
  const evidence = value as GitHubReleaseEvidence;
  if (evidence.repository !== policy.release.repository) throw new Error("GitHub release repository does not match reviewed runtime policy");
  if (evidence.workflowPath !== policy.release.workflowPath) throw new Error("GitHub release workflow path does not match reviewed runtime policy");
  if (evidence.workflowBlobSha256 !== policy.release.workflowBlobSha256) throw new Error("GitHub workflow blob digest does not match reviewed runtime policy");
  if (!policy.release.allowedHeadRefs.includes(evidence.headRef)) throw new Error("GitHub release head ref is not allowed by reviewed runtime policy");
  if (evidence.environmentApproval.approvedHeadSha !== evidence.headSha || evidence.environmentApproval.approvedHeadRef !== evidence.headRef) throw new Error("GitHub environment approval does not bind the exact run head and ref");
  if (evidence.artifact.runId !== evidence.runId || evidence.artifact.runAttempt !== evidence.runAttempt) throw new Error("GitHub artifact is not owned by the exact approved run attempt");
  if (evidence.artifact.name !== policy.release.artifactName) throw new Error("GitHub artifact name does not match reviewed runtime policy");
  const observedArchiveSha256 = sha256(archiveBytes);
  if (evidence.downloadedArchiveSha256 !== observedArchiveSha256 || evidence.artifact.apiDigest !== `sha256:${observedArchiveSha256}`) throw new Error("downloaded release archive does not match the non-null GitHub API digest");

  const responseDigests: Record<string, string> = {};
  const responses: Record<string, unknown> = {};
  const repositoryApi = `https://api.github.com/repos/${evidence.repository}`;
  const expectedUrls: Record<string, string> = {
    run: `${repositoryApi}/actions/runs/${evidence.runId}`,
    workflowBlob: `${repositoryApi}/contents/${evidence.workflowPath}?ref=${evidence.headSha}`,
    deployment: `${repositoryApi}/deployments/${evidence.environmentApproval.deploymentId}`,
    deploymentStatus: `${repositoryApi}/deployments/${evidence.environmentApproval.deploymentId}/statuses`,
    approval: `${repositoryApi}/actions/runs/${evidence.runId}/approvals`,
    artifact: `${repositoryApi}/actions/artifacts/${evidence.artifact.id}`,
  };
  for (const [name, response] of Object.entries(evidence.apiResponses)) {
    if (response.method !== "GET" || response.status !== 200 || response.url !== expectedUrls[name]) throw new Error(`GitHub ${name} retained HTTP exchange does not match the exact authenticated endpoint`);
    const bytes = Buffer.from(response.bodyBase64, "base64");
    if (bytes.toString("base64") !== response.bodyBase64 || sha256(bytes) !== response.bodySha256) throw new Error(`GitHub ${name} API response body does not match retained digest`);
    try { responses[name] = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as unknown; } catch { throw new Error(`GitHub ${name} API response is malformed JSON`); }
    responseDigests[name] = response.bodySha256;
  }
  const run = responses.run as { id?: unknown; run_attempt?: unknown; event?: unknown; head_sha?: unknown; head_branch?: unknown; head_repository?: { full_name?: unknown }; path?: unknown; conclusion?: unknown };
  if (run.id !== evidence.runId || run.run_attempt !== 1 || run.event !== "workflow_dispatch" || run.head_sha !== evidence.headSha || `refs/heads/${String(run.head_branch)}` !== evidence.headRef || run.head_repository?.full_name !== evidence.repository || run.path !== evidence.workflowPath || run.conclusion !== "success") throw new Error("GitHub Actions run response does not bind the approved release run");
  const workflow = responses.workflowBlob as { type?: unknown; encoding?: unknown; content?: unknown; path?: unknown };
  const workflowBytes = typeof workflow.content === "string" ? Buffer.from(workflow.content.replace(/\\n/g, ""), "base64") : Buffer.alloc(0);
  if (workflow.type !== "file" || workflow.encoding !== "base64" || workflow.path !== evidence.workflowPath || sha256(workflowBytes) !== evidence.workflowBlobSha256) throw new Error("GitHub workflow content response does not bind exact reviewed workflow bytes");
  const deployment = responses.deployment as { id?: unknown; ref?: unknown; sha?: unknown; environment?: unknown; payload?: { run_id?: unknown; run_attempt?: unknown } };
  if (deployment.id !== evidence.environmentApproval.deploymentId || deployment.ref !== evidence.headRef || deployment.sha !== evidence.headSha || deployment.environment !== "chaos-release" || deployment.payload?.run_id !== evidence.runId || deployment.payload?.run_attempt !== 1) throw new Error("GitHub deployment response does not bind the approved run/head/environment");
  const deploymentStatuses = responses.deploymentStatus as Array<{ state?: unknown; environment?: unknown; deployment_url?: unknown }>;
  if (!Array.isArray(deploymentStatuses) || !deploymentStatuses.some((status) => status.state === "success" && status.environment === "chaos-release" && status.deployment_url === `${repositoryApi}/deployments/${evidence.environmentApproval.deploymentId}`)) throw new Error("GitHub deployment status history lacks exact successful protected deployment");
  const approvals = responses.approval as Array<{ state?: unknown; environments?: Array<{ name?: unknown }>; user?: { login?: unknown; type?: unknown } }>;
  if (!Array.isArray(approvals) || !approvals.some((review) => review.state === "approved" && review.environments?.some((environment) => environment.name === "chaos-release") && review.user?.login === evidence.environmentApproval.reviewerLogin && review.user.type === "User")) throw new Error("GitHub workflow review history lacks exact human environment approval");
  const artifact = responses.artifact as { id?: unknown; name?: unknown; expired?: unknown; digest?: unknown; workflow_run?: { id?: unknown; head_sha?: unknown; head_branch?: unknown } };
  if (artifact.id !== evidence.artifact.id || artifact.name !== evidence.artifact.name || artifact.expired !== false || artifact.digest !== evidence.artifact.apiDigest || artifact.workflow_run?.id !== evidence.runId || artifact.workflow_run.head_sha !== evidence.headSha || `refs/heads/${String(artifact.workflow_run.head_branch)}` !== evidence.headRef) throw new Error("GitHub artifact response does not bind exact run ownership and archive digest");
  return { [VERIFIED_GITHUB_RELEASE]: true, evidence, archiveSha256: observedArchiveSha256, apiResponseSha256: responseDigests };
}

const CRC32_TABLE = Array.from({ length: 256 }, (_, index) => {
  let value = index;
  for (let bit = 0; bit < 8; bit += 1) value = (value & 1) === 1 ? 0xedb88320 ^ (value >>> 1) : value >>> 1;
  return value >>> 0;
});

function crc32(bytes: Uint8Array): number {
  let value = 0xffffffff;
  for (const byte of bytes) value = CRC32_TABLE[(value ^ byte) & 0xff]! ^ (value >>> 8);
  return (value ^ 0xffffffff) >>> 0;
}

function requireRange(bytes: Uint8Array, offset: number, length: number, label: string): void {
  if (!Number.isSafeInteger(offset) || !Number.isSafeInteger(length) || offset < 0 || length < 0 || offset + length > bytes.byteLength) {
    throw new Error(`release archive has truncated ${label}`);
  }
}

function readU16(bytes: Uint8Array, offset: number, label: string): number {
  requireRange(bytes, offset, 2, label);
  return bytes[offset]! | (bytes[offset + 1]! << 8);
}

function readU32(bytes: Uint8Array, offset: number, label: string): number {
  requireRange(bytes, offset, 4, label);
  return (bytes[offset]! | (bytes[offset + 1]! << 8) | (bytes[offset + 2]! << 16) | (bytes[offset + 3]! << 24)) >>> 0;
}

function decodeArchivePath(bytes: Uint8Array): string {
  const path = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  if (Buffer.from(path, "utf8").compare(Buffer.from(bytes)) !== 0) throw new Error("archive member path is not canonical UTF-8");
  if (path.normalize("NFC") !== path) throw new Error("archive member path is not NFC-normalized");
  if (path.startsWith("/") || path.includes("\\") || path.includes("\0") || path.endsWith("/") || path.split("/").some((segment) => segment === "" || segment === "." || segment === "..") || posix.normalize(path) !== path) {
    throw new Error(`archive member has unsafe path ${JSON.stringify(path)}`);
  }
  return path;
}

interface CentralEntry {
  path: string;
  flags: number;
  method: number;
  crc: number;
  compressedSize: number;
  size: number;
  localOffset: number;
  externalAttributes: number;
}

export function extractDeterministicReleaseBundle(archiveBytes: Uint8Array, policy: RuntimeImagePolicy): ExtractedReleaseBundle {
  validateVersionedDocument(policy, "chaos.runtime-image-policy/v1");
  const bytes = Buffer.from(archiveBytes);
  if (bytes.byteLength > policy.archiveLimits.maxArchiveBytes) throw new Error("release archive exceeds reviewed compressed-byte ceiling");
  if (bytes.byteLength < 22 || readU32(bytes, bytes.byteLength - 22, "end record") !== 0x06054b50) {
    throw new Error("release archive must end with one unambiguous ZIP end record");
  }
  const eocd = bytes.byteLength - 22;
  if (readU16(bytes, eocd + 4, "disk") !== 0 || readU16(bytes, eocd + 6, "central disk") !== 0 || readU16(bytes, eocd + 20, "comment") !== 0) {
    throw new Error("release archive uses unsupported multi-disk or trailing ZIP data");
  }
  const entryCount = readU16(bytes, eocd + 10, "entry count");
  if (entryCount === 0 || entryCount !== readU16(bytes, eocd + 8, "disk entry count") || entryCount > policy.archiveLimits.maxEntries) {
    throw new Error("release archive entry count is invalid or exceeds policy");
  }
  const centralSize = readU32(bytes, eocd + 12, "central size");
  const centralOffset = readU32(bytes, eocd + 16, "central offset");
  if (centralOffset + centralSize !== eocd) throw new Error("release archive has central-directory or trailing-record ambiguity");

  const centralEntries: CentralEntry[] = [];
  let cursor = centralOffset;
  const exactNames = new Set<string>();
  const foldedNames = new Set<string>();
  let expandedBytes = 0;
  for (let index = 0; index < entryCount; index += 1) {
    requireRange(bytes, cursor, 46, "central entry");
    if (readU32(bytes, cursor, "central signature") !== 0x02014b50) throw new Error("release archive central entry signature is invalid");
    const flags = readU16(bytes, cursor + 8, "central flags");
    const method = readU16(bytes, cursor + 10, "central method");
    const crc = readU32(bytes, cursor + 16, "central crc");
    const compressedSize = readU32(bytes, cursor + 20, "central compressed size");
    const size = readU32(bytes, cursor + 24, "central size");
    const nameLength = readU16(bytes, cursor + 28, "central name length");
    const extraLength = readU16(bytes, cursor + 30, "central extra length");
    const commentLength = readU16(bytes, cursor + 32, "central comment length");
    const externalAttributes = readU32(bytes, cursor + 38, "external attributes");
    const localOffset = readU32(bytes, cursor + 42, "local offset");
    if ((flags & ~0x0800) !== 0) throw new Error("release archive member flags are outside the exact allowlist");
    if (method !== 0 && method !== 8) throw new Error("release archive uses unsupported compression");
    if (extraLength !== 0 || commentLength !== 0) throw new Error("release archive member extras and comments are unsupported");
    requireRange(bytes, cursor + 46, nameLength, "central member name");
    const path = decodeArchivePath(bytes.subarray(cursor + 46, cursor + 46 + nameLength));
    const folded = path.toLocaleLowerCase("en-US").normalize("NFC");
    if (exactNames.has(path) || foldedNames.has(folded)) throw new Error(`release archive has duplicate, case, or normalization collision for ${path}`);
    exactNames.add(path);
    foldedNames.add(folded);
    const fileType = (externalAttributes >>> 16) & 0xf000;
    if (fileType !== 0 && fileType !== 0x8000) throw new Error(`release archive member ${path} is not a regular file`);
    expandedBytes += size;
    if (expandedBytes > policy.archiveLimits.maxExpandedBytes || size / Math.max(compressedSize, 1) > policy.archiveLimits.maxCompressionRatio) {
      throw new Error("release archive exceeds expanded-size or compression-ratio policy");
    }
    centralEntries.push({ path, flags, method, crc, compressedSize, size, localOffset, externalAttributes });
    cursor += 46 + nameLength;
  }
  if (cursor !== eocd) throw new Error("release archive central directory length disagrees with its entries");

  const members = new Map<string, Uint8Array>();
  const indexEntries: ExtractionEntry[] = [];
  let expectedLocalOffset = 0;
  for (const entry of [...centralEntries].sort((left, right) => left.localOffset - right.localOffset)) {
    if (entry.localOffset !== expectedLocalOffset) throw new Error("release archive has overlapping, reordered, or ambiguous local records");
    requireRange(bytes, entry.localOffset, 30, "local header");
    if (readU32(bytes, entry.localOffset, "local signature") !== 0x04034b50) throw new Error("release archive local entry signature is invalid");
    const flags = readU16(bytes, entry.localOffset + 6, "local flags");
    const method = readU16(bytes, entry.localOffset + 8, "local method");
    const crc = readU32(bytes, entry.localOffset + 14, "local crc");
    const compressedSize = readU32(bytes, entry.localOffset + 18, "local compressed size");
    const size = readU32(bytes, entry.localOffset + 22, "local size");
    const nameLength = readU16(bytes, entry.localOffset + 26, "local name length");
    const extraLength = readU16(bytes, entry.localOffset + 28, "local extra length");
    if (extraLength !== 0 || flags !== entry.flags || method !== entry.method || crc !== entry.crc || compressedSize !== entry.compressedSize || size !== entry.size) {
      throw new Error(`release archive local/central headers disagree for ${entry.path}`);
    }
    requireRange(bytes, entry.localOffset + 30, nameLength + compressedSize, "local member");
    const localPath = decodeArchivePath(bytes.subarray(entry.localOffset + 30, entry.localOffset + 30 + nameLength));
    if (localPath !== entry.path) throw new Error(`release archive local/central names disagree for ${entry.path}`);
    const compressed = bytes.subarray(entry.localOffset + 30 + nameLength, entry.localOffset + 30 + nameLength + compressedSize);
    const extracted = method === 0 ? Buffer.from(compressed) : inflateRawSync(compressed, { maxOutputLength: entry.size });
    if (extracted.byteLength !== entry.size || crc32(extracted) !== entry.crc) throw new Error(`release archive member bytes disagree with metadata for ${entry.path}`);
    members.set(entry.path, extracted);
    indexEntries.push({ path: entry.path, size: extracted.byteLength, sha256: sha256(extracted), compression: method === 0 ? "stored" : "deflate", localHeaderOffset: entry.localOffset });
    expectedLocalOffset = entry.localOffset + 30 + nameLength + compressedSize;
  }
  if (expectedLocalOffset !== centralOffset) throw new Error("release archive has bytes outside its deterministic member interpretation");
  const expectedMembers = [
    policy.archiveMembers.runtimePolicy,
    policy.archiveMembers.releaseManifest,
    policy.archiveMembers.sourceLock,
    policy.archiveMembers.artifacts,
    policy.archiveMembers.chart,
    ...Object.values(policy.archiveMembers.valuesVariants),
    ...Object.values(policy.archiveMembers.valuesDescriptors),
    policy.archiveMembers.capability,
    policy.archiveMembers.scenario,
    ...Object.values(policy.archiveMembers.scenarioTemplates),
    policy.archiveMembers.workload,
    ...Object.values(policy.archiveMembers.workloadCommands),
    policy.archiveMembers.hostWitnessBundle,
  ].sort();
  const observedMembers = [...members.keys()].sort();
  if (canonicalJson(expectedMembers) !== canonicalJson(observedMembers)) throw new Error("release archive members do not exactly match reviewed runtime policy");
  indexEntries.sort((left, right) => left.path.localeCompare(right.path));
  const index: ExtractionIndex = { schemaVersion: "chaos.extraction-index/v1", archiveSha256: sha256(bytes), entries: indexEntries };
  validateVersionedDocument(index, "chaos.extraction-index/v1");
  return { archiveBytes: Buffer.from(bytes), index, members };
}

const VERIFIED_RELEASE_MANIFEST = Symbol("verified-release-manifest");
export interface VerifiedReleaseManifest {
  readonly [VERIFIED_RELEASE_MANIFEST]: true;
  manifest: Record<string, unknown>;
  manifestBytes: Uint8Array;
  sourceLockBytes: Uint8Array;
  artifactManifestBytes: Uint8Array;
  memberSha256: Readonly<Record<string, string>>;
}

export function verifyReleaseManifest(bundle: ExtractedReleaseBundle, verifiedRelease: VerifiedGitHubRelease, policy: RuntimeImagePolicy): VerifiedReleaseManifest {
  if (verifiedRelease[VERIFIED_GITHUB_RELEASE] !== true) throw new Error("release manifest requires authenticated GitHub release evidence");
  const authority = verifiedRelease.evidence;
  if (bundle.index.archiveSha256 !== verifiedRelease.archiveSha256 || verifiedRelease.archiveSha256 !== authority.downloadedArchiveSha256) throw new Error("extraction index is not bound to authenticated archive bytes");
  const member = (path: string): Uint8Array => {
    const bytes = bundle.members.get(path);
    if (bytes === undefined) throw new Error(`release archive lacks reviewed member ${path}`);
    return bytes;
  };
  const archivedPolicyBytes = member(policy.archiveMembers.runtimePolicy);
  const archivedPolicy = parseExactJson(archivedPolicyBytes, "chaos.runtime-image-policy/v1", "archived runtime policy");
  if (canonicalJson(archivedPolicy) !== canonicalJson(policy)) throw new Error("archived runtime policy bytes do not represent the reviewed policy");
  const manifestBytes = member(policy.archiveMembers.releaseManifest);
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(manifestBytes)) as unknown;
  } catch (error) {
    throw new Error(`release manifest is malformed: ${error instanceof Error ? error.message : String(error)}`);
  }
  validateVersionedDocument(value, "chaos.release-manifest/v1");
  const manifest = value as Record<string, unknown>;
  const producer = manifest.producer as Record<string, unknown>;
  if (
    producer.repository !== authority.repository
    || producer.workflowPath !== authority.workflowPath
    || producer.workflowBlobSha256 !== authority.workflowBlobSha256
    || producer.headSha !== authority.headSha
    || producer.headRef !== authority.headRef
    || producer.runId !== authority.runId
    || producer.runAttempt !== authority.runAttempt
  ) throw new Error("release manifest producer joins do not match authenticated GitHub authority");
  const policySha256 = sha256(archivedPolicyBytes);
  if (manifest.runtimeImagePolicySha256 !== policySha256) throw new Error("release manifest runtime policy digest mismatch");
  const sourceLockBytes = member(policy.archiveMembers.sourceLock);
  const sourceLock = parseExactJson(sourceLockBytes, "chaos.source-lock/v1", "archived source lock");
  validateSourceLock(sourceLock, policy, policySha256);
  const artifactBytes = member(policy.archiveMembers.artifacts);
  const artifactManifest = parseExactJson(artifactBytes, "chaos.artifact-manifest/v1", "archived artifact manifest");
  if (artifactManifest.runtimeImagePolicySha256 !== policySha256 || artifactManifest.sourceLockSha256 !== sha256(sourceLockBytes) || artifactManifest.recipeSha256 !== policy.recipeSha256) {
    throw new Error("archived artifact manifest does not join exact policy/source-lock/recipe bytes");
  }
  const sourceRepositories = validateSourceLock(sourceLock, policy, policySha256);
  for (const artifact of artifactManifest.artifacts as Array<Record<string, unknown>>) {
    if (artifact.kind === "source-built-binary") {
      const source = sourceRepositories.get(String(artifact.sourceRepository));
      if (source === undefined || source.headSha !== artifact.sourceHeadSha) throw new Error(`released artifact ${String(artifact.id)} does not join exact source-lock repository/head`);
    }
    if ((artifact.kind === "released-binary" && artifact.sha256 !== artifact.releaseAssetSha256) || (artifact.kind === "model" && artifact.sha256 !== artifact.originSha256)) throw new Error(`released artifact ${String(artifact.id)} byte digest does not join release/model origin`);
  }
  validateCapabilityManifest(parseVersionedText(new TextDecoder().decode(member(policy.archiveMembers.capability)), "chaos.capability-manifest/v1"));
  const scenarioCatalog = parseVersionedText(new TextDecoder().decode(member(policy.archiveMembers.scenario)), "chaos.scenario-catalog/v1");
  const workloadCatalog = parseVersionedText(new TextDecoder().decode(member(policy.archiveMembers.workload)), "chaos.workload-catalog/v1");
  const scenarioRows = scenarioCatalog.scenarios as Array<Record<string, unknown>>;
  const workloads = workloadCatalog.workloads as Array<Record<string, unknown>>;
  const workloadById = new Map(workloads.map((workload) => [String(workload.id), workload]));
  const artifactIds = new Set((artifactManifest.artifacts as Array<Record<string, unknown>>).map((artifact) => String(artifact.id)));
  if (workloadById.size !== workloads.length) throw new Error("workload catalog IDs must be unique");
  for (const scenario of scenarioRows) {
    const id = String(scenario.id); const templatePath = policy.archiveMembers.scenarioTemplates[id];
    if (templatePath === undefined || sha256(member(templatePath)) !== scenario.templateSha256) throw new Error(`scenario ${id} template digest does not join exact extracted template bytes`);
    if (!workloadById.has(String(scenario.workloadId))) throw new Error(`scenario ${id} references unknown workload ${String(scenario.workloadId)}`);
  }
  for (const workload of workloads) {
    const id = String(workload.id); const commandPath = policy.archiveMembers.workloadCommands[id];
    if (commandPath === undefined || sha256(member(commandPath)) !== workload.commandSha256) throw new Error(`workload ${id} command digest does not join exact extracted command bytes`);
    if (!artifactIds.has(String(workload.artifactId))) throw new Error(`workload ${id} references unknown released artifact ${String(workload.artifactId)}`);
  }
  if (new Set(scenarioRows.map((scenario) => String(scenario.workloadId))).size !== workloadById.size) throw new Error("workload catalog contains unreferenced entries");
  const descriptorDigests: Record<string, string> = {};
  for (const [name, descriptorPath] of Object.entries(policy.archiveMembers.valuesDescriptors)) {
    const descriptor = parseVersionedText(new TextDecoder().decode(member(descriptorPath)), "chaos.helm-values-descriptor/v1");
    const valuesPath = policy.archiveMembers.valuesVariants[name];
    if (valuesPath === undefined || descriptor.valuesMemberPath !== valuesPath || descriptor.valuesSha256 !== sha256(member(valuesPath))) throw new Error(`values descriptor ${name} does not bind exact deployable values bytes`);
    descriptorDigests[name] = sha256(member(descriptorPath));
  }
  const expected = policy.contentDigests;
  const valuesDigests = Object.fromEntries(Object.entries(policy.archiveMembers.valuesVariants).map(([name, path]) => [name, sha256(member(path))]));
  if (
    manifest.sourceLockSha256 !== sha256(sourceLockBytes)
    || manifest.artifactsSha256 !== sha256(artifactBytes)
    || manifest.chartSha256 !== sha256(member(policy.archiveMembers.chart))
    || canonicalJson(manifest.valuesVariants) !== canonicalJson(valuesDigests)
    || canonicalJson(manifest.valuesDescriptors) !== canonicalJson(descriptorDigests)
    || manifest.capabilitySha256 !== sha256(member(policy.archiveMembers.capability))
    || manifest.scenarioSha256 !== sha256(member(policy.archiveMembers.scenario))
    || manifest.workloadSha256 !== sha256(member(policy.archiveMembers.workload))
    || manifest.hostWitnessBundleSha256 !== sha256(member(policy.archiveMembers.hostWitnessBundle))
    || manifest.chartSha256 !== expected.chartSha256
    || canonicalJson(manifest.valuesVariants) !== canonicalJson(expected.valuesVariants)
    || canonicalJson(manifest.valuesDescriptors) !== canonicalJson(expected.valuesDescriptors)
    || manifest.capabilitySha256 !== expected.capabilitySha256
    || manifest.scenarioSha256 !== expected.scenarioSha256
    || manifest.workloadSha256 !== expected.workloadSha256
    || manifest.hostWitnessBundleSha256 !== expected.hostWitnessBundleSha256
  ) throw new Error("release manifest member hashes do not join exact extracted bytes and reviewed policy");
  return {
    [VERIFIED_RELEASE_MANIFEST]: true,
    manifest,
    manifestBytes,
    sourceLockBytes,
    artifactManifestBytes: artifactBytes,
    memberSha256: Object.fromEntries([...bundle.members.entries()].map(([path, bytes]) => [path, sha256(bytes)])),
  };
}

interface ArtifactMeasurement {
  id: string;
  kind: "source-built-binary" | "released-binary" | "model";
  stagingPath: string;
  runtimeRelativePath: string;
  mode: number;
  join: Record<string, unknown>;
}

interface ArtifactMeasurements {
  schemaVersion: "chaos.artifact-measurements/v1";
  runtimeImagePolicySha256: string;
  recipeSha256: string;
  platform: "linux/amd64";
  artifacts: ArtifactMeasurement[];
}

function parseExactJson(bytes: Uint8Array, schemaVersion: KnownProvenanceSchema, label: string): Record<string, unknown> {
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as unknown;
  } catch (error) {
    throw new Error(`${label} is malformed JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  return validateVersionedDocument(value, schemaVersion);
}

type KnownProvenanceSchema = "chaos.source-lock/v1" | "chaos.artifact-manifest/v1" | "chaos.runtime-image-policy/v1" | "chaos.github-release-evidence/v1";

function validateSourceLock(sourceLock: Record<string, unknown>, policy: RuntimeImagePolicy, policySha256: string): Map<string, Record<string, unknown>> {
  if (sourceLock.runtimeImagePolicySha256 !== policySha256 || sourceLock.recipeSha256 !== policy.recipeSha256) throw new Error("source lock does not bind exact runtime policy bytes and recipe");
  if (canonicalJson(sourceLock.toolchains) !== canonicalJson(policy.toolchains)) throw new Error("source lock toolchains do not match reviewed runtime policy");
  const repositories = sourceLock.repositories as Array<Record<string, unknown>>;
  const byRepository = new Map(repositories.map((repository) => [String(repository.repository), repository]));
  if (byRepository.size !== repositories.length) throw new Error("source lock contains duplicate repositories");
  if (canonicalJson([...byRepository.keys()].sort()) !== canonicalJson([...policy.sourceRepositories].sort())) throw new Error("source lock repository coverage does not exactly match reviewed runtime policy");
  return byRepository;
}

export function compileArtifactManifest(value: unknown, policyBytes: Uint8Array, sourceLockBytes: Uint8Array, stagingRoot = process.cwd()): ArtifactManifest {
  const policy = parseExactJson(policyBytes, "chaos.runtime-image-policy/v1", "runtime policy") as unknown as RuntimeImagePolicy;
  validateVersionedDocument(value, "chaos.artifact-measurements/v1");
  const measurements = value as ArtifactMeasurements;
  const policySha256 = sha256(policyBytes);
  const sourceLock = parseExactJson(sourceLockBytes, "chaos.source-lock/v1", "source lock");
  const sourceRepositories = validateSourceLock(sourceLock, policy, policySha256);
  if (measurements.runtimeImagePolicySha256 !== policySha256 || measurements.recipeSha256 !== policy.recipeSha256 || measurements.platform !== policy.platform) {
    throw new Error("artifact measurements do not bind exact reviewed runtime policy bytes, recipe, and platform");
  }
  const policyArtifacts = new Map(policy.runtimeArtifacts.map((artifact) => [artifact.id, artifact]));
  if (policyArtifacts.size !== policy.runtimeArtifacts.length || measurements.artifacts.length !== policyArtifacts.size) throw new Error("artifact measurements must exactly cover reviewed runtime policy IDs");
  const artifacts: ArtifactManifest["artifacts"] = [];
  for (const measurement of [...measurements.artifacts].sort((left, right) => left.id.localeCompare(right.id))) {
    const declared = policyArtifacts.get(measurement.id);
    if (declared === undefined || declared.kind !== measurement.kind || declared.runtimeRelativePath !== measurement.runtimeRelativePath) throw new Error(`artifact ${measurement.id} does not match reviewed runtime policy`);
    assertRuntimeRelativePath(measurement.runtimeRelativePath, measurement.id);
    const path = isAbsolute(measurement.stagingPath) ? resolve(measurement.stagingPath) : resolve(stagingRoot, measurement.stagingPath);
    const stats = lstatSync(path);
    if (!stats.isFile() || stats.isSymbolicLink()) throw new Error(`staged artifact ${measurement.id} is not a regular non-symlink file`);
    const mode = stats.mode & 0o777;
    if (mode !== measurement.mode) throw new Error(`staged artifact ${measurement.id} mode mismatch`);
    const digest = fileSha256(path);
    const declaredJoin = declared.join;
    const measurementJoin = { ...measurement.join };
    delete measurementJoin.probe;
    if (canonicalJson(measurementJoin) !== canonicalJson(declaredJoin)) throw new Error(`artifact ${measurement.id} measured join does not match reviewed policy`);
    const base = { id: measurement.id, kind: measurement.kind, runtimeRelativePath: measurement.runtimeRelativePath, sha256: digest, size: stats.size, mode };
    if (measurement.kind === "model") {
      if (declared.probe !== null || digest !== declaredJoin.originSha256) throw new Error(`model ${measurement.id} bytes or probe contract do not match reviewed origin`);
      artifacts.push({ ...base, ...declaredJoin });
    } else {
      if (declared.probe === null || canonicalJson((measurement.join.probe as Record<string, unknown> | undefined)?.argv) !== canonicalJson(["--version"])) throw new Error(`binary ${measurement.id} must use the reviewed exact --version probe`);
      const measuredOutput = runVersionProbe(path, declared.probe.timeoutMs, measurement.id);
      if (measurement.kind === "source-built-binary") {
        const sourceRepository = String(declaredJoin.sourceRepository);
        const source = sourceRepositories.get(sourceRepository);
        if (source === undefined) throw new Error(`source-built artifact ${measurement.id} repository is absent from source lock`);
        artifacts.push({ ...base, ...declaredJoin, sourceHeadSha: source.headSha, probe: { argv: ["--version"], timeoutMs: declared.probe.timeoutMs, measuredOutput } });
      } else {
        if (digest !== declaredJoin.releaseAssetSha256) throw new Error(`released artifact ${measurement.id} bytes do not match reviewed release asset`);
        artifacts.push({ ...base, ...declaredJoin, probe: { argv: ["--version"], timeoutMs: declared.probe.timeoutMs, measuredOutput } });
      }
    }
  }
  const manifest: ArtifactManifest = {
    schemaVersion: "chaos.artifact-manifest/v1",
    runtimeImagePolicySha256: policySha256,
    sourceLockSha256: sha256(sourceLockBytes),
    recipeSha256: measurements.recipeSha256,
    platform: measurements.platform,
    artifacts,
  };
  validateVersionedDocument(manifest, "chaos.artifact-manifest/v1");
  return manifest;
}

export function measureRuntimeArtifacts(value: unknown, trustedRoot: string): Array<{ artifactId: string; sha256: string; size: number; mode: number; probeOutput: string | null }> {
  validateVersionedDocument(value, "chaos.artifact-manifest/v1");
  const manifest = value as ArtifactManifest;
  return manifest.artifacts.map((artifact) => {
    const path = resolveRuntimeArtifact(trustedRoot, artifact.runtimeRelativePath, artifact.id);
    const stats = statSync(path);
    const digest = fileSha256(path);
    if (digest !== artifact.sha256 || stats.size !== artifact.size || (stats.mode & 0o777) !== artifact.mode) throw new Error(`runtime artifact bytes or mode mismatch for ${artifact.id}`);
    const probe = artifact.probe as { argv: ["--version"]; timeoutMs: number; measuredOutput: string } | undefined;
    let probeOutput: string | null = null;
    if (artifact.kind !== "model") {
      if (probe === undefined || canonicalJson(probe.argv) !== canonicalJson(["--version"])) throw new Error(`runtime binary ${artifact.id} lacks exact --version probe`);
      probeOutput = runVersionProbe(path, probe.timeoutMs, artifact.id);
      if (probeOutput !== probe.measuredOutput) throw new Error(`runtime probe mismatch for ${artifact.id}`);
    }
    return { artifactId: artifact.id, sha256: digest, size: stats.size, mode: stats.mode & 0o777, probeOutput };
  });
}

export interface CampaignAdmissionBindings {
  expectedCampaignId: string;
  githubEvidenceBytes: Uint8Array;
  verifiedGitHubRelease: VerifiedGitHubRelease;
  extractionIndexBytes: Uint8Array;
  extractedBundle: ExtractedReleaseBundle;
  verifiedReleaseManifest: VerifiedReleaseManifest;
  runtimePolicyBytes: Uint8Array;
  valuesVariant: string;
  networkAllowlistBytes: Uint8Array;
  networkForbiddenBytes: Uint8Array;
  campaignCaSpkiDer: Uint8Array;
  admissionSignerKeyId: string;
  admissionSignerSpkiDer: Uint8Array;
}

export function verifyCampaignProvenanceAdmission(value: unknown, bindings: CampaignAdmissionBindings): CampaignProvenancePayload {
  if (bindings.verifiedGitHubRelease[VERIFIED_GITHUB_RELEASE] !== true) throw new Error("campaign admission requires authenticated GitHub release evidence");
  validateVersionedDocument(value, "chaos.campaign-provenance-admission/v1");
  const admission = value as { payloadBase64: string; payloadSha256: string; admissionSignerKeyId: string; admissionSignerSpkiSha256: string; signatureBase64: string };
  const payloadBytes = Buffer.from(admission.payloadBase64, "base64");
  if (payloadBytes.byteLength > MAX_ADMISSION_PAYLOAD_BYTES || payloadBytes.toString("base64") !== admission.payloadBase64) throw new Error("campaign provenance payload is oversized or non-canonical base64");
  if (sha256(payloadBytes) !== admission.payloadSha256) throw new Error("campaign provenance payload digest mismatch");
  const spkiDigest = sha256(bindings.admissionSignerSpkiDer);
  if (admission.admissionSignerKeyId !== bindings.admissionSignerKeyId || spkiDigest !== admission.admissionSignerSpkiSha256) throw new Error("campaign provenance admission signer identity or SPKI digest mismatch");
  let payloadValue: unknown;
  try { payloadValue = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(payloadBytes)) as unknown; } catch (error) { throw new Error(`campaign provenance payload is malformed: ${error instanceof Error ? error.message : String(error)}`); }
  validateVersionedDocument(payloadValue, "chaos.campaign-provenance-payload/v1");
  const payload = payloadValue as CampaignProvenancePayload;
  if (payload.campaignId !== bindings.expectedCampaignId) throw new Error("campaign provenance admission does not match active expected campaign identity");
  const githubEvidence = parseExactJson(bindings.githubEvidenceBytes, "chaos.github-release-evidence/v1", "GitHub release evidence");
  if (canonicalJson(githubEvidence) !== canonicalJson(bindings.verifiedGitHubRelease.evidence)) throw new Error("campaign binding GitHub evidence bytes do not match verified release evidence");
  const extractionIndex = JSON.parse(new TextDecoder().decode(bindings.extractionIndexBytes)) as unknown;
  validateVersionedDocument(extractionIndex, "chaos.extraction-index/v1");
  if (canonicalJson(extractionIndex) !== canonicalJson(bindings.extractedBundle.index)) throw new Error("campaign extraction-index bytes do not match verified extraction");
  const release = bindings.verifiedReleaseManifest;
  if (release[VERIFIED_RELEASE_MANIFEST] !== true) throw new Error("campaign admission requires a transitively archive-bound release manifest");
  const releaseManifest = release.manifest;
  const runtimeImage = releaseManifest.runtimeImage as Record<string, unknown>;
  const pauseImage = releaseManifest.pauseImage as Record<string, unknown>;
  const policy = parseExactJson(bindings.runtimePolicyBytes, "chaos.runtime-image-policy/v1", "campaign runtime policy") as unknown as RuntimeImagePolicy;
  const archivedReleaseManifest = bindings.extractedBundle.members.get(policy.archiveMembers.releaseManifest);
  if (archivedReleaseManifest === undefined || sha256(archivedReleaseManifest) !== sha256(release.manifestBytes)) throw new Error("campaign verified release manifest does not join the authenticated extracted bundle");
  const valuesPath = policy.archiveMembers.valuesVariants[bindings.valuesVariant];
  if (valuesPath === undefined) throw new Error("campaign values variant is not reviewed by runtime policy");
  const allowlist = JSON.parse(new TextDecoder().decode(bindings.networkAllowlistBytes)) as unknown;
  const forbidden = JSON.parse(new TextDecoder().decode(bindings.networkForbiddenBytes)) as unknown;
  validateVersionedDocument(allowlist, "chaos.network-allowlist/v1");
  validateVersionedDocument(forbidden, "chaos.network-forbidden/v1");
  const expected: Omit<CampaignProvenancePayload, "schemaVersion" | "campaignId"> = {
    githubReleaseEvidenceSha256: sha256(bindings.githubEvidenceBytes),
    archiveSha256: bindings.verifiedGitHubRelease.archiveSha256,
    extractionIndexSha256: sha256(bindings.extractionIndexBytes),
    releaseManifestSha256: sha256(release.manifestBytes),
    runtimeImagePolicySha256: sha256(bindings.runtimePolicyBytes),
    sourceLockSha256: sha256(release.sourceLockBytes),
    artifactManifestSha256: sha256(release.artifactManifestBytes),
    runtimeImageManifestDigest: String(runtimeImage.manifestDigest),
    pauseImageManifestDigest: String(pauseImage.manifestDigest),
    chartSha256: String(releaseManifest.chartSha256),
    valuesSha256: String((releaseManifest.valuesVariants as Record<string, unknown>)[bindings.valuesVariant]),
    capabilitySha256: String(releaseManifest.capabilitySha256),
    scenarioSha256: String(releaseManifest.scenarioSha256),
    workloadSha256: String(releaseManifest.workloadSha256),
    hostWitnessBundleSha256: String(releaseManifest.hostWitnessBundleSha256),
    networkAllowlistSha256: sha256(bindings.networkAllowlistBytes),
    networkForbiddenSha256: sha256(bindings.networkForbiddenBytes),
    campaignCaSpkiSha256: sha256(bindings.campaignCaSpkiDer),
    admissionSignerSpkiSha256: spkiDigest,
  };
  for (const [field, expectedValue] of Object.entries(expected)) if (payload[field as keyof typeof expected] !== expectedValue) throw new Error(`campaign provenance admission binding mismatch for ${field}`);
  const publicKey = createPublicKey({ key: Buffer.from(bindings.admissionSignerSpkiDer), format: "der", type: "spki" });
  if (publicKey.asymmetricKeyType !== "ed25519") throw new Error("campaign admission signer must be Ed25519");
  const signature = Buffer.from(admission.signatureBase64, "base64");
  if (signature.byteLength !== 64 || signature.toString("base64") !== admission.signatureBase64) throw new Error("campaign provenance signature is malformed");
  if (!verifySignature(null, Buffer.concat([ADMISSION_DOMAIN, payloadBytes]), publicKey, signature)) throw new Error("campaign provenance admission signature verification failed");
  return payload;
}
