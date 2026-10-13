import { createHash, createPublicKey, verify as verifySignature } from "node:crypto";
import { closeSync, constants as fsConstants, fstatSync, lstatSync, openSync, readSync, realpathSync } from "node:fs";
import { isAbsolute, posix, resolve, sep } from "node:path";
import { inflateRawSync } from "node:zlib";
import { stringify as stringifyYaml } from "yaml";

import { canonicalJson } from "./durable.js";
import { checkoutOriginMatchesPin } from "./checkout-origin-alias.js";
import { APPROVED_SCENARIO_IDS, parseVersionedText, validateCapabilityManifest, validateReviewedSourcePins, validateVersionedDocument, type ReviewedSourcePins } from "./schema.js";
import { validateCompiledNetworkContract } from "./network-compiler.js";

const SHA256_PATTERN = /^[a-f0-9]{64}$/;
const ADMISSION_DOMAIN = Buffer.from("cortexkit-chaos-campaign-provenance\0", "utf8");
const ACTIVE_CAMPAIGN_PATH = "/var/lib/cortexkit-chaos/active-campaign.json";
const VERIFIED_ACTIVE_CAMPAIGN = Symbol("verified-active-campaign");

export interface VerifiedActiveCampaignMarker { readonly [VERIFIED_ACTIVE_CAMPAIGN]: true }
interface VerifiedActiveCampaignState { marker: Record<string, unknown>; campaignCaSpkiDer: Uint8Array; admissionSignerSpkiDer: Uint8Array }

function positionTuple(position: Record<string, unknown>): [number, number] { return [Number(position.sequence), Number(position.offset)]; }
function positionAfter(left: Record<string, unknown>, right: Record<string, unknown>): boolean { const [ls, lo] = positionTuple(left); const [rs, ro] = positionTuple(right); return ls > rs || (ls === rs && lo > ro); }
function decodeSpki(value: unknown, expectedHash: unknown, label: string): Uint8Array { const bytes = Buffer.from(String(value), "base64"); if (bytes.toString("base64") !== value || sha256(bytes) !== expectedHash) throw new Error(`${label} SPKI bytes do not match marker digest`); const key = createPublicKey({ key: bytes, format: "der", type: "spki" }); if (label === "admission signer" && key.asymmetricKeyType !== "ed25519") throw new Error("admission signer SPKI must be Ed25519"); if (label === "campaign CA" && !["ed25519", "ec", "rsa"].includes(String(key.asymmetricKeyType))) throw new Error("campaign CA SPKI uses an unsupported key algorithm"); return bytes; }

export function validateActiveCampaignMarkerBytes(bytes: Uint8Array): Record<string, unknown> {
  let value: unknown; try { value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as unknown; } catch { throw new Error("active campaign marker is not strict JSON"); }
  const marker = validateVersionedDocument(value, "chaos.active-campaign-marker/v1");
  const positions = [(marker.hostLease as Record<string, unknown>).acquiredPosition, marker.campaignCaCreatedPosition, marker.admissionSignerCreatedPosition, marker.capabilityEvaluationPosition, marker.networkCompilationPosition, marker.admissionPosition] as Array<Record<string, unknown>>;
  const first = positions[0]!; for (const position of positions) if (position.sourceId !== first.sourceId || position.fileId !== first.fileId || position.executorTerm !== first.executorTerm) throw new Error("active campaign authority positions must share one runner-owned durable source and term");
  for (let index = 1; index < positions.length; index += 1) if (!positionAfter(positions[index]!, positions[index - 1]!)) throw new Error("campaign CA and signer must be created before capability, network, and admission evaluation");
  decodeSpki(marker.campaignCaSpkiBase64, marker.campaignCaSpkiSha256, "campaign CA"); decodeSpki(marker.admissionSignerSpkiBase64, marker.admissionSignerSpkiSha256, "admission signer");
  return marker;
}

const verifiedActiveCampaigns = new WeakMap<object, VerifiedActiveCampaignState>();

export function loadVerifiedActiveCampaignMarker(_exclusiveHostLeaseProof: never): VerifiedActiveCampaignMarker {
  throw new Error("campaign promotion is unavailable until native exclusive-host-lease proof verification is implemented");
}
const MAX_ADMISSION_PAYLOAD_BYTES = 1024 * 1024;

export interface RuntimeArtifactPolicy {
  id: string;
  kind: "source-built-binary" | "released-binary" | "model";
  runtimeRelativePath: string;
  maxBytes: number;
  probe: { argv: ["--version"]; timeoutMs: number; expectedOutput: string } | null;
  join: Record<string, unknown>;
}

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
  sourceRepositories: Array<{ kind: "harness-self"; repository: string } | { kind: "dependency"; repository: string; headSha: string; treeSha?: string; tag?: string }>;
  toolchains: Record<string, string>;
  runtimeArtifacts: RuntimeArtifactPolicy[];
  archiveMembers: {
    runtimePolicy: string; releaseManifest: string; sourceLock: string; checkoutProvenance: string; brocaProvenance: string; artifacts: string; chart: string;
    valuesVariants: Record<string, string>; valuesDescriptors: Record<string, string>; capability: string; scenario: string; scenarioTemplates: Record<string, string>; workload: string; workloadCommands: Record<string, string>; hostWitnessBundle: string;
  };
  archiveLimits: { maxArchiveBytes: number; maxEntries: number; maxExpandedBytes: number; maxCompressionRatio: number };
  archiveMediaTypes: string[];
  contentDigests: {
    chartSha256: string;
    brocaProvenanceSha256: string;
    valuesVariants: Record<string, string>;
    valuesDescriptors: Record<string, string>;
    capabilitySha256: string;
    scenarioSha256: string;
    workloadSha256: string;
    hostWitnessBundleSha256: string;
  };
}

export interface SourceLock {
  schemaVersion: "chaos.source-lock/v1";
  runtimeImagePolicySha256: string;
  recipeSha256: string;
  checkoutRecordSha256: string;
  sourceProvenance: ReviewedSourcePins;
  repositories: Array<{ repository: string; headSha: string; treeSha: string; clean: true; tag?: string; tagCommitSha?: string }>;
  toolchains: Record<string, string>;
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
  };
  deploymentId: number;
  artifact: {
    id: number;
    name: string;
    runId: number;
    expired: false;
    apiDigest: string;
  };
  downloadedArchiveSha256: string;
  archiveDownload: { apiEndpoint: string; redirectStatus: 302; redirectOrigin: string; locationHeaderSha256: string; blobStatus: 200; blobContentType: string; responseSha256: string; size: number };
  apiResponses: Record<"run" | "attempt" | "workflowBlob" | "deployment" | "deploymentStatus" | "approval" | "artifact", { method: "GET"; url: string; status: 200; requestHeaders: { accept: "application/vnd.github+json"; "x-github-api-version": "2022-11-28" }; responseHeaders: { "content-type": string; "x-github-api-version-selected": "2022-11-28"; etag: string; link?: string }; bodyBase64: string; bodySha256: string }>;
}

const VERIFIED_GITHUB_RELEASE = Symbol("verified-github-release");
interface VerifiedGitHubReleaseState { evidence: GitHubReleaseEvidence; archiveSha256: string; archiveBytes: Uint8Array; apiResponseSha256: Readonly<Record<string, string>> }
const verifiedGitHubReleases = new WeakMap<object, VerifiedGitHubReleaseState>();
export interface VerifiedGitHubRelease { readonly [VERIFIED_GITHUB_RELEASE]: true }
export function inspectVerifiedGitHubRelease(token: VerifiedGitHubRelease): VerifiedGitHubReleaseState { const state = verifiedGitHubReleases.get(token); if (state === undefined) throw new Error("unrecognized verified GitHub release token"); return { evidence: structuredClone(state.evidence), archiveSha256: state.archiveSha256, archiveBytes: Uint8Array.from(state.archiveBytes), apiResponseSha256: { ...state.apiResponseSha256 } }; }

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
  releaseBuildInputs: Record<string, { artifactId: string; sha256: string }>;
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
runtimeImagePolicySha256: string; sourceLockSha256: string; checkoutRecordSha256: string; brocaProvenanceSha256: string; artifactManifestSha256: string;
  runtimeImageManifestDigest: string;
  pauseImageManifestDigest: string;
  chartSha256: string;
  valuesSha256: string;
  capabilitySha256: string;
  scenarioSha256: string;
  workloadSha256: string;
  hostWitnessBundleSha256: string; networkCompilerInputSha256: string; networkAllowlistSha256: string; networkForbiddenSha256: string;
  campaignCaSpkiSha256: string;
  admissionSignerSpkiSha256: string;
}

function sha256(bytes: Uint8Array | string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function exactObjectDigest(value: unknown): string {
  return sha256(canonicalJson(value));
}

interface ReviewedBrocaProvenance {
  schemaVersion: "chaos.reviewed-dependency-provenance/v1";
  repository: "https://github.com/cortexkit/broca";
  tag: "v0.3.0";
  headSha: "5595cb4916838f60d6d5aabf1320f71097c0e801";
  subconsciousCompatibility: {
    repository: "https://github.com/cortexkit/subconscious";
    headSha: "bc84e46661622fd2cbca35678567bc6620097e94";
  };
  expectedVersionProbes: Record<"ck-broca" | "broca-run" | "broca-session", string>;
  requiredReleaseBuildInputs: ["ck-broca.sha256", "broca-run.sha256", "broca-session.sha256"];
}

export function verifyReviewedBrocaProvenance(bytes: Uint8Array, expectedSha256?: string): ReviewedBrocaProvenance {
  if (expectedSha256 !== undefined && sha256(bytes) !== expectedSha256) throw new Error("reviewed Broca provenance digest mismatch");
  const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  const value = parseVersionedText(text, "chaos.reviewed-dependency-provenance/v1");
  const canonical = stringifyYaml({
    schemaVersion: "chaos.reviewed-dependency-provenance/v1",
    repository: "https://github.com/cortexkit/broca",
    tag: "v0.3.0",
    headSha: "5595cb4916838f60d6d5aabf1320f71097c0e801",
    subconsciousCompatibility: {
      repository: "https://github.com/cortexkit/subconscious",
      headSha: "bc84e46661622fd2cbca35678567bc6620097e94",
    },
    expectedVersionProbes: {
      "ck-broca": "ck-broca 0.3.0",
      "broca-run": "broca-run 0.3.0",
      "broca-session": "broca-session 0.3.0",
    },
    requiredReleaseBuildInputs: ["ck-broca.sha256", "broca-run.sha256", "broca-session.sha256"],
  });
  if (text !== canonical) throw new Error("reviewed Broca provenance is not canonically encoded");
  return value as unknown as ReviewedBrocaProvenance;
}

function verifyBrocaArtifactContract(
  provenance: ReviewedBrocaProvenance,
  artifactManifest: Record<string, unknown>,
): void {
  const artifacts = artifactManifest.artifacts as Array<Record<string, unknown>>;
  const byId = new Map(artifacts.map((artifact) => [String(artifact.id), artifact]));
  const requiredIds = Object.keys(provenance.expectedVersionProbes).sort();
  if (requiredIds.some((id) => !byId.has(id))) throw new Error("artifact manifest does not exactly cover required Broca binary artifact IDs");
  for (const id of requiredIds) {
    const artifact = byId.get(id)!;
    const probe = artifact.probe as Record<string, unknown> | undefined;
    if (probe?.measuredOutput !== provenance.expectedVersionProbes[id as keyof typeof provenance.expectedVersionProbes]) throw new Error(`artifact ${id} measured --version output diverges from reviewed Broca provenance`);
  }
  const buildInputs = artifactManifest.releaseBuildInputs as Record<string, Record<string, unknown>>;
  const actualInputs = Object.keys(buildInputs).sort();
  const expectedInputs = [...provenance.requiredReleaseBuildInputs].sort();
  if (canonicalJson(actualInputs) !== canonicalJson(expectedInputs)) throw new Error("artifact manifest release build inputs do not exactly cover reviewed Broca inputs");
  for (const input of provenance.requiredReleaseBuildInputs) {
    const artifactId = input.slice(0, -".sha256".length);
    const artifact = byId.get(artifactId)!;
    const binding = buildInputs[input];
    if (binding?.artifactId !== artifactId || binding.sha256 !== artifact.sha256) throw new Error(`release build input ${input} does not bind exact artifact manifest digest`);
  }
}

const VERIFIED_SANDBOX_PROBE = Symbol("verified-sandbox-probe");
export interface VerifiedSandboxProbeResult { readonly [VERIFIED_SANDBOX_PROBE]: true }
const verifiedSandboxProbes = new WeakMap<object, { artifactId: string; artifactSha256: string; output: string; argv: readonly ["--version"] }>();
const MAX_SANDBOX_PROBE_RESULTS_BYTES = 1024 * 1024;

interface SandboxProbeResultRecord {
  id: string;
  sha256: string;
  argv: ["--version"];
  output: string;
}

export function verifySandboxProbeResults(
  probeResultsBytes: Uint8Array,
  policyBytes: Uint8Array,
  stagingRoot = process.cwd(),
): ReadonlyMap<string, VerifiedSandboxProbeResult> {
  if (probeResultsBytes.byteLength > MAX_SANDBOX_PROBE_RESULTS_BYTES) throw new Error("sandbox probe results exceed the verification input limit");

  let policyText: string;
  try {
    policyText = new TextDecoder("utf-8", { fatal: true }).decode(policyBytes);
  } catch {
    throw new Error("runtime policy is not valid UTF-8");
  }
  const policy = parseVersionedText(policyText, "chaos.runtime-image-policy/v1") as unknown as RuntimeImagePolicy;

  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(probeResultsBytes)) as unknown;
  } catch (error) {
    throw new Error(`sandbox probe results are malformed JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error("sandbox probe results must be an object");
  const document = value as Record<string, unknown>;
  if (canonicalJson(Object.keys(document).sort()) !== canonicalJson(["results", "schemaVersion"])) throw new Error("sandbox probe results contain unexpected or missing fields");
  if (document.schemaVersion !== "chaos.sandbox-probe-results/v1" || !Array.isArray(document.results)) throw new Error("sandbox probe results must use chaos.sandbox-probe-results/v1");

  const reviewedBinaries = new Map(policy.runtimeArtifacts.filter((artifact) => artifact.kind !== "model").map((artifact) => [artifact.id, artifact]));
  const verified = new Map<string, VerifiedSandboxProbeResult>();
  for (const candidate of document.results) {
    if (candidate === null || typeof candidate !== "object" || Array.isArray(candidate)) throw new Error("sandbox probe result must be an object");
    const record = candidate as unknown as SandboxProbeResultRecord;
    if (canonicalJson(Object.keys(candidate).sort()) !== canonicalJson(["argv", "id", "output", "sha256"])) throw new Error("sandbox probe result contains unexpected or missing fields");
    if (typeof record.id !== "string" || !SHA256_PATTERN.test(record.sha256) || !Array.isArray(record.argv) || record.argv.length !== 1 || record.argv[0] !== "--version" || typeof record.output !== "string") {
      throw new Error("sandbox probe result has invalid id, digest, argv, or output");
    }
    if (verified.has(record.id)) throw new Error(`sandbox probe results contain duplicate artifact ${record.id}`);
    const reviewed = reviewedBinaries.get(record.id);
    if (reviewed === undefined || reviewed.probe === null) throw new Error(`sandbox probe result ${record.id} is not a reviewed binary artifact`);
    const path = resolveRuntimeArtifact(stagingRoot, reviewed.runtimeRelativePath, record.id);
    const inspection = inspectUntrustedBoundedArtifact(path, record.id, reviewed.maxBytes, true);
    const digestMatches = record.sha256 === inspection.sha256;
    if (!digestMatches) throw new Error(`sandbox probe result ${record.id} digest does not match re-derived staged bytes`);
    const token = Object.freeze({ [VERIFIED_SANDBOX_PROBE]: true as const });
    verifiedSandboxProbes.set(token, { artifactId: record.id, artifactSha256: inspection.sha256, output: record.output, argv: Object.freeze(["--version"] as const) });
    verified.set(record.id, token);
  }
  if (verified.size !== reviewedBinaries.size) throw new Error("sandbox probe results must exactly cover reviewed binary artifacts");
  return verified;
}

function readExactAt(fd: number, length: number, position: number, id: string, label: string): Buffer {
  const bytes = Buffer.allocUnsafe(length);
  let offset = 0;
  while (offset < length) {
    const count = readSync(fd, bytes, offset, length - offset, position + offset);
    if (count === 0) throw new Error(`artifact ${id} ${label} has a short read`);
    offset += count;
  }
  return bytes;
}

export const MAX_ELF_PROGRAM_HEADER_COUNT = 128;
export const MAX_ELF_PROGRAM_HEADER_BYTES = MAX_ELF_PROGRAM_HEADER_COUNT * 56;

function assertLinuxAmd64Elf(fd: number, size: number, id: string): "x86-64" {
  if (size < 64) throw new Error(`artifact ${id} ELF header is truncated`);
  const header = readExactAt(fd, 64, 0, id, "ELF header");
  const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
  const u64 = (source: DataView, offset: number): number => {
    const value = source.getBigUint64(offset, true);
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error(`artifact ${id} ELF offset exceeds safe arithmetic`);
    return Number(value);
  };
  const checkedEnd = (offset: number, length: number): number => {
    const end = offset + length;
    if (!Number.isSafeInteger(end)) throw new Error(`artifact ${id} ELF range exceeds safe arithmetic`);
    return end;
  };
  if (view.getUint32(0, false) !== 0x7f454c46 || header[4] !== 2 || header[5] !== 1 || header[6] !== 1 || ![0, 3].includes(header[7]!) || header[8] !== 0) throw new Error(`artifact ${id} ELF identification is not reviewed ELF64 little-endian v1 ABI`);
  const type = view.getUint16(16, true);
  const machine = view.getUint16(18, true);
  if (![2, 3].includes(type) || machine !== 0x3e || view.getUint32(20, true) !== 1 || view.getUint16(52, true) !== 64) throw new Error(`artifact ${id} is not a Linux amd64 executable/shared-object ELF v1`);
  const phoff = u64(view, 32);
  const shoff = u64(view, 40);
  const phentsize = view.getUint16(54, true);
  const phnum = view.getUint16(56, true);
  const shentsize = view.getUint16(58, true);
  const shnum = view.getUint16(60, true);
  const shstrndx = view.getUint16(62, true);
  const phsize = phnum * phentsize;
  if (phnum > MAX_ELF_PROGRAM_HEADER_COUNT || phsize > MAX_ELF_PROGRAM_HEADER_BYTES) throw new Error(`artifact ${id} ELF program-header table exceeds reviewed absolute cap`);
  if (phoff < 64 || phentsize !== 56 || phnum < 1 || phnum === 0xffff || checkedEnd(phoff, phsize) > size) throw new Error(`artifact ${id} ELF program-header table is invalid or truncated`);
  if ((shoff === 0 && (shnum !== 0 || shstrndx !== 0)) || (shoff !== 0 && (shentsize !== 64 || shnum === 0 || shstrndx === 0xffff || checkedEnd(shoff, shnum * shentsize) > size))) throw new Error(`artifact ${id} ELF section-header table is invalid or uses unsupported extended numbering`);
  const programHeaders = readExactAt(fd, phsize, phoff, id, "ELF program-header table");
  const programView = new DataView(programHeaders.buffer, programHeaders.byteOffset, programHeaders.byteLength);
  let loadSegments = 0;
  for (let index = 0; index < phnum; index += 1) {
    const offset = index * phentsize;
    if (programView.getUint32(offset, true) !== 1) continue;
    loadSegments += 1;
    const fileOffset = u64(programView, offset + 8);
    const virtualAddress = u64(programView, offset + 16);
    const fileSize = u64(programView, offset + 32);
    const memorySize = u64(programView, offset + 40);
    const alignment = u64(programView, offset + 48);
    if (fileSize > memorySize || checkedEnd(fileOffset, fileSize) > size || (alignment > 1 && (!Number.isSafeInteger(alignment) || !Number.isInteger(Math.log2(alignment)) || virtualAddress % alignment !== fileOffset % alignment))) throw new Error(`artifact ${id} ELF PT_LOAD segment is invalid or out of bounds`);
  }
  if (loadSegments === 0) throw new Error(`artifact ${id} ELF has no PT_LOAD segment`);
  return "x86-64";
}

export interface ArtifactMetadataSnapshot {
  dev: bigint;
  ino: bigint;
  size: bigint;
  mtimeNs: bigint;
  ctimeNs: bigint;
  modePermissions: bigint;
  nlink: bigint;
  blocks: bigint;
  sparse: boolean;
}

function artifactMetadataSnapshot(stats: { dev: bigint; ino: bigint; size: bigint; mtimeNs: bigint; ctimeNs: bigint; mode: bigint; nlink: bigint; blocks: bigint }): ArtifactMetadataSnapshot {
  return {
    dev: stats.dev,
    ino: stats.ino,
    size: stats.size,
    mtimeNs: stats.mtimeNs,
    ctimeNs: stats.ctimeNs,
    modePermissions: stats.mode & 0o7777n,
    nlink: stats.nlink,
    blocks: stats.blocks,
    sparse: stats.blocks * 512n < stats.size,
  };
}

export function assertArtifactMetadataStable(expected: ArtifactMetadataSnapshot, observed: ArtifactMetadataSnapshot, id: string, phase: string): void {
  if (observed.nlink !== 1n) throw new Error(`artifact ${id} must have exactly one hard link`);
  if ((observed.modePermissions & ~0o777n) !== 0n) throw new Error(`artifact ${id} has unsupported special permission bits`);
  if (observed.sparse) throw new Error(`artifact ${id} has sparse allocation`);
  const fields = ["dev", "ino", "size", "mtimeNs", "ctimeNs", "modePermissions", "nlink", "blocks", "sparse"] as const;
  const changes = fields
    .filter((field) => observed[field] !== expected[field])
    .map((field) => `${field} expected=${expected[field]} observed=${observed[field]}`);
  if (changes.length > 0) throw new Error(`artifact ${id} metadata changed ${phase}: ${changes.join(", ")}`);
}

interface BoundedArtifactInspection { sha256: string; size: number; mode: number; elfMachine?: "x86-64" }

export function inspectUntrustedBoundedArtifact(path: string, id: string, maxBytes: number, inspectElf: boolean): BoundedArtifactInspection {
  const beforeStats = lstatSync(path, { bigint: true });
  if (!beforeStats.isFile() || beforeStats.isSymbolicLink()) throw new Error(`staged artifact ${id} is not a regular non-symlink file`);
  const before = artifactMetadataSnapshot(beforeStats);
  if (before.size < 1n || before.size > BigInt(maxBytes)) throw new Error(`artifact ${id} size exceeds reviewed maxBytes policy`);
  assertArtifactMetadataStable(before, before, id, "before open");
  const noFollow = (fsConstants as unknown as Record<string, number>).O_NOFOLLOW ?? 0;
  const fd = openSync(path, fsConstants.O_RDONLY | noFollow);
  let digest: string | undefined;
  let elfMachine: "x86-64" | undefined;
  let operationError: unknown;
  try {
    const openedStats = fstatSync(fd, { bigint: true });
    if (!openedStats.isFile()) throw new Error(`artifact ${id} opened descriptor is not a regular file`);
    const opened = artifactMetadataSnapshot(openedStats);
    assertArtifactMetadataStable(before, opened, id, "between lstat and open");
    const size = Number(opened.size);
    const hash = createHash("sha256");
    const chunk = Buffer.allocUnsafe(Math.min(64 * 1024, size));
    let position = 0;
    while (position < size) {
      const requested = Math.min(chunk.byteLength, size - position, maxBytes - position);
      if (requested < 1) throw new Error(`artifact ${id} stream exceeds reviewed maxBytes policy`);
      const count = readSync(fd, chunk, 0, requested, position);
      if (count === 0) throw new Error(`artifact ${id} content has a short read`);
      hash.update(chunk.subarray(0, count));
      position += count;
    }
    digest = hash.digest("hex");
    elfMachine = inspectElf ? assertLinuxAmd64Elf(fd, size, id) : undefined;
  } catch (error) {
    operationError = error;
  }
  let after: ArtifactMetadataSnapshot | undefined;
  let driftError: unknown;
  try {
    const afterStats = fstatSync(fd, { bigint: true });
    if (!afterStats.isFile()) throw new Error(`artifact ${id} opened descriptor stopped being a regular file`);
    after = artifactMetadataSnapshot(afterStats);
    assertArtifactMetadataStable(before, after, id, "during bounded inspection");
  } catch (error) {
    driftError = error;
  } finally {
    closeSync(fd);
  }
  if (driftError !== undefined) throw driftError;
  if (operationError !== undefined) throw operationError;
  return { sha256: digest!, size: Number(after!.size), mode: Number(after!.modePermissions & 0o777n), ...(elfMachine === undefined ? {} : { elfMachine }) };
}

function assertRuntimeRelativePath(path: string, id: string): void {
  if (isAbsolute(path) || path.includes("\\") || path.split("/").some((segment) => segment === "" || segment === "." || segment === "..") || posix.normalize(path) !== path) {
    throw new Error(`artifact ${id} runtime path must be normalized and relative`);
  }
}

function assertNoSymlinkComponents(canonicalRoot: string, candidate: string, id: string): void {
  const relative = candidate.slice(canonicalRoot.length + 1); let current = canonicalRoot;
  for (const component of relative.split(sep)) { current = resolve(current, component); if (lstatSync(current).isSymbolicLink()) throw new Error(`artifact ${id} uses symlinked staging/runtime path component`); }
}

function resolveRuntimeArtifact(root: string, relativePath: string, id: string): string {
  assertRuntimeRelativePath(relativePath, id);
  const canonicalRoot = realpathSync(resolve(root));
  const candidate = resolve(canonicalRoot, relativePath);
  assertNoSymlinkComponents(canonicalRoot, candidate, id);
  const canonicalCandidate = realpathSync(candidate);
  if (!canonicalCandidate.startsWith(`${canonicalRoot}${sep}`)) throw new Error(`artifact ${id} escapes trusted root`);
  const direct = lstatSync(candidate);
  if (direct.isSymbolicLink() || canonicalCandidate !== candidate) throw new Error(`artifact ${id} uses a symlinked runtime path`);
  if (!direct.isFile()) throw new Error(`artifact ${id} is not a regular file`);
  return candidate;
}

function verifyRetainedGitHubReleaseEvidence(value: unknown, policy: RuntimeImagePolicy, archiveBytes: Uint8Array): VerifiedGitHubRelease {
  validateVersionedDocument(policy, "chaos.runtime-image-policy/v1");
  validateVersionedDocument(value, "chaos.github-release-evidence/v1");
  const evidence = value as GitHubReleaseEvidence;
  if (evidence.repository !== policy.release.repository) throw new Error("GitHub release repository does not match reviewed runtime policy");
  if (evidence.workflowPath !== policy.release.workflowPath) throw new Error("GitHub release workflow path does not match reviewed runtime policy");
  if (evidence.workflowBlobSha256 !== policy.release.workflowBlobSha256) throw new Error("GitHub workflow blob digest does not match reviewed runtime policy");
  if (!policy.release.allowedHeadRefs.includes(evidence.headRef)) throw new Error("GitHub release head ref is not allowed by reviewed runtime policy");
  if (evidence.artifact.runId !== evidence.runId) throw new Error("GitHub artifact is not owned by the exact approved run attempt");
  if (evidence.artifact.name !== policy.release.artifactName) throw new Error("GitHub artifact name does not match reviewed runtime policy");
  const observedArchiveSha256 = sha256(archiveBytes);
  if (evidence.downloadedArchiveSha256 !== observedArchiveSha256 || evidence.artifact.apiDigest !== `sha256:${observedArchiveSha256}` || evidence.archiveDownload.responseSha256 !== observedArchiveSha256 || evidence.archiveDownload.size !== archiveBytes.byteLength) throw new Error("downloaded release archive does not match GitHub API digest and retained download evidence");

  const responseDigests: Record<string, string> = {};
  const responses: Record<string, unknown> = {};
  const repositoryApi = `https://api.github.com/repos/${evidence.repository}`;
  const expectedUrls: Record<string, string> = {
    run: `${repositoryApi}/actions/runs/${evidence.runId}`,
    attempt: `${repositoryApi}/actions/runs/${evidence.runId}/attempts/1`,
    workflowBlob: `${repositoryApi}/contents/${evidence.workflowPath}?ref=${evidence.headSha}`,
    deployment: `${repositoryApi}/deployments/${evidence.deploymentId}`,
    deploymentStatus: `${repositoryApi}/deployments/${evidence.deploymentId}/statuses?per_page=100`,
    approval: `${repositoryApi}/actions/runs/${evidence.runId}/approvals`,
    artifact: `${repositoryApi}/actions/artifacts/${evidence.artifact.id}`,
  };
  for (const [name, response] of Object.entries(evidence.apiResponses)) {
    if (response.method !== "GET" || response.status !== 200 || response.url !== expectedUrls[name] || response.requestHeaders.accept !== "application/vnd.github+json" || response.requestHeaders["x-github-api-version"] !== "2022-11-28" || response.responseHeaders["x-github-api-version-selected"] !== "2022-11-28") throw new Error(`GitHub ${name} retained HTTP exchange does not match the exact authenticated endpoint`);
    const bytes = Buffer.from(response.bodyBase64, "base64");
    if (bytes.toString("base64") !== response.bodyBase64 || sha256(bytes) !== response.bodySha256) throw new Error(`GitHub ${name} API response body does not match retained digest`);
    try { responses[name] = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as unknown; } catch { throw new Error(`GitHub ${name} API response is malformed JSON`); }
    responseDigests[name] = response.bodySha256;
  }
  const run = responses.run as { id?: unknown; run_attempt?: unknown; event?: unknown; head_sha?: unknown; head_branch?: unknown; head_repository?: { full_name?: unknown }; path?: unknown; conclusion?: unknown };
  if (run.id !== evidence.runId || run.run_attempt !== 1 || run.event !== "workflow_dispatch" || run.head_sha !== evidence.headSha || `refs/heads/${String(run.head_branch)}` !== evidence.headRef || run.head_repository?.full_name !== evidence.repository || run.path !== evidence.workflowPath || run.conclusion !== "success") throw new Error("GitHub Actions run response does not bind the approved release run");
  const attempt = responses.attempt as typeof run;
  // GitHub's artifact response has no run_attempt field, so the generic run must still be on attempt 1 and independently match the immutable attempt-1 endpoint.
  if (attempt.id !== run.id || attempt.run_attempt !== 1 || attempt.event !== run.event || attempt.head_sha !== run.head_sha || attempt.head_branch !== run.head_branch || attempt.head_repository?.full_name !== run.head_repository?.full_name || attempt.path !== run.path || attempt.conclusion !== run.conclusion) throw new Error("GitHub attempt-1 response does not exactly match the current approved run");
  const workflow = responses.workflowBlob as { type?: unknown; encoding?: unknown; content?: unknown; path?: unknown };
  const workflowBytes = typeof workflow.content === "string" ? Buffer.from(workflow.content.replace(/\\n/g, ""), "base64") : Buffer.alloc(0);
  if (workflow.type !== "file" || workflow.encoding !== "base64" || workflow.path !== evidence.workflowPath || sha256(workflowBytes) !== evidence.workflowBlobSha256) throw new Error("GitHub workflow content response does not bind exact reviewed workflow bytes");
  const deployment = responses.deployment as { id?: unknown; ref?: unknown; sha?: unknown; environment?: unknown; performed_via_github_app?: { slug?: unknown }; payload?: unknown };
  const bareRef = evidence.headRef.replace("refs/heads/", "");
  if (deployment.id !== evidence.deploymentId || ![evidence.headRef, bareRef, evidence.headSha].includes(String(deployment.ref)) || deployment.sha !== evidence.headSha || deployment.environment !== "chaos-release" || deployment.performed_via_github_app?.slug !== "github-actions") throw new Error("GitHub deployment response does not bind exact head/environment/GitHub Actions app");
  if (evidence.apiResponses.deploymentStatus.responseHeaders.link?.includes('rel="next"')) throw new Error("GitHub deployment status evidence is paginated and incomplete");
  const deploymentStatuses = responses.deploymentStatus as Array<{ state?: unknown; environment?: unknown; deployment_url?: unknown }>;
  if (!Array.isArray(deploymentStatuses) || !deploymentStatuses.some((status) => status.state === "success" && status.environment === "chaos-release" && status.deployment_url === `${repositoryApi}/deployments/${evidence.deploymentId}`)) throw new Error("GitHub deployment status history lacks exact successful protected deployment");
  const approvals = responses.approval as Array<{ state?: unknown; environments?: Array<{ name?: unknown }>; user?: { login?: unknown; type?: unknown } }>;
  if (!Array.isArray(approvals) || !approvals.some((review) => review.state === "approved" && review.environments?.some((environment) => environment.name === "chaos-release") && review.user?.login === evidence.environmentApproval.reviewerLogin && review.user.type === "User")) throw new Error("GitHub workflow review history lacks exact human environment approval");
  const artifact = responses.artifact as { id?: unknown; name?: unknown; expired?: unknown; digest?: unknown; workflow_run?: { id?: unknown; head_sha?: unknown; head_branch?: unknown } };
  if (artifact.id !== evidence.artifact.id || artifact.name !== evidence.artifact.name || artifact.expired !== false || artifact.digest !== evidence.artifact.apiDigest || artifact.workflow_run?.id !== evidence.runId || artifact.workflow_run.head_sha !== evidence.headSha || `refs/heads/${String(artifact.workflow_run.head_branch)}` !== evidence.headRef) throw new Error("GitHub artifact response does not bind exact run ownership and archive digest");
  const verified = Object.freeze({ [VERIFIED_GITHUB_RELEASE]: true as const }); verifiedGitHubReleases.set(verified, { evidence: structuredClone(evidence), archiveSha256: observedArchiveSha256, archiveBytes: Uint8Array.from(archiveBytes), apiResponseSha256: Object.freeze({ ...responseDigests }) }); return verified;
}

export interface GitHubReleaseRetrievalRequest { runId: number; artifactId: number; deploymentId: number; token: string }

export async function retrieveVerifiedGitHubRelease(policy: RuntimeImagePolicy, request: GitHubReleaseRetrievalRequest): Promise<VerifiedGitHubRelease> {
  validateVersionedDocument(policy, "chaos.runtime-image-policy/v1");
  const api = `https://api.github.com/repos/${policy.release.repository}`;
  const urls = { run: `${api}/actions/runs/${request.runId}`, attempt: `${api}/actions/runs/${request.runId}/attempts/1`, workflowBlob: "", deployment: `${api}/deployments/${request.deploymentId}`, deploymentStatus: `${api}/deployments/${request.deploymentId}/statuses?per_page=100`, approval: `${api}/actions/runs/${request.runId}/approvals`, artifact: `${api}/actions/artifacts/${request.artifactId}` };
  const requestHeaders = { accept: "application/vnd.github+json" as const, "x-github-api-version": "2022-11-28" as const };
  const exchanges = {} as GitHubReleaseEvidence["apiResponses"];
  const bodies: Record<string, unknown> = {};
  const fetchExchange = async (name: keyof typeof urls, url: string): Promise<void> => {
    const response = await fetch(url, { method: "GET", headers: { Accept: requestHeaders.accept, "X-GitHub-Api-Version": requestHeaders["x-github-api-version"], Authorization: `Bearer ${request.token}` } });
    const bytes = Buffer.from(await response.arrayBuffer()); if (response.status !== 200) throw new Error(`GitHub ${name} API returned ${response.status}`);
    try { bodies[name] = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as unknown; } catch { throw new Error(`GitHub ${name} API returned malformed JSON`); }
    const selected = response.headers.get("x-github-api-version-selected"); const etag = response.headers.get("etag"); const contentType = response.headers.get("content-type"); if (selected !== "2022-11-28" || etag === null || contentType === null) throw new Error(`GitHub ${name} response lacks retained version/content headers`);
    const link = response.headers.get("link"); exchanges[name] = { method: "GET", url, status: 200, requestHeaders, responseHeaders: { "content-type": contentType, "x-github-api-version-selected": selected, etag, ...(link === null ? {} : { link }) }, bodyBase64: bytes.toString("base64"), bodySha256: sha256(bytes) };
  };
  await fetchExchange("run", urls.run); const run = bodies.run as { run_attempt?: unknown; head_sha: string; head_branch: string };
  if (run.run_attempt !== 1) throw new Error("GitHub release run has been rerun; only current attempt 1 is admissible");
  urls.workflowBlob = `${api}/contents/${policy.release.workflowPath}?ref=${run.head_sha}`;
  for (const name of ["attempt", "workflowBlob", "deployment", "deploymentStatus", "approval", "artifact"] as const) await fetchExchange(name, urls[name]);
  const workflow = bodies.workflowBlob as { content: string }; const workflowBytes = Buffer.from(workflow.content.replace(/\\n/g, ""), "base64");
  const approvals = bodies.approval as Array<{ state: string; environments: Array<{ name: string }>; user: { login: string; type: string } }>;
  const approval = approvals.find((entry) => entry.state === "approved" && entry.environments.some((environment) => environment.name === "chaos-release") && entry.user.type === "User"); if (approval === undefined) throw new Error("GitHub workflow review history has no human chaos-release approval");
  const artifact = bodies.artifact as { id: number; name: string; expired: boolean; digest: string }; if (artifact.expired) throw new Error("GitHub artifact is expired");
  const archiveEndpoint = `${api}/actions/artifacts/${request.artifactId}/zip`;
  const redirect = await fetch(archiveEndpoint, { method: "GET", redirect: "manual", headers: { Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", Authorization: `Bearer ${request.token}` } });
  if (redirect.status !== 302) throw new Error(`GitHub artifact archive endpoint returned ${redirect.status} instead of authenticated redirect`);
  const location = redirect.headers.get("location"); if (location === null) throw new Error("GitHub artifact redirect lacks signed blob location"); const redirectUrl = new URL(location); if (redirectUrl.protocol !== "https:" || redirectUrl.origin === new URL(api).origin) throw new Error("GitHub artifact redirect must target a distinct HTTPS blob origin");
  const archiveResponse = await fetch(location, { method: "GET", redirect: "error", headers: { Accept: "application/octet-stream" } }); if (archiveResponse.status !== 200) throw new Error(`GitHub signed artifact blob returned ${archiveResponse.status}`);
  const declaredLength = archiveResponse.headers.get("content-length"); if (declaredLength !== null && (!/^\d+$/.test(declaredLength) || Number(declaredLength) > policy.archiveLimits.maxArchiveBytes)) throw new Error("GitHub artifact archive declared length exceeds reviewed maximum");
  if (archiveResponse.body === null) throw new Error("GitHub artifact archive response has no body"); const reader = archiveResponse.body.getReader(); const chunks: Uint8Array[] = []; let archiveSize = 0;
  for (;;) { const part = await reader.read(); if (part.done) break; archiveSize += part.value.byteLength; if (archiveSize > policy.archiveLimits.maxArchiveBytes) { await reader.cancel(); throw new Error("GitHub artifact archive stream exceeds reviewed maximum"); } chunks.push(Uint8Array.from(part.value)); }
  const blobContentType = archiveResponse.headers.get("content-type"); if (blobContentType === null) throw new Error("GitHub artifact blob lacks Content-Type"); const normalizedMediaType = blobContentType.split(";", 1)[0]!.trim().toLowerCase(); if (!policy.archiveMediaTypes.includes(normalizedMediaType)) throw new Error(`GitHub artifact blob Content-Type is not reviewed: ${blobContentType}`);
  const archiveBytes = Buffer.concat(chunks.map((chunk) => Buffer.from(chunk)), archiveSize); const archiveSha256 = sha256(archiveBytes); const locationHeaderSha256 = sha256(Buffer.from(location));
  const evidence: GitHubReleaseEvidence = { schemaVersion: "chaos.github-release-evidence/v1", repository: policy.release.repository, workflowPath: policy.release.workflowPath, workflowBlobSha256: sha256(workflowBytes), event: "workflow_dispatch", runId: request.runId, runAttempt: 1, headSha: run.head_sha, headRef: `refs/heads/${run.head_branch}`, conclusion: "success", environmentApproval: { environment: "chaos-release", approved: true, reviewerLogin: approval.user.login, reviewerType: "User" }, deploymentId: request.deploymentId, artifact: { id: artifact.id, name: artifact.name, runId: request.runId, expired: false, apiDigest: artifact.digest }, downloadedArchiveSha256: archiveSha256, archiveDownload: { apiEndpoint: archiveEndpoint, redirectStatus: 302, redirectOrigin: redirectUrl.origin, locationHeaderSha256, blobStatus: 200, blobContentType, responseSha256: archiveSha256, size: archiveBytes.byteLength }, apiResponses: exchanges };
  return verifyRetainedGitHubReleaseEvidence(evidence, policy, archiveBytes);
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
  if (path.length === 0 || path.startsWith("/") || path.includes("\\") || path.split("/").some((segment) => segment === "" || segment === "." || segment === "..")) throw new Error(`archive member path is unsafe: ${path}`);
  if (path.normalize("NFC") !== path) throw new Error(`archive member path is not canonical NFC: ${path}`);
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

function immutableByteMap(source: ReadonlyMap<string, Uint8Array>): ReadonlyMap<string, Uint8Array> {
  const stored = new Map([...source].map(([path, bytes]) => [path, Uint8Array.from(bytes)]));
  let view: ReadonlyMap<string, Uint8Array>;
  const byteMapView = {
    get size() { return stored.size; },
    has(path: string) { return stored.has(path); },
    get(path: string) { const bytes = stored.get(path); return bytes === undefined ? undefined : Uint8Array.from(bytes); },
    *entries(): IterableIterator<[string, Uint8Array]> { for (const [path, bytes] of stored) yield [path, Uint8Array.from(bytes)]; },
    *keys(): IterableIterator<string> { yield* stored.keys(); },
    *values(): IterableIterator<Uint8Array> { for (const bytes of stored.values()) yield Uint8Array.from(bytes); },
    forEach(callback: (value: Uint8Array, key: string, map: ReadonlyMap<string, Uint8Array>) => void, thisArg?: unknown) { for (const [path, bytes] of stored) callback.call(thisArg, Uint8Array.from(bytes), path, view); },
    [Symbol.iterator](): IterableIterator<[string, Uint8Array]> { return this.entries(); },
  };
  view = Object.freeze(byteMapView) as unknown as ReadonlyMap<string, Uint8Array>;
  return view;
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
    if (readU16(bytes, cursor + 34, "central disk start") !== 0) throw new Error("release archive central entry spans a nonzero disk");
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
  let remainingExpandedBytes = policy.archiveLimits.maxExpandedBytes;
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
    const memberBudget = Math.min(entry.size, remainingExpandedBytes);
    const extracted = method === 0 ? Buffer.from(compressed) : inflateRawSync(compressed, { maxOutputLength: memberBudget });
    remainingExpandedBytes -= extracted.byteLength;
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
     policy.archiveMembers.checkoutProvenance,
     policy.archiveMembers.brocaProvenance,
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
  const storedArchive = Uint8Array.from(bytes);
  const immutableIndex = Object.freeze({ ...index, entries: Object.freeze(index.entries.map((entry) => Object.freeze({ ...entry }))) }) as unknown as ExtractionIndex;
  return Object.freeze({
    get archiveBytes() { return Uint8Array.from(storedArchive); },
    index: immutableIndex,
    members: immutableByteMap(members),
  });
}

const VERIFIED_RELEASE_MANIFEST = Symbol("verified-release-manifest");
interface VerifiedReleaseManifestState { manifest: Record<string, unknown>; manifestBytes: Uint8Array; sourceLockBytes: Uint8Array; artifactManifestBytes: Uint8Array; memberSha256: Readonly<Record<string, string>>; bundle: ExtractedReleaseBundle; policyBytes: Uint8Array; capabilityBytes: Uint8Array }
const verifiedReleaseManifests = new WeakMap<object, VerifiedReleaseManifestState>();
export interface VerifiedReleaseManifest { readonly [VERIFIED_RELEASE_MANIFEST]: true }
export function inspectVerifiedReleaseManifest(token: VerifiedReleaseManifest): Omit<VerifiedReleaseManifestState, "bundle"> { const state = verifiedReleaseManifests.get(token); if (state === undefined) throw new Error("unrecognized verified release token"); return { manifest: structuredClone(state.manifest), manifestBytes: Uint8Array.from(state.manifestBytes), sourceLockBytes: Uint8Array.from(state.sourceLockBytes), artifactManifestBytes: Uint8Array.from(state.artifactManifestBytes), memberSha256: { ...state.memberSha256 }, policyBytes: Uint8Array.from(state.policyBytes), capabilityBytes: Uint8Array.from(state.capabilityBytes) }; }

export function verifyReleaseManifest(verifiedRelease: VerifiedGitHubRelease, policy: RuntimeImagePolicy): VerifiedReleaseManifest {
  const githubState = verifiedGitHubReleases.get(verifiedRelease); if (githubState === undefined) throw new Error("release manifest requires authenticated GitHub release evidence");
  const bundle = extractDeterministicReleaseBundle(Uint8Array.from(githubState.archiveBytes), policy);
  const authority = githubState.evidence;
  if (bundle.index.archiveSha256 !== githubState.archiveSha256 || githubState.archiveSha256 !== authority.downloadedArchiveSha256) throw new Error("extraction index is not bound to authenticated archive bytes");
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
  const checkoutBytes = member(policy.archiveMembers.checkoutProvenance);
  const brocaBytes = member(policy.archiveMembers.brocaProvenance);
  const broca = verifyReviewedBrocaProvenance(brocaBytes, policy.contentDigests.brocaProvenanceSha256);
  if (sha256(brocaBytes) !== manifest.brocaProvenanceSha256) throw new Error("release manifest does not bind exact reviewed Broca provenance bytes");
  const checkoutRecord = parseExactJson(checkoutBytes, "chaos.checkout-record/v1", "archived checkout provenance");
  const checkoutRows = checkoutRecord.checkouts as Array<Record<string, unknown>>;
  if (new Set(checkoutRows.map((entry) => String(entry.sourceRepository))).size !== checkoutRows.length) throw new Error("checkout provenance contains duplicate repository rows");
  if (sourceLock.checkoutRecordSha256 !== sha256(checkoutBytes) || manifest.checkoutRecordSha256 !== sha256(checkoutBytes)) throw new Error("source lock/release manifest do not bind exact checkout provenance bytes");
  const checkoutByRepository = new Map(checkoutRows.map((entry) => [String(entry.sourceRepository), entry]));
  const reviewedByRepository = new Map(policy.sourceRepositories.map((entry) => [entry.repository, entry]));
  if (reviewedByRepository.size !== policy.sourceRepositories.length) throw new Error("runtime policy contains duplicate source repositories");
  if (checkoutByRepository.size !== reviewedByRepository.size || [...reviewedByRepository.keys()].some((repository) => !checkoutByRepository.has(repository))) throw new Error("checkout provenance repository coverage does not exactly match reviewed policy");
  for (const [repository, reviewed] of reviewedByRepository) {
    const checkout = checkoutByRepository.get(repository)!;
    if (!checkoutOriginMatchesPin(repository, reviewed.kind === "harness-self" ? authority.headSha : reviewed.headSha!, { sourceRepository: checkout.sourceRepository, originUrl: checkout.originUrl, observedGitSha: checkout.observedGitSha }) || checkout.cleanTrackedAndUntracked !== true || checkout.recursiveSubmodulesClean !== true || checkout.detachedHead !== true) throw new Error(`checkout ${repository} lacks exact clean detached origin authority`);
    if (reviewed.kind === "harness-self") { if (checkout.observedGitSha !== authority.headSha) throw new Error("harness checkout head does not match authenticated GitHub run head"); }
    else if (checkout.observedGitSha !== reviewed.headSha || (reviewed.treeSha !== undefined && checkout.headTreeSha !== reviewed.treeSha) || (reviewed.tag !== undefined && (checkout.declaredTag !== reviewed.tag || checkout.observedTagCommitSha !== reviewed.headSha))) throw new Error(`dependency checkout ${repository} diverges from reviewed head/tree/tag`);
  }
  validateSourceLock(sourceLock, policy, policySha256, broca);
  for (const source of sourceLock.repositories as Array<Record<string, unknown>>) { const checkout = checkoutByRepository.get(String(source.repository)); if (checkout === undefined || source.headSha !== checkout.observedGitSha || source.treeSha !== checkout.headTreeSha || source.clean !== checkout.cleanTrackedAndUntracked || (source.tag ?? null) !== (checkout.declaredTag ?? null) || (source.tagCommitSha ?? null) !== (checkout.observedTagCommitSha ?? null)) throw new Error(`source lock ${String(source.repository)} diverges from checkout provenance`); }
  const artifactBytes = member(policy.archiveMembers.artifacts);
  const artifactManifest = parseExactJson(artifactBytes, "chaos.artifact-manifest/v1", "archived artifact manifest");
  verifyBrocaArtifactContract(broca, artifactManifest);
  if (artifactManifest.runtimeImagePolicySha256 !== policySha256 || artifactManifest.sourceLockSha256 !== sha256(sourceLockBytes) || artifactManifest.recipeSha256 !== policy.recipeSha256) {
    throw new Error("archived artifact manifest does not join exact policy/source-lock/recipe bytes");
  }
  const sourceRepositories = validateSourceLock(sourceLock, policy, policySha256, broca);
  verifyExactArtifactPolicy(artifactManifest.artifacts as Array<Record<string, unknown>>, policy);
  for (const artifact of artifactManifest.artifacts as Array<Record<string, unknown>>) {
    if (artifact.kind === "source-built-binary") {
      const source = sourceRepositories.get(String(artifact.sourceRepository));
      if (source === undefined || source.headSha !== artifact.sourceHeadSha) throw new Error(`released artifact ${String(artifact.id)} does not join exact source-lock repository/head`);
    }
    if ((artifact.kind === "released-binary" && artifact.sha256 !== artifact.releaseAssetSha256) || (artifact.kind === "model" && artifact.sha256 !== artifact.originSha256)) throw new Error(`released artifact ${String(artifact.id)} byte digest does not join release/model origin`);
  }
  const capabilityManifest = validateCapabilityManifest(parseVersionedText(new TextDecoder().decode(member(policy.archiveMembers.capability)), "chaos.capability-manifest/v1"));
  const scenarioCatalog = parseVersionedText(new TextDecoder().decode(member(policy.archiveMembers.scenario)), "chaos.scenario-catalog/v1");
  const workloadCatalog = parseVersionedText(new TextDecoder().decode(member(policy.archiveMembers.workload)), "chaos.workload-catalog/v1");
  const scenarioRows = scenarioCatalog.scenarios as Array<Record<string, unknown>>;
  const workloads = workloadCatalog.workloads as Array<Record<string, unknown>>;
  const workloadById = new Map(workloads.map((workload) => [String(workload.id), workload]));
  const artifactIds = new Set((artifactManifest.artifacts as Array<Record<string, unknown>>).map((artifact) => String(artifact.id)));
  const scenarioIds = scenarioRows.map((scenario) => String(scenario.id));
  const capabilityScenarioIds = capabilityManifest.scenarios.map((scenario) => scenario.id);
  const templateIds = Object.keys(policy.archiveMembers.scenarioTemplates);
  const expectedScenarioIds = [...APPROVED_SCENARIO_IDS].sort();
  if (scenarioRows.length !== APPROVED_SCENARIO_IDS.length || new Set(scenarioIds).size !== scenarioRows.length || canonicalJson([...scenarioIds].sort()) !== canonicalJson(expectedScenarioIds) || canonicalJson([...capabilityScenarioIds].sort()) !== canonicalJson(expectedScenarioIds) || canonicalJson([...templateIds].sort()) !== canonicalJson(expectedScenarioIds)) throw new Error("scenario catalog, capability manifest, and template policy must exactly cover 23 unique approved scenario IDs");
  if (new Set(Object.values(policy.archiveMembers.scenarioTemplates)).size !== templateIds.length) throw new Error("scenario template policy paths must be one-to-one");
  const workloadIds = workloads.map((workload) => String(workload.id));
  const commandIds = Object.keys(policy.archiveMembers.workloadCommands);
  if (workloadById.size !== workloads.length || canonicalJson([...workloadIds].sort()) !== canonicalJson([...commandIds].sort())) throw new Error("workload catalog IDs must be unique and exactly match workload command policy keys");
  if (new Set(Object.values(policy.archiveMembers.workloadCommands)).size !== commandIds.length) throw new Error("workload command policy paths must be one-to-one");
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
  const referencedWorkloadIds = [...new Set(scenarioRows.map((scenario) => String(scenario.workloadId)))].sort();
  if (canonicalJson(referencedWorkloadIds) !== canonicalJson([...workloadById.keys()].sort())) throw new Error("scenario catalog workload references do not exactly cover workload catalog IDs");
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
  const verified = Object.freeze({ [VERIFIED_RELEASE_MANIFEST]: true as const });
  verifiedReleaseManifests.set(verified, { manifest: structuredClone(manifest), manifestBytes: Uint8Array.from(manifestBytes), sourceLockBytes: Uint8Array.from(sourceLockBytes), artifactManifestBytes: Uint8Array.from(artifactBytes), memberSha256: Object.freeze(Object.fromEntries([...bundle.members.entries()].map(([path, bytes]) => [path, sha256(bytes)]))), bundle, policyBytes: Uint8Array.from(archivedPolicyBytes), capabilityBytes: Uint8Array.from(member(policy.archiveMembers.capability)) }); return verified;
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

type KnownProvenanceSchema = "chaos.checkout-record/v1" | "chaos.source-lock/v1" | "chaos.artifact-manifest/v1" | "chaos.runtime-image-policy/v1" | "chaos.github-release-evidence/v1";

const HARNESS_SOURCE_REPOSITORY = "https://github.com/cortexkit/cortexkit-e2e";

function requireBrocaSubconsciousCompatibility(
  sourceLock: SourceLock,
  reviewedPins: ReviewedSourcePins,
  brocaProvenance: ReviewedBrocaProvenance,
): void {
  const compatibility = brocaProvenance.subconsciousCompatibility;
  const sourcePin = reviewedPins.repositories.find((pin) => pin.repository === compatibility.repository);
  const lockedRepository = sourceLock.repositories.find((repository) => repository.repository === compatibility.repository);
  if (
    sourcePin?.headSha !== compatibility.headSha
    || lockedRepository?.headSha !== compatibility.headSha
  ) {
    throw new Error("source lock Subconscious repository/head does not match reviewed Broca compatibility");
  }
}

function requireExactReviewedSourceRepositories(sourceLock: SourceLock, reviewedPins: ReviewedSourcePins): void {
  const expectedRepositories = [HARNESS_SOURCE_REPOSITORY, ...reviewedPins.repositories.map((pin) => pin.repository)];
  if (canonicalJson(sourceLock.repositories.map((entry) => entry.repository)) !== canonicalJson(expectedRepositories)) {
    throw new Error("sourceLock repositories must exactly match the reviewed source pins plus the harness");
  }
  for (const [index, pin] of reviewedPins.repositories.entries()) {
    const observed = sourceLock.repositories[index + 1]!;
    if (observed.headSha !== pin.headSha || (observed.tag ?? null) !== (pin.tag ?? null) || (pin.tag !== undefined && observed.tagCommitSha !== pin.headSha)) {
      throw new Error(`sourceLock repository ${pin.repository} does not match the reviewed source pin`);
    }
  }
}

function compileVerifiedSourceLock(
  value: unknown,
  reviewedSourcePins: unknown,
  brocaProvenance: ReviewedBrocaProvenance,
): SourceLock {
  const sourceLock = validateVersionedDocument(value, "chaos.source-lock/v1") as unknown as SourceLock;
  const reviewedPins = validateReviewedSourcePins(reviewedSourcePins);
  const embeddedPins = validateReviewedSourcePins(sourceLock.sourceProvenance);
  if (canonicalJson(embeddedPins) !== canonicalJson(reviewedPins)) {
    throw new Error("sourceLock sourceProvenance does not match the reviewed source pins");
  }
  requireExactReviewedSourceRepositories(sourceLock, reviewedPins);
  requireBrocaSubconsciousCompatibility(sourceLock, reviewedPins, brocaProvenance);
  return structuredClone(sourceLock);
}

export function compileSourceLock(
  value: unknown,
  reviewedSourcePins: unknown,
  brocaProvenanceBytes: Uint8Array,
): SourceLock {
  const brocaProvenance = verifyReviewedBrocaProvenance(brocaProvenanceBytes);
  return compileVerifiedSourceLock(value, reviewedSourcePins, brocaProvenance);
}

function validateSourceLock(
  sourceLockValue: Record<string, unknown>,
  policy: RuntimeImagePolicy,
  policySha256: string,
  brocaProvenance: ReviewedBrocaProvenance,
): Map<string, Record<string, unknown>> {
  const sourceLock = compileVerifiedSourceLock(sourceLockValue, sourceLockValue.sourceProvenance, brocaProvenance);
  if (sourceLock.runtimeImagePolicySha256 !== policySha256 || sourceLock.recipeSha256 !== policy.recipeSha256) throw new Error("source lock does not bind exact runtime policy bytes and recipe");
  if (canonicalJson(sourceLock.toolchains) !== canonicalJson(policy.toolchains)) throw new Error("source lock toolchains do not match reviewed runtime policy");
  const reviewedPins = new Map(sourceLock.sourceProvenance.repositories.map((pin) => [pin.repository, pin]));
  const repositories = sourceLock.repositories as Array<Record<string, unknown>>;
  const byRepository = new Map(repositories.map((repository) => [String(repository.repository), repository]));
  if (byRepository.size !== repositories.length) throw new Error("source lock contains duplicate repositories");
  const policyRepositories = new Map(policy.sourceRepositories.map((entry) => [entry.repository, entry]));
  if (policyRepositories.size !== policy.sourceRepositories.length) throw new Error("runtime policy contains duplicate source repositories");
  if (canonicalJson([...byRepository.keys()].sort()) !== canonicalJson([...policyRepositories.keys()].sort())) throw new Error("source lock repository coverage does not exactly match reviewed runtime policy");
  for (const [repository, reviewed] of policyRepositories) {
    const observed = byRepository.get(repository)!;
    if (reviewed.kind === "dependency" && observed.headSha !== reviewed.headSha) throw new Error(`dependency ${repository} head diverges from reviewed full SHA`);
    if (reviewed.kind === "dependency" && reviewed.treeSha !== undefined && observed.treeSha !== reviewed.treeSha) throw new Error(`dependency ${repository} tree diverges from reviewed tree SHA`);
    if (reviewed.kind === "dependency" && reviewed.tag !== undefined && (observed.tag !== reviewed.tag || observed.tagCommitSha !== reviewed.headSha)) throw new Error(`dependency ${repository} tag does not resolve to reviewed commit`);
    if (reviewed.kind === "dependency") {
      const pin = reviewedPins.get(repository);
      if (pin === undefined || pin.headSha !== observed.headSha || (pin.tag ?? null) !== (observed.tag ?? null)) throw new Error(`source provenance pin for ${repository} diverges from source lock`);
    }
  }
  return byRepository;
}

function artifactJoin(entry: Record<string, unknown>): Record<string, unknown> {
  if (typeof entry.join === "object" && entry.join !== null) {
    const { probe: _probe, ...join } = entry.join as Record<string, unknown>;
    return join;
  }
  if (entry.kind === "source-built-binary") {
    return Object.fromEntries(
      ["sourceRepository", "sourceHeadSha", "commandSha256", "profile", "target", "compiler", "elfMachine"].map((key) => [key, entry[key]]),
    );
  }
  if (entry.kind === "released-binary") return { releaseUrl: entry.releaseUrl, releaseAssetSha256: entry.releaseAssetSha256 };
  return { originUrl: entry.originUrl, originSha256: entry.originSha256, format: entry.format };
}
function verifyExactArtifactPolicy(entries: Array<Record<string, unknown>>, policy: RuntimeImagePolicy): void {
  const declared = new Map(policy.runtimeArtifacts.map((artifact) => [artifact.id, artifact]));
  if (entries.length !== declared.size || new Set(entries.map((entry) => String(entry.id))).size !== entries.length) {
    throw new Error("artifact set must have exact unique reviewed-policy coverage");
  }

  for (const entry of entries) {
    const reviewed = declared.get(String(entry.id));
    if (
      reviewed === undefined
      || entry.kind !== reviewed.kind
      || entry.runtimeRelativePath !== reviewed.runtimeRelativePath
      || (entry.size !== undefined && Number(entry.size) > reviewed.maxBytes)
      || canonicalJson(artifactJoin(entry)) !== canonicalJson(reviewed.join)
    ) {
      throw new Error(`artifact ${String(entry.id)} diverges from exact reviewed artifact policy`);
    }

    const probeValue = entry.probe ?? (entry.join as Record<string, unknown> | undefined)?.probe;
    const observedProbe = probeValue === null || probeValue === undefined
      ? null
      : (({ measuredOutput: _measuredOutput, ...probe }) => probe)(probeValue as Record<string, unknown>);
    const reviewedProbe = reviewed.probe === null
      ? null
      : (({ expectedOutput: _expectedOutput, ...probe }) => probe)(reviewed.probe);
    if (canonicalJson(observedProbe) !== canonicalJson(reviewedProbe)) {
      throw new Error(`artifact ${String(entry.id)} diverges from exact reviewed artifact policy`);
    }

    if (
      reviewed.probe !== null
      && entry.probe !== undefined
      && (entry.probe as Record<string, unknown>).measuredOutput !== reviewed.probe.expectedOutput
    ) {
      throw new Error(`artifact ${String(entry.id)} measured --version output diverges from reviewed artifact policy`);
    }
  }
}

export function compileArtifactManifest(value: unknown, policyBytes: Uint8Array, sourceLockBytes: Uint8Array, brocaProvenanceBytes: Uint8Array, sandboxProbeResults: ReadonlyMap<string, VerifiedSandboxProbeResult>, stagingRoot = process.cwd()): ArtifactManifest {
  const policy = parseExactJson(policyBytes, "chaos.runtime-image-policy/v1", "runtime policy") as unknown as RuntimeImagePolicy;
  const reviewedBroca = verifyReviewedBrocaProvenance(brocaProvenanceBytes, policy.contentDigests.brocaProvenanceSha256);
  validateVersionedDocument(value, "chaos.artifact-measurements/v1");
  const measurements = value as ArtifactMeasurements;
  const policySha256 = sha256(policyBytes);
  const sourceLock = parseExactJson(sourceLockBytes, "chaos.source-lock/v1", "source lock");
  const sourceRepositories = validateSourceLock(sourceLock, policy, policySha256, reviewedBroca);
  if (measurements.runtimeImagePolicySha256 !== policySha256 || measurements.recipeSha256 !== policy.recipeSha256 || measurements.platform !== policy.platform) {
    throw new Error("artifact measurements do not bind exact reviewed runtime policy bytes, recipe, and platform");
  }
  verifyExactArtifactPolicy(measurements.artifacts as unknown as Array<Record<string, unknown>>, policy);
  const policyArtifacts = new Map(policy.runtimeArtifacts.map((artifact) => [artifact.id, artifact]));
  if (policyArtifacts.size !== policy.runtimeArtifacts.length || measurements.artifacts.length !== policyArtifacts.size) throw new Error("artifact measurements must exactly cover reviewed runtime policy IDs");
  const artifacts: ArtifactManifest["artifacts"] = [];
  for (const measurement of [...measurements.artifacts].sort((left, right) => left.id.localeCompare(right.id))) {
    const declared = policyArtifacts.get(measurement.id);
    if (declared === undefined || declared.kind !== measurement.kind || declared.runtimeRelativePath !== measurement.runtimeRelativePath) throw new Error(`artifact ${measurement.id} does not match reviewed runtime policy`);
    assertRuntimeRelativePath(measurement.runtimeRelativePath, measurement.id);
    const suppliedRoot = resolve(stagingRoot); const realRoot = realpathSync(stagingRoot); if (lstatSync(suppliedRoot).isSymbolicLink()) throw new Error(`artifact ${measurement.id} uses symlinked staging root`); const candidate = isAbsolute(measurement.stagingPath) ? resolve(measurement.stagingPath) : resolve(suppliedRoot, measurement.stagingPath); if (candidate !== suppliedRoot && !candidate.startsWith(`${suppliedRoot}${sep}`)) throw new Error(`staged artifact ${measurement.id} escapes lexical staging root`); assertNoSymlinkComponents(suppliedRoot, candidate, measurement.id); const path = realpathSync(candidate);
    if (path !== realRoot && !path.startsWith(`${realRoot}${sep}`)) throw new Error(`staged artifact ${measurement.id} escapes real staging root`);
    const inspection = inspectUntrustedBoundedArtifact(candidate, measurement.id, declared.maxBytes, measurement.kind !== "model");
    const { mode, sha256: digest } = inspection;
    if (mode !== measurement.mode) throw new Error(`staged artifact ${measurement.id} mode mismatch`);
    const declaredJoin = declared.join;
    const measurementJoin = { ...measurement.join };
    delete measurementJoin.probe;
    if (canonicalJson(measurementJoin) !== canonicalJson(declaredJoin)) throw new Error(`artifact ${measurement.id} measured join does not match reviewed policy`);
    const base = { id: measurement.id, kind: measurement.kind, runtimeRelativePath: measurement.runtimeRelativePath, sha256: digest, size: inspection.size, mode };
    if (measurement.kind === "model") {
      if (declared.probe !== null || digest !== declaredJoin.originSha256) throw new Error(`model ${measurement.id} bytes or probe contract do not match reviewed origin`);
      artifacts.push({ ...base, ...declaredJoin });
    } else {
      if (declared.probe === null || canonicalJson((measurement.join.probe as Record<string, unknown> | undefined)?.argv) !== canonicalJson(["--version"])) throw new Error(`binary ${measurement.id} must use the reviewed exact --version probe`);
      const elfMachine = inspection.elfMachine; if (String(declaredJoin.elfMachine) !== elfMachine) throw new Error(`artifact ${measurement.id} ELF machine does not match reviewed policy`);
      const probeToken = sandboxProbeResults.get(measurement.id); const probe = probeToken === undefined ? undefined : verifiedSandboxProbes.get(probeToken); if (probe === undefined || probe.artifactId !== measurement.id || probe.artifactSha256 !== digest || canonicalJson(probe.argv) !== canonicalJson(["--version"])) throw new Error(`artifact ${measurement.id} requires protected sandbox probe authority`); const measuredOutput = probe.output;
      if (measuredOutput !== declared.probe.expectedOutput) throw new Error(`artifact ${measurement.id} measured --version output diverges from reviewed artifact policy`);
      if (measurement.kind === "source-built-binary") {
        const sourceRepository = String(declaredJoin.sourceRepository);
        const source = sourceRepositories.get(sourceRepository);
        if (source === undefined || source.headSha !== declaredJoin.sourceHeadSha) throw new Error(`source-built artifact ${measurement.id} source head does not match reviewed probe policy`);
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
    releaseBuildInputs: Object.fromEntries(reviewedBroca.requiredReleaseBuildInputs.map((input) => {
      const artifactId = input.slice(0, -".sha256".length);
      const artifact = artifacts.find((candidate) => candidate.id === artifactId);
      if (artifact === undefined) throw new Error(`reviewed Broca release build input ${input} has no exact artifact measurement`);
      return [input, { artifactId, sha256: artifact.sha256 }];
    })),
    artifacts,
  };
  validateVersionedDocument(manifest, "chaos.artifact-manifest/v1");
  verifyBrocaArtifactContract(reviewedBroca, manifest as unknown as Record<string, unknown>);
  return manifest;
}

export function measureRuntimeArtifacts(value: unknown, trustedRoot: string): Array<{ artifactId: string; sha256: string; size: number; mode: number; probeOutput: null }> {
  validateVersionedDocument(value, "chaos.artifact-manifest/v1");
  const manifest = value as ArtifactManifest;
  return manifest.artifacts.map((artifact) => {
    const path = resolveRuntimeArtifact(trustedRoot, artifact.runtimeRelativePath, artifact.id);
    const inspection = inspectUntrustedBoundedArtifact(path, artifact.id, artifact.size, artifact.kind !== "model");
    if (inspection.sha256 !== artifact.sha256 || inspection.size !== artifact.size || inspection.mode !== artifact.mode) throw new Error(`runtime artifact bytes or mode mismatch for ${artifact.id}`);
    if (artifact.kind !== "model") throw new Error(`runtime binary ${artifact.id} requires enrolled host-witness sandbox probe authority`);
    return { artifactId: artifact.id, sha256: inspection.sha256, size: inspection.size, mode: inspection.mode, probeOutput: null };
  });
}

export interface CampaignAdmissionBindings {
  activeCampaign: VerifiedActiveCampaignMarker;
  githubEvidenceBytes: Uint8Array;
  verifiedGitHubRelease: VerifiedGitHubRelease;
  verifiedReleaseManifest: VerifiedReleaseManifest;
  valuesVariant: string;
  networkCompilerInputBytes: Uint8Array;
  networkAllowlistBytes: Uint8Array;
  networkForbiddenBytes: Uint8Array;
}

export function verifyCampaignProvenanceAdmission(value: unknown, bindings: CampaignAdmissionBindings): CampaignProvenancePayload {
  const githubState = verifiedGitHubReleases.get(bindings.verifiedGitHubRelease); const activeCampaignState = verifiedActiveCampaigns.get(bindings.activeCampaign);
  if (githubState === undefined || activeCampaignState === undefined) throw new Error("campaign promotion requires fixed-path marker plus native exclusive-host-lease authority");
  const marker = activeCampaignState.marker;
  validateVersionedDocument(value, "chaos.campaign-provenance-admission/v1");
  const admission = value as { payloadBase64: string; payloadSha256: string; admissionSignerKeyId: string; admissionSignerSpkiSha256: string; signatureBase64: string };
  const payloadBytes = Buffer.from(admission.payloadBase64, "base64");
  if (payloadBytes.byteLength > MAX_ADMISSION_PAYLOAD_BYTES || payloadBytes.toString("base64") !== admission.payloadBase64) throw new Error("campaign provenance payload is oversized or non-canonical base64");
  if (sha256(payloadBytes) !== admission.payloadSha256) throw new Error("campaign provenance payload digest mismatch");
  const spkiDigest = sha256(activeCampaignState.admissionSignerSpkiDer);
  if (admission.admissionSignerKeyId !== marker.admissionSignerKeyId || spkiDigest !== admission.admissionSignerSpkiSha256) throw new Error("campaign provenance admission signer identity or SPKI digest mismatch");
  let payloadValue: unknown;
  try { payloadValue = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(payloadBytes)) as unknown; } catch (error) { throw new Error(`campaign provenance payload is malformed: ${error instanceof Error ? error.message : String(error)}`); }
  validateVersionedDocument(payloadValue, "chaos.campaign-provenance-payload/v1");
  const payload = payloadValue as CampaignProvenancePayload;
  if (payload.campaignId !== marker.campaignId) throw new Error("campaign provenance admission does not match active expected campaign identity");
  const githubEvidence = parseExactJson(bindings.githubEvidenceBytes, "chaos.github-release-evidence/v1", "GitHub release evidence");
  if (canonicalJson(githubEvidence) !== canonicalJson(githubState.evidence)) throw new Error("campaign binding GitHub evidence bytes do not match verified release evidence");
  const release = bindings.verifiedReleaseManifest;
  const privateRelease = verifiedReleaseManifests.get(release); if (privateRelease === undefined) throw new Error("campaign admission requires a transitively archive-bound release manifest");
  if (privateRelease === undefined) throw new Error("campaign release token has no private archive authority");
  const extractionIndexBytes = Buffer.from(canonicalJson(privateRelease.bundle.index));
  const releaseManifest = privateRelease.manifest;
  const runtimeImage = releaseManifest.runtimeImage as Record<string, unknown>;
  const pauseImage = releaseManifest.pauseImage as Record<string, unknown>;
  const policy = parseExactJson(privateRelease.policyBytes, "chaos.runtime-image-policy/v1", "campaign runtime policy") as unknown as RuntimeImagePolicy;
  const archivedReleaseManifest = privateRelease.bundle.members.get(policy.archiveMembers.releaseManifest);
  if (archivedReleaseManifest === undefined || sha256(archivedReleaseManifest) !== sha256(privateRelease.manifestBytes)) throw new Error("campaign verified release manifest does not join the authenticated extracted bundle");
  const valuesPath = policy.archiveMembers.valuesVariants[bindings.valuesVariant];
  if (valuesPath === undefined) throw new Error("campaign values variant is not reviewed by runtime policy");
  const compilerInput = JSON.parse(new TextDecoder().decode(bindings.networkCompilerInputBytes)) as unknown;
  const allowlist = JSON.parse(new TextDecoder().decode(bindings.networkAllowlistBytes)) as unknown;
  const forbidden = JSON.parse(new TextDecoder().decode(bindings.networkForbiddenBytes)) as unknown;
  const capabilityBytes = privateRelease.capabilityBytes; if (capabilityBytes === undefined) throw new Error("campaign release lacks capability manifest");
  const capabilities = validateCapabilityManifest(parseVersionedText(new TextDecoder().decode(capabilityBytes), "chaos.capability-manifest/v1"));
  validateCompiledNetworkContract(compilerInput, capabilities, allowlist, forbidden);
  const expected: Omit<CampaignProvenancePayload, "schemaVersion" | "campaignId"> = {
    githubReleaseEvidenceSha256: sha256(bindings.githubEvidenceBytes),
    archiveSha256: githubState.archiveSha256,
    extractionIndexSha256: sha256(extractionIndexBytes),
    releaseManifestSha256: sha256(privateRelease.manifestBytes),
    runtimeImagePolicySha256: sha256(privateRelease.policyBytes),
    sourceLockSha256: sha256(privateRelease.sourceLockBytes),
    checkoutRecordSha256: sha256(privateRelease.bundle.members.get(policy.archiveMembers.checkoutProvenance)!),
    brocaProvenanceSha256: sha256(privateRelease.bundle.members.get(policy.archiveMembers.brocaProvenance)!),
    artifactManifestSha256: sha256(privateRelease.artifactManifestBytes),
    runtimeImageManifestDigest: String(runtimeImage.manifestDigest),
    pauseImageManifestDigest: String(pauseImage.manifestDigest),
    chartSha256: String(releaseManifest.chartSha256),
    valuesSha256: String((releaseManifest.valuesVariants as Record<string, unknown>)[bindings.valuesVariant]),
    capabilitySha256: String(releaseManifest.capabilitySha256),
    scenarioSha256: String(releaseManifest.scenarioSha256),
    workloadSha256: String(releaseManifest.workloadSha256),
    hostWitnessBundleSha256: String(releaseManifest.hostWitnessBundleSha256),
    networkCompilerInputSha256: sha256(bindings.networkCompilerInputBytes),
    networkAllowlistSha256: sha256(bindings.networkAllowlistBytes),
    networkForbiddenSha256: sha256(bindings.networkForbiddenBytes),
    campaignCaSpkiSha256: sha256(activeCampaignState.campaignCaSpkiDer),
    admissionSignerSpkiSha256: spkiDigest,
  };
  for (const [field, expectedValue] of Object.entries(expected)) if (payload[field as keyof typeof expected] !== expectedValue) throw new Error(`campaign provenance admission binding mismatch for ${field}`);
  if (marker.runtimeImagePolicySha256 !== sha256(privateRelease.policyBytes) || marker.releaseManifestSha256 !== sha256(privateRelease.manifestBytes)) throw new Error("active campaign marker does not bind verified release and policy identity");
  const publicKey = createPublicKey({ key: Buffer.from(activeCampaignState.admissionSignerSpkiDer), format: "der", type: "spki" });
  if (publicKey.asymmetricKeyType !== "ed25519") throw new Error("campaign admission signer must be Ed25519");
  const signature = Buffer.from(admission.signatureBase64, "base64");
  if (signature.byteLength !== 64 || signature.toString("base64") !== admission.signatureBase64) throw new Error("campaign provenance signature is malformed");
  if (!verifySignature(null, Buffer.concat([ADMISSION_DOMAIN, payloadBytes]), publicKey, signature)) throw new Error("campaign provenance admission signature verification failed");
  return payload;
}

const RUNTIME_ARTIFACT_REPORT_DOMAIN = Buffer.from("cortexkit-chaos-host-witness-runtime-artifact-report\0", "utf8");
export function checkUntrustedRuntimeArtifactReportSignature(value: unknown, hostWitnessSpkiDer: Uint8Array, expected: { campaignId: string; releaseManifestSha256: string; rootGeneration: number; witnessKeyId: string }): { authority: "untrusted-signature-consistency"; report: Record<string, unknown> } {
  const report = validateVersionedDocument(value, "chaos.runtime-artifact-report/v1");
  for (const [field, expectedValue] of Object.entries(expected)) if (report[field] !== expectedValue) throw new Error(`runtime artifact report binding mismatch for ${field}`);
  const unsigned = { ...report }; delete unsigned.signatureBase64; const bytes = Buffer.from(canonicalJson(unsigned));
  const key = createPublicKey({ key: Buffer.from(hostWitnessSpkiDer), format: "der", type: "spki" }); if (key.asymmetricKeyType !== "ed25519") throw new Error("runtime artifact report witness key must be Ed25519");
  const signature = Buffer.from(String(report.signatureBase64), "base64"); if (signature.byteLength !== 64 || signature.toString("base64") !== report.signatureBase64 || !verifySignature(null, Buffer.concat([RUNTIME_ARTIFACT_REPORT_DOMAIN, bytes]), key, signature)) throw new Error("runtime artifact report signature verification failed");
  return { authority: "untrusted-signature-consistency", report };
}
