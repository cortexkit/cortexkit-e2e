import { createHash, createPublicKey, verify as verifySignature } from "node:crypto";
import { lstatSync, readFileSync, realpathSync, statSync } from "node:fs";
import { isAbsolute, posix, resolve, sep } from "node:path";
import { spawnSync } from "node:child_process";
import { inflateRawSync } from "node:zlib";

import { canonicalJson, fileSha256 } from "./durable.js";
import { parseVersionedText, validateVersionedDocument } from "./schema.js";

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
  };
  platform: "linux/amd64";
  recipeSha256: string;
  runtimeArtifacts: Array<{
    id: string;
    kind: "source-built-binary" | "released-binary" | "model";
    runtimeRelativePath: string;
    probe: { argv: ["--version"]; timeoutMs: number } | null;
  }>;
  fixedArchiveMembers: string[];
  archiveLimits: { maxEntries: number; maxExpandedBytes: number; maxCompressionRatio: number };
  contentDigests: {
    chartSha256: string;
    valuesVariants: Record<string, string>;
    capabilitySha256: string;
    scenarioSha256: string;
    workloadSha256: string;
    hostWitnessBundleSha256: string;
  };
}

export interface GitHubReleaseAuthority {
  schemaVersion: "chaos.github-release-authority/v1";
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
  githubAuthoritySha256: string;
  archiveSha256: string;
  releaseManifestSha256: string;
  runtimeImageManifestDigest: string;
  pauseImageManifestDigest: string;
  chartSha256: string;
  valuesSha256: string;
  capabilitySha256: string;
  scenarioSha256: string;
  workloadSha256: string;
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

export function verifyGitHubReleaseAuthority(value: unknown, policy: RuntimeImagePolicy, archiveBytes: Uint8Array): GitHubReleaseAuthority {
  validateVersionedDocument(policy, "chaos.runtime-image-policy/v1");
  validateVersionedDocument(value, "chaos.github-release-authority/v1");
  const authority = value as GitHubReleaseAuthority;
  if (authority.repository !== policy.release.repository) throw new Error("GitHub release repository does not match reviewed runtime policy");
  if (authority.workflowPath !== policy.release.workflowPath) throw new Error("GitHub release workflow path does not match reviewed runtime policy");
  if (authority.workflowBlobSha256 !== policy.release.workflowBlobSha256) throw new Error("GitHub workflow blob digest does not match reviewed runtime policy");
  if (authority.environmentApproval.approvedHeadSha !== authority.headSha || authority.environmentApproval.approvedHeadRef !== authority.headRef) {
    throw new Error("GitHub environment approval does not bind the exact run head and ref");
  }
  if (authority.artifact.runId !== authority.runId || authority.artifact.runAttempt !== authority.runAttempt) {
    throw new Error("GitHub artifact is not owned by the exact approved run attempt");
  }
  if (authority.artifact.name !== policy.release.artifactName) throw new Error("GitHub artifact name does not match reviewed runtime policy");
  const observedArchiveSha256 = sha256(archiveBytes);
  if (authority.downloadedArchiveSha256 !== observedArchiveSha256 || authority.artifact.apiDigest !== `sha256:${observedArchiveSha256}`) {
    throw new Error("downloaded release archive does not match the non-null GitHub API digest");
  }
  return authority;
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
    if ((flags & 0x0001) !== 0) throw new Error("release archive contains an encrypted member");
    if ((flags & 0x0008) !== 0) throw new Error("release archive data descriptors are unsupported and ambiguous");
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
  const expectedMembers = [...policy.fixedArchiveMembers].sort();
  const observedMembers = [...members.keys()].sort();
  if (canonicalJson(expectedMembers) !== canonicalJson(observedMembers)) throw new Error("release archive members do not exactly match reviewed runtime policy");
  indexEntries.sort((left, right) => left.path.localeCompare(right.path));
  const index: ExtractionIndex = { schemaVersion: "chaos.extraction-index/v1", archiveSha256: sha256(bytes), entries: indexEntries };
  validateVersionedDocument(index, "chaos.extraction-index/v1");
  return { archiveBytes: Buffer.from(bytes), index, members };
}

export function verifyReleaseManifest(bundle: ExtractedReleaseBundle, authorityEvidence: unknown, policy: RuntimeImagePolicy): Record<string, unknown> {
  const authority = verifyGitHubReleaseAuthority(authorityEvidence, policy, bundle.archiveBytes);
  if (bundle.index.archiveSha256 !== authority.downloadedArchiveSha256) throw new Error("extraction index is not bound to authenticated archive bytes");
  const manifestBytes = bundle.members.get("release-manifest.json");
  if (manifestBytes === undefined) throw new Error("release archive lacks fixed release-manifest.json member");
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
  const policySha256 = exactObjectDigest(policy);
  if (manifest.runtimeImagePolicySha256 !== policySha256) throw new Error("release manifest runtime policy digest mismatch");
  const expected = policy.contentDigests;
  if (
    manifest.chartSha256 !== expected.chartSha256
    || canonicalJson(manifest.valuesVariants) !== canonicalJson(expected.valuesVariants)
    || manifest.capabilitySha256 !== expected.capabilitySha256
    || manifest.scenarioSha256 !== expected.scenarioSha256
    || manifest.workloadSha256 !== expected.workloadSha256
    || manifest.hostWitnessBundleSha256 !== expected.hostWitnessBundleSha256
  ) throw new Error("release manifest content digests do not match reviewed runtime policy");
  return manifest;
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
  sourceLockSha256: string;
  recipeSha256: string;
  platform: "linux/amd64";
  artifacts: ArtifactMeasurement[];
}

export function compileArtifactManifest(value: unknown, policy: RuntimeImagePolicy, stagingRoot = process.cwd()): ArtifactManifest {
  validateVersionedDocument(policy, "chaos.runtime-image-policy/v1");
  validateVersionedDocument(value, "chaos.artifact-measurements/v1");
  const measurements = value as ArtifactMeasurements;
  if (measurements.runtimeImagePolicySha256 !== exactObjectDigest(policy) || measurements.recipeSha256 !== policy.recipeSha256 || measurements.platform !== policy.platform) {
    throw new Error("artifact measurements do not bind the reviewed runtime policy, recipe, and platform");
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
    const base = { id: measurement.id, kind: measurement.kind, runtimeRelativePath: measurement.runtimeRelativePath, sha256: digest, size: stats.size, mode };
    if (measurement.kind === "model") {
      if (declared.probe !== null) throw new Error(`model ${measurement.id} cannot have a runtime probe`);
      artifacts.push({ ...base, ...measurement.join });
    } else {
      if (declared.probe === null || canonicalJson((measurement.join.probe as Record<string, unknown> | undefined)?.argv) !== canonicalJson(["--version"])) {
        throw new Error(`binary ${measurement.id} must use the reviewed exact --version probe`);
      }
      const measuredOutput = runVersionProbe(path, declared.probe.timeoutMs, measurement.id);
      artifacts.push({ ...base, ...measurement.join, probe: { argv: ["--version"], timeoutMs: declared.probe.timeoutMs, measuredOutput } });
    }
  }
  const manifest: ArtifactManifest = {
    schemaVersion: "chaos.artifact-manifest/v1",
    runtimeImagePolicySha256: measurements.runtimeImagePolicySha256,
    sourceLockSha256: measurements.sourceLockSha256,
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

export function verifyCampaignProvenanceAdmission(value: unknown, admissionSignerSpkiDer: Uint8Array): CampaignProvenancePayload {
  validateVersionedDocument(value, "chaos.campaign-provenance-admission/v1");
  const admission = value as { payloadBase64: string; payloadSha256: string; admissionSignerSpkiSha256: string; signatureBase64: string };
  const payloadBytes = Buffer.from(admission.payloadBase64, "base64");
  if (payloadBytes.byteLength > MAX_ADMISSION_PAYLOAD_BYTES || payloadBytes.toString("base64") !== admission.payloadBase64) throw new Error("campaign provenance payload is oversized or non-canonical base64");
  if (sha256(payloadBytes) !== admission.payloadSha256) throw new Error("campaign provenance payload digest mismatch");
  const spkiDigest = sha256(admissionSignerSpkiDer);
  if (spkiDigest !== admission.admissionSignerSpkiSha256) throw new Error("campaign provenance admission signer SPKI digest mismatch");
  let payloadValue: unknown;
  try {
    payloadValue = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(payloadBytes)) as unknown;
  } catch (error) {
    throw new Error(`campaign provenance payload is malformed: ${error instanceof Error ? error.message : String(error)}`);
  }
  validateVersionedDocument(payloadValue, "chaos.campaign-provenance-payload/v1");
  const payload = payloadValue as CampaignProvenancePayload;
  if (payload.admissionSignerSpkiSha256 !== spkiDigest) throw new Error("campaign payload does not bind the admission signer SPKI");
  const publicKey = createPublicKey({ key: Buffer.from(admissionSignerSpkiDer), format: "der", type: "spki" });
  if (publicKey.asymmetricKeyType !== "ed25519") throw new Error("campaign admission signer must be Ed25519");
  const signature = Buffer.from(admission.signatureBase64, "base64");
  if (signature.byteLength !== 64 || signature.toString("base64") !== admission.signatureBase64) throw new Error("campaign provenance signature is malformed");
  if (!verifySignature(null, Buffer.concat([ADMISSION_DOMAIN, payloadBytes]), publicKey, signature)) throw new Error("campaign provenance admission signature verification failed");
  return payload;
}

export function parseRuntimeImagePolicy(path: string): RuntimeImagePolicy {
  return parseVersionedText(readFileSync(path, "utf8"), "chaos.runtime-image-policy/v1") as unknown as RuntimeImagePolicy;
}
