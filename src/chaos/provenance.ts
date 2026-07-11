import { spawnSync } from "node:child_process";
import { lstatSync, readFileSync, realpathSync, statSync } from "node:fs";
import { isAbsolute, posix, resolve, sep } from "node:path";

import { canonicalJson, fileSha256 } from "./durable.js";
import { parseVersionedText, validateVersionedDocument } from "./schema.js";

export interface SourceRevision {
  kind: "gitSha" | "releaseTag";
  value: string;
}

interface VersionProbeInput {
  args: string[];
  expectedOutput: string;
  timeoutMs?: number;
}

interface RecordedVersionProbe {
  args: string[];
  timeoutMs: number;
}

interface CampaignArtifactInput {
  id: string;
  kind: "binary" | "model";
  path: string;
  runtimeRelativePath: string;
  product: string;
  name: string;
  sourceRepository: string;
  sourceRevision: SourceRevision;
  sourceAssetUrl?: string;
  expectedSha256: string;
  buildProfile: string;
  target: string;
  versionProbe?: VersionProbeInput;
}

interface CampaignInput {
  schemaVersion: "chaos.campaign-input/v1";
  campaignId: string;
  harnessGitSha: string;
  imageDigest: string;
  podFailurePauseImage: string;
  artifacts: CampaignArtifactInput[];
}

export interface SourceCheckoutAttestation {
  sourceRepository: string;
  observedRevision: SourceRevision;
  checkoutAttestationPath: string;
  checkoutAttestationSha256: string;
}

export interface BuildAttestation {
  artifactId: string;
  sourceRepository: string;
  sourceRevision: SourceRevision;
  buildProfile: string;
  target: string;
  artifactSha256: string;
  buildAttestationPath: string;
  buildAttestationSha256: string;
}

export interface ArtifactPathAttestation {
  artifactId: string;
  path: string;
}

export interface ProvenanceContext {
  schemaVersion: "chaos.provenance-context/v1";
  observedHarnessGitSha: string;
  harnessAttestation: { path: string; sha256: string };
  observedImageDigest: string;
  imageAttestation: { path: string; sha256: string };
  sourceCheckouts: SourceCheckoutAttestation[];
  builds: BuildAttestation[];
  artifactPaths: ArtifactPathAttestation[];
}

export interface ArtifactManifestEntry {
  id: string;
  kind: "binary" | "model";
  runtimeRelativePath: string;
  product: string;
  name: string;
  sourceRepository: string;
  sourceRevision: SourceRevision;
  sourceAssetUrl?: string;
  sha256: string;
  size: number;
  buildProfile: string;
  target: string;
  versionOutput?: string;
  versionProbe?: RecordedVersionProbe;
}

export interface ArtifactManifest {
  schemaVersion: "chaos.artifact-manifest/v1";
  campaignId: string;
  harnessGitSha: string;
  imageDigest: string;
  podFailurePauseImage: string;
  artifacts: ArtifactManifestEntry[];
}

function normalizedProbeOutput(stdout: string): string {
  return stdout.replace(/\r\n/g, "\n").replace(/\n$/, "");
}

function resolveArtifactPath(path: string, baseDirectory: string): string {
  return isAbsolute(path) ? resolve(path) : resolve(baseDirectory, path);
}

function assertNormalizedRuntimeRelativePath(path: string, artifactId: string): void {
  if (isAbsolute(path) || path.includes("\\") || path.split("/").some((segment) => segment === "." || segment === ".." || segment.length === 0) || posix.normalize(path) !== path) {
    throw new Error(`artifact ${artifactId} runtimeRelativePath must be a normalized relative path`);
  }
}

function resolveTrustedRuntimeArtifact(trustedRoot: string, relativePath: string, artifactId: string): string {
  assertNormalizedRuntimeRelativePath(relativePath, artifactId);
  const root = realpathSync(resolve(trustedRoot));
  const candidate = resolve(root, relativePath);
  let resolvedCandidate: string;
  try {
    resolvedCandidate = realpathSync(candidate);
  } catch (error) {
    throw new Error(`runtime artifact ${artifactId} is missing: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (resolvedCandidate !== root && !resolvedCandidate.startsWith(`${root}${sep}`)) {
    throw new Error(`runtime artifact ${artifactId} escapes trusted root through a symlink`);
  }
  const direct = lstatSync(candidate);
  if (direct.isSymbolicLink() && resolvedCandidate !== candidate) {
    throw new Error(`runtime artifact ${artifactId} must not be a symlink`);
  }
  const stats = statSync(resolvedCandidate);
  if (!stats.isFile()) throw new Error(`runtime artifact ${artifactId} is not a regular file`);
  return resolvedCandidate;
}

function runVersionProbe(artifactPath: string, args: string[], timeoutMs: number, artifactId: string): string {
  const result = spawnSync(artifactPath, args, {
    encoding: "utf8",
    timeout: timeoutMs,
    maxBuffer: 1024 * 1024,
  });
  if (result.error !== undefined) throw new Error(`version probe for ${artifactId} failed: ${result.error.message}`);
  if (result.status !== 0) {
    throw new Error(`version probe for ${artifactId} exited ${String(result.status)}: ${normalizedProbeOutput(result.stderr)}`);
  }
  const output = normalizedProbeOutput(result.stdout);
  if (output.length === 0) throw new Error(`version probe for ${artifactId} produced no output`);
  return output;
}

function equalRevision(left: SourceRevision, right: SourceRevision): boolean {
  return canonicalJson(left) === canonicalJson(right);
}

function requireContextMatch(input: CampaignInput | ArtifactManifest, context: ProvenanceContext): void {
  if (input.harnessGitSha !== context.observedHarnessGitSha) {
    throw new Error(`harness Git SHA mismatch: declared ${input.harnessGitSha}, observed ${context.observedHarnessGitSha}`);
  }
  if (input.imageDigest !== context.observedImageDigest) {
    throw new Error(`image digest mismatch: declared ${input.imageDigest}, observed ${context.observedImageDigest}`);
  }
}

function verifyAttestationFile(path: string, expectedSha256: string, expected: unknown, baseDirectory: string): void {
  const resolvedPath = resolveArtifactPath(path, baseDirectory);
  const actualSha256 = fileSha256(resolvedPath);
  if (actualSha256 !== expectedSha256) throw new Error(`attestation digest mismatch for ${resolvedPath}`);
  let value: unknown;
  try {
    value = JSON.parse(readFileSync(resolvedPath, "utf8")) as unknown;
  } catch (error) {
    throw new Error(`attestation is not valid JSON at ${resolvedPath}: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (canonicalJson(value) !== canonicalJson(expected)) throw new Error(`attestation claim mismatch for ${resolvedPath}`);
}

function contextMaps(context: ProvenanceContext, baseDirectory: string): {
  sources: Map<string, SourceCheckoutAttestation>;
  builds: Map<string, BuildAttestation>;
  paths: Map<string, ArtifactPathAttestation>;
} {
  validateVersionedDocument(context, "chaos.provenance-context/v1");
  verifyAttestationFile(
    context.harnessAttestation.path,
    context.harnessAttestation.sha256,
    { schemaVersion: "chaos.harness-attestation/v1", harnessGitSha: context.observedHarnessGitSha },
    baseDirectory,
  );
  verifyAttestationFile(
    context.imageAttestation.path,
    context.imageAttestation.sha256,
    { schemaVersion: "chaos.image-attestation/v1", imageDigest: context.observedImageDigest },
    baseDirectory,
  );
  for (const source of context.sourceCheckouts) {
    verifyAttestationFile(
      source.checkoutAttestationPath,
      source.checkoutAttestationSha256,
      { schemaVersion: "chaos.source-checkout-attestation/v1", sourceRepository: source.sourceRepository, observedRevision: source.observedRevision },
      baseDirectory,
    );
  }
  for (const build of context.builds) {
    verifyAttestationFile(
      build.buildAttestationPath,
      build.buildAttestationSha256,
      {
        schemaVersion: "chaos.build-attestation/v1",
        artifactId: build.artifactId,
        sourceRepository: build.sourceRepository,
        sourceRevision: build.sourceRevision,
        buildProfile: build.buildProfile,
        target: build.target,
        artifactSha256: build.artifactSha256,
      },
      baseDirectory,
    );
  }
  return {
    sources: new Map(context.sourceCheckouts.map((entry) => [entry.sourceRepository, entry])),
    builds: new Map(context.builds.map((entry) => [entry.artifactId, entry])),
    paths: new Map(context.artifactPaths.map((entry) => [entry.artifactId, entry])),
  };
}

function requireExactAttestationSets(artifactIds: string[], sourceRepositories: string[], context: ProvenanceContext): void {
  const expectedArtifacts = [...artifactIds].sort();
  const buildIds = context.builds.map((entry) => entry.artifactId).sort();
  const pathIds = context.artifactPaths.map((entry) => entry.artifactId).sort();
  if (canonicalJson(buildIds) !== canonicalJson(expectedArtifacts)) throw new Error("build attestations must exactly cover manifest artifact IDs");
  if (canonicalJson(pathIds) !== canonicalJson(expectedArtifacts)) throw new Error("artifact path attestations must exactly cover manifest artifact IDs");
  const expectedSources = [...new Set(sourceRepositories)].sort();
  const observedSources = context.sourceCheckouts.map((entry) => entry.sourceRepository).sort();
  if (canonicalJson(observedSources) !== canonicalJson(expectedSources)) throw new Error("source checkout attestations must exactly cover manifest repositories");
}

function verifyAttestedClaims(
  artifact: Pick<CampaignArtifactInput, "id" | "sourceRepository" | "sourceRevision" | "buildProfile" | "target">,
  digest: string,
  maps: ReturnType<typeof contextMaps>,
): ArtifactPathAttestation {
  const source = maps.sources.get(artifact.sourceRepository);
  if (source === undefined) throw new Error(`artifact ${artifact.id} has no source checkout attestation`);
  if (!equalRevision(artifact.sourceRevision, source.observedRevision)) {
    throw new Error(`source revision mismatch for ${artifact.id}`);
  }
  const build = maps.builds.get(artifact.id);
  if (build === undefined) throw new Error(`artifact ${artifact.id} has no build attestation`);
  if (
    build.sourceRepository !== artifact.sourceRepository
    || !equalRevision(build.sourceRevision, artifact.sourceRevision)
    || build.buildProfile !== artifact.buildProfile
    || build.target !== artifact.target
    || build.artifactSha256 !== digest
  ) {
    throw new Error(`build attestation mismatch for ${artifact.id}`);
  }
  const path = maps.paths.get(artifact.id);
  if (path === undefined) throw new Error(`artifact ${artifact.id} has no path attestation`);
  return path;
}

export function compileArtifactManifest(
  value: unknown,
  context: ProvenanceContext,
  baseDirectory = process.cwd(),
): ArtifactManifest {
  validateVersionedDocument(value, "chaos.campaign-input/v1");
  const input = value as CampaignInput;
  const maps = contextMaps(context, baseDirectory);
  requireContextMatch(input, context);
  requireExactAttestationSets(
    input.artifacts.map((artifact) => artifact.id),
    input.artifacts.map((artifact) => artifact.sourceRepository),
    context,
  );
  const artifacts: ArtifactManifestEntry[] = [];

  for (const artifact of [...input.artifacts].sort((left, right) => left.id.localeCompare(right.id))) {
    assertNormalizedRuntimeRelativePath(artifact.runtimeRelativePath, artifact.id);
    const path = resolveArtifactPath(artifact.path, baseDirectory);
    let stats;
    try {
      stats = statSync(path);
    } catch (error) {
      throw new Error(`artifact ${artifact.id} is missing at ${path}: ${error instanceof Error ? error.message : String(error)}`);
    }
    if (!stats.isFile()) throw new Error(`artifact ${artifact.id} is not a regular file: ${path}`);
    const digest = fileSha256(path);
    if (digest !== artifact.expectedSha256) {
      throw new Error(`artifact digest mismatch for ${artifact.id}: expected ${artifact.expectedSha256}, got ${digest}`);
    }
    const pathAttestation = verifyAttestedClaims(artifact, digest, maps);
    if (resolveArtifactPath(pathAttestation.path, baseDirectory) !== path) {
      throw new Error(`artifact path attestation mismatch for ${artifact.id}`);
    }

    let versionOutput: string | undefined;
    let versionProbe: RecordedVersionProbe | undefined;
    if (artifact.kind === "binary") {
      if ((stats.mode & 0o111) === 0) throw new Error(`binary artifact ${artifact.id} is not executable: ${path}`);
      if (artifact.versionProbe === undefined) throw new Error(`binary artifact ${artifact.id} is missing a version probe`);
      if (canonicalJson(artifact.versionProbe.args) !== canonicalJson(["--version"])) {
        throw new Error(`binary artifact ${artifact.id} version probe must be exactly --version`);
      }
      const timeoutMs = artifact.versionProbe.timeoutMs ?? 10_000;
      versionOutput = runVersionProbe(path, artifact.versionProbe.args, timeoutMs, artifact.id);
      if (versionOutput !== artifact.versionProbe.expectedOutput) {
        throw new Error(`version probe mismatch for ${artifact.id}: expected ${JSON.stringify(artifact.versionProbe.expectedOutput)}, got ${JSON.stringify(versionOutput)}`);
      }
      versionProbe = { args: artifact.versionProbe.args, timeoutMs };
    }

    artifacts.push({
      id: artifact.id,
      kind: artifact.kind,
      runtimeRelativePath: artifact.runtimeRelativePath,
      product: artifact.product,
      name: artifact.name,
      sourceRepository: artifact.sourceRepository,
      sourceRevision: artifact.sourceRevision,
      ...(artifact.sourceAssetUrl === undefined ? {} : { sourceAssetUrl: artifact.sourceAssetUrl }),
      sha256: digest,
      size: stats.size,
      buildProfile: artifact.buildProfile,
      target: artifact.target,
      ...(versionOutput === undefined ? {} : { versionOutput }),
      ...(versionProbe === undefined ? {} : { versionProbe }),
    });
  }

  const manifest: ArtifactManifest = {
    schemaVersion: "chaos.artifact-manifest/v1",
    campaignId: input.campaignId,
    harnessGitSha: input.harnessGitSha,
    imageDigest: input.imageDigest,
    podFailurePauseImage: input.podFailurePauseImage,
    artifacts,
  };
  validateVersionedDocument(manifest, "chaos.artifact-manifest/v1");
  return manifest;
}

export function verifyArtifactManifest(
  value: unknown,
  context: ProvenanceContext,
  trustedRoot: string,
  contextBaseDirectory = process.cwd(),
): ArtifactManifest {
  validateVersionedDocument(value, "chaos.artifact-manifest/v1");
  const manifest = value as unknown as ArtifactManifest;
  const maps = contextMaps(context, contextBaseDirectory);
  requireContextMatch(manifest, context);
  requireExactAttestationSets(
    manifest.artifacts.map((artifact) => artifact.id),
    manifest.artifacts.map((artifact) => artifact.sourceRepository),
    context,
  );

  for (const artifact of manifest.artifacts) {
    const pathAttestation = maps.paths.get(artifact.id);
    if (pathAttestation === undefined) throw new Error(`artifact ${artifact.id} has no path attestation`);
    const path = resolveTrustedRuntimeArtifact(trustedRoot, artifact.runtimeRelativePath, artifact.id);
    const stats = statSync(path);
    const digest = fileSha256(path);
    if (digest !== artifact.sha256 || stats.size !== artifact.size) throw new Error(`runtime artifact bytes mismatch for ${artifact.id}`);
    verifyAttestedClaims(artifact, digest, maps);
    if (artifact.kind === "binary") {
      if ((stats.mode & 0o111) === 0) throw new Error(`binary artifact ${artifact.id} is not executable: ${path}`);
      if (artifact.versionProbe === undefined || artifact.versionOutput === undefined) {
        throw new Error(`binary artifact ${artifact.id} is missing recorded probe data`);
      }
      if (canonicalJson(artifact.versionProbe.args) !== canonicalJson(["--version"])) {
        throw new Error(`binary artifact ${artifact.id} version probe must be exactly --version`);
      }
      const output = runVersionProbe(path, artifact.versionProbe.args, artifact.versionProbe.timeoutMs, artifact.id);
      if (output !== artifact.versionOutput) {
        throw new Error(`runtime version probe mismatch for ${artifact.id}: expected ${JSON.stringify(artifact.versionOutput)}, got ${JSON.stringify(output)}`);
      }
    }
  }
  return manifest;
}

export function parseCampaignInput(path: string): Record<string, unknown> {
  return parseVersionedText(readFileSync(path, "utf8"), "chaos.campaign-input/v1");
}

export function parseProvenanceContext(path: string): ProvenanceContext {
  return parseVersionedText(readFileSync(path, "utf8"), "chaos.provenance-context/v1") as unknown as ProvenanceContext;
}
