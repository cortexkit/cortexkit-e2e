import { spawnSync } from "node:child_process";
import { readFileSync, statSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";

import { fileSha256 } from "./durable.js";
import { parseVersionedText, validateVersionedDocument } from "./schema.js";

interface SourceRevision {
  kind: "gitSha" | "releaseTag";
  value: string;
}

interface VersionProbe {
  args: string[];
  expectedOutput: string;
  timeoutMs?: number;
}

interface CampaignArtifactInput {
  id: string;
  kind: "binary" | "model";
  path: string;
  product: string;
  name: string;
  sourceRepository: string;
  sourceRevision: SourceRevision;
  sourceAssetUrl?: string;
  expectedSha256: string;
  buildProfile: string;
  target: string;
  versionProbe?: VersionProbe;
}

interface CampaignInput {
  schemaVersion: "chaos.campaign-input/v1";
  campaignId: string;
  harnessGitSha: string;
  imageDigest: string;
  podFailurePauseImage: string;
  artifacts: CampaignArtifactInput[];
}

export interface ArtifactManifestEntry {
  id: string;
  kind: "binary" | "model";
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
  return isAbsolute(path) ? path : resolve(baseDirectory, path);
}

function runVersionProbe(artifactPath: string, probe: VersionProbe, artifactId: string): string {
  const result = spawnSync(artifactPath, probe.args, {
    encoding: "utf8",
    timeout: probe.timeoutMs ?? 10_000,
    maxBuffer: 1024 * 1024,
  });
  if (result.error !== undefined) throw new Error(`version probe for ${artifactId} failed: ${result.error.message}`);
  if (result.status !== 0) {
    throw new Error(`version probe for ${artifactId} exited ${String(result.status)}: ${normalizedProbeOutput(result.stderr)}`);
  }
  const output = normalizedProbeOutput(result.stdout);
  if (output.length === 0) throw new Error(`version probe for ${artifactId} produced no output`);
  if (output !== probe.expectedOutput) {
    throw new Error(`version probe mismatch for ${artifactId}: expected ${JSON.stringify(probe.expectedOutput)}, got ${JSON.stringify(output)}`);
  }
  return output;
}

export function compileArtifactManifest(value: unknown, baseDirectory = process.cwd()): ArtifactManifest {
  validateVersionedDocument(value, "chaos.campaign-input/v1");
  const input = value as CampaignInput;
  const ids = new Set<string>();
  const artifacts: ArtifactManifestEntry[] = [];

  for (const artifact of input.artifacts) {
    if (ids.has(artifact.id)) throw new Error(`campaign artifacts contains duplicate id ${artifact.id}`);
    ids.add(artifact.id);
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

    let versionOutput: string | undefined;
    if (artifact.kind === "binary") {
      if ((stats.mode & 0o111) === 0) throw new Error(`binary artifact ${artifact.id} is not executable: ${path}`);
      if (artifact.versionProbe === undefined) throw new Error(`binary artifact ${artifact.id} is missing a version probe`);
      versionOutput = runVersionProbe(path, artifact.versionProbe, artifact.id);
    }

    artifacts.push({
      id: artifact.id,
      kind: artifact.kind,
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

export function parseCampaignInput(path: string): Record<string, unknown> {
  return parseVersionedText(readFileSync(path, "utf8"), "chaos.campaign-input/v1");
}
