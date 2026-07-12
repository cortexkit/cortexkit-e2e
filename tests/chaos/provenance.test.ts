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
  verifyGitHubReleaseAuthority,
  verifyReleaseManifest,
  type GitHubReleaseAuthority,
  type RuntimeImagePolicy,
} from "../../src/chaos/provenance.js";
import { validateVersionedDocument } from "../../src/chaos/schema.js";

const roots: string[] = [];
const HASH = "a".repeat(64);
const HEAD = "b".repeat(40);
const ED25519_SEED = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

function root(): string {
  const path = mkdtempSync(join(tmpdir(), "chaos-provenance-"));
  roots.push(path);
  return path;
}

function sha256(bytes: Uint8Array | string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function policy(runtimeArtifacts: RuntimeImagePolicy["runtimeArtifacts"] = [{ id: "fixture-model", kind: "model", runtimeRelativePath: "models/fixture.onnx", probe: null }]): RuntimeImagePolicy {
  return {
    schemaVersion: "chaos.runtime-image-policy/v1",
    release: {
      repository: "cortexkit/cortexkit-e2e",
      workflowPath: ".github/workflows/chaos-image-release.yml",
      workflowBlobSha256: "1".repeat(64),
      environment: "chaos-release",
      artifactName: "chaos-release-bundle",
    },
    platform: "linux/amd64",
    recipeSha256: "2".repeat(64),
    runtimeArtifacts,
    fixedArchiveMembers: ["release-manifest.json"],
    archiveLimits: { maxEntries: 32, maxExpandedBytes: 1024 * 1024, maxCompressionRatio: 20 },
    contentDigests: {
      chartSha256: "3".repeat(64),
      valuesVariants: { deterministic: "4".repeat(64) },
      capabilitySha256: "5".repeat(64),
      scenarioSha256: "6".repeat(64),
      workloadSha256: "7".repeat(64),
      hostWitnessBundleSha256: "8".repeat(64),
    },
  };
}

function releaseManifest(runtimePolicy: RuntimeImagePolicy): Record<string, unknown> {
  return {
    schemaVersion: "chaos.release-manifest/v1",
    runtimeImagePolicySha256: sha256(canonicalJson(runtimePolicy)),
    runtimeImage: {
      repository: "ghcr.io/cortexkit/chaos-runtime",
      platform: "linux/amd64",
      manifestDigest: `sha256:${"9".repeat(64)}`,
      configDigest: `sha256:${"a".repeat(64)}`,
      layerDigests: [`sha256:${"b".repeat(64)}`],
    },
    pauseImage: {
      repository: "registry.k8s.io/pause",
      platform: "linux/amd64",
      manifestDigest: `sha256:${"c".repeat(64)}`,
      configDigest: `sha256:${"d".repeat(64)}`,
      layerDigests: [`sha256:${"e".repeat(64)}`],
    },
    sourceLockSha256: "f".repeat(64),
    artifactsSha256: "0".repeat(64),
    chartSha256: runtimePolicy.contentDigests.chartSha256,
    valuesVariants: runtimePolicy.contentDigests.valuesVariants,
    capabilitySha256: runtimePolicy.contentDigests.capabilitySha256,
    scenarioSha256: runtimePolicy.contentDigests.scenarioSha256,
    workloadSha256: runtimePolicy.contentDigests.workloadSha256,
    hostWitnessBundleSha256: runtimePolicy.contentDigests.hostWitnessBundleSha256,
    producer: {
      repository: runtimePolicy.release.repository,
      workflowPath: runtimePolicy.release.workflowPath,
      workflowBlobSha256: runtimePolicy.release.workflowBlobSha256,
      headSha: HEAD,
      headRef: "refs/heads/full-chaos-suite",
      runId: 42,
      runAttempt: 1,
    },
  };
}

const CRC_TABLE = Array.from({ length: 256 }, (_, index) => {
  let value = index;
  for (let bit = 0; bit < 8; bit += 1) value = (value & 1) === 1 ? 0xedb88320 ^ (value >>> 1) : value >>> 1;
  return value >>> 0;
});

function crc32(bytes: Uint8Array): number {
  let value = 0xffffffff;
  for (const byte of bytes) value = CRC_TABLE[(value ^ byte) & 0xff]! ^ (value >>> 8);
  return (value ^ 0xffffffff) >>> 0;
}

interface ZipMember {
  name: string;
  bytes: Uint8Array;
  flags?: number;
  method?: number;
  externalAttributes?: number;
  declaredSize?: number;
}

function u16(value: number): Buffer {
  const bytes = Buffer.alloc(2);
  bytes.writeUInt16LE(value);
  return bytes;
}

function u32(value: number): Buffer {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32LE(value >>> 0);
  return bytes;
}

function storedZip(members: ZipMember[], trailing = Buffer.alloc(0)): Buffer {
  const locals: Buffer[] = [];
  const central: Buffer[] = [];
  let localOffset = 0;
  for (const member of members) {
    const name = Buffer.from(member.name, "utf8");
    const content = Buffer.from(member.bytes);
    const flags = member.flags ?? 0;
    const method = member.method ?? 0;
    const crc = crc32(content);
    const size = member.declaredSize ?? content.byteLength;
    const local = Buffer.concat([
      u32(0x04034b50), u16(20), u16(flags), u16(method), u16(0), u16(0), u32(crc), u32(content.byteLength), u32(size), u16(name.byteLength), u16(0), name, content,
    ]);
    locals.push(local);
    central.push(Buffer.concat([
      u32(0x02014b50), u16(0x0314), u16(20), u16(flags), u16(method), u16(0), u16(0), u32(crc), u32(content.byteLength), u32(size), u16(name.byteLength), u16(0), u16(0), u16(0), u16(0), u32(member.externalAttributes ?? (0x8000 << 16)), u32(localOffset), name,
    ]));
    localOffset += local.byteLength;
  }
  const centralBytes = Buffer.concat(central);
  const eocd = Buffer.concat([u32(0x06054b50), u16(0), u16(0), u16(members.length), u16(members.length), u32(centralBytes.byteLength), u32(localOffset), u16(0)]);
  return Buffer.concat([...locals, centralBytes, eocd, trailing]);
}

function authority(archive: Uint8Array, runtimePolicy: RuntimeImagePolicy): GitHubReleaseAuthority {
  const digest = sha256(archive);
  return {
    schemaVersion: "chaos.github-release-authority/v1",
    repository: runtimePolicy.release.repository,
    workflowPath: runtimePolicy.release.workflowPath,
    workflowBlobSha256: runtimePolicy.release.workflowBlobSha256,
    event: "workflow_dispatch",
    runId: 42,
    runAttempt: 1,
    headSha: HEAD,
    headRef: "refs/heads/full-chaos-suite",
    conclusion: "success",
    environmentApproval: {
      environment: "chaos-release",
      approved: true,
      reviewerLogin: "release-reviewer",
      reviewerType: "User",
      approvedHeadSha: HEAD,
      approvedHeadRef: "refs/heads/full-chaos-suite",
      deploymentId: 77,
    },
    artifact: {
      id: 99,
      name: runtimePolicy.release.artifactName,
      runId: 42,
      runAttempt: 1,
      expired: false,
      apiDigest: `sha256:${digest}`,
    },
    downloadedArchiveSha256: digest,
  };
}

function validBundle(runtimePolicy = policy()): { archive: Buffer; authority: GitHubReleaseAuthority } {
  const manifestBytes = Buffer.from(`${JSON.stringify(releaseManifest(runtimePolicy))}\n`);
  const archive = storedZip([{ name: "release-manifest.json", bytes: manifestBytes }]);
  return { archive, authority: authority(archive, runtimePolicy) };
}

function privateKey() {
  return createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(ED25519_SEED, "hex")]), format: "der", type: "pkcs8" });
}

afterEach(() => {
  for (const path of roots.splice(0)) rmSync(path, { recursive: true, force: true });
});

describe("acyclic release authority", () => {
  test("authenticates exact GitHub authority, archive bytes, deterministic extraction, and manifest joins", () => {
    const runtimePolicy = policy();
    const fixture = validBundle(runtimePolicy);
    const authenticated = verifyGitHubReleaseAuthority(fixture.authority, runtimePolicy, fixture.archive);
    const extracted = extractDeterministicReleaseBundle(fixture.archive, runtimePolicy);
    expect(extracted.index.archiveSha256).toBe(fixture.authority.downloadedArchiveSha256);
    expect(extracted.index.entries.map((entry) => entry.path)).toEqual(["release-manifest.json"]);
    expect(verifyReleaseManifest(extracted, authenticated, runtimePolicy).schemaVersion).toBe("chaos.release-manifest/v1");
  });

  test("rejects PR, rerun, unapproved, failed, wrong-owner, null-digest, and archive substitution authority", () => {
    const runtimePolicy = policy();
    const fixture = validBundle(runtimePolicy);
    const mutations: Array<[string, (value: Record<string, unknown>) => void]> = [
      ["event", (value) => { value.event = "pull_request"; }],
      ["attempt", (value) => { value.runAttempt = 2; }],
      ["conclusion", (value) => { value.conclusion = "failure"; }],
      ["approval", (value) => { (value.environmentApproval as Record<string, unknown>).approved = false; }],
      ["approved head", (value) => { (value.environmentApproval as Record<string, unknown>).approvedHeadSha = "c".repeat(40); }],
      ["artifact owner", (value) => { (value.artifact as Record<string, unknown>).runId = 43; }],
      ["null digest", (value) => { (value.artifact as Record<string, unknown>).apiDigest = null; }],
      ["workflow", (value) => { value.workflowPath = ".github/workflows/e2e.yml"; }],
    ];
    for (const [name, mutate] of mutations) {
      const changed = structuredClone(fixture.authority) as unknown as Record<string, unknown>;
      mutate(changed);
      expect(() => verifyGitHubReleaseAuthority(changed, runtimePolicy, fixture.archive), name).toThrow();
    }
    const changedArchive = Buffer.concat([fixture.archive, Buffer.from("substitution")]);
    expect(() => verifyGitHubReleaseAuthority(fixture.authority, runtimePolicy, changedArchive)).toThrow("archive");
  });

  test("rejects ambiguous, colliding, unsafe, non-regular, encrypted, unsupported, and bomb ZIP interpretations", () => {
    const runtimePolicy = policy();
    const manifest = Buffer.from(`${JSON.stringify(releaseManifest(runtimePolicy))}\n`);
    const cases: Array<[string, Buffer]> = [
      ["duplicate", storedZip([{ name: "release-manifest.json", bytes: manifest }, { name: "release-manifest.json", bytes: manifest }])],
      ["case collision", storedZip([{ name: "release-manifest.json", bytes: manifest }, { name: "RELEASE-MANIFEST.JSON", bytes: manifest }])],
      ["normalization collision", storedZip([{ name: "release-manifest.json", bytes: manifest }, { name: "e\u0301.json", bytes: manifest }])],
      ["absolute", storedZip([{ name: "/release-manifest.json", bytes: manifest }])],
      ["traversal", storedZip([{ name: "../release-manifest.json", bytes: manifest }])],
      ["symlink", storedZip([{ name: "release-manifest.json", bytes: manifest, externalAttributes: (0xa000 << 16) >>> 0 }])],
      ["encrypted", storedZip([{ name: "release-manifest.json", bytes: manifest, flags: 1 }])],
      ["unsupported compression", storedZip([{ name: "release-manifest.json", bytes: manifest, method: 12 }])],
      ["bomb", storedZip([{ name: "release-manifest.json", bytes: Buffer.from("x"), declaredSize: 1000 }])],
      ["trailing ambiguity", storedZip([{ name: "release-manifest.json", bytes: manifest }], Buffer.from("trailing"))],
    ];
    for (const [name, archive] of cases) expect(() => extractDeterministicReleaseBundle(archive, runtimePolicy), name).toThrow();
  });

  test("treats extracted hashes as joins and rejects release-manifest substitution", () => {
    const runtimePolicy = policy();
    const substituted = releaseManifest(runtimePolicy);
    substituted.capabilitySha256 = "f".repeat(64);
    const archive = storedZip([{ name: "release-manifest.json", bytes: Buffer.from(JSON.stringify(substituted)) }]);
    const authenticated = verifyGitHubReleaseAuthority(authority(archive, runtimePolicy), runtimePolicy, archive);
    const bundle = extractDeterministicReleaseBundle(archive, runtimePolicy);
    expect(() => verifyReleaseManifest(bundle, authenticated, runtimePolicy)).toThrow("content digests");
  });

  test("rejects obsolete self-issued image authority and recursive image digest claims", () => {
    expect(() => validateVersionedDocument({ schemaVersion: "chaos.provenance-context/v1", observedImageDigest: `sha256:${HASH}` })).toThrow("unknown schema version");
    expect(() => validateVersionedDocument({
      schemaVersion: "chaos.artifact-manifest/v1",
      runtimeImagePolicySha256: HASH,
      sourceLockSha256: HASH,
      recipeSha256: HASH,
      platform: "linux/amd64",
      imageDigest: `sha256:${HASH}`,
      artifacts: [],
    }, "chaos.artifact-manifest/v1")).toThrow("validation failed");
  });
});

describe("artifact measurement and runner admission", () => {
  test("compiles measured staged bytes without image-local authority and remeasures runtime bytes", () => {
    const directory = root();
    const binary = join(directory, "fixture");
    writeFileSync(binary, '#!/bin/sh\n[ "$1" = "--version" ] || exit 4\necho fixture-1\n');
    chmodSync(binary, 0o755);
    const runtimePolicy = policy([{ id: "fixture", kind: "source-built-binary", runtimeRelativePath: "fixture", probe: { argv: ["--version"], timeoutMs: 2000 } }]);
    const measurements = {
      schemaVersion: "chaos.artifact-measurements/v1",
      runtimeImagePolicySha256: sha256(canonicalJson(runtimePolicy)),
      sourceLockSha256: "f".repeat(64),
      recipeSha256: runtimePolicy.recipeSha256,
      platform: "linux/amd64",
      artifacts: [{
        id: "fixture", kind: "source-built-binary", stagingPath: binary, runtimeRelativePath: "fixture", mode: 0o755,
        join: { sourceRepository: "https://github.com/cortexkit/fixture", sourceHeadSha: HEAD, commandSha256: HASH, profile: "release", target: "x86_64-unknown-linux-gnu", compiler: "rustc 1.96.0", elfMachine: "x86-64", probe: { argv: ["--version"], timeoutMs: 2000 } },
      }],
    };
    const manifest = compileArtifactManifest(measurements, runtimePolicy, directory);
    expect(manifest.artifacts[0]).toMatchObject({ id: "fixture", sha256: sha256(readFileSync(binary)), runtimeRelativePath: "fixture" });
    expect(measureRuntimeArtifacts(manifest, directory)[0]).toMatchObject({ artifactId: "fixture", probeOutput: "fixture-1" });
    expect(manifest).not.toHaveProperty("imageDigest");
  });

  test("runs the artifact compiler CLI end to end", () => {
    const directory = root();
    const binary = join(directory, "fixture");
    writeFileSync(binary, '#!/bin/sh\necho fixture-1\n');
    chmodSync(binary, 0o755);
    const runtimePolicy = policy([{ id: "fixture", kind: "source-built-binary", runtimeRelativePath: "fixture", probe: { argv: ["--version"], timeoutMs: 2000 } }]);
    const measurements = {
      schemaVersion: "chaos.artifact-measurements/v1", runtimeImagePolicySha256: sha256(canonicalJson(runtimePolicy)), sourceLockSha256: "f".repeat(64), recipeSha256: runtimePolicy.recipeSha256, platform: "linux/amd64",
      artifacts: [{ id: "fixture", kind: "source-built-binary", stagingPath: binary, runtimeRelativePath: "fixture", mode: 0o755, join: { sourceRepository: "https://github.com/cortexkit/fixture", sourceHeadSha: HEAD, commandSha256: HASH, profile: "release", target: "x86_64-unknown-linux-gnu", compiler: "rustc 1.96.0", elfMachine: "x86-64", probe: { argv: ["--version"], timeoutMs: 2000 } } }],
    };
    const policyPath = join(directory, "policy.json");
    const measurementsPath = join(directory, "measurements.json");
    const output = join(directory, "artifacts.json");
    writeFileSync(policyPath, JSON.stringify(runtimePolicy));
    writeFileSync(measurementsPath, JSON.stringify(measurements));
    const result = Bun.spawnSync(["bun", "scripts/compile-chaos-manifest.ts", policyPath, measurementsPath, output], { cwd: process.cwd() });
    expect(result.exitCode).toBe(0);
    expect(JSON.parse(readFileSync(output, "utf8"))).not.toHaveProperty("imageDigest");
  }, 20_000);

  test("verifies runner-created campaign admission with exact CA and admission-signer SPKI binding", () => {
    const signer = privateKey();
    const spki = createPublicKey(signer).export({ format: "der", type: "spki" });
    const spkiSha256 = sha256(spki);
    const payload = {
      schemaVersion: "chaos.campaign-provenance-payload/v1",
      campaignId: "campaign-1",
      githubAuthoritySha256: HASH,
      archiveSha256: HASH,
      releaseManifestSha256: HASH,
      runtimeImageManifestDigest: `sha256:${HASH}`,
      pauseImageManifestDigest: `sha256:${HASH}`,
      chartSha256: HASH,
      valuesSha256: HASH,
      capabilitySha256: HASH,
      scenarioSha256: HASH,
      workloadSha256: HASH,
      networkAllowlistSha256: HASH,
      networkForbiddenSha256: HASH,
      campaignCaSpkiSha256: "c".repeat(64),
      admissionSignerSpkiSha256: spkiSha256,
    };
    const payloadBytes = Buffer.from(JSON.stringify(payload));
    const signature = sign(null, Buffer.concat([Buffer.from("cortexkit-chaos-campaign-provenance\0"), payloadBytes]), signer);
    const admission = {
      schemaVersion: "chaos.campaign-provenance-admission/v1",
      payloadBase64: payloadBytes.toString("base64"),
      payloadSha256: sha256(payloadBytes),
      admissionSignerSpkiSha256: spkiSha256,
      signatureBase64: signature.toString("base64"),
    };
    expect(verifyCampaignProvenanceAdmission(admission, spki).campaignId).toBe("campaign-1");
    const selfIssued = structuredClone(payload) as Record<string, unknown>;
    selfIssued.imageDigest = `sha256:${HASH}`;
    const selfIssuedBytes = Buffer.from(JSON.stringify(selfIssued));
    const changed = { ...admission, payloadBase64: selfIssuedBytes.toString("base64"), payloadSha256: sha256(selfIssuedBytes), signatureBase64: sign(null, Buffer.concat([Buffer.from("cortexkit-chaos-campaign-provenance\0"), selfIssuedBytes]), signer).toString("base64") };
    expect(() => verifyCampaignProvenanceAdmission(changed, spki)).toThrow("validation failed");
  });
});
