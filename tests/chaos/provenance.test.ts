import { afterEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import {
  compileArtifactManifest,
  verifyArtifactManifest,
  type ProvenanceContext,
} from "../../src/chaos/provenance.js";
import { validateVersionedDocument } from "../../src/chaos/schema.js";

const roots: string[] = [];
const SHA = "a".repeat(40);
const OTHER_SHA = "d".repeat(40);
const IMAGE_DIGEST = `sha256:${"b".repeat(64)}`;
const OTHER_IMAGE_DIGEST = `sha256:${"e".repeat(64)}`;
const PAUSE_IMAGE = `registry.example/chaos/pause@sha256:${"c".repeat(64)}`;
const REPOSITORY = "https://github.com/cortexkit/fixture";

function createRoot(): string {
  const root = mkdtempSync(join(tmpdir(), "cke2e-provenance-"));
  roots.push(root);
  return root;
}

function digest(bytes: string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function campaign(path: string, expectedSha256: string): Record<string, unknown> {
  return {
    schemaVersion: "chaos.campaign-input/v1",
    campaignId: "campaign-fixture",
    harnessGitSha: SHA,
    imageDigest: IMAGE_DIGEST,
    podFailurePauseImage: PAUSE_IMAGE,
    artifacts: [
      {
        id: "fixture-binary",
        kind: "binary",
        path,
        runtimeRelativePath: "fixture",
        product: "fixture-product",
        name: "fixture",
        sourceRepository: REPOSITORY,
        sourceRevision: { kind: "gitSha", value: SHA },
        expectedSha256,
        buildProfile: "release",
        target: "x86_64-unknown-linux-gnu",
        versionProbe: { args: ["--version"], expectedOutput: "fixture 1.2.3", timeoutMs: 2_000 },
      },
    ],
  };
}

function writeAttestation(root: string, name: string, value: unknown): { path: string; sha256: string } {
  const path = join(root, name);
  const bytes = `${JSON.stringify(value)}\n`;
  writeFileSync(path, bytes);
  return { path, sha256: digest(bytes) };
}

function context(path: string, artifactSha256: string): ProvenanceContext {
  const root = dirname(path);
  const harnessAttestation = writeAttestation(root, "harness-attestation.json", {
    schemaVersion: "chaos.harness-attestation/v1",
    harnessGitSha: SHA,
  });
  const imageAttestation = writeAttestation(root, "image-attestation.json", {
    schemaVersion: "chaos.image-attestation/v1",
    imageDigest: IMAGE_DIGEST,
  });
  const sourceClaim = {
    schemaVersion: "chaos.source-checkout-attestation/v1",
    sourceRepository: REPOSITORY,
    observedRevision: { kind: "gitSha" as const, value: SHA },
  };
  const sourceAttestation = writeAttestation(root, "source-attestation.json", sourceClaim);
  const buildClaim = {
    schemaVersion: "chaos.build-attestation/v1",
    artifactId: "fixture-binary",
    sourceRepository: REPOSITORY,
    sourceRevision: { kind: "gitSha" as const, value: SHA },
    buildProfile: "release",
    target: "x86_64-unknown-linux-gnu",
    artifactSha256,
  };
  const buildAttestation = writeAttestation(root, "fixture-binary-build.json", buildClaim);
  return {
    schemaVersion: "chaos.provenance-context/v1",
    observedHarnessGitSha: SHA,
    harnessAttestation,
    observedImageDigest: IMAGE_DIGEST,
    imageAttestation,
    sourceCheckouts: [
      {
        sourceRepository: REPOSITORY,
        observedRevision: sourceClaim.observedRevision,
        checkoutAttestationPath: sourceAttestation.path,
        checkoutAttestationSha256: sourceAttestation.sha256,
      },
    ],
    builds: [
      {
        artifactId: "fixture-binary",
        sourceRepository: REPOSITORY,
        sourceRevision: buildClaim.sourceRevision,
        buildProfile: "release",
        target: "x86_64-unknown-linux-gnu",
        artifactSha256,
        buildAttestationPath: buildAttestation.path,
        buildAttestationSha256: buildAttestation.sha256,
      },
    ],
    artifactPaths: [{ artifactId: "fixture-binary", path }],
  };
}

function executable(root: string): { path: string; versionPath: string; bytes: string } {
  const path = join(root, "fixture");
  const versionPath = join(root, "version.txt");
  const bytes = `#!/bin/sh\n[ "$1" = "--version" ] || exit 3\ncat '${versionPath}'\n`;
  writeFileSync(path, bytes);
  writeFileSync(versionPath, "fixture 1.2.3\n");
  chmodSync(path, 0o700);
  return { path, versionPath, bytes };
}

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe("artifact provenance compiler", () => {
  test("measures a real executable and records only attested claims", () => {
    const root = createRoot();
    const binary = executable(root);
    const manifest = compileArtifactManifest(campaign(binary.path, digest(binary.bytes)), context(binary.path, digest(binary.bytes)), root);
    expect(manifest).toMatchObject({
      campaignId: "campaign-fixture",
      harnessGitSha: SHA,
      imageDigest: IMAGE_DIGEST,
      artifacts: [
        {
          id: "fixture-binary",
          sha256: digest(binary.bytes),
          versionOutput: "fixture 1.2.3",
          versionProbe: { args: ["--version"], timeoutMs: 2_000 },
        },
      ],
    });
  });

  test("rejects changed source, harness, image, target, and profile claims", () => {
    const root = createRoot();
    const binary = executable(root);
    const input = campaign(binary.path, digest(binary.bytes));
    const measured = context(binary.path, digest(binary.bytes));

    const sourceMutation = structuredClone(input);
    const sourceArtifact = (sourceMutation.artifacts as Array<Record<string, unknown>>)[0]!;
    sourceArtifact.sourceRevision = { kind: "gitSha", value: OTHER_SHA };
    expect(() => compileArtifactManifest(sourceMutation, measured, root)).toThrow("source revision mismatch");

    const harnessMutation = structuredClone(input);
    harnessMutation.harnessGitSha = OTHER_SHA;
    expect(() => compileArtifactManifest(harnessMutation, measured, root)).toThrow("harness Git SHA mismatch");

    const imageMutation = structuredClone(input);
    imageMutation.imageDigest = OTHER_IMAGE_DIGEST;
    expect(() => compileArtifactManifest(imageMutation, measured, root)).toThrow("image digest mismatch");

    const targetContext = structuredClone(measured);
    targetContext.builds[0]!.target = "aarch64-unknown-linux-gnu";
    expect(() => compileArtifactManifest(input, targetContext, root)).toThrow("attestation claim mismatch");

    const profileContext = structuredClone(measured);
    profileContext.builds[0]!.buildProfile = "debug";
    expect(() => compileArtifactManifest(input, profileContext, root)).toThrow("attestation claim mismatch");
  });

  test("rejects missing probes and mutated compile-time bytes", () => {
    const root = createRoot();
    const binary = executable(root);
    const measured = context(binary.path, digest(binary.bytes));
    const missingProbe = campaign(binary.path, digest(binary.bytes));
    delete ((missingProbe.artifacts as Array<Record<string, unknown>>)[0]!).versionProbe;
    expect(() => compileArtifactManifest(missingProbe, measured, root)).toThrow("validation failed");

    writeFileSync(binary.path, `${binary.bytes}# mutation\n`);
    chmodSync(binary.path, 0o700);
    expect(() => compileArtifactManifest(campaign(binary.path, digest(binary.bytes)), measured, root)).toThrow("artifact digest mismatch");
  });

  test("canonically sorts artifact entries independent of campaign input order", () => {
    const root = createRoot();
    const binary = executable(root);
    const modelPath = join(root, "model.bin");
    writeFileSync(modelPath, "model-bytes");
    const input = campaign(binary.path, digest(binary.bytes));
    const binaryArtifact = (input.artifacts as Array<Record<string, unknown>>)[0]!;
    const modelArtifact = {
      id: "aaa-model",
      kind: "model",
      path: modelPath,
      runtimeRelativePath: "model.bin",
      product: "fixture-product",
      name: "model",
      sourceRepository: REPOSITORY,
      sourceRevision: { kind: "gitSha", value: SHA },
      expectedSha256: digest("model-bytes"),
      buildProfile: "release",
      target: "any",
    };
    input.artifacts = [binaryArtifact, modelArtifact];
    const measured = context(binary.path, digest(binary.bytes));
    const modelBuildClaim = {
      schemaVersion: "chaos.build-attestation/v1",
      artifactId: "aaa-model",
      sourceRepository: REPOSITORY,
      sourceRevision: { kind: "gitSha" as const, value: SHA },
      buildProfile: "release",
      target: "any",
      artifactSha256: digest("model-bytes"),
    };
    const modelBuildAttestation = writeAttestation(root, "aaa-model-build.json", modelBuildClaim);
    measured.builds.push({
      artifactId: "aaa-model",
      sourceRepository: REPOSITORY,
      sourceRevision: modelBuildClaim.sourceRevision,
      buildProfile: "release",
      target: "any",
      artifactSha256: digest("model-bytes"),
      buildAttestationPath: modelBuildAttestation.path,
      buildAttestationSha256: modelBuildAttestation.sha256,
    });
    measured.artifactPaths.push({ artifactId: "aaa-model", path: modelPath });

    const manifest = compileArtifactManifest(input, measured, root);
    expect(manifest.artifacts.map((artifact) => artifact.id)).toEqual(["aaa-model", "fixture-binary"]);
    const reversed = structuredClone(manifest);
    reversed.artifacts.reverse();
    expect(() => verifyArtifactManifest(reversed, measured, root)).toThrow("canonically sorted");
  });

  test("rejects mutated bytes and changed probe output during startup revalidation", () => {
    const root = createRoot();
    const binary = executable(root);
    const measured = context(binary.path, digest(binary.bytes));
    const manifest = compileArtifactManifest(campaign(binary.path, digest(binary.bytes)), measured, root);
    expect(verifyArtifactManifest(manifest, measured, root)).toEqual(manifest);

    writeFileSync(binary.path, `${binary.bytes}# mutation\n`);
    expect(() => verifyArtifactManifest(manifest, measured, root)).toThrow("runtime artifact bytes mismatch");
    writeFileSync(binary.path, binary.bytes);
    chmodSync(binary.path, 0o700);
    writeFileSync(binary.versionPath, "fixture 9.9.9\n");
    expect(() => verifyArtifactManifest(manifest, measured, root)).toThrow("runtime version probe mismatch");
  });

  test("rejects unsafe runtime paths, probe drift, escaping symlinks, and non-regular files", () => {
    const root = createRoot();
    const binary = executable(root);
    const measured = context(binary.path, digest(binary.bytes));
    const input = campaign(binary.path, digest(binary.bytes));

    for (const unsafe of ["/absolute/fixture", "../fixture", "nested/../fixture"]) {
      const changed = structuredClone(input) as { artifacts: Array<{ runtimeRelativePath: string }> };
      changed.artifacts[0]!.runtimeRelativePath = unsafe;
      expect(() => compileArtifactManifest(changed, measured, root)).toThrow();
    }
    const probeDrift = structuredClone(input) as { artifacts: Array<{ versionProbe: { args: string[] } }> };
    probeDrift.artifacts[0]!.versionProbe.args = ["version"];
    expect(() => compileArtifactManifest(probeDrift, measured, root)).toThrow("validation failed");

    const manifest = compileArtifactManifest(input, measured, root);
    const outsideRoot = createRoot();
    const outside = executable(outsideRoot);
    unlinkSync(binary.path);
    symlinkSync(outside.path, binary.path);
    expect(() => verifyArtifactManifest(manifest, measured, root, root)).toThrow("escapes trusted root");

    unlinkSync(binary.path);
    mkdirSync(binary.path);
    expect(() => verifyArtifactManifest(manifest, measured, root, root)).toThrow("not a regular file");
  });

  test("records only an observed full-SHA private checkout as provenance input", () => {
    const root = createRoot();
    writeFileSync(join(root, "source.txt"), "source\n");
    for (const command of [
      ["git", "init", "--quiet", root],
      ["git", "-C", root, "config", "user.name", "Fixture"],
      ["git", "-C", root, "config", "user.email", "fixture@example.invalid"],
      ["git", "-C", root, "add", "source.txt"],
      ["git", "-C", root, "commit", "--quiet", "-m", "fixture"],
    ]) {
      expect(Bun.spawnSync(command).exitCode).toBe(0);
    }
    const revision = Bun.spawnSync(["git", "-C", root, "rev-parse", "HEAD"]).stdout.toString().trim();
    const outputPath = join(root, "checkout-provenance.json");
    const result = Bun.spawnSync([
      "bun",
      "scripts/record-checkout-provenance.ts",
      outputPath,
      `${REPOSITORY},${revision},${root}`,
    ], { cwd: process.cwd() });
    expect(result.exitCode).toBe(0);
    const recorded = JSON.parse(readFileSync(outputPath, "utf8")) as unknown;
    const validated = validateVersionedDocument(recorded, "chaos.checkout-record/v1");
    const checkouts = validated.checkouts as Array<{ expectedGitSha: string; observedGitSha: string }>;
    expect(checkouts[0]).toMatchObject({ expectedGitSha: revision, observedGitSha: revision });

    const invoke = (output: string, ...specifications: string[]) => Bun.spawnSync([
      "bun",
      "scripts/record-checkout-provenance.ts",
      output,
      ...specifications,
    ], { cwd: process.cwd() });

    const wrongSha = invoke(join(root, "wrong-sha.json"), `${REPOSITORY},${OTHER_SHA},${root}`);
    expect(wrongSha.exitCode).not.toBe(0);
    expect(wrongSha.stderr.toString()).toContain("checkout SHA mismatch");

    const malformed = invoke(join(root, "malformed.json"), "not-a-three-field-specification");
    expect(malformed.exitCode).not.toBe(0);
    expect(malformed.stderr.toString()).toContain("usage:");

    const duplicateRepository = invoke(
      join(root, "duplicate-repository.json"),
      `${REPOSITORY},${revision},${root}`,
      `${REPOSITORY},${revision},${join(root, "other")}`,
    );
    expect(duplicateRepository.exitCode).not.toBe(0);
    expect(duplicateRepository.stderr.toString()).toContain("duplicate source repository");

    const duplicatePath = invoke(
      join(root, "duplicate-path.json"),
      `${REPOSITORY},${revision},${root}`,
      `https://github.com/cortexkit/other,${revision},${root}`,
    );
    expect(duplicatePath.exitCode).not.toBe(0);
    expect(duplicatePath.stderr.toString()).toContain("duplicate checkout path");

    const collision = invoke(outputPath, `${REPOSITORY},${revision},${root}`);
    expect(collision.exitCode).not.toBe(0);
    expect(collision.stderr.toString()).toContain("EEXIST");
  }, 40_000);

  test("runs the compiler wrapper end to end and keeps startup verification rooted at /opt/cortexkit", () => {
    const root = createRoot();
    const binary = executable(root);
    const measured = context(binary.path, digest(binary.bytes));
    const campaignPath = join(root, "campaign.json");
    const manifestPath = join(root, "artifacts.json");
    const contextPath = join(root, "context.json");
    writeFileSync(campaignPath, `${JSON.stringify(campaign(binary.path, digest(binary.bytes)))}\n`);
    writeFileSync(contextPath, `${JSON.stringify(measured)}\n`);

    const compile = Bun.spawnSync([
      "bun",
      "scripts/compile-chaos-manifest.ts",
      campaignPath,
      contextPath,
      manifestPath,
    ], { cwd: process.cwd() });
    expect(compile.exitCode).toBe(0);
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as unknown;
    expect(verifyArtifactManifest(manifest, measured, root, root).schemaVersion).toBe("chaos.artifact-manifest/v1");

    const overrideAttempt = Bun.spawnSync([
      "bun",
      "scripts/verify-chaos-manifest.ts",
      manifestPath,
      contextPath,
    ], { cwd: process.cwd() });
    expect(overrideAttempt.exitCode).not.toBe(0);
    expect(overrideAttempt.stderr.toString()).toContain("usage:");

    writeFileSync(binary.versionPath, "fixture 9.9.9\n");
    expect(() => verifyArtifactManifest(manifest, measured, root, root)).toThrow("runtime version probe mismatch");
  }, 20_000);
});
