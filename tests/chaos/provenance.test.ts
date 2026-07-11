import { afterEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { compileArtifactManifest } from "../../src/chaos/provenance.js";

const roots: string[] = [];
const SHA = "a".repeat(40);
const IMAGE_DIGEST = `sha256:${"b".repeat(64)}`;
const PAUSE_IMAGE = `registry.example/chaos/pause@sha256:${"c".repeat(64)}`;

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
        product: "fixture-product",
        name: "fixture",
        sourceRepository: "https://github.com/cortexkit/fixture",
        sourceRevision: { kind: "gitSha", value: SHA },
        expectedSha256,
        buildProfile: "release",
        target: "x86_64-unknown-linux-gnu",
        versionProbe: { args: ["--version"], expectedOutput: "fixture 1.2.3" },
      },
    ],
  };
}

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe("artifact provenance compiler", () => {
  test("hashes a real executable and records its observed version", () => {
    const root = createRoot();
    const binary = join(root, "fixture");
    const bytes = "#!/bin/sh\n[ \"$1\" = \"--version\" ] || exit 3\nprintf 'fixture 1.2.3\\n'\n";
    writeFileSync(binary, bytes);
    chmodSync(binary, 0o700);

    const manifest = compileArtifactManifest(campaign(binary, digest(bytes)), root);
    expect(manifest).toMatchObject({
      campaignId: "campaign-fixture",
      harnessGitSha: SHA,
      imageDigest: IMAGE_DIGEST,
      podFailurePauseImage: PAUSE_IMAGE,
      artifacts: [{ id: "fixture-binary", sha256: digest(bytes), versionOutput: "fixture 1.2.3" }],
    });
  });

  test("rejects mutated bytes instead of recording an expected digest", () => {
    const root = createRoot();
    const binary = join(root, "fixture");
    const original = "#!/bin/sh\nprintf 'fixture 1.2.3\\n'\n";
    writeFileSync(binary, `${original}# mutation\n`);
    chmodSync(binary, 0o700);
    expect(() => compileArtifactManifest(campaign(binary, digest(original)), root)).toThrow("artifact digest mismatch");
  });

  test("rejects a probe mismatch and a missing probe", () => {
    const root = createRoot();
    const binary = join(root, "fixture");
    const bytes = "#!/bin/sh\nprintf 'fixture 9.9.9\\n'\n";
    writeFileSync(binary, bytes);
    chmodSync(binary, 0o700);
    expect(() => compileArtifactManifest(campaign(binary, digest(bytes)), root)).toThrow("version probe mismatch");

    const input = campaign(binary, digest(bytes));
    const artifact = (input.artifacts as Array<Record<string, unknown>>)[0];
    if (artifact === undefined) throw new Error("fixture artifact missing");
    delete artifact.versionProbe;
    expect(() => compileArtifactManifest(input, root)).toThrow("validation failed");
  });

  test("rejects duplicate artifact IDs and an absent image digest", () => {
    const root = createRoot();
    const model = join(root, "model.bin");
    writeFileSync(model, "model");
    const input = campaign(model, digest("model"));
    const first = (input.artifacts as Array<Record<string, unknown>>)[0];
    if (first === undefined) throw new Error("fixture artifact missing");
    first.kind = "model";
    delete first.versionProbe;
    (input.artifacts as Array<Record<string, unknown>>).push({ ...first });
    expect(() => compileArtifactManifest(input, root)).toThrow("duplicate id");
    delete input.imageDigest;
    expect(() => compileArtifactManifest(input, root)).toThrow("validation failed");
    input.imageDigest = IMAGE_DIGEST;
    delete input.podFailurePauseImage;
    expect(() => compileArtifactManifest(input, root)).toThrow("validation failed");
  });
});
