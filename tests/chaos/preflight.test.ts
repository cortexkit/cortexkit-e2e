import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { runChaosPreflight, writeCampaignCoverage } from "../../src/chaos/preflight.js";

const roots: string[] = [];

function root(): string {
  const path = mkdtempSync(join(tmpdir(), "cke2e-chaos-preflight-"));
  roots.push(path);
  return path;
}

afterEach(() => {
  for (const path of roots.splice(0)) rmSync(path, { recursive: true, force: true });
});

describe("chaos preflight", () => {
  test("writes a durable failure specimen when a required binary is missing", () => {
    const specimenRoot = root();
    expect(() =>
      runChaosPreflight({
        specimenRoot,
        platform: "linux",
        binaries: { target: join(specimenRoot, "missing") },
      }),
    ).toThrow("binary is missing");
    expect(existsSync(join(specimenRoot, "preflight.json"))).toBe(false);
    expect(JSON.parse(readFileSync(join(specimenRoot, "preflight-failure.json"), "utf8"))).toMatchObject({
      status: "Failed",
      platform: "linux",
          });
  });

  test("pins executable hashes in the passing preflight record", () => {
    const specimenRoot = root();
    const binary = join(specimenRoot, "binary");
    writeFileSync(binary, "fixture-binary");
    chmodSync(binary, 0o700);
    const digests = runChaosPreflight({
      specimenRoot,
      platform: "linux",
            binaries: { target: binary },
    });
    expect(digests.target).toMatch(/^[a-f0-9]{64}$/);
    expect(JSON.parse(readFileSync(join(specimenRoot, "preflight.json"), "utf8"))).toMatchObject({
      status: "Passed",
      binaries: { target: digests.target },
    });
  });

  test("writes a campaign-level digest for every file retained after the test", () => {
    const specimenRoot = root();
    writeFileSync(join(specimenRoot, "workflow-started.json"), "started");
    writeFileSync(join(specimenRoot, "ci-result.json"), "result");
    writeCampaignCoverage(specimenRoot);
    const manifest = JSON.parse(readFileSync(join(specimenRoot, "campaign-files.json"), "utf8")) as {
      files: Array<{ path: string; sha256: string }>;
    };
    expect(manifest.files.map((file) => file.path)).toEqual(["ci-result.json", "workflow-started.json"]);
    expect(manifest.files.every((file) => /^[a-f0-9]{64}$/.test(file.sha256))).toBe(true);
  });
});
