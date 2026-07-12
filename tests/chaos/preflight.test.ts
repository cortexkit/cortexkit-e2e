import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ChaosEvidence, type EvidenceTemplateSpec } from "../../src/chaos/evidence.js";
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

  test("standalone canonical preflight passes final evidence classification", () => {
    const testRoot = root();
    const specimenRoot = join(testRoot, "specimen");
    const binary = join(testRoot, "broca");
    writeFileSync(binary, "fixture-broca");
    chmodSync(binary, 0o700);
    const digests = runChaosPreflight({ specimenRoot, platform: "linux", binaries: { runnerModule: binary } });
    const template: EvidenceTemplateSpec = {
      campaignId: "standalone-preflight",
      scenarioId: "C03",
      artifactPins: {},
      requiredCheckerIds: [],
      sources: [
        { id: "actions", path: "actions.jsonl", format: "jsonl", allowEmpty: true },
        { id: "preflight", path: "preflight.json", format: "json" },
      ],
      bindings: [],
      assertions: [
        {
          id: "canonical-preflight",
          sourceId: "preflight",
          predicate: {
            all: [
              { path: "status", op: "eq", value: "Passed" },
              { path: "platform", op: "eq", value: "linux" },
              { path: "runnerFlavor", op: "eq", value: "broca" },
              { path: "binaries.runnerModule", op: "eq", value: digests.runnerModule },
            ],
          },
          exact: 1,
        },
      ],
    };
    const evidence = new ChaosEvidence(specimenRoot, template);
    for (const state of [
      "PreflightPassed",
      "BaselineProven",
      "FaultArmed",
      "GateObserved",
      "PreFaultCaptured",
      "DurabilityBarrierAcknowledged",
      "InjectionGuardRequested",
      "InjectionGuardProven",
      "InjectionRequested",
      "InjectionProven",
      "InvariantsObserved",
      "HealRequested",
      "HealProven",
      "Reconciling",
      "PostHealProven",
    ]) evidence.transition(state);
    evidence.actions.close();
    evidence.sealAvailableSources();
    evidence.finalize();
    expect(JSON.parse(readFileSync(join(specimenRoot, "specimen-manifest.json"), "utf8"))).toMatchObject({
      terminalState: "Passed",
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
