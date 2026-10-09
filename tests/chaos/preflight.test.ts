import { afterEach, describe, expect, test } from "bun:test";
import { spawn } from "node:child_process";
import {
  chmodSync,
  existsSync,
  linkSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  truncateSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { sha256 } from "../../src/chaos/durable.js";
import { ChaosEvidence, type EvidenceTemplateSpec } from "../../src/chaos/evidence.js";
import {
  MAX_PREFLIGHT_BINARY_BYTES,
  runChaosPreflight,
  writeCampaignCoverage,
  type ChaosPreflightOptions,
} from "../../src/chaos/preflight.js";

const roots: string[] = [];

function root(): string {
  const path = mkdtempSync(join(tmpdir(), "cke2e-chaos-preflight-"));
  roots.push(path);
  return path;
}

function binary(path: string, bytes = "fixture-binary"): string {
  writeFileSync(path, bytes);
  chmodSync(path, 0o700);
  return path;
}

function observedOptions(specimenRoot: string, binaries: Record<string, string>): ChaosPreflightOptions {
  return {
    specimenRoot,
    platform: "linux",
    authority: "local-posix-c03-observation",
    binaries,
  };
}

function reviewedOptions(
  specimenRoot: string,
  binaries: Record<string, string>,
  expected: Record<string, { artifactIdentity: string; sha256: string }>,
): ChaosPreflightOptions {
  return { specimenRoot, platform: "linux", authority: "reviewed", binaries, reviewedBinaries: expected };
}

afterEach(() => {
  for (const path of roots.splice(0)) rmSync(path, { recursive: true, force: true });
});

describe("chaos preflight", () => {
  test("writes a durable failure specimen when a required binary is missing", () => {
    const specimenRoot = root();
    expect(() =>
      runChaosPreflight(observedOptions(specimenRoot, { target: join(specimenRoot, "missing") }))
    ).toThrow("binary is missing");
    expect(existsSync(join(specimenRoot, "preflight.json"))).toBe(false);
    expect(JSON.parse(readFileSync(join(specimenRoot, "preflight-failure.json"), "utf8"))).toMatchObject({
      status: "Failed",
      platform: "linux",
      digestAuthority: "local-posix-c03-observation",
    });
  });

  test("labels local C03 measurements as observations rather than reviewed pins", () => {
    const specimenRoot = root();
    const path = binary(join(specimenRoot, "binary"));
    const digests = runChaosPreflight(observedOptions(specimenRoot, { target: path }));
    const record = JSON.parse(readFileSync(join(specimenRoot, "preflight.json"), "utf8")) as Record<string, unknown>;

    expect(digests.target).toMatch(/^[a-f0-9]{64}$/);
    expect(record).toMatchObject({
      status: "Passed",
      digestAuthority: "observed-only",
      observedBinaryDigests: { target: digests.target },
    });
    expect(record).not.toHaveProperty("binaries");
    expect(record).not.toHaveProperty("reviewedBinaryArtifacts");
  });

  test("admits reviewed artifacts only with exact digests and identities", () => {
    const specimenRoot = root();
    const bytes = "reviewed-binary";
    const path = binary(join(specimenRoot, "binary"), bytes);
    const digest = sha256(bytes);
    const digests = runChaosPreflight(
      reviewedOptions(
        specimenRoot,
        { target: path },
        { target: { artifactIdentity: "broca/module/x86_64-unknown-linux-gnu", sha256: digest } },
      ),
    );
    const record = JSON.parse(readFileSync(join(specimenRoot, "preflight.json"), "utf8")) as Record<string, unknown>;

    expect(digests).toEqual({ target: digest });
    expect(record).toMatchObject({
      digestAuthority: "reviewed",
      reviewedBinaryArtifacts: {
        target: { artifactIdentity: "broca/module/x86_64-unknown-linux-gnu", sha256: digest },
      },
    });
    expect(record).not.toHaveProperty("observedBinaryDigests");
  });

  test("rejects a wrong reviewed digest", () => {
    const specimenRoot = root();
    const path = binary(join(specimenRoot, "binary"));
    expect(() =>
      runChaosPreflight(
        reviewedOptions(
          specimenRoot,
          { target: path },
          { target: { artifactIdentity: "artifact/target", sha256: "0".repeat(64) } },
        ),
      )
    ).toThrow("does not match its reviewed digest");
  });

  test("rejects a binary substituted after the authority digest was reviewed", () => {
    const specimenRoot = root();
    const path = binary(join(specimenRoot, "binary"), "reviewed bytes");
    const reviewedDigest = sha256("reviewed bytes");
    const replacement = binary(join(specimenRoot, "replacement"), "substituted bytes");
    renameSync(replacement, path);

    expect(() =>
      runChaosPreflight(
        reviewedOptions(
          specimenRoot,
          { target: path },
          { target: { artifactIdentity: "artifact/target", sha256: reviewedDigest } },
        ),
      )
    ).toThrow("does not match its reviewed digest");
  });

  test("requires reviewed authority to exactly cover artifact identities", () => {
    const missingRoot = root();
    const missingPath = binary(join(missingRoot, "binary"));
    expect(() =>
      runChaosPreflight(reviewedOptions(missingRoot, { target: missingPath }, {}))
    ).toThrow("exactly cover");

    const extraRoot = root();
    const extraPath = binary(join(extraRoot, "binary"));
    expect(() =>
      runChaosPreflight(
        reviewedOptions(
          extraRoot,
          { target: extraPath },
          {
            target: { artifactIdentity: "artifact/shared", sha256: sha256("fixture-binary") },
            extra: { artifactIdentity: "artifact/shared", sha256: sha256("fixture-binary") },
          },
        ),
      )
    ).toThrow("exactly cover");
  });

  test("rejects symlinks and hard-linked executables", () => {
    const symlinkRoot = root();
    const symlinkOriginal = binary(join(symlinkRoot, "original"));
    const symlink = join(symlinkRoot, "symlink");
    symlinkSync(symlinkOriginal, symlink);
    expect(() => runChaosPreflight(observedOptions(symlinkRoot, { target: symlink }))).toThrow("symbolic link");

    const hardlinkRoot = root();
    const hardlinkOriginal = binary(join(hardlinkRoot, "original"));
    const hardlink = join(hardlinkRoot, "hardlink");
    linkSync(hardlinkOriginal, hardlink);
    expect(() => runChaosPreflight(observedOptions(hardlinkRoot, { target: hardlinkOriginal }))).toThrow(
      "hard links",
    );
  });

  test("rejects non-executable, sparse, and oversized files", () => {
    const modeRoot = root();
    const nonExecutable = join(modeRoot, "non-executable");
    writeFileSync(nonExecutable, "bytes");
    chmodSync(nonExecutable, 0o600);
    expect(() => runChaosPreflight(observedOptions(modeRoot, { target: nonExecutable }))).toThrow(
      "not executable",
    );

    const sparseRoot = root();
    const sparse = join(sparseRoot, "sparse");
    writeFileSync(sparse, "x");
    truncateSync(sparse, 1024 * 1024);
    chmodSync(sparse, 0o700);
    expect(() => runChaosPreflight(observedOptions(sparseRoot, { target: sparse }))).toThrow("is sparse");

    const oversizedRoot = root();
    const oversized = join(oversizedRoot, "oversized");
    writeFileSync(oversized, "x");
    truncateSync(oversized, MAX_PREFLIGHT_BINARY_BYTES + 1);
    chmodSync(oversized, 0o700);
    expect(() => runChaosPreflight(observedOptions(oversizedRoot, { target: oversized }))).toThrow("size cap");
  });

  test("rejects FD metadata drift while hashing", async () => {
    const specimenRoot = root();
    const path = join(specimenRoot, "changing-metadata");
    writeFileSync(path, Buffer.alloc(32 * 1024 * 1024, 1));
    chmodSync(path, 0o700);
    const ready = join(specimenRoot, "mutator-ready");
    const mutator = spawn(
      "/bin/bash",
      ["-c", 'end=$((SECONDS+10)); touch "$2"; while (( SECONDS < end )); do chmod 700 "$1"; chmod 711 "$1"; done', "preflight-mutator", path, ready],
      { stdio: "ignore", detached: true },
    );
    const exited = new Promise<void>((resolve) => mutator.once("close", () => resolve()));
    try {
      const deadline = Date.now() + 2_000;
      while (!existsSync(ready) && Date.now() < deadline) await Bun.sleep(5);
      if (!existsSync(ready)) throw new Error("metadata mutator did not become ready");
      expect(() => runChaosPreflight(observedOptions(specimenRoot, { target: path }))).toThrow(
        "metadata changed while hashing",
      );
    } finally {
      try {
        if (mutator.pid !== undefined) process.kill(-mutator.pid, "SIGKILL");
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ESRCH") throw error;
      } finally {
        await exited;
      }
    }
  });

  test("standalone canonical preflight passes final evidence classification", () => {
    const testRoot = root();
    const specimenRoot = join(testRoot, "specimen");
    const path = binary(join(testRoot, "broca"), "fixture-broca");
    const digests = runChaosPreflight(observedOptions(specimenRoot, { runnerModule: path }));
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
              { path: "digestAuthority", op: "eq", value: "observed-only" },
              { path: "observedBinaryDigests.runnerModule", op: "eq", value: digests.runnerModule },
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
