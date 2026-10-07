import { afterEach, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { chmodSync, cpSync, lstatSync, mkdtempSync, readFileSync, rmSync, symlinkSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const FIXTURE_ROOT = resolve("fixtures/chaos-runtime-image-build-input");
const DOCKERFILE = "chaos/runtime-image.Dockerfile";
const BASE_IMAGE = "debian:bookworm-slim@sha256:5ae3c39ebd15e229dcedd5cee596b2497182493d41ff162e824ba13fc1b2b867";
const BUN_IMAGE = "oven/bun:1.3.14-debian@sha256:431b37ce1acfed987e4f5b6c86a9f210ff63285a912fc5f21e18aeac0cb067ef";
const EXPECTED_MEASURED_OUTPUT = "broca-run 0.3.0";
const SYMLINK_LIBRARY_ERROR = "staged artifact broca-run is not a regular non-symlink file";
const roots: string[] = [];

function commandOutput(result: Bun.SyncSubprocess): string {
  return `${Buffer.from(result.stdout ?? Buffer.alloc(0)).toString("utf8")}\n${Buffer.from(result.stderr ?? Buffer.alloc(0)).toString("utf8")}`;
}

function dockerUnavailable(detail: string): false {
  if (process.env.CKE2E_REQUIRE_DOCKER) {
    throw new Error(`[runtime-image build] REQUIRED Docker unavailable (CKE2E_REQUIRE_DOCKER set): ${detail}`);
  }
  console.warn(`[runtime-image build] skipping: Docker unavailable. ${detail}`);
  return false;
}

function dockerAvailable(): boolean {
  try {
    const result = Bun.spawnSync(["docker", "info", "--format", "{{.ServerVersion}}"], {
      env: process.env,
      stdout: "pipe",
      stderr: "pipe",
    });
    if (result.exitCode === 0) return true;
    return dockerUnavailable(commandOutput(result).trim() || `docker info exited ${result.exitCode}`);
  } catch (error) {
    return dockerUnavailable(error instanceof Error ? error.message : String(error));
  }
}

const dockerTest = dockerAvailable() ? test : test.skip;

function temporaryRoot(prefix: string): string {
  const root = mkdtempSync(join(tmpdir(), prefix));
  roots.push(root);
  return root;
}

function buildRuntimeImage(runtimeInput: string, outputRoot: string): { exitCode: number; output: string } {
  const result = Bun.spawnSync([
    "docker",
    "build",
    "--progress=plain",
    "--platform=linux/amd64",
    "--provenance=false",
    "--build-arg",
    `BASE_IMAGE=${BASE_IMAGE}`,
    "--build-arg",
    `BUN_IMAGE=${BUN_IMAGE}`,
    "--build-context",
    `runtime-input=${runtimeInput}`,
    "--output",
    `type=local,dest=${outputRoot}`,
    "--file",
    DOCKERFILE,
    ".",
  ], {
    env: process.env,
    stdout: "pipe",
    stderr: "pipe",
  });
  return { exitCode: result.exitCode, output: commandOutput(result) };
}

function assertBakedMeasuredOutput(value: unknown): string {
  const manifest = value as { artifacts?: Array<{ id?: unknown; probe?: { measuredOutput?: unknown } }> };
  const measuredOutput = manifest.artifacts?.find((artifact) => artifact.id === "broca-run")?.probe?.measuredOutput;
  if (measuredOutput !== EXPECTED_MEASURED_OUTPUT) {
    throw new Error(`baked broca-run measuredOutput must be ${JSON.stringify(EXPECTED_MEASURED_OUTPUT)}, got ${JSON.stringify(measuredOutput)}`);
  }
  return measuredOutput;
}

// Copies the fixture to a fresh build context and sets each artifact to the mode its
// measurement pins. Git records only whether a file is executable, and a checkout creates
// executables as 0777 minus the umask, so the checked-out mode depends on the machine: a
// runner with umask 0002 checks the binaries out as 0775 and the manifest compiler refuses
// them ("mode mismatch") against the pinned 0755. Production staging sets the pinned mode
// the same way (scripts/assemble-chaos-runtime-root.ts).
function stagedFixture(root: string): string {
  const input = join(root, "runtime-input");
  cpSync(FIXTURE_ROOT, input, { recursive: true });
  const measurements = JSON.parse(readFileSync(join(FIXTURE_ROOT, "artifact-measurements.yaml"), "utf8")) as {
    artifacts: Array<{ stagingPath: string; mode: number }>;
  };
  expect(measurements.artifacts.length, "the fixture must measure at least one artifact").toBeGreaterThan(0);
  for (const artifact of measurements.artifacts) chmodSync(join(input, artifact.stagingPath), artifact.mode);
  return input;
}

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

dockerTest("builds the linux/amd64 recipe and bakes a verified measuredOutput", () => {
  const fixturePolicy = JSON.parse(readFileSync(join(FIXTURE_ROOT, "runtime-image-policy.yaml"), "utf8")) as { recipeSha256?: unknown };
  const recipeSha256 = createHash("sha256").update(readFileSync(DOCKERFILE)).digest("hex");
  expect(fixturePolicy.recipeSha256, "the fixture must bind the exact recipe it rebuilds").toBe(recipeSha256);

  const root = temporaryRoot("cke2e-runtime-image-pass-");
  const outputRoot = join(root, "rootfs");
  const build = buildRuntimeImage(stagedFixture(root), outputRoot);
  expect(build.exitCode, build.output).toBe(0);

  const manifest = JSON.parse(readFileSync(join(outputRoot, "opt/cortexkit/artifacts.json"), "utf8")) as unknown;
  const measuredOutput = assertBakedMeasuredOutput(manifest);
  expect((manifest as { platform?: unknown }).platform).toBe("linux/amd64");
  console.log(`runtime-image passing build measuredOutput: ${measuredOutput}`);

  const wrongManifest = structuredClone(manifest) as { artifacts: Array<{ id: string; probe: { measuredOutput: string } }> };
  const wrongArtifact = wrongManifest.artifacts.find((artifact) => artifact.id === "broca-run");
  if (wrongArtifact === undefined) throw new Error("passing build omitted broca-run before the wrong-content reachability check");
  wrongArtifact.probe.measuredOutput = "wrong fixture output";
  expect(() => assertBakedMeasuredOutput(wrongManifest)).toThrow("got \"wrong fixture output\"");
}, 300_000);

dockerTest("rejects a symlinked artifact path with the library's own error", () => {
  const root = temporaryRoot("cke2e-runtime-image-symlink-");
  const violatingInput = stagedFixture(root);
  const artifactPath = join(violatingInput, "opt/cortexkit/bin/broca-run");
  unlinkSync(artifactPath);
  symlinkSync("ck-broca", artifactPath);
  expect(lstatSync(artifactPath).isSymbolicLink(), "the violating build input did not contain the intended symlink").toBe(true);

  const build = buildRuntimeImage(violatingInput, join(root, "rootfs"));
  expect(build.exitCode).not.toBe(0);
  expect(build.output).toContain(SYMLINK_LIBRARY_ERROR);
  console.log(`runtime-image violating build library error: ${SYMLINK_LIBRARY_ERROR}`);
}, 300_000);
