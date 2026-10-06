import { afterEach, expect, test } from "bun:test";

const DOCKERFILE = "chaos/authority-image.Dockerfile";
const BINARY_PATH = "/usr/local/bin/chaos-aimock-authority";
const IMAGE_REPOSITORY = "cke2e-authority-sidecar";
const images: string[] = [];

function commandOutput(result: Bun.SyncSubprocess): string {
  return `${Buffer.from(result.stdout ?? Buffer.alloc(0)).toString("utf8")}\n${Buffer.from(result.stderr ?? Buffer.alloc(0)).toString("utf8")}`;
}

function dockerUnavailable(detail: string): false {
  if (process.env.CKE2E_REQUIRE_DOCKER) {
    throw new Error(`[authority-image build] REQUIRED Docker unavailable (CKE2E_REQUIRE_DOCKER set): ${detail}`);
  }
  console.warn(`[authority-image build] skipping: Docker unavailable. ${detail}`);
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

function docker(args: string[], options?: { timeout?: number }): { exitCode: number; output: string } {
  const result = Bun.spawnSync(["docker", ...args], {
    env: process.env,
    stdout: "pipe",
    stderr: "pipe",
    timeout: options?.timeout,
  });
  return { exitCode: result.exitCode ?? 1, output: commandOutput(result) };
}

function uniqueImage(): string {
  const image = `${IMAGE_REPOSITORY}:pid${process.pid}-${Date.now()}`;
  images.push(image);
  return image;
}

function exportedPaths(image: string): string[] {
  const created = docker(["create", "--platform=linux/amd64", image]);
  expect(created.exitCode, created.output).toBe(0);
  const containerId = created.output.trim().split("\n").at(-1)?.trim();
  if (!containerId) throw new Error(`docker create produced no container id: ${created.output}`);
  try {
    const exported = Bun.spawnSync(["docker", "export", containerId], {
      env: process.env,
      stdout: "pipe",
      stderr: "pipe",
    });
    expect(exported.exitCode, commandOutput(exported)).toBe(0);
    const listing = Bun.spawnSync(["tar", "t"], {
      env: process.env,
      stdin: exported.stdout,
      stdout: "pipe",
      stderr: "pipe",
    });
    expect(listing.exitCode, commandOutput(listing)).toBe(0);
    return Buffer.from(listing.stdout ?? Buffer.alloc(0))
      .toString("utf8")
      .split("\n")
      .map((entry) => entry.replace(/^\.\//, "").replace(/\/$/, ""))
      .filter((entry) => entry.length > 0);
  } finally {
    docker(["rm", "-f", containerId]);
  }
}

afterEach(() => {
  for (const image of images.splice(0)) docker(["rmi", "-f", image]);
});

dockerTest("builds the linux/amd64 authority sidecar and honors the closed argv contract", () => {
  const image = uniqueImage();
  const build = docker([
    "build",
    "--progress=plain",
    "--platform=linux/amd64",
    "--provenance=false",
    "--file",
    DOCKERFILE,
    "--tag",
    image,
    ".",
  ], { timeout: 1_200_000 });
  expect(build.exitCode, build.output).toBe(0);
  console.log("authority-image docker build completed");

  const inspect = docker(["image", "inspect", "--format", "{{.Os}}/{{.Architecture}} user={{.Config.User}}", image]);
  expect(inspect.exitCode, inspect.output).toBe(0);
  expect(inspect.output).toContain("linux/amd64");
  expect(inspect.output).toContain("user=65532:65532");

  const nonsense = docker([
    "run",
    "--rm",
    "--read-only",
    "--platform=linux/amd64",
    image,
    "chaos-aimock-authority",
    "--nonsense",
  ], { timeout: 15_000 });
  expect(nonsense.exitCode, nonsense.output).toBe(64);
  expect(nonsense.output).toContain("unknown chaos-aimock-authority arguments");
  console.log(`authority-image --nonsense exit=${nonsense.exitCode} output=${JSON.stringify(nonsense.output.trim())}`);

  const liveness = docker([
    "run",
    "--rm",
    "--read-only",
    "--platform=linux/amd64",
    image,
    "chaos-aimock-authority",
    "liveness",
  ], { timeout: 15_000 });
  expect(liveness.exitCode, liveness.output).not.toBe(0);
  expect(liveness.exitCode, "unknown argv must not be confused with a missing probe socket").not.toBe(64);
  expect(liveness.output).toContain("could not connect");
  console.log(`authority-image liveness exit=${liveness.exitCode} output=${JSON.stringify(liveness.output.trim())}`);

  const paths = exportedPaths(image);
  expect(paths).toContain(BINARY_PATH.slice(1));
  // Distroless may ship an empty /usr/src directory; a source checkout would put files under it.
  const forbidden = paths.filter((path) =>
    path.startsWith("usr/src/")
    || path.includes(".cargo/registry")
    || path.includes("cargo/registry")
    || path.endsWith("Cargo.toml")
    || path.endsWith("Cargo.lock")
    || path.endsWith(".rs")
    || /(^|\/)(cargo|rustc|rustup)$/.test(path),
  );
  expect(forbidden, `final image must not carry source or build tooling: ${forbidden.join(", ")}`).toEqual([]);
  console.log(`authority-image binary path present; exported entries=${paths.length}`);
}, 1_200_000);
