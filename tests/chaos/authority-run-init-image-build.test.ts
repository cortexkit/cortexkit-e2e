import { afterEach, expect, test } from "bun:test";

const DOCKERFILE = "chaos/authority-run-init-image.Dockerfile";
const BINARY_PATH = "/usr/local/bin/cortexkit-authority-run-init";
const RUN_DIRECTORY = "/run/cortexkit/chaos-aimock";
const IMAGE_REPOSITORY = "cke2e-authority-run-init";
// A shell-capable helper that can plant and inspect nodes in the shared volume. It is the
// builder image the Dockerfile already pins, so the test pulls nothing new.
const HELPER_IMAGE = "rust:1.96.0-bookworm@sha256:c993d32d95cc146bd12c84d66f0b924a6a96f3988325f39c144f2f9893dea120";
const STALE_NODE_NAMES = [
  "authority.sock",
  "authority.sock.pending",
  "authority-probe.sock",
  "authority-probe.sock.pending",
];
const images: string[] = [];
const volumes: string[] = [];

function commandOutput(result: Bun.SyncSubprocess): string {
  return `${Buffer.from(result.stdout ?? Buffer.alloc(0)).toString("utf8")}\n${Buffer.from(result.stderr ?? Buffer.alloc(0)).toString("utf8")}`;
}

function dockerUnavailable(detail: string): false {
  if (process.env.CKE2E_REQUIRE_DOCKER) {
    throw new Error(`[authority-run-init image build] REQUIRED Docker unavailable (CKE2E_REQUIRE_DOCKER set): ${detail}`);
  }
  console.warn(`[authority-run-init image build] skipping: Docker unavailable. ${detail}`);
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

function docker(args: string[], options?: { timeout?: number }): { exitCode: number; stdout: string; output: string } {
  const result = Bun.spawnSync(["docker", ...args], {
    env: process.env,
    stdout: "pipe",
    stderr: "pipe",
    timeout: options?.timeout,
  });
  return {
    exitCode: result.exitCode ?? 1,
    stdout: Buffer.from(result.stdout ?? Buffer.alloc(0)).toString("utf8"),
    output: commandOutput(result),
  };
}

function unique(prefix: string): string {
  return `${prefix}-pid${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
}

function newVolume(): string {
  const volume = unique("cke2e-authority-run");
  const created = docker(["volume", "create", volume]);
  expect(created.exitCode, created.output).toBe(0);
  volumes.push(volume);
  return volume;
}

/** Runs the init image exactly as the chart's securityContext and volumeMount describe. */
function runInit(image: string, volume: string, extraArgs: string[]): { exitCode: number; output: string } {
  return docker([
    "run",
    "--rm",
    "--platform=linux/amd64",
    "--user=0:0",
    "--cap-drop=ALL",
    "--cap-add=CHOWN",
    "--read-only",
    "--security-opt=no-new-privileges",
    "--network=none",
    "--mount",
    `type=volume,src=${volume},dst=${RUN_DIRECTORY}`,
    image,
    ...extraArgs,
  ], { timeout: 60_000 });
}

function helperPython(volume: string, user: string, script: string): string {
  const result = docker([
    "run",
    "--rm",
    "--platform=linux/amd64",
    `--user=${user}`,
    "--network=none",
    "--mount",
    `type=volume,src=${volume},dst=${RUN_DIRECTORY}`,
    HELPER_IMAGE,
    "python3",
    "-c",
    script,
  ], { timeout: 120_000 });
  expect(result.exitCode, result.output).toBe(0);
  return result.stdout;
}

interface Snapshot {
  directory: { uid: number; gid: number; mode: number };
  entries: Record<string, { type: string; uid: number; gid: number; mode: number }>;
}

function snapshot(volume: string): Snapshot {
  const out = helperPython(volume, "0:0", `
import json, os, stat
d = ${JSON.stringify(RUN_DIRECTORY)}
s = os.lstat(d)
entries = {}
for name in sorted(os.listdir(d)):
    e = os.lstat(os.path.join(d, name))
    kind = "socket" if stat.S_ISSOCK(e.st_mode) else "link" if stat.S_ISLNK(e.st_mode) else "dir" if stat.S_ISDIR(e.st_mode) else "file"
    entries[name] = {"type": kind, "uid": e.st_uid, "gid": e.st_gid, "mode": stat.S_IMODE(e.st_mode)}
print(json.dumps({"directory": {"uid": s.st_uid, "gid": s.st_gid, "mode": stat.S_IMODE(s.st_mode)}, "entries": entries}))
`);
  return JSON.parse(out.trim().split("\n").at(-1) ?? "") as Snapshot;
}

/**
 * Reproduces the state a restarted Pod hands the init container: the directory as the sidecar
 * leaves it after publishing (65532:65531, setgid already cleared to 0750), holding a stale
 * socket at every name the sidecar binds, plus one unrelated file.
 */
function plantPreviousRun(volume: string): void {
  helperPython(volume, "0:0", `
import os, socket
d = ${JSON.stringify(RUN_DIRECTORY)}
for name in ${JSON.stringify(STALE_NODE_NAMES)}:
    p = os.path.join(d, name)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(p)
    s.close()
    os.chown(p, 65532, 65531)
    os.chmod(p, 0o660)
keep = os.path.join(d, "unrelated")
with open(keep, "w") as f:
    f.write("keep")
os.chown(d, 65532, 65531)
os.chmod(d, 0o750)
`);
}

function exportedPaths(image: string): string[] {
  const created = docker(["create", "--platform=linux/amd64", image]);
  expect(created.exitCode, created.output).toBe(0);
  const containerId = created.stdout.trim().split("\n").at(-1)?.trim();
  if (!containerId) throw new Error(`docker create produced no container id: ${created.output}`);
  try {
    const exported = Bun.spawnSync(["docker", "export", containerId], { env: process.env, stdout: "pipe", stderr: "pipe" });
    expect(exported.exitCode, commandOutput(exported)).toBe(0);
    const listing = Bun.spawnSync(["tar", "t"], { env: process.env, stdin: exported.stdout, stdout: "pipe", stderr: "pipe" });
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
  for (const volume of volumes.splice(0)) docker(["volume", "rm", "-f", volume]);
});

dockerTest("builds the linux/amd64 authority-run init image and prepares the shared directory on disk", () => {
  const image = `${IMAGE_REPOSITORY}:${unique("t")}`;
  images.push(image);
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
  console.log("authority-run-init docker build completed");

  const inspect = docker([
    "image",
    "inspect",
    "--format",
    "{{.Os}}/{{.Architecture}} user={{.Config.User}} entrypoint={{json .Config.Entrypoint}} cmd={{json .Config.Cmd}}",
    image,
  ]);
  expect(inspect.exitCode, inspect.output).toBe(0);
  expect(inspect.stdout.trim()).toBe(`linux/amd64 user=0:0 entrypoint=${JSON.stringify([BINARY_PATH])} cmd=null`);

  // Any argument is refused before the directory is touched: the planted previous-run state
  // must be byte-for-byte the same afterwards.
  const refusedVolume = newVolume();
  plantPreviousRun(refusedVolume);
  const beforeRefusal = snapshot(refusedVolume);
  const nonsense = runInit(image, refusedVolume, ["--nonsense"]);
  expect(nonsense.exitCode, nonsense.output).toBe(64);
  expect(nonsense.output).toContain("refusing arguments; this binary takes none");
  expect(snapshot(refusedVolume)).toEqual(beforeRefusal);
  const named = runInit(image, refusedVolume, ["cortexkit-authority-run-init"]);
  expect(named.exitCode, named.output).toBe(64);
  expect(snapshot(refusedVolume)).toEqual(beforeRefusal);
  console.log(`authority-run-init --nonsense exit=${nonsense.exitCode} directory unchanged=${JSON.stringify(beforeRefusal.directory)}`);

  // Restarted Pod: the directory is owned by 65532 from the previous run, so this only succeeds
  // if the binary reclaims ownership before chmod and sweep with nothing but CAP_CHOWN.
  const restartVolume = newVolume();
  plantPreviousRun(restartVolume);
  const planted = snapshot(restartVolume);
  for (const name of STALE_NODE_NAMES) expect(planted.entries[name]?.type).toBe("socket");
  const restart = runInit(image, restartVolume, []);
  expect(restart.exitCode, restart.output).toBe(0);
  const prepared = snapshot(restartVolume);
  expect(prepared.directory).toEqual({ uid: 65532, gid: 65531, mode: 0o2750 });
  expect(Object.keys(prepared.entries)).toEqual(["unrelated"]);
  console.log(`authority-run-init restart prepared=${JSON.stringify(prepared)}`);

  // Fresh Pod: the emptyDir starts root-owned.
  const freshVolume = newVolume();
  const fresh = runInit(image, freshVolume, []);
  expect(fresh.exitCode, fresh.output).toBe(0);
  expect(snapshot(freshVolume)).toEqual({ directory: { uid: 65532, gid: 65531, mode: 0o2750 }, entries: {} });

  // The setgid bit is what gives the sidecar's socket the Bun group: a 65532:65532 process
  // binding under umask 0117 must get a 65532:65531 mode 0660 node.
  helperPython(freshVolume, "65532:65532", `
import os, socket
os.umask(0o117)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(${JSON.stringify(`${RUN_DIRECTORY}/authority.sock`)})
s.close()
`);
  expect(snapshot(freshVolume).entries["authority.sock"]).toEqual({ type: "socket", uid: 65532, gid: 65531, mode: 0o660 });

  const paths = exportedPaths(image);
  expect(paths).toContain(BINARY_PATH.slice(1));
  const forbidden = paths.filter((path) =>
    path.startsWith("usr/src/")
    || path.includes("cargo/registry")
    || path.endsWith("Cargo.toml")
    || path.endsWith("Cargo.lock")
    || path.endsWith(".rs")
    || path.includes("seccomp")
    || /(^|\/)(cargo|rustc|rustup)$/.test(path),
  );
  expect(forbidden, `final image must not carry source, build tooling, or a seccomp profile: ${forbidden.join(", ")}`).toEqual([]);
}, 1_500_000);
