import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";

import { aftBin, assertBrocaReleasePair, basalBin, basalWorkerBin, brocaContract, callosumBin, ckBin, pinCacheRoot, publishedSubcCore, resolveSiblingDefault, subcCoreBin, sweepPinCache, synapseBin, synapseLlamaWorkerBin, pinCacheRootFromPaths } from "../src/bin.js";

const roots: string[] = [];
const overrides = [
  "SUBC_CORE_BIN",
  "CK_BIN",
  "AFT_BIN",
  "BROCA_MODULE_BIN",
  "BROCA_SESSION_BIN",
  "SYNAPSE_BIN",
  "SYNAPSE_LLAMA_WORKER_BIN",
  "CALLOSUM_BIN",
  "BASAL_BIN",
  "BASAL_WORKER_BIN",
] as const;
const originalEnvironment = new Map(overrides.map((name) => [name, process.env[name]]));
const originalTmpDir = process.env.TMPDIR;

afterEach(() => {
  for (const name of overrides) {
    const original = originalEnvironment.get(name);
    if (original === undefined) delete process.env[name];
    else process.env[name] = original;
  }
  if (originalTmpDir === undefined) delete process.env.TMPDIR;
  else process.env.TMPDIR = originalTmpDir;
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

/**
 * Point the pin cache at a scratch directory outside macOS's /var/folders. Without
 * this the tests would write into a shared cache, and entry-count assertions could
 * include snapshots left by another suite run.
 */
function isolatedCache(): string {
  const root = mkdtempSync(join("/tmp", "cke2e-pin-cache-"));
  roots.push(root);
  process.env.TMPDIR = root;
  return root;
}

test("an absolute TMPDIR outside /var/folders roots the staged executable cache under TMPDIR", () => {
  const tempDir = isolatedCache();
  expect(pinCacheRoot()).toBe(join(tempDir, "cortexkit-e2e-exec"));
});

test("written and canonical /var/folders paths fall back to /tmp", () => {
  expect(pinCacheRootFromPaths("/var/folders/worker/T", "/tmp/worker/T"))
    .toBe("/tmp/cortexkit-e2e-exec");
  expect(pinCacheRootFromPaths("/tmp/worker/T", "/private/var/folders/worker/T"))
    .toBe("/tmp/cortexkit-e2e-exec");
  expect(pinCacheRootFromPaths("/private/var/folders/worker/T", "/private/var/folders/worker/T"))
    .toBe("/tmp/cortexkit-e2e-exec");
});

test("a relative TMPDIR falls back to /tmp", () => {
  process.env.TMPDIR = "relative-temp-dir";
  expect(pinCacheRoot()).toBe("/tmp/cortexkit-e2e-exec");
});

test("an unset TMPDIR falls back to /tmp", () => {
  delete process.env.TMPDIR;
  expect(pinCacheRoot()).toBe("/tmp/cortexkit-e2e-exec");
});

function executableAt(path: string, body: string): string {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, body);
  chmodSync(path, 0o755);
  return path;
}

// Each fixture prints "<name> 0.0.1", the shape `--version` has, so the three broca
// fixtures pass brocaContract's same-release check as one release.
function hardlinkedExecutable(root: string, name: string): string {
  const source = join(root, `${name}.source`);
  writeFileSync(source, `#!/bin/sh\nprintf '${name} 0.0.1\\n'\n`);
  chmodSync(source, 0o755);
  linkSync(source, join(root, `${name}.cargo-link`));
  expect(lstatSync(source).nlink).toBe(2);
  return source;
}

test("environment-selected binaries are snapshotted to stable single-link paths", () => {
  isolatedCache();
  const root = mkdtempSync(join(tmpdir(), "cke2e-bin-pinning-"));
  roots.push(root);
  const sources = {
    subc: hardlinkedExecutable(root, "ck-subc"),
    ck: hardlinkedExecutable(root, "ck"),
    aft: hardlinkedExecutable(root, "aft"),
    brocaModule: hardlinkedExecutable(root, "ck-broca"),
    brocaSession: hardlinkedExecutable(root, "broca-session"),
    synapse: hardlinkedExecutable(root, "ck-synapse"),
    llama: hardlinkedExecutable(root, "ck-synapse-worker-llama"),
    // The cargo PACKAGE is still fed-module; its [[bin]] is ck-callosum, so the
    // artifact carries the module's own name (callosum f25aa48).
    callosum: hardlinkedExecutable(root, "ck-callosum"),
  };
  process.env.SUBC_CORE_BIN = sources.subc;
  process.env.CK_BIN = sources.ck;
  process.env.AFT_BIN = sources.aft;
  process.env.BROCA_MODULE_BIN = sources.brocaModule;
  process.env.BROCA_SESSION_BIN = sources.brocaSession;
  process.env.SYNAPSE_BIN = sources.synapse;
  process.env.SYNAPSE_LLAMA_WORKER_BIN = sources.llama;
  process.env.CALLOSUM_BIN = sources.callosum;

  const broca = brocaContract();
  const resolved = [
    [subcCoreBin(), sources.subc, "ckdev-subc"],
    [ckBin(), sources.ck, "ck"],
    [aftBin(), sources.aft, "aft"],
    [broca.moduleBin, sources.brocaModule, "ckdev-broca"],
    [broca.sessionBin, sources.brocaSession, "broca-session"],
    [synapseBin(), sources.synapse, "ckdev-synapse"],
    [synapseLlamaWorkerBin(), sources.llama, "ckdev-synapse-worker-llama"],
    [callosumBin(), sources.callosum, "ckdev-callosum"],
  ] as const;

  for (const [snapshot, source, expectedName] of resolved) {
    expect(snapshot).not.toBe(source);
    // The content-and-permission digest is the full directory name, not a truncated prefix.
    expect(basename(dirname(snapshot))).toMatch(/^[a-f0-9]{64}$/);
    // Fleet naming rule: only placed production binaries run under a `ck-` name.
    expect(basename(snapshot)).not.toMatch(/^ck-/);
    expect(basename(snapshot)).toBe(expectedName);
    expect(lstatSync(snapshot).nlink).toBe(1);
    expect(lstatSync(snapshot).mode & 0o111).not.toBe(0);
    expect(readFileSync(snapshot)).toEqual(readFileSync(source));
  }

  const pinnedSubc = subcCoreBin();
  const pinnedBytes = readFileSync(pinnedSubc);
  writeFileSync(sources.subc, "changed after snapshot");
  expect(subcCoreBin()).toBe(pinnedSubc);
  expect(readFileSync(pinnedSubc)).toEqual(pinnedBytes);
});

// The snapshot is keyed by CONTENT, and these two tests are the pair that pins that
// down: identical bytes must converge on one inode even from different source paths
// (this is what lets a second test process reuse the first one's already-assessed
// copy), and differing bytes must never share one (a rebuild has to produce a new
// snapshot, or the suite would run yesterday's binary).
test("identical bytes from different source paths resolve to one shared inode", () => {
  const cache = isolatedCache();
  const root = mkdtempSync(join(tmpdir(), "cke2e-bin-content-"));
  roots.push(root);
  const body = "#!/bin/sh\nprintf 'same\\n'\n";

  process.env.SUBC_CORE_BIN = executableAt(join(root, "buildA", "ck-subc"), body);
  const first = subcCoreBin();
  process.env.SUBC_CORE_BIN = executableAt(join(root, "buildB", "ck-subc"), body);
  const second = subcCoreBin();

  expect(second).toBe(first);
  // The inode is the operative claim, not the path: macOS assesses per inode, so
  // two equal paths backed by different inodes would still pay the cost twice.
  expect(statSync(second).ino).toBe(statSync(first).ino);
  expect(readdirSync(join(cache, "cortexkit-e2e-exec"))).toHaveLength(1);
});

// Regression for a defect the rig-teardown suite caught: keying the cache on
// content ALONE let two sources with identical bytes and different permissions
// share one entry, so a NON-EXECUTABLE program adopted an executable snapshot and
// spawned instead of failing with EACCES. A snapshot must never be more privileged
// than its source.
test("identical bytes with different permissions never share a snapshot", () => {
  const cache = isolatedCache();
  const root = mkdtempSync(join(tmpdir(), "cke2e-bin-mode-"));
  roots.push(root);
  const body = "#!/bin/sh\nexit 0\n";

  process.env.SUBC_CORE_BIN = executableAt(join(root, "runnable", "ck-subc"), body);
  const runnable = subcCoreBin();
  const inert = join(root, "inert", "ck-subc");
  mkdirSync(dirname(inert), { recursive: true });
  writeFileSync(inert, body);
  chmodSync(inert, 0o644);
  process.env.SUBC_CORE_BIN = inert;
  const pinnedInert = subcCoreBin();

  expect(pinnedInert).not.toBe(runnable);
  expect(statSync(runnable).mode & 0o777).toBe(0o755);
  expect(statSync(pinnedInert).mode & 0o777).toBe(0o644);
  expect(readdirSync(join(cache, "cortexkit-e2e-exec"))).toHaveLength(2);
});

test("different bytes never share a snapshot", () => {
  const cache = isolatedCache();
  const root = mkdtempSync(join(tmpdir(), "cke2e-bin-distinct-"));
  roots.push(root);

  process.env.SUBC_CORE_BIN = executableAt(join(root, "old", "ck-subc"), "#!/bin/sh\nprintf 'old\\n'\n");
  const before = subcCoreBin();
  process.env.SUBC_CORE_BIN = executableAt(join(root, "new", "ck-subc"), "#!/bin/sh\nprintf 'new\\n'\n");
  const after = subcCoreBin();

  expect(after).not.toBe(before);
  expect(readFileSync(after, "utf8")).toContain("new");
  expect(readFileSync(before, "utf8")).toContain("old");
  expect(readdirSync(join(cache, "cortexkit-e2e-exec"))).toHaveLength(2);
});

function basalPair(root: string, moduleBody = "#!/bin/sh\nexit 0\n", workerBody = "#!/bin/sh\nexit 1\n"): readonly [string, string] {
  process.env.BASAL_BIN = executableAt(join(root, "module", "ck-basal"), moduleBody);
  process.env.BASAL_WORKER_BIN = executableAt(join(root, "worker", "ck-basal-worker"), workerBody);
  return [basalBin(), basalWorkerBin()];
}

test("basal and its worker share one content-addressed single-link snapshot", () => {
  const cache = isolatedCache();
  const [module, worker] = basalPair(join(cache, "sources"));
  expect(dirname(module)).toBe(dirname(worker));
  expect(dirname(dirname(module))).toBe(pinCacheRoot());
  expect(basename(dirname(module))).toMatch(/^[a-f0-9]{64}$/);
  expect(basename(module)).toBe("ckdev-basal");
  expect(basename(worker)).toBe(`${basename(module)}-worker`);
  for (const [snapshot, source] of [[module, process.env.BASAL_BIN!], [worker, process.env.BASAL_WORKER_BIN!]] as const) {
    expect(snapshot).not.toBe(source);
    expect(lstatSync(snapshot).nlink).toBe(1);
    expect(statSync(snapshot).mode & 0o777).toBe(statSync(source).mode & 0o777);
    expect(readFileSync(snapshot)).toEqual(readFileSync(source));
  }
  expect(readdirSync(dirname(module)).sort()).toEqual(["ckdev-basal", "ckdev-basal-worker"]);
});

test("identical basal pairs from different source paths reuse both inodes", () => {
  const cache = isolatedCache();
  const first = basalPair(join(cache, "first"));
  const second = basalPair(join(cache, "second"));
  expect(second).toEqual(first);
  for (let index = 0; index < first.length; index++) {
    expect(statSync(second[index]!).ino).toBe(statSync(first[index]!).ino);
  }
  expect(readdirSync(pinCacheRoot())).toHaveLength(1);
});

test("changing either basal binary gives the pair a new directory", () => {
  const cache = isolatedCache();
  const first = basalPair(join(cache, "first"));
  // New source paths model the next process; a live process intentionally freezes its first pin.
  const moduleChanged = basalPair(join(cache, "module-changed"), "#!/bin/sh\nexit 2\n");
  const workerChanged = basalPair(join(cache, "worker-changed"), undefined, "#!/bin/sh\nexit 3\n");
  expect(new Set([first, moduleChanged, workerChanged].map(([module]) => dirname(module))).size).toBe(3);
  expect(readFileSync(first[0])).toEqual(readFileSync(workerChanged[0]));
  expect(readFileSync(first[1])).toEqual(readFileSync(moduleChanged[1]));
  expect(readdirSync(pinCacheRoot())).toHaveLength(3);
});

test("each basal binary's permission bits participate in the pair digest", () => {
  const cache = isolatedCache();
  const first = basalPair(join(cache, "first"));
  for (const name of ["BASAL_BIN", "BASAL_WORKER_BIN"] as const) {
    const sourceRoot = join(cache, name);
    executableAt(join(sourceRoot, "module", "ck-basal"), readFileSync(first[0], "utf8"));
    executableAt(join(sourceRoot, "worker", "ck-basal-worker"), readFileSync(first[1], "utf8"));
    process.env.BASAL_BIN = join(sourceRoot, "module", "ck-basal");
    process.env.BASAL_WORKER_BIN = join(sourceRoot, "worker", "ck-basal-worker");
    chmodSync(process.env[name]!, 0o644);
    const pair = [basalBin(), basalWorkerBin()];
    expect(dirname(pair[0]!)).not.toBe(dirname(first[0]));
    expect(statSync(pair[name === "BASAL_BIN" ? 0 : 1]!).mode & 0o777).toBe(0o644);
  }
  expect(readdirSync(pinCacheRoot())).toHaveLength(3);
});

test("the process memo freezes both basal binaries after pinning", () => {
  const cache = isolatedCache();
  const first = basalPair(join(cache, "sources"));
  const bytes = first.map((path) => readFileSync(path));
  writeFileSync(process.env.BASAL_BIN!, "module rebuilt");
  writeFileSync(process.env.BASAL_WORKER_BIN!, "worker rebuilt");
  expect([basalBin(), basalWorkerBin()] as const).toEqual(first);
  expect(first.map((path) => readFileSync(path))).toEqual(bytes);
});

test("a missing basal companion remains missing for the required-binary gate", () => {
  const cache = isolatedCache();
  process.env.BASAL_BIN = executableAt(join(cache, "ck-basal"), "#!/bin/sh\nexit 0\n");
  process.env.BASAL_WORKER_BIN = join(cache, "absent-worker");
  expect(basalBin()).toBe(process.env.BASAL_BIN);
  expect(basalWorkerBin()).toBe(process.env.BASAL_WORKER_BIN);
  expect(existsSync(basalWorkerBin())).toBe(false);
});

// The sweep is the half of the cache that stops it becoming the leak it replaced:
// the previous per-process temp dirs were never removed and reached 18.3 GB. Both
// directions matter, and the second is the one a naive sweep gets wrong.
test("the sweep removes stale entries and keeps recent ones", () => {
  const cache = isolatedCache();
  const pinRoot = join(cache, "cortexkit-e2e-exec");
  const stale = join(pinRoot, "0000000000000000");
  const fresh = join(pinRoot, "1111111111111111");
  executableAt(join(stale, "ck-subc"), "#!/bin/sh\nexit 0\n");
  executableAt(join(fresh, "ck-subc"), "#!/bin/sh\nexit 0\n");
  const ancient = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
  utimesSync(join(stale, "ck-subc"), ancient, ancient);

  sweepPinCache(pinRoot);

  expect(existsSync(stale)).toBe(false);
  expect(existsSync(fresh)).toBe(true);
});

test("the sweep leaves a just-created empty entry alone", () => {
  const cache = isolatedCache();
  const pinRoot = join(cache, "cortexkit-e2e-exec");
  // Exactly the state another process is in between mkdir and the copy landing.
  // Sweeping on emptiness alone would delete a live pin out from under it, turning
  // routine tidy-up into a test failure -- so the sweep falls back to directory age.
  const inFlight = join(pinRoot, "2222222222222222");
  mkdirSync(inFlight, { recursive: true });

  sweepPinCache(pinRoot);

  expect(existsSync(inFlight)).toBe(true);
});

test("pinning leaves no staging files behind", () => {
  const cache = isolatedCache();
  const root = mkdtempSync(join(tmpdir(), "cke2e-bin-staging-"));
  roots.push(root);
  process.env.SUBC_CORE_BIN = executableAt(join(root, "ck-subc"), "#!/bin/sh\nexit 0\n");

  const pinnedPath = subcCoreBin();

  // Publication copies to a staging name and hardlinks it into place, so a missed
  // unlink would double every snapshot's disk cost and leave the entry looking
  // occupied to the sweep.
  const entries = readdirSync(dirname(pinnedPath));
  expect(entries.filter((entry) => entry.startsWith(".staging-"))).toHaveLength(0);
  expect(entries).toEqual(["ckdev-subc"]);
  expect(lstatSync(pinnedPath).nlink).toBe(1);
  expect(readdirSync(join(cache, "cortexkit-e2e-exec"))).toHaveLength(1);
});

// Locally the suite prefers binaries the fleet has already placed, because each freshly
// built executable costs a macOS security assessment on first run. These pin the choice
// rule itself; the directory is passed in so the test never depends on this machine.
test("a sibling binary resolves to the published build when one is placed, else the source build", () => {
  const published = mkdtempSync(join(tmpdir(), "cke2e-published-"));
  roots.push(published);
  writeFileSync(join(published, "ck-engram"), "placed");
  const source = "/nonexistent/engram/target/debug/ck-engram";

  expect(resolveSiblingDefault(source, "ck-engram", undefined, published)).toEqual({
    path: join(published, "ck-engram"),
    source: "published",
  });
  // Nothing placed under that name: fall back to the sibling build rather than failing.
  expect(resolveSiblingDefault(source, "ck-missing", undefined, published)).toEqual({ path: source, source: "source" });
});

test("the published daemon is the one app bundle that holds a ck-subc, whatever the bundle's name", () => {
  const apps = join(isolatedCache(), "apps");
  expect(publishedSubcCore(apps)).toBeUndefined();
  mkdirSync(join(apps, "Other.app", "Contents", "MacOS"), { recursive: true });
  const daemon = join(apps, "Subconscious.app", "Contents", "MacOS", "ck-subc");
  mkdirSync(join(daemon, ".."), { recursive: true });
  writeFileSync(daemon, "");
  expect(publishedSubcCore(apps)).toBe(daemon);
  const second = join(apps, "Renamed.app", "Contents", "MacOS", "ck-subc");
  mkdirSync(join(second, ".."), { recursive: true });
  writeFileSync(second, "");
  expect(() => publishedSubcCore(apps)).toThrow(/more than one app bundle holds a ck-subc/);
});

test("CKE2E_BIN_SOURCE forces a source, and an unknown value is refused", () => {
  const published = mkdtempSync(join(tmpdir(), "cke2e-published-"));
  roots.push(published);
  writeFileSync(join(published, "ck-engram"), "placed");
  const source = "/nonexistent/engram/target/debug/ck-engram";

  // "source" must win even when a published binary exists: it is how a developer tests an
  // unreleased sibling change locally.
  expect(resolveSiblingDefault(source, "ck-engram", "source", published)).toEqual({ path: source, source: "source" });
  // With "published", keep the published path even when the file is missing, so the missing-binary
  // check reports that named binary as unavailable instead of silently using a sibling build.
  expect(resolveSiblingDefault(source, "ck-missing", "published", published)).toEqual({
    path: join(published, "ck-missing"),
    source: "published",
  });
  expect(() => resolveSiblingDefault(source, "ck-engram", "sourcee", published)).toThrow(/CKE2E_BIN_SOURCE/);
});

// On macOS, a copy with a debug map is stripped and re-signed, and one without stays
// byte-identical. The fixtures are real Mach-O programs, because a shell script never
// reaches the strip path. The pin cache strips only on macOS; on Linux and Windows it copies
// snapshots unchanged, so these tests are macOS-only.
function compileProgram(root: string, name: string, debug: boolean): string {
  mkdirSync(root, { recursive: true });
  const source = join(root, `${name}.c`);
  writeFileSync(source, "int main(void) { return 7; }\n");
  const output = join(root, name);
  const args = debug ? ["-g", "-o", output, source] : ["-o", output, source];
  const result = Bun.spawnSync(["cc", ...args], { env: process.env });
  expect(result.exitCode, result.stderr.toString()).toBe(0);
  return output;
}

function debugMapEntries(path: string): number {
  const result = Bun.spawnSync(["nm", "-ap", path], { env: process.env });
  expect(result.exitCode, result.stderr.toString()).toBe(0);
  return result.stdout.toString().split("\n").filter((line) => line.includes(" OSO ")).length;
}

test.if(process.platform === "darwin")("a copy with a macOS debug map is stripped, re-signed and still runs", () => {
  const cache = isolatedCache();
  const source = compileProgram(join(cache, "src-debug"), "ck-debugged", true);
  const sourceBytes = readFileSync(source);
  // The positive control: without it, a compiler that stopped emitting debug maps would
  // make this test pass while the strip path never ran.
  expect(debugMapEntries(source)).toBeGreaterThan(0);
  process.env.CALLOSUM_BIN = source;
  const pinnedPath = callosumBin();
  expect(pinnedPath).not.toBe(source);
  expect(debugMapEntries(pinnedPath)).toBe(0);
  expect(statSync(pinnedPath).mode & 0o777).toBe(statSync(source).mode & 0o777);
  expect(Bun.spawnSync([pinnedPath], { env: process.env }).exitCode).toBe(7);
  expect(Bun.spawnSync(["codesign", "--verify", pinnedPath], { env: process.env }).exitCode).toBe(0);
  // The source build is never modified.
  expect(readFileSync(source)).toEqual(sourceBytes);
});

test.if(process.platform === "darwin")("a copy signed with a keychain entitlement is re-signed without it and still runs", () => {
  const cache = isolatedCache();
  const source = compileProgram(join(cache, "src-entitled"), "ck-entitled", false);
  const plist = join(cache, "keychain.plist");
  writeFileSync(plist, `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict><key>keychain-access-groups</key><array><string>TEST.io.cortexkit.e2e</string></array></dict></plist>\n`);
  const signed = Bun.spawnSync(["codesign", "--force", "--sign", "-", "--entitlements", plist, source], { env: process.env });
  expect(signed.exitCode, signed.stderr.toString()).toBe(0);
  const entitlementsOf = (path: string) =>
    Bun.spawnSync(["codesign", "-d", "--entitlements", "-", "--xml", path], { env: process.env }).stdout.toString();
  // Positive control: the source really carries the entitlement the copy must lose.
  expect(entitlementsOf(source)).toContain("keychain-access-groups");
  process.env.CALLOSUM_BIN = source;
  const pinnedPath = callosumBin();
  expect(entitlementsOf(pinnedPath)).not.toContain("keychain-access-groups");
  expect(Bun.spawnSync(["codesign", "--verify", pinnedPath], { env: process.env }).exitCode).toBe(0);
  expect(Bun.spawnSync([pinnedPath], { env: process.env }).exitCode).toBe(7);
});

test.if(process.platform === "darwin")("a Mach-O copy without a debug map stays byte-identical", () => {
  const cache = isolatedCache();
  const source = compileProgram(join(cache, "src-plain"), "ck-plain", false);
  expect(debugMapEntries(source)).toBe(0);
  process.env.CALLOSUM_BIN = source;
  const pinnedPath = callosumBin();
  expect(pinnedPath).not.toBe(source);
  expect(readFileSync(pinnedPath)).toEqual(readFileSync(source));
});

describe("broca release pairing", () => {
  // Two real files, so the existence filter keeps them; versions come from the map.
  const dir = mkdtempSync(join(tmpdir(), "cke2e-broca-pair-"));
  const module = join(dir, "ck-broca");
  const session = join(dir, "broca-session");
  for (const path of [module, session]) writeFileSync(path, "");
  const versions = (map: Record<string, string | undefined>) => (path: string) => map[path];

  test("accepts a client and module from one release", () => {
    expect(() =>
      assertBrocaReleasePair(
        { "ck-broca": module, "broca-session": session },
        versions({ [module]: "0.3.249", [session]: "0.3.249" }),
      ),
    ).not.toThrow();
  });

  test("refuses a stale client and names both versions", () => {
    expect(() =>
      assertBrocaReleasePair(
        { "ck-broca": module, "broca-session": session },
        versions({ [module]: "0.3.249", [session]: "0.3.198" }),
      ),
    ).toThrow(/ck-broca 0\.3\.249[\s\S]*broca-session 0\.3\.198/);
  });

  test("refuses when no binary reports a version, so a broken probe can't pass", () => {
    expect(() =>
      assertBrocaReleasePair({ "ck-broca": module, "broca-session": session }, versions({})),
    ).toThrow(/no version/);
  });

  test("skips binaries that don't exist", () => {
    expect(() =>
      assertBrocaReleasePair(
        { "broca-session": join(dir, "absent"), "ck-broca": module },
        versions({ [module]: "0.3.249" }),
      ),
    ).not.toThrow();
  });
});
