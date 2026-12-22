// Resolve + PIN the external binaries the suite drives.
//
// The suite spawns real module binaries from sibling checkouts' target trees
// (debug for the regular spine, release for Synapse). Those checkouts are actively developed, so target/debug/aft can
// be mid-rebuild (or a broken intermediate) while the suite runs. To stay
// deterministic, snapshot each binary to a stable path ONCE per distinct build:
// every rig then spawns that frozen copy, immune to a concurrent rebuild. A
// rebuilt binary has different bytes, so it pins to a different entry and we
// still test the current build — just never a half-written one. Environment
// overrides let CI pin every binary explicitly.
//
// The snapshot is CONTENT-ADDRESSED and lives under the task's TMPDIR (or /tmp
// when TMPDIR is unsafe), so separate test processes in one task reuse the same
// inode. Worker shells cannot write to the user's cache, and macOS's /var/folders
// temp area can stall code signing and fresh executable launches, so it is never
// used for staged test binaries.
//
// Hashing is NOT free — sha256 of that binary is ~120ms against ~15ms to copy it,
// so this is 8x more expensive per call in isolation. It wins only because a cache
// hit skips the 1000ms+ assessment, and it is a net loss for any workload that
// pins a binary once and never re-execs it.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  constants,
  copyFileSync,
  existsSync,
  linkSync,
  mkdirSync,
  readdirSync,
  realpathSync,
  readFileSync,
  rmSync,
  statSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join, relative, resolve, sep } from "node:path";

const DEFAULT_AFT = join(homedir(), "Work/Projects/CortexKit/aft/target/debug/aft");
const SUBCONSCIOUS_TARGET = join(homedir(), "Work/Projects/CortexKit/subconscious/target/debug");
const DEFAULT_SUBC_CORE = join(SUBCONSCIOUS_TARGET, "ck-subc");
const DEFAULT_CK = join(SUBCONSCIOUS_TARGET, "ck");
const DEFAULT_SUBC_MCP = join(SUBCONSCIOUS_TARGET, "ck-subc-mcp");
const BROCA_TARGET = join(homedir(), "Work/Projects/CortexKit/broca/target/debug");
// The supervised Broca module and its management-surface client come from one target tree.
const DEFAULT_BROCA_MODULE = join(BROCA_TARGET, "ck-broca");
const DEFAULT_BROCA_SESSION = join(BROCA_TARGET, "broca-session");
// The federation module. Repository, module id and BINARY are all callosum now, but
// the CARGO PACKAGE is still fed-module -- so the build selects `-p fed-module`
// while the artifact it produces is `ck-callosum` (callosum f25aa48 renamed the
// [[bin]]). Package name and binary name are separate things here; do not assume
// one from the other in either direction.
const CALLOSUM_TARGET = join(homedir(), "Work/Projects/CortexKit/callosum/target/debug");
const ENGRAM_TARGET = join(homedir(), "Work/Projects/CortexKit/engram/target/debug");
const INSULA_TARGET = join(homedir(), "Work/Projects/CortexKit/insula/target/debug");
const ASTROCYTE_TARGET = join(homedir(), "Work/Projects/CortexKit/astrocyte/target/debug");
const BASAL_TARGET = join(homedir(), "Work/Projects/CortexKit/basal/target/debug");
const PREFRONTAL_TARGET = join(homedir(), "Work/Projects/CortexKit/prefrontal/target/debug");
// Routing moved out of prefrontal into its own repository, Striatum, and was renamed: module id
// `striatum`, binary `ck-striatum`, cargo package `striatum-module`.
const STRIATUM_TARGET = join(homedir(), "Work/Projects/CortexKit/striatum/target/debug");
const THALAMUS_TARGET = join(homedir(), "Work/Projects/CortexKit/thalamus/target/debug");
const CLAUSTRUM_TARGET = join(homedir(), "Work/Projects/CortexKit/claustrum/target/debug");
// Broca fetches its model catalog from fusiform and fails the run when that module is
// absent, so fusiform is a dependency of the agentic loop rather than a leg of its own.
const FUSIFORM_TARGET = join(homedir(), "Work/Projects/CortexKit/fusiform/target/debug");
const DEFAULT_CALLOSUM = join(CALLOSUM_TARGET, "ck-callosum");
const DEFAULT_ENGRAM = join(ENGRAM_TARGET, "ck-engram");
const DEFAULT_INSULA = join(INSULA_TARGET, "ck-insula");
const DEFAULT_ASTROCYTE = join(ASTROCYTE_TARGET, "ck-astrocyte");
const DEFAULT_BASAL = join(BASAL_TARGET, "ck-basal");
const DEFAULT_BASAL_WORKER = join(BASAL_TARGET, "ck-basal-worker");
const DEFAULT_THALAMUS = join(THALAMUS_TARGET, "ck-thalamus-harness");
const DEFAULT_CLAUSTRUM = join(CLAUSTRUM_TARGET, "ck-claustrum");
const DEFAULT_CK_AUTH = join(CLAUSTRUM_TARGET, "ck-auth");
const DEFAULT_FUSIFORM = join(FUSIFORM_TARGET, "ck-fusiform");
const DEFAULT_PREFRONTAL_CORE = join(PREFRONTAL_TARGET, "ck-prefrontal");
const DEFAULT_STRIATUM = join(STRIATUM_TARGET, "ck-striatum");
const DEFAULT_ENTORHINAL = join(homedir(), "Work/Projects/CortexKit/entorhinal/target/debug/ck-entorhinal");
const SYNAPSE_TARGET = join(homedir(), "Work/Projects/CortexKit/synapse/target/release");
// Fleet ck-* binary naming: the synapse module builds as ck-synapse, its llama
// worker as ck-synapse-worker-llama (module_id stays "synapse").
const DEFAULT_SYNAPSE = join(SYNAPSE_TARGET, "ck-synapse");
const DEFAULT_SYNAPSE_WORKER_LLAMA = join(SYNAPSE_TARGET, "ck-synapse-worker-llama");

// Where the fleet places its released binaries on a developer machine. Locally the suite
// prefers these over sibling target/ trees because every freshly linked executable costs
// one macOS security assessment on its first run, and sibling builds mint dozens of them;
// a placed binary is a stable, already-assessed file. CI never has this directory, so there
// it falls through to the sibling build (CI also sets every *_BIN override explicitly),
// which is what CI must test: the fleet as it is on default branches, before release.
const PUBLISHED_BIN_DIR = join(homedir(), ".local/share/cortexkit/bin");

export type SiblingBinSource = "published" | "source";

/**
 * Choose where a sibling binary comes from when its *_BIN override is unset.
 * `mode` is CKE2E_BIN_SOURCE: unset prefers the published binary and falls back to the
 * sibling build when none is placed; "source" forces the sibling build (to test an
 * unreleased sibling change locally); "published" forces the placed binary and fails
 * loudly downstream if it is missing. Any other value throws, so a typo cannot silently
 * select the wrong source.
 */
export function resolveSiblingDefault(
  sourcePath: string,
  publishedName: string,
  mode: string | undefined,
  publishedDir: string = PUBLISHED_BIN_DIR,
  publishedPath: string = join(publishedDir, publishedName),
): { path: string; source: SiblingBinSource } {
  if (mode !== undefined && mode !== "published" && mode !== "source") {
    throw new Error(`CKE2E_BIN_SOURCE must be "published" or "source", got ${JSON.stringify(mode)}`);
  }
  if (mode === "source") return { path: sourcePath, source: "source" };
  const published = publishedPath;
  if (mode === "published" || existsSync(published)) return { path: published, source: "published" };
  return { path: sourcePath, source: "source" };
}

const announced = new Set<string>();

// A local run against a published binary tests released code, which can lag sibling
// master. Saying which source each binary came from keeps a failure against an older
// release from being misread as a regression on master.
function siblingDefault(sourcePath: string, publishedName: string, publishedPath?: string): string {
  const chosen = resolveSiblingDefault(sourcePath, publishedName, process.env.CKE2E_BIN_SOURCE, PUBLISHED_BIN_DIR, publishedPath);
  if (!announced.has(publishedName)) {
    announced.add(publishedName);
    console.error(`cke2e: ${publishedName} from ${chosen.source} build ${chosen.path}`);
  }
  return chosen.path;
}

/**
 * Root for staged test executables. Use an absolute, canonicalizable TMPDIR unless
 * either its written or real path is under macOS's /var/folders temp tree. That
 * system temp area can stall code signing and fresh executable launches; workers
 * also cannot write to the user's cache, so unsafe or missing TMPDIRs use /tmp.
 */
const PIN_CACHE_ROOT_NAME = "cortexkit-e2e-exec";
const UNSAFE_TEMP_ROOTS = ["/var/folders", "/private/var/folders"];

function isWithinPath(candidate: string, root: string): boolean {
  const fromRoot = relative(root, candidate);
  return fromRoot === "" || (fromRoot !== ".." && !fromRoot.startsWith(`..${sep}`) && !isAbsolute(fromRoot));
}

function isUnsafeMacTempPath(candidate: string): boolean {
  return UNSAFE_TEMP_ROOTS.some((root) => isWithinPath(candidate, root));
}

/**
 * Resolve a staged-binary root from TMPDIR and its canonical path. Kept separate
 * so the path-selection rule can be tested with both spellings of macOS temp paths.
 */
export function pinCacheRootFromPaths(tempDir: string | undefined, canonicalTempDir: string | undefined): string {
  const fallback = join("/tmp", PIN_CACHE_ROOT_NAME);
  if (tempDir === undefined || !isAbsolute(tempDir) || canonicalTempDir === undefined) return fallback;

  const configured = resolve(tempDir);
  const canonical = resolve(canonicalTempDir);
  if (isUnsafeMacTempPath(configured) || isUnsafeMacTempPath(canonical)) return fallback;
  return join(configured, PIN_CACHE_ROOT_NAME);
}

export function pinCacheRoot(): string {
  const tempDir = process.env.TMPDIR;
  if (tempDir === undefined || !isAbsolute(tempDir)) return join("/tmp", PIN_CACHE_ROOT_NAME);
  try {
    return pinCacheRootFromPaths(tempDir, realpathSync(tempDir));
  } catch {
    return join("/tmp", PIN_CACHE_ROOT_NAME);
  }
}

/** Process-local memo, so repeated calls in one process skip even the hash. */
const pinned = new Map<string, string>();
const pinnedPairs = new Map<string, readonly [string, string]>();

/**
 * How long an unused cache entry survives. A cached inode is only valuable while
 * something still execs it; a binary from a build nobody runs any more is pure
 * disk cost. Seven days keeps a week of sibling rebuilds warm.
 */
const PIN_CACHE_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;

/**
 * Delete cache entries untouched for longer than the max age, plus any staging
 * file left by a process that died mid-copy.
 *
 * This exists because the previous per-process temp directories were never
 * removed at all: 146 directories, 434 binaries, 18.3 GB across two days. A shared
 * cache without a sweep would reproduce exactly that leak in a longer-lived
 * location, so the sweep is the half of this change that keeps it honest.
 *
 * Never fails a run -- a cache we cannot tidy is a disk-space problem, not a test
 * result. Exported so the maintenance behaviour can be exercised directly against
 * a scratch root; pin() reaches it through sweepPinCacheOnce.
 */
export function sweepPinCache(root: string): void {
  const cutoff = Date.now() - PIN_CACHE_MAX_AGE_MS;
  let entries: string[];
  try {
    entries = readdirSync(root);
  } catch {
    return; // No cache yet, or unreadable. Nothing to sweep.
  }
  for (const entry of entries) {
    const directory = join(root, entry);
    try {
      const contents = readdirSync(directory);
      let newest = 0;
      let live = false;
      for (const file of contents) {
        // A staging file is only meaningful to the process that created it; any
        // that outlive their creator are debris from a crash mid-publication.
        if (file.startsWith(".staging-")) continue;
        live = true;
        newest = Math.max(newest, statSync(join(directory, file)).mtimeMs);
      }
      // An entry with no published binary is either crash debris or a directory
      // another process created microseconds ago and has not finished copying into.
      // Those are indistinguishable by content, so fall back to the directory's own
      // age: sweeping on emptiness alone would delete a live pin out from under a
      // concurrent writer, turning a tidy-up into a test failure.
      if (!live) newest = statSync(directory).mtimeMs;
      if (newest < cutoff) rmSync(directory, { recursive: true, force: true });
    } catch {
      // Concurrent sweeps race on the same directories; whoever loses simply finds
      // it gone. Not an error.
    }
  }
}

let sweptThisProcess = false;

/** Sweep at most once per process, so a suite pinning nine binaries scans once. */
function sweepPinCacheOnce(root: string): void {
  if (sweptThisProcess) return;
  sweptThisProcess = true;
  sweepPinCache(root);
}

/**
 * Snapshot `src` to a stable, single-link path keyed by its CONTENT; return the
 * frozen copy. Identical bytes from any source path, in any process, resolve to
 * one inode -- so macOS assesses them once and every later exec is warm.
 *
 * Publication is atomic: the copy lands on a unique temp name in the same
 * directory and is then hardlinked into place. Concurrent pinners racing on the
 * same content therefore never observe a partially written binary, and the loser
 * of the race keeps the winner's inode (linkSync fails with EEXIST, which is the
 * success path, not an error).
 */
// Fleet rule: an executable named `ck-<name>` is a production binary placed in
// ~/.local/share/cortexkit/bin, so Activity Monitor, `ps` and the fleet's process
// sentinel can tell the live fleet from test copies. Every snapshot this harness
// runs is a test copy, so a `ck-` name is published as `ckdev-<name>`. Modules are
// launched by path, so the file name doesn't change what runs.
export function devExecutableName(name: string): string {
  return name.startsWith("ck-") ? `ckdev-${name.slice("ck-".length)}` : name;
}


function pin(src: string, name: string): string {
  if (!existsSync(src)) return src; // caller checks existence + skips
  const source = resolve(src);
  const key = `${name}\0${source}`;
  const memo = pinned.get(key);
  if (memo !== undefined && existsSync(memo)) return memo;

  // The key is content AND permission bits, not content alone. Two sources with
  // identical bytes and different modes are different binaries for our purposes:
  // one is executable and the other is not. Keying on content alone let the second
  // adopt the first's entry and therefore the first's mode, which silently made a
  // NON-EXECUTABLE source spawnable -- caught by tests/rig-teardown.test.ts, which
  // asserts that a 0644 program fails with EACCES.
  const permissions = statSync(source).mode & 0o777;
  const digest = createHash("sha256").update(SNAPSHOT_FORMAT).update(readFileSync(source)).update(`\0${permissions.toString(8)}`).digest("hex");
  const root = pinCacheRoot();
  sweepPinCacheOnce(root);
  const destinationDir = join(root, digest);
  const destination = join(destinationDir, devExecutableName(name));

  publishSnapshot(source, destination);
  pinned.set(key, destination);
  return destination;
}

function publishSnapshot(source: string, destination: string): void {
  if (existsSync(destination)) {
    // Cache hit: this inode has been executed before, so it is already assessed.
    // Touch it so the sweep below can distinguish live entries from abandoned ones.
    try {
      const now = new Date();
      utimesSync(destination, now, now);
    } catch {
      // A read-only or full cache must not fail a test run; a stale mtime only
      // risks the entry being swept early, which costs one re-copy.
    }
    return;
  }

  const destinationDir = resolve(destination, "..");
  mkdirSync(destinationDir, { recursive: true });
  const staging = join(destinationDir, `.staging-${process.pid}-${createHash("sha256").update(`${process.pid}${Date.now()}${Math.random()}`).digest("hex").slice(0, 16)}`);
  try {
    // copyFileSync preserves the source's permission bits (measured: 644 -> 644,
    // 755 -> 755), which is what we want. An earlier revision chmod'd the copy to
    // 0700 and that was a real defect: it made a NON-EXECUTABLE source executable,
    // so a misconfigured binary path spawned instead of failing with EACCES. The
    // snapshot must be a faithful copy, not a more privileged one.
    copyFileSync(source, staging, constants.COPYFILE_EXCL);
    if (process.platform === "darwin") prepareMacCopy(staging);
    try {
      linkSync(staging, destination);
    } catch (error) {
      // EEXIST means another process published the same content first. Its copy is
      // byte-identical by construction, so adopting it is correct and preferable:
      // that inode may already be assessed.
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    }
  } finally {
    try {
      unlinkSync(staging);
    } catch {
      // Best effort: if this unlink fails, a later sweep removes the file when it
      // sees the `.staging-` prefix, and treats the entry as unpublished meanwhile.
    }
  }
}

// Part of every cache key. A copy is the source plus whatever publication does to it, so
// when that changes, the key must too: otherwise entries made the old way keep being
// reused. Entries made before macOS debug maps were stripped carry no tag, so they're
// never reused and the sweep ages them out.
const SNAPSHOT_FORMAT = "snapshot-format-v3:strip-macos-debug-map,drop-keychain-entitlements\0";

const MACH_O_MAGICS = new Set([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe, 0xbebafeca]);

// A macOS debug build carries a debug map: one entry per object file, naming its path
// in the build folder. When anything symbolicates the running copy (a crash backtrace,
// for one), macOS opens those files, and when the build folder is on an external drive
// that raises a "would like to access files on a removable volume" prompt. Source-built
// broca clients had hundreds of such entries pointing at the external drive.
//
// So a copy with a debug map gets it stripped (`strip -S` keeps the function names) and
// is re-signed ad hoc, since stripping invalidates the signature. A copy with no debug
// map, which includes every placed binary, stays byte-identical and keeps its original
// signature: re-signing would replace a real signing identity. A strip or sign that
// fails stops publication with the tool and file named, rather than spawning a copy
// that may not run.
//
// A copy whose signature grants keychain access is also re-signed ad hoc, which drops its
// entitlements. The live daemon (`ck-subc` inside its app bundle) carries
// `keychain-access-groups`, and its config-gate key is one fixed keychain item not keyed
// by any folder: an entitled daemon in a test rig could read or replace the live daemon's
// key whatever the rig's XDG paths say. Without the entitlement, the rig's daemon gets a
// "missing entitlement" error for that key. A rig's config store is brand new, so no
// settings record has been sealed with that key yet; in that state the daemon still runs
// every module and refuses only writes to its stored settings record.
const KEYCHAIN_ENTITLEMENTS = /<key>(keychain-access-groups|com\.apple\.application-identifier)<\/key>/;

function prepareMacCopy(path: string): void {
  const header = readFileSync(path).subarray(0, 4);
  if (header.length < 4 || !MACH_O_MAGICS.has(header.readUInt32BE(0))) return;
  const run = (tool: string, args: string[]): string => {
    const result = spawnSync(tool, args, { encoding: "utf8", maxBuffer: 1024 * 1024 * 1024 });
    if (result.error !== undefined || result.status !== 0) {
      throw new Error(`${tool} ${args.join(" ")} failed for ${path}: ${result.error?.message ?? result.stderr.trim()}`);
    }
    return result.stdout;
  };
  const hasDebugMap = / OSO /.test(run("nm", ["-ap", path]));
  // An unsigned binary makes `codesign -d` exit nonzero; that just means no entitlements.
  const entitlements = spawnSync("codesign", ["-d", "--entitlements", "-", "--xml", path], { encoding: "utf8" });
  const keychainEntitled = entitlements.status === 0 && KEYCHAIN_ENTITLEMENTS.test(entitlements.stdout);
  if (!hasDebugMap && !keychainEntitled) return;
  if (hasDebugMap) run("strip", ["-S", path]);
  run("codesign", ["--force", "--sign", "-", path]);
}

/** Keep executable-relative companions together without mixing builds in the cache. */
function pinWithCompanion(src: string, companion: string, name: string): readonly [string, string] {
  if (!existsSync(src) || !existsSync(companion)) return [src, companion];
  const sources = [resolve(src), resolve(companion)] as const;
  const names = [devExecutableName(name), devExecutableName(`${name}-worker`)] as const;
  const key = JSON.stringify([name, ...sources]);
  const memo = pinnedPairs.get(key);
  if (memo !== undefined && memo.every((path) => existsSync(path))) return memo;

  // Length-framed metadata separates the files even if their contents contain NULs.
  const hash = createHash("sha256").update(SNAPSHOT_FORMAT).update("companion-pair\0");
  for (let index = 0; index < sources.length; index++) {
    const bytes = readFileSync(sources[index]!);
    const permissions = statSync(sources[index]!).mode & 0o777;
    hash.update(JSON.stringify([names[index], permissions, bytes.length])).update("\0").update(bytes);
  }
  const root = pinCacheRoot();
  sweepPinCacheOnce(root);
  const directory = join(root, hash.digest("hex"));
  const destinations = [join(directory, names[0]), join(directory, names[1])] as const;
  for (let index = 0; index < sources.length; index++) {
    publishSnapshot(sources[index]!, destinations[index]!);
  }
  pinnedPairs.set(key, destinations);
  return destinations;
}

function basalBins(): readonly [string, string] {
  return pinWithCompanion(
    process.env.BASAL_BIN ?? siblingDefault(DEFAULT_BASAL, "ck-basal"),
    process.env.BASAL_WORKER_BIN ?? siblingDefault(DEFAULT_BASAL_WORKER, "ck-basal-worker"),
    "ck-basal",
  );
}

/** Basal locates its worker beside its own executable, including the ckdev- name. */
export function basalBin(): string {
  return basalBins()[0];
}

/** The companion in the same snapshot as basalBin(), not an independently pinned worker. */
export function basalWorkerBin(): string {
  return basalBins()[1];
}

// Since 17 Nov 2026 the live daemon on macOS runs from inside an app bundle under
// ~/.local/share/cortexkit/apps/, and placements no longer update the old `bin/ck-subc`
// (kept only as a rollback copy). The bundle has been renamed once already ("CortexKit
// Daemon.app" to "Subconscious.app"), so this finds the one bundle that holds a ck-subc
// rather than naming it, and refuses to guess between two. The rig copies the bundle's
// executable; pinning drops its keychain entitlement (see prepareMacCopy).
const PUBLISHED_APPS_DIR = join(homedir(), ".local/share/cortexkit/apps");

export function publishedSubcCore(appsDir: string = PUBLISHED_APPS_DIR): string | undefined {
  if (!existsSync(appsDir)) return undefined;
  const daemons = readdirSync(appsDir)
    .filter((entry) => entry.endsWith(".app"))
    .map((bundle) => join(appsDir, bundle, "Contents", "MacOS", "ck-subc"))
    .filter((path) => existsSync(path));
  if (daemons.length > 1) {
    throw new Error(`more than one app bundle holds a ck-subc; set SUBC_CORE_BIN to the live one: ${daemons.join(", ")}`);
  }
  return daemons[0];
}

/** The ck-subc daemon path, selected by SUBC_CORE_BIN when set and then pinned. */
export function subcCoreBin(): string {
  return pin(process.env.SUBC_CORE_BIN ?? siblingDefault(DEFAULT_SUBC_CORE, "ck-subc", publishedSubcCore()), "ck-subc");
}

/** The operator CLI path, selected by CK_BIN when set and then pinned. */
export function ckBin(): string {
  return pin(process.env.CK_BIN ?? siblingDefault(DEFAULT_CK, "ck"), "ck");
}

/** The engram memory module path, selected by ENGRAM_BIN when set and then pinned. */
export function engramBin(): string {
  return pin(process.env.ENGRAM_BIN ?? siblingDefault(DEFAULT_ENGRAM, "ck-engram"), "ck-engram");
}

/** The astrocyte module path, selected by ASTROCYTE_BIN when set and then pinned. */
export function astrocyteBin(): string {
  return pin(process.env.ASTROCYTE_BIN ?? siblingDefault(DEFAULT_ASTROCYTE, "ck-astrocyte"), "ck-astrocyte");
}

/** The fusiform module path, selected by FUSIFORM_BIN when set and then pinned. */
export function fusiformBin(): string {
  return pin(process.env.FUSIFORM_BIN ?? siblingDefault(DEFAULT_FUSIFORM, "ck-fusiform"), "ck-fusiform");
}

/** The insula quota module path, selected by INSULA_BIN when set and then pinned. */
export function insulaBin(): string {
  return pin(process.env.INSULA_BIN ?? siblingDefault(DEFAULT_INSULA, "ck-insula"), "ck-insula");
}

/** The thalamus harness module path, selected by THALAMUS_BIN when set and then pinned. */
export function thalamusBin(): string {
  return pin(process.env.THALAMUS_BIN ?? siblingDefault(DEFAULT_THALAMUS, "ck-thalamus-harness"), "ck-thalamus-harness");
}

/** The claustrum credential-vault module path, selected by CLAUSTRUM_BIN when set and then pinned. */
/**
 * Claustrum's offline vault CLI, selected by CK_AUTH_BIN when set and then pinned. Tests
 * use it to seed a vault inside a rig's own data home before the daemon starts, passing
 * the rig-local `--data-dir` and `--key-path` so the seeded vault stays separate from the
 * operator's.
 */
export function ckAuthBin(): string {
  return pin(process.env.CK_AUTH_BIN ?? siblingDefault(DEFAULT_CK_AUTH, "ck-auth"), "ck-auth");
}

export function claustrumBin(): string {
  return pin(process.env.CLAUSTRUM_BIN ?? siblingDefault(DEFAULT_CLAUSTRUM, "ck-claustrum"), "ck-claustrum");
}

/** The prefrontal core module (module id `prefrontal`, binary `ck-prefrontal`), selected by PREFRONTAL_CORE_BIN when set and then pinned. */
export function prefrontalCoreBin(): string {
  return pin(process.env.PREFRONTAL_CORE_BIN ?? siblingDefault(DEFAULT_PREFRONTAL_CORE, "ck-prefrontal"), "ck-prefrontal");
}

/** The routing module (module id `striatum`), selected by STRIATUM_BIN when set and then pinned. */
export function striatumBin(): string {
  return pin(process.env.STRIATUM_BIN ?? siblingDefault(DEFAULT_STRIATUM, "ck-striatum"), "ck-striatum");
}

/** The projects and Fonso registry (module id `entorhinal`), selected by ENTORHINAL_BIN when set and then pinned. */
export function entorhinalBin(): string {
  return pin(process.env.ENTORHINAL_BIN ?? siblingDefault(DEFAULT_ENTORHINAL, "ck-entorhinal"), "ck-entorhinal");
}

/** The MCP gateway module path, selected by SUBC_MCP_BIN when set and then pinned. */
export function subcMcpBin(): string {
  return pin(process.env.SUBC_MCP_BIN ?? siblingDefault(DEFAULT_SUBC_MCP, "ck-subc-mcp"), "ck-subc-mcp");
}

/** The AFT path, selected by AFT_BIN when set and then pinned. */
export function aftBin(): string {
  return pin(process.env.AFT_BIN ?? siblingDefault(DEFAULT_AFT, "ck-aft"), "aft");
}

/** The callosum federation module path, selected by CALLOSUM_BIN when set and then pinned. */
export function callosumBin(): string {
  return pin(process.env.CALLOSUM_BIN ?? siblingDefault(DEFAULT_CALLOSUM, "ck-callosum"), "ck-callosum");
}

export interface BrocaContract {
  moduleId: "broca";
  cargoPackage: "broca-module-serve";
  moduleBinaryName: "ck-broca";
  sessionBinaryName: "broca-session";
  moduleBin: string;
  sessionBin: string;
  providerBaseUrlEnv: "BROCA_PROVIDER_BASE_URL";
  toolModuleEnv: "BROCA_TOOL_MODULE";
  transformModuleEnv: "BROCA_TRANSFORM_MODULE";
  idleTtlEnv: "BROCA_IDLE_TTL_MS";
  /**
   * Where broca keeps its lease, WAL and run index. Production sets it to
   * <data home>/cortexkit/broca, the path Astrocyte reads the run index from, so a
   * rig that needs to find broca's state sets it explicitly rather than relying on
   * broca's default.
   */
  stateRootEnv: "BROCA_STATE_ROOT";
  observeVerb: "subscribe";
}

/**
 * The version a broca binary reports with `--version` ("ck-broca 0.3.249" gives
 * "0.3.249"), or undefined when it prints nothing that looks like one.
 */
export function reportedVersion(binary: string): string | undefined {
  const run = spawnSync(binary, ["--version"], { encoding: "utf8", env: process.env, timeout: 30_000 });
  return /\s(\d+\.\d+\.\d+\S*)/.exec(` ${run.stdout ?? ""}`)?.[1];
}

/**
 * Refuses a broca client and module from different releases. Both binaries ship
 * from broca's workspace with one version, and the tests exercise the client against
 * the module, so a pair from different releases tests a combination nobody ships.
 * Locally that happens quietly: ck-broca comes from the placed release, while
 * broca-session isn't placed and comes from whatever broca/target build exists. A
 * client built weeks earlier then fails for reasons unrelated to the code under test: for
 * example, an older client fetches the whole model catalog in one reply, which the daemon
 * now refuses once the catalog outgrows its 4 MiB reply limit. Binaries that don't exist
 * are skipped; the suites check existence.
 */
export function assertBrocaReleasePair(
  binaries: Readonly<Record<string, string>>,
  versionOf: (binary: string) => string | undefined = reportedVersion,
): void {
  const present = Object.entries(binaries).filter(([, path]) => existsSync(path));
  if (present.length < 2) return;
  const versions = present.map(([name, path]) => ({ name, path, version: versionOf(path) }));
  if (new Set(versions.map((entry) => entry.version)).size === 1 && versions[0]!.version !== undefined) return;
  const listing = versions.map((entry) => `  ${entry.name} ${entry.version ?? "(no version)"}  ${entry.path}`).join("\n");
  throw new Error(
    `broca binaries are from different releases:\n${listing}\n` +
      `Rebuild the client at the module's release, or point BROCA_SESSION_BIN ` +
      `and BROCA_MODULE_BIN at one build: (cd broca && cargo build --locked ` +
      `-p broca-module-serve --bins).`,
  );
}

/**
 * Write a rig's broca.jsonc where broca reads it, <config home>/cortexkit/broca/broca.jsonc.
 *
 * Broca encrypts new sessions by default with a key it reads from the credential vault
 * (`opaque:broca-deployment:1`) and never generates, and until that read succeeds it refuses
 * every new session with `key_unavailable`. A rig with no vault passes PLAIN_SESSION_STORAGE,
 * as broca's own real-daemon rigs do; a rig with a vault can seed the key instead.
 */
export function writeBrocaConfig(configHome: string, config: Record<string, unknown>): void {
  const directory = join(configHome, "cortexkit", "broca");
  mkdirSync(directory, { recursive: true });
  writeFileSync(join(directory, "broca.jsonc"), JSON.stringify(config));
}

export const PLAIN_SESSION_STORAGE = { session_storage: { encryption: "off" } } as const;

/** Resolve the active Broca contract after the coordinated clean cut. */
export function brocaContract(): BrocaContract {
  const moduleSource = process.env.BROCA_MODULE_BIN ?? siblingDefault(DEFAULT_BROCA_MODULE, "ck-broca");
  const sessionSource = process.env.BROCA_SESSION_BIN ?? siblingDefault(DEFAULT_BROCA_SESSION, "broca-session");
  assertBrocaReleasePair({ "ck-broca": moduleSource, "broca-session": sessionSource });
  return {
    moduleId: "broca",
    cargoPackage: "broca-module-serve",
    moduleBinaryName: "ck-broca",
    sessionBinaryName: "broca-session",
    moduleBin: pin(moduleSource, "ck-broca"),
    sessionBin: pin(sessionSource, "broca-session"),
    providerBaseUrlEnv: "BROCA_PROVIDER_BASE_URL",
    toolModuleEnv: "BROCA_TOOL_MODULE",
    transformModuleEnv: "BROCA_TRANSFORM_MODULE",
    idleTtlEnv: "BROCA_IDLE_TTL_MS",
    stateRootEnv: "BROCA_STATE_ROOT",
    observeVerb: "subscribe",
  };
}

/** The ck-synapse path, selected by SYNAPSE_BIN when set and then pinned. */
export function synapseBin(): string {
  return pin(process.env.SYNAPSE_BIN ?? siblingDefault(DEFAULT_SYNAPSE, "ck-synapse"), "ck-synapse");
}

/** The llama worker path, selected by SYNAPSE_LLAMA_WORKER_BIN when set and then pinned. */
export function synapseLlamaWorkerBin(): string {
  return pin(process.env.SYNAPSE_LLAMA_WORKER_BIN ?? siblingDefault(DEFAULT_SYNAPSE_WORKER_LLAMA, "ck-synapse-worker-llama"), "ck-synapse-worker-llama");
}

/** Whether a resolved binary exists (for describe.if skip-gating). */
export function binExists(path: string): boolean {
  return existsSync(path);
}
