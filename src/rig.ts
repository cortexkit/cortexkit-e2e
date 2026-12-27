// Daemon rig: boot the real ck-subc daemon supervising the configured modules in an
// isolated per-rig XDG home and HOME. Each module is spawned and supervised BY the
// daemon from subc.jsonc: the daemon appends `--subc <connection-file>` and injects
// SUBC_MODULE_ID, exactly as production does.
//
// Binary paths are resolved by ./bin.ts (a *_BIN variable, else the placed or
// sibling build that CKE2E_BIN_SOURCE selects). A missing daemon or module binary
// fails Rig.start loudly, never a silent skip.

import { type ChildProcess, spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { type RouteScope, type ScopeCarrier, SubcClient } from "@cortexkit/subc-client";

import { subcCoreBin } from "./bin.js";
import { planRigKill, proveRigProcesses } from "./kill-guard.js";
import { confirmProcess, nativeStartTime, readNativeProcessTable as readProcessTable } from "./process-table.js";
import { prepareRigScope, RIG_SCOPE_OWNER_ID } from "./rig-scope-owner.js";

export { subcCoreBin } from "./bin.js";
export { KillRefused } from "./kill-guard.js";

const SUBCONSCIOUS = join(homedir(), "Work/Projects/CortexKit/subconscious");


/** Process groups led by the daemon's direct children, other than the daemon's own group. */
function moduleProcessGroups(daemonPid: number, daemonGroup: number): number[] {
  const groups = new Set<number>();
  for (const row of readProcessTable()) {
    if (row.ppid === daemonPid && row.pgid !== daemonGroup) groups.add(row.pgid);
  }
  return [...groups];
}

/**
 * Rig directories are `<tmpdir>/cke2e-<owner pid>-<tag>`. The reaper only ever looks at
 * directories of exactly this shape, so it cannot wander into anything else under tmpdir.
 */
const RIG_DIR_PREFIX = "cke2e-";
const RIG_DIR_PATTERN = /^cke2e-\d+-.+$/;
const OWNER_FILE = "owner.json";

/** A process identified by pid AND start time, because pids are reused. */
export interface ProcessIdentity {
  pid: number;
  /** `ps -o lstart=` output, compared as an exact string. */
  startTime: string;
}

/** A process proven to be a rig's before its daemon was asked to shut down. */
interface ProvenProcess extends ProcessIdentity {
  pgid: number;
  args: string;
  /** The command line of the process that leads its group (its module), for leak reports. */
  groupLeaderArgs: string;
}

/**
 * Who started a rig and which daemon it launched, written to `<rigDir>/owner.json`.
 * The daemon runs detached in its own process group and never exits on its own, so if the
 * test process that owns a rig dies before `stop()`, the daemon and its modules keep
 * running forever. This record is what lets a later `Rig.start` tell such an orphaned rig
 * apart from a live rig of another concurrent test process.
 */
export interface RigOwnerRecord {
  version: 1;
  owner: ProcessIdentity;
  daemon?: ProcessIdentity & { processGroup: number };
}

function pidExists(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ESRCH") return false;
    if (code === "EPERM") return true;
    throw error;
  }
}

/**
 * The start time of a running process, or undefined when no live process has this pid.
 * A zombie counts as not running: it has exited and only waits for its parent to reap it,
 * and `kill(pid, 0)` would otherwise report it as present with its old start time intact.
 * A `ps` failure for a pid that does exist throws: reading it as "no process" would call a
 * live owner dead and kill its rig.
 */
export function processStartTime(pid: number): string | undefined {
  if (!Number.isInteger(pid) || pid <= 0 || !pidExists(pid)) return undefined;
  // LC_ALL=C keeps the lstart text identical between the process that records it and the
  // one that compares it, whatever locale each happened to inherit.
  const result = spawnSync("ps", ["-o", "stat=,lstart=", "-p", String(pid)], {
    encoding: "utf8",
    env: { ...process.env, LC_ALL: "C" },
  });
  // Only execution denial enables the native fallback. A running ps that fails
  // is not grounds to trust a different answer about a potentially live owner.
  if (result.error && ["EPERM", "EACCES"].includes((result.error as NodeJS.ErrnoException).code ?? "")) {
    const start = nativeStartTime(pid);
    if (start !== undefined) return start;
    // A zombie has no start-time identity; nativeStartTime distinguishes it
    // from failures, which throw rather than calling a live owner dead.
    return undefined;
  }
  const line = result.stdout?.trim() ?? "";
  if (result.status !== 0 || line === "") {
    // ps exits non-zero with no output when the process vanished between the two checks.
    if (!pidExists(pid)) return undefined;
    throw new Error(`ps failed while reading the start time of pid ${pid}: ${result.stderr}`);
  }
  const match = /^(\S+)\s+(.+)$/.exec(line);
  if (!match) throw new Error(`unparseable ps output for pid ${pid}: ${JSON.stringify(line)}`);
  if (match[1]!.startsWith("Z")) return undefined;
  return match[2]!.trim().replace(/\s+/g, " ");
}

/** A recorded process is alive only if its pid exists AND it started when the record says. */
export function processIsAlive(identity: ProcessIdentity): boolean {
  const startTime = processStartTime(identity.pid);
  return startTime !== undefined && startTime === identity.startTime;
}

function currentIdentity(pid: number): ProcessIdentity {
  const startTime = processStartTime(pid);
  if (startTime === undefined) throw new Error(`cannot read the start time of live pid ${pid}`);
  return { pid, startTime };
}

function parseOwnerRecord(text: string): RigOwnerRecord {
  const value = JSON.parse(text) as Partial<RigOwnerRecord>;
  const isIdentity = (candidate: unknown): candidate is ProcessIdentity =>
    typeof candidate === "object" &&
    candidate !== null &&
    Number.isInteger((candidate as ProcessIdentity).pid) &&
    typeof (candidate as ProcessIdentity).startTime === "string";
  if (value.version !== 1 || !isIdentity(value.owner)) throw new Error("missing or malformed owner identity");
  if (value.daemon !== undefined && (!isIdentity(value.daemon) || !Number.isInteger(value.daemon.processGroup))) {
    throw new Error("malformed daemon identity");
  }
  return value as RigOwnerRecord;
}

function processGroupAlive(processGroupId: number): boolean {
  return pidExists(-processGroupId);
}

/** A rig directory and the spellings of it a process may have been handed. */
function rigDirSpellings(dir: string): string[] {
  // tmpdir() may be a symlink (macOS /var -> /private/var); a module could have been handed
  // either spelling, so look for both.
  const spellings = new Set([dir]);
  try {
    spellings.add(realpathSync(dir));
  } catch {
    // The directory existed a moment ago; if it vanished, the literal path still applies.
  }
  return [...spellings];
}

export interface RigKillOptions {
  /** Directories the rig created; their paths in a command line tie a process to the rig. */
  dirs: string[];
  /** Processes recorded as the rig's, each checked by start time before it counts. */
  roots: ProcessIdentity[];
  /** Most processes the kill may take. */
  maxProcesses?: number;
}

export type RigKillOutcome =
  | { status: "killed"; groups: number[]; pids: number[] }
  | { status: "nothing" }
  /** A signal was refused with EPERM, as a worker sandbox refuses signals to other commands' processes. */
  | { status: "not-permitted"; group: number };

function planFor(options: RigKillOptions, liveRoots: number[]) {
  const dirs = options.dirs.flatMap(rigDirSpellings);
  return planRigKill({
    rows: readProcessTable(),
    roots: liveRoots,
    rigDirs: dirs,
    ownPid: process.pid,
    ownPpid: process.ppid,
    ownUid: process.getuid?.() ?? -1,
    confirm: confirmProcess,
    maxProcesses: options.maxProcesses,
  });
}

/** Send a signal to a group, reporting EPERM to the caller instead of throwing. */
function trySignalGroup(group: number, signal: NodeJS.Signals): "sent" | "gone" | "not-permitted" {
  try {
    process.kill(-group, signal);
    return "sent";
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ESRCH") return "gone";
    if (code === "EPERM") return "not-permitted";
    throw error;
  }
}

/**
 * Kill the processes of one rig, and only those. The kill is planned by planRigKill
 * (kill-guard.ts), which proves every process in every group to be killed is the rig's and
 * refuses, killing nothing, otherwise. The groups are first frozen with SIGSTOP so nothing
 * in them can fork or restart a module, then the table is read again and the plan re-proved
 * before SIGKILL, so a process that appeared between the two reads is checked too.
 */
export async function killRigProcesses(options: RigKillOptions, timeoutMs = 5_000): Promise<RigKillOutcome> {
  const liveRoots = () => options.roots.filter(processIsAlive).map((root) => root.pid);
  const first = planFor(options, liveRoots());
  if (first.groups.length === 0) return { status: "nothing" };
  for (const group of first.groups) {
    if (trySignalGroup(group, "SIGSTOP") === "not-permitted") return { status: "not-permitted", group };
  }
  let plan: ReturnType<typeof planRigKill>;
  try {
    plan = planFor(options, liveRoots());
  } catch (error) {
    // Refused on the second read: leave the groups as they were found, running.
    for (const group of first.groups) trySignalGroup(group, "SIGCONT");
    throw error;
  }
  for (const group of plan.groups) {
    if (trySignalGroup(group, "SIGKILL") === "not-permitted") return { status: "not-permitted", group };
  }
  // Wait only for the groups the second plan targeted. A group frozen above that the second
  // read no longer lists had already gone by itself.
  const deadline = Date.now() + timeoutMs;
  for (const group of plan.groups) {
    while (processGroupAlive(group)) {
      if (Date.now() >= deadline) throw new Error(`process group ${group} remained alive after SIGKILL`);
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
  }
  return { status: "killed", groups: plan.groups, pids: plan.pids };
}

export interface ReapedRig {
  dir: string;
  pids: number[];
  groups: number[];
}

/**
 * Kill the processes of every rig whose owning test process is dead.
 *
 * Only `cke2e-<pid>-<tag>` directories under `parent` that carry an `owner.json` are
 * considered; a directory without one comes from an older harness and is left alone rather
 * than guessed about. For a rig whose owner is dead it calls killRigProcesses with the
 * recorded daemon as root (counted only if it is still the same process) and the rig
 * directory, so the guard proves every process before any signal. The directory is what
 * catches a module whose daemon already died: modules are started with `--subc <connection
 * file>` and that file lives in the rig directory.
 *
 * Rig directories are never deleted: a retained directory is a deliberate failure specimen.
 * Nothing whose owner is alive is touched. A plan the guard refuses throws; a signal refused
 * with EPERM is logged and the rig left for a later run.
 */
export async function reapOrphanedRigs(parent: string = tmpdir(), timeoutMs = 5_000): Promise<ReapedRig[]> {
  const reaped: ReapedRig[] = [];
  for (const name of readdirSync(parent)) {
    if (!name.startsWith(RIG_DIR_PREFIX) || !RIG_DIR_PATTERN.test(name)) continue;
    const dir = join(parent, name);
    const ownerPath = join(dir, OWNER_FILE);
    if (!existsSync(ownerPath)) continue;
    let record: RigOwnerRecord;
    try {
      record = parseOwnerRecord(readFileSync(ownerPath, "utf8"));
    } catch (error) {
      console.error(`[rig reaper] skipping ${dir}: unreadable ${OWNER_FILE}: ${(error as Error).message}`);
      continue;
    }
    if (processIsAlive(record.owner)) continue;

    // A KillRefused from the guard propagates: a rig whose processes can't be proven its
    // own fails Rig.start loudly rather than being half-reaped.
    const outcome = await killRigProcesses({ dirs: [dir], roots: record.daemon ? [record.daemon] : [] }, timeoutMs);
    if (outcome.status === "nothing") continue;
    if (outcome.status === "not-permitted") {
      // A worker sandbox lets a command signal only processes it started, and this rig was
      // left by an earlier command. Leaving it is the safe result; a later run outside the
      // sandbox reaps it.
      console.error(`[rig reaper] cannot reap ${dir} here: signalling process group ${outcome.group} is not permitted`);
      continue;
    }
    const entry = { dir, pids: outcome.pids, groups: outcome.groups };
    console.error(
      `[rig reaper] reaped orphaned rig ${dir} (owner pid ${record.owner.pid} dead): pids [${entry.pids.join(", ")}] groups [${entry.groups.join(", ")}]`,
    );
    reaped.push(entry);
  }
  return reaped;
}

/** A module to be supervised by the daemon, as one subc.jsonc entry. */
export interface ModuleSpec {
  /** The module_id key (also what it registers under via SUBC_MODULE_ID). */
  moduleId: string;
  /** Absolute path to the module binary the daemon spawns. */
  program: string;
  /** Extra args before the daemon-appended `--subc <file>`. */
  args?: string[];
  /**
   * Env injected into the spawned module process. A function receives the rig's isolated
   * directories so an env value can contain one of their paths. A plain object cannot: the
   * directories are chosen inside start(), after the spec is built, and the daemon config
   * that carries this env is written before beforeStart runs.
   */
  env?: Record<string, string> | ((paths: RigPaths) => Record<string, string>);
  /**
   * Mark the module reserved, as production does for security-boundary modules.
   * The daemon then admits a HELLO claiming this id only from the process it
   * spawned, proven by the launch nonce it injected; any other connection
   * claiming the id is refused with `reserved_module` before registration.
   * Default false, which is the daemon's behaviour for an unreserved id: ANY
   * connection may claim a free id. Set this whenever the module under test is
   * reserved in production, or the test proves registration over a
   * configuration production does not use.
   */
  reserved?: boolean;
  /**
   * Namespaces this module owns, e.g. `["fed:"]`. A HELLO claiming an id under
   * one of these prefixes is admitted only with the owner's launch nonce. Match
   * production exactly: this is what protects a module's re-exported names,
   * which is a wider surface than its own id.
   */
  reservedPrefixes?: string[];
}

/** The rig's isolated directories, as the daemon and every module see them. */
export interface RigPaths {
  configHome: string;
  runtimeDir: string;
  dataHome: string;
  cacheHome: string;
  home: string;
}

export interface RigOptions {
  tag: string;
  modules: ModuleSpec[];
  /** A reserved owner gives direct test clients proof-protected, target-limited access. */
  scopeOwner?: {
    /** Defaults to the rig directory; fixture projects may supply their own folder. */
    workdir?: string;
    targets: string[];
    /** Other scoped-route callers; the direct test client's target list stays unchanged. */
    additionalCarriers?: readonly ScopeCarrier[];
  };
  /** Fixed port, or 0 to let the OS pick (default 0 for test isolation). */
  port?: number;
  /** Keep the isolated rig directory when startup fails so a conformance specimen can capture it. */
  preserveOnFailure?: boolean;
  /**
   * Seed module configuration after the rig creates its isolated XDG tree, but
   * before the daemon starts. The rig wipes this tree on startup, so callers
   * cannot safely seed it before start(). Rejection aborts startup.
   */
  beforeStart?: (paths: {
    configHome: string;
    runtimeDir: string;
    dataHome: string;
    cacheHome: string;
    home: string;
    connectionFile: string;
  }) => void | Promise<void>;
}

interface RigStartupLease {
  release(): void;
}

type LeaseProcess = NodeJS.Process & {
  __cortexkitE2eRigUniverseTail?: Promise<void>;
};

async function acquireRigStartupLease(): Promise<RigStartupLease> {
  const sharedProcess = process as LeaseProcess;
  const previous = sharedProcess.__cortexkitE2eRigUniverseTail ?? Promise.resolve();
  let releaseCurrent!: () => void;
  const current = new Promise<void>((resolve) => {
    releaseCurrent = resolve;
  });
  sharedProcess.__cortexkitE2eRigUniverseTail = previous.then(() => current);
  await previous;
  let released = false;
  return {
    release(): void {
      if (released) return;
      released = true;
      releaseCurrent();
    },
  };
}

export class RigStartError extends Error {
  constructor(
    message: string,
    readonly rig: Rig,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.name = "RigStartError";
  }

  get rigDir(): string {
    return this.rig.dir;
  }

  get daemonStderr(): string {
    return this.rig.daemonStderr;
  }
}

/**
 * How long a test hook that stops a rig must allow. `Rig.stop` gives the daemon up to 35 s
 * for its graceful shutdown, then up to 3 s for module children to finish exiting, then
 * up to 5 s for the kill guard to stop what's left: 43 s in the worst case. Bun's default
 * hook timeout is 5 s, so a slow but healthy shutdown under CI load failed the suite
 * ("a beforeEach/afterEach hook timed out") after every test had passed.
 */
export const RIG_STOP_TIMEOUT_MS = 45_000;

export class Rig {
  private constructor(
    private readonly child: ChildProcess,
    readonly dir: string,
    readonly connectionFile: string,
    /** Isolated XDG_CONFIG_HOME — AFT reads its user CortexKit config from here. */
    readonly configHome: string,
    private readonly stderrRef: { value: string },
    private readonly childErrorRef: { value?: Error },
    private readonly stderrClosed: Promise<void>,
    private readonly processClosed: Promise<void>,
    readonly processGroupId?: number,
    private readonly scopeSelector?: RouteScope,
  ) {}

  private stopPromise?: Promise<void>;

  /** Keep the proof in the test process, not in module args, env, or daemon config. */
  get scope(): RouteScope {
    if (!this.scopeSelector) throw new Error("Rig.start requires scopeOwner to expose a scope");
    return this.scopeSelector;
  }

  /**
   * Path to the user-tier CortexKit AFT config AFT actually reads
   * ($XDG_CONFIG_HOME/cortexkit/aft.jsonc, isolated per rig). Write here to set
   * USER-tier (trusted) config; write <root>/.cortexkit/aft.jsonc for PROJECT-tier.
   */
  get userAftConfigPath(): string {
    return join(this.configHome, "cortexkit", "aft.jsonc");
  }

  /** Complete daemon stderr captured from process start through the current instant. */
  get daemonStderr(): string {
    return this.stderrRef.value;
  }

  async finalDaemonStderr(timeoutMs = 5_000): Promise<string> {
    await Promise.race([
      this.stderrClosed,
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error(`daemon stderr did not reach EOF within ${timeoutMs}ms`)), timeoutMs),
      ),
    ]);
    return this.stderrRef.value;
  }

  /** Exact daemon PID for Linux process-identity and injection probes. */
  get daemonPid(): number {
    const pid = this.child.pid;
    if (pid === undefined) throw new Error("ck-subc has no process ID");
    return pid;
  }

  static async start(opts: RigOptions): Promise<Rig> {
    if (process.platform === "win32") {
      throw new Error("Rig requires POSIX process-group containment and is not supported on Windows");
    }
    const subcCore = subcCoreBin();
    if (!existsSync(subcCore)) {
      throw new Error(
        `ck-subc binary missing: ${subcCore}\n` +
          `Build it: (cd ${SUBCONSCIOUS} && cargo build -p subc-core --bins)`,
      );
    }
    for (const m of opts.modules) {
      if (!existsSync(m.program)) {
        throw new Error(`module '${m.moduleId}' binary missing: ${m.program}`);
      }
    }
    if (opts.scopeOwner && (opts.modules.some((m) => m.moduleId === RIG_SCOPE_OWNER_ID) ||
        opts.scopeOwner.targets.length === 0 || opts.scopeOwner.targets.some((target) => !target.trim()))) {
      throw new Error("scopeOwner requires nonempty targets and an unused reserved owner module id");
    }

    // Before adding a daemon, kill those left behind by test processes that died without
    // stopping their rigs; nothing else ever would.
    await reapOrphanedRigs(tmpdir());

    const dir = join(tmpdir(), `${RIG_DIR_PREFIX}${process.pid}-${opts.tag}`);
    rmSync(dir, { recursive: true, force: true });
    const configHome = join(dir, "config");
    const runtimeDir = join(dir, "runtime");
    const dataHome = join(dir, "data");
    const cacheHome = join(dir, "cache");
    const home = join(dir, "home");
    const configPath = join(configHome, "cortexkit", "subc.jsonc");
    // The installed service always starts with a settings store. Without one it refuses
    // every module's request for its settings (code `config_gate_inactive`), and a module that waits
    // for its settings before it starts serving never becomes ready.
    const configStoreRoot = join(dataHome, "cortexkit", "config-store");
    // Private whatever the umask is: the daemon refuses to publish its connection file below a
    // folder that another user could write to, and Ubuntu's default umask leaves the group's bit.
    for (const path of [join(configHome, "cortexkit"), runtimeDir, dataHome, cacheHome, home, configStoreRoot]) {
      mkdirSync(path, { recursive: true, mode: 0o700 });
    }
    // Record the owner before any process exists, so no daemon is ever unaccounted for.
    const ownerPath = join(dir, OWNER_FILE);
    const ownerRecord: RigOwnerRecord = { version: 1, owner: currentIdentity(process.pid) };
    writeFileSync(ownerPath, JSON.stringify(ownerRecord, null, 2));

    const paths: RigPaths = { configHome, runtimeDir, dataHome, cacheHome, home };
    // "subc-connection.json" is COPIED from the daemon rather than read from it: the rig must know
    // where to wait BEFORE the daemon exists, so there is nothing to ask. Re-derived 2026-09-07
    // against subc-core bootstrap.rs:38 and bin/ck.rs:41, which both declare CONNECTION_FILE_NAME
    // with this exact value. Re-derive it if daemon startup begins failing at waitForConnectionFile:
    // a rename surfaces as "daemon exited before publishing connection file", which reads as a
    // daemon startup fault rather than as this constant having gone stale. The directory is NOT
    // borrowed -- the rig sets XDG_RUNTIME_DIR itself, so only the filename is a copied fact.
    const connectionFile = join(runtimeDir, "subc-connection.json");
    const scopeReadyFile = join(dir, "scope-ready.json");
    let scopeSelector: RouteScope | undefined;
    const moduleSpecs = [...opts.modules];
    if (opts.scopeOwner) {
      const prepared = prepareRigScope(
        opts.scopeOwner.workdir ?? dir, opts.scopeOwner.targets, connectionFile, scopeReadyFile,
        opts.scopeOwner.additionalCarriers,
      );
      scopeSelector = prepared.selector;
      const scopeConfigFile = join(dir, "scope-owner.json");
      writeFileSync(scopeConfigFile, JSON.stringify(prepared.config), { mode: 0o600 });
      moduleSpecs.push({
        moduleId: RIG_SCOPE_OWNER_ID,
        program: process.execPath,
        args: [fileURLToPath(new URL("./rig-scope-owner.ts", import.meta.url)), scopeConfigFile],
        reserved: true,
      });
    }
    const modules: Record<string, unknown> = {};
    for (const m of moduleSpecs) {
      modules[m.moduleId] = {
        program: m.program,
        args: m.args ?? [],
        env: typeof m.env === "function" ? m.env(paths) : (m.env ?? {}),
        enabled: true,
        // Both keys are serde-defaulted daemon-side, so writing them explicitly is
        // not required -- it keeps the generated config the same SHAPE as a
        // production entry, so a diff against one shows only values. The daemon
        // rejects prefixes without reserved=true, and rejects any prefix not
        // ending in ':', so a malformed spec fails at config load rather than
        // silently leaving the module unprotected.
        reserved: m.reserved ?? false,
        reserved_prefixes: m.reservedPrefixes ?? [],
      };
    }
    // Central storage policy: modules that consume a managed store (mc-module,
    // future consumers) receive a sqlite descriptor in HELLO_ACK, resolved under
    // the rig-isolated XDG_DATA_HOME (data_home defaults to the platform data
    // home, which the spawn env below pins inside the rig dir). Harmless for
    // modules that ignore storage.
    writeFileSync(
      configPath,
      JSON.stringify({ version: 1, storage: { backend: "sqlite" }, modules }, null, 2),
    );

    try {
      await opts.beforeStart?.({ configHome, runtimeDir, dataHome, cacheHome, home, connectionFile });
    } catch (error) {
      if (!opts.preserveOnFailure) rmSync(dir, { recursive: true, force: true });
      throw error;
    }
    const startupLease = await acquireRigStartupLease();
    let child: ChildProcess;
    try {
      child = spawn(subcCore, ["--config-store-root", configStoreRoot], {
      env: {
        ...process.env,
        XDG_CONFIG_HOME: configHome,
        XDG_RUNTIME_DIR: runtimeDir,
        // Isolate the data dir too: a supervised module (AFT) opens its storage/
        // index under XDG_DATA_HOME. Without this, every rig shares the user's
        // real ~/.local/share/cortexkit/aft (a large WAL-mode SQLite + index) —
        // which both pollutes real data and contends, making route.bind latency
        // spike past the client's bind timeout under repeated/parallel runs.
        XDG_DATA_HOME: dataHome,
        // Isolate the cache dir too: AFT takes a filesystem build-lock under
        // XDG_CACHE_HOME (~/.cache/aft/.../callgraph) during configure. Parallel
        // test files each boot their own cold AFT, and a shared cache dir serializes
        // them on that lock — pushing the loser's route.bind past the 2s timeout.
        XDG_CACHE_HOME: cacheHome,
        // Isolate HOME too. Modules that read other tools' files resolve them from HOME, not
        // XDG: astrocyte's drain sources read ~/.codex, ~/.gemini and ~/.claude/projects.
        // Inheriting the developer's HOME made the rig's astrocyte scan several GB of real
        // harness logs on every drain (charge arrival took 23-43 s instead of ~2 s, failing
        // a 30 s wait) and ingest the developer's real usage into the test store. A test
        // that needs a seeded home still sets HOME in its module env, which wins.
        HOME: home,
        // rustup and cargo locate their toolchains from HOME by default, so keep them on the
        // real ones: a module that launches a toolchain proxy (AFT's language servers)
        // must still find it after HOME moves.
        RUSTUP_HOME: process.env.RUSTUP_HOME ?? join(homedir(), ".rustup"),
        CARGO_HOME: process.env.CARGO_HOME ?? join(homedir(), ".cargo"),
        SUBC_PORT: String(opts.port ?? 0),
        RUST_LOG: process.env.RUST_LOG ?? "info",
      },
        stdio: ["ignore", "ignore", "pipe"],
        detached: true,
      });
    } catch (error) {
      startupLease.release();
      throw error;
    }
    const stderrRef = { value: "" };
    const childErrorRef: { value?: Error } = {};
    child.once("error", (error) => {
      childErrorRef.value = error;
    });
    child.stderr?.on("data", (c: Buffer) => {
      stderrRef.value += c.toString();
    });
    const stderrClosed = child.stderr
      ? new Promise<void>((resolve) => child.stderr!.once("close", () => resolve()))
      : Promise.resolve();
    const processClosed = new Promise<void>((resolve) => child.once("close", () => resolve()));

    const rig = new Rig(
      child,
      dir,
      connectionFile,
      configHome,
      stderrRef,
      childErrorRef,
      stderrClosed,
      processClosed,
      child.pid,
      scopeSelector,
    );
    try {
      // Inside this try so a failure to record still stops the daemon it just spawned.
      if (child.pid !== undefined) {
        // The daemon can already have exited (an unexecutable binary fails asynchronously);
        // then there is nothing to record and the wait below reports the failure.
        const daemonStart = processStartTime(child.pid);
        if (daemonStart !== undefined) {
          // `detached: true` makes the daemon the leader of its own group, so its pid is its pgid.
          ownerRecord.daemon = { pid: child.pid, startTime: daemonStart, processGroup: child.pid };
          writeFileSync(ownerPath, JSON.stringify(ownerRecord, null, 2));
        }
      }
      await rig.waitForConnectionFile(10_000);
      // A supervised module HELLO-registers ASYNCHRONOUSLY after the daemon spawns
      // it, so the connection file existing does NOT mean the modules are routable
      // yet. Wait until every configured module appears in subc's catalog before
      // returning, so a runner consumer driven right after start() while doing its
      // own catalog.list, which does not retry) can't lose the registration race —
      // a race CI's parallel load makes near-certain. This makes the rig's contract
      // "configured modules are catalog-live when start() resolves".
      await rig.waitForModulesLive(
        moduleSpecs.map((m) => m.moduleId),
        60_000,
      );
      if (scopeSelector) await rig.waitForScopeOwner(scopeReadyFile, 20_000);
    } catch (err) {
      const startupError = err instanceof Error ? err : new Error(String(err));
      let cleanupError: Error | undefined;
      try {
        await rig.stop({ removeFiles: !opts.preserveOnFailure });
      } catch (error) {
        cleanupError = error as Error;
      }
      startupLease.release();
      const message = `${startupError.message}\n--- daemon stderr ---\n${stderrRef.value}`;
      const completeMessage = cleanupError ? `${message}\n--- cleanup error ---\n${cleanupError.message}` : message;
      const cause = cleanupError
        ? new AggregateError([startupError, cleanupError], "rig startup and cleanup both failed")
        : startupError;
      if (opts.preserveOnFailure) {
        throw new RigStartError(`${completeMessage}\nrig preserved at ${rig.dir}`, rig, { cause });
      }
      throw new Error(completeMessage, { cause });
    }
    startupLease.release();
    return rig;
  }

  private async waitForConnectionFile(timeoutMs: number): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (this.childErrorRef.value) throw this.childErrorRef.value;
      if (existsSync(this.connectionFile)) return;
      if (this.child.exitCode !== null) {
        throw new Error(`daemon exited (code ${this.child.exitCode}) before publishing connection file`);
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    throw new Error("daemon never published its connection file within timeout");
  }

  private async waitForScopeOwner(readyFile: string, timeoutMs: number): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (this.childErrorRef.value) throw this.childErrorRef.value;
      if (this.child.exitCode !== null) throw new Error("daemon exited before rig scope sync completed");
      if (existsSync(readyFile)) return;
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
    throw new Error(`rig scope owner did not sync within ${timeoutMs}ms`);
  }

  /**
   * Wait until every configured module has HELLO-registered into subc's catalog.
   * Presence in catalog.list is the registration signal (a supervised module only
   * appears once it sends its HELLO manifest). The route.bind LATENCY of a cold
   * module (e.g. AFT's configure) is a separate concern handled by the per-call
   * bind retry; this only gates on the module being known to subc at all.
   */
  private async waitForModulesLive(moduleIds: string[], timeoutMs: number): Promise<void> {
    const client = await SubcClient.connect({ connectionFile: this.connectionFile });
    try {
      const deadline = Date.now() + timeoutMs;
      const pending = new Map(moduleIds.map((id) => [id, "not listed"]));
      while (Date.now() < deadline) {
        if (this.childErrorRef.value) throw this.childErrorRef.value;
        if (this.child.exitCode !== null) {
          throw new Error(`daemon exited (code ${this.child.exitCode}) while waiting for modules to register`);
        }
        const catalog = await client.catalogList();
        // The daemon lists every installed module, whether or not it runs (since 13 Dec 2026),
        // so a row alone proves nothing; `state` and `ready` say whether it can be called.
        // subc-client's CatalogEntry type doesn't name the two members yet.
        const rows = new Map(
          (catalog as Array<{ module_id: string; state?: string; ready?: boolean }>).map((e) => [e.module_id, e]),
        );
        for (const id of [...pending.keys()]) {
          const row = rows.get(id);
          if (row?.state === "running" && row.ready === true) pending.delete(id);
          else pending.set(id, row ? `state=${row.state} ready=${row.ready}` : "not listed");
        }
        if (pending.size === 0) return;
        await new Promise((r) => setTimeout(r, 100));
      }
      const waiting = [...pending].map(([id, seen]) => `${id} (${seen})`).join(", ");
      throw new Error(`modules not running and ready within ${timeoutMs}ms: [${waiting}]`);
    } finally {
      client.close();
    }
  }

  removeFiles(): void {
    rmSync(this.dir, { recursive: true, force: true });
  }

  async stop(options: { removeFiles?: boolean } = {}): Promise<void> {
    this.stopPromise ??= this.terminateProcessTree();
    await this.stopPromise;
    if (options.removeFiles !== false && existsSync(this.dir)) this.removeFiles();
  }

  private async terminateProcessTree(timeoutMs = 5_000, gracefulMs = 35_000): Promise<void> {
    const pid = this.child.pid;
    // Proved before the shutdown, while every module's children still have their parent; the
    // survivors become the guard's roots afterwards (see recordProvenProcesses).
    let proven: ProvenProcess[] = [];
    if (pid !== undefined && this.processGroupId !== undefined) {
      proven = this.recordProvenProcesses(pid);
      await this.stopDaemonGracefully(gracefulMs);
    }
    const deadline = Date.now() + timeoutMs;
    if (pid === undefined) {
      await this.waitWithinDeadline(this.processClosed, deadline, "ck-subc spawn failure did not close");
      await this.waitWithinDeadline(this.stderrClosed, deadline, "ck-subc spawn failure stderr did not close");
      return;
    }
    // Since subconscious 4bc1d17e every supervised module leads its OWN process group, so
    // killing the daemon's group no longer reaches modules. Most exit on their own when the
    // daemon's connection closes, but a module (or a child it spawned) that ignores that EOF
    // would outlive the rig. So after the daemon's own shutdown, whatever is left is killed
    // through killRigProcesses, which freezes the groups, proves every process in every group
    // is this rig's and only then signals. Its roots are the processes proven before the
    // shutdown that are still running with the same start time.
    if (this.processGroupId !== undefined) {
      // A module's children may still be exiting when the daemon has gone: basal's workers on
      // macOS were listed by the guard's first read and gone by its second, which the guard
      // rightly refuses. So give the proven processes up to 3 s to finish exiting before the
      // guard looks; this only waits, it signals nothing.
      const settleBy = Date.now() + 3_000;
      while (proven.some((process) => process.pid !== pid && processIsAlive(process)) && Date.now() < settleBy) {
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
      // processIsAlive re-reads each recorded pid's start time now; a mismatch or an
      // unreadable start time drops it. Nothing proven after the shutdown joins this set.
      const survivors = proven.filter((process) => processIsAlive(process));
      for (const leak of survivors.filter((process) => process.pid !== pid)) {
        // A module child that outlives the daemon's EOF is a leak in that module. In production
        // on Linux the daemon's control groups (cgroups) clean it up, but nothing does on
        // macOS, so name it for its owner.
        console.warn(
          `cke2e: rig ${this.dir}: pid ${leak.pid} outlived the daemon's shutdown and will be killed; ` +
            `its group ${leak.pgid} is led by: ${leak.groupLeaderArgs || "(gone)"}; argv: ${leak.args}`,
        );
      }
      const roots: ProcessIdentity[] = survivors.map(({ pid, startTime }) => ({ pid, startTime }));
      try {
        await killRigProcesses({ dirs: [this.dir], roots }, Math.max(0, deadline - Date.now()));
      } catch (error) {
        throw new Error(`${(error as Error).message}; rig retained at ${this.dir}`, { cause: error });
      }
    } else {
      this.child.kill("SIGKILL");
    }

    await this.waitWithinDeadline(this.processClosed, deadline, `ck-subc ${pid} did not exit`);
    await this.waitWithinDeadline(this.stderrClosed, deadline, `ck-subc ${pid} stderr did not close`);
  }

  /**
   * Ask the daemon to shut down before anything is killed. On SIGTERM it drains, closes every
   * module connection, gives each module up to 25 s to exit, then signals the module's pid
   * itself. Most modules exit on that close, so the kill guard afterwards finds nothing.
   * This matters for modules the guard can't verify: claustrum makes itself non-dumpable on
   * Linux, so its exe can't be read and the guard (rightly) refuses to signal it.
   * One SIGTERM only: a second skips the daemon's drain straight to SIGKILL. The signal goes
   * through our own ChildProcess handle, so it reaches only the daemon this rig spawned, and
   * an unreaped child's pid can't have been reused. Whatever is still running afterwards is a
   * real leftover, and the kill guard decides it exactly as before.
   */
  /**
   * Which processes the kill guard's own rules (proveRigProcesses) tie to this rig right now,
   * each recorded with a fresh per-pid start time. This runs before the daemon's shutdown
   * because once a module exits, its children are reparented and the guard's child-of-a-proven-
   * parent rule can no longer prove them. It sends no signal. If the proof itself fails, it
   * records nothing, and the guard later decides on the table it reads then.
   */
  private recordProvenProcesses(daemonPid: number): ProvenProcess[] {
    if (this.child.exitCode !== null || this.child.signalCode !== null) return [];
    try {
      const daemonStart = processStartTime(daemonPid);
      if (daemonStart === undefined) return [];
      const rows = readProcessTable();
      const proven = proveRigProcesses({
        rows,
        roots: [daemonPid],
        rigDirs: rigDirSpellings(this.dir),
        ownPid: process.pid,
        ownPpid: process.ppid,
        ownUid: process.getuid?.() ?? -1,
      });
      const byPid = new Map(rows.map((row) => [row.pid, row]));
      const recorded: ProvenProcess[] = [];
      for (const provenPid of proven) {
        const row = byPid.get(provenPid)!;
        const startTime = provenPid === daemonPid ? daemonStart : processStartTime(provenPid);
        if (startTime === undefined) continue;
        recorded.push({ pid: provenPid, startTime, pgid: row.pgid, args: row.args, groupLeaderArgs: byPid.get(row.pgid)?.args ?? "" });
      }
      return recorded;
    } catch {
      return [];
    }
  }

  private async stopDaemonGracefully(timeoutMs: number): Promise<void> {
    if (this.child.exitCode !== null || this.child.signalCode !== null) return;
    this.child.kill("SIGTERM");
    await Promise.race([
      this.processClosed,
      new Promise<void>((resolve) => setTimeout(resolve, timeoutMs).unref()),
    ]);
  }

  /** Every process group torn down with this rig: the daemon's first, then each module's. */
  processGroups(): number[] {
    const pid = this.child.pid;
    if (pid === undefined || this.processGroupId === undefined) return [];
    return [this.processGroupId, ...moduleProcessGroups(pid, this.processGroupId)];
  }

  private async waitWithinDeadline<T>(promise: Promise<T>, deadline: number, message: string): Promise<T> {
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw new Error(`${message}; rig retained at ${this.dir}`);
    return Promise.race([
      promise,
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error(`${message} within 5000ms; rig retained at ${this.dir}`)), remaining),
      ),
    ]);
  }
}
