// Daemon rig: boot the real subc-core daemon supervising one configured module
// (the fake-aft-stub for harness-mechanics tests, or the real `aft` binary for
// the contract tests), in an isolated per-rig XDG home. The module is spawned
// and supervised BY the daemon from subc.jsonc — the daemon appends `--subc
// <connection-file>` and injects SUBC_MODULE_ID, exactly as production does.
//
// Binary paths come from env (SUBC_CORE_BIN / the module's *_BIN), else the
// sibling checkouts' target/debug. Missing binaries fail loud with the build
// command, never a silent skip.

import { type ChildProcess, spawn } from "node:child_process";
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";

import { SubcClient } from "@cortexkit/subc-client";

import { subcCoreBin } from "./bin.js";

export { subcCoreBin } from "./bin.js";

const SUBCONSCIOUS = join(homedir(), "Work/Projects/CortexKit/subconscious");

/** A module to be supervised by the daemon, as one subc.jsonc entry. */
export interface ModuleSpec {
  /** The module_id key (also what it registers under via SUBC_MODULE_ID). */
  moduleId: string;
  /** Absolute path to the module binary the daemon spawns. */
  program: string;
  /** Extra args before the daemon-appended `--subc <file>`. */
  args?: string[];
  /** Env injected into the spawned module process. */
  env?: Record<string, string>;
}

export interface RigOptions {
  tag: string;
  modules: ModuleSpec[];
  /** Fixed port, or 0 to let the OS pick (default 0 for test isolation). */
  port?: number;
  /** Keep the isolated rig directory when startup fails so a conformance specimen can capture it. */
  preserveOnFailure?: boolean;
  /** Put the daemon and supervised modules in a dedicated POSIX process group. */
  isolatedProcessGroup?: boolean;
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
  ) {
    super(message);
    this.name = "RigStartError";
  }

  get rigDir(): string {
    return this.rig.dir;
  }

  get daemonStderr(): string {
    return this.rig.daemonStderr;
  }
}

export class Rig {
  private constructor(
    private readonly child: ChildProcess,
    readonly dir: string,
    readonly connectionFile: string,
    /** Isolated XDG_CONFIG_HOME — AFT reads its user CortexKit config from here. */
    readonly configHome: string,
    private readonly stderrRef: { value: string },
    private readonly stderrClosed: Promise<void>,
    readonly processGroupId?: number,
  ) {}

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
    if (pid === undefined) throw new Error("subc-core has no process ID");
    return pid;
  }

  static async start(opts: RigOptions): Promise<Rig> {
    const subcCore = subcCoreBin();
    if (!existsSync(subcCore)) {
      throw new Error(
        `subc-core binary missing: ${subcCore}\n` +
          `Build it: (cd ${SUBCONSCIOUS} && cargo build -p subc-core --bins)`,
      );
    }
    for (const m of opts.modules) {
      if (!existsSync(m.program)) {
        throw new Error(`module '${m.moduleId}' binary missing: ${m.program}`);
      }
    }

    const dir = join(tmpdir(), `cke2e-${process.pid}-${opts.tag}`);
    rmSync(dir, { recursive: true, force: true });
    const configHome = join(dir, "config");
    const runtimeDir = join(dir, "runtime");
    const dataHome = join(dir, "data");
    const cacheHome = join(dir, "cache");
    const configPath = join(configHome, "cortexkit", "subc.jsonc");
    mkdirSync(join(configHome, "cortexkit"), { recursive: true });
    mkdirSync(runtimeDir, { recursive: true });
    mkdirSync(dataHome, { recursive: true });
    mkdirSync(cacheHome, { recursive: true });

    const modules: Record<string, unknown> = {};
    for (const m of opts.modules) {
      modules[m.moduleId] = {
        program: m.program,
        args: m.args ?? [],
        env: m.env ?? {},
        enabled: true,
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

    const connectionFile = join(runtimeDir, "subc-connection.json");
    const startupLease = await acquireRigStartupLease();
    let child: ChildProcess;
    try {
      child = spawn(subcCore, [], {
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
        SUBC_PORT: String(opts.port ?? 0),
        RUST_LOG: process.env.RUST_LOG ?? "info",
      },
      stdio: ["ignore", "ignore", "pipe"],
        detached: opts.isolatedProcessGroup === true,
      });
    } catch (error) {
      startupLease.release();
      throw error;
    }
    const stderrRef = { value: "" };
    child.stderr?.on("data", (c: Buffer) => {
      stderrRef.value += c.toString();
    });
    const stderrClosed = child.stderr
      ? new Promise<void>((resolve) => child.stderr!.once("close", () => resolve()))
      : Promise.resolve();

    const rig = new Rig(
      child,
      dir,
      connectionFile,
      configHome,
      stderrRef,
      stderrClosed,
      opts.isolatedProcessGroup ? child.pid : undefined,
    );
    try {
      await rig.waitForConnectionFile(10_000);
      // A supervised module HELLO-registers ASYNCHRONOUSLY after the daemon spawns
      // it, so the connection file existing does NOT mean the modules are routable
      // yet. Wait until every configured module appears in subc's catalog before
      // returning, so a runner consumer driven right after start() while doing its
      // own catalog.list, which does not retry) can't lose the registration race —
      // a race CI's parallel load makes near-certain. This makes the rig's contract
      // "configured modules are catalog-live when start() resolves".
      await rig.waitForModulesLive(
        opts.modules.map((m) => m.moduleId),
        20_000,
      );
    } catch (err) {
      const message = `${(err as Error).message}\n--- daemon stderr ---\n${stderrRef.value}`;
      if (opts.preserveOnFailure) {
        rig.stop({ removeFiles: false });
        startupLease.release();
        throw new RigStartError(`${message}\nrig preserved at ${rig.dir}`, rig);
      }
      rig.stop();
      startupLease.release();
      throw new Error(message);
    }
    startupLease.release();
    return rig;
  }

  private async waitForConnectionFile(timeoutMs: number): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (existsSync(this.connectionFile)) return;
      if (this.child.exitCode !== null) {
        throw new Error(`daemon exited (code ${this.child.exitCode}) before publishing connection file`);
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    throw new Error("daemon never published its connection file within timeout");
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
      const pending = new Set(moduleIds);
      while (Date.now() < deadline) {
        if (this.child.exitCode !== null) {
          throw new Error(`daemon exited (code ${this.child.exitCode}) while waiting for modules to register`);
        }
        const catalog = await client.catalogList();
        const present = new Set(catalog.map((e) => e.module_id));
        for (const id of [...pending]) {
          if (present.has(id)) pending.delete(id);
        }
        if (pending.size === 0) return;
        await new Promise((r) => setTimeout(r, 100));
      }
      throw new Error(`modules never registered within ${timeoutMs}ms: [${[...pending].join(", ")}]`);
    } finally {
      client.close();
    }
  }

  removeFiles(): void {
    rmSync(this.dir, { recursive: true, force: true });
  }

  stop(options: { removeFiles?: boolean } = {}): void {
    this.child.kill("SIGKILL");
    if (options.removeFiles !== false) this.removeFiles();
  }
}
