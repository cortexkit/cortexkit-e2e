// TRANSFORM SPINE: the active runner and magic-context proven against the real wire.
//
//   runner session client ──(session.send / subscribe)──► real subc-core daemon
//                                                    │ supervises
//                                     ┌──────────────┴──────────────┐
//                                     ▼                             ▼
//                        active runner module             magic-context MODULE
//                        (runner transform module =        (the prompt-reduction
//                         magic-context: every run's       transform; per-session
//                         prompt round-trips through ──►   route, CkMessage wire)
//                         the transform before render)
//                                     │
//                                     ▼ the LLM (HTTP) ► aimock (the only mock)
//
// This is the cross-module gate the component CIs cannot prove: the CK-message
// wire contract (request envelope, [m0,m1]++tail response, verbatim render)
// exercised module-to-module over real sockets. The deep per-arm proofs
// (first-fold, mint guard, kill→recover) live in the component repos and the
// local full-stack gate; this spine proves the shipped binaries interoperate.
//
// SIBLING REQUIREMENT: this suite needs the ck-mc binary from the
// magic-context sibling repository. CI checks that sibling out and builds it
// before the suite runs, so a missing binary there means the build failed and
// must fail loudly through the shared CKE2E_REQUIRE_BINS gate. Locally, where
// not every sibling is built, it skips with a warning naming the command.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";

import { Rig, subcCoreBin } from "../src/rig.js";
import { startMultiTurnReadMock, type ModuleMockHandle } from "../src/aimock-module.js";
import { aftBin, brocaContract, pinnedTestBinary } from "../src/bin.js";
import { requiredBinsAvailable } from './helpers/required-bins.js';
import { settleCleanup } from './helpers/cleanup.js';
import { stripSupervisedIdentity } from "../src/supervised-identity.js";

// Run through the harness's snapshot so the module runs as `ckdev-mc`, not under the
// production `ck-mc` name (src/bin.ts devExecutableName).
const MC_MODULE = pinnedTestBinary(
  process.env.MC_MODULE_BIN ?? join(homedir(), "Work/Projects/CortexKit/magic-context/target/release/ck-mc"),
  "ck-mc",
);
// The magic-context checkout: a `magic-context` directory next to this repository's root, which
// is where both a local CortexKit workspace and CI's sibling checkouts put it. MC_CHECKOUT overrides.
const MC_CHECKOUT = process.env.MC_CHECKOUT ?? join(import.meta.dir, "..", "..", "magic-context");

/**
 * Provisions magic-context's context.db in the rig's data home with magic-context's own
 * CLI, as its operators do. ck-mc refuses to start without one (it no longer creates the
 * store on first use), and the schema belongs to magic-context, so the harness does not
 * build the file itself. Mirrors provision_context_store in magic-context's
 * crates/mc-module/tests/real_daemon.rs.
 */
function provisionMagicContextStore(paths: { configHome: string; dataHome: string; home: string }): void {
  const env = stripSupervisedIdentity({ ...process.env });
  // Each of these points the CLI away from the rig's data home. `bun test` sets NODE_ENV=test
  // for this process, and the CLI answers NODE_ENV=test by storing in a temporary directory.
  delete env.MAGIC_CONTEXT_TEST_DATA_DIR;
  delete env.MAGIC_CONTEXT_STORAGE_DIR;
  delete env.NODE_ENV;
  const result = spawnSync("bun", ["run", "packages/cli/src/index.ts", "doctor", "store", "init"], {
    cwd: MC_CHECKOUT,
    env: { ...env, HOME: paths.home, XDG_CONFIG_HOME: paths.configHome, XDG_DATA_HOME: paths.dataHome },
    encoding: "utf8",
    timeout: 60_000,
  });
  const store = join(paths.dataHome, "cortexkit", "magic-context", "context.db");
  if (result.status !== 0 || !existsSync(store)) {
    throw new Error(
      `magic-context doctor store init did not provision ${store} (checkout ${MC_CHECKOUT}, exit ${result.status}): ${result.stdout}${result.stderr}${result.error ?? ""}`,
    );
  }
}
const RUNNER = brocaContract();
const MODULE_SERVE = RUNNER.moduleBin;
const RUNNER_SESSION = RUNNER.sessionBin;
const SUBC_CORE = subcCoreBin();
// The runner warm-binds its TOOL module before admitting any run, so the rig
// needs a tool provider even though this suite's focus is the transform; use
// the real aft like the ship gate (same READ_TOOL flow).
const AFT_BIN = aftBin();

const REQUIRED_BINS: Array<[string, string]> = [
  ["ck-mc", MC_MODULE],
  ["aft", AFT_BIN],
  [RUNNER.moduleBinaryName, MODULE_SERVE],
  [RUNNER.sessionBinaryName, RUNNER_SESSION],
  ["ck-subc", SUBC_CORE],
];
const available = requiredBinsAvailable(
  "transform-spine",
  REQUIRED_BINS,
  "Build ck-mc: (cd magic-context && cargo build --release -p mc-module --bin ck-mc).",
);


interface JsonEvent {
  event: string;
  [k: string]: unknown;
}

interface ClientResult {
  events: JsonEvent[];
  exitCode: number;
  stderr: string;
}

const READ_TOOL = JSON.stringify([
  {
    name: "read",
    description: "Read a file.",
    input_schema: { type: "object", properties: { filePath: { type: "string" } } },
  },
]);

function spawnClient(
  connectionFile: string,
  projectRoot: string,
  session: string,
  args: string[],
): Promise<ClientResult> {
  return new Promise((resolve) => {
    const child = spawn(
      RUNNER_SESSION,
      [
        "--subc", connectionFile,
        "--project-root", projectRoot,
        "--session", session,
        "--harness", "runner",
        "--module-id", RUNNER.moduleId,
        "--json-events",
        "--bind-timeout-ms", "30000",
        ...args,
      ],
      { stdio: ["ignore", "pipe", "pipe"] },
    );
    let out = "";
    let err = "";
    child.stdout.on("data", (c: Buffer) => (out += c.toString()));
    child.stderr.on("data", (c: Buffer) => (err += c.toString()));
    child.on("close", (code) => {
      const events: JsonEvent[] = [];
      for (const line of out.split("\n")) {
        const t = line.trim();
        if (!t.startsWith("{")) continue;
        try {
          events.push(JSON.parse(t) as JsonEvent);
        } catch {
          // ignore non-JSON lines
        }
      }
      resolve({ events, exitCode: code ?? -1, stderr: err });
    });
  });
}

describe.if(available)(`transform spine: ${RUNNER.moduleId} + magic-context over real subc`, () => {
  let rig: Rig;
  let mock: ModuleMockHandle;
  let projectRoot: string;

  beforeAll(async () => {
    projectRoot = mkdtempSync(join(tmpdir(), "cke2e-transform-"));
    writeFileSync(join(projectRoot, "hello.txt"), "transform-spine-content\n");
    mock = await startMultiTurnReadMock({
      filePath: "hello.txt",
      markers: ["TSPINE-EP0", "TSPINE-EP1"],
    });
    rig = await Rig.start({
      tag: "transform-spine",
      preserveOnFailure: true,
      beforeStart: provisionMagicContextStore,
      modules: [
        { moduleId: "aft", program: AFT_BIN },
        { moduleId: "magic-context", program: MC_MODULE },
        {
          moduleId: RUNNER.moduleId,
          program: MODULE_SERVE,
          env: {
            [RUNNER.providerBaseUrlEnv]: mock.baseUrl,
            [RUNNER.toolModuleEnv]: "aft",
            // Route every run's prompt through the real mc-module transform.
            // The module's boot guard fails loud if magic-context never
            // registers, so this rig can never silently run transform-less.
            [RUNNER.transformModuleEnv]: "magic-context",
          },
        },
      ],
    });
  }, 60_000);

  afterAll(async () => {
    await settleCleanup([() => mock?.stop(), () => rig?.stop()]);
    if (projectRoot) rmSync(projectRoot, { recursive: true, force: true });
  });

  test("two turns complete through the live transform; MC engaged + defer-stable", async () => {
    const session = "tspine";
    const servedBefore = mock.servedChatTurns();

    // Turn 1: the transform sits between prompt-finalization and render, so a
    // Completed run proves request → [m0,m1]++tail → verbatim render end to
    // end (a wire mismatch on either side fails the turn as
    // transform_unavailable or a parse error — never a silent bypass).
    const turn1 = await spawnClient(rig.connectionFile, projectRoot, session, [
      "run",
      "--prompt", "TSPINE-EP0 read hello.txt and report it",
      "--model", "mock/mock-model",
      "--tools", READ_TOOL,
    ]);
    const turn1Finished = turn1.events.find((event) => event.event === "run_finished");
    if (turn1.exitCode !== 0 || turn1Finished?.reason !== "Completed") {
      throw new Error(
        `transform turn 1 failed: exit=${turn1.exitCode} events=${JSON.stringify(turn1.events)} stderr=${turn1.stderr} daemon=${rig.daemonStderr}`,
      );
    }

    // Turn 2, same lineage: auto-appends; the transform sees the grown tail as
    // a defer pass and replays its frozen prefix verbatim. The `run` client's
    // from-start subscribe replays episode 1's terminal first and may exit on
    // it while episode 2 is still executing, so the client's own events are
    // not the completion signal here — the mock's served count is (each turn
    // is exactly 2 chat requests: tool call + answer), polled level-triggered.
    const turn2 = await spawnClient(rig.connectionFile, projectRoot, session, [
      "run",
      "--prompt", "TSPINE-EP1 read hello.txt and report it",
      "--model", "mock/mock-model",
      "--tools", READ_TOOL,
    ]);
    if (turn2.exitCode !== 0) {
      throw new Error(
        `transform turn 2 failed: exit=${turn2.exitCode} events=${JSON.stringify(turn2.events)} stderr=${turn2.stderr} daemon=${rig.daemonStderr}`,
      );
    }
    const deadline = Date.now() + 60_000;
    while (mock.servedChatTurns() - servedBefore < 4 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 250));
    }
    // Anti-false-green: both turns' tool loops actually hit the mock. A
    // transform wedge that timed the runs out could never serve all 4.
    expect(mock.servedChatTurns() - servedBefore).toBe(4);

    // And the durable terminal for episode 2 lands: a fresh observer draining
    // from the start sees BOTH runs finish Completed.
    const observer = await spawnClient(rig.connectionFile, projectRoot, session, [
      "subscribe", "--from", "start", "--until-runs", "2",
    ]);
    const finishes = observer.events.filter((e) => e.event === "run_finished");
    expect(finishes.length).toBe(2);
    for (const f of finishes) expect(f.reason).toBe("Completed");

    // MC ENGAGEMENT + DEFER STABILITY from durable state: the rig isolates
    // XDG_DATA_HOME, so mc-module's store lives inside the rig dir. A row for
    // this session proves the transform genuinely ran; version pinned at 1
    // (the bootstrap epoch) with reconcile_pending=false across both turns is
    // the honest no-oscillation sequence.
    const mcStore = join(rig.dir, "data", "cortexkit", "magic-context", "store.db");
    expect(existsSync(mcStore)).toBe(true);
    const { Database } = await import("bun:sqlite");
    const db = new Database(mcStore, { readonly: true });
    try {
      const row = db
        .query(
          "SELECT json_extract(core_state,'$.version') AS v, " +
            "json_extract(core_state,'$.reconcile_pending') AS r " +
            "FROM mc_cache_state WHERE session_id = ?",
        )
        .get(session) as { v: number; r: number } | null;
      expect(row).not.toBeNull();
      expect(row!.v).toBe(1);
      expect(row!.r).toBe(0);
    } finally {
      db.close();
    }
  }, 120_000);
});
