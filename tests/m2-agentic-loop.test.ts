// Milestone 2: the AGENTIC LOOP through the real spine.
//
// Boots the real subc-core daemon + real aft module + an in-process aimock LLM,
// then spawns the active real runner consumer binary with --json-events and
// drives a multi-turn tool-calling loop:
//
//   aimock (LLM) -> runner (run_loop) -> SubcToolPlane -> real subc -> real aft
//
// Unlike M1 (which drives the #294 CONTRACT with subc-client directly), this
// proves the real LOOP: the binary discovers the 8-tool manifest from subc's
// catalog, the model picks `read`, the loop dispatches it through real AFT, feeds
// the result back, and the model produces a final answer carrying the rig's
// nonce — the full model->AFT->model round-trip.
//
// Assertions key on the binary's structured --json-events AND cross-check the
// per-turn step count against aimock's Journal served-count, so a hung loop that
// merely times out can never read as completed (anti-false-green).

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";

import { Rig, RIG_STOP_TIMEOUT_MS } from "../src/rig.js";
import { startReadToolMock, type AimockHandle } from "../src/aimock-server.js";
import { aftBin, brocaContract, fusiformBin } from "../src/bin.js";
import { settleCleanup } from './helpers/cleanup.js';
import { requiredBinsAvailable } from './helpers/required-bins.js';

const AFT_BIN = aftBin();
const RUNNER = brocaContract();
const RUNNER_BIN = RUNNER.runBin;
// Broca resolves its model catalog through fusiform before the loop starts, and a run
// whose catalog fetch fails exits 1 rather than degrading -- so fusiform is a hard
// dependency of this suite, not an optional participant. It is listed here so a missing
// binary fails by name in CI instead of surfacing as `unknown_module 'fusiform'` from
// inside broca, which reads as a broca defect.
const FUSIFORM_BIN = fusiformBin();
const available = requiredBinsAvailable(
  "m2",
  [["aft", AFT_BIN], [RUNNER.runBinaryName, RUNNER_BIN], ["ck-fusiform", FUSIFORM_BIN]],
  "Build them: (cd aft && cargo build --bin aft), (cd broca && cargo build -p broca-run --bins) and " +
    "(cd fusiform && cargo build --locked -p fusiform-module --bins).",
);

interface JsonEvent {
  event: string;
  [k: string]: unknown;
}

/** Run the active runner consumer to completion, returning parsed JSON events and its exit code. */
function runRunner(args: string[], stdin: string): Promise<{ events: JsonEvent[]; exitCode: number; stderr: string }> {
  return new Promise((resolve) => {
    const child = spawn(RUNNER_BIN, args, { stdio: ["pipe", "pipe", "pipe"] });
    child.stdin.end(stdin);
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
          // non-JSON line; ignore (human markers can be interleaved if any)
        }
      }
      resolve({ events, exitCode: code ?? -1, stderr: err });
    });
  });
}

describe.if(available)("M2: agentic loop through real subc + real AFT", () => {
  let rig: Rig;
  let mock: AimockHandle;
  let projectRoot: string;
  let nonce: string;
  let result: { events: JsonEvent[]; exitCode: number; stderr: string };

  beforeAll(async () => {
    // Rig writes <project_root>/hello.txt with a unique nonce; aimock asks the
    // model to read the RELATIVE "hello.txt", AFT resolves it against the root.
    projectRoot = mkdtempSync(join(tmpdir(), "cke2e-m2-"));
    nonce = `M2-LOOP-${process.pid}-${Date.now()}`;
    writeFileSync(join(projectRoot, "hello.txt"), `${nonce}\n`);

    rig = await Rig.start({
      tag: "m2",
      modules: [
        { moduleId: "aft", program: AFT_BIN },
        // Supervised because broca asks subc for it by module id; without it the daemon
        // answers unknown_module and the loop never reaches its first turn.
        { moduleId: "fusiform", program: FUSIFORM_BIN },
      ],
      // Since subc-protocol 0.34, AFT runs file tools only on a route opened under a scope,
      // which supplies the project folder. The rig's scope owner syncs one with this test's
      // folder as its workdir and AFT as a target.
      scopeOwner: { workdir: projectRoot, targets: ["aft"] },
    });
    mock = await startReadToolMock({ filePath: "hello.txt" });

    const scope = rig.scope;
    const owner = scope.owner.kind === "reserved" ? scope.owner.module_id : JSON.stringify(scope.owner);
    // broca-run reads the scope's bind proof only from stdin, as 64 hex characters, so it
    // never appears in a process listing.
    const proofHex = Buffer.from(scope.bindProof!, "base64url").toString("hex");
    result = await runRunner([
      "--scope", `${owner}/${scope.ref}/${scope.scopeEpoch}`,
      // AFT refuses a tool call on a scoped route unless it names its catalog preset;
      // broca-run requires one with --scope. "worker" is the preset for an agentic loop.
      "--preset", "worker",
      "--subc", rig.connectionFile,
      "--base-url", mock.baseUrl,
      "--model", "mock-model",
      "--module-id", "aft",
      "--harness", "runner",
      "--project-root", projectRoot,
      "--prompt", "Read the file hello.txt and report its contents.",
      "--bind-timeout-ms", "30000",
      "--json-events",
    ], `${proofHex}\n`);
  }, 60_000);

  afterAll(async () => {
    await settleCleanup([() => mock?.stop(), () => rig?.stop()]);
    if (projectRoot) rmSync(projectRoot, { recursive: true, force: true });
  }, RIG_STOP_TIMEOUT_MS);

  test("binary ran the loop to completion (exit 0, run_finished Completed)", () => {
    if (result.exitCode !== 0) {
      // Surface the loop's own error lines for diagnosis.
      const errs = result.events.filter((e) => e.event === "error" || e.event === "loop_error");
      throw new Error(`Broca runner exited ${result.exitCode}. errors=${JSON.stringify(errs)}\nstderr:\n${result.stderr}`);
    }
    const finished = result.events.find((e) => e.event === "run_finished");
    expect(finished?.reason).toBe("Completed");
    expect(finished?.steps).toBe(2);
  });

  test("tools were discovered live from subc's catalog (the real manifest)", () => {
    const tools = result.events.find((e) => e.event === "tools");
    // Floating-release gate: the aft tool surface grows (8 → 21+); assert the
    // core tools were discovered rather than pinning the exact count.
    const names = (tools?.names as string[]) ?? [];
    expect(names.length).toBeGreaterThanOrEqual(8);
    for (const name of ["edit", "grep", "inspect", "outline", "read", "search", "status", "write"]) {
      expect(names, `core tool '${name}' discovered`).toContain(name);
    }
  });

  test("model called read; AFT returned the nonce THROUGH the real route", () => {
    const call = result.events.find((e) => e.event === "tool_call");
    expect(call?.name).toBe("read");
    const toolResult = result.events.find((e) => e.event === "tool_result");
    expect(toolResult?.is_error).toBe(false);
    // The tool result content came from real AFT reading the rig's file.
    expect(String(toolResult?.text)).toContain(nonce);
  });

  test("full round-trip: the nonce reached the model's final answer", () => {
    const finalText = result.events.find((e) => e.event === "final_text");
    expect(String(finalText?.text)).toContain(nonce);
  });

  test("per-turn markers match aimock's served-count (anti-false-green)", () => {
    const stepFinishes = result.events.filter((e) => e.event === "step_finished");
    // The loop ran 2 steps; aimock served exactly 2 chat turns. A hung loop that
    // timed out could never produce 2 served turns + a Completed run.
    expect(stepFinishes.length).toBe(2);
    expect(mock.servedChatTurns()).toBe(2);
  });
});
