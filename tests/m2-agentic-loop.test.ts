// Milestone 2: the AGENTIC LOOP through the real spine.
//
// Boots the real subc-core daemon supervising ck-broca + real aft, with an
// in-process aimock LLM driving a multi-turn tool-calling loop:
//
//   aimock (LLM) -> ck-broca (run_loop) -> daemon tool routes -> real aft
//
// Unlike M1 (which drives the #294 CONTRACT with subc-client directly), this
// proves the real LOOP: Broca discovers the tool manifest from subc's
// catalog, the model picks `read`, the loop dispatches it through real AFT, feeds
// the result back, and the model produces a final answer carrying the rig's
// nonce — the full model->AFT->model round-trip.
//
// Assertions key on broca-session's structured --json-events AND cross-check the
// per-turn step count against aimock's Journal served-count, so a hung loop that
// merely times out can never read as completed (anti-false-green).

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { SubcClient } from "@cortexkit/subc-client";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { Rig, RIG_STOP_TIMEOUT_MS } from "../src/rig.js";
import { RIG_SCOPE_OWNER_ID } from "../src/rig-scope-owner.js";
import { startReadToolMock, type AimockHandle } from "../src/aimock-server.js";
import { aftBin, brocaContract, fusiformBin, PLAIN_SESSION_STORAGE, writeBrocaConfig } from "../src/bin.js";
import { settleCleanup } from './helpers/cleanup.js';
import { ensureFusiformStore, FUSIFORM_VAULT_BINS, rigVaultModule, seedFusiformStore, waitForCatalog, WARM_STORE_HOOK_TIMEOUT_MS } from './helpers/fusiform-store.js';
import { sendWhenListed } from '../src/send-when-listed.js';
import { requiredBinsAvailable } from './helpers/required-bins.js';

const AFT_BIN = aftBin();
const RUNNER = brocaContract();
// Broca resolves its model catalog through fusiform before the loop starts, and a run
// whose catalog fetch fails cannot complete -- so fusiform is a hard
// dependency of this suite, not an optional participant. It is listed here so a missing
// binary fails by name in CI instead of surfacing as `unknown_module 'fusiform'` from
// inside broca, which reads as a broca defect. Broca also refuses every new message until
// fusiform has confirmed its model list, and fusiform needs its credential vault for that.
const FUSIFORM_BIN = fusiformBin();
const available = requiredBinsAvailable(
  "m2",
  [["aft", AFT_BIN], [RUNNER.moduleBinaryName, RUNNER.moduleBin],
    [RUNNER.sessionBinaryName, RUNNER.sessionBin], ["ck-fusiform", FUSIFORM_BIN], ...FUSIFORM_VAULT_BINS],
  "Build them: (cd aft && cargo build --bin aft), (cd broca && cargo build --locked -p broca-module-serve --bins) and " +
    "(cd fusiform && cargo build --locked -p fusiform-module --bins) and " +
    "(cd claustrum && cargo build --locked --bins).",
);

interface JsonEvent {
  event: string;
  [k: string]: unknown;
}

interface ComposedPlan {
  composition: {
    providers: Array<{ provider: string; tools: Array<{ name: string }> }>;
  };
}

/** Observe one supervised run from its first durable event through completion. */
function observeRun(rig: Rig, projectRoot: string, session: string): Promise<{ events: JsonEvent[]; exitCode: number; stderr: string }> {
  return new Promise((resolve) => {
    const child = spawn(RUNNER.sessionBin, [
      "--subc", rig.connectionFile, "--project-root", projectRoot,
      "--harness", "runner", "--session", session, "--module-id", RUNNER.moduleId,
      "--bind-timeout-ms", "30000", "--json-events",
      "subscribe", "--from", "start", "--until-runs", "1",
    ], { stdio: ["ignore", "pipe", "pipe"], env: process.env });
    let out = "";
    let err = "";
    child.stdout.on("data", (c: Buffer) => (out += c.toString()));
    child.stderr.on("data", (c: Buffer) => (err += c.toString()));
    child.on("error", (error) => (err += `${error.message}\n`));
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
  let client: SubcClient;
  let projectRoot: string;
  let nonce: string;
  let plan: ComposedPlan;
  let result: { events: JsonEvent[]; exitCode: number; stderr: string };

  beforeAll(async () => {
    // Rig writes <project_root>/hello.txt with a unique nonce; aimock asks the
    // model to read the RELATIVE "hello.txt", AFT resolves it against the root.
    projectRoot = mkdtempSync(join(tmpdir(), "cke2e-m2-"));
    nonce = `M2-LOOP-${process.pid}-${Date.now()}`;
    writeFileSync(join(projectRoot, "hello.txt"), `${nonce}\n`);

    mock = await startReadToolMock({ filePath: "hello.txt" });

    await ensureFusiformStore(FUSIFORM_BIN);
    rig = await Rig.start({
      tag: "m2",
      // The vault here is only fusiform's: broca isn't enrolled in it and stores sessions unencrypted.
      beforeStart: ({ configHome, dataHome }) => {
        writeBrocaConfig(configHome, PLAIN_SESSION_STORAGE);
        seedFusiformStore(FUSIFORM_BIN, dataHome);
      },
      modules: [
        { moduleId: "aft", program: AFT_BIN },
        rigVaultModule(),
        // Supervised because broca asks subc for it by module id; without it the daemon
        // answers unknown_module and the loop never reaches its first turn.
        { moduleId: "fusiform", program: FUSIFORM_BIN },
        {
          moduleId: RUNNER.moduleId,
          program: RUNNER.moduleBin,
          env: {
            [RUNNER.providerBaseUrlEnv]: mock.baseUrl,
            [RUNNER.toolModuleEnv]: "aft",
          },
        },
      ],
      scopeOwner: {
        workdir: projectRoot, targets: [RUNNER.moduleId, "aft"],
        // Broca fetches and calls AFT tools as its supervised module principal.
        additionalCarriers: [{ principal: { kind: "reserved", module_id: RUNNER.moduleId }, targets: ["aft"] }],
      },
    });

    await waitForCatalog(rig);

    const itemsFile = join(rig.dir, "tool-items.json");
    writeFileSync(itemsFile, JSON.stringify({
      tool_items: [{ provider: "aft", preset: "worker", params: {} }],
      system_text_items: [], step_transform_items: [],
    }));
    const scope = rig.scope;
    const owner = scope.owner.kind === "reserved" ? scope.owner.module_id : JSON.stringify(scope.owner);
    // Compose against AFT's live scoped catalog, not a hand-written tool manifest.
    // The private bind proof travels only on stdin, never in a process listing.
    const composer = Bun.spawn([
      RUNNER.sessionBin, "--subc", rig.connectionFile, "--project-root", projectRoot,
      "--harness", "runner", "--session", "compose", "--bind-timeout-ms", "30000",
      "compose-plan", "--items", itemsFile, "--scope", `${owner}/${scope.ref}/${scope.scopeEpoch}`,
    ], { stdin: "pipe", stdout: "pipe", stderr: "pipe", env: process.env });
    composer.stdin.write(`${Buffer.from(scope.bindProof!, "base64url").toString("hex")}\n`);
    composer.stdin.end();
    const [stdout, stderr, exitCode] = await Promise.all([
      new Response(composer.stdout).text(), new Response(composer.stderr).text(), composer.exited,
    ]);
    if (exitCode !== 0) throw new Error(`compose-plan exited ${exitCode}: ${stderr}`);
    plan = JSON.parse(stdout) as ComposedPlan;

    client = await SubcClient.connect({ connectionFile: rig.connectionFile });
    const session = "agentic-loop";
    // Only the scope owner may send a scoped session; direct clients only observe it.
    const sendId = randomUUID();
    const caller = client;
    const reply = await sendWhenListed(() => caller.call<{ result?: { state: string } }>(RIG_SCOPE_OWNER_ID, "session.send", {
      send_id: sendId, prompt: "Read the file hello.txt and report its contents.",
      model: { provider: "mock", model: "mock-model" }, plan,
    }, { identity: { project_root: projectRoot, harness: "runner", session }, timeoutMs: 30_000 }));
    if (reply.result?.state !== "active") throw new Error(`session.send refused: ${JSON.stringify(reply)}`);
    result = await observeRun(rig, projectRoot, session);
  }, WARM_STORE_HOOK_TIMEOUT_MS);

  afterAll(async () => {
    await settleCleanup([() => client?.close(), () => mock?.stop(), () => rig?.stop()]);
    if (projectRoot) rmSync(projectRoot, { recursive: true, force: true });
  }, RIG_STOP_TIMEOUT_MS);

  test("supervised module ran the loop to completion (observer exit 0, run_finished Completed)", () => {
    if (result.exitCode !== 0) {
      // Surface streamed loop errors and observer diagnostics together.
      const errs = result.events.filter((e) => e.event === "error" || e.event === "loop_error");
      throw new Error(`Broca observer exited ${result.exitCode}. errors=${JSON.stringify(errs)}\nstderr:\n${result.stderr}`);
    }
    const finished = result.events.find((e) => e.event === "run_finished");
    expect(finished?.reason).toBe("Completed");
    // Subscribe reports each finished step separately, not a count on run_finished.
    expect(result.events.filter((e) => e.event === "step_finished")).toHaveLength(2);
  });

  test("tools were discovered live from subc's catalog (the real manifest)", () => {
    // Subscribe has no tools event; compose-plan fetches AFT's live scoped catalog.
    const names = plan.composition.providers.find((provider) => provider.provider === "aft")?.tools.map((tool) => tool.name) ?? [];
    // Floating-release gate: the aft tool surface grows (8 → 21+); assert the
    // core tools were discovered rather than pinning the exact count.
    // `status` is not required: AFT stopped listing it (aft 617ea713a1, Nov 2026).
    expect(names.length).toBeGreaterThanOrEqual(7);
    for (const name of ["edit", "grep", "inspect", "outline", "read", "search", "write"]) {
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
    // Subscribe carries the final reply as assistant_message content, not final_text.
    const finalMessage = result.events.filter((e) => e.event === "assistant_message").at(-1);
    const message = finalMessage?.message as { content: Array<{ type: string; text?: string }> } | undefined;
    const text = message?.content
      .filter((block) => block.type === "text" || block.type === "text_with_state")
      .map((block) => block.text ?? "").join("") ?? "";
    expect(text).toContain(nonce);
  });

  test("per-turn markers match aimock's served-count (anti-false-green)", () => {
    const stepFinishes = result.events.filter((e) => e.event === "step_finished");
    // The loop ran 2 steps; aimock served exactly 2 chat turns. A hung loop that
    // timed out could never produce 2 served turns + a Completed run.
    expect(stepFinishes.length).toBe(2);
    expect(mock.servedChatTurns()).toBe(2);
  });
});
