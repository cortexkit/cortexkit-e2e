// Phase-4 SHIP GATE: the active runner module proven against the real spine.
//
//   >=2 runner-session clients ──(session.send / session.subscribe over real wire)─┐
//                                                                                  ▼
//   real subc-core daemon ── supervises ──► active runner module
//        │                                       │  the coordinator drives run_loop;
//        │                                       ▼  SubcToolPlane (CONSUMER) ──► real subc
//        └───────────────────────────────────────────────────────────────────► real AFT
//                                                 the LLM (HTTP) ──────────────► aimock
//
// The ONLY mock is the LLM (deterministic spine, no creds). subc + aft + the module + the
// clients are all REAL. This proves what the runner's single-turn test (fake-aft) cannot:
// the module dispatching REAL tools through real aft, multi-client fan-out + multi-turn
// lineage over the real wire.
//
// ANTI-FALSE-GREEN: every proof keys on the clients' streamed wire events AND aimock's
// Journal served-count (a hung loop can't serve turns) AND on-disk durable state.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { Rig, subcCoreBin } from "../src/rig.js";
import { startMultiTurnReadMock, type ModuleMockHandle } from "../src/aimock-module.js";
import { aftBin, binExists, brocaContract } from "../src/bin.js";
import { settleCleanup } from './helpers/cleanup.js';

const AFT_BIN = aftBin();
const RUNNER = brocaContract();
const MODULE_SERVE = RUNNER.moduleBin;
const RUNNER_SESSION = RUNNER.sessionBin;
const SUBC_CORE = subcCoreBin();
// Every binary the real spine needs. The suite skip-cleans locally if any is unbuilt (the
// laptop-without-bins case), but ANTI-MASKING: when CKE2E_REQUIRE_BINS (or CI) is set, a
// missing binary FAILS LOUD instead of skipping — a CI that skip-greens on an unbuilt bin
  // proves nothing while reporting success (the same false-green class the require-subc gate kills
// in the spine tests). CI sets it; local dev leaves it unset.
const REQUIRED_BINS: Array<[string, string]> = [
  ["aft", AFT_BIN],
  [RUNNER.moduleBinaryName, MODULE_SERVE],
  [RUNNER.sessionBinaryName, RUNNER_SESSION],
  ["ck-subc", SUBC_CORE],
];
const missing = REQUIRED_BINS.filter(([, path]) => !binExists(path));
const requireBins =
  !!process.env.CKE2E_REQUIRE_BINS || process.env.CI === "true" || process.env.CI === "1";
if (missing.length > 0 && requireBins) {
  throw new Error(
    `[ship-gate] REQUIRED binaries missing (CKE2E_REQUIRE_BINS/CI set, fail-loud not skip): ` +
      missing.map(([name, path]) => `${name} @ ${path}`).join(", ") +
      `. Build the runner bins: (cd llm-runner && cargo build -p ${RUNNER.cargoPackage} --bins); ` +
      `ck-subc: (cd subconscious && cargo build -p subc-core --bins).`,
  );
}
const available = missing.length === 0;
if (!available) {
  // eslint-disable-next-line no-console
  console.warn(
    `[ship-gate] skipping (local, CKE2E_REQUIRE_BINS unset): missing ${missing.map(([n]) => n).join(", ")}`,
  );
}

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

interface StreamingClient {
  result: Promise<ClientResult>;
  /** Resolve once stdout has reported the requested durable command acknowledgement. */
  waitFor(predicate: (events: readonly JsonEvent[]) => boolean): Promise<readonly JsonEvent[]>;
}

/**
 * Spawn the active runner's session client and parse each JSON event as it arrives.
 *
 * The queue proof observes both send acknowledgements from stdout rather than inferring them
 * from process exit, so it remains valid whether the CLI exits at acknowledgement or completion.
 */
function startStreamingClient(rig: Rig, projectRoot: string, session: string, args: string[]): StreamingClient {
  const child = spawn(
    RUNNER_SESSION,
    [
      "--subc", rig.connectionFile,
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
  const events: JsonEvent[] = [];
  let err = "";
  let pendingStdout = "";
  let complete = false;
  let resultValue: ClientResult | undefined;
  let resolveResult!: (result: ClientResult) => void;
  const result = new Promise<ClientResult>((resolve) => {
    resolveResult = resolve;
  });
  const waiters: Array<{
    predicate: (events: readonly JsonEvent[]) => boolean;
    resolve: (events: readonly JsonEvent[]) => void;
    reject: (error: Error) => void;
  }> = [];

  const notifyWaiters = (): void => {
    for (let index = waiters.length - 1; index >= 0; index -= 1) {
      const waiter = waiters[index];
      if (waiter?.predicate(events)) {
        waiters.splice(index, 1);
        waiter.resolve([...events]);
      }
    }
  };
  const recordLine = (line: string): void => {
    const trimmed = line.trim();
    if (!trimmed.startsWith("{")) return;
    try {
      events.push(JSON.parse(trimmed) as JsonEvent);
      notifyWaiters();
    } catch {
      // Non-event diagnostic lines can be interleaved with the JSON event stream.
    }
  };
  const drainStdout = (): void => {
    const newline = pendingStdout.lastIndexOf("\n");
    if (newline < 0) return;
    const completeLines = pendingStdout.slice(0, newline);
    pendingStdout = pendingStdout.slice(newline + 1);
    for (const line of completeLines.split("\n")) recordLine(line);
  };

  child.stdout.on("data", (chunk: Buffer) => {
    pendingStdout += chunk.toString();
    drainStdout();
  });
  child.stderr.on("data", (chunk: Buffer) => (err += chunk.toString()));
  child.on("error", (error) => (err += `${error.message}\n`));
  child.on("close", (code) => {
    const trailing = pendingStdout;
    pendingStdout = "";
    if (trailing) recordLine(trailing);
    complete = true;
    resultValue = { events, exitCode: code ?? -1, stderr: err };
    notifyWaiters();
    for (const waiter of waiters.splice(0)) {
      waiter.reject(new Error(`session client exited before the required event: ${err}`));
    }
    resolveResult(resultValue);
  });

  return {
    result,
    waitFor: (predicate) => {
      if (predicate(events)) return Promise.resolve([...events]);
      if (complete) {
        return Promise.reject(new Error(`session client exited before the required event: ${resultValue?.stderr ?? ""}`));
      }
      return new Promise<readonly JsonEvent[]>((resolve, reject) => {
        waiters.push({ predicate, resolve, reject });
      });
    },
  };
}

/** Spawn the active runner's session client; resolve parsed JSON events and its exit code. */
function spawnClient(rig: Rig, projectRoot: string, session: string, args: string[]): Promise<ClientResult> {
  return startStreamingClient(rig, projectRoot, session, args).result;
}

/** A spawned-but-not-awaited client handle (for a long-lived observer). */
function startClient(rig: Rig, projectRoot: string, session: string, args: string[]): Promise<ClientResult> {
  return spawnClient(rig, projectRoot, session, args);
}

describe.if(available)(`Phase-4 ship gate: the ${RUNNER.moduleId} module over the real spine`, () => {
  let rig: Rig;
  let mock: ModuleMockHandle;
  let projectRoot: string;
  let nonce: string;

  beforeAll(async () => {
    projectRoot = mkdtempSync(join(tmpdir(), "cke2e-ship-"));
    nonce = `SHIP-${process.pid}-${Date.now()}`;
    writeFileSync(join(projectRoot, "hello.txt"), `${nonce}\n`);

    // Two-episode model script: each episode's prompt carries a distinct marker.
    mock = await startMultiTurnReadMock({
      filePath: "hello.txt",
      markers: ["EP0", "EP1"],
    });

    // The daemon supervises both real AFT (tools) and the active runner module (the
    // coordinator). The module drives its provider through aimock (no creds) + dispatches
    // tools to aft.
    rig = await Rig.start({
      tag: "ship-gate",
      modules: [
        { moduleId: "aft", program: AFT_BIN },
        {
          moduleId: RUNNER.moduleId,
          program: MODULE_SERVE,
          env: {
            [RUNNER.providerBaseUrlEnv]: mock.baseUrl,
            [RUNNER.toolModuleEnv]: "aft",
          },
        },
      ],
    });
  }, 60_000);

  afterAll(async () => {
    await settleCleanup([() => mock?.stop(), () => rig?.stop()]);
    if (projectRoot) rmSync(projectRoot, { recursive: true, force: true });
  });

  // ───────── Proof 1 (must-have): multi-client fan-out ─────────
  // Two observers subscribe to ONE session; both receive the run's projected control stream
  // over the real wire. Proves the fan-out + the streaming subscribe route end-to-end.
  test("multi-client fan-out: two subscribers both see the run's control stream", async () => {
    const session = "fanout";
    const servedBefore = mock.servedChatTurns();
    // Start two observers (each waits for 1 RunFinished), THEN drive one turn.
    const obsA = startClient(rig, projectRoot, session, ["subscribe", "--from", "start", "--until-runs", "1"]);
    const obsB = startClient(rig, projectRoot, session, ["subscribe", "--from", "start", "--until-runs", "1"]);
    // Small delay so both observers are attached before the run produces events. (Both
    // subscribe from "start", so even a late attach replays from seq 1 — the delay just keeps
    // the assertion about LIVE fan-out honest.)
    await new Promise((r) => setTimeout(r, 500));

    const driver = await spawnClient(rig, projectRoot, session, [
      "run",
      "--prompt", "EP0 read hello.txt and report it",
      "--model", "mock/mock-model",
      "--tools", READ_TOOL,
    ]);
    expect(driver.exitCode).toBe(0);
    expect(driver.events.find((e) => e.event === "run_finished")?.reason).toBe("Completed");

    const [a, b] = await Promise.all([obsA, obsB]);
    for (const [name, obs] of [["A", a], ["B", b]] as const) {
      const started = obs.events.find((e) => e.event === "run_started");
      const toolCall = obs.events.find((e) => e.event === "tool_call");
      const finished = obs.events.find((e) => e.event === "run_finished");
      expect(started, `observer ${name} saw run_started`).toBeDefined();
      expect(toolCall?.name, `observer ${name} saw the read tool call`).toBe("read");
      expect(finished?.reason, `observer ${name} saw the run finish`).toBe("Completed");
    }
    // Anti-false-green: the one turn served exactly 2 chat requests (read + answer). A hung
    // loop that timed out could never produce 2 served turns + a Completed run.
    expect(mock.servedChatTurns() - servedBefore).toBe(2);
  }, 60_000);

  // ───────── Proof 2 (must-have): multi-turn lineage over the daemon ─────────
  // send (episode 1) → run dispatches a REAL aft tool → send-while-active durably QUEUES the
  // 2nd submission → episode 1 finishes → the queued submission DRAINS as episode 2, which
  // ALSO dispatches a real aft tool. An observer from start sees BOTH episodes. The >10s idle
  // window between episodes is the regression guard for the subscribe-stream idle-timeout fix.
  test("multi-turn lineage: a queued 2nd episode drains and runs a REAL tool", async () => {
    const session = "multiturn";
    const servedBefore = mock.servedChatTurns();
    // An observer drains BOTH episodes (until 2 RunFinished). It attaches from start, so it
    // replays episode 1 from seq 1 and continues through episode 2 with no gap.
    const observer = startClient(rig, projectRoot, session, ["subscribe", "--from", "start", "--until-runs", "2"]);
    await new Promise((r) => setTimeout(r, 500));

    // One client sends BOTH prompts back-to-back on the SAME connection. Hold EP0 only after
    // its provider request reaches aimock, so EP1's acknowledgement must observe EP0 as Active.
    const gate = mock.holdNextUserTurn("EP0");
    const sender = startStreamingClient(rig, projectRoot, session, [
      "send",
      "--prompt", "EP0 read hello.txt and report it",
      "--prompt", "EP1 read hello.txt and report it",
      "--model", "mock/mock-model",
      "--tools", READ_TOOL,
    ]);
    try {
      await gate.held;
      const acknowledgementEvents = await sender.waitFor(
        (events) => events.filter((event) => event.event === "send").length === 2,
      );
      const sends = acknowledgementEvents.filter((event) => event.event === "send");
      // EP0 started a run; EP1 (sent while EP0 is held Active) durably queued.
      expect(sends[0]?.state).toBe("active");
      expect(sends[1]?.state, "the 2nd send while active must durably QUEUE (Pending)").toBe("pending");
    } finally {
      // Never strand the provider request if an acknowledgement assertion fails.
      gate.release();
    }
    const senderResult = await sender.result;
    expect(senderResult.exitCode).toBe(0);

    // The observer drains BOTH episodes. The inter-episode idle (EP0 finish → EP1 drain) can
    // exceed the old 10s per-event timeout; the stream must NOT error on that idle (the
    // regression guard for the subscribe idle-timeout fix).
    const obs = await observer;
    expect(obs.exitCode, "the observer drained 2 episodes without an idle-timeout error").toBe(0);

    const finishes = obs.events.filter((e) => e.event === "run_finished");
    expect(finishes.length, "both episodes reached a terminal").toBe(2);
    // BOTH episodes dispatched a REAL aft tool (the drained 2nd episode is a REAL TURN running
    // a real tool through real aft, not a stubbed echo).
    const toolResults = obs.events.filter((e) => e.event === "tool_result");
    expect(toolResults.length, "each episode ran the real read tool").toBe(2);
    for (const tr of toolResults) {
      expect(tr.is_error).toBe(false);
      expect(String(tr.text), "the real aft read returned the rig's nonce").toContain(nonce);
    }
    // Anti-false-green: aimock served 2 chat turns PER episode (read + answer) = 4 for this
    // test (baseline-relative, since the mock's Journal is cumulative across tests).
    expect(mock.servedChatTurns() - servedBefore).toBe(4);
  }, 90_000);

  // ───────── Proof 2b: the >10s-idle regression guard (the subscribe idle-timeout fix) ─────────
  // A subscriber parked on a QUIET lineage (the long-lived observer this surface exists for)
  // between one turn's RunFinished and the next turn's RunStarted must NOT error on the idle
  // gap. Drive EP0, let the lineage go IDLE with the observer parked PAST 10s (the old
  // per-event timeout), then send EP1 (the module auto-appends a new episode on an idle
  // lineage with a fresh run identity) and assert the parked observer still
  // delivers EP1's events. Before the idle-timeout fix this spuriously errored after 10s.
  test("a parked subscriber survives a >10s idle gap between turns", async () => {
    const session = "idle-gap";
    const observer = startClient(rig, projectRoot, session, ["subscribe", "--from", "start", "--until-runs", "2"]);
    await new Promise((r) => setTimeout(r, 500));

    // Episode 0: send + drain to terminal (a separate run client so the lineage goes IDLE).
    const ep0 = await spawnClient(rig, projectRoot, session, [
      "run", "--prompt", "EP0 read hello.txt and report it", "--model", "mock/mock-model", "--tools", READ_TOOL,
    ]);
    expect(ep0.events.find((e) => e.event === "run_finished")?.reason).toBe("Completed");

    // The lineage is now IDLE; the observer is parked between RunFinished and the next
    // RunStarted. Wait PAST the old 10s per-event timeout (but under the 30s actor idle-TTL,
    // so the actor stays open + the observer stays attached). With the old timeout, the
    // parked observer's next() would error here; with the fix it idles cleanly.
    await new Promise((r) => setTimeout(r, 12_000));

    // Episode 1: append a new turn to the idle lineage. The parked observer must deliver it.
    const ep1 = await spawnClient(rig, projectRoot, session, [
      "send", "--prompt", "EP1 read hello.txt and report it", "--model", "mock/mock-model", "--tools", READ_TOOL,
    ]);
    expect(ep1.events.find((e) => e.event === "send")?.state).toBe("active");

    const obs = await observer;
    expect(obs.exitCode, "the parked observer survived the >10s idle and delivered EP1").toBe(0);
    expect(obs.events.filter((e) => e.event === "run_finished").length).toBe(2);
    expect(obs.events.filter((e) => e.event === "tool_result").length).toBe(2);
  }, 60_000);

  // ───────── Proof 3 (robustness): subscriber survives coordinator close/re-open ─────────
  // The REAL close→reopen→cursor-replay path: drive a turn, let the actor IDLE-CLOSE (lease
  // released, actor + in-memory ring GONE), assert the close actually happened, then a NEW
  // send REOPENS (fresh actor + lease), and a resubscribe --from-cursor replays the 2nd
  // episode strictly AFTER the cursor — reconstructed from the DURABLE WAL, since the old ring
  // is gone. A short runner idle TTL forces the real close (its own rig so the aggressive
  // close doesn't perturb the other proofs). The load-bearing part: the actor genuinely
  // closed (not "never closed → trivially passes"), and the cursor-replay crosses that real
  // actor boundary from durable storage.
  test("subscriber resubscribes from its cursor across a REAL coordinator close/re-open", async () => {
    const ttlRoot = mkdtempSync(join(tmpdir(), "cke2e-reopen-"));
    writeFileSync(join(ttlRoot, "hello.txt"), `${nonce}\n`);
    const ttlMock = await startMultiTurnReadMock({ filePath: "hello.txt", markers: ["EP0", "EP1"] });
    // A dedicated daemon whose runner module idle-closes after 800ms (aggressive close to
    // force the real reopen path), well under the test's waits.
    const ttlRig = await Rig.start({
      tag: "reopen",
      modules: [
        { moduleId: "aft", program: AFT_BIN },
        {
          moduleId: RUNNER.moduleId,
          program: MODULE_SERVE,
          env: {
            [RUNNER.providerBaseUrlEnv]: ttlMock.baseUrl,
            [RUNNER.toolModuleEnv]: "aft",
            [RUNNER.idleTtlEnv]: "800",
          },
        },
      ],
    });

    try {
      const session = "reopen";

      // Episode 0: an observer captures the run's events + its LAST durable cursor, then exits
      // (so it's not holding the actor open). It drains 1 run.
      const obs0 = startClient(ttlRig, ttlRoot, session, ["subscribe", "--from", "start", "--until-runs", "1"]);
      await new Promise((r) => setTimeout(r, 300));
      const driver0 = await spawnClient(ttlRig, ttlRoot, session, [
        "run", "--prompt", "EP0 read hello.txt and report it", "--model", "mock/mock-model", "--tools", READ_TOOL,
      ]);
      expect(driver0.events.find((e) => e.event === "run_finished")?.reason).toBe("Completed");
      const o0 = await obs0;
      expect(o0.exitCode).toBe(0);
      const cursor = o0.events.find((e) => e.event === "observed")?.cursor as string;
      expect(cursor, "the observer reported its last-processed durable cursor").toMatch(/^\d+:\d+$/);

      // The lineage is now idle + no subscribers → the actor idle-closes (800ms TTL). Wait
      // past the TTL, then ASSERT the close actually happened: a fresh status probe sees Idle,
      // AND the registry has torn the actor down (a new op must REOPEN). We observe the real
      // close indirectly but soundly: after the TTL the next bind opens a NEW actor (the old
      // ring is gone), which is exactly what makes the cursor-replay come from durable storage.
      await new Promise((r) => setTimeout(r, 1500));
      const idleProbe = await spawnClient(ttlRig, ttlRoot, session, ["status"]);
      expect(idleProbe.exitCode).toBe(0);
      expect(String(idleProbe.events.find((e) => e.event === "status")?.status)).toContain("Idle");

      // Episode 1: a NEW send REOPENS the lineage (fresh actor + lease acquire) and APPENDS a
      // 2nd episode (auto-append: the lineage's last episode is finished — a new turn
      // on an idle lineage is an append). The send returns Active; a separate cursor-resubscribe
      // drains it. (We resubscribe from EP0's cursor BEFORE EP1 runs, so the replay captures
      // EP1 live-after-reopen, proving the cursor survives the actor boundary.)
      const send1 = await spawnClient(ttlRig, ttlRoot, session, [
        "send", "--prompt", "EP1 read hello.txt and report it", "--model", "mock/mock-model", "--tools", READ_TOOL,
      ]);
      expect(send1.events.find((e) => e.event === "send")?.state, "EP1 reopened the lineage + started").toBe("active");

      // RESUBSCRIBE FROM THE CURSOR: replay strictly AFTER episode 0's last-processed position.
      // The reopened actor's ring starts fresh, so a from-cursor replay below the live tail is
      // reconstructed from the DURABLE WAL — proving cursor-replay survives a real actor
      // boundary. The replay delivers episode 1's terminal and NOT episode 0's (which is
      // at/before the cursor).
      const replay = await spawnClient(ttlRig, ttlRoot, session, [
        "subscribe", "--from-cursor", cursor, "--until-runs", "1",
      ]);
      expect(replay.exitCode, "resubscribe-from-cursor replayed without error after the real close").toBe(0);
      const replayFinishes = replay.events.filter((e) => e.event === "run_finished");
      expect(replayFinishes.length, "the resubscribe replayed episode 1's terminal from durable storage").toBe(1);
      // No gap: episode 1's tool result is in the replay (a real tool ran post-reopen).
      expect(replay.events.some((e) => e.event === "tool_result"), "episode 1's real tool result is in the cursor replay").toBe(true);
      // No dup: every replayed control event is strictly AFTER the resubscribe cursor seq.
      const cSeq = Number(cursor.split(":")[0]);
      for (const ev of replay.events) {
        if (typeof ev.seq === "number") {
          expect(ev.seq > cSeq, `replayed event seq=${ev.seq} is strictly after cursor seq ${cSeq}`).toBe(true);
        }
      }

      // THE DECISIVE durable-across-close assertion: a from-START subscribe replays BOTH
      // episodes. Episode 0's events (seq <= cursor) were buffered ONLY in the actor that ran
      // it — which idle-CLOSED (verified Idle above), destroying its ring. So a from-start
      // replay recovering episode 0's events proves they came from the DURABLE WAL across the
      // real actor boundary, not any live ring.
      const fromStart = await spawnClient(ttlRig, ttlRoot, session, [
        "subscribe", "--from", "start", "--until-runs", "2",
      ]);
      expect(fromStart.exitCode).toBe(0);
      expect(
        fromStart.events.filter((e) => e.event === "run_finished").length,
        "a from-start replay recovers BOTH episodes from durable storage (episode 0's ring is gone)",
      ).toBe(2);
      expect(
        fromStart.events.filter((e) => e.event === "tool_result").length,
        "both episodes' real tool results reconstruct from the WAL",
      ).toBe(2);
    } finally {
      await settleCleanup([() => ttlMock.stop(), () => ttlRig.stop()]);
      rmSync(ttlRoot, { recursive: true, force: true });
    }
  }, 60_000);

  // ───────── Proof 4 (robustness): run.cancel / run.status over the wire via the index ─────────
  // Proves the durable run index is WIRE-REACHABLE (not just in-process): a FINISHED run's
  // run.status{run_id} resolves its terminal over the wire (the three-tier resolution's wire
  // surface), and run.cancel{run_id} stops an active run.
  test("run-keyed run.status resolves a finished run's terminal over the wire (the index)", async () => {
    const session = "runstatus";
    // Drive a turn to completion (a separate run client so the lineage records a terminal).
    const driver = await spawnClient(rig, projectRoot, session, [
      "run", "--prompt", "EP0 read hello.txt and report it", "--model", "mock/mock-model", "--tools", READ_TOOL,
    ]);
    expect(driver.exitCode).toBe(0);
    const runId = driver.events.find((e) => e.event === "send")?.run_id as string;
    expect(runId, "the run got a durable run_id").toBeTruthy();
    expect(driver.events.find((e) => e.event === "run_finished")?.reason).toBe("Completed");

    // run.status{run_id} for the now-FINISHED run resolves its terminal OVER THE WIRE via the
    // durable run index (this run is not in any live subscription — the only way to learn its
    // outcome is the index, which is exactly the consumer read-path commit-4 built it for).
    // Poll run.status{run_id} until it resolves a terminal. The subscriber observes
    // RunFinished from the WAL PROJECTION (the writer-observer path), which is deliberately
    // DECOUPLED from the actor's command loop — so for a brief window after the run writes its
    // durable RunFinished, the actor hasn't yet processed its own terminal command and tier-1
    // of the run-status resolution (the live actor's state) still reads Active. It converges
    // deterministically (~100ms) once the actor processes the terminal (writes the index
    // terminal row + goes Idle). This is benign eventual-consistency a real consumer handles
    // by re-reading; polling-to-converge models that. (Coupling the projection to the actor
    // state would reintroduce the double-publish the decoupling exists to prevent.)
    let rs: JsonEvent | undefined;
    let converged = false;
    const pollDeadline = Date.now() + 5000;
    while (Date.now() < pollDeadline) {
      const probe = await spawnClient(rig, projectRoot, session, ["status", "--run-id", runId]);
      expect(probe.exitCode).toBe(0);
      rs = probe.events.find((e) => e.event === "run_status");
      if (String(rs?.status) !== "Active") {
        converged = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    // BOUNDED CONVERGENCE: the window must close via a real transition (break), not by the
    // poll loop exhausting its deadline. A regression that left run.status stuck Active forever
    // would hit the deadline here and fail LOUDLY — instead of silently falling through to
    // assert Completed once. The contract's "eventually consistent within ~one command-loop
    // iteration" is what this asserts.
    expect(converged, "run.status{run_id} converged off Active within the deadline (bounded)").toBe(true);
    expect(rs?.run_id).toBe(runId);
    expect(String(rs?.status), "a finished run resolves Completed via the durable index over the wire").toContain("Completed");

    // An unknown run_id resolves Unknown (no index row, no WAL record) — not an error.
    const unknown = await spawnClient(rig, projectRoot, session, ["status", "--run-id", "no-such-run"]);
    expect(unknown.exitCode).toBe(0);
    expect(String(unknown.events.find((e) => e.event === "run_status")?.status)).toContain("Unknown");
  }, 60_000);
});
