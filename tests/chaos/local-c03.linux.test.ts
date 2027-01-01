import { beforeAll, describe, expect, test } from "bun:test";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";

import { aftBin, binExists, ckBin, brocaContract, fusiformBin, PLAIN_SESSION_STORAGE, subcCoreBin, writeBrocaConfig } from "../../src/bin.js";
import { ChaosAimock } from "../../src/chaos/aimock.js";
import {
  canonicalJson,
  DurableJournal,
  fileSha256,
  sha256,
  writeDurableBytes,
  writeDurableJson,
  type JournalRecord,
  type JsonRecord,
} from "../../src/chaos/durable.js";
import { ChaosEvidence } from "../../src/chaos/evidence.js";
import { stripSupervisedIdentity } from "../../src/supervised-identity.js";
import { InjectionGuard } from "../../src/chaos/injection-guard.js";
import {
  freezeProcessTree,
  isTerminalProcessState,
  killFrozenTree,
  openProcessHandle,
  processIdentityKey,
  readProcessGroupStates,
  readProcessIdentity,
  readProcessState,
  signalHandle,
  signalStoppedHandle,
  snapshotProcessGroup,
  waitForDead,
  waitForDirectChildHandle,
  waitForGone,
  waitForStopped,
  type ProcessDeathProof,
  type ProcessHandle,
  type ProcessIdentity,
} from "../../src/chaos/linux-process.js";
import { localC03EvidenceTemplate, toolTextPattern } from "../../src/chaos/local-c03-template.js";
import { runChaosPreflight } from "../../src/chaos/preflight.js";
import { waitForSupervisorLifecycle } from "../../src/chaos/supervisor.js";
import { ChaosWorkloadDriver } from "../../src/chaos/workload.js";
import { Rig, RigStartError, type RigPaths } from "../../src/rig.js";
import { RIG_SCOPE_OWNER_ID } from "../../src/rig-scope-owner.js";
import { ensureFusiformStore, FUSIFORM_VAULT_BINS, rigVaultModule, seedFusiformStore, waitForCatalog, WARM_STORE_HOOK_TIMEOUT_MS } from "../helpers/fusiform-store.js";

interface SendOutcome {
  state: "active" | "pending" | "finished";
  run_id?: string;
  submission_id?: string;
  // Present when state is "finished": the run's recorded finish reason. Broca documents
  // it as an open string, so it is not narrowed to the values seen today.
  reason?: string;
}

interface RunStatus {
  state: "active" | "completed" | "interrupted" | "unknown";
  run_id?: string;
  reason?: string;
}

interface ObserverResult {
  events: JsonRecord[];
  exitCode: number;
  stdout: string;
  stderr: string;
}

interface ObserverHandle {
  handle: ProcessHandle;
  result: Promise<ObserverResult>;
}

const runner = brocaContract();
// Broca sends nothing until fusiform has confirmed its model list, for which fusiform needs
// its credential vault.
const required = [subcCoreBin(), ckBin(), aftBin(), runner.moduleBin, runner.sessionBin, fusiformBin(), ...FUSIFORM_VAULT_BINS.map(([, path]) => path)];
const enabled = process.platform === "linux" && process.env.CKE2E_CHAOS === "1";
const available = enabled && required.every(binExists);
const budgetMs = 120_000;

function recordProcess(journal: DurableJournal, role: string, identity: ProcessIdentity): JournalRecord {
  return journal.append("ProcessSnapshot", { role, identity }).record;
}

function causalPosition(sourceId: string, record: JournalRecord): JsonRecord {
  return { sourceId, ordinal: record.seq, digest: sha256(canonicalJson(record)) };
}

function recordCausalOrder(
  journal: DurableJournal,
  orderingId: string,
  beforeSourceId: string,
  before: JournalRecord,
  afterSourceId: string,
  after: JournalRecord,
): void {
  journal.append("CausalOrder", {
    orderingId,
    before: causalPosition(beforeSourceId, before),
    after: causalPosition(afterSourceId, after),
  });
}

function recordDeath(journal: DurableJournal, role: string, proof: ProcessDeathProof): void {
  journal.append("ProcessDeath", {
    role,
    identity: proof.identity,
    outcome: proof.outcome,
    procState: proof.procState,
  });
}

interface SessionTarget {
  connectionFile: string;
  projectRoot: string;
  session: string;
}

interface SessionRead {
  // The exact stdout bytes, kept as evidence.
  bytes: Buffer;
  // The reply's `result` object.
  reply: JsonRecord;
}

// Broca's run.status states that a later read may still change. Anything else is the run's
// settled answer, so polling stops there and the scenario judges it.
const NONTERMINAL_RUN_STATES = new Set(["active", "pending", "paused"]);

/**
 * Runs one unary `broca-session` command bound to the scenario's session (the same project
 * root, harness and session the workload sends on) and returns its exact stdout bytes.
 * Broca's session files are its private, encrypted format, so every read of Broca's state in
 * this scenario goes through its ops like this one.
 */
async function spawnSessionOp(
  target: SessionTarget,
  args: string[],
): Promise<{ bytes: Buffer; stderr: string; exitCode: number }> {
  const child = Bun.spawn([
    runner.sessionBin, "--subc", target.connectionFile, "--project-root", target.projectRoot,
    "--harness", "runner", "--session", target.session, "--module-id", runner.moduleId,
    "--bind-timeout-ms", "30000", ...args,
  ], { stdin: "ignore", stdout: "pipe", stderr: "pipe", env: stripSupervisedIdentity({ ...process.env }) });
  const [stdout, stderr, exitCode] = await Promise.all([
    new Response(child.stdout).arrayBuffer(), new Response(child.stderr).text(), child.exited,
  ]);
  return { bytes: Buffer.from(stdout), stderr, exitCode };
}

function parseServedReply(args: string[], bytes: Buffer): SessionRead {
  const reply: unknown = JSON.parse(bytes.toString("utf8"));
  // A served reply is wrapped as {"result": ...}; anything else (a refusal) fails the read.
  const result = (reply as { result?: unknown } | null)?.result;
  if (typeof result !== "object" || result === null || Array.isArray(result)) {
    throw new Error(`broca-session ${args.join(" ")} printed no result object: ${bytes.toString()}`);
  }
  return { bytes, reply: result as JsonRecord };
}

async function readSessionOp(target: SessionTarget, args: string[]): Promise<SessionRead> {
  const { bytes, stderr, exitCode } = await spawnSessionOp(target, args);
  if (exitCode !== 0) throw new Error(`broca-session ${args.join(" ")} exited ${exitCode}: ${stderr}${bytes.toString()}`);
  return parseServedReply(args, bytes);
}

/** `run.status {run_id}`: Broca's authoritative lifecycle state for one run, as exact reply bytes. */
function readRunStatus(target: SessionTarget, runId: string): Promise<SessionRead> {
  return readSessionOp(target, ["status", "--run-id", runId, "--raw"]);
}

/**
 * Broca refuses run.status for a run a crash cut off until the session's next open records
 * what happens to it (Broca crates/broca-module/src/store_status.rs, `predicted_end`): the
 * open may pause the run and send its cut step again, or end it, and only the log decides.
 * The refusal is a transient error whose message starts `run_end_unrecorded: the run <id>`;
 * `broca-session status --raw` prints it as one `ERROR ...` line and exits 1.
 */
function unrecordedEndRefusal(runId: string, exitCode: number, stdout: string): boolean {
  return exitCode === 1 && stdout.includes(`run_end_unrecorded: the run ${runId} `);
}

interface PolledRunStatus extends SessionRead {
  polls: number;
  // How many reads were refused `run_end_unrecorded` before Broca answered, and the last such
  // refusal's exact text, kept as evidence of the recovery window.
  unrecordedRefusals: number;
  lastUnrecordedRefusal: string | null;
}

/**
 * Reads `run.status` until `done` accepts a served reply. A `run_end_unrecorded` refusal means
 * Broca has not yet reopened the session after the crash, so it counts as not yet settled;
 * any other refusal fails the read.
 */
async function pollRunStatus(
  target: SessionTarget,
  runId: string,
  timeoutMs: number,
  done: (reply: JsonRecord) => boolean,
): Promise<PolledRunStatus> {
  const args = ["status", "--run-id", runId, "--raw"];
  const deadline = Date.now() + timeoutMs;
  let unrecordedRefusals = 0;
  let lastUnrecordedRefusal: string | null = null;
  for (let polls = 1; ; polls += 1) {
    const { bytes, stderr, exitCode } = await spawnSessionOp(target, args);
    let last: string;
    if (unrecordedEndRefusal(runId, exitCode, bytes.toString("utf8"))) {
      unrecordedRefusals += 1;
      lastUnrecordedRefusal = bytes.toString("utf8");
      last = lastUnrecordedRefusal;
    } else {
      if (exitCode !== 0) throw new Error(`broca-session ${args.join(" ")} exited ${exitCode}: ${stderr}${bytes.toString()}`);
      const read = parseServedReply(args, bytes);
      if (done(read.reply)) return { ...read, polls, unrecordedRefusals, lastUnrecordedRefusal };
      last = bytes.toString("utf8");
    }
    if (Date.now() >= deadline) throw new Error(`run ${runId} status was not settled within ${timeoutMs}ms: ${last}`);
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}

/** `session.head`: the session's last run state and the cursor of its last control unit. */
function readSessionHead(target: SessionTarget): Promise<SessionRead> {
  return readSessionOp(target, ["raw", "--op", "session.head"]);
}

function summarizeRunStatus(runId: string, reply: JsonRecord): JsonRecord {
  const error = reply.error as JsonRecord | undefined;
  const step = reply.step as JsonRecord | undefined;
  const indeterminate = Array.isArray(reply.indeterminate_tool_calls) ? reply.indeterminate_tool_calls : [];
  return {
    runId,
    state: reply.state ?? null,
    reason: reply.reason ?? null,
    stepId: step?.step_id ?? null,
    stepPhase: step?.phase ?? null,
    errorClass: error?.class ?? null,
    errorProviderCode: error?.provider_code ?? null,
    indeterminateToolCalls: indeterminate,
    indeterminateToolCallCount: indeterminate.length,
  };
}

function summarizeSessionHead(reply: JsonRecord): JsonRecord {
  const lastRun = reply.last_run_state as JsonRecord | undefined;
  return {
    lastRunId: lastRun?.run_id ?? null,
    lastRunState: lastRun?.state ?? null,
    headPresent: typeof reply.head === "object" && reply.head !== null,
    head: reply.head ?? null,
    incarnation: reply.incarnation ?? null,
  };
}

/**
 * Whether the replay's last processed control unit is the session's head. session.head's
 * `head` is the cursor of the log's last control unit, and both share one cursor domain
 * (Broca docs/module-surface.md, "A subscribe cursor is {wal_seq, sub_index, incarnation,
 * digest}" in §4a), so equality means the replay read every control unit in the log.
 */
function replayReachedHead(replayCursor: JsonRecord, headReply: JsonRecord): boolean {
  const head = headReply.head as JsonRecord | undefined;
  if (!head || head.incarnation === undefined || head.digest === undefined) return false;
  return (
    replayCursor.wal_seq === head.wal_seq &&
    replayCursor.sub_index === head.sub_index &&
    replayCursor.incarnation === head.incarnation &&
    replayCursor.digest === head.digest
  );
}

/**
 * Counts the replayed control lane by run. A resumed run keeps its run id and writes no new
 * run_started, so terminals are attributed by run_finished's own run_id, never by the most
 * recent run_started.
 */
function summarizeControlReplay(events: JsonRecord[], killedRunId: string): JsonRecord {
  const started = events.filter((event) => event.event === "run_started");
  const finished = events.filter((event) => event.event === "run_finished");
  const observed = events.filter((event) => event.event === "observed");
  const paused = events.filter((event) => event.event === "run_paused");
  if (observed.length !== 1 || typeof observed[0]!.cursor !== "string") {
    throw new Error(`control replay did not end with one observed cursor: ${JSON.stringify(observed)}`);
  }
  const reasonsFor = (runId: string) => finished.filter((event) => event.run_id === runId).map((event) => event.reason ?? null);
  return {
    eventKinds: events.map((event) => String(event.event)),
    runStartedCount: started.length,
    runFinishedCount: finished.length,
    startedRunIds: started.map((event) => event.run_id ?? null),
    finishes: finished.map((event) => ({
      runId: event.run_id ?? null,
      reason: event.reason ?? null,
      indeterminateToolCallCount: Array.isArray(event.indeterminate_tool_calls) ? event.indeterminate_tool_calls.length : 0,
    })),
    killedRunFinishedCount: reasonsFor(killedRunId).length,
    killedRunFinishReasons: reasonsFor(killedRunId),
    // Broca writes no record for an attempt a crash cut: the step's start without an end,
    // then the restart pause, is its trace, and the resumed run starts that step again.
    runPausedCount: paused.length,
    pauses: paused.map((event) => ({ runId: event.run_id ?? null, reason: event.reason ?? null })),
    stepStartedSteps: events.filter((event) => event.event === "step_started").map((event) => event.step ?? null),
    replayCursor: JSON.parse(observed[0]!.cursor) as JsonRecord,
  };
}

/** Keeps a read's exact reply bytes in the specimen and journals them with their summary. */
function recordSessionRead(
  specimenRoot: string,
  journal: DurableJournal,
  kind: "RunStatusRead" | "SessionHeadRead" | "ControlReplay",
  phase: "pre-fault" | "resumed" | "post-heal" | "final",
  fileName: string,
  bytes: Buffer,
  summary: JsonRecord,
): JsonRecord {
  const destination = join(specimenRoot, "runtime", fileName);
  writeDurableBytes(destination, bytes);
  const record = { phase, path: relative(specimenRoot, destination), sha256: sha256(bytes), size: bytes.byteLength, ...summary };
  journal.append(kind, record);
  return record;
}

function recordRuntimeArtifact(
  specimenRoot: string,
  journal: DurableJournal,
  artifact: string,
  source: string | Uint8Array,
  destinationRelative: string,
): void {
  const bytes = typeof source === "string" ? readFileSync(source) : source;
  const destination = join(specimenRoot, destinationRelative);
  writeDurableBytes(destination, bytes);
  journal.append("RuntimeArtifact", {
    artifact,
    path: relative(specimenRoot, destination),
    sha256: sha256(bytes),
    size: bytes.byteLength,
  });
}

/**
 * `fromCursor` is an opaque cursor printed by the session observer (the `broca-session` CLI
 * this function spawns), and the watch resumes strictly after the unit it names. It can't be
 * built from a record's seq: one log record can project to several units (a crash seal at seq
 * N yields its error, then run_finished), and since broca 0.3.329 the cursor also names the
 * log's incarnation. Pass back a cursor the observer itself printed, unchanged, or `null` to
 * replay from the start of the session log.
 *
 * The observer exits after `untilRuns` run_finished units. A subscription never ends on its
 * own: after replaying it stays attached for later runs (Broca docs/module-surface.md §8 and
 * §16), so `untilRuns` must not exceed the terminals the session will write.
 */
async function startObserver(
  connectionFile: string,
  projectRoot: string,
  session: string,
  fromCursor: string | null,
  untilRuns = 1,
): Promise<ObserverHandle> {
  const env = stripSupervisedIdentity({ ...process.env });
  const child = spawn(
    runner.sessionBin,
    [
      "--subc",
      connectionFile,
      "--project-root",
      projectRoot,
      "--session",
      session,
      "--harness",
      "runner",
      "--module-id",
      runner.moduleId,
      "--json-events",
      "--bind-timeout-ms",
      "30000",
      runner.observeVerb,
      ...(fromCursor === null ? ["--from", "start"] : ["--from-cursor", fromCursor]),
      "--until-runs",
      String(untilRuns),
    ],
    { env, stdio: ["ignore", "pipe", "pipe"] },
  );
  const result = new Promise<ObserverResult>((resolve, reject) => {
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => reject(new Error("observer did not exit within 90s")), 90_000);
    child.stdout.on("data", (chunk: Buffer) => (stdout += chunk.toString()));
    child.stderr.on("data", (chunk: Buffer) => (stderr += chunk.toString()));
    child.once("close", (code) => {
      clearTimeout(timer);
      try {
        const events = stdout
          .split("\n")
          .map((line) => line.trim())
          .filter((line) => line.startsWith("{"))
          .map((line) => JSON.parse(line) as JsonRecord);
        resolve({ events, exitCode: code ?? -1, stdout, stderr });
      } catch (error) {
        reject(error);
      }
    });
    child.once("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
  if (!child.pid) {
    child.kill("SIGKILL");
    throw new Error("observer process has no PID");
  }
  try {
    return { handle: openProcessHandle(child.pid), result };
  } catch (error) {
    child.kill("SIGKILL");
    await Promise.race([
      result.then(() => undefined, () => undefined),
      new Promise<void>((resolve) => setTimeout(resolve, 2_000)),
    ]);
    throw error;
  }
}

interface KnownProcess {
  role: string;
  handle: ProcessHandle;
}

interface ContainmentResult extends JsonRecord {
  treeCount: number;
  knownCount: number;
  residualCount: number;
  processes: JsonRecord[];
}

async function isolateUniverse(
  daemon: ProcessHandle | undefined,
  processGroupId: number | undefined,
  known: KnownProcess[],
): Promise<ProcessHandle[]> {
  const handles = new Map<string, ProcessHandle>();
  for (const process of known) handles.set(processIdentityKey(process.handle.identity), process.handle);
  if (daemon) handles.set(processIdentityKey(daemon.identity), daemon);

  if (processGroupId === undefined) {
    if (!daemon) return [...handles.values()];
    const state = readProcessState(daemon.identity.pid);
    if (state?.startTicks === daemon.identity.startTicks && !isTerminalProcessState(state)) {
      for (const handle of await freezeProcessTree(daemon, [...handles.values()])) {
        handles.set(processIdentityKey(handle.identity), handle);
      }
    }
    return [...handles.values()];
  }

  const deadline = Date.now() + 10_000;
  for (;;) {
    for (const handle of snapshotProcessGroup(processGroupId, [...handles.values()])) {
      handles.set(processIdentityKey(handle.identity), handle);
    }
    for (const handle of handles.values()) {
      const state = readProcessState(handle.identity.pid);
      if (!state || state.startTicks !== handle.identity.startTicks || isTerminalProcessState(state)) continue;
      if (state.state !== "T" && state.state !== "t") {
        signalHandle(handle, "SIGSTOP");
        const stopped = await waitForStopped(handle, 2_000);
        if (stopped.state !== "T" && stopped.state !== "t") throw new Error("process did not enter a stopped state");
      }
    }
    const discovered = snapshotProcessGroup(processGroupId, [...handles.values()]).filter(
      (handle) => !handles.has(processIdentityKey(handle.identity)),
    );
    if (discovered.length === 0) return [...handles.values()];
    for (const handle of discovered) handles.set(processIdentityKey(handle.identity), handle);
    if (Date.now() >= deadline) throw new Error("process-group isolation did not converge within 10s");
  }
}

async function containUniverse(
  containment: DurableJournal | undefined,
  daemon: ProcessHandle | undefined,
  processGroupId: number | undefined,
  known: KnownProcess[],
): Promise<ContainmentResult> {
  const roleByIdentity = new Map(known.map((process) => [processIdentityKey(process.handle.identity), process.role]));
  if (daemon) roleByIdentity.set(processIdentityKey(daemon.identity), "daemon");
  const handles = new Map<string, ProcessHandle>();
  for (const process of known) handles.set(processIdentityKey(process.handle.identity), process.handle);
  if (daemon) handles.set(processIdentityKey(daemon.identity), daemon);
  containment?.append("ContainmentPhase", { phase: "started", knownCount: known.length, processGroupId });

  try {
    const isolated = await isolateUniverse(daemon, processGroupId, known);
    for (const handle of isolated) handles.set(processIdentityKey(handle.identity), handle);
    containment?.append("ContainmentPhase", { phase: "isolated", processCount: handles.size });

    const killed = await killFrozenTree([...handles.values()]);
    const proofs = new Map<string, ProcessDeathProof>();
    [...handles.values()].forEach((handle, index) => proofs.set(processIdentityKey(handle.identity), killed[index]!));
    containment?.append("ContainmentPhase", { phase: "killed", processCount: proofs.size });

    const processProofs: JsonRecord[] = [];
    let index = 0;
    for (const [key, handle] of handles) {
      const proof = proofs.get(key) ?? await waitForDead(handle, 5_000);
      await waitForGone(handle, 5_000);
      const record = {
        role: roleByIdentity.get(key) ?? `descendant-${index}`,
        identity: proof.identity,
        outcome: proof.outcome,
      };
      containment?.append("ProcessContained", record);
      processProofs.push(record);
      index += 1;
    }
    containment?.append("ContainmentPhase", { phase: "reaped", processCount: processProofs.length });

    let residualGroup = processGroupId === undefined ? [] : readProcessGroupStates(processGroupId);
    const groupGoneDeadline = Date.now() + 5_000;
    while (residualGroup.length > 0 && Date.now() < groupGoneDeadline) {
      await new Promise((resolve) => setTimeout(resolve, 10));
      residualGroup = readProcessGroupStates(processGroupId!);
    }
    const residualExact = [...handles.values()].filter((handle) => {
      const current = readProcessState(handle.identity.pid);
      return current?.startTicks === handle.identity.startTicks;
    });
    const residualCount = residualExact.length + residualGroup.length;
    const result: ContainmentResult = {
      treeCount: handles.size,
      knownCount: known.length,
      residualCount,
      processes: processProofs,
    };
    containment?.append("TreeContainmentComplete", result);
    if (residualCount !== 0) throw new Error(`containment left ${residualCount} exact processes alive`);
    return result;
  } finally {
    const retainedHandles = new Set(known.map((process) => process.handle));
    if (daemon) retainedHandles.add(daemon);
    for (const handle of handles.values()) {
      if (retainedHandles.has(handle)) continue;
      try {
        handle.close();
      } catch {
        // Exact process death, not descriptor cleanup, is the containment proof.
      }
    }
  }
}

function registerKnownProcess(
  known: KnownProcess[],
  allHandles: Array<ProcessHandle | undefined>,
  role: string,
  handle: ProcessHandle,
): void {
  if (!known.some((process) => processIdentityKey(process.handle.identity) === processIdentityKey(handle.identity))) {
    known.push({ role, handle });
    allHandles.push(handle);
  } else if (!allHandles.includes(handle)) {
    allHandles.push(handle);
  }
}

function closeHandles(handles: Array<ProcessHandle | undefined>): void {
  const closedHandles = new Set<ProcessHandle>();
  for (const handle of handles) {
    if (!handle || closedHandles.has(handle)) continue;
    closedHandles.add(handle);
    try {
      handle.close();
    } catch {
      // Process containment proof is authoritative; fd-close diagnostics are not.
    }
  }
}

describe.if(available)("local Linux chaos spike C03", () => {
  // Outside the scenario's own time: on a machine without the shared store, the first load of the
  // catalog alone takes about as long as the whole scenario may.
  beforeAll(async () => {
    await ensureFusiformStore(fusiformBin());
  }, WARM_STORE_HOOK_TIMEOUT_MS);

  test("kills a target-local runner mid model step and the same run continues to one completed end", async () => {
    const campaignId = `local-c03-${process.pid}-${Date.now()}`;
    const actionId = `${campaignId}-kill-0`;
    const nonce = `C03-NONCE-${campaignId}`;
    const session = "chaos-c03";
    const sendId = `${campaignId}-send`;
    const specimenRoot = process.env.CKE2E_CHAOS_SPECIMEN_DIR ?? join(process.cwd(), "artifacts", "chaos", campaignId);
    mkdirSync(specimenRoot, { recursive: true });
    const projectRoot = join(specimenRoot, "project");
    mkdirSync(projectRoot, { recursive: true });
    const inputPath = join(projectRoot, "chaos-input.txt");
    const inputBytes = Buffer.from(`${nonce}\n`, "utf8");
    writeDurableBytes(inputPath, inputBytes);

    const artifactPins = {
      subcCore: fileSha256(subcCoreBin()),
      ck: fileSha256(ckBin()),
      aft: fileSha256(aftBin()),
      runnerModule: fileSha256(runner.moduleBin),
      runnerSession: fileSha256(runner.sessionBin),
    };
    const preflightPath = join(specimenRoot, "preflight.json");
    if (!existsSync(preflightPath)) {
      runChaosPreflight({
        specimenRoot,
        platform: process.platform,
        binaries: {
          subcCore: subcCoreBin(),
          ck: ckBin(),
          aft: aftBin(),
          runnerModule: runner.moduleBin,
          runnerSession: runner.sessionBin,
        },
      });
    }
    const template = localC03EvidenceTemplate({
      campaignId,
      actionId,
      sendId,
      targetRole: runner.moduleId,
      nonce,
      artifactPins,
      inputDigest: sha256(inputBytes),
      expectedToolText: `1: ${nonce}\n`,
    });
    const evidence = new ChaosEvidence(specimenRoot, template);
    const processJournal = evidence.openSourceJournal("process");
    const sessionStateJournal = evidence.openSourceJournal("session-state");
    const supervisorJournal = evidence.openSourceJournal("supervisor");
    const observerJournal = evidence.openSourceJournal("observer");
    const causalOrderJournal = evidence.openSourceJournal("causal-order");
    const containmentJournal = evidence.openSourceJournal("containment");
    const runtimeJournal = evidence.openSourceJournal("runtime");
    recordRuntimeArtifact(specimenRoot, runtimeJournal, "project-input", inputPath, "runtime/project-input.txt");

    let mock: ChaosAimock | undefined;
    let rig: Rig | undefined;
    let workload: ChaosWorkloadDriver | undefined;
    let guard: InjectionGuard | undefined;
    let daemon: ProcessHandle | undefined;
    let target: ProcessHandle | undefined;
    let neighbor: ProcessHandle | undefined;
    let replacement: ProcessHandle | undefined;
    let targetDeath: ProcessDeathProof | undefined;
    let observer: ObserverHandle | undefined;
    let observerCaptured = false;
    let failureSnapshotUnavailable = false;
    let daemonStderrCaptured = false;
    let containmentProof: ContainmentResult | undefined;
    let containmentAttempt: Promise<ContainmentResult> | undefined;
    let failure: unknown;
    const allHandles: Array<ProcessHandle | undefined> = [];
    const knownProcesses: KnownProcess[] = [];
    const ensureContainment = (journal: DurableJournal | undefined): Promise<ContainmentResult> => {
      containmentAttempt ??= containUniverse(journal, daemon, rig?.processGroupId, knownProcesses).then((proof) => {
        containmentProof = proof;
        return proof;
      });
      return containmentAttempt;
    };

    try {
      mock = await ChaosAimock.start(specimenRoot, nonce, "chaos-input.txt");
      const tag = `chaos-${campaignId}`;
      // Broca's state root is set explicitly, to production's <data home>/cortexkit/broca, so its
      // session store lives inside the rig directory a failed run preserves. The test reads
      // that state only through Broca's ops, never from these files.
      const providerBaseUrl = mock.providerBaseUrl;
      const runnerEnv = ({ dataHome }: RigPaths): Record<string, string> => ({
        [runner.providerBaseUrlEnv]: providerBaseUrl,
        [runner.toolModuleEnv]: "aft",
        [runner.stateRootEnv]: join(dataHome, "cortexkit", "broca"),
      });
      rig = await Rig.start({
        tag,
        preserveOnFailure: true,
        // The vault is only fusiform's: broca isn't enrolled in it and stores sessions unencrypted.
        beforeStart: ({ configHome, dataHome }) => {
          writeBrocaConfig(configHome, PLAIN_SESSION_STORAGE);
          seedFusiformStore(fusiformBin(), dataHome);
        },
        scopeOwner: {
          workdir: projectRoot, targets: [runner.moduleId, "aft"],
          additionalCarriers: [{ principal: { kind: "reserved", module_id: runner.moduleId }, targets: ["aft"] }],
        },
        modules: [
          { moduleId: "aft", program: aftBin() },
          rigVaultModule(),
          { moduleId: "fusiform", program: fusiformBin() },
          { moduleId: runner.moduleId, program: runner.moduleBin, env: runnerEnv },
        ],
      });

      await waitForCatalog(rig);

      daemon = openProcessHandle(rig.daemonPid);
      target = await waitForDirectChildHandle(rig.daemonPid, fileSha256(runner.moduleBin), 5_000);
      neighbor = await waitForDirectChildHandle(rig.daemonPid, fileSha256(aftBin()), 5_000);
      registerKnownProcess(knownProcesses, allHandles, "daemon", daemon);
      registerKnownProcess(knownProcesses, allHandles, "target", target);
      registerKnownProcess(knownProcesses, allHandles, "neighbor", neighbor);
      for (const handle of snapshotProcessGroup(rig.processGroupId!, [daemon, target, neighbor])) {
        registerKnownProcess(knownProcesses, allHandles, "baseline-descendant", handle);
      }
      recordProcess(processJournal, "daemon-baseline", daemon.identity);
      recordProcess(processJournal, "target-baseline", target.identity);
      recordProcess(processJournal, "neighbor-baseline", neighbor.identity);

      const sessionTarget: SessionTarget = { connectionFile: rig.connectionFile, projectRoot, session };
      const itemsFile = join(rig.dir, "tool-items.json");
      writeDurableJson(itemsFile, {
        tool_items: [{ provider: "aft", preset: "worker", params: {} }],
        system_text_items: [], step_transform_items: [],
      });
      // AFT's scoped catalog differs from its unscoped catalog. Compose under the
      // session's scope so Broca can verify the plan against its own provider routes.
      // The private bind proof goes only to stdin, never argv or the evidence journal.
      const scope = rig.scope;
      const owner = scope.owner.kind === "reserved" ? scope.owner.module_id : JSON.stringify(scope.owner);
      const composer = Bun.spawn([
        runner.sessionBin, "--subc", rig.connectionFile, "--project-root", projectRoot,
        "--harness", "runner", "--session", "compose", "--bind-timeout-ms", "30000",
        "compose-plan", "--items", itemsFile, "--scope", `${owner}/${scope.ref}/${scope.scopeEpoch}`,
      ], { stdin: "pipe", stdout: "pipe", stderr: "pipe", env: stripSupervisedIdentity({ ...process.env }) });
      composer.stdin.write(`${Buffer.from(scope.bindProof!, "base64url").toString("hex")}\n`);
      composer.stdin.end();
      const [planText, composeError, composeExit] = await Promise.all([
        new Response(composer.stdout).text(), new Response(composer.stderr).text(), composer.exited,
      ]);
      if (composeExit !== 0) throw new Error(`compose-plan exited ${composeExit}: ${composeError}`);
      const plan: unknown = JSON.parse(planText);
      workload = await ChaosWorkloadDriver.start({
        connectionFile: rig.connectionFile,
        projectRoot,
        session,
        moduleId: runner.moduleId,
        sendModuleId: RIG_SCOPE_OWNER_ID,
        journalPath: evidence.sourcePath("workload"),
      });
      registerKnownProcess(knownProcesses, allHandles, "workload", workload.handle);
      recordProcess(processJournal, "workload-baseline", workload.handle.identity);
      await waitForSupervisorLifecycle(
        supervisorJournal,
        ckBin(),
        rig.connectionFile,
        runner.moduleId,
        "baseline",
        "ok",
        10_000,
      );
      evidence.transition("PreflightPassed");
      evidence.transition("BaselineProven");

      mock.arm({ actionId, episode: 0, promptMarker: nonce, expectedTarget: target.identity });
      evidence.transition("FaultArmed");
      const sendParams = {
        send_id: sendId,
        prompt: `Use the read tool once for marker ${nonce}.`,
        model: { provider: "mock", model: "mock-model" },
        plan,
      };
      const send = await workload.command<SendOutcome>("send", sendParams);
      if (send.state !== "active" || !send.run_id) throw new Error(`initial send was not active: ${JSON.stringify(send)}`);
      const runId = send.run_id;
      await mock.waitHeld(actionId, 0, 10_000);
      const sessionStatus = await workload.command<RunStatus>("session_status");
      if (sessionStatus.state !== "active") throw new Error(`session status was not Active at gate: ${JSON.stringify(sessionStatus)}`);
      evidence.transition("GateObserved");

      // Every Broca op goes through the subc daemon, which the injection guard stops along
      // with the target, so nothing can be read from Broca at the cut itself. This read, the
      // last step before the guard is requested, shows the run started and not ended, in its
      // first model step. The post-heal reads show that same run, in that same step, waiting
      // on the resent request, and later its one Completed end.
      const preFaultStatus = await readRunStatus(sessionTarget, runId);
      recordSessionRead(specimenRoot, sessionStateJournal, "RunStatusRead", "pre-fault", "run-status-pre-fault.json",
        preFaultStatus.bytes, summarizeRunStatus(runId, preFaultStatus.reply));
      const preFaultHead = await readSessionHead(sessionTarget);
      recordSessionRead(specimenRoot, sessionStateJournal, "SessionHeadRead", "pre-fault", "session-head-pre-fault.json",
        preFaultHead.bytes, summarizeSessionHead(preFaultHead.reply));
      evidence.transition("PreFaultCaptured");
      evidence.transition("DurabilityBarrierAcknowledged");
      for (const handle of snapshotProcessGroup(rig.processGroupId!, knownProcesses.map((process) => process.handle))) {
        registerKnownProcess(knownProcesses, allHandles, "pre-cut-descendant", handle);
      }
      evidence.transition("InjectionGuardRequested");
      guard = new InjectionGuard(
        evidence,
        actionId,
        { role: runner.moduleId, handle: target },
        [
          { role: "workload", handle: workload.handle },
          { role: "subc-core", handle: daemon },
        ],
      );
      const guardWitness = await guard.stopAndValidate(
        async () => {
          const workloadRecords = DurableJournal.read(evidence.sourcePath("workload"));
          const activeRecord = workloadRecords.find(
            (record) => record.kind === "CommandResult" && record.commandId === 2 && (record.result as { state?: string })?.state === "active",
          );
          if (!activeRecord) throw new Error("stopped workload source has no session-level Active result");
          if (workloadRecords.some((record) => (record.result as { state?: string } | undefined)?.state === "completed")) {
            throw new Error("completion was already present at the stopped cut");
          }
          const held = mock!.state(actionId, 0);
          if (held.state !== "Held") throw new Error(`aimock changed before cut: ${JSON.stringify(held)}`);
          evidence.captureBoundary("workload-cut");
          evidence.captureBoundary("aimock-cut");
          return {
            activeRecordDigest: sha256(JSON.stringify(activeRecord)),
            held,
          };
        },
        async (reason) => mock!.abortBeforeDelivery(actionId, 0, reason),
      );
      expect(guardWitness.held).toMatchObject({ state: "Held" });
      evidence.transition("InjectionGuardProven");
      evidence.transition("InjectionRequested");

      const activation = await guard.inject(
        (stoppedTarget) => signalStoppedHandle(stoppedTarget, "SIGKILL"),
        async (issueError) => {
          try {
            const proof = await waitForDead(target!, 2_000);
            targetDeath = proof;
            return {
              outcome: "activated" as const,
              proof: {
                signal: "SIGKILL",
                identity: proof.identity,
                outcome: proof.outcome,
                procState: proof.procState,
              },
            };
          } catch (error) {
            const current = readProcessState(target!.identity.pid);
            if (current?.startTicks === target!.identity.startTicks) {
              return {
                outcome: "absent" as const,
                proof: { issueError: issueError?.message, current },
              };
            }
            return {
              outcome: "ambiguous" as const,
              proof: { issueError: issueError?.message, reconciliationError: (error as Error).message },
            };
          }
        },
      );
      if (!targetDeath) throw new Error("injection activated without a target-death proof");
      recordDeath(processJournal, "target-injection", targetDeath);
      expect(activation).toMatchObject({ signal: "SIGKILL", identity: target.identity });
      evidence.transition("InjectionProven");
      evidence.transition("InvariantsObserved");
      evidence.transition("HealRequested");

      await mock.abandonAfterTargetDeath(actionId, 0, targetDeath);
      // Armed before the daemon resumes: the replacement's boot recovery resends the cut step
      // on its own, without waiting for any client op.
      mock.arm({ actionId, episode: 1, promptMarker: nonce });
      await guard.resumeParticipants();
      replacement = await waitForDirectChildHandle(rig.daemonPid, target.identity.executableSha256, 10_000, target.identity);
      registerKnownProcess(knownProcesses, allHandles, "target-replacement", replacement);
      const replacementRecord = recordProcess(processJournal, "target-replacement", replacement.identity);
      await waitForSupervisorLifecycle(
        supervisorJournal,
        ckBin(),
        rig.connectionFile,
        runner.moduleId,
        "post-heal",
        "ok",
        15_000,
      );
      const supervisorPostRecord = supervisorJournal.records().at(-1);
      if (supervisorPostRecord?.kind !== "SupervisorSnapshot" || supervisorPostRecord.phase !== "post-heal") {
        throw new Error("post-heal supervisor success did not leave an exact journal record");
      }
      recordCausalOrder(
        causalOrderJournal,
        "replacement-before-supervisor-post",
        "process",
        replacementRecord,
        "supervisor",
        supervisorPostRecord,
      );
      evidence.transition("HealProven");
      evidence.transition("Reconciling");

      // Broca's crash contract (docs/architecture.md, run loop; docs/module-lifecycle.md,
      // drain step 4): a run a crash left mid model step, with no tool call of that step
      // dispatched, is paused for the restart by the replacement's boot recovery and continues.
      // The cut step is sent again from its start, rendered from the records, so its request
      // bytes are the cut attempt's. That resend is the next request carrying the prompt
      // marker without a tool result, so it lands on episode 1, armed before the heal.
      await mock.waitHeld(actionId, 1, 30_000);
      const capturedRequests = () => mock!.providerTraffic.records().filter((record) => record.kind === "RequestCaptured");
      const [cutRequest, resentRequest] = capturedRequests();
      expect(capturedRequests()).toHaveLength(2);
      expect(mock.state(actionId, 0)).toMatchObject({ requestPath: cutRequest!.path, requestDigest: cutRequest!.sha256 });
      expect(mock.state(actionId, 1)).toMatchObject({ requestPath: resentRequest!.path, requestDigest: resentRequest!.sha256 });
      // Byte equality of the two bodies is Broca's promise, not a tolerance: a resend that
      // differs is a finding to report, never a reason to compare less.
      if (resentRequest!.sha256 !== cutRequest!.sha256) {
        throw new Error(`resent model request differs from the cut attempt: ${JSON.stringify({
          cut: { path: cutRequest!.path, sha256: cutRequest!.sha256, size: cutRequest!.size },
          resent: { path: resentRequest!.path, sha256: resentRequest!.sha256, size: resentRequest!.size },
        })}`);
      }
      // While the resend is held the run can be nowhere but awaiting that response, in the step
      // the crash cut, under the run id the original send admitted.
      const resumed = await pollRunStatus(sessionTarget, runId, 15_000, () => true);
      const resumedStatus = recordSessionRead(specimenRoot, sessionStateJournal, "RunStatusRead", "resumed",
        "run-status-resumed.json", resumed.bytes, {
          ...summarizeRunStatus(runId, resumed.reply),
          polls: resumed.polls,
          unrecordedRefusals: resumed.unrecordedRefusals,
          lastUnrecordedRefusal: resumed.lastUnrecordedRefusal,
        });
      expect(resumedStatus).toMatchObject({ state: "active", stepPhase: "awaiting_response" });
      expect(typeof resumedStatus.stepId).toBe("number");
      expect(resumedStatus.stepId).toBe(summarizeRunStatus(runId, preFaultStatus.reply).stepId);

      // A subscription replayed from the start of the session log stays attached and sees the
      // resumed run through its tool call and final answer, then exits at its one terminal.
      observer = await startObserver(rig.connectionFile, projectRoot, session, null);
      registerKnownProcess(knownProcesses, allHandles, "observer", observer.handle);
      mock.release(actionId, 1);
      const observed = await observer.result;
      if (observed.exitCode !== 0) throw new Error(`observer failed code=${observed.exitCode}: ${observed.stderr}`);
      for (const event of observed.events) observerJournal.append("ObserverEvent", { event });
      observerCaptured = true;
      recordRuntimeArtifact(
        specimenRoot,
        runtimeJournal,
        "observer-stdout",
        Buffer.from(observed.stdout),
        "runtime/observer-stdout.jsonl",
      );
      recordRuntimeArtifact(
        specimenRoot,
        runtimeJournal,
        "observer-stderr",
        Buffer.from(observed.stderr),
        "runtime/observer-stderr.log",
      );

      const settled = await pollRunStatus(
        sessionTarget, runId, 15_000, (reply) => !NONTERMINAL_RUN_STATES.has(String(reply.state)),
      );
      const settledStatus = recordSessionRead(specimenRoot, sessionStateJournal, "RunStatusRead", "post-heal",
        "run-status-post-heal.json", settled.bytes, {
          ...summarizeRunStatus(runId, settled.reply),
          polls: settled.polls,
          unrecordedRefusals: settled.unrecordedRefusals,
          lastUnrecordedRefusal: settled.lastUnrecordedRefusal,
        });
      expect(settledStatus).toMatchObject({ state: "completed", indeterminateToolCallCount: 0 });

      // The original client resends the same send. Broca answers a keyed resend of a finished
      // run with {state: "finished", run_id, reason} and starts nothing (docs/module-surface.md,
      // session.send), so it must name the killed run, now completed.
      const redrive = await workload.command<SendOutcome>("send", sendParams);
      if (redrive.state !== "finished" || redrive.reason !== "completed" || redrive.run_id !== runId) {
        throw new Error(`same-send resend did not report the resumed run as finished/completed: ${JSON.stringify(redrive)}`);
      }
      const redriveRecords = DurableJournal.read(evidence.sourcePath("workload")).filter(
        (record) => record.kind === "CommandResult" && record.commandId === 3,
      );
      if (redriveRecords.length !== 1) throw new Error(`redrive produced ${redriveRecords.length} journal results`);
      const redriveRecord = redriveRecords[0]!;
      recordCausalOrder(
        causalOrderJournal,
        "supervisor-post-before-redrive",
        "supervisor",
        supervisorPostRecord,
        "workload",
        redriveRecord,
      );
      const terminal = await workload.command<RunStatus>("run_status", { run_id: runId });
      if (terminal.state !== "completed") throw new Error(`run did not settle completed: ${JSON.stringify(terminal)}`);
      // One answered provider request per step: the cut attempt (episode 0, abandoned), its
      // resend (episode 1), and the request after the tool result. A third copy of the first
      // step would have been captured here too.
      expect(capturedRequests()).toHaveLength(3);
      await workload.command("catalog");
      const daemonPost = readProcessIdentity(rig.daemonPid);
      const neighborPost = readProcessIdentity(neighbor.identity.pid);
      const targetPost = readProcessIdentity(replacement.identity.pid);
      const workloadPost = readProcessIdentity(workload.handle.identity.pid);
      recordProcess(processJournal, "daemon-post", daemonPost);
      recordProcess(processJournal, "neighbor-post", neighborPost);
      const targetPostRecord = recordProcess(processJournal, "target-post", targetPost);
      recordProcess(processJournal, "workload-post", workloadPost);
      recordCausalOrder(
        causalOrderJournal,
        "redrive-before-target-post",
        "workload",
        redriveRecord,
        "process",
        targetPostRecord,
      );
      // Replay the whole control lane after the redrive so a later duplicate end or a second
      // run cannot hide behind the earlier reads. The subscription stays attached after
      // replaying, so the observer stops at the session's one expected terminal; session.head,
      // read after it stops, must name the very unit it stopped at, which proves no control
      // unit (a duplicate end included) follows in the log.
      const replayObserver = await startObserver(rig.connectionFile, projectRoot, session, null, 1);
      registerKnownProcess(knownProcesses, allHandles, "replay-observer", replayObserver.handle);
      const replayed = await replayObserver.result;
      if (replayed.exitCode !== 0) throw new Error(`replay observer failed code=${replayed.exitCode}: ${replayed.stderr}`);
      const finalHead = await readSessionHead(sessionTarget);
      recordSessionRead(specimenRoot, sessionStateJournal, "SessionHeadRead", "final", "session-head-final.json",
        finalHead.bytes, summarizeSessionHead(finalHead.reply));
      const replaySummary = summarizeControlReplay(replayed.events, runId);
      const replay = recordSessionRead(specimenRoot, sessionStateJournal, "ControlReplay", "final", "control-replay-final.jsonl",
        Buffer.from(replayed.stdout), {
          ...replaySummary,
          killedRunId: runId,
          reachedHead: replayReachedHead(replaySummary.replayCursor as JsonRecord, finalHead.reply),
        });
      expect(replay.startedRunIds).toEqual([runId]);
      expect(replay.runFinishedCount).toBe(1);
      expect(replay.killedRunFinishReasons).toEqual(["Completed"]);
      expect(replay.pauses).toEqual([{ runId, reason: "Restart" }]);
      expect(replay.stepStartedSteps).toEqual([1, 1, 2]);
      expect(replay.reachedHead).toBe(true);

      const toolResults = observed.events.filter((event) => event.event === "tool_result");
      expect(toolResults).toHaveLength(1);
      expect(toolResults[0]).toMatchObject({ is_error: false });
      expect(String(toolResults[0]?.text ?? "")).toMatch(new RegExp(toolTextPattern(`1: ${nonce}\n`)));
      expect(observed.events.filter((event) => event.event === "run_finished")).toHaveLength(1);
      expect(mock.state(actionId, 0)).toMatchObject({ state: "Abandoned" });
      expect(mock.state(actionId, 1)).toMatchObject({ state: "DeliveryComplete" });

      await mock.stop();
      await workload.close();
      containmentProof = await ensureContainment(containmentJournal);
      recordRuntimeArtifact(
        specimenRoot,
        runtimeJournal,
        "daemon-log",
        Buffer.from(await rig.finalDaemonStderr()),
        "runtime/daemon-stderr.log",
      );
      daemonStderrCaptured = true;

      processJournal.close();
      sessionStateJournal.close();
      supervisorJournal.close();
      observerJournal.close();
      causalOrderJournal.close();
      containmentJournal.close();
      runtimeJournal.close();
      evidence.actions.close();
      for (const source of template.sources) evidence.sealSource(source.id);
      evidence.transition("PostHealProven");
      evidence.finalize();
      expect(evidence.specimenManifest()).toMatchObject({
        checkers: ["ACT", "BYT", "DS", "DUR", "HH", "ISO", "REC", "SET"],
      });
    } catch (error) {
      failure = error;
      try {
        if (error instanceof RigStartError) rig = error.rig;
        if (!daemon && rig && readProcessState(rig.daemonPid)) {
          daemon = openProcessHandle(rig.daemonPid);
          registerKnownProcess(knownProcesses, allHandles, "daemon", daemon);
        }
        if (rig?.processGroupId !== undefined) {
          for (const handle of snapshotProcessGroup(rig.processGroupId, knownProcesses.map((process) => process.handle))) {
            registerKnownProcess(knownProcesses, allHandles, "startup-descendant", handle);
          }
        }
        if (evidence.currentState !== "Passed" && evidence.currentState !== "Failed") {
          evidence.transition("ViolationObserved", { error: (error as Error).message });
          evidence.transition("IsolationRequested");
          try {
            await mock?.stop();
            const isolated = await isolateUniverse(daemon, rig?.processGroupId, knownProcesses);
            for (const handle of isolated) registerKnownProcess(knownProcesses, allHandles, "isolation-participant", handle);
            evidence.failure.append("IsolationProven", {
              providerStopped: true,
              processCount: isolated.length,
              processGroupId: rig?.processGroupId,
            });
            evidence.transition("IsolationProven");
          } catch (isolationError) {
            evidence.failure.append("IsolationError", { error: (isolationError as Error).message });
          }
          if (evidence.currentState === "IsolationProven") {
            try {
              recordRuntimeArtifact(
                specimenRoot,
                runtimeJournal,
                "daemon-log-partial",
                Buffer.from(rig?.daemonStderr ?? ""),
                "runtime/daemon-stderr-partial.log",
              );
              evidence.transition("FailureSnapshotCaptured");
            } catch (snapshotError) {
              failureSnapshotUnavailable = true;
              evidence.failure.append("FailureSnapshotError", { error: (snapshotError as Error).message });
              evidence.transition("FailureSnapshotUnavailable");
            }
            evidence.transition("FailureHealRequested");
          }

          if (containmentProof && evidence.currentState === "FailureHealRequested") {
            evidence.transition("FailureHealProven");
          } else if (evidence.currentState === "IsolationRequested" || evidence.currentState === "FailureHealRequested") {
            evidence.transition("QuarantineRequested");
          }
          if (evidence.currentState === "QuarantineRequested") {
            const proof = await ensureContainment(containmentJournal);
            writeDurableJson(join(specimenRoot, "failure-containment.json"), proof);
            containmentProof = proof;
            if (rig) {
              recordRuntimeArtifact(
                specimenRoot,
                runtimeJournal,
                "daemon-log",
                Buffer.from(await rig.finalDaemonStderr()),
                "runtime/daemon-stderr-failure.log",
              );
              daemonStderrCaptured = true;
            }
            evidence.transition("QuarantineProven");
          }
          try {
            await workload?.close();
          } catch (workloadError) {
            evidence.failure.append("WorkloadCloseError", { error: (workloadError as Error).message });
          }
          if (observer && !observerCaptured) {
            const observed = await observer.result;
            for (const event of observed.events) observerJournal.append("ObserverEvent", { event });
            recordRuntimeArtifact(
              specimenRoot,
              runtimeJournal,
              "observer-stdout",
              Buffer.from(observed.stdout),
              "runtime/observer-stdout-failure.log",
            );
            recordRuntimeArtifact(
              specimenRoot,
              runtimeJournal,
              "observer-stderr",
              Buffer.from(observed.stderr),
              "runtime/observer-stderr-failure.log",
            );
            observerCaptured = true;
          }
          evidence.actions.close();
          processJournal.close();
          sessionStateJournal.close();
          supervisorJournal.close();
          observerJournal.close();
          causalOrderJournal.close();
          containmentJournal.close();
          runtimeJournal.close();
          const sourceAvailability = evidence.sealAvailableSources();
          const degraded = failureSnapshotUnavailable || sourceAvailability.unavailable.length > 0;
          evidence.finalizeFailure(error, degraded, {
            campaignId,
            actionId,
            injectionAmbiguous: guard?.requiresFrozenQuarantine ?? false,
            containment: containmentProof,
            sourceAvailability,
          });
        }
      } catch (cleanupError) {
        failure = new AggregateError([error, cleanupError], "scenario failure plus containment/finalization failure");
        writeDurableJson(join(specimenRoot, "infrastructure-failure.json"), {
          originalError: (error as Error).message,
          cleanupError: (cleanupError as Error).message,
          scenarioState: evidence.currentState,
        });
      }
    } finally {
      try {
        await mock?.stop();
      } catch {
        // The terminal infrastructure artifact below records cleanup failure if containment cannot finish.
      }
      if (!containmentProof) {
        try {
          if (!daemon && rig && readProcessState(rig.daemonPid)) {
            daemon = openProcessHandle(rig.daemonPid);
            registerKnownProcess(knownProcesses, allHandles, "daemon", daemon);
          }
          if (rig?.processGroupId !== undefined) {
            for (const handle of snapshotProcessGroup(rig.processGroupId, knownProcesses.map((process) => process.handle))) {
              registerKnownProcess(knownProcesses, allHandles, "emergency-descendant", handle);
            }
          }
          const proof = await ensureContainment(undefined);
          writeDurableJson(join(specimenRoot, "emergency-containment.json"), proof);
          containmentProof = proof;
        } catch (cleanupError) {
          failure = new AggregateError(
            [failure ?? new Error("scenario did not complete"), cleanupError],
            "emergency containment failed",
          );
          writeDurableJson(join(specimenRoot, "emergency-containment-failure.json"), {
            error: (cleanupError as Error).message,
          });
        }
      }
      if (rig && containmentProof?.residualCount === 0 && daemonStderrCaptured && existsSync(rig.dir)) {
        rig.removeFiles();
      }
      closeHandles(allHandles);
      evidence.close();
    }

    if (failure) throw failure;
  }, budgetMs);
});
