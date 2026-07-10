import { describe, expect, test } from "bun:test";
import { spawn } from "node:child_process";
import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  statSync,
} from "node:fs";
import { join, relative } from "node:path";

import { aftBin, binExists, ckBin, brocaContract, subcCoreBin } from "../../src/bin.js";
import { ChaosAimock } from "../../src/chaos/aimock.js";
import { DurableJournal, fileSha256, sha256, writeDurableBytes, writeDurableJson, type JsonRecord } from "../../src/chaos/durable.js";
import { ChaosEvidence } from "../../src/chaos/evidence.js";
import { InjectionGuard } from "../../src/chaos/injection-guard.js";
import { summarizeRunnerWal } from "../../src/chaos/runner-wal.js";
import {
  freezeProcessTree,
  killFrozenTree,
  openProcessHandle,
  readProcessGroupStates,
  readProcessIdentity,
  readProcessState,
  isTerminalProcessState,
  signalHandle,
  snapshotProcessGroup,
  waitForDead,
  waitForDirectChildHandle,
  waitForGone,
  waitForStopped,
  type ProcessDeathProof,
  type ProcessHandle,
  type ProcessIdentity,
} from "../../src/chaos/linux-process.js";
import { localC03EvidenceTemplate } from "../../src/chaos/local-c03-template.js";
import { buildRunnerSendParams, type RunnerTool } from "../../src/chaos/runner-wire.js";
import { waitForSupervisorLifecycle } from "../../src/chaos/supervisor.js";
import { ChaosWorkloadDriver } from "../../src/chaos/workload.js";
import { Rig, RigStartError } from "../../src/rig.js";

interface SendOutcome {
  state: "active" | "pending";
  run_id?: string;
  submission_id?: string;
}

interface RunStatus {
  state: "active" | "completed" | "unknown";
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
const required = [subcCoreBin(), ckBin(), aftBin(), runner.moduleBin, runner.sessionBin];
const enabled = process.platform === "linux" && process.env.CKE2E_CHAOS === "1";
const available = enabled && required.every(binExists);
const budgetMs = 120_000;

function recordProcess(journal: DurableJournal, role: string, identity: ProcessIdentity): void {
  journal.append("ProcessSnapshot", { role, identity });
}

function recordDeath(journal: DurableJournal, role: string, proof: ProcessDeathProof): void {
  journal.append("ProcessDeath", {
    role,
    identity: proof.identity,
    outcome: proof.outcome,
    procState: proof.procState,
  });
}

function walkFiles(root: string): string[] {
  const files: string[] = [];
  for (const entry of readdirSync(root, { withFileTypes: true })) {
    const path = join(root, entry.name);
    if (entry.isDirectory()) files.push(...walkFiles(path));
    else if (entry.isFile()) files.push(path);
  }
  return files;
}

async function waitForWal(root: string, timeoutMs: number): Promise<string> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (existsSync(root)) {
      const candidates = walkFiles(root).filter((path) => path.endsWith(".wal"));
      if (candidates.length === 1 && statSync(candidates[0]!).size > 0) return candidates[0]!;
      if (candidates.length > 1) throw new Error(`expected one session WAL, found ${candidates.join(", ")}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error(`one nonempty WAL did not appear under ${root} within ${timeoutMs}ms`);
}

async function snapshotWal(
  specimenRoot: string,
  journal: DurableJournal,
  walRoot: string,
  phase: "pre-fault" | "guard-cut" | "post-heal",
): Promise<JsonRecord> {
  const wal = await waitForWal(walRoot, 5_000);
  const fd = openSync(wal, "r+");
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  const destination = join(specimenRoot, "runtime", `wal-${phase}.bin`);
  const bytes = readFileSync(wal);
  writeDurableBytes(destination, bytes);
  const record = {
    phase,
    sourcePath: wal,
    path: relative(specimenRoot, destination),
    sha256: sha256(bytes),
    size: bytes.byteLength,
    ...summarizeRunnerWal(bytes),
  };
  journal.append("WalSnapshot", record);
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

async function startObserver(connectionFile: string, projectRoot: string, session: string): Promise<ObserverHandle> {
  const env = { ...process.env };
  delete env.SUBC_MODULE_ID;
  delete env.SUBC_LAUNCH_NONCE;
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
      "--from",
      "start",
      "--until-runs",
      "1",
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

function identityKey(identity: ProcessIdentity): string {
  return `${identity.pid}/${identity.startTicks}/${identity.executableSha256}`;
}

async function isolateUniverse(
  daemon: ProcessHandle | undefined,
  processGroupId: number | undefined,
  known: KnownProcess[],
): Promise<ProcessHandle[]> {
  const handles = new Map<string, ProcessHandle>();
  for (const process of known) handles.set(identityKey(process.handle.identity), process.handle);
  if (daemon) handles.set(identityKey(daemon.identity), daemon);
  if (processGroupId !== undefined) {
    for (const handle of snapshotProcessGroup(processGroupId, [...handles.values()])) {
      handles.set(identityKey(handle.identity), handle);
    }
  }
  if (daemon) {
    const state = readProcessState(daemon.identity.pid);
    if (state?.startTicks === daemon.identity.startTicks && !isTerminalProcessState(state)) {
      for (const handle of await freezeProcessTree(daemon, [...handles.values()])) {
        handles.set(identityKey(handle.identity), handle);
      }
    }
  }
  for (;;) {
    for (const handle of handles.values()) {
      const state = readProcessState(handle.identity.pid);
      if (!state || state.startTicks !== handle.identity.startTicks || isTerminalProcessState(state)) continue;
      if (state.state !== "T" && state.state !== "t") {
        signalHandle(handle, "SIGSTOP");
        const stopped = await waitForStopped(handle, 2_000);
        if (stopped.state !== "T" && stopped.state !== "t") throw new Error("process did not enter a stopped state");
      }
    }
    if (processGroupId === undefined) break;
    const discovered = snapshotProcessGroup(processGroupId, [...handles.values()]).filter(
      (handle) => !handles.has(identityKey(handle.identity)),
    );
    if (discovered.length === 0) break;
    for (const handle of discovered) handles.set(identityKey(handle.identity), handle);
  }
  return [...handles.values()];
}

async function containUniverse(
  containment: DurableJournal | undefined,
  daemon: ProcessHandle | undefined,
  processGroupId: number | undefined,
  known: KnownProcess[],
): Promise<ContainmentResult> {
  const roleByIdentity = new Map(known.map((process) => [identityKey(process.handle.identity), process.role]));
  if (daemon) roleByIdentity.set(identityKey(daemon.identity), "daemon");
  const handles = new Map<string, ProcessHandle>();
  for (const process of known) handles.set(identityKey(process.handle.identity), process.handle);
  if (daemon) handles.set(identityKey(daemon.identity), daemon);
  if (processGroupId !== undefined) {
    for (const handle of snapshotProcessGroup(processGroupId, [...handles.values()])) {
      handles.set(identityKey(handle.identity), handle);
    }
  }

  let treeHandles: ProcessHandle[] = [];
  const proofs = new Map<string, ProcessDeathProof>();
  try {
    if (daemon) {
      const current = readProcessState(daemon.identity.pid);
      if (current?.startTicks === daemon.identity.startTicks) {
        treeHandles = await freezeProcessTree(daemon, [...handles.values()]);
        for (const handle of treeHandles) handles.set(identityKey(handle.identity), handle);
        const treeProofs = await killFrozenTree(treeHandles);
        treeHandles.forEach((handle, index) => proofs.set(identityKey(handle.identity), treeProofs[index]!));
      }
    }

    for (;;) {
      for (const handle of handles.values()) {
        const key = identityKey(handle.identity);
        if (proofs.has(key)) continue;
        const current = readProcessState(handle.identity.pid);
        if (current?.startTicks === handle.identity.startTicks && !isTerminalProcessState(current)) {
          signalHandle(handle, "SIGKILL");
        }
        proofs.set(key, await waitForDead(handle, 5_000));
      }
      if (processGroupId === undefined) break;
      const discovered = snapshotProcessGroup(processGroupId, [...handles.values()]).filter(
        (handle) => !handles.has(identityKey(handle.identity)),
      );
      if (discovered.length === 0) break;
      for (const handle of discovered) handles.set(identityKey(handle.identity), handle);
    }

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
      treeCount: treeHandles.length,
      knownCount: known.length,
      residualCount,
      processes: processProofs,
    };
    containment?.append("TreeContainmentComplete", result);
    if (residualCount !== 0) throw new Error(`containment left ${residualCount} exact processes alive`);
    return result;
  } finally {
    const knownDescriptors = new Set(known.map((process) => process.handle.pidfd));
    if (daemon) knownDescriptors.add(daemon.pidfd);
    for (const handle of handles.values()) {
      if (knownDescriptors.has(handle.pidfd)) continue;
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
  if (!known.some((process) => identityKey(process.handle.identity) === identityKey(handle.identity))) {
    known.push({ role, handle });
    allHandles.push(handle);
  } else if (!allHandles.some((candidate) => candidate?.pidfd === handle.pidfd)) {
    allHandles.push(handle);
  }
}

function closeHandles(handles: Array<ProcessHandle | undefined>): void {
  const descriptors = new Set<number>();
  for (const handle of handles) {
    if (!handle || descriptors.has(handle.pidfd)) continue;
    descriptors.add(handle.pidfd);
    try {
      handle.close();
    } catch {
      // Process containment proof is authoritative; fd-close diagnostics are not.
    }
  }
}

describe.if(available)("local Linux chaos spike C03", () => {
  test("kills a target-local active runner and settles the same run exactly once", async () => {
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
      writeDurableJson(preflightPath, {
        status: "Passed",
        platform: process.platform,
        binaries: artifactPins,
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
    const walJournal = evidence.openSourceJournal("wal");
    const supervisorJournal = evidence.openSourceJournal("supervisor");
    const observerJournal = evidence.openSourceJournal("observer");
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
      const runnerEnv: Record<string, string> = {
        [runner.providerBaseUrlEnv]: mock.url,
        [runner.toolModuleEnv]: "aft",
      };
      rig = await Rig.start({
        tag,
        preserveOnFailure: true,
        isolatedProcessGroup: true,
        modules: [
          { moduleId: "aft", program: aftBin() },
          { moduleId: runner.moduleId, program: runner.moduleBin, env: runnerEnv },
        ],
      });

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

      const stateRoot = join(
        rig.dir,
        "runtime",
        runner.stateDirName,
        "wal",
      );
      workload = await ChaosWorkloadDriver.start({
        connectionFile: rig.connectionFile,
        projectRoot,
        session,
        moduleId: runner.moduleId,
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
        "unknown",
        10_000,
      );
      evidence.transition("PreflightPassed");
      evidence.transition("BaselineProven");

      mock.arm({ actionId, episode: 0, promptMarker: nonce, expectedTarget: target.identity });
      evidence.transition("FaultArmed");
      const tools: RunnerTool[] = [
        {
          name: "read",
          description: "Read a file.",
          input_schema: { type: "object", properties: { filePath: { type: "string" } } },
        },
      ];
      const sendParams = buildRunnerSendParams(
        sendId,
        `Use the read tool once for marker ${nonce}.`,
        tools,
      );
      const send = await workload.command<SendOutcome>("send", sendParams);
      if (send.state !== "active" || !send.run_id) throw new Error(`initial send was not active: ${JSON.stringify(send)}`);
      const runId = send.run_id;
      await mock.waitHeld(actionId, 0, 10_000);
      const sessionStatus = await workload.command<RunStatus>("session_status");
      if (sessionStatus.state !== "active") throw new Error(`session status was not Active at gate: ${JSON.stringify(sessionStatus)}`);
      evidence.transition("GateObserved");

      await snapshotWal(specimenRoot, walJournal, stateRoot, "pre-fault");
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
          const guardWal = await snapshotWal(specimenRoot, walJournal, stateRoot, "guard-cut");
          evidence.captureBoundary("workload-cut");
          evidence.captureBoundary("aimock-cut");
          return {
            activeRecordDigest: sha256(JSON.stringify(activeRecord)),
            held,
            guardWal,
          };
        },
        async (reason) => mock!.abortBeforeDelivery(actionId, 0, reason),
      );
      expect(guardWitness.held).toMatchObject({ state: "Held" });
      evidence.transition("InjectionGuardProven");
      evidence.transition("InjectionRequested");

      const activation = await guard.inject(
        () => signalHandle(target!, "SIGKILL"),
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
      mock.arm({ actionId, episode: 1, promptMarker: nonce });
      await guard.resumeParticipants();
      replacement = await waitForDirectChildHandle(rig.daemonPid, target.identity.executableSha256, 10_000, target.identity);
      registerKnownProcess(knownProcesses, allHandles, "target-replacement", replacement);
      recordProcess(processJournal, "target-replacement", replacement.identity);
      await waitForSupervisorLifecycle(
        supervisorJournal,
        ckBin(),
        rig.connectionFile,
        runner.moduleId,
        "post-heal",
        "unknown",
        15_000,
      );
      evidence.transition("HealProven");
      evidence.transition("Reconciling");

      const redrive = await workload.command<SendOutcome>("send", sendParams);
      if (redrive.state !== "active" || redrive.run_id !== runId) {
        throw new Error(`same-send redrive did not recover the same active run: ${JSON.stringify(redrive)}`);
      }
      await mock.waitHeld(actionId, 1, 10_000);
      observer = await startObserver(rig.connectionFile, projectRoot, session);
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

      const terminal = await workload.command<RunStatus>("run_status", { run_id: runId });
      if (terminal.state !== "completed") throw new Error(`run did not settle completed: ${JSON.stringify(terminal)}`);
      await workload.command("catalog");
      const daemonPost = readProcessIdentity(rig.daemonPid);
      const neighborPost = readProcessIdentity(neighbor.identity.pid);
      const targetPost = readProcessIdentity(replacement.identity.pid);
      const workloadPost = readProcessIdentity(workload.handle.identity.pid);
      recordProcess(processJournal, "daemon-post", daemonPost);
      recordProcess(processJournal, "neighbor-post", neighborPost);
      recordProcess(processJournal, "target-post", targetPost);
      recordProcess(processJournal, "workload-post", workloadPost);
      await snapshotWal(specimenRoot, walJournal, stateRoot, "post-heal");

      const toolResults = observed.events.filter((event) => event.event === "tool_result");
      expect(toolResults).toHaveLength(1);
      expect(toolResults[0]).toMatchObject({ is_error: false });
      expect(toolResults[0]?.text).toBe(`1: ${nonce}\n`);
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
      walJournal.close();
      supervisorJournal.close();
      observerJournal.close();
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
          walJournal.close();
          supervisorJournal.close();
          observerJournal.close();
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
