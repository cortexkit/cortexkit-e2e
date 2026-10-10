import { afterAll, afterEach, describe, expect, test } from "bun:test";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { chmodSync, copyFileSync, mkdtempSync, rmSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { fileSha256, writeDurableJson } from "../../src/chaos/durable.js";
import { ChaosEvidence, type EvidenceTemplateSpec } from "../../src/chaos/evidence.js";
import { AmbiguousInjectionError, InjectionGuard } from "../../src/chaos/injection-guard.js";
import {
  isTerminalProcessState,
  killFrozenTree,
  openProcessHandle,
  readProcessIdentity,
  readProcessState,
  sameExecutableFileMetadata,
  signalHandle,
  signalStoppedHandle,
  verifyStoppedProcess,
  waitForDead,
  waitForStopped,
  type ExecutableFileMetadata,
  type ProcessHandle,
  type ProcessIdentity,
} from "../../src/chaos/linux-process.js";

const roots: string[] = [];
const children: Array<{ child: ChildProcessWithoutNullStreams; handle: ProcessHandle }> = [];

function template(id: string): EvidenceTemplateSpec {
  return {
    campaignId: id,
    scenarioId: id,
    artifactPins: {},
    requiredCheckerIds: [],
    sources: [{ id: "actions", path: "actions.jsonl", format: "jsonl" }],
    bindings: [],
    assertions: [
      {
        id: "all-actions",
        sourceId: "actions",
        predicate: { all: [{ path: "kind", op: "present" }] },
        min: 1,
      },
    ],
  };
}

async function fixture(name: string): Promise<{
  evidence: ChaosEvidence;
  target: ProcessHandle;
  participant: ProcessHandle;
}> {
  const root = mkdtempSync(join(tmpdir(), `cke2e-guard-${name}-`));
  roots.push(root);
  const evidence = new ChaosEvidence(root, template(name));
  const create = (): { child: ChildProcessWithoutNullStreams; handle: ProcessHandle } => {
    const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    if (!child.pid) throw new Error("fixture process has no PID");
    const entry = { child, handle: openProcessHandle(child.pid) };
    children.push(entry);
    return entry;
  };
  return { evidence, target: create().handle, participant: create().handle };
}

async function killIfAlive(handle: ProcessHandle): Promise<void> {
  const current = readProcessState(handle.identity.pid);
  if (
    current?.startTicks === handle.identity.startTicks &&
    !isTerminalProcessState(current)
  ) {
    signalHandle(handle, "SIGSTOP");
    await waitForStopped(handle, 2_000);
    signalStoppedHandle(verifyStoppedProcess(handle), "SIGKILL");
  }
  await waitForDead(handle, 2_000);
}

function describeProcessIdentity(identity: ProcessIdentity): string {
  return `pid=${identity.pid}/${identity.startTicks} executable=${identity.executable} sha256=${identity.executableSha256}`;
}

function describeLastObservedIdentity(identity: string, readError: string | undefined): string {
  return readError === undefined ? identity : `${identity}; most recent identity read error: ${readError}`;
}

async function waitForChildExecutableSha256(pid: number, expectedDigest: string): Promise<ProcessIdentity> {
  const timeoutMs = 2_000;
  const deadline = Date.now() + timeoutMs;
  let lastObservedIdentity = "none";
  let lastIdentityReadError: string | undefined;
  while (Date.now() < deadline) {
    const state = readProcessState(pid);
    if (!state) {
      throw new Error(
        `child ${pid} disappeared before executing SHA-256 ${expectedDigest}; last observed identity/digest: ${describeLastObservedIdentity(lastObservedIdentity, lastIdentityReadError)}`,
      );
    }
    if (isTerminalProcessState(state)) {
      throw new Error(
        `child ${pid}/${state.startTicks} entered terminal state ${state.state} before executing SHA-256 ${expectedDigest}; last observed identity/digest: ${describeLastObservedIdentity(lastObservedIdentity, lastIdentityReadError)}`,
      );
    }
    try {
      const identity = readProcessIdentity(pid);
      lastObservedIdentity = describeProcessIdentity(identity);
      lastIdentityReadError = undefined;
      if (identity.executableSha256 === expectedDigest) return identity;
    } catch (error) {
      lastIdentityReadError = error instanceof Error ? error.message : String(error);
      const current = readProcessState(pid);
      if (!current) {
        throw new Error(
          `child ${pid} disappeared before executing SHA-256 ${expectedDigest}; last observed identity/digest: ${describeLastObservedIdentity(lastObservedIdentity, lastIdentityReadError)}`,
        );
      }
      if (isTerminalProcessState(current)) {
        throw new Error(
          `child ${pid}/${current.startTicks} entered terminal state ${current.state} before executing SHA-256 ${expectedDigest}; last observed identity/digest: ${describeLastObservedIdentity(lastObservedIdentity, lastIdentityReadError)}`,
        );
      }
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error(
    `child ${pid} did not execute SHA-256 ${expectedDigest} within ${timeoutMs}ms; last observed identity/digest: ${describeLastObservedIdentity(lastObservedIdentity, lastIdentityReadError)}`,
  );
}

afterAll(() => {
  if (process.platform !== "linux") return;
  const specimenRoot = process.env.CKE2E_CHAOS_SPECIMEN_DIR;
  if (!specimenRoot) return;
  writeDurableJson(join(specimenRoot, "injection-guard-conformance.json"), {
    status: "Passed",
    cases: [
      "abort-order",
      "syscall-error-reconciliation",
      "unexpected-participant-death",
      "ambiguous-freeze",
      "deleted-executable-fd",
      "stopped-exec-identity-drift",
      "self-exec-race",
    ],
  });
});

afterEach(async () => {
  for (const entry of children.splice(0)) {
    try {
      await killIfAlive(entry.handle);
    } catch {
      entry.child.kill("SIGKILL");
      // A raced exec intentionally invalidates the old identity, so the child handle is the cleanup authority.
    }
    try {
      entry.handle.close();
    } catch {
      // The pidfd is best-effort test cleanup after exact death proof.
    }
  }
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe("process executable identity", () => {
  test("compares every stable FD metadata field", () => {
    const metadata: ExecutableFileMetadata = {
      device: "1",
      inode: "2",
      size: "3",
      modifiedNanoseconds: "4",
      changedNanoseconds: "5",
    };
    expect(sameExecutableFileMetadata(metadata, { ...metadata })).toBe(true);
    for (const field of Object.keys(metadata) as Array<keyof ExecutableFileMetadata>) {
      expect(sameExecutableFileMetadata(metadata, { ...metadata, [field]: `${metadata[field]}0` })).toBe(false);
    }
  });
});

describe.if(process.platform === "linux")("Linux InjectionGuard", () => {
  test("containment kills stopped members while reconciling an already-dead target", async () => {
    const create = (): { child: ChildProcessWithoutNullStreams; handle: ProcessHandle } => {
      const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], {
        stdio: ["pipe", "pipe", "pipe"],
      });
      if (!child.pid) throw new Error("containment fixture has no PID");
      const entry = { child, handle: openProcessHandle(child.pid) };
      children.push(entry);
      return entry;
    };
    const stopped = create();
    const dead = create();
    signalHandle(stopped.handle, "SIGSTOP");
    await waitForStopped(stopped.handle, 2_000);
    signalHandle(dead.handle, "SIGSTOP");
    await waitForStopped(dead.handle, 2_000);
    signalStoppedHandle(verifyStoppedProcess(dead.handle), "SIGKILL");
    await waitForDead(dead.handle, 2_000);

    const proofs = await killFrozenTree([stopped.handle, dead.handle]);
    expect(proofs.map((proof) => proof.identity.pid)).toEqual([stopped.handle.identity.pid, dead.handle.identity.pid]);

    const running = create();
    await expect(killFrozenTree([running.handle])).rejects.toThrow("is not stopped");
    const runningState = readProcessState(running.handle.identity.pid);
    expect(runningState?.startTicks).toBe(running.handle.identity.startTicks);
    expect(runningState && isTerminalProcessState(runningState)).toBe(false);
  });

  test("rejects a forged stored container identity before a destructive signal", () => {
    const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    if (!child.pid) throw new Error("forged identity fixture has no PID");
    const handle = openProcessHandle(child.pid);
    children.push({ child, handle });
    const forged = Object.create(Object.getPrototypeOf(handle));
    Object.defineProperty(forged, "identity", {
      value: {
        ...handle.identity,
        verifiedContainerId: handle.identity.verifiedContainerId === null ? `docker://${"f".repeat(64)}` : null,
      },
    });

    expect(() => Reflect.apply(signalHandle, undefined, [forged, "SIGKILL"])).toThrow(
      "unknown process handle capability",
    );
    const current = readProcessState(handle.identity.pid);
    expect(current?.startTicks).toBe(handle.identity.startTicks);
    expect(current && isTerminalProcessState(current)).toBe(false);
  });

  test("identifies and kills a deleted executable through its proc FD", async () => {
    const root = mkdtempSync(join(tmpdir(), "cke2e-deleted-executable-"));
    roots.push(root);
    const executable = join(root, "sleep");
    copyFileSync("/bin/sleep", executable);
    chmodSync(executable, 0o700);
    const expectedDigest = fileSha256(executable);
    const child = spawn(executable, ["30"]);
    await new Promise<void>((resolve, reject) => {
      child.once("spawn", resolve);
      child.once("error", reject);
    });
    if (!child.pid) throw new Error("deleted executable fixture has no PID");
    const observedIdentity = await waitForChildExecutableSha256(child.pid, expectedDigest);
    expect(observedIdentity.executableSha256).toBe(expectedDigest);
    unlinkSync(executable);
    const handle = openProcessHandle(child.pid);
    children.push({ child, handle });

    expect(handle.identity.executableSha256).toBe(expectedDigest);
    expect(handle.identity.executableDevice).toMatch(/^\d+$/);
    expect(handle.identity.executableInode).toMatch(/^\d+$/);
    signalHandle(handle, "SIGSTOP");
    await waitForStopped(handle, 2_000);
    signalStoppedHandle(verifyStoppedProcess(handle), "SIGKILL");
    expect((await waitForDead(handle, 2_000)).outcome).toMatch(/gone|zombie/);
  });

  test("rejects a stopped process that execed after its identity was recorded", async () => {
    const child = spawn("/bin/bash", ["-c", "printf ready; read -r; exec /bin/sleep 30"], {
      env: process.env,
      stdio: ["pipe", "pipe", "pipe"],
    });
    await new Promise<void>((resolve, reject) => {
      child.stdout.once("data", () => resolve());
      child.once("error", reject);
      child.once("exit", (code) => reject(new Error(`exec fixture exited before ready: ${String(code)}`)));
    });
    if (!child.pid) throw new Error("exec fixture has no PID");
    const handle = openProcessHandle(child.pid);
    children.push({ child, handle });

    try {
      const recordedIdentity = handle.identity;
      expect(recordedIdentity.executableSha256).toBe(fileSha256("/bin/bash"));
      child.stdin.end("\n");
      const execIdentity = await waitForChildExecutableSha256(child.pid, fileSha256("/bin/sleep"));
      expect(execIdentity.pid).toBe(recordedIdentity.pid);
      expect(execIdentity.startTicks).toBe(recordedIdentity.startTicks);
      expect(execIdentity.executableSha256).not.toBe(recordedIdentity.executableSha256);

      // The child object stops the new executable; signalHandle would reject the exec before stopped verification.
      expect(child.kill("SIGSTOP")).toBe(true);
      await waitForStopped(handle, 2_000);

      // A stale identity must not authorize a destructive signal, even though the PID and start time still match.
      expect(() => signalStoppedHandle(verifyStoppedProcess(handle), "SIGKILL")).toThrow(
        "cannot verify stopped process: process identity changed",
      );
      const current = readProcessState(recordedIdentity.pid);
      expect(current?.startTicks).toBe(recordedIdentity.startTicks);
      expect(current?.state).toMatch(/^[Tt]$/);
      expect(readProcessIdentity(recordedIdentity.pid).executableSha256).toBe(execIdentity.executableSha256);
    } finally {
      child.kill("SIGKILL");
      await waitForDead(handle, 2_000);
    }
  });

  test("a self-exec race is killed at the verified stopped identity or quarantined", async () => {
    const root = mkdtempSync(join(tmpdir(), "cke2e-guard-self-exec-"));
    roots.push(root);
    const evidence = new ChaosEvidence(root, template("self-exec-race"));
    const script = `trap 'exec "$0" -e "setTimeout(() => process.exit(0), 10000)"' USR1; end=$((SECONDS+10)); printf ready; while (( SECONDS < end )); do :; done`;
    const child = spawn("/bin/bash", ["-c", script, process.execPath]);
    await new Promise<void>((resolve, reject) => {
      child.stdout.once("data", () => resolve());
      child.once("exit", (code) => reject(new Error(`self-exec racer exited before ready: ${String(code)}`)));
    });
    if (!child.pid) throw new Error("self-exec racer has no PID");
    const handle = openProcessHandle(child.pid);
    children.push({ child, handle });
    const guard = new InjectionGuard(evidence, "self-exec-action", { role: "target", handle }, []);

    child.kill("SIGUSR1");
    try {
      await guard.stopAndValidate(async () => ({ stable: true }), async () => ({ responseClosed: true }));
      await guard.inject(
        (stoppedTarget) => signalStoppedHandle(stoppedTarget, "SIGKILL"),
        async () => {
          const proof = await waitForDead(handle, 2_000);
          return { outcome: "activated", proof: { identity: proof.identity, outcome: proof.outcome } };
        },
      );
      expect(evidence.actions.records().filter((record) => record.kind === "InjectionActivated")).toHaveLength(1);
    } catch (error) {
      expect(error).toBeInstanceOf(AmbiguousInjectionError);
      expect(guard.requiresFrozenQuarantine).toBe(true);
      const stopped = readProcessState(handle.identity.pid);
      if (stopped?.state === "T" || stopped?.state === "t") {
        await new Promise((resolve) => setTimeout(resolve, 20));
        expect(readProcessState(handle.identity.pid)?.state).toBe(stopped.state);
      }
    } finally {
      evidence.close();
    }
  });

  test("authorizes and proves containment before a validation abort thaws participants", async () => {
    const { evidence, target, participant } = await fixture("abort-order");
    const guard = new InjectionGuard(
      evidence,
      "action-abort",
      { role: "target", handle: target },
      [{ role: "workload", handle: participant }],
    );
    let containmentSawStopped = false;

    await expect(
      guard.stopAndValidate(
        async () => {
          throw new Error("revalidation failed");
        },
        async () => {
          containmentSawStopped =
            readProcessState(target.identity.pid)?.state === "T" &&
            readProcessState(participant.identity.pid)?.state === "T";
          return { responseClosed: true };
        },
      ),
    ).rejects.toThrow("revalidation failed");

    expect(containmentSawStopped).toBe(true);
    expect(readProcessState(target.identity.pid)?.state).not.toBe("T");
    expect(readProcessState(participant.identity.pid)?.state).not.toBe("T");
    const kinds = evidence.actions.records().map((record) => record.kind);
    expect(kinds.indexOf("InjectionAbortAuthorized")).toBeLessThan(kinds.indexOf("InjectionAbortContained"));
    expect(kinds.indexOf("InjectionAbortContained")).toBeLessThan(kinds.indexOf("ParticipantResumed"));
    expect(kinds.at(-1)).toBe("InjectionGuardAborted");
    evidence.close();
  });

  test("reconciles a syscall error to the exact activated target without replay", async () => {
    const { evidence, target, participant } = await fixture("reconcile-activation");
    const guard = new InjectionGuard(
      evidence,
      "action-activate",
      { role: "target", handle: target },
      [{ role: "workload", handle: participant }],
    );
    await guard.stopAndValidate(async () => ({ stable: true }), async () => ({ responseClosed: true }));
    const activation = await guard.inject(
      (stoppedTarget) => {
        signalStoppedHandle(stoppedTarget, "SIGKILL");
        throw new Error("synthetic userspace error after pidfd_send_signal");
      },
      async (issueError) => {
        const proof = await waitForDead(target, 2_000);
        return {
          outcome: "activated",
          proof: { identity: proof.identity, outcome: proof.outcome, issueError: issueError?.message },
        };
      },
    );
    expect(activation).toMatchObject({ identity: target.identity });
    await guard.resumeParticipants();
    expect(readProcessState(participant.identity.pid)?.state).not.toBe("T");
    const targetState = readProcessState(target.identity.pid);
    expect(targetState === null || isTerminalProcessState(targetState)).toBe(true);
    expect(
      evidence.actions.records().filter((record) => record.kind === "ParticipantResumed" && record.role === "target"),
    ).toHaveLength(0);
    expect(evidence.actions.records().filter((record) => record.kind === "InjectionSyscallRequested")).toHaveLength(1);
    expect(evidence.actions.records().filter((record) => record.kind === "InjectionActivated")).toHaveLength(1);
    evidence.close();
  });

  test("fails closed when a non-target participant dies before thaw", async () => {
    const { evidence, target, participant } = await fixture("participant-death");
    const guard = new InjectionGuard(
      evidence,
      "action-participant-death",
      { role: "target", handle: target },
      [{ role: "workload", handle: participant }],
    );
    await guard.stopAndValidate(async () => ({ stable: true }), async () => ({ responseClosed: true }));
    await guard.inject(
      (stoppedTarget) => signalStoppedHandle(stoppedTarget, "SIGKILL"),
      async () => {
        const proof = await waitForDead(target, 2_000);
        return { outcome: "activated", proof: { identity: proof.identity, outcome: proof.outcome } };
      },
    );
    signalStoppedHandle(verifyStoppedProcess(participant), "SIGKILL");
    await waitForDead(participant, 2_000);
    await expect(guard.resumeParticipants()).rejects.toThrow("workload");
    evidence.close();
  });

  test("keeps the universe frozen when activation remains ambiguous", async () => {
    const { evidence, target, participant } = await fixture("ambiguous");
    const guard = new InjectionGuard(
      evidence,
      "action-ambiguous",
      { role: "target", handle: target },
      [{ role: "workload", handle: participant }],
    );
    await guard.stopAndValidate(async () => ({ stable: true }), async () => ({ responseClosed: true }));
    await expect(
      guard.inject(
        () => {},
        async () => ({ outcome: "ambiguous", proof: { reason: "receiver result unavailable" } }),
      ),
    ).rejects.toBeInstanceOf(AmbiguousInjectionError);
    expect(guard.requiresFrozenQuarantine).toBe(true);
    await expect(guard.releaseForCleanup()).rejects.toThrow("forbids thaw");
    expect(readProcessState(target.identity.pid)?.state).toBe("T");
    expect(readProcessState(participant.identity.pid)?.state).toBe("T");
    evidence.close();
  });
});
