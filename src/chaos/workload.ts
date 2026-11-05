import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { fileURLToPath } from "node:url";
import { stripSupervisedIdentity } from "../supervised-identity.js";

import {
  isTerminalProcessState,
  openProcessHandle,
  readProcessState,
  signalHandle,
  signalStoppedHandle,
  verifyStoppedProcess,
  waitForDead,
  waitForStopped,
  type ProcessDeathProof,
  type ProcessHandle,
  type ProcessIdentity,
  type ProcessState,
} from "./linux-process.js";

interface DriverMessage {
  event: "ready" | "result" | "error";
  pid?: number;
  id?: number;
  result?: unknown;
  error?: string;
}

interface PendingCommand {
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

const CLEANUP_TIMEOUT_MS = 2_000;

class AmbiguousWorkloadCleanupError extends Error {
  constructor(
    readonly retainedIdentity: ProcessIdentity,
    readonly observedState: ProcessState,
    errors: unknown[],
  ) {
    super(
      `workload cleanup is ambiguous for retained identity ${JSON.stringify(retainedIdentity)}; ` +
        `process remains in state ${observedState.state}`,
      { cause: new AggregateError(errors, "exact workload cleanup attempts failed") },
    );
  }
}

function isEndedIdentity(identity: ProcessIdentity, state: ProcessState | null): boolean {
  return !state || state.startTicks !== identity.startTicks || isTerminalProcessState(state);
}

async function proveEndedIdentity(
  handle: ProcessHandle,
  identity: ProcessIdentity,
): Promise<ProcessDeathProof | undefined> {
  if (!isEndedIdentity(identity, readProcessState(identity.pid))) return undefined;
  return waitForDead(handle, CLEANUP_TIMEOUT_MS);
}

export async function stopAndKillExactProcess(handle: ProcessHandle): Promise<ProcessDeathProof> {
  const identity = handle.identity;
  const endedBeforeStop = await proveEndedIdentity(handle, identity);
  if (endedBeforeStop) return endedBeforeStop;

  const errors: unknown[] = [];
  try {
    signalHandle(handle, "SIGSTOP");
    await waitForStopped(handle, CLEANUP_TIMEOUT_MS);
    signalStoppedHandle(verifyStoppedProcess(handle), "SIGKILL");
    return await waitForDead(handle, CLEANUP_TIMEOUT_MS);
  } catch (error) {
    errors.push(error);
  }

  const endedAfterFailure = await proveEndedIdentity(handle, identity);
  if (endedAfterFailure) return endedAfterFailure;

  let current = readProcessState(identity.pid);
  if (isEndedIdentity(identity, current)) return waitForDead(handle, CLEANUP_TIMEOUT_MS);
  if (!current) return waitForDead(handle, CLEANUP_TIMEOUT_MS);
  if (current.state === "T" || current.state === "t") {
    try {
      signalStoppedHandle(verifyStoppedProcess(handle), "SIGKILL");
      return await waitForDead(handle, CLEANUP_TIMEOUT_MS);
    } catch (error) {
      errors.push(error);
    }
    const endedAfterRetry = await proveEndedIdentity(handle, identity);
    if (endedAfterRetry) return endedAfterRetry;
    current = readProcessState(identity.pid);
    if (isEndedIdentity(identity, current)) return waitForDead(handle, CLEANUP_TIMEOUT_MS);
    if (!current) return waitForDead(handle, CLEANUP_TIMEOUT_MS);
  }

  try {
    signalHandle(handle, "SIGCONT");
  } catch (error) {
    errors.push(error);
    const endedBeforeNaturalWait = await proveEndedIdentity(handle, identity);
    if (endedBeforeNaturalWait) return endedBeforeNaturalWait;
  }

  try {
    return await waitForDead(handle, CLEANUP_TIMEOUT_MS);
  } catch (error) {
    errors.push(error);
  }

  const endedAfterNaturalWait = await proveEndedIdentity(handle, identity);
  if (endedAfterNaturalWait) return endedAfterNaturalWait;
  current = readProcessState(identity.pid);
  if (isEndedIdentity(identity, current)) return waitForDead(handle, CLEANUP_TIMEOUT_MS);
  if (!current) return waitForDead(handle, CLEANUP_TIMEOUT_MS);
  if (current.state === "T" || current.state === "t") {
    try {
      signalHandle(handle, "SIGCONT");
      return await waitForDead(handle, CLEANUP_TIMEOUT_MS);
    } catch (error) {
      errors.push(error);
    }
    const endedAfterFinalResume = await proveEndedIdentity(handle, identity);
    if (endedAfterFinalResume) return endedAfterFinalResume;
    current = readProcessState(identity.pid);
    if (isEndedIdentity(identity, current)) return waitForDead(handle, CLEANUP_TIMEOUT_MS);
    if (!current) return waitForDead(handle, CLEANUP_TIMEOUT_MS);
  }
  throw new AmbiguousWorkloadCleanupError(identity, current, errors);
}

export interface ChaosWorkloadOptions {
  connectionFile: string;
  projectRoot: string;
  session: string;
  moduleId: string;
  sendModuleId: string;
  journalPath: string;
}

export class ChaosWorkloadDriver {
  readonly handle: ProcessHandle;

  private readonly pending = new Map<number, PendingCommand>();
  private nextCommand = 1;
  private stdoutBuffer = "";
  private stderr = "";
  private exited = false;
  private readonly readyPromise: Promise<number>;
  private resolveReady!: (pid: number) => void;
  private rejectReady!: (error: Error) => void;

  private constructor(private readonly child: ChildProcessWithoutNullStreams, handle: ProcessHandle) {
    this.handle = handle;
    this.readyPromise = new Promise<number>((resolve, reject) => {
      this.resolveReady = resolve;
      this.rejectReady = reject;
    });
    child.stdout.on("data", (chunk: Buffer) => this.onStdout(chunk));
    child.stderr.on("data", (chunk: Buffer) => (this.stderr += chunk.toString()));
    child.once("exit", (code, signal) => {
      this.exited = true;
      const error = new Error(
        `chaos workload exited code=${code ?? "none"} signal=${signal ?? "none"}${this.stderr ? `\nstderr:\n${this.stderr}` : ""}`,
      );
      this.rejectReady(error);
      for (const pending of this.pending.values()) {
        clearTimeout(pending.timer);
        pending.reject(error);
      }
      this.pending.clear();
    });
  }

  static async start(options: ChaosWorkloadOptions): Promise<ChaosWorkloadDriver> {
    const script = fileURLToPath(new URL("../../scripts/chaos-workload.ts", import.meta.url));
    const env = stripSupervisedIdentity({ ...process.env });
    const child = spawn(
      process.execPath,
      [
        script,
        "--connection-file",
        options.connectionFile,
        "--project-root",
        options.projectRoot,
        "--session",
        options.session,
        "--module-id",
        options.moduleId,
        "--send-module-id",
        options.sendModuleId,
        "--journal",
        options.journalPath,
      ],
      { env, stdio: ["pipe", "pipe", "pipe"] },
    );

    if (!child.pid) {
      child.stdin.end();
      throw new Error("chaos workload process has no PID");
    }
    let handle: ProcessHandle;
    try {
      handle = openProcessHandle(child.pid);
    } catch (error) {
      child.stdin.end();
      await Promise.race([
        new Promise<void>((resolve) => child.once("close", () => resolve())),
        new Promise<void>((resolve) => setTimeout(resolve, 2_000)),
      ]);
      throw error;
    }
    const driver = new ChaosWorkloadDriver(child, handle);
    try {
      const ready = await Promise.race([
        driver.readyPromise,
        new Promise<never>((_, reject) =>
          setTimeout(() => reject(new Error("chaos workload did not become ready within 15s")), 15_000),
        ),
      ]);
      if (child.pid !== ready) throw new Error(`chaos workload reported PID ${ready}, spawned PID is ${child.pid}`);
      return driver;
    } catch (readinessError) {
      const cleanupErrors: unknown[] = [];
      try {
        child.stdin.end();
      } catch (error) {
        cleanupErrors.push(error);
      }
      try {
        await stopAndKillExactProcess(handle);
      } catch (error) {
        cleanupErrors.push(error);
      } finally {
        handle.close();
      }
      if (cleanupErrors.length > 0) {
        throw new AggregateError(
          [readinessError, ...cleanupErrors],
          "chaos workload readiness failed and exact cleanup did not complete",
          { cause: readinessError },
        );
      }
      throw readinessError;
    }
  }

  command<T>(op: "send" | "session_status" | "run_status" | "catalog", params?: unknown): Promise<T> {
    if (this.exited) return Promise.reject(new Error("chaos workload has exited"));
    const id = this.nextCommand++;
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`chaos workload command ${op}/${id} did not settle within 35s`));
      }, 35_000);
      this.pending.set(id, {
        resolve: (value) => resolve(value as T),
        reject,
        timer,
      });
      this.child.stdin.write(`${JSON.stringify({ id, op, params })}\n`);
    });
  }

  async close(): Promise<ProcessDeathProof> {
    if (!this.exited) {
      const exited = new Promise<void>((resolve) => this.child.once("exit", () => resolve()));
      try {
        await this.sendClose();
      } finally {
        this.child.stdin.end();
      }
      if (!this.exited) {
        await new Promise<void>((resolve, reject) => {
          const timer = setTimeout(
            () => reject(new Error("chaos workload did not exit within 2s after close")),
            2_000,
          );
          void exited.then(() => {
            clearTimeout(timer);
            resolve();
          });
        });
      }
    }
    return waitForDead(this.handle, 2_000);
  }

  private sendClose(): Promise<void> {
    const id = this.nextCommand++;
    return new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error("chaos workload close did not settle within 5s"));
      }, 5_000);
      this.pending.set(id, {
        resolve: () => resolve(),
        reject,
        timer,
      });
      this.child.stdin.write(`${JSON.stringify({ id, op: "close" })}\n`);
    });
  }

  private onStdout(chunk: Buffer): void {
    this.stdoutBuffer += chunk.toString();
    for (;;) {
      const newline = this.stdoutBuffer.indexOf("\n");
      if (newline < 0) return;
      const line = this.stdoutBuffer.slice(0, newline);
      this.stdoutBuffer = this.stdoutBuffer.slice(newline + 1);
      if (line.trim().length === 0) continue;
      const message = JSON.parse(line) as DriverMessage;
      if (message.event === "ready" && typeof message.pid === "number") {
        this.resolveReady(message.pid);
        continue;
      }
      if ((message.event !== "result" && message.event !== "error") || typeof message.id !== "number") continue;
      const pending = this.pending.get(message.id);
      if (!pending) continue;
      this.pending.delete(message.id);
      clearTimeout(pending.timer);
      if (message.event === "error") pending.reject(new Error(message.error ?? "chaos workload command failed"));
      else pending.resolve(message.result);
    }
  }
}
