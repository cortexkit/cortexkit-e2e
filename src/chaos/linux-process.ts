import { readFileSync, readlinkSync, readdirSync } from "node:fs";

import { dlopen, FFIType, read, type Pointer } from "bun:ffi";

import { fileSha256 } from "./durable.js";

export interface ProcessIdentity {
  pid: number;
  startTicks: string;
  executable: string;
  executableSha256: string;
}

export interface ProcessState {
  pid: number;
  startTicks: string;
  state: string;
  processGroup: number;
}

const deathProofBrand: unique symbol = Symbol("ProcessDeathProof");

export interface ProcessDeathProof {
  readonly identity: ProcessIdentity;
  readonly outcome: "gone" | "zombie" | "pid_reused";
  readonly procState?: string;
  readonly [deathProofBrand]: true;
}

export interface ProcessHandle {
  readonly identity: ProcessIdentity;
  readonly pidfd: number;
  close(): void;
}

const SIGNAL_NUMBERS: Record<"SIGKILL" | "SIGSTOP" | "SIGCONT" | "SIGTERM", number> = {
  SIGKILL: 9,
  SIGTERM: 15,
  SIGCONT: 18,
  SIGSTOP: 19,
};

let libc: ReturnType<typeof openLibc> | undefined;

function requireLinux(): void {
  if (process.platform !== "linux") {
    throw new Error(`Linux /proc and pidfd process identity are required, got ${process.platform}`);
  }
}

function openLibc() {
  requireLinux();
  return dlopen("libc.so.6", {
    pidfd_open: { args: [FFIType.i32, FFIType.u32], returns: FFIType.i32 },
    pidfd_send_signal: {
      args: [FFIType.i32, FFIType.i32, FFIType.ptr, FFIType.u32],
      returns: FFIType.i32,
    },
    close: { args: [FFIType.i32], returns: FFIType.i32 },
    __errno_location: { args: [], returns: FFIType.ptr },
  });
}

function linuxLibc(): ReturnType<typeof openLibc> {
  libc ??= openLibc();
  return libc;
}

function errnoMessage(operation: string): Error {
  const pointer = linuxLibc().symbols.__errno_location() as Pointer;
  const errno = read.i32(pointer, 0);
  return new Error(`${operation} failed with errno ${errno}`);
}

function parseProcStat(pid: number, stat: string): ProcessState {
  const close = stat.lastIndexOf(")");
  if (close < 0) throw new Error(`invalid /proc/${pid}/stat`);
  const fields = stat.slice(close + 2).trim().split(/\s+/);
  const state = fields[0];
  const processGroup = Number(fields[2]);
  const startTicks = fields[19];
  if (!state || !Number.isInteger(processGroup) || !startTicks) throw new Error(`incomplete /proc/${pid}/stat`);
  return { pid, state, processGroup, startTicks };
}

export function readProcessState(pid: number): ProcessState | null {
  requireLinux();
  try {
    return parseProcStat(pid, readFileSync(`/proc/${pid}/stat`, "utf8"));
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ESRCH") return null;
    throw error;
  }
}

export function readProcessIdentity(pid: number): ProcessIdentity {
  const state = readProcessState(pid);
  if (!state) throw new Error(`process ${pid} does not exist`);
  const executable = readlinkSync(`/proc/${pid}/exe`);
  return {
    pid,
    startTicks: state.startTicks,
    executable,
    executableSha256: fileSha256(executable),
  };
}

export function openProcessHandle(pid: number): ProcessHandle {
  const identity = readProcessIdentity(pid);
  const descriptor = linuxLibc().symbols.pidfd_open(pid, 0);
  if (descriptor < 0) throw errnoMessage(`pidfd_open(${pid})`);

  try {
    const confirmed = readProcessIdentity(pid);
    if (
      confirmed.startTicks !== identity.startTicks ||
      confirmed.executableSha256 !== identity.executableSha256
    ) {
      throw new Error(`process ${pid} changed identity while opening pidfd`);
    }
  } catch (error) {
    linuxLibc().symbols.close(descriptor);
    throw error;
  }

  let closed = false;
  return {
    identity,
    pidfd: descriptor,
    close(): void {
      if (closed) return;
      if (linuxLibc().symbols.close(descriptor) !== 0) throw errnoMessage(`close(pidfd ${descriptor})`);
      closed = true;
    },
  };
}

export function isProcessDeathProof(value: unknown): value is ProcessDeathProof {
  return value !== null && typeof value === "object" && (value as Partial<ProcessDeathProof>)[deathProofBrand] === true;
}

export function readDirectChildren(pid: number): number[] {
  requireLinux();
  const children = new Set<number>();
  for (const entry of readdirSync(`/proc/${pid}/task`, { withFileTypes: true })) {
    if (!entry.isDirectory() || !/^\d+$/.test(entry.name)) continue;
    const path = `/proc/${pid}/task/${entry.name}/children`;
    let text: string;
    try {
      text = readFileSync(path, "utf8");
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "ENOENT" || code === "ESRCH") continue;
      throw error;
    }
    for (const raw of text.trim().split(/\s+/)) {
      if (/^\d+$/.test(raw)) children.add(Number(raw));
    }
  }
  return [...children].sort((a, b) => a - b);
}

export function isTerminalProcessState(state: ProcessState): boolean {
  return state.state === "Z" || state.state === "X" || state.state === "x";
}

export function readProcessGroupStates(processGroup: number): ProcessState[] {
  requireLinux();
  const states: ProcessState[] = [];
  for (const entry of readdirSync("/proc", { withFileTypes: true })) {
    if (!entry.isDirectory() || !/^\d+$/.test(entry.name)) continue;
    const state = readProcessState(Number(entry.name));
    if (state?.processGroup === processGroup) states.push(state);
  }
  return states;
}

export function snapshotProcessGroup(processGroup: number, existing: ProcessHandle[] = []): ProcessHandle[] {
  const handles = new Map(existing.map((handle) => [identityKey(handle.identity), handle]));
  for (const state of readProcessGroupStates(processGroup)) {
    const alreadyKnown = [...handles.values()].some(
      (handle) => handle.identity.pid === state.pid && handle.identity.startTicks === state.startTicks,
    );
    if (alreadyKnown || isTerminalProcessState(state)) continue;
    try {
      const handle = openProcessHandle(state.pid);
      handles.set(identityKey(handle.identity), handle);
    } catch (error) {
      const current = readProcessState(state.pid);
      if (current?.processGroup === processGroup && !isTerminalProcessState(current)) throw error;
    }
  }
  return [...handles.values()];
}

function identityKey(identity: ProcessIdentity): string {
  return `${identity.pid}/${identity.startTicks}/${identity.executableSha256}`;
}



export async function freezeProcessTree(root: ProcessHandle, existing: ProcessHandle[] = []): Promise<ProcessHandle[]> {
  const handles = new Map<number, ProcessHandle>(existing.map((handle) => [handle.identity.pid, handle]));
  handles.set(root.identity.pid, root);
  const stopped = new Set<number>();

  for (;;) {
    for (const handle of handles.values()) {
      if (stopped.has(handle.identity.pid)) continue;
      try {
        const state = readProcessState(handle.identity.pid);
        if (state && state.startTicks === handle.identity.startTicks && !isTerminalProcessState(state)) {
          signalHandle(handle, "SIGSTOP");
          await waitForStopped(handle, 2_000);
        }
      } catch (error) {
        const current = readProcessState(handle.identity.pid);
        if (current && current.startTicks === handle.identity.startTicks && !isTerminalProcessState(current)) throw error;
      }
      stopped.add(handle.identity.pid);
    }

    let discovered = false;
    for (const handle of [...handles.values()]) {
      const current = readProcessState(handle.identity.pid);
      if (!current || current.startTicks !== handle.identity.startTicks) continue;
      for (const childPid of readDirectChildren(handle.identity.pid)) {
        if (handles.has(childPid)) continue;
        try {
          handles.set(childPid, openProcessHandle(childPid));
          discovered = true;
        } catch (error) {
          const currentChild = readProcessState(childPid);
          if (currentChild && !isTerminalProcessState(currentChild)) throw error;
        }
      }
    }
    if (!discovered) return [...handles.values()];
  }
}

export async function killFrozenTree(handles: ProcessHandle[]): Promise<ProcessDeathProof[]> {
  const proofs: ProcessDeathProof[] = [];
  for (const handle of [...handles].reverse()) {
    const current = readProcessState(handle.identity.pid);
    if (current && current.startTicks === handle.identity.startTicks && !isTerminalProcessState(current)) {
      signalHandle(handle, "SIGKILL");
    }
  }
  for (const handle of handles) proofs.push(await waitForDead(handle, 5_000));
  return proofs;
}

export async function waitForDirectChildHandle(
  parentPid: number,
  executableSha256: string,
  timeoutMs: number,
  exclude?: ProcessIdentity,
): Promise<ProcessHandle> {
  const deadline = Date.now() + timeoutMs;
  let last = "no matching child";
  while (Date.now() < deadline) {
    for (const pid of readDirectChildren(parentPid)) {
      let handle: ProcessHandle | undefined;
      try {
        handle = openProcessHandle(pid);
        const identity = handle.identity;
        if (identity.executableSha256 !== executableSha256) {
          handle.close();
          continue;
        }
        if (exclude && identity.pid === exclude.pid && identity.startTicks === exclude.startTicks) {
          handle.close();
          continue;
        }
        return handle;
      } catch (error) {
        try {
          handle?.close();
        } catch {
          // The original identity error is the useful diagnostic.
        }
        last = (error as Error).message;
      }
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error(`matching child did not appear within ${timeoutMs}ms: ${last}`);
}

export function signalHandle(
  handle: ProcessHandle,
  signal: keyof typeof SIGNAL_NUMBERS,
): void {
  const current = readProcessState(handle.identity.pid);
  if (!current || current.startTicks !== handle.identity.startTicks) {
    throw new Error(`cannot ${signal}: process ${handle.identity.pid}/${handle.identity.startTicks} is no longer current`);
  }
  let executable: string;
  try {
    executable = readlinkSync(`/proc/${handle.identity.pid}/exe`);
  } catch (error) {
    throw new Error(`cannot ${signal}: executable identity disappeared`, { cause: error });
  }
  if (fileSha256(executable) !== handle.identity.executableSha256) {
    throw new Error(`cannot ${signal}: executable identity changed`);
  }
  const result = linuxLibc().symbols.pidfd_send_signal(
    handle.pidfd,
    SIGNAL_NUMBERS[signal],
    null,
    0,
  );
  if (result !== 0) throw errnoMessage(`pidfd_send_signal(${handle.pidfd}, ${signal})`);
}

export async function waitForStopped(handle: ProcessHandle, timeoutMs: number): Promise<ProcessState> {
  return waitForState(handle.identity, timeoutMs, (state) => state.state === "T" || state.state === "t", "stopped");
}

export async function waitForDead(handle: ProcessHandle, timeoutMs: number): Promise<ProcessDeathProof> {
  const identity = handle.identity;
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const current = readProcessState(identity.pid);
    if (!current) return { identity, outcome: "gone", [deathProofBrand]: true };
    if (current.startTicks !== identity.startTicks) {
      return { identity, outcome: "pid_reused", [deathProofBrand]: true };
    }
    if (current.state === "Z" || current.state === "X" || current.state === "x") {
      return { identity, outcome: "zombie", procState: current.state, [deathProofBrand]: true };
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error(`process ${identity.pid}/${identity.startTicks} did not die within ${timeoutMs}ms`);
}

export async function waitForGone(handle: ProcessHandle, timeoutMs: number): Promise<void> {
  const identity = handle.identity;
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const current = readProcessState(identity.pid);
    if (!current || current.startTicks !== identity.startTicks) return;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error(`process ${identity.pid}/${identity.startTicks} remained in /proc for ${timeoutMs}ms`);
}

async function waitForState(
  identity: ProcessIdentity,
  timeoutMs: number,
  predicate: (state: ProcessState) => boolean,
  label: string,
): Promise<ProcessState> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const current = readProcessState(identity.pid);
    if (!current) throw new Error(`process ${identity.pid}/${identity.startTicks} disappeared while awaiting ${label}`);
    if (current.startTicks !== identity.startTicks) throw new Error(`PID ${identity.pid} was reused while awaiting ${label}`);
    if (predicate(current)) return current;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error(`process ${identity.pid}/${identity.startTicks} did not become ${label} within ${timeoutMs}ms`);
}
