import { createHash } from "node:crypto";
import {
  closeSync,
  fstatSync,
  openSync,
  readFileSync,
  readlinkSync,
  readdirSync,
  readSync,
  type BigIntStats,
} from "node:fs";

import { dlopen, FFIType, read, type Pointer } from "bun:ffi";

import { canonicalJson } from "./durable.js";

export interface ProcessIdentity {
  readonly pid: number;
  readonly startTicks: string;
  readonly executable: string;
  readonly executableDevice: string;
  readonly executableInode: string;
  readonly executableSize: number;
  readonly executableSha256: string;
  readonly verifiedContainerId: string | null;
}

export interface ProcessState {
  pid: number;
  startTicks: string;
  state: string;
  processGroup: number;
}

const deathProofBrand: unique symbol = Symbol("ProcessDeathProof");

/**
 * Process executables larger than this are rejected instead of hashing without bound. CI runs
 * debug builds, and Model Runner's passed 512 MiB on 1 January 2027.
 */
export const MAX_PROCESS_EXECUTABLE_BYTES = 1024 * 1024 * 1024;

export interface ExecutableFileMetadata {
  device: string;
  inode: string;
  size: string;
  modifiedNanoseconds: string;
  changedNanoseconds: string;
}

function executableFileMetadata(stat: BigIntStats): ExecutableFileMetadata {
  return {
    device: stat.dev.toString(),
    inode: stat.ino.toString(),
    size: stat.size.toString(),
    modifiedNanoseconds: stat.mtimeNs.toString(),
    changedNanoseconds: stat.ctimeNs.toString(),
  };
}

export function sameExecutableFileMetadata(
  left: ExecutableFileMetadata,
  right: ExecutableFileMetadata,
): boolean {
  return left.device === right.device &&
    left.inode === right.inode &&
    left.size === right.size &&
    left.modifiedNanoseconds === right.modifiedNanoseconds &&
    left.changedNanoseconds === right.changedNanoseconds;
}

export interface ProcessDeathProof {
  readonly identity: ProcessIdentity;
  readonly outcome: "gone" | "zombie" | "pid_reused";
  readonly procState?: string;
  readonly [deathProofBrand]: true;
}

interface ProcessHandleState {
  readonly descriptor: number;
  readonly identity: ProcessIdentity;
  closed: boolean;
  killIssued: boolean;
}

interface StoppedProcessHandleState {
  readonly handle: ProcessHandle;
  readonly token: ProcessHandleState;
  used: boolean;
}

const processHandleConstructionToken = Symbol("ProcessHandle construction");
const stoppedProcessHandleConstructionToken = Symbol("StoppedProcessHandle construction");
const processHandleStates = new WeakMap<ProcessHandle, ProcessHandleState>();
const stoppedProcessHandleStates = new WeakMap<StoppedProcessHandle, StoppedProcessHandleState>();
let createProcessHandle!: (identity: ProcessIdentity, descriptor: number) => ProcessHandle;
let createStoppedProcessHandle!: (handle: ProcessHandle, token: ProcessHandleState) => StoppedProcessHandle;

/** An opaque pidfd capability. Its descriptor and authorization state never leave this module. */
export class ProcessHandle {
  declare private readonly opaqueProcessHandle: void;

  private constructor(token: symbol, identity: ProcessIdentity, descriptor: number) {
    if (token !== processHandleConstructionToken) throw new Error("cannot construct process handle without pidfd authority");
    processHandleStates.set(this, {
      descriptor,
      identity: Object.freeze({ ...identity }),
      closed: false,
      killIssued: false,
    });
    Object.freeze(this);
  }

  static {
    createProcessHandle = (identity, descriptor) =>
      new ProcessHandle(processHandleConstructionToken, identity, descriptor);
  }

  get identity(): ProcessIdentity {
    return knownProcessHandleState(this, "read identity").identity;
  }

  close(): void {
    const state = knownProcessHandleState(this, "close");
    if (state.closed) return;
    state.closed = true;
    if (linuxLibc().symbols.close(state.descriptor) !== 0) {
      throw errnoMessage(`close(pidfd ${state.descriptor})`);
    }
  }
}

/** Proof that the exact process capability was stopped while its identity was revalidated. */
export class StoppedProcessHandle {
  declare private readonly opaqueStoppedProcessHandle: void;

  private constructor(constructionToken: symbol, handle: ProcessHandle, token: ProcessHandleState) {
    if (constructionToken !== stoppedProcessHandleConstructionToken) {
      throw new Error("cannot construct stopped-process handle without stopped proof authority");
    }
    stoppedProcessHandleStates.set(this, { handle, token, used: false });
    Object.freeze(this);
  }

  static {
    createStoppedProcessHandle = (handle, token) =>
      new StoppedProcessHandle(stoppedProcessHandleConstructionToken, handle, token);
  }

  get handle(): ProcessHandle {
    return knownStoppedProcessHandleState(this, "read stopped handle").handle;
  }

  get identity(): ProcessIdentity {
    return knownStoppedProcessHandleState(this, "read stopped identity").token.identity;
  }
}

function knownProcessHandleState(handle: ProcessHandle, operation: string): ProcessHandleState {
  const state = processHandleStates.get(handle);
  if (!state) throw new Error(`cannot ${operation}: unknown process handle capability`);
  return state;
}

function activeProcessHandleState(handle: ProcessHandle, operation: string): ProcessHandleState {
  const state = knownProcessHandleState(handle, operation);
  if (state.closed) throw new Error(`cannot ${operation}: process handle capability is closed`);
  return state;
}

function knownStoppedProcessHandleState(
  stopped: StoppedProcessHandle,
  operation: string,
): StoppedProcessHandleState {
  const state = stoppedProcessHandleStates.get(stopped);
  if (!state) throw new Error(`cannot ${operation}: unknown stopped-process capability`);
  return state;
}

export type ProcessControlSignal = "SIGSTOP" | "SIGCONT";
type ProcessSignal = ProcessControlSignal | "SIGKILL";

const CONTROL_SIGNALS: ReadonlySet<string> = new Set(["SIGSTOP", "SIGCONT"]);
const SIGNAL_NUMBERS: Record<ProcessSignal, number> = {
  SIGKILL: 9,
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

type ContainerRuntime = "containerd" | "cri-o" | "docker";

const RUNTIME_MARKERS: ReadonlyArray<{ marker: string; runtime: ContainerRuntime }> = [
  { marker: "cri-containerd", runtime: "containerd" },
  { marker: "containerd", runtime: "containerd" },
  { marker: "cri-o", runtime: "cri-o" },
  { marker: "crio", runtime: "cri-o" },
  { marker: "docker", runtime: "docker" },
];

function parseCgroupRecord(record: string, index: number): string {
  const match = record.match(/^(0|[1-9]\d*):([^:]*):(\/[^\0\r]*)$/);
  if (!match) throw new Error(`malformed cgroup record ${index + 1}`);

  const hierarchy = Number(match[1]);
  const controllers = match[2]!;
  const path = match[3]!;
  if (!Number.isSafeInteger(hierarchy) || hierarchy > 2_147_483_647) {
    throw new Error(`invalid cgroup hierarchy at record ${index + 1}`);
  }
  if (hierarchy === 0) {
    if (controllers !== "") throw new Error(`cgroup v2 record ${index + 1} has controllers`);
  } else {
    const controllerList = controllers.split(",");
    if (
      controllers === "" ||
      controllerList.some((controller) => !/^(?:[A-Za-z0-9_.-]+|name=[A-Za-z0-9_.-]+)$/.test(controller)) ||
      new Set(controllerList).size !== controllerList.length
    ) {
      throw new Error(`invalid controllers at cgroup record ${index + 1}`);
    }
  }
  return path;
}

function runtimeMarker(segment: string, recordIndex: number): ContainerRuntime | undefined {
  const recognized = RUNTIME_MARKERS.find(({ marker }) =>
    segment === marker ||
    segment.startsWith(`${marker}-`) ||
    segment.startsWith(`${marker}.`) ||
    segment.startsWith(`${marker}:`)
  );
  const lower = segment.toLowerCase();
  if (!recognized) {
    if (RUNTIME_MARKERS.some(({ marker }) => lower.includes(marker))) {
      throw new Error(`runtime marker substring spoof at cgroup record ${recordIndex + 1}`);
    }
    return undefined;
  }

  const remainder = lower.slice(recognized.marker.length);
  if (RUNTIME_MARKERS.some(({ marker }) => remainder.includes(marker))) {
    throw new Error(`ambiguous runtime marker at cgroup record ${recordIndex + 1}`);
  }
  return recognized.runtime;
}

/** Parse one complete /proc/<pid>/cgroup view without combining evidence across records. */
export function parseVerifiedContainerId(cgroup: string): string | null {
  if (cgroup.length === 0) throw new Error("empty cgroup data");
  const records = cgroup.split("\n");
  if (records.at(-1) === "") records.pop();
  if (records.length === 0 || records.some((record) => record.length === 0)) {
    throw new Error("empty cgroup record");
  }

  const candidates: string[] = [];
  records.forEach((record, recordIndex) => {
    const path = parseCgroupRecord(record, recordIndex);
    const runtimes: ContainerRuntime[] = [];
    const containerIds: string[] = [];
    for (const segment of path.split("/")) {
      const runtime = runtimeMarker(segment, recordIndex);
      if (runtime) runtimes.push(runtime);
      const idToken = segment.match(/(?:^|[-:])([A-Fa-f0-9]{64})(?:\.scope)?$/)?.[1];
      if (idToken && !/^[a-f0-9]{64}$/.test(idToken)) {
        throw new Error(`noncanonical container ID at cgroup record ${recordIndex + 1}`);
      }
      if (idToken) containerIds.push(idToken);
    }

    if (runtimes.length === 0 && containerIds.length === 0) return;
    if (runtimes.length === 0) {
      throw new Error(`canonical container ID has no recognized runtime at cgroup record ${recordIndex + 1}`);
    }
    if (containerIds.length === 0) {
      throw new Error(`recognized runtime has no canonical container ID at cgroup record ${recordIndex + 1}`);
    }
    if (runtimes.length !== 1 || containerIds.length !== 1) {
      throw new Error(`ambiguous container identity at cgroup record ${recordIndex + 1}`);
    }
    candidates.push(`${runtimes[0]}://${containerIds[0]}`);
  });

  if (candidates.length === 0) return null;
  const candidate = candidates[0]!;
  if (candidates.some((current) => current !== candidate)) {
    throw new Error("conflicting container identities across cgroup records");
  }
  return candidate;
}

export function readVerifiedContainerId(pid: number): string | null {
  return parseVerifiedContainerId(readFileSync(`/proc/${pid}/cgroup`, "utf8"));
}

function readExecutableIdentity(pid: number, startTicks: string, verifiedContainerId: string | null): ProcessIdentity {
  const procPath = `/proc/${pid}/exe`;
  const descriptor = openSync(procPath, "r");
  try {
    const before = fstatSync(descriptor, { bigint: true });
    if (!before.isFile()) throw new Error(`process ${pid} executable is not a regular file`);
    if (before.size < 0n || before.size > BigInt(MAX_PROCESS_EXECUTABLE_BYTES)) {
      throw new Error(
        `process ${pid} executable size ${before.size} exceeds ${MAX_PROCESS_EXECUTABLE_BYTES}-byte identity cap`,
      );
    }

    const size = Number(before.size);
    const hash = createHash("sha256");
    const buffer = Buffer.allocUnsafe(64 * 1024);
    let offset = 0;
    while (offset < size) {
      const count = readSync(descriptor, buffer, 0, Math.min(buffer.byteLength, size - offset), offset);
      if (count === 0) throw new Error(`process ${pid} executable ended while hashing at byte ${offset}/${size}`);
      hash.update(buffer.subarray(0, count));
      offset += count;
    }

    let executable = procPath;
    try {
      executable = readlinkSync(procPath);
    } catch {
      // The proc FD identity remains authoritative when the display-only link cannot be read.
    }
    const after = fstatSync(descriptor, { bigint: true });
    if (!after.isFile() || !sameExecutableFileMetadata(executableFileMetadata(before), executableFileMetadata(after))) {
      throw new Error(`process ${pid} executable metadata changed while hashing`);
    }

    return {
      pid,
      startTicks,
      executable,
      executableDevice: after.dev.toString(),
      executableInode: after.ino.toString(),
      executableSize: Number(after.size),
      executableSha256: hash.digest("hex"),
      verifiedContainerId,
    };
  } finally {
    closeSync(descriptor);
  }
}

function sameProcessIdentity(left: ProcessIdentity, right: ProcessIdentity): boolean {
  return left.pid === right.pid &&
    left.startTicks === right.startTicks &&
    left.executableDevice === right.executableDevice &&
    left.executableInode === right.executableInode &&
    left.executableSize === right.executableSize &&
    left.executableSha256 === right.executableSha256 &&
    left.verifiedContainerId === right.verifiedContainerId;
}

export function verifyStableProcessContext(
  pid: number,
  startTicks: string,
  beforeContainerId: string | null,
  after: ProcessState | null,
  afterContainerId: string | null,
): void {
  if (!after || after.startTicks !== startTicks || afterContainerId !== beforeContainerId) {
    throw new Error(`process ${pid} changed while reading executable or container identity`);
  }
}

export function readProcessIdentity(pid: number): ProcessIdentity {
  const before = readProcessState(pid);
  if (!before) throw new Error(`process ${pid} does not exist`);
  const verifiedContainerId = readVerifiedContainerId(pid);
  const identity = readExecutableIdentity(pid, before.startTicks, verifiedContainerId);
  const afterContainerId = readVerifiedContainerId(pid);
  const after = readProcessState(pid);
  verifyStableProcessContext(pid, before.startTicks, verifiedContainerId, after, afterContainerId);
  return identity;
}

function assertCurrentIdentity(state: ProcessHandleState, operation: string): ProcessIdentity {
  const current = readProcessIdentity(state.identity.pid);
  if (!sameProcessIdentity(current, state.identity)) {
    throw new Error(`cannot ${operation}: process identity changed`);
  }
  return current;
}

export function openProcessHandle(pid: number): ProcessHandle {
  const before = readProcessState(pid);
  if (!before) throw new Error(`process ${pid} does not exist`);
  const descriptor = linuxLibc().symbols.pidfd_open(pid, 0);
  if (descriptor < 0) throw errnoMessage(`pidfd_open(${pid})`);

  let identity: ProcessIdentity;
  try {
    identity = readProcessIdentity(pid);
    if (identity.startTicks !== before.startTicks) {
      throw new Error(`process ${pid} changed identity while opening pidfd`);
    }
    const confirmed = readProcessState(pid);
    if (!confirmed || confirmed.startTicks !== identity.startTicks) {
      throw new Error(`process ${pid} changed identity while binding pidfd`);
    }
  } catch (error) {
    linuxLibc().symbols.close(descriptor);
    throw error;
  }

  return createProcessHandle(identity, descriptor);
}

export function verifyStoppedProcess(handle: ProcessHandle): StoppedProcessHandle {
  const token = activeProcessHandleState(handle, "verify stopped process");
  const { identity } = token;
  const before = readProcessState(identity.pid);
  if (!before || before.startTicks !== identity.startTicks || (before.state !== "T" && before.state !== "t")) {
    throw new Error(`process ${identity.pid}/${identity.startTicks} is not stopped`);
  }
  const current = assertCurrentIdentity(token, "verify stopped process");
  const after = readProcessState(identity.pid);
  if (!after || after.startTicks !== current.startTicks || (after.state !== "T" && after.state !== "t")) {
    throw new Error(`process ${identity.pid}/${identity.startTicks} drifted while verifying stopped identity`);
  }
  return createStoppedProcessHandle(handle, token);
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
  const handles = new Map(
    existing.map((handle) => [
      processIdentityKey(activeProcessHandleState(handle, "snapshot process group").identity),
      handle,
    ]),
  );
  for (const state of readProcessGroupStates(processGroup)) {
    const alreadyKnown = [...handles.values()].some(
      (handle) => handle.identity.pid === state.pid && handle.identity.startTicks === state.startTicks,
    );
    if (alreadyKnown || isTerminalProcessState(state)) continue;
    try {
      const handle = openProcessHandle(state.pid);
      handles.set(processIdentityKey(handle.identity), handle);
    } catch (error) {
      const current = readProcessState(state.pid);
      if (current?.processGroup === processGroup && !isTerminalProcessState(current)) throw error;
    }
  }
  return [...handles.values()];
}

export function processIdentityKey(identity: ProcessIdentity): string {
  return canonicalJson([
    identity.pid,
    identity.startTicks,
    identity.executableDevice,
    identity.executableInode,
    identity.executableSize,
    identity.executableSha256,
    identity.verifiedContainerId,
  ]);
}



export async function freezeProcessTree(root: ProcessHandle, existing: ProcessHandle[] = []): Promise<ProcessHandle[]> {
  const rootIdentity = activeProcessHandleState(root, "freeze process tree").identity;
  const handles = new Map<number, ProcessHandle>(
    existing.map((handle) => [activeProcessHandleState(handle, "freeze process tree").identity.pid, handle]),
  );
  handles.set(rootIdentity.pid, root);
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
    if (!discovered) {
      for (const handle of handles.values()) verifyStoppedProcess(handle);
      return [...handles.values()];
    }
  }
}

export async function killFrozenTree(handles: ProcessHandle[]): Promise<ProcessDeathProof[]> {
  for (const handle of handles) {
    const state = readProcessState(handle.identity.pid);
    if (!state || state.startTicks !== handle.identity.startTicks || isTerminalProcessState(state)) continue;
    verifyStoppedProcess(handle);
  }
  for (let index = handles.length - 1; index >= 0; index -= 1) {
    const handle = handles[index]!;
    const state = readProcessState(handle.identity.pid);
    if (!state || state.startTicks !== handle.identity.startTicks || isTerminalProcessState(state)) continue;
    signalStoppedHandle(verifyStoppedProcess(handle), "SIGKILL");
  }
  return Promise.all(handles.map((handle) => waitForDead(handle, 5_000)));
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

function sendPidfdSignal(state: ProcessHandleState, signal: ProcessSignal): void {
  if (signal === "SIGKILL") {
    if (state.killIssued) throw new Error("cannot SIGKILL: destructive signal was already issued for this capability");
    state.killIssued = true;
  }
  const result = linuxLibc().symbols.pidfd_send_signal(state.descriptor, SIGNAL_NUMBERS[signal], null, 0);
  if (result !== 0) throw errnoMessage(`pidfd_send_signal(${state.descriptor}, ${signal})`);
}

export function signalHandle(handle: ProcessHandle, signal: ProcessControlSignal): void {
  const state = activeProcessHandleState(handle, signal);
  if (!CONTROL_SIGNALS.has(signal)) {
    throw new Error("public process signaling only supports SIGSTOP and SIGCONT");
  }
  assertCurrentIdentity(state, signal);
  sendPidfdSignal(state, signal);
}

export function signalStoppedHandle(stopped: StoppedProcessHandle, signal: "SIGKILL"): void {
  const stoppedState = knownStoppedProcessHandleState(stopped, signal);
  if (stoppedState.used) throw new Error(`cannot ${signal}: stopped-process capability was already used`);
  const state = activeProcessHandleState(stoppedState.handle, signal);
  if (state !== stoppedState.token) throw new Error(`cannot ${signal}: stopped-process capability token mismatch`);
  verifyStoppedProcess(stoppedState.handle);
  stoppedState.used = true;
  sendPidfdSignal(state, signal);
}

export async function waitForStopped(handle: ProcessHandle, timeoutMs: number): Promise<ProcessState> {
  const identity = activeProcessHandleState(handle, "wait for stopped process").identity;
  return waitForState(identity, timeoutMs, (state) => state.state === "T" || state.state === "t", "stopped");
}

export async function waitForDead(handle: ProcessHandle, timeoutMs: number): Promise<ProcessDeathProof> {
  const identity = activeProcessHandleState(handle, "wait for process death").identity;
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
  const identity = activeProcessHandleState(handle, "wait for process removal").identity;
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
