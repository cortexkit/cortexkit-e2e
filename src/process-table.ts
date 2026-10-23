import { dlopen, FFIType, ptr } from "bun:ffi";
import { readFileSync, readdirSync } from "node:fs";

export interface ProcessInfo {
  pid: number;
  ppid: number;
  pgid: number;
  /** Normalized `LC_ALL=C ps -o lstart=` text; absent for zombies. */
  startTime: string | undefined;
}

export interface ProcessRow extends ProcessInfo {
  args: string;
}

function openClock() {
  const symbols = {
    localtime_r: { args: [FFIType.ptr, FFIType.ptr], returns: FFIType.ptr },
    sysconf: { args: [FFIType.i32], returns: FFIType.i64 },
  } as const;
  if (process.platform === "darwin") return dlopen("/usr/lib/libSystem.B.dylib", symbols);
  try { return dlopen("libc.so.6", symbols); } catch {
    return dlopen("libc.so", symbols);
  }
}
let clock: ReturnType<typeof openClock> | undefined;
function systemClock(): ReturnType<typeof openClock>["symbols"] {
  return (clock ??= openClock()).symbols;
}

function formatStartTime(seconds: number): string {
  // Use libc's timezone, like ps, not JavaScript's: bun test defaults its Date
  // timezone to UTC even when child processes inherit the system's local zone.
  const time = new BigInt64Array([BigInt(seconds)]);
  const tm = new Int32Array(64);
  if (!systemClock().localtime_r(ptr(time), ptr(tm))) throw new Error("process table: localtime_r failed");
  const day = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][tm[6]!];
  const month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][tm[4]!];
  const timeText = [tm[2]!, tm[1]!, tm[0]!].map((n) => String(n).padStart(2, "0")).join(":");
  return `${day} ${month} ${tm[3]} ${timeText} ${tm[5]! + 1900}`;
}

// Verified against the macOS 27 SDK: usr/include/libproc.h, sys/proc_info.h
// (proc_bsdinfo, PROC_PIDTBSDINFO=3), sys/param.h (MAXCOMLEN=16), and
// sys/sysctl.h (CTL_KERN=1, KERN_ARGMAX=8, KERN_PROCARGS2=49). proc_bsdinfo
// is 136 bytes: pbi_status at 4, pid at 12, ppid at 16, pgid at 100, and
// start_tvsec at 120. sys/proc.h defines SZOMB=5.
const BSD_INFO_SIZE = 136;
const PROC_PIDTBSDINFO = 3;
const CTL_KERN = 1;
const KERN_ARGMAX = 8;
const KERN_PROCARGS2 = 49;

function openDarwin() {
  const proc = dlopen("/usr/lib/libproc.dylib", {
    proc_listallpids: { args: [FFIType.ptr, FFIType.i32], returns: FFIType.i32 },
    proc_pidinfo: { args: [FFIType.i32, FFIType.i32, FFIType.u64, FFIType.ptr, FFIType.i32], returns: FFIType.i32 },
  });
  const libc = dlopen("/usr/lib/libSystem.B.dylib", {
    sysctl: { args: [FFIType.ptr, FFIType.u32, FFIType.ptr, FFIType.ptr, FFIType.ptr, FFIType.u64], returns: FFIType.i32 },
  });
  const argmax = new Int32Array(1);
  const size = new BigUint64Array([4n]);
  if (libc.symbols.sysctl(ptr(new Int32Array([CTL_KERN, KERN_ARGMAX])), 2, ptr(argmax), ptr(size), null, 0) !== 0 || argmax[0]! <= 0) {
    throw new Error("process table: sysctl(KERN_ARGMAX) failed");
  }
  return { proc: proc.symbols, sysctl: libc.symbols.sysctl, argmax: argmax[0]! };
}

let darwin: ReturnType<typeof openDarwin> | undefined;
function mac(): ReturnType<typeof openDarwin> {
  return darwin ??= openDarwin();
}

function darwinInfo(pid: number): ProcessInfo | undefined {
  const buffer = Buffer.alloc(BSD_INFO_SIZE);
  if (mac().proc.proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, ptr(buffer), buffer.length) !== BSD_INFO_SIZE) return undefined;
  return {
    pid: buffer.readUInt32LE(12),
    ppid: buffer.readUInt32LE(16),
    pgid: buffer.readUInt32LE(100),
    startTime: buffer.readUInt32LE(4) === 5 ? undefined : formatStartTime(Number(buffer.readBigUInt64LE(120))),
  };
}

function darwinArgs(pid: number): string | undefined {
  const { sysctl, argmax } = mac();
  const buffer = Buffer.alloc(argmax);
  const size = new BigUint64Array([BigInt(buffer.length)]);
  if (sysctl(ptr(new Int32Array([CTL_KERN, KERN_PROCARGS2, pid])), 3, ptr(buffer), ptr(size), null, 0) !== 0) return undefined;
  const end = Number(size[0]);
  if (end < 4) return undefined;
  const argc = buffer.readInt32LE(0);
  // KERN_PROCARGS2 contains argc, the executable path, padding NULs, then
  // exactly argc NUL-terminated arguments. Never include the environment.
  let offset = buffer.indexOf(0, 4);
  if (offset < 0 || offset >= end || argc <= 0) return undefined;
  while (offset < end && buffer[offset] === 0) offset++;
  const args: string[] = [];
  for (let i = 0; i < argc; i++) {
    const nul = buffer.indexOf(0, offset);
    if (nul < 0 || nul >= end) return undefined;
    args.push(buffer.toString("utf8", offset, nul));
    offset = nul + 1;
  }
  return args.join(" ");
}

function darwinRows(): ProcessRow[] {
  const { proc } = mac();
  const count = proc.proc_listallpids(null, 0);
  if (count <= 0) throw new Error(`process table: proc_listallpids failed (count ${count})`);
  let pids = new Int32Array(count + 64);
  let length: number;
  // Leave headroom for processes born between sizing and filling the buffer.
  for (;;) {
    length = proc.proc_listallpids(ptr(pids), pids.byteLength);
    if (length <= 0) throw new Error(`process table: proc_listallpids failed (count ${length})`);
    if (length < pids.length) break;
    pids = new Int32Array(pids.length * 2);
  }
  const rows: ProcessRow[] = [];
  for (const pid of pids.subarray(0, length)) {
    if (pid <= 0) continue;
    const info = darwinInfo(pid);
    if (!info) continue;
    const args = darwinArgs(pid);
    if (args !== undefined) rows.push({ ...info, args });
  }
  return rows;
}

let linuxClock: { boot: number; ticks: number } | undefined;
function linuxStartTime(ticks: number): string {
  if (!linuxClock) {
    const boot = /^btime (\d+)$/m.exec(readFileSync("/proc/stat", "utf8"));
    // sysconf's Linux _SC_CLK_TCK selector (2) gives the /proc start-time
    // tick frequency; convert with that value instead of hard-coding 100.
    const frequency = Number(systemClock().sysconf(2));
    if (!boot || frequency <= 0) throw new Error("process table: cannot read Linux boot time or _SC_CLK_TCK");
    linuxClock = { boot: Number(boot[1]), ticks: frequency };
  }
  return formatStartTime(linuxClock.boot + Math.floor(ticks / linuxClock.ticks));
}

function unavailable(error: unknown): boolean {
  return ["ENOENT", "ESRCH", "EPERM", "EACCES"].includes((error as NodeJS.ErrnoException).code ?? "");
}

function linuxInfo(pid: number): ProcessInfo | undefined {
  let stat: string;
  try {
    stat = readFileSync(`/proc/${pid}/stat`, "utf8");
  } catch (error) {
    if (unavailable(error)) return undefined;
    throw new Error(`process table: reading /proc/${pid}/stat failed`, { cause: error });
  }
  // comm (field 2) may contain spaces and closing parentheses. Fields after
  // its LAST ')' begin with state (3), ppid (4), pgrp (5), ... starttime (22).
  const fields = stat.slice(stat.lastIndexOf(")") + 1).trim().split(/\s+/);
  const ppid = Number(fields[1]);
  const pgid = Number(fields[2]);
  const ticks = Number(fields[19]);
  if (![ppid, pgid, ticks].every(Number.isFinite)) throw new Error(`process table: malformed /proc/${pid}/stat`);
  return { pid, ppid, pgid, startTime: fields[0] === "Z" ? undefined : linuxStartTime(ticks) };
}

function linuxRows(): ProcessRow[] {
  const rows: ProcessRow[] = [];
  for (const name of readdirSync("/proc")) {
    if (!/^\d+$/.test(name)) continue;
    const pid = Number(name);
    const info = linuxInfo(pid);
    if (!info) continue;
    try {
      const cmdline = readFileSync(`/proc/${pid}/cmdline`, "utf8");
      rows.push({ ...info, args: cmdline.replace(/\0$/, "").split("\0").join(" ") });
    } catch (error) {
      if (!unavailable(error)) throw new Error(`process table: reading /proc/${pid}/cmdline failed`, { cause: error });
    }
  }
  return rows;
}

/** Metadata does not require argv access, including for zombies and other users. */
export function readProcessInfo(pid: number): ProcessInfo | undefined {
  if (process.platform === "darwin") return darwinInfo(pid);
  if (process.platform === "linux") return linuxInfo(pid);
  throw new Error(`process table: unsupported platform ${process.platform}`);
}

function platformRows(): ProcessRow[] {
  if (process.platform === "darwin") return darwinRows();
  if (process.platform === "linux") return linuxRows();
  throw new Error(`process table: unsupported platform ${process.platform}`);
}

/** Unreadable/exited processes are omitted, but an entirely empty reader is broken. */
export function listProcesses(readRows: () => ProcessRow[] = platformRows): ProcessRow[] {
  const rows = readRows();
  if (rows.length === 0) throw new Error("process table: listing processes returned no readable processes");
  return rows;
}
