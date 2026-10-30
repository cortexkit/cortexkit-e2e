import { dlopen, FFIType, ptr } from "bun:ffi";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, readlinkSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { pinCacheRoot } from "./bin.js";
import type { ProcessFacts, ProcessRow } from "./kill-guard.js";

// No Darwin SDK struct offsets cross the FFI boundary. The system C compiler
// accesses named fields from the installed SDK headers and copies six integers
// into our own wire format: pid, ppid, pgid, effective uid, epoch seconds, state.
// The table uses sysctl's kinfo_proc; confirmation uses libproc's proc_bsdinfo.
export const DARWIN_READER_C = String.raw`
#include <sys/types.h>
#include <sys/sysctl.h>
#include <sys/proc.h>
#include <sys/proc_info.h>
#include <libproc.h>
#include <stdint.h>
#include <stdlib.h>
#include <errno.h>

int ck_argmax(void) {
  int value = 0; size_t size = sizeof(value);
  int mib[] = { CTL_KERN, KERN_ARGMAX };
  return sysctl(mib, 2, &value, &size, NULL, 0) == 0 ? value : -1;
}
int ck_args(int pid, char *out, int capacity) {
  size_t size = (size_t)capacity;
  int mib[] = { CTL_KERN, KERN_PROCARGS2, pid };
  return sysctl(mib, 3, out, &size, NULL, 0) == 0 ? (int)size : -1;
}
int ck_table(int64_t *out, int capacity) {
  int mib[] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0 };
  size_t size = 0;
  if (sysctl(mib, 4, NULL, &size, NULL, 0) != 0) return -1;
  size += 64 * sizeof(struct kinfo_proc);
  struct kinfo_proc *rows = malloc(size);
  if (!rows) return -1;
  if (sysctl(mib, 4, rows, &size, NULL, 0) != 0) {
    int retry = errno == ENOMEM; free(rows); return retry ? -2 : -1;
  }
  if (size % sizeof(*rows) != 0) { free(rows); return -1; }
  size_t count = size / sizeof(*rows);
  if (count > (size_t)capacity) { free(rows); return -2; }
  for (size_t i = 0; i < count; i++) {
    const struct kinfo_proc *p = &rows[i];
    out[6*i] = p->kp_proc.p_pid;
    out[6*i+1] = p->kp_eproc.e_ppid;
    out[6*i+2] = p->kp_eproc.e_pgid;
    out[6*i+3] = p->kp_eproc.e_ucred.cr_uid;
    out[6*i+4] = p->kp_proc.p_starttime.tv_sec;
    out[6*i+5] = p->kp_proc.p_stat;
  }
  free(rows); return (int)count;
}
int ck_info(int pid, int64_t *out) {
  struct proc_bsdinfo p;
  errno = 0;
  if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &p, sizeof(p)) != sizeof(p)) return errno == ESRCH ? 1 : -1;
  out[0] = p.pbi_pid; out[1] = p.pbi_ppid; out[2] = p.pbi_pgid;
  out[3] = p.pbi_uid; out[4] = (int64_t)p.pbi_start_tvsec; out[5] = p.pbi_status;
  return 0;
}
int ck_confirm(int pid, int64_t *out, char *path, int capacity) {
  if (ck_info(pid, out) != 0) return -1;
  return proc_pidpath(pid, path, (uint32_t)capacity) > 0 ? 0 : -1;
}
`;

function sha256(bytes: string | Buffer): string { return createHash("sha256").update(bytes).digest("hex"); }

/** Publish one stable library inode per source/compiler key, then verify every load. */
export function cachedLibrary(
  root: string, sourceText: string, compilerVersion: string,
  build: (source: string, library: string) => void,
): string {
  const key = sha256(`${sourceText}\0${compilerVersion}`);
  const parent = join(root, "process-reader");
  mkdirSync(parent, { recursive: true, mode: 0o700 });
  const destination = join(parent, key);
  const lock = `${destination}.lock`;
  const library = join(destination, "reader.dylib");
  const digest = join(destination, "sha256");
  // An entry can lose files after it was published: macOS's periodic cleanup deletes
  // files under /tmp that nobody has accessed for about three days, and it took the
  // digest file from a live entry on 2026-10-30. A missing file is rebuilt; a symlink
  // or a digest that doesn't match still fails closed below.
  const incomplete = () => !existsSync(library) || !existsSync(digest);
  if (!existsSync(destination) || incomplete()) {
    // Serialize cold-cache compiles. A stale lock fails closed after a bounded
    // wait; never delete a lock that may belong to another compiler process.
    const deadline = Date.now() + 30_000;
    for (;;) {
      try { mkdirSync(lock, { mode: 0o700 }); break; } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
        if (Date.now() >= deadline) throw new Error(`process table: compiler cache lock did not clear: ${lock}`);
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25);
      }
    }
    let staging: string | undefined;
    try {
      if (existsSync(destination) && incomplete() && !lstatSync(destination).isSymbolicLink()) {
        rmSync(destination, { recursive: true, force: true });
      }
      if (!existsSync(destination)) {
        staging = mkdtempSync(join(parent, ".staging-"));
        const source = join(staging, "reader.c");
        const library = join(staging, "reader.dylib");
        writeFileSync(source, sourceText, { mode: 0o600 });
        build(source, library);
        writeFileSync(join(staging, "sha256"), sha256(readFileSync(library)), { mode: 0o600 });
        // Publish library and digest together; readers never see a half entry.
        renameSync(staging, destination);
      }
    } finally {
      if (staging) rmSync(staging, { recursive: true, force: true });
      rmSync(lock, { recursive: true });
    }
  }
  if (lstatSync(destination).isSymbolicLink() || !lstatSync(library).isFile() || lstatSync(library).isSymbolicLink() || !lstatSync(digest).isFile() || lstatSync(digest).isSymbolicLink()) {
    throw new Error("process table: compiler cache contains a symlink or non-file");
  }
  const expected = readFileSync(digest, "utf8");
  // Re-hashing detects corruption or an incompletely written library, not a
  // same-user process rewriting both library and digest. That is outside the
  // same-user threat model; this cache is not tamper-proofing.
  if (!/^[a-f0-9]{64}$/.test(expected) || sha256(readFileSync(library)) !== expected) {
    throw new Error(`process table: cached library digest mismatch: ${library}`);
  }
  return library;
}

function openDarwin() {
  const version = spawnSync("cc", ["--version"], { encoding: "utf8" });
  if (version.status !== 0) throw new Error(`process table: cc --version failed: ${version.error?.message ?? version.stderr}`);
  const library = cachedLibrary(pinCacheRoot(), DARWIN_READER_C, version.stdout, (source, output) => {
    const result = spawnSync("cc", ["-dynamiclib", "-O2", "-Wall", "-Wextra", "-Werror", source, "-o", output], { encoding: "utf8" });
    if (result.status !== 0) throw new Error(`process table: compiling SDK reader failed: ${result.error?.message ?? result.stderr}`);
  });
  const lib = dlopen(library, {
    ck_argmax: { args: [], returns: FFIType.i32 },
    ck_args: { args: [FFIType.i32, FFIType.ptr, FFIType.i32], returns: FFIType.i32 },
    ck_table: { args: [FFIType.ptr, FFIType.i32], returns: FFIType.i32 },
    ck_confirm: { args: [FFIType.i32, FFIType.ptr, FFIType.ptr, FFIType.i32], returns: FFIType.i32 },
    ck_info: { args: [FFIType.i32, FFIType.ptr], returns: FFIType.i32 },
  });
  const argmax = lib.symbols.ck_argmax();
  if (argmax <= 0) throw new Error("process table: sysctl(KERN_ARGMAX) failed");
  return { lib, argmax };
}
let darwin: ReturnType<typeof openDarwin> | undefined;
function mac() { return darwin ??= openDarwin(); }

function canonical(path: string): string {
  return realpathSync(path);
}
function fromWire(wire: BigInt64Array, offset: number, executablePath: string): ProcessFacts {
  return {
    pid: Number(wire[offset]), ppid: Number(wire[offset + 1]), pgid: Number(wire[offset + 2]),
    uid: Number(wire[offset + 3]), startedAt: Number(wire[offset + 4]) * 1_000, executablePath,
  };
}
interface CommandInfo { args: string; executablePath: string }
const OPAQUE_COMMAND: CommandInfo = { args: "", executablePath: "" };
function macArgs(pid: number): CommandInfo {
  const { lib, argmax } = mac();
  const buffer = Buffer.alloc(argmax);
  const end = lib.symbols.ck_args(pid, ptr(buffer), buffer.length);
  if (end < 4) return OPAQUE_COMMAND;
  const argc = buffer.readInt32LE(0);
  let offset = buffer.indexOf(0, 4);
  if (offset < 0 || offset >= end || argc <= 0) return OPAQUE_COMMAND;
  let executablePath = "";
  try { executablePath = canonical(buffer.toString("utf8", 4, offset)); } catch { /* Preserve the metadata row even without an executable path. */ }
  // argc, executable path, padding NULs, then exactly argc arguments. Never
  // include the environment, even when it contains a rig's directory.
  while (offset < end && buffer[offset] === 0) offset++;
  const args: string[] = [];
  for (let i = 0; i < argc; i++) {
    const nul = buffer.indexOf(0, offset);
    if (nul < 0 || nul >= end) return { executablePath, args: "" };
    args.push(buffer.toString("utf8", offset, nul));
    offset = nul + 1;
  }
  return { executablePath, args: args.join(" ") };
}
export interface ProcessSnapshot {
  rows: ProcessRow[];
  /** Pids from the same kernel listing, including opaque/unreadable commands. */
  kernelPids: number[];
}
function macSnapshot(command: (pid: number) => CommandInfo = macArgs): ProcessSnapshot {
  for (let capacity = 4096; capacity <= 1_048_576; capacity *= 2) {
    const wire = new BigInt64Array(capacity * 6);
    const count = mac().lib.symbols.ck_table(ptr(wire), capacity);
    if (count === -2) continue;
    if (count < 0) throw new Error("process table: sysctl(KERN_PROC_ALL) failed");
    const rows: ProcessRow[] = [];
    const kernelPids: number[] = [];
    for (let i = 0; i < count; i++) {
      const pid = Number(wire[i * 6]);
      kernelPids.push(pid);
      let argv = OPAQUE_COMMAND;
      try { argv = command(pid); } catch { /* An unreadable argv must not hide a group member. */ }
      rows.push({ ...fromWire(wire, i * 6, argv.executablePath), args: argv.args });
    }
    return { rows, kernelPids };
  }
  throw new Error("process table: sysctl process table kept growing beyond capacity");
}

let ticksPerSecond: number | undefined;
function linuxEpoch(ticks: number): number {
  if (!ticksPerSecond) {
    // Linux unistd.h selector 2 gives the /proc start-time tick frequency.
    const lib = dlopen("libc.so.6", { sysconf: { args: [FFIType.i32], returns: FFIType.i64 } });
    ticksPerSecond = Number(lib.symbols.sysconf(2));
    lib.close();
    if (ticksPerSecond <= 0) throw new Error("process table: sysconf(_SC_CLK_TCK) failed");
  }
  const boot = /^btime (\d+)$/m.exec(readFileSync("/proc/stat", "utf8"));
  if (!boot) throw new Error("process table: /proc/stat has no boot time");
  // ps exposes whole seconds. Normalize both native reads to the same units.
  return (Number(boot[1]) + Math.floor(ticks / ticksPerSecond)) * 1_000;
}
function linuxStat(pid: number) {
  const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
  const close = stat.lastIndexOf(")");
  const open = stat.indexOf("(");
  if (open < 0 || close < open) throw new Error(`process table: malformed stat for pid ${pid}`);
  // comm can contain spaces and ')'; fields following its final ')' start at
  // state (3), ppid (4), pgid (5), with start ticks at field 22.
  const fields = stat.slice(close + 1).trim().split(/\s+/);
  const result = { pid: Number(stat.slice(0, open).trim()), ppid: Number(fields[1]), pgid: Number(fields[2]), startedAt: linuxEpoch(Number(fields[19])) };
  if (![result.pid, result.ppid, result.pgid, result.startedAt].every(Number.isFinite) || result.pid !== pid) {
    throw new Error(`process table: malformed stat fields for pid ${pid}`);
  }
  return { ...result, zombie: fields[0] === "Z" };
}
function linuxCommand(pid: number): CommandInfo {
  let executablePath = "";
  let args = "";
  try { executablePath = readlinkSync(`/proc/${pid}/exe`); } catch { /* Opaque processes still belong in the table. */ }
  try { args = readFileSync(`/proc/${pid}/cmdline`, "utf8").replace(/\0$/, "").split("\0").join(" "); } catch { /* Keep metadata when argv is unreadable. */ }
  return { executablePath, args };
}
function linuxSnapshot(command: (pid: number) => CommandInfo = linuxCommand): ProcessSnapshot {
  const rows: ProcessRow[] = [];
  const kernelPids = readdirSync("/proc").filter((name) => /^\d+$/.test(name)).map(Number);
  const vanished = new Set<number>();
  for (const pid of kernelPids) {
    try {
      const { zombie: _, ...facts } = linuxStat(pid);
      const uid = /^Uid:\s+\d+\s+(\d+)/m.exec(readFileSync(`/proc/${pid}/status`, "utf8"));
      if (!uid) throw new Error(`process table: missing effective uid for pid ${pid}`);
      let argv = OPAQUE_COMMAND;
      try { argv = command(pid); } catch { /* An unreadable argv must not hide a group member. */ }
      rows.push({ ...facts, uid: Number(uid[1]), ...argv });
    } catch (error) {
      // Only a process that demonstrably left /proc can be omitted. A metadata
      // permission error for a still-listed pid invalidates the whole snapshot.
      if (["ENOENT", "ESRCH"].includes((error as NodeJS.ErrnoException).code ?? "")) {
        try { statSync(`/proc/${pid}`); } catch (gone) {
          if ((gone as NodeJS.ErrnoException).code === "ENOENT") { vanished.add(pid); continue; }
          throw gone;
        }
      }
      throw error;
    }
  }
  return { rows, kernelPids: kernelPids.filter((pid) => !vanished.has(pid)) };
}

/** Table and confirmation deliberately use separate kernel reads and credentials sources. */
export function readNativeProcessSnapshot(command?: (pid: number) => CommandInfo): ProcessSnapshot {
  if (process.platform === "darwin") return macSnapshot(command);
  if (process.platform === "linux") return linuxSnapshot(command);
  throw new Error(`process table: unsupported platform ${process.platform}`);
}
export function readNativeProcessTable(readRows: () => ProcessRow[] = () => readNativeProcessSnapshot().rows): ProcessRow[] {
  const rows = readRows();
  if (rows.length === 0) throw new Error("process table: no readable processes");
  return rows;
}
export function confirmNativeProcess(pid: number): ProcessFacts | undefined {
  try {
    if (process.platform === "darwin") {
      const wire = new BigInt64Array(6);
      const path = Buffer.alloc(4096);
      if (mac().lib.symbols.ck_confirm(pid, ptr(wire), ptr(path), path.length) !== 0) return undefined;
      const nul = path.indexOf(0);
      if (nul < 0) return undefined;
      return fromWire(wire, 0, canonical(path.toString("utf8", 0, nul)));
    }
    if (process.platform === "linux") {
      // Unlike the table's /proc/status effective uid, this second read gets
      // ownership from the stat inode. A non-dumpable process may disagree;
      // refusing such a target is safer than inferring its credentials.
      const { zombie: _, ...facts } = linuxStat(pid);
      return { ...facts, uid: statSync(`/proc/${pid}/stat`).uid, executablePath: readlinkSync(`/proc/${pid}/exe`) };
    }
    throw new Error(`process table: unsupported platform ${process.platform}`);
  } catch {
    return undefined;
  }
}

const PS_FACTS = /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+([A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s+(.+?)\s*$/;
/** Keep ps as the independent confirmation whenever it can execute. */
function readPs(pid: number) {
  // macOS comm may be argv[0], not an executable path (for example -zsh for
  // a login shell). A bare-name argv[0] can make realpath fail; confirmation
  // then returns nothing and the plan refuses. This is intentionally fail-closed.
  return spawnSync("ps", ["-ww", "-o", `pid=,ppid=,pgid=,uid=,lstart=,${process.platform === "darwin" ? "comm" : "exe"}=`, "-p", String(pid)], {
    encoding: "utf8", env: { ...process.env, LC_ALL: "C", TZ: "UTC" },
  });
}
type PsResult = Pick<ReturnType<typeof readPs>, "status" | "stdout" | "error">;
export function confirmProcess(
  pid: number,
  ps: (pid: number) => PsResult = readPs,
  native: (pid: number) => ProcessFacts | undefined = confirmNativeProcess,
): ProcessFacts | undefined {
  const result = ps(pid);
  if (result.error && ["EPERM", "EACCES"].includes((result.error as NodeJS.ErrnoException).code ?? "")) return native(pid);
  if (result.status !== 0) return undefined;
  const match = PS_FACTS.exec(result.stdout);
  if (!match) return undefined;
  const startedAt = Date.parse(`${match[5]} GMT`);
  if (!Number.isFinite(startedAt)) return undefined;
  try {
    return { pid: Number(match[1]), ppid: Number(match[2]), pgid: Number(match[3]), uid: Number(match[4]), startedAt, executablePath: canonical(match[6]!) };
  } catch { return undefined; }
}

/** Owner v1 records use normalized local C-locale ps lstart text, not epoch units. */
export function nativeStartTime(pid: number): string | undefined {
  let seconds: number;
  if (process.platform === "darwin") {
    const wire = new BigInt64Array(6);
    const result = mac().lib.symbols.ck_info(pid, ptr(wire));
    if (result === 1) return undefined;
    if (result !== 0) throw new Error(`process table: cannot read start time of pid ${pid}`);
    if (wire[5] === 5n) return undefined;
    seconds = Number(wire[4]);
  } else {
    try {
      const info = linuxStat(pid);
      if (info.zombie) return undefined;
      seconds = info.startedAt / 1_000;
    } catch (error) {
      if (["ENOENT", "ESRCH"].includes((error as NodeJS.ErrnoException).code ?? "")) return undefined;
      throw error;
    }
  }
  const lib = localClock ??= dlopen(process.platform === "darwin" ? "/usr/lib/libSystem.B.dylib" : "libc.so.6", {
    ctime_r: { args: [FFIType.ptr, FFIType.ptr], returns: FFIType.ptr },
  });
  // ctime_r supplies the same local English calendar text without exposing
  // struct tm offsets or relying on Bun test's JavaScript timezone (UTC).
  const text = Buffer.alloc(64);
  if (!lib.symbols.ctime_r(ptr(new BigInt64Array([BigInt(seconds)])), ptr(text))) throw new Error("process table: ctime_r failed");
  return text.toString("utf8", 0, text.indexOf(0)).trim().replace(/\s+/g, " ");
}
let localClock: ReturnType<typeof dlopen<{ ctime_r: { args: [typeof FFIType.ptr, typeof FFIType.ptr]; returns: typeof FFIType.ptr } }>> | undefined;
