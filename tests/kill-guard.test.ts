// The kill guard decides from a process table alone and sends no signals, so every case
// here feeds it a fake table. Nothing in this file can kill a process.
import { describe, expect, test } from "bun:test";

import { DEFAULT_MAX_PROCESSES, KillRefused, planRigKill, type ProcessFacts, type ProcessRow } from "../src/kill-guard.js";

const RIG = "/tmp/cke2e-4242-guard";
const BOOT = 1_000_000;
const RIG_START = 9_000_000;
const ME = { pid: 50, ppid: 49, pgid: 49, uid: 501, startedAt: RIG_START - 1000, executablePath: "/opt/bun", args: "bun test tests/kill-guard.test.ts" };
const DAEMON = { pid: 100, ppid: 1, pgid: 100, uid: 501, startedAt: RIG_START, executablePath: "/tmp/exec/ckdev-subc", args: `/tmp/exec/ckdev-subc --config ${RIG}/config/subc.jsonc` };
const MODULE = { pid: 101, ppid: 100, pgid: 101, uid: 501, startedAt: RIG_START + 1000, executablePath: "/tmp/exec/ckdev-aft", args: `/tmp/exec/ckdev-aft --subc ${RIG}/runtime/subc-connection.json` };
const WORKER = { pid: 102, ppid: 101, pgid: 101, uid: 501, startedAt: RIG_START + 2000, executablePath: "/bin/sleep", args: "sleep 600" };
const FINDER = { pid: 300, ppid: 1, pgid: 300, uid: 501, startedAt: BOOT, executablePath: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder", args: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder" };
const OTHER_USER = { pid: 400, ppid: 1, pgid: 400, uid: 0, startedAt: BOOT, executablePath: "/usr/sbin/syslogd", args: "/usr/sbin/syslogd" };

interface Extra {
  maxProcesses?: number;
  /** Facts a separate per-pid read returns; by default it agrees with the table. */
  confirm?: (pid: number, row: ProcessRow | undefined) => ProcessFacts | undefined;
}

function plan(rows: ProcessRow[], roots: number[] = [DAEMON.pid], extra: Extra = {}) {
  const byPid = new Map(rows.map((row) => [row.pid, row]));
  const confirm = (pid: number) => (extra.confirm ? extra.confirm(pid, byPid.get(pid)) : byPid.get(pid));
  return planRigKill({
    rows,
    roots,
    rigDirs: [RIG],
    ownPid: ME.pid,
    ownPpid: ME.ppid,
    ownUid: ME.uid,
    confirm,
    maxProcesses: extra.maxProcesses,
  });
}

function refusal(run: () => unknown): KillRefused {
  try {
    run();
  } catch (error) {
    if (error instanceof KillRefused) return error;
    throw error;
  }
  throw new Error("expected the guard to refuse, but it returned a plan");
}

describe("kill guard", () => {
  test("plans the daemon, its module and the module's child, and nothing else", () => {
    const result = plan([ME, DAEMON, MODULE, WORKER, FINDER, OTHER_USER]);
    expect(result.groups.sort()).toEqual([100, 101]);
    expect(result.pids.sort()).toEqual([100, 101, 102]);
  });

  test("a module whose daemon died is tied by its command line alone", () => {
    const orphan = { ...MODULE, ppid: 1 };
    const result = plan([ME, orphan, { ...WORKER }, FINDER], []);
    expect(result.pids.sort()).toEqual([101, 102]);
  });

  test("a reader that puts every process, other users' included, in one group kills nothing", () => {
    // The 2026-10-23 failure shape: a broken reader reports everything in the daemon's group.
    const everything = [ME, DAEMON, MODULE, WORKER, FINDER, OTHER_USER].map((row) => ({ ...row, pgid: DAEMON.pgid }));
    const error = refusal(() => plan(everything));
    expect(error.message).toContain("refusing to kill anything");
  });

  test("a reader that reports every process in every group kills nothing", () => {
    const groups = [DAEMON.pgid, MODULE.pgid, FINDER.pgid, OTHER_USER.pgid];
    const rows = [ME, DAEMON, MODULE, WORKER];
    for (const [index, pgid] of groups.entries()) {
      rows.push({ ...FINDER, pid: 500 + index, pgid }, { ...OTHER_USER, pid: 600 + index, pgid });
    }
    const error = refusal(() => plan(rows));
    expect(error.offenders.map((row) => row.pid)).toEqual(expect.arrayContaining([500, 600, 501, 601]));
  });

  test("a stranger in a group to kill is named, and nothing is planned", () => {
    const stranger = { ...FINDER, pgid: MODULE.pgid };
    const error = refusal(() => plan([ME, DAEMON, MODULE, WORKER, stranger]));
    expect(error.reason).toContain("not tied to the rig");
    expect(error.offenders).toEqual([stranger]);
  });

  test("a process the reader calls a child, but in another group, is not proven", () => {
    // A misread ppid alone must not make an unrelated process the rig's, even one that
    // started after the rig and so passes the start-time order.
    const misparented = { ...FINDER, ppid: DAEMON.pid, startedAt: RIG_START + 5000 };
    const result = plan([ME, DAEMON, MODULE, WORKER, misparented]);
    expect(result.pids).not.toContain(FINDER.pid);
  });

  test("an opaque stranger in a target group refuses the entire plan", () => {
    const opaque = { ...FINDER, pgid: MODULE.pgid, args: "", executablePath: "" };
    const error = refusal(() => plan([ME, DAEMON, MODULE, WORKER, opaque]));
    expect(error.reason).toContain("not tied to the rig");
    expect(error.offenders).toEqual([opaque]);
  });

  test("a proven process owned by another user is refused", () => {
    const error = refusal(() => plan([ME, DAEMON, { ...MODULE, uid: 0 }, WORKER]));
    expect(error.reason).toContain("another user");
  });

  test("init's group is never planned", () => {
    const error = refusal(() => plan([ME, { ...DAEMON, pgid: 1 }]));
    expect(error.reason).toContain("init or this process's own group");
  });

  test("this process's own group is never planned", () => {
    const error = refusal(() => plan([ME, { ...DAEMON, pgid: ME.pgid }]));
    expect(error.reason).toContain("init or this process's own group");
  });

  test(`more than ${DEFAULT_MAX_PROCESSES} processes are refused`, () => {
    const many = Array.from({ length: DEFAULT_MAX_PROCESSES }, (_, index) => ({ ...WORKER, pid: 700 + index }));
    const error = refusal(() => plan([ME, DAEMON, MODULE, ...many]));
    expect(error.reason).toContain(`exceed the bound of ${DEFAULT_MAX_PROCESSES}`);
  });

  test("a reader that misreports this process is not trusted", () => {
    expect(refusal(() => plan([{ ...ME, ppid: 1 }, DAEMON, MODULE])).reason).toContain("reader disagrees");
    expect(refusal(() => plan([DAEMON, MODULE])).reason).toContain("reader disagrees");
  });

  test("a root missing from the table is refused", () => {
    expect(refusal(() => plan([ME, MODULE, WORKER])).reason).toContain("missing from the process table");
  });

  test("strangers the reader ties to the rig root as children in its group, started before the rig, kill nothing", () => {
    // A misread ppid and pgid alone: same user, under the bound, but started before the rig.
    const strangers = [0, 1, 2].map((index) => ({ ...FINDER, pid: 900 + index, ppid: DAEMON.pid, pgid: DAEMON.pgid }));
    const error = refusal(() => plan([ME, DAEMON, MODULE, WORKER, ...strangers]));
    expect(error.reason).toContain("not tied to the rig");
    expect(error.offenders.map((row) => row.pid).sort()).toEqual([900, 901, 902]);
  });

  test("a process whose separate read gives a different group than the table kills nothing", () => {
    const error = refusal(() =>
      plan([ME, DAEMON, MODULE, WORKER], [DAEMON.pid], {
        confirm: (pid, row) => (row && pid === MODULE.pid ? { ...row, pgid: FINDER.pgid } : row),
      }),
    );
    expect(error.reason).toContain("disagrees with the table");
    expect(error.offenders.map((row) => row.pid)).toEqual([MODULE.pid]);
  });

  for (const field of ["pid", "ppid", "pgid", "uid", "startedAt", "executablePath"] as const) {
    test(`confirmation disagreement in ${field} refuses the entire plan`, () => {
      const error = refusal(() => plan([ME, DAEMON, MODULE, WORKER], [DAEMON.pid], {
        confirm: (pid, row) => row && pid === MODULE.pid
          ? { ...row, [field]: field === "executablePath" ? "/different/executable" : Number(row[field]) + 1 }
          : row,
      }));
      expect(error.reason).toContain("disagrees with the table");
      expect(error.offenders.map((row) => row.pid)).toEqual([MODULE.pid]);
    });
  }

  test("a confirmation read error refuses the entire plan", () => {
    const error = refusal(() => plan([ME, DAEMON, MODULE, WORKER], [DAEMON.pid], {
      confirm: (pid, row) => { if (pid === MODULE.pid) throw new Error("permission denied"); return row; },
    }));
    expect(error.offenders.map((row) => row.pid)).toEqual([MODULE.pid]);
  });

  test("an empty executable path refuses the entire plan", () => {
    const error = refusal(() => plan([ME, DAEMON, { ...MODULE, executablePath: "" }, WORKER]));
    expect(error.offenders.map((row) => row.pid)).toEqual([MODULE.pid]);
  });

  test("a process that vanished before its separate read kills nothing", () => {
    const error = refusal(() =>
      plan([ME, DAEMON, MODULE, WORKER], [DAEMON.pid], { confirm: (pid, row) => (pid === WORKER.pid ? undefined : row) }),
    );
    expect(error.offenders.map((row) => row.pid)).toEqual([WORKER.pid]);
  });

  test("an outside process naming a rig path under an unproven shell is refused, and the shell's group is spared", () => {
    // An agent's `tail -f` of a rig log: argv names the rig, but it runs in its shell's group.
    const shell = { pid: 950, ppid: 1, pgid: 950, uid: 501, startedAt: BOOT, executablePath: "/bin/zsh", args: "-zsh" };
    const tail = { pid: 951, ppid: 950, pgid: 950, uid: 501, startedAt: RIG_START + 5000, executablePath: "/usr/bin/tail", args: `tail -f ${RIG}/data/log` };
    const error = refusal(() => plan([ME, DAEMON, MODULE, WORKER, shell, tail]));
    expect(error.reason).toContain("not tied to the rig");
    expect(error.offenders).toEqual([shell]);
  });

  test("a directory name that only prefixes another rig's does not match", () => {
    const neighbour = { ...MODULE, pid: 800, pgid: 800, ppid: 1, args: `/tmp/exec/ckdev-aft --subc ${RIG}x/runtime/conn.json` };
    const result = plan([ME, DAEMON, MODULE, WORKER, neighbour]);
    expect(result.pids).not.toContain(800);
  });
});
