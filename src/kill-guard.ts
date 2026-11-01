// Decides which processes a rig may SIGKILL, and refuses anything it can't prove.
//
// On 2026-10-23 a test's cleanup trusted a process reader that misread process groups and
// SIGKILLed about 470 of the operator's processes: Finder, Dock, apps, the fleet daemon.
// Everything that kills on behalf of a rig (the orphan reaper, Rig.stop, test cleanup) now
// plans its kill here first. This module never sends a signal: it takes a process table and
// returns the groups to kill, or throws KillRefused naming every process it would not touch.
// A refusal kills nothing.

/** The facts about one process that the guard checks twice. */
export interface ProcessFacts {
  pid: number;
  ppid: number;
  pgid: number;
  uid: number;
  /** Start time in epoch milliseconds, at the reader's resolution (whole seconds for `ps`). */
  startedAt: number;
  /** Absolute executable path, independently checked before any group is signalled. */
  executablePath: string;
}

/** One process as the reader reports it. */
export interface ProcessRow extends ProcessFacts {
  /** Full command line, executable first. */
  args: string;
}

export interface KillPlanInput {
  rows: readonly ProcessRow[];
  /**
   * Processes the caller has tied to the rig by identity: a recorded pid whose current start
   * time matches the record. The caller checks the start time; this module only requires
   * that each root appears in the table.
   */
  roots: readonly number[];
  /** Directories the rig created. A process whose command line names a path inside one is the rig's. */
  rigDirs: readonly string[];
  ownPid: number;
  ownPpid: number;
  ownUid: number;
  /**
   * Read one pid's facts through a separate call from the one that built `rows` (`ps -p
   * <pid>`, or `/proc/<pid>/stat`), or undefined if it is gone. Every process in the plan is
   * confirmed this way before the plan is returned, so a signal's target group always comes
   * from that process's own row as well as the table's.
   */
  confirm: (pid: number) => ProcessFacts | undefined;
  /** Most processes one plan may kill. */
  maxProcesses?: number;
}

export interface KillPlan {
  /** Process groups to SIGKILL whole. Every member of each is proven to be the rig's. */
  groups: number[];
  /** Every process in those groups. */
  pids: number[];
}

export const DEFAULT_MAX_PROCESSES = 16;

export class KillRefused extends Error {
  constructor(
    readonly reason: string,
    readonly offenders: readonly ProcessRow[],
  ) {
    const listed = offenders.map((row) => `${row.pid} (pgid ${row.pgid}, uid ${row.uid}): ${row.args}`).join("; ");
    super(`refusing to kill anything: ${reason}${listed ? `: ${listed}` : ""}`);
    this.name = "KillRefused";
  }
}

/**
 * Whether a command line names a path inside `dir`. It needs a path separator or a whole
 * argument after the directory, so `cke2e-1-a` never matches a process of `cke2e-1-ab`.
 */
export function commandLineMentions(args: string, dir: string): boolean {
  return args.includes(`${dir}/`) || args.split(/\s+/).includes(dir);
}

/**
 * Plan a kill of a rig's processes. A process is the rig's only if it is:
 * 1. a root (identity checked by the caller), or
 * 2. a process whose command line, executable included, names a path inside a rig directory, or
 * 3. a child of a process proven by one of these rules that stayed in its parent's process
 *    group and started no earlier than that parent or any root. Modules' own children (a
 *    module's worker, a shell's `sleep`) carry no rig path, and that is how a child of a
 *    module looks. This rule trusts the table's ppid and pgid, so a misread table fails it
 *    on start time: a process the reader wrongly calls a child of a fresh rig (Finder,
 *    started at boot) started before its supposed parent, and one in another group is not
 *    proven either.
 * Then it refuses, killing nothing, when:
 * - the table doesn't contain this process with its real parent (a reader that can't get the
 *   one process it can check is not trusted for any other);
 * - a root is missing from the table;
 * - a proven process belongs to another user;
 * - a group to kill is pgid 1 or below, or this process's own group;
 * - a group to kill has any member that isn't proven;
 * - more than `maxProcesses` processes would die;
 * - any process in the plan reads differently through `confirm` than in the table (ppid,
 *   pid, pgid, uid, start time or executable path), or has gone or cannot be read.
 */
export function planRigKill(input: KillPlanInput): KillPlan {
  const maxProcesses = input.maxProcesses ?? DEFAULT_MAX_PROCESSES;
  const byPid = new Map(input.rows.map((row) => [row.pid, row]));
  const own = byPid.get(input.ownPid)!;
  const proven = proveRigProcesses(input);
  if (proven.size === 0) return { groups: [], pids: [] };
  return planProven(input, byPid, own, proven, maxProcesses);
}

/**
 * The proof half of planRigKill on its own (rules 1 to 3 in its comment: a root, a process
 * whose command line names a rig directory, or a same-group child of either that started no
 * earlier): which processes in `rows` are the rig's. It sends
 * no signal and checks nothing beyond those rules. The rig uses it before asking its daemon to
 * shut down, while each module's children still have their parent, and records the result
 * by pid and start time; planRigKill then decides any survivor exactly as before.
 */
export function proveRigProcesses(input: Pick<KillPlanInput, "rows" | "roots" | "rigDirs" | "ownPid" | "ownPpid" | "ownUid">): Set<number> {
  const byPid = new Map(input.rows.map((row) => [row.pid, row]));

  const own = byPid.get(input.ownPid);
  if (!own || own.ppid !== input.ownPpid || own.uid !== input.ownUid) {
    throw new KillRefused("the process reader disagrees about this process", own ? [own] : []);
  }

  const proven = new Set<number>();
  let rootsStartedAt = Number.NEGATIVE_INFINITY;
  for (const root of input.roots) {
    const row = byPid.get(root);
    if (!row) throw new KillRefused(`root pid ${root} is missing from the process table`, []);
    proven.add(root);
    rootsStartedAt = Math.max(rootsStartedAt, row.startedAt);
  }
  for (const row of input.rows) {
    if (row.pid === input.ownPid) continue;
    if (input.rigDirs.some((dir) => commandLineMentions(row.args, dir))) proven.add(row.pid);
  }
  for (let grew = true; grew; ) {
    grew = false;
    for (const row of input.rows) {
      if (proven.has(row.pid) || row.pid === input.ownPid) continue;
      const parent = byPid.get(row.ppid);
      if (
        parent &&
        proven.has(parent.pid) &&
        parent.pgid === row.pgid &&
        row.startedAt >= parent.startedAt &&
        row.startedAt >= rootsStartedAt
      ) {
        proven.add(row.pid);
        grew = true;
      }
    }
  }
  return proven;
}

function planProven(
  input: KillPlanInput,
  byPid: Map<number, ProcessRow>,
  own: ProcessRow,
  proven: Set<number>,
  maxProcesses: number,
): KillPlan {
  const provenRows = [...proven].map((pid) => byPid.get(pid)!);
  const foreign = provenRows.filter((row) => row.uid !== input.ownUid);
  if (foreign.length > 0) throw new KillRefused("processes owned by another user", foreign);

  const groups = [...new Set(provenRows.map((row) => row.pgid))];
  const forbidden = groups.filter((group) => group <= 1 || group === own.pgid);
  if (forbidden.length > 0) {
    throw new KillRefused(
      `would signal process group ${forbidden.join(", ")} (init or this process's own group)`,
      provenRows.filter((row) => forbidden.includes(row.pgid)),
    );
  }
  const strangers = input.rows.filter((row) => groups.includes(row.pgid) && !proven.has(row.pid));
  if (strangers.length > 0) throw new KillRefused("a group to kill holds processes not tied to the rig", strangers);

  const pids = input.rows.filter((row) => groups.includes(row.pgid)).map((row) => row.pid);
  if (pids.length > maxProcesses) {
    throw new KillRefused(`${pids.length} processes exceed the bound of ${maxProcesses}`, provenRows);
  }
  // Each disagreement is described field by field, so a refusal on a machine nobody can
  // inspect afterwards (a CI runner) still says which fact differed and how.
  const disagreeing: ProcessRow[] = [];
  const differences: string[] = [];
  for (const row of pids.map((pid) => byPid.get(pid)!)) {
    let facts: ProcessFacts | undefined;
    try {
      facts = input.confirm(row.pid);
    } catch (error) {
      disagreeing.push(row);
      differences.push(`${row.pid}: confirm threw ${(error as Error).message}`);
      continue;
    }
    if (facts === undefined) {
      disagreeing.push(row);
      differences.push(`${row.pid}: gone or unreadable on the second read`);
      continue;
    }
    const fields = (["pid", "ppid", "pgid", "uid", "startedAt", "executablePath"] as const)
      .filter((field) => facts[field] !== row[field])
      .map((field) => `${field} ${JSON.stringify(row[field])} vs ${JSON.stringify(facts[field])}`);
    if (!row.executablePath) fields.push("table has no executable path");
    if (fields.length > 0) {
      disagreeing.push(row);
      differences.push(`${row.pid}: ${fields.join(", ")}`);
    }
  }
  if (disagreeing.length > 0) {
    throw new KillRefused(
      `a separate read of these processes disagrees with the table (table vs second read: ${differences.join("; ")})`,
      disagreeing,
    );
  }
  return { groups, pids };
}
