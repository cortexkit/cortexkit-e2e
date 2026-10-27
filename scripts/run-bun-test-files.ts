/**
 * Runs Bun test files one per process.
 *
 * A single Bun process that runs many test files can fail to observe a spawned child's
 * exit: the child runs to completion, but the promise awaiting it never settles, so a test
 * that waits on a process it started hangs until the harness gives up on it. The failure is
 * not specific to any one file — adding a second file to the process is enough to trigger it
 * — so the containment boundary has to be the file itself. Giving every file a fresh process
 * keeps test-owned child lifecycles from crossing file boundaries.
 *
 * The caller supplies the file list. Every listed file is invoked, and the run only reports
 * success once every one of them has completed successfully.
 */

import { hostname, platform } from "node:os";

import { appendRunLedgerEntry } from "./run-ledger.js";

let activeChild: ReturnType<typeof Bun.spawn> | undefined;
let interruptedSignal: NodeJS.Signals | undefined;

function handleInterruption(signal: NodeJS.Signals): void {
  interruptedSignal ??= signal;
  activeChild?.kill("SIGKILL");
}

process.on("SIGINT", () => handleInterruption("SIGINT"));
process.on("SIGTERM", () => handleInterruption("SIGTERM"));

/** Reaps a child left running when the loop exits early, so no test process outlives the runner. */
export async function reconcileActiveChild(): Promise<void> {
  const child = activeChild;
  if (child === undefined) return;
  child.kill("SIGKILL");
  try {
    await child.exited;
  } finally {
    activeChild = undefined;
  }
}

async function runOneFile(file: string): Promise<number> {
  if (interruptedSignal !== undefined) throw new Error(`Test runner interrupted by ${interruptedSignal}`);
  const child = Bun.spawn([process.execPath, "test", "--max-concurrency", "1", file], {
    // CI is disabled, so the canonical runners are the gate: missing prerequisites must
    // fail rather than silently omit suites. Explicit caller values still take precedence.
    // Both gates also run on macOS; only the Linux workflow requires Linux-specific tests.
    env: {
      CKE2E_REQUIRE_BINS: "1",
      CKE2E_REQUIRE_DOCKER: "1",
      ...process.env,
    },
    stdin: "inherit",
    stdout: "inherit",
    stderr: "inherit",
  });
  activeChild = child;
  const exitCode = await child.exited;
  activeChild = undefined;
  if (interruptedSignal !== undefined) throw new Error(`Test runner interrupted by ${interruptedSignal}`);
  return exitCode;
}

/**
 * The slowest files of a run, printed at its end so the gate's cost is visible on every run
 * without anyone having to go looking. Five is enough to show where the time goes.
 */
export function slowestFilesSummary(label: string, fileDurationsMs: Readonly<Record<string, number>>): string {
  const slowest = Object.entries(fileDurationsMs)
    .sort(([, a], [, b]) => b - a)
    .slice(0, 5)
    .map(([file, ms]) => `  ${(ms / 1000).toFixed(1).padStart(6)} s  ${file}`);
  return [`${label} slowest files:`, ...slowest].join("\n");
}

/**
 * Invokes each file in its own Bun process, stopping at the first failure. Returns only when
 * every file completed successfully; the completion count is compared against the number of
 * files invoked so a short run cannot be mistaken for a green one.
 */
export async function runBunTestFilesInSeparateProcesses(files: readonly string[], label: string): Promise<void> {
  const expectedCount = files.length;
  const startedAt = Date.now();
  let invokedCount = 0;
  let completedCount = 0;
  // Recorded as the run proceeds so the ledger can name the file that failed. Reconstructing
  // it from completedCount afterwards would be a guess at which file the count stopped on.
  let failedFile: string | undefined;
  let exitCode: number | undefined;
  const fileDurationsMs: Record<string, number> = {};
  try {
    for (const file of files) {
      invokedCount += 1;
      const fileStartedAt = Date.now();
      const code = await runOneFile(file);
      fileDurationsMs[file] = Date.now() - fileStartedAt;
      if (code !== 0) {
        failedFile = file;
        exitCode = code;
        throw new Error(`${file} exited with code ${code}`);
      }
      completedCount += 1;
      console.log(`${label} completed ${completedCount}/${expectedCount}: ${file}`);
    }
    if (invokedCount !== expectedCount || completedCount !== expectedCount) {
      throw new Error(`${label} completed ${completedCount} of ${invokedCount} invoked files, expected exactly ${expectedCount}`);
    }
    console.log(`${label} completed exactly ${expectedCount} files.`);
  } finally {
    console.log(slowestFilesSummary(label, fileDurationsMs));
    // In `finally` so an interrupted or failed run is recorded too: a ledger that holds only
    // successes cannot answer "was the machine healthy then", which is half of why it exists.
    appendRunLedgerEntry({
      finishedAt: new Date().toISOString(),
      label,
      outcome: completedCount === expectedCount ? "pass" : "fail",
      expectedFiles: expectedCount,
      completedFiles: completedCount,
      durationMs: Date.now() - startedAt,
      fileDurationsMs,
      ...(failedFile === undefined ? {} : { failedFile }),
      ...(exitCode === undefined ? {} : { exitCode }),
      host: { platform: platform(), hostname: hostname() },
    });
    await reconcileActiveChild();
  }
}
