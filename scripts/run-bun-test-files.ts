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
    env: process.env,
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
 * Invokes each file in its own Bun process, stopping at the first failure. Returns only when
 * every file completed successfully; the completion count is compared against the number of
 * files invoked so a short run cannot be mistaken for a green one.
 */
export async function runBunTestFilesInSeparateProcesses(files: readonly string[], label: string): Promise<void> {
  const expectedCount = files.length;
  let invokedCount = 0;
  let completedCount = 0;
  try {
    for (const file of files) {
      invokedCount += 1;
      const exitCode = await runOneFile(file);
      if (exitCode !== 0) throw new Error(`${file} exited with code ${exitCode}`);
      completedCount += 1;
      console.log(`${label} completed ${completedCount}/${expectedCount}: ${file}`);
    }
    if (invokedCount !== expectedCount || completedCount !== expectedCount) {
      throw new Error(`${label} completed ${completedCount} of ${invokedCount} invoked files, expected exactly ${expectedCount}`);
    }
    console.log(`${label} completed exactly ${expectedCount} files.`);
  } finally {
    await reconcileActiveChild();
  }
}
