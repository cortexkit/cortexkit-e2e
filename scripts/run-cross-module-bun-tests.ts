/**
 * Canonical cross-module Bun gate.
 *
 * Discovers every test file under tests/ and runs each in its own Bun process. Discovery is
 * by directory scan rather than a checked-in list so a newly added test cannot be silently
 * excluded from the gate; the scan is sorted so the run order is deterministic.
 */

import { readdirSync, readFileSync, statSync } from "node:fs";

import { runBunTestFilesInSeparateProcesses } from "./run-bun-test-files.js";

const TEST_ROOT = "tests";
const TEST_FILE_PATTERN = /\.test\.ts$/;
// A file under tests/ that declares test blocks but is not named *.test.ts is invisible to
// this gate, and to Bun's own runner, which uses the same suffix convention. So such a file
// runs NOWHERE: renaming a suite, or adding one under a name that reads like a helper,
// removes it from the gate with no failure and no diff to the runner.
const TEST_BLOCK_PATTERN = /^\s*(?:test|it|describe)\s*(?:\.\w+)*\s*\(/m;

export function discoverAllTypeScript(directory: string): string[] {
  const found: string[] = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = `${directory}/${entry.name}`;
    if (entry.isDirectory()) found.push(...discoverAllTypeScript(path));
    else if (entry.isFile() && entry.name.endsWith(".ts")) found.push(path);
  }
  return found;
}

/**
 * Fail on any file under tests/ that declares tests but cannot be discovered.
 *
 * The discovery counterpart to the anti-masking binary gate: both exist so a suite that
 * stops running fails loudly instead of silently shrinking the population. Deriving this
 * from FILE CONTENT rather than from an expected count is deliberate -- a count asserted
 * against the scan that produced it proves non-shrinkage but never completeness, and would
 * need editing on every legitimate test addition, which is how such assertions end up
 * rubber-stamped.
 */
export function assertNoUndiscoverableSuites(all: readonly string[], discovered: readonly string[]): void {
  const discoveredSet = new Set(discovered);
  const orphans = all.filter((path) => !discoveredSet.has(path) && TEST_BLOCK_PATTERN.test(readFileSync(path, "utf8")));
  if (orphans.length > 0) {
    throw new Error(
      `Files under ${TEST_ROOT}/ declare tests but are not discovered by this gate (rename them to *.test.ts): ${orphans.join(", ")}`,
    );
  }
}

export function partitionDiscovered(all: readonly string[]): { files: string[] } {
  return { files: all.filter((path) => TEST_FILE_PATTERN.test(path)) };
}

async function main(): Promise<void> {
  if (process.argv.slice(2).length !== 0) throw new Error("The cross-module runner does not accept command-line arguments");
  if (!statSync(TEST_ROOT).isDirectory()) throw new Error(`Test root is not a directory: ${TEST_ROOT}`);
  const all = discoverAllTypeScript(TEST_ROOT).sort();
  const { files } = partitionDiscovered(all);
  if (files.length === 0) throw new Error("Cross-module runner discovered no test files");
  assertNoUndiscoverableSuites(all, files);
  // The shared runner requires binaries and Docker while CI is off.
  await runBunTestFilesInSeparateProcesses(files, "Cross-module Bun test");
}

// Only run the gate when this file is the entrypoint. Without the guard, a test that
// imports the discovery helpers would execute the entire cross-module suite as a side
// effect of the import -- from inside a test that suite is itself running.
if (import.meta.main) {
  try {
    await main();
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
