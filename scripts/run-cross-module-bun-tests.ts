/**
 * Canonical cross-module Bun gate.
 *
 * Discovers every test file under tests/ and runs each in its own Bun process. Discovery is
 * by directory scan rather than a checked-in list so a newly added test cannot be silently
 * excluded from the gate; the scan is sorted so the run order is deterministic.
 */

import { readdirSync, statSync } from "node:fs";

import { runBunTestFilesInSeparateProcesses } from "./run-bun-test-files.js";

const TEST_ROOT = "tests";
const TEST_FILE_PATTERN = /\.test\.ts$/;

function discoverTestFiles(directory: string): string[] {
  const found: string[] = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = `${directory}/${entry.name}`;
    if (entry.isDirectory()) found.push(...discoverTestFiles(path));
    else if (entry.isFile() && TEST_FILE_PATTERN.test(entry.name)) found.push(path);
  }
  return found;
}

async function main(): Promise<void> {
  if (process.argv.slice(2).length !== 0) throw new Error("The cross-module runner does not accept command-line arguments");
  if (!statSync(TEST_ROOT).isDirectory()) throw new Error(`Test root is not a directory: ${TEST_ROOT}`);
  const files = discoverTestFiles(TEST_ROOT).sort();
  if (files.length === 0) throw new Error("Cross-module runner discovered no test files");
  await runBunTestFilesInSeparateProcesses(files, "Cross-module Bun test");
}

try {
  await main();
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}
