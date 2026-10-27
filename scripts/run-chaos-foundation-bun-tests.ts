import { readdirSync, statSync } from "node:fs";

import { foundationExcludedTests, foundationTestInventory } from "./chaos-foundation-test-inventory.js";
import { runBunTestFilesInSeparateProcesses } from "./run-bun-test-files.js";

const FOUNDATION_TEST_COUNT = 37;
const FOUNDATION_TEST_ROOT = "tests/chaos";
const foundationTestPathPattern = /^tests\/chaos\/[^/]+\.test\.ts$/;

// Each foundation file receives a fresh Bun process so test-owned child lifecycles cannot cross file boundaries.

// The inventory's own length proves it has not shrunk, but it cannot prove completeness:
// completeness is a claim about the directory, while the count is a claim about the list.
// So the population is read from disk, and any file that is neither listed nor excluded by
// name is reported and fails the run, rather than silently leaving the gate.
function validateInventoryCoversDirectory(): void {
  const present = new Set<string>();
  for (const entry of readdirSync(FOUNDATION_TEST_ROOT)) {
    if (entry.endsWith(".test.ts")) present.add(`${FOUNDATION_TEST_ROOT}/${entry}`);
  }
  const listed = new Set<string>(foundationTestInventory);
  const excluded = new Set(Object.keys(foundationExcludedTests));
  const unclassified: string[] = [];
  for (const file of present) {
    if (!listed.has(file) && !excluded.has(file)) unclassified.push(file);
  }
  if (unclassified.length > 0) {
    throw new Error(
      `Foundation test files are neither in the inventory nor excluded by name: ${unclassified.sort().join(", ")}`,
    );
  }
  for (const file of excluded) {
    if (!present.has(file)) throw new Error(`Foundation exclusion names a file that does not exist: ${file}`);
    if (listed.has(file)) throw new Error(`Foundation test is both excluded and in the inventory: ${file}`);
  }
}

function validateInventory(): void {
  if (foundationTestInventory.length !== FOUNDATION_TEST_COUNT) {
    throw new Error(`Foundation test inventory has ${foundationTestInventory.length} files, expected ${FOUNDATION_TEST_COUNT}`);
  }
  if (new Set(foundationTestInventory).size !== FOUNDATION_TEST_COUNT) {
    throw new Error("Foundation test inventory contains duplicate files");
  }
  for (const file of foundationTestInventory) {
    if (!foundationTestPathPattern.test(file)) throw new Error(`Invalid foundation test path: ${file}`);
    try {
      if (!statSync(file).isFile()) throw new Error(`Foundation test path is not a file: ${file}`);
    } catch (error) {
      if (error instanceof Error && error.message.startsWith("Foundation test path is not a file:")) throw error;
      throw new Error(`Foundation test path does not exist as a file: ${file}`);
    }
  }
}

async function main(): Promise<void> {
  if (process.argv.slice(2).length !== 0) throw new Error("The foundation runner does not accept command-line arguments");
  validateInventory();
  validateInventoryCoversDirectory();
  // The shared runner requires binaries and Docker while CI is off.
  await runBunTestFilesInSeparateProcesses(foundationTestInventory, "Foundation Bun test");
}

try {
  await main();
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}
