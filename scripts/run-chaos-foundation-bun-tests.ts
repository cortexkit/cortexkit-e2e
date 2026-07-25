import { statSync } from "node:fs";

import { foundationTestInventory } from "./chaos-foundation-test-inventory.js";
import { runBunTestFilesInSeparateProcesses } from "./run-bun-test-files.js";

const FOUNDATION_TEST_COUNT = 30;
const foundationTestPathPattern = /^tests\/chaos\/[^/]+\.test\.ts$/;

// Each foundation file receives a fresh Bun process so test-owned child lifecycles cannot cross file boundaries.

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
  await runBunTestFilesInSeparateProcesses(foundationTestInventory, "Foundation Bun test");
}

try {
  await main();
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}
