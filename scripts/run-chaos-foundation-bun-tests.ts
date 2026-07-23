import { statSync } from "node:fs";

import { foundationTestInventory } from "./chaos-foundation-test-inventory.js";

const FOUNDATION_TEST_COUNT = 27;
const foundationTestPathPattern = /^tests\/chaos\/[^/]+\.test\.ts$/;
let activeChild: ReturnType<typeof Bun.spawn> | undefined;
let interruptedSignal: NodeJS.Signals | undefined;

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

function handleInterruption(signal: NodeJS.Signals): void {
  interruptedSignal ??= signal;
  activeChild?.kill("SIGKILL");
}

async function reconcileActiveChild(): Promise<void> {
  const child = activeChild;
  if (child === undefined) return;
  child.kill("SIGKILL");
  try {
    await child.exited;
  } finally {
    activeChild = undefined;
  }
}

async function runFoundationTest(file: (typeof foundationTestInventory)[number]): Promise<number> {
  if (interruptedSignal !== undefined) throw new Error(`Foundation runner interrupted by ${interruptedSignal}`);
  const child = Bun.spawn([process.execPath, "test", "--max-concurrency", "1", file], {
    env: process.env,
    stdin: "inherit",
    stdout: "inherit",
    stderr: "inherit",
  });
  activeChild = child;
  const exitCode = await child.exited;
  activeChild = undefined;
  if (interruptedSignal !== undefined) throw new Error(`Foundation runner interrupted by ${interruptedSignal}`);
  return exitCode;
}

async function main(): Promise<void> {
  if (process.argv.slice(2).length !== 0) throw new Error("The foundation runner does not accept command-line arguments");
  validateInventory();
  let invokedCount = 0;
  let completedCount = 0;
  try {
    for (const file of foundationTestInventory) {
      invokedCount += 1;
      const exitCode = await runFoundationTest(file);
      if (exitCode !== 0) throw new Error(`${file} exited with code ${exitCode}`);
      completedCount += 1;
      console.log(`Foundation Bun test completed ${completedCount}/${FOUNDATION_TEST_COUNT}: ${file}`);
    }
    if (invokedCount !== FOUNDATION_TEST_COUNT || completedCount !== FOUNDATION_TEST_COUNT) {
      throw new Error(`Foundation runner completed ${completedCount} of ${invokedCount} invoked files, expected exactly ${FOUNDATION_TEST_COUNT}`);
    }
    console.log(`Foundation Bun tests completed exactly ${FOUNDATION_TEST_COUNT} files.`);
  } finally {
    await reconcileActiveChild();
  }
}

process.on("SIGINT", () => handleInterruption("SIGINT"));
process.on("SIGTERM", () => handleInterruption("SIGTERM"));

try {
  await main();
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}
