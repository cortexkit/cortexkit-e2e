import { afterEach, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { runBunTestFilesInSeparateProcesses } from "../../scripts/run-bun-test-files.js";

// Both Bun gates route every test file through this one function, so if it ever reported
// success for a file that failed, each gate would be green forever and nothing else in the
// repository would notice. Its other assertions are source-text checks in
// foundation-workflow.test.ts, which prove the runner is WIRED UP but never prove what it
// DOES. These invoke it for real.
//
// Fixtures are written to a temp directory rather than under tests/, because the
// cross-module gate discovers its population by scanning that directory and would adopt a
// deliberately failing file as one of its own.

const roots: string[] = [];

function fixtureRoot(): string {
  const root = mkdtempSync(join(tmpdir(), "cke2e-runner-"));
  roots.push(root);
  return root;
}

/** A file that passes, and records that it ran so a later assertion can prove it did not. */
function writePassingFile(root: string, name: string, marker: string): string {
  const path = join(root, `${name}.test.ts`);
  writeFileSync(
    path,
    `import { test, expect } from "bun:test";\n` +
      `import { writeFileSync } from "node:fs";\n` +
      `test("passes", () => { writeFileSync(${JSON.stringify(marker)}, "ran"); expect(1).toBe(1); });\n`,
  );
  return path;
}

// Fails by exiting with a distinctive code rather than by failing an assertion. Two
// reasons: the runner inherits its children's stdio, so an assertion failure would print a
// full failure block into every green CI run and read as a real defect; and a specific code
// proves the runner reports the child's ACTUAL exit status instead of flattening everything
// to 1. A genuinely failing test reaches the same branch of the runner by exiting 1.
const FIXTURE_EXIT_CODE = 3;

function writeFailingFile(root: string, name: string): string {
  const path = join(root, `${name}.test.ts`);
  writeFileSync(
    path,
    `import { test } from "bun:test";\ntest("exits", () => { process.exit(${FIXTURE_EXIT_CODE}); });\n`,
  );
  return path;
}

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

test("a file that fails makes the run fail, naming the file and its exit code", async () => {
  const root = fixtureRoot();
  const passing = writePassingFile(root, "ok", join(root, "ok.marker"));
  const failing = writeFailingFile(root, "bad");

  await expect(runBunTestFilesInSeparateProcesses([passing, failing], "probe")).rejects.toThrow(
    `${failing} exited with code ${FIXTURE_EXIT_CODE}`,
  );
});

test("a run of only passing files resolves", async () => {
  const root = fixtureRoot();
  const marker = join(root, "ok.marker");
  const passing = writePassingFile(root, "ok", marker);

  await runBunTestFilesInSeparateProcesses([passing], "probe");
  expect(existsSync(marker), "the passing file did not actually execute").toBe(true);
});

test("the run stops at the first failure instead of continuing through the list", async () => {
  const root = fixtureRoot();
  const failing = writeFailingFile(root, "bad");
  const marker = join(root, "later.marker");
  const later = writePassingFile(root, "later", marker);

  await expect(runBunTestFilesInSeparateProcesses([failing, later], "probe")).rejects.toThrow(failing);

  // The marker is what makes this non-vacuous: without it the assertion above would pass
  // even if the runner had gone on to invoke every remaining file.
  expect(existsSync(marker), "a file after the failure was still invoked").toBe(false);
});

test("a listed file that does not exist fails the run rather than being passed over", async () => {
  const root = fixtureRoot();
  const missing = join(root, "absent.test.ts");

  await expect(runBunTestFilesInSeparateProcesses([missing], "probe")).rejects.toThrow(missing);
});

// KNOWN LIMITATION, asserted here as current behaviour rather than left to be discovered:
// `bun test` exits 0 for a file that executes no tests at all, so the runner cannot tell an
// empty file from a passing one. The gates do not rely on the runner for this — files whose
// tests are gated on built sibling binaries fail loudly instead of skipping when
// CKE2E_REQUIRE_BINS or CI is set, which is the case that has actually occurred. Measured at
// the time of writing: zero of the 42 files across both gate populations execute no tests.
// If the runner is ever made strict about this, this test is the one that will redden, and
// the correct response is to update it rather than to restore the weaker behaviour.
test("a file that executes no tests is currently indistinguishable from a passing one", async () => {
  const root = fixtureRoot();
  const empty = join(root, "empty.test.ts");
  writeFileSync(empty, `export const nothing = 1;\n`);

  await runBunTestFilesInSeparateProcesses([empty], "probe");
});
