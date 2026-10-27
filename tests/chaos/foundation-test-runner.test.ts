import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { runBunTestFilesInSeparateProcesses, slowestFilesSummary } from "../../scripts/run-bun-test-files.js";
import { assertNoUndiscoverableSuites, discoverAllTypeScript, partitionDiscovered } from "../../scripts/run-cross-module-bun-tests.js";
import { runLedgerPath } from "../../scripts/run-ledger.js";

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

// Every test here invokes the real runner, which appends to the run ledger. Without this
// redirect the fixture runs would write "probe" entries into the developer's real ledger --
// the durable record whose whole value is answering "when did a REAL gate last pass here".
// Diluting it with fixture noise would defeat the thing being tested.
let previousStateHome: string | undefined;

beforeEach(() => {
  previousStateHome = process.env.XDG_STATE_HOME;
  process.env.XDG_STATE_HOME = mkdtempSync(join(tmpdir(), "cke2e-ledger-"));
});

afterEach(() => {
  const used = process.env.XDG_STATE_HOME;
  if (previousStateHome === undefined) delete process.env.XDG_STATE_HOME;
  else process.env.XDG_STATE_HOME = previousStateHome;
  if (used !== undefined) rmSync(used, { recursive: true, force: true });
});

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

test("canonical runner children require prerequisites by default and preserve caller overrides", async () => {
  const root = fixtureRoot();
  const keys = ["CKE2E_REQUIRE_BINS", "CKE2E_REQUIRE_DOCKER", "CKE2E_CHAOS_FOUNDATION_LINUX"] as const;
  const previous = keys.map((key) => process.env[key]);
  const child = join(root, "environment.test.ts");
  try {
    for (const key of keys) delete process.env[key];
    writeFileSync(child, `import { test, expect } from "bun:test";
      test("required defaults", () => {
        expect(process.env.CKE2E_REQUIRE_BINS).toBe("1");
        expect(process.env.CKE2E_REQUIRE_DOCKER).toBe("1");
        expect(process.env.CKE2E_CHAOS_FOUNDATION_LINUX).toBeUndefined();
      });`);
    await runBunTestFilesInSeparateProcesses([child], "defaults");
    process.env.CKE2E_REQUIRE_BINS = "";
    process.env.CKE2E_REQUIRE_DOCKER = "0";
    process.env.CKE2E_CHAOS_FOUNDATION_LINUX = "optional";
    writeFileSync(child, `import { test, expect } from "bun:test";
      test("caller overrides", () => {
        expect(process.env.CKE2E_REQUIRE_BINS).toBe("");
        expect(process.env.CKE2E_REQUIRE_DOCKER).toBe("0");
        expect(process.env.CKE2E_CHAOS_FOUNDATION_LINUX).toBe("optional");
      });`);
    await runBunTestFilesInSeparateProcesses([child], "overrides");
  } finally {
    keys.forEach((key, index) => {
      const value = previous[index];
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    });
  }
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
// The cross-module gate discovers its population by scanning tests/ for *.test.ts. A file
// that declares tests under any other name runs NOWHERE -- not in this gate, not under Bun's
// own runner, which uses the same convention -- and nothing reports it. These prove the
// guard against that, in both directions: an undiscoverable suite is named and fails, and a
// genuine non-test helper is not.
test("a file declaring tests that discovery cannot see is named and rejected", () => {
  const root = fixtureRoot();
  const orphan = join(root, "renamed-suite.ts");
  writeFileSync(orphan, `import { test } from "bun:test";\ntest("still here", () => {});\n`);
  const helper = join(root, "helper.ts");
  writeFileSync(helper, `export const shared = 1;\n`);
  const discoverable = join(root, "real.test.ts");
  writeFileSync(discoverable, `import { test } from "bun:test";\ntest("ok", () => {});\n`);

  const all = discoverAllTypeScript(root).sort();
  const { files } = partitionDiscovered(all);
  expect(files).toEqual([discoverable]);
  // Naming the file is the point: "a suite is missing" without saying which one leaves the
  // reader to diff a directory against their memory of it.
  expect(() => assertNoUndiscoverableSuites(all, files)).toThrow(orphan);
  // The helper must not be swept up, or the rule becomes noise and gets suppressed.
  expect(() => assertNoUndiscoverableSuites(all, files)).not.toThrow(helper);
});

test("helpers that declare no tests are not reported", () => {
  const root = fixtureRoot();
  writeFileSync(join(root, "support.ts"), `export function build() { return 1; }\n`);
  writeFileSync(join(root, "real.test.ts"), `import { test } from "bun:test";\ntest("ok", () => {});\n`);

  const all = discoverAllTypeScript(root).sort();
  const { files } = partitionDiscovered(all);
  // The negative direction: without this, a rule that flagged every non-test file would
  // pass the test above while being unusable in practice.
  expect(() => assertNoUndiscoverableSuites(all, files)).not.toThrow();
});

test("a file that executes no tests is currently indistinguishable from a passing one", async () => {
  const root = fixtureRoot();
  const empty = join(root, "empty.test.ts");
  writeFileSync(empty, `export const nothing = 1;\n`);

  await runBunTestFilesInSeparateProcesses([empty], "probe");
});

// The ledger exists to answer "when did a gate last pass on this machine" long after the
// run. A ledger that silently stops being written is worse than none, because the gap only
// shows up when someone is relying on the history being complete -- so these read the file
// back rather than trusting that the call was made.
//
// XDG_STATE_HOME redirects the path into a temp directory, which keeps the assertions off
// the developer's real ledger and lets them assert on an exact line count.
function ledgerEntries(root: string): Array<Record<string, unknown>> {
  const path = runLedgerPath({ XDG_STATE_HOME: root } as NodeJS.ProcessEnv);
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

// The blanket redirect above keeps fixture runs out of the real ledger; this narrows it
// further to a root the test can read back and count exactly.
async function withLedgerRoot<T>(root: string, run: () => Promise<T>): Promise<T> {
  const previous = process.env.XDG_STATE_HOME;
  process.env.XDG_STATE_HOME = root;
  try {
    return await run();
  } finally {
    if (previous === undefined) delete process.env.XDG_STATE_HOME;
    else process.env.XDG_STATE_HOME = previous;
  }
}

test("a passing run appends one ledger entry recording the outcome and file count", async () => {
  const root = fixtureRoot();
  const passing = writePassingFile(root, "ok", join(root, "ok.marker"));

  await withLedgerRoot(root, () => runBunTestFilesInSeparateProcesses([passing], "probe"));

  const entries = ledgerEntries(root);
  expect(entries).toHaveLength(1);
  expect(entries[0]).toMatchObject({ label: "probe", outcome: "pass", expectedFiles: 1, completedFiles: 1 });
  // Asserting the timestamp PARSES rather than that the field exists: an unparseable string
  // would satisfy toMatchObject and make every dated query silently wrong.
  expect(Number.isNaN(Date.parse(String(entries[0]!.finishedAt)))).toBe(false);
  // Each file's own wall time is recorded under its path, as a real non-negative duration.
  const durations = entries[0]!.fileDurationsMs as Record<string, number>;
  expect(Object.keys(durations)).toEqual([passing]);
  expect(Number.isFinite(durations[passing]) && durations[passing]! >= 0).toBe(true);
});

test("a failing run is recorded too, naming the file and exit code", async () => {
  const root = fixtureRoot();
  const failing = writeFailingFile(root, "bad");

  await withLedgerRoot(root, async () => {
    await expect(runBunTestFilesInSeparateProcesses([failing], "probe")).rejects.toThrow(failing);
  });

  // The failure case is the one a bare "did it write something" check would miss: recording
  // only successes cannot answer whether the machine was healthy at a given moment, which is
  // half of what the ledger is for.
  const entries = ledgerEntries(root);
  expect(entries).toHaveLength(1);
  expect(entries[0]).toMatchObject({
    outcome: "fail",
    expectedFiles: 1,
    completedFiles: 0,
    failedFile: failing,
    exitCode: FIXTURE_EXIT_CODE,
  });
  // The failing file's time is recorded too: a slow failure is still a slow gate.
  expect(Object.keys(entries[0]!.fileDurationsMs as Record<string, number>)).toEqual([failing]);
});

test("the slowest-files summary orders by duration and keeps the five slowest", () => {
  const summary = slowestFilesSummary("probe", { a: 1_000, b: 9_000, c: 3_000, d: 7_000, e: 5_000, f: 2_000 });
  expect(summary.split("\n")).toEqual([
    "probe slowest files:",
    "     9.0 s  b",
    "     7.0 s  d",
    "     5.0 s  e",
    "     3.0 s  c",
    "     2.0 s  f",
  ]);
});

test("an unwritable ledger does not change a run's verdict", async () => {
  const root = fixtureRoot();
  const passing = writePassingFile(root, "ok", join(root, "ok.marker"));
  // A regular file where the ledger's parent directory must go, so mkdirSync cannot create
  // it. A full disk or a read-only home reaches the same branch.
  const blocked = join(root, "blocked");
  writeFileSync(blocked, "not a directory");

  // The point of the whole test: refusing to report a green suite because a log line could
  // not be appended would turn a full disk into a test failure.
  await withLedgerRoot(blocked, () => runBunTestFilesInSeparateProcesses([passing], "probe"));

  expect(ledgerEntries(blocked)).toHaveLength(0);
});

test("an unwritable ledger does not mask the failure of the run it was recording", async () => {
  const root = fixtureRoot();
  const failing = writeFailingFile(root, "boom");
  const blocked = join(root, "blocked");
  writeFileSync(blocked, "not a directory");

  // The ledger write happens in a `finally`, which is the one place an incidental error can
  // REPLACE the real one: a throw there would surface as "could not append to ..." and send
  // whoever reads it to debug the disk rather than the failing test. The test above proves a
  // ledger failure does not turn a green run red; this proves the harder direction, that it
  // does not overwrite WHY a red run was red.
  await withLedgerRoot(blocked, async () => {
    await expect(runBunTestFilesInSeparateProcesses([failing], "probe")).rejects.toThrow(
      new RegExp(`exited with code ${FIXTURE_EXIT_CODE}`),
    );
  });

  expect(ledgerEntries(blocked)).toHaveLength(0);
});
