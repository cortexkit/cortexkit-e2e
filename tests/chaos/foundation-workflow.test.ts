import { afterEach, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { parse as parseYaml } from "yaml";

import { foundationExcludedTests, foundationTestInventory } from '../../scripts/chaos-foundation-test-inventory.js';
import { finalizeSiblingCommitLedger, LAST_GREEN_SIBLING_COMMIT_SCHEMA, recordSiblingCommits, SIBLING_COMMIT_SNAPSHOT_SCHEMA } from '../../scripts/sibling-commit-ledger.js';

const roots: string[] = [];
// The `cargo test` half is deliberately `--workspace` and NOT `--all-targets`,
// which reads like the weaker choice and is not: cargo has three test
// populations -- inline #[cfg(test)] modules, tests/*.rs, and doc-tests -- and
// `--all-targets` EXCLUDES doc-tests. Measured on this workspace: `--workspace`
// emits a `Doc-tests chaos_wire` target running 4 tests, `--all-targets` emits
// none. Clippy above keeps `--all-targets` because linting has no doc-test
// population to lose. Anyone "strengthening" the test command to match clippy's
// flags would silently drop those 4 while every other target stayed green.
const rustFoundationCommands =
  "cargo metadata --locked --format-version 1 > /dev/null && cargo fmt --check && cargo clippy --locked --workspace --all-targets -- -D warnings && cargo test --locked --workspace --profile full-suite && cargo test --locked -p chaos-wire --features aimock-v3-corpus --test aimock_authority_v3 --bin generate_aimock_v3_fixture -- --test-threads=1";

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function record(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error(`${label} must be an object`);
  return value as Record<string, unknown>;
}

function workflow(path: string): Record<string, unknown> {
  return record(parseYaml(readFileSync(path, "utf8")), path);
}

test("local gate commands stay in parity with every workflow check step", () => {
  const gate = readFileSync("scripts/gate.sh", "utf8");
  const checks = new Map<string, string>();
  for (const match of gate.matchAll(/^check (?:fast|local|rust|linux) (\S+) \S+ <<'CHECK'\n([\s\S]*?)\nCHECK$/gm)) {
    const id = match[1]!;
    expect(checks.has(id), `duplicate gate check ${id}`).toBe(false);
    checks.set(id, match[2]!);
  }
  expect(checks.size).toBeGreaterThan(0);

  const stepChecks: Record<string, string[]> = {
    "e2e/ship-gate/Verify full history for F0 source pins": ["history"],
    "e2e/ship-gate/Typecheck the full source set": ["typecheck"],
    "e2e/ship-gate/Cross-module E2E suite": ["cross-module"],
    "e2e/ship-gate/Local C03 chaos conformance": ["c03"],
    "e2e/synapse-fixture-cache-hit/Re-provision restored read-only fixtures": ["fixture-cache"],
    "chaos-foundation/validation/Refuse tracked files under .cortexkit": ["tracked-agent-files"],
    "chaos-foundation/validation/Scan new commits for secrets": ["secret-scan"],
    "chaos-foundation/validation/Run canonical foundation gate": [
      "foundation-typecheck", "foundation-bun", "cargo-metadata", "cargo-format", "clippy", "chaos-wire", "corpus",
    ],
    "chaos-foundation/validation/Download and verify pinned k3s": ["k3s-pin"],
    "chaos-foundation/validation/Verify bootstrap-v2 runtime invariants": ["bootstrap-invariants"],
    "chaos-foundation/validation/Verify locked Rust dependency graph": ["cargo-metadata"],
    "chaos-foundation/validation/Check Rust formatting": ["cargo-format"],
    "chaos-foundation/validation/Lint Rust wire crate": ["clippy"],
    "chaos-foundation/validation/Test Rust wire crate": ["chaos-wire", "transport-helper"],
    "chaos-foundation/validation/Verify authority reachability baseline": ["reachability"],
    "chaos-foundation/validation/Run real-listener harness as root": ["listener-root"],
  };
  // These steps provision inputs or publish diagnostics; none is a test invocation.
  // Keep the names explicit so a new run step cannot silently become "setup".
  const setupSteps = new Set([
    "e2e/ship-gate/Free runner disk",
    "e2e/ship-gate/Drop sibling build intermediates",
    "chaos-foundation/validation/Free runner disk",
    "e2e/ship-gate/Prepare chaos specimen",
    "e2e/ship-gate/Provision SHA-verified Synapse fixtures",
    "e2e/ship-gate/Acquire reviewed AFT v0.64.0 binary",
    "e2e/ship-gate/Install dependencies",
    "e2e/nightly-alarm/File an issue naming the run",
    "e2e/nightly-close/Close the matching open nightly issue",
    "chaos-foundation/validation/Install secret-free locked dependencies",
    "chaos-foundation/validation/Expose only foundation dependencies",
    "chaos-foundation/validation/Detect platform pin changes",
    "chaos-foundation/validation/Install reviewed gitleaks 8.30.1",
  ]);
  const uncovered = new Set<string>();
  for (const match of gate.matchAll(/^uncovered (\S+) (\S+) '([^']+)' '[^']+'$/gm)) {
    uncovered.add(`${match[1]}/${match[2]}/${match[3]}`);
  }
  expect(uncovered.size, "the gate must print its known CI-only coverage limits").toBeGreaterThan(0);
  const normalize = (command: string) => command.split("\n")
    .map((line) => line.trim()).filter((line) => line && !line.startsWith("#")).join("\n");
  const scripts = record(JSON.parse(readFileSync("package.json", "utf8")).scripts, "package scripts");
  const seenSteps = new Set<string>();
  const seenChecks = new Set<string>();
  // The override is only for exercising the contract against a scratch workflow copy.
  const directory = process.env.CKE2E_GATE_WORKFLOW_DIR ?? ".github/workflows";
  for (const file of ["e2e", "chaos-foundation"]) {
    const jobs = record(workflow(join(directory, `${file}.yml`)).jobs, `${file} jobs`);
    for (const [jobName, rawJob] of Object.entries(jobs)) {
      const job = record(rawJob, jobName);
      if (!Array.isArray(job.steps)) continue;
      for (const rawStep of job.steps) {
        const step = record(rawStep, "workflow step");
        const key = `${file}/${jobName}/${step.name}`;
        if (step.run === undefined) {
          expect(String(step.uses), `unclassified action ${key}`).toMatch(
            /^(?:actions\/(?:checkout|cache(?:\/(?:restore|save))?|upload-artifact|create-github-app-token)@|dtolnay\/rust-toolchain@|\.\/(?:cortexkit-e2e\/)?\.github\/actions\/setup-reviewed-bun$)/,
          );
          continue;
        }
        seenSteps.add(key);
        if (setupSteps.has(key) || uncovered.has(key)) continue;
        const ids = stepChecks[key];
        expect(ids, `workflow check is missing from gate: ${key}`).toBeDefined();
        if (!ids) continue;
        let expected = String(step.run);
        if (key === "chaos-foundation/validation/Run canonical foundation gate") {
          expected = expected.replace("bun run test:chaos:foundation", String(scripts["test:chaos:foundation"]).split(" && ").join("\n"));
        }
        // The verifier's output path is local scratch instead of the hosted runner's /tmp.
        if (key === "chaos-foundation/validation/Download and verify pinned k3s") {
          expected = expected.replace("/tmp/k3s-verified", '"$GATE_SCRATCH/k3s-verified"');
        }
        const actual = ids.map((id) => {
          seenChecks.add(id);
          expect(checks.has(id), `gate check body is missing: ${id}`).toBe(true);
          return checks.get(id) ?? "";
        }).join("\n");
        expect(normalize(actual), `command text differs for ${key}`).toBe(normalize(expected));
      }
    }
  }
  // CI's cross-module runner discovers these files. The gate additionally runs them
  // on Linux because their signalling cases are deliberately disabled on macOS.
  expect(checks.get("rig-signalling")).toBe(
    "CKE2E_REQUIRE_BINS=1 bun test tests/rig-teardown.test.ts tests/rig-orphan-reaper.test.ts",
  );
  expect(String(scripts.test)).toBe("bun scripts/run-cross-module-bun-tests.ts");
  seenChecks.add("rig-signalling");
  expect([...checks.keys()].sort(), "gate has checks that no workflow runs").toEqual([...seenChecks].sort());
  expect([...seenSteps].sort(), "workflow steps were removed without updating gate coverage").toEqual(
    [...Object.keys(stepChecks), ...setupSteps, ...uncovered].sort(),
  );

  // Exercise orchestration with inert commands: no suites, network, or daemon are
  // started by this fixture. A rendezvous detects accidentally serialized suites.
  mkdirSync("target/scratch", { recursive: true });
  const root = mkdtempSync(resolve("target/scratch/gate-contract-"));
  roots.push(root);
  for (const directory of ["scripts", "bin", "node_modules/.bin", ".github/chaos-foundation/node_modules/.bin"]) {
    mkdirSync(join(root, directory), { recursive: true });
  }
  writeFileSync(join(root, "scripts/gate.sh"), gate);
  // The history check looks its pinned commit up here before it calls the inert git below.
  mkdirSync(join(root, "chaos"));
  writeFileSync(join(root, "chaos/commit-aliases.json"), readFileSync("chaos/commit-aliases.json"));
  const stub = (path: string, body: string) => writeFileSync(join(root, path), `#!/bin/bash\nset -eu\n${body}\n`, { mode: 0o755 });
  stub("bin/git", `case "$*" in
    'rev-parse --is-shallow-repository') echo false ;;
    'rev-parse HEAD') echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ;;
  esac`);
  stub("bin/date", 'read -r hour < "$GATE_TEST_CLOCK"; echo "$hour"');
  stub("bin/cargo", 'echo "cargo $*" >> "$GATE_TEST_LOG"');
  stub("bin/bun", `echo "bun $*" >> "$GATE_TEST_LOG"
    if [ "$*" = 'run test' ] || [ "$*" = 'scripts/run-chaos-foundation-bun-tests.ts' ]; then
      test "$CKE2E_REQUIRE_BINS" = 1
      test "$CKE2E_REQUIRE_DOCKER" = 1
    fi
    if [ "$*" = 'scripts/run-chaos-foundation-bun-tests.ts' ]; then touch "$GATE_TEST_RENDEZVOUS"; fi
    if [ "$*" = 'run test' ] && [ "\${GATE_TEST_PARALLEL:-0}" = 1 ]; then
      for attempt in {1..100}; do
        if [ -f "$GATE_TEST_RENDEZVOUS" ]; then exit 0; fi
        sleep 0.01
      done
      echo 'foundation suite was not started alongside cross-module' >&2
      exit 19
    fi`);
  stub("bin/ck", `echo "ck $*" >> "$GATE_TEST_LOG"
    printf 'gate-result\\tremote-probe\\tPASS\\t1s\\n'
    exit "\${GATE_TEST_REMOTE_RC:-0}"`);
  stub("scripts/check-cortexkit-layout.sh", 'echo layout-check >> "$GATE_TEST_LOG"');
  // Present as a stub so the scan runs here whether or not this machine has gitleaks.
  stub("bin/gitleaks", "exit 97");
  stub("scripts/scan-secrets.sh", 'echo secret-scan >> "$GATE_TEST_LOG"');
  stub("node_modules/.bin/tsc", 'echo root-tsc >> "$GATE_TEST_LOG"; exit "${GATE_TEST_TSC_RC:-0}"');
  stub(".github/chaos-foundation/node_modules/.bin/tsc", 'echo foundation-tsc >> "$GATE_TEST_LOG"');
  const runGate = (args: string[], hour: string, overrides: Record<string, string> = {}) => {
    const log = join(root, "commands.log");
    const clock = join(root, "clock");
    const rendezvous = join(root, "foundation.started");
    rmSync(rendezvous, { force: true });
    writeFileSync(log, "");
    writeFileSync(clock, `${hour}\n`);
    const result = Bun.spawnSync(["bash", "scripts/gate.sh", ...args], {
      cwd: root,
      env: {
        ...process.env, PATH: `${join(root, "bin")}:${process.env.PATH}`, GATE_TEST_LOG: log, GATE_TEST_CLOCK: clock,
        GATE_TEST_RENDEZVOUS: rendezvous, GATE_TEST_PARALLEL: "0",
        CKE2E_GATE_ANY_HOUR: "0", GATE_TEST_REMOTE_RC: "0", GATE_TEST_TSC_RC: "0",
        ...overrides,
      },
    });
    return { code: result.exitCode, output: result.stdout.toString() + result.stderr.toString(), commands: readFileSync(log, "utf8").trim().split("\n") };
  };
  const fastFailure = runGate(["--phase-1"], "02", { GATE_TEST_TSC_RC: "17" });
  expect(fastFailure.code).toBe(17);
  expect(fastFailure.output).toContain("FAIL typecheck (exit 17)");
  expect(fastFailure.commands).not.toContain("foundation-tsc");
  expect(fastFailure.commands).toContain("secret-scan");
  const outside = runGate([], "12");
  expect(outside.code).toBe(1);
  expect(outside.commands.some((command) => command.startsWith("ck motor run --platform linux --vcpus"))).toBe(true);
  expect(outside.commands).not.toContain("bun run test");
  expect(outside.commands).not.toContain("bun scripts/run-chaos-foundation-bun-tests.ts");
  expect(outside.output).toContain("gate-result\tremote-probe\tPASS\t1s");
  const override = runGate([], "12", { CKE2E_GATE_ANY_HOUR: "1", GATE_TEST_PARALLEL: "1" });
  expect(override.code).toBe(0);
  expect(override.commands).toContain("bun run test");
  expect(override.commands).toContain("bun scripts/run-chaos-foundation-bun-tests.ts");
  const remoteFailure = runGate([], "02", { GATE_TEST_REMOTE_RC: "25" });
  expect(remoteFailure.code).toBe(1);
  expect(remoteFailure.output).toContain("remote-linux-job\tFAIL(25)");
});

function privateSourceAccessAllowed(eventName: string, privileged: boolean): boolean {
  return eventName === "workflow_dispatch" && privileged === true;
}

// The foundation bridge must stay reachable, and the privileged half must stay narrow. These are
// two different properties and they are easy to collapse into one by accident.
//
// The bridge previously ran on workflow_dispatch ONLY. Push skipped it, schedule skipped it, this
// repository's maintainer lands directly on master rather than through pull requests, and nobody
// dispatches it routinely -- so the only CI path to the Rust workspace gates, the reachability
// probe and the foundation inventory was closed on every side at once. That is invisible from a green run list, because a job that never starts reports nothing.
//
// Widening it is safe only because chaos-foundation.yml's private-source-access job carries its OWN
// workflow_dispatch check. This test pins both halves: the bridge admits push to master, and the
// inner guard still exists. Deleting the inner guard while trusting this condition would extend
// private-source checkout to every push, which is the failure this pair exists to prevent.
test("the foundation bridge runs on master pushes while private-source access stays dispatch-only", () => {
  const e2e = workflow(".github/workflows/e2e.yml");
  const bridge = record(record(e2e.jobs, "e2e jobs")["chaos-foundation"], "chaos-foundation bridge");
  const condition = String(bridge.if);
  expect(condition).toContain("github.event_name == 'push'");
  expect(condition).toContain("refs/heads/master");
  expect(condition).toContain("github.event_name == 'workflow_dispatch'");

  const foundation = workflow(".github/workflows/chaos-foundation.yml");
  const privileged = record(record(foundation.jobs, "foundation jobs")["private-source-access"], "privileged job");
  const privilegedCondition = String(privileged.if);
  expect(privilegedCondition).toContain("workflow_dispatch");
  expect(privilegedCondition).toContain("privileged");

  // The secret-free job must carry NO condition: it is what a push run exists to execute, and a
  // condition added there would silently restore the closed-on-every-side state this fixed.
  const validation = record(record(foundation.jobs, "foundation jobs").validation, "validation job");
  expect(validation.if, "the secret-free validation job must run unconditionally").toBeUndefined();
});


function git(root: string, ...args: string[]) {
  return Bun.spawnSync(["git", "-C", root, ...args], { env: process.env });
}

// The reachability probe shells to `cargo check`, so it belongs with the cargo steps rather than
// inside the Bun suite: the Bun gate runs before any Rust step, where the crate is uncompiled and a
// cold check cannot finish inside a per-test budget. Running it after `cargo test` costs nothing
// because the crate is already built. This test guards that placement -- the probe's own drift
// detection is worthless if the workflow stops invoking it.
// The platform-pin detector was gated on `pull_request` alone, and this repository lands by
// direct push to master -- so pin changes in our own commits were never verified and the arm
// only ever fired for outside contributors. The failure is invisible on a run summary: a step
// whose condition excludes the only path anyone takes never starts, and a step that never
// starts looks exactly like one that keeps passing. This pins BOTH events so narrowing it back
// to either one alone fails by name.
test("the platform pin detector fires on push, not only on pull_request", () => {
  const foundation = workflow(join(import.meta.dir, "../../.github/workflows/chaos-foundation.yml"));
  const validation = record(record(foundation.jobs, "foundation jobs").validation, "validation job");
  const steps = validation.steps as Array<Record<string, unknown>>;

  const detector = steps.find((step) => String(step.name ?? "") === "Detect platform pin changes");
  expect(detector, "the platform pin detector step must exist").toBeDefined();

  const condition = String(record(detector!, "detector step").if ?? "");
  expect(condition, "the detector must fire on push -- this repo lands by direct push").toContain(
    "github.event_name == 'push'",
  );
  expect(condition, "the detector must still fire on pull_request for contributor branches").toContain(
    "github.event_name == 'pull_request'",
  );

  // An unknown base must verify rather than skip: the detector's own answer is the input to the
  // k3s verification gate, so spending an unknown as a 'no' silently disables that gate.
  const body = String(record(detector!, "detector step").run ?? "");
  expect(body, "an absent or unresolvable base sha must set changed=true rather than skip").toContain(
    "verifying pins rather than assuming unchanged",
  );
});

test("the foundation job checks authority reachability after the crate is built", () => {
  const foundation = workflow(join(import.meta.dir, "../../.github/workflows/chaos-foundation.yml"));
  const validation = record(record(foundation.jobs, "foundation jobs").validation, "validation job");
  const steps = validation.steps as Array<Record<string, unknown>>;
  const runs = steps.map((step) => String(step.run ?? ""));

  expect(steps.length).toBeGreaterThan(5);
  const probeIndex = runs.findIndex((run) =>
    run.includes("verify-authority-reachability-baseline.ts"),
  );
  const cargoTestIndex = runs.findIndex((run) => run.includes("cargo test --locked --workspace --profile full-suite"));

  expect(probeIndex).toBeGreaterThan(-1);
  expect(cargoTestIndex).toBeGreaterThan(-1);
  expect(probeIndex).toBeGreaterThan(cargoTestIndex);
});

// .cortexkit/ is git-ignored, and `git add -f` can still put a file from it into the index. The
// step that refuses that is the only check that sees it, so a deleted or emptied step would leave
// every run green. This pins the step by name and runs the layout check it calls against fixture
// repositories: one with only allowed files tracked, which must pass; one with a force-added
// private file, and one where a stray `!` rule un-ignores a private file, which must both fail
// naming the file.
test("the foundation job refuses tracked files under the ignored .cortexkit directory", () => {
  const foundation = workflow(join(import.meta.dir, "../../.github/workflows/chaos-foundation.yml"));
  const validation = record(record(foundation.jobs, "foundation jobs").validation, "validation job");
  const steps = validation.steps as Array<Record<string, unknown>>;
  const guard = steps.find((step) => step.name === "Refuse tracked files under .cortexkit");
  expect(guard, "the .cortexkit tracking guard step must exist").toBeDefined();
  expect(guard!.if, "the .cortexkit tracking guard must run unconditionally").toBeUndefined();
  const script = String(guard!.run ?? "");
  expect(script).toContain("scripts/check-cortexkit-layout.sh");
  const layoutCheck = readFileSync(join(import.meta.dir, "../../scripts/check-cortexkit-layout.sh"), "utf8");

  const fixture = (gitignore: string): string => {
    const root = mkdtempSync(join(tmpdir(), "cortexkit-tracking-guard-"));
    roots.push(root);
    expect(git(root, "init", "--quiet").exitCode).toBe(0);
    mkdirSync(join(root, "scripts"));
    writeFileSync(join(root, "scripts", "check-cortexkit-layout.sh"), layoutCheck);
    writeFileSync(join(root, ".gitignore"), gitignore);
    mkdirSync(join(root, ".cortexkit"));
    writeFileSync(join(root, ".cortexkit", "WORKER.md"), "guide\n");
    writeFileSync(join(root, ".cortexkit", "notes.md"), "internal\n");
    expect(git(root, "add", ".gitignore", ".cortexkit/WORKER.md").exitCode).toBe(0);
    return root;
  };
  const run = (root: string) => Bun.spawnSync(["bash", "-e", "-c", script], { cwd: root, env: process.env });
  const repositoryRules = ".cortexkit/*\n!.cortexkit/WORKER.md\n";

  const clean = fixture(repositoryRules);
  const cleanRun = run(clean);
  expect(cleanRun.exitCode, cleanRun.stderr.toString()).toBe(0);

  expect(git(clean, "add", "-f", ".cortexkit/notes.md").exitCode).toBe(0);
  const forced = run(clean);
  expect(forced.exitCode).toBe(1);
  expect(forced.stderr.toString()).toContain(".cortexkit/notes.md");

  // A file un-ignored by a stray rule is tracked but no longer ignored, which `ls-files -ci`
  // would never list.
  const unignored = fixture(`${repositoryRules}!.cortexkit/notes.md\n`);
  expect(git(unignored, "add", ".cortexkit/notes.md").exitCode).toBe(0);
  const unignoredRun = run(unignored);
  expect(unignoredRun.exitCode).toBe(1);
  expect(unignoredRun.stderr.toString()).toContain(".cortexkit/notes.md");
});

// Scanning too few commits looks the same as finding nothing, so the choice of range is pinned:
// an unknown base must scan the whole history, never an empty range.
test("the secret scan covers everything new, and everything when the base is unknown", () => {
  const root = mkdtempSync(join(tmpdir(), "secret-scan-"));
  roots.push(root);
  const run = (...args: string[]): string => {
    const result = git(root, ...args);
    expect(result.exitCode, result.stderr.toString()).toBe(0);
    return result.stdout.toString().trim();
  };
  const commit = (message: string): string => {
    run("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--quiet", "--allow-empty", "-m", message);
    return run("rev-parse", "HEAD");
  };
  run("init", "--quiet", "--initial-branch=main");
  const first = commit("first");
  run("checkout", "--quiet", "-b", "side");
  const side = commit("side");
  run("checkout", "--quiet", "main");
  const head = commit("second");
  mkdirSync(join(root, "bin"));
  writeFileSync(join(root, "bin/gitleaks"), '#!/bin/bash\nprintf "%s\\n" "$@"\n', { mode: 0o755 });
  const scan = (base: string): string[] => {
    const result = Bun.spawnSync(["bash", resolve("scripts/scan-secrets.sh")], {
      cwd: root, env: { ...process.env, PATH: `${join(root, "bin")}:${process.env.PATH}`, BASE_SHA: base },
    });
    expect(result.exitCode, result.stderr.toString()).toBe(0);
    return result.stdout.toString().trim().split("\n");
  };
  expect(scan(first)).toContain(`--log-opts=--full-history ${first}..HEAD`);
  expect(scan(first)).toContain("--redact");
  expect(scan(side)).toContain(`--log-opts=--full-history ${first}..HEAD`);
  expect(scan(head)).toEqual([`secret scan: no commits in ${head}..HEAD, so nothing was scanned`]);
  for (const unknown of ["", "0".repeat(40), "1".repeat(40)]) expect(scan(unknown)).toContain("--log-opts=--full-history HEAD");
});

const ledgerShaA = "a".repeat(40);
const ledgerShaB = "b".repeat(40);
const ledgerCommitDate = "2026-08-01T00:00:00Z";

function ledgerSnapshot(commits: Array<{ repository: string; sha: string }>): Record<string, unknown> {
  return {
    schemaVersion: SIBLING_COMMIT_SNAPSHOT_SCHEMA,
    recordedAt: "2026-08-09T00:00:00Z",
    commits: commits.map((commit) => ({ ...commit, committedAt: ledgerCommitDate })),
  };
}

function ledgerBaseline(commits: Array<{ repository: string; sha: string }>): Record<string, unknown> {
  return {
    schemaVersion: LAST_GREEN_SIBLING_COMMIT_SCHEMA,
    baselineRecordedAt: "2026-08-08T00:00:00Z",
    commits: commits.map((commit) => ({ ...commit, committedAt: ledgerCommitDate })),
  };
}

function writeLedgerFixture(root: string, current: Record<string, unknown>, baseline?: Record<string, unknown>): { currentPath: string; baselinePath: string; summaryPath: string } {
  const currentPath = join(root, "current.json");
  const baselinePath = join(root, "last-green.json");
  const summaryPath = join(root, "summary.md");
  writeFileSync(currentPath, `${JSON.stringify(current)}\n`);
  if (baseline !== undefined) writeFileSync(baselinePath, `${JSON.stringify(baseline)}\n`);
  return { currentPath, baselinePath, summaryPath };
}

test("sibling recorder derives its repository set from checked-out Git directories", () => {
  const root = mkdtempSync(join(tmpdir(), "sibling-ledger-record-"));
  roots.push(root);
  for (const repository of ["engram", "insula", "cortexkit-e2e"]) {
    const checkout = join(root, repository);
    mkdirSync(checkout);
    expect(git(checkout, "init", "--quiet").exitCode).toBe(0);
    expect(git(checkout, "config", "user.name", "Fixture").exitCode).toBe(0);
    expect(git(checkout, "config", "user.email", "fixture@example.invalid").exitCode).toBe(0);
    writeFileSync(join(checkout, "input"), `${repository}\n`);
    expect(git(checkout, "add", "input").exitCode).toBe(0);
    expect(git(checkout, "commit", "--quiet", "-m", "fixture").exitCode).toBe(0);
  }

  const outputPath = join(root, "current.json");
  const summaryPath = join(root, "summary.md");
  const snapshot = recordSiblingCommits(root, outputPath, ["cortexkit-e2e"], summaryPath, new Date("2026-08-10T00:00:00Z"));
  expect(snapshot.commits.map((commit) => commit.repository)).toEqual(["engram", "insula"]);
  expect(JSON.parse(readFileSync(outputPath, "utf8"))).toMatchObject({ schemaVersion: SIBLING_COMMIT_SNAPSHOT_SCHEMA, recordedAt: "2026-08-10T00:00:00.000Z" });
  expect(readFileSync(summaryPath, "utf8")).toContain("| engram |");
});

test("last-green sibling ledger reports no movement for identical sets", () => {
  const root = mkdtempSync(join(tmpdir(), "sibling-ledger-identical-"));
  roots.push(root);
  const files = writeLedgerFixture(
    root,
    ledgerSnapshot([
      { repository: "engram", sha: ledgerShaA },
      { repository: "insula", sha: ledgerShaB },
    ]),
    ledgerBaseline([
      { repository: "engram", sha: ledgerShaA },
      { repository: "insula", sha: ledgerShaB },
    ]),
  );

  const result = finalizeSiblingCommitLedger({ ...files, outcome: "failure", now: new Date("2026-08-10T00:00:00Z") });
  const report = readFileSync(files.summaryPath, "utf8");
  expect(result.baselineUpdated).toBe(false);
  expect(report).toContain("No repositories moved since the last green run.");
  expect(report).toContain("Last green: 2026-08-08T00:00:00Z (2 nights ago).");
});

test("last-green sibling ledger names a repository whose commit moved", () => {
  const root = mkdtempSync(join(tmpdir(), "sibling-ledger-moved-"));
  roots.push(root);
  const files = writeLedgerFixture(
    root,
    ledgerSnapshot([
      { repository: "engram", sha: ledgerShaB },
      { repository: "insula", sha: ledgerShaA },
    ]),
    ledgerBaseline([
      { repository: "engram", sha: ledgerShaA },
      { repository: "insula", sha: ledgerShaA },
    ]),
  );

  finalizeSiblingCommitLedger({ ...files, outcome: "failure", now: new Date("2026-08-10T00:00:00Z") });
  const report = readFileSync(files.summaryPath, "utf8");
  expect(report).toContain("**engram**");
  expect(report).toContain(`\`${ledgerShaA}\` -> \`${ledgerShaB}\``);
  expect(report).not.toContain("**insula**");
});

test("last-green sibling ledger refuses to compare disagreeing repository sets", () => {
  const root = mkdtempSync(join(tmpdir(), "sibling-ledger-disagreement-"));
  roots.push(root);
  const files = writeLedgerFixture(
    root,
    ledgerSnapshot([{ repository: "engram", sha: ledgerShaA }]),
    ledgerBaseline([{ repository: "insula", sha: ledgerShaA }]),
  );

  finalizeSiblingCommitLedger({ ...files, outcome: "failure", now: new Date("2026-08-10T00:00:00Z") });
  const report = readFileSync(files.summaryPath, "utf8");
  expect(report).toContain("BASELINE DISAGREEMENT:");
  expect(report).not.toContain("Repositories moved since the last green run:");
});

test("last-green sibling ledger distinguishes an absent baseline from no movement", () => {
  const root = mkdtempSync(join(tmpdir(), "sibling-ledger-no-baseline-"));
  roots.push(root);
  const files = writeLedgerFixture(root, ledgerSnapshot([{ repository: "engram", sha: ledgerShaA }]));

  finalizeSiblingCommitLedger({ ...files, outcome: "failure", now: new Date("2026-08-10T00:00:00Z") });
  const report = readFileSync(files.summaryPath, "utf8");
  expect(report).toContain("NO BASELINE:");
  expect(report).not.toContain("No repositories moved since the last green run.");
});

test("a failed baseline write reports its own error without changing the result", () => {
  const root = mkdtempSync(join(tmpdir(), "sibling-ledger-write-error-"));
  roots.push(root);
  const files = writeLedgerFixture(root, ledgerSnapshot([{ repository: "engram", sha: ledgerShaA }]));
  mkdirSync(files.baselinePath);

  const result = finalizeSiblingCommitLedger({ ...files, outcome: "success", now: new Date("2026-08-10T00:00:00Z") });
  const cli = Bun.spawnSync([
    "bun",
    "scripts/sibling-commit-ledger.ts",
    "finalize",
    "--current",
    files.currentPath,
    "--baseline",
    files.baselinePath,
    "--outcome",
    "success",
  ], { env: { ...process.env, GITHUB_STEP_SUMMARY: files.summaryPath } });
  expect(cli.exitCode).toBe(0);
  const report = readFileSync(files.summaryPath, "utf8");
  expect(result.baselineUpdated).toBe(false);
  expect(report).toContain("ERROR: could not update the last-green baseline");
  expect(report).not.toContain("updated at");
});

test("only a green run updates the sibling baseline", () => {
  const root = mkdtempSync(join(tmpdir(), "sibling-ledger-verdict-"));
  roots.push(root);
  const files = writeLedgerFixture(root, ledgerSnapshot([{ repository: "engram", sha: ledgerShaB }]));

  const green = finalizeSiblingCommitLedger({ ...files, outcome: "success", now: new Date("2026-08-10T00:00:00Z") });
  expect(green.baselineUpdated).toBe(true);
  const afterGreen = readFileSync(files.baselinePath, "utf8");
  expect(JSON.parse(afterGreen)).toMatchObject({
    schemaVersion: LAST_GREEN_SIBLING_COMMIT_SCHEMA,
    baselineRecordedAt: "2026-08-10T00:00:00.000Z",
    commits: [{ repository: "engram", sha: ledgerShaB }],
  });

  const red = finalizeSiblingCommitLedger({ ...files, outcome: "failure", now: new Date("2026-08-11T00:00:00Z") });
  expect(red.baselineUpdated).toBe(false);
  expect(readFileSync(files.baselinePath, "utf8")).toBe(afterGreen);
});

// The package.json script is pinned above, but CI does not run it: the foundation
// job spells the same commands out as its own steps. So the workflow needs its own
// assertion, or the two can drift and the pinned script becomes a claim about
// something nobody executes.
// The invariants verifier is only a gate if a job runs it. This is the same
// class the verifier itself was in until now -- present, correct, and invoked by
// nothing -- so pin the step rather than trusting that it stays wired.
test("the foundation job gates the bootstrap-v2 runtime invariants", () => {
  const foundation = workflow(".github/workflows/chaos-foundation.yml");
  const validation = record(record(foundation.jobs, "foundation jobs").validation, "validation job");
  const steps = validation.steps as Array<Record<string, unknown>>;
  const invariants = steps.find((step) => step.name === "Verify bootstrap-v2 runtime invariants");
  expect(invariants).toMatchObject({ run: "bun run chaos:verify-bootstrap-v2-invariants" });
  // The verifier no longer supports comparisons against frozen historical
  // baselines, so the package entry point is pinned without CLI mode flags.
  const scripts = record(JSON.parse(readFileSync("package.json", "utf8")) as Record<string, unknown>, "package.json").scripts;
  expect(record(scripts, "scripts")["chaos:verify-bootstrap-v2-invariants"]).toBe(
    "bun scripts/verify-chaos-aimock-bootstrap-v2-contract-foundation.ts",
  );
});

test("the foundation job runs cargo test over every test population", () => {
  const foundation = workflow(".github/workflows/chaos-foundation.yml");
  const validation = record(record(foundation.jobs, "foundation jobs").validation, "validation job");
  const steps = validation.steps as Array<Record<string, unknown>>;
  const cargoTest = steps.find((step) => step.name === "Test Rust wire crate");
  // Deliberately --workspace and NOT --all-targets. See the comment on
  // rustFoundationCommands: --all-targets silently excludes doc-tests, of which
  // this workspace has 4.
  expect(cargoTest).toMatchObject({ run:
    "cargo test --locked --workspace --profile full-suite\n" +
    "cargo test --locked -p chaos-wire --features aimock-v3-transport-test-helper --test aimock_v3_transport\n",
  });
  const clippy = steps.find((step) => step.name === "Lint Rust wire crate");
  expect(clippy).toMatchObject({ run: "cargo clippy --locked --workspace --all-targets -- -D warnings" });
});

// Root-only listener and transport tests are ignored in the normal unprivileged suite.
// Pin their root step, its unfiltered selection, and its count check so an ignored group
// cannot silently disappear from CI coverage.
test("the foundation job runs the ignored real-listener harness as root and checks its count", () => {
  const foundation = workflow(".github/workflows/chaos-foundation.yml");
  const validation = record(record(foundation.jobs, "foundation jobs").validation, "validation job");
  const steps = validation.steps as Array<Record<string, unknown>>;
  const harnessIndex = steps.findIndex((step) => step.name === "Run real-listener harness as root");
  const cargoTestIndex = steps.findIndex((step) => step.name === "Test Rust wire crate");
  expect(harnessIndex).toBeGreaterThan(cargoTestIndex);
  expect(cargoTestIndex).toBeGreaterThan(-1);
  const run = String(steps[harnessIndex]?.run ?? "");
  expect(run).toContain(
    "bun build --compile --target=bun-linux-x64 src/chaos/aimock/production/listener/main.ts --outfile /usr/local/bin/chaos-aimock-listener",
  );
  expect(run).toContain("cargo test --locked -p chaos-wire --lib --profile full-suite -- --ignored --test-threads=1");
  expect(run).toMatch(/sudo env .*cargo test/s);
  expect(run).toContain(`listener_expected=$(grep -c '^#\\[ignore = "real-listener harness' "$harness")`);
  expect(run).toContain(`expected=$(grep -R -h '^[[:space:]]*#\\[ignore = "real-listener harness' native/chaos-wire/src | wc -l)`);
  expect(run).toContain('test "$listener_expected" -gt 0');
  expect(run).toContain('test "$listener_expected" -eq "$(grep -c \'^#\\[test\\]\' "$harness")"');
  expect(run).toContain('test "$expected" -ge "$listener_expected"');
  expect(run).toContain("umask 077");
  expect(run).toContain("sudo install -d -m 0755 /etc/cortexkit /run/cortexkit");
  expect(run).toContain('test "${PIPESTATUS[0]}" -eq 0');
  expect(run).toContain('grep -Eq "^test result: ok\\. ${expected} passed; 0 failed;" /tmp/listener-harness.log');

  // Every harness test carries the ignore marker the step counts, so none runs unprivileged.
  const harness = readFileSync("native/chaos-wire/src/aimock_v3_bun_listener_process_tests.rs", "utf8");
  const tests = harness.match(/^#\[test\]$/gm) ?? [];
  const ignored = harness.match(/^#\[test\]\n#\[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"\]$/gm) ?? [];
  expect(tests.length).toBeGreaterThan(0);
  expect(ignored.length).toBe(tests.length);

  const transport = readFileSync("native/chaos-wire/src/aimock_v3_transport.rs", "utf8");
  const rootTests = [
    "bun_bind_shared_guards_refuse_unhardened_and_wrong_ids",
    "secure_socket_birth_transition_peer_and_cleanup_are_exact",
    "secure_probe_socket_birth_peer_and_cleanup_are_exact",
  ];
  for (const name of rootTests) {
    expect(transport).toContain(
      `#[test]\n        #[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]\n        fn ${name}()`,
    );
  }
  const transportIgnored = transport.match(/^\s*#\[ignore = "real-listener harness.*$/gm) ?? [];
  expect(transportIgnored.length).toBe(rootTests.length);
});

test("uses an exact privileged reusable bridge without manual source inputs", () => {
  const foundation = workflow(".github/workflows/chaos-foundation.yml");
  const triggers = record(foundation.on, "foundation triggers");
  const workflowDispatch = record(triggers.workflow_dispatch, "workflow_dispatch trigger");
  expect(record(record(workflowDispatch.inputs, "workflow_dispatch inputs").privileged, "workflow_dispatch privileged input")).toEqual({ description: "Run immutable private-source checkout after the secret-free foundation gate.", required: false, default: true, type: "boolean" });
  const workflowCall = record(triggers.workflow_call, "workflow_call trigger");
  const workflowCallInputs = record(workflowCall.inputs, "workflow_call inputs");
  const privileged = record(workflowCallInputs.privileged, "privileged input");
  expect(privileged).toEqual({ description: "Allow immutable private-source checkout after the secret-free foundation gate.", required: false, default: false, type: "boolean" });
  expect(Object.keys(record(workflowCall.secrets, "workflow_call secrets")).sort()).toEqual(["CK_CI_APP_ID", "CK_CI_APP_PRIVATE_KEY"]);

  const privateSourceAccess = record(record(foundation.jobs, "foundation jobs")["private-source-access"], "private source access job");
  expect(privateSourceAccess.if).toBe("${{ github.event_name == 'workflow_dispatch' && inputs.privileged == true }}");
  const privateAccessCases = [
    { name: "direct pull request", eventName: "pull_request", privileged: false, allowed: false },
    { name: "direct pull request with a forged privilege value", eventName: "pull_request", privileged: true, allowed: false },
    { name: "direct dispatch default", eventName: "workflow_dispatch", privileged: true, allowed: true },
    { name: "called manual dispatch through the E2E bridge", eventName: "workflow_dispatch", privileged: true, allowed: true },
    { name: "called manual dispatch without privilege", eventName: "workflow_dispatch", privileged: false, allowed: false },
    // THE CASE THE BRIDGE WIDENING MADE REACHABLE, and the reason that widening is safe. The
    // bridge passes privileged: true on EVERY invocation, including master pushes, so the input
    // alone no longer distinguishes a manual run from an automatic one. Only the event name does.
    // If this row ever flips to allowed, private-source checkout has silently extended to every
    // push -- the precise regression the inner job's own condition exists to prevent.
    { name: "master push through the bridge carrying privileged: true", eventName: "push", privileged: true, allowed: false },
    { name: "nightly schedule through the bridge", eventName: "schedule", privileged: true, allowed: false },
  ];
  for (const accessCase of privateAccessCases) expect(privateSourceAccessAllowed(accessCase.eventName, accessCase.privileged), accessCase.name).toBe(accessCase.allowed);

  const steps = privateSourceAccess.steps as Array<Record<string, unknown>>;
  const sourcePins = steps.find((step) => step.id === "reviewed-source-pins");
  expect(sourcePins).toMatchObject({ name: "Read and validate reviewed source pins", "working-directory": "cortexkit-e2e", run: "bun scripts/read-reviewed-source-pins.ts" });
  const checkouts = new Map(steps.filter((step) => typeof step.name === "string" && step.name.startsWith("Checkout ")).map((step) => [step.name as string, record(step.with, `${step.name} inputs`)]));
  expect(checkouts.get("Checkout cortexkit-e2e")?.ref).toBe("${{ github.sha }}");
  expect(checkouts.get("Checkout subconscious at reviewed SHA")?.ref).toBe("${{ steps.reviewed-source-pins.outputs.subconscious_sha }}");
  expect(checkouts.get("Checkout broca at reviewed SHA")?.ref).toBe("${{ steps.reviewed-source-pins.outputs.broca_sha }}");
  expect(checkouts.get("Checkout broca at reviewed SHA")?.repository).toBe("cortexkit/broca-private");
  expect(checkouts.get("Checkout broca at reviewed SHA")?.token).toBe("${{ steps.app-token.outputs.token }}");
  expect(record(steps.find((step) => step.id === "app-token")?.with, "private source token inputs").repositories).toBe("broca-private");
  const brocaCheckout = steps.find((step) => step.name === "Checkout broca at reviewed SHA")!;
  expect(brocaCheckout["continue-on-error"]).toBeUndefined();
  expect(brocaCheckout.if).toBeUndefined();
  expect([...checkouts.values()].filter((inputs) => inputs.path === "broca")).toHaveLength(1);
  expect(checkouts.get("Checkout synapse at reviewed SHA")?.ref).toBe("${{ steps.reviewed-source-pins.outputs.synapse_sha }}");
  expect(checkouts.get("Checkout callosum at reviewed SHA")?.ref).toBe("${{ steps.reviewed-source-pins.outputs.callosum_sha }}");
  expect(checkouts.get("Checkout commons at reviewed SHA")?.ref).toBe("${{ steps.reviewed-source-pins.outputs.commons_sha }}");
  expect(checkouts.get("Checkout Magic Context at reviewed SHA")?.ref).toBe("${{ steps.reviewed-source-pins.outputs.magic_context_sha }}");
  const provenanceRun = String(steps.find((step) => step.name === "Record and verify immutable checkout provenance")?.run);
  for (const output of ["subconscious_repository", "subconscious_sha", "broca_repository", "broca_sha", "broca_tag", "synapse_repository", "synapse_sha", "callosum_repository", "callosum_sha", "commons_repository", "commons_sha", "magic_context_repository", "magic_context_sha"]) expect(provenanceRun).toContain(`steps.reviewed-source-pins.outputs.${output}`);
  for (const manualInput of ["subconscious_sha", "broca_sha", "synapse_sha", "callosum_sha", "commons_sha", "magic_context_sha"]) expect(JSON.stringify(foundation)).not.toContain(`inputs.${manualInput}`);

  const e2e = workflow(".github/workflows/e2e.yml");
  const bridge = record(record(e2e.jobs, "E2E jobs")["chaos-foundation"], "E2E chaos foundation bridge");
  // The bridge admits master pushes as well as dispatch, because dispatch alone left the Rust
  // workspace gates and the reachability probe with no reachable trigger at all. The exact string
  // is pinned rather than pattern-matched so a narrowing back to dispatch-only fails here instead
  // of quietly closing the gate again.
  expect(bridge).toMatchObject({
    if: "${{ github.event_name == 'workflow_dispatch' || (github.event_name == 'push' && github.ref == 'refs/heads/master') }}",
    uses: "./.github/workflows/chaos-foundation.yml",
    secrets: "inherit",
  });
  const bridgeInputs = record(bridge.with, "E2E chaos foundation inputs");
  expect(bridgeInputs.privileged).toBe(true);
  expect(privateSourceAccessAllowed("workflow_dispatch", bridgeInputs.privileged === true)).toBe(true);
  const foundationConcurrency = record(foundation.concurrency, "foundation concurrency");
  const e2eConcurrency = record(e2e.concurrency, "E2E concurrency");
  expect(foundationConcurrency.group).toBe("chaos-foundation-${{ github.event_name }}-${{ github.ref }}");
  expect(foundationConcurrency.group).not.toBe(e2eConcurrency.group);
});

// The step reads the pinned commit through chaos/commit-aliases.json with jq, apart from the
// resolver the scripts use, so its refusals are exercised here.
test("the history step reads the pinned commit through the alias table and refuses a bad entry", () => {
  const shipGate = record(record(workflow(".github/workflows/e2e.yml").jobs, "E2E jobs")["ship-gate"], "ship gate");
  const step = (shipGate.steps as Array<Record<string, unknown>>).find((item) => item.name === "Verify full history for F0 source pins");
  const original = "3cd333305918da3cffb5def7e10ea9756b589f72";
  const root = mkdtempSync(join(tmpdir(), "history-step-"));
  roots.push(root);
  const run = (...args: string[]): string => {
    const result = git(root, ...args);
    expect(result.exitCode, result.stderr.toString()).toBe(0);
    return result.stdout.toString().trim();
  };
  const commit = (message: string): string => {
    run("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--quiet", "--allow-empty", "-m", message);
    return run("rev-parse", "HEAD");
  };
  run("init", "--quiet", "--initial-branch=main");
  mkdirSync(join(root, "src/chaos/schema"), { recursive: true });
  mkdirSync(join(root, "chaos"));
  writeFileSync(join(root, "src/chaos/schema/active-campaign-marker.v1.schema.json"), "{}\n");
  run("add", "src");
  const pinned = commit("pinned");
  run("checkout", "--quiet", "-b", "side");
  const side = commit("side");
  run("checkout", "--quiet", "main");
  const head = commit("head");
  const runStep = (aliases: Record<string, string>) => {
    writeFileSync(join(root, "chaos/commit-aliases.json"), JSON.stringify(aliases));
    const result = Bun.spawnSync(["bash", "-e", "-c", String(step?.run)], { cwd: root, env: { ...process.env, GITHUB_SHA: head } });
    return { code: result.exitCode, stdout: result.stdout.toString(), stderr: result.stderr.toString() };
  };
  const moved = runStep({ [original]: pinned });
  expect(moved.code, moved.stderr).toBe(0);
  expect(moved.stdout).toContain(`reading commit ${original} from ${pinned}`);
  const refusal = `commit ${original} has no full commit id in chaos/commit-aliases.json`;
  const badTables: Array<Record<string, string>> = [{}, { [original]: "main" }];
  for (const aliases of badTables) {
    const refused = runStep(aliases);
    expect(refused.code).toBe(1);
    expect(refused.stderr).toContain(refusal);
  }
  expect(runStep({ [original]: side }).code, "a commit outside this history").not.toBe(0);
});

test("floats every E2E sibling checkout to its default branch and runs nightly", () => {
  const e2e = workflow(".github/workflows/e2e.yml");
  const shipGate = record(record(e2e.jobs, "E2E jobs")["ship-gate"], "ship gate");
  const steps = shipGate.steps as Array<Record<string, unknown>>;
  // Full history is required so git show can read reviewed schema bytes at pinned historical commits.
  const e2eCheckoutIndex = steps.findIndex((step) => step.name === "Checkout cortexkit-e2e");
  expect(e2eCheckoutIndex).toBeGreaterThanOrEqual(0);
  expect(record(steps[e2eCheckoutIndex]!.with, "ship-gate Checkout cortexkit-e2e inputs")["fetch-depth"]).toBe(0);
  const historyStepIndex = steps.findIndex((step) => step.name === "Verify full history for F0 source pins");
  expect(historyStepIndex).toBe(e2eCheckoutIndex + 1);
  const historyStep = steps[historyStepIndex]!;
  expect(historyStep["working-directory"]).toBe("cortexkit-e2e");
  const historyRun = String(historyStep.run);
  expect(historyRun).toContain("set -euo pipefail");
  expect(historyRun).toContain('test "$(git rev-parse --is-shallow-repository)" = "false"');
  expect(historyRun).toContain("original=3cd333305918da3cffb5def7e10ea9756b589f72\n");
  expect(historyRun).toContain('git show "$resolved:src/chaos/schema/active-campaign-marker.v1.schema.json" >/dev/null');
  expect(historyRun).toContain('git merge-base --is-ancestor "$resolved" "$GITHUB_SHA"');
  const prepareIndex = steps.findIndex((step) => step.name === "Prepare chaos specimen");
  expect(historyStepIndex).toBeLessThan(prepareIndex);
  for (const [jobId, jobVal] of Object.entries(record(e2e.jobs, "E2E jobs"))) {
    if (jobId === "ship-gate") continue;
    const otherJob = record(jobVal, `E2E job ${jobId}`);
    if (!Array.isArray(otherJob.steps)) continue;
    expect(
      (otherJob.steps as Array<Record<string, unknown>>).some((step) => step.name === "Verify full history for F0 source pins"),
      `history step must not live on ${jobId}`,
    ).toBe(false);
  }
  const checkouts = steps.filter((step) => typeof step.name === "string" && step.name.startsWith("Checkout "));
  // The App token's scope is exactly the private repositories checked out here.
  // Pinned because it is the least visible way this job can break: a repository
  // missing from the list fails its checkout with "repository not found", which
  // reads as the repository not existing rather than as a scope gap. Widening it
  // beyond what the job checks out is the other direction worth catching.
  const appToken = steps.find((step) => step.id === "app-token");
  // Every private sibling the workflow checks out must appear here, because the minted
  // token can only reach repositories named in this list. A checkout added without its
  // entry fails on permissions rather than on anything to do with the code under test.
  expect(record(appToken?.with, "app-token inputs").repositories).toBe(
    "prefrontal",
  );
  // The scope must equal exactly the checkouts that pass the token, derived rather than
  // transcribed: a tokened checkout missing from the scope fails as "repository not
  // found", and a scope entry no checkout uses keeps the App's access load-bearing.
  const tokenedRepos = checkouts
    .map((step) => record(step.with, `${String(step.name)} inputs`))
    .filter((inputs) => inputs.token !== undefined)
    .map((inputs) => String(inputs.repository).replace(/^cortexkit\//, ""))
    .sort();
  expect(tokenedRepos).toEqual(String(record(appToken?.with, "app-token inputs").repositories).split(",").sort());
  // Public checkouts must not carry the App token: an unnecessary token makes them
  // depend on the App's repository permissions even though GitHub allows public reads.
  for (const publicRepo of [
    "cortexkit/subconscious",
    "cortexkit/commons",
    "cortexkit/broca",
    "cortexkit/synapse",
    "cortexkit/insula",
    "cortexkit/basal",
    "cortexkit/claustrum",
    "cortexkit/magic-context",
    "cortexkit/fusiform",
    "cortexkit/astrocyte",
    "cortexkit/callosum",
    "cortexkit/engram",
    "cortexkit/striatum",
    "cortexkit/thalamus",
  ]) {
    const checkout = checkouts.find((step) => record(step.with, `${String(step.name)} inputs`).repository === publicRepo);
    expect(checkout, `${publicRepo} checkout`).toBeDefined();
    expect(record(checkout?.with, `${publicRepo} checkout inputs`).token, `${publicRepo} must be checked out without the App token`).toBeUndefined();
  }

  const siblingCheckouts = checkouts.filter((step) => record(step.with, `${String(step.name)} inputs`).repository !== undefined);
  // The count is load-bearing alongside the per-checkout assertion below: that
  // assertion proves every checkout present floats, and cannot notice one that was
  // removed, because such a step simply is not in the list it iterates.
  // The fifteen sibling repositories expected to have checkout steps: subconscious, broca,
  // magic-context, synapse, commons, callosum, engram, insula, prefrontal, striatum,
  // thalamus, claustrum, astrocyte, basal, and fusiform.
  //
  // Fusiform has no separate contract suite: Broca needs its model catalog during
  // tests/m2-agentic-loop.test.ts and exits when the daemon cannot find the module.
  // Its checkout is therefore required even though that test is named for Broca.
  expect(siblingCheckouts).toHaveLength(15);
  for (const checkout of siblingCheckouts) {
    const inputs = record(checkout.with, `${String(checkout.name)} inputs`);
    // No ref at all: actions/checkout then takes the repository's default branch.
    // Asserting ABSENCE rather than a branch name is deliberate -- naming "master"
    // here would silently stop tracking a repository that renames its default
    // branch, and would fail in a way that reads as the branch not existing.
    //
    // This is the inverse of what this test asserted until the float: it required
    // every ref to equal chaos/reviewed-source-pins.json. That file is still the
    // authority for the CHAOS foundation workflow, which pins deliberately; it is
    // no longer consulted here, and the two must not be re-coupled.
    expect(inputs.ref, `${String(checkout.name)} must float to the default branch`).toBeUndefined();
  }

  // A floating suite that only fires on push samples the fleet at moments this
  // repository happens to change, which is uncorrelated with when siblings break.
  const schedules = (record(e2e.on, "E2E triggers").schedule ?? []) as Array<Record<string, unknown>>;
  expect(schedules.map((entry) => entry.cron)).toEqual(["0 3 * * *"]);

  // Without this, a red nightly run does not identify the six commits it built, and
  // the first diagnostic step becomes guessing at sibling history.
  // Require the build to cover subc-mcp. Dropping `-p subc-mcp` breaks no other step: it
  // silently stops producing ck-subc-mcp, and the suite that drives it would then skip on a
  // developer machine. This assertion is the first line of defence, checking the build
  // command itself; CKE2E_REQUIRE_BINS turning that skip into a failure is the second.
  //
  // ck-subc-mcp is worth pinning specifically because it was, until this step existed, the
  // one binary in the subconscious commit this repository pins that nothing here ever
  // compiled -- and a pinned dependency no consumer builds is untested rather than proven.
  const buildStep = steps.find((step) => typeof step.name === "string" && step.name.startsWith("Build ck-subc"));
  expect(String(record(buildStep, "ck-subc build step").run)).toBe("cargo build --locked -p subc-core -p subc-mcp --bins");
  // Building the binary is only half of it: the suite resolves each binary by env var, so a
  // build with no matching *_BIN entry produces a binary nothing can find. That gap is what
  // reddened CI on the commit that added the build step, and it is invisible locally, where
  // the default sibling-checkout path resolves without any env var at all.
  const suiteStep = steps.find((step) => step.name === "Cross-module E2E suite");
  const suiteEnv = record(record(suiteStep, "cross-module suite step").env, "cross-module suite env");
  expect(String(suiteEnv.SUBC_MCP_BIN)).toContain("ck-subc-mcp");

  const brocaBuild = steps.find((step) => step.name === "Build Broca binaries");
  expect(record(brocaBuild, "Broca build step").run).toBe("cargo build --locked -p broca-module-serve --bins");
  expect(Object.fromEntries(Object.entries(suiteEnv).filter(([key]) => key.startsWith("BROCA_")))).toEqual({
    BROCA_MODULE_BIN: "${{ github.workspace }}/broca/target/debug/ck-broca",
    BROCA_SESSION_BIN: "${{ github.workspace }}/broca/target/debug/broca-session",
  });

  // Driving a module needs FOUR things, and omitting any one fails in a different
  // place: a checkout, a build, an env var pointing at the built path, and (for a
  // private repository) the App token scope. The build/env pair is asserted here
  // because that gap reddened CI once already -- the binary was built and the suite
  // could not find it, which is invisible locally where the resolver falls back to a
  // sibling checkout path that exists on a developer machine and not in CI.
  const engramBuild = steps.find((step) => step.name === "Build engram");
  expect(record(engramBuild, "engram build step").run).toBe("cargo build --locked -p engram-module --bins");
  expect(String(suiteEnv.ENGRAM_BIN)).toContain("ck-engram");
  const insulaBuild = steps.find((step) => step.name === "Build insula");
  expect(record(insulaBuild, "insula build step").run).toBe("cargo build --locked -p quota-module --bins");
  expect(String(suiteEnv.INSULA_BIN)).toContain("ck-insula");
  // Core and routing are tested together but built from two repositories: routing moved
  // into Striatum. Each binary needs its own build and env entry, and the routing entry
  // must point at Striatum's build, not at a stale path in prefrontal.
  const prefrontalBuild = steps.find((step) => step.name === "Build prefrontal");
  expect(record(prefrontalBuild, "prefrontal build step").run).toBe("cargo build --locked -p prefrontal-core-module --bins");
  const striatumBuild = steps.find((step) => step.name === "Build striatum");
  expect(record(striatumBuild, "striatum build step").run).toBe("cargo build --locked -p striatum-module --bins");
  expect(String(suiteEnv.PREFRONTAL_CORE_BIN)).toContain("/prefrontal/target/debug/ck-prefrontal");
  expect(String(suiteEnv.STRIATUM_BIN)).toContain("/striatum/target/debug/ck-striatum");
  // thalamus takes one broca crate by git dependency. Both repositories are public, so the
  // build must fetch it without a credential: a token here would hide the day either one
  // stops being readable by everybody.
  const thalamusBuild = record(
    steps.find((step) => step.name === "Build thalamus"),
    "thalamus build step",
  );
  expect(String(thalamusBuild.run)).toContain("cargo build --locked -p thalamus-harness-module --bin ck-thalamus-harness");
  expect(thalamusBuild.env).toBeUndefined();
  expect(String(suiteEnv.THALAMUS_BIN)).toContain("ck-thalamus-harness");
  // claustrum floats on its default branch like engram/insula. It is deliberately
  // absent from chaos/reviewed-source-pins.json: that file is an exact-match set
  // used to make chaos campaign evidence reproducible, and adding a repo that is
  // not part of that provenance claim would break requireExactReviewedSourceRepositories.
  const claustrumBuild = steps.find((step) => step.name === "Build claustrum");
  expect(record(claustrumBuild, "claustrum build step").run).toBe(
    "cargo build --locked -p credentials-module --bins",
  );
  expect(String(suiteEnv.CLAUSTRUM_BIN)).toContain("ck-claustrum");
  // The Astrocyte progress suite seeds its vault with ck-auth from the same build.
  expect(String(suiteEnv.CK_AUTH_BIN)).toBe("${{ github.workspace }}/claustrum/target/debug/ck-auth");

  const basalBuild = record(steps.find((step) => step.name === "Build basal module and worker"), "basal build step");
  expect(basalBuild.run).toBe(
    "cargo build --locked --release -p basal-module -p basal-worker --bin ck-basal --bin ck-basal-worker",
  );
  expect(basalBuild.env).toBeUndefined();
  expect(suiteEnv.BASAL_BIN).toBe("${{ github.workspace }}/basal/target/release/ck-basal");
  expect(suiteEnv.BASAL_WORKER_BIN).toBe("${{ github.workspace }}/basal/target/release/ck-basal-worker");
  expect(suiteEnv.BASAL_REQUIRE_VISIBLE_PROC).toBe("1");

  const recordStep = steps.find((step) => step.name === "Record resolved sibling commits");
  const recordRun = String(record(recordStep, "resolved sibling commit recorder").run);
  const ledgerScript = readFileSync("scripts/sibling-commit-ledger.ts", "utf8");
  // The recorder discovers the checked-out Git directories rather than repeating a repository
  // list in the persistence code. That makes a newly added checkout part of both the summary
  // and the rollback substrate without waiting for a second transcription to be updated.
  expect(recordStep?.["continue-on-error"]).toBe(true);
  expect(recordRun).toContain("bun scripts/sibling-commit-ledger.ts record");
  expect(recordRun).toContain("--root ..");
  expect(recordRun).toContain("--exclude cortexkit-e2e");
  expect(recordRun).toContain("SIBLING_LEDGER_CURRENT");
  expect(ledgerScript).toContain('rev-parse", "HEAD"');
  expect(ledgerScript).toContain("GITHUB_STEP_SUMMARY");

  // The nightly alarm. Every clause here is load-bearing: it reports scheduled runs when a gating
  // job is not successful, and defects surface as an absent or misrouted report.
  const alarm = record(record(e2e.jobs, "e2e jobs")["nightly-alarm"], "nightly-alarm job");
  // Scheduled runs only: a push or pull_request failure is already in front of the
  // person who caused it, and filing for those trains everyone to ignore the label.
  expect(String(alarm.if)).toContain("always()");
  expect(String(alarm.if)).toContain("!success()");
  expect(String(alarm.if)).toContain("github.event_name == 'schedule'");
  // Without `needs` the job races the gates instead of reacting to them.
  expect(alarm.needs).toEqual(["ship-gate", "synapse-fixture-cache-hit"]);
  // A job-level permissions block REPLACES the defaults, so anything unlisted becomes
  // none. This comment used to end "and issues: write is enough". It was wrong, and it
  // was wrong for six consecutive nights: `gh issue create` resolves the default branch
  // to look for issue templates, so under issues:write alone the alarm died on
  // "GraphQL: Resource not accessible by integration (repository.defaultBranchRef)"
  // before filing anything, and nobody saw it because the only job that reports a failed
  // nightly was the failing job. Both scopes are pinned because dropping either one
  // restores that silence.
  expect(record(alarm.permissions, "nightly-alarm permissions").issues).toBe("write");
  expect(record(alarm.permissions, "nightly-alarm permissions").contents).toBe("read");
  const alarmStep = record((alarm.steps as Record<string, unknown>[])[0], "alarm step");
  // The job has no checkout by design, so gh has no git remote to infer the repository
  // from and exits before reaching the API without this. Pinned because the failure is
  // invisible until the alarm actually fires, which is the moment it must not fail.
  expect(String(record(alarmStep.env, "alarm step env").GH_REPO)).toContain("github.repository");
  const alarmRun = String(alarmStep.run);
  // The label must be created rather than assumed: `gh issue create` FAILS on an unknown
  // label, so an alarm depending on someone having set up repository state would break at
  // the one moment it matters.
  expect(alarmRun).toContain("gh label create nightly-failure --force");
  // Reuse one open issue rather than filing nightly duplicates -- a fleet break that takes
  // days to fix would otherwise produce an issue per night, and a label that arrives every
  // morning stops being read.
  expect(alarmRun).toContain("gh issue comment");
  expect(alarmRun).toContain("gh issue create");

  // Sibling builds attempt ALL repositories rather than stopping at the first failure,
  // so one broken sibling still reports the rest. Every clause is load-bearing:
  // without continue-on-error the run learns one repository per fix cycle; without the
  // report step it goes GREEN with broken siblings, which is worse than the fail-fast it
  // replaced; and the report must sit between the builds and the suite so a broken build
  // never reaches the tests.
  //
  // This count must move with the aggregator's own `expected=` floor in e2e.yml. They are
  // deliberately two separate numbers over the same population, derived by different means
  // -- this one counts build STEPS in the parsed workflow, that one counts OUTCOME PAIRS at
  // runtime -- so a build added without its outcome entry, or an entry without its build,
  // fails here rather than silently shrinking what the report examines.
  const siblingBuilds = steps.filter(
    (step) => /^Build /.test(String(step.name)) && !String(step.name).includes("subc TypeScript"),
  );
  expect(siblingBuilds.length).toBe(14);

  // THE FOUR-WAY REQUIREMENT, DERIVED RATHER THAN TRANSCRIBED. The per-module assertions
  // below name specific modules, which means they prove nothing about a module ADDED later:
  // a new build step breaks none of them. That is exactly how fusiform shipped with a
  // checkout and a build and NO env override, and the gap surfaced only as a red CI run --
  // invisible locally, where the resolver falls back to a sibling-checkout path that exists
  // on a developer machine and not on a runner.
  //
  // So this iterates the build steps THEMSELVES and demands the other three parts for each,
  // which makes the check grow with the workflow instead of with someone's memory.
  for (const build of siblingBuilds) {
    const dir = String(record(build, `${String(build.name)} step`)["working-directory"]);
    expect(dir, `${String(build.name)} has no working-directory to locate its checkout`).toBeTruthy();
    const hasCheckout = checkouts.some((step) => record(step.with, `${String(step.name)} inputs`).path === dir);
    expect(hasCheckout, `build "${String(build.name)}" has no matching checkout at path ${dir}`).toBe(true);
    // Any override pointing into this checkout's target dir will do; which binaries a
    // repository produces is the per-module assertions' business, not this one's.
    const overridden = Object.values(suiteEnv).some((value) => String(value).includes(`/${dir}/target/`));
    expect(overridden, `build "${String(build.name)}" produces a binary no *_BIN override points at`).toBe(true);
  }
  for (const build of siblingBuilds) {
    expect(build["continue-on-error"]).toBe(true);
    // The report reads each build's outcome by id, so a build without one is invisible to it.
    expect(typeof build.id).toBe("string");
  }
  const reportIndex = steps.findIndex((step) => step.name === "Report sibling build failures");
  const lastBuild = record(siblingBuilds[siblingBuilds.length - 1], "last sibling build");
  const lastBuildIndex = steps.lastIndexOf(lastBuild);
  const suiteIndex = steps.findIndex((step) => step.name === "Cross-module E2E suite");
  expect(reportIndex).toBeGreaterThan(lastBuildIndex);
  expect(suiteIndex).toBeGreaterThan(reportIndex);
  const reportStep = record(steps[reportIndex], "report step");
  // Every build id must appear in the report's outcome map, or that repository can fail
  // silently -- the exact hole this step exists to close.
  const outcomes = String(record(reportStep.env, "report env").OUTCOMES);
  for (const build of siblingBuilds) {
    expect(outcomes).toContain(`steps.${String(build.id)}.outcome`);
  }
  // if: always() -- otherwise a failed build skips the very step that reports it.
  expect(String(reportStep.if)).toBe("always()");
  expect(String(reportStep.run)).toContain("exit 1");
  // A LOOP OVER AN EMPTY LIST AGREES WITH EVERY CLAIM MADE ABOUT IT. If OUTCOMES arrived
  // empty or short the loop would run zero times and report that every build passed, so
  // the count is asserted before any verdict is derived from it. The expected count must
  // track the number of builds, which is why it is compared against them here rather than
  // written as a literal in two places.
  expect(String(reportStep.run)).toContain(`expected=${siblingBuilds.length}`);

  const recordIndex = steps.findIndex((step) => step.name === "Record resolved sibling commits");
  const restoreIndex = steps.findIndex((step) => step.name === "Restore last-green sibling commit ledger");
  expect(restoreIndex).toBeGreaterThanOrEqual(0);
  expect(restoreIndex).toBeLessThan(recordIndex);
  const restoreStep = record(steps[restoreIndex], "last-green ledger restore step");
  expect(restoreStep["continue-on-error"]).toBe(true);
  expect(String(restoreStep.uses)).toContain("actions/cache/restore@");
  expect(String(record(restoreStep.with, "last-green ledger restore inputs").path)).toContain("sibling-commit-ledger");
  expect(String(record(restoreStep.with, "last-green ledger restore inputs")["restore-keys"])).toContain("e2e-sibling-commit-ledger-");
  for (const checkout of siblingCheckouts) {
    const path = String(record(checkout.with, `${String(checkout.name)} inputs`).path);
    // ORDER, not just membership. The recorder reads each working tree, so a checkout
    // placed after it fails because the recorder enters a repository that is not on disk
    // yet; the error appears at the recorder instead of naming the misplaced checkout.
    expect(steps.indexOf(checkout), `${path} checkout must precede the resolved-commit record`).toBeLessThan(recordIndex);
  }

  const compareIndex = steps.findIndex((step) => step.name === "Compare sibling commits with last green run");
  expect(compareIndex).toBeGreaterThan(suiteIndex);
  const compareStep = record(steps[compareIndex], "last-green ledger comparison step");
  expect(String(compareStep.if)).toBe("always()");
  expect(String(compareStep.run)).toContain("bun scripts/sibling-commit-ledger.ts finalize");
  expect(String(compareStep.run)).toContain('--outcome "$RUN_OUTCOME"');
  expect(String(record(compareStep.env, "last-green ledger comparison environment").RUN_OUTCOME)).toContain("job.status");

  const saveIndex = steps.findIndex((step) => step.name === "Save last-green sibling commit ledger");
  expect(saveIndex).toBeGreaterThan(compareIndex);
  const saveStep = record(steps[saveIndex], "last-green ledger save step");
  expect(saveStep["continue-on-error"]).toBe(true);
  expect(String(saveStep.if)).toContain("success()");
  expect(String(saveStep.if)).toContain("baseline-updated == 'true'");
  expect(String(saveStep.uses)).toContain("actions/cache/save@");

  // The root tsconfig spans src, tests and scripts and needs @cortexkit/subc-client,
  // which the foundation job's isolated dependency set deliberately omits. So this is
  // the only job that can run it, and a declared-but-unrun typecheck reads as coverage
  // that was never established. Pinned here so removing the step fails loudly.
  const rootTypecheck = steps.find((step) => step.name === "Typecheck the full source set");
  expect(rootTypecheck).toMatchObject({
    "working-directory": "cortexkit-e2e",
    run: "node_modules/.bin/tsc --noEmit -p tsconfig.json",
  });
  expect(steps.findIndex((step) => step.name === "Typecheck the full source set")).toBeGreaterThan(
    steps.findIndex((step) => step.name === "Install dependencies"),
  );

  const magicContextBuild = steps.find((step) => step.name === "Build Magic Context module");
  expect(magicContextBuild).toMatchObject({
    "working-directory": "magic-context",
    run: "cargo build --locked --release -p mc-module --bin ck-mc\nmc_version=\"$(target/release/ck-mc --version)\"\ncase \"$mc_version\" in \"ck-mc \"*) ;; *) echo \"unexpected ck-mc --version: $mc_version\"; exit 1 ;; esac\n",
  });
});

test("nightly recovery closes the alarm only after every scheduled gate succeeds", () => {
  const e2e = workflow(".github/workflows/e2e.yml");
  const jobs = record(e2e.jobs, "E2E jobs");
  const gates = ["ship-gate", "synapse-fixture-cache-hit"];
  const alarm = record(jobs["nightly-alarm"], "nightly alarm job");
  const close = record(jobs["nightly-close"], "nightly close job");

  expect(alarm.needs).toEqual(gates);
  expect(close.needs).toEqual(gates);
  expect(String(alarm.if)).toContain("always()");
  expect(String(alarm.if)).toContain("github.event_name == 'schedule'");
  expect(String(alarm.if)).toContain("!success()");

  const closeCondition = String(close.if);
  expect(closeCondition).toBe(
    "${{ always() && github.event_name == 'schedule' && needs.ship-gate.result == 'success' && needs.synapse-fixture-cache-hit.result == 'success' }}",
  );

  expect(record(close.permissions, "nightly close permissions")).toEqual({
    contents: "read",
    issues: "write",
  });

  const alarmStep = record((alarm.steps as Record<string, unknown>[])[0], "nightly alarm step");
  const alarmRun = String(alarmStep.run);
  const closeStep = record((close.steps as Record<string, unknown>[])[0], "nightly close step");
  const closeEnv = record(closeStep.env, "nightly close environment");
  const closeRun = String(closeStep.run);
  for (const run of [alarmRun, closeRun]) {
    expect(run).toContain("--label nightly-failure");
    expect(run).toContain('in:title "Nightly cross-module E2E failed"');
    expect(run).toContain('select(.title == "Nightly cross-module E2E failed")');
  }
  expect(closeRun).toContain("gh issue comment");
  expect(closeRun).toContain("$RUN_URL");
  expect(closeRun).toContain("$HEAD_SHA");
  expect(closeRun).toContain("gh issue close");
  expect(String(closeEnv.RUN_URL)).toContain("github.run_id");
  expect(closeEnv.HEAD_SHA).toBe("${{ github.sha }}");
});

test("records the detached harness revision required by the foundation workflow", () => {
  const root = mkdtempSync(join(tmpdir(), "foundation-workflow-provenance-"));
  roots.push(root);
  const repository = "https://github.com/cortexkit/cortexkit-e2e";
  expect(Bun.spawnSync(["git", "init", "--quiet", root], { env: process.env }).exitCode).toBe(0);
  for (const args of [["config", "user.name", "Fixture"], ["config", "user.email", "fixture@example.invalid"], ["remote", "add", "origin", repository]]) expect(git(root, ...args).exitCode).toBe(0);
  writeFileSync(join(root, "harness"), "harness\n");
  expect(git(root, "add", "harness").exitCode).toBe(0);
  expect(git(root, "commit", "--quiet", "-m", "fixture").exitCode).toBe(0);
  const head = git(root, "rev-parse", "HEAD").stdout.toString().trim();
  expect(git(root, "checkout", "--quiet", "--detach", head).exitCode).toBe(0);

  const output = join(root, "checkout-provenance.json");
  const result = Bun.spawnSync(["bun", "scripts/record-checkout-provenance.ts", output, `${repository},${head},${root}`], { env: process.env });
  expect(result.exitCode).toBe(0);
  expect(JSON.parse(readFileSync(output, "utf8"))).toMatchObject({ schemaVersion: "chaos.checkout-record/v1", checkouts: [{ sourceRepository: repository, expectedGitSha: head, observedGitSha: head, detachedHead: true }] });
});

test("canonical foundation gate has the exact secret-free inventory and required Linux contract", () => {
  const packageJson = JSON.parse(readFileSync("package.json", "utf8")) as {
    scripts: Record<string, string>;
  };
  const expectedCommand = `bun scripts/run-chaos-foundation-bun-tests.ts && ${rustFoundationCommands}`;
  const foundationCommand = packageJson.scripts["test:chaos:foundation"] ?? "";
  expect(foundationCommand).toBe(expectedCommand);
  expect(packageJson.scripts["chaos:generate-aimock-v3-schemas"]).toBe("bun scripts/generate-chaos-aimock-v3-schemas.ts");
  expect(packageJson.scripts["chaos:generate-aimock-v3-corpus"]).toBe("cargo run --quiet --locked -p chaos-wire --features aimock-v3-corpus --bin generate_aimock_v3_fixture");
  for (const source of ["native/chaos-wire/src/aimock_v3.rs", "native/chaos-wire/src/bin/generate_aimock_v3_fixture.rs", "native/chaos-wire/aimock-v3-schema-catalog.json", "src/chaos/aimock-authority-v3.ts", "src/chaos/aimock-v3-schema-registry.generated.ts"]) expect(existsSync(source), source).toBeTrue();
  // FOUR statements of this count exist and none is redundant, so do not "simplify" them into
  // one: the runner's own FOUNDATION_TEST_COUNT guard, the length assertion here, the unique-size
  // assertion below, and the source-text assertion further down pinning the runner's literal.
  // The length and unique-size pair differ in PROPERTY — equal length with a duplicated entry
  // means a file silently never runs. The source-text one differs in KIND: it fails if the
  // runner's guard is DELETED, which the other three cannot see because they would all still
  // pass over an unguarded runner. Deriving any of them from another would remove exactly the
  // independence that makes a drifting count fail somewhere.
  expect(foundationTestInventory).toHaveLength(37);
  expect(new Set(foundationTestInventory).size).toBe(37);

  // The counts above prove the list has not shrunk; they cannot prove it is complete,
  // because the denominator comes from the list itself. Completeness is a claim about the
  // directory, so the population is read from disk and every file must be either listed or
  // excluded with a reason. A newly added file that nobody classified fails here rather
  // than never running under this gate.
  const chaosTestFiles = readdirSync("tests/chaos").filter((entry) => entry.endsWith(".test.ts")).map((entry) => `tests/chaos/${entry}`);
  const excludedFiles = Object.keys(foundationExcludedTests);
  expect([...foundationTestInventory, ...excludedFiles].sort()).toEqual([...chaosTestFiles].sort());
  for (const [file, reason] of Object.entries(foundationExcludedTests)) {
    expect(chaosTestFiles, `${file} is excluded but absent from tests/chaos`).toContain(file);
    expect(reason.length, `${file} exclusion needs a reason`).toBeGreaterThan(20);
  }
  const f0NormativeTest = "tests/chaos/aimock-bootstrap-v2-normative.test.ts";
  const f1GenerationTest = "tests/chaos/aimock-bootstrap-v2-generation.test.ts";
  const f2SchemaTest = "tests/chaos/aimock-bootstrap-v2-schema.test.ts";
  const frameMaterializerTest = "tests/chaos/aimock-bootstrap-v2-frame-materializer.test.ts";
  expect(foundationTestInventory[1]).toBe(f0NormativeTest);
  expect(foundationTestInventory[2]).toBe(f1GenerationTest);
  expect(foundationTestInventory[3]).toBe(f2SchemaTest);
  expect(foundationTestInventory[4]).toBe(frameMaterializerTest);
  const priorFoundationInventory = foundationTestInventory.filter((file) => file !== f0NormativeTest && file !== f1GenerationTest && file !== f2SchemaTest && file !== frameMaterializerTest);
  expect(priorFoundationInventory).toHaveLength(33);
  const priorFoundationSet = new Set<string>(priorFoundationInventory);
  expect([...new Set(foundationTestInventory)].filter((file) => !priorFoundationSet.has(file))).toEqual([f0NormativeTest, f1GenerationTest, f2SchemaTest, frameMaterializerTest]);
  for (const file of foundationTestInventory) {
    expect(file).toMatch(/^tests\/chaos\/[^/]+\.test\.ts$/);
    expect(existsSync(file), file).toBeTrue();
  }
  for (const requiredFile of [
    "tests/chaos/aimock-bootstrap-v2-normative.test.ts",
    "tests/chaos/aimock-bootstrap-v2-generation.test.ts",
    "tests/chaos/aimock-bootstrap-v2-frame-materializer.test.ts",
    "tests/chaos/aft-release-acquisition.test.ts",
    "tests/chaos/checkout-provenance.test.ts",
    "tests/chaos/foundation-workflow.test.ts",
    "tests/chaos/aimock-authority-v2.test.ts",
    "tests/chaos/aimock-authority-v3.test.ts",
    "tests/chaos/aimock-freshness-lease-parity.test.ts",
    "tests/chaos/aimock-reducer.test.ts",
    "tests/chaos/aimock-production-store.test.ts",
    "tests/chaos/aimock-legacy.test.ts",
    "tests/chaos/durable.test.ts",
    "tests/chaos/schema-authority-parity.test.ts",
  ] as const) expect(foundationTestInventory).toContain(requiredFile);
  expect(expectedCommand).not.toContain("tests/chaos/local-c03.linux.test.ts");
  expect(expectedCommand).not.toContain("chaos:verify-manifest");
  expect(expectedCommand).not.toMatch(/(?:^|\s)aft(?:\s|$)|\.\.\/subconscious/);

  const runnerSource = readFileSync("scripts/run-chaos-foundation-bun-tests.ts", "utf8");
  expect(runnerSource).toContain('import { foundationExcludedTests, foundationTestInventory } from "./chaos-foundation-test-inventory.js"');
  expect(runnerSource).toContain("const FOUNDATION_TEST_COUNT = 37;");
  expect(runnerSource).toContain("validateInventoryCoversDirectory();");
  expect(runnerSource).toContain('import { runBunTestFilesInSeparateProcesses } from "./run-bun-test-files.js"');
  expect(runnerSource).toContain('runBunTestFilesInSeparateProcesses(foundationTestInventory, "Foundation Bun test")');

  // Both gates spawn one process per file through the same shared runner, so neither can
  // regress to a single process that runs many files.
  const sharedRunnerSource = readFileSync("scripts/run-bun-test-files.ts", "utf8");
  expect(sharedRunnerSource).toContain('[process.execPath, "test", "--max-concurrency", "1", file]');
  expect(sharedRunnerSource).toContain('stdin: "inherit"');
  expect(sharedRunnerSource).toContain('stdout: "inherit"');
  expect(sharedRunnerSource).toContain('stderr: "inherit"');
  expect(sharedRunnerSource).toContain("...process.env");
  expect(sharedRunnerSource).toContain("await runOneFile(file)");
  expect(sharedRunnerSource).not.toContain("--timeout");

  // The cross-module gate discovers files rather than reading a list, so a new test cannot
  // be omitted from it, and it must run them through the same per-file isolation.
  expect(packageJson.scripts["test"]).toBe("bun scripts/run-cross-module-bun-tests.ts");
  const crossModuleSource = readFileSync("scripts/run-cross-module-bun-tests.ts", "utf8");
  expect(crossModuleSource).toContain('import { runBunTestFilesInSeparateProcesses } from "./run-bun-test-files.js"');
  expect(crossModuleSource).toContain('runBunTestFilesInSeparateProcesses(files, "Cross-module Bun test")');
  expect(crossModuleSource).toContain("discoverAllTypeScript(TEST_ROOT).sort()");
  // Discovery alone cannot see a suite renamed out of the *.test.ts convention -- such a
  // file runs nowhere and nothing reports it. The behaviour of this guard is proved in
  // foundation-test-runner.test.ts; pinned here so removing the CALL fails too, since a
  // guard that is never invoked passes its own unit tests forever.
  expect(crossModuleSource).toContain("assertNoUndiscoverableSuites(all, files)");
  const discoveredCrossModuleFiles = readdirSync("tests", { recursive: true, encoding: "utf8" }).filter((entry) => entry.endsWith(".test.ts"));
  // This is the containment check: every foundation file must also be discoverable by the
  // scanning gate. If the scan returned nothing -- wrong directory, a changed extension
  // convention -- the assertions below would still run and fail, but the floor states the
  // precondition where it is cheap to read rather than leaving it to be inferred from a
  // confusing per-file failure.
  expect(discoveredCrossModuleFiles.length).toBeGreaterThan(0);
  for (const foundationFile of foundationTestInventory) {
    expect(discoveredCrossModuleFiles).toContain(foundationFile.slice("tests/".length));
  }
  expect(sharedRunnerSource).toContain("completed exactly ${expectedCount} files.");
  expect(runnerSource).toContain("process.argv.slice(2).length !== 0");
  expect(crossModuleSource).toContain("process.argv.slice(2).length !== 0");
  // No runner may soften a failure: no retries, no timeout knobs, no skipping, no fallback.
  for (const forbiddenSurface of ["Promise.all", "setTimeout", "clearTimeout", "--timeout", "--retry", "retry", "timeout", "skip", "fallback", "sh -c"]) {
    for (const source of [runnerSource, sharedRunnerSource, crossModuleSource]) {
      expect(source.toLowerCase()).not.toContain(forbiddenSurface.toLowerCase());
    }
  }
  for (const source of [runnerSource, sharedRunnerSource]) expect(source).not.toContain(".filter(");

  const foundation = workflow(".github/workflows/chaos-foundation.yml");
  const validation = record(record(foundation.jobs, "foundation jobs").validation, "validation job");
  expect(validation["runs-on"]).toBe("ubuntu-24.04");
  // The runtime and authority image build tests are deliberately NOT gated here: this job
  // symlinks node_modules to .github/chaos-foundation/node_modules for dependency isolation,
  // and BuildKit cannot checksum a symlinked context directory, so every docker build in this
  // job dies on "failed to calculate checksum of ref". They run in the cross-module gate
  // instead, which has a real node_modules and sets CKE2E_REQUIRE_DOCKER itself.
  expect(record(validation.env, "validation environment")).toEqual({
    CKE2E_CHAOS_FOUNDATION_LINUX: "required",
  });
  const canonicalStep = (validation.steps as Array<Record<string, unknown>>).find(
    (step) => step.name === "Run canonical foundation gate",
  );
  expect(canonicalStep?.run).toBe(
    ".github/chaos-foundation/node_modules/.bin/tsc --noEmit -p tsconfig.chaos-foundation.json\nbun run test:chaos:foundation\n",
  );

  const linuxProcessTest = readFileSync("tests/chaos/linux-process.test.ts", "utf8");
  const injectionGuardTest = readFileSync("tests/chaos/injection-guard.linux.test.ts", "utf8");
  expect(linuxProcessTest).toContain('process.env.CKE2E_CHAOS_FOUNDATION_LINUX === "required"');
  expect(linuxProcessTest).toContain('describe.if(process.platform === "linux")');
  expect(injectionGuardTest).toContain('describe.if(process.platform === "linux")');
});

// The foundation tsconfig has narrower includes than the root tsconfig that covers
// scripts/ wholesale only runs in the cross-module job -- which needs ten sibling checkouts
// and is not dispatched for foundation-only work. So a probe absent from this list is
// typechecked by NOTHING that a foundation merge runs, and two shipped with type errors
// before anyone noticed. Deriving the expectation from the directory rather than restating
// the list means a new probe cannot land unchecked: a transcribed list agrees with its
// source only at the moment it was typed.
test("every probe is covered by the foundation typecheck config", () => {
  const onDisk = readdirSync("scripts/probes")
    .filter((entry) => entry.endsWith(".ts"))
    .map((entry) => `scripts/probes/${entry}`)
    .sort();
  expect(onDisk.length).toBeGreaterThan(0);

    // Ask tsc what it RESOLVES rather than reading the config's include strings. The config globs
    // scripts/probes/*.ts, so string membership would report every probe as missing while the
    // typecheck covers them all. The resolved set is the thing the gate actually compiles.
    const resolved = JSON.parse(
      execFileSync(
        "bun",
        ["x", "tsc", "-p", "tsconfig.chaos-foundation.json", "--showConfig"],
        { encoding: "utf8" },
      ),
    ) as { files?: string[] };
    const included = new Set(
      (resolved.files ?? []).map((file) => file.replace(/^\.\//, "")),
    );
    expect(included.size).toBeGreaterThan(0);
    const missing = onDisk.filter((probe) => !included.has(probe));

  expect(missing).toEqual([]);
});

test("the privileged job compiles the reviewed pins rather than only hashing them", () => {
  const foundation = workflow(".github/workflows/chaos-foundation.yml");
  const job = record(record(foundation.jobs, "foundation jobs")["private-source-access"], "private-source-access job");
  const steps = job.steps as Array<Record<string, unknown>>;
  const verify = steps.findIndex((step) => step.name === "Verify the reviewed pins compile together");
  expect(verify).toBeGreaterThan(-1);

  // Order is load-bearing twice over: the check needs every sibling on disk to satisfy the
  // path dependencies, and it needs a toolchain. Either one placed after it fails at runtime
  // in a way that points at cargo rather than at the workflow.
  const lastCheckout = steps.reduce(
    (last, step, index) => (String(step.name).startsWith("Checkout ") ? index : last),
    -1,
  );
  const toolchain = steps.findIndex((step) => String(step.uses).includes("rust-toolchain"));
  expect(lastCheckout).toBeGreaterThan(-1);
  expect(toolchain).toBeGreaterThan(lastCheckout);
  expect(verify).toBeGreaterThan(toolchain);

  const run = String(record(steps[verify], "pin compile step").run);
  // --locked is the whole mechanism: without it cargo silently updates a lockfile that
  // disagrees with the reviewed sources, which is precisely the drift being tested for.
  expect(run).toContain("cargo check --locked");
  // Every repository whose sources are checked out must be represented, or a pin can drift
  // with nothing reporting it. commons is excluded by design -- no binary, compiled
  // transitively by all of these.
  for (const pair of [
    "subconscious:subc-core",
    "broca:broca-module-serve",
    "synapse:synapse-module",
    "callosum:fed-module",
    "magic-context:mc-module",
  ]) {
    expect(run).toContain(pair);
  }
  // A loop over an empty list agrees with every claim made about it.
  expect(run).toContain("-ne 5");
});

// Every job runs on the GitHub-hosted image the operator chose; see the runner comment
// in e2e.yml. Pinning the label catches a job drifting back to a third-party runner.
test("every foundation job runs on ubuntu-24.04", () => {
  const foundation = workflow(".github/workflows/chaos-foundation.yml");
  const jobs = record(foundation.jobs, "foundation jobs");
  // A loop over an empty map agrees with every claim made about it, so "all jobs use the
  // right runner" would hold vacuously if the file were renamed, emptied, or restructured
  // so that jobs parsed to nothing. The floor makes that read as a failure to check
  // rather than as a pass.
  expect(Object.keys(jobs).length).toBeGreaterThan(0);
  for (const [jobId, jobVal] of Object.entries(jobs)) {
    const job = record(jobVal, `job ${jobId}`);
    expect(job["runs-on"]).toBe("ubuntu-24.04");
  }
});

test("the cross-module job runs on ubuntu-24.04", () => {
  const jobs = record(workflow(".github/workflows/e2e.yml").jobs, "e2e jobs");
  expect(record(jobs["ship-gate"], "ship-gate")["runs-on"]).toBe("ubuntu-24.04");
});

test("invokes the reviewed authenticated AFT acquisition outside the private App scope", () => {
  const e2e = workflow(".github/workflows/e2e.yml");
  const jobs = record(e2e.jobs, "E2E jobs");
  const shipGate = record(jobs["ship-gate"], "ship gate");
  const steps = shipGate.steps as Array<Record<string, unknown>>;
  const acquisitionIndex = steps.findIndex((step) => step.name === "Acquire reviewed AFT v0.64.0 binary");
  const bunSetupIndex = steps.findIndex((step) => step.name === "Set up reviewed Bun 1.3.14");
  expect(bunSetupIndex).toBeGreaterThanOrEqual(0);
  expect(acquisitionIndex).toBeGreaterThan(bunSetupIndex);
  // Bun must precede EVERY step that runs it, not just the first one anybody noticed. The two
  // sibling-ledger steps run outside the happy path (continue-on-error and if:always()), so an
  // earlier failure skipped setup and they died with "bun: command not found" -- silently for the
  // recorder, whose continue-on-error also makes the Jobs API report conclusion:success. Deriving
  // the consumer set from the step bodies rather than listing names keeps a future bun step from
  // being added above setup without this failing.
  const bunConsumerIndexes = steps
    .map((step, index) => ({ index, run: typeof step.run === "string" ? step.run : "" }))
    .filter((entry) => /(^|\s)bun(x)?\s/.test(entry.run))
    .map((entry) => entry.index);
  expect(bunConsumerIndexes.length).toBeGreaterThanOrEqual(4);
  for (const consumerIndex of bunConsumerIndexes) {
    expect(consumerIndex, `step ${steps[consumerIndex]?.name} runs bun before it is installed`).toBeGreaterThan(bunSetupIndex);
  }
  const acquisition = steps[acquisitionIndex];
  expect(acquisition).toMatchObject({
    "working-directory": "cortexkit-e2e",
    env: { GH_TOKEN: "${{ github.token }}" },
    run: "bun scripts/acquire-aft.ts --pin chaos/aft-release-pin.json --output aft-bin",
  });
  expect(JSON.stringify(acquisition)).not.toContain("steps.app-token.outputs.token");
  expect(JSON.stringify(e2e)).not.toContain("gh release download");
  expect(readFileSync(".github/workflows/e2e.yml", "utf8")).not.toContain("latest");
});

test("Synapse fixture caches include the pinned generation GGUF and two sidecars", () => {
  const e2e = workflow(".github/workflows/e2e.yml");
  const jobs = record(e2e.jobs, "E2E jobs");
  const expectedKey = "synapse-fixtures-v3-${{ runner.os }}-da0e79933b9ed51798a3ae27893d3c5fa4a201126cef75586296df9b4d2c62a0-9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031";
  for (const jobId of ["ship-gate", "synapse-fixture-cache-hit"]) {
    const steps = record(jobs[jobId], jobId).steps as Array<Record<string, unknown>>;
    const cache = steps.find((step) => record(step.with ?? {}, "step inputs").path === "${{ env.CKE2E_ARTIFACT_CACHE }}/synapse");
    expect(cache, `${jobId} fixture cache`).toBeDefined();
    expect(record(cache!.with, "fixture cache inputs").key).toBe(expectedKey);
  }
  const steps = record(jobs["synapse-fixture-cache-hit"], "cache-hit job").steps as Array<Record<string, unknown>>;
  expect(String(steps.find((step) => step.name === "Re-provision restored read-only fixtures")?.run)).toContain('"${#sidecars[@]}" -ne 2');
  const provision = readFileSync("scripts/provision-synapse-fixtures.sh", "utf8");
  expect(provision).toContain('tokenizer_sha="da0e79933b9ed51798a3ae27893d3c5fa4a201126cef75586296df9b4d2c62a0"');
  expect(provision).toContain('"$tokenizer_dir/tokenizer.json"');
  expect(provision).not.toContain("model.onnx");
  expect(provision).not.toContain("all-MiniLM-L6-v2-ggml-model-f16.gguf");
  expect(provision).toContain('decode_sha="9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031"');
  expect(provision).toContain('decode_revision="23749fefcc72300e3a2ad315e1317431b06b590a"');
  expect(provision).toContain('https://huggingface.co/Qwen/Qwen3-0.6B-GGUF/resolve/$decode_revision/Qwen3-0.6B-Q8_0.gguf');
  expect(provision).toContain('"$decode_dir/Qwen3-0.6B-Q8_0.gguf" \\\n  "$decode_sha"');
});

// Sibling repositories release independently. Cargo.lock records the exact version of every
// dependency, including a crate taken by `path =` from another repository. When that repository
// bumps the crate's version, the committed lock no longer matches the manifest it resolves, and
// every `--locked` build fails with no change in this repository. The fleet hit this repeatedly;
// the waves are recorded outside git, in .cortexkit/internal-docs/ledgers/fleet-lock-wave-journal.md.
// The fleet takes sibling crates from crates.io, or as a git dependency pinned to a full commit,
// never by path. The Rust workspace here has never had a path dependency; these checks keep it
// from drifting into one, `[patch]` tables included.
const CARGO_DEPENDENCY_TABLES = new Set(["dependencies", "dev-dependencies", "build-dependencies"]);

function outsideRepoPathDependencies(manifestPath: string, manifestText: string, repoRoot: string): string[] {
  const found: string[] = [];
  const check = (table: unknown, trail: string[]) => {
    for (const [name, spec] of Object.entries(record(table, trail.join(".")))) {
      if (spec === null || typeof spec !== "object" || typeof (spec as { path?: unknown }).path !== "string") continue;
      const target = resolve(dirname(manifestPath), (spec as { path: string }).path);
      const fromRoot = relative(repoRoot, target);
      if (fromRoot.startsWith("..") || isAbsolute(fromRoot)) found.push(`${manifestPath}: ${[...trail, name].join(".")} -> ${target}`);
    }
  };
  // Dependency tables can sit at the top level, under `workspace` or `target.<cfg>`. Every
  // registry table under `patch`, and the deprecated top-level `replace` table, hold dependency
  // specs too. These are read from the manifest because an unused patch never reaches Cargo.lock.
  const visit = (node: unknown, trail: string[]) => {
    for (const [key, value] of Object.entries(record(node, trail.join(".") || manifestPath))) {
      if (value === null || typeof value !== "object" || Array.isArray(value)) continue;
      if (CARGO_DEPENDENCY_TABLES.has(key) || trail.at(-1) === "patch" || (key === "replace" && trail.length === 0)) check(value, [...trail, key]);
      else visit(value, [...trail, key]);
    }
  };
  visit(Bun.TOML.parse(manifestText), []);
  return found;
}

// Cargo.lock records a `source` for every registry or git package. A package without one is a
// path package, so the sourceless set must be exactly the workspace's own members.
function sourcelessLockPackages(lockText: string): string[] {
  const packages = record(Bun.TOML.parse(lockText), "Cargo.lock").package as Array<Record<string, unknown>>;
  return packages.filter((entry) => entry.source === undefined).map((entry) => String(entry.name)).sort();
}

test("the Rust workspace takes no path dependency from outside the repository", () => {
  const repoRoot = resolve(".");
  const rootManifest = record(Bun.TOML.parse(readFileSync("Cargo.toml", "utf8")), "Cargo.toml");
  const members = record(rootManifest.workspace, "workspace").members as string[];
  expect(members.length).toBeGreaterThan(0);
  const manifests = ["Cargo.toml", ...members.map((member) => join(member, "Cargo.toml"))];
  const memberNames: string[] = [];
  for (const manifest of manifests) {
    const text = readFileSync(manifest, "utf8");
    expect(outsideRepoPathDependencies(resolve(manifest), text, repoRoot)).toEqual([]);
    const parsed = record(Bun.TOML.parse(text), manifest);
    if (parsed.package) memberNames.push(String(record(parsed.package, `${manifest} package`).name));
  }
  expect(memberNames).toEqual(["chaos-wire"]);
  expect(sourcelessLockPackages(readFileSync("Cargo.lock", "utf8"))).toEqual(memberNames.sort());
});

test("the path-dependency checks refuse sibling paths, including [patch] and [replace], and accept in-repo paths", () => {
  const repoRoot = "/repo";
  const manifest = "/repo/native/crate/Cargo.toml";
  const refused = outsideRepoPathDependencies(
    manifest,
    [
      "[dependencies]",
      'subc-protocol = { path = "../../../subconscious/crates/subc-protocol" }',
      "[target.'cfg(unix)'.dev-dependencies]",
      'cortexkit-store = { path = "../../../commons/crates/cortexkit-store" }',
      "[patch.crates-io]",
      'subc-os = { path = "../../../subconscious/crates/subc-os" }',
      "[replace]",
      '"subc-jsonc:0.1.2" = { path = "../../../subconscious/crates/subc-jsonc" }',
    ].join("\n"),
    repoRoot,
  );
  expect(refused).toEqual([
    "/repo/native/crate/Cargo.toml: dependencies.subc-protocol -> /subconscious/crates/subc-protocol",
    "/repo/native/crate/Cargo.toml: target.cfg(unix).dev-dependencies.cortexkit-store -> /commons/crates/cortexkit-store",
    "/repo/native/crate/Cargo.toml: patch.crates-io.subc-os -> /subconscious/crates/subc-os",
    "/repo/native/crate/Cargo.toml: replace.subc-jsonc:0.1.2 -> /subconscious/crates/subc-jsonc",
  ]);
  const inRepo = ['[dependencies]', 'sibling-member = { path = "../other" }', 'registry-crate = "1.0"'].join("\n");
  expect(outsideRepoPathDependencies(manifest, inRepo, repoRoot)).toEqual([]);

  const lock = [
    "version = 4",
    '[[package]]\nname = "chaos-wire"\nversion = "0.1.0"',
    '[[package]]\nname = "subc-protocol"\nversion = "0.29.1"',
    '[[package]]\nname = "hex"\nversion = "0.4.3"\nsource = "registry+https://github.com/rust-lang/crates.io-index"',
  ].join("\n");
  expect(sourcelessLockPackages(lock)).toEqual(["chaos-wire", "subc-protocol"]);
});
