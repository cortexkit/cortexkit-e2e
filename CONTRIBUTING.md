# Contributing

Open a pull request against `master`; CI runs on it (section 1, "What CI runs"). The maintainer
lands changes by direct push to `master`, where CI runs only after the push, so the checks below
are the gate for both: a change is ready when the ones that cover it pass. Report a vulnerability
privately instead, as [SECURITY.md](SECURITY.md) describes.

## 1. Gates

### Before you commit

Run the checks that cover what you touched. The first three apply to every change.

```sh
bun run typecheck
bun scripts/run-chaos-foundation-bun-tests.ts
cargo test -p chaos-wire
```

| You touched | Also run |
|---|---|
| Rust in `native/chaos-wire/` | `cargo fmt --check` and `cargo clippy --locked --workspace --all-targets -- -D warnings` |
| The bootstrap-v2 normative set, a generator input, or a lockfile (section 2.1) | `bun scripts/verify-chaos-aimock-bootstrap-v2-normative-inputs.ts` and `bun scripts/generate-chaos-aimock-bootstrap-v2-schemas.ts --check` |
| `src/`, `tests/` outside `tests/chaos/`, or the harness | the cross-module suite: `CKE2E_REQUIRE_BINS=1 bun run test` (needs the sibling binaries; see [docs/cross-module-suite.md](docs/cross-module-suite.md)) |

`bun run test:chaos:foundation` runs the foundation Bun suite and the main cargo checks. Also run
the feature-gated transport security tests as part of the foundation gate:

```sh
cargo test --locked -p chaos-wire --features aimock-v3-transport-test-helper --test aimock_v3_transport
```

A coding agent working on one task runs less than this; see section 2.4. The full set above runs
once per batch of merged work.

`bun run gate --phase-1` runs the quick checks of both workflows in one command. Without
`--phase-1` it is the maintainer's full gate: it sends the Rust half to a private build service,
so it doesn't work elsewhere. Run the commands above instead.

### What CI runs

**Chaos foundation** (`.github/workflows/chaos-foundation.yml`, job `validation`; on pull requests,
and on every push to `master` through the `chaos-foundation` job of `e2e.yml`). It has no secrets
and installs only the isolated dependency set in `.github/chaos-foundation/`.

```sh
bash scripts/check-cortexkit-layout.sh
bash scripts/scan-secrets.sh        # needs gitleaks; the exceptions are in .gitleaks.toml
.github/chaos-foundation/node_modules/.bin/tsc --noEmit -p tsconfig.chaos-foundation.json
bun run test:chaos:foundation
bun run chaos:verify-bootstrap-v2-invariants
cargo metadata --locked --format-version 1 > /dev/null
cargo fmt --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace --profile full-suite
cargo test --locked -p chaos-wire --features aimock-v3-transport-test-helper --test aimock_v3_transport
bun scripts/probes/verify-authority-reachability-baseline.ts
cargo test --locked -p chaos-wire --lib --profile full-suite -- --ignored --test-threads=1   # Linux, as root: these tests switch user IDs
```

The 51 ignored root-only listener tests need the compiled Bun listener and privileged fixed
paths. CI runs them. To run them yourself, use a disposable Linux machine, because the commands
write to `/etc`, `/run` and `/usr/local/bin` as root:

```sh
umask 077
sudo install -d -m 0755 /etc/cortexkit /run/cortexkit
sudo env "PATH=$PATH" bun build --compile --target=bun-linux-x64 \
  src/chaos/aimock/production/listener/main.ts --outfile /usr/local/bin/chaos-aimock-listener
sudo env "PATH=$PATH" "CARGO_HOME=${CARGO_HOME:-$HOME/.cargo}" "RUSTUP_HOME=${RUSTUP_HOME:-$HOME/.rustup}" \
  cargo test --locked -p chaos-wire --lib --profile full-suite -- --ignored --test-threads=1
```

The unfiltered ignored-test command also includes the secure socket/probe tests that switch
user IDs. They share the listener harness's root requirement and must run serially.

**E2E** (`.github/workflows/e2e.yml`; on push to `master`, pull requests and nightly). It checks out
every sibling except Prefrontal at its default branch, builds them with `--locked`, then runs:

```sh
node_modules/.bin/tsc --noEmit -p tsconfig.json
CKE2E_REQUIRE_BINS=1 CKE2E_REQUIRE_DOCKER=1 bun run test
bun run test:chaos:ci
```

Two things don't run on GitHub, because these workflows hold no secret and can read only public
repositories. A pull request from a fork therefore runs the same checks as `master`. Prefrontal's
repository isn't public, so CI skips `tests/prefrontal-contract.test.ts` and names it as skipped.
The reviewed Broca commit in `chaos/reviewed-source-pins.json` is in a private repository, so CI
doesn't rebuild the reviewed pins together. The maintainer runs both, the second with
`CKE2E_GATE_PRIVATE_SOURCES=1 bun run gate`.

`tests/chaos/foundation-workflow.test.ts` pins many of these steps by name and command, so
weakening a pinned step fails a named test there.

## 2. Rules that bite here

### 2.1 The bootstrap-v2 normative set is hashed

`docs/chaos-aimock-bootstrap-v2-normative/normative-index.v1.json` pins these files by SHA-256,
and `scripts/verify-chaos-aimock-bootstrap-v2-normative-inputs.ts` and
`scripts/generate-chaos-aimock-bootstrap-v2-schemas.ts` carry the same digests as constants:

- every file in `docs/chaos-aimock-bootstrap-v2-normative/`;
- the normative sources in `docs/`: `chaos-aimock-bootstrap-v2-regate.md` and the action-kind,
  dispatch, graph-quotient, schema-definition and post-append-carriage amendments;
- `Cargo.lock` and `bun.lock`.

`docs/chaos-aimock-bootstrap-v2-implementation-authorization.md` and `package.json` are required
static inputs of the generator, and `fixtures/chaos-wire/bootstrap-v2-contract-foundation-manifest.json`
records their hashes.

Editing, moving or reformatting any of these is a normative amendment, not a docs change. It needs
an explicit ruling from the owner of the normative set, identified by its decision ID (the `pm_...`
IDs the normative README cites). A lockfile change counts: it moves `cargoLockSha256` or
`bunLockSha256`.

A repin that has such a ruling goes in one commit:

1. Make the authorized change to the pinned file.
2. Update its digest in the normative index and the matching constant in
   `scripts/verify-chaos-aimock-bootstrap-v2-normative-inputs.ts`.
3. The index's own digest has now moved: update `NORMATIVE_INDEX_SHA256` in the verifier and
   `APPROVED_NORMATIVE_INDEX_SHA256` in `scripts/generate-chaos-aimock-bootstrap-v2-schemas.ts`.
4. Regenerate with `bun scripts/generate-chaos-aimock-bootstrap-v2-schemas.ts`. It rewrites the
   schema catalog, both registries and `fixtures/chaos-wire/bootstrap-v2-contract-foundation-manifest.json`.
5. Run the verifier and the generator with `--check`. Before staging, run
   `bun scripts/probes/repin-diff-audit.ts`: it reads the unstaged diff, derives each old and new
   digest itself, and reports any changed line that is not a moved digest.
6. In the commit message, name the ruling's decision ID, the file delta, and every pin that moved,
   old to new.

Generated files are never edited by hand. `--check` fails on any byte that differs from what the
generator would write.

### 2.2 Sealed evidence is never edited

`docs/chaos-aimock-bootstrap-v2-contract-foundation-evidence.md` records what the verifiers observed
at one candidate commit. It stays byte-identical, tracked and at its path, and so do the files it
names by path. When an artifact it measured changes later, add a dated entry to
`docs/chaos-aimock-bootstrap-v2-contract-foundation-evidence-addenda.md`: the artifact, the commit,
the hash the evidence records, what changed, and why the evidence's claim, which is about the
candidate commit only, is still true.

### 2.3 Some docs are read by code

`docs/chaos-suite-design.md` is cited by line number (`L<n>`) from the Rust code and from other
documents. Edit a line
in place; never insert or delete a line, or every citation below it points at the wrong text.
`include_str!` in `native/chaos-wire/src/aimock_v3_transport.rs` reads the regate design, and the
schema tests read the normative appendices. Before moving or renaming anything in `docs/`, search
the whole repository, Rust and workflows included, for its path.

### 2.4 How a change is verified

A worker implements the change and runs only the tests that cover what it touched, filtered to
those files or test names, plus the typecheck for the package it changed.

A bug fix keeps one regression test. Show once that the test fails without the fix, and say so in
the commit message or the delivery report.

Workers do not write break proofs (scripts or catalogue rows that deliberately break a guard to
show a test turns red), and do not run full suites or repeat a passing run to prove it is stable.
The maintainer's agent that merges a batch of worker changes runs the full checks in section 1 once per batch.

### 2.5 One Bun test file per process

Both runners start one Bun process per test file (`scripts/run-bun-test-files.ts`). When Bun runs
several files in one process, a test that awaits a spawned child can hang because the child's exit
is never observed. Run one file per `bun test` invocation, or use the runners.

A new file in `tests/chaos/` must be listed in `foundationTestInventory` or, with a reason, in
`foundationExcludedTests` (`scripts/chaos-foundation-test-inventory.ts`). The foundation runner
refuses to start with an unclassified file. The cross-module runner discovers every `*.test.ts`
under `tests/` and fails on a file that declares tests under any other name.

### 2.6 Never strip identity variables by hand

Remove the supervised identity (`SUBC_MODULE_ID`, `SUBC_LAUNCH_NONCE`, `SUBC_LAUNCH_NONCE_FD`)
only through `stripSupervisedIdentity` in `src/supervised-identity.ts`, which holds the one list. A
second copy is how a newly added variable leaks into a spawned process.
`tests/supervised-identity.test.ts` fails on a hand-written strip. Injected git configuration is
removed the same way, by `stripAmbientGitConfig` in `src/ambient-git-config.ts`. Both run in
`tests/setup.ts`; a test that spawns through `Bun.spawn` or `Bun.spawnSync` passes
`env: process.env` so the scrubbed environment reaches the child.

### 2.7 `.cortexkit/` stays out of git

`.cortexkit/` is git-ignored. It holds agent state and the internal documents (designs,
investigations, audits, research and ledgers) under `.cortexkit/internal-docs/`, which are backed
up outside git, so a fresh clone doesn't have them. Never force-add a file there. The chaos foundation
job fails when `scripts/check-cortexkit-layout.sh` finds a tracked file there outside its short
list of allowed ones. A tracked file may say that
reasoning lives in an internal document, by its `.cortexkit/internal-docs/` path, but `docs/` links
only to files a fresh clone has.

## 3. Committing

- One coherent change per commit, with a message that says what changed and why.
- A commit that changes an existing test's assertion says why in its message.
- `docs/` describes the code as it is, one topic per file, named for its subject. History,
  incident write-ups, reviews, sign-offs and journals go in `.cortexkit/internal-docs/`.
- Comments explain the reason in plain language, for a reader with no context.

## 4. Where new code goes

| New code | Where | Also |
|---|---|---|
| Cross-module contract test | `tests/<module>-contract.test.ts` | Follow `tests/aft-contract.test.ts` or `tests/astrocyte-contract.test.ts`, starting the daemon with `Rig.start`. Gate missing binaries with `requiredBinsAvailable`. |
| Shared harness helper | `tests/helpers/<name>.ts` | |
| Chaos scenario test | `tests/chaos/<scenario>.test.ts` | Register the scenario ID in `APPROVED_SCENARIO_IDS` in `src/chaos/schema.ts`; add the file to the foundation inventory or its exclusions (section 2.5). |
| Chaos schema | `src/chaos/schema/<name>.v<N>.schema.json` | Register it in `SCHEMA_FILES` in `src/chaos/schema.ts`. |
| Native wire module | `native/chaos-wire/src/<module_name>.rs` | Declare it in `native/chaos-wire/src/lib.rs`. |
| Runner or tool script | `scripts/<name>.ts` | Add a `package.json` script when it is a command people run. |
| One-off diagnostic | `scripts/probes/<name>.ts` | Follow `scripts/probes/README.md`: exit 3 for a broken instrument, and carry a positive control. `tsconfig.chaos-foundation.json` must cover it. |
| Bug-fix regression test | beside the existing tests for the fixed code | Shown once to fail without the fix; section 2.4. |
