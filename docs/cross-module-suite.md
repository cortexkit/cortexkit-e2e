# Cross-module suite

The cross-module suite proves that CortexKit's released components work together through the
real production path:

```
consumer -> ck-subc daemon (loopback TCP, authenticated) -> supervised module -> LLM (aimock)
```

Each product repository's own integration tests stop at a stub module. This suite runs the real
daemon, the real modules and a real consumer together, from built binaries.

## 1. Topology

The suite orchestrates built binaries, never source path dependencies. A product repository can
therefore test itself without building any other product, and the cost of building them together
lives here.

- `src/rig.ts` boots one `ck-subc` daemon per rig in an isolated XDG home. The daemon spawns and
  supervises each configured module from `subc.jsonc`, appends `--subc <connection-file>` and
  injects `SUBC_MODULE_ID`, exactly as production does. Tests start a rig with `Rig.start`.
- AFT, the agents' file and shell tool provider, runs as a supervised module
  (`tests/aft-contract.test.ts`).
- Direct AFT tests opt into `Rig.start({ ..., scopeOwner: { workdir, targets: ["aft"] } })`.
  The rig launches a reserved Bun module that syncs one scope and stays connected.
  `rig.scope` is the route-open selector, including a private 32-byte bind proof;
  only its SHA-256 hash reaches the owner's configuration. The Direct carrier is
  limited to AFT. Startup waits for scope sync, not just catalog registration.
  The scope's workdir supplies the project folder; the legacy `project_root` is
  still sent for compatibility. A relative-read test deliberately sends a different
  bind folder to prove that the scope, rather than that field, chooses the root.
- The agentic-loop test (`tests/m2-agentic-loop.test.ts`) and the ship gate
  (`tests/module-ship-gate.test.ts`) run Broca as a supervised module (`ck-broca`).
  `broca-session` observes the run's JSON events over the wire. In both, the model's tool
  calls reach real AFT through the daemon.
- Broca-driven tests run under the rig scope too. Supervised `ck-broca` admits a scoped
  session only from the scope's owner, so the owner also serves `session.send` and forwards it
  to Broca under its own scope, reusing the test's session identity. `m2-agentic-loop`,
  `module-ship-gate` and `tests/chaos/local-c03.linux.test.ts` send through that relay, build their plan with
  `broca-session compose-plan --scope` (proof on stdin) using AFT's `worker` preset,
  and add Broca's module principal as a carrier targeting `aft` so Broca can open AFT
  routes under the scope.
- Every other sibling module has a contract test named `tests/<module>-contract.test.ts` covering
  what the module owes the daemon: spawn, registration identity and its management surface.
- Basal runs as the reserved `basal` module (`tests/basal-contract.test.ts`), proving registration,
  an empty `flow.list` answer and store placement inside the rig's isolated data home. Its module
  and worker are snapshotted together as `ckdev-basal` and `ckdev-basal-worker`: basal locates the
  worker beside its own executable. CI builds both release binaries without an App token and
  requires visible `/proc` for Linux worker confinement (`BASAL_REQUIRE_VISIBLE_PROC=1`).

## 2. LLM driver

The LLM is not under test; it exists to drive tool calls deterministically. `src/aimock-server.ts`
and `src/aimock-module.ts` run `@copilotkit/aimock` (a pinned dev dependency) as a local server
speaking the OpenAI Chat Completions shape, and Broca's provider `base_url` points at it.

Replies are scripted, not recorded. aimock matches each request on its own, so the scripts key on
request content: whether the request already carries a tool result (`hasToolResult`), and, for the
multi-turn script, a distinct marker in each episode's user prompt. Match order matters; the first matching rule wins.

## 3. Rules every test keeps

1. **A timeout is never a completion.** A test asserts on turns that were actually served, never
   on a session exiting or a timeout. `tests/m2-agentic-loop.test.ts` checks the consumer's `step_finished`
   events against aimock's journal of served requests (`servedChatTurns()`), so a hung loop that
   times out cannot read as finished.
2. **A missing binary fails in CI.** `requiredBinsAvailable` in `tests/helpers/required-bins.ts`
   skips a suite with a warning when its binaries are absent, and throws when
   `CKE2E_REQUIRE_BINS` is set. CI sets it, so a build regression that removes a binary turns the
   run red instead of shrinking it.
3. **No supervised identity leaks into a spawned process.** The harness may itself run under a
   supervised module. `tests/setup.ts`, preloaded by `bunfig.toml`, removes `SUBC_MODULE_ID`,
   `SUBC_LAUNCH_NONCE` and `SUBC_LAUNCH_NONCE_FD` from `process.env` with
   `stripSupervisedIdentity` (`src/supervised-identity.ts`) before any test runs. `tests/supervised-identity.test.ts` ("no source file strips a
   SUBC_ identity variable by hand") fails on any hand-written copy of that list.
4. **Ambient git configuration does not reach fixtures.** `tests/setup.ts` applies
   `stripAmbientGitConfig` (`src/ambient-git-config.ts`) to `process.env`. `Bun.spawn` and
   `Bun.spawnSync` without an `env` option pass the environment the process started with, so a
   test that runs git through them passes `env: process.env`.
5. **Retryable route refusals come from the client library.** `src/route.ts` retries the
   `route.open` refusals that `isRetryableRouteOpenCode` from `@cortexkit/subc-client` names,
   rather than keeping its own list.

## 4. Where binaries come from

`src/bin.ts` resolves each binary the suite spawns in this order:

1. An explicit `*_BIN` variable (`SUBC_CORE_BIN`, `AFT_BIN`, `BROCA_MODULE_BIN`,
   `BROCA_SESSION_BIN` and the others listed in the "Cross-module E2E suite" step of
   `.github/workflows/e2e.yml`). CI sets every one.
2. Otherwise `CKE2E_BIN_SOURCE` chooses:
   - unset: the released binary the fleet installs in `~/.local/share/cortexkit/bin` if it
     exists, else the sibling build;
   - `published`: the installed released binary only;
   - `source`: the sibling build under `~/Work/Projects/CortexKit/<repo>/target/debug` (Synapse
     uses `target/release`). That is the maintainer's folder layout and it can't be configured;
     with checkouts anywhere else, set the `*_BIN` variables;
   - any other value throws.

The suite copies each resolved binary to a content-addressed snapshot once per build and spawns
the copy, so a sibling rebuilding mid-run cannot hand the suite a half-written file
(`tests/bin-pinning.test.ts`).
Basal's pair digest covers both files' bytes and permissions, keeping companion versions together.

Snapshots live under `$TMPDIR/cortexkit-e2e-exec/<sha256>/` when `TMPDIR` is absolute and its
canonical path is outside `/private/var/folders`, and under `/tmp/cortexkit-e2e-exec/<sha256>/`
otherwise. Both the written and the canonical path are checked, because `/var` aliases
`/private/var`. A coding agent's sandboxed shell may write its task temp directory but not the user's cache, and
macOS can stall code signing or delay a first execution under `/var/folders`. Separate test
processes in one task reuse the same snapshot, so macOS assesses each binary once.

## 5. Running it

The suite needs the sibling binaries, built or released and installed, and Docker for the
image-build tests.

```sh
bun install --frozen-lockfile
CKE2E_REQUIRE_BINS=1 bun run test
```

Add `CKE2E_BIN_SOURCE=source` to test unreleased sibling builds, or set individual `*_BIN`
variables to point at specific files. `bun run test` runs `scripts/run-cross-module-bun-tests.ts`,
which discovers every `*.test.ts` under `tests/` and runs each file in its own Bun process. A file
under `tests/` that declares tests without the `.test.ts` suffix fails the run.

In CI, the "Cross-module E2E" job in `.github/workflows/e2e.yml` checks every sibling except Prefrontal out at its
default branch, builds it with `--locked`, acquires the AFT release pinned in `chaos/aft-release-pin.json` with
`bun scripts/acquire-aft.ts --pin chaos/aft-release-pin.json --output aft-bin`, and runs
`bun run test` with `CKE2E_REQUIRE_BINS=1` and `CKE2E_REQUIRE_DOCKER=1`. Every
checkout is of a public repository and uses no token. Prefrontal's repository isn't public, so
the workflow sets `CKE2E_PRIVATE_SIBLINGS_ABSENT=prefrontal`: its contract suite skips by name
there and runs only on the maintainer's computer. Every other suite stays required.
