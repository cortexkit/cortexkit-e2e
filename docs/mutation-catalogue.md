# Mutation catalogue

`mutations.toml` is the checked-in catalogue, replayed by `ckdev-mutate`.
This is a **verified partial migration**: 28 controls retain their original
single-test selection and have witnessed named failures. The other scripts check
that unaffected sibling tests stay green or that deliberately equivalent changes
survive; those proofs are retained rather than weakened to fit a narrower selection.

## Runner pin and prerequisites

Use **cortexkit-mutate 0.10.0** from commons commit
**`2654218fa20fe07637a600c757792fc813c471a8`**. That was commons master with a
[successful CI run](https://github.com/cortexkit/commons/actions/runs/38179272857)
when the pin was selected. The workflow and catalogue header carry the same pin.
The [README and schema at that revision](https://github.com/cortexkit/commons/blob/2654218fa20fe07637a600c757792fc813c471a8/crates/cortexkit-mutate/README.md)
are the authority for supported fields and outcomes.

```sh
cargo install --locked --git https://github.com/cortexkit/commons \
  --rev 2654218fa20fe07637a600c757792fc813c471a8 cortexkit-mutate
ckdev-mutate --version
ckdev-mutate check
ckdev-mutate run --all --report mutation-reports/all.json
ckdev-mutate run --only sidecar-signing-key-01-restore-receiver-compatible-anchor-signature-domain
ckdev-mutate run --diff origin/master --report mutation-reports/diff.json
ckdev-mutate run --all --shard 1/4 --broad --report mutation-reports/broad.json
```

Run replays on Linux, not on the development Mac. Each Cargo invocation is
locked. The current rows use `package = "chaos-wire"`, `target = "--lib"`, and
full libtest names resolved from `cargo test --locked -p chaos-wire --lib -- --list`
on Linux (the listing reported **1269 tests, 0 benchmarks**). No converted row
uses additional features, an integration target, a command runner, or ignored tests.
The Linux platform gate also avoids creating a chaos-wire build tree on the Mac.

**Version 0.10.0 has no `selftest` or `baseline` subcommands.** Those commands in
subconscious's guide belong to its repository-specific adapter. No compatibility
adapter is added here. Every `run` invocation performs a fresh clean baseline
before mutating; the expected test must be green and must actually execute.

For the offline Linux build server, the pinned commons source archive was fetched
locally from GitHub and `cargo install --offline --locked --path
<extracted-source>/crates/cortexkit-mutate` built the runner on the server.
The installed binary reported `ckdev-mutate 0.10.0`; Cargo reported
`cargo 1.96.0 (30a34c682 2026-05-25)`. No chaos-wire build ran locally.

## Selection and proof strength

Every converted operation originally ran one named test. Each row preserves that
scope with `select = "expected"`. `only = false` is required by that selection:
no sibling or package-wide isolation is claimed. The runner forbids combining
expected-only selection with `only = true` because other tests did not run.
The `guards` field explains the original single-test scope and the absence of a
collateral-isolation claim on every row. The exact probe anchor and
replacement are preserved, with a `/* NON-VACUITY BREAK */` marker added to the
replacement when the probe did not already provide one. Sequential multi-edit
rows remain one control with ordered `edits`.

The schema has **neither a substring/group execution selector nor a separate
list of tests required to stay green**. `target` accepts Cargo target selectors,
not test filters. `select = "expected"` executes only `expect_red`, and normal
rows require every member of that list to fail. Therefore putting the original
matrix's green siblings in `expect_red` would invert their contract, and dropping
them would erase isolation evidence. Those probes are deliberately not converted.

**Nightly `--broad` does not widen expected-only rows in 0.10.0.** The current
catalogue is fully replayed, but reports correctly say `breadth_observed = false`.
The schedule supplies `--broad`, which runs every test target of a row's package
when that row has no expected-only selection. Such controls can be added when
their original sibling-isolation contract can be preserved; this partial catalogue
does not observe cross-target collateral today.

## Baseline investigation

An initial ordinary Cargo row selected the complete library target. Its clean
baseline was stopped by the runner's **600-second test deadline** at **600007 ms**,
before any mutation. It last printed
`aimock_v3_authority::tests::finish_readiness_refuses_fresh_phase_before_parsing_payload ...`
without a result. The runner was **cargo**, not nextest; it uses serial libtest
execution (`--test-threads=1`) and captures output in a regular file.

An isolated plain-Cargo diagnostic of that exact unmutated test passed:

```sh
cargo test --locked -p chaos-wire --lib \
  aimock_v3_authority::tests::finish_readiness_refuses_fresh_phase_before_parsing_payload \
  -- --exact --test-threads=1
```

It reported **1 passed, 0 failed, 1268 filtered out, 4.76 seconds**. This establishes
a full-target baseline **timeout**, not a demonstrated hang in that test. Slow
serial execution is a plausible explanation; the interrupted run cannot establish
where it would eventually finish. No Rust production or test code was changed to
work around the timeout. The verified subset retains the original single-test
scopes rather than weakening matrix assertions or declaring a false full baseline.

## Per-probe accounting

The inventory at base commit
`8586b4290154848d12d7b9c07534e77d61cc9704` contains **29 probe scripts**, **374 mutation
array entries**, and **5 additional operations outside those arrays**: **379 total**,
not the approximate 390 in the original estimate. Environment-driven pattern misses
and intentional compile failures test the instruments; they are not additional
mutation-proof rows. **28 controls are converted and replayed; 351 operations remain
in scripts.** All **3 intentionally equivalent/dominated operations** remain in
`verify-acceptance-artifacts-mutations.ts`: earlier decoding or schema validation
already enforces the deleted check, so removing that redundant check cannot change
observable behavior. These survivors are counted separately, not dropped or
mislabeled as caught. There are **0 converted command or equivalent rows**.

Every name below denotes `scripts/probes/verify-<name>-mutations.ts`. “Retained” is
an operation count, not a script count. Converted and retained sum to array + extra
for every probe. The listener probe's W1–W6 labels identify its authority-socket wiring checks.
An anchor is the exact source text a mutation replaces; absent or duplicated
anchors need review before they can satisfy the runner's exact-once requirement.

| Probe | Array | Extra | Converted | Equivalent converted / retained | Retained | Reason |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| acceptance-artifacts | 31 | 0 | 0 | 0 / 3 | 31 | Matrix and dominated checks require sibling accounting. |
| active-campaign-marker | 23 | 0 | 0 | 0 / 0 | 23 | Filtered isolation matrix. |
| bootstrap-epoch | 2 | 0 | 0 | 0 / 0 | 2 | Both exact verdict anchors are absent. |
| bootstrap-v2-transport | 12 | 0 | 0 | 0 / 0 | 12 | Filtered matrix retains named green survivors. |
| branch-witness | 6 | 1 | 1 | 0 / 0 | 6 | Only the out-of-array emitter audit is converted; matrix remains. |
| bun-listener | 69 | 0 | 6 | 0 / 0 | 63 | W2–W6 Rust-only operations converted; W1/first W2 anchors absent; listener harness still needs root, compiled Bun, descriptor-limit and file-stdio setup. |
| bun-operation-server | 14 | 0 | 12 | 0 / 0 | 2 | Bind hardening/sidecar-ID checks self-skip without root; their mutations survived. |
| host-promotion-authority | 17 | 0 | 0 | 0 / 0 | 17 | Filtered isolation matrix. |
| host-promotion-ledger-acquisition | 6 | 0 | 0 | 0 / 0 | 6 | Filtered isolation matrix. |
| host-promotion-ledger | 35 | 0 | 0 | 0 / 0 | 35 | Filtered isolation matrix. |
| lifecycle-admission | 7 | 0 | 0 | 0 / 0 | 7 | Two filtered groups, not a single named-test invocation. |
| long-lived-enrollment-recipe | 13 | 0 | 0 | 0 / 0 | 13 | Filtered isolation matrix. |
| pre-marker-authority | 27 | 0 | 0 | 0 / 0 | 27 | Filtered isolation matrix, including multi-edit rows. |
| provisioning-anchor | 32 | 0 | 0 | 0 / 0 | 32 | Filtered isolation matrix; several original anchors/names also drifted. |
| receiver-lock-bootstrap | 3 | 0 | 0 | 0 / 0 | 3 | Receiver-lock group and green survivors. |
| runner-carrier-resolver | 7 | 0 | 0 | 0 / 0 | 7 | Filtered isolation matrix. |
| runner-lifecycle-arrival | 11 | 0 | 0 | 0 / 0 | 11 | Exact red set and remaining green vectors must be preserved. |
| runner-session-ledger | 11 | 0 | 0 | 0 / 0 | 11 | Filtered isolation matrix. |
| runtime-observation | 4 | 2 | 2 | 0 / 0 | 4 | Partition and emitter audits converted; four verdict/vector rows remain. |
| sidecar-authority-wiring | 2 | 0 | 1 | 0 / 0 | 1 | Remaining `.map_err` anchor occurs twice, not exactly once. |
| sidecar-bootstrap-exchange | 4 | 0 | 0 | 0 / 0 | 4 | Filtered bootstrap exchange group. |
| sidecar-local-observation | 4 | 0 | 0 | 0 / 0 | 4 | Docker/Linux filtered observation group. |
| sidecar-probe | 3 | 0 | 0 | 0 / 0 | 3 | Original scope is the complete library target. |
| sidecar-runner-channel | 3 | 0 | 0 | 0 / 0 | 3 | Filtered runner-channel group. |
| sidecar-session-anchor | 5 | 0 | 0 | 0 / 0 | 5 | Filtered session-anchor group. |
| sidecar-signing-key | 5 | 0 | 5 | 0 / 0 | 0 | Every original named-test row converted and replayed; script deleted. |
| store-replay-head-mint | 7 | 0 | 0 | 0 / 0 | 7 | Filtered group, a deliberate two-occurrence edit, and stale round-trip name. |
| trust-roster-crypto | 6 | 0 | 0 | 0 / 0 | 6 | Filtered crypto matrix and green survivors. |
| volume-head-semantic | 5 | 2 | 1 | 0 / 0 | 6 | Emitter audit converted; old partition anchor absent and five matrix rows retained. |
| **Total** | **374** | **5** | **28** | **0 / 3** | **351** | |

Partially converted scripts are kept intact, so manual dispatch can still repeat
some catalogue rows alongside their retained operations. Only the fully converted
and fully replayed sidecar-signing-key script is deleted. In addition,
`aimock_v3_authority.rs` embeds the branch-witness, runtime-observation, and
volume-head-semantic scripts with `include_str!`; deleting those files would break
compilation even after a future complete conversion. Removing those references
requires a separate Rust change, not a proof migration.

## Replay evidence and CI budget

[`scripts/probes/mutation-catalogue-evidence.json`](../scripts/probes/mutation-catalogue-evidence.json)
contains the per-row named failures, timing, application stats, empty restored stats,
trial summary, and per-probe inventory. Proofs ran on **ck-motor, Linux, 8 vCPUs**.
The single-row trial output reported **30 rows, 28 CAUGHT, 2 failed, 30 applied
witnesses, 30 empty restorations**. The two failures were `SURVIVED`, not catches:

- `bun-operation-server-02-bind-hardening-guard`
- `bun-operation-server-03-bind-sidecar-id-guard`

Both expected
`aimock_v3_transport::platform::tests::bun_bind_shared_guards_refuse_unhardened_and_wrong_ids`.
At the time of that trial, the test returned early unless run as root, so libtest
reported a pass without exercising the bind guards. It now carries the root harness
ignore marker and asserts root rather than returning silently. The foundation root
step runs all ignored library tests without the old `bun_` name filter, including
the secure socket and probe socket transition tests.

Both mutations are now **CAUGHT under root**: removing the hardening guard fails
the named test on the `unhardened` child's exit status (90 instead of 71); removing
the sidecar-ID guard fails it on the `wrong-ids` child's exit status (90 instead of
72). Each root replay reported **2 passed; 1 failed**, with both socket transition
tests still passing. The restored root harness reported **54 passed; 0 failed**
under umask 077 with the compiled Bun listener. These rows remain in their original
script, not in `mutations.toml`, because the catalogue CI job runs unprivileged.
They are not equivalent mutations. Other mutations in that same source/target
were already caught, including the expected-peer and request-ID checks. The bind
guard assertions themselves were not weakened to turn survivors into successes.

After removing the two unexercised rows, a full `ckdev-mutate run --all` of the
final catalogue reported **28 rows, 28 CAUGHT, 0 failures, 0 baseline reds**:

| Measured phase | Total milliseconds |
| --- | ---: |
| Clean baseline builds | 2044 |
| Clean baseline tests | 165425 |
| Mutant builds | 142543 |
| Mutant tests | 202490 |

`ckdev-mutate check` passed on Linux. Each converted row was also replayed separately
with `run --only`, including every row of
`verify-sidecar-signing-key-mutations.ts` before deleting that script. Full test identities
and nonempty mutant/empty restored `git diff --stat` witnesses are recorded in the
JSON. Git metadata on the remote server is read-only: staging was done locally
before synchronization, the runner restored the remote bytes, and local
`git checkout -- <targets> && touch <targets>` completed afterward. Rust has no
committed diff.

`.github/workflows/mutations.yml` checks on every push (no branch/path filter),
then uses four independent **sengi-standard-4-ubuntu-2404** checkouts. PRs compare
against the PR base SHA; non-master pushes compare against `github.event.before`;
master pushes and manual dispatch replay the complete catalogue. A missing or
all-zero base falls back to `--all`, never an assumed empty diff. Nightly passes
`--all --broad`. Reports are uploaded even when replay fails, outside `target/`.

For conservative CI sizing, budget **3.3 minutes per row on 2 vCPUs** (the
pre-migration probe estimate), rather than extrapolating the warm development
server timing. Four shards of this partial
catalogue contain at most seven rows: about **23.1 minutes per shard** before cold
build/install overhead. The measured warm 8-vCPU final replay was much faster, but
is not a Sengi CI measurement and does not justify reducing the conservative CI
budget. Jobs have a 120-minute hard cap. Increase the shard count as the catalogue
grows; a future catalogue near 390 rows would need roughly 26 shards at 15 rows
per shard, plus capacity for baseline and cold-build overhead.

The dispatch-only `.github/workflows/mutation-probe.yml` remains for the retained
proofs. Its comment and this inventory distinguish those proofs from the new
automatic gate. `tsconfig.chaos-foundation.json` keeps `scripts/probes/*.ts`; the
resolved-config contract test verifies that every remaining probe is still covered.

## Workflow and TypeScript verification

On the Linux build server, `bun test tests/chaos/foundation-workflow.test.ts
--timeout 30000` reported **27 pass, 0 fail, 600 assertions**. Both
`bun run typecheck` and the foundation-specific
`tsc --noEmit -p tsconfig.chaos-foundation.json` exited zero with TypeScript
**5.9.3**. The server supplied Bun **1.4.2 (744846f84)**; CI continues to use this
repository's reviewed toolchain setup, and the new mutation jobs themselves run
only Cargo controls. No package manifest or lockfile changed.

The workflow contract was tested with two deliberate, separately restored breaks:
truncating `CK_MUTATE_REV` to 39 hex characters, and removing `ckdev-mutate check`.
Each run reported **26 pass, 1 fail**. Only
`mutation workflow installs a pinned runner and checks every catalogue row`
failed; `mutation workflow shards committed diffs, full master, and nightly broad
replay` and all other tests stayed green. Both breaks had a nonempty workflow
`git diff --stat` and an empty diff after checkout/touch restoration. Their
witnesses are included in the evidence JSON.
