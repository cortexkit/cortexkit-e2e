# Mutation catalogue

`mutations.toml` is the checked-in catalogue, replayed by `ckdev-mutate`.
This is a **verified partial migration**: **309 controls** are catalogued and
replayed, including **3 deliberate equivalents**; **70 operations** remain in
scripts. Group selections now preserve the original sibling-isolation checks.
The latest outcomes are **306 CAUGHT, 3 EQUIVALENT, 0 SURVIVED, 0 WRONG_TEST**.
The earlier provisioner-role survivor came from a drifted anchor in a different
verifier, not a genuine finding; the corrected recipe-role mutation is caught.

## Runner pin and prerequisites

Use **cortexkit-mutate 0.11.0** from commons commit
**`03f310ecc5ebe95592dd7a8d41a1cefc92b11d74`**. The workflow and catalogue header
carry the same immutable pin. The
[README and schema at that revision](https://github.com/cortexkit/commons/blob/03f310ecc5ebe95592dd7a8d41a1cefc92b11d74/crates/cortexkit-mutate/README.md)
are the authority for supported fields and outcomes.

```sh
cargo install --locked --git https://github.com/cortexkit/commons \
  --rev 03f310ecc5ebe95592dd7a8d41a1cefc92b11d74 cortexkit-mutate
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

**Version 0.11.0 has no `selftest` or `baseline` subcommands.** Every `run`
invocation performs a fresh clean baseline before mutating; the expected tests
must be green and must actually execute. No repository-specific compatibility
adapter is added here.

Installing from the pinned Git revision provided the local 0.11.0 runner. For the offline Linux build server,
the pinned commons archive was fetched locally from GitHub and `cargo install
--offline --locked --path <extracted-source>/crates/cortexkit-mutate` installed the
runner within each remote job. The job explicitly selected that installed binary
rather than the server's older default. It reported `ckdev-mutate 0.11.0`; Cargo
reported `cargo 1.96.0 (30a34c682 2026-05-25)`. No chaos-wire build ran locally.

## Selection and proof strength

`select = { filter = "<original Cargo filter>" }` runs every runnable library test
whose full libtest name contains that literal substring. Prefix groups pick up
new siblings automatically. Rows whose probes required an exact red set use
`only = true`: any other newly failing test in the selected group is WRONG_TEST.
Rows whose original assertion merely included a named failure use `only = false`;
they do not claim sole failure or universal sibling isolation.

The lifecycle-admission probe ran both `runner_event_` and
`receiver_key_publication` groups. Its rows use `select = { tests = [...] }` for
their union. Two store-replay-head rows also use an explicit list: the renamed
round-trip test no longer contains the original `store_replay_head` filter, so the
list retains that witness alongside the original prefix group. `check` verifies
all full names, membership of every expected test, and at least one runnable
sibling outside the expected set.

Original single-test operations retain `select = "expected"` and `only = false`.
No sibling isolation is claimed for those rows. Multi-edit operations remain one
control with ordered `edits`; anchors are exact-once and every replacement carries
`NON-VACUITY BREAK`. No root-only ignored test is added to the catalogue.

Constant verdict probes originally asserted **any named red plus a green
survivor**, rather than declaring an exact failure. Their rows use named red
witnesses and `only = false`. Five initially guessed witnesses stayed green;
replay supplied the actual red sets, and the corrected declarations were replayed
again. The observed green lists preserve evidence of the original survivor clause;
the runner does not separately enforce a minimum green count for these rows.
No original named failure or `only = true` contract was relaxed.

The three dominated acceptance-artifact deletions declare `equivalent` and
`equivalent_guard` with their original decoding/schema reasons. In 0.11.0, a run-set
selection still requires nonempty `expect_red`, even on an equivalent row, so these
rows name the positive acceptance witness for membership validation. Equivalence
grading overrides the normal red expectation: all selected tests must stay green,
and a newly red test is EQUIVALENT_CAUGHT, not a successful equivalence claim.

**`--broad` does not widen selected rows in 0.11.0.** Expected-only and filter/list
rows report `breadth_observed = false`. These proofs observe their declared groups,
not package-wide or cross-target collateral; the nightly flag must not be described
as adding breadth to this catalogue.

## Historical full-target baseline investigation (0.10.0)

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
work around the timeout. That historical pass retained single-test scopes; the
current migration uses declared run sets rather than a full-target baseline.

## Per-probe accounting

The inventory at base commit
`8586b4290154848d12d7b9c07534e77d61cc9704` contains **29 probe scripts**, **374 mutation
array entries**, and **5 additional operations outside those arrays**: **379 total**.
Instrument-only pattern misses and intentional compile failures are not additional
mutation-proof rows. **309 controls are converted and replayed; 70 operations remain
in scripts.** Converted includes the **3 equivalent controls**; those are not added
again when reconciling converted + retained. All controls invoke Cargo tests;
none uses the runner mode for arbitrary external commands.

Every name below denotes `scripts/probes/verify-<name>-mutations.ts`. “Retained” is
an operation count, not a script count. Converted + retained equals array + extra
for each probe. Equivalence counts are subsets of those columns. Original scripts
may still exist when their converted rows are embedded by Rust or their other
operations remain outside the unprivileged catalogue. The listener labels W1
("bind at driver entry") and the first W2 ("invoke the factory before the
transition") identify its two stale entry-point insertion controls.

| Probe | Array | Extra | Converted | Equivalent converted / retained | Retained | Reason |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| acceptance-artifacts | 31 | 0 | 31 | 3 / 0 | 0 | Filter group and all three dominated checks converted; script deleted. |
| active-campaign-marker | 23 | 0 | 22 | 0 / 0 | 1 | Group converted; original zero-input-reader signature mutation does not compile. |
| bootstrap-epoch | 2 | 0 | 2 | 0 / 0 | 0 | Current verdict anchor re-derived; both named-test rows caught; script deleted. |
| bootstrap-v2-transport | 12 | 0 | 12 | 0 / 0 | 0 | Original filter and inclusion-style failure checks preserved; script deleted. |
| branch-witness | 6 | 1 | 7 | 0 / 0 | 0 | Matrix and emitter converted; script retained for Rust include_str!. |
| bun-listener | 69 | 0 | 6 | 0 / 0 | 63 | Six Rust-only controls retained; remaining root/compiled-Bun and socket-birth harness operations stay in script, including unresolved original W1/first W2 anchors. |
| bun-operation-server | 14 | 0 | 12 | 0 / 0 | 2 | Two bind-guard operations require root and stay outside unprivileged catalogue. |
| host-promotion-authority | 17 | 0 | 17 | 0 / 0 | 0 | Role-specific anchors qualified; filter group converted; script deleted. |
| host-promotion-ledger-acquisition | 6 | 0 | 6 | 0 / 0 | 0 | Filtered sole-failure matrix converted; script deleted. |
| host-promotion-ledger | 35 | 0 | 35 | 0 / 0 | 0 | Filtered sole-failure matrix converted; script deleted. |
| lifecycle-admission | 7 | 0 | 7 | 0 / 0 | 0 | Union of both original groups selected by exact full names; script deleted. |
| long-lived-enrollment-recipe | 13 | 0 | 13 | 0 / 0 | 0 | Original exact red sets preserved; all recipe anchor sites audited; re-anchored provisioner-role clause caught; script deleted after replay. |
| pre-marker-authority | 27 | 0 | 27 | 0 / 0 | 0 | Filter and ordered multi-edit controls preserved; script deleted. |
| provisioning-anchor | 32 | 0 | 31 | 0 / 0 | 1 | Current helpers/test identity re-derived; original zero-input-reader signature mutation does not compile. |
| receiver-lock-bootstrap | 3 | 0 | 3 | 0 / 0 | 0 | Original receiver-lock filter preserved; acquisition anchor re-derived; script deleted. |
| runner-carrier-resolver | 7 | 0 | 7 | 0 / 0 | 0 | Runner-specific anchors qualified; group converted; script deleted. |
| runner-lifecycle-arrival | 11 | 0 | 11 | 0 / 0 | 0 | Original red sets and sibling group preserved; current phase guards re-derived; script deleted. |
| runner-session-ledger | 11 | 0 | 11 | 0 / 0 | 0 | Filtered isolation matrix converted; script deleted. |
| runtime-observation | 4 | 2 | 6 | 0 / 0 | 0 | All matrix/partition/emitter controls converted; script retained for Rust include_str!. |
| sidecar-authority-wiring | 2 | 0 | 2 | 0 / 0 | 0 | Exchange-specific mapping qualified; both named-test rows converted; script deleted. |
| sidecar-bootstrap-exchange | 4 | 0 | 4 | 0 / 0 | 0 | Original bootstrap-exchange filter preserved; script deleted. |
| sidecar-local-observation | 4 | 0 | 4 | 0 / 0 | 0 | Original Linux observation group preserved without Docker wrapper; script deleted. |
| sidecar-probe | 3 | 0 | 0 | 0 / 0 | 3 | Original complete-library target is not a filter group; retained outside this migration. |
| sidecar-runner-channel | 3 | 0 | 3 | 0 / 0 | 0 | Original runner-channel filter preserved; script deleted. |
| sidecar-session-anchor | 5 | 0 | 5 | 0 / 0 | 0 | Original session-anchor filter preserved; script deleted. |
| sidecar-signing-key | 5 | 0 | 5 | 0 / 0 | 0 | All named-test rows already converted; deletion was in previous pass. |
| store-replay-head-mint | 7 | 0 | 7 | 0 / 0 | 0 | Both lock cuts and renamed round-trip witness re-derived; explicit union where prefix no longer matches; script deleted. |
| trust-roster-crypto | 6 | 0 | 6 | 0 / 0 | 0 | Original trust_roster_ filter and isolation claims preserved; script deleted. |
| volume-head-semantic | 5 | 2 | 7 | 0 / 0 | 0 | Current enum partition and matrix converted; script retained for Rust include_str!. |
| **Total** | **374** | **5** | **309** | **3 / 0** | **70** | |

All newly fully converted, fully replayed scripts were deleted except the three
files embedded by `aimock_v3_authority.rs`: branch-witness, runtime-observation, and
volume-head-semantic. Their `include_str!` references are at lines 57649, 56493,
and 54938 respectively; deleting the files would require an out-of-scope Rust edit.
The sidecar-signing-key script was already absent at base commit `197fb4b`; its
five controls remain included in the catalogue and accounting.

The other remaining scripts contain the 70 retained operations:

- Bun listener: 63 operations requiring the privileged/compiled listener harness
  or repair of the original W1/first W2 anchors; the earlier six Rust-only controls
  remain catalogued. Bind-guard and secure/probe socket-birth tests remain in CI's
  root harness, not `ignored = true` catalogue rows.
- Bun operation server: the two bind-hardening and sidecar-ID operations require root.
- Sidecar probe: three operations originally ran the entire library target, not a
  Cargo filter group. Their full-target baseline is outside this migration.
- Active-campaign marker and provisioning anchor: one signature-only mutation each
  now fails to compile because current callers supply no promotion argument. The
  initial trial recorded DID_NOT_COMPILE, not a named catch; the expectations in
  those retained scripts were not altered.

### Re-derived anchors and test identities

All re-derived catalogue rows were replayed. The current source differs from the
old probe literals in these places:

- The retained Bun-listener W1/first-W2 insertion expected `let result = (|| {`
  immediately before `let mut expected_sequence = 1_u64;`. Linux shutdown setup
  now intervenes at driver entry, so that exact anchor is absent. The current
  acceptor-factory call is after the readiness transition releases the adapter
  guard. Those original process-harness rows remain reported in their script,
  not silently dropped or migrated into the unprivileged catalogue.
- Bootstrap mint verdict: the authority-row denominator is now 28, not 25.
- Host-promotion Runner and HostWitness provenance: shared guard text is qualified
  by each role-specific signature verifier, not a guessed occurrence index.
- Provisioning anchor: repeated descriptor, metadata, canonical-byte and SPKI
  comparisons are qualified by their provisioning helpers. The regular-file guard
  uses `REGULAR_FILE_TYPE`; the second-key test now names an Ed25519 encoding. The
  canonical-SPKI check moved to `validate_trusted_bootstrap_key_material`; the old
  `.strip_prefix` literal hit a different validator and did not compile. The
  re-derived deletion of the local-anchor validation call caught the unchanged
  noncanonical-SPKI test with its other provisioning siblings green.
- Receiver-lock acquisition: connection-history construction now separates lock
  acquisition from opening the session-anchor store; the second-acquisition control
  is anchored before that history branch.
- Runner carrier: duplicate, receipt and head checks are qualified by
  `resolve_runner_carrier`, not the similar admission-record resolver.
- Lifecycle arrival: phase cells are read with `.get()`, and freshness also admits
  `AuthorityReady`. The mutation still deletes the current phase guard.
- Sidecar wiring: the exchange rejection mapping is qualified by
  `verify_sidecar_bootstrap_authority`, not the earlier challenge-emission mapping.
- Store replay: both receiver-lock mint cuts remain one ordered two-edit control.
  The old round-trip name was replaced by
  `runner_lifecycle_round_trip_walks_empty_to_fresh_and_accepts_a_second_freshness_head`,
  which asserts replay attestation and `replayCompleted`; the selected explicit
  list also retains the original replay-head group.
- Volume-head partition: the enum now includes `RuntimeObservation`; the extra
  unclassified-family operation is preserved against the current complete enum.

No missing operation was silently discarded, and no Rust source or test was changed.

## Replay evidence and CI budget

[`scripts/probes/mutation-catalogue-evidence.json`](../scripts/probes/mutation-catalogue-evidence.json)
replaces the previous run record. It contains each run's reported outcomes, named
red and green tests, failure excerpts, application/restoration stats, and a latest
result for every current catalogue ID. Replays ran sequentially on **ck-motor,
Linux, 8 vCPUs** with the pinned runner. No tests failed in the clean, unmutated
baselines (**0 baseline-red tests**).

CAUGHT means the declared failing tests failed after mutation. EQUIVALENT means
a deliberate equivalent left the selected tests passing. SURVIVED means the
expected failures did not occur. WRONG_TEST means a different failure set was
observed, and DID_NOT_COMPILE means the mutated source could not build; neither
is a successful named-test proof.

| Run | Rows | CAUGHT | EQUIVALENT | SURVIVED | WRONG_TEST | DID_NOT_COMPILE |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Per-row witness minimum | 52 | 49 | 3 | 0 | 0 | 0 |
| Full shard 1/4 | 78 | 74 | 2 | 0 | 1 | 1 |
| Full shard 2/4 | 77 | 76 | 0 | 0 | 1 | 0 |
| Full shard 3/8 | 39 | 36 | 1 | 1 | 1 | 0 |
| Corrected unnamed verdicts | 2 | 2 | 0 | 0 | 0 | 0 |
| Full shard 7/8 | 38 | 38 | 0 | 0 | 0 | 0 |
| Full shard 4/8 | 39 | 37 | 0 | 0 | 2 | 0 |
| Corrected/re-derived controls | 4 | 4 | 0 | 0 | 0 | 0 |
| Full shard 8/8 | 38 | 38 | 0 | 0 | 0 | 0 |
| Re-anchored enrollment-recipe family | 13 | 13 | 0 | 0 | 0 | 0 |
| Corrected role row, separate witness | 1 | 1 | 0 | 0 | 0 | 0 |
| **Latest result per current ID** | **309** | **306** | **3** | **0** | **0** | **0** |

The six full-shard runs partition the catalogue without overlap; the witness and
correction runs deliberately repeat selected rows. Shards 3/4 and 4/4 were split
into their two eighth-shards to stay below the server's 30-minute command deadline.
The interrupted first attempt at shard 2 reached that deadline; its output was
lost and is not counted. The complete rerun above supplies shard 2's evidence.

**The earlier row-06 SURVIVED result was anchor drift, not a genuine finding.**
`long-lived-enrollment-recipe-06-delete-provisioner-role-guard` had a unique anchor,
but it matched `verify_sidecar_signing_key_issuer` at line 2671 rather than the
recipe verifier its test exercises. The recipe signature-role guard is the second
clause of the combined condition in `assert_provisioner_signature_metadata` at
lines 1965–1966. The corrected mutation deletes only that `|| signature.get("role")`
clause and preserves `provisioner_key.role != "HostPromotionProvisioner"`.

The corrected contextual anchor occurs exactly once. Linux replay reported
**CAUGHT**: the unchanged
`aimock_v3_authority::tests::enrollment_recipe_falsification_rejects_wrong_provisioner_role`
failed while **49 siblings passed**. The observed rejection changed from the
expected `ProvisionerRoleMismatch` to `RecipeSchemaViolation`. A separate per-row
replay captured a nonempty stat (**1 insertion, 2 deletions**) and an empty restored
stat. The complete recipe family then has **13 CAUGHT** controls, with all original
named expectations and `only` settings retained. No Rust source or test was edited.
The earlier SURVIVED remains only as a historical failed conversion attempt in the
raw run evidence; it is not the current outcome or an equivalence disposition.

### Enrollment-recipe anchor-site audit

Every current `old` string occurs once **inside the intended function**, not merely
once somewhere in the file. The source is
`native/chaos-wire/src/aimock_v3_authority.rs`; rows 12 and 13 deliberately share
one verdict-helper anchor. All 13 rows were replayed together after this audit.

| Row | Function and anchor line | Named guard or verdict | Matches intended site |
| --- | --- | --- | --- |
| 01 | `assert_recipe_top_level_shape`:1827 | schema-version equality | Yes; 1 match |
| 02 | `assert_recipe_top_level_shape`:1833 | tag equality | Yes; 1 match |
| 03 | `assert_recipe_top_level_shape`:1839 | kind equality | Yes; 1 match |
| 04 | `recipe_from_enrollment_carrier`:1763 | `signedRecipe` alias rejection | Yes; 1 match |
| 05 | `assert_recipe_top_level_shape`:1877 | actual/expected field closure | Yes; 1 match |
| 06 | `assert_provisioner_signature_metadata`:1965–1966 | signature role only, keeping key role | Yes; 1 match after correction |
| 07 | `assert_recipe_anchor_joins`:1930 | provisioning-anchor generation equality | Yes; 1 match |
| 08 | `verify_subject_recipe`:2364 | all-zero challenge rejection | Yes; 1 match |
| 09 | `verify_long_lived_enrollment_recipes`:2462 | Runner/HostWitness challenge reuse | Yes; 1 match |
| 10 | `assert_subject_recipe_digest`:2258 | legacy ordering or old domain | Yes; 1 match |
| 11 | `assert_subject_recipe_digest`:2274 | digest excluding exact signature bytes | Yes; 1 match |
| 12 | `long_lived_enrollment_recipe_verdict`:43088 | constant acceptance of recipe verification | Yes; 1 match |
| 13 | `long_lived_enrollment_recipe_verdict`:43088 | constant rejection of recipe verification | Yes; 1 match |

To check that the audit detects the known mistake, it was also given the former
row-06 anchor. The location check rejected that anchor: it is unique at line 2671,
but outside the intended recipe helper. `ckdev-mutate check` proves uniqueness and
test selection; it does not prove semantic anchor identity.

The raw shard runs above reported five WRONG_TEST results for constant-verdict
operations whose original scripts did not name required failing tests. These were
conversion errors, not failures of original sole-failure contracts:

- `host-promotion-authority-17-constant-reject-verdict`
- `long-lived-enrollment-recipe-13-constant-reject-verdict`
- `provisioning-anchor-31-constant-accept-verdict`
- `active-campaign-marker-22-constant-accept-marker-verdict`
- `pre-marker-authority-26-constant-accept-verdict`

The initial conversion guessed which named tests would fail; those stayed green
while other selected tests failed. The current declarations instead name the tests
actually observed failing in the mutant runs, retaining `only = false` and
documenting the original any-red assertion. The two
correction runs caught all five. The canonical-SPKI DID_NOT_COMPILE was the stale
anchor described above; its re-derived row is also CAUGHT. These original trial
outcomes remain in the JSON rather than being overwritten or counted as catches.

The 52-control per-row witness selection ran at least one row from every newly
converted probe, all three deliberate-equivalence controls and all then-re-derived rows, with a nonempty `git diff --stat` during each
mutation and an empty stat after each per-row restoration. The later canonical-SPKI
re-derivation has the same per-row witnesses. Full shards captured mutant stats
and an empty restored stat at shard completion; the runner additionally verifies
saved source bytes after each row. Targets were staged locally before replay, and
local `git checkout -- <targets> && touch <targets>` completed restoration. No Rust
source has a committed diff. `ckdev-mutate check` passed on the whole catalogue on
Linux and again locally.

`.github/workflows/mutations.yml` checks every push and uses **26 independent
sengi-standard-4-ubuntu-2404 checkouts**. PRs compare with the PR base SHA;
non-master pushes use `github.event.before`; master and manual dispatch replay all
rows. Missing/all-zero bases fall back to `--all`; nightly passes `--all --broad`.
Reports are uploaded even after a failing replay, outside `target/`.

At the previous conservative **3.3 minutes per row on 2 vCPUs**, at most **12 rows
per shard** budget **39.6 minutes**, before baseline, cold compilation and runner
install overhead. The warm 8-vCPU replay is not a Sengi CI measurement; do not use
it to shrink that budget. Jobs retain the 120-minute hard cap, and group/baseline
costs should be monitored in CI. The dispatch-only mutation-probe workflow now
explains only the root/Bun, complete-library, noncompiling and Rust-embedded cases
that remain. The foundation tsconfig still covers every remaining probe.

## Workflow and TypeScript verification

After the final script deletions, `bun test tests/chaos/foundation-workflow.test.ts
--timeout 30000` reported **27 pass, 0 fail, 610 assertions** with Bun
**1.4.2 (744846f84)**. `bun run typecheck` (`tsc --noEmit`) exited zero with
TypeScript **5.9.3**. These light gates ran locally with reviewer approval while
remote workspace recovery was being resolved; no native build ran on the Mac.
No package manifest or lockfile changed. Only the mutations-workflow assertions
were edited in the shared foundation test file.

To prove the workflow contract tests detect broken configuration, two deliberate
workflow mutations were separately staged, applied, observed and restored:
shortening `CK_MUTATE_REV` to 39 hex characters, and collapsing the shard inventory
to four entries while leaving the denominator at 26. Each run reported
**26 pass, 1 fail**. The pin break failed only
`mutation workflow installs a pinned runner and checks every catalogue row`;
the shard break failed only
`mutation workflow shards committed diffs, full master, and nightly broad replay`.
Each had a nonempty workflow `git diff --stat` during the break and an empty diff
after `git checkout -- .github/workflows/mutations.yml && touch .github/workflows/mutations.yml`.
All other tests remained green, and the final restored suite passed again.
