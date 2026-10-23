# Mutation catalogue

`mutations.toml` is the checked-in catalogue, replayed by `ckdev-mutate`.
All **309 controls** now have bounded anchor scopes and pass the 0.12.0 catalogue
check. The migration still includes **3 deliberate equivalents** and leaves
**70 operations** in scripts; group selections preserve sibling-isolation checks.
The current scoped replay samples **35 controls across all 28 catalogue probe
families**: **35 CAUGHT, 0 SURVIVED, 0 WRONG_TEST**. The other **274 scoped controls**
were checked, not replayed in this run. The previous full replay belonged to
0.11.0; it is not evidence that every scoped row was freshly replayed.

## Runner pin and prerequisites

Use **cortexkit-mutate 0.12.0** from commons commit
**`be120e9254c4972191b39b2e6814987918206afc`**. The workflow and catalogue header
carry the same immutable pin. The
[README and schema at that revision](https://github.com/cortexkit/commons/blob/be120e9254c4972191b39b2e6814987918206afc/crates/cortexkit-mutate/README.md)
are the authority for supported fields and outcomes.

```sh
cargo install --locked --git https://github.com/cortexkit/commons \
  --rev be120e9254c4972191b39b2e6814987918206afc cortexkit-mutate
ckdev-mutate --version
ckdev-mutate check
ckdev-mutate run --all --report mutation-reports/all.json
ckdev-mutate run --only sidecar-signing-key-01-restore-receiver-compatible-anchor-signature-domain
ckdev-mutate run --diff origin/master --report mutation-reports/diff.json
ckdev-mutate run --all --shard 1/4 --broad --report mutation-reports/broad.json
```

Run replays on Linux, as the `mutations` workflow does, not on a developer workstation. Each Cargo invocation is
locked. The current rows use `package = "chaos-wire"`, `target = "--lib"`, and
full libtest names resolved from `cargo test --locked -p chaos-wire --lib -- --list`
on Linux (the listing reported **1269 tests, 0 benchmarks**). No converted row
uses additional features, an integration target, a command runner, or ignored tests.
Every row is marked for Linux, so `ckdev-mutate check` on macOS or Windows only validates anchors
and builds nothing.

**Version 0.12.0 has no `selftest` or `baseline` subcommands.** Every `run`
invocation performs a fresh clean baseline before mutating; the expected tests
must be green and must actually execute. No repository-specific compatibility
adapter is added here.

The pinned Git install ran on the Linux build server with network access and
reported `ckdev-mutate 0.12.0`. The server's default runner also reported 0.12.0.
Cargo reported `cargo 1.96.0 (30a34c682 2026-05-25)`. Native proof compilation
and replay ran on Linux, keeping the development Mac free of native test builds.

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
`equivalent_guard` with their original decoding/schema reasons. In 0.12.0, a run-set
selection still requires nonempty `expect_red`, even on an equivalent row, so these
rows name the positive acceptance witness for membership validation. Equivalence
grading overrides the normal red expectation: all selected tests must stay green,
and a newly red test is EQUIVALENT_CAUGHT, not a successful equivalence claim.

**`--broad` does not widen selected rows in 0.12.0.** Expected-only and filter/list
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
mutation-proof rows. **309 controls were converted and replayed during the 0.11.0 migration;
70 operations remain in scripts.** Converted includes the **3 equivalent controls**; those are not added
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
files embedded by the authority's branch-witness, runtime-observation, and
volume-head test shards under `native/chaos-wire/src/aimock_v3_authority/tests/`.
Their `include_str!` references remain live source dependencies; deleting the
scripts would require a corresponding Rust edit.
The sidecar-signing-key script was already absent at base commit `197fb4b`; its
five controls remain included in the catalogue and accounting.

### Authority source ownership and diff selection

The authority implementation is split into subject files under
`native/chaos-wire/src/aimock_v3_authority/`. The root file remains the private
facade and common data owner. Its `model.rs` is textually included so capability
fields do not gain visibility merely to cross a file boundary. The seven sealed
verification modules retain their original identities and private fields.

Subject test shards are textually included into the existing
`aimock_v3_authority::tests` module. Catalogue `file`, multi-edit paths, and scope
anchors name the actual moved definition; `test_file` names the shard declaring
the witness. Test namespaces and the named tests required to fail for each
mutation (`expect_red`) remain unchanged.
The pinned runner selects a row when either an edit path or `test_file` changes;
scope delimiters constrain mutation application, not diff selection. Shared
model/support changes can therefore still select several subjects deliberately.

`bun scripts/verify-authority-split.ts --self-test` compares the split with
`f2fea4a` by default, checks the named visibility budget, and compiles sibling
literal probes against all seven real sealed definitions. In temporary source
copies, it changes a lifecycle byte limit, widens a vector field, and removes that
field's seal, requiring the corresponding checks to reject each change.
The separately retained source-audit and reachability probes exercise moved
declarations rather than treating the small facade as the entire implementation.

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

The 0.11.0 migration replayed all re-derived catalogue rows. The source differs from the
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

The [current replay summary](../scripts/probes/mutation-catalogue-evidence.json)
replaces the old full-migration JSON. It records the pinned runner, selected IDs,
family witnesses, row outcomes, clean-baseline timings and the wrong-function
negative control. Shards 2–4 also retain reported red names and green counts;
shard 1 retains its row-labeled console outcomes, not its per-test JSON details.
Reports were produced in each remote job's temporary directory, and the summaries
were copied into this checked-in record rather than left under `target/`.

### Anchor scope contract (0.12.0)

Every row has both `after` and `before`. `after` must occur exactly once in the
edited file; the region starts immediately **after** that text. `before` ends it
at the **first** subsequent match, and each `old` must occur exactly once inside
that region. All edits of a multi-edit row share the same region and file.

Function scopes name the guard's helper or method, not a neighboring verifier.
Most end at the same-indentation closing brace (`"\n}"`, `"\n    }"`, or
`"\n        }"`), which also bounds the last method of an impl. The Linux accept-loop
spawner ends at the next `"\nfn "` so its old anchor's trailing newline remains
inside the region. Overloaded platform methods include their cfg or signature
context. A leading newline distinguishes real declarations from source-audit
string literals that quote the same function or enum name.

Constants are bounded to their declaration value through the end of that line.
The unclassified-family rows are bounded to the body of
`BootstrapEpochSemanticVectorFamily`. These are declaration mutations, not
function guards, so assigning them a verifier scope would hide their real target.
No TypeScript file is an edit target in the current catalogue.

Nine anchors had unchanged declaration/header context removed from `old` and
`new`, so their scopes can start after that context. Applying either the original
or shortened edit produces identical source bytes after removing only the
`NON-VACUITY BREAK` comment marker:

- `active-campaign-marker-02`, `-03` and `-07`: constant values and the open flags,
  leaving the declaration or function header outside `old`.
- `bootstrap-v2-transport-01`, `-03` and `-12`: constant values only.
- `runtime-observation-05` and `volume-head-semantic-06`: enum members only,
  retaining the enum declaration and closing brace.
- `sidecar-authority-wiring-01`: the entry function's body only, retaining its
  signature and closing brace.

All nine were replayed below. No current anchor needed relocation to a different
production guard. Expected failures (`expect_red`), test selection (`select`),
sibling-isolation settings (`only`) and equivalence declarations are unchanged.
In particular, recipe row 06 is scoped to `assert_provisioner_signature_metadata`,
not the issuer-role verifier that caused the earlier drift.

### Whole-catalogue check and negative control

`ckdev-mutate check` passed on Linux with `ckdev-mutate 0.12.0`: **309/309 rows
scoped**, with anchors and full test names verified. A separate structural check
also confirmed each row's edits fit wholly inside its declared region.

For the negative control, the live catalogue was staged first and its unstaged
stat was empty. The deliberate edit was labeled `NON-VACUITY BREAK`: recipe row
06's `old` was replaced with the issuer-role guard from a different function,
while its scope still named the intended recipe helper. This models anchor drift
that remains globally unique but must fail the scoped check. The changed catalogue
had a nonempty stat:
`mutations.toml | 3 ++-` (**2 insertions, 1 deletion**). A temporary scratch copy
was given to `ckdev-mutate check`; no Rust source was edited. It exited **2** and
refused exactly this row:

```text
long-lived-enrollment-recipe-06-delete-provisioner-role-guard:
ANCHOR_SCOPE_OLD_MISSING native/chaos-wire/src/aimock_v3_authority.rs:
old anchor matched 0 occurrences inside scope
```

The substituted `HostPromotionProvisioner` issuer-role anchor occurs once in
`verify_sidecar_signing_key_issuer`, outside
`assert_provisioner_signature_metadata`. This demonstrates the failure that a
whole-file uniqueness check would miss. `git checkout -- mutations.toml && touch
mutations.toml` restored the staged live catalogue, and the unstaged stat was empty.
The final whole-catalogue check passed again after restoration.

### Scoped replay selection and outcomes

Replays ran sequentially on **ck-motor, Linux, 8 vCPUs** with the pinned 0.12.0
runner. A probe family is the ID prefix before its operation number, such as
`acceptance-artifacts` or `sidecar-signing-key`. The selected set is the first
sorted ID from each family, all nine
shortened anchors, and the known recipe-role drift regression. A scratch catalogue
preserved those rows verbatim, including their scopes and test expectations.
Four runner shards split this selection; each command was capped at **1650 seconds**
with SIGINT and a 30-second forced-cleanup allowance, below the 30-minute job limit.
All shards completed normally with exit zero. None reported a clean-baseline error.

```sh
# Keep the selected_ids from scripts/probes/mutation-catalogue-evidence.json
# as unchanged catalogue blocks, including their guard scopes and expectations.
python3 - <<'PY'
import json, os, tomllib
from pathlib import Path
text = Path("mutations.toml").read_text()
rows = tomllib.loads(text)["control"]
ids = set(json.loads(Path("scripts/probes/mutation-catalogue-evidence.json").read_text())["selected_ids"])
blocks = text.split("[[control]]")
selected = blocks[0] + "".join("[[control]]" + block for block, row in zip(blocks[1:], rows) if row["id"] in ids)
Path(os.environ["TMPDIR"], "scope-replay.toml").write_text(selected)
PY
ckdev-mutate --catalogue "$TMPDIR/scope-replay.toml" check
# Run N = 1, 2, 3, 4 sequentially, in separate build-server commands:
timeout --signal=INT --kill-after=30s 1650s ckdev-mutate \
  --catalogue "$TMPDIR/scope-replay.toml" run --all --shard N/4 \
  --report "$TMPDIR/scope-replay-N.json"
```

| Shard | Rows | CAUGHT | SURVIVED | WRONG_TEST | Baseline build / test (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1/4 | 9 | 9 | 0 | 0 | 2117 / 246323 |
| 2/4 | 9 | 9 | 0 | 0 | 8346 / 78222 |
| 3/4 | 9 | 9 | 0 | 0 | 12692 / 55910 |
| 4/4 | 8 | 8 | 0 | 0 | 7185 / 97576 |
| **Total** | **35** | **35** | **0** | **0** | |

The table below accounts for every replayed ID. All other catalogue IDs were
scoped and checked but **not replayed** in this run. No EQUIVALENT row was selected;
the three equivalence declarations remain unchanged, not freshly re-proven here.

| Row ID | Shard | Outcome |
| --- | --- | --- |
| `acceptance-artifacts-01-delete-wrapper-field-set-arm` | 1/4 | CAUGHT |
| `active-campaign-marker-02-substitute-the-fixed-active-campaign-path` | 2/4 | CAUGHT |
| `active-campaign-marker-03-weaken-the-active-campaign-cap-to-2-mib` | 3/4 | CAUGHT |
| `active-campaign-marker-07-delete-active-campaign-o-nofollow-open-flag` | 4/4 | CAUGHT |
| `bootstrap-epoch-01-constant-accept-verdict` | 1/4 | CAUGHT |
| `bootstrap-v2-transport-01-raise-v2-aggregate-connection-cap` | 2/4 | CAUGHT |
| `bootstrap-v2-transport-03-restore-stale-maximum-inbound-frame-count` | 3/4 | CAUGHT |
| `bootstrap-v2-transport-12-raise-unchanged-v1-connection-cap` | 4/4 | CAUGHT |
| `branch-witness-01-delete-branch-digest-rejection` | 1/4 | CAUGHT |
| `bun-listener-03-w2-defer-the-factory-to-the-first-runner-event` | 2/4 | CAUGHT |
| `bun-operation-server-01-post-readiness-freshness-admission` | 3/4 | CAUGHT |
| `host-promotion-authority-01-delete-mandatory-runner-signature-guard` | 4/4 | CAUGHT |
| `host-promotion-ledger-01-delete-kind-selected-ledger-guard` | 1/4 | CAUGHT |
| `host-promotion-ledger-acquisition-01-reorder-fixed-runner-and-machine-acquisition-slots` | 2/4 | CAUGHT |
| `lifecycle-admission-01-reclaim-transport-before-complete` | 3/4 | CAUGHT |
| `long-lived-enrollment-recipe-01-delete-exact-recipe-schema-version-guard` | 4/4 | CAUGHT |
| `long-lived-enrollment-recipe-06-delete-provisioner-role-guard` | 1/4 | CAUGHT |
| `pre-marker-authority-01-delete-exact-epoch-frame-binding-guard` | 2/4 | CAUGHT |
| `provisioning-anchor-02-delete-fixed-path-guard` | 3/4 | CAUGHT |
| `receiver-lock-bootstrap-01-acquire-a-second-receiver-guard-before-bootstrap` | 4/4 | CAUGHT |
| `runner-carrier-resolver-01-delete-missing-witness-rejection` | 1/4 | CAUGHT |
| `runner-lifecycle-arrival-01-delete-single-signer-arrival-verification` | 2/4 | CAUGHT |
| `runner-session-ledger-01-delete-physical-eof-guard` | 3/4 | CAUGHT |
| `runtime-observation-01-delete-runtime-digest-rejection` | 4/4 | CAUGHT |
| `runtime-observation-05-unclassified-semantic-family` | 1/4 | CAUGHT |
| `sidecar-authority-wiring-01-constant-accept-production-sidecar-entry` | 2/4 | CAUGHT |
| `sidecar-bootstrap-exchange-01-combine-the-two-entropy-operations` | 3/4 | CAUGHT |
| `sidecar-local-observation-01-delete-the-two-fstat-stable-identity-comparison` | 4/4 | CAUGHT |
| `sidecar-runner-channel-01-continue-after-the-refusal-post-append-carrier` | 1/4 | CAUGHT |
| `sidecar-session-anchor-01-downgrade-established-connection-to-genesis` | 2/4 | CAUGHT |
| `sidecar-signing-key-01-restore-receiver-compatible-anchor-signature-domain` | 3/4 | CAUGHT |
| `store-replay-head-mint-01-remove-production-replay-head-mint-after-enrollment` | 4/4 | CAUGHT |
| `trust-roster-crypto-01-delete-high-s-guard` | 1/4 | CAUGHT |
| `volume-head-semantic-01-delete-campaign-invariant-rejection` | 2/4 | CAUGHT |
| `volume-head-semantic-06-unclassified-semantic-vector-family` | 3/4 | CAUGHT |

CAUGHT means the declared failures occurred; rows with `only = false` can also
report collateral. This run reported collateral for the inbound-frame-count,
receiver-lock, entropy-operation and established-session/genesis controls. Those
expectations were not relaxed. These are selected-group proofs, not package-wide
breadth audits. There were **no SURVIVED or WRONG_TEST findings** to disposition.

### CI budget

The workflow still checks every push and uses **26 independent
ubuntu-24.04 checkouts**. PRs compare with their base SHA;
non-master pushes use `github.event.before`; master and manual dispatch replay all
rows. Missing/all-zero bases fall back to `--all`; nightly passes `--all --broad`.
Reports are uploaded even after a failing replay, outside `target/`.

The previous conservative **3.3 minutes per row on 2 vCPUs** budgets at most
**12 rows per shard**, or **39.6 minutes**, before baseline, cold compilation and
runner installation. This warm 8-vCPU sample is not a CI measurement and
does not justify shrinking that budget. CI retains its 120-minute hard cap.

## Workflow and TypeScript verification

`bun test tests/chaos/foundation-workflow.test.ts --timeout 30000` passed on Linux
with Bun **1.4.2 (744846f84)**: **28 tests, 0 failures, 631 assertions**.
`bun run typecheck` (`tsc --noEmit`) exited zero with TypeScript **5.9.3**.
Only the exact runner-pin assertion changed in the shared foundation test file.
No package manifest, lockfile, Rust source or other TypeScript source changed.
