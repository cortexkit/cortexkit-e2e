# Bootstrap v2 campaign ownership amendment

## Authority and lineage

This docs-only successor records the campaign path ownership set actually authorized across the Campaign 1 gates, replacing the predicted enumeration written before those gates ran. It is a successor to design content commit `a00428d697c093e5c8deb61fb4aa2d1dec5e4f74`. It creates neither a runtime nor an authority producer and makes no promotion claim.

The predicted enumeration permitted `SourceBaseline..C` to contain only the seven pre-F0 rows plus a fixed list of slice-owned paths. Measured against `SourceBaseline` `3cd333305918da3cffb5def7e10ea9756b589f72`, the delivered campaign contains 257 paths, of which 77 fall outside that list. Every one of the 77 traces to a decision taken during the campaign and recorded in a gate. The enumeration was never updated as those decisions landed.

## Normative ownership rule

`artifact.campaign-scope.path-ownership` SHALL treat the authorized path set as **derived from gate decisions**, not predicted in advance. A path belongs to the authorized set if and only if it is a pre-F0 row, appears in a slice ownership list, or appears in the amended additions below with its authorizing gate. Any path outside that union is a scope violation regardless of how reasonable it appears, and a new path becomes authorized only by an amendment recorded at the time its gate is granted.

## Unchanged: the seven pre-F0 rows

Exactly the `SourceBaseline..CampaignStart` delta, where `CampaignStart` is `f6b05ea135e3c3c2cecf6fd23c2ea74cf7419ab9`. Verified as exactly seven paths:

- `docs/chaos-aimock-bootstrap-v2-normative/README.md`
- `docs/chaos-aimock-bootstrap-v2-normative/caps-counts.v1.json`
- `docs/chaos-aimock-bootstrap-v2-normative/catalog-registrations.v1.json`
- `docs/chaos-aimock-bootstrap-v2-normative/existing-v1-bindings.v1.json`
- `docs/chaos-aimock-bootstrap-v2-normative/normative-index.v1.json`
- `docs/chaos-aimock-bootstrap-v2-normative/parity-abi.v1.json`
- `docs/chaos-aimock-bootstrap-v2-normative/validation-errors.v1.json`

The README is one of the seven; it is not an eighth entry in that directory.

## Amended additions

### Sixth normative appendix — 1 path

- `docs/chaos-aimock-bootstrap-v2-normative/schema-definitions.v1.json`

Introduced at `46b1dd1`. Authorized because the F1 generator was inferring schema shape from field names and validating against itself; a static Draft-07 AST source was required so generation had an authority external to the generator. F1 generates from it, F2 validates against it, and the F0 gate hash-pins it. Its absence would have made F1 unsatisfiable.

### Frame materializer — 61 paths

- `scripts/materialize-chaos-aimock-bootstrap-v2-frames.ts`
- `fixtures/chaos-wire/bootstrap-v2-frames/**` (60 paths)

Introduced at `681d227`. Authorized as a hard prerequisite for the parser and cap slices after measurement showed the F1 corpus could not prove a parser: of 79 shipped fixtures, 56 carried an empty base64 value and 76 carried an all-zero digest, yielding real positive coverage on 6 of 38 reachable routes. The materializer derives complete frames from the frozen appendices rather than from parser behaviour.

This is distinct from `fixtures/chaos-wire/bootstrap-v2-schema/**`, which exists, holds 79 files, and is already authorized under the F1 ownership list. The two directories serve different purposes and neither replaces the other.

### Normative amendments — 5 paths

- `docs/chaos-aimock-bootstrap-v2-action-kind-amendment.md`
- `docs/chaos-aimock-bootstrap-v2-dispatch-amendment.md`
- `docs/chaos-aimock-bootstrap-v2-f2a-validation-errors-amendment.md`
- `docs/chaos-aimock-bootstrap-v2-graph-quotient-amendment.md`
- `docs/chaos-aimock-bootstrap-v2-schema-definition-amendment.md`

Each records a normative decision taken and gated during the campaign. Each carries its own authority and lineage section naming the gate that authorized it.

### Per-file test process isolation — 4 paths

- `scripts/run-bun-test-files.ts` (`8a70cc2`)
- `scripts/run-chaos-foundation-bun-tests.ts`
- `scripts/run-cross-module-bun-tests.ts`
- `scripts/chaos-foundation-test-inventory.ts` (`ecd2376`)

Authorized after a Bun process running multiple test files was measured to miss a spawned child's exit, so any test that spawns a process hangs there while passing in isolation. Both gates now run one file per process through the shared runner. `tests/chaos/foundation-workflow.test.ts` asserts these runners carry no retry, timeout, or skip surface.

### Cap boundary coverage — 2 paths

- `scripts/generate-chaos-aimock-bootstrap-v2-cap-coverage.ts`
- `fixtures/chaos-wire/bootstrap-v2-cap-boundary-coverage.v1.json`

Introduced at `ab927a0`. The cap slice's coverage manifest and its generator, verified row by row at that slice's gate: 104 rows partitioned exhaustively and disjointly, with boundary values recomputed independently from `caps-counts.v1.json`.

### Rename verification — 1 path

- `scripts/verify-chaos-aimock-bootstrap-v2-opaque-external-bytes-rename.ts`

Introduced at `ff2d7fe`. Carries the substitution-equivalence proof required for the rename to travel as a regeneration rather than as its own gate: it applies the name substitution to the predecessor bytes and requires byte-identity with the regenerated artifact, enumerating every digest and length whose replacement is forced by an upstream file.

### Shared repository configuration — 5 paths

- `.github/workflows/e2e.yml` (`791ca86`)
- `.gitignore` (`8a70cc2`)
- `package.json` (`ecd2376`)
- `tests/chaos/foundation-workflow.test.ts` (`ecd2376`)
- `tests/chaos/aimock-bootstrap-v2-frame-materializer.test.ts` (`681d227`)

The workflow change is F0's own full-history checkout fix, required because a shallow checkout could not read the historical objects the source-pin verification queries. The remaining four accompany the materializer and the runner isolation above.

### This amendment — 1 path

- `docs/chaos-aimock-bootstrap-v2-ownership-amendment.md`

This document authorizes its own path, in the same way the normative index is self-excluding. Without this row the amendment would be the one file it fails to account for.

## Verification

The amended set is exact against the delivered campaign. Measured over `SourceBaseline..C`: 257 paths total; the union of the seven pre-F0 rows, the slice ownership lists, and the additions above leaves **zero** paths unauthorized, and the additions contain **no** row absent from the range. Neither direction is slack: an unaccounted path would fail the first check, and an invented row would fail the second.

## Rationale

The predicted enumeration was written before the materializer, the sixth appendix, the runner consolidation, the amendments, and the cap coverage existed. Each of those was authorized on its own evidence and landed under its own gate; none was silently introduced. What failed was the bookkeeping, and the failure mode matters: a scope rule whose authorized set is a prediction will drift from the moment the first legitimate decision is taken, and the drift is invisible until something recomputes it.

Deriving the set from gate decisions keeps the rule enforceable. An amended list still rejects any path nobody gated, which is the property the rule exists to provide.
