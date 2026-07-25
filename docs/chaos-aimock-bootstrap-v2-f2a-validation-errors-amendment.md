# Bootstrap-v2 stage F2a — validation-errors normative amendment

## Status and scope

This is a docs-only normative amendment to two of the six machine-readable appendices
under `docs/chaos-aimock-bootstrap-v2-normative/`: `validation-errors.v1.json` and
`parity-abi.v1.json`. It corrects two defects in the stage F2a parity surface
(`canonicalizeBootstrapV2ForParity` / `canonicalize_bootstrap_v2_for_parity`). It is
not a normative source cited by any semantic validator, it is not a member of the
appendix hash inventory, and it adds no registration, schema, cap row, parser stage,
dispatch route, or semantic validator. It grants no authority and makes no claim of
ABI completeness. The error table grows from 57 rows to 58; every downstream count
and hash that derives from the two amended appendices moves with it and is
regenerated, not hand-edited.

The two amendments are deliberately separate in meaning. The first fixes an
enumeration gap on an existing input-defect code. The second adds one new code whose
meaning is an absence in the implementation, not a defect in the input.

## Amendment 1 — `ArtifactRawFrameLimitExceeded` applies to `canonicalize`

### Change

In `validation-errors.v1.json`, the `ArtifactRawFrameLimitExceeded` row gains
`"canonicalize"` in `applicableOperations`, alongside the existing `"parse"`
(the array becomes `["canonicalize", "parse"]`, matching the operation vocabulary
order used by the other canonicalize-and-parse rows such as `JsonInvalidUtf8`).
Nothing else about that row changes: same `stage` `ArtifactRawFrameSafety`, same
`stageOrdinal` 0, same `propertyOrdinal`/`logicalPathOrdinal`/`encodedInnerOrdinal`
0, same `validationOrdinal` 1, same `path` `/frameBytes`, same
`allowsObserved: true` and `allowsLimit: true`. The error count is unchanged by this
amendment alone.

`canonicalizeBootstrapV2ForParity` now emits `ArtifactRawFrameLimitExceeded` for the
standalone raw-source bound (inclusive 2,097,152 bytes), in both languages, routing
the rejection through the minimum-selection framework so the path (`/frameBytes`) and
the `observed`/`limit` allowances come from the catalog row rather than from a
hardcoded substitute.

### Reasoning

`ArtifactRawFrameSafety` is `stageOrdinal` 0, first in the entire
`precedence.stageOrder`. That position is the shape of a universal precondition on
accepting bytes, not a parse-local check. An operation that accepts a raw source and
does not bound it accepts unbounded input by omission. Standalone canonicalization
accepts a raw source (`sourceBytes`) exactly as parsing accepts `frameBytes`, so the
ordering already implied that this bound applies to canonicalize; the row's
`applicableOperations` field simply failed to enumerate it.

This is an enumeration gap, not a contradiction. No appendix statement said the raw
bound was parse-exclusive; the field under-enumerated the operations the stage order
already governed. The prior F2a delivery reused `FramePayloadLimitExceeded` for the
canonicalize raw bound as a localized placeholder and flagged it for confirmation,
because `FramePayloadLimitExceeded` declares `applicableOperations: ["cap"]` and
emitting it from canonicalize violated the appendix's own applicability contract.
That disclosure is why the defect was caught in one round instead of surviving into a
gate. The correction routes the bound through its own stage's code.

### Vector

The amendment is backed by a cross-language corpus vector: an over-limit source
(2,097,153 bytes, one above the inclusive bound) canonicalized for `OpaqueBinary` and
for `CanonicalJson` rejects with the exact tuple
`{ code: "ArtifactRawFrameLimitExceeded", path: "/frameBytes", observed: 2097153,
limit: 2097152 }`, and the boundary triple (limit-1 accepted, limit accepted, limit+1
rejected) holds. An amendment with no vector would be the same unverified mapping in
nicer clothes, so the mapping is asserted in both
`tests/chaos/aimock-bootstrap-v2-schema.test.ts` and
`native/chaos-wire/tests/aimock_bootstrap_v2_schema.rs`.

## Amendment 2 — new `SourceFormatNotImplemented` code

### Change

One new error row is added to `validation-errors.v1.json`, raising the error count
from 57 to 58:

- `errorCode`: `SourceFormatNotImplemented`
- `applicableOperations`: `["canonicalize", "parse"]`
- `stage`: `ArtifactRawFrameSafety`, `stageOrdinal` 0
- `propertyOrdinal` 0, `logicalPathOrdinal` 0, `validationOrdinal` 2,
  `encodedInnerOrdinal` 0
- `path`: `/sourceFormat`
- `allowsObserved`: false, `allowsLimit`: false

The code is also added to `parity-abi.v1.json` `errorCodeVocabulary` (in strict sort
order, between `SourceFormatMismatch` and `TrailingFrameForbidden`), because the
TypeScript and Rust `BootstrapV2ParityErrorCode` vocabularies are taken verbatim from
that appendix and the F0 verifier requires the parity vocabulary to equal the
validation-error code set exactly.

`canonicalizeBootstrapV2ForParity` returns a `Rejected` arm carrying
`SourceFormatNotImplemented` for `CanonicalYaml` and `ExactSourceYaml`. There is no
`throw` in TypeScript and no `panic!` in Rust on any input either function accepts;
after this change both operations are total over their declared parameter types.

### The name is load-bearing

All 57 existing codes describe something wrong with the INPUT. This one describes
something absent from the IMPLEMENTATION. A deferred YAML format is well-formed input
that the campaign does not yet process; naming it with an input-defect code would
misrepresent it. The nine YAML `SourceLexical` codes (`YamlAliasForbidden`,
`YamlAnchorForbidden`, `YamlCustomTagForbidden`, `YamlInvalidUtf8`,
`YamlMergeKeyForbidden`, `YamlNonJsonScalarForbidden`, `YamlParserDifferential`,
`YamlSyntaxInvalid`, `DuplicateYamlKey`) each name a specific YAML defect, and
emitting one for a well-formed input would be Amendment 1's defect in a new costume.
`SourceFormatNotImplemented` names neither an input defect nor a YAML defect; it names
an unimplemented route. Nothing in the name implies the input is defective.

### `applicableOperations` includes both public byte surfaces

`canonicalizeBootstrapV2ForParity` selects a source format from its closed parameter.
`parseBootstrapV2ArtifactForParity` instead resolves an encoding from the strictly
parsed frame's own `(frameKind, schemaId, encoding)` bytes. The ABI forbids a caller
from naming an encoding as a parse argument, but a caller can still select a deferred
format by placing that encoding in a frame which resolves to one of its registered
routes. Both surfaces are real: the route is registered and resolvable even though
YAML processing is absent.

`SourceFormatNotImplemented` names that shared absence in the implementation, not a
defect in either input. It therefore applies to both `canonicalize` and `parse`.
This does not add a parser selector, YAML grammar, or a success path; it makes the
resolved deferred route return the same closed rejection that direct canonicalization
already returns.

### Stage placement

A format-selection failure belongs at `ArtifactRawFrameSafety` (`stageOrdinal` 0).
Format selection is the first step of `publicCanonicalizationOrder` ("select the
closed BootstrapV2SourceFormatForParity arm supplied to canonicalize") and a
precondition before any lexical or decode stage. `ArtifactRawFrameSafety` is the
universal-precondition stage that precedes every lexical/decode stage and is the only
pre-lexical stage applicable to canonicalize (`TransportPrefix` and
`TransportAggregate` are `future-private-transport` only). Placing the row there keeps
it sorting deterministically ahead of every lexical candidate.

Within the stage, the row uses `validationOrdinal` 2, after the raw-source bound's
`validationOrdinal` 1. Both are pre-lexical preconditions at `stageOrdinal` 0; the
implementation enforces the universal byte-acceptance bound first and then dispatches
on the format arm, so the catalog order matches the execution order. The two are
mutually exclusive at runtime (the bound short-circuits before format dispatch), so
the relative ordinal fixes deterministic catalog sorting rather than a live precedence
contest. `path` is `/sourceFormat`, the public parameter that names the selected arm.
`allowsObserved` and `allowsLimit` are both false: a not-implemented format is an
absence in the implementation, and there is no measurement to report.

The row satisfies the F0 verifier's strict-sort requirement: its tuple
`(0,0,0,2,0,"SourceFormatNotImplemented")` is strictly greater than
`ArtifactRawFrameLimitExceeded`'s `(0,0,0,1,0,...)` and strictly less than
`FramePrefixLengthInvalid`'s `(1,0,0,1,0,...)`.

### Documented eventual deadness

This row is EXPECTED to become unreachable when a later campaign implements the YAML
routes. That eventual deadness is documented here as intended rather than discovered.
This follows the precedent already in the catalog: `SelectedValuesDeferredPolicy` and
`SeccompDeferredPolicy` exist solely to name deferred obligations, and they too become
unreachable when those campaigns land. Naming a deferral explicitly in the normative
structure is this campaign's established practice. Until a YAML-implementing successor
is active, the two YAML enum members stay declared (the enum stays closed at five),
fail closed, and never yield a success arm; no later F2 stage of this campaign
implements these formats.

## Downstream counts and hashes that moved

The error count moves 57 → 58. Every downstream count and hash that derives from the
two amended appendices moves with it, regenerated by the F1 generator
(`scripts/generate-chaos-aimock-bootstrap-v2-schemas.ts`) rather than hand-edited:

- `validation-errors.v1.json`: `primaryRowCount` 57 → 58; new `rawFileSha256`
`08c194612dde0bf0a014ec1f93681c9ef4b9610a39c5ff3c6712f84093f9bc89`; new
   `rfc8785SemanticSha256`
   `cecf8c69e4a7dbae3e569172da5d991abe1ae34b3b18fe9080b193863d63be61`.
- `parity-abi.v1.json`: `errorCodeVocabulary` 57 → 58 entries; new `rawFileSha256`
  `b19fcb262181d797a5e081a96a3dd0428da0c3ffb7a2a6760234121db4776dc7`; new
  `rfc8785SemanticSha256`
  `78f81e6b7f0c3269b7068464e71e558b40cc016c385ddc8c72dd175de717cbe3`. Its
  `primaryRowCount` stays 3 (language-paired runtime operation rows; the error
  vocabulary is not a counted row basis).
- `normative-index.v1.json`: the two appendix rows above updated with the new hashes
and `rowCount` 58 for validation-errors; the index's own raw SHA-256 becomes
   `2f57b97972c51c4213c47d4b370debcfbfd4cdb5e6e97e407b0c0eb002e04980`.
- Generated catalog and registries (regenerated): the native catalog
  `native/chaos-wire/aimock-bootstrap-v2-schema-catalog.json`, the TypeScript registry
  `src/chaos/aimock-bootstrap-v2-schema-registry.generated.ts`, the Rust registry
  `native/chaos-wire/src/aimock_bootstrap_v2_registry.generated.rs`, and the manifest
  `fixtures/chaos-wire/bootstrap-v2-contract-foundation-manifest.json`. The catalog's
  `generatedIndexes.validationErrorCodes` index now has 58 entries; the catalog and
  registry SHA-256/byte-length constants move with the regenerated catalog bytes.
- Trust-boundary count constants that pin the approved totals move 57 → 58: the F1
  generator `EXPECTED_COUNTS.validationErrors`, the F0 verifier
  `EXPECTED_ROW_COUNTS["validation-errors.v1.json"]` and its two inline
  `primaryRowCount`/`rows.length` identity checks, and the F1 generation test's
  `validationErrorCodes` length assertion. The normative-index immutable-root pins
  (the F1 generator `APPROVED_NORMATIVE_INDEX_SHA256` and the F0 verifier
  `NORMATIVE_INDEX_SHA256`) and the F0 verifier `EXPECTED_APPENDIX_RAW_HASHES` for the
  two amended appendices move to the new hashes.

The `semanticValidationCount` (447) is unchanged: semantic validators live in
`schema-definitions.v1.json` and are a separate inventory from the error rows.

## What does not change

The YAML routes stay deferred but remain registered dispatch routes; this amendment
makes their parser reachability return an honest closed rejection, not an implementation. No YAML parser is added, no YAML crate is
added, and `Cargo.lock` and `bun.lock` are byte-identical. The source-format enum
stays closed at five members. Every comment's existing statement that no later F2
stage will implement these formats is preserved. Still out of scope and unchanged:
parser stages, cap rows, a campaign-scope verifier, evidence C/E, and any claim of ABI
completeness.
