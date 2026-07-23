# Bootstrap v2 static normative inputs

## Authority and status

These files are static normative inputs for bootstrap-v2 contract-foundation Campaign F0. They are not generator output. The index governs the six-appendix inventory, hashes, counts, and statuses. `docs/chaos-aimock-bootstrap-v2-schema-definition-amendment.md` is the normative docs-only successor that closes eight previously underdefined schema surfaces; it is not a generated-schema appendix and is excluded from the hash inventory. A future generator, TypeScript catalog, and native Rust catalog must reproduce every normative row and value exactly; generated language artifacts cannot redefine or repair the JSON inputs.

The authority chain is:

1. design content commit `a00428d697c093e5c8deb61fb4aa2d1dec5e4f74` in `docs/chaos-aimock-bootstrap-v2-regate.md`;
2. schema-definition amendment `docs/chaos-aimock-bootstrap-v2-schema-definition-amendment.md`, authorized by rulings `pm_e654ee3a`, `pm_739fb07c`, `pm_ba804918`, `pm_dbf3fed6`, and `pm_21b8198c`; the closed schema/semantic-registry successor shape is authorized by `pm_f339ad02`, direct applicability by `pm_b3ddae8e`, two-mode `normativeRule` extraction by `pm_6b570ded`, and self-contained Markdown source pinning by `pm_ea3b4565`;
3. implementation authorization commit `3cd333305918da3cffb5def7e10ea9756b589f72` in `docs/chaos-aimock-bootstrap-v2-implementation-authorization.md`;
4. campaign base commit `3cd333305918da3cffb5def7e10ea9756b589f72` and the existing schema files named by `existing-v1-bindings.v1.json`;
5. the six appendix documents inventoried by `normative-index.v1.json`;
6. immutable SelectedValues ruling `pm_01825a7a` and immutable seccomp-deferment ruling `pm_739fb07c`.

All six machine-readable appendix documents and all 101 catalog registrations carry their final row status in this docs-only successor candidate. The index status remains `ready_for_f0_final_adjudication` with `adjudicationStatus:"final"` and `pendingRegistrationId:null`; this document does not claim that a later implementation gate has passed. SelectedValues chart semantics and reviewed seccomp-policy semantics remain independently deferred; neither deferred obligation makes the closed docs contract pending or grants runtime semantic authority.

## JSON rules

Every JSON document is a closed logical shape. Member names not listed below are forbidden. Every integer must be a safe JSON integer. Strings must contain well-formed Unicode scalar values and no lone surrogate. Base64 represented by a JSON value must be canonical padded RFC 4648 base64. Review serialization uses two-space indentation and one trailing newline.

Array order is semantic unless a shape states a stable sort key. Closed vocabulary arrays preserve their explicit design order and are not assumed lexicographically sorted unless a field-specific sort key says so. Registration, dispatch, error, cap/count, existing-binding, formula, semantic-validator, registration-semantic-assignment, schema-definition, normative-source, and index row arrays remain strictly sorted by their declared keys and cannot contain a conceptual duplicate. JSON object member order in the review file is not semantic.

Normative semantic hashes use RFC 8785 JSON Canonicalization Scheme bytes, not the two-space review serialization. A raw hash uses SHA-256 over every exact repository byte, including review whitespace and the final newline. Changing only review whitespace therefore changes the raw hash but not the SHA-256 over RFC 8785 bytes. An appendix `rawFileSha256` hashes an appendix file; an existing-v1 binding `rawFileSha256` hashes the exact schema file named by that binding.

## Exact document shapes

### `catalog-registrations.v1.json`

The exact top-level members are `schemaVersion`, `tag`, `primaryRowCount`, `campaignBaseCommit`, `rowSortKey`, `dispatchRouteSortKey`, `dispatchRouteCount`, `sliceDefinitions`, `vocabularies`, `signerTierRules`, `domainVocabularies`, `dispatchRoutes`, `selectedValuesDecision`, and `registrations`.

`sliceDefinitions` has exactly `F0`, `F1`, and `F2`. `vocabularies` has exactly `frameKinds`, `encodings`, `sourcePolicies`, `validationModes`, `classifications`, `adjudicationStatuses`, `roles`, `domains`, `admissionRecordKinds`, `runnerRecordKinds`, `signerTiers`, `innerRouteKinds`, and `capIds`. `domainVocabularies` has exactly `signature`, `digest`, and `vector`.

Each signer-tier rule has exactly `recordKind` and `orderedSigners`. Signer-tier rules sort by `recordKind`.

Each dispatch route has exactly `dispatchKey`, `frameKind`, `schemaId`, `encoding`, `registrationId`, `payloadSchemaVersion`, `payloadTag`, and `payloadRecordKind`. Routes sort strictly by `dispatchKey`, which serializes the exact outer `(frameKind, schemaId, encoding)` triple. The triple, never `frameKind` alone, resolves one registration. The decoded payload then cross-joins the route's schemaVersion, tag, and recordKind constraints. For SelectedValues, outer `schemaId:"SelectedValuesExactYaml/v2"` is a closed dispatch label while the registration's `schemaId:null` continues to make no generated-schema claim. `CampaignManifestMember`, `RosterRecord`, and `EnrollmentStatusRecord` each have multiple routes, proving that frame kind alone is not a dispatch key. Unknown, duplicate, and ambiguous triples reject deterministically.

Each registration has exactly:

- `registrationId`;
- `schemaId`, which is a string or the explicit value `null` for a schema-less policy or frame specialization;
- `generatedFilename`, which is the exact future filename for a proposed generated schema and is `null` for existing bindings, external profiles, and schema-less policies;
- `classification`;
- `frameKind`, which is a closed frame kind or `null` for a local, nested, outbound, aggregate, or shared registration;
- `encoding`;
- `sourcePolicy`;
- `validationMode`;
- `directCapId`, which is a closed cap ID or `null` when only an enclosing route controls size;
- `enclosingRoute`;
- ordered `encodedInnerRoutes`;
- `designCitation`;
- `owningSlice`;
- `adjudicationStatus`.

Each encoded-inner route has exactly `routeKind`, `logicalPath`, and `schemaId`; its `schemaId` is always non-null, concrete, and uniquely resolvable to one catalog registration and schema row. A null encoded-inner schema ID is globally rejected. Route arrays follow the owning closed schema's declared logical-field traversal; finite alternatives at one discriminated field follow that discriminator's closed arm order and list each concrete child schema ID once. BootstrapFrame has no encoded-inner route: its 41 dispatchRoutes are its only frame-payload resolution and graph edges. CanonicalBytes is an abstract wrapper and never independently selects a child. The four discriminated parents `schema.admission-authority-signed-frame`, `schema.admission-control-action-recipe`, `schema.host-promotion-witness`, and `schema.runner-durable-record` enumerate their complete finite alternatives. Registration rows sort strictly by `registrationId`; `primaryRowCount` is exactly 101. A conceptual registration key is the pair of `schemaId` or schema-less identity and `enclosingRoute`; the catalog admits no duplicate key. The sole successor row is `schema.runner-export-audit-recipe`: it fixes `schemaId:"chaos.runner-export-audit-recipe/v2"`, `generatedFilename:"runner-export-audit-recipe.v2.schema.json"`, `frameKind:null`, `sourcePolicy:"RunnerLedgerCanonicalBytes"`, direct cap `cap.inner.runner-export-audit-recipe`, and no encoded inner route. It is runner-ledger-local, has no allowed BootstrapFrame kind, and adds no dispatch route.

`selectedValuesDecision` has exactly `registrationId`, `rulingRef`, `campaignOneContractStatus`, `validationMode`, `schemaId`, `generatedFilename`, `runtimeResultTag`, `chartValidationStatus`, `semanticAuthority`, `deferredOwner`, `futureConversionTarget`, `futureChartGoRef`, and `futureConversionRule`. Ruling `pm_01825a7a` makes the DeferredSelectedValuesChartValidation Campaign 1 contract final while preserving runtime `chartValidationStatus:"pending"` and `semanticAuthority:false`. Its `futureChartGoRef:null` proves that the ruling is not a future chart-promotion GO.

The vocabularies are exhaustive. In particular, callers cannot add a frame kind, encoding, source policy, validation mode, cap ID, role, `domains` value, record kind, signer tier, or inner-route kind. The successor cap vocabulary adds only `cap.inner.runner-export-audit-recipe`; dispatch routes remain exactly 41 and byte-for-byte unchanged. Source policy controls byte provenance and retention independently from validation mode. The validation modes are exactly `GeneratedClosedSchema`, `ExistingV1Binding`, `PureNonSchemaValidator`, `ExternalCanonicalProfile`, and `DeferredSelectedValuesChartValidation`. Every `existing` or `existing-schema-proposed-artifact` row uses `ExistingV1Binding` with `generatedFilename:null`; its repository path and raw hash exist only in `existing-v1-bindings.v1.json`. Proposed schemas use `GeneratedClosedSchema`, schema-less final policies use `PureNonSchemaValidator`, external OCI and Pod profiles use `ExternalCanonicalProfile`, and SelectedValues alone uses the deferred mode.

### `parity-abi.v1.json`

The exact top-level members are `schemaVersion`, `tag`, `primaryRowCount`, `byteContainerRepresentation`, `sourceFormatType`, `typescriptRuntimeFunctions`, `rustRuntimeFunctions`, `publicInputContract`, `parserInputContract`, `capInputContract`, `supportTypeConcepts`, `parityErrorType`, `resultAuthorityContract`, `resultTypes`, `parsedArtifactType`, and `errorCodeVocabulary`.

`byteContainerRepresentation` has exactly `typescript`, `rust`, and `jsonTransport`. `sourceFormatType` has exactly `name`, `members`, `typescript`, and `rust`. `publicInputContract` has exactly `canonicalize`, `parse`, `cap`, and `forbiddenCallerSelectors`. `parserInputContract` has exactly `container`, `prefixBytesAccepted`, `connectionAggregateAccounting`, `connectionFrameCountAccounting`, `dispatchKey`, `dispatchRule`, and `registrationIdExposure`. `capInputContract` has exactly `construction` and `resolution`.

Each of the seven `supportTypeConcepts` rows has exactly `concept`, `typescriptName`, and `rustName`. The concepts are SourceFormat, ParityErrorCode, ParityError, CanonicalizationResult, ParsedArtifact, ArtifactResult, and CapResult. `BootstrapV2RegistrationIdForParity` is not a public support type.

`parityErrorType` has exactly `requiredFields`, `optionalFields`, `optionalFieldRule`, `typescript`, and `rust`. Rejected results contain an `error` with required `code` and `path`; `observed` and `limit` are optional nonnegative safe integer/u64 values only when the selected validation row allows them.

`resultAuthorityContract` has exactly `markerField`, `literal`, `scope`, `withinCapMeaning`, and `rejectionMeaning`. Its literal `semanticAuthority:false` applies to every result arm. `WithinCap` asserts size only and cannot assert semantic validity, promotion, or authority.

`resultTypes` has exactly `BootstrapV2CanonicalizationResultForParity`, `BootstrapV2ArtifactResultForParity`, and `BootstrapV2CapResultForParity`. Each result type has exactly `discriminant` and `arms`; each arm has exactly `tag` and `fields`, including `semanticAuthority`.

`parsedArtifactType` has exactly `name`, `discriminant`, `typescriptConstruction`, `rustConstruction`, `commonReadOnlyMetadata`, and `arms`. Common read-only metadata includes literal `semanticAuthority:false`. Each JsonData, OpaqueBinary, and SyntaxValidatedPendingChart arm has exactly `tag`, `availableFields`, and `fieldRules`, exposes that same false marker, and is a shape/parity artifact only. The deferred arm records `campaignOneContractStatus:"final"`, `rulingRef:"pm_01825a7a"`, and runtime `chartValidationStatus:"pending"`; no contract-adjudication field is pending. The `fieldRules` member names are arm-specific and closed by the arm in the file.

The three TypeScript signatures and three matching Rust signatures are the complete runtime ABI. Canonicalization accepts only source bytes plus source format. Parsing accepts exactly one unprefixed BootstrapFrameV2 and resolves registration from its strictly parsed outer dispatch triple. Cap enforcement accepts only a private/branded parser-created artifact. No public call accepts registrationId, schemaId, frameKind, encoding, cap, observed byte count, path, or outcome. A parsed artifact may expose `resolvedRegistrationId` as read-only output metadata.

### `validation-errors.v1.json`

The exact top-level members are `schemaVersion`, `tag`, `primaryRowCount`, `rowSortKey`, `operationVocabulary`, `errorOutputContract`, `precedence`, `publicCanonicalizationOrder`, `publicParserValidationOrder`, `publicCapValidationOrder`, `futurePrivateTransportValidationOrder`, `strictJsonContract`, `strictYamlJsonDataV2Contract`, `sourceEqualityRules`, `deferredSelectedValuesChartValidation`, and `errorRows`.

`operationVocabulary` is exactly `canonicalize`, `parse`, `cap`, and `future-private-transport`. `errorOutputContract` has exactly `requiredFields`, `optionalFields`, `optionalIntegerDomain`, `presenceRule`, and `diagnosticText`. `precedence` has exactly `stageOrder`, `selectionRule`, `propertyOrdinalRule`, `logicalPathOrdinalRule`, `validationOrdinalRule`, `encodedInnerOrdinalRule`, `arrayRule`, `tieRule`, and `generatedOrderRule`. `futurePrivateTransportValidationOrder` has exactly `visibility`, `owningCampaign`, and `steps`; it preserves prefix, aggregate, count, and terminal proof vocabulary for a later private transport campaign and does not claim F2 implementation. The public parser order contains no transport prefix, connection aggregate, or frame-count stage.

`strictJsonContract` has exactly `utf8`, `duplicates`, `surrogates`, `numbers`, `topLevel`, and `diagnostics`. `strictYamlJsonDataV2Contract` has exactly `utf8`, `forbiddenConstructs`, `scalarDomain`, `mappingKeys`, `differentialRule`, and `diagnostics`. Each source-equality rule has exactly `sourceFormat` and `rule`.

`deferredSelectedValuesChartValidation` has exactly `registrationId`, `validationMode`, `adjudicationStatus`, `rulingRef`, `campaignOneOperations`, `campaignOneResultTag`, `campaignOneSemanticAuthority`, `chartValidationStatus`, `deferredOwner`, `currentRuntimeEnforcement`, `futureChartConversionGate`, and `forbiddenClaims`. `adjudicationStatus` is `final` under `rulingRef:"pm_01825a7a"`; `chartValidationStatus` alone is `pending`. `currentRuntimeEnforcement` has exactly `parser`, `cap`, `futureProducer`, and `duration`. `futureChartConversionGate` has exactly `mode`, `activationState`, `campaignOneRulingRef`, `futureHelmChartGoRef`, `allSatisfied`, `conditions`, and `activationRule`. Each condition has exactly `conditionId`, `requiredEvidence`, and `satisfied`. The null `futureHelmChartGoRef` and false `allSatisfied` mechanically prohibit conversion.

Each error row has exactly `errorCode`, `applicableOperations`, `stage`, `stageOrdinal`, `propertyOrdinal`, `logicalPathOrdinal`, `validationOrdinal`, `encodedInnerOrdinal`, `path`, `allowsObserved`, and `allowsLimit`. Paths are concrete RFC 6901 paths; wildcard or glob paths are forbidden. Error rows sort by the complete `rowSortKey` tuple after filtering to the selected operation. Prefix, connection aggregate, frame-count, and trailing-frame errors apply only to `future-private-transport`. Digest, type, member, format, and value mismatches return code/path only. Validator-library text is discarded and is never parity data.

### `existing-v1-bindings.v1.json`

The exact top-level members are `schemaVersion`, `tag`, `primaryRowCount`, `campaignBaseCommit`, `rowSortKey`, and `rows`.

Each row has exactly `bindingId`, `schemaId`, `repositoryPath`, `rawFileSha256`, `classification`, `allowedV2FrameKinds`, `encoding`, `capId`, `encodedInnerRoutes`, and `designCitation`. Rows sort strictly by `bindingId`; `bindingId` and `repositoryPath` are each unique. Every `repositoryPath` is repository-relative and exact. Search-nearest behavior, caller paths, globs, and wildcard paths are forbidden.

These existing v1 objects are embedded content routes or a fixed local marker. They do not authorize a top-level v1 bootstrap wrapper. Bootstrap v2 still rejects every v1 bootstrap wrapper and v1 credential lease.

### `caps-counts.v1.json`

The exact top-level members are `schemaVersion`, `tag`, `primaryRowCount`, `byteUnit`, `prefixBytes`, `rowSortKey`, `proofModeVocabulary`, `accountingDomainVocabulary`, `formulaRows`, `rows`, `representativeMeasurements`, and `requiredBoundaryProofs`.

Each formula row has exactly `formulaId`, `expression`, `result`, and `designCitation`. A `null` result denotes a parameterized formula rather than a missing value.

Each cap/count row has exactly `capId`, `boundaryKind`, `accountingDomain`, `inclusiveLimitBytes`, `inclusiveCountRange`, `proofMode`, `prerequisiteStages`, and `designCitation`. A byte row has an integer `inclusiveLimitBytes` and a `null` count range. A count row has a `null` byte limit and an `inclusiveCountRange` containing exactly `minimum` and `maximum`. Rows sort strictly by `capId`; `primaryRowCount` is exactly 104. The sole successor cap row is `cap.inner.runner-export-audit-recipe`, an inclusive 32,768-byte validated-direct cap after canonical-byte decoding and closed-schema validation. It widens no frame or aggregate cap. Before activation, schema/F2 work must prove the exact worst case and 32,768/32,769 boundary behavior; the amendment does not claim that proof.

`representativeMeasurements` has exactly `normativeMaximumProof`, `prototypeScriptSha256`, `concatenatedRawCorpusSha256`, `rule`, and `designCitation`. Its `normativeMaximumProof` is `false`: representative measurements justify selected caps but are not maximum proof. `requiredBoundaryProofs` has exactly `byteRule`, `countRule`, `aggregateRule`, `metadataRule`, `frameMigrationRule`, and `designCitation`.

### `schema-definitions.v1.json`

The exact top-level members are `schemaVersion`, `tag`, `primaryRowCount`, `semanticValidationCount`, `semanticValidators`, `registrationSemanticAssignmentCount`, `registrationSemanticAssignments`, and `rows`. `schemaVersion` is `chaos.bootstrap-v2-schema-definitions/v1`, `tag` is `BootstrapV2SchemaDefinitions`, `primaryRowCount` is exactly 78, and `registrationSemanticAssignmentCount` is exactly 101.

Each semantic-validator row has exactly `semanticValidationId`, `validationClass`, `designCitation`, and `normativeRule`. Rows sort strictly by UTF-16 `semanticValidationId`; IDs and normative-rule strings are each unique. `semanticValidationCount` is exactly 442: 341 ArtifactLocalParity, 69 AuthorityJoinBeforePromotion, 30 RuntimeObservationBeforeSigning, one SelectedValuesDeferredPolicy, and one SeccompDeferredPolicy. The validation-class vocabulary contains only those five values.

`designCitation` always starts with an exact repository path. Markdown citations use `path#lines-<first>-<last>` and `normativeRule` is a nonempty contiguous UTF-8 substring that occurs exactly once in that pinned file and lies wholly inside the cited inclusive range. Machine-JSON citations use `path#/<closed-selector>` and `normativeRule` is the exact RFC 8785 serialization of the one row or value selected by the unique key or ID. Deferred validators serialize their exact `deferredObligations` row. The extraction mode follows the cited file extension; callers cannot choose it. Free descriptions, paraphrases, parameter maps, duplicated quotations, absent or nonunique quotations, and out-of-range quotations reject.

Each schema-definition row has exactly `schemaId`, `generatedFilename`, `draft07Schema`, and `semanticValidationIds`. Rows sort strictly by UTF-16 `schemaId` and are exactly bijective with the catalog's 78 GeneratedClosedSchema registrations; filenames equal the catalog. ExistingV1Binding, schema-less policy, external-profile, and deferred SelectedValues rows are excluded. Every `draft07Schema` remains a complete closed Draft-07 AST under the rules below.

A schema row's semantic IDs are only direct obligations of that decoded JSON value and its inline JSON definitions. A CanonicalBytes wrapper, pointer, digest, or separately encoded child contributes only its direct wrapper/reference checks; it never copies the child's validators into the parent. An inline-union validator is attached to its owning schema row and conditionally handles that row's closed discriminator; it is not copied to a child and is not represented by per-arm silent no-op IDs. The BootstrapFrame, CanonicalBytes, AdmissionAuthorityRecord, AdmissionAuthoritySignedFrame, and RunnerDurableRecord rows therefore contain only their direct wrapper, discriminator, digest, receipt/head, and authority checks—not the registry-wide union of possible descendants.

Each registration-semantic assignment has exactly `registrationId` and `semanticValidationIds`. Assignments sort strictly by UTF-16 `registrationId`, are exactly bijective with all 101 catalog registrations, and select only direct registration, dispatch, encoding, source-policy, direct-cap, existing-binding, external-profile, or deferred obligations. Arrays are unique and UTF-16 sorted. For every GeneratedClosedSchema registration, its assignment IDs and corresponding schema-row IDs have an empty intersection, so no obligation executes in both phases. An empty array is an audited positive assertion that the registration has no direct non-schema obligation; it is never a default created by a failed lookup.

The unified resolution DAG is the 41 closed BootstrapFrame dispatch edges plus the catalog's closed non-null encoded-inner edges, expanded over value-constrained `(registrationId, closed discriminator tuple/arm)` states rather than coarse registration IDs. It first validates only the direct BootstrapFrame schema, derives exactly one immutable registration from `(frameKind,schemaId,encoding)`, executes only that registration assignment, validates the route-selected payload schema, and follows only edges active in the source arm and narrowed by the target's closed AST constraints at that path. Every inner schema ID resolves uniquely; no caller selector, phantom schema, or unconstrained generic edge can create an edge. BootstrapFrame contributes only dispatch edges, CanonicalBytes never selects a child, and each of the four discriminated parents enumerates its complete finite child alternatives. In particular, `schema.bootstrap-challenge-refusal-recipe` at `/payload/signedRecipe/priorAccepted/carrier` reaches only the `ChallengeAccepted` RunnerDurableRecord arm and its matching signed-recipe constraint, never a generic RunnerDurableRecord arm. A null-frame/local registration derives only from its catalog `enclosingRoute` and producer contract, never from caller input. Each reached registration occurrence executes its assignment exactly once. Each reached decoded-value occurrence executes that value's direct schema IDs exactly once, and recursion proceeds per graph node and edge. Reusing one global scalar semantic ID in multiple schema rows is intentional: the validator executes independently for every reached scalar/value occurrence and is not globally deduplicated. The unified arm-state graph is finite, acyclic, and terminating; recursive closure is proved over dispatch and inner graph edges and is never represented by flattened parent lists or silent no-op applicability.

Every `draft07Schema` has `$schema:"http://json-schema.org/draft-07/schema#"` and `$id` equal to the row's schema ID. Every object schema is recursively closed with `additionalProperties:false`; required fields, nullable arms, constants, enums, bounds, arrays, tuples, and discriminated unions are exact. References are local `#/definitions/...` references and all resolve without cycles. Empty schemas, AnyValue, open maps, remote references, post-Draft-07 keywords, custom keywords, `$comment` authority, field-name inference, caller schema selectors, and placeholder definitions are forbidden.

BootstrapFrame's former omnibus line-567 rule is split into three direct ArtifactLocalParity IDs for closed schema/encoding dispatch, decoded-length equality, and the 971-byte metadata cap. The 15-member cap-vector/wrapper/wire proof and the three-frame runtime-partition arithmetic are separate AuthorityJoinBeforePromotion IDs on `chaos.bootstrap-epoch-manifest/v2`; no aggregate arithmetic executes on BootstrapFrame.

A programmatic Markdown audit lists every normativeRule with multiple sentences or more than two semicolon clauses together with its class and all schema/registration homes. After splitting independently enforceable local, digest, signature, seccomp, environment, network, vector, frame, and runtime-scan clauses, the only multi-clause ArtifactLocalParity rule is the indivisible AbsolutePath scalar grammar. The remaining multi-clause rules are named closed authority transitions/aggregate proofs or named runtime observation predicates; their clauses execute as one state transition or proof rather than masking narrower IDs.

The five validation classes have exact applicability boundaries:

- ArtifactLocalParity is decidable from the current decoded bytes plus immutable registries only. Campaign F2 TypeScript and Rust complete those deterministic canonicalization, digest, size, tuple, dispatch, source-policy-selection, receipt-field, and cap checks before parity parse success.
- AuthorityJoinBeforePromotion requires nonlocal record, key, status, ledger, transport, pointer, marker, roster, enrollment, lifecycle, or other authority context. The native authority validator completes it before creating any Verified value or authority promotion; parity output remains `semanticAuthority:false`.
- RuntimeObservationBeforeSigning requires a live descriptor, process, cgroup, environment, API, scan, delivery, external profile, or other runtime source. The native runtime observer completes it before signing evidence.
- SelectedValuesDeferredPolicy appears only in the `manifest-member.selected-values` registration assignment and permits only a separately authorized future Helm/chart gate to convert the current pending/false state.
- SeccompDeferredPolicy appears only in the `schema.oci-seccomp-profile` registration assignment and permits only a separately authorized future Helm/seccomp gate to convert `PendingReviewedSeccompPolicy` with `semanticAuthority:false` to `SeccompPolicyValidated`.

RunnerExportAuditRecipe's digest and signature preimage are ArtifactLocalParity, but its transported AdmissionAuthorityRecord plus exact fsynced session and transport authorization are the specific `authority.export-audit.transported-record-session-authorization` obligation. The child recipe does not execute the generic runner receipt/head chain. The owning `chaos.runner-durable-record/v2` schema row conditionally executes `authority.runner-durable.export-ledger-parent-ownership` for its closed ExportAudit arm; export-ledger genesis, predecessor, outer receipt, resulting head, record digest, and head transition remain authority work.

Campaign F1 may later materialize each stored `draft07Schema` AST exactly as the catalog-named file and registry entry; it must not infer fields, required sets, types, semantics, assignments, child edges, or filenames. Campaign F2 may later implement the closed registry and arm-aware graph traversal. This appendix is source only: it neither implements F1/F2 nor claims AST approval, F1/F2 readiness, activation, policy approval, EAD/bootstrap validity, or Athena/SUBCONSCIOUS implementation approval.

### `normative-index.v1.json`

The exact top-level members are `schemaVersion`, `tag`, `campaignBaseCommit`, `designContentCommit`, `authorizationCommit`, `cargoLockSha256`, `bunLockSha256`, `rawHashAlgorithm`, `semanticHashAlgorithm`, `selfExclusionRule`, `appendixSortKey`, `status`, `adjudicationStatus`, `pendingRegistrationId`, `normativeSources`, `deferredObligations`, and `appendices`.

`normativeSources` is a closed two-row collection sorted strictly by `path`. Each row has exactly `path`, `sourceCommit`, and `rawFileSha256`. It is exactly bijective with the distinct Markdown paths cited by semantic validators: `docs/chaos-aimock-bootstrap-v2-regate.md` at provenance commit `a00428d697c093e5c8deb61fb4aa2d1dec5e4f74`, and `docs/chaos-aimock-bootstrap-v2-schema-definition-amendment.md` at provenance commit `f9e81bceadcde2a10ecb520c4325994682c10508`. The raw hash is recomputed from current exact repository bytes without Git; `sourceCommit` records provenance and is not a substitute content source. A missing, duplicate, unused, or unpinned Markdown source rejects.

`deferredObligations` is a closed two-row collection sorted strictly by `(registrationId,obligationId)` with no duplicate registration or obligation ID. The SelectedValues row remains field-for-field unchanged and has exactly `obligationId`, `registrationId`, `campaignOneRulingRef`, `campaignOneContractStatus`, `runtimeResultTag`, `chartValidationStatus`, `semanticAuthority`, `deferredOwner`, `futureConversionTarget`, `futureHelmChartGoRef`, and `activationRule`. It binds `manifest-member.selected-values`, `SelectedValuesChartV2`, and `pm_01825a7a` while keeping future chart GO null.

The seccomp row has exactly `obligationId`, `registrationId`, `schemaId`, `currentState`, `semanticAuthority`, `rulingRef`, `futureGoRef`, `deferredOwner`, `futureConversionTarget`, and `activationRule`. It fixes `registrationId:"schema.oci-seccomp-profile"`, `schemaId:"chaos.oci-seccomp-profile/v2"`, `currentState:"PendingReviewedSeccompPolicy"`, `semanticAuthority:false`, `rulingRef:"pm_739fb07c"`, `futureGoRef:null`, `deferredOwner:"HelmSeccompPolicyGate"`, and `futureConversionTarget:"SeccompPolicyValidated"`. Its activation rule states that `pm_739fb07c` authorizes only the deferred contract and that only the future Helm/seccomp gate may write `SeccompPolicyValidated`.

Each appendix row has exactly `path`, `rawFileSha256`, `rfc8785SemanticSha256`, `rowCount`, `rowCountBasis`, and `status`. Rows sort strictly by `path`; every appendix row has status `final`. `rowCount` equals the referenced appendix's `primaryRowCount` and uses the stated `rowCountBasis`.

The index deliberately excludes itself, because including its own raw or semantic digest would create a fixed-point requirement. It also excludes this README and the schema-definition amendment because the hash inventory covers the six machine-readable normative appendices only.

### `chaos-aimock-bootstrap-v2-schema-definition-amendment.md`

The amendment has exactly eight surface sections after its reused-scalar registry: HostWitnessManifestV2, CgroupEventsV2, ExecutorAdmittedDeclarationV2, NetworkCompiledOutputV2, OciSeccompProfileV2, RuntimeEnvironmentPairsV2, HostBootstrapBranchWitnessV2, and RunnerExportAuditRecipeV2. Each section states one classification, exact a004 citations, applicable cap, complete ordered fields and nested types, optionality/nullability, enum and array limits, digest/signature treatment, and cross-join rules. Seven surfaces are labeled `design-amendment`; HostBootstrapBranchWitnessV2 alone is labeled `design-clarification` because a004 already enumerates both branch arms and their domains.

The amendment is an independent normative source for schema synthesis, not schema output. By itself it authorizes no generated `.schema.json` files, runtime integration, policy approval, or EAD/bootstrap validity. Rulings `pm_21b8198c`, `pm_f339ad02`, `pm_b3ddae8e`, `pm_6b570ded`, and `pm_ea3b4565` authorize only the sixth source appendix, direct applicability registry, extraction modes, and Markdown source pins; they do not authorize F1 splitting, F2 implementation, or authority promotion.

## Campaign use

Campaign F0 first validates `normative-index.v1.json`, including its pins, inventory, row counts, and raw and semantic hashes, and then consumes the six indexed appendices as read-only expected design data. It must reject unknown members, reproduce every vocabulary and row, verify every existing-v1 raw schema hash, and generate TypeScript and Rust artifacts from the catalog rather than feeding generated output back into it. F1 and F2 may later consume their `owningSlice` allocations; F0 does not implement those rows as authority, and no campaign may silently move a registration between slices.

The current F0 verifier remains stale at the earlier 100-registration/103-cap, one-deferred-obligation model and does not yet validate `normativeSources` or `schema-definitions.v1.json`. This docs-only commit does not modify it; a separate F0 successor must consume the final hashes and shapes before any implementation gate can pass.

The index raw hashes pin review serialization. The semantic hashes permit an independent RFC 8785 comparison. Any intentional change to one of the six appendices requires recomputing both hashes and its row count before review.

## Final docs contract and deferred semantic authority

Ruling `pm_01825a7a` makes the catalog contract for `manifest-member.selected-values` final with `validationMode:"DeferredSelectedValuesChartValidation"`, `adjudicationStatus:"final"`, and no schema or generated filename. Campaign F0 applies `StrictYamlJsonDataV2`, retains exact source bytes, verifies the exact-source SHA-256, and returns `SyntaxValidatedPendingChart` with runtime `chartValidationStatus:"pending"` and `semanticAuthority:false`. The final contract deliberately does not assert chart validity or semantic authority.

Ruling `pm_01825a7a` authorizes only this fail-closed runtime state. It is not a future chart-promotion ruling and specifies no promotion outcome. Conversion to `SelectedValuesChartValidated` requires a separate immutable Helm/chart design and implementation GO, a reviewed successor updating the appendices and index, recomputed raw/RFC 8785 hashes and statuses, independent approval, and activation of that whole successor. Campaign F0 must not invoke Helm, look up a runtime chart, fabricate a JSON Schema, create a third runtime state, self-promote in the parser, or treat syntax-only acceptance as semantic success.

Ruling `pm_739fb07c` separately fixes `OciSeccompProfileV2.policyValidationStatus:"PendingReviewedSeccompPolicy"` and `semanticAuthority:false`. `sourceProfileSha256` is only the digest of observed descriptor-read bytes, and the T1 HostWitness signature binds only that observation. No parser, schema result, T1 signature, bootstrap result, or EAD result can claim reviewed seccomp-policy validity. There is no third current state. Conversion to `SeccompPolicyValidated` requires a separate Helm/seccomp design and implementation GO; only that future gate may write the validated state.

Until the respective future successors are active, every parity artifact and result remains `semanticAuthority:false`, and `WithinCap` asserts size only. Every future `VerifiedHostBootstrapRoots` producer rejects `SyntaxValidatedPendingChart` and treats `PendingReviewedSeccompPolicy` as non-authoritative. The appendix documents and docs-only successor are final candidates; chart authority remains deferred to `SelectedValuesChartV2`, and seccomp-policy authority remains deferred to `HelmSeccompPolicyGate`.
