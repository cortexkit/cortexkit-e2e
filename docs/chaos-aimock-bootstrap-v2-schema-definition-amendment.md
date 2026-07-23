# Bootstrap v2 exact schema-definition amendment

Status: **normative docs-only successor to design content `a00428d697c093e5c8deb61fb4aa2d1dec5e4f74`; no production integration or schema generation is authorized**

Rulings `pm_e654ee3a`, `pm_739fb07c`, `pm_ba804918`, and `pm_dbf3fed6` authorize this amendment. This document closes eight payload surfaces that the approved design named without a complete schema-definition source. Where this document conflicts with those eight incomplete surfaces, this document controls. Every other rule in `docs/chaos-aimock-bootstrap-v2-regate.md` remains unchanged.

Every object below is closed. Every listed field is required and non-null unless an arm explicitly requires `null`. Field order is the listed digest/preimage order. Every string contains only well-formed Unicode scalar values and no NUL unless a reused exact type is stricter. Arrays have the stated order and limits. No table permits an unrestricted object, unnamed map, unresolved type, raw credential, or caller-selected schema.

## 1. Exact reused scalar aliases

These aliases name existing exact scalar contracts so later schema synthesis does not weaken them to generic text.

| Name | Exact existing contract | Source |
| --- | --- | --- |
| `BootIdV1` | string of 1..256 characters matching `^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$` | `aimock-receiver-enrollment.v1.schema.json` `bootId` |
| `NodeUidV1` | lowercase UUID string matching `^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$` | `charts/chaos-aimock/values.schema.json` placement `nodeUid` |
| `HostIncarnationV1` | string with minimum length 1 | `active-campaign-marker.v1.schema.json` `hostLease.hostIncarnation` |
| `CgroupPathV2` | exact `AbsolutePath` kernel-byte grammar from a004 §2.1 | a004 lines 40 and 60 |
| `CgroupIdV2` | exact `NonEmptyText`: UTF-8 string of 1..4096 bytes with no NUL | a004 lines 38 and 60 |
| `ObservedByteLength128` | JSON integer in `0..128` | this amendment's bounded `cgroup.events` read |

The aliases preserve their cited contracts exactly. They are not permission to search for a nearest schema or to substitute a broader text type.

## 2. `HostWitnessManifestV2`

Classification: **design-amendment**.

A004 citation: §4 table row 12, line 227. A004 fixes `chaos.host-witness-manifest/v2`, CanonicalJson/JCS, and the 256 KiB member cap but supplies no payload shape or authority. The following content is new normative closure.

Applicable cap: existing `cap.member.host-witness-manifest`, inclusive 262,144 decoded bytes.

### 2.1 Exact fields

| Order | Field | Exact type or value |
| ---: | --- | --- |
| 1 | `schemaVersion` | const `"chaos.host-witness-manifest/v2"` |
| 2 | `tag` | const `"HostWitnessManifest"` |
| 3 | `campaignId` | `CampaignIdV1` |
| 4 | `activeMarkerDigest` | `Sha256` |
| 5 | `campaignPromotionIntentSha256` | `Sha256` |
| 6 | `releaseManifestSha256` | `Sha256` |
| 7 | `runtimeImagePolicySha256` | `Sha256` |
| 8 | `releaseIdentity` | `ActiveMarkerReleaseIdentityV1` |
| 9 | `machineIdSha256` | `Sha256` |
| 10 | `bootId` | `BootIdV1` |
| 11 | `nodeUid` | `NodeUidV1` |
| 12 | `hostIncarnation` | `HostIncarnationV1` |
| 13 | `subject` | complete `SubjectIdentityV2`, restricted to `role:"HostWitness"`; its boot/node/incarnation fields also satisfy rows 10..12 |
| 14 | `subjectKey` | complete `AuthorityKeyV2`, restricted to `role:"HostWitness"` |
| 15 | `longLivedEnrollment` | complete `CanonicalBytesV2`, restricted to `schemaId:"chaos.long-lived-host-witness-enrollment/v2"` and `encoding:"CanonicalJson"` |
| 16 | `longLivedEnrollmentRoot` | complete `LongLivedEnrollmentRootV2`, restricted to `kind:"HostWitness"` |
| 17 | `provisioningAnchorSha256` | `Sha256` |
| 18 | `validity` | `ValidityWindowV2` |
| 19 | `hostWitnessManifestSha256` | `Sha256` |
| 20 | `hostWitnessSignature` | complete `SignatureV2`, restricted to role and key equal to `subjectKey` |

No field is optional or nullable.

### 2.2 Digest, signature, and trust joins

`hostWitnessManifestSha256 = D("cortexkit-chaos-host-witness-manifest-digest/v2", fields 1..18)`.

`hostWitnessSignature` signs `P("cortexkit-chaos-host-witness-manifest/v2", fields 1..19)`. Its role, key ID, canonical SPKI DER, SPKI digest, and algorithm equal `subjectKey` exactly.

The decoded `longLivedEnrollment` is the HostWitness `LongLivedEnrollmentRecordV2` arm. Its complete signed recipe subject/key, machine ID, boot ID, node UID, host incarnation, provisioning-anchor ID/generation/digest, provisioner-key digest, validity, receipt, resulting head, and record digest reproduce fields 9..18 and `longLivedEnrollmentRoot` exactly.

The manifest is not an independent digest-only trust root. The unique earlier `PreMarkerAuthorityBundleV2.hostPromotionAuthority` decodes the one full `HostPromotionAuthorityV2`; that authority contains the full provisioning anchor and the HostWitness witness/enrollment chain. Field 17 equals that full anchor's domain digest. The enrollment recipe's `provisionerKeyDigest`, provisioner signature role/key/SPKI/algorithm, anchor ID, and anchor generation resolve to the full anchor's one `HostPromotionProvisioner` Ed25519 key and generation. A missing bundle, digest-only anchor, alternate anchor, alternate provisioner key, or second authority rejects.

Campaign, marker, intent, release, and host fields equal the active marker, `CampaignPromotionIntentV2`, and manifest projections. `validity` is the exact intersection of the decoded HostPromotionAuthority validity, exclusive lease validity, HostWitness witness validity, and HostWitness enrollment validity: `notBeforeBoottime = max(all lower endpoints)` and `expiresAtBoottime = min(all expiries)`, with `notBeforeBoottime < expiresAtBoottime`. That non-empty interval must contain verification time while the same active marker remains current. The manifest carries no credential bytes, private key, caller keyring, or duplicate HostPromotionAuthority.

## 3. `CgroupEventsV2`

Classification: **design-amendment**.

A004 citation: §2.2 `ProcessDeathProofV2`, line 76, and its closed death-arm rule in line 90. A004 names `chaos.cgroup-events/v2` but defines no decoded shape. The following content is new normative closure.

Applicable cap: no direct cap; enclosing `cap.inner.process-death-proof` is inclusive 65,536 decoded bytes. The source read itself is additionally bounded by `ObservedByteLength128`.

### 3.1 Exact fields

| Order | Field | Exact type or value |
| ---: | --- | --- |
| 1 | `schemaVersion` | const `"chaos.cgroup-events/v2"` |
| 2 | `tag` | const `"CgroupEvents"` |
| 3 | `hierarchy` | const `"cgroup-v2"` |
| 4 | `cgroupMountRoot` | const `"/sys/fs/cgroup"` |
| 5 | `subjectCgroupPath` | `CgroupPathV2` |
| 6 | `subjectCgroupId` | `CgroupIdV2` |
| 7 | `eventsPath` | `CgroupPathV2` |
| 8 | `fileIdentity` | `StableFileIdentityV2`, restricted to `nodeType:"Regular"` |
| 9 | `fileObservationBefore` | `FileObservationV2` |
| 10 | `fileObservationAfter` | `FileObservationV2` |
| 11 | `observedByteLength` | `ObservedByteLength128` |
| 12 | `observedBytesSha256` | `Sha256` |
| 13 | `populated` | integer enum `0|1` |
| 14 | `frozen` | integer enum `0|1` |
| 15 | `observedAtBoottime` | `BoottimeNs` |
| 16 | `cgroupEventsSha256` | `Sha256` |

No field is optional or nullable, and there is no kernel-key map.

### 3.2 Source grammar, path derivation, and joins

The exact descriptor-read bytes are ASCII `populated <0|1>\nfrozen <0|1>\n`, with those keys exactly once in that order. Unknown keys, duplicates, missing or extra lines, whitespace drift, non-ASCII bytes, alternate integers, a missing final LF, or more than 128 bytes reject. `observedByteLength` and `observedBytesSha256` equal the exact source length and raw SHA-256.

`subjectCgroupPath` is the normalized cgroup namespace path already carried by `ProcessIdentityV2`; it is not a filesystem path under `/sys/fs/cgroup`. `eventsPath` is formed by joining the fixed mount root, every normalized component of `subjectCgroupPath`, and one final `cgroup.events` component. The root path joins as `/sys/fs/cgroup/cgroup.events`; every non-root path joins with exactly one slash between components. Dot components, dot-dot components, empty components, alternate mount roots, and direct appending to the namespace path reject.

Both file observations have stable identity equal to `fileIdentity`; node identity is stable across the bounded read. `subjectCgroupPath` and `subjectCgroupId` equal the enclosing `ProcessDeathProofV2.subject.process` fields exactly.

`cgroupEventsSha256 = D("cortexkit-chaos-cgroup-events-digest/v2", fields 1..15)`. There is no inner signature; the enclosing ProcessDeathProof HostWitness signature binds the complete `CanonicalBytesV2`. `deathKind:"CgroupEmpty"` requires non-null cgroup events, `populated:0`, and the exact subject join. Every other death arm requires `cgroupEvents:null`.

## 4. `ExecutorAdmittedDeclarationV2`

Classification: **design-amendment**.

A004 citation: §7.3 line 323 names the canonical declaration and its raw SHA-256; §7.2 lines 309..313 defines forbidden declaration classes. A004 supplies no declaration fields. The following content is new normative closure.

Applicable cap: no direct cap; enclosing `cap.ead.t3-pre-lease-evidence` is inclusive 131,072 decoded bytes.

### 4.1 Exact fields

| Order | Field | Exact type or value |
| ---: | --- | --- |
| 1 | `schemaVersion` | const `"chaos.executor-admitted-declaration/v2"` |
| 2 | `tag` | const `"ExecutorAdmittedDeclaration"` |
| 3 | `campaign` | `CampaignScopeV2` |
| 4 | `executor` | `PodExecutorIdentityV2` |
| 5 | `executorEpochId` | `Hex32` |
| 6 | `epochAdmission` | `AdmissionRecordPointerV2`, restricted to `ExecutorEpochAdmission` |
| 7 | `admission` | `AdmissionPointerV2` |
| 8 | `tokenRequestObservationSha256` | `Sha256` |
| 9 | `credentiallessAttestationSha256` | `Sha256` |
| 10 | `podSpecSha256` | `Sha256` |
| 11 | `imageManifestSha256` | `Sha256` |
| 12 | `ociConfigSha256` | `Sha256` |
| 13 | `commandSha256` | `Sha256` |
| 14 | `securityContextSha256` | `Sha256` |
| 15 | `preCredentialScanEvidenceSha256` | `Sha256` |
| 16 | `generationKeyFingerprintSha256` | `Sha256` |
| 17 | `decision` | const `"Admitted"` |
| 18 | `validity` | `ValidityWindowV2` |
| 19 | `executorAdmittedDeclarationSha256` | `Sha256` |

No field is optional or nullable.

### 4.2 Secret-free digest, authority, and T0/T1/T2 joins

`executorAdmittedDeclarationSha256 = D("cortexkit-chaos-executor-admitted-declaration-digest/v2", fields 1..18)`.

There is no inner signature. T2 is the signed and durable `ExecutorEpochAdmission` authority record. The current enrolled `ExecutorAdmissionVerifier` signature over T3 binds the exact declaration CanonicalBytes and raw SHA-256.

Field 8 is only the domain digest of the signed, secret-free T0 `TokenRequestResponseObservationV2`. It commits the request projection and expiration-only response-status projection. It is never token bytes, raw token-response bytes, a token hash, token-derived digest, HMAC, comparison result, or credential equality oracle.

Exact joins are:

1. T0's campaign, verifier authority, challenge, API server, ServiceAccount, audience, Pod UID, expiration, request/status projection digests, validity, and trailing digest reproduce T1/T2/T3 references.
2. T1's `tokenRequestObservationSha256` equals field 8; its campaign/executor/challenge, Pod bytes/digest, image-manifest and OCI-config bytes/digests, command digest, security-context digest, scan-evidence digest, validity, and trailing digest reproduce fields 3..4 and 8..15.
3. T2's signed recipe campaign, executor, computed epoch ID, marker-rooted admission, T0/T1 digests, generation-key fingerprint, validity, receipt position, source/file/term, resulting head, and record digest reproduce fields 3..9, 16, and 18 plus `epochAdmission` and `admission`.
4. T3's campaign, token binding, epoch pointer, executor, admission pointer, scan digest, generation-key binding, validity, and challenge equal this declaration and T0/T1/T2 exactly.

The admitted Pod forbids every environment, volume, argv/path, and automount class listed by a004 §7.2. The declaration contains no raw environment value, token, credential derivative, issue/consume/release fact, or future position.

## 5. `NetworkCompiledOutputV2`

Classification: **design-amendment**.

A004 citation: §2.4 line 120 names the output; §4 lines 229..237 requires native compilation to byte-reproduce the exact existing-v1 allowlist and forbidden members. A004 supplies no output shape. The following compact tuple is new normative closure.

Applicable cap: no direct cap; enclosing NetworkCompiled authority-record cap is inclusive 131,072 decoded bytes.

### 5.1 `NetworkCompiledArtifactV2`

| Order | Field | Exact type or value |
| ---: | --- | --- |
| 1 | `kind` | arm const `"NetworkAllowlist"` or `"NetworkForbidden"` |
| 2 | `schemaId` | allowlist arm const `"chaos.network-allowlist/v1"`; forbidden arm const `"chaos.network-forbidden/v1"` |
| 3 | `encoding` | const `"ExactSourceJson"` |
| 4 | `byteLength` | `U53` |
| 5 | `sha256` | `Sha256` |

Every artifact field is required and non-null. The two arms are closed.

### 5.2 Root fields

| Order | Field | Exact type or value |
| ---: | --- | --- |
| 1 | `schemaVersion` | const `"chaos.network-compiled-output/v2"` |
| 2 | `tag` | const `"NetworkCompiledOutput"` |
| 3 | `compilerId` | const `"CortexKitNativeNetworkCompilerV2"` |
| 4 | `compilerInputSchemaId` | const `"chaos.network-compiler-input/v1"` |
| 5 | `networkCompilerInputSha256` | `Sha256` |
| 6 | `controllerFirewallGeneration` | `PositiveU53` |
| 7 | `artifactCount` | const integer `2` |
| 8 | `artifacts` | exact two-item tuple; item 0 is the allowlist arm and item 1 is the forbidden arm; no additional item |
| 9 | `networkCompiledOutputSha256` | `Sha256` |

No field is optional or nullable.

`networkCompiledOutputSha256 = D("cortexkit-chaos-network-compiled-output-digest/v2", fields 1..8)`. There is no inner signature; the AdmissionSigner-signed NetworkCompiled recipe binds the complete output bytes.

Input digest and generation equal the exact parsed NetworkCompilerInput member. Artifact byte lengths and raw digests equal the separately transmitted exact-source NetworkAllowlist and NetworkForbidden members and their frame metadata. Native compilation from the exact input byte-reproduces both members. Parsed scenario, security profile, network class, wrong-identity probes, candidate universe, cardinalities, and generation agree across all three existing-v1 objects. No policy blob, rule map, artifact bytes, caller-selected compiler, or alternate encoding is embedded.

## 6. `OciSeccompProfileV2`

Classification: **design-amendment**.

A004 citation: §2.6 line 181 names the nested schema; §9 line 529 defines raw seccomp hashing. A004 contains no profile authority or normalized shape. Ruling `pm_739fb07c` authorizes only the closed pending observation below.

Applicable cap: no direct cap; enclosing `cap.ead.t1-credentialless-attestation` is inclusive 131,072 decoded bytes.

### 6.1 `OciSeccompSyscallGroupV2`

| Order | Field | Exact type or value |
| ---: | --- | --- |
| 1 | `groupId` | closed enum `"kill-process"|"errno"|"allow"` |
| 2 | `action` | paired const: `SCMP_ACT_KILL_PROCESS`, `SCMP_ACT_ERRNO`, or `SCMP_ACT_ALLOW` selected by `groupId` |
| 3 | `errnoRet` | errno arm: integer `1..4095`; other arms: const `null` |
| 4 | `syscalls` | array of 1..512 strings matching `^[a-z0-9_]+$`, strictly increasing by UTF-8 bytes and unique |

Every field is required. `errnoRet` is the only nullable field. The three discriminated arms are closed and permit no syscall argument predicates.

### 6.2 Root fields

| Order | Field | Exact type or value |
| ---: | --- | --- |
| 1 | `schemaVersion` | const `"chaos.oci-seccomp-profile/v2"` |
| 2 | `tag` | const `"OciSeccompProfile"` |
| 3 | `profileRole` | const `"Executor"` |
| 4 | `architecture` | const `"SCMP_ARCH_X86_64"` |
| 5 | `defaultAction` | const `"SCMP_ACT_ERRNO"` |
| 6 | `defaultErrnoRet` | const integer `1` |
| 7 | `sourceProfileSha256` | `Sha256` over exact observed descriptor-read source bytes |
| 8 | `syscallGroupCount` | integer `1..3`, equal to array length |
| 9 | `syscallGroups` | array of 1..3 `OciSeccompSyscallGroupV2` objects |
| 10 | `policyValidationStatus` | const `"PendingReviewedSeccompPolicy"` |
| 11 | `semanticAuthority` | const `false` |
| 12 | `ociSeccompProfileSha256` | `Sha256` |

No root field is optional or nullable. Groups have unique IDs and appear in the subsequence order `kill-process`, `errno`, `allow`. A syscall occurs in exactly one group. Unknown architectures/actions/groups, duplicates, wrong order, empty groups, argument predicates, flags, listeners, include/exclude selectors, annotations, and OCI extension fields reject.

`ociSeccompProfileSha256 = D("cortexkit-chaos-oci-seccomp-profile-digest/v2", fields 1..11)`.

`sourceProfileSha256` is only an observation of exact descriptor-read bytes. It is not a reviewed or approved policy digest. The T1 HostWitness signature binds this normalized observation only. Neither the raw digest, normalized digest, signature, `WithinCap`, nor successful schema validation is an EAD/bootstrap validity signal or policy approval.

The current doctrine has exactly one state: `PendingReviewedSeccompPolicy` with `semanticAuthority:false`. No third or intermediate state exists. `SeccompPolicyValidated` is a future separate authority result that requires a Helm/seccomp design and implementation GO, reviewed policy binding, rehashed successor, and explicit activation. Ruling `pm_739fb07c` authorizes only this deferred contract and does not authorize pending-to-validated conversion. Only the future Helm/seccomp gate may write `SeccompPolicyValidated`.

## 7. `RuntimeEnvironmentPairsV2`

Classification: **design-amendment**.

A004 citation: §2.6 line 193 names the wrapper; §7.2 line 309 lists seven permitted public environment names; §9 line 526 registers a raw name/value preimage. Ruling `pm_e654ee3a` supersedes raw-value carriage: exact raw values are transiently checked but never stored. This is new normative content, not an inference from field names.

Applicable cap: no direct cap; enclosing credentialless-attestation cap is inclusive 131,072 decoded bytes.

### 7.1 Closed names and classifications

| Name | Required classification |
| --- | --- |
| `HOME` | `HomeDirectory` |
| `PATH` | `ExecutableSearchPath` |
| `TERM` | `TerminalType` |
| `HOSTNAME` | `PodHostname` |
| `KUBERNETES_SERVICE_HOST` | `KubernetesServiceHost` |
| `KUBERNETES_SERVICE_PORT` | `KubernetesServicePort` |
| `KUBERNETES_SERVICE_PORT_HTTPS` | `KubernetesServicePortHttps` |

No other name or classification exists. The classification enum is exactly the seven values in the right column.

### 7.2 Exact transient-value predicates

Transient raw values are compared as bytes before hashing, overwrite, and `clearenv`. They are never fields in `RuntimeEnvironmentPairV2` or its wrapper. Every expected source below is already authenticated by T0 or T1; this section adds no root and permits no caller default.

| Live name | Exact expected-value source and predicate |
| --- | --- |
| `HOME` | Select the unique public `HOME` Env entry from the exact admitted/reviewed OCI config bytes whose raw SHA-256 is T1 `ociConfigSha256`; when selected, the live value is byte-equal to that entry's value. |
| `PATH` | Select the unique public `PATH` Env entry from the same T1-bound OCI config; when selected, the live value is byte-equal to that entry's value. |
| `TERM` | Select the unique public `TERM` Env entry from the same T1-bound OCI config; when selected, the live value is byte-equal to that entry's value. |
| `HOSTNAME` | The live value is byte-equal to the effective hostname in the exact admitted T1 Pod bytes/digest: `spec.hostname` when present, otherwise `metadata.name`. |
| `KUBERNETES_SERVICE_HOST` | The live value is byte-equal to T0's signed, secret-free `KubernetesApiServerV2.endpointHost`. |
| `KUBERNETES_SERVICE_PORT` | The live value is byte-equal to the canonical unsigned-decimal representation of T0 `KubernetesApiServerV2.endpointPort`, with no leading zero. |
| `KUBERNETES_SERVICE_PORT_HTTPS` | The live value is byte-equal to the same canonical unsigned-decimal T0 endpoint port; the two stored port rows therefore have equal `valueSha256` when both are present. |

An OCI Env entry is parsed at the first `=` into an exact name and remaining value bytes. For each of `HOME`, `PATH`, and `TERM`, exactly zero or one matching public entry is permitted. A duplicate name, malformed entry, alternate OCI config, or ambiguous projection rejects. If the admitted OCI config has no matching entry, the corresponding live name must be absent.

The T1 Pod projection must contain one unambiguous effective-hostname source. Duplicate JSON members, simultaneous interpretations, a malformed `spec.hostname`, or a missing/malformed fallback `metadata.name` reject. No source other than the exact T1 Pod bytes may establish `HOSTNAME`.

The Kubernetes host and port derive only from the exact signed T0 observation. The port representation is base-10 ASCII for the nonnegative `endpointPort` integer, with no sign or whitespace; zero is exactly `0`, and every positive value has no leading zero. No Service environment, DNS lookup, process default, chart value, or caller input may substitute for the T0 host or port.

The seven live names are individually optional. If an expected source is absent, the live name must be absent. Any other live environment name or stored row rejects. Live OCI and bounded `/proc/self/environ` pairs must be byte-identical before the exact value bytes are hashed.

### 7.3 `RuntimeEnvironmentPairV2`

| Order | Field | Exact type |
| ---: | --- | --- |
| 1 | `name` | one closed name from §7.1 |
| 2 | `valueSha256` | `Sha256`, lower-case SHA-256 of the exact transient raw value bytes after §7.2 succeeds |
| 3 | `classification` | the one name-selected enum from §7.1 |

Every field is required and non-null. No raw value, encoded value, length-prefixed value, value preview, allowlisted value, or value-derived equality field exists.

### 7.4 Root fields

| Order | Field | Exact type or value |
| ---: | --- | --- |
| 1 | `schemaVersion` | const `"chaos.runtime-environment-pairs/v2"` |
| 2 | `tag` | const `"RuntimeEnvironmentPairs"` |
| 3 | `pairCount` | integer `0..7`, equal to array length |
| 4 | `expectedRawValueAllowlistCount` | const integer `0` |
| 5 | `pairs` | array of 0..7 `RuntimeEnvironmentPairV2` rows |
| 6 | `pairsSha256` | `Sha256` |
| 7 | `runtimeEnvironmentPairsSha256` | `Sha256` |

Rows are strictly increasing by UTF-8 bytes of `name`; duplicate names reject. `pairsSha256 = D("cortexkit-chaos-aimock-runtime-environment-pair-vector/v2", {pairCount,pairs})`. `runtimeEnvironmentPairsSha256 = D("cortexkit-chaos-aimock-runtime-environment-pairs-digest/v2", fields 1..6)`.

`RuntimeEnvironmentWitnessV2.preClearSha256` equals `runtimeEnvironmentPairsSha256`. The CanonicalBytes raw SHA-256 independently commits the complete wrapper bytes. There is no inner signature; T1 binds the wrapper. Hashes are evidence commitments, not credential comparisons. The expected raw-value allowlist is empty by construction.

## 8. `HostBootstrapBranchWitnessV2`

Classification: **design-clarification**.

A004 citation: §8 line 359 enumerates the Genesis fields and says exactly which fields Supersession substitutes; §9 lines 436..437 and 512 already fix signature and digest domains. The following union makes the already stated two arms mechanically closed without adding a third branch kind.

Applicable cap: existing `cap.frame.branch-witness`, inclusive 196,608 decoded bytes.

### 8.1 Genesis arm

Required ordered fields are:

1. `schemaVersion:"chaos.host-bootstrap-branch-witness/v2"`;
2. `tag:"HostBootstrapBranchWitness"`;
3. `branchKind:"Genesis"`;
4. `subjectAuthority:EnrollmentStatusPointerV2`;
5. `activationAuthority:AdmissionRecordPointerV2` restricted to `EnrollmentActivated`;
6. `branchSha256:Sha256`;
7. `runnerSignature:SignatureV2` restricted to Runner;
8. `hostWitnessSignature:SignatureV2` restricted to HostWitness.

`predecessorAuthority`, `replacementAuthority`, and `supersessionAuthority` are forbidden, not nullable.

### 8.2 Supersession arm

Required ordered fields are:

1. `schemaVersion:"chaos.host-bootstrap-branch-witness/v2"`;
2. `tag:"HostBootstrapBranchWitness"`;
3. `branchKind:"Supersession"`;
4. `predecessorAuthority:EnrollmentStatusPointerV2`;
5. `replacementAuthority:EnrollmentStatusPointerV2`;
6. `supersessionAuthority:AdmissionRecordRefV2` restricted to `SubjectReplaced`;
7. `branchSha256:Sha256`;
8. `runnerSignature:SignatureV2` restricted to Runner;
9. `hostWitnessSignature:SignatureV2` restricted to HostWitness.

`subjectAuthority` and `activationAuthority` are forbidden, not nullable.

For each arm, `branchSha256 = D("cortexkit-chaos-bootstrap-branch-witness-digest/v2", fields before branchSha256)`. Runner and HostWitness sign those fields plus `branchSha256` under their existing role-selected branch domains. Genesis subject status is the first Active status established by its activation record. Supersession predecessor and replacement have the same subject role and campaign; the predecessor is the exact replaced subject, the replacement is the exact new Active subject, and the signed `SubjectReplaced` action reproduces both identities/keys/enrollment IDs and current admission stream. No status pointer or authority record may select the other arm, and no third arm exists.

## 9. `RunnerExportAuditRecipeV2`

Classification: **design-amendment**.

A004 citation: §2.4 line 136 permits an optional non-authoritative Runner export audit containing only transported-record SHA-256 plus a runner session receipt; §2.5 lines 157..161 includes `ExportAudit` and the dedicated export-audit ledger but defines no signed recipe. The following content supplies the missing local recipe and discriminator target.

Applicable cap: new `cap.inner.runner-export-audit-recipe`, inclusive 32,768 decoded bytes. The object is compact, carries no transported record bytes, and has no BootstrapFrame route. The cap widens no frame or aggregate cap. Before activation, schema/F2 work must prove the exact worst case plus 32,768/32,769 boundary behavior; this amendment does not claim that proof.

### 9.1 Exact fields

| Order | Field | Exact type or value |
| ---: | --- | --- |
| 1 | `schemaVersion` | const `"chaos.runner-export-audit-recipe/v2"` |
| 2 | `tag` | const `"RunnerExportAuditRecipe"` |
| 3 | `transportedRecordSha256` | `Sha256` of the exact transported `AdmissionAuthorityRecordV2` bytes |
| 4 | `runnerSessionReceipt` | `RunnerLedgerReceiptV2`, restricted to `ledgerId:"bootstrap-session.v2.jsonl"` |
| 5 | `exportAuditRecipeSha256` | `Sha256` |
| 6 | `runnerSignature` | `SignatureV2`, restricted to the Runner key established by the session authority |

Every field is required and non-null. No other field exists.

`exportAuditRecipeSha256 = D("cortexkit-chaos-runner-export-audit-recipe-digest/v2", fields 1..4)`. `runnerSignature` signs `P("cortexkit-chaos-runner-export-audit/v2", fields 1..5)` under the existing export-audit domain.

`runnerSessionReceipt` is the exact fsynced session receipt that authorized transport. The transported record's campaign scope remains bound only through the exact `AdmissionAuthorityRecordV2` and the session authority selected by that receipt; the recipe adds no campaign field or alternate scope.

The outer `RunnerDurableRecordV2` exclusively owns export-ledger genesis/predecessor validation, its `bootstrap-export-audit.v2.jsonl` receipt and resulting head, payload/frame hashes, record digest, and head transition. Its `recordKind` is `ExportAudit`, and its `signedRecipe.schemaId` is `chaos.runner-export-audit-recipe/v2`.

The registration is runner-ledger-local: `frameKind:null`, no allowed frame kind, no dispatch route, and no future transport surface. The recipe stores neither transported bytes nor an admission receipt/head alias. It is non-authoritative and is excluded from EAD verifier, private-view, lifecycle, and admission signature preimages.

## 10. Deferred authority doctrine

The two deferred contracts are independent and fail closed:

1. SelectedValues remains exactly governed by `pm_01825a7a`, `SyntaxValidatedPendingChart`, and `semanticAuthority:false`.
2. OciSeccompProfile remains exactly governed by `pm_739fb07c`, `PendingReviewedSeccompPolicy`, and `semanticAuthority:false`.

Neither ruling authorizes conversion. SelectedValues conversion belongs only to a future Helm/chart GO. Seccomp conversion belongs only to a future Helm/seccomp GO, and only that future gate may write `SeccompPolicyValidated`. A parser, generator, T1 signer, runtime observation, or bootstrap/EAD producer cannot self-promote either state.

## 11. Consequence

This amendment authorizes only a docs/catalog/cap/index successor and later exact schema synthesis from that successor. It does not create `schema-definitions.v1.json`, generated schemas, parser behavior, runtime authority, EAD validity, or production integration. Those remain separate reviewed gates.
