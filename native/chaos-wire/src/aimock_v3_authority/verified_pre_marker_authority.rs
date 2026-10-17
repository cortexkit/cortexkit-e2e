use super::*;

const MAX_PRE_MARKER_AUTHORITY_BUNDLE_BYTES: usize = 1024 * 1024;
const MAX_ADMISSION_RECORD_BYTES: usize = 256 * 1024;
const MAX_ADMISSION_SIGNED_FRAME_BYTES: usize = 256 * 1024;
const MAX_ADMISSION_RECIPE_BYTES: usize = 256 * 1024;
const MAX_DECLARED_LIFECYCLE_BYTES: usize = 32 * 1024;
const PRE_MARKER_AUTHORITY_BUNDLE_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-pre-marker-authority-bundle-digest/v2";
const FENCE_ACQUISITION_RECIPE_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-admission-fence-acquisition-recipe-digest/v2";
const FENCE_ACQUISITION_RUNNER_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-admission-fence-acquisition-runner/v2";
const FENCE_ACQUISITION_HOST_WITNESS_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-admission-fence-acquisition-host-witness/v2";
const HOST_LEASE_ACQUIRED_RUNNER_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-admission-host-lease-acquired-runner/v2";
const HOST_LEASE_ACQUIRED_HOST_WITNESS_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-admission-host-lease-acquired-host-witness/v2";
const CAMPAIGN_CA_CREATED_RUNNER_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-admission-campaign-ca-created-runner/v2";
const CAMPAIGN_CA_CREATED_HOST_WITNESS_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-admission-campaign-ca-created-host-witness/v2";
const CAMPAIGN_CA_CREATED_POP_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-admission-campaign-ca-created-pop/v2";
const ADMISSION_SIGNER_CREATED_CAMPAIGN_CA_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-admission-admission-signer-created-campaign-ca/v2";
const ADMISSION_SIGNER_CREATED_POP_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-admission-admission-signer-created-pop/v2";
const CAPABILITY_EVALUATED_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-admission-capability-evaluated/v2";
const NETWORK_COMPILED_SIGNATURE_DOMAIN: &str = "cortexkit-chaos-admission-network-compiled/v2";
const CAMPAIGN_DECLARED_SIGNATURE_DOMAIN: &str = "cortexkit-chaos-admission-campaign-declared/v2";
const ADMISSION_AUTHORITY_FILE_IDENTITY_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-admission-authority-file-identity-digest/v2";
const ADMISSION_AUTHORITY_HEAD_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-admission-authority-head-digest/v2";
const ADMISSION_AUTHORITY_RECORD_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-admission-authority-record-digest/v2";
const PRE_MARKER_AUTHORITY_BUNDLE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/pre-marker-authority-bundle.v2.schema.json"
));
const ADMISSION_AUTHORITY_RECORD_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/admission-authority-record.v2.schema.json"
));
const ADMISSION_AUTHORITY_SIGNED_FRAME_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/admission-authority-signed-frame.v2.schema.json"
));
const FENCE_ACQUISITION_RECIPE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/fence-acquisition-recipe.v2.schema.json"
));
const HOST_LEASE_ACQUIRED_RECIPE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/host-lease-acquired-recipe.v2.schema.json"
));
const CAMPAIGN_CA_CREATED_RECIPE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/campaign-ca-created-recipe.v2.schema.json"
));
const ADMISSION_SIGNER_CREATED_RECIPE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/admission-signer-created-recipe.v2.schema.json"
));
const CAPABILITY_EVALUATED_RECIPE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/capability-evaluated-recipe.v2.schema.json"
));
const NETWORK_COMPILED_RECIPE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/network-compiled-recipe.v2.schema.json"
));
const CAMPAIGN_DECLARED_RECIPE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/campaign-declared-recipe.v2.schema.json"
));
const CAMPAIGN_LIFECYCLE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/campaign-lifecycle.v1.schema.json"
));

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum VerifiedFenceRejectionCode {
    RecordReferenceMismatch,
    RecordKindMismatch,
    RecipeSchemaViolation,
    RecipeDigestMismatch,
    HolderRoleMismatch,
    HolderKeyRoleMismatch,
    AuthorityJoinMismatch,
    ReceiptJoinMismatch,
    ValidityMismatch,
    SignatureSetMismatch,
    SignatureKeyMismatch,
    SignatureInvalid,
}

#[derive(Debug)]
pub(super) struct VerifiedFenceRejection {
    pub(super) code: VerifiedFenceRejectionCode,
    detail: String,
}

fn fence_rejection(
    code: VerifiedFenceRejectionCode,
    detail: impl Into<String>,
) -> VerifiedFenceRejection {
    VerifiedFenceRejection {
        code,
        detail: detail.into(),
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum PreMarkerAuthorityBundleRejectionCode {
    FrameMissing,
    FrameBindingMismatch,
    SizeLimitExceeded,
    InvalidJson,
    DuplicateJsonKey,
    LoneSurrogate,
    CanonicalJsonMismatch,
    SchemaVersionMismatch,
    TagMismatch,
    SchemaViolation,
    CanonicalBytesMismatch,
    ActiveMarkerDigestMismatch,
    CampaignPromotionIntentMismatch,
    RecordKindMismatch,
    PositionVectorMismatch,
    MarkerPositionMismatch,
    AuthorityScopeMismatch,
    PositionOrderMismatch,
    DeclaredLifecycleMismatch,
    BundleDigestMismatch,
    MarkerRootedSignatureSetMismatch,
    CampaignCaMarkerKeyMismatch,
    CampaignCaSignatureInvalid,
    AdmissionSignerMarkerKeyMismatch,
    AdmissionSignerSignatureInvalid,
    RecipeSchemaViolation,
    AnchorRootedSignatureSetMismatch,
    AnchorRootedSignatureKeyMismatch,
    AnchorRootedSignatureInvalid,
    HostPromotionAuthorityConvergenceMismatch,
    ExclusiveLeaseConvergenceMismatch,
    AdmissionAuthorityConvergenceMismatch,
    ValidityConvergenceMismatch,
    MarkerCampaignIdIntentMismatch,
    MarkerHostLeaseIdIntentMismatch,
    MarkerHostIncarnationIntentMismatch,
    MarkerRootGenerationIntentMismatch,
    MarkerReleaseManifestIntentMismatch,
    MarkerRuntimeImagePolicyIntentMismatch,
    MarkerReleaseIdentityIntentMismatch,
    LeaseIdIntentMismatch,
    LeaseMachineIdIntentMismatch,
    LeaseBootIdIntentMismatch,
    LeaseNodeUidIntentMismatch,
    LeaseHostIncarnationIntentMismatch,
    LeaseRootGenerationIntentMismatch,
    LeaseMachineIdSubjectMismatch,
    LeaseBootIdSubjectMismatch,
    LeaseNodeUidSubjectMismatch,
    LeaseHostIncarnationSubjectMismatch,
}

#[derive(Debug)]
pub(super) struct PreMarkerAuthorityBundleRejection {
    pub(super) code: PreMarkerAuthorityBundleRejectionCode,
    detail: String,
}

fn bundle_rejection(
    code: PreMarkerAuthorityBundleRejectionCode,
    detail: impl Into<String>,
) -> PreMarkerAuthorityBundleRejection {
    PreMarkerAuthorityBundleRejection {
        code,
        detail: detail.into(),
    }
}

#[derive(Debug)]
pub(super) enum PreMarkerAuthorityVerificationRejection {
    Bundle(PreMarkerAuthorityBundleRejection),
    Fence(VerifiedFenceRejection),
    HostPromotionAuthority(HostPromotionAuthorityVerificationRejection),
    HostPromotionLedgerAcquisition(HostPromotionLedgerAcquisitionRejection),
    ActiveCampaignMarker(ActiveCampaignMarkerRejection),
}

struct AdmissionAuthorityReceiptV2(Value);
struct AdmissionAuthorityHeadV2(Value);
struct SubjectIdentityV2(Value);
struct AuthorityKeyV2(Value);

struct ValidityWindowV2 {
    not_before_boottime: u64,
    expires_at_boottime: u64,
}

struct FenceRecordRefV2 {
    authority: AdmissionRecordRefV2,
    recipe_sha256: Sha256,
    executor_term: u64,
    holder: SubjectIdentityV2,
    holder_key: AuthorityKeyV2,
    validity: ValidityWindowV2,
}

/// A fence capability exists only after its record, receipt, authority joins, and signatures verify.
pub(super) struct VerifiedFence {
    fence: FenceRecordRefV2,
    receipt: AdmissionAuthorityReceiptV2,
    head: AdmissionAuthorityHeadV2,
    executor_term: u64,
    holder: SubjectIdentityV2,
    holder_key: AuthorityKeyV2,
    validity: ValidityWindowV2,
}

impl VerifiedFence {
    pub(super) fn authority_record_sha256_hex(&self) -> String {
        hex::encode(self.fence.authority.record_sha256.0)
    }
}

#[derive(Debug)]
struct MarkerAuthorityPositionEntryV2(Value);

/// Stores the exact payload after its marker digest and host authority have been verified.
pub(super) struct PreMarkerAuthorityBundleV2 {
    exact_bytes: CanonicalBytesV2<
        PreMarkerAuthorityBundleFrameV2,
        CanonicalJsonV2,
        VerifiedPreMarkerAuthorityBundleFrame,
    >,
    active_marker_digest: Sha256,
    campaign_promotion_intent_sha256: Sha256,
    host_promotion_authority: CanonicalBytesV2<
        HostPromotionAuthorityV2,
        CanonicalJsonV2,
        VerifiedHostPromotionAuthoritySignatures,
    >,
    fence: AdmissionRecordRefV2,
    host_lease_acquired: AdmissionRecordRefV2,
    campaign_ca_created: AdmissionRecordRefV2,
    admission_signer_created: AdmissionRecordRefV2,
    capability_evaluated: AdmissionRecordRefV2,
    network_compiled: AdmissionRecordRefV2,
    campaign_declared: AdmissionRecordRefV2,
    declared_lifecycle: CanonicalBytesV2<DeclaredCampaignLifecycleV1OneEntry, CanonicalJsonV2>,
    position_vector: [MarkerAuthorityPositionEntryV2; 7],
    pre_marker_authority_bundle_sha256: Sha256,
}

impl PreMarkerAuthorityBundleV2 {
    pub(super) fn sidecar_signing_key_enrollment_public_keys(
        &self,
    ) -> SidecarSigningKeyEnrollmentPublicKeys {
        self.host_promotion_authority
            .verified_projection
            .ledger_chains
            .enrollment
            .sidecar_signing_key_enrollment_public_keys()
    }

    pub(super) fn verified_epoch_frame(
        &self,
    ) -> CanonicalBytesV2<
        PreMarkerAuthorityBundleFrameV2,
        CanonicalJsonV2,
        VerifiedPreMarkerAuthorityBundleFrame,
    > {
        CanonicalBytesV2 {
            bytes: self.exact_bytes.bytes.clone(),
            verified_projection: VerifiedPreMarkerAuthorityBundleFrame,
            binding: PhantomData,
        }
    }

    pub(super) fn verified_epoch_frame_sha256(&self) -> Sha256 {
        Sha256(Sha256Hasher::digest(&self.exact_bytes.bytes).into())
    }

    /// The verified `CampaignDeclared` receipt's `headSha256`: the campaign's admission
    /// reference, fixed before the active-campaign marker is written. Later records that
    /// name the campaign's admission head must carry this value.
    pub(super) fn admission_head_sha256(&self) -> &Value {
        &self.campaign_declared.receipt["headSha256"]
    }

    pub(super) fn verified_declared_lifecycle(
        &self,
    ) -> CanonicalBytesV2<DeclaredCampaignLifecycleV1OneEntry, CanonicalJsonV2> {
        CanonicalBytesV2 {
            bytes: self.declared_lifecycle.bytes.clone(),
            verified_projection: (),
            binding: PhantomData,
        }
    }

    /// Resolves the bundle's CampaignDeclared pointer against the verified admission replay.
    ///
    /// Bundle verification requires this pointer to refer to the seventh record and to match the
    /// declared campaign lifecycle and active marker. Replay resolution then checks that the
    /// pointer identifies exact retained record bytes from the verified descriptor snapshot.
    pub(super) fn verified_campaign_declared(
        &self,
        replay: &VerifiedAdmissionAuthorityReplay,
    ) -> Result<VerifiedAdmissionRecordRefV2, AdmissionRecordResolutionRejection> {
        let pointer = AdmissionRecordPointerV2 {
            record_sha256: Sha256(self.campaign_declared.record_sha256.0),
            receipt: self.campaign_declared.receipt.clone(),
            head: self.campaign_declared.head.clone(),
            position: self.campaign_declared.position.clone(),
        };
        resolve_admission_record(&pointer, replay)
    }

    #[cfg(test)]
    pub(super) fn ead_pre_marker_pointer(&self, bundle_frame_sha256: &str) -> Value {
        let scope = &self.campaign_declared.position;
        json!({
            "schemaVersion": "chaos.pre-marker-authority-pointer/v2",
            "tag": "PreMarkerAuthorityPointer",
            "bundleFrameSha256": bundle_frame_sha256,
            "bundleSha256": hex::encode(self.pre_marker_authority_bundle_sha256.0),
            "activeMarkerDigest": hex::encode(self.active_marker_digest.0),
            "sourceId": scope["sourceId"],
            "ledgerFile": ADMISSION_AUTHORITY_LEDGER_FILE,
            "fileId": scope["fileId"],
            "executorTerm": scope["executorTerm"],
            "campaignPromotionIntentSha256": hex::encode(self.campaign_promotion_intent_sha256.0),
            "hostLeaseAcquiredPosition": self.host_lease_acquired.position,
            "campaignCaCreatedPosition": self.campaign_ca_created.position,
            "admissionSignerCreatedPosition": self.admission_signer_created.position,
            "capabilityEvaluatedPosition": self.capability_evaluated.position,
            "networkCompiledPosition": self.network_compiled.position,
            "admissionPosition": self.campaign_declared.position,
            "admissionHeadSha256": self.campaign_declared.head["headSha256"],
        })
    }

    pub(super) fn matches_ead_pre_marker_pointer(
        &self,
        pointer: &Value,
        bundle_frame_sha256: &str,
    ) -> bool {
        let positions = [
            (
                "hostLeaseAcquiredPosition",
                &self.host_lease_acquired.position,
            ),
            (
                "campaignCaCreatedPosition",
                &self.campaign_ca_created.position,
            ),
            (
                "admissionSignerCreatedPosition",
                &self.admission_signer_created.position,
            ),
            (
                "capabilityEvaluatedPosition",
                &self.capability_evaluated.position,
            ),
            ("networkCompiledPosition", &self.network_compiled.position),
            ("admissionPosition", &self.campaign_declared.position),
        ];
        let scope = &self.campaign_declared.position;
        pointer.get("bundleFrameSha256").and_then(Value::as_str) == Some(bundle_frame_sha256)
            && pointer.get("bundleSha256").and_then(Value::as_str)
                == Some(hex::encode(self.pre_marker_authority_bundle_sha256.0).as_str())
            && pointer.get("activeMarkerDigest").and_then(Value::as_str)
                == Some(hex::encode(self.active_marker_digest.0).as_str())
            && pointer
                .get("campaignPromotionIntentSha256")
                .and_then(Value::as_str)
                == Some(hex::encode(self.campaign_promotion_intent_sha256.0).as_str())
            && pointer.get("admissionHeadSha256") == self.campaign_declared.head.get("headSha256")
            && pointer.get("sourceId") == scope.get("sourceId")
            && pointer.get("fileId") == scope.get("fileId")
            && pointer.get("executorTerm") == scope.get("executorTerm")
            && positions
                .iter()
                .all(|(field, position)| pointer.get(*field) == Some(*position))
    }

    pub(super) fn into_active_marker_digest(self) -> Sha256 {
        self.active_marker_digest
    }
}

struct DecodedCanonicalBytes {
    bytes: Vec<u8>,
    value: Value,
}

struct ParsedAdmissionRecordRef {
    reference: AdmissionRecordRefV2,
    signed_frame_bytes: Vec<u8>,
    signed_frame: Value,
    signed_recipe: Value,
}

fn sha256_value(
    value: &Value,
    field_name: &str,
) -> Result<Sha256, PreMarkerAuthorityBundleRejection> {
    let text = value
        .get(field_name)
        .and_then(Value::as_str)
        .ok_or_else(|| {
            bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
                format!("{field_name} is not a SHA-256 string"),
            )
        })?;
    let bytes = hex::decode(text).map_err(|_| {
        bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
            format!("{field_name} is not lowercase hexadecimal"),
        )
    })?;
    let bytes: [u8; 32] = bytes.try_into().map_err(|_| {
        bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
            format!("{field_name} is not 32 bytes"),
        )
    })?;
    Ok(Sha256(bytes))
}

fn strict_bundle_json(bytes: &[u8]) -> Result<Value, PreMarkerAuthorityBundleRejection> {
    if bytes.is_empty() || bytes.len() > MAX_PRE_MARKER_AUTHORITY_BUNDLE_BYTES {
        return Err(bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::SizeLimitExceeded,
            "PreMarkerAuthorityBundle exceeds its 1 MiB decoded cap",
        ));
    }
    match canonicalize_bootstrap_v2_for_parity(
        bytes,
        BootstrapV2SourceFormatForParity::CanonicalJson,
    ) {
        BootstrapV2CanonicalizationResultForParity::Canonicalized {
            canonical_bytes, ..
        } => {
            if canonical_bytes != bytes {
                return Err(bundle_rejection(
                    PreMarkerAuthorityBundleRejectionCode::CanonicalJsonMismatch,
                    "PreMarkerAuthorityBundle is not byte-equal to CanonicalJsonV2",
                ));
            }
            serde_json::from_slice(bytes).map_err(|error| {
                bundle_rejection(
                    PreMarkerAuthorityBundleRejectionCode::InvalidJson,
                    format!("PreMarkerAuthorityBundle JSON cannot be parsed: {error}"),
                )
            })
        }
        BootstrapV2CanonicalizationResultForParity::Rejected { error, .. } => {
            let code = match error.code {
                BootstrapV2ParityErrorCode::DuplicateJsonKey => {
                    PreMarkerAuthorityBundleRejectionCode::DuplicateJsonKey
                }
                BootstrapV2ParityErrorCode::JsonForbiddenLoneSurrogate => {
                    PreMarkerAuthorityBundleRejectionCode::LoneSurrogate
                }
                _ => PreMarkerAuthorityBundleRejectionCode::InvalidJson,
            };
            Err(bundle_rejection(
                code,
                format!(
                    "PreMarkerAuthorityBundle JSON parser rejected with {:?}",
                    error.code
                ),
            ))
        }
    }
}

fn assert_closed_schema(
    value: &Value,
    schema_source: &str,
    code: PreMarkerAuthorityBundleRejectionCode,
    label: &str,
) -> Result<(), PreMarkerAuthorityBundleRejection> {
    let schema: Value = serde_json::from_str(schema_source).map_err(|error| {
        bundle_rejection(code, format!("{label} schema cannot be parsed: {error}"))
    })?;
    let validator = jsonschema::draft7::new(&schema).map_err(|error| {
        bundle_rejection(code, format!("{label} schema cannot compile: {error}"))
    })?;
    let errors = validator
        .iter_errors(value)
        .map(|error| format!("{} {error}", error.instance_path()))
        .collect::<Vec<_>>();
    if !errors.is_empty() {
        return Err(bundle_rejection(
            code,
            format!("{label} violates its closed schema: {}", errors.join("; ")),
        ));
    }
    Ok(())
}

fn decode_canonical_bytes(
    wrapper: &Value,
    expected_schema_id: &str,
    maximum: usize,
    label: &str,
) -> Result<DecodedCanonicalBytes, PreMarkerAuthorityBundleRejection> {
    let mismatch = |detail: String| {
        bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::CanonicalBytesMismatch,
            format!("{label} {detail}"),
        )
    };
    if wrapper.get("schemaVersion").and_then(Value::as_str) != Some("chaos.canonical-bytes/v2")
        || wrapper.get("schemaId").and_then(Value::as_str) != Some(expected_schema_id)
        || wrapper.get("encoding").and_then(Value::as_str) != Some("CanonicalJson")
    {
        return Err(mismatch(format!(
            "does not bind {expected_schema_id} as CanonicalJson"
        )));
    }
    let encoded = wrapper
        .get("bytesBase64")
        .and_then(Value::as_str)
        .ok_or_else(|| mismatch("has no bytesBase64 string".to_owned()))?;
    let bytes = BASE64
        .decode(encoded)
        .map_err(|_| mismatch("bytes are not base64".to_owned()))?;
    if BASE64.encode(&bytes) != encoded {
        return Err(mismatch("bytes are not canonical base64".to_owned()));
    }
    if bytes.is_empty() || bytes.len() > maximum {
        return Err(mismatch(format!("decoded length exceeds {maximum} bytes")));
    }
    if wrapper.get("byteLength").and_then(Value::as_u64) != u64::try_from(bytes.len()).ok()
        || wrapper.get("sha256").and_then(Value::as_str) != Some(digest(&bytes).as_str())
    {
        return Err(mismatch(
            "byteLength or sha256 does not match the decoded bytes".to_owned(),
        ));
    }
    let value = match canonicalize_bootstrap_v2_for_parity(
        &bytes,
        BootstrapV2SourceFormatForParity::CanonicalJson,
    ) {
        BootstrapV2CanonicalizationResultForParity::Canonicalized {
            canonical_bytes, ..
        } if canonical_bytes == bytes => serde_json::from_slice(&bytes)
            .map_err(|error| mismatch(format!("JSON cannot be parsed: {error}")))?,
        _ => return Err(mismatch("bytes are not CanonicalJsonV2".to_owned())),
    };
    Ok(DecodedCanonicalBytes { bytes, value })
}

fn value_without_fields(
    value: &Value,
    field_names: &[&str],
    code: PreMarkerAuthorityBundleRejectionCode,
    label: &str,
) -> Result<Value, PreMarkerAuthorityBundleRejection> {
    let mut fields = value.as_object().cloned().ok_or_else(|| {
        bundle_rejection(code, format!("{label} digest preimage is not an object"))
    })?;
    for field_name in field_names {
        fields.remove(*field_name);
    }
    Ok(Value::Object(fields))
}

fn parse_admission_record_ref(
    value: &Value,
    expected_kind: &str,
    verify_fence_schemas: bool,
) -> Result<ParsedAdmissionRecordRef, PreMarkerAuthorityBundleRejection> {
    let record_wrapper = value.get("record").ok_or_else(|| {
        bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
            format!("{expected_kind} reference omits record bytes"),
        )
    })?;
    let record = decode_canonical_bytes(
        record_wrapper,
        "chaos.admission-authority-record/v2",
        MAX_ADMISSION_RECORD_BYTES,
        expected_kind,
    )?;
    assert_closed_schema(
        &record.value,
        ADMISSION_AUTHORITY_RECORD_SCHEMA,
        PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
        "AdmissionAuthorityRecord",
    )?;
    if record.value.get("recordKind").and_then(Value::as_str) != Some(expected_kind) {
        return Err(bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::RecordKindMismatch,
            format!("{expected_kind} reference contains a different record kind"),
        ));
    }
    let record_digest_preimage = value_without_fields(
        &record.value,
        &["recordSha256"],
        PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
        "AdmissionAuthorityRecord",
    )?;
    let expected_record_digest = domain_digest(
        ADMISSION_AUTHORITY_RECORD_DIGEST_DOMAIN,
        &record_digest_preimage,
    )
    .map_err(|error| {
        bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
            error.0,
        )
    })?;
    if record.value.get("recordSha256").and_then(Value::as_str)
        != Some(expected_record_digest.as_str())
        || value.get("recordSha256").and_then(Value::as_str)
            != Some(expected_record_digest.as_str())
        || value.get("receipt") != record.value.get("receipt")
        || value.get("head") != record.value.get("resultingHead")
        || value.get("position")
            != record
                .value
                .get("receipt")
                .and_then(|receipt| receipt.get("position"))
    {
        return Err(bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
            format!(
                "{expected_kind} reference does not reproduce record, receipt, head, and position"
            ),
        ));
    }
    let signed_frame_wrapper = record.value.get("signedFrame").ok_or_else(|| {
        bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
            format!("{expected_kind} record omits signedFrame"),
        )
    })?;
    let signed_frame = decode_canonical_bytes(
        signed_frame_wrapper,
        "chaos.admission-authority-signed-frame/v2",
        MAX_ADMISSION_SIGNED_FRAME_BYTES,
        "AdmissionAuthoritySignedFrame",
    )?;
    if signed_frame.value.get("recordKind").and_then(Value::as_str) != Some(expected_kind) {
        return Err(bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::RecordKindMismatch,
            format!("{expected_kind} signed frame contains a different record kind"),
        ));
    }
    let _ = verify_fence_schemas;
    // The FenceAcquisition recipe is checked against its closed schema by `verify_fence`, so a
    // malformed fence recipe is reported as a fence rejection. The schema of every other
    // pre-marker recipe is checked below, as a bundle rejection.
    let (expected_recipe_schema, recipe_schema_source) = match expected_kind {
        "FenceAcquisition" => ("chaos.fence-acquisition-recipe/v2", None),
        "HostLeaseAcquired" => (
            "chaos.host-lease-acquired-recipe/v2",
            Some(HOST_LEASE_ACQUIRED_RECIPE_SCHEMA),
        ),
        "CampaignCaCreated" => (
            "chaos.campaign-ca-created-recipe/v2",
            Some(CAMPAIGN_CA_CREATED_RECIPE_SCHEMA),
        ),
        "AdmissionSignerCreated" => (
            "chaos.admission-signer-created-recipe/v2",
            Some(ADMISSION_SIGNER_CREATED_RECIPE_SCHEMA),
        ),
        "CapabilityEvaluated" => (
            "chaos.capability-evaluated-recipe/v2",
            Some(CAPABILITY_EVALUATED_RECIPE_SCHEMA),
        ),
        "NetworkCompiled" => (
            "chaos.network-compiled-recipe/v2",
            Some(NETWORK_COMPILED_RECIPE_SCHEMA),
        ),
        "CampaignDeclared" => (
            "chaos.campaign-declared-recipe/v2",
            Some(CAMPAIGN_DECLARED_RECIPE_SCHEMA),
        ),
        _ => unreachable!("pre-marker record-kind list is closed"),
    };
    let signed_recipe = decode_canonical_bytes(
        signed_frame.value.get("signedRecipe").ok_or_else(|| {
            bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
                format!("{expected_kind} signed frame omits its recipe"),
            )
        })?,
        expected_recipe_schema,
        MAX_ADMISSION_RECIPE_BYTES,
        expected_kind,
    )?;
    if let Some(schema_source) = recipe_schema_source {
        assert_closed_schema(
            &signed_recipe.value,
            schema_source,
            PreMarkerAuthorityBundleRejectionCode::RecipeSchemaViolation,
            &format!("{expected_kind} recipe"),
        )?;
    }
    let record_sha256 = sha256_value(value, "recordSha256")?;
    Ok(ParsedAdmissionRecordRef {
        reference: AdmissionRecordRefV2 {
            record_bytes: record.bytes,
            record_sha256,
            receipt: value["receipt"].clone(),
            head: value["head"].clone(),
            position: value["position"].clone(),
            record_kind: expected_kind.to_owned(),
        },
        signed_frame_bytes: signed_frame.bytes,
        signed_frame: signed_frame.value,
        signed_recipe: signed_recipe.value,
    })
}

fn fence_signature_preimage(
    domain: &str,
    recipe: &Value,
) -> Result<Vec<u8>, VerifiedFenceRejection> {
    let bytes = canonical(recipe);
    let length = u32::try_from(bytes.len()).map_err(|_| {
        fence_rejection(
            VerifiedFenceRejectionCode::SignatureInvalid,
            "FenceAcquisition signature preimage exceeds u32",
        )
    })?;
    let mut preimage = domain.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&length.to_be_bytes());
    preimage.extend_from_slice(&bytes);
    Ok(preimage)
}

fn verify_fence_receipt(parsed: &ParsedAdmissionRecordRef) -> Result<(), VerifiedFenceRejection> {
    let receipt = &parsed.reference.receipt;
    let head = &parsed.reference.head;
    let position = &parsed.reference.position;
    let file_identity = receipt.get("fileIdentity").ok_or_else(|| {
        fence_rejection(
            VerifiedFenceRejectionCode::ReceiptJoinMismatch,
            "fence receipt omits fileIdentity",
        )
    })?;
    let expected_file_id = domain_digest(
        ADMISSION_AUTHORITY_FILE_IDENTITY_DIGEST_DOMAIN,
        file_identity,
    )
    .map_err(|error| fence_rejection(VerifiedFenceRejectionCode::ReceiptJoinMismatch, error.0))?;
    let payload_digest = digest(&parsed.signed_frame_bytes);
    let mut framed = parsed.signed_frame_bytes.clone();
    framed.push(b'\n');
    let frame_digest = digest(&framed);
    let start_offset = receipt.get("startOffset").and_then(Value::as_u64);
    let end_offset = receipt.get("endOffset").and_then(Value::as_u64);
    let framed_length = receipt.get("framedLength").and_then(Value::as_u64);
    let before_size = receipt
        .get("fileObservationBefore")
        .and_then(|observation| observation.get("size"))
        .and_then(Value::as_str)
        .and_then(|value| canonical_decimal(value, "fence before size").ok());
    let after_size = receipt
        .get("fileObservationAfter")
        .and_then(|observation| observation.get("size"))
        .and_then(Value::as_str)
        .and_then(|value| canonical_decimal(value, "fence after size").ok());
    let stable_identity_join = receipt
        .get("fileObservationBefore")
        .and_then(|observation| observation.get("stableIdentity"))
        == Some(file_identity)
        && receipt
            .get("fileObservationAfter")
            .and_then(|observation| observation.get("stableIdentity"))
            == Some(file_identity);
    let exact_framed_length = u64::try_from(parsed.signed_frame_bytes.len())
        .ok()
        .and_then(|length| length.checked_add(1));
    if receipt.get("fileId").and_then(Value::as_str) != Some(expected_file_id.as_str())
        || receipt.get("payloadSha256").and_then(Value::as_str) != Some(payload_digest.as_str())
        || receipt.get("frameSha256").and_then(Value::as_str) != Some(frame_digest.as_str())
        || !stable_identity_join
        || before_size != start_offset
        || after_size != end_offset
        || framed_length != exact_framed_length
        || start_offset.and_then(|start| framed_length.and_then(|length| start.checked_add(length)))
            != end_offset
    {
        return Err(fence_rejection(
            VerifiedFenceRejectionCode::ReceiptJoinMismatch,
            "fence receipt does not reproduce its file identity, bytes, and offsets",
        ));
    }
    let receipt_digest_preimage = value_without_fields(
        receipt,
        &["headSha256", "position"],
        PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
        "fence receipt",
    )
    .map_err(|error| {
        fence_rejection(
            VerifiedFenceRejectionCode::ReceiptJoinMismatch,
            error.detail,
        )
    })?;
    let expected_head_digest = domain_digest(
        ADMISSION_AUTHORITY_HEAD_DIGEST_DOMAIN,
        &receipt_digest_preimage,
    )
    .map_err(|error| fence_rejection(VerifiedFenceRejectionCode::ReceiptJoinMismatch, error.0))?;
    let source = receipt.get("sourceId");
    let ledger_file = receipt.get("ledgerFile");
    let file_id = receipt.get("fileId");
    let executor_term = receipt.get("executorTerm");
    let sequence = receipt.get("sequence");
    let receipt_position = receipt.get("position");
    let expected_position = json!({
        "sourceId": source.cloned().unwrap_or(Value::Null),
        "fileId": file_id.cloned().unwrap_or(Value::Null),
        "executorTerm": executor_term.cloned().unwrap_or(Value::Null),
        "sequence": sequence.cloned().unwrap_or(Value::Null),
        "offset": start_offset,
        "recordSha256": expected_head_digest,
    });
    let expected_head = json!({
        "sourceId": source.cloned().unwrap_or(Value::Null),
        "ledgerFile": ledger_file.cloned().unwrap_or(Value::Null),
        "fileId": file_id.cloned().unwrap_or(Value::Null),
        "executorTerm": executor_term.cloned().unwrap_or(Value::Null),
        "sequence": sequence.cloned().unwrap_or(Value::Null),
        "endOffset": end_offset,
        "headSha256": expected_head_digest,
    });
    if receipt.get("headSha256").and_then(Value::as_str) != expected_head["headSha256"].as_str()
        || receipt_position != Some(&expected_position)
        || position != &expected_position
        || head != &expected_head
    {
        return Err(fence_rejection(
            VerifiedFenceRejectionCode::ReceiptJoinMismatch,
            "fence receipt, position, and resulting head do not reproduce one append",
        ));
    }
    Ok(())
}

fn verify_fence_signatures(
    parsed: &ParsedAdmissionRecordRef,
    authority: &VerifiedHostPromotionAuthoritySignatures,
) -> Result<(), VerifiedFenceRejection> {
    let signatures = parsed
        .signed_frame
        .get("signatures")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            fence_rejection(
                VerifiedFenceRejectionCode::SignatureSetMismatch,
                "FenceAcquisition has no ordered signature set",
            )
        })?;
    if signatures.len() != 2
        || signatures[0].get("role").and_then(Value::as_str) != Some("Runner")
        || signatures[1].get("role").and_then(Value::as_str) != Some("HostWitness")
    {
        return Err(fence_rejection(
            VerifiedFenceRejectionCode::SignatureSetMismatch,
            "FenceAcquisition requires ordered Runner and HostWitness signatures",
        ));
    }
    let keys = [
        &authority.ledger_chains.enrollment.runner_key,
        &authority.ledger_chains.enrollment.host_witness_key,
    ];
    if signatures
        .iter()
        .zip(keys)
        .any(|(signature, key)| !authority_signature_joins_enrolled_key(signature, key))
    {
        return Err(fence_rejection(
            VerifiedFenceRejectionCode::SignatureKeyMismatch,
            "FenceAcquisition signatures are not from the authority-derived enrolled keys",
        ));
    }
    for ((signature, key), domain) in signatures.iter().zip(keys).zip([
        FENCE_ACQUISITION_RUNNER_SIGNATURE_DOMAIN,
        FENCE_ACQUISITION_HOST_WITNESS_SIGNATURE_DOMAIN,
    ]) {
        let preimage = fence_signature_preimage(domain, &parsed.signed_recipe)?;
        verify_subject_signature_crypto(signature, key, &preimage).map_err(|error| {
            fence_rejection(
                VerifiedFenceRejectionCode::SignatureInvalid,
                format!(
                    "FenceAcquisition signature does not verify: {}",
                    error.detail
                ),
            )
        })?;
    }
    Ok(())
}

fn verify_fence(
    fence_value: &Value,
    host_authority_value: &Value,
    host_authority: &VerifiedHostPromotionAuthoritySignatures,
    clock: &dyn TrustedMonotonicClock,
) -> Result<VerifiedFence, VerifiedFenceRejection> {
    let parsed =
        parse_admission_record_ref(fence_value, "FenceAcquisition", true).map_err(|error| {
            let code = if error.code == PreMarkerAuthorityBundleRejectionCode::RecordKindMismatch {
                VerifiedFenceRejectionCode::RecordKindMismatch
            } else if error.code == PreMarkerAuthorityBundleRejectionCode::SchemaViolation {
                VerifiedFenceRejectionCode::RecipeSchemaViolation
            } else {
                VerifiedFenceRejectionCode::RecordReferenceMismatch
            };
            fence_rejection(code, error.detail)
        })?;
    let recipe = &parsed.signed_recipe;
    let recipe_digest_preimage = value_without_fields(
        recipe,
        &["fenceAcquisitionRecipeSha256"],
        PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
        "FenceAcquisition recipe",
    )
    .map_err(|error| {
        fence_rejection(
            VerifiedFenceRejectionCode::RecipeDigestMismatch,
            error.detail,
        )
    })?;
    let expected_recipe_digest = domain_digest(
        FENCE_ACQUISITION_RECIPE_DIGEST_DOMAIN,
        &recipe_digest_preimage,
    )
    .map_err(|error| fence_rejection(VerifiedFenceRejectionCode::RecipeDigestMismatch, error.0))?;
    if recipe
        .get("fenceAcquisitionRecipeSha256")
        .and_then(Value::as_str)
        != Some(expected_recipe_digest.as_str())
    {
        return Err(fence_rejection(
            VerifiedFenceRejectionCode::RecipeDigestMismatch,
            "fenceAcquisitionRecipeSha256 does not cover the exact recipe fields",
        ));
    }
    let holder = recipe.get("holder").ok_or_else(|| {
        fence_rejection(
            VerifiedFenceRejectionCode::HolderRoleMismatch,
            "FenceAcquisition omits holder",
        )
    })?;
    if holder.get("role").and_then(Value::as_str) != Some("AdmissionAuthority") {
        return Err(fence_rejection(
            VerifiedFenceRejectionCode::HolderRoleMismatch,
            "fence holder role is not AdmissionAuthority",
        ));
    }
    let holder_key = recipe.get("holderKey").ok_or_else(|| {
        fence_rejection(
            VerifiedFenceRejectionCode::HolderKeyRoleMismatch,
            "FenceAcquisition omits holderKey",
        )
    })?;
    if holder_key.get("role").and_then(Value::as_str) != Some("AdmissionAuthority") {
        return Err(fence_rejection(
            VerifiedFenceRejectionCode::HolderKeyRoleMismatch,
            "fence holder-key role is not AdmissionAuthority",
        ));
    }
    if host_authority_value.get("admissionAuthority") != Some(holder)
        || host_authority_value.get("admissionAuthorityKey") != Some(holder_key)
        || recipe
            .get("hostPromotionAuthoritySha256")
            .and_then(Value::as_str)
            != Some(host_authority.authority_digest.as_str())
        || recipe.get("campaignPromotionIntentSha256")
            != host_authority_value.get("campaignPromotionIntentSha256")
    {
        return Err(fence_rejection(
            VerifiedFenceRejectionCode::AuthorityJoinMismatch,
            "fence holder, key, authority digest, or campaign intent does not join HostPromotionAuthority",
        ));
    }
    verify_fence_receipt(&parsed)?;
    let executor_term = recipe
        .get("requestedNextTerm")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            fence_rejection(
                VerifiedFenceRejectionCode::ReceiptJoinMismatch,
                "FenceAcquisition requestedNextTerm is not U53",
            )
        })?;
    if parsed
        .reference
        .receipt
        .get("executorTerm")
        .and_then(Value::as_u64)
        != Some(executor_term)
    {
        return Err(fence_rejection(
            VerifiedFenceRejectionCode::ReceiptJoinMismatch,
            "fence receipt executorTerm does not equal requestedNextTerm",
        ));
    }
    let validity_value = recipe.get("validity").ok_or_else(|| {
        fence_rejection(
            VerifiedFenceRejectionCode::ValidityMismatch,
            "FenceAcquisition omits validity",
        )
    })?;
    let not_before_boottime = validity_value
        .get("notBeforeBoottime")
        .and_then(Value::as_str)
        .and_then(|value| canonical_decimal(value, "fence notBeforeBoottime").ok())
        .ok_or_else(|| {
            fence_rejection(
                VerifiedFenceRejectionCode::ValidityMismatch,
                "fence validity not-before is not canonical boottime",
            )
        })?;
    let expires_at_boottime = validity_value
        .get("expiresAtBoottime")
        .and_then(Value::as_str)
        .and_then(|value| canonical_decimal(value, "fence expiresAtBoottime").ok())
        .ok_or_else(|| {
            fence_rejection(
                VerifiedFenceRejectionCode::ValidityMismatch,
                "fence validity expiry is not canonical boottime",
            )
        })?;
    let now = clock
        .now_boottime()
        .map_err(|error| fence_rejection(VerifiedFenceRejectionCode::ValidityMismatch, error.0))?;
    if not_before_boottime >= expires_at_boottime
        || now < not_before_boottime
        || now >= expires_at_boottime
        || parsed.reference.receipt.get("executorTerm") != parsed.reference.head.get("executorTerm")
    {
        return Err(fence_rejection(
            VerifiedFenceRejectionCode::ValidityMismatch,
            "fence validity is not live or its receipt/head term diverges",
        ));
    }
    verify_fence_signatures(&parsed, host_authority)?;
    assert_closed_schema(
        recipe,
        FENCE_ACQUISITION_RECIPE_SCHEMA,
        PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
        "FenceAcquisition recipe",
    )
    .map_err(|error| {
        fence_rejection(
            VerifiedFenceRejectionCode::RecipeSchemaViolation,
            error.detail,
        )
    })?;
    assert_closed_schema(
        &parsed.signed_frame,
        ADMISSION_AUTHORITY_SIGNED_FRAME_SCHEMA,
        PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
        "FenceAcquisition signed frame",
    )
    .map_err(|error| {
        fence_rejection(
            VerifiedFenceRejectionCode::RecipeSchemaViolation,
            error.detail,
        )
    })?;
    let recipe_sha256 = Sha256(
        hex::decode(expected_recipe_digest)
            .expect("verified recipe digest is hexadecimal")
            .try_into()
            .expect("verified recipe digest is 32 bytes"),
    );
    let receipt_value = parsed.reference.receipt.clone();
    let head_value = parsed.reference.head.clone();
    let holder_value = holder.clone();
    let holder_key_value = holder_key.clone();
    let validity = ValidityWindowV2 {
        not_before_boottime,
        expires_at_boottime,
    };
    Ok(VerifiedFence {
        fence: FenceRecordRefV2 {
            authority: parsed.reference,
            recipe_sha256,
            executor_term,
            holder: SubjectIdentityV2(holder_value.clone()),
            holder_key: AuthorityKeyV2(holder_key_value.clone()),
            validity: ValidityWindowV2 {
                not_before_boottime,
                expires_at_boottime,
            },
        },
        receipt: AdmissionAuthorityReceiptV2(receipt_value),
        head: AdmissionAuthorityHeadV2(head_value),
        executor_term,
        holder: SubjectIdentityV2(holder_value),
        holder_key: AuthorityKeyV2(holder_key_value),
        validity,
    })
}

fn exact_marker_positions(marker: &Value) -> Option<[Value; 6]> {
    Some([
        marker.get("hostLease")?.get("acquiredPosition")?.clone(),
        marker.get("campaignCaCreatedPosition")?.clone(),
        marker.get("admissionSignerCreatedPosition")?.clone(),
        marker.get("capabilityEvaluationPosition")?.clone(),
        marker.get("networkCompilationPosition")?.clone(),
        marker.get("admissionPosition")?.clone(),
    ])
}

fn position_scope(position: &Value) -> Option<(&str, &str, u64, u64, u64)> {
    Some((
        position.get("sourceId")?.as_str()?,
        position.get("fileId")?.as_str()?,
        position.get("executorTerm")?.as_u64()?,
        position.get("sequence")?.as_u64()?,
        position.get("offset")?.as_u64()?,
    ))
}

/// Returns the record's signatures after checking that their count, order, and roles are exactly
/// the signature set its record kind requires.
fn marker_rooted_signature_set<'a>(
    parsed: &'a ParsedAdmissionRecordRef,
    roles: &[&str],
) -> Result<&'a [Value], PreMarkerAuthorityBundleRejection> {
    exact_signature_set(
        parsed,
        roles,
        PreMarkerAuthorityBundleRejectionCode::MarkerRootedSignatureSetMismatch,
    )
}

/// Returns the record's signatures after checking that their count, order, and roles are exactly
/// `roles`, rejecting any other set with `code`.
fn exact_signature_set<'a>(
    parsed: &'a ParsedAdmissionRecordRef,
    roles: &[&str],
    code: PreMarkerAuthorityBundleRejectionCode,
) -> Result<&'a [Value], PreMarkerAuthorityBundleRejection> {
    let kind = &parsed.reference.record_kind;
    let signatures = parsed
        .signed_frame
        .get("signatures")
        .and_then(Value::as_array)
        .ok_or_else(|| bundle_rejection(code, format!("{kind} has no ordered signature set")))?;
    if signatures.len() != roles.len()
        || signatures
            .iter()
            .zip(roles)
            .any(|(signature, role)| signature.get("role").and_then(Value::as_str) != Some(role))
    {
        return Err(bundle_rejection(
            code,
            format!("{kind} requires exactly the ordered signature roles {roles:?}"),
        ));
    }
    Ok(signatures)
}

fn verify_marker_rooted_signature(
    signature: &Value,
    key: &TrustedBootstrapKey,
    domain: &str,
    parsed: &ParsedAdmissionRecordRef,
    code: PreMarkerAuthorityBundleRejectionCode,
) -> Result<(), PreMarkerAuthorityBundleRejection> {
    let kind = &parsed.reference.record_kind;
    let preimage = fence_signature_preimage(domain, &parsed.signed_recipe)
        .map_err(|error| bundle_rejection(code, error.detail))?;
    verify_subject_signature_crypto(signature, key, &preimage).map_err(|error| {
        bundle_rejection(
            code,
            format!(
                "{kind} {} signature does not verify under the local marker key: {}",
                key.role, error.detail
            ),
        )
    })
}

/// Builds the CampaignCa verification key from the local marker's SPKI. The marker carries no
/// CampaignCa key ID or algorithm, so those come from the CampaignCaCreated recipe root, which
/// must name the marker's exact SPKI and digest. Building the key checks that the algorithm
/// actually describes that SPKI.
fn marker_campaign_ca_key(
    recipe_root: &Value,
    marker: &MarkerCampaignCaKey,
) -> Result<TrustedBootstrapKey, PreMarkerAuthorityBundleRejection> {
    let mismatch = |detail: &str| {
        bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::CampaignCaMarkerKeyMismatch,
            detail.to_owned(),
        )
    };
    let text = |field: &str| recipe_root.get(field).and_then(Value::as_str);
    if text("role") != Some("CampaignCa")
        || text("spkiDerBase64") != Some(marker.spki_der_base64.as_str())
        || text("spkiSha256") != Some(marker.spki_sha256.as_str())
    {
        return Err(mismatch(
            "CampaignCaCreated recipe creates a CampaignCa other than the local marker's",
        ));
    }
    let (Some(key_id), Some(algorithm)) = (text("keyId"), text("algorithm")) else {
        return Err(mismatch(
            "CampaignCaCreated recipe CampaignCa omits its key ID or algorithm",
        ));
    };
    let spki_der = BASE64
        .decode(&marker.spki_der_base64)
        .map_err(|_| mismatch("local marker CampaignCa SPKI is not base64"))?;
    trusted_bootstrap_key_from_parts(
        "CampaignCa",
        key_id,
        &marker.spki_sha256,
        algorithm,
        spki_der,
    )
    .map_err(|rejection| {
        mismatch(&format!(
            "CampaignCaCreated algorithm does not describe the local marker CampaignCa SPKI: {rejection:?}"
        ))
    })
}

/// Builds the AdmissionSigner verification key entirely from the local marker. The regate fixes
/// the AdmissionSigner algorithm to Ed25519.
fn marker_admission_signer_key(
    marker: &MarkerAdmissionSignerKey,
) -> Result<TrustedBootstrapKey, PreMarkerAuthorityBundleRejection> {
    let mismatch = |detail: String| {
        bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::AdmissionSignerMarkerKeyMismatch,
            detail,
        )
    };
    let spki_der = BASE64
        .decode(&marker.spki_der_base64)
        .map_err(|_| mismatch("local marker AdmissionSigner SPKI is not base64".to_owned()))?;
    trusted_bootstrap_key_from_parts(
        "AdmissionSigner",
        &marker.key_id,
        &marker.spki_sha256,
        "Ed25519",
        spki_der,
    )
    .map_err(|rejection| {
        mismatch(format!(
            "local marker AdmissionSigner SPKI is not an Ed25519 key: {rejection:?}"
        ))
    })
}

/// One CapabilityEvaluated, NetworkCompiled, or CampaignDeclared record: its sole signature must
/// be by the local marker's AdmissionSigner and verify under that key.
fn verify_marker_admission_signer_record(
    parsed: &ParsedAdmissionRecordRef,
    admission_signer: &TrustedBootstrapKey,
    domain: &str,
) -> Result<(), PreMarkerAuthorityBundleRejection> {
    let signatures = marker_rooted_signature_set(parsed, &["AdmissionSigner"])?;
    if !authority_signature_joins_enrolled_key(&signatures[0], admission_signer) {
        return Err(bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::AdmissionSignerMarkerKeyMismatch,
            format!(
                "{} is not signed by the local marker AdmissionSigner",
                parsed.reference.record_kind
            ),
        ));
    }
    verify_marker_rooted_signature(
        &signatures[0],
        admission_signer,
        domain,
        parsed,
        PreMarkerAuthorityBundleRejectionCode::AdmissionSignerSignatureInvalid,
    )
}

/// Verifies positions 2 through 6 against the CampaignCa and AdmissionSigner that the
/// independently read local marker names, never against keys carried by the bundle.
///
/// The Runner and HostWitness signatures on CampaignCaCreated belong to the provisioning-anchor
/// chain; this function checks only their place in the ordered signature set, and
/// `verify_anchor_rooted_pre_marker_records` verifies them.
fn verify_marker_rooted_pre_marker_records(
    records: &[ParsedAdmissionRecordRef],
    marker: &VerifiedLocalActiveCampaignMarker,
) -> Result<(), PreMarkerAuthorityBundleRejection> {
    let [
        _fence,
        _host_lease,
        campaign_ca_created,
        admission_signer_created,
        capability_evaluated,
        network_compiled,
        campaign_declared,
    ] = records
    else {
        return Err(bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::MarkerRootedSignatureSetMismatch,
            "marker-rooted verification requires exactly seven pre-marker records",
        ));
    };

    // Position 2: the recipe must create exactly the marker CampaignCa, and the CampaignCa
    // signature, which is that new key's proof of possession, must verify under the marker key.
    let signatures = marker_rooted_signature_set(
        campaign_ca_created,
        &["Runner", "HostWitness", "CampaignCa"],
    )?;
    let campaign_ca = marker_campaign_ca_key(
        campaign_ca_created
            .signed_recipe
            .get("campaignCa")
            .unwrap_or(&Value::Null),
        &marker.campaign_ca,
    )?;
    if !authority_signature_joins_enrolled_key(&signatures[2], &campaign_ca) {
        return Err(bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::CampaignCaMarkerKeyMismatch,
            "CampaignCaCreated CampaignCa signature is not by the local marker CampaignCa",
        ));
    }
    verify_marker_rooted_signature(
        &signatures[2],
        &campaign_ca,
        CAMPAIGN_CA_CREATED_POP_SIGNATURE_DOMAIN,
        campaign_ca_created,
        PreMarkerAuthorityBundleRejectionCode::CampaignCaSignatureInvalid,
    )?;

    // Position 3: the marker CampaignCa authorizes the record, the recipe must create exactly
    // the marker AdmissionSigner, and that new key's proof of possession must verify.
    let signatures =
        marker_rooted_signature_set(admission_signer_created, &["CampaignCa", "AdmissionSigner"])?;
    if !authority_signature_joins_enrolled_key(&signatures[0], &campaign_ca) {
        return Err(bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::CampaignCaMarkerKeyMismatch,
            "AdmissionSignerCreated CampaignCa signature is not by the local marker CampaignCa",
        ));
    }
    verify_marker_rooted_signature(
        &signatures[0],
        &campaign_ca,
        ADMISSION_SIGNER_CREATED_CAMPAIGN_CA_SIGNATURE_DOMAIN,
        admission_signer_created,
        PreMarkerAuthorityBundleRejectionCode::CampaignCaSignatureInvalid,
    )?;
    let admission_signer = marker_admission_signer_key(&marker.admission_signer)?;
    let new_signer = admission_signer_created
        .signed_recipe
        .get("admissionSigner")
        .unwrap_or(&Value::Null);
    if new_signer.get("role").and_then(Value::as_str) != Some("AdmissionSigner")
        || !authority_signature_joins_enrolled_key(new_signer, &admission_signer)
    {
        return Err(bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::AdmissionSignerMarkerKeyMismatch,
            "AdmissionSignerCreated recipe creates an AdmissionSigner other than the local marker's",
        ));
    }
    if !authority_signature_joins_enrolled_key(&signatures[1], &admission_signer) {
        return Err(bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::AdmissionSignerMarkerKeyMismatch,
            "AdmissionSignerCreated proof of possession is not by the local marker AdmissionSigner",
        ));
    }
    verify_marker_rooted_signature(
        &signatures[1],
        &admission_signer,
        ADMISSION_SIGNER_CREATED_POP_SIGNATURE_DOMAIN,
        admission_signer_created,
        PreMarkerAuthorityBundleRejectionCode::AdmissionSignerSignatureInvalid,
    )?;

    // Positions 4, 5, and 6 are signed by the marker AdmissionSigner alone.
    verify_marker_admission_signer_record(
        capability_evaluated,
        &admission_signer,
        CAPABILITY_EVALUATED_SIGNATURE_DOMAIN,
    )?;
    verify_marker_admission_signer_record(
        network_compiled,
        &admission_signer,
        NETWORK_COMPILED_SIGNATURE_DOMAIN,
    )?;
    verify_marker_admission_signer_record(
        campaign_declared,
        &admission_signer,
        CAMPAIGN_DECLARED_SIGNATURE_DOMAIN,
    )
}

/// Verifies the leading Runner and HostWitness slots of a pre-marker record under the keys the
/// verified HostPromotionAuthority derives from its enrollment chains: the same keys that sign
/// FenceAcquisition, never keys carried by the record itself.
fn verify_anchor_rooted_signatures(
    parsed: &ParsedAdmissionRecordRef,
    signatures: &[Value],
    authority: &VerifiedHostPromotionAuthoritySignatures,
    domains: [&str; 2],
) -> Result<(), PreMarkerAuthorityBundleRejection> {
    let kind = &parsed.reference.record_kind;
    let keys = [
        &authority.ledger_chains.enrollment.runner_key,
        &authority.ledger_chains.enrollment.host_witness_key,
    ];
    for ((signature, key), domain) in signatures.iter().zip(keys).zip(domains) {
        if !authority_signature_joins_enrolled_key(signature, key) {
            return Err(bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::AnchorRootedSignatureKeyMismatch,
                format!(
                    "{kind} {} signature is not by the HostPromotionAuthority's enrolled key",
                    key.role
                ),
            ));
        }
        let preimage =
            fence_signature_preimage(domain, &parsed.signed_recipe).map_err(|error| {
                bundle_rejection(
                    PreMarkerAuthorityBundleRejectionCode::AnchorRootedSignatureInvalid,
                    error.detail,
                )
            })?;
        verify_subject_signature_crypto(signature, key, &preimage).map_err(|error| {
            bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::AnchorRootedSignatureInvalid,
                format!(
                    "{kind} {} signature does not verify under the HostPromotionAuthority key: {}",
                    key.role, error.detail
                ),
            )
        })?;
    }
    Ok(())
}

/// Verifies the provisioning-anchor half of positions 1 and 2, then requires the anchor-rooted
/// and marker-rooted chains to converge on one authority.
///
/// HostLeaseAcquired requires exactly `[Runner, HostWitness]`, and CampaignCaCreated begins with
/// the same two slots, both signed by the full HostPromotionAuthority's Runner and HostWitness.
/// The two chains must then name the same HostPromotionAuthority digest, the same exclusive host
/// lease, the same fence (whose holder and holder key `verify_fence` has already joined to the
/// authority's AdmissionAuthority subject and key), and the same validity window. The campaign
/// intent join is checked for every record when the records are parsed.
fn verify_anchor_rooted_pre_marker_records(
    records: &[ParsedAdmissionRecordRef],
    authority_value: &Value,
    authority: &VerifiedHostPromotionAuthoritySignatures,
) -> Result<(), PreMarkerAuthorityBundleRejection> {
    let [
        fence,
        host_lease,
        campaign_ca_created,
        _admission_signer_created,
        _capability_evaluated,
        _network_compiled,
        campaign_declared,
    ] = records
    else {
        return Err(bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::AnchorRootedSignatureSetMismatch,
            "anchor-rooted verification requires exactly seven pre-marker records",
        ));
    };

    let signatures = exact_signature_set(
        host_lease,
        &["Runner", "HostWitness"],
        PreMarkerAuthorityBundleRejectionCode::AnchorRootedSignatureSetMismatch,
    )?;
    verify_anchor_rooted_signatures(
        host_lease,
        signatures,
        authority,
        [
            HOST_LEASE_ACQUIRED_RUNNER_SIGNATURE_DOMAIN,
            HOST_LEASE_ACQUIRED_HOST_WITNESS_SIGNATURE_DOMAIN,
        ],
    )?;
    let signatures = exact_signature_set(
        campaign_ca_created,
        &["Runner", "HostWitness", "CampaignCa"],
        PreMarkerAuthorityBundleRejectionCode::AnchorRootedSignatureSetMismatch,
    )?;
    verify_anchor_rooted_signatures(
        campaign_ca_created,
        &signatures[..2],
        authority,
        [
            CAMPAIGN_CA_CREATED_RUNNER_SIGNATURE_DOMAIN,
            CAMPAIGN_CA_CREATED_HOST_WITNESS_SIGNATURE_DOMAIN,
        ],
    )?;

    let recipe_text = |record: &ParsedAdmissionRecordRef, field: &str| {
        record
            .signed_recipe
            .get(field)
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    for record in [host_lease, campaign_ca_created] {
        if recipe_text(record, "hostPromotionAuthoritySha256").as_deref()
            != Some(authority.authority_digest.as_str())
        {
            return Err(bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::HostPromotionAuthorityConvergenceMismatch,
                format!(
                    "{} recipe names a HostPromotionAuthority other than the verified one",
                    record.reference.record_kind
                ),
            ));
        }
    }

    let authority_lease = authority_value.get("exclusiveHostLease");
    if authority_lease.is_none() || host_lease.signed_recipe.get("hostLease") != authority_lease {
        return Err(bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::ExclusiveLeaseConvergenceMismatch,
            "HostLeaseAcquired lease bytes differ from the HostPromotionAuthority exclusive lease",
        ));
    }
    if recipe_text(campaign_ca_created, "hostLeaseRecordSha256")
        != Some(hex::encode(host_lease.reference.record_sha256.0))
    {
        return Err(bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::ExclusiveLeaseConvergenceMismatch,
            "CampaignCaCreated does not bind the bundle's HostLeaseAcquired record",
        ));
    }

    let fence_record_sha256 = hex::encode(fence.reference.record_sha256.0);
    for record in [host_lease, campaign_declared] {
        if recipe_text(record, "fenceAuthorityRecordSha256").as_deref()
            != Some(fence_record_sha256.as_str())
        {
            return Err(bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::AdmissionAuthorityConvergenceMismatch,
                format!(
                    "{} recipe names a fence, and so an AdmissionAuthority, other than the bundle's",
                    record.reference.record_kind
                ),
            ));
        }
    }

    let authority_validity = authority_value.get("validity");
    for record in &records[1..] {
        if authority_validity.is_none()
            || record.signed_recipe.get("validity") != authority_validity
        {
            return Err(bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::ValidityConvergenceMismatch,
                format!(
                    "{} recipe validity differs from the HostPromotionAuthority validity",
                    record.reference.record_kind
                ),
            ));
        }
    }
    Ok(())
}

/// `ActiveMarkerReleaseIdentityV1`, decoded field by field from the marker or the intent.
#[derive(Debug, Eq, PartialEq)]
struct DecodedReleaseIdentity {
    repository: String,
    run_id: u64,
    run_attempt: u64,
    head_sha: String,
    head_ref: String,
}

/// Machine, boot, node, and host-incarnation identity as the exclusive lease, the intent, or
/// the AdmissionAuthority subject states it.
#[derive(Debug, Eq, PartialEq)]
struct DecodedHostIdentity {
    machine_id_sha256: [u8; 32],
    boot_id: String,
    node_uid: String,
    host_incarnation: String,
}

/// The decoded CampaignPromotionIntentV2 fields that the marker and the exclusive lease must
/// reproduce.
struct DecodedCampaignPromotionIntent {
    campaign_id: String,
    release_manifest_sha256: [u8; 32],
    runtime_image_policy_sha256: [u8; 32],
    release_identity: DecodedReleaseIdentity,
    host: DecodedHostIdentity,
    host_lease_id: String,
    root_generation: u64,
}

/// The local marker fields that must equal the intent. The marker's `hostLease.exclusive` is
/// absent because the marker and intent schemas both fix it to `true`.
struct DecodedMarkerIntentFields {
    campaign_id: String,
    lease_id: String,
    host_incarnation: String,
    root_generation: u64,
    release_manifest_sha256: [u8; 32],
    runtime_image_policy_sha256: [u8; 32],
    release_identity: DecodedReleaseIdentity,
}

/// The decoded ExclusiveHostPromotionLeaseV2 fields that must equal the intent and the
/// AdmissionAuthority subject.
struct DecodedExclusiveHostLease {
    lease_id: String,
    host: DecodedHostIdentity,
    root_generation: u64,
}

fn decoded_field<'a>(
    value: &'a Value,
    path: &[&str],
    label: &str,
) -> Result<&'a Value, PreMarkerAuthorityBundleRejection> {
    path.iter()
        .try_fold(value, |current, name| current.get(*name))
        .ok_or_else(|| {
            bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
                format!("{label} omits {}", path.join(".")),
            )
        })
}

fn decoded_text(
    value: &Value,
    path: &[&str],
    label: &str,
) -> Result<String, PreMarkerAuthorityBundleRejection> {
    decoded_field(value, path, label)?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| {
            bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
                format!("{label} {} is not a string", path.join(".")),
            )
        })
}

fn decoded_u64(
    value: &Value,
    path: &[&str],
    label: &str,
) -> Result<u64, PreMarkerAuthorityBundleRejection> {
    decoded_field(value, path, label)?.as_u64().ok_or_else(|| {
        bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
            format!("{label} {} is not an unsigned integer", path.join(".")),
        )
    })
}

fn decoded_sha256(
    value: &Value,
    path: &[&str],
    label: &str,
) -> Result<[u8; 32], PreMarkerAuthorityBundleRejection> {
    let text = decoded_text(value, path, label)?;
    hex::decode(&text)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(|| {
            bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
                format!("{label} {} is not a SHA-256", path.join(".")),
            )
        })
}

fn decoded_release_identity(
    value: &Value,
    label: &str,
) -> Result<DecodedReleaseIdentity, PreMarkerAuthorityBundleRejection> {
    Ok(DecodedReleaseIdentity {
        repository: decoded_text(value, &["releaseIdentity", "repository"], label)?,
        run_id: decoded_u64(value, &["releaseIdentity", "runId"], label)?,
        run_attempt: decoded_u64(value, &["releaseIdentity", "runAttempt"], label)?,
        head_sha: decoded_text(value, &["releaseIdentity", "headSha"], label)?,
        head_ref: decoded_text(value, &["releaseIdentity", "headRef"], label)?,
    })
}

fn decoded_host_identity(
    value: &Value,
    label: &str,
) -> Result<DecodedHostIdentity, PreMarkerAuthorityBundleRejection> {
    Ok(DecodedHostIdentity {
        machine_id_sha256: decoded_sha256(value, &["machineIdSha256"], label)?,
        boot_id: decoded_text(value, &["bootId"], label)?,
        node_uid: decoded_text(value, &["nodeUid"], label)?,
        host_incarnation: decoded_text(value, &["hostIncarnation"], label)?,
    })
}

/// Projects the CampaignPromotionIntentV2 that `verify_host_promotion_authority` already
/// decoded and validated against its closed schema.
fn decode_campaign_promotion_intent(
    intent: &Value,
) -> Result<DecodedCampaignPromotionIntent, PreMarkerAuthorityBundleRejection> {
    let label = "CampaignPromotionIntent";
    Ok(DecodedCampaignPromotionIntent {
        campaign_id: decoded_text(intent, &["campaignId"], label)?,
        release_manifest_sha256: decoded_sha256(intent, &["releaseManifestSha256"], label)?,
        runtime_image_policy_sha256: decoded_sha256(intent, &["runtimeImagePolicySha256"], label)?,
        release_identity: decoded_release_identity(intent, label)?,
        host: decoded_host_identity(intent, label)?,
        host_lease_id: decoded_text(intent, &["hostLeaseId"], label)?,
        root_generation: decoded_u64(intent, &["rootGeneration"], label)?,
    })
}

/// Projects the ExclusiveHostPromotionLeaseV2 that `verify_host_promotion_authority` already
/// decoded and validated; HostLeaseAcquired must carry the same lease bytes.
fn decode_exclusive_host_lease(
    lease: &Value,
) -> Result<DecodedExclusiveHostLease, PreMarkerAuthorityBundleRejection> {
    let label = "ExclusiveHostPromotionLease";
    Ok(DecodedExclusiveHostLease {
        lease_id: decoded_text(lease, &["leaseId"], label)?,
        host: decoded_host_identity(lease, label)?,
        root_generation: decoded_u64(lease, &["rootGeneration"], label)?,
    })
}

/// Requires the local marker and the exclusive host lease to state the same campaign, release,
/// and host as the CampaignPromotionIntent the verified HostPromotionAuthority carries, and the
/// lease to name the same host as the authority's AdmissionAuthority subject.
///
/// Each comparison has its own rejection code. `exclusive` has no comparison: the marker, intent,
/// and lease schemas all fix it to `true`, so no schema-valid input can disagree.
fn verify_marker_and_lease_intent_joins(
    marker_value: &Value,
    authority_value: &Value,
    intent_and_lease: &VerifiedHostPromotionIntentAndLease,
) -> Result<(), PreMarkerAuthorityBundleRejection> {
    let intent = decode_campaign_promotion_intent(&intent_and_lease.intent)?;
    let lease = decode_exclusive_host_lease(&intent_and_lease.lease)?;
    let subject = decoded_host_identity(
        decoded_field(
            authority_value,
            &["admissionAuthority"],
            "HostPromotionAuthority",
        )?,
        "AdmissionAuthority subject",
    )?;
    let label = "active-campaign marker";
    let marker = DecodedMarkerIntentFields {
        campaign_id: decoded_text(marker_value, &["campaignId"], label)?,
        lease_id: decoded_text(marker_value, &["hostLease", "leaseId"], label)?,
        host_incarnation: decoded_text(marker_value, &["hostLease", "hostIncarnation"], label)?,
        root_generation: decoded_u64(marker_value, &["hostLease", "rootGeneration"], label)?,
        release_manifest_sha256: decoded_sha256(marker_value, &["releaseManifestSha256"], label)?,
        runtime_image_policy_sha256: decoded_sha256(
            marker_value,
            &["runtimeImagePolicySha256"],
            label,
        )?,
        release_identity: decoded_release_identity(marker_value, label)?,
    };

    let joins = [
        (
            marker.campaign_id == intent.campaign_id,
            PreMarkerAuthorityBundleRejectionCode::MarkerCampaignIdIntentMismatch,
            "marker campaignId differs from the intent campaignId",
        ),
        (
            marker.lease_id == intent.host_lease_id,
            PreMarkerAuthorityBundleRejectionCode::MarkerHostLeaseIdIntentMismatch,
            "marker hostLease.leaseId differs from the intent hostLeaseId",
        ),
        (
            marker.host_incarnation == intent.host.host_incarnation,
            PreMarkerAuthorityBundleRejectionCode::MarkerHostIncarnationIntentMismatch,
            "marker hostLease.hostIncarnation differs from the intent hostIncarnation",
        ),
        (
            marker.root_generation == intent.root_generation,
            PreMarkerAuthorityBundleRejectionCode::MarkerRootGenerationIntentMismatch,
            "marker hostLease.rootGeneration differs from the intent rootGeneration",
        ),
        (
            marker.release_manifest_sha256 == intent.release_manifest_sha256,
            PreMarkerAuthorityBundleRejectionCode::MarkerReleaseManifestIntentMismatch,
            "marker releaseManifestSha256 differs from the intent releaseManifestSha256",
        ),
        (
            marker.runtime_image_policy_sha256 == intent.runtime_image_policy_sha256,
            PreMarkerAuthorityBundleRejectionCode::MarkerRuntimeImagePolicyIntentMismatch,
            "marker runtimeImagePolicySha256 differs from the intent runtimeImagePolicySha256",
        ),
        (
            marker.release_identity == intent.release_identity,
            PreMarkerAuthorityBundleRejectionCode::MarkerReleaseIdentityIntentMismatch,
            "marker releaseIdentity differs from the intent releaseIdentity",
        ),
        (
            lease.lease_id == intent.host_lease_id,
            PreMarkerAuthorityBundleRejectionCode::LeaseIdIntentMismatch,
            "exclusive lease leaseId differs from the intent hostLeaseId",
        ),
        (
            lease.host.machine_id_sha256 == intent.host.machine_id_sha256,
            PreMarkerAuthorityBundleRejectionCode::LeaseMachineIdIntentMismatch,
            "exclusive lease machineIdSha256 differs from the intent machineIdSha256",
        ),
        (
            lease.host.boot_id == intent.host.boot_id,
            PreMarkerAuthorityBundleRejectionCode::LeaseBootIdIntentMismatch,
            "exclusive lease bootId differs from the intent bootId",
        ),
        (
            lease.host.node_uid == intent.host.node_uid,
            PreMarkerAuthorityBundleRejectionCode::LeaseNodeUidIntentMismatch,
            "exclusive lease nodeUid differs from the intent nodeUid",
        ),
        (
            lease.host.host_incarnation == intent.host.host_incarnation,
            PreMarkerAuthorityBundleRejectionCode::LeaseHostIncarnationIntentMismatch,
            "exclusive lease hostIncarnation differs from the intent hostIncarnation",
        ),
        (
            lease.root_generation == intent.root_generation,
            PreMarkerAuthorityBundleRejectionCode::LeaseRootGenerationIntentMismatch,
            "exclusive lease rootGeneration differs from the intent rootGeneration",
        ),
        (
            lease.host.machine_id_sha256 == subject.machine_id_sha256,
            PreMarkerAuthorityBundleRejectionCode::LeaseMachineIdSubjectMismatch,
            "exclusive lease machineIdSha256 differs from the AdmissionAuthority subject",
        ),
        (
            lease.host.boot_id == subject.boot_id,
            PreMarkerAuthorityBundleRejectionCode::LeaseBootIdSubjectMismatch,
            "exclusive lease bootId differs from the AdmissionAuthority subject",
        ),
        (
            lease.host.node_uid == subject.node_uid,
            PreMarkerAuthorityBundleRejectionCode::LeaseNodeUidSubjectMismatch,
            "exclusive lease nodeUid differs from the AdmissionAuthority subject",
        ),
        (
            lease.host.host_incarnation == subject.host_incarnation,
            PreMarkerAuthorityBundleRejectionCode::LeaseHostIncarnationSubjectMismatch,
            "exclusive lease hostIncarnation differs from the AdmissionAuthority subject",
        ),
    ];
    for (equal, code, detail) in joins {
        if !equal {
            return Err(bundle_rejection(code, detail));
        }
    }
    Ok(())
}

fn verify_pre_marker_authority_bundle_frame(
    frame: &AccumulatedBootstrapFrame,
    local_marker: &VerifiedLocalActiveCampaignMarker,
    local_anchor: VerifiedLocalProvisioningAnchor,
    replays: &[HostPromotionLedgerReplay; 3],
    clock: &dyn TrustedMonotonicClock,
) -> Result<(PreMarkerAuthorityBundleV2, VerifiedFence), PreMarkerAuthorityVerificationRejection> {
    if frame.frame_kind != "PreMarkerAuthorityBundle"
        || frame.registration_id != "schema.pre-marker-authority-bundle"
        || frame.schema_id != "chaos.pre-marker-authority-bundle/v2"
        || frame.encoding != "CanonicalJson"
    {
        return Err(PreMarkerAuthorityVerificationRejection::Bundle(
            bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::FrameBindingMismatch,
                "epoch frame does not have the exact PreMarkerAuthorityBundle dispatch binding",
            ),
        ));
    }
    if frame.payload_sha256 != digest(&frame.payload_bytes)
        || frame.payload != serde_json::from_slice(&frame.payload_bytes).unwrap_or(Value::Null)
    {
        return Err(PreMarkerAuthorityVerificationRejection::Bundle(
            bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::FrameBindingMismatch,
                "accumulated frame payload bytes, digest, and parsed value diverge",
            ),
        ));
    }
    let bundle = strict_bundle_json(&frame.payload_bytes)
        .map_err(PreMarkerAuthorityVerificationRejection::Bundle)?;
    if bundle.get("schemaVersion").and_then(Value::as_str)
        != Some("chaos.pre-marker-authority-bundle/v2")
    {
        return Err(PreMarkerAuthorityVerificationRejection::Bundle(
            bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::SchemaVersionMismatch,
                "PreMarkerAuthorityBundle schemaVersion is not exact",
            ),
        ));
    }
    if bundle.get("tag").and_then(Value::as_str) != Some("PreMarkerAuthorityBundle") {
        return Err(PreMarkerAuthorityVerificationRejection::Bundle(
            bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::TagMismatch,
                "PreMarkerAuthorityBundle tag is not exact",
            ),
        ));
    }
    assert_closed_schema(
        &bundle,
        PRE_MARKER_AUTHORITY_BUNDLE_SCHEMA,
        PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
        "PreMarkerAuthorityBundle",
    )
    .map_err(PreMarkerAuthorityVerificationRejection::Bundle)?;
    if bundle.get("activeMarkerDigest").and_then(Value::as_str)
        != Some(local_marker.active_marker_digest.as_str())
    {
        return Err(PreMarkerAuthorityVerificationRejection::Bundle(
            bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::ActiveMarkerDigestMismatch,
                "bundle activeMarkerDigest does not equal the sidecar's exact local-marker digest",
            ),
        ));
    }
    let host_authority_wrapper = bundle.get("hostPromotionAuthority").ok_or_else(|| {
        PreMarkerAuthorityVerificationRejection::Bundle(bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::CanonicalBytesMismatch,
            "bundle omits hostPromotionAuthority",
        ))
    })?;
    let host_authority_bytes = decode_canonical_bytes(
        host_authority_wrapper,
        "chaos.host-promotion-authority/v2",
        MAX_HOST_PROMOTION_AUTHORITY_BYTES,
        "hostPromotionAuthority",
    )
    .map_err(PreMarkerAuthorityVerificationRejection::Bundle)?;
    let host_authority =
        verify_host_promotion_authority(local_anchor, &host_authority_bytes.bytes, replays, clock)
            .map_err(PreMarkerAuthorityVerificationRejection::HostPromotionAuthority)?;
    if bundle
        .get("campaignPromotionIntentSha256")
        .and_then(Value::as_str)
        != host_authority_bytes
            .value
            .get("campaignPromotionIntentSha256")
            .and_then(Value::as_str)
    {
        return Err(PreMarkerAuthorityVerificationRejection::Bundle(
            bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::CampaignPromotionIntentMismatch,
                "bundle campaignPromotionIntentSha256 does not equal verified HostPromotionAuthority",
            ),
        ));
    }
    let record_fields = [
        ("fence", "FenceAcquisition"),
        ("hostLeaseAcquired", "HostLeaseAcquired"),
        ("campaignCaCreated", "CampaignCaCreated"),
        ("admissionSignerCreated", "AdmissionSignerCreated"),
        ("capabilityEvaluated", "CapabilityEvaluated"),
        ("networkCompiled", "NetworkCompiled"),
        ("campaignDeclared", "CampaignDeclared"),
    ];
    let mut parsed_records = Vec::with_capacity(record_fields.len());
    for (field_name, record_kind) in record_fields {
        let parsed = parse_admission_record_ref(
            bundle.get(field_name).ok_or_else(|| {
                PreMarkerAuthorityVerificationRejection::Bundle(bundle_rejection(
                    PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
                    format!("bundle omits {field_name}"),
                ))
            })?,
            record_kind,
            record_kind == "FenceAcquisition",
        )
        .map_err(PreMarkerAuthorityVerificationRejection::Bundle)?;
        if parsed
            .signed_recipe
            .get("campaignPromotionIntentSha256")
            .and_then(Value::as_str)
            != bundle
                .get("campaignPromotionIntentSha256")
                .and_then(Value::as_str)
        {
            return Err(PreMarkerAuthorityVerificationRejection::Bundle(
                bundle_rejection(
                    PreMarkerAuthorityBundleRejectionCode::CampaignPromotionIntentMismatch,
                    format!("{record_kind} recipe does not carry the bundle campaign intent"),
                ),
            ));
        }
        parsed_records.push(parsed);
    }
    let position_vector = bundle
        .get("positionVector")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            PreMarkerAuthorityVerificationRejection::Bundle(bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::PositionVectorMismatch,
                "bundle positionVector is not an array",
            ))
        })?;
    if position_vector.len() != parsed_records.len()
        || position_vector
            .iter()
            .zip(&parsed_records)
            .any(|(entry, record)| entry.get("position") != Some(&record.reference.position))
    {
        return Err(PreMarkerAuthorityVerificationRejection::Bundle(
            bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::PositionVectorMismatch,
                "positionVector does not reproduce the seven full record positions",
            ),
        ));
    }
    let marker_value: Value =
        serde_json::from_slice(&local_marker.exact_fixed_bytes).map_err(|error| {
            PreMarkerAuthorityVerificationRejection::Bundle(bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::MarkerPositionMismatch,
                format!("verified local marker no longer parses: {error}"),
            ))
        })?;
    let marker_positions = exact_marker_positions(&marker_value).ok_or_else(|| {
        PreMarkerAuthorityVerificationRejection::Bundle(bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::MarkerPositionMismatch,
            "verified local marker omits a pre-marker authority position",
        ))
    })?;
    if parsed_records[1..]
        .iter()
        .map(|record| &record.reference.position)
        .ne(marker_positions.iter())
    {
        return Err(PreMarkerAuthorityVerificationRejection::Bundle(
            bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::MarkerPositionMismatch,
                "six bundle record positions do not equal the sidecar's local marker",
            ),
        ));
    }
    let scopes = parsed_records
        .iter()
        .map(|record| position_scope(&record.reference.position))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| {
            PreMarkerAuthorityVerificationRejection::Bundle(bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::AuthorityScopeMismatch,
                "pre-marker record position has no source/file/term/order scope",
            ))
        })?;
    let first_scope = scopes[0];
    if first_scope.0 != "chaos-admission-authority"
        || scopes.iter().any(|scope| {
            scope.0 != first_scope.0 || scope.1 != first_scope.1 || scope.2 != first_scope.2
        })
    {
        return Err(PreMarkerAuthorityVerificationRejection::Bundle(
            bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::AuthorityScopeMismatch,
                "seven pre-marker records do not share the admission source, file, and executor term",
            ),
        ));
    }
    if scopes
        .windows(2)
        .any(|pair| pair[0].3 >= pair[1].3 || pair[0].4 >= pair[1].4)
    {
        return Err(PreMarkerAuthorityVerificationRejection::Bundle(
            bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::PositionOrderMismatch,
                "pre-marker record sequences and offsets are not strictly increasing",
            ),
        ));
    }
    verify_marker_rooted_pre_marker_records(&parsed_records, local_marker)
        .map_err(PreMarkerAuthorityVerificationRejection::Bundle)?;
    let lifecycle_wrapper = bundle.get("declaredLifecycle").ok_or_else(|| {
        PreMarkerAuthorityVerificationRejection::Bundle(bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::DeclaredLifecycleMismatch,
            "bundle omits declaredLifecycle",
        ))
    })?;
    let lifecycle = decode_canonical_bytes(
        lifecycle_wrapper,
        "chaos.campaign-lifecycle/v1",
        MAX_DECLARED_LIFECYCLE_BYTES,
        "declaredLifecycle",
    )
    .map_err(PreMarkerAuthorityVerificationRejection::Bundle)?;
    assert_closed_schema(
        &lifecycle.value,
        CAMPAIGN_LIFECYCLE_SCHEMA,
        PreMarkerAuthorityBundleRejectionCode::DeclaredLifecycleMismatch,
        "declaredLifecycle",
    )
    .map_err(PreMarkerAuthorityVerificationRejection::Bundle)?;
    let entries = lifecycle.value.get("entries").and_then(Value::as_array);
    let campaign_declared = &parsed_records[6].reference;
    if entries.is_none_or(|entries| {
        entries.len() != 1
            || entries[0].get("state").and_then(Value::as_str) != Some("Declared")
            || entries[0].get("eadEvidenceSha256") != Some(&Value::Null)
            || entries[0].get("position") != Some(&campaign_declared.position)
    }) || lifecycle.value.get("admissionHeadSha256") != campaign_declared.head.get("headSha256")
        || marker_value
            .get("admissionPosition")
            .and_then(|position| position.get("recordSha256"))
            != campaign_declared.head.get("headSha256")
    {
        return Err(PreMarkerAuthorityVerificationRejection::Bundle(
            bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::DeclaredLifecycleMismatch,
                "declaredLifecycle does not reproduce CampaignDeclared and marker admission head",
            ),
        ));
    }
    let bundle_digest_preimage = value_without_fields(
        &bundle,
        &["preMarkerAuthorityBundleSha256"],
        PreMarkerAuthorityBundleRejectionCode::BundleDigestMismatch,
        "PreMarkerAuthorityBundle",
    )
    .map_err(PreMarkerAuthorityVerificationRejection::Bundle)?;
    let expected_bundle_digest = domain_digest(
        PRE_MARKER_AUTHORITY_BUNDLE_DIGEST_DOMAIN,
        &bundle_digest_preimage,
    )
    .map_err(|error| {
        PreMarkerAuthorityVerificationRejection::Bundle(bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::BundleDigestMismatch,
            error.0,
        ))
    })?;
    if bundle
        .get("preMarkerAuthorityBundleSha256")
        .and_then(Value::as_str)
        != Some(expected_bundle_digest.as_str())
    {
        return Err(PreMarkerAuthorityVerificationRejection::Bundle(
            bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::BundleDigestMismatch,
                "preMarkerAuthorityBundleSha256 does not cover the exact bundle fields",
            ),
        ));
    }
    let verified_fence = verify_fence(
        bundle.get("fence").expect("closed bundle has fence"),
        &host_authority_bytes.value,
        &host_authority,
        clock,
    )
    .map_err(PreMarkerAuthorityVerificationRejection::Fence)?;
    // Runs after `verify_fence`, so a fence that fails its own checks is reported by the fence
    // code rather than as a convergence failure of the records that name it.
    verify_anchor_rooted_pre_marker_records(
        &parsed_records,
        &host_authority_bytes.value,
        &host_authority,
    )
    .map_err(PreMarkerAuthorityVerificationRejection::Bundle)?;
    verify_marker_and_lease_intent_joins(
        &marker_value,
        &host_authority_bytes.value,
        &host_authority.intent_and_lease,
    )
    .map_err(PreMarkerAuthorityVerificationRejection::Bundle)?;
    let mut records = parsed_records.into_iter().map(|record| record.reference);
    let position_vector: [MarkerAuthorityPositionEntryV2; 7] = position_vector
        .iter()
        .cloned()
        .map(MarkerAuthorityPositionEntryV2)
        .collect::<Vec<_>>()
        .try_into()
        .expect("closed bundle has seven positions");
    let active_marker_digest = sha256_value(&bundle, "activeMarkerDigest")
        .map_err(PreMarkerAuthorityVerificationRejection::Bundle)?;
    let campaign_promotion_intent_sha256 =
        sha256_value(&bundle, "campaignPromotionIntentSha256")
            .map_err(PreMarkerAuthorityVerificationRejection::Bundle)?;
    let pre_marker_authority_bundle_sha256 =
        sha256_value(&bundle, "preMarkerAuthorityBundleSha256")
            .map_err(PreMarkerAuthorityVerificationRejection::Bundle)?;
    let verified_bundle = PreMarkerAuthorityBundleV2 {
        exact_bytes: CanonicalBytesV2 {
            bytes: frame.payload_bytes.clone(),
            verified_projection: VerifiedPreMarkerAuthorityBundleFrame,
            binding: PhantomData,
        },
        active_marker_digest,
        campaign_promotion_intent_sha256,
        host_promotion_authority: CanonicalBytesV2 {
            bytes: host_authority_bytes.bytes,
            verified_projection: host_authority,
            binding: PhantomData,
        },
        fence: records.next().expect("closed bundle has fence"),
        host_lease_acquired: records.next().expect("closed bundle has host lease"),
        campaign_ca_created: records.next().expect("closed bundle has campaign CA"),
        admission_signer_created: records.next().expect("closed bundle has admission signer"),
        capability_evaluated: records.next().expect("closed bundle has capability"),
        network_compiled: records.next().expect("closed bundle has network"),
        campaign_declared: records.next().expect("closed bundle has declaration"),
        declared_lifecycle: CanonicalBytesV2 {
            bytes: lifecycle.bytes,
            verified_projection: (),
            binding: PhantomData,
        },
        position_vector,
        pre_marker_authority_bundle_sha256,
    };
    Ok((verified_bundle, verified_fence))
}

fn verify_pre_marker_authority_bundle_with_marker(
    accumulated: &AccumulatedBootstrapEpochFrames,
    local_marker: &VerifiedLocalActiveCampaignMarker,
    local_anchor: VerifiedLocalProvisioningAnchor,
    replays: &[HostPromotionLedgerReplay; 3],
    clock: &dyn TrustedMonotonicClock,
) -> Result<(PreMarkerAuthorityBundleV2, VerifiedFence), PreMarkerAuthorityVerificationRejection> {
    let mut frames = accumulated
        .prior_frames
        .iter()
        .filter(|frame| frame.frame_kind == "PreMarkerAuthorityBundle");
    let frame = frames.next().ok_or_else(|| {
        PreMarkerAuthorityVerificationRejection::Bundle(bundle_rejection(
            PreMarkerAuthorityBundleRejectionCode::FrameMissing,
            "accumulated epoch has no PreMarkerAuthorityBundle frame",
        ))
    })?;
    if frames.next().is_some() {
        return Err(PreMarkerAuthorityVerificationRejection::Bundle(
            bundle_rejection(
                PreMarkerAuthorityBundleRejectionCode::FrameBindingMismatch,
                "accumulated epoch has more than one PreMarkerAuthorityBundle frame",
            ),
        ));
    }
    verify_pre_marker_authority_bundle_frame(frame, local_marker, local_anchor, replays, clock)
}

pub(super) fn verify_pre_marker_authority_bundle(
    accumulated: &AccumulatedBootstrapEpochFrames,
    local_anchor: VerifiedLocalProvisioningAnchor,
    clock: &dyn TrustedMonotonicClock,
) -> Result<(PreMarkerAuthorityBundleV2, VerifiedFence), PreMarkerAuthorityVerificationRejection> {
    let local_marker = read_local_active_campaign_marker_before_bootstrap()
        .map_err(PreMarkerAuthorityVerificationRejection::ActiveCampaignMarker)?;
    let replays = read_host_promotion_ledger_replays_before_bootstrap()
        .map_err(PreMarkerAuthorityVerificationRejection::HostPromotionLedgerAcquisition)?;
    verify_pre_marker_authority_bundle_with_marker(
        accumulated,
        &local_marker,
        local_anchor,
        &replays,
        clock,
    )
}

#[cfg(test)]
pub(super) fn admission_authority_record_schema_error_for_test(
    value: &Value,
) -> Option<(PreMarkerAuthorityBundleRejectionCode, String)> {
    assert_closed_schema(
        value,
        ADMISSION_AUTHORITY_RECORD_SCHEMA,
        PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
        "AdmissionAuthorityRecord",
    )
    .err()
    .map(|error| (error.code, error.detail))
}

#[cfg(test)]
pub(super) fn verify_pre_marker_authority_test_frame(
    frame: &AccumulatedBootstrapFrame,
    local_marker: &VerifiedLocalActiveCampaignMarker,
    local_anchor: VerifiedLocalProvisioningAnchor,
    replays: &[HostPromotionLedgerReplay; 3],
    clock: &dyn TrustedMonotonicClock,
) -> Result<(PreMarkerAuthorityBundleV2, VerifiedFence), PreMarkerAuthorityVerificationRejection> {
    verify_pre_marker_authority_bundle_frame(frame, local_marker, local_anchor, replays, clock)
}
