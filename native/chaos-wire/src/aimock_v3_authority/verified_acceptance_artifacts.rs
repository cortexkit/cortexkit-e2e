use super::*;

const SIDECAR_OBSERVATION_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-aimock-sidecar-local-observation-digest/v2";
const RUNNER_OBSERVATION_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-runner-connection-observation-digest/v2";
const RUNNER_STABLE_BINDING_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-runner-stable-subject-key-binding-digest/v2";
const CHALLENGE_UNIQUENESS_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-challenge-uniqueness-key/v2";
const BOOTSTRAP_EPOCH_ID_DOMAIN: &str = "cortexkit-chaos-bootstrap-epoch-id/v2";
const ACCEPTANCE_RECIPE_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-challenge-acceptance-recipe-digest/v2";
const REFUSAL_RECIPE_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-challenge-refusal-recipe-digest/v2";
const ACCEPTANCE_RUNNER_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-challenge-acceptance-runner/v2";
const ACCEPTANCE_HOST_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-challenge-acceptance-host-witness/v2";
const REFUSAL_RUNNER_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-challenge-refusal-runner/v2";
const REFUSAL_HOST_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-challenge-refusal-host-witness/v2";
const MAX_OBSERVATION_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum AcceptanceArtifactsRejectionCode {
    InvalidCanonicalRecipe,
    RecipeSchemaViolation,
    SidecarObservationWrapperDigestMismatch,
    SidecarObservationDigestMismatch,
    SidecarObservationOuterDigestMismatch,
    RunnerObservationWrapperDigestMismatch,
    RunnerObservationDigestMismatch,
    RunnerObservationOuterDigestMismatch,
    ActiveMarkerDigestMismatch,
    ObservationBindingMismatch,
    ChallengeDigestMismatch,
    ObservedPriorSessionHeadMismatch,
    ChallengeUniquenessKeyMismatch,
    BootstrapEpochIdMismatch,
    AcceptanceRecipeDigestMismatch,
    RefusalRecipeDigestMismatch,
    RunnerAuthorityKeyInvalid,
    HostAuthorityKeyInvalid,
    RunnerSignatureInvalid,
    HostWitnessSignatureInvalid,
    DuplicateAcceptanceForbidden,
    RefusalWithoutDuplicate,
    DuplicateEpochCitationMismatch,
    PriorAcceptedCitationMismatch,
}

#[derive(Debug)]
pub(super) struct AcceptanceArtifactsRejection {
    pub(super) code: AcceptanceArtifactsRejectionCode,
    pub(super) detail: String,
}

fn rejection(
    code: AcceptanceArtifactsRejectionCode,
    detail: impl Into<String>,
) -> AcceptanceArtifactsRejection {
    AcceptanceArtifactsRejection {
        code,
        detail: detail.into(),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VerifiedAcceptanceDisposition {
    Accepted,
    Refused,
}

/// Read-only evidence that one acceptance-phase response earned semantic verification.
///
/// The fields and constructor remain private to this verifier submodule, and there is no byte
/// decoder or mutable accessor that can mint or alter the evidence. Although this is evidence
/// rather than a one-shot capability, it deliberately does not implement `Clone`: the two
/// downstream resolvers should borrow it instead of duplicating a refusal that may retain a
/// 512 KiB first-accepted carrier.
pub(super) struct VerifiedAcceptanceArtifacts {
    recipe_bytes: Vec<u8>,
    recipe: Value,
    disposition: VerifiedAcceptanceDisposition,
    challenge_uniqueness_key: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RecipeArm {
    Acceptance,
    Refusal,
}

impl RecipeArm {
    fn schema(self) -> &'static str {
        match self {
            Self::Acceptance => "chaos.bootstrap-challenge-acceptance-recipe/v2",
            Self::Refusal => "chaos.bootstrap-challenge-refusal-recipe/v2",
        }
    }

    fn tag(self) -> &'static str {
        match self {
            Self::Acceptance => "BootstrapChallengeAcceptanceRecipe",
            Self::Refusal => "BootstrapChallengeRefusalRecipe",
        }
    }

    fn frame_kind(self) -> &'static str {
        match self {
            Self::Acceptance => "ChallengeAccepted",
            Self::Refusal => "ChallengeRefused",
        }
    }

    fn registration(self) -> &'static str {
        match self {
            Self::Acceptance => "schema.bootstrap-challenge-acceptance-recipe",
            Self::Refusal => "schema.bootstrap-challenge-refusal-recipe",
        }
    }

    fn recipe_digest_field(self) -> &'static str {
        match self {
            Self::Acceptance => "acceptanceRecipeSha256",
            Self::Refusal => "refusalRecipeSha256",
        }
    }

    fn recipe_digest_domain(self) -> &'static str {
        match self {
            Self::Acceptance => ACCEPTANCE_RECIPE_DIGEST_DOMAIN,
            Self::Refusal => REFUSAL_RECIPE_DIGEST_DOMAIN,
        }
    }

    fn recipe_digest_code(self) -> AcceptanceArtifactsRejectionCode {
        match self {
            Self::Acceptance => AcceptanceArtifactsRejectionCode::AcceptanceRecipeDigestMismatch,
            Self::Refusal => AcceptanceArtifactsRejectionCode::RefusalRecipeDigestMismatch,
        }
    }

    fn runner_signature_domain(self) -> &'static str {
        match self {
            Self::Acceptance => ACCEPTANCE_RUNNER_SIGNATURE_DOMAIN,
            Self::Refusal => REFUSAL_RUNNER_SIGNATURE_DOMAIN,
        }
    }

    fn host_signature_domain(self) -> &'static str {
        match self {
            Self::Acceptance => ACCEPTANCE_HOST_SIGNATURE_DOMAIN,
            Self::Refusal => REFUSAL_HOST_SIGNATURE_DOMAIN,
        }
    }
}

fn strict_recipe(bytes: &[u8]) -> Result<(Value, RecipeArm), AcceptanceArtifactsRejection> {
    let canonical_bytes = match canonicalize_bootstrap_v2_for_parity(
        bytes,
        BootstrapV2SourceFormatForParity::CanonicalJson,
    ) {
        BootstrapV2CanonicalizationResultForParity::Canonicalized {
            canonical_bytes, ..
        } if canonical_bytes == bytes => canonical_bytes,
        BootstrapV2CanonicalizationResultForParity::Canonicalized { .. }
        | BootstrapV2CanonicalizationResultForParity::Rejected { .. } => {
            return Err(rejection(
                AcceptanceArtifactsRejectionCode::InvalidCanonicalRecipe,
                "acceptance response is not exact CanonicalJsonV2",
            ));
        }
    };
    let recipe: Value = serde_json::from_slice(&canonical_bytes).map_err(|error| {
        rejection(
            AcceptanceArtifactsRejectionCode::InvalidCanonicalRecipe,
            format!("acceptance response JSON cannot be parsed: {error}"),
        )
    })?;
    let arm = match (
        recipe.get("schemaVersion").and_then(Value::as_str),
        recipe.get("tag").and_then(Value::as_str),
    ) {
        (
            Some("chaos.bootstrap-challenge-acceptance-recipe/v2"),
            Some("BootstrapChallengeAcceptanceRecipe"),
        ) => RecipeArm::Acceptance,
        (
            Some("chaos.bootstrap-challenge-refusal-recipe/v2"),
            Some("BootstrapChallengeRefusalRecipe"),
        ) => RecipeArm::Refusal,
        _ => {
            return Err(rejection(
                AcceptanceArtifactsRejectionCode::RecipeSchemaViolation,
                "acceptance response does not select exactly one closed response arm",
            ));
        }
    };
    Ok((recipe, arm))
}

struct ObservationSpec {
    wrapper_field: &'static str,
    outer_digest_field: &'static str,
    expected_schema: &'static str,
    nested_digest_field: &'static str,
    nested_digest_domain: &'static str,
    wrapper_code: AcceptanceArtifactsRejectionCode,
    nested_code: AcceptanceArtifactsRejectionCode,
    outer_code: AcceptanceArtifactsRejectionCode,
}

fn observation_value(
    recipe: &Value,
    spec: ObservationSpec,
) -> Result<Value, AcceptanceArtifactsRejection> {
    const WRAPPER_FIELDS: [&str; 6] = [
        "schemaVersion",
        "schemaId",
        "encoding",
        "bytesBase64",
        "byteLength",
        "sha256",
    ];
    let ObservationSpec {
        wrapper_field,
        outer_digest_field,
        expected_schema,
        nested_digest_field,
        nested_digest_domain,
        wrapper_code,
        nested_code,
        outer_code,
    } = spec;
    let wrapper = recipe
        .get(wrapper_field)
        .and_then(Value::as_object)
        .ok_or_else(|| rejection(wrapper_code, format!("{wrapper_field} is not an object")))?;
    let actual_fields = wrapper.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected_fields = WRAPPER_FIELDS.into_iter().collect::<BTreeSet<_>>();
    if actual_fields != expected_fields
        || wrapper.get("schemaVersion").and_then(Value::as_str) != Some("chaos.canonical-bytes/v2")
        || wrapper.get("schemaId").and_then(Value::as_str) != Some(expected_schema)
        || wrapper.get("encoding").and_then(Value::as_str) != Some("CanonicalJson")
    {
        return Err(rejection(
            wrapper_code,
            format!("{wrapper_field} CanonicalBytesV2 metadata is not exact"),
        ));
    }
    let encoded = wrapper
        .get("bytesBase64")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let bytes = BASE64.decode(encoded).map_err(|_| {
        rejection(
            wrapper_code,
            format!("{wrapper_field} bytes are not base64"),
        )
    })?;
    // `STANDARD` decoding rejects non-canonical padding and trailing bits before this point, so
    // the re-encode comparison is a dominated defensive invariant rather than a caller-reachable
    // arm. Length, declared length, and digest remain independently reachable.
    if BASE64.encode(&bytes) != encoded
        || bytes.len() > MAX_OBSERVATION_BYTES
        || wrapper.get("byteLength").and_then(Value::as_u64) != u64::try_from(bytes.len()).ok()
        || wrapper.get("sha256").and_then(Value::as_str) != Some(digest(&bytes).as_str())
    {
        return Err(rejection(
            wrapper_code,
            format!("{wrapper_field} bytes, length, cap, or raw digest drifted"),
        ));
    }
    let canonical_observation = match canonicalize_bootstrap_v2_for_parity(
        &bytes,
        BootstrapV2SourceFormatForParity::CanonicalJson,
    ) {
        BootstrapV2CanonicalizationResultForParity::Canonicalized {
            canonical_bytes, ..
        } if canonical_bytes == bytes => canonical_bytes,
        BootstrapV2CanonicalizationResultForParity::Canonicalized { .. }
        | BootstrapV2CanonicalizationResultForParity::Rejected { .. } => {
            return Err(rejection(
                nested_code,
                format!("{wrapper_field} does not contain exact CanonicalJsonV2"),
            ));
        }
    };
    let observation: Value = serde_json::from_slice(&canonical_observation).map_err(|error| {
        rejection(
            nested_code,
            format!("{wrapper_field} observation cannot be parsed: {error}"),
        )
    })?;
    let mut preimage = observation.as_object().cloned().ok_or_else(|| {
        rejection(
            nested_code,
            format!("{wrapper_field} observation is not an object"),
        )
    })?;
    let claimed_nested_digest = preimage
        .remove(nested_digest_field)
        .and_then(|value| value.as_str().map(ToOwned::to_owned));
    let expected_nested_digest = domain_digest(nested_digest_domain, &Value::Object(preimage))
        .map_err(|error| rejection(nested_code, error.0))?;
    if claimed_nested_digest.as_deref() != Some(expected_nested_digest.as_str()) {
        return Err(rejection(
            nested_code,
            format!("{nested_digest_field} is not recomputed from the nested observation"),
        ));
    }
    if recipe.get(outer_digest_field).and_then(Value::as_str) != claimed_nested_digest.as_deref() {
        return Err(rejection(
            outer_code,
            format!("{outer_digest_field} does not equal the nested trailing digest"),
        ));
    }
    Ok(observation)
}

fn assert_recipe_schema(
    recipe_bytes: &[u8],
    arm: RecipeArm,
) -> Result<(), AcceptanceArtifactsRejection> {
    let frame = json!({
        "schemaVersion": "chaos.bootstrap-frame/v2",
        "tag": "BootstrapFrame",
        "frameKind": arm.frame_kind(),
        "schemaId": arm.schema(),
        "encoding": "CanonicalJson",
        "payloadBase64": BASE64.encode(recipe_bytes),
        "decodedLength": recipe_bytes.len(),
        "payloadSha256": digest(recipe_bytes),
    });
    match parse_bootstrap_v2_artifact_for_parity(&canonical(&frame)) {
        BootstrapV2ArtifactResultForParity::Parsed { artifact, .. }
            if artifact.resolved_registration_id() == arm.registration()
                && artifact.exact_payload_bytes() == recipe_bytes =>
        {
            Ok(())
        }
        BootstrapV2ArtifactResultForParity::Parsed { .. } => Err(rejection(
            AcceptanceArtifactsRejectionCode::RecipeSchemaViolation,
            "acceptance response schema dispatch drifted",
        )),
        BootstrapV2ArtifactResultForParity::Rejected { error, .. } => Err(rejection(
            AcceptanceArtifactsRejectionCode::RecipeSchemaViolation,
            format!("acceptance response schema rejected with {:?}", error.code),
        )),
    }
}

fn challenge_digest(recipe: &Value) -> Result<String, AcceptanceArtifactsRejection> {
    let encoded = recipe
        .get("challengeBase64")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let challenge = BASE64.decode(encoded).map_err(|_| {
        rejection(
            AcceptanceArtifactsRejectionCode::ChallengeDigestMismatch,
            "challengeBase64 is not base64",
        )
    })?;
    let expected = digest(&challenge);
    // The decoder rejects non-canonical padding and trailing bits, so the re-encode arm is
    // dominated by decoding. Challenge width and raw digest are independently reachable.
    if challenge.len() != 32
        || BASE64.encode(&challenge) != encoded
        || recipe.get("challengeSha256").and_then(Value::as_str) != Some(expected.as_str())
    {
        return Err(rejection(
            AcceptanceArtifactsRejectionCode::ChallengeDigestMismatch,
            "challengeSha256 is not the raw digest of the exact 32-byte challenge",
        ));
    }
    Ok(expected)
}

fn runner_stable_binding(recipe: &Value) -> Result<String, AcceptanceArtifactsRejection> {
    let subject = recipe.pointer("/runnerAuthority/subject").ok_or_else(|| {
        rejection(
            AcceptanceArtifactsRejectionCode::RecipeSchemaViolation,
            "runnerAuthority subject is missing",
        )
    })?;
    let subject_key = recipe
        .pointer("/runnerAuthority/subjectKey")
        .ok_or_else(|| {
            rejection(
                AcceptanceArtifactsRejectionCode::RecipeSchemaViolation,
                "runnerAuthority subjectKey is missing",
            )
        })?;
    let preimage = json!({
        "role": "Runner",
        "machineIdSha256": subject.get("machineIdSha256").cloned().unwrap_or(Value::Null),
        "bootId": subject.get("bootId").cloned().unwrap_or(Value::Null),
        "nodeUid": subject.get("nodeUid").cloned().unwrap_or(Value::Null),
        "hostIncarnation": subject.get("hostIncarnation").cloned().unwrap_or(Value::Null),
        "subjectKey": subject_key,
    });
    // The recipe deliberately has no caller-supplied stable-binding field. Its recomputation is
    // therefore consumed directly by the uniqueness preimage; a separate mismatch check would
    // be dominated by that comparison rather than observing an independent supplied value.
    domain_digest(RUNNER_STABLE_BINDING_DIGEST_DOMAIN, &preimage).map_err(|error| {
        rejection(
            AcceptanceArtifactsRejectionCode::ChallengeUniquenessKeyMismatch,
            error.0,
        )
    })
}

fn expected_uniqueness_key(
    active_marker_digest: &str,
    stable_binding: &str,
    challenge_sha256: &str,
) -> Result<String, AcceptanceArtifactsRejection> {
    domain_digest(
        CHALLENGE_UNIQUENESS_DIGEST_DOMAIN,
        &json!({
            "activeMarkerDigest": active_marker_digest,
            "runnerStableSubjectKeyBindingSha256": stable_binding,
            "challengeSha256": challenge_sha256,
        }),
    )
    .map_err(|error| {
        rejection(
            AcceptanceArtifactsRejectionCode::ChallengeUniquenessKeyMismatch,
            error.0,
        )
    })
}

fn expected_epoch_id(
    recipe: &Value,
    uniqueness_key: &str,
    challenge_sha256: &str,
) -> Result<String, AcceptanceArtifactsRejection> {
    domain_digest(
        BOOTSTRAP_EPOCH_ID_DOMAIN,
        &json!({
            "connectionAttemptId": recipe.get("connectionAttemptId").cloned().unwrap_or(Value::Null),
            "challengeUniquenessKey": uniqueness_key,
            "challengeSha256": challenge_sha256,
            "observedPriorSessionHead": recipe.get("observedPriorSessionHead").cloned().unwrap_or(Value::Null),
        }),
    )
    .map_err(|error| {
        rejection(
            AcceptanceArtifactsRejectionCode::BootstrapEpochIdMismatch,
            error.0,
        )
    })
}

fn assert_recipe_digest(
    recipe: &Value,
    arm: RecipeArm,
) -> Result<(), AcceptanceArtifactsRejection> {
    let mut preimage = recipe.as_object().cloned().ok_or_else(|| {
        rejection(
            AcceptanceArtifactsRejectionCode::RecipeSchemaViolation,
            "acceptance response is not an object",
        )
    })?;
    let claimed = preimage
        .remove(arm.recipe_digest_field())
        .and_then(|value| value.as_str().map(ToOwned::to_owned));
    preimage.remove("runnerSignature");
    preimage.remove("hostWitnessSignature");
    let expected = domain_digest(arm.recipe_digest_domain(), &Value::Object(preimage))
        .map_err(|error| rejection(arm.recipe_digest_code(), error.0))?;
    if claimed.as_deref() != Some(expected.as_str()) {
        return Err(rejection(
            arm.recipe_digest_code(),
            format!(
                "{} is not recomputed over the exact fields before it",
                arm.recipe_digest_field()
            ),
        ));
    }
    Ok(())
}

fn authority_key(
    recipe: &Value,
    authority_field: &str,
    kind: LongLivedRecipeKind,
    code: AcceptanceArtifactsRejectionCode,
) -> Result<TrustedBootstrapKey, AcceptanceArtifactsRejection> {
    let key = recipe
        .get(authority_field)
        .and_then(|authority| authority.get("subjectKey"))
        .cloned()
        .ok_or_else(|| rejection(code, format!("{authority_field} subjectKey is missing")))?;
    // Only the shared AuthorityKeyV2/SPKI parser is reused here. None of the long-lived
    // enrollment subject-POP challenge checks participate in connection acceptance.
    parse_subject_key(&json!({ "subjectKey": key }), kind)
        .map_err(|error| rejection(code, error.detail))
}

fn signature_preimage(
    recipe: &Value,
    domain: &str,
    code: AcceptanceArtifactsRejectionCode,
) -> Result<Vec<u8>, AcceptanceArtifactsRejection> {
    let mut fields = recipe.as_object().cloned().ok_or_else(|| {
        rejection(
            code,
            "acceptance response signature preimage is not an object",
        )
    })?;
    fields.remove("runnerSignature");
    fields.remove("hostWitnessSignature");
    recipe_signature_preimage(domain, &Value::Object(fields))
        .map_err(|error| rejection(code, error.detail))
}

fn verify_signature(
    recipe: &Value,
    signature_field: &str,
    expected_role: &str,
    key: &TrustedBootstrapKey,
    domain: &str,
    code: AcceptanceArtifactsRejectionCode,
) -> Result<(), AcceptanceArtifactsRejection> {
    let signature = recipe
        .get(signature_field)
        .ok_or_else(|| rejection(code, format!("{signature_field} is missing")))?;
    // Each response schema fixes the role of each signature field before this helper runs, so
    // the role arm is dominated by schema validation. The key-join arm remains independently
    // reachable because schema validation cannot compare signature metadata to subjectKey.
    if signature.get("role").and_then(Value::as_str) != Some(expected_role)
        || !authority_signature_joins_enrolled_key(signature, key)
    {
        return Err(rejection(
            code,
            format!("{signature_field} metadata does not equal {expected_role} authority"),
        ));
    }
    let preimage = signature_preimage(recipe, domain, code)?;
    verify_subject_signature_crypto(signature, key, &preimage)
        .map_err(|error| rejection(code, error.detail))
}

fn expected_prior_accepted(first: &FirstAcceptedRunnerChallenge) -> Value {
    let carrier_sha256 = digest(&first.carrier_bytes);
    json!({
        "carrier": {
            "schemaVersion": "chaos.canonical-bytes/v2",
            "schemaId": "chaos.runner-durable-record/v2",
            "encoding": "CanonicalJson",
            "bytesBase64": BASE64.encode(&first.carrier_bytes),
            "byteLength": first.carrier_bytes.len(),
            "sha256": carrier_sha256,
        },
        "carrierSha256": carrier_sha256,
        "receipt": first.receipt.0.clone(),
        "head": first.head.0.clone(),
    })
}

/// Verifies an exact acceptance or duplicate-refusal recipe against independently earned roots.
///
/// The replay is consumed as evidence: this function neither reopens the ledger nor reconstructs
/// its first-accepted map. The local marker digest is likewise taken only from the descriptor-
/// backed marker witness, so the campaign marker comparison is a cross-origin check rather than
/// self-consistency between two runner-supplied values.
pub(super) fn verify_acceptance_artifacts(
    recipe_bytes: &[u8],
    replay: &VerifiedRunnerLedgerReplay,
    local_marker: &VerifiedLocalActiveCampaignMarker,
) -> Result<VerifiedAcceptanceArtifacts, AcceptanceArtifactsRejection> {
    let (recipe, arm) = strict_recipe(recipe_bytes)?;
    let sidecar_observation = observation_value(
        &recipe,
        ObservationSpec {
            wrapper_field: "sidecarLocalObservation",
            outer_digest_field: "sidecarLocalObservationSha256",
            expected_schema: "chaos.sidecar-local-observation/v2",
            nested_digest_field: "sidecarLocalObservationSha256",
            nested_digest_domain: SIDECAR_OBSERVATION_DIGEST_DOMAIN,
            wrapper_code: AcceptanceArtifactsRejectionCode::SidecarObservationWrapperDigestMismatch,
            nested_code: AcceptanceArtifactsRejectionCode::SidecarObservationDigestMismatch,
            outer_code: AcceptanceArtifactsRejectionCode::SidecarObservationOuterDigestMismatch,
        },
    )?;
    let runner_observation = observation_value(
        &recipe,
        ObservationSpec {
            wrapper_field: "runnerConnectionObservation",
            outer_digest_field: "runnerConnectionObservationSha256",
            expected_schema: "chaos.runner-connection-observation/v2",
            nested_digest_field: "runnerConnectionObservationSha256",
            nested_digest_domain: RUNNER_OBSERVATION_DIGEST_DOMAIN,
            wrapper_code: AcceptanceArtifactsRejectionCode::RunnerObservationWrapperDigestMismatch,
            nested_code: AcceptanceArtifactsRejectionCode::RunnerObservationDigestMismatch,
            outer_code: AcceptanceArtifactsRejectionCode::RunnerObservationOuterDigestMismatch,
        },
    )?;

    let local_marker_digest = local_marker.active_marker_digest.as_str();
    if recipe
        .pointer("/campaign/activeMarkerDigest")
        .and_then(Value::as_str)
        != Some(local_marker_digest)
        || sidecar_observation
            .get("activeMarkerDigest")
            .and_then(Value::as_str)
            != Some(local_marker_digest)
        || runner_observation
            .get("activeMarkerDigest")
            .and_then(Value::as_str)
            != Some(local_marker_digest)
    {
        return Err(rejection(
            AcceptanceArtifactsRejectionCode::ActiveMarkerDigestMismatch,
            "campaign and both observations do not equal the independently read local marker digest",
        ));
    }

    let connection_attempt_id = recipe.get("connectionAttemptId").and_then(Value::as_str);
    if sidecar_observation
        .get("connectionAttemptId")
        .and_then(Value::as_str)
        != connection_attempt_id
        || runner_observation
            .get("connectionAttemptId")
            .and_then(Value::as_str)
            != connection_attempt_id
    {
        return Err(rejection(
            AcceptanceArtifactsRejectionCode::ObservationBindingMismatch,
            "both observations must name the response connectionAttemptId",
        ));
    }

    let challenge_sha256 = challenge_digest(&recipe)?;
    if runner_observation
        .get("challengeSha256")
        .and_then(Value::as_str)
        != Some(challenge_sha256.as_str())
    {
        return Err(rejection(
            AcceptanceArtifactsRejectionCode::ObservationBindingMismatch,
            "runner observation does not name the exact challenge digest",
        ));
    }
    if recipe.get("observedPriorSessionHead") != Some(&replay.current_head) {
        return Err(rejection(
            AcceptanceArtifactsRejectionCode::ObservedPriorSessionHeadMismatch,
            "observedPriorSessionHead does not equal the verified replay current head",
        ));
    }

    let stable_binding = runner_stable_binding(&recipe)?;
    let uniqueness_key =
        expected_uniqueness_key(local_marker_digest, &stable_binding, &challenge_sha256)?;
    if recipe.get("challengeUniquenessKey").and_then(Value::as_str) != Some(uniqueness_key.as_str())
    {
        return Err(rejection(
            AcceptanceArtifactsRejectionCode::ChallengeUniquenessKeyMismatch,
            "challengeUniquenessKey is not recomputed from marker, stable Runner binding, and challenge",
        ));
    }

    let first_accepted = replay.first_accepted_challenges.get(&uniqueness_key);
    match arm {
        RecipeArm::Acceptance => {
            let epoch_id = expected_epoch_id(&recipe, &uniqueness_key, &challenge_sha256)?;
            if recipe.get("bootstrapEpochId").and_then(Value::as_str) != Some(epoch_id.as_str()) {
                return Err(rejection(
                    AcceptanceArtifactsRejectionCode::BootstrapEpochIdMismatch,
                    "bootstrapEpochId is not recomputed from the exact replay head and challenge binding",
                ));
            }
            if first_accepted.is_some() {
                return Err(rejection(
                    AcceptanceArtifactsRejectionCode::DuplicateAcceptanceForbidden,
                    "a replayed first acceptance forbids another acceptance for the uniqueness key",
                ));
            }
        }
        RecipeArm::Refusal => {
            let first = first_accepted.ok_or_else(|| {
                rejection(
                    AcceptanceArtifactsRejectionCode::RefusalWithoutDuplicate,
                    "duplicate refusal has no first accepted carrier in verified replay",
                )
            })?;
            if recipe
                .get("duplicateOfBootstrapEpochId")
                .and_then(Value::as_str)
                != Some(first.bootstrap_epoch_id.as_str())
            {
                return Err(rejection(
                    AcceptanceArtifactsRejectionCode::DuplicateEpochCitationMismatch,
                    "duplicate refusal does not cite the first accepted bootstrapEpochId",
                ));
            }
            if recipe.get("priorAccepted") != Some(&expected_prior_accepted(first)) {
                return Err(rejection(
                    AcceptanceArtifactsRejectionCode::PriorAcceptedCitationMismatch,
                    "duplicate refusal does not cite the exact first accepted full carrier",
                ));
            }
        }
    }

    assert_recipe_schema(recipe_bytes, arm)?;
    assert_recipe_digest(&recipe, arm)?;
    let runner_key = authority_key(
        &recipe,
        "runnerAuthority",
        LongLivedRecipeKind::Runner,
        AcceptanceArtifactsRejectionCode::RunnerAuthorityKeyInvalid,
    )?;
    let host_key = authority_key(
        &recipe,
        "hostAuthority",
        LongLivedRecipeKind::HostWitness,
        AcceptanceArtifactsRejectionCode::HostAuthorityKeyInvalid,
    )?;
    verify_signature(
        &recipe,
        "runnerSignature",
        "Runner",
        &runner_key,
        arm.runner_signature_domain(),
        AcceptanceArtifactsRejectionCode::RunnerSignatureInvalid,
    )?;
    verify_signature(
        &recipe,
        "hostWitnessSignature",
        "HostWitness",
        &host_key,
        arm.host_signature_domain(),
        AcceptanceArtifactsRejectionCode::HostWitnessSignatureInvalid,
    )?;

    Ok(VerifiedAcceptanceArtifacts {
        recipe_bytes: recipe_bytes.to_vec(),
        recipe,
        disposition: match arm {
            RecipeArm::Acceptance => VerifiedAcceptanceDisposition::Accepted,
            RecipeArm::Refusal => VerifiedAcceptanceDisposition::Refused,
        },
        challenge_uniqueness_key: uniqueness_key,
    })
}

/// Projects only an accepted response; a verified duplicate refusal remains non-minting evidence.
pub(super) fn project_accepted_carrier_epoch(
    verified: VerifiedAcceptanceArtifacts,
) -> Option<AcceptedCarrierEpochProjectionV2> {
    if verified.disposition != VerifiedAcceptanceDisposition::Accepted {
        return None;
    }
    let challenge: [u8; 32] = BASE64
        .decode(
            verified
                .recipe
                .get("challengeBase64")
                .and_then(Value::as_str)
                .expect("verified acceptance has challengeBase64"),
        )
        .expect("verified acceptance challenge is Base64")
        .try_into()
        .expect("verified acceptance challenge is 32 bytes");
    Some(AcceptedCarrierEpochProjectionV2 {
        carrier_bytes: verified.recipe_bytes,
        campaign_id: verified
            .recipe
            .pointer("/campaign/campaignId")
            .and_then(Value::as_str)
            .expect("verified acceptance has campaignId")
            .to_owned(),
        connection_attempt_id: verified
            .recipe
            .get("connectionAttemptId")
            .and_then(Value::as_str)
            .expect("verified acceptance has connectionAttemptId")
            .to_owned(),
        connection_challenge: challenge,
    })
}
