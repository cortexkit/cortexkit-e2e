use super::*;

pub(super) fn status_carrier_vector_rejection(
    code: BootstrapStatusCarrierVectorRejectionCode,
    detail: impl Into<String>,
) -> BootstrapStatusCarrierVectorRejection {
    BootstrapStatusCarrierVectorRejection {
        code,
        detail: detail.into(),
    }
}

impl BootstrapStatusRecipeArm {
    #[cfg(test)]
    pub(super) const ALL: [Self; 4] = [
        Self::TrustStatus,
        Self::RunnerEnrollment,
        Self::HostWitnessEnrollment,
        Self::VerifierEnrollment,
    ];

    pub(super) fn from_route(frame: &AccumulatedBootstrapFrame) -> Option<Self> {
        match (
            frame.registration_id.as_str(),
            frame.schema_id.as_str(),
            frame.encoding.as_str(),
        ) {
            (
                "schema.bootstrap-trust-status-recipe",
                "chaos.bootstrap-trust-status-recipe/v2",
                "CanonicalJson",
            ) => Some(Self::TrustStatus),
            (
                "schema.bootstrap-runner-enrollment-recipe",
                "chaos.bootstrap-runner-enrollment-recipe/v2",
                "CanonicalJson",
            ) => Some(Self::RunnerEnrollment),
            (
                "schema.bootstrap-host-witness-enrollment-recipe",
                "chaos.bootstrap-host-witness-enrollment-recipe/v2",
                "CanonicalJson",
            ) => Some(Self::HostWitnessEnrollment),
            (
                "schema.bootstrap-executor-admission-verifier-enrollment-recipe",
                "chaos.bootstrap-executor-admission-verifier-enrollment-recipe/v2",
                "CanonicalJson",
            ) => Some(Self::VerifierEnrollment),
            _ => None,
        }
    }

    pub(super) const fn schema_source(self) -> &'static str {
        match self {
            Self::TrustStatus => BOOTSTRAP_TRUST_STATUS_RECIPE_SCHEMA,
            Self::RunnerEnrollment => BOOTSTRAP_RUNNER_ENROLLMENT_RECIPE_SCHEMA,
            Self::HostWitnessEnrollment => BOOTSTRAP_HOST_WITNESS_ENROLLMENT_RECIPE_SCHEMA,
            Self::VerifierEnrollment => BOOTSTRAP_VERIFIER_ENROLLMENT_RECIPE_SCHEMA,
        }
    }

    pub(super) const fn expected_role(self) -> Option<&'static str> {
        match self {
            Self::TrustStatus => None,
            Self::RunnerEnrollment => Some("Runner"),
            Self::HostWitnessEnrollment => Some("HostWitness"),
            Self::VerifierEnrollment => Some("ExecutorAdmissionVerifier"),
        }
    }

    pub(super) const fn digest_field(self) -> &'static str {
        match self {
            Self::TrustStatus => "statusRecipeSha256",
            Self::RunnerEnrollment => "runnerEnrollmentRecipeSha256",
            Self::HostWitnessEnrollment => "hostWitnessEnrollmentRecipeSha256",
            Self::VerifierEnrollment => "executorAdmissionVerifierEnrollmentRecipeSha256",
        }
    }

    pub(super) const fn digest_domain(self) -> &'static str {
        match self {
            Self::TrustStatus => STATUS_RECIPE_DIGEST_DOMAIN,
            Self::RunnerEnrollment => RUNNER_ENROLLMENT_RECIPE_DIGEST_DOMAIN,
            Self::HostWitnessEnrollment => HOST_WITNESS_ENROLLMENT_RECIPE_DIGEST_DOMAIN,
            Self::VerifierEnrollment => VERIFIER_ENROLLMENT_RECIPE_DIGEST_DOMAIN,
        }
    }

    pub(super) const fn signature_domain(self) -> &'static str {
        match self {
            Self::TrustStatus => STATUS_SIGNATURE_DOMAIN,
            Self::RunnerEnrollment => RUNNER_ENROLLMENT_SIGNATURE_DOMAIN,
            Self::HostWitnessEnrollment => HOST_WITNESS_ENROLLMENT_SIGNATURE_DOMAIN,
            Self::VerifierEnrollment => VERIFIER_ENROLLMENT_SIGNATURE_DOMAIN,
        }
    }

    pub(super) const fn pop_signature_domain(self) -> Option<&'static str> {
        match self {
            Self::TrustStatus => None,
            Self::RunnerEnrollment => Some(RUNNER_ENROLLMENT_POP_SIGNATURE_DOMAIN),
            Self::HostWitnessEnrollment => Some(HOST_WITNESS_ENROLLMENT_POP_SIGNATURE_DOMAIN),
            Self::VerifierEnrollment => Some(VERIFIER_ENROLLMENT_POP_SIGNATURE_DOMAIN),
        }
    }

    pub(super) const fn is_host_witness_enrollment(self) -> bool {
        matches!(self, Self::HostWitnessEnrollment)
    }
}

pub(super) fn bootstrap_ead_signer_keys<'a>(
    roster: &'a VerifiedBootstrapRosterCarrierVectors,
    status: &'a VerifiedBootstrapStatusCarrierVectors,
) -> Result<BootstrapEadSignerKeys<'a>, &'static str> {
    let mut verifier = None;
    let mut host_witness = None;
    for carrier in status.status_carriers.as_slice() {
        if let Some(key) = carrier.verified_projection.active_trusted_key.as_ref() {
            match key.role.as_str() {
                "ExecutorAdmissionVerifier" => verifier = Some(key),
                "HostWitness" => host_witness = Some(key),
                _ => {}
            }
        }
    }
    Ok(BootstrapEadSignerKeys {
        verifier: verifier.ok_or("status vector has no active ExecutorAdmissionVerifier key")?,
        host_witness: host_witness.ok_or("status vector has no active HostWitness key")?,
        admission_signer: &roster.final_roster.admission_signer.key,
    })
}

pub(super) fn status_value_without_fields(
    value: &Value,
    field_names: &[&str],
    code: BootstrapStatusCarrierVectorRejectionCode,
    label: &str,
) -> Result<Value, BootstrapStatusCarrierVectorRejection> {
    let mut fields = value.as_object().cloned().ok_or_else(|| {
        status_carrier_vector_rejection(code, format!("{label} is not an object"))
    })?;
    for field_name in field_names {
        fields.remove(*field_name);
    }
    Ok(Value::Object(fields))
}

pub(super) fn assert_status_closed_schema(
    value: &Value,
    schema_source: &str,
    code: BootstrapStatusCarrierVectorRejectionCode,
    label: &str,
) -> Result<(), BootstrapStatusCarrierVectorRejection> {
    let schema: Value = serde_json::from_str(schema_source).map_err(|error| {
        status_carrier_vector_rejection(code, format!("{label} schema cannot be parsed: {error}"))
    })?;
    let validator = jsonschema::draft7::new(&schema).map_err(|error| {
        status_carrier_vector_rejection(code, format!("{label} schema cannot compile: {error}"))
    })?;
    let errors = validator
        .iter_errors(value)
        .map(|error| format!("{} {error}", error.instance_path()))
        .collect::<Vec<_>>();
    if !errors.is_empty() {
        return Err(status_carrier_vector_rejection(
            code,
            format!("{label} violates its closed schema: {}", errors.join("; ")),
        ));
    }
    Ok(())
}

pub(super) fn decode_status_canonical_bytes(
    wrapper: &Value,
    expected_schema_id: &str,
    label: &str,
) -> Result<(Vec<u8>, Value), BootstrapStatusCarrierVectorRejection> {
    const FIELDS: &[&str] = &[
        "schemaVersion",
        "schemaId",
        "encoding",
        "bytesBase64",
        "byteLength",
        "sha256",
    ];
    let object = wrapper.as_object().ok_or_else(|| {
        status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
            format!("{label} byte wrapper is not an object"),
        )
    })?;
    if object.len() != FIELDS.len() || FIELDS.iter().any(|field| !object.contains_key(*field)) {
        return Err(status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
            format!("{label} byte wrapper is not closed"),
        ));
    }
    if wrapper.get("schemaVersion").and_then(Value::as_str) != Some("chaos.canonical-bytes/v2")
        || wrapper.get("schemaId").and_then(Value::as_str) != Some(expected_schema_id)
        || wrapper.get("encoding").and_then(Value::as_str) != Some("CanonicalJson")
    {
        return Err(status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
            format!("{label} does not bind {expected_schema_id} as CanonicalJson"),
        ));
    }
    let encoded = wrapper
        .get("bytesBase64")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            status_carrier_vector_rejection(
                BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
                format!("{label} omits bytesBase64"),
            )
        })?;
    let bytes = BASE64.decode(encoded).map_err(|_| {
        status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
            format!("{label} bytes are not base64"),
        )
    })?;
    if bytes.is_empty()
        || bytes.len() > MAX_BOOTSTRAP_STATUS_CARRIER_BYTES
        || BASE64.encode(&bytes) != encoded
        || wrapper.get("byteLength").and_then(Value::as_u64) != u64::try_from(bytes.len()).ok()
        || wrapper.get("sha256").and_then(Value::as_str) != Some(digest(&bytes).as_str())
    {
        return Err(status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
            format!("{label} bytes, length, digest, or cap is invalid"),
        ));
    }
    let value = match canonicalize_bootstrap_v2_for_parity(
        &bytes,
        BootstrapV2SourceFormatForParity::CanonicalJson,
    ) {
        BootstrapV2CanonicalizationResultForParity::Canonicalized {
            canonical_bytes, ..
        } if canonical_bytes == bytes => serde_json::from_slice(&bytes).ok(),
        BootstrapV2CanonicalizationResultForParity::Canonicalized { .. }
        | BootstrapV2CanonicalizationResultForParity::Rejected { .. } => None,
    }
    .ok_or_else(|| {
        status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
            format!("{label} is not exact CanonicalJsonV2"),
        )
    })?;
    Ok((bytes, value))
}

pub(super) fn status_signature_preimage(
    domain: &str,
    value: &Value,
    code: BootstrapStatusCarrierVectorRejectionCode,
    label: &str,
) -> Result<Vec<u8>, BootstrapStatusCarrierVectorRejection> {
    let bytes = canonical(value);
    let length = u32::try_from(bytes.len()).map_err(|_| {
        status_carrier_vector_rejection(code, format!("{label} preimage exceeds u32"))
    })?;
    let mut preimage = domain.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&length.to_be_bytes());
    preimage.extend_from_slice(&bytes);
    Ok(preimage)
}

pub(super) fn parse_status_subject_key(
    recipe: &Value,
    expected_role: &str,
) -> Result<TrustedBootstrapKey, BootstrapStatusCarrierVectorRejection> {
    let key = recipe.get("subjectKey").unwrap_or(&Value::Null);
    let role = key.get("role").and_then(Value::as_str);
    if role != Some(expected_role)
        || recipe.pointer("/subject/role").and_then(Value::as_str) != Some(expected_role)
    {
        return Err(status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::SubjectRoleMismatch,
            "enrollment/status subject and subject-key roles do not equal the selected arm",
        ));
    }
    let key_id = key.get("keyId").and_then(Value::as_str).ok_or_else(|| {
        status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::SubjectKeyInvalid,
            "subject key omits keyId",
        )
    })?;
    let encoded = key
        .get("spkiDerBase64")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            status_carrier_vector_rejection(
                BootstrapStatusCarrierVectorRejectionCode::SubjectKeyInvalid,
                "subject key omits SPKI",
            )
        })?;
    let spki_der = BASE64.decode(encoded).map_err(|_| {
        status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::SubjectKeyInvalid,
            "subject-key SPKI is not base64",
        )
    })?;
    let spki_sha256 = key
        .get("spkiSha256")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            status_carrier_vector_rejection(
                BootstrapStatusCarrierVectorRejectionCode::SubjectKeyInvalid,
                "subject key omits its SPKI digest",
            )
        })?;
    let algorithm = key
        .get("algorithm")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            status_carrier_vector_rejection(
                BootstrapStatusCarrierVectorRejectionCode::SubjectKeyInvalid,
                "subject key omits its algorithm",
            )
        })?;
    if BASE64.encode(&spki_der) != encoded || digest(&spki_der) != spki_sha256 {
        return Err(status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::SubjectKeyInvalid,
            "subject-key SPKI is not canonical base64 with its exact digest",
        ));
    }
    trusted_bootstrap_key_from_parts(expected_role, key_id, spki_sha256, algorithm, spki_der)
        .map_err(|rejection| {
            status_carrier_vector_rejection(
                BootstrapStatusCarrierVectorRejectionCode::SubjectKeyInvalid,
                format!("subject key was rejected by the {rejection:?} arm"),
            )
        })
}

pub(super) fn verify_status_signature_metadata_and_crypto(
    signature: &Value,
    key: &TrustedBootstrapKey,
    preimage: &[u8],
    code: BootstrapStatusCarrierVectorRejectionCode,
    label: &str,
) -> Result<(), BootstrapStatusCarrierVectorRejection> {
    let encoded_spki = BASE64.encode(&key.spki_der);
    if signature.get("role").and_then(Value::as_str) != Some(key.role.as_str())
        || signature.get("keyId").and_then(Value::as_str) != Some(key.key_id.as_str())
        || signature.get("spkiDerBase64").and_then(Value::as_str) != Some(encoded_spki.as_str())
        || signature.get("spkiSha256").and_then(Value::as_str) != Some(key.spki_sha256.as_str())
        || signature.get("algorithm").and_then(Value::as_str) != Some(key.algorithm.as_str())
    {
        return Err(status_carrier_vector_rejection(
            code,
            format!("{label} metadata does not join its role-selected key"),
        ));
    }
    let encoded = signature
        .get("signatureBase64")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            status_carrier_vector_rejection(code, format!("{label} omits signatureBase64"))
        })?;
    let signature_bytes = BASE64
        .decode(encoded)
        .map_err(|_| status_carrier_vector_rejection(code, format!("{label} is not base64")))?;
    if BASE64.encode(&signature_bytes) != encoded {
        return Err(status_carrier_vector_rejection(
            code,
            format!("{label} is not canonical base64"),
        ));
    }
    verify_trusted_bootstrap_signature(key, preimage, &signature_bytes).map_err(|rejection| {
        status_carrier_vector_rejection(
            code,
            format!("{label} was rejected by the {rejection:?} arm"),
        )
    })
}

pub(super) fn status_admission_root_for_signature<'a>(
    signature: &Value,
    admission_roots: &'a [VerifiedBootstrapControlRoot],
) -> Option<&'a VerifiedBootstrapControlRoot> {
    admission_roots.iter().find(|root| {
        signature.get("role").and_then(Value::as_str) == Some(root.role.as_str())
            && signature.get("keyId").and_then(Value::as_str) == Some(root.key_id.as_str())
            && signature.get("spkiDerBase64").and_then(Value::as_str)
                == Some(root.spki_der_base64.as_str())
            && signature.get("spkiSha256").and_then(Value::as_str)
                == Some(root.spki_sha256.as_str())
            && signature.get("algorithm").and_then(Value::as_str) == Some(root.algorithm.as_str())
    })
}

pub(super) fn verify_enrollment_pop_witness(
    recipe: &Value,
    arm: BootstrapStatusRecipeArm,
    subject_key: &TrustedBootstrapKey,
    admission_roots: &[VerifiedBootstrapControlRoot],
    current_fence_record_sha256: &str,
) -> Result<(), BootstrapStatusCarrierVectorRejection> {
    let expected_role = arm
        .expected_role()
        .expect("only enrollment arms carry POP witnesses");
    let activation = recipe.get("activationAuthority").ok_or_else(|| {
        status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
            "enrollment recipe omits activationAuthority",
        )
    })?;
    let (_, record) = decode_status_canonical_bytes(
        activation.get("record").unwrap_or(&Value::Null),
        "chaos.admission-authority-record/v2",
        "EnrollmentActivated record",
    )?;
    assert_status_closed_schema(
        &record,
        ADMISSION_AUTHORITY_RECORD_SCHEMA,
        BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
        "EnrollmentActivated record",
    )?;
    if record.get("recordKind").and_then(Value::as_str) != Some("EnrollmentActivated") {
        return Err(status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
            "activation authority record kind is not EnrollmentActivated",
        ));
    }
    let record_preimage = status_value_without_fields(
        &record,
        &["recordSha256"],
        BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
        "EnrollmentActivated record",
    )?;
    let expected_record_digest =
        domain_digest(ADMISSION_AUTHORITY_RECORD_DIGEST_DOMAIN, &record_preimage).map_err(
            |error| {
                status_carrier_vector_rejection(
                    BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
                    error.0,
                )
            },
        )?;
    if record.get("recordSha256").and_then(Value::as_str) != Some(expected_record_digest.as_str())
        || activation.get("recordSha256").and_then(Value::as_str)
            != Some(expected_record_digest.as_str())
        || activation.get("receipt") != record.get("receipt")
        || activation.get("head") != record.get("resultingHead")
        || activation.get("position")
            != record
                .get("receipt")
                .and_then(|receipt| receipt.get("position"))
    {
        return Err(status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
            "activationAuthority does not reproduce its record, receipt, head, and position",
        ));
    }

    let (_, signed_frame) = decode_status_canonical_bytes(
        record.get("signedFrame").unwrap_or(&Value::Null),
        "chaos.admission-authority-signed-frame/v2",
        "EnrollmentActivated signed frame",
    )?;
    assert_status_closed_schema(
        &signed_frame,
        ADMISSION_AUTHORITY_SIGNED_FRAME_SCHEMA,
        BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
        "EnrollmentActivated signed frame",
    )?;
    if signed_frame.get("recordKind").and_then(Value::as_str) != Some("EnrollmentActivated") {
        return Err(status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
            "activation authority signed-frame kind is not EnrollmentActivated",
        ));
    }
    let (_, action) = decode_status_canonical_bytes(
        signed_frame.get("signedRecipe").unwrap_or(&Value::Null),
        "chaos.admission-control-action-recipe/v2",
        "EnrollmentActivated action recipe",
    )?;
    assert_status_closed_schema(
        &action,
        ADMISSION_CONTROL_ACTION_RECIPE_SCHEMA,
        BootstrapStatusCarrierVectorRejectionCode::PopWitnessInvalid,
        "EnrollmentActivated action recipe",
    )?;
    let action_signature = signed_frame
        .get("signatures")
        .and_then(Value::as_array)
        .and_then(|signatures| signatures.first())
        .ok_or_else(|| {
            status_carrier_vector_rejection(
                BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
                "EnrollmentActivated signed frame omits its admission-root signature",
            )
        })?;
    let action_root = status_admission_root_for_signature(action_signature, admission_roots)
        .ok_or_else(|| {
            status_carrier_vector_rejection(
                BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
                "EnrollmentActivated signature does not join a verified roster admission root",
            )
        })?;
    verify_status_signature_metadata_and_crypto(
        action_signature,
        &action_root.key,
        &status_signature_preimage(
            "cortexkit-chaos-admission-control-action-recipe/v2",
            &action,
            BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
            "EnrollmentActivated action signature",
        )?,
        BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
        "EnrollmentActivated action signature",
    )?;
    if action.get("actionKind").and_then(Value::as_str) != Some("EnrollmentActivated") {
        return Err(status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::PopWitnessInvalid,
            "activation action kind is not EnrollmentActivated",
        ));
    }
    let action_preimage = status_value_without_fields(
        &action,
        &["actionRecipeSha256"],
        BootstrapStatusCarrierVectorRejectionCode::PopWitnessInvalid,
        "EnrollmentActivated action recipe",
    )?;
    let expected_action_digest = domain_digest(
        ADMISSION_CONTROL_ACTION_RECIPE_DIGEST_DOMAIN,
        &action_preimage,
    )
    .map_err(|error| {
        status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::PopWitnessInvalid,
            error.0,
        )
    })?;
    if action.get("actionRecipeSha256").and_then(Value::as_str)
        != Some(expected_action_digest.as_str())
        || action.get("campaign") != recipe.get("campaign")
        || action.get("subjectAfter") != recipe.get("subject")
        || action.get("subjectKeyAfter") != recipe.get("subjectKey")
        || action.get("enrollmentIdAfter") != recipe.get("enrollmentId")
        || action.get("validity") != recipe.get("validity")
    {
        return Err(status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::PopWitnessInvalid,
            "EnrollmentActivated action does not digest and cross-join the enrollment recipe",
        ));
    }

    let evidence = action.get("evidence").ok_or_else(|| {
        status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::PopWitnessInvalid,
            "EnrollmentActivated action omits its sole POP evidence wrapper",
        )
    })?;
    let evidence_digest = evidence
        .get("sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            status_carrier_vector_rejection(
                BootstrapStatusCarrierVectorRejectionCode::PopWitnessInvalid,
                "POP evidence wrapper omits sha256",
            )
        })?;
    let (_, pop) = decode_status_canonical_bytes(
        evidence,
        "chaos.enrollment-role-proof-of-possession/v2",
        "enrollment POP evidence",
    )?;
    assert_status_closed_schema(
        &pop,
        ENROLLMENT_ROLE_POP_SCHEMA,
        BootstrapStatusCarrierVectorRejectionCode::PopWitnessInvalid,
        "enrollment POP evidence",
    )?;
    let _challenge = pop
        .get("admissionChallengeBase64")
        .and_then(Value::as_str)
        .and_then(|encoded| {
            BASE64
                .decode(encoded)
                .ok()
                .filter(|bytes| bytes.len() == 32 && BASE64.encode(bytes) == encoded)
        })
        .ok_or_else(|| {
            status_carrier_vector_rejection(
                BootstrapStatusCarrierVectorRejectionCode::PopWitnessInvalid,
                "POP admission challenge is not canonical base64 for exactly 32 bytes",
            )
        })?;
    if pop.get("subjectRole").and_then(Value::as_str) != Some(expected_role)
        || pop.get("fenceRecordSha256").and_then(Value::as_str) != Some(current_fence_record_sha256)
        || pop.get("challengeAuthorityHead") != action.get("priorHead")
        || pop.get("subjectKey") != recipe.get("subjectKey")
        || pop.get("enrollmentId") != recipe.get("enrollmentId")
        || pop.get("enrollmentEpoch") != recipe.get("enrollmentEpoch")
        || recipe
            .get("roleProofOfPossessionSha256")
            .and_then(Value::as_str)
            != Some(evidence_digest)
    {
        return Err(status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::PopWitnessInvalid,
            "POP role, current fence, challenge head, key, enrollment identity, epoch, or sole-wrapper digest does not cross-join",
        ));
    }
    let pop_preimage = status_value_without_fields(
        &pop,
        &["roleProofOfPossessionSha256", "subjectSignature"],
        BootstrapStatusCarrierVectorRejectionCode::PopDigestMismatch,
        "enrollment POP evidence",
    )?;
    let expected_pop_digest = domain_digest(ENROLLMENT_ROLE_POP_DIGEST_DOMAIN, &pop_preimage)
        .map_err(|error| {
            status_carrier_vector_rejection(
                BootstrapStatusCarrierVectorRejectionCode::PopDigestMismatch,
                error.0,
            )
        })?;
    if pop
        .get("roleProofOfPossessionSha256")
        .and_then(Value::as_str)
        != Some(expected_pop_digest.as_str())
    {
        return Err(status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::PopDigestMismatch,
            "POP digest does not cover every field before the digest",
        ));
    }
    let signed_pop = status_value_without_fields(
        &pop,
        &["subjectSignature"],
        BootstrapStatusCarrierVectorRejectionCode::PopSignatureInvalid,
        "enrollment POP evidence",
    )?;
    let signature = pop.get("subjectSignature").ok_or_else(|| {
        status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::PopSignatureInvalid,
            "POP evidence omits subjectSignature",
        )
    })?;
    verify_status_signature_metadata_and_crypto(
        signature,
        subject_key,
        &status_signature_preimage(
            arm.pop_signature_domain()
                .expect("enrollment arm has a POP signature domain"),
            &signed_pop,
            BootstrapStatusCarrierVectorRejectionCode::PopSignatureInvalid,
            "subject POP signature",
        )?,
        BootstrapStatusCarrierVectorRejectionCode::PopSignatureInvalid,
        "subject POP signature",
    )
}

pub(super) fn verify_one_bootstrap_status_recipe(
    recipe: &Value,
    arm: BootstrapStatusRecipeArm,
    admission_roots: &[VerifiedBootstrapControlRoot],
    current_fence_record_sha256: &str,
) -> Result<StatusCarrierAuthorityProjection, BootstrapStatusCarrierVectorRejection> {
    let admission_signature = recipe.get("admissionRootSignature").ok_or_else(|| {
        status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::AdmissionRootSignatureMissing,
            "enrollment/status recipe omits admissionRootSignature",
        )
    })?;
    assert_status_closed_schema(
        recipe,
        arm.schema_source(),
        BootstrapStatusCarrierVectorRejectionCode::RecipeSchemaInvalid,
        "enrollment/status recipe",
    )?;
    let role = arm.expected_role().unwrap_or_else(|| {
        recipe
            .pointer("/subject/role")
            .and_then(Value::as_str)
            .unwrap_or("")
    });
    if !["Runner", "HostWitness", "ExecutorAdmissionVerifier"].contains(&role) {
        return Err(status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::SubjectRoleMismatch,
            "enrollment/status recipe carries a non-enrollable subject role",
        ));
    }
    let subject_key = parse_status_subject_key(recipe, role)?;
    let digest_preimage = status_value_without_fields(
        recipe,
        &[arm.digest_field(), "admissionRootSignature"],
        BootstrapStatusCarrierVectorRejectionCode::RecipeDigestMismatch,
        "enrollment/status recipe",
    )?;
    let expected_recipe_digest =
        domain_digest(arm.digest_domain(), &digest_preimage).map_err(|error| {
            status_carrier_vector_rejection(
                BootstrapStatusCarrierVectorRejectionCode::RecipeDigestMismatch,
                error.0,
            )
        })?;
    if recipe.get(arm.digest_field()).and_then(Value::as_str)
        != Some(expected_recipe_digest.as_str())
    {
        return Err(status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::RecipeDigestMismatch,
            format!(
                "{} does not cover every preceding recipe field",
                arm.digest_field()
            ),
        ));
    }
    if arm != BootstrapStatusRecipeArm::TrustStatus {
        verify_enrollment_pop_witness(
            recipe,
            arm,
            &subject_key,
            admission_roots,
            current_fence_record_sha256,
        )?;
    }
    let signed_recipe = status_value_without_fields(
        recipe,
        &["admissionRootSignature"],
        BootstrapStatusCarrierVectorRejectionCode::AdmissionRootSignatureInvalid,
        "enrollment/status recipe",
    )?;
    let admission_root = status_admission_root_for_signature(admission_signature, admission_roots)
        .ok_or_else(|| {
            status_carrier_vector_rejection(
                BootstrapStatusCarrierVectorRejectionCode::AdmissionRootSignatureInvalid,
                "admission-root signature does not join any verified roster admission root",
            )
        })?;
    verify_status_signature_metadata_and_crypto(
        admission_signature,
        &admission_root.key,
        &status_signature_preimage(
            arm.signature_domain(),
            &signed_recipe,
            BootstrapStatusCarrierVectorRejectionCode::AdmissionRootSignatureInvalid,
            "admission-root signature",
        )?,
        BootstrapStatusCarrierVectorRejectionCode::AdmissionRootSignatureInvalid,
        "admission-root signature",
    )?;

    let active_trusted_key = if arm == BootstrapStatusRecipeArm::TrustStatus
        && recipe.get("statusKind").and_then(Value::as_str) != Some("Revoked")
    {
        Some(subject_key)
    } else {
        None
    };
    Ok(StatusCarrierAuthorityProjection {
        active_trusted_key,
        host_witness_enrollment: arm.is_host_witness_enrollment(),
    })
}

pub(super) fn selected_bootstrap_status_carrier_vectors(
    accumulated: &AccumulatedBootstrapEpochFrames,
) -> UnverifiedBootstrapStatusCarrierVectors<'_> {
    let carriers: Vec<_> = accumulated
        .prior_frames
        .iter()
        .filter(|frame| frame.frame_kind == "EnrollmentStatusRecord")
        .collect();
    let digests = carriers
        .iter()
        .map(|frame| frame.payload_sha256.clone())
        .collect();
    UnverifiedBootstrapStatusCarrierVectors { carriers, digests }
}

pub(super) fn bootstrap_status_vector_cardinality_rejection(
    rejection: VerifiedBoundedVectorCardinalityRejection,
    vector_name: &str,
) -> BootstrapStatusCarrierVectorRejection {
    let (code, relation) = match rejection {
        VerifiedBoundedVectorCardinalityRejection::BelowMinimum => (
            BootstrapStatusCarrierVectorRejectionCode::CardinalityBelowMinimum,
            "below its minimum of six",
        ),
        VerifiedBoundedVectorCardinalityRejection::AboveMaximum => (
            BootstrapStatusCarrierVectorRejectionCode::CardinalityAboveMaximum,
            "above its maximum of twelve",
        ),
    };
    status_carrier_vector_rejection(code, format!("{vector_name} cardinality is {relation}"))
}

pub(super) fn verify_bootstrap_status_carrier_vectors(
    selected: UnverifiedBootstrapStatusCarrierVectors<'_>,
    admission_roots: &[VerifiedBootstrapControlRoot],
    current_fence_record_sha256: &str,
) -> Result<VerifiedBootstrapStatusCarrierVectors, BootstrapStatusCarrierVectorRejection> {
    if selected.carriers.len() != selected.digests.len() {
        return Err(status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::VectorLengthMismatch,
            format!(
                "status byte vector has {} elements but its digest vector has {}",
                selected.carriers.len(),
                selected.digests.len()
            ),
        ));
    }
    let checked_carriers =
        VerifiedBoundedVector::<_, 6, 12>::try_new(selected.carriers).map_err(|error| {
            bootstrap_status_vector_cardinality_rejection(error, "status carrier vector")
        })?;
    let checked_digests =
        VerifiedBoundedVector::<_, 6, 12>::try_new(selected.digests).map_err(|error| {
            bootstrap_status_vector_cardinality_rejection(error, "status digest vector")
        })?;

    let mut carriers = Vec::with_capacity(checked_carriers.as_slice().len());
    let mut digests = Vec::with_capacity(checked_digests.as_slice().len());
    let mut host_witness_enrollment_count = 0_usize;
    for (index, (frame, claimed_digest)) in checked_carriers
        .as_slice()
        .iter()
        .zip(checked_digests.as_slice())
        .enumerate()
    {
        if frame.frame_kind != "EnrollmentStatusRecord" {
            return Err(status_carrier_vector_rejection(
                BootstrapStatusCarrierVectorRejectionCode::FrameClassMismatch,
                format!(
                    "status carrier {index} has frame class {}",
                    frame.frame_kind
                ),
            ));
        }
        let arm = BootstrapStatusRecipeArm::from_route(frame).ok_or_else(|| {
            status_carrier_vector_rejection(
                BootstrapStatusCarrierVectorRejectionCode::SchemaRouteMismatch,
                format!("status carrier {index} is outside the four catalog status routes"),
            )
        })?;
        if frame.payload_bytes.len() > MAX_BOOTSTRAP_STATUS_CARRIER_BYTES {
            return Err(status_carrier_vector_rejection(
                BootstrapStatusCarrierVectorRejectionCode::CapExceeded,
                format!(
                    "status carrier {index} has {} bytes; its inclusive cap is {}",
                    frame.payload_bytes.len(),
                    MAX_BOOTSTRAP_STATUS_CARRIER_BYTES
                ),
            ));
        }
        let exact_digest = digest(&frame.payload_bytes);
        if frame.payload_sha256 != exact_digest || claimed_digest != &exact_digest {
            return Err(status_carrier_vector_rejection(
                BootstrapStatusCarrierVectorRejectionCode::ElementDigestMismatch,
                format!(
                    "status carrier {index} payloadSha256 and digest-vector element must both hash its exact bytes"
                ),
            ));
        }
        let exact_payload = match canonicalize_bootstrap_v2_for_parity(
            &frame.payload_bytes,
            BootstrapV2SourceFormatForParity::CanonicalJson,
        ) {
            BootstrapV2CanonicalizationResultForParity::Canonicalized {
                canonical_bytes, ..
            } if canonical_bytes == frame.payload_bytes => {
                serde_json::from_slice::<Value>(&frame.payload_bytes).ok()
            }
            BootstrapV2CanonicalizationResultForParity::Canonicalized { .. }
            | BootstrapV2CanonicalizationResultForParity::Rejected { .. } => None,
        }
        .filter(|value| value == &frame.payload)
        .ok_or_else(|| {
            status_carrier_vector_rejection(
                BootstrapStatusCarrierVectorRejectionCode::RecipeSchemaInvalid,
                format!(
                    "status carrier {index} payload projection is not its exact CanonicalJson bytes"
                ),
            )
        })?;
        let projection = verify_one_bootstrap_status_recipe(
            &exact_payload,
            arm,
            admission_roots,
            current_fence_record_sha256,
        )?;
        host_witness_enrollment_count += usize::from(projection.carries_host_witness_enrollment());
        carriers.push(CanonicalBytesV2 {
            bytes: frame.payload_bytes.clone(),
            verified_projection: projection,
            binding: PhantomData,
        });
        digests.push(Sha256(Sha256Hasher::digest(&frame.payload_bytes).into()));
    }
    if host_witness_enrollment_count == 0 {
        return Err(status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::HostWitnessEnrollmentMissing,
            "status vector contains no host-witness enrollment carrier",
        ));
    }
    if host_witness_enrollment_count > 1 {
        return Err(status_carrier_vector_rejection(
            BootstrapStatusCarrierVectorRejectionCode::HostWitnessEnrollmentDuplicate,
            format!(
                "status vector contains {host_witness_enrollment_count} host-witness enrollment carriers"
            ),
        ));
    }

    let status_carriers = VerifiedBoundedVector::try_new(carriers).map_err(|error| {
        bootstrap_status_vector_cardinality_rejection(error, "status carrier vector")
    })?;
    let status_carrier_digests = VerifiedBoundedVector::try_new(digests).map_err(|error| {
        bootstrap_status_vector_cardinality_rejection(error, "status digest vector")
    })?;
    Ok(VerifiedBootstrapStatusCarrierVectors {
        status_carriers,
        status_carrier_digests,
    })
}

pub(super) fn verify_bootstrap_status_carriers(
    accumulated: &AccumulatedBootstrapEpochFrames,
    roster: &VerifiedBootstrapTrustRoster,
    verified_fence: &VerifiedFence,
) -> Result<VerifiedBootstrapStatusCarrierVectors, BootstrapStatusCarrierVectorRejection> {
    // The accumulator's 6..12 status count makes both cardinality arms unreachable here, while the
    // selector's class filter makes FrameClassMismatch and VectorLengthMismatch unreachable.
    let selected = selected_bootstrap_status_carrier_vectors(accumulated);
    // The bootstrap parser checks exact payload digests and cap.frame.enrollment-status-record, and
    // its generated dispatch table admits only the four EnrollmentStatusRecord routes. Those
    // mechanisms dominate ElementDigestMismatch, CapExceeded, and SchemaRouteMismatch at this call
    // site. Direct lower-verifier inputs keep every arm constructible for named adverse vectors.
    verify_bootstrap_status_carrier_vectors(
        selected,
        &roster.admission_roots,
        &verified_fence.authority_record_sha256_hex(),
    )
}
