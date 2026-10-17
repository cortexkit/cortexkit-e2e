use super::*;

pub(super) fn ead_vector_rejection(
    code: BootstrapEadVectorRejectionCode,
    detail: impl Into<String>,
) -> BootstrapEadVectorRejection {
    BootstrapEadVectorRejection {
        code,
        detail: detail.into(),
    }
}

impl BootstrapEadCut {
    pub(super) const ALL: [Self; 12] = [
        Self::T0,
        Self::T1,
        Self::T2,
        Self::T3,
        Self::T4,
        Self::T5,
        Self::T6,
        Self::T7,
        Self::T8,
        Self::T9,
        Self::T11,
        Self::T12,
    ];

    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::T0 => "T0",
            Self::T1 => "T1",
            Self::T2 => "T2",
            Self::T3 => "T3",
            Self::T4 => "T4",
            Self::T5 => "T5",
            Self::T6 => "T6",
            Self::T7 => "T7",
            Self::T8 => "T8",
            Self::T9 => "T9",
            Self::T11 => "T11",
            Self::T12 => "T12",
        }
    }

    pub(super) const fn frame_kind(self) -> &'static str {
        match self {
            Self::T0 => "TokenRequestObservation",
            Self::T1 => "CredentiallessAttestation",
            Self::T2 => "ExecutorEpochAdmission",
            Self::T3 => "PreLeaseEvidence",
            Self::T4 => "CredentialLeaseIssued",
            Self::T5 => "CredentialLeaseConsumed",
            Self::T6 => "CredentialReceiveReleased",
            Self::T7 => "SecretFreeDeliveryReceipt",
            Self::T8 => "PostReleaseEvidence",
            Self::T9 => "EadDurableDecision",
            Self::T11 => "ExecutorAdmissionProof",
            Self::T12 => "CampaignAdmitted",
        }
    }

    pub(super) const fn registration_id(self) -> &'static str {
        match self {
            Self::T0 => "schema.tokenrequest-response-observation",
            Self::T1 => "schema.credentialless-executor-attestation",
            Self::T2 => "schema.executor-epoch-admission-recipe",
            Self::T3 => "schema.executor-pre-lease-admission-evidence",
            Self::T4 => "schema.credential-unseal-lease-issued",
            Self::T5 => "schema.credential-unseal-lease-consumed",
            Self::T6 => "schema.credential-receive-released",
            Self::T7 => "schema.secret-free-delivery-receipt",
            Self::T8 => "schema.executor-post-release-evidence",
            Self::T9 => "schema.ead-durable-decision-recipe",
            Self::T11 => "schema.executor-admission-proof",
            Self::T12 => "schema.campaign-admitted-recipe",
        }
    }

    pub(super) const fn schema_id(self) -> &'static str {
        match self {
            Self::T0 => "chaos.tokenrequest-response-observation/v2",
            Self::T1 => "chaos.credentialless-executor-attestation/v2",
            Self::T2 => "chaos.executor-epoch-admission-recipe/v2",
            Self::T3 => "chaos.executor-pre-lease-admission-evidence/v2",
            Self::T4 => "chaos.credential-unseal-lease-issued/v2",
            Self::T5 => "chaos.credential-unseal-lease-consumed/v2",
            Self::T6 => "chaos.credential-receive-released/v2",
            Self::T7 => "chaos.secret-free-delivery-receipt/v2",
            Self::T8 => "chaos.executor-post-release-evidence/v2",
            Self::T9 => "chaos.ead-durable-decision-recipe/v2",
            Self::T11 => "chaos.executor-admission-proof/v2",
            Self::T12 => "chaos.campaign-admitted-recipe/v2",
        }
    }

    pub(super) const fn schema_source(self) -> &'static str {
        match self {
            Self::T0 => TOKEN_REQUEST_OBSERVATION_SCHEMA,
            Self::T1 => CREDENTIALLESS_ATTESTATION_SCHEMA,
            Self::T2 => EXECUTOR_EPOCH_ADMISSION_SCHEMA,
            Self::T3 => PRE_LEASE_EVIDENCE_SCHEMA,
            Self::T4 => CREDENTIAL_LEASE_ISSUED_SCHEMA,
            Self::T5 => CREDENTIAL_LEASE_CONSUMED_SCHEMA,
            Self::T6 => CREDENTIAL_RECEIVE_RELEASED_SCHEMA,
            Self::T7 => SECRET_FREE_DELIVERY_RECEIPT_SCHEMA,
            Self::T8 => POST_RELEASE_EVIDENCE_SCHEMA,
            Self::T9 => EAD_DURABLE_DECISION_SCHEMA,
            Self::T11 => EXECUTOR_ADMISSION_PROOF_SCHEMA,
            Self::T12 => CAMPAIGN_ADMITTED_SCHEMA,
        }
    }

    pub(super) const fn cap(self) -> usize {
        match self {
            Self::T0 => EAD_FRAME_CAPS[0],
            Self::T1 => EAD_FRAME_CAPS[1],
            Self::T2 => EAD_FRAME_CAPS[2],
            Self::T3 => EAD_FRAME_CAPS[3],
            Self::T4 => EAD_FRAME_CAPS[4],
            Self::T5 => EAD_FRAME_CAPS[5],
            Self::T6 => EAD_FRAME_CAPS[6],
            Self::T7 => EAD_FRAME_CAPS[7],
            Self::T8 => EAD_FRAME_CAPS[8],
            Self::T9 => EAD_FRAME_CAPS[9],
            Self::T11 => EAD_FRAME_CAPS[10],
            Self::T12 => EAD_FRAME_CAPS[11],
        }
    }

    pub(super) const fn digest_field(self) -> &'static str {
        match self {
            Self::T0 => "tokenRequestObservationSha256",
            Self::T1 => "credentiallessAttestationSha256",
            Self::T2 => "executorEpochAdmissionRecipeSha256",
            Self::T3 => "preLeaseAdmissionEvidenceSha256",
            Self::T4 => "credentialUnsealLeaseIssuedSha256",
            Self::T5 => "credentialUnsealLeaseConsumedSha256",
            Self::T6 => "credentialReceiveReleasedSha256",
            Self::T7 => "secretFreeDeliveryReceiptSha256",
            Self::T8 => "postReleaseEvidenceSha256",
            Self::T9 => "eadDurableDecisionRecipeSha256",
            Self::T11 => "executorAdmissionProofSha256",
            Self::T12 => "campaignAdmittedRecipeSha256",
        }
    }

    pub(super) const fn digest_domain(self) -> &'static str {
        match self {
            Self::T0 => TOKEN_REQUEST_OBSERVATION_DIGEST_DOMAIN,
            Self::T1 => CREDENTIALLESS_ATTESTATION_DIGEST_DOMAIN,
            Self::T2 => "cortexkit-chaos-admission-executor-epoch-admission-digest/v2",
            Self::T3 => PRE_LEASE_EVIDENCE_DIGEST_DOMAIN,
            Self::T4 => CREDENTIAL_LEASE_ISSUED_DIGEST_DOMAIN,
            Self::T5 => CREDENTIAL_LEASE_CONSUMED_DIGEST_DOMAIN,
            Self::T6 => CREDENTIAL_RECEIVE_RELEASED_DIGEST_DOMAIN,
            Self::T7 => SECRET_FREE_DELIVERY_RECEIPT_DIGEST_DOMAIN,
            Self::T8 => POST_RELEASE_EVIDENCE_DIGEST_DOMAIN,
            Self::T9 => "cortexkit-chaos-admission-ead-durable-decision-recipe-digest/v2",
            Self::T11 => EXECUTOR_ADMISSION_PROOF_DIGEST_DOMAIN,
            Self::T12 => "cortexkit-chaos-admission-campaign-admitted-recipe-digest/v2",
        }
    }

    pub(super) const fn detached_signature(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::T0 => Some((
                "verifierSignature",
                TOKEN_REQUEST_OBSERVATION_SIGNATURE_DOMAIN,
            )),
            Self::T1 => Some((
                "hostWitnessSignature",
                CREDENTIALLESS_ATTESTATION_SIGNATURE_DOMAIN,
            )),
            Self::T3 => Some(("verifierSignature", PRE_LEASE_EVIDENCE_SIGNATURE_DOMAIN)),
            Self::T7 => Some((
                "verifierSignature",
                SECRET_FREE_DELIVERY_RECEIPT_SIGNATURE_DOMAIN,
            )),
            Self::T8 => Some(("verifierSignature", POST_RELEASE_EVIDENCE_SIGNATURE_DOMAIN)),
            Self::T11 => Some((
                "verifierSignature",
                EXECUTOR_ADMISSION_PROOF_SIGNATURE_DOMAIN,
            )),
            Self::T2 | Self::T4 | Self::T5 | Self::T6 | Self::T9 | Self::T12 => None,
        }
    }

    pub(super) const fn admission_record(
        self,
    ) -> Option<(&'static str, &'static str, &'static str)> {
        match self {
            Self::T2 => Some((
                "ExecutorEpochAdmission",
                EXECUTOR_EPOCH_ADMISSION_SIGNATURE_DOMAIN,
                "AdmissionSigner",
            )),
            Self::T4 => Some((
                "CredentialUnsealLeaseIssued",
                CREDENTIAL_LEASE_ISSUED_SIGNATURE_DOMAIN,
                "ExecutorAdmissionVerifier",
            )),
            Self::T5 => Some((
                "CredentialUnsealLeaseConsumed",
                CREDENTIAL_LEASE_CONSUMED_SIGNATURE_DOMAIN,
                "ExecutorAdmissionVerifier",
            )),
            Self::T6 => Some((
                "CredentialReceiveReleased",
                CREDENTIAL_RECEIVE_RELEASED_SIGNATURE_DOMAIN,
                "ExecutorAdmissionVerifier",
            )),
            Self::T9 => Some((
                "EadDurableDecision",
                EAD_DURABLE_DECISION_SIGNATURE_DOMAIN,
                "ExecutorAdmissionVerifier",
            )),
            Self::T12 => Some((
                "CampaignAdmitted",
                CAMPAIGN_ADMITTED_SIGNATURE_DOMAIN,
                "AdmissionSigner",
            )),
            Self::T0 | Self::T1 | Self::T3 | Self::T7 | Self::T8 | Self::T11 => None,
        }
    }

    pub(super) const fn admission_recipe_schema_source(self) -> Option<&'static str> {
        match self {
            Self::T2 => Some(EXECUTOR_EPOCH_ADMISSION_SCHEMA),
            Self::T4 => Some(CREDENTIAL_LEASE_ISSUED_RECIPE_SCHEMA),
            Self::T5 => Some(CREDENTIAL_LEASE_CONSUMED_RECIPE_SCHEMA),
            Self::T6 => Some(CREDENTIAL_RECEIVE_RELEASED_RECIPE_SCHEMA),
            Self::T9 => Some(EAD_DURABLE_DECISION_SCHEMA),
            Self::T12 => Some(CAMPAIGN_ADMITTED_SCHEMA),
            Self::T0 | Self::T1 | Self::T3 | Self::T7 | Self::T8 | Self::T11 => None,
        }
    }

    pub(super) const fn admission_recipe_digest(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::T2 => Some((
                "executorEpochAdmissionRecipeSha256",
                "cortexkit-chaos-admission-executor-epoch-admission-digest/v2",
            )),
            Self::T4 => Some((
                "credentialUnsealLeaseIssuedRecipeSha256",
                "cortexkit-chaos-admission-credential-unseal-lease-issued-recipe-digest/v2",
            )),
            Self::T5 => Some((
                "credentialUnsealLeaseConsumedRecipeSha256",
                "cortexkit-chaos-admission-credential-unseal-lease-consumed-recipe-digest/v2",
            )),
            Self::T6 => Some((
                "credentialReceiveReleasedRecipeSha256",
                "cortexkit-chaos-admission-credential-receive-released-recipe-digest/v2",
            )),
            Self::T9 => Some((
                "eadDurableDecisionRecipeSha256",
                "cortexkit-chaos-admission-ead-durable-decision-recipe-digest/v2",
            )),
            Self::T12 => Some((
                "campaignAdmittedRecipeSha256",
                "cortexkit-chaos-admission-campaign-admitted-recipe-digest/v2",
            )),
            Self::T0 | Self::T1 | Self::T3 | Self::T7 | Self::T8 | Self::T11 => None,
        }
    }
}

pub(super) fn ead_value_without_fields(
    value: &Value,
    fields: &[&str],
    code: BootstrapEadVectorRejectionCode,
    label: &str,
) -> Result<Value, BootstrapEadVectorRejection> {
    let mut object = value
        .as_object()
        .cloned()
        .ok_or_else(|| ead_vector_rejection(code, format!("{label} is not an object")))?;
    for field in fields {
        object.remove(*field);
    }
    Ok(Value::Object(object))
}

pub(super) fn assert_ead_closed_schema(
    value: &Value,
    schema_source: &str,
    label: &str,
) -> Result<(), BootstrapEadVectorRejection> {
    let schema: Value = serde_json::from_str(schema_source).map_err(|error| {
        ead_vector_rejection(
            BootstrapEadVectorRejectionCode::RecipeSchemaInvalid,
            format!("{label} schema cannot be parsed: {error}"),
        )
    })?;
    let validator = jsonschema::draft7::new(&schema).map_err(|error| {
        ead_vector_rejection(
            BootstrapEadVectorRejectionCode::RecipeSchemaInvalid,
            format!("{label} schema cannot compile: {error}"),
        )
    })?;
    let errors = validator
        .iter_errors(value)
        .map(|error| format!("{} {error}", error.instance_path()))
        .collect::<Vec<_>>();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(ead_vector_rejection(
            BootstrapEadVectorRejectionCode::RecipeSchemaInvalid,
            format!("{label} violates its closed schema: {}", errors.join("; ")),
        ))
    }
}

pub(super) fn verify_ead_frame_cap(
    cut: BootstrapEadCut,
    payload_length: usize,
) -> Result<(), BootstrapEadVectorRejection> {
    if payload_length > cut.cap() {
        return Err(ead_vector_rejection(
            BootstrapEadVectorRejectionCode::CapExceeded,
            format!(
                "{} has {} bytes; its inclusive cap is {}",
                cut.label(),
                payload_length,
                cut.cap()
            ),
        ));
    }
    Ok(())
}

pub(super) fn exact_ead_payload(
    frame: &AccumulatedBootstrapFrame,
    cut: BootstrapEadCut,
) -> Result<Value, BootstrapEadVectorRejection> {
    let value = match canonicalize_bootstrap_v2_for_parity(
        &frame.payload_bytes,
        BootstrapV2SourceFormatForParity::CanonicalJson,
    ) {
        BootstrapV2CanonicalizationResultForParity::Canonicalized {
            canonical_bytes, ..
        } if canonical_bytes == frame.payload_bytes => {
            serde_json::from_slice(&frame.payload_bytes).ok()
        }
        BootstrapV2CanonicalizationResultForParity::Canonicalized { .. }
        | BootstrapV2CanonicalizationResultForParity::Rejected { .. } => None,
    }
    .filter(|value| value == &frame.payload)
    .ok_or_else(|| {
        ead_vector_rejection(
            BootstrapEadVectorRejectionCode::RecipeSchemaInvalid,
            format!(
                "{} payload projection is not its exact CanonicalJson bytes",
                cut.label()
            ),
        )
    })?;
    assert_ead_closed_schema(&value, cut.schema_source(), cut.label())?;
    Ok(value)
}

pub(super) fn ead_signature_preimage(
    domain: &str,
    value: &Value,
    code: BootstrapEadVectorRejectionCode,
    label: &str,
) -> Result<Vec<u8>, BootstrapEadVectorRejection> {
    let bytes = canonical(value);
    let length = u32::try_from(bytes.len()).map_err(|_| {
        ead_vector_rejection(code, format!("{label} signature preimage exceeds u32"))
    })?;
    let mut preimage = domain.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&length.to_be_bytes());
    preimage.extend_from_slice(&bytes);
    Ok(preimage)
}

pub(super) fn verify_ead_signature(
    signature: &Value,
    key: &TrustedBootstrapKey,
    role: &str,
    preimage: &[u8],
    code: BootstrapEadVectorRejectionCode,
    label: &str,
) -> Result<(), BootstrapEadVectorRejection> {
    if signature.get("role").and_then(Value::as_str) != Some(role)
        || !authority_signature_joins_enrolled_key(signature, key)
    {
        return Err(ead_vector_rejection(
            code,
            format!("{label} metadata does not join the role-selected key"),
        ));
    }
    let encoded = signature
        .get("signatureBase64")
        .and_then(Value::as_str)
        .ok_or_else(|| ead_vector_rejection(code, format!("{label} omits signatureBase64")))?;
    let bytes = BASE64
        .decode(encoded)
        .map_err(|_| ead_vector_rejection(code, format!("{label} is not base64")))?;
    if BASE64.encode(&bytes) != encoded {
        return Err(ead_vector_rejection(
            code,
            format!("{label} is not canonical base64"),
        ));
    }
    verify_trusted_bootstrap_signature(key, preimage, &bytes).map_err(|rejection| {
        ead_vector_rejection(
            code,
            format!("{label} was rejected by the {rejection:?} arm"),
        )
    })
}

pub(super) fn ead_signer_key<'a>(
    signer_keys: &'a BootstrapEadSignerKeys<'_>,
    role: &str,
) -> &'a TrustedBootstrapKey {
    match role {
        "ExecutorAdmissionVerifier" => signer_keys.verifier,
        "HostWitness" => signer_keys.host_witness,
        "AdmissionSigner" => signer_keys.admission_signer,
        _ => unreachable!("EAD signer roles are closed"),
    }
}

pub(super) fn verify_detached_ead_signature(
    payload: &Value,
    cut: BootstrapEadCut,
    signer_keys: &BootstrapEadSignerKeys<'_>,
) -> Result<(), BootstrapEadVectorRejection> {
    let Some((signature_field, domain)) = cut.detached_signature() else {
        return Ok(());
    };
    let (role, key, code) = if cut == BootstrapEadCut::T1 {
        (
            "HostWitness",
            signer_keys.host_witness,
            BootstrapEadVectorRejectionCode::HostWitnessSignatureInvalid,
        )
    } else {
        (
            "ExecutorAdmissionVerifier",
            signer_keys.verifier,
            BootstrapEadVectorRejectionCode::VerifierSignatureInvalid,
        )
    };
    let signature = payload.get(signature_field).ok_or_else(|| {
        ead_vector_rejection(code, format!("{} omits {signature_field}", cut.label()))
    })?;
    let authority_key = if cut == BootstrapEadCut::T1 {
        payload.pointer("/hostAuthority/subjectKey")
    } else {
        payload.pointer("/verifierAuthority/subjectKey")
    };
    if let Some(authority_key) = authority_key
        && (!authority_signature_joins_enrolled_key(authority_key, key)
            || authority_key.get("role").and_then(Value::as_str) != Some(role))
    {
        return Err(ead_vector_rejection(
            code,
            format!(
                "{} signer does not equal its enrollment/status authority key",
                cut.label()
            ),
        ));
    }
    let signed_value = ead_value_without_fields(payload, &[signature_field], code, cut.label())?;
    verify_ead_signature(
        signature,
        key,
        role,
        &ead_signature_preimage(domain, &signed_value, code, cut.label())?,
        code,
        cut.label(),
    )
}

pub(super) fn ead_record_ref_value<'a>(
    payloads: &'a [Value],
    cut: BootstrapEadCut,
    hello: Option<&'a AccumulatedBootstrapFrame>,
) -> Result<&'a Value, BootstrapEadVectorRejection> {
    let value = match cut {
        BootstrapEadCut::T2 => payloads
            .get(3)
            .and_then(|payload| payload.get("epochAdmission")),
        BootstrapEadCut::T4 | BootstrapEadCut::T5 | BootstrapEadCut::T6 => {
            let index = BootstrapEadCut::ALL
                .iter()
                .position(|candidate| *candidate == cut)
                .expect("authority cut is in the EAD order");
            payloads
                .get(index)
                .and_then(|payload| payload.get("authorityRecord"))
        }
        BootstrapEadCut::T9 => payloads
            .get(10)
            .and_then(|payload| payload.get("durableDecision")),
        BootstrapEadCut::T12 => hello.and_then(|frame| frame.payload.get("campaignAdmitted")),
        BootstrapEadCut::T0
        | BootstrapEadCut::T1
        | BootstrapEadCut::T3
        | BootstrapEadCut::T7
        | BootstrapEadCut::T8
        | BootstrapEadCut::T11 => None,
    };
    value.ok_or_else(|| {
        ead_vector_rejection(
            BootstrapEadVectorRejectionCode::AdmissionRecordResolutionInvalid,
            format!(
                "no later verified carrier supplies the {} admission-record pointer",
                cut.label()
            ),
        )
    })
}

pub(super) fn ead_record_pointer(
    value: &Value,
    cut: BootstrapEadCut,
) -> Result<AdmissionRecordPointerV2, BootstrapEadVectorRejection> {
    let full_record = value.get("schemaVersion").and_then(Value::as_str)
        == Some("chaos.admission-authority-record/v2");
    let record_sha256 = value
        .get("recordSha256")
        .and_then(Value::as_str)
        .and_then(|value| hex::decode(value).ok())
        .and_then(|bytes| bytes.try_into().ok())
        .map(Sha256)
        .ok_or_else(|| {
            ead_vector_rejection(
                BootstrapEadVectorRejectionCode::AdmissionRecordResolutionInvalid,
                format!("{} record reference has no SHA-256", cut.label()),
            )
        })?;
    let receipt = value.get("receipt").cloned().unwrap_or(Value::Null);
    Ok(AdmissionRecordPointerV2 {
        record_sha256,
        head: value
            .get(if full_record { "resultingHead" } else { "head" })
            .cloned()
            .unwrap_or(Value::Null),
        position: if full_record {
            receipt.get("position").cloned().unwrap_or(Value::Null)
        } else {
            value.get("position").cloned().unwrap_or(Value::Null)
        },
        receipt,
    })
}

pub(super) fn verify_ead_admission_record(
    payloads: &[Value],
    frame_digests: &[String],
    cut: BootstrapEadCut,
    signer_keys: &BootstrapEadSignerKeys<'_>,
    replay: &VerifiedAdmissionAuthorityReplay,
    post_append_carrier: Option<&AccumulatedBootstrapFrame>,
    hello: Option<&AccumulatedBootstrapFrame>,
) -> Result<Option<VerifiedEadAdmissionRecord>, BootstrapEadVectorRejection> {
    let Some((expected_kind, signature_domain, signer_role)) = cut.admission_record() else {
        return Ok(None);
    };
    let reference = ead_record_ref_value(payloads, cut, hello)?;
    let pointer = ead_record_pointer(reference, cut)?;
    let resolved = resolve_admission_record(&pointer, replay).map_err(|error| {
        ead_vector_rejection(
            BootstrapEadVectorRejectionCode::AdmissionRecordResolutionInvalid,
            format!(
                "{} record resolver rejected with {:?}",
                cut.label(),
                error.code
            ),
        )
    })?;
    let record: Value = serde_json::from_slice(resolved.record_bytes()).map_err(|error| {
        ead_vector_rejection(
            BootstrapEadVectorRejectionCode::AdmissionRecordResolutionInvalid,
            format!("{} resolved record cannot parse: {error}", cut.label()),
        )
    })?;
    if record.get("recordKind").and_then(Value::as_str) != Some(expected_kind) {
        return Err(ead_vector_rejection(
            BootstrapEadVectorRejectionCode::AdmissionRecordResolutionInvalid,
            format!("{} resolved another admission record kind", cut.label()),
        ));
    }
    let signed_frame_wrapper = record.get("signedFrame").ok_or_else(|| {
        ead_vector_rejection(
            BootstrapEadVectorRejectionCode::AdmissionRecordResolutionInvalid,
            format!("{} resolved record omits signedFrame", cut.label()),
        )
    })?;
    let (signed_frame_bytes, signed_frame) = decode_admission_authority_canonical_json(
        signed_frame_wrapper,
        "chaos.admission-authority-signed-frame/v2",
        "EAD admission signed frame",
    )
    .map_err(|error| {
        ead_vector_rejection(
            BootstrapEadVectorRejectionCode::AdmissionRecordResolutionInvalid,
            format!(
                "{} signed frame was rejected with {:?}",
                cut.label(),
                error.code
            ),
        )
    })?;
    if reference.get("schemaVersion").and_then(Value::as_str)
        == Some("chaos.admission-authority-record/v2")
        && canonical(reference) != resolved.record_bytes()
    {
        return Err(ead_vector_rejection(
            BootstrapEadVectorRejectionCode::AdmissionRecordResolutionInvalid,
            format!("{} carried record differs from replay", cut.label()),
        ));
    }
    let recipe_schema = admission_authority_recipe_schema(expected_kind)
        .expect("EAD authority record kind has a registered recipe schema");
    let (_, signed_recipe) = decode_admission_authority_canonical_json(
        signed_frame.get("signedRecipe").unwrap_or(&Value::Null),
        recipe_schema,
        "EAD admission signed recipe",
    )
    .map_err(|error| {
        ead_vector_rejection(
            BootstrapEadVectorRejectionCode::AdmissionRecordResolutionInvalid,
            format!(
                "{} signed recipe was rejected with {:?}",
                cut.label(),
                error.code
            ),
        )
    })?;
    assert_ead_closed_schema(
        &signed_recipe,
        cut.admission_recipe_schema_source()
            .expect("authority cut has a recipe schema"),
        cut.label(),
    )?;
    let (digest_field, digest_domain) = cut
        .admission_recipe_digest()
        .expect("authority cut has a recipe digest");
    let digest_preimage = ead_value_without_fields(
        &signed_recipe,
        &[digest_field],
        BootstrapEadVectorRejectionCode::RecipeDigestMismatch,
        cut.label(),
    )?;
    let expected_digest = domain_digest(digest_domain, &digest_preimage).map_err(|error| {
        ead_vector_rejection(
            BootstrapEadVectorRejectionCode::RecipeDigestMismatch,
            error.0,
        )
    })?;
    if signed_recipe.get(digest_field).and_then(Value::as_str) != Some(expected_digest.as_str()) {
        return Err(ead_vector_rejection(
            BootstrapEadVectorRejectionCode::RecipeDigestMismatch,
            format!("{} signed recipe digest is invalid", cut.label()),
        ));
    }
    let cut_index = BootstrapEadCut::ALL
        .iter()
        .position(|candidate| *candidate == cut)
        .expect("EAD authority cut has an index");
    verify_no_future_ead_authority_witness(&signed_recipe, cut_index, payloads, hello)?;
    verify_ead_backward_references(&signed_recipe, cut, cut_index, frame_digests)?;
    if matches!(
        cut,
        BootstrapEadCut::T2 | BootstrapEadCut::T9 | BootstrapEadCut::T12
    ) && signed_recipe != payloads[cut_index]
    {
        return Err(ead_vector_rejection(
            BootstrapEadVectorRejectionCode::AdmissionRecordResolutionInvalid,
            format!(
                "{} wire recipe differs from its replayed signed recipe",
                cut.label()
            ),
        ));
    }
    let signatures = signed_frame
        .get("signatures")
        .and_then(Value::as_array)
        .filter(|signatures| signatures.len() == 1)
        .ok_or_else(|| {
            ead_vector_rejection(
                BootstrapEadVectorRejectionCode::EnrolledVerifierSignatureInvalid,
                format!("{} authority record must have one signature", cut.label()),
            )
        })?;
    let code = if signer_role == "AdmissionSigner" {
        BootstrapEadVectorRejectionCode::AdmissionSignerSignatureInvalid
    } else {
        BootstrapEadVectorRejectionCode::EnrolledVerifierSignatureInvalid
    };
    let key = ead_signer_key(signer_keys, signer_role);
    verify_ead_signature(
        &signatures[0],
        key,
        signer_role,
        &ead_signature_preimage(signature_domain, &signed_recipe, code, cut.label())?,
        code,
        cut.label(),
    )?;
    if matches!(
        cut,
        BootstrapEadCut::T2 | BootstrapEadCut::T9 | BootstrapEadCut::T12
    ) {
        let carrier = post_append_carrier.ok_or_else(|| {
            ead_vector_rejection(
                BootstrapEadVectorRejectionCode::PostAppendCarrierInvalid,
                format!("{} has no post-append carrier", cut.label()),
            )
        })?;
        if carrier.registration_id != "wire.post-append-acceptance-carrier"
            || carrier.schema_id != "chaos.canonical-bytes/v2"
            || carrier.encoding != "CanonicalJson"
        {
            return Err(ead_vector_rejection(
                BootstrapEadVectorRejectionCode::PostAppendCarrierInvalid,
                format!(
                    "{} post-append carrier uses another wire route",
                    cut.label()
                ),
            ));
        }
        let mut expected_framed_bytes = signed_frame_bytes.clone();
        expected_framed_bytes.push(b'\n');
        sidecar_bootstrap_exchange::verify_post_append_carrier(
            &carrier.payload,
            "chaos.admission-authority-record/v2",
            &expected_framed_bytes,
        )
        .map_err(|error| {
            ead_vector_rejection(
                BootstrapEadVectorRejectionCode::PostAppendCarrierInvalid,
                format!(
                    "{} post-append carrier was rejected with {:?}",
                    cut.label(),
                    error.code
                ),
            )
        })?;
    }
    if digest(&signed_frame_bytes)
        != record
            .pointer("/receipt/payloadSha256")
            .and_then(Value::as_str)
            .unwrap_or("")
    {
        return Err(ead_vector_rejection(
            BootstrapEadVectorRejectionCode::AdmissionRecordResolutionInvalid,
            format!("{} signed frame is not the receipt payload", cut.label()),
        ));
    }

    let campaign_lifecycle = if cut == BootstrapEadCut::T12 {
        let (lifecycle_bytes, lifecycle) = decode_admission_authority_canonical_json(
            signed_recipe
                .get("declaredLifecycle")
                .unwrap_or(&Value::Null),
            "chaos.campaign-lifecycle/v1",
            "CampaignAdmitted declared lifecycle",
        )
        .map_err(|error| {
            ead_vector_rejection(
                BootstrapEadVectorRejectionCode::AdmissionRecordResolutionInvalid,
                format!(
                    "CampaignAdmitted lifecycle was rejected with {:?}",
                    error.code
                ),
            )
        })?;
        assert_ead_closed_schema(
            &lifecycle,
            ADMITTED_CAMPAIGN_LIFECYCLE_SCHEMA,
            "CampaignAdmitted lifecycle",
        )?;
        let entries = lifecycle
            .get("entries")
            .and_then(Value::as_array)
            .filter(|entries| {
                entries.len() == 2
                    && entries[0].get("state").and_then(Value::as_str) == Some("Declared")
                    && entries[1].get("state").and_then(Value::as_str) == Some("CampaignAdmitted")
            })
            .ok_or_else(|| {
                ead_vector_rejection(
                    BootstrapEadVectorRejectionCode::AdmissionRecordResolutionInvalid,
                    "CampaignAdmitted lifecycle must contain Declared then CampaignAdmitted",
                )
            })?;
        let _ = entries;
        let admission_head_digest = signed_recipe
            .get("admissionHeadSha256")
            .and_then(Value::as_str)
            .filter(|head| {
                lifecycle.get("admissionHeadSha256").and_then(Value::as_str) == Some(*head)
            })
            .and_then(|head| hex::decode(head).ok())
            .and_then(|bytes| bytes.try_into().ok())
            .map(Sha256)
            .ok_or_else(|| {
                ead_vector_rejection(
                    BootstrapEadVectorRejectionCode::AdmissionRecordResolutionInvalid,
                    "CampaignAdmitted lifecycle does not share the verified admission head",
                )
            })?;
        Some(CanonicalBytesV2 {
            bytes: lifecycle_bytes,
            verified_projection: CampaignLifecycleAuthorityProjection {
                admission_head_digest,
            },
            binding: PhantomData,
        })
    } else {
        None
    };

    Ok(Some(VerifiedEadAdmissionRecord {
        reference: resolved,
        campaign_lifecycle,
    }))
}

pub(super) fn verify_ead_recipe_digest(
    payload: &Value,
    cut: BootstrapEadCut,
) -> Result<(), BootstrapEadVectorRejection> {
    if matches!(
        cut,
        BootstrapEadCut::T4 | BootstrapEadCut::T5 | BootstrapEadCut::T6
    ) {
        let mut preimage = payload.as_object().cloned().ok_or_else(|| {
            ead_vector_rejection(
                BootstrapEadVectorRejectionCode::RecipeDigestMismatch,
                format!("{} is not an object", cut.label()),
            )
        })?;
        let claimed = preimage
            .remove(cut.digest_field())
            .and_then(|value| value.as_str().map(ToOwned::to_owned));
        let expected = domain_digest(cut.digest_domain(), &Value::Object(preimage)).ok();
        if claimed != expected {
            return Err(ead_vector_rejection(
                BootstrapEadVectorRejectionCode::RecipeDigestMismatch,
                format!(
                    "{} trailing digest does not cover every prior field",
                    cut.label()
                ),
            ));
        }
        return Ok(());
    }
    let signature_field = cut.detached_signature().map(|(field, _)| field);
    let omitted = match signature_field {
        Some(field) => vec![cut.digest_field(), field],
        None => vec![cut.digest_field()],
    };
    let preimage = ead_value_without_fields(
        payload,
        &omitted,
        BootstrapEadVectorRejectionCode::RecipeDigestMismatch,
        cut.label(),
    )?;
    let expected = domain_digest(cut.digest_domain(), &preimage).map_err(|error| {
        ead_vector_rejection(
            BootstrapEadVectorRejectionCode::RecipeDigestMismatch,
            error.0,
        )
    })?;
    if payload.get(cut.digest_field()).and_then(Value::as_str) != Some(expected.as_str()) {
        return Err(ead_vector_rejection(
            BootstrapEadVectorRejectionCode::RecipeDigestMismatch,
            format!(
                "{} trailing digest does not cover every prior field",
                cut.label()
            ),
        ));
    }
    Ok(())
}

pub(super) fn json_has_forbidden_ead_witness(
    value: &Value,
    cut: BootstrapEadCut,
) -> Option<String> {
    const T10_NAMES: &[&str] = &[
        "nativeExecutorEadDecision",
        "nativeExecutorEadDecisionSha256",
        "t10",
        "t10Sha256",
    ];
    match value {
        Value::Object(fields) => {
            for (name, nested) in fields {
                if T10_NAMES.contains(&name.as_str()) {
                    return Some(name.clone());
                }
                if cut == BootstrapEadCut::T2
                    && [
                        "hostPromotionAuthority",
                        "fence",
                        "positionVector",
                        "declaredLifecycle",
                    ]
                    .contains(&name.as_str())
                {
                    return Some(name.clone());
                }
                if let Some(name) = json_has_forbidden_ead_witness(nested, cut) {
                    return Some(name);
                }
            }
            None
        }
        Value::Array(values) => values
            .iter()
            .find_map(|nested| json_has_forbidden_ead_witness(nested, cut)),
        _ => None,
    }
}

pub(super) fn json_contains_ead_object(value: &Value, witness: &Value) -> bool {
    if witness.is_object() && value == witness {
        return true;
    }
    match value {
        Value::Array(values) => values
            .iter()
            .any(|value| json_contains_ead_object(value, witness)),
        Value::Object(fields) => fields
            .values()
            .any(|value| json_contains_ead_object(value, witness)),
        _ => false,
    }
}

pub(super) fn verify_no_future_ead_authority_witness(
    payload: &Value,
    cut_index: usize,
    payloads: &[Value],
    hello: Option<&AccumulatedBootstrapFrame>,
) -> Result<(), BootstrapEadVectorRejection> {
    for future_cut in BootstrapEadCut::ALL.iter().skip(cut_index + 1).copied() {
        if future_cut.admission_record().is_none() {
            continue;
        }
        let Ok(reference) = ead_record_ref_value(payloads, future_cut, hello) else {
            continue;
        };
        let future_digest = reference.get("recordSha256").and_then(Value::as_str);
        let serialized = payload.to_string();
        let future_receipt = reference
            .get("receipt")
            .filter(|receipt| receipt.is_object())
            .filter(|receipt| receipt.as_object().is_some_and(|object| !object.is_empty()));
        if future_digest.is_some_and(|digest| serialized.contains(digest))
            || future_receipt.is_some_and(|receipt| json_contains_ead_object(payload, receipt))
        {
            return Err(ead_vector_rejection(
                BootstrapEadVectorRejectionCode::FutureCutReference,
                format!(
                    "EAD slot {cut_index} carries a digest or receipt of {}",
                    future_cut.label()
                ),
            ));
        }
    }
    Ok(())
}

pub(super) fn verify_ead_backward_references(
    payload: &Value,
    cut: BootstrapEadCut,
    cut_index: usize,
    frame_digests: &[String],
) -> Result<(), BootstrapEadVectorRejection> {
    if let Some(name) = json_has_forbidden_ead_witness(payload, cut) {
        let code = if cut == BootstrapEadCut::T2 {
            BootstrapEadVectorRejectionCode::NestedBundleWitness
        } else {
            BootstrapEadVectorRejectionCode::T10FramePresent
        };
        return Err(ead_vector_rejection(
            code,
            format!("{} contains forbidden {name}", cut.label()),
        ));
    }
    let serialized = payload.to_string();
    if let Some(digest) = frame_digests
        .iter()
        .skip(cut_index + 1)
        .find(|digest| serialized.contains(digest.as_str()))
    {
        return Err(ead_vector_rejection(
            BootstrapEadVectorRejectionCode::FutureCutReference,
            format!("{} contains future cut digest {digest}", cut.label()),
        ));
    }
    Ok(())
}

pub(super) fn verify_t2_pre_marker_pointer(
    payload: &Value,
    pre_marker_bundle_frame_sha256: &Sha256,
    pre_marker_bundle: &PreMarkerAuthorityBundleV2,
) -> Result<(), BootstrapEadVectorRejection> {
    let pointer = payload.pointer("/admission/preMarker").ok_or_else(|| {
        ead_vector_rejection(
            BootstrapEadVectorRejectionCode::PreMarkerPointerMismatch,
            "T2 omits admission.preMarker",
        )
    })?;
    if !pre_marker_bundle
        .matches_ead_pre_marker_pointer(pointer, &hex::encode(pre_marker_bundle_frame_sha256.0))
    {
        return Err(ead_vector_rejection(
            BootstrapEadVectorRejectionCode::PreMarkerPointerMismatch,
            "T2 admission.preMarker does not cross-join the verified bundle and six marker positions",
        ));
    }
    Ok(())
}

pub(super) fn selected_bootstrap_ead_vectors(
    accumulated: &AccumulatedBootstrapEpochFrames,
) -> UnverifiedBootstrapEadVectors<'_> {
    let frames: Vec<_> = accumulated
        .prior_frames
        .iter()
        .filter(|frame| {
            bootstrap_epoch_frame_class(&frame.frame_kind) == Some(BootstrapEpochFrameClass::Ead)
        })
        .collect();
    let digests = frames
        .iter()
        .map(|frame| frame.payload_sha256.clone())
        .collect();
    let post_append_carriers = accumulated
        .prior_frames
        .iter()
        .filter(|frame| {
            bootstrap_epoch_frame_class(&frame.frame_kind)
                == Some(BootstrapEpochFrameClass::PostAppendCarrier)
        })
        .collect();
    let hello = accumulated
        .prior_frames
        .iter()
        .find(|frame| frame.frame_kind == "PreLockSessionHello");
    UnverifiedBootstrapEadVectors {
        frames,
        digests,
        post_append_carriers,
        hello,
    }
}

pub(super) fn verify_bootstrap_ead_vectors(
    selected: UnverifiedBootstrapEadVectors<'_>,
    signer_keys: &BootstrapEadSignerKeys<'_>,
    replay: &VerifiedAdmissionAuthorityReplay,
    pre_marker_bundle_frame_sha256: &Sha256,
    pre_marker_bundle: &PreMarkerAuthorityBundleV2,
) -> Result<VerifiedBootstrapEadVectors, BootstrapEadVectorRejection> {
    if let Some((index, _)) = selected.frames.iter().enumerate().find(|(_, frame)| {
        matches!(
            frame.frame_kind.as_str(),
            "NativeExecutorEadDecision" | "T10"
        )
    }) {
        return Err(ead_vector_rejection(
            BootstrapEadVectorRejectionCode::T10FramePresent,
            format!("private T10 appeared at EAD slot {index}"),
        ));
    }
    if selected.frames.len() < BootstrapEadCut::ALL.len() {
        return Err(ead_vector_rejection(
            BootstrapEadVectorRejectionCode::FrameCountBelowTwelve,
            format!("EAD vector has {} frames", selected.frames.len()),
        ));
    }
    if selected.frames.len() > BootstrapEadCut::ALL.len() {
        return Err(ead_vector_rejection(
            BootstrapEadVectorRejectionCode::FrameCountAboveTwelve,
            format!("EAD vector has {} frames", selected.frames.len()),
        ));
    }
    if selected.post_append_carriers.len() != 3 {
        return Err(ead_vector_rejection(
            BootstrapEadVectorRejectionCode::PostAppendCarrierInvalid,
            format!(
                "EAD admission path has {} post-append carriers instead of three",
                selected.post_append_carriers.len()
            ),
        ));
    }
    if selected.frames.len() != selected.digests.len() {
        return Err(ead_vector_rejection(
            BootstrapEadVectorRejectionCode::VectorLengthMismatch,
            format!(
                "EAD byte vector has {} elements but its digest vector has {}",
                selected.frames.len(),
                selected.digests.len()
            ),
        ));
    }

    let all_exact_digests = selected
        .frames
        .iter()
        .map(|frame| digest(&frame.payload_bytes))
        .collect::<Vec<_>>();
    let mut payloads = Vec::with_capacity(12);
    for (index, cut) in BootstrapEadCut::ALL.into_iter().enumerate() {
        let frame = selected.frames[index];
        if frame.frame_kind != cut.frame_kind() {
            return Err(ead_vector_rejection(
                BootstrapEadVectorRejectionCode::FrameKindMismatch,
                format!("{} slot contains {}", cut.label(), frame.frame_kind),
            ));
        }
        if frame.registration_id != cut.registration_id()
            || frame.schema_id != cut.schema_id()
            || frame.encoding != "CanonicalJson"
        {
            return Err(ead_vector_rejection(
                BootstrapEadVectorRejectionCode::SchemaRouteMismatch,
                format!("{} does not use its single catalog route", cut.label()),
            ));
        }
        verify_ead_frame_cap(cut, frame.payload_bytes.len())?;
        let exact_digest = &all_exact_digests[index];
        if frame.payload_sha256 != *exact_digest || selected.digests[index] != *exact_digest {
            return Err(ead_vector_rejection(
                BootstrapEadVectorRejectionCode::ElementDigestMismatch,
                format!("{} digest claims do not hash its exact bytes", cut.label()),
            ));
        }
        let payload = exact_ead_payload(frame, cut)?;
        verify_ead_recipe_digest(&payload, cut)?;
        payloads.push(payload);
    }

    let mut frames = Vec::with_capacity(12);
    let mut digests = Vec::with_capacity(12);
    let mut durable_decision = None;
    let mut campaign_admitted = None;
    let mut campaign_lifecycle = None;
    for (index, cut) in BootstrapEadCut::ALL.into_iter().enumerate() {
        let payload = &payloads[index];
        verify_no_future_ead_authority_witness(payload, index, &payloads, selected.hello)?;
        verify_detached_ead_signature(payload, cut, signer_keys)?;
        let post_append_carrier = match cut {
            BootstrapEadCut::T2 => selected.post_append_carriers.first().copied(),
            BootstrapEadCut::T9 => selected.post_append_carriers.get(1).copied(),
            BootstrapEadCut::T12 => selected.post_append_carriers.get(2).copied(),
            _ => None,
        };
        if let Some(verified_record) = verify_ead_admission_record(
            &payloads,
            &all_exact_digests,
            cut,
            signer_keys,
            replay,
            post_append_carrier,
            selected.hello,
        )? {
            match cut {
                BootstrapEadCut::T9 => {
                    // The signed T9 EAD decision must name the campaign's admission head: the
                    // verified CampaignDeclared receipt head, not some later head of the
                    // admission stream. Later controller commands and replacements are joined
                    // against that head, so it must be checked here (regate L140-L142, L361).
                    if payload.get("admissionHeadSha256")
                        != Some(pre_marker_bundle.admission_head_sha256())
                    {
                        return Err(ead_vector_rejection(
                            BootstrapEadVectorRejectionCode::T9AdmissionHeadMismatch,
                            "T9 admissionHeadSha256 differs from the verified CampaignDeclared receipt head",
                        ));
                    }
                    durable_decision = Some(verified_record.reference);
                }
                BootstrapEadCut::T12 => {
                    campaign_admitted = Some(verified_record.reference);
                    campaign_lifecycle = verified_record.campaign_lifecycle;
                }
                _ => {}
            }
        }
        if cut == BootstrapEadCut::T2 {
            verify_t2_pre_marker_pointer(
                payload,
                pre_marker_bundle_frame_sha256,
                pre_marker_bundle,
            )?;
        }
        verify_ead_backward_references(payload, cut, index, &all_exact_digests)?;
        let frame = selected.frames[index];
        frames.push(CanonicalBytesV2 {
            bytes: frame.payload_bytes.clone(),
            verified_projection: VerifiedBootstrapEadFrame,
            binding: PhantomData,
        });
        digests.push(Sha256(Sha256Hasher::digest(&frame.payload_bytes).into()));
    }

    let ead_frames = match frames.try_into() {
        Ok(frames) => frames,
        Err(_) => unreachable!("verified EAD vector has exactly twelve frames"),
    };
    let ead_frame_digests = match digests.try_into() {
        Ok(digests) => digests,
        Err(_) => unreachable!("verified EAD digest vector has exactly twelve elements"),
    };
    Ok(VerifiedBootstrapEadVectors {
        ead_frames,
        ead_frame_digests,
        durable_decision: durable_decision.expect("the verified twelve-cut EAD vector includes T9"),
        campaign_admitted: campaign_admitted
            .expect("the verified twelve-cut EAD vector includes T12"),
        campaign_lifecycle: campaign_lifecycle
            .expect("verified T12 carries the admitted lifecycle"),
    })
}

pub(super) fn verify_bootstrap_ead_frames(
    accumulated: &AccumulatedBootstrapEpochFrames,
    signer_keys: &BootstrapEadSignerKeys<'_>,
    replay: &VerifiedAdmissionAuthorityReplay,
    pre_marker_bundle_frame_sha256: &Sha256,
    pre_marker_bundle: &PreMarkerAuthorityBundleV2,
) -> Result<VerifiedBootstrapEadVectors, BootstrapEadVectorRejection> {
    verify_bootstrap_ead_vectors(
        selected_bootstrap_ead_vectors(accumulated),
        signer_keys,
        replay,
        pre_marker_bundle_frame_sha256,
        pre_marker_bundle,
    )
}

#[cfg(test)]
pub(super) fn bootstrap_ead_vector_verdict(
    selected: UnverifiedBootstrapEadVectors<'_>,
    signer_keys: &BootstrapEadSignerKeys<'_>,
    replay: &VerifiedAdmissionAuthorityReplay,
    pre_marker_bundle_frame_sha256: &Sha256,
    pre_marker_bundle: &PreMarkerAuthorityBundleV2,
) -> BootstrapEadVectorVerdict {
    match verify_bootstrap_ead_vectors(
        selected,
        signer_keys,
        replay,
        pre_marker_bundle_frame_sha256,
        pre_marker_bundle,
    ) {
        Ok(_) => BootstrapEadVectorVerdict::Accepted,
        Err(error) => BootstrapEadVectorVerdict::Rejected(error.code),
    }
}
