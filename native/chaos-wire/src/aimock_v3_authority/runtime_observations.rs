use super::*;

impl RuntimeObservationArm {
    pub(super) const ALL: [Self; 2] = [Self::Runner, Self::Sidecar];

    pub(super) fn from_value(value: &Value) -> Option<Self> {
        match value.get("arm").and_then(Value::as_str) {
            Some("Runner") => Some(Self::Runner),
            Some("Sidecar") => Some(Self::Sidecar),
            _ => None,
        }
    }

    pub(super) const fn subject_role(self) -> &'static str {
        match self {
            Self::Runner => "Runner",
            Self::Sidecar => "Sidecar",
        }
    }

    pub(super) const fn signature_domain(self) -> &'static str {
        match self {
            Self::Runner => RUNNER_RUNTIME_OBSERVATION_SIGNATURE_DOMAIN,
            Self::Sidecar => SIDECAR_RUNTIME_OBSERVATION_SIGNATURE_DOMAIN,
        }
    }
}

pub(super) fn runtime_observation_rejection(
    code: BootstrapRuntimeObservationRejectionCode,
    detail: impl Into<String>,
) -> BootstrapRuntimeObservationRejection {
    BootstrapRuntimeObservationRejection {
        code,
        detail: detail.into(),
    }
}

pub(super) fn runtime_observation_value_without_fields(
    value: &Value,
    fields: &[&str],
    code: BootstrapRuntimeObservationRejectionCode,
    label: &str,
) -> Result<Value, BootstrapRuntimeObservationRejection> {
    let mut object = value.as_object().cloned().ok_or_else(|| {
        runtime_observation_rejection(code, format!("{label} is not a JSON object"))
    })?;
    for field in fields {
        object.remove(*field);
    }
    Ok(Value::Object(object))
}

pub(super) fn exact_runtime_observation_payload(
    frame: &AccumulatedBootstrapFrame,
    index: usize,
) -> Result<Value, BootstrapRuntimeObservationRejection> {
    let value = match canonicalize_bootstrap_v2_for_parity(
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
        runtime_observation_rejection(
            BootstrapRuntimeObservationRejectionCode::NonCanonicalPayload,
            format!("runtime observation {index} is not its exact CanonicalJson payload"),
        )
    })?;
    let object = value.as_object().ok_or_else(|| {
        runtime_observation_rejection(
            BootstrapRuntimeObservationRejectionCode::SchemaViolation,
            format!("runtime observation {index} is not an object"),
        )
    })?;
    if let Some(field) = RUNTIME_OBSERVATION_REQUIRED_FIELDS
        .iter()
        .find(|field| !object.contains_key(**field))
    {
        return Err(runtime_observation_rejection(
            BootstrapRuntimeObservationRejectionCode::MissingRequiredField,
            format!("runtime observation {index} omits required field {field}"),
        ));
    }
    if let Some(field) = object
        .keys()
        .find(|field| !RUNTIME_OBSERVATION_REQUIRED_FIELDS.contains(&field.as_str()))
    {
        return Err(runtime_observation_rejection(
            BootstrapRuntimeObservationRejectionCode::UnknownProperty,
            format!("runtime observation {index} contains unknown property {field}"),
        ));
    }
    Ok(value)
}

pub(super) fn assert_runtime_observation_constants(
    value: &Value,
    arm: RuntimeObservationArm,
    index: usize,
) -> Result<(), BootstrapRuntimeObservationRejection> {
    if value
        .pointer("/observerAuthority/subjectRole")
        .and_then(Value::as_str)
        != Some("HostWitness")
    {
        return Err(runtime_observation_rejection(
            BootstrapRuntimeObservationRejectionCode::ObserverRoleMismatch,
            format!("runtime observation {index} observer authority is not HostWitness"),
        ));
    }
    if value.pointer("/subject/role").and_then(Value::as_str) != Some(arm.subject_role()) {
        return Err(runtime_observation_rejection(
            BootstrapRuntimeObservationRejectionCode::SubjectRoleMismatch,
            format!(
                "runtime observation {index} subject role does not equal its {:?} arm",
                arm
            ),
        ));
    }
    if value.get("architecture").and_then(Value::as_str) != Some("amd64") {
        return Err(runtime_observation_rejection(
            BootstrapRuntimeObservationRejectionCode::ArchitectureMismatch,
            format!("runtime observation {index} architecture is not amd64"),
        ));
    }
    let nullable_fields = ["podUid", "canonicalContainerId", "imageManifestSha256"];
    match arm {
        RuntimeObservationArm::Runner
            if nullable_fields
                .iter()
                .any(|field| value.get(*field).is_none_or(|field| !field.is_null())) =>
        {
            Err(runtime_observation_rejection(
                BootstrapRuntimeObservationRejectionCode::RunnerNullabilityInvalid,
                format!(
                    "runtime observation {index} Runner arm does not use null for all three container-only fields"
                ),
            ))
        }
        RuntimeObservationArm::Sidecar
            if nullable_fields
                .iter()
                .any(|field| value.get(*field).is_none_or(Value::is_null)) =>
        {
            Err(runtime_observation_rejection(
                BootstrapRuntimeObservationRejectionCode::SidecarNullabilityInvalid,
                format!(
                    "runtime observation {index} Sidecar arm omits a required container identity field"
                ),
            ))
        }
        _ => Ok(()),
    }
}

pub(super) fn assert_runtime_observation_schema(
    value: &Value,
    index: usize,
) -> Result<(), BootstrapRuntimeObservationRejection> {
    let schema: Value =
        serde_json::from_str(RUNTIME_PROCESS_OBSERVATION_SCHEMA).map_err(|error| {
            runtime_observation_rejection(
                BootstrapRuntimeObservationRejectionCode::SchemaViolation,
                format!("runtime observation schema cannot parse: {error}"),
            )
        })?;
    let validator = jsonschema::draft7::new(&schema).map_err(|error| {
        runtime_observation_rejection(
            BootstrapRuntimeObservationRejectionCode::SchemaViolation,
            format!("runtime observation schema cannot compile: {error}"),
        )
    })?;
    let errors = validator
        .iter_errors(value)
        .map(|error| format!("{} {error}", error.instance_path()))
        .collect::<Vec<_>>();
    if !errors.is_empty() {
        return Err(runtime_observation_rejection(
            BootstrapRuntimeObservationRejectionCode::SchemaViolation,
            format!(
                "runtime observation {index} violates its selected closed arm: {}",
                errors.join("; ")
            ),
        ));
    }
    Ok(())
}

pub(super) fn runtime_observation_signature_preimage(
    value: &Value,
    arm: RuntimeObservationArm,
) -> Result<Vec<u8>, BootstrapRuntimeObservationRejection> {
    // The arm-selected signature includes the terminal digest and excludes only the enclosing
    // signature. Excluding the digest would leave the signature detached from the recomputed value;
    // including the signature itself would make the construction circular.
    let signed = runtime_observation_value_without_fields(
        value,
        &["hostWitnessSignature"],
        BootstrapRuntimeObservationRejectionCode::HostWitnessSignatureInvalid,
        "runtime observation signature preimage",
    )?;
    let bytes = canonical(&signed);
    let length = u32::try_from(bytes.len()).map_err(|_| {
        runtime_observation_rejection(
            BootstrapRuntimeObservationRejectionCode::HostWitnessSignatureInvalid,
            "runtime observation signature preimage exceeds u32",
        )
    })?;
    let mut preimage = arm.signature_domain().as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&length.to_be_bytes());
    preimage.extend_from_slice(&bytes);
    Ok(preimage)
}

pub(super) fn runtime_observation_signer_key<'a>(
    signature: &Value,
    status: &'a VerifiedBootstrapStatusCarrierVectors,
) -> Result<&'a TrustedBootstrapKey, BootstrapRuntimeObservationRejection> {
    let matches = status
        .status_carriers
        .as_slice()
        .iter()
        .filter_map(|carrier| carrier.verified_projection.active_trusted_key.as_ref())
        .filter(|key| {
            key.role == "HostWitness"
                && signature.get("role").and_then(Value::as_str) == Some("HostWitness")
                && authority_signature_joins_enrolled_key(signature, key)
        })
        .collect::<Vec<_>>();
    match matches.as_slice() {
        [key] => Ok(*key),
        _ => Err(runtime_observation_rejection(
            BootstrapRuntimeObservationRejectionCode::HostWitnessKeyNotEnrolledOrWrongRole,
            "runtime observation signature does not select exactly one active HostWitness key from the verified enrollment/status vector",
        )),
    }
}

pub(super) fn verify_runtime_observation_signature(
    value: &Value,
    arm: RuntimeObservationArm,
    status: &VerifiedBootstrapStatusCarrierVectors,
) -> Result<(), BootstrapRuntimeObservationRejection> {
    let signature = value.get("hostWitnessSignature").ok_or_else(|| {
        runtime_observation_rejection(
            BootstrapRuntimeObservationRejectionCode::HostWitnessSignatureInvalid,
            "runtime observation omits hostWitnessSignature",
        )
    })?;
    let key = runtime_observation_signer_key(signature, status)?;
    let encoded = signature
        .get("signatureBase64")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            runtime_observation_rejection(
                BootstrapRuntimeObservationRejectionCode::HostWitnessSignatureInvalid,
                "runtime observation hostWitnessSignature omits signatureBase64",
            )
        })?;
    let signature_bytes = BASE64.decode(encoded).map_err(|_| {
        runtime_observation_rejection(
            BootstrapRuntimeObservationRejectionCode::HostWitnessSignatureInvalid,
            "runtime observation hostWitnessSignature is not base64",
        )
    })?;
    if BASE64.encode(&signature_bytes) != encoded {
        return Err(runtime_observation_rejection(
            BootstrapRuntimeObservationRejectionCode::HostWitnessSignatureInvalid,
            "runtime observation hostWitnessSignature is not canonical base64",
        ));
    }
    let preimage = runtime_observation_signature_preimage(value, arm)?;
    verify_trusted_bootstrap_signature(key, &preimage, &signature_bytes).map_err(|rejection| {
        runtime_observation_rejection(
            BootstrapRuntimeObservationRejectionCode::HostWitnessSignatureInvalid,
            format!("runtime observation signature was rejected by the {rejection:?} arm"),
        )
    })?;
    Ok(())
}

pub(super) fn selected_bootstrap_runtime_observations(
    accumulated: &AccumulatedBootstrapEpochFrames,
) -> UnverifiedBootstrapRuntimeObservations<'_> {
    let observations = accumulated
        .prior_frames
        .iter()
        .filter(|frame| frame.frame_kind == "RuntimeObservation")
        .collect::<Vec<_>>();
    let payload_digests = observations
        .iter()
        .map(|frame| frame.payload_sha256.clone())
        .collect();
    UnverifiedBootstrapRuntimeObservations {
        observations,
        payload_digests,
    }
}

pub(super) fn verify_bootstrap_runtime_observation_vectors(
    selected: UnverifiedBootstrapRuntimeObservations<'_>,
    status: &VerifiedBootstrapStatusCarrierVectors,
) -> Result<VerifiedBootstrapRuntimeObservations, BootstrapRuntimeObservationRejection> {
    if selected.observations.len() != selected.payload_digests.len() {
        return Err(runtime_observation_rejection(
            BootstrapRuntimeObservationRejectionCode::VectorLengthMismatch,
            format!(
                "runtime observation byte vector has {} elements but its payload-digest vector has {}",
                selected.observations.len(),
                selected.payload_digests.len()
            ),
        ));
    }
    if selected.observations.len() < 2 {
        return Err(runtime_observation_rejection(
            BootstrapRuntimeObservationRejectionCode::CardinalityBelowMinimum,
            "runtime observation vector contains fewer than two observations",
        ));
    }
    if selected.observations.len() > 2 {
        return Err(runtime_observation_rejection(
            BootstrapRuntimeObservationRejectionCode::CardinalityAboveMaximum,
            "runtime observation vector contains more than two observations",
        ));
    }

    let mut verified = Vec::with_capacity(2);
    let mut arm_counts = [0_usize; 2];
    let mut arm_digests: [Option<Sha256>; 2] = [None, None];
    for (index, (frame, claimed_payload_digest)) in selected
        .observations
        .iter()
        .zip(&selected.payload_digests)
        .enumerate()
    {
        if frame.frame_kind != "RuntimeObservation" {
            return Err(runtime_observation_rejection(
                BootstrapRuntimeObservationRejectionCode::FrameKindMismatch,
                format!(
                    "runtime observation {index} has frame kind {}",
                    frame.frame_kind
                ),
            ));
        }
        if frame.registration_id != "schema.runtime-process-observation"
            || frame.schema_id != "chaos.runtime-process-observation/v2"
        {
            return Err(runtime_observation_rejection(
                BootstrapRuntimeObservationRejectionCode::SchemaRouteMismatch,
                format!("runtime observation {index} is outside its single catalog route"),
            ));
        }
        if frame.encoding != "CanonicalJson" {
            return Err(runtime_observation_rejection(
                BootstrapRuntimeObservationRejectionCode::EncodingMismatch,
                format!("runtime observation {index} is not CanonicalJson"),
            ));
        }
        if frame.payload_bytes.len() > MAX_RUNTIME_PROCESS_OBSERVATION_BYTES {
            return Err(runtime_observation_rejection(
                BootstrapRuntimeObservationRejectionCode::CapExceeded,
                format!(
                    "runtime observation {index} has {} bytes; its inclusive cap is {}",
                    frame.payload_bytes.len(),
                    MAX_RUNTIME_PROCESS_OBSERVATION_BYTES
                ),
            ));
        }
        let exact_payload_digest = digest(&frame.payload_bytes);
        if frame.payload_sha256 != exact_payload_digest
            || claimed_payload_digest != &exact_payload_digest
        {
            return Err(runtime_observation_rejection(
                BootstrapRuntimeObservationRejectionCode::ElementDigestMismatch,
                format!(
                    "runtime observation {index} payload digest claims do not hash its exact bytes"
                ),
            ));
        }
        let value = exact_runtime_observation_payload(frame, index)?;
        let arm = RuntimeObservationArm::from_value(&value).ok_or_else(|| {
            runtime_observation_rejection(
                BootstrapRuntimeObservationRejectionCode::SchemaViolation,
                format!("runtime observation {index} does not select Runner or Sidecar"),
            )
        })?;
        assert_runtime_observation_constants(&value, arm, index)?;
        assert_runtime_observation_schema(&value, index)?;

        // The terminal digest excludes both itself and the later host-witness signature. Requiring
        // that signature in this preimage would make the digest/signature construction circular.
        let digest_preimage = runtime_observation_value_without_fields(
            &value,
            &["runtimeObservationSha256", "hostWitnessSignature"],
            BootstrapRuntimeObservationRejectionCode::RuntimeObservationDigestMismatch,
            "runtime observation digest preimage",
        )?;
        let expected_digest =
            domain_digest(RUNTIME_PROCESS_OBSERVATION_DIGEST_DOMAIN, &digest_preimage).map_err(
                |error| {
                    runtime_observation_rejection(
                        BootstrapRuntimeObservationRejectionCode::RuntimeObservationDigestMismatch,
                        error.0,
                    )
                },
            )?;
        if value
            .get("runtimeObservationSha256")
            .and_then(Value::as_str)
            != Some(expected_digest.as_str())
        {
            return Err(runtime_observation_rejection(
                BootstrapRuntimeObservationRejectionCode::RuntimeObservationDigestMismatch,
                format!(
                    "runtime observation {index} digest does not cover its selected arm fields"
                ),
            ));
        }
        verify_runtime_observation_signature(&value, arm, status)?;

        let arm_index = match arm {
            RuntimeObservationArm::Runner => 0,
            RuntimeObservationArm::Sidecar => 1,
        };
        arm_counts[arm_index] += 1;
        arm_digests[arm_index] = Some(Sha256(
            hex::decode(expected_digest)
                .expect("domain digest is hexadecimal SHA-256")
                .try_into()
                .expect("SHA-256 is 32 bytes"),
        ));
        verified.push(CanonicalBytesV2 {
            bytes: frame.payload_bytes.clone(),
            verified_projection: VerifiedBootstrapRuntimeObservation,
            binding: PhantomData,
        });
    }
    if arm_counts != [1, 1] {
        return Err(runtime_observation_rejection(
            BootstrapRuntimeObservationRejectionCode::ArmCoverageInvalid,
            format!(
                "runtime observation vector has {} Runner and {} Sidecar arms instead of one each",
                arm_counts[0], arm_counts[1]
            ),
        ));
    }

    Ok(VerifiedBootstrapRuntimeObservations {
        runtime_observations: match verified.try_into() {
            Ok(observations) => observations,
            Err(_) => unreachable!("verified runtime observation cardinality remains exactly two"),
        },
        runner_runtime_observation_sha256: arm_digests[0]
            .take()
            .expect("verified runtime vector has one Runner digest"),
        sidecar_runtime_observation_sha256: arm_digests[1]
            .take()
            .expect("verified runtime vector has one Sidecar digest"),
    })
}

pub(super) fn verify_bootstrap_runtime_observations(
    accumulated: &AccumulatedBootstrapEpochFrames,
    status: &VerifiedBootstrapStatusCarrierVectors,
) -> Result<VerifiedBootstrapRuntimeObservations, BootstrapRuntimeObservationRejection> {
    // Before this function is called, the accumulator requires exactly two RuntimeObservation
    // frames. That makes CardinalityBelowMinimum, CardinalityAboveMaximum, FrameKindMismatch, and
    // VectorLengthMismatch unreachable at this call site. The generated parser has already enforced
    // the fixed route, 64 KiB limit, exact payload hash, canonical JSON, and selected closed schema,
    // so it rejects inputs corresponding to SchemaRouteMismatch through SidecarNullabilityInvalid.
    // Direct tests call the lower verifier so every rejection path remains observable.
    //
    // The verified status vector supplies the enrolled HostWitness key. This verifier establishes
    // arm coverage and semantics, recomputes each terminal digest, and verifies each signature. The
    // separately verified hello authenticates its two digest claims; final epoch assembly must compare
    // those claims with this result rather than asking either verifier to duplicate the other's work.
    verify_bootstrap_runtime_observation_vectors(
        selected_bootstrap_runtime_observations(accumulated),
        status,
    )
}

#[cfg(test)]
pub(super) fn bootstrap_runtime_observation_verdict(
    selected: UnverifiedBootstrapRuntimeObservations<'_>,
    status: &VerifiedBootstrapStatusCarrierVectors,
) -> BootstrapRuntimeObservationVerdict {
    match verify_bootstrap_runtime_observation_vectors(selected, status) {
        Ok(_) => BootstrapRuntimeObservationVerdict::Accepted,
        Err(error) => BootstrapRuntimeObservationVerdict::Rejected(error.code),
    }
}
