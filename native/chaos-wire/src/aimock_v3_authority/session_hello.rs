use super::*;

pub(super) fn pre_lock_hello_rejection(
    code: PreLockSessionHelloRejectionCode,
    detail: impl Into<String>,
) -> PreLockSessionHelloRejection {
    PreLockSessionHelloRejection {
        code,
        detail: detail.into(),
    }
}

pub(super) fn duplicated_hello_carrier(value: &Value) -> Option<DuplicatedHelloCarrier> {
    match value {
        Value::Object(object) => {
            let schema_version = object.get("schemaVersion").and_then(Value::as_str);
            if schema_version == Some("chaos.bootstrap-challenge-acceptance-recipe/v2") {
                return Some(DuplicatedHelloCarrier::Accepted);
            }
            if schema_version.is_some_and(|schema| {
                BootstrapEadCut::ALL
                    .iter()
                    .any(|cut| cut.schema_id() == schema)
            }) {
                return Some(DuplicatedHelloCarrier::Ead);
            }
            if schema_version == Some("chaos.runtime-process-observation/v2") {
                return Some(DuplicatedHelloCarrier::Runtime);
            }
            object.values().find_map(duplicated_hello_carrier)
        }
        Value::Array(values) => values.iter().find_map(duplicated_hello_carrier),
        _ => None,
    }
}

pub(super) fn hello_value_without_fields(
    hello: &Value,
    fields: &[&str],
    code: PreLockSessionHelloRejectionCode,
    label: &str,
) -> Result<Value, PreLockSessionHelloRejection> {
    let mut value = hello
        .as_object()
        .cloned()
        .ok_or_else(|| pre_lock_hello_rejection(code, format!("{label} is not a JSON object")))?;
    for field in fields {
        value.remove(*field);
    }
    Ok(Value::Object(value))
}

pub(super) fn verify_hello_campaign_lifecycle(
    hello: &Value,
) -> Result<(), PreLockSessionHelloRejection> {
    let lifecycle = hello
        .get("campaignLifecycle")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            pre_lock_hello_rejection(
                PreLockSessionHelloRejectionCode::CampaignLifecycleInvalid,
                "campaignLifecycle is not a CanonicalBytesV2 object",
            )
        })?;
    let encoded = lifecycle
        .get("bytesBase64")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            pre_lock_hello_rejection(
                PreLockSessionHelloRejectionCode::CampaignLifecycleInvalid,
                "campaignLifecycle omits bytesBase64",
            )
        })?;
    let bytes = BASE64.decode(encoded).map_err(|_| {
        pre_lock_hello_rejection(
            PreLockSessionHelloRejectionCode::CampaignLifecycleInvalid,
            "campaignLifecycle bytes are not base64",
        )
    })?;
    if BASE64.encode(&bytes) != encoded {
        return Err(pre_lock_hello_rejection(
            PreLockSessionHelloRejectionCode::CampaignLifecycleInvalid,
            "campaignLifecycle bytes are not canonical base64",
        ));
    }
    if bytes.len() > MAX_PRE_LOCK_SESSION_HELLO_LIFECYCLE_BYTES {
        return Err(pre_lock_hello_rejection(
            PreLockSessionHelloRejectionCode::CampaignLifecycleCapExceeded,
            format!(
                "campaignLifecycle has {} decoded bytes; its inclusive cap is {}",
                bytes.len(),
                MAX_PRE_LOCK_SESSION_HELLO_LIFECYCLE_BYTES
            ),
        ));
    }
    let exact_digest = digest(&bytes);
    let byte_length = u64::try_from(bytes.len()).ok();
    if lifecycle.get("schemaVersion").and_then(Value::as_str) != Some("chaos.canonical-bytes/v2")
        || lifecycle.get("schemaId").and_then(Value::as_str) != Some("chaos.campaign-lifecycle/v1")
        || lifecycle.get("encoding").and_then(Value::as_str) != Some("CanonicalJson")
        || lifecycle.get("byteLength").and_then(Value::as_u64) != byte_length
        || lifecycle.get("sha256").and_then(Value::as_str) != Some(exact_digest.as_str())
        || hello.get("campaignLifecycleSha256").and_then(Value::as_str)
            != Some(exact_digest.as_str())
    {
        return Err(pre_lock_hello_rejection(
            PreLockSessionHelloRejectionCode::CampaignLifecycleInvalid,
            "campaignLifecycle metadata and outer digest do not bind its exact bytes",
        ));
    }
    let decoded: Value = serde_json::from_slice(&bytes).map_err(|_| {
        pre_lock_hello_rejection(
            PreLockSessionHelloRejectionCode::CampaignLifecycleInvalid,
            "campaignLifecycle bytes are not JSON",
        )
    })?;
    if canonical(&decoded) != bytes
        || decoded.get("schemaVersion").and_then(Value::as_str)
            != Some("chaos.campaign-lifecycle/v1")
    {
        return Err(pre_lock_hello_rejection(
            PreLockSessionHelloRejectionCode::CampaignLifecycleInvalid,
            "campaignLifecycle is not exact CanonicalJson for its registered schema",
        ));
    }
    Ok(())
}

pub(super) fn pre_lock_hello_signature_preimage(
    hello: &Value,
    domain: &str,
    code: PreLockSessionHelloRejectionCode,
) -> Result<Vec<u8>, PreLockSessionHelloRejection> {
    // The registered signature shape includes the terminal hello digest and excludes only the two
    // signatures. Including either signature would make the signature preimage circular.
    let signed = hello_value_without_fields(
        hello,
        &["runnerSignature", "hostWitnessSignature"],
        code,
        "hello signature preimage",
    )?;
    let bytes = canonical(&signed);
    let length = u32::try_from(bytes.len())
        .map_err(|_| pre_lock_hello_rejection(code, "hello signature preimage exceeds u32"))?;
    let mut preimage = domain.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&length.to_be_bytes());
    preimage.extend_from_slice(&bytes);
    Ok(preimage)
}

pub(super) fn hello_signer_key<'a>(
    signature: &Value,
    status: &'a VerifiedBootstrapStatusCarrierVectors,
    role: &str,
    code: PreLockSessionHelloRejectionCode,
) -> Result<&'a TrustedBootstrapKey, PreLockSessionHelloRejection> {
    let matches = status
        .status_carriers
        .as_slice()
        .iter()
        .filter_map(|carrier| carrier.verified_projection.active_trusted_key.as_ref())
        .filter(|key| {
            key.role == role
                && signature.get("role").and_then(Value::as_str) == Some(role)
                && authority_signature_joins_enrolled_key(signature, key)
        })
        .collect::<Vec<_>>();
    match matches.as_slice() {
        [key] => Ok(*key),
        _ => Err(pre_lock_hello_rejection(
            code,
            format!(
                "{role} hello signature does not select exactly one active key from the verified enrollment/status vector"
            ),
        )),
    }
}

pub(super) fn verify_pre_lock_hello_signature<'a>(
    hello: &Value,
    status: &'a VerifiedBootstrapStatusCarrierVectors,
    field_name: &str,
    role: &str,
    domain: &str,
    invalid_code: PreLockSessionHelloRejectionCode,
    key_code: PreLockSessionHelloRejectionCode,
) -> Result<&'a TrustedBootstrapKey, PreLockSessionHelloRejection> {
    let signature = hello.get(field_name).ok_or_else(|| {
        pre_lock_hello_rejection(invalid_code, format!("{field_name} is missing"))
    })?;
    let key = hello_signer_key(signature, status, role, key_code)?;
    let encoded = signature
        .get("signatureBase64")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            pre_lock_hello_rejection(invalid_code, format!("{field_name} omits signatureBase64"))
        })?;
    let signature_bytes = BASE64.decode(encoded).map_err(|_| {
        pre_lock_hello_rejection(invalid_code, format!("{field_name} is not base64"))
    })?;
    if BASE64.encode(&signature_bytes) != encoded {
        return Err(pre_lock_hello_rejection(
            invalid_code,
            format!("{field_name} is not canonical base64"),
        ));
    }
    let preimage = pre_lock_hello_signature_preimage(hello, domain, invalid_code)?;
    verify_trusted_bootstrap_signature(key, &preimage, &signature_bytes).map_err(|rejection| {
        pre_lock_hello_rejection(
            invalid_code,
            format!("{field_name} was rejected by the {rejection:?} arm"),
        )
    })?;
    Ok(key)
}

pub(super) fn hello_semantic_vector_digest<'a>(
    domain: &str,
    entries: impl IntoIterator<Item = (&'a str, String)>,
    code: PreLockSessionHelloRejectionCode,
) -> Result<String, PreLockSessionHelloRejection> {
    let entries = entries
        .into_iter()
        .enumerate()
        .map(|(index, (kind, sha256))| {
            json!({
                "index": index,
                "kind": kind,
                "sha256": sha256,
            })
        })
        .collect::<Vec<_>>();
    domain_digest(
        domain,
        &json!({
            "count": entries.len(),
            "entries": entries,
        }),
    )
    .map_err(|error| pre_lock_hello_rejection(code, error.0))
}

pub(super) fn hello_count(
    hello: &Value,
    field_name: &str,
    expected: usize,
    code: PreLockSessionHelloRejectionCode,
) -> Result<(), PreLockSessionHelloRejection> {
    if hello.get(field_name).and_then(Value::as_u64) != u64::try_from(expected).ok() {
        return Err(pre_lock_hello_rejection(
            code,
            format!("{field_name} does not equal its vector's {expected} elements"),
        ));
    }
    Ok(())
}

pub(super) fn hello_digest_equals(
    hello: &Value,
    field_name: &str,
    expected: &str,
    code: PreLockSessionHelloRejectionCode,
) -> Result<(), PreLockSessionHelloRejection> {
    if hello.get(field_name).and_then(Value::as_str) != Some(expected) {
        return Err(pre_lock_hello_rejection(
            code,
            format!("{field_name} does not equal the digest recomputed from exact vector bytes"),
        ));
    }
    Ok(())
}

pub(super) fn verify_pre_lock_session_hello_frame(
    frame: &AccumulatedBootstrapFrame,
    volume_heads: &[&AccumulatedBootstrapFrame],
    roster: &VerifiedBootstrapRosterCarrierVectors,
    status: &VerifiedBootstrapStatusCarrierVectors,
    ead: &VerifiedBootstrapEadVectors,
) -> Result<VerifiedPreLockSessionHello, PreLockSessionHelloRejection> {
    if frame.frame_kind != "PreLockSessionHello"
        || frame.registration_id != "schema.pre-lock-session-hello"
        || frame.schema_id != "chaos.pre-lock-session-hello/v2"
        || frame.encoding != "CanonicalJson"
        || canonical(&frame.payload) != frame.payload_bytes
        || digest(&frame.payload_bytes) != frame.payload_sha256
    {
        return Err(pre_lock_hello_rejection(
            PreLockSessionHelloRejectionCode::FrameBindingInvalid,
            "hello does not use its single exact CanonicalJson frame route",
        ));
    }
    if let Some(duplicated) = duplicated_hello_carrier(&frame.payload) {
        let (code, label) = match duplicated {
            DuplicatedHelloCarrier::Accepted => (
                PreLockSessionHelloRejectionCode::AcceptedCarrierDuplicated,
                "accepted carrier",
            ),
            DuplicatedHelloCarrier::Ead => (
                PreLockSessionHelloRejectionCode::EadCarrierDuplicated,
                "EAD carrier",
            ),
            DuplicatedHelloCarrier::Runtime => (
                PreLockSessionHelloRejectionCode::RuntimeCarrierDuplicated,
                "runtime carrier",
            ),
        };
        return Err(pre_lock_hello_rejection(
            code,
            format!("hello duplicates a full {label} instead of its pointer or digest"),
        ));
    }
    verify_hello_campaign_lifecycle(&frame.payload)?;

    let digest_preimage = hello_value_without_fields(
        &frame.payload,
        &[
            "preLockSessionHelloSha256",
            "runnerSignature",
            "hostWitnessSignature",
        ],
        PreLockSessionHelloRejectionCode::SelfDigestMismatch,
        "hello digest preimage",
    )?;
    let expected_self_digest =
        domain_digest(PRE_LOCK_SESSION_HELLO_DIGEST_DOMAIN, &digest_preimage).map_err(|error| {
            pre_lock_hello_rejection(
                PreLockSessionHelloRejectionCode::SelfDigestMismatch,
                error.0,
            )
        })?;
    hello_digest_equals(
        &frame.payload,
        "preLockSessionHelloSha256",
        &expected_self_digest,
        PreLockSessionHelloRejectionCode::SelfDigestMismatch,
    )?;

    let runner_key = verify_pre_lock_hello_signature(
        &frame.payload,
        status,
        "runnerSignature",
        "Runner",
        PRE_LOCK_SESSION_HELLO_RUNNER_SIGNATURE_DOMAIN,
        PreLockSessionHelloRejectionCode::RunnerSignatureInvalid,
        PreLockSessionHelloRejectionCode::RunnerKeyNotEnrolledOrWrongRole,
    )?;
    let host_witness_key = verify_pre_lock_hello_signature(
        &frame.payload,
        status,
        "hostWitnessSignature",
        "HostWitness",
        PRE_LOCK_SESSION_HELLO_HOST_WITNESS_SIGNATURE_DOMAIN,
        PreLockSessionHelloRejectionCode::HostWitnessSignatureInvalid,
        PreLockSessionHelloRejectionCode::HostWitnessKeyNotEnrolledOrWrongRole,
    )?;
    if runner_key.key_id == host_witness_key.key_id
        || runner_key.spki_sha256 == host_witness_key.spki_sha256
    {
        return Err(pre_lock_hello_rejection(
            PreLockSessionHelloRejectionCode::SignersNotDistinct,
            "Runner and HostWitness hello signatures must use distinct enrolled keys",
        ));
    }

    hello_count(
        &frame.payload,
        "rosterRecordCount",
        roster.roster_carriers.as_slice().len(),
        PreLockSessionHelloRejectionCode::RosterCountMismatch,
    )?;
    hello_count(
        &frame.payload,
        "statusRecordCount",
        status.status_carriers.as_slice().len(),
        PreLockSessionHelloRejectionCode::StatusCountMismatch,
    )?;
    hello_count(
        &frame.payload,
        "eadFrameCount",
        ead.ead_frames.len(),
        PreLockSessionHelloRejectionCode::EadCountMismatch,
    )?;
    hello_count(
        &frame.payload,
        "volumeHeadCount",
        volume_heads.len(),
        PreLockSessionHelloRejectionCode::VolumeHeadCountMismatch,
    )?;

    let roster_vector = hello_semantic_vector_digest(
        ROSTER_VECTOR_DOMAIN,
        roster
            .roster_carrier_digests
            .as_slice()
            .iter()
            .map(|sha256| ("RosterRecord", sha256.to_hex())),
        PreLockSessionHelloRejectionCode::RosterVectorMismatch,
    )?;
    hello_digest_equals(
        &frame.payload,
        "rosterVectorSha256",
        &roster_vector,
        PreLockSessionHelloRejectionCode::RosterVectorMismatch,
    )?;
    let status_vector = hello_semantic_vector_digest(
        STATUS_VECTOR_DOMAIN,
        status
            .status_carrier_digests
            .as_slice()
            .iter()
            .map(|sha256| ("EnrollmentStatusRecord", sha256.to_hex())),
        PreLockSessionHelloRejectionCode::StatusVectorMismatch,
    )?;
    hello_digest_equals(
        &frame.payload,
        "statusVectorSha256",
        &status_vector,
        PreLockSessionHelloRejectionCode::StatusVectorMismatch,
    )?;
    let ead_vector = hello_semantic_vector_digest(
        EAD_VECTOR_DOMAIN,
        EAD_FRAME_ORDER
            .iter()
            .copied()
            .zip(ead.ead_frame_digests.iter().map(Sha256::to_hex)),
        PreLockSessionHelloRejectionCode::EadVectorMismatch,
    )?;
    hello_digest_equals(
        &frame.payload,
        "eadVectorSha256",
        &ead_vector,
        PreLockSessionHelloRejectionCode::EadVectorMismatch,
    )?;
    let claimed_ead_digests = frame
        .payload
        .get("eadFrameDigests")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            pre_lock_hello_rejection(
                PreLockSessionHelloRejectionCode::EadFrameDigestCountMismatch,
                "eadFrameDigests is not an array",
            )
        })?;
    if claimed_ead_digests.len() != ead.ead_frame_digests.len() {
        return Err(pre_lock_hello_rejection(
            PreLockSessionHelloRejectionCode::EadFrameDigestCountMismatch,
            format!(
                "eadFrameDigests has {} elements instead of {}",
                claimed_ead_digests.len(),
                ead.ead_frame_digests.len()
            ),
        ));
    }
    for (index, (claimed, exact)) in claimed_ead_digests
        .iter()
        .zip(&ead.ead_frame_digests)
        .enumerate()
    {
        if claimed.as_str() != Some(exact.to_hex().as_str()) {
            return Err(pre_lock_hello_rejection(
                PreLockSessionHelloRejectionCode::EadFrameDigestMismatch,
                format!("eadFrameDigests[{index}] does not hash the verified EAD frame"),
            ));
        }
    }

    // Volume-head carriers are intentionally still unverified here. Hashing their exact parser-held
    // bytes under both valid hello signatures establishes coverage only; a separate volume-head
    // verifier must still validate each head's schema, predecessor chain, and authority projection.
    let exact_volume_digests = volume_heads
        .iter()
        .map(|head| digest(&head.payload_bytes))
        .collect::<Vec<_>>();
    let volume_head_vector = hello_semantic_vector_digest(
        VOLUME_HEAD_VECTOR_DOMAIN,
        exact_volume_digests
            .iter()
            .cloned()
            .map(|sha256| ("VolumeEnrollmentHead", sha256)),
        PreLockSessionHelloRejectionCode::VolumeHeadVectorMismatch,
    )?;
    hello_digest_equals(
        &frame.payload,
        "volumeHeadVectorSha256",
        &volume_head_vector,
        PreLockSessionHelloRejectionCode::VolumeHeadVectorMismatch,
    )?;
    let current_volume_head = exact_volume_digests.last().ok_or_else(|| {
        pre_lock_hello_rejection(
            PreLockSessionHelloRejectionCode::VolumeHeadCountMismatch,
            "signed hello coverage requires at least one received volume head",
        )
    })?;
    hello_digest_equals(
        &frame.payload,
        "currentVolumeHeadSha256",
        current_volume_head,
        PreLockSessionHelloRejectionCode::CurrentVolumeHeadMismatch,
    )?;

    Ok(VerifiedPreLockSessionHello {
        hello: CanonicalBytesV2 {
            bytes: frame.payload_bytes.clone(),
            verified_projection: VerifiedPreLockSessionHelloProjection,
            binding: PhantomData,
        },
        volume_head_count: volume_heads.len(),
        volume_head_vector_sha256: Sha256(
            hex::decode(volume_head_vector)
                .expect("domain digest is hexadecimal SHA-256")
                .try_into()
                .expect("SHA-256 is 32 bytes"),
        ),
        current_volume_head_sha256: Sha256(
            hex::decode(current_volume_head)
                .expect("exact volume digest is hexadecimal SHA-256")
                .try_into()
                .expect("SHA-256 is 32 bytes"),
        ),
        runner_runtime_observation_sha256: Sha256(
            hex::decode(
                frame.payload["runnerRuntimeObservationSha256"]
                    .as_str()
                    .expect("closed hello schema has Runner runtime digest"),
            )
            .expect("hello Runner runtime digest is hexadecimal SHA-256")
            .try_into()
            .expect("SHA-256 is 32 bytes"),
        ),
        sidecar_runtime_observation_sha256: Sha256(
            hex::decode(
                frame.payload["sidecarRuntimeObservationSha256"]
                    .as_str()
                    .expect("closed hello schema has Sidecar runtime digest"),
            )
            .expect("hello Sidecar runtime digest is hexadecimal SHA-256")
            .try_into()
            .expect("SHA-256 is 32 bytes"),
        ),
    })
}

pub(super) fn verify_pre_lock_session_hello(
    accumulated: &AccumulatedBootstrapEpochFrames,
    roster: &VerifiedBootstrapRosterCarrierVectors,
    status: &VerifiedBootstrapStatusCarrierVectors,
    ead: &VerifiedBootstrapEadVectors,
) -> Result<VerifiedPreLockSessionHello, PreLockSessionHelloRejection> {
    let hello = accumulated
        .prior_frames
        .iter()
        .find(|frame| frame.frame_kind == "PreLockSessionHello")
        .ok_or_else(|| {
            pre_lock_hello_rejection(
                PreLockSessionHelloRejectionCode::FrameBindingInvalid,
                "accumulated bootstrap epoch omits PreLockSessionHello",
            )
        })?;
    let volume_heads = accumulated
        .prior_frames
        .iter()
        .filter(|frame| frame.frame_kind == "VolumeEnrollmentHead")
        .collect::<Vec<_>>();
    // `parse_accumulated_bootstrap_frame` applies the generated closed hello schema and fixed
    // dispatch before this call. Its required signature fields, role constants, exact payload
    // digest, and `additionalProperties:false` dominate missing-signature, route, and duplicated
    // full-carrier arms in production. The lower verifier keeps each arm constructible for named
    // direct vectors.
    verify_pre_lock_session_hello_frame(hello, &volume_heads, roster, status, ead)
}

#[cfg(test)]
pub(super) fn pre_lock_session_hello_verdict(
    accumulated: &AccumulatedBootstrapEpochFrames,
    roster: &VerifiedBootstrapRosterCarrierVectors,
    status: &VerifiedBootstrapStatusCarrierVectors,
    ead: &VerifiedBootstrapEadVectors,
) -> PreLockSessionHelloVerdict {
    match verify_pre_lock_session_hello(accumulated, roster, status, ead) {
        Ok(_) => PreLockSessionHelloVerdict::Accepted,
        Err(error) => PreLockSessionHelloVerdict::Rejected(error.code),
    }
}

#[cfg(test)]
pub(super) fn bootstrap_status_carrier_vector_verdict(
    selected: UnverifiedBootstrapStatusCarrierVectors<'_>,
    admission_roots: &[VerifiedBootstrapControlRoot],
    current_fence_record_sha256: &str,
) -> BootstrapStatusCarrierVectorVerdict {
    match verify_bootstrap_status_carrier_vectors(
        selected,
        admission_roots,
        current_fence_record_sha256,
    ) {
        Ok(_) => BootstrapStatusCarrierVectorVerdict::Accepted,
        Err(error) => BootstrapStatusCarrierVectorVerdict::Rejected(error.code),
    }
}

#[cfg(test)]
pub(super) fn bootstrap_trust_roster_verdict(
    accumulated: &AccumulatedBootstrapEpochFrames,
    local_anchors: BootstrapTrustRosterLocalAnchors<'_>,
) -> BootstrapTrustRosterVerdict {
    match verify_bootstrap_trust_roster(accumulated, local_anchors) {
        Ok(_) => BootstrapTrustRosterVerdict::Accepted,
        Err(error) => BootstrapTrustRosterVerdict::Rejected(error.code),
    }
}

#[cfg(test)]
pub(super) fn bootstrap_roster_carrier_vector_verdict(
    selected: UnverifiedBootstrapRosterCarrierVectors<'_>,
    local_anchors: BootstrapTrustRosterLocalAnchors<'_>,
) -> BootstrapRosterCarrierVectorVerdict {
    match verify_bootstrap_roster_carrier_vectors(selected, local_anchors) {
        Ok(_) => BootstrapRosterCarrierVectorVerdict::Accepted,
        Err(BootstrapRosterCarrierVerificationRejection::Vector(error)) => {
            BootstrapRosterCarrierVectorVerdict::Rejected(error.code)
        }
        Err(BootstrapRosterCarrierVerificationRejection::TrustRoster(error)) => {
            BootstrapRosterCarrierVectorVerdict::TrustRosterRejected(error.code)
        }
    }
}
