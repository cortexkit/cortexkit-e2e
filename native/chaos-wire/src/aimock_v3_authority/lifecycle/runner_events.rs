use super::super::*;

impl std::fmt::Display for RunnerLifecycleAdmissionRejection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "runner lifecycle admission {:?}: {}",
            self.code, self.detail,
        )
    }
}

impl std::error::Error for RunnerLifecycleAdmissionRejection {}

pub(in crate::aimock_v3_authority) fn runner_lifecycle_rejection(
    code: RunnerLifecycleAdmissionRejectionCode,
    detail: impl Into<String>,
) -> RunnerLifecycleAdmissionRejection {
    RunnerLifecycleAdmissionRejection {
        code,
        detail: detail.into(),
    }
}

impl RunnerLifecycleEventKind {
    pub(in crate::aimock_v3_authority) fn parse(value: &str) -> Option<Self> {
        match value {
            "FreshnessHead" => Some(Self::FreshnessHead),
            "FreshnessLeaseDelivery" => Some(Self::FreshnessLeaseDelivery),
            "Revocation" => Some(Self::Revocation),
            "VolumeEnrollmentHead" => Some(Self::VolumeEnrollmentHead),
            "ReceiverSupersession" => Some(Self::ReceiverSupersession),
            "ClientDeathAttested" => Some(Self::ClientDeathAttested),
            "ClientReplacementEligibility" => Some(Self::ClientReplacementEligibility),
            "GenesisNoPriorEnrollment" => Some(Self::GenesisNoPriorEnrollment),
            "ReceiverEnrollment" => Some(Self::ReceiverEnrollment),
            "ProcessActivation" => Some(Self::ProcessActivation),
            _ => None,
        }
    }
}

pub(in crate::aimock_v3_authority) fn parse_runner_lifecycle_event(
    frame_bytes: &[u8],
    expected_sequence: u64,
) -> Result<RunnerLifecycleEvent, RunnerLifecycleAdmissionRejection> {
    let value: Value = serde_json::from_slice(frame_bytes).map_err(|error| {
        runner_lifecycle_rejection(
            RunnerLifecycleAdmissionRejectionCode::EventEnvelopeInvalid,
            error.to_string(),
        )
    })?;
    let event_kind = text(&value, "eventKind")
        .ok()
        .and_then(RunnerLifecycleEventKind::parse)
        .ok_or_else(|| {
            runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::EventEnvelopeInvalid,
                "unknown runner event kind",
            )
        })?;
    let sequence = text(&value, "sequence")
        .ok()
        .and_then(|sequence| sequence.parse::<u64>().ok())
        .filter(|sequence| *sequence > 0)
        .ok_or_else(|| {
            runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::SequenceMismatch,
                "runner event sequence is not a positive u64",
            )
        })?;
    if sequence != expected_sequence {
        return Err(runner_lifecycle_rejection(
            RunnerLifecycleAdmissionRejectionCode::SequenceMismatch,
            format!("expected sequence {expected_sequence}, received {sequence}"),
        ));
    }
    let encoded = text(&value, "payloadBytesBase64").map_err(|error| {
        runner_lifecycle_rejection(
            RunnerLifecycleAdmissionRejectionCode::PayloadEncodingInvalid,
            error.to_string(),
        )
    })?;
    let payload_bytes = BASE64.decode(encoded).map_err(|_| {
        runner_lifecycle_rejection(
            RunnerLifecycleAdmissionRejectionCode::PayloadEncodingInvalid,
            "payloadBytesBase64 is not base64",
        )
    })?;
    if BASE64.encode(&payload_bytes) != encoded {
        return Err(runner_lifecycle_rejection(
            RunnerLifecycleAdmissionRejectionCode::PayloadEncodingInvalid,
            "payloadBytesBase64 is not canonical base64",
        ));
    }
    if payload_bytes.len() > RUNNER_LIFECYCLE_EVENT_MAX_BYTES {
        return Err(runner_lifecycle_rejection(
            RunnerLifecycleAdmissionRejectionCode::PayloadLimitExceeded,
            "runner event payload exceeds 1 MiB",
        ));
    }
    let declared_length = text(&value, "payloadByteLength")
        .ok()
        .and_then(|length| length.parse::<usize>().ok())
        .ok_or_else(|| {
            runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::PayloadLengthMismatch,
                "payloadByteLength is not a canonical usize",
            )
        })?;
    if declared_length != payload_bytes.len() {
        return Err(runner_lifecycle_rejection(
            RunnerLifecycleAdmissionRejectionCode::PayloadLengthMismatch,
            "payloadByteLength differs from decoded bytes",
        ));
    }
    let observed_digest = digest(&payload_bytes);
    if text(&value, "payloadSha256").ok() != Some(observed_digest.as_str()) {
        return Err(runner_lifecycle_rejection(
            RunnerLifecycleAdmissionRejectionCode::PayloadDigestMismatch,
            "payloadSha256 differs from decoded bytes",
        ));
    }
    parse_v3_artifact_for_parity(frame_bytes, V3Schema::RunnerEvent).map_err(|error| {
        let detail = error.to_string();
        let code = if detail == VOLUME_ENVELOPE_PAYLOAD_DIGEST_MISMATCH {
            RunnerLifecycleAdmissionRejectionCode::EmbeddedVolumeEnvelopeMalformed
        } else if event_kind == RunnerLifecycleEventKind::FreshnessLeaseDelivery {
            if detail.contains("signed-control payload/signer mapping") {
                RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrongSigner
            } else {
                RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrapperMalformed
            }
        } else {
            RunnerLifecycleAdmissionRejectionCode::EventEnvelopeInvalid
        };
        runner_lifecycle_rejection(code, detail)
    })?;
    Ok(RunnerLifecycleEvent {
        kind: event_kind,
        payload_bytes,
    })
}

pub(in crate::aimock_v3_authority) fn store_replay_head_mint_rejection(
    code: StoreReplayHeadMintRejectionCode,
    detail: impl Into<String>,
) -> WireError {
    failure(format!(
        "Store replay head mint {code:?}: {}",
        detail.into()
    ))
}

pub(in crate::aimock_v3_authority) fn signed_lifecycle_payload_bytes(
    envelope_bytes: &[u8],
    schema: V3Schema,
) -> Result<Vec<u8>, WireError> {
    let envelope = parse_v3_artifact_for_parity(envelope_bytes, V3Schema::SingleSignerEnvelope)?;
    let payload_bytes = decode(&envelope, "payloadBase64", MAX_LIFECYCLE_BYTES)?;
    parse_v3_artifact_for_parity(&payload_bytes, schema)?;
    Ok(payload_bytes)
}

pub(in crate::aimock_v3_authority) fn signed_lifecycle_payload(
    envelope_bytes: &[u8],
    schema: V3Schema,
) -> Result<Value, WireError> {
    let payload_bytes = signed_lifecycle_payload_bytes(envelope_bytes, schema)?;
    parse_v3_artifact_for_parity(&payload_bytes, schema)
}

pub(in crate::aimock_v3_authority) fn verify_equal_lifecycle_fields(
    observed: &Value,
    expected: &Value,
    fields: &[&str],
    label: &str,
) -> Result<(), WireError> {
    for field_name in fields {
        if observed.get(*field_name) != expected.get(*field_name) {
            return Err(failure(format!("{label} {field_name} mismatch")));
        }
    }
    Ok(())
}

pub(in crate::aimock_v3_authority) fn verify_exact_canonical_bytes_field(
    payload: &Value,
    field_name: &str,
    expected: &[u8],
    label: &str,
) -> Result<(), WireError> {
    let observed = canonical_bytes(field(payload, field_name)?)?;
    if observed != expected {
        return Err(failure(format!("{label} exact bytes mismatch")));
    }
    Ok(())
}

pub(in crate::aimock_v3_authority) fn verify_non_regressing_lifecycle_head_vector(
    payload: &Value,
    floor: &Value,
    journals: &StoreJournals,
) -> Result<(), WireError> {
    for (axis, journal_id) in [
        ("authority", AUTHORITY_JOURNAL_ID),
        ("episodes", EPISODE_JOURNAL_ID),
        ("commands", COMMAND_JOURNAL_ID),
        ("audit", AUDIT_JOURNAL_ID),
    ] {
        let receipt_field = format!("{axis}Receipt");
        let head_field = format!("{axis}Head");
        let floor_receipt = field(floor, &receipt_field)?;
        let supplied_receipt = field(payload, &receipt_field)?;
        let floor_sequence = if floor_receipt.is_null() {
            0
        } else {
            canonical_decimal(
                text(floor_receipt, "sequence")?,
                "head-vector floor sequence",
            )?
        };
        let replay = journals.replay(journal_id)?;
        let supplied = if supplied_receipt.is_null() {
            None
        } else {
            Some(
                replay
                    .frames
                    .iter()
                    .find(|frame| supplied_receipt == &frame.receipt.to_embedded_value())
                    .map(|frame| &frame.receipt)
                    .ok_or_else(|| {
                        failure(format!(
                            "volume head {axis} receipt is not an observed Store prefix"
                        ))
                    })?,
            )
        };
        let supplied_sequence = supplied
            .map(|receipt| canonical_decimal(receipt.sequence(), "head-vector sequence"))
            .transpose()?
            .unwrap_or(0);
        if supplied_sequence < floor_sequence {
            return Err(failure(format!(
                "volume head {axis} receipt regresses below the replay-attested prefix"
            )));
        }
        verify_journal_head_binding(field(payload, &head_field)?, journal_id, supplied)?;
        let (device, inode) = journals.journal(journal_id)?.descriptor_identity();
        if field(payload, &head_field)?
            .pointer("/fileIdentity/device")
            .and_then(Value::as_str)
            != Some(device)
            || field(payload, &head_field)?
                .pointer("/fileIdentity/inode")
                .and_then(Value::as_str)
                != Some(inode)
        {
            return Err(failure(format!(
                "volume head {axis} file identity differs from the open Store descriptor"
            )));
        }
    }
    verify_equal_lifecycle_fields(
        payload,
        floor,
        &[
            "immutableBundleRoot",
            "ingressBodyRoot",
            "handlerClosureRoot",
            "episodeBoundaryRoot",
        ],
        "volume head replay inventory root",
    )
}
