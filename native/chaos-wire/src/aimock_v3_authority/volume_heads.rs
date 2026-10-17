use super::*;

pub(super) fn volume_head_vector_rejection(
    code: BootstrapVolumeHeadVectorRejectionCode,
    detail: impl Into<String>,
) -> BootstrapVolumeHeadVectorRejection {
    BootstrapVolumeHeadVectorRejection {
        code,
        detail: detail.into(),
    }
}

impl VerifiedBootstrapVolumeHeadVectors {
    pub(super) fn manifest_authority_scope(&self) -> VerifiedManifestAuthorityScope {
        let current = self
            .volume_heads
            .as_slice()
            .last()
            .expect("verified volume-head vectors are nonempty");
        VerifiedManifestAuthorityScope(ManifestAuthorityScope {
            scenario_id: current.verified_projection.scenario_id.clone(),
            universe: current.verified_projection.universe,
        })
    }
}

pub(super) fn bootstrap_volume_head_cardinality_rejection(
    rejection: VerifiedBoundedVectorCardinalityRejection,
    vector_name: &str,
) -> BootstrapVolumeHeadVectorRejection {
    let (code, relation) = match rejection {
        VerifiedBoundedVectorCardinalityRejection::BelowMinimum => (
            BootstrapVolumeHeadVectorRejectionCode::CardinalityBelowMinimum,
            "below its minimum of one",
        ),
        VerifiedBoundedVectorCardinalityRejection::AboveMaximum => (
            BootstrapVolumeHeadVectorRejectionCode::CardinalityAboveMaximum,
            "above its maximum of sixteen",
        ),
    };
    volume_head_vector_rejection(code, format!("{vector_name} cardinality is {relation}"))
}

pub(super) fn exact_volume_head_payload(
    frame: &AccumulatedBootstrapFrame,
    index: usize,
) -> Result<Value, BootstrapVolumeHeadVectorRejection> {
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
        volume_head_vector_rejection(
            BootstrapVolumeHeadVectorRejectionCode::NonCanonicalPayload,
            format!("volume head {index} is not its exact CanonicalJson payload"),
        )
    })?;
    let object = value.as_object().ok_or_else(|| {
        volume_head_vector_rejection(
            BootstrapVolumeHeadVectorRejectionCode::SchemaViolation,
            format!("volume head {index} is not an object"),
        )
    })?;
    if let Some(field) = VOLUME_HEAD_REQUIRED_FIELDS
        .iter()
        .find(|field| !object.contains_key(**field))
    {
        return Err(volume_head_vector_rejection(
            BootstrapVolumeHeadVectorRejectionCode::MissingRequiredField,
            format!("volume head {index} omits required field {field}"),
        ));
    }
    if let Some(field) = object
        .keys()
        .find(|field| !VOLUME_HEAD_REQUIRED_FIELDS.contains(&field.as_str()))
    {
        return Err(volume_head_vector_rejection(
            BootstrapVolumeHeadVectorRejectionCode::UnknownProperty,
            format!("volume head {index} contains unknown property {field}"),
        ));
    }
    let schema: Value = serde_json::from_str(VOLUME_ENROLLMENT_HEAD_SCHEMA).map_err(|error| {
        volume_head_vector_rejection(
            BootstrapVolumeHeadVectorRejectionCode::SchemaViolation,
            format!("volume-head schema cannot parse: {error}"),
        )
    })?;
    let validator = jsonschema::draft7::new(&schema).map_err(|error| {
        volume_head_vector_rejection(
            BootstrapVolumeHeadVectorRejectionCode::SchemaViolation,
            format!("volume-head schema cannot compile: {error}"),
        )
    })?;
    let errors = validator
        .iter_errors(&value)
        .map(|error| format!("{} {error}", error.instance_path()))
        .collect::<Vec<_>>();
    if !errors.is_empty() {
        return Err(volume_head_vector_rejection(
            BootstrapVolumeHeadVectorRejectionCode::SchemaViolation,
            format!(
                "volume head {index} violates its closed schema: {}",
                errors.join("; ")
            ),
        ));
    }
    Ok(value)
}

pub(super) fn volume_head_decimal(
    value: &Value,
    field_name: &str,
    code: BootstrapVolumeHeadVectorRejectionCode,
    index: usize,
) -> Result<u64, BootstrapVolumeHeadVectorRejection> {
    value
        .get(field_name)
        .and_then(Value::as_str)
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| {
            volume_head_vector_rejection(
                code,
                format!("volume head {index} has a {field_name} outside canonical u64"),
            )
        })
}

pub(super) fn volume_head_nested_decimal(
    value: &Value,
    field_name: &str,
    index: usize,
) -> Result<u64, BootstrapVolumeHeadVectorRejection> {
    value
        .get(field_name)
        .and_then(Value::as_str)
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| {
            volume_head_vector_rejection(
                BootstrapVolumeHeadVectorRejectionCode::ReceiptHeadMismatch,
                format!("volume head {index} has an invalid {field_name}"),
            )
        })
}

pub(super) fn volume_head_journal_snapshot(
    value: &Value,
    index: usize,
    receipt_field: &str,
    head_field: &str,
    expected_journal_id: &str,
) -> Result<VolumeHeadJournalSnapshot, BootstrapVolumeHeadVectorRejection> {
    let ever_enrolled = value
        .get("everEnrolled")
        .and_then(Value::as_bool)
        .expect("closed volume-head schema has everEnrolled");
    let head = value
        .get(head_field)
        .and_then(Value::as_object)
        .expect("closed volume-head schema has an object head");
    let head_value = Value::Object(head.clone());
    let journal_id = head
        .get("journalId")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let sequence = volume_head_nested_decimal(&head_value, "sequence", index)?;
    let end_offset = volume_head_nested_decimal(&head_value, "endOffset", index)?;
    let head_digest = head
        .get("headDigest")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if journal_id != expected_journal_id {
        return Err(volume_head_vector_rejection(
            BootstrapVolumeHeadVectorRejectionCode::ReceiptHeadMismatch,
            format!("volume head {index} {head_field} names {journal_id}"),
        ));
    }
    let receipt = value
        .get(receipt_field)
        .expect("closed volume-head schema has receipt field");
    if receipt.is_null() {
        if index != 0
            || ever_enrolled
            || sequence != 0
            || end_offset != 0
            || head_digest != ZERO_SHA256
        {
            return Err(volume_head_vector_rejection(
                BootstrapVolumeHeadVectorRejectionCode::ReceiptNullabilityInvalid,
                format!(
                    "volume head {index} {receipt_field} is null outside the first false zero head"
                ),
            ));
        }
    } else {
        let receipt = receipt
            .as_object()
            .expect("closed volume-head schema has an object receipt");
        let receipt_value = Value::Object(receipt.clone());
        let receipt_sequence = volume_head_nested_decimal(&receipt_value, "sequence", index)?;
        let start_offset = volume_head_nested_decimal(&receipt_value, "startOffset", index)?;
        let receipt_end = volume_head_nested_decimal(&receipt_value, "endOffset", index)?;
        let framed_length = volume_head_nested_decimal(&receipt_value, "framedLength", index)?;
        let receipt_matches_head = receipt.get("journalId").and_then(Value::as_str)
            == Some(expected_journal_id)
            && receipt.get("fileIdentity") == head.get("fileIdentity")
            && receipt_sequence == sequence
            && receipt_end == end_offset
            && receipt.get("headDigest") == head.get("headDigest")
            && start_offset.checked_add(framed_length) == Some(receipt_end);
        if !receipt_matches_head || sequence == 0 {
            return Err(volume_head_vector_rejection(
                BootstrapVolumeHeadVectorRejectionCode::ReceiptHeadMismatch,
                format!("volume head {index} {receipt_field} does not project {head_field}"),
            ));
        }
    }
    Ok(VolumeHeadJournalSnapshot {
        journal_id: journal_id.to_owned(),
        file_identity: head.get("fileIdentity").cloned().unwrap_or(Value::Null),
        sequence,
        end_offset,
        head_digest: head_digest.to_owned(),
    })
}

pub(super) fn verify_volume_head_journal_progression(
    previous: &VolumeHeadJournalSnapshot,
    current: &VolumeHeadJournalSnapshot,
    code: BootstrapVolumeHeadVectorRejectionCode,
    index: usize,
    label: &str,
) -> Result<(), BootstrapVolumeHeadVectorRejection> {
    let same_position = current.sequence == previous.sequence
        && current.end_offset == previous.end_offset
        && current.head_digest == previous.head_digest;
    let advanced = current.sequence > previous.sequence
        && current.end_offset > previous.end_offset
        && current.head_digest != previous.head_digest;
    if current.journal_id != previous.journal_id
        || current.file_identity != previous.file_identity
        || (!same_position && !advanced)
    {
        return Err(volume_head_vector_rejection(
            code,
            format!("volume head {index} regresses or changes the {label} journal identity"),
        ));
    }
    Ok(())
}

pub(super) fn verify_volume_head_constant(
    first: &Value,
    current: &Value,
    field_name: &str,
    code: BootstrapVolumeHeadVectorRejectionCode,
    index: usize,
) -> Result<(), BootstrapVolumeHeadVectorRejection> {
    if first.get(field_name) != current.get(field_name) {
        return Err(volume_head_vector_rejection(
            code,
            format!("volume head {index} changes invariant field {field_name}"),
        ));
    }
    Ok(())
}

pub(super) fn selected_bootstrap_volume_head_vectors(
    accumulated: &AccumulatedBootstrapEpochFrames,
) -> UnverifiedBootstrapVolumeHeadVectors<'_> {
    let heads = accumulated
        .prior_frames
        .iter()
        .filter(|frame| frame.frame_kind == "VolumeEnrollmentHead")
        .collect::<Vec<_>>();
    let digests = heads
        .iter()
        .map(|frame| frame.payload_sha256.clone())
        .collect();
    UnverifiedBootstrapVolumeHeadVectors { heads, digests }
}

pub(super) fn verify_bootstrap_volume_head_vectors(
    selected: UnverifiedBootstrapVolumeHeadVectors<'_>,
    hello_coverage: &VerifiedPreLockSessionHello,
) -> Result<VerifiedBootstrapVolumeHeadVectors, BootstrapVolumeHeadVectorRejection> {
    let _authenticity_capability = hello_coverage;
    let checked_heads =
        VerifiedBoundedVector::<_, 1, 16>::try_new(selected.heads).map_err(|error| {
            bootstrap_volume_head_cardinality_rejection(error, "volume-head vector")
        })?;
    let checked_digests =
        VerifiedBoundedVector::<_, 1, 16>::try_new(selected.digests).map_err(|error| {
            bootstrap_volume_head_cardinality_rejection(error, "volume-head digest vector")
        })?;
    if checked_heads.as_slice().len() != checked_digests.as_slice().len() {
        return Err(volume_head_vector_rejection(
            BootstrapVolumeHeadVectorRejectionCode::VectorLengthMismatch,
            format!(
                "volume-head byte vector has {} elements but its digest vector has {}",
                checked_heads.as_slice().len(),
                checked_digests.as_slice().len()
            ),
        ));
    }

    let mut payloads = Vec::with_capacity(checked_heads.as_slice().len());
    let mut exact_digests = Vec::with_capacity(checked_heads.as_slice().len());
    for (index, (frame, claimed_digest)) in checked_heads
        .as_slice()
        .iter()
        .zip(checked_digests.as_slice())
        .enumerate()
    {
        if frame.frame_kind != "VolumeEnrollmentHead" {
            return Err(volume_head_vector_rejection(
                BootstrapVolumeHeadVectorRejectionCode::FrameKindMismatch,
                format!("volume head {index} has frame kind {}", frame.frame_kind),
            ));
        }
        if frame.registration_id != "schema.volume-enrollment-head-v1"
            || frame.schema_id != "chaos.aimock-volume-enrollment-head/v1"
        {
            return Err(volume_head_vector_rejection(
                BootstrapVolumeHeadVectorRejectionCode::SchemaRouteMismatch,
                format!("volume head {index} does not use its single direct-payload catalog route"),
            ));
        }
        if frame.encoding != "CanonicalJson" {
            return Err(volume_head_vector_rejection(
                BootstrapVolumeHeadVectorRejectionCode::EncodingMismatch,
                format!("volume head {index} is not encoded as CanonicalJson"),
            ));
        }
        let exact_digest = digest(&frame.payload_bytes);
        if frame.payload_sha256 != exact_digest || claimed_digest != &exact_digest {
            return Err(volume_head_vector_rejection(
                BootstrapVolumeHeadVectorRejectionCode::ElementDigestMismatch,
                format!("volume head {index} digest claims do not hash its exact payload bytes"),
            ));
        }
        payloads.push(exact_volume_head_payload(frame, index)?);
        exact_digests.push(exact_digest);
    }

    let invariant_fields = [
        (
            "campaignId",
            BootstrapVolumeHeadVectorRejectionCode::CampaignIdMismatch,
        ),
        (
            "scenarioId",
            BootstrapVolumeHeadVectorRejectionCode::ScenarioIdMismatch,
        ),
        (
            "universe",
            BootstrapVolumeHeadVectorRejectionCode::UniverseMismatch,
        ),
        (
            "pvcUid",
            BootstrapVolumeHeadVectorRejectionCode::PvcUidMismatch,
        ),
        (
            "volumeHandle",
            BootstrapVolumeHeadVectorRejectionCode::VolumeHandleMismatch,
        ),
        (
            "provisioningRecordDigest",
            BootstrapVolumeHeadVectorRejectionCode::ProvisioningRecordDigestMismatch,
        ),
        (
            "activeMarkerDigest",
            BootstrapVolumeHeadVectorRejectionCode::ActiveMarkerDigestMismatch,
        ),
    ];
    let first = payloads
        .first()
        .expect("bounded volume-head vector is nonempty");
    let journal_axes = [
        (
            "authorityReceipt",
            "authorityHead",
            AUTHORITY_JOURNAL_ID,
            BootstrapVolumeHeadVectorRejectionCode::AuthorityHeadRegression,
            "authority",
        ),
        (
            "episodesReceipt",
            "episodesHead",
            EPISODE_JOURNAL_ID,
            BootstrapVolumeHeadVectorRejectionCode::EpisodesHeadRegression,
            "episodes",
        ),
        (
            "commandsReceipt",
            "commandsHead",
            COMMAND_JOURNAL_ID,
            BootstrapVolumeHeadVectorRejectionCode::CommandsHeadRegression,
            "commands",
        ),
        (
            "auditReceipt",
            "auditHead",
            AUDIT_JOURNAL_ID,
            BootstrapVolumeHeadVectorRejectionCode::AuditHeadRegression,
            "audit",
        ),
    ];
    let mut prior_sequence = None;
    let mut prior_generation = None;
    let mut prior_ever_enrolled = false;
    let mut prior_journals: Option<Vec<VolumeHeadJournalSnapshot>> = None;
    for (index, payload) in payloads.iter().enumerate() {
        for &(field_name, code) in &invariant_fields {
            verify_volume_head_constant(first, payload, field_name, code, index)?;
        }
        let sequence = volume_head_decimal(
            payload,
            "sequence",
            BootstrapVolumeHeadVectorRejectionCode::SequenceInvalid,
            index,
        )?;
        let generation = volume_head_decimal(
            payload,
            "volumeGeneration",
            BootstrapVolumeHeadVectorRejectionCode::VolumeGenerationInvalid,
            index,
        )?;
        let ever_enrolled = payload
            .get("everEnrolled")
            .and_then(Value::as_bool)
            .expect("closed volume-head schema has everEnrolled");
        if index == 0
            && sequence == 1
            && payload.get("priorDigest").and_then(Value::as_str) != Some(ZERO_SHA256)
        {
            return Err(volume_head_vector_rejection(
                BootstrapVolumeHeadVectorRejectionCode::PriorDigestMismatch,
                "genesis volume head does not use the zero prior digest",
            ));
        }
        if let Some(previous_sequence) = prior_sequence {
            if sequence <= previous_sequence {
                return Err(volume_head_vector_rejection(
                    BootstrapVolumeHeadVectorRejectionCode::Reordered,
                    format!("volume head {index} does not follow increasing sequence order"),
                ));
            }
            let previous_digest = &exact_digests[index - 1];
            let prior_digest = payload
                .get("priorDigest")
                .and_then(Value::as_str)
                .expect("closed volume-head schema has priorDigest");
            let points_to_other_retained_head =
                exact_digests
                    .iter()
                    .enumerate()
                    .any(|(candidate_index, digest)| {
                        candidate_index != index - 1 && digest == prior_digest
                    });
            let expected_sequence = previous_sequence.checked_add(1).ok_or_else(|| {
                volume_head_vector_rejection(
                    BootstrapVolumeHeadVectorRejectionCode::SequenceInvalid,
                    format!("volume head {index} follows an overflowing sequence"),
                )
            })?;
            if sequence != expected_sequence {
                let (code, detail) = if points_to_other_retained_head {
                    (
                        BootstrapVolumeHeadVectorRejectionCode::Reordered,
                        "points to another retained head outside its vector position",
                    )
                } else if prior_digest == previous_digest {
                    (
                        BootstrapVolumeHeadVectorRejectionCode::SequenceGap,
                        "skips a sequence while pointing to the adjacent predecessor",
                    )
                } else {
                    (
                        BootstrapVolumeHeadVectorRejectionCode::MissingPredecessor,
                        "skips a sequence and names a predecessor absent from the retained vector",
                    )
                };
                return Err(volume_head_vector_rejection(
                    code,
                    format!("volume head {index} {detail}"),
                ));
            }
            // The head has no own envelope digest, so this chain hashes the predecessor's direct
            // CanonicalJson payload bytes. Reconstructing the later lifecycle SingleSignerEnvelope
            // here would change the authenticated bootstrap object.
            if prior_digest != previous_digest {
                return Err(volume_head_vector_rejection(
                    BootstrapVolumeHeadVectorRejectionCode::PriorDigestMismatch,
                    format!("volume head {index} does not hash its adjacent predecessor payload"),
                ));
            }
        }
        if prior_generation.is_some_and(|previous| generation < previous) {
            return Err(volume_head_vector_rejection(
                BootstrapVolumeHeadVectorRejectionCode::VolumeGenerationRegression,
                format!("volume head {index} regresses volumeGeneration"),
            ));
        }
        if prior_ever_enrolled && !ever_enrolled {
            return Err(volume_head_vector_rejection(
                BootstrapVolumeHeadVectorRejectionCode::EverEnrolledRegression,
                format!("volume head {index} regresses everEnrolled from true to false"),
            ));
        }
        let journals = journal_axes
            .iter()
            .map(|(receipt, head, journal_id, _, _)| {
                volume_head_journal_snapshot(payload, index, receipt, head, journal_id)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(previous) = &prior_journals {
            for ((_, _, _, code, label), (previous, current)) in journal_axes
                .iter()
                .zip(previous.iter().zip(journals.iter()))
            {
                verify_volume_head_journal_progression(previous, current, *code, index, label)?;
            }
        }
        prior_sequence = Some(sequence);
        prior_generation = Some(generation);
        prior_ever_enrolled = ever_enrolled;
        prior_journals = Some(journals);
    }

    let mut heads = Vec::with_capacity(payloads.len());
    let mut digests = Vec::with_capacity(payloads.len());
    for (frame, payload) in checked_heads.as_slice().iter().zip(payloads) {
        let volume_generation = volume_head_decimal(
            &payload,
            "volumeGeneration",
            BootstrapVolumeHeadVectorRejectionCode::VolumeGenerationInvalid,
            heads.len(),
        )?;
        heads.push(CanonicalBytesV2 {
            bytes: frame.payload_bytes.clone(),
            verified_projection: VolumeHeadAuthorityProjection {
                scenario_id: payload
                    .get("scenarioId")
                    .and_then(Value::as_str)
                    .expect("closed volume-head schema has scenarioId")
                    .to_owned(),
                universe: payload
                    .get("universe")
                    .and_then(Value::as_u64)
                    .expect("closed volume-head schema has universe"),
                pvc_uid: payload
                    .get("pvcUid")
                    .and_then(Value::as_str)
                    .expect("closed volume-head schema has pvcUid")
                    .to_owned(),
                volume_handle: payload
                    .get("volumeHandle")
                    .and_then(Value::as_str)
                    .expect("closed volume-head schema has volumeHandle")
                    .to_owned(),
                volume_generation,
            },
            binding: PhantomData,
        });
        digests.push(Sha256(Sha256Hasher::digest(&frame.payload_bytes).into()));
    }
    Ok(VerifiedBootstrapVolumeHeadVectors {
        volume_heads: VerifiedBoundedVector::try_new(heads)
            .expect("verified volume-head cardinality remains 1..16"),
        volume_head_digests: VerifiedBoundedVector::try_new(digests)
            .expect("verified volume-head digest cardinality remains 1..16"),
    })
}

pub(super) fn verify_bootstrap_volume_heads(
    accumulated: &AccumulatedBootstrapEpochFrames,
    hello_coverage: &VerifiedPreLockSessionHello,
) -> Result<VerifiedBootstrapVolumeHeadVectors, BootstrapVolumeHeadVectorRejection> {
    // The hello capability authenticates the exact vector bytes under distinct runner and
    // host-witness signatures. The checks below establish semantic coherence only; a valid chain
    // without that capability would not establish authority.
    verify_bootstrap_volume_head_vectors(
        selected_bootstrap_volume_head_vectors(accumulated),
        hello_coverage,
    )
}

#[cfg(test)]
pub(super) fn bootstrap_volume_head_vector_verdict(
    selected: UnverifiedBootstrapVolumeHeadVectors<'_>,
    hello_coverage: &VerifiedPreLockSessionHello,
) -> BootstrapVolumeHeadVectorVerdict {
    match verify_bootstrap_volume_head_vectors(selected, hello_coverage) {
        Ok(_) => BootstrapVolumeHeadVectorVerdict::Accepted,
        Err(error) => BootstrapVolumeHeadVectorVerdict::Rejected(error.code),
    }
}
