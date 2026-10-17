use super::*;

impl BootstrapEpochRejection {
    pub(super) fn new(code: BootstrapEpochRejectionCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

impl BootstrapEpochFrameClass {
    pub(super) const fn rank(self) -> u8 {
        match self {
            Self::ManifestMember => 0,
            Self::PreMarkerBundle => 1,
            Self::Roster => 2,
            Self::Status => 3,
            Self::Ead | Self::PostAppendCarrier => 4,
            Self::VolumeHead => 5,
            Self::RuntimeObservation => 6,
            Self::Hello => 7,
            Self::Branch => 8,
            Self::Manifest => 9,
        }
    }
}

pub(super) fn bootstrap_epoch_rejection(
    code: BootstrapEpochRejectionCode,
    detail: impl Into<String>,
) -> BootstrapEpochRejection {
    BootstrapEpochRejection::new(code, detail)
}

pub(super) fn bootstrap_epoch_frame_class(frame_kind: &str) -> Option<BootstrapEpochFrameClass> {
    match frame_kind {
        "CampaignManifestMember" => Some(BootstrapEpochFrameClass::ManifestMember),
        "PreMarkerAuthorityBundle" => Some(BootstrapEpochFrameClass::PreMarkerBundle),
        "RosterRecord" => Some(BootstrapEpochFrameClass::Roster),
        "EnrollmentStatusRecord" => Some(BootstrapEpochFrameClass::Status),
        "VolumeEnrollmentHead" => Some(BootstrapEpochFrameClass::VolumeHead),
        "RuntimeObservation" => Some(BootstrapEpochFrameClass::RuntimeObservation),
        "PreLockSessionHello" => Some(BootstrapEpochFrameClass::Hello),
        "HostBootstrapBranchWitness" => Some(BootstrapEpochFrameClass::Branch),
        "BootstrapEpochManifest" => Some(BootstrapEpochFrameClass::Manifest),
        "PostAppendAcceptanceCarrier" => Some(BootstrapEpochFrameClass::PostAppendCarrier),
        value if EAD_FRAME_ORDER.contains(&value) => Some(BootstrapEpochFrameClass::Ead),
        "NativeExecutorEadDecision" | "T10" => Some(BootstrapEpochFrameClass::Ead),
        _ => None,
    }
}

pub(super) fn raw_bootstrap_frame_kind(frame_bytes: &[u8]) -> Option<String> {
    serde_json::from_slice::<Value>(frame_bytes)
        .ok()?
        .get("frameKind")?
        .as_str()
        .map(str::to_owned)
}

pub(super) fn raw_terminal_manifest_payload(frame_bytes: &[u8]) -> Option<Value> {
    if raw_bootstrap_frame_kind(frame_bytes).as_deref() != Some("BootstrapEpochManifest") {
        return None;
    }
    let wrapper: Value = serde_json::from_slice(frame_bytes).ok()?;
    let encoded = wrapper.get("payloadBase64")?.as_str()?;
    let payload = BASE64.decode(encoded).ok()?;
    serde_json::from_slice(&payload).ok()
}

pub(super) fn manifest_forbidden_digest_field(value: &Value) -> Option<(bool, String)> {
    match value {
        Value::Object(object) => {
            for (name, nested) in object {
                let lowercase = name.to_ascii_lowercase();
                if lowercase.contains("epochmanifestsha256") {
                    return Some((true, name.clone()));
                }
                if lowercase.contains("successor")
                    || lowercase.contains("future")
                    || lowercase.contains("nextframe")
                {
                    return Some((false, name.clone()));
                }
                if let Some(found) = manifest_forbidden_digest_field(nested) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(values) => values.iter().find_map(manifest_forbidden_digest_field),
        _ => None,
    }
}

pub(super) fn parse_accumulated_bootstrap_frame(
    frame_bytes: &[u8],
) -> Result<AccumulatedBootstrapFrame, BootstrapEpochRejection> {
    let artifact = match parse_bootstrap_v2_artifact_for_parity(frame_bytes) {
        BootstrapV2ArtifactResultForParity::Parsed {
            artifact,
            semantic_authority: false,
        } if !artifact.semantic_authority() => artifact,
        BootstrapV2ArtifactResultForParity::Rejected { error, .. } => {
            return Err(bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::ParserRejected,
                format!("bootstrap-v2 parser rejected with {}", error.code.as_str()),
            ));
        }
        BootstrapV2ArtifactResultForParity::Parsed { .. } => {
            return Err(bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::ParserRejected,
                "bootstrap-v2 parity parser claimed semantic authority",
            ));
        }
    };
    let wrapper: Value = serde_json::from_slice(artifact.frame_bytes()).map_err(|_| {
        bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::ParserRejected,
            BootstrapV2ParityErrorCode::JsonSyntaxInvalid.as_str(),
        )
    })?;
    let frame_kind = wrapper
        .get("frameKind")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::ParserRejected,
                BootstrapV2ParityErrorCode::FrameDispatchMismatch.as_str(),
            )
        })?;
    let schema_id = wrapper
        .get("schemaId")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::ParserRejected,
                BootstrapV2ParityErrorCode::FrameDispatchMismatch.as_str(),
            )
        })?;
    let encoding = wrapper
        .get("encoding")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::ParserRejected,
                BootstrapV2ParityErrorCode::FrameDispatchMismatch.as_str(),
            )
        })?;
    Ok(AccumulatedBootstrapFrame {
        frame_kind: frame_kind.to_owned(),
        registration_id: artifact.resolved_registration_id().to_owned(),
        schema_id: schema_id.to_owned(),
        encoding: encoding.to_owned(),
        frame_bytes: artifact.frame_bytes().to_vec(),
        payload_bytes: artifact.exact_payload_bytes().to_vec(),
        payload_sha256: artifact.exact_payload_sha256().to_owned(),
        payload: artifact.json_value().clone(),
    })
}

impl ManifestMemberKind {
    pub(super) fn from_registration(registration_id: &str) -> Option<Self> {
        match registration_id {
            "manifest-member.active-campaign-marker" => Some(Self::ActiveCampaignMarker),
            "manifest-member.campaign-provenance-admission" => {
                Some(Self::CampaignProvenanceAdmission)
            }
            "manifest-member.release-manifest" => Some(Self::ReleaseManifest),
            "manifest-member.runtime-image-policy" => Some(Self::RuntimeImagePolicy),
            "manifest-member.source-lock" => Some(Self::SourceLock),
            "manifest-member.checkout-record-set" => Some(Self::CheckoutRecordSet),
            "manifest-member.reviewed-broca-provenance" => Some(Self::ReviewedBrocaProvenance),
            "manifest-member.artifact-manifest" => Some(Self::ArtifactManifest),
            "manifest-member.capability-manifest" => Some(Self::CapabilityManifest),
            "manifest-member.scenario-catalog" => Some(Self::ScenarioCatalog),
            "manifest-member.workload-catalog" => Some(Self::WorkloadCatalog),
            "manifest-member.host-witness-manifest" => Some(Self::HostWitnessManifest),
            "manifest-member.selected-values" => Some(Self::SelectedValues),
            "manifest-member.network-compiler-input" => Some(Self::NetworkCompilerInput),
            "manifest-member.network-allowlist" => Some(Self::NetworkAllowlist),
            "manifest-member.network-forbidden" => Some(Self::NetworkForbidden),
            _ => None,
        }
    }

    pub(super) const fn projection_label(self) -> &'static str {
        match self {
            Self::ActiveCampaignMarker => "ActiveCampaignMarker",
            Self::CampaignProvenanceAdmission => "CampaignProvenanceAdmission",
            Self::ReleaseManifest => "ReleaseManifest",
            Self::RuntimeImagePolicy => "RuntimeImagePolicy",
            Self::SourceLock => "SourceLock",
            Self::CheckoutRecordSet => "CheckoutRecordSet",
            Self::ReviewedBrocaProvenance => "ReviewedBrocaProvenance",
            Self::ArtifactManifest => "ArtifactManifest",
            Self::CapabilityManifest => "CapabilityManifest",
            Self::ScenarioCatalog => "ScenarioCatalog",
            Self::WorkloadCatalog => "WorkloadCatalog",
            Self::HostWitnessManifest => "HostWitnessManifest",
            Self::SelectedValues => "SelectedValues",
            Self::NetworkCompilerInput => "NetworkCompilerInput",
            Self::NetworkAllowlist => "NetworkAllowlist",
            Self::NetworkForbidden => "NetworkForbidden",
        }
    }
}

pub(super) fn manifest_member_kind(registration_id: &str) -> Option<&'static str> {
    ManifestMemberKind::from_registration(registration_id).map(ManifestMemberKind::projection_label)
}

pub(super) fn vector_entry(
    index: usize,
    frame: &AccumulatedBootstrapFrame,
    frame_digest: bool,
) -> Value {
    json!({
        "index": index,
        "kind": frame.frame_kind,
        "sha256": if frame_digest {
            digest(&frame.frame_bytes)
        } else {
            frame.payload_sha256.clone()
        },
    })
}

pub(super) fn accumulated_vector_digest(
    domain: &str,
    frames: &[&AccumulatedBootstrapFrame],
    frame_digest: bool,
) -> Result<String, BootstrapEpochRejection> {
    let entries: Vec<Value> = frames
        .iter()
        .enumerate()
        .map(|(index, frame)| vector_entry(index, frame, frame_digest))
        .collect();
    domain_digest(
        domain,
        &json!({
            "count": entries.len(),
            "entries": entries,
        }),
    )
    .map_err(|error| {
        bootstrap_epoch_rejection(BootstrapEpochRejectionCode::ParserRejected, error.0)
    })
}

pub(super) fn accumulated_manifest_vector_digest(
    local_marker_projection: &Value,
    members: &[&AccumulatedBootstrapFrame],
) -> Result<String, BootstrapEpochRejection> {
    let mut projections = Vec::with_capacity(members.len() + 1);
    projections.push(local_marker_projection.clone());
    for member in members {
        let member_kind = manifest_member_kind(&member.registration_id).ok_or_else(|| {
            bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::ParserRejected,
                "manifest member route has no projection discriminator",
            )
        })?;
        projections.push(json!({
            "memberKind": member_kind,
            "encoding": member.encoding,
            "schemaId": member.schema_id,
            "byteLength": member.payload_bytes.len(),
            "sha256": member.payload_sha256,
            "source": "RunnerExactBytes",
        }));
    }
    domain_digest(
        MANIFEST_MEMBER_VECTOR_DOMAIN,
        &json!({
            "projectionCount": projections.len(),
            "projections": projections,
        }),
    )
    .map_err(|error| {
        bootstrap_epoch_rejection(BootstrapEpochRejectionCode::ParserRejected, error.0)
    })
}

pub(super) fn manifest_u64(manifest: &Value, name: &str) -> Result<u64, BootstrapEpochRejection> {
    manifest.get(name).and_then(Value::as_u64).ok_or_else(|| {
        bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::ParserRejected,
            format!("terminal manifest {name} is not a u53"),
        )
    })
}

pub(super) fn manifest_digest<'a>(
    manifest: &'a Value,
    name: &str,
) -> Result<&'a str, BootstrapEpochRejection> {
    manifest.get(name).and_then(Value::as_str).ok_or_else(|| {
        bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::ParserRejected,
            format!("terminal manifest {name} is not a SHA-256"),
        )
    })
}

pub(super) fn check_count_range(
    count: usize,
    minimum: usize,
    maximum: usize,
    below: BootstrapEpochRejectionCode,
    above: BootstrapEpochRejectionCode,
    label: &str,
) -> Result<(), BootstrapEpochRejection> {
    if count < minimum {
        return Err(bootstrap_epoch_rejection(
            below,
            format!("{label} count {count} is below {minimum}"),
        ));
    }
    if count > maximum {
        return Err(bootstrap_epoch_rejection(
            above,
            format!("{label} count {count} exceeds {maximum}"),
        ));
    }
    Ok(())
}

pub(super) fn accumulate_bootstrap_epoch_frames(
    frame_bytes: &[Vec<u8>],
) -> Result<AccumulatedBootstrapEpochFrames, BootstrapEpochRejection> {
    let raw_terminal_index = frame_bytes.iter().position(|bytes| {
        raw_bootstrap_frame_kind(bytes).as_deref() == Some("BootstrapEpochManifest")
    });
    if raw_terminal_index.is_some_and(|index| index + 1 != frame_bytes.len()) {
        return Err(bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::SuccessorFrame,
            "a frame follows the terminal bootstrap epoch manifest",
        ));
    }
    if let Some(manifest) =
        raw_terminal_index.and_then(|index| raw_terminal_manifest_payload(&frame_bytes[index]))
    {
        if let Some((own_digest, field)) = manifest_forbidden_digest_field(&manifest) {
            let code = if own_digest {
                BootstrapEpochRejectionCode::ManifestOwnDigest
            } else {
                BootstrapEpochRejectionCode::ManifestFutureDigest
            };
            return Err(bootstrap_epoch_rejection(
                code,
                format!("terminal manifest contains forbidden field {field}"),
            ));
        }
        if manifest.get("projectionCount").and_then(Value::as_u64) != Some(16) {
            return Err(bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::ProjectionCountMismatch,
                "projectionCount must equal 16 because the local marker is not transmitted",
            ));
        }
    }

    let frames: Vec<AccumulatedBootstrapFrame> = frame_bytes
        .iter()
        .map(|bytes| parse_accumulated_bootstrap_frame(bytes))
        .collect::<Result<_, _>>()?;
    let terminal_index = frames
        .iter()
        .position(|frame| frame.frame_kind == "BootstrapEpochManifest")
        .ok_or_else(|| {
            bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::TerminalManifestMissing,
                "bootstrap epoch ended without a terminal manifest",
            )
        })?;
    let manifest_frame = &frames[terminal_index];
    let prior_frames = &frames[..terminal_index];
    let by_class = |class| {
        prior_frames
            .iter()
            .filter(|frame| bootstrap_epoch_frame_class(&frame.frame_kind) == Some(class))
            .collect::<Vec<_>>()
    };
    let manifest_members = by_class(BootstrapEpochFrameClass::ManifestMember);
    let pre_marker_bundles = by_class(BootstrapEpochFrameClass::PreMarkerBundle);
    let roster = by_class(BootstrapEpochFrameClass::Roster);
    let status = by_class(BootstrapEpochFrameClass::Status);
    let ead = by_class(BootstrapEpochFrameClass::Ead);
    let post_append_carriers = by_class(BootstrapEpochFrameClass::PostAppendCarrier);
    let volume_heads = by_class(BootstrapEpochFrameClass::VolumeHead);
    let runtime_observations = by_class(BootstrapEpochFrameClass::RuntimeObservation);
    let hello = by_class(BootstrapEpochFrameClass::Hello);
    let branch = by_class(BootstrapEpochFrameClass::Branch);

    check_count_range(
        manifest_members.len(),
        15,
        15,
        BootstrapEpochRejectionCode::ManifestMemberCountBelowMinimum,
        BootstrapEpochRejectionCode::ManifestMemberCountAboveMaximum,
        "manifest member",
    )?;
    check_count_range(
        roster.len(),
        1,
        4,
        BootstrapEpochRejectionCode::RosterCountBelowMinimum,
        BootstrapEpochRejectionCode::RosterCountAboveMaximum,
        "roster record",
    )?;
    check_count_range(
        status.len(),
        6,
        12,
        BootstrapEpochRejectionCode::StatusCountBelowMinimum,
        BootstrapEpochRejectionCode::StatusCountAboveMaximum,
        "status record",
    )?;
    check_count_range(
        ead.len(),
        12,
        12,
        BootstrapEpochRejectionCode::EadCountBelowMinimum,
        BootstrapEpochRejectionCode::EadCountAboveMaximum,
        "EAD frame",
    )?;
    check_count_range(
        post_append_carriers.len(),
        3,
        3,
        BootstrapEpochRejectionCode::FixedFrameCountMismatch,
        BootstrapEpochRejectionCode::FixedFrameCountMismatch,
        "post-append admission carrier",
    )?;
    check_count_range(
        volume_heads.len(),
        1,
        16,
        BootstrapEpochRejectionCode::VolumeHeadCountBelowMinimum,
        BootstrapEpochRejectionCode::VolumeHeadCountAboveMaximum,
        "volume head",
    )?;
    check_count_range(
        runtime_observations.len(),
        2,
        2,
        BootstrapEpochRejectionCode::RuntimeObservationCountBelowMinimum,
        BootstrapEpochRejectionCode::RuntimeObservationCountAboveMaximum,
        "runtime observation",
    )?;
    if pre_marker_bundles.len() != 1 || hello.len() != 1 || branch.len() != 1 {
        return Err(bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::FixedFrameCountMismatch,
            "pre-marker bundle, hello, and branch counts must each equal one",
        ));
    }

    let mut prior_rank = None;
    for frame in prior_frames {
        let class = bootstrap_epoch_frame_class(&frame.frame_kind).ok_or_else(|| {
            bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::FrameOrderMismatch,
                format!("{} is not an epoch frame", frame.frame_kind),
            )
        })?;
        if prior_rank.is_some_and(|rank| class.rank() < rank) {
            return Err(bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::FrameOrderMismatch,
                format!("{} arrived after a later epoch phase", frame.frame_kind),
            ));
        }
        prior_rank = Some(class.rank());
    }
    if ead
        .iter()
        .map(|frame| frame.frame_kind.as_str())
        .ne(EAD_FRAME_ORDER)
    {
        return Err(bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::EadOrderMismatch,
            "EAD frames do not follow T0,T1,T2,T3,T4,T5,T6,T7,T8,T9,T11,T12",
        ));
    }
    for required_predecessor in [
        "ExecutorEpochAdmission",
        "EadDurableDecision",
        "CampaignAdmitted",
    ] {
        let predecessor_index = prior_frames
            .iter()
            .position(|frame| frame.frame_kind == required_predecessor)
            .expect("the exact EAD vector contains every admission recipe");
        if prior_frames
            .get(predecessor_index + 1)
            .map(|frame| frame.frame_kind.as_str())
            != Some("PostAppendAcceptanceCarrier")
        {
            return Err(bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::FrameOrderMismatch,
                format!(
                    "{required_predecessor} was not immediately followed by its post-append carrier"
                ),
            ));
        }
    }

    let manifest = &manifest_frame.payload;
    let expected_counts = [
        ("rosterRecordCount", roster.len()),
        ("statusRecordCount", status.len()),
        ("eadFrameCount", ead.len()),
        ("volumeHeadCount", volume_heads.len()),
    ];
    if expected_counts.iter().any(|(name, expected)| {
        manifest.get(*name).and_then(Value::as_u64) != u64::try_from(*expected).ok()
    }) {
        return Err(bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::ManifestCountFieldMismatch,
            "terminal manifest count does not equal the accumulated vector length",
        ));
    }
    // The parity schema currently fixes `transmittedMemberCount` to 15. Recheck it here so a
    // future schema change cannot break the relationship between 15 transmitted members and the
    // 16 projections, which include the local marker.
    if manifest_u64(manifest, "transmittedMemberCount")? != 15 {
        return Err(bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::TransmittedMemberCountMismatch,
            "transmittedMemberCount must equal 15 because the local marker is not transmitted",
        ));
    }
    let epoch_frame_count = u64::try_from(frames.len()).map_err(|_| {
        bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::EpochFrameCountMismatch,
            "epoch frame count exceeds u64",
        )
    })?;
    if manifest_u64(manifest, "epochFrameCount")? != epoch_frame_count {
        return Err(bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::EpochFrameCountMismatch,
            "epochFrameCount does not include every epoch frame through the manifest",
        ));
    }
    if manifest_u64(manifest, "connectionInboundFrameCount")?
        != epoch_frame_count.checked_add(2).ok_or_else(|| {
            bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::ConnectionInboundFrameCountMismatch,
                "epochFrameCount cannot include the handshake recipe and its carrier",
            )
        })?
    {
        return Err(bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::ConnectionInboundFrameCountMismatch,
            "connectionInboundFrameCount must equal epochFrameCount plus the handshake recipe and its post-append carrier",
        ));
    }

    let local_marker_projection = manifest.get("localMarkerProjection").ok_or_else(|| {
        bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::ParserRejected,
            "terminal manifest omits localMarkerProjection",
        )
    })?;
    let manifest_member_vector =
        accumulated_manifest_vector_digest(local_marker_projection, &manifest_members)?;
    if manifest_digest(manifest, "manifestMemberVectorSha256")? != manifest_member_vector {
        return Err(bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::ManifestMemberVectorMismatch,
            "manifestMemberVectorSha256 does not match accumulated projections",
        ));
    }
    let vector_checks = [
        (
            "rosterVectorSha256",
            ROSTER_VECTOR_DOMAIN,
            &roster,
            BootstrapEpochRejectionCode::RosterVectorMismatch,
        ),
        (
            "statusVectorSha256",
            STATUS_VECTOR_DOMAIN,
            &status,
            BootstrapEpochRejectionCode::StatusVectorMismatch,
        ),
        (
            "eadVectorSha256",
            EAD_VECTOR_DOMAIN,
            &ead,
            BootstrapEpochRejectionCode::EadVectorMismatch,
        ),
        (
            "volumeHeadVectorSha256",
            VOLUME_HEAD_VECTOR_DOMAIN,
            &volume_heads,
            BootstrapEpochRejectionCode::VolumeHeadVectorMismatch,
        ),
    ];
    for (field_name, domain, vector, rejection_code) in vector_checks {
        let accumulated = accumulated_vector_digest(domain, vector, false)?;
        if manifest_digest(manifest, field_name)? != accumulated {
            return Err(bootstrap_epoch_rejection(
                rejection_code,
                format!("{field_name} does not match accumulated frames"),
            ));
        }
    }
    let all_prior: Vec<_> = prior_frames.iter().collect();
    let bootstrap_vector =
        accumulated_vector_digest(BOOTSTRAP_FRAME_VECTOR_DOMAIN, &all_prior, true)?;
    if manifest_digest(manifest, "bootstrapFrameVectorSha256")? != bootstrap_vector {
        return Err(bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::BootstrapFrameVectorMismatch,
            "bootstrapFrameVectorSha256 does not match all prior epoch frames",
        ));
    }

    let final_manifest_frame = manifest_frame.frame_bytes.clone();
    let final_manifest_payload = manifest_frame.payload_bytes.clone();
    let final_manifest_sha256 = Sha256(Sha256Hasher::digest(&final_manifest_frame).into());
    Ok(AccumulatedBootstrapEpochFrames {
        prior_frames: frames.into_iter().take(terminal_index).collect(),
        final_manifest_frame,
        final_manifest_payload,
        final_manifest_sha256,
    })
}

#[cfg(test)]
pub(super) fn bootstrap_epoch_accumulator_verdict(
    frames: &[Vec<u8>],
) -> BootstrapEpochAccumulatorVerdict {
    match accumulate_bootstrap_epoch_frames(frames) {
        Ok(_) => BootstrapEpochAccumulatorVerdict::Accepted,
        Err(error) => BootstrapEpochAccumulatorVerdict::Rejected(error.code),
    }
}
