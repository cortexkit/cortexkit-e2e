use super::*;

pub(super) fn manifest_member_rejection(
    code: ManifestMemberRejectionCode,
    member_kind: Option<ManifestMemberKind>,
    detail: impl Into<String>,
) -> ManifestMemberRejection {
    ManifestMemberRejection {
        code,
        member_kind,
        detail: detail.into(),
    }
}

pub(super) fn strict_manifest_member_json(
    bytes: &[u8],
    kind: ManifestMemberKind,
) -> Result<Value, ManifestMemberRejection> {
    match canonicalize_bootstrap_v2_for_parity(
        bytes,
        BootstrapV2SourceFormatForParity::ExactSourceJson,
    ) {
        BootstrapV2CanonicalizationResultForParity::Canonicalized { .. } => {
            serde_json::from_slice(bytes).map_err(|error| {
                manifest_member_rejection(
                    ManifestMemberRejectionCode::InvalidJson,
                    Some(kind),
                    format!("{} JSON cannot be parsed: {error}", kind.projection_label()),
                )
            })
        }
        BootstrapV2CanonicalizationResultForParity::Rejected { error, .. } => {
            let code = match error.code {
                BootstrapV2ParityErrorCode::DuplicateJsonKey => {
                    ManifestMemberRejectionCode::DuplicateJsonKey
                }
                BootstrapV2ParityErrorCode::JsonForbiddenLoneSurrogate => {
                    ManifestMemberRejectionCode::LoneSurrogate
                }
                _ => ManifestMemberRejectionCode::InvalidJson,
            };
            Err(manifest_member_rejection(
                code,
                Some(kind),
                format!(
                    "{} strict JSON parser rejected with {:?}",
                    kind.projection_label(),
                    error.code
                ),
            ))
        }
    }
}

pub(super) fn assert_manifest_member_schema(
    value: &Value,
    spec: ManifestMemberSpec,
) -> Result<(), ManifestMemberRejection> {
    let schema: Value = serde_json::from_str(spec.schema).map_err(|error| {
        manifest_member_rejection(
            ManifestMemberRejectionCode::SchemaValidationFailure,
            Some(spec.kind),
            format!(
                "{} schema cannot be parsed: {error}",
                spec.kind.projection_label()
            ),
        )
    })?;
    let validator = jsonschema::draft7::new(&schema).map_err(|error| {
        manifest_member_rejection(
            ManifestMemberRejectionCode::SchemaValidationFailure,
            Some(spec.kind),
            format!(
                "{} schema cannot compile: {error}",
                spec.kind.projection_label()
            ),
        )
    })?;
    let errors = validator
        .iter_errors(value)
        .map(|error| format!("{} {error}", error.instance_path()))
        .collect::<Vec<_>>();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(manifest_member_rejection(
            ManifestMemberRejectionCode::SchemaValidationFailure,
            Some(spec.kind),
            format!(
                "{} violates its closed schema: {}",
                spec.kind.projection_label(),
                errors.join("; ")
            ),
        ))
    }
}

pub(super) fn checkout_origin_matches_pin(pin: &Value, row: &Value, aliases: &Value) -> bool {
    let Some(repository) = pin.get("repository").and_then(Value::as_str) else {
        return false;
    };
    if row.get("sourceRepository") != pin.get("repository")
        || row.get("observedGitSha") != pin.get("headSha")
    {
        return false;
    }
    let Some(origin) = row.get("originUrl").and_then(Value::as_str) else {
        return false;
    };
    // Only the origin may use an alias; the source repository and HEAD must still match the pin.
    origin == repository
        || origin == format!("{repository}.git")
        || aliases
            .get(repository)
            .and_then(Value::as_str)
            .is_some_and(|alias| origin == alias || origin == format!("{alias}.git"))
}

pub(super) fn assert_checkout_record_reviewed_vector(
    value: &Value,
) -> Result<(), ManifestMemberRejection> {
    const REVIEWED_SOURCE_PINS: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../chaos/reviewed-source-pins.json"
    ));
    let reviewed: Value = serde_json::from_str(REVIEWED_SOURCE_PINS).map_err(|error| {
        manifest_member_rejection(
            ManifestMemberRejectionCode::SemanticValidationFailure,
            Some(ManifestMemberKind::CheckoutRecordSet),
            format!("reviewed source pins cannot be parsed: {error}"),
        )
    })?;
    let aliases: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../chaos/source-fetch-aliases.json"
    )))
    .map_err(|error| {
        manifest_member_rejection(
            ManifestMemberRejectionCode::SemanticValidationFailure,
            Some(ManifestMemberKind::CheckoutRecordSet),
            format!("source fetch aliases cannot be parsed: {error}"),
        )
    })?;
    let rows = value
        .get("checkouts")
        .and_then(Value::as_array)
        .expect("closed checkout schema has checkouts");
    let pins = reviewed
        .get("repositories")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            manifest_member_rejection(
                ManifestMemberRejectionCode::SemanticValidationFailure,
                Some(ManifestMemberKind::CheckoutRecordSet),
                "reviewed source pins omit repositories",
            )
        })?;
    let matches = rows.len() == pins.len()
        && rows.iter().zip(pins).all(|(row, pin)| {
            let head = pin.get("headSha");
            let tag = pin.get("tag");
            checkout_origin_matches_pin(pin, row, &aliases)
                && row.get("expectedGitSha") == head
                && row.get("observedGitSha") == head
                && match tag {
                    Some(tag) => {
                        row.get("declaredTag") == Some(tag)
                            && row.get("observedTagCommitSha") == head
                    }
                    None => {
                        row.get("declaredTag").is_none()
                            && row.get("observedTagCommitSha").is_none()
                    }
                }
        });
    if !matches {
        return Err(manifest_member_rejection(
            ManifestMemberRejectionCode::SemanticValidationFailure,
            Some(ManifestMemberKind::CheckoutRecordSet),
            "checkout rows do not exactly reproduce reviewed-source-pins order, coverage, heads, and tags",
        ));
    }
    Ok(())
}

pub(super) fn verify_one_json_manifest_member_with_projection(
    frame: &AccumulatedBootstrapFrame,
    spec: ManifestMemberSpec,
    projection: ManifestMemberAuthorityProjection,
) -> Result<VerifiedManifestMember, ManifestMemberRejection> {
    if frame.frame_kind != "CampaignManifestMember"
        || frame.registration_id != spec.registration_id
        || frame.schema_id != spec.schema_id
        || frame.encoding != spec.encoding
    {
        return Err(manifest_member_rejection(
            ManifestMemberRejectionCode::FrameBindingMismatch,
            Some(spec.kind),
            format!(
                "{} frame does not have its fixed registration, schema, and encoding",
                spec.kind.projection_label()
            ),
        ));
    }
    if frame.payload_bytes.len() > spec.inclusive_cap {
        return Err(manifest_member_rejection(
            ManifestMemberRejectionCode::CapExceeded,
            Some(spec.kind),
            format!(
                "{} payload has {} bytes; its inclusive cap is {}",
                spec.kind.projection_label(),
                frame.payload_bytes.len(),
                spec.inclusive_cap
            ),
        ));
    }
    let expected_digest = digest(&frame.payload_bytes);
    if frame.payload_sha256 != expected_digest {
        return Err(manifest_member_rejection(
            ManifestMemberRejectionCode::PayloadDigestMismatch,
            Some(spec.kind),
            format!(
                "{} payloadSha256 does not hash its exact member bytes",
                spec.kind.projection_label()
            ),
        ));
    }
    let value = strict_manifest_member_json(&frame.payload_bytes, spec.kind)?;
    if frame.payload != value {
        return Err(manifest_member_rejection(
            ManifestMemberRejectionCode::FrameBindingMismatch,
            Some(spec.kind),
            format!(
                "{} accumulated value differs from its exact member bytes",
                spec.kind.projection_label()
            ),
        ));
    }
    assert_manifest_member_schema(&value, spec)?;
    if spec.canonical_json
        && match canonicalize_v3_bytes(&frame.payload_bytes) {
            Ok(canonical) => canonical != frame.payload_bytes,
            Err(_) => true,
        }
    {
        return Err(manifest_member_rejection(
            ManifestMemberRejectionCode::CanonicalJsonMismatch,
            Some(spec.kind),
            format!(
                "{} bytes are not exact RFC 8785 canonical JSON",
                spec.kind.projection_label()
            ),
        ));
    }
    if spec.kind == ManifestMemberKind::CheckoutRecordSet {
        assert_checkout_record_reviewed_vector(&value)?;
    }
    Ok(VerifiedManifestMember {
        kind: spec.kind,
        exact_bytes: CanonicalBytesV2 {
            bytes: frame.payload_bytes.clone(),
            verified_projection: projection,
            binding: PhantomData,
        },
        sha256: Sha256(Sha256Hasher::digest(&frame.payload_bytes).into()),
    })
}

#[cfg(test)]
pub(super) fn verify_one_json_manifest_member(
    frame: &AccumulatedBootstrapFrame,
    spec: ManifestMemberSpec,
) -> Result<VerifiedManifestMember, ManifestMemberRejection> {
    verify_one_json_manifest_member_with_projection(
        frame,
        spec,
        ManifestMemberAuthorityProjection::VerifiedWithoutScope,
    )
}

pub(super) fn manifest_member_spec(kind: ManifestMemberKind) -> Option<ManifestMemberSpec> {
    VERIFIED_JSON_MANIFEST_MEMBER_SPECS
        .iter()
        .copied()
        .find(|spec| spec.kind == kind)
}

pub(super) fn verify_json_manifest_members(
    frames: &[AccumulatedBootstrapFrame],
    local_marker: VerifiedLocalActiveCampaignMarker,
    authority_scope: VerifiedManifestAuthorityScope,
) -> Result<VerifiedJsonManifestMembers, ManifestMemberRejection> {
    let mut seen = BTreeSet::new();
    let mut verified = BTreeMap::new();
    let mut deferred = BTreeMap::new();
    let mut authority_scope = Some(authority_scope.0);

    for frame in frames {
        // For parsed network input, catalog dispatch rejects registrations outside the closed
        // manifest-member catalog and frames that try to transmit the local marker. Keeping both
        // checks here prevents a future parser expansion or internal caller from widening that
        // vocabulary.
        let kind =
            ManifestMemberKind::from_registration(&frame.registration_id).ok_or_else(|| {
                manifest_member_rejection(
                    ManifestMemberRejectionCode::MemberKindNotClosed,
                    None,
                    format!(
                        "{} is not in the closed manifest-member discriminator",
                        frame.registration_id
                    ),
                )
            })?;
        if kind == ManifestMemberKind::ActiveCampaignMarker
            || frame.schema_id == "chaos.active-campaign-marker/v1"
        {
            return Err(manifest_member_rejection(
                ManifestMemberRejectionCode::LocalOnlyFramePresent,
                Some(ManifestMemberKind::ActiveCampaignMarker),
                "ActiveCampaignMarker is fixed local bytes and must not have a frame",
            ));
        }
        if !seen.insert(kind) {
            return Err(manifest_member_rejection(
                ManifestMemberRejectionCode::DuplicateMemberKind,
                Some(kind),
                format!("{} occurs more than once", kind.projection_label()),
            ));
        }

        if let Some(spec) = manifest_member_spec(kind) {
            let projection = if kind == ManifestMemberKind::NetworkCompilerInput {
                ManifestMemberAuthorityProjection::VerifiedWithScope(
                    authority_scope
                        .take()
                        .expect("the closed member set has one network compiler input"),
                )
            } else {
                ManifestMemberAuthorityProjection::VerifiedWithoutScope
            };
            verified.insert(
                kind,
                verify_one_json_manifest_member_with_projection(frame, spec, projection)?,
            );
            continue;
        }

        let deferral = MANIFEST_MEMBER_DEFERRALS
            .iter()
            .copied()
            .find(|entry| entry.kind == kind)
            .ok_or_else(|| {
                manifest_member_rejection(
                    ManifestMemberRejectionCode::MemberKindNotClosed,
                    Some(kind),
                    format!(
                        "{} has neither verifier nor deferral",
                        kind.projection_label()
                    ),
                )
            })?;
        let expected_digest = digest(&frame.payload_bytes);
        if frame.payload_sha256 != expected_digest {
            return Err(manifest_member_rejection(
                ManifestMemberRejectionCode::PayloadDigestMismatch,
                Some(kind),
                format!(
                    "{} deferred payloadSha256 does not hash its exact member bytes",
                    kind.projection_label()
                ),
            ));
        }
        deferred.insert(
            kind,
            VerifiedManifestMember {
                kind,
                exact_bytes: CanonicalBytesV2 {
                    bytes: frame.payload_bytes.clone(),
                    verified_projection: ManifestMemberAuthorityProjection::SemanticallyDeferred(
                        deferral,
                    ),
                    binding: PhantomData,
                },
                sha256: Sha256(Sha256Hasher::digest(&frame.payload_bytes).into()),
            },
        );
    }

    for spec in VERIFIED_JSON_MANIFEST_MEMBER_SPECS {
        if !verified.contains_key(&spec.kind) {
            return Err(manifest_member_rejection(
                ManifestMemberRejectionCode::RequiredMemberKindAbsent,
                Some(spec.kind),
                format!("{} is required", spec.kind.projection_label()),
            ));
        }
    }
    for deferral in MANIFEST_MEMBER_DEFERRALS {
        if !deferred.contains_key(&deferral.kind) {
            return Err(manifest_member_rejection(
                ManifestMemberRejectionCode::RequiredMemberKindAbsent,
                Some(deferral.kind),
                format!("{} is required", deferral.kind.projection_label()),
            ));
        }
    }

    let mut ordered = Vec::with_capacity(15);
    for frame in frames {
        let kind = ManifestMemberKind::from_registration(&frame.registration_id)
            .expect("closed manifest route was checked");
        ordered.push(
            verified
                .remove(&kind)
                .or_else(|| deferred.remove(&kind))
                .expect("every closed manifest member was classified"),
        );
    }
    let transmitted: [VerifiedManifestMember; 15] = ordered.try_into().map_err(
        |members: Vec<VerifiedManifestMember>| {
            manifest_member_rejection(
                ManifestMemberRejectionCode::RequiredMemberKindAbsent,
                None,
                format!(
                    "verified and deferred manifest partition has {} members instead of fifteen",
                    members.len()
                ),
            )
        },
    )?;
    let local_marker_digest = Sha256(
        hex::decode(&local_marker.active_marker_digest)
            .expect("verified local-marker digest is hexadecimal SHA-256")
            .try_into()
            .expect("SHA-256 is 32 bytes"),
    );
    let manifest_member_digests = std::array::from_fn(|index| {
        if index == 0 {
            Sha256(local_marker_digest.0)
        } else {
            Sha256(transmitted[index - 1].sha256.0)
        }
    });

    Ok(VerifiedJsonManifestMembers {
        local_marker,
        transmitted,
        manifest_member_digests,
    })
}
