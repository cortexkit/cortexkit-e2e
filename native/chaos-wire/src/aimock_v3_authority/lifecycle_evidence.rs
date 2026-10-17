use super::*;

pub(super) fn verify_lifecycle_head_vector(
    payload: &Value,
    journals: &StoreJournals,
) -> Result<(), WireError> {
    for (axis, journal_id) in [
        ("authority", AUTHORITY_JOURNAL_ID),
        ("episodes", EPISODE_JOURNAL_ID),
        ("commands", COMMAND_JOURNAL_ID),
        ("audit", AUDIT_JOURNAL_ID),
    ] {
        let receipt = journals.replay(journal_id)?.latest_receipt();
        let supplied_receipt = field(payload, &format!("{axis}Receipt"))?;
        match receipt {
            Some(receipt) if supplied_receipt == &receipt.to_embedded_value() => {}
            None if supplied_receipt.is_null() => {}
            _ => return Err(failure("lifecycle head vector receipt drift")),
        }
        let supplied_head = field(payload, &format!("{axis}Head"))?;
        verify_journal_head_binding(supplied_head, journal_id, receipt)?;
        let (device, inode) = journals.journal(journal_id)?.descriptor_identity();
        if supplied_head
            .pointer("/fileIdentity/device")
            .and_then(Value::as_str)
            != Some(device)
            || supplied_head
                .pointer("/fileIdentity/inode")
                .and_then(Value::as_str)
                != Some(inode)
        {
            return Err(failure(
                "lifecycle head vector file identity differs from the open journal descriptor",
            ));
        }
    }
    Ok(())
}

pub(super) fn completed_replay_head(
    completed: &CompletedStoreReplay,
    journals: &StoreJournals,
    journal_id: &'static str,
) -> Result<Value, WireError> {
    let receipt = completed.replay(journal_id)?.latest_receipt();
    let (device, inode) = journals.journal(journal_id)?.descriptor_identity();
    Ok(json!({
        "schemaVersion": "chaos.aimock-journal-head-binding/v1",
        "tag": "JournalHeadBinding",
        "journalId": journal_id,
        "fileIdentity": {"device": device, "inode": inode},
        "sequence": receipt.map_or("0", StoreAppendReceipt::sequence),
        "endOffset": receipt.map_or("0", StoreAppendReceipt::end_offset),
        "headDigest": receipt.map_or(ZERO_SHA256, StoreAppendReceipt::head_digest),
    }))
}

pub(super) fn physical_store_replay_inventory_root(
    category: PreRecoveryInventoryCategoryForParity,
    scope: &PreRecoveryInventoryScopeForParity<'_>,
    snapshot: DirectorySnapshot,
    content_scan: &mut PreRecoveryInventoryContentScanBudgetForParity,
) -> Result<BuiltPreRecoveryInventoryRootForParity, WireError> {
    let expected_role = match category {
        PreRecoveryInventoryCategoryForParity::ImmutableBundles => "ImmutableCommandBundleT0",
        PreRecoveryInventoryCategoryForParity::IngressBodies => "ImmutableIngressBody",
        _ => return Err(failure("journal category used for Store content replay")),
    };
    let observations = snapshot
        .entries
        .into_iter()
        .filter(|entry| {
            entry
                .pointer("/fileIdentity/fileRole")
                .and_then(Value::as_str)
                == Some(expected_role)
        })
        .map(|entry| {
            let rel_path = text(&entry, "entryName")?.as_bytes().to_vec();
            let content_identity =
                field(field(&entry, "fileIdentity")?, "contentIdentity")?.clone();
            Ok(OwnedPhysicalInventoryObservation {
                rel_path,
                directory_entry_identity: entry,
                content_identity,
            })
        })
        .collect::<Result<Vec<_>, WireError>>()?;
    let observation_refs = observations
        .iter()
        .map(
            |observation| PreRecoveryPhysicalInventoryObservationForParity {
                rel_path: &observation.rel_path,
                directory_entry_identity: &observation.directory_entry_identity,
                content_identity: &observation.content_identity,
            },
        )
        .collect::<Vec<_>>();
    build_pre_recovery_physical_inventory_root_for_parity(
        category,
        scope,
        &snapshot.identity,
        content_scan,
        &observation_refs,
    )
}

pub(super) fn retained_replay_entries(
    replay: &JournalReplay,
) -> Result<Vec<OwnedRetainedReplayEntry>, WireError> {
    replay
        .frames
        .iter()
        .map(|frame| {
            let sequence = canonical_decimal(frame.receipt.sequence(), "replayed sequence")?;
            let framed = encode_native_store_frame_v3(
                &frame.payload,
                frame.receipt.journal_id(),
                sequence,
                frame.receipt.previous_head_digest(),
            )?;
            if digest(&framed) != frame.receipt.frame_digest() {
                return Err(failure("completed replay frame reconstruction drift"));
            }
            Ok(OwnedRetainedReplayEntry {
                receipt: frame.receipt.to_embedded_value(),
                payload: frame.payload.clone(),
                framed,
                schema: frame.schema,
            })
        })
        .collect()
}

pub(super) fn journal_store_replay_inventory_root(
    category: PreRecoveryInventoryCategoryForParity,
    scope: &PreRecoveryInventoryScopeForParity<'_>,
    replay: &JournalReplay,
) -> Result<BuiltPreRecoveryInventoryRootForParity, WireError> {
    let entries = retained_replay_entries(replay)?;
    let retained = entries
        .iter()
        .map(|entry| RetainedStoreReplayEntryForParity {
            receipt: &entry.receipt,
            payload_bytes: &entry.payload,
            framed_bytes: &entry.framed,
        })
        .collect::<Vec<_>>();
    let positions = entries
        .iter()
        .filter(|entry| match category {
            PreRecoveryInventoryCategoryForParity::HandlerClosures => matches!(
                entry.schema,
                V3Schema::HandlerClosed | V3Schema::ClientDeathAttested
            ),
            PreRecoveryInventoryCategoryForParity::EpisodeBoundaries => {
                entry.schema == V3Schema::EpisodeBoundary
            }
            _ => false,
        })
        .map(|entry| {
            text(&entry.receipt, "sequence")
                .expect("completed Store replay receipts have canonical sequence")
        })
        .collect::<Vec<_>>();
    build_pre_recovery_journal_inventory_root_for_parity(category, scope, &retained, &positions)
}

pub(super) fn store_replay_inventory_roots(
    completed: &CompletedStoreReplay,
    journals: &StoreJournals,
    directories: &FixedDirectoryCapabilities,
    roots: &VerifiedAuthorityAnchors,
) -> Result<StoreReplayInventoryRoots, WireError> {
    let heads = [
        completed_replay_head(completed, journals, EPISODE_JOURNAL_ID)?,
        completed_replay_head(completed, journals, COMMAND_JOURNAL_ID)?,
        completed_replay_head(completed, journals, AUDIT_JOURNAL_ID)?,
    ];
    let volume_generation = roots.volume_generation().to_string();
    let scope = PreRecoveryInventoryScopeForParity {
        volume_generation: &volume_generation,
        volume_enrollment_head_digest: roots.volume_enrollment_head_digest(),
        pre_recovery_heads: &heads,
    };
    let mut observation_scan = PreRecoveryInventoryContentScanBudgetForParity::default();
    let command_bundles =
        observe_directory_snapshot(&directories.command_bundles, Some(&mut observation_scan))?;
    let ingress_bodies =
        observe_directory_snapshot(&directories.ingress_bodies, Some(&mut observation_scan))?;
    let mut content_scan = PreRecoveryInventoryContentScanBudgetForParity::default();
    let inventory_roots = StoreReplayInventoryRoots {
        immutable_bundles: physical_store_replay_inventory_root(
            PreRecoveryInventoryCategoryForParity::ImmutableBundles,
            &scope,
            command_bundles,
            &mut content_scan,
        )?,
        ingress_bodies: physical_store_replay_inventory_root(
            PreRecoveryInventoryCategoryForParity::IngressBodies,
            &scope,
            ingress_bodies,
            &mut content_scan,
        )?,
        handler_closures: journal_store_replay_inventory_root(
            PreRecoveryInventoryCategoryForParity::HandlerClosures,
            &scope,
            completed.replay(AUDIT_JOURNAL_ID)?,
        )?,
        episode_boundaries: journal_store_replay_inventory_root(
            PreRecoveryInventoryCategoryForParity::EpisodeBoundaries,
            &scope,
            completed.replay(EPISODE_JOURNAL_ID)?,
        )?,
    };
    enforce_pre_recovery_embedded_inventory_cap_for_parity(
        PreRecoveryEmbeddedInventoryCategorySizes {
            immutable_bundles: canonical(&inventory_roots.immutable_bundles.preimage).len(),
            ingress_bodies: canonical(&inventory_roots.ingress_bodies.preimage).len(),
            handler_closures: canonical(&inventory_roots.handler_closures.preimage).len(),
            episode_boundaries: canonical(&inventory_roots.episode_boundaries.preimage).len(),
        },
    )
    .map_err(|source| failure(format!("PreRecoveryEmbeddedInventoryCapExceeded: {source}")))?;
    Ok(inventory_roots)
}

pub(super) fn completed_lifecycle_head_vector(
    completed: &CompletedStoreReplay,
    journals: &StoreJournals,
    inventory_roots: &StoreReplayInventoryRoots,
) -> Result<Value, WireError> {
    let mut vector = Map::new();
    for (axis, journal_id) in [
        ("authority", AUTHORITY_JOURNAL_ID),
        ("episodes", EPISODE_JOURNAL_ID),
        ("commands", COMMAND_JOURNAL_ID),
        ("audit", AUDIT_JOURNAL_ID),
    ] {
        vector.insert(
            format!("{axis}Receipt"),
            completed
                .replay(journal_id)?
                .latest_receipt()
                .map(StoreAppendReceipt::to_embedded_value)
                .unwrap_or(Value::Null),
        );
        vector.insert(
            format!("{axis}Head"),
            completed_replay_head(completed, journals, journal_id)?,
        );
    }
    vector.insert(
        "immutableBundleRoot".to_owned(),
        Value::String(inventory_roots.immutable_bundles.root_digest.clone()),
    );
    vector.insert(
        "ingressBodyRoot".to_owned(),
        Value::String(inventory_roots.ingress_bodies.root_digest.clone()),
    );
    vector.insert(
        "handlerClosureRoot".to_owned(),
        Value::String(inventory_roots.handler_closures.root_digest.clone()),
    );
    vector.insert(
        "episodeBoundaryRoot".to_owned(),
        Value::String(inventory_roots.episode_boundaries.root_digest.clone()),
    );
    Ok(Value::Object(vector))
}

pub(super) fn authority_encoded_payload(frame: &ObservedFrame) -> Result<Vec<u8>, WireError> {
    if frame.schema != V3Schema::AuthorityRecord {
        return Err(failure(
            "authority prerequisite receipt is not an authority record",
        ));
    }
    decode(&frame.value, "payloadBytesBase64", MAX_LIFECYCLE_BYTES)
}

pub(super) fn verified_bound_artifact_bytes(
    artifact: &Value,
    expected_kind: &str,
    expected_schema: V3Schema,
) -> Result<Vec<u8>, WireError> {
    let bytes = canonical_bytes(field(artifact, "exactBytes")?)?;
    if text(artifact, "artifactKind")? != expected_kind
        || text(artifact, "artifactSchemaVersion")? != expected_schema.version()
        || text(artifact, "artifactSha256")? != digest(&bytes)
    {
        return Err(failure("bound authority artifact kind/schema/digest drift"));
    }
    Ok(bytes)
}

pub(super) fn verify_prerequisite_evidence(
    prerequisite: &Value,
    selected_receipt: &Value,
    journals: &StoreJournals,
    lifecycle: &ReplayedLifecycle,
    roots: &VerifiedAuthorityAnchors,
) -> Result<(), WireError> {
    if canonical_decimal(
        text(prerequisite, "volumeGeneration")?,
        "prerequisite volumeGeneration",
    )? != roots.volume_generation()
        || text(prerequisite, "volumeEnrollmentHeadDigest")?
            != roots.volume_enrollment_head_digest()
    {
        return Err(failure("authority prerequisite volume cut drift"));
    }
    let frame = frame_for_receipt(journals, selected_receipt)
        .ok_or_else(|| failure("authority prerequisite receipt is absent from replay"))?;
    let encoded = authority_encoded_payload(frame)?;
    let (receipt_value, exact_bytes, expected_kind) = match text(prerequisite, "tag")? {
        "SignedVolumeHeadAcknowledgement" => (
            field(prerequisite, "authorityReceipt")?,
            canonical_bytes(field(prerequisite, "signedVolumeHeadBytes")?)?,
            "VolumeEnrollmentHeadAcknowledged",
        ),
        "NoPriorEnrollmentProof" => (
            field(prerequisite, "authorityReceipt")?,
            canonical_bytes(field(prerequisite, "exactProofBytes")?)?,
            "NoPriorEnrollment",
        ),
        "ReceiverSuperseded" => (
            field(prerequisite, "authorityReceipt")?,
            canonical_bytes(field(prerequisite, "supersessionBytes")?)?,
            "ReceiverSuperseded",
        ),
        "OldActivationRevocation" => {
            let artifact = field(prerequisite, "revocation")?;
            (
                field(artifact, "storeReceipt")?,
                verified_bound_artifact_bytes(
                    artifact,
                    "ActivationRevocation",
                    V3Schema::Revocation,
                )?,
                "Revocation",
            )
        }
        "OldSidecarDeath" | "OldBunDeath" | "ReceiverLockRelease" => {
            let component = field(prerequisite, "component")?;
            (
                field(component, "supersessionReceipt")?,
                canonical_bytes(field(component, "supersessionBytes")?)?,
                "ReceiverSuperseded",
            )
        }
        "NewReceiverEnrollment" => {
            let artifact = field(prerequisite, "enrollment")?;
            (
                field(artifact, "storeReceipt")?,
                verified_bound_artifact_bytes(
                    artifact,
                    "ReceiverEnrollment",
                    V3Schema::ReceiverEnrollment,
                )?,
                "ReceiverEnrollment",
            )
        }
        "NewProcessActivation" => {
            let artifact = field(prerequisite, "activation")?;
            (
                field(artifact, "storeReceipt")?,
                verified_bound_artifact_bytes(
                    artifact,
                    "ProcessActivation",
                    V3Schema::ProcessActivation,
                )?,
                "ProcessActivation",
            )
        }
        "CurrentFreshnessHead" => {
            let artifact = field(prerequisite, "freshness")?;
            (
                field(artifact, "storeReceipt")?,
                verified_bound_artifact_bytes(artifact, "FreshnessHead", V3Schema::FreshnessHead)?,
                "FreshnessHead",
            )
        }
        "CurrentAdmissionHead" => {
            let acknowledgement = field(prerequisite, "authorityAcknowledgementReceipt")?;
            let acknowledgement_kind = text(prerequisite, "acknowledgementRecordKind")?;
            let current_receipt = match acknowledgement_kind {
                "ProcessActivation" => lifecycle.activation.as_ref().map(|value| &value.1),
                "FreshnessHead" => lifecycle.freshness.as_ref().map(|value| &value.1),
                _ => None,
            };
            if acknowledgement != selected_receipt
                || text(&frame.value, "recordKind")? != acknowledgement_kind
                || !current_receipt
                    .is_some_and(|receipt| selected_receipt == &receipt.to_embedded_value())
            {
                return Err(failure("current admission acknowledgement receipt drift"));
            }
            let envelope = parse_v3_artifact_for_parity(&encoded, V3Schema::SingleSignerEnvelope)?;
            let inner = decode(&envelope, "payloadBase64", MAX_LIFECYCLE_BYTES)?;
            let schema = V3Schema::from_version(text(&envelope, "innerPayloadSchemaVersion")?)
                .ok_or_else(|| failure("admission acknowledgement schema is unknown"))?;
            let inner = parse_v3_artifact_for_parity(&inner, schema)?;
            if field(&inner, "eadAdmission")? != field(prerequisite, "admission")? {
                return Err(failure(
                    "current admission binding differs from authority replay",
                ));
            }
            return Ok(());
        }
        "CurrentVolumeEnrollment" => (
            field(prerequisite, "authorityAcknowledgementReceipt")?,
            canonical_bytes(field(prerequisite, "signedVolumeHeadBytes")?)?,
            "VolumeEnrollmentHeadAcknowledged",
        ),
        _ => return Err(failure("unknown authority prerequisite evidence tag")),
    };
    let repeated_digest_field = match text(prerequisite, "tag")? {
        "SignedVolumeHeadAcknowledgement" | "CurrentVolumeEnrollment" => {
            Some("signedVolumeHeadSha256")
        }
        "NoPriorEnrollmentProof" => Some("proofSha256"),
        "ReceiverSuperseded" => Some("supersessionSha256"),
        _ => None,
    };
    if repeated_digest_field.is_some_and(|name| {
        prerequisite.get(name).and_then(Value::as_str) != Some(digest(&exact_bytes).as_str())
    }) {
        return Err(failure("authority prerequisite repeated digest drift"));
    }
    if receipt_value != selected_receipt
        || encoded != exact_bytes
        || text(&frame.value, "recordKind")? != expected_kind
    {
        return Err(failure(
            "authority prerequisite exact bytes/receipt/record kind drift",
        ));
    }
    match text(prerequisite, "tag")? {
        "NewReceiverEnrollment"
            if !lifecycle
                .enrollment
                .as_ref()
                .is_some_and(|value| selected_receipt == &value.1.to_embedded_value()) =>
        {
            return Err(failure("prerequisite enrollment is not current"));
        }
        "NewProcessActivation"
            if !lifecycle
                .activation
                .as_ref()
                .is_some_and(|value| selected_receipt == &value.1.to_embedded_value()) =>
        {
            return Err(failure("prerequisite activation is not current"));
        }
        "CurrentFreshnessHead"
            if !lifecycle
                .freshness
                .as_ref()
                .is_some_and(|value| selected_receipt == &value.1.to_embedded_value()) =>
        {
            return Err(failure("prerequisite freshness is not current"));
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn verify_seal_prerequisites(
    value: &Value,
    recovery: &RecoveryExecution,
    current_start: Option<AuthorityRecordKind>,
    journals: &StoreJournals,
    lifecycle: &ReplayedLifecycle,
    roots: &VerifiedAuthorityAnchors,
) -> Result<(), WireError> {
    let entries = value
        .as_array()
        .ok_or_else(|| failure("seal authorityPrerequisiteVector must be an array"))?;
    let expected_tags: &[&str] = match current_start {
        Some(AuthorityRecordKind::NoPriorEnrollment) => &[
            "SignedVolumeHeadAcknowledgement",
            "NoPriorEnrollmentProof",
            "NewReceiverEnrollment",
            "NewProcessActivation",
            "CurrentFreshnessHead",
            "CurrentAdmissionHead",
            "CurrentVolumeEnrollment",
        ],
        Some(AuthorityRecordKind::ReceiverSuperseded) => &[
            "SignedVolumeHeadAcknowledgement",
            "ReceiverSuperseded",
            "OldActivationRevocation",
            "OldSidecarDeath",
            "OldBunDeath",
            "ReceiverLockRelease",
            "NewReceiverEnrollment",
            "NewProcessActivation",
            "CurrentFreshnessHead",
            "CurrentAdmissionHead",
            "CurrentVolumeEnrollment",
        ],
        _ => {
            return Err(failure(
                "recovery seal has no current genesis/supersession start",
            ));
        }
    };
    if entries.len() != expected_tags.len() {
        return Err(failure("seal authority prerequisite cardinality drift"));
    }
    let planned = recovery
        .plan
        .repairs
        .iter()
        .filter(|repair| repair.kind == "ReconcileAuthorityPrerequisite")
        .map(|repair| field(field(&repair.element, "targetIdentity")?, "prerequisite").cloned())
        .collect::<Result<Vec<_>, WireError>>()?;
    if planned.len() != entries.len() {
        return Err(failure(
            "seal prerequisites differ from the complete recovery plan",
        ));
    }
    for ((entry, expected_tag), planned) in entries.iter().zip(expected_tags).zip(planned) {
        if text(field(entry, "prerequisite")?, "tag")? != *expected_tag
            || field(entry, "prerequisite")? != &planned
            || text(entry, "disposition")? != "VerifiedExistingExact"
        {
            return Err(failure("seal authority prerequisite order/value drift"));
        }
        let authority_receipt = field(entry, "authorityReceipt")?;
        let evidence_receipt = field(entry, "evidenceReceipt")?;
        if authority_receipt.is_null() == evidence_receipt.is_null() {
            return Err(failure("seal prerequisite receipt xor drift"));
        }
        let selected = if authority_receipt.is_null() {
            evidence_receipt
        } else {
            authority_receipt
        };
        verify_prerequisite_evidence(
            field(entry, "prerequisite")?,
            selected,
            journals,
            lifecycle,
            roots,
        )?;
    }
    Ok(())
}

pub(super) fn verify_seal_summaries(
    seal: &Value,
    recovery: &RecoveryExecution,
    journals: &StoreJournals,
) -> Result<(), WireError> {
    let handler_items = &recovery
        .inventories
        .get("HandlerClosures")
        .ok_or_else(|| failure("handler inventory is absent"))?
        .1["items"];
    let boundary_items = &recovery
        .inventories
        .get("EpisodeBoundaries")
        .ok_or_else(|| failure("boundary inventory is absent"))?
        .1["items"];
    let handlers = field(seal, "handlerSummary")?
        .as_array()
        .ok_or_else(|| failure("handlerSummary must be an array"))?;
    let boundaries = field(seal, "episodeBoundarySummary")?
        .as_array()
        .ok_or_else(|| failure("episodeBoundarySummary must be an array"))?;
    let handler_items = handler_items
        .as_array()
        .ok_or_else(|| failure("handler inventory items must be an array"))?;
    let boundary_items = boundary_items
        .as_array()
        .ok_or_else(|| failure("boundary inventory items must be an array"))?;
    if handlers.len() != handler_items.len() || boundaries.len() != boundary_items.len() {
        return Err(failure("seal summary/inventory cardinality drift"));
    }
    for (summary, item) in handlers.iter().zip(handler_items) {
        for name in [
            "actionId",
            "episode",
            "attempt",
            "handlerId",
            "handlerIncarnationId",
            "sourceKind",
            "proofSha256",
            "terminalReceipt",
        ] {
            if field(summary, name)? != field(item, name)? {
                return Err(failure("handler summary differs from inventory"));
            }
        }
        if field(summary, "closureOrDeathReceipt")? != field(item, "auditReceipt")? {
            return Err(failure("handler summary closure receipt drift"));
        }
    }
    for (summary, item) in boundaries.iter().zip(boundary_items) {
        for (summary_name, item_name) in [
            ("actionId", "actionId"),
            ("episode", "episode"),
            ("terminalReceipt", "terminalReceipt"),
            ("coveredClosureReceipts", "closureReceiptVector"),
            ("coveredClosureVectorDigest", "closureReceiptVectorDigest"),
            ("coveredClosureCount", "closureReceiptCount"),
            ("boundaryReceipt", "boundaryReceipt"),
            ("retainedSummarySha256", "retainedSummarySha256"),
        ] {
            if field(summary, summary_name)? != field(item, item_name)? {
                return Err(failure("episode boundary summary differs from inventory"));
            }
        }
    }
    let terminals = field(seal, "terminalSummary")?
        .as_array()
        .ok_or_else(|| failure("terminalSummary must be an array"))?;
    if terminals.len() != boundary_items.len() {
        return Err(failure("terminal summary/boundary cardinality drift"));
    }
    for (terminal, boundary) in terminals.iter().zip(boundary_items) {
        let receipt = field(boundary, "terminalReceipt")?;
        let frame = journals
            .replay(EPISODE_JOURNAL_ID)?
            .frames
            .iter()
            .find(|frame| receipt == &frame.receipt.to_embedded_value())
            .ok_or_else(|| failure("terminal summary receipt is absent from episode replay"))?;
        if field(terminal, "actionId")? != field(boundary, "actionId")?
            || field(terminal, "episode")? != field(boundary, "episode")?
            || field(terminal, "terminalReceipt")? != receipt
            || text(terminal, "terminalState")?
                != frame
                    .value
                    .get("state")
                    .or_else(|| frame.value.get("resultingState"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| failure("terminal replay payload lacks state"))?
        {
            return Err(failure("terminal summary differs from episode replay"));
        }
        let cause = frame
            .value
            .get("cause")
            .or_else(|| frame.value.get("terminalCause"))
            .and_then(Value::as_str)
            .ok_or_else(|| failure("terminal replay payload lacks cause"))?;
        if text(terminal, "terminalCause")? != cause {
            return Err(failure("terminal summary cause drift"));
        }
    }
    Ok(())
}

pub(super) fn verify_no_prior_enrollment_durable_effect(
    payload: &Value,
    roots: &VerifiedAuthorityAnchors,
    hardening: &InheritedFdProcessHardeningProof,
    journals: &StoreJournals,
    directories: &FixedDirectoryCapabilities,
) -> Result<(), WireError> {
    let current_volume = parse_v3_artifact_for_parity(
        roots.current_volume_head_payload_bytes(),
        V3Schema::VolumeEnrollmentHead,
    )?;
    if field(&current_volume, "everEnrolled")? != &Value::Bool(false)
        || text(&current_volume, "pvcUid")? != roots.pvc_uid()
        || text(&current_volume, "volumeHandle")? != roots.volume_handle()
        || canonical_decimal(
            text(&current_volume, "volumeGeneration")?,
            "volumeGeneration",
        )? != roots.volume_generation()
        || text(&current_volume, "activeMarkerDigest")? != roots.active_marker_digest()
        || text(&current_volume, "admissionHeadDigest")? != roots.admission_head_digest()
        || text(payload, "volumeEnrollmentHeadSequence")? != text(&current_volume, "sequence")?
        || text(payload, "provisioningRecordDigest")?
            != text(&current_volume, "provisioningRecordDigest")?
    {
        return Err(failure(
            "genesis does not join the exact current false volume head",
        ));
    }

    let signed_volume_envelope = canonical_bytes(field(payload, "signedVolumeHeadEnvelopeBytes")?)?;
    let untrusted_volume_outer: Value = serde_json::from_slice(&signed_volume_envelope)
        .map_err(|source| failure(format!("signed volume envelope JSON rejected: {source}")))?;
    let untrusted_volume_payload = BASE64
        .decode(text(&untrusted_volume_outer, "payloadBase64")?)
        .map_err(|_| failure("signed volume envelope payloadBase64 is invalid"))?;
    if digest(&untrusted_volume_payload) != text(&untrusted_volume_outer, "payloadSha256")? {
        return Err(failure(VOLUME_ENVELOPE_PAYLOAD_DIGEST_MISMATCH));
    }
    verify_single_signer_envelope_against_trusted_keys(
        &signed_volume_envelope,
        V3Schema::VolumeEnrollmentHead,
        "VolumeEnrollmentHead",
        "runner",
        "cortexkit-chaos-volume-enrollment-head/v1",
        roots.trusted_keys(),
    )?;
    let signed_volume_outer =
        parse_v3_artifact_for_parity(&signed_volume_envelope, V3Schema::SingleSignerEnvelope)?;
    if text(&signed_volume_outer, "payloadSha256")? != roots.volume_enrollment_head_digest() {
        return Err(failure(VOLUME_PAYLOAD_ANCHOR_MISMATCH));
    }
    let signed_volume_inner = parse_v3_artifact_for_parity(
        &decode(&signed_volume_outer, "payloadBase64", MAX_LIFECYCLE_BYTES)?,
        V3Schema::VolumeEnrollmentHead,
    )?;
    if canonical(&signed_volume_inner) != roots.current_volume_head_payload_bytes() {
        return Err(failure(
            "genesis signed volume envelope differs from bootstrap volume bytes",
        ));
    }

    let ead = field(payload, "eadAdmission")?;
    if text(ead, "campaignId")? != roots.campaign_id()
        || text(ead, "admissionHeadSha256")? != roots.admission_head_digest()
    {
        return Err(failure(
            "genesis EAD binding differs from bootstrap authority",
        ));
    }
    let empty = field(payload, "emptyStoreInventory")?;
    if field(empty, "storeMountIdentity")? != field(payload, "storeMountIdentity")?
        || field(empty, "storeMountIdentity")? != &hardening.store_mount_identity
    {
        return Err(failure("empty inventory mount identity drift"));
    }
    let empty_vector = json!([]);
    if text(empty, "sortedEntryVectorDigest")?
        != domain_digest(
            "cortexkit-chaos-aimock-empty-store-entries/v1",
            &empty_vector,
        )?
        || text(empty, "emptyDirectoryDigest")?
            != domain_digest(
                "cortexkit-chaos-aimock-empty-store-directory/v1",
                &empty_vector,
            )?
    {
        return Err(failure("empty Store inventory digest is not canonical"));
    }
    for directory in [
        &directories.command_bundles,
        &directories.ingress_bodies,
        &directories.quarantine,
    ] {
        if !observe_directory_snapshot(directory, None)?
            .entries
            .is_empty()
        {
            return Err(failure("genesis Store content directory is not empty"));
        }
    }
    let empty_heads = field(empty, "emptyJournalHeads")?;
    verify_lifecycle_head_vector(empty_heads, journals)?;
    for (field_name, domain) in [
        (
            "immutableBundleRoot",
            "cortexkit-chaos-aimock-empty-root/immutable-bundle/v1",
        ),
        (
            "ingressBodyRoot",
            "cortexkit-chaos-aimock-empty-root/ingress-body/v1",
        ),
        (
            "handlerClosureRoot",
            "cortexkit-chaos-aimock-empty-root/handler-closure/v1",
        ),
        (
            "episodeBoundaryRoot",
            "cortexkit-chaos-aimock-empty-root/episode-boundary/v1",
        ),
    ] {
        let expected = domain_digest(domain, &empty_vector)?;
        if text(empty_heads, field_name)? != expected
            || text(&current_volume, field_name)? != expected
        {
            return Err(failure("genesis empty content root drift"));
        }
    }
    Ok(())
}

pub(super) fn verify_receiver_supersession_durable_effect(
    payload: &Value,
    roots: &VerifiedAuthorityAnchors,
    hardening: &InheritedFdProcessHardeningProof,
    lifecycle: &ReplayedLifecycle,
    journals: &StoreJournals,
) -> Result<(), WireError> {
    if lifecycle.phase.get() != LifecyclePhase::Revoked {
        return Err(failure(
            "receiver supersession requires a completely replayed revoked authority",
        ));
    }

    let ead = field(payload, "eadAdmission")?;
    if text(ead, "campaignId")? != roots.campaign_id() {
        return Err(failure(SUPERSESSION_EAD_ANCHOR_MISMATCH));
    }
    if text(ead, "admissionHeadSha256")? != roots.admission_head_digest() {
        return Err(failure(SUPERSESSION_EAD_ANCHOR_MISMATCH));
    }
    let campaign_start = lifecycle
        .current_start_payload
        .as_ref()
        .ok_or_else(|| failure("supersession replay lacks its campaign lifecycle start"))?;
    let campaign_ead = field(campaign_start, "eadAdmission")?;
    if text(ead, "eadDecisionSha256")? != text(campaign_ead, "eadDecisionSha256")? {
        return Err(failure(SUPERSESSION_EAD_DECISION_MISMATCH));
    }

    let (enrollment_bytes, enrollment_receipt) = lifecycle
        .enrollment
        .as_ref()
        .ok_or_else(|| failure("supersession replay lacks receiver enrollment"))?;
    let (activation_bytes, activation_receipt) = lifecycle
        .activation
        .as_ref()
        .ok_or_else(|| failure("supersession replay lacks process activation"))?;
    let (revocation_bytes, revocation_receipt, revocation) = lifecycle
        .revocation
        .as_ref()
        .ok_or_else(|| failure("supersession replay lacks revocation"))?;
    let supplied_revocation = canonical_bytes(field(payload, "oldRevocationEnvelopeBytes")?)?;
    if text(payload, "oldReceiverEnrollmentDigest")? != digest(enrollment_bytes)
        || field(payload, "oldReceiverEnrollmentReceipt")?
            != &enrollment_receipt.to_embedded_value()
        || text(payload, "oldProcessActivationDigest")? != digest(activation_bytes)
        || field(payload, "oldProcessActivationReceipt")? != &activation_receipt.to_embedded_value()
        || supplied_revocation != *revocation_bytes
        || text(payload, "oldRevocationDigest")? != digest(revocation_bytes)
        || field(payload, "oldRevocationReceipt")? != &revocation_receipt.to_embedded_value()
        || field(payload, "finalOldAuthorityHead")? != &revocation_receipt.to_embedded_value()
        || field(payload, "priorAuthorityReceipt")? != &revocation_receipt.to_embedded_value()
        || text(payload, "finalOldAdmissionHeadDigest")?
            != text(revocation, "finalAdmissionHeadDigest")?
        || text(payload, "finalOldAdmissionHeadDigest")? != roots.admission_head_digest()
    {
        return Err(failure(
            "receiver supersession differs from exact revoked replay",
        ));
    }
    verify_single_signer_envelope_against_trusted_keys(
        activation_bytes,
        V3Schema::ProcessActivation,
        "ProcessActivation",
        "host-witness",
        "cortexkit-chaos-process-activation/v1",
        roots.trusted_keys(),
    )?;
    let activation_outer =
        parse_v3_artifact_for_parity(activation_bytes, V3Schema::SingleSignerEnvelope)?;
    let activation = parse_v3_artifact_for_parity(
        &decode(&activation_outer, "payloadBase64", MAX_LIFECYCLE_BYTES)?,
        V3Schema::ProcessActivation,
    )?;
    if field(payload, "oldBunProcess")? != field(&activation, "bunProcess")?
        || field(payload, "oldSidecarProcess")? != field(&activation, "sidecarProcess")?
        || field(field(payload, "oldBunDeath")?, "process")? != field(payload, "oldBunProcess")?
        || field(field(payload, "oldSidecarDeath")?, "process")?
            != field(payload, "oldSidecarProcess")?
        || field(field(payload, "receiverLockRelease")?, "oldOwnerProcess")?
            != field(payload, "oldSidecarProcess")?
        || text(field(payload, "receiverLockRelease")?, "lockDevice")?
            != text(&hardening.held_receiver_lock_evidence, "lockDevice")?
        || text(field(payload, "receiverLockRelease")?, "lockInode")?
            != text(&hardening.held_receiver_lock_evidence, "lockInode")?
    {
        return Err(failure(
            "receiver supersession process or lock-release join drift",
        ));
    }
    let current = journals.replay(AUTHORITY_JOURNAL_ID)?.latest_receipt();
    if current != Some(revocation_receipt) {
        return Err(failure(
            "receiver supersession does not name the current authority head",
        ));
    }
    Ok(())
}

pub(super) fn verify_lifecycle_join(
    roots: &VerifiedAuthorityAnchors,
    hardening: &InheritedFdProcessHardeningProof,
    kind: AuthorityRecordKind,
    payload: &Value,
) -> Result<(), WireError> {
    if let Some(campaign_id) = payload.get("campaignId")
        && (campaign_id.as_str() != Some(roots.campaign_id())
            || payload.get("scenarioId").and_then(Value::as_str) != Some(roots.scenario_id())
            || payload.get("universe").and_then(Value::as_u64) != Some(roots.universe())
            || payload.get("activeMarkerDigest").and_then(Value::as_str)
                != Some(roots.active_marker_digest())
            || payload.get("admissionHeadDigest").and_then(Value::as_str)
                != Some(roots.admission_head_digest()))
    {
        return Err(failure(
            "lifecycle scope differs from trusted bootstrap roots",
        ));
    }
    if let Some(pvc_uid) = payload.get("pvcUid")
        && (pvc_uid.as_str() != Some(roots.pvc_uid())
            || payload.get("volumeHandle").and_then(Value::as_str) != Some(roots.volume_handle())
            || payload
                .get("volumeGeneration")
                .and_then(Value::as_str)
                .map(|value| canonical_decimal(value, "volumeGeneration"))
                .transpose()?
                != Some(roots.volume_generation())
            || (!matches!(
                kind,
                AuthorityRecordKind::ProcessActivation | AuthorityRecordKind::FreshnessHead
            ) && payload
                .get("volumeEnrollmentHeadDigest")
                .and_then(Value::as_str)
                .is_some_and(|digest| digest != roots.volume_enrollment_head_digest())))
    {
        return Err(failure(
            "lifecycle volume differs from trusted bootstrap roots",
        ));
    }
    for process_field in ["newSidecarProcess", "sidecarProcess"] {
        if let Some(process) = payload.get(process_field)
            && process != &hardening.sidecar_process
        {
            return Err(failure(
                "lifecycle sidecar process differs from hardening proof",
            ));
        }
    }
    for challenge_field in ["newConnectionChallengeBase64", "challengeBase64"] {
        if payload.get(challenge_field).is_some()
            && decode(payload, challenge_field, 32)? != roots.connection_challenge()
        {
            return Err(failure("lifecycle challenge differs from pre-lock session"));
        }
    }
    if let Some(lock) = payload.get("heldLockProof")
        && lock != &hardening.held_receiver_lock_evidence
    {
        return Err(failure(
            "lifecycle lock proof differs from inherited-FD hardening",
        ));
    }
    if let Some(mount) = payload.get("storeMountIdentity")
        && mount != &hardening.store_mount_identity
    {
        return Err(failure(
            "lifecycle mount differs from inherited-FD hardening",
        ));
    }
    if kind == AuthorityRecordKind::AuthorityReadiness
        && payload.get("ready") != Some(&Value::Bool(true))
    {
        return Err(failure("authority readiness is not the literal ready cut"));
    }
    Ok(())
}

pub(super) fn verify_bootstrap_exactness(
    roots: &VerifiedAuthorityAnchors,
    hardening: &InheritedFdProcessHardeningProof,
    hello: &Value,
) -> Result<(), WireError> {
    if text(hello, "campaignId")? != roots.campaign_id()
        || text(hello, "scenarioId")? != roots.scenario_id()
        || field(hello, "universe")?.as_u64() != Some(roots.universe())
        || text(hello, "activeMarkerDigest")? != roots.active_marker_digest()
        || text(hello, "admissionHeadDigest")? != roots.admission_head_digest()
    {
        return Err(failure(
            "bootstrap lifecycle scope differs from trusted roots",
        ));
    }

    // `campaignJson` is intentionally not rechecked here. Design L200 carries `activeMarkerDigest`
    // independently in the sidecar's local observation and the runner's connection observation.
    // L206 requires both values to equal the campaign digest inside the runner + host-witness
    // dual-signed v2 recipe for both acceptance and refusal.
    if text(hello, "pvcUid")? != roots.pvc_uid()
        || text(hello, "volumeHandle")? != roots.volume_handle()
        || canonical_decimal(text(hello, "volumeGeneration")?, "volumeGeneration")?
            != roots.volume_generation()
        || text(hello, "volumeEnrollmentHeadDigest")? != roots.volume_enrollment_head_digest()
        || decode(hello, "connectionChallengeBase64", 32)? != roots.connection_challenge()
        || field(hello, "newSidecarProcess")? != &hardening.sidecar_process
    {
        return Err(failure("bootstrap bytes differ from trusted host evidence"));
    }
    Ok(())
}
