use super::*;

fn failure(message: impl Into<String>) -> Result<(), String> {
    Err(message.into())
}

fn payload_bytes(entry: &Value) -> Result<Vec<u8>, String> {
    BASE64
        .decode(
            entry["payloadBytes"]["bytesBase64"]
                .as_str()
                .ok_or("payload bytes")?,
        )
        .map_err(|error| error.to_string())
}

fn payload(entry: &Value) -> Result<Value, String> {
    serde_json::from_slice(&payload_bytes(entry)?).map_err(|error| error.to_string())
}

fn authority_inner(entry: &Value) -> Result<Value, String> {
    let record = payload(entry)?;
    let mut bytes = BASE64
        .decode(
            record["payloadBytesBase64"]
                .as_str()
                .ok_or("authority payload bytes")?,
        )
        .map_err(|error| error.to_string())?;
    if record["payloadEncoding"] != "CanonicalPayload" {
        let envelope: Value = serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
        bytes = BASE64
            .decode(
                envelope["payloadBase64"]
                    .as_str()
                    .ok_or("envelope payload")?,
            )
            .map_err(|error| error.to_string())?;
    }
    serde_json::from_slice(&bytes).map_err(|error| error.to_string())
}

fn label(entry: &Value) -> Result<String, String> {
    if entry["payloadSchemaVersion"] == V3Schema::AuthorityRecord.version() {
        Ok(payload(entry)?["recordKind"]
            .as_str()
            .ok_or("authority record kind")?
            .to_owned())
    } else {
        Ok(entry["payloadSchemaVersion"]
            .as_str()
            .ok_or("payload schema")?
            .to_owned())
    }
}

fn find(labels: &[String], label: &str) -> Result<usize, String> {
    labels
        .iter()
        .position(|candidate| candidate == label)
        .ok_or_else(|| format!("missing trace label {label}"))
}

fn verify_authority_signatures(
    entry: &Value,
    keys: &SuppliedPublicKeyVector,
) -> Result<(), String> {
    let record = payload(entry)?;
    let schema = V3Schema::from_version(
        record["payloadSchemaVersion"]
            .as_str()
            .ok_or("authority inner schema")?,
    )
    .ok_or("unknown authority inner schema")?;
    let tag = record["payloadTag"].as_str().ok_or("authority inner tag")?;
    let bytes = BASE64
        .decode(
            record["payloadBytesBase64"]
                .as_str()
                .ok_or("authority bytes")?,
        )
        .map_err(|error| error.to_string())?;
    match record["payloadEncoding"].as_str() {
        Some("CanonicalPayload") => {
            parse_v3_artifact_for_parity(&bytes, schema).map_err(|error| error.to_string())?;
        }
        Some("SingleSignerEnvelope") => {
            let (role, domain) = single_signer_domain(schema.version());
            verify_single_signer_envelope_against_supplied_keys(
                &bytes, schema, tag, role, domain, keys,
            )
            .map_err(|error| error.to_string())?;
        }
        Some("DualSignerEnvelope") => {
            verify_dual_signer_envelope_against_supplied_keys(
                &bytes,
                schema,
                tag,
                dual_signer_domain(schema.version()),
                keys,
            )
            .map_err(|error| error.to_string())?;
        }
        _ => return failure("invalid authority payload encoding"),
    }
    Ok(())
}

pub(super) fn verify_production_actual_trace(
    actual: &Value,
    journal_paths: &BTreeMap<String, PathBuf>,
) -> Result<(), String> {
    parse_v3_artifact_for_parity(&canonical(actual), V3Schema::ProductionActualStoreCorpus)
        .map_err(|error| error.to_string())?;
    let chain = actual["chain"].as_array().ok_or("actual chain")?;
    let mut heads = BTreeMap::from([
        (AUTHORITY_JOURNAL_ID, ZERO_SHA256.to_owned()),
        (EPISODE_JOURNAL_ID, ZERO_SHA256.to_owned()),
        (COMMAND_JOURNAL_ID, ZERO_SHA256.to_owned()),
        (AUDIT_JOURNAL_ID, ZERO_SHA256.to_owned()),
    ]);
    let mut sequences = BTreeMap::from([
        (AUTHORITY_JOURNAL_ID, 0u64),
        (EPISODE_JOURNAL_ID, 0),
        (COMMAND_JOURNAL_ID, 0),
        (AUDIT_JOURNAL_ID, 0),
    ]);
    let mut offsets = BTreeMap::from([
        (AUTHORITY_JOURNAL_ID, 0u64),
        (EPISODE_JOURNAL_ID, 0),
        (COMMAND_JOURNAL_ID, 0),
        (AUDIT_JOURNAL_ID, 0),
    ]);
    for (index, entry) in chain.iter().enumerate() {
        if entry["appendOrdinal"]
            .as_str()
            .and_then(|value| value.parse::<usize>().ok())
            != Some(index + 1)
        {
            return failure("global append ordinal gap or replay");
        }
        let schema_text = entry["payloadSchemaVersion"].as_str().ok_or("schema")?;
        let schema = V3Schema::from_version(schema_text).ok_or("unknown payload schema")?;
        let raw_payload = payload_bytes(entry)?;
        parse_v3_artifact_for_parity(&raw_payload, schema).map_err(|error| error.to_string())?;
        let journal = entry["journalId"].as_str().ok_or("journal")?;
        let sequence = entry["receipt"]["sequence"]
            .as_str()
            .ok_or("sequence")?
            .parse::<u64>()
            .map_err(|error| error.to_string())?;
        if sequence != sequences[journal] + 1
            || entry["receipt"]["previousHeadDigest"] != heads[journal]
            || entry["receipt"]["startOffset"]
                .as_str()
                .and_then(|value| value.parse::<u64>().ok())
                != Some(offsets[journal])
        {
            return failure("per-journal predecessor drift");
        }
        let frame = BASE64
            .decode(
                entry["framedBytes"]["bytesBase64"]
                    .as_str()
                    .ok_or("frame")?,
            )
            .map_err(|error| error.to_string())?;
        let expected =
            encode_native_store_frame_v3(&raw_payload, journal, sequence, &heads[journal])
                .map_err(|error| error.to_string())?;
        if frame != expected
            || entry["receipt"]["payloadSha256"] != digest(&raw_payload)
            || entry["receipt"]["frameDigest"] != digest(&frame)
            || entry["receipt"]["framedLength"]
                .as_str()
                .and_then(|value| value.parse::<usize>().ok())
                != Some(frame.len())
        {
            return failure("frame/receipt prediction drift");
        }
        let start = offsets[journal] as usize;
        let end = start + frame.len();
        let file = std::fs::read(&journal_paths[journal]).map_err(|error| error.to_string())?;
        if file.get(start..end) != Some(frame.as_slice()) {
            return failure("actual descriptor bytes differ from frame receipt");
        }
        for field in [
            "journalId",
            "fileIdentity",
            "sequence",
            "startOffset",
            "endOffset",
            "framedLength",
            "previousHeadDigest",
            "payloadSha256",
            "frameDigest",
            "headDigest",
        ] {
            if entry["preview"][field] != entry["receipt"][field] {
                return failure(format!("preview/actual drift at {field}"));
            }
        }
        let frame_value: Value =
            serde_json::from_slice(&frame[..frame.len() - 1]).map_err(|error| error.to_string())?;
        if entry["receipt"]["headDigest"] != frame_value["headDigest"] {
            return failure("receipt head does not match frame head");
        }
        heads.insert(
            journal,
            frame_value["headDigest"].as_str().unwrap().to_owned(),
        );
        sequences.insert(journal, sequence);
        offsets.insert(journal, end as u64);
    }

    let labels = chain.iter().map(label).collect::<Result<Vec<_>, _>>()?;
    let expected = [
        "NoPriorEnrollment",
        "ReceiverEnrollment",
        "StoreReplayHeadReceipt",
        "VolumeEnrollmentHeadAcknowledged",
        "ProcessActivation",
        "FreshnessHead",
        "chaos.aimock-recovery-plan/v1",
        "chaos.aimock-repair-intent/v1",
        "chaos.aimock-repair-completion/v1",
        "chaos.aimock-recovery-inventory/v1",
        "chaos.aimock-recovery-inventory/v1",
        "chaos.aimock-recovery-inventory/v1",
        "chaos.aimock-recovery-inventory/v1",
        "SafePrefixRecoveryCompleted",
        "AuthorityReadiness",
        "chaos.aimock-command-rejected/v3",
        "chaos.aimock-command-preparation-abandoned/v1",
        "chaos.aimock-command-prepared/v1",
        "chaos.aimock-command-applied/v3",
        "chaos.aimock-command-committed/v3",
        "chaos.aimock-attestation-stored/v3",
        "chaos.aimock-ingress-audit-reference/v1",
        "chaos.aimock-matched/v3",
        "chaos.aimock-ingress-episode-reference/v1",
        "chaos.aimock-handler-entered/v3",
        "chaos.aimock-held/v3",
        "chaos.aimock-abandoned/v3",
        "chaos.aimock-handler-closed/v3",
        "chaos.aimock-episode-boundary/v3",
        "Revocation",
        "ReceiverSuperseded",
    ];
    if labels != expected {
        return failure(format!("global append schedule drift: {labels:?}"));
    }
    let plan = find(&labels, "chaos.aimock-recovery-plan/v1")?;
    let completion = find(&labels, "chaos.aimock-repair-completion/v1")?;
    let seal = find(&labels, "SafePrefixRecoveryCompleted")?;
    let readiness = find(&labels, "AuthorityReadiness")?;
    let ingress = find(&labels, "chaos.aimock-ingress-audit-reference/v1")?;
    let matched = find(&labels, "chaos.aimock-matched/v3")?;
    let episode_reference = find(&labels, "chaos.aimock-ingress-episode-reference/v1")?;
    let entered = find(&labels, "chaos.aimock-handler-entered/v3")?;
    let held = find(&labels, "chaos.aimock-held/v3")?;
    let terminal = find(&labels, "chaos.aimock-abandoned/v3")?;
    let closed = find(&labels, "chaos.aimock-handler-closed/v3")?;
    let boundary = find(&labels, "chaos.aimock-episode-boundary/v3")?;
    let revocation = find(&labels, "Revocation")?;
    let supersession = find(&labels, "ReceiverSuperseded")?;

    let supplied = deterministic_supplied_keys();
    let authority_entries = chain
        .iter()
        .filter(|entry| entry["journalId"] == AUTHORITY_JOURNAL_ID)
        .collect::<Vec<_>>();
    for (index, entry) in authority_entries.iter().enumerate() {
        verify_authority_signatures(entry, &supplied)?;
        let record = payload(entry)?;
        if index == 0 {
            if !record["priorAuthorityReceipt"].is_null() {
                return failure("first authority record has a predecessor");
            }
        } else if record["priorAuthorityReceipt"] != authority_entries[index - 1]["receipt"] {
            return failure("authority record predecessor receipt drift");
        }
    }
    let seal_payload = authority_inner(&chain[seal])?;
    if seal_payload["recoveryPlanReceipt"] != chain[plan]["receipt"]
        || seal_payload["finalAuditReceipt"] != chain[seal - 1]["receipt"]
        || seal_payload["priorAuthorityReceipt"] != chain[5]["receipt"]
    {
        return failure("recovery seal predecessor/plan/final-audit drift");
    }
    if seal_payload["finalEpisodesHead"]["sequence"] != "0"
        || seal_payload["finalEpisodesHead"]["headDigest"] != ZERO_SHA256
        || seal_payload["finalCommandsHead"]["sequence"] != "0"
        || seal_payload["finalCommandsHead"]["headDigest"] != ZERO_SHA256
    {
        return failure("initial recovery seal did not preserve empty episode/command heads");
    }
    for field in [
        "immutableBundlesInventoryReceipt",
        "ingressBodiesInventoryReceipt",
        "handlerClosuresInventoryReceipt",
        "episodeBoundariesInventoryReceipt",
    ] {
        if !chain[completion + 1..seal]
            .iter()
            .any(|entry| entry["receipt"] == seal_payload[field])
        {
            return failure(format!("seal inventory drift at {field}"));
        }
    }
    let readiness_payload = authority_inner(&chain[readiness])?;
    let readiness_record = payload(&chain[readiness])?;
    if readiness_payload["recoverySealReceipt"] != chain[seal]["receipt"]
        || readiness_record["priorAuthorityReceipt"] != chain[seal]["receipt"]
        || readiness_payload["authorityHead"]["headDigest"] != chain[seal]["receipt"]["headDigest"]
    {
        return failure("readiness seal receipt/head drift");
    }
    let ingress_payload = payload(&chain[matched])?;
    if ingress_payload["ingressAuditReceipt"] != chain[ingress]["receipt"] {
        return failure("Matched ingress-audit receipt drift");
    }
    let reference = payload(&chain[episode_reference])?;
    if reference["auditReceipt"] != chain[ingress]["receipt"]
        || reference["matchedOrHeldReceipt"] != chain[matched]["receipt"]
    {
        return failure("ingress episode reference receipt drift");
    }
    if payload(&chain[entered])?["matchedReceipt"] != chain[matched]["receipt"] {
        return failure("HandlerEntered matched receipt drift");
    }
    let terminal_payload = payload(&chain[terminal])?;
    if terminal_payload["priorJournal"]["storeAppendReceipt"] != chain[held]["receipt"] {
        return failure("terminal priorJournal does not bind Held");
    }
    let closed_payload = payload(&chain[closed])?;
    if closed_payload["terminalReceipt"] != chain[terminal]["receipt"]
        || closed_payload["priorJournal"]["storeAppendReceipt"] != chain[terminal]["receipt"]
    {
        return failure("HandlerClosed terminal/priorJournal drift");
    }
    let boundary_payload = payload(&chain[boundary])?;
    if boundary_payload["terminalReceipt"] != chain[terminal]["receipt"]
        || !boundary_payload["closureOrDeathReceipts"]
            .as_array()
            .ok_or("boundary closure vector")?
            .contains(&chain[closed]["receipt"])
    {
        return failure("EpisodeBoundary terminal/closure drift");
    }
    if revocation <= boundary {
        return failure("revocation precedes quiescent closed boundary");
    }
    let supersession_payload = authority_inner(&chain[supersession])?;
    if supersession_payload["oldRevocationReceipt"] != chain[revocation]["receipt"]
        || !supersession_payload["oldBunDeath"].is_object()
        || !supersession_payload["oldSidecarDeath"].is_object()
        || !supersession_payload["receiverLockRelease"].is_object()
    {
        return failure("supersession revocation/death/lock-release drift");
    }

    let p0 = find(&labels, "chaos.aimock-command-prepared/v1")?;
    let t1 = find(&labels, "chaos.aimock-command-applied/v3")?;
    let t2 = find(&labels, "chaos.aimock-command-committed/v3")?;
    let t3 = find(&labels, "chaos.aimock-attestation-stored/v3")?;
    let p0_bytes = payload_bytes(&chain[p0])?;
    let p0_payload: Value = serde_json::from_slice(&p0_bytes).map_err(|error| error.to_string())?;
    let bundle = BASE64
        .decode(
            p0_payload["armT0PublicationReceipt"]["bundleBytes"]["bytesBase64"]
                .as_str()
                .ok_or("bundle")?,
        )
        .map_err(|error| error.to_string())?;
    let record = BASE64
        .decode(p0_payload["commandRecordBase64"].as_str().ok_or("record")?)
        .map_err(|error| error.to_string())?;
    let attestation = BASE64
        .decode(
            p0_payload["receiverAttestationBase64"]
                .as_str()
                .ok_or("attestation")?,
        )
        .map_err(|error| error.to_string())?;
    let t1_bytes = payload_bytes(&chain[t1])?;
    let t2_bytes = payload_bytes(&chain[t2])?;
    let t3_bytes = payload_bytes(&chain[t3])?;
    validate_command_family_v3_for_parity(
        &CommandFamilyForParity {
            command_bundle_bytes: &bundle,
            command_prepared_bytes: &p0_bytes,
            command_prepared_receipt: &chain[p0]["receipt"],
            command_applied_bytes: &t1_bytes,
            command_applied_receipt: &chain[t1]["receipt"],
            command_record_bytes: &record,
            receiver_attestation_bytes: &attestation,
            command_committed_bytes: &t2_bytes,
            command_committed_receipt: &chain[t2]["receipt"],
            attestation_stored_bytes: &t3_bytes,
        },
        &supplied,
    )
    .map_err(|error| error.to_string())?;
    let rejects_bundle = |candidate: &[u8]| {
        validate_command_family_v3_for_parity(
            &CommandFamilyForParity {
                command_bundle_bytes: candidate,
                command_prepared_bytes: &p0_bytes,
                command_prepared_receipt: &chain[p0]["receipt"],
                command_applied_bytes: &t1_bytes,
                command_applied_receipt: &chain[t1]["receipt"],
                command_record_bytes: &record,
                receiver_attestation_bytes: &attestation,
                command_committed_bytes: &t2_bytes,
                command_committed_receipt: &chain[t2]["receipt"],
                attestation_stored_bytes: &t3_bytes,
            },
            &supplied,
        )
        .is_err()
    };
    for field in [
        "signerRole",
        "signerKeyId",
        "signerSpkiSha256",
        "payloadType",
    ] {
        let mut changed: Value = serde_json::from_slice(&bundle).unwrap();
        let mut signed: Value = serde_json::from_slice(
            &BASE64
                .decode(changed["actionEnvelopeBase64"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        signed[field] = if field.ends_with("Sha256") {
            Value::String(digest(b"wrong-spki"))
        } else {
            Value::String(format!("wrong-{field}"))
        };
        let signed_bytes = canonical(&signed);
        changed["actionEnvelopeBase64"] = Value::String(b64(&signed_bytes));
        changed["actionEnvelopeSha256"] = Value::String(digest(&signed_bytes));
        if !rejects_bundle(&canonical(&changed)) {
            return failure(format!(
                "actual command accepted signed-control {field} mutation"
            ));
        }
    }
    let mut stale: Value = serde_json::from_slice(&bundle).unwrap();
    let mut signed: Value = serde_json::from_slice(
        &BASE64
            .decode(stale["actionEnvelopeBase64"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    let mut signed_payload: Value = serde_json::from_slice(
        &BASE64
            .decode(signed["payloadBase64"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    signed_payload["actionId"] = Value::String("stale-signature-action".to_owned());
    let changed_payload = canonical(&signed_payload);
    signed["payloadBase64"] = Value::String(b64(&changed_payload));
    signed["payloadSha256"] = Value::String(digest(&changed_payload));
    let stale_bytes = canonical(&signed);
    stale["actionEnvelopeBase64"] = Value::String(b64(&stale_bytes));
    stale["actionEnvelopeSha256"] = Value::String(digest(&stale_bytes));
    if !rejects_bundle(&canonical(&stale)) {
        return failure("actual command accepted changed payload with stale signature");
    }
    for field in [
        "campaignId",
        "scenarioId",
        "universe",
        "phaseAdmissionSha256",
        "receiverEnrollmentDigest",
        "processActivationDigest",
        "signingAdmissionHeadDigest",
        "pvcUid",
        "volumeHandle",
        "volumeGeneration",
        "volumeEnrollmentHeadDigest",
        "actionId",
        "executorTerm",
        "leaseAcquisitionId",
        "leaseAcquisitionTokenSha256",
        "witnessValidityEpoch",
        "rootGeneration",
        "storageGeneration",
        "operation",
        "episode",
        "nonce",
        "prospectiveAcceptedOrdinal",
        "controlRequestSha256",
        "matcherSha256",
    ] {
        let mut changed: Value = serde_json::from_slice(&bundle).unwrap();
        let mut envelope: Value = serde_json::from_slice(
            &BASE64
                .decode(changed["actionEnvelopeBase64"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        let mut payload: Value = serde_json::from_slice(
            &BASE64
                .decode(envelope["payloadBase64"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        let value = &payload[field];
        if value.is_null() {
            continue;
        }
        payload[field] = if let Some(number) = value.as_u64() {
            json!(number + 1)
        } else if let Some(text) = value.as_str() {
            if text.len() == 64 {
                Value::String(format!(
                    "{}{}",
                    if &text[..1] == "0" { "1" } else { "0" },
                    &text[1..]
                ))
            } else if text.chars().all(|character| character.is_ascii_digit()) {
                Value::String((text.parse::<u64>().unwrap() + 1).to_string())
            } else {
                Value::String(format!("{text}-drift"))
            }
        } else {
            value.clone()
        };
        let payload_bytes = canonical(&payload);
        envelope["payloadBase64"] = Value::String(b64(&payload_bytes));
        envelope["payloadSha256"] = Value::String(digest(&payload_bytes));
        recompute_normalized_digests(&mut envelope);
        let envelope_bytes = canonical(&envelope);
        changed["actionIdentityBase64"] = Value::String(b64(&payload_bytes));
        changed["actionIdentitySha256"] = Value::String(digest(&payload_bytes));
        changed["actionEnvelopeBase64"] = Value::String(b64(&envelope_bytes));
        changed["actionEnvelopeSha256"] = Value::String(digest(&envelope_bytes));
        if !rejects_bundle(&canonical(&changed)) {
            return failure(format!(
                "actual command accepted copied action field drift: {field}"
            ));
        }
    }
    let mut digest_drift: Value = serde_json::from_slice(&bundle).unwrap();
    digest_drift["actionEnvelopeSha256"] = Value::String(digest(b"changed-signed-bytes"));
    if !rejects_bundle(&canonical(&digest_drift)) {
        return failure("actual command accepted changed signed bytes/digest");
    }
    Ok(())
}

type ActualTraceMutation = (&'static str, fn(&mut Value));
pub(super) fn verify_production_actual_trace_negatives(
    actual: &Value,
    journal_paths: &BTreeMap<String, PathBuf>,
) -> Result<(), String> {
    fn swap_and_renumber(value: &mut Value, left: usize, right: usize) {
        let chain = value["chain"].as_array_mut().unwrap();
        chain.swap(left, right);
        for (index, entry) in chain.iter_mut().enumerate() {
            entry["appendOrdinal"] = Value::String((index + 1).to_string());
        }
    }
    let mutations: [ActualTraceMutation; 8] = [
        ("seal before inventory", |value| {
            swap_and_renumber(value, 12, 13)
        }),
        ("readiness before seal", |value| {
            swap_and_renumber(value, 13, 14)
        }),
        ("match before ingress", |value| {
            swap_and_renumber(value, 21, 22)
        }),
        ("episode reference before match", |value| {
            swap_and_renumber(value, 22, 23)
        }),
        ("closure before terminal", |value| {
            swap_and_renumber(value, 26, 27)
        }),
        ("boundary before closure", |value| {
            swap_and_renumber(value, 27, 28)
        }),
        ("revocation before boundary", |value| {
            swap_and_renumber(value, 28, 29)
        }),
        ("supersession before revocation", |value| {
            swap_and_renumber(value, 29, 30)
        }),
    ];
    for (name, mutate) in mutations {
        let mut changed = actual.clone();
        mutate(&mut changed);
        if verify_production_actual_trace(&changed, journal_paths).is_ok() {
            return failure(format!("actual trace mutation accepted: {name}"));
        }
    }
    Ok(())
}
