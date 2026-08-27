use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::{
    FixedDirectoryCapabilities, RequiredStoreOwner, observe_directory_snapshot,
    physical_store_replay_inventory_root,
};
use super::*;
use crate::aimock_v3::{
    PreRecoveryEmbeddedInventoryCategorySizes, PreRecoveryInventoryCategoryForParity,
    PreRecoveryInventoryContentScanBudgetForParity, PreRecoveryInventoryScopeForParity,
    RetainedStoreReplayEntryForParity, VerifiedStoreDirectory,
    build_pre_recovery_journal_inventory_root_for_parity, encode_native_store_frame_v3,
    enforce_pre_recovery_embedded_inventory_cap_for_parity,
    validate_pre_recovery_inventory_root_preimage_for_parity,
};

static NEXT_TEST_ROOT: AtomicU64 = AtomicU64::new(0);

struct TestRoot(PathBuf);

impl TestRoot {
    fn new(label: &str) -> Self {
        let unique = NEXT_TEST_ROOT.fetch_add(1, AtomicOrdering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "chaos-wire-recovery-compiler-{}-{label}-{nanos}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("test root");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o750)).expect("test root mode");
        Self(path)
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct TestStore {
    _root: TestRoot,
    authority: NativeStoreJournal,
    episodes: NativeStoreJournal,
    commands: NativeStoreJournal,
    audit: NativeStoreJournal,
    inventories: FixedDirectoryCapabilities,
}

impl TestStore {
    fn new(label: &str) -> Self {
        let root = TestRoot::new(label);
        let store_path = root.0.join("store");
        fs::create_dir(&store_path).expect("store directory");
        fs::set_permissions(&store_path, fs::Permissions::from_mode(0o750)).expect("store mode");
        for name in ["command-bundles/sha256", "ingress-bodies", "quarantine"] {
            let path = store_path.join(name);
            fs::create_dir_all(&path).expect("inventory directory");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o750))
                .expect("inventory directory mode");
        }
        fs::set_permissions(
            store_path.join("command-bundles"),
            fs::Permissions::from_mode(0o750),
        )
        .expect("command bundle parent mode");
        let store = VerifiedStoreDirectory::open(&store_path).expect("verified Store directory");
        let (authority, authority_replay) = store
            .open_journal(AUTHORITY_JOURNAL_ID)
            .expect("authority journal");
        let (episodes, episodes_replay) = store
            .open_journal(EPISODE_JOURNAL_ID)
            .expect("episodes journal");
        let (commands, commands_replay) = store
            .open_journal(COMMAND_JOURNAL_ID)
            .expect("commands journal");
        let (audit, audit_replay) = store.open_journal(AUDIT_JOURNAL_ID).expect("audit journal");
        assert!(authority_replay.is_empty());
        assert!(episodes_replay.is_empty());
        assert!(commands_replay.is_empty());
        assert!(audit_replay.is_empty());
        let owner = RequiredStoreOwner {
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        };
        Self {
            inventories: FixedDirectoryCapabilities::open(&store, owner)
                .expect("fixed role-typed inventory dirfds"),
            _root: root,
            authority,
            episodes,
            commands,
            audit,
        }
    }

    fn issue(&mut self) -> ReplayCompilerInput {
        SchemaValidTestInputIssuer::issue(
            &mut self.authority,
            &mut self.episodes,
            &mut self.commands,
            &mut self.audit,
        )
        .expect("descriptor-issued compiler input")
    }
}

fn resolve<'a>(root: &'a Value, reference: &str) -> &'a Value {
    &root["$defs"][reference
        .strip_prefix("#/$defs/")
        .expect("definition reference")]
}

fn sample(schema: &Value, root: &Value, seed: &str) -> Value {
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        return sample(resolve(root, reference), root, seed);
    }
    if let Some(value) = schema.get("const") {
        return value.clone();
    }
    if let Some(values) = schema.get("enum").and_then(Value::as_array) {
        return values[0].clone();
    }
    if let Some(variants) = schema.get("oneOf").and_then(Value::as_array) {
        return sample(&variants[0], root, seed);
    }
    if let Some(variants) = schema.get("anyOf").and_then(Value::as_array) {
        return sample(&variants[0], root, seed);
    }
    match schema.get("type").and_then(Value::as_str) {
        Some("object") => Value::Object(
            schema["properties"]
                .as_object()
                .expect("schema properties")
                .iter()
                .map(|(field, child)| {
                    (
                        field.clone(),
                        sample(child, root, &format!("{seed}:{field}")),
                    )
                })
                .collect(),
        ),
        Some("array") => {
            let minimum = schema.get("minItems").and_then(Value::as_u64).unwrap_or(0);
            Value::Array(
                (0..minimum)
                    .map(|index| sample(&schema["items"], root, &format!("{seed}:{index}")))
                    .collect(),
            )
        }
        Some("integer") => json!(schema.get("minimum").and_then(Value::as_i64).unwrap_or(0)),
        Some("boolean") => Value::Bool(true),
        Some("null") => Value::Null,
        Some("string") => {
            let pattern = schema.get("pattern").and_then(Value::as_str).unwrap_or("");
            if pattern.contains("[0-9a-f]{64}") {
                Value::String(sha256(seed.as_bytes()))
            } else if pattern.contains("[a-z0-9!#$&") {
                Value::String("application/json".to_owned())
            } else if pattern.contains("A-Za-z0-9+/") {
                Value::String(String::new())
            } else if pattern.contains("[1-9][0-9]") || pattern.contains("(0|[1-9]") {
                Value::String("1".to_owned())
            } else {
                Value::String("fixture".to_owned())
            }
        }
        _ => Value::Null,
    }
}

fn fix_sample(value: &mut Value) {
    if let Some(items) = value.as_array_mut() {
        for item in items {
            fix_sample(item);
        }
        return;
    }
    let Some(object) = value.as_object_mut() else {
        return;
    };
    for child in object.values_mut() {
        fix_sample(child);
    }
    let receipt_fields = [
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
    ];
    if receipt_fields
        .iter()
        .all(|field| object.contains_key(*field))
        && object.len() == 10
    {
        object.insert("sequence".to_owned(), Value::String("1".to_owned()));
        object.insert("startOffset".to_owned(), Value::String("0".to_owned()));
        object.insert("endOffset".to_owned(), Value::String("1".to_owned()));
        object.insert("framedLength".to_owned(), Value::String("1".to_owned()));
    }
    let keys = object.keys().cloned().collect::<Vec<_>>();
    for key in keys.iter().filter(|key| key.ends_with("Base64")) {
        let mut bytes = BASE64
            .decode(object[key].as_str().unwrap_or(""))
            .unwrap_or_default();
        if key.contains("signature") || key.contains("Signature") {
            bytes = vec![0; 64];
        } else if key.to_ascii_lowercase().contains("challenge") {
            bytes = vec![0; 32];
        }
        object.insert(key.clone(), Value::String(BASE64.encode(&bytes)));
        let prefix = key.trim_end_matches("Base64");
        let base = prefix.trim_end_matches("Bytes");
        for digest_field in [
            format!("{prefix}Sha256"),
            format!("{base}Sha256"),
            format!("{prefix}Digest"),
            format!("{base}Digest"),
        ] {
            if object.contains_key(&digest_field) {
                object.insert(digest_field, Value::String(sha256(&bytes)));
            }
        }
        for length_field in [
            format!("{prefix}ByteLength"),
            format!("{base}ByteLength"),
            "byteLength".to_owned(),
        ] {
            if object.contains_key(&length_field) {
                object.insert(length_field, Value::String(bytes.len().to_string()));
            }
        }
    }
    if object.contains_key("notBefore") && object.contains_key("expiresAt") {
        object.insert("notBefore".to_owned(), Value::String("1".to_owned()));
        object.insert("expiresAt".to_owned(), Value::String("2".to_owned()));
    }
    if object.get("tag").and_then(Value::as_str) == Some("CanonicalBytes") {
        let bytes = BASE64
            .decode(object["bytesBase64"].as_str().unwrap())
            .unwrap();
        object.insert(
            "byteLength".to_owned(),
            Value::String(bytes.len().to_string()),
        );
        object.insert("sha256".to_owned(), Value::String(sha256(&bytes)));
    }
    if object.get("tag").and_then(Value::as_str) == Some("OpaqueNativeEvidence") {
        let bytes = BASE64
            .decode(object["bytesBase64"].as_str().unwrap())
            .unwrap();
        object.insert(
            "byteLength".to_owned(),
            Value::String(bytes.len().to_string()),
        );
        object.insert("sha256".to_owned(), Value::String(sha256(&bytes)));
    }
    if object.get("tag").and_then(Value::as_str) == Some("VerifiedEadAdmissionBinding") {
        object["eadDecision"]["producer"] = Value::String("ExecutorAdmissionVerifier".to_owned());
        object["eadDecision"]["evidenceType"] = Value::String("EadDecision".to_owned());
        object["verifiedNativeEvidence"]["producer"] =
            Value::String("ExecutorAdmissionVerifier".to_owned());
        object["verifiedNativeEvidence"]["evidenceType"] =
            Value::String("EadNativeEvidence".to_owned());
        object["eadDecisionSha256"] = object["eadDecision"]["sha256"].clone();
        object["verifiedNativeEvidenceSha256"] = object["verifiedNativeEvidence"]["sha256"].clone();
    }
    if object.contains_key("authorityReceipt")
        && object.contains_key("authorityHead")
        && object.contains_key("episodesHead")
        && object.contains_key("commandsHead")
        && object.contains_key("auditHead")
    {
        for (axis, journal_id) in [
            ("authority", AUTHORITY_JOURNAL_ID),
            ("episodes", EPISODE_JOURNAL_ID),
            ("commands", COMMAND_JOURNAL_ID),
            ("audit", AUDIT_JOURNAL_ID),
        ] {
            let receipt_field = format!("{axis}Receipt");
            if object[&receipt_field].is_object() {
                object[&receipt_field]["journalId"] = Value::String(journal_id.to_owned());
                let receipt = object[&receipt_field].clone();
                let head = object[&format!("{axis}Head")].as_object_mut().unwrap();
                for field in [
                    "journalId",
                    "fileIdentity",
                    "sequence",
                    "endOffset",
                    "headDigest",
                ] {
                    head.insert(field.to_owned(), receipt[field].clone());
                }
            }
        }
    }
}

fn exact_sample(schema: V3Schema, seed: &str) -> Value {
    let root = &catalog().expect("catalog")["schemas"][schema.version()]["schema"];
    let mut value = sample(root, root, seed);
    fix_sample(&mut value);
    value
}

fn append_authority_record(
    journal: &mut NativeStoreJournal,
    kind: &str,
    schema: V3Schema,
    tag: &str,
    mut inner: Value,
    prior: Option<&StoreAppendReceipt>,
) -> (StoreAppendReceipt, Value, String) {
    if inner.get("priorAuthorityReceipt").is_some() {
        inner["priorAuthorityReceipt"] = prior.map_or(Value::Null, receipt_value);
    }
    let inner_bytes = canonical(&inner);
    parse_v3_artifact_for_parity(&inner_bytes, schema)
        .unwrap_or_else(|failure| panic!("{kind} inner payload: {failure}"));
    let mut record = exact_sample(V3Schema::AuthorityRecord, &format!("record-{kind}"));
    let mut envelope = exact_sample(V3Schema::SingleSignerEnvelope, &format!("envelope-{kind}"));
    envelope["innerPayloadSchemaVersion"] = Value::String(schema.version().to_owned());
    envelope["innerPayloadTag"] = Value::String(tag.to_owned());
    envelope["payloadBase64"] = Value::String(BASE64.encode(&inner_bytes));
    envelope["payloadSha256"] = Value::String(sha256(&inner_bytes));
    let envelope_bytes = canonical(&envelope);
    parse_v3_artifact_for_parity(&envelope_bytes, V3Schema::SingleSignerEnvelope)
        .unwrap_or_else(|failure| panic!("{kind} envelope: {failure}"));
    record["recordKind"] = Value::String(kind.to_owned());
    record["payloadEncoding"] = Value::String("SingleSignerEnvelope".to_owned());
    record["payloadSchemaVersion"] = Value::String(schema.version().to_owned());
    record["payloadTag"] = Value::String(tag.to_owned());
    record["payloadBytesBase64"] = Value::String(BASE64.encode(&envelope_bytes));
    record["payloadByteLength"] = Value::String(envelope_bytes.len().to_string());
    record["payloadSha256"] = Value::String(sha256(&envelope_bytes));
    record["priorAuthorityReceipt"] = prior.map_or(Value::Null, receipt_value);
    let record_bytes = canonical(&record);
    parse_v3_artifact_for_parity(&record_bytes, V3Schema::AuthorityRecord)
        .unwrap_or_else(|failure| panic!("{kind} authority record: {failure}"));
    let receipt = journal
        .append_and_sync(&record_bytes)
        .unwrap_or_else(|failure| panic!("{kind} append: {failure}"));
    (receipt, inner, sha256(&envelope_bytes))
}

#[derive(Clone)]
struct TestLifecycle {
    facts: CurrentAuthorityFacts,
}

fn append_lifecycle(store: &mut TestStore, seed: &str) -> TestLifecycle {
    let prior_authority = latest_receipt(&mut store.authority);
    let mut volume = exact_sample(V3Schema::VolumeEnrollmentHead, &format!("volume-{seed}"));
    volume["sequence"] = Value::String("1".to_owned());
    volume["priorDigest"] = Value::String(sha256(format!("volume-prior-{seed}").as_bytes()));
    let (volume_receipt, volume, volume_digest) = append_authority_record(
        &mut store.authority,
        "VolumeEnrollmentHeadAcknowledged",
        V3Schema::VolumeEnrollmentHead,
        "VolumeEnrollmentHead",
        volume,
        prior_authority.as_ref(),
    );

    let mut enrollment = exact_sample(V3Schema::ReceiverEnrollment, &format!("enrollment-{seed}"));
    enrollment["receiverIncarnation"] =
        Value::String(sha256(format!("incarnation-{seed}").as_bytes()));
    enrollment["enrollmentId"] = Value::String(sha256(format!("enrollment-{seed}").as_bytes()));
    enrollment["volumeEnrollmentHeadDigest"] = Value::String(volume_digest.clone());
    for field in ["campaignId", "pvcUid", "volumeHandle", "volumeGeneration"] {
        enrollment[field] = volume[field].clone();
    }
    let (enrollment_receipt, enrollment, enrollment_digest) = append_authority_record(
        &mut store.authority,
        "ReceiverEnrollment",
        V3Schema::ReceiverEnrollment,
        "ReceiverEnrollment",
        enrollment,
        Some(&volume_receipt),
    );

    let mut activation = exact_sample(V3Schema::ProcessActivation, &format!("activation-{seed}"));
    for field in [
        "campaignId",
        "pvcUid",
        "volumeHandle",
        "volumeGeneration",
        "volumeEnrollmentHeadDigest",
        "receiverIncarnation",
        "enrollmentId",
        "receiverId",
        "receiverKeyId",
        "receiverSpkiSha256",
    ] {
        activation[field] = enrollment[field].clone();
    }
    activation["receiverEnrollmentDigest"] = Value::String(enrollment_digest.clone());
    activation["receiverEnrollmentReceipt"] = receipt_value(&enrollment_receipt);
    activation["volumeHeadAcknowledgementReceipt"] = receipt_value(&volume_receipt);
    let (activation_receipt, activation, activation_digest) = append_authority_record(
        &mut store.authority,
        "ProcessActivation",
        V3Schema::ProcessActivation,
        "ProcessActivation",
        activation,
        Some(&enrollment_receipt),
    );

    let mut freshness = exact_sample(V3Schema::FreshnessHead, &format!("freshness-{seed}"));
    for field in [
        "campaignId",
        "pvcUid",
        "volumeHandle",
        "volumeGeneration",
        "volumeEnrollmentHeadDigest",
        "receiverIncarnation",
        "enrollmentId",
        "receiverId",
        "receiverKeyId",
        "receiverSpkiSha256",
        "eadAdmission",
    ] {
        freshness[field] = activation[field].clone();
    }
    freshness["receiverEnrollmentDigest"] = Value::String(enrollment_digest.clone());
    freshness["processActivationDigest"] = Value::String(activation_digest.clone());
    freshness["processActivationReceipt"] = receipt_value(&activation_receipt);
    freshness["sequence"] = Value::String("1".to_owned());
    freshness["priorFreshnessHeadDigest"] = Value::String(ZERO_SHA256.to_owned());
    let (freshness_receipt, freshness, _) = append_authority_record(
        &mut store.authority,
        "FreshnessHead",
        V3Schema::FreshnessHead,
        "FreshnessHead",
        freshness,
        Some(&activation_receipt),
    );
    TestLifecycle {
        facts: CurrentAuthorityFacts {
            campaign_id: freshness["campaignId"].as_str().unwrap().to_owned(),
            pvc_uid: freshness["pvcUid"].as_str().unwrap().to_owned(),
            volume_handle: freshness["volumeHandle"].as_str().unwrap().to_owned(),
            volume_generation: freshness["volumeGeneration"].as_str().unwrap().to_owned(),
            volume_enrollment_head_digest: volume_digest,
            receiver_enrollment_digest: enrollment_digest,
            process_activation_digest: activation_digest,
            ead_admission: freshness["eadAdmission"].clone(),
            current_start_kind: "NoPriorEnrollment".to_owned(),
            current_start_payload: Value::Null,
            current_start_envelope: Vec::new(),
            current_start_receipt: freshness_receipt.clone(),
            prior_revocation_envelope: None,
            prior_revocation_receipt: None,
            enrollment_envelope: Vec::new(),
            enrollment_receipt: enrollment_receipt.clone(),
            volume_envelope: Vec::new(),
            volume_receipt: volume_receipt.clone(),
            activation_envelope: Vec::new(),
            activation_receipt: activation_receipt.clone(),
            freshness_envelope: Vec::new(),
            freshness_receipt,
        },
    }
}

fn head(
    journal: &NativeStoreJournal,
    receipt: Option<&StoreAppendReceipt>,
    journal_id: &str,
) -> Value {
    receipt.map_or_else(
        || {
            let (device, inode) = journal.descriptor_identity();
            json!({
                "schemaVersion": HEAD_SCHEMA,
                "tag": "JournalHeadBinding",
                "journalId": journal_id,
                "fileIdentity": {"device": device, "inode": inode},
                "sequence": "0",
                "endOffset": "0",
                "headDigest": ZERO_SHA256,
            })
        },
        head_for_receipt,
    )
}

fn latest_receipt(journal: &mut NativeStoreJournal) -> Option<StoreAppendReceipt> {
    journal
        .descriptor_replay_snapshot()
        .expect("journal snapshot")
        .frames()
        .last()
        .map(|frame| frame.receipt().clone())
}

fn domain_digest_u32(domain: &str, value: &Value) -> String {
    let bytes = canonical(value);
    let mut preimage = Vec::new();
    preimage.extend_from_slice(domain.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    preimage.extend_from_slice(&bytes);
    sha256(&preimage)
}

struct OwnedReplayEntry {
    receipt: Value,
    payload: Vec<u8>,
    framed: Vec<u8>,
}

fn owned_replay_entries(journal: &mut NativeStoreJournal) -> Vec<OwnedReplayEntry> {
    let snapshot = journal
        .descriptor_replay_snapshot()
        .expect("descriptor replay snapshot");
    snapshot
        .frames()
        .iter()
        .map(|frame| {
            let payload = frame.payload().to_vec();
            let receipt = frame.receipt();
            let framed = encode_native_store_frame_v3(
                &payload,
                receipt.journal_id(),
                receipt.sequence().parse().expect("replay sequence"),
                receipt.previous_head_digest(),
            )
            .expect("reconstruct retained frame");
            assert_eq!(sha256(&framed), receipt.frame_digest());
            OwnedReplayEntry {
                receipt: receipt_value(receipt),
                payload,
                framed,
            }
        })
        .collect()
}

fn replay_refs(entries: &[OwnedReplayEntry]) -> Vec<RetainedStoreReplayEntryForParity<'_>> {
    entries
        .iter()
        .map(|entry| RetainedStoreReplayEntryForParity {
            receipt: &entry.receipt,
            payload_bytes: &entry.payload,
            framed_bytes: &entry.framed,
        })
        .collect()
}

fn positions_with_schema<'a>(entries: &'a [OwnedReplayEntry], schemas: &[&str]) -> Vec<&'a str> {
    entries
        .iter()
        .filter_map(|entry| {
            let value: Value = serde_json::from_slice(&entry.payload).expect("replayed JSON");
            schemas
                .contains(&value["schemaVersion"].as_str().expect("replayed schema"))
                .then(|| {
                    entry.receipt["sequence"]
                        .as_str()
                        .expect("receipt sequence")
                })
        })
        .collect()
}

fn bind_pre_recovery_inventories(plan: &mut Value, store: &mut TestStore) {
    let heads = [
        plan["preRecoveryEpisodesHead"].clone(),
        plan["preRecoveryCommandsHead"].clone(),
        plan["preRecoveryAuditHead"].clone(),
    ];
    let generation = plan["volumeGeneration"]
        .as_str()
        .expect("generation")
        .to_owned();
    let volume_head = plan["volumeEnrollmentHeadDigest"]
        .as_str()
        .expect("volume head digest")
        .to_owned();
    let scope = PreRecoveryInventoryScopeForParity {
        volume_generation: &generation,
        volume_enrollment_head_digest: &volume_head,
        pre_recovery_heads: &heads,
    };

    let mut observation_scan = PreRecoveryInventoryContentScanBudgetForParity::default();
    let command_inventory = observe_directory_snapshot(
        &store.inventories.command_bundles,
        Some(&mut observation_scan),
    )
    .expect("command bundle inventory snapshot");
    let ingress_inventory = observe_directory_snapshot(
        &store.inventories.ingress_bodies,
        Some(&mut observation_scan),
    )
    .expect("ingress body inventory snapshot");
    let mut content_scan = PreRecoveryInventoryContentScanBudgetForParity::default();
    let immutable = physical_store_replay_inventory_root(
        PreRecoveryInventoryCategoryForParity::ImmutableBundles,
        &scope,
        command_inventory,
        &mut content_scan,
    )
    .expect("immutable bundle inventory root");
    let ingress = physical_store_replay_inventory_root(
        PreRecoveryInventoryCategoryForParity::IngressBodies,
        &scope,
        ingress_inventory,
        &mut content_scan,
    )
    .expect("ingress body inventory root");

    let mut audit_entries = owned_replay_entries(&mut store.audit);
    let mut episode_entries = owned_replay_entries(&mut store.episodes);
    let mut retained = Vec::with_capacity(audit_entries.len() + episode_entries.len());
    retained.append(&mut audit_entries);
    retained.append(&mut episode_entries);
    let retained_refs = replay_refs(&retained);
    let handler_positions = positions_with_schema(
        &retained,
        &[
            V3Schema::HandlerClosed.version(),
            V3Schema::ClientDeathAttested.version(),
        ],
    );
    let boundary_positions =
        positions_with_schema(&retained, &[V3Schema::EpisodeBoundary.version()]);
    let closures = build_pre_recovery_journal_inventory_root_for_parity(
        PreRecoveryInventoryCategoryForParity::HandlerClosures,
        &scope,
        &retained_refs,
        &handler_positions,
    )
    .expect("handler closure pre-recovery inventory root");
    let boundaries = build_pre_recovery_journal_inventory_root_for_parity(
        PreRecoveryInventoryCategoryForParity::EpisodeBoundaries,
        &scope,
        &retained_refs,
        &boundary_positions,
    )
    .expect("episode boundary pre-recovery inventory root");

    enforce_pre_recovery_embedded_inventory_cap_for_parity(
        PreRecoveryEmbeddedInventoryCategorySizes {
            immutable_bundles: canonical(&immutable.preimage).len(),
            ingress_bodies: canonical(&ingress.preimage).len(),
            handler_closures: canonical(&closures.preimage).len(),
            episode_boundaries: canonical(&boundaries.preimage).len(),
        },
    )
    .expect("pre-recovery embedded inventory cap");

    for (preimage_field, root_field, built) in [
        (
            "preRecoveryImmutableBundlesInventory",
            "preRecoveryImmutableBundleInventoryRoot",
            immutable,
        ),
        (
            "preRecoveryIngressBodiesInventory",
            "preRecoveryIngressBodyInventoryRoot",
            ingress,
        ),
        (
            "preRecoveryHandlerClosuresInventory",
            "preRecoveryHandlerClosureInventoryRoot",
            closures,
        ),
        (
            "preRecoveryEpisodeBoundariesInventory",
            "preRecoveryEpisodeBoundaryInventoryRoot",
            boundaries,
        ),
    ] {
        plan[preimage_field] = built.preimage;
        plan[root_field] = Value::String(built.root_digest);
    }
}

fn plan_base(store: &mut TestStore, lifecycle: &TestLifecycle, seed: &str) -> Value {
    let authority = latest_receipt(&mut store.authority);
    let episodes = latest_receipt(&mut store.episodes);
    let commands = latest_receipt(&mut store.commands);
    let audit = latest_receipt(&mut store.audit);
    let mut plan = json!({
        "schemaVersion": V3Schema::RecoveryPlan.version(),
        "planId": sha256(format!("plan-{seed}").as_bytes()),
        "campaignId": lifecycle.facts.campaign_id,
        "pvcUid": lifecycle.facts.pvc_uid,
        "volumeHandle": lifecycle.facts.volume_handle,
        "volumeGeneration": lifecycle.facts.volume_generation,
        "volumeEnrollmentHeadDigest": lifecycle.facts.volume_enrollment_head_digest,
        "newReceiverEnrollmentDigest": lifecycle.facts.receiver_enrollment_digest,
        "newProcessActivationDigest": lifecycle.facts.process_activation_digest,
        "preRecoveryAuthorityHead": head(&store.authority, authority.as_ref(), AUTHORITY_JOURNAL_ID),
        "preRecoveryEpisodesHead": head(&store.episodes, episodes.as_ref(), EPISODE_JOURNAL_ID),
        "preRecoveryCommandsHead": head(&store.commands, commands.as_ref(), COMMAND_JOURNAL_ID),
        "preRecoveryAuditHead": head(&store.audit, audit.as_ref(), AUDIT_JOURNAL_ID),
        "preRecoveryImmutableBundleInventoryRoot": ZERO_SHA256,
        "preRecoveryIngressBodyInventoryRoot": ZERO_SHA256,
        "preRecoveryHandlerClosureInventoryRoot": ZERO_SHA256,
        "preRecoveryEpisodeBoundaryInventoryRoot": ZERO_SHA256,
        "orderedIntents": [],
    });
    bind_pre_recovery_inventories(&mut plan, store);
    plan
}

fn authority_element(lifecycle: &TestLifecycle, repair_seed: &str) -> Value {
    let candidate = current_admission_candidate(
        &lifecycle.facts,
        &lifecycle.facts.volume_enrollment_head_digest,
    );
    json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": "RecoveryPlanElement",
        "repairId": sha256(repair_seed.as_bytes()),
        "kind": candidate.kind,
        "targetIdentity": candidate.target_identity,
        "expectedPriorReceipt": null,
        "plannedDependency": null,
        "expectedHead": null,
        "observedTargetBytesSha256": null,
        "intendedLegalDisposition": candidate.intended_disposition,
    })
}

fn append_authority_plan(
    store: &mut TestStore,
    lifecycle: &TestLifecycle,
    seed: &str,
) -> (Value, StoreAppendReceipt) {
    let mut plan = plan_base(store, lifecycle, seed);
    plan["orderedIntents"] = Value::Array(vec![authority_element(
        lifecycle,
        &format!("repair-{seed}"),
    )]);
    let bytes = canonical(&plan);
    parse_v3_artifact_for_parity(&bytes, V3Schema::RecoveryPlan).expect("authority-only old plan");
    let receipt = store
        .audit
        .append_and_sync(&bytes)
        .expect("old plan append");
    (plan, receipt)
}

fn canonical_bytes_value(bytes: &[u8]) -> Value {
    json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": "CanonicalBytes",
        "bytesBase64": BASE64.encode(bytes),
        "byteLength": bytes.len().to_string(),
        "sha256": sha256(bytes),
    })
}

fn plan_only_reconciliation_element(
    plan: &Value,
    repair_id: &str,
    historical: &OrderedHistoricalFrontier,
) -> Value {
    assert_eq!(historical.phase, HistoricalPhase::PlanOnly);
    let disposition = json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": "HistoricalNoOpProven",
        "kind": "ReconcileIncompleteRecoveryArtifact",
    });
    let replay_heads = json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": "HistoricalPreRecoveryHeadVector",
        "authorityHead": plan["preRecoveryAuthorityHead"],
        "episodesHead": plan["preRecoveryEpisodesHead"],
        "commandsHead": plan["preRecoveryCommandsHead"],
        "auditHead": plan["preRecoveryAuditHead"],
    });
    let replay_evidence = json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": "PlanOnlyReplayAbsenceEvidence",
        "historicalPlanId": historical.historical_plan_id,
        "historicalRepairId": historical.historical_repair_id,
        "historicalArtifactReceipt": receipt_value(&historical.locator),
        "preRecoveryHeads": replay_heads,
        "auditSuffixReceipts": [],
        "matchingIntentReceipt": null,
    });
    let historical_disposition_digest = domain_digest_u64(
        HISTORICAL_DISPOSITION_DOMAIN,
        &historical.intended_disposition,
    );
    let reconciliation_payload = json!({
        "schemaVersion": V3Schema::HistoricalRecoveryReconciled.version(),
        "tag": "HistoricalRecoveryReconciled",
        "planId": plan["planId"],
        "campaignId": plan["campaignId"],
        "pvcUid": plan["pvcUid"],
        "volumeHandle": plan["volumeHandle"],
        "volumeGeneration": plan["volumeGeneration"],
        "volumeEnrollmentHeadDigest": plan["volumeEnrollmentHeadDigest"],
        "newReceiverEnrollmentDigest": plan["newReceiverEnrollmentDigest"],
        "newProcessActivationDigest": plan["newProcessActivationDigest"],
        "currentAuthorityHeadDigest": plan["preRecoveryAuthorityHead"]["headDigest"],
        "repairId": repair_id,
        "kind": "ReconcileIncompleteRecoveryArtifact",
        "historicalArtifactReceipt": receipt_value(&historical.locator),
        "historicalPlanId": historical.historical_plan_id,
        "historicalRecoveryPlanReceipt": receipt_value(&historical.historical_plan_receipt),
        "historicalRepairId": historical.historical_repair_id,
        "historicalKind": historical.historical_kind,
        "historicalPhase": historical.phase.as_str(),
        "historicalIntentReceipt": null,
        "historicalEffect": null,
        "historicalCompletionReceipt": null,
        "historicalCompletionResultTag": null,
        "historicalInventoryReceipts": [],
        "historicalAuditHead": plan["preRecoveryAuditHead"],
        "historicalIntendedDisposition": historical.intended_disposition,
        "historicalIntendedDispositionSha256": historical_disposition_digest,
        "reconciliationDisposition": disposition,
        "proofReason": null,
        "replayEvidence": replay_evidence,
    });
    let reconciliation_bytes = canonical(&reconciliation_payload);
    parse_v3_artifact_for_parity(
        &reconciliation_bytes,
        V3Schema::HistoricalRecoveryReconciled,
    )
    .expect("planned historical reconciliation payload");
    let target = json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": "IncompleteRecoveryArtifactTarget",
        "kind": "ReconcileIncompleteRecoveryArtifact",
        "historicalPlanId": historical.historical_plan_id,
        "historicalRecoveryPlanReceipt": receipt_value(&historical.historical_plan_receipt),
        "historicalRepairId": historical.historical_repair_id,
        "historicalKind": historical.historical_kind,
        "historicalPhase": historical.phase.as_str(),
        "historicalIntentReceipt": null,
        "historicalEffect": null,
        "historicalCompletionReceipt": null,
        "historicalCompletionResultTag": null,
        "historicalInventoryReceipts": [],
        "historicalAuditHead": plan["preRecoveryAuditHead"],
        "proofReason": null,
        "reconciliationAppendRecipe": {
            "schemaVersion": NESTED_SCHEMA,
            "tag": "EffectAuditAppendRecipe",
            "journalId": AUDIT_JOURNAL_ID,
            "payloadSchemaVersion": V3Schema::HistoricalRecoveryReconciled.version(),
            "payloadBytes": canonical_bytes_value(&reconciliation_bytes),
            "predecessorSource": {
                "schemaVersion": NESTED_SCHEMA,
                "tag": "CurrentRepairIntent",
                "planId": plan["planId"],
                "repairId": repair_id,
                "kind": "ReconcileIncompleteRecoveryArtifact",
            },
        },
    });
    json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": "RecoveryPlanElement",
        "repairId": repair_id,
        "kind": "ReconcileIncompleteRecoveryArtifact",
        "targetIdentity": target,
        "expectedPriorReceipt": null,
        "plannedDependency": null,
        "expectedHead": null,
        "observedTargetBytesSha256": null,
        "intendedLegalDisposition": disposition,
    })
}

fn append_reconciliation_plan(
    store: &mut TestStore,
    lifecycle: &TestLifecycle,
    historical: &OrderedHistoricalFrontier,
    seed: &str,
) -> (Value, StoreAppendReceipt) {
    let mut plan = plan_base(store, lifecycle, seed);
    let reconciliation_id = sha256(format!("reconciliation-{seed}").as_bytes());
    plan["orderedIntents"] = Value::Array(vec![
        plan_only_reconciliation_element(&plan, &reconciliation_id, historical),
        authority_element(lifecycle, &format!("authority-{seed}")),
    ]);
    let bytes = canonical(&plan);
    parse_v3_artifact_for_parity(&bytes, V3Schema::RecoveryPlan)
        .expect("new exact historical reconciliation plan");
    let receipt = store
        .audit
        .append_and_sync(&bytes)
        .expect("reconciliation plan append");
    (plan, receipt)
}

fn intent_for_row(plan: &Value, plan_receipt: &StoreAppendReceipt, index: usize) -> Value {
    let row = &plan["orderedIntents"][index];
    let operation = if row["kind"] == "ReconcileIncompleteRecoveryArtifact" {
        json!({
            "schemaVersion": NESTED_SCHEMA,
            "tag": "ReconcileIncompleteRecoveryArtifactOperation",
            "kind": row["kind"],
            "targetIdentity": row["targetIdentity"],
            "intendedLegalDisposition": row["intendedLegalDisposition"],
            "newRecoveryPlanReceipt": receipt_value(plan_receipt),
            "proofReason": row["targetIdentity"]["proofReason"],
            "reconciliationAppendRecipe": row["targetIdentity"]["reconciliationAppendRecipe"],
            "effectClass": "JournalAppend",
            "requiredFsyncPlan": [],
        })
    } else {
        json!({
            "schemaVersion": NESTED_SCHEMA,
            "tag": "ReconcileAuthorityPrerequisiteOperation",
            "kind": row["kind"],
            "targetIdentity": row["targetIdentity"],
            "intendedLegalDisposition": row["intendedLegalDisposition"],
            "effectClass": "VerifyOnly",
            "appendExpectation": null,
            "forbidSigning": true,
            "forbidKeyCreation": true,
            "forbidTokenCreation": true,
            "requiredFsyncPlan": [],
        })
    };
    json!({
        "schemaVersion": V3Schema::RepairIntent.version(),
        "planId": plan["planId"],
        "recoveryPlanReceipt": receipt_value(plan_receipt),
        "repairId": row["repairId"],
        "kind": row["kind"],
        "targetIdentity": row["targetIdentity"],
        "expectedPriorReceipt": row["expectedPriorReceipt"],
        "plannedDependency": row["plannedDependency"],
        "resolvedDependency": null,
        "expectedHead": row["expectedHead"],
        "observedTargetBytesSha256": row["observedTargetBytesSha256"],
        "intendedLegalDisposition": row["intendedLegalDisposition"],
        "operationParameters": operation,
    })
}

fn append_intent(
    store: &mut TestStore,
    plan: &Value,
    plan_receipt: &StoreAppendReceipt,
    index: usize,
) -> (Value, StoreAppendReceipt) {
    let intent = intent_for_row(plan, plan_receipt, index);
    let bytes = canonical(&intent);
    parse_v3_artifact_for_parity(&bytes, V3Schema::RepairIntent).expect("exact repair intent");
    let receipt = store
        .audit
        .append_and_sync(&bytes)
        .expect("repair intent append");
    (intent, receipt)
}

fn empty_fsync_vector() -> Value {
    json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": "RequiredFsyncReceiptVector",
        "items": [],
        "itemCount": "0",
        "vectorSha256": domain_digest_u32(
            "cortexkit-chaos-aimock-required-fsync-vector/v1",
            &Value::Array(Vec::new()),
        ),
    })
}

fn append_applied_completion(
    store: &mut TestStore,
    plan: &Value,
    plan_receipt: &StoreAppendReceipt,
    intent_receipt: &StoreAppendReceipt,
    effect_receipt: &StoreAppendReceipt,
) -> StoreAppendReceipt {
    let row = &plan["orderedIntents"][0];
    let recipe = &row["targetIdentity"]["reconciliationAppendRecipe"];
    let expectation = json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": "JournalAppendExpectation",
        "journalId": AUDIT_JOURNAL_ID,
        "payloadSchemaVersion": recipe["payloadSchemaVersion"],
        "payloadBytes": recipe["payloadBytes"],
        "priorReceipt": receipt_value(intent_receipt),
        "genesisJournal": false,
        "priorHead": head_for_receipt(intent_receipt),
    });
    let completion = json!({
        "schemaVersion": V3Schema::RepairCompletion.version(),
        "planId": plan["planId"],
        "recoveryPlanReceipt": receipt_value(plan_receipt),
        "repairId": row["repairId"],
        "repairIntentReceipt": receipt_value(intent_receipt),
        "result": {
            "schemaVersion": NESTED_SCHEMA,
            "tag": "Applied",
            "resultingReceipt": {
                "schemaVersion": NESTED_SCHEMA,
                "tag": "JournalAppliedEffectReceipt",
                "appendExpectation": expectation,
                "storeAppendReceipt": receipt_value(effect_receipt),
            },
            "resultingDisposition": row["intendedLegalDisposition"],
            "requiredFsyncReceiptVector": empty_fsync_vector(),
        },
    });
    let bytes = canonical(&completion);
    parse_v3_artifact_for_parity(&bytes, V3Schema::RepairCompletion)
        .expect("exact Applied completion");
    store
        .audit
        .append_and_sync(&bytes)
        .expect("Applied completion append")
}

fn append_noop_completion(
    store: &mut TestStore,
    plan: &Value,
    plan_receipt: &StoreAppendReceipt,
    row_index: usize,
    intent_receipt: &StoreAppendReceipt,
) -> StoreAppendReceipt {
    let row = &plan["orderedIntents"][row_index];
    let completion = json!({
        "schemaVersion": V3Schema::RepairCompletion.version(),
        "planId": plan["planId"],
        "recoveryPlanReceipt": receipt_value(plan_receipt),
        "repairId": row["repairId"],
        "repairIntentReceipt": receipt_value(intent_receipt),
        "result": {
            "schemaVersion": NESTED_SCHEMA,
            "tag": "NoOp",
            "priorTargetReceipt": null,
            "priorTargetDigest": null,
            "priorTargetHead": null,
            "intendedDisposition": row["intendedLegalDisposition"],
            "proofReason": "AlreadyAtExactDisposition",
        },
    });
    let bytes = canonical(&completion);
    parse_v3_artifact_for_parity(&bytes, V3Schema::RepairCompletion)
        .expect("exact NoOp completion");
    store
        .audit
        .append_and_sync(&bytes)
        .expect("NoOp completion append")
}

fn append_empty_inventories(
    store: &mut TestStore,
    plan: &Value,
    plan_receipt: &StoreAppendReceipt,
) -> Vec<StoreAppendReceipt> {
    let authority = latest_receipt(&mut store.authority).expect("authority head");
    let audit = latest_receipt(&mut store.audit).expect("audit head");
    let heads = json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": "SourceJournalPrefixHeads",
        "authority": receipt_value(&authority),
        "episodes": null,
        "commands": null,
        "audit": receipt_value(&audit),
    });
    let mut receipts = Vec::new();
    for category in [
        "ImmutableBundles",
        "IngressBodies",
        "HandlerClosures",
        "EpisodeBoundaries",
    ] {
        let inventory = json!({
            "schemaVersion": V3Schema::RecoveryInventory.version(),
            "planId": plan["planId"],
            "recoveryPlanReceipt": receipt_value(plan_receipt),
            "category": category,
            "items": [],
            "itemCount": "0",
            "totalByteLength": "0",
            "itemVectorDigest": domain_digest_u32(
                "cortexkit-chaos-aimock-recovery-inventory-items/v1",
                &Value::Array(Vec::new()),
            ),
            "sourceJournalPrefixHeads": heads,
        });
        let bytes = canonical(&inventory);
        parse_v3_artifact_for_parity(&bytes, V3Schema::RecoveryInventory)
            .expect("exact empty recovery inventory");
        receipts.push(
            store
                .audit
                .append_and_sync(&bytes)
                .expect("inventory append"),
        );
    }
    receipts
}

fn append_reconciliation_prefix(
    store: &mut TestStore,
    plan: &Value,
    plan_receipt: &StoreAppendReceipt,
    phase: HistoricalPhase,
) {
    if phase == HistoricalPhase::PlanOnly {
        return;
    }
    let (_, intent_receipt) = append_intent(store, plan, plan_receipt, 0);
    if phase == HistoricalPhase::IntentWithoutEffect {
        return;
    }
    let effect_bytes = canonical_bytes(
        &plan["orderedIntents"][0]["targetIdentity"]["reconciliationAppendRecipe"]["payloadBytes"],
    )
    .expect("reconciliation payload bytes");
    let effect_receipt = store
        .audit
        .append_and_sync(&effect_bytes)
        .expect("effect append");
    if phase == HistoricalPhase::EffectWithoutCompletion {
        return;
    }
    append_applied_completion(store, plan, plan_receipt, &intent_receipt, &effect_receipt);
    if phase == HistoricalPhase::CompletionWithoutInventories {
        return;
    }
    let (_, authority_intent) = append_intent(store, plan, plan_receipt, 1);
    append_noop_completion(store, plan, plan_receipt, 1, &authority_intent);
    let _ = append_empty_inventories(store, plan, plan_receipt);
}

fn blocked(result: RecoveryCompilerResult) -> CompilerBlockedResult {
    match result {
        RecoveryCompilerResult::Blocked(value) => value,
        RecoveryCompilerResult::Success(_) => panic!("unanchored compiler returned a plan"),
    }
}

/// Every payload a blocked compile computes must reach the error its consumer returns.
///
/// WITHOUT THIS TEST THE DIAGNOSTICS ARE UNFALSIFIABLE. The blocked arm previously formatted the
/// blocker list alone and discarded four computed payloads, and nothing noticed -- no test asserted
/// the error's contents, so the drop was invisible to every gate. Restoring them without pinning
/// them would leave the next silent drop equally invisible.
///
/// The assertions name each payload separately rather than matching one whole string, so a change
/// that drops exactly one of them fails by naming that one instead of producing a diff nobody
/// reads.
#[test]
fn blocked_compile_description_carries_every_computed_payload() {
    let blocked = CompilerBlockedResult {
        blockers: vec![CompilerBlocker::CurrentStatePlanningNotImplemented {
            journal_id: "journal-7".to_owned(),
        }],
        // Left EMPTY deliberately. Building an OrderedHistoricalFrontier needs several
        // StoreAppendReceipts and no fixture exists for one, so the cost of populating it here
        // would exceed what it proves -- and what it would prove is already covered: the exact-set
        // dead-code baseline fails if repair_index or target_identity stops being read. This arm
        // instead pins the empty rendering, so the field is still shown to reach the string.
        compiled_frontiers: Vec::new(),
        blocked_frontiers: vec![CompilerBlockedOnExternalAbsenceProof {
            historical_plan_id: "plan-2".to_owned(),
            historical_repair_id: "repair-3".to_owned(),
            historical_kind: "CopyOnly".to_owned(),
            reason: "external absence proof unavailable",
        }],
        current_repairs: vec![CurrentRepairCandidate {
            kind: "ReconcileIncompleteRecoveryArtifact",
            target_identity: json!({"identity": "current-target"}),
            intended_disposition: json!({"disposition": "Reconciled"}),
            plan_bindings: json!({}),
        }],
        observation: AtomicObservationSummary {
            heads: BTreeMap::from([
                ("head-a".to_owned(), json!(1)),
                ("head-b".to_owned(), json!(2)),
            ]),
        },
    };

    let described = describe_blocked_compile(&blocked);

    // The stable code, which is what a log filter matches on.
    assert!(
        described.contains("CurrentStatePlanningNotImplemented"),
        "blocker code missing: {described}",
    );
    // The blocked frontier's identity AND its reason -- the reason is the difference between
    // naming the failure and explaining it.
    assert!(
        described.contains("plan-2/repair-3/CopyOnly: external absence proof unavailable"),
        "blocked frontier reason missing: {described}",
    );
    // The compiled-frontier section is present even when empty, so a reader can tell "none
    // compiled" from "the section was dropped".
    assert!(
        described.contains("compiled frontiers []"),
        "compiled frontier section missing: {described}",
    );
    assert!(
        described.contains("current-target"),
        "current repair target missing: {described}",
    );
    // The observation is summarised by count rather than dumped; two heads must read as two.
    assert!(
        described.contains("observed heads 2"),
        "observation head count missing: {described}",
    );
}

#[test]
fn compiler_blocker_code_emitter_audit_is_complete() {
    let source = include_str!("aimock_v3_recovery_compiler.rs");
    for code in COMPILER_BLOCKER_CODES {
        assert!(
            source.contains(&format!("CompilerBlocker::{code}")),
            "missing production emitter for {code}",
        );
    }
    let representatives = [
        CompilerBlocker::UnanchoredTestOnly,
        CompilerBlocker::SealSemanticValidationNotImplemented {
            plan_id: "p".to_owned(),
        },
        CompilerBlocker::CurrentStatePlanningNotImplemented {
            journal_id: "j".to_owned(),
        },
        CompilerBlocker::ExternalAbsenceProofUnavailable {
            historical_plan_id: "p".to_owned(),
            historical_repair_id: "r".to_owned(),
            historical_kind: "k".to_owned(),
        },
    ];
    assert_eq!(
        representatives.map(|blocker| blocker.code()),
        COMPILER_BLOCKER_CODES,
    );
}

#[test]
fn exact_descriptor_replay_blocks_plan_output_and_retains_one_authority_candidate() {
    let mut store = TestStore::new("blocked-root");
    let lifecycle = append_lifecycle(&mut store, "first");
    let result =
        blocked(compile_recovery_unanchored_test_only(store.issue()).expect("read-only compile"));
    assert_eq!(result.blockers, vec![CompilerBlocker::UnanchoredTestOnly]);
    assert!(result.compiled_frontiers.is_empty());
    assert!(result.blocked_frontiers.is_empty());
    assert_eq!(result.current_repairs.len(), 1);
    assert_eq!(
        result.current_repairs[0].kind,
        "ReconcileAuthorityPrerequisite"
    );
    assert_eq!(
        result.current_repairs[0].target_identity["prerequisite"]["admission"],
        lifecycle.facts.ead_admission
    );
    assert_eq!(result.observation.heads.len(), 4);
    assert_eq!(
        result.current_repairs[0].plan_bindings["newReceiverEnrollmentDigest"],
        lifecycle.facts.receiver_enrollment_digest,
    );
}

#[test]
fn plan_only_history_uses_real_plan_receipt_and_generated_kind_order() {
    let mut store = TestStore::new("plan-only");
    let lifecycle = append_lifecycle(&mut store, "first");
    let (plan, receipt) = append_authority_plan(&mut store, &lifecycle, "old");
    let result =
        blocked(compile_recovery_unanchored_test_only(store.issue()).expect("classify plan-only"));
    assert_eq!(result.compiled_frontiers.len(), 1);
    let row = &result.compiled_frontiers[0];
    assert_eq!(row.phase, HistoricalPhase::PlanOnly);
    assert_eq!(receipt_key(&row.locator), receipt_key(&receipt));
    assert_eq!(row.historical_plan_id, plan["planId"]);
    assert_eq!(
        row.historical_repair_id,
        plan["orderedIntents"][0]["repairId"]
    );
    assert_eq!(row.historical_kind, "ReconcileAuthorityPrerequisite");
    assert_eq!(kind_ordinal(&row.historical_kind).unwrap(), 16);
    assert!(
        result
            .blockers
            .contains(&CompilerBlocker::UnanchoredTestOnly)
    );
}

#[test]
fn recovery_plan_inventory_roots_bind_real_replayed_files_and_canonical_heads() {
    let mut store = TestStore::new("real-inventory-roots");
    let lifecycle = append_lifecycle(&mut store, "real-inventory-roots");
    let bundle_name = format!("{}.json", sha256(b"real-command-bundle"));
    let bundle_path = store
        ._root
        .0
        .join("store/command-bundles/sha256")
        .join(bundle_name);
    fs::write(&bundle_path, b"real command bundle bytes").expect("command bundle");
    fs::set_permissions(&bundle_path, fs::Permissions::from_mode(0o640)).expect("bundle mode");
    let body_name = format!("1-{}.bin", sha256(b"real-ingress-body"));
    let body_path = store._root.0.join("store/ingress-bodies").join(body_name);
    fs::write(&body_path, b"real ingress body bytes").expect("ingress body");
    fs::set_permissions(&body_path, fs::Permissions::from_mode(0o640)).expect("body mode");

    let (plan, _) = append_authority_plan(&mut store, &lifecycle, "real-inventory-roots");
    for (preimage_field, root_field, category) in [
        (
            "preRecoveryImmutableBundlesInventory",
            "preRecoveryImmutableBundleInventoryRoot",
            PreRecoveryInventoryCategoryForParity::ImmutableBundles,
        ),
        (
            "preRecoveryIngressBodiesInventory",
            "preRecoveryIngressBodyInventoryRoot",
            PreRecoveryInventoryCategoryForParity::IngressBodies,
        ),
        (
            "preRecoveryHandlerClosuresInventory",
            "preRecoveryHandlerClosureInventoryRoot",
            PreRecoveryInventoryCategoryForParity::HandlerClosures,
        ),
        (
            "preRecoveryEpisodeBoundariesInventory",
            "preRecoveryEpisodeBoundaryInventoryRoot",
            PreRecoveryInventoryCategoryForParity::EpisodeBoundaries,
        ),
    ] {
        let root = validate_pre_recovery_inventory_root_preimage_for_parity(
            &plan[preimage_field],
            Some(category),
        )
        .expect("computed inventory root preimage");
        assert_eq!(plan[root_field].as_str(), Some(root.as_str()));
        let heads = plan[preimage_field]["preRecoveryHeads"]
            .as_array()
            .expect("canonical pre-recovery head vector");
        assert_eq!(
            heads
                .iter()
                .map(|head| head["journalId"].as_str().unwrap())
                .collect::<Vec<_>>(),
            vec![EPISODE_JOURNAL_ID, COMMAND_JOURNAL_ID, AUDIT_JOURNAL_ID]
        );
    }
    assert_eq!(
        plan["preRecoveryImmutableBundlesInventory"]["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        plan["preRecoveryIngressBodiesInventory"]["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_ne!(
        plan["preRecoveryImmutableBundlesInventory"]["items"][0]["contentIdentity"]["contentSha256"],
        Value::String(sha256(b"undefined"))
    );
    assert_eq!(
        plan["preRecoveryImmutableBundlesInventory"]["items"][0]["contentIdentity"]["contentSha256"],
        Value::String(sha256(b"real command bundle bytes"))
    );
    assert_eq!(
        plan["preRecoveryIngressBodiesInventory"]["items"][0]["contentIdentity"]["contentSha256"],
        Value::String(sha256(b"real ingress body bytes"))
    );
}

#[test]
fn five_real_reconciliation_prefixes_classify_exact_physical_frontiers() {
    let phases = [
        HistoricalPhase::PlanOnly,
        HistoricalPhase::IntentWithoutEffect,
        HistoricalPhase::EffectWithoutCompletion,
        HistoricalPhase::CompletionWithoutInventories,
        HistoricalPhase::InventoriesWithoutSeal,
    ];
    let mut executed = BTreeSet::new();
    for phase in phases {
        let mut store = TestStore::new(phase.as_str());
        let lifecycle = append_lifecycle(&mut store, "receiver-a");
        append_authority_plan(&mut store, &lifecycle, "a");
        let a_result =
            blocked(compile_recovery_unanchored_test_only(store.issue()).expect("classify A"));
        let a_frontier = a_result
            .compiled_frontiers
            .into_iter()
            .find(|row| row.historical_kind == "ReconcileAuthorityPrerequisite")
            .expect("A frontier");
        let (b_plan, b_receipt) =
            append_reconciliation_plan(&mut store, &lifecycle, &a_frontier, "b");
        append_reconciliation_prefix(&mut store, &b_plan, &b_receipt, phase);
        let c_result = blocked(
            compile_recovery_unanchored_test_only(store.issue()).expect("classify B prefix"),
        );
        assert!(
            c_result
                .blockers
                .contains(&CompilerBlocker::UnanchoredTestOnly)
        );
        let b_repair = b_plan["orderedIntents"][0]["repairId"].as_str().unwrap();
        let b = c_result
            .compiled_frontiers
            .iter()
            .find(|row| row.historical_repair_id == b_repair)
            .expect("B reconciliation frontier");
        assert_eq!(b.phase, phase);
        assert_eq!(b.historical_plan_receipt, b_receipt);
        assert_eq!(b.repair_index, 0);
        assert_eq!(b.historical_kind, "ReconcileIncompleteRecoveryArtifact");
        assert_eq!(
            b.historical_intent_receipt.is_some(),
            phase != HistoricalPhase::PlanOnly,
        );
        assert_eq!(
            b.historical_effect.is_some(),
            matches!(
                phase,
                HistoricalPhase::EffectWithoutCompletion
                    | HistoricalPhase::CompletionWithoutInventories
                    | HistoricalPhase::InventoriesWithoutSeal
            ),
        );
        assert_eq!(
            b.historical_completion_receipt.is_some(),
            matches!(
                phase,
                HistoricalPhase::CompletionWithoutInventories
                    | HistoricalPhase::InventoriesWithoutSeal
            ),
        );
        assert_eq!(
            b.historical_completion_result_tag.as_deref(),
            if matches!(
                phase,
                HistoricalPhase::CompletionWithoutInventories
                    | HistoricalPhase::InventoriesWithoutSeal
            ) {
                Some("Applied")
            } else {
                None
            },
        );
        assert_eq!(
            b.historical_inventory_receipts.is_empty(),
            phase != HistoricalPhase::InventoriesWithoutSeal,
        );
        assert!(b.proof_reason.is_none());
        assert_eq!(
            b.target_identity["historicalArtifactReceipt"],
            Value::Null,
            "the target cannot carry a future/current receipt field"
        );
        if matches!(
            phase,
            HistoricalPhase::EffectWithoutCompletion
                | HistoricalPhase::CompletionWithoutInventories
                | HistoricalPhase::InventoriesWithoutSeal
        ) {
            assert!(c_result.compiled_frontiers.iter().all(|row| {
                !(row.historical_plan_id == a_frontier.historical_plan_id
                    && row.historical_repair_id == a_frontier.historical_repair_id)
            }));
        } else {
            let a_position = c_result
                .compiled_frontiers
                .iter()
                .position(|row| row.historical_plan_id == a_frontier.historical_plan_id)
                .expect("unreconciled A remains");
            let b_position = c_result
                .compiled_frontiers
                .iter()
                .position(|row| row.historical_repair_id == b_repair)
                .expect("B remains");
            assert!(
                a_position < b_position,
                "nested locator edge orders A before B"
            );
        }
        assert!(executed.insert(phase.as_str()));
    }
    assert_eq!(executed.len(), 5);
}

#[test]
fn fresh_lifecycle_rotation_binds_only_the_new_receiver_and_no_resume_api_exists() {
    let mut store = TestStore::new("receiver-rotation");
    let old = append_lifecycle(&mut store, "old");
    let new = append_lifecycle(&mut store, "new");
    assert_ne!(
        old.facts.receiver_enrollment_digest,
        new.facts.receiver_enrollment_digest
    );
    assert_ne!(
        old.facts.process_activation_digest,
        new.facts.process_activation_digest
    );
    let result = blocked(
        compile_recovery_unanchored_test_only(store.issue()).expect("fresh lifecycle compile"),
    );
    assert_eq!(result.current_repairs.len(), 1);
    let target = &result.current_repairs[0].target_identity;
    assert_eq!(
        target["prerequisite"]["authorityAcknowledgementReceipt"],
        receipt_value(&new.facts.freshness_receipt)
    );
    assert_ne!(
        target["prerequisite"]["authorityAcknowledgementReceipt"],
        receipt_value(&old.facts.freshness_receipt)
    );
    assert!(
        result
            .blockers
            .contains(&CompilerBlocker::UnanchoredTestOnly)
    );
}

#[test]
fn os_random_ids_differ_without_affecting_descriptor_semantic_order() {
    let first = os_random_hex32().expect("first OS random ID");
    let second = os_random_hex32().expect("second OS random ID");
    assert_eq!(first.len(), 64);
    assert_eq!(second.len(), 64);
    assert_ne!(first, second);

    let mut store = TestStore::new("stable-order");
    let lifecycle = append_lifecycle(&mut store, "stable");
    append_authority_plan(&mut store, &lifecycle, "stable");
    let first_order =
        blocked(compile_recovery_unanchored_test_only(store.issue()).expect("first ordering"))
            .compiled_frontiers
            .into_iter()
            .map(|row| (row.historical_kind, receipt_key(&row.locator)))
            .collect::<Vec<_>>();
    let second_order =
        blocked(compile_recovery_unanchored_test_only(store.issue()).expect("second ordering"))
            .compiled_frontiers
            .into_iter()
            .map(|row| (row.historical_kind, receipt_key(&row.locator)))
            .collect::<Vec<_>>();
    assert_eq!(first_order, second_order);
}

fn assert_issue_or_compile_rejects(store: &mut TestStore) {
    match SchemaValidTestInputIssuer::issue(
        &mut store.authority,
        &mut store.episodes,
        &mut store.commands,
        &mut store.audit,
    ) {
        Err(_) => {}
        Ok(input) => assert!(compile_recovery_unanchored_test_only(input).is_err()),
    }
}

#[test]
fn real_descriptor_mutations_fail_closed_before_any_plan_can_escape() {
    let mut rejected = BTreeSet::new();

    {
        let mut store = TestStore::new("unknown-schema");
        append_lifecycle(&mut store, "unknown");
        store
            .audit
            .append_and_sync(br#"{"schemaVersion":"chaos.unknown/v1"}"#)
            .expect("unknown canonical payload append");
        assert_issue_or_compile_rejects(&mut store);
        rejected.insert("unknown-schema");
    }
    {
        let mut store = TestStore::new("wrong-role");
        let lifecycle = append_lifecycle(&mut store, "role");
        let mut plan = plan_base(&mut store, &lifecycle, "wrong-role");
        plan["orderedIntents"] = Value::Array(vec![authority_element(&lifecycle, "wrong-role")]);
        let bytes = canonical(&plan);
        parse_v3_artifact_for_parity(&bytes, V3Schema::RecoveryPlan)
            .expect("valid wrong-role plan");
        store
            .episodes
            .append_and_sync(&bytes)
            .expect("wrong-role append");
        assert_issue_or_compile_rejects(&mut store);
        rejected.insert("wrong-journal-role");
    }
    {
        let mut store = TestStore::new("duplicate-plan");
        let lifecycle = append_lifecycle(&mut store, "duplicate-plan");
        let (plan, _) = append_authority_plan(&mut store, &lifecycle, "duplicate");
        store
            .audit
            .append_and_sync(&canonical(&plan))
            .expect("duplicate plan append");
        assert_issue_or_compile_rejects(&mut store);
        rejected.insert("duplicate-plan-id");
    }
    {
        let mut store = TestStore::new("intent-plan-receipt");
        let lifecycle = append_lifecycle(&mut store, "intent-plan-receipt");
        let (plan, plan_receipt) = append_authority_plan(&mut store, &lifecycle, "intent-drift");
        let mut intent = intent_for_row(&plan, &plan_receipt, 0);
        intent["recoveryPlanReceipt"] = receipt_value(&lifecycle.facts.freshness_receipt);
        let bytes = canonical(&intent);
        parse_v3_artifact_for_parity(&bytes, V3Schema::RepairIntent)
            .expect("schema-valid wrong plan receipt intent");
        store
            .audit
            .append_and_sync(&bytes)
            .expect("wrong intent append");
        assert_issue_or_compile_rejects(&mut store);
        rejected.insert("intent-plan-receipt");
    }
    {
        let mut store = TestStore::new("duplicate-intent");
        let lifecycle = append_lifecycle(&mut store, "duplicate-intent");
        let (plan, plan_receipt) =
            append_authority_plan(&mut store, &lifecycle, "intent-duplicate");
        let (intent, _) = append_intent(&mut store, &plan, &plan_receipt, 0);
        store
            .audit
            .append_and_sync(&canonical(&intent))
            .expect("duplicate intent append");
        assert_issue_or_compile_rejects(&mut store);
        rejected.insert("duplicate-intent");
    }
    {
        let mut store = TestStore::new("completion-without-intent");
        let lifecycle = append_lifecycle(&mut store, "completion");
        let (plan, plan_receipt) = append_authority_plan(&mut store, &lifecycle, "completion");
        let row = &plan["orderedIntents"][0];
        let completion = json!({
            "schemaVersion": V3Schema::RepairCompletion.version(),
            "planId": plan["planId"],
            "recoveryPlanReceipt": receipt_value(&plan_receipt),
            "repairId": row["repairId"],
            "repairIntentReceipt": receipt_value(&plan_receipt),
            "result": {
                "schemaVersion": NESTED_SCHEMA,
                "tag": "NoOp",
                "priorTargetReceipt": null,
                "priorTargetDigest": null,
                "priorTargetHead": null,
                "intendedDisposition": row["intendedLegalDisposition"],
                "proofReason": "AlreadyAtExactDisposition",
            },
        });
        let bytes = canonical(&completion);
        parse_v3_artifact_for_parity(&bytes, V3Schema::RepairCompletion)
            .expect("schema-valid orphan completion");
        store
            .audit
            .append_and_sync(&bytes)
            .expect("orphan completion append");
        assert_issue_or_compile_rejects(&mut store);
        rejected.insert("completion-without-intent");
    }
    {
        let mut store = TestStore::new("duplicate-repair");
        let lifecycle = append_lifecycle(&mut store, "duplicate-repair");
        let mut plan = plan_base(&mut store, &lifecycle, "duplicate-repair");
        let row = authority_element(&lifecycle, "same-repair");
        plan["orderedIntents"] = Value::Array(vec![row.clone(), row]);
        store
            .audit
            .append_and_sync(&canonical(&plan))
            .expect("duplicate repair plan append");
        assert_issue_or_compile_rejects(&mut store);
        rejected.insert("duplicate-repair-id");
    }
    {
        let mut store = TestStore::new("kind-drift");
        let lifecycle = append_lifecycle(&mut store, "kind-drift");
        let (plan, plan_receipt) = append_authority_plan(&mut store, &lifecycle, "kind-drift");
        let mut intent = intent_for_row(&plan, &plan_receipt, 0);
        intent["kind"] = Value::String("RetainUnreferencedT0".to_owned());
        store
            .audit
            .append_and_sync(&canonical(&intent))
            .expect("kind-drift payload append");
        assert_issue_or_compile_rejects(&mut store);
        rejected.insert("kind-join");
    }
    {
        use std::io::Write;
        let mut store = TestStore::new("torn-frame");
        append_lifecycle(&mut store, "torn");
        let audit_path = store._root.0.join("store").join(AUDIT_JOURNAL_ID);
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(audit_path)
            .expect("audit raw descriptor");
        file.write_all(b"{\"torn\":true}").expect("torn suffix");
        file.sync_all().expect("torn suffix fsync");
        assert_issue_or_compile_rejects(&mut store);
        rejected.insert("malformed-torn-frame");
    }
    assert_eq!(rejected.len(), 9);
}

#[test]
fn generated_plan_identity_fields_reject_one_sided_divergence_by_name() {
    let catalog_fields = catalog().unwrap()["recoveryPlanIdentityFields"]
        .as_array()
        .unwrap();
    assert_eq!(
        catalog_fields
            .iter()
            .map(|field| field.as_str().unwrap())
            .collect::<Vec<_>>(),
        RECOVERY_PLAN_IDENTITY_FIELDS
    );
    let schema_properties =
        catalog().unwrap()["schemas"][V3Schema::RecoveryPlan.version()]["schema"]["properties"]
            .as_object()
            .unwrap();
    let mut plan = Map::new();
    for &field in RECOVERY_PLAN_IDENTITY_FIELDS {
        assert!(schema_properties.contains_key(field));
        plan.insert(field.to_owned(), Value::String(field.to_owned()));
    }
    let plan = Value::Object(plan);

    let mut missing = plan.clone();
    missing
        .as_object_mut()
        .unwrap()
        .remove("newProcessActivationDigest");
    let failure = assert_plan_identity_bindings(&plan, &missing, "test bindings").unwrap_err();
    assert!(failure.0.contains("newProcessActivationDigest"));

    let mut extra = plan.clone();
    extra.as_object_mut().unwrap().insert(
        "futureIdentityDigest".to_owned(),
        Value::String("one-sided".to_owned()),
    );
    let failure = assert_plan_identity_bindings(&plan, &extra, "test bindings").unwrap_err();
    assert!(failure.0.contains("futureIdentityDigest"));
}

#[test]
fn generated_kind_ordinal_is_catalog_derived_and_complete() {
    let generated = catalog().unwrap()["recoveryKinds"].as_array().unwrap();
    assert_eq!(generated.len(), 17);
    for (ordinal, kind) in generated.iter().enumerate() {
        assert_eq!(kind_ordinal(kind.as_str().unwrap()).unwrap(), ordinal);
    }
    assert_eq!(
        generated,
        catalog().unwrap()["schemas"][V3Schema::RecoveryPlan.version()]["schema"]["$defs"]
            ["RecoveryPlanElement"]["properties"]["kind"]["enum"]
            .as_array()
            .unwrap()
    );
}

#[test]
fn multi_plan_history_uses_physical_locator_order_before_current_repair() {
    let mut store = TestStore::new("multi-plan-order");
    let lifecycle = append_lifecycle(&mut store, "multi");
    let (first, _) = append_authority_plan(&mut store, &lifecycle, "first");
    let (second, _) = append_authority_plan(&mut store, &lifecycle, "second");
    let result = blocked(
        compile_recovery_unanchored_test_only(store.issue()).expect("multi-plan classification"),
    );
    let plans = result
        .compiled_frontiers
        .iter()
        .map(|row| row.historical_plan_id.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        plans,
        vec![
            first["planId"].as_str().unwrap(),
            second["planId"].as_str().unwrap()
        ]
    );
    assert_eq!(result.current_repairs.len(), 1);
}

fn generated_filesystem_plan(store: &mut TestStore, lifecycle: &TestLifecycle) -> Value {
    let mut generated = exact_sample(V3Schema::RecoveryPlan, "filesystem-row");
    let base = plan_base(store, lifecycle, "filesystem-row");
    for field in [
        "planId",
        "campaignId",
        "pvcUid",
        "volumeHandle",
        "volumeGeneration",
        "volumeEnrollmentHeadDigest",
        "newReceiverEnrollmentDigest",
        "newProcessActivationDigest",
        "preRecoveryAuthorityHead",
        "preRecoveryEpisodesHead",
        "preRecoveryCommandsHead",
        "preRecoveryAuditHead",
        "preRecoveryImmutableBundleInventoryRoot",
        "preRecoveryImmutableBundlesInventory",
        "preRecoveryIngressBodyInventoryRoot",
        "preRecoveryIngressBodiesInventory",
        "preRecoveryHandlerClosureInventoryRoot",
        "preRecoveryHandlerClosuresInventory",
        "preRecoveryEpisodeBoundaryInventoryRoot",
        "preRecoveryEpisodeBoundariesInventory",
    ] {
        generated[field] = base[field].clone();
    }
    for field in [
        "expectedPriorReceipt",
        "plannedDependency",
        "expectedHead",
        "observedTargetBytesSha256",
    ] {
        generated["orderedIntents"][0][field] = Value::Null;
    }
    generated["orderedIntents"]
        .as_array_mut()
        .unwrap()
        .push(authority_element(lifecycle, "filesystem-authority"));
    parse_v3_artifact_for_parity(&canonical(&generated), V3Schema::RecoveryPlan)
        .expect("schema-generated filesystem plan row");
    generated
}

#[test]
fn filesystem_intent_without_effect_is_separate_external_absence_blocker() {
    let mut store = TestStore::new("filesystem-absence");
    let lifecycle = append_lifecycle(&mut store, "filesystem");
    let plan = generated_filesystem_plan(&mut store, &lifecycle);
    let plan_bytes = canonical(&plan);
    let plan_receipt = store
        .audit
        .append_and_sync(&plan_bytes)
        .expect("filesystem plan append");
    let row = &plan["orderedIntents"][0];
    let mut intent = exact_sample(V3Schema::RepairIntent, "filesystem-intent");
    intent["planId"] = plan["planId"].clone();
    intent["recoveryPlanReceipt"] = receipt_value(&plan_receipt);
    for field in [
        "repairId",
        "kind",
        "targetIdentity",
        "expectedPriorReceipt",
        "plannedDependency",
        "expectedHead",
        "observedTargetBytesSha256",
        "intendedLegalDisposition",
    ] {
        intent[field] = row[field].clone();
    }
    intent["resolvedDependency"] = Value::Null;
    intent["operationParameters"]["kind"] = row["kind"].clone();
    intent["operationParameters"]["targetIdentity"] = row["targetIdentity"].clone();
    intent["operationParameters"]["intendedLegalDisposition"] =
        row["intendedLegalDisposition"].clone();
    let intent_bytes = canonical(&intent);
    parse_v3_artifact_for_parity(&intent_bytes, V3Schema::RepairIntent)
        .expect("schema-valid filesystem intent");
    store
        .audit
        .append_and_sync(&intent_bytes)
        .expect("filesystem intent append");
    let result = blocked(
        compile_recovery_unanchored_test_only(store.issue()).expect("blocked filesystem compile"),
    );
    assert_eq!(result.compiled_frontiers.len(), 1);
    assert_eq!(
        result.compiled_frontiers[0].historical_kind,
        "ReconcileAuthorityPrerequisite"
    );
    assert_eq!(result.blocked_frontiers.len(), 1);
    assert_eq!(
        result.blocked_frontiers[0].historical_plan_id,
        plan["planId"],
    );
    assert_eq!(
        result.blocked_frontiers[0].historical_repair_id,
        plan["orderedIntents"][0]["repairId"],
    );
    assert_eq!(
        result.blocked_frontiers[0].historical_kind,
        "ReconcileOrphanTemporary"
    );
    assert_eq!(
        result.blocked_frontiers[0].reason,
        "filesystem mutation absence requires the future live semantic proof"
    );
    assert!(
        result
            .blockers
            .contains(&CompilerBlocker::UnanchoredTestOnly)
    );
}

#[test]
fn later_lifecycle_records_invalidate_selected_freshness() {
    for (kind, schema, tag) in [
        (
            "ReceiverEnrollment",
            V3Schema::ReceiverEnrollment,
            "ReceiverEnrollment",
        ),
        (
            "ProcessActivation",
            V3Schema::ProcessActivation,
            "ProcessActivation",
        ),
        (
            "VolumeEnrollmentHeadAcknowledged",
            V3Schema::VolumeEnrollmentHead,
            "VolumeEnrollmentHead",
        ),
    ] {
        let mut store = TestStore::new(kind);
        append_lifecycle(&mut store, "current");
        let prior = latest_receipt(&mut store.authority).expect("current authority head");
        let later = exact_sample(schema, &format!("later-{kind}"));
        append_authority_record(&mut store.authority, kind, schema, tag, later, Some(&prior));
        assert_issue_or_compile_rejects(&mut store);
    }
}

#[test]
fn fixed_inventory_children_and_per_file_caps_fail_closed() {
    let root = TestRoot::new("fixed-child-rejection");
    let store_path = root.0.join("store");
    fs::create_dir(&store_path).unwrap();
    fs::set_permissions(&store_path, fs::Permissions::from_mode(0o750)).unwrap();
    for name in ["command-bundles", "ingress-bodies", "quarantine"] {
        fs::create_dir_all(store_path.join(name)).unwrap();
        fs::set_permissions(store_path.join(name), fs::Permissions::from_mode(0o750)).unwrap();
    }
    let store = VerifiedStoreDirectory::open(&store_path).unwrap();
    let owner = RequiredStoreOwner {
        uid: unsafe { libc::geteuid() },
        gid: unsafe { libc::getegid() },
    };
    assert!(FixedDirectoryCapabilities::open(&store, owner).is_err());

    let mut store = TestStore::new("oversize-command-bundle");
    let path = store._root.0.join(format!(
        "store/command-bundles/sha256/{}.json",
        sha256(b"oversize")
    ));
    fs::write(
        &path,
        vec![0_u8; crate::aimock_v3::MAX_COMMAND_BUNDLE_BYTES + 1],
    )
    .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    append_lifecycle(&mut store, "oversize");
    let mut budget = PreRecoveryInventoryContentScanBudgetForParity::default();
    let refusal = observe_directory_snapshot(&store.inventories.command_bundles, Some(&mut budget))
        .err()
        .expect("oversize command bundle must be refused before its content is read");
    assert!(
        refusal.0.contains("PreRecoveryInventoryPerFileCapExceeded"),
        "unexpected refusal: {refusal}",
    );

    let mut store = TestStore::new("oversize-ingress-body");
    let path = store._root.0.join(format!(
        "store/ingress-bodies/1-{}.bin",
        sha256(b"oversize")
    ));
    fs::write(
        &path,
        vec![0_u8; crate::aimock_v3::MAX_PROVIDER_BODY_BYTES + 1],
    )
    .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    append_lifecycle(&mut store, "oversize-ingress");
    let mut budget = PreRecoveryInventoryContentScanBudgetForParity::default();
    let refusal = observe_directory_snapshot(&store.inventories.ingress_bodies, Some(&mut budget))
        .err()
        .expect("oversize ingress body must be refused before its content is read");
    assert!(
        refusal.0.contains("PreRecoveryInventoryPerFileCapExceeded"),
        "unexpected refusal: {refusal}",
    );

    let mut store = TestStore::new("enrolled-entry-replacement");
    append_lifecycle(&mut store, "replacement");
    let ingress = store._root.0.join("store/ingress-bodies");
    fs::rename(&ingress, store._root.0.join("store/ingress-bodies-old")).unwrap();
    fs::create_dir(&ingress).unwrap();
    fs::set_permissions(&ingress, fs::Permissions::from_mode(0o750)).unwrap();
    assert!(store.inventories.assert_live().is_err());

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStringExt;
        let mut store = TestStore::new("non-utf8-entry");
        let invalid = std::ffi::OsString::from_vec(vec![0xff, b'x']);
        let invalid_path = store._root.0.join("store/quarantine").join(invalid);
        fs::write(&invalid_path, b"bounded").unwrap();
        fs::set_permissions(&invalid_path, fs::Permissions::from_mode(0o640)).unwrap();
        append_lifecycle(&mut store, "non-utf8");
        assert!(observe_directory_snapshot(&store.inventories.quarantine, None).is_err());
    }

    let mut store = TestStore::new("entry-replacement");
    append_lifecycle(&mut store, "replacement");
    let command_parent = store._root.0.join("store/command-bundles");
    fs::rename(
        &command_parent,
        store._root.0.join("store/command-bundles-old"),
    )
    .unwrap();
    fs::create_dir_all(command_parent.join("sha256")).unwrap();
    fs::set_permissions(&command_parent, fs::Permissions::from_mode(0o750)).unwrap();
    fs::set_permissions(
        command_parent.join("sha256"),
        fs::Permissions::from_mode(0o750),
    )
    .unwrap();
    assert!(store.inventories.assert_live().is_err());
}

fn append_unrelated_audit_frame(store: &mut TestStore, lifecycle: &TestLifecycle, seed: &str) {
    let _ = append_authority_plan(store, lifecycle, seed);
}

fn generated_same_audit_modes() -> Vec<(String, String)> {
    catalog().unwrap()["sameAuditRecoveryModes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|mode| {
            (
                mode["kind"].as_str().unwrap().to_owned(),
                mode["recipeField"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn labeled_payload(schema: V3Schema, seed: &str) -> (Value, Vec<u8>) {
    let value = json!({
        "schemaVersion": schema.version(),
        "testCaseDigest": sha256(seed.as_bytes()),
    });
    let payload = canonical(&value);
    (value, payload)
}

fn parsed_frame(
    schema: V3Schema,
    value: Value,
    payload: Vec<u8>,
    receipt: StoreAppendReceipt,
) -> ParsedFrame {
    ParsedFrame {
        schema,
        value,
        payload,
        receipt,
    }
}

fn effect_index(
    facts: &CurrentAuthorityFacts,
    audit_frames: Vec<ParsedFrame>,
    destination_journal: &str,
    destination_frames: Vec<ParsedFrame>,
    destination_head: Value,
) -> ReplayIndex {
    let mut frames = BTreeMap::from([
        (AUTHORITY_JOURNAL_ID.to_owned(), Vec::new()),
        (EPISODE_JOURNAL_ID.to_owned(), Vec::new()),
        (COMMAND_JOURNAL_ID.to_owned(), Vec::new()),
        (AUDIT_JOURNAL_ID.to_owned(), audit_frames),
    ]);
    if destination_journal != AUDIT_JOURNAL_ID {
        frames.insert(destination_journal.to_owned(), destination_frames);
    }
    let mut heads = BTreeMap::from([
        (AUTHORITY_JOURNAL_ID.to_owned(), Value::Null),
        (EPISODE_JOURNAL_ID.to_owned(), Value::Null),
        (COMMAND_JOURNAL_ID.to_owned(), Value::Null),
        (AUDIT_JOURNAL_ID.to_owned(), Value::Null),
    ]);
    heads.insert(destination_journal.to_owned(), destination_head);
    ReplayIndex {
        frames,
        rows: BTreeMap::new(),
        plans: BTreeMap::new(),
        current_authority: facts.clone(),
        sealed_plan_receipts: BTreeSet::new(),
        blocked_seal_plan_ids: BTreeSet::new(),
        unsupported_current_journals: BTreeSet::new(),
        heads,
    }
}

fn journal_row_and_intent(
    kind: &str,
    operation: Value,
    intent_receipt: &StoreAppendReceipt,
) -> (PlanRow, ParsedFrame) {
    let plan_id = sha256(format!("journal-plan-{kind}").as_bytes());
    let repair_id = sha256(format!("journal-repair-{kind}").as_bytes());
    let row = PlanRow {
        plan_id,
        plan_receipt: intent_receipt.clone(),
        plan_value: Value::Null,
        repair_index: 0,
        value: json!({
            "repairId": repair_id,
            "kind": kind,
            "intendedLegalDisposition": {
                "schemaVersion": NESTED_SCHEMA,
                "tag": "SyntheticDisposition",
                "kind": kind,
            },
        }),
    };
    let intent = ParsedFrame {
        schema: V3Schema::RepairIntent,
        value: json!({"operationParameters": operation}),
        payload: Vec::new(),
        receipt: intent_receipt.clone(),
    };
    (row, intent)
}

fn same_audit_row_and_intent(
    kind: &str,
    recipe_field: &str,
    payload_schema: V3Schema,
    payload: &[u8],
    intent_receipt: &StoreAppendReceipt,
) -> (PlanRow, ParsedFrame) {
    let plan_id = sha256(format!("same-audit-plan-{kind}").as_bytes());
    let repair_id = sha256(format!("same-audit-repair-{kind}").as_bytes());
    let recipe = json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": "EffectAuditAppendRecipe",
        "journalId": AUDIT_JOURNAL_ID,
        "payloadSchemaVersion": payload_schema.version(),
        "payloadBytes": canonical_bytes_value(payload),
        "predecessorSource": {
            "schemaVersion": NESTED_SCHEMA,
            "tag": "CurrentRepairIntent",
            "planId": plan_id,
            "repairId": repair_id,
            "kind": kind,
        },
    });
    let mut operation = Map::new();
    operation.insert(
        "effectClass".to_owned(),
        Value::String("JournalAppend".to_owned()),
    );
    operation.insert(recipe_field.to_owned(), recipe);
    let row_value = json!({
        "repairId": repair_id,
        "kind": kind,
        "intendedLegalDisposition": {
            "schemaVersion": NESTED_SCHEMA,
            "tag": "SyntheticDisposition",
            "kind": kind,
        },
    });
    let row = PlanRow {
        plan_id: plan_id.clone(),
        plan_receipt: intent_receipt.clone(),
        plan_value: Value::Null,
        repair_index: 0,
        value: row_value,
    };
    let intent = ParsedFrame {
        schema: V3Schema::RepairIntent,
        value: json!({"operationParameters": Value::Object(operation)}),
        payload: Vec::new(),
        receipt: intent_receipt.clone(),
    };
    (row, intent)
}

#[test]
fn generated_same_audit_families_share_exact_coordinate_conflict_rules() {
    let modes = generated_same_audit_modes();
    assert_eq!(modes.len(), 6);
    for (kind, recipe_field) in modes {
        let mut store = TestStore::new(&format!("same-audit-matrix-{kind}"));
        let lifecycle = append_lifecycle(&mut store, &format!("lineage-{kind}"));
        let (expected_value, expected_payload) =
            labeled_payload(V3Schema::CommandRejected, &format!("expected-{kind}"));
        let (conflict_value, conflict_payload) =
            labeled_payload(V3Schema::CommandRejected, &format!("conflict-{kind}"));
        assert_ne!(expected_payload, conflict_payload);
        let (different_value, different_payload) = labeled_payload(
            V3Schema::CommandPreparationAbandoned,
            &format!("different-{kind}"),
        );

        let intent_receipt = store.audit.append_and_sync(b"{}").unwrap();
        let effect_receipt = store.audit.append_and_sync(&expected_payload).unwrap();
        let (row, intent) = same_audit_row_and_intent(
            &kind,
            &recipe_field,
            V3Schema::CommandRejected,
            &expected_payload,
            &intent_receipt,
        );
        let effect_frame = parsed_frame(
            V3Schema::CommandRejected,
            expected_value.clone(),
            expected_payload.clone(),
            effect_receipt.clone(),
        );
        let index = effect_index(
            &lifecycle.facts,
            vec![effect_frame],
            AUDIT_JOURNAL_ID,
            Vec::new(),
            head_for_receipt(&effect_receipt),
        );
        assert_eq!(
            expected_effect(&row, &intent, &index)
                .unwrap()
                .unwrap()
                .receipt,
            effect_receipt
        );

        let intent_receipt = store.audit.append_and_sync(b"{}").unwrap();
        let conflict_receipt = store.audit.append_and_sync(&conflict_payload).unwrap();
        let (row, intent) = same_audit_row_and_intent(
            &kind,
            &recipe_field,
            V3Schema::CommandRejected,
            &expected_payload,
            &intent_receipt,
        );
        let index = effect_index(
            &lifecycle.facts,
            vec![parsed_frame(
                V3Schema::CommandRejected,
                conflict_value,
                conflict_payload,
                conflict_receipt.clone(),
            )],
            AUDIT_JOURNAL_ID,
            Vec::new(),
            head_for_receipt(&conflict_receipt),
        );
        assert!(expected_effect(&row, &intent, &index).is_err());

        let intent_receipt = store.audit.append_and_sync(b"{}").unwrap();
        let different_receipt = store.audit.append_and_sync(&different_payload).unwrap();
        let (row, intent) = same_audit_row_and_intent(
            &kind,
            &recipe_field,
            V3Schema::CommandRejected,
            &expected_payload,
            &intent_receipt,
        );
        let index = effect_index(
            &lifecycle.facts,
            vec![parsed_frame(
                V3Schema::CommandPreparationAbandoned,
                different_value.clone(),
                different_payload.clone(),
                different_receipt.clone(),
            )],
            AUDIT_JOURNAL_ID,
            Vec::new(),
            head_for_receipt(&different_receipt),
        );
        assert!(expected_effect(&row, &intent, &index).unwrap().is_none());

        let intent_receipt = store.audit.append_and_sync(b"{}").unwrap();
        let intervening_receipt = store.audit.append_and_sync(&different_payload).unwrap();
        let late_receipt = store.audit.append_and_sync(&expected_payload).unwrap();
        let (row, intent) = same_audit_row_and_intent(
            &kind,
            &recipe_field,
            V3Schema::CommandRejected,
            &expected_payload,
            &intent_receipt,
        );
        let index = effect_index(
            &lifecycle.facts,
            vec![
                parsed_frame(
                    V3Schema::CommandPreparationAbandoned,
                    different_value.clone(),
                    different_payload.clone(),
                    intervening_receipt,
                ),
                parsed_frame(
                    V3Schema::CommandRejected,
                    expected_value.clone(),
                    expected_payload.clone(),
                    late_receipt.clone(),
                ),
            ],
            AUDIT_JOURNAL_ID,
            Vec::new(),
            head_for_receipt(&late_receipt),
        );
        assert!(expected_effect(&row, &intent, &index).is_err());
    }
}

#[test]
fn ordinary_journal_append_requires_exact_bytes_at_the_selected_coordinate() {
    {
        let mut store = TestStore::new("ordinary-journal-exact");
        let lifecycle = append_lifecycle(&mut store, "ordinary-exact");
        let (effect_value, effect_payload) =
            labeled_payload(V3Schema::CommandCommitted, "ordinary-exact-effect");
        let intent_receipt = store.audit.append_and_sync(b"{}").unwrap();
        let effect_receipt = store.commands.append_and_sync(&effect_payload).unwrap();
        let expectation = json!({
            "schemaVersion": NESTED_SCHEMA,
            "tag": "JournalAppendExpectation",
            "journalId": COMMAND_JOURNAL_ID,
            "payloadSchemaVersion": V3Schema::CommandCommitted.version(),
            "payloadBytes": canonical_bytes_value(&effect_payload),
            "priorReceipt": null,
            "genesisJournal": true,
            "priorHead": head(&store.commands, None, COMMAND_JOURNAL_ID),
        });
        let (row, intent) = journal_row_and_intent(
            "CompletePreparedT1",
            json!({
                "effectClass": "JournalAppend",
                "appendExpectation": expectation,
            }),
            &intent_receipt,
        );
        let effect_frame = parsed_frame(
            V3Schema::CommandCommitted,
            effect_value,
            effect_payload,
            effect_receipt.clone(),
        );
        let index = effect_index(
            &lifecycle.facts,
            Vec::new(),
            COMMAND_JOURNAL_ID,
            vec![effect_frame],
            head_for_receipt(&effect_receipt),
        );
        assert_eq!(
            expected_effect(&row, &intent, &index)
                .unwrap()
                .unwrap()
                .receipt,
            effect_receipt
        );
    }
    {
        let mut store = TestStore::new("ordinary-journal-conflict");
        let lifecycle = append_lifecycle(&mut store, "ordinary-conflict");
        let (_, expected_payload) =
            labeled_payload(V3Schema::CommandCommitted, "ordinary-expected-effect");
        let (conflict_value, conflict_payload) =
            labeled_payload(V3Schema::CommandCommitted, "ordinary-conflicting-effect");
        assert_ne!(expected_payload, conflict_payload);
        let intent_receipt = store.audit.append_and_sync(b"{}").unwrap();
        let conflict_receipt = store.commands.append_and_sync(&conflict_payload).unwrap();
        let expectation = json!({
            "schemaVersion": NESTED_SCHEMA,
            "tag": "JournalAppendExpectation",
            "journalId": COMMAND_JOURNAL_ID,
            "payloadSchemaVersion": V3Schema::CommandCommitted.version(),
            "payloadBytes": canonical_bytes_value(&expected_payload),
            "priorReceipt": null,
            "genesisJournal": true,
            "priorHead": head(&store.commands, None, COMMAND_JOURNAL_ID),
        });
        let (row, intent) = journal_row_and_intent(
            "CompletePreparedT1",
            json!({
                "effectClass": "JournalAppend",
                "appendExpectation": expectation,
            }),
            &intent_receipt,
        );
        let index = effect_index(
            &lifecycle.facts,
            Vec::new(),
            COMMAND_JOURNAL_ID,
            vec![parsed_frame(
                V3Schema::CommandCommitted,
                conflict_value,
                conflict_payload,
                conflict_receipt.clone(),
            )],
            head_for_receipt(&conflict_receipt),
        );
        assert!(expected_effect(&row, &intent, &index).is_err());
    }
}

#[test]
fn copy_only_observed_and_dependent_absence_require_an_unchanged_head() {
    for dependent in [false, true] {
        let label = if dependent { "dependent" } else { "observed" };
        let mut store = TestStore::new(&format!("copy-only-{label}"));
        let lifecycle = append_lifecycle(&mut store, &format!("copy-only-{label}"));
        let (prior_value, prior_payload) =
            labeled_payload(V3Schema::CommandPrepared, &format!("prior-{label}"));
        let prior_receipt = store.commands.append_and_sync(&prior_payload).unwrap();
        let (_, expected_payload) =
            labeled_payload(V3Schema::CommandCommitted, &format!("expected-{label}"));
        let intent_receipt = store.audit.append_and_sync(b"{}").unwrap();
        let expectation_tag = if dependent {
            "ResolvedJournalAppendExpectation"
        } else {
            "JournalAppendExpectation"
        };
        let expectation = json!({
            "schemaVersion": NESTED_SCHEMA,
            "tag": expectation_tag,
            "journalId": COMMAND_JOURNAL_ID,
            "payloadSchemaVersion": V3Schema::CommandCommitted.version(),
            "payloadBytes": canonical_bytes_value(&expected_payload),
            "priorReceipt": receipt_value(&prior_receipt),
            "genesisJournal": false,
            "priorHead": head_for_receipt(&prior_receipt),
        });
        let operation = if dependent {
            json!({
                "effectClass": "JournalAppendCopyOnly",
                "resolvedDependency": {"producerRepairId": sha256(b"producer")},
                "resolvedAppendExpectation": expectation,
            })
        } else {
            json!({
                "effectClass": "JournalAppendCopyOnly",
                "resolvedDependency": null,
                "appendExpectation": expectation,
            })
        };
        let (row, intent) = journal_row_and_intent(
            if dependent {
                "RepairAttestationStoredT3"
            } else {
                "RepairCommandCommittedT2"
            },
            operation,
            &intent_receipt,
        );
        let prior_frame = parsed_frame(
            V3Schema::CommandPrepared,
            prior_value,
            prior_payload,
            prior_receipt.clone(),
        );
        let index = effect_index(
            &lifecycle.facts,
            Vec::new(),
            COMMAND_JOURNAL_ID,
            vec![prior_frame.clone()],
            head_for_receipt(&prior_receipt),
        );
        assert!(expected_effect(&row, &intent, &index).unwrap().is_none());
        let evidence = intent_effect_absence_evidence(&row, &intent, &index)
            .unwrap()
            .unwrap();
        assert_eq!(
            evidence
                .pointer("/effectAbsence/source/tag")
                .and_then(Value::as_str),
            Some(if dependent {
                "DependentCopyOnlyAbsenceSource"
            } else {
                "ObservedCopyOnlyAbsenceSource"
            })
        );

        let (conflict_value, conflict_payload) =
            labeled_payload(V3Schema::CommandCommitted, &format!("advanced-{label}"));
        let conflict_receipt = store.commands.append_and_sync(&conflict_payload).unwrap();
        let advanced_index = effect_index(
            &lifecycle.facts,
            Vec::new(),
            COMMAND_JOURNAL_ID,
            vec![
                prior_frame,
                parsed_frame(
                    V3Schema::CommandCommitted,
                    conflict_value,
                    conflict_payload,
                    conflict_receipt.clone(),
                ),
            ],
            head_for_receipt(&conflict_receipt),
        );
        assert!(expected_effect(&row, &intent, &advanced_index).is_err());
    }
}

#[test]
fn exact_audit_predecessors_reject_later_rows_and_late_same_audit_effects() {
    {
        let mut store = TestStore::new("later-row-before-completion");
        let lifecycle = append_lifecycle(&mut store, "lineage");
        append_authority_plan(&mut store, &lifecycle, "a");
        let a = blocked(compile_recovery_unanchored_test_only(store.issue()).unwrap())
            .compiled_frontiers
            .remove(0);
        let (plan, plan_receipt) = append_reconciliation_plan(&mut store, &lifecycle, &a, "b");
        append_intent(&mut store, &plan, &plan_receipt, 1);
        assert_issue_or_compile_rejects(&mut store);
    }
    {
        let mut store = TestStore::new("late-same-audit-effect");
        let lifecycle = append_lifecycle(&mut store, "lineage");
        append_authority_plan(&mut store, &lifecycle, "a");
        let a = blocked(compile_recovery_unanchored_test_only(store.issue()).unwrap())
            .compiled_frontiers
            .remove(0);
        let (plan, plan_receipt) = append_reconciliation_plan(&mut store, &lifecycle, &a, "b");
        append_intent(&mut store, &plan, &plan_receipt, 0);
        append_unrelated_audit_frame(&mut store, &lifecycle, "interleaving");
        let effect = canonical_bytes(
            &plan["orderedIntents"][0]["targetIdentity"]["reconciliationAppendRecipe"]
                ["payloadBytes"],
        )
        .unwrap();
        store.audit.append_and_sync(&effect).unwrap();
        assert_issue_or_compile_rejects(&mut store);
    }
}

#[test]
fn unrelated_same_audit_successor_builds_exact_absence_evidence() {
    let mut store = TestStore::new("same-audit-unrelated-successor");
    let lifecycle = append_lifecycle(&mut store, "lineage");
    append_authority_plan(&mut store, &lifecycle, "a");
    let a = blocked(compile_recovery_unanchored_test_only(store.issue()).unwrap())
        .compiled_frontiers
        .remove(0);
    let (plan, plan_receipt) = append_reconciliation_plan(&mut store, &lifecycle, &a, "b");
    append_intent(&mut store, &plan, &plan_receipt, 0);
    append_unrelated_audit_frame(&mut store, &lifecycle, "unrelated-successor");
    let result = blocked(
        compile_recovery_unanchored_test_only(store.issue()).expect("absence evidence compile"),
    );
    let repair_id = plan["orderedIntents"][0]["repairId"].as_str().unwrap();
    let frontier = result
        .compiled_frontiers
        .iter()
        .find(|frontier| frontier.historical_repair_id == repair_id)
        .expect("intent-only reconciliation frontier");
    assert_eq!(frontier.phase, HistoricalPhase::IntentWithoutEffect);
    let evidence = frontier
        .replay_evidence
        .as_ref()
        .expect("exact replay absence evidence");
    assert_eq!(
        evidence
            .pointer("/effectAbsence/tag")
            .and_then(Value::as_str),
        Some("SameAuditJournalAppendEffectAbsenceEvidence")
    );
    assert!(
        !evidence["auditSuffixReceipts"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn same_audit_owner_with_mismatched_recipe_bytes_is_corruption() {
    let mut store = TestStore::new("same-audit-owner-mismatch");
    let lifecycle = append_lifecycle(&mut store, "lineage");
    append_authority_plan(&mut store, &lifecycle, "a");
    let a = blocked(compile_recovery_unanchored_test_only(store.issue()).unwrap())
        .compiled_frontiers
        .remove(0);
    let (plan, plan_receipt) = append_reconciliation_plan(&mut store, &lifecycle, &a, "b");
    append_intent(&mut store, &plan, &plan_receipt, 0);
    let effect_bytes = canonical_bytes(
        &plan["orderedIntents"][0]["targetIdentity"]["reconciliationAppendRecipe"]["payloadBytes"],
    )
    .unwrap();
    let mut effect: Value = serde_json::from_slice(&effect_bytes).unwrap();
    effect["campaignId"] = Value::String("mismatched-campaign".to_owned());
    let mismatched = canonical(&effect);
    parse_v3_artifact_for_parity(&mismatched, V3Schema::HistoricalRecoveryReconciled)
        .expect("schema-valid mismatched owner effect");
    store.audit.append_and_sync(&mismatched).unwrap();
    assert_issue_or_compile_rejects(&mut store);
}

fn append_canonical_authority_record(
    store: &mut TestStore,
    kind: &str,
    schema: V3Schema,
    tag: &str,
    inner: &Value,
) -> StoreAppendReceipt {
    let prior = latest_receipt(&mut store.authority).expect("authority predecessor");
    let bytes = canonical(inner);
    parse_v3_artifact_for_parity(&bytes, schema).expect("canonical authority inner");
    let mut record = exact_sample(V3Schema::AuthorityRecord, &format!("record-{kind}"));
    record["recordKind"] = Value::String(kind.to_owned());
    record["payloadEncoding"] = Value::String("CanonicalPayload".to_owned());
    record["payloadSchemaVersion"] = Value::String(schema.version().to_owned());
    record["payloadTag"] = Value::String(tag.to_owned());
    record["payloadBytesBase64"] = Value::String(BASE64.encode(&bytes));
    record["payloadByteLength"] = Value::String(bytes.len().to_string());
    record["payloadSha256"] = Value::String(sha256(&bytes));
    record["priorAuthorityReceipt"] = receipt_value(&prior);
    let record_bytes = canonical(&record);
    parse_v3_artifact_for_parity(&record_bytes, V3Schema::AuthorityRecord)
        .expect("canonical authority record");
    store.authority.append_and_sync(&record_bytes).unwrap()
}

fn completed_reconciliation_for_seal(
    store: &mut TestStore,
    lifecycle: &TestLifecycle,
) -> (
    Value,
    StoreAppendReceipt,
    Vec<StoreAppendReceipt>,
    Vec<Value>,
) {
    append_authority_plan(store, lifecycle, "seal-a");
    let a = blocked(compile_recovery_unanchored_test_only(store.issue()).unwrap())
        .compiled_frontiers
        .remove(0);
    let (plan, plan_receipt) = append_reconciliation_plan(store, lifecycle, &a, "seal-b");
    let (_, first_intent) = append_intent(store, &plan, &plan_receipt, 0);
    let effect_bytes = canonical_bytes(
        &plan["orderedIntents"][0]["targetIdentity"]["reconciliationAppendRecipe"]["payloadBytes"],
    )
    .unwrap();
    let effect = store.audit.append_and_sync(&effect_bytes).unwrap();
    let first_completion =
        append_applied_completion(store, &plan, &plan_receipt, &first_intent, &effect);
    let (_, second_intent) = append_intent(store, &plan, &plan_receipt, 1);
    let second_completion = append_noop_completion(store, &plan, &plan_receipt, 1, &second_intent);
    let inventories = append_empty_inventories(store, &plan, &plan_receipt);
    let completion_entries = vec![
        json!({
            "schemaVersion": NESTED_SCHEMA,
            "tag": "OrderedRepairCompletionEntry",
            "repairId": plan["orderedIntents"][0]["repairId"],
            "repairIntentReceipt": receipt_value(&first_intent),
            "repairCompletionReceipt": receipt_value(&first_completion),
            "resultingDisposition": plan["orderedIntents"][0]["intendedLegalDisposition"],
        }),
        json!({
            "schemaVersion": NESTED_SCHEMA,
            "tag": "OrderedRepairCompletionEntry",
            "repairId": plan["orderedIntents"][1]["repairId"],
            "repairIntentReceipt": receipt_value(&second_intent),
            "repairCompletionReceipt": receipt_value(&second_completion),
            "resultingDisposition": plan["orderedIntents"][1]["intendedLegalDisposition"],
        }),
    ];
    (plan, plan_receipt, inventories, completion_entries)
}

fn completed_authority_only_for_seal(
    store: &mut TestStore,
    lifecycle: &TestLifecycle,
) -> (
    Value,
    StoreAppendReceipt,
    Vec<StoreAppendReceipt>,
    Vec<Value>,
) {
    let (plan, plan_receipt) = append_authority_plan(store, lifecycle, "authority-seal");
    let (_, intent) = append_intent(store, &plan, &plan_receipt, 0);
    let completion = append_noop_completion(store, &plan, &plan_receipt, 0, &intent);
    let inventories = append_empty_inventories(store, &plan, &plan_receipt);
    let completion_entries = vec![json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": "OrderedRepairCompletionEntry",
        "repairId": plan["orderedIntents"][0]["repairId"],
        "repairIntentReceipt": receipt_value(&intent),
        "repairCompletionReceipt": receipt_value(&completion),
        "resultingDisposition": plan["orderedIntents"][0]["intendedLegalDisposition"],
    })];
    (plan, plan_receipt, inventories, completion_entries)
}

fn seal_value(
    store: &mut TestStore,
    lifecycle: &TestLifecycle,
    plan: &Value,
    plan_receipt: &StoreAppendReceipt,
    inventories: &[StoreAppendReceipt],
    completions: &[Value],
) -> Value {
    let prior = latest_receipt(&mut store.authority).unwrap();
    let mut seal = exact_sample(V3Schema::SafePrefixRecoveryCompleted, "exact-seal");
    for field in [
        "campaignId",
        "pvcUid",
        "volumeHandle",
        "volumeGeneration",
        "volumeEnrollmentHeadDigest",
        "newReceiverEnrollmentDigest",
        "newProcessActivationDigest",
    ] {
        seal[field] = plan[field].clone();
    }
    seal["oldReceiverEnrollmentDigest"] = Value::Null;
    seal["oldProcessActivationDigest"] = Value::Null;
    seal["priorAuthorityReceipt"] = receipt_value(&prior);
    seal["finalEpisodesHead"] = plan["preRecoveryEpisodesHead"].clone();
    seal["finalCommandsHead"] = plan["preRecoveryCommandsHead"].clone();
    seal["finalAuditReceipt"] = receipt_value(inventories.last().unwrap());
    seal["recoveryPlanReceipt"] = receipt_value(plan_receipt);
    seal["orderedRepairCompletionCount"] = Value::String(completions.len().to_string());
    seal["orderedRepairCompletionVectorDigest"] = Value::String(domain_digest_u32(
        "cortexkit-chaos-aimock-repair-completion-vector/v1",
        &Value::Array(completions.to_vec()),
    ));
    for ((field, _), receipt) in [
        ("immutableBundlesInventoryReceipt", "ImmutableBundles"),
        ("ingressBodiesInventoryReceipt", "IngressBodies"),
        ("handlerClosuresInventoryReceipt", "HandlerClosures"),
        ("episodeBoundariesInventoryReceipt", "EpisodeBoundaries"),
    ]
    .into_iter()
    .zip(inventories)
    {
        seal[field] = receipt_value(receipt);
    }
    seal["authorityPrerequisiteVector"] = Value::Array(
        plan["orderedIntents"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["kind"] == "ReconcileAuthorityPrerequisite")
            .map(|row| {
                json!({
                    "schemaVersion": NESTED_SCHEMA,
                    "tag": "AuthorityPrerequisiteVectorEntry",
                    "prerequisite": row["targetIdentity"]["prerequisite"],
                    "authorityReceipt": row["targetIdentity"]["prerequisite"]["authorityAcknowledgementReceipt"],
                    "evidenceReceipt": null,
                    "disposition": "VerifiedExistingExact",
                })
            })
            .collect(),
    );
    seal["terminalSummary"] = Value::Array(Vec::new());
    seal["handlerSummary"] = Value::Array(Vec::new());
    seal["episodeBoundarySummary"] = Value::Array(Vec::new());
    seal["pendingRepairCount"] = Value::String("0".to_owned());
    seal["noPendingRepairs"] = Value::Bool(true);
    assert_eq!(
        seal["newReceiverEnrollmentDigest"],
        lifecycle.facts.receiver_enrollment_digest
    );
    seal
}

#[test]
fn exact_empty_current_authority_only_seal_suppresses_its_plan() {
    let mut store = TestStore::new("valid-current-authority-seal");
    let lifecycle = append_lifecycle(&mut store, "current");
    let (plan, plan_receipt, inventories, completions) =
        completed_authority_only_for_seal(&mut store, &lifecycle);
    let seal = seal_value(
        &mut store,
        &lifecycle,
        &plan,
        &plan_receipt,
        &inventories,
        &completions,
    );
    append_canonical_authority_record(
        &mut store,
        "SafePrefixRecoveryCompleted",
        V3Schema::SafePrefixRecoveryCompleted,
        "SafePrefixRecoveryCompleted",
        &seal,
    );
    let result =
        blocked(compile_recovery_unanchored_test_only(store.issue()).expect("exact seal replay"));
    assert!(result.compiled_frontiers.is_empty());
    assert!(!result.blockers.iter().any(|blocker| {
        matches!(
            blocker,
            CompilerBlocker::SealSemanticValidationNotImplemented { .. }
        )
    }));
}

#[test]
fn seal_with_unimplemented_repair_or_summary_semantics_remains_unsealed() {
    {
        let mut store = TestStore::new("unimplemented-reconciliation-seal");
        let lifecycle = append_lifecycle(&mut store, "current");
        let (plan, plan_receipt, inventories, completions) =
            completed_reconciliation_for_seal(&mut store, &lifecycle);
        let seal = seal_value(
            &mut store,
            &lifecycle,
            &plan,
            &plan_receipt,
            &inventories,
            &completions,
        );
        append_canonical_authority_record(
            &mut store,
            "SafePrefixRecoveryCompleted",
            V3Schema::SafePrefixRecoveryCompleted,
            "SafePrefixRecoveryCompleted",
            &seal,
        );
        let result = blocked(
            compile_recovery_unanchored_test_only(store.issue()).expect("blocked semantic seal"),
        );
        assert!(!result.compiled_frontiers.is_empty());
        assert!(
            result
                .blockers
                .contains(&CompilerBlocker::SealSemanticValidationNotImplemented {
                    plan_id: plan["planId"].as_str().unwrap().to_owned(),
                })
        );
    }
    {
        let mut store = TestStore::new("unimplemented-summary-seal");
        let lifecycle = append_lifecycle(&mut store, "current");
        let (plan, plan_receipt, inventories, completions) =
            completed_authority_only_for_seal(&mut store, &lifecycle);
        let mut seal = seal_value(
            &mut store,
            &lifecycle,
            &plan,
            &plan_receipt,
            &inventories,
            &completions,
        );
        let root = &catalog().unwrap()["schemas"][V3Schema::SafePrefixRecoveryCompleted.version()]
            ["schema"];
        let mut fabricated = sample(
            &root["$defs"]["TerminalSummaryEntry"],
            root,
            "fabricated-terminal-summary",
        );
        fix_sample(&mut fabricated);
        seal["terminalSummary"] = Value::Array(vec![fabricated]);
        append_canonical_authority_record(
            &mut store,
            "SafePrefixRecoveryCompleted",
            V3Schema::SafePrefixRecoveryCompleted,
            "SafePrefixRecoveryCompleted",
            &seal,
        );
        let result = blocked(
            compile_recovery_unanchored_test_only(store.issue()).expect("blocked summary seal"),
        );
        assert!(!result.compiled_frontiers.is_empty());
        assert!(
            result
                .blockers
                .contains(&CompilerBlocker::SealSemanticValidationNotImplemented {
                    plan_id: plan["planId"].as_str().unwrap().to_owned(),
                })
        );
    }
}

#[test]
fn seal_exact_join_mutations_never_suppress_a_plan() {
    {
        let mut store = TestStore::new("reordered-seal-inventories");
        let lifecycle = append_lifecycle(&mut store, "current");
        let (plan, plan_receipt, inventories, completions) =
            completed_authority_only_for_seal(&mut store, &lifecycle);
        let mut seal = seal_value(
            &mut store,
            &lifecycle,
            &plan,
            &plan_receipt,
            &inventories,
            &completions,
        );
        let first = seal["immutableBundlesInventoryReceipt"].clone();
        seal["immutableBundlesInventoryReceipt"] = seal["ingressBodiesInventoryReceipt"].clone();
        seal["ingressBodiesInventoryReceipt"] = first;
        append_canonical_authority_record(
            &mut store,
            "SafePrefixRecoveryCompleted",
            V3Schema::SafePrefixRecoveryCompleted,
            "SafePrefixRecoveryCompleted",
            &seal,
        );
        assert_issue_or_compile_rejects(&mut store);
    }
    {
        let mut store = TestStore::new("missing-seal-prerequisite");
        let lifecycle = append_lifecycle(&mut store, "current");
        let (plan, plan_receipt, inventories, completions) =
            completed_authority_only_for_seal(&mut store, &lifecycle);
        let mut seal = seal_value(
            &mut store,
            &lifecycle,
            &plan,
            &plan_receipt,
            &inventories,
            &completions,
        );
        seal["authorityPrerequisiteVector"] = Value::Array(Vec::new());
        append_canonical_authority_record(
            &mut store,
            "SafePrefixRecoveryCompleted",
            V3Schema::SafePrefixRecoveryCompleted,
            "SafePrefixRecoveryCompleted",
            &seal,
        );
        assert_issue_or_compile_rejects(&mut store);
    }
    {
        let mut store = TestStore::new("extra-seal-prerequisite");
        let lifecycle = append_lifecycle(&mut store, "current");
        let (plan, plan_receipt, inventories, completions) =
            completed_authority_only_for_seal(&mut store, &lifecycle);
        let mut seal = seal_value(
            &mut store,
            &lifecycle,
            &plan,
            &plan_receipt,
            &inventories,
            &completions,
        );
        let prerequisites = seal["authorityPrerequisiteVector"].as_array_mut().unwrap();
        prerequisites.push(prerequisites[0].clone());
        append_canonical_authority_record(
            &mut store,
            "SafePrefixRecoveryCompleted",
            V3Schema::SafePrefixRecoveryCompleted,
            "SafePrefixRecoveryCompleted",
            &seal,
        );
        assert_issue_or_compile_rejects(&mut store);
    }
    {
        let mut store = TestStore::new("fabricated-seal-prerequisite-receipt");
        let lifecycle = append_lifecycle(&mut store, "current");
        let (plan, plan_receipt, inventories, completions) =
            completed_authority_only_for_seal(&mut store, &lifecycle);
        let mut seal = seal_value(
            &mut store,
            &lifecycle,
            &plan,
            &plan_receipt,
            &inventories,
            &completions,
        );
        seal["authorityPrerequisiteVector"][0]["authorityReceipt"] = receipt_value(&plan_receipt);
        append_canonical_authority_record(
            &mut store,
            "SafePrefixRecoveryCompleted",
            V3Schema::SafePrefixRecoveryCompleted,
            "SafePrefixRecoveryCompleted",
            &seal,
        );
        assert_issue_or_compile_rejects(&mut store);
    }
    {
        let mut store = TestStore::new("wrong-lineage-seal");
        let lifecycle = append_lifecycle(&mut store, "current");
        let (plan, plan_receipt, inventories, completions) =
            completed_authority_only_for_seal(&mut store, &lifecycle);
        let mut seal = seal_value(
            &mut store,
            &lifecycle,
            &plan,
            &plan_receipt,
            &inventories,
            &completions,
        );
        seal["newProcessActivationDigest"] = Value::String(sha256(b"wrong-lineage"));
        append_canonical_authority_record(
            &mut store,
            "SafePrefixRecoveryCompleted",
            V3Schema::SafePrefixRecoveryCompleted,
            "SafePrefixRecoveryCompleted",
            &seal,
        );
        assert_issue_or_compile_rejects(&mut store);
    }
    {
        let mut store = TestStore::new("missing-seal-field");
        let lifecycle = append_lifecycle(&mut store, "current");
        let (plan, plan_receipt, inventories, completions) =
            completed_authority_only_for_seal(&mut store, &lifecycle);
        let mut seal = seal_value(
            &mut store,
            &lifecycle,
            &plan,
            &plan_receipt,
            &inventories,
            &completions,
        );
        seal.as_object_mut().unwrap().remove("noPendingRepairs");
        assert!(
            parse_v3_artifact_for_parity(&canonical(&seal), V3Schema::SafePrefixRecoveryCompleted,)
                .is_err()
        );
    }
}

#[test]
fn verify_only_intent_retains_exact_operation_absence_evidence() {
    let mut store = TestStore::new("verify-only-absence");
    let lifecycle = append_lifecycle(&mut store, "current");
    let (plan, plan_receipt) = append_authority_plan(&mut store, &lifecycle, "verify-only");
    append_intent(&mut store, &plan, &plan_receipt, 0);
    let result = blocked(
        compile_recovery_unanchored_test_only(store.issue()).expect("verify-only classification"),
    );
    let frontier = result
        .compiled_frontiers
        .iter()
        .find(|frontier| frontier.historical_plan_id == plan["planId"])
        .expect("verify-only frontier");
    assert_eq!(frontier.phase, HistoricalPhase::IntentWithoutEffect);
    assert_eq!(
        frontier
            .replay_evidence
            .as_ref()
            .and_then(|evidence| evidence.pointer("/effectAbsence/tag"))
            .and_then(Value::as_str),
        Some("VerifyOnlyEffectAbsenceEvidence")
    );
}
