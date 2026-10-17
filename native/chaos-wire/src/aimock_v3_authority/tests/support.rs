
fn test_catalog() -> &'static Value {
    static CATALOG: OnceLock<Value> = OnceLock::new();
    CATALOG.get_or_init(|| {
        serde_json::from_str(include_str!("../../../aimock-v3-schema-catalog.json"))
            .expect("schema catalog")
    })
}

fn sample_schema(schema: &Value, root: &Value, seed: &str) -> Value {
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        let name = reference
            .strip_prefix("#/$defs/")
            .expect("local schema ref");
        return sample_schema(&root["$defs"][name], root, seed);
    }
    if let Some(value) = schema.get("const") {
        return value.clone();
    }
    if let Some(values) = schema.get("enum").and_then(Value::as_array) {
        return values[0].clone();
    }
    if let Some(values) = schema.get("oneOf").and_then(Value::as_array) {
        return sample_schema(&values[0], root, seed);
    }
    if let Some(values) = schema.get("anyOf").and_then(Value::as_array) {
        return sample_schema(&values[0], root, seed);
    }
    match schema.get("type").and_then(Value::as_str) {
        Some("object") => Value::Object(
            schema["properties"]
                .as_object()
                .expect("object properties")
                .iter()
                .map(|(name, field_schema)| {
                    (
                        name.clone(),
                        sample_schema(field_schema, root, &format!("{seed}:{name}")),
                    )
                })
                .collect(),
        ),
        Some("array") => Value::Array(Vec::new()),
        Some("integer") => json!(schema.get("minimum").and_then(Value::as_u64).unwrap_or(0)),
        Some("boolean") => Value::Bool(true),
        Some("null") => Value::Null,
        Some("string") => {
            let pattern = schema.get("pattern").and_then(Value::as_str).unwrap_or("");
            if pattern.contains("[0-9a-f]{64}") {
                Value::String(digest(seed.as_bytes()))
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
    if object.contains_key("notBefore") && object.contains_key("expiresAt") {
        object.insert("notBefore".to_owned(), Value::String("1".to_owned()));
        object.insert("expiresAt".to_owned(), Value::String("100".to_owned()));
    }
    if object.contains_key("authorityReceipt")
        && object.contains_key("authorityHead")
        && object.contains_key("episodesHead")
        && object.contains_key("commandsHead")
        && object.contains_key("auditHead")
    {
        for axis in ["authority", "episodes", "commands", "audit"] {
            object.insert(format!("{axis}Receipt"), Value::Null);
            let head = object[&format!("{axis}Head")]
                .as_object_mut()
                .expect("head object");
            head.insert("sequence".to_owned(), Value::String("0".to_owned()));
            head.insert("endOffset".to_owned(), Value::String("0".to_owned()));
            head.insert(
                "headDigest".to_owned(),
                Value::String(ZERO_SHA256.to_owned()),
            );
        }
    }
    let keys = object.keys().cloned().collect::<Vec<_>>();
    for key in keys {
        if !key.ends_with("Base64") {
            continue;
        }
        let bytes = if key.to_ascii_lowercase().contains("challenge") {
            vec![0_u8; 32]
        } else if key.to_ascii_lowercase().contains("signature") {
            vec![0_u8; 64]
        } else {
            Vec::new()
        };
        object.insert(key.clone(), Value::String(BASE64.encode(&bytes)));
        let prefix = key.trim_end_matches("Base64");
        let base = prefix.trim_end_matches("Bytes");
        for digest_name in [
            format!("{prefix}Sha256"),
            format!("{base}Sha256"),
            format!("{prefix}Digest"),
            format!("{base}Digest"),
        ] {
            if object.contains_key(&digest_name) {
                object.insert(digest_name, Value::String(digest(&bytes)));
            }
        }
        for length_name in [
            format!("{prefix}ByteLength"),
            format!("{base}ByteLength"),
            "byteLength".to_owned(),
        ] {
            if object.contains_key(&length_name) {
                object.insert(length_name, Value::String(bytes.len().to_string()));
            }
        }
    }
    if object.get("tag").and_then(Value::as_str) == Some("CanonicalBytes") {
        let bytes = BASE64
            .decode(object["bytesBase64"].as_str().expect("canonical bytes"))
            .expect("base64");
        object.insert(
            "byteLength".to_owned(),
            Value::String(bytes.len().to_string()),
        );
        object.insert("sha256".to_owned(), Value::String(digest(&bytes)));
    }
}

fn sample_artifact(schema: V3Schema, seed: &str) -> Value {
    let root = &test_catalog()["schemas"][schema.version()]["schema"];
    let mut value = sample_schema(root, root, seed);
    fix_sample(&mut value);
    value
}

fn sample_definition(schema: V3Schema, definition: &str, seed: &str) -> Value {
    let root = &test_catalog()["schemas"][schema.version()]["schema"];
    let mut value = sample_schema(&root["$defs"][definition], root, seed);
    fix_sample(&mut value);
    value
}

fn canonical_bytes_value(bytes: &[u8]) -> Value {
    json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": "CanonicalBytes",
        "bytesBase64": BASE64.encode(bytes),
        "byteLength": bytes.len().to_string(),
        "sha256": digest(bytes),
    })
}

fn content_destination(
    directory_role: &str,
    entry: Value,
    file_role: &str,
    content_identity: Value,
) -> Value {
    json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": "ContentDestinationIdentity",
        "directoryRole": directory_role,
        "entry": entry,
        "intendedFileRole": file_role,
        "contentIdentity": content_identity,
    })
}

fn fsync_requirement(
    sequence: u64,
    receipt_tag: &str,
    directory_role: &str,
    entry_name: &str,
    file_role: Option<&str>,
) -> Value {
    json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": "FsyncRequirement",
        "operationSequence": sequence.to_string(),
        "receiptTag": receipt_tag,
        "directoryRole": directory_role,
        "fileRole": file_role,
        "entryName": entry_name,
    })
}

fn filesystem_operation(
    tag: &str,
    kind: &str,
    target: &Value,
    disposition: &Value,
    required_fsync_plan: Vec<Value>,
) -> Value {
    json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": tag,
        "kind": kind,
        "targetIdentity": target,
        "intendedLegalDisposition": disposition,
        "effectClass": "FilesystemMutation",
        "requiredFsyncPlan": required_fsync_plan,
    })
}

fn plan_element(repair_id: &str, kind: &str, target: &Value, disposition: &Value) -> Value {
    json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": "RecoveryPlanElement",
        "repairId": repair_id,
        "kind": kind,
        "targetIdentity": target,
        "expectedPriorReceipt": null,
        "plannedDependency": null,
        "expectedHead": null,
        "observedTargetBytesSha256": null,
        "intendedLegalDisposition": disposition,
    })
}

fn authority_prerequisite_repair(
    repair_id: &str,
    prerequisite: &Value,
    receipt: &StoreAppendReceipt,
) -> (Value, Value) {
    let target = json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": "AuthorityPrerequisiteTarget",
        "kind": "ReconcileAuthorityPrerequisite",
        "prerequisite": prerequisite,
        "authorityPriorReceipt": receipt.to_embedded_value(),
        "authorityPriorHead": journal_head(AUTHORITY_JOURNAL_ID, Some(receipt)),
        "appendExpectation": null,
    });
    let disposition = json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": "AuthorityPrerequisiteVerifiedExistingExact",
        "kind": "ReconcileAuthorityPrerequisite",
    });
    let element = plan_element(
        repair_id,
        "ReconcileAuthorityPrerequisite",
        &target,
        &disposition,
    );
    let operation = json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": "ReconcileAuthorityPrerequisiteOperation",
        "kind": "ReconcileAuthorityPrerequisite",
        "targetIdentity": target,
        "intendedLegalDisposition": disposition,
        "effectClass": "VerifyOnly",
        "appendExpectation": null,
        "forbidSigning": true,
        "forbidKeyCreation": true,
        "forbidTokenCreation": true,
        "requiredFsyncPlan": [],
    });
    (element, operation)
}

fn intent_bytes(
    plan_id: &str,
    plan_receipt: &StoreAppendReceipt,
    element: &Value,
    operation: Value,
) -> Vec<u8> {
    canonical(&json!({
        "schemaVersion": V3Schema::RepairIntent.version(),
        "planId": plan_id,
        "recoveryPlanReceipt": plan_receipt.to_embedded_value(),
        "repairId": element["repairId"],
        "kind": element["kind"],
        "targetIdentity": element["targetIdentity"],
        "expectedPriorReceipt": element["expectedPriorReceipt"],
        "plannedDependency": element["plannedDependency"],
        "resolvedDependency": null,
        "expectedHead": element["expectedHead"],
        "observedTargetBytesSha256": element["observedTargetBytesSha256"],
        "intendedLegalDisposition": element["intendedLegalDisposition"],
        "operationParameters": operation,
    }))
}

fn no_op_completion_bytes(
    plan_id: &str,
    plan_receipt: &StoreAppendReceipt,
    element: &Value,
    performed: &PerformedRepair,
) -> Vec<u8> {
    canonical(&json!({
        "schemaVersion": V3Schema::RepairCompletion.version(),
        "planId": plan_id,
        "recoveryPlanReceipt": plan_receipt.to_embedded_value(),
        "repairId": element["repairId"],
        "repairIntentReceipt": performed.intent_receipt.to_embedded_value(),
        "result": {
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": "NoOp",
            "priorTargetReceipt": element["expectedPriorReceipt"],
            "priorTargetDigest": element["observedTargetBytesSha256"],
            "priorTargetHead": element["expectedHead"],
            "intendedDisposition": element["intendedLegalDisposition"],
            "proofReason": "AlreadyAtExactDisposition",
        },
    }))
}

fn filesystem_completion_bytes(
    plan_id: &str,
    plan_receipt: &StoreAppendReceipt,
    element: &Value,
    performed: &PerformedRepair,
) -> Vec<u8> {
    let Some(PerformedEffect::Filesystem(effect)) = performed.effect.as_ref() else {
        panic!("expected a filesystem effect")
    };
    let items = Value::Array(effect.required_fsync_receipts.clone());
    let vector_sha =
        domain_digest("cortexkit-chaos-aimock-required-fsync-vector/v1", &items).unwrap();
    let effect_without_digest = json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": "FilesystemAppliedEffectReceipt",
        "preEntries": effect.pre_entries,
        "postEntries": effect.post_entries,
        "quarantineProof": if effect.mutation == "QuarantineNoReplace" {
            let source = effect.pre_entries.iter().find(|entry| !entry["fileIdentity"].is_null()).unwrap();
            let destination = effect.post_entries.iter().find(|entry| {
                entry.pointer("/fileIdentity/fileRole").and_then(Value::as_str)
                    == Some("QuarantineArtifact")
            }).unwrap();
            let sequences = effect.required_fsync_receipts.iter()
                .map(|receipt| receipt["operationSequence"].clone())
                .collect::<Vec<_>>();
            json!({
                "schemaVersion": "chaos.aimock-recovery-nested/v1",
                "tag": "QuarantineProof",
                "sourceEntry": source,
                "quarantineEntry": destination,
                "contentIdentity": source["fileIdentity"]["contentIdentity"],
                "fsyncOperationSequences": sequences,
            })
        } else {
            Value::Null
        },
        "requiredFsyncReceiptVectorSha256": vector_sha,
    });
    let mut resulting_receipt = effect_without_digest.clone();
    resulting_receipt["effectSha256"] = Value::String(
        domain_digest(
            "cortexkit-chaos-aimock-filesystem-effect/v1",
            &effect_without_digest,
        )
        .unwrap(),
    );
    canonical(&json!({
        "schemaVersion": V3Schema::RepairCompletion.version(),
        "planId": plan_id,
        "recoveryPlanReceipt": plan_receipt.to_embedded_value(),
        "repairId": element["repairId"],
        "repairIntentReceipt": performed.intent_receipt.to_embedded_value(),
        "result": {
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": "Applied",
            "resultingReceipt": resulting_receipt,
            "resultingDisposition": element["intendedLegalDisposition"],
            "requiredFsyncReceiptVector": {
                "schemaVersion": "chaos.aimock-recovery-nested/v1",
                "tag": "RequiredFsyncReceiptVector",
                "items": items,
                "itemCount": effect.required_fsync_receipts.len().to_string(),
                "vectorSha256": vector_sha,
            },
        },
    }))
}

fn orphan_publication_case(
    directories: &FixedDirectoryCapabilities,
    temporary_name: &str,
    destination_name: &str,
    bytes: &[u8],
) -> (Value, Value, Value) {
    let source = observed_entry(
        &directories.command_bundles,
        temporary_name,
        "CommandBundleTemporary",
    )
    .unwrap();
    let destination = observed_entry(
        &directories.command_bundles,
        destination_name,
        "ImmutableCommandBundleT0",
    )
    .unwrap();
    let content = source["fileIdentity"]["contentIdentity"].clone();
    let mut target = sample_definition(
        V3Schema::RecoveryPlan,
        "OrphanTemporaryTarget",
        "orphan-publication",
    );
    target["sourceDirectory"] = source["directoryIdentity"].clone();
    target["validation"]["tempNonce"] = Value::String(
        temporary_name
            .strip_prefix(".cortexkit-tmp-")
            .unwrap()
            .to_owned(),
    );
    target["validation"]["temporaryEntry"] = source;
    target["validation"]["bundleBytes"] = canonical_bytes_value(bytes);
    target["validation"]["contentIdentity"] = content.clone();
    target["validation"]["commandBundleSha256"] =
        Value::String(text(&content, "contentSha256").unwrap().to_owned());
    target["publicationDestination"] = content_destination(
        "CommandBundleDirectory",
        destination,
        "ImmutableCommandBundleT0",
        content,
    );
    target["quarantineDestination"] = Value::Null;
    let disposition = json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": "PublishExactTemporaryContent",
        "kind": "ReconcileOrphanTemporary",
    });
    let operation = filesystem_operation(
        "ReconcileOrphanTemporaryOperation",
        "ReconcileOrphanTemporary",
        &target,
        &disposition,
        vec![
            fsync_requirement(
                1,
                "FileFsyncReceipt",
                "CommandBundleDirectory",
                destination_name,
                Some("ImmutableCommandBundleT0"),
            ),
            fsync_requirement(
                2,
                "DirectoryFsyncReceipt",
                "CommandBundleDirectory",
                destination_name,
                None,
            ),
        ],
    );
    (target, disposition, operation)
}

fn ingress_quarantine_case(
    directories: &FixedDirectoryCapabilities,
    source_name: &str,
    destination_name: &str,
) -> (Value, Value, Value) {
    let source = observed_entry(
        &directories.ingress_bodies,
        source_name,
        "ImmutableIngressBody",
    )
    .unwrap();
    let destination = observed_entry(
        &directories.quarantine,
        destination_name,
        "QuarantineArtifact",
    )
    .unwrap();
    let content = source["fileIdentity"]["contentIdentity"].clone();
    let mut target = sample_definition(
        V3Schema::RecoveryPlan,
        "IngressBodyTarget",
        "ingress-quarantine",
    );
    target["contentDestination"] = content_destination(
        "IngressBodyDirectory",
        source,
        "ImmutableIngressBody",
        content.clone(),
    );
    target["expectedBodyIdentity"] = content.clone();
    target["auditReferenceReceipts"]["items"] = Value::Array(Vec::new());
    target["episodeReferenceReceipts"]["items"] = Value::Array(Vec::new());
    target["quarantineDestination"] = content_destination(
        "QuarantineDirectory",
        destination,
        "QuarantineArtifact",
        content,
    );
    let disposition = json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": "ContradictoryIngressBodyQuarantined",
        "kind": "ReconcileIngressBody",
    });
    let operation = filesystem_operation(
        "ReconcileIngressBodyOperation",
        "ReconcileIngressBody",
        &target,
        &disposition,
        vec![
            fsync_requirement(
                1,
                "FileFsyncReceipt",
                "QuarantineDirectory",
                destination_name,
                Some("QuarantineArtifact"),
            ),
            fsync_requirement(
                2,
                "DirectoryFsyncReceipt",
                "IngressBodyDirectory",
                source_name,
                None,
            ),
            fsync_requirement(
                3,
                "DirectoryFsyncReceipt",
                "QuarantineDirectory",
                destination_name,
                None,
            ),
        ],
    );
    (target, disposition, operation)
}

fn append_inventories(
    execution: &mut RecoveryExecution,
    journals: &mut StoreJournals,
    directories: &FixedDirectoryCapabilities,
    immutable_bundle: Option<Value>,
) {
    for category in [
        "ImmutableBundles",
        "IngressBodies",
        "HandlerClosures",
        "EpisodeBoundaries",
    ] {
        let items = if category == "ImmutableBundles" {
            immutable_bundle.iter().cloned().collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let total_byte_length = items
            .iter()
            .map(|item| {
                item.pointer("/bundleContentIdentity/byteLength")
                    .and_then(Value::as_str)
                    .unwrap()
                    .parse::<u64>()
                    .unwrap()
            })
            .sum::<u64>();
        let items = Value::Array(items);
        let inventory = json!({
            "schemaVersion": V3Schema::RecoveryInventory.version(),
            "planId": execution.plan.value["planId"],
            "recoveryPlanReceipt": execution.plan_receipt.to_embedded_value(),
            "category": category,
            "items": items,
            "itemCount": items.as_array().unwrap().len().to_string(),
            "totalByteLength": total_byte_length.to_string(),
            "itemVectorDigest": domain_digest(
                "cortexkit-chaos-aimock-recovery-inventory-items/v1",
                &items,
            ).unwrap(),
            "sourceJournalPrefixHeads": {
                "schemaVersion": "chaos.aimock-recovery-nested/v1",
                "tag": "SourceJournalPrefixHeads",
                "authority": journals.replay(AUTHORITY_JOURNAL_ID).unwrap()
                    .latest_receipt().unwrap().to_embedded_value(),
                "episodes": null,
                "commands": null,
                "audit": journals.replay(AUDIT_JOURNAL_ID).unwrap()
                    .latest_receipt().unwrap().to_embedded_value(),
            },
        });
        execution
            .append_inventory(&canonical(&inventory), journals, directories)
            .unwrap();
    }
}

fn bind_empty_pre_recovery_inventories(plan: &mut Value, heads: &[Value]) {
    for (preimage_field, root_field, directory_role) in [
        (
            "preRecoveryImmutableBundlesInventory",
            "preRecoveryImmutableBundleInventoryRoot",
            Some("CommandBundleDirectory"),
        ),
        (
            "preRecoveryIngressBodiesInventory",
            "preRecoveryIngressBodyInventoryRoot",
            Some("IngressBodyDirectory"),
        ),
        (
            "preRecoveryHandlerClosuresInventory",
            "preRecoveryHandlerClosureInventoryRoot",
            None,
        ),
        (
            "preRecoveryEpisodeBoundariesInventory",
            "preRecoveryEpisodeBoundaryInventoryRoot",
            None,
        ),
    ] {
        for scope_field in ["volumeGeneration", "volumeEnrollmentHeadDigest"] {
            plan[preimage_field][scope_field] = plan[scope_field].clone();
        }
        plan[preimage_field]["preRecoveryHeads"] = Value::Array(heads.to_vec());
        plan[preimage_field]["items"] = Value::Array(Vec::new());
        plan[preimage_field]["itemCount"] = Value::String("0".to_owned());
        plan[preimage_field]["vectorDigest"] = Value::String(
            domain_digest_u64(
                "cortexkit-chaos-aimock-pre-recovery-inventory-vector/v1",
                &Value::Array(Vec::new()),
            )
            .unwrap(),
        );
        if let Some(directory_role) = directory_role {
            plan[preimage_field]["directoryIdentity"]["directoryRole"] =
                Value::String(directory_role.to_owned());
        }
        plan[root_field] = Value::String(
            domain_digest_u64(
                "cortexkit-chaos-aimock-pre-recovery-inventory-root/v1",
                &plan[preimage_field],
            )
            .unwrap(),
        );
    }
}

fn bind_observed_store_replay_inventories(
    plan: &mut Value,
    adapter: &mut AuthorityLifecycleAdapter,
) {
    let completed = adapter
        .journals
        .complete_descriptor_replay()
        .expect("test Store replay completes through every descriptor");
    let inventories = store_replay_inventory_roots(
        &completed,
        &adapter.journals,
        &adapter.directories,
        &adapter.roots,
    )
    .expect("test Store replay produces exact inventory roots");
    for (preimage_field, root_field, inventory) in [
        (
            "preRecoveryImmutableBundlesInventory",
            "preRecoveryImmutableBundleInventoryRoot",
            inventories.immutable_bundles,
        ),
        (
            "preRecoveryIngressBodiesInventory",
            "preRecoveryIngressBodyInventoryRoot",
            inventories.ingress_bodies,
        ),
        (
            "preRecoveryHandlerClosuresInventory",
            "preRecoveryHandlerClosureInventoryRoot",
            inventories.handler_closures,
        ),
        (
            "preRecoveryEpisodeBoundariesInventory",
            "preRecoveryEpisodeBoundaryInventoryRoot",
            inventories.episode_boundaries,
        ),
    ] {
        plan[preimage_field] = inventory.preimage;
        plan[root_field] = Value::String(inventory.root_digest);
    }
}

fn test_signing_key(byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[byte; 32])
}

fn trusted_key(role: &str, key_id: &str, key: &SigningKey) -> TrustedBootstrapKey {
    let mut spki_der = SPKI_PREFIX.to_vec();
    spki_der.extend_from_slice(key.verifying_key().as_bytes());
    trusted_bootstrap_key_from_parts(role, key_id, &digest(&spki_der), "Ed25519", spki_der)
        .expect("test Ed25519 key is valid")
}

struct TestAnchorSources {
    pre_lock_session_hello_bytes: Vec<u8>,
    active_campaign_bytes: Vec<u8>,
    host_witness_enrollment_bytes: Vec<u8>,
    campaign_id: String,
    scenario_id: String,
    universe: u64,
    admission_head_digest: String,
    pvc_uid: String,
    volume_handle: String,
    volume_generation: u64,
    volume_enrollment_head_digest: String,
    current_volume_head_payload_bytes: Vec<u8>,
    connection_attempt_id: String,
    connection_challenge: [u8; 32],
    trusted_keys: Vec<TrustedBootstrapKey>,
    rotated_controller: bool,
}

fn test_canonical_bytes<Schema, Encoding, VerifiedProjection>(
    bytes: Vec<u8>,
    verified_projection: VerifiedProjection,
) -> CanonicalBytesV2<Schema, Encoding, VerifiedProjection> {
    CanonicalBytesV2 {
        bytes,
        verified_projection,
        binding: PhantomData,
    }
}

fn test_sha256(value: &str) -> Sha256 {
    let decoded = hex::decode(value).expect("test SHA-256 is hex");
    Sha256(decoded.try_into().expect("test SHA-256 has 32 bytes"))
}

fn test_verified_vector<T, const MIN: usize, const MAX: usize>(
    values: Vec<T>,
) -> VerifiedBoundedVector<T, MIN, MAX> {
    VerifiedBoundedVector::try_new(values).expect("test vector satisfies its type-level bounds")
}

fn test_record_ref() -> AdmissionRecordRefV2 {
    AdmissionRecordRefV2 {
        record_bytes: Vec::new(),
        record_sha256: Sha256([0; 32]),
        receipt: Value::Null,
        head: Value::Null,
        position: Value::Null,
        record_kind: String::new(),
    }
}

fn test_verified_admission_record_ref(label: &str, seed: u64) -> VerifiedAdmissionRecordRefV2 {
    let fixture = admission_authority_test_fixture(
        label,
        &[admission_authority_test_fence("Genesis", 1, 1, seed)],
    );
    let replay = verified_admission_record_test_replay(&fixture);
    resolve_admission_record(&admission_record_pointer(&fixture.records[0]), &replay)
        .expect("test admission reference passes the production resolver")
}

fn pre_marker_test_file_identity() -> Value {
    json!({
        "device": "71",
        "inode": "72",
        "nodeType": "Regular",
        "uid": 0,
        "gid": 0,
        "mode": "0600",
        "nlink": 1,
    })
}

fn pre_marker_test_file_id() -> String {
    domain_digest(
        "cortexkit-chaos-admission-authority-file-identity-digest/v2",
        &pre_marker_test_file_identity(),
    )
    .expect("test admission file identity digest")
}

fn active_campaign_marker_test_position(sequence: u64) -> Value {
    json!({
        "sourceId": "chaos-admission-authority",
        "fileId": pre_marker_test_file_id(),
        "executorTerm": 1,
        "sequence": sequence,
        "offset": sequence * 1_000,
        "recordSha256": format!("{:x}", sequence % 16).repeat(64),
    })
}

/// The CampaignCa every test marker names. Test bundles and roster genesis recipes sign with this
/// key wherever they claim to be the marker's CampaignCa.
fn active_campaign_marker_test_campaign_ca() -> SigningKey {
    SigningKey::from_bytes(&[31; 32])
}

/// The AdmissionSigner every test marker names, with key ID `admission-signer-1`.
fn active_campaign_marker_test_admission_signer() -> SigningKey {
    SigningKey::from_bytes(&[32; 32])
}

fn active_campaign_marker_test_value(campaign_id: &str) -> Value {
    let campaign_ca_spki = trust_roster_test_spki(&active_campaign_marker_test_campaign_ca());
    let admission_signer_spki =
        trust_roster_test_spki(&active_campaign_marker_test_admission_signer());
    json!({
        "schemaVersion": "chaos.active-campaign-marker/v1",
        "campaignId": campaign_id,
        "hostLease": {
            "leaseId": "a1".repeat(32),
            "hostIncarnation": "host-incarnation",
            "rootGeneration": 1,
            "exclusive": true,
            "acquiredPosition": active_campaign_marker_test_position(2),
        },
        "campaignCaSpkiBase64": BASE64.encode(&campaign_ca_spki),
        "campaignCaSpkiSha256": digest(&campaign_ca_spki),
        "admissionSignerKeyId": "admission-signer-1",
        "admissionSignerSpkiBase64": BASE64.encode(&admission_signer_spki),
        "admissionSignerSpkiSha256": digest(&admission_signer_spki),
        "releaseManifestSha256": "3".repeat(64),
        "runtimeImagePolicySha256": "4".repeat(64),
        "releaseIdentity": {
            "repository": "cortexkit/chaos",
            "runId": 1,
            "runAttempt": 1,
            "headSha": "5".repeat(40),
            "headRef": "refs/heads/main",
        },
        "campaignCaCreatedPosition": active_campaign_marker_test_position(3),
        "admissionSignerCreatedPosition": active_campaign_marker_test_position(4),
        "capabilityEvaluationPosition": active_campaign_marker_test_position(5),
        "networkCompilationPosition": active_campaign_marker_test_position(6),
        "admissionPosition": active_campaign_marker_test_position(7),
    })
}

fn active_campaign_marker_test_bytes(campaign_id: &str) -> Vec<u8> {
    canonical(&active_campaign_marker_test_value(campaign_id))
}

fn active_campaign_marker_test_file(
    label: &str,
    bytes: &[u8],
) -> (TempStore, PathBuf, (u32, u32)) {
    let (temporary, root, owner) = prepared_store(label);
    let path = root.join("active-campaign.json");
    std::fs::write(&path, bytes).expect("write test active-campaign marker");
    std::fs::set_permissions(&path, Permissions::from_mode(0o444))
        .expect("set test active-campaign marker mode");
    (temporary, path, (owner.uid, owner.gid))
}

fn read_active_campaign_marker_test_file(
    path: &Path,
    owner: (u32, u32),
) -> Result<VerifiedLocalActiveCampaignMarker, ActiveCampaignMarkerRejection> {
    let file = open_active_campaign_marker_descriptor(path)?;
    verify_opened_local_active_campaign_marker(file, owner)
}

fn active_campaign_marker_test_local(bytes: &[u8]) -> VerifiedLocalActiveCampaignMarker {
    let (_temporary, path, owner) = active_campaign_marker_test_file("verified-marker", bytes);
    read_active_campaign_marker_test_file(&path, owner)
        .expect("valid active-campaign marker passes the real descriptor verifier")
}

fn valid_active_campaign_marker_metadata() -> ActiveCampaignMarkerMetadata {
    ActiveCampaignMarkerMetadata {
        device: 1,
        inode: 2,
        node_type: REGULAR_FILE_TYPE,
        uid: 71,
        gid: 72,
        permissions: 0o444,
        special_bits: 0,
        nlink: 1,
        size: 1024,
        modified_seconds: 3,
        modified_nanoseconds: 4,
        changed_seconds: 5,
        changed_nanoseconds: 6,
    }
}

fn test_epoch(
    sources: TestAnchorSources,
) -> (VerifiedBootstrapEpoch, VerifiedLocalActiveCampaignMarker) {
    let TestAnchorSources {
        pre_lock_session_hello_bytes,
        active_campaign_bytes,
        host_witness_enrollment_bytes,
        campaign_id,
        scenario_id,
        universe,
        admission_head_digest,
        pvc_uid,
        volume_handle,
        volume_generation,
        volume_enrollment_head_digest,
        current_volume_head_payload_bytes,
        connection_attempt_id,
        connection_challenge,
        trusted_keys,
        rotated_controller,
    } = sources;

    let marker = active_campaign_marker_test_local(&active_campaign_bytes);
    let (pre_marker_bundle, verified_fence) = verified_pre_marker_test_artifacts(&marker);
    let mut manifest_scope = Some(ManifestAuthorityScope {
        scenario_id: scenario_id.clone(),
        universe,
    });
    let transmitted = std::array::from_fn(|index| {
        let (kind, projection) = if index < VERIFIED_JSON_MANIFEST_MEMBER_COUNT {
            let kind = VERIFIED_JSON_MANIFEST_MEMBER_SPECS[index].kind;
            let projection = if kind == ManifestMemberKind::NetworkCompilerInput {
                ManifestMemberAuthorityProjection::VerifiedWithScope(
                    manifest_scope.take().expect("one manifest scope"),
                )
            } else {
                ManifestMemberAuthorityProjection::VerifiedWithoutScope
            };
            (kind, projection)
        } else {
            let deferral =
                MANIFEST_MEMBER_DEFERRALS[index - VERIFIED_JSON_MANIFEST_MEMBER_COUNT];
            (
                deferral.kind,
                ManifestMemberAuthorityProjection::SemanticallyDeferred(deferral),
            )
        };
        VerifiedManifestMember {
            kind,
            exact_bytes: test_canonical_bytes(Vec::new(), projection),
            sha256: Sha256([0; 32]),
        }
    });
    let manifest = VerifiedJsonManifestMembers {
        local_marker: marker,
        transmitted,
        manifest_member_digests: std::array::from_fn(|_| Sha256([0; 32])),
    };
    let roster = VerifiedBootstrapRosterCarrierVectors {
        roster_carriers: test_verified_vector(vec![test_canonical_bytes(
            b"roster policy carrier bytes".to_vec(),
            RosterCarrierAuthorityProjection,
        )]),
        roster_carrier_digests: test_verified_vector(vec![Sha256([0; 32])]),
        final_roster: trust_roster_test_fixture(rotated_controller)
            .verify()
            .expect("verified test roster"),
    };
    let mut status_values: Vec<_> = trusted_keys
        .into_iter()
        .map(|key| {
            test_canonical_bytes(
                Vec::new(),
                StatusCarrierAuthorityProjection {
                    active_trusted_key: Some(key),
                    host_witness_enrollment: false,
                },
            )
        })
        .collect();
    status_values.push(test_canonical_bytes(
        host_witness_enrollment_bytes,
        StatusCarrierAuthorityProjection {
            active_trusted_key: None,
            host_witness_enrollment: true,
        },
    ));
    while status_values.len() < 6 {
        status_values.push(test_canonical_bytes(
            Vec::new(),
            StatusCarrierAuthorityProjection {
                active_trusted_key: None,
                host_witness_enrollment: false,
            },
        ));
    }
    let status = VerifiedBootstrapStatusCarrierVectors {
        status_carriers: test_verified_vector(status_values),
        status_carrier_digests: test_verified_vector((0..6).map(|_| Sha256([0; 32])).collect()),
    };
    let volume = VerifiedBootstrapVolumeHeadVectors {
        volume_heads: test_verified_vector(vec![test_canonical_bytes(
            current_volume_head_payload_bytes,
            VolumeHeadAuthorityProjection {
                scenario_id,
                universe,
                pvc_uid,
                volume_handle,
                volume_generation,
            },
        )]),
        volume_head_digests: test_verified_vector(vec![test_sha256(
            &volume_enrollment_head_digest,
        )]),
    };
    let ead = VerifiedBootstrapEadVectors {
        ead_frames: std::array::from_fn(|_| {
            test_canonical_bytes(Vec::new(), VerifiedBootstrapEadFrame)
        }),
        ead_frame_digests: std::array::from_fn(|_| Sha256([0; 32])),
        durable_decision: test_verified_admission_record_ref("epoch-durable-decision", 0x42),
        campaign_admitted: test_verified_admission_record_ref("epoch-campaign-admitted", 0x43),
        campaign_lifecycle: test_canonical_bytes(
            Vec::new(),
            CampaignLifecycleAuthorityProjection {
                admission_head_digest: test_sha256(&admission_head_digest),
            },
        ),
    };
    let runtime = VerifiedBootstrapRuntimeObservations {
        runtime_observations: std::array::from_fn(|_| {
            test_canonical_bytes(Vec::new(), VerifiedBootstrapRuntimeObservation)
        }),
        runner_runtime_observation_sha256: Sha256([0; 32]),
        sidecar_runtime_observation_sha256: Sha256([0; 32]),
    };
    let hello = VerifiedPreLockSessionHello {
        hello: test_canonical_bytes(
            pre_lock_session_hello_bytes,
            VerifiedPreLockSessionHelloProjection,
        ),
        volume_head_count: 1,
        volume_head_vector_sha256: Sha256([0; 32]),
        current_volume_head_sha256: Sha256([0; 32]),
        runner_runtime_observation_sha256: Sha256([0; 32]),
        sidecar_runtime_observation_sha256: Sha256([0; 32]),
    };
    let branch = VerifiedBootstrapBranchWitness {
        branch: test_canonical_bytes(Vec::new(), VerifiedBootstrapBranchWitnessProjection),
        branch_sha256: Sha256([0; 32]),
    };
    let accumulated = AccumulatedBootstrapEpochFrames {
        prior_frames: Vec::new(),
        final_manifest_frame: Vec::new(),
        final_manifest_payload: Vec::new(),
        final_manifest_sha256: Sha256([0; 32]),
    };
    let accepted = AcceptedCarrierEpochProjectionV2 {
        carrier_bytes: Vec::new(),
        campaign_id,
        connection_attempt_id,
        connection_challenge,
    };
    project_verified_bootstrap_epoch(
        provisioning_anchor_test_local(0x31),
        accepted,
        pre_marker_bundle,
        verified_fence,
        test_verified_admission_record_ref("epoch-campaign-declared", 0x41),
        accumulated,
        manifest,
        roster,
        status,
        ead,
        volume,
        runtime,
        hello,
        branch,
    )
}

fn test_roots_from_sources(sources: TestAnchorSources) -> VerifiedAuthorityAnchors {
    let (epoch, marker) = test_epoch(sources);
    project_verified_authority_anchors(epoch, marker)
}

fn default_test_anchor_sources(keys: Vec<TrustedBootstrapKey>) -> TestAnchorSources {
    TestAnchorSources {
        pre_lock_session_hello_bytes: Vec::new(),
        active_campaign_bytes: active_campaign_marker_test_bytes("campaign"),
        host_witness_enrollment_bytes: Vec::new(),
        campaign_id: "campaign".to_owned(),
        scenario_id: "scenario".to_owned(),
        universe: 1,
        admission_head_digest: "2".repeat(64),
        pvc_uid: "pvc".to_owned(),
        volume_handle: "volume".to_owned(),
        volume_generation: 1,
        volume_enrollment_head_digest: "3".repeat(64),
        current_volume_head_payload_bytes: Vec::new(),
        connection_attempt_id: "4".repeat(64),
        connection_challenge: [0_u8; 32],
        trusted_keys: keys,
        rotated_controller: false,
    }
}

fn test_roots(keys: Vec<TrustedBootstrapKey>) -> VerifiedAuthorityAnchors {
    test_roots_from_sources(default_test_anchor_sources(keys))
}

const VERIFIED_BOOTSTRAP_EPOCH_FIELD_INVENTORY: [&str; 29] = [
    "current_controller",
    "current_admission_signer",
    "admission_signer_history",
    "local_provisioning_anchor",
    "local_provisioning_anchor_descriptor",
    "accepted",
    "pre_marker_bundle_frame",
    "pre_marker_bundle_frame_sha256",
    "pre_marker_bundle",
    "verified_fence",
    "campaign_declared",
    "declared_lifecycle",
    "final_epoch_manifest_sha256",
    "manifest_members",
    "manifest_member_digests",
    "roster_carriers",
    "roster_carrier_digests",
    "status_carriers",
    "status_carrier_digests",
    "ead_frames",
    "ead_frame_digests",
    "volume_heads",
    "volume_head_digests",
    "durable_decision",
    "campaign_admitted",
    "campaign_lifecycle",
    "runtime_observations",
    "hello",
    "branch",
];

struct EpochFieldDerivation {
    field: &'static str,
    declared_arity: &'static str,
    producer: &'static str,
    producer_output_arity: &'static str,
}

const VERIFIED_BOOTSTRAP_EPOCH_DERIVATION: [EpochFieldDerivation; 29] = [
    EpochFieldDerivation {
        field: "current_controller",
        declared_arity: "1",
        producer: "verify_bootstrap_roster_carriers.final_roster.current_controller",
        producer_output_arity: "1",
    },
    EpochFieldDerivation {
        field: "current_admission_signer",
        declared_arity: "1",
        producer: "verify_bootstrap_roster_carriers.final_roster.admission_signer.key",
        producer_output_arity: "1",
    },
    EpochFieldDerivation {
        field: "admission_signer_history",
        declared_arity: "1..=4",
        producer: "verify_bootstrap_roster_carriers.final_roster.admission_roots",
        producer_output_arity: "1..=4",
    },
    EpochFieldDerivation {
        field: "local_provisioning_anchor",
        declared_arity: "1",
        producer: "verify_opened_local_provisioning_anchor.canonical_bytes",
        producer_output_arity: "1",
    },
    EpochFieldDerivation {
        field: "local_provisioning_anchor_descriptor",
        declared_arity: "1",
        producer: "verify_opened_local_provisioning_anchor.descriptor",
        producer_output_arity: "1",
    },
    EpochFieldDerivation {
        field: "accepted",
        declared_arity: "1",
        producer: "project_accepted_carrier_epoch",
        producer_output_arity: "1",
    },
    EpochFieldDerivation {
        field: "pre_marker_bundle_frame",
        declared_arity: "1",
        producer: "verify_pre_marker_authority_bundle tuple.bundle.verified_epoch_frame",
        producer_output_arity: "2-tuple",
    },
    EpochFieldDerivation {
        field: "pre_marker_bundle_frame_sha256",
        declared_arity: "1",
        producer: "verify_pre_marker_authority_bundle tuple.bundle.verified_epoch_frame_sha256",
        producer_output_arity: "2-tuple",
    },
    EpochFieldDerivation {
        field: "pre_marker_bundle",
        declared_arity: "1",
        producer: "verify_pre_marker_authority_bundle tuple.0",
        producer_output_arity: "2-tuple",
    },
    EpochFieldDerivation {
        field: "verified_fence",
        declared_arity: "1",
        producer: "verify_pre_marker_authority_bundle tuple.1",
        producer_output_arity: "2-tuple",
    },
    EpochFieldDerivation {
        field: "campaign_declared",
        declared_arity: "1",
        producer: "resolve_admission_record(campaignDeclared)",
        producer_output_arity: "1",
    },
    EpochFieldDerivation {
        field: "declared_lifecycle",
        declared_arity: "1",
        producer: "UNVERIFIABLE: no DeclaredCampaignLifecycleV1OneEntry verifier",
        producer_output_arity: "0",
    },
    EpochFieldDerivation {
        field: "final_epoch_manifest_sha256",
        declared_arity: "1",
        producer: "accumulate_bootstrap_epoch_frames.final_manifest_sha256",
        producer_output_arity: "1",
    },
    EpochFieldDerivation {
        field: "manifest_members",
        declared_arity: "15",
        producer: "verify_json_manifest_members.transmitted",
        producer_output_arity: "15",
    },
    EpochFieldDerivation {
        field: "manifest_member_digests",
        declared_arity: "16 (15 transmitted + 1 local)",
        producer: "verify_json_manifest_members.manifest_member_digests",
        producer_output_arity: "16",
    },
    EpochFieldDerivation {
        field: "roster_carriers",
        declared_arity: "1..=4",
        producer: "verify_bootstrap_roster_carriers.roster_carriers",
        producer_output_arity: "1..=4",
    },
    EpochFieldDerivation {
        field: "roster_carrier_digests",
        declared_arity: "1..=4",
        producer: "verify_bootstrap_roster_carriers.roster_carrier_digests",
        producer_output_arity: "1..=4",
    },
    EpochFieldDerivation {
        field: "status_carriers",
        declared_arity: "6..=12",
        producer: "verify_bootstrap_status_carriers.status_carriers",
        producer_output_arity: "6..=12",
    },
    EpochFieldDerivation {
        field: "status_carrier_digests",
        declared_arity: "6..=12",
        producer: "verify_bootstrap_status_carriers.status_carrier_digests",
        producer_output_arity: "6..=12",
    },
    EpochFieldDerivation {
        field: "ead_frames",
        declared_arity: "12",
        producer: "verify_bootstrap_ead_frames.ead_frames",
        producer_output_arity: "12",
    },
    EpochFieldDerivation {
        field: "ead_frame_digests",
        declared_arity: "12",
        producer: "verify_bootstrap_ead_frames.ead_frame_digests",
        producer_output_arity: "12",
    },
    EpochFieldDerivation {
        field: "volume_heads",
        declared_arity: "1..=16",
        producer: "verify_bootstrap_volume_heads.volume_heads",
        producer_output_arity: "1..=16",
    },
    EpochFieldDerivation {
        field: "volume_head_digests",
        declared_arity: "1..=16",
        producer: "verify_bootstrap_volume_heads.volume_head_digests",
        producer_output_arity: "1..=16",
    },
    EpochFieldDerivation {
        field: "durable_decision",
        declared_arity: "1",
        producer: "resolve_admission_record(T9) retained by verify_bootstrap_ead_frames",
        producer_output_arity: "1",
    },
    EpochFieldDerivation {
        field: "campaign_admitted",
        declared_arity: "1",
        producer: "resolve_admission_record(T12) retained by verify_bootstrap_ead_frames",
        producer_output_arity: "1",
    },
    EpochFieldDerivation {
        field: "campaign_lifecycle",
        declared_arity: "1",
        producer: "verify_bootstrap_ead_frames.campaign_lifecycle from verified T12",
        producer_output_arity: "1",
    },
    EpochFieldDerivation {
        field: "runtime_observations",
        declared_arity: "2",
        producer: "verify_bootstrap_runtime_observations.runtime_observations",
        producer_output_arity: "2 (Runner, Sidecar)",
    },
    EpochFieldDerivation {
        field: "hello",
        declared_arity: "1",
        producer: "verify_pre_lock_session_hello.hello",
        producer_output_arity: "1",
    },
    EpochFieldDerivation {
        field: "branch",
        declared_arity: "1",
        producer: "verify_bootstrap_branch_witness.branch",
        producer_output_arity: "1",
    },
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VerifiedBootstrapEpochMintVerdict {
    Accepted,
    Rejected,
}

fn verified_bootstrap_epoch_mint_contract_verdict(
    authority_bearing_rows: usize,
) -> VerifiedBootstrapEpochMintVerdict {
    if authority_bearing_rows == 28 {
        VerifiedBootstrapEpochMintVerdict::Accepted
    } else {
        VerifiedBootstrapEpochMintVerdict::Rejected
    }
}

const AUTHORITY_ANCHOR_SOURCE_TRACE: [(&str, &str); 18] = [
    ("current_controller", "epoch.current_controller"),
    ("current_admission_signer", "epoch.current_admission_signer"),
    ("admission_signer_history", "epoch.admission_signer_history"),
    ("pre_lock_session_hello_bytes", "epoch.hello"),
    (
        "active_campaign_bytes",
        "verified local read of /var/lib/cortexkit-chaos/active-campaign.json",
    ),
    ("host_witness_enrollment_bytes", "epoch.status_carriers"),
    ("campaign_id", "epoch.accepted"),
    ("scenario_id", "epoch.manifest_members"),
    ("universe", "epoch.manifest_members"),
    ("active_marker_digest", "epoch.pre_marker_bundle"),
    ("admission_head_digest", "epoch.campaign_lifecycle"),
    ("pvc_uid", "epoch.volume_heads"),
    ("volume_handle", "epoch.volume_heads"),
    ("volume_generation", "epoch.volume_heads"),
    ("volume_enrollment_head_digest", "epoch.volume_head_digests"),
    ("current_volume_head_payload_bytes", "epoch.volume_heads"),
    ("connection_challenge", "epoch.accepted"),
    ("trusted_keys", "epoch.status_carriers"),
];

const EPOCH_FIELDS_DELIBERATELY_UNPROJECTED: [(&str, &str); 18] = [
    (
        "local_provisioning_anchor",
        "retained for the later host-bootstrap compiler; the authority lifecycle does not read it",
    ),
    (
        "local_provisioning_anchor_descriptor",
        "descriptor provenance is retained for later host-bootstrap use",
    ),
    (
        "pre_marker_bundle_frame",
        "the authority layer needs the verified bundle projection, not its transport frame",
    ),
    (
        "pre_marker_bundle_frame_sha256",
        "the digest binds epoch transport and is not a lifecycle comparison anchor",
    ),
    (
        "verified_fence",
        "fence verification precedes projection and the lifecycle consumes no fence carrier",
    ),
    (
        "campaign_declared",
        "the final verified lifecycle supplies the authority admission-head anchor",
    ),
    (
        "declared_lifecycle",
        "the one-entry lifecycle is retained as bootstrap evidence, not an authority anchor",
    ),
    (
        "final_epoch_manifest_sha256",
        "the final transport digest is retained outside the authority read-scope",
    ),
    (
        "manifest_member_digests",
        "manifest bytes already carry the verified scenario scope used by the authority projection",
    ),
    (
        "roster_carriers",
        "roster carriers retain raw policy history; current and historical admission-signer roots are projected separately, while subject keys still come only from enrollment/status",
    ),
    (
        "roster_carrier_digests",
        "roster digests bind roster-policy history and cannot stand in for subject enrollment bytes",
    ),
    (
        "status_carrier_digests",
        "the projection consumes keys and host-witness enrollment bytes from verified status carriers, not digest aliases",
    ),
    (
        "ead_frames",
        "EAD frames establish the epoch but are not direct lifecycle comparison anchors",
    ),
    (
        "ead_frame_digests",
        "EAD vector bindings establish the epoch and stay outside the authority read-scope",
    ),
    (
        "durable_decision",
        "the campaign lifecycle already carries the verified admission-head value used here",
    ),
    (
        "campaign_admitted",
        "the admitted record establishes the final lifecycle before this projection",
    ),
    (
        "runtime_observations",
        "runtime observations establish bootstrap acceptance but are not authority anchors",
    ),
    (
        "branch",
        "branch evidence selects the verified epoch and is not reread by the lifecycle",
    ),
];

const ANCHORS_SOURCED_ELSEWHERE_BY_DESIGN: [(&str, &str); 1] = [(
    "active_campaign_bytes",
    "the sidecar's own marker read supplies the L200 digest carried into L206 dual-signed digest agreement; descriptor identity is not treated as content equality",
)];

const ANCHORS_WITH_UNRESOLVED_V2_SOURCE: [(&str, &str); 0] = [];
