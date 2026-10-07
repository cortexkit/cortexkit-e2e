use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chaos_wire::aimock_v3::{
    AUDIT_JOURNAL_ID, CHAOS_AIMOCK_V3_DOMAIN_SEPARATIONS, COMMAND_JOURNAL_ID,
    CryptographicallyVerifiedAgainstSuppliedKeys, EPISODE_JOURNAL_ID, MAX_COMMAND_BUNDLE_BYTES,
    MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES, MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES,
    MAX_PROVIDER_BODY_BYTES, PreRecoveryEmbeddedInventoryCategorySizes,
    PreRecoveryInventoryCategoryForParity, PreRecoveryInventoryContentScanBudgetForParity,
    PreRecoveryInventoryScopeForParity, PreRecoveryPhysicalInventoryObservationForParity,
    RetainedStoreReplayEntryForParity, SuppliedPublicKey, SuppliedPublicKeyVector, V3CapClass,
    V3Schema, VerifiedStoreDirectory, ZERO_SHA256,
    build_pre_recovery_journal_inventory_root_for_parity,
    build_pre_recovery_physical_inventory_root_for_parity,
    classified_encoded_inner_schema_for_offline_parity, encode_native_store_frame_v3,
    enforce_pre_recovery_embedded_inventory_cap_for_parity, enforce_v3_cap_for_testing,
    parse_v3_artifact_for_parity, validate_pre_recovery_inventory_root_preimage_for_parity,
    verify_signed_control_envelope_v3_against_supplied_keys,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};
fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn registered_domain_digest(id: &str, value: &Value) -> String {
    let (_, domain, length_encoding) = CHAOS_AIMOCK_V3_DOMAIN_SEPARATIONS
        .iter()
        .find(|(candidate, _, _)| *candidate == id)
        .expect("generated domain");
    let bytes = canonical(value);
    let mut preimage = Vec::new();
    preimage.extend_from_slice(domain.as_bytes());
    preimage.push(0);
    match *length_encoding {
        "U32BE" => preimage.extend_from_slice(&(bytes.len() as u32).to_be_bytes()),
        "U64BE" => preimage.extend_from_slice(&(bytes.len() as u64).to_be_bytes()),
        other => panic!("unknown generated domain length encoding: {other}"),
    }
    preimage.extend_from_slice(&bytes);
    digest(&preimage)
}

fn canonical(value: &Value) -> Vec<u8> {
    chaos_wire::aimock_v3::canonicalize_v3_value_for_testing(value)
}
fn catalog() -> &'static Value {
    static CATALOG: OnceLock<Value> = OnceLock::new();
    CATALOG.get_or_init(|| {
        serde_json::from_str(include_str!("../aimock-v3-schema-catalog.json")).expect("catalog")
    })
}
fn resolve<'a>(root: &'a Value, reference: &str) -> &'a Value {
    &root["$defs"][reference.strip_prefix("#/$defs/").expect("ref")]
}
fn sample(schema: &Value, root: &Value, seed: &str) -> Value {
    if let Some(r) = schema.get("$ref").and_then(Value::as_str) {
        return sample(resolve(root, r), root, seed);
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
        Some("object") => {
            let mut out = Map::new();
            for (key, field) in schema["properties"].as_object().expect("props") {
                out.insert(key.clone(), sample(field, root, &format!("{seed}:{key}")));
            }
            Value::Object(out)
        }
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
                Value::String(digest(seed.as_bytes()))
            } else if pattern.contains("slot-") {
                Value::String("slot-00000000".to_owned())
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
fn fix_semantics(value: &mut Value) {
    if let Some(items) = value.as_array_mut() {
        for item in items {
            fix_semantics(item);
        }
        return;
    }
    let Some(object) = value.as_object_mut() else {
        return;
    };
    for child in object.values_mut() {
        fix_semantics(child);
    }
    if object.get("schemaVersion").and_then(Value::as_str)
        == Some("chaos.aimock-historical-recovery-reconciled/v1")
    {
        object.insert(
            "historicalPhase".to_owned(),
            Value::String("PlanOnly".to_owned()),
        );
        for field in [
            "historicalIntentReceipt",
            "historicalEffect",
            "historicalCompletionReceipt",
            "historicalCompletionResultTag",
            "proofReason",
        ] {
            object.insert(field.to_owned(), Value::Null);
        }
        object.insert("historicalInventoryReceipts".to_owned(), json!([]));
    }
    if object.contains_key("notBefore") && object.contains_key("expiresAt") {
        object.insert("notBefore".to_owned(), Value::String("1".to_owned()));
        object.insert("expiresAt".to_owned(), Value::String("2".to_owned()));
    }
    if object.contains_key("authorityReceipt")
        && object.contains_key("authorityHead")
        && object.contains_key("episodesHead")
        && object.contains_key("commandsHead")
        && object.contains_key("auditHead")
    {
        for axis in ["authority", "episodes", "commands", "audit"] {
            let receipt = object[&format!("{axis}Receipt")].clone();
            let head = object[&format!("{axis}Head")].as_object_mut().unwrap();
            if receipt.is_null() {
                head.insert("sequence".to_owned(), Value::String("0".to_owned()));
                head.insert("endOffset".to_owned(), Value::String("0".to_owned()));
                head.insert(
                    "headDigest".to_owned(),
                    Value::String(ZERO_SHA256.to_owned()),
                );
            } else {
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
    let keys: Vec<String> = object.keys().cloned().collect();
    for key in keys {
        if !key.ends_with("Base64") {
            continue;
        }
        let mut bytes = BASE64
            .decode(object[&key].as_str().unwrap())
            .unwrap_or_default();
        if bytes.is_empty()
            && let Some(expected) = classified_encoded_inner_schema_for_offline_parity(object, &key)
                .ok()
                .flatten()
            && let Some(schema_root) = catalog()["schemas"]
                .get(&expected)
                .map(|entry| &entry["schema"])
        {
            let mut inner = sample(schema_root, schema_root, &format!("embedded:{key}"));
            if expected == "chaos.signed-control-envelope/v3"
                && let Some(payload_type) = match key.as_str() {
                    "actionEnvelopeBase64" | "actionEnvelopeBytesBase64" => Some("action-identity"),
                    "witnessEnvelopeBase64" | "witnessEnvelopeBytesBase64" => {
                        Some("aimock-witness")
                    }
                    "freshnessLeaseEnvelopeBase64" | "freshnessLeaseEnvelopeBytesBase64" => {
                        Some("aimock-freshness-lease")
                    }
                    _ => None,
                }
            {
                inner["payloadType"] = Value::String(payload_type.to_owned());
            }
            fix_semantics(&mut inner);
            bytes = canonical(&inner);
        }
        if key.contains("signature") || key.contains("Signature") {
            bytes = vec![0; 64];
        }
        if key.to_ascii_lowercase().contains("challenge") {
            bytes = vec![0; 32];
        }
        object.insert(key.clone(), Value::String(BASE64.encode(&bytes)));
        let prefix = key.trim_end_matches("Base64");
        let base = prefix.trim_end_matches("Bytes");
        for digest_key in [
            format!("{prefix}Sha256"),
            format!("{base}Sha256"),
            format!("{prefix}Digest"),
            format!("{base}Digest"),
        ] {
            if object.contains_key(&digest_key) {
                object.insert(digest_key, Value::String(digest(&bytes)));
            }
        }
        for length_key in [
            format!("{prefix}ByteLength"),
            format!("{base}ByteLength"),
            "byteLength".to_owned(),
        ] {
            if object.contains_key(&length_key) {
                object.insert(length_key, Value::String(bytes.len().to_string()));
            }
        }
    }
    if object.get("tag").and_then(Value::as_str) == Some("CanonicalBytes") {
        let exact = BASE64
            .decode(object["bytesBase64"].as_str().unwrap())
            .unwrap();
        object.insert("sha256".to_owned(), Value::String(digest(&exact)));
        object.insert(
            "byteLength".to_owned(),
            Value::String(exact.len().to_string()),
        );
    }
    match object.get("schemaVersion").and_then(Value::as_str) {
        Some("chaos.signed-control-envelope/v3") => {
            let role = match object.get("payloadType").and_then(Value::as_str) {
                Some("action-identity") => "controller",
                Some("aimock-witness") => "host-witness",
                Some("aimock-freshness-lease") => "admission-signer",
                _ => "controller",
            };
            object.insert("signerRole".to_owned(), Value::String(role.to_owned()));
        }
        Some("chaos.aimock-authority-bootstrap/v1") => {
            object.insert(
                "payloadEncoding".to_owned(),
                Value::String("CanonicalPayload".to_owned()),
            );
            object.insert(
                "payloadSchemaVersion".to_owned(),
                Value::String("chaos.aimock-pre-lock-session-hello/v1".to_owned()),
            );
            object.insert(
                "payloadTag".to_owned(),
                Value::String("PreLockSessionHello".to_owned()),
            );
        }
        Some("chaos.aimock-runner-event/v1") => {
            object.insert(
                "payloadEncoding".to_owned(),
                Value::String("SingleSignerEnvelope".to_owned()),
            );
            object.insert(
                "payloadSchemaVersion".to_owned(),
                Value::String("chaos.aimock-freshness-head/v1".to_owned()),
            );
            object.insert(
                "payloadTag".to_owned(),
                Value::String("FreshnessHead".to_owned()),
            );
        }
        Some("chaos.aimock-authority-record/v1") => {
            object.insert(
                "payloadEncoding".to_owned(),
                Value::String("DualSignerEnvelope".to_owned()),
            );
            object.insert(
                "payloadSchemaVersion".to_owned(),
                Value::String("chaos.aimock-no-prior-enrollment/v1".to_owned()),
            );
            object.insert(
                "payloadTag".to_owned(),
                Value::String("NoPriorEnrollment".to_owned()),
            );
        }
        Some("chaos.aimock-repair-intent/v1") => {
            let target = object["targetIdentity"].clone();
            let disposition = object["intendedLegalDisposition"].clone();
            let operation = object["operationParameters"].as_object_mut().unwrap();
            operation.insert("targetIdentity".to_owned(), target);
            operation.insert("intendedLegalDisposition".to_owned(), disposition);
        }
        Some("chaos.aimock-abandoned/v3" | "chaos.aimock-delivery-ambiguous/v3") => {
            let cause = object["cause"].clone();
            object["causeEvidence"]
                .as_object_mut()
                .unwrap()
                .insert("tag".to_owned(), cause);
        }
        _ => {}
    }
    for key in ["payloadBase64", "payloadBytesBase64"] {
        if object.get(key).and_then(Value::as_str) == Some("")
            && let Some(expected) = classified_encoded_inner_schema_for_offline_parity(object, key)
                .ok()
                .flatten()
            && let Some(root) = catalog()["schemas"]
                .get(&expected)
                .map(|entry| &entry["schema"])
        {
            let mut inner = sample(root, root, &format!("embedded:{key}"));
            fix_semantics(&mut inner);
            let bytes = canonical(&inner);
            object.insert(key.to_owned(), Value::String(BASE64.encode(&bytes)));
            let prefix = key.trim_end_matches("Base64");
            let base = prefix.trim_end_matches("Bytes");
            for digest_key in [format!("{prefix}Sha256"), format!("{base}Sha256")] {
                if object.contains_key(&digest_key) {
                    object.insert(digest_key, Value::String(digest(&bytes)));
                }
            }
            for length_key in [format!("{prefix}ByteLength"), format!("{base}ByteLength")] {
                if object.contains_key(&length_key) {
                    object.insert(length_key, Value::String(bytes.len().to_string()));
                }
            }
        }
    }
    let death = match object.get("schemaVersion").and_then(Value::as_str) {
        Some("chaos.aimock-client-death-envelope/v1") => Some(&mut *object),
        Some("chaos.aimock-death-proof/v1") => object
            .get_mut("proofPayload")
            .and_then(Value::as_object_mut),
        _ => None,
    };
    if let Some(death) = death
        && death.get("attempt") == Some(&json!(0))
    {
        for field in [
            "handlerRef",
            "processRef",
            "handlerIncarnationRef",
            "lockedProviderIdentityDigest",
            "handlerEnteredReceipt",
            "currentAttemptReceipt",
        ] {
            death.insert(field.to_owned(), Value::Null);
        }
    }
    match object.get("tag").and_then(Value::as_str) {
        Some("AimockDeathProof") => {
            let digest_value = registered_domain_digest("deathProof", &object["proofPayload"]);
            object.insert("proofDigest".to_owned(), Value::String(digest_value));
        }
        Some("ProviderRequestIdentity") => {
            let value = json!({"method":object["method"],"rawTarget":object["rawTarget"],"normalizedHeaders":object["normalizedHeaders"],"bodyIdentity":object["bodyIdentity"]});
            object.insert(
                "providerRequestIdentitySha256".to_owned(),
                Value::String(registered_domain_digest("providerRequest", &value)),
            );
        }
        Some("HandlerClosureProof") => {
            let mut value = object.clone();
            value.remove("proofSha256");
            object.insert(
                "proofSha256".to_owned(),
                Value::String(registered_domain_digest(
                    "handlerClosureProof",
                    &Value::Object(value),
                )),
            );
        }
        Some("QuiescenceEvidence") => {
            let mut value = object.clone();
            value.remove("quiescenceEvidenceSha256");
            object.insert(
                "quiescenceEvidenceSha256".to_owned(),
                Value::String(registered_domain_digest(
                    "quiescenceEvidence",
                    &Value::Object(value),
                )),
            );
        }
        Some("DeliveryRequest") => {
            let mut value = object.clone();
            value.remove("deliveryRequestSha256");
            object.insert(
                "deliveryRequestSha256".to_owned(),
                Value::String(registered_domain_digest(
                    "deliveryRequest",
                    &Value::Object(value),
                )),
            );
        }
        Some("RequiredFsyncReceiptVector") => {
            object.insert(
                "vectorSha256".to_owned(),
                Value::String(registered_domain_digest(
                    "requiredFsyncVector",
                    &object["items"],
                )),
            );
        }
        _ => {}
    }
}
fn bind_prior_episode_receipts_for_test(value: &mut Value) {
    if let Some(items) = value.as_array_mut() {
        for item in items {
            bind_prior_episode_receipts_for_test(item);
        }
        return;
    }
    let Some(object) = value.as_object_mut() else {
        return;
    };
    if object.get("tag").and_then(Value::as_str) == Some("PriorEpisodeCut")
        && !object["storeAppendReceipt"].is_null()
    {
        object["storeAppendReceipt"]["journalId"] = Value::String(EPISODE_JOURNAL_ID.to_owned());
    }
    for child in object.values_mut() {
        bind_prior_episode_receipts_for_test(child);
    }
    let fields = object
        .keys()
        .filter(|field| field.ends_with("Base64"))
        .cloned()
        .collect::<Vec<_>>();
    for field in fields {
        if matches!(
            classified_encoded_inner_schema_for_offline_parity(object, &field),
            Ok(Some(_))
        ) {
            let Some(encoded) = object[&field].as_str() else {
                continue;
            };
            if let Ok(mut inner) = serde_json::from_slice::<Value>(&BASE64.decode(encoded).unwrap())
            {
                bind_prior_episode_receipts_for_test(&mut inner);
                object.insert(field, Value::String(BASE64.encode(canonical(&inner))));
            }
        }
    }
}
fn schema_root(schema: V3Schema) -> Value {
    catalog()["schemas"][schema.version()]["schema"].clone()
}
fn receipt_head(receipt: &Value) -> Value {
    json!({
        "schemaVersion": "chaos.aimock-journal-head-binding/v1",
        "tag": "JournalHeadBinding",
        "journalId": receipt["journalId"],
        "fileIdentity": receipt["fileIdentity"],
        "sequence": receipt["sequence"],
        "endOffset": receipt["endOffset"],
        "headDigest": receipt["headDigest"],
    })
}

fn historical_plan_only_value() -> Value {
    let root = schema_root(V3Schema::HistoricalRecoveryReconciled);
    let mut value = sample(&root, &root, "historical-plan-only");
    fix_semantics(&mut value);
    value["historicalRecoveryPlanReceipt"]["journalId"] =
        Value::String(AUDIT_JOURNAL_ID.to_owned());
    value["historicalArtifactReceipt"] = value["historicalRecoveryPlanReceipt"].clone();
    value["historicalAuditHead"] = receipt_head(&value["historicalArtifactReceipt"]);
    value["historicalIntendedDispositionSha256"] = Value::String(registered_domain_digest(
        "historicalIntendedDisposition",
        &value["historicalIntendedDisposition"],
    ));
    value["replayEvidence"]["historicalPlanId"] = value["historicalPlanId"].clone();
    value["replayEvidence"]["historicalRepairId"] = value["historicalRepairId"].clone();
    value["replayEvidence"]["historicalArtifactReceipt"] =
        value["historicalArtifactReceipt"].clone();
    value["replayEvidence"]["auditSuffixReceipts"] = json!([]);
    value["replayEvidence"]["matchingIntentReceipt"] = Value::Null;
    value
}

fn schema_contains_effect_recipe(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().any(schema_contains_effect_recipe),
        Value::Object(object) => {
            if object
                .get("properties")
                .and_then(Value::as_object)
                .and_then(|properties| properties.get("tag"))
                .and_then(|tag| tag.get("const"))
                .and_then(Value::as_str)
                == Some("EffectAuditAppendRecipe")
            {
                return true;
            }
            object.values().any(schema_contains_effect_recipe)
        }
        _ => false,
    }
}

fn recovery_recipe_modes(root: &Value, union_name: &str) -> BTreeSet<String> {
    let mut modes = BTreeSet::new();
    for branch in root["$defs"][union_name]["oneOf"]
        .as_array()
        .expect("recovery union")
    {
        let arm = branch
            .get("$ref")
            .and_then(Value::as_str)
            .map(|reference| resolve(root, reference))
            .unwrap_or(branch);
        let properties = arm["properties"].as_object().expect("arm properties");
        let kind = properties["kind"]["const"].as_str().expect("arm kind");
        for (field, property) in properties {
            if property.get("$ref").is_some() || !schema_contains_effect_recipe(property) {
                continue;
            }
            let optional = property["anyOf"]
                .as_array()
                .is_some_and(|items| items.iter().any(|item| item["type"] == "null"));
            modes.insert(format!(
                "{kind}:{field}:{}",
                if optional { "optional" } else { "required" }
            ));
        }
    }
    modes
}

fn temp_path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "{label}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}
#[test]
fn complete_allowlist_is_structurally_closed_for_every_missing_or_extra_field() {
    for schema in V3Schema::ALL {
        if matches!(
            schema,
            V3Schema::NativeStoreFrame
                | V3Schema::ProductionActualStoreCorpus
                | V3Schema::NormalizedStoreCorpus
        ) {
            continue;
        }
        let root = schema_root(*schema);
        let mut value = sample(&root, &root, schema.version());
        fix_semantics(&mut value);
        let validator = jsonschema::draft7::new(&root).expect("compile schema");
        assert!(
            validator.is_valid(&value),
            "{} structural sample",
            schema.version()
        );
        for field in value.as_object().unwrap().keys() {
            let mut changed = value.clone();
            changed.as_object_mut().unwrap().remove(field);
            assert!(
                !validator.is_valid(&changed),
                "{} missing {field}",
                schema.version()
            );
        }
        let mut extra = value;
        extra
            .as_object_mut()
            .unwrap()
            .insert("unexpected".to_owned(), Value::Bool(true));
        assert!(!validator.is_valid(&extra), "{} extra", schema.version());
    }
}
#[test]
fn all_recovery_union_arms_are_closed() {
    let root = schema_root(V3Schema::RecoveryPlan);
    for name in [
        "RecoveryTarget",
        "RecoveryDisposition",
        "RecoveryOperation",
        "AuthorityPrerequisiteEvidence",
        "PreRecoveryInventoryRootPreimage",
        "InventoryItem",
    ] {
        let definition_root = if name == "RecoveryOperation" {
            schema_root(V3Schema::RepairIntent)
        } else if name == "InventoryItem" {
            schema_root(V3Schema::RecoveryInventory)
        } else {
            root.clone()
        };
        let definition = &definition_root["$defs"][name];
        for (index, arm) in definition["oneOf"]
            .as_array()
            .expect("union")
            .iter()
            .enumerate()
        {
            let mut value = sample(arm, &definition_root, &format!("{name}:{index}"));
            fix_semantics(&mut value);
            let wrapper = json!({"$schema":"http://json-schema.org/draft-07/schema#","$defs":definition_root["$defs"],"$ref":format!("#/$defs/{name}")});
            let validator = jsonschema::draft7::new(&wrapper).expect("compile");
            assert!(validator.is_valid(&value), "{name} arm {index}");
            for field in value.as_object().expect("union arm object").keys() {
                let mut missing = value.clone();
                missing.as_object_mut().unwrap().remove(field);
                assert!(
                    !validator.is_valid(&missing),
                    "{name} arm {index} missing {field}"
                );
            }
            if value.get("tag").is_some() {
                let mut wrong_tag = value.clone();
                wrong_tag["tag"] = Value::String("UnknownArm".to_owned());
                assert!(
                    !validator.is_valid(&wrong_tag),
                    "{name} arm {index} wrong tag"
                );
            }
            let mut extra = value;
            extra
                .as_object_mut()
                .unwrap()
                .insert("unexpected".to_owned(), Value::Bool(true));
            assert!(!validator.is_valid(&extra), "{name} arm {index} extra");
        }
    }
}
#[test]
fn generated_recovery_kind_registry_has_one_canonical_order_everywhere() {
    let catalog = catalog();
    let generated = &catalog["recoveryKinds"];
    let plan = schema_root(V3Schema::RecoveryPlan);
    let intent = schema_root(V3Schema::RepairIntent);
    let historical = schema_root(V3Schema::HistoricalRecoveryReconciled);
    assert_eq!(
        generated,
        &plan["$defs"]["RecoveryPlanElement"]["properties"]["kind"]["enum"]
    );
    assert_eq!(generated, &intent["properties"]["kind"]["enum"]);
    assert_eq!(
        generated,
        &historical["properties"]["historicalKind"]["enum"]
    );
    let items = generated.as_array().expect("generated recovery kind array");
    assert_eq!(items.len(), 17);
    let kind_set = items
        .iter()
        .map(|item| item.as_str().expect("recovery kind string"))
        .collect::<BTreeSet<_>>();
    assert_eq!(
        kind_set.len(),
        items.len(),
        "generated recovery kind registry contains duplicates"
    );

    let classifications = catalog["recoverySemanticClassifications"]
        .as_array()
        .expect("generated recovery semantic classifications");
    assert_eq!(classifications.len(), items.len());
    assert_eq!(
        classifications
            .iter()
            .map(|entry| entry["kind"].as_str().expect("classification kind"))
            .collect::<Vec<_>>(),
        items
            .iter()
            .map(|item| item.as_str().unwrap())
            .collect::<Vec<_>>()
    );
    let allowed_classes = BTreeSet::from([
        "NonJournal",
        "ObservedJournal",
        "CopyOnlyObservedOrDependent",
        "RequiredSameAuditRecipe",
        "OptionalSameAuditOrNonJournal",
        "OptionalSameAuditOrObservedAudit",
    ]);
    assert!(classifications.iter().all(|entry| {
        allowed_classes.contains(
            entry["predecessorClass"]
                .as_str()
                .expect("predecessor class"),
        )
    }));

    let catalog_modes = catalog["sameAuditRecoveryModes"]
        .as_array()
        .expect("generated same-audit modes")
        .iter()
        .map(|mode| {
            format!(
                "{}:{}:{}",
                mode["kind"].as_str().expect("mode kind"),
                mode["recipeField"].as_str().expect("mode field"),
                if mode["optional"].as_bool().expect("mode optional") {
                    "optional"
                } else {
                    "required"
                }
            )
        })
        .collect::<BTreeSet<_>>();
    let target_modes = recovery_recipe_modes(&plan, "RecoveryTarget");
    let operation_modes = recovery_recipe_modes(&intent, "RecoveryOperation");
    assert_eq!(catalog_modes, target_modes);
    assert_eq!(catalog_modes, operation_modes);
}

#[test]
fn every_generated_recovery_vector_executes_the_rust_parity_validator() {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../fixtures/chaos-wire/aimock-authority.v3.normalized.json"
    ))
    .expect("normalized corpus");
    let mut executed = 0;
    for fixed in corpus["fixedNonKernelInputs"]
        .as_array()
        .expect("fixed inputs")
    {
        let name = fixed["inputName"].as_str().expect("fixed input name");
        if !name.starts_with("recovery-vector-") {
            continue;
        }
        let vector_bytes = BASE64
            .decode(fixed["exactBytes"]["bytesBase64"].as_str().unwrap())
            .expect("vector bytes");
        let vector: Value = serde_json::from_slice(&vector_bytes).expect("recovery vector");
        let artifact = BASE64
            .decode(vector["parityArtifact"]["bytesBase64"].as_str().unwrap())
            .expect("parity artifact bytes");
        let schema = V3Schema::from_version(vector["paritySchemaVersion"].as_str().unwrap())
            .expect("parity schema");
        let result = parse_v3_artifact_for_parity(&artifact, schema);
        let actual = match result {
            Ok(_) => "Accept",
            Err(source) if source.to_string().contains("schema validation failed") => {
                "SchemaReject"
            }
            Err(_) => "SemanticReject",
        };
        assert_eq!(
            actual,
            vector["expectedParityClass"].as_str().unwrap(),
            "{name}"
        );
        executed += 1;
    }
    assert_eq!(executed, 50);
}

#[test]
fn repair_intent_rejects_current_row_and_recipe_copy_drift() {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../fixtures/chaos-wire/aimock-authority.v3.normalized.json"
    ))
    .expect("normalized corpus");
    let fixed = corpus["fixedNonKernelInputs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["inputName"] == "recovery-bridge-plan-receipt-to-row-1-intent")
        .expect("row-1 bridge");
    let bridge_bytes = BASE64
        .decode(fixed["exactBytes"]["bytesBase64"].as_str().unwrap())
        .unwrap();
    let bridge: Value = serde_json::from_slice(&bridge_bytes).unwrap();
    let intent_bytes = BASE64
        .decode(
            bridge["postHocMaterializedExpectation"]["payloadBytes"]["bytesBase64"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    let intent: Value = serde_json::from_slice(&intent_bytes).unwrap();
    parse_v3_artifact_for_parity(&intent_bytes, V3Schema::RepairIntent)
        .expect("canonical AbandonPreparedCommand intent");

    for (label, mutate) in [
        (
            "planId",
            (|value: &mut Value| value["planId"] = Value::String(digest(b"wrong-plan")))
                as fn(&mut Value),
        ),
        (
            "repairId",
            (|value: &mut Value| value["repairId"] = Value::String(digest(b"wrong-repair")))
                as fn(&mut Value),
        ),
        (
            "kind",
            (|value: &mut Value| value["kind"] = Value::String("CloseHandlerAttempt".to_owned()))
                as fn(&mut Value),
        ),
        (
            "recipe-copy",
            (|value: &mut Value| {
                value["operationParameters"]["effectAuditAppendRecipe"]["predecessorSource"]["planId"] =
                    Value::String(digest(b"wrong-operation-recipe"))
            }) as fn(&mut Value),
        ),
        (
            "target-copy",
            (|value: &mut Value| {
                value["operationParameters"]["targetIdentity"]["abandonmentReason"] =
                    Value::String("ProcessActivationChanged".to_owned())
            }) as fn(&mut Value),
        ),
    ] {
        let mut changed = intent.clone();
        mutate(&mut changed);
        assert!(
            parse_v3_artifact_for_parity(&canonical(&changed), V3Schema::RepairIntent).is_err(),
            "{label}"
        );
    }
}

#[test]
fn historical_reconciliation_matches_typescript_parity_semantics() {
    let root = schema_root(V3Schema::HistoricalRecoveryReconciled);
    let plan_only = historical_plan_only_value();
    parse_v3_artifact_for_parity(
        &canonical(&plan_only),
        V3Schema::HistoricalRecoveryReconciled,
    )
    .expect("historical PlanOnly replay");

    let mut intent_proof = plan_only.clone();
    intent_proof["historicalPhase"] = Value::String("IntentWithoutEffect".to_owned());
    let mut intent_receipt = intent_proof["historicalRecoveryPlanReceipt"].clone();
    intent_receipt["sequence"] = Value::String("2".to_owned());
    intent_proof["historicalIntentReceipt"] = intent_receipt.clone();
    intent_proof["historicalArtifactReceipt"] = intent_receipt.clone();
    intent_proof["historicalAuditHead"] = receipt_head(&intent_receipt);
    intent_proof["proofReason"] = Value::String("AlreadyAtExactDisposition".to_owned());
    intent_proof["replayEvidence"] = Value::Null;
    parse_v3_artifact_for_parity(
        &canonical(&intent_proof),
        V3Schema::HistoricalRecoveryReconciled,
    )
    .expect("historical IntentWithoutEffect proof");

    let mut intent_replay = intent_proof.clone();
    intent_replay["proofReason"] = Value::Null;
    intent_replay["replayEvidence"] = sample(
        &root["$defs"]["IntentWithoutEffectReplayAbsenceEvidence"],
        &root,
        "historical-intent-replay",
    );
    fix_semantics(&mut intent_replay["replayEvidence"]);
    intent_replay["replayEvidence"]["historicalPlanId"] = intent_replay["historicalPlanId"].clone();
    intent_replay["replayEvidence"]["historicalRepairId"] =
        intent_replay["historicalRepairId"].clone();
    intent_replay["replayEvidence"]["historicalArtifactReceipt"] = intent_receipt.clone();
    intent_replay["replayEvidence"]["historicalIntentReceipt"] = intent_receipt.clone();
    intent_replay["replayEvidence"]["auditSuffixReceipts"] = json!([]);
    parse_v3_artifact_for_parity(
        &canonical(&intent_replay),
        V3Schema::HistoricalRecoveryReconciled,
    )
    .expect("historical IntentWithoutEffect replay");

    for (label, changed) in [
        ("proof-and-replay", {
            let mut value = intent_replay.clone();
            value["proofReason"] = Value::String("AlreadyAtExactDisposition".to_owned());
            value
        }),
        ("proof-and-replay-neither", {
            let mut value = intent_proof.clone();
            value["proofReason"] = Value::Null;
            value
        }),
        ("intent-locator", {
            let mut value = intent_proof.clone();
            value["historicalArtifactReceipt"] = value["historicalRecoveryPlanReceipt"].clone();
            value
        }),
        ("historical-kind", {
            let mut value = plan_only.clone();
            value["historicalKind"] = Value::String("RetainUnreferencedT0".to_owned());
            value
        }),
        ("intended-digest", {
            let mut value = plan_only.clone();
            value["historicalIntendedDispositionSha256"] =
                Value::String(digest(b"wrong-intended-disposition"));
            value
        }),
    ] {
        assert!(
            parse_v3_artifact_for_parity(
                &canonical(&changed),
                V3Schema::HistoricalRecoveryReconciled
            )
            .is_err(),
            "{label}"
        );
    }

    let effect_disposition = root["$defs"]["RecoveryDisposition"]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .find(|arm| arm["properties"]["tag"]["const"] == "HistoricalEffectReconciled")
        .unwrap();
    let mut effect_value = intent_proof.clone();
    effect_value["historicalPhase"] = Value::String("EffectWithoutCompletion".to_owned());
    effect_value["historicalEffect"] = sample(
        &root["$defs"]["HistoricalJournalEffectReceipt"],
        &root,
        "historical-effect-receipt",
    );
    fix_semantics(&mut effect_value["historicalEffect"]);
    effect_value["historicalEffect"]["resultingReceipt"]["journalId"] =
        Value::String(AUDIT_JOURNAL_ID.to_owned());
    effect_value["historicalEffect"]["resultingReceipt"]["sequence"] =
        Value::String("3".to_owned());
    effect_value["historicalEffect"]["resultingDispositionSha256"] =
        effect_value["historicalIntendedDispositionSha256"].clone();
    effect_value["historicalArtifactReceipt"] =
        effect_value["historicalEffect"]["resultingReceipt"].clone();
    effect_value["historicalAuditHead"] = receipt_head(&effect_value["historicalArtifactReceipt"]);
    effect_value["reconciliationDisposition"] =
        sample(effect_disposition, &root, "historical-effect-disposition");
    effect_value["proofReason"] = Value::Null;
    effect_value["replayEvidence"] = Value::Null;
    parse_v3_artifact_for_parity(
        &canonical(&effect_value),
        V3Schema::HistoricalRecoveryReconciled,
    )
    .expect("historical effect reconciliation");
    let mut effect_digest_drift = effect_value;
    effect_digest_drift["historicalEffect"]["resultingDispositionSha256"] =
        Value::String(digest(b"wrong-effect-disposition"));
    assert!(
        parse_v3_artifact_for_parity(
            &canonical(&effect_digest_drift),
            V3Schema::HistoricalRecoveryReconciled
        )
        .is_err()
    );

    let disposition = root["$defs"]["RecoveryDisposition"]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .find(|arm| arm["properties"]["kind"]["const"] == "AbandonPreparedCommand")
        .unwrap();
    let mut same_audit = intent_replay.clone();
    same_audit["historicalKind"] = Value::String("AbandonPreparedCommand".to_owned());
    same_audit["historicalIntendedDisposition"] = sample(disposition, &root, "abandon-disposition");
    same_audit["historicalIntendedDispositionSha256"] = Value::String(registered_domain_digest(
        "historicalIntendedDisposition",
        &same_audit["historicalIntendedDisposition"],
    ));
    let mut absence = sample(
        &root["$defs"]["SameAuditJournalAppendEffectAbsenceEvidence"],
        &root,
        "same-audit-absence",
    );
    fix_semantics(&mut absence);
    absence["historicalIntentReceipt"] = intent_receipt.clone();
    absence["effectAuditAppendRecipe"]["predecessorSource"]["planId"] =
        same_audit["historicalPlanId"].clone();
    absence["effectAuditAppendRecipe"]["predecessorSource"]["repairId"] =
        same_audit["historicalRepairId"].clone();
    absence["effectAuditAppendRecipe"]["predecessorSource"]["kind"] =
        same_audit["historicalKind"].clone();
    absence["materializedAppendExpectation"]["journalId"] =
        absence["effectAuditAppendRecipe"]["journalId"].clone();
    absence["materializedAppendExpectation"]["payloadSchemaVersion"] =
        absence["effectAuditAppendRecipe"]["payloadSchemaVersion"].clone();
    absence["materializedAppendExpectation"]["payloadBytes"] =
        absence["effectAuditAppendRecipe"]["payloadBytes"].clone();
    absence["materializedAppendExpectation"]["priorReceipt"] = intent_receipt.clone();
    absence["materializedAppendExpectation"]["genesisJournal"] = Value::Bool(false);
    absence["materializedAppendExpectation"]["priorHead"] = receipt_head(&intent_receipt);
    absence["preRecoveryAuditHead"] = same_audit["historicalAuditHead"].clone();
    absence["auditSuffixReceipts"] = json!([]);
    absence["matchingEffectReceipt"] = Value::Null;
    same_audit["replayEvidence"]["effectAbsence"] = absence;
    parse_v3_artifact_for_parity(
        &canonical(&same_audit),
        V3Schema::HistoricalRecoveryReconciled,
    )
    .expect("same-audit historical absence");
    for field in ["planId", "repairId", "kind"] {
        let mut changed = same_audit.clone();
        changed["replayEvidence"]["effectAbsence"]["effectAuditAppendRecipe"]["predecessorSource"]
            [field] = if field == "kind" {
            Value::String("CloseHandlerAttempt".to_owned())
        } else {
            Value::String(digest(format!("wrong-{field}").as_bytes()))
        };
        assert!(
            parse_v3_artifact_for_parity(
                &canonical(&changed),
                V3Schema::HistoricalRecoveryReconciled
            )
            .is_err()
        );
    }
    let mut wrong_head = same_audit;
    wrong_head["replayEvidence"]["effectAbsence"]["preRecoveryAuditHead"] =
        receipt_head(&wrong_head["historicalRecoveryPlanReceipt"]);
    assert!(
        parse_v3_artifact_for_parity(
            &canonical(&wrong_head),
            V3Schema::HistoricalRecoveryReconciled
        )
        .is_err()
    );
}

#[test]
fn deterministic_frame_and_real_receipt_replay_use_actual_descriptor() {
    let root = temp_path("aimock-v3-real");
    std::fs::create_dir(&root).unwrap();
    let path = root.join(AUDIT_JOURNAL_ID);
    let directory = VerifiedStoreDirectory::open(&root).expect("secure directory");
    let (mut journal, initial) = directory
        .open_journal(AUDIT_JOURNAL_ID)
        .expect("secure journal");
    assert!(initial.is_empty());
    #[cfg(feature = "aimock-v3-corpus")]
    assert!(
        journal.descriptor_cloexec_is_live_for_testing(),
        "journal and parent descriptors retain FD_CLOEXEC"
    );
    let plan_root = schema_root(V3Schema::RecoveryPlan);
    let mut plan = sample(&plan_root, &plan_root, "plan");
    fix_semantics(&mut plan);
    let payload = canonical(&plan);
    let expected =
        encode_native_store_frame_v3(&payload, AUDIT_JOURNAL_ID, 1, ZERO_SHA256).expect("frame");
    let receipt = journal.append_and_sync(&payload).expect("append");
    assert_eq!(receipt.frame_digest(), digest(&expected));
    drop(journal);
    let (_, replayed) = directory
        .open_journal(AUDIT_JOURNAL_ID)
        .expect("secure replay");
    assert_eq!(replayed.len(), 1);
    assert_eq!(replayed[0].frame_digest(), receipt.frame_digest());
    let receipt_value = receipt.to_embedded_value();
    let mut descriptor = OpenOptions::new().read(true).open(&path).unwrap();
    chaos_wire::aimock_v3::verify_store_append_receipt_against_descriptor_for_testing(
        &receipt_value,
        &mut descriptor,
        &expected,
        &payload,
    )
    .expect("actual receipt");
    for field in receipt_value.as_object().unwrap().keys() {
        let mut changed = receipt_value.clone();
        changed[field] = Value::Null;
        assert!(
            chaos_wire::aimock_v3::verify_store_append_receipt_against_descriptor_for_testing(
                &changed,
                &mut descriptor,
                &expected,
                &payload
            )
            .is_err(),
            "receipt.{field}"
        );
    }
    let mut extra = receipt_value;
    extra["unexpected"] = Value::Bool(true);
    assert!(
        chaos_wire::aimock_v3::verify_store_append_receipt_against_descriptor_for_testing(
            &extra,
            &mut descriptor,
            &expected,
            &payload
        )
        .is_err()
    );
    let frame_value: Value =
        serde_json::from_slice(&expected[..expected.len() - 1]).expect("frame JSON");
    for field in frame_value.as_object().unwrap().keys() {
        let mut changed = frame_value.clone();
        changed[field] = Value::Null;
        let mut changed_bytes = canonical(&changed);
        changed_bytes.push(b'\n');
        assert!(
            chaos_wire::aimock_v3::verify_store_append_receipt_against_descriptor_for_testing(
                &receipt.to_embedded_value(),
                &mut descriptor,
                &changed_bytes,
                &payload
            )
            .is_err(),
            "frame.{field}"
        );
    }
    let mut file = OpenOptions::new().write(true).open(&path).expect("mutate");
    file.seek(SeekFrom::Start(1)).unwrap();
    file.write_all(b"!").unwrap();
    file.sync_all().unwrap();
    drop(file);
    assert!(directory.open_journal(AUDIT_JOURNAL_ID).is_err());
    std::fs::remove_dir_all(root).ok();
}
#[test]
fn secure_store_open_rejects_symlink_hardlink_wrong_mode_and_nonregular_entries() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let wrong_root = temp_path("secure-store-wrong-mode");
    std::fs::create_dir(&wrong_root).unwrap();
    let wrong = wrong_root.join(AUDIT_JOURNAL_ID);
    std::fs::write(&wrong, b"").unwrap();
    std::fs::set_permissions(&wrong, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        VerifiedStoreDirectory::open(&wrong_root)
            .unwrap()
            .open_journal(AUDIT_JOURNAL_ID)
            .is_err()
    );
    std::fs::remove_dir_all(wrong_root).ok();
    let hard_root = temp_path("secure-store-hardlink");
    std::fs::create_dir(&hard_root).unwrap();
    let hard = hard_root.join(AUDIT_JOURNAL_ID);
    std::fs::write(&hard, b"").unwrap();
    std::fs::set_permissions(&hard, std::fs::Permissions::from_mode(0o640)).unwrap();
    std::fs::hard_link(&hard, hard_root.join("alias")).unwrap();
    assert!(
        VerifiedStoreDirectory::open(&hard_root)
            .unwrap()
            .open_journal(AUDIT_JOURNAL_ID)
            .is_err()
    );
    std::fs::remove_dir_all(hard_root).ok();
    let symlink_root = temp_path("secure-store-symlink");
    std::fs::create_dir(&symlink_root).unwrap();
    let target = symlink_root.join("target");
    std::fs::write(&target, b"").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640)).unwrap();
    symlink(&target, symlink_root.join(AUDIT_JOURNAL_ID)).unwrap();
    assert!(
        VerifiedStoreDirectory::open(&symlink_root)
            .unwrap()
            .open_journal(AUDIT_JOURNAL_ID)
            .is_err()
    );
    std::fs::remove_dir_all(symlink_root).ok();
    let directory_root = temp_path("secure-store-directory");
    std::fs::create_dir(&directory_root).unwrap();
    std::fs::create_dir(directory_root.join(AUDIT_JOURNAL_ID)).unwrap();
    assert!(
        VerifiedStoreDirectory::open(&directory_root)
            .unwrap()
            .open_journal(AUDIT_JOURNAL_ID)
            .is_err()
    );
    std::fs::remove_dir_all(directory_root).ok();
    let valid_root = temp_path("secure-store-valid");
    std::fs::create_dir(&valid_root).unwrap();
    let directory = VerifiedStoreDirectory::open(&valid_root).unwrap();
    let (journal, _) = directory
        .open_journal(AUDIT_JOURNAL_ID)
        .expect("secure valid Store journal with live CLOEXEC");
    #[cfg(feature = "aimock-v3-corpus")]
    assert!(journal.descriptor_cloexec_is_live_for_testing());
    drop(journal);
    std::fs::remove_dir_all(valid_root).ok();
}

#[test]
fn freshly_created_empty_journal_and_first_frame_survive_reopen() {
    let root = temp_path("created-journal-durability");
    std::fs::create_dir(&root).unwrap();
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let (journal, receipts) = directory.open_journal(AUDIT_JOURNAL_ID).unwrap();
    assert!(receipts.is_empty());
    drop(journal);
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let (mut journal, receipts) = directory.open_journal(AUDIT_JOURNAL_ID).unwrap();
    assert!(receipts.is_empty());
    let plan_root = schema_root(V3Schema::RecoveryPlan);
    let mut plan = sample(&plan_root, &plan_root, "creation-durability");
    fix_semantics(&mut plan);
    let payload = canonical(&plan);
    let receipt = journal.append_and_sync(&payload).unwrap();
    drop(journal);
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let (_, replayed) = directory.open_journal(AUDIT_JOURNAL_ID).unwrap();
    assert_eq!(replayed, vec![receipt]);
    std::fs::remove_dir_all(root).ok();
}

#[cfg(feature = "aimock-v3-corpus")]
#[test]
fn observed_preview_is_preappend_and_all_ten_fields_equal_only_after_success() {
    let root = temp_path("observed-preview");
    std::fs::create_dir(&root).unwrap();
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let (mut journal, _) = directory.open_journal(AUDIT_JOURNAL_ID).unwrap();
    let (observed, receipt) = journal
        .append_and_sync_observing_preview_for_corpus(br#"{"schemaVersion":"preview-test"}"#)
        .unwrap();
    let actual = receipt.to_embedded_value();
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
        assert_eq!(
            observed.inspect_for_corpus()[field],
            actual[field],
            "preview/actual {field}"
        );
    }
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn all_features_public_api_has_no_destructive_partial_write_or_fault_hook() {
    let source = include_str!("../src/aimock_v3.rs");
    assert!(!source.contains("pub fn write_strict_prefix"));
    assert!(!source.contains("pub fn force_partial_append"));
    assert!(!source.contains("pub fn inject"));
}

#[test]
fn exact_caps_accept_boundary_and_reject_plus_one() {
    for class in [
        V3CapClass::SignedArtifact,
        V3CapClass::SignedControlPayload,
        V3CapClass::ControlRequest,
        V3CapClass::CommandBundle,
        V3CapClass::TransactionFrame,
        V3CapClass::LifecycleRecoveryFrame,
        V3CapClass::ProviderDeliveryFrame,
        V3CapClass::ProviderBody,
        V3CapClass::ResponseScript,
        V3CapClass::Operation64,
        V3CapClass::Operation128,
        V3CapClass::Operation256,
        V3CapClass::BootstrapChallengeV1,
        V3CapClass::BootstrapChallengeV2,
        V3CapClass::BootstrapAcceptanceResponse,
        V3CapClass::BootstrapRefusalResponse,
        V3CapClass::Result,
        V3CapClass::BootstrapEpoch,
        V3CapClass::AggregateConnection,
    ] {
        let limit = class.inclusive_limit();
        assert!(enforce_v3_cap_for_testing(class, &vec![0; limit]).is_ok());
        assert!(enforce_v3_cap_for_testing(class, &vec![0; limit + 1]).is_err());
    }
}

// Size-only construction: these publication bytes are not an authority-valid Arm receipt.
fn action_at_canonical_size(target: usize) -> Vec<u8> {
    let root = schema_root(V3Schema::ActionIdentity);
    let mut value = sample(&root["oneOf"][2], &root, "payload-cap");
    fix_semantics(&mut value);
    bind_prior_episode_receipts_for_test(&mut value);
    value["actionId"] = json!("a");
    let mut raw_length = target * 3 / 4;
    loop {
        let raw = vec![b'x'; raw_length];
        let bytes =
            &mut value["abortHandlerPlanIdentity"]["armT0PublicationReceipt"]["bundleBytes"];
        bytes["bytesBase64"] = json!(BASE64.encode(&raw));
        bytes["byteLength"] = json!(raw.len().to_string());
        bytes["sha256"] = json!(digest(&raw));
        fix_semantics(&mut value);
        let length = canonical(&value).len();
        if length <= target {
            value["actionId"] = json!("a".repeat(1 + target - length));
            let bytes = canonical(&value);
            assert_eq!(bytes.len(), target);
            return bytes;
        }
        raw_length -= ((length - target) * 3).div_ceil(4).max(1);
    }
}

#[test]
fn action_standalone_accepts_131072_and_refuses_131073_at_payload_cap() {
    parse_v3_artifact_for_parity(&action_at_canonical_size(131_072), V3Schema::ActionIdentity)
        .expect("exact payload boundary");
    let error =
        parse_v3_artifact_for_parity(&action_at_canonical_size(131_073), V3Schema::ActionIdentity)
            .unwrap_err();
    assert_eq!(error.to_string(), "v3 artifact exceeds exact inclusive cap");
}

#[test]
fn signed_action_envelope_accepts_131072_and_refuses_131073_with_short_and_max_key_ids() {
    let signing = SigningKey::from_bytes(&[42; 32]);
    let raw = signing.verifying_key().to_bytes();
    let mut spki = hex::decode("302a300506032b6570032100").unwrap();
    spki.extend_from_slice(&raw);
    for key_id in ["a".to_owned(), "a".repeat(256)] {
        let keys = SuppliedPublicKeyVector {
            schema_version: "chaos.offline.aimock-supplied-public-keys/v1".to_owned(),
            tag: "SuppliedPublicKeyVector".to_owned(),
            items: vec![SuppliedPublicKey {
                schema_version: "chaos.offline.aimock-supplied-public-key/v1".to_owned(),
                tag: "SuppliedPublicKey".to_owned(),
                role: "controller".to_owned(),
                key_id: key_id.clone(),
                spki_sha256: digest(&spki),
                public_key_base64: BASE64.encode(raw),
            }],
        };
        for size in [131_072, 131_073] {
            let payload = action_at_canonical_size(size);
            let mut envelope = json!({"schemaVersion":"chaos.signed-control-envelope/v3","protocolVersion":3,"payloadType":"action-identity","signerRole":"controller","signerKeyId":key_id,"signerSpkiSha256":digest(&spki),"payloadBase64":BASE64.encode(&payload),"payloadSha256":digest(&payload)});
            let preimage =
                chaos_wire::aimock_v3::signed_control_preimage_v3(&envelope, &payload).unwrap();
            envelope["signatureBase64"] = json!(BASE64.encode(signing.sign(&preimage).to_bytes()));
            let bytes = canonical(&envelope);
            assert!(bytes.len() < 196_608);
            let result = verify_signed_control_envelope_v3_against_supplied_keys(
                &bytes,
                V3Schema::ActionIdentity,
                &keys,
            );
            if size == 131_072 {
                assert!(result.is_ok(), "{result:?}");
            } else {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    "v3 artifact exceeds exact inclusive cap"
                );
            }
        }
    }
}

fn check_unreachable_payload_cap_stage(schema: V3Schema) {
    let root = schema_root(schema);
    let mut value = sample(&root, &root, "cap-stage");
    fix_semantics(&mut value);
    value["volumeHandle"] = json!("");
    let base_length = canonical(&value).len();
    for size in [131_072, 131_073] {
        value["volumeHandle"] = json!("x".repeat(size - base_length));
        let bytes = canonical(&value);
        assert_eq!(bytes.len(), size);
        // These closed schemas cannot attain the cap; only the size stage accepts the boundary.
        let error = parse_v3_artifact_for_parity(&bytes, schema).unwrap_err();
        if size == 131_072 {
            assert!(
                error
                    .to_string()
                    .starts_with("strict v3 schema validation failed:"),
                "{}",
                error.to_string()
            );
        } else {
            assert_eq!(error.to_string(), "v3 artifact exceeds exact inclusive cap");
        }
    }
}
#[test]
fn witness_cap_stage_accepts_131072_and_refuses_131073_before_schema_validation() {
    check_unreachable_payload_cap_stage(V3Schema::AimockWitness);
}
#[test]
fn lease_cap_stage_accepts_131072_and_refuses_131073_before_schema_validation() {
    check_unreachable_payload_cap_stage(V3Schema::AimockFreshnessLease);
}
#[test]
fn whole_envelope_cap_remains_196608_inclusive() {
    assert_eq!(V3CapClass::SignedArtifact.inclusive_limit(), 196_608);
    enforce_v3_cap_for_testing(V3CapClass::SignedArtifact, &vec![b'x'; 196_608]).unwrap();
    assert!(enforce_v3_cap_for_testing(V3CapClass::SignedArtifact, &vec![b'x'; 196_609]).is_err());
    let boundary =
        parse_v3_artifact_for_parity(&vec![b'x'; 196_608], V3Schema::SignedControlEnvelope)
            .unwrap_err();
    assert_ne!(
        boundary.to_string(),
        "v3 artifact exceeds exact inclusive cap"
    );
    let excess =
        parse_v3_artifact_for_parity(&vec![b'x'; 196_609], V3Schema::SignedControlEnvelope)
            .unwrap_err();
    assert_eq!(
        excess.to_string(),
        "v3 artifact exceeds exact inclusive cap"
    );
}

fn maximum_bounded_payload(node: &Value, root: &Value) -> Value {
    if let Some(reference) = node["$ref"].as_str() {
        return maximum_bounded_payload(resolve(root, reference), root);
    }
    if let Some(value) = node.get("const") {
        return value.clone();
    }
    if let Some(variants) = node["enum"].as_array() {
        return variants
            .iter()
            .max_by_key(|value| value.as_str().unwrap().len())
            .unwrap()
            .clone();
    }
    if node["anyOf"].is_array() {
        return maximum_bounded_payload(&node["anyOf"][0], root);
    }
    match node["type"].as_str().unwrap() {
        "object" => Value::Object(
            node["properties"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(key, child)| (key.clone(), maximum_bounded_payload(child, root)))
                .collect(),
        ),
        "integer" => node["maximum"].clone(),
        "null" => Value::Null,
        "string" => match node["maxLength"].as_u64().unwrap() {
            512 => json!("\0".repeat(512)),
            20 => json!("18446744073709551615"),
            length => json!("a".repeat(length as usize)),
        },
        other => panic!("unsupported maximum type {other}"),
    }
}
#[test]
fn witness_and_lease_valid_maxima_are_6893_and_5161_bytes() {
    for (schema, expected) in [
        (V3Schema::AimockWitness, 6893),
        (V3Schema::AimockFreshnessLease, 5161),
    ] {
        let root = schema_root(schema);
        let mut value = maximum_bounded_payload(
            if schema == V3Schema::AimockWitness {
                &root["oneOf"][0]
            } else {
                &root
            },
            &root,
        );
        if schema == V3Schema::AimockFreshnessLease {
            value["notBefore"] = json!("10000000000000000000");
        }
        let bytes = canonical(&value);
        assert_eq!(bytes.len(), expected, "{}", schema.version());
        parse_v3_artifact_for_parity(&bytes, schema).expect("valid maximum");
    }
}
#[test]
fn canonical_numeric_unicode_and_encoded_self_reference_negatives() {
    let root = schema_root(V3Schema::ActionIdentity);
    let mut value = sample(&root, &root, "action");
    fix_semantics(&mut value);
    let canonical_bytes = canonical(&value);
    parse_v3_artifact_for_parity(&canonical_bytes, V3Schema::ActionIdentity).expect("canonical");
    let whitespace = [b" ".as_slice(), canonical_bytes.as_slice()].concat();
    assert!(parse_v3_artifact_for_parity(&whitespace, V3Schema::ActionIdentity).is_err());
    let unsafe_bytes=canonical_bytes.windows(1).next().map(|_|br#"{"schemaVersion":"chaos.action-identity/v3","tag":"ArmLatchActionIdentity","universe":9007199254740992}"#.to_vec()).unwrap();
    assert!(parse_v3_artifact_for_parity(&unsafe_bytes, V3Schema::ActionIdentity).is_err());
    assert!(chaos_wire::aimock_v3::canonicalize_v3_bytes_for_parity(br#"{"\ud800":1}"#).is_err());
    let ordered =
        chaos_wire::aimock_v3::canonicalize_v3_bytes_for_parity("{\"\":1,\"𐀀\":2}".as_bytes())
            .expect("non-BMP");
    assert_eq!(String::from_utf8(ordered).unwrap(), "{\"𐀀\":2,\"\":1}");
}
#[test]
fn transaction_receipts_reject_wrong_journal_roles() {
    let root = schema_root(V3Schema::CommandCommitted);
    let mut value = sample(&root, &root, "journal-role");
    fix_semantics(&mut value);
    bind_prior_episode_receipts_for_test(&mut value);
    fix_semantics(&mut value);
    value["preparationReceipt"]["journalId"] = Value::String(COMMAND_JOURNAL_ID.to_owned());
    value["committedT1Receipt"]["journalId"] = Value::String(EPISODE_JOURNAL_ID.to_owned());
    parse_v3_artifact_for_parity(&canonical(&value), V3Schema::CommandCommitted)
        .expect("correct receipt roles");
    value["preparationReceipt"]["journalId"] = Value::String(AUDIT_JOURNAL_ID.to_owned());
    assert!(
        parse_v3_artifact_for_parity(&canonical(&value), V3Schema::CommandCommitted)
            .unwrap_err()
            .to_string()
            .contains("wrong journal role")
    );
}

#[test]
fn supplied_key_verification_is_offline_only_and_role_spki_bound() {
    let root = schema_root(V3Schema::ActionIdentity);
    let mut payload_value = sample(&root, &root, "signed-action");
    fix_semantics(&mut payload_value);
    let payload = canonical(&payload_value);
    let signing = SigningKey::from_bytes(&[42; 32]);
    let raw = signing.verifying_key().to_bytes();
    let mut spki = hex::decode("302a300506032b6570032100").unwrap();
    spki.extend_from_slice(&raw);
    let key_id = "controller-fixture";
    let envelope_prefix = json!({"schemaVersion":"chaos.signed-control-envelope/v3","protocolVersion":3,"payloadType":"action-identity","signerRole":"controller","signerKeyId":key_id,"signerSpkiSha256":digest(&spki),"payloadBase64":BASE64.encode(&payload),"payloadSha256":digest(&payload)});
    let mut preimage = b"cortexkit-chaos-control-envelope/v3\0".to_vec();
    for value in [
        "chaos.signed-control-envelope/v3",
        "3",
        "action-identity",
        "controller",
        key_id,
        &digest(&spki),
    ] {
        let bytes = value.as_bytes();
        preimage.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        preimage.extend_from_slice(bytes);
    }
    preimage.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    preimage.extend_from_slice(&payload);
    let mut envelope = envelope_prefix;
    envelope.as_object_mut().unwrap().insert(
        "signatureBase64".to_owned(),
        Value::String(BASE64.encode(signing.sign(&preimage).to_bytes())),
    );
    let keys = SuppliedPublicKeyVector {
        schema_version: "chaos.offline.aimock-supplied-public-keys/v1".to_owned(),
        tag: "SuppliedPublicKeyVector".to_owned(),
        items: vec![SuppliedPublicKey {
            schema_version: "chaos.offline.aimock-supplied-public-key/v1".to_owned(),
            tag: "SuppliedPublicKey".to_owned(),
            role: "controller".to_owned(),
            key_id: key_id.to_owned(),
            spki_sha256: digest(&spki),
            public_key_base64: BASE64.encode(raw),
        }],
    };
    let verified: CryptographicallyVerifiedAgainstSuppliedKeys =
        verify_signed_control_envelope_v3_against_supplied_keys(
            &canonical(&envelope),
            V3Schema::ActionIdentity,
            &keys,
        )
        .expect("verify");
    assert_eq!(
        verified.schema_for_offline_inspection(),
        V3Schema::ActionIdentity
    );
    let mut wrong = keys.clone();
    wrong.items[0].role = "host-witness".to_owned();
    assert!(
        verify_signed_control_envelope_v3_against_supplied_keys(
            &canonical(&envelope),
            V3Schema::ActionIdentity,
            &wrong
        )
        .is_err()
    );
}
#[test]
fn encoded_field_catalog_is_complete_and_unknown_fields_fail_closed() {
    let catalog = catalog();
    let mut declared = BTreeSet::new();
    fn visit(value: &Value, declared: &mut BTreeSet<String>) {
        match value {
            Value::Array(items) => {
                for item in items {
                    visit(item, declared)
                }
            }
            Value::Object(object) => {
                if let Some(properties) = object.get("properties").and_then(Value::as_object) {
                    for field in properties.keys() {
                        if field.ends_with("Base64") {
                            declared.insert(field.clone());
                        }
                    }
                }
                for child in object.values() {
                    visit(child, declared);
                }
            }
            _ => {}
        }
    }
    for entry in catalog["schemas"].as_object().unwrap().values() {
        visit(&entry["schema"], &mut declared);
    }
    declared.insert("publicKeyBase64".to_owned());
    let classified = catalog["encodedFields"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect::<BTreeSet<_>>();
    assert_eq!(declared, classified);
    let mut occurrences = BTreeSet::new();
    for entry in catalog["encodedFieldOccurrences"].as_array().unwrap() {
        let key = format!(
            "{}:{}",
            entry["schemaVersion"].as_str().unwrap(),
            entry["jsonPointer"].as_str().unwrap()
        );
        assert!(
            occurrences.insert(key),
            "duplicate encoded-field occurrence"
        );
        assert_eq!(
            entry["classification"],
            catalog["encodedFields"][entry["field"].as_str().unwrap()]
        );
    }
    let empty = Map::new();
    assert!(classified_encoded_inner_schema_for_offline_parity(&empty, "unknownBase64").is_err());
}

fn normalized_entry_payload(entry: &Value) -> Value {
    serde_json::from_slice(
        &BASE64
            .decode(
                entry["normalizedPayloadBytes"]["bytesBase64"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap(),
    )
    .unwrap()
}
fn normalized_authority_inner(entry: &Value) -> Value {
    let record = normalized_entry_payload(entry);
    let mut bytes = BASE64
        .decode(record["payloadBytesBase64"].as_str().unwrap())
        .unwrap();
    if record["payloadEncoding"] != "CanonicalPayload" {
        let envelope: Value = serde_json::from_slice(&bytes).unwrap();
        bytes = BASE64
            .decode(envelope["payloadBase64"].as_str().unwrap())
            .unwrap();
    }
    serde_json::from_slice(&bytes).unwrap()
}
#[test]
fn normalized_corpus_global_append_schedule_and_cross_journal_joins_are_exact() {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../fixtures/chaos-wire/aimock-authority.v3.normalized.json"
    ))
    .unwrap();
    let chain = corpus["chain"].as_array().unwrap();
    let labels = chain
        .iter()
        .map(|entry| {
            if entry["payloadSchemaVersion"] == V3Schema::AuthorityRecord.version() {
                normalized_entry_payload(entry)["recordKind"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            } else {
                entry["payloadSchemaVersion"].as_str().unwrap().to_owned()
            }
        })
        .collect::<Vec<_>>();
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
    assert_eq!(labels, expected);
    let find = |label: &str| {
        labels
            .iter()
            .position(|candidate| candidate == label)
            .unwrap()
    };
    let plan = find("chaos.aimock-recovery-plan/v1");
    let completion = find("chaos.aimock-repair-completion/v1");
    let seal = find("SafePrefixRecoveryCompleted");
    let readiness = find("AuthorityReadiness");
    let ingress = find("chaos.aimock-ingress-audit-reference/v1");
    let matched = find("chaos.aimock-matched/v3");
    let episode_reference = find("chaos.aimock-ingress-episode-reference/v1");
    let handler_entered = find("chaos.aimock-handler-entered/v3");
    let terminal = find("chaos.aimock-abandoned/v3");
    let closed = find("chaos.aimock-handler-closed/v3");
    let boundary = find("chaos.aimock-episode-boundary/v3");
    let revocation = find("Revocation");
    let supersession = find("ReceiverSuperseded");
    let seal_payload = normalized_authority_inner(&chain[seal]);
    assert_eq!(
        seal_payload["recoveryPlanReceipt"],
        chain[plan]["normalizedReceipt"]
    );
    assert_eq!(
        seal_payload["finalAuditReceipt"],
        chain[seal - 1]["normalizedReceipt"]
    );
    for field in [
        "immutableBundlesInventoryReceipt",
        "ingressBodiesInventoryReceipt",
        "handlerClosuresInventoryReceipt",
        "episodeBoundariesInventoryReceipt",
    ] {
        assert!(
            chain[completion + 1..seal]
                .iter()
                .any(|entry| entry["normalizedReceipt"] == seal_payload[field])
        );
    }
    let readiness_payload = normalized_authority_inner(&chain[readiness]);
    assert_eq!(
        readiness_payload["recoverySealReceipt"],
        chain[seal]["normalizedReceipt"]
    );
    assert_eq!(
        normalized_entry_payload(&chain[readiness])["priorAuthorityReceipt"],
        chain[seal]["normalizedReceipt"]
    );
    assert_eq!(
        normalized_entry_payload(&chain[matched])["ingressAuditReceipt"],
        chain[ingress]["normalizedReceipt"]
    );
    assert_eq!(
        normalized_entry_payload(&chain[handler_entered])["matchedReceipt"],
        chain[matched]["normalizedReceipt"]
    );
    let reference = normalized_entry_payload(&chain[episode_reference]);
    assert_eq!(
        reference["auditReceipt"],
        chain[ingress]["normalizedReceipt"]
    );
    assert_eq!(
        reference["matchedOrHeldReceipt"],
        chain[matched]["normalizedReceipt"]
    );
    assert_eq!(
        normalized_entry_payload(&chain[closed])["terminalReceipt"],
        chain[terminal]["normalizedReceipt"]
    );
    let boundary_payload = normalized_entry_payload(&chain[boundary]);
    assert_eq!(
        boundary_payload["terminalReceipt"],
        chain[terminal]["normalizedReceipt"]
    );
    assert!(
        boundary_payload["closureOrDeathReceipts"]
            .as_array()
            .unwrap()
            .contains(&chain[closed]["normalizedReceipt"])
    );
    assert!(revocation > boundary);
    let supersession_payload = normalized_authority_inner(&chain[supersession]);
    assert_eq!(
        supersession_payload["oldRevocationReceipt"],
        chain[revocation]["normalizedReceipt"]
    );
    assert!(supersession_payload["oldBunDeath"].is_object());
    assert!(supersession_payload["oldSidecarDeath"].is_object());
    assert!(supersession_payload["receiverLockRelease"].is_object());
    for (index, entry) in chain.iter().enumerate() {
        assert_eq!(entry["appendOrdinal"], (index + 1).to_string());
    }
}

fn normalized_fixed_value(name: &str) -> Value {
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../fixtures/chaos-wire/aimock-authority.v3.normalized.json"
    ))
    .expect("normalized corpus");
    let fixed = corpus["fixedNonKernelInputs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["inputName"] == name)
        .expect("named fixed input");
    let bytes = BASE64
        .decode(fixed["exactBytes"]["bytesBase64"].as_str().unwrap())
        .unwrap();
    serde_json::from_slice(&bytes).expect("fixed input JSON")
}

fn representative_pre_recovery_plan() -> (Value, Vec<u8>) {
    let historical = normalized_fixed_value("pre-recovery-historical-plan-durability");
    let bytes = BASE64
        .decode(
            historical["historicalPlanBytes"]["bytesBase64"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    let plan = serde_json::from_slice(&bytes).expect("historical representative plan");
    (plan, bytes)
}

fn refresh_pre_recovery_preimage(plan: &mut Value, preimage_field: &str, root_field: &str) {
    plan[preimage_field]["vectorDigest"] = Value::String(registered_domain_digest(
        "preRecoveryInventoryVector",
        &plan[preimage_field]["items"],
    ));
    plan[root_field] = Value::String(registered_domain_digest(
        "preRecoveryInventoryRoot",
        &plan[preimage_field],
    ));
}

#[test]
fn pre_recovery_inventory_preimages_have_exact_dual_parser_parity() {
    assert_eq!(MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES, 262_144);
    assert_eq!(
        catalog()["caps"]["maxPreRecoveryEmbeddedInventoryBytes"],
        MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES
    );
    assert_eq!(
        catalog()["domainSeparations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| (
                entry["id"].as_str().unwrap(),
                entry["value"].as_str().unwrap(),
                entry["lengthEncoding"].as_str().unwrap()
            ))
            .collect::<Vec<_>>(),
        CHAOS_AIMOCK_V3_DOMAIN_SEPARATIONS
    );
    let boundary = PreRecoveryEmbeddedInventoryCategorySizes {
        immutable_bundles: MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES,
        ingress_bodies: 0,
        handler_closures: 0,
        episode_boundaries: 0,
    };
    assert_eq!(
        enforce_pre_recovery_embedded_inventory_cap_for_parity(boundary),
        Ok(MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES)
    );
    let over = PreRecoveryEmbeddedInventoryCategorySizes {
        ingress_bodies: 1,
        ..boundary
    };
    let cap = enforce_pre_recovery_embedded_inventory_cap_for_parity(over)
        .expect_err("plus one must reject");
    assert_eq!(cap.category_sizes, over);
    assert_eq!(cap.total_bytes, 262_145);
    assert_eq!(cap.maximum_bytes, 262_144);
    assert_eq!(MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES, 134_217_728);
    assert_eq!(
        catalog()["caps"]["maxPreRecoveryInventoryContentScanBytes"],
        MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES
    );
    let mut scan = PreRecoveryInventoryContentScanBudgetForParity::default();
    for _ in 0..12 {
        scan.admit_file_before_read(
            PreRecoveryInventoryCategoryForParity::ImmutableBundles,
            MAX_COMMAND_BUNDLE_BYTES,
        )
        .unwrap();
    }
    for _ in 0..2 {
        scan.admit_file_before_read(
            PreRecoveryInventoryCategoryForParity::IngressBodies,
            MAX_PROVIDER_BODY_BYTES,
        )
        .unwrap();
    }
    assert_eq!(
        scan.bytes_scanned(),
        MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES
    );
    let scan_error = scan
        .admit_file_before_read(PreRecoveryInventoryCategoryForParity::IngressBodies, 1)
        .expect_err("content scan plus one must reject before read");
    assert_eq!(scan_error.bytes_scanned, 134_217_728);
    assert_eq!(scan_error.offending_file_size, 1);
    assert_eq!(scan_error.category_totals.immutable_bundles, 125_829_120);
    assert_eq!(scan_error.category_totals.ingress_bodies, 8_388_608);

    let measurements = normalized_fixed_value("pre-recovery-inventory-measurements");
    assert_eq!(measurements["totalCanonicalPreimageBytes"], "36932");
    assert_eq!(measurements["selectedMaximumBytes"], "262144");
    assert_eq!(measurements["selectedHeadroomBytes"], "225212");
    assert_eq!(measurements["totalPhysicalContentBytes"], "1808");
    assert_eq!(measurements["selectedContentScanMaximumBytes"], "134217728");
    assert_eq!(
        measurements["physicalContent"],
        json!([
            {"category":"CommandBundles","fileCount":"8","maxFileBytes":"115","totalContentBytes":"920"},
            {"category":"IngressBodies","fileCount":"8","maxFileBytes":"111","totalContentBytes":"888"},
        ])
    );
    assert_eq!(
        measurements["categories"],
        json!([
            {"canonicalPreimageBytes":"15024","category":"ImmutableBundles","itemCount":"8","maxCanonicalItemBytes":"1664"},
            {"canonicalPreimageBytes":"15021","category":"IngressBodies","itemCount":"8","maxCanonicalItemBytes":"1664"},
            {"canonicalPreimageBytes":"3578","category":"HandlerClosures","itemCount":"8","maxCanonicalItemBytes":"272"},
            {"canonicalPreimageBytes":"3309","category":"EpisodeBoundaries","itemCount":"7","maxCanonicalItemBytes":"272"},
        ])
    );

    let (plan, bytes) = representative_pre_recovery_plan();
    parse_v3_artifact_for_parity(&bytes, V3Schema::RecoveryPlan)
        .expect("representative production preimage plan");
    let roots = [
        plan["preRecoveryImmutableBundleInventoryRoot"]
            .as_str()
            .unwrap(),
        plan["preRecoveryIngressBodyInventoryRoot"]
            .as_str()
            .unwrap(),
        plan["preRecoveryHandlerClosureInventoryRoot"]
            .as_str()
            .unwrap(),
        plan["preRecoveryEpisodeBoundaryInventoryRoot"]
            .as_str()
            .unwrap(),
    ]
    .into_iter()
    .collect::<BTreeSet<_>>();
    assert_eq!(roots.len(), 4, "category-specific roots differ");

    let heads: [Value; 3] = [
        plan["preRecoveryEpisodesHead"].clone(),
        plan["preRecoveryCommandsHead"].clone(),
        plan["preRecoveryAuditHead"].clone(),
    ];
    let scope = PreRecoveryInventoryScopeForParity {
        volume_generation: plan["volumeGeneration"].as_str().unwrap(),
        volume_enrollment_head_digest: plan["volumeEnrollmentHeadDigest"].as_str().unwrap(),
        pre_recovery_heads: &heads,
    };
    let immutable = &plan["preRecoveryImmutableBundlesInventory"];
    let mut observations = immutable["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                BASE64
                    .decode(item["relPath"]["bytesBase64"].as_str().unwrap())
                    .unwrap(),
                item["directoryEntryIdentity"].clone(),
                item["contentIdentity"].clone(),
            )
        })
        .collect::<Vec<_>>();
    observations.reverse();
    let observation_refs = observations
        .iter()
        .map(|(rel_path, directory_entry_identity, content_identity)| {
            PreRecoveryPhysicalInventoryObservationForParity {
                rel_path,
                directory_entry_identity,
                content_identity,
            }
        })
        .collect::<Vec<_>>();
    let mut content_scan = PreRecoveryInventoryContentScanBudgetForParity::default();
    let rebuilt = build_pre_recovery_physical_inventory_root_for_parity(
        PreRecoveryInventoryCategoryForParity::ImmutableBundles,
        &scope,
        &immutable["directoryIdentity"],
        &mut content_scan,
        &observation_refs,
    )
    .expect("physical builder");
    assert_eq!(rebuilt.preimage, *immutable);
    assert_eq!(
        rebuilt.root_digest,
        plan["preRecoveryImmutableBundleInventoryRoot"]
    );
    assert_eq!(content_scan.bytes_scanned(), 920);
    assert_eq!(content_scan.category_totals().immutable_bundles, 920);
    assert!(
        build_pre_recovery_physical_inventory_root_for_parity(
            PreRecoveryInventoryCategoryForParity::ImmutableBundles,
            &scope,
            &immutable["directoryIdentity"],
            &mut PreRecoveryInventoryContentScanBudgetForParity::default(),
            &[observation_refs[0], observation_refs[0]],
        )
        .is_err(),
        "duplicate relPath refuses"
    );

    let payload_one = b"retained-handler-one";
    let payload_two = b"retained-handler-two";
    let frame_one = b"retained-frame-one\n";
    let frame_two = b"retained-frame-two\n";
    let receipts = [
        json!({"journalId":AUDIT_JOURNAL_ID,"sequence":"2","payloadSha256":digest(payload_two),"frameDigest":digest(frame_two)}),
        json!({"journalId":AUDIT_JOURNAL_ID,"sequence":"1","payloadSha256":digest(payload_one),"frameDigest":digest(frame_one)}),
    ];
    let replay = [
        RetainedStoreReplayEntryForParity {
            receipt: &receipts[0],
            payload_bytes: payload_two,
            framed_bytes: frame_two,
        },
        RetainedStoreReplayEntryForParity {
            receipt: &receipts[1],
            payload_bytes: payload_one,
            framed_bytes: frame_one,
        },
    ];
    let journal = build_pre_recovery_journal_inventory_root_for_parity(
        PreRecoveryInventoryCategoryForParity::HandlerClosures,
        &scope,
        &replay,
        &["2", "1"],
    )
    .expect("journal builder");
    assert_eq!(
        journal.preimage["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["position"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["1", "2"]
    );
    assert!(
        build_pre_recovery_journal_inventory_root_for_parity(
            PreRecoveryInventoryCategoryForParity::HandlerClosures,
            &scope,
            &replay,
            &["1", "1"],
        )
        .is_err()
    );
    let mut drift_receipt = receipts[0].clone();
    drift_receipt["payloadSha256"] = Value::String(digest(b"wrong"));
    let drift_replay = [RetainedStoreReplayEntryForParity {
        receipt: &drift_receipt,
        payload_bytes: payload_two,
        framed_bytes: frame_two,
    }];
    assert!(
        build_pre_recovery_journal_inventory_root_for_parity(
            PreRecoveryInventoryCategoryForParity::HandlerClosures,
            &scope,
            &drift_replay,
            &["2"],
        )
        .is_err()
    );
}

#[test]
fn pre_recovery_inventory_mutations_reject_and_historical_bytes_remain_durable() {
    let (mut unsorted, _) = representative_pre_recovery_plan();
    unsorted["preRecoveryImmutableBundlesInventory"]["items"]
        .as_array_mut()
        .unwrap()
        .reverse();
    refresh_pre_recovery_preimage(
        &mut unsorted,
        "preRecoveryImmutableBundlesInventory",
        "preRecoveryImmutableBundleInventoryRoot",
    );
    assert!(
        parse_v3_artifact_for_parity(&canonical(&unsorted), V3Schema::RecoveryPlan)
            .unwrap_err()
            .to_string()
            .contains("unsorted")
    );

    let (mut wrong_head, _) = representative_pre_recovery_plan();
    wrong_head["preRecoveryHandlerClosuresInventory"]["preRecoveryHeads"]
        .as_array_mut()
        .unwrap()
        .swap(0, 1);
    refresh_pre_recovery_preimage(
        &mut wrong_head,
        "preRecoveryHandlerClosuresInventory",
        "preRecoveryHandlerClosureInventoryRoot",
    );
    assert!(parse_v3_artifact_for_parity(&canonical(&wrong_head), V3Schema::RecoveryPlan).is_err());

    let (mut directory_drift, _) = representative_pre_recovery_plan();
    directory_drift["preRecoveryIngressBodiesInventory"]["items"][0]["directoryEntryIdentity"]["directoryIdentity"]
        ["inode"] = Value::String("1".to_owned());
    refresh_pre_recovery_preimage(
        &mut directory_drift,
        "preRecoveryIngressBodiesInventory",
        "preRecoveryIngressBodyInventoryRoot",
    );
    assert!(
        parse_v3_artifact_for_parity(&canonical(&directory_drift), V3Schema::RecoveryPlan).is_err()
    );

    let (mut content_drift, _) = representative_pre_recovery_plan();
    content_drift["preRecoveryImmutableBundlesInventory"]["items"][0]["contentIdentity"]["contentSha256"] =
        Value::String(digest(b"content drift"));
    refresh_pre_recovery_preimage(
        &mut content_drift,
        "preRecoveryImmutableBundlesInventory",
        "preRecoveryImmutableBundleInventoryRoot",
    );
    assert!(
        parse_v3_artifact_for_parity(&canonical(&content_drift), V3Schema::RecoveryPlan).is_err()
    );

    let (mut digest_drift, _) = representative_pre_recovery_plan();
    digest_drift["preRecoveryHandlerClosuresInventory"]["vectorDigest"] =
        Value::String(ZERO_SHA256.to_owned());
    assert!(
        parse_v3_artifact_for_parity(&canonical(&digest_drift), V3Schema::RecoveryPlan).is_err()
    );
    let (mut receipt_insertion, _) = representative_pre_recovery_plan();
    receipt_insertion["preRecoveryHandlerClosuresInventory"]["futureReceipt"] = json!({});
    assert!(
        validate_pre_recovery_inventory_root_preimage_for_parity(
            &receipt_insertion["preRecoveryHandlerClosuresInventory"],
            Some(PreRecoveryInventoryCategoryForParity::HandlerClosures),
        )
        .unwrap_err()
        .to_string()
        .contains("closed field set")
    );
    assert!(
        parse_v3_artifact_for_parity(&canonical(&receipt_insertion), V3Schema::RecoveryPlan)
            .unwrap_err()
            .to_string()
            .contains("schema validation failed")
    );

    let historical = normalized_fixed_value("pre-recovery-historical-plan-durability");
    let historical_bytes = BASE64
        .decode(
            historical["historicalPlanBytes"]["bytesBase64"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    let historical_plan: Value = serde_json::from_slice(&historical_bytes).unwrap();
    let historical_roots = historical["historicalRoots"].clone();
    let mut changed_current_state = historical.clone();
    changed_current_state["hypotheticalCurrentPhysicalStateMutation"]["replacementContentSha256"] =
        Value::String(digest(b"another-current-state"));
    assert_eq!(changed_current_state["historicalRoots"], historical_roots);
    assert_eq!(
        changed_current_state["historicalPlanBytes"]["bytesBase64"],
        historical["historicalPlanBytes"]["bytesBase64"]
    );
    parse_v3_artifact_for_parity(&historical_bytes, V3Schema::RecoveryPlan)
        .expect("historical plan remains independently parseable");
    for (preimage, root) in [
        (
            "preRecoveryImmutableBundlesInventory",
            "preRecoveryImmutableBundleInventoryRoot",
        ),
        (
            "preRecoveryIngressBodiesInventory",
            "preRecoveryIngressBodyInventoryRoot",
        ),
        (
            "preRecoveryHandlerClosuresInventory",
            "preRecoveryHandlerClosureInventoryRoot",
        ),
        (
            "preRecoveryEpisodeBoundariesInventory",
            "preRecoveryEpisodeBoundaryInventoryRoot",
        ),
    ] {
        assert_eq!(
            validate_pre_recovery_inventory_root_preimage_for_parity(
                &historical_plan[preimage],
                None
            )
            .unwrap(),
            historical_plan[root]
        );
    }

    let normalized = normalized_fixed_value("pre-recovery-representative-plan");
    assert!(
        parse_v3_artifact_for_parity(&canonical(&normalized), V3Schema::RecoveryPlan)
            .unwrap_err()
            .to_string()
            .contains("schema validation failed"),
        "test-only normalized preimages cannot enter the production parser"
    );
}

fn witness_for_operation(operation: &str) -> Value {
    let root = &catalog()["schemas"]["chaos.aimock-witness/v3"]["schema"];
    let mut value = sample(root, root, "witness-bound-client");
    value["operation"] = json!(operation);
    value["providerRequestIdentitySha256"] = if operation == "ReleaseLatch" {
        json!("a".repeat(64))
    } else {
        Value::Null
    };
    value["boundClient"] = if operation == "ArmLatch" {
        json!({"schemaVersion":"chaos.aimock-episode-nested/v1","tag":"WitnessBoundClient",
            "boundClientRef":"bound-client","clientBindingId":"binding","clientRef":"client",
            "clientIncarnationRef":"incarnation","clientHostPid":1,"clientHostStart":"1",
            "processRef":"process","processHostPid":2,"processHostStart":"2"})
    } else {
        Value::Null
    };
    value
}
#[test]
fn witness_arm_latch_refuses_null_bound_client() {
    let mut value = witness_for_operation("ArmLatch");
    value["boundClient"] = Value::Null;
    assert!(parse_v3_artifact_for_parity(&canonical(&value), V3Schema::AimockWitness).is_err());
}
#[test]
fn witness_release_and_abort_refuse_non_null_bound_client() {
    for operation in ["ReleaseLatch", "AbortLatch"] {
        let mut value = witness_for_operation(operation);
        value["boundClient"] = witness_for_operation("ArmLatch")["boundClient"].clone();
        assert!(
            parse_v3_artifact_for_parity(&canonical(&value), V3Schema::AimockWitness).is_err(),
            "{operation}"
        );
    }
}
#[test]
fn witness_bound_client_refuses_extra_and_every_missing_field() {
    let value = witness_for_operation("ArmLatch");
    for field in value["boundClient"].as_object().unwrap().keys() {
        let mut invalid = value.clone();
        invalid["boundClient"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert!(
            parse_v3_artifact_for_parity(&canonical(&invalid), V3Schema::AimockWitness).is_err(),
            "{field}"
        );
    }
    let mut invalid = value;
    invalid["boundClient"]["unexpected"] = json!(true);
    assert!(parse_v3_artifact_for_parity(&canonical(&invalid), V3Schema::AimockWitness).is_err());
}
#[test]
fn witness_accepts_conforming_bound_client_for_each_operation() {
    for operation in ["ArmLatch", "ReleaseLatch", "AbortLatch"] {
        parse_v3_artifact_for_parity(
            &canonical(&witness_for_operation(operation)),
            V3Schema::AimockWitness,
        )
        .unwrap();
    }
}
