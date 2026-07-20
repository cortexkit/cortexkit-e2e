use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chaos_wire::aimock_v3::{
    AUDIT_JOURNAL_ID, CryptographicallyVerifiedAgainstSuppliedKeys, NativeStoreJournal,
    SuppliedPublicKey, SuppliedPublicKeyVector, V3CapClass, V3Schema, ZERO_SHA256,
    encode_native_store_frame_v3, enforce_v3_cap_for_testing,
    future_v3_dispatch_accepts_for_testing, parse_v3_artifact_for_parity,
    verify_signed_control_envelope_v3_against_supplied_keys,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};
fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn domain_digest(domain: &str, value: &Value) -> String {
    let bytes = canonical(value);
    let mut preimage = Vec::new();
    preimage.extend_from_slice(domain.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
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
        Some("array") => Value::Array(Vec::new()),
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
fn expected_inner_schema<'a>(object: &'a Map<String, Value>, field: &str) -> Option<&'a str> {
    match field {
        "actionIdentityBytesBase64" => Some("chaos.action-identity/v3"),
        "actionEnvelopeBytesBase64"
        | "witnessEnvelopeBytesBase64"
        | "freshnessLeaseEnvelopeBytesBase64" => Some("chaos.signed-control-envelope/v3"),
        "controlRequestBytesBase64" => Some("chaos.aimock-control-request/v3"),
        "commandBundleBase64" | "rejectedCommandBundleBase64" => {
            Some("chaos.aimock-command-bundle/v3")
        }
        "plannedT1PayloadBytesBase64" => Some("chaos.aimock-command-applied/v3"),
        "commandRecordBase64" => Some("chaos.aimock-command-record/v3"),
        "receiverAttestationBase64" => Some("chaos.aimock-receiver-attestation/v3"),
        "deathEnvelopeBytesBase64" | "attempt1DeathEnvelopeBytesBase64" => {
            Some("chaos.aimock-client-death-envelope-signed/v1")
        }
        "aimockDeathProofBytesBase64" | "attempt1DeathProofBytesBase64" => {
            Some("chaos.aimock-death-proof/v1")
        }
        "resultBytesBase64" | "rejectionResultBytesBase64" | "abandonmentResultBytesBase64" => {
            Some("chaos.aimock-receipt-free-command-result/v1")
        }
        "payloadBase64" => {
            if object.get("schemaVersion").and_then(Value::as_str)
                == Some("chaos.signed-control-envelope/v3")
            {
                match object.get("payloadType").and_then(Value::as_str) {
                    Some("action-identity") => Some("chaos.action-identity/v3"),
                    Some("aimock-witness") => Some("chaos.aimock-witness/v3"),
                    Some("aimock-freshness-lease") => Some("chaos.aimock-freshness-lease/v3"),
                    _ => None,
                }
            } else {
                object
                    .get("innerPayloadSchemaVersion")
                    .and_then(Value::as_str)
            }
        }
        "payloadBytesBase64" => object.get("payloadSchemaVersion").and_then(Value::as_str),
        _ => None,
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
    if object.contains_key("notBefore") && object.contains_key("expiresAt") {
        object.insert("notBefore".to_owned(), Value::String("1".to_owned()));
        object.insert("expiresAt".to_owned(), Value::String("2".to_owned()));
    }
    if object.contains_key("authorityHead")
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
            && let Some(expected) = expected_inner_schema(object, &key).map(str::to_owned)
            && let Some(schema_root) = catalog()["schemas"]
                .get(&expected)
                .map(|entry| &entry["schema"])
        {
            let mut inner = sample(schema_root, schema_root, &format!("embedded:{key}"));
            if expected == "chaos.signed-control-envelope/v3"
                && let Some(payload_type) = match key.as_str() {
                    "actionEnvelopeBytesBase64" => Some("action-identity"),
                    "witnessEnvelopeBytesBase64" => Some("aimock-witness"),
                    "freshnessLeaseEnvelopeBytesBase64" => Some("aimock-freshness-lease"),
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
            && let Some(expected) = expected_inner_schema(object, key).map(str::to_owned)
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
            let digest_value = domain_digest(
                "cortexkit-chaos-aimock-death-proof/v1",
                &object["proofPayload"],
            );
            object.insert("proofDigest".to_owned(), Value::String(digest_value));
        }
        Some("ProviderRequestIdentity") => {
            let value = json!({"method":object["method"],"rawTarget":object["rawTarget"],"normalizedHeaders":object["normalizedHeaders"],"bodyIdentity":object["bodyIdentity"]});
            object.insert(
                "providerRequestIdentitySha256".to_owned(),
                Value::String(domain_digest(
                    "cortexkit-chaos-aimock-provider-request/v1",
                    &value,
                )),
            );
        }
        Some("HandlerClosureProof") => {
            let mut value = object.clone();
            value.remove("proofSha256");
            object.insert(
                "proofSha256".to_owned(),
                Value::String(domain_digest(
                    "cortexkit-chaos-aimock-handler-closure-proof/v1",
                    &Value::Object(value),
                )),
            );
        }
        Some("QuiescenceEvidence") => {
            let mut value = object.clone();
            value.remove("quiescenceEvidenceSha256");
            object.insert(
                "quiescenceEvidenceSha256".to_owned(),
                Value::String(domain_digest(
                    "cortexkit-chaos-aimock-quiescence-evidence/v1",
                    &Value::Object(value),
                )),
            );
        }
        Some("DeliveryRequest") => {
            let mut value = object.clone();
            value.remove("deliveryRequestSha256");
            object.insert(
                "deliveryRequestSha256".to_owned(),
                Value::String(domain_digest(
                    "cortexkit-chaos-aimock-delivery-request/v1",
                    &Value::Object(value),
                )),
            );
        }
        Some("RequiredFsyncReceiptVector") => {
            object.insert(
                "vectorSha256".to_owned(),
                Value::String(domain_digest(
                    "cortexkit-chaos-aimock-required-fsync-vector/v1",
                    &object["items"],
                )),
            );
        }
        _ => {}
    }
}
fn schema_root(schema: V3Schema) -> Value {
    catalog()["schemas"][schema.version()]["schema"].clone()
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
fn complete_allowlist_parses_and_rejects_every_missing_or_extra_field() {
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
        let bytes = canonical(&value);
        parse_v3_artifact_for_parity(&bytes, *schema)
            .unwrap_or_else(|error| panic!("{}: {error}", schema.version()));
        let object = value.as_object().expect("object");
        for field in object.keys() {
            let mut changed = value.clone();
            changed.as_object_mut().unwrap().remove(field);
            assert!(
                parse_v3_artifact_for_parity(&canonical(&changed), *schema).is_err(),
                "{} missing {field}",
                schema.version()
            );
        }
        let mut extra = value;
        extra
            .as_object_mut()
            .unwrap()
            .insert("unexpected".to_owned(), Value::Bool(true));
        assert!(
            parse_v3_artifact_for_parity(&canonical(&extra), *schema).is_err(),
            "{} extra",
            schema.version()
        );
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
fn deterministic_frame_and_real_receipt_replay_use_actual_descriptor() {
    let path = temp_path("aimock-v3-real");
    let file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&path)
        .expect("create");
    let (mut journal, initial) =
        NativeStoreJournal::open_and_replay(file, AUDIT_JOURNAL_ID).expect("open");
    assert!(initial.is_empty());
    let plan_root = schema_root(V3Schema::RecoveryPlan);
    let mut plan = sample(&plan_root, &plan_root, "plan");
    fix_semantics(&mut plan);
    let payload = canonical(&plan);
    let expected =
        encode_native_store_frame_v3(&payload, AUDIT_JOURNAL_ID, 1, ZERO_SHA256).expect("frame");
    let receipt = journal.append_and_sync(&payload).expect("append");
    assert_eq!(receipt.frame_digest(), digest(&expected));
    drop(journal);
    let reopened = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("reopen");
    let (_, replayed) =
        NativeStoreJournal::open_and_replay(reopened, AUDIT_JOURNAL_ID).expect("replay");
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
    let read_only = OpenOptions::new()
        .read(true)
        .open(&path)
        .expect("read-only journal");
    let (mut poisoned, _) =
        NativeStoreJournal::open_and_replay(read_only, AUDIT_JOURNAL_ID).expect("read-only replay");
    assert!(poisoned.append_and_sync(&payload).is_err());
    assert!(
        poisoned
            .append_and_sync(&payload)
            .unwrap_err()
            .to_string()
            .contains("poisoned")
    );
    let mut file = OpenOptions::new().write(true).open(&path).expect("mutate");
    file.seek(SeekFrom::Start(1)).unwrap();
    file.write_all(b"!").unwrap();
    file.sync_all().unwrap();
    drop(file);
    let corrupt = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    assert!(NativeStoreJournal::open_and_replay(corrupt, AUDIT_JOURNAL_ID).is_err());
    std::fs::remove_file(path).ok();
}
#[test]
fn exact_caps_accept_boundary_and_reject_plus_one() {
    for class in [
        V3CapClass::SignedArtifact,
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
        V3CapClass::Result,
        V3CapClass::BootstrapEpoch,
        V3CapClass::AggregateConnection,
    ] {
        let limit = class.inclusive_limit();
        assert!(enforce_v3_cap_for_testing(class, &vec![0; limit]).is_ok());
        assert!(enforce_v3_cap_for_testing(class, &vec![0; limit + 1]).is_err());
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
    assert!(chaos_wire::aimock_v3::canonicalize_v3_bytes_for_testing(br#"{"\ud800":1}"#).is_err());
    let ordered =
        chaos_wire::aimock_v3::canonicalize_v3_bytes_for_testing("{\"\":1,\"𐀀\":2}".as_bytes())
            .expect("non-BMP");
    assert_eq!(String::from_utf8(ordered).unwrap(), "{\"𐀀\":2,\"\":1}");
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
fn future_dispatch_is_closed_before_side_effects() {
    assert!(future_v3_dispatch_accepts_for_testing(
        "AcceptControlCommand",
        "chaos.aimock-command-bundle/v3"
    ));
    for version in [
        "chaos.aimock-command-bundle/v2",
        "chaos.aimock-command-record/v2",
        "chaos.unknown/v9",
    ] {
        assert!(!future_v3_dispatch_accepts_for_testing(
            "AcceptControlCommand",
            version
        ));
    }
    assert!(!future_v3_dispatch_accepts_for_testing(
        "Unknown",
        "chaos.aimock-command-bundle/v3"
    ));
}
