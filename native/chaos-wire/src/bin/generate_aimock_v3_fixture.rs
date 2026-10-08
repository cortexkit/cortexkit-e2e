#[path = "generate_aimock_v3_fixture/actual_trace.rs"]
mod actual_trace;
use actual_trace::{verify_production_actual_trace, verify_production_actual_trace_negatives};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chaos_wire::aimock_v3::{
    AUDIT_JOURNAL_ID, AUTHORITY_JOURNAL_ID, BuiltPreRecoveryInventoryRootForParity,
    COMMAND_JOURNAL_ID, CommandFamilyForParity, EPISODE_JOURNAL_ID,
    MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES, MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES,
    NativeStoreJournal, PreRecoveryInventoryCategoryForParity,
    PreRecoveryInventoryContentScanBudgetForParity, PreRecoveryInventoryScopeForParity,
    PreRecoveryPhysicalInventoryObservationForParity, RetainedStoreReplayEntryForParity,
    SuppliedPublicKey, SuppliedPublicKeyVector, V3Schema, VerifiedStoreDirectory, ZERO_SHA256,
    build_pre_recovery_journal_inventory_root_for_parity,
    build_pre_recovery_physical_inventory_root_for_parity, canonicalize_v3_value_for_testing,
    classified_encoded_inner_schema_for_offline_parity, encode_native_store_frame_v3,
    parse_v3_artifact_for_parity, receiver_attestation_preimage_v3_for_offline_parity,
    signed_control_preimage_v3, validate_command_family_v3_for_parity,
    verify_client_death_attested_against_supplied_keys,
    verify_client_death_envelope_signed_against_supplied_keys,
    verify_client_replacement_eligibility_against_supplied_keys,
    verify_dual_signer_envelope_against_supplied_keys,
    verify_signed_control_envelope_v3_against_supplied_keys,
    verify_single_signer_envelope_against_supplied_keys,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn generated_domain_digest(id: &str, value: &Value) -> String {
    let row = catalog()["domainSeparations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == id)
        .expect("generated domain separation");
    let domain = row["value"].as_str().unwrap();
    let bytes = canonical(value);
    let mut preimage = Vec::with_capacity(domain.len() + 1 + 8 + bytes.len());
    preimage.extend_from_slice(domain.as_bytes());
    preimage.push(0);
    match row["lengthEncoding"].as_str().unwrap() {
        "U32BE" => preimage.extend_from_slice(
            &u32::try_from(bytes.len())
                .expect("generated U32BE domain payload length")
                .to_be_bytes(),
        ),
        "U64BE" => preimage.extend_from_slice(&(bytes.len() as u64).to_be_bytes()),
        other => panic!("unknown generated domain length encoding: {other}"),
    }
    preimage.extend_from_slice(&bytes);
    digest(&preimage)
}
fn canonical(value: &Value) -> Vec<u8> {
    canonicalize_v3_value_for_testing(value)
}
fn b64(bytes: &[u8]) -> String {
    BASE64.encode(bytes)
}
fn catalog() -> &'static Value {
    static CATALOG: OnceLock<Value> = OnceLock::new();
    CATALOG.get_or_init(|| {
        serde_json::from_str(include_str!("../../aimock-v3-schema-catalog.json")).expect("catalog")
    })
}
fn resolve<'a>(root: &'a Value, reference: &str) -> &'a Value {
    &root["$defs"][reference.strip_prefix("#/$defs/").expect("local ref")]
}
fn seeded_u64(seed: &str) -> String {
    let bytes = Sha256::digest(seed.as_bytes());
    u64::from_be_bytes(bytes[..8].try_into().unwrap())
        .max(1)
        .to_string()
}
fn sample(schema: &Value, root: &Value, prior: Option<&Value>, seed: &str) -> Value {
    if let Some(r) = schema.get("$ref").and_then(Value::as_str) {
        if r.ends_with("/StoreAppendReceipt")
            && let Some(value) = prior
        {
            return value.clone();
        }
        if r.ends_with("/JournalHeadBinding")
            && let Some(value) = prior
        {
            return json!({"schemaVersion":"chaos.aimock-journal-head-binding/v1","tag":"JournalHeadBinding","journalId":value["journalId"],"fileIdentity":value["fileIdentity"],"sequence":value["sequence"],"endOffset":value["endOffset"],"headDigest":value["headDigest"]});
        }
        let identity_seed = if [
            "StoreFileIdentity",
            "FileMetadata",
            "ObservedDirectoryIdentity",
            "ObservedFileIdentity",
            "DirectoryEntryIdentity",
            "ContentDestinationIdentity",
        ]
        .iter()
        .any(|name| r.ends_with(name))
        {
            r
        } else {
            seed
        };
        return sample(resolve(root, r), root, prior, identity_seed);
    }
    if let Some(value) = schema.get("const") {
        return value.clone();
    }
    if let Some(values) = schema.get("enum").and_then(Value::as_array) {
        return values[0].clone();
    }
    if let Some(values) = schema.get("oneOf").and_then(Value::as_array) {
        return sample(&values[0], root, prior, seed);
    }
    if let Some(values) = schema.get("anyOf").and_then(Value::as_array) {
        if prior.is_none()
            && values
                .iter()
                .any(|v| v.get("type") == Some(&Value::String("null".to_owned())))
        {
            return Value::Null;
        }
        return sample(&values[0], root, prior, seed);
    }
    match schema.get("type").and_then(Value::as_str) {
        Some("object") => {
            let mut out = Map::new();
            for (key, field) in schema["properties"].as_object().expect("properties") {
                out.insert(
                    key.clone(),
                    sample(field, root, prior, &format!("{seed}:{key}")),
                );
            }
            Value::Object(out)
        }
        Some("array") => {
            let minimum = schema.get("minItems").and_then(Value::as_u64).unwrap_or(0);
            Value::Array(
                (0..minimum)
                    .map(|index| sample(&schema["items"], root, prior, &format!("{seed}:{index}")))
                    .collect(),
            )
        }
        Some("integer") => json!(schema.get("minimum").and_then(Value::as_i64).unwrap_or(0)),
        Some("boolean") => Value::Bool(true),
        Some("null") => Value::Null,
        Some("string") => {
            let pattern = schema.get("pattern").and_then(Value::as_str).unwrap_or("");
            let text = if pattern.contains("[0-9a-f]{64}") {
                digest(seed.as_bytes())
            } else if pattern.contains("slot-") {
                "slot-00000000".to_owned()
            } else if pattern.contains("[a-z0-9!#$&") {
                "application/json".to_owned()
            } else if pattern.contains("A-Za-z0-9+/") {
                String::new()
            } else if pattern.contains("[1-9][0-9]") || pattern.contains("(0|[1-9]") {
                seeded_u64(seed)
            } else {
                "fixture".to_owned()
            };
            Value::String(text)
        }
        _ => Value::Null,
    }
}
fn build_required_fields(schema: &Value, root: &Value, prior: Option<&Value>, seed: &str) -> Value {
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        if reference.ends_with("/StoreAppendReceipt")
            && let Some(value) = prior
        {
            return value.clone();
        }
        if reference.ends_with("/JournalHeadBinding")
            && let Some(value) = prior
        {
            return json!({"schemaVersion":"chaos.aimock-journal-head-binding/v1","tag":"JournalHeadBinding","journalId":value["journalId"],"fileIdentity":value["fileIdentity"],"sequence":value["sequence"],"endOffset":value["endOffset"],"headDigest":value["headDigest"]});
        }
        let identity_seed = if [
            "StoreFileIdentity",
            "FileMetadata",
            "ObservedDirectoryIdentity",
            "ObservedFileIdentity",
            "DirectoryEntryIdentity",
            "ContentDestinationIdentity",
        ]
        .iter()
        .any(|name| reference.ends_with(name))
        {
            reference
        } else {
            seed
        };
        return build_required_fields(resolve(root, reference), root, prior, identity_seed);
    }
    if let Some(value) = schema.get("const") {
        return value.clone();
    }
    if let Some(values) = schema.get("enum").and_then(Value::as_array) {
        return values[0].clone();
    }
    if let Some(values) = schema.get("oneOf").and_then(Value::as_array) {
        return build_required_fields(&values[0], root, prior, seed);
    }
    if let Some(values) = schema.get("anyOf").and_then(Value::as_array) {
        if prior.is_none()
            && values
                .iter()
                .any(|value| value.get("type") == Some(&Value::String("null".to_owned())))
        {
            return Value::Null;
        }
        return build_required_fields(&values[0], root, prior, seed);
    }
    match schema.get("type").and_then(Value::as_str) {
        Some("object") => Value::Object(
            schema["properties"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(key, field)| {
                    (
                        key.clone(),
                        build_required_fields(field, root, prior, &format!("{seed}:{key}")),
                    )
                })
                .collect(),
        ),
        Some("array") => {
            let minimum = schema.get("minItems").and_then(Value::as_u64).unwrap_or(0);
            Value::Array(
                (0..minimum)
                    .map(|index| {
                        build_required_fields(
                            &schema["items"],
                            root,
                            prior,
                            &format!("{seed}:{index}"),
                        )
                    })
                    .collect(),
            )
        }
        Some("integer") => json!(schema.get("minimum").and_then(Value::as_i64).unwrap_or(0)),
        Some("boolean") => Value::Bool(true),
        Some("null") => Value::Null,
        Some("string") => {
            let pattern = schema.get("pattern").and_then(Value::as_str).unwrap_or("");
            Value::String(if pattern.contains("[0-9a-f]{64}") {
                digest(seed.as_bytes())
            } else if pattern.contains("slot-") {
                "slot-00000000".to_owned()
            } else if pattern.contains("[a-z0-9!#$&") {
                "application/json".to_owned()
            } else if pattern.contains("A-Za-z0-9+/") {
                String::new()
            } else if pattern.contains("[1-9][0-9]") || pattern.contains("(0|[1-9]") {
                seeded_u64(seed)
            } else {
                "fixture".to_owned()
            })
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
        let Some(text) = object[&key].as_str() else {
            continue;
        };
        let mut bytes = BASE64.decode(text).unwrap_or_default();
        if bytes.is_empty()
            && let Some(expected) = classified_encoded_inner_schema_for_offline_parity(object, &key)
                .ok()
                .flatten()
            && let Some(schema_root) = catalog()["schemas"]
                .get(&expected)
                .map(|entry| &entry["schema"])
        {
            let mut inner = sample(schema_root, schema_root, None, &format!("embedded:{key}"));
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
        if (key.contains("signature") || key.contains("Signature")) && bytes.is_empty() {
            bytes = vec![0; 64];
        }
        if key.to_ascii_lowercase().contains("challenge") {
            bytes = vec![0; 32];
        }
        object.insert(key.clone(), Value::String(b64(&bytes)));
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
    if object.get("schemaVersion").and_then(Value::as_str)
        == Some("chaos.signed-control-envelope/v3")
    {
        let role = match object.get("payloadType").and_then(Value::as_str) {
            Some("action-identity") => "controller",
            Some("aimock-witness") => "host-witness",
            Some("aimock-freshness-lease") => "admission-signer",
            _ => "controller",
        };
        object.insert("signerRole".to_owned(), Value::String(role.to_owned()));
    }
    if object.get("schemaVersion").and_then(Value::as_str)
        == Some("chaos.aimock-authority-bootstrap/v1")
    {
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
    if object.get("schemaVersion").and_then(Value::as_str) == Some("chaos.aimock-runner-event/v1") {
        let (encoding, schema, tag) =
            if object.get("eventKind").and_then(Value::as_str) == Some("FreshnessLeaseDelivery") {
                (
                    "CanonicalPayload",
                    V3Schema::FreshnessLeaseDelivery.version(),
                    "FreshnessLeaseDelivery",
                )
            } else {
                (
                    "SingleSignerEnvelope",
                    "chaos.aimock-freshness-head/v1",
                    "FreshnessHead",
                )
            };
        object.insert(
            "payloadEncoding".to_owned(),
            Value::String(encoding.to_owned()),
        );
        object.insert(
            "payloadSchemaVersion".to_owned(),
            Value::String(schema.to_owned()),
        );
        object.insert("payloadTag".to_owned(), Value::String(tag.to_owned()));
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
    if object.get("schemaVersion").and_then(Value::as_str)
        == Some("chaos.aimock-authority-record/v1")
    {
        let (encoding, schema, tag) =
            if object.get("recordKind").and_then(Value::as_str) == Some("FreshnessLeaseAdmitted") {
                (
                    "CanonicalPayload",
                    V3Schema::FreshnessLeaseDelivery.version(),
                    "FreshnessLeaseDelivery",
                )
            } else {
                (
                    "DualSignerEnvelope",
                    "chaos.aimock-no-prior-enrollment/v1",
                    "NoPriorEnrollment",
                )
            };
        object.insert(
            "payloadEncoding".to_owned(),
            Value::String(encoding.to_owned()),
        );
        object.insert(
            "payloadSchemaVersion".to_owned(),
            Value::String(schema.to_owned()),
        );
        object.insert("payloadTag".to_owned(), Value::String(tag.to_owned()));
    }
    if object.get("schemaVersion").and_then(Value::as_str) == Some("chaos.aimock-repair-intent/v1")
    {
        let target = object["targetIdentity"].clone();
        let disposition = object["intendedLegalDisposition"].clone();
        let operation = object["operationParameters"].as_object_mut().unwrap();
        operation.insert("targetIdentity".to_owned(), target);
        operation.insert("intendedLegalDisposition".to_owned(), disposition);
    }
    if matches!(
        object.get("schemaVersion").and_then(Value::as_str),
        Some("chaos.aimock-abandoned/v3" | "chaos.aimock-delivery-ambiguous/v3")
    ) {
        let cause = object["cause"].clone();
        object["causeEvidence"]
            .as_object_mut()
            .unwrap()
            .insert("tag".to_owned(), cause);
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
            let mut inner = sample(root, root, None, &format!("embedded:{key}"));
            if expected == V3Schema::SingleSignerEnvelope.version() {
                let selected = object["payloadSchemaVersion"].as_str().unwrap();
                inner["innerPayloadSchemaVersion"] = Value::String(selected.to_owned());
                inner["innerPayloadTag"] = object["payloadTag"].clone();
                inner["signerRole"] = Value::String(single_signer_domain(selected).0.to_owned());
            } else if expected == V3Schema::DualSignerEnvelope.version() {
                inner["innerPayloadSchemaVersion"] = object["payloadSchemaVersion"].clone();
                inner["innerPayloadTag"] = object["payloadTag"].clone();
            }
            fix_semantics(&mut inner);
            let bytes = canonical(&inner);
            object.insert(key.to_owned(), Value::String(b64(&bytes)));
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
            let digest_value = generated_domain_digest("deathProof", &object["proofPayload"]);
            object.insert("proofDigest".to_owned(), Value::String(digest_value));
        }
        Some("ProviderRequestIdentity") => {
            let value = json!({"method":object["method"],"rawTarget":object["rawTarget"],"normalizedHeaders":object["normalizedHeaders"],"bodyIdentity":object["bodyIdentity"]});
            object.insert(
                "providerRequestIdentitySha256".to_owned(),
                Value::String(generated_domain_digest("providerRequest", &value)),
            );
        }
        Some("HandlerClosureProof") => {
            let mut value = object.clone();
            value.remove("proofSha256");
            object.insert(
                "proofSha256".to_owned(),
                Value::String(generated_domain_digest(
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
                Value::String(generated_domain_digest(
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
                Value::String(generated_domain_digest(
                    "deliveryRequest",
                    &Value::Object(value),
                )),
            );
        }
        Some("RequiredFsyncReceiptVector") => {
            object.insert(
                "vectorSha256".to_owned(),
                Value::String(generated_domain_digest(
                    "requiredFsyncVector",
                    &object["items"],
                )),
            );
        }
        _ => {}
    }
}
struct TempRoot(PathBuf);
impl TempRoot {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "aimock-v3-corpus-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).expect("temp root");
        // The corpus records this directory's mode (the Store root's requiredMode), so it
        // must not depend on the process umask: a umask of 077 would create it as 0o700 and
        // the checked corpus, generated under 022, would no longer match.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("temp root mode");
        Self(path)
    }
}
impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn open(path: &Path, id: &str) -> NativeStoreJournal {
    let directory = VerifiedStoreDirectory::open(path.parent().expect("journal parent"))
        .expect("secure Store directory");
    directory.open_journal(id).expect("secure Store journal").0
}
#[cfg(unix)]
fn metadata(meta: &std::fs::Metadata) -> Value {
    json!({"schemaVersion":"chaos.aimock-recovery-nested/v1","tag":"FileMetadata","device":meta.dev().to_string(),"inode":meta.ino().to_string(),"size":meta.len().to_string(),"mtimeNs":(i128::from(meta.mtime())*1_000_000_000+i128::from(meta.mtime_nsec())).to_string(),"ctimeNs":(i128::from(meta.ctime())*1_000_000_000+i128::from(meta.ctime_nsec())).to_string(),"nlink":meta.nlink().to_string(),"blocks":meta.blocks().to_string(),"mode":meta.mode().to_string(),"allocationUnit":meta.blksize().to_string()})
}
fn bytes_value(bytes: &[u8], schema: &str, tag: &str) -> Value {
    json!({"schemaVersion":schema,"tag":tag,"bytesBase64":b64(bytes),"byteLength":bytes.len().to_string(),"sha256":digest(bytes)})
}
fn declared_bytes_value(bytes: &[u8], declared_schema: &str) -> Value {
    json!({"schemaVersion":"chaos.aimock-production-actual-schema-bytes/v1","tag":"ProductionActualSchemaBytes","declaredSchemaVersion":declared_schema,"bytesBase64":b64(bytes),"byteLength":bytes.len().to_string(),"sha256":digest(bytes)})
}

fn journal_head_from_receipt(receipt: &Value) -> Value {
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
fn is_receipt(object: &Map<String, Value>) -> bool {
    [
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
    ]
    .iter()
    .all(|key| object.contains_key(*key))
}
fn receipt_key(value: &Value) -> String {
    String::from_utf8(canonical(value)).expect("canonical receipt key")
}
fn replace_unplanned_file_metadata(
    value: &mut Value,
    roles: &BTreeMap<(String, String), String>,
    regular: &Value,
    cache: &BTreeMap<String, (PathBuf, bool)>,
) {
    if let Some(items) = value.as_array_mut() {
        for item in items {
            replace_unplanned_file_metadata(item, roles, regular, cache);
        }
        return;
    }
    let Some(object) = value.as_object_mut() else {
        return;
    };
    if object.get("tag").and_then(Value::as_str) == Some("ObservedDirectoryIdentity") {
        let tuple = (
            object["device"].as_str().unwrap().to_owned(),
            object["inode"].as_str().unwrap().to_owned(),
        );
        if !roles.contains_key(&tuple) {
            let key = format!("directory:{}", object["directoryRole"].as_str().unwrap());
            if let Some((path, _)) = cache.get(&key) {
                let observed = metadata(&std::fs::metadata(path).unwrap());
                for field in [
                    "device",
                    "inode",
                    "size",
                    "mtimeNs",
                    "ctimeNs",
                    "nlink",
                    "blocks",
                    "mode",
                    "allocationUnit",
                ] {
                    object[field] = observed[field].clone();
                }
            }
        }
        return;
    }
    if object.get("tag").and_then(Value::as_str) == Some("FileMetadata") {
        let tuple = (
            object["device"].as_str().unwrap().to_owned(),
            object["inode"].as_str().unwrap().to_owned(),
        );
        if !roles.contains_key(&tuple) {
            *value = regular.clone();
        }
        return;
    }
    for child in object.values_mut() {
        replace_unplanned_file_metadata(child, roles, regular, cache);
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
                replace_unplanned_file_metadata(&mut inner, roles, regular, cache);
                recompute_normalized_digests(&mut inner);
                object[&field] = Value::String(b64(&canonical(&inner)));
            }
        }
    }
    refresh_encoded_joins(object);
}
fn refresh_declared_roles(
    cache: &BTreeMap<String, (PathBuf, bool)>,
    declared: &mut BTreeMap<(String, String), String>,
) {
    for (role, (path, _)) in cache {
        let metadata = std::fs::metadata(path).unwrap();
        let tuple = (metadata.dev().to_string(), metadata.ino().to_string());
        if let Some(existing) = declared.insert(tuple, role.clone()) {
            assert_eq!(existing, *role, "one actual tuple has two semantic roles");
        }
    }
    let mut roles = BTreeSet::new();
    for role in declared.values() {
        assert!(
            roles.insert(role.clone()),
            "one semantic role has two actual tuples"
        );
    }
}
fn collect_roles(
    value: &Value,
    roles: &mut BTreeMap<(String, String), String>,
    declared: &BTreeMap<(String, String), String>,
) {
    match value {
        Value::Array(items) => {
            for item in items {
                collect_roles(item, roles, declared)
            }
        }
        Value::Object(object) => {
            if object.get("tag").and_then(Value::as_str) == Some("ProductionActualChainEntry") {
                let role = format!("journal:{}", object["journalId"].as_str().unwrap());
                for field in [
                    "descriptorFstatBefore",
                    "descriptorFstatAfter",
                    "reopenedFstat",
                ] {
                    let metadata = object[field].as_object().unwrap();
                    let tuple = (
                        metadata["device"].as_str().unwrap().to_owned(),
                        metadata["inode"].as_str().unwrap().to_owned(),
                    );
                    if let Some(existing) = roles.insert(tuple, role.clone()) {
                        assert_eq!(existing, role);
                    }
                }
                let payload = BASE64
                    .decode(object["payloadBytes"]["bytesBase64"].as_str().unwrap())
                    .unwrap();
                let parsed: Value = serde_json::from_slice(&payload).unwrap();
                collect_roles(&parsed, roles, declared);
                return;
            }
            if object.get("tag").and_then(Value::as_str) == Some("JournalHeadBinding") {
                let identity = object["fileIdentity"].as_object().unwrap();
                let tuple = (
                    identity["device"].as_str().unwrap().to_owned(),
                    identity["inode"].as_str().unwrap().to_owned(),
                );
                let role = declared.get(&tuple).cloned().unwrap_or_else(|| {
                    format!("journal:{}", object["journalId"].as_str().unwrap())
                });
                if let Some(existing) = roles.insert(tuple, role.clone()) {
                    assert_eq!(existing, role);
                }
                return;
            }
            if is_receipt(object) {
                let identity = object["fileIdentity"]
                    .as_object()
                    .expect("receipt identity");
                let tuple = (
                    identity["device"].as_str().unwrap().to_owned(),
                    identity["inode"].as_str().unwrap().to_owned(),
                );
                let role = declared.get(&tuple).cloned().unwrap_or_else(|| {
                    format!("journal:{}", object["journalId"].as_str().unwrap())
                });
                if let Some(existing) = roles.insert(tuple, role.clone()) {
                    assert_eq!(existing, role);
                }
                return;
            }
            if let (Some(device), Some(inode)) = (
                object.get("device").and_then(Value::as_str),
                object.get("inode").and_then(Value::as_str),
            ) {
                let tuple = (device.to_owned(), inode.to_owned());
                let role = declared
                    .get(&tuple)
                    .unwrap_or_else(|| {
                        panic!("actual kernel tuple lacks a declared semantic role: {tuple:?}")
                    })
                    .clone();
                if let Some(existing) = roles.insert(tuple.clone(), role.clone()) {
                    assert_eq!(existing, role, "one tuple maps to one semantic role");
                }
            }
            for (field, child) in object {
                if field.ends_with("Base64")
                    && matches!(
                        classified_encoded_inner_schema_for_offline_parity(object, field),
                        Ok(Some(_))
                    )
                    && let Some(encoded) = child.as_str()
                    && let Ok(bytes) = BASE64.decode(encoded)
                    && let Ok(inner) = serde_json::from_slice::<Value>(&bytes)
                {
                    collect_roles(&inner, roles, declared);
                }
            }
            for child in object.values() {
                collect_roles(child, roles, declared)
            }
        }
        _ => {}
    }
}
fn kernel_slot(role: &str, slots: &BTreeMap<String, String>) -> Value {
    json!({"schemaVersion":"chaos.test-only.aimock-normalized-kernel-slot/v1","tag":"NormalizedKernelSlot","semanticRole":role,"slot":slots[role]})
}
fn normalize_encoded_child(
    object: &Map<String, Value>,
    field: &str,
    child: &Value,
    receipt_map: &BTreeMap<String, Value>,
    roles: &BTreeMap<(String, String), String>,
    slots: &BTreeMap<String, String>,
) -> Value {
    if !field.ends_with("Base64") {
        return normalize(child, receipt_map, roles, slots);
    }
    match classified_encoded_inner_schema_for_offline_parity(object, field) {
        Ok(Some(_)) => {
            let Some(encoded) = child.as_str() else {
                return child.clone();
            };
            let decoded = BASE64.decode(encoded).expect("canonical encoded bytes");
            let parsed: Value =
                serde_json::from_slice(&decoded).expect("classified canonical JSON");
            let mut normalized = normalize(&parsed, receipt_map, roles, slots);
            recompute_normalized_digests(&mut normalized);
            Value::String(b64(&canonical(&normalized)))
        }
        Ok(None) => child.clone(),
        Err(error) => panic!(
            "encoded normalization classification failed for {}.{}: {error}",
            object
                .get("schemaVersion")
                .and_then(Value::as_str)
                .unwrap_or("unknown"),
            field
        ),
    }
}
fn refresh_encoded_joins(object: &mut Map<String, Value>) {
    let fields = object
        .keys()
        .filter(|field| field.ends_with("Base64"))
        .cloned()
        .collect::<Vec<_>>();
    for field in fields {
        let Some(encoded) = object[&field].as_str().map(str::to_owned) else {
            continue;
        };
        let bytes = BASE64.decode(encoded).unwrap();
        let prefix = field.trim_end_matches("Base64");
        let base = prefix.trim_end_matches("Bytes");
        for digest_field in [
            format!("{prefix}Sha256"),
            format!("{base}Sha256"),
            format!("{prefix}Digest"),
            format!("{base}Digest"),
        ] {
            if object.contains_key(&digest_field) {
                object.insert(digest_field, Value::String(digest(&bytes)));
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
}
fn normalize(
    value: &Value,
    receipt_map: &BTreeMap<String, Value>,
    roles: &BTreeMap<(String, String), String>,
    slots: &BTreeMap<String, String>,
) -> Value {
    match value {
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|v| normalize(v, receipt_map, roles, slots))
                .collect(),
        ),
        Value::Object(object) => {
            let nested = |field: &str| normalize(&object[field], receipt_map, roles, slots);
            let tag = object.get("tag").and_then(Value::as_str).map(str::to_owned);
            match tag.as_deref() {
                Some("OpaqueNativeEvidence") => return value.clone(),
                Some("JournalHeadBinding") => {
                    let normalized = receipt_map.iter().find_map(|(key, value)| {
                        let receipt: Value = serde_json::from_str(key).ok()?;
                        if receipt["journalId"] == object["journalId"]
                            && receipt["sequence"] == object["sequence"]
                            && receipt["headDigest"] == object["headDigest"]
                        {
                            Some(value)
                        } else {
                            None
                        }
                    });
                    if let Some(receipt) = normalized {
                        return json!({"schemaVersion":"chaos.test-only.aimock-normalized-journal-head-binding/v1","tag":"NormalizedJournalHeadBinding","journalId":receipt["journalId"],"fileSlot":receipt["fileSlot"],"sequence":receipt["sequence"],"endOffset":receipt["endOffset"],"headDigest":receipt["headDigest"]});
                    }
                    if object["sequence"] == "0" {
                        let role = format!("journal:{}", object["journalId"].as_str().unwrap());
                        return json!({"schemaVersion":"chaos.test-only.aimock-normalized-journal-head-binding/v1","tag":"NormalizedJournalHeadBinding","journalId":object["journalId"],"fileSlot":kernel_slot(&role,slots),"sequence":"0","endOffset":"0","headDigest":ZERO_SHA256});
                    }
                    panic!(
                        "nonzero JournalHeadBinding lacks an exact receipt-map match: {}; candidates={:?}",
                        canonical(&Value::Object(object.clone())).escape_ascii(),
                        receipt_map
                            .keys()
                            .filter_map(|key| serde_json::from_str::<Value>(key).ok())
                            .map(|value| (value["sequence"].clone(), value["headDigest"].clone()))
                            .collect::<Vec<_>>()
                    );
                }
                Some("CanonicalBytes") => {
                    return json!({"schemaVersion":"chaos.test-only.aimock-normalized-canonical-bytes/v1","tag":"NormalizedCanonicalBytes","bytesBase64":object["bytesBase64"],"byteLength":object["byteLength"],"sha256":object["sha256"]});
                }
                Some("ContentIdentity") => {
                    return json!({"schemaVersion":"chaos.test-only.aimock-normalized-content-identity/v1","tag":"NormalizedContentIdentity","contentSha256":object["contentSha256"],"byteLength":object["byteLength"]});
                }
                Some("FileMetadata") => {
                    let tuple = (
                        object["device"].as_str().unwrap().to_owned(),
                        object["inode"].as_str().unwrap().to_owned(),
                    );
                    let role=roles.get(&tuple).unwrap_or_else(||panic!("normalized FileMetadata tuple was not declared before slot planning: {tuple:?}"));
                    let link = if role.starts_with("journal:") {
                        "JournalSingleLink"
                    } else if role.starts_with("directory:") {
                        "EnrolledDirectory"
                    } else if role.contains("Temporary") {
                        "TemporaryLinkCut"
                    } else {
                        "ImmutableSingleLink"
                    };
                    return json!({"schemaVersion":"chaos.test-only.aimock-normalized-file-metadata/v1","tag":"NormalizedFileMetadata","kernelSlot":kernel_slot(role,slots),"objectType":"RegularFile","requiredMode":object["mode"],"linkClass":link});
                }
                Some("ObservedDirectoryIdentity") => {
                    let tuple = (
                        object["device"].as_str().unwrap().to_owned(),
                        object["inode"].as_str().unwrap().to_owned(),
                    );
                    let role=roles.get(&tuple).unwrap_or_else(||panic!("normalized FileMetadata tuple was not declared before slot planning: {tuple:?}"));
                    let metadata = json!({"schemaVersion":"chaos.test-only.aimock-normalized-file-metadata/v1","tag":"NormalizedFileMetadata","kernelSlot":kernel_slot(role,slots),"objectType":"Directory","requiredMode":object["mode"],"linkClass":"EnrolledDirectory"});
                    return json!({"schemaVersion":"chaos.test-only.aimock-normalized-observed-directory-identity/v1","tag":"NormalizedObservedDirectoryIdentity","directoryRole":object["directoryRole"],"metadata":metadata});
                }
                Some("ObservedFileIdentity") => {
                    return json!({"schemaVersion":"chaos.test-only.aimock-normalized-observed-file-identity/v1","tag":"NormalizedObservedFileIdentity","fileRole":object["fileRole"],"metadata":nested("metadata"),"contentIdentity":nested("contentIdentity")});
                }
                Some("DirectoryEntryIdentity") => {
                    return json!({"schemaVersion":"chaos.test-only.aimock-normalized-directory-entry-identity/v1","tag":"NormalizedDirectoryEntryIdentity","directoryIdentity":nested("directoryIdentity"),"entryName":object["entryName"],"fileIdentity":if object["fileIdentity"].is_null(){Value::Null}else{nested("fileIdentity")}});
                }
                Some("ContentDestinationIdentity") => {
                    return json!({"schemaVersion":"chaos.test-only.aimock-normalized-content-destination-identity/v1","tag":"NormalizedContentDestinationIdentity","directoryRole":object["directoryRole"],"entry":nested("entry"),"intendedFileRole":object["intendedFileRole"],"contentIdentity":nested("contentIdentity")});
                }
                Some("FileFsyncReceipt") => {
                    return json!({"schemaVersion":"chaos.test-only.aimock-normalized-file-fsync-receipt/v1","tag":"NormalizedFileFsyncReceipt","operationSequence":object["operationSequence"],"processActivationDigest":object["processActivationDigest"],"directoryRole":object["directoryRole"],"entryName":object["entryName"],"fileRole":object["fileRole"],"preMetadata":nested("preMetadata"),"postMetadata":nested("postMetadata"),"contentIdentity":nested("contentIdentity"),"sameDescriptorRereadSha256":object["sameDescriptorRereadSha256"],"syscall":"fsync","success":true});
                }
                Some("DirectoryFsyncReceipt") => {
                    return json!({"schemaVersion":"chaos.test-only.aimock-normalized-directory-fsync-receipt/v1","tag":"NormalizedDirectoryFsyncReceipt","operationSequence":object["operationSequence"],"processActivationDigest":object["processActivationDigest"],"directoryRole":object["directoryRole"],"preDirectoryIdentity":nested("preDirectoryIdentity"),"postDirectoryIdentity":nested("postDirectoryIdentity"),"mutation":object["mutation"],"entryName":object["entryName"],"preEntry":nested("preEntry"),"postEntry":nested("postEntry"),"preEntryVectorDigest":object["preEntryVectorDigest"],"postEntryVectorDigest":object["postEntryVectorDigest"],"syscall":"fsync","success":true});
                }
                Some("ArmT0PublicationReceipt") => {
                    return json!({"schemaVersion":"chaos.test-only.aimock-normalized-arm-t0-publication-receipt/v1","tag":"NormalizedArmT0PublicationReceipt","directoryIdentity":nested("directoryIdentity"),"entryName":object["entryName"],"bundleBytes":nested("bundleBytes"),"commandBundleSha256":object["commandBundleSha256"],"publishedFileIdentity":nested("publishedFileIdentity"),"sameDescriptorRereadSha256":object["sameDescriptorRereadSha256"],"reopenedFileIdentity":nested("reopenedFileIdentity"),"publicationClass":object["publicationClass"],"fileFsyncReceipt":nested("fileFsyncReceipt"),"directoryFsyncReceipt":nested("directoryFsyncReceipt")});
                }
                _ => {}
            }
            if is_receipt(object)
                && let Some(receipt) = receipt_map.get(&receipt_key(value))
            {
                return receipt.clone();
            }
            if let (Some(device), Some(inode)) = (
                object.get("device").and_then(Value::as_str),
                object.get("inode").and_then(Value::as_str),
            ) {
                let role = &roles[&(device.to_owned(), inode.to_owned())];
                return kernel_slot(role, slots);
            }
            let mut out = Map::new();
            for (key, child) in object {
                if matches!(
                    key.as_str(),
                    "mtimeNs"
                        | "ctimeNs"
                        | "blocks"
                        | "allocationUnit"
                        | "nlink"
                        | "size"
                        | "nativeEvidence"
                ) {
                    continue;
                }
                let normalized_child = if key == "oldRevocationEnvelopeBytes" {
                    let bytes_object = child.as_object().unwrap();
                    let decoded = BASE64
                        .decode(bytes_object["bytesBase64"].as_str().unwrap())
                        .unwrap();
                    if let Ok(parsed) = serde_json::from_slice::<Value>(&decoded) {
                        let mut normalized = normalize(&parsed, receipt_map, roles, slots);
                        recompute_normalized_digests(&mut normalized);
                        let bytes = canonical(&normalized);
                        json!({"schemaVersion":"chaos.test-only.aimock-normalized-canonical-bytes/v1","tag":"NormalizedCanonicalBytes","bytesBase64":b64(&bytes),"byteLength":bytes.len().to_string(),"sha256":digest(&bytes)})
                    } else {
                        normalize_encoded_child(object, key, child, receipt_map, roles, slots)
                    }
                } else {
                    normalize_encoded_child(object, key, child, receipt_map, roles, slots)
                };
                out.insert(key.clone(), normalized_child);
            }
            if let Some(journal) = match object.get("tag").and_then(Value::as_str) {
                Some("PreRecoveryHandlerClosuresInventoryRootPreimage") => Some(AUDIT_JOURNAL_ID),
                Some("PreRecoveryEpisodeBoundariesInventoryRootPreimage") => {
                    Some(EPISODE_JOURNAL_ID)
                }
                _ => None,
            } {
                for item in out["items"].as_array_mut().unwrap() {
                    let position = item["position"].as_str().unwrap().to_owned();
                    let receipt = receipt_map
                        .values()
                        .find(|receipt| {
                            receipt["journalId"] == journal
                                && receipt["sequence"] == position
                                && receipt["fileSlot"]["semanticRole"]
                                    == format!("journal:{journal}")
                        })
                        .expect("normalized journal inventory receipt");
                    item["receiptDigest"] = receipt["frameDigest"].clone();
                    item["payloadDigest"] = receipt["payloadSha256"].clone();
                }
            }
            refresh_encoded_joins(&mut out);
            Value::Object(out)
        }
        _ => value.clone(),
    }
}
fn deterministic_key_material(role: &str) -> (SigningKey, String, String) {
    let seed = match role {
        "controller" => 1,
        "runner" => 2,
        "host-witness" => 3,
        "admission-signer" => 4,
        "authority-sidecar" => 5,
        _ => panic!("unsupported deterministic signer role {role}"),
    };
    let key = SigningKey::from_bytes(&[seed; 32]);
    let mut spki = hex::decode("302a300506032b6570032100").unwrap();
    spki.extend_from_slice(&key.verifying_key().to_bytes());
    (key, format!("deterministic-{role}"), digest(&spki))
}
fn deterministic_supplied_keys() -> SuppliedPublicKeyVector {
    let mut items = [
        "admission-signer",
        "authority-sidecar",
        "controller",
        "host-witness",
        "runner",
    ]
    .into_iter()
    .map(|role| {
        let (signing, key_id, spki) = deterministic_key_material(role);
        SuppliedPublicKey {
            schema_version: "chaos.offline.aimock-supplied-public-key/v1".to_owned(),
            tag: "SuppliedPublicKey".to_owned(),
            role: role.to_owned(),
            key_id,
            spki_sha256: spki,
            public_key_base64: b64(&signing.verifying_key().to_bytes()),
        }
    })
    .collect::<Vec<_>>();
    items.sort_by(|a, b| (&a.role, &a.key_id).cmp(&(&b.role, &b.key_id)));
    SuppliedPublicKeyVector {
        schema_version: "chaos.offline.aimock-supplied-public-keys/v1".to_owned(),
        tag: "SuppliedPublicKeyVector".to_owned(),
        items,
    }
}
fn domain_signature(role: &str, domain: &str, payload: &[u8]) -> (String, String, String) {
    let (key, key_id, spki) = deterministic_key_material(role);
    let mut preimage = domain.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    preimage.extend_from_slice(payload);
    let signature = key.sign(&preimage);
    key.verifying_key()
        .verify(&preimage, &Signature::from_bytes(&signature.to_bytes()))
        .expect("deterministic corpus signature verification");
    (key_id, spki, b64(&signature.to_bytes()))
}
fn single_signer_domain(schema: &str) -> (&'static str, &'static str) {
    match schema {
        "chaos.aimock-receiver-enrollment/v1" => {
            ("host-witness", "cortexkit-chaos-receiver-enrollment/v1")
        }
        "chaos.aimock-process-activation/v1" => {
            ("host-witness", "cortexkit-chaos-process-activation/v1")
        }
        "chaos.aimock-freshness-head/v1" => ("host-witness", "cortexkit-chaos-freshness-head/v1"),
        "chaos.aimock-volume-enrollment-head/v1" => {
            ("runner", "cortexkit-chaos-volume-enrollment-head/v1")
        }
        "chaos.aimock-store-replay-head-receipt/v1" => (
            "authority-sidecar",
            "cortexkit-chaos-aimock-store-replay-head-receipt/v1",
        ),
        "chaos.aimock-store-replay-head-attestation/v1" => (
            "host-witness",
            "cortexkit-chaos-aimock-store-replay-head-attestation/v1",
        ),
        "chaos.aimock-authority-readiness/v1" => (
            "authority-sidecar",
            "cortexkit-chaos-aimock-authority-readiness/v1",
        ),
        "chaos.aimock-client-replacement-eligibility/v1" => (
            "host-witness",
            "cortexkit-chaos-aimock-client-replacement-eligibility/v1",
        ),
        other => panic!("unmapped single-signer schema {other}"),
    }
}
fn dual_signer_domain(schema: &str) -> &'static str {
    match schema {
        "chaos.aimock-receiver-supersession/v1" => {
            "cortexkit-chaos-aimock-receiver-supersession/v1"
        }
        "chaos.aimock-revocation/v1" => "cortexkit-chaos-aimock-revocation/v1",
        "chaos.aimock-no-prior-enrollment/v1" => "cortexkit-chaos-no-prior-enrollment/v1",
        other => panic!("unmapped dual-signer schema {other}"),
    }
}
fn bind_normalized_authority_digest_joins(
    record: &mut Value,
    digests: &BTreeMap<String, String>,
    repair_completion_receipts: &[Value],
) {
    if record.get("schemaVersion").and_then(Value::as_str)
        != Some("chaos.aimock-authority-record/v1")
    {
        return;
    }
    let encoding = record["payloadEncoding"].as_str().unwrap();
    let mut encoded = BASE64
        .decode(record["payloadBytesBase64"].as_str().unwrap())
        .unwrap();
    let mut envelope = None;
    let mut inner: Value;
    if encoding == "CanonicalPayload" {
        inner = serde_json::from_slice(&encoded).unwrap();
    } else {
        let parsed: Value = serde_json::from_slice(&encoded).unwrap();
        inner = serde_json::from_slice(
            &BASE64
                .decode(parsed["payloadBase64"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        envelope = Some(parsed);
    }
    fn patch(value: &mut Value, digests: &BTreeMap<String, String>) {
        if let Some(items) = value.as_array_mut() {
            for item in items {
                patch(item, digests);
            }
            return;
        }
        let Some(object) = value.as_object_mut() else {
            return;
        };
        for (field, kind) in [
            ("receiverEnrollmentDigest", "ReceiverEnrollment"),
            ("newReceiverEnrollmentDigest", "ReceiverEnrollment"),
            ("oldReceiverEnrollmentDigest", "ReceiverEnrollment"),
            ("processActivationDigest", "ProcessActivation"),
            ("newProcessActivationDigest", "ProcessActivation"),
            ("oldProcessActivationDigest", "ProcessActivation"),
            ("currentFreshnessHeadDigest", "FreshnessHead"),
            (
                "volumeEnrollmentHeadDigest",
                "VolumeEnrollmentHeadAcknowledged",
            ),
            ("revocationDigest", "Revocation"),
            ("oldRevocationDigest", "Revocation"),
        ] {
            if object.contains_key(field)
                && let Some(digest) = digests.get(kind)
            {
                object[field] = Value::String(digest.clone());
            }
        }
        for child in object.values_mut() {
            patch(child, digests);
        }
    }
    patch(&mut inner, digests);
    if let Some(container) = inner
        .get_mut("oldRevocationEnvelopeBytes")
        .and_then(Value::as_object_mut)
        && let Ok(mut revocation_envelope) = serde_json::from_slice::<Value>(
            &BASE64
                .decode(container["bytesBase64"].as_str().unwrap())
                .unwrap(),
        )
    {
        let mut revocation_payload: Value = serde_json::from_slice(
            &BASE64
                .decode(revocation_envelope["payloadBase64"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        patch(&mut revocation_payload, digests);
        recompute_normalized_digests(&mut revocation_payload);
        let payload_bytes = canonical(&revocation_payload);
        revocation_envelope["payloadBase64"] = Value::String(b64(&payload_bytes));
        revocation_envelope["payloadSha256"] = Value::String(digest(&payload_bytes));
        recompute_normalized_digests(&mut revocation_envelope);
        let envelope_bytes = canonical(&revocation_envelope);
        container["bytesBase64"] = Value::String(b64(&envelope_bytes));
        container["byteLength"] = Value::String(envelope_bytes.len().to_string());
        container["sha256"] = Value::String(digest(&envelope_bytes));
    }
    if inner.get("tag").and_then(Value::as_str) == Some("SafePrefixRecoveryCompleted") {
        inner["orderedRepairCompletionCount"] =
            Value::String(repair_completion_receipts.len().to_string());
        inner["orderedRepairCompletionVectorDigest"] = Value::String(digest(&canonical(
            &Value::Array(repair_completion_receipts.to_vec()),
        )));
    }
    recompute_normalized_digests(&mut inner);
    let inner_bytes = canonical(&inner);
    if let Some(mut envelope) = envelope {
        envelope["payloadBase64"] = Value::String(b64(&inner_bytes));
        envelope["payloadSha256"] = Value::String(digest(&inner_bytes));
        recompute_normalized_digests(&mut envelope);
        encoded = canonical(&envelope);
    } else {
        encoded = inner_bytes;
    }
    record["payloadBytesBase64"] = Value::String(b64(&encoded));
    record["payloadByteLength"] = Value::String(encoded.len().to_string());
    record["payloadSha256"] = Value::String(digest(&encoded));
}
fn carry_normalized_command_record_join(value: &mut Value, state: &mut Option<String>) {
    let Some(object) = value.as_object_mut() else {
        return;
    };
    for field in ["commandRecordBase64", "commandRecordBytesBase64"] {
        if let Some(encoded) = object.get(field).and_then(Value::as_str) {
            *state = Some(digest(&BASE64.decode(encoded).unwrap()));
            break;
        }
    }
    let Some(record_sha) = state.clone() else {
        return;
    };
    for field in ["commandRecordSha256", "preparedCommandRecordSha256"] {
        if object.contains_key(field) {
            object.insert(field.to_owned(), Value::String(record_sha.clone()));
        }
    }
    for field in [
        "receiverAttestationBase64",
        "receiverAttestationBytesBase64",
    ] {
        let Some(encoded) = object.get(field).and_then(Value::as_str) else {
            continue;
        };
        let mut attestation: Value =
            serde_json::from_slice(&BASE64.decode(encoded).unwrap()).unwrap();
        attestation["commandRecordSha256"] = Value::String(record_sha.clone());
        recompute_normalized_digests(&mut attestation);
        object.insert(
            field.to_owned(),
            Value::String(b64(&canonical(&attestation))),
        );
    }
}
fn refresh_transaction_encoded_joins(object: &mut Map<String, Value>) {
    let record_field = ["commandRecordBase64", "commandRecordBytesBase64"]
        .into_iter()
        .find(|field| object.get(*field).and_then(Value::as_str).is_some());
    let Some(record_field) = record_field else {
        return;
    };
    let record_bytes = BASE64
        .decode(object[record_field].as_str().unwrap())
        .unwrap();
    let record_sha = digest(&record_bytes);
    for field in ["commandRecordSha256", "preparedCommandRecordSha256"] {
        if object.contains_key(field) {
            object.insert(field.to_owned(), Value::String(record_sha.clone()));
        }
    }
    for field in [
        "receiverAttestationBase64",
        "receiverAttestationBytesBase64",
    ] {
        let Some(encoded) = object.get(field).and_then(Value::as_str) else {
            continue;
        };
        let mut attestation: Value =
            serde_json::from_slice(&BASE64.decode(encoded).unwrap()).unwrap();
        attestation["commandRecordSha256"] = Value::String(record_sha.clone());
        recompute_normalized_digests(&mut attestation);
        object.insert(
            field.to_owned(),
            Value::String(b64(&canonical(&attestation))),
        );
    }
}
fn recompute_normalized_digests(value: &mut Value) {
    if let Some(items) = value.as_array_mut() {
        for item in items {
            recompute_normalized_digests(item);
        }
        return;
    }
    let Some(object) = value.as_object_mut() else {
        return;
    };
    for child in object.values_mut() {
        recompute_normalized_digests(child);
    }
    if let Some(receipts) = object
        .get("closureOrDeathReceipts")
        .and_then(Value::as_array)
        .cloned()
    {
        object["closureReceiptCount"] = Value::String(receipts.len().to_string());
        object["closureReceiptVectorDigest"] =
            Value::String(digest(&canonical(&Value::Array(receipts))));
    }
    if object.get("schemaVersion").and_then(Value::as_str)
        == Some("chaos.signed-control-envelope/v3")
    {
        let role = object["signerRole"].as_str().unwrap().to_owned();
        let (signing, key_id, spki) = deterministic_key_material(&role);
        object.insert("signerKeyId".to_owned(), Value::String(key_id));
        object.insert("signerSpkiSha256".to_owned(), Value::String(spki));
        let payload = BASE64
            .decode(object["payloadBase64"].as_str().unwrap())
            .unwrap();
        object.insert("payloadSha256".to_owned(), Value::String(digest(&payload)));
        let envelope = Value::Object(object.clone());
        let preimage = signed_control_preimage_v3(&envelope, &payload).unwrap();
        let signature = signing.sign(&preimage);
        signing
            .verifying_key()
            .verify(&preimage, &Signature::from_bytes(&signature.to_bytes()))
            .expect("signed-control corpus signature verification");
        object.insert(
            "signatureBase64".to_owned(),
            Value::String(b64(&signature.to_bytes())),
        );
        refresh_encoded_joins(object);
        return;
    }
    match object.get("tag").and_then(Value::as_str) {
        Some("ReceiverAttestation") => {
            let (signing, key_id, spki) = deterministic_key_material("authority-sidecar");
            object.insert("signingKeyId".to_owned(), Value::String(key_id.clone()));
            object.insert("receiverKeyId".to_owned(), Value::String(key_id));
            object.insert("receiverSpkiSha256".to_owned(), Value::String(spki));
            let value = Value::Object(object.clone());
            let preimage = receiver_attestation_preimage_v3_for_offline_parity(&value).unwrap();
            let signature = signing.sign(&preimage);
            signing
                .verifying_key()
                .verify(&preimage, &Signature::from_bytes(&signature.to_bytes()))
                .expect("receiver-attestation corpus signature verification");
            object.insert(
                "signatureBase64".to_owned(),
                Value::String(b64(&signature.to_bytes())),
            );
        }
        Some("ClientDeathEnvelopeSigned") => {
            let payload = BASE64
                .decode(object["payloadBase64"].as_str().unwrap())
                .unwrap();
            let (key_id, spki, signature) = domain_signature(
                "host-witness",
                "cortexkit-chaos-aimock-client-death-envelope/v1",
                &payload,
            );
            object.insert("signerKeyId".to_owned(), Value::String(key_id));
            object.insert("signerSpkiSha256".to_owned(), Value::String(spki));
            object.insert("payloadSha256".to_owned(), Value::String(digest(&payload)));
            object.insert("signatureBase64".to_owned(), Value::String(signature));
        }
        Some("SingleSignerEnvelope") => {
            let payload = BASE64
                .decode(object["payloadBase64"].as_str().unwrap())
                .unwrap();
            let schema = object["innerPayloadSchemaVersion"].as_str().unwrap();
            let (role, domain) = single_signer_domain(schema);
            let (key_id, spki, signature) = domain_signature(role, domain, &payload);
            object.insert("signerRole".to_owned(), Value::String(role.to_owned()));
            object.insert("signerKeyId".to_owned(), Value::String(key_id));
            object.insert("signerSpkiSha256".to_owned(), Value::String(spki));
            object.insert("payloadSha256".to_owned(), Value::String(digest(&payload)));
            object.insert("signatureBase64".to_owned(), Value::String(signature));
        }
        Some("DualSignerEnvelope") => {
            let payload = BASE64
                .decode(object["payloadBase64"].as_str().unwrap())
                .unwrap();
            let domain = dual_signer_domain(object["innerPayloadSchemaVersion"].as_str().unwrap());
            object.insert("payloadSha256".to_owned(), Value::String(digest(&payload)));
            for (role, prefix) in [("runner", "runner"), ("host-witness", "hostWitness")] {
                let (key_id, spki, signature) = domain_signature(role, domain, &payload);
                object.insert(format!("{prefix}KeyId"), Value::String(key_id));
                object.insert(format!("{prefix}SpkiSha256"), Value::String(spki));
                object.insert(format!("{prefix}SignatureBase64"), Value::String(signature));
            }
        }
        Some("PreLockSessionHello") => {
            let mut unsigned = object.clone();
            for field in [
                "runnerKeyId",
                "runnerSpkiSha256",
                "runnerSignatureBase64",
                "hostWitnessKeyId",
                "hostWitnessSpkiSha256",
                "hostWitnessSignatureBase64",
            ] {
                unsigned.remove(field);
            }
            let payload = canonical(&Value::Object(unsigned));
            for (role, prefix, domain) in [
                (
                    "runner",
                    "runner",
                    "cortexkit-chaos-aimock-pre-lock-runner-hello/v1",
                ),
                (
                    "host-witness",
                    "hostWitness",
                    "cortexkit-chaos-aimock-pre-lock-host-witness-hello/v1",
                ),
            ] {
                let (key_id, spki, signature) = domain_signature(role, domain, &payload);
                object.insert(format!("{prefix}KeyId"), Value::String(key_id));
                object.insert(format!("{prefix}SpkiSha256"), Value::String(spki));
                object.insert(format!("{prefix}SignatureBase64"), Value::String(signature));
            }
        }
        Some("ClientDeathAttested") => {
            let death = BASE64
                .decode(object["deathEnvelopeBytesBase64"].as_str().unwrap())
                .unwrap();
            let freshness = BASE64
                .decode(
                    object["freshnessLeaseEnvelopeBytesBase64"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap();
            let mut proof: Value = serde_json::from_slice(
                &BASE64
                    .decode(object["aimockDeathProofBytesBase64"].as_str().unwrap())
                    .unwrap(),
            )
            .unwrap();
            proof["proofPayload"]["deathEnvelopeSha256"] = Value::String(digest(&death));
            proof["proofPayload"]["freshnessLeaseEnvelopeSha256"] =
                Value::String(digest(&freshness));
            recompute_normalized_digests(&mut proof);
            let proof_bytes = canonical(&proof);
            object["deathEnvelopeSha256"] = Value::String(digest(&death));
            object["aimockDeathProofBytesBase64"] = Value::String(b64(&proof_bytes));
            object["aimockDeathProofSha256"] = Value::String(digest(&proof_bytes));
            object["freshnessLeaseEnvelopeSha256"] = Value::String(digest(&freshness));
        }
        Some("ClientReplacementEligibility") => {
            let death = BASE64
                .decode(object["attempt1DeathEnvelopeBytesBase64"].as_str().unwrap())
                .unwrap();
            let freshness = BASE64
                .decode(
                    object["freshnessLeaseEnvelopeBytesBase64"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap();
            let mut proof: Value = serde_json::from_slice(
                &BASE64
                    .decode(object["attempt1DeathProofBytesBase64"].as_str().unwrap())
                    .unwrap(),
            )
            .unwrap();
            proof["proofPayload"]["deathEnvelopeSha256"] = Value::String(digest(&death));
            proof["proofPayload"]["freshnessLeaseEnvelopeSha256"] =
                Value::String(digest(&freshness));
            recompute_normalized_digests(&mut proof);
            let proof_bytes = canonical(&proof);
            object["attempt1DeathEnvelopeSha256"] = Value::String(digest(&death));
            object["attempt1DeathProofBytesBase64"] = Value::String(b64(&proof_bytes));
            object["attempt1DeathProofSha256"] = Value::String(digest(&proof_bytes));
            object["freshnessLeaseEnvelopeSha256"] = Value::String(digest(&freshness));
        }
        Some("AimockDeathProof") => {
            object.insert(
                "proofDigest".to_owned(),
                Value::String(generated_domain_digest(
                    "deathProof",
                    &object["proofPayload"],
                )),
            );
        }
        Some("ProviderRequestIdentity") => {
            let subset = json!({"method":object["method"],"rawTarget":object["rawTarget"],"normalizedHeaders":object["normalizedHeaders"],"bodyIdentity":object["bodyIdentity"]});
            object.insert(
                "providerRequestIdentitySha256".to_owned(),
                Value::String(generated_domain_digest("providerRequest", &subset)),
            );
        }
        Some("HandlerClosureProof") => {
            let mut copy = object.clone();
            copy.remove("proofSha256");
            object.insert(
                "proofSha256".to_owned(),
                Value::String(generated_domain_digest(
                    "handlerClosureProof",
                    &Value::Object(copy),
                )),
            );
        }
        Some("QuiescenceEvidence") => {
            let mut copy = object.clone();
            copy.remove("quiescenceEvidenceSha256");
            object.insert(
                "quiescenceEvidenceSha256".to_owned(),
                Value::String(generated_domain_digest(
                    "quiescenceEvidence",
                    &Value::Object(copy),
                )),
            );
        }
        Some("DeliveryRequest") => {
            let mut copy = object.clone();
            copy.remove("deliveryRequestSha256");
            object.insert(
                "deliveryRequestSha256".to_owned(),
                Value::String(generated_domain_digest(
                    "deliveryRequest",
                    &Value::Object(copy),
                )),
            );
        }
        Some("FilesystemMutationEffectAbsenceEvidence") => {
            let observed = object["observedTargetIdentityBytes"]["sha256"].clone();
            object.insert("observedTargetIdentitySha256".to_owned(), observed);
        }
        Some("RequiredFsyncReceiptVector") => {
            object.insert(
                "vectorSha256".to_owned(),
                Value::String(generated_domain_digest(
                    "requiredFsyncVector",
                    &object["items"],
                )),
            );
        }
        Some(
            "PreRecoveryImmutableBundlesInventoryRootPreimage"
            | "PreRecoveryIngressBodiesInventoryRootPreimage"
            | "PreRecoveryHandlerClosuresInventoryRootPreimage"
            | "PreRecoveryEpisodeBoundariesInventoryRootPreimage",
        ) => {
            object.insert(
                "itemCount".to_owned(),
                Value::String(object["items"].as_array().unwrap().len().to_string()),
            );
            object.insert(
                "vectorDigest".to_owned(),
                Value::String(generated_domain_digest(
                    "preRecoveryInventoryVector",
                    &object["items"],
                )),
            );
        }
        _ => {}
    }
    if object.get("schemaVersion").and_then(Value::as_str) == Some(V3Schema::RecoveryPlan.version())
    {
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
            object.insert(
                root.to_owned(),
                Value::String(generated_domain_digest(
                    "preRecoveryInventoryRoot",
                    &object[preimage],
                )),
            );
        }
    }
    refresh_transaction_encoded_joins(object);
    refresh_encoded_joins(object);
}
fn real_artifact_path(
    root: &Path,
    key: &str,
    directory: bool,
    cache: &mut BTreeMap<String, (PathBuf, bool)>,
) -> PathBuf {
    if let Some((path, existing_directory)) = cache.get(key) {
        assert_eq!(
            *existing_directory, directory,
            "semantic filesystem role type drift"
        );
        return path.clone();
    }
    let base = root.join("corpus-filesystem");
    std::fs::create_dir_all(&base).unwrap();
    let path = base.join(digest(key.as_bytes()));
    if directory {
        std::fs::create_dir(&path).unwrap();
        // Same reason as TempRoot::new: the recorded mode must not depend on the umask.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    } else {
        std::fs::write(&path, format!("cortexkit fixture {key}")).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    }
    cache.insert(key.to_owned(), (path.clone(), directory));
    path
}
fn materialize_filesystem_identities(
    value: &mut Value,
    root: &Path,
    cache: &mut BTreeMap<String, (PathBuf, bool)>,
) {
    if let Some(items) = value.as_array_mut() {
        for item in items {
            materialize_filesystem_identities(item, root, cache);
        }
        return;
    }
    let Some(object) = value.as_object_mut() else {
        return;
    };
    match object.get("tag").and_then(Value::as_str) {
        Some("ObservedDirectoryIdentity") => {
            let key = format!("directory:{}", object["directoryRole"].as_str().unwrap());
            let path = real_artifact_path(root, &key, true, cache);
            let observed = metadata(&std::fs::metadata(path).unwrap());
            for field in [
                "device",
                "inode",
                "size",
                "mtimeNs",
                "ctimeNs",
                "nlink",
                "blocks",
                "mode",
                "allocationUnit",
            ] {
                object.insert(field.to_owned(), observed[field].clone());
            }
            return;
        }
        Some("ObservedFileIdentity") => {
            let key = format!(
                "content:{}:{}",
                object["fileRole"].as_str().unwrap(),
                object["contentIdentity"]["contentSha256"].as_str().unwrap()
            );
            let path = real_artifact_path(root, &key, false, cache);
            let bytes = std::fs::read(&path).unwrap();
            object["metadata"] = metadata(&std::fs::metadata(&path).unwrap());
            object["contentIdentity"]["contentSha256"] = Value::String(digest(&bytes));
            object["contentIdentity"]["byteLength"] = Value::String(bytes.len().to_string());
            return;
        }
        Some("FileFsyncReceipt") => {
            let key = format!(
                "content:{}:{}",
                object["fileRole"].as_str().unwrap(),
                object["entryName"].as_str().unwrap()
            );
            let path = real_artifact_path(root, &key, false, cache);
            let bytes = std::fs::read(&path).unwrap();
            let observed = metadata(&std::fs::metadata(&path).unwrap());
            object["preMetadata"] = observed.clone();
            object["postMetadata"] = observed;
            object["contentIdentity"]["contentSha256"] = Value::String(digest(&bytes));
            object["contentIdentity"]["byteLength"] = Value::String(bytes.len().to_string());
            object["sameDescriptorRereadSha256"] = Value::String(digest(&bytes));
            return;
        }
        Some("FileMetadata") => {
            let key = format!(
                "content:QuarantineArtifact:{}",
                digest(&canonical(&Value::Object(object.clone())))
            );
            let path = real_artifact_path(root, &key, false, cache);
            *value = metadata(&std::fs::metadata(path).unwrap());
            return;
        }
        _ => {}
    }
    for child in object.values_mut() {
        materialize_filesystem_identities(child, root, cache);
    }
    let fields = object
        .keys()
        .filter(|field| field.ends_with("Base64"))
        .cloned()
        .collect::<Vec<_>>();
    for field in fields {
        if let Ok(Some(_)) = classified_encoded_inner_schema_for_offline_parity(object, &field) {
            let Some(encoded) = object[&field].as_str() else {
                continue;
            };
            let decoded = BASE64.decode(encoded).unwrap();
            if let Ok(mut inner) = serde_json::from_slice::<Value>(&decoded) {
                materialize_filesystem_identities(&mut inner, root, cache);
                fix_semantics(&mut inner);
                object.insert(field, Value::String(b64(&canonical(&inner))));
            }
        }
    }
    refresh_encoded_joins(object);
}
fn replace_unbacked_receipts(
    value: &mut Value,
    identities: &BTreeMap<String, (String, String)>,
    replacement: Option<&Value>,
) {
    if value.as_object().is_some_and(is_receipt) {
        let object = value.as_object().unwrap();
        let journal = object["journalId"].as_str().unwrap();
        let identity = &object["fileIdentity"];
        let backed = identities.get(journal).is_some_and(|(device, inode)| {
            identity["device"] == *device && identity["inode"] == *inode
        });
        if !backed {
            *value = replacement
                .cloned()
                .expect("unbacked receipt lacks a real predecessor");
        }
        return;
    }
    if let Some(items) = value.as_array_mut() {
        for item in items {
            replace_unbacked_receipts(item, identities, replacement);
        }
        return;
    }
    let Some(object) = value.as_object_mut() else {
        return;
    };
    for child in object.values_mut() {
        replace_unbacked_receipts(child, identities, replacement);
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
            let decoded = BASE64.decode(encoded).unwrap();
            if let Ok(mut inner) = serde_json::from_slice::<Value>(&decoded) {
                replace_unbacked_receipts(&mut inner, identities, replacement);
                fix_semantics(&mut inner);
                object.insert(field, Value::String(b64(&canonical(&inner))));
            }
        }
    }
    refresh_encoded_joins(object);
}
fn bind_transaction_common_fields(value: &mut Value, common: &Map<String, Value>) {
    if let Some(items) = value.as_array_mut() {
        for item in items {
            bind_transaction_common_fields(item, common);
        }
        return;
    }
    let Some(object) = value.as_object_mut() else {
        return;
    };
    for field in [
        "commandBundleSha256",
        "armCommandBundleSha256",
        "responseScriptSha256",
        "responseScriptByteLength",
        "responseStatus",
        "responseContentType",
        "receiverEnrollmentDigest",
        "processActivationDigest",
        "signingFreshnessLeaseDigest",
        "signingAdmissionHeadDigest",
        "preparationId",
        "nonce",
        "episode",
        "operation",
        "resultSha256",
        "resultStatus",
    ] {
        if object.contains_key(field) && common.contains_key(field) {
            object.insert(field.to_owned(), common[field].clone());
        }
    }
    for child in object.values_mut() {
        bind_transaction_common_fields(child, common);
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
                bind_transaction_common_fields(&mut inner, common);
                recompute_normalized_digests(&mut inner);
                object.insert(field, Value::String(b64(&canonical(&inner))));
            }
        }
    }
    refresh_transaction_encoded_joins(object);
    refresh_encoded_joins(object);
}
fn bind_real_command_bundle_controls(bundle: &mut Value) {
    let object = bundle.as_object_mut().unwrap();
    let control_raw = BASE64
        .decode(object["controlRequestBase64"].as_str().unwrap())
        .unwrap();
    let mut control_value: Value = serde_json::from_slice(&control_raw).unwrap();
    let mut control = canonical(&control_value);
    for _ in 0..8 {
        recompute_normalized_digests(&mut control_value);
        let next = canonical(&control_value);
        if next == control {
            break;
        }
        control = next;
    }
    object["controlRequestBase64"] = Value::String(b64(&control));
    object["controlRequestSha256"] = Value::String(digest(&control));
    let decode_envelope = |field: &str| -> Value {
        serde_json::from_slice(&BASE64.decode(object[field].as_str().unwrap()).unwrap()).unwrap()
    };
    let mut action_envelope = decode_envelope("actionEnvelopeBase64");
    let mut witness_envelope = decode_envelope("witnessEnvelopeBase64");
    let mut freshness_envelope = decode_envelope("freshnessLeaseEnvelopeBase64");
    let decode_payload = |envelope: &Value| -> Value {
        serde_json::from_slice(
            &BASE64
                .decode(envelope["payloadBase64"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap()
    };
    let mut action = decode_payload(&action_envelope);
    let mut witness = decode_payload(&witness_envelope);
    let mut freshness = decode_payload(&freshness_envelope);
    for field in ["nonce", "operation", "episode"] {
        action[field] = object[field].clone();
    }
    action["controlRequestSha256"] = object["controlRequestSha256"].clone();
    for field in [
        "campaignId",
        "scenarioId",
        "universe",
        "receiverEnrollmentDigest",
        "processActivationDigest",
        "pvcUid",
        "volumeHandle",
        "volumeGeneration",
        "volumeEnrollmentHeadDigest",
        "signingAdmissionHeadDigest",
        "witnessValidityEpoch",
        "rootGeneration",
        "storageGeneration",
    ] {
        if freshness.get(field).is_some() && action.get(field).is_some() {
            freshness[field] = action[field].clone();
        }
    }
    let freshness_payload = canonical(&freshness);
    freshness_envelope["payloadBase64"] = Value::String(b64(&freshness_payload));
    freshness_envelope["payloadSha256"] = Value::String(digest(&freshness_payload));
    recompute_normalized_digests(&mut freshness_envelope);
    let freshness_bytes = canonical(&freshness_envelope);
    action["signingFreshnessLeaseDigest"] = Value::String(digest(&freshness_bytes));
    for field in [
        "campaignId",
        "scenarioId",
        "universe",
        "phaseAdmissionSha256",
        "receiverEnrollmentDigest",
        "processActivationDigest",
        "signingFreshnessLeaseDigest",
        "signingAdmissionHeadDigest",
        "pvcUid",
        "volumeHandle",
        "volumeGeneration",
        "volumeEnrollmentHeadDigest",
        "actionId",
        "episode",
        "operation",
        "nonce",
        "prospectiveAcceptedOrdinal",
        "providerRequestIdentitySha256",
        "controlRequestSha256",
        "witnessValidityEpoch",
    ] {
        if witness.get(field).is_some() && action.get(field).is_some() {
            witness[field] = action[field].clone();
        }
    }
    if witness["operation"] != "ArmLatch" {
        witness["boundClient"] = Value::Null;
    }
    let witness_payload = canonical(&witness);
    witness_envelope["payloadBase64"] = Value::String(b64(&witness_payload));
    witness_envelope["payloadSha256"] = Value::String(digest(&witness_payload));
    recompute_normalized_digests(&mut witness_envelope);
    let witness_bytes = canonical(&witness_envelope);
    let action_payload = canonical(&action);
    action_envelope["payloadBase64"] = Value::String(b64(&action_payload));
    action_envelope["payloadSha256"] = Value::String(digest(&action_payload));
    recompute_normalized_digests(&mut action_envelope);
    let action_envelope_bytes = canonical(&action_envelope);
    for (field, bytes) in [
        ("actionIdentityBase64", action_payload.as_slice()),
        ("actionEnvelopeBase64", action_envelope_bytes.as_slice()),
        ("witnessEnvelopeBase64", witness_bytes.as_slice()),
        ("freshnessLeaseEnvelopeBase64", freshness_bytes.as_slice()),
    ] {
        object[field] = Value::String(b64(bytes));
        let base = field.strip_suffix("Base64").unwrap();
        object[&format!("{base}Sha256")] = Value::String(digest(bytes));
    }
    refresh_encoded_joins(object);
}
fn bind_command_bundle_identity(value: &mut Value, bundle: &[u8], bundle_value: &Value) {
    if let Some(items) = value.as_array_mut() {
        for item in items {
            bind_command_bundle_identity(item, bundle, bundle_value);
        }
        return;
    }
    let Some(object) = value.as_object_mut() else {
        return;
    };
    let bundle_sha = digest(bundle);
    let action_envelope: Value = serde_json::from_slice(
        &BASE64
            .decode(bundle_value["actionEnvelopeBase64"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    let action: Value = serde_json::from_slice(
        &BASE64
            .decode(action_envelope["payloadBase64"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    for field in [
        "campaignId",
        "scenarioId",
        "universe",
        "phaseAdmissionSha256",
        "receiverEnrollmentDigest",
        "processActivationDigest",
        "signingFreshnessLeaseDigest",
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
        "providerRequestIdentitySha256",
    ] {
        if object.contains_key(field) && action.get(field).is_some() {
            object[field] = action[field].clone();
        }
    }
    for field in [
        "actionIdentityBase64",
        "actionEnvelopeBase64",
        "controlRequestBase64",
        "witnessEnvelopeBase64",
        "freshnessLeaseEnvelopeBase64",
    ] {
        if object.contains_key(field) {
            object[field] = bundle_value[field].clone();
        }
    }
    for field in [
        "actionIdentitySha256",
        "actionEnvelopeSha256",
        "controlRequestSha256",
        "witnessEnvelopeSha256",
        "freshnessLeaseEnvelopeSha256",
    ] {
        if object.contains_key(field) {
            object[field] = bundle_value[field].clone();
        }
    }
    for field in ["commandBundleSha256", "armCommandBundleSha256"] {
        if object.contains_key(field) {
            object.insert(field.to_owned(), Value::String(bundle_sha.clone()));
        }
    }
    for field in [
        "responseScriptSha256",
        "responseScriptByteLength",
        "responseStatus",
        "responseContentType",
    ] {
        if object.contains_key(field) {
            object.insert(field.to_owned(), bundle_value[field].clone());
        }
    }
    if object.get("tag").and_then(Value::as_str) == Some("ArmT0PublicationReceipt") {
        object["bundleBytes"]["bytesBase64"] = Value::String(b64(bundle));
        object["bundleBytes"]["byteLength"] = Value::String(bundle.len().to_string());
        object["bundleBytes"]["sha256"] = Value::String(bundle_sha.clone());
        object["commandBundleSha256"] = Value::String(bundle_sha.clone());
    }
    for child in object.values_mut() {
        bind_command_bundle_identity(child, bundle, bundle_value);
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
                bind_command_bundle_identity(&mut inner, bundle, bundle_value);
                recompute_normalized_digests(&mut inner);
                object.insert(field, Value::String(b64(&canonical(&inner))));
            }
        }
    }
    refresh_encoded_joins(object);
    for field in [
        "actionIdentityBase64",
        "actionEnvelopeBase64",
        "controlRequestBase64",
        "witnessEnvelopeBase64",
        "freshnessLeaseEnvelopeBase64",
        "actionIdentitySha256",
        "actionEnvelopeSha256",
        "controlRequestSha256",
        "witnessEnvelopeSha256",
        "freshnessLeaseEnvelopeSha256",
    ] {
        if object.contains_key(field) {
            object[field] = bundle_value[field].clone();
        }
    }
}
fn bind_transaction_receipt_roles(
    value: &mut Value,
    schema: V3Schema,
    priors: &BTreeMap<&'static str, Value>,
) {
    fn prior_episode(value: &mut Value, receipt: Option<&Value>) {
        if let Some(items) = value.as_array_mut() {
            for item in items {
                prior_episode(item, receipt);
            }
            return;
        }
        let Some(object) = value.as_object_mut() else {
            return;
        };
        if object.get("tag").and_then(Value::as_str) == Some("PriorEpisodeCut") {
            object.insert(
                "storeAppendReceipt".to_owned(),
                receipt.cloned().unwrap_or(Value::Null),
            );
        }
        for child in object.values_mut() {
            prior_episode(child, receipt);
        }
        let fields = object
            .keys()
            .filter(|field| {
                matches!(
                    field.as_str(),
                    "plannedT1PayloadBytesBase64"
                        | "commandRecordBase64"
                        | "commandRecordBytesBase64"
                        | "receiverAttestationBase64"
                        | "receiverAttestationBytesBase64"
                )
            })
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
                if let Ok(mut inner) =
                    serde_json::from_slice::<Value>(&BASE64.decode(encoded).unwrap())
                {
                    prior_episode(&mut inner, receipt);
                    object.insert(field, Value::String(b64(&canonical(&inner))));
                }
            }
        }
        refresh_encoded_joins(object);
    }
    if schema == V3Schema::CommandPrepared {
        prior_episode(value, priors.get(EPISODE_JOURNAL_ID));
    }
    if schema == V3Schema::CommandCommitted {
        if let Some(receipt) = priors.get(COMMAND_JOURNAL_ID) {
            value["preparationReceipt"] = receipt.clone();
        }
        if let Some(receipt) = priors.get(EPISODE_JOURNAL_ID) {
            value["committedT1Receipt"] = receipt.clone();
        }
    }
    if schema == V3Schema::AttestationStored
        && let Some(receipt) = priors.get(COMMAND_JOURNAL_ID)
    {
        value["commandCommittedT2Receipt"] = receipt.clone();
    }
}
fn assign_named_head_journals(value: &mut Value) {
    if let Some(items) = value.as_array_mut() {
        for item in items {
            assign_named_head_journals(item);
        }
        return;
    }
    let Some(object) = value.as_object_mut() else {
        return;
    };
    for (field, journal) in [
        ("preRecoveryAuthorityHead", AUTHORITY_JOURNAL_ID),
        ("authorityHead", AUTHORITY_JOURNAL_ID),
        ("finalOldAuthorityHead", AUTHORITY_JOURNAL_ID),
        ("preRecoveryEpisodesHead", EPISODE_JOURNAL_ID),
        ("finalEpisodesHead", EPISODE_JOURNAL_ID),
        ("episodesHead", EPISODE_JOURNAL_ID),
        ("preRecoveryCommandsHead", COMMAND_JOURNAL_ID),
        ("finalCommandsHead", COMMAND_JOURNAL_ID),
        ("commandsHead", COMMAND_JOURNAL_ID),
        ("preRecoveryAuditHead", AUDIT_JOURNAL_ID),
        ("auditHead", AUDIT_JOURNAL_ID),
    ] {
        if let Some(head) = object.get_mut(field).and_then(Value::as_object_mut) {
            head["journalId"] = Value::String(journal.to_owned());
        }
    }
    for child in object.values_mut() {
        assign_named_head_journals(child);
    }
}
fn bind_named_store_receipts(value: &mut Value, priors: &BTreeMap<&'static str, Value>) {
    if let Some(items) = value.as_array_mut() {
        for item in items {
            bind_named_store_receipts(item, priors);
        }
        return;
    }
    let Some(object) = value.as_object_mut() else {
        return;
    };
    for (field, journal) in [
        ("authorityReceipt", AUTHORITY_JOURNAL_ID),
        ("episodesReceipt", EPISODE_JOURNAL_ID),
        ("commandsReceipt", COMMAND_JOURNAL_ID),
        ("auditReceipt", AUDIT_JOURNAL_ID),
    ] {
        if object.contains_key(field) {
            object[field] = priors.get(journal).cloned().unwrap_or(Value::Null);
        }
    }
    for child in object.values_mut() {
        bind_named_store_receipts(child, priors);
    }
}
fn bind_journal_heads_to_receipts(value: &mut Value, priors: &BTreeMap<&'static str, Value>) {
    assign_named_head_journals(value);
    if let Some(items) = value.as_array_mut() {
        for item in items {
            bind_journal_heads_to_receipts(item, priors);
        }
        return;
    }
    let Some(object) = value.as_object_mut() else {
        return;
    };
    if object.get("tag").and_then(Value::as_str) == Some("JournalHeadBinding") {
        let journal = object["journalId"].as_str().unwrap();
        if let Some(receipt) = priors.get(journal) {
            for field in [
                "journalId",
                "fileIdentity",
                "sequence",
                "endOffset",
                "headDigest",
            ] {
                object[field] = receipt[field].clone();
            }
        } else {
            object["sequence"] = Value::String("0".to_owned());
            object["endOffset"] = Value::String("0".to_owned());
            object["headDigest"] = Value::String(ZERO_SHA256.to_owned());
        }
        return;
    }
    for child in object.values_mut() {
        bind_journal_heads_to_receipts(child, priors);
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
                bind_journal_heads_to_receipts(&mut inner, priors);
                object.insert(field, Value::String(b64(&canonical(&inner))));
            }
        }
    }
    refresh_encoded_joins(object);
}
fn bind_real_journal_heads(value: &mut Value, identities: &BTreeMap<String, (String, String)>) {
    if let Some(items) = value.as_array_mut() {
        for item in items {
            bind_real_journal_heads(item, identities);
        }
        return;
    }
    let Some(object) = value.as_object_mut() else {
        return;
    };
    for child in object.values_mut() {
        bind_real_journal_heads(child, identities);
    }
    if object.get("tag").and_then(Value::as_str) == Some("JournalHeadBinding") {
        let journal = object["journalId"].as_str().unwrap();
        if let Some((device, inode)) = identities.get(journal) {
            object["fileIdentity"] = json!({"device":device,"inode":inode});
            if object["sequence"] == "0" || object["headDigest"] == ZERO_SHA256 {
                object["sequence"] = Value::String("0".to_owned());
                object["endOffset"] = Value::String("0".to_owned());
                object["headDigest"] = Value::String(ZERO_SHA256.to_owned());
            }
        }
    }
    let fields = object
        .keys()
        .filter(|field| field.ends_with("Base64"))
        .cloned()
        .collect::<Vec<_>>();
    for field in fields {
        let classified = matches!(
            classified_encoded_inner_schema_for_offline_parity(object, &field),
            Ok(Some(_))
        );
        if classified {
            let Some(encoded) = object[&field].as_str() else {
                continue;
            };
            let decoded = BASE64.decode(encoded).unwrap();
            if let Ok(mut inner) = serde_json::from_slice::<Value>(&decoded) {
                bind_real_journal_heads(&mut inner, identities);
                fix_semantics(&mut inner);
                object.insert(field, Value::String(b64(&canonical(&inner))));
            }
        }
    }
    refresh_encoded_joins(object);
}
fn copy_matching_fields(source: &Value, target: &mut Value) {
    let (source, target) = (source.as_object().unwrap(), target.as_object_mut().unwrap());
    for (key, value) in source {
        if target.contains_key(key) && key != "schemaVersion" && key != "tag" {
            target.insert(key.clone(), value.clone());
        }
    }
}
fn collect_schema_branch_definitions(
    value: &Value,
    path: &str,
    out: &mut Vec<(String, String, bool)>,
) {
    if let Some(object) = value.as_object() {
        if let Some(values) = object.get("enum").and_then(Value::as_array) {
            for value in values {
                let literal = value.as_str().map(str::to_owned).unwrap_or_else(|| {
                    canonical(value)
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect()
                });
                let pointer = format!("{path}/enum/{literal}");
                out.push((
                    format!("branch-{}", digest(pointer.as_bytes())),
                    pointer,
                    false,
                ));
            }
        }
        for keyword in ["oneOf", "anyOf"] {
            if let Some(arms) = object.get(keyword).and_then(Value::as_array) {
                for (index, arm) in arms.iter().enumerate() {
                    let pointer = format!("{path}/{keyword}/{index}");
                    out.push((
                        format!("branch-{}", digest(pointer.as_bytes())),
                        pointer.clone(),
                        arm.get("type").and_then(Value::as_str) == Some("null"),
                    ));
                    collect_schema_branch_definitions(arm, &pointer, out);
                }
            }
        }
        for (key, child) in object {
            if key != "oneOf" && key != "anyOf" {
                collect_schema_branch_definitions(child, &format!("{path}/{key}"), out);
            }
        }
    } else if let Some(items) = value.as_array() {
        for (index, item) in items.iter().enumerate() {
            collect_schema_branch_definitions(item, &format!("{path}/{index}"), out);
        }
    }
}
fn fixed_coverage_identity(value: &Value, fallback: &str) -> (String, String) {
    let object = value.as_object().unwrap();
    let schema = object
        .get("targetSchemaVersion")
        .or_else(|| object.get("schemaVersion"))
        .and_then(Value::as_str)
        .unwrap_or("chaos.test-only.aimock-fixed-corpus-input/v1")
        .to_owned();
    let arm = object
        .get("armIdentifier")
        .or_else(|| object.get("tag"))
        .or_else(|| object.get("kind"))
        .or_else(|| object.get("cause"))
        .or_else(|| object.get("operation"))
        .or_else(|| object.get("recordKind"))
        .or_else(|| object.get("eventKind"))
        .or_else(|| object.get("messageKind"))
        .and_then(Value::as_str)
        .unwrap_or(fallback)
        .replace(
            |character: char| {
                !character.is_ascii_alphanumeric() && !matches!(character, '.' | '_' | ':' | '-')
            },
            "-",
        );
    (schema, arm)
}
fn prepare_fixed_schema_sample(schema: V3Schema, value: &mut Value) {
    if schema == V3Schema::SingleSignerEnvelope {
        value["innerPayloadSchemaVersion"] =
            Value::String("chaos.aimock-receiver-enrollment/v1".to_owned());
        value["innerPayloadTag"] = Value::String("ReceiverEnrollment".to_owned());
        value["signerRole"] = Value::String("host-witness".to_owned());
    } else if schema == V3Schema::HistoricalRecoveryReconciled {
        let root = &catalog()["schemas"][schema.version()]["schema"];
        value["replayEvidence"] = sample(
            &root["$defs"]["PlanOnlyReplayAbsenceEvidence"],
            root,
            None,
            "historical-plan-only-replay",
        );
    } else if schema == V3Schema::DualSignerEnvelope {
        value["innerPayloadSchemaVersion"] =
            Value::String("chaos.aimock-no-prior-enrollment/v1".to_owned());
        value["innerPayloadTag"] = Value::String("NoPriorEnrollment".to_owned());
        value["runnerSignerRole"] = Value::String("runner".to_owned());
        value["hostWitnessSignerRole"] = Value::String("host-witness".to_owned());
    }
}
fn build_explicit_persisted_payload(
    schema: V3Schema,
    variant: &str,
    root: &Value,
    prior: Option<&Value>,
) -> Value {
    match schema {
        V3Schema::CommandRejected
        | V3Schema::CommandPreparationAbandoned
        | V3Schema::CommandPrepared
        | V3Schema::CommandCommitted
        | V3Schema::AttestationStored
        | V3Schema::Matched
        | V3Schema::HandlerEntered
        | V3Schema::Held
        | V3Schema::HandlerClosed
        | V3Schema::Abandoned
        | V3Schema::EpisodeBoundary
        | V3Schema::IngressAuditReference
        | V3Schema::IngressEpisodeReference
        | V3Schema::RecoveryPlan
        | V3Schema::RepairIntent
        | V3Schema::RepairCompletion
        | V3Schema::RecoveryInventory => {}
        _ => panic!(
            "schema has no explicit persisted payload builder: {}",
            schema.version()
        ),
    }
    let mut value = build_required_fields(root, root, prior, variant);
    fn bind_variant(value: &mut Value, variant: &str) {
        if let Some(items) = value.as_array_mut() {
            for item in items {
                bind_variant(item, variant);
            }
            return;
        }
        let Some(object) = value.as_object_mut() else {
            return;
        };
        if variant.starts_with("audit-rejection")
            || variant.starts_with("audit-preparation-abandoned")
            || variant.starts_with("transaction-")
        {
            if object.contains_key("nonce") {
                object["nonce"] = Value::String(digest(variant.as_bytes()));
            }
            if object.contains_key("actionId") {
                object["actionId"] = Value::String(format!("{variant}-action"));
            }
            if object.contains_key("commandId") {
                object["commandId"] = Value::String(format!("{variant}-command"));
            }
        }
        if variant.starts_with("episode-1-") {
            if object.contains_key("episode") {
                object["episode"] = json!(1);
            }
            if object.contains_key("actionId") {
                object["actionId"] = Value::String("explicit-episode-1-action".to_owned());
            }
        }
        for child in object.values_mut() {
            bind_variant(child, variant);
        }
    }
    bind_variant(&mut value, variant);
    value
}
fn bind_named_receipt(value: &mut Value, field: &str, receipt: &Value) {
    if let Some(items) = value.as_array_mut() {
        for item in items {
            bind_named_receipt(item, field, receipt);
        }
        return;
    }
    let Some(object) = value.as_object_mut() else {
        return;
    };
    if object.contains_key(field) {
        object[field] = receipt.clone();
    }
    for child in object.values_mut() {
        bind_named_receipt(child, field, receipt);
    }
}
fn bind_authority_evidence(
    value: &mut Value,
    receipts: &BTreeMap<&'static str, Value>,
    digests: &BTreeMap<&'static str, String>,
    payloads: &BTreeMap<&'static str, Vec<u8>>,
) {
    if let Some(items) = value.as_array_mut() {
        for item in items {
            bind_authority_evidence(item, receipts, digests, payloads);
        }
        return;
    }
    let Some(object) = value.as_object_mut() else {
        return;
    };
    for (field, kind) in [
        ("receiverEnrollmentReceipt", "ReceiverEnrollment"),
        ("processActivationReceipt", "ProcessActivation"),
        ("currentFreshnessHeadReceipt", "FreshnessHead"),
        ("recoverySealReceipt", "SafePrefixRecoveryCompleted"),
        ("revocationReceipt", "Revocation"),
        ("oldReceiverEnrollmentReceipt", "ReceiverEnrollment"),
        ("oldProcessActivationReceipt", "ProcessActivation"),
        ("oldRevocationReceipt", "Revocation"),
    ] {
        if object.contains_key(field)
            && let Some(receipt) = receipts.get(kind)
        {
            object[field] = receipt.clone();
        }
    }
    for (field, kind) in [
        ("receiverEnrollmentDigest", "ReceiverEnrollment"),
        ("newReceiverEnrollmentDigest", "ReceiverEnrollment"),
        ("processActivationDigest", "ProcessActivation"),
        ("newProcessActivationDigest", "ProcessActivation"),
        ("currentFreshnessHeadDigest", "FreshnessHead"),
        (
            "volumeEnrollmentHeadDigest",
            "VolumeEnrollmentHeadAcknowledged",
        ),
        ("revocationDigest", "Revocation"),
        ("oldReceiverEnrollmentDigest", "ReceiverEnrollment"),
        ("oldProcessActivationDigest", "ProcessActivation"),
        ("oldRevocationDigest", "Revocation"),
    ] {
        if object.contains_key(field)
            && let Some(digest) = digests.get(kind)
        {
            object[field] = Value::String(digest.clone());
        }
    }
    if object.contains_key("oldRevocationEnvelopeBytes")
        && let Some(bytes) = payloads.get("Revocation")
    {
        object["oldRevocationEnvelopeBytes"] =
            bytes_value(bytes, "chaos.aimock-recovery-nested/v1", "CanonicalBytes");
    }
    for child in object.values_mut() {
        bind_authority_evidence(child, receipts, digests, payloads);
    }
}
#[derive(Default)]
struct AuthorityEvidence {
    receipts: BTreeMap<&'static str, Value>,
    digests: BTreeMap<&'static str, String>,
    payloads: BTreeMap<&'static str, Vec<u8>>,
}
#[derive(Default)]
struct RecoveryEvidence {
    plan_receipt: Option<Value>,
    completion_receipts: Vec<Value>,
    inventory_receipts: BTreeMap<String, Value>,
}
struct AuthorityRecordBuildInputs<'a> {
    priors: &'a BTreeMap<&'static str, Value>,
    catalog: &'a Value,
    journal_identities: &'a BTreeMap<String, (String, String)>,
    root: &'a Path,
    authority: &'a AuthorityEvidence,
    recovery: &'a RecoveryEvidence,
}
fn build_freshness_lease_delivery() -> Value {
    let root = &catalog()["schemas"][V3Schema::FreshnessLeaseDelivery.version()]["schema"];
    let mut delivery = build_required_fields(root, root, None, "freshness-lease-delivery");
    fix_semantics(&mut delivery);
    let mut envelope: Value = serde_json::from_slice(
        &BASE64
            .decode(
                delivery["freshnessLeaseEnvelopeBytesBase64"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap(),
    )
    .unwrap();
    recompute_normalized_digests(&mut envelope);
    let envelope_bytes = canonical(&envelope);
    verify_signed_control_envelope_v3_against_supplied_keys(
        &envelope_bytes,
        V3Schema::AimockFreshnessLease,
        &deterministic_supplied_keys(),
    )
    .expect("deterministic admission-signer lease signature");
    delivery["freshnessLeaseEnvelopeBytesBase64"] = Value::String(b64(&envelope_bytes));
    delivery["freshnessLeaseEnvelopeSha256"] = Value::String(digest(&envelope_bytes));
    delivery
}
fn build_explicit_authority_record(
    spec: AuthorityRecordSpec,
    filesystem_identities: &mut BTreeMap<String, (PathBuf, bool)>,
    inputs: &AuthorityRecordBuildInputs<'_>,
) -> Value {
    let priors = inputs.priors;
    let catalog = inputs.catalog;
    let journal_identities = inputs.journal_identities;
    let root = inputs.root;
    let authority_receipts = &inputs.authority.receipts;
    let authority_digests = &inputs.authority.digests;
    let authority_payloads = &inputs.authority.payloads;
    let recovery_plan_receipt = inputs.recovery.plan_receipt.as_ref();
    let repair_completion_receipts = &inputs.recovery.completion_receipts;
    let inventory_receipts = &inputs.recovery.inventory_receipts;
    let prior = priors.get(AUTHORITY_JOURNAL_ID);
    let inner_root = &catalog["schemas"][spec.inner_schema.version()]["schema"];
    let mut inner = if spec.inner_schema == V3Schema::FreshnessLeaseDelivery {
        build_freshness_lease_delivery()
    } else {
        build_required_fields(inner_root, inner_root, prior, spec.inner_schema.version())
    };
    fix_semantics(&mut inner);
    replace_unbacked_receipts(&mut inner, journal_identities, prior);
    materialize_filesystem_identities(&mut inner, root, filesystem_identities);
    bind_named_store_receipts(&mut inner, priors);
    bind_journal_heads_to_receipts(&mut inner, priors);
    bind_real_journal_heads(&mut inner, journal_identities);
    bind_authority_evidence(
        &mut inner,
        authority_receipts,
        authority_digests,
        authority_payloads,
    );
    if spec.record_kind == "SafePrefixRecoveryCompleted" {
        let plan = recovery_plan_receipt.expect("recovery plan receipt precedes seal");
        inner["recoveryPlanReceipt"] = plan.clone();
        inner["finalAuditReceipt"] = priors
            .get(AUDIT_JOURNAL_ID)
            .expect("audit inventory head precedes seal")
            .clone();
        for (field, category) in [
            ("immutableBundlesInventoryReceipt", "ImmutableBundles"),
            ("ingressBodiesInventoryReceipt", "IngressBodies"),
            ("handlerClosuresInventoryReceipt", "HandlerClosures"),
            ("episodeBoundariesInventoryReceipt", "EpisodeBoundaries"),
        ] {
            inner[field] = inventory_receipts
                .get(category)
                .unwrap_or_else(|| panic!("{category} inventory precedes seal"))
                .clone();
        }
        inner["orderedRepairCompletionCount"] =
            Value::String(repair_completion_receipts.len().to_string());
        inner["orderedRepairCompletionVectorDigest"] = Value::String(digest(&canonical(
            &Value::Array(repair_completion_receipts.to_vec()),
        )));
    }
    recompute_normalized_digests(&mut inner);
    let inner_bytes = canonical(&inner);
    parse_v3_artifact_for_parity(&inner_bytes, spec.inner_schema)
        .unwrap_or_else(|error| panic!("{} explicit lifecycle payload: {error}", spec.record_kind));
    let supplied = deterministic_supplied_keys();
    let encoded = match spec.encoding {
        "CanonicalPayload" => inner_bytes,
        "SingleSignerEnvelope" => {
            let envelope_root =
                &catalog["schemas"][V3Schema::SingleSignerEnvelope.version()]["schema"];
            let mut envelope =
                build_required_fields(envelope_root, envelope_root, prior, spec.record_kind);
            envelope["innerPayloadSchemaVersion"] =
                Value::String(spec.inner_schema.version().to_owned());
            envelope["innerPayloadTag"] = Value::String(spec.inner_tag.to_owned());
            envelope["signerRole"] = Value::String(spec.signer_role.unwrap().to_owned());
            envelope["payloadBase64"] = Value::String(b64(&inner_bytes));
            envelope["payloadSha256"] = Value::String(digest(&inner_bytes));
            recompute_normalized_digests(&mut envelope);
            let bytes = canonical(&envelope);
            let (role, domain) = single_signer_domain(spec.inner_schema.version());
            verify_single_signer_envelope_against_supplied_keys(
                &bytes,
                spec.inner_schema,
                spec.inner_tag,
                role,
                domain,
                &supplied,
            )
            .expect("explicit lifecycle single signature");
            let mut wrong_role = envelope.clone();
            wrong_role["signerRole"] = Value::String("wrong-role".to_owned());
            assert!(
                verify_single_signer_envelope_against_supplied_keys(
                    &canonical(&wrong_role),
                    spec.inner_schema,
                    spec.inner_tag,
                    role,
                    domain,
                    &supplied
                )
                .is_err()
            );
            let mut wrong_spki = envelope.clone();
            wrong_spki["signerSpkiSha256"] = Value::String(digest(b"wrong-spki"));
            assert!(
                verify_single_signer_envelope_against_supplied_keys(
                    &canonical(&wrong_spki),
                    spec.inner_schema,
                    spec.inner_tag,
                    role,
                    domain,
                    &supplied
                )
                .is_err()
            );
            let mut wrong_preimage = envelope.clone();
            let mut drift = inner.clone();
            if let Some(campaign) = drift.get("campaignId").and_then(Value::as_str) {
                drift["campaignId"] = Value::String(format!("{campaign}-drift"));
            }
            let drift_bytes = canonical(&drift);
            wrong_preimage["payloadBase64"] = Value::String(b64(&drift_bytes));
            wrong_preimage["payloadSha256"] = Value::String(digest(&drift_bytes));
            assert!(
                verify_single_signer_envelope_against_supplied_keys(
                    &canonical(&wrong_preimage),
                    spec.inner_schema,
                    spec.inner_tag,
                    role,
                    domain,
                    &supplied
                )
                .is_err()
            );
            bytes
        }
        "DualSignerEnvelope" => {
            let envelope_root =
                &catalog["schemas"][V3Schema::DualSignerEnvelope.version()]["schema"];
            let mut envelope =
                build_required_fields(envelope_root, envelope_root, prior, spec.record_kind);
            envelope["innerPayloadSchemaVersion"] =
                Value::String(spec.inner_schema.version().to_owned());
            envelope["innerPayloadTag"] = Value::String(spec.inner_tag.to_owned());
            envelope["payloadBase64"] = Value::String(b64(&inner_bytes));
            envelope["payloadSha256"] = Value::String(digest(&inner_bytes));
            recompute_normalized_digests(&mut envelope);
            let bytes = canonical(&envelope);
            verify_dual_signer_envelope_against_supplied_keys(
                &bytes,
                spec.inner_schema,
                spec.inner_tag,
                dual_signer_domain(spec.inner_schema.version()),
                &supplied,
            )
            .expect("explicit lifecycle dual signatures");
            let domain = dual_signer_domain(spec.inner_schema.version());
            let mut wrong_spki = envelope.clone();
            wrong_spki["runnerSpkiSha256"] = Value::String(digest(b"wrong-runner-spki"));
            assert!(
                verify_dual_signer_envelope_against_supplied_keys(
                    &canonical(&wrong_spki),
                    spec.inner_schema,
                    spec.inner_tag,
                    domain,
                    &supplied
                )
                .is_err()
            );
            let mut wrong_preimage = envelope.clone();
            let mut drift = inner.clone();
            if let Some(campaign) = drift.get("campaignId").and_then(Value::as_str) {
                drift["campaignId"] = Value::String(format!("{campaign}-drift"));
            }
            let drift_bytes = canonical(&drift);
            wrong_preimage["payloadBase64"] = Value::String(b64(&drift_bytes));
            wrong_preimage["payloadSha256"] = Value::String(digest(&drift_bytes));
            assert!(
                verify_dual_signer_envelope_against_supplied_keys(
                    &canonical(&wrong_preimage),
                    spec.inner_schema,
                    spec.inner_tag,
                    domain,
                    &supplied
                )
                .is_err()
            );
            bytes
        }
        _ => unreachable!(),
    };
    let record_root = &catalog["schemas"][V3Schema::AuthorityRecord.version()]["schema"];
    let mut record = build_required_fields(record_root, record_root, prior, spec.record_kind);
    record["recordKind"] = Value::String(spec.record_kind.to_owned());
    record["payloadEncoding"] = Value::String(spec.encoding.to_owned());
    record["payloadSchemaVersion"] = Value::String(spec.inner_schema.version().to_owned());
    record["payloadTag"] = Value::String(spec.inner_tag.to_owned());
    record["payloadBytesBase64"] = Value::String(b64(&encoded));
    record["payloadByteLength"] = Value::String(encoded.len().to_string());
    record["payloadSha256"] = Value::String(digest(&encoded));
    record["priorAuthorityReceipt"] = prior.cloned().unwrap_or(Value::Null);
    recompute_normalized_digests(&mut record);
    record
}
#[derive(Clone, Copy)]
struct AuthorityRecordSpec {
    record_kind: &'static str,
    encoding: &'static str,
    inner_schema: V3Schema,
    inner_tag: &'static str,
    signer_role: Option<&'static str>,
}
const AUTHORITY_RECORD_SPECS: [AuthorityRecordSpec; 10] = [
    AuthorityRecordSpec {
        record_kind: "NoPriorEnrollment",
        encoding: "DualSignerEnvelope",
        inner_schema: V3Schema::NoPriorEnrollment,
        inner_tag: "NoPriorEnrollment",
        signer_role: None,
    },
    AuthorityRecordSpec {
        record_kind: "ReceiverEnrollment",
        encoding: "SingleSignerEnvelope",
        inner_schema: V3Schema::ReceiverEnrollment,
        inner_tag: "ReceiverEnrollment",
        signer_role: Some("host-witness"),
    },
    AuthorityRecordSpec {
        record_kind: "StoreReplayHeadReceipt",
        encoding: "SingleSignerEnvelope",
        inner_schema: V3Schema::StoreReplayHeadReceipt,
        inner_tag: "StoreReplayHeadReceipt",
        signer_role: Some("authority-sidecar"),
    },
    AuthorityRecordSpec {
        record_kind: "VolumeEnrollmentHeadAcknowledged",
        encoding: "SingleSignerEnvelope",
        inner_schema: V3Schema::VolumeEnrollmentHead,
        inner_tag: "VolumeEnrollmentHead",
        signer_role: Some("runner"),
    },
    AuthorityRecordSpec {
        record_kind: "ProcessActivation",
        encoding: "SingleSignerEnvelope",
        inner_schema: V3Schema::ProcessActivation,
        inner_tag: "ProcessActivation",
        signer_role: Some("host-witness"),
    },
    AuthorityRecordSpec {
        record_kind: "FreshnessHead",
        encoding: "SingleSignerEnvelope",
        inner_schema: V3Schema::FreshnessHead,
        inner_tag: "FreshnessHead",
        signer_role: Some("host-witness"),
    },
    AuthorityRecordSpec {
        record_kind: "SafePrefixRecoveryCompleted",
        encoding: "CanonicalPayload",
        inner_schema: V3Schema::SafePrefixRecoveryCompleted,
        inner_tag: "SafePrefixRecoveryCompleted",
        signer_role: None,
    },
    AuthorityRecordSpec {
        record_kind: "AuthorityReadiness",
        encoding: "SingleSignerEnvelope",
        inner_schema: V3Schema::AuthorityReadiness,
        inner_tag: "AuthorityReadiness",
        signer_role: Some("authority-sidecar"),
    },
    AuthorityRecordSpec {
        record_kind: "Revocation",
        encoding: "DualSignerEnvelope",
        inner_schema: V3Schema::Revocation,
        inner_tag: "Revocation",
        signer_role: None,
    },
    AuthorityRecordSpec {
        record_kind: "ReceiverSuperseded",
        encoding: "DualSignerEnvelope",
        inner_schema: V3Schema::ReceiverSupersession,
        inner_tag: "ReceiverSupersession",
        signer_role: None,
    },
];
// Keep this wire vector outside the durable chain: lease admission and replay belong
// to the authority lifecycle, while the corpus here establishes the wire bytes.
const FRESHNESS_LEASE_RECORD_SPEC: AuthorityRecordSpec = AuthorityRecordSpec {
    record_kind: "FreshnessLeaseAdmitted",
    encoding: "CanonicalPayload",
    inner_schema: V3Schema::FreshnessLeaseDelivery,
    inner_tag: "FreshnessLeaseDelivery",
    signer_role: None,
};
fn persisted_journal(schema: V3Schema) -> Option<&'static str> {
    if matches!(
        schema,
        V3Schema::CommandPrepared | V3Schema::CommandCommitted | V3Schema::AttestationStored
    ) {
        Some(COMMAND_JOURNAL_ID)
    } else if schema == V3Schema::CommandApplied {
        Some(EPISODE_JOURNAL_ID)
    } else if matches!(
        schema,
        V3Schema::CommandRejected
            | V3Schema::CommandPreparationAbandoned
            | V3Schema::HistoricalRecoveryReconciled
            | V3Schema::RecoveryPlan
            | V3Schema::RepairIntent
            | V3Schema::RepairCompletion
            | V3Schema::RecoveryInventory
            | V3Schema::IngressAuditReference
            | V3Schema::IngressEpisodeReference
    ) {
        Some(AUDIT_JOURNAL_ID)
    } else if matches!(
        schema,
        V3Schema::Matched
            | V3Schema::HandlerEntered
            | V3Schema::Held
            | V3Schema::HandlerClosed
            | V3Schema::EpisodeBoundary
            | V3Schema::DeliveryStarted
            | V3Schema::ResponseFlushed
            | V3Schema::Delivered
            | V3Schema::Aborted
            | V3Schema::Abandoned
            | V3Schema::DeliveryAmbiguous
    ) {
        Some(EPISODE_JOURNAL_ID)
    } else if schema == V3Schema::AuthorityRecord {
        Some(AUTHORITY_JOURNAL_ID)
    } else {
        None
    }
}
fn project_portable_pre_recovery_plan(value: &mut Value) {
    if let Some(items) = value.as_array_mut() {
        for item in items {
            project_portable_pre_recovery_plan(item);
        }
        return;
    }
    let Some(object) = value.as_object_mut() else {
        return;
    };
    let stable_file_identity = |role: &str| {
        json!({
            "device": seeded_u64(&format!("portable-device:{role}")),
            "inode": seeded_u64(&format!("portable-inode:{role}")),
        })
    };
    if is_receipt(object) {
        let journal = object["journalId"].as_str().unwrap().to_owned();
        object.insert("fileIdentity".to_owned(), stable_file_identity(&journal));
    }
    let tag = object.get("tag").and_then(Value::as_str).map(str::to_owned);
    match tag.as_deref() {
        Some("JournalHeadBinding") => {
            let journal = object["journalId"].as_str().unwrap().to_owned();
            let sequence = object["sequence"].as_str().unwrap().to_owned();
            object.insert("fileIdentity".to_owned(), stable_file_identity(&journal));
            object.insert(
                "endOffset".to_owned(),
                Value::String(seeded_u64(&format!(
                    "portable-journal-end-offset:{journal}:{sequence}"
                ))),
            );
            object.insert(
                "headDigest".to_owned(),
                Value::String(digest(
                    format!("portable-journal-head:{journal}:{sequence}").as_bytes(),
                )),
            );
        }
        Some("ObservedDirectoryIdentity") => {
            let role = object["directoryRole"].as_str().unwrap().to_owned();
            for (field, number) in [
                (
                    "device",
                    seeded_u64(&format!("portable-directory-device:{role}")),
                ),
                (
                    "inode",
                    seeded_u64(&format!("portable-directory-inode:{role}")),
                ),
                ("size", "4096".to_owned()),
                ("mtimeNs", "1".to_owned()),
                ("ctimeNs", "1".to_owned()),
                ("nlink", "2".to_owned()),
                ("blocks", "8".to_owned()),
                ("mode", "16872".to_owned()),
                ("allocationUnit", "4096".to_owned()),
            ] {
                object.insert(field.to_owned(), Value::String(number));
            }
        }
        Some(
            category_tag @ ("PreRecoveryHandlerClosuresInventoryRootPreimage"
            | "PreRecoveryEpisodeBoundariesInventoryRootPreimage"),
        ) => {
            for item in object["items"].as_array_mut().unwrap() {
                let position = item["position"].as_str().unwrap().to_owned();
                item["receiptDigest"] = Value::String(digest(
                    format!("portable:{category_tag}:{position}:frame").as_bytes(),
                ));
                item["payloadDigest"] = Value::String(digest(
                    format!("portable:{category_tag}:{position}:payload").as_bytes(),
                ));
            }
        }
        Some("ObservedFileIdentity") => {
            let role = object["fileRole"].as_str().unwrap().to_owned();
            let content = object["contentIdentity"]["contentSha256"]
                .as_str()
                .unwrap()
                .to_owned();
            let size = object["contentIdentity"]["byteLength"].clone();
            object.insert(
                "metadata".to_owned(),
                json!({
                    "schemaVersion": "chaos.aimock-recovery-nested/v1",
                    "tag": "FileMetadata",
                    "device": seeded_u64(&format!("portable-file-device:{role}")),
                    "inode": seeded_u64(&format!("portable-file-inode:{role}:{content}")),
                    "size": size,
                    "mtimeNs": "1",
                    "ctimeNs": "1",
                    "nlink": "1",
                    "blocks": "8",
                    "mode": "33184",
                    "allocationUnit": "4096",
                }),
            );
        }
        _ => {}
    }
    for child in object.values_mut() {
        project_portable_pre_recovery_plan(child);
    }
}

fn build_representative_physical_inventory(
    category: PreRecoveryInventoryCategoryForParity,
    scope: &PreRecoveryInventoryScopeForParity<'_>,
    schema_root: &Value,
    root: &Path,
    filesystem_identities: &mut BTreeMap<String, (PathBuf, bool)>,
    content_scan: &mut PreRecoveryInventoryContentScanBudgetForParity,
    count: usize,
) -> BuiltPreRecoveryInventoryRootForParity {
    let (directory_role, file_role) = match category {
        PreRecoveryInventoryCategoryForParity::ImmutableBundles => {
            ("CommandBundleDirectory", "ImmutableCommandBundleT0")
        }
        PreRecoveryInventoryCategoryForParity::IngressBodies => {
            ("IngressBodyDirectory", "ImmutableIngressBody")
        }
        _ => panic!("representative physical inventory category"),
    };
    let mut directory = build_required_fields(
        &schema_root["$defs"]["ObservedDirectoryIdentity"],
        schema_root,
        None,
        &format!("representative-{directory_role}"),
    );
    directory["directoryRole"] = Value::String(directory_role.to_owned());
    materialize_filesystem_identities(&mut directory, root, filesystem_identities);
    let mut owned = Vec::new();
    for index in 0..count {
        let seed = format!("representative-{}-{index}", category.value());
        let digest_name = digest(seed.as_bytes());
        let entry_name = match category {
            PreRecoveryInventoryCategoryForParity::ImmutableBundles => {
                format!("{digest_name}.json")
            }
            PreRecoveryInventoryCategoryForParity::IngressBodies => {
                format!("{}-{digest_name}.bin", index + 1)
            }
            _ => unreachable!(),
        };
        let mut file_identity = build_required_fields(
            &schema_root["$defs"]["ObservedFileIdentity"],
            schema_root,
            None,
            &seed,
        );
        file_identity["fileRole"] = Value::String(file_role.to_owned());
        file_identity["contentIdentity"]["contentSha256"] = Value::String(digest(seed.as_bytes()));
        materialize_filesystem_identities(&mut file_identity, root, filesystem_identities);
        let content_identity = file_identity["contentIdentity"].clone();
        let entry = json!({
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": "DirectoryEntryIdentity",
            "directoryIdentity": directory.clone(),
            "entryName": entry_name.clone(),
            "fileIdentity": file_identity,
        });
        owned.push((entry_name.into_bytes(), entry, content_identity));
    }
    let observations = owned
        .iter()
        .map(|(rel_path, directory_entry_identity, content_identity)| {
            PreRecoveryPhysicalInventoryObservationForParity {
                rel_path,
                directory_entry_identity,
                content_identity,
            }
        })
        .collect::<Vec<_>>();
    build_pre_recovery_physical_inventory_root_for_parity(
        category,
        scope,
        &directory,
        content_scan,
        &observations,
    )
    .expect("representative physical pre-recovery inventory")
}

fn bind_empty_pre_recovery_plan_inventories(value: &mut Value) {
    let heads = [
        value["preRecoveryEpisodesHead"].clone(),
        value["preRecoveryCommandsHead"].clone(),
        value["preRecoveryAuditHead"].clone(),
    ];
    let generation = value["volumeGeneration"].as_str().unwrap().to_owned();
    let volume_head = value["volumeEnrollmentHeadDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let scope = PreRecoveryInventoryScopeForParity {
        volume_generation: &generation,
        volume_enrollment_head_digest: &volume_head,
        pre_recovery_heads: &heads,
    };
    let mut content_scan = PreRecoveryInventoryContentScanBudgetForParity::default();
    let immutable = build_pre_recovery_physical_inventory_root_for_parity(
        PreRecoveryInventoryCategoryForParity::ImmutableBundles,
        &scope,
        &value["preRecoveryImmutableBundlesInventory"]["directoryIdentity"],
        &mut content_scan,
        &[],
    )
    .expect("empty immutable pre-recovery inventory");
    let ingress = build_pre_recovery_physical_inventory_root_for_parity(
        PreRecoveryInventoryCategoryForParity::IngressBodies,
        &scope,
        &value["preRecoveryIngressBodiesInventory"]["directoryIdentity"],
        &mut content_scan,
        &[],
    )
    .expect("empty ingress pre-recovery inventory");
    let closures = build_pre_recovery_journal_inventory_root_for_parity(
        PreRecoveryInventoryCategoryForParity::HandlerClosures,
        &scope,
        &[],
        &[],
    )
    .expect("empty handler-closure pre-recovery inventory");
    let boundaries = build_pre_recovery_journal_inventory_root_for_parity(
        PreRecoveryInventoryCategoryForParity::EpisodeBoundaries,
        &scope,
        &[],
        &[],
    )
    .expect("empty episode-boundary pre-recovery inventory");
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
        value[preimage_field] = built.preimage;
        value[root_field] = Value::String(built.root_digest);
    }
}

fn generate() -> Value {
    let catalog = catalog();
    let root = TempRoot::new();
    let ids = [
        "aimock-authority.v1.jsonl",
        "aimock-episodes.v3.jsonl",
        "aimock-commands.v3.jsonl",
        "aimock-audit.v3.jsonl",
    ];
    let mut journals: BTreeMap<String, (PathBuf, NativeStoreJournal)> = ids
        .iter()
        .map(|id| {
            let path = root.0.join(id);
            (id.to_string(), (path.clone(), open(&path, id)))
        })
        .collect();
    let journal_identities: BTreeMap<String, (String, String)> = journals
        .iter()
        .map(|(id, (_, journal))| {
            let (device, inode) = journal.descriptor_identity();
            (id.clone(), (device.to_owned(), inode.to_owned()))
        })
        .collect();
    let mut all_versions: Vec<V3Schema> = V3Schema::ALL
        .iter()
        .copied()
        .filter(|schema| {
            !matches!(
                schema,
                V3Schema::NativeStoreFrame
                    | V3Schema::ProductionActualStoreCorpus
                    | V3Schema::NormalizedStoreCorpus
            )
        })
        .collect();
    all_versions.sort_by_key(|schema| schema.version());
    let steps = vec![
        (V3Schema::AuthorityRecord, Some(0), "authority-no-prior"),
        (V3Schema::AuthorityRecord, Some(1), "authority-enrollment"),
        (V3Schema::AuthorityRecord, Some(2), "authority-replay"),
        (V3Schema::AuthorityRecord, Some(3), "authority-volume-head"),
        (V3Schema::AuthorityRecord, Some(4), "authority-activation"),
        (V3Schema::AuthorityRecord, Some(5), "authority-freshness"),
        (V3Schema::RecoveryPlan, None, "recovery-plan"),
        (V3Schema::RepairIntent, None, "recovery-intent"),
        (V3Schema::RepairCompletion, None, "recovery-completion"),
        (
            V3Schema::RecoveryInventory,
            None,
            "recovery-inventory-ImmutableBundles",
        ),
        (
            V3Schema::RecoveryInventory,
            None,
            "recovery-inventory-IngressBodies",
        ),
        (
            V3Schema::RecoveryInventory,
            None,
            "recovery-inventory-HandlerClosures",
        ),
        (
            V3Schema::RecoveryInventory,
            None,
            "recovery-inventory-EpisodeBoundaries",
        ),
        (
            V3Schema::AuthorityRecord,
            Some(6),
            "authority-safe-prefix-seal",
        ),
        (V3Schema::AuthorityRecord, Some(7), "authority-readiness"),
        (
            V3Schema::CommandRejected,
            None,
            "audit-rejection-distinct-nonce",
        ),
        (
            V3Schema::CommandPreparationAbandoned,
            None,
            "audit-preparation-abandoned-distinct-nonce",
        ),
        (V3Schema::CommandPrepared, None, "transaction-p0"),
        (V3Schema::CommandApplied, None, "transaction-t1-arm"),
        (V3Schema::CommandCommitted, None, "transaction-t2"),
        (V3Schema::AttestationStored, None, "transaction-t3"),
        (
            V3Schema::IngressAuditReference,
            None,
            "audit-ingress-reference",
        ),
        (V3Schema::Matched, None, "episode-1-matched"),
        (
            V3Schema::IngressEpisodeReference,
            None,
            "audit-ingress-episode-reference",
        ),
        (V3Schema::HandlerEntered, None, "episode-1-handler-entered"),
        (V3Schema::Held, None, "episode-1-held"),
        (V3Schema::Abandoned, None, "episode-1-abandoned"),
        (V3Schema::HandlerClosed, None, "episode-1-handler-closed"),
        (V3Schema::EpisodeBoundary, None, "episode-1-boundary"),
        (V3Schema::AuthorityRecord, Some(8), "authority-revocation"),
        (V3Schema::AuthorityRecord, Some(9), "authority-supersession"),
    ];
    let mut priors: BTreeMap<&'static str, Value> = BTreeMap::new();
    let mut filesystem_identities: BTreeMap<String, (PathBuf, bool)> = BTreeMap::new();
    let mut entries = Vec::new();
    let mut real_command_bundle: Option<(Vec<u8>, Value)> = None;
    let (mut prepared_payload, mut applied_payload, mut committed_payload): (
        Option<Value>,
        Option<Value>,
        Option<Value>,
    ) = (None, None, None);
    let mut recovery_plan_payload: Option<Value> = None;
    let mut recovery_plan_receipt: Option<Value> = None;
    let mut repair_intent_payload: Option<Value> = None;
    let mut repair_intent_receipt: Option<Value> = None;
    let mut authority_receipts: BTreeMap<&'static str, Value> = BTreeMap::new();
    let mut authority_digests: BTreeMap<&'static str, String> = BTreeMap::new();
    let mut authority_payloads: BTreeMap<&'static str, Vec<u8>> = BTreeMap::new();
    let mut repair_completion_receipts = Vec::new();
    let mut inventory_receipts: BTreeMap<String, Value> = BTreeMap::new();
    let mut ingress_audit_receipt: Option<Value> = None;
    let mut matched_receipt: Option<Value> = None;
    let mut terminal_receipt: Option<Value> = None;
    let mut handler_entered_receipt: Option<Value> = None;
    let mut handler_closed_receipt: Option<Value> = None;
    let mut terminal_payload: Option<Value> = None;
    for (ordinal, (schema, authority_index, variant)) in (1u64..).zip(steps) {
        let journal_id = persisted_journal(schema).expect("persisted schema journal");
        let schema_root = &catalog["schemas"][schema.version()]["schema"];
        let sample_prior = priors.get(journal_id);
        let mut payload_value = if let Some(index) = authority_index {
            let authority = AuthorityEvidence {
                receipts: authority_receipts.clone(),
                digests: authority_digests.clone(),
                payloads: authority_payloads.clone(),
            };
            let recovery = RecoveryEvidence {
                plan_receipt: recovery_plan_receipt.clone(),
                completion_receipts: repair_completion_receipts.clone(),
                inventory_receipts: inventory_receipts.clone(),
            };
            let inputs = AuthorityRecordBuildInputs {
                priors: &priors,
                catalog,
                journal_identities: &journal_identities,
                root: &root.0,
                authority: &authority,
                recovery: &recovery,
            };
            build_explicit_authority_record(
                AUTHORITY_RECORD_SPECS[index],
                &mut filesystem_identities,
                &inputs,
            )
        } else if schema == V3Schema::CommandApplied {
            let prepared = prepared_payload.as_ref().expect("P0 precedes T1");
            serde_json::from_slice(
                &BASE64
                    .decode(prepared["plannedT1PayloadBytesBase64"].as_str().unwrap())
                    .unwrap(),
            )
            .expect("planned T1 payload")
        } else {
            build_explicit_persisted_payload(schema, variant, schema_root, sample_prior)
        };
        if schema == V3Schema::RecoveryPlan {
            payload_value["preRecoveryImmutableBundlesInventory"]["directoryIdentity"]["directoryRole"] =
                Value::String("CommandBundleDirectory".to_owned());
            payload_value["preRecoveryIngressBodiesInventory"]["directoryIdentity"]["directoryRole"] =
                Value::String("IngressBodyDirectory".to_owned());
            let element_root = &schema_root["$defs"]["RecoveryPlanElement"];
            let mut element =
                build_required_fields(element_root, schema_root, None, "explicit-recovery-element");
            fix_semantics(&mut element);
            payload_value["orderedIntents"] = Value::Array(vec![element]);
        } else if schema == V3Schema::RepairIntent {
            let plan = recovery_plan_payload
                .as_ref()
                .expect("recovery plan precedes intent");
            let element = &plan["orderedIntents"][0];
            payload_value["planId"] = plan["planId"].clone();
            payload_value["recoveryPlanReceipt"] =
                recovery_plan_receipt.clone().expect("plan receipt");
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
                payload_value[field] = element[field].clone();
            }
            payload_value["resolvedDependency"] = Value::Null;
            payload_value["operationParameters"]["kind"] = element["kind"].clone();
            payload_value["operationParameters"]["targetIdentity"] =
                element["targetIdentity"].clone();
            payload_value["operationParameters"]["intendedLegalDisposition"] =
                element["intendedLegalDisposition"].clone();
        } else if schema == V3Schema::RepairCompletion {
            let plan = recovery_plan_payload
                .as_ref()
                .expect("plan precedes completion");
            let intent = repair_intent_payload
                .as_ref()
                .expect("intent precedes completion");
            payload_value["planId"] = plan["planId"].clone();
            payload_value["recoveryPlanReceipt"] =
                recovery_plan_receipt.clone().expect("plan receipt");
            payload_value["repairId"] = intent["repairId"].clone();
            payload_value["repairIntentReceipt"] =
                repair_intent_receipt.clone().expect("intent receipt");
        } else if schema == V3Schema::RecoveryInventory {
            let plan = recovery_plan_payload
                .as_ref()
                .expect("plan precedes inventories");
            payload_value["planId"] = plan["planId"].clone();
            payload_value["recoveryPlanReceipt"] =
                recovery_plan_receipt.clone().expect("plan receipt");
            payload_value["category"] = Value::String(
                variant
                    .strip_prefix("recovery-inventory-")
                    .expect("inventory category variant")
                    .to_owned(),
            );
        }
        if schema == V3Schema::Held {
            let bundle_bytes = &real_command_bundle
                .as_ref()
                .expect("Arm bundle precedes Held")
                .0;
            let bundle: Value = serde_json::from_slice(bundle_bytes).unwrap();
            let action: Value = serde_json::from_slice(
                &BASE64
                    .decode(bundle["actionIdentityBase64"].as_str().unwrap())
                    .unwrap(),
            )
            .unwrap();
            let provider_identity = payload_value["providerRequestIdentitySha256"].clone();
            copy_matching_fields(&action, &mut payload_value);
            payload_value["providerRequestIdentitySha256"] = provider_identity;
            let prepared = prepared_payload.as_ref().expect("P0 precedes Held");
            for field in ["armCommandBundleSha256", "armT0PublicationReceipt"] {
                payload_value[field] = prepared[field].clone();
            }
            for field in [
                "responseScriptSha256",
                "responseScriptByteLength",
                "responseStatus",
                "responseContentType",
            ] {
                payload_value[field] = bundle[field].clone();
            }
        }
        if schema == V3Schema::Matched {
            payload_value["ingressAuditReceipt"] = ingress_audit_receipt
                .clone()
                .expect("ingress audit fsync precedes matcher");
        } else if schema == V3Schema::HandlerEntered {
            payload_value["matchedReceipt"] = matched_receipt
                .clone()
                .expect("Matched fsync precedes HandlerEntered");
        }
        if let Some(receipt) = matched_receipt.as_ref() {
            bind_named_receipt(&mut payload_value, "matchedReceipt", receipt);
        }
        if let Some(receipt) = handler_entered_receipt.as_ref() {
            bind_named_receipt(&mut payload_value, "handlerEnteredReceipt", receipt);
        }
        if schema == V3Schema::IngressEpisodeReference {
            payload_value["auditReceipt"] = ingress_audit_receipt
                .clone()
                .expect("ingress audit fsync precedes episode reference");
            payload_value["matchedOrHeldReceipt"] = matched_receipt
                .clone()
                .expect("Matched fsync precedes episode reference");
        } else if schema == V3Schema::HandlerClosed {
            payload_value["terminalReceipt"] = terminal_receipt
                .clone()
                .expect("terminal fsync precedes HandlerClosed");
        } else if schema == V3Schema::EpisodeBoundary {
            let terminal = terminal_payload
                .as_ref()
                .expect("terminal precedes boundary");
            payload_value["terminalState"] = terminal["terminalState"].clone();
            payload_value["terminalCause"] = terminal["cause"].clone();
            payload_value["terminalReceipt"] = terminal_receipt.clone().expect("terminal receipt");
            let closure = handler_closed_receipt
                .clone()
                .expect("handler closure precedes boundary");
            payload_value["closureOrDeathReceipts"] = Value::Array(vec![closure.clone()]);
            payload_value["closureReceiptCount"] = Value::String("1".to_owned());
            payload_value["closureReceiptVectorDigest"] =
                Value::String(digest(&canonical(&Value::Array(vec![closure]))));
        }
        if schema == V3Schema::CommandCommitted {
            copy_matching_fields(
                prepared_payload.as_ref().expect("P0 precedes T2"),
                &mut payload_value,
            );
            copy_matching_fields(
                applied_payload.as_ref().expect("T1 precedes T2"),
                &mut payload_value,
            );
        } else if schema == V3Schema::AttestationStored {
            copy_matching_fields(
                committed_payload.as_ref().expect("T2 precedes T3"),
                &mut payload_value,
            );
        }
        if authority_index.is_none() && schema != V3Schema::CommandApplied {
            fix_semantics(&mut payload_value);
            replace_unbacked_receipts(&mut payload_value, &journal_identities, sample_prior);
            bind_transaction_receipt_roles(&mut payload_value, schema, &priors);
            if !matches!(
                schema,
                V3Schema::CommandCommitted | V3Schema::AttestationStored
            ) {
                materialize_filesystem_identities(
                    &mut payload_value,
                    &root.0,
                    &mut filesystem_identities,
                );
            }
            fix_semantics(&mut payload_value);
            bind_named_store_receipts(&mut payload_value, &priors);
            bind_journal_heads_to_receipts(&mut payload_value, &priors);
            bind_real_journal_heads(&mut payload_value, &journal_identities);
            if schema == V3Schema::CommandPrepared {
                let bundle_root = &catalog["schemas"][V3Schema::CommandBundle.version()]["schema"];
                let mut bundle_value =
                    build_required_fields(bundle_root, bundle_root, None, "real-command-bundle");
                fix_semantics(&mut bundle_value);
                bind_real_command_bundle_controls(&mut bundle_value);
                recompute_normalized_digests(&mut bundle_value);
                bind_real_command_bundle_controls(&mut bundle_value);
                let bundle = canonical(&bundle_value);
                parse_v3_artifact_for_parity(&bundle, V3Schema::CommandBundle)
                    .expect("real command bundle");
                bind_command_bundle_identity(&mut payload_value, &bundle, &bundle_value);
                real_command_bundle = Some((bundle.clone(), bundle_value.clone()));
                let common = payload_value.as_object().unwrap().clone();
                bind_transaction_common_fields(&mut payload_value, &common);
            }
            if matches!(
                schema,
                V3Schema::CommandCommitted | V3Schema::AttestationStored
            ) && let Some((bundle, bundle_value)) = real_command_bundle.as_ref()
            {
                bind_command_bundle_identity(&mut payload_value, bundle, bundle_value);
            }
            recompute_normalized_digests(&mut payload_value);
            if schema == V3Schema::RecoveryPlan {
                bind_empty_pre_recovery_plan_inventories(&mut payload_value);
            }
            if matches!(
                schema,
                V3Schema::CommandPrepared
                    | V3Schema::CommandCommitted
                    | V3Schema::AttestationStored
            ) && let Some((bundle, bundle_value)) = real_command_bundle.as_ref()
            {
                bind_command_bundle_identity(&mut payload_value, bundle, bundle_value);
            }
        }
        let payload = canonical(&payload_value);
        parse_v3_artifact_for_parity(&payload, schema)
            .unwrap_or_else(|error| panic!("{} generated payload: {error}", schema.version()));
        match schema {
            V3Schema::CommandPrepared => prepared_payload = Some(payload_value.clone()),
            V3Schema::CommandApplied => applied_payload = Some(payload_value.clone()),
            V3Schema::CommandCommitted => committed_payload = Some(payload_value.clone()),
            _ => {}
        }
        let (path, mut journal) = journals.remove(journal_id).unwrap();
        let before = std::fs::metadata(&path).unwrap();
        let (observed_preview, receipt) = journal
            .append_and_sync_observing_preview_for_corpus(&payload)
            .unwrap_or_else(|error| panic!("{} append: {error}", schema.version()));
        let mut preview = observed_preview.inspect_for_corpus().clone();
        preview.as_object_mut().unwrap().insert(
            "schemaVersion".to_owned(),
            Value::String("chaos.aimock-store-append-preview/v1".to_owned()),
        );
        preview.as_object_mut().unwrap().insert(
            "tag".to_owned(),
            Value::String("StoreAppendPreview".to_owned()),
        );
        let after = std::fs::metadata(&path).unwrap();
        drop(journal);
        let directory = VerifiedStoreDirectory::open(path.parent().unwrap()).unwrap();
        let (reopened_journal, replayed) = directory.open_journal(journal_id).unwrap();
        assert_eq!(
            replayed.last().unwrap().frame_digest(),
            receipt.frame_digest()
        );
        let reopened = std::fs::metadata(&path).unwrap();
        let all = std::fs::read(&path).unwrap();
        let start = receipt.start_offset().parse::<usize>().unwrap();
        let end = receipt.end_offset().parse::<usize>().unwrap();
        let frame = &all[start..end];
        entries.push(json!({"schemaVersion":"chaos.aimock-production-actual-chain-entry/v1","tag":"ProductionActualChainEntry","appendOrdinal":ordinal.to_string(),"journalId":journal_id,"payloadSchemaVersion":schema.version(),"frameSchemaVersion":"chaos.native-store-frame/v3","payloadBytes":declared_bytes_value(&payload,schema.version()),"framedBytes":declared_bytes_value(frame,"chaos.native-store-frame/v3"),"preview":preview,"receipt":receipt.to_embedded_value(),"descriptorFstatBefore":metadata(&before),"descriptorFstatAfter":metadata(&after),"reopenedFstat":metadata(&reopened)}));
        journals.insert(journal_id.to_owned(), (path, reopened_journal));
        let embedded_receipt = receipt.to_embedded_value();
        if schema == V3Schema::RecoveryPlan {
            recovery_plan_payload = Some(payload_value.clone());
            recovery_plan_receipt = Some(embedded_receipt.clone());
        } else if schema == V3Schema::RepairIntent {
            repair_intent_payload = Some(payload_value.clone());
            repair_intent_receipt = Some(embedded_receipt.clone());
        } else if schema == V3Schema::RepairCompletion {
            repair_completion_receipts.push(embedded_receipt.clone());
        } else if schema == V3Schema::RecoveryInventory {
            inventory_receipts.insert(
                payload_value["category"].as_str().unwrap().to_owned(),
                embedded_receipt.clone(),
            );
        } else if schema == V3Schema::IngressAuditReference {
            ingress_audit_receipt = Some(embedded_receipt.clone());
        } else if schema == V3Schema::Matched {
            matched_receipt = Some(embedded_receipt.clone());
        } else if schema == V3Schema::HandlerEntered {
            handler_entered_receipt = Some(embedded_receipt.clone());
        } else if schema == V3Schema::Abandoned {
            terminal_payload = Some(payload_value.clone());
            terminal_receipt = Some(embedded_receipt.clone());
        } else if schema == V3Schema::HandlerClosed {
            handler_closed_receipt = Some(embedded_receipt.clone());
        }
        if let Some(index) = authority_index {
            let kind = AUTHORITY_RECORD_SPECS[index].record_kind;
            authority_receipts.insert(kind, embedded_receipt.clone());
            authority_digests.insert(
                kind,
                payload_value["payloadSha256"].as_str().unwrap().to_owned(),
            );
            authority_payloads.insert(
                kind,
                BASE64
                    .decode(payload_value["payloadBytesBase64"].as_str().unwrap())
                    .unwrap(),
            );
        }
        priors.insert(journal_id, embedded_receipt);
    }
    let actual = json!({"schemaVersion":"chaos.aimock-production-actual-store-corpus/v1","tag":"ProductionActualStoreCorpus","chain":entries});
    parse_v3_artifact_for_parity(&canonical(&actual), V3Schema::ProductionActualStoreCorpus)
        .expect("production actual corpus strict schema");
    let journal_paths = journals
        .iter()
        .map(|(id, (path, _))| (id.clone(), path.clone()))
        .collect::<BTreeMap<_, _>>();
    verify_production_actual_trace(&actual, &journal_paths)
        .expect("production actual trace before normalization");
    verify_production_actual_trace_negatives(&actual, &journal_paths)
        .expect("production actual trace mutation rejection");
    let authority_entries = actual["chain"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["journalId"] == AUTHORITY_JOURNAL_ID)
        .collect::<Vec<_>>();
    assert_eq!(authority_entries.len(), AUTHORITY_RECORD_SPECS.len());
    for (index, (entry, spec)) in authority_entries
        .iter()
        .zip(AUTHORITY_RECORD_SPECS)
        .enumerate()
    {
        assert_eq!(
            entry["payloadSchemaVersion"],
            V3Schema::AuthorityRecord.version()
        );
        let bytes = BASE64
            .decode(entry["payloadBytes"]["bytesBase64"].as_str().unwrap())
            .unwrap();
        let record: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(record["recordKind"], spec.record_kind);
        assert_eq!(record["payloadSchemaVersion"], spec.inner_schema.version());
        assert_eq!(record["payloadTag"], spec.inner_tag);
        if index == 0 {
            assert!(record["priorAuthorityReceipt"].is_null());
        } else {
            assert_eq!(
                record["priorAuthorityReceipt"],
                authority_entries[index - 1]["receipt"]
            );
        }
    }
    let find_entry = |schema: &str| {
        actual["chain"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["payloadSchemaVersion"] == schema)
            .unwrap()
    };
    let entry_payload = |entry: &Value| {
        BASE64
            .decode(entry["payloadBytes"]["bytesBase64"].as_str().unwrap())
            .unwrap()
    };
    let p0_entry = find_entry("chaos.aimock-command-prepared/v1");
    let t1_entry = find_entry("chaos.aimock-command-applied/v3");
    let t2_entry = find_entry("chaos.aimock-command-committed/v3");
    let t3_entry = find_entry("chaos.aimock-attestation-stored/v3");
    let p0_bytes = entry_payload(p0_entry);
    let t1_bytes = entry_payload(t1_entry);
    let t2_bytes = entry_payload(t2_entry);
    let t3_bytes = entry_payload(t3_entry);
    let p0: Value = serde_json::from_slice(&p0_bytes).unwrap();
    let bundle = BASE64
        .decode(
            p0["armT0PublicationReceipt"]["bundleBytes"]["bytesBase64"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    let record = BASE64
        .decode(p0["commandRecordBase64"].as_str().unwrap())
        .unwrap();
    let attestation = BASE64
        .decode(p0["receiverAttestationBase64"].as_str().unwrap())
        .unwrap();
    let keys = deterministic_supplied_keys();
    validate_command_family_v3_for_parity(
        &CommandFamilyForParity {
            command_bundle_bytes: &bundle,
            command_prepared_bytes: &p0_bytes,
            command_prepared_receipt: &p0_entry["receipt"],
            command_applied_bytes: &t1_bytes,
            command_applied_receipt: &t1_entry["receipt"],
            command_record_bytes: &record,
            receiver_attestation_bytes: &attestation,
            command_committed_bytes: &t2_bytes,
            command_committed_receipt: &t2_entry["receipt"],
            attestation_stored_bytes: &t3_bytes,
        },
        &keys,
    )
    .unwrap_or_else(|error|panic!("real P0/T1/T2/T3 command family cross-joins (bundle={},p0={},t1={},record={},attestation={},t2={},t3={}): {error}",bundle.len(),p0_bytes.len(),t1_bytes.len(),record.len(),attestation.len(),t2_bytes.len(),t3_bytes.len()));

    // Bridge receipts use the production Store serializer so fixtures match receipts from the
    // real chain. Assign their file descriptor a stable semantic slot before normalization,
    // because that slot makes the normalized fixture deterministic.
    let bridge_directory = root.0.join("recovery-bridge");
    std::fs::create_dir(&bridge_directory).expect("recovery bridge directory");
    std::fs::set_permissions(&bridge_directory, std::fs::Permissions::from_mode(0o750))
        .expect("recovery bridge directory mode");
    let bridge_path = bridge_directory.join(AUDIT_JOURNAL_ID);
    let mut bridge_journal = open(&bridge_path, AUDIT_JOURNAL_ID);
    let plan_root = &catalog["schemas"][V3Schema::RecoveryPlan.version()]["schema"];
    let mut bridge_plan = build_required_fields(plan_root, plan_root, None, "recovery-bridge-plan");
    let bridge_plan_id = bridge_plan["planId"].clone();
    let bridge_repair_id = Value::String(digest(b"recovery-bridge-repair"));
    let mut bridge_target = build_required_fields(
        &plan_root["$defs"]["AbandonPreparedCommandTarget"],
        plan_root,
        None,
        "recovery-bridge-target",
    );
    bridge_target["effectAuditAppendRecipe"]["predecessorSource"]["planId"] =
        bridge_plan_id.clone();
    bridge_target["effectAuditAppendRecipe"]["predecessorSource"]["repairId"] =
        bridge_repair_id.clone();
    let bridge_disposition = plan_root["$defs"]["RecoveryDisposition"]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .find(|arm| {
            arm["properties"]["kind"]["const"] == "AbandonPreparedCommand"
                && arm["properties"]["tag"]["const"]
                    == "ExactPreparationAbandonedAndConflictReserved"
        })
        .expect("bridge disposition")
        .clone();
    let bridge_disposition = build_required_fields(
        &bridge_disposition,
        plan_root,
        None,
        "recovery-bridge-disposition",
    );
    bridge_plan["orderedIntents"] = Value::Array(vec![json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": "RecoveryPlanElement",
        "repairId": bridge_repair_id,
        "kind": "AbandonPreparedCommand",
        "targetIdentity": bridge_target,
        "expectedPriorReceipt": null,
        "plannedDependency": null,
        "expectedHead": null,
        "observedTargetBytesSha256": null,
        "intendedLegalDisposition": bridge_disposition,
    })]);
    bridge_plan["preRecoveryImmutableBundlesInventory"]["directoryIdentity"]["directoryRole"] =
        Value::String("CommandBundleDirectory".to_owned());
    bridge_plan["preRecoveryIngressBodiesInventory"]["directoryIdentity"]["directoryRole"] =
        Value::String("IngressBodyDirectory".to_owned());
    for (field, journal) in [
        ("preRecoveryAuthorityHead", AUTHORITY_JOURNAL_ID),
        ("preRecoveryEpisodesHead", EPISODE_JOURNAL_ID),
        ("preRecoveryCommandsHead", COMMAND_JOURNAL_ID),
        ("preRecoveryAuditHead", AUDIT_JOURNAL_ID),
    ] {
        bridge_plan[field]["journalId"] = Value::String(journal.to_owned());
    }
    fix_semantics(&mut bridge_plan);
    bind_empty_pre_recovery_plan_inventories(&mut bridge_plan);
    let bridge_plan_bytes = canonical(&bridge_plan);
    parse_v3_artifact_for_parity(&bridge_plan_bytes, V3Schema::RecoveryPlan)
        .expect("canonical AbandonPreparedCommand recovery bridge plan");
    let bridge_plan_receipt = bridge_journal
        .append_and_sync(&bridge_plan_bytes)
        .expect("bridge plan append")
        .to_embedded_value();

    let intent_root = &catalog["schemas"][V3Schema::RepairIntent.version()]["schema"];
    let element = bridge_plan["orderedIntents"][0].clone();
    let operation_branch = intent_root["$defs"]["RecoveryOperation"]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .find(|arm| arm["properties"]["kind"]["const"] == "AbandonPreparedCommand")
        .expect("bridge operation");
    let mut bridge_operation = build_required_fields(
        operation_branch,
        intent_root,
        None,
        "recovery-bridge-operation",
    );
    bridge_operation["targetIdentity"] = element["targetIdentity"].clone();
    bridge_operation["intendedLegalDisposition"] = element["intendedLegalDisposition"].clone();
    bridge_operation["effectAuditAppendRecipe"] =
        element["targetIdentity"]["effectAuditAppendRecipe"].clone();
    bridge_operation["requiredFsyncPlan"] = Value::Array(Vec::new());
    let mut bridge_intent =
        build_required_fields(intent_root, intent_root, None, "recovery-bridge-intent");
    bridge_intent["planId"] = bridge_plan["planId"].clone();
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
        bridge_intent[field] = element[field].clone();
    }
    bridge_intent["resolvedDependency"] = Value::Null;
    bridge_intent["operationParameters"] = bridge_operation;
    fix_semantics(&mut bridge_intent);
    let bridge_intent_bytes = canonical(&bridge_intent);
    parse_v3_artifact_for_parity(&bridge_intent_bytes, V3Schema::RepairIntent)
        .expect("schema-valid recovery bridge intent");
    let bridge_intent_one_receipt = bridge_journal
        .append_and_sync(&bridge_intent_bytes)
        .expect("bridge row-1 intent append")
        .to_embedded_value();

    let completion_root = &catalog["schemas"][V3Schema::RepairCompletion.version()]["schema"];
    let mut bridge_completion = build_required_fields(
        completion_root,
        completion_root,
        None,
        "recovery-bridge-completion",
    );
    fix_semantics(&mut bridge_completion);
    let completion_bytes = canonical(&bridge_completion);
    parse_v3_artifact_for_parity(&completion_bytes, V3Schema::RepairCompletion)
        .expect("schema-valid recovery bridge completion");
    let bridge_completion_receipt = bridge_journal
        .append_and_sync(&completion_bytes)
        .expect("bridge completion append")
        .to_embedded_value();
    let bridge_intent_n_receipt = bridge_journal
        .append_and_sync(&bridge_intent_bytes)
        .expect("bridge row-N intent append")
        .to_embedded_value();
    let bridge_recipe = bridge_intent["targetIdentity"]["effectAuditAppendRecipe"].clone();
    let effect_expectation = json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": "JournalAppendExpectation",
        "journalId": AUDIT_JOURNAL_ID,
        "payloadSchemaVersion": bridge_recipe["payloadSchemaVersion"],
        "payloadBytes": bridge_recipe["payloadBytes"],
        "priorReceipt": bridge_intent_n_receipt,
        "genesisJournal": false,
        "priorHead": journal_head_from_receipt(&bridge_intent_n_receipt),
    });
    let intent_one_bytes = bytes_value(
        &bridge_intent_bytes,
        "chaos.aimock-recovery-nested/v1",
        "CanonicalBytes",
    );
    let row_one_expectation = json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": "JournalAppendExpectation",
        "journalId": AUDIT_JOURNAL_ID,
        "payloadSchemaVersion": V3Schema::RepairIntent.version(),
        "payloadBytes": intent_one_bytes,
        "priorReceipt": bridge_plan_receipt,
        "genesisJournal": false,
        "priorHead": journal_head_from_receipt(&bridge_plan_receipt),
    });
    let intent_n_bytes = bytes_value(
        &bridge_intent_bytes,
        "chaos.aimock-recovery-nested/v1",
        "CanonicalBytes",
    );
    let row_n_expectation = json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": "JournalAppendExpectation",
        "journalId": AUDIT_JOURNAL_ID,
        "payloadSchemaVersion": V3Schema::RepairIntent.version(),
        "payloadBytes": intent_n_bytes,
        "priorReceipt": bridge_completion_receipt,
        "genesisJournal": false,
        "priorHead": journal_head_from_receipt(&bridge_completion_receipt),
    });
    let mut recovery_bridge_receipts = vec![
        bridge_plan_receipt.clone(),
        bridge_intent_one_receipt.clone(),
        bridge_completion_receipt.clone(),
        bridge_intent_n_receipt.clone(),
    ];
    let recovery_bridge_vectors = vec![
        json!({
            "schemaVersion": "chaos.test-only.aimock-recovery-bridge-vector/v1",
            "tag": "RecoveryBridgeVector",
            "targetSchemaVersion": V3Schema::RepairIntent.version(),
            "armIdentifier": "effect-recipe-current-intent-materialization",
            "bridgeKind": "EffectRecipeMaterialization",
            "recipe": bridge_recipe,
            "actualCurrentIntentReceipt": bridge_intent_n_receipt,
            "postHocMaterializedExpectation": effect_expectation,
        }),
        json!({
            "schemaVersion": "chaos.test-only.aimock-recovery-bridge-vector/v1",
            "tag": "RecoveryBridgeVector",
            "targetSchemaVersion": V3Schema::RepairIntent.version(),
            "armIdentifier": "plan-receipt-to-row-1-intent",
            "bridgeKind": "PrivateIntentSequenceRow1",
            "predecessorReceipt": bridge_plan_receipt,
            "actualIntentReceipt": bridge_intent_one_receipt,
            "postHocMaterializedExpectation": row_one_expectation,
        }),
        json!({
            "schemaVersion": "chaos.test-only.aimock-recovery-bridge-vector/v1",
            "tag": "RecoveryBridgeVector",
            "targetSchemaVersion": V3Schema::RepairIntent.version(),
            "armIdentifier": "prior-completion-to-row-n-intent",
            "bridgeKind": "PrivateIntentSequenceRowN",
            "predecessorReceipt": bridge_completion_receipt,
            "actualIntentReceipt": bridge_intent_n_receipt,
            "postHocMaterializedExpectation": row_n_expectation,
        }),
    ];

    let mut representative_plan = recovery_plan_payload
        .clone()
        .expect("actual recovery plan payload");
    for (field, journal) in [
        ("preRecoveryAuthorityHead", AUTHORITY_JOURNAL_ID),
        ("preRecoveryEpisodesHead", EPISODE_JOURNAL_ID),
        ("preRecoveryCommandsHead", COMMAND_JOURNAL_ID),
        ("preRecoveryAuditHead", AUDIT_JOURNAL_ID),
    ] {
        representative_plan[field] =
            journal_head_from_receipt(priors.get(journal).expect("representative prior head"));
    }
    let representative_heads = [
        representative_plan["preRecoveryEpisodesHead"].clone(),
        representative_plan["preRecoveryCommandsHead"].clone(),
        representative_plan["preRecoveryAuditHead"].clone(),
    ];
    let representative_generation = representative_plan["volumeGeneration"]
        .as_str()
        .unwrap()
        .to_owned();
    let representative_volume_head = representative_plan["volumeEnrollmentHeadDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let representative_scope = PreRecoveryInventoryScopeForParity {
        volume_generation: &representative_generation,
        volume_enrollment_head_digest: &representative_volume_head,
        pre_recovery_heads: &representative_heads,
    };
    let mut representative_content_scan = PreRecoveryInventoryContentScanBudgetForParity::default();
    let representative_immutable = build_representative_physical_inventory(
        PreRecoveryInventoryCategoryForParity::ImmutableBundles,
        &representative_scope,
        plan_root,
        &root.0,
        &mut filesystem_identities,
        &mut representative_content_scan,
        8,
    );
    let representative_ingress = build_representative_physical_inventory(
        PreRecoveryInventoryCategoryForParity::IngressBodies,
        &representative_scope,
        plan_root,
        &root.0,
        &mut filesystem_identities,
        &mut representative_content_scan,
        8,
    );
    let build_representative_journal = |category: PreRecoveryInventoryCategoryForParity,
                                        journal_id: &str| {
        let owned = actual["chain"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["journalId"] == journal_id)
            .take(8)
            .map(|entry| {
                (
                    entry["receipt"].clone(),
                    BASE64
                        .decode(entry["payloadBytes"]["bytesBase64"].as_str().unwrap())
                        .unwrap(),
                    BASE64
                        .decode(entry["framedBytes"]["bytesBase64"].as_str().unwrap())
                        .unwrap(),
                )
            })
            .collect::<Vec<_>>();
        let replay = owned
            .iter()
            .map(
                |(receipt, payload_bytes, framed_bytes)| RetainedStoreReplayEntryForParity {
                    receipt,
                    payload_bytes,
                    framed_bytes,
                },
            )
            .collect::<Vec<_>>();
        let positions = owned
            .iter()
            .map(|(receipt, _, _)| receipt["sequence"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        let position_refs = positions.iter().map(String::as_str).collect::<Vec<_>>();
        build_pre_recovery_journal_inventory_root_for_parity(
            category,
            &representative_scope,
            &replay,
            &position_refs,
        )
        .expect("representative journal pre-recovery inventory")
    };
    let representative_closures = build_representative_journal(
        PreRecoveryInventoryCategoryForParity::HandlerClosures,
        AUDIT_JOURNAL_ID,
    );
    let representative_boundaries = build_representative_journal(
        PreRecoveryInventoryCategoryForParity::EpisodeBoundaries,
        EPISODE_JOURNAL_ID,
    );
    for (preimage_field, root_field, built) in [
        (
            "preRecoveryImmutableBundlesInventory",
            "preRecoveryImmutableBundleInventoryRoot",
            representative_immutable,
        ),
        (
            "preRecoveryIngressBodiesInventory",
            "preRecoveryIngressBodyInventoryRoot",
            representative_ingress,
        ),
        (
            "preRecoveryHandlerClosuresInventory",
            "preRecoveryHandlerClosureInventoryRoot",
            representative_closures,
        ),
        (
            "preRecoveryEpisodeBoundariesInventory",
            "preRecoveryEpisodeBoundaryInventoryRoot",
            representative_boundaries,
        ),
    ] {
        representative_plan[preimage_field] = built.preimage;
        representative_plan[root_field] = Value::String(built.root_digest);
    }
    let representative_plan_bytes = canonical(&representative_plan);
    parse_v3_artifact_for_parity(&representative_plan_bytes, V3Schema::RecoveryPlan)
        .expect("representative embedded-preimage recovery plan");
    let mut portable_representative_plan = representative_plan.clone();
    project_portable_pre_recovery_plan(&mut portable_representative_plan);
    recompute_normalized_digests(&mut portable_representative_plan);
    let portable_representative_plan_bytes = canonical(&portable_representative_plan);
    parse_v3_artifact_for_parity(&portable_representative_plan_bytes, V3Schema::RecoveryPlan)
        .expect("portable representative embedded-preimage recovery plan");
    let representative_plan_locator = bridge_journal
        .append_and_sync(&portable_representative_plan_bytes)
        .expect("representative historical plan append")
        .to_embedded_value();
    recovery_bridge_receipts.push(representative_plan_locator.clone());
    let representative_measurements = [
        (
            "ImmutableBundles",
            &portable_representative_plan["preRecoveryImmutableBundlesInventory"],
        ),
        (
            "IngressBodies",
            &portable_representative_plan["preRecoveryIngressBodiesInventory"],
        ),
        (
            "HandlerClosures",
            &portable_representative_plan["preRecoveryHandlerClosuresInventory"],
        ),
        (
            "EpisodeBoundaries",
            &portable_representative_plan["preRecoveryEpisodeBoundariesInventory"],
        ),
    ]
    .into_iter()
    .map(|(category, preimage)| {
        let item_lengths = preimage["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| canonical(item).len())
            .collect::<Vec<_>>();
        json!({
            "category": category,
            "canonicalPreimageBytes": canonical(preimage).len().to_string(),
            "itemCount": item_lengths.len().to_string(),
            "maxCanonicalItemBytes": item_lengths.into_iter().max().unwrap_or(0).to_string(),
        })
    })
    .collect::<Vec<_>>();
    let representative_total = representative_measurements
        .iter()
        .map(|measurement| {
            measurement["canonicalPreimageBytes"]
                .as_str()
                .unwrap()
                .parse::<usize>()
                .unwrap()
        })
        .sum::<usize>();
    let physical_content = [
        (
            "CommandBundles",
            &portable_representative_plan["preRecoveryImmutableBundlesInventory"],
        ),
        (
            "IngressBodies",
            &portable_representative_plan["preRecoveryIngressBodiesInventory"],
        ),
    ]
    .into_iter()
    .map(|(category, preimage)| {
        let sizes = preimage["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| {
                item["contentIdentity"]["byteLength"]
                    .as_str()
                    .unwrap()
                    .parse::<usize>()
                    .unwrap()
            })
            .collect::<Vec<_>>();
        json!({
            "category": category,
            "fileCount": sizes.len().to_string(),
            "totalContentBytes": sizes.iter().sum::<usize>().to_string(),
            "maxFileBytes": sizes.into_iter().max().unwrap_or(0).to_string(),
        })
    })
    .collect::<Vec<_>>();
    let total_physical_content = physical_content
        .iter()
        .map(|measurement| {
            measurement["totalContentBytes"]
                .as_str()
                .unwrap()
                .parse::<usize>()
                .unwrap()
        })
        .sum::<usize>();
    let representative_measurement_vector = json!({
        "schemaVersion": "chaos.test-only.aimock-pre-recovery-inventory-measurements/v1",
        "tag": "PreRecoveryInventoryMeasurements",
        "categories": representative_measurements,
        "totalCanonicalPreimageBytes": representative_total.to_string(),
        "selectedMaximumBytes": MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES.to_string(),
        "selectedHeadroomBytes": (MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES - representative_total).to_string(),
        "physicalContent": physical_content,
        "totalPhysicalContentBytes": total_physical_content.to_string(),
        "selectedContentScanMaximumBytes": MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES.to_string(),
    });
    let historical_preimage_vector = json!({
        "schemaVersion": "chaos.test-only.aimock-historical-pre-recovery-inventory/v1",
        "tag": "HistoricalPreRecoveryInventoryDurabilityVector",
        "historicalPlanLocator": representative_plan_locator,
        "historicalPlanBytes": bytes_value(
            &portable_representative_plan_bytes,
            "chaos.aimock-recovery-nested/v1",
            "CanonicalBytes",
        ),
        "historicalRoots": {
            "ImmutableBundles": portable_representative_plan["preRecoveryImmutableBundleInventoryRoot"],
            "IngressBodies": portable_representative_plan["preRecoveryIngressBodyInventoryRoot"],
            "HandlerClosures": portable_representative_plan["preRecoveryHandlerClosureInventoryRoot"],
            "EpisodeBoundaries": portable_representative_plan["preRecoveryEpisodeBoundaryInventoryRoot"],
        },
        "hypotheticalCurrentPhysicalStateMutation": {
            "mutation": "ReplaceCurrentEntryAfterHistoricalPlan",
            "replacementContentSha256": digest(b"hypothetical-current-state-only"),
        },
        "claimClass": "SchemaCorpusDurabilityOnly",
    });

    let actual_schema_versions = actual["chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["payloadSchemaVersion"].as_str().unwrap())
        .collect::<BTreeSet<_>>();
    let mut declared_roles = BTreeMap::new();
    refresh_declared_roles(&filesystem_identities, &mut declared_roles);
    for id in ids {
        let metadata = std::fs::metadata(&journals[id].0).unwrap();
        declared_roles.insert(
            (metadata.dev().to_string(), metadata.ino().to_string()),
            format!("journal:{id}"),
        );
    }
    let bridge_metadata = std::fs::metadata(&bridge_path).expect("bridge journal metadata");
    declared_roles.insert(
        (
            bridge_metadata.dev().to_string(),
            bridge_metadata.ino().to_string(),
        ),
        "journal:recovery-bridge-audit".to_owned(),
    );
    let mut tuple_roles = BTreeMap::new();
    collect_roles(&actual, &mut tuple_roles, &declared_roles);
    for vector in &recovery_bridge_vectors {
        collect_roles(vector, &mut tuple_roles, &declared_roles);
    }
    collect_roles(&representative_plan, &mut tuple_roles, &declared_roles);
    collect_roles(
        &historical_preimage_vector,
        &mut tuple_roles,
        &declared_roles,
    );
    for schema in all_versions
        .iter()
        .copied()
        .filter(|schema| !actual_schema_versions.contains(schema.version()))
    {
        let root_schema = &catalog["schemas"][schema.version()]["schema"];
        let mut value = sample(
            root_schema,
            root_schema,
            None,
            &format!("fixed-schema:{}", schema.version()),
        );
        prepare_fixed_schema_sample(schema, &mut value);
        fix_semantics(&mut value);
        replace_unbacked_receipts(
            &mut value,
            &journal_identities,
            priors.get(AUTHORITY_JOURNAL_ID),
        );
        materialize_filesystem_identities(&mut value, &root.0, &mut filesystem_identities);
        fix_semantics(&mut value);
        bind_journal_heads_to_receipts(&mut value, &priors);
        bind_real_journal_heads(&mut value, &journal_identities);
        refresh_declared_roles(&filesystem_identities, &mut declared_roles);
        collect_roles(&value, &mut tuple_roles, &declared_roles);
    }
    for id in ids {
        let meta = std::fs::metadata(&journals[id].0).unwrap();
        #[cfg(unix)]
        {
            let tuple = (meta.dev().to_string(), meta.ino().to_string());
            let role = format!("journal:{id}");
            if let Some(existing) = tuple_roles.insert(tuple, role.clone()) {
                assert_eq!(existing, role);
            }
        }
    }
    let role_set: BTreeSet<String> = tuple_roles.values().cloned().collect();
    assert_eq!(
        role_set.len(),
        tuple_roles.len(),
        "one semantic role per actual tuple: {tuple_roles:?}"
    );
    let mut sorted: Vec<String> = role_set.into_iter().collect();
    sorted.sort_by_key(|role| canonical(&json!({"semanticRole":role})));
    let slots: BTreeMap<String, String> = sorted
        .iter()
        .enumerate()
        .map(|(index, role)| (role.clone(), format!("slot-{index:08}")))
        .collect();
    let bindings:Vec<Value>=sorted.iter().map(|role|json!({"schemaVersion":"chaos.test-only.aimock-normalized-slot-binding/v1","tag":"NormalizedSlotBinding","semanticRole":role,"slot":slots[role]})).collect();
    let mut receipt_map = BTreeMap::new();
    let mut heads: BTreeMap<String, String> = ids
        .iter()
        .map(|id| (id.to_string(), ZERO_SHA256.to_owned()))
        .collect();
    let mut offsets: BTreeMap<String, u64> = ids.iter().map(|id| (id.to_string(), 0)).collect();
    let mut normalized_chain = Vec::new();
    let mut normalized_command_record_sha = None;
    let mut normalized_authority_digests: BTreeMap<String, String> = BTreeMap::new();
    let mut normalized_repair_completion_receipts = Vec::new();
    for entry in actual["chain"].as_array().unwrap() {
        let id = entry["journalId"].as_str().unwrap();
        let raw = BASE64
            .decode(entry["payloadBytes"]["bytesBase64"].as_str().unwrap())
            .unwrap();
        let original: Value = serde_json::from_slice(&raw).unwrap();
        let mut normalized_value = normalize(&original, &receipt_map, &tuple_roles, &slots);
        carry_normalized_command_record_join(
            &mut normalized_value,
            &mut normalized_command_record_sha,
        );
        bind_normalized_authority_digest_joins(
            &mut normalized_value,
            &normalized_authority_digests,
            &normalized_repair_completion_receipts,
        );
        recompute_normalized_digests(&mut normalized_value);
        if normalized_value
            .get("schemaVersion")
            .and_then(Value::as_str)
            == Some("chaos.aimock-authority-record/v1")
        {
            normalized_authority_digests.insert(
                normalized_value["recordKind"].as_str().unwrap().to_owned(),
                digest(
                    &BASE64
                        .decode(normalized_value["payloadBytesBase64"].as_str().unwrap())
                        .unwrap(),
                ),
            );
        }
        let payload = canonical(&normalized_value);
        let sequence = entry["receipt"]["sequence"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        let frame = encode_native_store_frame_v3(&payload, id, sequence, &heads[id]).unwrap();
        let frame_value: Value = serde_json::from_slice(&frame[..frame.len() - 1]).unwrap();
        let start = offsets[id];
        let end = start + frame.len() as u64;
        let file_role = format!("journal:{id}");
        let normalized_receipt = json!({"schemaVersion":"chaos.test-only.aimock-normalized-store-append-receipt/v1","tag":"NormalizedStoreAppendReceipt","journalId":id,"fileSlot":kernel_slot(&file_role,&slots),"sequence":sequence.to_string(),"startOffset":start.to_string(),"endOffset":end.to_string(),"framedLength":frame.len().to_string(),"previousHeadDigest":heads[id],"payloadSha256":digest(&payload),"frameDigest":digest(&frame),"headDigest":frame_value["headDigest"]});
        receipt_map.insert(receipt_key(&entry["receipt"]), normalized_receipt.clone());
        if entry["payloadSchemaVersion"] == V3Schema::RepairCompletion.version() {
            normalized_repair_completion_receipts.push(normalized_receipt.clone());
        }
        heads.insert(
            id.to_owned(),
            frame_value["headDigest"].as_str().unwrap().to_owned(),
        );
        offsets.insert(id.to_owned(), end);
        let meta = json!({"schemaVersion":"chaos.test-only.aimock-normalized-file-metadata/v1","tag":"NormalizedFileMetadata","kernelSlot":kernel_slot(&file_role,&slots),"objectType":"RegularFile","requiredMode":"416","linkClass":"JournalSingleLink"});
        normalized_chain.push(json!({"schemaVersion":"chaos.test-only.aimock-normalized-production-chain-entry/v1","tag":"NormalizedProductionChainEntry","appendOrdinal":entry["appendOrdinal"],"journalId":id,"payloadSchemaVersion":entry["payloadSchemaVersion"],"frameSchemaVersion":"chaos.native-store-frame/v3","normalizedPayloadBytes":bytes_value(&payload,"chaos.test-only.aimock-normalized-canonical-bytes/v1","NormalizedCanonicalBytes"),"normalizedFramedBytes":bytes_value(&frame,"chaos.test-only.aimock-normalized-canonical-bytes/v1","NormalizedCanonicalBytes"),"normalizedPreview":{"schemaVersion":"chaos.test-only.aimock-normalized-store-append-preview/v1","tag":"NormalizedStoreAppendPreview","journalId":id,"fileSlot":kernel_slot(&file_role,&slots),"sequence":sequence.to_string(),"startOffset":start.to_string(),"endOffset":end.to_string(),"framedLength":frame.len().to_string(),"previousHeadDigest":normalized_receipt["previousHeadDigest"],"payloadSha256":normalized_receipt["payloadSha256"],"frameDigest":normalized_receipt["frameDigest"],"headDigest":normalized_receipt["headDigest"]},"normalizedReceipt":normalized_receipt,"descriptorFstatBefore":meta,"descriptorFstatAfter":meta,"reopenedFstat":meta}));
    }
    let bridge_role = "journal:recovery-bridge-audit";
    for receipt in &recovery_bridge_receipts {
        let normalized_receipt = json!({
            "schemaVersion": "chaos.test-only.aimock-normalized-store-append-receipt/v1",
            "tag": "NormalizedStoreAppendReceipt",
            "journalId": receipt["journalId"],
            "fileSlot": kernel_slot(bridge_role, &slots),
            "sequence": receipt["sequence"],
            "startOffset": receipt["startOffset"],
            "endOffset": receipt["endOffset"],
            "framedLength": receipt["framedLength"],
            "previousHeadDigest": receipt["previousHeadDigest"],
            "payloadSha256": receipt["payloadSha256"],
            "frameDigest": receipt["frameDigest"],
            "headDigest": receipt["headDigest"],
        });
        receipt_map.insert(receipt_key(receipt), normalized_receipt);
    }
    let recovery_root = &catalog["schemas"]["chaos.aimock-recovery-plan/v1"]["schema"];
    let mut fixed = Vec::<Value>::new();
    for name in [
        "RecoveryTarget",
        "RecoveryDisposition",
        "RecoveryOperation",
        "AuthorityPrerequisiteEvidence",
        "PreRecoveryInventoryRootPreimage",
        "InventoryItem",
    ] {
        let definition_root = if name == "RecoveryOperation" {
            &catalog["schemas"]["chaos.aimock-repair-intent/v1"]["schema"]
        } else if name == "InventoryItem" {
            &catalog["schemas"]["chaos.aimock-recovery-inventory/v1"]["schema"]
        } else {
            recovery_root
        };
        for (index, arm) in definition_root["$defs"][name]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
        {
            let mut value = sample(
                arm,
                definition_root,
                priors.get(AUTHORITY_JOURNAL_ID),
                &format!("{name}:{index}"),
            );
            fix_semantics(&mut value);
            replace_unbacked_receipts(
                &mut value,
                &journal_identities,
                priors.get(AUTHORITY_JOURNAL_ID),
            );
            materialize_filesystem_identities(&mut value, &root.0, &mut filesystem_identities);
            fix_semantics(&mut value);
            let input_name = format!("recovery-{name}-{index}");
            let (normative_schema, arm_identifier) = fixed_coverage_identity(&value, &input_name);
            let mut normalized = normalize(&value, &receipt_map, &tuple_roles, &slots);
            recompute_normalized_digests(&mut normalized);
            let bytes = canonical(&normalized);
            fixed.push(json!({"schemaVersion":"chaos.test-only.aimock-fixed-corpus-input/v1","tag":"FixedCorpusInput","inputName":input_name,"normativeSchemaVersion":normative_schema,"armIdentifier":arm_identifier,"exactBytes":bytes_value(&bytes,"chaos.test-only.aimock-normalized-canonical-bytes/v1","NormalizedCanonicalBytes")}));
        }
    }
    for vector in recovery_bridge_vectors {
        let name = format!(
            "recovery-bridge-{}",
            vector["armIdentifier"].as_str().expect("bridge identifier")
        );
        let (normative_schema, arm_identifier) = fixed_coverage_identity(&vector, &name);
        let mut normalized = normalize(&vector, &receipt_map, &tuple_roles, &slots);
        recompute_normalized_digests(&mut normalized);
        let bytes = canonical(&normalized);
        fixed.push(json!({
            "schemaVersion": "chaos.test-only.aimock-fixed-corpus-input/v1",
            "tag": "FixedCorpusInput",
            "inputName": name,
            "normativeSchemaVersion": normative_schema,
            "armIdentifier": arm_identifier,
            "exactBytes": bytes_value(
                &bytes,
                "chaos.test-only.aimock-normalized-canonical-bytes/v1",
                "NormalizedCanonicalBytes",
            ),
        }));
    }
    let authority = AuthorityEvidence {
        receipts: authority_receipts.clone(),
        digests: authority_digests.clone(),
        payloads: authority_payloads.clone(),
    };
    let recovery = RecoveryEvidence {
        plan_receipt: recovery_plan_receipt.clone(),
        completion_receipts: repair_completion_receipts.clone(),
        inventory_receipts: inventory_receipts.clone(),
    };
    let mut lease_priors = priors.clone();
    lease_priors.insert(
        AUTHORITY_JOURNAL_ID,
        authority_receipts["AuthorityReadiness"].clone(),
    );
    let lease_inputs = AuthorityRecordBuildInputs {
        priors: &lease_priors,
        catalog,
        journal_identities: &journal_identities,
        root: &root.0,
        authority: &authority,
        recovery: &recovery,
    };
    let lease_record = build_explicit_authority_record(
        FRESHNESS_LEASE_RECORD_SPEC,
        &mut filesystem_identities,
        &lease_inputs,
    );
    parse_v3_artifact_for_parity(&canonical(&lease_record), V3Schema::AuthorityRecord)
        .expect("freshness lease authority-record mapping");
    let runner_root = &catalog["schemas"][V3Schema::RunnerEvent.version()]["schema"];
    let mut lease_event =
        build_required_fields(runner_root, runner_root, None, "freshness-lease-event");
    for field in [
        "payloadEncoding",
        "payloadSchemaVersion",
        "payloadTag",
        "payloadBytesBase64",
        "payloadByteLength",
        "payloadSha256",
    ] {
        lease_event[field] = lease_record[field].clone();
    }
    lease_event["eventKind"] = Value::String("FreshnessLeaseDelivery".to_owned());
    parse_v3_artifact_for_parity(&canonical(&lease_event), V3Schema::RunnerEvent)
        .expect("freshness lease runner-event mapping");
    let fixed_regular_metadata =
        metadata(&std::fs::metadata(&journals[AUTHORITY_JOURNAL_ID].0).unwrap());
    let mut add_fixed = |name: String, mut value: Value| {
        fix_semantics(&mut value);
        replace_unbacked_receipts(
            &mut value,
            &journal_identities,
            priors.get(AUTHORITY_JOURNAL_ID),
        );
        replace_unplanned_file_metadata(
            &mut value,
            &tuple_roles,
            &fixed_regular_metadata,
            &filesystem_identities,
        );
        fix_semantics(&mut value);
        bind_journal_heads_to_receipts(&mut value, &priors);
        bind_real_journal_heads(&mut value, &journal_identities);
        let (normative_schema, arm_identifier) = fixed_coverage_identity(&value, &name);
        let mut normalized = normalize(&value, &receipt_map, &tuple_roles, &slots);
        recompute_normalized_digests(&mut normalized);
        let bytes = canonical(&normalized);
        fixed.push(json!({"schemaVersion":"chaos.test-only.aimock-fixed-corpus-input/v1","tag":"FixedCorpusInput","inputName":name,"normativeSchemaVersion":normative_schema,"armIdentifier":arm_identifier,"exactBytes":bytes_value(&bytes,"chaos.test-only.aimock-normalized-canonical-bytes/v1","NormalizedCanonicalBytes")}));
    };
    add_fixed(
        "pre-recovery-representative-plan".to_owned(),
        representative_plan.clone(),
    );
    add_fixed(
        "pre-recovery-historical-plan-durability".to_owned(),
        historical_preimage_vector,
    );
    add_fixed(
        "pre-recovery-inventory-measurements".to_owned(),
        representative_measurement_vector,
    );
    for schema in all_versions
        .iter()
        .copied()
        .filter(|schema| !actual_schema_versions.contains(schema.version()))
    {
        let root_schema = &catalog["schemas"][schema.version()]["schema"];
        let mut value = sample(
            root_schema,
            root_schema,
            None,
            &format!("fixed-schema:{}", schema.version()),
        );
        prepare_fixed_schema_sample(schema, &mut value);
        add_fixed(
            format!(
                "schema-{}",
                schema.version().replace("chaos.", "").replace('/', "-")
            ),
            value,
        );
    }
    let action_root = &catalog["schemas"]["chaos.action-identity/v3"]["schema"];
    let mut signed_action = sample(
        &action_root["oneOf"][0],
        action_root,
        None,
        "deterministic-signed-action",
    );
    fix_semantics(&mut signed_action);
    let action_bytes = canonical(&signed_action);
    let signing_key = SigningKey::from_bytes(&[1u8; 32]);
    let public = signing_key.verifying_key().to_bytes();
    let mut spki = hex::decode("302a300506032b6570032100").unwrap();
    spki.extend_from_slice(&public);
    let mut envelope = json!({"schemaVersion":"chaos.signed-control-envelope/v3","protocolVersion":3,"payloadType":"action-identity","signerRole":"controller","signerKeyId":"deterministic-controller","signerSpkiSha256":digest(&spki),"payloadBase64":b64(&action_bytes),"payloadSha256":digest(&action_bytes),"signatureBase64":""});
    let preimage = signed_control_preimage_v3(&envelope, &action_bytes).unwrap();
    envelope["signatureBase64"] = Value::String(b64(&signing_key.sign(&preimage).to_bytes()));
    let envelope_bytes = canonical(&envelope);
    let supplied = deterministic_supplied_keys();
    verify_signed_control_envelope_v3_against_supplied_keys(
        &envelope_bytes,
        V3Schema::ActionIdentity,
        &supplied,
    )
    .expect("deterministic corpus signature");
    add_fixed("real-signature-action-envelope".to_owned(), envelope);
    add_fixed(
        "real-signature-supplied-public-keys".to_owned(),
        serde_json::to_value(&supplied).unwrap(),
    );
    add_fixed(
        "real-signature-freshness-lease-delivery".to_owned(),
        lease_event,
    );
    add_fixed(
        "real-signature-freshness-lease-admitted".to_owned(),
        lease_record,
    );
    let held_entry = find_entry("chaos.aimock-held/v3");
    let held_bytes = entry_payload(held_entry);
    let held_value: Value = serde_json::from_slice(&held_bytes).unwrap();
    let p0_actual = find_entry("chaos.aimock-command-prepared/v1");
    let p0_value: Value = serde_json::from_slice(&entry_payload(p0_actual)).unwrap();
    let command_bundle_bytes = BASE64
        .decode(
            p0_value["armT0PublicationReceipt"]["bundleBytes"]["bytesBase64"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    let command_bundle: Value = serde_json::from_slice(&command_bundle_bytes).unwrap();
    let freshness_bytes = BASE64
        .decode(
            command_bundle["freshnessLeaseEnvelopeBase64"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    let action_payload: Value = serde_json::from_slice(
        &BASE64
            .decode(command_bundle["actionIdentityBase64"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    let freshness_signed: Value = serde_json::from_slice(&freshness_bytes).unwrap();
    let freshness_payload: Value = serde_json::from_slice(
        &BASE64
            .decode(freshness_signed["payloadBase64"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    let death_root = &catalog["schemas"][V3Schema::ClientDeathEnvelope.version()]["schema"];
    let death_signed_root =
        &catalog["schemas"][V3Schema::ClientDeathEnvelopeSigned.version()]["schema"];
    let proof_root = &catalog["schemas"][V3Schema::DeathProof.version()]["schema"];
    let death_outer_root = &catalog["schemas"][V3Schema::ClientDeathAttested.version()]["schema"];
    let mut signed_deaths = Vec::new();
    for attempt in 0..=2 {
        let mut death = build_required_fields(
            death_root,
            death_root,
            Some(&held_entry["receipt"]),
            &format!("real-death-attempt-{attempt}"),
        );
        death["attempt"] = json!(attempt);
        replace_unbacked_receipts(
            &mut death,
            &journal_identities,
            priors.get(EPISODE_JOURNAL_ID),
        );
        bind_journal_heads_to_receipts(&mut death, &priors);
        copy_matching_fields(&held_value, &mut death);
        for (death_field, freshness_field) in [
            ("campaignId", "campaignId"),
            ("scenarioId", "scenarioId"),
            ("universe", "universe"),
            ("receiverEnrollmentDigest", "receiverEnrollmentDigest"),
            ("processActivationDigest", "processActivationDigest"),
            ("admissionHeadDigest", "signingAdmissionHeadDigest"),
            ("volumeEnrollmentHeadDigest", "volumeEnrollmentHeadDigest"),
        ] {
            death[death_field] = freshness_payload[freshness_field].clone();
        }
        if attempt > 0 {
            death["lockedProviderIdentityDigest"] =
                held_value["providerRequestIdentitySha256"].clone();
        }
        for field in [
            "campaignId",
            "scenarioId",
            "universe",
            "episode",
            "actionId",
            "receiverEnrollmentDigest",
            "processActivationDigest",
            "volumeEnrollmentHeadDigest",
        ] {
            death[field] = action_payload[field].clone();
        }
        death["expectedPriorState"] = Value::String("Held".to_owned());
        death["expectedPriorStoreReceipt"] = held_entry["receipt"].clone();
        fix_semantics(&mut death);
        let death_bytes = canonical(&death);
        let mut signed = build_required_fields(
            death_signed_root,
            death_signed_root,
            None,
            &format!("signed-death-{attempt}"),
        );
        signed["payloadBase64"] = Value::String(b64(&death_bytes));
        signed["payloadSha256"] = Value::String(digest(&death_bytes));
        recompute_normalized_digests(&mut signed);
        let signed_bytes = canonical(&signed);
        verify_client_death_envelope_signed_against_supplied_keys(&signed_bytes, &supplied)
            .unwrap_or_else(|error| {
                panic!("real deterministic client-death signature attempt {attempt}: {error}")
            });
        for field in [
            "signerRole",
            "signerKeyId",
            "signerSpkiSha256",
            "payloadSha256",
            "signatureBase64",
        ] {
            let mut changed = signed.clone();
            changed[field] = if field.ends_with("Sha256") {
                Value::String(digest(format!("wrong-{field}").as_bytes()))
            } else if field.ends_with("Base64") {
                Value::String(b64(&[0u8; 64]))
            } else {
                Value::String(format!("wrong-{field}"))
            };
            assert!(
                verify_client_death_envelope_signed_against_supplied_keys(
                    &canonical(&changed),
                    &supplied
                )
                .is_err(),
                "death attempt {attempt} {field}"
            );
        }
        let mut stale = signed.clone();
        let mut changed_death = death.clone();
        changed_death["eventId"] = Value::String(format!("changed-death-{attempt}"));
        let changed_bytes = canonical(&changed_death);
        stale["payloadBase64"] = Value::String(b64(&changed_bytes));
        stale["payloadSha256"] = Value::String(digest(&changed_bytes));
        assert!(
            verify_client_death_envelope_signed_against_supplied_keys(
                &canonical(&stale),
                &supplied
            )
            .is_err()
        );
        let (_, _, wrong_domain_signature) = domain_signature(
            "host-witness",
            "cortexkit-chaos-aimock-client-death-envelope/wrong",
            &death_bytes,
        );
        let mut wrong_domain = signed.clone();
        wrong_domain["signatureBase64"] = Value::String(wrong_domain_signature);
        assert!(
            verify_client_death_envelope_signed_against_supplied_keys(
                &canonical(&wrong_domain),
                &supplied
            )
            .is_err()
        );
        let mut proof = build_required_fields(
            proof_root,
            proof_root,
            Some(&held_entry["receipt"]),
            &format!("death-proof-attempt-{attempt}"),
        );
        replace_unbacked_receipts(
            &mut proof,
            &journal_identities,
            priors.get(EPISODE_JOURNAL_ID),
        );
        bind_journal_heads_to_receipts(&mut proof, &priors);
        copy_matching_fields(&death, &mut proof["proofPayload"]);
        proof["proofPayload"]["deathEnvelopeSha256"] = Value::String(digest(&signed_bytes));
        proof["proofPayload"]["freshnessLeaseEnvelopeSha256"] =
            Value::String(digest(&freshness_bytes));
        fix_semantics(&mut proof);
        let proof_bytes = canonical(&proof);
        let mut outer = build_required_fields(
            death_outer_root,
            death_outer_root,
            Some(&held_entry["receipt"]),
            &format!("death-outer-attempt-{attempt}"),
        );
        copy_matching_fields(&death, &mut outer);
        outer["deathEnvelopeBytesBase64"] = Value::String(b64(&signed_bytes));
        outer["deathEnvelopeSha256"] = Value::String(digest(&signed_bytes));
        outer["aimockDeathProofBytesBase64"] = Value::String(b64(&proof_bytes));
        outer["aimockDeathProofSha256"] = Value::String(digest(&proof_bytes));
        outer["freshnessLeaseEnvelopeBytesBase64"] = Value::String(b64(&freshness_bytes));
        outer["freshnessLeaseEnvelopeSha256"] = Value::String(digest(&freshness_bytes));
        fix_semantics(&mut outer);
        let outer_bytes = canonical(&outer);
        verify_client_death_attested_against_supplied_keys(&outer_bytes, &supplied)
            .expect("real deterministic ClientDeathAttested evidence");
        for field in outer.as_object().unwrap().keys() {
            let mut changed = outer.clone();
            changed[field] = if changed[field].is_string() {
                Value::String(format!("wrong-{field}"))
            } else if changed[field].is_number() {
                json!(99)
            } else {
                Value::Null
            };
            assert!(
                verify_client_death_attested_against_supplied_keys(&canonical(&changed), &supplied)
                    .is_err(),
                "outer death attempt {attempt} field {field}"
            );
        }
        add_fixed(
            format!("real-signature-client-death-attested-attempt-{attempt}"),
            outer,
        );
        signed_deaths.push((death, signed_bytes, proof_bytes));
    }
    let (death_attempt1, death_attempt1_envelope, proof_bytes) = &signed_deaths[1];
    let replacement_root =
        &catalog["schemas"][V3Schema::ClientReplacementEligibility.version()]["schema"];
    let mut replacement = build_required_fields(
        replacement_root,
        replacement_root,
        Some(&held_entry["receipt"]),
        "real-replacement-eligibility",
    );
    replace_unbacked_receipts(
        &mut replacement,
        &journal_identities,
        priors.get(EPISODE_JOURNAL_ID),
    );
    bind_journal_heads_to_receipts(&mut replacement, &priors);
    copy_matching_fields(death_attempt1, &mut replacement);
    replacement["newClientRef"] = Value::String(format!(
        "{}-replacement",
        death_attempt1["clientRef"].as_str().unwrap()
    ));
    replacement["newProcessRef"] = Value::String(format!(
        "{}-replacement",
        death_attempt1["processRef"].as_str().unwrap()
    ));
    replacement["newClientIncarnationRef"] = Value::String(format!(
        "{}-replacement",
        death_attempt1["clientIncarnationRef"].as_str().unwrap()
    ));
    replacement["clientBindingId"] = Value::String(format!(
        "{}-replacement",
        death_attempt1["clientBindingId"].as_str().unwrap()
    ));
    replacement["newClientHostPid"] = json!(death_attempt1["clientHostPid"].as_u64().unwrap() + 1);
    replacement["newClientHostStart"] = Value::String(
        (death_attempt1["clientHostStart"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            + 1)
        .to_string(),
    );
    replacement["attempt"] = json!(2);
    replacement["providerRequestIdentitySha256"] =
        death_attempt1["lockedProviderIdentityDigest"].clone();
    replacement["executorTerm"] = action_payload["executorTerm"].clone();
    replacement["phaseAdmissionSha256"] = action_payload["phaseAdmissionSha256"].clone();
    replacement["attempt1DeathEnvelopeBytesBase64"] = Value::String(b64(death_attempt1_envelope));
    replacement["attempt1DeathEnvelopeSha256"] = Value::String(digest(death_attempt1_envelope));
    replacement["attempt1DeathProofBytesBase64"] = Value::String(b64(proof_bytes));
    replacement["attempt1DeathProofSha256"] = Value::String(digest(proof_bytes));
    replacement["attempt1DeathReceipt"] =
        find_entry("chaos.aimock-abandoned/v3")["receipt"].clone();
    replacement["priorState"] = Value::String("Held".to_owned());
    replacement["priorPayloadBytesBase64"] = Value::String(b64(&held_bytes));
    replacement["priorPayloadSha256"] = Value::String(digest(&held_bytes));
    replacement["priorStateReceipt"] = held_entry["receipt"].clone();
    for field in [
        "armCommandBundleSha256",
        "armT0PublicationReceipt",
        "responseScriptSha256",
        "responseScriptByteLength",
        "responseStatus",
        "responseContentType",
    ] {
        replacement[field] = p0_value[field].clone();
    }
    replacement["freshnessLeaseEnvelopeBytesBase64"] = Value::String(b64(&freshness_bytes));
    replacement["freshnessLeaseEnvelopeSha256"] = Value::String(digest(&freshness_bytes));
    fix_semantics(&mut replacement);
    let replacement_bytes = canonical(&replacement);
    let single_root = &catalog["schemas"][V3Schema::SingleSignerEnvelope.version()]["schema"];
    let mut replacement_envelope =
        build_required_fields(single_root, single_root, None, "real-replacement-envelope");
    replacement_envelope["innerPayloadSchemaVersion"] =
        Value::String(V3Schema::ClientReplacementEligibility.version().to_owned());
    replacement_envelope["innerPayloadTag"] =
        Value::String("ClientReplacementEligibility".to_owned());
    replacement_envelope["signerRole"] = Value::String("host-witness".to_owned());
    replacement_envelope["payloadBase64"] = Value::String(b64(&replacement_bytes));
    replacement_envelope["payloadSha256"] = Value::String(digest(&replacement_bytes));
    recompute_normalized_digests(&mut replacement_envelope);
    let replacement_envelope_bytes = canonical(&replacement_envelope);
    verify_client_replacement_eligibility_against_supplied_keys(
        &replacement_envelope_bytes,
        &supplied,
    )
    .expect("real deterministic replacement signature");
    for (new_field, old_field) in [
        ("newClientRef", "clientRef"),
        ("newProcessRef", "processRef"),
        ("newClientIncarnationRef", "clientIncarnationRef"),
        ("clientBindingId", "clientBindingId"),
    ] {
        let mut changed = replacement.clone();
        changed[new_field] = death_attempt1[old_field].clone();
        let payload = canonical(&changed);
        let mut signed = replacement_envelope.clone();
        signed["payloadBase64"] = Value::String(b64(&payload));
        signed["payloadSha256"] = Value::String(digest(&payload));
        recompute_normalized_digests(&mut signed);
        assert!(
            verify_client_replacement_eligibility_against_supplied_keys(
                &canonical(&signed),
                &supplied
            )
            .is_err(),
            "replacement {new_field} equality must reject"
        );
    }
    let mut same_host = replacement.clone();
    same_host["newClientHostPid"] = death_attempt1["clientHostPid"].clone();
    same_host["newClientHostStart"] = death_attempt1["clientHostStart"].clone();
    let payload = canonical(&same_host);
    let mut signed = replacement_envelope.clone();
    signed["payloadBase64"] = Value::String(b64(&payload));
    signed["payloadSha256"] = Value::String(digest(&payload));
    recompute_normalized_digests(&mut signed);
    assert!(
        verify_client_replacement_eligibility_against_supplied_keys(&canonical(&signed), &supplied)
            .is_err(),
        "replacement host pair equality must reject"
    );
    for field in [
        "campaignId",
        "scenarioId",
        "universe",
        "episode",
        "actionId",
        "receiverEnrollmentDigest",
        "processActivationDigest",
        "admissionHeadDigest",
        "volumeEnrollmentHeadDigest",
        "providerRequestIdentitySha256",
        "priorState",
        "priorStateReceipt",
        "armCommandBundleSha256",
        "responseScriptSha256",
        "responseScriptByteLength",
        "responseStatus",
        "responseContentType",
        "freshnessLeaseEnvelopeSha256",
        "executorTerm",
        "phaseAdmissionSha256",
    ] {
        let mut changed = replacement.clone();
        let value = &changed[field];
        changed[field] = if field == "priorState" {
            Value::String("ReleaseAuthorized".to_owned())
        } else if let Some(number) = value.as_u64() {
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
            let mut object = value.clone();
            object["headDigest"] = Value::String("1".repeat(64));
            object
        };
        let changed_bytes = canonical(&changed);
        let mut signed = replacement_envelope.clone();
        signed["payloadBase64"] = Value::String(b64(&changed_bytes));
        signed["payloadSha256"] = Value::String(digest(&changed_bytes));
        recompute_normalized_digests(&mut signed);
        assert!(
            verify_client_replacement_eligibility_against_supplied_keys(
                &canonical(&signed),
                &supplied
            )
            .is_err(),
            "replacement joined field {field}"
        );
    }
    for field in [
        "signerRole",
        "signerKeyId",
        "signerSpkiSha256",
        "signatureBase64",
    ] {
        let mut changed = replacement_envelope.clone();
        changed[field] = if field.ends_with("Sha256") {
            Value::String(digest(b"wrong"))
        } else if field.ends_with("Base64") {
            Value::String(b64(&[0u8; 64]))
        } else {
            Value::String(format!("wrong-{field}"))
        };
        assert!(
            verify_client_replacement_eligibility_against_supplied_keys(
                &canonical(&changed),
                &supplied
            )
            .is_err(),
            "replacement {field}"
        );
    }
    let (_, _, wrong_replacement_domain_signature) = domain_signature(
        "host-witness",
        "cortexkit-chaos-aimock-client-replacement-eligibility/wrong",
        &replacement_bytes,
    );
    let mut wrong_replacement_domain = replacement_envelope.clone();
    wrong_replacement_domain["signatureBase64"] = Value::String(wrong_replacement_domain_signature);
    assert!(
        verify_client_replacement_eligibility_against_supplied_keys(
            &canonical(&wrong_replacement_domain),
            &supplied
        )
        .is_err()
    );
    let mut stale_replacement = replacement.clone();
    stale_replacement["replacementEventId"] = Value::String("stale-replacement".to_owned());
    let stale_replacement_bytes = canonical(&stale_replacement);
    let mut stale_replacement_envelope = replacement_envelope.clone();
    stale_replacement_envelope["payloadBase64"] = Value::String(b64(&stale_replacement_bytes));
    stale_replacement_envelope["payloadSha256"] = Value::String(digest(&stale_replacement_bytes));
    assert!(
        verify_client_replacement_eligibility_against_supplied_keys(
            &canonical(&stale_replacement_envelope),
            &supplied
        )
        .is_err()
    );
    let mut wrong_attempt = replacement.clone();
    wrong_attempt["attempt"] = json!(1);
    let wrong_attempt_bytes = canonical(&wrong_attempt);
    let mut wrong_attempt_envelope = replacement_envelope.clone();
    wrong_attempt_envelope["payloadBase64"] = Value::String(b64(&wrong_attempt_bytes));
    wrong_attempt_envelope["payloadSha256"] = Value::String(digest(&wrong_attempt_bytes));
    recompute_normalized_digests(&mut wrong_attempt_envelope);
    assert!(
        verify_client_replacement_eligibility_against_supplied_keys(
            &canonical(&wrong_attempt_envelope),
            &supplied
        )
        .is_err()
    );
    add_fixed(
        "real-signature-client-replacement-attempt-1-death".to_owned(),
        replacement_envelope,
    );
    for (index, arm) in action_root["oneOf"].as_array().unwrap().iter().enumerate() {
        add_fixed(
            format!("action-operation-{index}"),
            sample(
                arm,
                action_root,
                priors.get(AUTHORITY_JOURNAL_ID),
                &format!("action:{index}"),
            ),
        );
    }
    for schema in [
        "chaos.aimock-inspect-response/v1",
        "chaos.aimock-lookup-duplicate-response/v1",
        "chaos.aimock-accept-control-command-response/v1",
        "chaos.aimock-provider-ingress-response/v1",
        "chaos.aimock-begin-delivery-response/v1",
        "chaos.aimock-complete-delivery-response/v1",
        "chaos.aimock-close-client-response/v1",
    ] {
        let root = &catalog["schemas"][schema]["schema"];
        let result = &root["properties"]["result"];
        for (index, arm) in result["oneOf"].as_array().unwrap().iter().enumerate() {
            add_fixed(
                format!(
                    "operation-result-{}-{index}",
                    schema.replace("chaos.aimock-", "").replace("/v1", "")
                ),
                sample(
                    arm,
                    root,
                    priors.get(AUTHORITY_JOURNAL_ID),
                    &format!("result:{schema}:{index}"),
                ),
            );
        }
    }
    for schema in [
        "chaos.aimock-client-death-envelope/v1",
        "chaos.aimock-death-proof/v1",
    ] {
        let root = &catalog["schemas"][schema]["schema"];
        for attempt in 0..=2 {
            let mut value = sample(
                root,
                root,
                priors.get(AUTHORITY_JOURNAL_ID),
                &format!("death:{schema}:{attempt}"),
            );
            if schema.ends_with("death-proof/v1") {
                value["proofPayload"]["attempt"] = json!(attempt);
            } else {
                value["attempt"] = json!(attempt);
            }
            add_fixed(
                format!(
                    "death-attempt-{attempt}-{}",
                    if schema.ends_with("death-proof/v1") {
                        "proof"
                    } else {
                        "envelope"
                    }
                ),
                value,
            );
        }
    }
    let aborted_root = &catalog["schemas"]["chaos.aimock-aborted/v3"]["schema"];
    for (index, arm) in aborted_root["$defs"]["AbortHandlerIdentity"]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        add_fixed(
            format!("abort-handler-arm-{index}"),
            sample(
                arm,
                aborted_root,
                priors.get(AUTHORITY_JOURNAL_ID),
                &format!("abort-handler:{index}"),
            ),
        );
    }
    for (schema, name) in [
        ("chaos.aimock-abandoned/v3", "abandoned"),
        ("chaos.aimock-delivery-ambiguous/v3", "ambiguous"),
    ] {
        let root = &catalog["schemas"][schema]["schema"];
        for (index, arm) in root["properties"]["causeEvidence"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
        {
            add_fixed(
                format!("terminal-{name}-cause-{index}"),
                sample(
                    arm,
                    root,
                    priors.get(AUTHORITY_JOURNAL_ID),
                    &format!("terminal:{name}:{index}"),
                ),
            );
        }
    }
    for (target, arm) in [
        ("chaos.signed-control-envelope/v3", "signed-192KiB"),
        ("chaos.action-identity/v3", "action-payload-128KiB"),
        ("chaos.aimock-witness/v3", "witness-payload-128KiB"),
        ("chaos.aimock-freshness-lease/v3", "lease-payload-128KiB"),
        ("chaos.aimock-control-request/v3", "control-1MiB"),
        ("chaos.aimock-command-bundle/v3", "bundle-10MiB"),
        ("chaos.aimock-command-prepared/v1", "transaction-16MiB"),
        ("chaos.aimock-authority-record/v1", "lifecycle-1MiB"),
        ("chaos.aimock-provider-ingress/v1", "provider-6MiB"),
        ("chaos.aimock-provider-ingress/v1", "raw-body-4MiB"),
        ("chaos.aimock-command-prepared/v1", "result-1MiB"),
        ("chaos.aimock-inspect-request/v1", "operation-64KiB"),
        ("chaos.aimock-lookup-duplicate/v1", "operation-128KiB"),
        ("chaos.aimock-complete-delivery/v1", "operation-256KiB"),
        ("chaos.aimock-authority-bootstrap/v1", "bootstrap-16MiB"),
    ] {
        for edge in ["boundary", "plus-one"] {
            let name = format!("cap-{arm}-{edge}");
            add_fixed(
                name,
                json!({"schemaVersion":"chaos.test-only.aimock-mutation-vector/v1","tag":"CorpusMutationVector","targetSchemaVersion":target,"armIdentifier":format!("{arm}-{edge}"),"mutationKind":"CapBoundary","expectedOutcome":if edge=="boundary"{"Accept"}else{"Reject"}}),
            );
        }
    }
    for (edge, tested_bytes, expected) in [
        (
            "boundary",
            MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES,
            "Accept",
        ),
        (
            "plus-one",
            MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES + 1,
            "Reject",
        ),
    ] {
        add_fixed(
            format!("cap-pre-recovery-embedded-inventory-{edge}"),
            json!({
                "schemaVersion": "chaos.test-only.aimock-mutation-vector/v1",
                "tag": "CorpusMutationVector",
                "targetSchemaVersion": V3Schema::RecoveryPlan.version(),
                "armIdentifier": format!("embedded-preimage-sum-{edge}"),
                "mutationKind": "CapBoundary",
                "testedCanonicalEmbeddedInventoryBytes": tested_bytes.to_string(),
                "generatedMaximumBytes": MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES.to_string(),
                "expectedOutcome": expected,
            }),
        );
    }
    for (edge, tested_bytes, expected) in [
        (
            "boundary",
            MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES,
            "Accept",
        ),
        (
            "plus-one",
            MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES + 1,
            "Reject",
        ),
    ] {
        add_fixed(
            format!("cap-pre-recovery-inventory-content-scan-{edge}"),
            json!({
                "schemaVersion": "chaos.test-only.aimock-mutation-vector/v1",
                "tag": "CorpusMutationVector",
                "targetSchemaVersion": V3Schema::RecoveryPlan.version(),
                "armIdentifier": format!("physical-content-scan-{edge}"),
                "mutationKind": "CapBoundary",
                "testedPhysicalContentBytes": tested_bytes.to_string(),
                "generatedMaximumBytes": MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES.to_string(),
                "expectedOutcome": expected,
            }),
        );
    }
    for (target, arm) in [
        ("chaos.aimock-authority-record/v1", "authority-sequence-gap"),
        ("chaos.aimock-runner-event/v1", "runner-sequence-replay"),
        (
            "chaos.aimock-recovery-plan/v1",
            "recovery-forward-dependency",
        ),
        ("chaos.aimock-command-committed/v3", "T2-before-T1"),
        ("chaos.aimock-complete-delivery/v1", "request-id-gap"),
        (
            "chaos.aimock-safe-prefix-recovery-completed/v1",
            "seal-before-inventory",
        ),
        (
            "chaos.aimock-authority-readiness/v1",
            "readiness-before-seal",
        ),
        ("chaos.aimock-matched/v3", "match-before-ingress-audit"),
        (
            "chaos.aimock-ingress-episode-reference/v1",
            "ingress-episode-reference-before-matched",
        ),
        (
            "chaos.aimock-handler-closed/v3",
            "handler-closed-before-terminal",
        ),
        (
            "chaos.aimock-episode-boundary/v3",
            "boundary-before-closure",
        ),
        ("chaos.aimock-revocation/v1", "revocation-before-quiescence"),
        (
            "chaos.aimock-receiver-supersession/v1",
            "supersession-before-revocation-death-lock-release",
        ),
    ] {
        add_fixed(
            format!("order-{arm}"),
            json!({"schemaVersion":"chaos.test-only.aimock-mutation-vector/v1","tag":"CorpusMutationVector","targetSchemaVersion":target,"armIdentifier":arm,"mutationKind":"OrderingMutation","expectedOutcome":"Reject"}),
        );
    }
    for (arm, expected) in [
        ("empty-plan", "Reject"),
        ("same-audit-full-expectation-in-plan", "Reject"),
        ("recipe-receipt-field", "Reject"),
        ("recipe-head-field", "Reject"),
        ("recipe-preview-field", "Reject"),
        ("recipe-position-field", "Reject"),
        ("recipe-materialized-expectation-field", "Reject"),
        ("recipe-predecessor-plan-mismatch", "Reject"),
        ("recipe-predecessor-repair-mismatch", "Reject"),
        ("recipe-predecessor-unknown-tag", "Reject"),
        ("copy-only-source-both", "Reject"),
        ("copy-only-source-neither", "Reject"),
        ("copy-only-source-wrong-arm", "Reject"),
        ("copy-only-head-advance", "Reject"),
        ("copy-only-digest-drift", "Reject"),
        ("copy-only-producer-mismatch", "Reject"),
        (
            "same-audit-immediate-exact-effect",
            "AuthorityEngineObligation",
        ),
        (
            "same-audit-mismatched-same-row-effect",
            "AuthorityEngineObligation",
        ),
        (
            "same-audit-unrelated-suffix-absence",
            "AuthorityEngineObligation",
        ),
        (
            "same-audit-displaced-exact-effect",
            "AuthorityEngineObligation",
        ),
        ("current-plan-receipt-in-reconciliation-payload", "Reject"),
        ("current-plan-receipt-in-plan-recipe", "Reject"),
        ("operation-new-plan-receipt-schema-valid", "Accept"),
        ("recursive-same-locator", "AuthorityEngineObligation"),
        ("recursive-later-locator", "AuthorityEngineObligation"),
        ("transitive-own-receipt", "Reject"),
        ("transitive-future-receipt", "Reject"),
        ("filesystem-absence-missing-source", "Reject"),
        ("filesystem-absence-unreadable-source", "Reject"),
        ("filesystem-observed-identity-digest-drift", "Reject"),
        ("historical-disposition-non-reconciliation", "Reject"),
        ("phase-plan-intent-nonnull", "Reject"),
        ("phase-plan-proof-nonnull", "Reject"),
        ("phase-plan-replay-null", "Reject"),
        ("phase-intent-effect-nonnull", "Reject"),
        ("phase-intent-proof-plus-replay", "Reject"),
        ("phase-intent-proof-replay-neither", "Reject"),
        ("phase-intent-approved-proof", "Accept"),
        ("phase-effect-intent-null", "Reject"),
        ("phase-effect-completion-nonnull", "Reject"),
        ("phase-effect-effect-null", "Reject"),
        ("phase-effect-proof-nonnull", "Reject"),
        ("phase-effect-replay-nonnull", "Reject"),
        ("phase-applied-effect-null", "Reject"),
        ("phase-completion-inventory-nonempty", "Reject"),
        ("phase-noop-effect-nonnull", "Reject"),
        ("phase-noop-proof-null", "Reject"),
        ("phase-noop-replay-nonnull", "Reject"),
        ("phase-inventories-empty", "Reject"),
        ("phase-inventories-five", "Reject"),
    ] {
        let mut parity_value = bridge_plan.clone();
        let expected_parity_class = match arm {
            "recipe-predecessor-plan-mismatch" => {
                parity_value["orderedIntents"][0]["targetIdentity"]["effectAuditAppendRecipe"]["predecessorSource"]
                    ["planId"] = Value::String(digest(b"wrong-vector-plan"));
                "SemanticReject"
            }
            "recipe-predecessor-repair-mismatch" => {
                parity_value["orderedIntents"][0]["targetIdentity"]["effectAuditAppendRecipe"]["predecessorSource"]
                    ["repairId"] = Value::String(digest(b"wrong-vector-repair"));
                "SemanticReject"
            }
            _ if expected == "Reject" => {
                parity_value["unexpectedRecoveryVectorMutation"] = Value::String(arm.to_owned());
                "SchemaReject"
            }
            _ => "Accept",
        };
        let parity_bytes = canonical(&parity_value);
        add_fixed(
            format!("recovery-vector-{arm}"),
            json!({
                "schemaVersion": "chaos.test-only.aimock-mutation-vector/v1",
                "tag": "CorpusMutationVector",
                "targetSchemaVersion": "chaos.aimock-recovery-plan/v1",
                "armIdentifier": arm,
                "mutationKind": "RecoveryCompilerVector",
                "expectedOutcome": expected,
                "paritySchemaVersion": V3Schema::RecoveryPlan.version(),
                "parityArtifact": bytes_value(
                    &parity_bytes,
                    "chaos.aimock-recovery-nested/v1",
                    "CanonicalBytes",
                ),
                "expectedParityClass": expected_parity_class,
            }),
        );
    }
    for (target, arm) in [
        ("chaos.signed-control-envelope/v3", "wrong-role"),
        ("chaos.signed-control-envelope/v3", "wrong-spki"),
        ("chaos.signed-control-envelope/v3", "wrong-preimage"),
        (
            "chaos.aimock-single-signer-envelope/v1",
            "single-wrong-role",
        ),
        (
            "chaos.aimock-single-signer-envelope/v1",
            "single-wrong-domain",
        ),
        (
            "chaos.aimock-dual-signer-envelope/v1",
            "dual-runner-signature",
        ),
        (
            "chaos.aimock-dual-signer-envelope/v1",
            "dual-host-signature",
        ),
    ] {
        add_fixed(
            format!("signature-negative-{arm}"),
            json!({"schemaVersion":"chaos.test-only.aimock-mutation-vector/v1","tag":"CorpusMutationVector","targetSchemaVersion":target,"armIdentifier":arm,"mutationKind":"SignatureVector","expectedOutcome":"Reject"}),
        );
    }
    for schema in &all_versions {
        let mut branches = Vec::new();
        collect_schema_branch_definitions(
            &catalog["schemas"][schema.version()]["schema"],
            "",
            &mut branches,
        );
        for (identifier, pointer, is_null) in branches {
            let prefix = if is_null {
                "null-branch"
            } else {
                "union-branch"
            };
            add_fixed(
                format!(
                    "{prefix}-{}",
                    digest(format!("{}:{pointer}", schema.version()).as_bytes())
                ),
                json!({"schemaVersion":"chaos.test-only.aimock-mutation-vector/v1","tag":"CorpusMutationVector","targetSchemaVersion":schema.version(),"armIdentifier":identifier,"jsonPointer":pointer,"mutationKind":if is_null{"NullArm"}else{"UnionArm"},"expectedOutcome":"Covered"}),
            );
        }
    }
    for entry in &mut fixed {
        let name = entry["inputName"].as_str().unwrap().to_owned();
        if let Some(attempt) = name.strip_prefix("real-signature-client-death-attested-attempt-") {
            entry["normativeSchemaVersion"] =
                Value::String(V3Schema::ClientDeathAttested.version().to_owned());
            entry["armIdentifier"] = Value::String(format!(
                "host-witness:client-death-domain:attempt-{attempt}"
            ));
        } else if name == "real-signature-client-replacement-attempt-1-death" {
            entry["normativeSchemaVersion"] =
                Value::String(V3Schema::SingleSignerEnvelope.version().to_owned());
            entry["armIdentifier"] =
                Value::String("host-witness:replacement-domain:attempt-1-death".to_owned());
        } else if name == "real-signature-action-envelope" {
            entry["armIdentifier"] =
                Value::String("controller:signed-control-domain:action".to_owned());
        }
    }
    fixed.sort_by_key(|entry| entry["inputName"].as_str().unwrap().as_bytes().to_vec());
    let fixed_digest = digest(&canonical(&Value::Array(fixed.clone())));
    let mut coverage_manifest = Vec::new();
    for entry in &normalized_chain {
        let ordinal = entry["appendOrdinal"].as_str().unwrap();
        let bytes = BASE64
            .decode(
                entry["normalizedPayloadBytes"]["bytesBase64"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        let (_, arm) =
            fixed_coverage_identity(&value, entry["payloadSchemaVersion"].as_str().unwrap());
        coverage_manifest.push(json!({"schemaVersion":"chaos.test-only.aimock-corpus-coverage-entry/v1","tag":"CorpusCoverageEntry","normativeSchemaVersion":entry["payloadSchemaVersion"],"armIdentifier":arm,"vectorName":format!("real-append-{ordinal}"),"storage":"RealChain","appendOrdinal":ordinal,"fixedInputIndex":null,"vectorSha256":entry["normalizedPayloadBytes"]["sha256"],"coverageClass":"Schema"}));
    }
    for (index, entry) in fixed.iter().enumerate() {
        let name = entry["inputName"].as_str().unwrap();
        let bytes = BASE64
            .decode(entry["exactBytes"]["bytesBase64"].as_str().unwrap())
            .unwrap();
        let text = String::from_utf8_lossy(&bytes);
        let class = if name.starts_with("schema-") {
            "Schema"
        } else if name.starts_with("cap-") {
            "CapBoundary"
        } else if name.starts_with("order-") {
            "OrderingMutation"
        } else if name.contains("signature") {
            "SignatureVector"
        } else if name.starts_with("null-branch-") {
            "NullArm"
        } else if name.starts_with("union-branch-") {
            "UnionArm"
        } else if name.starts_with("terminal-") {
            "CauseArm"
        } else if name.starts_with("death-attempt-0-") {
            "NullArm"
        } else if name.starts_with("operation-result-") && text.contains("OperationError") {
            "ErrorArm"
        } else {
            "UnionArm"
        };
        coverage_manifest.push(json!({"schemaVersion":"chaos.test-only.aimock-corpus-coverage-entry/v1","tag":"CorpusCoverageEntry","normativeSchemaVersion":entry["normativeSchemaVersion"],"armIdentifier":entry["armIdentifier"],"vectorName":entry["inputName"],"storage":"FixedInput","appendOrdinal":null,"fixedInputIndex":index.to_string(),"vectorSha256":entry["exactBytes"]["sha256"],"coverageClass":class}));
    }
    for schema in &all_versions {
        assert!(
            coverage_manifest
                .iter()
                .any(|row| row["normativeSchemaVersion"] == schema.version()
                    && row["coverageClass"] == "Schema"),
            "missing exact schema coverage row for {}",
            schema.version()
        );
    }
    for class in [
        "UnionArm",
        "NullArm",
        "ErrorArm",
        "CauseArm",
        "SignatureVector",
        "CapBoundary",
        "OrderingMutation",
    ] {
        assert!(
            coverage_manifest
                .iter()
                .any(|row| row["coverageClass"] == class),
            "missing required coverage class {class}"
        );
    }
    for arm in [
        "seal-before-inventory",
        "readiness-before-seal",
        "match-before-ingress-audit",
        "ingress-episode-reference-before-matched",
        "handler-closed-before-terminal",
        "boundary-before-closure",
        "revocation-before-quiescence",
        "supersession-before-revocation-death-lock-release",
    ] {
        assert!(
            coverage_manifest.iter().any(
                |row| row["coverageClass"] == "OrderingMutation" && row["armIdentifier"] == arm
            ),
            "missing exact ordering vector {arm}"
        );
    }
    let mut resolved_vectors = BTreeSet::new();
    for row in &coverage_manifest {
        let vector = row["vectorName"].as_str().unwrap();
        assert!(
            resolved_vectors.insert(vector.to_owned()),
            "coverage vector resolves more than once: {vector}"
        );
        if row["storage"] == "RealChain" {
            let ordinal = row["appendOrdinal"].as_str().unwrap();
            let entry = normalized_chain
                .iter()
                .find(|entry| entry["appendOrdinal"] == ordinal)
                .expect("manifest actual ordinal");
            assert_eq!(
                row["vectorSha256"],
                entry["normalizedPayloadBytes"]["sha256"]
            );
            assert!(row["fixedInputIndex"].is_null());
        } else {
            let index = row["fixedInputIndex"]
                .as_str()
                .unwrap()
                .parse::<usize>()
                .unwrap();
            let entry = &fixed[index];
            assert_eq!(row["vectorName"], entry["inputName"]);
            assert_eq!(row["vectorSha256"], entry["exactBytes"]["sha256"]);
            assert!(row["appendOrdinal"].is_null());
        }
    }
    assert_eq!(
        resolved_vectors.len(),
        normalized_chain.len() + fixed.len(),
        "every real and fixed vector has exactly one manifest row"
    );
    json!({"schemaVersion":"chaos.test-only.aimock-normalized-store-corpus/v1","tag":"NormalizedStoreCorpus","slotBindings":bindings,"chain":normalized_chain,"fixedNonKernelInputs":fixed,"fixedNonKernelInputsSha256":fixed_digest,"coverageManifest":coverage_manifest})
}
fn main() {
    let value = generate();
    let mut bytes = canonical(&value);
    bytes.push(b'\n');
    if std::env::args().any(|arg| arg == "--stdout") {
        print!("{}", String::from_utf8(bytes).unwrap());
    } else {
        let output = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/chaos-wire/aimock-authority.v3.normalized.json");
        std::fs::write(output, bytes).expect("write fixture");
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn projection(mut roles: Vec<String>) -> Vec<u8> {
        roles.sort_by_key(|role| canonical(&json!({"semanticRole":role})));
        canonical(&Value::Array(
            roles
                .into_iter()
                .enumerate()
                .map(|(index, role)| json!({"semanticRole":role,"slot":format!("slot-{index:08}")}))
                .collect(),
        ))
    }
    #[test]
    fn traversal_permutation_is_byte_identical() {
        let roles = vec![
            "journal:aimock-audit.v3.jsonl".to_owned(),
            "directory:CommandBundleDirectory".to_owned(),
            format!("content:ImmutableCommandBundleT0:{}", digest(b"bundle")),
        ];
        let mut reversed = roles.clone();
        reversed.reverse();
        assert_eq!(projection(roles), projection(reversed));
    }
    #[test]
    fn checked_fixture_equals_shipped_generator() {
        let expected: Value = serde_json::from_slice(include_bytes!(
            "../../../../fixtures/chaos-wire/aimock-authority.v3.normalized.json"
        ))
        .expect("fixture");
        assert!(generate() == expected, "checked corpus drift");
    }
    #[test]
    fn freshness_lease_vectors_share_exact_admission_signed_delivery() {
        let corpus = generate();
        let fixed = corpus["fixedNonKernelInputs"].as_array().unwrap();
        let decode = |name: &str| -> Value {
            let entry = fixed
                .iter()
                .find(|entry| entry["inputName"] == name)
                .unwrap();
            serde_json::from_slice(
                &BASE64
                    .decode(entry["exactBytes"]["bytesBase64"].as_str().unwrap())
                    .unwrap(),
            )
            .unwrap()
        };
        let event = decode("real-signature-freshness-lease-delivery");
        let record = decode("real-signature-freshness-lease-admitted");
        assert_eq!(event["eventKind"], "FreshnessLeaseDelivery");
        assert_eq!(record["recordKind"], "FreshnessLeaseAdmitted");
        assert_eq!(event["payloadBytesBase64"], record["payloadBytesBase64"]);
        let event_bytes = canonical(&event);
        parse_v3_artifact_for_parity(&event_bytes, V3Schema::RunnerEvent).unwrap();
        let mut unnormalized_record = record;
        unnormalized_record["priorAuthorityReceipt"] = Value::Null;
        parse_v3_artifact_for_parity(&canonical(&unnormalized_record), V3Schema::AuthorityRecord)
            .unwrap();
        let delivery_bytes = BASE64
            .decode(event["payloadBytesBase64"].as_str().unwrap())
            .unwrap();
        let delivery =
            parse_v3_artifact_for_parity(&delivery_bytes, V3Schema::FreshnessLeaseDelivery)
                .unwrap();
        let envelope_bytes = BASE64
            .decode(
                delivery["freshnessLeaseEnvelopeBytesBase64"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(
            delivery["freshnessLeaseEnvelopeSha256"],
            digest(&envelope_bytes)
        );
        let envelope: Value = serde_json::from_slice(&envelope_bytes).unwrap();
        assert_eq!(envelope["signerKeyId"], "deterministic-admission-signer");
        let supplied: SuppliedPublicKeyVector =
            serde_json::from_value(decode("real-signature-supplied-public-keys")).unwrap();
        verify_signed_control_envelope_v3_against_supplied_keys(
            &envelope_bytes,
            V3Schema::AimockFreshnessLease,
            &supplied,
        )
        .unwrap();
    }
    #[test]
    fn authority_journal_contains_only_gapless_wrapped_record_kinds() {
        let corpus = generate();
        let authority = corpus["chain"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["journalId"] == AUTHORITY_JOURNAL_ID)
            .collect::<Vec<_>>();
        assert_eq!(authority.len(), AUTHORITY_RECORD_SPECS.len());
        for (index, (entry, spec)) in authority.iter().zip(AUTHORITY_RECORD_SPECS).enumerate() {
            assert_eq!(
                entry["payloadSchemaVersion"],
                V3Schema::AuthorityRecord.version()
            );
            let payload: Value = serde_json::from_slice(
                &BASE64
                    .decode(
                        entry["normalizedPayloadBytes"]["bytesBase64"]
                            .as_str()
                            .unwrap(),
                    )
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(payload["recordKind"], spec.record_kind);
            assert_eq!(payload["payloadEncoding"], spec.encoding);
            let encoded = BASE64
                .decode(payload["payloadBytesBase64"].as_str().unwrap())
                .unwrap();
            if spec.encoding != "CanonicalPayload" {
                let envelope: Value = serde_json::from_slice(&encoded).unwrap();
                for field in if spec.encoding == "SingleSignerEnvelope" {
                    vec!["signatureBase64"]
                } else {
                    vec!["runnerSignatureBase64", "hostWitnessSignatureBase64"]
                } {
                    assert!(
                        BASE64
                            .decode(envelope[field].as_str().unwrap())
                            .unwrap()
                            .iter()
                            .any(|byte| *byte != 0)
                    );
                }
            }
            if index == 0 {
                assert!(payload["priorAuthorityReceipt"].is_null());
            } else {
                assert!(!payload["priorAuthorityReceipt"].is_null());
            }
        }
    }

    #[test]
    fn normalized_encoded_receipt_mutation_breaks_exact_outer_join() {
        let corpus = generate();
        let entry = corpus["fixedNonKernelInputs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| {
                BASE64
                    .decode(entry["exactBytes"]["bytesBase64"].as_str().unwrap())
                    .is_ok_and(|bytes| {
                        String::from_utf8_lossy(&bytes).contains("NormalizedStoreAppendReceipt")
                    })
            })
            .expect("encoded normalized receipt vector");
        let mut bytes = BASE64
            .decode(entry["exactBytes"]["bytesBase64"].as_str().unwrap())
            .unwrap();
        let index = bytes
            .windows(b"NormalizedStoreAppendReceipt".len())
            .position(|window| window == b"NormalizedStoreAppendReceipt")
            .unwrap();
        bytes[index] ^= 1;
        assert_ne!(digest(&bytes), entry["exactBytes"]["sha256"]);
    }

    #[test]
    fn semantic_role_tuple_mapping_rejects_aliases() {
        let mut role_to_tuple = BTreeMap::new();
        assert!(role_to_tuple.insert("journal:a", ("1", "2")).is_none());
        assert!(
            role_to_tuple.insert("journal:a", ("1", "3")).is_some(),
            "same role/different tuple rejects"
        );
        let mut tuple_to_role = BTreeMap::new();
        assert!(tuple_to_role.insert(("1", "2"), "journal:a").is_none());
        assert!(
            tuple_to_role.insert(("1", "2"), "journal:b").is_some(),
            "different roles/same tuple rejects"
        );
    }
}
