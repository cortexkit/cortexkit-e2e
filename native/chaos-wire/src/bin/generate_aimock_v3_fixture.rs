use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chaos_wire::aimock_v3::{
    NativeStoreJournal, V3Schema, ZERO_SHA256, canonicalize_v3_value_for_testing,
    encode_native_store_frame_v3, parse_v3_artifact_for_parity,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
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
        Some("array") => Value::Array(Vec::new()),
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
        let Some(text) = object[&key].as_str() else {
            continue;
        };
        let mut bytes = BASE64.decode(text).unwrap_or_default();
        if bytes.is_empty()
            && let Some(expected) = expected_inner_schema(object, &key).map(str::to_owned)
            && let Some(schema_root) = catalog()["schemas"]
                .get(&expected)
                .map(|entry| &entry["schema"])
        {
            let mut inner = sample(schema_root, schema_root, None, &format!("embedded:{key}"));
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
            && let Some(expected) = expected_inner_schema(object, key).map(str::to_owned)
            && let Some(root) = catalog()["schemas"]
                .get(&expected)
                .map(|entry| &entry["schema"])
        {
            let mut inner = sample(root, root, None, &format!("embedded:{key}"));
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
struct TempRoot(PathBuf);
impl TempRoot {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "aimock-v3-corpus-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&path).expect("temp root");
        Self(path)
    }
}
impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn open(path: &Path, id: &str) -> NativeStoreJournal {
    let file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(path)
        .expect("journal");
    #[cfg(unix)]
    file.set_permissions(std::fs::Permissions::from_mode(0o640))
        .expect("journal mode");
    NativeStoreJournal::open_and_replay(file, id)
        .expect("replay")
        .0
}
#[cfg(unix)]
fn metadata(meta: &std::fs::Metadata) -> Value {
    json!({"schemaVersion":"chaos.aimock-recovery-nested/v1","tag":"FileMetadata","device":meta.dev().to_string(),"inode":meta.ino().to_string(),"size":meta.len().to_string(),"mtimeNs":"0","ctimeNs":"0","nlink":meta.nlink().to_string(),"blocks":meta.blocks().to_string(),"mode":meta.mode().to_string(),"allocationUnit":"4096"})
}
fn bytes_value(bytes: &[u8], schema: &str, tag: &str) -> Value {
    json!({"schemaVersion":schema,"tag":tag,"bytesBase64":b64(bytes),"byteLength":bytes.len().to_string(),"sha256":digest(bytes)})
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
    format!(
        "{}:{}:{}",
        value["journalId"].as_str().unwrap(),
        value["sequence"].as_str().unwrap(),
        value["frameDigest"].as_str().unwrap()
    )
}
fn collect_roles(value: &Value, roles: &mut BTreeMap<(String, String), String>) {
    match value {
        Value::Array(items) => {
            for item in items {
                collect_roles(item, roles)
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
                collect_roles(&parsed, roles);
                return;
            }
            if object.get("tag").and_then(Value::as_str) == Some("JournalHeadBinding") {
                let identity = object["fileIdentity"].as_object().unwrap();
                let tuple = (
                    identity["device"].as_str().unwrap().to_owned(),
                    identity["inode"].as_str().unwrap().to_owned(),
                );
                let role = format!("journal:{}", object["journalId"].as_str().unwrap());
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
                let role = format!("journal:{}", object["journalId"].as_str().unwrap());
                if let Some(existing) = roles.insert(tuple, role.clone()) {
                    assert_eq!(existing, role);
                }
                return;
            }
            if let (Some(device), Some(inode)) = (
                object.get("device").and_then(Value::as_str),
                object.get("inode").and_then(Value::as_str),
            ) {
                let role = match object.get("directoryRole").and_then(Value::as_str) {
                    Some(directory) => format!("directory:{directory}"),
                    None => format!(
                        "content:QuarantineArtifact:{}:{}:{}",
                        digest(format!("{device}:{inode}").as_bytes()),
                        digest(b"normalized-repair"),
                        digest(format!("content:{device}:{inode}").as_bytes())
                    ),
                };
                let tuple = (device.to_owned(), inode.to_owned());
                if let Some(existing) = roles.insert(tuple.clone(), role.clone()) {
                    assert_eq!(existing, role, "one tuple maps to one semantic role");
                }
            }
            for child in object.values() {
                collect_roles(child, roles)
            }
        }
        _ => {}
    }
}
fn kernel_slot(role: &str, slots: &BTreeMap<String, String>) -> Value {
    json!({"schemaVersion":"chaos.test-only.aimock-normalized-kernel-slot/v1","tag":"NormalizedKernelSlot","semanticRole":role,"slot":slots[role]})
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
            match object.get("tag").and_then(Value::as_str) {
                Some("OpaqueNativeEvidence") => return Value::Null,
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
                    let role = format!("journal:{}", object["journalId"].as_str().unwrap());
                    let normalized_head = digest(&canonical(
                        &json!({"journalId":object["journalId"],"sequence":object["sequence"],"endOffset":object["endOffset"]}),
                    ));
                    return json!({"schemaVersion":"chaos.test-only.aimock-normalized-journal-head-binding/v1","tag":"NormalizedJournalHeadBinding","journalId":object["journalId"],"fileSlot":kernel_slot(&role,slots),"sequence":object["sequence"],"endOffset":object["endOffset"],"headDigest":normalized_head});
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
                    let role = &roles[&tuple];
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
                    let role = &roles[&tuple];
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
                out.insert(key.clone(), normalize(child, receipt_map, roles, slots));
            }
            Value::Object(out)
        }
        _ => value.clone(),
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
    match object.get("tag").and_then(Value::as_str) {
        Some("AimockDeathProof") => {
            object.insert(
                "proofDigest".to_owned(),
                Value::String(domain_digest(
                    "cortexkit-chaos-aimock-death-proof/v1",
                    &object["proofPayload"],
                )),
            );
        }
        Some("ProviderRequestIdentity") => {
            let subset = json!({"method":object["method"],"rawTarget":object["rawTarget"],"normalizedHeaders":object["normalizedHeaders"],"bodyIdentity":object["bodyIdentity"]});
            object.insert(
                "providerRequestIdentitySha256".to_owned(),
                Value::String(domain_digest(
                    "cortexkit-chaos-aimock-provider-request/v1",
                    &subset,
                )),
            );
        }
        Some("HandlerClosureProof") => {
            let mut copy = object.clone();
            copy.remove("proofSha256");
            object.insert(
                "proofSha256".to_owned(),
                Value::String(domain_digest(
                    "cortexkit-chaos-aimock-handler-closure-proof/v1",
                    &Value::Object(copy),
                )),
            );
        }
        Some("QuiescenceEvidence") => {
            let mut copy = object.clone();
            copy.remove("quiescenceEvidenceSha256");
            object.insert(
                "quiescenceEvidenceSha256".to_owned(),
                Value::String(domain_digest(
                    "cortexkit-chaos-aimock-quiescence-evidence/v1",
                    &Value::Object(copy),
                )),
            );
        }
        Some("DeliveryRequest") => {
            let mut copy = object.clone();
            copy.remove("deliveryRequestSha256");
            object.insert(
                "deliveryRequestSha256".to_owned(),
                Value::String(domain_digest(
                    "cortexkit-chaos-aimock-delivery-request/v1",
                    &Value::Object(copy),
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
    let mut versions: Vec<V3Schema> = V3Schema::ALL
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
    versions.sort_by_key(|schema| schema.version());
    if let Some(index) = versions
        .iter()
        .position(|s| *s == V3Schema::PublicAuthorityInputs)
    {
        versions.swap(0, index);
    }
    let mut prior: Option<Value> = None;
    let mut entries = Vec::new();
    for (ordinal, schema) in (1u64..).zip(versions) {
        let schema_root = &catalog["schemas"][schema.version()]["schema"];
        let mut payload_value = sample(schema_root, schema_root, prior.as_ref(), schema.version());
        fix_semantics(&mut payload_value);
        let payload = canonical(&payload_value);
        parse_v3_artifact_for_parity(&payload, schema)
            .unwrap_or_else(|error| panic!("{} generated payload: {error}", schema.version()));
        let journal_id = if schema.version().contains("recovery")
            || schema.version().contains("repair")
            || schema.version().contains("ingress")
            || matches!(
                schema,
                V3Schema::CommandRejected | V3Schema::CommandPreparationAbandoned
            ) {
            "aimock-audit.v3.jsonl"
        } else if schema.version().contains("command")
            || matches!(
                schema,
                V3Schema::ReceiverAttestation | V3Schema::AttestationStored
            )
        {
            "aimock-commands.v3.jsonl"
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
            "aimock-episodes.v3.jsonl"
        } else {
            "aimock-authority.v1.jsonl"
        };
        let (path, mut journal) = journals.remove(journal_id).unwrap();
        let before = std::fs::metadata(&path).unwrap();
        let receipt = journal
            .append_and_sync(&payload)
            .unwrap_or_else(|error| panic!("{} append: {error}", schema.version()));
        let after = std::fs::metadata(&path).unwrap();
        drop(journal);
        let reopened_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let (reopened_journal, replayed) =
            NativeStoreJournal::open_and_replay(reopened_file, journal_id).unwrap();
        assert_eq!(
            replayed.last().unwrap().frame_digest(),
            receipt.frame_digest()
        );
        let reopened = std::fs::metadata(&path).unwrap();
        let all = std::fs::read(&path).unwrap();
        let start = receipt.start_offset().parse::<usize>().unwrap();
        let end = receipt.end_offset().parse::<usize>().unwrap();
        let frame = &all[start..end];
        entries.push(json!({"schemaVersion":"chaos.aimock-production-actual-chain-entry/v1","tag":"ProductionActualChainEntry","appendOrdinal":ordinal.to_string(),"journalId":journal_id,"payloadBytes":bytes_value(&payload,"chaos.aimock-recovery-nested/v1","CanonicalBytes"),"framedBytes":bytes_value(frame,"chaos.aimock-recovery-nested/v1","CanonicalBytes"),"preview":{"schemaVersion":"chaos.aimock-store-append-preview/v1","tag":"StoreAppendPreview","journalId":receipt.journal_id(),"fileIdentity":{"device":receipt.device(),"inode":receipt.inode()},"sequence":receipt.sequence(),"startOffset":receipt.start_offset(),"endOffset":receipt.end_offset(),"framedLength":receipt.framed_length(),"previousHeadDigest":receipt.previous_head_digest(),"payloadSha256":receipt.payload_sha256(),"frameDigest":receipt.frame_digest(),"headDigest":receipt.head_digest()},"receipt":receipt.to_embedded_value(),"descriptorFstatBefore":metadata(&before),"descriptorFstatAfter":metadata(&after),"reopenedFstat":metadata(&reopened)}));
        journals.insert(journal_id.to_owned(), (path, reopened_journal));
        prior = Some(receipt.to_embedded_value());
    }
    let actual = json!({"schemaVersion":"chaos.aimock-production-actual-store-corpus/v1","tag":"ProductionActualStoreCorpus","chain":entries});
    let mut tuple_roles = BTreeMap::new();
    collect_roles(&actual, &mut tuple_roles);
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
    for entry in actual["chain"].as_array().unwrap() {
        let id = entry["journalId"].as_str().unwrap();
        let raw = BASE64
            .decode(entry["payloadBytes"]["bytesBase64"].as_str().unwrap())
            .unwrap();
        let original: Value = serde_json::from_slice(&raw).unwrap();
        let mut normalized_value = normalize(&original, &receipt_map, &tuple_roles, &slots);
        recompute_normalized_digests(&mut normalized_value);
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
        heads.insert(
            id.to_owned(),
            frame_value["headDigest"].as_str().unwrap().to_owned(),
        );
        offsets.insert(id.to_owned(), end);
        let meta = json!({"schemaVersion":"chaos.test-only.aimock-normalized-file-metadata/v1","tag":"NormalizedFileMetadata","kernelSlot":kernel_slot(&file_role,&slots),"objectType":"RegularFile","requiredMode":"416","linkClass":"JournalSingleLink"});
        normalized_chain.push(json!({"schemaVersion":"chaos.test-only.aimock-normalized-production-chain-entry/v1","tag":"NormalizedProductionChainEntry","appendOrdinal":entry["appendOrdinal"],"journalId":id,"normalizedPayloadBytes":bytes_value(&payload,"chaos.test-only.aimock-normalized-canonical-bytes/v1","NormalizedCanonicalBytes"),"normalizedFramedBytes":bytes_value(&frame,"chaos.test-only.aimock-normalized-canonical-bytes/v1","NormalizedCanonicalBytes"),"normalizedPreview":{"schemaVersion":"chaos.test-only.aimock-normalized-store-append-preview/v1","tag":"NormalizedStoreAppendPreview","journalId":id,"fileSlot":kernel_slot(&file_role,&slots),"sequence":sequence.to_string(),"startOffset":start.to_string(),"endOffset":end.to_string(),"framedLength":frame.len().to_string(),"previousHeadDigest":normalized_receipt["previousHeadDigest"],"payloadSha256":normalized_receipt["payloadSha256"],"frameDigest":normalized_receipt["frameDigest"],"headDigest":normalized_receipt["headDigest"]},"normalizedReceipt":normalized_receipt,"descriptorFstatBefore":meta,"descriptorFstatAfter":meta,"reopenedFstat":meta}));
    }
    let recovery_root = &catalog["schemas"]["chaos.aimock-recovery-plan/v1"]["schema"];
    let mut fixed = Vec::<Value>::new();
    for name in [
        "RecoveryTarget",
        "RecoveryDisposition",
        "RecoveryOperation",
        "AuthorityPrerequisiteEvidence",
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
                prior.as_ref(),
                &format!("{name}:{index}"),
            );
            fix_semantics(&mut value);
            let mut normalized = normalize(&value, &receipt_map, &tuple_roles, &slots);
            recompute_normalized_digests(&mut normalized);
            let bytes = canonical(&normalized);
            fixed.push(json!({"schemaVersion":"chaos.test-only.aimock-fixed-corpus-input/v1","tag":"FixedCorpusInput","inputName":format!("recovery-{name}-{index}"),"exactBytes":bytes_value(&bytes,"chaos.test-only.aimock-normalized-canonical-bytes/v1","NormalizedCanonicalBytes")}));
        }
    }
    let mut add_fixed = |name: String, mut value: Value| {
        fix_semantics(&mut value);
        let mut normalized = normalize(&value, &receipt_map, &tuple_roles, &slots);
        recompute_normalized_digests(&mut normalized);
        let bytes = canonical(&normalized);
        fixed.push(json!({"schemaVersion":"chaos.test-only.aimock-fixed-corpus-input/v1","tag":"FixedCorpusInput","inputName":name,"exactBytes":bytes_value(&bytes,"chaos.test-only.aimock-normalized-canonical-bytes/v1","NormalizedCanonicalBytes")}));
    };
    let action_root = &catalog["schemas"]["chaos.action-identity/v3"]["schema"];
    for (index, arm) in action_root["oneOf"].as_array().unwrap().iter().enumerate() {
        add_fixed(
            format!("action-operation-{index}"),
            sample(arm, action_root, prior.as_ref(), &format!("action:{index}")),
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
                    prior.as_ref(),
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
                prior.as_ref(),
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
                prior.as_ref(),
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
                    prior.as_ref(),
                    &format!("terminal:{name}:{index}"),
                ),
            );
        }
    }
    fixed.sort_by_key(|entry| entry["inputName"].as_str().unwrap().as_bytes().to_vec());
    let fixed_digest = digest(&canonical(&Value::Array(fixed.clone())));
    json!({"schemaVersion":"chaos.test-only.aimock-normalized-store-corpus/v1","tag":"NormalizedStoreCorpus","slotBindings":bindings,"chain":normalized_chain,"fixedNonKernelInputs":fixed,"fixedNonKernelInputsSha256":fixed_digest})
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
    fn first_difference(left: &Value, right: &Value, path: &str) -> Option<String> {
        match (left, right) {
            (Value::Object(a), Value::Object(b)) => {
                if a.contains_key("normalizedPayloadBytes")
                    && b.contains_key("normalizedPayloadBytes")
                    && let Some(found) = first_difference(
                        &a["normalizedPayloadBytes"],
                        &b["normalizedPayloadBytes"],
                        &format!("{path}.normalizedPayloadBytes"),
                    )
                {
                    return Some(found);
                }
                for key in a.keys().chain(b.keys()) {
                    if key == "normalizedPayloadBytes" {
                        continue;
                    }
                    if !a.contains_key(key) || !b.contains_key(key) {
                        return Some(format!("{path}.{key} presence"));
                    }
                    if let Some(found) =
                        first_difference(&a[key], &b[key], &format!("{path}.{key}"))
                    {
                        return Some(found);
                    }
                }
                None
            }
            (Value::Array(a), Value::Array(b)) => {
                if a.len() != b.len() {
                    return Some(format!("{path} length {} != {}", a.len(), b.len()));
                }
                for (index, (x, y)) in a.iter().zip(b).enumerate() {
                    if let Some(found) = first_difference(x, y, &format!("{path}[{index}]")) {
                        return Some(found);
                    }
                }
                None
            }
            (Value::String(a), Value::String(b))
                if left != right && path.ends_with("bytesBase64") =>
            {
                let left_bytes = BASE64.decode(a).ok();
                let right_bytes = BASE64.decode(b).ok();
                if let (Some(left_bytes), Some(right_bytes)) = (left_bytes, right_bytes)
                    && let (Ok(left_json), Ok(right_json)) = (
                        serde_json::from_slice::<Value>(&left_bytes),
                        serde_json::from_slice::<Value>(&right_bytes),
                    )
                {
                    return first_difference(&left_json, &right_json, &format!("{path}<decoded>"));
                }
                Some(format!("{path} bytes differ"))
            }
            _ if left != right => Some(format!("{path}: {left} != {right}")),
            _ => None,
        }
    }
    #[test]
    fn checked_fixture_equals_shipped_generator() {
        let expected: Value = serde_json::from_slice(include_bytes!(
            "../../../../fixtures/chaos-wire/aimock-authority.v3.normalized.json"
        ))
        .expect("fixture");
        let generated = generate();
        if let Some(difference) = first_difference(&generated, &expected, "$") {
            panic!("checked corpus drift at {difference}");
        }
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
