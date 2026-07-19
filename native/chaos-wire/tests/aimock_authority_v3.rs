use std::fs::OpenOptions;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chaos_wire::aimock_v3::{
    AUDIT_JOURNAL_ID, COMMAND_JOURNAL_ID, EPISODE_JOURNAL_ID, NativeStoreJournal,
    SuppliedPublicKeyring, V3CapClass, V3Schema, ZERO_SHA256, encode_native_store_frame_v3,
    enforce_v3_cap_for_testing, future_v3_dispatch_accepts_for_testing,
    parse_v3_artifact_for_parity, verify_receiver_attestation_v3_against_supplied_keys,
    verify_signed_control_envelope_v3_against_supplied_keys,
    verify_store_append_receipt_against_descriptor_for_testing,
};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn fixture() -> Value {
    serde_json::from_slice(include_bytes!(
        "../../../fixtures/chaos-wire/aimock-authority.v3.normalized.json"
    ))
    .expect("normalized fixture")
}
fn bytes(value: &Value) -> Vec<u8> {
    BASE64
        .decode(value.as_str().expect("base64 string"))
        .expect("base64")
}
fn digest(value: &[u8]) -> String {
    hex::encode(Sha256::digest(value))
}
fn mutate_field(value: &Value, field: &str) -> Value {
    match value {
        Value::String(text)
            if field.ends_with("Sha256")
                || field.ends_with("Digest")
                || [
                    "previousHeadDigest",
                    "payloadSha256",
                    "frameDigest",
                    "headDigest",
                ]
                .contains(&field) =>
        {
            Value::String(format!(
                "{}{}",
                if text.starts_with('a') { "b" } else { "a" },
                &text[1..]
            ))
        }
        Value::String(_) if field.ends_with("Base64") => {
            Value::String(BASE64.encode(format!("mutation-{field}")))
        }
        Value::String(text)
            if [
                "sequence",
                "startOffset",
                "endOffset",
                "framedLength",
                "clientHostStart",
            ]
            .contains(&field) =>
        {
            Value::String(if text == "0" {
                "1".to_owned()
            } else {
                format!("0{text}")
            })
        }
        Value::String(text) => Value::String(format!("{text}-mutated")),
        Value::Number(number) => Value::Number((number.as_u64().unwrap_or_default() + 1).into()),
        Value::Bool(value) => Value::Bool(!value),
        Value::Null => Value::String("not-null".to_owned()),
        Value::Array(values) => {
            let mut changed = values.clone();
            changed.push(json!({"unexpected":true}));
            Value::Array(changed)
        }
        Value::Object(object) => {
            let mut changed = object.clone();
            changed.insert("unexpected".to_owned(), Value::Bool(true));
            Value::Object(changed)
        }
    }
}
fn canonical(value: &Value) -> Vec<u8> {
    fn render(value: &Value) -> String {
        match value {
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
                serde_json::to_string(value).expect("scalar")
            }
            Value::Array(values) => format!(
                "[{}]",
                values.iter().map(render).collect::<Vec<_>>().join(",")
            ),
            Value::Object(object) => {
                let mut keys = object.keys().collect::<Vec<_>>();
                keys.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
                format!(
                    "{{{}}}",
                    keys.into_iter()
                        .map(|key| format!(
                            "{}:{}",
                            serde_json::to_string(key).expect("key"),
                            render(&object[key])
                        ))
                        .collect::<Vec<_>>()
                        .join(",")
                )
            }
        }
    }
    render(value).into_bytes()
}

#[test]
fn rust_real_file_generator_reproduces_the_checked_normalized_projection() {
    let output = Command::new(env!("CARGO_BIN_EXE_generate_aimock_v3_fixture"))
        .arg("--stdout")
        .output()
        .expect("run generator");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        output.stdout,
        include_bytes!("../../../fixtures/chaos-wire/aimock-authority.v3.normalized.json")
    );
    let second = Command::new(env!("CARGO_BIN_EXE_generate_aimock_v3_fixture"))
        .arg("--stdout")
        .output()
        .expect("rerun generator");
    assert_eq!(
        output.stdout, second.stdout,
        "kernel identity and traversal order must not enter normalized bytes"
    );
}

#[test]
fn deterministic_artifacts_parse_and_supplied_keys_never_return_authority() {
    let corpus = fixture();
    let artifacts = &corpus["deterministicArtifacts"];
    let keys: SuppliedPublicKeyring =
        serde_json::from_value(corpus["suppliedKeys"].clone()).expect("keys");
    let action = bytes(&artifacts["actionIdentityBytesBase64"]);
    let action_envelope = bytes(&artifacts["actionEnvelopeBytesBase64"]);
    let control = bytes(&artifacts["controlRequestBytesBase64"]);
    let witness = bytes(&artifacts["witnessPayloadBytesBase64"]);
    let witness_envelope = bytes(&artifacts["witnessEnvelopeBytesBase64"]);
    let freshness = bytes(&artifacts["freshnessPayloadBytesBase64"]);
    let freshness_envelope = bytes(&artifacts["freshnessEnvelopeBytesBase64"]);
    let bundle = bytes(&artifacts["commandBundleBytesBase64"]);
    parse_v3_artifact_for_parity(&action, V3Schema::ActionIdentity).expect("action");
    parse_v3_artifact_for_parity(&control, V3Schema::ControlRequest).expect("control");
    parse_v3_artifact_for_parity(&witness, V3Schema::Witness).expect("witness");
    parse_v3_artifact_for_parity(&freshness, V3Schema::FreshnessLease).expect("freshness");
    parse_v3_artifact_for_parity(&bundle, V3Schema::CommandBundle).expect("bundle");
    let verified = verify_signed_control_envelope_v3_against_supplied_keys(
        &action_envelope,
        V3Schema::ActionIdentity,
        &keys,
    )
    .expect("supplied key action");
    assert_eq!(
        verified.schema_for_offline_inspection(),
        V3Schema::ActionIdentity
    );
    assert_eq!(verified.bytes_for_offline_inspection(), action_envelope);
    verify_signed_control_envelope_v3_against_supplied_keys(
        &witness_envelope,
        V3Schema::Witness,
        &keys,
    )
    .expect("witness");
    verify_signed_control_envelope_v3_against_supplied_keys(
        &freshness_envelope,
        V3Schema::FreshnessLease,
        &keys,
    )
    .expect("freshness");
    for (envelope_bytes, schema) in [
        (&action_envelope, V3Schema::ActionIdentity),
        (&witness_envelope, V3Schema::Witness),
        (&freshness_envelope, V3Schema::FreshnessLease),
    ] {
        let envelope: Value = serde_json::from_slice(envelope_bytes).expect("envelope");
        for (field, original) in envelope.as_object().expect("object") {
            let mut changed = envelope.clone();
            changed[field] = mutate_field(original, field);
            let changed_bytes = canonical(&changed);
            assert!(
                verify_signed_control_envelope_v3_against_supplied_keys(
                    &changed_bytes,
                    schema,
                    &keys
                )
                .is_err(),
                "{schema:?}.{field}"
            );
        }
    }
    let action_value: Value = serde_json::from_slice(&action_envelope).expect("action envelope");
    let action_key_id = action_value["signerKeyId"].as_str().expect("key id");
    let mut wrong_role = keys.clone();
    wrong_role.get_mut(action_key_id).expect("key").role = "host-witness".to_owned();
    assert!(
        verify_signed_control_envelope_v3_against_supplied_keys(
            &action_envelope,
            V3Schema::ActionIdentity,
            &wrong_role
        )
        .is_err()
    );
    let mut wrong_spki = keys.clone();
    wrong_spki.get_mut(action_key_id).expect("key").spki_sha256 = "a".repeat(64);
    assert!(
        verify_signed_control_envelope_v3_against_supplied_keys(
            &action_envelope,
            V3Schema::ActionIdentity,
            &wrong_spki
        )
        .is_err()
    );
    let source = include_str!("../src/aimock_v3.rs");
    assert!(!source.contains("ValidatedChaosAimockV3"));
    assert!(!source.contains("impl From<CryptographicallyVerifiedAgainstSuppliedKeys"));
    assert!(!source.contains("pub struct AuthorityContext"));
}

fn temp_journal() -> (std::path::PathBuf, std::fs::File) {
    let root = std::env::temp_dir().join(format!(
        "chaos-wire-receipt-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).expect("root");
    let path = root.join("journal.jsonl");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .expect("file");
    (path, file)
}
#[test]
fn actual_receipt_requires_write_fsync_reread_reopen_and_rejects_every_mutation() {
    let payload = canonical(
        &json!({"kind":"Abandoned","schemaVersion":"chaos.aimock-abandoned/v3","campaignId":"campaign","scenarioId":"C03","universe":0,"episode":1,"actionId":"action","priorJournal":{"episodeState":"NoEpisode","storeAppendReceipt":null},"terminalState":"Abandoned","cause":"CrashRecoveredBeforeDelivery","diagnosticDetail":null,"proofRef":"proof"}),
    );
    parse_v3_artifact_for_parity(&payload, V3Schema::Abandoned).expect("payload");
    let (path, file) = temp_journal();
    let (mut journal, replay) =
        NativeStoreJournal::open_and_replay(file, EPISODE_JOURNAL_ID).expect("open");
    assert!(replay.is_empty());
    let receipt = journal.append_and_sync(&payload).expect("append");
    let frame =
        encode_native_store_frame_v3(&payload, EPISODE_JOURNAL_ID, 1, ZERO_SHA256).expect("frame");
    drop(journal);
    let mut reopened = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("reopen");
    verify_store_append_receipt_against_descriptor_for_testing(
        &receipt.to_embedded_value(),
        &mut reopened,
        &frame,
        &payload,
    )
    .expect("actual receipt");
    let (_, replayed) = NativeStoreJournal::open_and_replay(
        reopened.try_clone().expect("clone"),
        EPISODE_JOURNAL_ID,
    )
    .expect("replay");
    assert_eq!(replayed, vec![receipt.clone()]);
    let original = receipt.to_embedded_value();
    for field in [
        "journalId",
        "sequence",
        "startOffset",
        "endOffset",
        "framedLength",
        "previousHeadDigest",
        "payloadSha256",
        "frameDigest",
        "headDigest",
    ] {
        let mut mutated = original.clone();
        mutated[field] = match field {
            "journalId" => json!(COMMAND_JOURNAL_ID),
            "sequence" => json!("2"),
            "startOffset" => json!("1"),
            "endOffset" => json!("1"),
            "framedLength" => json!("1"),
            _ => json!("a".repeat(64)),
        };
        assert!(
            verify_store_append_receipt_against_descriptor_for_testing(
                &mutated,
                &mut reopened,
                &frame,
                &payload
            )
            .is_err(),
            "{field}"
        );
    }
    for field in ["device", "inode"] {
        let mut mutated = original.clone();
        mutated["fileIdentity"][field] = json!("999999999");
        assert!(
            verify_store_append_receipt_against_descriptor_for_testing(
                &mutated,
                &mut reopened,
                &frame,
                &payload
            )
            .is_err(),
            "fileIdentity.{field}"
        );
    }
    let frame_value: Value =
        serde_json::from_slice(&frame[..frame.len() - 1]).expect("frame value");
    for (field, original_field) in frame_value.as_object().expect("frame object") {
        let mut changed = frame_value.clone();
        changed[field] = mutate_field(original_field, field);
        let mut changed_bytes = canonical(&changed);
        changed_bytes.push(b'\n');
        assert!(
            verify_store_append_receipt_against_descriptor_for_testing(
                &original,
                &mut reopened,
                &changed_bytes,
                &payload
            )
            .is_err(),
            "frame.{field}"
        );
    }
    let mut frame_mutation = frame.clone();
    frame_mutation[frame.len() / 2] ^= 1;
    assert!(
        verify_store_append_receipt_against_descriptor_for_testing(
            &original,
            &mut reopened,
            &frame_mutation,
            &payload
        )
        .is_err()
    );
    let mut payload_mutation = payload.clone();
    payload_mutation.push(b' ');
    assert!(
        verify_store_append_receipt_against_descriptor_for_testing(
            &original,
            &mut reopened,
            &frame,
            &payload_mutation
        )
        .is_err()
    );
    std::fs::remove_dir_all(path.parent().expect("parent")).expect("cleanup");
}

#[test]
fn unbranded_preview_is_internal_and_has_no_persisted_evidence_conversion() {
    let source = include_str!("../src/aimock_v3.rs");
    assert!(source.contains("struct UnbrandedAppendPreview"));
    assert!(source.contains("fn preview(&self"));
    assert!(!source.contains("pub fn preview"));
    assert!(!source.contains("impl From<UnbrandedAppendPreview"));
    assert!(!source.contains("UnbrandedAppendPreviewForFixtureOnly"));
}

fn normalized_vector_valid(artifact: &Value) -> bool {
    let payload = bytes(&artifact["payloadBytesBase64"]);
    let frame = bytes(&artifact["normalizedFrameBytesBase64"]);
    let receipt = &artifact["normalizedReceipt"];
    let canonical_u64 = |field: &str| {
        receipt[field].as_str().and_then(|text| {
            if !text.is_empty() && (text == "0" || !text.starts_with('0')) {
                text.parse::<u64>().ok()
            } else {
                None
            }
        })
    };
    let (Some(start), Some(end), Some(length)) = (
        canonical_u64("startOffset"),
        canonical_u64("endOffset"),
        canonical_u64("framedLength"),
    ) else {
        return false;
    };
    if end.checked_sub(start) != Some(length)
        || length != frame.len() as u64
        || frame.last() != Some(&b'\n')
        || digest(&payload) != artifact["payloadSha256"]
        || digest(&frame) != artifact["normalizedFrameSha256"]
        || digest(&frame) != receipt["frameDigest"]
        || digest(&payload) != receipt["payloadSha256"]
    {
        return false;
    }
    let Ok(frame_value) = serde_json::from_slice::<Value>(&frame[..frame.len() - 1]) else {
        return false;
    };
    frame_value["version"] == "chaos.test-only-normalized-native-store-frame/v1"
        && frame_value["journalId"] == receipt["journalId"]
        && frame_value["fileIdentitySlot"] == receipt["fileIdentitySlot"]
        && frame_value["sequence"] == receipt["sequence"]
        && frame_value["previousHeadDigest"] == receipt["previousHeadDigest"]
        && frame_value["payloadSha256"] == receipt["payloadSha256"]
        && frame_value["headDigest"] == receipt["headDigest"]
}
fn validate_normalized_frame(artifact: &Value) {
    assert!(normalized_vector_valid(artifact));
}
#[test]
fn normalized_p0_t1_t2_t3_projection_is_closed_and_attestation_is_real() {
    let corpus = fixture();
    let chain = &corpus["normalizedCommandChain"];
    for name in ["P0", "T1", "T2", "T3"] {
        validate_normalized_frame(&chain[name]);
    }
    let p0: Value = serde_json::from_slice(&bytes(&chain["P0"]["payloadBytesBase64"])).expect("P0");
    let t1: Value = serde_json::from_slice(&bytes(&chain["T1"]["payloadBytesBase64"])).expect("T1");
    let t2: Value = serde_json::from_slice(&bytes(&chain["T2"]["payloadBytesBase64"])).expect("T2");
    let t3: Value = serde_json::from_slice(&bytes(&chain["T3"]["payloadBytesBase64"])).expect("T3");
    assert_eq!(
        p0["prospectiveCommittedT1"],
        chain["T1"]["normalizedReceipt"]
    );
    assert_eq!(t2["preparationReceipt"], chain["P0"]["normalizedReceipt"]);
    assert_eq!(t2["committedT1Receipt"], chain["T1"]["normalizedReceipt"]);
    assert_eq!(
        t3["commandCommittedT2Receipt"],
        chain["T2"]["normalizedReceipt"]
    );
    for forbidden in [
        "preparationReceipt",
        "prospectiveCommittedT1",
        "commandRecordSha256",
        "receiverAttestationSha256",
        "frameDigest",
        "headDigest",
        "sequence",
    ] {
        assert!(t1.get(forbidden).is_none(), "{forbidden}");
    }
    for name in ["P0", "T1", "T2", "T3"] {
        let artifact = &chain[name];
        let payload: Value =
            serde_json::from_slice(&bytes(&artifact["payloadBytesBase64"])).expect("payload");
        for (field, original) in payload.as_object().expect("payload object") {
            let mut changed_payload = payload.clone();
            changed_payload[field] = mutate_field(original, field);
            let changed_bytes = canonical(&changed_payload);
            let mut changed = artifact.clone();
            changed["payloadBytesBase64"] = Value::String(BASE64.encode(&changed_bytes));
            changed["payloadSha256"] = Value::String(digest(&changed_bytes));
            assert!(!normalized_vector_valid(&changed), "{name}.{field}");
        }
        for (field, original) in artifact["normalizedReceipt"]
            .as_object()
            .expect("receipt object")
        {
            let mut changed = artifact.clone();
            changed["normalizedReceipt"][field] = mutate_field(original, field);
            assert!(!normalized_vector_valid(&changed), "{name}.receipt.{field}");
        }
    }
    let record = bytes(&chain["commandRecordBytesBase64"]);
    let attestation = bytes(&chain["receiverAttestationBytesBase64"]);
    let keys: SuppliedPublicKeyring =
        serde_json::from_value(corpus["suppliedKeys"].clone()).expect("keys");
    assert!(
        verify_receiver_attestation_v3_against_supplied_keys(&attestation, &record, &keys).is_err(),
        "normalized receipt types must not enter production parser"
    );
}

fn validate_normalized_death(outer_bytes: &[u8], proof_bytes: &[u8], keys: &SuppliedPublicKeyring) {
    let outer: Value = serde_json::from_slice(outer_bytes).expect("outer");
    let proof: Value = serde_json::from_slice(proof_bytes).expect("proof");
    assert_eq!(
        outer["schemaVersion"],
        "chaos.aimock-client-death-attested/v1"
    );
    let payload = &proof["proofPayload"];
    assert_eq!(digest(proof_bytes), outer["aimockDeathProofSha256"]);
    assert_eq!(
        BASE64.encode(proof_bytes),
        outer["aimockDeathProofBytesBase64"]
    );
    let payload_bytes = canonical(payload);
    let mut proof_preimage = b"cortexkit-chaos-aimock-death-proof/v1\0".to_vec();
    proof_preimage.extend_from_slice(&(payload_bytes.len() as u32).to_be_bytes());
    proof_preimage.extend_from_slice(&payload_bytes);
    assert_eq!(digest(&proof_preimage), proof["proofDigest"]);
    for field in [
        "actionId",
        "episode",
        "expectedPriorStoreReceipt",
        "expectedPriorState",
        "attempt",
        "clientHostPid",
        "clientHostStart",
        "receiverEnrollmentDigest",
        "processActivationDigest",
        "admissionHeadDigest",
        "deathEnvelopeSha256",
        "freshnessLeaseEnvelopeSha256",
    ] {
        assert_eq!(outer[field], payload[field], "{field}");
    }
    let death_envelope_bytes = bytes(&outer["deathEnvelopeBytesBase64"]);
    assert_eq!(digest(&death_envelope_bytes), outer["deathEnvelopeSha256"]);
    let envelope: Value = serde_json::from_slice(&death_envelope_bytes).expect("death envelope");
    assert_eq!(
        envelope["schemaVersion"],
        "chaos.aimock-client-death-envelope-signed/v1"
    );
    assert_eq!(envelope["signerRole"], "host-witness");
    let death_payload_bytes = bytes(&envelope["payloadBase64"]);
    assert_eq!(digest(&death_payload_bytes), envelope["payloadSha256"]);
    let death_payload: Value = serde_json::from_slice(&death_payload_bytes).expect("death payload");
    for field in [
        "eventId",
        "campaignId",
        "scenarioId",
        "universe",
        "episode",
        "actionId",
        "expectedPriorState",
        "expectedPriorStoreReceipt",
        "attempt",
        "clientHostPid",
        "clientHostStart",
        "receiverEnrollmentDigest",
        "processActivationDigest",
        "admissionHeadDigest",
    ] {
        assert_eq!(outer[field], death_payload[field], "{field}");
    }
    let key = &keys[envelope["signerKeyId"].as_str().expect("key id")];
    assert_eq!(key.role, "host-witness");
    assert_eq!(key.spki_sha256, envelope["signerSpkiSha256"]);
    let raw_key = BASE64.decode(&key.public_key_base64).expect("raw key");
    let verifying =
        VerifyingKey::from_bytes(raw_key.as_slice().try_into().expect("raw key")).expect("key");
    let signature = Signature::from_slice(&bytes(&envelope["signatureBase64"])).expect("signature");
    let mut preimage = b"cortexkit-chaos-aimock-client-death-envelope/v1\0".to_vec();
    preimage.extend_from_slice(&(death_payload_bytes.len() as u32).to_be_bytes());
    preimage.extend_from_slice(&death_payload_bytes);
    verifying
        .verify_strict(&preimage, &signature)
        .expect("death signature");
    let freshness = bytes(&outer["freshnessLeaseEnvelopeBytesBase64"]);
    assert_eq!(digest(&freshness), outer["freshnessLeaseEnvelopeSha256"]);
    verify_signed_control_envelope_v3_against_supplied_keys(
        &freshness,
        V3Schema::FreshnessLease,
        keys,
    )
    .expect("freshness");
    let attempt = outer["attempt"].as_u64().expect("attempt");
    if attempt == 0 {
        for field in [
            "handlerRef",
            "processRef",
            "handlerIncarnationRef",
            "lockedProviderIdentityDigest",
            "handlerEnteredReceipt",
            "currentAttemptReceipt",
        ] {
            assert!(payload[field].is_null(), "{field}");
        }
        assert_eq!(payload["clientRef"], payload["boundClientRef"]);
    } else {
        assert!(attempt == 1 || attempt == 2);
        for field in [
            "handlerRef",
            "clientRef",
            "processRef",
            "clientIncarnationRef",
            "handlerIncarnationRef",
            "lockedProviderIdentityDigest",
            "handlerEnteredReceipt",
            "currentAttemptReceipt",
        ] {
            assert!(!payload[field].is_null(), "{field}");
        }
    }
}

fn validate_normalized_replacement(envelope_bytes: &[u8], keys: &SuppliedPublicKeyring) {
    let envelope: Value = serde_json::from_slice(envelope_bytes).expect("replacement envelope");
    assert_eq!(
        envelope["schemaVersion"],
        "chaos.aimock-client-replacement-eligibility-envelope/v1"
    );
    assert_eq!(envelope["signerRole"], "host-witness");
    let payload_bytes = bytes(&envelope["payloadBase64"]);
    assert_eq!(digest(&payload_bytes), envelope["payloadSha256"]);
    let payload: Value = serde_json::from_slice(&payload_bytes).expect("replacement payload");
    assert_eq!(
        payload["schemaVersion"],
        "chaos.aimock-client-replacement-eligibility/v1"
    );
    assert_eq!(payload["attempt"], 2);
    assert_eq!(payload["priorState"], "ReleaseAuthorized");
    for forbidden in ["nonce", "acceptedOrdinal", "prospectiveAcceptedOrdinal"] {
        assert!(payload.get(forbidden).is_none());
    }
    assert_eq!(
        digest(&bytes(&payload["oldDeathEnvelopeBytesBase64"])),
        payload["oldDeathEnvelopeSha256"]
    );
    assert_eq!(
        digest(&bytes(&payload["oldAimockDeathProofBytesBase64"])),
        payload["oldAimockDeathProofSha256"]
    );
    let key = &keys[envelope["signerKeyId"].as_str().expect("key id")];
    assert_eq!(key.role, "host-witness");
    assert_eq!(key.spki_sha256, envelope["signerSpkiSha256"]);
    let raw_key = BASE64.decode(&key.public_key_base64).expect("raw key");
    let verifying =
        VerifyingKey::from_bytes(raw_key.as_slice().try_into().expect("raw key")).expect("key");
    let signature = Signature::from_slice(&bytes(&envelope["signatureBase64"])).expect("signature");
    let mut preimage = b"cortexkit-chaos-aimock-client-replacement-eligibility/v1".to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&(payload_bytes.len() as u32).to_be_bytes());
    preimage.extend_from_slice(&payload_bytes);
    verifying
        .verify_strict(&preimage, &signature)
        .expect("replacement signature");
}

#[test]
fn death_attempt_union_replacement_and_abort_crash_cuts_are_explicit() {
    let corpus = fixture();
    let keys: SuppliedPublicKeyring =
        serde_json::from_value(corpus["suppliedKeys"].clone()).expect("keys");
    for (expected, item) in corpus["deathAttempts"]
        .as_array()
        .expect("deaths")
        .iter()
        .enumerate()
    {
        let outer: Value =
            serde_json::from_slice(&bytes(&item["outerBytesBase64"])).expect("outer");
        let proof: Value =
            serde_json::from_slice(&bytes(&item["proofBytesBase64"])).expect("proof");
        let payload = &proof["proofPayload"];
        let outer_bytes = bytes(&item["outerBytesBase64"]);
        let proof_bytes = bytes(&item["proofBytesBase64"]);
        validate_normalized_death(&outer_bytes, &proof_bytes, &keys);
        for (field, original) in outer.as_object().expect("outer object") {
            let mut changed = outer.clone();
            changed[field] = mutate_field(original, field);
            let changed_bytes = canonical(&changed);
            assert!(
                std::panic::catch_unwind(|| validate_normalized_death(
                    &changed_bytes,
                    &proof_bytes,
                    &keys
                ))
                .is_err(),
                "outer.{expected}.{field}"
            );
        }
        for (field, original) in proof.as_object().expect("proof object") {
            let mut changed = proof.clone();
            changed[field] = mutate_field(original, field);
            let changed_bytes = canonical(&changed);
            assert!(
                std::panic::catch_unwind(|| validate_normalized_death(
                    &outer_bytes,
                    &changed_bytes,
                    &keys
                ))
                .is_err(),
                "proof.{expected}.{field}"
            );
        }
        for (field, original) in payload.as_object().expect("proof payload") {
            let mut changed = proof.clone();
            changed["proofPayload"][field] = mutate_field(original, field);
            let changed_bytes = canonical(&changed);
            assert!(
                std::panic::catch_unwind(|| validate_normalized_death(
                    &outer_bytes,
                    &changed_bytes,
                    &keys
                ))
                .is_err(),
                "proofPayload.{expected}.{field}"
            );
        }
        let death_envelope_bytes = bytes(&outer["deathEnvelopeBytesBase64"]);
        let death_envelope: Value =
            serde_json::from_slice(&death_envelope_bytes).expect("death envelope");
        for (field, original) in death_envelope.as_object().expect("death envelope object") {
            let mut changed_envelope = death_envelope.clone();
            changed_envelope[field] = mutate_field(original, field);
            let changed_envelope_bytes = canonical(&changed_envelope);
            let mut changed_outer = outer.clone();
            changed_outer["deathEnvelopeBytesBase64"] =
                Value::String(BASE64.encode(&changed_envelope_bytes));
            changed_outer["deathEnvelopeSha256"] = Value::String(digest(&changed_envelope_bytes));
            let changed_outer_bytes = canonical(&changed_outer);
            assert!(
                std::panic::catch_unwind(|| validate_normalized_death(
                    &changed_outer_bytes,
                    &proof_bytes,
                    &keys
                ))
                .is_err(),
                "deathEnvelope.{expected}.{field}"
            );
        }
        let death_payload_bytes = bytes(&death_envelope["payloadBase64"]);
        let death_payload: Value =
            serde_json::from_slice(&death_payload_bytes).expect("death payload");
        for (field, original) in death_payload.as_object().expect("death payload object") {
            let mut changed_payload = death_payload.clone();
            changed_payload[field] = mutate_field(original, field);
            let changed_payload_bytes = canonical(&changed_payload);
            let mut changed_envelope = death_envelope.clone();
            changed_envelope["payloadBase64"] =
                Value::String(BASE64.encode(&changed_payload_bytes));
            changed_envelope["payloadSha256"] = Value::String(digest(&changed_payload_bytes));
            let changed_envelope_bytes = canonical(&changed_envelope);
            let mut changed_outer = outer.clone();
            changed_outer["deathEnvelopeBytesBase64"] =
                Value::String(BASE64.encode(&changed_envelope_bytes));
            changed_outer["deathEnvelopeSha256"] = Value::String(digest(&changed_envelope_bytes));
            let changed_outer_bytes = canonical(&changed_outer);
            assert!(
                std::panic::catch_unwind(|| validate_normalized_death(
                    &changed_outer_bytes,
                    &proof_bytes,
                    &keys
                ))
                .is_err(),
                "deathPayload.{expected}.{field}"
            );
        }
        assert_eq!(outer["attempt"], expected);
        assert_eq!(payload["attempt"], expected);
        assert_eq!(
            outer["expectedPriorStoreReceipt"],
            payload["expectedPriorStoreReceipt"]
        );
        assert_eq!(outer["clientHostPid"], payload["clientHostPid"]);
        assert_eq!(outer["clientHostStart"], payload["clientHostStart"]);
        if expected == 0 {
            for field in [
                "handlerRef",
                "processRef",
                "handlerIncarnationRef",
                "lockedProviderIdentityDigest",
                "handlerEnteredReceipt",
                "currentAttemptReceipt",
            ] {
                assert!(payload[field].is_null(), "{field}");
            }
            assert_eq!(payload["clientRef"], payload["boundClientRef"]);
        } else {
            for field in [
                "handlerRef",
                "clientRef",
                "processRef",
                "clientIncarnationRef",
                "handlerIncarnationRef",
                "lockedProviderIdentityDigest",
                "handlerEnteredReceipt",
                "currentAttemptReceipt",
            ] {
                assert!(!payload[field].is_null(), "{field}");
            }
        }
    }
    let replacement_envelope_bytes = bytes(&corpus["replacement"]["envelopeBytesBase64"]);
    validate_normalized_replacement(&replacement_envelope_bytes, &keys);
    let replacement_envelope: Value =
        serde_json::from_slice(&replacement_envelope_bytes).expect("replacement envelope");
    for (field, original) in replacement_envelope
        .as_object()
        .expect("replacement envelope object")
    {
        let mut changed = replacement_envelope.clone();
        changed[field] = mutate_field(original, field);
        let changed_bytes = canonical(&changed);
        assert!(
            std::panic::catch_unwind(|| validate_normalized_replacement(&changed_bytes, &keys))
                .is_err(),
            "replacementEnvelope.{field}"
        );
    }
    let replacement_payload_bytes = bytes(&corpus["replacement"]["payloadBytesBase64"]);
    let replacement: Value =
        serde_json::from_slice(&replacement_payload_bytes).expect("replacement");
    for (field, original) in replacement.as_object().expect("replacement payload object") {
        let mut changed_payload = replacement.clone();
        changed_payload[field] = mutate_field(original, field);
        let changed_payload_bytes = canonical(&changed_payload);
        let mut changed_envelope = replacement_envelope.clone();
        changed_envelope["payloadBase64"] = Value::String(BASE64.encode(&changed_payload_bytes));
        changed_envelope["payloadSha256"] = Value::String(digest(&changed_payload_bytes));
        let changed_envelope_bytes = canonical(&changed_envelope);
        assert!(
            std::panic::catch_unwind(|| validate_normalized_replacement(
                &changed_envelope_bytes,
                &keys
            ))
            .is_err(),
            "replacementPayload.{field}"
        );
    }
    assert_eq!(replacement["attempt"], 2);
    assert_eq!(replacement["priorState"], "ReleaseAuthorized");
    for forbidden in ["nonce", "acceptedOrdinal", "prospectiveAcceptedOrdinal"] {
        assert!(replacement.get(forbidden).is_none());
    }
    let aborted: Value = serde_json::from_slice(&bytes(
        &corpus["abortCuts"]["proofBearingAbortedPayloadBytesBase64"],
    ))
    .expect("aborted");
    let crashed: Value = serde_json::from_slice(&bytes(
        &corpus["abortCuts"]["crashBeforeTerminalAbandonedPayloadBytesBase64"],
    ))
    .expect("crash");
    assert_eq!(aborted["cause"], "SignedAbortBeforeDelivery");
    assert!(aborted.get("completeAuthorizedAbortProof").is_some());
    assert_eq!(crashed["cause"], "CrashRecoveredBeforeAbortTerminal");
    assert!(crashed.get("completeAuthorizedAbortProof").is_none());
}

#[test]
fn every_closed_cap_accepts_boundary_and_rejects_plus_one_without_fallback() {
    for class in [
        V3CapClass::SignedArtifact,
        V3CapClass::ControlRequest,
        V3CapClass::CommandBundle,
        V3CapClass::TransactionFrame,
        V3CapClass::LifecycleRecoveryFrame,
        V3CapClass::ProviderDeliveryFrame,
        V3CapClass::ProviderBody,
        V3CapClass::ResponseScript,
        V3CapClass::BootstrapEpoch,
        V3CapClass::AggregateConnection,
    ] {
        let limit = class.inclusive_limit();
        assert!(
            enforce_v3_cap_for_testing(class, &vec![0; limit]).is_ok(),
            "{class:?}"
        );
        assert!(
            enforce_v3_cap_for_testing(class, &vec![0; limit + 1]).is_err(),
            "{class:?}"
        );
    }
}

#[test]
fn strict_dispatch_and_canonical_numeric_unicode_rules_fail_closed() {
    assert!(future_v3_dispatch_accepts_for_testing(
        "ClientDeathAttested",
        "chaos.aimock-client-death-attested/v1"
    ));
    for schema in [
        "chaos.aimock-command-bundle/v2",
        "chaos.signed-control-envelope/v2",
        "chaos.unknown/v99",
    ] {
        assert!(!future_v3_dispatch_accepts_for_testing(
            "AcceptControlCommand",
            schema
        ));
    }
    for raw in [
        br#"{"schemaVersion":"chaos.aimock-abandoned/v3","episode":01}"#.as_slice(),
        br#"{"schemaVersion":"chaos.aimock-abandoned/v3","episode":9007199254740992}"#.as_slice(),
        br#"{"schemaVersion":"chaos.aimock-abandoned/v3","proofRef":"\ud800"}"#.as_slice(),
    ] {
        assert!(parse_v3_artifact_for_parity(raw, V3Schema::Abandoned).is_err());
    }
    let non_bmp = r#"{"a":0,"𐀀":2,"":1}"#.as_bytes();
    assert!(encode_native_store_frame_v3(non_bmp, AUDIT_JOURNAL_ID, 1, ZERO_SHA256).is_ok());
    let wrong_order = r#"{"a":0,"":1,"𐀀":2}"#.as_bytes();
    assert!(encode_native_store_frame_v3(wrong_order, AUDIT_JOURNAL_ID, 1, ZERO_SHA256).is_err());
    for schema in [
        "chaos.aimock-recovery-plan/v1",
        "chaos.aimock-repair-intent/v1",
        "chaos.aimock-repair-completion/v1",
        "chaos.aimock-recovery-inventory/v1",
        "chaos.aimock-safe-prefix-recovery-completed/v1",
        "chaos.aimock-authority-readiness/v1",
    ] {
        assert!(!future_v3_dispatch_accepts_for_testing(
            "AuthorityReadiness",
            schema
        ));
    }
}
