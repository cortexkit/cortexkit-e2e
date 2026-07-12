use std::fs;
use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chaos_wire::{
    MAX_ENVELOPE_BYTES, PayloadType, TrustedKeyring, ValidatedPayload, parse_signed_envelope,
    signing_preimage, validate_generation_grant_response_lifecycle,
    verify_action_receiver_attestation,
};
use ed25519_dalek::{Signer, SigningKey};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdverseFixtureSet {
    default_trusted_keyring: TrustedKeyring,
    cases: Vec<AdverseFixture>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdverseFixture {
    name: String,
    error_contains: String,
    trusted_keyring: Option<TrustedKeyring>,
    envelope: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IntegerBoundaryFixture {
    trusted_keyring: TrustedKeyring,
    max_accepted: Value,
    rejected: Vec<AdverseFixture>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawEnvelopeBoundaries {
    max_envelope_bytes: usize,
    first_rejected_envelope_bytes: usize,
    trailing_suffix_base64: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PayloadSizeBoundaries {
    max_decoded_payload_bytes: usize,
    first_rejected_decoded_payload_bytes: usize,
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/chaos-wire")
        .join(name)
}

fn trusted_keyring() -> TrustedKeyring {
    let bytes = fs::read(fixture("trusted-keyring.valid.json")).expect("read trusted keyring");
    serde_json::from_slice(&bytes).expect("parse trusted keyring")
}

fn signed_action_envelope_with_payload_size(payload_size: usize) -> Vec<u8> {
    let digest = "a".repeat(64);
    let mut payload = json!({
        "schemaVersion": "chaos.action-identity/v1",
        "campaignId": "campaign-size",
        "scenarioId": "C03",
        "actionId": "action-size",
        "episode": 1,
        "phase": "effect",
        "admissionHeadSha256": digest,
        "rootGeneration": 1,
        "storageGeneration": null,
        "freshnessLeaseId": "freshness-1",
        "freshnessLeaseSha256": digest,
        "witnessValidityEpoch": 1,
        "capabilityManifestSha256": digest,
        "campaignAdmissionSha256": digest,
        "phaseTuple": { "scenarioId": "C03", "universe": 0, "episode": 1, "phase": "effect" },
        "actionType": "process-signal",
        "expectedReceiver": { "role": "agent", "id": "agent-1", "incarnation": "agent-1-boot-1" },
        "executorTerm": 1,
        "universe": 0,
        "target": "",
        "leaseHolderIncarnation": "executor-1",
        "leaseAcquisitionId": "lease-1",
        "leaseAcquisitionTokenSha256": digest,
        "evidenceTemplateSha256": digest,
        "bindingRootSha256": digest,
        "requestSha256": digest,
    });
    let empty = serde_json::to_vec(&payload).expect("encode empty target payload");
    let padding = payload_size
        .checked_sub(empty.len())
        .filter(|length| *length > 0)
        .expect("payload size can hold fixture");
    payload["target"] = Value::String("x".repeat(padding));
    let payload_bytes = serde_json::to_vec(&payload).expect("encode sized payload");
    assert_eq!(payload_bytes.len(), payload_size);
    let seed: [u8; 32] =
        hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .expect("decode signing seed")
            .try_into()
            .expect("seed length");
    let signing_key = SigningKey::from_bytes(&seed);
    let preimage = signing_preimage(
        "chaos.signed-control-envelope/v2",
        2,
        PayloadType::ActionIdentity,
        "controller-rfc8032",
        &payload_bytes,
    );
    let signature = signing_key.sign(&preimage);
    serde_json::to_vec(&json!({
        "schemaVersion": "chaos.signed-control-envelope/v2",
        "protocolVersion": 2,
        "payloadType": "action-identity",
        "payloadBase64": BASE64.encode(&payload_bytes),
        "payloadSha256": hex::encode(Sha256::digest(&payload_bytes)),
        "keyId": "controller-rfc8032",
        "signatureBase64": BASE64.encode(signature.to_bytes()),
    }))
    .expect("encode signed envelope")
}

#[test]
fn verifies_and_dispatches_exact_payload_bytes_from_shared_golden_fixture() {
    let bytes = fs::read(fixture("signed-envelope.valid.json")).expect("read valid fixture");
    let validated = parse_signed_envelope(&bytes, &trusted_keyring()).expect("validate envelope");
    match validated.payload() {
        ValidatedPayload::ActionIdentity(payload) => {
            assert_eq!(payload.schema_version, "chaos.action-identity/v1");
            assert_eq!(payload.action_id, "action-001");
            assert_eq!(payload.target, "broca-module");
        }
        payload => panic!("expected action identity payload, got {payload:?}"),
    }
}

#[test]
fn verifies_ephemeral_generation_request_proof_of_possession_and_adverse_goldens() {
    let request = fs::read(fixture(
        "signed-envelope.generation-grant-request.valid.json",
    ))
    .expect("read request fixture");
    parse_signed_envelope(&request, &trusted_keyring())
        .expect("verify request proof-of-possession");
    let adverse: Vec<AdverseFixture> = serde_json::from_slice(
        &fs::read(fixture(
            "signed-envelope.generation-grant-request.adverse.json",
        ))
        .expect("read request adverse fixtures"),
    )
    .expect("parse request adverse fixtures");
    for fixture in adverse {
        let bytes = serde_json::to_vec(&fixture.envelope).expect("encode request adverse");
        let error = parse_signed_envelope(&bytes, &trusted_keyring())
            .expect_err(&format!("{} should fail", fixture.name))
            .to_string();
        assert!(
            error.contains(&fixture.error_contains),
            "{}: {error}",
            fixture.name
        );
    }
}

#[test]
fn derives_receiver_role_and_identity_from_signed_payload() {
    let bytes = fs::read(fixture("signed-envelope.receiver-attestation.valid.json"))
        .expect("read receiver fixture");
    let validated =
        parse_signed_envelope(&bytes, &trusted_keyring()).expect("verify receiver fixture");
    match validated.payload() {
        ValidatedPayload::ReceiverAttestation(payload) => {
            assert_eq!(payload.receiver_role, chaos_wire::SignerRole::Agent);
            assert_eq!(payload.receiver_id, "agent-1");
        }
        payload => panic!("expected receiver attestation, got {payload:?}"),
    }
    let action = parse_signed_envelope(
        &fs::read(fixture("signed-envelope.valid.json")).expect("read action fixture"),
        &trusted_keyring(),
    )
    .expect("verify action fixture");
    verify_action_receiver_attestation(&action, &validated)
        .expect("receiver attestation binds exact action");
    let seed = [1_u8; 32];
    let signing_key = SigningKey::from_bytes(&seed);
    let source: Value =
        serde_json::from_slice(validated.payload_bytes()).expect("receiver payload");
    for (field, wrong) in [
        ("campaignId", json!("other")),
        ("scenarioId", json!("C04")),
        ("universe", json!(1)),
        ("episode", json!(2)),
        ("phase", json!("heal")),
        ("actionId", json!("other")),
        ("actionEnvelopeSha256", json!("0".repeat(64))),
        ("admissionHeadSha256", json!("0".repeat(64))),
        ("rootGeneration", json!(2)),
        ("freshnessLeaseId", json!("other")),
        ("freshnessLeaseSha256", json!("0".repeat(64))),
        ("witnessValidityEpoch", json!(2)),
        ("leaseAcquisitionId", json!("other")),
        ("requestSha256", json!("0".repeat(64))),
    ] {
        let mut payload = source.clone();
        payload[field] = wrong;
        let payload_bytes = serde_json::to_vec(&payload).expect("encode receiver payload");
        let signature = signing_key.sign(&signing_preimage(
            "chaos.signed-control-envelope/v2",
            2,
            PayloadType::ReceiverAttestation,
            "agent-fixture",
            &payload_bytes,
        ));
        let bytes = serde_json::to_vec(&json!({
            "schemaVersion":"chaos.signed-control-envelope/v2","protocolVersion":2,
            "payloadType":"receiver-attestation","payloadBase64":BASE64.encode(&payload_bytes),
            "payloadSha256":hex::encode(Sha256::digest(&payload_bytes)),"keyId":"agent-fixture",
            "signatureBase64":BASE64.encode(signature.to_bytes()),
        }))
        .expect("encode receiver envelope");
        let changed =
            parse_signed_envelope(&bytes, &trusted_keyring()).expect("verify changed receiver");
        assert!(
            verify_action_receiver_attestation(&action, &changed).is_err(),
            "{field}"
        );
    }

    let mut changed_incarnation_payload = source.clone();
    changed_incarnation_payload["receiverIncarnation"] = json!("other");
    let payload_bytes =
        serde_json::to_vec(&changed_incarnation_payload).expect("receiver incarnation payload");
    let signature = signing_key.sign(&signing_preimage(
        "chaos.signed-control-envelope/v2",
        2,
        PayloadType::ReceiverAttestation,
        "agent-fixture",
        &payload_bytes,
    ));
    let changed_receiver_bytes = serde_json::to_vec(&json!({"schemaVersion":"chaos.signed-control-envelope/v2","protocolVersion":2,"payloadType":"receiver-attestation","payloadBase64":BASE64.encode(&payload_bytes),"payloadSha256":hex::encode(Sha256::digest(&payload_bytes)),"keyId":"agent-fixture","signatureBase64":BASE64.encode(signature.to_bytes())})).expect("receiver incarnation envelope");
    let mut other_enrollment = trusted_keyring();
    other_enrollment
        .get_mut("agent-fixture")
        .unwrap()
        .receiver_incarnation = Some("other".to_owned());
    let changed_receiver = parse_signed_envelope(&changed_receiver_bytes, &other_enrollment)
        .expect("changed enrolled receiver");
    assert!(verify_action_receiver_attestation(&action, &changed_receiver).is_err());

    let mut changed_action_payload: Value =
        serde_json::from_slice(action.payload_bytes()).expect("action payload");
    changed_action_payload["expectedReceiver"]["incarnation"] = json!("other");
    let changed_action_payload_bytes =
        serde_json::to_vec(&changed_action_payload).expect("changed action payload");
    let controller_seed: [u8; 32] =
        hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap()
            .try_into()
            .unwrap();
    let controller_key = SigningKey::from_bytes(&controller_seed);
    let action_signature = controller_key.sign(&signing_preimage(
        "chaos.signed-control-envelope/v2",
        2,
        PayloadType::ActionIdentity,
        "controller-rfc8032",
        &changed_action_payload_bytes,
    ));
    let changed_action_bytes = serde_json::to_vec(&json!({"schemaVersion":"chaos.signed-control-envelope/v2","protocolVersion":2,"payloadType":"action-identity","payloadBase64":BASE64.encode(&changed_action_payload_bytes),"payloadSha256":hex::encode(Sha256::digest(&changed_action_payload_bytes)),"keyId":"controller-rfc8032","signatureBase64":BASE64.encode(action_signature.to_bytes())})).expect("changed action envelope");
    let changed_action =
        parse_signed_envelope(&changed_action_bytes, &trusted_keyring()).expect("changed action");
    let mut matching_digest_payload = source.clone();
    matching_digest_payload["actionEnvelopeSha256"] =
        json!(hex::encode(Sha256::digest(&changed_action_bytes)));
    let matching_digest_payload_bytes =
        serde_json::to_vec(&matching_digest_payload).expect("matching receiver digest payload");
    let matching_digest_signature = signing_key.sign(&signing_preimage(
        "chaos.signed-control-envelope/v2",
        2,
        PayloadType::ReceiverAttestation,
        "agent-fixture",
        &matching_digest_payload_bytes,
    ));
    let matching_digest_bytes = serde_json::to_vec(&json!({"schemaVersion":"chaos.signed-control-envelope/v2","protocolVersion":2,"payloadType":"receiver-attestation","payloadBase64":BASE64.encode(&matching_digest_payload_bytes),"payloadSha256":hex::encode(Sha256::digest(&matching_digest_payload_bytes)),"keyId":"agent-fixture","signatureBase64":BASE64.encode(matching_digest_signature.to_bytes())})).expect("matching receiver digest envelope");
    let matching_digest_receiver =
        parse_signed_envelope(&matching_digest_bytes, &trusted_keyring())
            .expect("matching digest receiver");
    assert!(
        verify_action_receiver_attestation(&changed_action, &matching_digest_receiver).is_err()
    );
}

#[test]
fn verifies_nested_host_witness_under_disjoint_role() {
    let bytes = fs::read(fixture(
        "signed-envelope.generation-grant-response.valid.json",
    ))
    .expect("read generation response fixture");
    let validated = parse_signed_envelope(&bytes, &trusted_keyring())
        .expect("verify generation response and host witness");
    let witness = validated.host_witness().expect("validated host witness");
    assert_eq!(witness.schema_version, "chaos.host-witness/v1");
    assert!(witness.canonical_container_id.starts_with("containerd://"));
}

#[test]
fn enforces_shared_generation_grant_lifecycle() {
    let envelope = parse_signed_envelope(
        &fs::read(fixture(
            "signed-envelope.generation-grant-response.valid.json",
        ))
        .expect("grant fixture"),
        &trusted_keyring(),
    )
    .expect("grant response");
    let response = match envelope.payload() {
        ValidatedPayload::GenerationGrantResponse(value) => value,
        _ => panic!("wrong payload"),
    };
    let lifecycle: Value = serde_json::from_slice(
        &fs::read(fixture("generation-grant-lifecycle.valid.json")).expect("lifecycle fixture"),
    )
    .expect("lifecycle");
    validate_generation_grant_response_lifecycle(response, &lifecycle)
        .expect("valid authorized lifecycle");
    let adverse: Vec<Value> = serde_json::from_slice(
        &fs::read(fixture("generation-grant-lifecycle.adverse.json"))
            .expect("adverse lifecycle fixture"),
    )
    .expect("adverse lifecycle");
    for case in adverse {
        assert!(
            validate_generation_grant_response_lifecycle(response, &case["lifecycle"]).is_err()
        );
    }
}

#[test]
fn accepts_safe_integer_maximum_and_rejects_unsafe_boundaries() {
    let bytes = fs::read(fixture("signed-envelope.integer-boundaries.json"))
        .expect("read integer fixtures");
    let fixture: IntegerBoundaryFixture =
        serde_json::from_slice(&bytes).expect("parse integer fixtures");
    let max_bytes = serde_json::to_vec(&fixture.max_accepted).expect("encode max envelope");
    parse_signed_envelope(&max_bytes, &fixture.trusted_keyring).expect("accept safe maximum");
    for rejected in fixture.rejected {
        let encoded = serde_json::to_vec(&rejected.envelope).expect("encode rejected envelope");
        let error = parse_signed_envelope(&encoded, &fixture.trusted_keyring)
            .expect_err(&format!("{} should fail", rejected.name))
            .to_string();
        assert!(
            error.contains(&rejected.error_contains),
            "{}: expected {error:?} to contain {:?}",
            rejected.name,
            rejected.error_contains
        );
    }
}

#[test]
fn enforces_shared_decoded_payload_size_boundaries() {
    let bytes =
        fs::read(fixture("payload-size-boundaries.json")).expect("read payload size boundaries");
    let limits: PayloadSizeBoundaries =
        serde_json::from_slice(&bytes).expect("parse payload size boundaries");
    let keyring = trusted_keyring();
    parse_signed_envelope(
        &signed_action_envelope_with_payload_size(limits.max_decoded_payload_bytes),
        &keyring,
    )
    .expect("accept exactly 1 MiB");
    let error = parse_signed_envelope(
        &signed_action_envelope_with_payload_size(limits.first_rejected_decoded_payload_bytes),
        &keyring,
    )
    .expect_err("reject first byte above 1 MiB")
    .to_string();
    assert!(error.contains("exceeds 1 MiB"), "unexpected error: {error}");
}

#[test]
fn enforces_shared_raw_envelope_boundaries() {
    let limits: RawEnvelopeBoundaries = serde_json::from_slice(
        &fs::read(fixture("raw-envelope-boundaries.json")).expect("raw limits fixture"),
    )
    .expect("raw limits");
    assert_eq!(limits.max_envelope_bytes, MAX_ENVELOPE_BYTES);
    let bytes = fs::read(fixture("signed-envelope.valid.json")).expect("valid envelope fixture");
    let keyring = trusted_keyring();
    parse_signed_envelope(&bytes, &keyring).expect("valid raw envelope");
    let mut trailing = bytes.clone();
    trailing.extend(
        BASE64
            .decode(limits.trailing_suffix_base64)
            .expect("suffix"),
    );
    assert!(
        parse_signed_envelope(&trailing, &keyring)
            .unwrap_err()
            .to_string()
            .contains("trailing whitespace")
    );
    let oversized = vec![b' '; limits.first_rejected_envelope_bytes];
    assert!(
        parse_signed_envelope(&oversized, &keyring)
            .unwrap_err()
            .to_string()
            .contains("size limit")
    );
}

#[test]
fn rejects_every_shared_adverse_fixture() {
    let bytes = fs::read(fixture("signed-envelope.adverse.json")).expect("read adverse fixtures");
    let fixture_set: AdverseFixtureSet =
        serde_json::from_slice(&bytes).expect("parse adverse fixtures");
    assert!(!fixture_set.cases.is_empty());
    for fixture in fixture_set.cases {
        let encoded = serde_json::to_vec(&fixture.envelope).expect("encode adverse envelope");
        let keyring = fixture
            .trusted_keyring
            .as_ref()
            .unwrap_or(&fixture_set.default_trusted_keyring);
        let error = parse_signed_envelope(&encoded, keyring)
            .expect_err(&format!("{} should fail", fixture.name))
            .to_string();
        assert!(
            error.contains(&fixture.error_contains),
            "{}: expected {error:?} to contain {:?}",
            fixture.name,
            fixture.error_contains
        );
    }
}
