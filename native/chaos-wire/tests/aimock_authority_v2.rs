use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chaos_wire::{
    ChaosAimockFreshnessLeasePayload, PayloadType, SignedControlEnvelope, SignerRole,
    TrustedKeyEntry, TrustedKeyring, ValidatedChaosAimockActionForParity,
    ValidatedChaosAimockClientDeathForParity, ValidatedChaosAimockClientReplacementForParity,
    ValidatedChaosAimockReceiverAttestationForParity, chaos_aimock_signing_preimage,
    signing_preimage, validate_authority_raw_json_lexemes_for_parity,
    validate_chaos_aimock_action_for_parity, validate_chaos_aimock_client_death_for_parity,
    validate_chaos_aimock_client_replacement_for_parity,
    validate_chaos_aimock_receiver_attestation_for_parity,
};
use ed25519_dalek::{Signer, SigningKey};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Corpus {
    schema_version: String,
    keyring: TrustedKeyring,
    goldens: Vec<Golden>,
    adverse: Vec<Adverse>,
    client_deaths: Vec<ClientDeathGolden>,
    client_death_adverse: Vec<Adverse>,
    client_replacements: Vec<ClientReplacementGolden>,
    client_replacement_adverse: Vec<Adverse>,
    embedded_canonical_vectors: Vec<EmbeddedCanonicalVector>,
    embedded_string_vectors: Vec<EmbeddedStringVector>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EmbeddedStringVector {
    name: String,
    bytes_base64: String,
    sha256: String,
    expected: String,
    error_kind: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EmbeddedCanonicalVector {
    name: String,
    bytes_base64: String,
    sha256: String,
    expected: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Golden {
    name: String,
    operation: String,
    action_envelope_base64: String,
    control_request_base64: String,
    witness_envelope_base64: String,
    freshness_lease_envelope_base64: String,
    command_bundle_base64: String,
    command_record_base64: String,
    persisted_result_base64: String,
    attestation_envelope_base64: String,
    action_signing_preimage_sha256: String,
    witness_signing_preimage_sha256: String,
    freshness_signing_preimage_sha256: String,
    attestation_signing_preimage_sha256: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientDeathGolden {
    name: String,
    prior_state: String,
    death_envelope_base64: String,
    freshness_lease_envelope_base64: String,
    death_proof_base64: String,
    death_signing_preimage_sha256: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientReplacementGolden {
    name: String,
    replacement_envelope_base64: String,
    old_client_death_envelope_base64: String,
    old_client_death_freshness_lease_envelope_base64: String,
    freshness_lease_envelope_base64: String,
    replacement_signing_preimage_sha256: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Adverse {
    name: String,
    golden_index: usize,
    artifact: String,
    path: Option<String>,
    replacement: Option<Value>,
    mutated_sha256: Option<String>,
    expected_parity: String,
}

#[derive(Clone)]
struct FixtureBytes {
    action: Vec<u8>,
    control: Vec<u8>,
    witness: Vec<u8>,
    freshness: Vec<u8>,
    bundle: Vec<u8>,
    record: Vec<u8>,
    result: Vec<u8>,
    attestation: Vec<u8>,
}

fn corpus() -> Corpus {
    serde_json::from_str(include_str!(
        "../../../fixtures/chaos-wire/aimock-authority.v2.json"
    ))
    .expect("shared aimock authority corpus parses")
}

fn bytes(golden: &Golden) -> FixtureBytes {
    let decode = |value: &str| BASE64.decode(value).expect("fixture base64");
    FixtureBytes {
        action: decode(&golden.action_envelope_base64),
        control: decode(&golden.control_request_base64),
        witness: decode(&golden.witness_envelope_base64),
        freshness: decode(&golden.freshness_lease_envelope_base64),
        bundle: decode(&golden.command_bundle_base64),
        record: decode(&golden.command_record_base64),
        result: decode(&golden.persisted_result_base64),
        attestation: decode(&golden.attestation_envelope_base64),
    }
}

fn canonical_value(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(value) => value.to_string(),
        Value::Number(value) => value.to_string(),
        Value::String(value) => serde_json::to_string(value).expect("string serialization"),
        Value::Array(values) => format!(
            "[{}]",
            values
                .iter()
                .map(canonical_value)
                .collect::<Vec<_>>()
                .join(",")
        ),
        Value::Object(object) => {
            let mut sorted = object.iter().collect::<Vec<_>>();
            sorted.sort_by(|(left, _), (right, _)| left.encode_utf16().cmp(right.encode_utf16()));
            format!(
                "{{{}}}",
                sorted
                    .into_iter()
                    .map(|(key, value)| format!(
                        "{}:{}",
                        serde_json::to_string(key).expect("key serialization"),
                        canonical_value(value)
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
    }
}

fn canonical_bytes(value: &Value) -> Vec<u8> {
    canonical_value(value).into_bytes()
}

fn signing_key(name: &str) -> SigningKey {
    let byte = match name {
        "controller" => 11,
        "admission" => 12,
        "witness" => 13,
        "aimock" => 14,
        "other" => 15,
        _ => panic!("unknown fixture key"),
    };
    SigningKey::from_bytes(&[byte; 32])
}

fn key_id(name: &str) -> &'static str {
    match name {
        "controller" => "controller-fixture",
        "admission" => "admission-fixture",
        "witness" => "witness-fixture",
        "aimock" => "aimock-fixture",
        "other" => "aimock-other",
        _ => panic!("unknown fixture key"),
    }
}

fn payload_type(name: &str) -> PayloadType {
    match name {
        "action-identity" => PayloadType::ActionIdentity,
        "aimock-client-death" => PayloadType::AimockClientDeath,
        "aimock-client-replacement" => PayloadType::AimockClientReplacement,
        "aimock-freshness-lease" => PayloadType::AimockFreshnessLease,
        "aimock-witness" => PayloadType::AimockWitness,
        "receiver-attestation" => PayloadType::ReceiverAttestation,
        _ => panic!("unknown payload type"),
    }
}

fn sign_raw_payload(payload_type_name: &str, payload_bytes: &[u8], key_name: &str) -> Vec<u8> {
    let payload_type = payload_type(payload_type_name);
    let key_id = key_id(key_name);
    let preimage = signing_preimage(
        "chaos.signed-control-envelope/v2",
        2,
        payload_type,
        key_id,
        payload_bytes,
    );
    let envelope = serde_json::json!({
        "schemaVersion": "chaos.signed-control-envelope/v2",
        "protocolVersion": 2,
        "payloadType": payload_type_name,
        "payloadBase64": BASE64.encode(payload_bytes),
        "payloadSha256": hex::encode(Sha256::digest(payload_bytes)),
        "keyId": key_id,
        "signatureBase64": BASE64.encode(signing_key(key_name).sign(&preimage).to_bytes()),
    });
    canonical_bytes(&envelope)
}

fn sign_payload(payload_type_name: &str, payload: &Value, key_name: &str) -> Vec<u8> {
    sign_raw_payload(payload_type_name, &canonical_bytes(payload), key_name)
}

fn envelope(bytes: &[u8]) -> SignedControlEnvelope {
    serde_json::from_slice(bytes).expect("fixture envelope")
}

fn payload(bytes: &[u8]) -> Value {
    let envelope = envelope(bytes);
    serde_json::from_slice(
        &BASE64
            .decode(envelope.payload_base64)
            .expect("payload base64"),
    )
    .expect("payload JSON")
}

fn replace_raw_number(bytes: &[u8], field: &str, lexeme: &str) -> Vec<u8> {
    let text = std::str::from_utf8(bytes).expect("fixture JSON UTF-8");
    let prefix = format!("\"{field}\":");
    let start = text.find(&prefix).expect("fixture number field") + prefix.len();
    let end = text[start..]
        .find([',', '}', ']'])
        .map(|offset| start + offset)
        .expect("fixture number delimiter");
    format!("{}{}{}", &text[..start], lexeme, &text[end..]).into_bytes()
}

fn replace_json_string(bytes: &[u8], original: &str, escaped_surrogate: &str) -> Vec<u8> {
    let text = std::str::from_utf8(bytes).expect("surrogate fixture UTF-8");
    let needle = serde_json::to_string(original).expect("surrogate target string");
    let mut matches = text.match_indices(&needle);
    let (index, _) = matches.next().expect("surrogate fixture target");
    assert!(
        matches.next().is_none(),
        "surrogate fixture target must be unique"
    );
    format!(
        "{}\"{}\"{}",
        &text[..index],
        escaped_surrogate,
        &text[index + needle.len()..]
    )
    .into_bytes()
}

fn add_escaped_surrogate_object_key(bytes: &[u8], escaped_surrogate: &str) -> Vec<u8> {
    let text = std::str::from_utf8(bytes).expect("surrogate fixture UTF-8");
    assert!(text.ends_with('}'));
    format!(
        "{},\"{}\":\"forbidden\"}}",
        &text[..text.len() - 1],
        escaped_surrogate
    )
    .into_bytes()
}

fn mutate_current(value: &Value) -> Value {
    match value {
        Value::Null => Value::String("f".repeat(64)),
        Value::Number(number) => Value::Number((number.as_u64().expect("unsigned") + 1).into()),
        Value::String(value)
            if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
        {
            Value::String(format!(
                "{}{}",
                if value.starts_with('a') { "b" } else { "a" },
                &value[1..]
            ))
        }
        Value::String(value)
            if value == "0"
                || (!value.starts_with('0') && value.bytes().all(|byte| byte.is_ascii_digit())) =>
        {
            Value::String((value.parse::<u64>().expect("decimal") + 1).to_string())
        }
        Value::String(value) => Value::String(format!("{value}-mutated")),
        _ => panic!("fixture mutation must end at scalar"),
    }
}

fn mutate_path(root: &mut Value, path: &str, replacement: Option<&Value>) {
    let segments = path.split('.').collect::<Vec<_>>();
    let mut current = root;
    for segment in &segments[..segments.len() - 1] {
        current = current
            .as_object_mut()
            .and_then(|object| object.get_mut(*segment))
            .unwrap_or_else(|| panic!("invalid mutation path {path}"));
    }
    let field = segments.last().expect("mutation path field");
    let object = current.as_object_mut().expect("mutation parent object");
    let mutated = replacement
        .cloned()
        .unwrap_or_else(|| mutate_current(object.get(*field).unwrap_or(&Value::Null)));
    object.insert((*field).to_owned(), mutated);
}

fn apply_adverse(corpus: &Corpus, vector: &Adverse) -> (FixtureBytes, TrustedKeyring) {
    let mut changed = bytes(&corpus.goldens[vector.golden_index]);
    let mut keyring = corpus.keyring.clone();
    let mutate_payload = |source: &[u8], payload_type: &str, key_name: &str| {
        let mut value = payload(source);
        mutate_path(
            &mut value,
            vector.path.as_deref().expect("mutation path"),
            vector.replacement.as_ref(),
        );
        sign_payload(payload_type, &value, key_name)
    };
    match vector.artifact.as_str() {
        "actionPayload" => {
            changed.action = mutate_payload(&changed.action, "action-identity", "controller")
        }
        "freshnessPayload" => {
            changed.freshness =
                mutate_payload(&changed.freshness, "aimock-freshness-lease", "admission")
        }
        "witnessPayload" => {
            changed.witness = mutate_payload(&changed.witness, "aimock-witness", "witness")
        }
        "attestationPayload" => {
            changed.attestation =
                mutate_payload(&changed.attestation, "receiver-attestation", "aimock")
        }
        artifact if artifact.starts_with("rawNumber") => {
            let lexeme = vector
                .replacement
                .as_ref()
                .and_then(Value::as_str)
                .expect("raw number lexeme");
            match artifact {
                "rawNumberMatcher" | "rawNumberResponseScript" => {
                    let mut control: Value =
                        serde_json::from_slice(&changed.control).expect("control request");
                    let arm_spec = control["armSpec"].as_object_mut().expect("Arm spec");
                    let (base64_field, digest_field) = if artifact == "rawNumberMatcher" {
                        ("matcherBytesBase64", "matcherSha256")
                    } else {
                        ("responseScriptBytesBase64", "responseScriptSha256")
                    };
                    let embedded = BASE64
                        .decode(arm_spec[base64_field].as_str().expect("embedded base64"))
                        .expect("embedded bytes");
                    let raw = if artifact == "rawNumberMatcher" {
                        let text = std::str::from_utf8(&embedded).expect("matcher UTF-8");
                        format!("{},\"numberProbe\":{lexeme}}}", &text[..text.len() - 1])
                            .into_bytes()
                    } else {
                        replace_raw_number(&embedded, "delayMs", lexeme)
                    };
                    arm_spec.insert(base64_field.to_owned(), Value::String(BASE64.encode(&raw)));
                    arm_spec.insert(
                        digest_field.to_owned(),
                        Value::String(hex::encode(Sha256::digest(&raw))),
                    );
                    changed.control = canonical_bytes(&control);
                }
                "rawNumberControl" => {
                    changed.control = replace_raw_number(&changed.control, "commandOrdinal", lexeme)
                }
                "rawNumberBundle" => {
                    changed.bundle = replace_raw_number(&changed.bundle, "commandOrdinal", lexeme)
                }
                "rawNumberCommandRecord" => {
                    changed.record = replace_raw_number(&changed.record, "commandOrdinal", lexeme)
                }
                "rawNumberPersistedResult" => {
                    changed.result = replace_raw_number(&changed.result, "episode", lexeme)
                }
                _ => panic!("unknown raw-number artifact {artifact}"),
            }
        }
        "controlRequest" | "commandBundle" | "commandRecord" | "persistedResult" => {
            let target = match vector.artifact.as_str() {
                "controlRequest" => &mut changed.control,
                "commandBundle" => &mut changed.bundle,
                "commandRecord" => &mut changed.record,
                _ => &mut changed.result,
            };
            let mut value: Value = serde_json::from_slice(target).expect("record JSON");
            mutate_path(
                &mut value,
                vector.path.as_deref().expect("path"),
                vector.replacement.as_ref(),
            );
            *target = canonical_bytes(&value);
        }
        "nullArmSpec" => {
            let mut value: Value = serde_json::from_slice(&changed.control).expect("control JSON");
            value["armSpec"] = Value::Null;
            changed.control = canonical_bytes(&value);
        }
        "oversizedControlRequest" => changed.control = vec![b' '; 1024 * 1024 + 1],
        "oversizedCommandBundle" => changed.bundle = vec![b' '; 10 * 1024 * 1024 + 1],
        "oversizedMatcherBytes" => {
            let mut value: Value = serde_json::from_slice(&changed.control).expect("control JSON");
            let oversized = vec![b' '; 128 * 1024 + 1];
            value["armSpec"]["matcherBytesBase64"] = Value::String(BASE64.encode(&oversized));
            value["armSpec"]["matcherSha256"] =
                Value::String(hex::encode(Sha256::digest(&oversized)));
            changed.control = canonical_bytes(&value);
        }
        "actionWrapper" => changed.action.push(b'\n'),
        "freshnessWrapper" => changed.freshness.push(b'\n'),
        "witnessWrapper" => changed.witness.push(b'\n'),
        "attestationWrapper" => changed.attestation.push(b'\n'),
        "v1CommandRecord" => {
            let mut value: Value = serde_json::from_slice(&changed.record).expect("command record");
            value["schemaVersion"] = Value::String("chaos.aimock-command-record/v1".to_owned());
            changed.record = canonical_bytes(&value);
        }
        "v1ActionPayload" => {
            let mut value = payload(&changed.action);
            value["schemaVersion"] = Value::String("chaos.action-identity/v1".to_owned());
            changed.action = sign_payload("action-identity", &value, "controller");
        }
        "v1AttestationPayload" => {
            let mut value = payload(&changed.attestation);
            value["schemaVersion"] = Value::String("chaos.receiver-attestation/v1".to_owned());
            changed.attestation = sign_payload("receiver-attestation", &value, "aimock");
        }
        "wrongActionSigner" => {
            changed.action = sign_payload("action-identity", &payload(&changed.action), "aimock")
        }
        "wrongFreshnessSigner" => {
            changed.freshness = sign_payload(
                "aimock-freshness-lease",
                &payload(&changed.freshness),
                "controller",
            )
        }
        "wrongWitnessSigner" => {
            changed.witness =
                sign_payload("aimock-witness", &payload(&changed.witness), "controller")
        }
        "wrongAttestationSigner" => {
            changed.attestation = sign_payload(
                "receiver-attestation",
                &payload(&changed.attestation),
                "other",
            )
        }
        "weakPublicKey" | "smallOrderPublicKey" => {
            let mut public_key = [0_u8; 32];
            if vector.artifact == "smallOrderPublicKey" {
                public_key[0] = 1;
            }
            keyring.insert(
                "controller-fixture".to_owned(),
                TrustedKeyEntry {
                    role: SignerRole::Controller,
                    public_key_base64: BASE64.encode(public_key),
                    receiver_id: None,
                    receiver_incarnation: None,
                    witness_id: None,
                    witness_enrollment_id: None,
                    witness_incarnation: None,
                    witness_validity_epoch: None,
                },
            );
        }
        "smallOrderSignatureR" => {
            let mut value: Value = serde_json::from_slice(&changed.action).expect("envelope JSON");
            let mut signature = BASE64
                .decode(value["signatureBase64"].as_str().expect("signature"))
                .expect("signature base64");
            signature[..32].fill(0);
            signature[0] = 1;
            value["signatureBase64"] = Value::String(BASE64.encode(signature));
            changed.action = canonical_bytes(&value);
        }
        "oversizedPayload" => {
            changed.action = sign_raw_payload(
                "action-identity",
                &vec![b' '; 1024 * 1024 + 1],
                "controller",
            )
        }
        artifact
            if artifact.starts_with("surrogateHigh") || artifact.starts_with("surrogateLow") =>
        {
            let escaped = if artifact.starts_with("surrogateHigh") {
                "\\ud800"
            } else {
                "\\udc00"
            };
            if artifact.ends_with("Wrapper") {
                changed.action =
                    replace_json_string(&changed.action, "controller-fixture", escaped);
            } else if artifact.ends_with("ActionPayload") {
                let envelope = envelope(&changed.action);
                let payload_bytes = BASE64
                    .decode(envelope.payload_base64)
                    .expect("action payload");
                changed.action = sign_raw_payload(
                    "action-identity",
                    &replace_json_string(&payload_bytes, "aimock-action-ReleaseLatch", escaped),
                    "controller",
                );
            } else if artifact.ends_with("ObjectKey") {
                let envelope = envelope(&changed.action);
                let payload_bytes = BASE64
                    .decode(envelope.payload_base64)
                    .expect("action payload");
                changed.action = sign_raw_payload(
                    "action-identity",
                    &add_escaped_surrogate_object_key(&payload_bytes, escaped),
                    "controller",
                );
            } else if artifact.ends_with("Control") {
                changed.control =
                    replace_json_string(&changed.control, "aimock-action-ReleaseLatch", escaped);
            } else if artifact.ends_with("Witness") {
                let envelope = envelope(&changed.witness);
                let payload_bytes = BASE64
                    .decode(envelope.payload_base64)
                    .expect("witness payload");
                changed.witness = sign_raw_payload(
                    "aimock-witness",
                    &replace_json_string(&payload_bytes, "host-witness-1", escaped),
                    "witness",
                );
            } else if artifact.ends_with("Command") {
                changed.record = replace_json_string(
                    &changed.record,
                    "7777777777777777777777777777777777777777777777777777777777777779",
                    escaped,
                );
            } else {
                changed.result =
                    replace_json_string(&changed.result, "aimock-action-ReleaseLatch", escaped);
            }
        }
        other => panic!("unknown adverse artifact {other}"),
    }
    (changed, keyring)
}

#[derive(Clone)]
struct ClientDeathBytes {
    death: Vec<u8>,
    freshness: Vec<u8>,
    proof: Vec<u8>,
}

fn client_death_bytes(golden: &ClientDeathGolden) -> ClientDeathBytes {
    ClientDeathBytes {
        death: BASE64
            .decode(&golden.death_envelope_base64)
            .expect("death envelope base64"),
        freshness: BASE64
            .decode(&golden.freshness_lease_envelope_base64)
            .expect("death freshness base64"),
        proof: BASE64
            .decode(&golden.death_proof_base64)
            .expect("death proof base64"),
    }
}

fn remove_path(root: &mut Value, path: &str) {
    let segments = path.split('.').collect::<Vec<_>>();
    let mut current = root;
    for segment in &segments[..segments.len() - 1] {
        current = current
            .as_object_mut()
            .and_then(|object| object.get_mut(*segment))
            .unwrap_or_else(|| panic!("invalid removal path {path}"));
    }
    current
        .as_object_mut()
        .expect("removal parent object")
        .remove(*segments.last().expect("removal field"));
}

fn apply_client_death_adverse(
    corpus: &Corpus,
    vector: &Adverse,
) -> (ClientDeathBytes, TrustedKeyring) {
    let mut changed = client_death_bytes(&corpus.client_deaths[vector.golden_index]);
    let keyring = corpus.keyring.clone();
    match vector.artifact.as_str() {
        "deathPayload" | "removeDeathPayload" => {
            let mut value = payload(&changed.death);
            if vector.artifact == "removeDeathPayload" {
                remove_path(&mut value, vector.path.as_deref().expect("removal path"));
            } else {
                mutate_path(
                    &mut value,
                    vector.path.as_deref().expect("death mutation path"),
                    vector.replacement.as_ref(),
                );
            }
            changed.death = sign_payload("aimock-client-death", &value, "witness");
        }
        "rawNumberDeathProof" => {
            let mut value = payload(&changed.death);
            changed.proof = replace_raw_number(
                &changed.proof,
                "attemptOrdinal",
                vector
                    .replacement
                    .as_ref()
                    .and_then(Value::as_str)
                    .expect("raw number lexeme"),
            );
            value["deathProofBase64"] = Value::String(BASE64.encode(&changed.proof));
            value["deathProofSha256"] = Value::String(hex::encode(Sha256::digest(&changed.proof)));
            changed.death = sign_payload("aimock-client-death", &value, "witness");
        }
        "deathProofBytes" => {
            let mut value = payload(&changed.death);
            let mut proof: Value =
                serde_json::from_slice(&changed.proof).expect("death proof JSON");
            proof["deathOutcome"] = Value::String("pid_reused".to_owned());
            changed.proof = canonical_bytes(&proof);
            value["deathProofBase64"] = Value::String(BASE64.encode(&changed.proof));
            changed.death = sign_payload("aimock-client-death", &value, "witness");
        }
        "oversizedDeathProof" => {
            let mut value = payload(&changed.death);
            let oversized = vec![b' '; 256 * 1024 + 1];
            value["deathProofBase64"] = Value::String(BASE64.encode(&oversized));
            value["deathProofSha256"] = Value::String(hex::encode(Sha256::digest(&oversized)));
            changed.death = sign_payload("aimock-client-death", &value, "witness");
        }
        "nullDeathProvider" => {
            let mut value = payload(&changed.death);
            value["providerRequestIdentitySha256"] = Value::Null;
            changed.death = sign_payload("aimock-client-death", &value, "witness");
        }
        "wrongDeathSigner" => {
            changed.death = sign_payload(
                "aimock-client-death",
                &payload(&changed.death),
                "controller",
            );
        }
        "deathWrapper" => changed.death.push(b'\n'),
        other => panic!("unknown client-death adverse artifact {other}"),
    }
    (changed, keyring)
}

fn validate_client_death(
    bytes: &ClientDeathBytes,
    keyring: &TrustedKeyring,
) -> Result<ValidatedChaosAimockClientDeathForParity, chaos_wire::WireError> {
    validate_chaos_aimock_client_death_for_parity(&bytes.death, &bytes.freshness, keyring)
}

#[derive(Clone)]
struct ClientReplacementBytes {
    replacement: Vec<u8>,
    old_death: Vec<u8>,
    old_death_freshness: Vec<u8>,
    freshness: Vec<u8>,
}

fn client_replacement_bytes(golden: &ClientReplacementGolden) -> ClientReplacementBytes {
    let decode = |value: &str| BASE64.decode(value).expect("replacement base64");
    ClientReplacementBytes {
        replacement: decode(&golden.replacement_envelope_base64),
        old_death: decode(&golden.old_client_death_envelope_base64),
        old_death_freshness: decode(&golden.old_client_death_freshness_lease_envelope_base64),
        freshness: decode(&golden.freshness_lease_envelope_base64),
    }
}

fn validate_client_replacement(
    bytes: &ClientReplacementBytes,
    keyring: &TrustedKeyring,
) -> Result<ValidatedChaosAimockClientReplacementForParity, chaos_wire::WireError> {
    validate_chaos_aimock_client_replacement_for_parity(
        &bytes.replacement,
        &bytes.old_death,
        &bytes.old_death_freshness,
        &bytes.freshness,
        keyring,
    )
}

fn apply_client_replacement_adverse(
    corpus: &Corpus,
    vector: &Adverse,
) -> (ClientReplacementBytes, TrustedKeyring) {
    let mut changed = client_replacement_bytes(&corpus.client_replacements[vector.golden_index]);
    if vector.artifact == "rawNumberLinkedDeathProof" {
        let mut old_death = payload(&changed.old_death);
        let proof = BASE64
            .decode(
                old_death["deathProofBase64"]
                    .as_str()
                    .expect("death proof base64"),
            )
            .expect("death proof bytes");
        let raw_proof = replace_raw_number(
            &proof,
            "attemptOrdinal",
            vector
                .replacement
                .as_ref()
                .and_then(Value::as_str)
                .expect("raw number lexeme"),
        );
        old_death["deathProofBase64"] = Value::String(BASE64.encode(&raw_proof));
        old_death["deathProofSha256"] = Value::String(hex::encode(Sha256::digest(&raw_proof)));
        changed.old_death = sign_payload("aimock-client-death", &old_death, "witness");
        return (changed, corpus.keyring.clone());
    }
    assert!(matches!(
        vector.artifact.as_str(),
        "replacementPayload" | "replacementPayloadUnsignedMutation"
    ));
    let mut value = payload(&changed.replacement);
    mutate_path(
        &mut value,
        vector.path.as_deref().expect("replacement mutation path"),
        vector.replacement.as_ref(),
    );
    if vector.artifact == "replacementPayload" {
        changed.replacement = sign_payload("aimock-client-replacement", &value, "witness");
    } else {
        let mut envelope_value: Value =
            serde_json::from_slice(&changed.replacement).expect("replacement envelope JSON");
        let payload_bytes = canonical_bytes(&value);
        envelope_value["payloadBase64"] = Value::String(BASE64.encode(&payload_bytes));
        envelope_value["payloadSha256"] =
            Value::String(hex::encode(Sha256::digest(&payload_bytes)));
        changed.replacement = canonical_bytes(&envelope_value);
    }
    (changed, corpus.keyring.clone())
}

fn validate_all(
    bytes: &FixtureBytes,
    keyring: &TrustedKeyring,
) -> Result<
    (
        ValidatedChaosAimockActionForParity,
        ValidatedChaosAimockReceiverAttestationForParity,
    ),
    chaos_wire::WireError,
> {
    let action = validate_chaos_aimock_action_for_parity(
        &bytes.action,
        &bytes.control,
        &bytes.witness,
        &bytes.freshness,
        keyring,
    )?;
    let attestation = validate_chaos_aimock_receiver_attestation_for_parity(
        &action,
        &bytes.attestation,
        &bytes.bundle,
        &bytes.record,
        &bytes.result,
        keyring,
    )?;
    Ok((action, attestation))
}

#[test]
fn validates_shared_real_signatures_and_stable_preimages() {
    let corpus = corpus();
    assert_eq!(corpus.schema_version, "chaos.aimock-authority-corpus/v7");
    assert_eq!(
        corpus
            .goldens
            .iter()
            .map(|golden| golden.operation.as_str())
            .collect::<Vec<_>>(),
        [
            "ArmLatch",
            "ReleaseLatch",
            "AbortLatch",
            "ArmLatch",
            "AbortLatch",
            "AbortLatch",
        ]
    );
    for golden in &corpus.goldens {
        let bytes = bytes(golden);
        let (action, attestation) =
            validate_all(&bytes, &corpus.keyring).expect("golden validates");
        assert_eq!(
            action.signing_preimage_sha256(),
            golden.action_signing_preimage_sha256
        );
        if golden.name == "unicode" {
            assert_eq!(action.payload().action_id, "aimock-action-valid-😀-𝄞");
        }
        let freshness_envelope = envelope(&bytes.freshness);
        let freshness_lease: ChaosAimockFreshnessLeasePayload = serde_json::from_slice(
            &BASE64
                .decode(&freshness_envelope.payload_base64)
                .expect("freshness payload"),
        )
        .expect("typed freshness payload");
        let command_record: Value =
            serde_json::from_slice(&bytes.record).expect("command record JSON");
        assert_eq!(
            action.payload().freshness.persisted_head_position,
            freshness_lease.persisted_head_position
        );
        assert_eq!(
            command_record["freshnessLeaseEnvelopeSha256"],
            action.payload().freshness.lease_envelope_sha256
        );
        assert_eq!(
            attestation.signing_preimage_sha256(),
            golden.attestation_signing_preimage_sha256
        );
        for (wire, expected) in [
            (&bytes.witness, &golden.witness_signing_preimage_sha256),
            (&bytes.freshness, &golden.freshness_signing_preimage_sha256),
        ] {
            let envelope = envelope(wire);
            let payload_bytes = BASE64.decode(&envelope.payload_base64).expect("payload");
            assert_eq!(
                hex::encode(Sha256::digest(
                    chaos_aimock_signing_preimage(
                        &envelope.schema_version,
                        envelope.protocol_version,
                        envelope.payload_type,
                        &envelope.key_id,
                        &payload_bytes,
                    )
                    .expect("registered aimock signing preimage")
                )),
                *expected
            );
        }
    }
}

#[test]
fn shared_canonicalization_uses_utf16_code_unit_key_order() {
    let corpus = corpus();
    let vector = &corpus.embedded_canonical_vectors[0];
    assert_eq!(vector.name, "utf16-non-bmp-key-order");
    assert_eq!(vector.expected, "accepted");
    let bytes = BASE64
        .decode(&vector.bytes_base64)
        .expect("canonical vector base64");
    assert_eq!(
        std::str::from_utf8(&bytes).expect("canonical vector UTF-8"),
        "{\"😀\":2,\"\":1}"
    );
    let value: Value = serde_json::from_slice(&bytes).expect("canonical vector JSON");
    assert_eq!(canonical_value(&value).as_bytes(), bytes);
    assert_eq!(hex::encode(Sha256::digest(&bytes)), vector.sha256);
}

#[test]
fn shared_raw_json_surrogate_vectors_have_exact_lexical_outcomes() {
    let corpus = corpus();
    assert_eq!(corpus.embedded_string_vectors.len(), 5);
    for vector in &corpus.embedded_string_vectors {
        let bytes = BASE64
            .decode(&vector.bytes_base64)
            .expect("embedded string base64");
        assert_eq!(hex::encode(Sha256::digest(&bytes)), vector.sha256);
        let result = validate_authority_raw_json_lexemes_for_parity(&bytes);
        if vector.expected == "accepted" {
            result.unwrap_or_else(|error| panic!("{} unexpectedly failed: {error}", vector.name));
        } else {
            let error = result.expect_err("lone surrogate must reject").to_string();
            assert!(
                error.contains(&format!(
                    "unpaired {} UTF-16 surrogate",
                    vector.error_kind.as_deref().expect("error kind")
                )),
                "{} failed for the wrong reason: {error}",
                vector.name
            );
        }
    }
}

#[test]
fn every_shared_adverse_vector_has_declared_parity_outcome() {
    let corpus = corpus();
    assert_eq!(corpus.adverse.len(), 353);
    assert_eq!(
        corpus
            .adverse
            .iter()
            .filter(|vector| vector.name.starts_with("mandatory-position-u64-"))
            .count(),
        20
    );
    for vector in &corpus.adverse {
        let (bytes, keyring) = apply_adverse(&corpus, vector);
        if let Some(expected_sha256) = &vector.mutated_sha256 {
            let target = match vector.artifact.as_str() {
                "rawNumberBundle" => &bytes.bundle,
                "rawNumberCommandRecord" => &bytes.record,
                "rawNumberPersistedResult" => &bytes.result,
                _ => &bytes.control,
            };
            assert_eq!(
                hex::encode(Sha256::digest(target)),
                *expected_sha256,
                "{}",
                vector.name
            );
        }
        let result = validate_all(&bytes, &keyring);
        if vector.expected_parity == "accepted" {
            assert!(
                result.is_ok(),
                "{} unexpectedly failed: {:?}",
                vector.name,
                result.err()
            );
        } else if vector.artifact.starts_with("rawNumber") {
            let error = result.expect_err("raw-number vector must fail");
            assert!(
                error.to_string().contains("number") || error.to_string().contains("integer"),
                "{} failed for the wrong reason: {error}",
                vector.name
            );
        } else if vector.artifact.starts_with("surrogate") {
            let error = result.expect_err("surrogate vector must fail");
            assert!(
                error.to_string().contains("surrogate") || error.to_string().contains("hex escape"),
                "{} failed for the wrong reason: {error}",
                vector.name
            );
        } else {
            assert!(result.is_err(), "{} unexpectedly validated", vector.name);
        }
    }
}

#[test]
fn validates_shared_enrolled_client_death_facts_and_stable_preimages() {
    let corpus = corpus();
    assert_eq!(corpus.client_deaths.len(), 4);
    assert_eq!(corpus.client_deaths[0].name, "armed-before-attempt");
    assert_eq!(corpus.client_deaths[1].name, "held-attempt-1");
    assert_eq!(corpus.client_deaths[2].name, "delivery-started-attempt");
    assert_eq!(corpus.client_deaths[3].name, "release-authorized-attempt-1");
    for golden in &corpus.client_deaths {
        let bytes = client_death_bytes(golden);
        let validated = validate_client_death(&bytes, &corpus.keyring)
            .expect("shared client-death golden validates");
        assert_eq!(
            format!(
                "{:?}",
                validated.payload().expected_prior_journal.episode_state
            ),
            golden.prior_state
        );
        assert_eq!(validated.death_proof_bytes(), bytes.proof);
        if golden.prior_state == "Armed" {
            let arm_control: Value = serde_json::from_slice(
                &BASE64
                    .decode(&corpus.goldens[0].control_request_base64)
                    .expect("Arm control request base64"),
            )
            .expect("Arm control request JSON");
            assert_eq!(
                arm_control["armSpec"]["boundClient"],
                serde_json::to_value(&validated.payload().bound_client)
                    .expect("serialize Armed bound client")
            );
            assert_eq!(validated.payload().attempt_ordinal, 0);
            assert!(validated.payload().attempt_identity.is_none());
            assert!(validated.payload().handler_identity.is_none());
            assert!(
                validated
                    .payload()
                    .provider_request_identity_sha256
                    .is_none()
            );
        } else {
            assert!(validated.payload().attempt_ordinal > 0);
            assert!(validated.payload().attempt_identity.is_some());
            assert!(validated.payload().handler_identity.is_some());
            assert!(
                validated
                    .payload()
                    .provider_request_identity_sha256
                    .is_some()
            );
        }
        assert_eq!(
            validated.payload().bound_client.client_binding_id,
            "broca-arm-binding-1"
        );
        if golden.prior_state == "DeliveryStarted" {
            assert_eq!(
                validated.payload().bound_client.client_incarnation,
                "broca-client-incarnation-22-😀-𝄞"
            );
        }
        assert_eq!(
            validated.signing_preimage_sha256(),
            golden.death_signing_preimage_sha256
        );
        let duplicate = validate_client_death(&bytes, &corpus.keyring)
            .expect("parity duplicate parses without minting production authority");
        assert!(validated.is_exact_duplicate_of(&duplicate));
    }
}

#[test]
fn every_shared_client_death_mutation_rejects_in_the_real_parity_validator() {
    let corpus = corpus();
    assert_eq!(corpus.client_death_adverse.len(), 67);
    for vector in &corpus.client_death_adverse {
        assert_eq!(vector.expected_parity, "rejected", "{}", vector.name);
        let (bytes, keyring) = apply_client_death_adverse(&corpus, vector);
        if let Some(expected_sha256) = &vector.mutated_sha256 {
            assert_eq!(
                hex::encode(Sha256::digest(&bytes.proof)),
                *expected_sha256,
                "{}",
                vector.name
            );
        }
        let result = validate_client_death(&bytes, &keyring);
        if vector.artifact == "rawNumberDeathProof" {
            let error = result.expect_err("raw death-proof number must fail");
            assert!(error.to_string().contains("number") || error.to_string().contains("integer"));
        } else {
            assert!(result.is_err(), "{} unexpectedly validated", vector.name);
        }
    }
}

#[test]
fn validates_shared_replacement_and_all_mutations_with_real_parity_authority() {
    let corpus = corpus();
    assert_eq!(corpus.client_replacements.len(), 2);
    assert_eq!(corpus.client_replacements[0].name, "death-before-release");
    assert_eq!(corpus.client_replacements[1].name, "death-after-release");
    for golden in &corpus.client_replacements {
        let bytes = client_replacement_bytes(golden);
        let validated = validate_client_replacement(&bytes, &corpus.keyring)
            .expect("shared client-replacement golden validates");
        let old_death = payload(&bytes.old_death);
        let old_prior: chaos_wire::ChaosAimockJournalPosition =
            serde_json::from_value(old_death["expectedPriorJournal"].clone())
                .expect("old death prior");
        let replacement = validated.payload();
        assert_eq!(
            replacement.old_death_committed_journal.sequence,
            old_prior.sequence + 1
        );
        assert_eq!(
            replacement.old_death_committed_journal.start_offset,
            old_prior.end_offset
        );
        assert_eq!(
            replacement.old_death_committed_journal.episode_state,
            old_prior.episode_state
        );
        if golden.name == "death-before-release" {
            assert_eq!(
                replacement.expected_prior_journal.sequence,
                replacement.old_death_committed_journal.sequence + 1
            );
            assert_eq!(
                replacement.expected_prior_journal.start_offset,
                replacement.old_death_committed_journal.end_offset
            );
        } else {
            assert_eq!(
                replacement.expected_prior_journal,
                replacement.old_death_committed_journal
            );
        }
        assert_eq!(replacement.old_attempt_ordinal, 1);
        assert_eq!(replacement.replacement_attempt_ordinal, 2);
        assert_eq!(
            replacement.client_binding_id,
            replacement.old_bound_client.client_binding_id
        );
        assert_eq!(
            replacement.client_binding_id,
            replacement.new_bound_client.client_binding_id
        );
        assert_ne!(
            replacement.old_bound_client.client_incarnation,
            replacement.new_bound_client.client_incarnation
        );
        assert_eq!(
            validated.signing_preimage_sha256(),
            golden.replacement_signing_preimage_sha256
        );
        let duplicate = validate_client_replacement(&bytes, &corpus.keyring)
            .expect("exact replacement bytes revalidate before durable CAS");
        assert!(validated.is_exact_duplicate_of(&duplicate));
    }

    assert_eq!(corpus.client_replacement_adverse.len(), 46);
    for vector in &corpus.client_replacement_adverse {
        assert_eq!(vector.expected_parity, "rejected", "{}", vector.name);
        let (bytes, keyring) = apply_client_replacement_adverse(&corpus, vector);
        if let Some(expected_sha256) = &vector.mutated_sha256 {
            let linked = payload(&bytes.old_death);
            let proof = BASE64
                .decode(
                    linked["deathProofBase64"]
                        .as_str()
                        .expect("linked proof base64"),
                )
                .expect("linked proof bytes");
            assert_eq!(
                hex::encode(Sha256::digest(&proof)),
                *expected_sha256,
                "{}",
                vector.name
            );
        }
        let result = validate_client_replacement(&bytes, &keyring);
        if vector.artifact == "rawNumberLinkedDeathProof" {
            let error = result.expect_err("raw linked death-proof number must fail");
            assert!(error.to_string().contains("number") || error.to_string().contains("integer"));
        } else {
            assert!(result.is_err(), "{} unexpectedly validated", vector.name);
        }
    }
}

#[test]
fn exact_duplicate_is_the_original_bytes_without_a_second_append() {
    let corpus = corpus();
    let fixture_bytes = bytes(&corpus.goldens[1]);
    let (first_action, first_attestation) =
        validate_all(&fixture_bytes, &corpus.keyring).expect("first validation");
    let (replay_action, replay_attestation) =
        validate_all(&fixture_bytes, &corpus.keyring).expect("replay validation");
    assert!(first_action.is_exact_duplicate_of(&replay_action));
    assert!(first_attestation.is_exact_duplicate_of(&replay_attestation));
    assert_eq!(
        first_attestation.envelope_bytes(),
        replay_attestation.envelope_bytes()
    );
    assert_eq!(
        first_attestation.payload().committed_journal,
        replay_attestation.payload().committed_journal
    );
    let distinct_bytes = bytes(&corpus.goldens[0]);
    let (distinct_action, distinct_attestation) =
        validate_all(&distinct_bytes, &corpus.keyring).expect("distinct validation");
    assert!(!first_action.is_exact_duplicate_of(&distinct_action));
    assert!(!first_attestation.is_exact_duplicate_of(&distinct_attestation));
}
