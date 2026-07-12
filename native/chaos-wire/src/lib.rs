use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::fmt::{Display, Formatter};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const SIGNING_DOMAIN: &[u8] = b"cortexkit-chaos-control-envelope\0";
const HOST_WITNESS_DOMAIN: &[u8] = b"cortexkit-chaos-host-witness\0";
const MAX_SIGNED_PAYLOAD_BYTES: usize = 1024 * 1024;
const MAX_PAYLOAD_BASE64_LENGTH: usize = 1_398_104;
pub const MAX_ENVELOPE_BYTES: usize = 1_402_200;

const ENVELOPE_SCHEMA: &str =
    include_str!("../../../src/chaos/schema/signed-control-envelope.v1.schema.json");
const ACTION_SCHEMA: &str =
    include_str!("../../../src/chaos/schema/action-identity.v1.schema.json");
const REQUEST_SCHEMA: &str =
    include_str!("../../../src/chaos/schema/generation-grant-request.v1.schema.json");
const RESPONSE_SCHEMA: &str =
    include_str!("../../../src/chaos/schema/generation-grant-response.v1.schema.json");
const RECEIVER_SCHEMA: &str =
    include_str!("../../../src/chaos/schema/receiver-attestation.v1.schema.json");
const HOST_WITNESS_SCHEMA: &str =
    include_str!("../../../src/chaos/schema/host-witness.v1.schema.json");

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PayloadType {
    ActionIdentity,
    GenerationGrantRequest,
    GenerationGrantResponse,
    ReceiverAttestation,
    SpawnLease,
}

impl PayloadType {
    fn wire_name(self) -> &'static str {
        match self {
            Self::ActionIdentity => "action-identity",
            Self::GenerationGrantRequest => "generation-grant-request",
            Self::GenerationGrantResponse => "generation-grant-response",
            Self::ReceiverAttestation => "receiver-attestation",
            Self::SpawnLease => "spawn-lease",
        }
    }

    fn schema(self) -> &'static str {
        match self {
            Self::ActionIdentity => ACTION_SCHEMA,
            Self::GenerationGrantRequest => REQUEST_SCHEMA,
            Self::GenerationGrantResponse => RESPONSE_SCHEMA,
            Self::ReceiverAttestation => RECEIVER_SCHEMA,
            Self::SpawnLease => SPAWN_LEASE_SCHEMA,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum SignerRole {
    Controller,
    EffectExecutor,
    Stackd,
    HostWitness,
    Agent,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustedKeyEntry {
    pub role: SignerRole,
    pub public_key_base64: String,
}

pub type TrustedKeyring = BTreeMap<String, TrustedKeyEntry>;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedControlEnvelope {
    pub schema_version: String,
    pub protocol_version: u32,
    pub payload_type: PayloadType,
    pub payload_base64: String,
    pub payload_sha256: String,
    pub key_id: String,
    pub signature_base64: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActionType {
    ProcessSignal,
    ContainerRestart,
    PodKill,
    NetworkFault,
    StorageFault,
    ProviderFault,
    ResourcePressure,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReceiverIdentity {
    pub role: SignerRole,
    pub id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActionIdentityPayload {
    pub schema_version: String,
    pub campaign_id: String,
    pub scenario_id: String,
    pub action_id: String,
    pub episode: u64,
    pub phase: String,
    pub admission_head_sha256: String,
    pub root_generation: u64,
    pub storage_generation: Option<u64>,
    pub freshness_lease_id: String,
    pub freshness_lease_sha256: String,
    pub witness_validity_epoch: u64,
    pub capability_manifest_sha256: String,
    pub campaign_admission_sha256: String,
    pub phase_tuple: Value,
    pub action_type: ActionType,
    pub expected_receiver: ReceiverIdentity,
    pub executor_term: u64,
    pub universe: u64,
    pub target: String,
    pub lease_holder_incarnation: String,
    pub lease_acquisition_id: String,
    pub lease_acquisition_token_sha256: String,
    pub evidence_template_sha256: String,
    pub binding_root_sha256: String,
    pub request_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GenerationGrantRequestPayload {
    pub schema_version: String,
    pub campaign_id: String,
    pub universe: u64,
    pub pod_uid: String,
    pub container_name: String,
    pub ephemeral_public_key_base64: String,
    pub boot_nonce_base64: String,
    pub service_account_token_audience: String,
    pub service_account_token_sha256: String,
    pub request_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NestedHostWitness {
    pub payload_base64: String,
    pub payload_sha256: String,
    pub key_id: String,
    pub signature_base64: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GenerationGrantResponsePayload {
    pub schema_version: String,
    pub campaign_id: String,
    pub universe: u64,
    pub grant_id: String,
    pub generation_epoch: u64,
    pub executor_term: u64,
    pub lease_holder_incarnation: String,
    pub lease_acquisition_id: String,
    pub lease_acquisition_token_sha256: String,
    pub request_sha256: String,
    pub grant_lifecycle_sha256: String,
    pub release_authorized_position: DurablePosition,
    pub state: GrantState,
    pub host_witness: NestedHostWitness,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub enum GrantState {
    ReleaseAuthorized,
    Prepared,
    Delivered,
    Consumed,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DurablePosition {
    pub source_id: String,
    pub file_id: String,
    pub executor_term: u64,
    pub sequence: u64,
    pub offset: u64,
    pub record_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostWitnessPayload {
    pub schema_version: String,
    pub campaign_id: String,
    pub universe: u64,
    pub pod_uid: String,
    pub container_name: String,
    pub canonical_container_id: String,
    pub init_pid: u64,
    pub init_start_time_ticks: u64,
    pub boot_nonce_base64: String,
    pub ephemeral_public_key_base64: String,
    pub pod_resource_version: String,
    pub container_started_at: String,
    pub generation_epoch: u64,
    pub executor_term: u64,
    pub lease_holder_incarnation: String,
    pub lease_acquisition_id: String,
    pub lease_acquisition_token_sha256: String,
    pub request_sha256: String,
    pub witnessed_at: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReceiverJournalPosition {
    pub file_id: String,
    pub sequence: u64,
    pub offset: u64,
    pub record_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReceiverAttestationPayload {
    pub schema_version: String,
    pub campaign_id: String,
    pub universe: u64,
    pub action_id: String,
    pub action_type: ActionType,
    pub episode: u64,
    pub executor_term: u64,
    pub expected_receiver: ReceiverIdentity,
    pub receiver_role: SignerRole,
    pub receiver_id: String,
    pub receiver_incarnation: String,
    pub lease_holder_incarnation: String,
    pub lease_acquisition_id: String,
    pub lease_acquisition_token_sha256: String,
    pub effect_sha256: String,
    pub request_sha256: String,
    pub result_sha256: String,
    pub journal: ReceiverJournalPosition,
    pub status: ReceiverStatus,
    pub observed_at_monotonic_ns: u64,
}

#[derive(Debug, Deserialize)]
pub enum ReceiverStatus {
    Accepted,
    Activated,
    Healed,
    Rejected,
}

#[derive(Debug)]
pub enum ValidatedPayload {
    ActionIdentity(ActionIdentityPayload),
    GenerationGrantRequest(GenerationGrantRequestPayload),
    GenerationGrantResponse(GenerationGrantResponsePayload),
    ReceiverAttestation(ReceiverAttestationPayload),
    SpawnLease(Value),
}

#[derive(Debug)]
pub struct ValidatedEnvelope {
    envelope: SignedControlEnvelope,
    payload_bytes: Vec<u8>,
    payload: ValidatedPayload,
    host_witness: Option<HostWitnessPayload>,
}

impl ValidatedEnvelope {
    pub fn envelope(&self) -> &SignedControlEnvelope {
        &self.envelope
    }
    pub fn payload_bytes(&self) -> &[u8] {
        &self.payload_bytes
    }
    pub fn payload(&self) -> &ValidatedPayload {
        &self.payload
    }
    pub fn host_witness(&self) -> Option<&HostWitnessPayload> {
        self.host_witness.as_ref()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct WireError(String);

impl Display for WireError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for WireError {}

fn validate_schema(schema_source: &str, instance: &Value, label: &str) -> Result<(), WireError> {
    let schema: Value = serde_json::from_str(schema_source)
        .map_err(|error| WireError(format!("embedded {label} schema is malformed: {error}")))?;
    let validator = jsonschema::draft7::new(&schema)
        .map_err(|error| WireError(format!("embedded {label} schema cannot compile: {error}")))?;
    let errors: Vec<String> = validator
        .iter_errors(instance)
        .map(|error| format!("{} {error}", error.instance_path()))
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(WireError(format!(
            "{label} schema validation failed: {}",
            errors.join("; ")
        )))
    }
}

fn decode_canonical_base64(
    value: &str,
    field: &str,
    maximum_encoded_length: usize,
) -> Result<Vec<u8>, WireError> {
    if value.len() > maximum_encoded_length {
        return Err(WireError(format!("{field} exceeds its encoded size limit")));
    }
    let decoded = BASE64
        .decode(value)
        .map_err(|error| WireError(format!("{field} is malformed: {error}")))?;
    if BASE64.encode(&decoded) != value {
        return Err(WireError(format!("{field} is not canonical base64")));
    }
    Ok(decoded)
}

pub fn signing_preimage(
    schema_version: &str,
    protocol_version: u32,
    payload_type: PayloadType,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut preimage = Vec::with_capacity(
        SIGNING_DOMAIN.len()
            + schema_version.len()
            + payload_type.wire_name().len()
            + payload_bytes.len()
            + 16,
    );
    preimage.extend_from_slice(SIGNING_DOMAIN);
    preimage.extend_from_slice(schema_version.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(protocol_version.to_string().as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(payload_type.wire_name().as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(payload_bytes);
    preimage
}

fn assert_canonical_signature(signature_bytes: &[u8]) -> Result<(), WireError> {
    const ED25519_GROUP_ORDER_LE: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let scalar = &signature_bytes[32..];
    let scalar_is_canonical = (0..32)
        .rev()
        .find_map(|index| {
            (scalar[index] != ED25519_GROUP_ORDER_LE[index])
                .then(|| scalar[index] < ED25519_GROUP_ORDER_LE[index])
        })
        .unwrap_or(false);
    if scalar_is_canonical {
        Ok(())
    } else {
        Err(WireError(
            "Ed25519 signature scalar is non-canonical".to_owned(),
        ))
    }
}

struct PreparedKey {
    role: SignerRole,
    verifying_key: VerifyingKey,
}

type PreparedKeyring = BTreeMap<String, PreparedKey>;

fn prepare_keyring(trusted_keyring: &TrustedKeyring) -> Result<PreparedKeyring, WireError> {
    let mut prepared = BTreeMap::new();
    let mut key_owners: HashMap<[u8; 32], &str> = HashMap::new();
    for (key_id, entry) in trusted_keyring {
        let bytes = decode_canonical_base64(&entry.public_key_base64, "trusted public key", 44)?;
        let key_array: [u8; 32] = bytes.try_into().map_err(|_| {
            WireError(format!(
                "trusted public key {key_id} must contain exactly 32 bytes"
            ))
        })?;
        if let Some(prior) = key_owners.insert(key_array, key_id) {
            return Err(WireError(format!(
                "trusted public key is duplicated by key IDs {prior} and {key_id}"
            )));
        }
        let verifying_key = VerifyingKey::from_bytes(&key_array).map_err(|error| {
            WireError(format!("trusted public key {key_id} is invalid: {error}"))
        })?;
        if verifying_key.is_weak() {
            return Err(WireError(format!(
                "trusted public key {key_id} is weak or small-order"
            )));
        }
        prepared.insert(
            key_id.clone(),
            PreparedKey {
                role: entry.role,
                verifying_key,
            },
        );
    }
    Ok(prepared)
}

fn verify_signature(
    keyring: &PreparedKeyring,
    key_id: &str,
    required_role: SignerRole,
    preimage: &[u8],
    signature_base64: &str,
) -> Result<(), WireError> {
    let key = keyring
        .get(key_id)
        .ok_or_else(|| WireError(format!("unknown keyId: {key_id}")))?;
    if key.role != required_role {
        return Err(WireError(format!(
            "signer role mismatch for {key_id}: expected {required_role:?}, got {:?}",
            key.role
        )));
    }
    let signature_bytes = decode_canonical_base64(signature_base64, "signatureBase64", 88)?;
    if signature_bytes.len() != 64 {
        return Err(WireError(
            "signatureBase64 must contain exactly 64 signature bytes".to_owned(),
        ));
    }
    assert_canonical_signature(&signature_bytes)?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|error| WireError(format!("signature is malformed: {error}")))?;
    key.verifying_key
        .verify_strict(preimage, &signature)
        .map_err(|_| WireError("Ed25519 signature verification failed".to_owned()))
}

fn parse_payload_value(
    payload_type: PayloadType,
    bytes: &[u8],
) -> Result<(Value, ValidatedPayload), WireError> {
    let value: Value = serde_json::from_slice(bytes).map_err(|error| {
        WireError(format!(
            "{} payload is not strict JSON: {error}",
            payload_type.wire_name()
        ))
    })?;
    validate_schema(payload_type.schema(), &value, payload_type.wire_name())?;
    let typed = match payload_type {
        PayloadType::ActionIdentity => {
            ValidatedPayload::ActionIdentity(serde_json::from_value(value.clone()).map_err(
                |error| WireError(format!("action-identity typed parsing failed: {error}")),
            )?)
        }
        PayloadType::GenerationGrantRequest => ValidatedPayload::GenerationGrantRequest(
            serde_json::from_value(value.clone()).map_err(|error| {
                WireError(format!(
                    "generation-grant-request typed parsing failed: {error}"
                ))
            })?,
        ),
        PayloadType::GenerationGrantResponse => ValidatedPayload::GenerationGrantResponse(
            serde_json::from_value(value.clone()).map_err(|error| {
                WireError(format!(
                    "generation-grant-response typed parsing failed: {error}"
                ))
            })?,
        ),
        PayloadType::SpawnLease => ValidatedPayload::SpawnLease(value.clone()),
        PayloadType::ReceiverAttestation => ValidatedPayload::ReceiverAttestation(
            serde_json::from_value(value.clone()).map_err(|error| {
                WireError(format!(
                    "receiver-attestation typed parsing failed: {error}"
                ))
            })?,
        ),
    };
    Ok((value, typed))
}

fn required_signer_role(
    payload_type: PayloadType,
    payload: &ValidatedPayload,
) -> Result<SignerRole, WireError> {
    match payload_type {
        PayloadType::ActionIdentity => Ok(SignerRole::Controller),
        PayloadType::GenerationGrantRequest => Ok(SignerRole::Stackd),
        PayloadType::GenerationGrantResponse => Ok(SignerRole::EffectExecutor),
        PayloadType::SpawnLease => Ok(SignerRole::HostWitness),
        PayloadType::ReceiverAttestation => {
            let ValidatedPayload::ReceiverAttestation(attestation) = payload else {
                return Err(WireError(
                    "receiver payload type dispatch failed".to_owned(),
                ));
            };
            if attestation.expected_receiver.id != attestation.receiver_id
                || attestation.expected_receiver.role != attestation.receiver_role
            {
                return Err(WireError(
                    "receiver attestation does not match its signed expected receiver identity"
                        .to_owned(),
                ));
            }
            Ok(attestation.receiver_role)
        }
    }
}

fn verify_host_witness(
    response: &GenerationGrantResponsePayload,
    keyring: &PreparedKeyring,
) -> Result<HostWitnessPayload, WireError> {
    let nested = &response.host_witness;
    let bytes = decode_canonical_base64(
        &nested.payload_base64,
        "hostWitness.payloadBase64",
        MAX_PAYLOAD_BASE64_LENGTH,
    )?;
    if bytes.len() > MAX_SIGNED_PAYLOAD_BYTES {
        return Err(WireError("host witness payload exceeds 1 MiB".to_owned()));
    }
    let digest = hex::encode(Sha256::digest(&bytes));
    if digest != nested.payload_sha256 {
        return Err(WireError("host witness payload digest mismatch".to_owned()));
    }
    let mut preimage = Vec::with_capacity(HOST_WITNESS_DOMAIN.len() + bytes.len());
    preimage.extend_from_slice(HOST_WITNESS_DOMAIN);
    preimage.extend_from_slice(&bytes);
    verify_signature(
        keyring,
        &nested.key_id,
        SignerRole::HostWitness,
        &preimage,
        &nested.signature_base64,
    )?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|error| WireError(format!("host-witness payload is not strict JSON: {error}")))?;
    validate_schema(HOST_WITNESS_SCHEMA, &value, "host-witness")?;
    let witness: HostWitnessPayload = serde_json::from_value(value)
        .map_err(|error| WireError(format!("host-witness typed parsing failed: {error}")))?;
    let matches = response.campaign_id == witness.campaign_id
        && response.universe == witness.universe
        && response.generation_epoch == witness.generation_epoch
        && response.executor_term == witness.executor_term
        && response.lease_holder_incarnation == witness.lease_holder_incarnation
        && response.lease_acquisition_id == witness.lease_acquisition_id
        && response.lease_acquisition_token_sha256 == witness.lease_acquisition_token_sha256
        && response.request_sha256 == witness.request_sha256;
    if !matches {
        return Err(WireError(
            "host witness identity does not match generation grant response".to_owned(),
        ));
    }
    Ok(witness)
}

pub fn parse_signed_envelope(
    bytes: &[u8],
    trusted_keyring: &TrustedKeyring,
) -> Result<ValidatedEnvelope, WireError> {
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(WireError(
            "signed envelope exceeds its size limit".to_owned(),
        ));
    }
    if bytes.first() != Some(&b'{') || bytes.last() != Some(&b'}') {
        return Err(WireError(
            "signed envelope must be exact JSON bytes without leading or trailing whitespace"
                .to_owned(),
        ));
    }
    let envelope_value: Value = serde_json::from_slice(bytes)
        .map_err(|error| WireError(format!("signed envelope is malformed: {error}")))?;
    validate_schema(ENVELOPE_SCHEMA, &envelope_value, "signed envelope")?;
    let envelope: SignedControlEnvelope = serde_json::from_value(envelope_value)
        .map_err(|error| WireError(format!("signed envelope typed parsing failed: {error}")))?;
    let payload_bytes = decode_canonical_base64(
        &envelope.payload_base64,
        "payloadBase64",
        MAX_PAYLOAD_BASE64_LENGTH,
    )?;
    if payload_bytes.len() > MAX_SIGNED_PAYLOAD_BYTES {
        return Err(WireError("signed payload exceeds 1 MiB".to_owned()));
    }
    let actual_digest = hex::encode(Sha256::digest(&payload_bytes));
    if actual_digest != envelope.payload_sha256 {
        return Err(WireError(format!(
            "payload digest mismatch: expected {}, got {actual_digest}",
            envelope.payload_sha256
        )));
    }
    let (_, payload) = parse_payload_value(envelope.payload_type, &payload_bytes)?;
    let keyring = prepare_keyring(trusted_keyring)?;
    let signer_role = required_signer_role(envelope.payload_type, &payload)?;
    let preimage = signing_preimage(
        &envelope.schema_version,
        envelope.protocol_version,
        envelope.payload_type,
        &payload_bytes,
    );
    verify_signature(
        &keyring,
        &envelope.key_id,
        signer_role,
        &preimage,
        &envelope.signature_base64,
    )?;
    let host_witness = if let ValidatedPayload::GenerationGrantResponse(response) = &payload {
        Some(verify_host_witness(response, &keyring)?)
    } else {
        None
    };
    Ok(ValidatedEnvelope {
        envelope,
        payload_bytes,
        payload,
        host_witness,
    })
}

const GRANT_LIFECYCLE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/generation-grant-lifecycle.v1.schema.json"
));
const SPAWN_LEASE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/spawn-lease-lifecycle.v1.schema.json"
));
const GRANT_STATES: [&str; 6] = [
    "AwaitingIncarnationAttestation",
    "AwaitingSpawnRelease",
    "ReleaseAuthorized",
    "Prepared",
    "Delivered",
    "Consumed",
];
const SPAWN_STATES: [&str; 3] = ["ChildExecHeld", "SpawnLeaseConsumed", "ChildReleased"];

fn canonical_value(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(value) => value.to_string(),
        Value::Number(value) => value.to_string(),
        Value::String(value) => {
            serde_json::to_string(value).expect("string serialization is infallible")
        }
        Value::Array(values) => format!(
            "[{}]",
            values
                .iter()
                .map(canonical_value)
                .collect::<Vec<_>>()
                .join(",")
        ),
        Value::Object(values) => {
            let mut keys = values.keys().collect::<Vec<_>>();
            keys.sort();
            format!(
                "{{{}}}",
                keys.into_iter()
                    .map(|key| format!(
                        "{}:{}",
                        serde_json::to_string(key).expect("key serialization is infallible"),
                        canonical_value(&values[key])
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
    }
}

fn validate_lifecycle(
    value: &Value,
    schema: &str,
    states: &[&str],
    label: &str,
) -> Result<(), WireError> {
    validate_schema(schema, value, label)?;
    let entries = value
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| WireError(format!("{label} entries missing")))?;
    let first = entries
        .first()
        .and_then(|entry| entry.get("position"))
        .ok_or_else(|| WireError(format!("{label} has no durable position")))?;
    for (index, entry) in entries.iter().enumerate() {
        if entry.get("state").and_then(Value::as_str) != states.get(index).copied() {
            return Err(WireError(format!(
                "{label} skips or reverses required transition"
            )));
        }
        let position = &entry["position"];
        for field in ["sourceId", "fileId", "executorTerm"] {
            if position[field] != first[field] {
                return Err(WireError(format!(
                    "{label} positions must share source and term"
                )));
            }
        }
        if index > 0 {
            let prior = &entries[index - 1]["position"];
            let current_pair = (
                position["sequence"].as_u64().unwrap_or(0),
                position["offset"].as_u64().unwrap_or(0),
            );
            let prior_pair = (
                prior["sequence"].as_u64().unwrap_or(0),
                prior["offset"].as_u64().unwrap_or(0),
            );
            if current_pair <= prior_pair {
                return Err(WireError(format!(
                    "{label} positions are not strictly monotonic"
                )));
            }
        }
    }
    Ok(())
}

pub fn validate_generation_grant_response_lifecycle(
    response: &GenerationGrantResponsePayload,
    lifecycle: &Value,
) -> Result<(), WireError> {
    validate_lifecycle(
        lifecycle,
        GRANT_LIFECYCLE_SCHEMA,
        &GRANT_STATES,
        "generation grant lifecycle",
    )?;
    let lifecycle_digest = hex::encode(Sha256::digest(canonical_value(lifecycle).as_bytes()));
    if lifecycle_digest != response.grant_lifecycle_sha256
        || lifecycle["grantId"] != response.grant_id
        || lifecycle["campaignId"] != response.campaign_id
        || lifecycle["executorTerm"] != response.executor_term
    {
        return Err(WireError(
            "signed grant does not bind exact lifecycle".to_owned(),
        ));
    }
    let response_index = match response.state {
        GrantState::ReleaseAuthorized => 2,
        GrantState::Prepared => 3,
        GrantState::Delivered => 4,
        GrantState::Consumed => 5,
    };
    let entries = lifecycle["entries"]
        .as_array()
        .expect("schema validated entries");
    if entries.len() <= response_index || entries.len() <= 2 {
        return Err(WireError(
            "signed grant exists before legal lifecycle state".to_owned(),
        ));
    }
    if serde_json::to_value(&response.release_authorized_position)
        .map_err(|error| WireError(error.to_string()))?
        != entries[2]["position"]
    {
        return Err(WireError(
            "signed grant does not bind ReleaseAuthorized position".to_owned(),
        ));
    }
    Ok(())
}

pub fn validate_spawn_lease_eligibility(
    response: &GenerationGrantResponsePayload,
    lifecycle: &Value,
    spawn: &Value,
    exact_signed_grant_consumed_sha256: &str,
) -> Result<(), WireError> {
    validate_generation_grant_response_lifecycle(response, lifecycle)?;
    if response.state != GrantState::Consumed
        || lifecycle["entries"].as_array().map_or(0, Vec::len) != GRANT_STATES.len()
    {
        return Err(WireError(
            "spawn lease is ineligible before complete grant Consumed lifecycle".to_owned(),
        ));
    }
    if exact_signed_grant_consumed_sha256.len() != 64
        || !exact_signed_grant_consumed_sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(WireError(
            "signed grant-Consumed digest is malformed".to_owned(),
        ));
    }
    validate_lifecycle(
        spawn,
        SPAWN_LEASE_SCHEMA,
        &SPAWN_STATES,
        "spawn lease lifecycle",
    )?;
    if spawn["campaignId"] != response.campaign_id
        || spawn["grantId"] != response.grant_id
        || spawn["executorTerm"] != response.executor_term
        || spawn["grantConsumedSha256"] != exact_signed_grant_consumed_sha256
    {
        return Err(WireError(
            "spawn lease does not bind exact consumed grant identity".to_owned(),
        ));
    }
    if spawn["singleUseCas"]["position"] != spawn["entries"][1]["position"] {
        return Err(WireError(
            "spawn lease CAS position must equal SpawnLeaseConsumed durable position".to_owned(),
        ));
    }
    Ok(())
}
