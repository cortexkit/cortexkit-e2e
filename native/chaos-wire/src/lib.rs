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
pub struct GenerationGrantRequestContext {
    pub campaign_id: String,
    pub universe: u64,
    pub pod_uid: String,
    pub container_name: String,
    pub ephemeral_public_key_base64: String,
    pub boot_nonce_base64: String,
    pub request_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GenerationGrantResponsePayload {
    pub schema_version: String,
    pub campaign_id: String,
    pub universe: u64,
    pub grant_id: String,
    pub request_id: String,
    pub pod_uid: String,
    pub container_name: String,
    pub ephemeral_public_key_base64: String,
    pub boot_nonce_base64: String,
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
    raw_bytes: Vec<u8>,
    signer_spki_sha256: String,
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
    pub fn raw_bytes(&self) -> &[u8] {
        &self.raw_bytes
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
    spki_sha256: String,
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
                spki_sha256: {
                    let mut spki =
                        hex::decode("302a300506032b6570032100").expect("fixed DER prefix");
                    spki.extend_from_slice(&key_array);
                    hex::encode(Sha256::digest(spki))
                },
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

fn reject_noncanonical_json_numbers(bytes: &[u8]) -> Result<(), WireError> {
    let mut index = 0;
    let mut in_string = false;
    let mut escaped = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            index += 1;
            continue;
        }
        if byte == b'"' {
            in_string = true;
            index += 1;
            continue;
        }
        if byte == b'-' || byte.is_ascii_digit() {
            let start = index;
            index += 1;
            while index < bytes.len() && !b",]}: \n\r\t".contains(&bytes[index]) {
                index += 1;
            }
            let token = &bytes[start..index];
            if token == b"-0" || token.iter().any(|byte| matches!(byte, b'.' | b'e' | b'E')) {
                return Err(WireError(
                    "signed payload JSON numbers must use canonical integer lexical form"
                        .to_owned(),
                ));
            }
        } else {
            index += 1;
        }
    }
    Ok(())
}

fn parse_payload_value(
    payload_type: PayloadType,
    bytes: &[u8],
) -> Result<(Value, ValidatedPayload), WireError> {
    reject_noncanonical_json_numbers(bytes)?;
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
    if canonical_value(&envelope_value).as_bytes() != bytes {
        return Err(WireError(
            "signed envelope wrapper must be exact canonical JSON bytes".to_owned(),
        ));
    }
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
    let signer_spki_sha256 = keyring
        .get(&envelope.key_id)
        .expect("signature key exists")
        .spki_sha256
        .clone();
    Ok(ValidatedEnvelope {
        envelope,
        payload_bytes,
        payload,
        host_witness,
        raw_bytes: bytes.to_vec(),
        signer_spki_sha256,
    })
}

const GRANT_LIFECYCLE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/generation-grant-lifecycle.v1.schema.json"
));
const SPAWN_LEASE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/spawn-lease.v1.schema.json"
));
const SPAWN_LIFECYCLE_SCHEMA: &str = include_str!(concat!(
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
const SPAWN_STATES: [&str; 4] = [
    "SpawnLeaseIssued",
    "ChildExecHeld",
    "SpawnLeaseConsumed",
    "ChildReleased",
];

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
        if value
            .get("executorTerm")
            .is_some_and(|term| position["executorTerm"] != *term)
        {
            return Err(WireError(format!(
                "{label} top-level executorTerm does not bind durable position"
            )));
        }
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

pub struct VerifiedGrantLifecycle {
    value: Value,
}
pub struct VerifiedSpawnLifecycle {
    value: Value,
}
pub struct VerifiedGrantConsumed {
    envelope_sha256: String,
    response: GenerationGrantResponsePayload,
    lifecycle: VerifiedGrantLifecycle,
}
pub struct VerifiedHostWitnessEnrollment {
    key_id: String,
    signer_spki_sha256: String,
    campaign_id: String,
    release_manifest_sha256: String,
    machine_id: String,
    boot_id: String,
    node_id: String,
    host_incarnation: String,
    enrollment_epoch: u64,
    validity_epoch: u64,
    admission_head_sha256: String,
    root_generation: u64,
    valid_from_epoch: u64,
    valid_through_epoch: u64,
    revocation_epoch: Option<u64>,
}

pub fn validate_spawn_lease_eligibility(
    grant: &VerifiedGrantConsumed,
    signed_spawn: &ValidatedEnvelope,
    lifecycle: &VerifiedSpawnLifecycle,
    enrollment: &VerifiedHostWitnessEnrollment,
) -> Result<(), WireError> {
    let spawn = match signed_spawn.payload() {
        ValidatedPayload::SpawnLease(value) => value,
        _ => {
            return Err(WireError(
                "spawn lease requires raw verified spawn-lease payload".to_owned(),
            ));
        }
    };
    if signed_spawn.envelope().key_id != enrollment.key_id
        || signed_spawn.signer_spki_sha256 != enrollment.signer_spki_sha256
    {
        return Err(WireError(
            "spawn lease requires valid enrolled host-witness signer".to_owned(),
        ));
    }
    validate_generation_grant_response_lifecycle(&grant.response, &grant.lifecycle.value)?;
    if grant.response.state != GrantState::Consumed
        || grant.lifecycle.value["entries"]
            .as_array()
            .map_or(0, Vec::len)
            != GRANT_STATES.len()
    {
        return Err(WireError(
            "spawn lease is ineligible before complete grant Consumed lifecycle".to_owned(),
        ));
    }
    validate_lifecycle(
        &lifecycle.value,
        SPAWN_LIFECYCLE_SCHEMA,
        &SPAWN_STATES,
        "spawn lease lifecycle",
    )?;
    if spawn["grantConsumedSha256"] != grant.envelope_sha256
        || spawn["campaignId"] != grant.response.campaign_id
        || spawn["grantId"] != grant.response.grant_id
        || spawn["executorTerm"] != grant.response.executor_term
    {
        return Err(WireError(
            "spawn lease does not bind exact consumed grant authority".to_owned(),
        ));
    }
    let raw_sha = hex::encode(Sha256::digest(signed_spawn.raw_bytes()));
    if lifecycle.value["signedSpawnLeaseSha256"] != raw_sha
        || lifecycle.value["spawnLeaseId"] != spawn["spawnLeaseId"]
        || lifecycle.value["rowKey"] != spawn["singleUseRow"]["rowKey"]
        || lifecycle.value["singleUseCas"]["position"] != lifecycle.value["entries"][2]["position"]
    {
        return Err(WireError(
            "spawn lifecycle does not bind issued payload and exact CAS position".to_owned(),
        ));
    }
    if spawn["campaignId"] != enrollment.campaign_id
        || spawn["releaseManifestSha256"] != enrollment.release_manifest_sha256
        || spawn["machineId"] != enrollment.machine_id
        || spawn["bootId"] != enrollment.boot_id
        || spawn["nodeId"] != enrollment.node_id
        || spawn["hostIncarnation"] != enrollment.host_incarnation
        || spawn["enrollmentEpoch"] != enrollment.enrollment_epoch
        || spawn["hostWitnessSignerSpkiSha256"] != enrollment.signer_spki_sha256
        || spawn["admissionHeadSha256"] != enrollment.admission_head_sha256
        || spawn["rootGeneration"] != enrollment.root_generation
        || spawn["witnessValidityEpoch"] != enrollment.validity_epoch
    {
        return Err(WireError(
            "spawn lease does not bind every enrolled witness identity/epoch".to_owned(),
        ));
    }
    let witness_epoch = spawn["witnessValidityEpoch"]
        .as_u64()
        .ok_or_else(|| WireError("spawn lease witness validity epoch missing".to_owned()))?;
    if witness_epoch < enrollment.valid_from_epoch
        || witness_epoch >= enrollment.valid_through_epoch
        || enrollment
            .revocation_epoch
            .is_some_and(|epoch| witness_epoch >= epoch)
    {
        return Err(WireError(
            "spawn lease witness epoch is outside nonrevoked enrollment validity bounds".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod authority_tests {
    use super::*;
    use serde_json::json;

    fn position(sequence: u64) -> Value {
        json!({"sourceId":"wal","fileId":"fen.wal","executorTerm":1,"sequence":sequence,"offset":0,"recordSha256":format!("{:064x}", sequence)})
    }

    fn fixture() -> (
        VerifiedGrantConsumed,
        ValidatedEnvelope,
        VerifiedSpawnLifecycle,
        VerifiedHostWitnessEnrollment,
    ) {
        let grant_lifecycle = json!({"schemaVersion":"chaos.generation-grant-lifecycle/v1","campaignId":"campaign-1","grantId":"grant-1","executorTerm":1,"entries": GRANT_STATES.iter().enumerate().map(|(index,state)| json!({"state":state,"position":position(index as u64 + 1)})).collect::<Vec<_>>()});
        let grant_digest =
            hex::encode(Sha256::digest(canonical_value(&grant_lifecycle).as_bytes()));
        let response = GenerationGrantResponsePayload {
            schema_version: "chaos.generation-grant-response/v1".to_owned(),
            campaign_id: "campaign-1".to_owned(),
            universe: 0,
            grant_id: "grant-1".to_owned(),
            request_id: "request-1".to_owned(),
            pod_uid: "pod-1".to_owned(),
            container_name: "stackd".to_owned(),
            ephemeral_public_key_base64: BASE64.encode([1_u8; 32]),
            boot_nonce_base64: BASE64.encode([2_u8; 24]),
            generation_epoch: 1,
            executor_term: 1,
            lease_holder_incarnation: "lease-holder".to_owned(),
            lease_acquisition_id: "lease".to_owned(),
            lease_acquisition_token_sha256: "a".repeat(64),
            request_sha256: "b".repeat(64),
            grant_lifecycle_sha256: grant_digest,
            release_authorized_position: serde_json::from_value(position(3)).expect("position"),
            state: GrantState::Consumed,
            host_witness: NestedHostWitness {
                payload_base64: "e30=".to_owned(),
                payload_sha256: "c".repeat(64),
                key_id: "host-key".to_owned(),
                signature_base64: BASE64.encode([0_u8; 64]),
            },
        };
        let grant = VerifiedGrantConsumed {
            envelope_sha256: "d".repeat(64),
            response,
            lifecycle: VerifiedGrantLifecycle {
                value: grant_lifecycle,
            },
        };
        let spawn_payload = json!({"schemaVersion":"chaos.spawn-lease/v1","spawnLeaseId":"spawn-1","campaignId":"campaign-1","grantId":"grant-1","grantConsumedSha256":"d".repeat(64),"releaseManifestSha256":"5".repeat(64),"machineId":"machine","bootId":"boot","nodeId":"node","hostIncarnation":"host","enrollmentEpoch":1,"hostWitnessSignerSpkiSha256":"6".repeat(64),"freshnessLease":{"leaseId":"fresh","digest":"e".repeat(64),"expiresAt":"2026-07-12T00:00:00Z","policy":"MustBeFreshAtConsume"},"admissionHeadSha256":"f".repeat(64),"witnessValidityEpoch":1,"rootGeneration":1,"storageGeneration":null,"executorTerm":1,"executableRootLease":{"leaseId":"root","digest":"1".repeat(64),"expiresAt":"2026-07-12T00:00:00Z"},"containerId":"containerd://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","launcherFd":{"fd":3,"identity":"launcher","sha256":"2".repeat(64)},"executableFd":{"fd":4,"identity":"executable","sha256":"3".repeat(64)},"intendedChildIdentity":"child","issuedPosition":position(1),"expiresAt":"2026-07-12T00:00:00Z","maxLeaseSeconds":60,"singleUseRow":{"rowKey":"row","expectedState":"Issued"}});
        let raw = b"spawn-envelope".to_vec();
        let raw_sha = hex::encode(Sha256::digest(&raw));
        let envelope = ValidatedEnvelope {
            envelope: SignedControlEnvelope {
                schema_version: "chaos.signed-control-envelope/v1".to_owned(),
                protocol_version: 1,
                payload_type: PayloadType::SpawnLease,
                payload_base64: BASE64.encode(serde_json::to_vec(&spawn_payload).expect("payload")),
                payload_sha256: "4".repeat(64),
                key_id: "host-key".to_owned(),
                signature_base64: BASE64.encode([0_u8; 64]),
            },
            payload_bytes: serde_json::to_vec(&spawn_payload).expect("payload"),
            payload: ValidatedPayload::SpawnLease(spawn_payload),
            host_witness: None,
            raw_bytes: raw,
            signer_spki_sha256: "6".repeat(64),
        };
        let entries = SPAWN_STATES
            .iter()
            .enumerate()
            .map(|(index, state)| json!({"state":state,"position":position(index as u64 + 1)}))
            .collect::<Vec<_>>();
        let lifecycle = VerifiedSpawnLifecycle {
            value: json!({"schemaVersion":"chaos.spawn-lease-lifecycle/v1","spawnLeaseId":"spawn-1","campaignId":"campaign-1","grantId":"grant-1","signedSpawnLeaseSha256":raw_sha,"executorTerm":1,"rowKey":"row","entries":entries,"singleUseCas":{"rowKey":"row","from":"Issued","to":"Consumed","affectedRows":1,"position":position(3)}}),
        };
        let enrollment = VerifiedHostWitnessEnrollment {
            key_id: "host-key".to_owned(),
            signer_spki_sha256: "6".repeat(64),
            campaign_id: "campaign-1".to_owned(),
            release_manifest_sha256: "5".repeat(64),
            machine_id: "machine".to_owned(),
            boot_id: "boot".to_owned(),
            node_id: "node".to_owned(),
            host_incarnation: "host".to_owned(),
            enrollment_epoch: 1,
            validity_epoch: 1,
            admission_head_sha256: "f".repeat(64),
            root_generation: 1,
            valid_from_epoch: 1,
            valid_through_epoch: 2,
            revocation_epoch: None,
        };
        (grant, envelope, lifecycle, enrollment)
    }

    #[test]
    fn canonical_integer_lexemes_match_typescript_policy() {
        for bytes in [
            br#"{"value":1.0}"#.as_slice(),
            br#"{"value":1e0}"#.as_slice(),
            br#"{"value":-0}"#.as_slice(),
        ] {
            assert!(reject_noncanonical_json_numbers(bytes).is_err());
        }
        assert!(reject_noncanonical_json_numbers(br#"{"value":1}"#).is_ok());
    }

    #[test]
    fn opaque_spawn_authority_enforces_signer_digest_state_and_cas() {
        let (grant, spawn, lifecycle, enrollment) = fixture();
        validate_spawn_lease_eligibility(&grant, &spawn, &lifecycle, &enrollment)
            .expect("eligible");
        let (grant, mut spawn, lifecycle, enrollment) = fixture();
        spawn.envelope.key_id = "wrong".to_owned();
        assert!(validate_spawn_lease_eligibility(&grant, &spawn, &lifecycle, &enrollment).is_err());
        for field in [
            "releaseManifestSha256",
            "machineId",
            "bootId",
            "nodeId",
            "hostIncarnation",
            "enrollmentEpoch",
            "hostWitnessSignerSpkiSha256",
            "witnessValidityEpoch",
        ] {
            let (grant, mut spawn, lifecycle, enrollment) = fixture();
            if let ValidatedPayload::SpawnLease(value) = &mut spawn.payload {
                value[field] = json!("wrong");
            }
            assert!(
                validate_spawn_lease_eligibility(&grant, &spawn, &lifecycle, &enrollment).is_err(),
                "field {field}"
            );
        }
        let (grant, spawn, lifecycle, mut enrollment) = fixture();
        enrollment.signer_spki_sha256 = "7".repeat(64);
        assert!(validate_spawn_lease_eligibility(&grant, &spawn, &lifecycle, &enrollment).is_err());
        let (mut grant, spawn, lifecycle, enrollment) = fixture();
        grant.envelope_sha256 = "0".repeat(64);
        assert!(validate_spawn_lease_eligibility(&grant, &spawn, &lifecycle, &enrollment).is_err());
        let (grant, spawn, mut lifecycle, enrollment) = fixture();
        lifecycle.value["singleUseCas"]["affectedRows"] = json!(0);
        assert!(validate_spawn_lease_eligibility(&grant, &spawn, &lifecycle, &enrollment).is_err());
    }
}
