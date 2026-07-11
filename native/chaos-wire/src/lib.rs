use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Display, Formatter};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};

pub const SIGNING_DOMAIN: &[u8] = b"cortexkit-chaos-control-envelope\0";
const SCHEMA_VERSION: &str = "chaos.signed-control-envelope/v1";
const PROTOCOL_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PayloadType {
    ActionIdentity,
    GenerationGrantRequest,
    GenerationGrantResponse,
    ReceiverAttestation,
}

impl PayloadType {
    fn wire_name(self) -> &'static str {
        match self {
            Self::ActionIdentity => "action-identity",
            Self::GenerationGrantRequest => "generation-grant-request",
            Self::GenerationGrantResponse => "generation-grant-response",
            Self::ReceiverAttestation => "receiver-attestation",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum SignerRole {
    Controller,
    EffectExecutor,
    Stackd,
    NodeWitness,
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
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActionIdentityPayload {
    pub schema_version: String,
    pub campaign_id: String,
    pub scenario_id: String,
    pub action_id: String,
    pub executor_term: u64,
    pub universe: u64,
    pub target: String,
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
pub struct GenerationGrantResponsePayload {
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
    pub witness_sha256: String,
    pub witness_signature_base64: String,
    pub request_sha256: String,
    pub grant_id: String,
    pub state: GrantState,
}

#[derive(Debug, Deserialize)]
pub enum GrantState {
    AwaitingSpawnRelease,
    Prepared,
    Delivered,
    Consumed,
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
    pub episode: u64,
    pub executor_term: u64,
    pub receiver_id: String,
    pub receiver_incarnation: String,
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
}

#[derive(Debug)]
pub struct ValidatedEnvelope {
    pub envelope: SignedControlEnvelope,
    pub payload_bytes: Vec<u8>,
    pub payload: ValidatedPayload,
}

#[derive(Debug, PartialEq, Eq)]
pub struct WireError(String);

impl Display for WireError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for WireError {}

fn decode_canonical_base64(value: &str, field: &str) -> Result<Vec<u8>, WireError> {
    let decoded = BASE64
        .decode(value)
        .map_err(|error| WireError(format!("{field} is malformed: {error}")))?;
    if BASE64.encode(&decoded) != value {
        return Err(WireError(format!("{field} is not canonical base64")));
    }
    Ok(decoded)
}

fn validate_digest(value: &str, field: &str) -> Result<(), WireError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(WireError(format!("{field} is malformed")));
    }
    Ok(())
}

fn require_nonempty(value: &str, field: &str) -> Result<(), WireError> {
    if value.is_empty() {
        return Err(WireError(format!("{field} must not be empty")));
    }
    Ok(())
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

fn validate_action_identity(payload: &ActionIdentityPayload) -> Result<(), WireError> {
    if payload.schema_version != "chaos.action-identity/v1" {
        return Err(WireError(
            "action payload schemaVersion must be chaos.action-identity/v1".to_owned(),
        ));
    }
    for (value, field) in [
        (&payload.campaign_id, "campaignId"),
        (&payload.scenario_id, "scenarioId"),
        (&payload.action_id, "actionId"),
        (&payload.target, "target"),
    ] {
        require_nonempty(value, field)?;
    }
    if payload.executor_term == 0 {
        return Err(WireError("executorTerm must be positive".to_owned()));
    }
    validate_digest(&payload.evidence_template_sha256, "evidenceTemplateSha256")?;
    validate_digest(&payload.binding_root_sha256, "bindingRootSha256")?;
    validate_digest(&payload.request_sha256, "requestSha256")
}

fn validate_generation_request(payload: &GenerationGrantRequestPayload) -> Result<(), WireError> {
    if payload.schema_version != "chaos.generation-grant-request/v1" {
        return Err(WireError(
            "generation request schemaVersion must be chaos.generation-grant-request/v1".to_owned(),
        ));
    }
    for (value, field) in [
        (&payload.campaign_id, "campaignId"),
        (&payload.pod_uid, "podUid"),
        (&payload.container_name, "containerName"),
        (
            &payload.service_account_token_audience,
            "serviceAccountTokenAudience",
        ),
        (&payload.request_id, "requestId"),
    ] {
        require_nonempty(value, field)?;
    }
    let public_key = decode_canonical_base64(
        &payload.ephemeral_public_key_base64,
        "ephemeralPublicKeyBase64",
    )?;
    if public_key.len() != 32 {
        return Err(WireError(
            "ephemeralPublicKeyBase64 must contain exactly 32 bytes".to_owned(),
        ));
    }
    if decode_canonical_base64(&payload.boot_nonce_base64, "bootNonceBase64")?.len() < 16 {
        return Err(WireError(
            "bootNonceBase64 must contain at least 16 bytes".to_owned(),
        ));
    }
    validate_digest(
        &payload.service_account_token_sha256,
        "serviceAccountTokenSha256",
    )
}

fn validate_generation_response(payload: &GenerationGrantResponsePayload) -> Result<(), WireError> {
    if payload.schema_version != "chaos.generation-grant-response/v1" {
        return Err(WireError(
            "generation response schemaVersion must be chaos.generation-grant-response/v1"
                .to_owned(),
        ));
    }
    for (value, field) in [
        (&payload.campaign_id, "campaignId"),
        (&payload.pod_uid, "podUid"),
        (&payload.container_name, "containerName"),
        (&payload.canonical_container_id, "canonicalContainerId"),
        (&payload.pod_resource_version, "podResourceVersion"),
        (&payload.container_started_at, "containerStartedAt"),
        (&payload.lease_holder_incarnation, "leaseHolderIncarnation"),
        (&payload.lease_acquisition_id, "leaseAcquisitionId"),
        (&payload.grant_id, "grantId"),
    ] {
        require_nonempty(value, field)?;
    }
    if !payload.canonical_container_id.contains("://") {
        return Err(WireError("canonicalContainerId is malformed".to_owned()));
    }
    if payload.init_pid == 0
        || payload.init_start_time_ticks == 0
        || payload.generation_epoch == 0
        || payload.executor_term == 0
    {
        return Err(WireError(
            "generation response identity counters must be positive".to_owned(),
        ));
    }
    let public_key = decode_canonical_base64(
        &payload.ephemeral_public_key_base64,
        "ephemeralPublicKeyBase64",
    )?;
    if public_key.len() != 32 {
        return Err(WireError(
            "ephemeralPublicKeyBase64 must contain exactly 32 bytes".to_owned(),
        ));
    }
    if decode_canonical_base64(&payload.boot_nonce_base64, "bootNonceBase64")?.len() < 16 {
        return Err(WireError(
            "bootNonceBase64 must contain at least 16 bytes".to_owned(),
        ));
    }
    if decode_canonical_base64(&payload.witness_signature_base64, "witnessSignatureBase64")?
        .is_empty()
    {
        return Err(WireError(
            "witnessSignatureBase64 must not be empty".to_owned(),
        ));
    }
    validate_digest(&payload.witness_sha256, "witnessSha256")?;
    validate_digest(&payload.request_sha256, "requestSha256")
}

fn validate_receiver_attestation(payload: &ReceiverAttestationPayload) -> Result<(), WireError> {
    if payload.schema_version != "chaos.receiver-attestation/v1" {
        return Err(WireError(
            "receiver attestation schemaVersion must be chaos.receiver-attestation/v1".to_owned(),
        ));
    }
    for (value, field) in [
        (&payload.campaign_id, "campaignId"),
        (&payload.action_id, "actionId"),
        (&payload.receiver_id, "receiverId"),
        (&payload.receiver_incarnation, "receiverIncarnation"),
        (&payload.journal.file_id, "journal.fileId"),
    ] {
        require_nonempty(value, field)?;
    }
    if payload.episode == 0 || payload.executor_term == 0 || payload.journal.sequence == 0 {
        return Err(WireError(
            "receiver attestation identity counters must be positive".to_owned(),
        ));
    }
    validate_digest(&payload.effect_sha256, "effectSha256")?;
    validate_digest(&payload.request_sha256, "requestSha256")?;
    validate_digest(&payload.result_sha256, "resultSha256")?;
    validate_digest(&payload.journal.record_sha256, "journal.recordSha256")
}

fn parse_typed_payload(
    payload_type: PayloadType,
    bytes: &[u8],
) -> Result<ValidatedPayload, WireError> {
    match payload_type {
        PayloadType::ActionIdentity => {
            let payload: ActionIdentityPayload =
                serde_json::from_slice(bytes).map_err(|error| {
                    WireError(format!(
                        "action-identity payload validation failed: {error}"
                    ))
                })?;
            validate_action_identity(&payload)?;
            Ok(ValidatedPayload::ActionIdentity(payload))
        }
        PayloadType::GenerationGrantRequest => {
            let payload: GenerationGrantRequestPayload =
                serde_json::from_slice(bytes).map_err(|error| {
                    WireError(format!(
                        "generation-grant-request payload validation failed: {error}"
                    ))
                })?;
            validate_generation_request(&payload)?;
            Ok(ValidatedPayload::GenerationGrantRequest(payload))
        }
        PayloadType::GenerationGrantResponse => {
            let payload: GenerationGrantResponsePayload =
                serde_json::from_slice(bytes).map_err(|error| {
                    WireError(format!(
                        "generation-grant-response payload validation failed: {error}"
                    ))
                })?;
            validate_generation_response(&payload)?;
            Ok(ValidatedPayload::GenerationGrantResponse(payload))
        }
        PayloadType::ReceiverAttestation => {
            let payload: ReceiverAttestationPayload =
                serde_json::from_slice(bytes).map_err(|error| {
                    WireError(format!(
                        "receiver-attestation payload validation failed: {error}"
                    ))
                })?;
            validate_receiver_attestation(&payload)?;
            Ok(ValidatedPayload::ReceiverAttestation(payload))
        }
    }
}

pub fn parse_signed_envelope(
    bytes: &[u8],
    trusted_keyring: &TrustedKeyring,
    expected_signer_role: SignerRole,
) -> Result<ValidatedEnvelope, WireError> {
    let envelope: SignedControlEnvelope = serde_json::from_slice(bytes)
        .map_err(|error| WireError(format!("signed envelope is malformed: {error}")))?;
    if envelope.schema_version != SCHEMA_VERSION {
        return Err(WireError(format!(
            "schemaVersion must be {SCHEMA_VERSION}, got {}",
            envelope.schema_version
        )));
    }
    if envelope.protocol_version != PROTOCOL_VERSION {
        return Err(WireError(format!(
            "protocolVersion must be {PROTOCOL_VERSION}, got {}",
            envelope.protocol_version
        )));
    }
    validate_digest(&envelope.payload_sha256, "payloadSha256")?;
    let payload_bytes = decode_canonical_base64(&envelope.payload_base64, "payloadBase64")?;
    let actual_digest = hex::encode(Sha256::digest(&payload_bytes));
    if actual_digest != envelope.payload_sha256 {
        return Err(WireError(format!(
            "payload digest mismatch: expected {}, got {actual_digest}",
            envelope.payload_sha256
        )));
    }

    let trusted_key = trusted_keyring
        .get(&envelope.key_id)
        .ok_or_else(|| WireError(format!("unknown keyId: {}", envelope.key_id)))?;
    if trusted_key.role != expected_signer_role {
        return Err(WireError(format!(
            "signer role mismatch for {}: expected {:?}, got {:?}",
            envelope.key_id, expected_signer_role, trusted_key.role
        )));
    }
    let key_bytes = decode_canonical_base64(&trusted_key.public_key_base64, "trusted public key")?;
    let key_array: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| WireError("trusted public key must contain exactly 32 bytes".to_owned()))?;
    let verifying_key = VerifyingKey::from_bytes(&key_array)
        .map_err(|error| WireError(format!("trusted public key is invalid: {error}")))?;

    let signature_bytes = decode_canonical_base64(&envelope.signature_base64, "signatureBase64")?;
    if signature_bytes.len() != 64 {
        return Err(WireError(
            "signatureBase64 must contain exactly 64 signature bytes".to_owned(),
        ));
    }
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
    if !scalar_is_canonical {
        return Err(WireError(
            "Ed25519 signature scalar is non-canonical".to_owned(),
        ));
    }
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|error| WireError(format!("signature is malformed: {error}")))?;
    let preimage = signing_preimage(
        &envelope.schema_version,
        envelope.protocol_version,
        envelope.payload_type,
        &payload_bytes,
    );
    verifying_key
        .verify_strict(&preimage, &signature)
        .map_err(|_| WireError("Ed25519 signature verification failed".to_owned()))?;
    let payload = parse_typed_payload(envelope.payload_type, &payload_bytes)?;

    Ok(ValidatedEnvelope {
        envelope,
        payload_bytes,
        payload,
    })
}
