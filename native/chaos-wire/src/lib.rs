use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::fmt::{Display, Formatter};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const SIGNING_DOMAIN: &[u8] = b"cortexkit-chaos-control-envelope/v2\0";
pub const GENERATION_GRANT_TOKEN_AUDIENCE: &str = "chaos.cortexkit.dev/generation-grant";
pub const EAD_TOKEN_AUDIENCE: &str = "chaos.cortexkit.dev/executor";
pub const CANONICAL_RFC3339_GRAMMAR: &str = "YYYY-MM-DDTHH:mm:ss[.1-9 digits](Z|+HH:MM|-HH:MM), uppercase T/Z, years 0001-9999, seconds 00-59, offsets 00:00-23:59, excluding -00:00 (unknown offset)";
const HOST_WITNESS_DOMAIN: &[u8] = b"cortexkit-chaos-host-witness\0";
const MAX_SIGNED_PAYLOAD_BYTES: usize = 1024 * 1024;
const MAX_PAYLOAD_BASE64_LENGTH: usize = 1_398_104;
pub const MAX_ENVELOPE_BYTES: usize = 1_402_200;

const ENVELOPE_SCHEMA: &str =
    include_str!("../../../src/chaos/schema/signed-control-envelope.v2.schema.json");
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

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustedKeyEntry {
    pub role: SignerRole,
    pub public_key_base64: String,
    pub receiver_id: Option<String>,
    pub receiver_incarnation: Option<String>,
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

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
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
    pub incarnation: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttestedReceiverIdentity {
    pub role: SignerRole,
    pub id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PhaseTuple {
    pub scenario_id: String,
    pub universe: u64,
    pub episode: u64,
    pub phase: String,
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
    pub phase_tuple: PhaseTuple,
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
    pub namespace: String,
    pub service_account_name: String,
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
    pub namespace: String,
    pub service_account_name: String,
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

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DurablePosition {
    pub source_id: String,
    pub file_id: String,
    pub executor_term: u64,
    pub sequence: u64,
    pub offset: u64,
    pub record_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpawnLeaseClockBinding {
    pub lease_id: String,
    pub digest_sha256: String,
    pub clock_id: String,
    pub boot_id: String,
    pub consume_epoch: u64,
    pub expires_at_ticks: u64,
    pub policy: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpawnLeaseFileDescriptor {
    pub fd: u64,
    pub identity: String,
    pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpawnLeaseSingleUseRow {
    pub row_key: String,
    pub expected_state: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpawnLeasePayload {
    pub schema_version: String,
    pub campaign_id: String,
    pub grant_id: String,
    pub spawn_lease_id: String,
    pub grant_consumed_sha256: String,
    pub release_manifest_sha256: String,
    pub machine_id: String,
    pub boot_id: String,
    pub node_id: String,
    pub host_incarnation: String,
    pub enrollment_epoch: u64,
    pub host_witness_signer_spki_sha256: String,
    pub freshness_lease: SpawnLeaseClockBinding,
    pub admission_head_sha256: String,
    pub witness_validity_epoch: u64,
    pub root_generation: u64,
    pub storage_generation: Option<u64>,
    pub executor_term: u64,
    pub monotonic_clock_id: String,
    pub consume_epoch: u64,
    pub executable_root_lease: SpawnLeaseClockBinding,
    pub container_id: String,
    pub launcher_fd: SpawnLeaseFileDescriptor,
    pub executable_fd: SpawnLeaseFileDescriptor,
    pub intended_child_identity: String,
    pub issued_position: DurablePosition,
    pub expires_at_ticks: u64,
    pub single_use_row: SpawnLeaseSingleUseRow,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialUnsealLeasePayload {
    pub schema_version: String,
    pub lease_id: String,
    pub campaign_id: String,
    pub ead_evidence_sha256: String,
    pub executor_pod_uid: String,
    pub canonical_container_id: String,
    pub root_generation: u64,
    pub admission_head_sha256: String,
    pub freshness_lease_sha256: String,
    pub credentialless_attestation_sha256: String,
    pub executor_epoch_admission_sha256: String,
    pub executor_epoch_admission_position: DurablePosition,
    pub token_audience: String,
    pub token_pod_uid: String,
    pub token_expires_at: String,
    pub token_response_sha256: String,
    pub generation_key_fingerprint_sha256: String,
    pub credential_state: String,
    pub receive_gate_state: String,
    pub cas_transition: String,
    pub issued_position: DurablePosition,
    pub consume_position: Option<DurablePosition>,
    pub release_position: Option<DurablePosition>,
    pub acknowledgement_state: String,
    pub ack_policy: String,
    pub crash_after_consume_outcome: String,
    pub executor_replacement_allowed: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostWitnessPayload {
    pub schema_version: String,
    pub campaign_id: String,
    pub universe: u64,
    pub pod_uid: String,
    pub container_name: String,
    pub agent_incarnation_id: String,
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
    pub scenario_id: String,
    pub universe: u64,
    pub episode: u64,
    pub phase: String,
    pub action_id: String,
    pub action_envelope_sha256: String,
    pub action_type: ActionType,
    pub executor_term: u64,
    pub admission_head_sha256: String,
    pub root_generation: u64,
    pub storage_generation: Option<u64>,
    pub freshness_lease_id: String,
    pub freshness_lease_sha256: String,
    pub witness_validity_epoch: u64,
    pub expected_receiver: AttestedReceiverIdentity,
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
    SpawnLease(Box<SpawnLeasePayload>),
}

#[derive(Debug)]
pub struct ValidatedEnvelope {
    envelope: SignedControlEnvelope,
    payload_bytes: Vec<u8>,
    payload: ValidatedPayload,
    host_witness: Option<HostWitnessPayload>,
    nested_host_witness_signer_spki_sha256: Option<String>,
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
    pub fn nested_host_witness_signer_spki_sha256(&self) -> Option<&str> {
        self.nested_host_witness_signer_spki_sha256.as_deref()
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

fn parse_decimal(bytes: &[u8], start: usize, end: usize) -> Result<u32, WireError> {
    let digits = bytes.get(start..end).ok_or_else(|| {
        WireError(format!(
            "timestamp does not match {CANONICAL_RFC3339_GRAMMAR}"
        ))
    })?;
    if digits.iter().any(|byte| !byte.is_ascii_digit()) {
        return Err(WireError(format!(
            "timestamp does not match {CANONICAL_RFC3339_GRAMMAR}"
        )));
    }
    Ok(digits
        .iter()
        .fold(0_u32, |value, digit| value * 10 + u32::from(digit - b'0')))
}

fn is_gregorian_leap_year(year: u32) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

fn days_before_year(year: u32) -> i128 {
    let prior = i128::from(year - 1);
    365 * prior + prior / 4 - prior / 100 + prior / 400
}

pub fn parse_canonical_rfc3339_instant(value: &str) -> Result<i128, WireError> {
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || bytes.get(10) != Some(&b'T')
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return Err(WireError(format!(
            "timestamp does not match {CANONICAL_RFC3339_GRAMMAR}"
        )));
    }
    let year = parse_decimal(bytes, 0, 4)?;
    let month = parse_decimal(bytes, 5, 7)?;
    let day = parse_decimal(bytes, 8, 10)?;
    let hour = parse_decimal(bytes, 11, 13)?;
    let minute = parse_decimal(bytes, 14, 16)?;
    let second = parse_decimal(bytes, 17, 19)?;
    if year == 0 || month == 0 || month > 12 || hour > 23 || minute > 59 || second > 59 {
        return Err(WireError(format!(
            "timestamp does not match {CANONICAL_RFC3339_GRAMMAR}"
        )));
    }
    let month_lengths = [
        31_u32,
        if is_gregorian_leap_year(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if day == 0 || day > month_lengths[(month - 1) as usize] {
        return Err(WireError(
            "timestamp contains an impossible Gregorian date".to_owned(),
        ));
    }

    let mut cursor = 19;
    let mut fraction_nanoseconds = 0_i128;
    if bytes.get(cursor) == Some(&b'.') {
        cursor += 1;
        let fraction_start = cursor;
        while bytes.get(cursor).is_some_and(u8::is_ascii_digit) {
            cursor += 1;
        }
        let fraction_length = cursor - fraction_start;
        if !(1..=9).contains(&fraction_length) {
            return Err(WireError(format!(
                "timestamp does not match {CANONICAL_RFC3339_GRAMMAR}"
            )));
        }
        fraction_nanoseconds = i128::from(parse_decimal(bytes, fraction_start, cursor)?)
            * 10_i128.pow((9 - fraction_length) as u32);
    }

    let offset_seconds = match bytes.get(cursor) {
        Some(b'Z') if cursor + 1 == bytes.len() => 0_i128,
        Some(sign @ (b'+' | b'-')) if cursor + 6 == bytes.len() => {
            if bytes.get(cursor + 3) != Some(&b':') {
                return Err(WireError(format!(
                    "timestamp does not match {CANONICAL_RFC3339_GRAMMAR}"
                )));
            }
            let offset_hour = parse_decimal(bytes, cursor + 1, cursor + 3)?;
            let offset_minute = parse_decimal(bytes, cursor + 4, cursor + 6)?;
            if offset_hour > 23 || offset_minute > 59 {
                return Err(WireError(format!(
                    "timestamp does not match {CANONICAL_RFC3339_GRAMMAR}"
                )));
            }
            let magnitude = i128::from(offset_hour * 3600 + offset_minute * 60);
            if *sign == b'-' && magnitude == 0 {
                return Err(WireError(
                    "RFC3339 -00:00 denotes an unknown offset and cannot identify an authority instant"
                        .to_owned(),
                ));
            }
            if *sign == b'+' { magnitude } else { -magnitude }
        }
        _ => {
            return Err(WireError(format!(
                "timestamp does not match {CANONICAL_RFC3339_GRAMMAR}"
            )));
        }
    };
    let days_before_month: i128 = month_lengths[..(month - 1) as usize]
        .iter()
        .map(|days| i128::from(*days))
        .sum();
    let local_seconds = (days_before_year(year) + days_before_month + i128::from(day - 1)) * 86_400
        + i128::from(hour * 3600 + minute * 60 + second);
    let instant = (local_seconds - offset_seconds) * 1_000_000_000 + fraction_nanoseconds;
    let end_exclusive = days_before_year(10_000) * 86_400 * 1_000_000_000;
    if instant < 0 || instant >= end_exclusive {
        return Err(WireError(
            "timestamp offset normalizes outside years 0001-9999".to_owned(),
        ));
    }
    Ok(instant)
}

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
    key_id: &str,
    payload_bytes: &[u8],
) -> Vec<u8> {
    fn append_length_prefixed(preimage: &mut Vec<u8>, field: &[u8]) {
        let length = u32::try_from(field.len()).expect("signed envelope fields fit uint32 framing");
        preimage.extend_from_slice(&length.to_be_bytes());
        preimage.extend_from_slice(field);
    }

    let mut preimage = Vec::with_capacity(
        SIGNING_DOMAIN.len()
            + schema_version.len()
            + payload_type.wire_name().len()
            + key_id.len()
            + payload_bytes.len()
            + 20,
    );
    preimage.extend_from_slice(SIGNING_DOMAIN);
    append_length_prefixed(&mut preimage, schema_version.as_bytes());
    append_length_prefixed(&mut preimage, protocol_version.to_string().as_bytes());
    append_length_prefixed(&mut preimage, payload_type.wire_name().as_bytes());
    append_length_prefixed(&mut preimage, key_id.as_bytes());
    append_length_prefixed(&mut preimage, payload_bytes);
    preimage
}

fn assert_prime_order_point(encoded: &[u8], label: &str) -> Result<(), WireError> {
    let bytes: [u8; 32] = encoded
        .try_into()
        .map_err(|_| WireError(format!("{label} must contain exactly 32 bytes")))?;
    let point = CompressedEdwardsY(bytes)
        .decompress()
        .ok_or_else(|| WireError(format!("{label} is not a valid Edwards point")))?;
    if point.compress().to_bytes() != bytes {
        return Err(WireError(format!("{label} has a non-canonical encoding")));
    }
    if point.is_small_order() || !point.is_torsion_free() {
        return Err(WireError(format!(
            "{label} is small-order or outside the prime-order subgroup"
        )));
    }
    Ok(())
}

fn assert_canonical_signature(signature_bytes: &[u8]) -> Result<(), WireError> {
    assert_prime_order_point(&signature_bytes[..32], "Ed25519 signature R")?;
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
    receiver_id: Option<String>,
    receiver_incarnation: Option<String>,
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
        assert_prime_order_point(&key_array, &format!("trusted public key {key_id}"))?;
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
                receiver_id: entry.receiver_id.clone(),
                receiver_incarnation: entry.receiver_incarnation.clone(),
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
) -> Result<String, WireError> {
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
        .map_err(|_| WireError("Ed25519 signature verification failed".to_owned()))?;
    Ok(key.spki_sha256.clone())
}

fn verify_grant_request_proof_of_possession(
    envelope: &SignedControlEnvelope,
    request: &GenerationGrantRequestPayload,
    payload_bytes: &[u8],
) -> Result<String, WireError> {
    let key_bytes = decode_canonical_base64(
        &request.ephemeral_public_key_base64,
        "ephemeralPublicKeyBase64",
        44,
    )?;
    let key_array: [u8; 32] = key_bytes.try_into().map_err(|_| {
        WireError("ephemeralPublicKeyBase64 must contain exactly 32 bytes".to_owned())
    })?;
    assert_prime_order_point(&key_array, "embedded ephemeral Ed25519 key")?;
    let verifying_key = VerifyingKey::from_bytes(&key_array).map_err(|error| {
        WireError(format!(
            "embedded ephemeral Ed25519 key is invalid: {error}"
        ))
    })?;
    if verifying_key.is_weak() {
        return Err(WireError(
            "embedded ephemeral Ed25519 key is weak or small-order".to_owned(),
        ));
    }
    let mut spki = hex::decode("302a300506032b6570032100").expect("fixed DER prefix");
    spki.extend_from_slice(&key_array);
    let spki_sha256 = hex::encode(Sha256::digest(spki));
    if envelope.key_id != format!("ed25519-spki-sha256:{spki_sha256}") {
        return Err(WireError(
            "generation grant request keyId must be the canonical embedded ephemeral key fingerprint"
                .to_owned(),
        ));
    }
    let signature_bytes =
        decode_canonical_base64(&envelope.signature_base64, "signatureBase64", 88)?;
    assert_canonical_signature(&signature_bytes)?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|error| WireError(format!("signature is malformed: {error}")))?;
    let preimage = signing_preimage(
        &envelope.schema_version,
        envelope.protocol_version,
        envelope.payload_type,
        &envelope.key_id,
        payload_bytes,
    );
    verifying_key
        .verify_strict(&preimage, &signature)
        .map_err(|_| WireError("generation grant request proof-of-possession failed".to_owned()))?;
    Ok(spki_sha256)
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

fn assert_spawn_lease_payload_semantics(spawn: &SpawnLeasePayload) -> Result<(), WireError> {
    if spawn.freshness_lease.policy != "MustBeFreshAtConsume"
        || spawn.executable_root_lease.policy != "FinalExecutableRoot"
        || spawn.freshness_lease.clock_id != spawn.monotonic_clock_id
        || spawn.executable_root_lease.clock_id != spawn.monotonic_clock_id
        || spawn.freshness_lease.boot_id != spawn.boot_id
        || spawn.executable_root_lease.boot_id != spawn.boot_id
        || spawn.freshness_lease.consume_epoch != spawn.consume_epoch
        || spawn.executable_root_lease.consume_epoch != spawn.consume_epoch
        || spawn.issued_position.executor_term != spawn.executor_term
    {
        return Err(WireError(
            "spawn lease fields do not bind one policy, clock, boot, consume epoch, and executor term"
                .to_owned(),
        ));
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
        PayloadType::SpawnLease => {
            let spawn: SpawnLeasePayload = serde_json::from_value(value.clone())
                .map_err(|error| WireError(format!("spawn-lease typed parsing failed: {error}")))?;
            assert_spawn_lease_payload_semantics(&spawn)?;
            ValidatedPayload::SpawnLease(Box::new(spawn))
        }
        PayloadType::ReceiverAttestation => ValidatedPayload::ReceiverAttestation(
            serde_json::from_value(value.clone()).map_err(|error| {
                WireError(format!(
                    "receiver-attestation typed parsing failed: {error}"
                ))
            })?,
        ),
    };
    if let ValidatedPayload::ActionIdentity(action) = &typed
        && (action.episode == 0
            || action.phase_tuple.scenario_id != action.scenario_id
            || action.phase_tuple.universe != action.universe
            || action.phase_tuple.episode != action.episode
            || action.phase_tuple.phase != action.phase)
    {
        return Err(WireError(
            "action phaseTuple must exactly equal top-level scenario, universe, episode, and phase"
                .to_owned(),
        ));
    }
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
) -> Result<(HostWitnessPayload, String), WireError> {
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
    let signer_spki_sha256 = verify_signature(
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
        && response.pod_uid == witness.pod_uid
        && response.container_name == witness.container_name
        && response.ephemeral_public_key_base64 == witness.ephemeral_public_key_base64
        && response.boot_nonce_base64 == witness.boot_nonce_base64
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
    Ok((witness, signer_spki_sha256))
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
    let signer_spki_sha256 = if let ValidatedPayload::GenerationGrantRequest(request) = &payload {
        verify_grant_request_proof_of_possession(&envelope, request, &payload_bytes)?
    } else {
        let signer_role = required_signer_role(envelope.payload_type, &payload)?;
        let preimage = signing_preimage(
            &envelope.schema_version,
            envelope.protocol_version,
            envelope.payload_type,
            &envelope.key_id,
            &payload_bytes,
        );
        let signer = verify_signature(
            &keyring,
            &envelope.key_id,
            signer_role,
            &preimage,
            &envelope.signature_base64,
        )?;
        if let ValidatedPayload::ReceiverAttestation(attestation) = &payload {
            let enrolled = keyring.get(&envelope.key_id).expect("verified key exists");
            if enrolled.receiver_id.as_deref() != Some(&attestation.receiver_id)
                || enrolled.receiver_incarnation.as_deref()
                    != Some(&attestation.receiver_incarnation)
            {
                return Err(WireError(
                    "receiver signing key is not enrolled for the exact receiverId and incarnationId"
                        .to_owned(),
                ));
            }
        }
        signer
    };
    let verified_host_witness =
        if let ValidatedPayload::GenerationGrantResponse(response) = &payload {
            Some(verify_host_witness(response, &keyring)?)
        } else {
            None
        };
    let (host_witness, nested_host_witness_signer_spki_sha256) = match verified_host_witness {
        Some((witness, signer_spki_sha256)) => (Some(witness), Some(signer_spki_sha256)),
        None => (None, None),
    };
    Ok(ValidatedEnvelope {
        envelope,
        payload_bytes,
        payload,
        host_witness,
        nested_host_witness_signer_spki_sha256,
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
const CREDENTIAL_UNSEAL_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/credential-unseal-lease.v1.schema.json"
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
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ServiceAccountTokenReviewAuthority {
    token_sha256: String,
    audience: String,
    pod_uid: String,
    namespace: String,
    service_account_name: String,
    container_name: String,
    expires_at: String,
    review_uid: String,
    review_resource_version: String,
    reviewed_at: String,
    valid_at_review: bool,
    freshness_verified: bool,
    observed_before_expiry: bool,
}

pub struct VerifiedServiceAccountTokenReview {
    authority: ServiceAccountTokenReviewAuthority,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "reserved for a native Kubernetes TokenReview adapter"
    )
)]
fn validate_service_account_token_review_authority_shape(
    value: &Value,
) -> Result<ServiceAccountTokenReviewAuthority, WireError> {
    let authority: ServiceAccountTokenReviewAuthority = serde_json::from_value(value.clone())
        .map_err(|error| {
            WireError(format!(
                "TokenReview authority typed parsing failed: {error}"
            ))
        })?;
    let reviewed_at = parse_canonical_rfc3339_instant(&authority.reviewed_at)?;
    let expires_at = parse_canonical_rfc3339_instant(&authority.expires_at)?;
    if authority.token_sha256.len() != 64
        || !authority
            .token_sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || authority.audience != GENERATION_GRANT_TOKEN_AUDIENCE
        || authority.pod_uid.is_empty()
        || authority.namespace.is_empty()
        || authority.service_account_name.is_empty()
        || authority.container_name.is_empty()
        || authority.review_uid.is_empty()
        || authority.review_resource_version.is_empty()
        || !authority.valid_at_review
        || !authority.freshness_verified
        || !authority.observed_before_expiry
        || reviewed_at >= expires_at
    {
        return Err(WireError(
            "TokenReview lacks exact shape, approved audience, identity, freshness, or strict review/expiry ordering".to_owned(),
        ));
    }
    Ok(authority)
}

pub struct VerifiedGrantRequest<'a> {
    envelope: &'a ValidatedEnvelope,
}

pub fn verify_grant_request<'a>(
    signed_request: &'a ValidatedEnvelope,
    token_review: &VerifiedServiceAccountTokenReview,
) -> Result<VerifiedGrantRequest<'a>, WireError> {
    let request = match signed_request.payload() {
        ValidatedPayload::GenerationGrantRequest(request) => request,
        _ => {
            return Err(WireError(
                "grant request requires verified ephemeral proof-of-possession envelope".to_owned(),
            ));
        }
    };
    let review = &token_review.authority;
    let reviewed_at = parse_canonical_rfc3339_instant(&review.reviewed_at)?;
    let expires_at = parse_canonical_rfc3339_instant(&review.expires_at)?;
    if request.service_account_token_sha256 != review.token_sha256
        || request.service_account_token_audience != review.audience
        || request.pod_uid != review.pod_uid
        || request.namespace != review.namespace
        || request.service_account_name != review.service_account_name
        || request.container_name != review.container_name
        || review.audience != GENERATION_GRANT_TOKEN_AUDIENCE
        || !review.valid_at_review
        || !review.freshness_verified
        || !review.observed_before_expiry
        || review.review_uid.is_empty()
        || review.review_resource_version.is_empty()
        || reviewed_at >= expires_at
    {
        return Err(WireError(
            "grant request does not bind exact verified TokenReview authority".to_owned(),
        ));
    }
    Ok(VerifiedGrantRequest {
        envelope: signed_request,
    })
}

pub struct VerifiedGrantConsumed {
    envelope_sha256: String,
    response: GenerationGrantResponsePayload,
    lifecycle: VerifiedGrantLifecycle,
    nested_host_witness_signer_spki_sha256: String,
    canonical_container_id: String,
}

pub fn validate_grant_consumed(
    verified_request: &VerifiedGrantRequest<'_>,
    signed_response: &ValidatedEnvelope,
    lifecycle: &VerifiedGrantLifecycle,
) -> Result<VerifiedGrantConsumed, WireError> {
    let signed_request = verified_request.envelope;
    let request = match signed_request.payload() {
        ValidatedPayload::GenerationGrantRequest(request) => request,
        _ => {
            return Err(WireError(
                "grant consumption requires a raw verified generation-grant request".to_owned(),
            ));
        }
    };
    let response = match signed_response.payload() {
        ValidatedPayload::GenerationGrantResponse(response) => response,
        _ => {
            return Err(WireError(
                "grant consumption requires a raw verified generation-grant response".to_owned(),
            ));
        }
    };
    validate_generation_grant_response_lifecycle(response, &lifecycle.value)?;
    let request_sha256 = hex::encode(Sha256::digest(signed_request.raw_bytes()));
    let request_matches = response.request_sha256 == request_sha256
        && response.request_id == request.request_id
        && response.campaign_id == request.campaign_id
        && response.universe == request.universe
        && response.pod_uid == request.pod_uid
        && response.container_name == request.container_name
        && response.ephemeral_public_key_base64 == request.ephemeral_public_key_base64
        && response.boot_nonce_base64 == request.boot_nonce_base64;
    if !request_matches {
        return Err(WireError(
            "grant response does not bind exact raw verified request identity".to_owned(),
        ));
    }
    if response.state != GrantState::Consumed
        || lifecycle.value["entries"].as_array().map_or(0, Vec::len) != GRANT_STATES.len()
    {
        return Err(WireError(
            "grant is not in its exact six-state Consumed lifecycle".to_owned(),
        ));
    }
    let witness = signed_response
        .host_witness()
        .ok_or_else(|| WireError("grant response lacks verified nested host witness".to_owned()))?;
    let nested_host_witness_signer_spki_sha256 = signed_response
        .nested_host_witness_signer_spki_sha256()
        .ok_or_else(|| {
            WireError("grant response lacks nested host-witness signer identity".to_owned())
        })?
        .to_owned();
    Ok(VerifiedGrantConsumed {
        envelope_sha256: hex::encode(Sha256::digest(signed_response.raw_bytes())),
        response: serde_json::from_slice(signed_response.payload_bytes())
            .map_err(|error| WireError(format!("grant response typed copy failed: {error}")))?,
        lifecycle: VerifiedGrantLifecycle {
            value: lifecycle.value.clone(),
        },
        nested_host_witness_signer_spki_sha256,
        canonical_container_id: witness.canonical_container_id.clone(),
    })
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

pub struct VerifiedSpawnConsumeContext {
    clock_id: String,
    boot_id: String,
    consume_ticks: u64,
    consume_epoch: u64,
    consume_position: Value,
}

pub fn validate_spawn_lease_eligibility(
    grant: &VerifiedGrantConsumed,
    signed_spawn: &ValidatedEnvelope,
    lifecycle: &VerifiedSpawnLifecycle,
    enrollment: &VerifiedHostWitnessEnrollment,
    consume_context: &VerifiedSpawnConsumeContext,
) -> Result<(), WireError> {
    let spawn = match signed_spawn.payload() {
        ValidatedPayload::SpawnLease(payload) => payload,
        _ => {
            return Err(WireError(
                "spawn lease requires raw verified spawn-lease payload".to_owned(),
            ));
        }
    };
    if signed_spawn.envelope().key_id != enrollment.key_id
        || signed_spawn.signer_spki_sha256 != enrollment.signer_spki_sha256
        || grant.nested_host_witness_signer_spki_sha256 != enrollment.signer_spki_sha256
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
    if spawn.grant_consumed_sha256 != grant.envelope_sha256
        || spawn.campaign_id != grant.response.campaign_id
        || spawn.grant_id != grant.response.grant_id
        || spawn.executor_term != grant.response.executor_term
        || spawn.container_id != grant.canonical_container_id
    {
        return Err(WireError(
            "spawn lease does not bind exact consumed grant authority".to_owned(),
        ));
    }
    let raw_sha = hex::encode(Sha256::digest(signed_spawn.raw_bytes()));
    let issued_position = serde_json::to_value(&spawn.issued_position).map_err(|error| {
        WireError(format!(
            "spawn issued position serialization failed: {error}"
        ))
    })?;
    if lifecycle.value["signedSpawnLeaseSha256"] != raw_sha
        || lifecycle.value["campaignId"] != spawn.campaign_id
        || lifecycle.value["grantId"] != spawn.grant_id
        || lifecycle.value["spawnLeaseId"] != spawn.spawn_lease_id
        || lifecycle.value["executorTerm"] != spawn.executor_term
        || lifecycle.value["rowKey"] != spawn.single_use_row.row_key
        || lifecycle.value["entries"].as_array().map_or(0, Vec::len) != SPAWN_STATES.len()
        || lifecycle.value["entries"][0]["position"] != issued_position
        || lifecycle.value["singleUseCas"]["rowKey"] != spawn.single_use_row.row_key
        || lifecycle.value["singleUseCas"]["from"] != "Issued"
        || lifecycle.value["singleUseCas"]["to"] != "Consumed"
        || lifecycle.value["singleUseCas"]["affectedRows"] != 1
        || lifecycle.value["singleUseCas"]["position"] != lifecycle.value["entries"][2]["position"]
    {
        return Err(WireError(
            "spawn lifecycle does not bind issued payload and exact CAS position".to_owned(),
        ));
    }
    if spawn.campaign_id != enrollment.campaign_id
        || spawn.release_manifest_sha256 != enrollment.release_manifest_sha256
        || spawn.machine_id != enrollment.machine_id
        || spawn.boot_id != enrollment.boot_id
        || spawn.node_id != enrollment.node_id
        || spawn.host_incarnation != enrollment.host_incarnation
        || spawn.enrollment_epoch != enrollment.enrollment_epoch
        || spawn.host_witness_signer_spki_sha256 != enrollment.signer_spki_sha256
        || spawn.admission_head_sha256 != enrollment.admission_head_sha256
        || spawn.root_generation != enrollment.root_generation
        || spawn.witness_validity_epoch != enrollment.validity_epoch
    {
        return Err(WireError(
            "spawn lease does not bind every enrolled witness identity/epoch".to_owned(),
        ));
    }
    if spawn.witness_validity_epoch < enrollment.valid_from_epoch
        || spawn.witness_validity_epoch >= enrollment.valid_through_epoch
        || enrollment
            .revocation_epoch
            .is_some_and(|epoch| spawn.witness_validity_epoch >= epoch)
    {
        return Err(WireError(
            "spawn lease witness epoch is outside nonrevoked enrollment validity bounds".to_owned(),
        ));
    }
    if spawn.freshness_lease.policy != "MustBeFreshAtConsume"
        || spawn.executable_root_lease.policy != "FinalExecutableRoot"
        || spawn.monotonic_clock_id != consume_context.clock_id
        || spawn.boot_id != consume_context.boot_id
        || spawn.consume_epoch != consume_context.consume_epoch
        || spawn.freshness_lease.clock_id != consume_context.clock_id
        || spawn.executable_root_lease.clock_id != consume_context.clock_id
        || spawn.freshness_lease.boot_id != consume_context.boot_id
        || spawn.executable_root_lease.boot_id != consume_context.boot_id
        || spawn.freshness_lease.consume_epoch != consume_context.consume_epoch
        || spawn.executable_root_lease.consume_epoch != consume_context.consume_epoch
    {
        return Err(WireError(
            "spawn lease does not bind exact policies and one native monotonic clock/boot/epoch"
                .to_owned(),
        ));
    }
    for expiration in [
        spawn.expires_at_ticks,
        spawn.freshness_lease.expires_at_ticks,
        spawn.executable_root_lease.expires_at_ticks,
    ] {
        if expiration <= consume_context.consume_ticks {
            return Err(WireError(
                "spawn lease is expired at native monotonic consume position".to_owned(),
            ));
        }
    }
    if lifecycle.value["singleUseCas"]["position"] != consume_context.consume_position {
        return Err(WireError(
            "spawn consume authority does not bind exact durable CAS position".to_owned(),
        ));
    }
    Ok(())
}

pub fn verify_action_receiver_attestation(
    signed_action: &ValidatedEnvelope,
    signed_attestation: &ValidatedEnvelope,
) -> Result<(), WireError> {
    let action = match signed_action.payload() {
        ValidatedPayload::ActionIdentity(action) => action,
        _ => {
            return Err(WireError(
                "action/receiver join requires verified signed action envelope".to_owned(),
            ));
        }
    };
    let attestation = match signed_attestation.payload() {
        ValidatedPayload::ReceiverAttestation(attestation) => attestation,
        _ => {
            return Err(WireError(
                "action/receiver join requires verified signed receiver envelope".to_owned(),
            ));
        }
    };
    let action_sha256 = hex::encode(Sha256::digest(signed_action.raw_bytes()));
    let matches = attestation.campaign_id == action.campaign_id
        && attestation.scenario_id == action.scenario_id
        && attestation.universe == action.universe
        && attestation.episode == action.episode
        && attestation.phase == action.phase
        && attestation.action_id == action.action_id
        && attestation.action_envelope_sha256 == action_sha256
        && attestation.action_type == action.action_type
        && attestation.executor_term == action.executor_term
        && attestation.admission_head_sha256 == action.admission_head_sha256
        && attestation.root_generation == action.root_generation
        && attestation.storage_generation == action.storage_generation
        && attestation.freshness_lease_id == action.freshness_lease_id
        && attestation.freshness_lease_sha256 == action.freshness_lease_sha256
        && attestation.witness_validity_epoch == action.witness_validity_epoch
        && attestation.receiver_role == action.expected_receiver.role
        && attestation.receiver_id == action.expected_receiver.id
        && attestation.receiver_incarnation == action.expected_receiver.incarnation
        && attestation.lease_holder_incarnation == action.lease_holder_incarnation
        && attestation.lease_acquisition_id == action.lease_acquisition_id
        && attestation.lease_acquisition_token_sha256 == action.lease_acquisition_token_sha256
        && attestation.request_sha256 == action.request_sha256;
    if !matches {
        return Err(WireError(
            "receiver attestation does not bind every exact action identity field".to_owned(),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TokenRequestResponseAuthority {
    token_response_sha256: String,
    audience: String,
    pod_uid: String,
    expires_at: String,
    request_uid: String,
    request_resource_version: String,
}

pub struct VerifiedTokenRequestResponse {
    authority: TokenRequestResponseAuthority,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "reserved for a native Kubernetes TokenRequest adapter"
    )
)]
fn validate_token_request_response_authority_shape(
    value: &Value,
) -> Result<TokenRequestResponseAuthority, WireError> {
    let authority: TokenRequestResponseAuthority =
        serde_json::from_value(value.clone()).map_err(|error| {
            WireError(format!(
                "TokenRequest response typed parsing failed: {error}"
            ))
        })?;
    parse_canonical_rfc3339_instant(&authority.expires_at)?;
    if authority.token_response_sha256.len() != 64
        || !authority
            .token_response_sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || authority.audience != EAD_TOKEN_AUDIENCE
        || authority.pod_uid.is_empty()
        || authority.request_uid.is_empty()
        || authority.request_resource_version.is_empty()
    {
        return Err(WireError(
            "TokenRequest response lacks exact digest, audience, Pod UID, expiry, UID, or resourceVersion".to_owned(),
        ));
    }
    Ok(authority)
}

pub struct VerifiedCredentialUnsealLease {
    lease: Value,
    digest: String,
}

fn durable_position_precedes(left: &Value, right: &Value) -> bool {
    left["sequence"]
        .as_u64()
        .zip(right["sequence"].as_u64())
        .is_some_and(|(left_sequence, right_sequence)| {
            left_sequence < right_sequence
                || (left_sequence == right_sequence
                    && left["offset"]
                        .as_u64()
                        .zip(right["offset"].as_u64())
                        .is_some_and(|(left_offset, right_offset)| left_offset < right_offset))
        })
}

fn same_durable_stream(left: &Value, right: &Value) -> bool {
    left["sourceId"] == right["sourceId"]
        && left["fileId"] == right["fileId"]
        && left["executorTerm"] == right["executorTerm"]
}

pub fn validate_credential_unseal_lifecycle(lease: &Value) -> Result<(), WireError> {
    validate_schema(CREDENTIAL_UNSEAL_SCHEMA, lease, "credential unseal lease")?;
    let typed = serde_json::from_value::<CredentialUnsealLeasePayload>(lease.clone())
        .map_err(|error| WireError(format!("credential unseal typed parsing failed: {error}")))?;
    if typed.token_pod_uid != typed.executor_pod_uid || typed.token_audience != EAD_TOKEN_AUDIENCE {
        return Err(WireError(
            "credential unseal requires executor Pod UID equality and the approved EAD audience"
                .to_owned(),
        ));
    }
    parse_canonical_rfc3339_instant(&typed.token_expires_at)?;
    let admission = &lease["executorEpochAdmissionPosition"];
    let issued = &lease["issuedPosition"];
    let consume = &lease["consumePosition"];
    let release = &lease["releasePosition"];
    for position in [issued, consume, release]
        .into_iter()
        .filter(|position| !position.is_null())
    {
        if !same_durable_stream(admission, position) {
            return Err(WireError("credential unseal lifecycle positions must share exact sourceId, fileId, and executorTerm".to_owned()));
        }
    }
    if !durable_position_precedes(admission, issued) {
        return Err(WireError("credentialless executor epoch admission must durably precede credential lease issuance".to_owned()));
    }
    if lease["credentialState"] == "Issued" {
        if lease["receiveGateState"] != "Held" || !consume.is_null() || !release.is_null() {
            return Err(WireError(
                "Issued+Held credential lease cannot contain consume or release positions"
                    .to_owned(),
            ));
        }
    } else {
        if lease["casTransition"] != "Issued->Consumed"
            || consume.is_null()
            || !durable_position_precedes(issued, consume)
        {
            return Err(WireError(
                "Issued->Consumed CAS must bind an exact consume position strictly after issuance"
                    .to_owned(),
            ));
        }
        if lease["receiveGateState"] == "Held" {
            if !release.is_null() {
                return Err(WireError(
                    "Consumed+Held credential lease cannot contain a release position".to_owned(),
                ));
            }
        } else if release.is_null() || !durable_position_precedes(consume, release) {
            return Err(WireError(
                "Consumed+Released receive position must strictly follow the CAS consume position"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

pub fn verify_credential_unseal_lease(
    lease: &Value,
    token_response: &VerifiedTokenRequestResponse,
) -> Result<VerifiedCredentialUnsealLease, WireError> {
    validate_credential_unseal_lifecycle(lease)?;
    let typed = serde_json::from_value::<CredentialUnsealLeasePayload>(lease.clone())
        .map_err(|error| WireError(format!("credential unseal typed parsing failed: {error}")))?;
    let response = &token_response.authority;
    if typed.token_pod_uid != typed.executor_pod_uid
        || typed.token_audience != EAD_TOKEN_AUDIENCE
        || typed.token_response_sha256 != response.token_response_sha256
        || typed.token_audience != response.audience
        || typed.token_pod_uid != response.pod_uid
        || typed.token_expires_at != response.expires_at
        || response.request_uid.is_empty()
        || response.request_resource_version.is_empty()
    {
        return Err(WireError(
            "credential unseal requires exact opaque verified TokenRequest response authority"
                .to_owned(),
        ));
    }
    if lease["credentialState"] != "Consumed"
        || lease["receiveGateState"] != "Released"
        || lease["releasePosition"].is_null()
    {
        return Err(WireError(
            "credential unseal authority requires Consumed+Released durable state".to_owned(),
        ));
    }
    let bytes = serde_json::to_vec(lease)
        .map_err(|error| WireError(format!("credential lease serialization failed: {error}")))?;
    Ok(VerifiedCredentialUnsealLease {
        lease: lease.clone(),
        digest: hex::encode(Sha256::digest(bytes)),
    })
}

#[derive(Clone)]
pub struct NativeExecutorEadDecision {
    campaign_id: String,
    admission_head_sha256: String,
    credentialless_attestation_sha256: String,
    executor_epoch_admission_sha256: String,
    executor_epoch_admission_position: Value,
    ead_evidence_sha256: String,
    credential_lease_sha256: String,
    executor_pod_uid: String,
    token_response_sha256: String,
    token_audience: String,
    token_expires_at: String,
    durable_decision_position: Value,
    durable_head_sha256: String,
}

pub struct VerifiedCampaignEad {
    campaign_id: String,
    admission_head_sha256: String,
    ead_evidence_sha256: String,
    durable_head_sha256: String,
}

impl VerifiedCampaignEad {
    pub fn campaign_id(&self) -> &str {
        &self.campaign_id
    }
    pub fn admission_head_sha256(&self) -> &str {
        &self.admission_head_sha256
    }
    pub fn ead_evidence_sha256(&self) -> &str {
        &self.ead_evidence_sha256
    }
    pub fn durable_head_sha256(&self) -> &str {
        &self.durable_head_sha256
    }
}

pub fn verify_campaign_ead(
    credential: &VerifiedCredentialUnsealLease,
    decision: &NativeExecutorEadDecision,
) -> Result<VerifiedCampaignEad, WireError> {
    let lease = &credential.lease;
    let release = &lease["releasePosition"];
    let position = &decision.durable_decision_position;
    let same_stream = position["sourceId"] == release["sourceId"]
        && position["fileId"] == release["fileId"]
        && position["executorTerm"] == release["executorTerm"];
    let follows = position["sequence"]
        .as_u64()
        .zip(release["sequence"].as_u64())
        .is_some_and(|(current, prior)| {
            current > prior
                || (current == prior
                    && position["offset"]
                        .as_u64()
                        .zip(release["offset"].as_u64())
                        .is_some_and(|(current_offset, prior_offset)| {
                            current_offset > prior_offset
                        }))
        });
    if decision.credential_lease_sha256 != credential.digest
        || lease["campaignId"] != decision.campaign_id
        || lease["admissionHeadSha256"] != decision.admission_head_sha256
        || lease["credentiallessAttestationSha256"] != decision.credentialless_attestation_sha256
        || lease["executorEpochAdmissionSha256"] != decision.executor_epoch_admission_sha256
        || lease["executorEpochAdmissionPosition"] != decision.executor_epoch_admission_position
        || lease["eadEvidenceSha256"] != decision.ead_evidence_sha256
        || lease["executorPodUid"] != decision.executor_pod_uid
        || lease["tokenResponseSha256"] != decision.token_response_sha256
        || lease["tokenAudience"] != decision.token_audience
        || lease["tokenExpiresAt"] != decision.token_expires_at
        || decision.token_audience != EAD_TOKEN_AUDIENCE
        || position["recordSha256"] != decision.durable_head_sha256
        || !same_stream
        || !follows
    {
        return Err(WireError("campaign EAD decision does not bind exact credential, TokenRequest, identity, evidence, and durable head".to_owned()));
    }
    Ok(VerifiedCampaignEad {
        campaign_id: decision.campaign_id.clone(),
        admission_head_sha256: decision.admission_head_sha256.clone(),
        ead_evidence_sha256: decision.ead_evidence_sha256.clone(),
        durable_head_sha256: decision.durable_head_sha256.clone(),
    })
}

#[cfg(test)]
mod authority_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    struct AuthorityFixture {
        keyring: TrustedKeyring,
        stack_key: SigningKey,
        effect_key: SigningKey,
        host_key: SigningKey,
        request_bytes: Vec<u8>,
        response_bytes: Vec<u8>,
        spawn_bytes: Vec<u8>,
        grant_lifecycle: VerifiedGrantLifecycle,
        spawn_lifecycle: VerifiedSpawnLifecycle,
        enrollment: VerifiedHostWitnessEnrollment,
        token_review: VerifiedServiceAccountTokenReview,
        consume_context: VerifiedSpawnConsumeContext,
    }

    fn position(sequence: u64) -> Value {
        json!({"sourceId":"wal","fileId":"fen.wal","executorTerm":1,"sequence":sequence,"offset":0,"recordSha256":format!("{:064x}", sequence)})
    }

    fn spki_sha256(key: &SigningKey) -> String {
        let mut spki = hex::decode("302a300506032b6570032100").expect("DER prefix");
        spki.extend_from_slice(key.verifying_key().as_bytes());
        hex::encode(Sha256::digest(spki))
    }

    fn sign_envelope(
        payload_type: PayloadType,
        key_id: &str,
        key: &SigningKey,
        payload: &Value,
    ) -> Vec<u8> {
        let payload_bytes = canonical_value(payload).into_bytes();
        let signature = key.sign(&signing_preimage(
            "chaos.signed-control-envelope/v2",
            2,
            payload_type,
            key_id,
            &payload_bytes,
        ));
        canonical_value(&json!({
            "schemaVersion":"chaos.signed-control-envelope/v2",
            "protocolVersion":2,
            "payloadType":payload_type.wire_name(),
            "payloadBase64":BASE64.encode(&payload_bytes),
            "payloadSha256":hex::encode(Sha256::digest(&payload_bytes)),
            "keyId":key_id,
            "signatureBase64":BASE64.encode(signature.to_bytes()),
        }))
        .into_bytes()
    }

    fn nested_witness(key: &SigningKey, payload: &Value) -> Value {
        let bytes = canonical_value(payload).into_bytes();
        let mut preimage = HOST_WITNESS_DOMAIN.to_vec();
        preimage.extend_from_slice(&bytes);
        let signature = key.sign(&preimage);
        json!({
            "payloadBase64":BASE64.encode(&bytes),
            "payloadSha256":hex::encode(Sha256::digest(&bytes)),
            "keyId":"host-key",
            "signatureBase64":BASE64.encode(signature.to_bytes()),
        })
    }

    fn fixture() -> AuthorityFixture {
        let stack_key = SigningKey::from_bytes(&[1_u8; 32]);
        let effect_key = SigningKey::from_bytes(&[2_u8; 32]);
        let host_key = SigningKey::from_bytes(&[3_u8; 32]);
        let ephemeral_key = SigningKey::from_bytes(&[4_u8; 32]);
        let keyring = BTreeMap::from([
            (
                "stack-key".to_owned(),
                TrustedKeyEntry {
                    role: SignerRole::Stackd,
                    public_key_base64: BASE64.encode(stack_key.verifying_key().as_bytes()),
                    receiver_id: None,
                    receiver_incarnation: None,
                },
            ),
            (
                "effect-key".to_owned(),
                TrustedKeyEntry {
                    role: SignerRole::EffectExecutor,
                    public_key_base64: BASE64.encode(effect_key.verifying_key().as_bytes()),
                    receiver_id: None,
                    receiver_incarnation: None,
                },
            ),
            (
                "host-key".to_owned(),
                TrustedKeyEntry {
                    role: SignerRole::HostWitness,
                    public_key_base64: BASE64.encode(host_key.verifying_key().as_bytes()),
                    receiver_id: None,
                    receiver_incarnation: None,
                },
            ),
        ]);
        let ephemeral_public_key = BASE64.encode(ephemeral_key.verifying_key().as_bytes());
        let ephemeral_key_id = format!("ed25519-spki-sha256:{}", spki_sha256(&ephemeral_key));
        let boot_nonce = BASE64.encode([5_u8; 24]);
        let request = json!({"schemaVersion":"chaos.generation-grant-request/v1","campaignId":"campaign-1","universe":0,"podUid":"pod-1","namespace":"chaos-system","serviceAccountName":"stackd","containerName":"stackd","ephemeralPublicKeyBase64":ephemeral_public_key,"bootNonceBase64":boot_nonce,"serviceAccountTokenAudience":GENERATION_GRANT_TOKEN_AUDIENCE,"serviceAccountTokenSha256":"a".repeat(64),"requestId":"request-1"});
        let request_bytes = sign_envelope(
            PayloadType::GenerationGrantRequest,
            &ephemeral_key_id,
            &ephemeral_key,
            &request,
        );
        parse_signed_envelope(&request_bytes, &keyring).expect("real signed grant request");
        let request_sha256 = hex::encode(Sha256::digest(&request_bytes));
        let grant_lifecycle_value = json!({"schemaVersion":"chaos.generation-grant-lifecycle/v1","campaignId":"campaign-1","grantId":"grant-1","executorTerm":1,"entries": GRANT_STATES.iter().enumerate().map(|(index,state)| json!({"state":state,"position":position(index as u64 + 1)})).collect::<Vec<_>>()});
        let witness_payload = json!({"schemaVersion":"chaos.host-witness/v1","campaignId":"campaign-1","universe":0,"podUid":"pod-1","containerName":"stackd","agentIncarnationId":"agent-1-boot-1","canonicalContainerId":format!("containerd://{}", "a".repeat(64)),"initPid":10,"initStartTimeTicks":20,"bootNonceBase64":boot_nonce,"ephemeralPublicKeyBase64":ephemeral_public_key,"podResourceVersion":"12","containerStartedAt":"2026-07-12T00:00:00Z","generationEpoch":1,"executorTerm":1,"leaseHolderIncarnation":"lease-holder","leaseAcquisitionId":"lease","leaseAcquisitionTokenSha256":"b".repeat(64),"requestSha256":request_sha256,"witnessedAt":"2026-07-12T00:00:01Z"});
        let response = json!({"schemaVersion":"chaos.generation-grant-response/v1","campaignId":"campaign-1","universe":0,"grantId":"grant-1","requestId":"request-1","podUid":"pod-1","containerName":"stackd","ephemeralPublicKeyBase64":ephemeral_public_key,"bootNonceBase64":boot_nonce,"generationEpoch":1,"executorTerm":1,"leaseHolderIncarnation":"lease-holder","leaseAcquisitionId":"lease","leaseAcquisitionTokenSha256":"b".repeat(64),"requestSha256":request_sha256,"grantLifecycleSha256":hex::encode(Sha256::digest(canonical_value(&grant_lifecycle_value).as_bytes())),"releaseAuthorizedPosition":position(3),"state":"Consumed","hostWitness":nested_witness(&host_key, &witness_payload)});
        let response_bytes = sign_envelope(
            PayloadType::GenerationGrantResponse,
            "effect-key",
            &effect_key,
            &response,
        );
        parse_signed_envelope(&response_bytes, &keyring)
            .expect("real signed response and nested witness");
        let response_sha256 = hex::encode(Sha256::digest(&response_bytes));
        let host_spki = spki_sha256(&host_key);
        let spawn = json!({"schemaVersion":"chaos.spawn-lease/v1","spawnLeaseId":"spawn-1","campaignId":"campaign-1","grantId":"grant-1","grantConsumedSha256":response_sha256,"releaseManifestSha256":"5".repeat(64),"machineId":"machine","bootId":"boot","nodeId":"node","hostIncarnation":"host","enrollmentEpoch":1,"hostWitnessSignerSpkiSha256":host_spki,"freshnessLease":{"leaseId":"fresh","digestSha256":"e".repeat(64),"clockId":"linux-boottime","bootId":"boot","consumeEpoch":7,"expiresAtTicks":5000,"policy":"MustBeFreshAtConsume"},"admissionHeadSha256":"f".repeat(64),"witnessValidityEpoch":1,"rootGeneration":1,"storageGeneration":null,"executorTerm":1,"monotonicClockId":"linux-boottime","consumeEpoch":7,"executableRootLease":{"leaseId":"root","digestSha256":"1".repeat(64),"clockId":"linux-boottime","bootId":"boot","consumeEpoch":7,"expiresAtTicks":5000,"policy":"FinalExecutableRoot"},"containerId":format!("containerd://{}", "a".repeat(64)),"launcherFd":{"fd":3,"identity":"launcher","sha256":"2".repeat(64)},"executableFd":{"fd":4,"identity":"executable","sha256":"3".repeat(64)},"intendedChildIdentity":"child","issuedPosition":position(1),"expiresAtTicks":5000,"singleUseRow":{"rowKey":"row","expectedState":"Issued"}});
        let spawn_bytes = sign_envelope(PayloadType::SpawnLease, "host-key", &host_key, &spawn);
        parse_signed_envelope(&spawn_bytes, &keyring)
            .expect("real signed issuance-only spawn lease");
        let spawn_sha256 = hex::encode(Sha256::digest(&spawn_bytes));
        let spawn_lifecycle = VerifiedSpawnLifecycle {
            value: json!({"schemaVersion":"chaos.spawn-lease-lifecycle/v1","spawnLeaseId":"spawn-1","campaignId":"campaign-1","grantId":"grant-1","signedSpawnLeaseSha256":spawn_sha256,"executorTerm":1,"rowKey":"row","entries":SPAWN_STATES.iter().enumerate().map(|(index,state)| json!({"state":state,"position":position(index as u64 + 1)})).collect::<Vec<_>>(),"singleUseCas":{"rowKey":"row","from":"Issued","to":"Consumed","affectedRows":1,"position":position(3)}}),
        };
        let enrollment = VerifiedHostWitnessEnrollment {
            key_id: "host-key".to_owned(),
            signer_spki_sha256: host_spki,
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
        AuthorityFixture {
            keyring,
            stack_key,
            effect_key,
            host_key,
            request_bytes,
            response_bytes,
            spawn_bytes,
            grant_lifecycle: VerifiedGrantLifecycle {
                value: grant_lifecycle_value,
            },
            spawn_lifecycle,
            enrollment,
            token_review: VerifiedServiceAccountTokenReview {
                authority: validate_service_account_token_review_authority_shape(&json!({
                    "tokenSha256":"a".repeat(64),"audience":GENERATION_GRANT_TOKEN_AUDIENCE,
                    "podUid":"pod-1","namespace":"chaos-system","serviceAccountName":"stackd","containerName":"stackd",
                    "expiresAt":"2026-07-12T01:00:00Z","reviewUid":"review-1","reviewResourceVersion":"42",
                    "reviewedAt":"2026-07-12T00:00:00Z","validAtReview":true,"freshnessVerified":true,"observedBeforeExpiry":true
                })).expect("valid TokenReview authority"),
            },
            consume_context: VerifiedSpawnConsumeContext {
                clock_id: "linux-boottime".to_owned(),
                boot_id: "boot".to_owned(),
                consume_ticks: 4000,
                consume_epoch: 7,
                consume_position: position(3),
            },
        }
    }

    fn grant(fixture: &AuthorityFixture) -> VerifiedGrantConsumed {
        let request =
            parse_signed_envelope(&fixture.request_bytes, &fixture.keyring).expect("request");
        let verified_request = verify_grant_request(&request, &fixture.token_review)
            .expect("request TokenReview authority");
        let response =
            parse_signed_envelope(&fixture.response_bytes, &fixture.keyring).expect("response");
        validate_grant_consumed(&verified_request, &response, &fixture.grant_lifecycle)
            .expect("Consumed grant")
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
    fn shared_goldens_complete_the_full_request_consumed_spawn_chain() {
        let fixture_path = |name: &str| {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../fixtures/chaos-wire")
                .join(name)
        };
        let keyring: TrustedKeyring = serde_json::from_slice(
            &std::fs::read(fixture_path("trusted-keyring.valid.json")).expect("shared keyring"),
        )
        .expect("parse shared keyring");
        let request = parse_signed_envelope(
            &std::fs::read(fixture_path(
                "signed-envelope.generation-grant-request.valid.json",
            ))
            .expect("shared request"),
            &keyring,
        )
        .expect("verify shared request");
        let review = VerifiedServiceAccountTokenReview {
            authority: validate_service_account_token_review_authority_shape(&json!({
                "tokenSha256":"a".repeat(64),"audience":GENERATION_GRANT_TOKEN_AUDIENCE,
                "podUid":"pod-1","namespace":"chaos-system","serviceAccountName":"stackd","containerName":"stackd",
                "expiresAt":"2026-07-12T01:00:00Z","reviewUid":"review-1","reviewResourceVersion":"42",
                "reviewedAt":"2026-07-12T00:00:00Z","validAtReview":true,"freshnessVerified":true,"observedBeforeExpiry":true
            })).expect("valid TokenReview authority"),
        };
        let request = verify_grant_request(&request, &review).expect("shared request authority");
        let response = parse_signed_envelope(
            &std::fs::read(fixture_path(
                "signed-envelope.generation-grant-response.valid.json",
            ))
            .expect("shared response"),
            &keyring,
        )
        .expect("verify shared response");
        let grant_lifecycle = VerifiedGrantLifecycle {
            value: serde_json::from_slice(
                &std::fs::read(fixture_path("generation-grant-lifecycle.valid.json"))
                    .expect("grant lifecycle"),
            )
            .expect("parse grant lifecycle"),
        };
        let grant = validate_grant_consumed(&request, &response, &grant_lifecycle)
            .expect("shared grant Consumed");
        let spawn = parse_signed_envelope(
            &std::fs::read(fixture_path("signed-envelope.spawn-lease.valid.json"))
                .expect("shared spawn"),
            &keyring,
        )
        .expect("verify shared spawn");
        let spawn_lifecycle = VerifiedSpawnLifecycle {
            value: serde_json::from_slice(
                &std::fs::read(fixture_path("spawn-lease-lifecycle.valid.json"))
                    .expect("spawn lifecycle"),
            )
            .expect("parse spawn lifecycle"),
        };
        let enrollment = VerifiedHostWitnessEnrollment {
            key_id: "host-rfc8032".to_owned(),
            signer_spki_sha256: "8d39ba50abe50f77b6bb8ae7b6927aff7ffbeba35ad2837c0e51e82bcbcc60d5"
                .to_owned(),
            campaign_id: "campaign-001".to_owned(),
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
        let consume = VerifiedSpawnConsumeContext {
            clock_id: "linux-boottime".to_owned(),
            boot_id: "boot".to_owned(),
            consume_ticks: 4000,
            consume_epoch: 11,
            consume_position: json!({"sourceId":"wal","fileId":"fen.wal","executorTerm":4,"sequence":3,"offset":0,"recordSha256":"3".repeat(64)}),
        };
        validate_spawn_lease_eligibility(&grant, &spawn, &spawn_lifecycle, &enrollment, &consume)
            .expect("shared full authority chain");
    }

    #[test]
    fn credential_unseal_requires_exact_verified_token_request_authority() {
        let digest = "a".repeat(64);
        let lease = json!({
            "schemaVersion":"chaos.credential-unseal-lease/v1","leaseId":"lease-1","campaignId":"campaign-1","eadEvidenceSha256":digest,"executorPodUid":"pod-1",
            "canonicalContainerId":format!("containerd://{}", "b".repeat(64)),"rootGeneration":1,
            "admissionHeadSha256":digest,"freshnessLeaseSha256":digest,"credentiallessAttestationSha256":"c".repeat(64),"executorEpochAdmissionSha256":"d".repeat(64),"executorEpochAdmissionPosition":position(0),
            "tokenAudience":EAD_TOKEN_AUDIENCE,"tokenPodUid":"pod-1","tokenExpiresAt":"2026-07-12T01:00:00Z",
            "tokenResponseSha256":digest,"generationKeyFingerprintSha256":digest,"credentialState":"Consumed",
            "receiveGateState":"Released","casTransition":"Issued->Consumed","issuedPosition":position(1),
            "consumePosition":position(2),"releasePosition":position(3),"acknowledgementState":"Unknown",
            "ackPolicy":"NoRetransmit","crashAfterConsumeOutcome":"InfrastructureFailed","executorReplacementAllowed":false
        });
        let mut issued = lease.clone();
        issued["credentialState"] = json!("Issued");
        issued["receiveGateState"] = json!("Held");
        issued["consumePosition"] = Value::Null;
        issued["releasePosition"] = Value::Null;
        validate_credential_unseal_lifecycle(&issued).expect("Issued+Held ordering");
        let mut consumed_held = lease.clone();
        consumed_held["receiveGateState"] = json!("Held");
        consumed_held["releasePosition"] = Value::Null;
        validate_credential_unseal_lifecycle(&consumed_held).expect("Consumed+Held ordering");
        let mut authority = VerifiedTokenRequestResponse {
            authority: validate_token_request_response_authority_shape(&json!({
                "tokenResponseSha256":digest,"audience":EAD_TOKEN_AUDIENCE,"podUid":"pod-1",
                "expiresAt":"2026-07-12T01:00:00Z","requestUid":"request-1","requestResourceVersion":"7"
            }))
            .expect("valid TokenRequest response authority"),
        };
        for invalid in [
            {
                let mut value = lease.clone();
                value["executorEpochAdmissionPosition"] = position(1);
                value
            },
            {
                let mut value = lease.clone();
                value["executorEpochAdmissionPosition"]["sourceId"] = json!("other");
                value
            },
            {
                let mut value = lease.clone();
                value["executorEpochAdmissionPosition"]["executorTerm"] = json!(8);
                value
            },
            {
                let mut value = lease.clone();
                value["consumePosition"] = position(1);
                value
            },
            {
                let mut value = lease.clone();
                value["consumePosition"] = position(0);
                value
            },
            {
                let mut value = lease.clone();
                value["releasePosition"] = position(2);
                value
            },
            {
                let mut value = lease.clone();
                value["releasePosition"] = position(1);
                value
            },
        ] {
            assert!(validate_credential_unseal_lifecycle(&invalid).is_err());
        }
        let credential = verify_credential_unseal_lease(&lease, &authority)
            .expect("exact TokenRequest authority");
        let durable_decision_position = position(4);
        let decision = NativeExecutorEadDecision {
            campaign_id: "campaign-1".to_owned(),
            admission_head_sha256: digest.clone(),
            credentialless_attestation_sha256: "c".repeat(64),
            executor_epoch_admission_sha256: "d".repeat(64),
            executor_epoch_admission_position: position(0),
            ead_evidence_sha256: digest.clone(),
            credential_lease_sha256: credential.digest.clone(),
            executor_pod_uid: "pod-1".to_owned(),
            token_response_sha256: digest.clone(),
            token_audience: EAD_TOKEN_AUDIENCE.to_owned(),
            token_expires_at: "2026-07-12T01:00:00Z".to_owned(),
            durable_head_sha256: durable_decision_position["recordSha256"]
                .as_str()
                .unwrap()
                .to_owned(),
            durable_decision_position,
        };
        verify_campaign_ead(&credential, &decision).expect("exact EAD decision authority");
        let mut cas_position_mismatch = lease.clone();
        cas_position_mismatch["consumePosition"]["offset"] = json!(1);
        let changed_credential = verify_credential_unseal_lease(&cas_position_mismatch, &authority)
            .expect("ordered changed CAS position");
        assert!(verify_campaign_ead(&changed_credential, &decision).is_err());
        let mut wrong_decision = decision.clone();
        wrong_decision.campaign_id = "other".to_owned();
        assert!(verify_campaign_ead(&credential, &wrong_decision).is_err());
        wrong_decision = decision.clone();
        wrong_decision.credentialless_attestation_sha256 = "b".repeat(64);
        assert!(verify_campaign_ead(&credential, &wrong_decision).is_err());
        wrong_decision = decision.clone();
        wrong_decision.executor_epoch_admission_sha256 = "b".repeat(64);
        assert!(verify_campaign_ead(&credential, &wrong_decision).is_err());
        wrong_decision = decision.clone();
        wrong_decision.executor_epoch_admission_position = position(1);
        assert!(verify_campaign_ead(&credential, &wrong_decision).is_err());
        wrong_decision = decision.clone();
        wrong_decision.token_response_sha256 = "b".repeat(64);
        assert!(verify_campaign_ead(&credential, &wrong_decision).is_err());
        wrong_decision = decision.clone();
        wrong_decision.durable_head_sha256 = "b".repeat(64);
        assert!(verify_campaign_ead(&credential, &wrong_decision).is_err());
        for final_position in [position(2), position(3)] {
            wrong_decision = decision.clone();
            wrong_decision.durable_head_sha256 =
                final_position["recordSha256"].as_str().unwrap().to_owned();
            wrong_decision.durable_decision_position = final_position;
            assert!(verify_campaign_ead(&credential, &wrong_decision).is_err());
        }
        authority.authority.pod_uid = "other".to_owned();
        assert!(verify_credential_unseal_lease(&lease, &authority).is_err());
        let mut wrong_pod = lease.clone();
        wrong_pod["tokenPodUid"] = json!("other");
        assert!(verify_credential_unseal_lease(&wrong_pod, &authority).is_err());
    }

    #[test]
    fn real_signed_spawn_authority_enforces_public_wire_and_private_durable_joins() {
        let mut fixture = fixture();
        let request =
            parse_signed_envelope(&fixture.request_bytes, &fixture.keyring).expect("request");
        verify_grant_request(&request, &fixture.token_review)
            .expect("verified TokenReview request");
        fixture.token_review.authority.pod_uid = "other-pod".to_owned();
        assert!(verify_grant_request(&request, &fixture.token_review).is_err());
        fixture.token_review.authority.pod_uid = "pod-1".to_owned();
        fixture.token_review.authority.valid_at_review = false;
        assert!(verify_grant_request(&request, &fixture.token_review).is_err());
        fixture.token_review.authority.valid_at_review = true;
        fixture.token_review.authority.freshness_verified = false;
        assert!(verify_grant_request(&request, &fixture.token_review).is_err());
        fixture.token_review.authority.freshness_verified = true;
        fixture.token_review.authority.observed_before_expiry = false;
        assert!(verify_grant_request(&request, &fixture.token_review).is_err());
        fixture.token_review.authority.observed_before_expiry = true;
        let verified_spawn =
            parse_signed_envelope(&fixture.spawn_bytes, &fixture.keyring).expect("spawn");
        validate_spawn_lease_eligibility(
            &grant(&fixture),
            &verified_spawn,
            &fixture.spawn_lifecycle,
            &fixture.enrollment,
            &fixture.consume_context,
        )
        .expect("eligible");

        let spawn_payload = match verified_spawn.payload() {
            ValidatedPayload::SpawnLease(payload) => serde_json::to_value(payload).unwrap(),
            _ => unreachable!(),
        };
        for invalid in [
            {
                let mut value = spawn_payload.clone();
                value["freshnessLease"]
                    .as_object_mut()
                    .unwrap()
                    .remove("digestSha256");
                value["freshnessLease"]["digest"] = json!("e".repeat(64));
                value
            },
            {
                let mut value = spawn_payload.clone();
                value["maxLeaseSeconds"] = json!(60);
                value
            },
            {
                let mut value = spawn_payload.clone();
                value["freshnessLease"]["policy"] = json!("FinalExecutableRoot");
                value
            },
            {
                let mut value = spawn_payload.clone();
                value["executableRootLease"]["policy"] = json!("MustBeFreshAtConsume");
                value
            },
        ] {
            let bytes = sign_envelope(
                PayloadType::SpawnLease,
                "host-key",
                &fixture.host_key,
                &invalid,
            );
            assert!(parse_signed_envelope(&bytes, &fixture.keyring).is_err());
        }
        fixture.enrollment.campaign_id = "other-campaign".to_owned();
        assert!(
            validate_spawn_lease_eligibility(
                &grant(&fixture),
                &verified_spawn,
                &fixture.spawn_lifecycle,
                &fixture.enrollment,
                &fixture.consume_context,
            )
            .is_err()
        );
        fixture.enrollment.campaign_id = "campaign-1".to_owned();
        let freshness_mutations: [fn(&mut Value); 8] = [
            |value| value["expiresAtTicks"] = json!(4000),
            |value| value["freshnessLease"]["expiresAtTicks"] = json!(4000),
            |value| value["executableRootLease"]["expiresAtTicks"] = json!(4000),
            |value| value["monotonicClockId"] = json!("other-clock"),
            |value| value["freshnessLease"]["clockId"] = json!("other-clock"),
            |value| value["executableRootLease"]["bootId"] = json!("other-boot"),
            |value| value["consumeEpoch"] = json!(8),
            |value| value["freshnessLease"]["consumeEpoch"] = json!(8),
        ];
        for mutate in freshness_mutations {
            let mut payload = spawn_payload.clone();
            mutate(&mut payload);
            let bytes = sign_envelope(
                PayloadType::SpawnLease,
                "host-key",
                &fixture.host_key,
                &payload,
            );
            if let Ok(spawn) = parse_signed_envelope(&bytes, &fixture.keyring) {
                let mut lifecycle = VerifiedSpawnLifecycle {
                    value: fixture.spawn_lifecycle.value.clone(),
                };
                lifecycle.value["signedSpawnLeaseSha256"] =
                    json!(hex::encode(Sha256::digest(&bytes)));
                assert!(
                    validate_spawn_lease_eligibility(
                        &grant(&fixture),
                        &spawn,
                        &lifecycle,
                        &fixture.enrollment,
                        &fixture.consume_context,
                    )
                    .is_err()
                );
            }
        }
        fixture.consume_context.consume_position = position(4);
        assert!(
            validate_spawn_lease_eligibility(
                &grant(&fixture),
                &verified_spawn,
                &fixture.spawn_lifecycle,
                &fixture.enrollment,
                &fixture.consume_context,
            )
            .is_err()
        );
        fixture.consume_context.consume_position = position(3);
        let envelope: Value = serde_json::from_slice(&fixture.spawn_bytes).unwrap();
        let reordered = format!(
            "{{\"signatureBase64\":{},\"keyId\":{},\"payloadBase64\":{},\"payloadSha256\":{},\"payloadType\":{},\"protocolVersion\":1,\"schemaVersion\":{}}}",
            envelope["signatureBase64"],
            envelope["keyId"],
            envelope["payloadBase64"],
            envelope["payloadSha256"],
            envelope["payloadType"],
            envelope["schemaVersion"]
        );
        assert!(parse_signed_envelope(reordered.as_bytes(), &fixture.keyring).is_err());
        let mut whitespace = fixture.spawn_bytes.clone();
        whitespace.push(b' ');
        assert!(parse_signed_envelope(&whitespace, &fixture.keyring).is_err());
        let mut wrong_key = spawn_payload.clone();
        wrong_key["spawnLeaseId"] = json!("wrong-key");
        let bytes = sign_envelope(
            PayloadType::SpawnLease,
            "stack-key",
            &fixture.stack_key,
            &wrong_key,
        );
        assert!(parse_signed_envelope(&bytes, &fixture.keyring).is_err());
        let payload_bytes = canonical_value(&spawn_payload).into_bytes();
        let mut wrong_domain_preimage = b"wrong-control-domain\0".to_vec();
        wrong_domain_preimage.extend_from_slice(&payload_bytes);
        let wrong_domain_signature = fixture.host_key.sign(&wrong_domain_preimage);
        let wrong_domain = canonical_value(&json!({"schemaVersion":"chaos.signed-control-envelope/v2","protocolVersion":2,"payloadType":"spawn-lease","payloadBase64":BASE64.encode(&payload_bytes),"payloadSha256":hex::encode(Sha256::digest(&payload_bytes)),"keyId":"host-key","signatureBase64":BASE64.encode(wrong_domain_signature.to_bytes())})).into_bytes();
        assert!(parse_signed_envelope(&wrong_domain, &fixture.keyring).is_err());

        let mut wrong_request_response: Value = serde_json::from_slice(
            parse_signed_envelope(&fixture.response_bytes, &fixture.keyring)
                .unwrap()
                .payload_bytes(),
        )
        .unwrap();
        wrong_request_response["requestSha256"] = json!("9".repeat(64));
        let mut witness: Value = serde_json::from_slice(
            &BASE64
                .decode(
                    wrong_request_response["hostWitness"]["payloadBase64"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        witness["requestSha256"] = json!("9".repeat(64));
        wrong_request_response["hostWitness"] = nested_witness(&fixture.host_key, &witness);
        let bytes = sign_envelope(
            PayloadType::GenerationGrantResponse,
            "effect-key",
            &fixture.effect_key,
            &wrong_request_response,
        );
        let response =
            parse_signed_envelope(&bytes, &fixture.keyring).expect("schema-valid wrong request");
        let request = parse_signed_envelope(&fixture.request_bytes, &fixture.keyring).unwrap();
        let request = verify_grant_request(&request, &fixture.token_review).unwrap();
        assert!(validate_grant_consumed(&request, &response, &fixture.grant_lifecycle).is_err());
        let mut wrong_nested = wrong_request_response.clone();
        wrong_nested["hostWitness"]["keyId"] = json!("effect-key");
        let bytes = sign_envelope(
            PayloadType::GenerationGrantResponse,
            "effect-key",
            &fixture.effect_key,
            &wrong_nested,
        );
        assert!(parse_signed_envelope(&bytes, &fixture.keyring).is_err());

        for field in [
            "containerId",
            "releaseManifestSha256",
            "hostWitnessSignerSpkiSha256",
        ] {
            let mut payload = spawn_payload.clone();
            payload[field] = json!(if field == "containerId" {
                format!("containerd://{}", "b".repeat(64))
            } else {
                "7".repeat(64)
            });
            let bytes = sign_envelope(
                PayloadType::SpawnLease,
                "host-key",
                &fixture.host_key,
                &payload,
            );
            let spawn = parse_signed_envelope(&bytes, &fixture.keyring)
                .expect("schema-valid adverse spawn");
            assert!(
                validate_spawn_lease_eligibility(
                    &grant(&fixture),
                    &spawn,
                    &fixture.spawn_lifecycle,
                    &fixture.enrollment,
                    &fixture.consume_context,
                )
                .is_err(),
                "{field}"
            );
        }
        let lifecycle_mutations: [fn(&mut Value); 6] = [
            |value: &mut Value| value["entries"][0]["position"]["sequence"] = json!(9),
            |value: &mut Value| value["singleUseCas"]["rowKey"] = json!("other"),
            |value: &mut Value| value["singleUseCas"]["from"] = json!("wrong"),
            |value: &mut Value| value["singleUseCas"]["to"] = json!("wrong"),
            |value: &mut Value| value["singleUseCas"]["affectedRows"] = json!(0),
            |value: &mut Value| value["singleUseCas"]["position"]["sequence"] = json!(4),
        ];
        for mutate in lifecycle_mutations {
            let mut lifecycle = VerifiedSpawnLifecycle {
                value: fixture.spawn_lifecycle.value.clone(),
            };
            mutate(&mut lifecycle.value);
            assert!(
                validate_spawn_lease_eligibility(
                    &grant(&fixture),
                    &verified_spawn,
                    &lifecycle,
                    &fixture.enrollment,
                    &fixture.consume_context,
                )
                .is_err()
            );
        }
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct AuthorityParityCorpus {
        rfc3339_policy: String,
        token_review: TokenReviewCorpus,
        credential_unseal: CredentialCorpus,
        spawn_lease: SpawnCorpus,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct TokenReviewCorpus {
        request_envelope: String,
        base: Value,
        vectors: Vec<AuthorityVector>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct CredentialCorpus {
        base_lease: Value,
        base_response: Value,
        vectors: Vec<AuthorityVector>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SpawnCorpus {
        base_envelope: String,
        vectors: Vec<AuthorityVector>,
    }

    #[derive(Deserialize)]
    struct AuthorityVector {
        name: String,
        accepted: bool,
        mutations: Vec<AuthorityMutation>,
    }

    #[derive(Deserialize)]
    struct AuthorityMutation {
        op: String,
        path: Vec<String>,
        value: Option<Value>,
        target: Option<String>,
    }

    fn apply_authority_mutation(value: &mut Value, mutation: &AuthorityMutation) {
        let (field, parents) = mutation.path.split_last().expect("nonempty mutation path");
        let mut parent = value;
        for segment in parents {
            parent = parent
                .as_object_mut()
                .and_then(|object| object.get_mut(segment))
                .expect("mutation parent exists");
        }
        let object = parent.as_object_mut().expect("mutation parent is object");
        if mutation.op == "remove" {
            object.remove(field);
        } else {
            object.insert(
                field.clone(),
                mutation.value.clone().expect("set mutation value"),
            );
        }
    }

    #[test]
    fn shared_authority_parity_corpus_runs_real_rust_validators() {
        let fixture_path = |name: &str| {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../fixtures/chaos-wire")
                .join(name)
        };
        let corpus: AuthorityParityCorpus = serde_json::from_slice(
            &std::fs::read(fixture_path("authority-parity.v1.json")).expect("authority corpus"),
        )
        .expect("parse authority corpus");
        assert_eq!(corpus.rfc3339_policy, CANONICAL_RFC3339_GRAMMAR);
        let keyring: TrustedKeyring = serde_json::from_slice(
            &std::fs::read(fixture_path("trusted-keyring.valid.json")).expect("shared keyring"),
        )
        .expect("parse shared keyring");
        let request = parse_signed_envelope(
            &std::fs::read(fixture_path(&corpus.token_review.request_envelope))
                .expect("shared request"),
            &keyring,
        )
        .expect("real signed grant request");
        for vector in &corpus.token_review.vectors {
            let mut review = corpus.token_review.base.clone();
            for mutation in &vector.mutations {
                apply_authority_mutation(&mut review, mutation);
            }
            let accepted = validate_service_account_token_review_authority_shape(&review)
                .and_then(|authority| {
                    let verified = VerifiedServiceAccountTokenReview { authority };
                    verify_grant_request(&request, &verified).map(|_| ())
                })
                .is_ok();
            assert_eq!(accepted, vector.accepted, "{}", vector.name);
        }

        for vector in &corpus.credential_unseal.vectors {
            let mut lease = corpus.credential_unseal.base_lease.clone();
            let mut response = corpus.credential_unseal.base_response.clone();
            for mutation in &vector.mutations {
                apply_authority_mutation(
                    if mutation.target.as_deref() == Some("response") {
                        &mut response
                    } else {
                        &mut lease
                    },
                    mutation,
                );
            }
            let accepted = validate_token_request_response_authority_shape(&response)
                .and_then(|authority| {
                    let verified = VerifiedTokenRequestResponse { authority };
                    verify_credential_unseal_lease(&lease, &verified).map(|_| ())
                })
                .is_ok();
            assert_eq!(accepted, vector.accepted, "{}", vector.name);
        }

        let source: SignedControlEnvelope = serde_json::from_slice(
            &std::fs::read(fixture_path(&corpus.spawn_lease.base_envelope))
                .expect("shared spawn envelope"),
        )
        .expect("parse shared spawn envelope");
        let base_payload: Value = serde_json::from_slice(
            &BASE64
                .decode(source.payload_base64)
                .expect("decode shared spawn payload"),
        )
        .expect("parse shared spawn payload");
        let host_key = SigningKey::from_bytes(
            &hex::decode("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
                .expect("fixture seed")
                .try_into()
                .expect("32-byte fixture seed"),
        );
        for vector in &corpus.spawn_lease.vectors {
            let mut payload = base_payload.clone();
            for mutation in &vector.mutations {
                apply_authority_mutation(&mut payload, mutation);
            }
            let bytes = sign_envelope(PayloadType::SpawnLease, "host-rfc8032", &host_key, &payload);
            let accepted = parse_signed_envelope(&bytes, &keyring).is_ok();
            assert_eq!(accepted, vector.accepted, "{}", vector.name);
        }
    }
}
