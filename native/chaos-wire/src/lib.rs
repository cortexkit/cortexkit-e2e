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

#[derive(Debug)]
pub struct ValidatedEnvelope {
    pub envelope: SignedControlEnvelope,
    pub payload_bytes: Vec<u8>,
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

pub fn parse_signed_envelope(
    bytes: &[u8],
    trusted_keyring: &BTreeMap<String, String>,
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
    if envelope.payload_sha256.len() != 64
        || !envelope
            .payload_sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(WireError("payloadSha256 is malformed".to_owned()));
    }
    let payload_bytes = decode_canonical_base64(&envelope.payload_base64, "payloadBase64")?;
    let actual_digest = hex::encode(Sha256::digest(&payload_bytes));
    if actual_digest != envelope.payload_sha256 {
        return Err(WireError(format!(
            "payload digest mismatch: expected {}, got {actual_digest}",
            envelope.payload_sha256
        )));
    }

    let encoded_key = trusted_keyring
        .get(&envelope.key_id)
        .ok_or_else(|| WireError(format!("unknown keyId: {}", envelope.key_id)))?;
    let key_bytes = decode_canonical_base64(encoded_key, "trusted public key")?;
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

    Ok(ValidatedEnvelope {
        envelope,
        payload_bytes,
    })
}
