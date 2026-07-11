use std::error::Error;
use std::fmt::{Display, Formatter};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::Deserialize;
use sha2::{Digest, Sha256};

const SCHEMA_VERSION: &str = "chaos.signed-control-envelope/v1";
const PROTOCOL_VERSION: u32 = 1;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PayloadType {
    ActionIdentity,
    GenerationGrantRequest,
    GenerationGrantResponse,
    ReceiverAttestation,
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

pub fn parse_signed_envelope(bytes: &[u8]) -> Result<ValidatedEnvelope, WireError> {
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
    if envelope.key_id.is_empty() {
        return Err(WireError("keyId must not be empty".to_owned()));
    }
    let payload_bytes = decode_canonical_base64(&envelope.payload_base64, "payloadBase64")?;
    let _signature_bytes = decode_canonical_base64(&envelope.signature_base64, "signatureBase64")?;
    let actual_digest = hex::encode(Sha256::digest(&payload_bytes));
    if actual_digest != envelope.payload_sha256 {
        return Err(WireError(format!(
            "payload digest mismatch: expected {}, got {actual_digest}",
            envelope.payload_sha256
        )));
    }
    Ok(ValidatedEnvelope {
        envelope,
        payload_bytes,
    })
}
