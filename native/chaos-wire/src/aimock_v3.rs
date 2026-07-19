use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, Metadata};
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{WireError, assert_authority_raw_json_lexemes, canonical_value, validate_schema};

pub const EPISODE_JOURNAL_ID: &str = "aimock-episodes.v3.jsonl";
pub const COMMAND_JOURNAL_ID: &str = "aimock-commands.v3.jsonl";
pub const AUDIT_JOURNAL_ID: &str = "aimock-audit.v3.jsonl";
pub const AUTHORITY_JOURNAL_ID: &str = "aimock-authority.v1.jsonl";
pub const ZERO_SHA256: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub const MAX_SIGNED_ARTIFACT_BYTES: usize = 192 * 1024;
pub const MAX_CONTROL_REQUEST_BYTES: usize = 1024 * 1024;
pub const MAX_COMMAND_BUNDLE_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_TRANSACTION_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_LIFECYCLE_RECOVERY_FRAME_BYTES: usize = 1024 * 1024;
pub const MAX_PROVIDER_DELIVERY_FRAME_BYTES: usize = 6 * 1024 * 1024;
pub const MAX_PROVIDER_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_RESPONSE_SCRIPT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_RESULT_BYTES: usize = 1024 * 1024;
pub const MAX_BOOTSTRAP_EPOCH_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_AGGREGATE_CONNECTION_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_IDENTITY_BYTES: usize = 256;
pub const MAX_DIAGNOSTIC_DETAIL_BYTES: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum V3CapClass {
    SignedArtifact,
    ControlRequest,
    CommandBundle,
    TransactionFrame,
    LifecycleRecoveryFrame,
    ProviderDeliveryFrame,
    ProviderBody,
    ResponseScript,
    BootstrapEpoch,
    AggregateConnection,
}
impl V3CapClass {
    pub fn inclusive_limit(self) -> usize {
        match self {
            Self::SignedArtifact => MAX_SIGNED_ARTIFACT_BYTES,
            Self::ControlRequest => MAX_CONTROL_REQUEST_BYTES,
            Self::CommandBundle => MAX_COMMAND_BUNDLE_BYTES,
            Self::TransactionFrame => MAX_TRANSACTION_FRAME_BYTES,
            Self::LifecycleRecoveryFrame => MAX_LIFECYCLE_RECOVERY_FRAME_BYTES,
            Self::ProviderDeliveryFrame => MAX_PROVIDER_DELIVERY_FRAME_BYTES,
            Self::ProviderBody => MAX_PROVIDER_BODY_BYTES,
            Self::ResponseScript => MAX_RESPONSE_SCRIPT_BYTES,
            Self::BootstrapEpoch => MAX_BOOTSTRAP_EPOCH_BYTES,
            Self::AggregateConnection => MAX_AGGREGATE_CONNECTION_BYTES,
        }
    }
}
pub fn enforce_v3_cap_for_testing(class: V3CapClass, bytes: &[u8]) -> Result<(), WireError> {
    if bytes.len() > class.inclusive_limit() {
        Err(error("v3 cap exceeded"))
    } else {
        Ok(())
    }
}

const HEAD_DOMAIN: &[u8] = b"cortexkit-chaos-native-store-head/v3\0";
const SIGNED_CONTROL_DOMAIN: &[u8] = b"cortexkit-chaos-control-envelope/v3\0";
const RECEIVER_ATTESTATION_DOMAIN: &[u8] = b"cortexkit-chaos-receiver-attestation/v3\0";
const DEATH_PROOF_DOMAIN: &str = "cortexkit-chaos-aimock-death-proof/v1";
const REPLACEMENT_DOMAIN: &str = "cortexkit-chaos-aimock-client-replacement-eligibility/v1";
const ED25519_SPKI_PREFIX: &[u8] = &hex_literal();

const fn hex_literal() -> [u8; 12] {
    [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ]
}

fn error(message: impl Into<String>) -> WireError {
    WireError(message.into())
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn decode_sha256(value: &str, label: &str) -> Result<[u8; 32], WireError> {
    let bytes =
        hex::decode(value).map_err(|_| error(format!("{label} is not lowercase sha256")))?;
    if bytes.len() != 32
        || value.len() != 64
        || value
            .bytes()
            .any(|byte| !byte.is_ascii_digit() && !(b'a'..=b'f').contains(&byte))
    {
        return Err(error(format!("{label} is not lowercase sha256")));
    }
    bytes
        .try_into()
        .map_err(|_| error(format!("{label} is not sha256")))
}

fn canonical_u64(value: &str, label: &str, positive: bool) -> Result<u64, WireError> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || value.bytes().any(|byte| !byte.is_ascii_digit())
    {
        return Err(error(format!("{label} is not canonical decimal u64")));
    }
    let parsed = value
        .parse::<u64>()
        .map_err(|_| error(format!("{label} exceeds u64")))?;
    if positive && parsed == 0 {
        return Err(error(format!("{label} must be positive")));
    }
    Ok(parsed)
}

fn append_u32(parts: &mut Vec<u8>, bytes: &[u8]) -> Result<(), WireError> {
    let length =
        u32::try_from(bytes.len()).map_err(|_| error("length-prefixed field exceeds u32"))?;
    parts.extend_from_slice(&length.to_be_bytes());
    parts.extend_from_slice(bytes);
    Ok(())
}

fn domain_payload_preimage(domain: &str, payload: &[u8]) -> Result<Vec<u8>, WireError> {
    if domain.as_bytes().contains(&0) {
        return Err(error("domain contains NUL"));
    }
    let mut preimage = Vec::with_capacity(domain.len() + payload.len() + 5);
    preimage.extend_from_slice(domain.as_bytes());
    preimage.push(0);
    append_u32(&mut preimage, payload)?;
    Ok(preimage)
}

pub fn domain_payload_digest_for_parity(domain: &str, payload: &[u8]) -> Result<String, WireError> {
    Ok(sha256_hex(&domain_payload_preimage(domain, payload)?))
}

fn require_object<'a>(value: &'a Value, label: &str) -> Result<&'a Map<String, Value>, WireError> {
    value
        .as_object()
        .ok_or_else(|| error(format!("{label} must be an object")))
}

fn exact_fields<'a>(
    value: &'a Value,
    fields: &[&str],
    label: &str,
) -> Result<&'a Map<String, Value>, WireError> {
    let object = require_object(value, label)?;
    let actual = object.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected = fields.iter().copied().collect::<BTreeSet<_>>();
    if actual != expected {
        return Err(error(format!(
            "{label} must contain exactly its closed field set"
        )));
    }
    Ok(object)
}

fn string<'a>(object: &'a Map<String, Value>, field: &str) -> Result<&'a str, WireError> {
    object
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| error(format!("{field} must be a string")))
}

fn positive_integer(object: &Map<String, Value>, field: &str) -> Result<u64, WireError> {
    let value = object
        .get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| error(format!("{field} must be a positive safe integer")))?;
    if value == 0 || value > 9_007_199_254_740_991 {
        return Err(error(format!("{field} must be a positive safe integer")));
    }
    Ok(value)
}

fn decode_base64(value: &Value, label: &str, maximum: usize) -> Result<Vec<u8>, WireError> {
    let encoded = value
        .as_str()
        .ok_or_else(|| error(format!("{label} must be base64")))?;
    if encoded.len() > 4 * maximum.div_ceil(3) || encoded.len() % 4 != 0 {
        return Err(error(format!("{label} exceeds its exact base64 cap")));
    }
    let decoded = BASE64
        .decode(encoded)
        .map_err(|_| error(format!("{label} is not canonical base64")))?;
    if decoded.len() > maximum || BASE64.encode(&decoded) != encoded {
        return Err(error(format!("{label} is not canonical base64")));
    }
    Ok(decoded)
}

fn allowed_journal(journal_id: &str) -> bool {
    matches!(
        journal_id,
        EPISODE_JOURNAL_ID | COMMAND_JOURNAL_ID | AUDIT_JOURNAL_ID | AUTHORITY_JOURNAL_ID
    )
}

fn assert_canonical_payload(payload: &[u8], maximum: usize) -> Result<Value, WireError> {
    if payload.is_empty() || payload.len() > maximum {
        return Err(error("payload exceeds its exact byte cap"));
    }
    assert_authority_raw_json_lexemes(payload)?;
    let value: Value = serde_json::from_slice(payload)
        .map_err(|source| error(format!("payload is not strict JSON: {source}")))?;
    if canonical_value(&value).as_bytes() != payload {
        return Err(error("payload is not exact RFC 8785 canonical JSON"));
    }
    if let Some(object) = value.as_object() {
        for forbidden in [
            "journalId",
            "fileIdentity",
            "sequence",
            "startOffset",
            "endOffset",
            "framedLength",
            "payloadSha256",
            "frameDigest",
            "headDigest",
        ] {
            if object.contains_key(forbidden) {
                return Err(error(format!(
                    "payload contains forbidden current-frame field {forbidden}"
                )));
            }
        }
    }
    Ok(value)
}

fn head_digest(
    journal_id: &str,
    sequence: u64,
    previous_head_digest: &str,
    payload: &[u8],
) -> Result<String, WireError> {
    let previous = decode_sha256(previous_head_digest, "previousHeadDigest")?;
    let journal = journal_id.as_bytes();
    let journal_length =
        u32::try_from(journal.len()).map_err(|_| error("journal ID exceeds u32"))?;
    let payload_length =
        u64::try_from(payload.len()).map_err(|_| error("payload length exceeds u64"))?;
    let mut preimage =
        Vec::with_capacity(HEAD_DOMAIN.len() + 4 + journal.len() + 8 + 32 + 8 + payload.len());
    preimage.extend_from_slice(HEAD_DOMAIN);
    preimage.extend_from_slice(&journal_length.to_be_bytes());
    preimage.extend_from_slice(journal);
    preimage.extend_from_slice(&sequence.to_be_bytes());
    preimage.extend_from_slice(&previous);
    preimage.extend_from_slice(&payload_length.to_be_bytes());
    preimage.extend_from_slice(payload);
    Ok(sha256_hex(&preimage))
}

pub fn encode_native_store_frame_v3(
    payload: &[u8],
    journal_id: &str,
    sequence: u64,
    previous_head_digest: &str,
) -> Result<Vec<u8>, WireError> {
    if !allowed_journal(journal_id) {
        return Err(error("journal ID is not in the native v3 allowlist"));
    }
    if sequence == 0 {
        return Err(error("native frame sequence must be positive"));
    }
    assert_canonical_payload(payload, MAX_TRANSACTION_FRAME_BYTES)?;
    if sequence == 1 && previous_head_digest != ZERO_SHA256 {
        return Err(error("first frame requires the all-zero previous head"));
    }
    let frame = json!({
        "version": "chaos.native-store-frame/v3",
        "journalId": journal_id,
        "sequence": sequence.to_string(),
        "previousHeadDigest": previous_head_digest,
        "payloadBase64": BASE64.encode(payload),
        "payloadSha256": sha256_hex(payload),
        "headDigest": head_digest(journal_id, sequence, previous_head_digest, payload)?,
    });
    let mut bytes = canonical_value(&frame).into_bytes();
    bytes.push(b'\n');
    if bytes.len() > MAX_TRANSACTION_FRAME_BYTES {
        return Err(error("native frame exceeds 16 MiB"));
    }
    Ok(bytes)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct FileIdentity {
    device: String,
    inode: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreAppendReceipt {
    journal_id: String,
    file_identity: FileIdentity,
    sequence: String,
    start_offset: String,
    end_offset: String,
    framed_length: String,
    previous_head_digest: String,
    payload_sha256: String,
    frame_digest: String,
    head_digest: String,
}

impl StoreAppendReceipt {
    pub fn journal_id(&self) -> &str {
        &self.journal_id
    }
    pub fn sequence(&self) -> &str {
        &self.sequence
    }
    pub fn start_offset(&self) -> &str {
        &self.start_offset
    }
    pub fn end_offset(&self) -> &str {
        &self.end_offset
    }
    pub fn framed_length(&self) -> &str {
        &self.framed_length
    }
    pub fn previous_head_digest(&self) -> &str {
        &self.previous_head_digest
    }
    pub fn payload_sha256(&self) -> &str {
        &self.payload_sha256
    }
    pub fn frame_digest(&self) -> &str {
        &self.frame_digest
    }
    pub fn head_digest(&self) -> &str {
        &self.head_digest
    }
    pub fn device(&self) -> &str {
        &self.file_identity.device
    }
    pub fn inode(&self) -> &str {
        &self.file_identity.inode
    }
    pub fn to_embedded_value(&self) -> Value {
        serde_json::to_value(self).expect("StoreAppendReceipt serialization is infallible")
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct MetadataSnapshot {
    device: u64,
    inode: u64,
    length: u64,
    mode: u32,
    links: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

#[cfg(unix)]
fn snapshot(metadata: &Metadata) -> MetadataSnapshot {
    MetadataSnapshot {
        device: metadata.dev(),
        inode: metadata.ino(),
        length: metadata.len(),
        mode: metadata.mode(),
        links: metadata.nlink(),
        modified_seconds: metadata.mtime(),
        modified_nanoseconds: metadata.mtime_nsec(),
        changed_seconds: metadata.ctime(),
        changed_nanoseconds: metadata.ctime_nsec(),
    }
}

#[derive(Clone)]
struct PredictedAppendCoordinates {
    journal_id: String,
    file_identity: FileIdentity,
    sequence: String,
    start_offset: String,
    end_offset: String,
    framed_length: String,
    previous_head_digest: String,
    payload_sha256: String,
    frame_digest: String,
    head_digest: String,
}
#[derive(Clone)]
struct UnbrandedAppendPreview {
    frame_bytes: Vec<u8>,
    predicted: PredictedAppendCoordinates,
}

pub struct NativeStoreJournal {
    file: File,
    journal_id: String,
    next_sequence: u64,
    previous_head_digest: String,
    end_offset: u64,
    identity: FileIdentity,
}

impl NativeStoreJournal {
    pub fn open_and_replay(
        mut file: File,
        journal_id: &str,
    ) -> Result<(Self, Vec<StoreAppendReceipt>), WireError> {
        if !allowed_journal(journal_id) {
            return Err(error("journal ID is not in the native v3 allowlist"));
        }
        let before = snapshot(
            &file
                .metadata()
                .map_err(|source| error(format!("journal fstat failed: {source}")))?,
        );
        file.seek(SeekFrom::Start(0))
            .map_err(|source| error(format!("journal seek failed: {source}")))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|source| error(format!("journal read failed: {source}")))?;
        let after = snapshot(
            &file
                .metadata()
                .map_err(|source| error(format!("journal post-read fstat failed: {source}")))?,
        );
        if before != after || before.length != bytes.len() as u64 {
            return Err(error("journal metadata changed during replay"));
        }
        let identity = FileIdentity {
            device: before.device.to_string(),
            inode: before.inode.to_string(),
        };
        let receipts = replay_bytes(&bytes, journal_id, &identity)?;
        let previous_head_digest = receipts.last().map_or_else(
            || ZERO_SHA256.to_owned(),
            |receipt| receipt.head_digest.clone(),
        );
        let next_sequence = u64::try_from(receipts.len())
            .map_err(|_| error("journal sequence overflow"))?
            .checked_add(1)
            .ok_or_else(|| error("journal sequence overflow"))?;
        file.seek(SeekFrom::End(0))
            .map_err(|source| error(format!("journal end seek failed: {source}")))?;
        Ok((
            Self {
                file,
                journal_id: journal_id.to_owned(),
                next_sequence,
                previous_head_digest,
                end_offset: before.length,
                identity,
            },
            receipts,
        ))
    }

    fn preview(&self, payload: &[u8]) -> Result<UnbrandedAppendPreview, WireError> {
        let metadata = snapshot(
            &self
                .file
                .metadata()
                .map_err(|source| error(format!("preview fstat failed: {source}")))?,
        );
        if metadata.device.to_string() != self.identity.device
            || metadata.inode.to_string() != self.identity.inode
            || metadata.length != self.end_offset
        {
            return Err(error("preview descriptor identity or length drift"));
        }
        let frame_bytes = encode_native_store_frame_v3(
            payload,
            &self.journal_id,
            self.next_sequence,
            &self.previous_head_digest,
        )?;
        let framed_length =
            u64::try_from(frame_bytes.len()).map_err(|_| error("frame length exceeds u64"))?;
        let end_offset = self
            .end_offset
            .checked_add(framed_length)
            .ok_or_else(|| error("journal offset overflow"))?;
        let frame: Value = serde_json::from_slice(&frame_bytes[..frame_bytes.len() - 1])
            .map_err(|source| error(format!("encoded frame parse failed: {source}")))?;
        let object = require_object(&frame, "encoded frame")?;
        Ok(UnbrandedAppendPreview {
            frame_bytes: frame_bytes.clone(),
            predicted: PredictedAppendCoordinates {
                journal_id: self.journal_id.clone(),
                file_identity: self.identity.clone(),
                sequence: self.next_sequence.to_string(),
                start_offset: self.end_offset.to_string(),
                end_offset: end_offset.to_string(),
                framed_length: framed_length.to_string(),
                previous_head_digest: self.previous_head_digest.clone(),
                payload_sha256: sha256_hex(payload),
                frame_digest: sha256_hex(&frame_bytes),
                head_digest: string(object, "headDigest")?.to_owned(),
            },
        })
    }

    pub fn append_and_sync(&mut self, payload: &[u8]) -> Result<StoreAppendReceipt, WireError> {
        let preview = self.preview(payload)?;
        self.file
            .seek(SeekFrom::Start(self.end_offset))
            .map_err(|source| error(format!("append seek failed: {source}")))?;
        self.file
            .write_all(&preview.frame_bytes)
            .map_err(|source| error(format!("append write-all failed: {source}")))?;
        self.file
            .sync_all()
            .map_err(|source| error(format!("append fsync failed: {source}")))?;
        let after_fsync = snapshot(
            &self
                .file
                .metadata()
                .map_err(|source| error(format!("post-fsync fstat failed: {source}")))?,
        );
        if after_fsync.device.to_string() != self.identity.device
            || after_fsync.inode.to_string() != self.identity.inode
            || after_fsync.length.to_string() != preview.predicted.end_offset
        {
            return Err(error("append predicted/actual descriptor or offset drift"));
        }
        self.file
            .seek(SeekFrom::Start(self.end_offset))
            .map_err(|source| error(format!("reread seek failed: {source}")))?;
        let mut reread = vec![0_u8; preview.frame_bytes.len()];
        self.file
            .read_exact(&mut reread)
            .map_err(|source| error(format!("same-descriptor reread failed: {source}")))?;
        let after_reread = snapshot(
            &self
                .file
                .metadata()
                .map_err(|source| error(format!("post-reread fstat failed: {source}")))?,
        );
        if after_fsync != after_reread || reread != preview.frame_bytes {
            return Err(error("same-descriptor reread bytes or metadata drift"));
        }
        self.end_offset = after_reread.length;
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or_else(|| error("journal sequence overflow"))?;
        self.previous_head_digest = preview.predicted.head_digest.clone();
        self.file
            .seek(SeekFrom::End(0))
            .map_err(|source| error(format!("append end seek failed: {source}")))?;
        Ok(StoreAppendReceipt {
            journal_id: preview.predicted.journal_id,
            file_identity: preview.predicted.file_identity,
            sequence: preview.predicted.sequence,
            start_offset: preview.predicted.start_offset,
            end_offset: preview.predicted.end_offset,
            framed_length: preview.predicted.framed_length,
            previous_head_digest: preview.predicted.previous_head_digest,
            payload_sha256: preview.predicted.payload_sha256,
            frame_digest: preview.predicted.frame_digest,
            head_digest: preview.predicted.head_digest,
        })
    }

    pub fn descriptor_identity(&self) -> (&str, &str) {
        (&self.identity.device, &self.identity.inode)
    }
}

pub fn verify_store_append_receipt_against_descriptor_for_testing(
    receipt_value: &Value,
    file: &mut File,
    frame_bytes: &[u8],
    payload_bytes: &[u8],
) -> Result<(), WireError> {
    assert_receipt(receipt_value, "StoreAppendReceipt")?;
    let object = require_object(receipt_value, "StoreAppendReceipt")?;
    let identity = require_object(
        object
            .get("fileIdentity")
            .ok_or_else(|| error("missing fileIdentity"))?,
        "fileIdentity",
    )?;
    let before = snapshot(
        &file
            .metadata()
            .map_err(|source| error(format!("receipt verification fstat failed: {source}")))?,
    );
    if string(identity, "device")? != before.device.to_string()
        || string(identity, "inode")? != before.inode.to_string()
    {
        return Err(error("receipt device/inode does not match live descriptor"));
    }
    let start = canonical_u64(string(object, "startOffset")?, "startOffset", false)?;
    let end = canonical_u64(string(object, "endOffset")?, "endOffset", false)?;
    if end > before.length
        || end.checked_sub(start) != Some(frame_bytes.len() as u64)
        || string(object, "framedLength")? != frame_bytes.len().to_string()
    {
        return Err(error("receipt offsets/length do not match frame"));
    }
    file.seek(SeekFrom::Start(start))
        .map_err(|source| error(format!("receipt verification seek failed: {source}")))?;
    let mut reread = vec![0_u8; frame_bytes.len()];
    file.read_exact(&mut reread)
        .map_err(|source| error(format!("receipt verification reread failed: {source}")))?;
    let after = snapshot(&file.metadata().map_err(|source| {
        error(format!(
            "receipt verification post-read fstat failed: {source}"
        ))
    })?);
    if before != after
        || reread != frame_bytes
        || sha256_hex(frame_bytes) != string(object, "frameDigest")?
        || sha256_hex(payload_bytes) != string(object, "payloadSha256")?
    {
        return Err(error(
            "receipt bytes, metadata, frame digest, or payload digest drift",
        ));
    }
    let frame: Value = serde_json::from_slice(
        &frame_bytes[..frame_bytes
            .len()
            .checked_sub(1)
            .ok_or_else(|| error("empty frame"))?],
    )
    .map_err(|source| error(format!("frame JSON failed: {source}")))?;
    let frame_object = require_object(&frame, "frame")?;
    if string(frame_object, "journalId")? != string(object, "journalId")?
        || string(frame_object, "sequence")? != string(object, "sequence")?
        || string(frame_object, "previousHeadDigest")? != string(object, "previousHeadDigest")?
        || string(frame_object, "headDigest")? != string(object, "headDigest")?
    {
        return Err(error("receipt/frame identity drift"));
    }
    Ok(())
}

fn replay_bytes(
    bytes: &[u8],
    expected_journal: &str,
    identity: &FileIdentity,
) -> Result<Vec<StoreAppendReceipt>, WireError> {
    let mut receipts = Vec::new();
    let mut start = 0_usize;
    let mut previous = ZERO_SHA256.to_owned();
    while start < bytes.len() {
        let relative_end = bytes[start..]
            .iter()
            .position(|byte| *byte == b'\n')
            .ok_or_else(|| error("journal has a torn frame"))?;
        let end = start + relative_end + 1;
        let frame_bytes = &bytes[start..end];
        let line = &frame_bytes[..frame_bytes.len() - 1];
        assert_authority_raw_json_lexemes(line)?;
        let frame: Value = serde_json::from_slice(line)
            .map_err(|source| error(format!("frame JSON failed: {source}")))?;
        if canonical_value(&frame).as_bytes() != line {
            return Err(error("frame is not canonical JSON"));
        }
        let object = exact_fields(
            &frame,
            &[
                "version",
                "journalId",
                "sequence",
                "previousHeadDigest",
                "payloadBase64",
                "payloadSha256",
                "headDigest",
            ],
            "native frame",
        )?;
        if string(object, "version")? != "chaos.native-store-frame/v3"
            || string(object, "journalId")? != expected_journal
        {
            return Err(error("native frame version or journal drift"));
        }
        let sequence = canonical_u64(string(object, "sequence")?, "sequence", true)?;
        let expected_sequence =
            u64::try_from(receipts.len()).map_err(|_| error("sequence overflow"))? + 1;
        if sequence != expected_sequence || string(object, "previousHeadDigest")? != previous {
            return Err(error("native frame sequence or head-chain drift"));
        }
        let payload = decode_base64(
            object
                .get("payloadBase64")
                .ok_or_else(|| error("missing payloadBase64"))?,
            "payloadBase64",
            MAX_TRANSACTION_FRAME_BYTES,
        )?;
        if sha256_hex(&payload) != string(object, "payloadSha256")?
            || head_digest(expected_journal, sequence, &previous, &payload)?
                != string(object, "headDigest")?
        {
            return Err(error("native frame payload/head digest drift"));
        }
        assert_canonical_payload(&payload, payload_limit_from_bytes(&payload)?)?;
        let start_u64 = u64::try_from(start).map_err(|_| error("offset exceeds u64"))?;
        let end_u64 = u64::try_from(end).map_err(|_| error("offset exceeds u64"))?;
        let receipt = StoreAppendReceipt {
            journal_id: expected_journal.to_owned(),
            file_identity: identity.clone(),
            sequence: sequence.to_string(),
            start_offset: start_u64.to_string(),
            end_offset: end_u64.to_string(),
            framed_length: (end_u64 - start_u64).to_string(),
            previous_head_digest: previous.clone(),
            payload_sha256: sha256_hex(&payload),
            frame_digest: sha256_hex(frame_bytes),
            head_digest: string(object, "headDigest")?.to_owned(),
        };
        previous = receipt.head_digest.clone();
        receipts.push(receipt);
        start = end;
    }
    Ok(receipts)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum V3Schema {
    ActionIdentity,
    SignedControlEnvelope,
    Witness,
    FreshnessLease,
    ControlRequest,
    CommandBundle,
    CommandRecord,
    ReceiverAttestation,
    CommandApplied,
    CommandPrepared,
    CommandPreparationAbandoned,
    CommandCommitted,
    AttestationStored,
    CommandRejected,
    ClientDeathAttested,
    AimockDeathProof,
    ClientReplacementEligibility,
    Aborted,
    Abandoned,
}

impl V3Schema {
    pub fn version(self) -> &'static str {
        match self {
            Self::ActionIdentity => "chaos.action-identity/v3",
            Self::SignedControlEnvelope => "chaos.signed-control-envelope/v3",
            Self::Witness => "chaos.aimock-witness/v3",
            Self::FreshnessLease => "chaos.aimock-freshness-lease/v3",
            Self::ControlRequest => "chaos.aimock-control-request/v3",
            Self::CommandBundle => "chaos.aimock-command-bundle/v3",
            Self::CommandRecord => "chaos.aimock-command-record/v3",
            Self::ReceiverAttestation => "chaos.aimock-receiver-attestation/v3",
            Self::CommandApplied => "chaos.aimock-command-applied/v3",
            Self::CommandPrepared => "chaos.aimock-command-prepared/v1",
            Self::CommandPreparationAbandoned => "chaos.aimock-command-preparation-abandoned/v1",
            Self::CommandCommitted => "chaos.aimock-command-committed/v3",
            Self::AttestationStored => "chaos.aimock-attestation-stored/v3",
            Self::CommandRejected => "chaos.aimock-command-rejected/v3",
            Self::ClientDeathAttested => "chaos.aimock-client-death-attested/v1",
            Self::AimockDeathProof => "chaos.aimock-death-proof/v1",
            Self::ClientReplacementEligibility => "chaos.aimock-client-replacement-eligibility/v1",
            Self::Aborted => "chaos.aimock-aborted/v3",
            Self::Abandoned => "chaos.aimock-abandoned/v3",
        }
    }
    pub fn limit(self) -> usize {
        match self {
            Self::ActionIdentity
            | Self::SignedControlEnvelope
            | Self::Witness
            | Self::FreshnessLease
            | Self::ReceiverAttestation
            | Self::AimockDeathProof => MAX_SIGNED_ARTIFACT_BYTES,
            Self::ControlRequest => MAX_CONTROL_REQUEST_BYTES,
            Self::CommandBundle => MAX_COMMAND_BUNDLE_BYTES,
            Self::CommandRecord
            | Self::CommandApplied
            | Self::CommandPrepared
            | Self::CommandPreparationAbandoned
            | Self::CommandCommitted
            | Self::AttestationStored
            | Self::CommandRejected
            | Self::Aborted
            | Self::Abandoned => MAX_TRANSACTION_FRAME_BYTES,
            Self::ClientDeathAttested | Self::ClientReplacementEligibility => {
                MAX_LIFECYCLE_RECOVERY_FRAME_BYTES
            }
        }
    }
}

fn schema_source(schema: V3Schema) -> &'static str {
    match schema {
        V3Schema::ActionIdentity => {
            include_str!("../../../src/chaos/schema/action-identity.v3.schema.json")
        }
        V3Schema::SignedControlEnvelope => {
            include_str!("../../../src/chaos/schema/signed-control-envelope.v3.schema.json")
        }
        V3Schema::Witness => {
            include_str!("../../../src/chaos/schema/aimock-witness.v3.schema.json")
        }
        V3Schema::FreshnessLease => {
            include_str!("../../../src/chaos/schema/aimock-freshness-lease.v3.schema.json")
        }
        V3Schema::ControlRequest => {
            include_str!("../../../src/chaos/schema/aimock-control-request.v3.schema.json")
        }
        V3Schema::CommandBundle => {
            include_str!("../../../src/chaos/schema/aimock-command-bundle.v3.schema.json")
        }
        V3Schema::CommandRecord => {
            include_str!("../../../src/chaos/schema/aimock-command-record.v3.schema.json")
        }
        V3Schema::ReceiverAttestation => {
            include_str!("../../../src/chaos/schema/aimock-receiver-attestation.v3.schema.json")
        }
        V3Schema::CommandApplied => {
            include_str!("../../../src/chaos/schema/aimock-command-applied.v3.schema.json")
        }
        V3Schema::CommandPrepared => {
            include_str!("../../../src/chaos/schema/aimock-command-prepared.v1.schema.json")
        }
        V3Schema::CommandPreparationAbandoned => include_str!(
            "../../../src/chaos/schema/aimock-command-preparation-abandoned.v1.schema.json"
        ),
        V3Schema::CommandCommitted => {
            include_str!("../../../src/chaos/schema/aimock-command-committed.v3.schema.json")
        }
        V3Schema::AttestationStored => {
            include_str!("../../../src/chaos/schema/aimock-attestation-stored.v3.schema.json")
        }
        V3Schema::CommandRejected => {
            include_str!("../../../src/chaos/schema/aimock-command-rejected.v3.schema.json")
        }
        V3Schema::ClientDeathAttested => {
            include_str!("../../../src/chaos/schema/aimock-client-death-attested.v1.schema.json")
        }
        V3Schema::AimockDeathProof => {
            include_str!("../../../src/chaos/schema/aimock-death-proof.v1.schema.json")
        }
        V3Schema::ClientReplacementEligibility => include_str!(
            "../../../src/chaos/schema/aimock-client-replacement-eligibility.v1.schema.json"
        ),
        V3Schema::Aborted => {
            include_str!("../../../src/chaos/schema/aimock-aborted.v3.schema.json")
        }
        V3Schema::Abandoned => {
            include_str!("../../../src/chaos/schema/aimock-abandoned.v3.schema.json")
        }
    }
}

pub fn parse_v3_artifact_for_parity(bytes: &[u8], schema: V3Schema) -> Result<Value, WireError> {
    if bytes.is_empty() || bytes.len() > schema.limit() {
        return Err(error(format!("{} exceeds its exact cap", schema.version())));
    }
    assert_authority_raw_json_lexemes(bytes)?;
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|source| error(format!("{} JSON failed: {source}", schema.version())))?;
    if canonical_value(&value).as_bytes() != bytes {
        return Err(error(format!("{} is not canonical JSON", schema.version())));
    }
    validate_schema(schema_source(schema), &value, schema.version())?;
    assert_v3_semantics(&value, schema)?;
    Ok(value)
}

fn payload_limit_from_bytes(payload: &[u8]) -> Result<usize, WireError> {
    let value: Value = serde_json::from_slice(payload)
        .map_err(|source| error(format!("payload JSON failed: {source}")))?;
    let schema = value
        .get("schemaVersion")
        .and_then(Value::as_str)
        .ok_or_else(|| error("payload has no schemaVersion"))?;
    schema_from_version(schema)
        .map(V3Schema::limit)
        .ok_or_else(|| error("payload schema is absent from the closed v3 roster"))
}

fn schema_from_version(version: &str) -> Option<V3Schema> {
    [
        V3Schema::ActionIdentity,
        V3Schema::SignedControlEnvelope,
        V3Schema::Witness,
        V3Schema::FreshnessLease,
        V3Schema::ControlRequest,
        V3Schema::CommandBundle,
        V3Schema::CommandRecord,
        V3Schema::ReceiverAttestation,
        V3Schema::CommandApplied,
        V3Schema::CommandPrepared,
        V3Schema::CommandPreparationAbandoned,
        V3Schema::CommandCommitted,
        V3Schema::AttestationStored,
        V3Schema::CommandRejected,
        V3Schema::ClientDeathAttested,
        V3Schema::AimockDeathProof,
        V3Schema::ClientReplacementEligibility,
        V3Schema::Aborted,
        V3Schema::Abandoned,
    ]
    .into_iter()
    .find(|schema| schema.version() == version)
}

fn assert_receipt(value: &Value, label: &str) -> Result<(), WireError> {
    let object = exact_fields(
        value,
        &[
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
        ],
        label,
    )?;
    exact_fields(
        object
            .get("fileIdentity")
            .ok_or_else(|| error(format!("{label} missing fileIdentity")))?,
        &["device", "inode"],
        &format!("{label}.fileIdentity"),
    )?;
    let start = canonical_u64(string(object, "startOffset")?, "startOffset", false)?;
    let end = canonical_u64(string(object, "endOffset")?, "endOffset", false)?;
    let length = canonical_u64(string(object, "framedLength")?, "framedLength", true)?;
    canonical_u64(string(object, "sequence")?, "sequence", true)?;
    if end.checked_sub(start) != Some(length) {
        return Err(error(format!("{label} offset/length drift")));
    }
    for field in [
        "previousHeadDigest",
        "payloadSha256",
        "frameDigest",
        "headDigest",
    ] {
        decode_sha256(string(object, field)?, field)?;
    }
    Ok(())
}

fn assert_v3_semantics(value: &Value, schema: V3Schema) -> Result<(), WireError> {
    let object = require_object(value, schema.version())?;
    for field in [
        "episode",
        "prospectiveAcceptedOrdinal",
        "acceptedOrdinal",
        "executorTerm",
        "witnessValidityEpoch",
        "rootGeneration",
        "clientHostPid",
        "newClientHostPid",
    ] {
        if object.contains_key(field) {
            positive_integer(object, field)?;
        }
    }
    for field in [
        "priorJournal",
        "expectedPriorJournal",
        "prospectiveCommittedT1",
        "preparationReceipt",
        "committedT1Receipt",
        "commandCommittedT2Receipt",
        "expectedPriorStoreReceipt",
        "oldDeathFrameReceipt",
        "priorStoreReceipt",
    ] {
        if let Some(receipt) = object.get(field) {
            if field.ends_with("Journal") {
                assert_episode_cut(receipt, field)?;
            } else {
                assert_receipt(receipt, field)?;
            }
        }
    }
    match schema {
        V3Schema::FreshnessLease => {
            let start = canonical_u64(string(object, "notBefore")?, "notBefore", false)?;
            let end = canonical_u64(string(object, "expiresAt")?, "expiresAt", false)?;
            if start >= end {
                return Err(error("freshness requires notBefore < expiresAt"));
            }
        }
        V3Schema::CommandBundle => {
            for (base64_field, digest_field, cap) in [
                (
                    "actionIdentityBase64",
                    "actionIdentitySha256",
                    MAX_SIGNED_ARTIFACT_BYTES,
                ),
                (
                    "actionEnvelopeBase64",
                    "actionEnvelopeSha256",
                    MAX_SIGNED_ARTIFACT_BYTES,
                ),
                (
                    "controlRequestBase64",
                    "controlRequestSha256",
                    MAX_CONTROL_REQUEST_BYTES,
                ),
                (
                    "witnessEnvelopeBase64",
                    "witnessEnvelopeSha256",
                    MAX_SIGNED_ARTIFACT_BYTES,
                ),
                (
                    "freshnessLeaseEnvelopeBase64",
                    "freshnessLeaseEnvelopeSha256",
                    MAX_SIGNED_ARTIFACT_BYTES,
                ),
                (
                    "responseScriptBytesBase64",
                    "responseScriptSha256",
                    MAX_RESPONSE_SCRIPT_BYTES,
                ),
            ] {
                let bytes = decode_base64(
                    object
                        .get(base64_field)
                        .ok_or_else(|| error(format!("missing {base64_field}")))?,
                    base64_field,
                    cap,
                )?;
                if sha256_hex(&bytes) != string(object, digest_field)? {
                    return Err(error(format!("{digest_field} drift")));
                }
            }
        }
        V3Schema::CommandApplied => {
            if string(object, "kind")? != "CommandApplied" {
                return Err(error("T1 kind drift"));
            }
            for forbidden in [
                "commandRecordBase64",
                "commandRecordSha256",
                "receiverAttestationBase64",
                "receiverAttestationSha256",
                "preparationReceipt",
                "prospectiveCommittedT1",
                "committedT1Receipt",
                "sequence",
                "startOffset",
                "endOffset",
                "framedLength",
                "payloadSha256",
                "frameDigest",
                "headDigest",
                "resultBytesBase64",
            ] {
                if object.contains_key(forbidden) {
                    return Err(error(format!("T1 contains cyclic field {forbidden}")));
                }
            }
        }
        V3Schema::CommandPrepared | V3Schema::CommandCommitted | V3Schema::AttestationStored => {
            let bytes = decode_base64(
                object
                    .get("resultBytesBase64")
                    .ok_or_else(|| error("missing result bytes"))?,
                "resultBytesBase64",
                MAX_RESULT_BYTES,
            )?;
            if sha256_hex(&bytes) != string(object, "resultSha256")? {
                return Err(error("result bytes digest drift"));
            }
        }
        V3Schema::CommandPreparationAbandoned => {
            let request = decode_base64(
                object
                    .get("acceptControlCommandRequestBytesBase64")
                    .ok_or_else(|| error("missing request bytes"))?,
                "request bytes",
                MAX_TRANSACTION_FRAME_BYTES,
            )?;
            let result = decode_base64(
                object
                    .get("abandonmentResultBytesBase64")
                    .ok_or_else(|| error("missing abandonment bytes"))?,
                "abandonment bytes",
                MAX_RESULT_BYTES,
            )?;
            if sha256_hex(&request) != string(object, "acceptControlCommandRequestSha256")?
                || sha256_hex(&result) != string(object, "abandonmentResultSha256")?
            {
                return Err(error("abandonment exact bytes drift"));
            }
        }
        V3Schema::CommandRejected => {
            let request = decode_base64(
                object
                    .get("acceptControlCommandRequestBytesBase64")
                    .ok_or_else(|| error("missing request bytes"))?,
                "request bytes",
                MAX_TRANSACTION_FRAME_BYTES,
            )?;
            let result = decode_base64(
                object
                    .get("rejectionResultBytesBase64")
                    .ok_or_else(|| error("missing rejection bytes"))?,
                "rejection bytes",
                MAX_RESULT_BYTES,
            )?;
            if sha256_hex(&request) != string(object, "acceptControlCommandRequestSha256")?
                || sha256_hex(&result) != string(object, "rejectionResultSha256")?
            {
                return Err(error("rejection exact bytes drift"));
            }
        }
        V3Schema::ClientDeathAttested => assert_client_death(value)?,
        V3Schema::AimockDeathProof => assert_death_proof(value)?,
        V3Schema::ClientReplacementEligibility => {
            if object.get("attempt") != Some(&Value::from(2))
                || !matches!(string(object, "priorState")?, "Held" | "ReleaseAuthorized")
            {
                return Err(error("replacement attempt/prior state drift"));
            }
            for forbidden in ["nonce", "acceptedOrdinal", "prospectiveAcceptedOrdinal"] {
                if object.contains_key(forbidden) {
                    return Err(error("replacement reserves command authority"));
                }
            }
        }
        V3Schema::Aborted => {
            if string(object, "cause")? != "SignedAbortBeforeDelivery" {
                return Err(error("Aborted cause drift"));
            }
            let proof = exact_fields(
                object
                    .get("completeAuthorizedAbortProof")
                    .ok_or_else(|| error("missing abort proof"))?,
                &[
                    "abortAuthorizedPriorReceipt",
                    "actionIdentitySha256",
                    "actionEnvelopeSha256",
                    "controlRequestSha256",
                    "witnessEnvelopeSha256",
                    "freshnessLeaseEnvelopeSha256",
                    "receiverEnrollmentDigest",
                    "processActivationDigest",
                    "signingFreshnessLeaseDigest",
                    "signingAdmissionHeadDigest",
                    "handlerIdentity",
                    "completionCause",
                ],
                "completeAuthorizedAbortProof",
            )?;
            assert_receipt(
                proof
                    .get("abortAuthorizedPriorReceipt")
                    .ok_or_else(|| error("missing abort receipt"))?,
                "abort receipt",
            )?;
        }
        _ => {}
    }
    Ok(())
}

fn assert_episode_cut(value: &Value, label: &str) -> Result<(), WireError> {
    let object = exact_fields(value, &["episodeState", "storeAppendReceipt"], label)?;
    let state = string(object, "episodeState")?;
    let receipt = object
        .get("storeAppendReceipt")
        .ok_or_else(|| error(format!("{label} missing receipt")))?;
    if state == "NoEpisode" {
        if !receipt.is_null() {
            return Err(error("NoEpisode genesis receipt must be null"));
        }
    } else {
        assert_receipt(receipt, &format!("{label}.storeAppendReceipt"))?;
    }
    Ok(())
}

fn assert_client_death(value: &Value) -> Result<(), WireError> {
    let object = require_object(value, "ClientDeathAttested")?;
    let attempt = object
        .get("attempt")
        .and_then(Value::as_u64)
        .ok_or_else(|| error("attempt invalid"))?;
    if attempt > 2 {
        return Err(error("attempt invalid"));
    }
    canonical_u64(string(object, "clientHostStart")?, "clientHostStart", true)?;
    for (bytes_field, digest_field) in [
        ("deathEnvelopeBytesBase64", "deathEnvelopeSha256"),
        ("aimockDeathProofBytesBase64", "aimockDeathProofSha256"),
        (
            "freshnessLeaseEnvelopeBytesBase64",
            "freshnessLeaseEnvelopeSha256",
        ),
    ] {
        let bytes = decode_base64(
            object
                .get(bytes_field)
                .ok_or_else(|| error(format!("missing {bytes_field}")))?,
            bytes_field,
            MAX_SIGNED_ARTIFACT_BYTES,
        )?;
        if sha256_hex(&bytes) != string(object, digest_field)? {
            return Err(error(format!("{digest_field} drift")));
        }
    }
    let proof_bytes = decode_base64(
        object
            .get("aimockDeathProofBytesBase64")
            .ok_or_else(|| error("missing proof"))?,
        "proof",
        MAX_SIGNED_ARTIFACT_BYTES,
    )?;
    let proof = parse_v3_artifact_for_parity(&proof_bytes, V3Schema::AimockDeathProof)?;
    let payload = require_object(
        proof
            .get("proofPayload")
            .ok_or_else(|| error("missing proof payload"))?,
        "proof payload",
    )?;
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
        if object.get(field) != payload.get(field) {
            return Err(error(format!("death repeated field {field} drift")));
        }
    }
    Ok(())
}

fn assert_death_proof(value: &Value) -> Result<(), WireError> {
    let object = require_object(value, "AimockDeathProof")?;
    let payload = exact_fields(
        object
            .get("proofPayload")
            .ok_or_else(|| error("missing proofPayload"))?,
        &[
            "actionId",
            "episode",
            "expectedPriorStoreReceipt",
            "expectedPriorState",
            "proofId",
            "enrollmentId",
            "witnessRef",
            "outcome",
            "boundClientRef",
            "clientBindingId",
            "handlerRef",
            "clientRef",
            "processRef",
            "clientIncarnationRef",
            "handlerIncarnationRef",
            "lockedProviderIdentityDigest",
            "attempt",
            "handlerEnteredReceipt",
            "currentAttemptReceipt",
            "clientHostPid",
            "clientHostStart",
            "receiverEnrollmentDigest",
            "processActivationDigest",
            "admissionHeadDigest",
            "deathEnvelopeSha256",
            "freshnessLeaseEnvelopeSha256",
        ],
        "proofPayload",
    )?;
    assert_receipt(
        payload
            .get("expectedPriorStoreReceipt")
            .ok_or_else(|| error("missing prior receipt"))?,
        "proof prior receipt",
    )?;
    positive_integer(payload, "episode")?;
    positive_integer(payload, "clientHostPid")?;
    canonical_u64(string(payload, "clientHostStart")?, "clientHostStart", true)?;
    let attempt = payload
        .get("attempt")
        .and_then(Value::as_u64)
        .ok_or_else(|| error("attempt invalid"))?;
    if attempt == 0 {
        for field in [
            "handlerRef",
            "processRef",
            "handlerIncarnationRef",
            "lockedProviderIdentityDigest",
            "handlerEnteredReceipt",
            "currentAttemptReceipt",
        ] {
            if !payload.get(field).is_some_and(Value::is_null) {
                return Err(error(format!("attempt 0 requires {field} null")));
            }
        }
        if payload.get("clientRef") != payload.get("boundClientRef") {
            return Err(error("attempt 0 clientRef drift"));
        }
    } else if attempt <= 2 {
        for field in [
            "handlerRef",
            "clientRef",
            "processRef",
            "clientIncarnationRef",
            "handlerIncarnationRef",
            "lockedProviderIdentityDigest",
        ] {
            string(payload, field)?;
        }
        assert_receipt(
            payload
                .get("handlerEnteredReceipt")
                .ok_or_else(|| error("missing handler receipt"))?,
            "handler receipt",
        )?;
        assert_receipt(
            payload
                .get("currentAttemptReceipt")
                .ok_or_else(|| error("missing current receipt"))?,
            "current attempt receipt",
        )?;
    } else {
        return Err(error("attempt invalid"));
    }
    let payload_bytes = canonical_value(&Value::Object(payload.clone())).into_bytes();
    if domain_payload_digest_for_parity(DEATH_PROOF_DOMAIN, &payload_bytes)?
        != string(object, "proofDigest")?
    {
        return Err(error("death proof domain digest drift"));
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SuppliedPublicKey {
    pub role: String,
    pub public_key_base64: String,
    pub spki_sha256: String,
}
pub type SuppliedPublicKeyring = BTreeMap<String, SuppliedPublicKey>;

pub struct CryptographicallyVerifiedAgainstSuppliedKeys {
    bytes: Vec<u8>,
    schema: V3Schema,
}
impl CryptographicallyVerifiedAgainstSuppliedKeys {
    pub fn bytes_for_offline_inspection(&self) -> &[u8] {
        &self.bytes
    }
    pub fn schema_for_offline_inspection(&self) -> V3Schema {
        self.schema
    }
}

fn supplied_key(key: &SuppliedPublicKey) -> Result<VerifyingKey, WireError> {
    let raw = BASE64
        .decode(&key.public_key_base64)
        .map_err(|_| error("supplied key is not base64"))?;
    let raw: [u8; 32] = raw
        .try_into()
        .map_err(|_| error("supplied Ed25519 key is not 32 bytes"))?;
    let mut spki = ED25519_SPKI_PREFIX.to_vec();
    spki.extend_from_slice(&raw);
    if sha256_hex(&spki) != key.spki_sha256 {
        return Err(error("supplied key SPKI drift"));
    }
    VerifyingKey::from_bytes(&raw)
        .map_err(|source| error(format!("supplied Ed25519 key invalid: {source}")))
}

fn verify_supplied_signature(
    key: &SuppliedPublicKey,
    preimage: &[u8],
    encoded: &str,
) -> Result<(), WireError> {
    let bytes = BASE64
        .decode(encoded)
        .map_err(|_| error("signature is not base64"))?;
    let signature = Signature::from_slice(&bytes)
        .map_err(|source| error(format!("signature invalid: {source}")))?;
    supplied_key(key)?
        .verify_strict(preimage, &signature)
        .map_err(|_| error("supplied-key signature verification failed"))
}

fn signed_control_preimage(
    object: &Map<String, Value>,
    payload: &[u8],
) -> Result<Vec<u8>, WireError> {
    let mut bytes = SIGNED_CONTROL_DOMAIN.to_vec();
    for field in [
        "schemaVersion",
        "protocolVersion",
        "payloadType",
        "signerRole",
        "signerKeyId",
        "signerSpkiSha256",
    ] {
        let value = object
            .get(field)
            .ok_or_else(|| error(format!("missing {field}")))?;
        let encoded = if field == "protocolVersion" {
            value
                .as_u64()
                .ok_or_else(|| error("protocolVersion invalid"))?
                .to_string()
        } else {
            value
                .as_str()
                .ok_or_else(|| error(format!("{field} invalid")))?
                .to_owned()
        };
        append_u32(&mut bytes, encoded.as_bytes())?;
    }
    append_u32(&mut bytes, payload)?;
    Ok(bytes)
}

pub fn verify_signed_control_envelope_v3_against_supplied_keys(
    bytes: &[u8],
    expected_payload_schema: V3Schema,
    keys: &SuppliedPublicKeyring,
) -> Result<CryptographicallyVerifiedAgainstSuppliedKeys, WireError> {
    if !matches!(
        expected_payload_schema,
        V3Schema::ActionIdentity | V3Schema::Witness | V3Schema::FreshnessLease
    ) {
        return Err(error("signed control payload schema is not allowed"));
    }
    let envelope = parse_v3_artifact_for_parity(bytes, V3Schema::SignedControlEnvelope)?;
    let object = require_object(&envelope, "signed envelope")?;
    let payload = decode_base64(
        object
            .get("payloadBase64")
            .ok_or_else(|| error("missing payload"))?,
        "payloadBase64",
        MAX_SIGNED_ARTIFACT_BYTES,
    )?;
    if sha256_hex(&payload) != string(object, "payloadSha256")? {
        return Err(error("signed payload digest drift"));
    }
    parse_v3_artifact_for_parity(&payload, expected_payload_schema)?;
    let key = keys
        .get(string(object, "signerKeyId")?)
        .ok_or_else(|| error("unknown supplied key"))?;
    if key.role != string(object, "signerRole")?
        || key.spki_sha256 != string(object, "signerSpkiSha256")?
    {
        return Err(error("supplied signer role/SPKI drift"));
    }
    verify_supplied_signature(
        key,
        &signed_control_preimage(object, &payload)?,
        string(object, "signatureBase64")?,
    )?;
    Ok(CryptographicallyVerifiedAgainstSuppliedKeys {
        bytes: bytes.to_vec(),
        schema: expected_payload_schema,
    })
}

pub fn verify_receiver_attestation_v3_against_supplied_keys(
    bytes: &[u8],
    command_record_bytes: &[u8],
    keys: &SuppliedPublicKeyring,
) -> Result<CryptographicallyVerifiedAgainstSuppliedKeys, WireError> {
    let attestation = parse_v3_artifact_for_parity(bytes, V3Schema::ReceiverAttestation)?;
    let record = parse_v3_artifact_for_parity(command_record_bytes, V3Schema::CommandRecord)?;
    let object = require_object(&attestation, "attestation")?;
    if sha256_hex(command_record_bytes) != string(object, "commandRecordSha256")? {
        return Err(error("command record digest drift"));
    }
    let record_object = require_object(&record, "command record")?;
    for (field, value) in record_object {
        if field != "schemaVersion" && object.get(field) != Some(value) {
            return Err(error(format!("attestation copied field {field} drift")));
        }
    }
    let mut payload = object.clone();
    payload.remove("signingKeyId");
    payload.remove("signatureBase64");
    let payload_bytes = canonical_value(&Value::Object(payload)).into_bytes();
    let key = keys
        .get(string(object, "signingKeyId")?)
        .ok_or_else(|| error("unknown attestation supplied key"))?;
    if key.role != "authority-sidecar" || key.spki_sha256 != string(object, "receiverSpkiSha256")? {
        return Err(error("attestation supplied key role/SPKI drift"));
    }
    let mut preimage = RECEIVER_ATTESTATION_DOMAIN.to_vec();
    append_u32(&mut preimage, string(object, "signingKeyId")?.as_bytes())?;
    append_u32(
        &mut preimage,
        string(object, "commandRecordSha256")?.as_bytes(),
    )?;
    append_u32(&mut preimage, &payload_bytes)?;
    verify_supplied_signature(key, &preimage, string(object, "signatureBase64")?)?;
    Ok(CryptographicallyVerifiedAgainstSuppliedKeys {
        bytes: bytes.to_vec(),
        schema: V3Schema::ReceiverAttestation,
    })
}

pub fn verify_client_replacement_eligibility_against_supplied_keys(
    bytes: &[u8],
    keys: &SuppliedPublicKeyring,
) -> Result<CryptographicallyVerifiedAgainstSuppliedKeys, WireError> {
    assert_authority_raw_json_lexemes(bytes)?;
    let envelope: Value = serde_json::from_slice(bytes)
        .map_err(|source| error(format!("replacement envelope JSON failed: {source}")))?;
    if canonical_value(&envelope).as_bytes() != bytes {
        return Err(error("replacement envelope is not canonical"));
    }
    let object = exact_fields(
        &envelope,
        &[
            "schemaVersion",
            "signerRole",
            "signerKeyId",
            "signerSpkiSha256",
            "payloadBase64",
            "payloadSha256",
            "signatureBase64",
        ],
        "replacement envelope",
    )?;
    if string(object, "schemaVersion")? != "chaos.aimock-client-replacement-eligibility-envelope/v1"
        || string(object, "signerRole")? != "host-witness"
    {
        return Err(error("replacement envelope identity drift"));
    }
    let payload = decode_base64(
        object
            .get("payloadBase64")
            .ok_or_else(|| error("missing payload"))?,
        "payloadBase64",
        MAX_LIFECYCLE_RECOVERY_FRAME_BYTES,
    )?;
    if sha256_hex(&payload) != string(object, "payloadSha256")? {
        return Err(error("replacement payload digest drift"));
    }
    parse_v3_artifact_for_parity(&payload, V3Schema::ClientReplacementEligibility)?;
    let key = keys
        .get(string(object, "signerKeyId")?)
        .ok_or_else(|| error("unknown replacement key"))?;
    if key.role != "host-witness" || key.spki_sha256 != string(object, "signerSpkiSha256")? {
        return Err(error("replacement supplied signer drift"));
    }
    verify_supplied_signature(
        key,
        &domain_payload_preimage(REPLACEMENT_DOMAIN, &payload)?,
        string(object, "signatureBase64")?,
    )?;
    Ok(CryptographicallyVerifiedAgainstSuppliedKeys {
        bytes: bytes.to_vec(),
        schema: V3Schema::ClientReplacementEligibility,
    })
}

pub fn future_v3_dispatch_accepts_for_testing(frame_type: &str, schema_version: &str) -> bool {
    matches!(
        (frame_type, schema_version),
        (
            "AcceptControlCommand",
            "chaos.aimock-accept-control-command/v1"
        ) | (
            "ClientDeathAttested",
            "chaos.aimock-client-death-attested/v1"
        ) | (
            "ClientReplacementEligibility",
            "chaos.aimock-client-replacement-eligibility/v1"
        )
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_file(name: &str) -> (std::path::PathBuf, File) {
        let root = std::env::temp_dir().join(format!(
            "chaos-wire-v3-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).expect("temp root");
        let path = root.join(name);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("temp file");
        (path, file)
    }

    #[test]
    fn deterministic_encoder_and_real_append_replay_receipt() {
        let payload = canonical_value(&json!({"schemaVersion":"chaos.aimock-abandoned/v3","kind":"Abandoned","campaignId":"c","scenarioId":"C03","universe":0,"episode":1,"actionId":"a","priorJournal":{"episodeState":"NoEpisode","storeAppendReceipt":null},"terminalState":"Abandoned","cause":"CrashRecoveredBeforeDelivery","diagnosticDetail":null,"proofRef":"p"})).into_bytes();
        let first = encode_native_store_frame_v3(&payload, EPISODE_JOURNAL_ID, 1, ZERO_SHA256)
            .expect("encode");
        let second = encode_native_store_frame_v3(&payload, EPISODE_JOURNAL_ID, 1, ZERO_SHA256)
            .expect("encode");
        assert_eq!(first, second);
        let (path, file) = temp_file("episodes.jsonl");
        let (mut journal, replayed) =
            NativeStoreJournal::open_and_replay(file, EPISODE_JOURNAL_ID).expect("open");
        assert!(replayed.is_empty());
        let preview = journal.preview(&payload).expect("preview");
        let receipt = journal.append_and_sync(&payload).expect("append");
        assert_eq!(preview.predicted.frame_digest, receipt.frame_digest);
        assert_eq!(preview.predicted.head_digest, receipt.head_digest);
        assert_eq!(preview.predicted.end_offset, receipt.end_offset);
        drop(journal);
        let reopened = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("reopen");
        let (_, receipts) =
            NativeStoreJournal::open_and_replay(reopened, EPISODE_JOURNAL_ID).expect("replay");
        assert_eq!(receipts, vec![receipt]);
        std::fs::remove_dir_all(path.parent().expect("parent")).expect("cleanup");
    }
}
