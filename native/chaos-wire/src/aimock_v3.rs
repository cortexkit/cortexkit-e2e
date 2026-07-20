use std::collections::BTreeSet;
use std::fs::{File, Metadata};
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::sync::OnceLock;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use curve25519_dalek::{edwards::CompressedEdwardsY, scalar::Scalar};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{WireError, assert_authority_raw_json_lexemes, canonical_value};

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
    Operation64,
    Operation128,
    Operation256,
    Result,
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
            Self::Operation64 => 64 * 1024,
            Self::Operation128 => 128 * 1024,
            Self::Operation256 => 256 * 1024,
            Self::Result => MAX_RESULT_BYTES,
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
pub fn canonicalize_v3_value_for_testing(value: &Value) -> Vec<u8> {
    canonical_value(value).into_bytes()
}
pub fn canonicalize_v3_bytes_for_testing(bytes: &[u8]) -> Result<Vec<u8>, WireError> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|source| error(format!("invalid JSON: {source}")))?;
    Ok(canonical_value(&value).into_bytes())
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
    poisoned: bool,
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
                poisoned: false,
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
        if self.poisoned {
            return Err(error("journal writer is poisoned"));
        }
        let preview = self.preview(payload)?;
        let result = (|| -> Result<StoreAppendReceipt, WireError> {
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
            let frame: Value = serde_json::from_slice(&reread[..reread.len() - 1])
                .map_err(|source| error(format!("actual frame parse failed: {source}")))?;
            let object = require_object(&frame, "actual frame")?;
            let actual = StoreAppendReceipt {
                journal_id: string(object, "journalId")?.to_owned(),
                file_identity: self.identity.clone(),
                sequence: string(object, "sequence")?.to_owned(),
                start_offset: self.end_offset.to_string(),
                end_offset: after_reread.length.to_string(),
                framed_length: reread.len().to_string(),
                previous_head_digest: string(object, "previousHeadDigest")?.to_owned(),
                payload_sha256: string(object, "payloadSha256")?.to_owned(),
                frame_digest: sha256_hex(&reread),
                head_digest: string(object, "headDigest")?.to_owned(),
            };
            let predicted = StoreAppendReceipt {
                journal_id: preview.predicted.journal_id.clone(),
                file_identity: preview.predicted.file_identity.clone(),
                sequence: preview.predicted.sequence.clone(),
                start_offset: preview.predicted.start_offset.clone(),
                end_offset: preview.predicted.end_offset.clone(),
                framed_length: preview.predicted.framed_length.clone(),
                previous_head_digest: preview.predicted.previous_head_digest.clone(),
                payload_sha256: preview.predicted.payload_sha256.clone(),
                frame_digest: preview.predicted.frame_digest.clone(),
                head_digest: preview.predicted.head_digest.clone(),
            };
            if actual != predicted {
                return Err(error("all-ten-field preview/actual receipt mismatch"));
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
            Ok(actual)
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    pub fn descriptor_identity(&self) -> (&str, &str) {
        (&self.identity.device, &self.identity.inode)
    }
}
fn assert_receipt(value: &Value, label: &str) -> Result<(), WireError> {
    let object = require_object(value, label)?;
    exact_fields(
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
    if !allowed_journal(string(object, "journalId")?) {
        return Err(error("receipt journal ID is invalid"));
    }
    canonical_u64(string(object, "sequence")?, "sequence", true)?;
    let start = canonical_u64(string(object, "startOffset")?, "startOffset", false)?;
    let end = canonical_u64(string(object, "endOffset")?, "endOffset", false)?;
    let length = canonical_u64(string(object, "framedLength")?, "framedLength", false)?;
    if end.checked_sub(start) != Some(length) {
        return Err(error("receipt offsets do not match framed length"));
    }
    for field in [
        "previousHeadDigest",
        "payloadSha256",
        "frameDigest",
        "headDigest",
    ] {
        decode_sha256(string(object, field)?, field)?;
    }
    let identity = require_object(&object["fileIdentity"], "fileIdentity")?;
    exact_fields(
        &object["fileIdentity"],
        &["device", "inode"],
        "fileIdentity",
    )?;
    canonical_u64(string(identity, "device")?, "device", false)?;
    canonical_u64(string(identity, "inode")?, "inode", false)?;
    Ok(())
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

macro_rules! v3_schemas {
    ($( $variant:ident => $value:literal ),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum V3Schema { $( $variant ),+ }
        impl V3Schema { pub const ALL:&'static [Self]=&[$(Self::$variant),+]; pub const fn version(self)->&'static str { match self { $( Self::$variant => $value ),+ } } pub fn from_version(value:&str)->Option<Self>{Self::ALL.iter().copied().find(|schema|schema.version()==value)} }
    };
}
v3_schemas! {
    NativeStoreFrame=>"chaos.native-store-frame/v3", ActionIdentity=>"chaos.action-identity/v3", SignedControlEnvelope=>"chaos.signed-control-envelope/v3", AimockWitness=>"chaos.aimock-witness/v3", AimockFreshnessLease=>"chaos.aimock-freshness-lease/v3", ControlRequest=>"chaos.aimock-control-request/v3", CommandBundle=>"chaos.aimock-command-bundle/v3", ReceiptFreeCommandResult=>"chaos.aimock-receipt-free-command-result/v1", CommandRecord=>"chaos.aimock-command-record/v3", ReceiverAttestation=>"chaos.aimock-receiver-attestation/v3", CommandApplied=>"chaos.aimock-command-applied/v3", CommandPrepared=>"chaos.aimock-command-prepared/v1", CommandPreparationAbandoned=>"chaos.aimock-command-preparation-abandoned/v1", CommandCommitted=>"chaos.aimock-command-committed/v3", AttestationStored=>"chaos.aimock-attestation-stored/v3", CommandRejected=>"chaos.aimock-command-rejected/v3",
    SingleSignerEnvelope=>"chaos.aimock-single-signer-envelope/v1", DualSignerEnvelope=>"chaos.aimock-dual-signer-envelope/v1", AuthorityBootstrap=>"chaos.aimock-authority-bootstrap/v1", PreLockSessionHello=>"chaos.aimock-pre-lock-session-hello/v1", PublicAuthorityInputs=>"chaos.aimock-public-authority-inputs/v1", ReceiverEnrollment=>"chaos.aimock-receiver-enrollment/v1", ProcessActivation=>"chaos.aimock-process-activation/v1", FreshnessHead=>"chaos.aimock-freshness-head/v1", VolumeEnrollmentHead=>"chaos.aimock-volume-enrollment-head/v1", StoreReplayHeadReceipt=>"chaos.aimock-store-replay-head-receipt/v1", StoreReplayHeadAttestation=>"chaos.aimock-store-replay-head-attestation/v1", ReceiverSupersession=>"chaos.aimock-receiver-supersession/v1", Revocation=>"chaos.aimock-revocation/v1", NoPriorEnrollment=>"chaos.aimock-no-prior-enrollment/v1", AuthorityReadiness=>"chaos.aimock-authority-readiness/v1", AuthorityRecord=>"chaos.aimock-authority-record/v1",
    ClientDeathEnvelope=>"chaos.aimock-client-death-envelope/v1", ClientDeathEnvelopeSigned=>"chaos.aimock-client-death-envelope-signed/v1", DeathProof=>"chaos.aimock-death-proof/v1", ClientDeathAttested=>"chaos.aimock-client-death-attested/v1", ClientReplacementEligibility=>"chaos.aimock-client-replacement-eligibility/v1", Matched=>"chaos.aimock-matched/v3", HandlerEntered=>"chaos.aimock-handler-entered/v3", Held=>"chaos.aimock-held/v3", HandlerClosed=>"chaos.aimock-handler-closed/v3", EpisodeBoundary=>"chaos.aimock-episode-boundary/v3", DeliveryStarted=>"chaos.aimock-delivery-started/v3", ResponseFlushed=>"chaos.aimock-response-flushed/v3", Delivered=>"chaos.aimock-delivered/v3", Aborted=>"chaos.aimock-aborted/v3", Abandoned=>"chaos.aimock-abandoned/v3", DeliveryAmbiguous=>"chaos.aimock-delivery-ambiguous/v3", IngressAuditReference=>"chaos.aimock-ingress-audit-reference/v1", IngressEpisodeReference=>"chaos.aimock-ingress-episode-reference/v1", DeliveryEvidence=>"chaos.aimock-delivery-evidence/v1",
    InspectRequest=>"chaos.aimock-inspect-request/v1", LookupDuplicateRequest=>"chaos.aimock-lookup-duplicate/v1", AcceptControlCommandRequest=>"chaos.aimock-accept-control-command/v1", ProviderIngressRequest=>"chaos.aimock-provider-ingress/v1", BeginDeliveryRequest=>"chaos.aimock-begin-delivery/v1", CompleteDeliveryRequest=>"chaos.aimock-complete-delivery/v1", CloseClientRequest=>"chaos.aimock-close-client/v1", InspectResponse=>"chaos.aimock-inspect-response/v1", LookupDuplicateResponse=>"chaos.aimock-lookup-duplicate-response/v1", AcceptControlCommandResponse=>"chaos.aimock-accept-control-command-response/v1", ProviderIngressResponse=>"chaos.aimock-provider-ingress-response/v1", BeginDeliveryResponse=>"chaos.aimock-begin-delivery-response/v1", CompleteDeliveryResponse=>"chaos.aimock-complete-delivery-response/v1", CloseClientResponse=>"chaos.aimock-close-client-response/v1", RunnerEvent=>"chaos.aimock-runner-event/v1",
    RecoveryPlan=>"chaos.aimock-recovery-plan/v1", RepairIntent=>"chaos.aimock-repair-intent/v1", RepairCompletion=>"chaos.aimock-repair-completion/v1", RecoveryInventory=>"chaos.aimock-recovery-inventory/v1", SafePrefixRecoveryCompleted=>"chaos.aimock-safe-prefix-recovery-completed/v1", ProductionActualStoreCorpus=>"chaos.aimock-production-actual-store-corpus/v1", NormalizedStoreCorpus=>"chaos.test-only.aimock-normalized-store-corpus/v1"
}

fn schema_catalog() -> Result<&'static Value, WireError> {
    static CATALOG: OnceLock<Result<Value, String>> = OnceLock::new();
    CATALOG
        .get_or_init(|| {
            serde_json::from_str(include_str!("../aimock-v3-schema-catalog.json"))
                .map_err(|source| format!("embedded v3 schema catalog is malformed: {source}"))
        })
        .as_ref()
        .map_err(|message| error(message.clone()))
}
fn catalog_entry(schema: V3Schema) -> Result<(Value, String), WireError> {
    let catalog = schema_catalog()?;
    let entry = catalog["schemas"]
        .get(schema.version())
        .ok_or_else(|| error("v3 schema absent from strict allowlist"))?;
    Ok((
        entry["schema"].clone(),
        entry["cap"]
            .as_str()
            .ok_or_else(|| error("schema cap classification missing"))?
            .to_owned(),
    ))
}
fn cap_for_name(name: &str) -> Result<usize, WireError> {
    match name {
        "signedArtifact" => Ok(MAX_SIGNED_ARTIFACT_BYTES),
        "controlRequest" => Ok(MAX_CONTROL_REQUEST_BYTES),
        "commandBundle" => Ok(MAX_COMMAND_BUNDLE_BYTES),
        "transaction" => Ok(MAX_TRANSACTION_FRAME_BYTES),
        "operation64" => Ok(64 * 1024),
        "operation128" => Ok(128 * 1024),
        "operation256" => Ok(256 * 1024),
        "lifecycle" | "operation" => Ok(MAX_LIFECYCLE_RECOVERY_FRAME_BYTES),
        "provider" => Ok(MAX_PROVIDER_DELIVERY_FRAME_BYTES),
        "result" => Ok(MAX_RESULT_BYTES),
        "nativeFrame" | "corpus" => Ok(usize::MAX),
        _ => Err(error("unclassified v3 cap")),
    }
}
fn looks_like_receipt(object: &Map<String, Value>) -> bool {
    [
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
    ]
    .iter()
    .all(|key| object.contains_key(*key))
}
fn scan_encoded_self_reference(
    value: &Value,
    path: &str,
    forbid_receipts: bool,
) -> Result<(), WireError> {
    match value {
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                scan_encoded_self_reference(item, &format!("{path}[{i}]"), forbid_receipts)?;
            }
        }
        Value::Object(object) => {
            if forbid_receipts && looks_like_receipt(object) {
                return Err(error(format!(
                    "{path} embeds a forbidden current/future receipt shape"
                )));
            }
            if object.contains_key("authorityHead")
                && object.contains_key("episodesHead")
                && object.contains_key("commandsHead")
                && object.contains_key("auditHead")
            {
                for axis in ["authority", "episodes", "commands", "audit"] {
                    let receipt = &object[&format!("{axis}Receipt")];
                    let head =
                        require_object(&object[&format!("{axis}Head")], "JournalHeadBinding")?;
                    if receipt.is_null() {
                        if string(head, "sequence")? != "0"
                            || string(head, "endOffset")? != "0"
                            || string(head, "headDigest")? != ZERO_SHA256
                        {
                            return Err(error(format!("{path}.{axis} synthetic genesis head")));
                        }
                    } else {
                        let prior = require_object(receipt, "StoreAppendReceipt")?;
                        for field in [
                            "journalId",
                            "fileIdentity",
                            "sequence",
                            "endOffset",
                            "headDigest",
                        ] {
                            if prior[field] != head[field] {
                                return Err(error(format!("{path}.{axis} receipt/head drift")));
                            }
                        }
                    }
                }
            }
            for (key, child) in object {
                let lower = key.to_ascii_lowercase();
                if (lower.contains("currentappend")
                    || lower.contains("futureappend")
                    || lower.contains("ownappend"))
                    && (lower.contains("receipt")
                        || lower.contains("preview")
                        || lower.contains("head")
                        || lower.contains("position")
                        || lower.contains("digest"))
                {
                    return Err(error(format!(
                        "{path}.{key} is a current/future self-reference"
                    )));
                }
                if key.ends_with("Base64")
                    && object.get("tag").and_then(Value::as_str) != Some("OpaqueNativeEvidence")
                    && let Some(encoded) = child.as_str()
                    && let Ok(decoded) = BASE64.decode(encoded)
                    && (decoded.first() == Some(&b'{') || decoded.first() == Some(&b'['))
                    && let Ok(nested) = serde_json::from_slice::<Value>(&decoded)
                {
                    let nested_forbid = forbid_receipts
                        || matches!(
                            key.as_str(),
                            "matcherBytesBase64" | "responseScriptBytesBase64"
                        );
                    scan_encoded_self_reference(
                        &nested,
                        &format!("{path}.{key}<decoded>"),
                        nested_forbid,
                    )?;
                }
                scan_encoded_self_reference(child, &format!("{path}.{key}"), forbid_receipts)?;
            }
        }
        _ => {}
    }
    Ok(())
}
fn canonical_subset(object: &Map<String, Value>, fields: &[&str]) -> Value {
    let mut out = Map::new();
    for field in fields {
        out.insert((*field).to_owned(), object[*field].clone());
    }
    Value::Object(out)
}
fn assert_domain_value_digest(
    value: &Value,
    domain: &str,
    expected: &Value,
    label: &str,
) -> Result<(), WireError> {
    let bytes = canonical_value(value).into_bytes();
    let digest = domain_payload_digest_for_parity(domain, &bytes)?;
    if expected.as_str() != Some(&digest) {
        return Err(error(format!("{label} domain digest drift")));
    }
    Ok(())
}
fn recursive_semantics(value: &Value, path: &str) -> Result<(), WireError> {
    match value {
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                recursive_semantics(item, &format!("{path}[{index}]"))?
            }
        }
        Value::Object(object) => {
            if let (Some(not_before), Some(expires)) = (
                object.get("notBefore").and_then(Value::as_str),
                object.get("expiresAt").and_then(Value::as_str),
            ) && canonical_u64(not_before, "notBefore", false)?
                >= canonical_u64(expires, "expiresAt", false)?
            {
                return Err(error(format!("{path} validity interval is empty")));
            }
            match object.get("tag").and_then(Value::as_str) {
                Some("AimockDeathProof") => assert_domain_value_digest(
                    &object["proofPayload"],
                    "cortexkit-chaos-aimock-death-proof/v1",
                    &object["proofDigest"],
                    path,
                )?,
                Some("ProviderRequestIdentity") => assert_domain_value_digest(
                    &canonical_subset(
                        object,
                        &["method", "rawTarget", "normalizedHeaders", "bodyIdentity"],
                    ),
                    "cortexkit-chaos-aimock-provider-request/v1",
                    &object["providerRequestIdentitySha256"],
                    path,
                )?,
                Some("HandlerClosureProof") => {
                    let mut fields = object.clone();
                    let expected = fields.remove("proofSha256").unwrap();
                    assert_domain_value_digest(
                        &Value::Object(fields),
                        "cortexkit-chaos-aimock-handler-closure-proof/v1",
                        &expected,
                        path,
                    )?
                }
                Some("QuiescenceEvidence") => {
                    let mut fields = object.clone();
                    let expected = fields.remove("quiescenceEvidenceSha256").unwrap();
                    assert_domain_value_digest(
                        &Value::Object(fields),
                        "cortexkit-chaos-aimock-quiescence-evidence/v1",
                        &expected,
                        path,
                    )?
                }
                Some("DeliveryRequest") => {
                    let mut fields = object.clone();
                    let expected = fields.remove("deliveryRequestSha256").unwrap();
                    assert_domain_value_digest(
                        &Value::Object(fields),
                        "cortexkit-chaos-aimock-delivery-request/v1",
                        &expected,
                        path,
                    )?
                }
                Some("RequiredFsyncReceiptVector") => assert_domain_value_digest(
                    &object["items"],
                    "cortexkit-chaos-aimock-required-fsync-vector/v1",
                    &object["vectorSha256"],
                    path,
                )?,
                _ => {}
            }
            for (key, child) in object {
                let numeric = matches!(
                    key.as_str(),
                    "device"
                        | "inode"
                        | "size"
                        | "mtimeNs"
                        | "ctimeNs"
                        | "nlink"
                        | "blocks"
                        | "mode"
                        | "allocationUnit"
                        | "sequence"
                        | "startOffset"
                        | "endOffset"
                        | "framedLength"
                        | "byteLength"
                        | "notBefore"
                        | "expiresAt"
                        | "operationSequence"
                        | "acceptedOrdinal"
                        | "prospectiveAcceptedOrdinal"
                ) || key.ends_with("ByteLength")
                    || key.ends_with("Count")
                    || key.ends_with("Generation")
                    || key.ends_with("Start");
                if numeric && let Some(text) = child.as_str() {
                    canonical_u64(
                        text,
                        key,
                        (key == "sequence"
                            && object.get("tag").and_then(Value::as_str)
                                != Some("JournalHeadBinding"))
                            || key.ends_with("Generation")
                            || key.ends_with("Start")
                            || key == "operationSequence",
                    )?;
                }
                if key.ends_with("Base64")
                    && let Some(encoded) = child.as_str()
                {
                    let decoded = BASE64
                        .decode(encoded)
                        .map_err(|_| error(format!("{path}.{key} invalid base64")))?;
                    if BASE64.encode(&decoded) != encoded {
                        return Err(error(format!("{path}.{key} noncanonical base64")));
                    }
                    if (key.contains("signature") || key.contains("Signature"))
                        && decoded.len() != 64
                    {
                        return Err(error(format!("{path}.{key} signature length drift")));
                    }
                    if key.to_ascii_lowercase().contains("challenge") && decoded.len() != 32 {
                        return Err(error(format!("{path}.{key} challenge length drift")));
                    }
                    let prefix = key.trim_end_matches("Base64");
                    let base = prefix.trim_end_matches("Bytes");
                    for digest_key in [
                        format!("{prefix}Sha256"),
                        format!("{base}Sha256"),
                        format!("{prefix}Digest"),
                        format!("{base}Digest"),
                    ] {
                        if let Some(expected) = object.get(&digest_key).and_then(Value::as_str)
                            && sha256_hex(&decoded) != expected
                        {
                            return Err(error(format!("{path}.{digest_key} digest drift")));
                        }
                    }
                    for length_key in [
                        format!("{prefix}ByteLength"),
                        format!("{base}ByteLength"),
                        "byteLength".to_owned(),
                    ] {
                        if let Some(expected) = object.get(&length_key).and_then(Value::as_str)
                            && canonical_u64(expected, &length_key, false)? != decoded.len() as u64
                        {
                            return Err(error(format!("{path}.{length_key} length drift")));
                        }
                    }
                    if (key.contains("responseScript") || key == "bodyBytesBase64")
                        && decoded.len() > MAX_PROVIDER_BODY_BYTES
                    {
                        return Err(error("raw body/script cap exceeded"));
                    }
                    if (key.contains("Envelope") || key.contains("Proof"))
                        && decoded.len() > MAX_SIGNED_ARTIFACT_BYTES
                    {
                        return Err(error("embedded signed artifact cap exceeded"));
                    }
                }
                recursive_semantics(child, &format!("{path}.{key}"))?;
            }
        }
        _ => {}
    }
    Ok(())
}
fn assert_embedded_bytes(value: &Value, maximum: usize, path: &str) -> Result<(), WireError> {
    match value {
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                assert_embedded_bytes(item, maximum, &format!("{path}[{index}]"))?;
            }
        }
        Value::Object(object) => {
            for (field, child) in object {
                assert_embedded_bytes(child, maximum, &format!("{path}.{field}"))?;
                if !field.ends_with("Base64") {
                    continue;
                }
                let bytes = decode_base64(child, &format!("{path}.{field}"), maximum)?;
                let lower = format!("{path}.{field}").to_ascii_lowercase();
                let cap = if lower.contains("responsescript") || lower.contains("body") {
                    MAX_RESPONSE_SCRIPT_BYTES
                } else if lower.contains("result") {
                    MAX_RESULT_BYTES
                } else if lower.contains("actionenvelope")
                    || lower.contains("witnessenvelope")
                    || lower.contains("freshness")
                    || lower.contains("death")
                    || lower.contains("proof")
                    || lower.contains("opaquenativeevidence")
                    || lower.contains("nativeevidence")
                {
                    MAX_SIGNED_ARTIFACT_BYTES
                } else if lower.contains("controlrequest") {
                    MAX_CONTROL_REQUEST_BYTES
                } else if lower.contains("commandbundle") {
                    MAX_COMMAND_BUNDLE_BYTES
                } else {
                    maximum
                };
                if bytes.len() > cap {
                    return Err(error(format!(
                        "{path}.{field} decoded bytes exceed exact cap"
                    )));
                }
                if lower.contains("signature") && bytes.len() != 64 {
                    return Err(error(format!("{path}.{field} signature must be 64 bytes")));
                }
                if lower.contains("challenge") && bytes.len() != 32 {
                    return Err(error(format!("{path}.{field} challenge must be 32 bytes")));
                }
                let prefix = field.trim_end_matches("Base64");
                let base = prefix.trim_end_matches("Bytes");
                for digest_field in [
                    format!("{prefix}Sha256"),
                    format!("{base}Sha256"),
                    format!("{prefix}Digest"),
                    format!("{base}Digest"),
                ] {
                    if let Some(expected) = object.get(&digest_field)
                        && expected.as_str() != Some(&sha256_hex(&bytes))
                    {
                        return Err(error(format!(
                            "{path}.{digest_field} exact-byte digest drift"
                        )));
                    }
                }
                for length_field in [format!("{prefix}ByteLength"), format!("{base}ByteLength")] {
                    if let Some(expected) = object.get(&length_field)
                        && expected.as_str() != Some(&bytes.len().to_string())
                    {
                        return Err(error(format!(
                            "{path}.{length_field} exact-byte length drift"
                        )));
                    }
                }
                if object.get("tag").and_then(Value::as_str) == Some("CanonicalBytes")
                    && (object.get("sha256").and_then(Value::as_str) != Some(&sha256_hex(&bytes))
                        || object.get("byteLength").and_then(Value::as_str)
                            != Some(&bytes.len().to_string()))
                {
                    return Err(error(format!("{path} CanonicalBytes drift")));
                }
            }
        }
        _ => {}
    }
    Ok(())
}
fn expected_inner_schema(object: &Map<String, Value>, field: &str) -> Option<V3Schema> {
    let version = match field {
        "actionIdentityBytesBase64" => Some("chaos.action-identity/v3"),
        "actionEnvelopeBytesBase64"
        | "witnessEnvelopeBytesBase64"
        | "freshnessLeaseEnvelopeBytesBase64" => Some("chaos.signed-control-envelope/v3"),
        "controlRequestBytesBase64" => Some("chaos.aimock-control-request/v3"),
        "commandBundleBase64" | "rejectedCommandBundleBase64" => {
            Some("chaos.aimock-command-bundle/v3")
        }
        "plannedT1PayloadBytesBase64" => Some("chaos.aimock-command-applied/v3"),
        "commandRecordBase64" => Some("chaos.aimock-command-record/v3"),
        "receiverAttestationBase64" => Some("chaos.aimock-receiver-attestation/v3"),
        "deathEnvelopeBytesBase64" | "attempt1DeathEnvelopeBytesBase64" => {
            Some("chaos.aimock-client-death-envelope-signed/v1")
        }
        "aimockDeathProofBytesBase64" | "attempt1DeathProofBytesBase64" => {
            Some("chaos.aimock-death-proof/v1")
        }
        "resultBytesBase64" | "rejectionResultBytesBase64" | "abandonmentResultBytesBase64" => {
            Some("chaos.aimock-receipt-free-command-result/v1")
        }
        "payloadBase64" => {
            if object.get("schemaVersion").and_then(Value::as_str)
                == Some("chaos.signed-control-envelope/v3")
            {
                match object.get("payloadType").and_then(Value::as_str) {
                    Some("action-identity") => Some("chaos.action-identity/v3"),
                    Some("aimock-witness") => Some("chaos.aimock-witness/v3"),
                    Some("aimock-freshness-lease") => Some("chaos.aimock-freshness-lease/v3"),
                    _ => None,
                }
            } else {
                object
                    .get("innerPayloadSchemaVersion")
                    .and_then(Value::as_str)
            }
        }
        "payloadBytesBase64" => object.get("payloadSchemaVersion").and_then(Value::as_str),
        _ => None,
    }?;
    V3Schema::from_version(version)
}
fn validate_declared_inner_schemas(value: &Value, path: &str) -> Result<(), WireError> {
    match value {
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                validate_declared_inner_schemas(item, &format!("{path}[{index}]"))?
            }
        }
        Value::Object(object) => {
            for (field, child) in object {
                if let Some(expected) = expected_inner_schema(object, field) {
                    let encoded = child
                        .as_str()
                        .ok_or_else(|| error(format!("{path}.{field} must be base64")))?;
                    let bytes = BASE64
                        .decode(encoded)
                        .map_err(|_| error(format!("{path}.{field} invalid base64")))?;
                    let nested = parse_v3_artifact_for_parity(&bytes, expected)?;
                    if expected == V3Schema::SignedControlEnvelope {
                        let required = match field.as_str() {
                            "actionEnvelopeBytesBase64" => Some("action-identity"),
                            "witnessEnvelopeBytesBase64" => Some("aimock-witness"),
                            "freshnessLeaseEnvelopeBytesBase64" => Some("aimock-freshness-lease"),
                            _ => None,
                        };
                        if let Some(required) = required
                            && nested["payloadType"] != required
                        {
                            return Err(error(format!(
                                "{path}.{field} signed-control payload type drift"
                            )));
                        }
                    }
                }
                if !field.ends_with("Base64") {
                    validate_declared_inner_schemas(child, &format!("{path}.{field}"))?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}
fn assert_schema_semantics(value: &Value, schema: V3Schema) -> Result<(), WireError> {
    let object = require_object(value, "v3 artifact")?;
    match schema {
        V3Schema::SignedControlEnvelope => {
            let expected = match string(object, "payloadType")? {
                "action-identity" => ("controller", "chaos.action-identity/v3"),
                "aimock-witness" => ("host-witness", "chaos.aimock-witness/v3"),
                "aimock-freshness-lease" => ("admission-signer", "chaos.aimock-freshness-lease/v3"),
                _ => return Err(error("unknown signed-control payload type")),
            };
            if string(object, "signerRole")? != expected.0 {
                return Err(error("signed-control payload/signer mapping drift"));
            }
        }
        V3Schema::AuthorityBootstrap => {
            let expected = match string(object, "messageKind")? {
                "PreLockSessionHello" => (
                    "CanonicalPayload",
                    "chaos.aimock-pre-lock-session-hello/v1",
                    "PreLockSessionHello",
                ),
                "PublicAuthorityInputs" => (
                    "CanonicalPayload",
                    "chaos.aimock-public-authority-inputs/v1",
                    "PublicAuthorityInputs",
                ),
                "GenesisNoPriorEnrollment" => (
                    "DualSignerEnvelope",
                    "chaos.aimock-no-prior-enrollment/v1",
                    "NoPriorEnrollment",
                ),
                "ReplacementReceiverSupersession" => (
                    "DualSignerEnvelope",
                    "chaos.aimock-receiver-supersession/v1",
                    "ReceiverSupersession",
                ),
                _ => return Err(error("unknown bootstrap kind")),
            };
            if string(object, "payloadEncoding")? != expected.0
                || string(object, "payloadSchemaVersion")? != expected.1
                || string(object, "payloadTag")? != expected.2
            {
                return Err(error("bootstrap allowlist mapping drift"));
            }
        }
        V3Schema::RunnerEvent => {
            let expected = match string(object, "eventKind")? {
                "FreshnessHead" => (
                    "SingleSignerEnvelope",
                    "chaos.aimock-freshness-head/v1",
                    "FreshnessHead",
                ),
                "Revocation" => (
                    "DualSignerEnvelope",
                    "chaos.aimock-revocation/v1",
                    "Revocation",
                ),
                "VolumeEnrollmentHead" => (
                    "SingleSignerEnvelope",
                    "chaos.aimock-volume-enrollment-head/v1",
                    "VolumeEnrollmentHead",
                ),
                "ReceiverSupersession" => (
                    "DualSignerEnvelope",
                    "chaos.aimock-receiver-supersession/v1",
                    "ReceiverSupersession",
                ),
                "ClientDeathAttested" => (
                    "CanonicalPayload",
                    "chaos.aimock-client-death-attested/v1",
                    "ClientDeathAttested",
                ),
                "ClientReplacementEligibility" => (
                    "SingleSignerEnvelope",
                    "chaos.aimock-client-replacement-eligibility/v1",
                    "ClientReplacementEligibility",
                ),
                _ => return Err(error("unknown runner event")),
            };
            if string(object, "payloadEncoding")? != expected.0
                || string(object, "payloadSchemaVersion")? != expected.1
                || string(object, "payloadTag")? != expected.2
            {
                return Err(error("runner event allowlist mapping drift"));
            }
        }
        V3Schema::AuthorityRecord => {
            let expected = match string(object, "recordKind")? {
                "NoPriorEnrollment" => (
                    "DualSignerEnvelope",
                    "chaos.aimock-no-prior-enrollment/v1",
                    "NoPriorEnrollment",
                ),
                "ReceiverSuperseded" => (
                    "DualSignerEnvelope",
                    "chaos.aimock-receiver-supersession/v1",
                    "ReceiverSupersession",
                ),
                "ReceiverEnrollment" => (
                    "SingleSignerEnvelope",
                    "chaos.aimock-receiver-enrollment/v1",
                    "ReceiverEnrollment",
                ),
                "StoreReplayHeadReceipt" => (
                    "SingleSignerEnvelope",
                    "chaos.aimock-store-replay-head-receipt/v1",
                    "StoreReplayHeadReceipt",
                ),
                "VolumeEnrollmentHeadAcknowledged" => (
                    "SingleSignerEnvelope",
                    "chaos.aimock-volume-enrollment-head/v1",
                    "VolumeEnrollmentHead",
                ),
                "ProcessActivation" => (
                    "SingleSignerEnvelope",
                    "chaos.aimock-process-activation/v1",
                    "ProcessActivation",
                ),
                "FreshnessHead" => (
                    "SingleSignerEnvelope",
                    "chaos.aimock-freshness-head/v1",
                    "FreshnessHead",
                ),
                "Revocation" => (
                    "DualSignerEnvelope",
                    "chaos.aimock-revocation/v1",
                    "Revocation",
                ),
                "SafePrefixRecoveryCompleted" => (
                    "CanonicalPayload",
                    "chaos.aimock-safe-prefix-recovery-completed/v1",
                    "SafePrefixRecoveryCompleted",
                ),
                "AuthorityReadiness" => (
                    "SingleSignerEnvelope",
                    "chaos.aimock-authority-readiness/v1",
                    "AuthorityReadiness",
                ),
                _ => return Err(error("unknown authority record kind")),
            };
            if string(object, "payloadEncoding")? != expected.0
                || string(object, "payloadSchemaVersion")? != expected.1
                || string(object, "payloadTag")? != expected.2
            {
                return Err(error("authority record allowlist mapping drift"));
            }
        }
        V3Schema::RecoveryPlan => {
            let mut seen = BTreeSet::new();
            const JOURNAL_KINDS: [&str; 11] = [
                "CompletePreparedT1",
                "AbandonPreparedCommand",
                "RepairCommandCommitted",
                "RepairAttestationStored",
                "CopyCompleteCommandChain",
                "RepairIngressAuditReference",
                "RepairIngressEpisodeReference",
                "RepairRejectedCommandRecord",
                "RepairAbandonedNonceIndex",
                "RepairHandlerClosure",
                "RepairEpisodeBoundary",
            ];
            for element in object["orderedIntents"]
                .as_array()
                .ok_or_else(|| error("orderedIntents must be array"))?
            {
                let item = require_object(element, "RecoveryPlanElement")?;
                let kind = string(item, "kind")?;
                if item["targetIdentity"]["kind"] != kind
                    || item["intendedLegalDisposition"]["kind"] != kind
                {
                    return Err(error("recovery plan kind/target/disposition drift"));
                }
                let repair = string(item, "repairId")?;
                if seen.contains(repair) {
                    return Err(error("duplicate repair ID"));
                }
                let dependency = item
                    .get("plannedDependency")
                    .filter(|value| !value.is_null());
                let prior = item
                    .get("expectedPriorReceipt")
                    .filter(|value| !value.is_null());
                if JOURNAL_KINDS.contains(&kind) {
                    if dependency.is_some() == prior.is_some() {
                        return Err(error("journal recovery predecessor xor drift"));
                    }
                } else if dependency.is_some() || prior.is_some() {
                    return Err(error("non-journal recovery cannot consume predecessor"));
                }
                if let Some(value) = dependency {
                    let producer = string(
                        require_object(value, "plannedDependency")?,
                        "producerRepairId",
                    )?;
                    if !seen.contains(producer) {
                        return Err(error("forward or missing recovery dependency"));
                    }
                    if !item["expectedHead"].is_null()
                        || !item["observedTargetBytesSha256"].is_null()
                    {
                        return Err(error("dependent append carries observed future data"));
                    }
                }
                seen.insert(repair.to_owned());
            }
        }
        V3Schema::RepairIntent => {
            let kind = string(object, "kind")?;
            for field in [
                "targetIdentity",
                "intendedLegalDisposition",
                "operationParameters",
            ] {
                if object[field]["kind"] != kind {
                    return Err(error("repair intent kind drift"));
                }
            }
            if object["operationParameters"]["targetIdentity"] != object["targetIdentity"]
                || object["operationParameters"]["intendedLegalDisposition"]
                    != object["intendedLegalDisposition"]
            {
                return Err(error("repair operation plan-copy drift"));
            }
        }
        V3Schema::Abandoned | V3Schema::DeliveryAmbiguous => {
            if object["cause"] != object["causeEvidence"]["tag"] {
                return Err(error("terminal cause/evidence tag drift"));
            }
        }
        V3Schema::InspectResponse
        | V3Schema::LookupDuplicateResponse
        | V3Schema::AcceptControlCommandResponse
        | V3Schema::ProviderIngressResponse
        | V3Schema::BeginDeliveryResponse
        | V3Schema::CompleteDeliveryResponse
        | V3Schema::CloseClientResponse => {
            let result = require_object(&object["result"], "operation result")?;
            if result.get("tag").and_then(Value::as_str) == Some("OperationError") {
                let code = string(result, "code")?;
                let message = string(result, "message")?;
                let fixed = match code {
                    "AuthorityUnavailable" => "authority unavailable",
                    "FreshnessExpired" => "freshness expired",
                    "AdmissionMismatch" => "admission mismatch",
                    "PriorStateConflict" => "prior state conflict",
                    "NonceConflict" => "nonce conflict",
                    "Corruption" => "corruption detected",
                    _ => return Err(error("unknown operation error code")),
                };
                if message != fixed {
                    return Err(error("operation error fixed message drift"));
                }
                let allowed = match schema {
                    V3Schema::AcceptControlCommandResponse => true,
                    V3Schema::InspectResponse | V3Schema::LookupDuplicateResponse => matches!(
                        code,
                        "AuthorityUnavailable"
                            | "FreshnessExpired"
                            | "AdmissionMismatch"
                            | "Corruption"
                    ),
                    V3Schema::ProviderIngressResponse
                    | V3Schema::BeginDeliveryResponse
                    | V3Schema::CompleteDeliveryResponse => matches!(
                        code,
                        "AuthorityUnavailable"
                            | "FreshnessExpired"
                            | "AdmissionMismatch"
                            | "PriorStateConflict"
                            | "Corruption"
                    ),
                    V3Schema::CloseClientResponse => {
                        matches!(code, "AuthorityUnavailable" | "Corruption")
                    }
                    _ => false,
                };
                if !allowed {
                    return Err(error("operation/error-code matrix drift"));
                }
                if result["conflictSha256"].is_null()
                    != !matches!(code, "NonceConflict" | "Corruption")
                {
                    return Err(error("operation conflict digest nullability drift"));
                }
            }
        }
        V3Schema::ClientDeathEnvelope | V3Schema::DeathProof => {
            let payload = if schema == V3Schema::DeathProof {
                require_object(&object["proofPayload"], "death proof payload")?
            } else {
                object
            };
            let attempt = payload["attempt"]
                .as_u64()
                .ok_or_else(|| error("death attempt invalid"))?;
            for field in [
                "handlerRef",
                "processRef",
                "handlerIncarnationRef",
                "lockedProviderIdentityDigest",
                "handlerEnteredReceipt",
                "currentAttemptReceipt",
            ] {
                if (attempt == 0) != payload[field].is_null() {
                    return Err(error("death attempt nullability drift"));
                }
            }
        }
        _ => {}
    }
    Ok(())
}
fn payload_limit_from_bytes(payload: &[u8]) -> Result<usize, WireError> {
    let value: Value =
        serde_json::from_slice(payload).map_err(|_| error("journal payload is not JSON"))?;
    let version = value
        .get("schemaVersion")
        .and_then(Value::as_str)
        .ok_or_else(|| error("journal payload schemaVersion missing"))?;
    let schema = V3Schema::from_version(version)
        .ok_or_else(|| error("journal payload schema is absent from v3 allowlist"))?;
    let (_, cap) = catalog_entry(schema)?;
    cap_for_name(&cap)
}
pub fn parse_v3_artifact_for_parity(bytes: &[u8], schema: V3Schema) -> Result<Value, WireError> {
    let (schema_value, cap) = catalog_entry(schema)?;
    let maximum = cap_for_name(&cap)?;
    if bytes.len() > maximum {
        return Err(error("v3 artifact exceeds exact inclusive cap"));
    }
    let value = assert_canonical_payload(bytes, maximum)?;
    let validator = jsonschema::draft7::new(&schema_value)
        .map_err(|source| error(format!("v3 schema cannot compile: {source}")))?;
    let errors: Vec<String> = validator
        .iter_errors(&value)
        .map(|item| format!("{} {item}", item.instance_path()))
        .collect();
    if !errors.is_empty() {
        return Err(error(format!(
            "strict v3 schema validation failed: {}",
            errors.join("; ")
        )));
    }
    assert_embedded_bytes(&value, maximum, "payload")?;
    scan_encoded_self_reference(&value, "payload", false)?;
    recursive_semantics(&value, "payload")?;
    validate_declared_inner_schemas(&value, "payload")?;
    assert_schema_semantics(&value, schema)?;
    Ok(value)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SuppliedPublicKey {
    pub schema_version: String,
    pub tag: String,
    pub role: String,
    pub key_id: String,
    pub spki_sha256: String,
    pub public_key_base64: String,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SuppliedPublicKeyVector {
    pub schema_version: String,
    pub tag: String,
    pub items: Vec<SuppliedPublicKey>,
}
#[derive(Clone, Debug)]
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
fn selected_key<'a>(
    keys: &'a SuppliedPublicKeyVector,
    role: &str,
    id: &str,
    digest: &str,
) -> Result<&'a SuppliedPublicKey, WireError> {
    if keys.schema_version != "chaos.offline.aimock-supplied-public-keys/v1"
        || keys.tag != "SuppliedPublicKeyVector"
    {
        return Err(error("wrong supplied-key vector"));
    }
    let mut prior: Option<(&str, &str)> = None;
    for key in &keys.items {
        if key.schema_version != "chaos.offline.aimock-supplied-public-key/v1"
            || key.tag != "SuppliedPublicKey"
        {
            return Err(error("wrong supplied-key item"));
        }
        if let Some((prior_role, prior_id)) = prior
            && (key.role.as_str(), key.key_id.as_str()) <= (prior_role, prior_id)
        {
            return Err(error("supplied keys are not unique and sorted"));
        }
        prior = Some((&key.role, &key.key_id));
    }
    keys.items
        .iter()
        .find(|key| key.role == role && key.key_id == id && key.spki_sha256 == digest)
        .ok_or_else(|| error("supplied key role/SPKI mismatch"))
}
fn supplied_verifying_key(key: &SuppliedPublicKey) -> Result<VerifyingKey, WireError> {
    let raw = BASE64
        .decode(&key.public_key_base64)
        .map_err(|_| error("invalid supplied public key base64"))?;
    let array: [u8; 32] = raw
        .try_into()
        .map_err(|_| error("supplied Ed25519 key must be 32 bytes"))?;
    let point = CompressedEdwardsY(array)
        .decompress()
        .ok_or_else(|| error("invalid supplied Ed25519 point"))?;
    if point.is_small_order() || !point.is_torsion_free() {
        return Err(error(
            "supplied Ed25519 key is small-order or outside the prime-order subgroup",
        ));
    }
    let verifying =
        VerifyingKey::from_bytes(&array).map_err(|_| error("invalid supplied Ed25519 point"))?;
    let mut spki = hex::decode("302a300506032b6570032100").expect("fixed SPKI prefix");
    spki.extend_from_slice(&array);
    if sha256_hex(&spki) != key.spki_sha256 {
        return Err(error("supplied SPKI digest mismatch"));
    }
    Ok(verifying)
}
fn verify_signature(
    key: &SuppliedPublicKey,
    preimage: &[u8],
    signature_base64: &str,
) -> Result<(), WireError> {
    let bytes = BASE64
        .decode(signature_base64)
        .map_err(|_| error("invalid signature base64"))?;
    let signature =
        Signature::from_slice(&bytes).map_err(|_| error("signature must be 64 bytes"))?;
    let r: [u8; 32] = bytes[..32]
        .try_into()
        .map_err(|_| error("signature R length"))?;
    let r_point = CompressedEdwardsY(r)
        .decompress()
        .ok_or_else(|| error("signature R point invalid"))?;
    if r_point.is_small_order() || !r_point.is_torsion_free() {
        return Err(error(
            "signature R is small-order or outside the prime-order subgroup",
        ));
    }
    let scalar: [u8; 32] = bytes[32..]
        .try_into()
        .map_err(|_| error("signature scalar length"))?;
    if bool::from(Scalar::from_canonical_bytes(scalar).is_none()) {
        return Err(error("signature scalar is noncanonical"));
    }
    supplied_verifying_key(key)?
        .verify_strict(preimage, &signature)
        .map_err(|_| error("supplied-key signature mismatch"))
}
fn push_length(parts: &mut Vec<u8>, bytes: &[u8]) -> Result<(), WireError> {
    let length = u32::try_from(bytes.len()).map_err(|_| error("preimage field exceeds u32"))?;
    parts.extend_from_slice(&length.to_be_bytes());
    parts.extend_from_slice(bytes);
    Ok(())
}
fn envelope_payload(object: &Map<String, Value>) -> Result<Vec<u8>, WireError> {
    let bytes = BASE64
        .decode(string(object, "payloadBase64")?)
        .map_err(|_| error("invalid envelope payload base64"))?;
    if sha256_hex(&bytes) != string(object, "payloadSha256")? {
        return Err(error("envelope payload digest mismatch"));
    }
    Ok(bytes)
}
pub fn verify_signed_control_envelope_v3_against_supplied_keys(
    bytes: &[u8],
    expected_payload: V3Schema,
    keys: &SuppliedPublicKeyVector,
) -> Result<CryptographicallyVerifiedAgainstSuppliedKeys, WireError> {
    let envelope = parse_v3_artifact_for_parity(bytes, V3Schema::SignedControlEnvelope)?;
    let object = require_object(&envelope, "signed control envelope")?;
    let (payload_type, role) = match expected_payload {
        V3Schema::ActionIdentity => ("action-identity", "controller"),
        V3Schema::AimockWitness => ("aimock-witness", "host-witness"),
        V3Schema::AimockFreshnessLease => ("aimock-freshness-lease", "admission-signer"),
        _ => return Err(error("invalid signed-control payload selection")),
    };
    if string(object, "payloadType")? != payload_type || string(object, "signerRole")? != role {
        return Err(error("signed-control type/role mismatch"));
    }
    let payload = envelope_payload(object)?;
    parse_v3_artifact_for_parity(&payload, expected_payload)?;
    let key = selected_key(
        keys,
        role,
        string(object, "signerKeyId")?,
        string(object, "signerSpkiSha256")?,
    )?;
    let mut preimage = b"cortexkit-chaos-control-envelope/v3\0".to_vec();
    for field in [
        "schemaVersion",
        "protocolVersion",
        "payloadType",
        "signerRole",
        "signerKeyId",
        "signerSpkiSha256",
    ] {
        let bytes = if field == "protocolVersion" {
            object[field].to_string().into_bytes()
        } else {
            string(object, field)?.as_bytes().to_vec()
        };
        push_length(&mut preimage, &bytes)?;
    }
    push_length(&mut preimage, &payload)?;
    verify_signature(key, &preimage, string(object, "signatureBase64")?)?;
    Ok(CryptographicallyVerifiedAgainstSuppliedKeys {
        bytes: bytes.to_vec(),
        schema: expected_payload,
    })
}
pub fn verify_single_signer_envelope_against_supplied_keys(
    bytes: &[u8],
    expected_payload: V3Schema,
    expected_tag: &str,
    expected_role: &str,
    domain: &str,
    keys: &SuppliedPublicKeyVector,
) -> Result<CryptographicallyVerifiedAgainstSuppliedKeys, WireError> {
    let envelope = parse_v3_artifact_for_parity(bytes, V3Schema::SingleSignerEnvelope)?;
    let object = require_object(&envelope, "single-signer envelope")?;
    if string(object, "innerPayloadSchemaVersion")? != expected_payload.version()
        || string(object, "innerPayloadTag")? != expected_tag
        || string(object, "signerRole")? != expected_role
    {
        return Err(error("single-signer allowlist mismatch"));
    }
    let payload = envelope_payload(object)?;
    parse_v3_artifact_for_parity(&payload, expected_payload)?;
    let key = selected_key(
        keys,
        expected_role,
        string(object, "signerKeyId")?,
        string(object, "signerSpkiSha256")?,
    )?;
    let preimage = domain_payload_preimage(domain, &payload)?;
    verify_signature(key, &preimage, string(object, "signatureBase64")?)?;
    Ok(CryptographicallyVerifiedAgainstSuppliedKeys {
        bytes: bytes.to_vec(),
        schema: expected_payload,
    })
}
pub fn verify_receiver_attestation_v3_against_supplied_keys(
    bytes: &[u8],
    record_bytes: &[u8],
    keys: &SuppliedPublicKeyVector,
) -> Result<CryptographicallyVerifiedAgainstSuppliedKeys, WireError> {
    let value = parse_v3_artifact_for_parity(bytes, V3Schema::ReceiverAttestation)?;
    parse_v3_artifact_for_parity(record_bytes, V3Schema::CommandRecord)?;
    let object = require_object(&value, "receiver attestation")?;
    if sha256_hex(record_bytes) != string(object, "commandRecordSha256")?
        || string(object, "signingKeyId")? != string(object, "receiverKeyId")?
    {
        return Err(error("receiver attestation record/key mismatch"));
    }
    let key = selected_key(
        keys,
        "authority-sidecar",
        string(object, "signingKeyId")?,
        string(object, "receiverSpkiSha256")?,
    )?;
    let mut payload = object.clone();
    payload.remove("signingKeyId");
    payload.remove("signatureBase64");
    let payload_bytes = canonical_value(&Value::Object(payload)).into_bytes();
    let mut preimage = b"cortexkit-chaos-receiver-attestation/v3\0".to_vec();
    push_length(&mut preimage, string(object, "signingKeyId")?.as_bytes())?;
    push_length(
        &mut preimage,
        string(object, "commandRecordSha256")?.as_bytes(),
    )?;
    push_length(&mut preimage, &payload_bytes)?;
    verify_signature(key, &preimage, string(object, "signatureBase64")?)?;
    Ok(CryptographicallyVerifiedAgainstSuppliedKeys {
        bytes: bytes.to_vec(),
        schema: V3Schema::ReceiverAttestation,
    })
}
pub struct CommandFamilyForParity<'a> {
    pub command_bundle_bytes: &'a [u8],
    pub command_prepared_bytes: &'a [u8],
    pub command_prepared_receipt: &'a Value,
    pub command_applied_bytes: &'a [u8],
    pub command_applied_receipt: &'a Value,
    pub command_record_bytes: &'a [u8],
    pub receiver_attestation_bytes: &'a [u8],
    pub command_committed_bytes: &'a [u8],
    pub command_committed_receipt: &'a Value,
    pub attestation_stored_bytes: &'a [u8],
}
pub fn validate_command_family_v3_for_parity(
    input: &CommandFamilyForParity<'_>,
    keys: &SuppliedPublicKeyVector,
) -> Result<Value, WireError> {
    let _bundle =
        parse_v3_artifact_for_parity(input.command_bundle_bytes, V3Schema::CommandBundle)?;
    let p0 = parse_v3_artifact_for_parity(input.command_prepared_bytes, V3Schema::CommandPrepared)?;
    let t1 = parse_v3_artifact_for_parity(input.command_applied_bytes, V3Schema::CommandApplied)?;
    let record = parse_v3_artifact_for_parity(input.command_record_bytes, V3Schema::CommandRecord)?;
    let attestation = parse_v3_artifact_for_parity(
        input.receiver_attestation_bytes,
        V3Schema::ReceiverAttestation,
    )?;
    let t2 =
        parse_v3_artifact_for_parity(input.command_committed_bytes, V3Schema::CommandCommitted)?;
    let t3 =
        parse_v3_artifact_for_parity(input.attestation_stored_bytes, V3Schema::AttestationStored)?;
    verify_receiver_attestation_v3_against_supplied_keys(
        input.receiver_attestation_bytes,
        input.command_record_bytes,
        keys,
    )?;
    let planned = BASE64
        .decode(string(
            require_object(&p0, "P0")?,
            "plannedT1PayloadBytesBase64",
        )?)
        .map_err(|_| error("planned T1 base64 invalid"))?;
    if planned != input.command_applied_bytes
        || record["plannedT1PayloadBytesBase64"] != p0["plannedT1PayloadBytesBase64"]
        || attestation["plannedT1PayloadBytesBase64"] != p0["plannedT1PayloadBytesBase64"]
        || t2["plannedT1PayloadBytesBase64"] != p0["plannedT1PayloadBytesBase64"]
    {
        return Err(error("planned T1 payload drift"));
    }
    for (receipt, payload, label) in [
        (
            input.command_prepared_receipt,
            input.command_prepared_bytes,
            "P0",
        ),
        (
            input.command_applied_receipt,
            input.command_applied_bytes,
            "T1",
        ),
        (
            input.command_committed_receipt,
            input.command_committed_bytes,
            "T2",
        ),
    ] {
        assert_receipt(receipt, label)?;
        if receipt["payloadSha256"] != sha256_hex(payload) {
            return Err(error(format!("{label} receipt payload drift")));
        }
    }
    if t2["preparationReceipt"] != *input.command_prepared_receipt
        || t3["preparationReceipt"] != *input.command_prepared_receipt
        || t2["committedT1Receipt"] != *input.command_applied_receipt
        || t3["committedT1Receipt"] != *input.command_applied_receipt
        || t3["commandCommittedT2Receipt"] != *input.command_committed_receipt
    {
        return Err(error("P0/T1/T2 receipt graph drift"));
    }
    for field in [
        "commandBundleSha256",
        "armCommandBundleSha256",
        "responseScriptSha256",
        "responseScriptByteLength",
        "responseStatus",
        "responseContentType",
        "receiverEnrollmentDigest",
        "processActivationDigest",
        "signingFreshnessLeaseDigest",
        "signingAdmissionHeadDigest",
        "preparationId",
        "nonce",
        "episode",
        "operation",
        "resultSha256",
        "resultStatus",
    ] {
        let values = [
            record.get(field),
            attestation.get(field),
            p0.get(field),
            t2.get(field),
            t3.get(field),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
        if values.iter().any(|value| *value != values[0]) {
            return Err(error(format!("{field} staged transaction drift")));
        }
    }
    if p0["commandRecordSha256"] != sha256_hex(input.command_record_bytes)
        || p0["receiverAttestationSha256"] != sha256_hex(input.receiver_attestation_bytes)
        || p0["commandBundleSha256"] != sha256_hex(input.command_bundle_bytes)
    {
        return Err(error("prepared digest drift"));
    }
    Ok(
        json!({"commandBundleSha256":sha256_hex(input.command_bundle_bytes),"commandPreparedSha256":sha256_hex(input.command_prepared_bytes),"commandAppliedSha256":sha256_hex(input.command_applied_bytes),"commandCommittedSha256":sha256_hex(input.command_committed_bytes),"attestationStoredSha256":sha256_hex(input.attestation_stored_bytes),"t1":t1["kind"]}),
    )
}
pub fn future_v3_dispatch_accepts_for_testing(frame_type: &str, schema_version: &str) -> bool {
    matches!(
        (frame_type, schema_version),
        ("AcceptControlCommand", "chaos.aimock-command-bundle/v3")
            | ("FreshnessHead", "chaos.aimock-single-signer-envelope/v1")
            | ("Revocation", "chaos.aimock-dual-signer-envelope/v1")
            | (
                "VolumeEnrollmentHead",
                "chaos.aimock-single-signer-envelope/v1"
            )
            | (
                "ReceiverSupersession",
                "chaos.aimock-dual-signer-envelope/v1"
            )
            | (
                "ClientDeathAttested",
                "chaos.aimock-client-death-attested/v1"
            )
            | (
                "ClientReplacementEligibility",
                "chaos.aimock-single-signer-envelope/v1"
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
