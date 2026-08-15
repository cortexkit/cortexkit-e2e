use std::collections::{BTreeMap, BTreeSet};
#[cfg(test)]
use std::ffi::CStr;
use std::ffi::CString;
use std::fs::{File, Metadata};
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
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
pub const MAX_BOOTSTRAP_CHALLENGE_V1_BYTES: usize = 4 * 1024;
pub const MAX_BOOTSTRAP_CHALLENGE_V2_BYTES: usize = 32 * 1024;
// The accepted bootstrap response contains two separately capped 16 KiB observation payloads;
// base64 encoding their combined contents requires a larger response-size limit.
pub const MAX_BOOTSTRAP_ACCEPTANCE_RESPONSE_BYTES: usize = 128 * 1024;
// A refusal response also contains the complete prior accepted bootstrap response; base64
// encoding that nested response makes the terminal refusal limit larger.
pub const MAX_BOOTSTRAP_REFUSAL_RESPONSE_BYTES: usize = 512 * 1024;
pub const MAX_IDENTITY_BYTES: usize = 256;
pub const MAX_DIAGNOSTIC_DETAIL_BYTES: usize = 512;

include!("aimock_v3_registry.generated.rs");

fn generated_domain_separation(id: &str) -> Result<(&'static str, &'static str), WireError> {
    CHAOS_AIMOCK_V3_DOMAIN_SEPARATIONS
        .iter()
        .find_map(|(candidate, value, length_encoding)| {
            (*candidate == id).then_some((*value, *length_encoding))
        })
        .ok_or_else(|| error("generated v3 domain separation is absent"))
}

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
    BootstrapChallengeV1,
    BootstrapChallengeV2,
    BootstrapAcceptanceResponse,
    BootstrapRefusalResponse,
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
            Self::BootstrapChallengeV1 => MAX_BOOTSTRAP_CHALLENGE_V1_BYTES,
            Self::BootstrapChallengeV2 => MAX_BOOTSTRAP_CHALLENGE_V2_BYTES,
            Self::BootstrapAcceptanceResponse => MAX_BOOTSTRAP_ACCEPTANCE_RESPONSE_BYTES,
            Self::BootstrapRefusalResponse => MAX_BOOTSTRAP_REFUSAL_RESPONSE_BYTES,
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
pub(crate) fn canonicalize_v3_bytes(bytes: &[u8]) -> Result<Vec<u8>, WireError> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|source| error(format!("invalid JSON: {source}")))?;
    Ok(canonical_value(&value).into_bytes())
}

pub fn canonicalize_v3_bytes_for_parity(bytes: &[u8]) -> Result<Vec<u8>, WireError> {
    canonicalize_v3_bytes(bytes)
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
    if encoded.len() > maximum.div_ceil(3).saturating_mul(4) || encoded.len() % 4 != 0 {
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

// POSIX mode bits are stable, but libc exposes their constants with target-specific integer types.
#[cfg(unix)]
pub(crate) const FILE_TYPE_MASK: u32 = 0o170000;
#[cfg(unix)]
pub(crate) const DIRECTORY_FILE_TYPE: u32 = 0o040000;
#[cfg(unix)]
pub(crate) const REGULAR_FILE_TYPE: u32 = 0o100000;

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

#[cfg(test)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn store_append_receipt_for_transport_test(seed: u64) -> StoreAppendReceipt {
    let digest = format!("{seed:064x}");
    StoreAppendReceipt {
        journal_id: AUTHORITY_JOURNAL_ID.to_owned(),
        file_identity: FileIdentity {
            device: seed.to_string(),
            inode: seed.saturating_add(1).to_string(),
        },
        sequence: seed.to_string(),
        start_offset: seed.saturating_mul(10).to_string(),
        end_offset: seed.saturating_mul(10).saturating_add(1).to_string(),
        framed_length: "1".to_owned(),
        previous_head_digest: digest.clone(),
        payload_sha256: digest.clone(),
        frame_digest: digest.clone(),
        head_digest: digest,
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

pub struct VerifiedStoreDirectory {
    directory: File,
    identity: FileIdentity,
    path: PathBuf,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InventoryDirectoryRole {
    CommandBundles,
    IngressBodies,
    Quarantine,
}

#[cfg(test)]
impl InventoryDirectoryRole {
    fn wire_name(self) -> &'static str {
        match self {
            Self::CommandBundles => "CommandBundleDirectory",
            Self::IngressBodies => "IngressBodyDirectory",
            Self::Quarantine => "QuarantineDirectory",
        }
    }

    fn fixed_components(self) -> &'static [&'static str] {
        match self {
            Self::CommandBundles => &["command-bundles", "sha256"],
            Self::IngressBodies => &["ingress-bodies"],
            Self::Quarantine => &["quarantine"],
        }
    }

    fn per_file_cap(self) -> usize {
        match self {
            Self::CommandBundles => MAX_COMMAND_BUNDLE_BYTES,
            Self::IngressBodies => MAX_PROVIDER_BODY_BYTES,
            Self::Quarantine => MAX_COMMAND_BUNDLE_BYTES,
        }
    }
}

#[cfg(test)]
pub(crate) struct DescriptorDirectorySnapshot {
    exact_inventory: Value,
    content_scan_complete: bool,
}

#[cfg(test)]
impl DescriptorDirectorySnapshot {
    pub(crate) fn exact_inventory(&self) -> &Value {
        &self.exact_inventory
    }

    pub(crate) fn content_scan_complete(&self) -> bool {
        self.content_scan_complete
    }
}

#[cfg(test)]
pub(crate) struct VerifiedInventoryDirectory {
    role: InventoryDirectoryRole,
    root: File,
    root_identity: FileIdentity,
    parent: File,
    parent_identity: FileIdentity,
    parent_entry_name: Option<String>,
    entry_name: String,
    directory: File,
    identity: FileIdentity,
    expected_uid: u32,
    expected_gid: u32,
}

#[cfg(test)]
pub(crate) struct FixedInventoryDirectories {
    command_bundles: VerifiedInventoryDirectory,
    ingress_bodies: VerifiedInventoryDirectory,
    quarantine: VerifiedInventoryDirectory,
}

#[cfg(test)]
impl FixedInventoryDirectories {
    pub(crate) fn command_bundles(&self) -> &VerifiedInventoryDirectory {
        debug_assert_eq!(
            self.command_bundles.role,
            InventoryDirectoryRole::CommandBundles
        );
        &self.command_bundles
    }

    pub(crate) fn ingress_bodies(&self) -> &VerifiedInventoryDirectory {
        debug_assert_eq!(
            self.ingress_bodies.role,
            InventoryDirectoryRole::IngressBodies
        );
        &self.ingress_bodies
    }

    pub(crate) fn quarantine(&self) -> &VerifiedInventoryDirectory {
        debug_assert_eq!(self.quarantine.role, InventoryDirectoryRole::Quarantine);
        &self.quarantine
    }
}

pub(crate) struct DescriptorReplayFrame {
    payload: Vec<u8>,
    receipt: StoreAppendReceipt,
}

impl DescriptorReplayFrame {
    pub(crate) fn payload(&self) -> &[u8] {
        &self.payload
    }

    pub(crate) fn receipt(&self) -> &StoreAppendReceipt {
        &self.receipt
    }
}

pub(crate) struct DescriptorReplaySnapshot {
    journal_id: String,
    frames: Vec<DescriptorReplayFrame>,
    terminal_head: Value,
}

impl DescriptorReplaySnapshot {
    pub(crate) fn journal_id(&self) -> &str {
        &self.journal_id
    }

    pub(crate) fn frames(&self) -> &[DescriptorReplayFrame] {
        &self.frames
    }

    pub(crate) fn terminal_head(&self) -> &Value {
        &self.terminal_head
    }
}

impl VerifiedStoreDirectory {
    pub(crate) fn duplicate_descriptor(&self) -> Result<File, WireError> {
        let descriptor = self
            .directory
            .try_clone()
            .map_err(|source| error(format!("Store directory clone failed: {source}")))?;
        assert_cloexec(&descriptor, "Store directory clone")?;
        Ok(descriptor)
    }

    #[cfg(unix)]
    pub(crate) fn descriptor_identity(&self) -> (&str, &str) {
        (&self.identity.device, &self.identity.inode)
    }

    #[cfg(unix)]
    pub(crate) fn assert_live(&self) -> Result<(), WireError> {
        assert_cloexec(&self.directory, "Store directory")?;
        let retained = self
            .directory
            .metadata()
            .map_err(|source| error(format!("Store directory live fstat failed: {source}")))?;
        if retained.mode() & FILE_TYPE_MASK != DIRECTORY_FILE_TYPE
            || retained.dev().to_string() != self.identity.device
            || retained.ino().to_string() != self.identity.inode
        {
            return Err(error("retained Store directory identity drift"));
        }
        let path_bytes = CString::new(self.path.as_os_str().as_bytes())
            .map_err(|_| error("Store directory path contains NUL"))?;
        let descriptor = unsafe {
            libc::open(
                path_bytes.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if descriptor < 0 {
            return Err(error(format!(
                "Store enrolled path reopen failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let enrolled = unsafe { File::from_raw_fd(descriptor) };
        assert_cloexec(&enrolled, "Store enrolled directory")?;
        let metadata = enrolled
            .metadata()
            .map_err(|source| error(format!("Store enrolled path fstat failed: {source}")))?;
        if metadata.dev().to_string() != self.identity.device
            || metadata.ino().to_string() != self.identity.inode
        {
            return Err(error("Store enrolled path identity drift"));
        }
        Ok(())
    }

    #[cfg(unix)]
    pub fn open(path: &Path) -> Result<Self, WireError> {
        let path_bytes = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| error("Store directory path contains NUL"))?;
        let descriptor = unsafe {
            libc::open(
                path_bytes.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if descriptor < 0 {
            return Err(error(format!(
                "secure Store directory open failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let directory = unsafe { File::from_raw_fd(descriptor) };
        assert_cloexec(&directory, "Store directory")?;
        let metadata = directory
            .metadata()
            .map_err(|source| error(format!("Store directory fstat failed: {source}")))?;
        if metadata.mode() & FILE_TYPE_MASK != DIRECTORY_FILE_TYPE {
            return Err(error("Store parent descriptor is not a directory"));
        }
        Ok(Self {
            identity: FileIdentity {
                device: metadata.dev().to_string(),
                inode: metadata.ino().to_string(),
            },
            directory,
            path: path.to_owned(),
        })
    }

    #[cfg(all(test, unix))]
    pub(crate) fn open_fixed_inventory_directories_for_test(
        &self,
        expected_uid: u32,
        expected_gid: u32,
    ) -> Result<FixedInventoryDirectories, WireError> {
        Ok(FixedInventoryDirectories {
            command_bundles: VerifiedInventoryDirectory::open_fixed_for_test(
                self,
                InventoryDirectoryRole::CommandBundles,
                expected_uid,
                expected_gid,
            )?,
            ingress_bodies: VerifiedInventoryDirectory::open_fixed_for_test(
                self,
                InventoryDirectoryRole::IngressBodies,
                expected_uid,
                expected_gid,
            )?,
            quarantine: VerifiedInventoryDirectory::open_fixed_for_test(
                self,
                InventoryDirectoryRole::Quarantine,
                expected_uid,
                expected_gid,
            )?,
        })
    }

    #[cfg(unix)]
    pub fn open_journal(
        &self,
        journal_id: &str,
    ) -> Result<(NativeStoreJournal, Vec<StoreAppendReceipt>), WireError> {
        if !allowed_journal(journal_id) {
            return Err(error("journal ID is not in the native v3 allowlist"));
        }
        let before = self
            .directory
            .metadata()
            .map_err(|source| error(format!("Store parent pre-open fstat failed: {source}")))?;
        if before.dev().to_string() != self.identity.device
            || before.ino().to_string() != self.identity.inode
        {
            return Err(error("Store parent directory identity drift"));
        }
        let entry = journal_id;
        let name = CString::new(entry).map_err(|_| error("Store journal entry contains NUL"))?;
        let existing = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        let (descriptor, created) = if existing >= 0 {
            (existing, false)
        } else {
            let source = std::io::Error::last_os_error();
            if source.raw_os_error() != Some(libc::ENOENT) {
                return Err(error(format!(
                    "secure Store journal openat failed: {source}"
                )));
            }
            let created = unsafe {
                libc::openat(
                    self.directory.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDWR
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC
                        | libc::O_CREAT
                        | libc::O_EXCL,
                    0o640,
                )
            };
            if created < 0 {
                return Err(error(format!(
                    "secure Store journal create failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            (created, true)
        };
        let file = unsafe { File::from_raw_fd(descriptor) };
        if created {
            let result = unsafe { libc::fchmod(file.as_raw_fd(), 0o640) };
            if result != 0 {
                return Err(error(format!(
                    "Store journal fchmod failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
        }
        assert_cloexec(&file, "Store journal")?;
        validate_store_file(&file)?;
        if created {
            file.sync_all()
                .map_err(|source| error(format!("new Store journal fsync failed: {source}")))?;
            self.directory.sync_all().map_err(|source| {
                error(format!("Store parent directory fsync failed: {source}"))
            })?;
            validate_store_file(&file)?;
        }
        let after = self
            .directory
            .metadata()
            .map_err(|source| error(format!("Store parent post-open fstat failed: {source}")))?;
        if after.dev().to_string() != self.identity.device
            || after.ino().to_string() != self.identity.inode
        {
            return Err(error("Store parent directory identity changed during open"));
        }
        let parent = self
            .directory
            .try_clone()
            .map_err(|source| error(format!("Store parent descriptor clone failed: {source}")))?;
        NativeStoreJournal::open_verified(
            VerifiedStoreDescriptor {
                file,
                parent,
                parent_identity: self.identity.clone(),
                entry_name: entry.to_owned(),
            },
            journal_id,
        )
    }
}

#[cfg(all(test, unix))]
fn inventory_identity(metadata: &Metadata) -> FileIdentity {
    FileIdentity {
        device: metadata.dev().to_string(),
        inode: metadata.ino().to_string(),
    }
}

#[cfg(all(test, unix))]
fn validate_inventory_directory_metadata(
    metadata: &Metadata,
    expected_uid: u32,
    expected_gid: u32,
    label: &str,
) -> Result<(), WireError> {
    if metadata.mode() & FILE_TYPE_MASK != DIRECTORY_FILE_TYPE
        || metadata.mode() & 0o777 != 0o750
        || metadata.uid() != expected_uid
        || metadata.gid() != expected_gid
    {
        return Err(error(format!(
            "{label} type, mode, or owner does not match the enrolled inventory role"
        )));
    }
    Ok(())
}

#[cfg(all(test, unix))]
fn open_inventory_directory_at(parent: &File, entry: &str) -> Result<File, WireError> {
    let name = CString::new(entry).map_err(|_| error("fixed inventory child contains NUL"))?;
    let descriptor = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if descriptor < 0 {
        return Err(error(format!(
            "fixed inventory child openat failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let directory = unsafe { File::from_raw_fd(descriptor) };
    assert_cloexec(&directory, "fixed inventory directory")?;
    Ok(directory)
}

#[cfg(all(test, unix))]
fn assert_inventory_child_binding(
    parent: &File,
    entry: &str,
    expected: &FileIdentity,
) -> Result<(), WireError> {
    let name = CString::new(entry).map_err(|_| error("fixed inventory child contains NUL"))?;
    let mut status: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            &mut status,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(error(format!(
            "fixed inventory child fstatat failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if status.st_mode & libc::S_IFMT != libc::S_IFDIR
        || status.st_dev.to_string() != expected.device
        || status.st_ino.to_string() != expected.inode
    {
        return Err(error("fixed inventory child identity or type drift"));
    }
    Ok(())
}

#[cfg(all(test, unix))]
fn set_errno(value: libc::c_int) {
    #[cfg(target_os = "linux")]
    unsafe {
        *libc::__errno_location() = value;
    }
    #[cfg(target_os = "macos")]
    unsafe {
        *libc::__error() = value;
    }
}

#[cfg(all(test, target_os = "linux"))]
fn current_errno() -> libc::c_int {
    unsafe { *libc::__errno_location() }
}

#[cfg(all(test, target_os = "macos"))]
fn current_errno() -> libc::c_int {
    unsafe { *libc::__error() }
}

#[cfg(test)]
impl VerifiedInventoryDirectory {
    #[cfg(all(test, unix))]
    fn open_fixed_for_test(
        store: &VerifiedStoreDirectory,
        role: InventoryDirectoryRole,
        expected_uid: u32,
        expected_gid: u32,
    ) -> Result<Self, WireError> {
        let root_metadata = store
            .directory
            .metadata()
            .map_err(|source| error(format!("Store root fstat failed: {source}")))?;
        validate_inventory_directory_metadata(
            &root_metadata,
            expected_uid,
            expected_gid,
            "Store root",
        )?;
        if inventory_identity(&root_metadata) != store.identity {
            return Err(error(
                "Store root identity drift before inventory enrollment",
            ));
        }
        let components = role.fixed_components();
        let root = store
            .directory
            .try_clone()
            .map_err(|source| error(format!("Store root descriptor clone failed: {source}")))?;
        let (parent, parent_identity, parent_entry_name, entry_name, directory) =
            if components.len() == 2 {
                let parent = open_inventory_directory_at(&store.directory, components[0])?;
                let parent_metadata = parent
                    .metadata()
                    .map_err(|source| error(format!("inventory parent fstat failed: {source}")))?;
                validate_inventory_directory_metadata(
                    &parent_metadata,
                    expected_uid,
                    expected_gid,
                    "inventory parent",
                )?;
                let parent_identity = inventory_identity(&parent_metadata);
                assert_inventory_child_binding(&store.directory, components[0], &parent_identity)?;
                let directory = open_inventory_directory_at(&parent, components[1])?;
                (
                    parent,
                    parent_identity,
                    Some(components[0].to_owned()),
                    components[1].to_owned(),
                    directory,
                )
            } else {
                let parent = store.directory.try_clone().map_err(|source| {
                    error(format!(
                        "inventory parent descriptor clone failed: {source}"
                    ))
                })?;
                let directory = open_inventory_directory_at(&parent, components[0])?;
                (
                    parent,
                    store.identity.clone(),
                    None,
                    components[0].to_owned(),
                    directory,
                )
            };
        let metadata = directory
            .metadata()
            .map_err(|source| error(format!("fixed inventory directory fstat failed: {source}")))?;
        validate_inventory_directory_metadata(
            &metadata,
            expected_uid,
            expected_gid,
            role.wire_name(),
        )?;
        let identity = inventory_identity(&metadata);
        assert_inventory_child_binding(&parent, &entry_name, &identity)?;
        Ok(Self {
            role,
            root,
            root_identity: store.identity.clone(),
            parent,
            parent_identity,
            parent_entry_name,
            entry_name,
            directory,
            identity,
            expected_uid,
            expected_gid,
        })
    }

    #[cfg(unix)]
    fn validate_chain(
        &self,
    ) -> Result<(MetadataSnapshot, MetadataSnapshot, MetadataSnapshot), WireError> {
        let components = self.role.fixed_components();
        if components.last().copied() != Some(self.entry_name.as_str())
            || self.parent_entry_name.as_deref()
                != components
                    .first()
                    .copied()
                    .filter(|_| components.len() == 2)
        {
            return Err(error("inventory role and fixed child binding drift"));
        }
        let root = self
            .root
            .metadata()
            .map_err(|source| error(format!("inventory Store-root fstat failed: {source}")))?;
        validate_inventory_directory_metadata(
            &root,
            self.expected_uid,
            self.expected_gid,
            "inventory Store root",
        )?;
        if inventory_identity(&root) != self.root_identity {
            return Err(error("inventory Store-root identity drift"));
        }
        let parent = self
            .parent
            .metadata()
            .map_err(|source| error(format!("inventory parent fstat failed: {source}")))?;
        validate_inventory_directory_metadata(
            &parent,
            self.expected_uid,
            self.expected_gid,
            "inventory parent",
        )?;
        if inventory_identity(&parent) != self.parent_identity {
            return Err(error("inventory parent identity drift"));
        }
        if let Some(parent_entry_name) = &self.parent_entry_name {
            assert_inventory_child_binding(&self.root, parent_entry_name, &self.parent_identity)?;
        }
        assert_inventory_child_binding(&self.parent, &self.entry_name, &self.identity)?;
        let directory = self
            .directory
            .metadata()
            .map_err(|source| error(format!("inventory directory fstat failed: {source}")))?;
        validate_inventory_directory_metadata(
            &directory,
            self.expected_uid,
            self.expected_gid,
            self.role.wire_name(),
        )?;
        if inventory_identity(&directory) != self.identity {
            return Err(error("inventory directory identity drift"));
        }
        Ok((snapshot(&root), snapshot(&parent), snapshot(&directory)))
    }

    #[cfg(unix)]
    pub(crate) fn snapshot(&self) -> Result<DescriptorDirectorySnapshot, WireError> {
        let before = self.validate_chain()?;
        let mut filesystem: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatvfs(self.directory.as_raw_fd(), &mut filesystem) } != 0 {
            return Err(error(format!(
                "inventory fstatvfs failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let allocation_unit = filesystem.f_frsize as u64;
        if allocation_unit == 0 || !allocation_unit.is_multiple_of(512) {
            return Err(error("inventory allocation unit is invalid"));
        }
        let duplicate =
            unsafe { libc::fcntl(self.directory.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if duplicate < 0 {
            return Err(error(format!(
                "inventory descriptor duplication failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let stream = unsafe { libc::fdopendir(duplicate) };
        if stream.is_null() {
            unsafe { libc::close(duplicate) };
            return Err(error(format!(
                "inventory fdopendir failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        struct DirectoryStream(*mut libc::DIR);
        impl Drop for DirectoryStream {
            fn drop(&mut self) {
                unsafe { libc::closedir(self.0) };
            }
        }
        let stream = DirectoryStream(stream);
        unsafe { libc::rewinddir(stream.0) };
        let mut entries = Vec::new();
        loop {
            set_errno(0);
            let entry = unsafe { libc::readdir(stream.0) };
            if entry.is_null() {
                let errno = current_errno();
                if errno != 0 {
                    return Err(error(format!(
                        "inventory readdir failed with errno {errno}"
                    )));
                }
                break;
            }
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            let name_bytes = name.to_bytes();
            if name_bytes == b"." || name_bytes == b".." {
                continue;
            }
            let entry_name = std::str::from_utf8(name_bytes)
                .map_err(|_| error("inventory entry name is not UTF-8"))?;
            if entry_name.is_empty()
                || entry_name.contains('/')
                || entry_name.contains('\\')
                || entry_name.chars().any(char::is_control)
            {
                return Err(error("inventory entry name is invalid"));
            }
            let mut status: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    self.directory.as_raw_fd(),
                    name.as_ptr(),
                    &mut status,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                return Err(error(format!(
                    "inventory entry fstatat failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            if status.st_mode & libc::S_IFMT != libc::S_IFREG {
                return Err(error("inventory entry is not a regular file"));
            }
            let descriptor = unsafe {
                libc::openat(
                    self.directory.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if descriptor < 0 {
                return Err(error(format!(
                    "inventory entry openat failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            let mut file = unsafe { File::from_raw_fd(descriptor) };
            let file_metadata = file
                .metadata()
                .map_err(|source| error(format!("inventory entry fstat failed: {source}")))?;
            let file_before = snapshot(&file_metadata);
            if file_before.device != status.st_dev as u64
                || file_before.inode != status.st_ino as u64
                || file_metadata.mode() & FILE_TYPE_MASK != REGULAR_FILE_TYPE
                || file_metadata.mode() & 0o777 != 0o640
                || file_metadata.nlink() != 1
                || file_metadata.uid() != self.expected_uid
                || file_metadata.gid() != self.expected_gid
            {
                return Err(error(
                    "inventory entry identity, mode, owner, or link drift",
                ));
            }
            let cap = self.role.per_file_cap();
            if file_metadata.len() > cap as u64 {
                return Err(error(format!(
                    "{} entry exceeds its reviewed per-file cap",
                    self.role.wire_name()
                )));
            }
            file.seek(SeekFrom::Start(0))
                .map_err(|source| error(format!("inventory entry seek failed: {source}")))?;
            let mut digest = Sha256::new();
            let mut scanned = 0_usize;
            let mut buffer = [0_u8; 64 * 1024];
            loop {
                let read = file.read(&mut buffer).map_err(|source| {
                    error(format!("inventory entry streaming read failed: {source}"))
                })?;
                if read == 0 {
                    break;
                }
                scanned = scanned
                    .checked_add(read)
                    .ok_or_else(|| error("inventory entry scanned byte count overflow"))?;
                if scanned > cap {
                    return Err(error(format!(
                        "{} entry exceeded its reviewed cap during streaming read",
                        self.role.wire_name()
                    )));
                }
                digest.update(&buffer[..read]);
            }
            let file_after_metadata = file.metadata().map_err(|source| {
                error(format!("inventory entry post-read fstat failed: {source}"))
            })?;
            if file_before != snapshot(&file_after_metadata)
                || scanned as u64 != file_metadata.len()
            {
                return Err(error("inventory entry partial read or metadata drift"));
            }
            let mut final_status: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    self.directory.as_raw_fd(),
                    name.as_ptr(),
                    &mut final_status,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
                || final_status.st_dev as u64 != file_before.device
                || final_status.st_ino as u64 != file_before.inode
            {
                return Err(error("inventory entry replacement detected during scan"));
            }
            entries.push(json!({
                "directoryRole": self.role.wire_name(),
                "relPath": entry_name,
                "metadata": metadata_inventory_value(&file_after_metadata, allocation_unit)?,
                "contentSha256": hex::encode(digest.finalize()),
                "byteLength": scanned.to_string(),
            }));
        }
        entries.sort_by(|left, right| left["relPath"].as_str().cmp(&right["relPath"].as_str()));
        let after = self.validate_chain()?;
        if before != after {
            return Err(error(
                "inventory directory or parent metadata drift during snapshot",
            ));
        }
        Ok(DescriptorDirectorySnapshot {
            exact_inventory: json!({
                "directoryRole": self.role.wire_name(),
                "directory": metadata_inventory_value(
                    &self.directory.metadata().map_err(|source| error(format!("inventory final fstat failed: {source}")))?,
                    allocation_unit,
                )?,
                "entries": entries,
            }),
            content_scan_complete: false,
        })
    }
}

struct VerifiedStoreDescriptor {
    file: File,
    parent: File,
    parent_identity: FileIdentity,
    entry_name: String,
}

#[cfg(unix)]
fn assert_cloexec(file: &File, label: &str) -> Result<(), WireError> {
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
    if flags < 0 {
        return Err(error(format!(
            "{label} F_GETFD failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if flags & libc::FD_CLOEXEC == 0 {
        return Err(error(format!("{label} lacks FD_CLOEXEC")));
    }
    Ok(())
}
#[cfg(all(test, unix))]
fn metadata_inventory_value(metadata: &Metadata, allocation_unit: u64) -> Result<Value, WireError> {
    let modified_seconds = u64::try_from(metadata.mtime())
        .map_err(|_| error("inventory mtime precedes the Unix epoch"))?;
    let modified_nanoseconds = u64::try_from(metadata.mtime_nsec())
        .map_err(|_| error("inventory mtime nanoseconds are negative"))?;
    let changed_seconds = u64::try_from(metadata.ctime())
        .map_err(|_| error("inventory ctime precedes the Unix epoch"))?;
    let changed_nanoseconds = u64::try_from(metadata.ctime_nsec())
        .map_err(|_| error("inventory ctime nanoseconds are negative"))?;
    let mtime_ns = modified_seconds
        .checked_mul(1_000_000_000)
        .and_then(|value| value.checked_add(modified_nanoseconds))
        .ok_or_else(|| error("inventory mtime nanoseconds overflow"))?;
    let ctime_ns = changed_seconds
        .checked_mul(1_000_000_000)
        .and_then(|value| value.checked_add(changed_nanoseconds))
        .ok_or_else(|| error("inventory ctime nanoseconds overflow"))?;
    Ok(json!({
        "device": metadata.dev().to_string(),
        "inode": metadata.ino().to_string(),
        "size": metadata.len().to_string(),
        "mtimeNs": mtime_ns.to_string(),
        "ctimeNs": ctime_ns.to_string(),
        "nlink": metadata.nlink().to_string(),
        "blocks": metadata.blocks().to_string(),
        "mode": metadata.mode().to_string(),
        "allocationUnit": allocation_unit.to_string(),
    }))
}

#[cfg(unix)]
fn validate_store_file(file: &File) -> Result<MetadataSnapshot, WireError> {
    let metadata = file
        .metadata()
        .map_err(|source| error(format!("Store journal fstat failed: {source}")))?;
    if metadata.mode() & FILE_TYPE_MASK != REGULAR_FILE_TYPE {
        return Err(error("Store journal is not a regular file"));
    }
    if metadata.nlink() != 1 {
        return Err(error("Store journal link count is not one"));
    }
    if metadata.mode() & 0o777 != 0o640 {
        return Err(error("Store journal mode is not exactly 0640"));
    }
    assert_cloexec(file, "Store journal")?;
    Ok(snapshot(&metadata))
}

pub struct NativeStoreJournal {
    file: File,
    parent: File,
    parent_identity: FileIdentity,
    entry_name: String,
    journal_id: String,
    next_sequence: u64,
    previous_head_digest: String,
    end_offset: u64,
    identity: FileIdentity,
    poisoned: bool,
}

impl NativeStoreJournal {
    fn open_verified(
        descriptor: VerifiedStoreDescriptor,
        journal_id: &str,
    ) -> Result<(Self, Vec<StoreAppendReceipt>), WireError> {
        let VerifiedStoreDescriptor {
            mut file,
            parent,
            parent_identity,
            entry_name,
        } = descriptor;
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
                parent,
                parent_identity,
                entry_name,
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

    #[cfg(unix)]
    fn validate_verified_descriptor(&self) -> Result<MetadataSnapshot, WireError> {
        let parent = self
            .parent
            .metadata()
            .map_err(|source| error(format!("Store parent fstat failed: {source}")))?;
        if parent.dev().to_string() != self.parent_identity.device
            || parent.ino().to_string() != self.parent_identity.inode
        {
            return Err(error("Store parent identity drift"));
        }
        let name = CString::new(self.entry_name.as_str())
            .map_err(|_| error("Store entry contains NUL"))?;
        let descriptor = unsafe {
            libc::openat(
                self.parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if descriptor < 0 {
            return Err(error(format!(
                "Store enrolled entry reopen failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let enrolled = unsafe { File::from_raw_fd(descriptor) };
        let enrolled_metadata = validate_store_file(&enrolled)?;
        let live = validate_store_file(&self.file)?;
        if enrolled_metadata.device != live.device || enrolled_metadata.inode != live.inode {
            return Err(error("Store enrolled entry identity drift"));
        }
        Ok(live)
    }

    fn preview(&self, payload: &[u8]) -> Result<UnbrandedAppendPreview, WireError> {
        self.validate_verified_descriptor()?;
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
        self.append_preview(preview)
    }

    fn append_preview(
        &mut self,
        preview: UnbrandedAppendPreview,
    ) -> Result<StoreAppendReceipt, WireError> {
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

    #[cfg(feature = "aimock-v3-corpus")]
    pub fn append_and_sync_observing_preview_for_corpus(
        &mut self,
        payload: &[u8],
    ) -> Result<(CorpusObservedPreview, StoreAppendReceipt), WireError> {
        if self.poisoned {
            return Err(error("journal writer is poisoned"));
        }
        let preview = self.preview(payload)?;
        let observed = CorpusObservedPreview {
            coordinates: json!({"journalId":preview.predicted.journal_id,"fileIdentity":{"device":preview.predicted.file_identity.device,"inode":preview.predicted.file_identity.inode},"sequence":preview.predicted.sequence,"startOffset":preview.predicted.start_offset,"endOffset":preview.predicted.end_offset,"framedLength":preview.predicted.framed_length,"previousHeadDigest":preview.predicted.previous_head_digest,"payloadSha256":preview.predicted.payload_sha256,"frameDigest":preview.predicted.frame_digest,"headDigest":preview.predicted.head_digest}),
        };
        let receipt = self.append_preview(preview)?;
        Ok((observed, receipt))
    }

    #[cfg(feature = "aimock-v3-corpus")]
    pub fn descriptor_cloexec_is_live_for_testing(&self) -> bool {
        assert_cloexec(&self.file, "Store journal").is_ok()
            && assert_cloexec(&self.parent, "Store directory").is_ok()
    }

    pub fn descriptor_identity(&self) -> (&str, &str) {
        (&self.identity.device, &self.identity.inode)
    }

    pub(crate) fn descriptor_replay_snapshot(
        &mut self,
    ) -> Result<DescriptorReplaySnapshot, WireError> {
        let before = self.validate_verified_descriptor()?;
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|source| error(format!("descriptor replay snapshot seek failed: {source}")))?;
        let mut bytes = Vec::new();
        self.file
            .read_to_end(&mut bytes)
            .map_err(|source| error(format!("descriptor replay snapshot read failed: {source}")))?;
        let after = self.validate_verified_descriptor()?;
        if before != after || after.length != bytes.len() as u64 || after.length != self.end_offset
        {
            return Err(error(
                "descriptor replay snapshot bytes, metadata, or enrolled length drift",
            ));
        }
        let receipts = replay_bytes(&bytes, &self.journal_id, &self.identity)?;
        if receipts.len() as u64 + 1 != self.next_sequence
            || receipts
                .last()
                .map_or(ZERO_SHA256, StoreAppendReceipt::head_digest)
                != self.previous_head_digest
        {
            return Err(error("descriptor replay snapshot writer state drift"));
        }
        let mut frames = Vec::with_capacity(receipts.len());
        for receipt in receipts {
            let start =
                canonical_u64(receipt.start_offset(), "snapshot startOffset", false)? as usize;
            let end = canonical_u64(receipt.end_offset(), "snapshot endOffset", false)? as usize;
            let frame: Value = serde_json::from_slice(
                bytes
                    .get(
                        start
                            ..end
                                .checked_sub(1)
                                .ok_or_else(|| error("empty snapshot frame"))?,
                    )
                    .ok_or_else(|| error("snapshot frame offsets exceed descriptor bytes"))?,
            )
            .map_err(|source| error(format!("snapshot frame JSON failed: {source}")))?;
            let payload = decode_base64(
                frame
                    .get("payloadBase64")
                    .ok_or_else(|| error("snapshot frame lacks payloadBase64"))?,
                "snapshot payloadBase64",
                MAX_TRANSACTION_FRAME_BYTES,
            )?;
            if sha256_hex(&payload) != receipt.payload_sha256() {
                return Err(error("snapshot payload/receipt digest drift"));
            }
            frames.push(DescriptorReplayFrame { payload, receipt });
        }
        self.file.seek(SeekFrom::End(0)).map_err(|source| {
            error(format!(
                "descriptor replay snapshot end seek failed: {source}"
            ))
        })?;
        let terminal_head = if let Some(frame) = frames.last() {
            let receipt = frame.receipt();
            json!({
                "schemaVersion": "chaos.aimock-journal-head-binding/v1",
                "tag": "JournalHeadBinding",
                "journalId": receipt.journal_id(),
                "fileIdentity": {"device": receipt.device(), "inode": receipt.inode()},
                "sequence": receipt.sequence(),
                "endOffset": receipt.end_offset(),
                "headDigest": receipt.head_digest(),
            })
        } else {
            json!({
                "schemaVersion": "chaos.aimock-journal-head-binding/v1",
                "tag": "JournalHeadBinding",
                "journalId": self.journal_id,
                "fileIdentity": {"device": self.identity.device, "inode": self.identity.inode},
                "sequence": "0",
                "endOffset": "0",
                "headDigest": ZERO_SHA256,
            })
        };
        Ok(DescriptorReplaySnapshot {
            journal_id: self.journal_id.clone(),
            frames,
            terminal_head,
        })
    }

    pub(crate) fn assert_live_at_head(
        &self,
        expected: Option<&StoreAppendReceipt>,
    ) -> Result<(), WireError> {
        if self.poisoned {
            return Err(error("journal writer is poisoned"));
        }
        assert_cloexec(&self.file, "Store journal")?;
        assert_cloexec(&self.parent, "Store directory")?;
        let before = self.validate_verified_descriptor()?;
        let mut descriptor = self
            .file
            .try_clone()
            .map_err(|source| error(format!("journal live descriptor clone failed: {source}")))?;
        descriptor
            .seek(SeekFrom::Start(0))
            .map_err(|source| error(format!("journal live replay seek failed: {source}")))?;
        let mut bytes = Vec::new();
        descriptor
            .read_to_end(&mut bytes)
            .map_err(|source| error(format!("journal live replay read failed: {source}")))?;
        let after = self.validate_verified_descriptor()?;
        if before != after
            || before.length != bytes.len() as u64
            || before.length != self.end_offset
        {
            return Err(error("journal live descriptor metadata drift"));
        }
        let replay = replay_bytes(&bytes, &self.journal_id, &self.identity)?;
        let observed = replay.last();
        if observed != expected {
            return Err(error("journal live replay head differs from retained cut"));
        }
        let expected_sequence = observed
            .map(|receipt| canonical_u64(&receipt.sequence, "receipt sequence", true))
            .transpose()?
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| error("journal sequence overflow"))?;
        let expected_head = observed.map_or(ZERO_SHA256, |receipt| receipt.head_digest.as_str());
        if self.next_sequence != expected_sequence || self.previous_head_digest != expected_head {
            return Err(error("journal writer state differs from live replay head"));
        }
        Ok(())
    }
}
#[cfg(feature = "aimock-v3-corpus")]
pub struct CorpusObservedPreview {
    coordinates: Value,
}
#[cfg(feature = "aimock-v3-corpus")]
impl CorpusObservedPreview {
    pub fn inspect_for_corpus(&self) -> &Value {
        &self.coordinates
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
        pub enum V3Schema {
            $( $variant ),+
        }

        impl V3Schema {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            pub const fn version(self) -> &'static str {
                match self {
                    $( Self::$variant => $value ),+
                }
            }

            pub fn from_version(value: &str) -> Option<Self> {
                Self::ALL
                    .iter()
                    .copied()
                    .find(|schema| schema.version() == value)
            }
        }
    };
}

v3_schemas! {
    NativeStoreFrame => "chaos.native-store-frame/v3",
    ActionIdentity => "chaos.action-identity/v3",
    SignedControlEnvelope => "chaos.signed-control-envelope/v3",
    AimockWitness => "chaos.aimock-witness/v3",
    AimockFreshnessLease => "chaos.aimock-freshness-lease/v3",
    ControlRequest => "chaos.aimock-control-request/v3",
    CommandBundle => "chaos.aimock-command-bundle/v3",
    ReceiptFreeCommandResult => "chaos.aimock-receipt-free-command-result/v1",
    CommandRecord => "chaos.aimock-command-record/v3",
    ReceiverAttestation => "chaos.aimock-receiver-attestation/v3",
    CommandApplied => "chaos.aimock-command-applied/v3",
    CommandPrepared => "chaos.aimock-command-prepared/v1",
    CommandPreparationAbandoned => "chaos.aimock-command-preparation-abandoned/v1",
    CommandCommitted => "chaos.aimock-command-committed/v3",
    AttestationStored => "chaos.aimock-attestation-stored/v3",
    CommandRejected => "chaos.aimock-command-rejected/v3",
    SingleSignerEnvelope => "chaos.aimock-single-signer-envelope/v1",
    DualSignerEnvelope => "chaos.aimock-dual-signer-envelope/v1",
    AuthorityBootstrap => "chaos.aimock-authority-bootstrap/v1",
    PreLockSessionHello => "chaos.aimock-pre-lock-session-hello/v1",
    PublicAuthorityInputs => "chaos.aimock-public-authority-inputs/v1",
    ReceiverKeyPublication => "chaos.aimock-receiver-key-publication/v1",
    ReceiverEnrollment => "chaos.aimock-receiver-enrollment/v1",
    ProcessActivation => "chaos.aimock-process-activation/v1",
    FreshnessHead => "chaos.aimock-freshness-head/v1",
    VolumeEnrollmentHead => "chaos.aimock-volume-enrollment-head/v1",
    StoreReplayHeadReceipt => "chaos.aimock-store-replay-head-receipt/v1",
    StoreReplayHeadAttestation => "chaos.aimock-store-replay-head-attestation/v1",
    ReceiverSupersession => "chaos.aimock-receiver-supersession/v1",
    Revocation => "chaos.aimock-revocation/v1",
    NoPriorEnrollment => "chaos.aimock-no-prior-enrollment/v1",
    AuthorityReadiness => "chaos.aimock-authority-readiness/v1",
    AuthorityRecord => "chaos.aimock-authority-record/v1",
    ClientDeathEnvelope => "chaos.aimock-client-death-envelope/v1",
    ClientDeathEnvelopeSigned => "chaos.aimock-client-death-envelope-signed/v1",
    DeathProof => "chaos.aimock-death-proof/v1",
    ClientDeathAttested => "chaos.aimock-client-death-attested/v1",
    ClientReplacementEligibility => "chaos.aimock-client-replacement-eligibility/v1",
    Matched => "chaos.aimock-matched/v3",
    HandlerEntered => "chaos.aimock-handler-entered/v3",
    Held => "chaos.aimock-held/v3",
    HandlerClosed => "chaos.aimock-handler-closed/v3",
    EpisodeBoundary => "chaos.aimock-episode-boundary/v3",
    DeliveryStarted => "chaos.aimock-delivery-started/v3",
    ResponseFlushed => "chaos.aimock-response-flushed/v3",
    Delivered => "chaos.aimock-delivered/v3",
    Aborted => "chaos.aimock-aborted/v3",
    Abandoned => "chaos.aimock-abandoned/v3",
    DeliveryAmbiguous => "chaos.aimock-delivery-ambiguous/v3",
    IngressAuditReference => "chaos.aimock-ingress-audit-reference/v1",
    IngressEpisodeReference => "chaos.aimock-ingress-episode-reference/v1",
    DeliveryEvidence => "chaos.aimock-delivery-evidence/v1",
    InspectRequest => "chaos.aimock-inspect-request/v1",
    LookupDuplicateRequest => "chaos.aimock-lookup-duplicate/v1",
    AcceptControlCommandRequest => "chaos.aimock-accept-control-command/v1",
    ProviderIngressRequest => "chaos.aimock-provider-ingress/v1",
    BeginDeliveryRequest => "chaos.aimock-begin-delivery/v1",
    CompleteDeliveryRequest => "chaos.aimock-complete-delivery/v1",
    CloseClientRequest => "chaos.aimock-close-client/v1",
    InspectResponse => "chaos.aimock-inspect-response/v1",
    LookupDuplicateResponse => "chaos.aimock-lookup-duplicate-response/v1",
    AcceptControlCommandResponse => "chaos.aimock-accept-control-command-response/v1",
    ProviderIngressResponse => "chaos.aimock-provider-ingress-response/v1",
    BeginDeliveryResponse => "chaos.aimock-begin-delivery-response/v1",
    CompleteDeliveryResponse => "chaos.aimock-complete-delivery-response/v1",
    CloseClientResponse => "chaos.aimock-close-client-response/v1",
    RunnerEvent => "chaos.aimock-runner-event/v1",
    HistoricalRecoveryReconciled => "chaos.aimock-historical-recovery-reconciled/v1",
    RecoveryPlan => "chaos.aimock-recovery-plan/v1",
    RepairIntent => "chaos.aimock-repair-intent/v1",
    RepairCompletion => "chaos.aimock-repair-completion/v1",
    RecoveryInventory => "chaos.aimock-recovery-inventory/v1",
    SafePrefixRecoveryCompleted => "chaos.aimock-safe-prefix-recovery-completed/v1",
    ProductionActualStoreCorpus => "chaos.aimock-production-actual-store-corpus/v1",
    NormalizedStoreCorpus => "chaos.test-only.aimock-normalized-store-corpus/v1",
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
fn recovery_predecessor_class(kind: &str) -> Result<&'static str, WireError> {
    let catalog = schema_catalog()?;
    catalog["recoverySemanticClassifications"]
        .as_array()
        .ok_or_else(|| error("generated recovery semantic classifications are absent"))?
        .iter()
        .find(|entry| entry["kind"].as_str() == Some(kind))
        .and_then(|entry| entry["predecessorClass"].as_str())
        .ok_or_else(|| error("recovery kind is absent from generated semantic classifications"))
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
            if object.contains_key("authorityReceipt")
                && object.contains_key("authorityHead")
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
                    && expected_inner_schema(object, key)?.is_some()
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
fn registered_domain_value_digest(id: &str, value: &Value) -> Result<String, WireError> {
    let (domain, length_encoding) = generated_domain_separation(id)?;
    let bytes = canonical_value(value).into_bytes();
    match length_encoding {
        "U32BE" => domain_payload_digest_for_parity(domain, &bytes),
        "U64BE" => {
            let mut preimage = Vec::with_capacity(domain.len() + 1 + 8 + bytes.len());
            preimage.extend_from_slice(domain.as_bytes());
            preimage.push(0);
            preimage.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            preimage.extend_from_slice(&bytes);
            Ok(sha256_hex(&preimage))
        }
        _ => Err(error("generated v3 domain length encoding is unknown")),
    }
}
fn assert_domain_value_digest(
    value: &Value,
    domain_id: &str,
    expected: &Value,
    label: &str,
) -> Result<(), WireError> {
    let digest = registered_domain_value_digest(domain_id, value)?;
    if expected.as_str() != Some(&digest) {
        return Err(error(format!("{label} domain digest drift")));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreRecoveryInventoryCategoryForParity {
    ImmutableBundles,
    IngressBodies,
    HandlerClosures,
    EpisodeBoundaries,
}
impl PreRecoveryInventoryCategoryForParity {
    pub const fn value(self) -> &'static str {
        match self {
            Self::ImmutableBundles => "ImmutableBundles",
            Self::IngressBodies => "IngressBodies",
            Self::HandlerClosures => "HandlerClosures",
            Self::EpisodeBoundaries => "EpisodeBoundaries",
        }
    }
    fn tag(self) -> &'static str {
        match self {
            Self::ImmutableBundles => "PreRecoveryImmutableBundlesInventoryRootPreimage",
            Self::IngressBodies => "PreRecoveryIngressBodiesInventoryRootPreimage",
            Self::HandlerClosures => "PreRecoveryHandlerClosuresInventoryRootPreimage",
            Self::EpisodeBoundaries => "PreRecoveryEpisodeBoundariesInventoryRootPreimage",
        }
    }
    fn from_value(value: &str) -> Option<Self> {
        match value {
            "ImmutableBundles" => Some(Self::ImmutableBundles),
            "IngressBodies" => Some(Self::IngressBodies),
            "HandlerClosures" => Some(Self::HandlerClosures),
            "EpisodeBoundaries" => Some(Self::EpisodeBoundaries),
            _ => None,
        }
    }
    fn expected_journal(self) -> Option<&'static str> {
        match self {
            Self::HandlerClosures => Some(AUDIT_JOURNAL_ID),
            Self::EpisodeBoundaries => Some(EPISODE_JOURNAL_ID),
            _ => None,
        }
    }
}

pub struct PreRecoveryInventoryScopeForParity<'a> {
    pub volume_generation: &'a str,
    pub volume_enrollment_head_digest: &'a str,
    pub pre_recovery_heads: &'a [Value; 3],
}
#[derive(Clone, Copy, Debug)]
pub struct PreRecoveryPhysicalInventoryObservationForParity<'a> {
    pub rel_path: &'a [u8],
    pub directory_entry_identity: &'a Value,
    pub content_identity: &'a Value,
}
#[derive(Clone, Copy, Debug)]
pub struct RetainedStoreReplayEntryForParity<'a> {
    pub receipt: &'a Value,
    pub payload_bytes: &'a [u8],
    pub framed_bytes: &'a [u8],
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuiltPreRecoveryInventoryRootForParity {
    pub preimage: Value,
    pub root_digest: String,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PreRecoveryEmbeddedInventoryCategorySizes {
    pub immutable_bundles: usize,
    pub ingress_bodies: usize,
    pub handler_closures: usize,
    pub episode_boundaries: usize,
}
impl PreRecoveryEmbeddedInventoryCategorySizes {
    pub const fn total(self) -> usize {
        self.immutable_bundles
            .saturating_add(self.ingress_bodies)
            .saturating_add(self.handler_closures)
            .saturating_add(self.episode_boundaries)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PreRecoveryEmbeddedInventoryCapError {
    pub category_sizes: PreRecoveryEmbeddedInventoryCategorySizes,
    pub total_bytes: usize,
    pub maximum_bytes: usize,
}
impl std::fmt::Display for PreRecoveryEmbeddedInventoryCapError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "pre-recovery embedded inventory cap exceeded: ImmutableBundles={}, IngressBodies={}, HandlerClosures={}, EpisodeBoundaries={}, total={}, maximum={}",
            self.category_sizes.immutable_bundles,
            self.category_sizes.ingress_bodies,
            self.category_sizes.handler_closures,
            self.category_sizes.episode_boundaries,
            self.total_bytes,
            self.maximum_bytes,
        )
    }
}
pub fn enforce_pre_recovery_embedded_inventory_cap_for_parity(
    category_sizes: PreRecoveryEmbeddedInventoryCategorySizes,
) -> Result<usize, PreRecoveryEmbeddedInventoryCapError> {
    let total_bytes = category_sizes.total();
    if total_bytes > MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES {
        Err(PreRecoveryEmbeddedInventoryCapError {
            category_sizes,
            total_bytes,
            maximum_bytes: MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES,
        })
    } else {
        Ok(total_bytes)
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PreRecoveryInventoryContentScanCategoryTotals {
    pub immutable_bundles: usize,
    pub ingress_bodies: usize,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PreRecoveryInventoryContentScanCapError {
    pub bytes_scanned: usize,
    pub offending_file_size: usize,
    pub category_totals: PreRecoveryInventoryContentScanCategoryTotals,
    pub maximum_bytes: usize,
}
impl std::fmt::Display for PreRecoveryInventoryContentScanCapError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "pre-recovery inventory content scan cap exceeded before file read: bytesScanned={}, offendingFileSize={}, ImmutableBundles={}, IngressBodies={}, maximum={}",
            self.bytes_scanned,
            self.offending_file_size,
            self.category_totals.immutable_bundles,
            self.category_totals.ingress_bodies,
            self.maximum_bytes,
        )
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PreRecoveryInventoryContentScanBudgetForParity {
    bytes_scanned: usize,
    category_totals: PreRecoveryInventoryContentScanCategoryTotals,
}
impl PreRecoveryInventoryContentScanBudgetForParity {
    pub fn admit_file_before_read(
        &mut self,
        category: PreRecoveryInventoryCategoryForParity,
        file_size: usize,
    ) -> Result<(), PreRecoveryInventoryContentScanCapError> {
        if file_size > MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES - self.bytes_scanned {
            return Err(PreRecoveryInventoryContentScanCapError {
                bytes_scanned: self.bytes_scanned,
                offending_file_size: file_size,
                category_totals: self.category_totals,
                maximum_bytes: MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES,
            });
        }
        self.bytes_scanned += file_size;
        match category {
            PreRecoveryInventoryCategoryForParity::ImmutableBundles => {
                self.category_totals.immutable_bundles += file_size
            }
            PreRecoveryInventoryCategoryForParity::IngressBodies => {
                self.category_totals.ingress_bodies += file_size
            }
            _ => unreachable!("journal category cannot consume physical content scan budget"),
        }
        Ok(())
    }
    pub const fn bytes_scanned(self) -> usize {
        self.bytes_scanned
    }
    pub const fn category_totals(self) -> PreRecoveryInventoryContentScanCategoryTotals {
        self.category_totals
    }
}

fn pre_recovery_vector_digest(items: &Value) -> Result<String, WireError> {
    registered_domain_value_digest("preRecoveryInventoryVector", items)
}
fn pre_recovery_root_digest(preimage: &Value) -> Result<String, WireError> {
    registered_domain_value_digest("preRecoveryInventoryRoot", preimage)
}
fn pre_recovery_canonical_bytes(bytes: &[u8]) -> Value {
    json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": "CanonicalBytes",
        "bytesBase64": BASE64.encode(bytes),
        "byteLength": bytes.len().to_string(),
        "sha256": sha256_hex(bytes),
    })
}
fn validate_pre_recovery_heads(heads: &Value) -> Result<(), WireError> {
    let heads = heads
        .as_array()
        .ok_or_else(|| error("preRecoveryHeads must be an array"))?;
    let journals = [EPISODE_JOURNAL_ID, COMMAND_JOURNAL_ID, AUDIT_JOURNAL_ID];
    if heads.len() != journals.len() {
        return Err(error(
            "preRecoveryHeads must contain the exact three-journal vector",
        ));
    }
    for (index, (head, journal)) in heads.iter().zip(journals).enumerate() {
        if string(require_object(head, "preRecoveryHeads item")?, "journalId")? != journal {
            return Err(error(format!(
                "preRecoveryHeads[{index}] wrong journal role or order"
            )));
        }
    }
    Ok(())
}
fn pre_recovery_name_matches(category: PreRecoveryInventoryCategoryForParity, name: &str) -> bool {
    match category {
        PreRecoveryInventoryCategoryForParity::ImmutableBundles => {
            name.len() == 69
                && name.ends_with(".json")
                && name[..64]
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }
        PreRecoveryInventoryCategoryForParity::IngressBodies => {
            let Some(stem) = name.strip_suffix(".bin") else {
                return false;
            };
            let Some((ordinal, digest)) = stem.split_once('-') else {
                return false;
            };
            !ordinal.contains('-')
                && canonical_u64(ordinal, "ingress relPath ordinal", true).is_ok()
                && digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }
        _ => false,
    }
}
fn physical_inventory_path_bytes(
    item: &Map<String, Value>,
    directory_identity: &Value,
    category: PreRecoveryInventoryCategoryForParity,
) -> Result<Vec<u8>, WireError> {
    let rel_path = require_object(&item["relPath"], "physical inventory relPath")?;
    if string(rel_path, "tag")? != "CanonicalBytes" {
        return Err(error("physical inventory relPath is not CanonicalBytes"));
    }
    let encoded = string(rel_path, "bytesBase64")?;
    let bytes = BASE64
        .decode(encoded)
        .map_err(|_| error("physical inventory relPath is invalid base64"))?;
    if BASE64.encode(&bytes) != encoded
        || string(rel_path, "byteLength")? != bytes.len().to_string()
        || string(rel_path, "sha256")? != sha256_hex(&bytes)
    {
        return Err(error("physical inventory relPath CanonicalBytes drift"));
    }
    let entry = require_object(
        &item["directoryEntryIdentity"],
        "physical inventory DirectoryEntryIdentity",
    )?;
    let entry_name = string(entry, "entryName")?;
    if bytes != entry_name.as_bytes() {
        return Err(error("physical inventory relPath/entryName byte mismatch"));
    }
    if bytes.is_empty()
        || bytes.len() > 255
        || matches!(entry_name, "." | "..")
        || bytes
            .iter()
            .any(|byte| *byte == 0 || *byte < 0x20 || matches!(*byte, b'/' | b'\\'))
        || !pre_recovery_name_matches(category, entry_name)
    {
        return Err(error(
            "physical inventory relPath violates its category entry-name grammar",
        ));
    }
    if entry["directoryIdentity"] != *directory_identity {
        return Err(error("physical inventory directory identity drift"));
    }
    let file_identity = entry["fileIdentity"]
        .as_object()
        .ok_or_else(|| error("physical inventory file identity must be present"))?;
    if file_identity["contentIdentity"] != item["contentIdentity"] {
        return Err(error("physical inventory content identity drift"));
    }
    let (expected_directory_role, expected_file_role) = match category {
        PreRecoveryInventoryCategoryForParity::ImmutableBundles => {
            ("CommandBundleDirectory", "ImmutableCommandBundleT0")
        }
        PreRecoveryInventoryCategoryForParity::IngressBodies => {
            ("IngressBodyDirectory", "ImmutableIngressBody")
        }
        _ => return Err(error("journal category used as physical inventory")),
    };
    let directory = require_object(directory_identity, "physical inventory directory identity")?;
    if string(directory, "directoryRole")? != expected_directory_role
        || string(file_identity, "fileRole")? != expected_file_role
    {
        return Err(error("physical inventory category identity role drift"));
    }
    Ok(bytes)
}

pub fn validate_pre_recovery_inventory_root_preimage_for_parity(
    value: &Value,
    expected_category: Option<PreRecoveryInventoryCategoryForParity>,
) -> Result<String, WireError> {
    let object = require_object(value, "pre-recovery inventory root preimage")?;
    let category = PreRecoveryInventoryCategoryForParity::from_value(string(object, "category")?)
        .ok_or_else(|| error("unknown pre-recovery inventory category"))?;
    if expected_category.is_some_and(|expected| expected != category) {
        return Err(error("pre-recovery inventory category substitution"));
    }
    let fields = match category {
        PreRecoveryInventoryCategoryForParity::ImmutableBundles
        | PreRecoveryInventoryCategoryForParity::IngressBodies => &[
            "schemaVersion",
            "tag",
            "category",
            "volumeGeneration",
            "volumeEnrollmentHeadDigest",
            "preRecoveryHeads",
            "directoryIdentity",
            "items",
            "itemCount",
            "vectorDigest",
        ][..],
        PreRecoveryInventoryCategoryForParity::HandlerClosures
        | PreRecoveryInventoryCategoryForParity::EpisodeBoundaries => &[
            "schemaVersion",
            "tag",
            "category",
            "volumeGeneration",
            "volumeEnrollmentHeadDigest",
            "preRecoveryHeads",
            "items",
            "itemCount",
            "vectorDigest",
        ][..],
    };
    let object = exact_fields(value, fields, "pre-recovery inventory root preimage")?;
    if string(object, "schemaVersion")? != "chaos.aimock-recovery-nested/v1"
        || string(object, "tag")? != category.tag()
    {
        return Err(error("pre-recovery inventory arm version/tag drift"));
    }
    validate_pre_recovery_heads(&object["preRecoveryHeads"])?;
    let items = object["items"]
        .as_array()
        .ok_or_else(|| error("pre-recovery inventory items must be an array"))?;
    if canonical_u64(string(object, "itemCount")?, "itemCount", false)? != items.len() as u64 {
        return Err(error("pre-recovery inventory itemCount drift"));
    }
    if string(object, "vectorDigest")? != pre_recovery_vector_digest(&object["items"])? {
        return Err(error("pre-recovery inventory vectorDigest drift"));
    }
    match category {
        PreRecoveryInventoryCategoryForParity::ImmutableBundles
        | PreRecoveryInventoryCategoryForParity::IngressBodies => {
            let directory_identity = &object["directoryIdentity"];
            let directory =
                require_object(directory_identity, "physical inventory directory identity")?;
            let expected_directory_role = match category {
                PreRecoveryInventoryCategoryForParity::ImmutableBundles => "CommandBundleDirectory",
                PreRecoveryInventoryCategoryForParity::IngressBodies => "IngressBodyDirectory",
                _ => unreachable!(),
            };
            if string(directory, "directoryRole")? != expected_directory_role {
                return Err(error("physical inventory category directory role drift"));
            }
            let mut prior: Option<Vec<u8>> = None;
            for item in items {
                let item = require_object(item, "physical inventory item")?;
                if string(item, "tag")? != "PreRecoveryPhysicalInventoryItem" {
                    return Err(error("physical inventory item tag drift"));
                }
                let key = physical_inventory_path_bytes(item, directory_identity, category)?;
                if prior.as_ref().is_some_and(|prior| prior >= &key) {
                    return Err(error(
                        "physical inventory items are unsorted or duplicate relPath identities",
                    ));
                }
                prior = Some(key);
            }
        }
        PreRecoveryInventoryCategoryForParity::HandlerClosures
        | PreRecoveryInventoryCategoryForParity::EpisodeBoundaries => {
            let mut prior = None;
            for item in items {
                let item = require_object(item, "journal inventory item")?;
                if string(item, "tag")? != "PreRecoveryJournalInventoryItem" {
                    return Err(error("journal inventory item tag drift"));
                }
                let position = canonical_u64(string(item, "position")?, "position", true)?;
                if prior.is_some_and(|prior| prior >= position) {
                    return Err(error(
                        "journal inventory items are unsorted or duplicate positions",
                    ));
                }
                prior = Some(position);
            }
        }
    }
    pre_recovery_root_digest(value)
}

pub fn build_pre_recovery_physical_inventory_root_for_parity(
    category: PreRecoveryInventoryCategoryForParity,
    scope: &PreRecoveryInventoryScopeForParity<'_>,
    directory_identity: &Value,
    content_scan: &mut PreRecoveryInventoryContentScanBudgetForParity,
    observations: &[PreRecoveryPhysicalInventoryObservationForParity<'_>],
) -> Result<BuiltPreRecoveryInventoryRootForParity, WireError> {
    if !matches!(
        category,
        PreRecoveryInventoryCategoryForParity::ImmutableBundles
            | PreRecoveryInventoryCategoryForParity::IngressBodies
    ) {
        return Err(error("journal category used as physical inventory"));
    }
    let mut items = observations
        .iter()
        .map(|observation| {
            json!({
                "schemaVersion": "chaos.aimock-recovery-nested/v1",
                "tag": "PreRecoveryPhysicalInventoryItem",
                "relPath": pre_recovery_canonical_bytes(observation.rel_path),
                "directoryEntryIdentity": observation.directory_entry_identity,
                "contentIdentity": observation.content_identity,
            })
        })
        .collect::<Vec<_>>();
    items.sort_by(|left, right| {
        let left = BASE64
            .decode(left["relPath"]["bytesBase64"].as_str().unwrap())
            .unwrap();
        let right = BASE64
            .decode(right["relPath"]["bytesBase64"].as_str().unwrap())
            .unwrap();
        left.cmp(&right)
    });
    let mut prior_path: Option<Vec<u8>> = None;
    for item in &items {
        let item = require_object(item, "physical inventory item")?;
        let path = physical_inventory_path_bytes(item, directory_identity, category)?;
        if prior_path.as_ref().is_some_and(|prior| prior >= &path) {
            return Err(error(
                "physical inventory items are unsorted or duplicate relPath identities",
            ));
        }
        prior_path = Some(path);
        let content = require_object(&item["contentIdentity"], "physical content identity")?;
        let size = canonical_u64(string(content, "byteLength")?, "content byteLength", false)?;
        let size = usize::try_from(size)
            .map_err(|_| error("physical content size exceeds platform scan accounting"))?;
        let per_file_maximum = match category {
            PreRecoveryInventoryCategoryForParity::ImmutableBundles => MAX_COMMAND_BUNDLE_BYTES,
            PreRecoveryInventoryCategoryForParity::IngressBodies => MAX_PROVIDER_BODY_BYTES,
            _ => unreachable!(),
        };
        if size > per_file_maximum {
            return Err(error(format!(
                "pre-recovery {} file exceeds its per-file cap",
                category.value()
            )));
        }
        content_scan
            .admit_file_before_read(category, size)
            .map_err(|cap| error(cap.to_string()))?;
    }
    let items = Value::Array(items);
    let item_count = items.as_array().unwrap().len().to_string();
    let vector_digest = pre_recovery_vector_digest(&items)?;
    let preimage = json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": category.tag(),
        "category": category.value(),
        "volumeGeneration": scope.volume_generation,
        "volumeEnrollmentHeadDigest": scope.volume_enrollment_head_digest,
        "preRecoveryHeads": scope.pre_recovery_heads,
        "directoryIdentity": directory_identity,
        "items": items,
        "itemCount": item_count,
        "vectorDigest": vector_digest,
    });
    let root_digest =
        validate_pre_recovery_inventory_root_preimage_for_parity(&preimage, Some(category))?;
    Ok(BuiltPreRecoveryInventoryRootForParity {
        preimage,
        root_digest,
    })
}

pub fn build_pre_recovery_journal_inventory_root_for_parity(
    category: PreRecoveryInventoryCategoryForParity,
    scope: &PreRecoveryInventoryScopeForParity<'_>,
    retained_replay: &[RetainedStoreReplayEntryForParity<'_>],
    retained_positions: &[&str],
) -> Result<BuiltPreRecoveryInventoryRootForParity, WireError> {
    let expected_journal = category
        .expected_journal()
        .ok_or_else(|| error("physical category used as journal inventory"))?;
    let mut replay_by_position = BTreeMap::new();
    for replay in retained_replay {
        let receipt = require_object(replay.receipt, "retained Store replay receipt")?;
        if string(receipt, "journalId")? != expected_journal {
            continue;
        }
        let position = string(receipt, "sequence")?;
        canonical_u64(position, "retained replay sequence", true)?;
        if string(receipt, "payloadSha256")? != sha256_hex(replay.payload_bytes)
            || string(receipt, "frameDigest")? != sha256_hex(replay.framed_bytes)
        {
            return Err(error(
                "retained descriptor replay receipt frame/payload drift",
            ));
        }
        if replay_by_position.insert(position, replay).is_some() {
            return Err(error("retained descriptor replay has a duplicate position"));
        }
    }
    let mut seen = BTreeSet::new();
    let mut items = Vec::new();
    for position in retained_positions {
        canonical_u64(position, "retained inventory position", true)?;
        if !seen.insert(*position) {
            return Err(error("duplicate retained journal inventory position"));
        }
        let replay = replay_by_position.get(position).ok_or_else(|| {
            error("retained journal inventory position is absent from descriptor replay")
        })?;
        let receipt = require_object(replay.receipt, "retained Store replay receipt")?;
        items.push(json!({
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": "PreRecoveryJournalInventoryItem",
            "position": position,
            "receiptDigest": receipt["frameDigest"],
            "payloadDigest": receipt["payloadSha256"],
        }));
    }
    items.sort_by_key(|item| item["position"].as_str().unwrap().parse::<u64>().unwrap());
    let items = Value::Array(items);
    let item_count = items.as_array().unwrap().len().to_string();
    let vector_digest = pre_recovery_vector_digest(&items)?;
    let preimage = json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": category.tag(),
        "category": category.value(),
        "volumeGeneration": scope.volume_generation,
        "volumeEnrollmentHeadDigest": scope.volume_enrollment_head_digest,
        "preRecoveryHeads": scope.pre_recovery_heads,
        "items": items,
        "itemCount": item_count,
        "vectorDigest": vector_digest,
    });
    let root_digest =
        validate_pre_recovery_inventory_root_preimage_for_parity(&preimage, Some(category))?;
    Ok(BuiltPreRecoveryInventoryRootForParity {
        preimage,
        root_digest,
    })
}

fn validate_pre_recovery_plan_inventories(object: &Map<String, Value>) -> Result<(), WireError> {
    let bindings = [
        (
            PreRecoveryInventoryCategoryForParity::ImmutableBundles,
            "preRecoveryImmutableBundlesInventory",
            "preRecoveryImmutableBundleInventoryRoot",
        ),
        (
            PreRecoveryInventoryCategoryForParity::IngressBodies,
            "preRecoveryIngressBodiesInventory",
            "preRecoveryIngressBodyInventoryRoot",
        ),
        (
            PreRecoveryInventoryCategoryForParity::HandlerClosures,
            "preRecoveryHandlerClosuresInventory",
            "preRecoveryHandlerClosureInventoryRoot",
        ),
        (
            PreRecoveryInventoryCategoryForParity::EpisodeBoundaries,
            "preRecoveryEpisodeBoundariesInventory",
            "preRecoveryEpisodeBoundaryInventoryRoot",
        ),
    ];
    let head_fields = [
        "preRecoveryEpisodesHead",
        "preRecoveryCommandsHead",
        "preRecoveryAuditHead",
    ];
    let mut category_sizes = PreRecoveryEmbeddedInventoryCategorySizes {
        immutable_bundles: 0,
        ingress_bodies: 0,
        handler_closures: 0,
        episode_boundaries: 0,
    };
    let mut content_scan = PreRecoveryInventoryContentScanBudgetForParity::default();
    for (category, preimage_field, root_field) in bindings {
        let preimage = require_object(&object[preimage_field], preimage_field)?;
        let root = validate_pre_recovery_inventory_root_preimage_for_parity(
            &object[preimage_field],
            Some(category),
        )?;
        for field in ["volumeGeneration", "volumeEnrollmentHeadDigest"] {
            if preimage[field] != object[field] {
                return Err(error(format!("{preimage_field}.{field} plan scope drift")));
            }
        }
        let heads = preimage["preRecoveryHeads"]
            .as_array()
            .ok_or_else(|| error("preRecoveryHeads must be an array"))?;
        for (index, field) in head_fields.iter().enumerate() {
            if heads[index] != object[*field] {
                return Err(error(format!(
                    "{preimage_field}.preRecoveryHeads plan head drift"
                )));
            }
        }
        if object[root_field].as_str() != Some(&root) {
            return Err(error(format!("{root_field} embedded preimage root drift")));
        }
        let size = canonical_value(&object[preimage_field]).len();
        match category {
            PreRecoveryInventoryCategoryForParity::ImmutableBundles => {
                category_sizes.immutable_bundles = size
            }
            PreRecoveryInventoryCategoryForParity::IngressBodies => {
                category_sizes.ingress_bodies = size
            }
            PreRecoveryInventoryCategoryForParity::HandlerClosures => {
                category_sizes.handler_closures = size
            }
            PreRecoveryInventoryCategoryForParity::EpisodeBoundaries => {
                category_sizes.episode_boundaries = size
            }
        }
        if matches!(
            category,
            PreRecoveryInventoryCategoryForParity::ImmutableBundles
                | PreRecoveryInventoryCategoryForParity::IngressBodies
        ) {
            for item in preimage["items"]
                .as_array()
                .ok_or_else(|| error("physical inventory items must be an array"))?
            {
                let content = require_object(&item["contentIdentity"], "contentIdentity")?;
                let size =
                    canonical_u64(string(content, "byteLength")?, "content byteLength", false)?;
                let size = usize::try_from(size)
                    .map_err(|_| error("physical content size exceeds platform scan accounting"))?;
                let per_file_maximum = match category {
                    PreRecoveryInventoryCategoryForParity::ImmutableBundles => {
                        MAX_COMMAND_BUNDLE_BYTES
                    }
                    PreRecoveryInventoryCategoryForParity::IngressBodies => MAX_PROVIDER_BODY_BYTES,
                    _ => unreachable!(),
                };
                if size > per_file_maximum {
                    return Err(error(format!(
                        "pre-recovery {} file exceeds its per-file cap",
                        category.value()
                    )));
                }
                content_scan
                    .admit_file_before_read(category, size)
                    .map_err(|cap| error(cap.to_string()))?;
            }
        }
    }
    enforce_pre_recovery_embedded_inventory_cap_for_parity(category_sizes)
        .map_err(|cap| error(cap.to_string()))?;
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
                    "deathProof",
                    &object["proofDigest"],
                    path,
                )?,
                Some("ProviderRequestIdentity") => assert_domain_value_digest(
                    &canonical_subset(
                        object,
                        &["method", "rawTarget", "normalizedHeaders", "bodyIdentity"],
                    ),
                    "providerRequest",
                    &object["providerRequestIdentitySha256"],
                    path,
                )?,
                Some("HandlerClosureProof") => {
                    let mut fields = object.clone();
                    let expected = fields.remove("proofSha256").unwrap();
                    assert_domain_value_digest(
                        &Value::Object(fields),
                        "handlerClosureProof",
                        &expected,
                        path,
                    )?
                }
                Some("QuiescenceEvidence") => {
                    let mut fields = object.clone();
                    let expected = fields.remove("quiescenceEvidenceSha256").unwrap();
                    assert_domain_value_digest(
                        &Value::Object(fields),
                        "quiescenceEvidence",
                        &expected,
                        path,
                    )?
                }
                Some("DeliveryRequest") => {
                    let mut fields = object.clone();
                    let expected = fields.remove("deliveryRequestSha256").unwrap();
                    assert_domain_value_digest(
                        &Value::Object(fields),
                        "deliveryRequest",
                        &expected,
                        path,
                    )?
                }
                Some("RequiredFsyncReceiptVector") => assert_domain_value_digest(
                    &object["items"],
                    "requiredFsyncVector",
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
fn expected_inner_schema(
    object: &Map<String, Value>,
    field: &str,
) -> Result<Option<V3Schema>, WireError> {
    let catalog = schema_catalog()?;
    let classification = catalog["encodedFields"]
        .get(field)
        .and_then(Value::as_object)
        .ok_or_else(|| error(format!("unclassified encoded field {field}")))?;
    let kind = classification
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| error("encoded-field classification lacks kind"))?;
    if kind != "canonical" && kind != "dynamic-canonical" {
        return Ok(None);
    }
    let version = if kind == "canonical" {
        classification
            .get("expectedSchema")
            .and_then(Value::as_str)
            .ok_or_else(|| error("canonical encoded field lacks expected schema"))?
    } else {
        match field {
            "payloadBase64"
                if object.get("schemaVersion").and_then(Value::as_str)
                    == Some("chaos.signed-control-envelope/v3") =>
            {
                match object.get("payloadType").and_then(Value::as_str) {
                    Some("action-identity") => "chaos.action-identity/v3",
                    Some("aimock-witness") => "chaos.aimock-witness/v3",
                    Some("aimock-freshness-lease") => "chaos.aimock-freshness-lease/v3",
                    _ => {
                        return Err(error(
                            "signed-control payloadType has no encoded schema classification",
                        ));
                    }
                }
            }
            "payloadBytesBase64" if object.contains_key("payloadEncoding") => {
                match object.get("payloadEncoding").and_then(Value::as_str) {
                    Some("CanonicalPayload") => object
                        .get("payloadSchemaVersion")
                        .and_then(Value::as_str)
                        .ok_or_else(|| error("canonical wrapper lacks payload schema"))?,
                    Some("SingleSignerEnvelope") => "chaos.aimock-single-signer-envelope/v1",
                    Some("DualSignerEnvelope") => "chaos.aimock-dual-signer-envelope/v1",
                    _ => {
                        return Err(error(
                            "wrapper payload encoding has no encoded schema classification",
                        ));
                    }
                }
            }
            "priorPayloadBytesBase64" => match object.get("priorState").and_then(Value::as_str) {
                Some("Held") => "chaos.aimock-held/v3",
                Some("ReleaseAuthorized") => "chaos.aimock-command-applied/v3",
                _ => return Err(error("prior state has no encoded schema classification")),
            },
            _ => {
                let selector = classification
                    .get("selectorField")
                    .and_then(Value::as_str)
                    .ok_or_else(|| error("dynamic encoded field lacks selector"))?;
                object
                    .get(selector)
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        error(format!("encoded field {field} lacks selector {selector}"))
                    })?
            }
        }
    };
    V3Schema::from_version(version).map(Some).ok_or_else(|| {
        error(format!(
            "encoded field {field} selects unknown schema {version}"
        ))
    })
}
pub fn classified_encoded_inner_schema_for_offline_parity(
    object: &Map<String, Value>,
    field: &str,
) -> Result<Option<String>, WireError> {
    expected_inner_schema(object, field)
        .map(|schema| schema.map(|value| value.version().to_owned()))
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
                if field.ends_with("Base64") {
                    if let Some(expected) = expected_inner_schema(object, field)? {
                        if child.is_null() {
                            continue;
                        }
                        let encoded = child
                            .as_str()
                            .ok_or_else(|| error(format!("{path}.{field} must be base64")))?;
                        let bytes = BASE64
                            .decode(encoded)
                            .map_err(|_| error(format!("{path}.{field} invalid base64")))?;
                        let nested = parse_v3_artifact_for_parity(&bytes, expected)?;
                        if expected == V3Schema::SignedControlEnvelope {
                            let required = match field.as_str() {
                                "actionEnvelopeBase64" | "actionEnvelopeBytesBase64" => {
                                    Some("action-identity")
                                }
                                "witnessEnvelopeBase64" | "witnessEnvelopeBytesBase64" => {
                                    Some("aimock-witness")
                                }
                                "freshnessLeaseEnvelopeBase64"
                                | "freshnessLeaseEnvelopeBytesBase64" => {
                                    Some("aimock-freshness-lease")
                                }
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
                } else {
                    validate_declared_inner_schemas(child, &format!("{path}.{field}"))?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}
fn require_nested_journal(
    object: &Map<String, Value>,
    field: &str,
    expected: &str,
) -> Result<(), WireError> {
    let nested = object
        .get(field)
        .and_then(Value::as_object)
        .ok_or_else(|| error(format!("{field} is not a journal-bearing object")))?;
    if string(nested, "journalId")? != expected {
        return Err(error(format!("{field} wrong journal role")));
    }
    Ok(())
}
fn direct_effect_recipes(object: &Map<String, Value>) -> Vec<&Value> {
    object
        .values()
        .filter(|value| value.get("tag").and_then(Value::as_str) == Some("EffectAuditAppendRecipe"))
        .collect()
}

fn validate_recovery_predecessor_matrix(
    row: &Map<String, Value>,
    target: &Map<String, Value>,
    predecessor_class: &str,
    has_recipe: bool,
) -> Result<(), WireError> {
    let dependency = !row["plannedDependency"].is_null();
    let prior = !row["expectedPriorReceipt"].is_null();
    let head = !row["expectedHead"].is_null();
    match predecessor_class {
        "RequiredSameAuditRecipe" => {
            if !has_recipe {
                return Err(error("required same-audit recipe is absent"));
            }
            if dependency || prior || head {
                return Err(error("same-audit recipe generic predecessor matrix drift"));
            }
        }
        "OptionalSameAuditOrNonJournal" => {
            if dependency || prior || head {
                return Err(error(
                    "optional same-audit/non-journal predecessor matrix drift",
                ));
            }
        }
        "OptionalSameAuditOrObservedAudit" => {
            let existing = !target["auditReceipt"].is_null();
            if existing == has_recipe {
                return Err(error("optional same-audit/existing audit xor drift"));
            }
            if if has_recipe {
                dependency || prior || head
            } else {
                dependency || !prior || !head
            } {
                return Err(error(
                    "optional same-audit/existing audit predecessor matrix drift",
                ));
            }
        }
        "CopyOnlyObservedOrDependent" => {
            let historical = !target["historicalAppendExpectation"].is_null();
            let planned = !target["dependentAppendExpectation"].is_null();
            if historical == planned {
                return Err(error("copy-only observed/dependent target xor drift"));
            }
            if if historical {
                dependency || !prior || !head
            } else {
                !dependency || prior || head
            } {
                return Err(error("copy-only predecessor matrix drift"));
            }
        }
        "ObservedJournal" => {
            if dependency || !prior || !head {
                return Err(error("observed journal predecessor matrix drift"));
            }
        }
        "NonJournal" => {
            if dependency || prior || head {
                return Err(error("non-journal recovery predecessor matrix drift"));
            }
        }
        _ => return Err(error("unknown generated recovery predecessor class")),
    }
    Ok(())
}

fn validate_historical_reconciliation(object: &Map<String, Value>) -> Result<(), WireError> {
    let historical_kind = string(object, "historicalKind")?;
    let intended = require_object(
        &object["historicalIntendedDisposition"],
        "historicalIntendedDisposition",
    )?;
    let reconciliation = require_object(
        &object["reconciliationDisposition"],
        "reconciliationDisposition",
    )?;
    if string(intended, "kind")? != historical_kind
        || string(reconciliation, "kind")? != "ReconcileIncompleteRecoveryArtifact"
        || string(object, "kind")? != "ReconcileIncompleteRecoveryArtifact"
    {
        return Err(error("historical reconciliation disposition kind drift"));
    }
    let intended_digest = registered_domain_value_digest(
        "historicalIntendedDisposition",
        &object["historicalIntendedDisposition"],
    )?;
    if string(object, "historicalIntendedDispositionSha256")? != intended_digest {
        return Err(error("historical intended disposition digest drift"));
    }
    let effect = object["historicalEffect"].as_object();
    if let Some(effect) = effect
        && string(effect, "resultingDispositionSha256")? != intended_digest
    {
        return Err(error("historical effect disposition digest drift"));
    }

    let has_intent = !object["historicalIntentReceipt"].is_null();
    let has_effect = effect.is_some();
    let has_completion = !object["historicalCompletionReceipt"].is_null();
    let completion_tag = object["historicalCompletionResultTag"].as_str();
    let inventories = object["historicalInventoryReceipts"]
        .as_array()
        .ok_or_else(|| error("historical inventories must be array"))?;
    let phase = string(object, "historicalPhase")?;
    let valid_phase = match phase {
        "PlanOnly" => {
            !has_intent
                && !has_effect
                && !has_completion
                && completion_tag.is_none()
                && inventories.is_empty()
        }
        "IntentWithoutEffect" => {
            has_intent
                && !has_effect
                && !has_completion
                && completion_tag.is_none()
                && inventories.is_empty()
        }
        "EffectWithoutCompletion" => {
            has_intent
                && has_effect
                && !has_completion
                && completion_tag.is_none()
                && inventories.is_empty()
        }
        "CompletionWithoutInventories" => {
            has_intent && has_completion && completion_tag.is_some() && inventories.is_empty()
        }
        "InventoriesWithoutSeal" => {
            has_intent
                && has_completion
                && completion_tag.is_some()
                && (1..=4).contains(&inventories.len())
        }
        _ => false,
    };
    if !valid_phase
        || (completion_tag == Some("Applied") && !has_effect)
        || (completion_tag == Some("NoOp") && has_effect)
    {
        return Err(error("historical reconciliation phase/effect shape drift"));
    }

    let proof = !object["proofReason"].is_null();
    let replay = !object["replayEvidence"].is_null();
    match string(reconciliation, "tag")? {
        "HistoricalNoOpProven" => {
            if has_effect || proof == replay {
                return Err(error("historical no-op proof/replay xor drift"));
            }
            if phase == "PlanOnly"
                && (proof || object["replayEvidence"]["tag"] != "PlanOnlyReplayAbsenceEvidence")
            {
                return Err(error("plan-only reconciliation requires replay absence"));
            }
            if completion_tag == Some("NoOp") && (!proof || replay) {
                return Err(error("historical NoOp completion requires its proof"));
            }
        }
        "HistoricalEffectReconciled" => {
            if !has_effect || proof || replay {
                return Err(error("historical effect reconciliation evidence drift"));
            }
        }
        _ => return Err(error("historical reconciliation disposition drift")),
    }

    let locator = &object["historicalArtifactReceipt"];
    let expected_locator = match phase {
        "PlanOnly" => &object["historicalRecoveryPlanReceipt"],
        "IntentWithoutEffect" => &object["historicalIntentReceipt"],
        "EffectWithoutCompletion" => {
            if let Some(effect) = effect
                && string(effect, "tag")? == "HistoricalJournalEffectReceipt"
                && effect["resultingReceipt"]["journalId"] == AUDIT_JOURNAL_ID
            {
                &effect["resultingReceipt"]
            } else {
                &object["historicalIntentReceipt"]
            }
        }
        "CompletionWithoutInventories" => &object["historicalCompletionReceipt"],
        "InventoriesWithoutSeal" => inventories
            .last()
            .ok_or_else(|| error("historical inventory locator is absent"))?,
        _ => return Err(error("unknown historical phase")),
    };
    let locator_object = require_object(locator, "historicalArtifactReceipt")?;
    let audit_head = require_object(&object["historicalAuditHead"], "historicalAuditHead")?;
    if locator != expected_locator
        || string(locator_object, "journalId")? != AUDIT_JOURNAL_ID
        || string(audit_head, "journalId")? != AUDIT_JOURNAL_ID
        || canonical_u64(
            string(locator_object, "sequence")?,
            "historical locator sequence",
            true,
        )? > canonical_u64(
            string(audit_head, "sequence")?,
            "historical audit sequence",
            false,
        )?
    {
        return Err(error("historical reconciliation locator drift"));
    }

    if replay {
        let evidence = require_object(&object["replayEvidence"], "replayEvidence")?;
        if evidence["historicalPlanId"] != object["historicalPlanId"]
            || evidence["historicalRepairId"] != object["historicalRepairId"]
            || evidence["historicalArtifactReceipt"] != *locator
            || (string(evidence, "tag")? == "IntentWithoutEffectReplayAbsenceEvidence"
                && evidence["historicalIntentReceipt"] != object["historicalIntentReceipt"])
        {
            return Err(error("historical replay evidence locator drift"));
        }
        if string(evidence, "tag")? == "IntentWithoutEffectReplayAbsenceEvidence" {
            let absence = require_object(&evidence["effectAbsence"], "effectAbsence")?;
            if absence.contains_key("historicalIntentReceipt")
                && absence["historicalIntentReceipt"] != object["historicalIntentReceipt"]
            {
                return Err(error("historical effect absence intent receipt drift"));
            }
            if string(absence, "tag")? == "SameAuditJournalAppendEffectAbsenceEvidence" {
                let recipe = require_object(
                    &absence["effectAuditAppendRecipe"],
                    "effectAuditAppendRecipe",
                )?;
                let predecessor = require_object(
                    &recipe["predecessorSource"],
                    "CurrentRepairIntent predecessor",
                )?;
                if predecessor["planId"] != object["historicalPlanId"]
                    || predecessor["repairId"] != object["historicalRepairId"]
                    || predecessor["kind"] != object["historicalKind"]
                    || absence["preRecoveryAuditHead"] != object["historicalAuditHead"]
                {
                    return Err(error("historical same-audit current-row identity drift"));
                }
            }
        }
    }
    Ok(())
}

fn assert_schema_semantics(value: &Value, schema: V3Schema) -> Result<(), WireError> {
    let object = require_object(value, "v3 artifact")?;
    match schema {
        V3Schema::CommandPrepared | V3Schema::CommandApplied => {
            let cut = object
                .get("priorJournal")
                .and_then(Value::as_object)
                .ok_or_else(|| error("priorJournal is not PriorEpisodeCut"))?;
            if let Some(receipt) = cut.get("storeAppendReceipt")
                && !receipt.is_null()
            {
                let receipt = receipt
                    .as_object()
                    .ok_or_else(|| error("prior episode receipt is not an object"))?;
                if string(receipt, "journalId")? != EPISODE_JOURNAL_ID {
                    return Err(error("priorJournal wrong journal role"));
                }
            }
        }
        V3Schema::CommandCommitted => {
            require_nested_journal(object, "preparationReceipt", COMMAND_JOURNAL_ID)?;
            require_nested_journal(object, "committedT1Receipt", EPISODE_JOURNAL_ID)?;
        }
        V3Schema::AttestationStored => {
            require_nested_journal(object, "preparationReceipt", COMMAND_JOURNAL_ID)?;
            require_nested_journal(object, "committedT1Receipt", EPISODE_JOURNAL_ID)?;
            require_nested_journal(object, "commandCommittedT2Receipt", COMMAND_JOURNAL_ID)?;
        }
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
                "GenesisNoPriorEnrollment" => (
                    "DualSignerEnvelope",
                    "chaos.aimock-no-prior-enrollment/v1",
                    "NoPriorEnrollment",
                ),
                "ReceiverEnrollment" => (
                    "SingleSignerEnvelope",
                    "chaos.aimock-receiver-enrollment/v1",
                    "ReceiverEnrollment",
                ),
                "ProcessActivation" => (
                    "SingleSignerEnvelope",
                    "chaos.aimock-process-activation/v1",
                    "ProcessActivation",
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
        V3Schema::HistoricalRecoveryReconciled => {
            validate_historical_reconciliation(object)?;
        }
        V3Schema::RecoveryPlan => {
            validate_pre_recovery_plan_inventories(object)?;
            let mut seen = BTreeMap::<String, (String, String)>::new();
            let mut consumed_producers = BTreeSet::new();
            let plan_id = string(object, "planId")?;
            for element in object["orderedIntents"]
                .as_array()
                .ok_or_else(|| error("orderedIntents must be array"))?
            {
                let item = require_object(element, "RecoveryPlanElement")?;
                let kind = string(item, "kind")?;
                let target = require_object(&item["targetIdentity"], "RecoveryTarget")?;
                let disposition =
                    require_object(&item["intendedLegalDisposition"], "RecoveryDisposition")?;
                if string(target, "kind")? != kind || string(disposition, "kind")? != kind {
                    return Err(error("recovery plan kind/target/disposition drift"));
                }
                let repair = string(item, "repairId")?;
                if seen.contains_key(repair) {
                    return Err(error("duplicate repair ID"));
                }

                let recipes = direct_effect_recipes(target);
                if recipes.len() > 1 {
                    return Err(error("recovery target carries multiple effect recipes"));
                }
                for recipe in &recipes {
                    let predecessor = require_object(
                        &recipe["predecessorSource"],
                        "CurrentRepairIntent predecessor",
                    )?;
                    if string(predecessor, "planId")? != plan_id
                        || string(predecessor, "repairId")? != repair
                        || string(predecessor, "kind")? != kind
                    {
                        return Err(error("effect recipe current intent predecessor mismatch"));
                    }
                }
                if kind == "CloseHandlerAttempt" {
                    let source = require_object(&target["closureSource"], "closureSource")?;
                    let expected_schema = if string(source, "tag")? == "LiveHandlerClosedEvidence" {
                        "chaos.aimock-handler-closed/v3"
                    } else {
                        "chaos.aimock-client-death-attested/v1"
                    };
                    if recipes
                        .first()
                        .and_then(|recipe| recipe["payloadSchemaVersion"].as_str())
                        != Some(expected_schema)
                    {
                        return Err(error("handler closure source/recipe schema drift"));
                    }
                }

                validate_recovery_predecessor_matrix(
                    item,
                    target,
                    recovery_predecessor_class(kind)?,
                    recipes.len() == 1,
                )?;

                if let Some(dependency) = item
                    .get("plannedDependency")
                    .filter(|value| !value.is_null())
                {
                    let dependency = require_object(dependency, "plannedDependency")?;
                    let producer_id = string(dependency, "producerRepairId")?;
                    let producer = seen
                        .get(producer_id)
                        .ok_or_else(|| error("forward or missing recovery dependency"))?;
                    if string(dependency, "producerKind")? != producer.0
                        || string(dependency, "producerDispositionTag")? != producer.1
                    {
                        return Err(error("recovery dependency producer identity drift"));
                    }
                    if !consumed_producers.insert(producer_id.to_owned()) {
                        return Err(error("duplicate recovery dependency edge"));
                    }
                    if !item["observedTargetBytesSha256"].is_null() {
                        return Err(error("planned append cannot carry observed target digest"));
                    }
                }
                seen.insert(
                    repair.to_owned(),
                    (kind.to_owned(), string(disposition, "tag")?.to_owned()),
                );
            }
        }
        V3Schema::RepairIntent => {
            let kind = string(object, "kind")?;
            let target = require_object(&object["targetIdentity"], "RecoveryTarget")?;
            let disposition =
                require_object(&object["intendedLegalDisposition"], "RecoveryDisposition")?;
            let operation = require_object(&object["operationParameters"], "RecoveryOperation")?;
            if string(target, "kind")? != kind
                || string(disposition, "kind")? != kind
                || string(operation, "kind")? != kind
            {
                return Err(error("repair intent kind drift"));
            }
            if operation["targetIdentity"] != object["targetIdentity"]
                || operation["intendedLegalDisposition"] != object["intendedLegalDisposition"]
            {
                return Err(error("repair operation plan-copy drift"));
            }

            let target_recipes = direct_effect_recipes(target);
            let operation_recipes = direct_effect_recipes(operation);
            if target_recipes.len() > 1
                || target_recipes.len() != operation_recipes.len()
                || target_recipes
                    .iter()
                    .zip(operation_recipes.iter())
                    .any(|(target_recipe, operation_recipe)| target_recipe != operation_recipe)
            {
                return Err(error("repair operation effect recipe copy drift"));
            }
            for recipe in &target_recipes {
                let predecessor = require_object(
                    &recipe["predecessorSource"],
                    "CurrentRepairIntent predecessor",
                )?;
                if string(predecessor, "planId")? != string(object, "planId")?
                    || string(predecessor, "repairId")? != string(object, "repairId")?
                    || string(predecessor, "kind")? != kind
                {
                    return Err(error("effect recipe current intent predecessor mismatch"));
                }
            }
            validate_recovery_predecessor_matrix(
                object,
                target,
                recovery_predecessor_class(kind)?,
                target_recipes.len() == 1,
            )?;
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
pub fn signed_control_preimage_v3_for_offline_parity(
    envelope: &Value,
    payload: &[u8],
) -> Result<Vec<u8>, WireError> {
    let object = require_object(envelope, "signed control envelope")?;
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
    push_length(&mut preimage, payload)?;
    Ok(preimage)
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
    let preimage = signed_control_preimage_v3_for_offline_parity(&envelope, &payload)?;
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
fn verified_death_evidence_against_supplied_keys(
    death_envelope: &[u8],
    proof_bytes: &[u8],
    freshness_envelope: &[u8],
    keys: &SuppliedPublicKeyVector,
) -> Result<(Value, Value, Value), WireError> {
    verify_client_death_envelope_signed_against_supplied_keys(death_envelope, keys)?;
    let signed = parse_v3_artifact_for_parity(death_envelope, V3Schema::ClientDeathEnvelopeSigned)?;
    let death_bytes = envelope_payload(require_object(&signed, "signed death")?)?;
    let death = parse_v3_artifact_for_parity(&death_bytes, V3Schema::ClientDeathEnvelope)?;
    let proof = parse_v3_artifact_for_parity(proof_bytes, V3Schema::DeathProof)?;
    let proof_payload = proof["proofPayload"].clone();
    verify_signed_control_envelope_v3_against_supplied_keys(
        freshness_envelope,
        V3Schema::AimockFreshnessLease,
        keys,
    )?;
    let freshness_signed =
        parse_v3_artifact_for_parity(freshness_envelope, V3Schema::SignedControlEnvelope)?;
    let freshness_bytes = envelope_payload(require_object(&freshness_signed, "signed freshness")?)?;
    let freshness = parse_v3_artifact_for_parity(&freshness_bytes, V3Schema::AimockFreshnessLease)?;
    if proof_payload["deathEnvelopeSha256"] != sha256_hex(death_envelope)
        || proof_payload["freshnessLeaseEnvelopeSha256"] != sha256_hex(freshness_envelope)
    {
        return Err(error("death proof exact envelope digest drift"));
    }
    for field in [
        "campaignId",
        "scenarioId",
        "universe",
        "episode",
        "actionId",
        "expectedPriorState",
        "expectedPriorStoreReceipt",
        "attempt",
        "boundClientRef",
        "clientBindingId",
        "clientRef",
        "clientIncarnationRef",
        "handlerRef",
        "processRef",
        "handlerIncarnationRef",
        "lockedProviderIdentityDigest",
        "handlerEnteredReceipt",
        "currentAttemptReceipt",
        "clientHostPid",
        "clientHostStart",
        "receiverEnrollmentDigest",
        "processActivationDigest",
        "admissionHeadDigest",
        "volumeEnrollmentHeadDigest",
    ] {
        if death[field] != proof_payload[field] {
            return Err(error(format!("death/proof {field} drift")));
        }
    }
    for field in [
        "campaignId",
        "scenarioId",
        "universe",
        "receiverEnrollmentDigest",
        "processActivationDigest",
        "admissionHeadDigest",
        "volumeEnrollmentHeadDigest",
    ] {
        let freshness_field = if field == "admissionHeadDigest" {
            "signingAdmissionHeadDigest"
        } else {
            field
        };
        if death[field] != freshness[freshness_field] {
            return Err(error(format!("death/freshness {field} drift")));
        }
    }
    Ok((death, proof_payload, freshness))
}

pub fn verify_client_death_attested_against_supplied_keys(
    bytes: &[u8],
    keys: &SuppliedPublicKeyVector,
) -> Result<CryptographicallyVerifiedAgainstSuppliedKeys, WireError> {
    let outer = parse_v3_artifact_for_parity(bytes, V3Schema::ClientDeathAttested)?;
    let object = require_object(&outer, "ClientDeathAttested")?;
    let death_envelope = BASE64
        .decode(string(object, "deathEnvelopeBytesBase64")?)
        .map_err(|_| error("death envelope base64 invalid"))?;
    let proof = BASE64
        .decode(string(object, "aimockDeathProofBytesBase64")?)
        .map_err(|_| error("death proof base64 invalid"))?;
    let freshness = BASE64
        .decode(string(object, "freshnessLeaseEnvelopeBytesBase64")?)
        .map_err(|_| error("death freshness base64 invalid"))?;
    if object["deathEnvelopeSha256"] != sha256_hex(&death_envelope)
        || object["aimockDeathProofSha256"] != sha256_hex(&proof)
        || object["freshnessLeaseEnvelopeSha256"] != sha256_hex(&freshness)
    {
        return Err(error("outer death exact-byte digest drift"));
    }
    let (death, proof_payload, _) =
        verified_death_evidence_against_supplied_keys(&death_envelope, &proof, &freshness, keys)?;
    for field in [
        "eventId",
        "campaignId",
        "scenarioId",
        "universe",
        "episode",
        "actionId",
        "expectedPriorState",
        "expectedPriorStoreReceipt",
        "attempt",
        "clientHostPid",
        "clientHostStart",
        "receiverEnrollmentDigest",
        "processActivationDigest",
        "admissionHeadDigest",
        "volumeEnrollmentHeadDigest",
    ] {
        if object[field] != death[field]
            || object[field] != proof_payload[field] && field != "eventId"
        {
            return Err(error(format!("outer death {field} drift")));
        }
    }
    Ok(CryptographicallyVerifiedAgainstSuppliedKeys {
        bytes: bytes.to_vec(),
        schema: V3Schema::ClientDeathAttested,
    })
}

pub fn verify_client_replacement_eligibility_against_supplied_keys(
    bytes: &[u8],
    keys: &SuppliedPublicKeyVector,
) -> Result<CryptographicallyVerifiedAgainstSuppliedKeys, WireError> {
    let verified = verify_single_signer_envelope_against_supplied_keys(
        bytes,
        V3Schema::ClientReplacementEligibility,
        "ClientReplacementEligibility",
        "host-witness",
        "cortexkit-chaos-aimock-client-replacement-eligibility/v1",
        keys,
    )?;
    let envelope = parse_v3_artifact_for_parity(bytes, V3Schema::SingleSignerEnvelope)?;
    let replacement_bytes = envelope_payload(require_object(&envelope, "replacement envelope")?)?;
    let replacement =
        parse_v3_artifact_for_parity(&replacement_bytes, V3Schema::ClientReplacementEligibility)?;
    let object = require_object(&replacement, "replacement")?;
    let death_envelope = BASE64
        .decode(string(object, "attempt1DeathEnvelopeBytesBase64")?)
        .map_err(|_| error("replacement death envelope base64 invalid"))?;
    let proof_bytes = BASE64
        .decode(string(object, "attempt1DeathProofBytesBase64")?)
        .map_err(|_| error("replacement death proof base64 invalid"))?;
    let freshness_envelope = BASE64
        .decode(string(object, "freshnessLeaseEnvelopeBytesBase64")?)
        .map_err(|_| error("replacement freshness base64 invalid"))?;
    if object["attempt1DeathEnvelopeSha256"] != sha256_hex(&death_envelope)
        || object["attempt1DeathProofSha256"] != sha256_hex(&proof_bytes)
        || object["freshnessLeaseEnvelopeSha256"] != sha256_hex(&freshness_envelope)
    {
        return Err(error("replacement exact embedded-byte digest drift"));
    }
    let (death, proof_payload, freshness) = verified_death_evidence_against_supplied_keys(
        &death_envelope,
        &proof_bytes,
        &freshness_envelope,
        keys,
    )?;
    if object["attempt"] != 2 || death["attempt"] != 1 || proof_payload["attempt"] != 1 {
        return Err(error(
            "replacement requires attempt-1 death and attempt-2 eligibility",
        ));
    }
    for field in [
        "campaignId",
        "scenarioId",
        "universe",
        "episode",
        "actionId",
        "receiverEnrollmentDigest",
        "processActivationDigest",
        "admissionHeadDigest",
        "volumeEnrollmentHeadDigest",
    ] {
        if object[field] != death[field] || object[field] != proof_payload[field] {
            return Err(error(format!("replacement {field} death/proof drift")));
        }
    }
    for (new_field, old_field) in [
        ("newClientRef", "clientRef"),
        ("newProcessRef", "processRef"),
        ("newClientIncarnationRef", "clientIncarnationRef"),
        ("clientBindingId", "clientBindingId"),
    ] {
        if object[new_field] == death[old_field] {
            return Err(error(format!(
                "replacement {new_field} must differ from attempt-1 {old_field}"
            )));
        }
    }
    if object["newClientHostPid"] == death["clientHostPid"]
        && object["newClientHostStart"] == death["clientHostStart"]
    {
        return Err(error(
            "replacement host PID/start pair must differ from attempt-1 client",
        ));
    }
    if object["providerRequestIdentitySha256"] != death["lockedProviderIdentityDigest"]
        || object["providerRequestIdentitySha256"] != proof_payload["lockedProviderIdentityDigest"]
    {
        return Err(error("replacement client/provider attempt identity drift"));
    }
    if object["priorState"] != death["expectedPriorState"]
        || object["priorStateReceipt"] != death["expectedPriorStoreReceipt"]
        || object["priorStateReceipt"] != proof_payload["expectedPriorStoreReceipt"]
    {
        return Err(error("replacement prior state/receipt death drift"));
    }
    let prior = BASE64
        .decode(string(object, "priorPayloadBytesBase64")?)
        .map_err(|_| error("replacement prior payload base64 invalid"))?;
    if object["priorPayloadSha256"] != sha256_hex(&prior)
        || object["priorStateReceipt"]["payloadSha256"] != sha256_hex(&prior)
    {
        return Err(error("replacement prior payload/receipt digest drift"));
    }
    let prior_value = match string(object, "priorState")? {
        "Held" => parse_v3_artifact_for_parity(&prior, V3Schema::Held)?,
        "ReleaseAuthorized" => {
            let value = parse_v3_artifact_for_parity(&prior, V3Schema::CommandApplied)?;
            if value["resultingState"] != "ReleaseAuthorized" {
                return Err(error("replacement prior release payload state drift"));
            }
            value
        }
        _ => return Err(error("replacement prior state is not allowlisted")),
    };
    let prior_provider = prior_value
        .get("lockedProviderIdentityDigest")
        .or_else(|| prior_value.get("providerRequestIdentitySha256"))
        .ok_or_else(|| error("replacement prior payload lacks provider identity"))?;
    if object["providerRequestIdentitySha256"] != *prior_provider {
        return Err(error("replacement prior/provider identity drift"));
    }
    for field in [
        "campaignId",
        "scenarioId",
        "universe",
        "episode",
        "actionId",
        "receiverEnrollmentDigest",
        "processActivationDigest",
        "armCommandBundleSha256",
        "responseScriptSha256",
        "responseScriptByteLength",
        "responseStatus",
        "responseContentType",
    ] {
        if let Some(value) = prior_value.get(field)
            && object[field] != *value
        {
            return Err(error(format!("replacement prior {field} lineage drift")));
        }
    }
    assert_receipt(&object["attempt1DeathReceipt"], "attempt1DeathReceipt")?;
    assert_receipt(&object["priorStateReceipt"], "priorStateReceipt")?;

    let arm = require_object(&object["armT0PublicationReceipt"], "Arm T0 receipt")?;
    let bundle_bytes_object = require_object(&arm["bundleBytes"], "Arm bundle bytes")?;
    let bundle_bytes = BASE64
        .decode(string(bundle_bytes_object, "bytesBase64")?)
        .map_err(|_| error("Arm bundle base64 invalid"))?;
    if string(bundle_bytes_object, "sha256")? != sha256_hex(&bundle_bytes)
        || canonical_u64(
            string(bundle_bytes_object, "byteLength")?,
            "bundle byteLength",
            false,
        )? != bundle_bytes.len() as u64
        || object["armCommandBundleSha256"] != sha256_hex(&bundle_bytes)
        || arm["commandBundleSha256"] != object["armCommandBundleSha256"]
    {
        return Err(error("replacement Arm bundle publication drift"));
    }
    let bundle = parse_v3_artifact_for_parity(&bundle_bytes, V3Schema::CommandBundle)?;
    let bundle_object = require_object(&bundle, "Arm command bundle")?;
    let action_bytes = BASE64
        .decode(string(bundle_object, "actionIdentityBase64")?)
        .map_err(|_| error("Arm action identity base64 invalid"))?;
    let action = parse_v3_artifact_for_parity(&action_bytes, V3Schema::ActionIdentity)?;
    if bundle["actionIdentitySha256"] != sha256_hex(&action_bytes) {
        return Err(error("Arm action identity digest drift"));
    }
    for field in [
        "campaignId",
        "scenarioId",
        "universe",
        "actionId",
        "receiverEnrollmentDigest",
        "processActivationDigest",
        "volumeEnrollmentHeadDigest",
        "executorTerm",
        "phaseAdmissionSha256",
    ] {
        if object[field] != action[field] {
            return Err(error(format!("replacement Arm action {field} drift")));
        }
    }
    for (replacement_field, bundle_field) in [
        ("responseScriptSha256", "responseScriptSha256"),
        ("responseScriptByteLength", "responseScriptByteLength"),
        ("responseStatus", "responseStatus"),
        ("responseContentType", "responseContentType"),
    ] {
        if object[replacement_field] != bundle[bundle_field] {
            return Err(error(format!(
                "replacement {replacement_field} Arm response drift"
            )));
        }
    }
    for field in [
        "campaignId",
        "scenarioId",
        "universe",
        "receiverEnrollmentDigest",
        "processActivationDigest",
        "volumeEnrollmentHeadDigest",
    ] {
        if object[field] != freshness[field] {
            return Err(error(format!("replacement freshness {field} drift")));
        }
    }
    if object["admissionHeadDigest"] != freshness["signingAdmissionHeadDigest"] {
        return Err(error("replacement freshness admission head drift"));
    }
    Ok(verified)
}

pub fn verify_client_death_envelope_signed_against_supplied_keys(
    bytes: &[u8],
    keys: &SuppliedPublicKeyVector,
) -> Result<CryptographicallyVerifiedAgainstSuppliedKeys, WireError> {
    let envelope = parse_v3_artifact_for_parity(bytes, V3Schema::ClientDeathEnvelopeSigned)?;
    let object = require_object(&envelope, "client death signed envelope")?;
    if string(object, "innerPayloadSchemaVersion")? != V3Schema::ClientDeathEnvelope.version()
        || string(object, "innerPayloadTag")? != "ClientDeathEnvelope"
        || string(object, "signerRole")? != "host-witness"
    {
        return Err(error("client death signed-envelope mapping mismatch"));
    }
    let payload = envelope_payload(object)?;
    parse_v3_artifact_for_parity(&payload, V3Schema::ClientDeathEnvelope)?;
    let key = selected_key(
        keys,
        "host-witness",
        string(object, "signerKeyId")?,
        string(object, "signerSpkiSha256")?,
    )?;
    let preimage =
        domain_payload_preimage("cortexkit-chaos-aimock-client-death-envelope/v1", &payload)?;
    verify_signature(key, &preimage, string(object, "signatureBase64")?)?;
    Ok(CryptographicallyVerifiedAgainstSuppliedKeys {
        bytes: bytes.to_vec(),
        schema: V3Schema::ClientDeathEnvelope,
    })
}

pub fn verify_dual_signer_envelope_against_supplied_keys(
    bytes: &[u8],
    expected_payload: V3Schema,
    expected_tag: &str,
    domain: &str,
    keys: &SuppliedPublicKeyVector,
) -> Result<CryptographicallyVerifiedAgainstSuppliedKeys, WireError> {
    let envelope = parse_v3_artifact_for_parity(bytes, V3Schema::DualSignerEnvelope)?;
    let object = require_object(&envelope, "dual-signer envelope")?;
    if string(object, "innerPayloadSchemaVersion")? != expected_payload.version()
        || string(object, "innerPayloadTag")? != expected_tag
    {
        return Err(error("dual-signer allowlist mismatch"));
    }
    let payload = envelope_payload(object)?;
    parse_v3_artifact_for_parity(&payload, expected_payload)?;
    let preimage = domain_payload_preimage(domain, &payload)?;
    for (role, prefix) in [("runner", "runner"), ("host-witness", "hostWitness")] {
        let key = selected_key(
            keys,
            role,
            string(object, &format!("{prefix}KeyId"))?,
            string(object, &format!("{prefix}SpkiSha256"))?,
        )?;
        verify_signature(
            key,
            &preimage,
            string(object, &format!("{prefix}SignatureBase64"))?,
        )?;
    }
    Ok(CryptographicallyVerifiedAgainstSuppliedKeys {
        bytes: bytes.to_vec(),
        schema: expected_payload,
    })
}
pub fn receiver_attestation_preimage_v3_for_offline_parity(
    value: &Value,
) -> Result<Vec<u8>, WireError> {
    let object = require_object(value, "receiver attestation")?;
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
    Ok(preimage)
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
    let preimage = receiver_attestation_preimage_v3_for_offline_parity(&value)?;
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
    let bundle = parse_v3_artifact_for_parity(input.command_bundle_bytes, V3Schema::CommandBundle)?;
    let p0 = parse_v3_artifact_for_parity(input.command_prepared_bytes, V3Schema::CommandPrepared)?;
    let t1 = parse_v3_artifact_for_parity(input.command_applied_bytes, V3Schema::CommandApplied)?;
    let record = parse_v3_artifact_for_parity(input.command_record_bytes, V3Schema::CommandRecord)?;
    let attestation = parse_v3_artifact_for_parity(
        input.receiver_attestation_bytes,
        V3Schema::ReceiverAttestation,
    )?;
    let decode_bundle_field = |field: &str| {
        BASE64
            .decode(string(require_object(&bundle, "command bundle")?, field)?)
            .map_err(|_| error(format!("{field} base64 invalid")))
    };
    let action_envelope = decode_bundle_field("actionEnvelopeBase64")?;
    let witness_envelope = decode_bundle_field("witnessEnvelopeBase64")?;
    let freshness_envelope = decode_bundle_field("freshnessLeaseEnvelopeBase64")?;
    verify_signed_control_envelope_v3_against_supplied_keys(
        &action_envelope,
        V3Schema::ActionIdentity,
        keys,
    )?;
    verify_signed_control_envelope_v3_against_supplied_keys(
        &witness_envelope,
        V3Schema::AimockWitness,
        keys,
    )?;
    verify_signed_control_envelope_v3_against_supplied_keys(
        &freshness_envelope,
        V3Schema::AimockFreshnessLease,
        keys,
    )?;
    for (field, bytes) in [
        ("actionEnvelopeSha256", action_envelope.as_slice()),
        ("witnessEnvelopeSha256", witness_envelope.as_slice()),
        (
            "freshnessLeaseEnvelopeSha256",
            freshness_envelope.as_slice(),
        ),
    ] {
        if bundle[field] != sha256_hex(bytes) {
            return Err(error(format!("{field} does not bind exact signed bytes")));
        }
    }
    let signed_payload = |bytes: &[u8]| -> Result<(Vec<u8>, Value), WireError> {
        let envelope = parse_v3_artifact_for_parity(bytes, V3Schema::SignedControlEnvelope)?;
        let payload = envelope_payload(require_object(&envelope, "signed control")?)?;
        let value: Value =
            serde_json::from_slice(&payload).map_err(|_| error("signed payload JSON invalid"))?;
        Ok((payload, value))
    };
    let (action_bytes, action) = signed_payload(&action_envelope)?;
    let (_, witness) = signed_payload(&witness_envelope)?;
    let (_, freshness) = signed_payload(&freshness_envelope)?;
    let action_identity = decode_bundle_field("actionIdentityBase64")?;
    if action_identity != action_bytes
        || bundle["actionIdentitySha256"] != sha256_hex(&action_identity)
    {
        return Err(error("action identity bytes/envelope drift"));
    }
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
    for (label, actual, expected) in [
        (
            "T2/P0",
            &t2["preparationReceipt"],
            input.command_prepared_receipt,
        ),
        (
            "T3/P0",
            &t3["preparationReceipt"],
            input.command_prepared_receipt,
        ),
        (
            "T2/T1",
            &t2["committedT1Receipt"],
            input.command_applied_receipt,
        ),
        (
            "T3/T1",
            &t3["committedT1Receipt"],
            input.command_applied_receipt,
        ),
        (
            "T3/T2",
            &t3["commandCommittedT2Receipt"],
            input.command_committed_receipt,
        ),
    ] {
        if actual != expected {
            return Err(error(format!(
                "{label} receipt graph drift: actual={actual} expected={expected}"
            )));
        }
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
    for field in [
        "campaignId",
        "scenarioId",
        "universe",
        "phaseAdmissionSha256",
        "receiverEnrollmentDigest",
        "processActivationDigest",
        "signingAdmissionHeadDigest",
        "pvcUid",
        "volumeHandle",
        "volumeGeneration",
        "volumeEnrollmentHeadDigest",
        "actionId",
        "executorTerm",
        "leaseAcquisitionId",
        "leaseAcquisitionTokenSha256",
        "rootGeneration",
        "storageGeneration",
        "matcherSha256",
        "expectedPriorJournal",
        "operation",
        "episode",
        "nonce",
        "prospectiveAcceptedOrdinal",
        "providerRequestIdentitySha256",
        "controlRequestSha256",
        "witnessValidityEpoch",
    ] {
        let named = [
            ("bundle", bundle.get(field)),
            ("action", action.get(field)),
            ("witness", witness.get(field)),
            ("record", record.get(field)),
            ("attestation", attestation.get(field)),
            ("p0", p0.get(field)),
            ("t2", t2.get(field)),
            ("t3", t3.get(field)),
        ]
        .into_iter()
        .filter_map(|(name, value)| value.map(|value| (name, value)))
        .collect::<Vec<_>>();
        if !named.is_empty() && named.iter().any(|(_, value)| *value != named[0].1) {
            return Err(error(format!(
                "signed control {field} cross-join drift: {named:?}"
            )));
        }
    }
    for field in [
        "campaignId",
        "scenarioId",
        "universe",
        "receiverEnrollmentDigest",
        "processActivationDigest",
        "pvcUid",
        "volumeHandle",
        "volumeGeneration",
        "volumeEnrollmentHeadDigest",
        "signingAdmissionHeadDigest",
        "witnessValidityEpoch",
        "rootGeneration",
        "storageGeneration",
    ] {
        let values = [action.get(field), witness.get(field), freshness.get(field)]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        if values.iter().any(|value| *value != values[0]) {
            return Err(error(format!("freshness/witness/action {field} drift")));
        }
    }
    for (field, expected) in [
        ("actionIdentitySha256", sha256_hex(&action_identity)),
        ("actionEnvelopeSha256", sha256_hex(&action_envelope)),
        ("witnessEnvelopeSha256", sha256_hex(&witness_envelope)),
        (
            "freshnessLeaseEnvelopeSha256",
            sha256_hex(&freshness_envelope),
        ),
        (
            "signingFreshnessLeaseDigest",
            sha256_hex(&freshness_envelope),
        ),
    ] {
        for value in [&bundle, &record, &attestation, &p0, &t2, &t3]
            .into_iter()
            .filter_map(|artifact| artifact.get(field))
        {
            if value != &Value::String(expected.clone()) {
                return Err(error(format!("{field} signed bytes/digest drift")));
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_file(name: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "chaos-wire-v3-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).expect("temp root");
        root.join(name)
    }

    fn write_durable_torn_prefix(
        journal: &mut NativeStoreJournal,
        payload: &[u8],
    ) -> Result<(), WireError> {
        if journal.poisoned {
            return Err(error("journal writer is poisoned"));
        }
        journal.validate_verified_descriptor()?;
        let preview = journal.preview(payload)?;
        let prefix_length = (preview.frame_bytes.len() / 2).max(1);
        journal
            .file
            .seek(SeekFrom::Start(
                preview
                    .predicted
                    .start_offset
                    .parse()
                    .map_err(|_| error("preview start offset invalid"))?,
            ))
            .map_err(|source| error(format!("partial-write seek failed: {source}")))?;
        journal
            .file
            .write_all(&preview.frame_bytes[..prefix_length])
            .map_err(|source| error(format!("partial-write prefix failed: {source}")))?;
        journal.file.sync_all().map_err(|source| {
            journal.poisoned = true;
            error(format!(
                "partial-write prefix fsync failed and poisoned writer: {source}"
            ))
        })?;
        journal.poisoned = true;
        Err(error(
            "injected failure after crash-durable journal prefix fsync and before remaining write",
        ))
    }

    #[test]
    fn private_torn_prefix_helper_poisons_without_receipt_and_replay_rejects() {
        let path = temp_file(AUDIT_JOURNAL_ID);
        let directory = VerifiedStoreDirectory::open(path.parent().unwrap()).unwrap();
        let (mut journal, receipts) = directory.open_journal(AUDIT_JOURNAL_ID).unwrap();
        assert!(receipts.is_empty());
        assert!(
            write_durable_torn_prefix(&mut journal, br#"{"schemaVersion":"private-torn-prefix"}"#)
                .unwrap_err()
                .to_string()
                .contains("crash-durable")
        );
        assert!(
            journal
                .append_and_sync(br#"{}"#)
                .unwrap_err()
                .to_string()
                .contains("poisoned")
        );
        drop(journal);
        assert!(!std::fs::read(&path).unwrap().is_empty());
        let directory = VerifiedStoreDirectory::open(path.parent().unwrap()).unwrap();
        assert!(directory.open_journal(AUDIT_JOURNAL_ID).is_err());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn deterministic_encoder_and_real_append_replay_receipt() {
        let payload = canonical_value(&json!({"schemaVersion":"chaos.aimock-abandoned/v3","kind":"Abandoned","campaignId":"c","scenarioId":"C03","universe":0,"episode":1,"actionId":"a","priorJournal":{"episodeState":"NoEpisode","storeAppendReceipt":null},"terminalState":"Abandoned","cause":"CrashRecoveredBeforeDelivery","diagnosticDetail":null,"proofRef":"p"})).into_bytes();
        let first = encode_native_store_frame_v3(&payload, EPISODE_JOURNAL_ID, 1, ZERO_SHA256)
            .expect("encode");
        let second = encode_native_store_frame_v3(&payload, EPISODE_JOURNAL_ID, 1, ZERO_SHA256)
            .expect("encode");
        assert_eq!(first, second);
        let path = temp_file("episodes.jsonl");
        let directory =
            VerifiedStoreDirectory::open(path.parent().unwrap()).expect("secure directory");
        let (mut journal, replayed) = directory.open_journal(EPISODE_JOURNAL_ID).expect("open");
        assert!(replayed.is_empty());
        let preview = journal.preview(&payload).expect("preview");
        let receipt = journal.append_and_sync(&payload).expect("append");
        assert_eq!(preview.predicted.frame_digest, receipt.frame_digest);
        assert_eq!(preview.predicted.head_digest, receipt.head_digest);
        assert_eq!(preview.predicted.end_offset, receipt.end_offset);
        drop(journal);
        let directory =
            VerifiedStoreDirectory::open(path.parent().unwrap()).expect("secure reopen directory");
        let (_, receipts) = directory.open_journal(EPISODE_JOURNAL_ID).expect("replay");
        assert_eq!(receipts, vec![receipt]);
        std::fs::remove_dir_all(path.parent().expect("parent")).expect("cleanup");
    }
}
