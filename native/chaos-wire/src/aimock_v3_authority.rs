//! Kernel-backed trust roots for the production v3 authority sidecar.
//!
//! Construction starts from a verified Store directory and kernel descriptors. Caller-supplied
//! keyrings, paths, clocks, and replay summaries cannot be converted into these capabilities.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::aimock_v3::{
    AUDIT_JOURNAL_ID, AUTHORITY_JOURNAL_ID, COMMAND_JOURNAL_ID, DescriptorReplaySnapshot,
    EPISODE_JOURNAL_ID, NativeStoreJournal, StoreAppendReceipt, SuppliedPublicKey,
    SuppliedPublicKeyVector, V3Schema, VerifiedStoreDirectory, ZERO_SHA256,
    parse_v3_artifact_for_parity, verify_dual_signer_envelope_against_supplied_keys,
    verify_single_signer_envelope_against_supplied_keys,
};
use crate::{WireError, canonical_value};

const STORE_ROOT: &str = "/var/lib/cortexkit/chaos-aimock";
const RECEIVER_LOCK_ENTRY: &str = "receiver.lock";
const COMMAND_BUNDLES_ENTRY: &str = "command-bundles";
const COMMAND_BUNDLE_SHA256_ENTRY: &str = "sha256";
const INGRESS_BODIES_ENTRY: &str = "ingress-bodies";
const QUARANTINE_ENTRY: &str = "quarantine";
const AUTHORITY_RECORD_SCHEMA: &str = "chaos.aimock-authority-record/v1";
const SINGLE_SIGNER_SCHEMA: &str = "chaos.aimock-single-signer-envelope/v1";
const MAX_LIFECYCLE_BYTES: usize = 1024 * 1024;
const SPKI_PREFIX: &[u8] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn failure(message: impl Into<String>) -> WireError {
    WireError(message.into())
}

fn object<'a>(value: &'a Value, label: &str) -> Result<&'a Map<String, Value>, WireError> {
    value
        .as_object()
        .ok_or_else(|| failure(format!("{label} must be an object")))
}

fn field<'a>(value: &'a Value, name: &str) -> Result<&'a Value, WireError> {
    value
        .get(name)
        .ok_or_else(|| failure(format!("{name} is missing")))
}

fn text<'a>(value: &'a Value, name: &str) -> Result<&'a str, WireError> {
    field(value, name)?
        .as_str()
        .ok_or_else(|| failure(format!("{name} must be a string")))
}

fn decode(value: &Value, name: &str, maximum: usize) -> Result<Vec<u8>, WireError> {
    let encoded = text(value, name)?;
    let bytes = BASE64
        .decode(encoded)
        .map_err(|_| failure(format!("{name} is not canonical base64")))?;
    if bytes.len() > maximum || BASE64.encode(&bytes) != encoded {
        return Err(failure(format!("{name} is not canonical base64")));
    }
    Ok(bytes)
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn canonical(value: &Value) -> Vec<u8> {
    canonical_value(value).into_bytes()
}

fn domain_digest(domain: &str, value: &Value) -> Result<String, WireError> {
    let bytes = canonical(value);
    let length = u32::try_from(bytes.len()).map_err(|_| failure("digest input exceeds u32"))?;
    let mut preimage = domain.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&length.to_be_bytes());
    preimage.extend_from_slice(&bytes);
    Ok(digest(&preimage))
}

fn domain_digest_u64(domain: &str, value: &Value) -> Result<String, WireError> {
    let bytes = canonical(value);
    let length = u64::try_from(bytes.len()).map_err(|_| failure("digest input exceeds u64"))?;
    let mut preimage = domain.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&length.to_be_bytes());
    preimage.extend_from_slice(&bytes);
    Ok(digest(&preimage))
}

fn canonical_decimal(value: &str, label: &str) -> Result<u64, WireError> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || value.bytes().any(|byte| !byte.is_ascii_digit())
    {
        return Err(failure(format!("{label} is not canonical decimal u64")));
    }
    value
        .parse::<u64>()
        .map_err(|_| failure(format!("{label} exceeds u64")))
}

#[derive(Clone)]
struct TrustedBootstrapKey {
    role: String,
    key_id: String,
    spki_sha256: String,
    raw_public_key: [u8; 32],
}

/// Opaque output of the native host-bootstrap verifier.
///
/// There is deliberately no constructor from supplied keys, parsed JSON, digests, corpus values,
/// or transport proofs. A later adapter may construct this only from host-verified evidence.
struct VerifiedHostBootstrapRoots {
    pre_lock_session_hello_bytes: Vec<u8>,
    public_authority_inputs_bytes: Vec<u8>,
    active_campaign_bytes: Vec<u8>,
    host_witness_enrollment_bytes: Vec<u8>,
    campaign_id: String,
    scenario_id: String,
    universe: u64,
    active_marker_digest: String,
    admission_head_digest: String,
    pvc_uid: String,
    volume_handle: String,
    volume_generation: u64,
    volume_enrollment_head_digest: String,
    signed_volume_head_envelope_bytes: Vec<u8>,
    connection_challenge: [u8; 32],
    trusted_keys: Vec<TrustedBootstrapKey>,
}

#[derive(Clone, Copy)]
struct RequiredStoreOwner {
    uid: u32,
    gid: u32,
}

struct DirectoryCapability {
    descriptor: File,
    parent: File,
    entry_name: CString,
    role: &'static str,
    device: u64,
    inode: u64,
}

impl DirectoryCapability {
    fn open_child(
        parent: &File,
        entry_name: &str,
        role: &'static str,
        owner: RequiredStoreOwner,
    ) -> Result<Self, WireError> {
        let name = CString::new(entry_name).map_err(|_| failure("fixed directory name has NUL"))?;
        let parent = parent
            .try_clone()
            .map_err(|source| failure(format!("fixed {role} parent clone failed: {source}")))?;
        let descriptor = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if descriptor < 0 {
            return Err(failure(format!(
                "required fixed {role} directory open failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let descriptor = unsafe { File::from_raw_fd(descriptor) };
        let metadata = descriptor
            .metadata()
            .map_err(|source| failure(format!("fixed {role} directory fstat failed: {source}")))?;
        if metadata.mode() & 0o170000 != 0o040000
            || metadata.mode() & 0o7777 != 0o750
            || metadata.uid() != owner.uid
            || metadata.gid() != owner.gid
        {
            return Err(failure(format!(
                "fixed {role} directory type/mode/owner drift"
            )));
        }
        let flags = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFD) };
        if flags < 0 || flags & libc::FD_CLOEXEC == 0 {
            return Err(failure(format!("fixed {role} directory lacks CLOEXEC")));
        }
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            descriptor,
            parent,
            entry_name: name,
            role,
        })
    }

    fn assert_live(&self, owner: RequiredStoreOwner) -> Result<(), WireError> {
        let metadata = self
            .descriptor
            .metadata()
            .map_err(|source| failure(format!("{} directory fstat failed: {source}", self.role)))?;
        let enrolled = unsafe {
            libc::openat(
                self.parent.as_raw_fd(),
                self.entry_name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if enrolled < 0 {
            return Err(failure(format!(
                "{} enrolled directory reopen failed: {}",
                self.role,
                std::io::Error::last_os_error()
            )));
        }
        let enrolled = unsafe { File::from_raw_fd(enrolled) };
        let enrolled_metadata = enrolled.metadata().map_err(|source| {
            failure(format!(
                "{} enrolled directory fstat failed: {source}",
                self.role
            ))
        })?;
        if metadata.dev() != self.device
            || metadata.ino() != self.inode
            || enrolled_metadata.dev() != self.device
            || enrolled_metadata.ino() != self.inode
            || metadata.mode() & 0o170000 != 0o040000
            || metadata.mode() & 0o7777 != 0o750
            || metadata.uid() != owner.uid
            || metadata.gid() != owner.gid
            || enrolled_metadata.mode() != metadata.mode()
            || enrolled_metadata.uid() != metadata.uid()
            || enrolled_metadata.gid() != metadata.gid()
        {
            return Err(failure(format!("{} directory capability drift", self.role)));
        }
        Ok(())
    }
}

struct FixedDirectoryCapabilities {
    command_bundle_parent: DirectoryCapability,
    command_bundles: DirectoryCapability,
    ingress_bodies: DirectoryCapability,
    quarantine: DirectoryCapability,
    owner: RequiredStoreOwner,
}

impl FixedDirectoryCapabilities {
    fn open(root: &VerifiedStoreDirectory, owner: RequiredStoreOwner) -> Result<Self, WireError> {
        let root_descriptor = root.duplicate_descriptor()?;
        let root_metadata = root_descriptor
            .metadata()
            .map_err(|source| failure(format!("fixed Store root fstat failed: {source}")))?;
        if root_metadata.mode() & 0o170000 != 0o040000
            || root_metadata.mode() & 0o7777 != 0o750
            || root_metadata.uid() != owner.uid
            || root_metadata.gid() != owner.gid
        {
            return Err(failure("fixed Store root type/mode/owner drift"));
        }
        let command_parent = DirectoryCapability::open_child(
            &root_descriptor,
            COMMAND_BUNDLES_ENTRY,
            "CommandBundleParent",
            owner,
        )?;
        let command_bundles = DirectoryCapability::open_child(
            &command_parent.descriptor,
            COMMAND_BUNDLE_SHA256_ENTRY,
            "CommandBundleDirectory",
            owner,
        )?;
        let ingress_bodies = DirectoryCapability::open_child(
            &root_descriptor,
            INGRESS_BODIES_ENTRY,
            "IngressBodyDirectory",
            owner,
        )?;
        let quarantine = DirectoryCapability::open_child(
            &root_descriptor,
            QUARANTINE_ENTRY,
            "QuarantineDirectory",
            owner,
        )?;
        Ok(Self {
            command_bundle_parent: command_parent,
            command_bundles,
            ingress_bodies,
            quarantine,
            owner,
        })
    }

    fn assert_live(&self) -> Result<(), WireError> {
        self.command_bundle_parent.assert_live(self.owner)?;
        self.command_bundles.assert_live(self.owner)?;
        self.ingress_bodies.assert_live(self.owner)?;
        self.quarantine.assert_live(self.owner)
    }
}

struct ReceiverLockGuard {
    descriptor: File,
    root_directory: File,
    device: u64,
    inode: u64,
    owner: RequiredStoreOwner,
}

impl ReceiverLockGuard {
    fn acquire(
        root: &VerifiedStoreDirectory,
        owner: RequiredStoreOwner,
    ) -> Result<Self, WireError> {
        let root_descriptor = root.duplicate_descriptor()?;
        let name = CString::new(RECEIVER_LOCK_ENTRY).expect("fixed receiver lock name has no NUL");
        let existing = unsafe {
            libc::openat(
                root_descriptor.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        let (descriptor, created) = if existing >= 0 {
            (existing, false)
        } else {
            let source = std::io::Error::last_os_error();
            if source.raw_os_error() != Some(libc::ENOENT) {
                return Err(failure(format!("receiver.lock open failed: {source}")));
            }
            let created = unsafe {
                libc::openat(
                    root_descriptor.as_raw_fd(),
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
                return Err(failure(format!(
                    "receiver.lock create failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            (created, true)
        };
        let descriptor = unsafe { File::from_raw_fd(descriptor) };
        if created {
            if unsafe { libc::fchmod(descriptor.as_raw_fd(), 0o640) } != 0 {
                return Err(failure(format!(
                    "receiver.lock fchmod failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            descriptor
                .sync_all()
                .map_err(|source| failure(format!("receiver.lock fsync failed: {source}")))?;
            root_descriptor
                .sync_all()
                .map_err(|source| failure(format!("Store root fsync failed: {source}")))?;
        }
        let metadata = descriptor
            .metadata()
            .map_err(|source| failure(format!("receiver.lock fstat failed: {source}")))?;
        if metadata.mode() & 0o170000 != 0o100000
            || metadata.mode() & 0o7777 != 0o640
            || metadata.nlink() != 1
            || metadata.uid() != owner.uid
            || metadata.gid() != owner.gid
        {
            return Err(failure("receiver.lock type/link/mode/owner drift"));
        }
        if unsafe { libc::flock(descriptor.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(failure(format!(
                "receiver.lock is already held: {}",
                std::io::Error::last_os_error()
            )));
        }
        #[cfg(target_os = "linux")]
        {
            let mut fcntl_lock = libc::flock {
                l_type: libc::F_WRLCK as i16,
                l_whence: libc::SEEK_SET as i16,
                l_start: 0,
                l_len: 0,
                l_pid: 0,
            };
            if unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_SETLK, &mut fcntl_lock) } != 0 {
                unsafe {
                    libc::flock(descriptor.as_raw_fd(), libc::LOCK_UN);
                }
                return Err(failure(format!(
                    "receiver.lock fcntl exclusion failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
        }
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            descriptor,
            root_directory: root_descriptor,
            owner,
        })
    }

    fn assert_held(&self) -> Result<(), WireError> {
        let metadata = self
            .descriptor
            .metadata()
            .map_err(|source| failure(format!("receiver.lock live fstat failed: {source}")))?;
        let name = CString::new(RECEIVER_LOCK_ENTRY).expect("fixed receiver lock name has no NUL");
        let enrolled = unsafe {
            libc::openat(
                self.root_directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if enrolled < 0 {
            return Err(failure(format!(
                "receiver.lock enrolled entry reopen failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let enrolled = unsafe { File::from_raw_fd(enrolled) };
        let enrolled_metadata = enrolled
            .metadata()
            .map_err(|source| failure(format!("receiver.lock enrolled fstat failed: {source}")))?;
        if metadata.dev() != self.device
            || metadata.ino() != self.inode
            || enrolled_metadata.dev() != self.device
            || enrolled_metadata.ino() != self.inode
            || metadata.nlink() != 1
            || metadata.mode() & 0o170000 != 0o100000
            || metadata.mode() & 0o7777 != 0o640
            || metadata.uid() != self.owner.uid
            || metadata.gid() != self.owner.gid
            || enrolled_metadata.nlink() != metadata.nlink()
            || enrolled_metadata.mode() != metadata.mode()
            || enrolled_metadata.uid() != metadata.uid()
            || enrolled_metadata.gid() != metadata.gid()
        {
            return Err(failure("receiver.lock capability drift"));
        }
        Ok(())
    }

    fn identity(&self) -> (u64, u64) {
        (self.device, self.inode)
    }
}

impl Drop for ReceiverLockGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        {
            let mut fcntl_lock = libc::flock {
                l_type: libc::F_UNLCK as i16,
                l_whence: libc::SEEK_SET as i16,
                l_start: 0,
                l_len: 0,
                l_pid: 0,
            };
            unsafe {
                libc::fcntl(self.descriptor.as_raw_fd(), libc::F_SETLK, &mut fcntl_lock);
            }
        }
        unsafe {
            libc::flock(self.descriptor.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(test)]
struct TestStoreRoot {
    path: std::path::PathBuf,
    owner: RequiredStoreOwner,
}

struct InheritedFdProcessHardeningProof {
    sidecar_process: Value,
    held_receiver_lock_evidence: Value,
    store_mount_identity: Value,
}

fn verify_hardening_capability_evidence(
    hardening: &InheritedFdProcessHardeningProof,
    store_root: &VerifiedStoreDirectory,
    receiver_lock: &ReceiverLockGuard,
) -> Result<(), WireError> {
    let (lock_device, lock_inode) = receiver_lock.identity();
    let held = object(
        &hardening.held_receiver_lock_evidence,
        "held receiver lock evidence",
    )?;
    if text(&hardening.held_receiver_lock_evidence, "lockDevice")? != lock_device.to_string()
        || text(&hardening.held_receiver_lock_evidence, "lockInode")? != lock_inode.to_string()
        || held.get("ownerProcess") != Some(&hardening.sidecar_process)
        || held.get("lockMode").and_then(Value::as_str) != Some("ExclusiveFcntl")
    {
        return Err(failure(
            "signed held-lock evidence differs from the live receiver.lock capability",
        ));
    }
    let (root_device, root_inode) = store_root.descriptor_identity();
    let mount = &hardening.store_mount_identity;
    if text(mount, "mountDevice")? != root_device
        || text(mount, "mountInode")? != root_inode
        || mount
            .pointer("/rootDirectoryIdentity/device")
            .and_then(Value::as_str)
            != Some(root_device)
        || mount
            .pointer("/rootDirectoryIdentity/inode")
            .and_then(Value::as_str)
            != Some(root_inode)
    {
        return Err(failure(
            "signed Store mount evidence differs from the live Store root capability",
        ));
    }
    Ok(())
}

trait TrustedMonotonicClock {
    fn boot_id(&self) -> Result<String, WireError>;
    fn now_boottime(&self) -> Result<u64, WireError>;
}

struct LinuxBoottimeClock;

impl TrustedMonotonicClock for LinuxBoottimeClock {
    fn boot_id(&self) -> Result<String, WireError> {
        #[cfg(target_os = "linux")]
        {
            let value = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .map_err(|source| failure(format!("boot ID read failed: {source}")))?;
            let value = value.trim_end_matches(['\r', '\n']);
            if value.is_empty() || value.len() > 256 {
                return Err(failure("boot ID is outside its fixed bound"));
            }
            Ok(value.to_owned())
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(failure("production CLOCK_BOOTTIME is Linux-only"))
        }
    }

    fn now_boottime(&self) -> Result<u64, WireError> {
        #[cfg(target_os = "linux")]
        {
            let mut value = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            let result = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut value) };
            if result != 0 || value.tv_sec < 0 || value.tv_nsec < 0 {
                return Err(failure(format!(
                    "CLOCK_BOOTTIME read failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            u64::try_from(value.tv_sec).map_err(|_| failure("CLOCK_BOOTTIME seconds exceed u64"))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(failure("production CLOCK_BOOTTIME is Linux-only"))
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ValidityWindow {
    boot_id: String,
    not_before: u64,
    expires_at: u64,
}

impl ValidityWindow {
    fn from_payload(payload: &Value) -> Result<Self, WireError> {
        let boot_id = text(payload, "bootId")?.to_owned();
        let not_before = canonical_decimal(text(payload, "notBefore")?, "notBefore")?;
        let expires_at = canonical_decimal(text(payload, "expiresAt")?, "expiresAt")?;
        if not_before >= expires_at {
            return Err(failure("lifecycle validity is not strictly increasing"));
        }
        Ok(Self {
            boot_id,
            not_before,
            expires_at,
        })
    }

    fn assert_live(&self, clock: &dyn TrustedMonotonicClock) -> Result<(), WireError> {
        let boot_id = clock.boot_id()?;
        let now = clock.now_boottime()?;
        if boot_id != self.boot_id || now < self.not_before || now >= self.expires_at {
            return Err(failure("authority freshness is not currently valid"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ObservedFrame {
    payload: Vec<u8>,
    value: Value,
    schema: V3Schema,
    receipt: StoreAppendReceipt,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct JournalReplay {
    frames: Vec<ObservedFrame>,
}

impl JournalReplay {
    fn latest_receipt(&self) -> Option<&StoreAppendReceipt> {
        self.frames.last().map(|frame| &frame.receipt)
    }
}

struct StoreJournals {
    authority: NativeStoreJournal,
    episodes: NativeStoreJournal,
    commands: NativeStoreJournal,
    audit: NativeStoreJournal,
    replay: BTreeMap<&'static str, JournalReplay>,
}

impl StoreJournals {
    fn open(directory: &VerifiedStoreDirectory) -> Result<Self, WireError> {
        let (authority, authority_replay) = open_journal(directory, AUTHORITY_JOURNAL_ID)?;
        let (episodes, episode_replay) = open_journal(directory, EPISODE_JOURNAL_ID)?;
        let (commands, command_replay) = open_journal(directory, COMMAND_JOURNAL_ID)?;
        let (audit, audit_replay) = open_journal(directory, AUDIT_JOURNAL_ID)?;
        let replay = BTreeMap::from([
            (AUTHORITY_JOURNAL_ID, authority_replay),
            (EPISODE_JOURNAL_ID, episode_replay),
            (COMMAND_JOURNAL_ID, command_replay),
            (AUDIT_JOURNAL_ID, audit_replay),
        ]);
        Ok(Self {
            authority,
            episodes,
            commands,
            audit,
            replay,
        })
    }

    fn replay(&self, journal_id: &str) -> Result<&JournalReplay, WireError> {
        self.replay
            .get(journal_id)
            .ok_or_else(|| failure("journal is outside the fixed Store roster"))
    }

    fn assert_live(&self) -> Result<(), WireError> {
        for (journal_id, journal) in [
            (AUTHORITY_JOURNAL_ID, &self.authority),
            (EPISODE_JOURNAL_ID, &self.episodes),
            (COMMAND_JOURNAL_ID, &self.commands),
            (AUDIT_JOURNAL_ID, &self.audit),
        ] {
            journal.assert_live_at_head(self.replay(journal_id)?.latest_receipt())?;
        }
        Ok(())
    }

    fn append(
        &mut self,
        journal_id: &'static str,
        payload: &[u8],
        schema: V3Schema,
    ) -> Result<StoreAppendReceipt, WireError> {
        self.assert_live()?;
        let value = parse_v3_artifact_for_parity(payload, schema)?;
        let journal = match journal_id {
            AUTHORITY_JOURNAL_ID => &mut self.authority,
            EPISODE_JOURNAL_ID => &mut self.episodes,
            COMMAND_JOURNAL_ID => &mut self.commands,
            AUDIT_JOURNAL_ID => &mut self.audit,
            _ => return Err(failure("journal is outside the fixed Store roster")),
        };
        let receipt = journal.append_and_sync(payload)?;
        self.replay
            .get_mut(journal_id)
            .expect("fixed replay map is complete")
            .frames
            .push(ObservedFrame {
                payload: payload.to_vec(),
                value,
                schema,
                receipt: receipt.clone(),
            });
        Ok(receipt)
    }
}

fn open_journal(
    directory: &VerifiedStoreDirectory,
    journal_id: &'static str,
) -> Result<(NativeStoreJournal, JournalReplay), WireError> {
    let (mut journal, _) = directory.open_journal(journal_id)?;
    let snapshot = journal.descriptor_replay_snapshot()?;
    let replay = journal_replay(journal_id, snapshot)?;
    Ok((journal, replay))
}

fn journal_replay(
    journal_id: &'static str,
    snapshot: DescriptorReplaySnapshot,
) -> Result<JournalReplay, WireError> {
    if snapshot.journal_id() != journal_id {
        return Err(failure("same-descriptor replay journal identity drift"));
    }
    let mut frames = Vec::with_capacity(snapshot.frames().len());
    for entry in snapshot.frames() {
        let raw: Value = serde_json::from_slice(entry.payload())
            .map_err(|source| failure(format!("journal payload is not JSON: {source}")))?;
        let schema = V3Schema::from_version(text(&raw, "schemaVersion")?)
            .ok_or_else(|| failure("journal payload schema is outside the approved v3 roster"))?;
        let value = parse_v3_artifact_for_parity(entry.payload(), schema)?;
        if entry.receipt().journal_id() != journal_id
            || digest(entry.payload()) != entry.receipt().payload_sha256()
        {
            return Err(failure("same-descriptor replay payload/receipt drift"));
        }
        frames.push(ObservedFrame {
            payload: entry.payload().to_vec(),
            value,
            schema,
            receipt: entry.receipt().clone(),
        });
    }
    let terminal = snapshot.terminal_head();
    let (sequence, end_offset, head_digest) =
        frames.last().map_or(("0", "0", ZERO_SHA256), |frame| {
            (
                frame.receipt.sequence(),
                frame.receipt.end_offset(),
                frame.receipt.head_digest(),
            )
        });
    if text(terminal, "schemaVersion")? != "chaos.aimock-journal-head-binding/v1"
        || text(terminal, "tag")? != "JournalHeadBinding"
        || text(terminal, "journalId")? != journal_id
        || text(terminal, "sequence")? != sequence
        || text(terminal, "endOffset")? != end_offset
        || text(terminal, "headDigest")? != head_digest
    {
        return Err(failure("same-descriptor replay terminal head drift"));
    }
    Ok(JournalReplay { frames })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AuthorityRecordKind {
    NoPriorEnrollment,
    ReceiverSuperseded,
    ReceiverEnrollment,
    StoreReplayHeadReceipt,
    VolumeEnrollmentHeadAcknowledged,
    ProcessActivation,
    FreshnessHead,
    Revocation,
    SafePrefixRecoveryCompleted,
    AuthorityReadiness,
}

impl AuthorityRecordKind {
    fn parse(value: &str) -> Result<Self, WireError> {
        match value {
            "NoPriorEnrollment" => Ok(Self::NoPriorEnrollment),
            "ReceiverSuperseded" => Ok(Self::ReceiverSuperseded),
            "ReceiverEnrollment" => Ok(Self::ReceiverEnrollment),
            "StoreReplayHeadReceipt" => Ok(Self::StoreReplayHeadReceipt),
            "VolumeEnrollmentHeadAcknowledged" => Ok(Self::VolumeEnrollmentHeadAcknowledged),
            "ProcessActivation" => Ok(Self::ProcessActivation),
            "FreshnessHead" => Ok(Self::FreshnessHead),
            "Revocation" => Ok(Self::Revocation),
            "SafePrefixRecoveryCompleted" => Ok(Self::SafePrefixRecoveryCompleted),
            "AuthorityReadiness" => Ok(Self::AuthorityReadiness),
            _ => Err(failure("unknown authority record kind")),
        }
    }

    fn wire_name(self) -> &'static str {
        match self {
            Self::NoPriorEnrollment => "NoPriorEnrollment",
            Self::ReceiverSuperseded => "ReceiverSuperseded",
            Self::ReceiverEnrollment => "ReceiverEnrollment",
            Self::StoreReplayHeadReceipt => "StoreReplayHeadReceipt",
            Self::VolumeEnrollmentHeadAcknowledged => "VolumeEnrollmentHeadAcknowledged",
            Self::ProcessActivation => "ProcessActivation",
            Self::FreshnessHead => "FreshnessHead",
            Self::Revocation => "Revocation",
            Self::SafePrefixRecoveryCompleted => "SafePrefixRecoveryCompleted",
            Self::AuthorityReadiness => "AuthorityReadiness",
        }
    }

    fn schema(self) -> V3Schema {
        match self {
            Self::NoPriorEnrollment => V3Schema::NoPriorEnrollment,
            Self::ReceiverSuperseded => V3Schema::ReceiverSupersession,
            Self::ReceiverEnrollment => V3Schema::ReceiverEnrollment,
            Self::StoreReplayHeadReceipt => V3Schema::StoreReplayHeadReceipt,
            Self::VolumeEnrollmentHeadAcknowledged => V3Schema::VolumeEnrollmentHead,
            Self::ProcessActivation => V3Schema::ProcessActivation,
            Self::FreshnessHead => V3Schema::FreshnessHead,
            Self::Revocation => V3Schema::Revocation,
            Self::SafePrefixRecoveryCompleted => V3Schema::SafePrefixRecoveryCompleted,
            Self::AuthorityReadiness => V3Schema::AuthorityReadiness,
        }
    }

    fn tag(self) -> &'static str {
        match self {
            Self::ReceiverSuperseded => "ReceiverSupersession",
            Self::VolumeEnrollmentHeadAcknowledged => "VolumeEnrollmentHead",
            other => other.wire_name(),
        }
    }

    fn encoding(self) -> &'static str {
        match self {
            Self::NoPriorEnrollment | Self::ReceiverSuperseded | Self::Revocation => {
                "DualSignerEnvelope"
            }
            Self::SafePrefixRecoveryCompleted => "CanonicalPayload",
            _ => "SingleSignerEnvelope",
        }
    }

    fn signer(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::ReceiverEnrollment => {
                Some(("host-witness", "cortexkit-chaos-receiver-enrollment/v1"))
            }
            Self::StoreReplayHeadReceipt => Some((
                "authority-sidecar",
                "cortexkit-chaos-aimock-store-replay-head-receipt/v1",
            )),
            Self::VolumeEnrollmentHeadAcknowledged => {
                Some(("runner", "cortexkit-chaos-volume-enrollment-head/v1"))
            }
            Self::ProcessActivation => {
                Some(("host-witness", "cortexkit-chaos-process-activation/v1"))
            }
            Self::FreshnessHead => Some(("host-witness", "cortexkit-chaos-freshness-head/v1")),
            Self::AuthorityReadiness => Some((
                "authority-sidecar",
                "cortexkit-chaos-aimock-authority-readiness/v1",
            )),
            _ => None,
        }
    }

    fn dual_domain(self) -> Option<&'static str> {
        match self {
            Self::NoPriorEnrollment => Some("cortexkit-chaos-no-prior-enrollment/v1"),
            Self::ReceiverSuperseded => Some("cortexkit-chaos-aimock-receiver-supersession/v1"),
            Self::Revocation => Some("cortexkit-chaos-aimock-revocation/v1"),
            _ => None,
        }
    }
}

struct ParsedAuthorityRecord {
    kind: AuthorityRecordKind,
    encoded_payload: Vec<u8>,
    inner: Value,
}

fn supplied_keys(
    roots: &VerifiedHostBootstrapRoots,
    receiver: Option<&TrustedBootstrapKey>,
) -> SuppliedPublicKeyVector {
    let mut keys = roots.trusted_keys.clone();
    if let Some(receiver) = receiver {
        keys.push(receiver.clone());
    }
    keys.sort_by(|left, right| (&left.role, &left.key_id).cmp(&(&right.role, &right.key_id)));
    SuppliedPublicKeyVector {
        schema_version: "chaos.offline.aimock-supplied-public-keys/v1".to_owned(),
        tag: "SuppliedPublicKeyVector".to_owned(),
        items: keys
            .into_iter()
            .map(|key| SuppliedPublicKey {
                schema_version: "chaos.offline.aimock-supplied-public-key/v1".to_owned(),
                tag: "SuppliedPublicKey".to_owned(),
                role: key.role,
                key_id: key.key_id,
                spki_sha256: key.spki_sha256,
                public_key_base64: BASE64.encode(key.raw_public_key),
            })
            .collect(),
    }
}

fn parse_authority_record(
    bytes: &[u8],
    roots: &VerifiedHostBootstrapRoots,
    receiver: Option<&TrustedBootstrapKey>,
) -> Result<ParsedAuthorityRecord, WireError> {
    let record = parse_v3_artifact_for_parity(bytes, V3Schema::AuthorityRecord)?;
    let kind = AuthorityRecordKind::parse(text(&record, "recordKind")?)?;
    let encoded = decode(&record, "payloadBytesBase64", MAX_LIFECYCLE_BYTES)?;
    let inner_bytes = if kind.encoding() == "CanonicalPayload" {
        encoded.clone()
    } else {
        let envelope = parse_v3_artifact_for_parity(
            &encoded,
            if kind.encoding() == "SingleSignerEnvelope" {
                V3Schema::SingleSignerEnvelope
            } else {
                V3Schema::DualSignerEnvelope
            },
        )?;
        decode(&envelope, "payloadBase64", MAX_LIFECYCLE_BYTES)?
    };
    let inner = parse_v3_artifact_for_parity(&inner_bytes, kind.schema())?;
    let keys = supplied_keys(roots, receiver);
    if let Some((role, domain)) = kind.signer() {
        verify_single_signer_envelope_against_supplied_keys(
            &encoded,
            kind.schema(),
            kind.tag(),
            role,
            domain,
            &keys,
        )?;
    } else if let Some(domain) = kind.dual_domain() {
        verify_dual_signer_envelope_against_supplied_keys(
            &encoded,
            kind.schema(),
            kind.tag(),
            domain,
            &keys,
        )?;
    }
    Ok(ParsedAuthorityRecord {
        kind,
        encoded_payload: encoded,
        inner,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LifecyclePhase {
    Empty,
    GenesisProof,
    Superseded,
    Enrolled,
    ReplayAttested,
    VolumeAcknowledged,
    Activated,
    Fresh,
    RecoverySealed,
    Ready,
    Revoked,
}

impl LifecyclePhase {
    fn transition(self, kind: AuthorityRecordKind) -> Result<Self, WireError> {
        match (self, kind) {
            (Self::Empty, AuthorityRecordKind::NoPriorEnrollment) => Ok(Self::GenesisProof),
            (Self::Empty | Self::Revoked, AuthorityRecordKind::ReceiverSuperseded) => {
                Ok(Self::Superseded)
            }
            (Self::GenesisProof | Self::Superseded, AuthorityRecordKind::ReceiverEnrollment) => {
                Ok(Self::Enrolled)
            }
            (Self::Enrolled, AuthorityRecordKind::StoreReplayHeadReceipt) => {
                Ok(Self::ReplayAttested)
            }
            (Self::ReplayAttested, AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged) => {
                Ok(Self::VolumeAcknowledged)
            }
            (Self::VolumeAcknowledged, AuthorityRecordKind::ProcessActivation) => {
                Ok(Self::Activated)
            }
            (Self::Activated | Self::Fresh, AuthorityRecordKind::FreshnessHead) => Ok(Self::Fresh),
            (Self::Fresh, AuthorityRecordKind::SafePrefixRecoveryCompleted) => {
                Ok(Self::RecoverySealed)
            }
            (Self::RecoverySealed, AuthorityRecordKind::AuthorityReadiness) => Ok(Self::Ready),
            (
                Self::Activated | Self::Fresh | Self::RecoverySealed | Self::Ready,
                AuthorityRecordKind::Revocation,
            ) => Ok(Self::Revoked),
            _ => Err(failure("authority lifecycle record order is illegal")),
        }
    }
}

struct ReplayedLifecycle {
    phase: LifecyclePhase,
    current_start: Option<AuthorityRecordKind>,
    current_start_payload: Option<Value>,
    receiver_key: Option<TrustedBootstrapKey>,
    enrollment: Option<(Vec<u8>, StoreAppendReceipt)>,
    store_replay: Option<(Vec<u8>, StoreAppendReceipt)>,
    volume_acknowledgement: Option<(Vec<u8>, StoreAppendReceipt)>,
    activation: Option<(Vec<u8>, StoreAppendReceipt)>,
    freshness: Option<(Vec<u8>, StoreAppendReceipt, ValidityWindow)>,
    recovery_seal: Option<StoreAppendReceipt>,
    readiness: Option<(Vec<u8>, StoreAppendReceipt, ValidityWindow)>,
    revoked: bool,
}

impl ReplayedLifecycle {
    fn empty() -> Self {
        Self {
            phase: LifecyclePhase::Empty,
            current_start: None,
            current_start_payload: None,
            receiver_key: None,
            enrollment: None,
            store_replay: None,
            volume_acknowledgement: None,
            activation: None,
            freshness: None,
            recovery_seal: None,
            readiness: None,
            revoked: false,
        }
    }
}

fn receiver_key_from_enrollment(inner: &Value) -> Result<TrustedBootstrapKey, WireError> {
    let spki = decode(inner, "receiverPublicKeySpkiBase64", 1024)?;
    if spki.len() != SPKI_PREFIX.len() + 32 || !spki.starts_with(SPKI_PREFIX) {
        return Err(failure(
            "receiver enrollment SPKI is not canonical Ed25519 SPKI",
        ));
    }
    if digest(&spki) != text(inner, "receiverSpkiSha256")? {
        return Err(failure("receiver enrollment SPKI digest mismatch"));
    }
    let raw_public_key: [u8; 32] = spki[SPKI_PREFIX.len()..]
        .try_into()
        .map_err(|_| failure("receiver enrollment public key length mismatch"))?;
    Ok(TrustedBootstrapKey {
        role: "authority-sidecar".to_owned(),
        key_id: text(inner, "receiverKeyId")?.to_owned(),
        spki_sha256: text(inner, "receiverSpkiSha256")?.to_owned(),
        raw_public_key,
    })
}

fn replay_authority_lifecycle(
    replay: &JournalReplay,
    roots: &VerifiedHostBootstrapRoots,
) -> Result<ReplayedLifecycle, WireError> {
    let mut lifecycle = ReplayedLifecycle::empty();
    let mut previous: Option<&StoreAppendReceipt> = None;
    for frame in &replay.frames {
        if frame.schema != V3Schema::AuthorityRecord {
            return Err(failure(
                "lifecycle inner payload was appended without authority wrapper",
            ));
        }
        let parsed =
            parse_authority_record(&frame.payload, roots, lifecycle.receiver_key.as_ref())?;
        let wrapped_prior = field(&frame.value, "priorAuthorityReceipt")?;
        match previous {
            Some(receipt) if wrapped_prior != &receipt.to_embedded_value() => {
                return Err(failure(
                    "authority wrapper does not name its immediate prior receipt",
                ));
            }
            None if !wrapped_prior.is_null() => {
                return Err(failure(
                    "first authority wrapper has a synthetic prior receipt",
                ));
            }
            None if parsed.kind != AuthorityRecordKind::NoPriorEnrollment => {
                return Err(failure("first authority record is not canonical genesis"));
            }
            _ => {}
        }
        if let Some(inner_prior) = parsed.inner.get("priorAuthorityReceipt") {
            match previous {
                Some(receipt) if inner_prior != &receipt.to_embedded_value() => {
                    return Err(failure("lifecycle inner prior receipt is not immediate"));
                }
                None if !inner_prior.is_null() => {
                    return Err(failure("genesis inner payload carries a synthetic receipt"));
                }
                _ => {}
            }
        }
        lifecycle.phase = lifecycle.phase.transition(parsed.kind)?;
        match parsed.kind {
            AuthorityRecordKind::NoPriorEnrollment | AuthorityRecordKind::ReceiverSuperseded => {
                lifecycle.current_start = Some(parsed.kind);
                lifecycle.current_start_payload = Some(parsed.inner.clone());
            }
            AuthorityRecordKind::ReceiverEnrollment => {
                lifecycle.receiver_key = Some(receiver_key_from_enrollment(&parsed.inner)?);
                lifecycle.enrollment = Some((parsed.encoded_payload, frame.receipt.clone()));
                lifecycle.store_replay = None;
                lifecycle.volume_acknowledgement = None;
                lifecycle.activation = None;
                lifecycle.freshness = None;
                lifecycle.recovery_seal = None;
                lifecycle.readiness = None;
                lifecycle.revoked = false;
            }
            AuthorityRecordKind::StoreReplayHeadReceipt => {
                lifecycle.store_replay = Some((parsed.encoded_payload, frame.receipt.clone()));
            }
            AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged => {
                lifecycle.volume_acknowledgement =
                    Some((parsed.encoded_payload, frame.receipt.clone()));
            }
            AuthorityRecordKind::ProcessActivation => {
                lifecycle.activation = Some((parsed.encoded_payload, frame.receipt.clone()));
            }
            AuthorityRecordKind::FreshnessHead => {
                let validity = ValidityWindow::from_payload(&parsed.inner)?;
                lifecycle.freshness =
                    Some((parsed.encoded_payload, frame.receipt.clone(), validity));
            }
            AuthorityRecordKind::SafePrefixRecoveryCompleted => {
                lifecycle.recovery_seal = Some(frame.receipt.clone());
            }
            AuthorityRecordKind::AuthorityReadiness => {
                let seal = lifecycle
                    .recovery_seal
                    .as_ref()
                    .ok_or_else(|| failure("readiness appears before recovery seal"))?;
                if field(&parsed.inner, "recoverySealReceipt")? != &seal.to_embedded_value() {
                    return Err(failure(
                        "readiness does not bind the exact recovery seal receipt",
                    ));
                }
                lifecycle.readiness = Some((
                    parsed.encoded_payload,
                    frame.receipt.clone(),
                    ValidityWindow::from_payload(&parsed.inner)?,
                ));
            }
            AuthorityRecordKind::Revocation => {
                lifecycle.revoked = true;
                lifecycle.readiness = None;
            }
        }
        previous = Some(&frame.receipt);
    }
    Ok(lifecycle)
}

fn verify_journal_head_binding(
    head: &Value,
    journal_id: &str,
    receipt: Option<&StoreAppendReceipt>,
) -> Result<(), WireError> {
    if text(head, "journalId")? != journal_id {
        return Err(failure("journal head binding has the wrong fixed journal"));
    }
    match receipt {
        Some(receipt) => {
            if text(head, "sequence")? != receipt.sequence()
                || text(head, "endOffset")? != receipt.end_offset()
                || text(head, "headDigest")? != receipt.head_digest()
                || head.pointer("/fileIdentity/device").and_then(Value::as_str)
                    != Some(receipt.device())
                || head.pointer("/fileIdentity/inode").and_then(Value::as_str)
                    != Some(receipt.inode())
            {
                return Err(failure(
                    "journal head binding differs from exact replay receipt",
                ));
            }
        }
        None => {
            if text(head, "sequence")? != "0"
                || text(head, "endOffset")? != "0"
                || text(head, "headDigest")? != ZERO_SHA256
            {
                return Err(failure(
                    "empty journal head is not the canonical zero binding",
                ));
            }
        }
    }
    Ok(())
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct ReceiverSecret {
    seed: Zeroizing<[u8; 32]>,
    key_id: String,
    spki_sha256: String,
}

impl ReceiverSecret {
    fn generate() -> Result<Self, WireError> {
        let mut seed = Zeroizing::new([0_u8; 32]);
        getrandom::fill(seed.as_mut())
            .map_err(|source| failure(format!("receiver key generation failed: {source}")))?;
        let signing_key = SigningKey::from_bytes(&seed);
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(signing_key.verifying_key().as_bytes());
        let spki_sha256 = digest(&spki);
        let key_id = format!("receiver:{spki_sha256}");
        Ok(Self {
            seed,
            key_id,
            spki_sha256,
        })
    }

    fn trusted_public(&self) -> TrustedBootstrapKey {
        TrustedBootstrapKey {
            role: "authority-sidecar".to_owned(),
            key_id: self.key_id.clone(),
            spki_sha256: self.spki_sha256.clone(),
            raw_public_key: SigningKey::from_bytes(&self.seed)
                .verifying_key()
                .to_bytes(),
        }
    }

    fn spki_base64(&self) -> String {
        let signing_key = SigningKey::from_bytes(&self.seed);
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(signing_key.verifying_key().as_bytes());
        BASE64.encode(spki)
    }

    fn sign_envelope(
        &self,
        payload: &[u8],
        schema: V3Schema,
        tag: &str,
        role: &str,
        domain: &str,
    ) -> Result<Vec<u8>, WireError> {
        parse_v3_artifact_for_parity(payload, schema)?;
        let mut preimage = domain.as_bytes().to_vec();
        preimage.push(0);
        let length = u32::try_from(payload.len())
            .map_err(|_| failure("lifecycle signing payload exceeds u32"))?;
        preimage.extend_from_slice(&length.to_be_bytes());
        preimage.extend_from_slice(payload);
        let signing_key = SigningKey::from_bytes(&self.seed);
        let signature = signing_key.sign(&preimage);
        let envelope = json!({
            "schemaVersion": SINGLE_SIGNER_SCHEMA,
            "tag": "SingleSignerEnvelope",
            "innerPayloadSchemaVersion": schema.version(),
            "innerPayloadTag": tag,
            "signerRole": role,
            "signerKeyId": self.key_id,
            "signerSpkiSha256": self.spki_sha256,
            "payloadBase64": BASE64.encode(payload),
            "payloadSha256": digest(payload),
            "signatureBase64": BASE64.encode(signature.to_bytes()),
        });
        let bytes = canonical(&envelope);
        parse_v3_artifact_for_parity(&bytes, V3Schema::SingleSignerEnvelope)?;
        Ok(bytes)
    }
}

struct AuthorityContext {
    receiver_secret: ReceiverSecret,
    roots: VerifiedHostBootstrapRoots,
    hardening: InheritedFdProcessHardeningProof,
    store_root: VerifiedStoreDirectory,
    receiver_lock: ReceiverLockGuard,
    directories: FixedDirectoryCapabilities,
    journals: StoreJournals,
    lifecycle: ReplayedLifecycle,
    clock: Box<dyn TrustedMonotonicClock + Send + Sync>,
    receiver_enrollment_digest: String,
    process_activation_digest: String,
    freshness_head_digest: String,
    admission_head_digest: String,
    volume_enrollment_head_digest: String,
    readiness_receipt: StoreAppendReceipt,
    validity: ValidityWindow,
    revoked: bool,
}

impl AuthorityContext {
    fn assert_current(&self) -> Result<(), WireError> {
        self.store_root.assert_live()?;
        self.receiver_lock.assert_held()?;
        verify_hardening_capability_evidence(
            &self.hardening,
            &self.store_root,
            &self.receiver_lock,
        )?;
        self.directories.assert_live()?;
        self.journals.assert_live()?;
        self.validity.assert_live(self.clock.as_ref())?;
        let (readiness_bytes, readiness_receipt, readiness_validity) = self
            .lifecycle
            .readiness
            .as_ref()
            .ok_or_else(|| failure("authority context has no retained readiness cut"))?;
        readiness_validity.assert_live(self.clock.as_ref())?;
        if self.revoked || self.lifecycle.revoked || self.lifecycle.phase != LifecyclePhase::Ready {
            return Err(failure(
                "authority context is not at the live readiness phase",
            ));
        }
        if readiness_receipt != &self.readiness_receipt
            || self.journals.replay(AUTHORITY_JOURNAL_ID)?.latest_receipt()
                != Some(&self.readiness_receipt)
        {
            return Err(failure(
                "authority readiness receipt is not the live authority head",
            ));
        }
        let readiness_envelope =
            parse_v3_artifact_for_parity(readiness_bytes, V3Schema::SingleSignerEnvelope)?;
        let readiness_payload = decode(&readiness_envelope, "payloadBase64", MAX_LIFECYCLE_BYTES)?;
        let readiness =
            parse_v3_artifact_for_parity(&readiness_payload, V3Schema::AuthorityReadiness)?;
        let enrollment = self
            .lifecycle
            .enrollment
            .as_ref()
            .ok_or_else(|| failure("authority context lost receiver enrollment"))?;
        let activation = self
            .lifecycle
            .activation
            .as_ref()
            .ok_or_else(|| failure("authority context lost process activation"))?;
        let freshness = self
            .lifecycle
            .freshness
            .as_ref()
            .ok_or_else(|| failure("authority context lost current freshness"))?;
        freshness.2.assert_live(self.clock.as_ref())?;
        let retained_public = self.receiver_secret.trusted_public();
        let lifecycle_public = self
            .lifecycle
            .receiver_key
            .as_ref()
            .ok_or_else(|| failure("authority context lost receiver public key"))?;
        if retained_public.key_id != lifecycle_public.key_id
            || retained_public.spki_sha256 != lifecycle_public.spki_sha256
            || retained_public.raw_public_key != lifecycle_public.raw_public_key
            || digest(&enrollment.0) != self.receiver_enrollment_digest
            || digest(&activation.0) != self.process_activation_digest
            || digest(&freshness.0) != self.freshness_head_digest
            || self.roots.admission_head_digest != self.admission_head_digest
            || self.roots.volume_enrollment_head_digest != self.volume_enrollment_head_digest
            || text(&readiness, "receiverEnrollmentDigest")? != self.receiver_enrollment_digest
            || text(&readiness, "processActivationDigest")? != self.process_activation_digest
            || text(&readiness, "currentFreshnessHeadDigest")? != self.freshness_head_digest
            || text(&readiness, "admissionHeadDigest")? != self.admission_head_digest
            || text(&readiness, "volumeEnrollmentHeadDigest")? != self.volume_enrollment_head_digest
            || field(&readiness, "receiverEnrollmentReceipt")? != &enrollment.1.to_embedded_value()
            || field(&readiness, "processActivationReceipt")? != &activation.1.to_embedded_value()
            || field(&readiness, "currentFreshnessHeadReceipt")? != &freshness.1.to_embedded_value()
        {
            return Err(failure("authority context retained lifecycle cut drift"));
        }
        let seal = self
            .lifecycle
            .recovery_seal
            .as_ref()
            .ok_or_else(|| failure("authority context lost recovery seal"))?;
        if field(&readiness, "recoverySealReceipt")? != &seal.to_embedded_value()
            || field(&readiness, "priorAuthorityReceipt")? != &seal.to_embedded_value()
        {
            return Err(failure("authority context readiness/seal cut drift"));
        }
        for (axis, journal_id) in [
            ("episodes", EPISODE_JOURNAL_ID),
            ("commands", COMMAND_JOURNAL_ID),
            ("audit", AUDIT_JOURNAL_ID),
        ] {
            let receipt = self.journals.replay(journal_id)?.latest_receipt();
            let supplied = field(&readiness, &format!("{axis}Receipt"))?;
            if !(matches!(receipt, Some(value) if supplied == &value.to_embedded_value())
                || receipt.is_none() && supplied.is_null())
            {
                return Err(failure("authority context readiness journal receipt drift"));
            }
            verify_journal_head_binding(
                field(&readiness, &format!("{axis}Head"))?,
                journal_id,
                receipt,
            )?;
        }
        verify_journal_head_binding(
            field(&readiness, "authorityHead")?,
            AUTHORITY_JOURNAL_ID,
            Some(seal),
        )?;
        if field(&readiness, "authorityReceipt")? != &seal.to_embedded_value() {
            return Err(failure(
                "authority context readiness authority predecessor drift",
            ));
        }
        Ok(())
    }

    fn authority_cut(&self) -> Result<AuthorityUse<'_>, WireError> {
        self.assert_current()?;
        Ok(AuthorityUse { context: self })
    }
}

struct AuthorityUse<'a> {
    context: &'a AuthorityContext,
}

impl AuthorityUse<'_> {
    fn receiver_enrollment_digest(&self) -> &str {
        &self.context.receiver_enrollment_digest
    }

    fn process_activation_digest(&self) -> &str {
        &self.context.process_activation_digest
    }

    fn freshness_head_digest(&self) -> &str {
        &self.context.freshness_head_digest
    }

    fn admission_head_digest(&self) -> &str {
        &self.context.admission_head_digest
    }

    fn volume_enrollment_head_digest(&self) -> &str {
        &self.context.volume_enrollment_head_digest
    }

    fn readiness_receipt(&self) -> &StoreAppendReceipt {
        &self.context.readiness_receipt
    }
}

struct AuthorityReady {
    context: AuthorityContext,
}

impl AuthorityReady {
    fn use_authority(&self) -> Result<AuthorityUse<'_>, WireError> {
        self.context.authority_cut()
    }
}

struct AuthorityLifecycleAdapter {
    roots: VerifiedHostBootstrapRoots,
    hardening: InheritedFdProcessHardeningProof,
    store_root: VerifiedStoreDirectory,
    receiver_lock: ReceiverLockGuard,
    directories: FixedDirectoryCapabilities,
    journals: StoreJournals,
    lifecycle: ReplayedLifecycle,
    receiver_secret: Option<ReceiverSecret>,
    clock: Box<dyn TrustedMonotonicClock + Send + Sync>,
}

impl AuthorityLifecycleAdapter {
    /// Production cannot call this until a native host-bootstrap verifier can construct `VerifiedHostBootstrapRoots` from the fixed trust roots.
    fn bootstrap_unavailable_boundary(
        roots: VerifiedHostBootstrapRoots,
        hardening: InheritedFdProcessHardeningProof,
        clock: Box<dyn TrustedMonotonicClock + Send + Sync>,
    ) -> Result<Self, WireError> {
        let store_root = VerifiedStoreDirectory::open(Path::new(STORE_ROOT))?;
        Self::bootstrap_with_store(
            roots,
            hardening,
            clock,
            store_root,
            RequiredStoreOwner {
                uid: 65_532,
                gid: 65_532,
            },
        )
    }

    #[cfg(test)]
    fn bootstrap_for_test(
        roots: VerifiedHostBootstrapRoots,
        hardening: InheritedFdProcessHardeningProof,
        clock: Box<dyn TrustedMonotonicClock + Send + Sync>,
        test_root: TestStoreRoot,
    ) -> Result<Self, WireError> {
        let store_root = VerifiedStoreDirectory::open(&test_root.path)?;
        Self::bootstrap_with_store(roots, hardening, clock, store_root, test_root.owner)
    }

    fn bootstrap_with_store(
        roots: VerifiedHostBootstrapRoots,
        hardening: InheritedFdProcessHardeningProof,
        clock: Box<dyn TrustedMonotonicClock + Send + Sync>,
        store_root: VerifiedStoreDirectory,
        owner: RequiredStoreOwner,
    ) -> Result<Self, WireError> {
        let hello = parse_v3_artifact_for_parity(
            &roots.pre_lock_session_hello_bytes,
            V3Schema::PreLockSessionHello,
        )?;
        let inputs = parse_v3_artifact_for_parity(
            &roots.public_authority_inputs_bytes,
            V3Schema::PublicAuthorityInputs,
        )?;
        verify_bootstrap_exactness(&roots, &hardening, &hello, &inputs)?;
        let receiver_lock = ReceiverLockGuard::acquire(&store_root, owner)?;
        receiver_lock.assert_held()?;
        verify_hardening_capability_evidence(&hardening, &store_root, &receiver_lock)?;
        let directories = FixedDirectoryCapabilities::open(&store_root, owner)?;
        directories.assert_live()?;
        let journals = StoreJournals::open(&store_root)?;
        let lifecycle = replay_authority_lifecycle(journals.replay(AUTHORITY_JOURNAL_ID)?, &roots)?;
        if let Some((_, _, validity)) = lifecycle.readiness.as_ref() {
            validity.assert_live(clock.as_ref())?;
        }
        Ok(Self {
            roots,
            hardening,
            store_root,
            receiver_lock,
            directories,
            journals,
            lifecycle,
            receiver_secret: None,
            clock,
        })
    }

    fn assert_runtime_capabilities(&self) -> Result<(), WireError> {
        self.receiver_lock.assert_held()?;
        self.directories.assert_live()
    }

    fn begin_receiver_enrollment(&mut self) -> Result<EnrollmentPublicMaterial<'_>, WireError> {
        self.assert_runtime_capabilities()?;
        if !matches!(
            self.lifecycle.phase,
            LifecyclePhase::GenesisProof | LifecyclePhase::Superseded
        ) {
            return Err(failure("receiver enrollment is not the next lifecycle cut"));
        }
        self.receiver_secret = Some(ReceiverSecret::generate()?);
        let secret = self
            .receiver_secret
            .as_ref()
            .expect("receiver secret was just installed");
        Ok(EnrollmentPublicMaterial {
            key_id: &secret.key_id,
            spki_sha256: &secret.spki_sha256,
            spki_base64: secret.spki_base64(),
        })
    }

    fn append_host_lifecycle_envelope(
        &mut self,
        kind: AuthorityRecordKind,
        envelope_bytes: &[u8],
    ) -> Result<StoreAppendReceipt, WireError> {
        let parsed = self.verify_lifecycle_envelope(kind, envelope_bytes)?;
        verify_lifecycle_join(&self.roots, &self.hardening, kind, &parsed)?;
        if kind == AuthorityRecordKind::ReceiverEnrollment {
            let expected = self
                .receiver_secret
                .as_ref()
                .ok_or_else(|| failure("enrollment cannot precede private key generation"))?;
            let public = receiver_key_from_enrollment(&parsed)?;
            if public.key_id != expected.key_id
                || public.spki_sha256 != expected.spki_sha256
                || public.raw_public_key
                    != SigningKey::from_bytes(&expected.seed)
                        .verifying_key()
                        .to_bytes()
            {
                return Err(failure(
                    "host enrollment does not bind the generated receiver key",
                ));
            }
        }
        if kind == AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged
            && field(&parsed, "everEnrolled")? != &Value::Bool(true)
        {
            return Err(failure("volume acknowledgment is not everEnrolled:true"));
        }
        let receipt = self.append_wrapped(kind, envelope_bytes)?;
        if kind == AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged {
            self.roots.volume_enrollment_head_digest = digest(envelope_bytes);
            self.roots.signed_volume_head_envelope_bytes = envelope_bytes.to_vec();
        }
        Ok(receipt)
    }

    fn append_sidecar_lifecycle_payload(
        &mut self,
        kind: AuthorityRecordKind,
        payload_bytes: &[u8],
    ) -> Result<StoreAppendReceipt, WireError> {
        if kind != AuthorityRecordKind::StoreReplayHeadReceipt {
            return Err(failure(
                "sidecar signing is closed to pre-recovery typed lifecycle artifacts",
            ));
        }
        let parsed = parse_v3_artifact_for_parity(payload_bytes, kind.schema())?;
        verify_lifecycle_join(&self.roots, &self.hardening, kind, &parsed)?;
        ValidityWindow::from_payload(&parsed)?.assert_live(self.clock.as_ref())?;
        let secret = self
            .receiver_secret
            .as_ref()
            .ok_or_else(|| failure("sidecar lifecycle signing has no live receiver seed"))?;
        let (role, domain) = kind
            .signer()
            .expect("sidecar lifecycle kind has signer mapping");
        let envelope =
            secret.sign_envelope(payload_bytes, kind.schema(), kind.tag(), role, domain)?;
        ValidityWindow::from_payload(&parsed)?.assert_live(self.clock.as_ref())?;
        self.append_wrapped(kind, &envelope)
    }

    fn verify_lifecycle_envelope(
        &self,
        kind: AuthorityRecordKind,
        envelope: &[u8],
    ) -> Result<Value, WireError> {
        let keys = supplied_keys(
            &self.roots,
            self.receiver_secret
                .as_ref()
                .map(ReceiverSecret::trusted_public)
                .as_ref(),
        );
        if let Some((role, domain)) = kind.signer() {
            verify_single_signer_envelope_against_supplied_keys(
                envelope,
                kind.schema(),
                kind.tag(),
                role,
                domain,
                &keys,
            )?;
        } else if let Some(domain) = kind.dual_domain() {
            verify_dual_signer_envelope_against_supplied_keys(
                envelope,
                kind.schema(),
                kind.tag(),
                domain,
                &keys,
            )?;
        } else {
            return Err(failure("unsigned lifecycle artifact is not accepted here"));
        }
        let envelope_value = parse_v3_artifact_for_parity(
            envelope,
            if kind.encoding() == "DualSignerEnvelope" {
                V3Schema::DualSignerEnvelope
            } else {
                V3Schema::SingleSignerEnvelope
            },
        )?;
        let payload = decode(&envelope_value, "payloadBase64", MAX_LIFECYCLE_BYTES)?;
        let payload = parse_v3_artifact_for_parity(&payload, kind.schema())?;
        if payload.get("notBefore").is_some() {
            ValidityWindow::from_payload(&payload)?.assert_live(self.clock.as_ref())?;
        }
        Ok(payload)
    }

    fn append_wrapped(
        &mut self,
        kind: AuthorityRecordKind,
        encoded_payload: &[u8],
    ) -> Result<StoreAppendReceipt, WireError> {
        let prior = self.current_authority_receipt_value()?;
        let wrapper = json!({
            "schemaVersion": AUTHORITY_RECORD_SCHEMA,
            "recordKind": kind.wire_name(),
            "payloadEncoding": kind.encoding(),
            "payloadSchemaVersion": kind.schema().version(),
            "payloadTag": kind.tag(),
            "payloadBytesBase64": BASE64.encode(encoded_payload),
            "payloadByteLength": encoded_payload.len().to_string(),
            "payloadSha256": digest(encoded_payload),
            "priorAuthorityReceipt": prior,
        });
        let bytes = canonical(&wrapper);
        self.append_wrapped_record(kind, encoded_payload, &bytes)
    }

    fn append_wrapped_record(
        &mut self,
        kind: AuthorityRecordKind,
        encoded_payload: &[u8],
        wrapper_bytes: &[u8],
    ) -> Result<StoreAppendReceipt, WireError> {
        self.assert_runtime_capabilities()?;
        let expected_phase = self.lifecycle.phase.transition(kind)?;
        let expected_prior = self.current_authority_receipt_value()?;
        let wrapper = parse_v3_artifact_for_parity(wrapper_bytes, V3Schema::AuthorityRecord)?;
        let wrapped_prior = field(&wrapper, "priorAuthorityReceipt")?;
        if wrapped_prior != &expected_prior {
            return Err(failure(
                "authority wrapper does not name its immediate prior receipt",
            ));
        }
        let receiver = self
            .receiver_secret
            .as_ref()
            .map(ReceiverSecret::trusted_public);
        let parsed_record = parse_authority_record(wrapper_bytes, &self.roots, receiver.as_ref())?;
        if parsed_record.kind != kind || parsed_record.encoded_payload != encoded_payload {
            return Err(failure(
                "authority wrapper inner payload differs from the append input",
            ));
        }
        if let Some(inner_prior) = parsed_record.inner.get("priorAuthorityReceipt")
            && inner_prior != wrapped_prior
        {
            return Err(failure(
                "lifecycle inner prior receipt disagrees with its authority wrapper",
            ));
        }
        if matches!(
            kind,
            AuthorityRecordKind::SafePrefixRecoveryCompleted
                | AuthorityRecordKind::AuthorityReadiness
        ) {
            return Err(failure(
                "recovery lifecycle construction is unavailable at this boundary",
            ));
        }
        let receipt = self.journals.append(
            AUTHORITY_JOURNAL_ID,
            wrapper_bytes,
            V3Schema::AuthorityRecord,
        )?;
        self.lifecycle.phase = expected_phase;
        match kind {
            AuthorityRecordKind::NoPriorEnrollment | AuthorityRecordKind::ReceiverSuperseded => {
                self.lifecycle.current_start = Some(kind);
                self.lifecycle.current_start_payload = Some(parsed_record.inner);
            }
            AuthorityRecordKind::ReceiverEnrollment => {
                self.lifecycle.receiver_key = receiver;
                self.lifecycle.enrollment = Some((encoded_payload.to_vec(), receipt.clone()));
            }
            AuthorityRecordKind::StoreReplayHeadReceipt => {
                self.lifecycle.store_replay = Some((encoded_payload.to_vec(), receipt.clone()));
            }
            AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged => {
                self.lifecycle.volume_acknowledgement =
                    Some((encoded_payload.to_vec(), receipt.clone()));
            }
            AuthorityRecordKind::ProcessActivation => {
                self.lifecycle.activation = Some((encoded_payload.to_vec(), receipt.clone()));
            }
            AuthorityRecordKind::FreshnessHead => {
                let parsed = self.verify_lifecycle_envelope(kind, encoded_payload)?;
                let validity = ValidityWindow::from_payload(&parsed)?;
                validity.assert_live(self.clock.as_ref())?;
                self.lifecycle.freshness =
                    Some((encoded_payload.to_vec(), receipt.clone(), validity));
            }
            AuthorityRecordKind::Revocation => {
                self.lifecycle.revoked = true;
                self.lifecycle.readiness = None;
            }
            AuthorityRecordKind::SafePrefixRecoveryCompleted
            | AuthorityRecordKind::AuthorityReadiness => {
                unreachable!("recovery lifecycle records are rejected before the authority append")
            }
        }
        Ok(receipt)
    }

    fn current_authority_receipt_value(&self) -> Result<Value, WireError> {
        Ok(self
            .journals
            .replay(AUTHORITY_JOURNAL_ID)?
            .latest_receipt()
            .map(StoreAppendReceipt::to_embedded_value)
            .unwrap_or(Value::Null))
    }
}

fn verify_lifecycle_head_vector(
    payload: &Value,
    journals: &StoreJournals,
) -> Result<(), WireError> {
    for (axis, journal_id) in [
        ("authority", AUTHORITY_JOURNAL_ID),
        ("episodes", EPISODE_JOURNAL_ID),
        ("commands", COMMAND_JOURNAL_ID),
        ("audit", AUDIT_JOURNAL_ID),
    ] {
        let receipt = journals.replay(journal_id)?.latest_receipt();
        let supplied_receipt = field(payload, &format!("{axis}Receipt"))?;
        match receipt {
            Some(receipt) if supplied_receipt == &receipt.to_embedded_value() => {}
            None if supplied_receipt.is_null() => {}
            _ => return Err(failure("lifecycle head vector receipt drift")),
        }
        verify_journal_head_binding(field(payload, &format!("{axis}Head"))?, journal_id, receipt)?;
    }
    Ok(())
}

fn authority_encoded_payload(frame: &ObservedFrame) -> Result<Vec<u8>, WireError> {
    if frame.schema != V3Schema::AuthorityRecord {
        return Err(failure(
            "authority prerequisite receipt is not an authority record",
        ));
    }
    decode(&frame.value, "payloadBytesBase64", MAX_LIFECYCLE_BYTES)
}

fn canonical_bytes(value: &Value) -> Result<Vec<u8>, WireError> {
    decode(value, "bytesBase64", 16 * 1024 * 1024)
}

fn verified_bound_artifact_bytes(
    artifact: &Value,
    expected_kind: &str,
    expected_schema: V3Schema,
) -> Result<Vec<u8>, WireError> {
    let bytes = canonical_bytes(field(artifact, "exactBytes")?)?;
    if text(artifact, "artifactKind")? != expected_kind
        || text(artifact, "artifactSchemaVersion")? != expected_schema.version()
        || text(artifact, "artifactSha256")? != digest(&bytes)
    {
        return Err(failure("bound authority artifact kind/schema/digest drift"));
    }
    Ok(bytes)
}

struct EnrollmentPublicMaterial<'a> {
    key_id: &'a str,
    spki_sha256: &'a str,
    spki_base64: String,
}

fn verify_lifecycle_join(
    roots: &VerifiedHostBootstrapRoots,
    hardening: &InheritedFdProcessHardeningProof,
    kind: AuthorityRecordKind,
    payload: &Value,
) -> Result<(), WireError> {
    if let Some(campaign_id) = payload.get("campaignId")
        && (campaign_id.as_str() != Some(&roots.campaign_id)
            || payload.get("scenarioId").and_then(Value::as_str) != Some(&roots.scenario_id)
            || payload.get("universe").and_then(Value::as_u64) != Some(roots.universe)
            || payload.get("activeMarkerDigest").and_then(Value::as_str)
                != Some(&roots.active_marker_digest)
            || payload.get("admissionHeadDigest").and_then(Value::as_str)
                != Some(&roots.admission_head_digest))
    {
        return Err(failure(
            "lifecycle scope differs from trusted bootstrap roots",
        ));
    }
    if let Some(pvc_uid) = payload.get("pvcUid")
        && (pvc_uid.as_str() != Some(&roots.pvc_uid)
            || payload.get("volumeHandle").and_then(Value::as_str) != Some(&roots.volume_handle)
            || payload
                .get("volumeGeneration")
                .and_then(Value::as_str)
                .map(|value| canonical_decimal(value, "volumeGeneration"))
                .transpose()?
                != Some(roots.volume_generation)
            || payload
                .get("volumeEnrollmentHeadDigest")
                .and_then(Value::as_str)
                .is_some_and(|digest| digest != roots.volume_enrollment_head_digest))
    {
        return Err(failure(
            "lifecycle volume differs from trusted bootstrap roots",
        ));
    }
    for process_field in ["newSidecarProcess", "sidecarProcess"] {
        if let Some(process) = payload.get(process_field)
            && process != &hardening.sidecar_process
        {
            return Err(failure(
                "lifecycle sidecar process differs from hardening proof",
            ));
        }
    }
    for challenge_field in ["newConnectionChallengeBase64", "challengeBase64"] {
        if payload.get(challenge_field).is_some()
            && decode(payload, challenge_field, 32)? != roots.connection_challenge
        {
            return Err(failure("lifecycle challenge differs from pre-lock session"));
        }
    }
    if let Some(lock) = payload.get("heldLockProof")
        && lock != &hardening.held_receiver_lock_evidence
    {
        return Err(failure(
            "lifecycle lock proof differs from inherited-FD hardening",
        ));
    }
    if let Some(mount) = payload.get("storeMountIdentity")
        && mount != &hardening.store_mount_identity
    {
        return Err(failure(
            "lifecycle mount differs from inherited-FD hardening",
        ));
    }
    if kind == AuthorityRecordKind::AuthorityReadiness
        && payload.get("ready") != Some(&Value::Bool(true))
    {
        return Err(failure("authority readiness is not the literal ready cut"));
    }
    Ok(())
}

fn verify_bootstrap_exactness(
    roots: &VerifiedHostBootstrapRoots,
    hardening: &InheritedFdProcessHardeningProof,
    hello: &Value,
    inputs: &Value,
) -> Result<(), WireError> {
    for value in [hello, inputs] {
        if text(value, "campaignId")? != roots.campaign_id
            || text(value, "scenarioId")? != roots.scenario_id
            || field(value, "universe")?.as_u64() != Some(roots.universe)
            || text(value, "activeMarkerDigest")? != roots.active_marker_digest
            || text(value, "admissionHeadDigest")? != roots.admission_head_digest
        {
            return Err(failure(
                "bootstrap lifecycle scope differs from trusted roots",
            ));
        }
    }
    if text(hello, "pvcUid")? != roots.pvc_uid
        || text(hello, "volumeHandle")? != roots.volume_handle
        || canonical_decimal(text(hello, "volumeGeneration")?, "volumeGeneration")?
            != roots.volume_generation
        || text(hello, "volumeEnrollmentHeadDigest")? != roots.volume_enrollment_head_digest
        || decode(hello, "connectionChallengeBase64", 32)? != roots.connection_challenge
        || field(hello, "newSidecarProcess")? != &hardening.sidecar_process
        || field(inputs, "campaignJson")?.get("bytesBase64")
            != Some(&Value::String(BASE64.encode(&roots.active_campaign_bytes)))
        || field(inputs, "hostWitnessEnrollment")?.get("bytesBase64")
            != Some(&Value::String(
                BASE64.encode(&roots.host_witness_enrollment_bytes),
            ))
        || field(inputs, "signedVolumeHeadEnvelopeBytes")?.get("bytesBase64")
            != Some(&Value::String(
                BASE64.encode(&roots.signed_volume_head_envelope_bytes),
            ))
        || text(inputs, "signedVolumeHeadEnvelopeSha256")?
            != digest(&roots.signed_volume_head_envelope_bytes)
        || field(inputs, "eadAdmission")?
            .get("campaignId")
            .and_then(Value::as_str)
            != Some(&roots.campaign_id)
        || field(inputs, "eadAdmission")?
            .get("admissionHeadSha256")
            .and_then(Value::as_str)
            != Some(&roots.admission_head_digest)
    {
        return Err(failure("bootstrap bytes differ from trusted host evidence"));
    }
    let records = field(inputs, "publicKeyRecords")?
        .as_array()
        .ok_or_else(|| failure("bootstrap publicKeyRecords must be an array"))?;
    if records.len() != roots.trusted_keys.len() {
        return Err(failure(
            "bootstrap public-key roster differs from trusted roots",
        ));
    }
    for (record, trusted) in records.iter().zip(&roots.trusted_keys) {
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(&trusted.raw_public_key);
        if text(record, "keyRole")? != trusted.role
            || text(record, "keyId")? != trusted.key_id
            || text(record, "spkiSha256")? != trusted.spki_sha256
            || decode(record, "spkiBase64", 1024)? != spki
        {
            return Err(failure(
                "bootstrap public-key record differs from trusted root",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::time::{SystemTime, UNIX_EPOCH};

    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    use super::*;

    struct TempStore(PathBuf);

    impl Drop for TempStore {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn create_store_tree(root: &Path) {
        std::fs::create_dir(root).expect("create Store root");
        std::fs::set_permissions(root, Permissions::from_mode(0o750)).expect("root mode");
        for relative in [
            "command-bundles",
            "command-bundles/sha256",
            "ingress-bodies",
            "quarantine",
        ] {
            let path = root.join(relative);
            std::fs::create_dir(&path).expect("create fixed directory");
            std::fs::set_permissions(&path, Permissions::from_mode(0o750))
                .expect("fixed directory mode");
        }
    }

    fn prepared_store(label: &str) -> (TempStore, PathBuf, RequiredStoreOwner) {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nonce = NEXT.fetch_add(1, Ordering::Relaxed);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "chaos-authority-trust-root-{label}-{}-{now}-{nonce}",
            std::process::id()
        ));
        create_store_tree(&root);
        let owner = RequiredStoreOwner {
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        };
        (TempStore(root.clone()), root, owner)
    }

    fn test_catalog() -> &'static Value {
        static CATALOG: OnceLock<Value> = OnceLock::new();
        CATALOG.get_or_init(|| {
            serde_json::from_str(include_str!("../aimock-v3-schema-catalog.json"))
                .expect("schema catalog")
        })
    }

    fn sample_schema(schema: &Value, root: &Value, seed: &str) -> Value {
        if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
            let name = reference
                .strip_prefix("#/$defs/")
                .expect("local schema ref");
            return sample_schema(&root["$defs"][name], root, seed);
        }
        if let Some(value) = schema.get("const") {
            return value.clone();
        }
        if let Some(values) = schema.get("enum").and_then(Value::as_array) {
            return values[0].clone();
        }
        if let Some(values) = schema.get("oneOf").and_then(Value::as_array) {
            return sample_schema(&values[0], root, seed);
        }
        if let Some(values) = schema.get("anyOf").and_then(Value::as_array) {
            return sample_schema(&values[0], root, seed);
        }
        match schema.get("type").and_then(Value::as_str) {
            Some("object") => Value::Object(
                schema["properties"]
                    .as_object()
                    .expect("object properties")
                    .iter()
                    .map(|(name, field_schema)| {
                        (
                            name.clone(),
                            sample_schema(field_schema, root, &format!("{seed}:{name}")),
                        )
                    })
                    .collect(),
            ),
            Some("array") => Value::Array(Vec::new()),
            Some("integer") => json!(schema.get("minimum").and_then(Value::as_u64).unwrap_or(0)),
            Some("boolean") => Value::Bool(true),
            Some("null") => Value::Null,
            Some("string") => {
                let pattern = schema.get("pattern").and_then(Value::as_str).unwrap_or("");
                if pattern.contains("[0-9a-f]{64}") {
                    Value::String(digest(seed.as_bytes()))
                } else if pattern.contains("[a-z0-9!#$&") {
                    Value::String("application/json".to_owned())
                } else if pattern.contains("A-Za-z0-9+/") {
                    Value::String(String::new())
                } else if pattern.contains("[1-9][0-9]") || pattern.contains("(0|[1-9]") {
                    Value::String("1".to_owned())
                } else {
                    Value::String("fixture".to_owned())
                }
            }
            _ => Value::Null,
        }
    }

    fn fix_sample(value: &mut Value) {
        if let Some(items) = value.as_array_mut() {
            for item in items {
                fix_sample(item);
            }
            return;
        }
        let Some(object) = value.as_object_mut() else {
            return;
        };
        for child in object.values_mut() {
            fix_sample(child);
        }
        if object.contains_key("notBefore") && object.contains_key("expiresAt") {
            object.insert("notBefore".to_owned(), Value::String("1".to_owned()));
            object.insert("expiresAt".to_owned(), Value::String("100".to_owned()));
        }
        if object.contains_key("authorityReceipt")
            && object.contains_key("authorityHead")
            && object.contains_key("episodesHead")
            && object.contains_key("commandsHead")
            && object.contains_key("auditHead")
        {
            for axis in ["authority", "episodes", "commands", "audit"] {
                object.insert(format!("{axis}Receipt"), Value::Null);
                let head = object[&format!("{axis}Head")]
                    .as_object_mut()
                    .expect("head object");
                head.insert("sequence".to_owned(), Value::String("0".to_owned()));
                head.insert("endOffset".to_owned(), Value::String("0".to_owned()));
                head.insert(
                    "headDigest".to_owned(),
                    Value::String(ZERO_SHA256.to_owned()),
                );
            }
        }
        let keys = object.keys().cloned().collect::<Vec<_>>();
        for key in keys {
            if !key.ends_with("Base64") {
                continue;
            }
            let bytes = if key.to_ascii_lowercase().contains("challenge") {
                vec![0_u8; 32]
            } else if key.to_ascii_lowercase().contains("signature") {
                vec![0_u8; 64]
            } else {
                Vec::new()
            };
            object.insert(key.clone(), Value::String(BASE64.encode(&bytes)));
            let prefix = key.trim_end_matches("Base64");
            let base = prefix.trim_end_matches("Bytes");
            for digest_name in [
                format!("{prefix}Sha256"),
                format!("{base}Sha256"),
                format!("{prefix}Digest"),
                format!("{base}Digest"),
            ] {
                if object.contains_key(&digest_name) {
                    object.insert(digest_name, Value::String(digest(&bytes)));
                }
            }
            for length_name in [
                format!("{prefix}ByteLength"),
                format!("{base}ByteLength"),
                "byteLength".to_owned(),
            ] {
                if object.contains_key(&length_name) {
                    object.insert(length_name, Value::String(bytes.len().to_string()));
                }
            }
        }
        if object.get("tag").and_then(Value::as_str) == Some("CanonicalBytes") {
            let bytes = BASE64
                .decode(object["bytesBase64"].as_str().expect("canonical bytes"))
                .expect("base64");
            object.insert(
                "byteLength".to_owned(),
                Value::String(bytes.len().to_string()),
            );
            object.insert("sha256".to_owned(), Value::String(digest(&bytes)));
        }
    }

    fn sample_artifact(schema: V3Schema, seed: &str) -> Value {
        let root = &test_catalog()["schemas"][schema.version()]["schema"];
        let mut value = sample_schema(root, root, seed);
        fix_sample(&mut value);
        value
    }

    fn test_signing_key(byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[byte; 32])
    }

    fn trusted_key(role: &str, key_id: &str, key: &SigningKey) -> TrustedBootstrapKey {
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(key.verifying_key().as_bytes());
        TrustedBootstrapKey {
            role: role.to_owned(),
            key_id: key_id.to_owned(),
            spki_sha256: digest(&spki),
            raw_public_key: key.verifying_key().to_bytes(),
        }
    }

    fn test_roots(keys: Vec<TrustedBootstrapKey>) -> VerifiedHostBootstrapRoots {
        VerifiedHostBootstrapRoots {
            pre_lock_session_hello_bytes: Vec::new(),
            public_authority_inputs_bytes: Vec::new(),
            active_campaign_bytes: Vec::new(),
            host_witness_enrollment_bytes: Vec::new(),
            campaign_id: "campaign".to_owned(),
            scenario_id: "scenario".to_owned(),
            universe: 1,
            active_marker_digest: "1".repeat(64),
            admission_head_digest: "2".repeat(64),
            pvc_uid: "pvc".to_owned(),
            volume_handle: "volume".to_owned(),
            volume_generation: 1,
            volume_enrollment_head_digest: "3".repeat(64),
            signed_volume_head_envelope_bytes: Vec::new(),
            connection_challenge: [0_u8; 32],
            trusted_keys: keys,
        }
    }

    fn public_key_record(key: &TrustedBootstrapKey) -> Value {
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(&key.raw_public_key);
        json!({
            "keyRole": key.role,
            "keyId": key.key_id,
            "spkiSha256": key.spki_sha256,
            "spkiBase64": BASE64.encode(spki),
        })
    }

    fn set_canonical_test_bytes(value: &mut Value, bytes: &[u8]) {
        value["bytesBase64"] = Value::String(BASE64.encode(bytes));
        value["byteLength"] = Value::String(bytes.len().to_string());
        value["sha256"] = Value::String(digest(bytes));
    }

    fn set_opaque_test_bytes(value: &mut Value, bytes: &[u8]) {
        value["bytesBase64"] = Value::String(BASE64.encode(bytes));
        value["byteLength"] = Value::String(bytes.len().to_string());
        value["sha256"] = Value::String(digest(bytes));
    }

    fn patch_lifecycle_scope(value: &mut Value, admission: &str) {
        value["campaignId"] = Value::String("campaign".to_owned());
        value["scenarioId"] = Value::String("scenario".to_owned());
        value["universe"] = json!(1);
        if value.get("activeMarkerDigest").is_some() {
            value["activeMarkerDigest"] = Value::String("1".repeat(64));
        }
        if value.get("admissionHeadDigest").is_some() {
            value["admissionHeadDigest"] = Value::String(admission.to_owned());
        }
    }

    fn patch_lifecycle_volume(value: &mut Value, volume_digest: &str) {
        value["pvcUid"] = Value::String("pvc".to_owned());
        value["volumeHandle"] = Value::String("volume".to_owned());
        value["volumeGeneration"] = Value::String("1".to_owned());
        if value.get("volumeEnrollmentHeadDigest").is_some() {
            value["volumeEnrollmentHeadDigest"] = Value::String(volume_digest.to_owned());
        }
        if value.get("rootGeneration").is_some() {
            value["rootGeneration"] = Value::String("1".to_owned());
        }
    }

    fn patch_lifecycle_validity(value: &mut Value) {
        value["bootId"] = Value::String("boot".to_owned());
        value["notBefore"] = Value::String("1".to_owned());
        value["expiresAt"] = Value::String("100".to_owned());
    }

    fn set_lifecycle_head_vector(value: &mut Value, journals: &StoreJournals) {
        for (axis, journal_id, journal) in [
            ("authority", AUTHORITY_JOURNAL_ID, &journals.authority),
            ("episodes", EPISODE_JOURNAL_ID, &journals.episodes),
            ("commands", COMMAND_JOURNAL_ID, &journals.commands),
            ("audit", AUDIT_JOURNAL_ID, &journals.audit),
        ] {
            let receipt = journals.replay(journal_id).unwrap().latest_receipt();
            value[format!("{axis}Receipt")] = receipt
                .map(StoreAppendReceipt::to_embedded_value)
                .unwrap_or(Value::Null);
            let (device, inode) = journal.descriptor_identity();
            value[format!("{axis}Head")] = json!({
                "schemaVersion": "chaos.aimock-journal-head-binding/v1",
                "tag": "JournalHeadBinding",
                "journalId": journal_id,
                "fileIdentity": {"device": device, "inode": inode},
                "sequence": receipt.map_or("0", StoreAppendReceipt::sequence),
                "endOffset": receipt.map_or("0", StoreAppendReceipt::end_offset),
                "headDigest": receipt.map_or(ZERO_SHA256, StoreAppendReceipt::head_digest),
            });
        }
    }

    struct AdapterTestClock;

    impl TrustedMonotonicClock for AdapterTestClock {
        fn boot_id(&self) -> Result<String, WireError> {
            Ok("boot".to_owned())
        }

        fn now_boottime(&self) -> Result<u64, WireError> {
            Ok(10)
        }
    }

    struct AdapterFixture {
        _cleanup: TempStore,
        root: PathBuf,
        adapter: AuthorityLifecycleAdapter,
        runner_signing: SigningKey,
        host_signing: SigningKey,
        runner: TrustedBootstrapKey,
        host: TrustedBootstrapKey,
        admission: String,
        initial_volume: String,
        no_prior: Value,
        public_inputs: Value,
        sidecar_process: Value,
    }

    struct EnrollmentStep {
        payload: Value,
        envelope: Vec<u8>,
        receipt: StoreAppendReceipt,
    }

    fn lifecycle_adapter_fixture(label: &str) -> AdapterFixture {
        let (cleanup, path, owner) = prepared_store(label);
        let lock_path = path.join(RECEIVER_LOCK_ENTRY);
        std::fs::write(&lock_path, b"").unwrap();
        std::fs::set_permissions(&lock_path, Permissions::from_mode(0o640)).unwrap();
        File::open(&lock_path).unwrap().sync_all().unwrap();
        File::open(&path).unwrap().sync_all().unwrap();

        let runner_signing = test_signing_key(11);
        let host_signing = test_signing_key(12);
        let runner = trusted_key("runner", "runner-key", &runner_signing);
        let host = trusted_key("host-witness", "host-key", &host_signing);
        let admission = "a".repeat(64);
        let initial_volume = "b".repeat(64);
        let active_campaign_bytes = b"exact campaign bytes".to_vec();
        let host_enrollment_bytes = b"exact host enrollment bytes".to_vec();

        let mut no_prior = sample_artifact(V3Schema::NoPriorEnrollment, "no-prior");
        patch_lifecycle_scope(&mut no_prior, &admission);
        patch_lifecycle_volume(&mut no_prior, &initial_volume);
        patch_lifecycle_validity(&mut no_prior);
        no_prior["activeMarkerDigest"] = Value::String("1".repeat(64));
        let sidecar_process = no_prior["newSidecarProcess"].clone();
        let lock_metadata = std::fs::metadata(&lock_path).unwrap();
        no_prior["heldLockProof"]["lockDevice"] = Value::String(lock_metadata.dev().to_string());
        no_prior["heldLockProof"]["lockInode"] = Value::String(lock_metadata.ino().to_string());
        no_prior["heldLockProof"]["ownerProcess"] = sidecar_process.clone();
        let root_metadata = std::fs::metadata(&path).unwrap();
        no_prior["storeMountIdentity"]["mountDevice"] =
            Value::String(root_metadata.dev().to_string());
        no_prior["storeMountIdentity"]["mountInode"] =
            Value::String(root_metadata.ino().to_string());
        no_prior["storeMountIdentity"]["rootDirectoryIdentity"]["device"] =
            Value::String(root_metadata.dev().to_string());
        no_prior["storeMountIdentity"]["rootDirectoryIdentity"]["inode"] =
            Value::String(root_metadata.ino().to_string());

        let mut hello = sample_artifact(V3Schema::PreLockSessionHello, "hello");
        patch_lifecycle_scope(&mut hello, &admission);
        patch_lifecycle_volume(&mut hello, &initial_volume);
        patch_lifecycle_validity(&mut hello);
        hello["activeMarkerDigest"] = Value::String("1".repeat(64));
        hello["newSidecarProcess"] = sidecar_process.clone();
        hello["connectionChallengeBase64"] = Value::String(BASE64.encode([0_u8; 32]));

        let mut public_inputs = sample_artifact(V3Schema::PublicAuthorityInputs, "inputs");
        patch_lifecycle_scope(&mut public_inputs, &admission);
        public_inputs["activeMarkerDigest"] = Value::String("1".repeat(64));
        set_opaque_test_bytes(&mut public_inputs["campaignJson"], &active_campaign_bytes);
        set_opaque_test_bytes(
            &mut public_inputs["hostWitnessEnrollment"],
            &host_enrollment_bytes,
        );
        set_canonical_test_bytes(&mut public_inputs["signedVolumeHeadEnvelopeBytes"], b"");
        public_inputs["signedVolumeHeadEnvelopeSha256"] = Value::String(digest(b""));
        public_inputs["eadAdmission"]["campaignId"] = Value::String("campaign".to_owned());
        public_inputs["eadAdmission"]["admissionHeadSha256"] = Value::String(admission.clone());
        public_inputs["publicKeyRecords"] =
            Value::Array(vec![public_key_record(&host), public_key_record(&runner)]);

        let roots = VerifiedHostBootstrapRoots {
            pre_lock_session_hello_bytes: canonical(&hello),
            public_authority_inputs_bytes: canonical(&public_inputs),
            active_campaign_bytes,
            host_witness_enrollment_bytes: host_enrollment_bytes,
            campaign_id: "campaign".to_owned(),
            scenario_id: "scenario".to_owned(),
            universe: 1,
            active_marker_digest: "1".repeat(64),
            admission_head_digest: admission.clone(),
            pvc_uid: "pvc".to_owned(),
            volume_handle: "volume".to_owned(),
            volume_generation: 1,
            volume_enrollment_head_digest: initial_volume.clone(),
            signed_volume_head_envelope_bytes: Vec::new(),
            connection_challenge: [0_u8; 32],
            trusted_keys: vec![host.clone(), runner.clone()],
        };
        let hardening = InheritedFdProcessHardeningProof {
            sidecar_process: sidecar_process.clone(),
            held_receiver_lock_evidence: no_prior["heldLockProof"].clone(),
            store_mount_identity: no_prior["storeMountIdentity"].clone(),
        };
        let adapter = AuthorityLifecycleAdapter::bootstrap_for_test(
            roots,
            hardening,
            Box::new(AdapterTestClock),
            TestStoreRoot {
                path: path.clone(),
                owner,
            },
        )
        .unwrap();
        AdapterFixture {
            _cleanup: cleanup,
            root: path,
            adapter,
            runner_signing,
            host_signing,
            runner,
            host,
            admission,
            initial_volume,
            no_prior,
            public_inputs,
            sidecar_process,
        }
    }

    fn append_adapter_genesis(fixture: &mut AdapterFixture) -> StoreAppendReceipt {
        let envelope = dual_envelope(
            V3Schema::NoPriorEnrollment,
            "NoPriorEnrollment",
            "cortexkit-chaos-no-prior-enrollment/v1",
            &fixture.no_prior,
            (&fixture.runner, &fixture.runner_signing),
            (&fixture.host, &fixture.host_signing),
        );
        fixture
            .adapter
            .append_host_lifecycle_envelope(AuthorityRecordKind::NoPriorEnrollment, &envelope)
            .unwrap()
    }

    fn append_adapter_enrollment(
        fixture: &mut AdapterFixture,
        prior: &StoreAppendReceipt,
    ) -> EnrollmentStep {
        let material = fixture.adapter.begin_receiver_enrollment().unwrap();
        let receiver_key_id = material.key_id.to_owned();
        let receiver_spki_sha256 = material.spki_sha256.to_owned();
        let receiver_spki_base64 = material.spki_base64.clone();
        let mut payload = sample_artifact(V3Schema::ReceiverEnrollment, "enrollment");
        patch_lifecycle_scope(&mut payload, &fixture.admission);
        patch_lifecycle_volume(&mut payload, &fixture.initial_volume);
        patch_lifecycle_validity(&mut payload);
        payload["activeMarkerDigest"] = Value::String("1".repeat(64));
        payload["receiverRole"] = Value::String("authority-sidecar".to_owned());
        payload["receiverId"] = Value::String("receiver".to_owned());
        payload["receiverIncarnation"] = Value::String("2".repeat(64));
        payload["enrollmentId"] = Value::String("3".repeat(64));
        payload["receiverKeyId"] = Value::String(receiver_key_id);
        payload["receiverSpkiSha256"] = Value::String(receiver_spki_sha256);
        payload["receiverPublicKeySpkiBase64"] = Value::String(receiver_spki_base64);
        payload["challengeBase64"] = Value::String(BASE64.encode([0_u8; 32]));
        payload["sidecarProcess"] = fixture.sidecar_process.clone();
        payload["priorAuthorityReceipt"] = prior.to_embedded_value();
        let envelope = single_envelope(
            V3Schema::ReceiverEnrollment,
            "ReceiverEnrollment",
            "host-witness",
            "cortexkit-chaos-receiver-enrollment/v1",
            &payload,
            &fixture.host,
            &fixture.host_signing,
        );
        let receipt = fixture
            .adapter
            .append_host_lifecycle_envelope(AuthorityRecordKind::ReceiverEnrollment, &envelope)
            .unwrap();
        EnrollmentStep {
            payload,
            envelope,
            receipt,
        }
    }

    fn replay_payload(fixture: &AdapterFixture, enrollment: &EnrollmentStep) -> Value {
        let mut replay = sample_artifact(V3Schema::StoreReplayHeadReceipt, "replay");
        patch_lifecycle_scope(&mut replay, &fixture.admission);
        patch_lifecycle_volume(&mut replay, &fixture.initial_volume);
        patch_lifecycle_validity(&mut replay);
        copy_receiver_identity(&mut replay, &enrollment.payload);
        replay["activeMarkerDigest"] = Value::String("1".repeat(64));
        replay["receiverEnrollmentDigest"] = Value::String(digest(&enrollment.envelope));
        replay["receiverEnrollmentReceipt"] = enrollment.receipt.to_embedded_value();
        replay["heldLockProof"] = fixture.no_prior["heldLockProof"].clone();
        replay["sidecarProcess"] = fixture.sidecar_process.clone();
        set_lifecycle_head_vector(&mut replay, &fixture.adapter.journals);
        replay
    }

    fn append_adapter_replay(
        fixture: &mut AdapterFixture,
        enrollment: &EnrollmentStep,
    ) -> StoreAppendReceipt {
        let replay = replay_payload(fixture, enrollment);
        fixture
            .adapter
            .append_sidecar_lifecycle_payload(
                AuthorityRecordKind::StoreReplayHeadReceipt,
                &canonical(&replay),
            )
            .unwrap()
    }

    fn append_adapter_volume(fixture: &mut AdapterFixture) -> (Vec<u8>, StoreAppendReceipt) {
        let mut volume = sample_artifact(V3Schema::VolumeEnrollmentHead, "volume");
        patch_lifecycle_scope(&mut volume, &fixture.admission);
        patch_lifecycle_volume(&mut volume, &fixture.initial_volume);
        volume["activeMarkerDigest"] = Value::String("1".repeat(64));
        volume["everEnrolled"] = Value::Bool(true);
        set_lifecycle_head_vector(&mut volume, &fixture.adapter.journals);
        let envelope = single_envelope(
            V3Schema::VolumeEnrollmentHead,
            "VolumeEnrollmentHead",
            "runner",
            "cortexkit-chaos-volume-enrollment-head/v1",
            &volume,
            &fixture.runner,
            &fixture.runner_signing,
        );
        let receipt = fixture
            .adapter
            .append_host_lifecycle_envelope(
                AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged,
                &envelope,
            )
            .unwrap();
        (envelope, receipt)
    }

    fn append_adapter_activation(
        fixture: &mut AdapterFixture,
        enrollment: &EnrollmentStep,
        volume_envelope: &[u8],
        volume_receipt: &StoreAppendReceipt,
    ) -> (Vec<u8>, StoreAppendReceipt) {
        let replay_envelope = fixture
            .adapter
            .lifecycle
            .store_replay
            .as_ref()
            .unwrap()
            .0
            .clone();
        let current_volume = digest(volume_envelope);
        let mut replay_attestation =
            sample_artifact(V3Schema::StoreReplayHeadAttestation, "replay-attestation");
        patch_lifecycle_scope(&mut replay_attestation, &fixture.admission);
        patch_lifecycle_volume(&mut replay_attestation, &current_volume);
        patch_lifecycle_validity(&mut replay_attestation);
        replay_attestation["activeMarkerDigest"] = Value::String("1".repeat(64));
        set_canonical_test_bytes(
            &mut replay_attestation["storeReplayHeadReceiptEnvelopeBytes"],
            &replay_envelope,
        );
        replay_attestation["storeReplayHeadReceiptDigest"] =
            Value::String(digest(&replay_envelope));
        replay_attestation["storeMountIdentity"] = fixture.no_prior["storeMountIdentity"].clone();
        replay_attestation["sidecarProcess"] = fixture.sidecar_process.clone();
        set_lifecycle_head_vector(&mut replay_attestation, &fixture.adapter.journals);
        let replay_attestation_envelope = single_envelope(
            V3Schema::StoreReplayHeadAttestation,
            "StoreReplayHeadAttestation",
            "host-witness",
            "cortexkit-chaos-aimock-store-replay-head-attestation/v1",
            &replay_attestation,
            &fixture.host,
            &fixture.host_signing,
        );

        let mut activation = sample_artifact(V3Schema::ProcessActivation, "activation");
        patch_lifecycle_scope(&mut activation, &fixture.admission);
        patch_lifecycle_volume(&mut activation, &current_volume);
        patch_lifecycle_validity(&mut activation);
        copy_receiver_identity(&mut activation, &enrollment.payload);
        activation["activeMarkerDigest"] = Value::String("1".repeat(64));
        activation["receiverEnrollmentDigest"] = Value::String(digest(&enrollment.envelope));
        activation["receiverEnrollmentReceipt"] = enrollment.receipt.to_embedded_value();
        activation["challengeBase64"] = Value::String(BASE64.encode([0_u8; 32]));
        activation["sidecarProcess"] = fixture.sidecar_process.clone();
        set_canonical_test_bytes(
            &mut activation["signedVolumeHeadEnvelopeBytes"],
            volume_envelope,
        );
        activation["signedVolumeHeadEnvelopeSha256"] = Value::String(digest(volume_envelope));
        activation["volumeHeadAcknowledgementReceipt"] = volume_receipt.to_embedded_value();
        set_canonical_test_bytes(
            &mut activation["storeReplayHeadReceiptEnvelopeBytes"],
            &replay_envelope,
        );
        activation["storeReplayHeadReceiptDigest"] = Value::String(digest(&replay_envelope));
        set_canonical_test_bytes(
            &mut activation["storeReplayHeadAttestationEnvelopeBytes"],
            &replay_attestation_envelope,
        );
        activation["storeReplayHeadAttestationDigest"] =
            Value::String(digest(&replay_attestation_envelope));
        activation["eadAdmission"] = fixture.public_inputs["eadAdmission"].clone();
        activation["priorAuthorityReceipt"] = volume_receipt.to_embedded_value();
        let envelope = single_envelope(
            V3Schema::ProcessActivation,
            "ProcessActivation",
            "host-witness",
            "cortexkit-chaos-process-activation/v1",
            &activation,
            &fixture.host,
            &fixture.host_signing,
        );
        let receipt = fixture
            .adapter
            .append_host_lifecycle_envelope(AuthorityRecordKind::ProcessActivation, &envelope)
            .unwrap();
        (envelope, receipt)
    }

    fn append_adapter_freshness(
        fixture: &mut AdapterFixture,
        enrollment: &EnrollmentStep,
        activation_envelope: &[u8],
        activation_receipt: &StoreAppendReceipt,
    ) -> StoreAppendReceipt {
        let current_volume = fixture.adapter.roots.volume_enrollment_head_digest.clone();
        let mut freshness = sample_artifact(V3Schema::FreshnessHead, "freshness");
        patch_lifecycle_scope(&mut freshness, &fixture.admission);
        patch_lifecycle_volume(&mut freshness, &current_volume);
        patch_lifecycle_validity(&mut freshness);
        copy_receiver_identity(&mut freshness, &enrollment.payload);
        freshness["activeMarkerDigest"] = Value::String("1".repeat(64));
        freshness["receiverEnrollmentDigest"] = Value::String(digest(&enrollment.envelope));
        freshness["processActivationDigest"] = Value::String(digest(activation_envelope));
        freshness["processActivationReceipt"] = activation_receipt.to_embedded_value();
        freshness["eadAdmission"] = fixture.public_inputs["eadAdmission"].clone();
        freshness["sequence"] = Value::String("1".to_owned());
        freshness["priorFreshnessHeadDigest"] = Value::String(ZERO_SHA256.to_owned());
        freshness["priorAuthorityReceipt"] = activation_receipt.to_embedded_value();
        let envelope = single_envelope(
            V3Schema::FreshnessHead,
            "FreshnessHead",
            "host-witness",
            "cortexkit-chaos-freshness-head/v1",
            &freshness,
            &fixture.host,
            &fixture.host_signing,
        );
        fixture
            .adapter
            .append_host_lifecycle_envelope(AuthorityRecordKind::FreshnessHead, &envelope)
            .unwrap()
    }

    fn assert_illegal_lifecycle_kind(
        fixture: &mut AdapterFixture,
        kind: AuthorityRecordKind,
        seed: &str,
    ) {
        assert_error_contains(
            fixture.adapter.append_wrapped(kind, seed.as_bytes()),
            "authority lifecycle record order is illegal",
        );
    }

    fn sign_preimage(domain: &str, payload: &[u8]) -> Vec<u8> {
        let mut preimage = domain.as_bytes().to_vec();
        preimage.push(0);
        preimage.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        preimage.extend_from_slice(payload);
        preimage
    }

    fn single_envelope(
        schema: V3Schema,
        tag: &str,
        role: &str,
        domain: &str,
        payload: &Value,
        trusted: &TrustedBootstrapKey,
        key: &SigningKey,
    ) -> Vec<u8> {
        let payload = canonical(payload);
        let signature = key.sign(&sign_preimage(domain, &payload));
        canonical(&json!({
            "schemaVersion": "chaos.aimock-single-signer-envelope/v1",
            "tag": "SingleSignerEnvelope",
            "innerPayloadSchemaVersion": schema.version(),
            "innerPayloadTag": tag,
            "signerRole": role,
            "signerKeyId": trusted.key_id,
            "signerSpkiSha256": trusted.spki_sha256,
            "payloadBase64": BASE64.encode(&payload),
            "payloadSha256": digest(&payload),
            "signatureBase64": BASE64.encode(signature.to_bytes()),
        }))
    }

    fn dual_envelope(
        schema: V3Schema,
        tag: &str,
        domain: &str,
        payload: &Value,
        runner: (&TrustedBootstrapKey, &SigningKey),
        host: (&TrustedBootstrapKey, &SigningKey),
    ) -> Vec<u8> {
        let payload = canonical(payload);
        let preimage = sign_preimage(domain, &payload);
        canonical(&json!({
            "schemaVersion": "chaos.aimock-dual-signer-envelope/v1",
            "tag": "DualSignerEnvelope",
            "innerPayloadSchemaVersion": schema.version(),
            "innerPayloadTag": tag,
            "payloadBase64": BASE64.encode(&payload),
            "payloadSha256": digest(&payload),
            "runnerKeyId": runner.0.key_id,
            "runnerSpkiSha256": runner.0.spki_sha256,
            "runnerSignatureBase64": BASE64.encode(runner.1.sign(&preimage).to_bytes()),
            "hostWitnessKeyId": host.0.key_id,
            "hostWitnessSpkiSha256": host.0.spki_sha256,
            "hostWitnessSignatureBase64": BASE64.encode(host.1.sign(&preimage).to_bytes()),
        }))
    }

    fn authority_record(
        kind: AuthorityRecordKind,
        encoded_payload: &[u8],
        prior: Value,
    ) -> Vec<u8> {
        canonical(&json!({
            "schemaVersion": "chaos.aimock-authority-record/v1",
            "recordKind": kind.wire_name(),
            "payloadEncoding": kind.encoding(),
            "payloadSchemaVersion": kind.schema().version(),
            "payloadTag": kind.tag(),
            "payloadBytesBase64": BASE64.encode(encoded_payload),
            "payloadByteLength": encoded_payload.len().to_string(),
            "payloadSha256": digest(encoded_payload),
            "priorAuthorityReceipt": prior,
        }))
    }

    fn set_receiver_material(payload: &mut Value, receiver: &TrustedBootstrapKey) {
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(&receiver.raw_public_key);
        payload["receiverRole"] = Value::String("authority-sidecar".to_owned());
        payload["receiverKeyId"] = Value::String(receiver.key_id.clone());
        payload["receiverSpkiSha256"] = Value::String(receiver.spki_sha256.clone());
        payload["receiverPublicKeySpkiBase64"] = Value::String(BASE64.encode(spki));
    }

    fn receiver_enrollment(receiver: &TrustedBootstrapKey, prior: Value, seed: &str) -> Value {
        let mut payload = sample_artifact(V3Schema::ReceiverEnrollment, seed);
        set_receiver_material(&mut payload, receiver);
        payload["priorAuthorityReceipt"] = prior;
        payload
    }

    fn copy_receiver_identity(payload: &mut Value, enrollment: &Value) {
        for field in [
            "receiverRole",
            "receiverId",
            "receiverIncarnation",
            "enrollmentId",
            "receiverKeyId",
            "receiverSpkiSha256",
        ] {
            if payload.get(field).is_some() {
                payload[field] = enrollment[field].clone();
            }
        }
    }

    fn store_replay_payload(enrollment: &Value, seed: &str) -> Value {
        let mut payload = sample_artifact(V3Schema::StoreReplayHeadReceipt, seed);
        copy_receiver_identity(&mut payload, enrollment);
        payload
    }

    struct TestAuthorityJournal {
        _cleanup: TempStore,
        journal: NativeStoreJournal,
    }

    impl TestAuthorityJournal {
        fn open(label: &str) -> Self {
            let (cleanup, root, _owner) = prepared_store(label);
            let directory = VerifiedStoreDirectory::open(&root).expect("open test Store");
            let (journal, _) = directory
                .open_journal(AUTHORITY_JOURNAL_ID)
                .expect("open authority journal");
            Self {
                _cleanup: cleanup,
                journal,
            }
        }

        fn append(
            &mut self,
            kind: AuthorityRecordKind,
            encoded_payload: &[u8],
            wrapped_prior: Value,
        ) -> StoreAppendReceipt {
            let record = authority_record(kind, encoded_payload, wrapped_prior);
            self.journal
                .append_and_sync(&record)
                .expect("append authority record")
        }

        fn replay(&mut self) -> JournalReplay {
            journal_replay(
                AUTHORITY_JOURNAL_ID,
                self.journal
                    .descriptor_replay_snapshot()
                    .expect("snapshot authority journal"),
            )
            .expect("replay authority journal")
        }
    }

    struct LifecycleTestKeys {
        runner_signing: SigningKey,
        host_signing: SigningKey,
        receiver_signing: SigningKey,
        runner: TrustedBootstrapKey,
        host: TrustedBootstrapKey,
        receiver: TrustedBootstrapKey,
    }

    impl LifecycleTestKeys {
        fn new() -> Self {
            let runner_signing = test_signing_key(11);
            let host_signing = test_signing_key(12);
            let receiver_signing = test_signing_key(13);
            let runner = trusted_key("runner", "runner-key", &runner_signing);
            let host = trusted_key("host-witness", "host-key", &host_signing);
            let receiver = trusted_key("authority-sidecar", "receiver-key", &receiver_signing);
            Self {
                runner_signing,
                host_signing,
                receiver_signing,
                runner,
                host,
                receiver,
            }
        }

        fn roots(&self) -> VerifiedHostBootstrapRoots {
            test_roots(vec![self.runner.clone(), self.host.clone()])
        }
    }

    fn append_genesis(
        journal: &mut TestAuthorityJournal,
        keys: &LifecycleTestKeys,
        wrapped_prior: Value,
    ) -> StoreAppendReceipt {
        let payload = sample_artifact(V3Schema::NoPriorEnrollment, "genesis");
        let envelope = dual_envelope(
            V3Schema::NoPriorEnrollment,
            "NoPriorEnrollment",
            "cortexkit-chaos-no-prior-enrollment/v1",
            &payload,
            (&keys.runner, &keys.runner_signing),
            (&keys.host, &keys.host_signing),
        );
        journal.append(
            AuthorityRecordKind::NoPriorEnrollment,
            &envelope,
            wrapped_prior,
        )
    }

    fn append_enrollment(
        journal: &mut TestAuthorityJournal,
        keys: &LifecycleTestKeys,
        receiver: &TrustedBootstrapKey,
        inner_prior: Value,
        wrapped_prior: Value,
        seed: &str,
    ) -> (Value, StoreAppendReceipt) {
        let payload = receiver_enrollment(receiver, inner_prior, seed);
        let envelope = single_envelope(
            V3Schema::ReceiverEnrollment,
            "ReceiverEnrollment",
            "host-witness",
            "cortexkit-chaos-receiver-enrollment/v1",
            &payload,
            &keys.host,
            &keys.host_signing,
        );
        let receipt = journal.append(
            AuthorityRecordKind::ReceiverEnrollment,
            &envelope,
            wrapped_prior,
        );
        (payload, receipt)
    }

    fn append_store_replay(
        journal: &mut TestAuthorityJournal,
        enrollment: &Value,
        signer: (&TrustedBootstrapKey, &SigningKey),
        wrapped_prior: Value,
        seed: &str,
    ) -> StoreAppendReceipt {
        let payload = store_replay_payload(enrollment, seed);
        let envelope = single_envelope(
            V3Schema::StoreReplayHeadReceipt,
            "StoreReplayHeadReceipt",
            "authority-sidecar",
            "cortexkit-chaos-aimock-store-replay-head-receipt/v1",
            &payload,
            signer.0,
            signer.1,
        );
        journal.append(
            AuthorityRecordKind::StoreReplayHeadReceipt,
            &envelope,
            wrapped_prior,
        )
    }

    fn append_volume_acknowledgement(
        journal: &mut TestAuthorityJournal,
        keys: &LifecycleTestKeys,
        enrollment: &Value,
        wrapped_prior: Value,
    ) -> StoreAppendReceipt {
        let mut payload = sample_artifact(V3Schema::VolumeEnrollmentHead, "volume-acknowledgement");
        copy_receiver_identity(&mut payload, enrollment);
        let envelope = single_envelope(
            V3Schema::VolumeEnrollmentHead,
            "VolumeEnrollmentHead",
            "runner",
            "cortexkit-chaos-volume-enrollment-head/v1",
            &payload,
            &keys.runner,
            &keys.runner_signing,
        );
        journal.append(
            AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged,
            &envelope,
            wrapped_prior,
        )
    }

    fn append_process_activation(
        journal: &mut TestAuthorityJournal,
        keys: &LifecycleTestKeys,
        enrollment: &Value,
        inner_prior: Value,
        wrapped_prior: Value,
    ) -> StoreAppendReceipt {
        let mut payload = sample_artifact(V3Schema::ProcessActivation, "process-activation");
        copy_receiver_identity(&mut payload, enrollment);
        payload["priorAuthorityReceipt"] = inner_prior;
        let envelope = single_envelope(
            V3Schema::ProcessActivation,
            "ProcessActivation",
            "host-witness",
            "cortexkit-chaos-process-activation/v1",
            &payload,
            &keys.host,
            &keys.host_signing,
        );
        journal.append(
            AuthorityRecordKind::ProcessActivation,
            &envelope,
            wrapped_prior,
        )
    }

    fn assert_error_contains<T>(result: Result<T, WireError>, expected: &str) {
        match result {
            Ok(_) => panic!("expected error containing {expected:?}"),
            Err(error) => assert!(
                error.to_string().contains(expected),
                "expected {expected:?}, got {error}"
            ),
        }
    }

    #[test]
    fn lifecycle_adapter_exercises_every_legal_step_through_fresh() {
        let mut fixture = lifecycle_adapter_fixture("legal-through-fresh");
        assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Empty);

        let genesis_receipt = append_adapter_genesis(&mut fixture);
        assert_eq!(
            fixture.adapter.lifecycle.phase,
            LifecyclePhase::GenesisProof
        );

        let enrollment = append_adapter_enrollment(&mut fixture, &genesis_receipt);
        assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Enrolled);

        append_adapter_replay(&mut fixture, &enrollment);
        assert_eq!(
            fixture.adapter.lifecycle.phase,
            LifecyclePhase::ReplayAttested
        );

        let (volume_envelope, volume_receipt) = append_adapter_volume(&mut fixture);
        assert_eq!(
            fixture.adapter.lifecycle.phase,
            LifecyclePhase::VolumeAcknowledged
        );

        let (activation_envelope, activation_receipt) =
            append_adapter_activation(&mut fixture, &enrollment, &volume_envelope, &volume_receipt);
        assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Activated);

        append_adapter_freshness(
            &mut fixture,
            &enrollment,
            &activation_envelope,
            &activation_receipt,
        );
        assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Fresh);
    }

    #[test]
    fn lifecycle_adapter_reports_order_error_for_wrong_kind_at_every_phase() {
        let mut fixture = lifecycle_adapter_fixture("wrong-kind-every-phase");
        assert_illegal_lifecycle_kind(
            &mut fixture,
            AuthorityRecordKind::ProcessActivation,
            "wrong-empty",
        );

        let genesis_receipt = append_adapter_genesis(&mut fixture);
        assert_illegal_lifecycle_kind(
            &mut fixture,
            AuthorityRecordKind::ProcessActivation,
            "wrong-genesis",
        );

        let enrollment = append_adapter_enrollment(&mut fixture, &genesis_receipt);
        assert_illegal_lifecycle_kind(
            &mut fixture,
            AuthorityRecordKind::ProcessActivation,
            "wrong-enrolled",
        );

        append_adapter_replay(&mut fixture, &enrollment);
        assert_illegal_lifecycle_kind(
            &mut fixture,
            AuthorityRecordKind::ProcessActivation,
            "wrong-replay",
        );

        let (volume_envelope, volume_receipt) = append_adapter_volume(&mut fixture);
        assert_illegal_lifecycle_kind(
            &mut fixture,
            AuthorityRecordKind::FreshnessHead,
            "wrong-volume",
        );

        let (activation_envelope, activation_receipt) =
            append_adapter_activation(&mut fixture, &enrollment, &volume_envelope, &volume_receipt);
        assert_illegal_lifecycle_kind(
            &mut fixture,
            AuthorityRecordKind::ProcessActivation,
            "wrong-activated",
        );

        append_adapter_freshness(
            &mut fixture,
            &enrollment,
            &activation_envelope,
            &activation_receipt,
        );
        assert_illegal_lifecycle_kind(
            &mut fixture,
            AuthorityRecordKind::ProcessActivation,
            "wrong-fresh",
        );
    }

    #[test]
    fn wrapped_append_rejects_non_immediate_wrapper_receipt() {
        let mut fixture = lifecycle_adapter_fixture("bad-wrapper-prior");
        let genesis_receipt = append_adapter_genesis(&mut fixture);
        let material = fixture.adapter.begin_receiver_enrollment().unwrap();
        let receiver_key_id = material.key_id.to_owned();
        let receiver_spki_sha256 = material.spki_sha256.to_owned();
        let receiver_spki_base64 = material.spki_base64.clone();
        let mut enrollment = sample_artifact(V3Schema::ReceiverEnrollment, "bad-wrapper");
        patch_lifecycle_scope(&mut enrollment, &fixture.admission);
        patch_lifecycle_volume(&mut enrollment, &fixture.initial_volume);
        patch_lifecycle_validity(&mut enrollment);
        enrollment["activeMarkerDigest"] = Value::String("1".repeat(64));
        enrollment["receiverRole"] = Value::String("authority-sidecar".to_owned());
        enrollment["receiverKeyId"] = Value::String(receiver_key_id);
        enrollment["receiverSpkiSha256"] = Value::String(receiver_spki_sha256);
        enrollment["receiverPublicKeySpkiBase64"] = Value::String(receiver_spki_base64);
        enrollment["challengeBase64"] = Value::String(BASE64.encode([0_u8; 32]));
        enrollment["sidecarProcess"] = fixture.sidecar_process.clone();
        enrollment["priorAuthorityReceipt"] = genesis_receipt.to_embedded_value();
        let envelope = single_envelope(
            V3Schema::ReceiverEnrollment,
            "ReceiverEnrollment",
            "host-witness",
            "cortexkit-chaos-receiver-enrollment/v1",
            &enrollment,
            &fixture.host,
            &fixture.host_signing,
        );
        let wrapper = authority_record(
            AuthorityRecordKind::ReceiverEnrollment,
            &envelope,
            Value::Null,
        );
        assert_error_contains(
            fixture.adapter.append_wrapped_record(
                AuthorityRecordKind::ReceiverEnrollment,
                &envelope,
                &wrapper,
            ),
            "authority wrapper does not name its immediate prior receipt",
        );
    }

    #[test]
    fn wrapped_append_rejects_inner_prior_receipt_disagreement() {
        let mut fixture = lifecycle_adapter_fixture("bad-inner-prior");
        let genesis_receipt = append_adapter_genesis(&mut fixture);
        let material = fixture.adapter.begin_receiver_enrollment().unwrap();
        let receiver_key_id = material.key_id.to_owned();
        let receiver_spki_sha256 = material.spki_sha256.to_owned();
        let receiver_spki_base64 = material.spki_base64.clone();
        let mut enrollment = sample_artifact(V3Schema::ReceiverEnrollment, "bad-inner");
        patch_lifecycle_scope(&mut enrollment, &fixture.admission);
        patch_lifecycle_volume(&mut enrollment, &fixture.initial_volume);
        patch_lifecycle_validity(&mut enrollment);
        enrollment["activeMarkerDigest"] = Value::String("1".repeat(64));
        enrollment["receiverRole"] = Value::String("authority-sidecar".to_owned());
        enrollment["receiverKeyId"] = Value::String(receiver_key_id);
        enrollment["receiverSpkiSha256"] = Value::String(receiver_spki_sha256);
        enrollment["receiverPublicKeySpkiBase64"] = Value::String(receiver_spki_base64);
        enrollment["challengeBase64"] = Value::String(BASE64.encode([0_u8; 32]));
        enrollment["sidecarProcess"] = fixture.sidecar_process.clone();
        let mut wrong_prior = genesis_receipt.to_embedded_value();
        wrong_prior["sequence"] = Value::String("999".to_owned());
        enrollment["priorAuthorityReceipt"] = wrong_prior;
        let envelope = single_envelope(
            V3Schema::ReceiverEnrollment,
            "ReceiverEnrollment",
            "host-witness",
            "cortexkit-chaos-receiver-enrollment/v1",
            &enrollment,
            &fixture.host,
            &fixture.host_signing,
        );
        let wrapper = authority_record(
            AuthorityRecordKind::ReceiverEnrollment,
            &envelope,
            genesis_receipt.to_embedded_value(),
        );
        assert_error_contains(
            fixture.adapter.append_wrapped_record(
                AuthorityRecordKind::ReceiverEnrollment,
                &envelope,
                &wrapper,
            ),
            "lifecycle inner prior receipt disagrees with its authority wrapper",
        );
    }

    #[test]
    fn sidecar_append_uses_enrolled_receiver_and_refuses_other_signer() {
        let mut fixture = lifecycle_adapter_fixture("receiver-only-sidecar-signing");
        let genesis_receipt = append_adapter_genesis(&mut fixture);
        let enrollment = append_adapter_enrollment(&mut fixture, &genesis_receipt);
        let replay = replay_payload(&fixture, &enrollment);
        let rogue_signing = test_signing_key(99);
        let rogue = trusted_key("authority-sidecar", "rogue-receiver", &rogue_signing);
        let rogue_envelope = single_envelope(
            V3Schema::StoreReplayHeadReceipt,
            "StoreReplayHeadReceipt",
            "authority-sidecar",
            "cortexkit-chaos-store-replay-head-receipt/v1",
            &replay,
            &rogue,
            &rogue_signing,
        );
        assert!(
            fixture
                .adapter
                .append_host_lifecycle_envelope(
                    AuthorityRecordKind::StoreReplayHeadReceipt,
                    &rogue_envelope,
                )
                .is_err()
        );

        append_adapter_replay(&mut fixture, &enrollment);
        let enrolled_public = fixture
            .adapter
            .receiver_secret
            .as_ref()
            .unwrap()
            .trusted_public();
        let envelope_bytes = &fixture.adapter.lifecycle.store_replay.as_ref().unwrap().0;
        let envelope =
            parse_v3_artifact_for_parity(envelope_bytes, V3Schema::SingleSignerEnvelope).unwrap();
        assert_eq!(
            text(&envelope, "signerKeyId").unwrap(),
            enrolled_public.key_id
        );
        assert_eq!(
            text(&envelope, "signerSpkiSha256").unwrap(),
            enrolled_public.spki_sha256
        );
        fixture
            .adapter
            .verify_lifecycle_envelope(AuthorityRecordKind::StoreReplayHeadReceipt, envelope_bytes)
            .unwrap();
    }

    #[test]
    fn runtime_capability_check_rejects_each_replaced_capability() {
        let lock_fixture = lifecycle_adapter_fixture("runtime-lock");
        let lock_path = lock_fixture.root.join(RECEIVER_LOCK_ENTRY);
        std::fs::remove_file(&lock_path).unwrap();
        std::fs::write(&lock_path, b"").unwrap();
        std::fs::set_permissions(&lock_path, Permissions::from_mode(0o640)).unwrap();
        assert!(lock_fixture.adapter.assert_runtime_capabilities().is_err());

        let nested_fixture = lifecycle_adapter_fixture("runtime-command-bundle-sha256");
        let enrolled = nested_fixture
            .root
            .join(COMMAND_BUNDLES_ENTRY)
            .join(COMMAND_BUNDLE_SHA256_ENTRY);
        let displaced = nested_fixture
            .root
            .join(COMMAND_BUNDLES_ENTRY)
            .join("sha256.retained");
        std::fs::rename(&enrolled, &displaced).unwrap();
        std::fs::create_dir(&enrolled).unwrap();
        std::fs::set_permissions(&enrolled, Permissions::from_mode(0o750)).unwrap();
        assert!(
            nested_fixture
                .adapter
                .assert_runtime_capabilities()
                .is_err()
        );

        for entry in [
            COMMAND_BUNDLES_ENTRY,
            INGRESS_BODIES_ENTRY,
            QUARANTINE_ENTRY,
        ] {
            let fixture = lifecycle_adapter_fixture(&format!("runtime-{entry}"));
            let enrolled = fixture.root.join(entry);
            let displaced = fixture.root.join(format!("{entry}.retained"));
            std::fs::rename(&enrolled, &displaced).unwrap();
            std::fs::create_dir(&enrolled).unwrap();
            std::fs::set_permissions(&enrolled, Permissions::from_mode(0o750)).unwrap();
            if entry == COMMAND_BUNDLES_ENTRY {
                let sha256 = enrolled.join(COMMAND_BUNDLE_SHA256_ENTRY);
                std::fs::create_dir(&sha256).unwrap();
                std::fs::set_permissions(&sha256, Permissions::from_mode(0o750)).unwrap();
            }
            assert!(fixture.adapter.assert_runtime_capabilities().is_err());
        }
    }

    #[test]
    fn authority_record_rejects_signer_outside_verified_roots() {
        let keys = LifecycleTestKeys::new();
        let rogue_signing = test_signing_key(99);
        let rogue = trusted_key("host-witness", "rogue-host", &rogue_signing);
        let synthetic_prior =
            crate::aimock_v3::store_append_receipt_for_transport_test(77).to_embedded_value();
        let payload = receiver_enrollment(&keys.receiver, synthetic_prior, "rogue-enrollment");
        let envelope = single_envelope(
            V3Schema::ReceiverEnrollment,
            "ReceiverEnrollment",
            "host-witness",
            "cortexkit-chaos-receiver-enrollment/v1",
            &payload,
            &rogue,
            &rogue_signing,
        );
        let record = authority_record(
            AuthorityRecordKind::ReceiverEnrollment,
            &envelope,
            Value::Null,
        );

        assert_error_contains(
            parse_authority_record(&record, &keys.roots(), None),
            "supplied key",
        );
    }

    #[test]
    fn receiver_enrollment_rejects_spki_digest_mismatch() {
        let keys = LifecycleTestKeys::new();
        let roots = keys.roots();
        let mut journal = TestAuthorityJournal::open("receiver-spki-digest-mismatch");
        let genesis = append_genesis(&mut journal, &keys, Value::Null);
        let mut enrollment = receiver_enrollment(
            &keys.receiver,
            genesis.to_embedded_value(),
            "digest-mismatch",
        );
        enrollment["receiverSpkiSha256"] = Value::String("0".repeat(64));
        let envelope = single_envelope(
            V3Schema::ReceiverEnrollment,
            "ReceiverEnrollment",
            "host-witness",
            "cortexkit-chaos-receiver-enrollment/v1",
            &enrollment,
            &keys.host,
            &keys.host_signing,
        );
        journal.append(
            AuthorityRecordKind::ReceiverEnrollment,
            &envelope,
            genesis.to_embedded_value(),
        );

        assert_error_contains(
            replay_authority_lifecycle(&journal.replay(), &roots),
            "SPKI digest mismatch",
        );
    }

    #[test]
    fn enrolled_receiver_key_must_verify_the_following_record() {
        let keys = LifecycleTestKeys::new();
        let roots = keys.roots();
        let alternate_signing = test_signing_key(14);
        let alternate_receiver =
            trusted_key("authority-sidecar", "receiver-key", &alternate_signing);
        let mut journal = TestAuthorityJournal::open("receiver-following-signer");
        let genesis = append_genesis(&mut journal, &keys, Value::Null);
        let (enrollment, enrollment_receipt) = append_enrollment(
            &mut journal,
            &keys,
            &alternate_receiver,
            genesis.to_embedded_value(),
            genesis.to_embedded_value(),
            "alternate-receiver",
        );
        append_store_replay(
            &mut journal,
            &enrollment,
            (&keys.receiver, &keys.receiver_signing),
            enrollment_receipt.to_embedded_value(),
            "wrong-following-signer",
        );

        assert_error_contains(
            replay_authority_lifecycle(&journal.replay(), &roots),
            "supplied key",
        );
    }

    #[test]
    fn lifecycle_wrapper_requires_immediate_prior_receipt() {
        let keys = LifecycleTestKeys::new();
        let roots = keys.roots();
        let mut journal = TestAuthorityJournal::open("non-immediate-wrapper");
        let genesis = append_genesis(&mut journal, &keys, Value::Null);
        let (enrollment, _) = append_enrollment(
            &mut journal,
            &keys,
            &keys.receiver,
            genesis.to_embedded_value(),
            genesis.to_embedded_value(),
            "wrapper-enrollment",
        );
        append_store_replay(
            &mut journal,
            &enrollment,
            (&keys.receiver, &keys.receiver_signing),
            genesis.to_embedded_value(),
            "wrong-wrapper-prior",
        );

        assert_error_contains(
            replay_authority_lifecycle(&journal.replay(), &roots),
            "wrapper does not name its immediate prior receipt",
        );
    }

    #[test]
    fn lifecycle_inner_payload_requires_immediate_prior_receipt() {
        let keys = LifecycleTestKeys::new();
        let roots = keys.roots();
        let mut journal = TestAuthorityJournal::open("non-immediate-inner");
        let genesis = append_genesis(&mut journal, &keys, Value::Null);
        let (enrollment, enrollment_receipt) = append_enrollment(
            &mut journal,
            &keys,
            &keys.receiver,
            genesis.to_embedded_value(),
            genesis.to_embedded_value(),
            "inner-enrollment",
        );
        let store_replay_receipt = append_store_replay(
            &mut journal,
            &enrollment,
            (&keys.receiver, &keys.receiver_signing),
            enrollment_receipt.to_embedded_value(),
            "inner-store-replay",
        );
        let volume_receipt = append_volume_acknowledgement(
            &mut journal,
            &keys,
            &enrollment,
            store_replay_receipt.to_embedded_value(),
        );
        append_process_activation(
            &mut journal,
            &keys,
            &enrollment,
            genesis.to_embedded_value(),
            volume_receipt.to_embedded_value(),
        );

        assert_error_contains(
            replay_authority_lifecycle(&journal.replay(), &roots),
            "inner prior receipt is not immediate",
        );
    }

    #[test]
    fn lifecycle_refuses_non_genesis_first_record() {
        let keys = LifecycleTestKeys::new();
        let roots = keys.roots();
        let mut journal = TestAuthorityJournal::open("non-genesis-first");
        let synthetic_inner_prior =
            crate::aimock_v3::store_append_receipt_for_transport_test(90).to_embedded_value();
        append_enrollment(
            &mut journal,
            &keys,
            &keys.receiver,
            synthetic_inner_prior,
            Value::Null,
            "non-genesis-first",
        );

        assert_error_contains(
            replay_authority_lifecycle(&journal.replay(), &roots),
            "first authority record is not canonical genesis",
        );
    }

    #[test]
    fn lifecycle_refuses_genesis_with_non_null_prior() {
        let keys = LifecycleTestKeys::new();
        let roots = keys.roots();
        let mut journal = TestAuthorityJournal::open("genesis-synthetic-prior");
        let prior = crate::aimock_v3::store_append_receipt_for_transport_test(91);
        append_genesis(&mut journal, &keys, prior.to_embedded_value());

        assert_error_contains(
            replay_authority_lifecycle(&journal.replay(), &roots),
            "first authority wrapper has a synthetic prior receipt",
        );
    }

    #[test]
    fn lifecycle_phase_machine_accepts_legal_prefix_and_rejects_illegal_transition() {
        let keys = LifecycleTestKeys::new();
        let roots = keys.roots();
        let mut legal = TestAuthorityJournal::open("legal-phase-prefix");
        let genesis = append_genesis(&mut legal, &keys, Value::Null);
        let (enrollment, enrollment_receipt) = append_enrollment(
            &mut legal,
            &keys,
            &keys.receiver,
            genesis.to_embedded_value(),
            genesis.to_embedded_value(),
            "legal-enrollment",
        );
        append_store_replay(
            &mut legal,
            &enrollment,
            (&keys.receiver, &keys.receiver_signing),
            enrollment_receipt.to_embedded_value(),
            "legal-replay",
        );
        let lifecycle = replay_authority_lifecycle(&legal.replay(), &roots)
            .expect("legal lifecycle prefix must replay");
        assert_eq!(lifecycle.phase, LifecyclePhase::ReplayAttested);

        let mut illegal = TestAuthorityJournal::open("illegal-phase-transition");
        let genesis = append_genesis(&mut illegal, &keys, Value::Null);
        let (_, enrollment_receipt) = append_enrollment(
            &mut illegal,
            &keys,
            &keys.receiver,
            genesis.to_embedded_value(),
            genesis.to_embedded_value(),
            "first-enrollment",
        );
        append_enrollment(
            &mut illegal,
            &keys,
            &keys.receiver,
            enrollment_receipt.to_embedded_value(),
            enrollment_receipt.to_embedded_value(),
            "second-enrollment",
        );
        assert_error_contains(
            replay_authority_lifecycle(&illegal.replay(), &roots),
            "record order is illegal",
        );
    }

    #[test]
    fn live_receiver_lock_excludes_second_writer() {
        let (_cleanup, root, owner) = prepared_store("lock-exclusion");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
        guard.assert_held().unwrap();
        assert!(ReceiverLockGuard::acquire(&directory, owner).is_err());
        drop(guard);
        ReceiverLockGuard::acquire(&directory, owner).unwrap();
    }

    #[test]
    fn retained_capabilities_bind_kernel_identity_across_path_replacement() {
        let (_cleanup, root, owner) = prepared_store("path-replacement");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let retained_root = directory.duplicate_descriptor().unwrap();
        let original_root = retained_root.metadata().unwrap();
        let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
        let capabilities = FixedDirectoryCapabilities::open(&directory, owner).unwrap();

        let displaced_root = root.with_extension("displaced");
        std::fs::rename(&root, &displaced_root).unwrap();
        create_store_tree(&root);
        let replacement_root = std::fs::metadata(&root).unwrap();
        let retained_after_swap = retained_root.metadata().unwrap();
        assert_eq!(
            (retained_after_swap.dev(), retained_after_swap.ino()),
            (original_root.dev(), original_root.ino())
        );
        assert_ne!(
            (retained_after_swap.dev(), retained_after_swap.ino()),
            (replacement_root.dev(), replacement_root.ino())
        );
        let cloned_after_swap = directory.duplicate_descriptor().unwrap();
        let cloned_after_swap = cloned_after_swap.metadata().unwrap();
        assert_eq!(
            (cloned_after_swap.dev(), cloned_after_swap.ino()),
            (original_root.dev(), original_root.ino())
        );
        assert_ne!(
            (cloned_after_swap.dev(), cloned_after_swap.ino()),
            (replacement_root.dev(), replacement_root.ino())
        );

        let displaced_lock = std::fs::metadata(displaced_root.join(RECEIVER_LOCK_ENTRY)).unwrap();
        assert_eq!(
            guard.identity(),
            (displaced_lock.dev(), displaced_lock.ino())
        );
        assert!(guard.assert_held().is_ok());

        let displaced_quarantine =
            std::fs::metadata(displaced_root.join(QUARANTINE_ENTRY)).unwrap();
        let replacement_quarantine = std::fs::metadata(root.join(QUARANTINE_ENTRY)).unwrap();
        assert_eq!(
            (
                capabilities.quarantine.device,
                capabilities.quarantine.inode
            ),
            (displaced_quarantine.dev(), displaced_quarantine.ino())
        );
        assert_ne!(
            (
                capabilities.quarantine.device,
                capabilities.quarantine.inode
            ),
            (replacement_quarantine.dev(), replacement_quarantine.ino())
        );
        capabilities.assert_live().unwrap();
    }

    #[test]
    fn retained_entry_capabilities_reject_replacement_identity() {
        let (_cleanup, root, owner) = prepared_store("entry-replacement");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
        let lock_path = root.join(RECEIVER_LOCK_ENTRY);
        let displaced_lock = root.join("receiver.displaced");
        std::fs::rename(&lock_path, &displaced_lock).unwrap();
        std::fs::write(&lock_path, b"").unwrap();
        std::fs::set_permissions(&lock_path, Permissions::from_mode(0o640)).unwrap();
        let displaced_metadata = std::fs::metadata(&displaced_lock).unwrap();
        let replacement_metadata = std::fs::metadata(&lock_path).unwrap();
        assert_eq!(
            guard.identity(),
            (displaced_metadata.dev(), displaced_metadata.ino())
        );
        assert_ne!(
            guard.identity(),
            (replacement_metadata.dev(), replacement_metadata.ino())
        );
        assert!(guard.assert_held().is_err());
        drop(guard);

        let capabilities = FixedDirectoryCapabilities::open(&directory, owner).unwrap();
        let quarantine = root.join(QUARANTINE_ENTRY);
        let displaced_quarantine = root.join("quarantine.displaced");
        std::fs::rename(&quarantine, &displaced_quarantine).unwrap();
        std::fs::create_dir(&quarantine).unwrap();
        std::fs::set_permissions(&quarantine, Permissions::from_mode(0o750)).unwrap();
        let displaced_metadata = std::fs::metadata(&displaced_quarantine).unwrap();
        let replacement_metadata = std::fs::metadata(&quarantine).unwrap();
        assert_eq!(
            (
                capabilities.quarantine.device,
                capabilities.quarantine.inode
            ),
            (displaced_metadata.dev(), displaced_metadata.ino())
        );
        assert_ne!(
            (
                capabilities.quarantine.device,
                capabilities.quarantine.inode
            ),
            (replacement_metadata.dev(), replacement_metadata.ino())
        );
        assert!(capabilities.assert_live().is_err());
    }

    #[test]
    fn directory_assert_live_rejects_mode_drift() {
        let (_cleanup, root, owner) = prepared_store("mode-drift");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let capabilities = FixedDirectoryCapabilities::open(&directory, owner).unwrap();
        let quarantine = root.join(QUARANTINE_ENTRY);

        std::fs::set_permissions(&quarantine, Permissions::from_mode(0o755)).unwrap();
        assert!(capabilities.quarantine.assert_live(owner).is_err());
        std::fs::set_permissions(&quarantine, Permissions::from_mode(0o750)).unwrap();
        capabilities.quarantine.assert_live(owner).unwrap();
    }

    #[test]
    fn directory_assert_live_rejects_owner_drift() {
        let (_cleanup, root, owner) = prepared_store("owner-drift");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let capabilities = FixedDirectoryCapabilities::open(&directory, owner).unwrap();
        let wrong_owner = RequiredStoreOwner {
            uid: owner.uid.wrapping_add(1),
            gid: owner.gid,
        };

        assert_ne!(wrong_owner.uid, owner.uid);
        assert!(capabilities.quarantine.assert_live(wrong_owner).is_err());
        capabilities.quarantine.assert_live(owner).unwrap();
    }

    #[test]
    fn descriptor_replay_snapshot_binds_written_payload_bytes() {
        let (_cleanup, root, _owner) = prepared_store("replay-bytes");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let (mut journal, _) = directory.open_journal(AUDIT_JOURNAL_ID).unwrap();
        let payloads: [&[u8]; 3] = [
            br#"{"payload":"first payload written to the descriptor","schemaVersion":"chaos.aimock-no-prior-enrollment/v1"}"#,
            br#"{"payload":"second payload with distinct bytes","schemaVersion":"chaos.aimock-no-prior-enrollment/v1"}"#,
            br#"{"payload":"third payload including a newline\n","schemaVersion":"chaos.aimock-no-prior-enrollment/v1"}"#,
        ];
        let appended: Vec<_> = payloads
            .iter()
            .map(|payload| journal.append_and_sync(payload).unwrap())
            .collect();

        let snapshot = journal.descriptor_replay_snapshot().unwrap();
        assert_eq!(snapshot.journal_id(), AUDIT_JOURNAL_ID);
        assert_eq!(snapshot.frames().len(), payloads.len());
        for ((frame, written), receipt) in
            snapshot.frames().iter().zip(payloads).zip(appended.iter())
        {
            let independently_computed = hex::encode(Sha256::digest(written));
            assert_eq!(frame.payload(), written);
            assert_eq!(frame.receipt().payload_sha256(), independently_computed);
            assert_eq!(frame.receipt(), receipt);
        }
    }

    #[test]
    fn store_journals_assert_live_rejects_journal_path_replacement() {
        let (_cleanup, root, _owner) = prepared_store("journal-replacement");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let journals = StoreJournals::open(&directory).unwrap();
        assert!(
            journals
                .replay(AUTHORITY_JOURNAL_ID)
                .unwrap()
                .frames
                .is_empty()
        );
        journals.assert_live().unwrap();

        let enrolled = root.join(AUTHORITY_JOURNAL_ID);
        let displaced = root.join("authority.displaced");
        std::fs::rename(&enrolled, &displaced).unwrap();
        std::fs::write(&enrolled, b"").unwrap();
        std::fs::set_permissions(&enrolled, Permissions::from_mode(0o640)).unwrap();
        assert!(journals.assert_live().is_err());
    }

    #[derive(Clone)]
    struct SharedTestClock {
        now: Arc<AtomicU64>,
    }

    impl TrustedMonotonicClock for SharedTestClock {
        fn boot_id(&self) -> Result<String, WireError> {
            Ok("test-boot".to_owned())
        }

        fn now_boottime(&self) -> Result<u64, WireError> {
            Ok(self.now.load(Ordering::SeqCst))
        }
    }

    struct AuthorityFixture {
        _cleanup: TempStore,
        root: PathBuf,
        owner: RequiredStoreOwner,
        ready: AuthorityReady,
        now: Arc<AtomicU64>,
    }

    fn receiver_secret_from_seed(byte: u8) -> ReceiverSecret {
        let seed = Zeroizing::new([byte; 32]);
        let signing_key = SigningKey::from_bytes(&seed);
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(signing_key.verifying_key().as_bytes());
        let spki_sha256 = digest(&spki);
        ReceiverSecret {
            seed,
            key_id: format!("receiver:{spki_sha256}"),
            spki_sha256,
        }
    }

    fn sign_test_lifecycle_payload(
        receiver: &ReceiverSecret,
        schema: V3Schema,
        tag: &str,
        role: &str,
        domain: &str,
        seed: &str,
    ) -> Vec<u8> {
        receiver
            .sign_envelope(
                &canonical(&sample_artifact(schema, seed)),
                schema,
                tag,
                role,
                domain,
            )
            .unwrap()
    }

    fn journal_head(journal_id: &str, receipt: Option<&StoreAppendReceipt>) -> Value {
        match receipt {
            Some(receipt) => json!({
                "schemaVersion": "chaos.aimock-journal-head-binding/v1",
                "tag": "JournalHeadBinding",
                "journalId": journal_id,
                "fileIdentity": {"device": receipt.device(), "inode": receipt.inode()},
                "sequence": receipt.sequence(),
                "endOffset": receipt.end_offset(),
                "headDigest": receipt.head_digest(),
            }),
            None => json!({
                "schemaVersion": "chaos.aimock-journal-head-binding/v1",
                "tag": "JournalHeadBinding",
                "journalId": journal_id,
                "fileIdentity": {"device": "0", "inode": "0"},
                "sequence": "0",
                "endOffset": "0",
                "headDigest": ZERO_SHA256,
            }),
        }
    }

    fn append_authority_record(
        journal: &mut NativeStoreJournal,
        kind: AuthorityRecordKind,
        payload: &[u8],
        prior: Option<&StoreAppendReceipt>,
    ) -> StoreAppendReceipt {
        let record = authority_record(
            kind,
            payload,
            prior.map_or(Value::Null, StoreAppendReceipt::to_embedded_value),
        );
        parse_v3_artifact_for_parity(&record, V3Schema::AuthorityRecord).unwrap();
        journal.append_and_sync(&record).unwrap()
    }

    fn authority_fixture(label: &str) -> AuthorityFixture {
        let (cleanup, root, owner) = prepared_store(label);
        let store_root = VerifiedStoreDirectory::open(&root).unwrap();
        let receiver_secret = receiver_secret_from_seed(42);
        let receiver_public = receiver_secret.trusted_public();
        let (mut authority_journal, receipts) =
            store_root.open_journal(AUTHORITY_JOURNAL_ID).unwrap();
        assert!(receipts.is_empty());

        let enrollment_bytes = sign_test_lifecycle_payload(
            &receiver_secret,
            V3Schema::ReceiverEnrollment,
            "ReceiverEnrollment",
            "host-witness",
            "cortexkit-chaos-receiver-enrollment/v1",
            "context-enrollment",
        );
        let enrollment_receipt = append_authority_record(
            &mut authority_journal,
            AuthorityRecordKind::ReceiverEnrollment,
            &enrollment_bytes,
            None,
        );
        let activation_bytes = sign_test_lifecycle_payload(
            &receiver_secret,
            V3Schema::ProcessActivation,
            "ProcessActivation",
            "host-witness",
            "cortexkit-chaos-process-activation/v1",
            "context-activation",
        );
        let activation_receipt = append_authority_record(
            &mut authority_journal,
            AuthorityRecordKind::ProcessActivation,
            &activation_bytes,
            Some(&enrollment_receipt),
        );
        let freshness_bytes = sign_test_lifecycle_payload(
            &receiver_secret,
            V3Schema::FreshnessHead,
            "FreshnessHead",
            "host-witness",
            "cortexkit-chaos-freshness-head/v1",
            "context-freshness",
        );
        let freshness_receipt = append_authority_record(
            &mut authority_journal,
            AuthorityRecordKind::FreshnessHead,
            &freshness_bytes,
            Some(&activation_receipt),
        );
        let seal_bytes = canonical(&sample_artifact(
            V3Schema::SafePrefixRecoveryCompleted,
            "context-seal",
        ));
        let seal_receipt = append_authority_record(
            &mut authority_journal,
            AuthorityRecordKind::SafePrefixRecoveryCompleted,
            &seal_bytes,
            Some(&freshness_receipt),
        );

        let receiver_enrollment_digest = digest(&enrollment_bytes);
        let process_activation_digest = digest(&activation_bytes);
        let freshness_head_digest = digest(&freshness_bytes);
        let admission_head_digest = "2".repeat(64);
        let volume_enrollment_head_digest = "3".repeat(64);
        let mut readiness = sample_artifact(V3Schema::AuthorityReadiness, "context-readiness");
        readiness["bootId"] = Value::String("test-boot".to_owned());
        readiness["notBefore"] = Value::String("1".to_owned());
        readiness["expiresAt"] = Value::String("100".to_owned());
        readiness["receiverEnrollmentDigest"] = Value::String(receiver_enrollment_digest.clone());
        readiness["receiverEnrollmentReceipt"] = enrollment_receipt.to_embedded_value();
        readiness["processActivationDigest"] = Value::String(process_activation_digest.clone());
        readiness["processActivationReceipt"] = activation_receipt.to_embedded_value();
        readiness["currentFreshnessHeadDigest"] = Value::String(freshness_head_digest.clone());
        readiness["currentFreshnessHeadReceipt"] = freshness_receipt.to_embedded_value();
        readiness["admissionHeadDigest"] = Value::String(admission_head_digest.clone());
        readiness["volumeEnrollmentHeadDigest"] =
            Value::String(volume_enrollment_head_digest.clone());
        readiness["recoverySealReceipt"] = seal_receipt.to_embedded_value();
        readiness["priorAuthorityReceipt"] = seal_receipt.to_embedded_value();
        readiness["authorityReceipt"] = seal_receipt.to_embedded_value();
        readiness["authorityHead"] = journal_head(AUTHORITY_JOURNAL_ID, Some(&seal_receipt));
        for (axis, journal_id) in [
            ("episodes", EPISODE_JOURNAL_ID),
            ("commands", COMMAND_JOURNAL_ID),
            ("audit", AUDIT_JOURNAL_ID),
        ] {
            readiness[format!("{axis}Receipt")] = Value::Null;
            readiness[format!("{axis}Head")] = journal_head(journal_id, None);
        }
        readiness["ready"] = Value::Bool(true);
        let readiness_bytes = receiver_secret
            .sign_envelope(
                &canonical(&readiness),
                V3Schema::AuthorityReadiness,
                "AuthorityReadiness",
                "authority-sidecar",
                "cortexkit-chaos-aimock-authority-readiness/v1",
            )
            .unwrap();
        let readiness_receipt = append_authority_record(
            &mut authority_journal,
            AuthorityRecordKind::AuthorityReadiness,
            &readiness_bytes,
            Some(&seal_receipt),
        );
        drop(authority_journal);

        let receiver_lock = ReceiverLockGuard::acquire(&store_root, owner).unwrap();
        let (lock_device, lock_inode) = receiver_lock.identity();
        let (root_device, root_inode) = store_root.descriptor_identity();
        let sidecar_process = json!({"pid": "1", "startTime": "1"});
        let hardening = InheritedFdProcessHardeningProof {
            sidecar_process: sidecar_process.clone(),
            held_receiver_lock_evidence: json!({
                "lockDevice": lock_device.to_string(),
                "lockInode": lock_inode.to_string(),
                "ownerProcess": sidecar_process,
                "lockMode": "ExclusiveFcntl",
            }),
            store_mount_identity: json!({
                "mountDevice": root_device,
                "mountInode": root_inode,
                "rootDirectoryIdentity": {"device": root_device, "inode": root_inode},
            }),
        };
        let directories = FixedDirectoryCapabilities::open(&store_root, owner).unwrap();
        let journals = StoreJournals::open(&store_root).unwrap();
        let validity = ValidityWindow {
            boot_id: "test-boot".to_owned(),
            not_before: 1,
            expires_at: 100,
        };
        let lifecycle = ReplayedLifecycle {
            phase: LifecyclePhase::Ready,
            current_start: None,
            current_start_payload: None,
            receiver_key: Some(receiver_public),
            enrollment: Some((enrollment_bytes, enrollment_receipt)),
            store_replay: None,
            volume_acknowledgement: None,
            activation: Some((activation_bytes, activation_receipt)),
            freshness: Some((freshness_bytes, freshness_receipt, validity.clone())),
            recovery_seal: Some(seal_receipt),
            readiness: Some((readiness_bytes, readiness_receipt.clone(), validity.clone())),
            revoked: false,
        };
        let now = Arc::new(AtomicU64::new(10));
        let roots = test_roots(vec![]);
        let context = AuthorityContext {
            receiver_secret,
            roots,
            hardening,
            store_root,
            receiver_lock,
            directories,
            journals,
            lifecycle,
            clock: Box::new(SharedTestClock { now: now.clone() }),
            receiver_enrollment_digest,
            process_activation_digest,
            freshness_head_digest,
            admission_head_digest,
            volume_enrollment_head_digest,
            readiness_receipt,
            validity,
            revoked: false,
        };
        AuthorityFixture {
            _cleanup: cleanup,
            root,
            owner,
            ready: AuthorityReady { context },
            now,
        }
    }

    fn assert_seed_zeroized_on_drop(secret: ReceiverSecret) {
        let layout = std::alloc::Layout::new::<ReceiverSecret>();
        let raw = unsafe { std::alloc::alloc(layout) }.cast::<ReceiverSecret>();
        if raw.is_null() {
            std::alloc::handle_alloc_error(layout);
        }
        unsafe {
            raw.write(secret);
            let seed = (*raw).seed.as_ptr();
            assert!(
                std::slice::from_raw_parts(seed, 32)
                    .iter()
                    .any(|byte| *byte != 0)
            );
            std::ptr::drop_in_place(raw);
            assert!(
                std::slice::from_raw_parts(seed, 32)
                    .iter()
                    .all(|byte| *byte == 0)
            );
            std::alloc::dealloc(raw.cast(), layout);
        }
    }

    #[test]
    fn authority_use_exposes_only_a_revalidated_current_cut() {
        let mut fixture = authority_fixture("current-cut");
        let authority = fixture.ready.use_authority().unwrap();
        assert_eq!(
            authority.receiver_enrollment_digest(),
            fixture.ready.context.receiver_enrollment_digest
        );
        assert_eq!(
            authority.process_activation_digest(),
            fixture.ready.context.process_activation_digest
        );
        assert_eq!(
            authority.freshness_head_digest(),
            fixture.ready.context.freshness_head_digest
        );
        assert_eq!(
            authority.admission_head_digest(),
            fixture.ready.context.admission_head_digest
        );
        assert_eq!(
            authority.volume_enrollment_head_digest(),
            fixture.ready.context.volume_enrollment_head_digest
        );
        assert_eq!(
            authority.readiness_receipt(),
            &fixture.ready.context.readiness_receipt
        );

        let generated = ReceiverSecret::generate().unwrap();
        assert_eq!(
            digest(&BASE64.decode(generated.spki_base64()).unwrap()),
            generated.spki_sha256
        );

        fixture.ready.context.revoked = true;
        assert_error_contains(
            fixture.ready.use_authority(),
            "authority context is not at the live readiness phase",
        );
    }

    #[test]
    fn authority_use_revalidates_store_root_path_identity() {
        let fixture = authority_fixture("context-store-root");
        fixture.ready.use_authority().unwrap();
        let displaced = fixture.root.with_extension("retained-store-root");
        std::fs::rename(&fixture.root, &displaced).unwrap();
        std::fs::create_dir(&fixture.root).unwrap();
        std::fs::set_permissions(&fixture.root, Permissions::from_mode(0o750)).unwrap();
        assert_error_contains(
            fixture.ready.use_authority(),
            "Store enrolled path identity drift",
        );
        std::fs::remove_dir(&fixture.root).unwrap();
        std::fs::rename(displaced, &fixture.root).unwrap();
    }

    #[test]
    fn authority_use_revalidates_receiver_lock_capability() {
        let fixture = authority_fixture("context-lock");
        fixture.ready.use_authority().unwrap();
        std::fs::set_permissions(
            fixture.root.join(RECEIVER_LOCK_ENTRY),
            Permissions::from_mode(0o600),
        )
        .unwrap();
        assert_error_contains(
            fixture.ready.use_authority(),
            "receiver.lock capability drift",
        );
    }

    #[test]
    fn authority_use_revalidates_hardening_evidence() {
        let mut fixture = authority_fixture("context-hardening");
        fixture.ready.use_authority().unwrap();
        fixture.ready.context.hardening.held_receiver_lock_evidence["lockInode"] =
            Value::String("0".to_owned());
        assert_error_contains(
            fixture.ready.use_authority(),
            "signed held-lock evidence differs from the live receiver.lock capability",
        );
    }

    #[test]
    fn authority_use_revalidates_fixed_directories() {
        let fixture = authority_fixture("context-directories");
        fixture.ready.use_authority().unwrap();
        std::fs::set_permissions(
            fixture.root.join(QUARANTINE_ENTRY),
            Permissions::from_mode(0o700),
        )
        .unwrap();
        assert_error_contains(
            fixture.ready.use_authority(),
            "QuarantineDirectory directory capability drift",
        );
    }

    #[test]
    fn authority_use_revalidates_store_journals() {
        let fixture = authority_fixture("context-journals");
        fixture.ready.use_authority().unwrap();
        std::fs::set_permissions(
            fixture.root.join(AUDIT_JOURNAL_ID),
            Permissions::from_mode(0o600),
        )
        .unwrap();
        assert_error_contains(
            fixture.ready.use_authority(),
            "Store journal mode is not exactly 0640",
        );
    }

    #[test]
    fn authority_use_revalidates_context_validity_window() {
        let mut fixture = authority_fixture("context-validity");
        fixture.ready.use_authority().unwrap();
        fixture.ready.context.validity.expires_at = 10;
        assert_error_contains(
            fixture.ready.use_authority(),
            "authority freshness is not currently valid",
        );
    }

    #[test]
    fn authority_use_refuses_stale_readiness_receipt() {
        let mut fixture = authority_fixture("stale-readiness");
        fixture.ready.use_authority().unwrap();
        let payload = canonical(&sample_artifact(
            V3Schema::SafePrefixRecoveryCompleted,
            "new-live-authority-head",
        ));
        fixture
            .ready
            .context
            .journals
            .append(
                AUTHORITY_JOURNAL_ID,
                &payload,
                V3Schema::SafePrefixRecoveryCompleted,
            )
            .unwrap();
        assert_error_contains(
            fixture.ready.use_authority(),
            "authority readiness receipt is not the live authority head",
        );
    }

    #[test]
    fn authority_use_refuses_expiry_equality_at_every_use() {
        let fixture = authority_fixture("expiry-equality");
        fixture.ready.use_authority().unwrap();
        fixture.now.store(100, Ordering::SeqCst);
        assert_error_contains(
            fixture.ready.use_authority(),
            "authority freshness is not currently valid",
        );
    }

    #[test]
    fn revoked_authority_context_is_refused() {
        let mut fixture = authority_fixture("revoked-context");
        fixture.ready.use_authority().unwrap();
        fixture.ready.context.revoked = true;
        assert_error_contains(
            fixture.ready.use_authority(),
            "authority context is not at the live readiness phase",
        );
    }

    #[test]
    fn receiver_secret_seed_is_zeroized_when_secret_drops() {
        assert_seed_zeroized_on_drop(receiver_secret_from_seed(73));
        let mut fixture = authority_fixture("zeroize-sentinel");
        fixture.ready.use_authority().unwrap();
        fixture.ready.context.revoked = true;
        assert_error_contains(
            fixture.ready.use_authority(),
            "authority context is not at the live readiness phase",
        );
    }

    struct TestClock {
        boot: String,
        now: u64,
    }

    impl TrustedMonotonicClock for TestClock {
        fn boot_id(&self) -> Result<String, WireError> {
            Ok(self.boot.clone())
        }

        fn now_boottime(&self) -> Result<u64, WireError> {
            Ok(self.now)
        }
    }

    #[test]
    fn production_clock_is_not_constructible_from_test_clock() {
        fn accepts_production(_: LinuxBoottimeClock) {}
        accepts_production(LinuxBoottimeClock);
        let test = TestClock {
            boot: "boot".to_owned(),
            now: 1,
        };
        assert_eq!(test.now_boottime().unwrap(), 1);
    }
}
