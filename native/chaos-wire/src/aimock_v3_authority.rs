//! Kernel-backed trust roots for the production v3 authority sidecar.
//!
//! Construction starts from a verified Store directory and kernel descriptors. Caller-supplied
//! keyrings, paths, clocks, and replay summaries cannot be converted into these capabilities.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::aimock_v3::{
    AUDIT_JOURNAL_ID, AUTHORITY_JOURNAL_ID, COMMAND_JOURNAL_ID, DescriptorReplaySnapshot,
    EPISODE_JOURNAL_ID, NativeStoreJournal, StoreAppendReceipt, V3Schema, VerifiedStoreDirectory,
    ZERO_SHA256, parse_v3_artifact_for_parity,
};
use crate::{WireError, canonical_value};

const RECEIVER_LOCK_ENTRY: &str = "receiver.lock";
const COMMAND_BUNDLES_ENTRY: &str = "command-bundles";
const COMMAND_BUNDLE_SHA256_ENTRY: &str = "sha256";
const INGRESS_BODIES_ENTRY: &str = "ingress-bodies";
const QUARANTINE_ENTRY: &str = "quarantine";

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

    fn assert_live(&mut self) -> Result<(), WireError> {
        for (journal_id, observed) in [
            (
                AUTHORITY_JOURNAL_ID,
                journal_replay(
                    AUTHORITY_JOURNAL_ID,
                    self.authority.descriptor_replay_snapshot()?,
                )?,
            ),
            (
                EPISODE_JOURNAL_ID,
                journal_replay(
                    EPISODE_JOURNAL_ID,
                    self.episodes.descriptor_replay_snapshot()?,
                )?,
            ),
            (
                COMMAND_JOURNAL_ID,
                journal_replay(
                    COMMAND_JOURNAL_ID,
                    self.commands.descriptor_replay_snapshot()?,
                )?,
            ),
            (
                AUDIT_JOURNAL_ID,
                journal_replay(AUDIT_JOURNAL_ID, self.audit.descriptor_replay_snapshot()?)?,
            ),
        ] {
            if self.replay(journal_id)? != &observed {
                return Err(failure(
                    "journal replay changed after capability enrollment",
                ));
            }
        }
        Ok(())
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

#[cfg(test)]
mod tests {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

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
        let mut journals = StoreJournals::open(&directory).unwrap();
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
