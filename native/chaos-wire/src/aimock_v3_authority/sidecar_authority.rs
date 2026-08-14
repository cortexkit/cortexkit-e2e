//! Production wiring that turns verified local roots and runner-supplied bytes into anchors.
//!
//! Each capability is produced by the verifier that owns it. Borrowed views are assembled at the
//! call site from those products; one source is never rewritten into another.

use std::fmt::{Display, Formatter};
use std::path::Path;

#[cfg(target_os = "linux")]
use std::ffi::CString;
#[cfg(target_os = "linux")]
use std::fs::File;
#[cfg(target_os = "linux")]
use std::io::Read;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
#[cfg(target_os = "linux")]
use std::os::unix::fs::MetadataExt;
#[cfg(target_os = "linux")]
use std::path::PathBuf;

#[cfg(target_os = "linux")]
use base64::Engine;
#[cfg(target_os = "linux")]
use serde_json::{Value, json};
#[cfg(target_os = "linux")]
use sha2::{Digest, Sha256};

#[cfg(target_os = "linux")]
use crate::aimock_v3_transport::RUNNER_AUTHORITY_SOCKET;
use crate::aimock_v3_transport::{
    BootstrapV2FrameChannel, UnixFrameTransport, connect_runner_channel, harden_process_entry,
};

use super::sidecar_bootstrap_exchange::{
    BootstrapBoottimeClock, RunnerBootstrapPublicEvidence, SidecarBootstrapExchangeRejection,
    SidecarLocalObservationInputs, SidecarLocalObservationSource, SidecarRunnerLedgerSource,
    SystemBootstrapBoottimeClock, SystemBootstrapEntropy, VerifiedSidecarBootstrapChallenge,
    emit_sidecar_bootstrap_challenge, verify_runner_bootstrap_exchange,
};
use super::{
    ActiveCampaignMarkerRejection, AdmissionRecordResolutionRejection, BootstrapEadVectorRejection,
    BootstrapEpochFrameClass, BootstrapEpochRejection, BootstrapRosterCarrierVerificationRejection,
    BootstrapRuntimeObservationRejection, BootstrapStatusCarrierVectorRejection,
    BootstrapTrustRosterLocalAnchors, BootstrapVolumeHeadVectorRejection, LinuxBoottimeClock,
    ManifestMemberRejection, PreBootstrapReceiverStore, PreLockSessionHelloRejection,
    PreMarkerAuthorityVerificationRejection, ProvisioningAnchorRejection, RequiredStoreOwner,
    SIDECAR_GID, SIDECAR_UID, STORE_ROOT, SidecarSessionAnchorRejection,
    SidecarSigningKeyRejection, TrustedMonotonicClock, VerifiedAuthorityAnchors,
    VerifiedLocalActiveCampaignMarker, VerifiedLocalProvisioningAnchor, VerifiedSidecarSigningKey,
    accumulate_bootstrap_epoch_frames, bootstrap_ead_signer_keys, bootstrap_epoch_frame_class,
    project_verified_authority_anchors, project_verified_bootstrap_epoch,
    read_local_active_campaign_marker_before_bootstrap,
    read_local_provisioning_anchor_before_promotion,
    read_verified_sidecar_signing_key_before_bootstrap, sidecar_session_anchor_campaign_id,
    verify_bootstrap_branch_witness, verify_bootstrap_ead_frames, verify_bootstrap_roster_carriers,
    verify_bootstrap_runtime_observations, verify_bootstrap_status_carriers,
    verify_bootstrap_volume_heads, verify_json_manifest_members, verify_pre_lock_session_hello,
    verify_pre_marker_authority_bundle,
};

/// Assembled from the same directory as the other local sidecar roots and the session ledger name.
const LOCAL_SESSION_LEDGER_PATH: &str = "/var/lib/cortexkit-chaos/bootstrap-session.v2.jsonl";

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum SidecarLocalObservationRejectionCode {
    UnsupportedPlatform,
    PeerNotRoot,
    DescriptorOpenFailed,
    DescriptorStatFailed,
    DescriptorFlagsInvalid,
    DescriptorSymlink,
    DescriptorTypeMismatch,
    DescriptorIdentityDrift,
    DescriptorSizeDrift,
    ProcessStatUnavailable,
    ProcessStatInvalid,
    ProcessIdentityDrift,
    ExecutableReadFailed,
    CgroupUnavailable,
    CgroupInvalid,
    NamespaceUnavailable,
}

#[derive(Debug)]
struct SidecarLocalObservationRejection {
    code: SidecarLocalObservationRejectionCode,
    detail: String,
}

fn local_observation_rejection(
    code: SidecarLocalObservationRejectionCode,
    detail: impl Into<String>,
) -> SidecarLocalObservationRejection {
    SidecarLocalObservationRejection {
        code,
        detail: detail.into(),
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct SidecarLocalObservationPaths {
    socket_node: PathBuf,
    proc_stat: PathBuf,
    proc_status: PathBuf,
    proc_executable: PathBuf,
    proc_cgroup: PathBuf,
    proc_namespace_directory: PathBuf,
    cgroup_root: PathBuf,
}

#[cfg(target_os = "linux")]
impl SidecarLocalObservationPaths {
    fn production() -> Self {
        Self {
            socket_node: PathBuf::from(RUNNER_AUTHORITY_SOCKET),
            proc_stat: PathBuf::from("/proc/self/stat"),
            proc_status: PathBuf::from("/proc/self/status"),
            proc_executable: PathBuf::from("/proc/self/exe"),
            proc_cgroup: PathBuf::from("/proc/self/cgroup"),
            proc_namespace_directory: PathBuf::from("/proc/self/ns"),
            cgroup_root: PathBuf::from("/sys/fs/cgroup"),
        }
    }
}

struct ProductionSidecarLocalObservationSource {
    peer_uid: u32,
    peer_gid: u32,
    #[cfg(target_os = "linux")]
    paths: SidecarLocalObservationPaths,
}

impl ProductionSidecarLocalObservationSource {
    #[cfg(target_os = "linux")]
    fn from_transport(transport: &UnixFrameTransport) -> Self {
        let peer = transport.peer_credentials();
        Self {
            peer_uid: peer.uid(),
            peer_gid: peer.gid(),
            paths: SidecarLocalObservationPaths::production(),
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn from_transport(_transport: &UnixFrameTransport) -> Self {
        Self {
            peer_uid: 0,
            peer_gid: 0,
        }
    }

    #[cfg(target_os = "linux")]
    fn observe_inner(
        &mut self,
    ) -> Result<SidecarLocalObservationInputs, SidecarLocalObservationRejection> {
        if self.peer_uid != 0 || self.peer_gid != 0 {
            return Err(local_observation_rejection(
                SidecarLocalObservationRejectionCode::PeerNotRoot,
                format!(
                    "runner peer credentials must be root:root, observed {}:{}",
                    self.peer_uid, self.peer_gid
                ),
            ));
        }
        let socket_parent_descriptor = observe_socket_parent_descriptor(&self.paths.socket_node)?;
        let socket_node_descriptor = observe_socket_node_descriptor(&self.paths.socket_node)?;
        let process = observe_sidecar_process(&self.paths)?;
        Ok(SidecarLocalObservationInputs {
            socket_parent_descriptor,
            socket_node_descriptor,
            peer_uid: 0,
            peer_gid: 0,
            process,
        })
    }

    #[cfg(not(target_os = "linux"))]
    fn observe_inner(
        &mut self,
    ) -> Result<SidecarLocalObservationInputs, SidecarLocalObservationRejection> {
        let _ = (self.peer_uid, self.peer_gid);
        Err(local_observation_rejection(
            SidecarLocalObservationRejectionCode::UnsupportedPlatform,
            "sidecar local observation requires Linux /proc, namespaces, and cgroups",
        ))
    }
}

impl SidecarLocalObservationSource for ProductionSidecarLocalObservationSource {
    fn observe(&mut self) -> Result<SidecarLocalObservationInputs, ()> {
        self.observe_inner().map_err(|_| ())
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Eq, PartialEq)]
struct StableFileIdentity {
    device: u64,
    inode: u64,
    node_type: &'static str,
    uid: u32,
    gid: u32,
    permissions: u32,
    nlink: u64,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Eq, PartialEq)]
struct FileObservation {
    stable_identity: StableFileIdentity,
    size: u64,
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct ObservedDescriptor {
    before: FileObservation,
    after: FileObservation,
}

#[cfg(target_os = "linux")]
fn file_type_name(mode: libc::mode_t) -> Option<&'static str> {
    match mode & libc::S_IFMT {
        libc::S_IFREG => Some("Regular"),
        libc::S_IFDIR => Some("Directory"),
        libc::S_IFSOCK => Some("Socket"),
        libc::S_IFLNK => None,
        _ => Some("Other"),
    }
}

#[cfg(target_os = "linux")]
fn fstat_observation(file: &File) -> Result<FileObservation, SidecarLocalObservationRejection> {
    let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(file.as_raw_fd(), metadata.as_mut_ptr()) } != 0 {
        return Err(local_observation_rejection(
            SidecarLocalObservationRejectionCode::DescriptorStatFailed,
            format!(
                "descriptor fstat failed: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    let metadata = unsafe { metadata.assume_init() };
    if metadata.st_size < 0 {
        return Err(local_observation_rejection(
            SidecarLocalObservationRejectionCode::DescriptorStatFailed,
            "descriptor reported a negative size",
        ));
    }
    let node_type = file_type_name(metadata.st_mode).ok_or_else(|| {
        local_observation_rejection(
            SidecarLocalObservationRejectionCode::DescriptorSymlink,
            "O_NOFOLLOW descriptor resolved to a symbolic link",
        )
    })?;
    // `libc::stat` field widths are platform-dependent: st_nlink is u64 on x86_64 Linux and u32 on
    // aarch64. Spelled literally, every form is wrong somewhere -- `u64::from` trips
    // useless_conversion on x86_64, `as u64` trips unnecessary_cast there, and omitting the
    // conversion fails to compile on aarch64. Widening through a generic bound is portable because
    // the conversion is polymorphic at the call site rather than a same-type operation.
    fn widen_to_u64(value: impl Into<u64>) -> u64 {
        value.into()
    }

    Ok(FileObservation {
        stable_identity: StableFileIdentity {
            device: widen_to_u64(metadata.st_dev),
            inode: metadata.st_ino,
            node_type,
            uid: metadata.st_uid,
            gid: metadata.st_gid,
            permissions: metadata.st_mode & 0o7777,
            nlink: widen_to_u64(metadata.st_nlink),
        },
        size: metadata.st_size as u64,
    })
}

#[cfg(target_os = "linux")]
fn open_observation_descriptor(
    path: &Path,
    flags: libc::c_int,
) -> Result<File, SidecarLocalObservationRejection> {
    let path_bytes = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        local_observation_rejection(
            SidecarLocalObservationRejectionCode::DescriptorOpenFailed,
            "descriptor path contains NUL",
        )
    })?;
    let descriptor = unsafe { libc::open(path_bytes.as_ptr(), flags) };
    if descriptor < 0 {
        let error = std::io::Error::last_os_error();
        let code = if error.raw_os_error() == Some(libc::ELOOP) {
            SidecarLocalObservationRejectionCode::DescriptorSymlink
        } else {
            SidecarLocalObservationRejectionCode::DescriptorOpenFailed
        };
        return Err(local_observation_rejection(
            code,
            format!("could not open {}: {error}", path.display()),
        ));
    }
    let file = unsafe { File::from_raw_fd(descriptor) };
    let descriptor_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
    let status_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    let expects_path = flags & libc::O_PATH != 0;
    if descriptor_flags < 0
        || status_flags < 0
        || descriptor_flags & libc::FD_CLOEXEC == 0
        || (status_flags & libc::O_ACCMODE) != libc::O_RDONLY
        || expects_path != (status_flags & libc::O_PATH != 0)
    {
        return Err(local_observation_rejection(
            SidecarLocalObservationRejectionCode::DescriptorFlagsInvalid,
            format!(
                "opened descriptor flags do not match policy for {}",
                path.display()
            ),
        ));
    }
    Ok(file)
}

#[cfg(target_os = "linux")]
fn observe_descriptor_with_action<F>(
    path: &Path,
    flags: libc::c_int,
    expected_node_type: &'static str,
    action: F,
) -> Result<ObservedDescriptor, SidecarLocalObservationRejection>
where
    F: FnOnce(&mut File) -> Result<(), SidecarLocalObservationRejection>,
{
    let mut file = open_observation_descriptor(path, flags)?;
    let before = fstat_observation(&file)?;
    if before.stable_identity.node_type != expected_node_type {
        return Err(local_observation_rejection(
            SidecarLocalObservationRejectionCode::DescriptorTypeMismatch,
            format!(
                "{} is {}, expected {expected_node_type}",
                path.display(),
                before.stable_identity.node_type
            ),
        ));
    }
    action(&mut file)?;
    let after = fstat_observation(&file)?;
    if after.stable_identity.node_type != expected_node_type {
        return Err(local_observation_rejection(
            SidecarLocalObservationRejectionCode::DescriptorTypeMismatch,
            format!(
                "{} became {}, expected {expected_node_type}",
                path.display(),
                after.stable_identity.node_type
            ),
        ));
    }
    if before.stable_identity != after.stable_identity {
        return Err(local_observation_rejection(
            SidecarLocalObservationRejectionCode::DescriptorIdentityDrift,
            format!("{} identity changed between its two fstats", path.display()),
        ));
    }
    if before.size != after.size {
        return Err(local_observation_rejection(
            SidecarLocalObservationRejectionCode::DescriptorSizeDrift,
            format!("{} size changed under MustEqual policy", path.display()),
        ));
    }
    Ok(ObservedDescriptor { before, after })
}

#[cfg(target_os = "linux")]
fn observe_descriptor(
    path: &Path,
    flags: libc::c_int,
    expected_node_type: &'static str,
) -> Result<ObservedDescriptor, SidecarLocalObservationRejection> {
    observe_descriptor_with_action(path, flags, expected_node_type, |_| Ok(()))
}

#[cfg(target_os = "linux")]
fn file_observation_value(observation: &FileObservation) -> Value {
    json!({
        "stableIdentity": {
            "device": observation.stable_identity.device.to_string(),
            "inode": observation.stable_identity.inode.to_string(),
            "nodeType": observation.stable_identity.node_type,
            "uid": observation.stable_identity.uid,
            "gid": observation.stable_identity.gid,
            "mode": format!("{:04o}", observation.stable_identity.permissions),
            "nlink": observation.stable_identity.nlink,
        },
        "size": observation.size.to_string(),
    })
}

#[cfg(target_os = "linux")]
fn encoded_path(path: &Path) -> String {
    super::BASE64.encode(path.as_os_str().as_bytes())
}

#[cfg(target_os = "linux")]
fn observe_socket_parent_descriptor(
    socket_node: &Path,
) -> Result<Value, SidecarLocalObservationRejection> {
    let parent = socket_node.parent().ok_or_else(|| {
        local_observation_rejection(
            SidecarLocalObservationRejectionCode::DescriptorOpenFailed,
            "runner socket has no parent directory",
        )
    })?;
    let observation = observe_descriptor(
        parent,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        "Directory",
    )?;
    Ok(json!({
        "role": "SocketParent",
        "path": encoded_path(parent),
        "openFlags": ["O_RDONLY", "O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC"],
        "resolveFlags": [],
        "before": file_observation_value(&observation.before),
        "after": file_observation_value(&observation.after),
        "stableIdentityEqual": true,
        "sizePolicy": "MustEqual",
    }))
}

#[cfg(target_os = "linux")]
fn observe_socket_node_descriptor(
    socket_node: &Path,
) -> Result<Value, SidecarLocalObservationRejection> {
    let observation = observe_descriptor(
        socket_node,
        libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        "Socket",
    )?;
    Ok(json!({
        "role": "SocketNode",
        "path": encoded_path(socket_node),
        "openFlags": ["O_PATH", "O_NOFOLLOW", "O_CLOEXEC"],
        "resolveFlags": [],
        "before": file_observation_value(&observation.before),
        "after": file_observation_value(&observation.after),
        "stableIdentityEqual": true,
        "sizePolicy": "MustEqual",
    }))
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Eq, PartialEq)]
struct ProcStatusIdentity {
    host_pid: u64,
    uid: u32,
    gid: u32,
}

#[cfg(target_os = "linux")]
fn read_text(
    path: &Path,
    unavailable: SidecarLocalObservationRejectionCode,
    label: &str,
) -> Result<String, SidecarLocalObservationRejection> {
    std::fs::read_to_string(path).map_err(|error| {
        local_observation_rejection(
            unavailable,
            format!("could not read {label} from {}: {error}", path.display()),
        )
    })
}

#[cfg(target_os = "linux")]
fn parse_start_ticks(stat: &str) -> Result<u64, SidecarLocalObservationRejection> {
    let command_end = stat.rfind(')').ok_or_else(|| {
        local_observation_rejection(
            SidecarLocalObservationRejectionCode::ProcessStatInvalid,
            "/proc/self/stat has no command terminator",
        )
    })?;
    let fields = stat[command_end + 1..]
        .split_whitespace()
        .collect::<Vec<_>>();
    let start_ticks = fields.get(19).ok_or_else(|| {
        local_observation_rejection(
            SidecarLocalObservationRejectionCode::ProcessStatInvalid,
            "/proc/self/stat omits starttime",
        )
    })?;
    let value = start_ticks.parse::<u64>().map_err(|_| {
        local_observation_rejection(
            SidecarLocalObservationRejectionCode::ProcessStatInvalid,
            "/proc/self/stat starttime is not u64",
        )
    })?;
    if value.to_string() != *start_ticks {
        return Err(local_observation_rejection(
            SidecarLocalObservationRejectionCode::ProcessStatInvalid,
            "/proc/self/stat starttime is not canonical decimal",
        ));
    }
    Ok(value)
}

#[cfg(target_os = "linux")]
fn parse_status_identity(
    status: &str,
) -> Result<ProcStatusIdentity, SidecarLocalObservationRejection> {
    fn unique_line<'a>(status: &'a str, prefix: &str) -> Option<&'a str> {
        let mut lines = status.lines().filter_map(|line| line.strip_prefix(prefix));
        let value = lines.next()?;
        lines.next().is_none().then_some(value)
    }

    let nspid = unique_line(status, "NSpid:").ok_or_else(|| {
        local_observation_rejection(
            SidecarLocalObservationRejectionCode::ProcessStatInvalid,
            "/proc/self/status omits a unique NSpid",
        )
    })?;
    let host_pid = nspid
        .split_whitespace()
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .ok_or_else(|| {
            local_observation_rejection(
                SidecarLocalObservationRejectionCode::ProcessStatInvalid,
                "/proc/self/status NSpid has no positive host PID",
            )
        })?;
    let effective_id = |prefix: &str| -> Result<u32, SidecarLocalObservationRejection> {
        unique_line(status, prefix)
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|value| value.parse::<u32>().ok())
            .ok_or_else(|| {
                local_observation_rejection(
                    SidecarLocalObservationRejectionCode::ProcessStatInvalid,
                    format!("/proc/self/status omits effective {prefix}"),
                )
            })
    };
    Ok(ProcStatusIdentity {
        host_pid,
        uid: effective_id("Uid:")?,
        gid: effective_id("Gid:")?,
    })
}

#[cfg(target_os = "linux")]
fn observe_executable(path: &Path) -> Result<(Value, String), SidecarLocalObservationRejection> {
    let mut executable_sha256 = None;
    let observation = observe_descriptor_with_action(
        path,
        libc::O_RDONLY | libc::O_CLOEXEC,
        "Regular",
        |file| {
            let mut hasher = Sha256::new();
            let mut buffer = [0_u8; 64 * 1024];
            loop {
                let count = file.read(&mut buffer).map_err(|error| {
                    local_observation_rejection(
                        SidecarLocalObservationRejectionCode::ExecutableReadFailed,
                        format!("could not hash sidecar executable: {error}"),
                    )
                })?;
                if count == 0 {
                    break;
                }
                hasher.update(&buffer[..count]);
            }
            executable_sha256 = Some(hex::encode(hasher.finalize()));
            Ok(())
        },
    )?;
    let digest = executable_sha256.ok_or_else(|| {
        local_observation_rejection(
            SidecarLocalObservationRejectionCode::ExecutableReadFailed,
            "sidecar executable produced no digest",
        )
    })?;
    Ok((
        json!({
            "role": "Executable",
            "path": encoded_path(path),
            "openFlags": ["O_RDONLY", "O_CLOEXEC"],
            "resolveFlags": [],
            "before": file_observation_value(&observation.before),
            "after": file_observation_value(&observation.after),
            "stableIdentityEqual": true,
            "sizePolicy": "MustEqual",
        }),
        digest,
    ))
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Eq, PartialEq)]
struct CgroupIdentity {
    path: String,
    id: String,
}

#[cfg(target_os = "linux")]
fn parse_cgroup_path(cgroup: &str) -> Result<&str, SidecarLocalObservationRejection> {
    let records = cgroup
        .lines()
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>();
    if records.len() != 1 {
        return Err(local_observation_rejection(
            SidecarLocalObservationRejectionCode::CgroupInvalid,
            "process must have exactly one cgroup-v2 record",
        ));
    }
    let path = records[0].strip_prefix("0::").ok_or_else(|| {
        local_observation_rejection(
            SidecarLocalObservationRejectionCode::CgroupInvalid,
            "process cgroup record is not the unified v2 hierarchy",
        )
    })?;
    let candidate = Path::new(path);
    if !candidate.is_absolute()
        || candidate.components().any(|component| {
            !matches!(
                component,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
    {
        return Err(local_observation_rejection(
            SidecarLocalObservationRejectionCode::CgroupInvalid,
            "process cgroup path is not a normalized absolute path",
        ));
    }
    Ok(path)
}

#[cfg(target_os = "linux")]
fn observe_cgroup(
    proc_cgroup: &Path,
    cgroup_root: &Path,
) -> Result<CgroupIdentity, SidecarLocalObservationRejection> {
    let cgroup = read_text(
        proc_cgroup,
        SidecarLocalObservationRejectionCode::CgroupUnavailable,
        "process cgroup",
    )?;
    let path = parse_cgroup_path(&cgroup)?;
    let relative = path
        .strip_prefix('/')
        .expect("validated absolute cgroup path");
    let descriptor_path = cgroup_root.join(relative);
    let observation = observe_descriptor(
        &descriptor_path,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        "Directory",
    )
    .map_err(|error| {
        local_observation_rejection(
            SidecarLocalObservationRejectionCode::CgroupUnavailable,
            format!("could not observe process cgroup: {}", error.detail),
        )
    })?;
    Ok(CgroupIdentity {
        path: path.to_owned(),
        id: observation.before.stable_identity.inode.to_string(),
    })
}

#[cfg(target_os = "linux")]
fn observe_namespaces(
    namespace_directory: &Path,
) -> Result<Value, SidecarLocalObservationRejection> {
    const NAMESPACES: [(&str, &str); 7] = [
        ("user", "userNsInode"),
        ("mnt", "mountNsInode"),
        ("pid", "pidNsInode"),
        ("net", "networkNsInode"),
        ("ipc", "ipcNsInode"),
        ("uts", "utsNsInode"),
        ("cgroup", "cgroupNsInode"),
    ];
    let mut values = serde_json::Map::new();
    for (entry, field) in NAMESPACES {
        let path = namespace_directory.join(entry);
        let metadata = std::fs::metadata(&path).map_err(|error| {
            local_observation_rejection(
                SidecarLocalObservationRejectionCode::NamespaceUnavailable,
                format!("could not observe namespace {}: {error}", path.display()),
            )
        })?;
        values.insert(field.to_owned(), Value::String(metadata.ino().to_string()));
    }
    Ok(Value::Object(values))
}

#[cfg(target_os = "linux")]
fn observe_sidecar_process(
    paths: &SidecarLocalObservationPaths,
) -> Result<Value, SidecarLocalObservationRejection> {
    let stat_before = parse_start_ticks(&read_text(
        &paths.proc_stat,
        SidecarLocalObservationRejectionCode::ProcessStatUnavailable,
        "process stat",
    )?)?;
    let status_before = parse_status_identity(&read_text(
        &paths.proc_status,
        SidecarLocalObservationRejectionCode::ProcessStatUnavailable,
        "process status",
    )?)?;
    if status_before.uid != unsafe { libc::geteuid() }
        || status_before.gid != unsafe { libc::getegid() }
    {
        return Err(local_observation_rejection(
            SidecarLocalObservationRejectionCode::ProcessIdentityDrift,
            "effective process IDs disagree with /proc/self/status",
        ));
    }
    let cgroup_before = observe_cgroup(&paths.proc_cgroup, &paths.cgroup_root)?;
    let namespaces_before = observe_namespaces(&paths.proc_namespace_directory)?;
    let (executable, executable_sha256) = observe_executable(&paths.proc_executable)?;
    let namespaces_after = observe_namespaces(&paths.proc_namespace_directory)?;
    let cgroup_after = observe_cgroup(&paths.proc_cgroup, &paths.cgroup_root)?;
    let status_after = parse_status_identity(&read_text(
        &paths.proc_status,
        SidecarLocalObservationRejectionCode::ProcessStatUnavailable,
        "process status",
    )?)?;
    let stat_after = parse_start_ticks(&read_text(
        &paths.proc_stat,
        SidecarLocalObservationRejectionCode::ProcessStatUnavailable,
        "process stat",
    )?)?;
    if stat_before != stat_after
        || status_before != status_after
        || cgroup_before != cgroup_after
        || namespaces_before != namespaces_after
    {
        return Err(local_observation_rejection(
            SidecarLocalObservationRejectionCode::ProcessIdentityDrift,
            "sidecar process identity changed while it was observed",
        ));
    }
    Ok(json!({
        "hostPid": status_before.host_pid,
        "startTicks": stat_before.to_string(),
        "executable": executable,
        "executableSha256": executable_sha256,
        "cgroupPath": super::BASE64.encode(cgroup_before.path.as_bytes()),
        "cgroupId": cgroup_before.id,
        "namespaces": namespaces_before,
        "uid": status_before.uid,
        "gid": status_before.gid,
    }))
}

#[derive(Debug)]
pub(crate) enum SidecarAuthorityRejection {
    ProvisioningAnchor(ProvisioningAnchorRejection),
    ActiveCampaignMarker(ActiveCampaignMarkerRejection),
    BootstrapEpoch(BootstrapEpochRejection),
    BootstrapExchange(SidecarBootstrapExchangeRejection),
    AcceptedEpochMissing,
    PreMarker(PreMarkerAuthorityVerificationRejection),
    Roster(BootstrapRosterCarrierVerificationRejection),
    Status(BootstrapStatusCarrierVectorRejection),
    EadSignerKeys(&'static str),
    Ead(BootstrapEadVectorRejection),
    Hello(PreLockSessionHelloRejection),
    Volume(BootstrapVolumeHeadVectorRejection),
    Runtime(BootstrapRuntimeObservationRejection),
    Branch(super::BootstrapBranchWitnessRejection),
    Manifest(ManifestMemberRejection),
    CampaignDeclared(AdmissionRecordResolutionRejection),
    SigningKey(SidecarSigningKeyRejection),
    SessionAnchor(SidecarSessionAnchorRejection),
    ReceiverStore(crate::WireError),
    RunnerTransport(crate::aimock_v3_transport::TransportError),
    /// Challenge construction works, but the channel cannot yet send it or collect the epoch
    /// frames and ledger evidence required by verification.
    RunnerChannelUnbuilt,
}

impl Display for SidecarAuthorityRejection {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ProvisioningAnchor(error) => {
                write!(formatter, "local provisioning anchor rejected: {error:?}")
            }
            Self::ActiveCampaignMarker(error) => {
                write!(formatter, "local active-campaign marker rejected: {error:?}")
            }
            Self::BootstrapEpoch(error) => {
                write!(formatter, "bootstrap epoch frames rejected: {error:?}")
            }
            Self::BootstrapExchange(error) => {
                write!(formatter, "runner bootstrap exchange rejected: {error:?}")
            }
            Self::AcceptedEpochMissing => formatter.write_str(
                "runner bootstrap exchange verified a non-accepting response; no epoch can be minted",
            ),
            Self::PreMarker(error) => {
                write!(formatter, "pre-marker authority bundle rejected: {error:?}")
            }
            Self::Roster(error) => write!(formatter, "bootstrap roster carriers rejected: {error:?}"),
            Self::Status(error) => write!(formatter, "bootstrap status carriers rejected: {error:?}"),
            Self::EadSignerKeys(detail) => {
                write!(formatter, "EAD signer keys could not be assembled: {detail}")
            }
            Self::Ead(error) => write!(formatter, "bootstrap EAD frames rejected: {error:?}"),
            Self::Hello(error) => write!(formatter, "pre-lock session hello rejected: {error:?}"),
            Self::Volume(error) => write!(formatter, "bootstrap volume heads rejected: {error:?}"),
            Self::Runtime(error) => {
                write!(formatter, "bootstrap runtime observations rejected: {error:?}")
            }
            Self::Branch(error) => write!(formatter, "bootstrap branch witness rejected: {error:?}"),
            Self::Manifest(error) => write!(formatter, "json manifest members rejected: {error:?}"),
            Self::CampaignDeclared(error) => {
                write!(formatter, "CampaignDeclared admission rejected: {error:?}")
            }
            Self::SigningKey(error) => {
                write!(formatter, "sidecar anchor signing key rejected: {error:?}")
            }
            Self::SessionAnchor(error) => write!(
                formatter,
                "sidecar session anchor rejected with {:?}: {}",
                error.code, error.detail
            ),
            Self::ReceiverStore(error) => {
                write!(formatter, "pre-bootstrap receiver Store rejected: {error}")
            }
            Self::RunnerTransport(error) => write!(formatter, "runner transport rejected: {error}"),
            Self::RunnerChannelUnbuilt => formatter.write_str(
                "runner-channel acquisition of bootstrap frames and public evidence is not implemented",
            ),
        }
    }
}

/// Reads the two local descriptor roots, then runs the authority chain once the runner channel exists.
pub(crate) fn run_sidecar() -> Result<(), String> {
    run_sidecar_inner()
        .map(|_| ())
        .map_err(|error| error.to_string())
}

fn run_sidecar_inner()
-> Result<(VerifiedAuthorityAnchors, VerifiedSidecarSigningKey), SidecarAuthorityRejection> {
    let pre_bootstrap = PreBootstrapReceiverStore::acquire(
        Path::new(STORE_ROOT),
        RequiredStoreOwner {
            uid: SIDECAR_UID,
            gid: SIDECAR_GID,
        },
    )
    .map_err(SidecarAuthorityRejection::ReceiverStore)?;

    // Two independent descriptor reads: the pre-marker verifier consumes one anchor, and the mint
    // consumes another. Deriving the mint input from the first read would collapse that check.
    let pre_marker_anchor = read_local_provisioning_anchor_before_promotion()
        .map_err(SidecarAuthorityRejection::ProvisioningAnchor)?;
    let mint_anchor = read_local_provisioning_anchor_before_promotion()
        .map_err(SidecarAuthorityRejection::ProvisioningAnchor)?;
    let local_marker = read_local_active_campaign_marker_before_bootstrap()
        .map_err(SidecarAuthorityRejection::ActiveCampaignMarker)?;
    let enrollment = pre_marker_anchor.sidecar_signing_key_enrollment_public_keys();
    let signing_key = read_verified_sidecar_signing_key_before_bootstrap(
        &enrollment,
        &sidecar_session_anchor_campaign_id(&local_marker),
    )
    .map_err(SidecarAuthorityRejection::SigningKey)?;
    let (frame_bytes, challenge, runner_evidence) =
        acquire_runner_channel_inputs(&local_marker, &pre_bootstrap, &signing_key)?;
    verify_sidecar_bootstrap_authority(
        pre_marker_anchor,
        mint_anchor,
        local_marker,
        signing_key,
        &frame_bytes,
        challenge,
        Path::new(LOCAL_SESSION_LEDGER_PATH),
        runner_evidence,
        &LinuxBoottimeClock,
        &mut SystemBootstrapBoottimeClock,
    )
}

fn acquire_runner_channel_inputs<'a>(
    local_marker: &VerifiedLocalActiveCampaignMarker,
    pre_bootstrap: &PreBootstrapReceiverStore,
    signing_key: &VerifiedSidecarSigningKey,
) -> Result<
    (
        Vec<Vec<u8>>,
        VerifiedSidecarBootstrapChallenge,
        RunnerBootstrapPublicEvidence<'a>,
    ),
    SidecarAuthorityRejection,
> {
    let replay_start = pre_bootstrap
        .select_session_anchor_replay_start(local_marker, &signing_key.session_anchor_authority())
        .map_err(SidecarAuthorityRejection::SessionAnchor)?;
    let replay_mode = replay_start.bootstrap_v2_replay_mode();
    let mut hardened =
        harden_process_entry().map_err(SidecarAuthorityRejection::RunnerTransport)?;
    let transport = connect_runner_channel(&mut hardened)
        .map_err(SidecarAuthorityRejection::RunnerTransport)?;
    let mut observation_source =
        ProductionSidecarLocalObservationSource::from_transport(&transport);
    let _challenge = emit_sidecar_bootstrap_challenge(
        local_marker,
        &replay_start,
        &mut observation_source,
        &mut SystemBootstrapEntropy,
        &mut SystemBootstrapBoottimeClock,
    )
    .map_err(SidecarAuthorityRejection::BootstrapExchange)?;
    // Bind the channel to replay mode before any frame can be sent or received. This function still
    // returns RunnerChannelUnbuilt because it cannot yet collect frame bytes and public ledger evidence.
    let _channel = BootstrapV2FrameChannel::new(transport, replay_mode);
    Err(SidecarAuthorityRejection::RunnerChannelUnbuilt)
}

/// Runs every mint producer in dependency order, then projects authority anchors.
#[allow(clippy::too_many_arguments)]
pub(super) fn verify_sidecar_bootstrap_authority(
    pre_marker_anchor: VerifiedLocalProvisioningAnchor,
    mint_anchor: VerifiedLocalProvisioningAnchor,
    local_marker: VerifiedLocalActiveCampaignMarker,
    signing_key: VerifiedSidecarSigningKey,
    frame_bytes: &[Vec<u8>],
    challenge: VerifiedSidecarBootstrapChallenge,
    session_ledger_path: &Path,
    runner_evidence: RunnerBootstrapPublicEvidence<'_>,
    monotonic_clock: &dyn TrustedMonotonicClock,
    boottime_clock: &mut dyn BootstrapBoottimeClock,
) -> Result<(VerifiedAuthorityAnchors, VerifiedSidecarSigningKey), SidecarAuthorityRejection> {
    // Refusal verification runs before epoch accumulation. A refused connection has no terminal
    // epoch manifest, so accumulating first would report a missing success-path frame without ever
    // checking the refusal record or its terminal post-append carrier.
    //
    // Path and public records stay distinct: the sidecar selects the local ledger, the runner
    // supplies exact record bytes, and the exchange cross-checks them.
    let exchange = verify_runner_bootstrap_exchange(
        challenge,
        SidecarRunnerLedgerSource {
            path: session_ledger_path,
        },
        runner_evidence,
        &local_marker,
        boottime_clock,
    )
    .map_err(SidecarAuthorityRejection::BootstrapExchange)?;
    let accepted = exchange
        .accepted_epoch
        .ok_or(SidecarAuthorityRejection::AcceptedEpochMissing)?;
    let accumulated = accumulate_bootstrap_epoch_frames(frame_bytes)
        .map_err(SidecarAuthorityRejection::BootstrapEpoch)?;
    let admission_replay = exchange
        .admission_replay
        .as_ref()
        .expect("an accepted exchange always verifies the admission stream");

    let (pre_marker_bundle, verified_fence) =
        verify_pre_marker_authority_bundle(&accumulated, pre_marker_anchor, monotonic_clock)
            .map_err(SidecarAuthorityRejection::PreMarker)?;
    let campaign_declared = pre_marker_bundle
        .verified_campaign_declared(admission_replay)
        .map_err(SidecarAuthorityRejection::CampaignDeclared)?;

    let roster = verify_bootstrap_roster_carriers(
        &accumulated,
        BootstrapTrustRosterLocalAnchors {
            active_marker: &local_marker,
            marker_ceremony_key: &mint_anchor.provisioner_key,
        },
    )
    .map_err(SidecarAuthorityRejection::Roster)?;
    let status =
        verify_bootstrap_status_carriers(&accumulated, &roster.final_roster, &verified_fence)
            .map_err(SidecarAuthorityRejection::Status)?;

    // AdmissionSigner is a roster control root. Verifier and HostWitness are the active enrolled
    // operational keys on the status vector. Post-mint trusted_keys cannot supply these: that
    // accessor exists only after the epoch has already been projected.
    let ead_signer_keys = bootstrap_ead_signer_keys(&roster, &status)
        .map_err(SidecarAuthorityRejection::EadSignerKeys)?;
    let pre_marker_bundle_frame_sha256 = pre_marker_bundle.verified_epoch_frame_sha256();
    let ead = verify_bootstrap_ead_frames(
        &accumulated,
        &ead_signer_keys,
        admission_replay,
        &pre_marker_bundle_frame_sha256,
        &pre_marker_bundle,
    )
    .map_err(SidecarAuthorityRejection::Ead)?;

    // Hello covers raw volume-head bytes. Volume-head verification therefore follows hello.
    let hello = verify_pre_lock_session_hello(&accumulated, &roster, &status, &ead)
        .map_err(SidecarAuthorityRejection::Hello)?;
    let volume = verify_bootstrap_volume_heads(&accumulated, &hello)
        .map_err(SidecarAuthorityRejection::Volume)?;
    let runtime = verify_bootstrap_runtime_observations(&accumulated, &status)
        .map_err(SidecarAuthorityRejection::Runtime)?;
    let branch = verify_bootstrap_branch_witness(
        &accumulated,
        &status,
        &exchange.session_replay,
        admission_replay,
        &roster.final_roster,
    )
    .map_err(SidecarAuthorityRejection::Branch)?;

    // Manifest scope is produced only by verified volume heads, so manifest cannot run earlier.
    let manifest_frames = accumulated
        .prior_frames
        .iter()
        .filter(|frame| {
            bootstrap_epoch_frame_class(&frame.frame_kind)
                == Some(BootstrapEpochFrameClass::ManifestMember)
        })
        .cloned()
        .collect::<Vec<_>>();
    let manifest = verify_json_manifest_members(
        &manifest_frames,
        local_marker,
        volume.manifest_authority_scope(),
    )
    .map_err(SidecarAuthorityRejection::Manifest)?;

    let (epoch, verified_local_marker) = project_verified_bootstrap_epoch(
        mint_anchor,
        accepted,
        pre_marker_bundle,
        verified_fence,
        campaign_declared,
        accumulated,
        manifest,
        roster,
        status,
        ead,
        volume,
        runtime,
        hello,
        branch,
    );
    Ok((
        project_verified_authority_anchors(epoch, verified_local_marker),
        signing_key,
    ))
}

#[cfg(all(test, target_os = "linux"))]
mod local_observation_tests {
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::super::{
        ActiveCampaignMarkerV1SchemaAttestation, StrictExactJsonV2Attestation,
        VerifiedLocalActiveCampaignMarker,
    };
    use super::*;
    use crate::aimock_v3_authority::sidecar_bootstrap_exchange::{
        BootstrapEntropySource, EntropyCallFailure, SidecarBootstrapExchangeRejectionCode,
    };

    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(label: &str) -> Self {
            let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "cortexkit-sidecar-observation-{label}-{}-{sequence}",
                std::process::id()
            ));
            std::fs::create_dir(&path).expect("create test directory");
            Self(path)
        }

        fn join(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct FixedEntropy(u8);

    impl BootstrapEntropySource for FixedEntropy {
        fn fill_once(&mut self, destination: &mut [u8; 32]) -> Result<usize, EntropyCallFailure> {
            destination.fill(self.0);
            self.0 = self.0.wrapping_add(1);
            Ok(destination.len())
        }
    }

    struct FixedClock;

    impl BootstrapBoottimeClock for FixedClock {
        fn now_boottime_ns(&mut self) -> Result<u64, ()> {
            Ok(1)
        }
    }

    fn file_observation_fixture(node_type: &str) -> Value {
        json!({
            "stableIdentity": {
                "device": "1",
                "inode": "1",
                "nodeType": node_type,
                "uid": 0,
                "gid": 0,
                "mode": "0644",
                "nlink": 1,
            },
            "size": "1",
        })
    }

    fn marker_fixture() -> VerifiedLocalActiveCampaignMarker {
        let observation = file_observation_fixture("Regular");
        VerifiedLocalActiveCampaignMarker {
            exact_fixed_bytes: Vec::new(),
            active_marker_digest: "00".repeat(32),
            descriptor_observation: json!({
                "role": "Marker",
                "path": super::super::BASE64.encode(b"/etc/cortexkit-chaos/active-campaign.json"),
                "openFlags": ["O_RDONLY", "O_NOFOLLOW", "O_CLOEXEC"],
                "resolveFlags": [],
                "before": observation,
                "after": file_observation_fixture("Regular"),
                "stableIdentityEqual": true,
                "sizePolicy": "MustEqual",
            }),
            strict_exact_json: StrictExactJsonV2Attestation,
            active_campaign_marker_v1_schema: ActiveCampaignMarkerV1SchemaAttestation,
        }
    }

    fn source_for_socket(socket_node: PathBuf) -> ProductionSidecarLocalObservationSource {
        let mut paths = SidecarLocalObservationPaths::production();
        paths.socket_node = socket_node;
        ProductionSidecarLocalObservationSource {
            peer_uid: 0,
            peer_gid: 0,
            paths,
        }
    }

    fn explicit_genesis_replay_start() -> super::super::SessionAnchorReplayStart {
        super::super::SessionAnchorReplayStart::Genesis(
            super::super::ExplicitSessionGenesisWitness {
                campaign_id: "sidecar-local-observation-test".to_owned(),
                store_identity: super::super::SidecarSessionAnchorStoreIdentity {
                    device: 0,
                    inode: 0,
                },
            },
        )
    }

    #[test]
    fn sidecar_local_observation_emits_schema_valid_production_shape() {
        let root = TestDirectory::new("happy");
        let socket_node = root.join("runner.sock");
        let _listener = UnixListener::bind(&socket_node).expect("bind test socket");
        let mut source = source_for_socket(socket_node);
        let challenge = emit_sidecar_bootstrap_challenge(
            &marker_fixture(),
            &explicit_genesis_replay_start(),
            &mut source,
            &mut FixedEntropy(1),
            &mut FixedClock,
        )
        .expect("production observation emits a schema-valid challenge");
        let payload: Value = serde_json::from_slice(challenge.payload_bytes()).expect("challenge");
        let observation = &payload["sidecarLocalObservation"];
        assert_eq!(observation["peerUid"], 0);
        assert_eq!(observation["peerGid"], 0);
        assert_eq!(
            observation["socketParentDescriptor"]["openFlags"],
            json!(["O_RDONLY", "O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC"])
        );
        assert_eq!(
            observation["socketNodeDescriptor"]["openFlags"],
            json!(["O_PATH", "O_NOFOLLOW", "O_CLOEXEC"])
        );
        for role in ["socketParentDescriptor", "socketNodeDescriptor"] {
            assert_eq!(observation[role]["before"], observation[role]["after"]);
            assert_eq!(observation[role]["stableIdentityEqual"], true);
        }
        assert_eq!(
            observation["process"]["namespaces"]
                .as_object()
                .map(|v| v.len()),
            Some(7)
        );
    }

    #[test]
    fn sidecar_local_observation_rejects_non_root_peer_instead_of_recording_it() {
        let mut source = ProductionSidecarLocalObservationSource {
            peer_uid: 1,
            peer_gid: 0,
            paths: SidecarLocalObservationPaths::production(),
        };
        let rejection = match source.observe_inner() {
            Err(rejection) => rejection,
            Ok(_) => panic!("non-root peer must reject"),
        };
        assert_eq!(
            rejection.code,
            SidecarLocalObservationRejectionCode::PeerNotRoot
        );
    }

    #[test]
    fn sidecar_local_observation_rejects_identity_drift_between_real_fstats() {
        let root = TestDirectory::new("identity-drift");
        let path = root.join("observed");
        std::fs::write(&path, b"before").expect("write original");
        let rejection = observe_descriptor_with_action(
            &path,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            "Regular",
            |_| {
                std::fs::remove_file(&path).expect("unlink observed inode");
                std::fs::write(&path, b"after!").expect("install replacement inode");
                Ok(())
            },
        )
        .expect_err("replacement must change the retained descriptor's link identity");
        assert_eq!(
            rejection.code,
            SidecarLocalObservationRejectionCode::DescriptorIdentityDrift
        );
    }

    #[test]
    fn sidecar_local_observation_rejects_socket_node_symlink() {
        use std::os::unix::fs::symlink;

        let root = TestDirectory::new("symlink");
        let socket_node = root.join("runner.sock");
        let _listener = UnixListener::bind(&socket_node).expect("bind test socket");
        let link = root.join("runner-link.sock");
        symlink(&socket_node, &link).expect("create socket symlink");
        let rejection = observe_descriptor(
            &link,
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            "Socket",
        )
        .expect_err("O_PATH plus O_NOFOLLOW must not disguise a symlink as the socket node");
        assert_eq!(
            rejection.code,
            SidecarLocalObservationRejectionCode::DescriptorSymlink
        );
    }

    #[test]
    fn sidecar_local_observation_rejects_missing_namespace_inode() {
        let root = TestDirectory::new("namespace");
        let rejection = observe_namespaces(&root.0)
            .expect_err("an absent namespace inode must reject the process observation");
        assert_eq!(
            rejection.code,
            SidecarLocalObservationRejectionCode::NamespaceUnavailable
        );
    }

    struct OversizedObservationSource {
        inputs: Option<SidecarLocalObservationInputs>,
    }

    impl SidecarLocalObservationSource for OversizedObservationSource {
        fn observe(&mut self) -> Result<SidecarLocalObservationInputs, ()> {
            self.inputs.take().ok_or(())
        }
    }

    #[test]
    fn sidecar_local_observation_rejects_canonical_bytes_over_16_kib() {
        let root = TestDirectory::new("oversized");
        let socket_node = root.join("runner.sock");
        let _listener = UnixListener::bind(&socket_node).expect("bind test socket");
        let mut production = source_for_socket(socket_node);
        let mut inputs = production.observe_inner().expect("baseline observation");
        inputs.process["oversized"] = Value::String("x".repeat(20 * 1024));
        let rejection = emit_sidecar_bootstrap_challenge(
            &marker_fixture(),
            &explicit_genesis_replay_start(),
            &mut OversizedObservationSource {
                inputs: Some(inputs),
            },
            &mut FixedEntropy(1),
            &mut FixedClock,
        )
        .expect_err("canonical observation bytes above 16 KiB must reject");
        assert_eq!(
            rejection.code,
            SidecarBootstrapExchangeRejectionCode::ObservationLimitExceeded
        );
    }

    #[test]
    fn sidecar_local_observation_rejection_code_emitter_audit_is_complete() {
        let source = include_str!("sidecar_authority.rs");
        let codes = [
            SidecarLocalObservationRejectionCode::UnsupportedPlatform,
            SidecarLocalObservationRejectionCode::PeerNotRoot,
            SidecarLocalObservationRejectionCode::DescriptorOpenFailed,
            SidecarLocalObservationRejectionCode::DescriptorStatFailed,
            SidecarLocalObservationRejectionCode::DescriptorFlagsInvalid,
            SidecarLocalObservationRejectionCode::DescriptorSymlink,
            SidecarLocalObservationRejectionCode::DescriptorTypeMismatch,
            SidecarLocalObservationRejectionCode::DescriptorIdentityDrift,
            SidecarLocalObservationRejectionCode::DescriptorSizeDrift,
            SidecarLocalObservationRejectionCode::ProcessStatUnavailable,
            SidecarLocalObservationRejectionCode::ProcessStatInvalid,
            SidecarLocalObservationRejectionCode::ProcessIdentityDrift,
            SidecarLocalObservationRejectionCode::ExecutableReadFailed,
            SidecarLocalObservationRejectionCode::CgroupUnavailable,
            SidecarLocalObservationRejectionCode::CgroupInvalid,
            SidecarLocalObservationRejectionCode::NamespaceUnavailable,
        ];
        assert_eq!(codes.len(), 16);
        for code in codes {
            let name = format!("{code:?}");
            assert!(
                source.matches(&name).count() >= 2,
                "{name} has no production emitter site"
            );
        }
    }
}
