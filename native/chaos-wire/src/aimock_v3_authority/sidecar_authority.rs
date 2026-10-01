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

use base64::Engine;
use serde_json::{Value, json};
#[cfg(target_os = "linux")]
use sha2::{Digest, Sha256};

#[cfg(target_os = "linux")]
use crate::aimock_v3_transport::RUNNER_AUTHORITY_SOCKET;
use crate::aimock_v3_transport::{
    BootstrapV2FrameChannel, BootstrapV2IngressKind, BootstrapV2PredecessorArm,
    BootstrapV2TransportRejection, HardenedProcess, UnixFrameTransport,
    bind_authority_probe_socket, bind_bun_authority_socket, connect_runner_channel,
    harden_process_entry,
};
use crate::authority_probe::{
    AuthorityLifecyclePhase, LiveAuthorityLifecyclePhase, spawn_probe_server,
};

use super::sidecar_bootstrap_exchange::{
    BootstrapBoottimeClock, RunnerBootstrapPublicEvidence, SidecarBootstrapExchangeRejection,
    SidecarLocalObservationInputs, SidecarLocalObservationSource, SidecarRunnerLedgerSource,
    SystemBootstrapBoottimeClock, SystemBootstrapEntropy, VerifiedSidecarBootstrapChallenge,
    emit_sidecar_bootstrap_challenge, verify_runner_bootstrap_exchange,
};
use super::{
    ActiveCampaignMarkerRejection, AdmissionRecordResolutionRejection, AuthorityLifecycleAdapter,
    BootstrapEadVectorRejection, BootstrapEpochFrameClass, BootstrapEpochRejection,
    BootstrapRosterCarrierVerificationRejection, BootstrapRuntimeObservationRejection,
    BootstrapStatusCarrierVectorRejection, BootstrapTrustRosterLocalAnchors,
    BootstrapVolumeHeadVectorRejection, InheritedFdProcessHardeningProof, LinuxBoottimeClock,
    ManifestMemberRejection, PreBootstrapReceiverStore, PreLockSessionHelloRejection,
    PreMarkerAuthorityVerificationRejection, ProvisioningAnchorRejection, RequiredStoreOwner,
    RunnerLifecycleAdmissionRejection, SIDECAR_GID, SIDECAR_UID, STORE_ROOT, SharedBunAuthority,
    SidecarSessionAnchorRejection, SidecarSigningKeyRejection, TrustedMonotonicClock,
    VerifiedAuthorityAnchors, VerifiedLocalActiveCampaignMarker, VerifiedLocalProvisioningAnchor,
    VerifiedSidecarSigningKey, accumulate_bootstrap_epoch_frames, bootstrap_ead_signer_keys,
    bootstrap_epoch_frame_class, canonical, canonical_bytes, digest,
    drive_runner_lifecycle_events_with_bun_acceptor, field, object,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RunnerChannelRejectionCode {
    ChallengeSend,
    FrameReceive,
    FramePayloadInvalid,
    SessionEvidenceInvalid,
    AdmissionCarrierInvalid,
    AdmissionEvidenceMissing,
    AdmissionEvidenceInvalid,
    AdmissionRecordDisagreement,
}

#[derive(Debug)]
pub(super) struct RunnerChannelRejection {
    code: RunnerChannelRejectionCode,
    detail: String,
}

fn runner_channel_rejection(
    code: RunnerChannelRejectionCode,
    detail: impl Into<String>,
) -> RunnerChannelRejection {
    RunnerChannelRejection {
        code,
        detail: detail.into(),
    }
}

struct RunnerChannelInputs {
    frame_bytes: Vec<Vec<u8>>,
    challenge: VerifiedSidecarBootstrapChallenge,
    session_records: Vec<Value>,
    session_observed_head: Value,
    admission_records: Vec<Value>,
    admission_observed_head: Value,
    response_carrier: Value,
    response_post_append_carrier: Value,
    accepted: bool,
    post_bootstrap_channel: Option<crate::aimock_v3_transport::PostBootstrapRunnerChannel>,
}

impl std::fmt::Debug for RunnerChannelInputs {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RunnerChannelInputs")
            .field("frame_count", &self.frame_bytes.len())
            .field("accepted", &self.accepted)
            .field(
                "has_post_bootstrap_channel",
                &self.post_bootstrap_channel.is_some(),
            )
            .finish_non_exhaustive()
    }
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
    ProbeTransport(crate::aimock_v3_transport::TransportError),
    ProbeServer(String),
    RunnerChannel(RunnerChannelRejection),
    BootstrapTransport(BootstrapV2TransportRejection),
    LifecycleAdmission(RunnerLifecycleAdmissionRejection),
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
            Self::ProbeTransport(error) => write!(formatter, "probe transport rejected: {error}"),
            Self::ProbeServer(error) => write!(formatter, "probe server rejected: {error}"),
            Self::RunnerChannel(error) => write!(
                formatter,
                "runner channel rejected with {:?}: {}",
                error.code, error.detail
            ),
            Self::BootstrapTransport(error) => {
                write!(formatter, "bootstrap transport recovery rejected: {error:?}")
            }
            Self::LifecycleAdmission(error) => write!(formatter, "{error}"),
        }
    }
}

/// Reads the two local descriptor roots, then continuously runs the authority chain on the runner channel.
pub(crate) fn run_sidecar() -> Result<(), String> {
    run_sidecar_inner().map_err(|error| error.to_string())
}

fn run_sidecar_inner() -> Result<(), SidecarAuthorityRejection> {
    let mut hardened =
        harden_process_entry().map_err(SidecarAuthorityRejection::RunnerTransport)?;
    let lifecycle_phase = LiveAuthorityLifecyclePhase::new(AuthorityLifecyclePhase::Empty);
    let probe_listener = bind_authority_probe_socket(&mut hardened)
        .map_err(SidecarAuthorityRejection::ProbeTransport)?;
    let _probe_server = spawn_probe_server(probe_listener, lifecycle_phase.clone())
        .map_err(SidecarAuthorityRejection::ProbeServer)?;
    run_sidecar_authority(&mut hardened, lifecycle_phase)
}

fn run_sidecar_authority(
    hardened: &mut HardenedProcess,
    lifecycle_phase: LiveAuthorityLifecyclePhase,
) -> Result<(), SidecarAuthorityRejection> {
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
    let RunnerChannelInputs {
        frame_bytes,
        challenge,
        session_records,
        session_observed_head,
        admission_records,
        admission_observed_head,
        response_carrier,
        response_post_append_carrier,
        accepted: _,
        post_bootstrap_channel,
    } = acquire_runner_channel_inputs(&local_marker, &pre_bootstrap, &signing_key, hardened)?;
    let runner_evidence = RunnerBootstrapPublicEvidence {
        session_records: &session_records,
        session_observed_head: &session_observed_head,
        admission_records: &admission_records,
        admission_observed_head: &admission_observed_head,
        response_carrier: &response_carrier,
        response_post_append_carrier: &response_post_append_carrier,
    };
    let (roots, _signing_key) = verify_sidecar_bootstrap_authority(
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
    )?;
    let hardening = InheritedFdProcessHardeningProof::observe(
        &pre_bootstrap.store_root,
        &pre_bootstrap.receiver_lock,
    )
    .map_err(SidecarAuthorityRejection::ReceiverStore)?;
    let adapter = AuthorityLifecycleAdapter::bootstrap_with_store_and_phase(
        roots,
        hardening,
        Box::new(LinuxBoottimeClock),
        pre_bootstrap,
        lifecycle_phase,
    )
    .map_err(SidecarAuthorityRejection::ReceiverStore)?;
    let channel = post_bootstrap_channel.ok_or(SidecarAuthorityRejection::AcceptedEpochMissing)?;
    // The Bun authority socket is bound only once the driver has reached AuthorityReady, through
    // the hardened-process guard that permits exactly one Bun listener.
    drive_runner_lifecycle_events_with_bun_acceptor(
        channel,
        SharedBunAuthority::new(adapter),
        Some(|| bind_bun_authority_socket(hardened)),
    )
    .map_err(SidecarAuthorityRejection::LifecycleAdmission)
}

struct PendingAdmissionRecord {
    record_kind: &'static str,
    wire_recipe: Value,
    signed_frame_bytes: Option<Vec<u8>>,
}

#[derive(Default)]
struct AdmissionEvidenceFrames {
    pre_marker_bundle: Option<Value>,
    pre_lease_evidence: Option<Value>,
    credential_issued: Option<Value>,
    credential_consumed: Option<Value>,
    credential_released: Option<Value>,
    admission_proof: Option<Value>,
    hello: Option<Value>,
}

impl AdmissionEvidenceFrames {
    fn observe(&mut self, frame_kind: &str, payload: &Value) -> Result<(), RunnerChannelRejection> {
        let (slot, label) = match frame_kind {
            "PreMarkerAuthorityBundle" => (&mut self.pre_marker_bundle, "pre-marker bundle"),
            "PreLeaseEvidence" => (&mut self.pre_lease_evidence, "pre-lease evidence"),
            "CredentialLeaseIssued" => (&mut self.credential_issued, "credential issue"),
            "CredentialLeaseConsumed" => (&mut self.credential_consumed, "credential consumption"),
            "CredentialReceiveReleased" => (&mut self.credential_released, "credential release"),
            "ExecutorAdmissionProof" => (&mut self.admission_proof, "admission proof"),
            "PreLockSessionHello" => (&mut self.hello, "pre-lock hello"),
            _ => return Ok(()),
        };
        if slot.replace(payload.clone()).is_some() {
            return Err(runner_channel_rejection(
                RunnerChannelRejectionCode::AdmissionEvidenceInvalid,
                format!("runner sent more than one {label} evidence source"),
            ));
        }
        Ok(())
    }
}

fn channel_payload_value(payload_bytes: &[u8]) -> Result<Value, RunnerChannelRejection> {
    serde_json::from_slice(payload_bytes).map_err(|error| {
        runner_channel_rejection(
            RunnerChannelRejectionCode::FramePayloadInvalid,
            format!("bootstrap-v2 frame payload is not JSON: {error}"),
        )
    })
}

fn validate_session_record(
    payload_bytes: &[u8],
    record: Value,
    expected_kind: &str,
) -> Result<Value, RunnerChannelRejection> {
    let record_object = object(&record, "runner session record").map_err(|error| {
        runner_channel_rejection(
            RunnerChannelRejectionCode::SessionEvidenceInvalid,
            error.to_string(),
        )
    })?;
    if canonical(&record) != payload_bytes
        || record_object.get("schemaVersion").and_then(Value::as_str)
            != Some("chaos.runner-durable-record/v2")
        || record_object.get("recordKind").and_then(Value::as_str) != Some(expected_kind)
    {
        return Err(runner_channel_rejection(
            RunnerChannelRejectionCode::SessionEvidenceInvalid,
            format!("{expected_kind} frame does not carry its exact canonical runner record"),
        ));
    }
    for name in ["signedRecipe", "receipt", "resultingHead", "recordSha256"] {
        field(&record, name).map_err(|error| {
            runner_channel_rejection(
                RunnerChannelRejectionCode::SessionEvidenceInvalid,
                error.to_string(),
            )
        })?;
    }
    Ok(record)
}

fn runner_record_carrier(record: &Value) -> Result<Value, RunnerChannelRejection> {
    let receipt = field(record, "receipt").map_err(|error| {
        runner_channel_rejection(
            RunnerChannelRejectionCode::SessionEvidenceInvalid,
            error.to_string(),
        )
    })?;
    let head = field(record, "resultingHead").map_err(|error| {
        runner_channel_rejection(
            RunnerChannelRejectionCode::SessionEvidenceInvalid,
            error.to_string(),
        )
    })?;
    let bytes = canonical(record);
    let carrier_sha256 = digest(&bytes);
    Ok(json!({
        "carrier": {
            "schemaVersion": "chaos.canonical-bytes/v2",
            "schemaId": "chaos.runner-durable-record/v2",
            "encoding": "CanonicalJson",
            "bytesBase64": super::BASE64.encode(&bytes),
            "byteLength": bytes.len(),
            "sha256": carrier_sha256,
        },
        "carrierSha256": carrier_sha256,
        "receipt": receipt,
        "head": head,
    }))
}

fn admission_record_kind(frame_kind: &str) -> Option<&'static str> {
    match frame_kind {
        "ExecutorEpochAdmission" => Some("ExecutorEpochAdmission"),
        "EadDurableDecision" => Some("EadDurableDecision"),
        "CampaignAdmitted" => Some("CampaignAdmitted"),
        _ => None,
    }
}

fn admission_signed_frame_from_carrier(
    carrier: &Value,
    wire_recipe: &Value,
    expected_kind: &str,
) -> Result<Vec<u8>, RunnerChannelRejection> {
    let framed_bytes = canonical_bytes(carrier).map_err(|error| {
        runner_channel_rejection(
            RunnerChannelRejectionCode::AdmissionCarrierInvalid,
            format!("{expected_kind} post-append carrier bytes rejected: {error}"),
        )
    })?;
    let signed_frame_bytes = framed_bytes.strip_suffix(b"\n").ok_or_else(|| {
        runner_channel_rejection(
            RunnerChannelRejectionCode::AdmissionCarrierInvalid,
            format!("{expected_kind} post-append carrier omits its ledger newline"),
        )
    })?;
    let signed_frame: Value = serde_json::from_slice(signed_frame_bytes).map_err(|error| {
        runner_channel_rejection(
            RunnerChannelRejectionCode::AdmissionCarrierInvalid,
            format!("{expected_kind} signed frame is not JSON: {error}"),
        )
    })?;
    if canonical(&signed_frame) != signed_frame_bytes
        || signed_frame.get("recordKind").and_then(Value::as_str) != Some(expected_kind)
    {
        return Err(runner_channel_rejection(
            RunnerChannelRejectionCode::AdmissionCarrierInvalid,
            format!("{expected_kind} post-append bytes are not its exact signed frame"),
        ));
    }
    let signed_recipe = field(&signed_frame, "signedRecipe")
        .and_then(canonical_bytes)
        .map_err(|error| {
            runner_channel_rejection(
                RunnerChannelRejectionCode::AdmissionCarrierInvalid,
                format!("{expected_kind} signed recipe carrier rejected: {error}"),
            )
        })?;
    if signed_recipe != canonical(wire_recipe) {
        return Err(runner_channel_rejection(
            RunnerChannelRejectionCode::AdmissionRecordDisagreement,
            format!("{expected_kind} wire recipe differs from its post-append signed-frame recipe"),
        ));
    }
    Ok(signed_frame_bytes.to_vec())
}

fn required_admission_value<'a>(
    value: Option<&'a Value>,
    label: &str,
) -> Result<&'a Value, RunnerChannelRejection> {
    value.ok_or_else(|| {
        runner_channel_rejection(
            RunnerChannelRejectionCode::AdmissionEvidenceMissing,
            format!("runner channel omitted {label}"),
        )
    })
}

fn decode_admission_record_wrapper(
    wrapper: &Value,
    label: &str,
) -> Result<Value, RunnerChannelRejection> {
    let bytes = canonical_bytes(wrapper).map_err(|error| {
        runner_channel_rejection(
            RunnerChannelRejectionCode::AdmissionEvidenceInvalid,
            format!("{label} record bytes rejected: {error}"),
        )
    })?;
    let record: Value = serde_json::from_slice(&bytes).map_err(|error| {
        runner_channel_rejection(
            RunnerChannelRejectionCode::AdmissionEvidenceInvalid,
            format!("{label} record is not JSON: {error}"),
        )
    })?;
    if canonical(&record) != bytes {
        return Err(runner_channel_rejection(
            RunnerChannelRejectionCode::AdmissionEvidenceInvalid,
            format!("{label} record bytes are not exact canonical JSON"),
        ));
    }
    Ok(record)
}

fn admission_record_from_pointer(
    pending: &PendingAdmissionRecord,
    pointer: &Value,
) -> Result<Value, RunnerChannelRejection> {
    let signed_frame_bytes = pending.signed_frame_bytes.as_deref().ok_or_else(|| {
        runner_channel_rejection(
            RunnerChannelRejectionCode::AdmissionEvidenceMissing,
            format!("{} has no post-append signed frame", pending.record_kind),
        )
    })?;
    let pointer = object(pointer, "admission record pointer").map_err(|error| {
        runner_channel_rejection(
            RunnerChannelRejectionCode::AdmissionEvidenceInvalid,
            error.to_string(),
        )
    })?;
    for name in ["recordSha256", "receipt", "head", "position"] {
        if !pointer.contains_key(name) {
            return Err(runner_channel_rejection(
                RunnerChannelRejectionCode::AdmissionEvidenceInvalid,
                format!("{} pointer omits {name}", pending.record_kind),
            ));
        }
    }
    let signed_frame_sha256 = digest(signed_frame_bytes);
    Ok(json!({
        "schemaVersion": "chaos.admission-authority-record/v2",
        "recordKind": pending.record_kind,
        "signedFrame": {
            "schemaVersion": "chaos.canonical-bytes/v2",
            "schemaId": "chaos.admission-authority-signed-frame/v2",
            "encoding": "CanonicalJson",
            "bytesBase64": super::BASE64.encode(signed_frame_bytes),
            "byteLength": signed_frame_bytes.len(),
            "sha256": signed_frame_sha256,
        },
        "receipt": pointer["receipt"].clone(),
        "resultingHead": pointer["head"].clone(),
        "recordSha256": pointer["recordSha256"].clone(),
    }))
}

fn assemble_admission_records(
    evidence: AdmissionEvidenceFrames,
    pending: &[PendingAdmissionRecord],
) -> Result<(Vec<Value>, Value), RunnerChannelRejection> {
    if pending.len() != 3 {
        return Err(runner_channel_rejection(
            RunnerChannelRejectionCode::AdmissionEvidenceMissing,
            format!(
                "accepted bootstrap carried {} of three admission appends",
                pending.len()
            ),
        ));
    }
    let expected_kinds = [
        "ExecutorEpochAdmission",
        "EadDurableDecision",
        "CampaignAdmitted",
    ];
    if pending
        .iter()
        .map(|record| record.record_kind)
        .ne(expected_kinds)
    {
        return Err(runner_channel_rejection(
            RunnerChannelRejectionCode::AdmissionRecordDisagreement,
            "admission appends did not arrive as T2, T9, then T12",
        ));
    }

    let pre_marker = required_admission_value(
        evidence.pre_marker_bundle.as_ref(),
        "the pre-marker admission records",
    )?;
    let mut records = Vec::with_capacity(13);
    for (field_name, label) in [
        ("fence", "FenceAcquisition"),
        ("hostLeaseAcquired", "HostLeaseAcquired"),
        ("campaignCaCreated", "CampaignCaCreated"),
        ("admissionSignerCreated", "AdmissionSignerCreated"),
        ("capabilityEvaluated", "CapabilityEvaluated"),
        ("networkCompiled", "NetworkCompiled"),
        ("campaignDeclared", "CampaignDeclared"),
    ] {
        let wrapper = pre_marker
            .get(field_name)
            .and_then(|reference| reference.get("record"));
        records.push(decode_admission_record_wrapper(
            required_admission_value(wrapper, label)?,
            label,
        )?);
    }

    let pre_lease = required_admission_value(
        evidence.pre_lease_evidence.as_ref(),
        "T3 pre-lease evidence",
    )?;
    records.push(admission_record_from_pointer(
        &pending[0],
        required_admission_value(pre_lease.get("epochAdmission"), "T2 record pointer")?,
    )?);

    for (payload, label) in [
        (evidence.credential_issued.as_ref(), "T4 credential issue"),
        (
            evidence.credential_consumed.as_ref(),
            "T5 credential consumption",
        ),
        (
            evidence.credential_released.as_ref(),
            "T6 credential release",
        ),
    ] {
        let record = required_admission_value(
            required_admission_value(payload, label)?.get("authorityRecord"),
            label,
        )?;
        records.push(record.clone());
    }

    let admission_proof =
        required_admission_value(evidence.admission_proof.as_ref(), "T11 admission proof")?;
    records.push(admission_record_from_pointer(
        &pending[1],
        required_admission_value(admission_proof.get("durableDecision"), "T9 record pointer")?,
    )?);
    let hello = required_admission_value(evidence.hello.as_ref(), "pre-lock hello")?;
    records.push(admission_record_from_pointer(
        &pending[2],
        required_admission_value(hello.get("campaignAdmitted"), "T12 record pointer")?,
    )?);
    let observed_head = field(
        records
            .last()
            .expect("assembled admission evidence is non-empty"),
        "resultingHead",
    )
    .map_err(|error| {
        runner_channel_rejection(
            RunnerChannelRejectionCode::AdmissionEvidenceInvalid,
            error.to_string(),
        )
    })?
    .clone();
    Ok((records, observed_head))
}

fn receive_runner_channel_inputs(
    channel: &mut BootstrapV2FrameChannel,
    challenge: VerifiedSidecarBootstrapChallenge,
) -> Result<RunnerChannelInputs, RunnerChannelRejection> {
    channel
        .send_challenge(challenge.payload_bytes())
        .map_err(|error| {
            runner_channel_rejection(
                RunnerChannelRejectionCode::ChallengeSend,
                format!("{:?}: {}", error.code, error.detail),
            )
        })?;

    let mut frame_bytes = Vec::new();
    let mut session_records = Vec::new();
    let mut current_response = None;
    let mut response_post_append_carrier = None;
    let mut pending_admission: Vec<PendingAdmissionRecord> = Vec::new();
    let mut admission_evidence = AdmissionEvidenceFrames::default();
    let refused;

    loop {
        let (frame, dispatch) =
            channel
                .receive_frame()
                .map_err(|BootstrapV2TransportRejection { code, detail }| {
                    runner_channel_rejection(
                        RunnerChannelRejectionCode::FrameReceive,
                        format!("{code:?}: {detail}"),
                    )
                })?;
        let payload = channel_payload_value(&dispatch.payload_bytes)?;
        match dispatch.ingress_kind {
            BootstrapV2IngressKind::Predecessor(arm) => {
                let expected_kind = match arm {
                    BootstrapV2PredecessorArm::Accepted => "ChallengeAccepted",
                    BootstrapV2PredecessorArm::Refused => "ChallengeRefused",
                };
                session_records.push(validate_session_record(
                    &dispatch.payload_bytes,
                    payload,
                    expected_kind,
                )?);
            }
            BootstrapV2IngressKind::ChallengeAccepted => {
                let record =
                    validate_session_record(&dispatch.payload_bytes, payload, "ChallengeAccepted")?;
                session_records.push(record.clone());
                current_response = Some(record);
            }
            BootstrapV2IngressKind::ChallengeRefused => {
                let record =
                    validate_session_record(&dispatch.payload_bytes, payload, "ChallengeRefused")?;
                session_records.push(record.clone());
                current_response = Some(record);
            }
            BootstrapV2IngressKind::PostAppendRefusalCarrier => {
                response_post_append_carrier = Some(payload);
                refused = true;
                break;
            }
            BootstrapV2IngressKind::PostAppendAcceptanceCarrier => {
                if response_post_append_carrier.is_none() {
                    response_post_append_carrier = Some(payload);
                } else {
                    let pending = pending_admission.last_mut().ok_or_else(|| {
                        runner_channel_rejection(
                            RunnerChannelRejectionCode::AdmissionCarrierInvalid,
                            "admission post-append carrier has no preceding admission recipe",
                        )
                    })?;
                    if pending.signed_frame_bytes.is_some() {
                        return Err(runner_channel_rejection(
                            RunnerChannelRejectionCode::AdmissionCarrierInvalid,
                            format!(
                                "{} has more than one post-append carrier",
                                pending.record_kind
                            ),
                        ));
                    }
                    pending.signed_frame_bytes = Some(admission_signed_frame_from_carrier(
                        &payload,
                        &pending.wire_recipe,
                        pending.record_kind,
                    )?);
                    frame_bytes.push(frame);
                }
            }
            BootstrapV2IngressKind::AdmissionAppend => {
                let record_kind = admission_record_kind(&dispatch.frame_kind).ok_or_else(|| {
                    runner_channel_rejection(
                        RunnerChannelRejectionCode::AdmissionEvidenceInvalid,
                        format!(
                            "{} was classified as an admission append without a record kind",
                            dispatch.frame_kind
                        ),
                    )
                })?;
                pending_admission.push(PendingAdmissionRecord {
                    record_kind,
                    wire_recipe: payload.clone(),
                    signed_frame_bytes: None,
                });
                admission_evidence.observe(&dispatch.frame_kind, &payload)?;
                frame_bytes.push(frame);
            }
            BootstrapV2IngressKind::EpochFrame => {
                admission_evidence.observe(&dispatch.frame_kind, &payload)?;
                frame_bytes.push(frame);
            }
            BootstrapV2IngressKind::EpochManifest => {
                admission_evidence.observe(&dispatch.frame_kind, &payload)?;
                frame_bytes.push(frame);
                refused = false;
                break;
            }
        }
    }

    let current_response = current_response.ok_or_else(|| {
        runner_channel_rejection(
            RunnerChannelRejectionCode::SessionEvidenceInvalid,
            "terminal connection omitted its current session response record",
        )
    })?;
    let session_observed_head = field(&current_response, "resultingHead")
        .map_err(|error| {
            runner_channel_rejection(
                RunnerChannelRejectionCode::SessionEvidenceInvalid,
                error.to_string(),
            )
        })?
        .clone();
    let response_carrier = runner_record_carrier(&current_response)?;
    let response_post_append_carrier = response_post_append_carrier.ok_or_else(|| {
        runner_channel_rejection(
            RunnerChannelRejectionCode::SessionEvidenceInvalid,
            "terminal connection omitted current response post-append evidence",
        )
    })?;

    let (admission_records, admission_observed_head) = if refused {
        // A refusal is final only after its post-append carrier. It never enters epoch
        // collection, so no admission record or head can follow.
        (Vec::new(), Value::Null)
    } else {
        assemble_admission_records(admission_evidence, &pending_admission)?
    };
    Ok(RunnerChannelInputs {
        frame_bytes,
        challenge,
        session_records,
        session_observed_head,
        admission_records,
        admission_observed_head,
        response_carrier,
        response_post_append_carrier,
        accepted: !refused,
        post_bootstrap_channel: None,
    })
}

fn acquire_runner_channel_inputs(
    local_marker: &VerifiedLocalActiveCampaignMarker,
    pre_bootstrap: &PreBootstrapReceiverStore,
    signing_key: &VerifiedSidecarSigningKey,
    hardened: &mut HardenedProcess,
) -> Result<RunnerChannelInputs, SidecarAuthorityRejection> {
    let replay_start = pre_bootstrap
        .select_session_anchor_replay_start(local_marker, &signing_key.session_anchor_authority())
        .map_err(SidecarAuthorityRejection::SessionAnchor)?;
    let replay_mode = replay_start.bootstrap_v2_replay_mode();
    let transport =
        connect_runner_channel(hardened).map_err(SidecarAuthorityRejection::RunnerTransport)?;
    let mut observation_source =
        ProductionSidecarLocalObservationSource::from_transport(&transport);
    let challenge = emit_sidecar_bootstrap_challenge(
        local_marker,
        &replay_start,
        &mut observation_source,
        &mut SystemBootstrapEntropy,
        &mut SystemBootstrapBoottimeClock,
    )
    .map_err(SidecarAuthorityRejection::BootstrapExchange)?;
    let mut channel = BootstrapV2FrameChannel::new(transport, replay_mode);
    let mut inputs = receive_runner_channel_inputs(&mut channel, challenge)
        .map_err(SidecarAuthorityRejection::RunnerChannel)?;
    if inputs.accepted {
        inputs.post_bootstrap_channel = Some(
            channel
                .into_post_bootstrap()
                .map_err(SidecarAuthorityRejection::BootstrapTransport)?,
        );
    }
    Ok(inputs)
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

#[cfg(test)]
mod runner_channel_tests {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::thread;

    use super::super::{
        ActiveCampaignMarkerV1SchemaAttestation, ExplicitSessionGenesisWitness,
        MarkerAdmissionSignerKey, MarkerCampaignCaKey, SessionAnchorReplayStart,
        SidecarSessionAnchorStoreIdentity, StrictExactJsonV2Attestation,
    };
    use super::*;
    use crate::aimock_v3_authority::sidecar_bootstrap_exchange::{
        BootstrapEntropySource, EntropyCallFailure, SidecarBootstrapChallengeTestParts,
        SidecarLocalObservationSource,
    };
    use crate::aimock_v3_transport::{BootstrapV2ReplayMode, BootstrapV2TransportRejectionCode};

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
            Ok(10)
        }
    }

    struct FixtureObservationSource;

    impl SidecarLocalObservationSource for FixtureObservationSource {
        fn observe(&mut self) -> Result<SidecarLocalObservationInputs, ()> {
            let fixture: Value = serde_json::from_str(include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../fixtures/chaos-wire/bootstrap-v2-schema/sidecar-local-observation.v2.valid.json"
            )))
            .expect("sidecar observation fixture");
            Ok(SidecarLocalObservationInputs {
                socket_parent_descriptor: fixture["socketParentDescriptor"].clone(),
                socket_node_descriptor: fixture["socketNodeDescriptor"].clone(),
                peer_uid: 0,
                peer_gid: 0,
                process: fixture["process"].clone(),
            })
        }
    }

    fn marker_fixture() -> VerifiedLocalActiveCampaignMarker {
        let fixture: Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/chaos-wire/bootstrap-v2-schema/sidecar-local-observation.v2.valid.json"
        )))
        .expect("sidecar observation fixture");
        VerifiedLocalActiveCampaignMarker {
            exact_fixed_bytes: Vec::new(),
            active_marker_digest: "00".repeat(32),
            descriptor_observation: fixture["markerDescriptor"].clone(),
            strict_exact_json: StrictExactJsonV2Attestation,
            active_campaign_marker_v1_schema: ActiveCampaignMarkerV1SchemaAttestation,
            // This marker has no bytes, so it names no keys; the code under test never reads them.
            campaign_ca: MarkerCampaignCaKey {
                spki_der_base64: String::new(),
                spki_sha256: String::new(),
            },
            admission_signer: MarkerAdmissionSignerKey {
                key_id: String::new(),
                spki_der_base64: String::new(),
                spki_sha256: String::new(),
            },
        }
    }

    fn challenge() -> VerifiedSidecarBootstrapChallenge {
        emit_sidecar_bootstrap_challenge(
            &marker_fixture(),
            &SessionAnchorReplayStart::Genesis(ExplicitSessionGenesisWitness {
                campaign_id: "runner-channel-test".to_owned(),
                store_identity: SidecarSessionAnchorStoreIdentity {
                    device: 1,
                    inode: 2,
                },
            }),
            &mut FixtureObservationSource,
            &mut FixedEntropy(1),
            &mut FixedClock,
        )
        .expect("runner-channel challenge fixture")
    }

    fn invalid_challenge() -> VerifiedSidecarBootstrapChallenge {
        VerifiedSidecarBootstrapChallenge::from_test_parts(SidecarBootstrapChallengeTestParts {
            connection_attempt_id: "00".repeat(32),
            active_marker_digest: "00".repeat(32),
            observation_bytes: Vec::new(),
            observation_digest: "00".repeat(32),
            challenge_base64: super::super::BASE64.encode([0_u8; 32]),
            challenge_sha256: "00".repeat(32),
            issued_at_boottime: 0,
            expires_at_boottime: 5_000_000_000,
        })
    }

    fn canonical_wrapper(schema_id: &str, bytes: &[u8]) -> Value {
        json!({
            "schemaVersion": "chaos.canonical-bytes/v2",
            "schemaId": schema_id,
            "encoding": "CanonicalJson",
            "bytesBase64": super::super::BASE64.encode(bytes),
            "byteLength": bytes.len(),
            "sha256": digest(bytes),
        })
    }

    fn session_record(record_kind: &str) -> Value {
        json!({
            "schemaVersion": "chaos.runner-durable-record/v2",
            "recordKind": record_kind,
            "signedRecipe": canonical_wrapper("test.runner-recipe/v2", b"{}"),
            "receipt": {"testReceipt": record_kind},
            "resultingHead": {"testHead": record_kind},
            "recordSha256": "11".repeat(32),
        })
    }

    fn frame_with_payload_bytes(frame_kind: &str, schema_id: &str, payload: &[u8]) -> Vec<u8> {
        canonical(&json!({
            "schemaVersion": "chaos.bootstrap-frame/v2",
            "tag": "BootstrapFrame",
            "frameKind": frame_kind,
            "schemaId": schema_id,
            "encoding": "CanonicalJson",
            "payloadBase64": super::super::BASE64.encode(payload),
            "decodedLength": payload.len(),
            "payloadSha256": digest(payload),
        }))
    }

    fn frame(frame_kind: &str, schema_id: &str, payload: &Value) -> Vec<u8> {
        frame_with_payload_bytes(frame_kind, schema_id, &canonical(payload))
    }

    fn write_frame(peer: &mut UnixStream, frame: &[u8]) -> std::io::Result<()> {
        peer.write_all(&(frame.len() as u64).to_be_bytes())?;
        peer.write_all(frame)
    }

    fn read_challenge(peer: &mut UnixStream) -> Vec<u8> {
        let mut prefix = [0_u8; 8];
        peer.read_exact(&mut prefix).expect("read challenge prefix");
        let mut payload = vec![0_u8; u64::from_be_bytes(prefix) as usize];
        peer.read_exact(&mut payload)
            .expect("read challenge payload");
        payload
    }

    fn channel_pair() -> (BootstrapV2FrameChannel, UnixStream) {
        let (sidecar, runner) = UnixStream::pair().expect("runner-channel socketpair");
        (
            BootstrapV2FrameChannel::from_test_stream(sidecar, BootstrapV2ReplayMode::Genesis),
            runner,
        )
    }

    fn admission_pointer(label: &str) -> Value {
        json!({
            "recordSha256": "22".repeat(32),
            "receipt": {"testReceipt": label},
            "head": {"testAdmissionHead": label},
            "position": {"testPosition": label},
        })
    }

    fn admission_signed_frame(record_kind: &str, recipe: &Value) -> Vec<u8> {
        canonical(&json!({
            "schemaVersion": "chaos.admission-authority-signed-frame/v2",
            "recordKind": record_kind,
            "signedRecipe": canonical_wrapper("test.admission-recipe/v2", &canonical(recipe)),
            "signatures": [],
        }))
    }

    fn admission_post_append_carrier(record_kind: &str, recipe: &Value) -> Value {
        let mut bytes = admission_signed_frame(record_kind, recipe);
        bytes.push(b'\n');
        canonical_wrapper("chaos.admission-authority-record/v2", &bytes)
    }

    fn pre_marker_bundle() -> Value {
        let mut bundle = serde_json::Map::new();
        for (field_name, record_kind) in [
            ("fence", "FenceAcquisition"),
            ("hostLeaseAcquired", "HostLeaseAcquired"),
            ("campaignCaCreated", "CampaignCaCreated"),
            ("admissionSignerCreated", "AdmissionSignerCreated"),
            ("capabilityEvaluated", "CapabilityEvaluated"),
            ("networkCompiled", "NetworkCompiled"),
            ("campaignDeclared", "CampaignDeclared"),
        ] {
            let record = json!({
                "schemaVersion": "chaos.admission-authority-record/v2",
                "recordKind": record_kind,
                "signedFrame": canonical_wrapper("test.signed-frame/v2", b"{}"),
                "receipt": {},
                "resultingHead": {},
                "recordSha256": "33".repeat(32),
            });
            bundle.insert(
                field_name.to_owned(),
                json!({"record": canonical_wrapper("chaos.admission-authority-record/v2", &canonical(&record))}),
            );
        }
        Value::Object(bundle)
    }

    fn acceptance_inbound_frames() -> Vec<Vec<u8>> {
        let mut frames = vec![
            frame(
                "ChallengeAccepted",
                "chaos.bootstrap-challenge-acceptance-recipe/v2",
                &session_record("ChallengeAccepted"),
            ),
            frame(
                "PostAppendAcceptanceCarrier",
                "chaos.canonical-bytes/v2",
                &json!({}),
            ),
            frame(
                "PreMarkerAuthorityBundle",
                "chaos.pre-marker-authority-bundle/v2",
                &pre_marker_bundle(),
            ),
        ];
        let t2 = json!({"wireRecipe": "T2"});
        frames.push(frame(
            "ExecutorEpochAdmission",
            "chaos.executor-epoch-admission-recipe/v2",
            &t2,
        ));
        frames.push(frame(
            "PostAppendAcceptanceCarrier",
            "chaos.canonical-bytes/v2",
            &admission_post_append_carrier("ExecutorEpochAdmission", &t2),
        ));
        frames.push(frame(
            "PreLeaseEvidence",
            "chaos.executor-pre-lease-admission-evidence/v2",
            &json!({"epochAdmission": admission_pointer("T2")}),
        ));
        for (frame_kind, schema_id, label) in [
            (
                "CredentialLeaseIssued",
                "chaos.credential-unseal-lease-issued/v2",
                "T4",
            ),
            (
                "CredentialLeaseConsumed",
                "chaos.credential-unseal-lease-consumed/v2",
                "T5",
            ),
            (
                "CredentialReceiveReleased",
                "chaos.credential-receive-released/v2",
                "T6",
            ),
        ] {
            frames.push(frame(
                frame_kind,
                schema_id,
                &json!({"authorityRecord": {"recordKind": label}}),
            ));
        }
        let t9 = json!({"wireRecipe": "T9"});
        frames.push(frame(
            "EadDurableDecision",
            "chaos.ead-durable-decision-recipe/v2",
            &t9,
        ));
        frames.push(frame(
            "PostAppendAcceptanceCarrier",
            "chaos.canonical-bytes/v2",
            &admission_post_append_carrier("EadDurableDecision", &t9),
        ));
        frames.push(frame(
            "ExecutorAdmissionProof",
            "chaos.executor-admission-proof/v2",
            &json!({"durableDecision": admission_pointer("T9")}),
        ));
        let t12 = json!({"wireRecipe": "T12"});
        frames.push(frame(
            "CampaignAdmitted",
            "chaos.campaign-admitted-recipe/v2",
            &t12,
        ));
        frames.push(frame(
            "PostAppendAcceptanceCarrier",
            "chaos.canonical-bytes/v2",
            &admission_post_append_carrier("CampaignAdmitted", &t12),
        ));
        frames.push(frame(
            "PreLockSessionHello",
            "chaos.pre-lock-session-hello/v2",
            &json!({"campaignAdmitted": admission_pointer("T12")}),
        ));
        while frames.len() < 45 {
            frames.push(frame(
                "RuntimeObservation",
                "chaos.runtime-process-observation/v2",
                &json!({"filler": frames.len()}),
            ));
        }
        frames.push(frame(
            "BootstrapEpochManifest",
            "chaos.bootstrap-epoch-manifest/v2",
            &json!({}),
        ));
        frames
    }

    #[test]
    fn sidecar_runner_channel_refusal_is_terminal_after_post_append_evidence() {
        let expected_challenge = challenge();
        let expected_payload = expected_challenge.payload_bytes().to_vec();
        let (mut channel, mut peer) = channel_pair();
        let runner = thread::spawn(move || {
            assert_eq!(read_challenge(&mut peer), expected_payload);
            write_frame(
                &mut peer,
                &frame(
                    "ChallengeRefused",
                    "chaos.bootstrap-challenge-refusal-recipe/v2",
                    &session_record("ChallengeRefused"),
                ),
            )
            .expect("send refusal record");
            write_frame(
                &mut peer,
                &frame(
                    "PostAppendRefusalCarrier",
                    "chaos.canonical-bytes/v2",
                    &json!({"refusalPostAppend": true}),
                ),
            )
            .expect("send refusal post-append carrier");
        });

        let collected = receive_runner_channel_inputs(&mut channel, expected_challenge)
            .expect("refusal connection is collected");
        runner.join().expect("runner thread");
        assert!(collected.frame_bytes.is_empty());
        assert_eq!(collected.session_records.len(), 1);
        assert!(collected.admission_records.is_empty());
        assert_eq!(collected.admission_observed_head, Value::Null);
        assert_eq!(
            channel
                .receive_frame()
                .expect_err("refusal carrier closes the channel")
                .code,
            BootstrapV2TransportRejectionCode::SuccessorFrame,
        );
    }

    #[test]
    fn sidecar_runner_channel_acceptance_continues_through_the_epoch_manifest() {
        let expected_challenge = challenge();
        let expected_payload = expected_challenge.payload_bytes().to_vec();
        let inbound = acceptance_inbound_frames();
        assert_eq!(inbound.len(), 46, "minimum accepted connection frame count");
        let (mut channel, mut peer) = channel_pair();
        let runner = thread::spawn(move || {
            assert_eq!(read_challenge(&mut peer), expected_payload);
            for frame in inbound {
                write_frame(&mut peer, &frame).expect("send accepted bootstrap frame");
            }
        });

        let collected = receive_runner_channel_inputs(&mut channel, expected_challenge)
            .expect("accepted connection is collected through its manifest");
        runner.join().expect("runner thread");
        assert_eq!(collected.frame_bytes.len(), 44);
        assert_eq!(collected.session_records.len(), 1);
        assert_eq!(collected.admission_records.len(), 13);
        assert_eq!(
            collected.admission_observed_head,
            json!({"testAdmissionHead": "T12"})
        );
    }

    #[test]
    fn runner_channel_challenge_send_failure_is_distinguishable() {
        let (mut channel, _peer) = channel_pair();
        let rejection = receive_runner_channel_inputs(&mut channel, invalid_challenge())
            .expect_err("invalid challenge must fail at send");
        assert_eq!(rejection.code, RunnerChannelRejectionCode::ChallengeSend);
    }

    #[test]
    fn runner_channel_frame_receive_failure_is_distinguishable() {
        let expected_challenge = challenge();
        let (mut channel, mut peer) = channel_pair();
        let runner = thread::spawn(move || {
            let _ = read_challenge(&mut peer);
        });
        let rejection = receive_runner_channel_inputs(&mut channel, expected_challenge)
            .expect_err("closed runner must fail receive");
        runner.join().expect("runner thread");
        assert_eq!(rejection.code, RunnerChannelRejectionCode::FrameReceive);
    }

    #[test]
    fn runner_channel_frame_payload_failure_is_distinguishable() {
        let expected_challenge = challenge();
        let (mut channel, mut peer) = channel_pair();
        let runner = thread::spawn(move || {
            let _ = read_challenge(&mut peer);
            let invalid_payload = frame_with_payload_bytes(
                "ChallengeRefused",
                "chaos.bootstrap-challenge-refusal-recipe/v2",
                b"not-json",
            );
            let _ = write_frame(&mut peer, &invalid_payload);
        });
        let rejection = receive_runner_channel_inputs(&mut channel, expected_challenge)
            .expect_err("non-JSON payload must reject");
        runner.join().expect("runner thread");
        assert_eq!(
            rejection.code,
            RunnerChannelRejectionCode::FramePayloadInvalid
        );
    }

    #[test]
    fn runner_channel_session_evidence_failure_is_distinguishable() {
        let expected_challenge = challenge();
        let (mut channel, mut peer) = channel_pair();
        let runner = thread::spawn(move || {
            let _ = read_challenge(&mut peer);
            let _ = write_frame(
                &mut peer,
                &frame(
                    "ChallengeRefused",
                    "chaos.bootstrap-challenge-refusal-recipe/v2",
                    &json!({}),
                ),
            );
        });
        let rejection = receive_runner_channel_inputs(&mut channel, expected_challenge)
            .expect_err("non-record handshake payload must reject");
        runner.join().expect("runner thread");
        assert_eq!(
            rejection.code,
            RunnerChannelRejectionCode::SessionEvidenceInvalid
        );
    }

    #[test]
    fn runner_channel_admission_carrier_failure_is_distinguishable() {
        let rejection =
            admission_signed_frame_from_carrier(&json!({}), &json!({}), "ExecutorEpochAdmission")
                .expect_err("missing carrier bytes must reject");
        assert_eq!(
            rejection.code,
            RunnerChannelRejectionCode::AdmissionCarrierInvalid
        );
    }

    #[test]
    fn runner_channel_missing_admission_evidence_is_distinguishable() {
        let rejection = assemble_admission_records(AdmissionEvidenceFrames::default(), &[])
            .expect_err("missing acceptance evidence must reject");
        assert_eq!(
            rejection.code,
            RunnerChannelRejectionCode::AdmissionEvidenceMissing
        );
    }

    #[test]
    fn runner_channel_invalid_admission_evidence_is_distinguishable() {
        let rejection = decode_admission_record_wrapper(&json!({}), "invalid")
            .expect_err("invalid record wrapper must reject");
        assert_eq!(
            rejection.code,
            RunnerChannelRejectionCode::AdmissionEvidenceInvalid
        );
    }

    #[test]
    fn runner_channel_admission_disagreement_is_distinguishable() {
        let carrier =
            admission_post_append_carrier("ExecutorEpochAdmission", &json!({"recipe": "signed"}));
        let rejection = admission_signed_frame_from_carrier(
            &carrier,
            &json!({"recipe": "wire"}),
            "ExecutorEpochAdmission",
        )
        .expect_err("wire and signed recipes must not be reconciled");
        assert_eq!(
            rejection.code,
            RunnerChannelRejectionCode::AdmissionRecordDisagreement
        );
    }

    #[test]
    fn runner_channel_rejection_code_emitter_audit_is_complete() {
        use RunnerChannelRejectionCode as Code;
        const ALL_CODES: [Code; 8] = [
            Code::ChallengeSend,
            Code::FrameReceive,
            Code::FramePayloadInvalid,
            Code::SessionEvidenceInvalid,
            Code::AdmissionCarrierInvalid,
            Code::AdmissionEvidenceMissing,
            Code::AdmissionEvidenceInvalid,
            Code::AdmissionRecordDisagreement,
        ];
        let source = include_str!("sidecar_authority.rs");
        for code in ALL_CODES {
            let name = format!("{code:?}");
            assert!(
                source.matches(&name).count() >= 2,
                "declared runner-channel rejection {name} has no production emitter"
            );
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod local_observation_tests {
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::super::{
        ActiveCampaignMarkerV1SchemaAttestation, MarkerAdmissionSignerKey, MarkerCampaignCaKey,
        StrictExactJsonV2Attestation, VerifiedLocalActiveCampaignMarker,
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
            // This marker has no bytes, so it names no keys; the code under test never reads them.
            campaign_ca: MarkerCampaignCaKey {
                spki_der_base64: String::new(),
                spki_sha256: String::new(),
            },
            admission_signer: MarkerAdmissionSignerKey {
                key_id: String::new(),
                spki_der_base64: String::new(),
                spki_sha256: String::new(),
            },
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
