use std::error::Error;
use std::fmt::{Display, Formatter};
use std::sync::OnceLock;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::Value;
use sha2::{Digest, Sha256};

#[cfg(target_os = "linux")]
use crate::WireError;
use crate::aimock_v3::{StoreAppendReceipt, V3CapClass};

pub const RUNNER_AUTHORITY_SOCKET: &str = "/run/cortexkit-chaos/runner-authority.sock";
pub const BUN_AUTHORITY_DIRECTORY: &str = "/run/cortexkit/chaos-aimock";
pub const BUN_AUTHORITY_SOCKET: &str = "/run/cortexkit/chaos-aimock/authority.sock";
pub const AUTHORITY_PROBE_SOCKET: &str = "/run/cortexkit/chaos-aimock/authority-probe.sock";
pub const SIDECAR_UID: u32 = 65_532;
pub const SIDECAR_GID: u32 = 65_532;
pub const BUN_UID: u32 = 65_531;
pub const BUN_GID: u32 = 65_531;
pub const AUTHORITY_DIRECTORY_BIRTH_MODE: u32 = 0o2750;
pub const AUTHORITY_DIRECTORY_STEADY_MODE: u32 = 0o750;
pub const AUTHORITY_SOCKET_MODE: u32 = 0o660;
pub const SIDECAR_UMASK: u32 = 0o117;
pub const FRAME_PREFIX_BYTES: usize = 8;
pub const CONNECTION_BUFFER_LIMIT: usize = 16 * 1024 * 1024;
pub const READ_PROGRESS_DEADLINE_SECONDS: u64 = 5;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const BOOTSTRAP_V2_CATALOG_JSON: &str = include_str!("../aimock-bootstrap-v2-schema-catalog.json");
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const BOOTSTRAP_V2_FRAME_PAYLOAD_LIMIT: usize = 2 * 1024 * 1024;
const BOOTSTRAP_V2_AGGREGATE_CONNECTION_LIMIT: usize = 24 * 1024 * 1024;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const BOOTSTRAP_V2_FRAME_METADATA_LIMIT: usize = 971;
const BOOTSTRAP_V2_CHALLENGE_PAYLOAD_LIMIT: usize = 32 * 1024;
// Non-Linux only: the accounting that reads these bounds is reachable on macOS solely from the
// test-only channel, so a non-test macOS lib build has no consumer. Scoped with cfg_attr rather
// than a bare allow deliberately -- on Linux, where the code actually runs, dead-code detection
// for these stays LIVE, so a bound that stopped being enforced would still be caught.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const BOOTSTRAP_V2_MIN_CONNECTION_INBOUND_FRAMES: usize = 46;
// Bootstrap-inbound by derivation, not connection-inbound by scope: regate L582 derives this
// bound term by term from bootstrap artifacts only (epoch frames, the accepted handshake response
// and its post-append carrier, an optional recovered predecessor). The name and the derivation
// agree today only because this channel ends at its terminal manifest and rejects successors, so
// post-bootstrap lifecycle frames never reach it. They are outside this bound and must not be
// counted against it.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const BOOTSTRAP_V2_MAX_CONNECTION_INBOUND_FRAMES: usize = 71;
const BOOTSTRAP_V2_PREDECESSOR_FRAME_KIND: &str = "PredecessorCarrier";
const BOOTSTRAP_V2_POST_APPEND_ACCEPTANCE_FRAME_KIND: &str = "PostAppendAcceptanceCarrier";
const BOOTSTRAP_V2_POST_APPEND_REFUSAL_FRAME_KIND: &str = "PostAppendRefusalCarrier";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BootstrapV2ReplayMode {
    Genesis,
    Retained,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerCredentials {
    uid: u32,
    gid: u32,
}

impl PeerCredentials {
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn for_test(uid: u32, gid: u32) -> Self {
        Self { uid, gid }
    }

    pub fn uid(self) -> u32 {
        self.uid
    }

    pub fn gid(self) -> u32 {
        self.gid
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportError {
    UnsupportedPlatform,
    ProcessHardening,
    MultithreadedProcess,
    DiagnosticDescriptorPolicy,
    UnexpectedInheritedDescriptor,
    SocketPolicy,
    SocketCleanupQuarantine,
    PeerCredentialPolicy,
    CapabilityConsumed,
    Io,
    /// The raw errno from accepting on a listener, before any peer is admitted.
    AcceptIo(i32),
    ReadDeadline,
    AncillaryData,
    InvalidFrameLength,
    AggregateBufferLimit,
    TruncatedFrame,
    InvalidCanonicalJson,
    RequestId,
    RequestSequence,
    AuthenticationState,
    ResponseBinding,
    ExactParserRejected,
    ConnectionClosed,
}

impl Display for TransportError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::UnsupportedPlatform => "Linux transport is unavailable",
            Self::ProcessHardening => "process hardening failed",
            Self::MultithreadedProcess => "process entry is not single-threaded",
            Self::DiagnosticDescriptorPolicy => "diagnostic descriptor policy failed",
            Self::UnexpectedInheritedDescriptor => "unexpected inherited descriptor",
            Self::SocketPolicy => "Unix socket policy failed",
            Self::SocketCleanupQuarantine => "Unix socket cleanup requires quarantine",
            Self::PeerCredentialPolicy => "Unix peer credential policy failed",
            Self::CapabilityConsumed => "process capability was already consumed",
            Self::Io => "Unix transport I/O failed",
            Self::AcceptIo(_) => "Unix listener accept failed",
            Self::ReadDeadline => "Unix transport progress deadline expired",
            Self::AncillaryData => "Unix transport ancillary data rejected",
            Self::InvalidFrameLength => "Unix frame length rejected",
            Self::AggregateBufferLimit => "Unix connection buffer limit exceeded",
            Self::TruncatedFrame => "Unix frame was truncated",
            Self::InvalidCanonicalJson => "Unix frame is not canonical JSON",
            Self::RequestId => "Unix request ID rejected",
            Self::RequestSequence => "Unix request sequence rejected",
            Self::AuthenticationState => "Unix authentication state rejected",
            Self::ResponseBinding => "Unix response binding rejected",
            Self::ExactParserRejected => "Unix frame exact parser rejected the frame",
            Self::ConnectionClosed => "Unix transport is closed",
        })
    }
}

impl Error for TransportError {}

/// Process-entry authority is owned and cannot be duplicated.
///
/// ```compile_fail
/// use chaos_wire::aimock_v3_transport::harden_process_entry;
/// let hardened = harden_process_entry().unwrap();
/// let _duplicate = hardened.clone();
/// ```
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct HardenedProcess {
    runner_channel_available: bool,
    bun_listener_available: bool,
    probe_listener_available: bool,
    stale_cleanup_available: bool,
}

impl HardenedProcess {
    fn consume_runner_channel(&mut self) -> Result<(), TransportError> {
        if !self.runner_channel_available {
            return Err(TransportError::CapabilityConsumed);
        }
        self.runner_channel_available = false;
        Ok(())
    }

    fn consume_bun_listener(&mut self) -> Result<(), TransportError> {
        if !self.bun_listener_available {
            return Err(TransportError::CapabilityConsumed);
        }
        self.bun_listener_available = false;
        Ok(())
    }

    fn consume_probe_listener(&mut self) -> Result<(), TransportError> {
        if !self.probe_listener_available {
            return Err(TransportError::CapabilityConsumed);
        }
        self.probe_listener_available = false;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn consume_stale_cleanup(&mut self) -> Result<(), TransportError> {
        if !self.stale_cleanup_available {
            return Err(TransportError::CapabilityConsumed);
        }
        self.stale_cleanup_available = false;
        Ok(())
    }
}

/// Only code that has verified this process is authorized to open the authenticated transport may construct this token.
///
/// ```compile_fail
/// use chaos_wire::aimock_v3_transport::VerifiedTransportSession;
/// let _unverified = VerifiedTransportSession {};
/// ```
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct VerifiedTransportSession {
    authority_session_id: [u8; 32],
    receiver_enrollment_digest: [u8; 32],
    process_activation_digest: [u8; 32],
    freshness_head_digest: [u8; 32],
    admission_head_digest: [u8; 32],
    volume_enrollment_head_digest: [u8; 32],
    expected_peer: PeerCredentials,
}

#[allow(dead_code)]
#[derive(Clone, Copy)]
enum StaleSocketName {
    Pending,
    Authority,
    ProbePending,
    Probe,
}

/// Construction requires verified directory and socket identities plus the fixed socket name, so cleanup cannot target a different node.
///
/// ```compile_fail
/// use chaos_wire::aimock_v3_transport::VerifiedStaleSocketCleanup;
/// let _unverified = VerifiedStaleSocketCleanup {};
/// ```
///
/// ```compile_fail
/// use chaos_wire::aimock_v3_transport::VerifiedStaleSocketCleanup;
/// fn require_clone<T: Clone>() {}
/// require_clone::<VerifiedStaleSocketCleanup>();
/// ```
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct VerifiedStaleSocketCleanup {
    old_receiver_enrollment_digest: [u8; 32],
    old_process_activation_digest: [u8; 32],
    old_sidecar_death_proof_digest: [u8; 32],
    old_sidecar_identity_digest: [u8; 32],
    receiver_supersession_digest: [u8; 32],
    receiver_supersession_receipt: StoreAppendReceipt,
    new_process_activation_digest: [u8; 32],
    authority_ready_digest: [u8; 32],
    authority_ready_receipt: StoreAppendReceipt,
    directory_device: u64,
    directory_inode: u64,
    socket_device: u64,
    socket_inode: u64,
    name: StaleSocketName,
}

pub fn harden_process_entry() -> Result<HardenedProcess, TransportError> {
    platform::harden_process_entry()?;
    Ok(HardenedProcess {
        runner_channel_available: true,
        bun_listener_available: true,
        probe_listener_available: true,
        stale_cleanup_available: true,
    })
}

#[cfg(target_os = "linux")]
pub(crate) use platform::BootstrapV2FrameChannel;
#[cfg(target_os = "linux")]
pub(crate) use platform::PreSessionBunConnection;
#[cfg(target_os = "linux")]
pub(crate) use platform::SecureProbeListener;
#[cfg(target_os = "linux")]
pub use platform::{AuthenticatedUnixSession, SecureBunListener, UnixFrameTransport};

#[cfg(target_os = "linux")]
pub fn connect_runner_channel(
    hardened: &mut HardenedProcess,
) -> Result<UnixFrameTransport, TransportError> {
    hardened.consume_runner_channel()?;
    platform::connect_runner_channel()
}

#[cfg(target_os = "linux")]
pub fn bind_bun_authority_socket(
    hardened: &mut HardenedProcess,
) -> Result<SecureBunListener, TransportError> {
    hardened.consume_bun_listener()?;
    platform::bind_bun_authority_socket()
}

#[cfg(target_os = "linux")]
pub(crate) fn bind_authority_probe_socket(
    hardened: &mut HardenedProcess,
) -> Result<SecureProbeListener, TransportError> {
    hardened.consume_probe_listener()?;
    platform::bind_authority_probe_socket()
}

#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub(crate) fn cleanup_verified_stale_bun_socket(
    hardened: &mut HardenedProcess,
    verified: VerifiedStaleSocketCleanup,
) -> Result<(), TransportError> {
    hardened.consume_stale_cleanup()?;
    platform::cleanup_verified_stale_bun_socket(verified)
}

#[cfg(not(target_os = "linux"))]
pub struct UnixFrameTransport {
    _private: (),
}

#[cfg(not(target_os = "linux"))]
pub struct AuthenticatedUnixSession {
    _private: (),
}

/// Owns the established runner stream after bootstrap has reached its accepting terminal state.
pub(crate) struct PostBootstrapRunnerChannel {
    #[cfg(target_os = "linux")]
    transport: UnixFrameTransport,
    #[cfg(all(not(target_os = "linux"), test))]
    stream: std::os::unix::net::UnixStream,
    #[cfg(all(not(target_os = "linux"), not(test)))]
    _private: (),
}

impl PostBootstrapRunnerChannel {
    #[cfg(target_os = "linux")]
    pub(crate) fn shutdown_handle(&self) -> Result<std::os::unix::net::UnixStream, TransportError> {
        self.transport.shutdown_handle()
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn from_test_stream(
        stream: std::os::unix::net::UnixStream,
    ) -> Result<Self, TransportError> {
        Ok(Self {
            transport: platform::test_transport_from_stream(stream)?,
        })
    }

    #[cfg(all(test, not(target_os = "linux")))]
    pub(crate) fn from_test_stream(stream: std::os::unix::net::UnixStream) -> Self {
        Self { stream }
    }

    // The retained post-bootstrap channel carries the open-ended lifecycle stream, whose liveness
    // is CONNECTION liveness: a runner with nothing to say is alive. Idle-tolerant receive is
    // therefore the correct default here, and the bootstrap channel keeps its progress deadline.
    #[cfg(target_os = "linux")]
    pub(crate) fn receive_frame(&mut self) -> Result<Vec<u8>, TransportError> {
        self.transport
            .receive_frame_tolerating_idle(V3CapClass::LifecycleRecoveryFrame)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn send_frame(&mut self, canonical_json: &[u8]) -> Result<(), TransportError> {
        self.transport
            .send_frame(V3CapClass::LifecycleRecoveryFrame, canonical_json)
    }

    #[cfg(all(not(target_os = "linux"), test))]
    pub(crate) fn receive_frame(&mut self) -> Result<Vec<u8>, TransportError> {
        use std::io::Read;

        let mut prefix = [0_u8; FRAME_PREFIX_BYTES];
        self.stream
            .read_exact(&mut prefix)
            .map_err(|_| TransportError::TruncatedFrame)?;
        let declared = usize::try_from(u64::from_be_bytes(prefix))
            .map_err(|_| TransportError::InvalidFrameLength)?;
        if declared == 0 || declared > V3CapClass::LifecycleRecoveryFrame.inclusive_limit() {
            return Err(TransportError::InvalidFrameLength);
        }
        let mut frame = vec![0_u8; declared];
        self.stream
            .read_exact(&mut frame)
            .map_err(|_| TransportError::TruncatedFrame)?;
        let canonical = crate::aimock_v3::canonicalize_v3_bytes(&frame)
            .map_err(|_| TransportError::InvalidCanonicalJson)?;
        if canonical != frame {
            return Err(TransportError::InvalidCanonicalJson);
        }
        Ok(frame)
    }

    #[cfg(all(not(target_os = "linux"), test))]
    pub(crate) fn send_frame(&mut self, canonical_json: &[u8]) -> Result<(), TransportError> {
        use std::io::Write;

        if canonical_json.is_empty()
            || canonical_json.len() > V3CapClass::LifecycleRecoveryFrame.inclusive_limit()
        {
            return Err(TransportError::InvalidFrameLength);
        }
        let canonical = crate::aimock_v3::canonicalize_v3_bytes(canonical_json)
            .map_err(|_| TransportError::InvalidCanonicalJson)?;
        if canonical != canonical_json {
            return Err(TransportError::InvalidCanonicalJson);
        }
        self.stream
            .write_all(&(canonical_json.len() as u64).to_be_bytes())
            .and_then(|()| self.stream.write_all(canonical_json))
            .map_err(|_| TransportError::Io)
    }

    #[cfg(all(not(target_os = "linux"), not(test)))]
    pub(crate) fn receive_frame(&mut self) -> Result<Vec<u8>, TransportError> {
        Err(TransportError::UnsupportedPlatform)
    }

    #[cfg(all(not(target_os = "linux"), not(test)))]
    pub(crate) fn send_frame(&mut self, _canonical_json: &[u8]) -> Result<(), TransportError> {
        Err(TransportError::UnsupportedPlatform)
    }
}

#[cfg(all(not(target_os = "linux"), not(test)))]
#[allow(dead_code)]
pub(crate) struct BootstrapV2FrameChannel {
    _transport: UnixFrameTransport,
    _replay_mode: BootstrapV2ReplayMode,
}

#[cfg(all(not(target_os = "linux"), not(test)))]
#[allow(dead_code)]
impl BootstrapV2FrameChannel {
    pub(crate) fn new(transport: UnixFrameTransport, replay_mode: BootstrapV2ReplayMode) -> Self {
        Self {
            _transport: transport,
            _replay_mode: replay_mode,
        }
    }

    pub(crate) fn send_challenge(
        &mut self,
        _canonical_challenge: &[u8],
    ) -> Result<(), BootstrapV2TransportRejection> {
        Err(bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::TransportFailure,
            TransportError::UnsupportedPlatform.to_string(),
        ))
    }

    pub(crate) fn receive_frame(
        &mut self,
    ) -> Result<(Vec<u8>, BootstrapV2FrameDispatch), BootstrapV2TransportRejection> {
        Err(bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::TransportFailure,
            TransportError::UnsupportedPlatform.to_string(),
        ))
    }

    pub(crate) fn into_post_bootstrap(
        self,
    ) -> Result<PostBootstrapRunnerChannel, BootstrapV2TransportRejection> {
        Err(bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::LifecycleTransportBeforeComplete,
            "post-bootstrap runner transport is unavailable on this platform",
        ))
    }
}

#[cfg(all(not(target_os = "linux"), test))]
#[allow(dead_code)]
pub(crate) struct BootstrapV2FrameChannel {
    stream: std::os::unix::net::UnixStream,
    accounting: BootstrapV2ConnectionAccounting,
}

#[cfg(all(not(target_os = "linux"), test))]
#[allow(dead_code)]
impl BootstrapV2FrameChannel {
    pub(crate) fn new(_transport: UnixFrameTransport, replay_mode: BootstrapV2ReplayMode) -> Self {
        let (stream, _peer) = std::os::unix::net::UnixStream::pair()
            .expect("test-only bootstrap-v2 channel socketpair");
        Self {
            stream,
            accounting: BootstrapV2ConnectionAccounting::new(replay_mode),
        }
    }

    pub(crate) fn from_test_stream(
        stream: std::os::unix::net::UnixStream,
        replay_mode: BootstrapV2ReplayMode,
    ) -> Self {
        Self {
            stream,
            accounting: BootstrapV2ConnectionAccounting::new(replay_mode),
        }
    }

    fn from_test_stream_at_state(
        stream: std::os::unix::net::UnixStream,
        state: BootstrapV2ConnectionState,
    ) -> Self {
        let mut accounting = BootstrapV2ConnectionAccounting::new(BootstrapV2ReplayMode::Genesis);
        accounting.state = state;
        Self { stream, accounting }
    }

    pub(crate) fn send_challenge(
        &mut self,
        canonical_challenge: &[u8],
    ) -> Result<(), BootstrapV2TransportRejection> {
        use std::io::Write;

        validate_bootstrap_v2_challenge(canonical_challenge, self.accounting.replay_mode)?;
        self.accounting
            .ensure_challenge(canonical_challenge.len())?;
        self.stream
            .write_all(&(canonical_challenge.len() as u64).to_be_bytes())
            .and_then(|()| self.stream.write_all(canonical_challenge))
            .map_err(|error| {
                bootstrap_v2_transport_rejection(
                    BootstrapV2TransportRejectionCode::TransportFailure,
                    error.to_string(),
                )
            })?;
        self.accounting.record_challenge(canonical_challenge.len())
    }

    pub(crate) fn receive_frame(
        &mut self,
    ) -> Result<(Vec<u8>, BootstrapV2FrameDispatch), BootstrapV2TransportRejection> {
        use std::io::Read;

        self.accounting.ensure_receive_allowed()?;
        let mut prefix = [0_u8; FRAME_PREFIX_BYTES];
        self.stream.read_exact(&mut prefix).map_err(|error| {
            bootstrap_v2_transport_rejection(
                BootstrapV2TransportRejectionCode::TransportFailure,
                error.to_string(),
            )
        })?;
        let payload_length = usize::try_from(u64::from_be_bytes(prefix)).map_err(|_| {
            bootstrap_v2_transport_rejection(
                BootstrapV2TransportRejectionCode::RawFrameLimitExceeded,
                "bootstrap-v2 test frame length exceeds usize",
            )
        })?;
        enforce_bootstrap_v2_raw_frame_limit(payload_length)?;
        self.accounting.budget.ensure_payload_fits(payload_length)?;
        let mut frame = vec![0_u8; payload_length];
        self.stream.read_exact(&mut frame).map_err(|error| {
            bootstrap_v2_transport_rejection(
                BootstrapV2TransportRejectionCode::TransportFailure,
                error.to_string(),
            )
        })?;
        let dispatch = inspect_bootstrap_v2_frame(&frame)?;
        self.accounting
            .record_inbound_frame(dispatch.ingress_kind, frame.len())?;
        Ok((frame, dispatch))
    }

    pub(crate) fn into_post_bootstrap(
        self,
    ) -> Result<PostBootstrapRunnerChannel, BootstrapV2TransportRejection> {
        if !bootstrap_v2_lifecycle_transport_available(self.accounting.state) {
            return Err(bootstrap_v2_transport_rejection(
                BootstrapV2TransportRejectionCode::LifecycleTransportBeforeComplete,
                "post-bootstrap runner transport requires an accepted Complete state",
            ));
        }
        Ok(PostBootstrapRunnerChannel {
            stream: self.stream,
        })
    }
}

#[cfg(not(target_os = "linux"))]
pub struct SecureBunListener {
    _private: (),
}

#[cfg(not(target_os = "linux"))]
pub(crate) struct SecureProbeListener {
    _private: (),
}

#[cfg(not(target_os = "linux"))]
pub fn connect_runner_channel(
    hardened: &mut HardenedProcess,
) -> Result<UnixFrameTransport, TransportError> {
    hardened.consume_runner_channel()?;
    Err(TransportError::UnsupportedPlatform)
}

#[cfg(not(target_os = "linux"))]
pub fn bind_bun_authority_socket(
    hardened: &mut HardenedProcess,
) -> Result<SecureBunListener, TransportError> {
    hardened.consume_bun_listener()?;
    Err(TransportError::UnsupportedPlatform)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn bind_authority_probe_socket(
    hardened: &mut HardenedProcess,
) -> Result<SecureProbeListener, TransportError> {
    hardened.consume_probe_listener()?;
    Err(TransportError::UnsupportedPlatform)
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BootstrapV2TransportRejectionCode {
    TransportFailure,
    CatalogUnavailable,
    InvalidChallengeFrame,
    RawFrameLimitExceeded,
    AggregateConnectionLimitExceeded,
    InvalidFrameEnvelope,
    FrameMetadataLimitExceeded,
    UnknownFrameDispatch,
    DecodedLengthMismatch,
    PayloadDigestMismatch,
    FramePayloadLimitExceeded,
    UnexpectedHandshakeFrame,
    UnexpectedEpochFrame,
    FrameCountBelowMinimum,
    FrameCountAboveMaximum,
    SuccessorFrame,
    LifecycleTransportBeforeComplete,
}

#[allow(dead_code)]
#[derive(Debug)]
pub(crate) struct BootstrapV2TransportRejection {
    pub(crate) code: BootstrapV2TransportRejectionCode,
    pub(crate) detail: String,
}

fn bootstrap_v2_transport_rejection(
    code: BootstrapV2TransportRejectionCode,
    detail: impl Into<String>,
) -> BootstrapV2TransportRejection {
    BootstrapV2TransportRejection {
        code,
        detail: detail.into(),
    }
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BootstrapV2PredecessorArm {
    Accepted,
    Refused,
}

impl BootstrapV2PredecessorArm {
    fn from_catalog_frame_kind(frame_kind: &str) -> Option<Self> {
        match frame_kind {
            "ChallengeAccepted" => Some(Self::Accepted),
            "ChallengeRefused" => Some(Self::Refused),
            _ => None,
        }
    }
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BootstrapV2IngressKind {
    Predecessor(BootstrapV2PredecessorArm),
    ChallengeAccepted,
    ChallengeRefused,
    PostAppendAcceptanceCarrier,
    PostAppendRefusalCarrier,
    AdmissionAppend,
    EpochFrame,
    EpochManifest,
}

#[allow(dead_code)]
#[derive(Debug)]
pub(crate) struct BootstrapV2FrameDispatch {
    pub(crate) ingress_kind: BootstrapV2IngressKind,
    pub(crate) frame_kind: String,
    pub(crate) payload_bytes: Vec<u8>,
    registration_id: String,
    decoded_payload_limit: usize,
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BootstrapV2ConnectionState {
    AwaitingChallenge,
    AwaitingHandshakeResponse,
    AwaitingAcceptanceCarrier,
    AwaitingRefusalCarrier,
    ReceivingEpoch,
    AwaitingAdmissionCarrier,
    Refused,
    Complete,
}

#[allow(dead_code)]
#[derive(Debug)]
struct BootstrapV2ConnectionBudget {
    wire_bytes: usize,
}

#[allow(dead_code)]
impl BootstrapV2ConnectionBudget {
    fn new() -> Self {
        Self { wire_bytes: 0 }
    }

    fn remaining_wire_bytes(&self) -> usize {
        BOOTSTRAP_V2_AGGREGATE_CONNECTION_LIMIT - self.wire_bytes
    }

    fn ensure_payload_fits(
        &self,
        payload_bytes: usize,
    ) -> Result<(), BootstrapV2TransportRejection> {
        let wire_bytes = payload_bytes
            .checked_add(FRAME_PREFIX_BYTES)
            .ok_or_else(|| {
                bootstrap_v2_transport_rejection(
                    BootstrapV2TransportRejectionCode::AggregateConnectionLimitExceeded,
                    "bootstrap-v2 frame wire length overflowed usize",
                )
            })?;
        let aggregate = self.wire_bytes.checked_add(wire_bytes).ok_or_else(|| {
            bootstrap_v2_transport_rejection(
                BootstrapV2TransportRejectionCode::AggregateConnectionLimitExceeded,
                "bootstrap-v2 connection wire length overflowed usize",
            )
        })?;
        if aggregate > BOOTSTRAP_V2_AGGREGATE_CONNECTION_LIMIT {
            return Err(bootstrap_v2_transport_rejection(
                BootstrapV2TransportRejectionCode::AggregateConnectionLimitExceeded,
                format!(
                    "bootstrap-v2 connection wire total {aggregate} exceeds {BOOTSTRAP_V2_AGGREGATE_CONNECTION_LIMIT}"
                ),
            ));
        }
        Ok(())
    }

    fn admit_payload(&mut self, payload_bytes: usize) -> Result<(), BootstrapV2TransportRejection> {
        self.ensure_payload_fits(payload_bytes)?;
        self.wire_bytes += FRAME_PREFIX_BYTES + payload_bytes;
        Ok(())
    }
}

/// Owns bootstrap-v2 connection accounting without changing the v1 transport budget or frame caps.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug)]
struct BootstrapV2ConnectionAccounting {
    budget: BootstrapV2ConnectionBudget,
    state: BootstrapV2ConnectionState,
    replay_mode: BootstrapV2ReplayMode,
    predecessor_seen: bool,
    inbound_frame_count: usize,
}

#[allow(dead_code)]
fn bootstrap_v2_lifecycle_transport_available(state: BootstrapV2ConnectionState) -> bool {
    state == BootstrapV2ConnectionState::Complete
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl BootstrapV2ConnectionAccounting {
    fn new(replay_mode: BootstrapV2ReplayMode) -> Self {
        Self {
            budget: BootstrapV2ConnectionBudget::new(),
            state: BootstrapV2ConnectionState::AwaitingChallenge,
            replay_mode,
            predecessor_seen: false,
            inbound_frame_count: 0,
        }
    }

    fn ensure_challenge(&self, payload_bytes: usize) -> Result<(), BootstrapV2TransportRejection> {
        if self.state != BootstrapV2ConnectionState::AwaitingChallenge {
            return Err(bootstrap_v2_transport_rejection(
                BootstrapV2TransportRejectionCode::InvalidChallengeFrame,
                "bootstrap-v2 permits exactly one outbound challenge",
            ));
        }
        enforce_bootstrap_v2_challenge_limit(payload_bytes)?;
        self.budget.ensure_payload_fits(payload_bytes)
    }

    fn record_challenge(
        &mut self,
        payload_bytes: usize,
    ) -> Result<(), BootstrapV2TransportRejection> {
        self.ensure_challenge(payload_bytes)?;
        self.budget.admit_payload(payload_bytes)?;
        self.state = BootstrapV2ConnectionState::AwaitingHandshakeResponse;
        Ok(())
    }

    fn ensure_receive_allowed(&self) -> Result<(), BootstrapV2TransportRejection> {
        match self.state {
            BootstrapV2ConnectionState::Refused | BootstrapV2ConnectionState::Complete => {
                Err(bootstrap_v2_transport_rejection(
                    BootstrapV2TransportRejectionCode::SuccessorFrame,
                    "bootstrap-v2 received a frame after its terminal frame",
                ))
            }
            _ => Ok(()),
        }
    }

    fn ensure_inbound_frame(
        &self,
        ingress_kind: BootstrapV2IngressKind,
        frame_payload_bytes: usize,
    ) -> Result<(), BootstrapV2TransportRejection> {
        self.ensure_receive_allowed()?;
        self.budget.ensure_payload_fits(frame_payload_bytes)?;
        match self.state {
            BootstrapV2ConnectionState::AwaitingChallenge => Err(bootstrap_v2_transport_rejection(
                BootstrapV2TransportRejectionCode::UnexpectedHandshakeFrame,
                "bootstrap-v2 received a response before sending its challenge",
            )),
            BootstrapV2ConnectionState::AwaitingHandshakeResponse => match ingress_kind {
                BootstrapV2IngressKind::Predecessor(_) => {
                    // This check belongs at the protocol boundary rather than in the sidecar caller:
                    // a genesis channel must fail closed even when its own caller is confused.
                    if self.replay_mode != BootstrapV2ReplayMode::Retained {
                        return Err(bootstrap_v2_transport_rejection(
                            BootstrapV2TransportRejectionCode::UnexpectedHandshakeFrame,
                            "bootstrap-v2 genesis connection cannot carry a predecessor",
                        ));
                    }
                    if self.predecessor_seen {
                        return Err(bootstrap_v2_transport_rejection(
                            BootstrapV2TransportRejectionCode::UnexpectedHandshakeFrame,
                            "bootstrap-v2 permits at most one predecessor carrier",
                        ));
                    }
                    Ok(())
                }
                BootstrapV2IngressKind::ChallengeAccepted
                | BootstrapV2IngressKind::ChallengeRefused => Ok(()),
                BootstrapV2IngressKind::PostAppendAcceptanceCarrier
                | BootstrapV2IngressKind::PostAppendRefusalCarrier
                | BootstrapV2IngressKind::AdmissionAppend
                | BootstrapV2IngressKind::EpochFrame
                | BootstrapV2IngressKind::EpochManifest => Err(bootstrap_v2_transport_rejection(
                    BootstrapV2TransportRejectionCode::UnexpectedHandshakeFrame,
                    "bootstrap-v2 handshake did not start with an accepted or refused current recipe",
                )),
            },
            BootstrapV2ConnectionState::AwaitingAcceptanceCarrier => match ingress_kind {
                BootstrapV2IngressKind::PostAppendAcceptanceCarrier => Ok(()),
                _ => Err(bootstrap_v2_transport_rejection(
                    BootstrapV2TransportRejectionCode::UnexpectedHandshakeFrame,
                    "bootstrap-v2 accepted recipe was not followed by its post-append carrier",
                )),
            },
            BootstrapV2ConnectionState::AwaitingRefusalCarrier => match ingress_kind {
                BootstrapV2IngressKind::PostAppendRefusalCarrier => Ok(()),
                _ => Err(bootstrap_v2_transport_rejection(
                    BootstrapV2TransportRejectionCode::UnexpectedHandshakeFrame,
                    "bootstrap-v2 refused recipe was not followed by its terminal post-append carrier",
                )),
            },
            BootstrapV2ConnectionState::ReceivingEpoch => match ingress_kind {
                // Keeping predecessor and current carriers as separate kinds makes a second current
                // acceptance unconditionally illegal instead of relying on frame position or count.
                BootstrapV2IngressKind::Predecessor(_)
                | BootstrapV2IngressKind::ChallengeAccepted
                | BootstrapV2IngressKind::ChallengeRefused
                | BootstrapV2IngressKind::PostAppendAcceptanceCarrier
                | BootstrapV2IngressKind::PostAppendRefusalCarrier => {
                    Err(bootstrap_v2_transport_rejection(
                        BootstrapV2TransportRejectionCode::UnexpectedEpochFrame,
                        "bootstrap-v2 handshake or unrequested post-append carrier appeared inside the epoch stream",
                    ))
                }
                BootstrapV2IngressKind::AdmissionAppend | BootstrapV2IngressKind::EpochFrame => {
                    let next = self.inbound_frame_count.checked_add(1).ok_or_else(|| {
                        bootstrap_v2_transport_rejection(
                            BootstrapV2TransportRejectionCode::FrameCountAboveMaximum,
                            "bootstrap-v2 inbound frame count overflowed usize",
                        )
                    })?;
                    // A nonterminal frame in slot 71 would force the terminal manifest outside the
                    // inclusive 46..=71 connection-inbound range.
                    if next >= BOOTSTRAP_V2_MAX_CONNECTION_INBOUND_FRAMES {
                        return Err(bootstrap_v2_transport_rejection(
                            BootstrapV2TransportRejectionCode::FrameCountAboveMaximum,
                            format!(
                                "bootstrap-v2 nonterminal frame at slot {next} leaves no valid terminal slot"
                            ),
                        ));
                    }
                    Ok(())
                }
                BootstrapV2IngressKind::EpochManifest => {
                    let next = self.inbound_frame_count.checked_add(1).ok_or_else(|| {
                        bootstrap_v2_transport_rejection(
                            BootstrapV2TransportRejectionCode::FrameCountAboveMaximum,
                            "bootstrap-v2 inbound frame count overflowed usize",
                        )
                    })?;
                    if next < BOOTSTRAP_V2_MIN_CONNECTION_INBOUND_FRAMES {
                        return Err(bootstrap_v2_transport_rejection(
                            BootstrapV2TransportRejectionCode::FrameCountBelowMinimum,
                            format!(
                                "bootstrap-v2 terminal manifest arrived at slot {next}, below {BOOTSTRAP_V2_MIN_CONNECTION_INBOUND_FRAMES}"
                            ),
                        ));
                    }
                    if next > BOOTSTRAP_V2_MAX_CONNECTION_INBOUND_FRAMES {
                        return Err(bootstrap_v2_transport_rejection(
                            BootstrapV2TransportRejectionCode::FrameCountAboveMaximum,
                            format!(
                                "bootstrap-v2 terminal manifest arrived at slot {next}, above {BOOTSTRAP_V2_MAX_CONNECTION_INBOUND_FRAMES}"
                            ),
                        ));
                    }
                    Ok(())
                }
            },
            BootstrapV2ConnectionState::AwaitingAdmissionCarrier => match ingress_kind {
                BootstrapV2IngressKind::PostAppendAcceptanceCarrier => Ok(()),
                _ => Err(bootstrap_v2_transport_rejection(
                    BootstrapV2TransportRejectionCode::UnexpectedEpochFrame,
                    "bootstrap-v2 admission recipe was not followed by its post-append carrier",
                )),
            },
            BootstrapV2ConnectionState::Refused | BootstrapV2ConnectionState::Complete => {
                Err(bootstrap_v2_transport_rejection(
                    BootstrapV2TransportRejectionCode::SuccessorFrame,
                    "bootstrap-v2 received a successor to its terminal frame",
                ))
            }
        }
    }

    fn record_inbound_frame(
        &mut self,
        ingress_kind: BootstrapV2IngressKind,
        frame_payload_bytes: usize,
    ) -> Result<(), BootstrapV2TransportRejection> {
        self.ensure_inbound_frame(ingress_kind, frame_payload_bytes)?;
        self.budget.admit_payload(frame_payload_bytes)?;
        self.inbound_frame_count += 1;
        match ingress_kind {
            BootstrapV2IngressKind::Predecessor(_) => {
                self.predecessor_seen = true;
            }
            BootstrapV2IngressKind::ChallengeAccepted => {
                self.state = BootstrapV2ConnectionState::AwaitingAcceptanceCarrier;
            }
            BootstrapV2IngressKind::ChallengeRefused => {
                self.state = BootstrapV2ConnectionState::AwaitingRefusalCarrier;
            }
            BootstrapV2IngressKind::PostAppendAcceptanceCarrier => {
                self.state = match self.state {
                    BootstrapV2ConnectionState::AwaitingAcceptanceCarrier
                    | BootstrapV2ConnectionState::AwaitingAdmissionCarrier => {
                        BootstrapV2ConnectionState::ReceivingEpoch
                    }
                    _ => {
                        unreachable!("post-append acceptance carrier was checked before recording")
                    }
                };
            }
            BootstrapV2IngressKind::PostAppendRefusalCarrier => {
                self.state = BootstrapV2ConnectionState::Refused;
            }
            BootstrapV2IngressKind::AdmissionAppend => {
                self.state = BootstrapV2ConnectionState::AwaitingAdmissionCarrier;
            }
            BootstrapV2IngressKind::EpochManifest => {
                self.state = BootstrapV2ConnectionState::Complete;
            }
            BootstrapV2IngressKind::EpochFrame => {}
        }
        Ok(())
    }
}

fn enforce_bootstrap_v2_challenge_limit(
    payload_bytes: usize,
) -> Result<(), BootstrapV2TransportRejection> {
    if payload_bytes == 0 || payload_bytes > BOOTSTRAP_V2_CHALLENGE_PAYLOAD_LIMIT {
        return Err(bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::InvalidChallengeFrame,
            format!(
                "bootstrap-v2 challenge length {payload_bytes} is outside 1..={BOOTSTRAP_V2_CHALLENGE_PAYLOAD_LIMIT}"
            ),
        ));
    }
    Ok(())
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn enforce_bootstrap_v2_raw_frame_limit(
    frame_bytes: usize,
) -> Result<(), BootstrapV2TransportRejection> {
    if frame_bytes == 0 || frame_bytes > BOOTSTRAP_V2_FRAME_PAYLOAD_LIMIT {
        return Err(bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::RawFrameLimitExceeded,
            format!(
                "bootstrap-v2 raw frame length {frame_bytes} is outside 1..={BOOTSTRAP_V2_FRAME_PAYLOAD_LIMIT}"
            ),
        ));
    }
    Ok(())
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn enforce_bootstrap_v2_metadata_limit(
    metadata_bytes: usize,
) -> Result<(), BootstrapV2TransportRejection> {
    if metadata_bytes > BOOTSTRAP_V2_FRAME_METADATA_LIMIT {
        return Err(bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::FrameMetadataLimitExceeded,
            format!(
                "bootstrap-v2 metadata length {metadata_bytes} exceeds {BOOTSTRAP_V2_FRAME_METADATA_LIMIT}"
            ),
        ));
    }
    Ok(())
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn validate_bootstrap_v2_challenge(
    bytes: &[u8],
    replay_mode: BootstrapV2ReplayMode,
) -> Result<(), BootstrapV2TransportRejection> {
    enforce_bootstrap_v2_challenge_limit(bytes.len())?;
    let canonical = crate::aimock_v3::canonicalize_v3_bytes(bytes).map_err(|_| {
        bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::InvalidChallengeFrame,
            "bootstrap-v2 challenge is not JSON",
        )
    })?;
    if canonical != bytes {
        return Err(bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::InvalidChallengeFrame,
            "bootstrap-v2 challenge is not canonical JSON",
        ));
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| {
        bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::InvalidChallengeFrame,
            "bootstrap-v2 challenge JSON could not be decoded",
        )
    })?;
    if value.get("schemaVersion").and_then(Value::as_str)
        != Some("chaos.aimock-sidecar-bootstrap-challenge/v2")
        || value.get("tag").and_then(Value::as_str) != Some("SidecarBootstrapChallenge")
        || value.get("protocolVersion").and_then(Value::as_u64) != Some(2)
    {
        return Err(bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::InvalidChallengeFrame,
            "bootstrap-v2 challenge discriminator fields do not select protocol version 2",
        ));
    }

    // Replay mode was chosen from the retained anchor before this function runs. Check that
    // sessionCheckpoint is null for genesis and non-null for retained without using the challenge
    // value to choose the transport mode.
    let checkpoint_matches_mode = match (replay_mode, value.get("sessionCheckpoint")) {
        (BootstrapV2ReplayMode::Genesis, Some(Value::Null)) => true,
        (BootstrapV2ReplayMode::Retained, Some(checkpoint)) if !checkpoint.is_null() => true,
        _ => false,
    };
    if !checkpoint_matches_mode {
        return Err(bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::InvalidChallengeFrame,
            format!("bootstrap-v2 {replay_mode:?} channel contradicts challenge sessionCheckpoint"),
        ));
    }
    Ok(())
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn bootstrap_v2_catalog() -> Result<&'static Value, BootstrapV2TransportRejection> {
    static CATALOG: OnceLock<Option<Value>> = OnceLock::new();
    CATALOG
        .get_or_init(|| serde_json::from_str(BOOTSTRAP_V2_CATALOG_JSON).ok())
        .as_ref()
        .ok_or_else(|| {
            bootstrap_v2_transport_rejection(
                BootstrapV2TransportRejectionCode::CatalogUnavailable,
                "embedded bootstrap-v2 transport catalog could not be decoded",
            )
        })
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn bootstrap_v2_route_limit(
    frame_kind: &str,
    schema_id: &str,
    encoding: &str,
) -> Result<(String, usize, Option<BootstrapV2PredecessorArm>), BootstrapV2TransportRejection> {
    let catalog = bootstrap_v2_catalog()?;
    let routes = catalog
        .pointer("/catalogRegistrations/dispatchRoutes")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            bootstrap_v2_transport_rejection(
                BootstrapV2TransportRejectionCode::CatalogUnavailable,
                "embedded bootstrap-v2 catalog omits dispatch routes",
            )
        })?;
    let mut matches = routes.iter().filter(|route| {
        let route_frame_kind = route.get("frameKind").and_then(Value::as_str);
        let frame_kind_matches = if frame_kind == BOOTSTRAP_V2_PREDECESSOR_FRAME_KIND {
            route_frame_kind
                .and_then(BootstrapV2PredecessorArm::from_catalog_frame_kind)
                .is_some()
        } else {
            route_frame_kind == Some(frame_kind)
        };
        frame_kind_matches
            && route.get("schemaId").and_then(Value::as_str) == Some(schema_id)
            && route.get("encoding").and_then(Value::as_str) == Some(encoding)
    });
    let route = matches.next().ok_or_else(|| {
        bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::UnknownFrameDispatch,
            format!("unknown bootstrap-v2 dispatch triple {frame_kind}|{schema_id}|{encoding}"),
        )
    })?;
    if matches.next().is_some() {
        return Err(bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::UnknownFrameDispatch,
            format!("ambiguous bootstrap-v2 dispatch triple {frame_kind}|{schema_id}|{encoding}"),
        ));
    }
    let registration_id = route
        .get("registrationId")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            bootstrap_v2_transport_rejection(
                BootstrapV2TransportRejectionCode::CatalogUnavailable,
                "bootstrap-v2 dispatch route omits registrationId",
            )
        })?;
    let registration = catalog
        .pointer("/catalogRegistrations/registrations")
        .and_then(Value::as_array)
        .and_then(|registrations| {
            registrations.iter().find(|registration| {
                registration.get("registrationId").and_then(Value::as_str) == Some(registration_id)
            })
        })
        .ok_or_else(|| {
            bootstrap_v2_transport_rejection(
                BootstrapV2TransportRejectionCode::CatalogUnavailable,
                format!("bootstrap-v2 registration {registration_id} is absent"),
            )
        })?;
    let cap_id = registration
        .get("directCapId")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            bootstrap_v2_transport_rejection(
                BootstrapV2TransportRejectionCode::CatalogUnavailable,
                format!("bootstrap-v2 registration {registration_id} has no direct cap"),
            )
        })?;
    let limit = catalog
        .pointer("/capsCounts/rows")
        .and_then(Value::as_array)
        .and_then(|rows| {
            rows.iter()
                .find(|row| row.get("capId").and_then(Value::as_str) == Some(cap_id))
        })
        .and_then(|row| row.get("inclusiveLimitBytes"))
        .and_then(Value::as_u64)
        .and_then(|limit| usize::try_from(limit).ok())
        .ok_or_else(|| {
            bootstrap_v2_transport_rejection(
                BootstrapV2TransportRejectionCode::CatalogUnavailable,
                format!("bootstrap-v2 cap {cap_id} has no usize byte limit"),
            )
        })?;
    let predecessor_arm = if frame_kind == BOOTSTRAP_V2_PREDECESSOR_FRAME_KIND {
        route
            .get("frameKind")
            .and_then(Value::as_str)
            .and_then(BootstrapV2PredecessorArm::from_catalog_frame_kind)
    } else {
        None
    };
    Ok((registration_id.to_owned(), limit, predecessor_arm))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn inspect_bootstrap_v2_frame(
    frame_bytes: &[u8],
) -> Result<BootstrapV2FrameDispatch, BootstrapV2TransportRejection> {
    enforce_bootstrap_v2_raw_frame_limit(frame_bytes.len())?;
    let canonical = crate::aimock_v3::canonicalize_v3_bytes(frame_bytes).map_err(|_| {
        bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::InvalidFrameEnvelope,
            "bootstrap-v2 frame envelope is not JSON",
        )
    })?;
    if canonical != frame_bytes {
        return Err(bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::InvalidFrameEnvelope,
            "bootstrap-v2 frame envelope is not canonical JSON",
        ));
    }
    let value: Value = serde_json::from_slice(frame_bytes).map_err(|_| {
        bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::InvalidFrameEnvelope,
            "bootstrap-v2 frame envelope could not be decoded",
        )
    })?;
    let object = value.as_object().ok_or_else(|| {
        bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::InvalidFrameEnvelope,
            "bootstrap-v2 frame envelope is not an object",
        )
    })?;
    const FRAME_FIELDS: [&str; 8] = [
        "schemaVersion",
        "tag",
        "frameKind",
        "schemaId",
        "encoding",
        "payloadBase64",
        "decodedLength",
        "payloadSha256",
    ];
    if object.len() != FRAME_FIELDS.len()
        || FRAME_FIELDS
            .iter()
            .any(|field| !object.contains_key(*field))
    {
        return Err(bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::InvalidFrameEnvelope,
            "bootstrap-v2 frame envelope does not have its exact closed field set",
        ));
    }
    if object.get("schemaVersion").and_then(Value::as_str) != Some("chaos.bootstrap-frame/v2")
        || object.get("tag").and_then(Value::as_str) != Some("BootstrapFrame")
    {
        return Err(bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::InvalidFrameEnvelope,
            "bootstrap-v2 frame envelope discriminators are invalid",
        ));
    }
    let frame_kind = object
        .get("frameKind")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            bootstrap_v2_transport_rejection(
                BootstrapV2TransportRejectionCode::InvalidFrameEnvelope,
                "bootstrap-v2 frameKind is not text",
            )
        })?;
    let schema_id = object
        .get("schemaId")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            bootstrap_v2_transport_rejection(
                BootstrapV2TransportRejectionCode::InvalidFrameEnvelope,
                "bootstrap-v2 schemaId is not text",
            )
        })?;
    let encoding = object
        .get("encoding")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            bootstrap_v2_transport_rejection(
                BootstrapV2TransportRejectionCode::InvalidFrameEnvelope,
                "bootstrap-v2 encoding is not text",
            )
        })?;

    let mut metadata = object.clone();
    metadata.remove("payloadBase64");
    enforce_bootstrap_v2_metadata_limit(crate::canonical_value(&Value::Object(metadata)).len())?;

    let payload_base64 = object
        .get("payloadBase64")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            bootstrap_v2_transport_rejection(
                BootstrapV2TransportRejectionCode::InvalidFrameEnvelope,
                "bootstrap-v2 payloadBase64 is not text",
            )
        })?;
    let payload = BASE64.decode(payload_base64).map_err(|_| {
        bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::InvalidFrameEnvelope,
            "bootstrap-v2 payloadBase64 is invalid",
        )
    })?;
    if BASE64.encode(&payload) != payload_base64 {
        return Err(bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::InvalidFrameEnvelope,
            "bootstrap-v2 payloadBase64 is not canonical",
        ));
    }
    let decoded_length = object
        .get("decodedLength")
        .and_then(Value::as_u64)
        .and_then(|length| usize::try_from(length).ok())
        .ok_or_else(|| {
            bootstrap_v2_transport_rejection(
                BootstrapV2TransportRejectionCode::DecodedLengthMismatch,
                "bootstrap-v2 decodedLength is not a usize",
            )
        })?;
    if decoded_length != payload.len() {
        return Err(bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::DecodedLengthMismatch,
            format!(
                "bootstrap-v2 decodedLength {decoded_length} does not equal payload length {}",
                payload.len()
            ),
        ));
    }
    let payload_sha256 = object
        .get("payloadSha256")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            bootstrap_v2_transport_rejection(
                BootstrapV2TransportRejectionCode::PayloadDigestMismatch,
                "bootstrap-v2 payloadSha256 is not text",
            )
        })?;
    let observed_sha256 = hex::encode(Sha256::digest(&payload));
    if payload_sha256 != observed_sha256 {
        return Err(bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::PayloadDigestMismatch,
            "bootstrap-v2 payloadSha256 does not match decoded payload bytes",
        ));
    }

    let (registration_id, decoded_payload_limit, predecessor_arm) =
        bootstrap_v2_route_limit(frame_kind, schema_id, encoding)?;
    if payload.len() > decoded_payload_limit {
        return Err(bootstrap_v2_transport_rejection(
            BootstrapV2TransportRejectionCode::FramePayloadLimitExceeded,
            format!(
                "bootstrap-v2 registration {registration_id} payload length {} exceeds {decoded_payload_limit}",
                payload.len()
            ),
        ));
    }
    let ingress_kind = match (frame_kind, predecessor_arm) {
        (BOOTSTRAP_V2_PREDECESSOR_FRAME_KIND, Some(predecessor_arm)) => {
            BootstrapV2IngressKind::Predecessor(predecessor_arm)
        }
        (BOOTSTRAP_V2_PREDECESSOR_FRAME_KIND, None) => {
            return Err(bootstrap_v2_transport_rejection(
                BootstrapV2TransportRejectionCode::CatalogUnavailable,
                "bootstrap-v2 predecessor route omits its accepted/refused carrier arm",
            ));
        }
        ("ChallengeAccepted", _) => BootstrapV2IngressKind::ChallengeAccepted,
        ("ChallengeRefused", _) => BootstrapV2IngressKind::ChallengeRefused,
        (BOOTSTRAP_V2_POST_APPEND_ACCEPTANCE_FRAME_KIND, _) => {
            BootstrapV2IngressKind::PostAppendAcceptanceCarrier
        }
        (BOOTSTRAP_V2_POST_APPEND_REFUSAL_FRAME_KIND, _) => {
            BootstrapV2IngressKind::PostAppendRefusalCarrier
        }
        ("ExecutorEpochAdmission" | "EadDurableDecision" | "CampaignAdmitted", _) => {
            BootstrapV2IngressKind::AdmissionAppend
        }
        ("BootstrapEpochManifest", _) => BootstrapV2IngressKind::EpochManifest,
        _ => BootstrapV2IngressKind::EpochFrame,
    };
    Ok(BootstrapV2FrameDispatch {
        ingress_kind,
        frame_kind: frame_kind.to_owned(),
        payload_bytes: payload,
        registration_id,
        decoded_payload_limit,
    })
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn frame_limit(class: V3CapClass) -> Result<usize, TransportError> {
    match class {
        V3CapClass::AggregateConnection | V3CapClass::BootstrapEpoch => {
            Err(TransportError::InvalidFrameLength)
        }
        _ => Ok(class.inclusive_limit()),
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn v1_connection_buffer_after(
    buffered_payload: usize,
    payload_bytes: usize,
) -> Result<usize, TransportError> {
    let aggregate = buffered_payload
        .checked_add(payload_bytes)
        .ok_or(TransportError::AggregateBufferLimit)?;
    if aggregate > CONNECTION_BUFFER_LIMIT
        || aggregate > crate::aimock_v3::MAX_AGGREGATE_CONNECTION_BYTES
    {
        return Err(TransportError::AggregateBufferLimit);
    }
    Ok(aggregate)
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::TransportError;

    pub(super) fn harden_process_entry() -> Result<(), TransportError> {
        Err(TransportError::UnsupportedPlatform)
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::collections::BTreeSet;
    use std::ffi::{CStr, CString};
    use std::io;
    use std::mem::{offset_of, size_of, zeroed};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::ptr;
    use std::time::{Duration, Instant};

    use serde_json::Value;

    use super::{
        AUTHORITY_DIRECTORY_BIRTH_MODE, AUTHORITY_DIRECTORY_STEADY_MODE, AUTHORITY_SOCKET_MODE,
        BUN_AUTHORITY_DIRECTORY, BUN_GID, BUN_UID, BootstrapV2ConnectionAccounting,
        BootstrapV2FrameDispatch, BootstrapV2ReplayMode, BootstrapV2TransportRejection,
        BootstrapV2TransportRejectionCode, FRAME_PREFIX_BYTES, PeerCredentials,
        READ_PROGRESS_DEADLINE_SECONDS, RUNNER_AUTHORITY_SOCKET, SIDECAR_GID, SIDECAR_UID,
        SIDECAR_UMASK, StaleSocketName, TransportError, V3CapClass, VerifiedStaleSocketCleanup,
        VerifiedTransportSession, WireError, bootstrap_v2_lifecycle_transport_available,
        bootstrap_v2_transport_rejection, frame_limit, inspect_bootstrap_v2_frame,
        v1_connection_buffer_after, validate_bootstrap_v2_challenge,
    };
    // Only this module's own test submodule reads the v1 cap directly; production code reaches it
    // through v1_connection_buffer_after. An ungated import is an unused-import error in the lib
    // target, and omitting it entirely is E0425 in the test target -- both were observed on Linux.
    #[cfg(test)]
    use super::{BootstrapV2ConnectionState, CONNECTION_BUFFER_LIMIT};
    use crate::aimock_v3::canonicalize_v3_bytes;

    const ANCILLARY_BUFFER_BYTES: usize = 512;

    #[derive(Clone, Copy)]
    struct SocketPolicy {
        directory_uid: u32,
        directory_gid: u32,
        socket_uid: u32,
        socket_gid: u32,
        peer_uid: u32,
        peer_gid: u32,
    }

    impl SocketPolicy {
        const PRODUCTION: Self = Self {
            directory_uid: SIDECAR_UID,
            directory_gid: BUN_GID,
            socket_uid: SIDECAR_UID,
            socket_gid: BUN_GID,
            peer_uid: BUN_UID,
            peer_gid: BUN_GID,
        };

        const PROBE: Self = Self {
            directory_uid: SIDECAR_UID,
            directory_gid: BUN_GID,
            socket_uid: SIDECAR_UID,
            socket_gid: BUN_GID,
            peer_uid: SIDECAR_UID,
            peer_gid: SIDECAR_GID,
        };
    }

    #[derive(Clone, Copy)]
    enum SocketEndpoint {
        BunAuthority,
        AuthorityProbe,
    }

    impl SocketEndpoint {
        fn pending_name(self) -> CString {
            CString::new(match self {
                Self::BunAuthority => "authority.sock.pending",
                Self::AuthorityProbe => "authority-probe.sock.pending",
            })
            .expect("fixed pending socket name contains no NUL")
        }

        fn published_name(self) -> CString {
            CString::new(match self {
                Self::BunAuthority => "authority.sock",
                Self::AuthorityProbe => "authority-probe.sock",
            })
            .expect("fixed published socket name contains no NUL")
        }
    }

    #[derive(Clone, Copy)]
    struct FileIdentity {
        device: u64,
        inode: u64,
    }

    pub struct UnixFrameTransport {
        stream: UnixStream,
        peer: PeerCredentials,
        read_deadline: ProgressDeadline,
        closed: bool,
        buffered_payload: usize,
    }

    /// Dedicated v2 framing owns its 24 MiB wire budget and terminal frame count, while the wrapped
    /// transport continues to apply the unchanged v1 behavior for all generic callers.
    #[allow(dead_code)]
    pub(crate) struct BootstrapV2FrameChannel {
        transport: UnixFrameTransport,
        accounting: BootstrapV2ConnectionAccounting,
    }

    #[allow(dead_code)]
    impl BootstrapV2FrameChannel {
        pub(crate) fn new(
            transport: UnixFrameTransport,
            replay_mode: BootstrapV2ReplayMode,
        ) -> Self {
            Self {
                transport,
                accounting: BootstrapV2ConnectionAccounting::new(replay_mode),
            }
        }

        #[cfg(test)]
        pub(crate) fn from_test_stream(
            stream: UnixStream,
            replay_mode: BootstrapV2ReplayMode,
        ) -> Self {
            Self::new(
                UnixFrameTransport::from_stream(stream).expect("test bootstrap-v2 transport"),
                replay_mode,
            )
        }

        #[cfg(test)]
        pub(super) fn from_test_stream_at_state(
            stream: UnixStream,
            state: BootstrapV2ConnectionState,
        ) -> Self {
            let mut channel = Self::from_test_stream(stream, BootstrapV2ReplayMode::Genesis);
            channel.accounting.state = state;
            channel
        }

        fn peer_credentials(&self) -> PeerCredentials {
            self.transport.peer_credentials()
        }

        pub(crate) fn send_challenge(
            &mut self,
            canonical_challenge: &[u8],
        ) -> Result<(), BootstrapV2TransportRejection> {
            let result = (|| {
                validate_bootstrap_v2_challenge(canonical_challenge, self.accounting.replay_mode)?;
                self.accounting
                    .ensure_challenge(canonical_challenge.len())?;
                self.transport
                    .send_frame_inner(V3CapClass::BootstrapChallengeV2, canonical_challenge)
                    .map_err(|error| {
                        bootstrap_v2_transport_rejection(
                            BootstrapV2TransportRejectionCode::TransportFailure,
                            error.to_string(),
                        )
                    })?;
                self.accounting.record_challenge(canonical_challenge.len())
            })();
            if result.is_err() {
                self.transport.poison();
            }
            result
        }

        pub(crate) fn receive_frame(
            &mut self,
        ) -> Result<(Vec<u8>, BootstrapV2FrameDispatch), BootstrapV2TransportRejection> {
            let result = (|| {
                self.accounting.ensure_receive_allowed()?;
                let frame = self
                    .transport
                    .receive_bootstrap_v2_frame(self.accounting.budget.remaining_wire_bytes())?;
                let dispatch = inspect_bootstrap_v2_frame(&frame)?;
                self.accounting
                    .record_inbound_frame(dispatch.ingress_kind, frame.len())?;
                Ok((frame, dispatch))
            })();
            if result.is_err() {
                self.transport.poison();
            }
            result
        }

        pub(crate) fn into_post_bootstrap(
            mut self,
        ) -> Result<super::PostBootstrapRunnerChannel, BootstrapV2TransportRejection> {
            if !bootstrap_v2_lifecycle_transport_available(self.accounting.state) {
                self.transport.poison();
                return Err(bootstrap_v2_transport_rejection(
                    BootstrapV2TransportRejectionCode::LifecycleTransportBeforeComplete,
                    "post-bootstrap runner transport requires an accepted Complete state",
                ));
            }
            Ok(super::PostBootstrapRunnerChannel {
                transport: self.transport,
            })
        }
    }

    impl UnixFrameTransport {
        pub(crate) fn shutdown_handle(&self) -> Result<UnixStream, TransportError> {
            self.stream.try_clone().map_err(|_| TransportError::Io)
        }

        fn from_stream(stream: UnixStream) -> Result<Self, TransportError> {
            set_cloexec(stream.as_raw_fd())?;
            stream
                .set_nonblocking(true)
                .map_err(|_| TransportError::Io)?;
            let peer = peer_credentials(stream.as_raw_fd())?;
            Ok(Self {
                stream,
                peer,
                read_deadline: ProgressDeadline::new(Duration::from_secs(
                    READ_PROGRESS_DEADLINE_SECONDS,
                )),
                closed: false,
                buffered_payload: 0,
            })
        }

        pub fn peer_credentials(&self) -> PeerCredentials {
            self.peer
        }

        pub(crate) fn receive_frame(
            &mut self,
            class: V3CapClass,
        ) -> Result<Vec<u8>, TransportError> {
            let result = self.receive_frame_inner(class);
            if result.is_err() {
                self.poison();
            }
            result
        }

        pub fn send_frame(
            &mut self,
            class: V3CapClass,
            canonical_json: &[u8],
        ) -> Result<(), TransportError> {
            let result = self.send_frame_inner(class, canonical_json);
            if result.is_err() {
                self.poison();
            }
            result
        }

        // Consuming the raw transport and verification token prevents authentication or sequencing resets.
        #[allow(dead_code)]
        pub(crate) fn into_authenticated(
            mut self,
            verified: VerifiedTransportSession,
        ) -> Result<AuthenticatedUnixSession, TransportError> {
            if let Err(error) = verify_expected_peer(self.peer, verified.expected_peer) {
                self.poison();
                return Err(error);
            }
            Ok(AuthenticatedUnixSession {
                transport: self,
                bindings: verified,
                next_request_id: 1,
                pending: None,
            })
        }

        // The open-ended lifecycle stream must not convert IDLENESS into DEATH. Bootstrap frames
        // arrive back-to-back by design, so a progress deadline there detects a real fault; after
        // readiness the runner may legitimately send nothing for hours, and an idle-alive runner
        // versus a dead one is exactly the distinction this stream exists to carry. So the wait for
        // the FIRST byte of the next frame has no progress deadline and ends only on readability or
        // peer close. Once bytes begin arriving the ordinary deadline governs the rest of the frame,
        // because a half-sent frame that stalls is a genuine fault rather than an idle peer.
        //
        // The lifecycle stream deliberately carries no idle bound. If a chaos scenario wants to
        // observe runner idleness, that is a named observation at the scenario layer, never an
        // inherited transport constant that tears the connection down at the layer least able to
        // know which scenario is running.
        pub(crate) fn receive_frame_tolerating_idle(
            &mut self,
            class: V3CapClass,
        ) -> Result<Vec<u8>, TransportError> {
            if self.closed {
                return Err(TransportError::ConnectionClosed);
            }
            if let Err(error) = wait_for_readable_without_deadline(self.stream.as_raw_fd()) {
                self.poison();
                return Err(error);
            }
            // Readability means the peer has committed bytes, so the progress deadline starts from
            // here rather than from whenever the last bootstrap byte happened to arrive.
            self.read_deadline.note_progress();
            self.receive_frame(class)
        }

        // Frame-read fault inventory: malformed length prefix (zero/over-cap and short prefix),
        // non-canonical JSON and duplicate object keys (validate_canonical_json), ancillary data
        // (recvmsg_once), aggregate-buffer overflow (v1_connection_buffer_after), read timeout
        // (wait_for_fd with read_deadline), and truncated EOF (receive_exact) are all enforced here.
        fn receive_frame_inner(&mut self, class: V3CapClass) -> Result<Vec<u8>, TransportError> {
            if self.closed {
                return Err(TransportError::ConnectionClosed);
            }

            let mut prefix = [0_u8; FRAME_PREFIX_BYTES];
            self.receive_exact(&mut prefix)?;
            let declared = u64::from_be_bytes(prefix);
            if declared == 0 {
                return Err(TransportError::InvalidFrameLength);
            }
            let declared =
                usize::try_from(declared).map_err(|_| TransportError::InvalidFrameLength)?;
            if declared > frame_limit(class)? {
                return Err(TransportError::InvalidFrameLength);
            }
            let aggregate = v1_connection_buffer_after(self.buffered_payload, declared)?;

            let mut payload = Vec::new();
            payload
                .try_reserve_exact(declared)
                .map_err(|_| TransportError::AggregateBufferLimit)?;
            payload.resize(declared, 0);
            self.buffered_payload = aggregate;
            if let Err(error) = self.receive_exact(&mut payload) {
                self.buffered_payload -= declared;
                return Err(error);
            }
            let canonical = validate_canonical_json(&payload);
            self.buffered_payload -= declared;
            canonical?;
            Ok(payload)
        }

        fn receive_bootstrap_v2_frame(
            &mut self,
            remaining_wire_bytes: usize,
        ) -> Result<Vec<u8>, BootstrapV2TransportRejection> {
            if self.closed {
                return Err(bootstrap_v2_transport_rejection(
                    BootstrapV2TransportRejectionCode::TransportFailure,
                    TransportError::ConnectionClosed.to_string(),
                ));
            }
            let mut prefix = [0_u8; FRAME_PREFIX_BYTES];
            self.receive_exact(&mut prefix).map_err(|error| {
                bootstrap_v2_transport_rejection(
                    BootstrapV2TransportRejectionCode::TransportFailure,
                    error.to_string(),
                )
            })?;
            let declared = u64::from_be_bytes(prefix);
            let declared = usize::try_from(declared).map_err(|_| {
                bootstrap_v2_transport_rejection(
                    BootstrapV2TransportRejectionCode::RawFrameLimitExceeded,
                    "bootstrap-v2 declared frame length does not fit usize",
                )
            })?;
            if declared == 0 {
                return Err(bootstrap_v2_transport_rejection(
                    BootstrapV2TransportRejectionCode::InvalidFrameEnvelope,
                    "bootstrap-v2 declared a zero-length frame",
                ));
            }
            super::enforce_bootstrap_v2_raw_frame_limit(declared)?;
            let wire_bytes = declared.checked_add(FRAME_PREFIX_BYTES).ok_or_else(|| {
                bootstrap_v2_transport_rejection(
                    BootstrapV2TransportRejectionCode::AggregateConnectionLimitExceeded,
                    "bootstrap-v2 declared wire length overflowed usize",
                )
            })?;
            if wire_bytes > remaining_wire_bytes {
                return Err(bootstrap_v2_transport_rejection(
                    BootstrapV2TransportRejectionCode::AggregateConnectionLimitExceeded,
                    format!(
                        "bootstrap-v2 frame wire length {wire_bytes} exceeds remaining connection budget {remaining_wire_bytes}"
                    ),
                ));
            }
            let mut payload = Vec::new();
            payload.try_reserve_exact(declared).map_err(|_| {
                bootstrap_v2_transport_rejection(
                    BootstrapV2TransportRejectionCode::AggregateConnectionLimitExceeded,
                    "bootstrap-v2 frame allocation failed inside its admitted connection budget",
                )
            })?;
            payload.resize(declared, 0);
            self.receive_exact(&mut payload).map_err(|error| {
                bootstrap_v2_transport_rejection(
                    BootstrapV2TransportRejectionCode::TransportFailure,
                    error.to_string(),
                )
            })?;
            Ok(payload)
        }

        fn receive_exact(&mut self, destination: &mut [u8]) -> Result<(), TransportError> {
            let mut filled = 0;
            while filled < destination.len() {
                wait_for_fd(self.stream.as_raw_fd(), libc::POLLIN, &self.read_deadline)?;
                match recvmsg_once(self.stream.as_raw_fd(), &mut destination[filled..])? {
                    RecvOutcome::Bytes(bytes) => {
                        filled += bytes;
                        self.read_deadline.note_progress();
                    }
                    RecvOutcome::WouldBlock => {}
                    RecvOutcome::Eof => return Err(TransportError::TruncatedFrame),
                }
            }
            Ok(())
        }

        fn send_frame_inner(
            &mut self,
            class: V3CapClass,
            canonical_json: &[u8],
        ) -> Result<(), TransportError> {
            if self.closed {
                return Err(TransportError::ConnectionClosed);
            }
            if canonical_json.is_empty() || canonical_json.len() > frame_limit(class)? {
                return Err(TransportError::InvalidFrameLength);
            }
            v1_connection_buffer_after(self.buffered_payload, canonical_json.len())?;
            validate_canonical_json(canonical_json)?;
            let length = u64::try_from(canonical_json.len())
                .map_err(|_| TransportError::InvalidFrameLength)?;
            let prefix = length.to_be_bytes();
            let deadline =
                ProgressDeadline::new(Duration::from_secs(READ_PROGRESS_DEADLINE_SECONDS));
            let mut sent = 0;
            let total = FRAME_PREFIX_BYTES + canonical_json.len();
            while sent < total {
                wait_for_fd(self.stream.as_raw_fd(), libc::POLLOUT, &deadline)?;
                match sendmsg_once(self.stream.as_raw_fd(), &prefix, canonical_json, sent)? {
                    SendOutcome::Bytes(bytes) => {
                        sent += bytes;
                        deadline.note_progress();
                    }
                    SendOutcome::WouldBlock => {}
                }
            }
            Ok(())
        }

        fn poison(&mut self) {
            self.closed = true;
            let _ = self.stream.shutdown(std::net::Shutdown::Both);
        }
    }

    struct PendingRequest {
        request_id: u64,
        operation: String,
        authority_session_id: [u8; 32],
    }

    pub struct AuthenticatedUnixSession {
        transport: UnixFrameTransport,
        bindings: VerifiedTransportSession,
        next_request_id: u64,
        pending: Option<PendingRequest>,
    }

    impl AuthenticatedUnixSession {
        pub fn peer_credentials(&self) -> PeerCredentials {
            self.transport.peer_credentials()
        }

        pub fn receive_request<T>(
            &mut self,
            class: V3CapClass,
            exact_parser: impl FnOnce(&[u8]) -> Result<T, WireError>,
        ) -> Result<T, TransportError> {
            if self.transport.closed {
                return Err(TransportError::ConnectionClosed);
            }
            if self.pending.is_some() {
                return Err(self.close_for_protocol(TransportError::AuthenticationState));
            }
            let bytes = self.transport.receive_frame(class)?;
            let metadata = extract_request_metadata(&bytes).inspect_err(|_| {
                self.transport.poison();
            })?;
            if !metadata.matches(&self.bindings) {
                return Err(self.close_for_protocol(TransportError::AuthenticationState));
            }
            if metadata.exchange.request_id != self.next_request_id {
                return Err(self.close_for_protocol(TransportError::RequestSequence));
            }
            let next = self.next_request_id.checked_add(1).ok_or_else(|| {
                self.transport.poison();
                TransportError::RequestSequence
            })?;
            let parsed = exact_parser(&bytes).map_err(|_| {
                self.transport.poison();
                TransportError::ExactParserRejected
            })?;
            self.pending = Some(PendingRequest {
                request_id: metadata.exchange.request_id,
                operation: metadata.exchange.operation,
                authority_session_id: metadata.exchange.authority_session_id,
            });
            self.next_request_id = next;
            Ok(parsed)
        }

        // An established Bun session is open-ended: a listener with no provider traffic is idle, not
        // dead. This reader is `receive_request` with one difference: the wait for the FIRST byte of
        // the next request has no progress deadline (only readability or peer close ends it), exactly
        // as in `receive_frame_tolerating_idle`. Once that byte arrives, `receive_request` reads the
        // frame under the ordinary 5 s progress deadline and applies every request guard. Delegating,
        // rather than copying its body, keeps one copy of the sequencing and binding guards.
        pub fn receive_request_tolerating_idle<T>(
            &mut self,
            class: V3CapClass,
            exact_parser: impl FnOnce(&[u8]) -> Result<T, WireError>,
        ) -> Result<T, TransportError> {
            if self.transport.closed {
                return Err(TransportError::ConnectionClosed);
            }
            if self.pending.is_some() {
                return Err(self.close_for_protocol(TransportError::AuthenticationState));
            }
            if let Err(error) =
                wait_for_readable_without_deadline(self.transport.stream.as_raw_fd())
            {
                self.transport.poison();
                return Err(error);
            }
            // The socket is readable, so the next request has started arriving: its progress
            // deadline starts now, not at the last byte of the previous exchange.
            self.transport.read_deadline.note_progress();
            self.receive_request(class, exact_parser)
        }

        pub fn send_response<T>(
            &mut self,
            class: V3CapClass,
            canonical_json: &[u8],
            exact_parser: impl FnOnce(&[u8]) -> Result<T, WireError>,
        ) -> Result<T, TransportError> {
            if self.transport.closed {
                return Err(TransportError::ConnectionClosed);
            }
            let Some(pending) = self.pending.as_ref() else {
                return Err(self.close_for_protocol(TransportError::AuthenticationState));
            };
            validate_canonical_json(canonical_json).inspect_err(|_| {
                self.transport.poison();
            })?;
            let metadata = extract_exchange_metadata(canonical_json).inspect_err(|_| {
                self.transport.poison();
            })?;
            let parsed = exact_parser(canonical_json).map_err(|_| {
                self.transport.poison();
                TransportError::ExactParserRejected
            })?;
            if metadata.request_id != pending.request_id
                || metadata.operation != pending.operation
                || metadata.authority_session_id != pending.authority_session_id
            {
                return Err(self.close_for_protocol(TransportError::ResponseBinding));
            }
            self.transport.send_frame(class, canonical_json)?;
            self.pending = None;
            Ok(parsed)
        }

        fn close_for_protocol(&mut self, error: TransportError) -> TransportError {
            self.transport.poison();
            error
        }
    }

    // The socket has been checked against the expected UID and GID before any setup bytes
    // are written. Consuming this capability prevents a second peer policy from being selected.
    pub(crate) struct PreSessionBunConnection {
        transport: UnixFrameTransport,
        expected_peer: PeerCredentials,
    }

    impl PreSessionBunConnection {
        fn from_stream(
            stream: UnixStream,
            expected_peer: PeerCredentials,
        ) -> Result<Self, TransportError> {
            let mut transport = UnixFrameTransport::from_stream(stream)?;
            if let Err(error) = verify_expected_peer(transport.peer, expected_peer) {
                transport.poison();
                return Err(error);
            }
            Ok(Self {
                transport,
                expected_peer,
            })
        }

        #[cfg(test)]
        pub(crate) fn from_test_stream(
            stream: UnixStream,
            expected_peer: PeerCredentials,
        ) -> Result<Self, TransportError> {
            Self::from_stream(stream, expected_peer)
        }

        pub(crate) fn shutdown_handle(&self) -> Result<UnixStream, TransportError> {
            self.transport
                .stream
                .try_clone()
                .map_err(|_| TransportError::Io)
        }

        pub(crate) fn receive_frame(&mut self) -> Result<Vec<u8>, TransportError> {
            self.transport.receive_frame(V3CapClass::ControlRequest)
        }

        pub(crate) fn send_frame(&mut self, bytes: &[u8]) -> Result<(), TransportError> {
            self.transport.send_frame(V3CapClass::ControlRequest, bytes)
        }

        pub(crate) fn establish(
            self,
            authority_session_id: [u8; 32],
            snapshot: &crate::aimock_v3_authority::BunSessionSnapshot,
        ) -> Result<AuthenticatedUnixSession, TransportError> {
            let digests = snapshot.digests();
            let decode = |value: &str| -> Result<[u8; 32], TransportError> {
                hex::decode(value)
                    .map_err(|_| TransportError::AuthenticationState)?
                    .try_into()
                    .map_err(|_| TransportError::AuthenticationState)
            };
            Ok(AuthenticatedUnixSession {
                transport: self.transport,
                bindings: VerifiedTransportSession {
                    authority_session_id,
                    receiver_enrollment_digest: decode(digests[0])?,
                    process_activation_digest: decode(digests[1])?,
                    freshness_head_digest: decode(digests[2])?,
                    admission_head_digest: decode(digests[3])?,
                    volume_enrollment_head_digest: decode(digests[4])?,
                    expected_peer: self.expected_peer,
                },
                next_request_id: 1,
                pending: None,
            })
        }
    }

    pub struct SecureBunListener {
        listener: UnixListener,
        lease: SocketLease,
    }

    impl SecureBunListener {
        pub(crate) fn accept_session(&self) -> Result<PreSessionBunConnection, TransportError> {
            let fd = accept_cloexec(self.listener.as_raw_fd())?;
            PreSessionBunConnection::from_stream(
                UnixStream::from(fd),
                PeerCredentials {
                    uid: self.lease.policy.peer_uid,
                    gid: self.lease.policy.peer_gid,
                },
            )
        }

        pub fn accept(&self) -> Result<UnixFrameTransport, TransportError> {
            let session = self.accept_session()?;
            Ok(session.transport)
        }
    }

    pub(crate) struct SecureProbeListener {
        listener: UnixListener,
        lease: SocketLease,
    }

    impl SecureProbeListener {
        pub(crate) fn accept(&self) -> Result<UnixStream, TransportError> {
            accept_verified_peer(&self.listener, self.lease.policy)
        }
    }

    fn accept_verified_peer(
        listener: &UnixListener,
        policy: SocketPolicy,
    ) -> Result<UnixStream, TransportError> {
        let fd = accept_cloexec(listener.as_raw_fd())?;
        let stream = UnixStream::from(fd);
        let peer = peer_credentials(stream.as_raw_fd())?;
        if let Err(error) = verify_peer_credentials(peer, policy) {
            let _ = stream.shutdown(std::net::Shutdown::Both);
            return Err(error);
        }
        Ok(stream)
    }

    struct SocketLease {
        directory: OwnedFd,
        _created_node: OwnedFd,
        name: CString,
        identity: FileIdentity,
        policy: SocketPolicy,
    }

    impl Drop for SocketLease {
        fn drop(&mut self) {
            unlink_exact_socket(self.directory.as_raw_fd(), &self.name, self.identity);
        }
    }

    struct ProvisionalSocketGuard {
        directory: Option<OwnedFd>,
        created_node: Option<OwnedFd>,
        name: CString,
        identity: FileIdentity,
        armed: bool,
    }

    impl ProvisionalSocketGuard {
        fn directory_fd(&self) -> RawFd {
            self.directory
                .as_ref()
                .expect("guard directory")
                .as_raw_fd()
        }

        fn published(&mut self, name: CString) {
            self.name = name;
        }

        fn abandon_for_crash_test(&mut self) {
            self.armed = false;
        }

        fn into_lease(mut self, policy: SocketPolicy) -> SocketLease {
            self.armed = false;
            SocketLease {
                directory: self.directory.take().expect("guard directory"),
                _created_node: self.created_node.take().expect("guard socket node"),
                name: self.name.clone(),
                identity: self.identity,
                policy,
            }
        }
    }

    impl Drop for ProvisionalSocketGuard {
        fn drop(&mut self) {
            if self.armed
                && let Some(directory) = self.directory.as_ref()
            {
                unlink_exact_socket(directory.as_raw_fd(), &self.name, self.identity);
            }
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum PostBindFailure {
        IdentityUnavailable,
        PendingStat,
        PendingType,
        HeldIdentity,
        BirthMetadata,
        ClearSetgid,
        SteadyDirectory,
        SteadyPendingStat,
        SteadyMetadata,
        SteadyIdentity,
        Rename,
        PublishedStat,
        PublishedMetadata,
        PublishedIdentity,
        Cloexec,
        Listen,
        CrashAfterBind,
        CrashAfterRename,
    }

    pub(super) fn harden_process_entry() -> Result<(), TransportError> {
        require_single_thread()?;
        set_dumpable_zero()?;
        set_core_limit_zero()?;
        // The permanent mask gives the socket its final mode at birth, before it can listen.
        set_permanent_umask();
        let descriptors = enumerate_descriptors()?;

        let diagnostics = validate_diagnostic_descriptor(0, libc::O_RDONLY)
            .and_then(|()| validate_diagnostic_descriptor(1, libc::O_WRONLY))
            .and_then(|()| validate_diagnostic_descriptor(2, libc::O_WRONLY));
        let unexpected: Vec<RawFd> = descriptors
            .into_iter()
            .filter(|descriptor| *descriptor > 2)
            .collect();
        for descriptor in &unexpected {
            close_descriptor(*descriptor);
        }
        if !unexpected.is_empty() {
            return Err(TransportError::UnexpectedInheritedDescriptor);
        }
        diagnostics?;
        verify_process_hardening()
    }

    #[cfg(test)]
    pub(super) fn test_transport_from_stream(
        stream: std::os::unix::net::UnixStream,
    ) -> Result<UnixFrameTransport, TransportError> {
        UnixFrameTransport::from_stream(stream)
    }

    pub(super) fn connect_runner_channel() -> Result<UnixFrameTransport, TransportError> {
        verify_process_hardening()?;
        verify_sidecar_ids()?;
        let stream = connect_fixed_socket(Path::new(RUNNER_AUTHORITY_SOCKET))?;
        UnixFrameTransport::from_stream(stream)
    }

    pub(super) fn bind_bun_authority_socket() -> Result<SecureBunListener, TransportError> {
        bind_bun_authority_socket_in(Path::new(BUN_AUTHORITY_DIRECTORY))
    }

    // Only the fixed-directory production entry calls this outside tests; test directories
    // exercise the very same guards without giving production a runtime path override.
    fn bind_bun_authority_socket_in(dir: &Path) -> Result<SecureBunListener, TransportError> {
        verify_process_hardening()?;
        verify_sidecar_ids()?;
        bind_secure_listener(dir, SocketPolicy::PRODUCTION)
    }

    #[cfg(test)]
    fn bind_bun_authority_socket_in_test(dir: &Path) -> Result<SecureBunListener, TransportError> {
        bind_bun_authority_socket_in(dir)
    }

    pub(super) fn bind_authority_probe_socket() -> Result<SecureProbeListener, TransportError> {
        verify_process_hardening()?;
        verify_sidecar_ids()?;
        bind_secure_probe_listener(Path::new(BUN_AUTHORITY_DIRECTORY), SocketPolicy::PROBE)
    }

    pub(super) fn cleanup_verified_stale_bun_socket(
        verified: VerifiedStaleSocketCleanup,
    ) -> Result<(), TransportError> {
        verify_process_hardening()?;
        verify_sidecar_ids()?;
        cleanup_verified_stale_socket(
            Path::new(BUN_AUTHORITY_DIRECTORY),
            SocketPolicy::PRODUCTION,
            verified,
        )
    }

    fn cleanup_verified_stale_socket(
        directory_path: &Path,
        policy: SocketPolicy,
        verified: VerifiedStaleSocketCleanup,
    ) -> Result<(), TransportError> {
        let VerifiedStaleSocketCleanup {
            old_receiver_enrollment_digest,
            old_process_activation_digest,
            old_sidecar_death_proof_digest,
            old_sidecar_identity_digest,
            receiver_supersession_digest,
            receiver_supersession_receipt,
            new_process_activation_digest,
            authority_ready_digest,
            authority_ready_receipt,
            directory_device,
            directory_inode,
            socket_device,
            socket_inode,
            name: stale_name,
        } = verified;
        let _authority_lineage = (
            old_receiver_enrollment_digest,
            old_process_activation_digest,
            old_sidecar_death_proof_digest,
            old_sidecar_identity_digest,
            receiver_supersession_digest,
            receiver_supersession_receipt,
            new_process_activation_digest,
            authority_ready_digest,
            authority_ready_receipt,
        );
        let directory = open_directory(directory_path)?;
        let directory_metadata =
            fstat(directory.as_raw_fd()).map_err(|_| TransportError::SocketPolicy)?;
        if directory_metadata.st_uid != policy.directory_uid
            || directory_metadata.st_gid != policy.directory_gid
            || !matches!(
                mode(&directory_metadata),
                AUTHORITY_DIRECTORY_BIRTH_MODE | AUTHORITY_DIRECTORY_STEADY_MODE
            )
            || directory_metadata.st_dev != directory_device
            || directory_metadata.st_ino != directory_inode
        {
            return Err(TransportError::SocketPolicy);
        }
        let name = match stale_name {
            StaleSocketName::Pending => SocketEndpoint::BunAuthority.pending_name(),
            StaleSocketName::Authority => SocketEndpoint::BunAuthority.published_name(),
            StaleSocketName::ProbePending => SocketEndpoint::AuthorityProbe.pending_name(),
            StaleSocketName::Probe => SocketEndpoint::AuthorityProbe.published_name(),
        };
        let created_node = open_socket_node(directory.as_raw_fd(), &name)?;
        let held = fstat(created_node.as_raw_fd()).map_err(|_| TransportError::SocketPolicy)?;
        let current = stat_at(directory.as_raw_fd(), &name)?;
        verify_socket_metadata(&held, policy)?;
        verify_socket_metadata(&current, policy)?;
        if held.st_dev != socket_device
            || held.st_ino != socket_inode
            || current.st_dev != socket_device
            || current.st_ino != socket_inode
        {
            return Err(TransportError::SocketPolicy);
        }
        if matches!(
            stale_name,
            StaleSocketName::Authority | StaleSocketName::Probe
        ) && socket_accepts_connections(directory.as_raw_fd(), &name)?
        {
            return Err(TransportError::SocketPolicy);
        }
        unlink_exact_socket(
            directory.as_raw_fd(),
            &name,
            FileIdentity {
                device: socket_device,
                inode: socket_inode,
            },
        );
        if stat_at(directory.as_raw_fd(), &name).is_ok() {
            return Err(TransportError::SocketCleanupQuarantine);
        }
        Ok(())
    }

    fn bind_secure_listener(
        directory_path: &Path,
        policy: SocketPolicy,
    ) -> Result<SecureBunListener, TransportError> {
        bind_secure_listener_inner(directory_path, policy, None)
    }

    fn bind_secure_listener_inner(
        directory_path: &Path,
        policy: SocketPolicy,
        failure: Option<PostBindFailure>,
    ) -> Result<SecureBunListener, TransportError> {
        let (listener, lease) = bind_secure_listener_endpoint_inner(
            directory_path,
            policy,
            SocketEndpoint::BunAuthority,
            failure,
        )?;
        Ok(SecureBunListener { listener, lease })
    }

    fn bind_secure_probe_listener(
        directory_path: &Path,
        policy: SocketPolicy,
    ) -> Result<SecureProbeListener, TransportError> {
        bind_secure_probe_listener_inner(directory_path, policy, None)
    }

    fn bind_secure_probe_listener_inner(
        directory_path: &Path,
        policy: SocketPolicy,
        failure: Option<PostBindFailure>,
    ) -> Result<SecureProbeListener, TransportError> {
        let (listener, lease) = bind_secure_listener_endpoint_inner(
            directory_path,
            policy,
            SocketEndpoint::AuthorityProbe,
            failure,
        )?;
        Ok(SecureProbeListener { listener, lease })
    }

    fn bind_secure_listener_endpoint_inner(
        directory_path: &Path,
        policy: SocketPolicy,
        endpoint: SocketEndpoint,
        failure: Option<PostBindFailure>,
    ) -> Result<(UnixListener, SocketLease), TransportError> {
        let directory = open_directory(directory_path)?;
        verify_directory(
            directory.as_raw_fd(),
            policy.directory_uid,
            policy.directory_gid,
            AUTHORITY_DIRECTORY_BIRTH_MODE,
        )?;
        let pending_name = endpoint.pending_name();
        let published_name = endpoint.published_name();
        if stat_at(directory.as_raw_fd(), &pending_name).is_ok()
            || stat_at(directory.as_raw_fd(), &published_name).is_ok()
        {
            return Err(TransportError::SocketPolicy);
        }

        let proc_path = proc_fd_child_path(directory.as_raw_fd(), &pending_name)?;
        let listener = create_bound_socket(&proc_path)?;
        if failure == Some(PostBindFailure::IdentityUnavailable) {
            return Err(TransportError::SocketCleanupQuarantine);
        }
        let created_node = open_socket_node(directory.as_raw_fd(), &pending_name)
            .map_err(|_| TransportError::SocketCleanupQuarantine)?;
        let held =
            fstat(created_node.as_raw_fd()).map_err(|_| TransportError::SocketCleanupQuarantine)?;
        if !is_socket(&held) {
            return Err(TransportError::SocketCleanupQuarantine);
        }
        let mut guard = ProvisionalSocketGuard {
            directory: Some(directory),
            created_node: Some(created_node),
            name: pending_name,
            identity: identity(&held),
            armed: true,
        };
        if failure == Some(PostBindFailure::CrashAfterBind) {
            guard.abandon_for_crash_test();
            return Err(TransportError::SocketCleanupQuarantine);
        }
        fail_post_bind(failure, PostBindFailure::PendingStat)?;
        let born = stat_at(guard.directory_fd(), &guard.name)?;
        fail_post_bind(failure, PostBindFailure::PendingType)?;
        if !is_socket(&born) {
            return Err(TransportError::SocketPolicy);
        }
        fail_post_bind(failure, PostBindFailure::HeldIdentity)?;
        if identity(&born).device != guard.identity.device
            || identity(&born).inode != guard.identity.inode
        {
            return Err(TransportError::SocketPolicy);
        }
        fail_post_bind(failure, PostBindFailure::BirthMetadata)?;
        verify_socket_metadata(&born, policy)?;

        fail_post_bind(failure, PostBindFailure::ClearSetgid)?;
        clear_directory_setgid(guard.directory_fd())?;
        fail_post_bind(failure, PostBindFailure::SteadyDirectory)?;
        verify_directory(
            guard.directory_fd(),
            policy.directory_uid,
            policy.directory_gid,
            AUTHORITY_DIRECTORY_STEADY_MODE,
        )?;
        fail_post_bind(failure, PostBindFailure::SteadyPendingStat)?;
        let steady_pending = stat_at(guard.directory_fd(), &guard.name)?;
        fail_post_bind(failure, PostBindFailure::SteadyMetadata)?;
        verify_socket_metadata(&steady_pending, policy)?;
        fail_post_bind(failure, PostBindFailure::SteadyIdentity)?;
        if identity(&steady_pending).device != guard.identity.device
            || identity(&steady_pending).inode != guard.identity.inode
        {
            return Err(TransportError::SocketPolicy);
        }

        fail_post_bind(failure, PostBindFailure::Rename)?;
        rename_noreplace(guard.directory_fd(), &guard.name, &published_name)?;
        guard.published(published_name);
        if failure == Some(PostBindFailure::CrashAfterRename) {
            guard.abandon_for_crash_test();
            return Err(TransportError::SocketCleanupQuarantine);
        }
        fail_post_bind(failure, PostBindFailure::PublishedStat)?;
        let published = stat_at(guard.directory_fd(), &guard.name)?;
        fail_post_bind(failure, PostBindFailure::PublishedMetadata)?;
        verify_socket_metadata(&published, policy)?;
        fail_post_bind(failure, PostBindFailure::PublishedIdentity)?;
        if identity(&published).device != guard.identity.device
            || identity(&published).inode != guard.identity.inode
        {
            return Err(TransportError::SocketPolicy);
        }
        fail_post_bind(failure, PostBindFailure::Cloexec)?;
        assert_cloexec(listener.as_raw_fd())?;
        fail_post_bind(failure, PostBindFailure::Listen)?;
        start_listening(listener.as_raw_fd())?;

        let lease = guard.into_lease(policy);
        Ok((listener, lease))
    }

    fn fail_post_bind(
        selected: Option<PostBindFailure>,
        current: PostBindFailure,
    ) -> Result<(), TransportError> {
        if selected == Some(current) {
            return Err(TransportError::SocketPolicy);
        }
        Ok(())
    }

    fn unlink_exact_socket(directory: RawFd, name: &CStr, expected: FileIdentity) {
        if let Ok(metadata) = stat_at(directory, name)
            && is_socket(&metadata)
            && identity(&metadata).device == expected.device
            && identity(&metadata).inode == expected.inode
        {
            let _ = unlink_at(directory, name);
        }
    }

    fn open_socket_node(directory: RawFd, name: &CStr) -> Result<OwnedFd, TransportError> {
        let descriptor = unsafe {
            libc::openat(
                directory,
                name.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if descriptor < 0 {
            return Err(TransportError::SocketPolicy);
        }
        let descriptor = unsafe { OwnedFd::from_raw_fd(descriptor) };
        assert_cloexec(descriptor.as_raw_fd())?;
        Ok(descriptor)
    }

    fn verify_socket_metadata(
        metadata: &libc::stat,
        policy: SocketPolicy,
    ) -> Result<(), TransportError> {
        if !is_socket(metadata)
            || metadata.st_uid != policy.socket_uid
            || metadata.st_gid != policy.socket_gid
            || mode(metadata) != AUTHORITY_SOCKET_MODE
        {
            return Err(TransportError::SocketPolicy);
        }
        Ok(())
    }

    fn connect_fixed_socket(path: &Path) -> Result<UnixStream, TransportError> {
        let parent = path.parent().ok_or(TransportError::SocketPolicy)?;
        let name = path.file_name().ok_or(TransportError::SocketPolicy)?;
        let directory = open_directory(parent)?;
        let name = CString::new(name.as_bytes()).map_err(|_| TransportError::SocketPolicy)?;
        let before = stat_at(directory.as_raw_fd(), &name)?;
        if !is_socket(&before) {
            return Err(TransportError::SocketPolicy);
        }
        let proc_path = proc_fd_child_path(directory.as_raw_fd(), &name)?;
        let stream = connect_stream(&proc_path)?;
        let after = stat_at(directory.as_raw_fd(), &name)?;
        if !is_socket(&after)
            || identity(&before).device != identity(&after).device
            || identity(&before).inode != identity(&after).inode
        {
            return Err(TransportError::SocketPolicy);
        }
        Ok(stream)
    }

    fn validate_canonical_json(bytes: &[u8]) -> Result<(), TransportError> {
        let canonical =
            canonicalize_v3_bytes(bytes).map_err(|_| TransportError::InvalidCanonicalJson)?;
        if canonical != bytes {
            return Err(TransportError::InvalidCanonicalJson);
        }
        let value: Value =
            serde_json::from_slice(bytes).map_err(|_| TransportError::InvalidCanonicalJson)?;
        if !value.is_object() {
            return Err(TransportError::InvalidCanonicalJson);
        }
        Ok(())
    }

    struct ExchangeMetadata {
        request_id: u64,
        operation: String,
        authority_session_id: [u8; 32],
    }

    struct RequestMetadata {
        exchange: ExchangeMetadata,
        receiver_enrollment_digest: [u8; 32],
        process_activation_digest: [u8; 32],
        freshness_head_digest: [u8; 32],
        admission_head_digest: [u8; 32],
        volume_enrollment_head_digest: [u8; 32],
    }

    impl RequestMetadata {
        fn matches(&self, verified: &VerifiedTransportSession) -> bool {
            self.exchange.authority_session_id == verified.authority_session_id
                && self.receiver_enrollment_digest == verified.receiver_enrollment_digest
                && self.process_activation_digest == verified.process_activation_digest
                && self.freshness_head_digest == verified.freshness_head_digest
                && self.admission_head_digest == verified.admission_head_digest
                && self.volume_enrollment_head_digest == verified.volume_enrollment_head_digest
        }
    }

    fn extract_request_metadata(bytes: &[u8]) -> Result<RequestMetadata, TransportError> {
        let value: Value = serde_json::from_slice(bytes).map_err(|_| TransportError::RequestId)?;
        let object = value.as_object().ok_or(TransportError::RequestId)?;
        Ok(RequestMetadata {
            exchange: extract_exchange_metadata_from_object(object)?,
            receiver_enrollment_digest: decode_hex32_field(object, "receiverEnrollmentDigest")?,
            process_activation_digest: decode_hex32_field(object, "processActivationDigest")?,
            freshness_head_digest: decode_hex32_field(object, "freshnessHeadDigest")?,
            admission_head_digest: decode_hex32_field(object, "admissionHeadDigest")?,
            volume_enrollment_head_digest: decode_hex32_field(
                object,
                "volumeEnrollmentHeadDigest",
            )?,
        })
    }

    fn extract_exchange_metadata(bytes: &[u8]) -> Result<ExchangeMetadata, TransportError> {
        let value: Value = serde_json::from_slice(bytes).map_err(|_| TransportError::RequestId)?;
        let object = value.as_object().ok_or(TransportError::RequestId)?;
        extract_exchange_metadata_from_object(object)
    }

    fn extract_exchange_metadata_from_object(
        object: &serde_json::Map<String, Value>,
    ) -> Result<ExchangeMetadata, TransportError> {
        let request_id = object
            .get("requestId")
            .and_then(Value::as_str)
            .ok_or(TransportError::RequestId)?;
        if request_id.is_empty()
            || request_id.starts_with('0')
            || !request_id.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(TransportError::RequestId);
        }
        let request_id = request_id
            .parse::<u64>()
            .ok()
            .filter(|value| *value > 0)
            .ok_or(TransportError::RequestId)?;
        let operation = object
            .get("operation")
            .and_then(Value::as_str)
            .ok_or(TransportError::AuthenticationState)?
            .to_owned();
        Ok(ExchangeMetadata {
            request_id,
            operation,
            authority_session_id: decode_hex32_field(object, "authoritySessionId")?,
        })
    }

    fn decode_hex32_field(
        object: &serde_json::Map<String, Value>,
        field: &str,
    ) -> Result<[u8; 32], TransportError> {
        let value = object
            .get(field)
            .and_then(Value::as_str)
            .ok_or(TransportError::AuthenticationState)?;
        if value.len() != 64
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(TransportError::AuthenticationState);
        }
        let mut decoded = [0_u8; 32];
        for (index, chunk) in value.as_bytes().chunks_exact(2).enumerate() {
            decoded[index] = (hex_nibble(chunk[0])? << 4) | hex_nibble(chunk[1])?;
        }
        Ok(decoded)
    }

    fn hex_nibble(value: u8) -> Result<u8, TransportError> {
        match value {
            b'0'..=b'9' => Ok(value - b'0'),
            b'a'..=b'f' => Ok(value - b'a' + 10),
            _ => Err(TransportError::AuthenticationState),
        }
    }

    struct ProgressDeadline {
        window: Duration,
        expires_at: std::cell::Cell<Instant>,
    }

    impl ProgressDeadline {
        fn new(window: Duration) -> Self {
            Self {
                window,
                expires_at: std::cell::Cell::new(Instant::now() + window),
            }
        }

        fn note_progress(&self) {
            self.expires_at.set(Instant::now() + self.window);
        }

        fn remaining(&self) -> Result<Duration, TransportError> {
            self.expires_at
                .get()
                .checked_duration_since(Instant::now())
                .filter(|remaining| !remaining.is_zero())
                .ok_or(TransportError::ReadDeadline)
        }
    }

    // Blocks until the descriptor is readable or the peer closes, with no deadline of any kind.
    // Used only for the first byte of a post-readiness lifecycle frame; see
    // `receive_frame_tolerating_idle` for why an idle peer must not be treated as a dead one.
    fn wait_for_readable_without_deadline(descriptor: RawFd) -> Result<(), TransportError> {
        loop {
            let mut poll_descriptor = libc::pollfd {
                fd: descriptor,
                events: libc::POLLIN,
                revents: 0,
            };
            match poll_one(&mut poll_descriptor, -1) {
                Ok(0) => continue,
                Ok(_) => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(TransportError::Io),
            }
        }
    }

    fn wait_for_fd(
        descriptor: RawFd,
        events: libc::c_short,
        deadline: &ProgressDeadline,
    ) -> Result<(), TransportError> {
        loop {
            let remaining = deadline.remaining()?;
            let millis = remaining.as_millis().saturating_add(1);
            let timeout = i32::try_from(millis).unwrap_or(i32::MAX);
            let mut poll_descriptor = libc::pollfd {
                fd: descriptor,
                events,
                revents: 0,
            };
            let result = poll_one(&mut poll_descriptor, timeout);
            match result {
                Ok(0) => continue,
                Ok(_) => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(TransportError::Io),
            }
        }
    }

    enum RecvOutcome {
        Bytes(usize),
        WouldBlock,
        Eof,
    }

    #[repr(C, align(16))]
    struct AncillaryBuffer([u8; ANCILLARY_BUFFER_BYTES]);

    fn recvmsg_once(
        descriptor: RawFd,
        destination: &mut [u8],
    ) -> Result<RecvOutcome, TransportError> {
        let mut ancillary = AncillaryBuffer([0; ANCILLARY_BUFFER_BYTES]);
        let mut iov = libc::iovec {
            iov_base: destination.as_mut_ptr().cast(),
            iov_len: destination.len(),
        };
        let mut message: libc::msghdr = unsafe { zeroed() };
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = ancillary.0.as_mut_ptr().cast();
        message.msg_controllen = ancillary.0.len();

        // recvmsg is isolated here so every read observes flags and control bytes before payload use.
        let received = unsafe {
            libc::recvmsg(
                descriptor,
                &mut message,
                libc::MSG_CMSG_CLOEXEC | libc::MSG_DONTWAIT,
            )
        };
        if received < 0 {
            let error = io::Error::last_os_error();
            return match error.kind() {
                io::ErrorKind::WouldBlock => Ok(RecvOutcome::WouldBlock),
                io::ErrorKind::Interrupted => Ok(RecvOutcome::WouldBlock),
                _ => Err(TransportError::Io),
            };
        }

        let flags = message.msg_flags;
        let control_length = message.msg_controllen;
        if control_length > ancillary.0.len() {
            return Err(TransportError::AncillaryData);
        }
        if control_length != 0 || flags & libc::MSG_CTRUNC != 0 {
            close_received_rights(&ancillary.0[..control_length]);
            return Err(TransportError::AncillaryData);
        }
        if flags & libc::MSG_TRUNC != 0 {
            return Err(TransportError::AncillaryData);
        }
        if received == 0 {
            Ok(RecvOutcome::Eof)
        } else {
            let received = usize::try_from(received).map_err(|_| TransportError::Io)?;
            if received > destination.len() {
                return Err(TransportError::Io);
            }
            Ok(RecvOutcome::Bytes(received))
        }
    }

    fn close_received_rights(control: &[u8]) {
        let header_size = size_of::<libc::cmsghdr>();
        let data_offset = cmsg_align(header_size);
        let mut offset: usize = 0;
        while offset
            .checked_add(header_size)
            .is_some_and(|end| end <= control.len())
        {
            // The header can be unaligned in the byte buffer, so copy it before validating lengths.
            let header = unsafe {
                ptr::read_unaligned(control.as_ptr().add(offset).cast::<libc::cmsghdr>())
            };
            let length = header.cmsg_len;
            if length < data_offset
                || offset
                    .checked_add(length)
                    .is_none_or(|end| end > control.len())
            {
                break;
            }
            if header.cmsg_level == libc::SOL_SOCKET && header.cmsg_type == libc::SCM_RIGHTS {
                let data_start = offset + data_offset;
                let data_end = offset + length;
                let mut descriptor_offset = data_start;
                while descriptor_offset
                    .checked_add(size_of::<RawFd>())
                    .is_some_and(|end| end <= data_end)
                {
                    // SCM_RIGHTS stores native file descriptors without an alignment guarantee here.
                    let received_descriptor = unsafe {
                        ptr::read_unaligned(control.as_ptr().add(descriptor_offset).cast::<RawFd>())
                    };
                    close_descriptor(received_descriptor);
                    descriptor_offset += size_of::<RawFd>();
                }
            }
            let next = cmsg_align(length);
            if next == 0 {
                break;
            }
            offset = match offset.checked_add(next) {
                Some(next_offset) => next_offset,
                None => break,
            };
        }
    }

    const fn cmsg_align(length: usize) -> usize {
        let alignment = size_of::<usize>();
        (length + alignment - 1) & !(alignment - 1)
    }

    enum SendOutcome {
        Bytes(usize),
        WouldBlock,
    }

    fn sendmsg_once(
        descriptor: RawFd,
        prefix: &[u8; FRAME_PREFIX_BYTES],
        payload: &[u8],
        sent: usize,
    ) -> Result<SendOutcome, TransportError> {
        let total = FRAME_PREFIX_BYTES + payload.len();
        if sent >= total {
            return Err(TransportError::Io);
        }
        let mut iovecs = [
            libc::iovec {
                iov_base: ptr::null_mut(),
                iov_len: 0,
            },
            libc::iovec {
                iov_base: ptr::null_mut(),
                iov_len: 0,
            },
        ];
        let iov_count;
        if sent < FRAME_PREFIX_BYTES {
            iovecs[0] = libc::iovec {
                iov_base: prefix[sent..].as_ptr().cast_mut().cast(),
                iov_len: FRAME_PREFIX_BYTES - sent,
            };
            iovecs[1] = libc::iovec {
                iov_base: payload.as_ptr().cast_mut().cast(),
                iov_len: payload.len(),
            };
            iov_count = 2;
        } else {
            let payload_offset = sent - FRAME_PREFIX_BYTES;
            iovecs[0] = libc::iovec {
                iov_base: payload[payload_offset..].as_ptr().cast_mut().cast(),
                iov_len: payload.len() - payload_offset,
            };
            iov_count = 1;
        }
        let mut message: libc::msghdr = unsafe { zeroed() };
        message.msg_iov = iovecs.as_mut_ptr();
        message.msg_iovlen = iov_count;
        // sendmsg is isolated here so the writer can never attach control data.
        let result = unsafe {
            libc::sendmsg(
                descriptor,
                &message,
                libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            return match error.kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => {
                    Ok(SendOutcome::WouldBlock)
                }
                _ => Err(TransportError::Io),
            };
        }
        if result == 0 {
            return Err(TransportError::Io);
        }
        let bytes = usize::try_from(result).map_err(|_| TransportError::Io)?;
        if bytes > total - sent {
            return Err(TransportError::Io);
        }
        Ok(SendOutcome::Bytes(bytes))
    }

    fn verify_expected_peer(
        peer: PeerCredentials,
        expected: PeerCredentials,
    ) -> Result<(), TransportError> {
        if peer != expected {
            return Err(TransportError::PeerCredentialPolicy);
        }
        Ok(())
    }

    fn verify_peer_credentials(
        peer: PeerCredentials,
        policy: SocketPolicy,
    ) -> Result<(), TransportError> {
        verify_expected_peer(
            peer,
            PeerCredentials {
                uid: policy.peer_uid,
                gid: policy.peer_gid,
            },
        )
    }

    fn peer_credentials(descriptor: RawFd) -> Result<PeerCredentials, TransportError> {
        let mut credentials: libc::ucred = unsafe { zeroed() };
        let mut length = libc::socklen_t::try_from(size_of::<libc::ucred>())
            .map_err(|_| TransportError::PeerCredentialPolicy)?;
        // getsockopt returns a fixed-size kernel credential record; the PID field is discarded.
        let result = unsafe {
            libc::getsockopt(
                descriptor,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut credentials as *mut libc::ucred).cast(),
                &mut length,
            )
        };
        if result != 0 || usize::try_from(length).ok() != Some(size_of::<libc::ucred>()) {
            return Err(TransportError::PeerCredentialPolicy);
        }
        Ok(PeerCredentials {
            uid: credentials.uid,
            gid: credentials.gid,
        })
    }

    fn set_dumpable_zero() -> Result<(), TransportError> {
        // prctl is wrapped so both the mutation and read-back are checked before activation.
        let set_result = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if set_result != 0 {
            return Err(TransportError::ProcessHardening);
        }
        let get_result = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
        if get_result != 0 {
            return Err(TransportError::ProcessHardening);
        }
        Ok(())
    }

    fn set_core_limit_zero() -> Result<(), TransportError> {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // setrlimit is followed by an exact read-back before activation can continue.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
            return Err(TransportError::ProcessHardening);
        }
        let mut observed: libc::rlimit = unsafe { zeroed() };
        if unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut observed) } != 0
            || observed.rlim_cur != 0
            || observed.rlim_max != 0
        {
            return Err(TransportError::ProcessHardening);
        }
        Ok(())
    }

    fn set_permanent_umask() {
        // The sidecar is single-threaded here, and the restrictive mask is never restored.
        unsafe {
            libc::umask(SIDECAR_UMASK as libc::mode_t);
        }
    }

    fn verify_process_hardening() -> Result<(), TransportError> {
        let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
        let mut core: libc::rlimit = unsafe { zeroed() };
        if dumpable != 0
            || unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut core) } != 0
            || core.rlim_cur != 0
            || core.rlim_max != 0
        {
            return Err(TransportError::ProcessHardening);
        }
        Ok(())
    }

    fn verify_sidecar_ids() -> Result<(), TransportError> {
        if effective_uid() != SIDECAR_UID || effective_gid() != SIDECAR_GID {
            return Err(TransportError::SocketPolicy);
        }
        Ok(())
    }

    fn effective_uid() -> u32 {
        unsafe { libc::geteuid() }
    }

    fn effective_gid() -> u32 {
        unsafe { libc::getegid() }
    }

    fn require_single_thread() -> Result<(), TransportError> {
        let path = c"/proc/self/task";
        let descriptor = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if descriptor < 0 {
            return Err(TransportError::ProcessHardening);
        }
        let directory = unsafe { OwnedFd::from_raw_fd(descriptor) };
        let mut task_count = 0_usize;
        let mut buffer = [0_u8; 4096];
        loop {
            let count = unsafe {
                libc::syscall(
                    libc::SYS_getdents64,
                    directory.as_raw_fd(),
                    buffer.as_mut_ptr(),
                    buffer.len(),
                )
            };
            if count < 0 {
                return Err(TransportError::ProcessHardening);
            }
            if count == 0 {
                break;
            }
            let count = usize::try_from(count).map_err(|_| TransportError::ProcessHardening)?;
            if count > buffer.len() {
                return Err(TransportError::ProcessHardening);
            }
            let mut offset = 0_usize;
            while offset < count {
                const DIRENT_NAME_OFFSET: usize = 19;
                if offset + DIRENT_NAME_OFFSET > count {
                    return Err(TransportError::ProcessHardening);
                }
                let record_length =
                    u16::from_ne_bytes([buffer[offset + 16], buffer[offset + 17]]) as usize;
                if record_length < DIRENT_NAME_OFFSET || offset + record_length > count {
                    return Err(TransportError::ProcessHardening);
                }
                let name = &buffer[offset + DIRENT_NAME_OFFSET..offset + record_length];
                let nul = name
                    .iter()
                    .position(|byte| *byte == 0)
                    .ok_or(TransportError::ProcessHardening)?;
                let name = &name[..nul];
                if name != b"." && name != b".." {
                    if name.is_empty() || !name.iter().all(u8::is_ascii_digit) {
                        return Err(TransportError::ProcessHardening);
                    }
                    task_count = task_count
                        .checked_add(1)
                        .ok_or(TransportError::ProcessHardening)?;
                    if task_count > 1 {
                        return Err(TransportError::MultithreadedProcess);
                    }
                }
                offset += record_length;
            }
        }
        if task_count != 1 {
            return Err(TransportError::MultithreadedProcess);
        }
        Ok(())
    }

    fn enumerate_descriptors() -> Result<Vec<RawFd>, TransportError> {
        let entries = enumerate_proc_numbers("/proc/self/fd", Some(-1), 4096)?;
        entries
            .into_iter()
            .map(|entry| RawFd::try_from(entry).map_err(|_| TransportError::ProcessHardening))
            .collect()
    }

    fn enumerate_proc_numbers(
        path: &str,
        exclude_directory_fd: Option<RawFd>,
        maximum_entries: usize,
    ) -> Result<Vec<u64>, TransportError> {
        let path = CString::new(path).map_err(|_| TransportError::ProcessHardening)?;
        // Rejecting a final symlink prevents the descriptor scan from leaving the kernel proc directory.
        let descriptor = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if descriptor < 0 {
            return Err(TransportError::ProcessHardening);
        }
        let directory = unsafe { OwnedFd::from_raw_fd(descriptor) };
        let excluded = exclude_directory_fd.map(|_| directory.as_raw_fd() as u64);
        let mut found = BTreeSet::new();
        let mut buffer = [0_u8; 4096];
        loop {
            // A fixed buffer bounds each getdents64 read and every record is length-checked.
            let count = unsafe {
                libc::syscall(
                    libc::SYS_getdents64,
                    directory.as_raw_fd(),
                    buffer.as_mut_ptr(),
                    buffer.len(),
                )
            };
            if count < 0 {
                return Err(TransportError::ProcessHardening);
            }
            if count == 0 {
                break;
            }
            let count = usize::try_from(count).map_err(|_| TransportError::ProcessHardening)?;
            if count > buffer.len() {
                return Err(TransportError::ProcessHardening);
            }
            let mut offset = 0;
            while offset < count {
                const DIRENT_NAME_OFFSET: usize = 19;
                if offset + DIRENT_NAME_OFFSET > count {
                    return Err(TransportError::ProcessHardening);
                }
                let record_length =
                    u16::from_ne_bytes([buffer[offset + 16], buffer[offset + 17]]) as usize;
                if record_length < DIRENT_NAME_OFFSET || offset + record_length > count {
                    return Err(TransportError::ProcessHardening);
                }
                let name_bytes = &buffer[offset + DIRENT_NAME_OFFSET..offset + record_length];
                let nul = name_bytes
                    .iter()
                    .position(|byte| *byte == 0)
                    .ok_or(TransportError::ProcessHardening)?;
                if let Ok(name) = std::str::from_utf8(&name_bytes[..nul])
                    && name != "."
                    && name != ".."
                {
                    let parsed = name
                        .parse::<u64>()
                        .map_err(|_| TransportError::ProcessHardening)?;
                    if Some(parsed) != excluded && !found.insert(parsed) {
                        return Err(TransportError::ProcessHardening);
                    }
                    if found.len() > maximum_entries {
                        return Err(TransportError::ProcessHardening);
                    }
                }
                offset += record_length;
            }
        }
        Ok(found.into_iter().collect())
    }

    fn validate_diagnostic_descriptor(
        descriptor: RawFd,
        expected_access: libc::c_int,
    ) -> Result<(), TransportError> {
        let metadata = fstat(descriptor).map_err(|_| TransportError::DiagnosticDescriptorPolicy)?;
        let file_type = metadata.st_mode & libc::S_IFMT;
        if file_type != libc::S_IFCHR && file_type != libc::S_IFIFO {
            return Err(TransportError::DiagnosticDescriptorPolicy);
        }
        let flags =
            fcntl_getfl(descriptor).map_err(|_| TransportError::DiagnosticDescriptorPolicy)?;
        if flags & libc::O_ACCMODE != expected_access {
            return Err(TransportError::DiagnosticDescriptorPolicy);
        }
        fcntl_getfd(descriptor).map_err(|_| TransportError::DiagnosticDescriptorPolicy)?;
        Ok(())
    }

    fn open_directory(path: &Path) -> Result<OwnedFd, TransportError> {
        let path =
            CString::new(path.as_os_str().as_bytes()).map_err(|_| TransportError::SocketPolicy)?;
        let descriptor = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if descriptor < 0 {
            return Err(TransportError::SocketPolicy);
        }
        let descriptor = unsafe { OwnedFd::from_raw_fd(descriptor) };
        assert_cloexec(descriptor.as_raw_fd())?;
        Ok(descriptor)
    }

    fn verify_directory(
        descriptor: RawFd,
        expected_uid: u32,
        expected_gid: u32,
        expected_mode: u32,
    ) -> Result<(), TransportError> {
        let metadata = fstat(descriptor).map_err(|_| TransportError::SocketPolicy)?;
        if metadata.st_mode & libc::S_IFMT != libc::S_IFDIR
            || metadata.st_uid != expected_uid
            || metadata.st_gid != expected_gid
            || mode(&metadata) != expected_mode
        {
            return Err(TransportError::SocketPolicy);
        }
        assert_cloexec(descriptor)
    }

    fn clear_directory_setgid(descriptor: RawFd) -> Result<(), TransportError> {
        if unsafe { libc::fchmod(descriptor, AUTHORITY_DIRECTORY_STEADY_MODE as libc::mode_t) } != 0
        {
            return Err(TransportError::SocketPolicy);
        }
        Ok(())
    }

    fn create_bound_socket(path: &CString) -> Result<UnixListener, TransportError> {
        let socket = create_stream_socket()?;
        let address = socket_address(path)?;
        let length = socket_address_length(path)?;
        if unsafe { libc::bind(socket.as_raw_fd(), (&raw const address).cast(), length) } != 0 {
            return Err(TransportError::SocketPolicy);
        }
        Ok(UnixListener::from(socket))
    }

    fn start_listening(descriptor: RawFd) -> Result<(), TransportError> {
        if unsafe { libc::listen(descriptor, 16) } != 0 {
            return Err(TransportError::SocketPolicy);
        }
        Ok(())
    }

    fn socket_accepts_connections(directory: RawFd, name: &CStr) -> Result<bool, TransportError> {
        let path = proc_fd_child_path(directory, name)?;
        let descriptor = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            )
        };
        if descriptor < 0 {
            return Err(TransportError::Io);
        }
        let socket = unsafe { OwnedFd::from_raw_fd(descriptor) };
        assert_cloexec(socket.as_raw_fd())?;
        let address = socket_address(&path)?;
        let length = socket_address_length(&path)?;
        let result =
            unsafe { libc::connect(socket.as_raw_fd(), (&raw const address).cast(), length) };
        if result == 0 {
            return Ok(true);
        }
        match io::Error::last_os_error().raw_os_error() {
            Some(libc::ECONNREFUSED) => Ok(false),
            Some(libc::EINPROGRESS | libc::EAGAIN | libc::EALREADY) => Ok(true),
            _ => Err(TransportError::SocketPolicy),
        }
    }

    fn connect_stream(path: &CString) -> Result<UnixStream, TransportError> {
        let socket = create_stream_socket()?;
        let address = socket_address(path)?;
        let length = socket_address_length(path)?;
        if unsafe { libc::connect(socket.as_raw_fd(), (&raw const address).cast(), length) } != 0 {
            return Err(TransportError::Io);
        }
        Ok(UnixStream::from(socket))
    }

    fn create_stream_socket() -> Result<OwnedFd, TransportError> {
        let descriptor =
            unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if descriptor < 0 {
            return Err(TransportError::Io);
        }
        let descriptor = unsafe { OwnedFd::from_raw_fd(descriptor) };
        assert_cloexec(descriptor.as_raw_fd())?;
        Ok(descriptor)
    }

    fn socket_address(path: &CStr) -> Result<libc::sockaddr_un, TransportError> {
        let bytes = path.to_bytes();
        let mut address: libc::sockaddr_un = unsafe { zeroed() };
        if bytes.len() >= address.sun_path.len() {
            return Err(TransportError::SocketPolicy);
        }
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (target, source) in address.sun_path.iter_mut().zip(bytes) {
            *target = *source as libc::c_char;
        }
        Ok(address)
    }

    fn socket_address_length(path: &CStr) -> Result<libc::socklen_t, TransportError> {
        let length = offset_of!(libc::sockaddr_un, sun_path)
            .checked_add(path.to_bytes().len())
            .and_then(|length| length.checked_add(1))
            .ok_or(TransportError::SocketPolicy)?;
        libc::socklen_t::try_from(length).map_err(|_| TransportError::SocketPolicy)
    }

    fn proc_fd_child_path(directory: RawFd, name: &CStr) -> Result<CString, TransportError> {
        CString::new(format!(
            "/proc/self/fd/{directory}/{}",
            name.to_string_lossy()
        ))
        .map_err(|_| TransportError::SocketPolicy)
    }

    fn accept_cloexec(listener: RawFd) -> Result<OwnedFd, TransportError> {
        loop {
            let descriptor = unsafe {
                libc::accept4(
                    listener,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    libc::SOCK_CLOEXEC,
                )
            };
            if descriptor >= 0 {
                let descriptor = unsafe { OwnedFd::from_raw_fd(descriptor) };
                assert_cloexec(descriptor.as_raw_fd())?;
                return Ok(descriptor);
            }
            let error = io::Error::last_os_error();
            // Every listener caller must survive signals, including verified runner peers.
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(error
                .raw_os_error()
                .map(TransportError::AcceptIo)
                .unwrap_or(TransportError::Io));
        }
    }

    fn stat_at(directory: RawFd, name: &CStr) -> Result<libc::stat, TransportError> {
        let mut metadata: libc::stat = unsafe { zeroed() };
        let result = unsafe {
            libc::fstatat(
                directory,
                name.as_ptr(),
                &mut metadata,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if result != 0 {
            return Err(TransportError::SocketPolicy);
        }
        Ok(metadata)
    }

    fn rename_noreplace(
        directory: RawFd,
        source: &CStr,
        destination: &CStr,
    ) -> Result<(), TransportError> {
        let result = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                directory,
                source.as_ptr(),
                directory,
                destination.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if result != 0 {
            return Err(TransportError::SocketPolicy);
        }
        Ok(())
    }

    fn unlink_at(directory: RawFd, name: &CStr) -> Result<(), TransportError> {
        if unsafe { libc::unlinkat(directory, name.as_ptr(), 0) } != 0 {
            return Err(TransportError::SocketPolicy);
        }
        Ok(())
    }

    fn fstat(descriptor: RawFd) -> io::Result<libc::stat> {
        let mut metadata: libc::stat = unsafe { zeroed() };
        if unsafe { libc::fstat(descriptor, &mut metadata) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(metadata)
    }

    fn identity(metadata: &libc::stat) -> FileIdentity {
        FileIdentity {
            device: metadata.st_dev,
            inode: metadata.st_ino,
        }
    }

    fn mode(metadata: &libc::stat) -> u32 {
        metadata.st_mode & 0o7777
    }

    fn is_socket(metadata: &libc::stat) -> bool {
        metadata.st_mode & libc::S_IFMT == libc::S_IFSOCK
    }

    fn set_cloexec(descriptor: RawFd) -> Result<(), TransportError> {
        let flags = fcntl_getfd(descriptor).map_err(|_| TransportError::Io)?;
        if flags & libc::FD_CLOEXEC == 0
            && unsafe { libc::fcntl(descriptor, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0
        {
            return Err(TransportError::Io);
        }
        assert_cloexec(descriptor)
    }

    fn assert_cloexec(descriptor: RawFd) -> Result<(), TransportError> {
        let flags = fcntl_getfd(descriptor).map_err(|_| TransportError::SocketPolicy)?;
        if flags & libc::FD_CLOEXEC == 0 {
            return Err(TransportError::SocketPolicy);
        }
        Ok(())
    }

    fn fcntl_getfd(descriptor: RawFd) -> io::Result<libc::c_int> {
        let result = unsafe { libc::fcntl(descriptor, libc::F_GETFD) };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result)
        }
    }

    fn fcntl_getfl(descriptor: RawFd) -> io::Result<libc::c_int> {
        let result = unsafe { libc::fcntl(descriptor, libc::F_GETFL) };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result)
        }
    }

    fn close_descriptor(descriptor: RawFd) {
        if descriptor >= 0 {
            unsafe {
                libc::close(descriptor);
            }
        }
    }

    fn poll_one(descriptor: &mut libc::pollfd, timeout: i32) -> io::Result<libc::c_int> {
        let result = unsafe { libc::poll(descriptor, 1, timeout) };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result)
        }
    }

    #[cfg(test)]
    mod tests {
        use std::fs::{File, Permissions};
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
        use std::os::unix::net::{UnixStream, UnixStream as TestUnixStream};
        use std::process::{Command, Stdio};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex, OnceLock};
        use std::thread;
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        use serde_json::{Value, json};

        #[test]
        fn accept_verified_peer_retries_eintr() {
            const CHILD: &str = "CKE2E_ACCEPT_EINTR_CHILD";
            if std::env::var_os(CHILD).is_none() {
                // Signal dispositions are process-wide; isolate the handler from other tests.
                let output = Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "aimock_v3_transport::platform::tests::accept_verified_peer_retries_eintr",
                        "--nocapture",
                    ])
                    .env(CHILD, "1")
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "EINTR child failed:\n{}\n{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                return;
            }

            static SIGNAL_SEEN: AtomicBool = AtomicBool::new(false);
            extern "C" fn interrupted(_: libc::c_int) {
                SIGNAL_SEEN.store(true, Ordering::Release);
            }
            let mut action: libc::sigaction = unsafe { zeroed() };
            action.sa_sigaction = interrupted as *const () as usize;
            // No SA_RESTART: the signal must interrupt the blocked accept4 syscall.
            assert_eq!(unsafe { libc::sigemptyset(&mut action.sa_mask) }, 0);
            assert_eq!(
                unsafe { libc::sigaction(libc::SIGUSR1, &action, ptr::null_mut()) },
                0
            );
            let root = temporary_directory("accept-eintr");
            let path = root.join("listener.sock");
            let listener = UnixListener::bind(&path).unwrap();
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let worker_listener = listener.try_clone().unwrap();
            let worker = thread::spawn(move || {
                let mut signals: libc::sigset_t = unsafe { zeroed() };
                assert_eq!(unsafe { libc::sigemptyset(&mut signals) }, 0);
                assert_eq!(unsafe { libc::sigaddset(&mut signals, libc::SIGUSR1) }, 0);
                assert_eq!(
                    unsafe { libc::pthread_sigmask(libc::SIG_UNBLOCK, &signals, ptr::null_mut()) },
                    0
                );
                started_tx
                    .send((unsafe { libc::pthread_self() }, unsafe {
                        libc::syscall(libc::SYS_gettid)
                    }))
                    .unwrap();
                done_tx
                    .send(accept_verified_peer(&worker_listener, current_policy()))
                    .unwrap();
            });
            let (pthread, tid) = started_rx.recv_timeout(Duration::from_secs(3)).unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let syscall =
                    std::fs::read_to_string(format!("/proc/self/task/{tid}/syscall")).unwrap();
                if syscall.split_whitespace().next() == Some(libc::SYS_accept4.to_string().as_str())
                {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "worker never blocked in accept4: {syscall}"
                );
                thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(unsafe { libc::pthread_kill(pthread, libc::SIGUSR1) }, 0);
            while !SIGNAL_SEEN.load(Ordering::Acquire) {
                assert!(
                    Instant::now() < deadline,
                    "accept worker did not receive the signal"
                );
                thread::sleep(Duration::from_millis(1));
            }
            let _peer = UnixStream::connect(&path).unwrap();
            let accepted = done_rx
                .recv_timeout(Duration::from_secs(3))
                .unwrap()
                .expect("accept_verified_peer must retry EINTR, not return it");
            assert_cloexec(accepted.as_raw_fd()).unwrap();
            worker.join().unwrap();
            drop(listener);
            std::fs::remove_dir_all(root).unwrap();
        }

        #[test]
        fn bun_accept_preserves_listener_errno() {
            assert_eq!(
                accept_cloexec(-1).unwrap_err(),
                TransportError::AcceptIo(libc::EBADF)
            );
            let file = File::open("/dev/null").unwrap();
            assert_eq!(
                accept_cloexec(file.as_raw_fd()).unwrap_err(),
                TransportError::AcceptIo(libc::ENOTSOCK)
            );
        }

        use super::*;
        use crate::aimock_v3::{
            V3Schema, canonicalize_v3_value_for_testing, parse_v3_artifact_for_parity,
            store_append_receipt_for_transport_test,
        };
        use crate::aimock_v3_transport::HardenedProcess;

        #[test]
        fn fragmentation_coalescing_and_sendmsg_writer_preserve_frames() {
            let (receiver, mut sender) = TestUnixStream::pair().expect("socketpair");
            let mut transport = test_transport(receiver, Duration::from_secs(1));
            let first = canonicalize_v3_value_for_testing(&json!({"a":"one"}));
            let second = canonicalize_v3_value_for_testing(&json!({"b":"two"}));
            let combined = [framed(&first), framed(&second)].concat();
            for chunk in combined.chunks(3) {
                sender.write_all(chunk).expect("fragment write");
            }
            assert_eq!(
                transport
                    .receive_frame(V3CapClass::Operation64)
                    .expect("first frame"),
                first
            );
            assert_eq!(
                transport
                    .receive_frame(V3CapClass::Operation64)
                    .expect("second frame"),
                second
            );

            let (receiver, sender) = TestUnixStream::pair().expect("writer socketpair");
            let mut writer = test_transport(sender, Duration::from_secs(1));
            let mut reader = test_transport(receiver, Duration::from_secs(1));
            writer
                .send_frame(V3CapClass::Operation64, &first)
                .expect("sendmsg frame");
            assert_eq!(
                reader
                    .receive_frame(V3CapClass::Operation64)
                    .expect("receive writer frame"),
                first
            );
        }

        #[test]
        fn length_truncation_and_canonical_failures_close_before_parsing() {
            assert_receive_error(
                0_u64.to_be_bytes().to_vec(),
                TransportError::InvalidFrameLength,
            );
            assert_receive_error(
                ((64 * 1024 + 1) as u64).to_be_bytes().to_vec(),
                TransportError::InvalidFrameLength,
            );
            assert_receive_error(vec![0, 0, 0, 0], TransportError::TruncatedFrame);

            let mut partial_body = 12_u64.to_be_bytes().to_vec();
            partial_body.extend_from_slice(b"{\"a\":1}");
            assert_receive_error(partial_body, TransportError::TruncatedFrame);

            for invalid in [
                b"{ \"a\":1}".as_slice(),
                b"{\"a\":1}x".as_slice(),
                b"{\"a\":1,\"a\":1}".as_slice(),
                b"not-json".as_slice(),
                &[0x1f, 0x8b, 0x08],
            ] {
                assert_receive_error(framed(invalid), TransportError::InvalidCanonicalJson);
            }
        }

        #[test]
        fn inclusive_connection_boundary_and_aggregate_overflow_are_exact() {
            let padding = "a".repeat(CONNECTION_BUFFER_LIMIT - 8);
            let boundary = format!("{{\"p\":\"{padding}\"}}").into_bytes();
            assert_eq!(boundary.len(), CONNECTION_BUFFER_LIMIT);
            let (receiver, mut sender) = TestUnixStream::pair().expect("boundary socketpair");
            let writer = thread::spawn(move || {
                sender
                    .write_all(&framed(&boundary))
                    .expect("boundary frame write");
            });
            let mut transport = test_transport(receiver, Duration::from_secs(5));
            assert_eq!(
                transport
                    .receive_frame(V3CapClass::TransactionFrame)
                    .expect("inclusive frame")
                    .len(),
                CONNECTION_BUFFER_LIMIT
            );
            writer.join().expect("boundary writer");

            let (receiver, mut sender) = TestUnixStream::pair().expect("aggregate socketpair");
            let mut transport = test_transport(receiver, Duration::from_secs(1));
            transport.buffered_payload = CONNECTION_BUFFER_LIMIT;
            sender.write_all(&framed(b"{}")).expect("aggregate frame");
            assert_eq!(
                transport.receive_frame(V3CapClass::Operation64),
                Err(TransportError::AggregateBufferLimit)
            );
        }

        #[test]
        fn request_ids_are_exact_per_fresh_authenticated_session() {
            let parser_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let (receiver, mut sender) = TestUnixStream::pair().expect("socketpair");
            let mut session = test_transport(receiver, Duration::from_secs(1))
                .into_authenticated(verified_transport_session_for_authority_test('1'))
                .expect("verified test session");
            let first = close_client_request("1", &session_id('1'));
            sender.write_all(&framed(&first)).expect("request one");
            let calls = Arc::clone(&parser_calls);
            session
                .receive_request(V3CapClass::Operation64, move |bytes| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    parse_v3_artifact_for_parity(bytes, V3Schema::CloseClientRequest)
                })
                .expect("request one accepted");
            let response = close_client_response("1", &session_id('1'));
            session
                .send_response(V3CapClass::Operation64, &response, |bytes| {
                    parse_v3_artifact_for_parity(bytes, V3Schema::CloseClientResponse)
                })
                .expect("request one response");
            assert_eq!(read_frame_from_peer(&mut sender), response);

            sender.write_all(&framed(&first)).expect("request replay");
            let calls = Arc::clone(&parser_calls);
            assert_eq!(
                session.receive_request(V3CapClass::Operation64, move |bytes| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    parse_v3_artifact_for_parity(bytes, V3Schema::CloseClientRequest)
                }),
                Err(TransportError::RequestSequence)
            );
            assert_eq!(parser_calls.load(Ordering::SeqCst), 1);
            assert_closed_without_response(&mut sender);
            assert_eq!(
                session.send_response(V3CapClass::Operation64, &response, unreachable_parser),
                Err(TransportError::ConnectionClosed)
            );
            assert_eq!(
                session.receive_request(V3CapClass::Operation64, unreachable_parser),
                Err(TransportError::ConnectionClosed)
            );

            for rejected in ["2", "18446744073709551616", "0", "01"] {
                let (receiver, mut sender) = TestUnixStream::pair().expect("fresh socketpair");
                let mut fresh = test_transport(receiver, Duration::from_secs(1))
                    .into_authenticated(verified_transport_session_for_authority_test('2'))
                    .expect("verified test session");
                sender
                    .write_all(&framed(&close_client_request(rejected, &session_id('2'))))
                    .expect("rejected request");
                let called = AtomicBool::new(false);
                let result = fresh.receive_request(V3CapClass::Operation64, |bytes| {
                    called.store(true, Ordering::SeqCst);
                    parse_v3_artifact_for_parity(bytes, V3Schema::CloseClientRequest)
                });
                assert!(matches!(
                    result,
                    Err(TransportError::RequestId | TransportError::RequestSequence)
                ));
                assert!(!called.load(Ordering::SeqCst));
                assert_eq!(
                    fresh.receive_request(V3CapClass::Operation64, unreachable_parser),
                    Err(TransportError::ConnectionClosed)
                );
            }

            let (receiver, mut sender) = TestUnixStream::pair().expect("overflow socketpair");
            let mut overflow = test_transport(receiver, Duration::from_secs(1))
                .into_authenticated(verified_transport_session_for_authority_test('3'))
                .expect("verified test session");
            overflow.next_request_id = u64::MAX;
            sender
                .write_all(&framed(&close_client_request(
                    &u64::MAX.to_string(),
                    &session_id('3'),
                )))
                .expect("overflow request");
            let called = AtomicBool::new(false);
            assert_eq!(
                overflow.receive_request(V3CapClass::Operation64, |bytes| {
                    called.store(true, Ordering::SeqCst);
                    parse_v3_artifact_for_parity(bytes, V3Schema::CloseClientRequest)
                }),
                Err(TransportError::RequestSequence)
            );
            assert!(!called.load(Ordering::SeqCst));

            let (receiver, mut sender) = TestUnixStream::pair().expect("reset socketpair");
            let mut reset = test_transport(receiver, Duration::from_secs(1))
                .into_authenticated(verified_transport_session_for_authority_test('4'))
                .expect("verified test session");
            sender
                .write_all(&framed(&close_client_request("1", &session_id('4'))))
                .expect("fresh request one");
            reset
                .receive_request(V3CapClass::Operation64, |bytes| {
                    parse_v3_artifact_for_parity(bytes, V3Schema::CloseClientRequest)
                })
                .expect("fresh session resets to one");
        }

        #[test]
        fn every_verified_request_binding_drift_closes_before_operation_parser() {
            for field in [
                "authoritySessionId",
                "receiverEnrollmentDigest",
                "processActivationDigest",
                "freshnessHeadDigest",
                "admissionHeadDigest",
                "volumeEnrollmentHeadDigest",
            ] {
                let expected = distinct_request_bindings_for_test();
                let verified = verified_transport_session_with_bindings_for_test(&expected);
                let mut drifted = expected.clone();
                match field {
                    "authoritySessionId" => drifted.authority_session_id = session_id('f'),
                    "receiverEnrollmentDigest" => {
                        drifted.receiver_enrollment_digest = session_id('f')
                    }
                    "processActivationDigest" => {
                        drifted.process_activation_digest = session_id('f')
                    }
                    "freshnessHeadDigest" => drifted.freshness_head_digest = session_id('f'),
                    "admissionHeadDigest" => drifted.admission_head_digest = session_id('f'),
                    "volumeEnrollmentHeadDigest" => {
                        drifted.volume_enrollment_head_digest = session_id('f')
                    }
                    _ => unreachable!(),
                }
                let request = close_client_request_with_bindings("1", &drifted);
                let (receiver, mut peer) = TestUnixStream::pair().expect("binding socketpair");
                let mut session = test_transport(receiver, Duration::from_secs(1))
                    .into_authenticated(verified)
                    .expect("verified binding session");
                peer.write_all(&framed(&request)).expect("drifted request");
                let parser_called = AtomicBool::new(false);
                assert_eq!(
                    session.receive_request(V3CapClass::Operation64, |bytes| {
                        parser_called.store(true, Ordering::SeqCst);
                        parse_v3_artifact_for_parity(bytes, V3Schema::CloseClientRequest)
                    }),
                    Err(TransportError::AuthenticationState),
                    "binding field {field}"
                );
                assert!(
                    !parser_called.load(Ordering::SeqCst),
                    "binding field {field}"
                );
                assert_closed_without_response(&mut peer);
                assert_eq!(
                    session.receive_request(V3CapClass::Operation64, unreachable_parser),
                    Err(TransportError::ConnectionClosed)
                );
            }
        }

        #[test]
        fn presession_peer_uid_and_gid_mismatches_close_before_challenge() {
            for field in ["uid", "gid"] {
                let (receiver, mut peer) = TestUnixStream::pair().expect("peer socketpair");
                peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
                let mut expected = PeerCredentials::for_test(effective_uid(), effective_gid());
                match field {
                    "uid" => expected.uid = expected.uid.wrapping_add(1),
                    "gid" => expected.gid = expected.gid.wrapping_add(1),
                    _ => unreachable!(),
                }
                assert!(matches!(
                    PreSessionBunConnection::from_test_stream(receiver, expected),
                    Err(TransportError::PeerCredentialPolicy)
                ));
                assert_closed_without_response(&mut peer);
            }
        }

        #[test]
        fn verified_peer_uid_and_gid_mismatches_close_before_authentication() {
            for peer_field in ["uid", "gid"] {
                let (receiver, mut peer) = TestUnixStream::pair().expect("peer socketpair");
                let mut verified = verified_transport_session_for_test();
                match peer_field {
                    "uid" => {
                        verified.expected_peer.uid = verified.expected_peer.uid.wrapping_add(1)
                    }
                    "gid" => {
                        verified.expected_peer.gid = verified.expected_peer.gid.wrapping_add(1)
                    }
                    _ => unreachable!(),
                }
                let result =
                    test_transport(receiver, Duration::from_secs(1)).into_authenticated(verified);
                assert!(matches!(result, Err(TransportError::PeerCredentialPolicy)));
                assert_closed_without_response(&mut peer);
            }
        }

        #[test]
        fn pending_request_and_response_binding_violations_close_permanently() {
            let response = close_client_response("1", &session_id('a'));

            let (receiver, mut peer) = TestUnixStream::pair().expect("unsolicited socketpair");
            let mut unsolicited = test_transport(receiver, Duration::from_secs(1))
                .into_authenticated(verified_transport_session_for_test())
                .expect("verified test session");
            assert_eq!(
                unsolicited.send_response(V3CapClass::Operation64, &response, |bytes| {
                    parse_v3_artifact_for_parity(bytes, V3Schema::CloseClientResponse)
                }),
                Err(TransportError::AuthenticationState)
            );
            assert_closed_without_response(&mut peer);
            assert_eq!(
                unsolicited.receive_request(V3CapClass::Operation64, unreachable_parser),
                Err(TransportError::ConnectionClosed)
            );

            let (receiver, mut peer) = TestUnixStream::pair().expect("pending socketpair");
            let mut pending = test_transport(receiver, Duration::from_secs(1))
                .into_authenticated(verified_transport_session_for_authority_test('a'))
                .expect("verified test session");
            peer.write_all(&framed(&close_client_request("1", &session_id('a'))))
                .expect("pending request one");
            pending
                .receive_request(V3CapClass::Operation64, |bytes| {
                    parse_v3_artifact_for_parity(bytes, V3Schema::CloseClientRequest)
                })
                .expect("pending request accepted");
            peer.write_all(&framed(&close_client_request("2", &session_id('a'))))
                .expect("pending request two");
            assert_eq!(
                pending.receive_request(V3CapClass::Operation64, unreachable_parser),
                Err(TransportError::AuthenticationState)
            );
            assert_closed_without_response(&mut peer);
            assert_eq!(
                pending.send_response(V3CapClass::Operation64, &response, unreachable_parser),
                Err(TransportError::ConnectionClosed)
            );

            for mismatch in ["request", "session", "operation"] {
                let (receiver, mut peer) = TestUnixStream::pair().expect("mismatch socketpair");
                let verified = if mismatch == "operation" {
                    verified_transport_session_for_authority_test('0')
                } else {
                    verified_transport_session_for_authority_test('a')
                };
                let mut session = test_transport(receiver, Duration::from_secs(1))
                    .into_authenticated(verified)
                    .expect("verified test session");
                let request = if mismatch == "operation" {
                    inspect_request("1")
                } else {
                    close_client_request("1", &session_id('a'))
                };
                let request_schema = if mismatch == "operation" {
                    V3Schema::InspectRequest
                } else {
                    V3Schema::CloseClientRequest
                };
                peer.write_all(&framed(&request)).expect("mismatch request");
                session
                    .receive_request(V3CapClass::Operation64, |bytes| {
                        parse_v3_artifact_for_parity(bytes, request_schema)
                    })
                    .expect("mismatch request accepted");
                let candidate = match mismatch {
                    "request" => close_client_response("2", &session_id('a')),
                    "session" => close_client_response("1", &session_id('b')),
                    "operation" => close_client_response("1", &session_id('0')),
                    _ => unreachable!(),
                };
                assert_eq!(
                    session.send_response(V3CapClass::Operation64, &candidate, |bytes| {
                        parse_v3_artifact_for_parity(bytes, V3Schema::CloseClientResponse)
                    }),
                    Err(TransportError::ResponseBinding)
                );
                assert_closed_without_response(&mut peer);
                assert_eq!(
                    session.receive_request(V3CapClass::Operation64, unreachable_parser),
                    Err(TransportError::ConnectionClosed)
                );
            }
        }

        #[test]
        fn one_bound_response_clears_pending_once_and_allows_next_sequence() {
            let (receiver, mut peer) = TestUnixStream::pair().expect("response socketpair");
            let mut session = test_transport(receiver, Duration::from_secs(1))
                .into_authenticated(verified_transport_session_for_authority_test('c'))
                .expect("verified test session");
            for request_id in ["1", "2"] {
                let request = close_client_request(request_id, &session_id('c'));
                peer.write_all(&framed(&request))
                    .expect("sequenced request");
                session
                    .receive_request(V3CapClass::Operation64, |bytes| {
                        parse_v3_artifact_for_parity(bytes, V3Schema::CloseClientRequest)
                    })
                    .expect("sequenced request accepted");
                let response = close_client_response(request_id, &session_id('c'));
                session
                    .send_response(V3CapClass::Operation64, &response, |bytes| {
                        parse_v3_artifact_for_parity(bytes, V3Schema::CloseClientResponse)
                    })
                    .expect("bound response");
            }
            let duplicate = close_client_response("2", &session_id('c'));
            assert_eq!(
                session.send_response(V3CapClass::Operation64, &duplicate, |bytes| {
                    parse_v3_artifact_for_parity(bytes, V3Schema::CloseClientResponse)
                }),
                Err(TransportError::AuthenticationState)
            );
            assert_eq!(
                session.receive_request(V3CapClass::Operation64, unreachable_parser),
                Err(TransportError::ConnectionClosed)
            );
        }

        #[test]
        fn exact_parser_rejects_unknown_fields_without_an_effect() {
            let mut value: Value =
                serde_json::from_slice(&inspect_request("1")).expect("inspect value");
            value
                .as_object_mut()
                .expect("inspect object")
                .insert("unknown".to_owned(), json!(true));
            let unknown = canonicalize_v3_value_for_testing(&value);
            let (receiver, mut sender) = TestUnixStream::pair().expect("socketpair");
            let mut session = test_transport(receiver, Duration::from_secs(1))
                .into_authenticated(verified_transport_session_for_test())
                .expect("verified test session");
            sender
                .write_all(&framed(&unknown))
                .expect("unknown request");
            let effect = AtomicBool::new(false);
            let parsed = session.receive_request(V3CapClass::Operation64, |bytes| {
                let parsed = parse_v3_artifact_for_parity(bytes, V3Schema::InspectRequest)?;
                effect.store(true, Ordering::SeqCst);
                Ok(parsed)
            });
            assert_eq!(parsed, Err(TransportError::ExactParserRejected));
            assert!(!effect.load(Ordering::SeqCst));
            assert_closed_without_response(&mut sender);
            let response = close_client_response("1", &session_id('0'));
            assert_eq!(
                session.send_response(V3CapClass::Operation64, &response, unreachable_parser),
                Err(TransportError::ConnectionClosed)
            );
        }

        #[test]
        fn scm_rights_credentials_and_control_truncation_precede_parser() {
            let frame = framed(&inspect_request("1"));

            let (receiver, sender) = TestUnixStream::pair().expect("rights socketpair");
            let mut session = test_transport(receiver, Duration::from_secs(1))
                .into_authenticated(verified_transport_session_for_test())
                .expect("verified test session");
            let file = File::open("/dev/null").expect("rights file");
            send_rights(&sender, &frame, &[file.as_raw_fd()]);
            assert_parser_not_called_for_ancillary(&mut session);

            let (receiver, sender) = TestUnixStream::pair().expect("credentials socketpair");
            set_passcred(receiver.as_raw_fd());
            let mut session = test_transport(receiver, Duration::from_secs(1))
                .into_authenticated(verified_transport_session_for_test())
                .expect("verified test session");
            send_credentials(&sender, &frame);
            assert_parser_not_called_for_ancillary(&mut session);

            let (receiver, sender) = TestUnixStream::pair().expect("truncation socketpair");
            let mut session = test_transport(receiver, Duration::from_secs(1))
                .into_authenticated(verified_transport_session_for_test())
                .expect("verified test session");
            let files: Vec<File> = (0..200)
                .map(|_| File::open("/dev/null").expect("truncation file"))
                .collect();
            let descriptors: Vec<RawFd> = files.iter().map(AsRawFd::as_raw_fd).collect();
            send_rights(&sender, &frame, &descriptors);
            assert_parser_not_called_for_ancillary(&mut session);
        }

        // The phase split must buy idle tolerance WITHOUT buying a stalled peer. Both arms use a
        // deadline far shorter than the pause, so arm one fails on the pre-split code (the idle
        // wait would expire) and arm two fails if the split removed the deadline entirely.
        #[test]
        fn idle_tolerant_receive_waits_out_silence_but_still_refuses_a_stalled_frame() {
            let (receiver, mut sender) = TestUnixStream::pair().expect("idle-tolerant socketpair");
            let mut idle_tolerant = test_transport(receiver, Duration::from_millis(40));
            let writer = thread::spawn(move || {
                // Far longer than the 40ms progress deadline: on the open-ended lifecycle stream a
                // silent runner is alive, so this must not be read as a dead connection.
                thread::sleep(Duration::from_millis(300));
                let payload = b"{\"a\":1}";
                sender
                    .write_all(&(payload.len() as u64).to_be_bytes())
                    .expect("length prefix after a long silence");
                sender
                    .write_all(payload)
                    .expect("payload after a long silence");
            });
            assert_eq!(
                idle_tolerant.receive_frame_tolerating_idle(V3CapClass::Operation64),
                Ok(b"{\"a\":1}".to_vec()),
                "a runner that says nothing for 300ms is idle, not dead"
            );
            writer.join().expect("idle writer");

            let (receiver, mut sender) = TestUnixStream::pair().expect("stalled socketpair");
            let mut stalled = test_transport(receiver, Duration::from_millis(50));
            let writer = thread::spawn(move || {
                // Bytes START arriving, which commits the peer to a frame; stalling mid-frame is a
                // genuine fault and must still be refused after the split.
                let prefix = 20_u64.to_be_bytes();
                sender.write_all(&prefix[..4]).expect("partial prefix");
                thread::sleep(Duration::from_millis(400));
            });
            assert_eq!(
                stalled.receive_frame_tolerating_idle(V3CapClass::Operation64),
                Err(TransportError::ReadDeadline),
                "idle tolerance must not survive into a half-sent frame"
            );
            writer.join().expect("stalled writer");
        }

        #[test]
        fn deadlines_require_actual_byte_progress() {
            let (receiver, _sender) = TestUnixStream::pair().expect("idle socketpair");
            let mut idle = test_transport(receiver, Duration::from_millis(40));
            assert_eq!(
                idle.receive_frame(V3CapClass::Operation64),
                Err(TransportError::ReadDeadline)
            );

            let (receiver, mut sender) = TestUnixStream::pair().expect("slowloris socketpair");
            let mut slow = test_transport(receiver, Duration::from_millis(50));
            let writer = thread::spawn(move || {
                let prefix = 20_u64.to_be_bytes();
                for byte in &prefix[..4] {
                    sender.write_all(&[*byte]).expect("slow prefix byte");
                    thread::sleep(Duration::from_millis(25));
                }
                thread::sleep(Duration::from_millis(100));
            });
            assert_eq!(
                slow.receive_frame(V3CapClass::Operation64),
                Err(TransportError::ReadDeadline)
            );
            writer.join().expect("slow writer");

            let (receiver, mut sender) = TestUnixStream::pair().expect("partial body socketpair");
            let mut partial_body = test_transport(receiver, Duration::from_millis(40));
            sender
                .write_all(&[20_u64.to_be_bytes().as_slice(), b"{}"].concat())
                .expect("partial body");
            assert_eq!(
                partial_body.receive_frame(V3CapClass::Operation64),
                Err(TransportError::ReadDeadline)
            );

            let (receiver, _sender) = TestUnixStream::pair().expect("wakeup socketpair");
            let deadline = ProgressDeadline::new(Duration::from_millis(20));
            let mut wakeups = 0;
            while deadline.remaining().is_ok() {
                match wait_for_fd(receiver.as_raw_fd(), libc::POLLOUT, &deadline) {
                    Ok(()) => wakeups += 1,
                    Err(TransportError::ReadDeadline) => break,
                    Err(error) => panic!("unexpected wakeup error: {error}"),
                }
            }
            assert!(wakeups > 1);
        }

        #[test]
        fn diagnostic_descriptor_type_and_access_matrix_is_closed() {
            let read_only = open_test_path(Path::new("/dev/null"), libc::O_RDONLY);
            let write_only = open_test_path(Path::new("/dev/null"), libc::O_WRONLY);
            let read_write = open_test_path(Path::new("/dev/null"), libc::O_RDWR);
            assert_eq!(
                validate_diagnostic_descriptor(read_only.as_raw_fd(), libc::O_RDONLY),
                Ok(())
            );
            assert_eq!(
                validate_diagnostic_descriptor(write_only.as_raw_fd(), libc::O_WRONLY),
                Ok(())
            );
            assert_eq!(
                validate_diagnostic_descriptor(read_write.as_raw_fd(), libc::O_RDONLY),
                Err(TransportError::DiagnosticDescriptorPolicy)
            );
            assert_eq!(
                validate_diagnostic_descriptor(read_write.as_raw_fd(), libc::O_WRONLY),
                Err(TransportError::DiagnosticDescriptorPolicy)
            );

            let root = temporary_directory("diagnostic-matrix");
            let regular_path = root.join("regular");
            let regular = File::create(&regular_path).expect("regular file");
            assert_eq!(
                validate_diagnostic_descriptor(regular.as_raw_fd(), libc::O_WRONLY),
                Err(TransportError::DiagnosticDescriptorPolicy)
            );
            let directory = open_test_path(&root, libc::O_RDONLY | libc::O_DIRECTORY);
            assert_eq!(
                validate_diagnostic_descriptor(directory.as_raw_fd(), libc::O_RDONLY),
                Err(TransportError::DiagnosticDescriptorPolicy)
            );
            let (socket, _peer) = TestUnixStream::pair().expect("diagnostic socketpair");
            assert_eq!(
                validate_diagnostic_descriptor(socket.as_raw_fd(), libc::O_RDONLY),
                Err(TransportError::DiagnosticDescriptorPolicy)
            );

            let fifo_path = root.join("diagnostic.fifo");
            make_fifo_for_test(&fifo_path);
            let fifo_reader = open_test_path(&fifo_path, libc::O_RDONLY | libc::O_NONBLOCK);
            let fifo_writer = open_test_path(&fifo_path, libc::O_WRONLY | libc::O_NONBLOCK);
            assert_eq!(
                validate_diagnostic_descriptor(fifo_reader.as_raw_fd(), libc::O_RDONLY),
                Ok(())
            );
            assert_eq!(
                validate_diagnostic_descriptor(fifo_writer.as_raw_fd(), libc::O_WRONLY),
                Ok(())
            );
            drop((
                read_only, write_only, read_write, regular, directory, socket,
            ));
            std::fs::remove_file(fifo_path).expect("remove fifo");
            std::fs::remove_file(regular_path).expect("remove regular file");
            std::fs::remove_dir(root).expect("remove diagnostic matrix directory");
        }

        #[test]
        fn hardened_process_channel_capabilities_are_one_shot() {
            let mut hardened = HardenedProcess {
                runner_channel_available: true,
                bun_listener_available: true,
                probe_listener_available: true,
                stale_cleanup_available: true,
            };
            assert_eq!(hardened.consume_runner_channel(), Ok(()));
            assert_eq!(
                hardened.consume_runner_channel(),
                Err(TransportError::CapabilityConsumed)
            );
            assert_eq!(hardened.consume_bun_listener(), Ok(()));
            assert_eq!(
                hardened.consume_bun_listener(),
                Err(TransportError::CapabilityConsumed)
            );
            assert_eq!(hardened.consume_probe_listener(), Ok(()));
            assert_eq!(
                hardened.consume_probe_listener(),
                Err(TransportError::CapabilityConsumed)
            );
            assert_eq!(hardened.consume_stale_cleanup(), Ok(()));
            assert_eq!(
                hardened.consume_stale_cleanup(),
                Err(TransportError::CapabilityConsumed)
            );
        }

        #[test]
        fn socket_policy_rejects_symlink_and_all_metadata_drift() {
            let directory = temporary_directory("socket-policy");
            std::fs::set_permissions(
                &directory,
                Permissions::from_mode(AUTHORITY_DIRECTORY_BIRTH_MODE),
            )
            .expect("set birth mode");
            let policy = current_policy();
            std::fs::set_permissions(
                &directory,
                Permissions::from_mode(AUTHORITY_DIRECTORY_STEADY_MODE),
            )
            .expect("set premature steady mode");
            assert!(matches!(
                bind_secure_listener(&directory, policy),
                Err(TransportError::SocketPolicy)
            ));
            std::fs::set_permissions(
                &directory,
                Permissions::from_mode(AUTHORITY_DIRECTORY_BIRTH_MODE),
            )
            .expect("restore birth mode");
            let mut wrong_owner = policy;
            wrong_owner.directory_uid = wrong_owner.directory_uid.wrapping_add(1);
            assert!(matches!(
                bind_secure_listener(&directory, wrong_owner),
                Err(TransportError::SocketPolicy)
            ));
            let mut wrong_group = policy;
            wrong_group.directory_gid = wrong_group.directory_gid.wrapping_add(1);
            assert!(matches!(
                bind_secure_listener(&directory, wrong_group),
                Err(TransportError::SocketPolicy)
            ));
            let link = directory.with_extension("link");
            symlink(&directory, &link).expect("directory symlink");
            assert!(matches!(
                bind_secure_listener(&link, policy),
                Err(TransportError::SocketPolicy)
            ));

            let leaf = directory.join("authority.sock");
            symlink("replacement", &leaf).expect("leaf symlink");
            assert!(matches!(
                bind_secure_listener(&directory, policy),
                Err(TransportError::SocketPolicy)
            ));
            assert!(
                std::fs::symlink_metadata(&leaf)
                    .expect("preserved leaf")
                    .file_type()
                    .is_symlink()
            );

            assert_eq!(
                verify_peer_credentials(
                    PeerCredentials {
                        uid: policy.peer_uid,
                        gid: policy.peer_gid,
                    },
                    policy,
                ),
                Ok(())
            );
            for peer in [
                PeerCredentials {
                    uid: policy.peer_uid.wrapping_add(1),
                    gid: policy.peer_gid,
                },
                PeerCredentials {
                    uid: policy.peer_uid,
                    gid: policy.peer_gid.wrapping_add(1),
                },
            ] {
                assert_eq!(
                    verify_peer_credentials(peer, policy),
                    Err(TransportError::PeerCredentialPolicy)
                );
            }

            let mut metadata: libc::stat = unsafe { zeroed() };
            metadata.st_mode = libc::S_IFSOCK | AUTHORITY_SOCKET_MODE;
            metadata.st_uid = policy.socket_uid;
            metadata.st_gid = policy.socket_gid;
            assert_eq!(verify_socket_metadata(&metadata, policy), Ok(()));
            for drift in ["type", "uid", "gid", "mode"] {
                let mut changed = metadata;
                match drift {
                    "type" => changed.st_mode = libc::S_IFREG | AUTHORITY_SOCKET_MODE,
                    "uid" => changed.st_uid = changed.st_uid.wrapping_add(1),
                    "gid" => changed.st_gid = changed.st_gid.wrapping_add(1),
                    "mode" => changed.st_mode = libc::S_IFSOCK | 0o662,
                    _ => unreachable!(),
                }
                assert_eq!(
                    verify_socket_metadata(&changed, policy),
                    Err(TransportError::SocketPolicy)
                );
            }

            std::fs::remove_file(&leaf).expect("remove leaf symlink");
            std::fs::remove_file(&link).expect("remove directory symlink");
            std::fs::remove_dir(directory).expect("remove test directory");
        }

        #[test]
        fn secure_socket_exec_helper() {
            let Ok(role) = std::env::var("CKE2E_SECURE_SOCKET_ROLE") else {
                return;
            };
            let directory = std::path::PathBuf::from(
                std::env::var("CKE2E_SECURE_SOCKET_DIRECTORY").expect("socket directory"),
            );
            match role.as_str() {
                "sidecar" => {
                    set_umask_for_test(0);
                    set_ids_for_test(SIDECAR_UID, SIDECAR_GID);
                    set_dumpable_zero().expect("sidecar dumpability");
                    set_core_limit_zero().expect("sidecar core limit");
                    set_permanent_umask();
                    let listener = bind_secure_listener(&directory, SocketPolicy::PRODUCTION)
                        .expect("secure production-policy bind");
                    println!("SOCKET_READY");
                    std::io::stdout().flush().expect("flush readiness");
                    let transport = listener.accept().expect("Bun-group peer");
                    assert_eq!(transport.peer_credentials().uid(), BUN_UID);
                    assert_eq!(transport.peer_credentials().gid(), BUN_GID);
                }
                "bun" => {
                    set_ids_for_test(BUN_UID, BUN_GID);
                    UnixStream::connect(directory.join("authority.sock"))
                        .expect("Bun-group connect");
                }
                "probe-sidecar" => {
                    set_umask_for_test(0);
                    set_ids_for_test(SIDECAR_UID, SIDECAR_GID);
                    set_dumpable_zero().expect("sidecar dumpability");
                    set_core_limit_zero().expect("sidecar core limit");
                    set_permanent_umask();
                    let listener = bind_secure_probe_listener(&directory, SocketPolicy::PROBE)
                        .expect("secure production probe bind");
                    println!("SOCKET_READY");
                    std::io::stdout().flush().expect("flush readiness");
                    listener.accept().expect("same-sidecar-uid probe peer");
                }
                "probe-client" => {
                    set_ids_for_test(SIDECAR_UID, SIDECAR_GID);
                    UnixStream::connect(directory.join("authority-probe.sock"))
                        .expect("same-sidecar-uid probe connect");
                }
                "birth-negative" => {
                    set_umask_for_test(0);
                    let result = bind_secure_listener(&directory, current_policy());
                    assert!(matches!(result, Err(TransportError::SocketPolicy)));
                    assert_no_socket_nodes(&directory);
                }
                "replacement" => {
                    set_umask_for_test(SIDECAR_UMASK);
                    let listener = bind_secure_listener(&directory, current_policy())
                        .expect("replacement test bind");
                    let socket = directory.join("authority.sock");
                    let original = directory.join("created.sock");
                    std::fs::rename(&socket, &original).expect("move created inode");
                    symlink("created.sock", &socket).expect("replacement symlink");
                    drop(listener);
                    assert!(
                        std::fs::symlink_metadata(&socket)
                            .expect("replacement metadata")
                            .file_type()
                            .is_symlink()
                    );
                    std::fs::remove_file(socket).expect("remove replacement");
                    std::fs::remove_file(original).expect("remove created socket");
                }
                "failure-edges" => {
                    set_umask_for_test(SIDECAR_UMASK);
                    let policy = current_policy();
                    for failure in [
                        PostBindFailure::PendingStat,
                        PostBindFailure::PendingType,
                        PostBindFailure::HeldIdentity,
                        PostBindFailure::BirthMetadata,
                        PostBindFailure::ClearSetgid,
                        PostBindFailure::SteadyDirectory,
                        PostBindFailure::SteadyPendingStat,
                        PostBindFailure::SteadyMetadata,
                        PostBindFailure::SteadyIdentity,
                        PostBindFailure::Rename,
                        PostBindFailure::PublishedStat,
                        PostBindFailure::PublishedMetadata,
                        PostBindFailure::PublishedIdentity,
                        PostBindFailure::Cloexec,
                        PostBindFailure::Listen,
                    ] {
                        std::fs::set_permissions(
                            &directory,
                            Permissions::from_mode(AUTHORITY_DIRECTORY_BIRTH_MODE),
                        )
                        .expect("reset birth mode");
                        assert!(
                            bind_secure_listener_inner(&directory, policy, Some(failure)).is_err()
                        );
                        assert_no_socket_nodes(&directory);
                    }
                }
                "stale-cleanup" => {
                    set_umask_for_test(SIDECAR_UMASK);
                    let policy = current_policy();
                    for failure in [
                        PostBindFailure::IdentityUnavailable,
                        PostBindFailure::CrashAfterBind,
                    ] {
                        std::fs::set_permissions(
                            &directory,
                            Permissions::from_mode(AUTHORITY_DIRECTORY_BIRTH_MODE),
                        )
                        .expect("reset birth mode");
                        assert!(matches!(
                            bind_secure_listener_inner(&directory, policy, Some(failure)),
                            Err(TransportError::SocketCleanupQuarantine)
                        ));
                        let token =
                            stale_socket_token_for_test(&directory, StaleSocketName::Pending);
                        cleanup_verified_stale_socket(&directory, policy, token)
                            .expect("clean pending crash residue");
                        assert_no_socket_nodes(&directory);
                    }

                    std::fs::set_permissions(
                        &directory,
                        Permissions::from_mode(AUTHORITY_DIRECTORY_BIRTH_MODE),
                    )
                    .expect("reset birth mode");
                    assert!(matches!(
                        bind_secure_listener_inner(
                            &directory,
                            policy,
                            Some(PostBindFailure::CrashAfterRename),
                        ),
                        Err(TransportError::SocketCleanupQuarantine)
                    ));
                    let token = stale_socket_token_for_test(&directory, StaleSocketName::Authority);
                    cleanup_verified_stale_socket(&directory, policy, token)
                        .expect("clean published crash residue");
                    assert_no_socket_nodes(&directory);

                    for (failure, stale_name) in [
                        (
                            PostBindFailure::IdentityUnavailable,
                            StaleSocketName::ProbePending,
                        ),
                        (PostBindFailure::CrashAfterRename, StaleSocketName::Probe),
                    ] {
                        std::fs::set_permissions(
                            &directory,
                            Permissions::from_mode(AUTHORITY_DIRECTORY_BIRTH_MODE),
                        )
                        .expect("rearm probe crash residue");
                        assert!(matches!(
                            bind_secure_probe_listener_inner(&directory, policy, Some(failure)),
                            Err(TransportError::SocketCleanupQuarantine)
                        ));
                        let token = stale_socket_token_for_test(&directory, stale_name);
                        cleanup_verified_stale_socket(&directory, policy, token)
                            .expect("clean explicit probe crash residue");
                        assert_no_socket_nodes(&directory);
                    }

                    std::fs::set_permissions(
                        &directory,
                        Permissions::from_mode(AUTHORITY_DIRECTORY_BIRTH_MODE),
                    )
                    .expect("rearm next start");
                    let listener = bind_secure_listener(&directory, policy)
                        .expect("next start after verified cleanup");
                    let live_token =
                        stale_socket_token_for_test(&directory, StaleSocketName::Authority);
                    assert_eq!(
                        cleanup_verified_stale_socket(&directory, policy, live_token),
                        Err(TransportError::SocketPolicy)
                    );
                    assert!(directory.join("authority.sock").exists());

                    let replacement_token =
                        stale_socket_token_for_test(&directory, StaleSocketName::Authority);
                    let original = directory.join("created.sock");
                    let published = directory.join("authority.sock");
                    std::fs::rename(&published, &original).expect("move original socket");
                    let replacement = UnixListener::bind(&published).expect("bind replacement");
                    assert_eq!(
                        cleanup_verified_stale_socket(&directory, policy, replacement_token),
                        Err(TransportError::SocketPolicy)
                    );
                    assert!(published.exists());
                    drop(listener);
                    assert!(published.exists());
                    drop(replacement);
                    std::fs::remove_file(published).expect("remove replacement socket");
                    std::fs::remove_file(original).expect("remove original socket");

                    std::fs::set_permissions(
                        &directory,
                        Permissions::from_mode(AUTHORITY_DIRECTORY_BIRTH_MODE),
                    )
                    .expect("rearm one-shot cleanup");
                    assert!(matches!(
                        bind_secure_listener_inner(
                            &directory,
                            policy,
                            Some(PostBindFailure::CrashAfterBind),
                        ),
                        Err(TransportError::SocketCleanupQuarantine)
                    ));
                    let first_token =
                        stale_socket_token_for_test(&directory, StaleSocketName::Pending);
                    let mut hardened = HardenedProcess {
                        runner_channel_available: true,
                        bun_listener_available: true,
                        probe_listener_available: true,
                        stale_cleanup_available: true,
                    };
                    assert_eq!(hardened.consume_stale_cleanup(), Ok(()));
                    cleanup_verified_stale_socket(&directory, policy, first_token)
                        .expect("first one-shot cleanup");
                    assert!(matches!(
                        bind_secure_listener_inner(
                            &directory,
                            policy,
                            Some(PostBindFailure::CrashAfterBind),
                        ),
                        Err(TransportError::SocketCleanupQuarantine)
                    ));
                    assert_eq!(
                        hardened.consume_stale_cleanup(),
                        Err(TransportError::CapabilityConsumed)
                    );
                    assert!(directory.join("authority.sock.pending").exists());
                    let teardown_token =
                        stale_socket_token_for_test(&directory, StaleSocketName::Pending);
                    cleanup_verified_stale_socket(&directory, policy, teardown_token)
                        .expect("teardown second stale socket");
                }
                other => panic!("unknown secure socket helper role {other}"),
            }
        }

        #[test]
        #[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
        fn bun_bind_shared_guards_refuse_unhardened_and_wrong_ids() {
            if let Ok(role) = std::env::var("CKE2E_BIND_GUARD_ROLE") {
                let directory = std::path::PathBuf::from(
                    std::env::var("CKE2E_BIND_GUARD_DIRECTORY").expect("bind directory"),
                );
                set_umask_for_test(SIDECAR_UMASK);
                set_ids_for_test(
                    SIDECAR_UID,
                    if role == "wrong-ids" {
                        BUN_GID
                    } else {
                        SIDECAR_GID
                    },
                );
                set_dumpable_zero().expect("child dumpability");
                set_core_limit_zero().expect("child core limit");
                if role == "unhardened" {
                    assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) }, 0);
                }
                let result = bind_bun_authority_socket_in_test(&directory);
                let exit = match (role.as_str(), result) {
                    ("positive", Ok(listener)) => {
                        std::mem::forget(listener);
                        0
                    }
                    ("unhardened", Err(TransportError::ProcessHardening)) => 71,
                    ("wrong-ids", Err(TransportError::SocketPolicy)) => 72,
                    (_, Ok(listener)) => {
                        std::mem::forget(listener);
                        90
                    }
                    _ => 91,
                };
                std::process::exit(exit);
            }
            assert_eq!(
                effective_uid(),
                0,
                "bind guard test requires root for sidecar IDs"
            );
            let _guard = socket_exec_lock()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let root = temporary_directory("bind-guards");
            std::fs::set_permissions(&root, Permissions::from_mode(0o755))
                .expect("allow child to traverse test root");
            for (role, expected_exit) in [("positive", 0), ("unhardened", 71), ("wrong-ids", 72)] {
                let directory = root.join(role);
                std::fs::create_dir(&directory).expect("create bind directory");
                chown_for_test(&directory, SIDECAR_UID, BUN_GID);
                std::fs::set_permissions(
                    &directory,
                    Permissions::from_mode(AUTHORITY_DIRECTORY_BIRTH_MODE),
                )
                .expect("set transitional mode");
                let mut command =
                    Command::new(std::env::current_exe().expect("unit test executable"));
                let output = command
                    .arg("--exact")
                    .arg("aimock_v3_transport::platform::tests::bun_bind_shared_guards_refuse_unhardened_and_wrong_ids")
                    .arg("--ignored")
                    .arg("--nocapture")
                    .env("CKE2E_BIND_GUARD_ROLE", role)
                    .env("CKE2E_BIND_GUARD_DIRECTORY", &directory)
                    .output()
                    .expect("run bind guard child");
                assert_eq!(
                    output.status.code(),
                    Some(expected_exit),
                    "{role}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let socket = directory.join("authority.sock");
                if role == "positive" {
                    let metadata = std::fs::symlink_metadata(&socket).expect("published socket");
                    assert!(metadata.file_type().is_socket());
                    assert_eq!((metadata.uid(), metadata.gid()), (65_532, 65_531));
                    assert_eq!(metadata.mode() & 0o7777, 0o660);
                    std::fs::remove_file(socket).expect("remove published socket");
                } else {
                    assert_no_socket_nodes(&directory);
                }
                std::fs::remove_dir(&directory).expect("remove bind directory");
            }
            std::fs::remove_dir(root).expect("remove bind test root");
        }

        #[test]
        #[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
        fn secure_socket_birth_transition_peer_and_cleanup_are_exact() {
            assert_eq!(effective_uid(), 0, "exact UID/GID transition requires root");
            let _guard = socket_exec_lock()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let root = temporary_directory("production-socket");
            // The UID-switched helpers must traverse this root-owned parent even under umask 077.
            std::fs::set_permissions(&root, Permissions::from_mode(0o755))
                .expect("set traversable socket test root mode");
            let directory = root.join("authority-run");
            std::fs::create_dir(&directory).expect("create authority directory");
            chown_for_test(&directory, SIDECAR_UID, BUN_GID);
            std::fs::set_permissions(
                &directory,
                Permissions::from_mode(AUTHORITY_DIRECTORY_BIRTH_MODE),
            )
            .expect("set transitional mode");

            let mut sidecar = secure_socket_command("sidecar", &directory)
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("spawn sidecar helper");
            wait_for_socket_birth(&mut sidecar, &directory);

            let directory_metadata = std::fs::metadata(&directory).expect("steady directory");
            assert_eq!(directory_metadata.uid(), SIDECAR_UID);
            assert_eq!(directory_metadata.gid(), BUN_GID);
            assert_eq!(
                directory_metadata.mode() & 0o7777,
                AUTHORITY_DIRECTORY_STEADY_MODE
            );
            let socket_metadata = std::fs::symlink_metadata(directory.join("authority.sock"))
                .expect("socket metadata");
            assert!(socket_metadata.file_type().is_socket());
            assert_eq!(socket_metadata.uid(), SIDECAR_UID);
            assert_eq!(socket_metadata.gid(), BUN_GID);
            assert_eq!(socket_metadata.mode() & 0o7777, AUTHORITY_SOCKET_MODE);

            let mut bun = secure_socket_command("bun", &directory)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("run Bun helper");
            let bun_status = wait_child_bounded(&mut bun, Duration::from_secs(2));
            if !bun_status.success() {
                sidecar.kill().expect("kill failed sidecar helper");
                let _ = sidecar.wait();
                let output = bun.wait_with_output().expect("failed Bun output");
                panic!(
                    "Bun helper failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            let sidecar_status = wait_child_bounded(&mut sidecar, Duration::from_secs(2));
            let output = sidecar.wait_with_output().expect("wait sidecar helper");
            assert_eq!(output.status, sidecar_status);
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(!directory.join("authority.sock").exists());
            std::fs::remove_dir(&directory).expect("remove authority directory");
            std::fs::remove_dir(root).expect("remove socket test root");
        }

        #[test]
        #[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
        fn secure_probe_socket_birth_peer_and_cleanup_are_exact() {
            assert_eq!(
                effective_uid(),
                0,
                "exact probe UID/GID transition requires root"
            );
            let _guard = socket_exec_lock()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let root = temporary_directory("production-probe-socket");
            // The UID-switched helpers must traverse this root-owned parent even under umask 077.
            std::fs::set_permissions(&root, Permissions::from_mode(0o755))
                .expect("set traversable probe socket test root mode");
            let directory = root.join("authority-run");
            std::fs::create_dir(&directory).expect("create authority directory");
            chown_for_test(&directory, SIDECAR_UID, BUN_GID);
            std::fs::set_permissions(
                &directory,
                Permissions::from_mode(AUTHORITY_DIRECTORY_BIRTH_MODE),
            )
            .expect("set transitional mode");

            let mut sidecar = secure_socket_command("probe-sidecar", &directory)
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("spawn probe sidecar helper");
            wait_for_named_socket_birth(&mut sidecar, &directory, "authority-probe.sock");

            let socket_metadata = std::fs::symlink_metadata(directory.join("authority-probe.sock"))
                .expect("probe socket metadata");
            assert!(socket_metadata.file_type().is_socket());
            assert_eq!(socket_metadata.uid(), SIDECAR_UID);
            assert_eq!(socket_metadata.gid(), BUN_GID);
            assert_eq!(socket_metadata.mode() & 0o7777, AUTHORITY_SOCKET_MODE);

            let mut client = secure_socket_command("probe-client", &directory)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("run probe client helper");
            let client_status = wait_child_bounded(&mut client, Duration::from_secs(2));
            if !client_status.success() {
                sidecar.kill().expect("kill failed probe sidecar helper");
                let _ = sidecar.wait();
                let output = client
                    .wait_with_output()
                    .expect("failed probe client output");
                panic!(
                    "probe client helper failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            let sidecar_status = wait_child_bounded(&mut sidecar, Duration::from_secs(2));
            let output = sidecar
                .wait_with_output()
                .expect("wait probe sidecar helper");
            assert_eq!(output.status, sidecar_status);
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(!directory.join("authority-probe.sock").exists());
            std::fs::remove_dir(&directory).expect("remove authority directory");
            std::fs::remove_dir(root).expect("remove probe socket test root");
        }

        #[test]
        fn socket_birth_mode_and_replacement_cleanup_fail_closed() {
            let _guard = socket_exec_lock()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for role in [
                "birth-negative",
                "replacement",
                "failure-edges",
                "stale-cleanup",
            ] {
                let root = temporary_directory(role);
                std::fs::set_permissions(
                    &root,
                    Permissions::from_mode(AUTHORITY_DIRECTORY_BIRTH_MODE),
                )
                .expect("set helper directory mode");
                let output = secure_socket_command(role, &root)
                    .output()
                    .expect("run socket policy helper");
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                std::fs::remove_dir(root).expect("remove helper directory");
            }
        }

        fn read_frame_from_peer(peer: &mut UnixStream) -> Vec<u8> {
            let mut prefix = [0_u8; FRAME_PREFIX_BYTES];
            peer.read_exact(&mut prefix).expect("response prefix");
            let mut payload = vec![0_u8; u64::from_be_bytes(prefix) as usize];
            peer.read_exact(&mut payload).expect("response payload");
            payload
        }

        fn assert_closed_without_response(peer: &mut UnixStream) {
            let mut byte = [0_u8; 1];
            assert_eq!(peer.read(&mut byte).expect("closed peer read"), 0);
        }

        fn unreachable_parser(_: &[u8]) -> Result<Value, WireError> {
            unreachable!("closed sessions never invoke parsers")
        }

        fn verified_transport_session_for_test() -> VerifiedTransportSession {
            verified_transport_session_for_authority_test('0')
        }

        fn verified_transport_session_for_authority_test(
            authority_session: char,
        ) -> VerifiedTransportSession {
            verified_transport_session_with_bindings_for_test(&request_bindings_for_test(
                authority_session,
            ))
        }

        fn verified_transport_session_with_bindings_for_test(
            bindings: &RequestBindingsForTest,
        ) -> VerifiedTransportSession {
            VerifiedTransportSession {
                authority_session_id: decode_test_hex(&bindings.authority_session_id),
                receiver_enrollment_digest: decode_test_hex(&bindings.receiver_enrollment_digest),
                process_activation_digest: decode_test_hex(&bindings.process_activation_digest),
                freshness_head_digest: decode_test_hex(&bindings.freshness_head_digest),
                admission_head_digest: decode_test_hex(&bindings.admission_head_digest),
                volume_enrollment_head_digest: decode_test_hex(
                    &bindings.volume_enrollment_head_digest,
                ),
                expected_peer: PeerCredentials {
                    uid: effective_uid(),
                    gid: effective_gid(),
                },
            }
        }

        fn decode_test_hex(value: &str) -> [u8; 32] {
            let object = serde_json::Map::from_iter([("value".to_owned(), json!(value))]);
            decode_hex32_field(&object, "value").expect("test hex32")
        }

        fn test_transport(stream: UnixStream, timeout: Duration) -> UnixFrameTransport {
            let mut transport = UnixFrameTransport::from_stream(stream).expect("test transport");
            transport.read_deadline = ProgressDeadline::new(timeout);
            transport
        }

        fn framed(payload: &[u8]) -> Vec<u8> {
            let mut frame = (payload.len() as u64).to_be_bytes().to_vec();
            frame.extend_from_slice(payload);
            frame
        }

        #[derive(Clone)]
        struct RequestBindingsForTest {
            authority_session_id: String,
            receiver_enrollment_digest: String,
            process_activation_digest: String,
            freshness_head_digest: String,
            admission_head_digest: String,
            volume_enrollment_head_digest: String,
        }

        fn request_bindings_for_test(authority_session: char) -> RequestBindingsForTest {
            RequestBindingsForTest {
                authority_session_id: session_id(authority_session),
                receiver_enrollment_digest: session_id('0'),
                process_activation_digest: session_id('0'),
                freshness_head_digest: session_id('0'),
                admission_head_digest: session_id('0'),
                volume_enrollment_head_digest: session_id('0'),
            }
        }

        fn distinct_request_bindings_for_test() -> RequestBindingsForTest {
            RequestBindingsForTest {
                authority_session_id: session_id('a'),
                receiver_enrollment_digest: session_id('1'),
                process_activation_digest: session_id('2'),
                freshness_head_digest: session_id('3'),
                admission_head_digest: session_id('4'),
                volume_enrollment_head_digest: session_id('5'),
            }
        }

        fn session_id(byte: char) -> String {
            byte.to_string().repeat(64)
        }

        fn close_client_request(request_id: &str, authority_session_id: &str) -> Vec<u8> {
            let bindings = request_bindings_for_test(
                authority_session_id
                    .chars()
                    .next()
                    .expect("authority session byte"),
            );
            close_client_request_with_bindings(request_id, &bindings)
        }

        fn close_client_request_with_bindings(
            request_id: &str,
            bindings: &RequestBindingsForTest,
        ) -> Vec<u8> {
            canonicalize_v3_value_for_testing(&json!({
                "schemaVersion":"chaos.aimock-close-client/v1",
                "operation":"CloseClient",
                "requestId":request_id,
                "authoritySessionId":bindings.authority_session_id,
                "receiverEnrollmentDigest":bindings.receiver_enrollment_digest,
                "processActivationDigest":bindings.process_activation_digest,
                "freshnessHeadDigest":bindings.freshness_head_digest,
                "admissionHeadDigest":bindings.admission_head_digest,
                "volumeEnrollmentHeadDigest":bindings.volume_enrollment_head_digest,
                "closeReason":"ClientRequested"
            }))
        }

        fn close_client_response(request_id: &str, authority_session_id: &str) -> Vec<u8> {
            canonicalize_v3_value_for_testing(&json!({
                "schemaVersion":"chaos.aimock-close-client-response/v1",
                "operation":"CloseClient",
                "requestId":request_id,
                "authoritySessionId":authority_session_id,
                "result":{"tag":"CloseClientAcknowledged","closed":true}
            }))
        }

        fn inspect_request(request_id: &str) -> Vec<u8> {
            let digest = "0".repeat(64);
            canonicalize_v3_value_for_testing(&json!({
                "schemaVersion":"chaos.aimock-inspect-request/v1",
                "operation":"Inspect",
                "requestId":request_id,
                "authoritySessionId":digest,
                "receiverEnrollmentDigest":digest,
                "processActivationDigest":digest,
                "freshnessHeadDigest":digest,
                "admissionHeadDigest":digest,
                "volumeEnrollmentHeadDigest":digest
            }))
        }

        fn assert_receive_error(bytes: Vec<u8>, expected: TransportError) {
            let (receiver, mut sender) = TestUnixStream::pair().expect("socketpair");
            sender.write_all(&bytes).expect("test bytes");
            drop(sender);
            let mut transport = test_transport(receiver, Duration::from_secs(1));
            assert_eq!(
                transport.receive_frame(V3CapClass::Operation64),
                Err(expected)
            );
        }

        fn assert_parser_not_called_for_ancillary(session: &mut AuthenticatedUnixSession) {
            let called = AtomicBool::new(false);
            let result = session.receive_request(V3CapClass::Operation64, |bytes| {
                called.store(true, Ordering::SeqCst);
                parse_v3_artifact_for_parity(bytes, V3Schema::InspectRequest)
            });
            assert_eq!(result, Err(TransportError::AncillaryData));
            assert!(!called.load(Ordering::SeqCst));
        }

        fn send_rights(stream: &UnixStream, bytes: &[u8], descriptors: &[RawFd]) {
            send_control(
                stream,
                bytes,
                libc::SCM_RIGHTS,
                descriptors.as_ptr().cast(),
                std::mem::size_of_val(descriptors),
            );
        }

        fn send_credentials(stream: &UnixStream, bytes: &[u8]) {
            let credentials = libc::ucred {
                pid: std::process::id() as i32,
                uid: effective_uid(),
                gid: effective_gid(),
            };
            send_control(
                stream,
                bytes,
                libc::SCM_CREDENTIALS,
                (&raw const credentials).cast(),
                size_of::<libc::ucred>(),
            );
        }

        fn send_control(
            stream: &UnixStream,
            bytes: &[u8],
            control_type: libc::c_int,
            data: *const libc::c_void,
            data_length: usize,
        ) {
            let header_length = cmsg_align(size_of::<libc::cmsghdr>());
            let cmsg_length = header_length + data_length;
            let control_length = cmsg_align(cmsg_length);
            let words = control_length.div_ceil(size_of::<usize>());
            let mut control = vec![0_usize; words];
            let control_bytes = control.as_mut_ptr().cast::<u8>();
            let header = libc::cmsghdr {
                cmsg_len: cmsg_length,
                cmsg_level: libc::SOL_SOCKET,
                cmsg_type: control_type,
            };
            // The aligned backing allocation satisfies cmsghdr, and all copied ranges were sized above.
            unsafe {
                ptr::write(control_bytes.cast::<libc::cmsghdr>(), header);
                ptr::copy_nonoverlapping(
                    data.cast::<u8>(),
                    control_bytes.add(header_length),
                    data_length,
                );
            }
            let mut iov = libc::iovec {
                iov_base: bytes.as_ptr().cast_mut().cast(),
                iov_len: bytes.len(),
            };
            let mut message: libc::msghdr = unsafe { zeroed() };
            message.msg_iov = &mut iov;
            message.msg_iovlen = 1;
            message.msg_control = control_bytes.cast();
            message.msg_controllen = control_length;
            let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &message, libc::MSG_NOSIGNAL) };
            assert_eq!(sent, bytes.len() as isize, "sendmsg control failed");
        }

        fn set_passcred(descriptor: RawFd) {
            let enabled: libc::c_int = 1;
            assert_eq!(
                unsafe {
                    libc::setsockopt(
                        descriptor,
                        libc::SOL_SOCKET,
                        libc::SO_PASSCRED,
                        (&raw const enabled).cast(),
                        size_of::<libc::c_int>() as libc::socklen_t,
                    )
                },
                0
            );
        }

        fn wait_for_socket_birth(child: &mut std::process::Child, directory: &Path) {
            wait_for_named_socket_birth(child, directory, "authority.sock");
        }

        fn wait_for_named_socket_birth(
            child: &mut std::process::Child,
            directory: &Path,
            socket_name: &str,
        ) {
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                if directory.join(socket_name).exists() {
                    return;
                }
                if let Some(status) = child.try_wait().expect("poll sidecar before birth") {
                    panic!("sidecar failed before socket birth: {status}");
                }
                if Instant::now() >= deadline {
                    child.kill().expect("kill sidecar before birth");
                    let _ = child.wait();
                    panic!("sidecar timed out before socket birth");
                }
                thread::sleep(Duration::from_millis(10));
            }
        }

        fn wait_child_bounded(
            child: &mut std::process::Child,
            timeout: Duration,
        ) -> std::process::ExitStatus {
            let deadline = Instant::now() + timeout;
            loop {
                if let Some(status) = child.try_wait().expect("poll child") {
                    return status;
                }
                if Instant::now() >= deadline {
                    child.kill().expect("kill timed-out child");
                    return child.wait().expect("wait timed-out child");
                }
                thread::sleep(Duration::from_millis(10));
            }
        }

        fn assert_no_socket_nodes(directory: &Path) {
            assert!(!directory.join("authority.sock.pending").exists());
            assert!(!directory.join("authority.sock").exists());
            assert!(!directory.join("authority-probe.sock.pending").exists());
            assert!(!directory.join("authority-probe.sock").exists());
        }

        fn stale_socket_token_for_test(
            directory: &Path,
            name: StaleSocketName,
        ) -> VerifiedStaleSocketCleanup {
            let directory_metadata =
                std::fs::metadata(directory).expect("stale directory metadata");
            let socket_name = match name {
                StaleSocketName::Pending => "authority.sock.pending",
                StaleSocketName::Authority => "authority.sock",
                StaleSocketName::ProbePending => "authority-probe.sock.pending",
                StaleSocketName::Probe => "authority-probe.sock",
            };
            let socket_metadata = std::fs::symlink_metadata(directory.join(socket_name))
                .expect("stale socket metadata");
            let token = VerifiedStaleSocketCleanup {
                old_receiver_enrollment_digest: decode_test_hex(&session_id('1')),
                old_process_activation_digest: decode_test_hex(&session_id('2')),
                old_sidecar_death_proof_digest: decode_test_hex(&session_id('3')),
                old_sidecar_identity_digest: decode_test_hex(&session_id('4')),
                receiver_supersession_digest: decode_test_hex(&session_id('5')),
                receiver_supersession_receipt: store_append_receipt_for_transport_test(6),
                new_process_activation_digest: decode_test_hex(&session_id('7')),
                authority_ready_digest: decode_test_hex(&session_id('8')),
                authority_ready_receipt: store_append_receipt_for_transport_test(9),
                directory_device: directory_metadata.dev(),
                directory_inode: directory_metadata.ino(),
                socket_device: socket_metadata.dev(),
                socket_inode: socket_metadata.ino(),
                name,
            };
            let distinct_lineage = BTreeSet::from([
                token.old_receiver_enrollment_digest,
                token.old_process_activation_digest,
                token.old_sidecar_death_proof_digest,
                token.old_sidecar_identity_digest,
                token.receiver_supersession_digest,
                token.new_process_activation_digest,
                token.authority_ready_digest,
            ]);
            assert_eq!(distinct_lineage.len(), 7);
            assert_ne!(
                token.receiver_supersession_receipt.sequence(),
                token.authority_ready_receipt.sequence()
            );
            token
        }

        fn socket_exec_lock() -> &'static Mutex<()> {
            static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
            LOCK.get_or_init(|| Mutex::new(()))
        }

        fn secure_socket_command(role: &str, directory: &Path) -> Command {
            let mut command = Command::new(std::env::current_exe().expect("unit test executable"));
            command
                .arg("--exact")
                .arg("aimock_v3_transport::platform::tests::secure_socket_exec_helper")
                .arg("--nocapture")
                .env("CKE2E_SECURE_SOCKET_ROLE", role)
                .env("CKE2E_SECURE_SOCKET_DIRECTORY", directory)
                .stdin(Stdio::null());
            command
        }

        fn open_test_path(path: &Path, flags: libc::c_int) -> OwnedFd {
            let path = CString::new(path.as_os_str().as_bytes()).expect("test open path");
            let descriptor = unsafe { libc::open(path.as_ptr(), flags | libc::O_CLOEXEC) };
            assert!(descriptor >= 0, "test open failed");
            unsafe { OwnedFd::from_raw_fd(descriptor) }
        }

        fn make_fifo_for_test(path: &Path) {
            let path = CString::new(path.as_os_str().as_bytes()).expect("fifo path");
            assert_eq!(
                unsafe { libc::mkfifo(path.as_ptr(), 0o600) },
                0,
                "mkfifo failed"
            );
        }

        fn set_umask_for_test(mask: u32) {
            unsafe {
                libc::umask(mask as libc::mode_t);
            }
        }

        fn set_ids_for_test(uid: u32, gid: u32) {
            assert_eq!(unsafe { libc::setgid(gid) }, 0, "setgid failed");
            assert_eq!(unsafe { libc::setuid(uid) }, 0, "setuid failed");
        }

        fn chown_for_test(path: &Path, uid: u32, gid: u32) {
            let path = CString::new(path.as_os_str().as_bytes()).expect("chown path");
            assert_eq!(
                unsafe { libc::chown(path.as_ptr(), uid, gid) },
                0,
                "chown failed"
            );
        }

        fn current_policy() -> SocketPolicy {
            SocketPolicy {
                directory_uid: effective_uid(),
                directory_gid: effective_gid(),
                socket_uid: effective_uid(),
                socket_gid: effective_gid(),
                peer_uid: effective_uid(),
                peer_gid: effective_gid(),
            }
        }

        fn temporary_directory(label: &str) -> std::path::PathBuf {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("chaos-wire-{label}-{}-{nonce}", std::process::id()));
            std::fs::create_dir(&path).expect("create test directory");
            let metadata = std::fs::metadata(&path).expect("test directory metadata");
            assert_eq!(metadata.uid(), effective_uid());
            assert_eq!(metadata.gid(), effective_gid());
            path
        }
    }
}

#[cfg(test)]
mod bootstrap_v2_transport_tests {
    use std::collections::BTreeSet;
    use std::io::Read;

    use serde_json::{Value, json};

    use super::*;

    fn canonical_payload(length: usize) -> Vec<u8> {
        assert!(length >= 8);
        let mut payload = Vec::with_capacity(length);
        payload.extend_from_slice(b"{\"p\":\"");
        payload.resize(length - 2, b'a');
        payload.extend_from_slice(b"\"}");
        assert_eq!(payload.len(), length);
        payload
    }

    fn boundary_frame_with_kind(route: &Value, frame_kind: &str, payload_length: usize) -> Vec<u8> {
        let payload = canonical_payload(payload_length);
        let frame = json!({
            "schemaVersion": "chaos.bootstrap-frame/v2",
            "tag": "BootstrapFrame",
            "frameKind": frame_kind,
            "schemaId": route["schemaId"],
            "encoding": route["encoding"],
            "payloadBase64": BASE64.encode(&payload),
            "decodedLength": payload.len(),
            "payloadSha256": hex::encode(Sha256::digest(&payload)),
        });
        crate::canonical_value(&frame).into_bytes()
    }

    fn boundary_frame(route: &Value, payload_length: usize) -> Vec<u8> {
        boundary_frame_with_kind(
            route,
            route["frameKind"].as_str().expect("route frame kind"),
            payload_length,
        )
    }

    fn challenge_with_checkpoint(session_checkpoint: Value) -> Vec<u8> {
        crate::canonical_value(&json!({
            "schemaVersion": "chaos.aimock-sidecar-bootstrap-challenge/v2",
            "tag": "SidecarBootstrapChallenge",
            "protocolVersion": 2,
            "sessionCheckpoint": session_checkpoint,
        }))
        .into_bytes()
    }

    fn dispatch_routes() -> &'static Vec<Value> {
        bootstrap_v2_catalog()
            .expect("embedded bootstrap-v2 catalog")
            .pointer("/catalogRegistrations/dispatchRoutes")
            .and_then(Value::as_array)
            .expect("bootstrap-v2 dispatch routes")
    }

    #[test]
    fn receiver_key_publication_transport_is_reclaimed_only_from_complete() {
        let (accepted, mut accepted_peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let accepted = BootstrapV2FrameChannel::from_test_stream_at_state(
            accepted,
            BootstrapV2ConnectionState::Complete,
        );
        let mut post_bootstrap = accepted
            .into_post_bootstrap()
            .expect("Complete returns the established runner transport");
        post_bootstrap
            .send_frame(b"{}")
            .expect("only the reclaimed lifecycle transport can publish a receiver key");
        let mut prefix = [0_u8; FRAME_PREFIX_BYTES];
        accepted_peer.read_exact(&mut prefix).unwrap();
        let mut frame = vec![0_u8; u64::from_be_bytes(prefix) as usize];
        accepted_peer.read_exact(&mut frame).unwrap();
        assert_eq!(frame, b"{}");
        drop(accepted_peer);

        for state in [
            BootstrapV2ConnectionState::AwaitingChallenge,
            BootstrapV2ConnectionState::AwaitingAdmissionCarrier,
            BootstrapV2ConnectionState::Refused,
        ] {
            let (stream, peer) = std::os::unix::net::UnixStream::pair().unwrap();
            let channel = BootstrapV2FrameChannel::from_test_stream_at_state(stream, state);
            let rejection = channel
                .into_post_bootstrap()
                .err()
                .expect("non-Complete bootstrap state must not yield a lifecycle channel");
            assert_eq!(
                rejection.code,
                BootstrapV2TransportRejectionCode::LifecycleTransportBeforeComplete
            );
            drop(peer);
        }
    }

    fn complete_connection_at_count(target: usize) -> BootstrapV2ConnectionAccounting {
        let mut connection = BootstrapV2ConnectionAccounting::new(BootstrapV2ReplayMode::Genesis);
        connection.record_challenge(1).expect("record challenge");
        connection
            .record_inbound_frame(BootstrapV2IngressKind::ChallengeAccepted, 1)
            .expect("record acceptance recipe");
        connection
            .record_inbound_frame(BootstrapV2IngressKind::PostAppendAcceptanceCarrier, 1)
            .expect("record acceptance post-append carrier");
        for _ in 0..target - 3 {
            connection
                .record_inbound_frame(BootstrapV2IngressKind::EpochFrame, 1)
                .expect("record nonterminal epoch frame");
        }
        connection
            .record_inbound_frame(BootstrapV2IngressKind::EpochManifest, 1)
            .expect("record terminal epoch manifest");
        connection
    }

    #[test]
    fn every_v2_dispatch_class_accepts_its_cap_and_rejects_cap_plus_one() {
        let routes = dispatch_routes();
        assert_eq!(routes.len(), 43, "closed BootstrapFrameV2 route count");
        let mut registrations = BTreeSet::new();
        let mut yaml_routes = 0;
        for route in routes {
            let frame_kind = route["frameKind"].as_str().expect("frame kind");
            let schema_id = route["schemaId"].as_str().expect("schema ID");
            let encoding = route["encoding"].as_str().expect("encoding");
            let expected_registration = route["registrationId"].as_str().expect("registration ID");
            let (registration, limit, predecessor_arm) =
                bootstrap_v2_route_limit(frame_kind, schema_id, encoding).expect("route cap");
            assert_eq!(predecessor_arm, None);
            assert_eq!(registration, expected_registration);
            assert!(registrations.insert(registration.clone()));
            if matches!(encoding, "CanonicalYaml" | "ExactSourceYaml") {
                yaml_routes += 1;
            }

            let at_cap = boundary_frame(route, limit);
            assert!(
                at_cap.len() <= BOOTSTRAP_V2_FRAME_PAYLOAD_LIMIT,
                "{registration}: cap wrapper must fit the v2 raw-frame cap"
            );
            let dispatch = inspect_bootstrap_v2_frame(&at_cap)
                .unwrap_or_else(|error| panic!("{registration}: cap rejected: {error:?}"));
            assert_eq!(dispatch.registration_id, registration);
            assert_eq!(dispatch.decoded_payload_limit, limit);

            let over_cap = boundary_frame(route, limit + 1);
            assert_eq!(
                inspect_bootstrap_v2_frame(&over_cap)
                    .expect_err("cap plus one must reject")
                    .code,
                BootstrapV2TransportRejectionCode::FramePayloadLimitExceeded,
                "{registration}: wrong cap-plus-one rejection"
            );
        }
        assert_eq!(registrations.len(), 43);
        assert_eq!(
            yaml_routes, 3,
            "all deferred YAML manifest routes are carried"
        );
    }

    #[test]
    fn v2_raw_frame_metadata_and_challenge_boundaries_are_inclusive() {
        assert!(enforce_bootstrap_v2_raw_frame_limit(BOOTSTRAP_V2_FRAME_PAYLOAD_LIMIT).is_ok());
        assert_eq!(
            enforce_bootstrap_v2_raw_frame_limit(BOOTSTRAP_V2_FRAME_PAYLOAD_LIMIT + 1)
                .expect_err("raw frame cap plus one")
                .code,
            BootstrapV2TransportRejectionCode::RawFrameLimitExceeded,
        );
        assert!(enforce_bootstrap_v2_metadata_limit(BOOTSTRAP_V2_FRAME_METADATA_LIMIT).is_ok());
        assert_eq!(
            enforce_bootstrap_v2_metadata_limit(BOOTSTRAP_V2_FRAME_METADATA_LIMIT + 1)
                .expect_err("metadata cap plus one")
                .code,
            BootstrapV2TransportRejectionCode::FrameMetadataLimitExceeded,
        );
        assert!(enforce_bootstrap_v2_challenge_limit(BOOTSTRAP_V2_CHALLENGE_PAYLOAD_LIMIT).is_ok());
        assert_eq!(
            enforce_bootstrap_v2_challenge_limit(BOOTSTRAP_V2_CHALLENGE_PAYLOAD_LIMIT + 1)
                .expect_err("challenge cap plus one")
                .code,
            BootstrapV2TransportRejectionCode::InvalidChallengeFrame,
        );
    }

    #[test]
    fn v2_aggregate_wire_budget_accepts_exactly_24_mib_and_rejects_the_next_frame() {
        let mut budget = BootstrapV2ConnectionBudget::new();
        for _ in 0..11 {
            enforce_bootstrap_v2_raw_frame_limit(BOOTSTRAP_V2_FRAME_PAYLOAD_LIMIT)
                .expect("individual max frame");
            budget
                .admit_payload(BOOTSTRAP_V2_FRAME_PAYLOAD_LIMIT)
                .expect("individual frame inside aggregate");
        }
        let final_wire_bytes = BOOTSTRAP_V2_AGGREGATE_CONNECTION_LIMIT - budget.wire_bytes;
        let final_payload_bytes = final_wire_bytes - FRAME_PREFIX_BYTES;
        enforce_bootstrap_v2_raw_frame_limit(final_payload_bytes).expect("final individual frame");
        budget
            .admit_payload(final_payload_bytes)
            .expect("exact aggregate boundary");
        assert_eq!(budget.wire_bytes, BOOTSTRAP_V2_AGGREGATE_CONNECTION_LIMIT);

        let mut over_budget = BootstrapV2ConnectionBudget::new();
        for _ in 0..11 {
            over_budget
                .admit_payload(BOOTSTRAP_V2_FRAME_PAYLOAD_LIMIT)
                .expect("individual max frame");
        }
        assert_eq!(
            over_budget
                .admit_payload(final_payload_bytes + 1)
                .expect_err("aggregate cap plus one byte")
                .code,
            BootstrapV2TransportRejectionCode::AggregateConnectionLimitExceeded,
        );
        assert_eq!(
            over_budget.wire_bytes + FRAME_PREFIX_BYTES + final_payload_bytes + 1,
            BOOTSTRAP_V2_AGGREGATE_CONNECTION_LIMIT + 1,
        );
    }

    #[test]
    fn v2_71_frame_connection_succeeds() {
        let connection = complete_connection_at_count(71);
        assert_eq!(connection.inbound_frame_count, 71);
        assert_eq!(connection.state, BootstrapV2ConnectionState::Complete);
    }

    #[test]
    fn v2_terminal_slots_46_through_71_are_accepted_but_nonterminal_71_is_rejected() {
        for target in
            BOOTSTRAP_V2_MIN_CONNECTION_INBOUND_FRAMES..=BOOTSTRAP_V2_MAX_CONNECTION_INBOUND_FRAMES
        {
            let connection = complete_connection_at_count(target);
            assert_eq!(connection.inbound_frame_count, target);
            assert_eq!(connection.state, BootstrapV2ConnectionState::Complete);
        }

        let mut below = BootstrapV2ConnectionAccounting::new(BootstrapV2ReplayMode::Genesis);
        below.record_challenge(1).expect("challenge");
        below
            .record_inbound_frame(BootstrapV2IngressKind::ChallengeAccepted, 1)
            .expect("acceptance recipe");
        below
            .record_inbound_frame(BootstrapV2IngressKind::PostAppendAcceptanceCarrier, 1)
            .expect("acceptance carrier");
        for _ in 0..BOOTSTRAP_V2_MIN_CONNECTION_INBOUND_FRAMES - 3 - 1 {
            below
                .record_inbound_frame(BootstrapV2IngressKind::EpochFrame, 1)
                .expect("short epoch frame");
        }
        assert_eq!(
            below
                .record_inbound_frame(BootstrapV2IngressKind::EpochManifest, 1)
                .expect_err("45 inbound frames must reject")
                .code,
            BootstrapV2TransportRejectionCode::FrameCountBelowMinimum,
        );

        let mut nonterminal = BootstrapV2ConnectionAccounting::new(BootstrapV2ReplayMode::Genesis);
        nonterminal.record_challenge(1).expect("challenge");
        nonterminal
            .record_inbound_frame(BootstrapV2IngressKind::ChallengeAccepted, 1)
            .expect("acceptance recipe");
        nonterminal
            .record_inbound_frame(BootstrapV2IngressKind::PostAppendAcceptanceCarrier, 1)
            .expect("acceptance carrier");
        for _ in 0..BOOTSTRAP_V2_MAX_CONNECTION_INBOUND_FRAMES - 3 {
            nonterminal
                .record_inbound_frame(BootstrapV2IngressKind::EpochFrame, 1)
                .expect("maximum prior frame");
        }
        assert_eq!(nonterminal.inbound_frame_count, 70);
        assert_eq!(
            nonterminal
                .record_inbound_frame(BootstrapV2IngressKind::EpochFrame, 1)
                .expect_err("a nonterminal slot 71 forces a 72nd terminal frame")
                .code,
            BootstrapV2TransportRejectionCode::FrameCountAboveMaximum,
        );
    }

    #[test]
    fn regate_wire_carriage_inventory_is_extracted_and_each_mandate_is_attempted() {
        let regate = include_str!("../../../docs/chaos-aimock-bootstrap-v2-regate.md");
        let mandates = regate
            .split("\n\n")
            .filter(|paragraph| {
                paragraph.contains("transmits and verifies")
                    || paragraph.contains("returns its full carrier")
                    || paragraph.contains("returns the refusal carrier")
            })
            .collect::<Vec<_>>();
        assert_eq!(
            mandates.len(),
            3,
            "the executable wire-carriage inventory must track the extracted prose inventory"
        );

        for mandate in mandates {
            let mut connection =
                BootstrapV2ConnectionAccounting::new(if mandate.contains("predecessor") {
                    BootstrapV2ReplayMode::Retained
                } else {
                    BootstrapV2ReplayMode::Genesis
                });
            connection.record_challenge(1).expect("challenge");
            if mandate.contains("predecessor") {
                connection
                    .record_inbound_frame(
                        BootstrapV2IngressKind::Predecessor(BootstrapV2PredecessorArm::Accepted),
                        1,
                    )
                    .expect("the extracted predecessor mandate is attempted");
            } else if mandate.contains("refusal carrier") {
                connection
                    .record_inbound_frame(BootstrapV2IngressKind::ChallengeRefused, 1)
                    .expect("the extracted refusal append mandate is attempted");
                connection
                    .record_inbound_frame(BootstrapV2IngressKind::PostAppendRefusalCarrier, 1)
                    .expect("the extracted refusal carriage mandate is attempted");
            } else {
                connection
                    .record_inbound_frame(BootstrapV2IngressKind::ChallengeAccepted, 1)
                    .expect("the extracted acceptance append mandate is attempted");
                connection
                    .record_inbound_frame(BootstrapV2IngressKind::PostAppendAcceptanceCarrier, 1)
                    .expect("the extracted acceptance carriage mandate is attempted");
            }
        }
    }

    #[test]
    fn v2_refusal_post_append_carrier_is_terminal_and_must_precede_closed_state() {
        let mut connection = BootstrapV2ConnectionAccounting::new(BootstrapV2ReplayMode::Genesis);
        connection.record_challenge(1).expect("challenge");
        connection
            .record_inbound_frame(BootstrapV2IngressKind::ChallengeRefused, 1)
            .expect("refusal recipe remains nonterminal until its append evidence arrives");
        assert_eq!(
            connection
                .record_inbound_frame(BootstrapV2IngressKind::EpochFrame, 1)
                .expect_err("refusal recipe cannot close before append evidence")
                .code,
            BootstrapV2TransportRejectionCode::UnexpectedHandshakeFrame,
        );
        connection
            .record_inbound_frame(BootstrapV2IngressKind::PostAppendRefusalCarrier, 1)
            .expect("refusal carrier performs the closing transition");
        assert_eq!(connection.state, BootstrapV2ConnectionState::Refused);
        assert_eq!(
            connection
                .record_inbound_frame(BootstrapV2IngressKind::EpochFrame, 1)
                .expect_err("closed refusal cannot have a successor")
                .code,
            BootstrapV2TransportRejectionCode::SuccessorFrame,
        );
    }

    #[test]
    fn v2_acceptance_requires_its_post_append_carrier_before_epoch_frames() {
        let mut connection = BootstrapV2ConnectionAccounting::new(BootstrapV2ReplayMode::Genesis);
        connection.record_challenge(1).expect("challenge");
        connection
            .record_inbound_frame(BootstrapV2IngressKind::ChallengeAccepted, 1)
            .expect("acceptance recipe");
        assert_eq!(
            connection
                .record_inbound_frame(BootstrapV2IngressKind::EpochFrame, 1)
                .expect_err("acceptance recipe alone is insufficient")
                .code,
            BootstrapV2TransportRejectionCode::UnexpectedHandshakeFrame,
        );
        connection
            .record_inbound_frame(BootstrapV2IngressKind::PostAppendAcceptanceCarrier, 1)
            .expect("acceptance carrier opens epoch reception");
        connection
            .record_inbound_frame(BootstrapV2IngressKind::EpochFrame, 1)
            .expect("epoch follows acceptance append evidence");
    }

    #[test]
    fn v2_t2_t9_and_t12_each_require_an_immediate_post_append_carrier() {
        for frame_kind in [
            "ExecutorEpochAdmission",
            "EadDurableDecision",
            "CampaignAdmitted",
        ] {
            let route = dispatch_routes()
                .iter()
                .find(|route| route["frameKind"] == frame_kind)
                .expect("admission route");
            let dispatch = inspect_bootstrap_v2_frame(&boundary_frame(route, 8))
                .expect("admission frame dispatches");
            assert_eq!(
                dispatch.ingress_kind,
                BootstrapV2IngressKind::AdmissionAppend
            );

            let mut connection =
                BootstrapV2ConnectionAccounting::new(BootstrapV2ReplayMode::Genesis);
            connection.record_challenge(1).expect("challenge");
            connection
                .record_inbound_frame(BootstrapV2IngressKind::ChallengeAccepted, 1)
                .expect("acceptance recipe");
            connection
                .record_inbound_frame(BootstrapV2IngressKind::PostAppendAcceptanceCarrier, 1)
                .expect("acceptance carrier");
            connection
                .record_inbound_frame(dispatch.ingress_kind, 1)
                .expect("admission recipe");
            assert_eq!(
                connection
                    .record_inbound_frame(BootstrapV2IngressKind::EpochFrame, 1)
                    .expect_err("admission recipe cannot be followed by another epoch recipe")
                    .code,
                BootstrapV2TransportRejectionCode::UnexpectedEpochFrame,
                "{frame_kind}",
            );
            connection
                .record_inbound_frame(BootstrapV2IngressKind::PostAppendAcceptanceCarrier, 1)
                .expect("admission carrier reopens epoch reception");
        }
    }

    #[test]
    fn v2_connection_frame_cap_vectors_cover_acceptance_and_refusal_arms() {
        let acceptance = complete_connection_at_count(BOOTSTRAP_V2_MAX_CONNECTION_INBOUND_FRAMES);
        assert_eq!(acceptance.inbound_frame_count, 71);

        for replay_mode in [
            BootstrapV2ReplayMode::Genesis,
            BootstrapV2ReplayMode::Retained,
        ] {
            let mut refusal = BootstrapV2ConnectionAccounting::new(replay_mode);
            refusal.record_challenge(1).expect("challenge");
            if replay_mode == BootstrapV2ReplayMode::Retained {
                refusal
                    .record_inbound_frame(
                        BootstrapV2IngressKind::Predecessor(BootstrapV2PredecessorArm::Accepted),
                        1,
                    )
                    .expect("optional predecessor");
            }
            refusal
                .record_inbound_frame(BootstrapV2IngressKind::ChallengeRefused, 1)
                .expect("refusal recipe");
            refusal
                .record_inbound_frame(BootstrapV2IngressKind::PostAppendRefusalCarrier, 1)
                .expect("terminal refusal carrier");
            assert!(refusal.inbound_frame_count <= BOOTSTRAP_V2_MAX_CONNECTION_INBOUND_FRAMES);
            assert_eq!(refusal.state, BootstrapV2ConnectionState::Refused);
        }
    }

    #[test]
    fn v2_refused_predecessor_routes_to_refusal_schema_and_cap() {
        let refused_route = dispatch_routes()
            .iter()
            .find(|route| route["frameKind"] == "ChallengeRefused")
            .expect("refused-carrier route");
        assert_eq!(
            refused_route["schemaId"],
            "chaos.bootstrap-challenge-refusal-recipe/v2"
        );
        let refused_frame =
            boundary_frame_with_kind(refused_route, BOOTSTRAP_V2_PREDECESSOR_FRAME_KIND, 8);
        let refused = inspect_bootstrap_v2_frame(&refused_frame)
            .expect("refused predecessor must use its own catalog route");
        assert_eq!(
            refused.registration_id,
            "schema.bootstrap-challenge-refusal-recipe"
        );
        assert_eq!(refused.decoded_payload_limit, 512 * 1024);
        assert_eq!(
            refused.ingress_kind,
            BootstrapV2IngressKind::Predecessor(BootstrapV2PredecessorArm::Refused)
        );
    }

    #[test]
    fn v2_predecessor_payload_limits_are_selected_by_arm() {
        let routes = dispatch_routes();
        let arms = [
            (
                "ChallengeAccepted",
                BootstrapV2PredecessorArm::Accepted,
                128 * 1024,
            ),
            (
                "ChallengeRefused",
                BootstrapV2PredecessorArm::Refused,
                512 * 1024,
            ),
        ];
        for (frame_kind, arm, limit) in arms {
            let route = routes
                .iter()
                .find(|route| route["frameKind"] == frame_kind)
                .expect("carrier route");
            let at_cap =
                boundary_frame_with_kind(route, BOOTSTRAP_V2_PREDECESSOR_FRAME_KIND, limit);
            let dispatch = inspect_bootstrap_v2_frame(&at_cap).expect("arm accepts its exact cap");
            assert_eq!(
                dispatch.ingress_kind,
                BootstrapV2IngressKind::Predecessor(arm)
            );
            assert_eq!(dispatch.decoded_payload_limit, limit);

            let over_cap =
                boundary_frame_with_kind(route, BOOTSTRAP_V2_PREDECESSOR_FRAME_KIND, limit + 1);
            assert_eq!(
                inspect_bootstrap_v2_frame(&over_cap)
                    .expect_err("arm rejects its cap plus one")
                    .code,
                BootstrapV2TransportRejectionCode::FramePayloadLimitExceeded,
            );
        }

        let discriminating_length = 128 * 1024 + 1;
        let refused_route = routes
            .iter()
            .find(|route| route["frameKind"] == "ChallengeRefused")
            .expect("refused-carrier route");
        let refused_vector = boundary_frame_with_kind(
            refused_route,
            BOOTSTRAP_V2_PREDECESSOR_FRAME_KIND,
            discriminating_length,
        );
        inspect_bootstrap_v2_frame(&refused_vector)
            .expect("refusal arm accepts a payload above the acceptance cap");

        let accepted_route = routes
            .iter()
            .find(|route| route["frameKind"] == "ChallengeAccepted")
            .expect("accepted-carrier route");
        let accepted_vector = boundary_frame_with_kind(
            accepted_route,
            BOOTSTRAP_V2_PREDECESSOR_FRAME_KIND,
            discriminating_length,
        );
        assert_eq!(
            inspect_bootstrap_v2_frame(&accepted_vector)
                .expect_err("acceptance arm rejects the same payload")
                .code,
            BootstrapV2TransportRejectionCode::FramePayloadLimitExceeded,
        );
    }

    #[test]
    fn v2_retained_mode_accepts_predecessor_then_current_handshake() {
        let accepted_route = dispatch_routes()
            .iter()
            .find(|route| route["frameKind"] == "ChallengeAccepted")
            .expect("accepted-carrier route");
        assert_eq!(
            accepted_route["schemaId"],
            "chaos.bootstrap-challenge-acceptance-recipe/v2"
        );
        let predecessor_frame =
            boundary_frame_with_kind(accepted_route, BOOTSTRAP_V2_PREDECESSOR_FRAME_KIND, 8);
        let predecessor =
            inspect_bootstrap_v2_frame(&predecessor_frame).expect("typed predecessor dispatch");
        assert_eq!(
            predecessor.ingress_kind,
            BootstrapV2IngressKind::Predecessor(BootstrapV2PredecessorArm::Accepted)
        );
        assert_eq!(
            predecessor.registration_id,
            "schema.bootstrap-challenge-acceptance-recipe"
        );
        assert_eq!(predecessor.decoded_payload_limit, 128 * 1024);

        let mut retained = BootstrapV2ConnectionAccounting::new(BootstrapV2ReplayMode::Retained);
        retained.record_challenge(1).expect("challenge");
        retained
            .record_inbound_frame(predecessor.ingress_kind, predecessor_frame.len())
            .expect("predecessor carrier");
        retained
            .record_inbound_frame(BootstrapV2IngressKind::ChallengeAccepted, 1)
            .expect("current acceptance recipe");
        retained
            .record_inbound_frame(BootstrapV2IngressKind::PostAppendAcceptanceCarrier, 1)
            .expect("current acceptance carrier");
        assert_eq!(retained.state, BootstrapV2ConnectionState::ReceivingEpoch);
        assert_eq!(retained.inbound_frame_count, 3);

        assert_eq!(
            retained
                .record_inbound_frame(
                    BootstrapV2IngressKind::Predecessor(BootstrapV2PredecessorArm::Refused),
                    1,
                )
                .expect_err("a predecessor after the current handshake must always reject")
                .code,
            BootstrapV2TransportRejectionCode::UnexpectedEpochFrame,
        );
        assert_eq!(
            retained
                .record_inbound_frame(BootstrapV2IngressKind::ChallengeAccepted, 1)
                .expect_err("a second current carrier must always reject")
                .code,
            BootstrapV2TransportRejectionCode::UnexpectedEpochFrame,
        );

        let mut retained_refused =
            BootstrapV2ConnectionAccounting::new(BootstrapV2ReplayMode::Retained);
        retained_refused.record_challenge(1).expect("challenge");
        retained_refused
            .record_inbound_frame(
                BootstrapV2IngressKind::Predecessor(BootstrapV2PredecessorArm::Refused),
                1,
            )
            .expect("refused predecessor carrier");
        retained_refused
            .record_inbound_frame(BootstrapV2IngressKind::ChallengeRefused, 1)
            .expect("current refusal recipe");
        retained_refused
            .record_inbound_frame(BootstrapV2IngressKind::PostAppendRefusalCarrier, 1)
            .expect("current refusal carrier");
        assert_eq!(retained_refused.state, BootstrapV2ConnectionState::Refused);
        assert_eq!(retained_refused.inbound_frame_count, 3);

        let mut duplicate_predecessor =
            BootstrapV2ConnectionAccounting::new(BootstrapV2ReplayMode::Retained);
        duplicate_predecessor
            .record_challenge(1)
            .expect("challenge");
        duplicate_predecessor
            .record_inbound_frame(
                BootstrapV2IngressKind::Predecessor(BootstrapV2PredecessorArm::Accepted),
                1,
            )
            .expect("first predecessor");
        assert_eq!(
            duplicate_predecessor
                .record_inbound_frame(
                    BootstrapV2IngressKind::Predecessor(BootstrapV2PredecessorArm::Refused),
                    1,
                )
                .expect_err("a second predecessor must reject")
                .code,
            BootstrapV2TransportRejectionCode::UnexpectedHandshakeFrame,
        );
    }

    #[test]
    fn v2_genesis_mode_refuses_predecessor_carrier() {
        let mut genesis = BootstrapV2ConnectionAccounting::new(BootstrapV2ReplayMode::Genesis);
        genesis.record_challenge(1).expect("challenge");
        let rejection = genesis
            .record_inbound_frame(
                BootstrapV2IngressKind::Predecessor(BootstrapV2PredecessorArm::Refused),
                1,
            )
            .expect_err("genesis has no predecessor to recover");
        assert_eq!(
            rejection.code,
            BootstrapV2TransportRejectionCode::UnexpectedHandshakeFrame
        );
        assert!(rejection.detail.contains("genesis"));
    }

    #[test]
    fn v2_channel_mode_and_challenge_checkpoint_must_agree() {
        let genesis = challenge_with_checkpoint(Value::Null);
        let retained = challenge_with_checkpoint(json!({
            "schemaVersion": "chaos.aimock-sidecar-session-checkpoint/v2",
            "tag": "SidecarSessionCheckpoint",
        }));

        validate_bootstrap_v2_challenge(&genesis, BootstrapV2ReplayMode::Genesis)
            .expect("genesis mode and null checkpoint agree");
        validate_bootstrap_v2_challenge(&retained, BootstrapV2ReplayMode::Retained)
            .expect("retained mode and checkpoint agree");
        for (mode, challenge) in [
            (BootstrapV2ReplayMode::Genesis, retained.as_slice()),
            (BootstrapV2ReplayMode::Retained, genesis.as_slice()),
        ] {
            let rejection = validate_bootstrap_v2_challenge(challenge, mode)
                .expect_err("construction mode and challenge payload contradict");
            assert_eq!(
                rejection.code,
                BootstrapV2TransportRejectionCode::InvalidChallengeFrame
            );
            assert!(rejection.detail.contains("sessionCheckpoint"));
        }
    }

    #[test]
    fn v1_rejects_bootstrap_epoch_and_retains_its_16_mib_connection_budget() {
        assert_eq!(CONNECTION_BUFFER_LIMIT, 16 * 1024 * 1024);
        assert_eq!(
            crate::aimock_v3::MAX_AGGREGATE_CONNECTION_BYTES,
            16 * 1024 * 1024
        );
        assert_eq!(
            frame_limit(V3CapClass::BootstrapEpoch),
            Err(TransportError::InvalidFrameLength)
        );
        assert_eq!(
            frame_limit(V3CapClass::AggregateConnection),
            Err(TransportError::InvalidFrameLength)
        );
        assert_eq!(
            v1_connection_buffer_after(0, CONNECTION_BUFFER_LIMIT),
            Ok(CONNECTION_BUFFER_LIMIT)
        );
        assert_eq!(
            v1_connection_buffer_after(0, CONNECTION_BUFFER_LIMIT + 1),
            Err(TransportError::AggregateBufferLimit)
        );
    }

    #[test]
    fn every_v2_transport_rejection_code_has_a_production_emitter() {
        use BootstrapV2TransportRejectionCode as Code;
        const ALL_CODES: [Code; 17] = [
            Code::TransportFailure,
            Code::CatalogUnavailable,
            Code::InvalidChallengeFrame,
            Code::RawFrameLimitExceeded,
            Code::AggregateConnectionLimitExceeded,
            Code::InvalidFrameEnvelope,
            Code::FrameMetadataLimitExceeded,
            Code::UnknownFrameDispatch,
            Code::DecodedLengthMismatch,
            Code::PayloadDigestMismatch,
            Code::FramePayloadLimitExceeded,
            Code::UnexpectedHandshakeFrame,
            Code::UnexpectedEpochFrame,
            Code::FrameCountBelowMinimum,
            Code::FrameCountAboveMaximum,
            Code::SuccessorFrame,
            Code::LifecycleTransportBeforeComplete,
        ];
        let production_source = include_str!("aimock_v3_transport.rs");
        let declaration = production_source
            .split_once("enum BootstrapV2TransportRejectionCode {")
            .and_then(|(_, remainder)| remainder.split_once("}\n\n#[allow(dead_code)]"))
            .expect("v2 rejection declaration boundary")
            .0;
        let declared = declaration
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|line| line.trim_end_matches(','))
            .collect::<BTreeSet<_>>();
        assert_eq!(declared.len(), ALL_CODES.len());
        for code in ALL_CODES {
            let name = format!("{code:?}");
            assert!(declared.contains(name.as_str()), "audit omits {code:?}");
            assert!(
                production_source.contains(&format!("BootstrapV2TransportRejectionCode::{code:?}")),
                "declared v2 transport rejection {code:?} has no production emitter",
            );
        }
    }
}
