use std::io::Read;
#[cfg(any(target_os = "linux", test))]
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Duration;

use crate::aimock_v3_transport::{AUTHORITY_PROBE_SOCKET, SecureProbeListener};

const PROBE_READ_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_PROBE_REPLY_BYTES: usize = 128;
const READY_REPLY: &str = "ready AuthorityReady\n";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum AuthorityLifecyclePhase {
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
    AuthorityReady,
    Revoked,
}

impl AuthorityLifecyclePhase {
    fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::Empty,
            1 => Self::GenesisProof,
            2 => Self::Superseded,
            3 => Self::Enrolled,
            4 => Self::ReplayAttested,
            5 => Self::VolumeAcknowledged,
            6 => Self::Activated,
            7 => Self::Fresh,
            8 => Self::RecoverySealed,
            9 => Self::Ready,
            10 => Self::AuthorityReady,
            11 => Self::Revoked,
            _ => {
                unreachable!("live authority lifecycle phase is written only from the closed enum")
            }
        }
    }

    #[cfg(any(target_os = "linux", test))]
    fn probe_name(self) -> &'static str {
        match self {
            Self::Empty => "Empty",
            Self::GenesisProof => "GenesisProof",
            Self::Superseded => "Superseded",
            Self::Enrolled => "Enrolled",
            Self::ReplayAttested => "ReplayAttested",
            Self::VolumeAcknowledged => "VolumeAcknowledged",
            Self::Activated => "Activated",
            Self::Fresh => "Fresh",
            Self::RecoverySealed => "RecoverySealed",
            Self::Ready => "Ready",
            Self::AuthorityReady => "AuthorityReady",
            Self::Revoked => "Revoked",
        }
    }
}

/// The lifecycle and probe server share the authoritative phase. Serving failure only
/// suppresses readiness; it cannot manufacture a journaled lifecycle transition.
#[derive(Clone, Debug)]
pub(crate) struct LiveAuthorityLifecyclePhase {
    phase: Arc<AtomicU8>,
    serving_failed: Arc<AtomicBool>,
}

impl PartialEq<AuthorityLifecyclePhase> for LiveAuthorityLifecyclePhase {
    fn eq(&self, other: &AuthorityLifecyclePhase) -> bool {
        self.get() == *other
    }
}

impl LiveAuthorityLifecyclePhase {
    pub(crate) fn new(phase: AuthorityLifecyclePhase) -> Self {
        Self {
            phase: Arc::new(AtomicU8::new(phase as u8)),
            serving_failed: Arc::new(AtomicBool::new(false)),
        }
    }

    pub(crate) fn get(&self) -> AuthorityLifecyclePhase {
        AuthorityLifecyclePhase::from_u8(self.phase.load(Ordering::Acquire))
    }

    pub(crate) fn set(&self, phase: AuthorityLifecyclePhase) {
        self.phase.store(phase as u8, Ordering::Release);
    }

    pub(crate) fn mark_serving_failed(&self) {
        self.serving_failed.store(true, Ordering::Release);
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn reply_line(&self) -> String {
        let phase = self.get();
        let verdict = if phase == AuthorityLifecyclePhase::AuthorityReady
            && !self.serving_failed.load(Ordering::Acquire)
        {
            "ready"
        } else {
            "not-ready"
        };
        format!("{verdict} {}\n", phase.probe_name())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AuthorityProbeKind {
    Readiness,
    Liveness,
}

pub(crate) fn run_probe(kind: AuthorityProbeKind) -> Result<(), String> {
    run_probe_at(kind, Path::new(AUTHORITY_PROBE_SOCKET))
}

fn run_probe_at(kind: AuthorityProbeKind, path: &Path) -> Result<(), String> {
    let mut stream = UnixStream::connect(path).map_err(|error| {
        format!(
            "authority {} probe could not connect: {error}",
            probe_kind_name(kind)
        )
    })?;
    stream
        .set_read_timeout(Some(PROBE_READ_TIMEOUT))
        .map_err(|error| format!("authority probe could not set its read timeout: {error}"))?;
    let first_byte = read_reply_byte(&mut stream)?
        .ok_or_else(|| "authority probe server closed without answering".to_owned())?;

    // Liveness stops here, at "the socket answered", and never parses the verdict. The two arms must
    // fail independently: a sidecar answering "not ready" is ALIVE, and reporting it dead gets it killed
    // and restarted forever, since a sidecar that is restarted never becomes ready. Reading one byte
    // rather than trusting connect() alone is deliberate -- a wedged server can still accept.
    if matches!(kind, AuthorityProbeKind::Liveness) {
        return Ok(());
    }

    let reply = read_readiness_reply(&mut stream, first_byte)?;
    if reply != READY_REPLY.as_bytes() {
        return Err(format!(
            "authority readiness probe received {:?}; expected {READY_REPLY:?}",
            String::from_utf8_lossy(&reply)
        ));
    }
    Ok(())
}

fn read_reply_byte(stream: &mut UnixStream) -> Result<Option<u8>, String> {
    let mut byte = [0_u8; 1];
    match stream.read(&mut byte) {
        Ok(0) => Ok(None),
        Ok(1) => Ok(Some(byte[0])),
        Ok(_) => unreachable!("one-byte probe read returned more than one byte"),
        Err(error) => Err(format!("authority probe reply read failed: {error}")),
    }
}

fn read_readiness_reply(stream: &mut UnixStream, first_byte: u8) -> Result<Vec<u8>, String> {
    let mut reply = vec![first_byte];
    while reply.len() < MAX_PROBE_REPLY_BYTES && reply.last() != Some(&b'\n') {
        match read_reply_byte(stream)? {
            Some(byte) => reply.push(byte),
            None => break,
        }
    }
    if reply.last() != Some(&b'\n') {
        return Err(
            "authority readiness probe closed or exceeded its reply cap before one line".to_owned(),
        );
    }
    Ok(reply)
}

fn probe_kind_name(kind: AuthorityProbeKind) -> &'static str {
    match kind {
        AuthorityProbeKind::Readiness => "readiness",
        AuthorityProbeKind::Liveness => "liveness",
    }
}

/// The source of probe connections. Production implements it with the guarded
/// `SecureProbeListener`; tests script its results to drive the accept loop's error policy.
#[cfg(target_os = "linux")]
pub(crate) trait ProbeAcceptor: Send + 'static {
    fn accept_probe(&self) -> Result<UnixStream, crate::aimock_v3_transport::TransportError>;
}

#[cfg(target_os = "linux")]
impl ProbeAcceptor for SecureProbeListener {
    fn accept_probe(&self) -> Result<UnixStream, crate::aimock_v3_transport::TransportError> {
        self.accept()
    }
}

/// Longest pause between accepts after resource errors.
#[cfg(target_os = "linux")]
const PROBE_ACCEPT_BACKOFF_CAP: Duration = Duration::from_secs(1);

// Answers probes until the listener breaks. Accept errors get the same three-way policy as
// the Bun authority accept loop (run_bun_accept_loop):
// - a refused peer closes only that connection, so the loop takes the next one;
// - resource exhaustion (descriptor tables, buffers, memory) or an aborted connection is
//   retried with exponential backoff, so a lasting shortage can't hold a core at 100%;
// - any other error means the listening socket itself is unusable. The loop returns, which
//   drops the listener and closes the socket. The kubelet's next liveness probe then fails to
//   connect, and the pod restarts. Retrying a broken socket would spin a core forever, and
//   could never recover, since nothing else in the process rebinds it.
#[cfg(target_os = "linux")]
fn run_probe_accept_loop<A: ProbeAcceptor>(acceptor: &A, lifecycle: &LiveAuthorityLifecyclePhase) {
    use crate::aimock_v3_transport::TransportError;

    let mut backoff = Duration::from_millis(10);
    loop {
        let mut stream = match acceptor.accept_probe() {
            Ok(stream) => stream,
            Err(TransportError::PeerCredentialPolicy) => continue,
            Err(TransportError::AcceptIo(
                libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM | libc::ECONNABORTED,
            )) => {
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(PROBE_ACCEPT_BACKOFF_CAP);
                continue;
            }
            Err(_) => return,
        };
        backoff = Duration::from_millis(10);
        let _ = write_probe_reply(&mut stream, lifecycle);
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn spawn_probe_server(
    listener: SecureProbeListener,
    lifecycle: LiveAuthorityLifecyclePhase,
) -> Result<std::thread::JoinHandle<()>, String> {
    std::thread::Builder::new()
        .name("authority-probe".to_owned())
        .spawn(move || run_probe_accept_loop(&listener, &lifecycle))
        .map_err(|error| format!("authority probe server thread failed to start: {error}"))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn spawn_probe_server(
    _listener: SecureProbeListener,
    _lifecycle: LiveAuthorityLifecyclePhase,
) -> Result<std::thread::JoinHandle<()>, String> {
    Err("authority probe server is available only on Linux".to_owned())
}

#[cfg(any(target_os = "linux", test))]
fn write_probe_reply(
    stream: &mut UnixStream,
    lifecycle: &LiveAuthorityLifecyclePhase,
) -> std::io::Result<()> {
    stream.write_all(lifecycle.reply_line().as_bytes())
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn socket_path(label: &str) -> std::path::PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "ck-authority-probe-{label}-{}-{}.sock",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    /// Hands the accept loop scripted results in order, then a fatal error once the script
    /// runs out, so a loop that returns as it should always terminates.
    #[cfg(target_os = "linux")]
    struct ScriptedProbeAcceptor {
        script: std::sync::Mutex<
            std::collections::VecDeque<
                Result<UnixStream, crate::aimock_v3_transport::TransportError>,
            >,
        >,
        calls: Arc<AtomicU64>,
    }

    #[cfg(target_os = "linux")]
    impl ProbeAcceptor for ScriptedProbeAcceptor {
        fn accept_probe(&self) -> Result<UnixStream, crate::aimock_v3_transport::TransportError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.script
                .lock()
                .expect("probe acceptor script lock")
                .pop_front()
                .unwrap_or(Err(crate::aimock_v3_transport::TransportError::AcceptIo(
                    libc::EBADF,
                )))
        }
    }

    /// Runs the accept loop over `script` on a thread. Returns whether the loop returned within
    /// `deadline`, how many accepts it made, and how long it ran.
    #[cfg(target_os = "linux")]
    fn run_scripted_accept_loop(
        script: Vec<Result<UnixStream, crate::aimock_v3_transport::TransportError>>,
        deadline: Duration,
    ) -> (bool, u64, Duration) {
        let calls = Arc::new(AtomicU64::new(0));
        let acceptor = ScriptedProbeAcceptor {
            script: std::sync::Mutex::new(script.into()),
            calls: Arc::clone(&calls),
        };
        let lifecycle = LiveAuthorityLifecyclePhase::new(AuthorityLifecyclePhase::AuthorityReady);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let started = std::time::Instant::now();
        // Detached on purpose: if the loop spins instead of returning, joining would hang the
        // test, and the deadline below is what reports the failure.
        std::thread::spawn(move || {
            run_probe_accept_loop(&acceptor, &lifecycle);
            let _ = done_tx.send(());
        });
        let returned = done_rx.recv_timeout(deadline).is_ok();
        (returned, calls.load(Ordering::SeqCst), started.elapsed())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_accept_loop_returns_on_a_broken_listener_instead_of_spinning() {
        let (returned, calls, _) = run_scripted_accept_loop(
            vec![Err(crate::aimock_v3_transport::TransportError::AcceptIo(
                libc::EBADF,
            ))],
            Duration::from_secs(2),
        );
        assert!(
            returned,
            "the accept loop kept running on a broken listener"
        );
        assert_eq!(calls, 1, "a broken listener must not be retried");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_accept_loop_backs_off_on_resource_errors_then_answers() {
        use crate::aimock_v3_transport::TransportError;

        let (server_end, mut client_end) = UnixStream::pair().expect("probe stream pair");
        let script = vec![
            Err(TransportError::AcceptIo(libc::EMFILE)),
            Err(TransportError::AcceptIo(libc::ENFILE)),
            Err(TransportError::AcceptIo(libc::ENOBUFS)),
            Err(TransportError::AcceptIo(libc::ECONNABORTED)),
            Ok(server_end),
        ];
        let (returned, calls, elapsed) = run_scripted_accept_loop(script, Duration::from_secs(5));
        assert!(
            returned,
            "the accept loop did not return when the script ran out"
        );
        // Four resource errors, the connection, then the fatal end of script.
        assert_eq!(calls, 6);
        // The four pauses are 10, 20, 40 and 80 ms. Without the backoff the four errors take
        // microseconds, so this lower bound is what fails if the sleep is removed.
        assert!(
            elapsed >= Duration::from_millis(150),
            "four resource errors took only {elapsed:?}; the loop did not back off"
        );
        let mut reply = String::new();
        client_end
            .read_to_string(&mut reply)
            .expect("read the probe reply");
        assert_eq!(
            reply, READY_REPLY,
            "the loop must still answer once accept recovers"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_accept_loop_takes_the_next_connection_after_a_refused_peer() {
        use crate::aimock_v3_transport::TransportError;

        let (server_end, mut client_end) = UnixStream::pair().expect("probe stream pair");
        let script = vec![Err(TransportError::PeerCredentialPolicy), Ok(server_end)];
        let (returned, calls, _) = run_scripted_accept_loop(script, Duration::from_secs(2));
        assert!(
            returned,
            "the accept loop did not return when the script ran out"
        );
        assert_eq!(calls, 3, "a refused peer must not stop the loop");
        let mut reply = String::new();
        client_end
            .read_to_string(&mut reply)
            .expect("read the probe reply");
        assert_eq!(reply, READY_REPLY);
    }

    #[test]
    fn unready_sidecar_is_readiness_red_and_liveness_green() {
        let path = socket_path("unready");
        let listener = UnixListener::bind(&path).expect("bind unready probe fixture");
        let lifecycle = LiveAuthorityLifecyclePhase::new(AuthorityLifecyclePhase::Fresh);
        let server_lifecycle = lifecycle.clone();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept probe fixture");
                write_probe_reply(&mut stream, &server_lifecycle).expect("write probe fixture");
            }
        });

        assert!(run_probe_at(AuthorityProbeKind::Readiness, &path).is_err());
        assert_eq!(run_probe_at(AuthorityProbeKind::Liveness, &path), Ok(()));
        server.join().expect("join probe fixture");
        std::fs::remove_file(path).expect("remove probe fixture");
    }

    #[test]
    fn liveness_accepts_any_answer_without_parsing_readiness() {
        let path = socket_path("liveness-any-answer");
        let listener = UnixListener::bind(&path).expect("bind liveness probe fixture");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept liveness probe fixture");
            stream
                .write_all(&[0xff])
                .expect("write non-verdict liveness answer");
        });

        assert_eq!(run_probe_at(AuthorityProbeKind::Liveness, &path), Ok(()));
        server.join().expect("join liveness probe fixture");
        std::fs::remove_file(path).expect("remove liveness probe fixture");
    }

    #[test]
    fn killed_sidecar_is_readiness_red_and_liveness_red() {
        let path = socket_path("killed");
        let listener = UnixListener::bind(&path).expect("bind killed probe fixture");
        drop(listener);
        std::fs::remove_file(&path).expect("remove killed probe fixture socket");

        assert!(run_probe_at(AuthorityProbeKind::Readiness, &path).is_err());
        assert!(run_probe_at(AuthorityProbeKind::Liveness, &path).is_err());
    }

    #[test]
    fn probe_reply_reads_the_live_lifecycle_cell() {
        let lifecycle = LiveAuthorityLifecyclePhase::new(AuthorityLifecyclePhase::Empty);
        assert_eq!(lifecycle.reply_line(), "not-ready Empty\n");
        lifecycle.set(AuthorityLifecyclePhase::Ready);
        assert_eq!(lifecycle.reply_line(), "not-ready Ready\n");
        lifecycle.set(AuthorityLifecyclePhase::AuthorityReady);
        assert_eq!(lifecycle.reply_line(), READY_REPLY);
    }
}
