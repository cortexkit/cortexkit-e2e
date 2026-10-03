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

#[cfg(target_os = "linux")]
pub(crate) fn spawn_probe_server(
    listener: SecureProbeListener,
    lifecycle: LiveAuthorityLifecyclePhase,
) -> Result<std::thread::JoinHandle<()>, String> {
    std::thread::Builder::new()
        .name("authority-probe".to_owned())
        .spawn(move || {
            loop {
                let Ok(mut stream) = listener.accept() else {
                    continue;
                };
                let _ = write_probe_reply(&mut stream, &lifecycle);
            }
        })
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
