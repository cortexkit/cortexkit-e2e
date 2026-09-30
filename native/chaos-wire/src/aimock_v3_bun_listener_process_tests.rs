// Real-sidecar harness for the compiled Bun listener. Each row reaches AuthorityReady in-process,
// serves `authority.sock` at its fixed path with the production `serve_connection`, spawns
// `/usr/local/bin/chaos-aimock-listener` as UID/GID 65531, and reads back only bytes, Store
// journals, spool files and exit codes. Rows need Linux, root, free ports 8080/7445, the fixed
// paths writable and the binary built by
// `bun build --compile ... src/chaos/aimock/production/listener/main.ts --outfile <binary>`.
// Run with `--test-threads=1`: every row uses the same fixed paths and ports.

use super::*;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::{Duration, Instant};

const LISTENER_BINARY: &str = "/usr/local/bin/chaos-aimock-listener";
const AUTHORITY_DIRECTORY: &str = "/run/cortexkit/chaos-aimock";
const AUTHORITY_SOCKET: &str = "/run/cortexkit/chaos-aimock/authority.sock";
const TLS_DIRECTORY: &str = "/etc/cortexkit/chaos-aimock-listener-tls";
const PROBE_NAME: &[u8] = b"cortexkit-chaos-aimock-listener-probe";
const LISTENER_ID: u32 = 65531;
const SIDECAR_ID: u32 = 65532;

const USAGE_LINE: &str = "chaos-aimock-listener: usage: chaos-aimock-listener [readiness]\n";
const TLS_LINE: &str = "chaos-aimock-listener: tls material missing or invalid\n";
const PROBE_NAME_LINE: &str = "chaos-aimock-listener: probe name in use\n";
const PORT_BIND_LINE: &str = "chaos-aimock-listener: port bind failed\n";
const AUTHORITY_LOST_LINE: &str = "chaos-aimock-listener: authority session lost\n";
const PROBE_CONNECT_FAILED_LINE: &str = "chaos-aimock-listener: readiness probe connect failed\n";

const PINNED_404: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 24\r\nConnection: close\r\n\r\nchaos-aimock: Unmatched\n";
const BODY: &[u8] = b"chaos-bun-listener-harness-body";

fn rejection(status: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

fn tls_fixture(set: &str, file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/chaos-bun-listener-tls")
        .join(set)
        .join(file)
}

fn probe_address() -> SocketAddr {
    SocketAddr::from_abstract_name(PROBE_NAME).unwrap()
}

fn port_refused(port: u16) -> bool {
    matches!(
        TcpStream::connect(("127.0.0.1", port)),
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused
    )
}

/// Which TLS material the row installs.
#[derive(Clone, Copy)]
enum Tls {
    Valid,
    Expired,
    MissingKey,
    UnreadableKey,
    UnparsableCertificate,
    MismatchedKey,
    Empty,
}

fn install_tls(tls: Tls) {
    let _ = std::fs::remove_dir_all(TLS_DIRECTORY);
    std::fs::create_dir_all(TLS_DIRECTORY).expect("create the TLS directory");
    std::fs::set_permissions(TLS_DIRECTORY, Permissions::from_mode(0o755)).unwrap();
    let triple = |set: &str| {
        for file in ["tls.crt", "tls.key", "ca.crt"] {
            let target = Path::new(TLS_DIRECTORY).join(file);
            std::fs::copy(tls_fixture(set, file), &target).expect("copy TLS fixture");
            std::fs::set_permissions(&target, Permissions::from_mode(0o644)).unwrap();
        }
    };
    let replace = |set: &str, file: &str| {
        let target = Path::new(TLS_DIRECTORY).join(file);
        std::fs::copy(tls_fixture(set, file), &target).expect("copy TLS fixture");
        std::fs::set_permissions(&target, Permissions::from_mode(0o644)).unwrap();
    };
    match tls {
        Tls::Valid => triple("valid"),
        Tls::Expired => triple("expired"),
        Tls::MissingKey => {
            triple("valid");
            std::fs::remove_file(Path::new(TLS_DIRECTORY).join("tls.key")).unwrap();
        }
        Tls::UnreadableKey => {
            triple("valid");
            std::fs::set_permissions(
                Path::new(TLS_DIRECTORY).join("tls.key"),
                Permissions::from_mode(0o000),
            )
            .unwrap();
        }
        Tls::UnparsableCertificate => {
            triple("valid");
            replace("unparsable", "tls.crt");
        }
        Tls::MismatchedKey => {
            triple("valid");
            replace("mismatched", "tls.key");
        }
        Tls::Empty => {}
    }
}

/// How the harness serves `authority.sock`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Authority {
    /// Created at once and served by the production session code.
    Serve,
    /// Created 15 s after the spawn, then served.
    Delayed,
    /// Never created.
    Never,
    /// Created at once; the first connection is accepted and held without a challenge.
    RawHold,
}

struct Sidecar {
    _store: TempStore,
    root: PathBuf,
    shared: std::sync::Arc<SharedBunAuthority>,
}

struct Output {
    status: Option<i32>,
    stdout: String,
    stderr: String,
}

fn run_listener_command(args: &[&str], uid: u32) -> Output {
    let output = Command::new(LISTENER_BINARY)
        .args(args)
        .env_clear()
        .uid(uid)
        .gid(uid)
        .stdin(Stdio::null())
        .output()
        .expect("run the listener binary");
    Output {
        status: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// Whether the listener's abstract probe name is bound, from the kernel's socket table.
fn probe_name_bound() -> bool {
    let table = std::fs::read_to_string("/proc/net/unix").expect("harness fault: /proc/net/unix unreadable");
    assert!(!table.is_empty(), "harness fault: /proc/net/unix is empty");
    table.contains("@cortexkit-chaos-aimock-listener-probe")
}

fn readiness_as(uid: u32) -> Output {
    run_listener_command(&["readiness"], uid)
}

/// Kills and reaps the child, stops the authority thread, removes `authority.sock` and the TLS
/// directory, and drops the Store fixture — on success and on panic alike.
struct Harness {
    child: Option<Child>,
    stderr_path: PathBuf,
    _scratch: SocketDirectoryGuard,
    sidecar: Option<Sidecar>,
    stop: std::sync::Arc<AtomicBool>,
    authority_thread: Option<std::thread::JoinHandle<()>>,
    raw_stream: std::sync::Arc<std::sync::Mutex<Option<UnixStream>>>,
    authority_created: std::sync::Arc<AtomicBool>,
}

struct SocketDirectoryGuard(PathBuf);

impl Drop for SocketDirectoryGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Harness {
    /// Checks the preconditions every row shares and installs the TLS material.
    fn prepare(label: &str, tls: Tls) -> Self {
        assert_eq!(
            unsafe { libc::geteuid() },
            0,
            "harness fault: the listener harness runs as root in a Linux container (not a skip)"
        );
        assert!(
            Path::new(LISTENER_BINARY).exists(),
            "harness fault: {LISTENER_BINARY} is missing; build it with bun build --compile first"
        );
        assert!(
            port_refused(8080) && port_refused(7445),
            "harness fault: 8080 or 7445 already accepts connections before the row starts"
        );
        drop(
            UnixListener::bind_addr(&probe_address())
                .expect("harness fault: the probe name is already bound before the row starts"),
        );
        let _ = std::fs::remove_file(AUTHORITY_SOCKET);
        std::fs::create_dir_all(AUTHORITY_DIRECTORY).expect("create the authority directory");
        std::fs::set_permissions("/run/cortexkit", Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(AUTHORITY_DIRECTORY, Permissions::from_mode(0o755)).unwrap();
        install_tls(tls);
        let scratch = std::env::temp_dir().join(format!(
            "cke2e-bun-listener-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(&scratch).unwrap();
        Self {
            child: None,
            stderr_path: scratch.join("stderr"),
            _scratch: SocketDirectoryGuard(scratch),
            sidecar: None,
            stop: std::sync::Arc::new(AtomicBool::new(false)),
            authority_thread: None,
            raw_stream: std::sync::Arc::new(std::sync::Mutex::new(None)),
            authority_created: std::sync::Arc::new(AtomicBool::new(false)),
        }
    }

    /// A full serving row: valid TLS, a ready sidecar, the spawned listener, `ready Serving`.
    fn serving(label: &str) -> Self {
        let mut harness = Self::prepare(label, Tls::Valid);
        harness.start_sidecar(label, Authority::Serve);
        harness.spawn(&[]);
        harness.wait_ready();
        harness
    }

    fn start_sidecar(&mut self, label: &str, mode: Authority) {
        let fresh = fresh_lifecycle_fixture(&format!("bun-listener-{label}"));
        let FreshLifecycleFixture {
            fixture:
                AdapterFixture {
                    _cleanup,
                    root,
                    adapter,
                    ..
                },
            ..
        } = fresh;
        let ready = adapter
            .drive_recovery_to_readiness()
            .expect("the fixture reaches AuthorityReady");
        let shared = SharedBunAuthority::new(ready.into_lifecycle_adapter());
        self.sidecar = Some(Sidecar {
            _store: _cleanup,
            root,
            shared,
        });
        if mode != Authority::Never {
            self.serve_authority(mode);
        }
    }

    /// Creates `authority.sock` on a dedicated thread (after 15 s for `Delayed`) and serves it.
    fn serve_authority(&mut self, mode: Authority) {
        let shared = self.sidecar.as_ref().unwrap().shared.clone();
        let stop = self.stop.clone();
        let raw = self.raw_stream.clone();
        let created = self.authority_created.clone();
        self.authority_thread = Some(std::thread::spawn(move || {
            if mode == Authority::Delayed {
                let until = Instant::now() + Duration::from_secs(15);
                while Instant::now() < until {
                    if stop.load(AtomicOrdering::SeqCst) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
            // Bind under a private name, set owner and mode, then publish atomically so the
            // listener never sees a socket it may not connect to.
            let pending = Path::new(AUTHORITY_DIRECTORY).join("authority.sock.harness");
            let _ = std::fs::remove_file(&pending);
            let listener = UnixListener::bind(&pending).expect("bind authority.sock");
            std::os::unix::fs::chown(&pending, Some(SIDECAR_ID), Some(LISTENER_ID)).unwrap();
            std::fs::set_permissions(&pending, Permissions::from_mode(0o660)).unwrap();
            std::fs::rename(&pending, AUTHORITY_SOCKET).unwrap();
            created.store(true, AtomicOrdering::SeqCst);
            loop {
                let Ok((stream, _)) = listener.accept() else {
                    continue;
                };
                if stop.load(AtomicOrdering::SeqCst) {
                    return;
                }
                if mode == Authority::RawHold {
                    *raw.lock().unwrap() = Some(stream);
                    continue;
                }
                let authority = shared.clone();
                std::thread::spawn(move || {
                    let connection =
                        crate::aimock_v3_transport::PreSessionBunConnection::from_test_stream(
                            stream,
                            crate::aimock_v3_transport::PeerCredentials::for_test(
                                LISTENER_ID,
                                LISTENER_ID,
                            ),
                        );
                    if let Ok(connection) = connection {
                        let _ = crate::aimock_v3_bun_session::serve_connection(
                            connection, &authority,
                        );
                    }
                });
            }
        }));
    }

    fn spawn(&mut self, args: &[&str]) {
        let stderr = File::create(&self.stderr_path).unwrap();
        let child = Command::new(LISTENER_BINARY)
            .args(args)
            .env_clear()
            .uid(LISTENER_ID)
            .gid(LISTENER_ID)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr))
            .spawn()
            .expect("spawn the listener");
        self.child = Some(child);
    }

    fn pid(&self) -> i32 {
        i32::try_from(self.child.as_ref().unwrap().id()).unwrap()
    }

    fn sigterm(&self) {
        assert_eq!(unsafe { libc::kill(self.pid(), libc::SIGTERM) }, 0);
    }

    fn alive(&mut self) -> bool {
        self.child.as_mut().unwrap().try_wait().unwrap().is_none()
    }

    fn wait_exit(&mut self, within: Duration) -> Option<i32> {
        let deadline = Instant::now() + within;
        loop {
            if let Some(status) = self.child.as_mut().unwrap().try_wait().unwrap() {
                return Some(status.code().expect("the listener exits, not killed by a signal"));
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn stderr(&self) -> String {
        std::fs::read_to_string(&self.stderr_path).unwrap()
    }

    /// Polls readiness until `ready Serving`. The polling covers the listener's own startup
    /// (binding the probe name, reaching the sidecar, authenticating); it does not excuse a
    /// probe that fails to answer. Once the probe name is bound, every attempt must return a
    /// status line, so a single `connect failed` answer from a live listener fails the row.
    fn wait_ready(&self) {
        let mut last = (None, String::new(), String::new());
        for _ in 0..40 {
            let bound_before = probe_name_bound();
            let output = readiness_as(LISTENER_ID);
            if output.status == Some(0) {
                assert_eq!(output.stdout, "ready Serving\n");
                return;
            }
            assert!(
                !(bound_before && output.stderr == PROBE_CONNECT_FAILED_LINE),
                "the probe name was bound but readiness got no answer: {:?} / {:?}; listener stderr {:?}",
                output.stdout,
                output.stderr,
                self.stderr()
            );
            last = (output.status, output.stdout, output.stderr);
            std::thread::sleep(Duration::from_millis(250));
        }
        panic!(
            "the listener did not report ready Serving within 40 retries; last probe {last:?}; listener stderr {:?}; {}",
            self.stderr(),
            self.process_state()
        );
    }

    /// Scheduler state and CPU ticks of the listener, sampled twice one second apart, for a
    /// failure message: a busy listener shows growing ticks, a blocked one does not.
    fn process_state(&self) -> String {
        let Some(child) = self.child.as_ref() else {
            return "no listener process".to_owned();
        };
        let sample = || {
            std::fs::read_to_string(format!("/proc/{}/stat", child.id()))
                .map(|stat| {
                    let fields: Vec<&str> = stat.rsplit(')').next().unwrap_or("").split_whitespace().collect();
                    format!("state {} utime {} stime {}", fields.first().unwrap_or(&"?"), fields.get(11).unwrap_or(&"?"), fields.get(12).unwrap_or(&"?"))
                })
                .unwrap_or_else(|error| format!("unreadable: {error}"))
        };
        let first = sample();
        std::thread::sleep(Duration::from_secs(1));
        let probe_bound = probe_name_bound();
        // A root client is refused by the probe server: an answering server closes at once, a
        // server that no longer accepts leaves the connection waiting.
        let root_probe = match UnixStream::connect_addr(&probe_address()) {
            Ok(mut stream) => {
                stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let started = Instant::now();
                let mut buffer = [0_u8; 64];
                match stream.read(&mut buffer) {
                    Ok(count) => format!("read {count} bytes after {:?}", started.elapsed()),
                    Err(error) => format!("{:?} after {:?}", error.kind(), started.elapsed()),
                }
            }
            Err(error) => format!("connect failed: {error}"),
        };
        format!(
            "listener process {first} then {}; probe name bound: {probe_bound}; root probe connection: {root_probe}",
            sample()
        )
    }

    fn wait_authority_created(&self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !self.authority_created.load(AtomicOrdering::SeqCst) {
            assert!(Instant::now() < deadline, "harness fault: authority.sock not created");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn wait_phase(&self, phase: &str) {
        let expected = format!("not-ready {phase}\n");
        let mut last = (None, String::new(), String::new());
        for _ in 0..80 {
            let output = readiness_as(LISTENER_ID);
            if output.stdout == expected {
                return;
            }
            last = (output.status, output.stdout, output.stderr);
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the listener never reported {expected:?}; last probe {last:?}");
    }

    /// Closes every authority connection through the same path as a runner loss: poisoning the
    /// shared authority shuts down each registered Bun stream.
    fn close_authority(&self) {
        self.sidecar.as_ref().unwrap().shared.poison();
    }

    fn store(&self) -> StoreSnapshot {
        StoreSnapshot::take(&self.sidecar.as_ref().unwrap().root)
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.stop.store(true, AtomicOrdering::SeqCst);
        if let Some(sidecar) = self.sidecar.as_ref() {
            sidecar.shared.poison();
        }
        if let Some(thread) = self.authority_thread.take() {
            // The thread may create authority.sock after the stop flag is set (a delayed row that
            // panics near 15 s), so keep waking its accept until it has returned.
            let deadline = Instant::now() + Duration::from_secs(20);
            while !thread.is_finished() && Instant::now() < deadline {
                let _ = UnixStream::connect(AUTHORITY_SOCKET);
                std::thread::sleep(Duration::from_millis(20));
            }
            if thread.is_finished() {
                let _ = thread.join();
            }
        }
        let _ = std::fs::remove_file(AUTHORITY_SOCKET);
        let _ = std::fs::remove_dir_all(TLS_DIRECTORY);
        self.sidecar = None;
    }
}

/// Journal lengths and spool entries just before a request.
struct StoreSnapshot {
    root: PathBuf,
    audit_length: usize,
    episode_length: u64,
    spool: BTreeSet<PathBuf>,
}

impl StoreSnapshot {
    fn take(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            audit_length: std::fs::read(root.join(AUDIT_JOURNAL_ID)).unwrap().len(),
            episode_length: std::fs::metadata(root.join(EPISODE_JOURNAL_ID)).unwrap().len(),
            spool: std::fs::read_dir(root.join(INGRESS_BODIES_ENTRY))
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect(),
        }
    }

    /// The audit records appended since the snapshot, decoded from their native frames.
    fn audit_delta(&self) -> Vec<Value> {
        let bytes = std::fs::read(self.root.join(AUDIT_JOURNAL_ID)).unwrap();
        bytes[self.audit_length..]
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| {
                let frame: Value = serde_json::from_slice(line).unwrap();
                let payload = BASE64
                    .decode(frame["payloadBase64"].as_str().unwrap())
                    .unwrap();
                serde_json::from_slice(&payload).unwrap()
            })
            .collect()
    }

    /// The contents of each spool entry created since the snapshot.
    fn spool_delta(&self) -> Vec<Vec<u8>> {
        std::fs::read_dir(self.root.join(INGRESS_BODIES_ENTRY))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| !self.spool.contains(path))
            .map(|path| std::fs::read(path).unwrap())
            .collect()
    }

    fn episode_unchanged(&self) {
        assert_eq!(
            std::fs::metadata(self.root.join(EPISODE_JOURNAL_ID))
                .unwrap()
                .len(),
            self.episode_length,
            "the episode journal is unchanged"
        );
    }

    fn assert_zero_deltas(&self) {
        assert!(self.audit_delta().is_empty(), "audit delta is zero");
        assert!(self.spool_delta().is_empty(), "spool delta is zero");
        self.episode_unchanged();
    }

    /// Exactly one audit record, whose provider identity carries `headers` in order.
    fn assert_one_audit(&self, method: &str, headers: &[(&str, &str)], body: &[u8]) {
        let records = self.audit_delta();
        assert_eq!(records.len(), 1, "audit delta is exactly one record");
        let record = &records[0];
        let identity = &record["providerRequestIdentity"];
        assert_eq!(identity["method"], method);
        assert_eq!(identity["rawTarget"], "/v1");
        let expected: Vec<Value> = headers
            .iter()
            .map(|(name, value)| {
                json!({
                    "schemaVersion": "chaos.aimock-provider-evidence/v1",
                    "tag": "ProviderHeader",
                    "name": name,
                    "value": value,
                })
            })
            .collect();
        assert_eq!(identity["normalizedHeaders"], Value::Array(expected));
        assert_eq!(record["bodyByteLength"], body.len().to_string());
        assert_eq!(record["bodyContentSha256"], digest(body));
        self.episode_unchanged();
    }
}

/// What a client read before the connection ended, and how it ended.
struct Reply {
    bytes: Vec<u8>,
    ended: Ended,
    at: Instant,
}

#[derive(Debug, PartialEq, Eq)]
enum Ended {
    Eof,
    Reset,
    Timeout,
}

fn read_reply(stream: &mut TcpStream, timeout: Duration) -> Reply {
    stream.set_read_timeout(Some(timeout)).unwrap();
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 65536];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => {
                return Reply {
                    bytes,
                    ended: Ended::Eof,
                    at: Instant::now(),
                };
            }
            Ok(count) => bytes.extend_from_slice(&buffer[..count]),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Reply {
                    bytes,
                    ended: Ended::Timeout,
                    at: Instant::now(),
                };
            }
            Err(_) => {
                return Reply {
                    bytes,
                    ended: Ended::Reset,
                    at: Instant::now(),
                };
            }
        }
    }
}

fn connect(port: u16) -> TcpStream {
    TcpStream::connect(("127.0.0.1", port)).expect("connect to the listener")
}

/// Sends one request without half-closing (the listener treats a FIN as the client leaving).
fn exchange(request: &[u8]) -> Reply {
    let mut stream = connect(8080);
    stream.write_all(request).unwrap();
    read_reply(&mut stream, Duration::from_secs(15))
}

fn assert_closed_without_bytes(reply: &Reply) {
    assert!(reply.bytes.is_empty(), "expected zero bytes, got {:?}", String::from_utf8_lossy(&reply.bytes));
    assert_ne!(reply.ended, Ended::Timeout, "the listener closes the connection");
}

fn e1_request() -> Vec<u8> {
    let mut request = format!(
        "POST /v1 HTTP/1.1\r\nHost: h\r\nX-A: v\r\nContent-Length: {}\r\n\r\n",
        BODY.len()
    )
    .into_bytes();
    request.extend_from_slice(BODY);
    request
}

fn e1_headers() -> Vec<(&'static str, String)> {
    vec![
        ("content-length", BODY.len().to_string()),
        ("host", "h".to_owned()),
        ("x-a", "v".to_owned()),
    ]
}

fn assert_e1_answered(harness: &Harness) {
    let before = harness.store();
    let reply = exchange(&e1_request());
    assert_eq!(reply.bytes, PINNED_404);
    let headers = e1_headers();
    let pairs: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    before.assert_one_audit("POST", &pairs, BODY);
    assert_eq!(before.spool_delta(), vec![BODY.to_vec()]);
}

// ---------------------------------------------------------------------------------------------
// Lifecycle and readiness

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_not_ready_until_serving() {
    let mut harness = Harness::prepare("l1", Tls::Valid);
    harness.start_sidecar("l1", Authority::Never);
    harness.spawn(&[]);
    std::thread::sleep(Duration::from_secs(1));
    let early = readiness_as(LISTENER_ID);
    assert_eq!(early.status, Some(1));
    assert!(
        (early.stdout.is_empty() && early.stderr == PROBE_CONNECT_FAILED_LINE)
            || early.stdout == "not-ready Starting\n"
            || early.stdout == "not-ready AwaitingAuthority\n",
        "unexpected early readiness {:?} / {:?}",
        early.stdout,
        early.stderr
    );
    assert!(port_refused(8080), "8080 is not bound before the session is established");
    assert!(port_refused(7445), "7445 is not bound before the session is established");
    harness.serve_authority(Authority::Serve);
    harness.wait_ready();
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_waits_for_a_delayed_sidecar() {
    let mut harness = Harness::prepare("l2", Tls::Valid);
    harness.start_sidecar("l2", Authority::Delayed);
    let spawned = Instant::now();
    harness.spawn(&[]);
    std::thread::sleep(Duration::from_secs(15).saturating_sub(spawned.elapsed()));
    assert!(harness.alive(), "the listener is still waiting at 15 s");
    harness.wait_authority_created();
    harness.wait_ready();
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_idle_serving_keeps_its_session() {
    let mut harness = Harness::serving("l3");
    std::thread::sleep(Duration::from_secs(20));
    assert!(harness.alive(), "the listener survives 20 s idle");
    harness.wait_ready();
    assert_e1_answered(&harness);
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_rejects_unknown_arguments() {
    let _harness = Harness::prepare("l4", Tls::Valid);
    for args in [vec!["liveness"], vec!["readiness", "extra"], vec!["serve"]] {
        let output = run_listener_command(&args, LISTENER_ID);
        assert_eq!(output.status, Some(64), "argv {args:?}");
        assert_eq!(output.stderr, USAGE_LINE, "argv {args:?}");
        drop(
            UnixListener::bind_addr(&probe_address())
                .expect("a usage failure leaves the probe name free"),
        );
        assert!(port_refused(8080) && port_refused(7445), "argv {args:?} bound a port");
    }
}

fn tls_failure_row(label: &str, tls: Tls) {
    let mut harness = Harness::prepare(label, tls);
    harness.start_sidecar(label, Authority::Serve);
    harness.spawn(&[]);
    let status = harness.wait_exit(Duration::from_secs(10));
    assert_eq!(status, Some(70), "invalid TLS material exits 70");
    assert_eq!(harness.stderr(), TLS_LINE);
    assert!(port_refused(8080) && port_refused(7445));
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_tls_missing_file_exits_70() {
    tls_failure_row("l5-missing", Tls::MissingKey);
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_tls_unreadable_file_exits_70() {
    tls_failure_row("l5-unreadable", Tls::UnreadableKey);
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_tls_unparsable_certificate_exits_70() {
    tls_failure_row("l5-unparsable", Tls::UnparsableCertificate);
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_tls_mismatched_key_exits_70() {
    tls_failure_row("l5-mismatched", Tls::MismatchedKey);
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_tls_expired_material_serves() {
    let mut harness = Harness::prepare("l5-expired", Tls::Expired);
    harness.start_sidecar("l5-expired", Authority::Serve);
    harness.spawn(&[]);
    harness.wait_ready();
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_probe_name_is_bound_before_tls_is_read() {
    let mut harness = Harness::prepare("l6-taken", Tls::Empty);
    let holder = UnixListener::bind_addr(&probe_address()).unwrap();
    harness.spawn(&[]);
    assert_eq!(harness.wait_exit(Duration::from_secs(10)), Some(70));
    assert_eq!(harness.stderr(), PROBE_NAME_LINE);
    drop(holder);
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_empty_tls_directory_exits_70_after_probe_bind() {
    let mut harness = Harness::prepare("l6-free", Tls::Empty);
    harness.spawn(&[]);
    assert_eq!(harness.wait_exit(Duration::from_secs(10)), Some(70));
    assert_eq!(harness.stderr(), TLS_LINE);
}

fn port_bind_failure_row(label: &str, held: u16) {
    let mut harness = Harness::prepare(label, Tls::Valid);
    let holder = TcpListener::bind(("0.0.0.0", held)).unwrap();
    harness.start_sidecar(label, Authority::Serve);
    harness.spawn(&[]);
    assert_eq!(harness.wait_exit(Duration::from_secs(30)), Some(70));
    assert_eq!(harness.stderr(), PORT_BIND_LINE);
    let other = if held == 7445 { 8080 } else { 7445 };
    assert!(port_refused(other), "no port stays bound after a bind failure");
    drop(holder);
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_control_port_taken_exits_70() {
    port_bind_failure_row("l7-7445", 7445);
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_provider_port_taken_exits_70() {
    port_bind_failure_row("l7-8080", 8080);
}

// The kubelet acts on single readiness results, so a serving listener must answer every probe.
// A server that closed straight after writing lost about two answers in three to a race with
// the client's connect; this row fails on any one lost answer.
#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_probe_answers_every_attempt() {
    let harness = Harness::serving("l8-every");
    for attempt in 1..=50 {
        let output = readiness_as(LISTENER_ID);
        assert_eq!(
            (output.status, output.stdout.as_str(), output.stderr.as_str()),
            (Some(0), "ready Serving\n", ""),
            "readiness attempt {attempt} of 50"
        );
    }
    drop(harness);
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_probe_refuses_a_root_client() {
    let harness = Harness::serving("l8-client");
    // Ten root runs, each of which must be refused.
    for _ in 0..10 {
        let output = readiness_as(0);
        assert_eq!(
            output.status,
            Some(1),
            "root readiness: {:?} / {:?}",
            output.stdout,
            output.stderr
        );
        assert!(!output.stdout.contains("ready Serving"), "{:?}", output.stdout);
    }
    drop(harness);
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_probe_client_refuses_a_root_server() {
    let _harness = Harness::prepare("l8-server", Tls::Valid);
    let server = UnixListener::bind_addr(&probe_address()).unwrap();
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let stop_server = stop.clone();
    let serving = std::thread::spawn(move || {
        for stream in server.incoming() {
            if stop_server.load(AtomicOrdering::SeqCst) {
                return;
            }
            if let Ok(mut stream) = stream {
                let _ = stream.write_all(b"ready Serving\n");
            }
        }
    });
    // Ten runs, as in the root-client row: one refused run alone could be an unrelated failure.
    for _ in 0..10 {
        let output = readiness_as(LISTENER_ID);
        assert_eq!(
            output.status,
            Some(1),
            "readiness against a root server: {:?} / {:?}",
            output.stdout,
            output.stderr
        );
        assert!(!output.stdout.contains("ready"), "{:?}", output.stdout);
    }
    stop.store(true, AtomicOrdering::SeqCst);
    let _ = UnixStream::connect_addr(&probe_address());
    serving.join().unwrap();
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_authority_loss_exits_69() {
    let mut harness = Harness::serving("l9");
    let mut client = connect(8080);
    std::thread::sleep(Duration::from_millis(300));
    harness.close_authority();
    assert_eq!(harness.wait_exit(Duration::from_secs(10)), Some(69));
    assert_eq!(harness.stderr(), AUTHORITY_LOST_LINE);
    let reply = read_reply(&mut client, Duration::from_secs(5));
    assert!(reply.bytes.is_empty());
    assert_eq!(reply.ended, Ended::Eof);
}

// ---------------------------------------------------------------------------------------------
// SIGTERM

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_sigterm_in_serving_waits_for_the_authority_close() {
    let mut harness = Harness::serving("t1");
    harness.sigterm();
    std::thread::sleep(Duration::from_secs(1));
    assert!(harness.alive(), "Draining waits for the authority socket");
    assert!(port_refused(8080) && port_refused(7445), "listen sockets close on SIGTERM");
    harness.close_authority();
    assert_eq!(harness.wait_exit(Duration::from_secs(10)), Some(0));
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_sigterm_completes_an_arriving_request() {
    let mut harness = Harness::serving("t2");
    let before = harness.store();
    let mut client = connect(8080);
    let head = format!(
        "POST /v1 HTTP/1.1\r\nHost: h\r\nContent-Length: {}\r\n\r\n",
        BODY.len()
    );
    client.write_all(head.as_bytes()).unwrap();
    client.write_all(&BODY[..10]).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    harness.sigterm();
    std::thread::sleep(Duration::from_secs(1));
    client.write_all(&BODY[10..]).unwrap();
    let reply = read_reply(&mut client, Duration::from_secs(10));
    assert_eq!(reply.bytes, PINNED_404);
    let length = BODY.len().to_string();
    before.assert_one_audit("POST", &[("content-length", &length), ("host", "h")], BODY);
    assert_eq!(before.spool_delta(), vec![BODY.to_vec()]);
    std::thread::sleep(Duration::from_millis(500));
    assert!(harness.alive(), "no exit before the authority close");
    harness.close_authority();
    assert_eq!(harness.wait_exit(Duration::from_secs(10)), Some(0));
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_sigterm_does_not_restart_the_request_deadline() {
    let harness = Harness::serving("t3");
    let before = harness.store();
    let mut client = connect(8080);
    let mut writer = client.try_clone().unwrap();
    client
        .write_all(b"POST /v1 HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nab")
        .unwrap();
    let last_byte = Instant::now();
    let reader = std::thread::spawn(move || read_reply(&mut client, Duration::from_secs(12)));
    std::thread::sleep(Duration::from_secs(4));
    harness.sigterm();
    std::thread::sleep(Duration::from_secs(2));
    let _ = writer.write_all(b"cde");
    let reply = reader.join().unwrap();
    assert_closed_without_bytes(&reply);
    let closed = reply.at.duration_since(last_byte);
    assert!(
        closed >= Duration::from_secs(5) && closed <= Duration::from_secs(8),
        "closed {closed:?} after the last byte, expected within [5 s, 8 s]"
    );
    before.assert_zero_deltas();
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_draining_keeps_the_request_deadline() {
    let mut harness = Harness::serving("t4");
    let before = harness.store();
    let mut client = connect(8080);
    client.write_all(b"POST /v1 HTTP/1.1\r\nHo").unwrap();
    let last_byte = Instant::now();
    std::thread::sleep(Duration::from_millis(200));
    harness.sigterm();
    let reply = read_reply(&mut client, Duration::from_secs(12));
    assert_closed_without_bytes(&reply);
    let closed = reply.at.duration_since(last_byte);
    assert!(
        closed >= Duration::from_secs(5) && closed <= Duration::from_secs(8),
        "closed {closed:?} after the last byte, expected within [5 s, 8 s]"
    );
    before.assert_zero_deltas();
    assert!(harness.alive(), "no exit before the authority close");
    harness.close_authority();
    assert_eq!(harness.wait_exit(Duration::from_secs(10)), Some(0));
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_authority_close_ends_partial_requests_at_once() {
    let mut harness = Harness::serving("t5");
    let before = harness.store();
    let mut client = connect(8080);
    client.write_all(b"POST /v1 HTTP/1.1\r\nHo").unwrap();
    std::thread::sleep(Duration::from_millis(200));
    harness.sigterm();
    std::thread::sleep(Duration::from_secs(1));
    harness.close_authority();
    let closed_authority = Instant::now();
    let reply = read_reply(&mut client, Duration::from_secs(10));
    assert_closed_without_bytes(&reply);
    let waited = reply.at.duration_since(closed_authority);
    assert!(waited <= Duration::from_secs(1), "closed {waited:?} after the authority close");
    before.assert_zero_deltas();
    assert_eq!(harness.wait_exit(Duration::from_secs(10)), Some(0));
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_sigterm_closes_byteless_connections_at_once() {
    let harness = Harness::serving("t6");
    let before = harness.store();
    let mut client = connect(8080);
    std::thread::sleep(Duration::from_millis(300));
    harness.sigterm();
    let signalled = Instant::now();
    let reply = read_reply(&mut client, Duration::from_secs(10));
    assert_closed_without_bytes(&reply);
    let waited = reply.at.duration_since(signalled);
    assert!(waited <= Duration::from_secs(1), "closed {waited:?} after SIGTERM");
    before.assert_zero_deltas();
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_sigterm_while_awaiting_authority_exits_at_once() {
    let mut harness = Harness::prepare("t7", Tls::Valid);
    harness.spawn(&[]);
    harness.wait_phase("AwaitingAuthority");
    assert!(port_refused(8080) && port_refused(7445));
    harness.sigterm();
    assert_eq!(harness.wait_exit(Duration::from_secs(2)), Some(0));
    assert!(port_refused(8080) && port_refused(7445));
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_sigterm_while_authenticating_exits_at_once() {
    let mut harness = Harness::prepare("t8", Tls::Valid);
    harness.start_sidecar("t8", Authority::RawHold);
    harness.spawn(&[]);
    harness.wait_phase("Authenticating");
    let held = {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(stream) = harness.raw_stream.lock().unwrap().take() {
                break stream;
            }
            assert!(Instant::now() < deadline, "the listener never connected");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    harness.sigterm();
    assert_eq!(harness.wait_exit(Duration::from_secs(2)), Some(0));
    let mut held = held;
    held.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut buffer = [0_u8; 64];
    assert_eq!(held.read(&mut buffer).expect("the listener closed its end"), 0);
    assert!(port_refused(8080) && port_refused(7445));
}

// ---------------------------------------------------------------------------------------------
// Sequencing and ingress

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_sequential_requests_use_the_next_request_id() {
    let harness = Harness::serving("q1");
    let before = harness.store();
    assert_eq!(exchange(&e1_request()).bytes, PINNED_404);
    assert_eq!(exchange(&e1_request()).bytes, PINNED_404);
    assert_eq!(before.audit_delta().len(), 2);
    before.episode_unchanged();
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_concurrent_requests_each_get_their_answer() {
    let harness = Harness::serving("q2");
    let before = harness.store();
    let bodies = [b"concurrent-one".to_vec(), b"concurrent-two-longer".to_vec()];
    let requests: Vec<Vec<u8>> = bodies
        .iter()
        .map(|body| {
            let mut request = format!(
                "POST /v1 HTTP/1.1\r\nHost: h\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes();
            request.extend_from_slice(body);
            request
        })
        .collect();
    let threads: Vec<_> = requests
        .into_iter()
        .map(|request| std::thread::spawn(move || exchange(&request).bytes))
        .collect();
    for thread in threads {
        assert_eq!(thread.join().unwrap(), PINNED_404);
    }
    assert_eq!(before.audit_delta().len(), 2);
    let mut spooled = before.spool_delta();
    spooled.sort();
    let mut expected = bodies.to_vec();
    expected.sort();
    assert_eq!(spooled, expected);
    before.episode_unchanged();
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_forwards_exact_headers_and_body() {
    let harness = Harness::serving("e1");
    assert_e1_answered(&harness);
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_trims_optional_whitespace() {
    let harness = Harness::serving("e2");
    let before = harness.store();
    let mut request = format!(
        "POST /v1 HTTP/1.1\r\nHost: h\r\nX-A: \t v \t\r\nContent-Length: {}\r\n\r\n",
        BODY.len()
    )
    .into_bytes();
    request.extend_from_slice(BODY);
    assert_eq!(exchange(&request).bytes, PINNED_404);
    let length = BODY.len().to_string();
    before.assert_one_audit(
        "POST",
        &[("content-length", &length), ("host", "h"), ("x-a", "v")],
        BODY,
    );
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_accumulates_a_split_head() {
    let harness = Harness::serving("e3");
    let before = harness.store();
    let request = e1_request();
    let split = request.len() - BODY.len();
    let mut client = connect(8080);
    client.write_all(&request[..20]).unwrap();
    std::thread::sleep(Duration::from_secs(1));
    client.write_all(&request[20..split]).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    client.write_all(&request[split..]).unwrap();
    assert_eq!(read_reply(&mut client, Duration::from_secs(15)).bytes, PINNED_404);
    let headers = e1_headers();
    let pairs: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    before.assert_one_audit("POST", &pairs, BODY);
    assert_eq!(before.spool_delta(), vec![BODY.to_vec()]);
}

fn chunked_row(label: &str, extension: &str) {
    let harness = Harness::serving(label);
    let before = harness.store();
    let (first, second) = BODY.split_at(9);
    let mut request =
        b"POST /v1 HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for chunk in [first, second] {
        request.extend_from_slice(format!("{:x}{extension}\r\n", chunk.len()).as_bytes());
        request.extend_from_slice(chunk);
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"0\r\n\r\n");
    assert_eq!(exchange(&request).bytes, PINNED_404);
    before.assert_one_audit(
        "POST",
        &[("host", "h"), ("transfer-encoding", "chunked")],
        BODY,
    );
    assert_eq!(before.spool_delta(), vec![BODY.to_vec()]);
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_dechunks_the_body() {
    chunked_row("e4", "");
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_ignores_chunk_extensions() {
    chunked_row("e4-ext", ";k=v");
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_head_gets_the_header_block_only() {
    let harness = Harness::serving("e5");
    let before = harness.store();
    let reply = exchange(b"HEAD /v1 HTTP/1.1\r\nHost: h\r\n\r\n");
    let header_block = &PINNED_404[..PINNED_404.len() - 24];
    assert!(header_block.ends_with(b"\r\n\r\n"));
    assert_eq!(reply.bytes, header_block);
    before.assert_one_audit("HEAD", &[("host", "h")], b"");
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_never_sends_100_continue() {
    let harness = Harness::serving("e6");
    let before = harness.store();
    let mut client = connect(8080);
    client
        .write_all(
            format!(
                "POST /v1 HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: {}\r\n\r\n",
                BODY.len()
            )
            .as_bytes(),
        )
        .unwrap();
    let early = read_reply(&mut client, Duration::from_secs(1));
    assert!(early.bytes.is_empty(), "no byte before the body");
    assert_eq!(early.ended, Ended::Timeout);
    client.write_all(BODY).unwrap();
    assert_eq!(read_reply(&mut client, Duration::from_secs(15)).bytes, PINNED_404);
    let length = BODY.len().to_string();
    before.assert_one_audit(
        "POST",
        &[
            ("content-length", &length),
            ("expect", "100-continue"),
            ("host", "h"),
        ],
        BODY,
    );
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_ignores_pipelined_requests() {
    let harness = Harness::serving("e7");
    let before = harness.store();
    let mut request = e1_request();
    request.extend_from_slice(&e1_request());
    assert_eq!(exchange(&request).bytes, PINNED_404);
    assert_eq!(before.audit_delta().len(), 1);
    assert_eq!(before.spool_delta(), vec![BODY.to_vec()]);
    before.episode_unchanged();
}

// ---------------------------------------------------------------------------------------------
// Rejections

fn rejection_row(label: &str, request: &[u8], expected: &[u8]) {
    let harness = Harness::serving(label);
    let before = harness.store();
    let reply = exchange(request);
    assert_eq!(
        reply.bytes,
        expected,
        "got {:?}",
        String::from_utf8_lossy(&reply.bytes)
    );
    assert_ne!(reply.ended, Ended::Timeout);
    before.assert_zero_deltas();
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_rejects_a_malformed_request_line() {
    // Four request-line parts: a version check alone would not catch it.
    rejection_row(
        "r1-line",
        b"GET /v1 HTTP/1.1 extra\r\nHost: h\r\n\r\n",
        &rejection("400 Bad Request"),
    );
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_rejects_http_1_0() {
    rejection_row("r1-http10", b"GET /v1 HTTP/1.0\r\nHost: h\r\n\r\n", &rejection("400 Bad Request"));
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_rejects_a_repeated_header() {
    rejection_row(
        "r1-dup",
        b"GET /v1 HTTP/1.1\r\nHost: h\r\nX-A: 1\r\nX-A: 2\r\n\r\n",
        &rejection("400 Bad Request"),
    );
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_rejects_trace() {
    rejection_row("r2-trace", b"TRACE /v1 HTTP/1.1\r\nHost: h\r\n\r\n", &rejection("501 Not Implemented"));
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_rejects_an_over_long_target() {
    let request = format!("GET /{} HTTP/1.1\r\nHost: h\r\n\r\n", "a".repeat(8192));
    rejection_row("r3-target", request.as_bytes(), &rejection("414 URI Too Long"));
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_rejects_a_non_utf8_target() {
    rejection_row("r4-utf8", b"GET /\xff HTTP/1.1\r\nHost: h\r\n\r\n", &rejection("400 Bad Request"));
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_rejects_an_over_long_header_name() {
    let request = format!("GET /v1 HTTP/1.1\r\nHost: h\r\n{}: v\r\n\r\n", "n".repeat(129));
    rejection_row(
        "r5-name",
        request.as_bytes(),
        &rejection("431 Request Header Fields Too Large"),
    );
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_rejects_a_non_utf8_header_value() {
    rejection_row("r6-utf8", b"GET /v1 HTTP/1.1\r\nHost: h\r\nX-A: \xff\r\n\r\n", &rejection("400 Bad Request"));
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_rejects_an_oversized_declared_body_before_reading_it() {
    rejection_row(
        "r8-declared",
        b"POST /v1 HTTP/1.1\r\nHost: h\r\nContent-Length: 4194305\r\n\r\n",
        &rejection("413 Content Too Large"),
    );
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_closes_an_oversized_chunked_body() {
    let harness = Harness::serving("r9");
    let before = harness.store();
    let mut client = connect(8080);
    let mut writer = client.try_clone().unwrap();
    let sender = std::thread::spawn(move || {
        let _ = writer.write_all(b"POST /v1 HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n");
        // A complete 5 MiB body: without the 4 MiB close, the listener would answer it.
        let chunk = vec![b'x'; 1024 * 1024];
        for _ in 0..5 {
            if writer.write_all(b"100000\r\n").is_err()
                || writer.write_all(&chunk).is_err()
                || writer.write_all(b"\r\n").is_err()
            {
                return;
            }
        }
        let _ = writer.write_all(b"0\r\n\r\n");
    });
    let reply = read_reply(&mut client, Duration::from_secs(15));
    assert_closed_without_bytes(&reply);
    let _ = client.shutdown(Shutdown::Both);
    sender.join().unwrap();
    before.assert_zero_deltas();
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_rejects_content_length_with_transfer_encoding() {
    rejection_row(
        "r10",
        b"POST /v1 HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        &rejection("400 Bad Request"),
    );
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_rejects_chunked_trailers() {
    rejection_row(
        "r-trailer",
        b"POST /v1 HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n",
        &rejection("400 Bad Request"),
    );
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_rejects_the_frame_budget_fixture() {
    let mut harness = Harness::serving("r11");
    let before = harness.store();
    // 21,800 distinct three-character names with empty values, a 3 MiB body, no Host.
    let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut request = b"POST / HTTP/1.1\r\n".to_vec();
    let mut names = 0;
    'outer: for a in alphabet {
        for b in alphabet {
            for c in alphabet {
                if names == 21_800 {
                    break 'outer;
                }
                request.extend_from_slice(&[*a, *b, *c]);
                request.extend_from_slice(b":\r\n");
                names += 1;
            }
        }
    }
    assert_eq!(names, 21_800);
    request.extend_from_slice(b"Content-Length: 3145728\r\n\r\n");
    request.extend_from_slice(&vec![b'z'; 3 * 1024 * 1024]);
    let reply = exchange(&request);
    assert_eq!(reply.bytes, rejection("413 Content Too Large"));
    before.assert_zero_deltas();
    assert!(harness.alive());
    harness.wait_ready();
    assert_e1_answered(&harness);
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_closes_a_silent_partial_head() {
    let harness = Harness::serving("r-d21");
    let before = harness.store();
    let mut client = connect(8080);
    client.write_all(b"POST /v1 HTTP/1.1\r\nHo").unwrap();
    let last_byte = Instant::now();
    let reply = read_reply(&mut client, Duration::from_secs(12));
    assert_closed_without_bytes(&reply);
    let closed = reply.at.duration_since(last_byte);
    assert!(
        closed >= Duration::from_secs(5) && closed <= Duration::from_secs(8),
        "closed {closed:?} after the last byte, expected within [5 s, 8 s]"
    );
    before.assert_zero_deltas();
    harness.wait_ready();
}

// ---------------------------------------------------------------------------------------------
// Interim 7445

fn control_port_row(label: &str, payload: &[u8]) {
    let harness = Harness::serving(label);
    let before = harness.store();
    let mut client = connect(7445);
    let _ = client.write_all(payload);
    let reply = read_reply(&mut client, Duration::from_secs(5));
    assert_closed_without_bytes(&reply);
    // Checked after the readiness round trip, so a forward the 7445 bytes might have started has
    // had time to reach the Store.
    harness.wait_ready();
    before.assert_zero_deltas();
    assert_e1_answered(&harness);
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_control_port_closes_without_bytes() {
    control_port_row("p1", &[0x5a; 64]);
}

#[test]
#[ignore = "real-listener harness: runs in the chaos-foundation listener-harness job as root with the compiled binary"]
fn bun_listener_process_control_port_does_not_forward_a_frame() {
    let frame = br#"{"operation":"Inspect","requestId":"1"}"#;
    let mut payload = (frame.len() as u64).to_be_bytes().to_vec();
    payload.extend_from_slice(frame);
    control_port_row("p1-frame", &payload);
}
