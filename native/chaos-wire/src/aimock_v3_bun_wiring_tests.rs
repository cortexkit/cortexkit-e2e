// Sidecar accept wiring and Bun-session idle tolerance, driven through the production runner
// driver. The only injected piece is the one-shot acceptor factory: here it binds a plain
// `UnixListener` in a temporary directory and checks each accepted peer against this test
// process's own UID/GID, because the production factory (`bind_bun_authority_socket`) needs the
// hardened sidecar process and cannot run inside a test binary.

use super::*;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

struct TestBunAcceptor {
    listener: UnixListener,
}

impl BunSessionAcceptor for TestBunAcceptor {
    fn accept_session(
        &self,
    ) -> Result<
        crate::aimock_v3_transport::PreSessionBunConnection,
        crate::aimock_v3_transport::TransportError,
    > {
        let (stream, _) = self
            .listener
            .accept()
            .map_err(|_| crate::aimock_v3_transport::TransportError::Io)?;
        crate::aimock_v3_transport::PreSessionBunConnection::from_test_stream(
            stream,
            crate::aimock_v3_transport::PeerCredentials::for_test(
                unsafe { libc::geteuid() },
                unsafe { libc::getegid() },
            ),
        )
    }
}

struct SocketDirectory(PathBuf);

impl Drop for SocketDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn socket_directory(label: &str) -> SocketDirectory {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "cke2e-bun-accept-{label}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, AtomicOrdering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("create socket directory");
    SocketDirectory(path)
}

type DriverResult = Result<(), RunnerLifecycleAdmissionRejection>;

/// The production driver on its own thread, with a counting factory and the runner-channel peer.
struct WiredDriver {
    _store: TempStore,
    _sockets: SocketDirectory,
    root: PathBuf,
    socket: PathBuf,
    shared: std::sync::Arc<SharedBunAuthority>,
    runner_peer: Option<UnixStream>,
    factory_calls: std::sync::Arc<AtomicUsize>,
    factory_snapshot: mpsc::Receiver<Result<BunSessionSnapshot, BunAuthorityError>>,
    driver: mpsc::Receiver<DriverResult>,
}

impl WiredDriver {
    fn start(label: &str, rejected_start: bool) -> Self {
        let fresh = fresh_lifecycle_fixture(label);
        let FreshLifecycleFixture {
            fixture:
                AdapterFixture {
                    _cleanup,
                    root,
                    mut adapter,
                    ..
                },
            ..
        } = fresh;
        assert_eq!(adapter.lifecycle.phase.get(), LifecyclePhase::Fresh);
        if rejected_start {
            // A Fresh lifecycle whose start is neither genesis nor replacement.
            adapter.lifecycle.current_start = None;
        }
        let sockets = socket_directory(label);
        let socket = sockets.0.join("authority.sock");
        let shared = SharedBunAuthority::new(adapter);
        let factory_calls = std::sync::Arc::new(AtomicUsize::new(0));
        let (snapshot_sender, factory_snapshot) = mpsc::channel();
        let (driver_sender, driver) = mpsc::channel();
        let (runner_peer, runner_server) = UnixStream::pair().unwrap();
        let driver_shared = shared.clone();
        let calls = factory_calls.clone();
        let bind_path = socket.clone();
        std::thread::spawn(move || {
            let factory_shared = driver_shared.clone();
            let factory = move || {
                calls.fetch_add(1, AtomicOrdering::SeqCst);
                // Bound before the signal, so a test that connects on the signal finds the socket.
                let listener = UnixListener::bind(&bind_path).expect("bind test authority socket");
                // Taking the snapshot needs the adapter guard and AuthorityReady, so it succeeds
                // only when the driver calls the factory after the transition with no guard held.
                let _ = snapshot_sender.send(factory_shared.session_snapshot());
                Ok(TestBunAcceptor { listener })
            };
            let result = drive_runner_lifecycle_events_with_bun_acceptor(
                post_bootstrap_test_channel(runner_server),
                driver_shared,
                Some(factory),
            );
            let _ = driver_sender.send(result);
        });
        Self {
            _store: _cleanup,
            _sockets: sockets,
            root,
            socket,
            shared,
            runner_peer: Some(runner_peer),
            factory_calls,
            factory_snapshot,
            driver,
        }
    }

    fn wait_for_factory(&self) {
        // The readiness transition itself takes several seconds in a debug build, so the 5 s bound
        // starts once the AuthorityReadiness record is durable.
        wait_for_authority_readiness_receipt(&self.root);
        let snapshot = match self.factory_snapshot.recv_timeout(Duration::from_secs(5)) {
            Ok(snapshot) => snapshot,
            Err(_) => panic!(
                "no factory snapshot within 5 s of readiness (factory calls {}, driver outcome so far: {:?})",
                self.factory_calls.load(AtomicOrdering::SeqCst),
                self.driver.try_recv()
            ),
        };
        assert!(
            snapshot.is_ok(),
            "the factory runs after AuthorityReady with no adapter guard held: {:?}",
            snapshot.as_ref().err()
        );
    }

    fn connect(&self) -> UnixStream {
        let stream =
            UnixStream::connect(&self.socket).expect("connect to the bound authority socket");
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        stream
    }

    fn close_runner_and_join(&mut self) -> DriverResult {
        drop(self.runner_peer.take());
        self.driver
            .recv_timeout(Duration::from_secs(5))
            .expect("the driver returns within 5 s of the runner-channel close")
    }
}

impl Drop for WiredDriver {
    fn drop(&mut self) {
        // Closing the runner channel makes the driver return and poison the authority, which
        // closes every registered Bun stream and ends the accept thread at its next accept.
        drop(self.runner_peer.take());
        let _ = self.driver.recv_timeout(Duration::from_secs(5));
        let _ = UnixStream::connect(&self.socket);
    }
}

fn read_session_frame(peer: &mut UnixStream) -> Value {
    let mut prefix = [0_u8; 8];
    peer.read_exact(&mut prefix).expect("session frame prefix");
    let length = usize::try_from(u64::from_be_bytes(prefix)).unwrap();
    assert!(
        length <= 1024 * 1024,
        "unexpected session frame size {length}"
    );
    let mut bytes = vec![0_u8; length];
    peer.read_exact(&mut bytes).expect("session frame payload");
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        canonical_value(&value).as_bytes(),
        bytes,
        "frames are canonical JSON"
    );
    value
}

fn write_session_frame(peer: &mut UnixStream, value: &Value) {
    let bytes = canonical_value(value);
    peer.write_all(&(bytes.len() as u64).to_be_bytes()).unwrap();
    peer.write_all(bytes.as_bytes()).unwrap();
}

fn establish(peer: &mut UnixStream) -> Value {
    let challenge = read_session_frame(peer);
    assert_eq!(challenge["tag"], "BunSessionChallenge");
    write_session_frame(
        peer,
        &json!({
            "schemaVersion": "chaos.aimock-bun-session-hello/v1",
            "tag": "BunSessionHello",
            "challenge": challenge["challenge"],
        }),
    );
    let established = read_session_frame(peer);
    assert_eq!(established["tag"], "BunSessionEstablished");
    established
}

fn request_prefix(established: &Value, schema: &str, operation: &str, request_id: &str) -> Value {
    json!({
        "schemaVersion": schema,
        "operation": operation,
        "requestId": request_id,
        "authoritySessionId": established["authoritySessionId"],
        "receiverEnrollmentDigest": established["receiverEnrollmentDigest"],
        "processActivationDigest": established["processActivationDigest"],
        "freshnessHeadDigest": established["freshnessHeadDigest"],
        "admissionHeadDigest": established["admissionHeadDigest"],
        "volumeEnrollmentHeadDigest": established["volumeEnrollmentHeadDigest"],
    })
}

fn provider_ingress(established: &Value, request_id: &str, body: &[u8]) -> Value {
    let mut request = request_prefix(
        established,
        "chaos.aimock-provider-ingress/v1",
        "ProviderIngress",
        request_id,
    );
    request["method"] = json!("POST");
    request["rawTarget"] = json!("/v1");
    request["normalizedHeaders"] = json!([]);
    request["bodyBytesBase64"] = json!(BASE64.encode(body));
    request["bodyByteLength"] = json!(body.len().to_string());
    request["bodySha256"] = json!(digest(body));
    request
}

fn runner_peer_saw_no_frame(peer: &mut UnixStream) {
    peer.set_nonblocking(true).unwrap();
    let mut byte = [0_u8; 1];
    match peer.read(&mut byte) {
        Ok(0) => {}
        Ok(_) => panic!("the driver wrote a runner-channel frame"),
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock),
    }
    peer.set_nonblocking(false).unwrap();
}

#[test]
fn bun_authority_accept_rejected_transition_never_binds() {
    let mut wired = WiredDriver::start("rejected", true);
    let result = wired
        .driver
        .recv_timeout(Duration::from_secs(5))
        .expect("the driver returns on a rejected readiness transition");
    let rejection = result.expect_err("an unrecognized start is not a readiness transition");
    assert_eq!(
        rejection.code,
        RunnerLifecycleAdmissionRejectionCode::ReadinessTransitionRejected
    );
    assert_eq!(wired.factory_calls.load(AtomicOrdering::SeqCst), 0);
    assert!(!wired.socket.exists(), "no authority socket is bound");
    let mut peer = wired.runner_peer.take().unwrap();
    let mut rest = Vec::new();
    peer.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty(), "no runner-channel frame is written");
}

#[test]
fn bun_authority_accept_factory_runs_once_after_readiness() {
    let mut wired = WiredDriver::start("after-readiness", false);
    wired.wait_for_factory();
    assert_eq!(wired.factory_calls.load(AtomicOrdering::SeqCst), 1);
    runner_peer_saw_no_frame(wired.runner_peer.as_mut().unwrap());
    // The driver is now blocked on the runner channel; nothing else calls the factory.
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(wired.factory_calls.load(AtomicOrdering::SeqCst), 1);
    runner_peer_saw_no_frame(wired.runner_peer.as_mut().unwrap());
}

#[test]
fn bun_authority_accept_serves_inspect_through_the_bound_socket() {
    let wired = WiredDriver::start("inspect", false);
    wired.wait_for_factory();
    let receipt = wired
        .shared
        .session_snapshot()
        .expect("the authority is ready")
        .readiness_receipt()
        .clone();
    let mut peer = wired.connect();
    let established = establish(&mut peer);
    write_session_frame(
        &mut peer,
        &request_prefix(
            &established,
            "chaos.aimock-inspect-request/v1",
            "Inspect",
            "1",
        ),
    );
    let response = read_session_frame(&mut peer);
    assert_eq!(
        response,
        json!({
            "schemaVersion": "chaos.aimock-inspect-response/v1",
            "operation": "Inspect",
            "requestId": "1",
            "authoritySessionId": established["authoritySessionId"],
            "result": {
                "tag": "InspectSuccess",
                "state": "NoEpisode",
                "episode": null,
                "attemptCount": "0",
                "authorityReadinessReceipt": receipt,
                "latestEpisodeReceipt": null,
                "releaseAuthorizedReceipt": null,
                "replacementEligibilityReceipt": null,
                "handlerId": null,
                "clientBindingId": null,
            },
        })
    );
}

#[test]
fn bun_authority_accept_driver_still_reads_the_runner_channel() {
    let mut wired = WiredDriver::start("runner-close", false);
    wired.wait_for_factory();
    let rejection = wired
        .close_runner_and_join()
        .expect_err("a closed runner channel ends the driver");
    assert_eq!(
        rejection.code,
        RunnerLifecycleAdmissionRejectionCode::TransportFailure
    );
}

#[test]
fn bun_authority_accept_idle_session_survives_eight_seconds() {
    let wired = WiredDriver::start("idle", false);
    wired.wait_for_factory();
    let mut peer = wired.connect();
    let established = establish(&mut peer);
    let before_audit = std::fs::metadata(wired.root.join(AUDIT_JOURNAL_ID))
        .unwrap()
        .len();
    std::thread::sleep(Duration::from_secs(8));
    write_session_frame(&mut peer, &provider_ingress(&established, "1", b"idle one"));
    let first = read_session_frame(&mut peer);
    assert_eq!(first["requestId"], "1");
    assert_eq!(first["result"]["tag"], "ProviderIngressResult");
    write_session_frame(&mut peer, &provider_ingress(&established, "2", b"idle two"));
    let second = read_session_frame(&mut peer);
    assert_eq!(second["requestId"], "2");
    assert_eq!(second["result"]["tag"], "ProviderIngressResult");
    assert!(
        std::fs::metadata(wired.root.join(AUDIT_JOURNAL_ID))
            .unwrap()
            .len()
            > before_audit
    );
}

#[test]
fn bun_authority_accept_stalled_frame_closes_within_the_progress_deadline() {
    let wired = WiredDriver::start("stall", false);
    wired.wait_for_factory();
    let mut peer = wired.connect();
    establish(&mut peer);
    peer.write_all(&64_u64.to_be_bytes()).unwrap();
    let written = Instant::now();
    let mut received = Vec::new();
    let outcome = peer.read_to_end(&mut received);
    let elapsed = written.elapsed();
    assert!(
        outcome.is_ok(),
        "the sidecar closes a stalled frame instead of waiting (read ended with {outcome:?} after {elapsed:?})"
    );
    assert!(
        received.is_empty(),
        "no response frame for a stalled request"
    );
    assert!(
        elapsed >= Duration::from_secs(5) && elapsed <= Duration::from_secs(10),
        "closed {elapsed:?} after the prefix, expected within [5 s, 10 s]"
    );
}

fn ready_accept_fixture(label: &str) -> (TempStore, std::sync::Arc<SharedBunAuthority>) {
    let fresh = fresh_lifecycle_fixture(label);
    let AdapterFixture {
        _cleanup, adapter, ..
    } = fresh.fixture;
    let ready = adapter.drive_recovery_to_readiness().unwrap();
    (
        _cleanup,
        SharedBunAuthority::new(ready.into_lifecycle_adapter()),
    )
}

fn closed_test_connection() -> crate::aimock_v3_transport::PreSessionBunConnection {
    let (stream, peer) = UnixStream::pair().unwrap();
    drop(peer);
    crate::aimock_v3_transport::PreSessionBunConnection::from_test_stream(
        stream,
        crate::aimock_v3_transport::PeerCredentials::for_test(unsafe { libc::geteuid() }, unsafe {
            libc::getegid()
        }),
    )
    .unwrap()
}

struct RefusingAcceptor {
    calls: AtomicUsize,
    shared: std::sync::Arc<SharedBunAuthority>,
}

impl BunSessionAcceptor for RefusingAcceptor {
    fn accept_session(
        &self,
    ) -> Result<
        crate::aimock_v3_transport::PreSessionBunConnection,
        crate::aimock_v3_transport::TransportError,
    > {
        match self.calls.fetch_add(1, AtomicOrdering::SeqCst) {
            0 => Err(crate::aimock_v3_transport::TransportError::PeerCredentialPolicy),
            1 => Ok(closed_test_connection()),
            _ => {
                self.shared.poison();
                Err(crate::aimock_v3_transport::TransportError::Io)
            }
        }
    }
}

#[test]
fn bun_authority_accept_refusal_keeps_accepting() {
    let (_store, shared) = ready_accept_fixture("refusal");
    let acceptor = RefusingAcceptor {
        calls: AtomicUsize::new(0),
        shared: shared.clone(),
    };
    run_bun_accept_loop(&acceptor, &shared);
    assert_eq!(
        acceptor.calls.load(AtomicOrdering::SeqCst),
        3,
        "a refused peer must not prevent the next connection from being served"
    );
}

struct ResourceAcceptState {
    start: Instant,
    calls: usize,
    completed: Vec<(usize, Duration)>,
}

struct ResourceAcceptor {
    errno: i32,
    state: std::sync::Mutex<ResourceAcceptState>,
    shared: std::sync::Arc<SharedBunAuthority>,
}

impl BunSessionAcceptor for ResourceAcceptor {
    fn accept_session(
        &self,
    ) -> Result<
        crate::aimock_v3_transport::PreSessionBunConnection,
        crate::aimock_v3_transport::TransportError,
    > {
        let mut state = self.state.lock().unwrap();
        if state.completed.len() == 3 {
            self.shared.poison();
            return Err(crate::aimock_v3_transport::TransportError::Io);
        }
        let elapsed = state.start.elapsed();
        if elapsed < Duration::from_millis(200) {
            state.calls += 1;
            return Err(crate::aimock_v3_transport::TransportError::AcceptIo(
                self.errno,
            ));
        }
        let calls = state.calls;
        state.completed.push((calls, elapsed));
        state.calls = 0;
        state.start = Instant::now();
        Ok(closed_test_connection())
    }
}

#[test]
fn bun_authority_accept_resource_errors_back_off_and_recover() {
    for errno in [
        libc::EMFILE,
        libc::ENFILE,
        libc::ENOBUFS,
        libc::ENOMEM,
        libc::ECONNABORTED,
    ] {
        let (_store, shared) = ready_accept_fixture(&format!("resource-{errno}"));
        let acceptor = ResourceAcceptor {
            errno,
            state: std::sync::Mutex::new(ResourceAcceptState {
                start: Instant::now(),
                calls: 0,
                completed: Vec::new(),
            }),
            shared: shared.clone(),
        };
        run_bun_accept_loop(&acceptor, &shared);
        let state = acceptor.state.lock().unwrap();
        assert_eq!(
            state.completed.len(),
            3,
            "accept must recover after errno {errno}"
        );
        for (calls, elapsed) in &state.completed {
            assert!(
                *calls <= 6,
                "errno {errno}: {calls} calls during a 200 ms resource outage; accept is spinning"
            );
            assert!(
                *elapsed < Duration::from_millis(600),
                "errno {errno}: recovery took {elapsed:?}; successful accept must reset backoff"
            );
        }
    }
}

struct FailingAcceptor {
    error: crate::aimock_v3_transport::TransportError,
    calls: std::sync::Arc<AtomicUsize>,
    shared: std::sync::Arc<SharedBunAuthority>,
}

impl BunSessionAcceptor for FailingAcceptor {
    fn accept_session(
        &self,
    ) -> Result<
        crate::aimock_v3_transport::PreSessionBunConnection,
        crate::aimock_v3_transport::TransportError,
    > {
        if self.calls.fetch_add(1, AtomicOrdering::SeqCst) > 0 {
            // Poison on a second accept so an incorrectly retrying loop fails the call-count
            // assertion instead of hanging the test.
            self.shared.poison();
        }
        Err(self.error)
    }
}

#[test]
fn bun_authority_accept_listener_failure_disables_readiness_and_ends_driver() {
    use crate::aimock_v3_transport::TransportError;
    for error in [
        TransportError::AcceptIo(libc::EBADF),
        TransportError::AcceptIo(libc::EINVAL),
        TransportError::AcceptIo(libc::ENOTSOCK),
        TransportError::AcceptIo(libc::EIO),
        TransportError::Io,
        TransportError::SocketPolicy,
    ] {
        let fresh = fresh_lifecycle_fixture(&format!("listener-failure-{error:?}"));
        let AdapterFixture {
            _cleanup,
            adapter,
            root,
            ..
        } = fresh.fixture;
        let phase = adapter.lifecycle.phase.clone();
        let shared = SharedBunAuthority::new(adapter);
        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let (runner_peer, runner_server) = UnixStream::pair().unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        let driver_shared = shared.clone();
        let accept_shared = shared.clone();
        let accept_calls = calls.clone();
        let (ready_tx, ready_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let result = drive_runner_lifecycle_events_with_bun_acceptor(
                post_bootstrap_test_channel(runner_server),
                driver_shared,
                Some(move || {
                    ready_tx
                        .send(accept_shared.lifecycle_phase.reply_line())
                        .unwrap();
                    Ok(FailingAcceptor {
                        error,
                        calls: accept_calls,
                        shared: accept_shared,
                    })
                }),
            );
            done_tx.send(result).unwrap();
        });
        wait_for_authority_readiness_receipt(&root);
        assert_eq!(
            ready_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            "ready AuthorityReady\n"
        );
        let result = done_rx.recv_timeout(Duration::from_secs(3));
        // Cleanup wakes the driver even if listener failure did not shut down its runner stream.
        let _ = runner_peer.shutdown(std::net::Shutdown::Both);
        let rejection = result
            .expect("listener failure must wake and end the driver")
            .unwrap_err();
        assert_eq!(
            rejection.code,
            RunnerLifecycleAdmissionRejectionCode::TransportFailure
        );
        assert_eq!(
            calls.load(AtomicOrdering::SeqCst),
            1,
            "listener failure must end the accept loop"
        );
        assert!(shared.poisoned.load(AtomicOrdering::Acquire));
        assert_eq!(phase.get(), LifecyclePhase::AuthorityReady);
        assert_eq!(phase.reply_line(), "not-ready AuthorityReady\n");
    }
}

#[test]
fn bun_authority_accept_runner_loss_disables_probe_readiness() {
    let mut wired = WiredDriver::start("runner-loss-readiness", false);
    wired.wait_for_factory();
    let phase = wired.shared.lifecycle_phase.clone();
    assert_eq!(phase.reply_line(), "ready AuthorityReady\n");
    wired.close_runner_and_join().unwrap_err();
    assert!(wired.shared.poisoned.load(AtomicOrdering::Acquire));
    assert_eq!(phase.get(), LifecyclePhase::AuthorityReady);
    assert_eq!(phase.reply_line(), "not-ready AuthorityReady\n");
}

#[test]
fn bun_authority_poison_preserves_phase_and_disables_readiness() {
    let (_store, shared) = ready_accept_fixture("poison-phase");
    let probe = shared.lifecycle_phase.clone();
    let before = shared
        .adapter
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .lifecycle
        .phase
        .get();
    assert_eq!(probe.reply_line(), "ready AuthorityReady\n");
    shared.poison();
    assert_eq!(
        shared
            .adapter
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .lifecycle
            .phase
            .get(),
        before,
        "serving failure must not invent a journaled lifecycle transition"
    );
    assert_eq!(probe.get(), before);
    assert_eq!(probe.reply_line(), "not-ready AuthorityReady\n");
}

#[test]
fn bun_authority_driver_refuses_frame_queued_before_poison() {
    let FreshLifecycleFixture {
        fixture,
        enrollment,
        activation_envelope,
        activation_receipt,
        ..
    } = fresh_lifecycle_fixture("queued-before-poison");
    let AdapterFixture {
        _cleanup,
        root,
        adapter,
        runner_signing,
        host_signing,
        runner,
        host,
        admission,
        initial_volume,
        active_marker_digest,
        ..
    } = fixture;
    let shared = SharedBunAuthority::new(adapter);
    let factory_shared = shared.clone();
    let factory_root = root.clone();
    let (mut peer, stream) = UnixStream::pair().unwrap();
    let result = drive_runner_lifecycle_events_with_bun_acceptor(
        post_bootstrap_test_channel(stream),
        shared.clone(),
        Some(move || {
            let readiness = authority_record_receipt_from_path(&factory_root, "AuthorityReadiness");
            let mut revocation = sample_artifact(V3Schema::Revocation, "queued-before-poison");
            patch_lifecycle_scope(&mut revocation, &admission);
            revocation["activeMarkerDigest"] = Value::String(active_marker_digest);
            patch_lifecycle_volume(&mut revocation, &initial_volume);
            patch_lifecycle_validity(&mut revocation);
            copy_receiver_identity(&mut revocation, &enrollment.payload);
            revocation["receiverEnrollmentDigest"] = Value::String(digest(&enrollment.envelope));
            revocation["processActivationDigest"] = Value::String(digest(&activation_envelope));
            revocation["processActivationReceipt"] = activation_receipt.to_embedded_value();
            revocation["reason"] = Value::String("RunnerRevoked".to_owned());
            revocation["sequence"] = Value::String("1".to_owned());
            revocation["priorRevocationDigest"] = Value::String(ZERO_SHA256.to_owned());
            revocation["quiescenceEvidence"]["processActivationDigest"] =
                revocation["processActivationDigest"].clone();
            revocation["quiescenceEvidence"]["revocationReason"] = revocation["reason"].clone();
            let mut quiescence = revocation["quiescenceEvidence"].clone();
            quiescence
                .as_object_mut()
                .unwrap()
                .remove("quiescenceEvidenceSha256");
            revocation["quiescenceEvidence"]["quiescenceEvidenceSha256"] = Value::String(
                domain_digest("cortexkit-chaos-aimock-quiescence-evidence/v1", &quiescence)
                    .unwrap(),
            );
            revocation["finalAdmissionHeadDigest"] = Value::String(admission);
            revocation["priorAuthorityReceipt"] = readiness.to_embedded_value();
            let envelope = dual_envelope(
                V3Schema::Revocation,
                "Revocation",
                "cortexkit-chaos-aimock-revocation/v1",
                &revocation,
                (&runner, &runner_signing),
                (&host, &host_signing),
            );
            let frame = runner_event_frame(
                "Revocation",
                "DualSignerEnvelope",
                V3Schema::Revocation,
                "Revocation",
                1,
                &envelope,
            );
            // Queue a valid frame before shutdown; recvmsg can still return buffered bytes.
            write_test_runner_frame(&mut peer, &frame).unwrap();
            factory_shared.poison();
            Ok(FailingAcceptor {
                error: crate::aimock_v3_transport::TransportError::Io,
                calls: std::sync::Arc::new(AtomicUsize::new(0)),
                shared: factory_shared,
            })
        }),
    );
    let replay = authority_journal_replay_from_path(&root).unwrap();
    assert_eq!(
        replay.latest_receipt(),
        Some(&authority_record_receipt_from_path(
            &root,
            "AuthorityReadiness"
        )),
        "poisoned driver must not append the queued revocation"
    );
    let rejection = result.unwrap_err();
    assert_eq!(
        rejection.code,
        RunnerLifecycleAdmissionRejectionCode::TransportFailure
    );
    assert_eq!(rejection.detail, "authority is poisoned");
    assert_eq!(shared.lifecycle_phase.get(), LifecyclePhase::AuthorityReady);
}
