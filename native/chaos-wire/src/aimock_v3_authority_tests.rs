use super::*;
use std::os::unix::net::UnixStream;

// The test feeds production drive_runner_lifecycle_events through one end of UnixStream::pair();
// the driver reads from the other end using the adapter from fresh_lifecycle_fixture. For Bun
// connection tests the test thread is the peer, and the adapter's retained ProcessActivation
// is the activation to which each connection binds. In-crate cfg(test) compilation gives these
// tests access to fixture-only hooks without exposing them in the production library.
// Socket connection and expected_peer verification live in aimock_v3_transport.rs, which also
// hosts bind_bun_authority_socket and its prospective test-only bind entry. Its transport code
// reads frames, but no Bun accept entry, session establishment, request loop or operation arms
// exist yet. The temporary Store root and injected AdapterTestClock live in this authority
// module's test fixtures; production code has no runtime override for either.
// A future persistence-order test needs a falsification-matrix document for recording
// comparisons that fail under mutations. A filename search at the repository root and
// one level of docs/ found no candidate containing "falsification".

fn post_readiness_revocation(
    enrollment: &EnrollmentStep,
    activation_envelope: &[u8],
    activation_receipt: &StoreAppendReceipt,
    material: &FreshnessHeadMaterial,
    initial_volume: &str,
    runner: (&TrustedBootstrapKey, &SigningKey),
    receipt: &StoreAppendReceipt,
) -> Vec<u8> {
    let mut revocation = sample_artifact(V3Schema::Revocation, "post-head-revocation");
    patch_lifecycle_scope(&mut revocation, &material.admission);
    revocation["activeMarkerDigest"] = Value::String(material.active_marker_digest.clone());
    patch_lifecycle_volume(&mut revocation, initial_volume);
    patch_lifecycle_validity(&mut revocation);
    copy_receiver_identity(&mut revocation, &enrollment.payload);
    revocation["receiverEnrollmentDigest"] = Value::String(digest(&enrollment.envelope));
    revocation["processActivationDigest"] = Value::String(digest(activation_envelope));
    revocation["processActivationReceipt"] = activation_receipt.to_embedded_value();
    revocation["reason"] = Value::String("RunnerRevoked".to_owned());
    revocation["sequence"] = Value::String("1".to_owned());
    revocation["priorRevocationDigest"] = Value::String(ZERO_SHA256.to_owned());
    revocation["quiescenceEvidence"]["processActivationDigest"] =
        revocation["processActivationDigest"].clone();
    revocation["quiescenceEvidence"]["revocationReason"] = revocation["reason"].clone();
    let mut evidence = revocation["quiescenceEvidence"].clone();
    evidence
        .as_object_mut()
        .unwrap()
        .remove("quiescenceEvidenceSha256");
    revocation["quiescenceEvidence"]["quiescenceEvidenceSha256"] = Value::String(
        domain_digest("cortexkit-chaos-aimock-quiescence-evidence/v1", &evidence).unwrap(),
    );
    revocation["finalAdmissionHeadDigest"] = Value::String(material.admission.clone());
    revocation["priorAuthorityReceipt"] = receipt.to_embedded_value();
    dual_envelope(
        V3Schema::Revocation,
        "Revocation",
        "cortexkit-chaos-aimock-revocation/v1",
        &revocation,
        runner,
        (&material.host, &material.host_signing),
    )
}

#[test]
fn post_readiness_freshness_head_keeps_driver_journaling_revocation() {
    let fresh = fresh_lifecycle_fixture("post-readiness-freshness-driver");
    let material = freshness_head_material(&fresh.fixture);
    let initial_volume = fresh.fixture.initial_volume.clone();
    let runner = fresh.fixture.runner.clone();
    let runner_signing = fresh.fixture.runner_signing.clone();
    let prior_head = fresh.freshness_envelope.clone();
    let FreshLifecycleFixture {
        fixture:
            AdapterFixture {
                _cleanup,
                root,
                adapter,
                ..
            },
        enrollment,
        activation_envelope,
        activation_receipt,
        ..
    } = fresh;
    let (mut peer, stream) = UnixStream::pair().unwrap();
    let writer_root = root.clone();
    let writer = std::thread::spawn(move || {
        let readiness = wait_for_authority_readiness_receipt(&writer_root);
        let offset = std::fs::metadata(writer_root.join(AUTHORITY_JOURNAL_ID))
            .unwrap()
            .len() as usize;
        let head = freshness_envelope_with_window(
            &material,
            &enrollment,
            &activation_envelope,
            &activation_receipt,
            Some(&prior_head),
            readiness.to_embedded_value(),
            "150",
        );
        assert_ne!(digest(&head), digest(&prior_head));
        assert_eq!(
            text(
                &signed_lifecycle_payload(&head, V3Schema::FreshnessHead).unwrap(),
                "expiresAt"
            )
            .unwrap(),
            "150"
        );
        let head_frame = runner_event_frame(
            "FreshnessHead",
            "SingleSignerEnvelope",
            V3Schema::FreshnessHead,
            "FreshnessHead",
            1,
            &head,
        );
        write_test_runner_frame(&mut peer, &head_frame).unwrap();
        let head_receipt = wait_for_authority_record_receipt(&writer_root, "FreshnessHead");
        let revocation = post_readiness_revocation(
            &enrollment,
            &activation_envelope,
            &activation_receipt,
            &material,
            &initial_volume,
            (&runner, &runner_signing),
            &head_receipt,
        );
        let revocation_frame = runner_event_frame(
            "Revocation",
            "DualSignerEnvelope",
            V3Schema::Revocation,
            "Revocation",
            2,
            &revocation,
        );
        write_test_runner_frame(&mut peer, &revocation_frame).unwrap();
        let guard = runner_event_frame(
            "Revocation",
            "DualSignerEnvelope",
            V3Schema::Revocation,
            "Revocation",
            4,
            &revocation,
        );
        write_test_runner_frame(&mut peer, &guard).unwrap();
        offset
    });
    let rejection =
        drive_runner_lifecycle_events(post_bootstrap_test_channel(stream), adapter).unwrap_err();
    assert_eq!(
        rejection.code,
        RunnerLifecycleAdmissionRejectionCode::SequenceMismatch
    );
    let offset = writer.join().unwrap();
    // The runner dispatcher journals the admitted FreshnessHead and Revocation before the
    // subsequent sequence-4 Revocation frame terminates the driver.
    let tail = crate::aimock_v3_testsupport::authority_journal_tail(&root, offset);
    let kinds: Vec<_> = tail
        .iter()
        .map(|record| text(record, "recordKind").unwrap())
        .collect();
    let head_index = kinds.iter().position(|kind| *kind == "FreshnessHead").unwrap();
    let revocation_index = kinds.iter().position(|kind| *kind == "Revocation").unwrap();
    assert!(head_index < revocation_index);
    assert_eq!(kinds.iter().filter(|kind| **kind == "Revocation").count(), 1);
    for record in &tail {
        assert!(text(record, "payloadSha256").unwrap().len() == 64);
        assert!(
            text(record, "payloadByteLength")
                .unwrap()
                .parse::<usize>()
                .is_ok()
        );
        assert!(record.get("priorAuthorityReceipt").unwrap().is_object());
        assert!(record.get("payloadEncoding").unwrap().is_string());
        assert!(record.get("payloadTag").unwrap().is_string());
    }
    drop(_cleanup);
}

#[test]
fn post_readiness_stale_freshness_linkage_is_refused_without_append() {
    let fresh = fresh_lifecycle_fixture("post-readiness-stale-freshness");
    let material = freshness_head_material(&fresh.fixture);
    let FreshLifecycleFixture {
        fixture:
            AdapterFixture {
                _cleanup,
                root,
                adapter,
                ..
            },
        enrollment,
        activation_envelope,
        activation_receipt,
        ..
    } = fresh;
    let (mut peer, stream) = UnixStream::pair().unwrap();
    let writer_root = root.clone();
    let writer = std::thread::spawn(move || {
        let readiness = wait_for_authority_readiness_receipt(&writer_root);
        let offset = std::fs::metadata(writer_root.join(AUTHORITY_JOURNAL_ID))
            .unwrap()
            .len() as usize;
        // The fixture signs the same verified field set, but incorrectly claims no prior head.
        let stale = freshness_envelope_with_window(
            &material,
            &enrollment,
            &activation_envelope,
            &activation_receipt,
            None,
            readiness.to_embedded_value(),
            "150",
        );
        let frame = runner_event_frame(
            "FreshnessHead",
            "SingleSignerEnvelope",
            V3Schema::FreshnessHead,
            "FreshnessHead",
            1,
            &stale,
        );
        write_test_runner_frame(&mut peer, &frame).unwrap();
        offset
    });
    let rejection =
        drive_runner_lifecycle_events(post_bootstrap_test_channel(stream), adapter).unwrap_err();
    assert_eq!(
        rejection.code,
        RunnerLifecycleAdmissionRejectionCode::FreshnessHeadSequenceOrPriorDigestViolation
    );
    let offset = writer.join().unwrap();
    assert!(crate::aimock_v3_testsupport::authority_journal_tail(&root, offset).is_empty());
    drop(_cleanup);
}

#[cfg(target_os = "linux")]
fn bun_frame(peer: &mut std::os::unix::net::UnixStream) -> serde_json::Value {
    use std::io::Read;
    let mut prefix = [0_u8; 8];
    peer.read_exact(&mut prefix).expect("Bun frame prefix");
    let length = u64::from_be_bytes(prefix) as usize;
    assert!(length <= 1024 * 1024, "unexpected Bun frame size");
    let mut bytes = vec![0_u8; length];
    peer.read_exact(&mut bytes).expect("Bun frame payload");
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(canonical_value(&value).as_bytes(), bytes);
    value
}

#[cfg(target_os = "linux")]
fn write_bun_frame(peer: &mut std::os::unix::net::UnixStream, value: &serde_json::Value) {
    use std::io::Write;
    let bytes = canonical_value(value);
    peer.write_all(&(bytes.len() as u64).to_be_bytes()).unwrap();
    peer.write_all(bytes.as_bytes()).unwrap();
}

#[cfg(target_os = "linux")]
fn bun_test_connection(
    shared: &std::sync::Arc<SharedBunAuthority>,
) -> (std::os::unix::net::UnixStream, std::thread::JoinHandle<()>) {
    let (receiver, peer) = std::os::unix::net::UnixStream::pair().unwrap();
    peer.set_read_timeout(Some(std::time::Duration::from_secs(3))).unwrap();
    let authority = shared.clone();
    let handle = std::thread::spawn(move || {
        let expected = crate::aimock_v3_transport::PeerCredentials::for_test(
            unsafe { libc::geteuid() }, unsafe { libc::getegid() },
        );
        let connection = crate::aimock_v3_transport::PreSessionBunConnection::from_test_stream(receiver, expected).unwrap();
        let _ = crate::aimock_v3_bun_session::serve_connection(connection, &authority);
    });
    (peer, handle)
}

#[cfg(target_os = "linux")]
fn establish_bun_test_connection(
    shared: &std::sync::Arc<SharedBunAuthority>,
) -> (std::os::unix::net::UnixStream, std::thread::JoinHandle<()>, serde_json::Value, serde_json::Value) {
    let (mut peer, handle) = bun_test_connection(shared);
    let challenge = bun_frame(&mut peer);
    write_bun_frame(&mut peer, &serde_json::json!({
        "schemaVersion": "chaos.aimock-bun-session-hello/v1",
        "tag": "BunSessionHello", "challenge": challenge["challenge"],
    }));
    let established = bun_frame(&mut peer);
    (peer, handle, challenge, established)
}

#[cfg(target_os = "linux")]
fn inspect_bun_test_connection(
    peer: &mut std::os::unix::net::UnixStream,
    established: &serde_json::Value,
    request_id: u64,
) -> serde_json::Value {
    write_bun_frame(peer, &serde_json::json!({
        "schemaVersion": "chaos.aimock-inspect-request/v1",
        "operation": "Inspect", "requestId": request_id.to_string(),
        "authoritySessionId": established["authoritySessionId"],
        "receiverEnrollmentDigest": established["receiverEnrollmentDigest"],
        "processActivationDigest": established["processActivationDigest"],
        "freshnessHeadDigest": established["freshnessHeadDigest"],
        "admissionHeadDigest": established["admissionHeadDigest"],
        "volumeEnrollmentHeadDigest": established["volumeEnrollmentHeadDigest"],
    }));
    bun_frame(peer)
}

#[cfg(target_os = "linux")]
#[test]
fn bun_session_challenges_and_session_ids_are_fresh_and_inspect_runs() {
    let fresh = fresh_lifecycle_fixture("bun-session-two-connections");
    let enrollment = digest(&fresh.enrollment.envelope);
    let activation = digest(&fresh.activation_envelope);
    let freshness = digest(&fresh.freshness_envelope);
    let ready = fresh.fixture.adapter.drive_recovery_to_readiness().unwrap();
    let shared = SharedBunAuthority::new(ready.into_lifecycle_adapter());
    let (mut a, ah, ac, ae) = establish_bun_test_connection(&shared);
    let (b, bh, bc, be) = establish_bun_test_connection(&shared);
    assert_eq!(ac["schemaVersion"], "chaos.aimock-bun-session-challenge/v1");
    assert_eq!(ae["schemaVersion"], "chaos.aimock-bun-session-established/v1");
    assert_ne!(ac["challenge"], bc["challenge"]);
    assert_ne!(ae["authoritySessionId"], be["authoritySessionId"]);
    assert_eq!(ae["receiverEnrollmentDigest"], enrollment);
    assert_eq!(ae["processActivationDigest"], activation);
    assert_eq!(ae["freshnessHeadDigest"], freshness);
    assert_eq!(ae["admissionHeadDigest"], shared.lock().unwrap().as_ref().unwrap().roots.admission_head_digest());
    assert_eq!(ae["volumeEnrollmentHeadDigest"], shared.lock().unwrap().as_ref().unwrap().roots.volume_enrollment_head_digest());
    let result = inspect_bun_test_connection(&mut a, &ae, 1);
    assert_eq!(result["result"]["tag"], "InspectSuccess");
    assert_eq!(result["result"]["state"], "NoEpisode");
    drop(a);
    drop(b);
    ah.join().unwrap();
    bh.join().unwrap();
    assert!(shared.bun_connections.lock().unwrap().is_empty(), "completed sessions release their shutdown handles");
}

#[cfg(target_os = "linux")]
#[test]
fn bun_inspect_completes_while_runner_waits_and_closes_on_runner_loss() {
    let fresh = fresh_lifecycle_fixture("bun-driver-live-while-idle");
    let root = fresh.fixture.root.clone();
    let shared = SharedBunAuthority::new(fresh.fixture.adapter);
    let (runner_peer, runner_server) = std::os::unix::net::UnixStream::pair().unwrap();
    let driver_shared = shared.clone();
    let driver = std::thread::spawn(move ||
        drive_runner_lifecycle_events_shared(post_bootstrap_test_channel(runner_server), driver_shared)
    );
    wait_for_authority_readiness_receipt(&root);
    let (mut peer, server, _, established) = establish_bun_test_connection(&shared);
    // If the runner retains the cell while blocked on its next frame, the bounded
    // socket read times out rather than returning the InspectSuccess response.
    let response = inspect_bun_test_connection(&mut peer, &established, 1);
    assert_eq!(response["result"]["tag"], "InspectSuccess");
    drop(runner_peer);
    assert!(driver.join().unwrap().is_err());
    drop(peer);
    server.join().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn bun_runner_loss_poisons_shared_authority_and_closes_socket() {
    use std::io::Read;
    let fresh = fresh_lifecycle_fixture("bun-runner-loss-poisons-authority");
    let root = fresh.fixture.root.clone();
    let shared = SharedBunAuthority::new(fresh.fixture.adapter);
    let (runner_peer, runner_server) = std::os::unix::net::UnixStream::pair().unwrap();
    let driver_shared = shared.clone();
    let driver = std::thread::spawn(move ||
        drive_runner_lifecycle_events_shared(post_bootstrap_test_channel(runner_server), driver_shared)
    );
    wait_for_authority_readiness_receipt(&root);
    let (mut peer, server, _, _) = establish_bun_test_connection(&shared);
    drop(runner_peer);
    assert!(driver.join().unwrap().is_err());
    let mut byte = [0_u8; 1];
    assert_eq!(peer.read(&mut byte).unwrap(), 0);
    assert_eq!(shared.with_current_operation(|_, _| 7), Err(BunAuthorityError::AuthorityUnavailable));
    drop(peer);
    server.join().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn bun_freshness_window_advances_and_expires_at_equality() {
    use std::sync::atomic::Ordering;
    let fresh = fresh_lifecycle_fixture("bun-live-freshness-window");
    let material = freshness_head_material(&fresh.fixture);
    let ticks = fresh.fixture.clock_ticks.clone();
    let root = fresh.fixture.root.clone();
    let old_digest = digest(&fresh.freshness_envelope);
    let head_prior = fresh.freshness_envelope.clone();
    let enrollment = fresh.enrollment;
    let activation = fresh.activation_envelope;
    let activation_receipt = fresh.activation_receipt;
    let shared = SharedBunAuthority::new(fresh.fixture.adapter);
    let (mut runner_peer, runner_server) = std::os::unix::net::UnixStream::pair().unwrap();
    let driver_shared = shared.clone();
    let driver = std::thread::spawn(move ||
        drive_runner_lifecycle_events_shared(post_bootstrap_test_channel(runner_server), driver_shared)
    );
    let readiness = wait_for_authority_readiness_receipt(&root);
    let (mut old_peer, old_server, _, old_session) = establish_bun_test_connection(&shared);
    assert_eq!(old_session["freshnessHeadDigest"], old_digest);
    let head = freshness_envelope_with_window(
        &material, &enrollment, &activation, &activation_receipt,
        Some(&head_prior), readiness.to_embedded_value(), "150",
    );
    let new_digest = digest(&head);
    write_test_runner_frame(&mut runner_peer, &runner_event_frame(
        "FreshnessHead", "SingleSignerEnvelope", V3Schema::FreshnessHead,
        "FreshnessHead", 1, &head,
    )).unwrap();
    wait_for_authority_record_receipt(&root, "FreshnessHead");
    let (new_peer, new_server, _, new_session) = establish_bun_test_connection(&shared);
    assert_eq!(new_session["freshnessHeadDigest"], new_digest);
    ticks.store(100, Ordering::SeqCst);
    let answer = inspect_bun_test_connection(&mut old_peer, &old_session, 1);
    assert_eq!(answer["result"]["tag"], "InspectSuccess");
    assert_eq!(answer["result"]["state"], "NoEpisode");
    ticks.store(150, Ordering::SeqCst);
    let expired = inspect_bun_test_connection(&mut old_peer, &old_session, 2);
    assert_eq!(expired["operation"], "Inspect");
    assert_eq!(expired["requestId"], "2");
    assert_eq!(expired["authoritySessionId"], old_session["authoritySessionId"]);
    assert_eq!(expired["result"], serde_json::json!({
        "tag": "OperationError", "code": "FreshnessExpired",
        "message": "freshness expired", "retryable": false,
        "conflictSha256": null,
    }));
    drop(runner_peer);
    assert!(driver.join().unwrap().is_err());
    drop(old_peer);
    drop(new_peer);
    old_server.join().unwrap();
    new_server.join().unwrap();
}

#[cfg(target_os = "linux")]
fn setup_refusal(kind: &str) {
    use std::io::Read;
    let fresh = fresh_lifecycle_fixture(&format!("bun-setup-{kind}"));
    let root = fresh.fixture.root.clone();
    let shared = SharedBunAuthority::new(fresh.fixture.adapter.drive_recovery_to_readiness().unwrap().into_lifecycle_adapter());
    let episodes_before = std::fs::metadata(root.join(EPISODE_JOURNAL_ID)).unwrap().len();
    let (mut peer, server) = bun_test_connection(&shared);
    let challenge = bun_frame(&mut peer);
    let mut hello = serde_json::json!({
        "schemaVersion": "chaos.aimock-bun-session-hello/v1",
        "tag": "BunSessionHello", "challenge": challenge["challenge"],
    });
    if kind == "extra" { hello["extra"] = serde_json::json!(true); }
    if kind == "wrong" { hello["challenge"] = serde_json::json!("f".repeat(64)); }
    if kind == "replay" {
        let (mut other, other_server) = bun_test_connection(&shared);
        let other_challenge = bun_frame(&mut other);
        assert_ne!(challenge["challenge"], other_challenge["challenge"]);
        hello["challenge"] = other_challenge["challenge"].clone();
        drop(other);
        other_server.join().unwrap();
    }
    if kind == "pre-session-operation" {
        hello = serde_json::json!({"schemaVersion":"chaos.aimock-inspect-request/v1","operation":"Inspect","requestId":"1"});
    }
    write_bun_frame(&mut peer, &hello);
    let mut byte = [0_u8; 1];
    assert_eq!(peer.read(&mut byte).unwrap(), 0, "pre-established refusal must close: {kind}");
    server.join().unwrap();
    assert_eq!(std::fs::metadata(root.join(EPISODE_JOURNAL_ID)).unwrap().len(), episodes_before);
}

#[cfg(target_os = "linux")]
#[test]
fn bun_hello_extra_field_closes_without_episode() { setup_refusal("extra"); }

#[cfg(target_os = "linux")]
#[test]
fn bun_hello_wrong_challenge_closes_without_episode() { setup_refusal("wrong"); }

#[cfg(target_os = "linux")]
#[test]
fn bun_hello_replayed_challenge_closes_without_episode() { setup_refusal("replay"); }

#[cfg(target_os = "linux")]
#[test]
fn bun_pre_session_operation_closes_without_episode() { setup_refusal("pre-session-operation"); }

#[cfg(target_os = "linux")]
#[test]
fn bun_expected_peer_mismatch_closes_before_challenge_without_episode() {
    use std::io::Read;
    let fresh = fresh_lifecycle_fixture("bun-peer-refusal");
    let root = fresh.fixture.root.clone();
    let _shared = SharedBunAuthority::new(fresh.fixture.adapter.drive_recovery_to_readiness().unwrap().into_lifecycle_adapter());
    let episodes_before = std::fs::metadata(root.join(EPISODE_JOURNAL_ID)).unwrap().len();
    for field in ["uid", "gid"] {
        let (receiver, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        let mut uid = unsafe { libc::geteuid() };
        let mut gid = unsafe { libc::getegid() };
        if field == "uid" { uid = uid.wrapping_add(1); } else { gid = gid.wrapping_add(1); }
        let expected = crate::aimock_v3_transport::PeerCredentials::for_test(uid, gid);
        assert!(matches!(crate::aimock_v3_transport::PreSessionBunConnection::from_test_stream(receiver, expected), Err(crate::aimock_v3_transport::TransportError::PeerCredentialPolicy)));
        let mut byte = [0_u8; 1];
        assert_eq!(peer.read(&mut byte).unwrap(), 0);
    }
    assert_eq!(std::fs::metadata(root.join(EPISODE_JOURNAL_ID)).unwrap().len(), episodes_before);
}

#[cfg(target_os = "linux")]
fn inspect_request(established: &serde_json::Value, id: &str) -> serde_json::Value {
    serde_json::json!({
        "schemaVersion": "chaos.aimock-inspect-request/v1", "operation": "Inspect",
        "requestId": id, "authoritySessionId": established["authoritySessionId"],
        "receiverEnrollmentDigest": established["receiverEnrollmentDigest"],
        "processActivationDigest": established["processActivationDigest"],
        "freshnessHeadDigest": established["freshnessHeadDigest"],
        "admissionHeadDigest": established["admissionHeadDigest"],
        "volumeEnrollmentHeadDigest": established["volumeEnrollmentHeadDigest"],
    })
}

#[cfg(target_os = "linux")]
fn established_fault(kind: &str) {
    use std::io::{Read, Write};
    let fresh = fresh_lifecycle_fixture(&format!("bun-fault-{kind}"));
    let root = fresh.fixture.root.clone();
    let shared = SharedBunAuthority::new(fresh.fixture.adapter.drive_recovery_to_readiness().unwrap().into_lifecycle_adapter());
    let (mut peer, server, _, established) = establish_bun_test_connection(&shared);
    if matches!(kind, "duplicate" | "gap") {
        assert_eq!(inspect_bun_test_connection(&mut peer, &established, 1)["result"]["tag"], "InspectSuccess");
    }
    // The request-sequence rule closes duplicate and gapped IDs "before operation
    // parsing or side effects" (docs/chaos-suite-design.md L880).
    let journals = [AUTHORITY_JOURNAL_ID, EPISODE_JOURNAL_ID, COMMAND_JOURNAL_ID, AUDIT_JOURNAL_ID];
    let lengths = journals.map(|id| std::fs::metadata(root.join(id)).unwrap().len());
    let spool_count = std::fs::read_dir(root.join("ingress-bodies")).unwrap().count();
    let before = lengths[1];
    let mut request = inspect_request(&established, "1");
    match kind {
        "duplicate" => request["requestId"] = serde_json::json!("1"),
        "gap" => request["requestId"] = serde_json::json!("3"),
        "zero" => request["requestId"] = serde_json::json!("0"),
        "overflow" => request["requestId"] = serde_json::json!("18446744073709551616"),
        "unknown-operation" => request["operation"] = serde_json::json!("EighthOperation"),
        "unknown-schema" => request["schemaVersion"] = serde_json::json!("chaos.unknown/v1"),
        "prefix-digest" => request["freshnessHeadDigest"] = serde_json::json!("f".repeat(64)),
        "noncanonical" | "duplicate-key" | "malformed-length" | "truncated-eof" | "aggregate-buffer" | "timeout" => {},
        _ => panic!("unknown fault {kind}"),
    }
    let canonical = canonical_value(&request);
    let bytes = match kind {
        "noncanonical" => format!(" {canonical}"),
        "duplicate-key" => canonical.replacen("\"operation\":\"Inspect\"", "\"operation\":\"Inspect\",\"operation\":\"Inspect\"", 1),
        _ => canonical,
    };
    match kind {
        "malformed-length" => peer.write_all(&0_u64.to_be_bytes()).unwrap(),
        "aggregate-buffer" => peer.write_all(&((crate::aimock_v3_transport::CONNECTION_BUFFER_LIMIT + 1) as u64).to_be_bytes()).unwrap(),
        "timeout" => {
            // An idle peer before a request's first byte is tolerated (proven by the idle-session
            // wiring and harness rows), so this arm starts a frame and stalls mid-frame instead.
            peer.set_read_timeout(Some(std::time::Duration::from_secs(8))).unwrap();
            peer.write_all(&(bytes.len() as u64).to_be_bytes()).unwrap();
            peer.write_all(&bytes.as_bytes()[..bytes.len() / 2]).unwrap();
        }
        "truncated-eof" => {
            peer.write_all(&((bytes.len() + 1) as u64).to_be_bytes()).unwrap();
            peer.write_all(bytes.as_bytes()).unwrap();
            peer.shutdown(std::net::Shutdown::Write).unwrap();
        }
        _ => {
            peer.write_all(&(bytes.len() as u64).to_be_bytes()).unwrap();
            peer.write_all(bytes.as_bytes()).unwrap();
        }
    }
    let mut byte = [0_u8; 1];
    assert_eq!(peer.read(&mut byte).unwrap(), 0, "post-established refusal must close: {kind}");
    server.join().unwrap();
    assert_eq!(std::fs::metadata(root.join(EPISODE_JOURNAL_ID)).unwrap().len(), before);
    if matches!(kind, "duplicate" | "gap") {
        assert_eq!(journals.map(|id| std::fs::metadata(root.join(id)).unwrap().len()), lengths);
        assert_eq!(std::fs::read_dir(root.join("ingress-bodies")).unwrap().count(), spool_count);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn bun_duplicate_request_id_closes_without_side_effects() { established_fault("duplicate"); }
#[cfg(target_os = "linux")]
#[test]
fn bun_gapped_request_id_closes_without_side_effects() { established_fault("gap"); }
#[cfg(target_os = "linux")]
#[test]
fn bun_zero_request_id_closes_without_episode() { established_fault("zero"); }
#[cfg(target_os = "linux")]
#[test]
fn bun_overflow_request_id_closes_without_episode() { established_fault("overflow"); }
#[cfg(target_os = "linux")]
#[test]
fn bun_unknown_operation_closes_without_episode() { established_fault("unknown-operation"); }
#[cfg(target_os = "linux")]
#[test]
fn bun_unknown_schema_closes_without_episode() { established_fault("unknown-schema"); }
#[cfg(target_os = "linux")]
#[test]
fn bun_prefix_digest_mismatch_closes_without_episode() { established_fault("prefix-digest"); }
#[cfg(target_os = "linux")]
#[test]
fn bun_noncanonical_json_closes_without_episode() { established_fault("noncanonical"); }
#[cfg(target_os = "linux")]
#[test]
fn bun_duplicate_object_key_closes_without_episode() { established_fault("duplicate-key"); }
#[cfg(target_os = "linux")]
#[test]
fn bun_malformed_length_closes_without_episode() { established_fault("malformed-length"); }
#[cfg(target_os = "linux")]
#[test]
fn bun_truncated_eof_closes_without_episode() { established_fault("truncated-eof"); }
#[cfg(target_os = "linux")]
#[test]
fn bun_aggregate_buffer_overflow_closes_without_episode() { established_fault("aggregate-buffer"); }
#[cfg(target_os = "linux")]
#[test]
fn bun_read_timeout_closes_without_episode() { established_fault("timeout"); }

#[cfg(target_os = "linux")]
#[test]
fn bun_unmatched_ingress_spools_body_then_appends_one_audit_record() {
    use base64::Engine;
    use sha2::Digest;
    let fresh = fresh_lifecycle_fixture("bun-unmatched-ingress");
    let root = fresh.fixture.root.clone();
    let shared = SharedBunAuthority::new(fresh.fixture.adapter.drive_recovery_to_readiness().unwrap().into_lifecycle_adapter());
    let (mut peer, server, _, established) = establish_bun_test_connection(&shared);
    let before_audit = std::fs::read(root.join(AUDIT_JOURNAL_ID)).unwrap();
    let before_episodes = std::fs::metadata(root.join(EPISODE_JOURNAL_ID)).unwrap().len();
    let before_spool = std::fs::read_dir(root.join("ingress-bodies")).unwrap().count();
    let body = b"hello ingress";
    let mut request = inspect_request(&established, "1");
    request["operation"] = serde_json::json!("ProviderIngress");
    request["schemaVersion"] = serde_json::json!("chaos.aimock-provider-ingress/v1");
    request["method"] = serde_json::json!("POST");
    request["rawTarget"] = serde_json::json!("/v1/chat/completions");
    request["normalizedHeaders"] = serde_json::json!([]);
    request["bodyBytesBase64"] = serde_json::json!(base64::engine::general_purpose::STANDARD.encode(body));
    request["bodyByteLength"] = serde_json::json!(body.len().to_string());
    request["bodySha256"] = serde_json::json!(hex::encode(sha2::Sha256::digest(body)));
    write_bun_frame(&mut peer, &request);
    let response = bun_frame(&mut peer);
    assert_eq!(response["result"]["tag"], "ProviderIngressResult");
    assert_eq!(response["result"]["matcherOutcome"], serde_json::json!({"tag":"Unmatched","reason":"NoArmedMatcher"}));
    assert!(response["result"]["episodeReceipt"].is_null());
    let after_audit = std::fs::read(root.join(AUDIT_JOURNAL_ID)).unwrap();
    assert!(after_audit.starts_with(&before_audit));
    assert_eq!(after_audit[before_audit.len()..].iter().filter(|byte| **byte == b'\n').count(), 1);
    assert_eq!(std::fs::metadata(root.join(EPISODE_JOURNAL_ID)).unwrap().len(), before_episodes);
    let entries = std::fs::read_dir(root.join("ingress-bodies")).unwrap().map(|entry| entry.unwrap().path()).collect::<Vec<_>>();
    assert_eq!(entries.len(), before_spool + 1);
    assert_eq!(std::fs::read(&entries[0]).unwrap(), body);
    drop(peer);
    server.join().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn bun_oversize_provider_ingress_closes_before_any_spool_or_journal_write() {
    use std::io::{Read, Write};
    use base64::Engine;
    use sha2::Digest;
    let fresh = fresh_lifecycle_fixture("bun-over-4mib-ingress");
    let root = fresh.fixture.root.clone();
    let shared = SharedBunAuthority::new(fresh.fixture.adapter.drive_recovery_to_readiness().unwrap().into_lifecycle_adapter());
    let (mut peer, server, _, established) = establish_bun_test_connection(&shared);
    let journals = [AUTHORITY_JOURNAL_ID, EPISODE_JOURNAL_ID, COMMAND_JOURNAL_ID, AUDIT_JOURNAL_ID];
    let lengths = journals.map(|id| std::fs::metadata(root.join(id)).unwrap().len());
    let spool_count = std::fs::read_dir(root.join("ingress-bodies")).unwrap().count();
    let body = vec![b'x'; 4 * 1024 * 1024 + 1];
    let mut request = inspect_request(&established, "1");
    request["operation"] = serde_json::json!("ProviderIngress");
    request["schemaVersion"] = serde_json::json!("chaos.aimock-provider-ingress/v1");
    request["method"] = serde_json::json!("POST");
    request["rawTarget"] = serde_json::json!("/v1/chat/completions");
    request["normalizedHeaders"] = serde_json::json!([]);
    request["bodyBytesBase64"] = serde_json::json!(base64::engine::general_purpose::STANDARD.encode(&body));
    request["bodyByteLength"] = serde_json::json!(body.len().to_string());
    request["bodySha256"] = serde_json::json!(hex::encode(sha2::Sha256::digest(&body)));
    let bytes = canonical_value(&request);
    let start = std::time::Instant::now();
    peer.write_all(&(bytes.len() as u64).to_be_bytes()).unwrap();
    peer.write_all(bytes.as_bytes()).unwrap();
    let mut next = [0_u8; 1];
    let read = peer.read(&mut next).unwrap();
    // The ingress cap does not prescribe a rejection response (docs/chaos-suite-design.md L887).
    // EOF or one canonical rejection frame is permitted; no file or journal may change.
    if read != 0 {
        let mut prefix = [0_u8; 8];
        prefix[0] = next[0];
        peer.read_exact(&mut prefix[1..]).unwrap();
        let len = usize::try_from(u64::from_be_bytes(prefix)).unwrap();
        assert!(len <= 64 * 1024);
        let mut frame = vec![0_u8; len];
        peer.read_exact(&mut frame).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&frame).unwrap();
        assert_eq!(frame, canonical_value(&value).into_bytes());
        assert_eq!(value["result"]["tag"], "OperationError");
        assert_eq!(peer.read(&mut next).unwrap(), 0, "exactly one rejection frame");
    }
    assert!(start.elapsed() < std::time::Duration::from_secs(5), "read-progress deadline");
    server.join().unwrap();
    assert_eq!(journals.map(|id| std::fs::metadata(root.join(id)).unwrap().len()), lengths);
    assert_eq!(std::fs::read_dir(root.join("ingress-bodies")).unwrap().count(), spool_count);
}

#[cfg(target_os = "linux")]
fn inspect_schema_missing_field(field: &str) {
    let fresh = fresh_lifecycle_fixture(&format!("inspect-schema-{field}"));
    let shared = SharedBunAuthority::new(fresh.fixture.adapter.drive_recovery_to_readiness().unwrap().into_lifecycle_adapter());
    let (mut peer, server, _, established) = establish_bun_test_connection(&shared);
    let mut response = inspect_bun_test_connection(&mut peer, &established, 1);
    assert!(response["result"]["handlerId"].is_null());
    assert!(response["result"]["clientBindingId"].is_null());
    let parser = |value: &serde_json::Value| crate::aimock_v3::parse_v3_artifact_for_parity(
        canonical_value(value).as_bytes(), crate::aimock_v3::V3Schema::InspectResponse,
    );
    assert!(parser(&response).is_ok(), "NoEpisode with both null fields is valid");
    response["result"].as_object_mut().unwrap().remove(field);
    assert!(parser(&response).is_err(), "missing {field} must fail exact Rust parser");
    drop(peer);
    server.join().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn bun_inspect_schema_refuses_missing_handler_id() { inspect_schema_missing_field("handlerId"); }
#[cfg(target_os = "linux")]
#[test]
fn bun_inspect_schema_refuses_missing_client_binding_id() { inspect_schema_missing_field("clientBindingId"); }

#[cfg(target_os = "linux")]
#[test]
fn bun_prearm_lookup_duplicate_and_close_client_emit_only_their_no_episode_arms() {
    let fresh = fresh_lifecycle_fixture("bun-lookup-and-close");
    let root = fresh.fixture.root.clone();
    let shared = SharedBunAuthority::new(fresh.fixture.adapter.drive_recovery_to_readiness().unwrap().into_lifecycle_adapter());
    let before_episodes = std::fs::metadata(root.join(EPISODE_JOURNAL_ID)).unwrap().len();
    let (mut peer, server, _, established) = establish_bun_test_connection(&shared);
    let mut lookup = inspect_request(&established, "1");
    lookup["operation"] = serde_json::json!("LookupDuplicate");
    lookup["schemaVersion"] = serde_json::json!("chaos.aimock-lookup-duplicate/v1");
    lookup["nonce"] = serde_json::json!("a".repeat(64));
    lookup["authenticatedRequestSha256"] = serde_json::json!("b".repeat(64));
    write_bun_frame(&mut peer, &lookup);
    let response = bun_frame(&mut peer);
    assert_eq!(response["result"], serde_json::json!({"tag":"DuplicateNotFound","nonce":"a".repeat(64)}));
    let mut close = inspect_request(&established, "2");
    close["operation"] = serde_json::json!("CloseClient");
    close["schemaVersion"] = serde_json::json!("chaos.aimock-close-client/v1");
    close["closeReason"] = serde_json::json!("ClientRequested");
    write_bun_frame(&mut peer, &close);
    assert_eq!(bun_frame(&mut peer)["result"], serde_json::json!({"tag":"CloseClientAcknowledged","closed":true}));
    server.join().unwrap();
    assert_eq!(std::fs::metadata(root.join(EPISODE_JOURNAL_ID)).unwrap().len(), before_episodes);
}

#[cfg(target_os = "linux")]
#[test]
fn bun_prearm_class_ii_operations_have_no_emitting_dispatch_arm() {
    let fresh = fresh_lifecycle_fixture("bun-class-ii-no-arm");
    let shared = SharedBunAuthority::new(fresh.fixture.adapter.drive_recovery_to_readiness().unwrap().into_lifecycle_adapter());
    for operation in ["AcceptControlCommand", "BeginDelivery", "CompleteDelivery"] {
        let request = serde_json::json!({"operation": operation});
        assert!(matches!(crate::aimock_v3_operations::dispatch(&request, &shared), crate::aimock_v3_operations::OperationDisposition::Close), "no Arm or Held emitter for {operation}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn bun_ancillary_descriptor_closes_without_episode() {
    use std::io::Read;
    use std::mem::{size_of, zeroed};
    use std::os::fd::AsRawFd;
    let fresh = fresh_lifecycle_fixture("bun-ancillary-fault");
    let root = fresh.fixture.root.clone();
    let shared = SharedBunAuthority::new(fresh.fixture.adapter.drive_recovery_to_readiness().unwrap().into_lifecycle_adapter());
    let (mut peer, server, _, _) = establish_bun_test_connection(&shared);
    let before = std::fs::metadata(root.join(EPISODE_JOURNAL_ID)).unwrap().len();
    let (descriptor, _) = std::os::unix::net::UnixStream::pair().unwrap();
    let header_len = (size_of::<libc::cmsghdr>() + size_of::<usize>() - 1) & !(size_of::<usize>() - 1);
    let cmsg_len = header_len + size_of::<libc::c_int>();
    let cmsg_space = (cmsg_len + size_of::<usize>() - 1) & !(size_of::<usize>() - 1);
    let mut control = vec![0_usize; cmsg_space.div_ceil(size_of::<usize>())];
    let control_bytes = control.as_mut_ptr().cast::<u8>();
    let header = libc::cmsghdr { cmsg_len, cmsg_level:libc::SOL_SOCKET, cmsg_type:libc::SCM_RIGHTS };
    unsafe {
        std::ptr::write(control_bytes.cast::<libc::cmsghdr>(), header);
        std::ptr::write(control_bytes.add(header_len).cast::<libc::c_int>(), descriptor.as_raw_fd());
    }
    let prefix = 1_u64.to_be_bytes();
    let mut iov = libc::iovec { iov_base:prefix.as_ptr().cast_mut().cast(), iov_len:prefix.len() };
    let mut message: libc::msghdr = unsafe { zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control_bytes.cast();
    message.msg_controllen = cmsg_space;
    assert_eq!(unsafe {libc::sendmsg(peer.as_raw_fd(), &message, libc::MSG_NOSIGNAL)}, prefix.len() as isize);
    let mut byte=[0_u8;1];
    assert_eq!(peer.read(&mut byte).unwrap(), 0);
    server.join().unwrap();
    assert_eq!(std::fs::metadata(root.join(EPISODE_JOURNAL_ID)).unwrap().len(), before);
}

#[cfg(target_os = "linux")]
#[test]
fn bun_oversize_provider_ingress_authority_prewrite_guard_has_no_store_effects() {
    use base64::Engine;
    let fresh = fresh_lifecycle_fixture("bun-direct-ingress-cap-guard");
    let root = fresh.fixture.root.clone();
    let shared = SharedBunAuthority::new(fresh.fixture.adapter.drive_recovery_to_readiness().unwrap().into_lifecycle_adapter());
    let body = vec![b'x'; 4 * 1024 * 1024 + 1];
    let body_digest = hex::encode(sha2::Sha256::digest(&body));
    let request = serde_json::json!({
        "operation":"ProviderIngress", "method":"POST", "rawTarget":"/test",
        "normalizedHeaders":[], "bodyBytesBase64":base64::engine::general_purpose::STANDARD.encode(&body),
        "bodyByteLength":body.len().to_string(), "bodySha256":body_digest,
    });
    let ids = [AUTHORITY_JOURNAL_ID, EPISODE_JOURNAL_ID, COMMAND_JOURNAL_ID, AUDIT_JOURNAL_ID];
    let before = ids.map(|id| std::fs::metadata(root.join(id)).unwrap().len());
    let before_spool = std::fs::read_dir(root.join("ingress-bodies")).unwrap().count();
    assert!(matches!(crate::aimock_v3_operations::dispatch(&request, &shared), crate::aimock_v3_operations::OperationDisposition::Close));
    assert_eq!(ids.map(|id| std::fs::metadata(root.join(id)).unwrap().len()), before);
    assert_eq!(std::fs::read_dir(root.join("ingress-bodies")).unwrap().count(), before_spool);
}

#[cfg(target_os = "linux")]
#[test]
fn bun_hello_refusal_closes_only_the_refused_stream() {
    use std::io::Read;
    let fresh = fresh_lifecycle_fixture("bun-refused-stream-isolated");
    let root = fresh.fixture.root.clone();
    let shared = SharedBunAuthority::new(fresh.fixture.adapter.drive_recovery_to_readiness().unwrap().into_lifecycle_adapter());
    let episodes_before = std::fs::metadata(root.join(EPISODE_JOURNAL_ID)).unwrap().len();
    let (mut healthy, healthy_server, _, established) = establish_bun_test_connection(&shared);
    let (mut refused, refused_server) = bun_test_connection(&shared);
    let challenge = bun_frame(&mut refused);
    let mut wrong = challenge["challenge"].as_str().unwrap().to_owned();
    wrong.replace_range(0..1, if wrong.starts_with('a') {"b"} else {"a"});
    write_bun_frame(&mut refused, &serde_json::json!({
        "schemaVersion":"chaos.aimock-bun-session-hello/v1", "tag":"BunSessionHello", "challenge":wrong,
    }));
    let mut byte=[0_u8;1];
    assert_eq!(refused.read(&mut byte).unwrap(), 0);
    refused_server.join().unwrap();
    let result = inspect_bun_test_connection(&mut healthy, &established, 1);
    assert_eq!(result["result"]["tag"], "InspectSuccess");
    assert_eq!(std::fs::metadata(root.join(EPISODE_JOURNAL_ID)).unwrap().len(), episodes_before);
    drop(healthy);
    healthy_server.join().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn bun_close_client_acknowledges_expired_but_authenticated_session() {
    use std::sync::atomic::Ordering;
    let fresh = fresh_lifecycle_fixture("bun-close-after-freshness-expiry");
    let ticks = fresh.fixture.clock_ticks.clone();
    let root = fresh.fixture.root.clone();
    let shared = SharedBunAuthority::new(fresh.fixture.adapter.drive_recovery_to_readiness().unwrap().into_lifecycle_adapter());
    let (mut peer, server, _, established) = establish_bun_test_connection(&shared);
    let before = std::fs::metadata(root.join(EPISODE_JOURNAL_ID)).unwrap().len();
    ticks.store(100, Ordering::SeqCst);
    let mut close = inspect_request(&established, "1");
    close["operation"] = serde_json::json!("CloseClient");
    close["schemaVersion"] = serde_json::json!("chaos.aimock-close-client/v1");
    close["closeReason"] = serde_json::json!("ClientRequested");
    write_bun_frame(&mut peer, &close);
    assert_eq!(bun_frame(&mut peer)["result"], serde_json::json!({"tag":"CloseClientAcknowledged","closed":true}));
    server.join().unwrap();
    assert_eq!(std::fs::metadata(root.join(EPISODE_JOURNAL_ID)).unwrap().len(), before);
}

#[cfg(target_os = "linux")]
#[test]
fn bun_poisoned_adapter_mutex_closes_existing_session_and_rejects_operations() {
    use std::io::Read;
    let fresh = fresh_lifecycle_fixture("bun-poisoned-adapter-mutex");
    let shared = SharedBunAuthority::new(fresh.fixture.adapter.drive_recovery_to_readiness().unwrap().into_lifecycle_adapter());
    let (mut peer, server, _, _) = establish_bun_test_connection(&shared);
    let poisoned = shared.clone();
    assert!(std::thread::spawn(move || {
        let _guard = poisoned.adapter.lock().unwrap();
        panic!("deliberate adapter mutex poison");
    }).join().is_err());
    assert_eq!(shared.with_current_operation(|_, _| 7), Err(BunAuthorityError::AuthorityUnavailable));
    let mut byte = [0_u8; 1];
    assert_eq!(peer.read(&mut byte).unwrap(), 0, "mutex poisoning closes the active socket");
    server.join().unwrap();
}
