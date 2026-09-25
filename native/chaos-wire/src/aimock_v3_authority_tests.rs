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
