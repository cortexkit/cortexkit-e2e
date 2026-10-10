use super::*;
use crate::aimock_v3::signed_control_preimage_v3;
use std::os::unix::net::UnixStream;

fn ready_fixture(label: &str) -> AdapterFixture {
    let mut fresh = fresh_lifecycle_fixture(label);
    let seal = complete_recovery_seal(&mut fresh);
    let readiness = canonical(&readiness_payload(&fresh, &seal));
    let mut fixture = fresh.fixture;
    fixture.adapter = fixture.adapter.finish_readiness(&readiness).unwrap().into_lifecycle_adapter();
    fixture
}

fn lease_payload(adapter: &AuthorityLifecycleAdapter, not_before: u64, expires_at: u64, id: &str) -> Value {
    let roots = &adapter.roots;
    let mut payload = sample_artifact(V3Schema::AimockFreshnessLease, id);
    payload["campaignId"] = roots.campaign_id().into();
    payload["scenarioId"] = roots.scenario_id().into();
    payload["universe"] = roots.universe().into();
    payload["pvcUid"] = roots.pvc_uid().into();
    payload["volumeHandle"] = roots.volume_handle().into();
    payload["volumeGeneration"] = roots.volume_generation().to_string().into();
    payload["volumeEnrollmentHeadDigest"] = roots.volume_enrollment_head_digest().into();
    payload["receiverEnrollmentDigest"] = digest(&adapter.lifecycle.enrollment.as_ref().unwrap().0).into();
    payload["processActivationDigest"] = digest(&adapter.lifecycle.activation.as_ref().unwrap().0).into();
    payload["signingAdmissionHeadDigest"] = roots.admission_head_digest().into();
    payload["bootId"] = "boot".into();
    payload["notBefore"] = not_before.to_string().into();
    payload["expiresAt"] = expires_at.to_string().into();
    payload
}

fn signed_lease(payload: &Value, key: &TrustedBootstrapKey, signer: &SigningKey) -> Value {
    let bytes = canonical(payload);
    let mut envelope = sample_artifact(V3Schema::SignedControlEnvelope, "lease-envelope");
    envelope["payloadType"] = "aimock-freshness-lease".into();
    envelope["signerRole"] = "admission-signer".into();
    envelope["signerKeyId"] = key.key_id.clone().into();
    envelope["signerSpkiSha256"] = key.spki_sha256.clone().into();
    envelope["payloadBase64"] = BASE64.encode(&bytes).into();
    envelope["payloadSha256"] = digest(&bytes).into();
    let preimage = signed_control_preimage_v3(&envelope, &bytes).unwrap();
    envelope["signatureBase64"] = BASE64.encode(signer.sign(&preimage).to_bytes()).into();
    envelope
}

fn wrap_lease(envelope: &Value) -> Vec<u8> {
    let bytes = canonical(envelope);
    canonical(&json!({
        "schemaVersion": "chaos.aimock-freshness-lease-delivery/v1", "tag": "FreshnessLeaseDelivery",
        "freshnessLeaseEnvelopeBytesBase64": BASE64.encode(&bytes),
        "freshnessLeaseEnvelopeSha256": digest(&bytes),
    }))
}

fn delivery(adapter: &AuthorityLifecycleAdapter, not_before: u64, expires_at: u64, id: &str) -> Vec<u8> {
    wrap_lease(&signed_lease(
        &lease_payload(adapter, not_before, expires_at, id),
        adapter.roots.current_admission_signer(),
        &active_campaign_marker_test_admission_signer(),
    ))
}

fn envelope_bytes(delivery: &[u8]) -> Vec<u8> {
    let value: Value = serde_json::from_slice(delivery).unwrap();
    BASE64.decode(value["freshnessLeaseEnvelopeBytesBase64"].as_str().unwrap()).unwrap()
}

fn deliver(adapter: &mut AuthorityLifecycleAdapter, bytes: &[u8], sequence: &mut u64) -> Result<(), RunnerLifecycleAdmissionRejection> {
    let event = parse_runner_lifecycle_event(&runner_event_frame(
        "FreshnessLeaseDelivery", "CanonicalPayload", V3Schema::FreshnessLeaseDelivery,
        "FreshnessLeaseDelivery", *sequence, bytes,
    ), *sequence)?;
    let (_peer, stream) = UnixStream::pair().unwrap();
    admit_runner_lifecycle_event(&mut post_bootstrap_test_channel(stream), adapter, sequence, event)
}

fn assert_rejected(fixture: &mut AdapterFixture, bytes: &[u8], expected: RunnerLifecycleAdmissionRejectionCode) {
    let before = fixture.adapter.journals.replay(AUTHORITY_JOURNAL_ID).unwrap().frames.len();
    let mut sequence = 1;
    let rejection = deliver(&mut fixture.adapter, bytes, &mut sequence).unwrap_err();
    assert_eq!(rejection.code, expected, "{}", rejection.detail);
    assert_eq!(sequence, 1, "producer faults must not continue the runner session");
    assert_eq!(fixture.adapter.journals.replay(AUTHORITY_JOURNAL_ID).unwrap().frames.len(), before);
    assert!(fixture.adapter.lifecycle.leases.current.is_none());
}

#[test]
fn freshness_lease_admission_journals_exact_bytes_and_independent_envelope_hash() {
    let mut fixture = ready_fixture("lease-admission");
    let bytes = delivery(&fixture.adapter, 1, 100, "lease-1");
    let envelope = envelope_bytes(&bytes);
    let expected = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&envelope));
    let mut sequence = 1;
    deliver(&mut fixture.adapter, &bytes, &mut sequence).unwrap();
    assert_eq!(sequence, 2);
    let state = &fixture.adapter.lifecycle.leases;
    let current = state.current.as_ref().unwrap();
    assert_eq!(current.digest(), expected);
    assert_eq!(current.envelope(), envelope);
    assert_eq!(current.sequence, 1);
    assert_eq!(state.not_before, Some(1));
    assert_eq!(state.admitted.len(), 1);
    assert!(state.admitted.contains_key(&expected));
    let frame = fixture.adapter.journals.replay(AUTHORITY_JOURNAL_ID).unwrap().frames.last().unwrap();
    assert_eq!(frame.value["recordKind"], "FreshnessLeaseAdmitted");
    assert_eq!(frame.value["payloadEncoding"], "CanonicalPayload");
    assert_eq!(BASE64.decode(frame.value["payloadBytesBase64"].as_str().unwrap()).unwrap(), bytes);
    assert_eq!(frame.receipt, current.receipt);
    assert_eq!(state.evidence[&expected].receipt, current.receipt);
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::AuthorityReady);
}

#[test]
fn freshness_lease_rotation_uses_channel_sequence_and_accepts_equal_not_before() {
    let mut fixture = ready_fixture("lease-rotation");
    let first = delivery(&fixture.adapter, 2, 100, "z-first");
    let second = delivery(&fixture.adapter, 2, 90, "a-second");
    let mut sequence = 1;
    deliver(&mut fixture.adapter, &first, &mut sequence).unwrap();
    deliver(&mut fixture.adapter, &second, &mut sequence).unwrap();
    let current = fixture.adapter.lifecycle.leases.current.as_ref().unwrap();
    assert_eq!(current.digest(), digest(&envelope_bytes(&second)));
    assert_eq!(current.sequence, 2);
    assert_eq!(fixture.adapter.lifecycle.leases.admitted.len(), 2);
    deliver(&mut fixture.adapter, &second, &mut sequence).unwrap();
    assert_eq!(fixture.adapter.lifecycle.leases.current.as_ref().unwrap().sequence, 3);
    assert_eq!(fixture.adapter.lifecycle.leases.admitted.len(), 2);
}

#[test]
fn freshness_lease_wrong_role_has_named_refusal() {
    let mut fixture = ready_fixture("lease-wrong-role");
    let payload = lease_payload(&fixture.adapter, 1, 100, "wrong-role");
    let mut envelope = signed_lease(&payload, fixture.adapter.roots.current_admission_signer(), &active_campaign_marker_test_admission_signer());
    envelope["signerRole"] = "controller".into();
    let preimage = signed_control_preimage_v3(&envelope, &canonical(&payload)).unwrap();
    envelope["signatureBase64"] = BASE64.encode(active_campaign_marker_test_admission_signer().sign(&preimage).to_bytes()).into();
    assert_rejected(&mut fixture, &wrap_lease(&envelope), RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrongSigner);
}

#[test]
fn freshness_lease_wrong_key_has_named_refusal() {
    let mut fixture = ready_fixture("lease-wrong-key");
    let attacker = test_signing_key(91);
    let key = trusted_key("admission-signer", "attacker", &attacker);
    let envelope = signed_lease(&lease_payload(&fixture.adapter, 1, 100, "wrong-key"), &key, &attacker);
    assert_rejected(&mut fixture, &wrap_lease(&envelope), RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrongSigner);
}

#[test]
fn freshness_lease_bad_signature_has_named_refusal() {
    let mut fixture = ready_fixture("lease-bad-signature");
    let envelope = signed_lease(&lease_payload(&fixture.adapter, 1, 100, "bad-signature"), fixture.adapter.roots.current_admission_signer(), &test_signing_key(92));
    assert_rejected(&mut fixture, &wrap_lease(&envelope), RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrongSigner);
}

macro_rules! join_refusal {
    ($name:ident, $field:literal, $value:expr) => {
        #[test]
        fn $name() {
            let mut fixture = ready_fixture(stringify!($name));
            let mut payload = lease_payload(&fixture.adapter, 1, 100, "join-mismatch");
            payload[$field] = $value.into();
            let envelope = signed_lease(&payload, fixture.adapter.roots.current_admission_signer(), &active_campaign_marker_test_admission_signer());
            assert_rejected(&mut fixture, &wrap_lease(&envelope), RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseJoinMismatch);
        }
    };
}
join_refusal!(freshness_lease_wrong_campaign_has_named_refusal, "campaignId", "other-campaign");
join_refusal!(freshness_lease_wrong_scenario_has_named_refusal, "scenarioId", "other-scenario");
join_refusal!(freshness_lease_wrong_universe_has_named_refusal, "universe", 99_u64);
join_refusal!(freshness_lease_wrong_enrollment_has_named_refusal, "receiverEnrollmentDigest", "8".repeat(64));
join_refusal!(freshness_lease_wrong_activation_has_named_refusal, "processActivationDigest", "8".repeat(64));
join_refusal!(freshness_lease_wrong_pvc_has_named_refusal, "pvcUid", "other-pvc");
join_refusal!(freshness_lease_wrong_volume_handle_has_named_refusal, "volumeHandle", "other-handle");
join_refusal!(freshness_lease_wrong_volume_generation_has_named_refusal, "volumeGeneration", "99");
join_refusal!(freshness_lease_wrong_volume_head_has_named_refusal, "volumeEnrollmentHeadDigest", "8".repeat(64));
join_refusal!(freshness_lease_wrong_admission_head_has_named_refusal, "signingAdmissionHeadDigest", "8".repeat(64));
join_refusal!(freshness_lease_wrong_boot_has_named_refusal, "bootId", "other-boot");

macro_rules! validity_refusal {
    ($name:ident, $not_before:expr, $expires_at:expr) => {
        #[test]
        fn $name() {
            let mut fixture = ready_fixture(stringify!($name));
            let bytes = delivery(&fixture.adapter, $not_before, $expires_at, "outside-validity");
            assert_rejected(&mut fixture, &bytes, RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseOutsideValidity);
        }
    };
}
validity_refusal!(freshness_lease_expired_has_named_refusal, 1, 9);
validity_refusal!(freshness_lease_expiry_equal_now_has_named_refusal, 1, 10);
validity_refusal!(freshness_lease_not_yet_valid_has_named_refusal, 11, 100);

#[test]
fn freshness_lease_regression_has_named_refusal_even_after_predecessor_expiry() {
    let mut fixture = ready_fixture("lease-regression");
    let first = delivery(&fixture.adapter, 5, 11, "first");
    let second = delivery(&fixture.adapter, 4, 100, "regressing");
    let mut sequence = 1;
    deliver(&mut fixture.adapter, &first, &mut sequence).unwrap();
    fixture.clock_ticks.store(12, Ordering::SeqCst);
    let before = fixture.adapter.journals.replay(AUTHORITY_JOURNAL_ID).unwrap().frames.len();
    assert_eq!(deliver(&mut fixture.adapter, &second, &mut sequence).unwrap_err().code, RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseNotBeforeRegression);
    assert_eq!(fixture.adapter.journals.replay(AUTHORITY_JOURNAL_ID).unwrap().frames.len(), before);
    assert_eq!(fixture.adapter.lifecycle.leases.not_before, Some(5));
}

#[test]
fn freshness_lease_wrapper_hash_has_named_refusal() {
    let mut fixture = ready_fixture("lease-wrapper-hash");
    let mut value: Value = serde_json::from_slice(&delivery(&fixture.adapter, 1, 100, "wrapper")).unwrap();
    value["freshnessLeaseEnvelopeSha256"] = "0".repeat(64).into();
    assert_rejected(&mut fixture, &canonical(&value), RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrapperMalformed);
}

#[test]
fn freshness_lease_wrapper_extra_field_has_named_refusal() {
    let mut fixture = ready_fixture("lease-wrapper-extra");
    let mut value: Value = serde_json::from_slice(&delivery(&fixture.adapter, 1, 100, "wrapper")).unwrap();
    value["callerKey"] = true.into();
    assert_rejected(&mut fixture, &canonical(&value), RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrapperMalformed);
}

#[test]
fn freshness_lease_early_arrivals_replace_one_pending_slot_and_consume_sequences() {
    let mut fresh = fresh_lifecycle_fixture("lease-pending-replacement");
    let first = delivery(&fresh.fixture.adapter, 1, 100, "pending-1");
    let second = delivery(&fresh.fixture.adapter, 1, 90, "pending-2");
    let count = fresh.fixture.adapter.journals.replay(AUTHORITY_JOURNAL_ID).unwrap().frames.len();
    let mut sequence = 1;
    for bytes in [&first, &second] {
        assert_eq!(deliver(&mut fresh.fixture.adapter, bytes, &mut sequence).unwrap_err().code, RunnerLifecycleAdmissionRejectionCode::FreshnessLeasePhaseDeferred);
    }
    assert_eq!(sequence, 3);
    let state = &fresh.fixture.adapter.lifecycle.leases;
    let expected = digest(&envelope_bytes(&second));
    assert_eq!(state.pending_digest(), Some(expected.as_str()));
    assert!(state.current.is_none());
    assert!(state.admitted.is_empty());
    assert_eq!(state.not_before, None);
    assert!(state.evidence.is_empty());
    assert_eq!(fresh.fixture.adapter.journals.replay(AUTHORITY_JOURNAL_ID).unwrap().frames.len(), count);
    let seal = complete_recovery_seal(&mut fresh);
    let readiness = canonical(&readiness_payload(&fresh, &seal));
    let ready = fresh.fixture.adapter.finish_readiness(&readiness).unwrap();
    ready.use_authority().unwrap();
    let state = &ready.context.lifecycle.leases;
    assert_eq!(state.pending_digest(), None);
    assert_eq!(state.current.as_ref().unwrap().digest(), expected);
    assert_eq!(state.current.as_ref().unwrap().sequence, 2);
    let frames = &ready.context.journals.replay(AUTHORITY_JOURNAL_ID).unwrap().frames;
    assert_eq!(frames[frames.len() - 2].value["recordKind"], "AuthorityReadiness");
    assert_eq!(frames.last().unwrap().value["recordKind"], "FreshnessLeaseAdmitted");
    assert_eq!(frames.last().unwrap().value["priorAuthorityReceipt"], ready.context.readiness_receipt.to_embedded_value());
}

#[test]
fn freshness_lease_before_activation_is_discarded_after_wrapper_check_only() {
    let ready = ready_fixture("lease-discard-source");
    let payload = lease_payload(&ready.adapter, 1, 100, "early");
    // A well-shaped signature made by the wrong key proves pre-activation ingress does no crypto check.
    let bytes = wrap_lease(&signed_lease(&payload, ready.adapter.roots.current_admission_signer(), &test_signing_key(93)));
    let mut fixture = lifecycle_adapter_fixture("lease-before-activation");
    let mut sequence = 1;
    assert_eq!(deliver(&mut fixture.adapter, &bytes, &mut sequence).unwrap_err().code, RunnerLifecycleAdmissionRejectionCode::FreshnessLeasePhaseDeferred);
    assert_eq!(sequence, 2);
    assert_eq!(fixture.adapter.lifecycle.leases.pending_digest(), None);
    assert!(fixture.adapter.lifecycle.leases.current.is_none());
    assert!(fixture.adapter.journals.replay(AUTHORITY_JOURNAL_ID).unwrap().frames.is_empty());
}

#[test]
fn freshness_lease_pending_regression_is_a_named_producer_fault() {
    let mut fresh = fresh_lifecycle_fixture("pending-regression");
    let first = delivery(&fresh.fixture.adapter, 5, 100, "first");
    let second = delivery(&fresh.fixture.adapter, 4, 100, "second");
    let mut sequence = 1;
    assert_eq!(deliver(&mut fresh.fixture.adapter, &first, &mut sequence).unwrap_err().code, RunnerLifecycleAdmissionRejectionCode::FreshnessLeasePhaseDeferred);
    assert_eq!(deliver(&mut fresh.fixture.adapter, &second, &mut sequence).unwrap_err().code, RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseNotBeforeRegression);
    assert_eq!(sequence, 2);
    let expected = digest(&envelope_bytes(&first));
    assert_eq!(fresh.fixture.adapter.lifecycle.leases.pending_digest(), Some(expected.as_str()));
}

#[test]
fn freshness_lease_expired_pending_is_discarded_at_readiness_without_poisoning() {
    let mut fresh = fresh_lifecycle_fixture("pending-expired-readiness");
    let bytes = delivery(&fresh.fixture.adapter, 1, 11, "early-expiry");
    assert_eq!(deliver(&mut fresh.fixture.adapter, &bytes, &mut 1).unwrap_err().code, RunnerLifecycleAdmissionRejectionCode::FreshnessLeasePhaseDeferred);
    let seal = complete_recovery_seal(&mut fresh);
    let readiness = canonical(&readiness_payload(&fresh, &seal));
    fresh.fixture.clock_ticks.store(11, Ordering::SeqCst);
    let ready = fresh.fixture.adapter.finish_readiness(&readiness).unwrap();
    ready.use_authority().unwrap();
    assert_eq!(ready.context.lifecycle.leases.pending_digest(), None);
    assert!(ready.context.lifecycle.leases.current.is_none());
    assert!(ready.context.lifecycle.leases.admitted.is_empty());
    assert_eq!(ready.context.lifecycle.leases.not_before, None);
    assert_eq!(ready.context.journals.replay(AUTHORITY_JOURNAL_ID).unwrap().frames.last().unwrap().value["recordKind"], "AuthorityReadiness");
}

#[test]
fn freshness_lease_pending_discarded_has_named_diagnostic_for_expiry_and_cut_change() {
    for changed_cut in [false, true] {
        let mut fresh = fresh_lifecycle_fixture("pending-discard-diagnostic");
        let bytes = delivery(&fresh.fixture.adapter, 1, 11, "pending");
        assert_eq!(deliver(&mut fresh.fixture.adapter, &bytes, &mut 1).unwrap_err().code, RunnerLifecycleAdmissionRejectionCode::FreshnessLeasePhaseDeferred);
        if changed_cut {
            let mut sources = default_test_anchor_sources(vec![fresh.fixture.host.clone(), fresh.fixture.runner.clone()]);
            sources.admission_head_digest = "8".repeat(64);
            fresh.fixture.adapter.roots = test_roots_from_sources(sources);
        } else {
            fresh.fixture.clock_ticks.store(11, Ordering::SeqCst);
        }
        fresh.fixture.adapter.lifecycle.phase.set(LifecyclePhase::AuthorityReady);
        let diagnostic = fresh.fixture.adapter.admit_pending_lease().unwrap().unwrap();
        assert_eq!(diagnostic.code, RunnerLifecycleAdmissionRejectionCode::FreshnessLeasePendingDiscarded);
        assert_eq!(fresh.fixture.adapter.lifecycle.leases.pending_digest(), None);
        assert!(fresh.fixture.adapter.lifecycle.leases.current.is_none());
    }
}

#[test]
fn freshness_lease_early_deferral_keeps_runner_driver_alive_for_later_sequences() {
    let fresh = fresh_lifecycle_fixture("pending-live-driver");
    fresh.fixture.adapter.lifecycle.phase.set(LifecyclePhase::Activated);
    let first = delivery(&fresh.fixture.adapter, 1, 100, "early-1");
    let second = delivery(&fresh.fixture.adapter, 2, 100, "early-2");
    let shared = SharedBunAuthority::new(fresh.fixture.adapter);
    let (mut peer, stream) = UnixStream::pair().unwrap();
    let driver_shared = shared.clone();
    let driver = std::thread::spawn(move || drive_runner_lifecycle_events_shared(post_bootstrap_test_channel(stream), driver_shared));
    for (sequence, bytes) in [(1, &first), (2, &second), (4, &second)] {
        write_test_runner_frame(&mut peer, &runner_event_frame("FreshnessLeaseDelivery", "CanonicalPayload", V3Schema::FreshnessLeaseDelivery, "FreshnessLeaseDelivery", sequence, bytes)).unwrap();
    }
    let rejection = driver.join().unwrap().unwrap_err();
    assert_eq!(rejection.code, RunnerLifecycleAdmissionRejectionCode::SequenceMismatch);
    assert_eq!(rejection.detail, "expected sequence 3, received 4");
    let adapter = shared.adapter.lock().unwrap();
    let expected = digest(&envelope_bytes(&second));
    assert_eq!(adapter.as_ref().unwrap().lifecycle.leases.pending_digest(), Some(expected.as_str()));
}

#[test]
fn freshness_lease_malformed_early_delivery_closes_runner_instead_of_deferring() {
    let fixture = lifecycle_adapter_fixture("malformed-early-driver");
    let shared = SharedBunAuthority::new(fixture.adapter);
    let (mut peer, stream) = UnixStream::pair().unwrap();
    let driver_shared = shared.clone();
    let driver = std::thread::spawn(move || drive_runner_lifecycle_events_shared(post_bootstrap_test_channel(stream), driver_shared));
    let malformed = canonical(&json!({"schemaVersion": V3Schema::FreshnessLeaseDelivery.version(), "tag": "FreshnessLeaseDelivery"}));
    write_test_runner_frame(&mut peer, &runner_event_frame("FreshnessLeaseDelivery", "CanonicalPayload", V3Schema::FreshnessLeaseDelivery, "FreshnessLeaseDelivery", 1, &malformed)).unwrap();
    assert_eq!(driver.join().unwrap().unwrap_err().code, RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrapperMalformed);
    assert!(shared.poisoned.load(Ordering::Acquire));
}

#[test]
fn freshness_lease_after_revocation_has_named_refusal() {
    let mut fixture = ready_fixture("lease-revoked");
    let bytes = delivery(&fixture.adapter, 1, 100, "revoked");
    fixture.adapter.lifecycle.phase.set(LifecyclePhase::Revoked);
    assert_rejected(&mut fixture, &bytes, RunnerLifecycleAdmissionRejectionCode::FreshnessLeasePhaseIllegalArrival);
}

fn replay(fixture: &AdapterFixture) -> Result<ReplayedLifecycle, WireError> {
    replay_authority_lifecycle(fixture.adapter.journals.replay(AUTHORITY_JOURNAL_ID).unwrap(), &fixture.adapter.roots, LiveAuthorityLifecyclePhase::new(LifecyclePhase::Empty))
}

#[test]
fn freshness_lease_replay_restores_expired_evidence_never_currency_or_pending() {
    let mut fixture = ready_fixture("lease-replay");
    let first = delivery(&fixture.adapter, 1, 11, "old");
    let second = delivery(&fixture.adapter, 2, 12, "new");
    let mut sequence = 1;
    deliver(&mut fixture.adapter, &first, &mut sequence).unwrap();
    deliver(&mut fixture.adapter, &second, &mut sequence).unwrap();
    fixture.clock_ticks.store(500, Ordering::SeqCst);
    let restored = replay(&fixture).unwrap();
    assert_eq!(restored.phase, LifecyclePhase::Ready);
    assert_eq!(restored.leases.evidence.len(), 2);
    assert!(restored.leases.evidence.contains_key(&digest(&envelope_bytes(&first))));
    assert!(restored.leases.current.is_none());
    assert!(restored.leases.admitted.is_empty());
    assert_eq!(restored.leases.not_before, None);
    assert_eq!(restored.leases.pending_digest(), None);
}

#[test]
fn freshness_lease_pending_does_not_survive_a_restart() {
    let mut fresh = fresh_lifecycle_fixture("pending-replay");
    let bytes = delivery(&fresh.fixture.adapter, 1, 100, "early");
    assert_eq!(deliver(&mut fresh.fixture.adapter, &bytes, &mut 1).unwrap_err().code, RunnerLifecycleAdmissionRejectionCode::FreshnessLeasePhaseDeferred);
    assert!(fresh.fixture.adapter.lifecycle.leases.pending_digest().is_some());
    let restored = replay(&fresh.fixture).unwrap();
    assert_eq!(restored.leases.pending_digest(), None);
    assert!(restored.leases.evidence.is_empty());
}

#[test]
fn freshness_lease_replay_uses_the_historical_cut_not_restart_roots() {
    let mut fixture = ready_fixture("historical-lease-cut");
    let bytes = delivery(&fixture.adapter, 1, 100, "historical");
    deliver(&mut fixture.adapter, &bytes, &mut 1).unwrap();
    let mut sources = default_test_anchor_sources(vec![fixture.runner.clone(), fixture.host.clone()]);
    sources.campaign_id = "restart-campaign".into();
    sources.scenario_id = "restart-scenario".into();
    sources.universe = 99;
    sources.pvc_uid = "restart-pvc".into();
    sources.volume_handle = "restart-volume".into();
    sources.volume_generation = 99;
    sources.volume_enrollment_head_digest = "8".repeat(64);
    sources.admission_head_digest = "9".repeat(64);
    fixture.adapter.roots = test_roots_from_sources(sources);
    assert_eq!(replay(&fixture).unwrap().leases.evidence.len(), 1);
}

fn unchecked_lease_record(fixture: &mut AdapterFixture, bytes: &[u8]) {
    let record = authority_record(AuthorityRecordKind::FreshnessLeaseAdmitted, bytes, fixture.adapter.current_authority_receipt_value().unwrap());
    fixture.adapter.journals.append(AUTHORITY_JOURNAL_ID, &record, V3Schema::AuthorityRecord).unwrap();
}

#[test]
fn freshness_lease_replay_regression_is_corruption() {
    let mut fixture = ready_fixture("replay-regression");
    let first = delivery(&fixture.adapter, 5, 100, "first");
    let regressing = delivery(&fixture.adapter, 4, 100, "second");
    deliver(&mut fixture.adapter, &first, &mut 1).unwrap();
    unchecked_lease_record(&mut fixture, &regressing);
    assert_error_contains(replay(&fixture), "FreshnessLeaseNotBeforeRegression");
}

#[test]
fn freshness_lease_replay_wrong_activation_is_corruption() {
    let mut fixture = ready_fixture("replay-wrong-activation");
    let mut payload = lease_payload(&fixture.adapter, 1, 100, "wrong-activation");
    payload["processActivationDigest"] = "8".repeat(64).into();
    let bytes = wrap_lease(&signed_lease(&payload, fixture.adapter.roots.current_admission_signer(), &active_campaign_marker_test_admission_signer()));
    unchecked_lease_record(&mut fixture, &bytes);
    assert_error_contains(replay(&fixture), "FreshnessLeaseJoinMismatch");
}

#[test]
fn freshness_lease_replay_bad_signature_is_corruption() {
    let mut fixture = ready_fixture("replay-bad-signature");
    let bytes = wrap_lease(&signed_lease(&lease_payload(&fixture.adapter, 1, 100, "bad-signature"), fixture.adapter.roots.current_admission_signer(), &test_signing_key(94)));
    unchecked_lease_record(&mut fixture, &bytes);
    assert_error_contains(replay(&fixture), "FreshnessLeaseWrongSigner");
}

#[test]
fn freshness_lease_replay_before_readiness_is_corruption() {
    let mut fresh = fresh_lifecycle_fixture("replay-wrong-phase");
    let bytes = delivery(&fresh.fixture.adapter, 1, 100, "wrong-phase");
    unchecked_lease_record(&mut fresh.fixture, &bytes);
    assert_error_contains(replay(&fresh.fixture), "authority lifecycle record order is illegal");
}

fn corpus_value(name: &str) -> Value {
    let corpus: Value = serde_json::from_str(include_str!("../../../fixtures/chaos-wire/aimock-authority.v3.normalized.json")).unwrap();
    let input = corpus["fixedNonKernelInputs"].as_array().unwrap().iter().find(|input| input["inputName"] == name).unwrap();
    serde_json::from_slice(&BASE64.decode(input["exactBytes"]["bytesBase64"].as_str().unwrap()).unwrap()).unwrap()
}

fn materialize_operation_value(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(materialize_operation_value).collect()),
        Value::Object(original) => {
            let tag = original.get("tag").and_then(Value::as_str).unwrap_or("");
            let mut object = if tag == "NormalizedStoreAppendReceipt" {
                let mut receipt = original.clone();
                receipt.remove("schemaVersion"); receipt.remove("tag"); receipt.remove("fileSlot");
                receipt.insert("fileIdentity".into(), json!({"device": "1", "inode": "2"}));
                receipt
            } else if let Some(native_tag) = tag.strip_prefix("Normalized") {
                // Only structure is materialized: these metadata values are not kernel observations.
                let mut sample = sample_definition(V3Schema::ClientReplacementEligibility, native_tag, "native-operation-shape");
                let object = sample.as_object_mut().expect("normalized type has an object-shaped live definition");
                for (key, child) in original {
                    if key != "schemaVersion" && key != "tag" && object.contains_key(key) {
                        object.insert(key.clone(), materialize_operation_value(child));
                    }
                }
                object.clone()
            } else {
                original.iter().map(|(key, child)| (key.clone(), materialize_operation_value(child))).collect()
            };
            let fields: Vec<_> = object.keys().filter(|key| key.ends_with("Base64")).cloned().collect();
            for key in fields {
                let Some(encoded) = object[&key].as_str() else { continue; };
                let Ok(bytes) = BASE64.decode(encoded) else { continue; };
                let Ok(child) = serde_json::from_slice::<Value>(&bytes) else { continue; };
                let bytes = canonical(&materialize_operation_value(&child));
                object.insert(key.clone(), BASE64.encode(&bytes).into());
                let prefix = key.strip_suffix("BytesBase64").or_else(|| key.strip_suffix("Base64")).unwrap();
                for hash in [format!("{prefix}Sha256"), format!("{prefix}Digest"), "sha256".into()] {
                    if object.contains_key(&hash) { object.insert(hash, digest(&bytes).into()); }
                }
                for length in [format!("{prefix}ByteLength"), "byteLength".into()] {
                    if object.contains_key(&length) { object.insert(length, bytes.len().to_string().into()); }
                }
            }
            if object.get("tag").and_then(Value::as_str) == Some("AimockDeathProof") {
                let (_, domain, encoding) = crate::aimock_v3::CHAOS_AIMOCK_V3_DOMAIN_SEPARATIONS.iter().find(|(id, _, _)| *id == "deathProof").unwrap();
                let proof = &object["proofPayload"];
                let hash = if *encoding == "U32BE" { domain_digest(domain, proof) } else { domain_digest_u64(domain, proof) }.unwrap();
                object.insert("proofDigest".into(), hash.into());
            }
            Value::Object(object)
        }
        _ => value.clone(),
    }
}

fn operation_event(fixture: &AdapterFixture, kind: RunnerLifecycleEventKind, lease: &[u8]) -> Vec<u8> {
    let envelope = envelope_bytes(lease);
    let payload = match kind {
        RunnerLifecycleEventKind::ClientDeathAttested => corpus_value("real-signature-client-death-attested-attempt-1"),
        RunnerLifecycleEventKind::ClientReplacementEligibility => {
            let outer = corpus_value("real-signature-client-replacement-attempt-1-death");
            serde_json::from_slice(&BASE64.decode(outer["payloadBase64"].as_str().unwrap()).unwrap()).unwrap()
        }
        _ => unreachable!(),
    };
    let mut payload = materialize_operation_value(&payload);
    payload["freshnessLeaseEnvelopeBytesBase64"] = BASE64.encode(&envelope).into();
    payload["freshnessLeaseEnvelopeSha256"] = digest(&envelope).into();
    if kind == RunnerLifecycleEventKind::ClientDeathAttested {
        payload["expectedPriorStoreReceipt"] = fixture.adapter.journals.replay(AUTHORITY_JOURNAL_ID).unwrap().latest_receipt().unwrap().to_embedded_value();
    }
    // These vectors exercise only the reachable lease-use precheck. Full signed death/proof/episode
    // lineage admission is still unavailable, and a successful precheck must not authorize an event.
    match kind {
        RunnerLifecycleEventKind::ClientDeathAttested => canonical(&payload),
        RunnerLifecycleEventKind::ClientReplacementEligibility => single_envelope(
            V3Schema::ClientReplacementEligibility, "ClientReplacementEligibility", "host-witness",
            "cortexkit-chaos-aimock-client-replacement-eligibility/v1", &payload, &fixture.host, &fixture.host_signing,
        ),
        _ => unreachable!(),
    }
}

fn operation_rejection(fixture: &mut AdapterFixture, kind: RunnerLifecycleEventKind, bytes: &[u8], mut sequence: u64) -> RunnerLifecycleAdmissionRejectionCode {
    let (name, encoding, schema) = match kind {
        RunnerLifecycleEventKind::ClientDeathAttested => ("ClientDeathAttested", "CanonicalPayload", V3Schema::ClientDeathAttested),
        RunnerLifecycleEventKind::ClientReplacementEligibility => ("ClientReplacementEligibility", "SingleSignerEnvelope", V3Schema::ClientReplacementEligibility),
        _ => unreachable!(),
    };
    let event = parse_runner_lifecycle_event(&runner_event_frame(name, encoding, schema, name, sequence, bytes), sequence).unwrap();
    let (_peer, stream) = UnixStream::pair().unwrap();
    let before = fixture.adapter.journals.replay(AUTHORITY_JOURNAL_ID).unwrap().frames.len();
    let code = admit_runner_lifecycle_event(&mut post_bootstrap_test_channel(stream), &mut fixture.adapter, &mut sequence, event).unwrap_err().code;
    assert_eq!(fixture.adapter.journals.replay(AUTHORITY_JOURNAL_ID).unwrap().frames.len(), before);
    code
}

macro_rules! operation_vectors {
    ($noncurrent:ident, $never:ident, $earlier:ident, $expired:ident, $kind:ident) => {
        #[test]
        fn $noncurrent() {
            let mut fixture = ready_fixture(stringify!($noncurrent));
            let first = delivery(&fixture.adapter, 1, 100, "first");
            let second = delivery(&fixture.adapter, 2, 90, "second");
            let mut sequence = 1;
            deliver(&mut fixture.adapter, &first, &mut sequence).unwrap();
            deliver(&mut fixture.adapter, &second, &mut sequence).unwrap();
            assert_ne!(fixture.adapter.lifecycle.leases.current.as_ref().unwrap().digest(), digest(&envelope_bytes(&first)));
            let event = operation_event(&fixture, RunnerLifecycleEventKind::$kind, &first);
            assert_eq!(operation_rejection(&mut fixture, RunnerLifecycleEventKind::$kind, &event, sequence), RunnerLifecycleAdmissionRejectionCode::OperationalEventUnavailable);
        }
        #[test]
        fn $never() {
            let mut fixture = ready_fixture(stringify!($never));
            let lease = delivery(&fixture.adapter, 1, 100, "never-admitted");
            let event = operation_event(&fixture, RunnerLifecycleEventKind::$kind, &lease);
            assert_eq!(operation_rejection(&mut fixture, RunnerLifecycleEventKind::$kind, &event, 1), RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseNotAdmitted);
        }
        #[test]
        fn $earlier() {
            let mut fixture = ready_fixture(stringify!($earlier));
            let lease = delivery(&fixture.adapter, 1, 100, "earlier-activation");
            deliver(&mut fixture.adapter, &lease, &mut 1).unwrap();
            let event = operation_event(&fixture, RunnerLifecycleEventKind::$kind, &lease);
            replace_activation(&mut fixture);
            assert_eq!(operation_rejection(&mut fixture, RunnerLifecycleEventKind::$kind, &event, 2), RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseNotAdmitted);
        }
        #[test]
        fn $expired() {
            let mut fixture = ready_fixture(stringify!($expired));
            let lease = delivery(&fixture.adapter, 1, 11, "expired");
            let mut sequence = 1;
            deliver(&mut fixture.adapter, &lease, &mut sequence).unwrap();
            fixture.clock_ticks.store(11, Ordering::SeqCst);
            let next = delivery(&fixture.adapter, 2, 100, "renewed");
            deliver(&mut fixture.adapter, &next, &mut sequence).unwrap();
            assert!(!fixture.adapter.lifecycle.leases.admitted.contains_key(&digest(&envelope_bytes(&lease))));
            let event = operation_event(&fixture, RunnerLifecycleEventKind::$kind, &lease);
            assert_eq!(operation_rejection(&mut fixture, RunnerLifecycleEventKind::$kind, &event, sequence), RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseExpired);
        }
    };
}
operation_vectors!(freshness_lease_death_noncurrent_passes_precheck_but_operation_is_unbuilt, freshness_lease_death_never_admitted_is_refused, freshness_lease_death_earlier_activation_is_refused, freshness_lease_death_expired_is_refused, ClientDeathAttested);
operation_vectors!(freshness_lease_replacement_noncurrent_passes_precheck_but_operation_is_unbuilt, freshness_lease_replacement_never_admitted_is_refused, freshness_lease_replacement_earlier_activation_is_refused, freshness_lease_replacement_expired_is_refused, ClientReplacementEligibility);

fn replace_activation(fixture: &mut AdapterFixture) {
    let mut payload = signed_lifecycle_payload(&fixture.adapter.lifecycle.activation.as_ref().unwrap().0, V3Schema::ProcessActivation).unwrap();
    payload["priorAuthorityReceipt"] = fixture.adapter.current_authority_receipt_value().unwrap();
    let envelope = single_envelope(V3Schema::ProcessActivation, "ProcessActivation", "host-witness", "cortexkit-chaos-process-activation/v1", &payload, &fixture.host, &fixture.host_signing);
    // The isolated append test supplies a legal predecessor phase; it does not simulate episode recovery.
    fixture.adapter.lifecycle.phase.set(LifecyclePhase::VolumeAcknowledged);
    fixture.adapter.append_wrapped(AuthorityRecordKind::ProcessActivation, &envelope).unwrap();
    fixture.adapter.lifecycle.phase.set(LifecyclePhase::AuthorityReady);
}

fn seeded_lease_state(fixture: &mut AdapterFixture) {
    let first = delivery(&fixture.adapter, 5, 100, "admitted");
    deliver(&mut fixture.adapter, &first, &mut 1).unwrap();
    fixture.adapter.lifecycle.phase.set(LifecyclePhase::Activated);
    let pending = delivery(&fixture.adapter, 6, 100, "pending");
    assert_eq!(deliver(&mut fixture.adapter, &pending, &mut 2).unwrap_err().code, RunnerLifecycleAdmissionRejectionCode::FreshnessLeasePhaseDeferred);
    assert!(fixture.adapter.lifecycle.leases.current.is_some());
    assert!(!fixture.adapter.lifecycle.leases.admitted.is_empty());
    assert_eq!(fixture.adapter.lifecycle.leases.not_before, Some(5));
    assert!(fixture.adapter.lifecycle.leases.pending_digest().is_some());
}

fn assert_currency_cleared(state: &freshness_lease::FreshnessLeaseState) {
    assert!(state.current.is_none());
    assert!(state.admitted.is_empty());
    assert_eq!(state.not_before, None);
    assert_eq!(state.pending_digest(), None);
    assert!(!state.evidence.is_empty(), "reset must retain historical evidence");
}

#[test]
fn freshness_lease_process_activation_arm_clears_all_currency_and_pending() {
    let mut fixture = ready_fixture("activation-reset-leases");
    seeded_lease_state(&mut fixture);
    replace_activation(&mut fixture);
    assert_currency_cleared(&fixture.adapter.lifecycle.leases);
}

#[test]
fn freshness_lease_receiver_enrollment_arm_clears_all_currency_and_pending() {
    let mut fixture = ready_fixture("enrollment-reset-leases");
    seeded_lease_state(&mut fixture);
    let mut payload = signed_lifecycle_payload(&fixture.adapter.lifecycle.enrollment.as_ref().unwrap().0, V3Schema::ReceiverEnrollment).unwrap();
    payload["priorAuthorityReceipt"] = fixture.adapter.current_authority_receipt_value().unwrap();
    let envelope = single_envelope(V3Schema::ReceiverEnrollment, "ReceiverEnrollment", "host-witness", "cortexkit-chaos-receiver-enrollment/v1", &payload, &fixture.host, &fixture.host_signing);
    fixture.adapter.lifecycle.phase.set(LifecyclePhase::Superseded);
    fixture.adapter.append_wrapped(AuthorityRecordKind::ReceiverEnrollment, &envelope).unwrap();
    assert_currency_cleared(&fixture.adapter.lifecycle.leases);
}

fn append_revocation(fixture: &mut AdapterFixture) -> (Vec<u8>, StoreAppendReceipt) {
    let mut payload = sample_artifact(V3Schema::Revocation, "lease-reset-revocation");
    patch_lifecycle_validity(&mut payload);
    let mut quiescence = payload["quiescenceEvidence"].clone();
    quiescence.as_object_mut().unwrap().remove("quiescenceEvidenceSha256");
    payload["quiescenceEvidence"]["quiescenceEvidenceSha256"] = domain_digest("cortexkit-chaos-aimock-quiescence-evidence/v1", &quiescence).unwrap().into();
    payload["priorAuthorityReceipt"] = fixture.adapter.current_authority_receipt_value().unwrap();
    let envelope = dual_envelope(V3Schema::Revocation, "Revocation", "cortexkit-chaos-aimock-revocation/v1", &payload, (&fixture.runner, &fixture.runner_signing), (&fixture.host, &fixture.host_signing));
    let receipt = fixture.adapter.append_wrapped(AuthorityRecordKind::Revocation, &envelope).unwrap();
    (envelope, receipt)
}

#[test]
fn freshness_lease_revocation_arm_empties_pending() {
    let mut fixture = ready_fixture("revocation-reset-pending");
    seeded_lease_state(&mut fixture);
    append_revocation(&mut fixture);
    assert_eq!(fixture.adapter.lifecycle.leases.pending_digest(), None);
}

#[test]
fn freshness_lease_replayed_evidence_cannot_pass_a_live_event_precheck() {
    let mut fixture = ready_fixture("replayed-event-lease");
    let lease = delivery(&fixture.adapter, 1, 100, "historical");
    deliver(&mut fixture.adapter, &lease, &mut 1).unwrap();
    let event = operation_event(&fixture, RunnerLifecycleEventKind::ClientDeathAttested, &lease);
    fixture.adapter.lifecycle = replay(&fixture).unwrap();
    // Even promoting a replay-only phase cannot turn historical evidence into a live admission.
    fixture.adapter.lifecycle.phase.set(LifecyclePhase::AuthorityReady);
    assert_eq!(operation_rejection(&mut fixture, RunnerLifecycleEventKind::ClientDeathAttested, &event, 2), RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseNotAdmitted);
}

#[test]
fn freshness_lease_roster_rotation_selects_the_new_signer_not_marker_or_status_keys() {
    let mut fixture = ready_fixture("roster-lease-signer");
    let mut sources = default_test_anchor_sources(vec![fixture.runner.clone(), fixture.host.clone()]);
    sources.rotated_controller = true;
    fixture.adapter.roots = test_roots_from_sources(sources);
    let roster_keys = TrustRosterTestKeys::fixed();
    let roots = &fixture.adapter.roots;
    assert_eq!(roots.current_admission_signer().spki_der, trust_roster_test_spki(&roster_keys.new_admission_signer));
    assert_ne!(roots.current_admission_signer().spki_der, trust_roster_test_spki(&active_campaign_marker_test_admission_signer()));
    assert_eq!(roots.admission_signer_history().len(), 2);
    assert!(roots.trusted_keys().iter().all(|key| key.spki_der != roots.current_admission_signer().spki_der));
    let payload = lease_payload(&fixture.adapter, 1, 100, "rotated-root");
    let old_key = trusted_key("admission-signer", "admission-signer-1", &roster_keys.old_admission_signer);
    let old = wrap_lease(&signed_lease(&payload, &old_key, &roster_keys.old_admission_signer));
    assert_rejected(&mut fixture, &old, RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrongSigner);
    let status = wrap_lease(&signed_lease(&payload, &fixture.host, &fixture.host_signing));
    assert_rejected(&mut fixture, &status, RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrongSigner);
    let new = wrap_lease(&signed_lease(&payload, fixture.adapter.roots.current_admission_signer(), &roster_keys.new_admission_signer));
    deliver(&mut fixture.adapter, &new, &mut 1).unwrap();
}

#[test]
fn freshness_lease_replay_accepts_old_roster_signatures_as_evidence_only() {
    let mut fixture = ready_fixture("historical-roster-lease");
    let lease = delivery(&fixture.adapter, 1, 100, "old-roster");
    deliver(&mut fixture.adapter, &lease, &mut 1).unwrap();
    let mut sources = default_test_anchor_sources(vec![fixture.runner.clone(), fixture.host.clone()]);
    sources.rotated_controller = true;
    fixture.adapter.roots = test_roots_from_sources(sources);
    let restored = replay(&fixture).unwrap();
    assert_eq!(restored.leases.evidence.len(), 1);
    assert!(restored.leases.current.is_none());
    assert!(restored.leases.admitted.is_empty());
}

#[test]
fn freshness_lease_verified_literal_fails_inside_authority_module_with_e0451() {
    let source = include_str!("aimock_v3_authority/freshness_lease.rs");
    let fields = source.split_once("pub(super) struct VerifiedFreshnessLease {").and_then(|(_, tail)| tail.split_once("\n    }\n\n    impl VerifiedFreshnessLease")).unwrap().0;
    assert_eq!(source.matches("Ok(VerifiedFreshnessLease {").count(), 1, "only the verifier may construct the token");
    let prefix = format!("mod authority {{ #[derive(Debug)] struct ValidityWindow; type Value = (); mod freshness_lease {{ use super::*; mod verified {{ use super::*; #[derive(Debug)] pub(super) struct VerifiedFreshnessLease {{ {fields} }}");
    let literal = "VerifiedFreshnessLease { envelope: Vec::new(), digest: String::new(), payload: (), validity: ValidityWindow }";
    let (_guard, root, _) = prepared_store("lease-private-compile-probe");
    for (name, contents, permitted) in [
        ("positive", format!("{prefix} fn verified_constructor() -> VerifiedFreshnessLease {{ {literal} }} }} }} }}"), true),
        ("forgery", format!("{prefix} }} use verified::VerifiedFreshnessLease; fn forge() -> VerifiedFreshnessLease {{ {literal} }} }} }}"), false),
    ] {
        let path = root.join(format!("{name}.rs"));
        std::fs::write(&path, contents).unwrap();
        let output = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into())).args(["--crate-type=lib", "--edition=2024", "--out-dir"]).arg(&root).arg(&path).output().unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.success(), permitted, "{name}: {stderr}");
        if !permitted { assert!(stderr.contains("error[E0451]") && stderr.contains("VerifiedFreshnessLease") && stderr.contains("private"), "{stderr}"); }
    }
}

#[test]
fn freshness_lease_replay_enrollment_resets_the_historical_order_predecessor() {
    let mut fixture = ready_fixture("replay-activation-order-reset");
    let prefix = fixture.adapter.journals.replay(AUTHORITY_JOURNAL_ID).unwrap().frames.clone();
    let lease = delivery(&fixture.adapter, 5, 100, "first-activation");
    deliver(&mut fixture.adapter, &lease, &mut 1).unwrap();
    let enrollment = fixture.adapter.lifecycle.enrollment.as_ref().unwrap();
    let enrollment = EnrollmentStep { envelope: enrollment.0.clone(), receipt: enrollment.1.clone(), payload: signed_lifecycle_payload(&enrollment.0, V3Schema::ReceiverEnrollment).unwrap() };
    let activation = fixture.adapter.lifecycle.activation.as_ref().unwrap().clone();
    let (revocation_envelope, revocation_receipt) = append_revocation(&mut fixture);
    let revoked = RevokedLifecycleFixture { fixture, enrollment, activation_envelope: activation.0, activation_receipt: activation.1, revocation_envelope, revocation_receipt };
    let supersession = receiver_supersession_envelope(&revoked, revoked.fixture.ead_admission.clone(), "lease-order-reset");
    let mut fixture = revoked.fixture;
    fixture.adapter.append_wrapped(AuthorityRecordKind::ReceiverSuperseded, &supersession).unwrap();
    // Re-sign the same structural lifecycle shapes at new immediate receipts. Only lifecycle replay
    // is under test here; these vectors do not claim a second live recovery's filesystem effects.
    for frame in prefix.iter().skip(1) {
        let kind = AuthorityRecordKind::parse(frame.value["recordKind"].as_str().unwrap()).unwrap();
        let parsed = parse_authority_record(&frame.payload, &fixture.adapter.roots, fixture.adapter.lifecycle.receiver_key.as_ref()).unwrap();
        let mut payload = parsed.inner;
        if payload.get("priorAuthorityReceipt").is_some() {
            payload["priorAuthorityReceipt"] = fixture.adapter.current_authority_receipt_value().unwrap();
        }
        if kind == AuthorityRecordKind::AuthorityReadiness {
            payload["recoverySealReceipt"] = fixture.adapter.lifecycle.recovery_seal.as_ref().unwrap().to_embedded_value();
        }
        let bytes = if kind.encoding() == "CanonicalPayload" {
            canonical(&payload)
        } else if let Some((role, domain)) = kind.signer() {
            if role == "authority-sidecar" {
                fixture.adapter.receiver_secret.as_ref().unwrap().sign_envelope(&canonical(&payload), kind.schema(), kind.tag(), role, domain).unwrap()
            } else if role == "runner" {
                single_envelope(kind.schema(), kind.tag(), role, domain, &payload, &fixture.runner, &fixture.runner_signing)
            } else {
                single_envelope(kind.schema(), kind.tag(), role, domain, &payload, &fixture.host, &fixture.host_signing)
            }
        } else { unreachable!() };
        fixture.adapter.append_wrapped(kind, &bytes).unwrap();
    }
    fixture.adapter.lifecycle.phase.set(LifecyclePhase::AuthorityReady);
    let new_lease = delivery(&fixture.adapter, 1, 100, "new-activation");
    deliver(&mut fixture.adapter, &new_lease, &mut 2).unwrap();
    let restored = replay(&fixture).unwrap();
    assert_eq!(restored.leases.evidence.len(), 2);
    assert!(restored.leases.current.is_none());
    assert!(restored.leases.admitted.is_empty());
    assert_eq!(restored.leases.not_before, None);
    assert_eq!(restored.leases.pending_digest(), None);
}

#[test]
fn freshness_lease_activated_and_sealed_arrivals_are_pending_not_journaled() {
    let mut fresh = fresh_lifecycle_fixture("pending-activated-and-sealed");
    fresh.fixture.adapter.lifecycle.phase.set(LifecyclePhase::Activated);
    let first = delivery(&fresh.fixture.adapter, 1, 100, "activated-lease");
    let mut sequence = 1;
    assert_eq!(deliver(&mut fresh.fixture.adapter, &first, &mut sequence).unwrap_err().code, RunnerLifecycleAdmissionRejectionCode::FreshnessLeasePhaseDeferred);
    fresh.fixture.adapter.lifecycle.phase.set(LifecyclePhase::Fresh);
    let seal = complete_recovery_seal(&mut fresh);
    let second = delivery(&fresh.fixture.adapter, 2, 100, "sealed-lease");
    assert_eq!(deliver(&mut fresh.fixture.adapter, &second, &mut sequence).unwrap_err().code, RunnerLifecycleAdmissionRejectionCode::FreshnessLeasePhaseDeferred);
    assert_eq!(fresh.fixture.adapter.journals.replay(AUTHORITY_JOURNAL_ID).unwrap().latest_receipt(), Some(&seal));
    let readiness = canonical(&readiness_payload(&fresh, &seal));
    let ready = fresh.fixture.adapter.finish_readiness(&readiness).unwrap();
    assert_eq!(ready.context.lifecycle.leases.current.as_ref().unwrap().digest(), digest(&envelope_bytes(&second)));
    ready.use_authority().unwrap();
}

#[test]
fn freshness_lease_early_join_failure_poisons_the_runner_session() {
    let fresh = fresh_lifecycle_fixture("early-join-fault");
    fresh.fixture.adapter.lifecycle.phase.set(LifecyclePhase::Activated);
    let mut payload = lease_payload(&fresh.fixture.adapter, 1, 100, "wrong-activation");
    payload["processActivationDigest"] = "8".repeat(64).into();
    let bytes = wrap_lease(&signed_lease(&payload, fresh.fixture.adapter.roots.current_admission_signer(), &active_campaign_marker_test_admission_signer()));
    let shared = SharedBunAuthority::new(fresh.fixture.adapter);
    let (mut peer, stream) = UnixStream::pair().unwrap();
    let driver_shared = shared.clone();
    let driver = std::thread::spawn(move || drive_runner_lifecycle_events_shared(post_bootstrap_test_channel(stream), driver_shared));
    write_test_runner_frame(&mut peer, &runner_event_frame("FreshnessLeaseDelivery", "CanonicalPayload", V3Schema::FreshnessLeaseDelivery, "FreshnessLeaseDelivery", 1, &bytes)).unwrap();
    assert_eq!(driver.join().unwrap().unwrap_err().code, RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseJoinMismatch);
    assert!(shared.poisoned.load(Ordering::Acquire));
    let guard = shared.adapter.lock().unwrap();
    assert_eq!(guard.as_ref().unwrap().lifecycle.leases.pending_digest(), None);
}

#[test]
fn freshness_lease_event_activation_join_refuses_a_stale_retained_index() {
    let mut fixture = ready_fixture("stale-lease-index");
    let lease = delivery(&fixture.adapter, 1, 100, "old-activation");
    deliver(&mut fixture.adapter, &lease, &mut 1).unwrap();
    let event = operation_event(&fixture, RunnerLifecycleEventKind::ClientDeathAttested, &lease);
    let stale = std::mem::take(&mut fixture.adapter.lifecycle.leases);
    replace_activation(&mut fixture);
    // Deliberately restore an old index to isolate the activation join from the independent reset.
    fixture.adapter.lifecycle.leases = stale;
    assert_eq!(operation_rejection(&mut fixture, RunnerLifecycleEventKind::ClientDeathAttested, &event, 2), RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseNotAdmitted);
}

#[test]
fn freshness_lease_expired_replayed_evidence_is_not_a_live_admission() {
    let mut fixture = ready_fixture("expired-replayed-lease");
    let lease = delivery(&fixture.adapter, 1, 100, "replayed");
    deliver(&mut fixture.adapter, &lease, &mut 1).unwrap();
    let event = operation_event(&fixture, RunnerLifecycleEventKind::ClientDeathAttested, &lease);
    fixture.adapter.lifecycle = replay(&fixture).unwrap();
    fixture.adapter.lifecycle.phase.set(LifecyclePhase::AuthorityReady);
    fixture.clock_ticks.store(100, Ordering::SeqCst);
    assert_eq!(operation_rejection(&mut fixture, RunnerLifecycleEventKind::ClientDeathAttested, &event, 2), RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseNotAdmitted);
}

#[test]
fn freshness_lease_missing_currency_is_not_authority_cut_drift() {
    let mut fresh = fresh_lifecycle_fixture("readiness-without-lease");
    let seal = complete_recovery_seal(&mut fresh);
    let payload = canonical(&readiness_payload(&fresh, &seal));
    let ready = fresh.fixture.adapter.finish_readiness(&payload).unwrap();
    assert!(ready.context.lifecycle.leases.current.is_none());
    assert!(ready.context.lifecycle.leases.admitted.is_empty());
    assert_eq!(ready.context.lifecycle.leases.pending_digest(), None);
    ready.context.authority_cut().unwrap();
}

struct FailReadinessRevalidationClock {
    phase: LiveAuthorityLifecyclePhase,
    post_append_reads: Arc<AtomicU64>,
}

impl TrustedMonotonicClock for FailReadinessRevalidationClock {
    fn boot_id(&self) -> Result<String, WireError> {
        if matches!(self.phase.get(), LifecyclePhase::Ready | LifecyclePhase::AuthorityReady)
            && self.post_append_reads.fetch_add(1, Ordering::SeqCst) >= 1
        {
            return Err(failure("injected readiness revalidation clock failure"));
        }
        Ok("boot".into())
    }

    fn now_boottime(&self) -> Result<u64, WireError> {
        Ok(10)
    }
}

#[test]
fn readiness_revalidation_failure_after_append_never_publishes_probe_ready() {
    let mut fresh = fresh_lifecycle_fixture("readiness-publication-failure");
    let seal = complete_recovery_seal(&mut fresh);
    let payload = canonical(&readiness_payload(&fresh, &seal));
    let root = fresh.fixture.root.clone();
    let phase = fresh.fixture.adapter.lifecycle.phase.clone();
    let post_append_reads = Arc::new(AtomicU64::new(0));
    // The first post-append clock read validates the durable readiness record. The next
    // read fails context revalidation, independently of whether readiness was published early.
    fresh.fixture.adapter.clock = Box::new(FailReadinessRevalidationClock {
        phase: phase.clone(),
        post_append_reads: post_append_reads.clone(),
    });
    assert_error_contains(
        fresh.fixture.adapter.finish_readiness(&payload),
        "injected readiness revalidation clock failure",
    );
    assert_eq!(post_append_reads.load(Ordering::SeqCst), 2);
    let replay = authority_journal_replay_from_path(&root).unwrap();
    assert_eq!(replay.frames.last().unwrap().value["recordKind"], "AuthorityReadiness");
    assert_eq!(phase.reply_line(), "not-ready Ready\n");
    assert_eq!(phase.get(), LifecyclePhase::Ready);
}
