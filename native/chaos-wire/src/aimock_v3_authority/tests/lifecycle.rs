
#[test]
fn receiver_lock_precedes_authority_anchors_and_the_same_guard_survives_bootstrap() {
    let fixture = lifecycle_adapter_fixture("pre-bootstrap-receiver-lock");
    assert_eq!(
        fixture.pre_bootstrap_lock_identity,
        fixture.adapter.receiver_lock.identity(),
        "bootstrap must retain the guard acquired before authority anchors were constructed"
    );
    fixture
        .adapter
        .receiver_lock
        .assert_identity_and_locks_held()
        .expect("the pre-bootstrap receiver lock remains fully armed");
    SidecarSessionAnchorStore::under_receiver_lock(&fixture.adapter.receiver_lock)
        .expect("session-anchor storage remains available under the retained guard");

    let production = audited_authority_source!("impl ReceiverLockGuard {"; "../receiver_store.rs", "../session_anchor.rs");
    assert_eq!(
        production.matches("ReceiverLockGuard::acquire(").count(),
        1,
        "production must have one receiver-lock acquisition path"
    );
    assert_eq!(
        production
            .matches("SidecarSessionAnchorStore::under_receiver_lock(&receiver_lock)")
            .count(),
        1,
        "only the pre-bootstrap receiver-store constructor opens anchor storage"
    );
    let receiver_lock_impl = production
        .split("impl ReceiverLockGuard {")
        .nth(1)
        .and_then(|tail| tail.split("impl Drop for ReceiverLockGuard").next())
        .expect("receiver-lock implementation is present");
    assert_eq!(
        receiver_lock_impl.matches("libc::openat(").count(),
        2,
        "only acquire may open or create receiver.lock"
    );
    assert_eq!(
        receiver_lock_impl.matches("libc::fstatat(").count(),
        1,
        "live path inspection must use fstatat without opening receiver.lock"
    );

    let wiring = include_str!("../sidecar_authority.rs");
    let acquisition = wiring
        .find("PreBootstrapReceiverStore::acquire(")
        .expect("production sidecar acquires its receiver store");
    let first_anchor = wiring
        .find("read_local_provisioning_anchor_before_promotion()")
        .expect("production sidecar reads provisioning anchors");
    let runner_channel_store = wiring
        .find("} = acquire_runner_channel_inputs(")
        .expect("runner-channel acquisition receives the locked pre-bootstrap Store");
    assert!(acquisition < first_anchor);
    assert!(acquisition < runner_channel_store);
}

fn append_adapter_genesis(fixture: &mut AdapterFixture) -> StoreAppendReceipt {
    let envelope = dual_envelope(
        V3Schema::NoPriorEnrollment,
        "NoPriorEnrollment",
        "cortexkit-chaos-no-prior-enrollment/v1",
        &fixture.no_prior,
        (&fixture.runner, &fixture.runner_signing),
        (&fixture.host, &fixture.host_signing),
    );
    fixture
        .adapter
        .append_host_lifecycle_envelope(AuthorityRecordKind::NoPriorEnrollment, &envelope)
        .unwrap()
}

fn append_adapter_enrollment_with_material(
    fixture: &mut AdapterFixture,
    prior: &StoreAppendReceipt,
    material: EnrollmentPublicMaterial,
) -> EnrollmentStep {
    let mut payload = sample_artifact(V3Schema::ReceiverEnrollment, "enrollment");
    patch_lifecycle_scope(&mut payload, &fixture.admission);
    patch_lifecycle_volume(&mut payload, &fixture.initial_volume);
    patch_lifecycle_validity(&mut payload);
    payload["activeMarkerDigest"] = Value::String(fixture.active_marker_digest.clone());
    payload["receiverRole"] = Value::String("authority-sidecar".to_owned());
    payload["receiverId"] = Value::String(material.receiver_id);
    payload["receiverIncarnation"] = Value::String(material.receiver_incarnation);
    payload["enrollmentId"] = Value::String(material.enrollment_id);
    payload["receiverKeyId"] = Value::String(material.key_id);
    payload["receiverSpkiSha256"] = Value::String(material.spki_sha256);
    payload["receiverPublicKeySpkiBase64"] = Value::String(material.spki_base64);
    payload["challengeBase64"] = Value::String(BASE64.encode([0_u8; 32]));
    payload["sidecarProcess"] = fixture.sidecar_process.clone();
    payload["priorAuthorityReceipt"] = prior.to_embedded_value();
    let envelope = single_envelope(
        V3Schema::ReceiverEnrollment,
        "ReceiverEnrollment",
        "host-witness",
        "cortexkit-chaos-receiver-enrollment/v1",
        &payload,
        &fixture.host,
        &fixture.host_signing,
    );
    let receipt = fixture
        .adapter
        .append_host_lifecycle_envelope(AuthorityRecordKind::ReceiverEnrollment, &envelope)
        .unwrap();
    EnrollmentStep {
        payload,
        envelope,
        receipt,
    }
}

fn append_adapter_enrollment(
    fixture: &mut AdapterFixture,
    prior: &StoreAppendReceipt,
) -> EnrollmentStep {
    let material = fixture.adapter.begin_receiver_enrollment().unwrap();
    append_adapter_enrollment_with_material(fixture, prior, material)
}

fn enrolled_lifecycle_fixture(
    label: &str,
) -> (AdapterFixture, StoreAppendReceipt, EnrollmentStep) {
    let mut fixture = lifecycle_adapter_fixture(label);
    let genesis_receipt = append_adapter_genesis(&mut fixture);
    let enrollment = append_adapter_enrollment(&mut fixture, &genesis_receipt);
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Enrolled);
    (fixture, genesis_receipt, enrollment)
}

fn replay_payload(fixture: &AdapterFixture, enrollment: &EnrollmentStep) -> Value {
    let mut replay = sample_artifact(V3Schema::StoreReplayHeadReceipt, "replay");
    patch_lifecycle_scope(&mut replay, &fixture.admission);
    patch_lifecycle_volume(&mut replay, &fixture.initial_volume);
    patch_lifecycle_validity(&mut replay);
    copy_receiver_identity(&mut replay, &enrollment.payload);
    replay["activeMarkerDigest"] = Value::String(fixture.active_marker_digest.clone());
    replay["receiverEnrollmentDigest"] = Value::String(digest(&enrollment.envelope));
    replay["receiverEnrollmentReceipt"] = enrollment.receipt.to_embedded_value();
    replay["heldLockProof"] = fixture.no_prior["heldLockProof"].clone();
    replay["sidecarProcess"] = fixture.sidecar_process.clone();
    set_lifecycle_head_vector(&mut replay, &fixture.adapter.journals);
    replay
}

fn append_adapter_replay(
    fixture: &mut AdapterFixture,
    _enrollment: &EnrollmentStep,
) -> StoreAppendReceipt {
    fixture.adapter.mint_store_replay_head_receipt().unwrap()
}

fn adapter_volume_envelope(fixture: &AdapterFixture) -> Vec<u8> {
    let mut volume = sample_artifact(V3Schema::VolumeEnrollmentHead, "volume");
    patch_lifecycle_scope(&mut volume, &fixture.admission);
    patch_lifecycle_volume(&mut volume, &fixture.initial_volume);
    volume["activeMarkerDigest"] = Value::String(fixture.active_marker_digest.clone());
    volume["everEnrolled"] = Value::Bool(true);
    volume["sequence"] = Value::String("2".to_owned());
    volume["priorDigest"] = Value::String(fixture.initial_volume.clone());
    let prior_payload = parse_v3_artifact_for_parity(
        fixture.adapter.roots.current_volume_head_payload_bytes(),
        V3Schema::VolumeEnrollmentHead,
    )
    .unwrap();
    volume["provisioningRecordDigest"] = prior_payload["provisioningRecordDigest"].clone();
    let replay_envelope = &fixture
        .adapter
        .lifecycle
        .store_replay
        .as_ref()
        .unwrap()
        .envelope;
    let replay_payload =
        signed_lifecycle_payload(replay_envelope, V3Schema::StoreReplayHeadReceipt).unwrap();
    copy_lifecycle_head_vector(&mut volume, &replay_payload);
    set_lifecycle_head_vector(&mut volume, &fixture.adapter.journals);
    single_envelope(
        V3Schema::VolumeEnrollmentHead,
        "VolumeEnrollmentHead",
        "runner",
        "cortexkit-chaos-volume-enrollment-head/v1",
        &volume,
        &fixture.runner,
        &fixture.runner_signing,
    )
}

fn append_adapter_volume(fixture: &mut AdapterFixture) -> (Vec<u8>, StoreAppendReceipt) {
    let envelope = adapter_volume_envelope(fixture);
    let receipt = fixture
        .adapter
        .append_host_lifecycle_envelope(
            AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged,
            &envelope,
        )
        .unwrap();
    (envelope, receipt)
}

fn adapter_activation_envelope(
    fixture: &AdapterFixture,
    enrollment: &EnrollmentStep,
    volume_envelope: &[u8],
    volume_receipt: &StoreAppendReceipt,
) -> Vec<u8> {
    let replay_envelope = fixture
        .adapter
        .lifecycle
        .store_replay
        .as_ref()
        .unwrap()
        .envelope
        .clone();
    let replay_payload =
        signed_lifecycle_payload(&replay_envelope, V3Schema::StoreReplayHeadReceipt).unwrap();
    let volume_payload_bytes =
        signed_lifecycle_payload_bytes(volume_envelope, V3Schema::VolumeEnrollmentHead)
            .unwrap();
    let current_volume = digest(&volume_payload_bytes);
    let mut replay_attestation =
        sample_artifact(V3Schema::StoreReplayHeadAttestation, "replay-attestation");
    patch_lifecycle_scope(&mut replay_attestation, &fixture.admission);
    patch_lifecycle_volume(&mut replay_attestation, &fixture.initial_volume);
    patch_lifecycle_validity(&mut replay_attestation);
    replay_attestation["activeMarkerDigest"] =
        Value::String(fixture.active_marker_digest.clone());
    set_canonical_test_bytes(
        &mut replay_attestation["storeReplayHeadReceiptEnvelopeBytes"],
        &replay_envelope,
    );
    replay_attestation["storeReplayHeadReceiptDigest"] =
        Value::String(digest(&replay_envelope));
    replay_attestation["storeMountIdentity"] = fixture.no_prior["storeMountIdentity"].clone();
    replay_attestation["sidecarProcess"] = fixture.sidecar_process.clone();
    copy_lifecycle_head_vector(&mut replay_attestation, &replay_payload);
    let replay_attestation_envelope = single_envelope(
        V3Schema::StoreReplayHeadAttestation,
        "StoreReplayHeadAttestation",
        "host-witness",
        "cortexkit-chaos-aimock-store-replay-head-attestation/v1",
        &replay_attestation,
        &fixture.host,
        &fixture.host_signing,
    );

    let mut activation = sample_artifact(V3Schema::ProcessActivation, "activation");
    patch_lifecycle_scope(&mut activation, &fixture.admission);
    patch_lifecycle_volume(&mut activation, &current_volume);
    patch_lifecycle_validity(&mut activation);
    copy_receiver_identity(&mut activation, &enrollment.payload);
    activation["activeMarkerDigest"] = Value::String(fixture.active_marker_digest.clone());
    activation["receiverEnrollmentDigest"] = Value::String(digest(&enrollment.envelope));
    activation["receiverEnrollmentReceipt"] = enrollment.receipt.to_embedded_value();
    activation["challengeBase64"] = Value::String(BASE64.encode([0_u8; 32]));
    activation["sidecarProcess"] = fixture.sidecar_process.clone();
    set_canonical_test_bytes(
        &mut activation["signedVolumeHeadEnvelopeBytes"],
        volume_envelope,
    );
    activation["signedVolumeHeadEnvelopeSha256"] = Value::String(digest(volume_envelope));
    activation["volumeHeadAcknowledgementReceipt"] = volume_receipt.to_embedded_value();
    set_canonical_test_bytes(
        &mut activation["storeReplayHeadReceiptEnvelopeBytes"],
        &replay_envelope,
    );
    activation["storeReplayHeadReceiptDigest"] = Value::String(digest(&replay_envelope));
    set_canonical_test_bytes(
        &mut activation["storeReplayHeadAttestationEnvelopeBytes"],
        &replay_attestation_envelope,
    );
    activation["storeReplayHeadAttestationDigest"] =
        Value::String(digest(&replay_attestation_envelope));
    activation["eadAdmission"] = fixture.ead_admission.clone();
    activation["currentFreshnessHeadDigest"] = Value::String(ZERO_SHA256.to_owned());
    activation["priorAuthorityReceipt"] = volume_receipt.to_embedded_value();
    single_envelope(
        V3Schema::ProcessActivation,
        "ProcessActivation",
        "host-witness",
        "cortexkit-chaos-process-activation/v1",
        &activation,
        &fixture.host,
        &fixture.host_signing,
    )
}

fn append_adapter_activation(
    fixture: &mut AdapterFixture,
    enrollment: &EnrollmentStep,
    volume_envelope: &[u8],
    volume_receipt: &StoreAppendReceipt,
) -> (Vec<u8>, StoreAppendReceipt) {
    let envelope =
        adapter_activation_envelope(fixture, enrollment, volume_envelope, volume_receipt);
    let receipt = fixture
        .adapter
        .append_host_lifecycle_envelope(AuthorityRecordKind::ProcessActivation, &envelope)
        .unwrap();
    (envelope, receipt)
}

struct FreshnessHeadMaterial {
    admission: String,
    active_marker_digest: String,
    ead_admission: Value,
    host: TrustedBootstrapKey,
    host_signing: SigningKey,
}

fn freshness_head_material(fixture: &AdapterFixture) -> FreshnessHeadMaterial {
    FreshnessHeadMaterial {
        admission: fixture.admission.clone(),
        active_marker_digest: fixture.active_marker_digest.clone(),
        ead_admission: fixture.ead_admission.clone(),
        host: fixture.host.clone(),
        host_signing: fixture.host_signing.clone(),
    }
}

fn freshness_envelope_with_window(
    material: &FreshnessHeadMaterial,
    enrollment: &EnrollmentStep,
    activation_envelope: &[u8],
    activation_receipt: &StoreAppendReceipt,
    prior_head: Option<&[u8]>,
    prior_authority_receipt: Value,
    expires_at: &str,
) -> Vec<u8> {
    let activation_payload =
        signed_lifecycle_payload(activation_envelope, V3Schema::ProcessActivation).unwrap();
    let (sequence, prior_digest) = match prior_head {
        Some(prior_envelope) => {
            let prior_payload =
                signed_lifecycle_payload(prior_envelope, V3Schema::FreshnessHead).unwrap();
            let prior_sequence = canonical_decimal(
                text(&prior_payload, "sequence").unwrap(),
                "freshness sequence",
            )
            .unwrap();
            (prior_sequence + 1, digest(prior_envelope))
        }
        None => (1, ZERO_SHA256.to_owned()),
    };
    let mut freshness = sample_artifact(V3Schema::FreshnessHead, "freshness");
    patch_lifecycle_scope(&mut freshness, &material.admission);
    patch_lifecycle_volume(
        &mut freshness,
        text(&activation_payload, "volumeEnrollmentHeadDigest").unwrap(),
    );
    patch_lifecycle_validity(&mut freshness);
    freshness["expiresAt"] = Value::String(expires_at.to_owned());
    copy_receiver_identity(&mut freshness, &enrollment.payload);
    freshness["activeMarkerDigest"] = Value::String(material.active_marker_digest.clone());
    freshness["receiverEnrollmentDigest"] = Value::String(digest(&enrollment.envelope));
    freshness["processActivationDigest"] = Value::String(digest(activation_envelope));
    freshness["processActivationReceipt"] = activation_receipt.to_embedded_value();
    freshness["eadAdmission"] = material.ead_admission.clone();
    freshness["sequence"] = Value::String(sequence.to_string());
    freshness["priorFreshnessHeadDigest"] = Value::String(prior_digest);
    freshness["priorAuthorityReceipt"] = prior_authority_receipt;
    single_envelope(
        V3Schema::FreshnessHead,
        "FreshnessHead",
        "host-witness",
        "cortexkit-chaos-freshness-head/v1",
        &freshness,
        &material.host,
        &material.host_signing,
    )
}

fn adapter_freshness_envelope(
    fixture: &AdapterFixture,
    enrollment: &EnrollmentStep,
    activation_envelope: &[u8],
    activation_receipt: &StoreAppendReceipt,
) -> Vec<u8> {
    freshness_envelope_with_window(
        &freshness_head_material(fixture),
        enrollment,
        activation_envelope,
        activation_receipt,
        fixture
            .adapter
            .lifecycle
            .freshness
            .as_ref()
            .map(|head| head.0.as_slice()),
        fixture.adapter.current_authority_receipt_value().unwrap(),
        "100",
    )
}

fn append_adapter_freshness(
    fixture: &mut AdapterFixture,
    enrollment: &EnrollmentStep,
    activation_envelope: &[u8],
    activation_receipt: &StoreAppendReceipt,
) -> StoreAppendReceipt {
    let envelope = adapter_freshness_envelope(
        fixture,
        enrollment,
        activation_envelope,
        activation_receipt,
    );
    fixture
        .adapter
        .append_host_lifecycle_envelope(AuthorityRecordKind::FreshnessHead, &envelope)
        .unwrap()
}

fn assert_illegal_lifecycle_kind(
    fixture: &mut AdapterFixture,
    kind: AuthorityRecordKind,
    seed: &str,
) {
    assert_error_contains(
        fixture.adapter.append_wrapped(kind, seed.as_bytes()),
        "authority lifecycle record order is illegal",
    );
}

struct FreshLifecycleFixture {
    fixture: AdapterFixture,
    no_prior_envelope: Vec<u8>,
    no_prior_receipt: StoreAppendReceipt,
    enrollment: EnrollmentStep,
    volume_envelope: Vec<u8>,
    volume_receipt: StoreAppendReceipt,
    activation_envelope: Vec<u8>,
    activation_receipt: StoreAppendReceipt,
    freshness_envelope: Vec<u8>,
    freshness_receipt: StoreAppendReceipt,
}

fn fresh_lifecycle_fixture(label: &str) -> FreshLifecycleFixture {
    let mut fixture = lifecycle_adapter_fixture(label);
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Empty);

    let no_prior_envelope = dual_envelope(
        V3Schema::NoPriorEnrollment,
        "NoPriorEnrollment",
        "cortexkit-chaos-no-prior-enrollment/v1",
        &fixture.no_prior,
        (&fixture.runner, &fixture.runner_signing),
        (&fixture.host, &fixture.host_signing),
    );
    let no_prior_receipt = fixture
        .adapter
        .append_host_lifecycle_envelope(
            AuthorityRecordKind::NoPriorEnrollment,
            &no_prior_envelope,
        )
        .unwrap();
    assert_eq!(
        fixture.adapter.lifecycle.phase,
        LifecyclePhase::GenesisProof
    );

    let enrollment = append_adapter_enrollment(&mut fixture, &no_prior_receipt);
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Enrolled);

    append_adapter_replay(&mut fixture, &enrollment);
    assert_eq!(
        fixture.adapter.lifecycle.phase,
        LifecyclePhase::ReplayAttested
    );

    let (volume_envelope, volume_receipt) = append_adapter_volume(&mut fixture);
    assert_eq!(
        fixture.adapter.lifecycle.phase,
        LifecyclePhase::VolumeAcknowledged
    );

    let (activation_envelope, activation_receipt) =
        append_adapter_activation(&mut fixture, &enrollment, &volume_envelope, &volume_receipt);
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Activated);

    let freshness_receipt = append_adapter_freshness(
        &mut fixture,
        &enrollment,
        &activation_envelope,
        &activation_receipt,
    );
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Fresh);
    let freshness_envelope = fixture
        .adapter
        .lifecycle
        .freshness
        .as_ref()
        .unwrap()
        .0
        .clone();

    FreshLifecycleFixture {
        fixture,
        no_prior_envelope,
        no_prior_receipt,
        enrollment,
        volume_envelope,
        volume_receipt,
        activation_envelope,
        activation_receipt,
        freshness_envelope,
        freshness_receipt,
    }
}

struct RevokedLifecycleFixture {
    fixture: AdapterFixture,
    enrollment: EnrollmentStep,
    activation_envelope: Vec<u8>,
    activation_receipt: StoreAppendReceipt,
    revocation_envelope: Vec<u8>,
    revocation_receipt: StoreAppendReceipt,
}

fn revoked_lifecycle_fixture(label: &str) -> RevokedLifecycleFixture {
    let FreshLifecycleFixture {
        mut fixture,
        enrollment,
        activation_envelope,
        activation_receipt,
        freshness_receipt,
        ..
    } = fresh_lifecycle_fixture(label);
    let mut revocation = sample_artifact(V3Schema::Revocation, "supersession-revocation");
    patch_lifecycle_scope(&mut revocation, &fixture.admission);
    patch_lifecycle_volume(&mut revocation, &fixture.initial_volume);
    patch_lifecycle_validity(&mut revocation);
    revocation["activeMarkerDigest"] = Value::String(fixture.active_marker_digest.clone());
    copy_receiver_identity(&mut revocation, &enrollment.payload);
    revocation["receiverEnrollmentDigest"] = Value::String(digest(&enrollment.envelope));
    revocation["processActivationDigest"] = Value::String(digest(&activation_envelope));
    revocation["processActivationReceipt"] = activation_receipt.to_embedded_value();
    revocation["reason"] = Value::String("ReplacementRequired".to_owned());
    revocation["sequence"] = Value::String("1".to_owned());
    revocation["priorRevocationDigest"] = Value::String(ZERO_SHA256.to_owned());
    revocation["quiescenceEvidence"]["processActivationDigest"] =
        revocation["processActivationDigest"].clone();
    revocation["quiescenceEvidence"]["revocationReason"] = revocation["reason"].clone();
    let mut quiescence_preimage = revocation["quiescenceEvidence"].clone();
    quiescence_preimage
        .as_object_mut()
        .unwrap()
        .remove("quiescenceEvidenceSha256");
    revocation["quiescenceEvidence"]["quiescenceEvidenceSha256"] = Value::String(
        domain_digest(
            "cortexkit-chaos-aimock-quiescence-evidence/v1",
            &quiescence_preimage,
        )
        .unwrap(),
    );
    revocation["finalAdmissionHeadDigest"] = Value::String(fixture.admission.clone());
    revocation["priorAuthorityReceipt"] = freshness_receipt.to_embedded_value();
    let revocation_envelope = dual_envelope(
        V3Schema::Revocation,
        "Revocation",
        "cortexkit-chaos-aimock-revocation/v1",
        &revocation,
        (&fixture.runner, &fixture.runner_signing),
        (&fixture.host, &fixture.host_signing),
    );
    let revocation_receipt = fixture
        .adapter
        .append_host_lifecycle_envelope(AuthorityRecordKind::Revocation, &revocation_envelope)
        .unwrap();
    fixture.adapter.lifecycle = replay_authority_lifecycle(
        fixture
            .adapter
            .journals
            .replay(AUTHORITY_JOURNAL_ID)
            .unwrap(),
        &fixture.adapter.roots,
        LiveAuthorityLifecyclePhase::new(LifecyclePhase::Empty),
    )
    .unwrap();
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Revoked);

    RevokedLifecycleFixture {
        fixture,
        enrollment,
        activation_envelope,
        activation_receipt,
        revocation_envelope,
        revocation_receipt,
    }
}

fn receiver_supersession_envelope(
    revoked: &RevokedLifecycleFixture,
    ead_admission: Value,
    seed: &str,
) -> Vec<u8> {
    let mut supersession = sample_artifact(V3Schema::ReceiverSupersession, seed);
    let fixture = &revoked.fixture;
    let activation =
        signed_lifecycle_payload(&revoked.activation_envelope, V3Schema::ProcessActivation)
            .unwrap();
    let (_, replayed_revocation_receipt, replayed_revocation) = fixture
        .adapter
        .lifecycle
        .revocation
        .as_ref()
        .expect("the revoked fixture retains its replayed revocation");
    assert_eq!(replayed_revocation_receipt, &revoked.revocation_receipt);

    patch_lifecycle_scope(&mut supersession, &fixture.admission);
    patch_lifecycle_volume(&mut supersession, &fixture.initial_volume);
    patch_lifecycle_validity(&mut supersession);
    supersession["activeMarkerDigest"] = Value::String(fixture.active_marker_digest.clone());
    supersession["oldReceiverEnrollmentDigest"] =
        Value::String(digest(&revoked.enrollment.envelope));
    supersession["oldReceiverEnrollmentReceipt"] =
        revoked.enrollment.receipt.to_embedded_value();
    supersession["oldProcessActivationDigest"] =
        Value::String(digest(&revoked.activation_envelope));
    supersession["oldProcessActivationReceipt"] =
        revoked.activation_receipt.to_embedded_value();
    set_canonical_test_bytes(
        &mut supersession["oldRevocationEnvelopeBytes"],
        &revoked.revocation_envelope,
    );
    supersession["oldRevocationDigest"] = Value::String(digest(&revoked.revocation_envelope));
    supersession["oldRevocationReceipt"] = revoked.revocation_receipt.to_embedded_value();
    supersession["finalOldAuthorityHead"] = revoked.revocation_receipt.to_embedded_value();
    supersession["finalOldAdmissionHeadDigest"] =
        replayed_revocation["finalAdmissionHeadDigest"].clone();
    supersession["oldBunProcess"] = activation["bunProcess"].clone();
    supersession["oldSidecarProcess"] = activation["sidecarProcess"].clone();
    supersession["oldBunDeath"]["process"] = supersession["oldBunProcess"].clone();
    supersession["oldSidecarDeath"]["process"] = supersession["oldSidecarProcess"].clone();
    supersession["receiverLockRelease"]["oldOwnerProcess"] =
        supersession["oldSidecarProcess"].clone();
    supersession["receiverLockRelease"]["lockDevice"] =
        fixture.adapter.hardening.held_receiver_lock_evidence["lockDevice"].clone();
    supersession["receiverLockRelease"]["lockInode"] =
        fixture.adapter.hardening.held_receiver_lock_evidence["lockInode"].clone();
    supersession["newSidecarProcess"] = fixture.adapter.hardening.sidecar_process.clone();
    supersession["newConnectionChallengeBase64"] = Value::String(BASE64.encode([0_u8; 32]));
    supersession["eadAdmission"] = ead_admission;
    supersession["priorAuthorityReceipt"] = revoked.revocation_receipt.to_embedded_value();

    dual_envelope(
        V3Schema::ReceiverSupersession,
        "ReceiverSupersession",
        "cortexkit-chaos-aimock-receiver-supersession/v1",
        &supersession,
        (&fixture.runner, &fixture.runner_signing),
        (&fixture.host, &fixture.host_signing),
    )
}

fn bound_artifact(
    kind: &str,
    schema: V3Schema,
    bytes: &[u8],
    receipt: &StoreAppendReceipt,
) -> Value {
    json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": "BoundSignedArtifact",
        "artifactKind": kind,
        "artifactSchemaVersion": schema.version(),
        "exactBytes": canonical_bytes_value(bytes),
        "artifactSha256": digest(bytes),
        "storeReceipt": receipt.to_embedded_value(),
    })
}

fn prerequisite(tag: &str, volume_digest: &str, fields: Map<String, Value>) -> Value {
    let mut value = Map::from_iter([
        (
            "schemaVersion".to_owned(),
            Value::String("chaos.aimock-recovery-nested/v1".to_owned()),
        ),
        ("tag".to_owned(), Value::String(tag.to_owned())),
        ("prerequisiteKind".to_owned(), Value::String(tag.to_owned())),
        ("volumeGeneration".to_owned(), Value::String("1".to_owned())),
        (
            "volumeEnrollmentHeadDigest".to_owned(),
            Value::String(volume_digest.to_owned()),
        ),
    ]);
    value.extend(fields);
    Value::Object(value)
}

fn genesis_prerequisites(fresh: &FreshLifecycleFixture) -> Vec<(Value, StoreAppendReceipt)> {
    let current_volume = fresh
        .fixture
        .adapter
        .roots
        .volume_enrollment_head_digest()
        .to_owned();
    vec![
        (
            prerequisite(
                "SignedVolumeHeadAcknowledgement",
                &current_volume,
                Map::from_iter([
                    (
                        "signedVolumeHeadBytes".to_owned(),
                        canonical_bytes_value(&fresh.volume_envelope),
                    ),
                    (
                        "signedVolumeHeadSha256".to_owned(),
                        Value::String(digest(&fresh.volume_envelope)),
                    ),
                    (
                        "authorityReceipt".to_owned(),
                        fresh.volume_receipt.to_embedded_value(),
                    ),
                ]),
            ),
            fresh.volume_receipt.clone(),
        ),
        (
            prerequisite(
                "NoPriorEnrollmentProof",
                &current_volume,
                Map::from_iter([
                    (
                        "exactProofBytes".to_owned(),
                        canonical_bytes_value(&fresh.no_prior_envelope),
                    ),
                    (
                        "proofSha256".to_owned(),
                        Value::String(digest(&fresh.no_prior_envelope)),
                    ),
                    (
                        "authorityReceipt".to_owned(),
                        fresh.no_prior_receipt.to_embedded_value(),
                    ),
                ]),
            ),
            fresh.no_prior_receipt.clone(),
        ),
        (
            prerequisite(
                "NewReceiverEnrollment",
                &current_volume,
                Map::from_iter([(
                    "enrollment".to_owned(),
                    bound_artifact(
                        "ReceiverEnrollment",
                        V3Schema::ReceiverEnrollment,
                        &fresh.enrollment.envelope,
                        &fresh.enrollment.receipt,
                    ),
                )]),
            ),
            fresh.enrollment.receipt.clone(),
        ),
        (
            prerequisite(
                "NewProcessActivation",
                &current_volume,
                Map::from_iter([(
                    "activation".to_owned(),
                    bound_artifact(
                        "ProcessActivation",
                        V3Schema::ProcessActivation,
                        &fresh.activation_envelope,
                        &fresh.activation_receipt,
                    ),
                )]),
            ),
            fresh.activation_receipt.clone(),
        ),
        (
            prerequisite(
                "CurrentFreshnessHead",
                &current_volume,
                Map::from_iter([(
                    "freshness".to_owned(),
                    bound_artifact(
                        "FreshnessHead",
                        V3Schema::FreshnessHead,
                        &fresh.freshness_envelope,
                        &fresh.freshness_receipt,
                    ),
                )]),
            ),
            fresh.freshness_receipt.clone(),
        ),
        (
            prerequisite(
                "CurrentAdmissionHead",
                &current_volume,
                Map::from_iter([
                    ("admission".to_owned(), fresh.fixture.ead_admission.clone()),
                    (
                        "acknowledgementRecordKind".to_owned(),
                        Value::String("FreshnessHead".to_owned()),
                    ),
                    (
                        "authorityAcknowledgementReceipt".to_owned(),
                        fresh.freshness_receipt.to_embedded_value(),
                    ),
                ]),
            ),
            fresh.freshness_receipt.clone(),
        ),
        (
            prerequisite(
                "CurrentVolumeEnrollment",
                &current_volume,
                Map::from_iter([
                    (
                        "signedVolumeHeadBytes".to_owned(),
                        canonical_bytes_value(&fresh.volume_envelope),
                    ),
                    (
                        "signedVolumeHeadSha256".to_owned(),
                        Value::String(digest(&fresh.volume_envelope)),
                    ),
                    (
                        "authorityAcknowledgementReceipt".to_owned(),
                        fresh.volume_receipt.to_embedded_value(),
                    ),
                ]),
            ),
            fresh.volume_receipt.clone(),
        ),
    ]
}

fn recovery_for_prerequisites(
    prerequisites: &[(Value, StoreAppendReceipt)],
    plan_receipt: StoreAppendReceipt,
) -> RecoveryExecution {
    let repairs = prerequisites
        .iter()
        .enumerate()
        .map(|(index, (prerequisite, _))| PlannedRepair {
            repair_id: format!("{:064x}", index + 1),
            kind: "ReconcileAuthorityPrerequisite".to_owned(),
            element: json!({
                "targetIdentity": {
                    "prerequisite": prerequisite,
                },
            }),
            dependency: None,
        })
        .collect::<Vec<_>>();
    RecoveryExecution {
        plan: RecoveryPlan {
            bytes: Vec::new(),
            value: json!({"planId": "test-plan"}),
            repairs,
        },
        plan_receipt,
        next_repair: 0,
        completed_effect_receipts: BTreeMap::new(),
        completion_receipts: Vec::new(),
        completion_entries: Vec::new(),
        inventories: BTreeMap::new(),
        poisoned: false,
    }
}

struct PrerequisiteFixture {
    fresh: FreshLifecycleFixture,
    entries: Value,
    recovery: RecoveryExecution,
}

fn prerequisite_fixture(label: &str) -> PrerequisiteFixture {
    let fresh = fresh_lifecycle_fixture(label);
    let prerequisites = genesis_prerequisites(&fresh);
    let entries = Value::Array(
        prerequisites
            .iter()
            .map(|(prerequisite, receipt)| {
                json!({
                    "prerequisite": prerequisite,
                    "authorityReceipt": receipt.to_embedded_value(),
                    "evidenceReceipt": null,
                    "disposition": "VerifiedExistingExact",
                })
            })
            .collect(),
    );
    let recovery = recovery_for_prerequisites(&prerequisites, fresh.freshness_receipt.clone());
    PrerequisiteFixture {
        fresh,
        entries,
        recovery,
    }
}

fn verify_prerequisite_fixture(fixture: &PrerequisiteFixture) -> Result<(), WireError> {
    verify_seal_prerequisites(
        &fixture.entries,
        &fixture.recovery,
        Some(AuthorityRecordKind::NoPriorEnrollment),
        &fixture.fresh.fixture.adapter.journals,
        &fixture.fresh.fixture.adapter.lifecycle,
        &fixture.fresh.fixture.adapter.roots,
    )
}

fn append_unchecked_test_frame(
    journals: &mut StoreJournals,
    journal_id: &'static str,
    value: Value,
    schema: V3Schema,
) -> StoreAppendReceipt {
    let payload = canonical(&value);
    let receipt = journals
        .journal_mut(journal_id)
        .unwrap()
        .append_and_sync(&payload)
        .unwrap();
    journals
        .replay
        .get_mut(journal_id)
        .unwrap()
        .frames
        .push(ObservedFrame {
            payload,
            value,
            schema,
            receipt: receipt.clone(),
        });
    receipt
}

fn live_journal_head(journals: &StoreJournals, journal_id: &str) -> Value {
    let receipt = journals.replay(journal_id).unwrap().latest_receipt();
    let journal = match journal_id {
        AUTHORITY_JOURNAL_ID => &journals.authority,
        EPISODE_JOURNAL_ID => &journals.episodes,
        COMMAND_JOURNAL_ID => &journals.commands,
        AUDIT_JOURNAL_ID => &journals.audit,
        _ => panic!("fixed journal"),
    };
    let (device, inode) = journal.descriptor_identity();
    json!({
        "schemaVersion": "chaos.aimock-journal-head-binding/v1",
        "tag": "JournalHeadBinding",
        "journalId": journal_id,
        "fileIdentity": {"device": device, "inode": inode},
        "sequence": receipt.map_or("0", StoreAppendReceipt::sequence),
        "endOffset": receipt.map_or("0", StoreAppendReceipt::end_offset),
        "headDigest": receipt.map_or(ZERO_SHA256, StoreAppendReceipt::head_digest),
    })
}

fn complete_recovery_seal(fresh: &mut FreshLifecycleFixture) -> StoreAppendReceipt {
    let prerequisites = genesis_prerequisites(fresh);
    let plan_receipt = append_unchecked_test_frame(
        &mut fresh.fixture.adapter.journals,
        AUDIT_JOURNAL_ID,
        json!({
            "schemaVersion": V3Schema::RecoveryPlan.version(),
            "testRecord": "recovery-plan",
        }),
        V3Schema::RecoveryPlan,
    );
    let mut recovery = recovery_for_prerequisites(&prerequisites, plan_receipt.clone());
    recovery.next_repair = recovery.plan.repairs.len();
    recovery.completion_entries = recovery
        .plan
        .repairs
        .iter()
        .map(|repair| json!({"repairId": repair.repair_id}))
        .collect();
    for category in [
        "ImmutableBundles",
        "IngressBodies",
        "HandlerClosures",
        "EpisodeBoundaries",
    ] {
        let inventory = json!({
            "schemaVersion": V3Schema::RecoveryInventory.version(),
            "category": category,
            "items": [],
        });
        let receipt = append_unchecked_test_frame(
            &mut fresh.fixture.adapter.journals,
            AUDIT_JOURNAL_ID,
            inventory.clone(),
            V3Schema::RecoveryInventory,
        );
        recovery
            .inventories
            .insert(category.to_owned(), (receipt, inventory));
    }
    assert!(recovery.is_complete());
    fresh.fixture.adapter.recovery = Some(recovery);

    let recovery = fresh.fixture.adapter.recovery.as_ref().unwrap();
    let completion_vector = Value::Array(recovery.completion_entries.clone());
    let prerequisite_vector = prerequisites
        .iter()
        .map(|(prerequisite, receipt)| {
            json!({
                "schemaVersion": "chaos.aimock-recovery-nested/v1",
                "tag": "AuthorityPrerequisiteVectorEntry",
                "prerequisite": prerequisite,
                "authorityReceipt": receipt.to_embedded_value(),
                "evidenceReceipt": null,
                "disposition": "VerifiedExistingExact",
            })
        })
        .collect::<Vec<_>>();
    let mut seal = sample_artifact(V3Schema::SafePrefixRecoveryCompleted, "complete-seal");
    seal["campaignId"] = Value::String(fresh.fixture.adapter.roots.campaign_id().to_owned());
    seal["pvcUid"] = Value::String(fresh.fixture.adapter.roots.pvc_uid().to_owned());
    seal["volumeHandle"] =
        Value::String(fresh.fixture.adapter.roots.volume_handle().to_owned());
    seal["volumeGeneration"] =
        Value::String(fresh.fixture.adapter.roots.volume_generation().to_string());
    seal["volumeEnrollmentHeadDigest"] = Value::String(
        fresh
            .fixture
            .adapter
            .roots
            .volume_enrollment_head_digest()
            .to_owned(),
    );
    seal["oldReceiverEnrollmentDigest"] = Value::Null;
    seal["oldProcessActivationDigest"] = Value::Null;
    seal["newReceiverEnrollmentDigest"] = Value::String(digest(&fresh.enrollment.envelope));
    seal["newProcessActivationDigest"] = Value::String(digest(&fresh.activation_envelope));
    seal["priorAuthorityReceipt"] = fresh.freshness_receipt.to_embedded_value();
    seal["finalEpisodesHead"] =
        live_journal_head(&fresh.fixture.adapter.journals, EPISODE_JOURNAL_ID);
    seal["finalCommandsHead"] =
        live_journal_head(&fresh.fixture.adapter.journals, COMMAND_JOURNAL_ID);
    seal["finalAuditReceipt"] = fresh
        .fixture
        .adapter
        .journals
        .replay(AUDIT_JOURNAL_ID)
        .unwrap()
        .latest_receipt()
        .unwrap()
        .to_embedded_value();
    seal["recoveryPlanReceipt"] = plan_receipt.to_embedded_value();
    seal["orderedRepairCompletionVectorDigest"] = Value::String(
        domain_digest(
            "cortexkit-chaos-aimock-repair-completion-vector/v1",
            &completion_vector,
        )
        .unwrap(),
    );
    seal["orderedRepairCompletionCount"] =
        Value::String(recovery.completion_entries.len().to_string());
    seal["immutableBundlesInventoryReceipt"] = recovery.inventories["ImmutableBundles"]
        .0
        .to_embedded_value();
    seal["ingressBodiesInventoryReceipt"] =
        recovery.inventories["IngressBodies"].0.to_embedded_value();
    seal["handlerClosuresInventoryReceipt"] = recovery.inventories["HandlerClosures"]
        .0
        .to_embedded_value();
    seal["episodeBoundariesInventoryReceipt"] = recovery.inventories["EpisodeBoundaries"]
        .0
        .to_embedded_value();
    seal["authorityPrerequisiteVector"] = Value::Array(prerequisite_vector);
    seal["terminalSummary"] = Value::Array(Vec::new());
    seal["handlerSummary"] = Value::Array(Vec::new());
    seal["episodeBoundarySummary"] = Value::Array(Vec::new());
    seal["pendingRepairCount"] = Value::String("0".to_owned());
    seal["noPendingRepairs"] = Value::Bool(true);
    let receipt = fresh
        .fixture
        .adapter
        .append_recovery_seal(&canonical(&seal))
        .unwrap();
    assert_eq!(
        fresh.fixture.adapter.lifecycle.phase,
        LifecyclePhase::RecoverySealed
    );
    receipt
}

fn readiness_payload(
    fresh: &FreshLifecycleFixture,
    seal_receipt: &StoreAppendReceipt,
) -> Value {
    let mut readiness = sample_artifact(V3Schema::AuthorityReadiness, "readiness");
    patch_lifecycle_scope(&mut readiness, &fresh.fixture.admission);
    patch_lifecycle_volume(
        &mut readiness,
        fresh.fixture.adapter.roots.volume_enrollment_head_digest(),
    );
    patch_lifecycle_validity(&mut readiness);
    copy_receiver_identity(&mut readiness, &fresh.enrollment.payload);
    readiness["activeMarkerDigest"] = Value::String(fresh.fixture.active_marker_digest.clone());
    readiness["receiverEnrollmentDigest"] = Value::String(digest(&fresh.enrollment.envelope));
    readiness["receiverEnrollmentReceipt"] = fresh.enrollment.receipt.to_embedded_value();
    readiness["processActivationDigest"] = Value::String(digest(&fresh.activation_envelope));
    readiness["processActivationReceipt"] = fresh.activation_receipt.to_embedded_value();
    readiness["currentFreshnessHeadDigest"] = Value::String(digest(&fresh.freshness_envelope));
    readiness["currentFreshnessHeadReceipt"] = fresh.freshness_receipt.to_embedded_value();
    readiness["eadAdmission"] = fresh.fixture.ead_admission.clone();
    set_canonical_test_bytes(
        &mut readiness["signedVolumeHeadEnvelopeBytes"],
        &fresh.volume_envelope,
    );
    readiness["signedVolumeHeadEnvelopeSha256"] = Value::String(digest(&fresh.volume_envelope));
    readiness["recoverySealReceipt"] = seal_receipt.to_embedded_value();
    readiness["priorAuthorityReceipt"] = seal_receipt.to_embedded_value();
    readiness["ready"] = Value::Bool(true);
    set_lifecycle_head_vector(&mut readiness, &fresh.fixture.adapter.journals);
    readiness
}

struct SummaryFixture {
    fixture: AdapterFixture,
    recovery: RecoveryExecution,
    seal: Value,
}

fn summary_fixture(label: &str) -> SummaryFixture {
    let mut fixture = lifecycle_adapter_fixture(label);
    let terminal_receipt = append_unchecked_test_frame(
        &mut fixture.adapter.journals,
        EPISODE_JOURNAL_ID,
        json!({
            "resultingState": "Delivered",
            "terminalCause": "ResponseFlushed",
        }),
        V3Schema::ReceiverAttestation,
    );
    let inventory_receipt = terminal_receipt.clone();
    let plan_receipt = terminal_receipt.clone();
    let handler_item = json!({
        "actionId": "action",
        "episode": 1,
        "attempt": 1,
        "handlerId": "handler",
        "handlerIncarnationId": "incarnation",
        "sourceKind": "HandlerClosed",
        "proofSha256": "1".repeat(64),
        "terminalReceipt": terminal_receipt.to_embedded_value(),
        "auditReceipt": terminal_receipt.to_embedded_value(),
    });
    let closure_receipts = Value::Array(vec![terminal_receipt.to_embedded_value()]);
    let boundary_item = json!({
        "actionId": "action",
        "episode": 1,
        "terminalReceipt": terminal_receipt.to_embedded_value(),
        "closureReceiptVector": closure_receipts,
        "closureReceiptVectorDigest": "2".repeat(64),
        "closureReceiptCount": "1",
        "boundaryReceipt": terminal_receipt.to_embedded_value(),
        "retainedSummarySha256": "3".repeat(64),
    });
    let mut recovery = recovery_for_prerequisites(&[], plan_receipt);
    recovery.inventories.insert(
        "HandlerClosures".to_owned(),
        (
            inventory_receipt.clone(),
            json!({"items": [handler_item.clone()]}),
        ),
    );
    recovery.inventories.insert(
        "EpisodeBoundaries".to_owned(),
        (inventory_receipt, json!({"items": [boundary_item.clone()]})),
    );
    let seal = json!({
        "handlerSummary": [{
            "actionId": handler_item["actionId"],
            "episode": handler_item["episode"],
            "attempt": handler_item["attempt"],
            "handlerId": handler_item["handlerId"],
            "handlerIncarnationId": handler_item["handlerIncarnationId"],
            "sourceKind": handler_item["sourceKind"],
            "proofSha256": handler_item["proofSha256"],
            "terminalReceipt": handler_item["terminalReceipt"],
            "closureOrDeathReceipt": handler_item["auditReceipt"],
        }],
        "episodeBoundarySummary": [{
            "actionId": boundary_item["actionId"],
            "episode": boundary_item["episode"],
            "terminalReceipt": boundary_item["terminalReceipt"],
            "coveredClosureReceipts": boundary_item["closureReceiptVector"],
            "coveredClosureVectorDigest": boundary_item["closureReceiptVectorDigest"],
            "coveredClosureCount": boundary_item["closureReceiptCount"],
            "boundaryReceipt": boundary_item["boundaryReceipt"],
            "retainedSummarySha256": boundary_item["retainedSummarySha256"],
        }],
        "terminalSummary": [{
            "actionId": boundary_item["actionId"],
            "episode": boundary_item["episode"],
            "terminalReceipt": boundary_item["terminalReceipt"],
            "terminalState": "Delivered",
            "terminalCause": "ResponseFlushed",
        }],
    });
    SummaryFixture {
        fixture,
        recovery,
        seal,
    }
}

fn verify_summary_fixture(fixture: &SummaryFixture) -> Result<(), WireError> {
    verify_seal_summaries(
        &fixture.seal,
        &fixture.recovery,
        &fixture.fixture.adapter.journals,
    )
}

fn sign_preimage(domain: &str, payload: &[u8]) -> Vec<u8> {
    let mut preimage = domain.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    preimage.extend_from_slice(payload);
    preimage
}

fn single_envelope(
    schema: V3Schema,
    tag: &str,
    role: &str,
    domain: &str,
    payload: &Value,
    trusted: &TrustedBootstrapKey,
    key: &SigningKey,
) -> Vec<u8> {
    let payload = canonical(payload);
    let signature = key.sign(&sign_preimage(domain, &payload));
    canonical(&json!({
        "schemaVersion": "chaos.aimock-single-signer-envelope/v1",
        "tag": "SingleSignerEnvelope",
        "innerPayloadSchemaVersion": schema.version(),
        "innerPayloadTag": tag,
        "signerRole": role,
        "signerKeyId": trusted.key_id,
        "signerSpkiSha256": trusted.spki_sha256,
        "payloadBase64": BASE64.encode(&payload),
        "payloadSha256": digest(&payload),
        "signatureBase64": BASE64.encode(signature.to_bytes()),
    }))
}

fn single_envelope_with_signature(
    schema: V3Schema,
    tag: &str,
    role: &str,
    domain: &str,
    payload: &Value,
    trusted: &TrustedBootstrapKey,
    sign: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let payload = canonical(payload);
    let signature = sign(&sign_preimage(domain, &payload));
    canonical(&json!({
        "schemaVersion": "chaos.aimock-single-signer-envelope/v1",
        "tag": "SingleSignerEnvelope",
        "innerPayloadSchemaVersion": schema.version(),
        "innerPayloadTag": tag,
        "signerRole": role,
        "signerKeyId": trusted.key_id,
        "signerSpkiSha256": trusted.spki_sha256,
        "payloadBase64": BASE64.encode(&payload),
        "payloadSha256": digest(&payload),
        "signatureBase64": BASE64.encode(signature),
    }))
}

fn dual_envelope(
    schema: V3Schema,
    tag: &str,
    domain: &str,
    payload: &Value,
    runner: (&TrustedBootstrapKey, &SigningKey),
    host: (&TrustedBootstrapKey, &SigningKey),
) -> Vec<u8> {
    let payload = canonical(payload);
    let preimage = sign_preimage(domain, &payload);
    canonical(&json!({
        "schemaVersion": "chaos.aimock-dual-signer-envelope/v1",
        "tag": "DualSignerEnvelope",
        "innerPayloadSchemaVersion": schema.version(),
        "innerPayloadTag": tag,
        "payloadBase64": BASE64.encode(&payload),
        "payloadSha256": digest(&payload),
        "runnerKeyId": runner.0.key_id,
        "runnerSpkiSha256": runner.0.spki_sha256,
        "runnerSignatureBase64": BASE64.encode(runner.1.sign(&preimage).to_bytes()),
        "hostWitnessKeyId": host.0.key_id,
        "hostWitnessSpkiSha256": host.0.spki_sha256,
        "hostWitnessSignatureBase64": BASE64.encode(host.1.sign(&preimage).to_bytes()),
    }))
}

fn runner_event_frame(
    event_kind: &str,
    encoding: &str,
    schema: V3Schema,
    tag: &str,
    sequence: u64,
    payload: &[u8],
) -> Vec<u8> {
    canonical(&json!({
        "schemaVersion": "chaos.aimock-runner-event/v1",
        "eventKind": event_kind,
        "sequence": sequence.to_string(),
        "payloadEncoding": encoding,
        "payloadSchemaVersion": schema.version(),
        "payloadTag": tag,
        "payloadBytesBase64": BASE64.encode(payload),
        "payloadByteLength": payload.len().to_string(),
        "payloadSha256": digest(payload),
    }))
}

fn post_bootstrap_test_channel(
    stream: std::os::unix::net::UnixStream,
) -> crate::aimock_v3_transport::PostBootstrapRunnerChannel {
    #[cfg(target_os = "linux")]
    {
        crate::aimock_v3_transport::PostBootstrapRunnerChannel::from_test_stream(stream)
            .expect("Linux test recvmsg transport")
    }
    #[cfg(not(target_os = "linux"))]
    {
        crate::aimock_v3_transport::PostBootstrapRunnerChannel::from_test_stream(stream)
    }
}

fn write_test_runner_frame(
    writer: &mut std::os::unix::net::UnixStream,
    frame: &[u8],
) -> std::io::Result<()> {
    writer
        .write_all(&(frame.len() as u64).to_be_bytes())
        .and_then(|()| writer.write_all(frame))
}

fn spawn_test_runner_frame_writer(
    peer: &std::os::unix::net::UnixStream,
    frame: Vec<u8>,
) -> std::thread::JoinHandle<()> {
    let mut writer = peer.try_clone().unwrap();
    std::thread::spawn(move || {
        write_test_runner_frame(&mut writer, &frame).unwrap();
    })
}

fn authority_journal_replay_from_path(root: &Path) -> Option<JournalReplay> {
    let directory = VerifiedStoreDirectory::open(root).ok()?;
    let (mut journal, _) = directory.open_journal(AUTHORITY_JOURNAL_ID).ok()?;
    let snapshot = journal.descriptor_replay_snapshot().ok()?;
    journal_replay(AUTHORITY_JOURNAL_ID, snapshot).ok()
}

fn wait_for_authority_record_receipt(root: &Path, expected_kind: &str) -> StoreAppendReceipt {
    for _ in 0..500 {
        if let Some(replay) = authority_journal_replay_from_path(root)
            && let Some(frame) = replay.frames.last()
            && text(&frame.value, "recordKind").ok() == Some(expected_kind)
        {
            return frame.receipt.clone();
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("production driver did not durably append {expected_kind}");
}

fn wait_for_authority_readiness_receipt(root: &Path) -> StoreAppendReceipt {
    wait_for_authority_record_receipt(root, "AuthorityReadiness")
}

fn authority_record_receipt_from_path(root: &Path, expected_kind: &str) -> StoreAppendReceipt {
    let replay = authority_journal_replay_from_path(root)
        .expect("the production driver authority journal remains replayable");
    replay
        .frames
        .iter()
        .rfind(|frame| text(&frame.value, "recordKind").ok() == Some(expected_kind))
        .expect("the production driver appended the expected authority record")
        .receipt
        .clone()
}

fn latest_authority_envelope(root: &Path, expected_kind: &str) -> Vec<u8> {
    wait_for_authority_record_receipt(root, expected_kind);
    let replay = authority_journal_replay_from_path(root)
        .expect("the production driver authority journal remains replayable");
    let frame = replay
        .frames
        .last()
        .expect("the production driver appended the expected authority record");
    authority_encoded_payload(frame)
        .expect("the authority wrapper carries exact envelope bytes")
}

fn set_lifecycle_head_vector_from_path(value: &mut Value, root: &Path) {
    let directory = VerifiedStoreDirectory::open(root).expect("open production-driver Store");
    let journals = StoreJournals::open(&directory).expect("open production-driver journals");
    set_lifecycle_head_vector(value, &journals);
}

fn admit_test_runner_frame(
    adapter: &mut AuthorityLifecycleAdapter,
    frame: Vec<u8>,
) -> Result<(), RunnerLifecycleAdmissionRejection> {
    let (mut writer, reader) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut channel = post_bootstrap_test_channel(reader);
    let writer = std::thread::spawn(move || {
        writer
            .write_all(&(frame.len() as u64).to_be_bytes())
            .and_then(|()| writer.write_all(&frame))
            .unwrap();
    });
    let mut expected_sequence = 1;
    let result =
        admit_one_runner_lifecycle_event(&mut channel, adapter, &mut expected_sequence);
    writer.join().unwrap();
    result
}

fn assert_runner_arrival_rejection(
    adapter: &mut AuthorityLifecycleAdapter,
    event_kind: &str,
    schema: V3Schema,
    tag: &str,
    envelope: &[u8],
    expected: RunnerLifecycleAdmissionRejectionCode,
    vector_name: &str,
) {
    let frame =
        runner_event_frame(event_kind, "SingleSignerEnvelope", schema, tag, 1, envelope);
    let rejection = admit_test_runner_frame(adapter, frame)
        .expect_err("named downstream lifecycle refusal vector must reject");
    assert_eq!(
        rejection.code, expected,
        "{vector_name}: {}",
        rejection.detail
    );
}

fn authority_record(
    kind: AuthorityRecordKind,
    encoded_payload: &[u8],
    prior: Value,
) -> Vec<u8> {
    canonical(&json!({
        "schemaVersion": "chaos.aimock-authority-record/v1",
        "recordKind": kind.wire_name(),
        "payloadEncoding": kind.encoding(),
        "payloadSchemaVersion": kind.schema().version(),
        "payloadTag": kind.tag(),
        "payloadBytesBase64": BASE64.encode(encoded_payload),
        "payloadByteLength": encoded_payload.len().to_string(),
        "payloadSha256": digest(encoded_payload),
        "priorAuthorityReceipt": prior,
    }))
}

fn set_receiver_material(payload: &mut Value, receiver: &TrustedBootstrapKey) {
    payload["receiverRole"] = Value::String("authority-sidecar".to_owned());
    payload["receiverKeyId"] = Value::String(receiver.key_id.clone());
    payload["receiverSpkiSha256"] = Value::String(receiver.spki_sha256.clone());
    payload["receiverPublicKeySpkiBase64"] = Value::String(BASE64.encode(&receiver.spki_der));
}

fn receiver_enrollment(receiver: &TrustedBootstrapKey, prior: Value, seed: &str) -> Value {
    let mut payload = sample_artifact(V3Schema::ReceiverEnrollment, seed);
    set_receiver_material(&mut payload, receiver);
    payload["priorAuthorityReceipt"] = prior;
    payload
}

fn copy_receiver_identity(payload: &mut Value, enrollment: &Value) {
    for field in [
        "receiverRole",
        "receiverId",
        "receiverIncarnation",
        "enrollmentId",
        "receiverKeyId",
        "receiverSpkiSha256",
    ] {
        if payload.get(field).is_some() {
            payload[field] = enrollment[field].clone();
        }
    }
}

fn store_replay_payload(enrollment: &Value, seed: &str) -> Value {
    let mut payload = sample_artifact(V3Schema::StoreReplayHeadReceipt, seed);
    copy_receiver_identity(&mut payload, enrollment);
    payload
}

struct TestAuthorityJournal {
    _cleanup: TempStore,
    journal: NativeStoreJournal,
}

impl TestAuthorityJournal {
    fn open(label: &str) -> Self {
        let (cleanup, root, _owner) = prepared_store(label);
        let directory = VerifiedStoreDirectory::open(&root).expect("open test Store");
        let (journal, _) = directory
            .open_journal(AUTHORITY_JOURNAL_ID)
            .expect("open authority journal");
        Self {
            _cleanup: cleanup,
            journal,
        }
    }

    fn append(
        &mut self,
        kind: AuthorityRecordKind,
        encoded_payload: &[u8],
        wrapped_prior: Value,
    ) -> StoreAppendReceipt {
        let record = authority_record(kind, encoded_payload, wrapped_prior);
        self.journal
            .append_and_sync(&record)
            .expect("append authority record")
    }

    fn replay(&mut self) -> JournalReplay {
        journal_replay(
            AUTHORITY_JOURNAL_ID,
            self.journal
                .descriptor_replay_snapshot()
                .expect("snapshot authority journal"),
        )
        .expect("replay authority journal")
    }
}

struct LifecycleTestKeys {
    runner_signing: SigningKey,
    host_signing: SigningKey,
    receiver_signing: SigningKey,
    runner: TrustedBootstrapKey,
    host: TrustedBootstrapKey,
    receiver: TrustedBootstrapKey,
}

impl LifecycleTestKeys {
    fn new() -> Self {
        let runner_signing = test_signing_key(11);
        let host_signing = test_signing_key(12);
        let receiver_signing = test_signing_key(13);
        let runner = trusted_key("runner", "runner-key", &runner_signing);
        let host = trusted_key("host-witness", "host-key", &host_signing);
        let receiver = trusted_key("authority-sidecar", "receiver-key", &receiver_signing);
        Self {
            runner_signing,
            host_signing,
            receiver_signing,
            runner,
            host,
            receiver,
        }
    }

    fn roots(&self) -> VerifiedAuthorityAnchors {
        test_roots(vec![self.runner.clone(), self.host.clone()])
    }
}

fn append_genesis(
    journal: &mut TestAuthorityJournal,
    keys: &LifecycleTestKeys,
    wrapped_prior: Value,
) -> StoreAppendReceipt {
    let payload = sample_artifact(V3Schema::NoPriorEnrollment, "genesis");
    let envelope = dual_envelope(
        V3Schema::NoPriorEnrollment,
        "NoPriorEnrollment",
        "cortexkit-chaos-no-prior-enrollment/v1",
        &payload,
        (&keys.runner, &keys.runner_signing),
        (&keys.host, &keys.host_signing),
    );
    journal.append(
        AuthorityRecordKind::NoPriorEnrollment,
        &envelope,
        wrapped_prior,
    )
}

fn append_enrollment(
    journal: &mut TestAuthorityJournal,
    keys: &LifecycleTestKeys,
    receiver: &TrustedBootstrapKey,
    inner_prior: Value,
    wrapped_prior: Value,
    seed: &str,
) -> (Value, StoreAppendReceipt) {
    let payload = receiver_enrollment(receiver, inner_prior, seed);
    let envelope = single_envelope(
        V3Schema::ReceiverEnrollment,
        "ReceiverEnrollment",
        "host-witness",
        "cortexkit-chaos-receiver-enrollment/v1",
        &payload,
        &keys.host,
        &keys.host_signing,
    );
    let receipt = journal.append(
        AuthorityRecordKind::ReceiverEnrollment,
        &envelope,
        wrapped_prior,
    );
    (payload, receipt)
}

fn append_store_replay(
    journal: &mut TestAuthorityJournal,
    enrollment: &Value,
    signer: (&TrustedBootstrapKey, &SigningKey),
    wrapped_prior: Value,
    seed: &str,
) -> StoreAppendReceipt {
    let payload = store_replay_payload(enrollment, seed);
    let envelope = single_envelope(
        V3Schema::StoreReplayHeadReceipt,
        "StoreReplayHeadReceipt",
        "authority-sidecar",
        "cortexkit-chaos-aimock-store-replay-head-receipt/v1",
        &payload,
        signer.0,
        signer.1,
    );
    journal.append(
        AuthorityRecordKind::StoreReplayHeadReceipt,
        &envelope,
        wrapped_prior,
    )
}

fn append_volume_acknowledgement(
    journal: &mut TestAuthorityJournal,
    keys: &LifecycleTestKeys,
    enrollment: &Value,
    wrapped_prior: Value,
) -> StoreAppendReceipt {
    let mut payload = sample_artifact(V3Schema::VolumeEnrollmentHead, "volume-acknowledgement");
    copy_receiver_identity(&mut payload, enrollment);
    let envelope = single_envelope(
        V3Schema::VolumeEnrollmentHead,
        "VolumeEnrollmentHead",
        "runner",
        "cortexkit-chaos-volume-enrollment-head/v1",
        &payload,
        &keys.runner,
        &keys.runner_signing,
    );
    journal.append(
        AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged,
        &envelope,
        wrapped_prior,
    )
}

fn append_process_activation(
    journal: &mut TestAuthorityJournal,
    keys: &LifecycleTestKeys,
    enrollment: &Value,
    inner_prior: Value,
    wrapped_prior: Value,
) -> StoreAppendReceipt {
    let mut payload = sample_artifact(V3Schema::ProcessActivation, "process-activation");
    copy_receiver_identity(&mut payload, enrollment);
    payload["priorAuthorityReceipt"] = inner_prior;
    let envelope = single_envelope(
        V3Schema::ProcessActivation,
        "ProcessActivation",
        "host-witness",
        "cortexkit-chaos-process-activation/v1",
        &payload,
        &keys.host,
        &keys.host_signing,
    );
    journal.append(
        AuthorityRecordKind::ProcessActivation,
        &envelope,
        wrapped_prior,
    )
}

fn assert_error_contains<T>(result: Result<T, WireError>, expected: &str) {
    match result {
        Ok(_) => panic!("expected error containing {expected:?}"),
        Err(error) => assert!(
            error.to_string().contains(expected),
            "expected {expected:?}, got {error}"
        ),
    }
}

#[test]
fn filesystem_publication_is_observed_on_disk_with_exact_fsync_descriptors() {
    let (_cleanup, root, owner) = prepared_store("filesystem-publication");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let directories = FixedDirectoryCapabilities::open(&directory, owner).unwrap();
    let bytes = b"exact command bundle";
    let temporary_name = format!(".cortexkit-tmp-{}", "a".repeat(64));
    let destination_name = format!("{}.json", digest(bytes));
    let temporary_path = root
        .join(COMMAND_BUNDLES_ENTRY)
        .join(COMMAND_BUNDLE_SHA256_ENTRY)
        .join(&temporary_name);
    let destination_path = temporary_path.with_file_name(&destination_name);
    std::fs::write(&temporary_path, bytes).unwrap();
    std::fs::set_permissions(&temporary_path, Permissions::from_mode(0o640)).unwrap();
    let (_, _, operation) =
        orphan_publication_case(&directories, &temporary_name, &destination_name, bytes);

    let effect =
        execute_filesystem_effect(&operation, &directories, &"b".repeat(64), &"c".repeat(64))
            .unwrap();

    assert!(!temporary_path.exists());
    assert_eq!(std::fs::read(&destination_path).unwrap(), bytes);
    let metadata = std::fs::metadata(&destination_path).unwrap();
    assert_eq!(metadata.mode() & 0o7777, 0o640);
    assert_eq!(metadata.nlink(), 1);
    assert_eq!(effect.required_fsync_receipts.len(), 2);
    let file_receipt = &effect.required_fsync_receipts[0];
    assert_eq!(file_receipt["directoryRole"], "CommandBundleDirectory");
    assert_eq!(file_receipt["entryName"], destination_name);
    assert_eq!(
        file_receipt["preMetadata"]["device"],
        metadata.dev().to_string()
    );
    assert_eq!(
        file_receipt["preMetadata"]["inode"],
        metadata.ino().to_string()
    );
    let directory_receipt = &effect.required_fsync_receipts[1];
    let directory_metadata = directories.command_bundles.descriptor.metadata().unwrap();
    assert_eq!(
        directory_receipt["postDirectoryIdentity"]["device"],
        directory_metadata.dev().to_string()
    );
    assert_eq!(
        directory_receipt["postDirectoryIdentity"]["inode"],
        directory_metadata.ino().to_string()
    );
    for receipt in &effect.required_fsync_receipts {
        assert_eq!(receipt["nativeOperationId"], effect.operation_id);
        let evidence = decode(&receipt["nativeEvidence"], "bytesBase64", 64 * 1024).unwrap();
        let evidence: Value = serde_json::from_slice(&evidence).unwrap();
        assert_eq!(evidence["nativeOperationId"], effect.operation_id);
        assert_eq!(evidence["syscall"], "fsync");
    }
}

#[test]
fn no_replace_link_refuses_without_changing_existing_destination() {
    let (_cleanup, root, owner) = prepared_store("no-replace-link");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let directories = FixedDirectoryCapabilities::open(&directory, owner).unwrap();
    let parent = root
        .join(COMMAND_BUNDLES_ENTRY)
        .join(COMMAND_BUNDLE_SHA256_ENTRY);
    let source_name = "source";
    let destination_name = "destination";
    let source_path = parent.join(source_name);
    let destination_path = parent.join(destination_name);
    std::fs::write(&source_path, b"new bytes").unwrap();
    std::fs::write(&destination_path, b"preserved bytes").unwrap();
    let before = std::fs::metadata(&destination_path).unwrap();

    assert_error_contains(
        no_replace_link(
            &directories.command_bundles,
            source_name,
            &directories.command_bundles,
            destination_name,
        ),
        "destination already exists",
    );

    assert_eq!(
        std::fs::read(&destination_path).unwrap(),
        b"preserved bytes"
    );
    let after = std::fs::metadata(&destination_path).unwrap();
    assert_eq!(
        (before.dev(), before.ino(), before.len()),
        (after.dev(), after.ino(), after.len())
    );
    assert_eq!(std::fs::read(&source_path).unwrap(), b"new bytes");
}

#[test]
fn filesystem_effect_refuses_a_missing_required_fsync_before_mutation() {
    let (_cleanup, root, owner) = prepared_store("missing-fsync");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let directories = FixedDirectoryCapabilities::open(&directory, owner).unwrap();
    let bytes = b"fsync plan must be complete";
    let temporary_name = format!(".cortexkit-tmp-{}", "d".repeat(64));
    let destination_name = format!("{}.json", digest(bytes));
    let temporary_path = root
        .join(COMMAND_BUNDLES_ENTRY)
        .join(COMMAND_BUNDLE_SHA256_ENTRY)
        .join(&temporary_name);
    let destination_path = temporary_path.with_file_name(&destination_name);
    std::fs::write(&temporary_path, bytes).unwrap();
    std::fs::set_permissions(&temporary_path, Permissions::from_mode(0o640)).unwrap();
    let (_, _, mut operation) =
        orphan_publication_case(&directories, &temporary_name, &destination_name, bytes);
    operation["requiredFsyncPlan"].as_array_mut().unwrap().pop();

    assert_error_contains(
        execute_filesystem_effect(&operation, &directories, &"e".repeat(64), &"f".repeat(64)),
        "fsync plan cardinality",
    );
    assert_eq!(std::fs::read(&temporary_path).unwrap(), bytes);
    assert!(!destination_path.exists());
}

#[test]
fn sidecar_signing_guard_refuses_every_non_permitted_kind() {
    let mut fixture = lifecycle_adapter_fixture("sidecar-signing-complement");
    for kind in [
        AuthorityRecordKind::NoPriorEnrollment,
        AuthorityRecordKind::ReceiverSuperseded,
        AuthorityRecordKind::ReceiverEnrollment,
        AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged,
        AuthorityRecordKind::ProcessActivation,
        AuthorityRecordKind::FreshnessHead,
        AuthorityRecordKind::Revocation,
        AuthorityRecordKind::SafePrefixRecoveryCompleted,
    ] {
        assert_error_contains(
            fixture
                .adapter
                .append_sidecar_lifecycle_payload(kind, b"not-json"),
            "sidecar signing is closed to typed lifecycle artifacts",
        );
    }
}

#[test]
fn recovery_seal_append_is_refused_from_the_wrong_phase() {
    let mut fixture = lifecycle_adapter_fixture("seal-wrong-phase");
    assert_error_contains(
        fixture.adapter.append_wrapped(
            AuthorityRecordKind::SafePrefixRecoveryCompleted,
            b"not-json",
        ),
        "authority lifecycle record order is illegal",
    );
}

#[test]
fn readiness_append_is_refused_from_the_wrong_phase() {
    let mut fresh = fresh_lifecycle_fixture("readiness-append-wrong-phase");
    assert_error_contains(
        fresh
            .fixture
            .adapter
            .append_wrapped(AuthorityRecordKind::AuthorityReadiness, b"not-json"),
        "authority lifecycle record order is illegal",
    );
}

#[test]
fn finish_readiness_refuses_fresh_phase_before_parsing_payload() {
    let fresh = fresh_lifecycle_fixture("readiness-before-seal");
    assert_error_contains(
        fresh.fixture.adapter.finish_readiness(b"not-json"),
        "AuthorityReady cannot exist before the recovery seal",
    );
}

#[test]
fn recovery_seal_refuses_an_unexecuted_repair_before_parsing_payload() {
    let mut fresh = fresh_lifecycle_fixture("incomplete-recovery-seal");
    let prerequisites = genesis_prerequisites(&fresh);
    let plan_receipt = append_unchecked_test_frame(
        &mut fresh.fixture.adapter.journals,
        AUDIT_JOURNAL_ID,
        json!({
            "schemaVersion": V3Schema::RecoveryPlan.version(),
            "testRecord": "incomplete-plan",
        }),
        V3Schema::RecoveryPlan,
    );
    let recovery = recovery_for_prerequisites(&prerequisites, plan_receipt);
    assert_eq!(recovery.next_repair, 0);
    assert!(!recovery.is_complete());
    fresh.fixture.adapter.recovery = Some(recovery);
    assert_error_contains(
        fresh.fixture.adapter.append_recovery_seal(b"not-json"),
        "recovery seal precedes completion or inventory",
    );
}

#[test]
fn finish_readiness_is_the_only_path_to_a_revalidated_authority_ready() {
    let mut fresh = fresh_lifecycle_fixture("finish-readiness-only-constructor");
    let seal_receipt = complete_recovery_seal(&mut fresh);
    let probe_phase = fresh.fixture.adapter.lifecycle.phase.clone();
    assert_eq!(probe_phase, LifecyclePhase::RecoverySealed);
    let readiness = readiness_payload(&fresh, &seal_receipt);
    let ready = fresh
        .fixture
        .adapter
        .finish_readiness(&canonical(&readiness))
        .unwrap();
    assert_eq!(
        ready.context.lifecycle.phase,
        LifecyclePhase::AuthorityReady
    );
    assert_eq!(probe_phase, LifecyclePhase::AuthorityReady);
    let authority = ready.use_authority().unwrap();
    assert_eq!(
        authority.receiver_enrollment_digest(),
        digest(&fresh.enrollment.envelope)
    );
    assert_eq!(
        authority.process_activation_digest(),
        digest(&fresh.activation_envelope)
    );
    assert_eq!(
        authority.freshness_head_digest(),
        digest(&fresh.freshness_envelope)
    );
    assert_eq!(
        authority.readiness_receipt().journal_id(),
        AUTHORITY_JOURNAL_ID
    );
}

#[test]
fn readiness_rejects_an_internally_consistent_artifact_from_another_lifecycle_role() {
    let mut fresh = fresh_lifecycle_fixture("readiness-wrong-lifecycle-cut");
    let seal_receipt = complete_recovery_seal(&mut fresh);
    let mut readiness = readiness_payload(&fresh, &seal_receipt);
    readiness["receiverEnrollmentDigest"] = Value::String(digest(&fresh.activation_envelope));
    readiness["receiverEnrollmentReceipt"] = fresh.activation_receipt.to_embedded_value();
    assert_error_contains(
        fresh
            .fixture
            .adapter
            .finish_readiness(&canonical(&readiness)),
        "readiness does not bind the current lifecycle cut",
    );
}

#[test]
fn readiness_refuses_signed_volume_head_envelope_digest_disagreement() {
    let mut fresh = fresh_lifecycle_fixture("readiness-volume-envelope-digest-disagreement");
    let seal_receipt = complete_recovery_seal(&mut fresh);
    let mut readiness = readiness_payload(&fresh, &seal_receipt);
    readiness["signedVolumeHeadEnvelopeSha256"] = Value::String("f".repeat(64));

    assert_error_contains(
        fresh
            .fixture
            .adapter
            .finish_readiness(&canonical(&readiness)),
        "readiness does not bind the current lifecycle cut",
    );
}

#[test]
fn seal_prerequisites_accept_the_complete_genesis_vector() {
    let fixture = prerequisite_fixture("prerequisite-positive");
    verify_prerequisite_fixture(&fixture).unwrap();
}

#[test]
fn seal_prerequisites_require_an_array() {
    let mut fixture = prerequisite_fixture("prerequisite-array");
    fixture.entries = Value::Null;
    assert_error_contains(
        verify_prerequisite_fixture(&fixture),
        "authorityPrerequisiteVector must be an array",
    );
}

#[test]
fn seal_prerequisites_require_a_current_lifecycle_start() {
    let fixture = prerequisite_fixture("prerequisite-start");
    assert_error_contains(
        verify_seal_prerequisites(
            &fixture.entries,
            &fixture.recovery,
            None,
            &fixture.fresh.fixture.adapter.journals,
            &fixture.fresh.fixture.adapter.lifecycle,
            &fixture.fresh.fixture.adapter.roots,
        ),
        "no current genesis/supersession start",
    );
}

#[test]
fn seal_prerequisites_bind_expected_cardinality() {
    let mut fixture = prerequisite_fixture("prerequisite-cardinality");
    fixture.entries.as_array_mut().unwrap().pop();
    assert_error_contains(
        verify_prerequisite_fixture(&fixture),
        "authority prerequisite cardinality drift",
    );
}

#[test]
fn seal_prerequisites_bind_the_complete_recovery_plan() {
    let mut fixture = prerequisite_fixture("prerequisite-complete-plan");
    fixture.recovery.plan.repairs.pop();
    assert_error_contains(
        verify_prerequisite_fixture(&fixture),
        "differ from the complete recovery plan",
    );
}

#[test]
fn seal_prerequisites_bind_the_normative_order_independently_of_plan_order() {
    let mut fixture = prerequisite_fixture("prerequisite-order");
    fixture.entries.as_array_mut().unwrap().swap(0, 1);
    fixture.recovery.plan.repairs.swap(0, 1);
    assert_error_contains(
        verify_prerequisite_fixture(&fixture),
        "authority prerequisite order/value drift",
    );
}

#[test]
fn seal_prerequisites_bind_each_value_to_its_planned_value() {
    let mut fixture = prerequisite_fixture("prerequisite-plan-value");
    fixture.recovery.plan.repairs[0].element["targetIdentity"]["prerequisite"]["planOnlyDrift"] =
        Value::Bool(true);
    assert_error_contains(
        verify_prerequisite_fixture(&fixture),
        "authority prerequisite order/value drift",
    );
}

#[test]
fn seal_prerequisites_require_verified_existing_exact_disposition() {
    let mut fixture = prerequisite_fixture("prerequisite-disposition");
    fixture.entries[0]["disposition"] = Value::String("Repaired".to_owned());
    assert_error_contains(
        verify_prerequisite_fixture(&fixture),
        "authority prerequisite order/value drift",
    );
}

#[test]
fn seal_prerequisites_reject_dual_receipts() {
    let mut fixture = prerequisite_fixture("prerequisite-dual-receipts");
    fixture.entries[0]["evidenceReceipt"] = fixture.entries[0]["authorityReceipt"].clone();
    assert_error_contains(
        verify_prerequisite_fixture(&fixture),
        "prerequisite receipt xor drift",
    );
}

#[test]
fn seal_prerequisites_reject_absent_receipts() {
    let mut fixture = prerequisite_fixture("prerequisite-no-receipt");
    fixture.entries[0]["authorityReceipt"] = Value::Null;
    assert_error_contains(
        verify_prerequisite_fixture(&fixture),
        "prerequisite receipt xor drift",
    );
}

macro_rules! prerequisite_evidence_binding_test {
    ($name:ident, $index:expr) => {
        #[test]
        fn $name() {
            let mut fixture = prerequisite_fixture(stringify!($name));
            let entries = fixture.entries.as_array_mut().unwrap();
            let replacement = entries[($index + 2) % entries.len()]["authorityReceipt"].clone();
            entries[$index]["authorityReceipt"] = replacement;
            assert!(verify_prerequisite_fixture(&fixture).is_err());
        }
    };
}

prerequisite_evidence_binding_test!(seal_binds_signed_volume_prerequisite_evidence, 0);
prerequisite_evidence_binding_test!(seal_binds_no_prior_prerequisite_evidence, 1);
prerequisite_evidence_binding_test!(seal_binds_receiver_enrollment_prerequisite_evidence, 2);
prerequisite_evidence_binding_test!(seal_binds_process_activation_prerequisite_evidence, 3);
prerequisite_evidence_binding_test!(seal_binds_freshness_prerequisite_evidence, 4);
prerequisite_evidence_binding_test!(seal_binds_admission_prerequisite_evidence, 5);
prerequisite_evidence_binding_test!(seal_binds_current_volume_prerequisite_evidence, 6);

#[test]
fn seal_summaries_accept_a_fully_populated_fixture() {
    let fixture = summary_fixture("summary-positive");
    verify_summary_fixture(&fixture).unwrap();
}

#[test]
fn seal_summaries_require_handler_inventory() {
    let mut fixture = summary_fixture("summary-handler-inventory");
    fixture.recovery.inventories.remove("HandlerClosures");
    assert_error_contains(
        verify_summary_fixture(&fixture),
        "handler inventory is absent",
    );
}

#[test]
fn seal_summaries_require_boundary_inventory() {
    let mut fixture = summary_fixture("summary-boundary-inventory");
    fixture.recovery.inventories.remove("EpisodeBoundaries");
    assert_error_contains(
        verify_summary_fixture(&fixture),
        "boundary inventory is absent",
    );
}

#[test]
fn seal_summaries_require_handler_summary_array() {
    let mut fixture = summary_fixture("summary-handler-array");
    fixture.seal["handlerSummary"] = Value::Null;
    assert_error_contains(
        verify_summary_fixture(&fixture),
        "handlerSummary must be an array",
    );
}

#[test]
fn seal_summaries_require_boundary_summary_array() {
    let mut fixture = summary_fixture("summary-boundary-array");
    fixture.seal["episodeBoundarySummary"] = Value::Null;
    assert_error_contains(
        verify_summary_fixture(&fixture),
        "episodeBoundarySummary must be an array",
    );
}

#[test]
fn seal_summaries_require_handler_inventory_items_array() {
    let mut fixture = summary_fixture("summary-handler-items-array");
    fixture
        .recovery
        .inventories
        .get_mut("HandlerClosures")
        .unwrap()
        .1["items"] = Value::Null;
    assert_error_contains(
        verify_summary_fixture(&fixture),
        "handler inventory items must be an array",
    );
}

#[test]
fn seal_summaries_require_boundary_inventory_items_array() {
    let mut fixture = summary_fixture("summary-boundary-items-array");
    fixture
        .recovery
        .inventories
        .get_mut("EpisodeBoundaries")
        .unwrap()
        .1["items"] = Value::Null;
    assert_error_contains(
        verify_summary_fixture(&fixture),
        "boundary inventory items must be an array",
    );
}

#[test]
fn seal_summaries_bind_handler_cardinality() {
    let mut fixture = summary_fixture("summary-handler-cardinality");
    fixture.seal["handlerSummary"] = Value::Array(Vec::new());
    assert_error_contains(
        verify_summary_fixture(&fixture),
        "summary/inventory cardinality drift",
    );
}

#[test]
fn seal_summaries_bind_boundary_cardinality() {
    let mut fixture = summary_fixture("summary-boundary-cardinality");
    fixture.seal["episodeBoundarySummary"] = Value::Array(Vec::new());
    assert_error_contains(
        verify_summary_fixture(&fixture),
        "summary/inventory cardinality drift",
    );
}

macro_rules! handler_summary_field_binding_test {
    ($name:ident, $field:literal) => {
        #[test]
        fn $name() {
            let mut fixture = summary_fixture(stringify!($name));
            fixture.seal["handlerSummary"][0][$field] = Value::String("drift".to_owned());
            assert_error_contains(
                verify_summary_fixture(&fixture),
                "handler summary differs from inventory",
            );
        }
    };
}

handler_summary_field_binding_test!(seal_handler_summary_binds_action_id, "actionId");
handler_summary_field_binding_test!(seal_handler_summary_binds_episode, "episode");
handler_summary_field_binding_test!(seal_handler_summary_binds_attempt, "attempt");
handler_summary_field_binding_test!(seal_handler_summary_binds_handler_id, "handlerId");
handler_summary_field_binding_test!(
    seal_handler_summary_binds_handler_incarnation_id,
    "handlerIncarnationId"
);
handler_summary_field_binding_test!(seal_handler_summary_binds_source_kind, "sourceKind");
handler_summary_field_binding_test!(seal_handler_summary_binds_proof_sha256, "proofSha256");
handler_summary_field_binding_test!(
    seal_handler_summary_binds_terminal_receipt,
    "terminalReceipt"
);

#[test]
fn seal_handler_summary_binds_closure_or_death_receipt() {
    let mut fixture = summary_fixture("summary-handler-closure-receipt");
    fixture.seal["handlerSummary"][0]["closureOrDeathReceipt"] = Value::Null;
    assert_error_contains(
        verify_summary_fixture(&fixture),
        "handler summary closure receipt drift",
    );
}

macro_rules! boundary_summary_field_binding_test {
    ($name:ident, $field:literal) => {
        #[test]
        fn $name() {
            let mut fixture = summary_fixture(stringify!($name));
            fixture.seal["episodeBoundarySummary"][0][$field] =
                Value::String("drift".to_owned());
            assert_error_contains(
                verify_summary_fixture(&fixture),
                "episode boundary summary differs from inventory",
            );
        }
    };
}

boundary_summary_field_binding_test!(seal_boundary_summary_binds_action_id, "actionId");
boundary_summary_field_binding_test!(seal_boundary_summary_binds_episode, "episode");
boundary_summary_field_binding_test!(
    seal_boundary_summary_binds_terminal_receipt,
    "terminalReceipt"
);
boundary_summary_field_binding_test!(
    seal_boundary_summary_binds_covered_closure_receipts,
    "coveredClosureReceipts"
);
boundary_summary_field_binding_test!(
    seal_boundary_summary_binds_covered_closure_vector_digest,
    "coveredClosureVectorDigest"
);
boundary_summary_field_binding_test!(
    seal_boundary_summary_binds_covered_closure_count,
    "coveredClosureCount"
);
boundary_summary_field_binding_test!(
    seal_boundary_summary_binds_boundary_receipt,
    "boundaryReceipt"
);
boundary_summary_field_binding_test!(
    seal_boundary_summary_binds_retained_summary_sha256,
    "retainedSummarySha256"
);

#[test]
fn seal_summaries_require_terminal_summary_array() {
    let mut fixture = summary_fixture("summary-terminal-array");
    fixture.seal["terminalSummary"] = Value::Null;
    assert_error_contains(
        verify_summary_fixture(&fixture),
        "terminalSummary must be an array",
    );
}

#[test]
fn seal_summaries_bind_terminal_cardinality() {
    let mut fixture = summary_fixture("summary-terminal-cardinality");
    fixture.seal["terminalSummary"] = Value::Array(Vec::new());
    assert_error_contains(
        verify_summary_fixture(&fixture),
        "terminal summary/boundary cardinality drift",
    );
}

#[test]
fn seal_terminal_summary_requires_receipt_in_episode_replay() {
    let mut fixture = summary_fixture("summary-terminal-replay");
    let mut missing = fixture.seal["terminalSummary"][0]["terminalReceipt"].clone();
    missing["sequence"] = Value::String("999".to_owned());
    fixture
        .recovery
        .inventories
        .get_mut("EpisodeBoundaries")
        .unwrap()
        .1["items"][0]["terminalReceipt"] = missing.clone();
    fixture.seal["episodeBoundarySummary"][0]["terminalReceipt"] = missing.clone();
    fixture.seal["terminalSummary"][0]["terminalReceipt"] = missing;
    assert_error_contains(
        verify_summary_fixture(&fixture),
        "terminal summary receipt is absent from episode replay",
    );
}

#[test]
fn seal_terminal_summary_binds_action_id() {
    let mut fixture = summary_fixture("summary-terminal-action");
    fixture.seal["terminalSummary"][0]["actionId"] = Value::String("drift".to_owned());
    assert_error_contains(
        verify_summary_fixture(&fixture),
        "terminal summary differs from episode replay",
    );
}

#[test]
fn seal_terminal_summary_binds_episode() {
    let mut fixture = summary_fixture("summary-terminal-episode");
    fixture.seal["terminalSummary"][0]["episode"] = Value::String("drift".to_owned());
    assert_error_contains(
        verify_summary_fixture(&fixture),
        "terminal summary differs from episode replay",
    );
}

#[test]
fn seal_terminal_summary_binds_receipt() {
    let mut fixture = summary_fixture("summary-terminal-receipt");
    fixture.seal["terminalSummary"][0]["terminalReceipt"] = Value::Null;
    assert_error_contains(
        verify_summary_fixture(&fixture),
        "terminal summary differs from episode replay",
    );
}

#[test]
fn seal_terminal_summary_binds_state() {
    let mut fixture = summary_fixture("summary-terminal-state");
    fixture.seal["terminalSummary"][0]["terminalState"] = Value::String("Aborted".to_owned());
    assert_error_contains(
        verify_summary_fixture(&fixture),
        "terminal summary differs from episode replay",
    );
}

#[test]
fn seal_terminal_summary_requires_replay_state() {
    let mut fixture = summary_fixture("summary-terminal-missing-state");
    fixture
        .fixture
        .adapter
        .journals
        .replay
        .get_mut(EPISODE_JOURNAL_ID)
        .unwrap()
        .frames[0]
        .value = json!({"terminalCause": "ResponseFlushed"});
    assert_error_contains(
        verify_summary_fixture(&fixture),
        "terminal replay payload lacks state",
    );
}

#[test]
fn seal_terminal_summary_requires_replay_cause() {
    let mut fixture = summary_fixture("summary-terminal-missing-cause");
    fixture
        .fixture
        .adapter
        .journals
        .replay
        .get_mut(EPISODE_JOURNAL_ID)
        .unwrap()
        .frames[0]
        .value = json!({"resultingState": "Delivered"});
    assert_error_contains(
        verify_summary_fixture(&fixture),
        "terminal replay payload lacks cause",
    );
}

#[test]
fn seal_terminal_summary_binds_cause() {
    let mut fixture = summary_fixture("summary-terminal-cause");
    fixture.seal["terminalSummary"][0]["terminalCause"] =
        Value::String("ClientLostBeforeDelivery".to_owned());
    assert_error_contains(
        verify_summary_fixture(&fixture),
        "terminal summary cause drift",
    );
}

fn enrolled_inventory_cap_fixture(label: &str) -> AdapterFixture {
    let mut fixture = lifecycle_adapter_fixture(label);
    let no_prior_envelope = dual_envelope(
        V3Schema::NoPriorEnrollment,
        "NoPriorEnrollment",
        "cortexkit-chaos-no-prior-enrollment/v1",
        &fixture.no_prior,
        (&fixture.runner, &fixture.runner_signing),
        (&fixture.host, &fixture.host_signing),
    );
    let no_prior_receipt = fixture
        .adapter
        .append_host_lifecycle_envelope(
            AuthorityRecordKind::NoPriorEnrollment,
            &no_prior_envelope,
        )
        .unwrap();
    append_adapter_enrollment(&mut fixture, &no_prior_receipt);
    fixture
}

fn assert_inventory_cap_refusal_has_no_authority_append(
    fixture: &mut AdapterFixture,
    expected_code: &str,
) {
    let before = fixture
        .adapter
        .journals
        .replay(AUTHORITY_JOURNAL_ID)
        .unwrap()
        .latest_receipt()
        .cloned();
    let refusal = match fixture.adapter.mint_store_replay_head_receipt() {
        Ok(_) => panic!("inventory cap must refuse Store replay receipt minting"),
        Err(refusal) => refusal,
    };
    assert!(
        refusal.0.contains(expected_code),
        "unexpected refusal: {refusal}",
    );
    assert_eq!(
        fixture
            .adapter
            .journals
            .replay(AUTHORITY_JOURNAL_ID)
            .unwrap()
            .latest_receipt(),
        before.as_ref(),
    );
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Enrolled);
}

#[test]
fn pre_recovery_embedded_inventory_cap_refuses_without_effect() {
    let mut fixture = enrolled_inventory_cap_fixture("embedded-inventory-cap");
    let directory = fixture
        .root
        .join(COMMAND_BUNDLES_ENTRY)
        .join(COMMAND_BUNDLE_SHA256_ENTRY);
    for index in 0..400_u32 {
        let contents = index.to_be_bytes();
        let path = directory.join(format!("{}.json", digest(&contents)));
        std::fs::write(&path, contents).unwrap();
        std::fs::set_permissions(&path, Permissions::from_mode(0o640)).unwrap();
    }
    assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 400);
    assert_inventory_cap_refusal_has_no_authority_append(
        &mut fixture,
        "PreRecoveryEmbeddedInventoryCapExceeded",
    );
}

#[test]
fn pre_recovery_aggregate_content_scan_cap_refuses_before_effect() {
    let mut fixture = enrolled_inventory_cap_fixture("content-scan-cap");
    let directory = fixture
        .root
        .join(COMMAND_BUNDLES_ENTRY)
        .join(COMMAND_BUNDLE_SHA256_ENTRY);
    for index in 0..13_u8 {
        let path = directory.join(format!("{index:064x}.json"));
        let mut file = File::create(&path).unwrap();
        let chunk = [index; 64 * 1024];
        for _ in 0..(MAX_COMMAND_BUNDLE_BYTES / chunk.len()) {
            file.write_all(&chunk).unwrap();
        }
        std::fs::set_permissions(&path, Permissions::from_mode(0o640)).unwrap();
    }
    assert_inventory_cap_refusal_has_no_authority_append(
        &mut fixture,
        "PreRecoveryInventoryContentScanCapExceeded",
    );
}

#[test]
fn compiled_recovery_refuses_each_pre_recovery_root_drift() {
    let mut fresh = fresh_lifecycle_fixture("compiled-recovery-root-drift");
    let anchor = fresh
        .fixture
        .adapter
        .lifecycle
        .store_replay
        .as_ref()
        .unwrap()
        .clone();
    let compiled = {
        let adapter = &mut fresh.fixture.adapter;
        recovery_compiler::compile_recovery_from_verified_store_replay(
            &anchor,
            &mut adapter.journals,
            &adapter.directories,
            &adapter.roots,
        )
        .unwrap()
    };
    assert_eq!(compiled.repairs.len(), 7);

    for (plan_field, preimage_field) in [
        (
            "preRecoveryImmutableBundleInventoryRoot",
            "preRecoveryImmutableBundlesInventory",
        ),
        (
            "preRecoveryIngressBodyInventoryRoot",
            "preRecoveryIngressBodiesInventory",
        ),
        (
            "preRecoveryHandlerClosureInventoryRoot",
            "preRecoveryHandlerClosuresInventory",
        ),
        (
            "preRecoveryEpisodeBoundaryInventoryRoot",
            "preRecoveryEpisodeBoundariesInventory",
        ),
    ] {
        let mut disagrees = compiled.value.clone();
        if let Some(directory) = disagrees[preimage_field]
            .get_mut("directoryIdentity")
            .and_then(Value::as_object_mut)
        {
            let inode = directory["inode"].as_str().unwrap().parse::<u64>().unwrap();
            directory["inode"] = Value::String(inode.wrapping_add(1).to_string());
        } else {
            let items = json!([{
                "schemaVersion": "chaos.aimock-recovery-nested/v1",
                "tag": "PreRecoveryJournalInventoryItem",
                "position": "1",
                "receiptDigest": digest(plan_field.as_bytes()),
                "payloadDigest": digest(preimage_field.as_bytes()),
            }]);
            disagrees[preimage_field]["itemCount"] = Value::String("1".to_owned());
            disagrees[preimage_field]["vectorDigest"] = Value::String(
                domain_digest_u64(
                    "cortexkit-chaos-aimock-pre-recovery-inventory-vector/v1",
                    &items,
                )
                .unwrap(),
            );
            disagrees[preimage_field]["items"] = items;
        }
        disagrees[plan_field] = Value::String(
            crate::aimock_v3::validate_pre_recovery_inventory_root_preimage_for_parity(
                &disagrees[preimage_field],
                None,
            )
            .unwrap(),
        );
        let plan = RecoveryPlan::parse(&canonical(&disagrees)).unwrap();
        assert_error_contains(
            plan.assert_initial_cut(
                &fresh.fixture.adapter.journals,
                &fresh.fixture.adapter.lifecycle,
                &fresh.fixture.adapter.roots,
            ),
            "recovery plan pre-recovery root drift",
        );
    }
}

#[test]
// Covers reachability: every phase transition from genesis to a served authority cut
// composes on one store. It does NOT prove the cut is revalidated at use — neutering
// assert_current leaves this test green, because a walk that never goes stale cannot
// observe staleness. The revalidation guarantee is proved by the authority_use_*
// tests, which construct the stale states this walk never reaches.
fn compiled_recovery_capstone_walks_genesis_to_authority_cut() {
    let mut fixture = lifecycle_adapter_fixture("recovery-capstone");
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Empty);

    let no_prior_envelope = dual_envelope(
        V3Schema::NoPriorEnrollment,
        "NoPriorEnrollment",
        "cortexkit-chaos-no-prior-enrollment/v1",
        &fixture.no_prior,
        (&fixture.runner, &fixture.runner_signing),
        (&fixture.host, &fixture.host_signing),
    );
    let no_prior_receipt = fixture
        .adapter
        .append_host_lifecycle_envelope(
            AuthorityRecordKind::NoPriorEnrollment,
            &no_prior_envelope,
        )
        .unwrap();
    assert_eq!(
        fixture.adapter.lifecycle.phase,
        LifecyclePhase::GenesisProof
    );
    let enrollment = append_adapter_enrollment(&mut fixture, &no_prior_receipt);
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Enrolled);

    fixture.adapter.mint_store_replay_head_receipt().unwrap();
    assert_eq!(
        fixture.adapter.lifecycle.phase,
        LifecyclePhase::ReplayAttested
    );

    let (volume_envelope, volume_receipt) = append_adapter_volume(&mut fixture);
    assert_eq!(
        fixture.adapter.lifecycle.phase,
        LifecyclePhase::VolumeAcknowledged
    );
    let (activation_envelope, activation_receipt) =
        append_adapter_activation(&mut fixture, &enrollment, &volume_envelope, &volume_receipt);
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Activated);
    let freshness_receipt = append_adapter_freshness(
        &mut fixture,
        &enrollment,
        &activation_envelope,
        &activation_receipt,
    );
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Fresh);
    let freshness_envelope = fixture
        .adapter
        .lifecycle
        .freshness
        .as_ref()
        .unwrap()
        .0
        .clone();
    let mut fresh = FreshLifecycleFixture {
        fixture,
        no_prior_envelope,
        no_prior_receipt,
        enrollment,
        volume_envelope,
        volume_receipt,
        activation_envelope,
        activation_receipt,
        freshness_envelope,
        freshness_receipt,
    };

    fresh.fixture.adapter.compile_and_append_recovery().unwrap();
    assert_eq!(fresh.fixture.adapter.lifecycle.phase, LifecyclePhase::Fresh);
    let recovery = fresh.fixture.adapter.recovery.as_ref().unwrap();
    assert_eq!(recovery.plan.repairs.len(), 7);
    let plan_id = text(&recovery.plan.value, "planId").unwrap().to_owned();
    let elements = recovery.plan.value["orderedIntents"]
        .as_array()
        .unwrap()
        .clone();
    let plan_receipt = recovery.plan_receipt.clone();

    for element in &elements {
        let operation = json!({
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": "ReconcileAuthorityPrerequisiteOperation",
            "kind": "ReconcileAuthorityPrerequisite",
            "targetIdentity": element["targetIdentity"],
            "intendedLegalDisposition": element["intendedLegalDisposition"],
            "effectClass": "VerifyOnly",
            "appendExpectation": null,
            "forbidSigning": true,
            "forbidKeyCreation": true,
            "forbidTokenCreation": true,
            "requiredFsyncPlan": [],
        });
        let intent = intent_bytes(&plan_id, &plan_receipt, element, operation);
        let performed = fresh
            .fixture
            .adapter
            .execute_next_recovery_repair(&intent)
            .unwrap();
        let completion = no_op_completion_bytes(&plan_id, &plan_receipt, element, &performed);
        fresh
            .fixture
            .adapter
            .append_recovery_completion(&completion, &performed)
            .unwrap();
        assert_eq!(fresh.fixture.adapter.lifecycle.phase, LifecyclePhase::Fresh);
    }
    for category in [
        "ImmutableBundles",
        "IngressBodies",
        "HandlerClosures",
        "EpisodeBoundaries",
    ] {
        let items = Value::Array(Vec::new());
        let total_byte_length = 0;
        let inventory = json!({
            "schemaVersion": V3Schema::RecoveryInventory.version(),
            "planId": plan_id,
            "recoveryPlanReceipt": plan_receipt.to_embedded_value(),
            "category": category,
            "items": items,
            "itemCount": items.as_array().unwrap().len().to_string(),
            "totalByteLength": total_byte_length.to_string(),
            "itemVectorDigest": domain_digest(
                "cortexkit-chaos-aimock-recovery-inventory-items/v1",
                &items,
            ).unwrap(),
            "sourceJournalPrefixHeads": {
                "schemaVersion": "chaos.aimock-recovery-nested/v1",
                "tag": "SourceJournalPrefixHeads",
                "authority": fresh.fixture.adapter.journals
                    .replay(AUTHORITY_JOURNAL_ID).unwrap()
                    .latest_receipt().unwrap().to_embedded_value(),
                "episodes": null,
                "commands": null,
                "audit": fresh.fixture.adapter.journals
                    .replay(AUDIT_JOURNAL_ID).unwrap()
                    .latest_receipt().unwrap().to_embedded_value(),
            },
        });
        fresh
            .fixture
            .adapter
            .append_recovery_inventory(&canonical(&inventory))
            .unwrap();
        assert_eq!(fresh.fixture.adapter.lifecycle.phase, LifecyclePhase::Fresh);
    }
    assert!(
        fresh
            .fixture
            .adapter
            .recovery
            .as_ref()
            .unwrap()
            .is_complete()
    );

    let seal = {
        let recovery = fresh.fixture.adapter.recovery.as_ref().unwrap();
        let completion_vector = Value::Array(recovery.completion_entries.clone());
        let prerequisite_vector = elements
            .iter()
            .map(|element| {
                json!({
                    "schemaVersion": "chaos.aimock-recovery-nested/v1",
                    "tag": "AuthorityPrerequisiteVectorEntry",
                    "prerequisite": element["targetIdentity"]["prerequisite"],
                    "authorityReceipt": element["targetIdentity"]["authorityPriorReceipt"],
                    "evidenceReceipt": null,
                    "disposition": "VerifiedExistingExact",
                })
            })
            .collect::<Vec<_>>();
        let mut seal = sample_artifact(V3Schema::SafePrefixRecoveryCompleted, "capstone-seal");
        seal["campaignId"] =
            Value::String(fresh.fixture.adapter.roots.campaign_id().to_owned());
        seal["pvcUid"] = Value::String(fresh.fixture.adapter.roots.pvc_uid().to_owned());
        seal["volumeHandle"] =
            Value::String(fresh.fixture.adapter.roots.volume_handle().to_owned());
        seal["volumeGeneration"] =
            Value::String(fresh.fixture.adapter.roots.volume_generation().to_string());
        seal["volumeEnrollmentHeadDigest"] = Value::String(
            fresh
                .fixture
                .adapter
                .roots
                .volume_enrollment_head_digest()
                .to_owned(),
        );
        seal["oldReceiverEnrollmentDigest"] = Value::Null;
        seal["oldProcessActivationDigest"] = Value::Null;
        seal["newReceiverEnrollmentDigest"] = Value::String(digest(&fresh.enrollment.envelope));
        seal["newProcessActivationDigest"] = Value::String(digest(&fresh.activation_envelope));
        seal["priorAuthorityReceipt"] = fresh.freshness_receipt.to_embedded_value();
        seal["finalEpisodesHead"] =
            live_journal_head(&fresh.fixture.adapter.journals, EPISODE_JOURNAL_ID);
        seal["finalCommandsHead"] =
            live_journal_head(&fresh.fixture.adapter.journals, COMMAND_JOURNAL_ID);
        seal["finalAuditReceipt"] = fresh
            .fixture
            .adapter
            .journals
            .replay(AUDIT_JOURNAL_ID)
            .unwrap()
            .latest_receipt()
            .unwrap()
            .to_embedded_value();
        seal["recoveryPlanReceipt"] = recovery.plan_receipt.to_embedded_value();
        seal["orderedRepairCompletionVectorDigest"] = Value::String(
            domain_digest(
                "cortexkit-chaos-aimock-repair-completion-vector/v1",
                &completion_vector,
            )
            .unwrap(),
        );
        seal["orderedRepairCompletionCount"] =
            Value::String(recovery.completion_entries.len().to_string());
        seal["immutableBundlesInventoryReceipt"] = recovery.inventories["ImmutableBundles"]
            .0
            .to_embedded_value();
        seal["ingressBodiesInventoryReceipt"] =
            recovery.inventories["IngressBodies"].0.to_embedded_value();
        seal["handlerClosuresInventoryReceipt"] = recovery.inventories["HandlerClosures"]
            .0
            .to_embedded_value();
        seal["episodeBoundariesInventoryReceipt"] = recovery.inventories["EpisodeBoundaries"]
            .0
            .to_embedded_value();
        seal["authorityPrerequisiteVector"] = Value::Array(prerequisite_vector);
        seal["terminalSummary"] = Value::Array(Vec::new());
        seal["handlerSummary"] = Value::Array(Vec::new());
        seal["episodeBoundarySummary"] = Value::Array(Vec::new());
        seal["pendingRepairCount"] = Value::String("0".to_owned());
        seal["noPendingRepairs"] = Value::Bool(true);
        seal
    };
    let seal_receipt = fresh
        .fixture
        .adapter
        .append_recovery_seal(&canonical(&seal))
        .unwrap();
    assert_eq!(
        fresh.fixture.adapter.lifecycle.phase,
        LifecyclePhase::RecoverySealed
    );

    let readiness = readiness_payload(&fresh, &seal_receipt);
    let expected_volume = fresh.fixture.initial_volume.clone();
    let ready = fresh
        .fixture
        .adapter
        .finish_readiness(&canonical(&readiness))
        .unwrap();
    let authority_cut = ready.use_authority().unwrap();
    assert_eq!(
        authority_cut.volume_enrollment_head_digest(),
        expected_volume
    );
    assert_eq!(
        authority_cut.process_activation_digest(),
        digest(&fresh.activation_envelope)
    );
}

#[test]
fn two_kind_recovery_executes_once_and_completes_with_real_filesystem_state() {
    let mut fixture = lifecycle_adapter_fixture("two-kind-recovery");
    append_adapter_genesis(&mut fixture);
    let root = fixture.root.clone();
    let directories = &fixture.adapter.directories;

    let bundle_bytes = b"published by recovery";
    let temporary_name = format!(".cortexkit-tmp-{}", "1".repeat(64));
    let bundle_name = format!("{}.json", digest(bundle_bytes));
    let bundle_temporary_path = root
        .join(COMMAND_BUNDLES_ENTRY)
        .join(COMMAND_BUNDLE_SHA256_ENTRY)
        .join(&temporary_name);
    let bundle_path = bundle_temporary_path.with_file_name(&bundle_name);
    std::fs::write(&bundle_temporary_path, bundle_bytes).unwrap();
    std::fs::set_permissions(&bundle_temporary_path, Permissions::from_mode(0o640)).unwrap();

    let ingress_bytes = b"contradictory ingress body";
    let ingress_sha = digest(ingress_bytes);
    let ingress_name = format!("1-{ingress_sha}.bin");
    let ingress_path = root.join(INGRESS_BODIES_ENTRY).join(&ingress_name);
    std::fs::write(&ingress_path, ingress_bytes).unwrap();
    std::fs::set_permissions(&ingress_path, Permissions::from_mode(0o640)).unwrap();
    let first_repair_id = "2".repeat(64);
    let second_repair_id = "3".repeat(64);
    let quarantine_name = format!("{ingress_sha}-{second_repair_id}-{ingress_sha}.quarantine");
    let quarantine_path = root.join(QUARANTINE_ENTRY).join(&quarantine_name);

    let (orphan_target, orphan_disposition, orphan_operation) =
        orphan_publication_case(directories, &temporary_name, &bundle_name, bundle_bytes);
    let (ingress_target, ingress_disposition, ingress_operation) =
        ingress_quarantine_case(directories, &ingress_name, &quarantine_name);
    let elements = vec![
        plan_element(
            &first_repair_id,
            "ReconcileOrphanTemporary",
            &orphan_target,
            &orphan_disposition,
        ),
        plan_element(
            &second_repair_id,
            "ReconcileIngressBody",
            &ingress_target,
            &ingress_disposition,
        ),
    ];
    let plan_id = "4".repeat(64);
    let mut plan_value = sample_artifact(V3Schema::RecoveryPlan, "two-kind-plan");
    plan_value["planId"] = Value::String(plan_id.clone());
    plan_value["orderedIntents"] = Value::Array(elements.clone());
    let plan_heads = [
        journal_head(AUTHORITY_JOURNAL_ID, None),
        journal_head(EPISODE_JOURNAL_ID, None),
        journal_head(COMMAND_JOURNAL_ID, None),
        journal_head(AUDIT_JOURNAL_ID, None),
    ];
    for (head, field_name) in plan_heads.iter().zip([
        "preRecoveryAuthorityHead",
        "preRecoveryEpisodesHead",
        "preRecoveryCommandsHead",
        "preRecoveryAuditHead",
    ]) {
        plan_value[field_name] = head.clone();
    }
    let inventory_heads = plan_heads[1..].to_vec();
    bind_empty_pre_recovery_inventories(&mut plan_value, &inventory_heads);
    let plan = RecoveryPlan::parse(&canonical(&plan_value)).unwrap();
    let mut execution =
        RecoveryExecution::append_plan(plan, &mut fixture.adapter.journals).unwrap();
    let plan_receipt = execution.plan_receipt.clone();
    let activation = "5".repeat(64);

    let first_intent = intent_bytes(&plan_id, &plan_receipt, &elements[0], orphan_operation);
    let mut wrong_intent: Value = serde_json::from_slice(&first_intent).unwrap();
    wrong_intent["repairId"] = Value::String("f".repeat(64));
    assert_error_contains(
        execution.validate_intent(&canonical(&wrong_intent)),
        "current plan element",
    );
    let first_performed = execution
        .execute_intent_once(
            &first_intent,
            &mut fixture.adapter.journals,
            directories,
            &activation,
            &fixture.adapter.lifecycle,
            &fixture.adapter.roots,
        )
        .unwrap();
    let published_before_retry = std::fs::read(&bundle_path).unwrap();
    let published_metadata_before_retry = std::fs::metadata(&bundle_path).unwrap();
    assert_error_contains(
        execution.execute_intent_once(
            &first_intent,
            &mut fixture.adapter.journals,
            directories,
            &activation,
            &fixture.adapter.lifecycle,
            &fixture.adapter.roots,
        ),
        "differs from live dirfd observation",
    );
    assert_eq!(std::fs::read(&bundle_path).unwrap(), published_before_retry);
    let published_metadata_after_retry = std::fs::metadata(&bundle_path).unwrap();
    assert_eq!(
        (
            published_metadata_before_retry.dev(),
            published_metadata_before_retry.ino(),
            published_metadata_before_retry.len(),
            published_metadata_before_retry.mode(),
            published_metadata_before_retry.nlink(),
        ),
        (
            published_metadata_after_retry.dev(),
            published_metadata_after_retry.ino(),
            published_metadata_after_retry.len(),
            published_metadata_after_retry.mode(),
            published_metadata_after_retry.nlink(),
        )
    );
    let first_completion =
        filesystem_completion_bytes(&plan_id, &plan_receipt, &elements[0], &first_performed);
    execution
        .append_completion(
            &first_completion,
            &first_performed,
            &mut fixture.adapter.journals,
        )
        .unwrap();

    let second_intent = intent_bytes(&plan_id, &plan_receipt, &elements[1], ingress_operation);
    let second_performed = execution
        .execute_intent(
            &second_intent,
            &mut fixture.adapter.journals,
            directories,
            &activation,
            &fixture.adapter.lifecycle,
            &fixture.adapter.roots,
        )
        .unwrap();
    let second_completion =
        filesystem_completion_bytes(&plan_id, &plan_receipt, &elements[1], &second_performed);
    execution
        .append_completion(
            &second_completion,
            &second_performed,
            &mut fixture.adapter.journals,
        )
        .unwrap();

    assert!(!bundle_temporary_path.exists());
    assert_eq!(std::fs::read(&bundle_path).unwrap(), bundle_bytes);
    let bundle_metadata = std::fs::metadata(&bundle_path).unwrap();
    assert_eq!(bundle_metadata.mode() & 0o7777, 0o640);
    assert_eq!(bundle_metadata.nlink(), 1);
    assert!(!ingress_path.exists());
    assert_eq!(std::fs::read(&quarantine_path).unwrap(), ingress_bytes);
    let quarantine_metadata = std::fs::metadata(&quarantine_path).unwrap();
    assert_eq!(quarantine_metadata.mode() & 0o7777, 0o640);
    assert_eq!(quarantine_metadata.nlink(), 1);

    let observed_bundle = observed_entry(
        &directories.command_bundles,
        &bundle_name,
        "ImmutableCommandBundleT0",
    )
    .unwrap();
    let mut inventory_item = sample_definition(
        V3Schema::RecoveryInventory,
        "ImmutableBundleInventoryItem",
        "published-bundle",
    );
    inventory_item["bundleContentIdentity"] =
        observed_bundle["fileIdentity"]["contentIdentity"].clone();
    inventory_item["bundleFileIdentity"] = observed_bundle["fileIdentity"].clone();
    inventory_item["sourceT0Receipt"] = Value::Null;
    inventory_item["referenceStatus"] = Value::String("Unreferenced".to_owned());
    inventory_item["legalDisposition"] = Value::String("UnreferencedT0Retained".to_owned());
    append_inventories(
        &mut execution,
        &mut fixture.adapter.journals,
        directories,
        Some(inventory_item),
    );
    assert!(execution.is_complete());
}

#[test]
fn runner_event_genesis_arrival_emits_schema_valid_receiver_key_publication_on_wire() {
    let mut fixture = lifecycle_adapter_fixture("runner-event-genesis-arrival");
    let envelope = dual_envelope(
        V3Schema::NoPriorEnrollment,
        "NoPriorEnrollment",
        "cortexkit-chaos-no-prior-enrollment/v1",
        &fixture.no_prior,
        (&fixture.runner, &fixture.runner_signing),
        (&fixture.host, &fixture.host_signing),
    );
    let frame = runner_event_frame(
        "GenesisNoPriorEnrollment",
        "DualSignerEnvelope",
        V3Schema::NoPriorEnrollment,
        "NoPriorEnrollment",
        1,
        &envelope,
    );
    let (mut peer, reader) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut channel = post_bootstrap_test_channel(reader);
    let peer = std::thread::spawn(move || {
        peer.write_all(&(frame.len() as u64).to_be_bytes())
            .and_then(|()| peer.write_all(&frame))
            .unwrap();
        let mut prefix = [0_u8; crate::aimock_v3_transport::FRAME_PREFIX_BYTES];
        peer.read_exact(&mut prefix).unwrap();
        let mut publication = vec![0_u8; u64::from_be_bytes(prefix) as usize];
        peer.read_exact(&mut publication).unwrap();
        publication
    });
    let mut expected_sequence = 1;
    admit_one_runner_lifecycle_event(
        &mut channel,
        &mut fixture.adapter,
        &mut expected_sequence,
    )
    .expect("runner-delivered genesis is admitted and publishes its receiver key");
    let publication_bytes = peer.join().unwrap();
    let publication =
        parse_v3_artifact_for_parity(&publication_bytes, V3Schema::ReceiverKeyPublication)
            .expect("wire bytes validate against the receiver-key-publication schema");
    verify_receiver_key_publication(
        &publication_bytes,
        fixture.adapter.roots.connection_attempt_id(),
        &fixture.adapter.roots.connection_challenge(),
    )
    .expect("wire publication proves possession on the retained connection");
    let secret = fixture.adapter.receiver_secret.as_ref().unwrap();
    assert_eq!(publication["receiverId"], secret.receiver_id);
    assert_eq!(
        publication["receiverIncarnation"],
        secret.receiver_incarnation
    );
    assert_eq!(publication["enrollmentId"], secret.enrollment_id);
    assert_eq!(
        publication["receiverPublicKeySpkiBase64"],
        secret.spki_base64()
    );
    assert_eq!(
        fixture.adapter.lifecycle.phase,
        LifecyclePhase::GenesisProof
    );
    assert!(fixture.adapter.receiver_key_publication_emitted);
    assert_eq!(expected_sequence, 2);
    assert_eq!(
        fixture
            .adapter
            .journals
            .replay(AUTHORITY_JOURNAL_ID)
            .unwrap()
            .frames
            .len(),
        1
    );
}

#[test]
fn receiver_key_publication_pop_rejects_rebinding_to_another_connection() {
    let mut fixture = lifecycle_adapter_fixture("receiver-publication-connection-binding");
    append_adapter_genesis(&mut fixture);
    let (mut peer, stream) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut channel = post_bootstrap_test_channel(stream);
    let reader = std::thread::spawn(move || {
        let mut prefix = [0_u8; crate::aimock_v3_transport::FRAME_PREFIX_BYTES];
        peer.read_exact(&mut prefix).unwrap();
        let mut frame = vec![0_u8; u64::from_be_bytes(prefix) as usize];
        peer.read_exact(&mut frame).unwrap();
        frame
    });
    let emitted = fixture
        .adapter
        .emit_receiver_key_publication(&mut channel)
        .unwrap();
    assert_eq!(reader.join().unwrap(), emitted);

    let other_connection_attempt_id = "5".repeat(64);
    let rejection = verify_receiver_key_publication(
        &emitted,
        &other_connection_attempt_id,
        &fixture.adapter.roots.connection_challenge(),
    )
    .unwrap_err();
    assert_eq!(
        rejection.code,
        ReceiverKeyPublicationRejectionCode::ConnectionBindingMismatch
    );

    let mut rebound: Value = serde_json::from_slice(&emitted).unwrap();
    rebound["connectionAttemptId"] = Value::String(other_connection_attempt_id.clone());
    let rejection = verify_receiver_key_publication(
        &canonical(&rebound),
        &other_connection_attempt_id,
        &fixture.adapter.roots.connection_challenge(),
    )
    .unwrap_err();
    assert_eq!(
        rejection.code,
        ReceiverKeyPublicationRejectionCode::PossessionSignatureInvalid,
        "changing the connection field while retaining the POP must fail cryptographically"
    );
}

#[test]
fn receiver_key_publication_rejects_an_unpossessed_key_before_enrollment() {
    let mut fixture = lifecycle_adapter_fixture("receiver-publication-unpossessed-key");
    append_adapter_genesis(&mut fixture);
    let (mut peer, stream) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut channel = post_bootstrap_test_channel(stream);
    let reader = std::thread::spawn(move || {
        let mut prefix = [0_u8; crate::aimock_v3_transport::FRAME_PREFIX_BYTES];
        peer.read_exact(&mut prefix).unwrap();
        let mut frame = vec![0_u8; u64::from_be_bytes(prefix) as usize];
        peer.read_exact(&mut frame).unwrap();
        frame
    });
    let emitted = fixture
        .adapter
        .emit_receiver_key_publication(&mut channel)
        .unwrap();
    reader.join().unwrap();

    let rogue = test_signing_key(0xee);
    let mut rogue_spki = SPKI_PREFIX.to_vec();
    rogue_spki.extend_from_slice(rogue.verifying_key().as_bytes());
    let rogue_digest = digest(&rogue_spki);
    let mut unpossessed: Value = serde_json::from_slice(&emitted).unwrap();
    unpossessed["receiverKeyId"] = Value::String(format!("receiver:{rogue_digest}"));
    unpossessed["receiverSpkiSha256"] = Value::String(rogue_digest);
    unpossessed["receiverPublicKeySpkiBase64"] = Value::String(BASE64.encode(rogue_spki));
    let rejection = verify_receiver_key_publication(
        &canonical(&unpossessed),
        fixture.adapter.roots.connection_attempt_id(),
        &fixture.adapter.roots.connection_challenge(),
    )
    .unwrap_err();
    assert_eq!(
        rejection.code,
        ReceiverKeyPublicationRejectionCode::PossessionSignatureInvalid
    );
}

#[test]
fn receiver_key_publication_refuses_a_second_key_on_one_connection_before_store_effect() {
    let mut fixture = lifecycle_adapter_fixture("receiver-publication-second-key");
    append_adapter_genesis(&mut fixture);
    let (mut peer, stream) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut channel = post_bootstrap_test_channel(stream);
    let reader = std::thread::spawn(move || {
        let mut prefix = [0_u8; crate::aimock_v3_transport::FRAME_PREFIX_BYTES];
        peer.read_exact(&mut prefix).unwrap();
        let mut frame = vec![0_u8; u64::from_be_bytes(prefix) as usize];
        peer.read_exact(&mut frame).unwrap();
        frame
    });
    fixture
        .adapter
        .emit_receiver_key_publication(&mut channel)
        .unwrap();
    reader.join().unwrap();
    let receiver_key_id = fixture
        .adapter
        .receiver_secret
        .as_ref()
        .unwrap()
        .key_id
        .clone();
    let store_frames = fixture
        .adapter
        .journals
        .replay(AUTHORITY_JOURNAL_ID)
        .unwrap()
        .frames
        .len();

    let rejection = fixture
        .adapter
        .emit_receiver_key_publication(&mut channel)
        .unwrap_err();
    assert_eq!(
        rejection.code,
        ReceiverKeyPublicationRejectionCode::SecondPublication
    );
    assert_eq!(
        fixture.adapter.receiver_secret.as_ref().unwrap().key_id,
        receiver_key_id
    );
    assert_eq!(
        fixture
            .adapter
            .journals
            .replay(AUTHORITY_JOURNAL_ID)
            .unwrap()
            .frames
            .len(),
        store_frames,
        "the second-publication rejection cannot append a lifecycle record"
    );
}

#[test]
fn receiver_key_publication_refuses_byte_identical_publication_after_enrollment() {
    let mut fixture = lifecycle_adapter_fixture("receiver-publication-after-enrollment");
    let genesis_receipt = append_adapter_genesis(&mut fixture);
    let (mut peer, stream) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut channel = post_bootstrap_test_channel(stream);
    let reader = std::thread::spawn(move || {
        let mut prefix = [0_u8; crate::aimock_v3_transport::FRAME_PREFIX_BYTES];
        peer.read_exact(&mut prefix).unwrap();
        let mut frame = vec![0_u8; u64::from_be_bytes(prefix) as usize];
        peer.read_exact(&mut frame).unwrap();
        frame
    });
    let publication = fixture
        .adapter
        .emit_receiver_key_publication(&mut channel)
        .unwrap();
    assert_eq!(reader.join().unwrap(), publication);
    let material = fixture
        .adapter
        .receiver_secret
        .as_ref()
        .unwrap()
        .public_material();
    let enrollment =
        append_adapter_enrollment_with_material(&mut fixture, &genesis_receipt, material);
    assert_eq!(
        parse_v3_artifact_for_parity(&publication, V3Schema::ReceiverKeyPublication).unwrap()["receiverPublicKeySpkiBase64"],
        enrollment.payload["receiverPublicKeySpkiBase64"]
    );
    let store_frames = fixture
        .adapter
        .journals
        .replay(AUTHORITY_JOURNAL_ID)
        .unwrap()
        .frames
        .len();

    let rejection = fixture
        .adapter
        .emit_receiver_key_publication(&mut channel)
        .unwrap_err();
    assert_eq!(
        rejection.code,
        ReceiverKeyPublicationRejectionCode::PublicationAfterEnrollment
    );
    assert_eq!(
        fixture
            .adapter
            .journals
            .replay(AUTHORITY_JOURNAL_ID)
            .unwrap()
            .frames
            .len(),
        store_frames,
        "post-enrollment publication rejection must precede Store mutation"
    );
}

#[test]
fn runner_event_distinguishes_dishonest_volume_envelope_from_wrong_anchor() {
    let mut dishonest = lifecycle_adapter_fixture("runner-event-dishonest-volume-envelope");
    let mut no_prior = dishonest.no_prior.clone();
    let nested_bytes = canonical_bytes(&no_prior["signedVolumeHeadEnvelopeBytes"]).unwrap();
    let mut nested: Value = serde_json::from_slice(&nested_bytes).unwrap();
    nested["payloadSha256"] = Value::String("0".repeat(64));
    set_canonical_test_bytes(
        &mut no_prior["signedVolumeHeadEnvelopeBytes"],
        &canonical(&nested),
    );
    let dishonest_envelope = dual_envelope(
        V3Schema::NoPriorEnrollment,
        "NoPriorEnrollment",
        "cortexkit-chaos-no-prior-enrollment/v1",
        &no_prior,
        (&dishonest.runner, &dishonest.runner_signing),
        (&dishonest.host, &dishonest.host_signing),
    );
    let dishonest_frame = runner_event_frame(
        "GenesisNoPriorEnrollment",
        "DualSignerEnvelope",
        V3Schema::NoPriorEnrollment,
        "NoPriorEnrollment",
        1,
        &dishonest_envelope,
    );
    let rejection =
        admit_test_runner_frame(&mut dishonest.adapter, dishonest_frame).unwrap_err();
    assert_eq!(
        rejection.code,
        RunnerLifecycleAdmissionRejectionCode::EmbeddedVolumeEnvelopeMalformed
    );
    assert_eq!(rejection.detail, VOLUME_ENVELOPE_PAYLOAD_DIGEST_MISMATCH);

    let mut wrong_anchor = lifecycle_adapter_fixture("runner-event-wrong-volume-anchor");
    let mut no_prior = wrong_anchor.no_prior.clone();
    let nested_bytes = canonical_bytes(&no_prior["signedVolumeHeadEnvelopeBytes"]).unwrap();
    let nested: Value = serde_json::from_slice(&nested_bytes).unwrap();
    let payload_bytes = decode(&nested, "payloadBase64", MAX_LIFECYCLE_BYTES).unwrap();
    let mut payload: Value = serde_json::from_slice(&payload_bytes).unwrap();
    payload["immutableBundleRoot"] = Value::String("f".repeat(64));
    let honest_wrong_envelope = single_envelope(
        V3Schema::VolumeEnrollmentHead,
        "VolumeEnrollmentHead",
        "runner",
        "cortexkit-chaos-volume-enrollment-head/v1",
        &payload,
        &wrong_anchor.runner,
        &wrong_anchor.runner_signing,
    );
    set_canonical_test_bytes(
        &mut no_prior["signedVolumeHeadEnvelopeBytes"],
        &honest_wrong_envelope,
    );
    let no_prior_envelope = dual_envelope(
        V3Schema::NoPriorEnrollment,
        "NoPriorEnrollment",
        "cortexkit-chaos-no-prior-enrollment/v1",
        &no_prior,
        (&wrong_anchor.runner, &wrong_anchor.runner_signing),
        (&wrong_anchor.host, &wrong_anchor.host_signing),
    );
    let frame = runner_event_frame(
        "GenesisNoPriorEnrollment",
        "DualSignerEnvelope",
        V3Schema::NoPriorEnrollment,
        "NoPriorEnrollment",
        1,
        &no_prior_envelope,
    );
    let rejection = admit_test_runner_frame(&mut wrong_anchor.adapter, frame).unwrap_err();
    assert_eq!(
        rejection.code,
        RunnerLifecycleAdmissionRejectionCode::VolumePayloadAnchorMismatchQuarantined
    );
    assert_eq!(rejection.detail, VOLUME_PAYLOAD_ANCHOR_MISMATCH);
    assert_eq!(wrong_anchor.adapter.lifecycle.phase, LifecyclePhase::Empty);
    assert!(
        wrong_anchor
            .adapter
            .journals
            .replay(AUTHORITY_JOURNAL_ID)
            .unwrap()
            .frames
            .is_empty(),
        "quarantined join failure must have no Store authority effect"
    );
}

#[test]
fn runner_event_supersession_is_wired_but_empty_route_is_rejected() {
    let mut fixture = lifecycle_adapter_fixture("runner-event-supersession-wired");
    let mut supersession = sample_artifact(V3Schema::ReceiverSupersession, "supersession");
    patch_lifecycle_scope(&mut supersession, &fixture.admission);
    patch_lifecycle_volume(&mut supersession, &fixture.initial_volume);
    patch_lifecycle_validity(&mut supersession);
    supersession["activeMarkerDigest"] = Value::String(fixture.active_marker_digest.clone());
    supersession["newSidecarProcess"] = fixture.sidecar_process.clone();
    supersession["newConnectionChallengeBase64"] = Value::String(BASE64.encode([0_u8; 32]));
    let envelope = dual_envelope(
        V3Schema::ReceiverSupersession,
        "ReceiverSupersession",
        "cortexkit-chaos-aimock-receiver-supersession/v1",
        &supersession,
        (&fixture.runner, &fixture.runner_signing),
        (&fixture.host, &fixture.host_signing),
    );
    let frame = runner_event_frame(
        "ReceiverSupersession",
        "DualSignerEnvelope",
        V3Schema::ReceiverSupersession,
        "ReceiverSupersession",
        1,
        &envelope,
    );
    let rejection = admit_test_runner_frame(&mut fixture.adapter, frame).unwrap_err();
    assert_eq!(
        rejection.code,
        RunnerLifecycleAdmissionRejectionCode::LifecycleRecordRejected
    );
    assert!(
        rejection
            .detail
            .contains("completely replayed revoked authority")
    );
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Empty);
}

#[test]
fn runner_event_parser_has_named_vectors_for_each_framing_failure() {
    let payload = b"{}";
    let base = runner_event_frame(
        "GenesisNoPriorEnrollment",
        "DualSignerEnvelope",
        V3Schema::NoPriorEnrollment,
        "NoPriorEnrollment",
        1,
        payload,
    );
    let mut vectors = Vec::new();
    vectors.push((
        "event-envelope-invalid",
        b"{}".to_vec(),
        RunnerLifecycleAdmissionRejectionCode::EventEnvelopeInvalid,
    ));
    vectors.push((
        "sequence-gap",
        runner_event_frame(
            "GenesisNoPriorEnrollment",
            "DualSignerEnvelope",
            V3Schema::NoPriorEnrollment,
            "NoPriorEnrollment",
            2,
            payload,
        ),
        RunnerLifecycleAdmissionRejectionCode::SequenceMismatch,
    ));
    for (name, field_name, replacement, code) in [
        (
            "payload-base64-invalid",
            "payloadBytesBase64",
            Value::String("%%%".to_owned()),
            RunnerLifecycleAdmissionRejectionCode::PayloadEncodingInvalid,
        ),
        (
            "payload-length-mismatch",
            "payloadByteLength",
            Value::String("3".to_owned()),
            RunnerLifecycleAdmissionRejectionCode::PayloadLengthMismatch,
        ),
        (
            "payload-digest-mismatch",
            "payloadSha256",
            Value::String("0".repeat(64)),
            RunnerLifecycleAdmissionRejectionCode::PayloadDigestMismatch,
        ),
    ] {
        let mut value: Value = serde_json::from_slice(&base).unwrap();
        value[field_name] = replacement;
        vectors.push((name, canonical(&value), code));
    }
    let oversized = vec![b'x'; RUNNER_LIFECYCLE_EVENT_MAX_BYTES + 1];
    vectors.push((
        "payload-limit-exceeded",
        runner_event_frame(
            "GenesisNoPriorEnrollment",
            "DualSignerEnvelope",
            V3Schema::NoPriorEnrollment,
            "NoPriorEnrollment",
            1,
            &oversized,
        ),
        RunnerLifecycleAdmissionRejectionCode::PayloadLimitExceeded,
    ));
    vectors.push((
        "mapped-inner-envelope-invalid",
        base,
        RunnerLifecycleAdmissionRejectionCode::EventEnvelopeInvalid,
    ));
    for (name, frame, expected) in vectors {
        let rejection = parse_runner_lifecycle_event(&frame, 1)
            .expect_err("named malformed runner event must reject");
        assert_eq!(rejection.code, expected, "{name}: {}", rejection.detail);
    }
}

#[test]
fn post_readiness_revocation_arrival_has_named_refusal_vectors() {
    let fresh = fresh_lifecycle_fixture("production-driver-post-readiness-revocation");
    let FreshLifecycleFixture {
        fixture,
        enrollment,
        activation_envelope,
        activation_receipt,
        ..
    } = fresh;
    let roots = fixture.adapter.roots.clone();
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
    let root_for_writer = root.clone();
    let (mut peer, stream) = std::os::unix::net::UnixStream::pair().unwrap();
    let channel = post_bootstrap_test_channel(stream);
    let writer = std::thread::spawn(move || {
        let readiness_receipt = wait_for_authority_readiness_receipt(&root_for_writer);
        let mut revocation = sample_artifact(V3Schema::Revocation, "post-readiness");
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
        let mut quiescence_preimage = revocation["quiescenceEvidence"].clone();
        quiescence_preimage
            .as_object_mut()
            .unwrap()
            .remove("quiescenceEvidenceSha256");
        revocation["quiescenceEvidence"]["quiescenceEvidenceSha256"] = Value::String(
            domain_digest(
                "cortexkit-chaos-aimock-quiescence-evidence/v1",
                &quiescence_preimage,
            )
            .unwrap(),
        );
        revocation["finalAdmissionHeadDigest"] = Value::String(admission);
        revocation["priorAuthorityReceipt"] = readiness_receipt.to_embedded_value();
        let envelope = dual_envelope(
            V3Schema::Revocation,
            "Revocation",
            "cortexkit-chaos-aimock-revocation/v1",
            &revocation,
            (&runner, &runner_signing),
            (&host, &host_signing),
        );
        let accepted = runner_event_frame(
            "Revocation",
            "DualSignerEnvelope",
            V3Schema::Revocation,
            "Revocation",
            1,
            &envelope,
        );
        let sequence_guard = runner_event_frame(
            "Revocation",
            "DualSignerEnvelope",
            V3Schema::Revocation,
            "Revocation",
            3,
            &envelope,
        );
        write_test_runner_frame(&mut peer, &accepted).unwrap();
        write_test_runner_frame(&mut peer, &sequence_guard).unwrap();
        envelope
    });

    let rejection = drive_runner_lifecycle_events(channel, adapter)
        .expect_err("the retained production channel must examine the frame after revocation");
    assert_eq!(
        rejection.code,
        RunnerLifecycleAdmissionRejectionCode::SequenceMismatch,
        "{}",
        rejection.detail,
    );
    let revocation_envelope = writer.join().unwrap();
    let replay = authority_journal_replay_from_path(&root)
        .expect("the production driver authority journal remains replayable");
    let projected = replay_authority_lifecycle(
        &replay,
        &roots,
        LiveAuthorityLifecyclePhase::new(LifecyclePhase::Empty),
    )
    .expect("the production driver journal has a valid lifecycle projection");
    assert_eq!(projected.phase, LifecyclePhase::Revoked);
    let (retained_envelope, retained_receipt, retained_payload) = projected
        .revocation
        .as_ref()
        .expect("post-readiness revocation remains in the replay projection");
    assert_eq!(retained_envelope, &revocation_envelope);
    assert_eq!(
        Some(retained_receipt),
        replay.latest_receipt(),
        "revocation is the durable authority head",
    );
    assert_eq!(text(retained_payload, "tag").unwrap(), "Revocation");
}

#[test]
fn replacement_restart_reaches_authority_ready_through_production_driver() {
    let FreshLifecycleFixture {
        fixture,
        enrollment,
        activation_envelope,
        activation_receipt,
        ..
    } = fresh_lifecycle_fixture("production-driver-replacement-restart");
    let roots = fixture.adapter.roots.clone();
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
        no_prior,
        ead_admission,
        sidecar_process,
        ..
    } = fixture;

    let writer_root = root.clone();
    let writer_runner_signing = runner_signing.clone();
    let writer_host_signing = host_signing.clone();
    let writer_runner = runner.clone();
    let writer_host = host.clone();
    let writer_admission = admission.clone();
    let writer_initial_volume = initial_volume.clone();
    let writer_active_marker_digest = active_marker_digest.clone();
    let writer_enrollment_payload = enrollment.payload.clone();
    let writer_enrollment_envelope = enrollment.envelope.clone();
    let writer_activation_envelope = activation_envelope.clone();
    let writer_activation_receipt = activation_receipt.clone();
    let (mut peer, stream) = std::os::unix::net::UnixStream::pair().unwrap();
    let channel = post_bootstrap_test_channel(stream);
    let first_writer = std::thread::spawn(move || {
        let readiness_receipt = wait_for_authority_readiness_receipt(&writer_root);
        let mut revocation = sample_artifact(V3Schema::Revocation, "replacement-restart");
        patch_lifecycle_scope(&mut revocation, &writer_admission);
        patch_lifecycle_volume(&mut revocation, &writer_initial_volume);
        patch_lifecycle_validity(&mut revocation);
        revocation["activeMarkerDigest"] = Value::String(writer_active_marker_digest);
        copy_receiver_identity(&mut revocation, &writer_enrollment_payload);
        revocation["receiverEnrollmentDigest"] =
            Value::String(digest(&writer_enrollment_envelope));
        revocation["processActivationDigest"] =
            Value::String(digest(&writer_activation_envelope));
        revocation["processActivationReceipt"] = writer_activation_receipt.to_embedded_value();
        revocation["reason"] = Value::String("ReplacementRequired".to_owned());
        revocation["sequence"] = Value::String("1".to_owned());
        revocation["priorRevocationDigest"] = Value::String(ZERO_SHA256.to_owned());
        revocation["quiescenceEvidence"]["processActivationDigest"] =
            revocation["processActivationDigest"].clone();
        revocation["quiescenceEvidence"]["revocationReason"] = revocation["reason"].clone();
        let mut quiescence_preimage = revocation["quiescenceEvidence"].clone();
        quiescence_preimage
            .as_object_mut()
            .unwrap()
            .remove("quiescenceEvidenceSha256");
        revocation["quiescenceEvidence"]["quiescenceEvidenceSha256"] = Value::String(
            domain_digest(
                "cortexkit-chaos-aimock-quiescence-evidence/v1",
                &quiescence_preimage,
            )
            .unwrap(),
        );
        revocation["finalAdmissionHeadDigest"] = Value::String(writer_admission);
        revocation["priorAuthorityReceipt"] = readiness_receipt.to_embedded_value();
        let revocation_envelope = dual_envelope(
            V3Schema::Revocation,
            "Revocation",
            "cortexkit-chaos-aimock-revocation/v1",
            &revocation,
            (&writer_runner, &writer_runner_signing),
            (&writer_host, &writer_host_signing),
        );
        let accepted = runner_event_frame(
            "Revocation",
            "DualSignerEnvelope",
            V3Schema::Revocation,
            "Revocation",
            1,
            &revocation_envelope,
        );
        write_test_runner_frame(&mut peer, &accepted).unwrap();
        wait_for_authority_record_receipt(&writer_root, "Revocation");
        let sequence_guard = runner_event_frame(
            "Revocation",
            "DualSignerEnvelope",
            V3Schema::Revocation,
            "Revocation",
            3,
            &revocation_envelope,
        );
        write_test_runner_frame(&mut peer, &sequence_guard).unwrap();
        readiness_receipt
    });

    let first_rejection = drive_runner_lifecycle_events(channel, adapter)
        .expect_err("the genesis sidecar stops only after durable revocation");
    assert_eq!(
        first_rejection.code,
        RunnerLifecycleAdmissionRejectionCode::SequenceMismatch,
        "{}",
        first_rejection.detail,
    );
    let first_readiness_receipt = first_writer.join().unwrap();
    let replay = authority_journal_replay_from_path(&root)
        .expect("the revoked authority journal remains replayable");
    let projected = replay_authority_lifecycle(
        &replay,
        &roots,
        LiveAuthorityLifecyclePhase::new(LifecyclePhase::Empty),
    )
    .expect("the revoked authority lifecycle replays");
    assert_eq!(projected.phase, LifecyclePhase::Revoked);
    let (revocation_envelope, revocation_receipt, revocation_payload) = projected
        .revocation
        .as_ref()
        .expect("revocation is retained for replacement admission");
    let revocation_envelope = revocation_envelope.clone();
    let revocation_receipt = revocation_receipt.clone();
    let revocation_payload = revocation_payload.clone();
    drop(projected);
    drop(replay);

    let owner = RequiredStoreOwner {
        uid: unsafe { libc::geteuid() },
        gid: unsafe { libc::getegid() },
    };
    let pre_bootstrap = PreBootstrapReceiverStore::acquire(&root, owner)
        .expect("the replacement sidecar reacquires the same Store");
    let replacement_hardening = InheritedFdProcessHardeningProof {
        sidecar_process: sidecar_process.clone(),
        held_receiver_lock_evidence: no_prior["heldLockProof"].clone(),
        store_mount_identity: no_prior["storeMountIdentity"].clone(),
    };
    let replacement_adapter = AuthorityLifecycleAdapter::bootstrap_with_store(
        roots.clone(),
        replacement_hardening,
        Box::new(AdapterTestClock::fixed()),
        pre_bootstrap,
    )
    .expect("the replacement sidecar replays the revoked Store");
    assert_eq!(replacement_adapter.lifecycle.phase, LifecyclePhase::Revoked);

    let old_activation =
        signed_lifecycle_payload(&activation_envelope, V3Schema::ProcessActivation).unwrap();
    let mut supersession =
        sample_artifact(V3Schema::ReceiverSupersession, "replacement-restart");
    patch_lifecycle_scope(&mut supersession, &admission);
    patch_lifecycle_volume(&mut supersession, &initial_volume);
    patch_lifecycle_validity(&mut supersession);
    supersession["activeMarkerDigest"] = Value::String(active_marker_digest.clone());
    supersession["oldReceiverEnrollmentDigest"] = Value::String(digest(&enrollment.envelope));
    supersession["oldReceiverEnrollmentReceipt"] = enrollment.receipt.to_embedded_value();
    supersession["oldProcessActivationDigest"] = Value::String(digest(&activation_envelope));
    supersession["oldProcessActivationReceipt"] = activation_receipt.to_embedded_value();
    set_canonical_test_bytes(
        &mut supersession["oldRevocationEnvelopeBytes"],
        &revocation_envelope,
    );
    supersession["oldRevocationDigest"] = Value::String(digest(&revocation_envelope));
    supersession["oldRevocationReceipt"] = revocation_receipt.to_embedded_value();
    supersession["finalOldAuthorityHead"] = revocation_receipt.to_embedded_value();
    supersession["finalOldAdmissionHeadDigest"] =
        revocation_payload["finalAdmissionHeadDigest"].clone();
    supersession["oldBunProcess"] = old_activation["bunProcess"].clone();
    supersession["oldSidecarProcess"] = old_activation["sidecarProcess"].clone();
    supersession["oldBunDeath"]["process"] = supersession["oldBunProcess"].clone();
    supersession["oldSidecarDeath"]["process"] = supersession["oldSidecarProcess"].clone();
    supersession["receiverLockRelease"]["oldOwnerProcess"] =
        supersession["oldSidecarProcess"].clone();
    supersession["receiverLockRelease"]["lockDevice"] =
        no_prior["heldLockProof"]["lockDevice"].clone();
    supersession["receiverLockRelease"]["lockInode"] =
        no_prior["heldLockProof"]["lockInode"].clone();
    supersession["newSidecarProcess"] = sidecar_process.clone();
    supersession["newConnectionChallengeBase64"] = Value::String(BASE64.encode([0_u8; 32]));
    supersession["eadAdmission"] = ead_admission.clone();
    supersession["priorAuthorityReceipt"] = revocation_receipt.to_embedded_value();
    let supersession_envelope = dual_envelope(
        V3Schema::ReceiverSupersession,
        "ReceiverSupersession",
        "cortexkit-chaos-aimock-receiver-supersession/v1",
        &supersession,
        (&runner, &runner_signing),
        (&host, &host_signing),
    );

    let writer_root = root.clone();
    let writer_runner_signing = runner_signing.clone();
    let writer_host_signing = host_signing.clone();
    let writer_runner = runner.clone();
    let writer_host = host.clone();
    let writer_admission = admission.clone();
    let writer_initial_volume = initial_volume.clone();
    let writer_active_marker_digest = active_marker_digest.clone();
    let writer_no_prior = no_prior.clone();
    let writer_ead_admission = ead_admission.clone();
    let writer_sidecar_process = sidecar_process.clone();
    let (mut peer, stream) = std::os::unix::net::UnixStream::pair().unwrap();
    let channel = post_bootstrap_test_channel(stream);
    let replacement_writer = std::thread::spawn(move || {
        let supersession_frame = runner_event_frame(
            "ReceiverSupersession",
            "DualSignerEnvelope",
            V3Schema::ReceiverSupersession,
            "ReceiverSupersession",
            1,
            &supersession_envelope,
        );
        write_test_runner_frame(&mut peer, &supersession_frame).unwrap();
        let mut prefix = [0_u8; crate::aimock_v3_transport::FRAME_PREFIX_BYTES];
        peer.read_exact(&mut prefix).unwrap();
        let mut publication = vec![0_u8; u64::from_be_bytes(prefix) as usize];
        peer.read_exact(&mut publication).unwrap();
        let publication =
            parse_v3_artifact_for_parity(&publication, V3Schema::ReceiverKeyPublication)
                .unwrap();
        let supersession_receipt =
            wait_for_authority_record_receipt(&writer_root, "ReceiverSuperseded");

        let mut enrollment = sample_artifact(V3Schema::ReceiverEnrollment, "replacement-wire");
        patch_lifecycle_scope(&mut enrollment, &writer_admission);
        patch_lifecycle_volume(&mut enrollment, &writer_initial_volume);
        patch_lifecycle_validity(&mut enrollment);
        enrollment["activeMarkerDigest"] = Value::String(writer_active_marker_digest.clone());
        enrollment["receiverRole"] = Value::String("authority-sidecar".to_owned());
        for field_name in [
            "receiverId",
            "receiverIncarnation",
            "enrollmentId",
            "receiverKeyId",
            "receiverSpkiSha256",
            "receiverPublicKeySpkiBase64",
        ] {
            enrollment[field_name] = publication[field_name].clone();
        }
        enrollment["challengeBase64"] = publication["challengeBase64"].clone();
        enrollment["sidecarProcess"] = writer_sidecar_process.clone();
        enrollment["priorAuthorityReceipt"] = supersession_receipt.to_embedded_value();
        let enrollment_envelope = single_envelope(
            V3Schema::ReceiverEnrollment,
            "ReceiverEnrollment",
            "host-witness",
            "cortexkit-chaos-receiver-enrollment/v1",
            &enrollment,
            &writer_host,
            &writer_host_signing,
        );
        let enrollment_frame = runner_event_frame(
            "ReceiverEnrollment",
            "SingleSignerEnvelope",
            V3Schema::ReceiverEnrollment,
            "ReceiverEnrollment",
            2,
            &enrollment_envelope,
        );
        write_test_runner_frame(&mut peer, &enrollment_frame).unwrap();
        let replay_envelope = latest_authority_envelope(&writer_root, "StoreReplayHeadReceipt");
        let replay_payload =
            signed_lifecycle_payload(&replay_envelope, V3Schema::StoreReplayHeadReceipt)
                .unwrap();

        let mut volume = sample_artifact(V3Schema::VolumeEnrollmentHead, "replacement-volume");
        patch_lifecycle_scope(&mut volume, &writer_admission);
        patch_lifecycle_volume(&mut volume, &writer_initial_volume);
        volume["activeMarkerDigest"] = Value::String(writer_active_marker_digest.clone());
        volume["everEnrolled"] = Value::Bool(true);
        volume["sequence"] = Value::String("2".to_owned());
        volume["priorDigest"] = Value::String(writer_initial_volume.clone());
        volume["provisioningRecordDigest"] =
            writer_no_prior["provisioningRecordDigest"].clone();
        copy_lifecycle_head_vector(&mut volume, &replay_payload);
        set_lifecycle_head_vector_from_path(&mut volume, &writer_root);
        let volume_envelope = single_envelope(
            V3Schema::VolumeEnrollmentHead,
            "VolumeEnrollmentHead",
            "runner",
            "cortexkit-chaos-volume-enrollment-head/v1",
            &volume,
            &writer_runner,
            &writer_runner_signing,
        );
        let volume_frame = runner_event_frame(
            "VolumeEnrollmentHead",
            "SingleSignerEnvelope",
            V3Schema::VolumeEnrollmentHead,
            "VolumeEnrollmentHead",
            3,
            &volume_envelope,
        );
        write_test_runner_frame(&mut peer, &volume_frame).unwrap();
        let volume_receipt =
            wait_for_authority_record_receipt(&writer_root, "VolumeEnrollmentHeadAcknowledged");

        let volume_payload_bytes =
            signed_lifecycle_payload_bytes(&volume_envelope, V3Schema::VolumeEnrollmentHead)
                .unwrap();
        let mut replay_attestation = sample_artifact(
            V3Schema::StoreReplayHeadAttestation,
            "replacement-replay-attestation",
        );
        patch_lifecycle_scope(&mut replay_attestation, &writer_admission);
        patch_lifecycle_volume(&mut replay_attestation, &writer_initial_volume);
        patch_lifecycle_validity(&mut replay_attestation);
        replay_attestation["activeMarkerDigest"] =
            Value::String(writer_active_marker_digest.clone());
        set_canonical_test_bytes(
            &mut replay_attestation["storeReplayHeadReceiptEnvelopeBytes"],
            &replay_envelope,
        );
        replay_attestation["storeReplayHeadReceiptDigest"] =
            Value::String(digest(&replay_envelope));
        replay_attestation["storeMountIdentity"] =
            writer_no_prior["storeMountIdentity"].clone();
        replay_attestation["sidecarProcess"] = writer_sidecar_process.clone();
        copy_lifecycle_head_vector(&mut replay_attestation, &replay_payload);
        let replay_attestation_envelope = single_envelope(
            V3Schema::StoreReplayHeadAttestation,
            "StoreReplayHeadAttestation",
            "host-witness",
            "cortexkit-chaos-aimock-store-replay-head-attestation/v1",
            &replay_attestation,
            &writer_host,
            &writer_host_signing,
        );

        let mut activation =
            sample_artifact(V3Schema::ProcessActivation, "replacement-activation");
        patch_lifecycle_scope(&mut activation, &writer_admission);
        patch_lifecycle_volume(&mut activation, &digest(&volume_payload_bytes));
        patch_lifecycle_validity(&mut activation);
        copy_receiver_identity(&mut activation, &enrollment);
        activation["activeMarkerDigest"] = Value::String(writer_active_marker_digest.clone());
        activation["receiverEnrollmentDigest"] = Value::String(digest(&enrollment_envelope));
        activation["receiverEnrollmentReceipt"] =
            authority_record_receipt_from_path(&writer_root, "ReceiverEnrollment")
                .to_embedded_value();
        activation["challengeBase64"] = publication["challengeBase64"].clone();
        activation["sidecarProcess"] = writer_sidecar_process.clone();
        set_canonical_test_bytes(
            &mut activation["signedVolumeHeadEnvelopeBytes"],
            &volume_envelope,
        );
        activation["signedVolumeHeadEnvelopeSha256"] = Value::String(digest(&volume_envelope));
        activation["volumeHeadAcknowledgementReceipt"] = volume_receipt.to_embedded_value();
        set_canonical_test_bytes(
            &mut activation["storeReplayHeadReceiptEnvelopeBytes"],
            &replay_envelope,
        );
        activation["storeReplayHeadReceiptDigest"] = Value::String(digest(&replay_envelope));
        set_canonical_test_bytes(
            &mut activation["storeReplayHeadAttestationEnvelopeBytes"],
            &replay_attestation_envelope,
        );
        activation["storeReplayHeadAttestationDigest"] =
            Value::String(digest(&replay_attestation_envelope));
        activation["eadAdmission"] = writer_ead_admission.clone();
        activation["currentFreshnessHeadDigest"] = Value::String(ZERO_SHA256.to_owned());
        activation["priorAuthorityReceipt"] = volume_receipt.to_embedded_value();
        let activation_envelope = single_envelope(
            V3Schema::ProcessActivation,
            "ProcessActivation",
            "host-witness",
            "cortexkit-chaos-process-activation/v1",
            &activation,
            &writer_host,
            &writer_host_signing,
        );
        let activation_frame = runner_event_frame(
            "ProcessActivation",
            "SingleSignerEnvelope",
            V3Schema::ProcessActivation,
            "ProcessActivation",
            4,
            &activation_envelope,
        );
        write_test_runner_frame(&mut peer, &activation_frame).unwrap();
        let activation_receipt =
            wait_for_authority_record_receipt(&writer_root, "ProcessActivation");

        let mut freshness = sample_artifact(V3Schema::FreshnessHead, "replacement-freshness");
        patch_lifecycle_scope(&mut freshness, &writer_admission);
        patch_lifecycle_volume(
            &mut freshness,
            text(&activation, "volumeEnrollmentHeadDigest").unwrap(),
        );
        patch_lifecycle_validity(&mut freshness);
        copy_receiver_identity(&mut freshness, &enrollment);
        freshness["activeMarkerDigest"] = Value::String(writer_active_marker_digest);
        freshness["receiverEnrollmentDigest"] = Value::String(digest(&enrollment_envelope));
        freshness["processActivationDigest"] = Value::String(digest(&activation_envelope));
        freshness["processActivationReceipt"] = activation_receipt.to_embedded_value();
        freshness["eadAdmission"] = writer_ead_admission;
        freshness["sequence"] = Value::String("1".to_owned());
        freshness["priorFreshnessHeadDigest"] = Value::String(ZERO_SHA256.to_owned());
        freshness["priorAuthorityReceipt"] = activation_receipt.to_embedded_value();
        let freshness_envelope = single_envelope(
            V3Schema::FreshnessHead,
            "FreshnessHead",
            "host-witness",
            "cortexkit-chaos-freshness-head/v1",
            &freshness,
            &writer_host,
            &writer_host_signing,
        );
        let freshness_frame = runner_event_frame(
            "FreshnessHead",
            "SingleSignerEnvelope",
            V3Schema::FreshnessHead,
            "FreshnessHead",
            5,
            &freshness_envelope,
        );
        write_test_runner_frame(&mut peer, &freshness_frame).unwrap();
        let replacement_readiness = wait_for_authority_readiness_receipt(&writer_root);
        write_test_runner_frame(&mut peer, b"{}").unwrap();
        replacement_readiness
    });

    let terminal_rejection = drive_runner_lifecycle_events(channel, replacement_adapter)
        .expect_err("the replacement driver examines the frame after reaching readiness");
    assert_eq!(
        terminal_rejection.code,
        RunnerLifecycleAdmissionRejectionCode::EventEnvelopeInvalid,
        "{}",
        terminal_rejection.detail,
    );
    let replacement_readiness_receipt = replacement_writer.join().unwrap();
    assert_ne!(replacement_readiness_receipt, first_readiness_receipt);
    let replay = authority_journal_replay_from_path(&root)
        .expect("the replacement authority journal remains replayable");
    assert_eq!(
        text(&replay.frames.last().unwrap().value, "recordKind").unwrap(),
        "AuthorityReadiness",
    );
    let projected = replay_authority_lifecycle(
        &replay,
        &roots,
        LiveAuthorityLifecyclePhase::new(LifecyclePhase::Empty),
    )
    .expect("the replacement readiness lifecycle replays");
    assert_eq!(projected.phase, LifecyclePhase::Ready);
    assert_eq!(
        projected.current_start,
        Some(AuthorityRecordKind::ReceiverSuperseded),
    );
    drop(_cleanup);
}

#[test]
fn receiver_supersession_arrival_has_named_refusal_vectors() {
    let fixture = lifecycle_adapter_fixture("production-driver-supersession-dispatch");
    let mut supersession = sample_artifact(V3Schema::ReceiverSupersession, "driver-refusal");
    patch_lifecycle_scope(&mut supersession, &fixture.admission);
    patch_lifecycle_volume(&mut supersession, &fixture.initial_volume);
    patch_lifecycle_validity(&mut supersession);
    supersession["activeMarkerDigest"] = Value::String(fixture.active_marker_digest.clone());
    supersession["newSidecarProcess"] = fixture.sidecar_process.clone();
    supersession["newConnectionChallengeBase64"] = Value::String(BASE64.encode([0_u8; 32]));
    let supersession_envelope = dual_envelope(
        V3Schema::ReceiverSupersession,
        "ReceiverSupersession",
        "cortexkit-chaos-aimock-receiver-supersession/v1",
        &supersession,
        (&fixture.runner, &fixture.runner_signing),
        (&fixture.host, &fixture.host_signing),
    );
    let replacement = runner_event_frame(
        "ReceiverSupersession",
        "DualSignerEnvelope",
        V3Schema::ReceiverSupersession,
        "ReceiverSupersession",
        1,
        &supersession_envelope,
    );
    let AdapterFixture {
        _cleanup,
        root,
        adapter,
        ..
    } = fixture;
    let (peer, stream) = std::os::unix::net::UnixStream::pair().unwrap();
    let channel = post_bootstrap_test_channel(stream);
    let writer = spawn_test_runner_frame_writer(&peer, replacement);

    let rejection = drive_runner_lifecycle_events(channel, adapter)
        .expect_err("supersession without revoked replay must fail in the dispatcher");
    writer.join().unwrap();
    assert_eq!(
        rejection.code,
        RunnerLifecycleAdmissionRejectionCode::LifecycleRecordRejected,
    );
    assert!(
        rejection
            .detail
            .contains("completely replayed revoked authority"),
        "the dispatcher must remain the authoritative supersession gate",
    );
    assert_eq!(
        std::fs::metadata(root.join(AUTHORITY_JOURNAL_ID))
            .expect("the authority journal remains inspectable")
            .len(),
        0,
        "rejected supersession must not have a Store effect",
    );
}

fn assert_receiver_supersession_ead_rejection(vector_name: &str) {
    let mut revoked =
        revoked_lifecycle_fixture(&format!("receiver-supersession-ead-{vector_name}"));
    let mut ead_admission = revoked.fixture.ead_admission.clone();
    let (expected_code, expected_detail) = match vector_name {
        "campaign-anchor-mismatch" => {
            ead_admission["campaignId"] = Value::String("other-campaign".to_owned());
            (
                RunnerLifecycleAdmissionRejectionCode::SupersessionEadAnchorMismatch,
                SUPERSESSION_EAD_ANCHOR_MISMATCH,
            )
        }
        "admission-anchor-mismatch" => {
            ead_admission["admissionHeadSha256"] = Value::String("b".repeat(64));
            (
                RunnerLifecycleAdmissionRejectionCode::SupersessionEadAnchorMismatch,
                SUPERSESSION_EAD_ANCHOR_MISMATCH,
            )
        }
        "well-formed-campaign-decision-impostor" => {
            set_canonical_test_bytes(
                &mut ead_admission["eadDecision"],
                b"different internally valid EAD decision",
            );
            ead_admission["eadDecisionSha256"] = ead_admission["eadDecision"]["sha256"].clone();
            (
                RunnerLifecycleAdmissionRejectionCode::SupersessionEadDecisionMismatch,
                SUPERSESSION_EAD_DECISION_MISMATCH,
            )
        }
        _ => unreachable!(),
    };
    let envelope = receiver_supersession_envelope(&revoked, ead_admission, vector_name);
    let rejection = revoked
        .fixture
        .adapter
        .append_host_lifecycle_envelope(AuthorityRecordKind::ReceiverSuperseded, &envelope)
        .map_err(lifecycle_record_admission_rejection)
        .expect_err("a named supersession EAD refusal vector must reject");
    assert_eq!(rejection.code, expected_code, "{vector_name}");
    assert_eq!(rejection.detail, expected_detail, "{vector_name}");
    assert_eq!(
        revoked.fixture.adapter.lifecycle.phase,
        LifecyclePhase::Revoked,
        "{vector_name}: rejection must precede the supersession Store effect",
    );
    assert_eq!(
        revoked
            .fixture
            .adapter
            .journals
            .replay(AUTHORITY_JOURNAL_ID)
            .unwrap()
            .latest_receipt(),
        Some(&revoked.revocation_receipt),
        "{vector_name}: rejection must leave revocation as the durable authority head",
    );
}

#[test]
fn receiver_supersession_ead_campaign_anchor_mismatch_is_refused_by_name() {
    assert_receiver_supersession_ead_rejection("campaign-anchor-mismatch");
}

#[test]
fn receiver_supersession_ead_admission_anchor_mismatch_is_refused_by_name() {
    assert_receiver_supersession_ead_rejection("admission-anchor-mismatch");
}

#[test]
fn receiver_supersession_well_formed_ead_decision_impostor_is_refused_by_name() {
    assert_receiver_supersession_ead_rejection("well-formed-campaign-decision-impostor");
}

#[test]
fn receiver_supersession_exact_campaign_ead_binding_is_accepted() {
    let mut revoked = revoked_lifecycle_fixture("receiver-supersession-ead-positive-control");
    let campaign_ead = revoked.fixture.ead_admission.clone();
    let envelope = receiver_supersession_envelope(
        &revoked,
        campaign_ead.clone(),
        "campaign-binding-positive-control",
    );
    revoked
        .fixture
        .adapter
        .append_host_lifecycle_envelope(AuthorityRecordKind::ReceiverSuperseded, &envelope)
        .expect("the exact campaign EAD binding must pass supersession admission");
    assert_eq!(
        revoked.fixture.adapter.lifecycle.phase,
        LifecyclePhase::Superseded,
    );
    assert_eq!(
        field(
            revoked
                .fixture
                .adapter
                .lifecycle
                .current_start_payload
                .as_ref()
                .expect("accepted supersession becomes the current lifecycle start"),
            "eadAdmission",
        )
        .unwrap(),
        &campaign_ead,
    );
}

#[test]
fn runner_lifecycle_round_trip_walks_empty_to_fresh_and_accepts_a_second_freshness_head() {
    let mut fixture = lifecycle_adapter_fixture("runner-lifecycle-empty-to-fresh");
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Empty);
    let no_prior_envelope = dual_envelope(
        V3Schema::NoPriorEnrollment,
        "NoPriorEnrollment",
        "cortexkit-chaos-no-prior-enrollment/v1",
        &fixture.no_prior,
        (&fixture.runner, &fixture.runner_signing),
        (&fixture.host, &fixture.host_signing),
    );
    let genesis_frame = runner_event_frame(
        "GenesisNoPriorEnrollment",
        "DualSignerEnvelope",
        V3Schema::NoPriorEnrollment,
        "NoPriorEnrollment",
        1,
        &no_prior_envelope,
    );
    let (mut peer, stream) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut channel = post_bootstrap_test_channel(stream);
    let peer_task = std::thread::spawn(move || {
        peer.write_all(&(genesis_frame.len() as u64).to_be_bytes())
            .and_then(|()| peer.write_all(&genesis_frame))
            .unwrap();
        let mut prefix = [0_u8; crate::aimock_v3_transport::FRAME_PREFIX_BYTES];
        peer.read_exact(&mut prefix).unwrap();
        let mut publication = vec![0_u8; u64::from_be_bytes(prefix) as usize];
        peer.read_exact(&mut publication).unwrap();
        (peer, publication)
    });
    let mut expected_sequence = 1;
    admit_one_runner_lifecycle_event(
        &mut channel,
        &mut fixture.adapter,
        &mut expected_sequence,
    )
    .expect("runner-delivered genesis is admitted");
    let (peer, publication_bytes) = peer_task.join().unwrap();
    let publication =
        parse_v3_artifact_for_parity(&publication_bytes, V3Schema::ReceiverKeyPublication)
            .unwrap();
    assert_eq!(
        fixture.adapter.lifecycle.phase,
        LifecyclePhase::GenesisProof
    );
    let genesis_receipt = fixture
        .adapter
        .journals
        .replay(AUTHORITY_JOURNAL_ID)
        .unwrap()
        .latest_receipt()
        .unwrap()
        .clone();

    let mut enrollment = sample_artifact(V3Schema::ReceiverEnrollment, "wire-enrollment");
    patch_lifecycle_scope(&mut enrollment, &fixture.admission);
    patch_lifecycle_volume(&mut enrollment, &fixture.initial_volume);
    patch_lifecycle_validity(&mut enrollment);
    enrollment["activeMarkerDigest"] = Value::String(fixture.active_marker_digest.clone());
    enrollment["receiverRole"] = Value::String("authority-sidecar".to_owned());
    for field_name in [
        "receiverId",
        "receiverIncarnation",
        "enrollmentId",
        "receiverKeyId",
        "receiverSpkiSha256",
        "receiverPublicKeySpkiBase64",
    ] {
        enrollment[field_name] = publication[field_name].clone();
    }
    enrollment["challengeBase64"] = publication["challengeBase64"].clone();
    enrollment["sidecarProcess"] = fixture.sidecar_process.clone();
    enrollment["priorAuthorityReceipt"] = genesis_receipt.to_embedded_value();
    let enrollment_envelope = single_envelope(
        V3Schema::ReceiverEnrollment,
        "ReceiverEnrollment",
        "host-witness",
        "cortexkit-chaos-receiver-enrollment/v1",
        &enrollment,
        &fixture.host,
        &fixture.host_signing,
    );
    let enrollment_frame = runner_event_frame(
        "ReceiverEnrollment",
        "SingleSignerEnvelope",
        V3Schema::ReceiverEnrollment,
        "ReceiverEnrollment",
        2,
        &enrollment_envelope,
    );
    let writer = spawn_test_runner_frame_writer(&peer, enrollment_frame);
    admit_one_runner_lifecycle_event(
        &mut channel,
        &mut fixture.adapter,
        &mut expected_sequence,
    )
    .expect("host-witness enrollment is admitted and mints Store replay evidence");
    writer.join().unwrap();
    assert_eq!(
        fixture.adapter.lifecycle.phase,
        LifecyclePhase::ReplayAttested
    );
    let enrollment_step = EnrollmentStep {
        payload: enrollment,
        envelope: enrollment_envelope,
        receipt: fixture
            .adapter
            .lifecycle
            .enrollment
            .as_ref()
            .unwrap()
            .1
            .clone(),
    };
    let replay_envelope = fixture
        .adapter
        .lifecycle
        .store_replay
        .as_ref()
        .unwrap()
        .envelope
        .clone();
    let replay_payload =
        signed_lifecycle_payload(&replay_envelope, V3Schema::StoreReplayHeadReceipt).unwrap();
    assert_eq!(replay_payload["replayCompleted"], true);

    let volume_envelope = adapter_volume_envelope(&fixture);
    let volume_frame = runner_event_frame(
        "VolumeEnrollmentHead",
        "SingleSignerEnvelope",
        V3Schema::VolumeEnrollmentHead,
        "VolumeEnrollmentHead",
        3,
        &volume_envelope,
    );
    let writer = spawn_test_runner_frame_writer(&peer, volume_frame);
    admit_one_runner_lifecycle_event(
        &mut channel,
        &mut fixture.adapter,
        &mut expected_sequence,
    )
    .expect("runner volume head arrival is durably acknowledged");
    writer.join().unwrap();
    assert_eq!(
        fixture.adapter.lifecycle.phase,
        LifecyclePhase::VolumeAcknowledged,
        "ReplayAttested -> VolumeAcknowledged must be observed on the runner admission path"
    );
    let volume_receipt = fixture
        .adapter
        .lifecycle
        .volume_acknowledgement
        .as_ref()
        .unwrap()
        .1
        .clone();

    let activation_envelope = adapter_activation_envelope(
        &fixture,
        &enrollment_step,
        &volume_envelope,
        &volume_receipt,
    );
    let activation_frame = runner_event_frame(
        "ProcessActivation",
        "SingleSignerEnvelope",
        V3Schema::ProcessActivation,
        "ProcessActivation",
        4,
        &activation_envelope,
    );
    let writer = spawn_test_runner_frame_writer(&peer, activation_frame);
    admit_one_runner_lifecycle_event(
        &mut channel,
        &mut fixture.adapter,
        &mut expected_sequence,
    )
    .expect("host-witness process activation arrival is admitted");
    writer.join().unwrap();
    assert_eq!(
        fixture.adapter.lifecycle.phase,
        LifecyclePhase::Activated,
        "VolumeAcknowledged -> Activated must be observed on the runner admission path"
    );
    let activation_receipt = fixture
        .adapter
        .lifecycle
        .activation
        .as_ref()
        .unwrap()
        .1
        .clone();

    let freshness_envelope = adapter_freshness_envelope(
        &fixture,
        &enrollment_step,
        &activation_envelope,
        &activation_receipt,
    );
    let freshness_frame = runner_event_frame(
        "FreshnessHead",
        "SingleSignerEnvelope",
        V3Schema::FreshnessHead,
        "FreshnessHead",
        5,
        &freshness_envelope,
    );
    let writer = spawn_test_runner_frame_writer(&peer, freshness_frame);
    admit_one_runner_lifecycle_event(
        &mut channel,
        &mut fixture.adapter,
        &mut expected_sequence,
    )
    .expect("first host-witness freshness head arrival is admitted");
    writer.join().unwrap();
    assert_eq!(
        fixture.adapter.lifecycle.phase,
        LifecyclePhase::Fresh,
        "Activated -> Fresh must be observed on the runner admission path"
    );
    let first_freshness_receipt = fixture
        .adapter
        .lifecycle
        .freshness
        .as_ref()
        .unwrap()
        .1
        .clone();

    let second_freshness_envelope = adapter_freshness_envelope(
        &fixture,
        &enrollment_step,
        &activation_envelope,
        &activation_receipt,
    );
    let second_payload =
        signed_lifecycle_payload(&second_freshness_envelope, V3Schema::FreshnessHead).unwrap();
    assert_eq!(second_payload["sequence"], "2");
    assert_eq!(
        second_payload["priorFreshnessHeadDigest"],
        digest(&freshness_envelope)
    );
    let second_freshness_frame = runner_event_frame(
        "FreshnessHead",
        "SingleSignerEnvelope",
        V3Schema::FreshnessHead,
        "FreshnessHead",
        6,
        &second_freshness_envelope,
    );
    let writer = spawn_test_runner_frame_writer(&peer, second_freshness_frame);
    admit_one_runner_lifecycle_event(
        &mut channel,
        &mut fixture.adapter,
        &mut expected_sequence,
    )
    .expect("a monotonic Fresh -> Fresh head is legal");
    writer.join().unwrap();
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Fresh);
    assert_ne!(
        fixture.adapter.lifecycle.freshness.as_ref().unwrap().1,
        first_freshness_receipt
    );
    assert_eq!(expected_sequence, 7);
    assert_eq!(
        fixture
            .adapter
            .journals
            .replay(AUTHORITY_JOURNAL_ID)
            .unwrap()
            .frames
            .len(),
        7
    );
}

#[test]
fn volume_head_arrival_has_named_refusal_vectors() {
    let (mut fixture, genesis_receipt, enrollment) =
        enrolled_lifecycle_fixture("volume-arrival-refusal-vectors");
    append_adapter_replay(&mut fixture, &enrollment);
    let valid_envelope = adapter_volume_envelope(&fixture);
    let valid_payload =
        signed_lifecycle_payload(&valid_envelope, V3Schema::VolumeEnrollmentHead).unwrap();

    let rogue_signing = test_signing_key(0xa1);
    let rogue = trusted_key("runner", "rogue-volume-runner", &rogue_signing);
    let wrong_signer = single_envelope(
        V3Schema::VolumeEnrollmentHead,
        "VolumeEnrollmentHead",
        "runner",
        "cortexkit-chaos-volume-enrollment-head/v1",
        &valid_payload,
        &rogue,
        &rogue_signing,
    );
    assert_runner_arrival_rejection(
        &mut fixture.adapter,
        "VolumeEnrollmentHead",
        V3Schema::VolumeEnrollmentHead,
        "VolumeEnrollmentHead",
        &wrong_signer,
        RunnerLifecycleAdmissionRejectionCode::VolumeHeadWrongSigner,
        "volume-wrong-signer",
    );

    let mut receipt_mismatch = valid_payload.clone();
    receipt_mismatch["authorityReceipt"] = genesis_receipt.to_embedded_value();
    let (device, inode) = fixture.adapter.journals.authority.descriptor_identity();
    receipt_mismatch["authorityHead"] = json!({
        "schemaVersion": "chaos.aimock-journal-head-binding/v1",
        "tag": "JournalHeadBinding",
        "journalId": AUTHORITY_JOURNAL_ID,
        "fileIdentity": {"device": device, "inode": inode},
        "sequence": genesis_receipt.sequence(),
        "endOffset": genesis_receipt.end_offset(),
        "headDigest": genesis_receipt.head_digest(),
    });
    let receipt_mismatch = single_envelope(
        V3Schema::VolumeEnrollmentHead,
        "VolumeEnrollmentHead",
        "runner",
        "cortexkit-chaos-volume-enrollment-head/v1",
        &receipt_mismatch,
        &fixture.runner,
        &fixture.runner_signing,
    );
    assert_runner_arrival_rejection(
        &mut fixture.adapter,
        "VolumeEnrollmentHead",
        V3Schema::VolumeEnrollmentHead,
        "VolumeEnrollmentHead",
        &receipt_mismatch,
        RunnerLifecycleAdmissionRejectionCode::VolumeHeadDigestOrReceiptMismatch,
        "volume-replay-receipt-mismatch",
    );

    let mut sequence_violation = valid_payload.clone();
    sequence_violation["sequence"] = Value::String("3".to_owned());
    let sequence_violation = single_envelope(
        V3Schema::VolumeEnrollmentHead,
        "VolumeEnrollmentHead",
        "runner",
        "cortexkit-chaos-volume-enrollment-head/v1",
        &sequence_violation,
        &fixture.runner,
        &fixture.runner_signing,
    );
    assert_runner_arrival_rejection(
        &mut fixture.adapter,
        "VolumeEnrollmentHead",
        V3Schema::VolumeEnrollmentHead,
        "VolumeEnrollmentHead",
        &sequence_violation,
        RunnerLifecycleAdmissionRejectionCode::VolumeHeadSequenceOrPriorDigestViolation,
        "volume-sequence-gap",
    );

    let mut prior_digest_violation = valid_payload;
    prior_digest_violation["priorDigest"] = Value::String(ZERO_SHA256.to_owned());
    let prior_digest_violation = single_envelope(
        V3Schema::VolumeEnrollmentHead,
        "VolumeEnrollmentHead",
        "runner",
        "cortexkit-chaos-volume-enrollment-head/v1",
        &prior_digest_violation,
        &fixture.runner,
        &fixture.runner_signing,
    );
    assert_runner_arrival_rejection(
        &mut fixture.adapter,
        "VolumeEnrollmentHead",
        V3Schema::VolumeEnrollmentHead,
        "VolumeEnrollmentHead",
        &prior_digest_violation,
        RunnerLifecycleAdmissionRejectionCode::VolumeHeadSequenceOrPriorDigestViolation,
        "volume-prior-digest-violation",
    );

    fixture
        .adapter
        .lifecycle
        .phase
        .set(LifecyclePhase::Enrolled);
    assert_runner_arrival_rejection(
        &mut fixture.adapter,
        "VolumeEnrollmentHead",
        V3Schema::VolumeEnrollmentHead,
        "VolumeEnrollmentHead",
        &valid_envelope,
        RunnerLifecycleAdmissionRejectionCode::VolumeHeadPhaseIllegalArrival,
        "volume-phase-illegal-arrival",
    );
}

#[test]
fn process_activation_refuses_signed_volume_head_envelope_digest_disagreement() {
    let (mut fixture, _, enrollment) =
        enrolled_lifecycle_fixture("activation-volume-envelope-digest-disagreement");
    append_adapter_replay(&mut fixture, &enrollment);
    let (volume_envelope, volume_receipt) = append_adapter_volume(&mut fixture);
    let valid_envelope =
        adapter_activation_envelope(&fixture, &enrollment, &volume_envelope, &volume_receipt);
    let mut disagreement =
        signed_lifecycle_payload(&valid_envelope, V3Schema::ProcessActivation).unwrap();
    disagreement["signedVolumeHeadEnvelopeSha256"] = Value::String("f".repeat(64));
    let disagreement = single_envelope(
        V3Schema::ProcessActivation,
        "ProcessActivation",
        "host-witness",
        "cortexkit-chaos-process-activation/v1",
        &disagreement,
        &fixture.host,
        &fixture.host_signing,
    );

    assert_runner_arrival_rejection(
        &mut fixture.adapter,
        "ProcessActivation",
        V3Schema::ProcessActivation,
        "ProcessActivation",
        &disagreement,
        RunnerLifecycleAdmissionRejectionCode::ProcessActivationDigestOrReceiptMismatch,
        "activation-volume-envelope-digest-disagreement",
    );
}

#[test]
fn process_activation_arrival_has_named_refusal_vectors() {
    let (mut fixture, _, enrollment) =
        enrolled_lifecycle_fixture("activation-arrival-refusal-vectors");
    append_adapter_replay(&mut fixture, &enrollment);
    let (volume_envelope, volume_receipt) = append_adapter_volume(&mut fixture);
    let valid_envelope =
        adapter_activation_envelope(&fixture, &enrollment, &volume_envelope, &volume_receipt);
    let valid_payload =
        signed_lifecycle_payload(&valid_envelope, V3Schema::ProcessActivation).unwrap();

    let rogue_signing = test_signing_key(0xa2);
    let rogue = trusted_key("host-witness", "rogue-activation-host", &rogue_signing);
    let wrong_signer = single_envelope(
        V3Schema::ProcessActivation,
        "ProcessActivation",
        "host-witness",
        "cortexkit-chaos-process-activation/v1",
        &valid_payload,
        &rogue,
        &rogue_signing,
    );
    assert_runner_arrival_rejection(
        &mut fixture.adapter,
        "ProcessActivation",
        V3Schema::ProcessActivation,
        "ProcessActivation",
        &wrong_signer,
        RunnerLifecycleAdmissionRejectionCode::ProcessActivationWrongSigner,
        "activation-wrong-signer",
    );

    let mut digest_mismatch = valid_payload.clone();
    digest_mismatch["receiverEnrollmentDigest"] = Value::String("f".repeat(64));
    let digest_mismatch = single_envelope(
        V3Schema::ProcessActivation,
        "ProcessActivation",
        "host-witness",
        "cortexkit-chaos-process-activation/v1",
        &digest_mismatch,
        &fixture.host,
        &fixture.host_signing,
    );
    assert_runner_arrival_rejection(
        &mut fixture.adapter,
        "ProcessActivation",
        V3Schema::ProcessActivation,
        "ProcessActivation",
        &digest_mismatch,
        RunnerLifecycleAdmissionRejectionCode::ProcessActivationDigestOrReceiptMismatch,
        "activation-enrollment-digest-mismatch",
    );

    let mut receipt_mismatch = valid_payload;
    receipt_mismatch["priorAuthorityReceipt"]["sequence"] = Value::String("999".to_owned());
    let receipt_mismatch = single_envelope(
        V3Schema::ProcessActivation,
        "ProcessActivation",
        "host-witness",
        "cortexkit-chaos-process-activation/v1",
        &receipt_mismatch,
        &fixture.host,
        &fixture.host_signing,
    );
    assert_runner_arrival_rejection(
        &mut fixture.adapter,
        "ProcessActivation",
        V3Schema::ProcessActivation,
        "ProcessActivation",
        &receipt_mismatch,
        RunnerLifecycleAdmissionRejectionCode::ProcessActivationDigestOrReceiptMismatch,
        "activation-prior-receipt-mismatch",
    );

    fixture
        .adapter
        .lifecycle
        .phase
        .set(LifecyclePhase::ReplayAttested);
    assert_runner_arrival_rejection(
        &mut fixture.adapter,
        "ProcessActivation",
        V3Schema::ProcessActivation,
        "ProcessActivation",
        &valid_envelope,
        RunnerLifecycleAdmissionRejectionCode::ProcessActivationPhaseIllegalArrival,
        "activation-phase-illegal-arrival",
    );
}

#[test]
fn freshness_head_arrival_has_named_refusal_vectors() {
    let (mut fixture, _, enrollment) =
        enrolled_lifecycle_fixture("freshness-arrival-refusal-vectors");
    append_adapter_replay(&mut fixture, &enrollment);
    let (volume_envelope, volume_receipt) = append_adapter_volume(&mut fixture);
    let (activation_envelope, activation_receipt) =
        append_adapter_activation(&mut fixture, &enrollment, &volume_envelope, &volume_receipt);
    let valid_envelope = adapter_freshness_envelope(
        &fixture,
        &enrollment,
        &activation_envelope,
        &activation_receipt,
    );
    let valid_payload =
        signed_lifecycle_payload(&valid_envelope, V3Schema::FreshnessHead).unwrap();

    let rogue_signing = test_signing_key(0xa3);
    let rogue = trusted_key("host-witness", "rogue-freshness-host", &rogue_signing);
    let wrong_signer = single_envelope(
        V3Schema::FreshnessHead,
        "FreshnessHead",
        "host-witness",
        "cortexkit-chaos-freshness-head/v1",
        &valid_payload,
        &rogue,
        &rogue_signing,
    );
    assert_runner_arrival_rejection(
        &mut fixture.adapter,
        "FreshnessHead",
        V3Schema::FreshnessHead,
        "FreshnessHead",
        &wrong_signer,
        RunnerLifecycleAdmissionRejectionCode::FreshnessHeadWrongSigner,
        "freshness-wrong-signer",
    );

    let mut digest_mismatch = valid_payload.clone();
    digest_mismatch["processActivationDigest"] = Value::String("f".repeat(64));
    let digest_mismatch = single_envelope(
        V3Schema::FreshnessHead,
        "FreshnessHead",
        "host-witness",
        "cortexkit-chaos-freshness-head/v1",
        &digest_mismatch,
        &fixture.host,
        &fixture.host_signing,
    );
    assert_runner_arrival_rejection(
        &mut fixture.adapter,
        "FreshnessHead",
        V3Schema::FreshnessHead,
        "FreshnessHead",
        &digest_mismatch,
        RunnerLifecycleAdmissionRejectionCode::FreshnessHeadDigestOrReceiptMismatch,
        "freshness-activation-digest-mismatch",
    );

    let mut sequence_violation = valid_payload.clone();
    sequence_violation["sequence"] = Value::String("2".to_owned());
    let sequence_violation = single_envelope(
        V3Schema::FreshnessHead,
        "FreshnessHead",
        "host-witness",
        "cortexkit-chaos-freshness-head/v1",
        &sequence_violation,
        &fixture.host,
        &fixture.host_signing,
    );
    assert_runner_arrival_rejection(
        &mut fixture.adapter,
        "FreshnessHead",
        V3Schema::FreshnessHead,
        "FreshnessHead",
        &sequence_violation,
        RunnerLifecycleAdmissionRejectionCode::FreshnessHeadSequenceOrPriorDigestViolation,
        "freshness-sequence-gap",
    );

    let mut prior_digest_violation = valid_payload;
    prior_digest_violation["priorFreshnessHeadDigest"] = Value::String("f".repeat(64));
    let prior_digest_violation = single_envelope(
        V3Schema::FreshnessHead,
        "FreshnessHead",
        "host-witness",
        "cortexkit-chaos-freshness-head/v1",
        &prior_digest_violation,
        &fixture.host,
        &fixture.host_signing,
    );
    assert_runner_arrival_rejection(
        &mut fixture.adapter,
        "FreshnessHead",
        V3Schema::FreshnessHead,
        "FreshnessHead",
        &prior_digest_violation,
        RunnerLifecycleAdmissionRejectionCode::FreshnessHeadSequenceOrPriorDigestViolation,
        "freshness-prior-digest-violation",
    );

    fixture
        .adapter
        .lifecycle
        .phase
        .set(LifecyclePhase::VolumeAcknowledged);
    assert_runner_arrival_rejection(
        &mut fixture.adapter,
        "FreshnessHead",
        V3Schema::FreshnessHead,
        "FreshnessHead",
        &valid_envelope,
        RunnerLifecycleAdmissionRejectionCode::FreshnessHeadPhaseIllegalArrival,
        "freshness-phase-illegal-arrival",
    );
}

#[test]
fn store_replay_head_mint_refuses_when_descriptor_replay_does_not_complete() {
    let (mut fixture, _, _) = enrolled_lifecycle_fixture("replay-mint-incomplete");
    let mut command_journal = std::fs::OpenOptions::new()
        .append(true)
        .open(fixture.root.join(COMMAND_JOURNAL_ID))
        .unwrap();
    command_journal.write_all(b"truncated-frame").unwrap();
    command_journal.sync_all().unwrap();

    assert_error_contains(
        fixture.adapter.mint_store_replay_head_receipt(),
        "ReplayNotCompleted",
    );
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Enrolled);
    assert_eq!(
        fixture
            .adapter
            .journals
            .replay(AUTHORITY_JOURNAL_ID)
            .unwrap()
            .frames
            .len(),
        2,
        "an incomplete replay cannot emit replayCompleted:true",
    );
}

#[test]
fn store_replay_head_mint_refuses_when_receiver_lock_is_not_held() {
    let (mut fixture, _, _) = enrolled_lifecycle_fixture("replay-mint-lock-released");
    assert_eq!(
        unsafe {
            libc::flock(
                fixture.adapter.receiver_lock.descriptor.as_raw_fd(),
                libc::LOCK_UN,
            )
        },
        0,
    );

    assert_error_contains(
        fixture.adapter.mint_store_replay_head_receipt(),
        "ReceiverLockNotHeld",
    );
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Enrolled);
}

#[test]
fn store_replay_head_mint_refuses_a_head_vector_not_observed_by_replay() {
    let (mut fixture, _, _) = enrolled_lifecycle_fixture("replay-mint-head-drift");
    fixture
        .adapter
        .journals
        .replay
        .get_mut(AUTHORITY_JOURNAL_ID)
        .unwrap()
        .frames
        .pop();

    assert_error_contains(
        fixture.adapter.mint_store_replay_head_receipt(),
        "ReplayHeadVectorMismatch",
    );
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Enrolled);
}

#[test]
fn store_replay_head_mint_refuses_a_signer_other_than_the_enrolled_receiver() {
    let (mut fixture, _, _) = enrolled_lifecycle_fixture("replay-mint-wrong-signer");
    let enrolled = fixture.adapter.receiver_secret.as_ref().unwrap();
    fixture.adapter.receiver_secret = Some(
        ReceiverSecret::generate(
            enrolled.receiver_id.clone(),
            enrolled.receiver_incarnation.clone(),
        )
        .unwrap(),
    );

    assert_error_contains(
        fixture.adapter.mint_store_replay_head_receipt(),
        "SignerDoesNotMatchEnrollment",
    );
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Enrolled);
}

#[test]
fn store_replay_head_mint_refuses_enrollment_digest_and_receipt_mismatches() {
    let (mut digest_fixture, _, _) =
        enrolled_lifecycle_fixture("replay-mint-enrollment-digest-drift");
    digest_fixture
        .adapter
        .lifecycle
        .enrollment
        .as_mut()
        .unwrap()
        .0
        .push(b' ');
    assert_error_contains(
        digest_fixture.adapter.mint_store_replay_head_receipt(),
        "EnrollmentBindingMismatch",
    );

    let (mut receipt_fixture, genesis_receipt, _) =
        enrolled_lifecycle_fixture("replay-mint-enrollment-receipt-drift");
    receipt_fixture
        .adapter
        .lifecycle
        .enrollment
        .as_mut()
        .unwrap()
        .1 = genesis_receipt;
    assert_error_contains(
        receipt_fixture.adapter.mint_store_replay_head_receipt(),
        "EnrollmentBindingMismatch",
    );
}

#[test]
fn store_replay_head_mint_refuses_volume_roots_not_bound_by_enrollment() {
    let (mut fixture, _, _) = enrolled_lifecycle_fixture("replay-mint-root-drift");
    fixture
        .adapter
        .lifecycle
        .current_start_payload
        .as_mut()
        .unwrap()["rootGeneration"] = Value::String("2".to_owned());

    assert_error_contains(
        fixture.adapter.mint_store_replay_head_receipt(),
        "ReplayRootsMismatch",
    );
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Enrolled);
}

#[test]
fn store_replay_head_mint_rejection_codes_have_production_emitters() {
    let production = audited_authority_source!("fn mint_store_replay_head_receipt("; "../lifecycle/transitions.rs", "../lifecycle/runner_events.rs");
    for code in [
        StoreReplayHeadMintRejectionCode::ReplayNotCompleted,
        StoreReplayHeadMintRejectionCode::ReceiverLockNotHeld,
        StoreReplayHeadMintRejectionCode::ReplayHeadVectorMismatch,
        StoreReplayHeadMintRejectionCode::SignerDoesNotMatchEnrollment,
        StoreReplayHeadMintRejectionCode::EnrollmentBindingMismatch,
        StoreReplayHeadMintRejectionCode::ReplayRootsMismatch,
        StoreReplayHeadMintRejectionCode::ArtifactInvalid,
        StoreReplayHeadMintRejectionCode::AppendFailed,
    ] {
        let needle = format!("StoreReplayHeadMintRejectionCode::{code:?}");
        assert!(
            production.contains(&needle),
            "declared Store replay head mint rejection code {code:?} has no production emitter",
        );
    }
}

#[test]
fn runner_event_members_are_all_routed_and_refused_on_their_merits() {
    let mut fixture = lifecycle_adapter_fixture("runner-event-unavailable-members");
    let mut revocation_payload = sample_artifact(V3Schema::Revocation, "revocation");
    let mut quiescence_fields = revocation_payload["quiescenceEvidence"]
        .as_object()
        .unwrap()
        .clone();
    quiescence_fields.remove("quiescenceEvidenceSha256");
    revocation_payload["quiescenceEvidence"]["quiescenceEvidenceSha256"] = Value::String(
        domain_digest(
            "cortexkit-chaos-aimock-quiescence-evidence/v1",
            &Value::Object(quiescence_fields),
        )
        .unwrap(),
    );
    let revocation_envelope = dual_envelope(
        V3Schema::Revocation,
        "Revocation",
        "cortexkit-chaos-aimock-revocation/v1",
        &revocation_payload,
        (&fixture.runner, &fixture.runner_signing),
        (&fixture.host, &fixture.host_signing),
    );
    let frame = runner_event_frame(
        "Revocation",
        "DualSignerEnvelope",
        V3Schema::Revocation,
        "Revocation",
        1,
        &revocation_envelope,
    );
    let rejection = admit_test_runner_frame(&mut fixture.adapter, frame).unwrap_err();
    // Every runner event kind now has a dispatcher arm, so no kind is refused for being
    // unroutable. A revocation arriving before the lifecycle reaches Fresh is refused on its
    // own merits -- by the freshness check it actually fails -- rather than by a blanket
    // "downstream unavailable" verdict that named the missing route instead of the defect.
    assert_eq!(
        rejection.code,
        RunnerLifecycleAdmissionRejectionCode::LifecycleRecordRejected,
        "pre-Fresh revocation must be refused by the freshness check it fails: {}",
        rejection.detail
    );
    assert!(
        rejection.detail.contains("freshness"),
        "the refusal must name the condition that failed, not the routing: {}",
        rejection.detail
    );

    let (writer, reader) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut channel = post_bootstrap_test_channel(reader);
    drop(writer);
    let mut sequence = 1;
    let rejection =
        admit_one_runner_lifecycle_event(&mut channel, &mut fixture.adapter, &mut sequence)
            .unwrap_err();
    assert_eq!(
        rejection.code,
        RunnerLifecycleAdmissionRejectionCode::TransportFailure
    );
}

#[test]
fn runner_event_boundary_codes_have_production_emitters() {
    const ALL_CODES: [RunnerLifecycleAdmissionRejectionCode; 36] = [
        RunnerLifecycleAdmissionRejectionCode::TransportFailure,
        RunnerLifecycleAdmissionRejectionCode::EventEnvelopeInvalid,
        RunnerLifecycleAdmissionRejectionCode::SequenceMismatch,
        RunnerLifecycleAdmissionRejectionCode::PayloadEncodingInvalid,
        RunnerLifecycleAdmissionRejectionCode::PayloadLengthMismatch,
        RunnerLifecycleAdmissionRejectionCode::PayloadDigestMismatch,
        RunnerLifecycleAdmissionRejectionCode::PayloadLimitExceeded,
        RunnerLifecycleAdmissionRejectionCode::EmbeddedVolumeEnvelopeMalformed,
        RunnerLifecycleAdmissionRejectionCode::VolumePayloadAnchorMismatchQuarantined,
        RunnerLifecycleAdmissionRejectionCode::SupersessionEadAnchorMismatch,
        RunnerLifecycleAdmissionRejectionCode::SupersessionEadDecisionMismatch,
        RunnerLifecycleAdmissionRejectionCode::LifecycleRecordRejected,
        RunnerLifecycleAdmissionRejectionCode::VolumeHeadWrongSigner,
        RunnerLifecycleAdmissionRejectionCode::VolumeHeadDigestOrReceiptMismatch,
        RunnerLifecycleAdmissionRejectionCode::VolumeHeadSequenceOrPriorDigestViolation,
        RunnerLifecycleAdmissionRejectionCode::VolumeHeadPhaseIllegalArrival,
        RunnerLifecycleAdmissionRejectionCode::ProcessActivationWrongSigner,
        RunnerLifecycleAdmissionRejectionCode::ProcessActivationDigestOrReceiptMismatch,
        RunnerLifecycleAdmissionRejectionCode::ProcessActivationPhaseIllegalArrival,
        RunnerLifecycleAdmissionRejectionCode::FreshnessHeadWrongSigner,
        RunnerLifecycleAdmissionRejectionCode::FreshnessHeadDigestOrReceiptMismatch,
        RunnerLifecycleAdmissionRejectionCode::FreshnessHeadSequenceOrPriorDigestViolation,
        RunnerLifecycleAdmissionRejectionCode::FreshnessHeadPhaseIllegalArrival,
        RunnerLifecycleAdmissionRejectionCode::ReceiverKeyPublicationRejected,
        RunnerLifecycleAdmissionRejectionCode::ReadinessTransitionRejected,
        RunnerLifecycleAdmissionRejectionCode::OperationalEventUnavailable,
        RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrapperMalformed,
        RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrongSigner,
        RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseJoinMismatch,
        RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseOutsideValidity,
        RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseNotBeforeRegression,
        RunnerLifecycleAdmissionRejectionCode::FreshnessLeasePhaseDeferred,
        RunnerLifecycleAdmissionRejectionCode::FreshnessLeasePendingDiscarded,
        RunnerLifecycleAdmissionRejectionCode::FreshnessLeasePhaseIllegalArrival,
        RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseNotAdmitted,
        RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseExpired,
    ];
    let production = [
        &audited_authority_source!("fn parse_runner_lifecycle_event("; "../lifecycle/runner_events.rs", "../lifecycle/transitions.rs", "../lifecycle/bun_authority.rs"),
        include_str!("../freshness_lease.rs"),
    ]
    .concat();
    let declaration = production
        .split_once("enum RunnerLifecycleAdmissionRejectionCode {")
        .and_then(|(_, remainder)| remainder.split_once("}\n\n#[derive(Debug)]"))
        .expect("runner lifecycle rejection declaration has a stable boundary")
        .0;
    let declared = declaration
        .split(',')
        .map(str::trim)
        .filter(|variant| !variant.is_empty())
        .collect::<BTreeSet<_>>();
    assert_eq!(declared.len(), ALL_CODES.len());
    for code in ALL_CODES {
        let code_name = format!("{code:?}");
        assert!(
            declared.contains(code_name.as_str()),
            "emitter audit omits declared runner lifecycle rejection {code:?}",
        );
        let emitter = format!("RunnerLifecycleAdmissionRejectionCode::{code:?}");
        assert!(
            production.contains(&emitter),
            "declared runner lifecycle rejection {code:?} has no production emitter",
        );
    }
}

#[test]
fn receiver_key_publication_rejection_codes_have_production_emitters() {
    let production = audited_authority_source!("fn verify_receiver_key_publication("; "../lifecycle/receiver.rs", "../lifecycle/transitions.rs");
    for code in [
        ReceiverKeyPublicationRejectionCode::SecondPublication,
        ReceiverKeyPublicationRejectionCode::PublicationAfterEnrollment,
        ReceiverKeyPublicationRejectionCode::IdentityUnavailable,
        ReceiverKeyPublicationRejectionCode::ConnectionBindingMismatch,
        ReceiverKeyPublicationRejectionCode::FrameInvalid,
        ReceiverKeyPublicationRejectionCode::PossessionSignatureInvalid,
        ReceiverKeyPublicationRejectionCode::TransportFailure,
    ] {
        let needle = format!("ReceiverKeyPublicationRejectionCode::{code:?}");
        assert!(
            production.contains(&needle),
            "missing production emitter for {code:?}"
        );
    }
}

#[test]
fn lifecycle_adapter_exercises_every_legal_step_through_fresh() {
    let mut fixture = lifecycle_adapter_fixture("legal-through-fresh");
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Empty);

    let genesis_receipt = append_adapter_genesis(&mut fixture);
    assert_eq!(
        fixture.adapter.lifecycle.phase,
        LifecyclePhase::GenesisProof
    );

    let enrollment = append_adapter_enrollment(&mut fixture, &genesis_receipt);
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Enrolled);

    append_adapter_replay(&mut fixture, &enrollment);
    assert_eq!(
        fixture.adapter.lifecycle.phase,
        LifecyclePhase::ReplayAttested
    );

    let (volume_envelope, volume_receipt) = append_adapter_volume(&mut fixture);
    assert_eq!(
        fixture.adapter.lifecycle.phase,
        LifecyclePhase::VolumeAcknowledged
    );

    let (activation_envelope, activation_receipt) =
        append_adapter_activation(&mut fixture, &enrollment, &volume_envelope, &volume_receipt);
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Activated);

    append_adapter_freshness(
        &mut fixture,
        &enrollment,
        &activation_envelope,
        &activation_receipt,
    );
    assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Fresh);
}

#[test]
fn lifecycle_adapter_reports_order_error_for_wrong_kind_at_every_phase() {
    let mut fixture = lifecycle_adapter_fixture("wrong-kind-every-phase");
    assert_illegal_lifecycle_kind(
        &mut fixture,
        AuthorityRecordKind::ProcessActivation,
        "wrong-empty",
    );

    let genesis_receipt = append_adapter_genesis(&mut fixture);
    assert_illegal_lifecycle_kind(
        &mut fixture,
        AuthorityRecordKind::ProcessActivation,
        "wrong-genesis",
    );

    let enrollment = append_adapter_enrollment(&mut fixture, &genesis_receipt);
    assert_illegal_lifecycle_kind(
        &mut fixture,
        AuthorityRecordKind::ProcessActivation,
        "wrong-enrolled",
    );

    append_adapter_replay(&mut fixture, &enrollment);
    assert_illegal_lifecycle_kind(
        &mut fixture,
        AuthorityRecordKind::ProcessActivation,
        "wrong-replay",
    );

    let (volume_envelope, volume_receipt) = append_adapter_volume(&mut fixture);
    assert_illegal_lifecycle_kind(
        &mut fixture,
        AuthorityRecordKind::FreshnessHead,
        "wrong-volume",
    );

    let (activation_envelope, activation_receipt) =
        append_adapter_activation(&mut fixture, &enrollment, &volume_envelope, &volume_receipt);
    assert_illegal_lifecycle_kind(
        &mut fixture,
        AuthorityRecordKind::ProcessActivation,
        "wrong-activated",
    );

    append_adapter_freshness(
        &mut fixture,
        &enrollment,
        &activation_envelope,
        &activation_receipt,
    );
    assert_illegal_lifecycle_kind(
        &mut fixture,
        AuthorityRecordKind::ProcessActivation,
        "wrong-fresh",
    );
}

#[test]
fn wrapped_append_rejects_non_immediate_wrapper_receipt() {
    let mut fixture = lifecycle_adapter_fixture("bad-wrapper-prior");
    let genesis_receipt = append_adapter_genesis(&mut fixture);
    let material = fixture.adapter.begin_receiver_enrollment().unwrap();
    let receiver_id = material.receiver_id.clone();
    let receiver_incarnation = material.receiver_incarnation.clone();
    let enrollment_id = material.enrollment_id.clone();
    let receiver_key_id = material.key_id.clone();
    let receiver_spki_sha256 = material.spki_sha256.clone();
    let receiver_spki_base64 = material.spki_base64.clone();
    let mut enrollment = sample_artifact(V3Schema::ReceiverEnrollment, "bad-wrapper");
    patch_lifecycle_scope(&mut enrollment, &fixture.admission);
    patch_lifecycle_volume(&mut enrollment, &fixture.initial_volume);
    patch_lifecycle_validity(&mut enrollment);
    enrollment["activeMarkerDigest"] = Value::String(fixture.active_marker_digest.clone());
    enrollment["receiverRole"] = Value::String("authority-sidecar".to_owned());
    enrollment["receiverId"] = Value::String(receiver_id);
    enrollment["receiverIncarnation"] = Value::String(receiver_incarnation);
    enrollment["enrollmentId"] = Value::String(enrollment_id);
    enrollment["receiverKeyId"] = Value::String(receiver_key_id);
    enrollment["receiverSpkiSha256"] = Value::String(receiver_spki_sha256);
    enrollment["receiverPublicKeySpkiBase64"] = Value::String(receiver_spki_base64);
    enrollment["challengeBase64"] = Value::String(BASE64.encode([0_u8; 32]));
    enrollment["sidecarProcess"] = fixture.sidecar_process.clone();
    enrollment["priorAuthorityReceipt"] = genesis_receipt.to_embedded_value();
    let envelope = single_envelope(
        V3Schema::ReceiverEnrollment,
        "ReceiverEnrollment",
        "host-witness",
        "cortexkit-chaos-receiver-enrollment/v1",
        &enrollment,
        &fixture.host,
        &fixture.host_signing,
    );
    let wrapper = authority_record(
        AuthorityRecordKind::ReceiverEnrollment,
        &envelope,
        Value::Null,
    );
    assert_error_contains(
        fixture.adapter.append_wrapped_record(
            AuthorityRecordKind::ReceiverEnrollment,
            &envelope,
            &wrapper,
        ),
        "authority wrapper does not name its immediate prior receipt",
    );
}

#[test]
fn wrapped_append_rejects_inner_prior_receipt_disagreement() {
    let mut fixture = lifecycle_adapter_fixture("bad-inner-prior");
    let genesis_receipt = append_adapter_genesis(&mut fixture);
    let material = fixture.adapter.begin_receiver_enrollment().unwrap();
    let receiver_id = material.receiver_id.clone();
    let receiver_incarnation = material.receiver_incarnation.clone();
    let enrollment_id = material.enrollment_id.clone();
    let receiver_key_id = material.key_id.clone();
    let receiver_spki_sha256 = material.spki_sha256.clone();
    let receiver_spki_base64 = material.spki_base64.clone();
    let mut enrollment = sample_artifact(V3Schema::ReceiverEnrollment, "bad-inner");
    patch_lifecycle_scope(&mut enrollment, &fixture.admission);
    patch_lifecycle_volume(&mut enrollment, &fixture.initial_volume);
    patch_lifecycle_validity(&mut enrollment);
    enrollment["activeMarkerDigest"] = Value::String(fixture.active_marker_digest.clone());
    enrollment["receiverRole"] = Value::String("authority-sidecar".to_owned());
    enrollment["receiverId"] = Value::String(receiver_id);
    enrollment["receiverIncarnation"] = Value::String(receiver_incarnation);
    enrollment["enrollmentId"] = Value::String(enrollment_id);
    enrollment["receiverKeyId"] = Value::String(receiver_key_id);
    enrollment["receiverSpkiSha256"] = Value::String(receiver_spki_sha256);
    enrollment["receiverPublicKeySpkiBase64"] = Value::String(receiver_spki_base64);
    enrollment["challengeBase64"] = Value::String(BASE64.encode([0_u8; 32]));
    enrollment["sidecarProcess"] = fixture.sidecar_process.clone();
    let mut wrong_prior = genesis_receipt.to_embedded_value();
    wrong_prior["sequence"] = Value::String("999".to_owned());
    enrollment["priorAuthorityReceipt"] = wrong_prior;
    let envelope = single_envelope(
        V3Schema::ReceiverEnrollment,
        "ReceiverEnrollment",
        "host-witness",
        "cortexkit-chaos-receiver-enrollment/v1",
        &enrollment,
        &fixture.host,
        &fixture.host_signing,
    );
    let wrapper = authority_record(
        AuthorityRecordKind::ReceiverEnrollment,
        &envelope,
        genesis_receipt.to_embedded_value(),
    );
    assert_error_contains(
        fixture.adapter.append_wrapped_record(
            AuthorityRecordKind::ReceiverEnrollment,
            &envelope,
            &wrapper,
        ),
        "lifecycle inner prior receipt disagrees with its authority wrapper",
    );
}

#[test]
fn sidecar_append_uses_enrolled_receiver_and_refuses_other_signer() {
    let mut fixture = lifecycle_adapter_fixture("receiver-only-sidecar-signing");
    let genesis_receipt = append_adapter_genesis(&mut fixture);
    let enrollment = append_adapter_enrollment(&mut fixture, &genesis_receipt);
    let replay = replay_payload(&fixture, &enrollment);
    let rogue_signing = test_signing_key(99);
    let rogue = trusted_key("authority-sidecar", "rogue-receiver", &rogue_signing);
    let rogue_envelope = single_envelope(
        V3Schema::StoreReplayHeadReceipt,
        "StoreReplayHeadReceipt",
        "authority-sidecar",
        "cortexkit-chaos-store-replay-head-receipt/v1",
        &replay,
        &rogue,
        &rogue_signing,
    );
    assert!(
        fixture
            .adapter
            .append_host_lifecycle_envelope(
                AuthorityRecordKind::StoreReplayHeadReceipt,
                &rogue_envelope,
            )
            .is_err()
    );

    append_adapter_replay(&mut fixture, &enrollment);
    let enrolled_public = fixture
        .adapter
        .receiver_secret
        .as_ref()
        .unwrap()
        .trusted_public();
    let envelope_bytes = &fixture
        .adapter
        .lifecycle
        .store_replay
        .as_ref()
        .unwrap()
        .envelope;
    let envelope =
        parse_v3_artifact_for_parity(envelope_bytes, V3Schema::SingleSignerEnvelope).unwrap();
    assert_eq!(
        text(&envelope, "signerKeyId").unwrap(),
        enrolled_public.key_id
    );
    assert_eq!(
        text(&envelope, "signerSpkiSha256").unwrap(),
        enrolled_public.spki_sha256
    );
    fixture
        .adapter
        .verify_lifecycle_envelope(AuthorityRecordKind::StoreReplayHeadReceipt, envelope_bytes)
        .unwrap();
}

#[test]
fn runtime_capability_check_rejects_each_replaced_capability() {
    let lock_fixture = lifecycle_adapter_fixture("runtime-lock");
    let lock_path = lock_fixture.root.join(RECEIVER_LOCK_ENTRY);
    std::fs::remove_file(&lock_path).unwrap();
    std::fs::write(&lock_path, b"").unwrap();
    std::fs::set_permissions(&lock_path, Permissions::from_mode(0o640)).unwrap();
    assert!(lock_fixture.adapter.assert_runtime_capabilities().is_err());

    let nested_fixture = lifecycle_adapter_fixture("runtime-command-bundle-sha256");
    let enrolled = nested_fixture
        .root
        .join(COMMAND_BUNDLES_ENTRY)
        .join(COMMAND_BUNDLE_SHA256_ENTRY);
    let displaced = nested_fixture
        .root
        .join(COMMAND_BUNDLES_ENTRY)
        .join("sha256.retained");
    std::fs::rename(&enrolled, &displaced).unwrap();
    std::fs::create_dir(&enrolled).unwrap();
    std::fs::set_permissions(&enrolled, Permissions::from_mode(0o750)).unwrap();
    assert!(
        nested_fixture
            .adapter
            .assert_runtime_capabilities()
            .is_err()
    );

    for entry in [
        COMMAND_BUNDLES_ENTRY,
        INGRESS_BODIES_ENTRY,
        QUARANTINE_ENTRY,
    ] {
        let fixture = lifecycle_adapter_fixture(&format!("runtime-{entry}"));
        let enrolled = fixture.root.join(entry);
        let displaced = fixture.root.join(format!("{entry}.retained"));
        std::fs::rename(&enrolled, &displaced).unwrap();
        std::fs::create_dir(&enrolled).unwrap();
        std::fs::set_permissions(&enrolled, Permissions::from_mode(0o750)).unwrap();
        if entry == COMMAND_BUNDLES_ENTRY {
            let sha256 = enrolled.join(COMMAND_BUNDLE_SHA256_ENTRY);
            std::fs::create_dir(&sha256).unwrap();
            std::fs::set_permissions(&sha256, Permissions::from_mode(0o750)).unwrap();
        }
        assert!(fixture.adapter.assert_runtime_capabilities().is_err());
    }
}

#[test]
fn trusted_lifecycle_single_signer_verifier_names_p256_transport_restriction() {
    let signing_key = trust_roster_test_p256_signing_key();
    let trusted = trusted_bootstrap_test_key(
        "HostWitness",
        "lifecycle-host-witness-p256",
        "EcdsaP256Sha256LowS",
        trust_roster_test_p256_spki(&signing_key),
    );
    let payload = sample_artifact(V3Schema::ProcessActivation, "p256-lifecycle");
    let envelope = single_envelope_with_signature(
        V3Schema::ProcessActivation,
        "ProcessActivation",
        "host-witness",
        "cortexkit-chaos-process-activation/v1",
        &payload,
        &trusted,
        |preimage| {
            trust_roster_test_p256_signature(&signing_key, preimage)
                .to_der()
                .as_bytes()
                .to_vec()
        },
    );
    assert_error_contains(
        verify_single_signer_envelope_against_trusted_keys(
            &envelope,
            V3Schema::ProcessActivation,
            "ProcessActivation",
            "host-witness",
            "cortexkit-chaos-process-activation/v1",
            &[trusted],
        ),
        V3_LIFECYCLE_ED25519_ONLY_REJECTION,
    );
}

#[test]
fn trusted_lifecycle_single_signer_verifier_names_rsa_transport_restriction() {
    let private_key = trust_roster_test_rsa_private_key();
    let trusted = trusted_bootstrap_test_key(
        "Runner",
        "lifecycle-runner-rsa",
        "RsaPssSha256Salt32",
        trust_roster_test_rsa_spki(&private_key),
    );
    let payload = sample_artifact(V3Schema::VolumeEnrollmentHead, "rsa-lifecycle");
    let envelope = single_envelope_with_signature(
        V3Schema::VolumeEnrollmentHead,
        "VolumeEnrollmentHead",
        "runner",
        "cortexkit-chaos-volume-enrollment-head/v1",
        &payload,
        &trusted,
        |preimage| trust_roster_test_rsa_pss_signature(&private_key, preimage, 32),
    );
    assert_error_contains(
        verify_single_signer_envelope_against_trusted_keys(
            &envelope,
            V3Schema::VolumeEnrollmentHead,
            "VolumeEnrollmentHead",
            "runner",
            "cortexkit-chaos-volume-enrollment-head/v1",
            &[trusted],
        ),
        V3_LIFECYCLE_ED25519_ONLY_REJECTION,
    );
}

#[test]
fn authority_record_rejects_signer_outside_verified_roots() {
    let keys = LifecycleTestKeys::new();
    let rogue_signing = test_signing_key(99);
    let rogue = trusted_key("host-witness", "rogue-host", &rogue_signing);
    let synthetic_prior =
        crate::aimock_v3::store_append_receipt_for_transport_test(77).to_embedded_value();
    let payload = receiver_enrollment(&keys.receiver, synthetic_prior, "rogue-enrollment");
    let envelope = single_envelope(
        V3Schema::ReceiverEnrollment,
        "ReceiverEnrollment",
        "host-witness",
        "cortexkit-chaos-receiver-enrollment/v1",
        &payload,
        &rogue,
        &rogue_signing,
    );
    let record = authority_record(
        AuthorityRecordKind::ReceiverEnrollment,
        &envelope,
        Value::Null,
    );

    assert_error_contains(
        parse_authority_record(&record, &keys.roots(), None),
        "supplied key",
    );
}

#[test]
fn receiver_enrollment_rejects_spki_digest_mismatch() {
    let keys = LifecycleTestKeys::new();
    let roots = keys.roots();
    let mut journal = TestAuthorityJournal::open("receiver-spki-digest-mismatch");
    let genesis = append_genesis(&mut journal, &keys, Value::Null);
    let mut enrollment = receiver_enrollment(
        &keys.receiver,
        genesis.to_embedded_value(),
        "digest-mismatch",
    );
    enrollment["receiverSpkiSha256"] = Value::String("0".repeat(64));
    let envelope = single_envelope(
        V3Schema::ReceiverEnrollment,
        "ReceiverEnrollment",
        "host-witness",
        "cortexkit-chaos-receiver-enrollment/v1",
        &enrollment,
        &keys.host,
        &keys.host_signing,
    );
    journal.append(
        AuthorityRecordKind::ReceiverEnrollment,
        &envelope,
        genesis.to_embedded_value(),
    );

    assert_error_contains(
        replay_authority_lifecycle(
            &journal.replay(),
            &roots,
            LiveAuthorityLifecyclePhase::new(LifecyclePhase::Empty),
        ),
        "SPKI digest mismatch",
    );
}

#[test]
fn enrolled_receiver_key_must_verify_the_following_record() {
    let keys = LifecycleTestKeys::new();
    let roots = keys.roots();
    let alternate_signing = test_signing_key(14);
    let alternate_receiver =
        trusted_key("authority-sidecar", "receiver-key", &alternate_signing);
    let mut journal = TestAuthorityJournal::open("receiver-following-signer");
    let genesis = append_genesis(&mut journal, &keys, Value::Null);
    let (enrollment, enrollment_receipt) = append_enrollment(
        &mut journal,
        &keys,
        &alternate_receiver,
        genesis.to_embedded_value(),
        genesis.to_embedded_value(),
        "alternate-receiver",
    );
    append_store_replay(
        &mut journal,
        &enrollment,
        (&keys.receiver, &keys.receiver_signing),
        enrollment_receipt.to_embedded_value(),
        "wrong-following-signer",
    );

    assert_error_contains(
        replay_authority_lifecycle(
            &journal.replay(),
            &roots,
            LiveAuthorityLifecyclePhase::new(LifecyclePhase::Empty),
        ),
        "supplied key",
    );
}

#[test]
fn lifecycle_wrapper_requires_immediate_prior_receipt() {
    let keys = LifecycleTestKeys::new();
    let roots = keys.roots();
    let mut journal = TestAuthorityJournal::open("non-immediate-wrapper");
    let genesis = append_genesis(&mut journal, &keys, Value::Null);
    let (enrollment, _) = append_enrollment(
        &mut journal,
        &keys,
        &keys.receiver,
        genesis.to_embedded_value(),
        genesis.to_embedded_value(),
        "wrapper-enrollment",
    );
    append_store_replay(
        &mut journal,
        &enrollment,
        (&keys.receiver, &keys.receiver_signing),
        genesis.to_embedded_value(),
        "wrong-wrapper-prior",
    );

    assert_error_contains(
        replay_authority_lifecycle(
            &journal.replay(),
            &roots,
            LiveAuthorityLifecyclePhase::new(LifecyclePhase::Empty),
        ),
        "wrapper does not name its immediate prior receipt",
    );
}

#[test]
fn lifecycle_inner_payload_requires_immediate_prior_receipt() {
    let keys = LifecycleTestKeys::new();
    let roots = keys.roots();
    let mut journal = TestAuthorityJournal::open("non-immediate-inner");
    let genesis = append_genesis(&mut journal, &keys, Value::Null);
    let (enrollment, enrollment_receipt) = append_enrollment(
        &mut journal,
        &keys,
        &keys.receiver,
        genesis.to_embedded_value(),
        genesis.to_embedded_value(),
        "inner-enrollment",
    );
    let store_replay_receipt = append_store_replay(
        &mut journal,
        &enrollment,
        (&keys.receiver, &keys.receiver_signing),
        enrollment_receipt.to_embedded_value(),
        "inner-store-replay",
    );
    let volume_receipt = append_volume_acknowledgement(
        &mut journal,
        &keys,
        &enrollment,
        store_replay_receipt.to_embedded_value(),
    );
    append_process_activation(
        &mut journal,
        &keys,
        &enrollment,
        genesis.to_embedded_value(),
        volume_receipt.to_embedded_value(),
    );

    assert_error_contains(
        replay_authority_lifecycle(
            &journal.replay(),
            &roots,
            LiveAuthorityLifecyclePhase::new(LifecyclePhase::Empty),
        ),
        "inner prior receipt is not immediate",
    );
}

#[test]
fn lifecycle_refuses_non_genesis_first_record() {
    let keys = LifecycleTestKeys::new();
    let roots = keys.roots();
    let mut journal = TestAuthorityJournal::open("non-genesis-first");
    let synthetic_inner_prior =
        crate::aimock_v3::store_append_receipt_for_transport_test(90).to_embedded_value();
    append_enrollment(
        &mut journal,
        &keys,
        &keys.receiver,
        synthetic_inner_prior,
        Value::Null,
        "non-genesis-first",
    );

    assert_error_contains(
        replay_authority_lifecycle(
            &journal.replay(),
            &roots,
            LiveAuthorityLifecyclePhase::new(LifecyclePhase::Empty),
        ),
        "first authority record is not canonical genesis",
    );
}

#[test]
fn lifecycle_refuses_genesis_with_non_null_prior() {
    let keys = LifecycleTestKeys::new();
    let roots = keys.roots();
    let mut journal = TestAuthorityJournal::open("genesis-synthetic-prior");
    let prior = crate::aimock_v3::store_append_receipt_for_transport_test(91);
    append_genesis(&mut journal, &keys, prior.to_embedded_value());

    assert_error_contains(
        replay_authority_lifecycle(
            &journal.replay(),
            &roots,
            LiveAuthorityLifecyclePhase::new(LifecyclePhase::Empty),
        ),
        "first authority wrapper has a synthetic prior receipt",
    );
}

#[test]
fn lifecycle_phase_machine_accepts_legal_prefix_and_rejects_illegal_transition() {
    let keys = LifecycleTestKeys::new();
    let roots = keys.roots();
    let mut legal = TestAuthorityJournal::open("legal-phase-prefix");
    let genesis = append_genesis(&mut legal, &keys, Value::Null);
    let (enrollment, enrollment_receipt) = append_enrollment(
        &mut legal,
        &keys,
        &keys.receiver,
        genesis.to_embedded_value(),
        genesis.to_embedded_value(),
        "legal-enrollment",
    );
    append_store_replay(
        &mut legal,
        &enrollment,
        (&keys.receiver, &keys.receiver_signing),
        enrollment_receipt.to_embedded_value(),
        "legal-replay",
    );
    let lifecycle = replay_authority_lifecycle(
        &legal.replay(),
        &roots,
        LiveAuthorityLifecyclePhase::new(LifecyclePhase::Empty),
    )
    .expect("legal lifecycle prefix must replay");
    assert_eq!(lifecycle.phase, LifecyclePhase::ReplayAttested);

    let mut illegal = TestAuthorityJournal::open("illegal-phase-transition");
    let genesis = append_genesis(&mut illegal, &keys, Value::Null);
    let (_, enrollment_receipt) = append_enrollment(
        &mut illegal,
        &keys,
        &keys.receiver,
        genesis.to_embedded_value(),
        genesis.to_embedded_value(),
        "first-enrollment",
    );
    append_enrollment(
        &mut illegal,
        &keys,
        &keys.receiver,
        enrollment_receipt.to_embedded_value(),
        enrollment_receipt.to_embedded_value(),
        "second-enrollment",
    );
    assert_error_contains(
        replay_authority_lifecycle(
            &illegal.replay(),
            &roots,
            LiveAuthorityLifecyclePhase::new(LifecyclePhase::Empty),
        ),
        "record order is illegal",
    );
}

#[cfg(target_os = "linux")]
pub(super) mod receiver_fdinfo_tests {
    include!("../receiver_fdinfo_tests.rs");
}

#[cfg(target_os = "linux")]
#[test]
fn receiver_lock_identity_and_locks_assertion_requires_linux_fdinfo() {
    let _serial = serialize_hardening_proof_test();
    let (_cleanup, root, owner) = prepared_store("lock-linux-proc-required");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
    guard.assert_identity_and_locks_held().unwrap();
    let mut denied = receiver_fdinfo_tests::DeniedRead;
    assert_error_contains(read_receiver_fdinfo_from(&mut denied), "fdinfo read failed");
}

#[cfg(target_os = "macos")]
#[test]
fn darwin_receiver_lock_flock_witness_refuses_a_dropped_lock() {
    let (_cleanup, root, owner) = prepared_store("lock-darwin-flock-witness");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
    let before = observe_darwin_flock_lock(&guard.descriptor).unwrap();
    assert_eq!(before.lock_type, libc::F_WRLCK as libc::c_short);
    assert_eq!(before.owner_pid, -1);
    guard.assert_identity_and_locks_held().unwrap();

    assert_eq!(
        unsafe { libc::flock(guard.descriptor.as_raw_fd(), libc::LOCK_UN) },
        0
    );
    let after = observe_darwin_flock_lock(&guard.descriptor).unwrap();
    assert_eq!(after.lock_type, libc::F_UNLCK as libc::c_short);
    assert_error_contains(
        guard.assert_identity_and_locks_held(),
        "receiver.lock has no held flock lock",
    );
}

#[cfg(target_os = "linux")]
fn serialize_hardening_proof_test() -> MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(target_os = "linux")]
fn receiver_lock_without_fcntl(
    directory: &VerifiedStoreDirectory,
    owner: RequiredStoreOwner,
) -> ReceiverLockGuard {
    let guard = ReceiverLockGuard::acquire(directory, owner).unwrap();
    let mut unlock = whole_file_fcntl_lock(libc::F_UNLCK as libc::c_short);
    assert_eq!(
        unsafe { libc::fcntl(guard.descriptor.as_raw_fd(), libc::F_SETLK, &mut unlock) },
        0
    );
    assert_eq!(
        unsafe { libc::flock(guard.descriptor.as_raw_fd(), libc::LOCK_UN) },
        0
    );
    guard
}

#[cfg(target_os = "linux")]
#[test]
fn receiver_lock_assertion_refuses_fcntl_lock_dropped_by_unrelated_close() {
    let _serial = serialize_hardening_proof_test();
    let (_cleanup, root, owner) = prepared_store("lock-unrelated-close");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
    let before = observe_fcntl_lock(&guard.descriptor).unwrap();
    assert_eq!(before.lock_type, libc::F_WRLCK as libc::c_short);
    assert_eq!(before.owner_pid, unsafe { libc::getpid() });

    let unrelated = File::open(root.join(RECEIVER_LOCK_ENTRY)).unwrap();
    drop(unrelated);

    let after = observe_fcntl_lock(&guard.descriptor).unwrap();
    assert_eq!(after.lock_type, libc::F_UNLCK as libc::c_short);
    assert_error_contains(
        guard.assert_identity_and_locks_held(),
        "receiver.lock has no held fcntl lock",
    );
}

#[cfg(target_os = "linux")]
#[test]
fn receiver_lock_acquire_installs_both_exclusive_locks_for_its_inode() {
    let _serial = serialize_hardening_proof_test();
    let (_cleanup, root, owner) = prepared_store("lock-acquire-pair");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
    let fcntl_observation = observe_fcntl_lock(&guard.descriptor).unwrap();
    assert_eq!(fcntl_observation.lock_type, libc::F_WRLCK as libc::c_short);
    assert_eq!(fcntl_observation.owner_pid, unsafe { libc::getpid() });
    let flock_observation = observe_flock_lock(&guard.descriptor).unwrap();
    assert_eq!(flock_observation.lock_type, libc::F_WRLCK as libc::c_short);
    assert_eq!(flock_observation.owner_pid, unsafe { libc::getpid() });
}

#[cfg(target_os = "linux")]
#[test]
fn receiver_lock_acquire_unwinds_flock_when_fcntl_exclusion_fails() {
    let _serial = serialize_hardening_proof_test();
    let (_target_cleanup, target_root, target_owner) =
        prepared_store("lock-acquire-unwind-target");
    let (_sentinel_cleanup, sentinel_root, sentinel_owner) =
        prepared_store("lock-acquire-unwind-sentinel");
    let target_directory = VerifiedStoreDirectory::open(&target_root).unwrap();
    let sentinel_directory = VerifiedStoreDirectory::open(&sentinel_root).unwrap();
    let target_guard = receiver_lock_without_fcntl(&target_directory, target_owner);
    let _sentinel_guard =
        ReceiverLockGuard::acquire(&sentinel_directory, sentinel_owner).unwrap();
    let mut ready_pipe = [-1; 2];
    let mut release_pipe = [-1; 2];
    assert_eq!(unsafe { libc::pipe(ready_pipe.as_mut_ptr()) }, 0);
    assert_eq!(unsafe { libc::pipe(release_pipe.as_mut_ptr()) }, 0);
    let child = unsafe { libc::fork() };
    assert!(child >= 0);
    if child == 0 {
        unsafe {
            libc::close(ready_pipe[0]);
            libc::close(release_pipe[1]);
        }
        let mut lock = whole_file_fcntl_lock(libc::F_WRLCK as libc::c_short);
        let locked = unsafe {
            libc::fcntl(
                target_guard.descriptor.as_raw_fd(),
                libc::F_SETLK,
                &mut lock,
            )
        } == 0;
        let ready = u8::from(locked);
        let wrote = unsafe { libc::write(ready_pipe[1], std::ptr::from_ref(&ready).cast(), 1) };
        let mut release = 0_u8;
        let read =
            unsafe { libc::read(release_pipe[0], std::ptr::from_mut(&mut release).cast(), 1) };
        unsafe {
            libc::_exit(i32::from(wrote != 1 || read != 1 || !locked));
        }
    }
    unsafe {
        libc::close(ready_pipe[1]);
        libc::close(release_pipe[0]);
    }
    let mut ready = 0_u8;
    assert_eq!(
        unsafe { libc::read(ready_pipe[0], std::ptr::from_mut(&mut ready).cast(), 1) },
        1
    );
    assert_eq!(ready, 1);
    unsafe {
        libc::close(ready_pipe[0]);
    }

    assert_error_contains(
        ReceiverLockGuard::acquire(&target_directory, target_owner),
        "receiver.lock fcntl exclusion failed",
    );
    // A foreign POSIX owner is intentionally absent from this descriptor's fdinfo.
    // F_GETLK independently verifies the failed acquisition left that foreign lock held.
    let mut child_fcntl = whole_file_fcntl_lock(libc::F_WRLCK as libc::c_short);
    assert_eq!(
        unsafe {
            libc::fcntl(
                target_guard.descriptor.as_raw_fd(),
                libc::F_GETLK,
                &mut child_fcntl,
            )
        },
        0
    );
    assert_eq!(child_fcntl.l_type, libc::F_WRLCK as libc::c_short);
    assert_eq!(child_fcntl.l_pid, child);
    assert_eq!(
        observe_fcntl_lock(&target_guard.descriptor)
            .unwrap()
            .lock_type,
        libc::F_UNLCK as libc::c_short
    );
    assert_eq!(
        observe_flock_lock(&target_guard.descriptor)
            .unwrap()
            .lock_type,
        libc::F_UNLCK as libc::c_short
    );

    let release = 1_u8;
    assert_eq!(
        unsafe { libc::write(release_pipe[1], std::ptr::from_ref(&release).cast(), 1) },
        1
    );
    unsafe {
        libc::close(release_pipe[1]);
    }
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 0);
    assert_eq!(
        observe_fcntl_lock(&target_guard.descriptor)
            .unwrap()
            .lock_type,
        libc::F_UNLCK as libc::c_short
    );
    assert_eq!(
        observe_flock_lock(&target_guard.descriptor)
            .unwrap()
            .lock_type,
        libc::F_UNLCK as libc::c_short
    );
}

#[cfg(target_os = "linux")]
#[test]
fn fresh_receiver_lock_observes_both_exclusive_locks_and_owner() {
    let _serial = serialize_hardening_proof_test();
    let (_cleanup, root, owner) = prepared_store("lock-positive-witnesses");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
    guard.assert_identity_and_locks_held().unwrap();

    let fcntl_observation = observe_fcntl_lock(&guard.descriptor).unwrap();
    assert_eq!(fcntl_observation.lock_type, libc::F_WRLCK as libc::c_short);
    assert_eq!(fcntl_observation.owner_pid, unsafe { libc::getpid() });
    let flock_observation = observe_flock_lock(&guard.descriptor).unwrap();
    assert_eq!(flock_observation.lock_type, libc::F_WRLCK as libc::c_short);
    assert_eq!(flock_observation.owner_pid, unsafe { libc::getpid() });
}

#[cfg(target_os = "linux")]
#[test]
fn receiver_lock_assertion_refuses_a_dropped_flock_lock() {
    let _serial = serialize_hardening_proof_test();
    let (_cleanup, root, owner) = prepared_store("lock-dropped-flock");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
    assert_eq!(
        unsafe { libc::flock(guard.descriptor.as_raw_fd(), libc::LOCK_UN) },
        0
    );

    let fcntl_observation = observe_fcntl_lock(&guard.descriptor).unwrap();
    assert_eq!(fcntl_observation.lock_type, libc::F_WRLCK as libc::c_short);
    let flock_observation = observe_flock_lock(&guard.descriptor).unwrap();
    assert_eq!(flock_observation.lock_type, libc::F_UNLCK as libc::c_short);
    assert_error_contains(
        guard.assert_identity_and_locks_held(),
        "receiver.lock has no held flock lock",
    );
}

#[cfg(target_os = "linux")]
#[test]
fn receiver_lock_assertion_refuses_a_shared_flock_lock() {
    let _serial = serialize_hardening_proof_test();
    let (_cleanup, root, owner) = prepared_store("lock-shared-flock");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
    assert_eq!(
        unsafe { libc::flock(guard.descriptor.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB,) },
        0
    );

    assert_eq!(
        observe_fcntl_lock(&guard.descriptor).unwrap().lock_type,
        libc::F_WRLCK as libc::c_short
    );
    assert_eq!(
        observe_flock_lock(&guard.descriptor).unwrap().lock_type,
        libc::F_RDLCK as libc::c_short
    );
    assert_error_contains(
        guard.assert_identity_and_locks_held(),
        "receiver.lock flock lock is not exclusive",
    );
}

#[cfg(target_os = "linux")]
#[test]
fn proc_lock_observation_refuses_unreadable_empty_and_malformed_input() {
    let _serial = serialize_hardening_proof_test();
    let (_cleanup, root, owner) = prepared_store("lock-unmeasured-input");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
    let metadata = guard.descriptor.metadata().unwrap();

    let mut denied = receiver_fdinfo_tests::DeniedRead;
    let unreadable = read_receiver_fdinfo_from(&mut denied)
        .unwrap_err()
        .to_string();
    assert!(
        unreadable.contains("fdinfo read failed"),
        "unexpected observation error: {unreadable}"
    );
    assert!(
        !unreadable.contains("has no held"),
        "unmeasured state was misreported as lock loss: {unreadable}"
    );

    for unavailable in [
        observe_proc_lock_in(&metadata, "", "POSIX", "fcntl"),
        observe_proc_lock_in(&metadata, "not-a-proc-lock-row\n", "POSIX", "fcntl"),
    ] {
        let error = unavailable.unwrap_err().to_string();
        assert!(
            error.contains("receiver.lock lock observation unavailable"),
            "unexpected observation error: {error}"
        );
        assert!(
            !error.contains("has no held"),
            "unmeasured state was misreported as lock loss: {error}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn proc_lock_observation_does_not_treat_a_blocked_waiter_as_held() {
    let _serial = serialize_hardening_proof_test();
    let (_cleanup, root, owner) = prepared_store("lock-blocked-waiter");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
    let metadata = guard.descriptor.metadata().unwrap();
    let device: libc::dev_t = metadata.dev();
    let blocked = format!(
        "{}lock: 1: -> POSIX ADVISORY WRITE {} {:x}:{:x}:{} 0 EOF\n",
        receiver_fdinfo_tests::metadata_header(&metadata),
        unsafe { libc::getpid() },
        libc::major(device),
        libc::minor(device),
        metadata.ino()
    );

    assert_eq!(
        observe_proc_lock_in(&metadata, &blocked, "POSIX", "fcntl")
            .unwrap()
            .lock_type,
        libc::F_UNLCK as libc::c_short
    );
}

#[cfg(target_os = "linux")]
#[test]
fn proc_lock_observation_does_not_match_another_inode() {
    let _serial = serialize_hardening_proof_test();
    let (_first_cleanup, first_root, first_owner) = prepared_store("lock-filter-first-inode");
    let (_second_cleanup, second_root, second_owner) =
        prepared_store("lock-filter-second-inode");
    let first_directory = VerifiedStoreDirectory::open(&first_root).unwrap();
    let second_directory = VerifiedStoreDirectory::open(&second_root).unwrap();
    let first_guard = receiver_lock_without_fcntl(&first_directory, first_owner);
    let second_guard = ReceiverLockGuard::acquire(&second_directory, second_owner).unwrap();
    assert_ne!(first_guard.identity(), second_guard.identity());

    assert_eq!(
        observe_fcntl_lock(&first_guard.descriptor)
            .unwrap()
            .lock_type,
        libc::F_UNLCK as libc::c_short
    );
    assert_eq!(
        observe_flock_lock(&first_guard.descriptor)
            .unwrap()
            .lock_type,
        libc::F_UNLCK as libc::c_short
    );
    assert_eq!(
        observe_fcntl_lock(&second_guard.descriptor)
            .unwrap()
            .lock_type,
        libc::F_WRLCK as libc::c_short
    );
    assert_eq!(
        observe_flock_lock(&second_guard.descriptor)
            .unwrap()
            .lock_type,
        libc::F_WRLCK as libc::c_short
    );
}

#[cfg(target_os = "linux")]
#[test]
fn hardening_proof_refuses_a_missing_fcntl_lock() {
    let _serial = serialize_hardening_proof_test();
    let (_cleanup, root, owner) = prepared_store("hardening-no-fcntl-lock");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let guard = receiver_lock_without_fcntl(&directory, owner);

    // fdinfo's metadata remains readable and non-empty when this descriptor has no locks,
    // so missing lock rows no longer depend on an ambient lock held elsewhere on the host.

    assert_error_contains(
        InheritedFdProcessHardeningProof::observe(&directory, &guard),
        "receiver.lock has no held fcntl lock",
    );
}

#[cfg(target_os = "linux")]
#[test]
fn hardening_proof_refuses_a_shared_fcntl_lock() {
    let _serial = serialize_hardening_proof_test();
    let (_cleanup, root, owner) = prepared_store("hardening-shared-fcntl-lock");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let guard = receiver_lock_without_fcntl(&directory, owner);
    let mut shared = whole_file_fcntl_lock(libc::F_RDLCK as libc::c_short);
    assert_eq!(
        unsafe { libc::fcntl(guard.descriptor.as_raw_fd(), libc::F_SETLK, &mut shared) },
        0
    );

    assert_error_contains(
        InheritedFdProcessHardeningProof::observe(&directory, &guard),
        "receiver.lock fcntl lock is not exclusive",
    );
}

#[cfg(target_os = "linux")]
#[test]
fn hardening_proof_refuses_a_partial_fcntl_lock() {
    let _serial = serialize_hardening_proof_test();
    let (_cleanup, root, owner) = prepared_store("hardening-partial-fcntl-lock");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let guard = receiver_lock_without_fcntl(&directory, owner);
    let mut partial = whole_file_fcntl_lock(libc::F_WRLCK as libc::c_short);
    partial.l_len = 1;
    assert_eq!(
        unsafe { libc::fcntl(guard.descriptor.as_raw_fd(), libc::F_SETLK, &mut partial) },
        0
    );

    assert_error_contains(
        InheritedFdProcessHardeningProof::observe(&directory, &guard),
        "receiver.lock fcntl lock is not whole-file",
    );
}

#[cfg(target_os = "linux")]
#[test]
fn hardening_proof_refuses_a_lock_from_another_store_root() {
    let _serial = serialize_hardening_proof_test();
    let (_first_cleanup, first_root, first_owner) =
        prepared_store("hardening-first-store-root");
    let (_second_cleanup, second_root, second_owner) =
        prepared_store("hardening-second-store-root");
    let first_directory = VerifiedStoreDirectory::open(&first_root).unwrap();
    let second_directory = VerifiedStoreDirectory::open(&second_root).unwrap();
    let guard = ReceiverLockGuard::acquire(&first_directory, first_owner).unwrap();
    assert_eq!(first_owner.uid, second_owner.uid);
    assert_eq!(first_owner.gid, second_owner.gid);

    assert_error_contains(
        InheritedFdProcessHardeningProof::observe(&second_directory, &guard),
        "receiver.lock Store root differs from the hardening Store root",
    );
}

#[cfg(target_os = "linux")]
#[test]
fn hardening_proof_refuses_a_lock_descriptor_without_cloexec() {
    let _serial = serialize_hardening_proof_test();
    let (_cleanup, root, owner) = prepared_store("hardening-lock-cloexec");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
    let flags = unsafe { libc::fcntl(guard.descriptor.as_raw_fd(), libc::F_GETFD) };
    assert!(flags >= 0);
    assert_eq!(
        unsafe {
            libc::fcntl(
                guard.descriptor.as_raw_fd(),
                libc::F_SETFD,
                flags & !libc::FD_CLOEXEC,
            )
        },
        0
    );

    assert_error_contains(
        InheritedFdProcessHardeningProof::observe(&directory, &guard),
        "receiver.lock descriptor lacks CLOEXEC",
    );
    assert_eq!(
        unsafe { libc::fcntl(guard.descriptor.as_raw_fd(), libc::F_SETFD, flags) },
        0
    );
}

#[cfg(target_os = "linux")]
#[test]
fn hardening_proof_refuses_a_replaced_store_root_path() {
    let _serial = serialize_hardening_proof_test();
    let (_cleanup, root, owner) = prepared_store("hardening-replaced-store-root");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
    let displaced = root.with_extension("hardening-retained");
    std::fs::rename(&root, &displaced).unwrap();
    create_store_tree(&root);

    assert_error_contains(
        InheritedFdProcessHardeningProof::observe(&directory, &guard),
        "Store enrolled path identity drift",
    );

    std::fs::remove_dir_all(&root).unwrap();
    std::fs::rename(displaced, &root).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn hardening_proof_refuses_a_replaced_receiver_lock_path() {
    let _serial = serialize_hardening_proof_test();
    let (_cleanup, root, owner) = prepared_store("hardening-replaced-lock");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
    let lock_path = root.join(RECEIVER_LOCK_ENTRY);
    let displaced = root.join("receiver.retained");
    std::fs::rename(&lock_path, &displaced).unwrap();
    std::fs::write(&lock_path, b"").unwrap();
    std::fs::set_permissions(&lock_path, Permissions::from_mode(0o640)).unwrap();

    assert_error_contains(
        InheritedFdProcessHardeningProof::observe(&directory, &guard),
        "receiver.lock capability drift",
    );
}

#[cfg(target_os = "linux")]
#[test]
fn hardening_proof_refuses_an_exclusive_lock_owned_by_another_process() {
    let _serial = serialize_hardening_proof_test();
    let (_cleanup, root, owner) = prepared_store("hardening-foreign-lock-owner");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let guard = receiver_lock_without_fcntl(&directory, owner);
    assert_eq!(
        unsafe { libc::flock(guard.descriptor.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let mut ready_pipe = [-1; 2];
    let mut release_pipe = [-1; 2];
    assert_eq!(unsafe { libc::pipe(ready_pipe.as_mut_ptr()) }, 0);
    assert_eq!(unsafe { libc::pipe(release_pipe.as_mut_ptr()) }, 0);
    let child = unsafe { libc::fork() };
    assert!(child >= 0);
    if child == 0 {
        unsafe {
            libc::close(ready_pipe[0]);
            libc::close(release_pipe[1]);
        }
        let mut lock = whole_file_fcntl_lock(libc::F_WRLCK as libc::c_short);
        let locked =
            unsafe { libc::fcntl(guard.descriptor.as_raw_fd(), libc::F_SETLK, &mut lock) } == 0;
        let ready = u8::from(locked);
        let wrote = unsafe { libc::write(ready_pipe[1], std::ptr::from_ref(&ready).cast(), 1) };
        let mut release = 0_u8;
        let read =
            unsafe { libc::read(release_pipe[0], std::ptr::from_mut(&mut release).cast(), 1) };
        unsafe {
            libc::_exit(i32::from(wrote != 1 || read != 1 || !locked));
        }
    }
    unsafe {
        libc::close(ready_pipe[1]);
        libc::close(release_pipe[0]);
    }
    let mut ready = 0_u8;
    assert_eq!(
        unsafe { libc::read(ready_pipe[0], std::ptr::from_mut(&mut ready).cast(), 1) },
        1
    );
    assert_eq!(ready, 1);
    unsafe {
        libc::close(ready_pipe[0]);
    }

    // fdinfo cannot report the child's POSIX row, but the parent's retained flock alone
    // must never suffice for readiness. Missing local POSIX ownership is still a refusal.
    assert_eq!(
        observe_flock_lock(&guard.descriptor).unwrap().lock_type,
        libc::F_WRLCK as libc::c_short
    );
    assert_error_contains(
        InheritedFdProcessHardeningProof::observe(&directory, &guard),
        "receiver.lock has no held fcntl lock",
    );

    let release = 1_u8;
    assert_eq!(
        unsafe { libc::write(release_pipe[1], std::ptr::from_ref(&release).cast(), 1) },
        1
    );
    unsafe {
        libc::close(release_pipe[1]);
    }
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 0);
}

#[cfg(target_os = "linux")]
#[test]
fn hardening_proof_observes_live_lock_and_store_identities() {
    let _serial = serialize_hardening_proof_test();
    let (_cleanup, root, owner) = prepared_store("hardening-positive");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
    let proof = InheritedFdProcessHardeningProof::observe(&directory, &guard).unwrap();
    let lock_metadata = guard.descriptor.metadata().unwrap();
    let root_metadata = directory
        .duplicate_descriptor()
        .unwrap()
        .metadata()
        .unwrap();

    assert_eq!(proof.sidecar_process["pid"], std::process::id());
    assert_eq!(
        text(&proof.held_receiver_lock_evidence, "lockDevice").unwrap(),
        lock_metadata.dev().to_string()
    );
    assert_eq!(
        text(&proof.held_receiver_lock_evidence, "lockInode").unwrap(),
        lock_metadata.ino().to_string()
    );
    assert_eq!(
        proof.held_receiver_lock_evidence["ownerProcess"],
        proof.sidecar_process
    );
    assert_eq!(
        proof.held_receiver_lock_evidence["lockMode"],
        "ExclusiveFcntl"
    );
    assert_eq!(
        text(&proof.store_mount_identity, "mountDevice").unwrap(),
        root_metadata.dev().to_string()
    );
    assert_eq!(
        text(&proof.store_mount_identity, "mountInode").unwrap(),
        root_metadata.ino().to_string()
    );
    assert_eq!(
        proof.store_mount_identity["rootDirectoryIdentity"]["device"],
        root_metadata.dev().to_string()
    );
    assert_eq!(
        proof.store_mount_identity["rootDirectoryIdentity"]["inode"],
        root_metadata.ino().to_string()
    );
    verify_hardening_capability_evidence(&proof, &directory, &guard).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn hardening_proof_remint_observes_replaced_receiver_lock() {
    let _serial = serialize_hardening_proof_test();
    let (_cleanup, root, owner) = prepared_store("hardening-remint");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let first_guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
    let first = InheritedFdProcessHardeningProof::observe(&directory, &first_guard).unwrap();
    let displaced = root.join("receiver.first");
    drop(first_guard);
    std::fs::rename(root.join(RECEIVER_LOCK_ENTRY), &displaced).unwrap();

    let second_guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
    let second = InheritedFdProcessHardeningProof::observe(&directory, &second_guard).unwrap();
    assert_ne!(
        first.held_receiver_lock_evidence,
        second.held_receiver_lock_evidence
    );
    assert_ne!(
        text(&first.held_receiver_lock_evidence, "lockInode").unwrap(),
        text(&second.held_receiver_lock_evidence, "lockInode").unwrap()
    );
    verify_hardening_capability_evidence(&second, &directory, &second_guard).unwrap();
}

#[test]
fn live_receiver_lock_excludes_second_writer() {
    let (_cleanup, root, owner) = prepared_store("lock-exclusion");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
    guard.assert_identity_and_locks_held().unwrap();
    assert!(ReceiverLockGuard::acquire(&directory, owner).is_err());
    drop(guard);
    ReceiverLockGuard::acquire(&directory, owner).unwrap();
}

#[test]
fn retained_capabilities_bind_kernel_identity_across_path_replacement() {
    let (_cleanup, root, owner) = prepared_store("path-replacement");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let retained_root = directory.duplicate_descriptor().unwrap();
    let original_root = retained_root.metadata().unwrap();
    let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
    let capabilities = FixedDirectoryCapabilities::open(&directory, owner).unwrap();

    let displaced_root = root.with_extension("displaced");
    std::fs::rename(&root, &displaced_root).unwrap();
    create_store_tree(&root);
    let replacement_root = std::fs::metadata(&root).unwrap();
    let retained_after_swap = retained_root.metadata().unwrap();
    assert_eq!(
        (retained_after_swap.dev(), retained_after_swap.ino()),
        (original_root.dev(), original_root.ino())
    );
    assert_ne!(
        (retained_after_swap.dev(), retained_after_swap.ino()),
        (replacement_root.dev(), replacement_root.ino())
    );
    let cloned_after_swap = directory.duplicate_descriptor().unwrap();
    let cloned_after_swap = cloned_after_swap.metadata().unwrap();
    assert_eq!(
        (cloned_after_swap.dev(), cloned_after_swap.ino()),
        (original_root.dev(), original_root.ino())
    );
    assert_ne!(
        (cloned_after_swap.dev(), cloned_after_swap.ino()),
        (replacement_root.dev(), replacement_root.ino())
    );

    let displaced_lock = std::fs::metadata(displaced_root.join(RECEIVER_LOCK_ENTRY)).unwrap();
    assert_eq!(
        guard.identity(),
        (displaced_lock.dev(), displaced_lock.ino())
    );
    assert!(guard.assert_identity_and_locks_held().is_ok());

    let displaced_quarantine =
        std::fs::metadata(displaced_root.join(QUARANTINE_ENTRY)).unwrap();
    let replacement_quarantine = std::fs::metadata(root.join(QUARANTINE_ENTRY)).unwrap();
    assert_eq!(
        (
            capabilities.quarantine.device,
            capabilities.quarantine.inode
        ),
        (displaced_quarantine.dev(), displaced_quarantine.ino())
    );
    assert_ne!(
        (
            capabilities.quarantine.device,
            capabilities.quarantine.inode
        ),
        (replacement_quarantine.dev(), replacement_quarantine.ino())
    );
    capabilities.assert_live().unwrap();
}

#[test]
fn retained_entry_capabilities_reject_replacement_identity() {
    let (_cleanup, root, owner) = prepared_store("entry-replacement");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
    let lock_path = root.join(RECEIVER_LOCK_ENTRY);
    let displaced_lock = root.join("receiver.displaced");
    std::fs::rename(&lock_path, &displaced_lock).unwrap();
    std::fs::write(&lock_path, b"").unwrap();
    std::fs::set_permissions(&lock_path, Permissions::from_mode(0o640)).unwrap();
    let displaced_metadata = std::fs::metadata(&displaced_lock).unwrap();
    let replacement_metadata = std::fs::metadata(&lock_path).unwrap();
    assert_eq!(
        guard.identity(),
        (displaced_metadata.dev(), displaced_metadata.ino())
    );
    assert_ne!(
        guard.identity(),
        (replacement_metadata.dev(), replacement_metadata.ino())
    );
    assert_error_contains(
        guard.assert_identity_and_locks_held(),
        "receiver.lock capability drift",
    );
    drop(guard);

    let capabilities = FixedDirectoryCapabilities::open(&directory, owner).unwrap();
    let quarantine = root.join(QUARANTINE_ENTRY);
    let displaced_quarantine = root.join("quarantine.displaced");
    std::fs::rename(&quarantine, &displaced_quarantine).unwrap();
    std::fs::create_dir(&quarantine).unwrap();
    std::fs::set_permissions(&quarantine, Permissions::from_mode(0o750)).unwrap();
    let displaced_metadata = std::fs::metadata(&displaced_quarantine).unwrap();
    let replacement_metadata = std::fs::metadata(&quarantine).unwrap();
    assert_eq!(
        (
            capabilities.quarantine.device,
            capabilities.quarantine.inode
        ),
        (displaced_metadata.dev(), displaced_metadata.ino())
    );
    assert_ne!(
        (
            capabilities.quarantine.device,
            capabilities.quarantine.inode
        ),
        (replacement_metadata.dev(), replacement_metadata.ino())
    );
    assert!(capabilities.assert_live().is_err());
}

#[test]
fn directory_assert_live_rejects_mode_drift() {
    let (_cleanup, root, owner) = prepared_store("mode-drift");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let capabilities = FixedDirectoryCapabilities::open(&directory, owner).unwrap();
    let quarantine = root.join(QUARANTINE_ENTRY);

    std::fs::set_permissions(&quarantine, Permissions::from_mode(0o755)).unwrap();
    assert!(capabilities.quarantine.assert_live(owner).is_err());
    std::fs::set_permissions(&quarantine, Permissions::from_mode(0o750)).unwrap();
    capabilities.quarantine.assert_live(owner).unwrap();
}

#[test]
fn directory_assert_live_rejects_owner_drift() {
    let (_cleanup, root, owner) = prepared_store("owner-drift");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let capabilities = FixedDirectoryCapabilities::open(&directory, owner).unwrap();
    let wrong_owner = RequiredStoreOwner {
        uid: owner.uid.wrapping_add(1),
        gid: owner.gid,
    };

    assert_ne!(wrong_owner.uid, owner.uid);
    assert!(capabilities.quarantine.assert_live(wrong_owner).is_err());
    capabilities.quarantine.assert_live(owner).unwrap();
}

#[test]
fn descriptor_replay_snapshot_binds_written_payload_bytes() {
    let (_cleanup, root, _owner) = prepared_store("replay-bytes");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let (mut journal, _) = directory.open_journal(AUDIT_JOURNAL_ID).unwrap();
    let payloads: [&[u8]; 3] = [
        br#"{"payload":"first payload written to the descriptor","schemaVersion":"chaos.aimock-no-prior-enrollment/v1"}"#,
        br#"{"payload":"second payload with distinct bytes","schemaVersion":"chaos.aimock-no-prior-enrollment/v1"}"#,
        br#"{"payload":"third payload including a newline\n","schemaVersion":"chaos.aimock-no-prior-enrollment/v1"}"#,
    ];
    let appended: Vec<_> = payloads
        .iter()
        .map(|payload| journal.append_and_sync(payload).unwrap())
        .collect();

    let snapshot = journal.descriptor_replay_snapshot().unwrap();
    assert_eq!(snapshot.journal_id(), AUDIT_JOURNAL_ID);
    assert_eq!(snapshot.frames().len(), payloads.len());
    for ((frame, written), receipt) in
        snapshot.frames().iter().zip(payloads).zip(appended.iter())
    {
        let independently_computed = hex::encode(Sha256Hasher::digest(written));
        assert_eq!(frame.payload(), written);
        assert_eq!(frame.receipt().payload_sha256(), independently_computed);
        assert_eq!(frame.receipt(), receipt);
    }
}

#[test]
fn store_journals_assert_live_rejects_journal_path_replacement() {
    let (_cleanup, root, _owner) = prepared_store("journal-replacement");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let journals = StoreJournals::open(&directory).unwrap();
    assert!(
        journals
            .replay(AUTHORITY_JOURNAL_ID)
            .unwrap()
            .frames
            .is_empty()
    );
    journals.assert_live().unwrap();

    let enrolled = root.join(AUTHORITY_JOURNAL_ID);
    let displaced = root.join("authority.displaced");
    std::fs::rename(&enrolled, &displaced).unwrap();
    std::fs::write(&enrolled, b"").unwrap();
    std::fs::set_permissions(&enrolled, Permissions::from_mode(0o640)).unwrap();
    assert!(journals.assert_live().is_err());
}

#[derive(Clone)]
struct SharedTestClock {
    now: Arc<AtomicU64>,
}

impl TrustedMonotonicClock for SharedTestClock {
    fn boot_id(&self) -> Result<String, WireError> {
        Ok("test-boot".to_owned())
    }

    fn now_boottime(&self) -> Result<u64, WireError> {
        Ok(self.now.load(Ordering::SeqCst))
    }
}

struct AuthorityFixture {
    _cleanup: TempStore,
    root: PathBuf,
    owner: RequiredStoreOwner,
    context: AuthorityContext,
    now: Arc<AtomicU64>,
}

fn receiver_secret_from_seed(byte: u8) -> ReceiverSecret {
    let seed = Zeroizing::new([byte; 32]);
    let signing_key = SigningKey::from_bytes(&seed);
    let mut spki = SPKI_PREFIX.to_vec();
    spki.extend_from_slice(signing_key.verifying_key().as_bytes());
    let spki_sha256 = digest(&spki);
    ReceiverSecret {
        seed,
        receiver_id: "receiver".to_owned(),
        receiver_incarnation: "2".repeat(64),
        enrollment_id: "3".repeat(64),
        key_id: format!("receiver:{spki_sha256}"),
        spki_sha256,
    }
}

fn sign_test_lifecycle_payload(
    receiver: &ReceiverSecret,
    schema: V3Schema,
    tag: &str,
    role: &str,
    domain: &str,
    seed: &str,
) -> Vec<u8> {
    receiver
        .sign_envelope(
            &canonical(&sample_artifact(schema, seed)),
            schema,
            tag,
            role,
            domain,
        )
        .unwrap()
}

fn journal_head(journal_id: &str, receipt: Option<&StoreAppendReceipt>) -> Value {
    match receipt {
        Some(receipt) => json!({
            "schemaVersion": "chaos.aimock-journal-head-binding/v1",
            "tag": "JournalHeadBinding",
            "journalId": journal_id,
            "fileIdentity": {"device": receipt.device(), "inode": receipt.inode()},
            "sequence": receipt.sequence(),
            "endOffset": receipt.end_offset(),
            "headDigest": receipt.head_digest(),
        }),
        None => json!({
            "schemaVersion": "chaos.aimock-journal-head-binding/v1",
            "tag": "JournalHeadBinding",
            "journalId": journal_id,
            "fileIdentity": {"device": "0", "inode": "0"},
            "sequence": "0",
            "endOffset": "0",
            "headDigest": ZERO_SHA256,
        }),
    }
}

fn append_authority_record(
    journal: &mut NativeStoreJournal,
    kind: AuthorityRecordKind,
    payload: &[u8],
    prior: Option<&StoreAppendReceipt>,
) -> StoreAppendReceipt {
    let record = authority_record(
        kind,
        payload,
        prior.map_or(Value::Null, StoreAppendReceipt::to_embedded_value),
    );
    parse_v3_artifact_for_parity(&record, V3Schema::AuthorityRecord).unwrap();
    journal.append_and_sync(&record).unwrap()
}

fn controller_test_envelope(context: &AuthorityContext, payload: &[u8]) -> Value {
    let controller = context.roots.current_controller();
    let mut envelope = json!({
        "schemaVersion": "chaos.signed-control-envelope/v3",
        "protocolVersion": 3,
        "payloadType": "action-identity",
        "signerRole": "controller",
        "signerKeyId": controller.key_id,
        "signerSpkiSha256": controller.spki_sha256,
        "payloadBase64": BASE64.encode(payload),
        "payloadSha256": digest(payload),
        "signatureBase64": "",
    });
    controller_test_sign(
        &mut envelope,
        payload,
        &TrustRosterTestKeys::fixed().controller,
    );
    envelope
}

fn controller_test_sign(envelope: &mut Value, payload: &[u8], key: &SigningKey) {
    let preimage = signed_control_preimage_v3(envelope, payload).unwrap();
    envelope["signatureBase64"] = json!(BASE64.encode(key.sign(&preimage).to_bytes()));
}

fn controller_test_rejection(
    context: &AuthorityContext,
    envelope: &Value,
    code: ControllerSignatureRejectionCode,
) {
    match context.controller_signed_action_identity(&canonical(envelope)) {
        Ok(_) => panic!("expected {code:?}, accepted instead"),
        Err(error) => {
            assert_eq!(error.code, code, "{}", error.detail);
            assert!(!error.detail.is_empty());
        }
    }
}

fn controller_test_action_at_size(target: usize) -> Vec<u8> {
    let root = &test_catalog()["schemas"][V3Schema::ActionIdentity.version()]["schema"];
    let mut value = sample_schema(&root["oneOf"][2], root, "controller-payload-cap");
    fix_sample(&mut value);
    value["actionId"] = json!("a");
    // Raw publication contents exercise parser size only, not live receipt authority.
    let mut raw_length = target * 3 / 4;
    loop {
        let raw = vec![b'x'; raw_length];
        value["abortHandlerPlanIdentity"]["armT0PublicationReceipt"]["bundleBytes"] =
            canonical_bytes_value(&raw);
        let length = canonical(&value).len();
        if length <= target {
            value["actionId"] = json!("a".repeat(1 + target - length));
            let bytes = canonical(&value);
            assert_eq!(bytes.len(), target);
            return bytes;
        }
        raw_length -= ((length - target) * 3).div_ceil(4).max(1);
    }
}

#[test]
fn controller_signature_vector_accepts_exact_payload_cap() {
    let fixture = authority_fixture("controller-payload-boundary");
    let payload = controller_test_action_at_size(131_072);
    let envelope = controller_test_envelope(&fixture.context, &payload);
    assert!(canonical(&envelope).len() < 196_608);
    fixture
        .context
        .controller_signed_action_identity(&canonical(&envelope))
        .unwrap_or_else(|error| panic!("{error:?}"));
}

#[test]
fn controller_signature_vector_accepts_current_genesis_and_rotated_controller() {
    for rotated in [false, true] {
        let mut fixture = authority_fixture("controller-positive");
        let mut sources = default_test_anchor_sources(vec![]);
        sources.rotated_controller = rotated;
        fixture.context.roots = test_roots_from_sources(sources);
        let payload = canonical(&sample_artifact(V3Schema::ActionIdentity, "signed-action"));
        let mut envelope = controller_test_envelope(&fixture.context, &payload);
        if rotated {
            controller_test_sign(
                &mut envelope,
                &payload,
                &TrustRosterTestKeys::fixed().new_controller,
            );
        }
        let bytes = canonical(&envelope);
        let result = fixture
            .context
            .controller_signed_action_identity(&bytes)
            .unwrap_or_else(|error| panic!("{error:?}"));
        assert_eq!(
            result.action_identity,
            serde_json::from_slice::<Value>(&payload).unwrap()
        );
        assert_eq!(result.payload_sha256, digest(&payload));
        assert_eq!(result.envelope_sha256, digest(&bytes));
        assert_eq!(
            result.controller_key_id,
            fixture.context.roots.current_controller().key_id
        );
        assert_eq!(
            result.controller_spki_sha256,
            fixture.context.roots.current_controller().spki_sha256
        );
        assert_eq!(
            result.controller_spki_der,
            fixture.context.roots.current_controller().spki_der
        );
    }
}

macro_rules! controller_signature_vector {
    ($name:ident, $code:ident, $fixture:ident, $envelope:ident, $payload:ident, $body:block) => {
        #[test]
        fn $name() {
            let mut $fixture = authority_fixture(stringify!($name));
            let $payload = canonical(&sample_artifact(V3Schema::ActionIdentity, "signed-action"));
            let mut $envelope = controller_test_envelope(&$fixture.context, &$payload);
            $body
            controller_test_rejection(&$fixture.context, &$envelope, ControllerSignatureRejectionCode::$code);
        }
    };
}

controller_signature_vector!(
    controller_signature_vector_context,
    ContextNotCurrent,
    f,
    e,
    p,
    {
        f.now.store(100, Ordering::SeqCst);
        let _ = (&mut f, &mut e, &p);
    }
);
controller_signature_vector!(
    controller_signature_vector_envelope_schema,
    EnvelopeSchema,
    f,
    e,
    p,
    {
        e["extra"] = json!(true);
        let _ = (&mut f, &p);
    }
);
controller_signature_vector!(
    controller_signature_vector_payload_type,
    PayloadType,
    f,
    e,
    p,
    {
        for (schema, payload_type) in [
            (V3Schema::AimockWitness, "aimock-witness"),
            (V3Schema::AimockFreshnessLease, "aimock-freshness-lease"),
        ] {
            let payload = canonical(&sample_artifact(schema, "wrong-type"));
            let mut other = controller_test_envelope(&f.context, &payload);
            other["payloadType"] = json!(payload_type);
            other["signerRole"] = json!(if payload_type == "aimock-witness" {
                "host-witness"
            } else {
                "admission-signer"
            });
            controller_test_sign(
                &mut other,
                &payload,
                &TrustRosterTestKeys::fixed().controller,
            );
            controller_test_rejection(
                &f.context,
                &other,
                ControllerSignatureRejectionCode::PayloadType,
            );
        }
        let payload = canonical(&sample_artifact(V3Schema::AimockWitness, "wrong-type"));
        e["payloadBase64"] = json!(BASE64.encode(&payload));
        e["payloadSha256"] = json!(digest(&payload));
        e["payloadType"] = json!("aimock-witness");
        e["signerRole"] = json!("host-witness");
        controller_test_sign(&mut e, &payload, &TrustRosterTestKeys::fixed().controller);
        let _ = &p;
        let _ = &mut f;
    }
);
controller_signature_vector!(controller_signature_vector_role, EnvelopeSchema, f, e, p, {
    e["signerRole"] = json!("host-witness");
    controller_test_sign(&mut e, &p, &TrustRosterTestKeys::fixed().controller);
    let _ = &mut f;
});
controller_signature_vector!(
    controller_signature_vector_payload_encoding,
    EnvelopeSchema,
    f,
    e,
    p,
    {
        e["payloadBase64"] = json!("AB==");
        let _ = (&mut f, &p);
    }
);
controller_signature_vector!(
    controller_signature_vector_payload_cap,
    EnvelopeSchema,
    f,
    e,
    p,
    {
        let oversized = controller_test_action_at_size(131_073);
        assert_eq!(e["payloadType"], "action-identity");
        e = controller_test_envelope(&f.context, &oversized);
        assert!(canonical(&e).len() < 196_608);
        let rejection = match f.context.controller_signed_action_identity(&canonical(&e)) {
            Ok(_) => panic!("accepted oversized payload"),
            Err(error) => error,
        };
        assert_eq!(
            rejection.code,
            ControllerSignatureRejectionCode::EnvelopeSchema
        );
        assert_eq!(rejection.detail, "v3 artifact exceeds exact inclusive cap");
        let _ = (&mut f, &p);
    }
);
controller_signature_vector!(
    controller_signature_vector_payload_digest,
    EnvelopeSchema,
    f,
    e,
    p,
    {
        e["payloadSha256"] = json!("0".repeat(64));
        let _ = (&mut f, &p);
    }
);
controller_signature_vector!(
    controller_signature_vector_noncurrent_key_id,
    ControllerKeyId,
    f,
    e,
    p,
    {
        let keys = TrustRosterTestKeys::fixed();
        let roster = trust_roster_test_fixture(false).verify().unwrap();
        let admission = &roster.admission_signer;
        e["signerKeyId"] = json!(admission.key_id);
        e["signerSpkiSha256"] = json!(admission.spki_sha256);
        controller_test_sign(&mut e, &p, &keys.old_admission_signer);
        controller_test_rejection(
            &f.context,
            &e,
            ControllerSignatureRejectionCode::ControllerKeyId,
        );
        let previous = controller_test_envelope(&f.context, &p);
        let mut sources = default_test_anchor_sources(vec![]);
        sources.rotated_controller = true;
        f.context.roots = test_roots_from_sources(sources);
        e = previous;
    }
);
controller_signature_vector!(controller_signature_vector_spki, ControllerSpki, f, e, p, {
    e["signerSpkiSha256"] = json!("0".repeat(64));
    controller_test_sign(&mut e, &p, &TrustRosterTestKeys::fixed().controller);
    let _ = &mut f;
});
controller_signature_vector!(
    controller_signature_vector_signature_encoding,
    EnvelopeSchema,
    f,
    e,
    p,
    {
        e["signatureBase64"] = json!(BASE64.encode([0; 63]));
        let _ = (&mut f, &p);
    }
);
controller_signature_vector!(controller_signature_vector_signature, Signature, f, e, p, {
    e["signatureBase64"] = json!(
        BASE64.encode(
            TrustRosterTestKeys::fixed()
                .controller
                .sign(b"different preimage")
                .to_bytes()
        )
    );
    let _ = (&mut f, &p);
});
controller_signature_vector!(
    controller_signature_vector_action_schema,
    EnvelopeSchema,
    f,
    e,
    p,
    {
        let invalid = canonical(&json!({"schemaVersion": "chaos.action-identity/v3"}));
        assert_eq!(e["payloadType"], "action-identity");
        e = controller_test_envelope(&f.context, &invalid);
        let _ = (&mut f, &p);
    }
);

#[test]
fn controller_signature_rejection_emitter_audit() {
    let production = audited_authority_source!("fn controller_signed_action_identity("; "../lifecycle/current.rs");
    let declaration = production
        .split_once("enum ControllerSignatureRejectionCode {")
        .unwrap()
        .1
        .split_once("}\n")
        .unwrap()
        .0;
    let declared: Vec<_> = declaration
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.trim_end_matches(','))
        .collect();
    assert_eq!(declared.len(), 11);
    let method = production
        .split_once("    pub(in crate::aimock_v3_authority) fn controller_signed_action_identity(")
        .unwrap()
        .1
        .split_once("    pub(in crate::aimock_v3_authority) fn assert_current(")
        .unwrap()
        .0;
    for code in declared {
        assert!(
            method.contains(&format!("ControllerSignatureRejectionCode::{code}")),
            "missing production emitter for {code}"
        );
    }
}

fn authority_fixture(label: &str) -> AuthorityFixture {
    let (cleanup, root, owner) = prepared_store(label);
    let store_root = VerifiedStoreDirectory::open(&root).unwrap();
    let receiver_secret = receiver_secret_from_seed(42);
    let receiver_public = receiver_secret.trusted_public();
    let (mut authority_journal, receipts) =
        store_root.open_journal(AUTHORITY_JOURNAL_ID).unwrap();
    assert!(receipts.is_empty());

    let enrollment_bytes = sign_test_lifecycle_payload(
        &receiver_secret,
        V3Schema::ReceiverEnrollment,
        "ReceiverEnrollment",
        "host-witness",
        "cortexkit-chaos-receiver-enrollment/v1",
        "context-enrollment",
    );
    let enrollment_receipt = append_authority_record(
        &mut authority_journal,
        AuthorityRecordKind::ReceiverEnrollment,
        &enrollment_bytes,
        None,
    );
    let activation_bytes = sign_test_lifecycle_payload(
        &receiver_secret,
        V3Schema::ProcessActivation,
        "ProcessActivation",
        "host-witness",
        "cortexkit-chaos-process-activation/v1",
        "context-activation",
    );
    let activation_receipt = append_authority_record(
        &mut authority_journal,
        AuthorityRecordKind::ProcessActivation,
        &activation_bytes,
        Some(&enrollment_receipt),
    );
    let freshness_bytes = sign_test_lifecycle_payload(
        &receiver_secret,
        V3Schema::FreshnessHead,
        "FreshnessHead",
        "host-witness",
        "cortexkit-chaos-freshness-head/v1",
        "context-freshness",
    );
    let freshness_receipt = append_authority_record(
        &mut authority_journal,
        AuthorityRecordKind::FreshnessHead,
        &freshness_bytes,
        Some(&activation_receipt),
    );
    let seal_bytes = canonical(&sample_artifact(
        V3Schema::SafePrefixRecoveryCompleted,
        "context-seal",
    ));
    let seal_receipt = append_authority_record(
        &mut authority_journal,
        AuthorityRecordKind::SafePrefixRecoveryCompleted,
        &seal_bytes,
        Some(&freshness_receipt),
    );

    let receiver_enrollment_digest = digest(&enrollment_bytes);
    let process_activation_digest = digest(&activation_bytes);
    let freshness_head_digest = digest(&freshness_bytes);
    let admission_head_digest = "2".repeat(64);
    let volume_enrollment_head_digest = "3".repeat(64);
    let mut readiness = sample_artifact(V3Schema::AuthorityReadiness, "context-readiness");
    readiness["bootId"] = Value::String("test-boot".to_owned());
    readiness["notBefore"] = Value::String("1".to_owned());
    readiness["expiresAt"] = Value::String("100".to_owned());
    readiness["receiverEnrollmentDigest"] = Value::String(receiver_enrollment_digest.clone());
    readiness["receiverEnrollmentReceipt"] = enrollment_receipt.to_embedded_value();
    readiness["processActivationDigest"] = Value::String(process_activation_digest.clone());
    readiness["processActivationReceipt"] = activation_receipt.to_embedded_value();
    readiness["currentFreshnessHeadDigest"] = Value::String(freshness_head_digest.clone());
    readiness["currentFreshnessHeadReceipt"] = freshness_receipt.to_embedded_value();
    readiness["admissionHeadDigest"] = Value::String(admission_head_digest.clone());
    readiness["volumeEnrollmentHeadDigest"] =
        Value::String(volume_enrollment_head_digest.clone());
    readiness["recoverySealReceipt"] = seal_receipt.to_embedded_value();
    readiness["priorAuthorityReceipt"] = seal_receipt.to_embedded_value();
    readiness["authorityReceipt"] = seal_receipt.to_embedded_value();
    readiness["authorityHead"] = journal_head(AUTHORITY_JOURNAL_ID, Some(&seal_receipt));
    for (axis, journal_id) in [
        ("episodes", EPISODE_JOURNAL_ID),
        ("commands", COMMAND_JOURNAL_ID),
        ("audit", AUDIT_JOURNAL_ID),
    ] {
        readiness[format!("{axis}Receipt")] = Value::Null;
        readiness[format!("{axis}Head")] = journal_head(journal_id, None);
    }
    readiness["ready"] = Value::Bool(true);
    let readiness_bytes = receiver_secret
        .sign_envelope(
            &canonical(&readiness),
            V3Schema::AuthorityReadiness,
            "AuthorityReadiness",
            "authority-sidecar",
            "cortexkit-chaos-aimock-authority-readiness/v1",
        )
        .unwrap();
    let readiness_receipt = append_authority_record(
        &mut authority_journal,
        AuthorityRecordKind::AuthorityReadiness,
        &readiness_bytes,
        Some(&seal_receipt),
    );
    drop(authority_journal);

    let receiver_lock = ReceiverLockGuard::acquire(&store_root, owner).unwrap();
    let (lock_device, lock_inode) = receiver_lock.identity();
    let (root_device, root_inode) = store_root.descriptor_identity();
    let sidecar_process = json!({"pid": "1", "startTime": "1"});
    let hardening = InheritedFdProcessHardeningProof {
        sidecar_process: sidecar_process.clone(),
        held_receiver_lock_evidence: json!({
            "lockDevice": lock_device.to_string(),
            "lockInode": lock_inode.to_string(),
            "ownerProcess": sidecar_process,
            "lockMode": "ExclusiveFcntl",
        }),
        store_mount_identity: json!({
            "mountDevice": root_device,
            "mountInode": root_inode,
            "rootDirectoryIdentity": {"device": root_device, "inode": root_inode},
        }),
    };
    let directories = FixedDirectoryCapabilities::open(&store_root, owner).unwrap();
    let journals = StoreJournals::open(&store_root).unwrap();
    let validity = ValidityWindow {
        boot_id: "test-boot".to_owned(),
        not_before: 1,
        expires_at: 100,
    };
    let lifecycle = ReplayedLifecycle {
        phase: LiveAuthorityLifecyclePhase::new(LifecyclePhase::AuthorityReady),
        current_start: None,
        current_start_payload: None,
        receiver_key: Some(receiver_public),
        enrollment: Some((enrollment_bytes, enrollment_receipt)),
        store_replay: None,
        volume_acknowledgement: None,
        activation: Some((activation_bytes, activation_receipt)),
        freshness: Some((freshness_bytes, freshness_receipt, validity.clone())),
        recovery_seal: Some(seal_receipt),
        readiness: Some((readiness_bytes, readiness_receipt.clone(), validity.clone())),
        revocation: None,
        revoked: false,
        leases: freshness_lease::FreshnessLeaseState::default(),
    };
    let now = Arc::new(AtomicU64::new(10));
    let roots = test_roots(vec![]);
    let context = AuthorityContext {
        receiver_secret,
        roots,
        hardening,
        store_root,
        receiver_lock,
        directories,
        journals,
        lifecycle,
        clock: Box::new(SharedTestClock { now: now.clone() }),
        receiver_enrollment_digest,
        process_activation_digest,
        freshness_head_digest,
        admission_head_digest,
        volume_enrollment_head_digest,
        readiness_receipt,
        validity,
        revoked: false,
    };
    AuthorityFixture {
        _cleanup: cleanup,
        root,
        owner,
        context,
        now,
    }
}

fn assert_seed_zeroized_on_drop(secret: ReceiverSecret) {
    let layout = std::alloc::Layout::new::<ReceiverSecret>();
    let raw = unsafe { std::alloc::alloc(layout) }.cast::<ReceiverSecret>();
    if raw.is_null() {
        std::alloc::handle_alloc_error(layout);
    }
    unsafe {
        raw.write(secret);
        let seed = (*raw).seed.as_ptr();
        assert!(
            std::slice::from_raw_parts(seed, 32)
                .iter()
                .any(|byte| *byte != 0)
        );
        std::ptr::drop_in_place(raw);
        assert!(
            std::slice::from_raw_parts(seed, 32)
                .iter()
                .all(|byte| *byte == 0)
        );
        std::alloc::dealloc(raw.cast(), layout);
    }
}

#[test]
fn authority_use_exposes_only_a_revalidated_current_cut() {
    let mut fixture = authority_fixture("current-cut");
    let authority = fixture.context.authority_cut().unwrap();
    assert_eq!(
        authority.receiver_enrollment_digest(),
        fixture.context.receiver_enrollment_digest
    );
    assert_eq!(
        authority.process_activation_digest(),
        fixture.context.process_activation_digest
    );
    assert_eq!(
        authority.freshness_head_digest(),
        fixture.context.freshness_head_digest
    );
    assert_eq!(
        authority.admission_head_digest(),
        fixture.context.admission_head_digest
    );
    assert_eq!(
        authority.volume_enrollment_head_digest(),
        fixture.context.volume_enrollment_head_digest
    );
    assert_eq!(
        authority.readiness_receipt(),
        &fixture.context.readiness_receipt
    );

    let generated = ReceiverSecret::generate("receiver".to_owned(), "2".repeat(64)).unwrap();
    assert_eq!(
        digest(&BASE64.decode(generated.spki_base64()).unwrap()),
        generated.spki_sha256
    );

    fixture.context.revoked = true;
    assert_error_contains(
        fixture.context.authority_cut(),
        "authority context is not at the live readiness phase",
    );
}

#[test]
fn authority_use_revalidates_store_root_path_identity() {
    let fixture = authority_fixture("context-store-root");
    fixture.context.authority_cut().unwrap();
    let displaced = fixture.root.with_extension("retained-store-root");
    std::fs::rename(&fixture.root, &displaced).unwrap();
    std::fs::create_dir(&fixture.root).unwrap();
    std::fs::set_permissions(&fixture.root, Permissions::from_mode(0o750)).unwrap();
    assert_error_contains(
        fixture.context.authority_cut(),
        "Store enrolled path identity drift",
    );
    std::fs::remove_dir(&fixture.root).unwrap();
    std::fs::rename(displaced, &fixture.root).unwrap();
}

#[test]
fn authority_use_revalidates_receiver_lock_capability() {
    let fixture = authority_fixture("context-lock");
    fixture.context.authority_cut().unwrap();
    std::fs::set_permissions(
        fixture.root.join(RECEIVER_LOCK_ENTRY),
        Permissions::from_mode(0o600),
    )
    .unwrap();
    assert_error_contains(
        fixture.context.authority_cut(),
        "receiver.lock capability drift",
    );
}

#[test]
fn authority_use_revalidates_hardening_evidence() {
    let mut fixture = authority_fixture("context-hardening");
    fixture.context.authority_cut().unwrap();
    fixture.context.hardening.held_receiver_lock_evidence["lockInode"] =
        Value::String("0".to_owned());
    assert_error_contains(
        fixture.context.authority_cut(),
        "signed held-lock evidence differs from the live receiver.lock capability",
    );
}

#[test]
fn authority_use_revalidates_fixed_directories() {
    let fixture = authority_fixture("context-directories");
    fixture.context.authority_cut().unwrap();
    std::fs::set_permissions(
        fixture.root.join(QUARANTINE_ENTRY),
        Permissions::from_mode(0o700),
    )
    .unwrap();
    assert_error_contains(
        fixture.context.authority_cut(),
        "QuarantineDirectory directory capability drift",
    );
}

#[test]
fn authority_use_revalidates_store_journals() {
    let fixture = authority_fixture("context-journals");
    fixture.context.authority_cut().unwrap();
    std::fs::set_permissions(
        fixture.root.join(AUDIT_JOURNAL_ID),
        Permissions::from_mode(0o600),
    )
    .unwrap();
    assert_error_contains(
        fixture.context.authority_cut(),
        "Store journal mode is not exactly 0640",
    );
}

#[test]
fn authority_use_revalidates_context_validity_window() {
    let mut fixture = authority_fixture("context-validity");
    fixture.context.authority_cut().unwrap();
    fixture.context.validity.expires_at = 10;
    assert_error_contains(
        fixture.context.authority_cut(),
        "authority freshness is not currently valid",
    );
}

#[test]
fn authority_use_accepts_post_readiness_freshness_head_append() {
    let mut fixture = authority_fixture("readiness-freshness-renewal");
    fixture.context.authority_cut().unwrap();
    let envelope = sign_test_lifecycle_payload(
        &fixture.context.receiver_secret,
        V3Schema::FreshnessHead,
        "FreshnessHead",
        "host-witness",
        "cortexkit-chaos-freshness-head/v1",
        "post-readiness-head",
    );
    let record = authority_record(
        AuthorityRecordKind::FreshnessHead,
        &envelope,
        fixture.context.readiness_receipt.to_embedded_value(),
    );
    fixture
        .context
        .journals
        .append(AUTHORITY_JOURNAL_ID, &record, V3Schema::AuthorityRecord)
        .unwrap();
    assert_ne!(
        fixture
            .context
            .journals
            .replay(AUTHORITY_JOURNAL_ID)
            .unwrap()
            .latest_receipt(),
        Some(&fixture.context.readiness_receipt)
    );
    fixture.context.authority_cut().unwrap();
}

#[test]
fn authority_use_accepts_post_readiness_lease_append_without_lease_currency() {
    let mut fixture = authority_fixture("readiness-lease-renewal");
    fixture.context.authority_cut().unwrap();
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../../../fixtures/chaos-wire/aimock-authority.v3.normalized.json"
    ))
    .unwrap();
    let input = corpus["fixedNonKernelInputs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|input| input["inputName"] == "real-signature-freshness-lease-admitted")
        .unwrap();
    let bytes = BASE64
        .decode(input["exactBytes"]["bytesBase64"].as_str().unwrap())
        .unwrap();
    let mut record: Value = serde_json::from_slice(&bytes).unwrap();
    record["priorAuthorityReceipt"] = fixture.context.readiness_receipt.to_embedded_value();
    fixture
        .context
        .journals
        .append(
            AUTHORITY_JOURNAL_ID,
            &canonical(&record),
            V3Schema::AuthorityRecord,
        )
        .unwrap();
    assert_ne!(
        fixture
            .context
            .journals
            .replay(AUTHORITY_JOURNAL_ID)
            .unwrap()
            .latest_receipt(),
        Some(&fixture.context.readiness_receipt)
    );
    fixture.context.authority_cut().unwrap();
}

#[test]
fn authority_use_refuses_stale_readiness_receipt() {
    let mut fixture = authority_fixture("stale-readiness");
    fixture.context.authority_cut().unwrap();
    let payload = canonical(&sample_artifact(
        V3Schema::SafePrefixRecoveryCompleted,
        "new-live-authority-head",
    ));
    fixture
        .context
        .journals
        .append(
            AUTHORITY_JOURNAL_ID,
            &payload,
            V3Schema::SafePrefixRecoveryCompleted,
        )
        .unwrap();
    assert_error_contains(
        fixture.context.authority_cut(),
        "authority readiness receipt is not the live authority head",
    );
}

#[test]
fn authority_use_refuses_expiry_equality_at_every_use() {
    let fixture = authority_fixture("expiry-equality");
    fixture.context.authority_cut().unwrap();
    fixture.now.store(100, Ordering::SeqCst);
    assert_error_contains(
        fixture.context.authority_cut(),
        "authority freshness is not currently valid",
    );
}

#[test]
fn revoked_authority_context_is_refused() {
    let mut fixture = authority_fixture("revoked-context");
    fixture.context.authority_cut().unwrap();
    fixture.context.revoked = true;
    assert_error_contains(
        fixture.context.authority_cut(),
        "authority context is not at the live readiness phase",
    );
}

#[test]
fn receiver_secret_seed_is_zeroized_when_secret_drops() {
    assert_seed_zeroized_on_drop(receiver_secret_from_seed(73));
    let mut fixture = authority_fixture("zeroize-sentinel");
    fixture.context.authority_cut().unwrap();
    fixture.context.revoked = true;
    assert_error_contains(
        fixture.context.authority_cut(),
        "authority context is not at the live readiness phase",
    );
}
