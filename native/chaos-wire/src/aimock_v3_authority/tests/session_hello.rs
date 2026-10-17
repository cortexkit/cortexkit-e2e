
#[test]
fn pre_lock_session_hello_accepts_two_signed_vector_coverage() {
    let fixture = pre_lock_session_hello_test_fixture();
    let verified = verify_pre_lock_session_hello(
        &fixture.accumulated,
        &fixture.roster,
        &fixture.status,
        &fixture.ead,
    )
    .expect("valid signed hello coverage");
    assert_eq!(
        verified.hello.bytes,
        fixture.accumulated.prior_frames[2].payload_bytes
    );
    assert_eq!(verified.volume_head_count, 2);
    assert_eq!(
        verified.volume_head_vector_sha256.to_hex(),
        fixture.accumulated.prior_frames[2].payload["volumeHeadVectorSha256"]
            .as_str()
            .expect("volume vector")
    );
    assert_eq!(
        verified.current_volume_head_sha256.to_hex(),
        fixture.accumulated.prior_frames[2].payload["currentVolumeHeadSha256"]
            .as_str()
            .expect("current volume head")
    );
    assert_eq!(
        verified.runner_runtime_observation_sha256.to_hex(),
        fixture.accumulated.prior_frames[2].payload["runnerRuntimeObservationSha256"]
            .as_str()
            .expect("Runner runtime digest claim")
    );
    assert_eq!(
        verified.sidecar_runtime_observation_sha256.to_hex(),
        fixture.accumulated.prior_frames[2].payload["sidecarRuntimeObservationSha256"]
            .as_str()
            .expect("Sidecar runtime digest claim")
    );
}

#[test]
fn pre_lock_session_hello_rejects_wrong_frame_binding() {
    let mut fixture = pre_lock_session_hello_test_fixture();
    let index = fixture.hello_index();
    fixture.accumulated.prior_frames[index].registration_id =
        "schema.bootstrap-epoch-manifest".to_owned();
    assert_eq!(
        fixture.verdict(),
        PreLockSessionHelloVerdict::Rejected(
            PreLockSessionHelloRejectionCode::FrameBindingInvalid
        )
    );
}

#[test]
fn pre_lock_session_hello_rejects_invalid_lifecycle_binding() {
    let mut fixture = pre_lock_session_hello_test_fixture();
    fixture.mutate_hello(
        |hello| hello["campaignLifecycle"]["byteLength"] = 99.into(),
        true,
    );
    assert_eq!(
        fixture.verdict(),
        PreLockSessionHelloVerdict::Rejected(
            PreLockSessionHelloRejectionCode::CampaignLifecycleInvalid
        )
    );
}

#[test]
fn pre_lock_session_hello_rejects_self_digest_mismatch() {
    let mut fixture = pre_lock_session_hello_test_fixture();
    fixture.mutate_hello(|hello| hello["rosterRecordCount"] = 2.into(), false);
    assert_eq!(
        fixture.verdict(),
        PreLockSessionHelloVerdict::Rejected(
            PreLockSessionHelloRejectionCode::SelfDigestMismatch
        )
    );
}

#[test]
fn pre_lock_session_hello_runner_signature_arm_isolated_among_2() {
    let mut fixture = pre_lock_session_hello_test_fixture();
    fixture.mutate_hello(
        |hello| {
            hello["runnerSignature"]["signatureBase64"] = BASE64.encode([0_u8; 64]).into();
        },
        false,
    );
    assert_eq!(
        fixture.verdict(),
        PreLockSessionHelloVerdict::Rejected(
            PreLockSessionHelloRejectionCode::RunnerSignatureInvalid
        )
    );
    let hello = &fixture.accumulated.prior_frames[fixture.hello_index()].payload;
    assert!(
        verify_pre_lock_hello_signature(
            hello,
            &fixture.status,
            "hostWitnessSignature",
            "HostWitness",
            PRE_LOCK_SESSION_HELLO_HOST_WITNESS_SIGNATURE_DOMAIN,
            PreLockSessionHelloRejectionCode::HostWitnessSignatureInvalid,
            PreLockSessionHelloRejectionCode::HostWitnessKeyNotEnrolledOrWrongRole,
        )
        .is_ok(),
        "host-witness arm remains green when only the Runner signature is invalid"
    );
}

#[test]
fn pre_lock_session_hello_host_witness_signature_arm_isolated_among_2() {
    let mut fixture = pre_lock_session_hello_test_fixture();
    fixture.mutate_hello(
        |hello| {
            hello["hostWitnessSignature"]["signatureBase64"] = BASE64.encode([0_u8; 64]).into();
        },
        false,
    );
    assert_eq!(
        fixture.verdict(),
        PreLockSessionHelloVerdict::Rejected(
            PreLockSessionHelloRejectionCode::HostWitnessSignatureInvalid
        )
    );
    let hello = &fixture.accumulated.prior_frames[fixture.hello_index()].payload;
    assert!(
        verify_pre_lock_hello_signature(
            hello,
            &fixture.status,
            "runnerSignature",
            "Runner",
            PRE_LOCK_SESSION_HELLO_RUNNER_SIGNATURE_DOMAIN,
            PreLockSessionHelloRejectionCode::RunnerSignatureInvalid,
            PreLockSessionHelloRejectionCode::RunnerKeyNotEnrolledOrWrongRole,
        )
        .is_ok(),
        "Runner arm remains green when only the HostWitness signature is invalid"
    );
}

#[test]
fn pre_lock_session_hello_rejects_missing_runner_signature_by_name() {
    let mut fixture = pre_lock_session_hello_test_fixture();
    fixture.mutate_hello(
        |hello| {
            hello
                .as_object_mut()
                .expect("hello object")
                .remove("runnerSignature");
        },
        false,
    );
    assert_eq!(
        fixture.verdict(),
        PreLockSessionHelloVerdict::Rejected(
            PreLockSessionHelloRejectionCode::RunnerSignatureInvalid
        )
    );
}

#[test]
fn pre_lock_session_hello_rejects_missing_host_witness_signature_by_name() {
    let mut fixture = pre_lock_session_hello_test_fixture();
    fixture.mutate_hello(
        |hello| {
            hello
                .as_object_mut()
                .expect("hello object")
                .remove("hostWitnessSignature");
        },
        false,
    );
    assert_eq!(
        fixture.verdict(),
        PreLockSessionHelloVerdict::Rejected(
            PreLockSessionHelloRejectionCode::HostWitnessSignatureInvalid
        )
    );
}

#[test]
fn pre_lock_session_hello_rejects_valid_signature_from_wrong_role_key() {
    let mut fixture = pre_lock_session_hello_test_fixture();
    let index = fixture.hello_index();
    let mut hello = fixture.accumulated.prior_frames[index].payload.clone();
    let host_key = fixture.status.status_carriers.as_slice()[1]
        .verified_projection
        .active_trusted_key
        .as_ref()
        .expect("HostWitness key");
    hello["runnerSignature"] = hello_test_signature(
        &hello,
        host_key,
        &fixture.host_witness_signing_key,
        PRE_LOCK_SESSION_HELLO_RUNNER_SIGNATURE_DOMAIN,
    );
    fixture.accumulated.prior_frames[index].payload = hello;
    hello_test_sync_frame(&mut fixture.accumulated.prior_frames[index]);
    assert_eq!(
        fixture.verdict(),
        PreLockSessionHelloVerdict::Rejected(
            PreLockSessionHelloRejectionCode::RunnerKeyNotEnrolledOrWrongRole
        )
    );
}

#[test]
fn pre_lock_session_hello_rejects_valid_host_signature_from_wrong_role_key() {
    let mut fixture = pre_lock_session_hello_test_fixture();
    let index = fixture.hello_index();
    let mut hello = fixture.accumulated.prior_frames[index].payload.clone();
    let runner_key = fixture.status.status_carriers.as_slice()[0]
        .verified_projection
        .active_trusted_key
        .as_ref()
        .expect("Runner key");
    hello["hostWitnessSignature"] = hello_test_signature(
        &hello,
        runner_key,
        &fixture.runner_signing_key,
        PRE_LOCK_SESSION_HELLO_HOST_WITNESS_SIGNATURE_DOMAIN,
    );
    fixture.accumulated.prior_frames[index].payload = hello;
    hello_test_sync_frame(&mut fixture.accumulated.prior_frames[index]);
    assert_eq!(
        fixture.verdict(),
        PreLockSessionHelloVerdict::Rejected(
            PreLockSessionHelloRejectionCode::HostWitnessKeyNotEnrolledOrWrongRole
        )
    );
}

#[test]
fn pre_lock_session_hello_rejects_non_distinct_signer_keys() {
    let mut fixture = pre_lock_session_hello_test_fixture();
    let runner_key = fixture.status.status_carriers.as_slice()[0]
        .verified_projection
        .active_trusted_key
        .as_ref()
        .expect("Runner key")
        .clone();
    fixture.status.status_carriers.as_mut_slice()[1]
        .verified_projection
        .active_trusted_key = Some(TrustedBootstrapKey {
        role: "HostWitness".to_owned(),
        ..runner_key
    });
    fixture.host_witness_signing_key = fixture.runner_signing_key.clone();
    fixture.resign();
    assert_eq!(
        fixture.verdict(),
        PreLockSessionHelloVerdict::Rejected(
            PreLockSessionHelloRejectionCode::SignersNotDistinct
        )
    );
}

macro_rules! hello_signed_field_rejection_test {
    ($name:ident, $field:literal, $value:expr, $code:ident) => {
        #[test]
        fn $name() {
            let mut fixture = pre_lock_session_hello_test_fixture();
            fixture.mutate_hello(|hello| hello[$field] = ($value).into(), true);
            assert_eq!(
                fixture.verdict(),
                PreLockSessionHelloVerdict::Rejected(PreLockSessionHelloRejectionCode::$code)
            );
        }
    };
}

hello_signed_field_rejection_test!(
    pre_lock_session_hello_roster_count_arm_isolated_among_4,
    "rosterRecordCount",
    2,
    RosterCountMismatch
);
hello_signed_field_rejection_test!(
    pre_lock_session_hello_status_count_arm_isolated_among_4,
    "statusRecordCount",
    7,
    StatusCountMismatch
);
hello_signed_field_rejection_test!(
    pre_lock_session_hello_ead_count_arm_isolated_among_4,
    "eadFrameCount",
    11,
    EadCountMismatch
);
hello_signed_field_rejection_test!(
    pre_lock_session_hello_volume_head_count_arm_isolated_among_4,
    "volumeHeadCount",
    1,
    VolumeHeadCountMismatch
);
hello_signed_field_rejection_test!(
    pre_lock_session_hello_roster_vector_arm_isolated_among_5,
    "rosterVectorSha256",
    ZERO_SHA256,
    RosterVectorMismatch
);
hello_signed_field_rejection_test!(
    pre_lock_session_hello_status_vector_arm_isolated_among_5,
    "statusVectorSha256",
    ZERO_SHA256,
    StatusVectorMismatch
);
hello_signed_field_rejection_test!(
    pre_lock_session_hello_ead_vector_arm_isolated_among_5,
    "eadVectorSha256",
    ZERO_SHA256,
    EadVectorMismatch
);
hello_signed_field_rejection_test!(
    pre_lock_session_hello_volume_head_vector_arm_isolated_among_5,
    "volumeHeadVectorSha256",
    ZERO_SHA256,
    VolumeHeadVectorMismatch
);
hello_signed_field_rejection_test!(
    pre_lock_session_hello_current_volume_head_arm_isolated_among_5,
    "currentVolumeHeadSha256",
    ZERO_SHA256,
    CurrentVolumeHeadMismatch
);

#[test]
fn pre_lock_session_hello_rejects_ead_digest_array_not_exactly_12() {
    let mut fixture = pre_lock_session_hello_test_fixture();
    fixture.mutate_hello(
        |hello| {
            hello["eadFrameDigests"]
                .as_array_mut()
                .expect("EAD digest array")
                .pop();
        },
        true,
    );
    assert_eq!(
        fixture.verdict(),
        PreLockSessionHelloVerdict::Rejected(
            PreLockSessionHelloRejectionCode::EadFrameDigestCountMismatch
        )
    );
}

#[test]
fn pre_lock_session_hello_rejects_ead_digest_elementwise_disagreement() {
    let mut fixture = pre_lock_session_hello_test_fixture();
    fixture.mutate_hello(
        |hello| hello["eadFrameDigests"][7] = ZERO_SHA256.into(),
        true,
    );
    assert_eq!(
        fixture.verdict(),
        PreLockSessionHelloVerdict::Rejected(
            PreLockSessionHelloRejectionCode::EadFrameDigestMismatch
        )
    );
}

#[test]
fn pre_lock_session_hello_rejects_lifecycle_above_32_kib() {
    let mut fixture = pre_lock_session_hello_test_fixture();
    fixture.mutate_hello(
        |hello| {
            let bytes = canonical(&json!({
                "schemaVersion": "chaos.campaign-lifecycle/v1",
                "padding": "x".repeat(MAX_PRE_LOCK_SESSION_HELLO_LIFECYCLE_BYTES),
            }));
            let sha256 = digest(&bytes);
            hello["campaignLifecycle"]["bytesBase64"] = BASE64.encode(&bytes).into();
            hello["campaignLifecycle"]["byteLength"] = bytes.len().into();
            hello["campaignLifecycle"]["sha256"] = sha256.clone().into();
            hello["campaignLifecycleSha256"] = sha256.into();
        },
        true,
    );
    assert_eq!(
        fixture.verdict(),
        PreLockSessionHelloVerdict::Rejected(
            PreLockSessionHelloRejectionCode::CampaignLifecycleCapExceeded
        )
    );
}

macro_rules! hello_duplicated_carrier_test {
    ($name:ident, $schema:literal, $code:ident) => {
        #[test]
        fn $name() {
            let mut fixture = pre_lock_session_hello_test_fixture();
            fixture.mutate_hello(
                |hello| {
                    hello["duplicatedFullCarrier"] = json!({"schemaVersion": $schema});
                },
                true,
            );
            assert_eq!(
                fixture.verdict(),
                PreLockSessionHelloVerdict::Rejected(
                    PreLockSessionHelloRejectionCode::$code
                )
            );
        }
    };
}

hello_duplicated_carrier_test!(
    pre_lock_session_hello_rejects_duplicated_full_accepted_carrier,
    "chaos.bootstrap-challenge-acceptance-recipe/v2",
    AcceptedCarrierDuplicated
);
hello_duplicated_carrier_test!(
    pre_lock_session_hello_rejects_duplicated_full_ead_carrier,
    "chaos.tokenrequest-response-observation/v2",
    EadCarrierDuplicated
);
hello_duplicated_carrier_test!(
    pre_lock_session_hello_rejects_duplicated_full_runtime_carrier,
    "chaos.runtime-process-observation/v2",
    RuntimeCarrierDuplicated
);

#[test]
fn pre_lock_session_hello_rejection_codes_each_have_a_production_emitter() {
    let production_source = audited_authority_source!("fn verify_pre_lock_session_hello("; "../session_hello.rs");
    let codes = [
        "FrameBindingInvalid",
        "AcceptedCarrierDuplicated",
        "EadCarrierDuplicated",
        "RuntimeCarrierDuplicated",
        "CampaignLifecycleInvalid",
        "CampaignLifecycleCapExceeded",
        "SelfDigestMismatch",
        "RunnerSignatureInvalid",
        "HostWitnessSignatureInvalid",
        "RunnerKeyNotEnrolledOrWrongRole",
        "HostWitnessKeyNotEnrolledOrWrongRole",
        "SignersNotDistinct",
        "RosterCountMismatch",
        "StatusCountMismatch",
        "EadCountMismatch",
        "VolumeHeadCountMismatch",
        "RosterVectorMismatch",
        "StatusVectorMismatch",
        "EadVectorMismatch",
        "EadFrameDigestCountMismatch",
        "EadFrameDigestMismatch",
        "VolumeHeadVectorMismatch",
        "CurrentVolumeHeadMismatch",
    ];
    for code in codes {
        assert!(
            production_source
                .matches(&format!("PreLockSessionHelloRejectionCode::{code}"))
                .count()
                >= 1,
            "{code} has no production emitter"
        );
    }
    assert_eq!(codes.len(), 23, "hello emitter audit denominator");
}

#[test]
fn pre_lock_session_hello_isolation_matrix_names_2_signature_4_count_and_5_digest_arms() {
    let source = audited_authority_source!("fn verify_pre_lock_session_hello("; "../session_hello.rs", "session_hello.rs");
    for name in [
        "pre_lock_session_hello_runner_signature_arm_isolated_among_2",
        "pre_lock_session_hello_host_witness_signature_arm_isolated_among_2",
        "pre_lock_session_hello_roster_count_arm_isolated_among_4",
        "pre_lock_session_hello_status_count_arm_isolated_among_4",
        "pre_lock_session_hello_ead_count_arm_isolated_among_4",
        "pre_lock_session_hello_volume_head_count_arm_isolated_among_4",
        "pre_lock_session_hello_roster_vector_arm_isolated_among_5",
        "pre_lock_session_hello_status_vector_arm_isolated_among_5",
        "pre_lock_session_hello_ead_vector_arm_isolated_among_5",
        "pre_lock_session_hello_volume_head_vector_arm_isolated_among_5",
        "pre_lock_session_hello_current_volume_head_arm_isolated_among_5",
    ] {
        assert!(
            source.contains(name),
            "named isolation vector missing: {name}"
        );
    }
}

#[test]
fn volume_head_semantic_verifier_compile_requires_verified_hello_coverage() {
    type VolumeHeadVerifier = for<'a> fn(
        &'a AccumulatedBootstrapEpochFrames,
        &'a VerifiedPreLockSessionHello,
    ) -> Result<
        VerifiedBootstrapVolumeHeadVectors,
        BootstrapVolumeHeadVectorRejection,
    >;
    let verifier: VolumeHeadVerifier = verify_bootstrap_volume_heads;
    assert!(std::ptr::fn_addr_eq(
        verifier,
        verify_bootstrap_volume_heads as VolumeHeadVerifier,
    ));
}

#[test]
fn bootstrap_epoch_semantic_vector_partition_is_exhaustive_and_disjoint() {
    let production_source = audited_authority_source!("struct VerifiedBootstrapEpoch {"; "../provisioning.rs", "../enrollment.rs", "../session_anchor.rs", "../promotion_ledger.rs", "../host_promotion.rs", "../runner_ledger.rs", "../admission_stream.rs", "../verified_runner_carrier_ref.rs", "../verified_admission_record_ref.rs", "../verified_pre_marker_authority.rs", "../verified_bounded_vectors.rs", "../bootstrap_accumulator.rs", "../verified_bootstrap_epoch.rs", "../active_marker.rs", "../manifest_members.rs", "../verified_acceptance_artifacts.rs", "../trust_roster.rs", "../volume_heads.rs", "../ead.rs", "../status_carriers.rs", "../runtime_observations.rs", "../branch_witness.rs", "../session_hello.rs", "../projected_authority_anchors.rs", "../receiver_store.rs", "../clock.rs", "../journals.rs", "../filesystem.rs", "../recovery.rs", "../lifecycle_records.rs", "../lifecycle/receiver.rs", "../lifecycle/runner_events.rs", "../lifecycle/transitions.rs", "../lifecycle/current.rs", "../lifecycle_evidence.rs", "../lifecycle/bun_authority.rs");
    let family_declaration = production_source
        .split_once("enum BootstrapEpochSemanticVectorFamily {")
        .and_then(|(_, remainder)| {
            remainder.split_once("}\n\nstruct BootstrapEpochSemanticVectorVerification")
        })
        .expect("semantic-vector population declaration has a stable boundary")
        .0;
    let family_population = family_declaration
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.trim_end_matches(',').to_owned())
        .collect::<BTreeSet<_>>();
    let epoch_declaration = production_source
        .split_once("struct VerifiedBootstrapEpoch {")
        .and_then(|(_, remainder)| {
            remainder.split_once("}\n\nimpl VerifiedBootstrapEpoch")
        })
        .expect("verified epoch declaration has a stable boundary")
        .0;
    let epoch_field_population = epoch_declaration
        .lines()
        .filter_map(|line| line.trim().split_once(':').map(|(field, _)| field))
        .filter(|field| {
            field.ends_with("_carriers")
                || field.ends_with("_frames")
                || field.ends_with("_heads")
                || field.ends_with("_observations")
        })
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    let verified_families = VERIFIED_BOOTSTRAP_EPOCH_SEMANTIC_VECTOR_FAMILIES
        .iter()
        .map(|entry| format!("{:?}", entry.family))
        .collect::<BTreeSet<_>>();
    let verified_fields = VERIFIED_BOOTSTRAP_EPOCH_SEMANTIC_VECTOR_FAMILIES
        .iter()
        .map(|entry| entry.epoch_field.to_owned())
        .collect::<BTreeSet<_>>();
    let deferred_families = DEFERRED_BOOTSTRAP_EPOCH_SEMANTIC_VECTOR_FAMILIES
        .iter()
        .map(|entry| format!("{:?}", entry.family))
        .collect::<BTreeSet<_>>();
    let deferred_fields = DEFERRED_BOOTSTRAP_EPOCH_SEMANTIC_VECTOR_FAMILIES
        .iter()
        .map(|entry| entry.epoch_field.to_owned())
        .collect::<BTreeSet<_>>();
    assert!(
        !verified_families.is_empty(),
        "an empty verified set cannot witness a completed semantic partition"
    );
    assert_eq!(
        verified_families.len() + deferred_families.len(),
        family_population.len(),
        "classification rows must preserve the declared family denominator"
    );
    assert_eq!(
        verified_fields.len() + deferred_fields.len(),
        epoch_field_population.len(),
        "classification rows must preserve the epoch-field denominator"
    );
    assert!(verified_families.is_disjoint(&deferred_families));
    assert!(verified_fields.is_disjoint(&deferred_fields));
    assert_eq!(
        verified_families
            .union(&deferred_families)
            .cloned()
            .collect::<BTreeSet<_>>(),
        family_population,
        "every declared epoch semantic-vector family must be classified exactly once"
    );
    assert_eq!(
        verified_fields
            .union(&deferred_fields)
            .cloned()
            .collect::<BTreeSet<_>>(),
        epoch_field_population,
        "every vector-family field in VerifiedBootstrapEpoch must be classified exactly once"
    );
    assert_eq!(
        format!(
            "{} verified / {} deferred of {} epoch vector families",
            verified_families.len(),
            deferred_families.len(),
            epoch_field_population.len()
        ),
        "5 verified / 0 deferred of 5 epoch vector families"
    );
}

fn status_test_invalidate_admission_signature(
    fixture: &mut StatusCarrierTestFixture,
    arm: BootstrapStatusRecipeArm,
) {
    let frame = fixture.frame_mut(arm);
    frame.payload["admissionRootSignature"]["signatureBase64"] =
        BASE64.encode([0_u8; 64]).into();
    status_test_sync_frame_bytes(frame);
}

macro_rules! status_arm_isolation_test {
    ($name:ident, $arm:ident) => {
        #[test]
        fn $name() {
            let mut fixture = status_carrier_test_fixture();
            assert_eq!(
                fixture.verdict(),
                BootstrapStatusCarrierVectorVerdict::Accepted
            );
            status_test_invalidate_admission_signature(
                &mut fixture,
                BootstrapStatusRecipeArm::$arm,
            );
            assert_eq!(
                fixture.verdict(),
                BootstrapStatusCarrierVectorVerdict::Rejected(
                    BootstrapStatusCarrierVectorRejectionCode::AdmissionRootSignatureInvalid
                )
            );
        }
    };
}

#[test]
fn status_carrier_vector_equals_all_six_selected_frames_and_digests() {
    let fixture = status_carrier_test_fixture();
    assert_eq!(
        fixture.verdict(),
        BootstrapStatusCarrierVectorVerdict::Accepted
    );
    let verified = fixture
        .verify()
        .expect("six complete status records mint both bounded vectors");
    assert_eq!(verified.status_carriers.as_slice().len(), 6);
    assert_eq!(verified.status_carrier_digests.as_slice().len(), 6);
    for (index, (carrier, digest_value)) in verified
        .status_carriers
        .as_slice()
        .iter()
        .zip(verified.status_carrier_digests.as_slice())
        .enumerate()
    {
        assert_eq!(carrier.bytes, fixture.frames[index].payload_bytes);
        assert_eq!(
            digest_value.0,
            <[u8; 32]>::from(Sha256Hasher::digest(&carrier.bytes))
        );
    }
    assert_eq!(
        verified
            .status_carriers
            .as_slice()
            .iter()
            .filter(|carrier| carrier.verified_projection.host_witness_enrollment)
            .count(),
        1
    );
}

#[test]
fn status_carrier_selector_verifies_the_complete_accumulated_status_set() {
    let fence = status_test_verified_fence();
    let fixture = status_carrier_test_fixture_for_fence(&fence.authority_record_sha256_hex());
    let accumulated = AccumulatedBootstrapEpochFrames {
        prior_frames: fixture.frames,
        final_manifest_frame: Vec::new(),
        final_manifest_payload: Vec::new(),
        final_manifest_sha256: Sha256([0; 32]),
    };
    let verified = verify_bootstrap_status_carriers(&accumulated, &fixture.roster, &fence)
        .expect("the production selector forwards every accumulated status frame");
    assert_eq!(verified.status_carriers.as_slice().len(), 6);
    assert_eq!(verified.status_carrier_digests.as_slice().len(), 6);
}

#[test]
fn status_carrier_enrollment_accepts_variable_length_p256_subject_spki() {
    let mut fixture = status_carrier_test_fixture();
    fixture.replace_first(
        BootstrapStatusRecipeArm::RunnerEnrollment,
        BootstrapStatusRecipeArm::RunnerEnrollment,
        EnrollmentRecipeTestSubjectKey::p256(91),
        StatusPopTestMutation::None,
    );
    assert_eq!(
        fixture.verdict(),
        BootstrapStatusCarrierVectorVerdict::Accepted
    );
}

#[test]
fn status_carrier_history_accepts_each_verified_roster_admission_root() {
    let roster = trust_roster_test_fixture(true)
        .verify()
        .expect("rotated roster verifies before status history");
    assert_eq!(roster.admission_roots.len(), 2);
    let old_signer = SigningKey::from_bytes(&[32; 32]);
    let new_signer = SigningKey::from_bytes(&[34; 32]);
    let arms = [
        BootstrapStatusRecipeArm::RunnerEnrollment,
        BootstrapStatusRecipeArm::HostWitnessEnrollment,
        BootstrapStatusRecipeArm::VerifierEnrollment,
        BootstrapStatusRecipeArm::TrustStatus,
        BootstrapStatusRecipeArm::RunnerEnrollment,
        BootstrapStatusRecipeArm::TrustStatus,
    ];
    let frames = arms
        .into_iter()
        .enumerate()
        .map(|(index, arm)| {
            let (root, signer) = if index < 3 {
                (&roster.admission_roots[0], &old_signer)
            } else {
                (&roster.admission_roots[1], &new_signer)
            };
            status_test_frame(
                arm,
                &EnrollmentRecipeTestSubjectKey::ed25519(
                    u8::try_from(index + 101).expect("test key seed"),
                ),
                root,
                signer,
                ZERO_SHA256,
                StatusPopTestMutation::None,
            )
        })
        .collect::<Vec<_>>();
    let selected = UnverifiedBootstrapStatusCarrierVectors {
        carriers: frames.iter().collect(),
        digests: frames
            .iter()
            .map(|frame| frame.payload_sha256.clone())
            .collect(),
    };
    assert_eq!(
        bootstrap_status_carrier_vector_verdict(selected, &roster.admission_roots, ZERO_SHA256),
        BootstrapStatusCarrierVectorVerdict::Accepted
    );
}

#[test]
fn status_carrier_vector_rejects_cardinality_below_six() {
    let fixture = status_carrier_test_fixture();
    assert_eq!(
        bootstrap_status_carrier_vector_verdict(
            UnverifiedBootstrapStatusCarrierVectors {
                carriers: fixture.frames.iter().take(5).collect(),
                digests: fixture
                    .frames
                    .iter()
                    .take(5)
                    .map(|frame| frame.payload_sha256.clone())
                    .collect(),
            },
            &fixture.roster.admission_roots,
            ZERO_SHA256,
        ),
        BootstrapStatusCarrierVectorVerdict::Rejected(
            BootstrapStatusCarrierVectorRejectionCode::CardinalityBelowMinimum
        )
    );
}

#[test]
fn status_carrier_vector_rejects_cardinality_above_twelve() {
    let fixture = status_carrier_test_fixture();
    let frame = &fixture.frames[0];
    assert_eq!(
        bootstrap_status_carrier_vector_verdict(
            UnverifiedBootstrapStatusCarrierVectors {
                carriers: vec![frame; 13],
                digests: vec![frame.payload_sha256.clone(); 13],
            },
            &fixture.roster.admission_roots,
            ZERO_SHA256,
        ),
        BootstrapStatusCarrierVectorVerdict::Rejected(
            BootstrapStatusCarrierVectorRejectionCode::CardinalityAboveMaximum
        )
    );
}

#[test]
fn status_carrier_vector_rejects_byte_and_digest_length_mismatch() {
    let fixture = status_carrier_test_fixture();
    let mut selected = fixture.selected();
    selected.digests.pop();
    assert_eq!(
        bootstrap_status_carrier_vector_verdict(
            selected,
            &fixture.roster.admission_roots,
            ZERO_SHA256,
        ),
        BootstrapStatusCarrierVectorVerdict::Rejected(
            BootstrapStatusCarrierVectorRejectionCode::VectorLengthMismatch
        )
    );
}

#[test]
fn status_carrier_vector_rejects_digest_not_hashing_exact_bytes() {
    let fixture = status_carrier_test_fixture();
    let mut selected = fixture.selected();
    selected.digests[0] = ZERO_SHA256.to_owned();
    assert_eq!(
        bootstrap_status_carrier_vector_verdict(
            selected,
            &fixture.roster.admission_roots,
            ZERO_SHA256,
        ),
        BootstrapStatusCarrierVectorVerdict::Rejected(
            BootstrapStatusCarrierVectorRejectionCode::ElementDigestMismatch
        )
    );
}

#[test]
fn status_carrier_vector_rejects_payload_sha256_not_hashing_exact_bytes() {
    let mut fixture = status_carrier_test_fixture();
    fixture.frames[0].payload_sha256 = ZERO_SHA256.to_owned();
    assert_eq!(
        fixture.verdict(),
        BootstrapStatusCarrierVectorVerdict::Rejected(
            BootstrapStatusCarrierVectorRejectionCode::ElementDigestMismatch
        )
    );
}

#[test]
fn status_carrier_vector_rejects_another_frame_class_in_status_set() {
    let mut fixture = status_carrier_test_fixture();
    fixture.frames[0].frame_kind = "RosterRecord".to_owned();
    assert_eq!(
        fixture.verdict(),
        BootstrapStatusCarrierVectorVerdict::Rejected(
            BootstrapStatusCarrierVectorRejectionCode::FrameClassMismatch
        )
    );
}

#[test]
fn status_carrier_vector_rejects_schema_outside_four_catalog_routes() {
    let mut fixture = status_carrier_test_fixture();
    fixture.frames[0].schema_id = "chaos.bootstrap-challenge-acceptance-recipe/v2".to_owned();
    assert_eq!(
        fixture.verdict(),
        BootstrapStatusCarrierVectorVerdict::Rejected(
            BootstrapStatusCarrierVectorRejectionCode::SchemaRouteMismatch
        )
    );
}

#[test]
fn status_carrier_vector_rejects_missing_admission_root_signature() {
    let mut fixture = status_carrier_test_fixture();
    let frame = fixture.frame_mut(BootstrapStatusRecipeArm::TrustStatus);
    frame
        .payload
        .as_object_mut()
        .expect("status recipe object")
        .remove("admissionRootSignature");
    status_test_sync_frame_bytes(frame);
    assert_eq!(
        fixture.verdict(),
        BootstrapStatusCarrierVectorVerdict::Rejected(
            BootstrapStatusCarrierVectorRejectionCode::AdmissionRootSignatureMissing
        )
    );
}

status_arm_isolation_test!(
    status_carrier_trust_status_arm_rejects_invalid_admission_root_signature,
    TrustStatus
);
status_arm_isolation_test!(
    status_carrier_runner_enrollment_arm_rejects_invalid_admission_root_signature,
    RunnerEnrollment
);
status_arm_isolation_test!(
    status_carrier_host_witness_enrollment_arm_rejects_invalid_admission_root_signature,
    HostWitnessEnrollment
);
status_arm_isolation_test!(
    status_carrier_verifier_enrollment_arm_rejects_invalid_admission_root_signature,
    VerifierEnrollment
);

#[test]
fn status_carrier_per_arm_isolation_denominator_names_four_vectors() {
    const NAMED_VECTORS: [&str; 4] = [
        "status_carrier_trust_status_arm_rejects_invalid_admission_root_signature",
        "status_carrier_runner_enrollment_arm_rejects_invalid_admission_root_signature",
        "status_carrier_host_witness_enrollment_arm_rejects_invalid_admission_root_signature",
        "status_carrier_verifier_enrollment_arm_rejects_invalid_admission_root_signature",
    ];
    assert_eq!(NAMED_VECTORS.len(), BootstrapStatusRecipeArm::ALL.len());
    let source = audited_authority_source!("fn verify_bootstrap_status_carriers("; "../status_carriers.rs", "session_hello.rs");
    for vector in NAMED_VECTORS {
        assert!(
            source.contains(vector),
            "per-arm vector {vector} is not named"
        );
    }
}

#[test]
fn status_carrier_vector_rejects_zero_host_witness_enrollments() {
    let mut fixture = status_carrier_test_fixture();
    fixture.replace_first(
        BootstrapStatusRecipeArm::HostWitnessEnrollment,
        BootstrapStatusRecipeArm::RunnerEnrollment,
        EnrollmentRecipeTestSubjectKey::ed25519(92),
        StatusPopTestMutation::None,
    );
    assert_eq!(
        fixture.verdict(),
        BootstrapStatusCarrierVectorVerdict::Rejected(
            BootstrapStatusCarrierVectorRejectionCode::HostWitnessEnrollmentMissing
        )
    );
}

#[test]
fn status_carrier_vector_rejects_two_host_witness_enrollments() {
    let mut fixture = status_carrier_test_fixture();
    fixture.replace_first(
        BootstrapStatusRecipeArm::VerifierEnrollment,
        BootstrapStatusRecipeArm::HostWitnessEnrollment,
        EnrollmentRecipeTestSubjectKey::ed25519(93),
        StatusPopTestMutation::None,
    );
    assert_eq!(
        fixture.verdict(),
        BootstrapStatusCarrierVectorVerdict::Rejected(
            BootstrapStatusCarrierVectorRejectionCode::HostWitnessEnrollmentDuplicate
        )
    );
}

#[test]
fn status_carrier_vector_rejects_status_specific_cap_exceeded() {
    let mut fixture = status_carrier_test_fixture();
    let frame = &mut fixture.frames[0];
    frame.payload_bytes = vec![b'x'; MAX_BOOTSTRAP_STATUS_CARRIER_BYTES + 1];
    frame.payload_sha256 = digest(&frame.payload_bytes);
    assert_ne!(
        MAX_BOOTSTRAP_STATUS_CARRIER_BYTES,
        MAX_BOOTSTRAP_ROSTER_CARRIER_BYTES
    );
    assert_eq!(
        fixture.verdict(),
        BootstrapStatusCarrierVectorVerdict::Rejected(
            BootstrapStatusCarrierVectorRejectionCode::CapExceeded
        )
    );
}
