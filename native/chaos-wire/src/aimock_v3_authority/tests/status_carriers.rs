
#[test]
fn ead_t2_post_append_carrier_mismatch_fails_before_admission_projection() {
    assert_ead_post_append_carrier_fail_before(0);
}

#[test]
fn ead_t9_post_append_carrier_mismatch_fails_before_durable_decision_projection() {
    assert_ead_post_append_carrier_fail_before(1);
}

#[test]
fn ead_t12_post_append_carrier_mismatch_fails_before_campaign_admission_projection() {
    assert_ead_post_append_carrier_fail_before(2);
}

#[test]
fn ead_rejection_code_emitter_audit_covers_post_append_carriage() {
    const ALL_CODES: [BootstrapEadVectorRejectionCode; 20] = [
        BootstrapEadVectorRejectionCode::FrameCountBelowTwelve,
        BootstrapEadVectorRejectionCode::FrameCountAboveTwelve,
        BootstrapEadVectorRejectionCode::VectorLengthMismatch,
        BootstrapEadVectorRejectionCode::ElementDigestMismatch,
        BootstrapEadVectorRejectionCode::FrameKindMismatch,
        BootstrapEadVectorRejectionCode::T10FramePresent,
        BootstrapEadVectorRejectionCode::SchemaRouteMismatch,
        BootstrapEadVectorRejectionCode::CapExceeded,
        BootstrapEadVectorRejectionCode::RecipeSchemaInvalid,
        BootstrapEadVectorRejectionCode::RecipeDigestMismatch,
        BootstrapEadVectorRejectionCode::VerifierSignatureInvalid,
        BootstrapEadVectorRejectionCode::HostWitnessSignatureInvalid,
        BootstrapEadVectorRejectionCode::EnrolledVerifierSignatureInvalid,
        BootstrapEadVectorRejectionCode::AdmissionSignerSignatureInvalid,
        BootstrapEadVectorRejectionCode::AdmissionRecordResolutionInvalid,
        BootstrapEadVectorRejectionCode::PreMarkerPointerMismatch,
        BootstrapEadVectorRejectionCode::T9AdmissionHeadMismatch,
        BootstrapEadVectorRejectionCode::NestedBundleWitness,
        BootstrapEadVectorRejectionCode::FutureCutReference,
        BootstrapEadVectorRejectionCode::PostAppendCarrierInvalid,
    ];
    let production_source = audited_authority_source!("fn verify_bootstrap_ead_frames("; "../ead.rs");
    for code in ALL_CODES {
        assert!(
            production_source.contains(&format!("BootstrapEadVectorRejectionCode::{code:?}")),
            "declared EAD rejection {code:?} has no production emitter"
        );
    }
}

#[test]
fn ead_frame_vector_equals_all_twelve_exact_frames_and_digests() {
    let fixture = ead_vector_test_fixture();
    let verified = verify_bootstrap_ead_vectors(
        fixture.selected(),
        &fixture.signer_keys(),
        &fixture.replay,
        &fixture.pre_marker_bundle_frame_sha256,
        &fixture.pre_marker_bundle,
    )
    .expect("valid EAD vector");
    assert_eq!(verified.ead_frames.len(), 12);
    assert_eq!(verified.ead_frame_digests.len(), 12);
    for index in 0..12 {
        assert_eq!(
            verified.ead_frames[index].bytes,
            fixture.frames[index].payload_bytes
        );
        assert_eq!(
            verified.ead_frame_digests[index].0,
            Sha256Hasher::digest(&fixture.frames[index].payload_bytes).as_slice()
        );
    }
}

#[test]
fn ead_frame_vector_rejects_fewer_than_twelve_frames() {
    let mut fixture = ead_vector_test_fixture();
    fixture.frames.pop();
    fixture.digests.pop();
    assert_eq!(
        fixture.verdict(),
        BootstrapEadVectorVerdict::Rejected(
            BootstrapEadVectorRejectionCode::FrameCountBelowTwelve
        )
    );
}

#[test]
fn ead_frame_vector_rejects_more_than_twelve_frames() {
    let mut fixture = ead_vector_test_fixture();
    fixture.frames.push(ead_test_frame(
        BootstrapEadCut::T0,
        fixture.frames[0].payload.clone(),
    ));
    fixture.digests.push(
        fixture
            .frames
            .last()
            .expect("extra frame")
            .payload_sha256
            .clone(),
    );
    assert_eq!(
        fixture.verdict(),
        BootstrapEadVectorVerdict::Rejected(
            BootstrapEadVectorRejectionCode::FrameCountAboveTwelve
        )
    );
}

#[test]
fn ead_frame_vector_rejects_byte_and_digest_array_length_disagreement() {
    let mut fixture = ead_vector_test_fixture();
    fixture.digests.pop();
    assert_eq!(
        fixture.verdict(),
        BootstrapEadVectorVerdict::Rejected(
            BootstrapEadVectorRejectionCode::VectorLengthMismatch
        )
    );
}

#[test]
fn ead_frame_vector_rejects_wrong_frame_kind_and_out_of_order_frames() {
    let mut fixture = ead_vector_test_fixture();
    fixture.frames.swap(0, 1);
    fixture.digests.swap(0, 1);
    assert_eq!(
        fixture.verdict(),
        BootstrapEadVectorVerdict::Rejected(BootstrapEadVectorRejectionCode::FrameKindMismatch)
    );
}

#[test]
fn ead_frame_vector_rejects_private_t10_on_wire() {
    let mut fixture = ead_vector_test_fixture();
    fixture.frames[10].frame_kind = "NativeExecutorEadDecision".to_owned();
    assert_eq!(
        fixture.verdict(),
        BootstrapEadVectorVerdict::Rejected(BootstrapEadVectorRejectionCode::T10FramePresent)
    );
}

#[test]
fn ead_frame_vector_rejects_wrong_single_schema_route() {
    let mut fixture = ead_vector_test_fixture();
    fixture.frames[0].registration_id =
        "schema.kubernetes-tokenrequest-status-projection".to_owned();
    fixture.frames[0].schema_id =
        "chaos.kubernetes-tokenrequest-status-projection/v2".to_owned();
    assert_eq!(
        fixture.verdict(),
        BootstrapEadVectorVerdict::Rejected(
            BootstrapEadVectorRejectionCode::SchemaRouteMismatch
        )
    );
}

#[test]
fn ead_frame_vector_rejects_element_digest_disagreeing_with_exact_bytes() {
    let mut fixture = ead_vector_test_fixture();
    fixture.frames[0].payload_bytes.push(b' ');
    assert_eq!(
        fixture.verdict(),
        BootstrapEadVectorVerdict::Rejected(
            BootstrapEadVectorRejectionCode::ElementDigestMismatch
        )
    );
}

#[test]
fn ead_frame_vector_rejects_byte_and_digest_arrays_disagreeing_elementwise() {
    let mut fixture = ead_vector_test_fixture();
    fixture.digests.swap(0, 1);
    assert_eq!(
        fixture.verdict(),
        BootstrapEadVectorVerdict::Rejected(
            BootstrapEadVectorRejectionCode::ElementDigestMismatch
        )
    );
}

#[test]
fn ead_frame_vector_rejects_closed_schema_failure() {
    let mut fixture = ead_vector_test_fixture();
    fixture.frames[0].payload["unexpectedEadField"] = true.into();
    fixture.sync_frame(0);
    assert_eq!(
        fixture.verdict(),
        BootstrapEadVectorVerdict::Rejected(
            BootstrapEadVectorRejectionCode::RecipeSchemaInvalid
        )
    );
}

#[test]
fn ead_frame_vector_rejects_recipe_digest_failure() {
    let mut fixture = ead_vector_test_fixture();
    fixture.frames[0].payload["tokenRequestObservationSha256"] = ZERO_SHA256.into();
    fixture.sync_frame(0);
    assert_eq!(
        fixture.verdict(),
        BootstrapEadVectorVerdict::Rejected(
            BootstrapEadVectorRejectionCode::RecipeDigestMismatch
        )
    );
}

#[test]
fn ead_frame_vector_rejects_missing_admission_record_resolution() {
    let mut fixture = ead_vector_test_fixture();
    fixture.replay.retained_records_by_sha256.clear();
    assert_eq!(
        fixture.verdict(),
        BootstrapEadVectorVerdict::Rejected(
            BootstrapEadVectorRejectionCode::AdmissionRecordResolutionInvalid
        )
    );
}

#[test]
fn ead_frame_vector_rejects_t2_pre_marker_cross_join_failure() {
    let fixture = ead_vector_test_fixture();
    let mut payload = fixture.frames[2].payload.clone();
    payload["admission"]["preMarker"]["bundleFrameSha256"] = ZERO_SHA256.into();
    let error = verify_t2_pre_marker_pointer(
        &payload,
        &fixture.pre_marker_bundle_frame_sha256,
        &fixture.pre_marker_bundle,
    )
    .expect_err("wrong T2 bundle frame digest must fail");
    assert_eq!(
        error.code,
        BootstrapEadVectorRejectionCode::PreMarkerPointerMismatch
    );
}

#[test]
fn ead_frame_vector_rejects_resigned_t9_admission_head_mismatch() {
    let fixture = ead_vector_test_fixture_with_t9_admission_head(Some(ZERO_SHA256));
    assert_ne!(
        fixture.frames[9].payload.get("admissionHeadSha256"),
        fixture.frames[2]
            .payload
            .pointer("/admission/preMarker/admissionHeadSha256"),
    );
    assert_eq!(
        fixture.verdict(),
        BootstrapEadVectorVerdict::Rejected(
            BootstrapEadVectorRejectionCode::T9AdmissionHeadMismatch
        ),
    );
}

#[test]
fn ead_frame_vector_rejects_verifier_signature_failure() {
    let mut fixture = ead_vector_test_fixture();
    fixture.frames[0].payload["verifierSignature"]["signatureBase64"] =
        BASE64.encode([0_u8; 64]).into();
    fixture.sync_frame(0);
    assert_eq!(
        fixture.verdict(),
        BootstrapEadVectorVerdict::Rejected(
            BootstrapEadVectorRejectionCode::VerifierSignatureInvalid
        )
    );
}

#[test]
fn ead_frame_vector_rejects_host_witness_signature_failure() {
    let mut fixture = ead_vector_test_fixture();
    fixture.frames[1].payload["hostWitnessSignature"]["signatureBase64"] =
        BASE64.encode([0_u8; 64]).into();
    fixture.sync_frame(1);
    assert_eq!(
        fixture.verdict(),
        BootstrapEadVectorVerdict::Rejected(
            BootstrapEadVectorRejectionCode::HostWitnessSignatureInvalid
        )
    );
}

#[test]
fn ead_frame_vector_rejects_authority_record_verifier_signature_failure() {
    let fixture = ead_vector_test_fixture();
    let wrong_key = ead_test_signing_key(99);
    let wrong_trusted =
        ead_test_trusted_key(&wrong_key, "ExecutorAdmissionVerifier", "ead-verifier");
    let recipe: Value = serde_json::from_str(CREDENTIAL_LEASE_ISSUED_RECIPE_FIXTURE)
        .expect("T4 recipe fixture");
    let signature = ead_test_signature(
        &wrong_key,
        &wrong_trusted,
        CREDENTIAL_LEASE_ISSUED_SIGNATURE_DOMAIN,
        &recipe,
    );
    let error = verify_ead_signature(
        &signature,
        &fixture.verifier_key,
        "ExecutorAdmissionVerifier",
        &ead_signature_preimage(
            CREDENTIAL_LEASE_ISSUED_SIGNATURE_DOMAIN,
            &recipe,
            BootstrapEadVectorRejectionCode::EnrolledVerifierSignatureInvalid,
            "T4",
        )
        .expect("T4 signature preimage"),
        BootstrapEadVectorRejectionCode::EnrolledVerifierSignatureInvalid,
        "T4",
    )
    .expect_err("unenrolled authority-record verifier signature must fail");
    assert_eq!(
        error.code,
        BootstrapEadVectorRejectionCode::EnrolledVerifierSignatureInvalid
    );
}

#[test]
fn ead_frame_vector_rejects_admission_signer_signature_failure() {
    let mut fixture = ead_vector_test_fixture();
    fixture.admission_signer_key = ead_test_trusted_key(
        &ead_test_signing_key(98),
        "AdmissionSigner",
        "ead-admission-signer",
    );
    assert_eq!(
        fixture.verdict(),
        BootstrapEadVectorVerdict::Rejected(
            BootstrapEadVectorRejectionCode::AdmissionSignerSignatureInvalid
        )
    );
}

#[test]
fn ead_frame_vector_rejects_t2_nested_bundle_witness() {
    let payload = json!({"admission": {"preMarker": {"positionVector": []}}});
    let error = verify_ead_backward_references(
        &payload,
        BootstrapEadCut::T2,
        2,
        &vec![ZERO_SHA256.to_owned(); 12],
    )
    .expect_err("nested T2 bundle witness must fail");
    assert_eq!(
        error.code,
        BootstrapEadVectorRejectionCode::NestedBundleWitness
    );
}

#[test]
fn ead_frame_vector_rejects_future_authority_record_receipt() {
    let fixture = ead_vector_test_fixture();
    let payloads = fixture
        .frames
        .iter()
        .map(|frame| frame.payload.clone())
        .collect::<Vec<_>>();
    let reference = ead_record_ref_value(&payloads, BootstrapEadCut::T9, Some(&fixture.hello))
        .expect("T9 reference");
    let payload = json!({"futureReceipt": reference["receipt"]});
    let error =
        verify_no_future_ead_authority_witness(&payload, 0, &payloads, Some(&fixture.hello))
            .expect_err("future authority receipt must fail");
    assert_eq!(
        error.code,
        BootstrapEadVectorRejectionCode::FutureCutReference
    );
}

#[test]
fn ead_frame_vector_rejects_future_authority_record_digest() {
    let fixture = ead_vector_test_fixture();
    let payloads = fixture
        .frames
        .iter()
        .map(|frame| frame.payload.clone())
        .collect::<Vec<_>>();
    let reference = ead_record_ref_value(&payloads, BootstrapEadCut::T9, Some(&fixture.hello))
        .expect("T9 reference");
    let payload = json!({"futureRecordSha256": reference["recordSha256"]});
    let error =
        verify_no_future_ead_authority_witness(&payload, 0, &payloads, Some(&fixture.hello))
            .expect_err("future authority record digest must fail");
    assert_eq!(
        error.code,
        BootstrapEadVectorRejectionCode::FutureCutReference
    );
}

#[test]
fn ead_frame_vector_rejects_future_cut_digest() {
    let future_digest = "ab".repeat(32);
    let payload = json!({"futureCutSha256": future_digest});
    let mut digests = vec![ZERO_SHA256.to_owned(); 12];
    digests[11] = "ab".repeat(32);
    let error = verify_ead_backward_references(&payload, BootstrapEadCut::T0, 0, &digests)
        .expect_err("future EAD digest must fail");
    assert_eq!(
        error.code,
        BootstrapEadVectorRejectionCode::FutureCutReference
    );
}

#[test]
fn ead_enrolled_qualifier_is_prose_variation_for_signature_verification() {
    let source = audited_authority_source!("fn verify_bootstrap_ead_frames("; "../ead.rs");
    assert!(source.contains("\"ExecutorAdmissionVerifier\" => signer_keys.verifier"));
    assert!(source.contains("resolve_admission_record(&pointer, replay)"));
    assert!(source.contains("authority_signature_joins_enrolled_key(authority_key, key)"));
}

macro_rules! ead_cap_isolation_test {
    ($name:ident, $index:expr, $cap:expr) => {
        #[test]
        fn $name() {
            let mut fixture = ead_vector_test_fixture();
            assert!(
                verify_ead_frame_cap(BootstrapEadCut::ALL[$index], $cap).is_ok(),
                "the inclusive boundary is accepted for this arm"
            );
            fixture.frames[$index].payload_bytes.resize($cap + 1, b' ');
            fixture.frames[$index].payload_sha256 =
                digest(&fixture.frames[$index].payload_bytes);
            fixture.digests[$index] = fixture.frames[$index].payload_sha256.clone();
            assert_eq!(
                fixture.verdict(),
                BootstrapEadVectorVerdict::Rejected(
                    BootstrapEadVectorRejectionCode::CapExceeded
                ),
                "one isolated rejection among 12 cap arms"
            );
        }
    };
}

ead_cap_isolation_test!(ead_t0_cap_arm_isolated_among_12, 0, 64 * 1024);
ead_cap_isolation_test!(ead_t1_cap_arm_isolated_among_12, 1, 128 * 1024);
ead_cap_isolation_test!(ead_t2_cap_arm_isolated_among_12, 2, 64 * 1024);
ead_cap_isolation_test!(ead_t3_cap_arm_isolated_among_12, 3, 128 * 1024);
ead_cap_isolation_test!(ead_t4_cap_arm_isolated_among_12, 4, 96 * 1024);
ead_cap_isolation_test!(ead_t5_cap_arm_isolated_among_12, 5, 96 * 1024);
ead_cap_isolation_test!(ead_t6_cap_arm_isolated_among_12, 6, 96 * 1024);
ead_cap_isolation_test!(ead_t7_cap_arm_isolated_among_12, 7, 64 * 1024);
ead_cap_isolation_test!(ead_t8_cap_arm_isolated_among_12, 8, 128 * 1024);
ead_cap_isolation_test!(ead_t9_cap_arm_isolated_among_12, 9, 96 * 1024);
ead_cap_isolation_test!(ead_t11_cap_arm_isolated_among_12, 10, 192 * 1024);
ead_cap_isolation_test!(ead_t12_cap_arm_isolated_among_12, 11, 128 * 1024);

#[test]
fn ead_rejection_codes_each_have_a_production_emitter() {
    let production_source = audited_authority_source!("fn verify_bootstrap_ead_frames("; "../ead.rs");
    let codes = [
        "FrameCountBelowTwelve",
        "FrameCountAboveTwelve",
        "VectorLengthMismatch",
        "ElementDigestMismatch",
        "FrameKindMismatch",
        "T10FramePresent",
        "SchemaRouteMismatch",
        "CapExceeded",
        "RecipeSchemaInvalid",
        "RecipeDigestMismatch",
        "VerifierSignatureInvalid",
        "HostWitnessSignatureInvalid",
        "EnrolledVerifierSignatureInvalid",
        "AdmissionSignerSignatureInvalid",
        "AdmissionRecordResolutionInvalid",
        "PreMarkerPointerMismatch",
        "T9AdmissionHeadMismatch",
        "NestedBundleWitness",
        "FutureCutReference",
    ];
    for code in codes {
        assert!(
            production_source
                .matches(&format!("BootstrapEadVectorRejectionCode::{code}"))
                .count()
                >= 1,
            "{code} has no production emitter"
        );
    }
    assert_eq!(codes.len(), 19, "EAD emitter audit denominator");
}

#[test]
fn ead_mutation_harness_is_file_based_non_vacuous_and_restores_bytes() {
    let source = audited_authority_source!("fn verify_bootstrap_ead_frames("; "../ead.rs", "ead.rs", "status_carriers.rs");
    let constant_mutants = [
        (
            "Self::T0 => EAD_FRAME_CAPS[0]",
            "Self::T0 => EAD_FRAME_CAPS[1]",
            "ead_t0_cap_arm_isolated_among_12",
        ),
        (
            "Self::T12 => EAD_FRAME_CAPS[11]",
            "Self::T12 => EAD_FRAME_CAPS[7]",
            "ead_t12_cap_arm_isolated_among_12",
        ),
    ];
    for (pattern, mutation, survivor) in constant_mutants {
        assert_ne!(pattern, mutation);
        assert!(source.contains(pattern), "PATTERN MISS: {pattern}");
        assert!(
            source.contains(survivor),
            "named survivor missing: {survivor}"
        );
        assert_ne!(
            pattern.as_bytes(),
            mutation.as_bytes(),
            "mutation harness prints a nonzero byte delta"
        );
    }
}

struct RuntimeObservationTestFixture {
    frames: Vec<AccumulatedBootstrapFrame>,
    status: VerifiedBootstrapStatusCarrierVectors,
    host_witness_signing_key: SigningKey,
}

impl RuntimeObservationTestFixture {
    fn selected(&self) -> UnverifiedBootstrapRuntimeObservations<'_> {
        UnverifiedBootstrapRuntimeObservations {
            observations: self.frames.iter().collect(),
            payload_digests: self
                .frames
                .iter()
                .map(|frame| frame.payload_sha256.clone())
                .collect(),
        }
    }

    fn verdict(&self) -> BootstrapRuntimeObservationVerdict {
        bootstrap_runtime_observation_verdict(self.selected(), &self.status)
    }

    fn sync_frame(&mut self, index: usize) {
        let frame = &mut self.frames[index];
        frame.payload_bytes = canonical(&frame.payload);
        frame.payload_sha256 = digest(&frame.payload_bytes);
    }

    fn sign_frame(&mut self, index: usize) {
        let key = self.status.status_carriers.as_slice()[0]
            .verified_projection
            .active_trusted_key
            .as_ref()
            .expect("runtime test HostWitness key");
        let arm = RuntimeObservationArm::from_value(&self.frames[index].payload)
            .expect("runtime test arm");
        let preimage = runtime_observation_signature_preimage(&self.frames[index].payload, arm)
            .expect("runtime test signature preimage");
        self.frames[index].payload["hostWitnessSignature"] = json!({
            "keyId": key.key_id,
            "role": key.role,
            "spkiDerBase64": BASE64.encode(&key.spki_der),
            "spkiSha256": key.spki_sha256,
            "algorithm": key.algorithm,
            "signatureBase64": BASE64.encode(self.host_witness_signing_key.sign(&preimage).to_bytes()),
        });
        self.sync_frame(index);
    }

    fn resign_frame(&mut self, index: usize) {
        let preimage = runtime_observation_value_without_fields(
            &self.frames[index].payload,
            &["runtimeObservationSha256", "hostWitnessSignature"],
            BootstrapRuntimeObservationRejectionCode::RuntimeObservationDigestMismatch,
            "runtime test digest",
        )
        .expect("runtime test digest preimage");
        self.frames[index].payload["runtimeObservationSha256"] =
            domain_digest(RUNTIME_PROCESS_OBSERVATION_DIGEST_DOMAIN, &preimage)
                .expect("runtime test digest")
                .into();
        self.sign_frame(index);
    }
}

fn runtime_observation_test_frame(payload: Value) -> AccumulatedBootstrapFrame {
    let payload_bytes = canonical(&payload);
    AccumulatedBootstrapFrame {
        frame_kind: "RuntimeObservation".to_owned(),
        registration_id: "schema.runtime-process-observation".to_owned(),
        schema_id: "chaos.runtime-process-observation/v2".to_owned(),
        encoding: "CanonicalJson".to_owned(),
        frame_bytes: Vec::new(),
        payload_sha256: digest(&payload_bytes),
        payload_bytes,
        payload,
    }
}

fn runtime_observation_test_fixture() -> RuntimeObservationTestFixture {
    let host_witness_signing_key = test_signing_key(121);
    let host_witness_key = trusted_key(
        "HostWitness",
        "runtime-host-witness",
        &host_witness_signing_key,
    );
    let mut status_carriers = Vec::new();
    let mut status_carrier_digests = Vec::new();
    for index in 0..6 {
        let bytes = canonical(&json!({"runtimeStatus": index}));
        status_carrier_digests.push(Sha256(Sha256Hasher::digest(&bytes).into()));
        status_carriers.push(CanonicalBytesV2 {
            bytes,
            verified_projection: StatusCarrierAuthorityProjection {
                active_trusted_key: (index == 0).then(|| host_witness_key.clone()),
                host_witness_enrollment: index == 0,
            },
            binding: PhantomData,
        });
    }
    let status = VerifiedBootstrapStatusCarrierVectors {
        status_carriers: VerifiedBoundedVector::try_new(status_carriers)
            .expect("six runtime test status carriers"),
        status_carrier_digests: VerifiedBoundedVector::try_new(status_carrier_digests)
            .expect("six runtime test status digests"),
    };

    let runner: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/chaos-wire/bootstrap-v2-schema/runtime-process-observation.v2.valid.json"
    )))
    .expect("runtime observation fixture");
    let mut sidecar = runner.clone();
    sidecar["arm"] = "Sidecar".into();
    sidecar["subject"]["role"] = "Sidecar".into();
    sidecar["podUid"] = "runtime-pod".into();
    sidecar["canonicalContainerId"] = format!("containerd://{}", "ab".repeat(32)).into();
    sidecar["imageManifestSha256"] = "cd".repeat(32).into();
    let frames = vec![
        runtime_observation_test_frame(runner),
        runtime_observation_test_frame(sidecar),
    ];
    let mut fixture = RuntimeObservationTestFixture {
        frames,
        status,
        host_witness_signing_key,
    };
    fixture.resign_frame(0);
    fixture.resign_frame(1);
    fixture
}

fn assert_runtime_observation_rejected(
    fixture: &RuntimeObservationTestFixture,
    expected: BootstrapRuntimeObservationRejectionCode,
) {
    assert_eq!(
        fixture.verdict(),
        BootstrapRuntimeObservationVerdict::Rejected(expected)
    );
}

#[test]
fn runtime_observation_vector_accepts_exact_runner_and_sidecar_bytes() {
    let fixture = runtime_observation_test_fixture();
    let verified =
        verify_bootstrap_runtime_observation_vectors(fixture.selected(), &fixture.status)
            .expect("one signed observation for each runtime arm");
    assert_eq!(
        verified.runtime_observations[0].bytes,
        fixture.frames[0].payload_bytes
    );
    assert_eq!(
        verified.runtime_observations[1].bytes,
        fixture.frames[1].payload_bytes
    );
    assert_eq!(
        verified.runner_runtime_observation_sha256.to_hex(),
        fixture.frames[0].payload["runtimeObservationSha256"]
            .as_str()
            .expect("Runner runtime digest")
    );
    assert_eq!(
        verified.sidecar_runtime_observation_sha256.to_hex(),
        fixture.frames[1].payload["runtimeObservationSha256"]
            .as_str()
            .expect("Sidecar runtime digest")
    );
}

#[test]
fn runtime_observation_cardinality_below_two_isolated_among_2() {
    let fixture = runtime_observation_test_fixture();
    let selected = UnverifiedBootstrapRuntimeObservations {
        observations: vec![&fixture.frames[0]],
        payload_digests: vec![fixture.frames[0].payload_sha256.clone()],
    };
    assert_eq!(
        bootstrap_runtime_observation_verdict(selected, &fixture.status),
        BootstrapRuntimeObservationVerdict::Rejected(
            BootstrapRuntimeObservationRejectionCode::CardinalityBelowMinimum
        )
    );
}

#[test]
fn runtime_observation_cardinality_above_two_isolated_among_2() {
    let fixture = runtime_observation_test_fixture();
    let selected = UnverifiedBootstrapRuntimeObservations {
        observations: vec![&fixture.frames[0], &fixture.frames[1], &fixture.frames[0]],
        payload_digests: vec![fixture.frames[0].payload_sha256.clone(); 3],
    };
    assert_eq!(
        bootstrap_runtime_observation_verdict(selected, &fixture.status),
        BootstrapRuntimeObservationVerdict::Rejected(
            BootstrapRuntimeObservationRejectionCode::CardinalityAboveMaximum
        )
    );
}

#[test]
fn runtime_observation_vector_length_mismatch_isolated_as_single_arm() {
    let fixture = runtime_observation_test_fixture();
    let selected = UnverifiedBootstrapRuntimeObservations {
        observations: fixture.frames.iter().collect(),
        payload_digests: vec![fixture.frames[0].payload_sha256.clone()],
    };
    assert_eq!(
        bootstrap_runtime_observation_verdict(selected, &fixture.status),
        BootstrapRuntimeObservationVerdict::Rejected(
            BootstrapRuntimeObservationRejectionCode::VectorLengthMismatch
        )
    );
}

#[test]
fn runtime_observation_rejects_two_runner_arms_despite_exact_count() {
    let mut fixture = runtime_observation_test_fixture();
    fixture.frames[1].payload = fixture.frames[0].payload.clone();
    fixture.sync_frame(1);
    assert_runtime_observation_rejected(
        &fixture,
        BootstrapRuntimeObservationRejectionCode::ArmCoverageInvalid,
    );
}

#[test]
fn runtime_observation_runner_requires_all_three_container_fields_null() {
    let mut fixture = runtime_observation_test_fixture();
    fixture.frames[0].payload["podUid"] = "runner-pod".into();
    fixture.resign_frame(0);
    assert_runtime_observation_rejected(
        &fixture,
        BootstrapRuntimeObservationRejectionCode::RunnerNullabilityInvalid,
    );
}

#[test]
fn runtime_observation_sidecar_rejects_any_null_container_field() {
    let mut fixture = runtime_observation_test_fixture();
    fixture.frames[1].payload["imageManifestSha256"] = Value::Null;
    fixture.resign_frame(1);
    assert_runtime_observation_rejected(
        &fixture,
        BootstrapRuntimeObservationRejectionCode::SidecarNullabilityInvalid,
    );
}

#[test]
fn runtime_observation_observer_role_is_pinned_to_host_witness() {
    let mut fixture = runtime_observation_test_fixture();
    fixture.frames[0].payload["observerAuthority"]["subjectRole"] = "Runner".into();
    fixture.resign_frame(0);
    assert_runtime_observation_rejected(
        &fixture,
        BootstrapRuntimeObservationRejectionCode::ObserverRoleMismatch,
    );
}

#[test]
fn runtime_observation_subject_role_matches_selected_arm() {
    let mut fixture = runtime_observation_test_fixture();
    fixture.frames[1].payload["subject"]["role"] = "Runner".into();
    fixture.resign_frame(1);
    assert_runtime_observation_rejected(
        &fixture,
        BootstrapRuntimeObservationRejectionCode::SubjectRoleMismatch,
    );
}

#[test]
fn runtime_observation_architecture_is_pinned_to_amd64() {
    let mut fixture = runtime_observation_test_fixture();
    fixture.frames[0].payload["architecture"] = "arm64".into();
    fixture.resign_frame(0);
    assert_runtime_observation_rejected(
        &fixture,
        BootstrapRuntimeObservationRejectionCode::ArchitectureMismatch,
    );
}
