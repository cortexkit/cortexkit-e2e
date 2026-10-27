#[test]
fn runtime_observation_rejects_wrong_digest_with_valid_signature() {
    let mut fixture = runtime_observation_test_fixture();
    fixture.frames[0].payload["runtimeObservationSha256"] = "11".repeat(32).into();
    fixture.sign_frame(0);
    assert_runtime_observation_rejected(
        &fixture,
        BootstrapRuntimeObservationRejectionCode::RuntimeObservationDigestMismatch,
    );
}

#[test]
fn runtime_observation_runner_signature_arm_isolated_among_2() {
    let mut fixture = runtime_observation_test_fixture();
    fixture.frames[0].payload["hostWitnessSignature"]["signatureBase64"] =
        BASE64.encode([0_u8; 64]).into();
    fixture.sync_frame(0);
    assert_runtime_observation_rejected(
        &fixture,
        BootstrapRuntimeObservationRejectionCode::HostWitnessSignatureInvalid,
    );
}

#[test]
fn runtime_observation_sidecar_signature_arm_isolated_among_2() {
    let mut fixture = runtime_observation_test_fixture();
    fixture.frames[1].payload["hostWitnessSignature"]["signatureBase64"] =
        BASE64.encode([0_u8; 64]).into();
    fixture.sync_frame(1);
    assert_runtime_observation_rejected(
        &fixture,
        BootstrapRuntimeObservationRejectionCode::HostWitnessSignatureInvalid,
    );
}

#[test]
fn runtime_observation_signature_rejects_frame_nominated_unenrolled_key() {
    let mut fixture = runtime_observation_test_fixture();
    let alien_signing_key = test_signing_key(122);
    let alien_key = trusted_key("HostWitness", "alien-runtime-witness", &alien_signing_key);
    let preimage = runtime_observation_signature_preimage(
        &fixture.frames[0].payload,
        RuntimeObservationArm::Runner,
    )
    .expect("alien signature preimage");
    fixture.frames[0].payload["hostWitnessSignature"] = json!({
        "keyId": alien_key.key_id,
        "role": alien_key.role,
        "spkiDerBase64": BASE64.encode(&alien_key.spki_der),
        "spkiSha256": alien_key.spki_sha256,
        "algorithm": alien_key.algorithm,
        "signatureBase64": BASE64.encode(alien_signing_key.sign(&preimage).to_bytes()),
    });
    fixture.sync_frame(0);
    assert_runtime_observation_rejected(
        &fixture,
        BootstrapRuntimeObservationRejectionCode::HostWitnessKeyNotEnrolledOrWrongRole,
    );
}

#[test]
fn runtime_observation_digest_excludes_enclosing_signature_without_losing_signature_check() {
    let mut fixture = runtime_observation_test_fixture();
    let digest_before = fixture.frames[0].payload["runtimeObservationSha256"].clone();
    fixture.frames[0].payload["hostWitnessSignature"]["signatureBase64"] =
        BASE64.encode([1_u8; 64]).into();
    let digest_preimage = runtime_observation_value_without_fields(
        &fixture.frames[0].payload,
        &["runtimeObservationSha256", "hostWitnessSignature"],
        BootstrapRuntimeObservationRejectionCode::RuntimeObservationDigestMismatch,
        "runtime digest independence test",
    )
    .expect("digest preimage");
    assert_eq!(
        digest_before.as_str(),
        Some(
            domain_digest(RUNTIME_PROCESS_OBSERVATION_DIGEST_DOMAIN, &digest_preimage)
                .expect("digest independent of signature")
                .as_str()
        )
    );
    fixture.sync_frame(0);
    assert_runtime_observation_rejected(
        &fixture,
        BootstrapRuntimeObservationRejectionCode::HostWitnessSignatureInvalid,
    );
}

#[test]
fn runtime_observation_production_verifier_requires_verified_status_capability() {
    type RuntimeVerifier = for<'a> fn(
        &'a AccumulatedBootstrapEpochFrames,
        &'a VerifiedBootstrapStatusCarrierVectors,
    ) -> Result<
        VerifiedBootstrapRuntimeObservations,
        BootstrapRuntimeObservationRejection,
    >;
    let verifier: RuntimeVerifier = verify_bootstrap_runtime_observations;
    assert!(std::ptr::fn_addr_eq(
        verifier,
        verify_bootstrap_runtime_observations as RuntimeVerifier,
    ));
}

struct BootstrapBranchWitnessTestFixture {
    frames: Vec<AccumulatedBootstrapFrame>,
    status: VerifiedBootstrapStatusCarrierVectors,
    status_replay: VerifiedRunnerLedgerReplay,
    admission_replay: VerifiedAdmissionAuthorityReplay,
    roster: VerifiedBootstrapTrustRoster,
    runner_signing_key: SigningKey,
    host_witness_signing_key: SigningKey,
}

impl BootstrapBranchWitnessTestFixture {
    fn selected(&self) -> UnverifiedBootstrapBranchWitnesses<'_> {
        UnverifiedBootstrapBranchWitnesses {
            frames: self.frames.iter().collect(),
            payload_digests: self
                .frames
                .iter()
                .map(|frame| frame.payload_sha256.clone())
                .collect(),
        }
    }

    fn verdict(&self) -> BootstrapBranchWitnessVerdict {
        bootstrap_branch_witness_verdict(
            self.selected(),
            &self.status,
            &self.status_replay,
            &self.admission_replay,
            &self.roster,
        )
    }

    fn sync(&mut self) {
        let frame = &mut self.frames[0];
        frame.payload_bytes = canonical(&frame.payload);
        frame.payload_sha256 = digest(&frame.payload_bytes);
    }

    fn resign(&mut self) {
        let mut branch = self.frames[0].payload.clone();
        let digest_preimage = branch_value_without_fields(
            &branch,
            &["branchSha256", "runnerSignature", "hostWitnessSignature"],
            BootstrapBranchWitnessRejectionCode::BranchDigestMismatch,
            "test branch digest",
        )
        .expect("test branch digest preimage");
        branch["branchSha256"] = domain_digest(
            HOST_BOOTSTRAP_BRANCH_WITNESS_DIGEST_DOMAIN,
            &digest_preimage,
        )
        .expect("test branch digest")
        .into();
        branch["runnerSignature"] = branch_test_signature(
            &branch,
            &self.runner_signing_key,
            self.status
                .status_carriers
                .as_slice()
                .iter()
                .filter_map(|carrier| carrier.verified_projection.active_trusted_key.as_ref())
                .find(|key| key.role == "Runner")
                .expect("test Runner key"),
            HOST_BOOTSTRAP_BRANCH_WITNESS_RUNNER_SIGNATURE_DOMAIN,
            BootstrapBranchWitnessRejectionCode::RunnerSignatureInvalid,
        );
        branch["hostWitnessSignature"] = branch_test_signature(
            &branch,
            &self.host_witness_signing_key,
            self.status
                .status_carriers
                .as_slice()
                .iter()
                .filter_map(|carrier| carrier.verified_projection.active_trusted_key.as_ref())
                .find(|key| key.role == "HostWitness")
                .expect("test HostWitness key"),
            HOST_BOOTSTRAP_BRANCH_WITNESS_HOST_SIGNATURE_DOMAIN,
            BootstrapBranchWitnessRejectionCode::HostWitnessSignatureInvalid,
        );
        self.frames[0].payload = branch;
        self.sync();
    }

    fn verify(
        &self,
    ) -> Result<VerifiedBootstrapBranchWitness, BootstrapBranchWitnessRejection> {
        verify_bootstrap_branch_witnesses(
            self.selected(),
            &self.status,
            &self.status_replay,
            &self.admission_replay,
            &self.roster,
        )
    }
}

fn branch_test_sample() -> Value {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/chaos-wire/bootstrap-v2-schema/host-bootstrap-branch-witness.v2.valid.json"
    )))
    .expect("branch witness schema fixture parses")
}

fn branch_test_signature(
    branch: &Value,
    signing_key: &SigningKey,
    key: &TrustedBootstrapKey,
    domain: &str,
    code: BootstrapBranchWitnessRejectionCode,
) -> Value {
    let preimage = branch_signature_preimage(branch, domain, code)
        .expect("branch test signature preimage");
    json!({
        "keyId": key.key_id,
        "role": key.role,
        "spkiDerBase64": BASE64.encode(&key.spki_der),
        "spkiSha256": key.spki_sha256,
        "algorithm": key.algorithm,
        "signatureBase64": BASE64.encode(signing_key.sign(&preimage).to_bytes()),
    })
}

fn branch_test_durable_carrier(template: &Value, record_kind: &str, recipe: &Value) -> Value {
    let mut record = json!({
        "schemaVersion": "chaos.runner-durable-record/v2",
        "recordKind": record_kind,
        "signedRecipe": status_test_wrapper(
            recipe["schemaVersion"]
                .as_str()
                .expect("branch recipe schemaVersion"),
            recipe,
        ),
        "receipt": template["receipt"],
        "resultingHead": template["head"],
        "recordSha256": ZERO_SHA256,
    });
    let preimage = branch_value_without_fields(
        &record,
        &["recordSha256"],
        BootstrapBranchWitnessRejectionCode::EnrollmentStatusResolutionInvalid,
        "test runner durable record",
    )
    .expect("test runner record preimage");
    record["recordSha256"] = domain_digest(RUNNER_DURABLE_RECORD_DIGEST_DOMAIN, &preimage)
        .expect("test runner record digest")
        .into();
    record
}

fn branch_test_pointer(template: &Value, durable_carrier: &Value) -> Value {
    json!({
        "carrierSha256": digest(&canonical(durable_carrier)),
        "receipt": template["receipt"],
        "head": template["head"],
    })
}

fn branch_test_admission_alias(template: &Value, record_sha256: &str) -> Value {
    json!({
        "recordSha256": record_sha256,
        "receipt": template["receipt"],
        "head": template["head"],
        "position": template["position"],
    })
}

fn branch_test_finish_action(mut action: Value) -> Value {
    let preimage = branch_value_without_fields(
        &action,
        &["actionRecipeSha256"],
        BootstrapBranchWitnessRejectionCode::AdmissionRecordResolutionInvalid,
        "test branch action",
    )
    .expect("test branch action preimage");
    action["actionRecipeSha256"] =
        domain_digest(ADMISSION_CONTROL_ACTION_RECIPE_DIGEST_DOMAIN, &preimage)
            .expect("test branch action digest")
            .into();
    action
}
