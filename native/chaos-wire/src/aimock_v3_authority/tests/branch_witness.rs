
fn branch_test_action_signature(
    action: &Value,
    admission_signer: &SigningKey,
    admission_root: &VerifiedBootstrapControlRoot,
) -> Value {
    status_test_signature(
        admission_signer,
        &admission_root.key,
        "cortexkit-chaos-admission-control-action-recipe/v2",
        action,
    )
}

fn branch_test_admission_record(
    kind: &str,
    action: &Value,
    template: &Value,
    admission_signer: &SigningKey,
    admission_root: &VerifiedBootstrapControlRoot,
) -> (Value, Value) {
    let signed_frame = json!({
        "schemaVersion": "chaos.admission-authority-signed-frame/v2",
        "recordKind": kind,
        "signedRecipe": status_test_wrapper(
            "chaos.admission-control-action-recipe/v2",
            action,
        ),
        "signatures": [branch_test_action_signature(
            action,
            admission_signer,
            admission_root,
        )],
    });
    let mut record = json!({
        "schemaVersion": "chaos.admission-authority-record/v2",
        "recordKind": kind,
        "signedFrame": status_test_wrapper(
            "chaos.admission-authority-signed-frame/v2",
            &signed_frame,
        ),
        "receipt": template["receipt"],
        "resultingHead": template["head"],
        "recordSha256": ZERO_SHA256,
    });
    let preimage = branch_value_without_fields(
        &record,
        &["recordSha256"],
        BootstrapBranchWitnessRejectionCode::AdmissionRecordResolutionInvalid,
        "test admission record",
    )
    .expect("test admission record preimage");
    let record_sha256 = domain_digest(ADMISSION_AUTHORITY_RECORD_DIGEST_DOMAIN, &preimage)
        .expect("test admission record digest");
    record["recordSha256"] = record_sha256.clone().into();
    let mut reference = branch_test_admission_alias(template, &record_sha256);
    reference["record"] = status_test_wrapper("chaos.admission-authority-record/v2", &record);
    (record, reference)
}

fn branch_test_replay_carrier(
    replay: &mut VerifiedRunnerLedgerReplay,
    pointer: &Value,
    carrier: &Value,
) {
    replay
        .retained_carriers_by_sha256
        .entry(
            pointer["carrierSha256"]
                .as_str()
                .expect("test carrier digest")
                .to_owned(),
        )
        .or_default()
        .push(RetainedRunnerCarrier {
            carrier_bytes: canonical(carrier),
            receipt: RunnerLedgerReceiptV2(pointer["receipt"].clone()),
            head: RunnerLedgerHeadV2(pointer["head"].clone()),
        });
}

fn branch_test_replay_admission(
    replay: &mut VerifiedAdmissionAuthorityReplay,
    reference: &Value,
    record: &Value,
) {
    replay
        .retained_records_by_sha256
        .entry(
            reference["recordSha256"]
                .as_str()
                .expect("test record digest")
                .to_owned(),
        )
        .or_default()
        .push(RetainedAdmissionAuthorityRecord {
            record_bytes: canonical(record),
            receipt: reference["receipt"].clone(),
            head: reference["head"].clone(),
            position: reference["position"].clone(),
        });
}

fn branch_test_status_capability(
    carriers: Vec<Value>,
    runner_key: &TrustedBootstrapKey,
    host_witness_key: &TrustedBootstrapKey,
) -> VerifiedBootstrapStatusCarrierVectors {
    let mut carrier_values = carriers;
    while carrier_values.len() < 6 {
        carrier_values.push(json!({"padding": carrier_values.len()}));
    }
    let mut digests = Vec::new();
    let carriers = carrier_values
        .into_iter()
        .enumerate()
        .map(|(index, value)| {
            let bytes = canonical(&value);
            digests.push(Sha256(Sha256Hasher::digest(&bytes).into()));
            CanonicalBytesV2 {
                bytes,
                verified_projection: StatusCarrierAuthorityProjection {
                    active_trusted_key: match index {
                        0 => Some(runner_key.clone()),
                        1 => Some(host_witness_key.clone()),
                        _ => None,
                    },
                    host_witness_enrollment: index == 1,
                },
                binding: PhantomData,
            }
        })
        .collect();
    VerifiedBootstrapStatusCarrierVectors {
        status_carriers: VerifiedBoundedVector::try_new(carriers)
            .expect("branch fixture has at least six status carriers"),
        status_carrier_digests: VerifiedBoundedVector::try_new(digests)
            .expect("branch fixture has at least six status digests"),
    }
}

fn branch_test_roster(
    admission_signer: &SigningKey,
) -> (VerifiedBootstrapTrustRoster, VerifiedBootstrapControlRoot) {
    let admission_root = hello_test_control_root(trusted_key(
        "AdmissionSigner",
        "branch-admission-signer",
        admission_signer,
    ));
    let campaign_ca = hello_test_control_root(trusted_key(
        "CampaignCa",
        "branch-campaign-ca",
        &test_signing_key(203),
    ));
    (
        VerifiedBootstrapTrustRoster {
            roster_version: 1,
            active_marker_digest: "31".repeat(32),
            roster_sha256: "32".repeat(32),
            campaign_ca,
            admission_signer: admission_root.clone(),
            admission_roots: vec![admission_root.clone()],
            controller: hello_test_control_root(trusted_key(
                "Controller",
                "branch-controller",
                &test_signing_key(204),
            )),
            carrier_sha256: "33".repeat(32),
        },
        admission_root,
    )
}

fn branch_test_empty_status_replay() -> VerifiedRunnerLedgerReplay {
    VerifiedRunnerLedgerReplay {
        current_head: Value::Null,
        first_accepted_challenges: BTreeMap::new(),
        retained_carriers_by_sha256: BTreeMap::new(),
    }
}

fn branch_test_empty_admission_replay() -> VerifiedAdmissionAuthorityReplay {
    VerifiedAdmissionAuthorityReplay {
        current_receipt: Value::Null,
        current_head: Value::Null,
        latest_fence_term: 0,
        retained_records_by_sha256: BTreeMap::new(),
    }
}

fn branch_test_enrollment(
    schema_version: &str,
    campaign: &Value,
    subject: &Value,
    subject_key: &Value,
    enrollment_id: &str,
    activation_reference: &Value,
) -> Value {
    json!({
        "schemaVersion": schema_version,
        "campaign": campaign,
        "subject": subject,
        "subjectKey": subject_key,
        "enrollmentId": enrollment_id,
        "activationAuthority": activation_reference,
    })
}

fn branch_test_active_status(
    campaign: &Value,
    subject: &Value,
    subject_key: &Value,
    enrollment_id: &str,
    enrollment_pointer: &Value,
    activation_reference: &Value,
    first_active: bool,
) -> Value {
    json!({
        "schemaVersion": "chaos.bootstrap-trust-status-recipe/v2",
        "campaign": campaign,
        "subject": subject,
        "subjectKey": subject_key,
        "enrollmentId": enrollment_id,
        "statusKind": "Active",
        "priorStatusCarrierSha256": if first_active {
            Value::Null
        } else {
            Value::String("34".repeat(32))
        },
        "observedPriorStatusReceipt": if first_active {
            Value::Null
        } else {
            json!({"prior": true})
        },
        "activationEnrollment": enrollment_pointer,
        "activationAuthority": activation_reference,
    })
}

fn bootstrap_branch_witness_genesis_fixture() -> BootstrapBranchWitnessTestFixture {
    let runner_signing_key = test_signing_key(191);
    let host_witness_signing_key = test_signing_key(192);
    let admission_signer = test_signing_key(193);
    let runner_key = trusted_key("Runner", "branch-runner", &runner_signing_key);
    let host_witness_key = trusted_key(
        "HostWitness",
        "branch-host-witness",
        &host_witness_signing_key,
    );
    let (roster, admission_root) = branch_test_roster(&admission_signer);
    let mut branch = branch_test_sample();
    let subject = branch["subjectAuthority"]["subject"].clone();
    let subject_key = json!({
        "role": "Runner",
        "keyId": runner_key.key_id,
        "spkiDerBase64": BASE64.encode(&runner_key.spki_der),
        "spkiSha256": runner_key.spki_sha256,
        "algorithm": runner_key.algorithm,
    });
    let mut campaign = status_test_sample("status")["campaign"].clone();
    campaign["campaignId"] = "branch-genesis".into();
    let enrollment_id = "41".repeat(32);
    let mut action = status_test_sample("action");
    action["campaign"] = campaign.clone();
    action["subjectAfter"] = subject.clone();
    action["subjectKeyAfter"] = subject_key.clone();
    action["enrollmentIdAfter"] = enrollment_id.clone().into();
    let action = branch_test_finish_action(action);
    let admission_template = branch["activationAuthority"].clone();
    let (record, full_reference) = branch_test_admission_record(
        "EnrollmentActivated",
        &action,
        &admission_template,
        &admission_signer,
        &admission_root,
    );
    let activation_pointer = branch_test_admission_alias(
        &admission_template,
        full_reference["recordSha256"]
            .as_str()
            .expect("activation digest"),
    );
    let enrollment = branch_test_enrollment(
        "chaos.bootstrap-runner-enrollment-recipe/v2",
        &campaign,
        &subject,
        &subject_key,
        &enrollment_id,
        &full_reference,
    );
    let pointer_template = branch["subjectAuthority"]["enrollment"].clone();
    let enrollment_record =
        branch_test_durable_carrier(&pointer_template, "RunnerEnrollment", &enrollment);
    let enrollment_pointer = branch_test_pointer(&pointer_template, &enrollment_record);
    let active_status = branch_test_active_status(
        &campaign,
        &subject,
        &subject_key,
        &enrollment_id,
        &enrollment_pointer,
        &activation_pointer,
        true,
    );
    let status_record =
        branch_test_durable_carrier(&pointer_template, "TrustStatus", &active_status);
    let status_pointer = branch_test_pointer(&pointer_template, &status_record);
    branch["subjectAuthority"] = json!({
        "subjectRole": "Runner",
        "subject": subject,
        "subjectKey": subject_key,
        "enrollment": enrollment_pointer,
        "status": status_pointer,
    });
    branch["activationAuthority"] = activation_pointer;
    let status = branch_test_status_capability(
        vec![enrollment.clone(), active_status.clone()],
        &runner_key,
        &host_witness_key,
    );
    let mut status_replay = branch_test_empty_status_replay();
    branch_test_replay_carrier(
        &mut status_replay,
        &branch["subjectAuthority"]["enrollment"],
        &enrollment_record,
    );
    branch_test_replay_carrier(
        &mut status_replay,
        &branch["subjectAuthority"]["status"],
        &status_record,
    );
    let mut admission_replay = branch_test_empty_admission_replay();
    branch_test_replay_admission(&mut admission_replay, &full_reference, &record);
    let payload_bytes = canonical(&branch);
    let frame = AccumulatedBootstrapFrame {
        frame_kind: "HostBootstrapBranchWitness".to_owned(),
        registration_id: "schema.host-bootstrap-branch-witness".to_owned(),
        schema_id: "chaos.host-bootstrap-branch-witness/v2".to_owned(),
        encoding: "CanonicalJson".to_owned(),
        frame_bytes: Vec::new(),
        payload_sha256: digest(&payload_bytes),
        payload_bytes,
        payload: branch,
    };
    let mut fixture = BootstrapBranchWitnessTestFixture {
        frames: vec![frame],
        status,
        status_replay,
        admission_replay,
        roster,
        runner_signing_key,
        host_witness_signing_key,
    };
    fixture.resign();
    fixture
}

fn bootstrap_branch_witness_supersession_fixture() -> BootstrapBranchWitnessTestFixture {
    let runner_signing_key = test_signing_key(194);
    let host_witness_signing_key = test_signing_key(195);
    let admission_signer = test_signing_key(196);
    let runner_key = trusted_key("Runner", "branch-runner", &runner_signing_key);
    let host_witness_key = trusted_key(
        "HostWitness",
        "branch-host-witness",
        &host_witness_signing_key,
    );
    let predecessor_key = trusted_key("Runner", "branch-predecessor", &test_signing_key(197));
    let replacement_key = trusted_key("Runner", "branch-replacement", &test_signing_key(198));
    let (roster, admission_root) = branch_test_roster(&admission_signer);
    let sample = branch_test_sample();
    let mut branch = sample.clone();
    let object = branch.as_object_mut().expect("branch object");
    object.remove("subjectAuthority");
    object.remove("activationAuthority");
    object.insert("branchKind".to_owned(), "Supersession".into());
    let mut predecessor_subject = sample["subjectAuthority"]["subject"].clone();
    predecessor_subject["bootId"] = "predecessor-boot".into();
    let mut replacement_subject = sample["subjectAuthority"]["subject"].clone();
    replacement_subject["bootId"] = "replacement-boot".into();
    let predecessor_key_value = json!({
        "role": "Runner",
        "keyId": predecessor_key.key_id,
        "spkiDerBase64": BASE64.encode(&predecessor_key.spki_der),
        "spkiSha256": predecessor_key.spki_sha256,
        "algorithm": predecessor_key.algorithm,
    });
    let replacement_key_value = json!({
        "role": "Runner",
        "keyId": replacement_key.key_id,
        "spkiDerBase64": BASE64.encode(&replacement_key.spki_der),
        "spkiSha256": replacement_key.spki_sha256,
        "algorithm": replacement_key.algorithm,
    });
    let mut campaign = status_test_sample("status")["campaign"].clone();
    campaign["campaignId"] = "branch-supersession".into();
    let predecessor_enrollment_id = "51".repeat(32);
    let replacement_enrollment_id = "52".repeat(32);
    let mut action = status_test_sample("action");
    action["actionKind"] = "SubjectReplaced".into();
    action["campaign"] = campaign.clone();
    action["subjectBefore"] = predecessor_subject.clone();
    action["subjectAfter"] = replacement_subject.clone();
    action["subjectKeyBefore"] = predecessor_key_value.clone();
    action["subjectKeyAfter"] = replacement_key_value.clone();
    action["enrollmentIdBefore"] = predecessor_enrollment_id.clone().into();
    action["enrollmentIdAfter"] = replacement_enrollment_id.clone().into();
    action["evidence"] = status_test_wrapper("chaos.revocation-source-report/v2", &json!({}));
    let action = branch_test_finish_action(action);
    let admission_template = sample["activationAuthority"].clone();
    let (record, supersession_reference) = branch_test_admission_record(
        "SubjectReplaced",
        &action,
        &admission_template,
        &admission_signer,
        &admission_root,
    );
    let predecessor_enrollment = branch_test_enrollment(
        "chaos.bootstrap-runner-enrollment-recipe/v2",
        &campaign,
        &predecessor_subject,
        &predecessor_key_value,
        &predecessor_enrollment_id,
        &supersession_reference,
    );
    let replacement_enrollment = branch_test_enrollment(
        "chaos.bootstrap-runner-enrollment-recipe/v2",
        &campaign,
        &replacement_subject,
        &replacement_key_value,
        &replacement_enrollment_id,
        &supersession_reference,
    );
    let pointer_template = sample["subjectAuthority"]["enrollment"].clone();
    let predecessor_enrollment_record = branch_test_durable_carrier(
        &pointer_template,
        "RunnerEnrollment",
        &predecessor_enrollment,
    );
    let replacement_enrollment_record = branch_test_durable_carrier(
        &pointer_template,
        "RunnerEnrollment",
        &replacement_enrollment,
    );
    let predecessor_enrollment_pointer =
        branch_test_pointer(&pointer_template, &predecessor_enrollment_record);
    let replacement_enrollment_pointer =
        branch_test_pointer(&pointer_template, &replacement_enrollment_record);
    let predecessor_status = json!({
        "schemaVersion": "chaos.bootstrap-trust-status-recipe/v2",
        "campaign": campaign,
        "subject": predecessor_subject,
        "subjectKey": predecessor_key_value,
        "enrollmentId": predecessor_enrollment_id,
        "statusKind": "Replaced",
        "oldEnrollment": predecessor_enrollment_pointer,
        "newEnrollment": replacement_enrollment_pointer,
        "replacementAuthority": supersession_reference,
    });
    let replacement_status = branch_test_active_status(
        &campaign,
        &replacement_subject,
        &replacement_key_value,
        &replacement_enrollment_id,
        &replacement_enrollment_pointer,
        &supersession_reference,
        false,
    );
    let predecessor_status_record =
        branch_test_durable_carrier(&pointer_template, "TrustStatus", &predecessor_status);
    let replacement_status_record =
        branch_test_durable_carrier(&pointer_template, "TrustStatus", &replacement_status);
    let predecessor_status_pointer =
        branch_test_pointer(&pointer_template, &predecessor_status_record);
    let replacement_status_pointer =
        branch_test_pointer(&pointer_template, &replacement_status_record);
    branch["predecessorAuthority"] = json!({
        "subjectRole": "Runner",
        "subject": predecessor_subject,
        "subjectKey": predecessor_key_value,
        "enrollment": predecessor_enrollment_pointer,
        "status": predecessor_status_pointer,
    });
    branch["replacementAuthority"] = json!({
        "subjectRole": "Runner",
        "subject": replacement_subject,
        "subjectKey": replacement_key_value,
        "enrollment": replacement_enrollment_pointer,
        "status": replacement_status_pointer,
    });
    branch["supersessionAuthority"] = supersession_reference.clone();
    let carriers = vec![
        predecessor_enrollment.clone(),
        replacement_enrollment.clone(),
        predecessor_status.clone(),
        replacement_status.clone(),
    ];
    let status = branch_test_status_capability(carriers, &runner_key, &host_witness_key);
    let mut status_replay = branch_test_empty_status_replay();
    for (pointer, carrier) in [
        (
            &branch["predecessorAuthority"]["enrollment"],
            &predecessor_enrollment_record,
        ),
        (
            &branch["predecessorAuthority"]["status"],
            &predecessor_status_record,
        ),
        (
            &branch["replacementAuthority"]["enrollment"],
            &replacement_enrollment_record,
        ),
        (
            &branch["replacementAuthority"]["status"],
            &replacement_status_record,
        ),
    ] {
        branch_test_replay_carrier(&mut status_replay, pointer, carrier);
    }
    let mut admission_replay = branch_test_empty_admission_replay();
    branch_test_replay_admission(&mut admission_replay, &supersession_reference, &record);
    let payload_bytes = canonical(&branch);
    let frame = AccumulatedBootstrapFrame {
        frame_kind: "HostBootstrapBranchWitness".to_owned(),
        registration_id: "schema.host-bootstrap-branch-witness".to_owned(),
        schema_id: "chaos.host-bootstrap-branch-witness/v2".to_owned(),
        encoding: "CanonicalJson".to_owned(),
        frame_bytes: Vec::new(),
        payload_sha256: digest(&payload_bytes),
        payload_bytes,
        payload: branch,
    };
    let mut fixture = BootstrapBranchWitnessTestFixture {
        frames: vec![frame],
        status,
        status_replay,
        admission_replay,
        roster,
        runner_signing_key,
        host_witness_signing_key,
    };
    fixture.resign();
    fixture
}

fn assert_branch_witness_rejected(
    fixture: &BootstrapBranchWitnessTestFixture,
    expected: BootstrapBranchWitnessRejectionCode,
) {
    assert_eq!(
        fixture.verdict(),
        BootstrapBranchWitnessVerdict::Rejected(expected)
    );
}

#[test]
fn branch_witness_genesis_positive_vector() {
    let fixture = bootstrap_branch_witness_genesis_fixture();
    let verified = fixture
        .verify()
        .unwrap_or_else(|error| panic!("Genesis branch rejected: {error:?}"));
    assert_eq!(verified.branch.bytes, fixture.frames[0].payload_bytes);
    assert_eq!(
        verified.branch_sha256.to_hex(),
        fixture.frames[0].payload["branchSha256"]
            .as_str()
            .expect("branch digest")
    );
}

#[test]
fn branch_witness_supersession_positive_vector() {
    assert_eq!(
        bootstrap_branch_witness_supersession_fixture().verdict(),
        BootstrapBranchWitnessVerdict::Accepted
    );
}

#[test]
fn branch_witness_rejects_zero_and_multiple_with_separate_codes() {
    let fixture = bootstrap_branch_witness_genesis_fixture();
    assert_eq!(
        bootstrap_branch_witness_verdict(
            UnverifiedBootstrapBranchWitnesses {
                frames: Vec::new(),
                payload_digests: Vec::new(),
            },
            &fixture.status,
            &fixture.status_replay,
            &fixture.admission_replay,
            &fixture.roster,
        ),
        BootstrapBranchWitnessVerdict::Rejected(
            BootstrapBranchWitnessRejectionCode::CardinalityBelowMinimum
        )
    );
    let frame = &fixture.frames[0];
    assert_eq!(
        bootstrap_branch_witness_verdict(
            UnverifiedBootstrapBranchWitnesses {
                frames: vec![frame, frame],
                payload_digests: vec![frame.payload_sha256.clone(); 2],
            },
            &fixture.status,
            &fixture.status_replay,
            &fixture.admission_replay,
            &fixture.roster,
        ),
        BootstrapBranchWitnessVerdict::Rejected(
            BootstrapBranchWitnessRejectionCode::CardinalityAboveMaximum
        )
    );
}

#[test]
fn branch_witness_rejects_vector_length_mismatch() {
    let fixture = bootstrap_branch_witness_genesis_fixture();
    assert_eq!(
        bootstrap_branch_witness_verdict(
            UnverifiedBootstrapBranchWitnesses {
                frames: vec![&fixture.frames[0]],
                payload_digests: Vec::new(),
            },
            &fixture.status,
            &fixture.status_replay,
            &fixture.admission_replay,
            &fixture.roster,
        ),
        BootstrapBranchWitnessVerdict::Rejected(
            BootstrapBranchWitnessRejectionCode::VectorLengthMismatch
        )
    );
}

#[test]
fn branch_witness_genesis_forbids_supersession_fields() {
    let mut fixture = bootstrap_branch_witness_genesis_fixture();
    fixture.frames[0].payload["predecessorAuthority"] =
        fixture.frames[0].payload["subjectAuthority"].clone();
    fixture.resign();
    assert_branch_witness_rejected(
        &fixture,
        BootstrapBranchWitnessRejectionCode::UnknownProperty,
    );
}

#[test]
fn branch_witness_supersession_forbids_genesis_fields() {
    let mut fixture = bootstrap_branch_witness_supersession_fixture();
    fixture.frames[0].payload["subjectAuthority"] =
        fixture.frames[0].payload["predecessorAuthority"].clone();
    fixture.resign();
    assert_branch_witness_rejected(
        &fixture,
        BootstrapBranchWitnessRejectionCode::UnknownProperty,
    );
}

#[test]
fn branch_witness_closed_schema_rejects_unnamed_branch_fact() {
    let mut fixture = bootstrap_branch_witness_genesis_fixture();
    fixture.frames[0].payload["unnamedBranchFact"] = "forbidden".into();
    fixture.resign();
    assert_branch_witness_rejected(
        &fixture,
        BootstrapBranchWitnessRejectionCode::UnknownProperty,
    );
}

#[test]
fn branch_witness_runner_signature_deletion_is_independently_observable() {
    let mut fixture = bootstrap_branch_witness_genesis_fixture();
    fixture.frames[0]
        .payload
        .as_object_mut()
        .expect("branch object")
        .remove("runnerSignature");
    fixture.sync();
    assert_branch_witness_rejected(
        &fixture,
        BootstrapBranchWitnessRejectionCode::RunnerSignatureInvalid,
    );
}

#[test]
fn branch_witness_host_signature_deletion_is_independently_observable() {
    let mut fixture = bootstrap_branch_witness_genesis_fixture();
    fixture.frames[0]
        .payload
        .as_object_mut()
        .expect("branch object")
        .remove("hostWitnessSignature");
    fixture.sync();
    assert_branch_witness_rejected(
        &fixture,
        BootstrapBranchWitnessRejectionCode::HostWitnessSignatureInvalid,
    );
}

#[test]
fn branch_witness_signature_isolation_denominator_names_both_arms() {
    const SIGNATURE_VECTORS: [&str; 2] = [
        "branch_witness_runner_signature_deletion_is_independently_observable",
        "branch_witness_host_signature_deletion_is_independently_observable",
    ];
    assert_eq!(SIGNATURE_VECTORS.len(), 2);
    let source = audited_authority_source!("fn verify_bootstrap_branch_witness("; "../branch_witness.rs", "branch_witness.rs");
    for vector in SIGNATURE_VECTORS {
        assert!(source.contains(vector), "missing signature vector {vector}");
    }
}

#[test]
fn branch_witness_rejects_frame_nominated_unenrolled_runner_key() {
    let mut fixture = bootstrap_branch_witness_genesis_fixture();
    let alien_signing_key = test_signing_key(204);
    let alien_key = trusted_key("Runner", "alien-branch-runner", &alien_signing_key);
    fixture.frames[0].payload["runnerSignature"] = branch_test_signature(
        &fixture.frames[0].payload,
        &alien_signing_key,
        &alien_key,
        HOST_BOOTSTRAP_BRANCH_WITNESS_RUNNER_SIGNATURE_DOMAIN,
        BootstrapBranchWitnessRejectionCode::RunnerSignatureInvalid,
    );
    fixture.sync();
    assert_branch_witness_rejected(
        &fixture,
        BootstrapBranchWitnessRejectionCode::RunnerKeyNotEnrolledOrWrongRole,
    );
}

#[test]
fn branch_witness_digest_excludes_both_signatures_without_weakening_them() {
    let mut fixture = bootstrap_branch_witness_genesis_fixture();
    let digest_before = fixture.frames[0].payload["branchSha256"].clone();
    fixture.frames[0].payload["runnerSignature"]["signatureBase64"] =
        BASE64.encode([7_u8; 64]).into();
    fixture.frames[0].payload["hostWitnessSignature"]["signatureBase64"] =
        BASE64.encode([8_u8; 64]).into();
    let preimage = branch_value_without_fields(
        &fixture.frames[0].payload,
        &["branchSha256", "runnerSignature", "hostWitnessSignature"],
        BootstrapBranchWitnessRejectionCode::BranchDigestMismatch,
        "branch digest independence test",
    )
    .expect("digest preimage");
    assert_eq!(
        digest_before.as_str(),
        Some(
            domain_digest(HOST_BOOTSTRAP_BRANCH_WITNESS_DIGEST_DOMAIN, &preimage)
                .expect("digest excludes signatures")
                .as_str()
        )
    );
    fixture.sync();
    assert_branch_witness_rejected(
        &fixture,
        BootstrapBranchWitnessRejectionCode::RunnerSignatureInvalid,
    );
}

#[test]
fn branch_witness_resolves_status_only_through_verified_replay_and_vector() {
    let mut fixture = bootstrap_branch_witness_genesis_fixture();
    fixture.status_replay.retained_carriers_by_sha256.clear();
    assert_branch_witness_rejected(
        &fixture,
        BootstrapBranchWitnessRejectionCode::EnrollmentStatusResolutionInvalid,
    );
}

#[test]
fn branch_witness_resolves_admission_only_through_verified_replay() {
    let mut fixture = bootstrap_branch_witness_genesis_fixture();
    fixture.admission_replay.retained_records_by_sha256.clear();
    assert_branch_witness_rejected(
        &fixture,
        BootstrapBranchWitnessRejectionCode::AdmissionRecordResolutionInvalid,
    );
}

#[test]
fn branch_witness_genesis_arm_isolated_among_2() {
    assert_eq!(
        bootstrap_branch_witness_supersession_fixture().verdict(),
        BootstrapBranchWitnessVerdict::Accepted,
        "Supersession denominator starts green"
    );
    let mut fixture = bootstrap_branch_witness_genesis_fixture();
    fixture.frames[0].payload["activationAuthority"]["recordSha256"] = "61".repeat(32).into();
    fixture.resign();
    assert_branch_witness_rejected(
        &fixture,
        BootstrapBranchWitnessRejectionCode::AdmissionRecordResolutionInvalid,
    );
}

#[test]
fn branch_witness_supersession_arm_isolated_among_2() {
    assert_eq!(
        bootstrap_branch_witness_genesis_fixture().verdict(),
        BootstrapBranchWitnessVerdict::Accepted,
        "Genesis denominator starts green"
    );
    let mut fixture = bootstrap_branch_witness_supersession_fixture();
    fixture.frames[0].payload["supersessionAuthority"]["recordSha256"] = "62".repeat(32).into();
    fixture.resign();
    assert_branch_witness_rejected(
        &fixture,
        BootstrapBranchWitnessRejectionCode::AdmissionRecordResolutionInvalid,
    );
}

#[test]
fn branch_witness_per_arm_isolation_denominator_names_two_vectors() {
    const ARM_VECTORS: [&str; 2] = [
        "branch_witness_genesis_arm_isolated_among_2",
        "branch_witness_supersession_arm_isolated_among_2",
    ];
    assert_eq!(ARM_VECTORS.len(), 2);
    let source = audited_authority_source!("fn verify_bootstrap_branch_witness("; "../branch_witness.rs", "branch_witness.rs");
    for vector in ARM_VECTORS {
        assert!(
            source.contains(vector),
            "missing branch arm vector {vector}"
        );
    }
}

#[test]
fn branch_witness_rejection_code_emitter_audit_reports_twenty_two_emitters() {
    const ALL_CODES: [BootstrapBranchWitnessRejectionCode; 22] = [
        BootstrapBranchWitnessRejectionCode::CardinalityBelowMinimum,
        BootstrapBranchWitnessRejectionCode::CardinalityAboveMaximum,
        BootstrapBranchWitnessRejectionCode::VectorLengthMismatch,
        BootstrapBranchWitnessRejectionCode::FrameKindMismatch,
        BootstrapBranchWitnessRejectionCode::SchemaRouteMismatch,
        BootstrapBranchWitnessRejectionCode::EncodingMismatch,
        BootstrapBranchWitnessRejectionCode::CapExceeded,
        BootstrapBranchWitnessRejectionCode::NonCanonicalPayload,
        BootstrapBranchWitnessRejectionCode::ElementDigestMismatch,
        BootstrapBranchWitnessRejectionCode::BranchKindInvalid,
        BootstrapBranchWitnessRejectionCode::MissingRequiredField,
        BootstrapBranchWitnessRejectionCode::UnknownProperty,
        BootstrapBranchWitnessRejectionCode::SchemaViolation,
        BootstrapBranchWitnessRejectionCode::BranchDigestMismatch,
        BootstrapBranchWitnessRejectionCode::RunnerKeyNotEnrolledOrWrongRole,
        BootstrapBranchWitnessRejectionCode::HostWitnessKeyNotEnrolledOrWrongRole,
        BootstrapBranchWitnessRejectionCode::RunnerSignatureInvalid,
        BootstrapBranchWitnessRejectionCode::HostWitnessSignatureInvalid,
        BootstrapBranchWitnessRejectionCode::EnrollmentStatusResolutionInvalid,
        BootstrapBranchWitnessRejectionCode::AdmissionRecordResolutionInvalid,
        BootstrapBranchWitnessRejectionCode::AdmissionRecordSignatureInvalid,
        BootstrapBranchWitnessRejectionCode::BranchAuthorityMismatch,
    ];
    let production_source = audited_authority_source!("fn verify_bootstrap_branch_witness("; "../branch_witness.rs");
    let (declaration, emitter_source) = production_source
        .split_once("enum BootstrapBranchWitnessRejectionCode {")
        .and_then(|(_, remainder)| {
            remainder
                .split_once("}\n\n#[derive(Debug)]\nstruct BootstrapBranchWitnessRejection")
        })
        .expect("branch rejection declaration has a stable boundary");
    let declared = declaration
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.trim_end_matches(','))
        .collect::<BTreeSet<_>>();
    assert_eq!(
        declared.len(),
        ALL_CODES.len(),
        "branch emitter denominator"
    );
    for code in ALL_CODES {
        let name = format!("{code:?}");
        assert!(declared.contains(name.as_str()));
        assert!(
            emitter_source.contains(&format!("BootstrapBranchWitnessRejectionCode::{code:?}")),
            "declared branch rejection {code:?} has no production emitter"
        );
    }
}

#[test]
fn branch_witness_mutation_vector_accepts_genesis() {
    assert_eq!(
        bootstrap_branch_witness_genesis_fixture().verdict(),
        BootstrapBranchWitnessVerdict::Accepted
    );
}

#[test]
fn branch_witness_mutation_vector_accepts_supersession() {
    assert_eq!(
        bootstrap_branch_witness_supersession_fixture().verdict(),
        BootstrapBranchWitnessVerdict::Accepted
    );
}

#[test]
fn branch_witness_mutation_vector_digest_recomputation_reddens_alone() {
    let mut fixture = bootstrap_branch_witness_genesis_fixture();
    fixture.frames[0].payload["branchSha256"] = "71".repeat(32).into();
    fixture.sync();
    assert_branch_witness_rejected(
        &fixture,
        BootstrapBranchWitnessRejectionCode::BranchDigestMismatch,
    );
}

#[test]
fn branch_witness_mutation_vector_runner_signature_reddens_alone() {
    let mut fixture = bootstrap_branch_witness_genesis_fixture();
    fixture.frames[0].payload["runnerSignature"]["signatureBase64"] =
        BASE64.encode([9_u8; 64]).into();
    fixture.sync();
    assert_branch_witness_rejected(
        &fixture,
        BootstrapBranchWitnessRejectionCode::RunnerSignatureInvalid,
    );
}

#[test]
fn branch_witness_mutation_vector_host_signature_reddens_alone() {
    let mut fixture = bootstrap_branch_witness_genesis_fixture();
    fixture.frames[0].payload["hostWitnessSignature"]["signatureBase64"] =
        BASE64.encode([10_u8; 64]).into();
    fixture.sync();
    assert_branch_witness_rejected(
        &fixture,
        BootstrapBranchWitnessRejectionCode::HostWitnessSignatureInvalid,
    );
}

#[test]
fn branch_witness_mutation_vector_authority_resolution_reddens_alone() {
    let mut fixture = bootstrap_branch_witness_genesis_fixture();
    fixture.status_replay.retained_carriers_by_sha256.clear();
    assert_branch_witness_rejected(
        &fixture,
        BootstrapBranchWitnessRejectionCode::EnrollmentStatusResolutionInvalid,
    );
}

#[test]
fn branch_witness_mutation_harness_contract_is_file_based() {
    let source = include_str!("../../../../../scripts/probes/verify-branch-witness-mutations.ts");
    assert!(source.contains("process.exit(3)"));
    assert!(source.contains("byte delta"));
    assert!(source.contains("a compile failure is not a red test"));
    assert!(source.contains("constant accept verdict"));
    assert!(source.contains("constant reject verdict"));
    assert!(source.contains("emitter deletion mutation"));
    assert!(source.contains("source restored byte-identical"));
}

#[test]
fn branch_witness_production_verifier_requires_verified_capabilities() {
    type BranchVerifier =
        for<'a> fn(
            &'a AccumulatedBootstrapEpochFrames,
            &'a VerifiedBootstrapStatusCarrierVectors,
            &'a VerifiedRunnerLedgerReplay,
            &'a VerifiedAdmissionAuthorityReplay,
            &'a VerifiedBootstrapTrustRoster,
        )
            -> Result<VerifiedBootstrapBranchWitness, BootstrapBranchWitnessRejection>;
    let verifier: BranchVerifier = verify_bootstrap_branch_witness;
    assert!(std::ptr::fn_addr_eq(
        verifier,
        verify_bootstrap_branch_witness as BranchVerifier,
    ));
}

struct PreLockSessionHelloTestFixture {
    accumulated: AccumulatedBootstrapEpochFrames,
    roster: VerifiedBootstrapRosterCarrierVectors,
    status: VerifiedBootstrapStatusCarrierVectors,
    ead: VerifiedBootstrapEadVectors,
    runner_signing_key: SigningKey,
    host_witness_signing_key: SigningKey,
}

impl PreLockSessionHelloTestFixture {
    fn hello_index(&self) -> usize {
        self.accumulated
            .prior_frames
            .iter()
            .position(|frame| frame.frame_kind == "PreLockSessionHello")
            .expect("hello frame")
    }

    fn mutate_hello(&mut self, mutation: impl FnOnce(&mut Value), resign: bool) {
        let index = self.hello_index();
        mutation(&mut self.accumulated.prior_frames[index].payload);
        if resign {
            self.resign();
        } else {
            hello_test_sync_frame(&mut self.accumulated.prior_frames[index]);
        }
    }

    fn resign(&mut self) {
        let index = self.hello_index();
        let mut hello = self.accumulated.prior_frames[index].payload.clone();
        let digest_preimage = hello_value_without_fields(
            &hello,
            &[
                "preLockSessionHelloSha256",
                "runnerSignature",
                "hostWitnessSignature",
            ],
            PreLockSessionHelloRejectionCode::SelfDigestMismatch,
            "test hello digest",
        )
        .expect("test hello digest preimage");
        hello["preLockSessionHelloSha256"] =
            domain_digest(PRE_LOCK_SESSION_HELLO_DIGEST_DOMAIN, &digest_preimage)
                .expect("test hello digest")
                .into();
        let runner_key = self.status.status_carriers.as_slice()[0]
            .verified_projection
            .active_trusted_key
            .as_ref()
            .expect("Runner key");
        hello["runnerSignature"] = hello_test_signature(
            &hello,
            runner_key,
            &self.runner_signing_key,
            PRE_LOCK_SESSION_HELLO_RUNNER_SIGNATURE_DOMAIN,
        );
        let host_witness_key = self.status.status_carriers.as_slice()[1]
            .verified_projection
            .active_trusted_key
            .as_ref()
            .expect("HostWitness key");
        hello["hostWitnessSignature"] = hello_test_signature(
            &hello,
            host_witness_key,
            &self.host_witness_signing_key,
            PRE_LOCK_SESSION_HELLO_HOST_WITNESS_SIGNATURE_DOMAIN,
        );
        self.accumulated.prior_frames[index].payload = hello;
        hello_test_sync_frame(&mut self.accumulated.prior_frames[index]);
    }

    fn verdict(&self) -> PreLockSessionHelloVerdict {
        pre_lock_session_hello_verdict(&self.accumulated, &self.roster, &self.status, &self.ead)
    }
}

fn hello_test_control_root(key: TrustedBootstrapKey) -> VerifiedBootstrapControlRoot {
    let spki_der_base64 = BASE64.encode(&key.spki_der);
    VerifiedBootstrapControlRoot {
        key,
        spki_der_base64,
    }
}

fn hello_test_signature(
    hello: &Value,
    key: &TrustedBootstrapKey,
    signing_key: &SigningKey,
    domain: &str,
) -> Value {
    let preimage = pre_lock_hello_signature_preimage(
        hello,
        domain,
        PreLockSessionHelloRejectionCode::RunnerSignatureInvalid,
    )
    .expect("test hello signature preimage");
    json!({
        "keyId": key.key_id,
        "role": key.role,
        "spkiDerBase64": BASE64.encode(&key.spki_der),
        "spkiSha256": key.spki_sha256,
        "algorithm": key.algorithm,
        "signatureBase64": BASE64.encode(signing_key.sign(&preimage).to_bytes()),
    })
}

fn hello_test_sync_frame(frame: &mut AccumulatedBootstrapFrame) {
    frame.payload_bytes = canonical(&frame.payload);
    frame.payload_sha256 = digest(&frame.payload_bytes);
}

fn hello_test_frame(
    frame_kind: &str,
    registration_id: &str,
    schema_id: &str,
    payload: Value,
) -> AccumulatedBootstrapFrame {
    let payload_bytes = canonical(&payload);
    AccumulatedBootstrapFrame {
        frame_kind: frame_kind.to_owned(),
        registration_id: registration_id.to_owned(),
        schema_id: schema_id.to_owned(),
        encoding: "CanonicalJson".to_owned(),
        frame_bytes: Vec::new(),
        payload_sha256: digest(&payload_bytes),
        payload_bytes,
        payload,
    }
}

fn pre_lock_session_hello_test_fixture() -> PreLockSessionHelloTestFixture {
    let runner_signing_key = test_signing_key(81);
    let host_witness_signing_key = test_signing_key(82);
    let runner_key = trusted_key("Runner", "hello-runner", &runner_signing_key);
    let host_witness_key = trusted_key(
        "HostWitness",
        "hello-host-witness",
        &host_witness_signing_key,
    );
    let campaign_ca = hello_test_control_root(trusted_key(
        "CampaignCa",
        "hello-campaign-ca",
        &test_signing_key(83),
    ));
    let admission_signer = hello_test_control_root(trusted_key(
        "AdmissionSigner",
        "hello-admission-signer",
        &test_signing_key(84),
    ));

    let roster_bytes = canonical(&json!({"roster": 0}));
    let roster_digest = Sha256(Sha256Hasher::digest(&roster_bytes).into());
    let roster = VerifiedBootstrapRosterCarrierVectors {
        roster_carriers: VerifiedBoundedVector::try_new(vec![CanonicalBytesV2 {
            bytes: roster_bytes,
            verified_projection: RosterCarrierAuthorityProjection,
            binding: PhantomData,
        }])
        .expect("one roster carrier"),
        roster_carrier_digests: VerifiedBoundedVector::try_new(vec![roster_digest])
            .expect("one roster digest"),
        final_roster: VerifiedBootstrapTrustRoster {
            roster_version: 1,
            active_marker_digest: "11".repeat(32),
            roster_sha256: "12".repeat(32),
            campaign_ca,
            admission_signer: admission_signer.clone(),
            admission_roots: vec![admission_signer],
            controller: hello_test_control_root(trusted_key(
                "Controller",
                "hello-controller",
                &test_signing_key(85),
            )),
            carrier_sha256: "13".repeat(32),
        },
    };

    let mut status_carriers = Vec::new();
    let mut status_digests = Vec::new();
    for index in 0..6 {
        let bytes = canonical(&json!({"status": index}));
        status_digests.push(Sha256(Sha256Hasher::digest(&bytes).into()));
        status_carriers.push(CanonicalBytesV2 {
            bytes,
            verified_projection: StatusCarrierAuthorityProjection {
                active_trusted_key: match index {
                    0 => Some(runner_key.clone()),
                    1 => Some(host_witness_key.clone()),
                    _ => None,
                },
                host_witness_enrollment: index == 1,
            },
            binding: PhantomData,
        });
    }
    let status = VerifiedBootstrapStatusCarrierVectors {
        status_carriers: VerifiedBoundedVector::try_new(status_carriers)
            .expect("six status carriers"),
        status_carrier_digests: VerifiedBoundedVector::try_new(status_digests)
            .expect("six status digests"),
    };

    let ead_bytes: [Vec<u8>; 12] =
        std::array::from_fn(|index| canonical(&json!({"ead": index})));
    let ead_frames = std::array::from_fn(|index| CanonicalBytesV2 {
        bytes: ead_bytes[index].clone(),
        verified_projection: VerifiedBootstrapEadFrame,
        binding: PhantomData,
    });
    let ead_frame_digests =
        std::array::from_fn(|index| Sha256(Sha256Hasher::digest(&ead_bytes[index]).into()));
    let ead = VerifiedBootstrapEadVectors {
        ead_frames,
        ead_frame_digests,
        durable_decision: test_verified_admission_record_ref(
            "hello-ead-durable-decision",
            0x51,
        ),
        campaign_admitted: test_verified_admission_record_ref(
            "hello-ead-campaign-admitted",
            0x52,
        ),
        campaign_lifecycle: test_canonical_bytes(
            Vec::new(),
            CampaignLifecycleAuthorityProjection {
                admission_head_digest: Sha256([0; 32]),
            },
        ),
    };

    let volume_heads = vec![
        hello_test_frame(
            "VolumeEnrollmentHead",
            "schema.volume-enrollment-head",
            "chaos.aimock-volume-enrollment-head/v1",
            json!({"volumeHead": 0}),
        ),
        hello_test_frame(
            "VolumeEnrollmentHead",
            "schema.volume-enrollment-head",
            "chaos.aimock-volume-enrollment-head/v1",
            json!({"volumeHead": 1}),
        ),
    ];
    let exact_volume_digests = volume_heads
        .iter()
        .map(|head| digest(&head.payload_bytes))
        .collect::<Vec<_>>();

    let mut hello: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/chaos-wire/bootstrap-v2-schema/pre-lock-session-hello.v2.valid.json"
    )))
    .expect("hello schema fixture");
    let lifecycle_bytes = canonical(&json!({
        "schemaVersion": "chaos.campaign-lifecycle/v1",
        "campaignId": "hello-campaign",
        "admissionHeadSha256": "21".repeat(32),
        "entries": [],
    }));
    let lifecycle_digest = digest(&lifecycle_bytes);
    hello["campaignLifecycle"] = json!({
        "schemaVersion": "chaos.canonical-bytes/v2",
        "schemaId": "chaos.campaign-lifecycle/v1",
        "encoding": "CanonicalJson",
        "bytesBase64": BASE64.encode(&lifecycle_bytes),
        "byteLength": lifecycle_bytes.len(),
        "sha256": lifecycle_digest,
    });
    hello["campaignLifecycleSha256"] = lifecycle_digest.into();
    hello["rosterRecordCount"] = roster.roster_carriers.as_slice().len().into();
    hello["statusRecordCount"] = status.status_carriers.as_slice().len().into();
    hello["eadFrameCount"] = ead.ead_frames.len().into();
    hello["volumeHeadCount"] = volume_heads.len().into();
    hello["eadFrameDigests"] = ead
        .ead_frame_digests
        .iter()
        .map(Sha256::to_hex)
        .collect::<Vec<_>>()
        .into();
    hello["rosterVectorSha256"] = hello_semantic_vector_digest(
        ROSTER_VECTOR_DOMAIN,
        roster
            .roster_carrier_digests
            .as_slice()
            .iter()
            .map(|sha256| ("RosterRecord", sha256.to_hex())),
        PreLockSessionHelloRejectionCode::RosterVectorMismatch,
    )
    .expect("roster vector")
    .into();
    hello["statusVectorSha256"] = hello_semantic_vector_digest(
        STATUS_VECTOR_DOMAIN,
        status
            .status_carrier_digests
            .as_slice()
            .iter()
            .map(|sha256| ("EnrollmentStatusRecord", sha256.to_hex())),
        PreLockSessionHelloRejectionCode::StatusVectorMismatch,
    )
    .expect("status vector")
    .into();
    hello["eadVectorSha256"] = hello_semantic_vector_digest(
        EAD_VECTOR_DOMAIN,
        EAD_FRAME_ORDER
            .iter()
            .copied()
            .zip(ead.ead_frame_digests.iter().map(Sha256::to_hex)),
        PreLockSessionHelloRejectionCode::EadVectorMismatch,
    )
    .expect("EAD vector")
    .into();
    hello["volumeHeadVectorSha256"] = hello_semantic_vector_digest(
        VOLUME_HEAD_VECTOR_DOMAIN,
        exact_volume_digests
            .iter()
            .cloned()
            .map(|sha256| ("VolumeEnrollmentHead", sha256)),
        PreLockSessionHelloRejectionCode::VolumeHeadVectorMismatch,
    )
    .expect("volume-head vector")
    .into();
    hello["currentVolumeHeadSha256"] = exact_volume_digests
        .last()
        .expect("current volume head")
        .clone()
        .into();
    let hello_frame = hello_test_frame(
        "PreLockSessionHello",
        "schema.pre-lock-session-hello",
        "chaos.pre-lock-session-hello/v2",
        hello,
    );
    let mut prior_frames = volume_heads;
    prior_frames.push(hello_frame);
    let mut fixture = PreLockSessionHelloTestFixture {
        accumulated: AccumulatedBootstrapEpochFrames {
            prior_frames,
            final_manifest_frame: Vec::new(),
            final_manifest_payload: Vec::new(),
            final_manifest_sha256: Sha256([0_u8; 32]),
        },
        roster,
        status,
        ead,
        runner_signing_key,
        host_witness_signing_key,
    };
    fixture.resign();
    fixture
}
