
#[test]
fn pre_marker_rejects_campaign_ca_created_binding_another_host_lease_record() {
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_with_recipe_edit("CampaignCaCreated", |recipe| {
            recipe["hostLeaseRecordSha256"] = Value::String("e".repeat(64));
        }),
        PreMarkerAuthorityBundleRejectionCode::ExclusiveLeaseConvergenceMismatch,
    );
}

#[test]
fn pre_marker_rejects_host_lease_acquired_naming_another_fence() {
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_with_recipe_edit("HostLeaseAcquired", |recipe| {
            recipe["fenceAuthorityRecordSha256"] = Value::String("e".repeat(64));
        }),
        PreMarkerAuthorityBundleRejectionCode::AdmissionAuthorityConvergenceMismatch,
    );
}

#[test]
fn pre_marker_rejects_campaign_declared_naming_another_fence() {
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_with_recipe_edit("CampaignDeclared", |recipe| {
            recipe["fenceAuthorityRecordSha256"] = Value::String("e".repeat(64));
        }),
        PreMarkerAuthorityBundleRejectionCode::AdmissionAuthorityConvergenceMismatch,
    );
}

#[test]
fn pre_marker_rejects_each_record_whose_validity_differs_from_the_authority() {
    for record_kind in [
        "HostLeaseAcquired",
        "CampaignCaCreated",
        "AdmissionSignerCreated",
        "CapabilityEvaluated",
        "NetworkCompiled",
        "CampaignDeclared",
    ] {
        let fixture = pre_marker_test_fixture_with_recipe_edit(record_kind, |recipe| {
            recipe["validity"]["notBeforeBoottime"] = Value::String("11".to_owned());
        });
        assert_eq!(
            fixture.verdict(),
            PreMarkerAuthorityTestVerdict::BundleRejected(
                PreMarkerAuthorityBundleRejectionCode::ValidityConvergenceMismatch
            ),
            "{record_kind} validity drift"
        );
    }
}

#[test]
fn pre_marker_rejects_each_recipe_missing_one_required_field() {
    for record_kind in [
        "HostLeaseAcquired",
        "CampaignCaCreated",
        "AdmissionSignerCreated",
        "CapabilityEvaluated",
        "NetworkCompiled",
        "CampaignDeclared",
    ] {
        let fixture = pre_marker_test_fixture_with_recipe_edit(record_kind, |recipe| {
            recipe
                .as_object_mut()
                .expect("recipe object")
                .remove("priorHead")
                .expect("recipe has priorHead");
        });
        assert_eq!(
            fixture.verdict(),
            PreMarkerAuthorityTestVerdict::BundleRejected(
                PreMarkerAuthorityBundleRejectionCode::RecipeSchemaViolation
            ),
            "{record_kind} recipe without priorHead"
        );
    }
}

#[test]
fn pre_marker_rejects_each_recipe_with_one_extra_field() {
    for record_kind in [
        "HostLeaseAcquired",
        "CampaignCaCreated",
        "AdmissionSignerCreated",
        "CapabilityEvaluated",
        "NetworkCompiled",
        "CampaignDeclared",
    ] {
        let fixture = pre_marker_test_fixture_with_recipe_edit(record_kind, |recipe| {
            recipe["unexpectedField"] = Value::Bool(true);
        });
        assert_eq!(
            fixture.verdict(),
            PreMarkerAuthorityTestVerdict::BundleRejected(
                PreMarkerAuthorityBundleRejectionCode::RecipeSchemaViolation
            ),
            "{record_kind} recipe with an extra field"
        );
    }
}

#[test]
fn pre_marker_campaign_declared_accessor_resolves_the_seventh_record() {
    let fixture = PreMarkerAuthorityTestFixture::new();
    let expected_reference = fixture.bundle["campaignDeclared"].clone();
    let neighbouring_reference = fixture.bundle["networkCompiled"].clone();
    let (bundle, _) = fixture.verify().expect("valid pre-marker bundle");
    let expected_record_bytes = BASE64
        .decode(
            expected_reference["record"]["bytesBase64"]
                .as_str()
                .expect("CampaignDeclared exact record bytes"),
        )
        .expect("decode CampaignDeclared record bytes");
    let neighbouring_record_bytes = BASE64
        .decode(
            neighbouring_reference["record"]["bytesBase64"]
                .as_str()
                .expect("NetworkCompiled exact record bytes"),
        )
        .expect("decode NetworkCompiled record bytes");
    let replay_fixture = admission_authority_test_fixture(
        "pre-marker-campaign-declared-positive",
        &[
            admission_authority_test_fence("Genesis", 1, 1, 0),
            admission_authority_test_record("NetworkCompiled", 2, 1),
            admission_authority_test_record("CampaignDeclared", 3, 1),
        ],
    );
    let mut replay = verified_admission_record_test_replay(&replay_fixture);
    replay.retained_records_by_sha256.clear();
    for (reference, record_bytes) in [
        (&neighbouring_reference, neighbouring_record_bytes),
        (&expected_reference, expected_record_bytes.clone()),
    ] {
        replay.retained_records_by_sha256.insert(
            reference["recordSha256"]
                .as_str()
                .expect("pre-marker record digest")
                .to_owned(),
            vec![RetainedAdmissionAuthorityRecord {
                record_bytes,
                receipt: reference["receipt"].clone(),
                head: reference["head"].clone(),
                position: reference["position"].clone(),
            }],
        );
    }

    let resolved = bundle
        .verified_campaign_declared(&replay)
        .expect("CampaignDeclared resolves against retained replay bytes");
    let resolved_record: Value =
        serde_json::from_slice(resolved.record_bytes()).expect("resolved record JSON");
    assert_eq!(
        resolved_record["recordKind"],
        Value::String("CampaignDeclared".to_owned())
    );
    assert_eq!(resolved.record_bytes(), expected_record_bytes);
    assert_eq!(resolved.position(), &expected_reference["position"]);
    assert_ne!(resolved.position(), &neighbouring_reference["position"]);
}

#[test]
fn pre_marker_authority_falsification_campaign_declared_replay_resolution_rejects_missing_record()
 {
    let fixture = PreMarkerAuthorityTestFixture::new();
    let (bundle, _) = fixture.verify().expect("valid pre-marker bundle");
    let replay_fixture = admission_authority_test_fixture(
        "pre-marker-campaign-declared-missing",
        &[
            admission_authority_test_fence("Genesis", 1, 1, 0),
            admission_authority_test_record("NetworkCompiled", 2, 1),
        ],
    );
    let replay = verified_admission_record_test_replay(&replay_fixture);

    let rejection = bundle
        .verified_campaign_declared(&replay)
        .err()
        .expect("CampaignDeclared must be retained by the verified replay");
    assert_eq!(
        rejection.code,
        AdmissionRecordResolutionRejectionCode::MissingRecord
    );
}

#[test]
fn pre_marker_authority_positive_vectors_accept_real_p256_and_rsa_signatures() {
    assert_eq!(
        PreMarkerAuthorityTestFixture::new_with_subject_keys(
            EnrollmentRecipeTestSubjectKey::p256(74),
            EnrollmentRecipeTestSubjectKey::rsa(),
        )
        .verdict(),
        PreMarkerAuthorityTestVerdict::Accepted
    );
}

#[test]
fn pre_marker_authority_falsification_rejects_wrong_frame_binding() {
    let fixture = PreMarkerAuthorityTestFixture::new();
    let mut frame = fixture.frame();
    frame.encoding = "ExactSourceJson".to_owned();
    let rejection = fixture
        .verify_frame(&frame)
        .err()
        .expect("wrong frame binding rejects");
    assert!(matches!(
        rejection,
        PreMarkerAuthorityVerificationRejection::Bundle(error)
            if error.code == PreMarkerAuthorityBundleRejectionCode::FrameBindingMismatch
    ));
}

#[test]
fn pre_marker_authority_falsification_rejects_decoded_payload_over_one_mibibyte() {
    let fixture = PreMarkerAuthorityTestFixture::new();
    let mut frame = fixture.frame();
    frame.payload_bytes = vec![b' '; 1024 * 1024 + 1];
    frame.payload_sha256 = digest(&frame.payload_bytes);
    frame.payload = Value::Null;
    let rejection = fixture
        .verify_frame(&frame)
        .err()
        .expect("oversized bundle rejects");
    assert!(matches!(
        rejection,
        PreMarkerAuthorityVerificationRejection::Bundle(error)
            if error.code == PreMarkerAuthorityBundleRejectionCode::SizeLimitExceeded
    ));
}

#[test]
fn pre_marker_authority_falsification_rejects_noncanonical_bundle_json() {
    let fixture = PreMarkerAuthorityTestFixture::new();
    let mut frame = fixture.frame();
    frame.payload_bytes = serde_json::to_vec_pretty(&fixture.bundle).unwrap();
    frame.payload_sha256 = digest(&frame.payload_bytes);
    frame.payload = fixture.bundle.clone();
    let rejection = fixture
        .verify_frame(&frame)
        .err()
        .expect("noncanonical bundle rejects");
    assert!(matches!(
        rejection,
        PreMarkerAuthorityVerificationRejection::Bundle(error)
            if error.code == PreMarkerAuthorityBundleRejectionCode::CanonicalJsonMismatch
    ));
}

#[test]
fn pre_marker_authority_falsification_rejects_open_bundle_schema() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    fixture.bundle["undeclaredField"] = Value::Bool(true);
    fixture.resign_bundle();
    assert_pre_marker_bundle_rejection(
        &fixture,
        PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
    );
}

#[test]
fn pre_marker_authority_falsification_rejects_wrong_schema_version() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    fixture.bundle["schemaVersion"] =
        Value::String("chaos.pre-marker-authority-bundle/v1".to_owned());
    fixture.resign_bundle();
    assert_pre_marker_bundle_rejection(
        &fixture,
        PreMarkerAuthorityBundleRejectionCode::SchemaVersionMismatch,
    );
}

#[test]
fn pre_marker_authority_falsification_rejects_wrong_tag() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    fixture.bundle["tag"] = Value::String("PreMarkerAuthorityPointer".to_owned());
    fixture.resign_bundle();
    assert_pre_marker_bundle_rejection(
        &fixture,
        PreMarkerAuthorityBundleRejectionCode::TagMismatch,
    );
}

#[test]
fn pre_marker_authority_falsification_rejects_local_marker_digest_mismatch() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    fixture.bundle["activeMarkerDigest"] = Value::String("f".repeat(64));
    fixture.resign_bundle();
    assert_pre_marker_bundle_rejection(
        &fixture,
        PreMarkerAuthorityBundleRejectionCode::ActiveMarkerDigestMismatch,
    );
}

#[test]
fn pre_marker_authority_falsification_rejects_host_authority_wrapper_drift() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    fixture.bundle["hostPromotionAuthority"]["byteLength"] = json!(1);
    fixture.resign_bundle();
    assert_pre_marker_bundle_rejection(
        &fixture,
        PreMarkerAuthorityBundleRejectionCode::CanonicalBytesMismatch,
    );
}

#[test]
fn pre_marker_authority_falsification_reuses_host_promotion_authority_verifier() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    fixture.host.ledger.authority["runnerSignature"]["signatureBase64"] =
        Value::String(BASE64.encode([0_u8; 64]));
    fixture.sync_host_authority_wrapper();
    assert_eq!(
        fixture.verdict(),
        PreMarkerAuthorityTestVerdict::HostAuthorityRejected
    );
}

#[test]
fn pre_marker_authority_falsification_rejects_campaign_intent_mismatch() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    fixture.bundle["campaignPromotionIntentSha256"] = Value::String("e".repeat(64));
    fixture.resign_bundle();
    assert_pre_marker_bundle_rejection(
        &fixture,
        PreMarkerAuthorityBundleRejectionCode::CampaignPromotionIntentMismatch,
    );
}

#[test]
fn pre_marker_authority_falsification_rejects_record_kind_substitution() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    let position = fixture.bundle["hostLeaseAcquired"]["position"].clone();
    fixture.replace_generic_record(
        "hostLeaseAcquired",
        "CampaignCaCreated",
        "chaos.campaign-ca-created-recipe/v2",
        position,
    );
    assert_pre_marker_bundle_rejection(
        &fixture,
        PreMarkerAuthorityBundleRejectionCode::RecordKindMismatch,
    );
}

#[test]
fn pre_marker_authority_falsification_rejects_position_vector_drift() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    fixture.bundle["positionVector"][0]["position"]["recordSha256"] =
        Value::String("d".repeat(64));
    fixture.resign_bundle();
    assert_pre_marker_bundle_rejection(
        &fixture,
        PreMarkerAuthorityBundleRejectionCode::PositionVectorMismatch,
    );
}

#[test]
fn pre_marker_authority_falsification_rejects_marker_position_mismatch() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    let mut marker: Value = serde_json::from_slice(&fixture.marker_bytes).unwrap();
    marker["hostLease"]["acquiredPosition"]["recordSha256"] = Value::String("c".repeat(64));
    fixture.marker_bytes = canonical(&marker);
    fixture.bundle["activeMarkerDigest"] = Value::String(digest(&fixture.marker_bytes));
    fixture.resign_bundle();
    assert_pre_marker_bundle_rejection(
        &fixture,
        PreMarkerAuthorityBundleRejectionCode::MarkerPositionMismatch,
    );
}

#[test]
fn pre_marker_authority_falsification_rejects_authority_scope_drift() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    let mut marker: Value = serde_json::from_slice(&fixture.marker_bytes).unwrap();
    marker["hostLease"]["acquiredPosition"]["fileId"] = Value::String("b".repeat(64));
    let position = marker["hostLease"]["acquiredPosition"].clone();
    fixture.replace_generic_record(
        "hostLeaseAcquired",
        "HostLeaseAcquired",
        "chaos.host-lease-acquired-recipe/v2",
        position,
    );
    fixture.marker_bytes = canonical(&marker);
    fixture.bundle["activeMarkerDigest"] = Value::String(digest(&fixture.marker_bytes));
    fixture.resign_bundle();
    assert_pre_marker_bundle_rejection(
        &fixture,
        PreMarkerAuthorityBundleRejectionCode::AuthorityScopeMismatch,
    );
}

#[test]
fn pre_marker_authority_falsification_rejects_record_position_reordering() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    let mut marker: Value = serde_json::from_slice(&fixture.marker_bytes).unwrap();
    marker["hostLease"]["acquiredPosition"]["sequence"] = json!(8);
    marker["hostLease"]["acquiredPosition"]["offset"] = json!(8_000);
    let position = marker["hostLease"]["acquiredPosition"].clone();
    fixture.replace_generic_record(
        "hostLeaseAcquired",
        "HostLeaseAcquired",
        "chaos.host-lease-acquired-recipe/v2",
        position,
    );
    fixture.marker_bytes = canonical(&marker);
    fixture.bundle["activeMarkerDigest"] = Value::String(digest(&fixture.marker_bytes));
    fixture.resign_bundle();
    assert_pre_marker_bundle_rejection(
        &fixture,
        PreMarkerAuthorityBundleRejectionCode::PositionOrderMismatch,
    );
}

#[test]
fn pre_marker_authority_falsification_rejects_declared_lifecycle_drift() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    let lifecycle_bytes = BASE64
        .decode(
            fixture.bundle["declaredLifecycle"]["bytesBase64"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    let mut lifecycle: Value = serde_json::from_slice(&lifecycle_bytes).unwrap();
    lifecycle["admissionHeadSha256"] = Value::String("b".repeat(64));
    fixture.replace_declared_lifecycle(&lifecycle);
    assert_pre_marker_bundle_rejection(
        &fixture,
        PreMarkerAuthorityBundleRejectionCode::DeclaredLifecycleMismatch,
    );
}

#[test]
fn pre_marker_authority_falsification_rejects_bundle_digest_drift() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    fixture.bundle["preMarkerAuthorityBundleSha256"] = Value::String("a".repeat(64));
    assert_pre_marker_bundle_rejection(
        &fixture,
        PreMarkerAuthorityBundleRejectionCode::BundleDigestMismatch,
    );
}

#[test]
fn pre_marker_authority_falsification_rejects_fence_recipe_digest_drift() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    fixture.mutate_fence_recipe(
        |recipe| {
            recipe["fenceAcquisitionRecipeSha256"] = Value::String("9".repeat(64));
        },
        true,
    );
    assert_verified_fence_rejection(&fixture, VerifiedFenceRejectionCode::RecipeDigestMismatch);
}

#[test]
fn pre_marker_authority_falsification_rejects_fence_holder_role_substitution() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    fixture.mutate_fence_recipe(
        |recipe| {
            recipe["holder"]["role"] = Value::String("AdmissionSigner".to_owned());
            let mut preimage = recipe.as_object().unwrap().clone();
            preimage.remove("fenceAcquisitionRecipeSha256");
            recipe["fenceAcquisitionRecipeSha256"] = Value::String(
                domain_digest(
                    "cortexkit-chaos-admission-fence-acquisition-recipe-digest/v2",
                    &Value::Object(preimage),
                )
                .unwrap(),
            );
        },
        true,
    );
    assert_verified_fence_rejection(&fixture, VerifiedFenceRejectionCode::HolderRoleMismatch);
}

#[test]
fn pre_marker_authority_falsification_rejects_fence_holder_key_role_substitution() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    fixture.mutate_fence_recipe(
        |recipe| {
            recipe["holderKey"]["role"] = Value::String("AdmissionSigner".to_owned());
            let mut preimage = recipe.as_object().unwrap().clone();
            preimage.remove("fenceAcquisitionRecipeSha256");
            recipe["fenceAcquisitionRecipeSha256"] = Value::String(
                domain_digest(
                    "cortexkit-chaos-admission-fence-acquisition-recipe-digest/v2",
                    &Value::Object(preimage),
                )
                .unwrap(),
            );
        },
        true,
    );
    assert_verified_fence_rejection(
        &fixture,
        VerifiedFenceRejectionCode::HolderKeyRoleMismatch,
    );
}

#[test]
fn pre_marker_authority_falsification_rejects_fence_authority_join_drift() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    fixture.mutate_fence_recipe(
        |recipe| {
            recipe["hostPromotionAuthoritySha256"] = Value::String("8".repeat(64));
            let mut preimage = recipe.as_object().unwrap().clone();
            preimage.remove("fenceAcquisitionRecipeSha256");
            recipe["fenceAcquisitionRecipeSha256"] = Value::String(
                domain_digest(
                    "cortexkit-chaos-admission-fence-acquisition-recipe-digest/v2",
                    &Value::Object(preimage),
                )
                .unwrap(),
            );
        },
        true,
    );
    assert_verified_fence_rejection(
        &fixture,
        VerifiedFenceRejectionCode::AuthorityJoinMismatch,
    );
}

#[test]
fn pre_marker_authority_falsification_rejects_expired_fence_validity() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    fixture.mutate_fence_recipe(
        |recipe| {
            recipe["validity"] = json!({
                "notBeforeBoottime": "10",
                "expiresAtBoottime": "15",
            });
            let mut preimage = recipe.as_object().unwrap().clone();
            preimage.remove("fenceAcquisitionRecipeSha256");
            recipe["fenceAcquisitionRecipeSha256"] = Value::String(
                domain_digest(
                    "cortexkit-chaos-admission-fence-acquisition-recipe-digest/v2",
                    &Value::Object(preimage),
                )
                .unwrap(),
            );
        },
        true,
    );
    assert_verified_fence_rejection(&fixture, VerifiedFenceRejectionCode::ValidityMismatch);
}

#[test]
fn pre_marker_authority_falsification_rejects_fence_signature_set_drift() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    fixture.mutate_fence_signatures(|signatures| {
        signatures.pop();
    });
    assert_verified_fence_rejection(&fixture, VerifiedFenceRejectionCode::SignatureSetMismatch);
}

#[test]
fn pre_marker_authority_falsification_rejects_unenrolled_fence_signature_key() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    fixture.mutate_fence_signatures(|signatures| {
        signatures[0]["keyId"] = Value::String("not-enrolled".to_owned());
    });
    assert_verified_fence_rejection(&fixture, VerifiedFenceRejectionCode::SignatureKeyMismatch);
}

#[test]
fn pre_marker_authority_falsification_rejects_invalid_fence_signature() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    fixture.mutate_fence_signatures(|signatures| {
        signatures[1]["signatureBase64"] = Value::String(BASE64.encode([0_u8; 64]));
    });
    assert_verified_fence_rejection(&fixture, VerifiedFenceRejectionCode::SignatureInvalid);
}

fn assert_pre_marker_intent_join(
    marker_edit: &dyn Fn(&mut Value),
    edit: &dyn Fn(&mut Value, &mut Value, &mut Value),
    expected: PreMarkerAuthorityTestVerdict,
) {
    assert_eq!(
        PreMarkerAuthorityTestFixture::new_with_intent_edits(marker_edit, edit).verdict(),
        expected
    );
}

fn assert_pre_marker_intent_join_rejection(
    marker_edit: &dyn Fn(&mut Value),
    edit: &dyn Fn(&mut Value, &mut Value, &mut Value),
    expected: PreMarkerAuthorityBundleRejectionCode,
) {
    assert_pre_marker_intent_join(
        marker_edit,
        edit,
        PreMarkerAuthorityTestVerdict::BundleRejected(expected),
    );
}

#[test]
fn pre_marker_intent_join_positive_control_accepts() {
    assert_pre_marker_intent_join(
        &|_| {},
        &|_, _, _| {},
        PreMarkerAuthorityTestVerdict::Accepted,
    );
}

#[test]
fn pre_marker_intent_join_rejects_authority_without_intent_bytes() {
    // The HostPromotionAuthority schema sample carries zero-length intent and lease byte
    // fields. The HostPromotionAuthority verifier decodes its own intent and lease, so a
    // pre-marker bundle whose authority carries those empty fields is refused there, before
    // any pre-marker join could read them.
    let mut host = HostPromotionAuthorityTestFixture::new();
    let sample = provisioning_anchor_test_authority(&provisioning_anchor_test_bytes(1));
    for field_name in ["campaignPromotionIntent", "exclusiveHostLease"] {
        assert_eq!(sample[field_name]["byteLength"], json!(0));
        host.ledger.authority[field_name] = sample[field_name].clone();
    }
    host.resign();
    assert_eq!(
        host.verdict(),
        HostPromotionAuthorityTestVerdict::AuthorityRejected(
            HostPromotionAuthorityRejectionCode::CampaignPromotionIntentMalformed
        )
    );
    let marker_bytes = active_campaign_marker_test_bytes("campaign");
    let bundle = pre_marker_test_bundle_value(&host, &marker_bytes);
    let fixture = PreMarkerAuthorityTestFixture {
        host,
        marker_bytes,
        bundle,
    };
    assert_eq!(
        fixture.verdict(),
        PreMarkerAuthorityTestVerdict::HostAuthorityRejected
    );
}

#[test]
fn pre_marker_intent_join_rejects_marker_campaign_id() {
    assert_pre_marker_intent_join_rejection(
        &|marker| marker["campaignId"] = json!("other-campaign"),
        &|_, _, _| {},
        PreMarkerAuthorityBundleRejectionCode::MarkerCampaignIdIntentMismatch,
    );
}

#[test]
fn pre_marker_intent_join_rejects_marker_host_lease_id() {
    assert_pre_marker_intent_join_rejection(
        &|marker| marker["hostLease"]["leaseId"] = json!("b2".repeat(32)),
        &|_, _, _| {},
        PreMarkerAuthorityBundleRejectionCode::MarkerHostLeaseIdIntentMismatch,
    );
}

#[test]
fn pre_marker_intent_join_rejects_marker_host_incarnation() {
    assert_pre_marker_intent_join_rejection(
        &|marker| marker["hostLease"]["hostIncarnation"] = json!("other-host-incarnation"),
        &|_, _, _| {},
        PreMarkerAuthorityBundleRejectionCode::MarkerHostIncarnationIntentMismatch,
    );
}

#[test]
fn pre_marker_intent_join_rejects_marker_root_generation() {
    assert_pre_marker_intent_join_rejection(
        &|marker| marker["hostLease"]["rootGeneration"] = json!(2),
        &|_, _, _| {},
        PreMarkerAuthorityBundleRejectionCode::MarkerRootGenerationIntentMismatch,
    );
}

#[test]
fn pre_marker_intent_join_rejects_marker_release_manifest() {
    assert_pre_marker_intent_join_rejection(
        &|marker| marker["releaseManifestSha256"] = json!("6".repeat(64)),
        &|_, _, _| {},
        PreMarkerAuthorityBundleRejectionCode::MarkerReleaseManifestIntentMismatch,
    );
}

#[test]
fn pre_marker_intent_join_rejects_marker_runtime_image_policy() {
    assert_pre_marker_intent_join_rejection(
        &|marker| marker["runtimeImagePolicySha256"] = json!("7".repeat(64)),
        &|_, _, _| {},
        PreMarkerAuthorityBundleRejectionCode::MarkerRuntimeImagePolicyIntentMismatch,
    );
}

#[test]
fn pre_marker_intent_join_rejects_marker_release_identity() {
    assert_pre_marker_intent_join_rejection(
        &|marker| marker["releaseIdentity"]["runId"] = json!(2),
        &|_, _, _| {},
        PreMarkerAuthorityBundleRejectionCode::MarkerReleaseIdentityIntentMismatch,
    );
}

#[test]
fn pre_marker_intent_join_rejects_lease_id_against_intent() {
    assert_pre_marker_intent_join_rejection(
        &|_| {},
        &|_, lease, _| lease["leaseId"] = json!("b2".repeat(32)),
        PreMarkerAuthorityBundleRejectionCode::LeaseIdIntentMismatch,
    );
}

#[test]
fn pre_marker_intent_join_rejects_lease_machine_id_against_intent() {
    // The lease and the subject change together, and the intent keeps naming the host both
    // witnesses enrolled on, so the only mismatch left is the lease's machine against the
    // intent's. (Editing the intent instead would be refused earlier, by the HostPromotion
    // authority's witness host-identity check.)
    assert_pre_marker_intent_join_rejection(
        &|_| {},
        &|_, lease, subject| {
            lease["machineIdSha256"] = json!("9".repeat(64));
            subject["machineIdSha256"] = json!("9".repeat(64));
        },
        PreMarkerAuthorityBundleRejectionCode::LeaseMachineIdIntentMismatch,
    );
}

#[test]
fn pre_marker_intent_join_rejects_lease_boot_id_against_intent() {
    // Built like the machine-ID vector above: only the lease's boot ID differs from the
    // intent's.
    assert_pre_marker_intent_join_rejection(
        &|_| {},
        &|_, lease, subject| {
            lease["bootId"] = json!("other-boot");
            subject["bootId"] = json!("other-boot");
        },
        PreMarkerAuthorityBundleRejectionCode::LeaseBootIdIntentMismatch,
    );
}

#[test]
fn pre_marker_intent_join_rejects_lease_node_uid_against_intent() {
    // Built like the machine-ID vector above: only the lease's node UID differs from the
    // intent's.
    assert_pre_marker_intent_join_rejection(
        &|_| {},
        &|_, lease, subject| {
            lease["nodeUid"] = json!("other-node");
            subject["nodeUid"] = json!("other-node");
        },
        PreMarkerAuthorityBundleRejectionCode::LeaseNodeUidIntentMismatch,
    );
}

#[test]
fn pre_marker_intent_join_rejects_lease_host_incarnation_against_intent() {
    // The marker's host incarnation still equals the intent's, and the lease and the subject
    // change together so the lease still equals the subject. The only remaining mismatch is the
    // lease's host incarnation against the intent's, which this test checks is rejected.
    assert_pre_marker_intent_join_rejection(
        &|_| {},
        &|_, lease, subject| {
            lease["hostIncarnation"] = json!("other-host-incarnation");
            subject["hostIncarnation"] = json!("other-host-incarnation");
        },
        PreMarkerAuthorityBundleRejectionCode::LeaseHostIncarnationIntentMismatch,
    );
}

#[test]
fn pre_marker_intent_join_rejects_lease_root_generation_against_intent() {
    // The intent's root generation equals the anchor generation, so a lease root generation
    // that differs from the intent's also differs from the anchor's. The HostPromotionAuthority
    // verifier compares the lease with the anchor and refuses it before the pre-marker join
    // runs; the pre-marker comparison stays as a second guard for the same rule.
    let fixture =
        PreMarkerAuthorityTestFixture::new_with_intent_edits(&|_| {}, &|_, lease, _| {
            lease["rootGeneration"] = json!(2)
        });
    assert_eq!(
        fixture.host.verdict(),
        HostPromotionAuthorityTestVerdict::AuthorityRejected(
            HostPromotionAuthorityRejectionCode::LeaseRootGenerationAnchorMismatch
        )
    );
    assert_eq!(
        fixture.verdict(),
        PreMarkerAuthorityTestVerdict::HostAuthorityRejected
    );
}

#[test]
fn pre_marker_intent_join_rejects_lease_machine_id_against_subject() {
    assert_pre_marker_intent_join_rejection(
        &|_| {},
        &|_, _, subject| subject["machineIdSha256"] = json!("9".repeat(64)),
        PreMarkerAuthorityBundleRejectionCode::LeaseMachineIdSubjectMismatch,
    );
}

#[test]
fn pre_marker_intent_join_rejects_lease_boot_id_against_subject() {
    assert_pre_marker_intent_join_rejection(
        &|_| {},
        &|_, _, subject| subject["bootId"] = json!("other-boot"),
        PreMarkerAuthorityBundleRejectionCode::LeaseBootIdSubjectMismatch,
    );
}

#[test]
fn pre_marker_intent_join_rejects_lease_node_uid_against_subject() {
    assert_pre_marker_intent_join_rejection(
        &|_| {},
        &|_, _, subject| subject["nodeUid"] = json!("other-node"),
        PreMarkerAuthorityBundleRejectionCode::LeaseNodeUidSubjectMismatch,
    );
}

#[test]
fn pre_marker_intent_join_rejects_lease_host_incarnation_against_subject() {
    assert_pre_marker_intent_join_rejection(
        &|_| {},
        &|_, _, subject| subject["hostIncarnation"] = json!("other-host-incarnation"),
        PreMarkerAuthorityBundleRejectionCode::LeaseHostIncarnationSubjectMismatch,
    );
}

#[test]
fn pre_marker_authority_rejection_code_emitter_audit_reports_sixty_two_emitters() {
    const BUNDLE_CODES: [PreMarkerAuthorityBundleRejectionCode; 50] = [
        PreMarkerAuthorityBundleRejectionCode::FrameMissing,
        PreMarkerAuthorityBundleRejectionCode::FrameBindingMismatch,
        PreMarkerAuthorityBundleRejectionCode::SizeLimitExceeded,
        PreMarkerAuthorityBundleRejectionCode::InvalidJson,
        PreMarkerAuthorityBundleRejectionCode::DuplicateJsonKey,
        PreMarkerAuthorityBundleRejectionCode::LoneSurrogate,
        PreMarkerAuthorityBundleRejectionCode::CanonicalJsonMismatch,
        PreMarkerAuthorityBundleRejectionCode::SchemaVersionMismatch,
        PreMarkerAuthorityBundleRejectionCode::TagMismatch,
        PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
        PreMarkerAuthorityBundleRejectionCode::CanonicalBytesMismatch,
        PreMarkerAuthorityBundleRejectionCode::ActiveMarkerDigestMismatch,
        PreMarkerAuthorityBundleRejectionCode::CampaignPromotionIntentMismatch,
        PreMarkerAuthorityBundleRejectionCode::RecordKindMismatch,
        PreMarkerAuthorityBundleRejectionCode::PositionVectorMismatch,
        PreMarkerAuthorityBundleRejectionCode::MarkerPositionMismatch,
        PreMarkerAuthorityBundleRejectionCode::AuthorityScopeMismatch,
        PreMarkerAuthorityBundleRejectionCode::PositionOrderMismatch,
        PreMarkerAuthorityBundleRejectionCode::DeclaredLifecycleMismatch,
        PreMarkerAuthorityBundleRejectionCode::BundleDigestMismatch,
        PreMarkerAuthorityBundleRejectionCode::MarkerRootedSignatureSetMismatch,
        PreMarkerAuthorityBundleRejectionCode::CampaignCaMarkerKeyMismatch,
        PreMarkerAuthorityBundleRejectionCode::CampaignCaSignatureInvalid,
        PreMarkerAuthorityBundleRejectionCode::AdmissionSignerMarkerKeyMismatch,
        PreMarkerAuthorityBundleRejectionCode::AdmissionSignerSignatureInvalid,
        PreMarkerAuthorityBundleRejectionCode::RecipeSchemaViolation,
        PreMarkerAuthorityBundleRejectionCode::AnchorRootedSignatureSetMismatch,
        PreMarkerAuthorityBundleRejectionCode::AnchorRootedSignatureKeyMismatch,
        PreMarkerAuthorityBundleRejectionCode::AnchorRootedSignatureInvalid,
        PreMarkerAuthorityBundleRejectionCode::HostPromotionAuthorityConvergenceMismatch,
        PreMarkerAuthorityBundleRejectionCode::ExclusiveLeaseConvergenceMismatch,
        PreMarkerAuthorityBundleRejectionCode::AdmissionAuthorityConvergenceMismatch,
        PreMarkerAuthorityBundleRejectionCode::ValidityConvergenceMismatch,
        PreMarkerAuthorityBundleRejectionCode::MarkerCampaignIdIntentMismatch,
        PreMarkerAuthorityBundleRejectionCode::MarkerHostLeaseIdIntentMismatch,
        PreMarkerAuthorityBundleRejectionCode::MarkerHostIncarnationIntentMismatch,
        PreMarkerAuthorityBundleRejectionCode::MarkerRootGenerationIntentMismatch,
        PreMarkerAuthorityBundleRejectionCode::MarkerReleaseManifestIntentMismatch,
        PreMarkerAuthorityBundleRejectionCode::MarkerRuntimeImagePolicyIntentMismatch,
        PreMarkerAuthorityBundleRejectionCode::MarkerReleaseIdentityIntentMismatch,
        PreMarkerAuthorityBundleRejectionCode::LeaseIdIntentMismatch,
        PreMarkerAuthorityBundleRejectionCode::LeaseMachineIdIntentMismatch,
        PreMarkerAuthorityBundleRejectionCode::LeaseBootIdIntentMismatch,
        PreMarkerAuthorityBundleRejectionCode::LeaseNodeUidIntentMismatch,
        PreMarkerAuthorityBundleRejectionCode::LeaseHostIncarnationIntentMismatch,
        PreMarkerAuthorityBundleRejectionCode::LeaseRootGenerationIntentMismatch,
        PreMarkerAuthorityBundleRejectionCode::LeaseMachineIdSubjectMismatch,
        PreMarkerAuthorityBundleRejectionCode::LeaseBootIdSubjectMismatch,
        PreMarkerAuthorityBundleRejectionCode::LeaseNodeUidSubjectMismatch,
        PreMarkerAuthorityBundleRejectionCode::LeaseHostIncarnationSubjectMismatch,
    ];
    const FENCE_CODES: [VerifiedFenceRejectionCode; 12] = [
        VerifiedFenceRejectionCode::RecordReferenceMismatch,
        VerifiedFenceRejectionCode::RecordKindMismatch,
        VerifiedFenceRejectionCode::RecipeSchemaViolation,
        VerifiedFenceRejectionCode::RecipeDigestMismatch,
        VerifiedFenceRejectionCode::HolderRoleMismatch,
        VerifiedFenceRejectionCode::HolderKeyRoleMismatch,
        VerifiedFenceRejectionCode::AuthorityJoinMismatch,
        VerifiedFenceRejectionCode::ReceiptJoinMismatch,
        VerifiedFenceRejectionCode::ValidityMismatch,
        VerifiedFenceRejectionCode::SignatureSetMismatch,
        VerifiedFenceRejectionCode::SignatureKeyMismatch,
        VerifiedFenceRejectionCode::SignatureInvalid,
    ];
    let production_source = audited_authority_source!("struct PreMarkerAuthorityBundleV2 {"; "../verified_pre_marker_authority.rs", "../active_marker.rs");
    for code in BUNDLE_CODES {
        assert!(
            production_source
                .contains(&format!("PreMarkerAuthorityBundleRejectionCode::{code:?}")),
            "bundle rejection {code:?} has no production emitter"
        );
    }
    for code in FENCE_CODES {
        assert!(
            production_source.contains(&format!("VerifiedFenceRejectionCode::{code:?}")),
            "fence rejection {code:?} has no production emitter"
        );
    }
    assert_eq!(BUNDLE_CODES.len() + FENCE_CODES.len(), 62);
    assert_eq!(
        production_source
            .matches("let verified_bundle = PreMarkerAuthorityBundleV2 {")
            .count(),
        1,
        "bundle type must have one production construction"
    );
    assert_eq!(
        production_source.matches("Ok(VerifiedFence {").count(),
        1,
        "fence type must have one production construction"
    );
    assert!(
        production_source.contains(
            "let local_marker = read_local_active_campaign_marker_before_bootstrap()"
        )
    );
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HostPromotionAuthorityTestVerdict {
    Accepted,
    AuthorityRejected(HostPromotionAuthorityRejectionCode),
    ProvisioningRejected(ProvisioningAnchorRejectionCode),
    LedgerRejected(HostPromotionLedgerRejectionCode),
    ClockRejected,
}

fn assert_host_promotion_authority_rejection(
    fixture: &HostPromotionAuthorityTestFixture,
    expected: HostPromotionAuthorityRejectionCode,
) {
    assert_eq!(
        fixture.verdict(),
        HostPromotionAuthorityTestVerdict::AuthorityRejected(expected)
    );
}

fn parsed_test_subject_key(
    key: &EnrollmentRecipeTestSubjectKey,
    kind: LongLivedRecipeKind,
) -> TrustedBootstrapKey {
    parse_subject_key(&json!({ "subjectKey": key.key_value(kind.kind()) }), kind)
        .expect("test subject key parses")
}

#[test]
fn host_promotion_authority_falsification_matrix_positive_control_accepts_real_derived_ed25519_signatures()
 {
    let fixture = HostPromotionAuthorityTestFixture::new();
    let verified = fixture.verify().expect("authority must verify");
    assert_eq!(
        verified.authority_digest,
        fixture.ledger.authority["hostPromotionAuthoritySha256"]
    );
    assert_eq!(
        verified.ledger_chains.enrollment.runner_key.spki_sha256,
        fixture.ledger.authority["runnerSignature"]["spkiSha256"]
    );
    assert_eq!(
        verified
            .ledger_chains
            .enrollment
            .host_witness_key
            .spki_sha256,
        fixture.ledger.authority["hostWitnessSignature"]["spkiSha256"]
    );
}

#[test]
fn host_promotion_authority_positive_vectors_accept_derived_p256_and_rsa_signatures() {
    assert_eq!(
        HostPromotionAuthorityTestFixture::new_with_subject_keys(
            EnrollmentRecipeTestSubjectKey::p256(74),
            EnrollmentRecipeTestSubjectKey::rsa(),
        )
        .verdict(),
        HostPromotionAuthorityTestVerdict::Accepted
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_missing_runner_signature() {
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    fixture
        .ledger
        .authority
        .as_object_mut()
        .expect("authority")
        .remove("runnerSignature");
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::RunnerSignatureMissing,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_missing_host_witness_signature() {
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    fixture
        .ledger
        .authority
        .as_object_mut()
        .expect("authority")
        .remove("hostWitnessSignature");
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::HostWitnessSignatureMissing,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_perfect_runner_signature_from_unenrolled_key()
{
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    let unenrolled = EnrollmentRecipeTestSubjectKey::ed25519(91);
    let preimage = host_promotion_authority_signature_preimage(
        &fixture.ledger.authority,
        HOST_PROMOTION_AUTHORITY_RUNNER_SIGNATURE_DOMAIN,
        HostPromotionAuthorityRejectionCode::RunnerSignatureInvalid,
    )
    .expect("Runner authority preimage");
    fixture.ledger.authority["runnerSignature"] =
        unenrolled.signature_value("Runner", &preimage, 0);
    verify_subject_signature_crypto(
        &fixture.ledger.authority["runnerSignature"],
        &parsed_test_subject_key(&unenrolled, LongLivedRecipeKind::Runner),
        &preimage,
    )
    .expect("the unenrolled Runner signature is cryptographically perfect");
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::RunnerKeyNotEnrolled,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_perfect_host_witness_signature_from_unenrolled_key()
 {
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    let unenrolled = EnrollmentRecipeTestSubjectKey::ed25519(92);
    let preimage = host_promotion_authority_signature_preimage(
        &fixture.ledger.authority,
        HOST_PROMOTION_AUTHORITY_HOST_WITNESS_SIGNATURE_DOMAIN,
        HostPromotionAuthorityRejectionCode::HostWitnessSignatureInvalid,
    )
    .expect("HostWitness authority preimage");
    fixture.ledger.authority["hostWitnessSignature"] =
        unenrolled.signature_value("HostWitness", &preimage, 0);
    verify_subject_signature_crypto(
        &fixture.ledger.authority["hostWitnessSignature"],
        &parsed_test_subject_key(&unenrolled, LongLivedRecipeKind::HostWitness),
        &preimage,
    )
    .expect("the unenrolled HostWitness signature is cryptographically perfect");
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::HostWitnessKeyNotEnrolled,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_caller_keyring_even_with_a_perfect_signature()
{
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    let carried_key = EnrollmentRecipeTestSubjectKey::ed25519(93);
    let preimage = host_promotion_authority_signature_preimage(
        &fixture.ledger.authority,
        HOST_PROMOTION_AUTHORITY_RUNNER_SIGNATURE_DOMAIN,
        HostPromotionAuthorityRejectionCode::RunnerSignatureInvalid,
    )
    .expect("Runner authority preimage");
    fixture.ledger.authority["runnerSignature"] =
        carried_key.signature_value("Runner", &preimage, 0);
    fixture.ledger.authority["callerKeyring"] = json!({
        "Runner": carried_key.key_value("Runner"),
    });
    assert_eq!(
        fixture.verdict(),
        HostPromotionAuthorityTestVerdict::ProvisioningRejected(
            ProvisioningAnchorRejectionCode::CallerKeyringForbidden
        )
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_authority_carried_signing_key_field() {
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    let carried_key = EnrollmentRecipeTestSubjectKey::ed25519(94);
    let preimage = host_promotion_authority_signature_preimage(
        &fixture.ledger.authority,
        HOST_PROMOTION_AUTHORITY_RUNNER_SIGNATURE_DOMAIN,
        HostPromotionAuthorityRejectionCode::RunnerSignatureInvalid,
    )
    .expect("Runner authority preimage");
    fixture.ledger.authority["runnerSignature"] =
        carried_key.signature_value("Runner", &preimage, 0);
    fixture.ledger.authority["authoritySigningKey"] = carried_key.key_value("Runner");
    assert_eq!(
        fixture.verdict(),
        HostPromotionAuthorityTestVerdict::ProvisioningRejected(
            ProvisioningAnchorRejectionCode::AuthoritySchemaViolation
        )
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_runner_host_witness_role_substitution() {
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    let runner = fixture.ledger.authority["runnerSignature"].clone();
    fixture.ledger.authority["runnerSignature"] =
        fixture.ledger.authority["hostWitnessSignature"].clone();
    fixture.ledger.authority["hostWitnessSignature"] = runner;
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::SignatureRoleSubstitution,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_admission_authority_role_substitution() {
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    fixture.ledger.authority["admissionAuthority"]["role"] = Value::String("Runner".to_owned());
    fixture.resign();
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::AdmissionAuthorityRoleMismatch,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_admission_authority_key_role_substitution() {
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    fixture.ledger.authority["admissionAuthorityKey"]["role"] =
        Value::String("Runner".to_owned());
    fixture.resign();
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::AdmissionAuthorityKeyRoleMismatch,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_admission_authority_key_proof_role_substitution()
 {
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    fixture.ledger.authority["admissionAuthorityKeyProof"]["role"] =
        Value::String("Runner".to_owned());
    // `resign` would re-sign the key proof and restore its role, so only the digest and the
    // authority signatures are recomputed.
    fixture.reseal();
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::AdmissionAuthorityKeyProofRoleMismatch,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_plain_hash_anchor_digest_alias() {
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    let plain_hash = fixture.ledger.authority["provisioningAnchor"]["sha256"].clone();
    fixture.ledger.authority["provisioningAnchorSha256"] = plain_hash;
    fixture.resign();
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::ProvisioningAnchorDomainDigestMismatch,
    );
}

#[test]
fn host_promotion_authority_falsification_reuses_anchor_byte_identity_check() {
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    let alternate_anchor = provisioning_anchor_test_bytes(95);
    fixture.ledger.authority["provisioningAnchor"] = json!({
        "schemaVersion": "chaos.canonical-bytes/v2",
        "schemaId": "chaos.host-promotion-provisioning-anchor/v2",
        "encoding": "CanonicalJson",
        "bytesBase64": BASE64.encode(&alternate_anchor),
        "byteLength": alternate_anchor.len(),
        "sha256": digest(&alternate_anchor),
    });
    fixture.resign();
    assert_eq!(
        fixture.verdict(),
        HostPromotionAuthorityTestVerdict::ProvisioningRejected(
            ProvisioningAnchorRejectionCode::AuthorityAnchorBytesMismatch
        )
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_inverted_validity_window() {
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    fixture.ledger.authority["validity"] = json!({
        "notBeforeBoottime": "20",
        "expiresAtBoottime": "20",
    });
    fixture.resign();
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::ValidityWindowInverted,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_not_yet_valid_window() {
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    fixture.ledger.authority["validity"] = json!({
        "notBeforeBoottime": "16",
        "expiresAtBoottime": "20",
    });
    fixture.resign();
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::ValidityNotYetValid,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_expired_window_at_equality() {
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    fixture.ledger.authority["validity"] = json!({
        "notBeforeBoottime": "10",
        "expiresAtBoottime": "15",
    });
    fixture.resign();
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::ValidityExpired,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_digest_over_wrong_field_set() {
    let fixture = HostPromotionAuthorityTestFixture::new();
    let complete = host_promotion_authority_digest_preimage(&fixture.ledger.authority)
        .expect("complete authority digest preimage");
    let mut omitted = complete.clone();
    omitted
        .as_object_mut()
        .expect("authority digest object")
        .remove("campaignPromotionIntent");
    let mut added = complete.clone();
    added["undeclaredAuthorityField"] = Value::Bool(true);
    let mut substituted = complete;
    substituted["campaignPromotionIntentSha256"] = Value::String("e".repeat(64));
    for wrong_preimage in [omitted, added, substituted] {
        let mut mutated = fixture.clone();
        mutated.ledger.authority["hostPromotionAuthoritySha256"] = Value::String(
            domain_digest(HOST_PROMOTION_AUTHORITY_DIGEST_DOMAIN, &wrong_preimage)
                .expect("wrong-field-set digest"),
        );
        mutated.sign_current_digest();
        assert_host_promotion_authority_rejection(
            &mutated,
            HostPromotionAuthorityRejectionCode::AuthorityDigestMismatch,
        );
    }
}

#[test]
fn host_promotion_authority_falsification_rejects_runner_signature_over_different_digest() {
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    let mut different_authority = fixture.ledger.authority.clone();
    different_authority["hostPromotionAuthoritySha256"] = Value::String("f".repeat(64));
    let different_preimage = host_promotion_authority_signature_preimage(
        &different_authority,
        HOST_PROMOTION_AUTHORITY_RUNNER_SIGNATURE_DOMAIN,
        HostPromotionAuthorityRejectionCode::RunnerSignatureInvalid,
    )
    .expect("different Runner authority preimage");
    fixture.ledger.authority["runnerSignature"] =
        fixture
            .ledger
            .runner_key
            .signature_value("Runner", &different_preimage, 0);
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::RunnerSignatureInvalid,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_invalid_host_witness_signature() {
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    fixture.ledger.authority["hostWitnessSignature"]["signatureBase64"] =
        Value::String(BASE64.encode([0_u8; 64]));
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::HostWitnessSignatureInvalid,
    );
}

/// Builds the default authority fixture, then rebinds its intent and lease with
/// `after_digests` applied after their digests are computed. Every authority digest and
/// signature, including the AdmissionAuthority key proof, is recomputed afterwards.
fn host_promotion_authority_intent_vector(
    after_digests: &dyn Fn(&mut Value, &mut Value),
) -> HostPromotionAuthorityTestFixture {
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    host_promotion_authority_test_bind_intent_and_lease(&mut fixture, after_digests);
    fixture
}

#[test]
fn host_promotion_authority_intent_and_lease_positive_control_accepts() {
    let fixture = host_promotion_authority_intent_vector(&|_, _| {});
    assert_eq!(
        fixture.verdict(),
        HostPromotionAuthorityTestVerdict::Accepted
    );
    let verified = fixture.verify().expect("positive control verifies");
    let lease_bytes = BASE64
        .decode(
            fixture.ledger.authority["exclusiveHostLease"]["bytesBase64"]
                .as_str()
                .expect("lease bytes"),
        )
        .expect("lease base64");
    assert_eq!(
        verified.intent_and_lease.lease,
        serde_json::from_slice::<Value>(&lease_bytes).expect("lease JSON")
    );
    assert_eq!(
        verified.intent_and_lease.intent["campaignPromotionIntentSha256"],
        fixture.ledger.authority["campaignPromotionIntentSha256"]
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_zero_length_intent() {
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    let sample = provisioning_anchor_test_authority(&provisioning_anchor_test_bytes(1));
    assert_eq!(sample["campaignPromotionIntent"]["byteLength"], json!(0));
    fixture.ledger.authority["campaignPromotionIntent"] =
        sample["campaignPromotionIntent"].clone();
    fixture.resign();
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::CampaignPromotionIntentMalformed,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_open_schema_intent() {
    let fixture = host_promotion_authority_intent_vector(&|intent, _| {
        intent["undeclaredIntentField"] = json!(true);
        host_promotion_authority_test_refresh_intent_digest(intent);
    });
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::CampaignPromotionIntentMalformed,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_zero_length_lease() {
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    let sample = provisioning_anchor_test_authority(&provisioning_anchor_test_bytes(1));
    assert_eq!(sample["exclusiveHostLease"]["byteLength"], json!(0));
    fixture.ledger.authority["exclusiveHostLease"] = sample["exclusiveHostLease"].clone();
    fixture.resign();
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::ExclusiveHostLeaseMalformed,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_stale_intent_digest() {
    // The intent states a digest that is not over its own fields, and the authority repeats
    // that same stated digest, so only the intent's own digest check can refuse it.
    let fixture = host_promotion_authority_intent_vector(&|intent, _| {
        intent["campaignPromotionIntentSha256"] = json!("e".repeat(64));
    });
    assert_eq!(
        fixture.ledger.authority["campaignPromotionIntentSha256"],
        json!("e".repeat(64))
    );
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::CampaignPromotionIntentDigestMismatch,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_authority_intent_digest_alias() {
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    fixture.ledger.authority["campaignPromotionIntentSha256"] = json!("e".repeat(64));
    fixture.resign();
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::AuthorityIntentDigestMismatch,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_stale_lease_digest() {
    // The lease states a digest that is not over its own fields and the intent links that
    // same stated digest, so only the lease's own digest check can refuse it.
    let fixture = host_promotion_authority_intent_vector(&|intent, lease| {
        lease["hostLeaseSha256"] = json!("e".repeat(64));
        intent["exclusiveHostLeaseSha256"] = json!("e".repeat(64));
        host_promotion_authority_test_refresh_intent_digest(intent);
    });
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::ExclusiveHostLeaseDigestMismatch,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_intent_linking_another_lease() {
    let fixture = host_promotion_authority_intent_vector(&|intent, _| {
        intent["exclusiveHostLeaseSha256"] = json!("e".repeat(64));
        host_promotion_authority_test_refresh_intent_digest(intent);
    });
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::IntentExclusiveHostLeaseDigestMismatch,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_intent_root_generation_off_anchor() {
    let fixture = host_promotion_authority_intent_vector(&|intent, _| {
        intent["rootGeneration"] = json!(2);
        host_promotion_authority_test_refresh_intent_digest(intent);
    });
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::IntentRootGenerationAnchorMismatch,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_lease_root_generation_off_anchor() {
    let fixture = host_promotion_authority_intent_vector(&|intent, lease| {
        lease["rootGeneration"] = json!(2);
        host_promotion_authority_test_relink_intent_and_lease(intent, lease);
    });
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::LeaseRootGenerationAnchorMismatch,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_lease_holder_other_process() {
    // The holder keeps the subject's machine, boot, node, and host incarnation and differs
    // only in its process identity, which a comparison of host fields alone would miss.
    let fixture = host_promotion_authority_intent_vector(&|intent, lease| {
        lease["holder"]["process"]["hostPid"] = json!(7);
        host_promotion_authority_test_relink_intent_and_lease(intent, lease);
    });
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::LeaseHolderSubjectMismatch,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_admission_authority_key_spki_digest() {
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    fixture.ledger.authority["admissionAuthorityKey"]["spkiSha256"] = json!("e".repeat(64));
    fixture.resign();
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::AdmissionAuthorityKeyMalformed,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_key_proof_by_another_key() {
    // A different AdmissionAuthority key signs the correct seven-field key-proof preimage.
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    fixture.sign_admission_authority_key_proof_with(
        &EnrollmentRecipeTestSubjectKey::ed25519(75),
        &|_| {},
    );
    fixture.reseal();
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::AdmissionAuthorityKeyProofKeyMismatch,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_key_proof_over_other_preimage() {
    // The authority's own AdmissionAuthority key signs, but over a preimage without
    // machineEnrollmentRoot, so the proof does not bind this authority's machine enrollment
    // root.
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    let key = fixture.admission_authority_key.clone();
    fixture.sign_admission_authority_key_proof_with(&key, &|preimage| {
        preimage
            .as_object_mut()
            .expect("key proof preimage object")
            .remove("machineEnrollmentRoot");
    });
    fixture.reseal();
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::AdmissionAuthorityKeyProofInvalid,
    );
}

const HOST_PROMOTION_TEST_WITNESS_KINDS: [LongLivedRecipeKind; 2] = [
    LongLivedRecipeKind::Runner,
    LongLivedRecipeKind::HostWitness,
];

/// The role whose witness slot is not `kind`'s.
fn host_promotion_test_other_witness_kind(kind: LongLivedRecipeKind) -> LongLivedRecipeKind {
    match kind {
        LongLivedRecipeKind::Runner => LongLivedRecipeKind::HostWitness,
        LongLivedRecipeKind::HostWitness => LongLivedRecipeKind::Runner,
        LongLivedRecipeKind::Machine => unreachable!("Machine fills no witness slot"),
    }
}

/// The default authority fixture with `edit` applied to the witness in `kind`'s slot, that
/// witness's digest and signature recomputed with its own key, and the authority re-signed.
fn host_promotion_authority_witness_vector(
    kind: LongLivedRecipeKind,
    edit: &dyn Fn(&mut Value),
) -> HostPromotionAuthorityTestFixture {
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    fixture.resign_witness(kind, edit);
    fixture
}

#[test]
fn host_promotion_authority_witness_positive_control_accepts_complete_bound_witnesses() {
    let fixture = HostPromotionAuthorityTestFixture::new();
    let lease: Value = serde_json::from_slice(
        &BASE64
            .decode(
                fixture.ledger.authority["exclusiveHostLease"]["bytesBase64"]
                    .as_str()
                    .expect("lease bytes"),
            )
            .expect("lease base64"),
    )
    .expect("lease JSON");
    let schema: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../src/chaos/schema/aimock-bootstrap-v2/host-promotion-witness.v2.schema.json"
    )))
    .expect("witness schema");
    let validator = jsonschema::draft7::new(&schema).expect("witness schema compiles");
    for kind in HOST_PROMOTION_TEST_WITNESS_KINDS {
        let witness = fixture
            .ledger
            .witness_value(host_promotion_test_witness_field(kind));
        assert!(
            validator.is_valid(&witness),
            "{kind:?} witness is schema-valid"
        );
        assert_eq!(witness["witnessRole"], json!(kind.kind()));
        assert_eq!(
            witness["campaignPromotionIntentSha256"],
            fixture.ledger.authority["campaignPromotionIntentSha256"]
        );
        assert_eq!(witness["hostLeaseSha256"], lease["hostLeaseSha256"]);
        assert_eq!(
            witness["provisioningAnchorSha256"],
            fixture.ledger.authority["provisioningAnchorSha256"]
        );
        assert_eq!(witness["validity"], fixture.ledger.authority["validity"]);
        assert_ne!(witness["hostPromotionWitnessSha256"], json!(ZERO_SHA256));
    }
    assert_eq!(
        fixture.verdict(),
        HostPromotionAuthorityTestVerdict::Accepted
    );
    // The resign path the falsifying vectors use accepts when its edit changes nothing.
    for kind in HOST_PROMOTION_TEST_WITNESS_KINDS {
        assert_eq!(
            host_promotion_authority_witness_vector(kind, &|_| {}).verdict(),
            HostPromotionAuthorityTestVerdict::Accepted
        );
    }
}

#[test]
fn host_promotion_authority_witness_positive_control_accepts_witness_windows_wider_than_the_authority()
 {
    // Exact intersection: a witness window that contains the authority's leaves the
    // intersection equal to the authority's window, which the lease still bounds.
    for kind in HOST_PROMOTION_TEST_WITNESS_KINDS {
        let fixture = host_promotion_authority_witness_vector(kind, &|witness| {
            witness["validity"] = json!({"notBeforeBoottime": "5", "expiresAtBoottime": "25"});
        });
        assert_eq!(
            fixture.verdict(),
            HostPromotionAuthorityTestVerdict::Accepted
        );
    }
}

#[test]
fn host_promotion_authority_falsification_rejects_witnesses_in_swapped_slots() {
    // Both witnesses are complete and validly signed by their own keys, but each sits in the
    // other's slot; the enrollment step refuses the slot whose witnessRole does not match.
    let mut fixture = HostPromotionAuthorityTestFixture::new();
    let runner_witness = fixture.ledger.authority["runnerWitness"].clone();
    fixture.ledger.authority["runnerWitness"] = fixture.ledger.authority["hostWitness"].clone();
    fixture.ledger.authority["hostWitness"] = runner_witness;
    fixture.resign();
    assert_eq!(
        fixture.verdict(),
        HostPromotionAuthorityTestVerdict::LedgerRejected(
            HostPromotionLedgerRejectionCode::EnrollmentRecipeForged
        )
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_witness_open_schema() {
    for kind in HOST_PROMOTION_TEST_WITNESS_KINDS {
        let fixture = host_promotion_authority_witness_vector(kind, &|witness| {
            witness["undeclaredWitnessField"] = json!(true);
        });
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::WitnessSchemaViolation,
        );
    }
}

#[test]
fn host_promotion_authority_falsification_rejects_witness_key_not_enrolled() {
    // The witness names and is validly signed by a key of its own role that its enrollment
    // recipe never enrolled.
    for kind in HOST_PROMOTION_TEST_WITNESS_KINDS {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        let unenrolled = EnrollmentRecipeTestSubjectKey::ed25519(93);
        let unenrolled_key = unenrolled.key_value(kind.kind());
        fixture.ledger.sign_witness_with(
            kind,
            &unenrolled,
            kind.kind(),
            host_promotion_test_witness_domain(kind),
            &|witness| witness["key"] = unenrolled_key.clone(),
        );
        fixture.resign();
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::WitnessKeyNotEnrolled,
        );
    }
}

#[test]
fn host_promotion_authority_falsification_rejects_witness_subject_not_enrolled() {
    // The subject keeps its role and host and differs from the enrolled subject only in its
    // process identity.
    for kind in HOST_PROMOTION_TEST_WITNESS_KINDS {
        let fixture = host_promotion_authority_witness_vector(kind, &|witness| {
            witness["subject"]["process"]["hostPid"] = json!(7);
        });
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::WitnessSubjectNotEnrolled,
        );
    }
}

#[test]
fn host_promotion_authority_falsification_rejects_intent_naming_another_host_than_the_witnesses()
 {
    // The intent names another machine, boot, node, or host incarnation than the one both
    // witnesses enrolled on; its digest and every link to it are recomputed, so only the
    // witness host-identity join can refuse it.
    for host_field in ["machineIdSha256", "bootId", "nodeUid", "hostIncarnation"] {
        let fixture = host_promotion_authority_intent_vector(&|intent, _| {
            intent[host_field] = if host_field == "machineIdSha256" {
                json!("9".repeat(64))
            } else {
                json!("other-host")
            };
            host_promotion_authority_test_refresh_intent_digest(intent);
        });
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::WitnessHostIdentityMismatch,
        );
    }
}

#[test]
fn host_promotion_authority_falsification_rejects_witness_naming_another_anchor() {
    for kind in HOST_PROMOTION_TEST_WITNESS_KINDS {
        let fixture = host_promotion_authority_witness_vector(kind, &|witness| {
            witness["provisioningAnchorSha256"] = json!("e".repeat(64));
        });
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::WitnessProvisioningAnchorDigestMismatch,
        );
    }
}

#[test]
fn host_promotion_authority_falsification_rejects_witness_naming_another_intent() {
    for kind in HOST_PROMOTION_TEST_WITNESS_KINDS {
        let fixture = host_promotion_authority_witness_vector(kind, &|witness| {
            witness["campaignPromotionIntentSha256"] = json!("e".repeat(64));
        });
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::WitnessIntentDigestMismatch,
        );
    }
}

#[test]
fn host_promotion_authority_falsification_rejects_witness_naming_another_lease() {
    for kind in HOST_PROMOTION_TEST_WITNESS_KINDS {
        let fixture = host_promotion_authority_witness_vector(kind, &|witness| {
            witness["hostLeaseSha256"] = json!("e".repeat(64));
        });
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::WitnessLeaseDigestMismatch,
        );
    }
}

#[test]
fn host_promotion_authority_falsification_rejects_stale_witness_digest() {
    // The witness states a digest that is not over its own fields, and its own enrolled key
    // signs that stated digest, so only the witness digest check can refuse it.
    for kind in HOST_PROMOTION_TEST_WITNESS_KINDS {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        let field_name = host_promotion_test_witness_field(kind);
        let key = match kind {
            LongLivedRecipeKind::Runner => fixture.ledger.runner_key.clone(),
            _ => fixture.ledger.host_witness_key.clone(),
        };
        let mut witness = fixture.ledger.witness_value(field_name);
        witness["hostPromotionWitnessSha256"] = json!("e".repeat(64));
        host_promotion_test_sign_witness_keeping_digest(
            &mut witness,
            &key,
            kind.kind(),
            host_promotion_test_witness_domain(kind),
        );
        fixture.ledger.set_witness_value(field_name, &witness);
        fixture.resign();
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::WitnessDigestMismatch,
        );
    }
}

#[test]
fn host_promotion_authority_falsification_rejects_witness_signed_by_the_other_role_key() {
    // The other role's enrolled key signs the correct preimage under this slot's own domain
    // and states this slot's role, so the signature names a key this slot never enrolled.
    for kind in HOST_PROMOTION_TEST_WITNESS_KINDS {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        let other_key = match host_promotion_test_other_witness_kind(kind) {
            LongLivedRecipeKind::Runner => fixture.ledger.runner_key.clone(),
            _ => fixture.ledger.host_witness_key.clone(),
        };
        fixture.ledger.sign_witness_with(
            kind,
            &other_key,
            kind.kind(),
            host_promotion_test_witness_domain(kind),
            &|_| {},
        );
        fixture.resign();
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::WitnessSignatureKeyNotEnrolled,
        );
    }
}

#[test]
fn host_promotion_authority_falsification_rejects_witness_signature_bytes_from_the_other_role_key()
 {
    // The signature states this slot's enrolled key, but its bytes were made by the other
    // role's enrolled key over the correct preimage and domain.
    for kind in HOST_PROMOTION_TEST_WITNESS_KINDS {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        let other_key = match host_promotion_test_other_witness_kind(kind) {
            LongLivedRecipeKind::Runner => fixture.ledger.runner_key.clone(),
            _ => fixture.ledger.host_witness_key.clone(),
        };
        let field_name = host_promotion_test_witness_field(kind);
        let mut witness = fixture.ledger.witness_value(field_name);
        let honest_signature = witness["signature"].clone();
        host_promotion_test_sign_witness(
            &mut witness,
            &other_key,
            kind.kind(),
            host_promotion_test_witness_domain(kind),
        );
        let mut forged = honest_signature;
        forged["signatureBase64"] = witness["signature"]["signatureBase64"].clone();
        witness["signature"] = forged;
        fixture.ledger.set_witness_value(field_name, &witness);
        fixture.resign();
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::WitnessSignatureInvalid,
        );
    }
}

#[test]
fn host_promotion_authority_falsification_rejects_witness_signed_over_the_other_witness_domain()
{
    // The slot's own enrolled key signs the correct preimage, but under the other witness
    // role's signature domain.
    for kind in HOST_PROMOTION_TEST_WITNESS_KINDS {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        let key = match kind {
            LongLivedRecipeKind::Runner => fixture.ledger.runner_key.clone(),
            _ => fixture.ledger.host_witness_key.clone(),
        };
        fixture.ledger.sign_witness_with(
            kind,
            &key,
            kind.kind(),
            host_promotion_test_witness_domain(host_promotion_test_other_witness_kind(kind)),
            &|_| {},
        );
        fixture.resign();
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::WitnessSignatureInvalid,
        );
    }
}

#[test]
fn host_promotion_authority_falsification_rejects_disjoint_witness_validity() {
    // Each witness window is well formed but shares no instant with the authority's and the
    // lease's window.
    for kind in HOST_PROMOTION_TEST_WITNESS_KINDS {
        let fixture = host_promotion_authority_witness_vector(kind, &|witness| {
            witness["validity"] = json!({"notBeforeBoottime": "30", "expiresAtBoottime": "40"});
        });
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::ValidityIntersectionEmpty,
        );
    }
}

#[test]
fn host_promotion_authority_falsification_rejects_disjoint_lease_validity() {
    let fixture = host_promotion_authority_intent_vector(&|intent, lease| {
        lease["validity"] = json!({"notBeforeBoottime": "30", "expiresAtBoottime": "40"});
        host_promotion_authority_test_relink_intent_and_lease(intent, lease);
    });
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::ValidityIntersectionEmpty,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_authority_outliving_a_witness() {
    // The witness window ends before the authority's, so the authority would stay valid after
    // the witness that vouched for it expired.
    for kind in HOST_PROMOTION_TEST_WITNESS_KINDS {
        let fixture = host_promotion_authority_witness_vector(kind, &|witness| {
            witness["validity"] = json!({"notBeforeBoottime": "10", "expiresAtBoottime": "18"});
        });
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::ValidityIntersectionMismatch,
        );
    }
}

#[test]
fn host_promotion_authority_falsification_rejects_authority_starting_before_the_lease() {
    let fixture = host_promotion_authority_intent_vector(&|intent, lease| {
        lease["validity"] = json!({"notBeforeBoottime": "12", "expiresAtBoottime": "20"});
        host_promotion_authority_test_relink_intent_and_lease(intent, lease);
    });
    assert_host_promotion_authority_rejection(
        &fixture,
        HostPromotionAuthorityRejectionCode::ValidityIntersectionMismatch,
    );
}

#[test]
fn host_promotion_authority_falsification_rejects_wrong_schema_or_tag() {
    for field_name in ["schemaVersion", "tag"] {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        fixture.ledger.authority[field_name] = Value::String("wrong".to_owned());
        fixture.resign();
        assert_eq!(
            fixture.verdict(),
            HostPromotionAuthorityTestVerdict::ProvisioningRejected(
                ProvisioningAnchorRejectionCode::AuthoritySchemaViolation
            )
        );
    }
}

#[test]
fn host_promotion_authority_rejection_code_emitter_audit_reports_thirty_nine_emitters() {
    const ALL_CODES: [HostPromotionAuthorityRejectionCode; 39] = [
        HostPromotionAuthorityRejectionCode::RunnerSignatureMissing,
        HostPromotionAuthorityRejectionCode::HostWitnessSignatureMissing,
        HostPromotionAuthorityRejectionCode::RunnerKeyNotEnrolled,
        HostPromotionAuthorityRejectionCode::HostWitnessKeyNotEnrolled,
        HostPromotionAuthorityRejectionCode::SignatureRoleSubstitution,
        HostPromotionAuthorityRejectionCode::AdmissionAuthorityRoleMismatch,
        HostPromotionAuthorityRejectionCode::AdmissionAuthorityKeyRoleMismatch,
        HostPromotionAuthorityRejectionCode::AdmissionAuthorityKeyProofRoleMismatch,
        HostPromotionAuthorityRejectionCode::ProvisioningAnchorDomainDigestMismatch,
        HostPromotionAuthorityRejectionCode::ValidityWindowInverted,
        HostPromotionAuthorityRejectionCode::ValidityNotYetValid,
        HostPromotionAuthorityRejectionCode::ValidityExpired,
        HostPromotionAuthorityRejectionCode::AuthorityDigestMismatch,
        HostPromotionAuthorityRejectionCode::RunnerSignatureInvalid,
        HostPromotionAuthorityRejectionCode::HostWitnessSignatureInvalid,
        HostPromotionAuthorityRejectionCode::CampaignPromotionIntentMalformed,
        HostPromotionAuthorityRejectionCode::ExclusiveHostLeaseMalformed,
        HostPromotionAuthorityRejectionCode::CampaignPromotionIntentDigestMismatch,
        HostPromotionAuthorityRejectionCode::AuthorityIntentDigestMismatch,
        HostPromotionAuthorityRejectionCode::ExclusiveHostLeaseDigestMismatch,
        HostPromotionAuthorityRejectionCode::IntentExclusiveHostLeaseDigestMismatch,
        HostPromotionAuthorityRejectionCode::IntentRootGenerationAnchorMismatch,
        HostPromotionAuthorityRejectionCode::LeaseRootGenerationAnchorMismatch,
        HostPromotionAuthorityRejectionCode::LeaseHolderSubjectMismatch,
        HostPromotionAuthorityRejectionCode::AdmissionAuthorityKeyMalformed,
        HostPromotionAuthorityRejectionCode::AdmissionAuthorityKeyProofKeyMismatch,
        HostPromotionAuthorityRejectionCode::AdmissionAuthorityKeyProofInvalid,
        HostPromotionAuthorityRejectionCode::WitnessSchemaViolation,
        HostPromotionAuthorityRejectionCode::WitnessKeyNotEnrolled,
        HostPromotionAuthorityRejectionCode::WitnessSubjectNotEnrolled,
        HostPromotionAuthorityRejectionCode::WitnessHostIdentityMismatch,
        HostPromotionAuthorityRejectionCode::WitnessProvisioningAnchorDigestMismatch,
        HostPromotionAuthorityRejectionCode::WitnessIntentDigestMismatch,
        HostPromotionAuthorityRejectionCode::WitnessLeaseDigestMismatch,
        HostPromotionAuthorityRejectionCode::WitnessDigestMismatch,
        HostPromotionAuthorityRejectionCode::WitnessSignatureKeyNotEnrolled,
        HostPromotionAuthorityRejectionCode::WitnessSignatureInvalid,
        HostPromotionAuthorityRejectionCode::ValidityIntersectionEmpty,
        HostPromotionAuthorityRejectionCode::ValidityIntersectionMismatch,
    ];
    let production_source = audited_authority_source!("fn verify_host_promotion_authority("; "../host_promotion.rs");
    let declaration = production_source
        .split_once("enum HostPromotionAuthorityRejectionCode {")
        .and_then(|(_, remainder)| remainder.split_once("}\n\n#[derive(Debug)]"))
        .expect("authority rejection declaration has a stable boundary")
        .0;
    let declared = declaration
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.trim_end_matches(','))
        .collect::<BTreeSet<_>>();
    assert_eq!(
        declared.len(),
        39,
        "declared authority rejection-code count drifted"
    );
    for code in ALL_CODES {
        let code_name = format!("{code:?}");
        assert!(
            declared.contains(code_name.as_str()),
            "emitter audit omits {code:?}"
        );
        let emitter = format!("HostPromotionAuthorityRejectionCode::{code:?}");
        assert!(
            production_source.contains(&emitter),
            "declared authority rejection {code:?} has no production emitter",
        );
    }
}
