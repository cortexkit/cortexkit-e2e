
#[test]
fn status_carrier_vector_rejects_payload_projection_not_derived_from_exact_bytes() {
    let mut fixture = status_carrier_test_fixture();
    fixture.frames[0].payload["tag"] = "BootstrapTrustStatusRecipe".into();
    assert_eq!(
        fixture.verdict(),
        BootstrapStatusCarrierVectorVerdict::Rejected(
            BootstrapStatusCarrierVectorRejectionCode::RecipeSchemaInvalid
        )
    );
}

#[test]
fn status_carrier_vector_rejects_recipe_schema_violation() {
    let mut fixture = status_carrier_test_fixture();
    fixture
        .frame_mut(BootstrapStatusRecipeArm::TrustStatus)
        .payload
        .as_object_mut()
        .expect("status recipe object")
        .insert("unregisteredAuthority".to_owned(), true.into());
    fixture.resign_recipe(BootstrapStatusRecipeArm::TrustStatus);
    assert_eq!(
        fixture.verdict(),
        BootstrapStatusCarrierVectorVerdict::Rejected(
            BootstrapStatusCarrierVectorRejectionCode::RecipeSchemaInvalid
        )
    );
}

#[test]
fn status_carrier_vector_rejects_recipe_digest_mismatch() {
    let mut fixture = status_carrier_test_fixture();
    let frame = fixture.frame_mut(BootstrapStatusRecipeArm::TrustStatus);
    frame.payload["statusRecipeSha256"] = "11".repeat(32).into();
    status_test_sync_frame_bytes(frame);
    assert_eq!(
        fixture.verdict(),
        BootstrapStatusCarrierVectorVerdict::Rejected(
            BootstrapStatusCarrierVectorRejectionCode::RecipeDigestMismatch
        )
    );
}

#[test]
fn status_carrier_vector_rejects_subject_and_key_role_mismatch() {
    let mut fixture = status_carrier_test_fixture();
    fixture
        .frame_mut(BootstrapStatusRecipeArm::TrustStatus)
        .payload["subjectKey"] =
        EnrollmentRecipeTestSubjectKey::ed25519(94).key_value("HostWitness");
    fixture.resign_recipe(BootstrapStatusRecipeArm::TrustStatus);
    assert_eq!(
        fixture.verdict(),
        BootstrapStatusCarrierVectorVerdict::Rejected(
            BootstrapStatusCarrierVectorRejectionCode::SubjectRoleMismatch
        )
    );
}

#[test]
fn status_carrier_vector_rejects_subject_key_digest_mismatch() {
    let mut fixture = status_carrier_test_fixture();
    fixture
        .frame_mut(BootstrapStatusRecipeArm::TrustStatus)
        .payload["subjectKey"]["spkiSha256"] = "11".repeat(32).into();
    fixture.resign_recipe(BootstrapStatusRecipeArm::TrustStatus);
    assert_eq!(
        fixture.verdict(),
        BootstrapStatusCarrierVectorVerdict::Rejected(
            BootstrapStatusCarrierVectorRejectionCode::SubjectKeyInvalid
        )
    );
}

#[test]
fn status_carrier_vector_rejects_activation_record_alias_mismatch() {
    let mut fixture = status_carrier_test_fixture();
    fixture.replace_first(
        BootstrapStatusRecipeArm::RunnerEnrollment,
        BootstrapStatusRecipeArm::RunnerEnrollment,
        EnrollmentRecipeTestSubjectKey::ed25519(95),
        StatusPopTestMutation::ActivationAliasMismatch,
    );
    assert_eq!(
        fixture.verdict(),
        BootstrapStatusCarrierVectorVerdict::Rejected(
            BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid
        )
    );
}

#[test]
fn status_carrier_vector_rejects_pop_action_cross_join_mismatch() {
    let mut fixture = status_carrier_test_fixture();
    fixture.replace_first(
        BootstrapStatusRecipeArm::RunnerEnrollment,
        BootstrapStatusRecipeArm::RunnerEnrollment,
        EnrollmentRecipeTestSubjectKey::ed25519(96),
        StatusPopTestMutation::ActionJoinMismatch,
    );
    assert_eq!(
        fixture.verdict(),
        BootstrapStatusCarrierVectorVerdict::Rejected(
            BootstrapStatusCarrierVectorRejectionCode::PopWitnessInvalid
        )
    );
}

#[test]
fn status_carrier_vector_rejects_pop_bound_to_another_fence() {
    let mut fixture = status_carrier_test_fixture();
    fixture.replace_first(
        BootstrapStatusRecipeArm::RunnerEnrollment,
        BootstrapStatusRecipeArm::RunnerEnrollment,
        EnrollmentRecipeTestSubjectKey::ed25519(100),
        StatusPopTestMutation::FenceMismatch,
    );
    assert_eq!(
        fixture.verdict(),
        BootstrapStatusCarrierVectorVerdict::Rejected(
            BootstrapStatusCarrierVectorRejectionCode::PopWitnessInvalid
        )
    );
}

#[test]
fn status_carrier_vector_rejects_second_pop_copy_outside_sole_evidence_field() {
    let mut fixture = status_carrier_test_fixture();
    fixture.replace_first(
        BootstrapStatusRecipeArm::RunnerEnrollment,
        BootstrapStatusRecipeArm::RunnerEnrollment,
        EnrollmentRecipeTestSubjectKey::ed25519(99),
        StatusPopTestMutation::SecondPopCopy,
    );
    assert_eq!(
        fixture.verdict(),
        BootstrapStatusCarrierVectorVerdict::Rejected(
            BootstrapStatusCarrierVectorRejectionCode::PopWitnessInvalid
        )
    );
}

#[test]
fn status_carrier_vector_rejects_pop_digest_mismatch() {
    let mut fixture = status_carrier_test_fixture();
    fixture.replace_first(
        BootstrapStatusRecipeArm::RunnerEnrollment,
        BootstrapStatusRecipeArm::RunnerEnrollment,
        EnrollmentRecipeTestSubjectKey::ed25519(97),
        StatusPopTestMutation::DigestMismatch,
    );
    assert_eq!(
        fixture.verdict(),
        BootstrapStatusCarrierVectorVerdict::Rejected(
            BootstrapStatusCarrierVectorRejectionCode::PopDigestMismatch
        )
    );
}

#[test]
fn status_carrier_vector_rejects_invalid_subject_pop_signature() {
    let mut fixture = status_carrier_test_fixture();
    fixture.replace_first(
        BootstrapStatusRecipeArm::RunnerEnrollment,
        BootstrapStatusRecipeArm::RunnerEnrollment,
        EnrollmentRecipeTestSubjectKey::ed25519(98),
        StatusPopTestMutation::InvalidSubjectSignature,
    );
    assert_eq!(
        fixture.verdict(),
        BootstrapStatusCarrierVectorVerdict::Rejected(
            BootstrapStatusCarrierVectorRejectionCode::PopSignatureInvalid
        )
    );
}

#[test]
fn status_carrier_vector_rejection_code_emitter_audit_reports_nineteen_emitters() {
    const ALL_CODES: [BootstrapStatusCarrierVectorRejectionCode; 19] = [
        BootstrapStatusCarrierVectorRejectionCode::CardinalityBelowMinimum,
        BootstrapStatusCarrierVectorRejectionCode::CardinalityAboveMaximum,
        BootstrapStatusCarrierVectorRejectionCode::VectorLengthMismatch,
        BootstrapStatusCarrierVectorRejectionCode::ElementDigestMismatch,
        BootstrapStatusCarrierVectorRejectionCode::FrameClassMismatch,
        BootstrapStatusCarrierVectorRejectionCode::SchemaRouteMismatch,
        BootstrapStatusCarrierVectorRejectionCode::AdmissionRootSignatureMissing,
        BootstrapStatusCarrierVectorRejectionCode::AdmissionRootSignatureInvalid,
        BootstrapStatusCarrierVectorRejectionCode::RecipeSchemaInvalid,
        BootstrapStatusCarrierVectorRejectionCode::RecipeDigestMismatch,
        BootstrapStatusCarrierVectorRejectionCode::SubjectRoleMismatch,
        BootstrapStatusCarrierVectorRejectionCode::SubjectKeyInvalid,
        BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
        BootstrapStatusCarrierVectorRejectionCode::PopWitnessInvalid,
        BootstrapStatusCarrierVectorRejectionCode::PopDigestMismatch,
        BootstrapStatusCarrierVectorRejectionCode::PopSignatureInvalid,
        BootstrapStatusCarrierVectorRejectionCode::HostWitnessEnrollmentMissing,
        BootstrapStatusCarrierVectorRejectionCode::HostWitnessEnrollmentDuplicate,
        BootstrapStatusCarrierVectorRejectionCode::CapExceeded,
    ];
    let production_source = audited_authority_source!("fn verify_bootstrap_status_carriers("; "../status_carriers.rs");
    let declaration = production_source
        .split_once("enum BootstrapStatusCarrierVectorRejectionCode {")
        .and_then(|(_, remainder)| {
            remainder.split_once(
                "}\n\n#[derive(Debug)]\nstruct BootstrapStatusCarrierVectorRejection",
            )
        })
        .expect("status vector rejection declaration has a stable boundary")
        .0;
    let declared = declaration
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.trim_end_matches(','))
        .collect::<BTreeSet<_>>();
    assert_eq!(
        declared.len(),
        ALL_CODES.len(),
        "rejection denominator drifted"
    );
    for code in ALL_CODES {
        let name = format!("{code:?}");
        assert!(declared.contains(name.as_str()));
        assert!(
            production_source.contains(&format!(
                "BootstrapStatusCarrierVectorRejectionCode::{code:?}"
            )),
            "declared status vector rejection {code:?} has no production emitter"
        );
    }
}

#[test]
fn roster_carrier_vector_accepts_one_semantically_verified_genesis() {
    let fixture = trust_roster_test_fixture(false);
    assert_eq!(
        fixture.vector_verdict(),
        BootstrapRosterCarrierVectorVerdict::Accepted
    );
    let verified = fixture
        .verify_vectors()
        .expect("one valid roster carrier mints both bounded vectors");
    assert_eq!(verified.roster_carriers.as_slice().len(), 1);
    assert_eq!(verified.roster_carrier_digests.as_slice().len(), 1);
    assert_eq!(verified.final_roster.roster_version, 1);
    assert_eq!(
        verified.roster_carrier_digests.as_slice()[0].0,
        <[u8; 32]>::from(Sha256Hasher::digest(
            &verified.roster_carriers.as_slice()[0].bytes
        ))
    );
}

#[test]
fn roster_carrier_vector_accepts_two_element_genesis_rotation_chain() {
    let fixture = trust_roster_test_fixture(true);
    assert_eq!(
        fixture.vector_verdict(),
        BootstrapRosterCarrierVectorVerdict::Accepted
    );
    let verified = fixture
        .verify_vectors()
        .expect("genesis plus rotation mints both bounded vectors");
    assert_eq!(verified.roster_carriers.as_slice().len(), 2);
    assert_eq!(verified.roster_carrier_digests.as_slice().len(), 2);
    assert_eq!(verified.final_roster.roster_version, 2);
}

#[test]
fn roster_carrier_vector_rejects_cardinality_below_one() {
    let fixture = trust_roster_test_fixture(false);
    assert_eq!(
        bootstrap_roster_carrier_vector_verdict(
            UnverifiedBootstrapRosterCarrierVectors {
                carriers: Vec::new(),
                digests: Vec::new(),
            },
            fixture.local_anchors(),
        ),
        BootstrapRosterCarrierVectorVerdict::Rejected(
            BootstrapRosterCarrierVectorRejectionCode::CardinalityBelowMinimum
        )
    );
}

#[test]
fn roster_carrier_vector_rejects_cardinality_above_four() {
    let fixture = trust_roster_test_fixture(false);
    let frame = fixture
        .accumulated
        .prior_frames
        .iter()
        .find(|frame| frame.frame_kind == "RosterRecord")
        .expect("genesis roster frame");
    assert_eq!(
        bootstrap_roster_carrier_vector_verdict(
            UnverifiedBootstrapRosterCarrierVectors {
                carriers: vec![frame; 5],
                digests: vec![frame.payload_sha256.clone(); 5],
            },
            fixture.local_anchors(),
        ),
        BootstrapRosterCarrierVectorVerdict::Rejected(
            BootstrapRosterCarrierVectorRejectionCode::CardinalityAboveMaximum
        )
    );
}

#[test]
fn roster_carrier_vector_rejects_byte_and_digest_vector_length_mismatch() {
    let fixture = trust_roster_test_fixture(false);
    let mut selected = selected_bootstrap_roster_carrier_vectors(&fixture.accumulated);
    selected.digests.clear();
    assert_eq!(
        bootstrap_roster_carrier_vector_verdict(selected, fixture.local_anchors()),
        BootstrapRosterCarrierVectorVerdict::Rejected(
            BootstrapRosterCarrierVectorRejectionCode::VectorLengthMismatch
        )
    );

    let mut selected = selected_bootstrap_roster_carrier_vectors(&fixture.accumulated);
    selected.digests.clear();
    match verify_bootstrap_roster_carrier_vectors(selected, fixture.local_anchors()) {
        Err(BootstrapRosterCarrierVerificationRejection::Vector(error)) => {
            assert!(!error.detail.is_empty());
        }
        _ => panic!("length mismatch must emit a vector rejection with detail"),
    }
}

#[test]
fn roster_carrier_vector_rejects_payload_sha256_not_hashing_exact_bytes() {
    let mut fixture = trust_roster_test_fixture(false);
    fixture
        .accumulated
        .prior_frames
        .iter_mut()
        .find(|frame| frame.frame_kind == "RosterRecord")
        .expect("genesis roster frame")
        .payload_sha256 = ZERO_SHA256.to_owned();
    assert_eq!(
        fixture.vector_verdict(),
        BootstrapRosterCarrierVectorVerdict::Rejected(
            BootstrapRosterCarrierVectorRejectionCode::ElementDigestMismatch
        )
    );
}

#[test]
fn roster_carrier_vector_rejects_digest_element_not_hashing_exact_bytes() {
    let fixture = trust_roster_test_fixture(false);
    let mut selected = selected_bootstrap_roster_carrier_vectors(&fixture.accumulated);
    selected.digests[0] = ZERO_SHA256.to_owned();
    assert_eq!(
        bootstrap_roster_carrier_vector_verdict(selected, fixture.local_anchors()),
        BootstrapRosterCarrierVectorVerdict::Rejected(
            BootstrapRosterCarrierVectorRejectionCode::ElementDigestMismatch
        )
    );
}

#[test]
fn roster_carrier_vector_rejects_another_frame_class_in_the_roster_set() {
    let fixture = trust_roster_test_fixture(false);
    let frame = fixture
        .accumulated
        .prior_frames
        .iter()
        .find(|frame| frame.frame_kind == "EnrollmentStatusRecord")
        .expect("status frame exists outside the roster set");
    assert_eq!(
        bootstrap_roster_carrier_vector_verdict(
            UnverifiedBootstrapRosterCarrierVectors {
                carriers: vec![frame],
                digests: vec![frame.payload_sha256.clone()],
            },
            fixture.local_anchors(),
        ),
        BootstrapRosterCarrierVectorVerdict::Rejected(
            BootstrapRosterCarrierVectorRejectionCode::FrameClassMismatch
        )
    );
}

#[test]
fn roster_carrier_vector_rejects_schema_outside_both_catalog_roster_routes() {
    let mut fixture = trust_roster_test_fixture(false);
    fixture
        .accumulated
        .prior_frames
        .iter_mut()
        .find(|frame| frame.frame_kind == "RosterRecord")
        .expect("genesis roster frame")
        .schema_id = "chaos.bootstrap-trust-status-recipe/v2".to_owned();
    assert_eq!(
        fixture.vector_verdict(),
        BootstrapRosterCarrierVectorVerdict::Rejected(
            BootstrapRosterCarrierVectorRejectionCode::SchemaRouteMismatch
        )
    );
}

#[test]
fn roster_carrier_vector_rejects_roster_specific_cap_exceeded() {
    let mut fixture = trust_roster_test_fixture(false);
    let frame = fixture
        .accumulated
        .prior_frames
        .iter_mut()
        .find(|frame| frame.frame_kind == "RosterRecord")
        .expect("genesis roster frame");
    frame.payload_bytes = vec![b'x'; MAX_BOOTSTRAP_ROSTER_CARRIER_BYTES + 1];
    frame.payload_sha256 = digest(&frame.payload_bytes);
    assert_eq!(
        fixture.vector_verdict(),
        BootstrapRosterCarrierVectorVerdict::Rejected(
            BootstrapRosterCarrierVectorRejectionCode::CapExceeded
        )
    );
}

#[test]
fn roster_carrier_exact_replay_is_rejected_by_chain_semantics_not_duplicate_policy() {
    let fixture = trust_roster_test_fixture(false);
    let frame = fixture
        .accumulated
        .prior_frames
        .iter()
        .find(|frame| frame.frame_kind == "RosterRecord")
        .expect("genesis roster frame");
    assert_eq!(
        bootstrap_roster_carrier_vector_verdict(
            UnverifiedBootstrapRosterCarrierVectors {
                carriers: vec![frame, frame],
                digests: vec![frame.payload_sha256.clone(); 2],
            },
            fixture.local_anchors(),
        ),
        BootstrapRosterCarrierVectorVerdict::TrustRosterRejected(
            BootstrapTrustRosterRejectionCode::ForbiddenRosterPolicyEscape
        )
    );
}

#[test]
fn roster_carrier_vector_rejection_code_emitter_audit_reports_seven_emitters() {
    const ALL_CODES: [BootstrapRosterCarrierVectorRejectionCode; 7] = [
        BootstrapRosterCarrierVectorRejectionCode::CardinalityBelowMinimum,
        BootstrapRosterCarrierVectorRejectionCode::CardinalityAboveMaximum,
        BootstrapRosterCarrierVectorRejectionCode::VectorLengthMismatch,
        BootstrapRosterCarrierVectorRejectionCode::ElementDigestMismatch,
        BootstrapRosterCarrierVectorRejectionCode::FrameClassMismatch,
        BootstrapRosterCarrierVectorRejectionCode::SchemaRouteMismatch,
        BootstrapRosterCarrierVectorRejectionCode::CapExceeded,
    ];
    let production_source = audited_authority_source!("fn verify_bootstrap_roster_carriers("; "../trust_roster.rs");
    let declaration = production_source
        .split_once("enum BootstrapRosterCarrierVectorRejectionCode {")
        .and_then(|(_, remainder)| {
            remainder.split_once(
                "}\n\n#[derive(Debug)]\nstruct BootstrapRosterCarrierVectorRejection",
            )
        })
        .expect("roster vector rejection declaration has a stable boundary")
        .0;
    let declared = declaration
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.trim_end_matches(','))
        .collect::<BTreeSet<_>>();
    assert_eq!(
        declared.len(),
        ALL_CODES.len(),
        "rejection denominator drifted"
    );
    for code in ALL_CODES {
        let name = format!("{code:?}");
        assert!(declared.contains(name.as_str()));
        assert!(
            production_source.contains(&format!(
                "BootstrapRosterCarrierVectorRejectionCode::{code:?}"
            )),
            "declared roster vector rejection {code:?} has no production emitter"
        );
    }
}

#[test]
fn trust_roster_genesis_accepts_marker_anchored_ed25519_two_of_two() {
    let fixture = trust_roster_test_fixture(false);
    assert_eq!(fixture.verdict(), BootstrapTrustRosterVerdict::Accepted);
    let verified = fixture.verify().expect("valid genesis roster verifies");
    assert_eq!(verified.roster_version, 1);
    assert_eq!(verified.campaign_ca.role, "CampaignCa");
    assert_eq!(verified.admission_signer.role, "AdmissionSigner");
    assert_ne!(
        verified.campaign_ca.spki_der,
        verified.admission_signer.spki_der
    );
}

#[test]
fn trust_roster_rotation_accepts_increment_and_all_three_ed25519_signatures() {
    let fixture = trust_roster_test_fixture(true);
    assert_eq!(fixture.verdict(), BootstrapTrustRosterVerdict::Accepted);
    let verified = fixture.verify().expect("valid rotation verifies");
    assert_eq!(verified.roster_version, 2);
    assert_eq!(verified.campaign_ca.key_id, "campaign-ca-2");
    assert_eq!(verified.admission_signer.key_id, "admission-signer-2");
}

trust_roster_mutation_test!(
    trust_roster_genesis_rejects_local_marker_mismatch,
    rotation = false,
    roster = 0,
    rejects = GenesisMarkerMismatch,
    |recipe| {
        recipe.insert("activeMarkerDigest".to_owned(), "11".repeat(32).into());
    }
);
trust_roster_mutation_test!(
    trust_roster_genesis_rejects_version_other_than_one,
    rotation = false,
    roster = 0,
    rejects = GenesisRosterVersionMismatch,
    |recipe| {
        recipe.insert("rosterVersion".to_owned(), 2_u64.into());
    }
);
trust_roster_mutation_test!(
    trust_roster_genesis_rejects_policy_substitution,
    rotation = false,
    roster = 0,
    rejects = RosterPolicyMismatch,
    |recipe| {
        recipe.insert("policy".to_owned(), "OneOfTwo".into());
    }
);
trust_roster_mutation_test!(
    trust_roster_genesis_rejects_missing_campaign_ca_signature,
    rotation = false,
    roster = 0,
    rejects = MissingCampaignCaSignature,
    |recipe| {
        recipe.remove("campaignCaSignature");
    }
);
trust_roster_mutation_test!(
    trust_roster_genesis_rejects_missing_admission_signer_signature,
    rotation = false,
    roster = 0,
    rejects = MissingAdmissionSignerSignature,
    |recipe| {
        recipe.remove("admissionSignerSignature");
    }
);
trust_roster_mutation_test!(
    trust_roster_genesis_rejects_duplicate_control_root_key,
    rotation = false,
    roster = 0,
    rejects = DuplicateControlRootKey,
    |recipe| {
        trust_roster_test_duplicate_control_root(recipe, "campaignCa", "admissionSigner");
    }
);
trust_roster_mutation_test!(
    trust_roster_genesis_rejects_roster_digest_mismatch,
    rotation = false,
    roster = 0,
    rejects = RosterDigestMismatch,
    |recipe| {
        recipe.insert("rosterSha256".to_owned(), "11".repeat(32).into());
    }
);
trust_roster_mutation_test!(
    trust_roster_genesis_rejects_recipe_digest_mismatch,
    rotation = false,
    roster = 0,
    rejects = RecipeDigestMismatch,
    |recipe| {
        recipe.insert(
            "rosterGenesisRecipeSha256".to_owned(),
            "11".repeat(32).into(),
        );
    }
);
trust_roster_mutation_test!(
    trust_roster_genesis_rejects_invalid_campaign_ca_signature,
    rotation = false,
    roster = 0,
    rejects = SignatureVerificationFailed,
    |recipe| {
        trust_roster_test_invalidate_signature(recipe, "campaignCaSignature");
    }
);
trust_roster_mutation_test!(
    trust_roster_genesis_rejects_invalid_admission_signer_signature,
    rotation = false,
    roster = 0,
    rejects = SignatureVerificationFailed,
    |recipe| {
        trust_roster_test_invalidate_signature(recipe, "admissionSignerSignature");
    }
);
trust_roster_mutation_test!(
    trust_roster_genesis_rejects_missing_controller_root,
    rotation = false,
    roster = 0,
    rejects = MalformedControlRootSpki,
    |recipe| {
        recipe.remove("controller");
    }
);
trust_roster_mutation_test!(
    trust_roster_genesis_names_missing_controller_pop_signature,
    rotation = false,
    roster = 0,
    rejects = MissingControllerPopSignature,
    |recipe| {
        recipe.remove("controllerPopSignature");
    }
);
trust_roster_mutation_test!(
    trust_roster_genesis_rejects_controller_role_substitution,
    rotation = false,
    roster = 0,
    rejects = ControlRootRoleSubstitution,
    |recipe| {
        trust_roster_test_nested_object_mut(recipe, "controller")
            .insert("role".to_owned(), "AdmissionSigner".into());
    }
);
trust_roster_mutation_test!(
    trust_roster_genesis_rejects_non_ed25519_controller,
    rotation = false,
    roster = 0,
    rejects = ControlRootAlgorithmMismatch,
    |recipe| {
        trust_roster_test_nested_object_mut(recipe, "controller")
            .insert("algorithm".to_owned(), "EcdsaP256Sha256LowS".into());
    }
);
trust_roster_mutation_test!(
    trust_roster_genesis_recipe_digest_covers_controller_root,
    rotation = false,
    roster = 0,
    rejects = RecipeDigestMismatch,
    |recipe| {
        trust_roster_test_nested_object_mut(recipe, "controller")
            .insert("keyId".to_owned(), "controller-substituted".into());
        // The roster digest also covers the controller and is checked first, so it is
        // recomputed here to leave the recipe digest as the only stale value.
        trust_roster_test_refresh_roster_digest(
            recipe,
            ["campaignCa", "admissionSigner", "controller", "policy"],
            "rosterSha256",
        );
    }
);

trust_roster_mutation_test!(
    trust_roster_rotation_names_missing_old_campaign_ca_signature,
    rotation = true,
    roster = 1,
    rejects = MissingOldCampaignCaSignature,
    |recipe| {
        recipe.remove("oldCampaignCaSignature");
    }
);
trust_roster_mutation_test!(
    trust_roster_rotation_names_missing_old_admission_signer_signature,
    rotation = true,
    roster = 1,
    rejects = MissingOldAdmissionSignerSignature,
    |recipe| {
        recipe.remove("oldAdmissionSignerSignature");
    }
);
trust_roster_mutation_test!(
    trust_roster_rotation_names_missing_new_marker_ceremony_signature,
    rotation = true,
    roster = 1,
    rejects = MissingNewMarkerCeremonySignature,
    |recipe| {
        recipe.remove("newMarkerCeremonySignature");
    }
);
trust_roster_mutation_test!(
    trust_roster_rotation_rejects_missing_new_controller_root,
    rotation = true,
    roster = 1,
    rejects = MalformedControlRootSpki,
    |recipe| {
        recipe.remove("newController");
    }
);
trust_roster_mutation_test!(
    trust_roster_rotation_names_missing_new_controller_pop_signature,
    rotation = true,
    roster = 1,
    rejects = MissingNewControllerPopSignature,
    |recipe| {
        recipe.remove("newControllerPopSignature");
    }
);
trust_roster_mutation_test!(
    trust_roster_rotation_rejects_new_controller_role_substitution,
    rotation = true,
    roster = 1,
    rejects = ControlRootRoleSubstitution,
    |recipe| {
        trust_roster_test_nested_object_mut(recipe, "newController")
            .insert("role".to_owned(), "CampaignCa".into());
    }
);
trust_roster_mutation_test!(
    trust_roster_rotation_recipe_digest_covers_new_controller_root,
    rotation = true,
    roster = 1,
    rejects = RecipeDigestMismatch,
    |recipe| {
        trust_roster_test_nested_object_mut(recipe, "newController")
            .insert("keyId".to_owned(), "controller-substituted".into());
        trust_roster_test_refresh_roster_digest(
            recipe,
            [
                "newCampaignCa",
                "newAdmissionSigner",
                "newController",
                "newPolicy",
            ],
            "newRosterSha256",
        );
    }
);

fn trust_roster_test_refresh_roster_digest(
    recipe: &mut Map<String, Value>,
    [campaign_ca, admission_signer, controller, policy]: [&str; 4],
    digest_field: &str,
) {
    let roster_sha256 = trust_roster_test_roster_digest(
        &recipe[campaign_ca],
        &recipe[admission_signer],
        &recipe[controller],
        recipe[policy].as_str().expect("roster policy"),
    );
    recipe.insert(digest_field.to_owned(), roster_sha256.into());
}

/// Verifies a genesis, and a rotation when one is named, built around the given controller
/// specifications. It calls the genesis and rotation verifiers directly so that each vector
/// reaches the semantic check it targets rather than stopping at the frame schema.
fn trust_roster_test_verify_controllers(
    genesis_controller: &TrustRosterTestController,
    rotation_controller: Option<&TrustRosterTestController>,
) -> Result<VerifiedBootstrapTrustRoster, BootstrapTrustRosterRejectionCode> {
    let keys = TrustRosterTestKeys::fixed();
    let active_marker = trust_roster_test_marker();
    let active_marker_digest = active_marker.active_marker_digest.clone();
    let genesis_recipe = trust_roster_test_genesis_recipe_with_controller(
        &keys,
        &active_marker_digest,
        genesis_controller,
    );
    let genesis_frame = trust_roster_test_frame("roster", &genesis_recipe);
    let genesis = verify_bootstrap_trust_roster_genesis(
        &genesis_recipe,
        &bootstrap_epoch_test_hash(canonical_value(&genesis_recipe).as_bytes()),
        &active_marker,
    )
    .map_err(|rejection| rejection.code)?;
    let Some(rotation_controller) = rotation_controller else {
        return Ok(genesis);
    };
    let rotation_recipe = trust_roster_test_rotation_recipe_with_controller(
        &keys,
        &active_marker_digest,
        &genesis_recipe,
        &genesis_frame,
        rotation_controller,
    );
    verify_bootstrap_trust_roster_rotation(
        genesis,
        &rotation_recipe,
        &bootstrap_epoch_test_hash(canonical_value(&rotation_recipe).as_bytes()),
        &active_marker_digest,
        &trust_roster_test_marker_key(&keys),
    )
    .map_err(|rejection| rejection.code)
}

fn trust_roster_test_controller_root_from_key(signing_key: &SigningKey) -> Value {
    trust_roster_test_control_root(signing_key, "Controller", "controller-1")
}

// Positive controls for every controller vector below: the same builder with its default
// controller accepts, and the verified roster carries that controller as the current one.
#[test]
fn trust_roster_controller_builder_accepts_valid_genesis_and_rotation() {
    let keys = TrustRosterTestKeys::fixed();
    let genesis =
        trust_roster_test_verify_controllers(&TrustRosterTestController::genesis(&keys), None)
            .expect("valid genesis verifies through the controller builder");
    assert_eq!(genesis.current_controller().role, "Controller");
    assert_eq!(genesis.current_controller().key_id, "controller-1");
    assert_eq!(
        genesis.current_controller().spki_der,
        trust_roster_test_spki(&keys.controller)
    );
    let rotated = trust_roster_test_verify_controllers(
        &TrustRosterTestController::genesis(&keys),
        Some(&TrustRosterTestController::rotation(&keys)),
    )
    .expect("valid rotation verifies through the controller builder");
    assert_eq!(rotated.current_controller().key_id, "controller-2");
}

#[test]
fn trust_roster_genesis_refuses_controller_with_campaign_ca_role() {
    let keys = TrustRosterTestKeys::fixed();
    let mut controller = TrustRosterTestController::genesis(&keys);
    controller
        .root_field_mut()
        .insert("role".to_owned(), "CampaignCa".into());
    assert_eq!(
        trust_roster_test_verify_controllers(&controller, None).err(),
        Some(BootstrapTrustRosterRejectionCode::ControlRootRoleSubstitution)
    );
}

#[test]
fn trust_roster_rotation_refuses_new_controller_with_campaign_ca_role() {
    let keys = TrustRosterTestKeys::fixed();
    let mut controller = TrustRosterTestController::rotation(&keys);
    controller
        .root_field_mut()
        .insert("role".to_owned(), "CampaignCa".into());
    assert_eq!(
        trust_roster_test_verify_controllers(
            &TrustRosterTestController::genesis(&keys),
            Some(&controller)
        )
        .err(),
        Some(BootstrapTrustRosterRejectionCode::ControlRootRoleSubstitution)
    );
}

// The controller root names a real P-256 key with its matching algorithm, so only the
// Controller role's Ed25519 restriction can refuse it.
fn trust_roster_test_p256_controller(
    base: TrustRosterTestController,
) -> TrustRosterTestController {
    let spki = trust_roster_test_p256_spki(&trust_roster_test_p256_signing_key());
    let mut controller = base;
    let root = controller.root_field_mut();
    root.insert("algorithm".to_owned(), "EcdsaP256Sha256LowS".into());
    root.insert("spkiDerBase64".to_owned(), BASE64.encode(&spki).into());
    root.insert(
        "spkiSha256".to_owned(),
        bootstrap_epoch_test_hash(&spki).into(),
    );
    controller
}

#[test]
fn trust_roster_genesis_refuses_p256_controller() {
    let keys = TrustRosterTestKeys::fixed();
    let controller =
        trust_roster_test_p256_controller(TrustRosterTestController::genesis(&keys));
    assert_eq!(
        trust_roster_test_verify_controllers(&controller, None).err(),
        Some(BootstrapTrustRosterRejectionCode::ControlRootAlgorithmMismatch)
    );
}

#[test]
fn trust_roster_rotation_refuses_p256_new_controller() {
    let keys = TrustRosterTestKeys::fixed();
    let controller =
        trust_roster_test_p256_controller(TrustRosterTestController::rotation(&keys));
    assert_eq!(
        trust_roster_test_verify_controllers(
            &TrustRosterTestController::genesis(&keys),
            Some(&controller)
        )
        .err(),
        Some(BootstrapTrustRosterRejectionCode::ControlRootAlgorithmMismatch)
    );
}

// A controller holding another root's key, with a possession proof that key really signed.
fn trust_roster_test_controller_reusing(
    signing_key: &SigningKey,
    base: TrustRosterTestController,
) -> TrustRosterTestController {
    TrustRosterTestController {
        root: trust_roster_test_controller_root_from_key(signing_key),
        pop_signer: Some(signing_key.clone()),
        ..base
    }
}

#[test]
fn trust_roster_genesis_refuses_controller_sharing_the_campaign_ca_key() {
    let keys = TrustRosterTestKeys::fixed();
    let controller = trust_roster_test_controller_reusing(
        &keys.old_campaign_ca,
        TrustRosterTestController::genesis(&keys),
    );
    assert_eq!(
        trust_roster_test_verify_controllers(&controller, None).err(),
        Some(BootstrapTrustRosterRejectionCode::DuplicateControlRootKey)
    );
}

#[test]
fn trust_roster_genesis_refuses_controller_sharing_the_admission_signer_key() {
    let keys = TrustRosterTestKeys::fixed();
    let controller = trust_roster_test_controller_reusing(
        &keys.old_admission_signer,
        TrustRosterTestController::genesis(&keys),
    );
    assert_eq!(
        trust_roster_test_verify_controllers(&controller, None).err(),
        Some(BootstrapTrustRosterRejectionCode::DuplicateControlRootKey)
    );
}

#[test]
fn trust_roster_rotation_refuses_new_controller_sharing_the_new_campaign_ca_key() {
    let keys = TrustRosterTestKeys::fixed();
    let controller = trust_roster_test_controller_reusing(
        &keys.new_campaign_ca,
        TrustRosterTestController::rotation(&keys),
    );
    assert_eq!(
        trust_roster_test_verify_controllers(
            &TrustRosterTestController::genesis(&keys),
            Some(&controller)
        )
        .err(),
        Some(BootstrapTrustRosterRejectionCode::DuplicateControlRootKey)
    );
}

#[test]
fn trust_roster_rotation_refuses_new_controller_sharing_the_new_admission_signer_key() {
    let keys = TrustRosterTestKeys::fixed();
    let controller = trust_roster_test_controller_reusing(
        &keys.new_admission_signer,
        TrustRosterTestController::rotation(&keys),
    );
    assert_eq!(
        trust_roster_test_verify_controllers(
            &TrustRosterTestController::genesis(&keys),
            Some(&controller)
        )
        .err(),
        Some(BootstrapTrustRosterRejectionCode::DuplicateControlRootKey)
    );
}

fn trust_roster_test_unrelated_key() -> SigningKey {
    SigningKey::from_bytes(&[38; 32])
}

#[test]
fn trust_roster_genesis_refuses_controller_pop_signed_by_another_key() {
    let keys = TrustRosterTestKeys::fixed();
    let controller = TrustRosterTestController {
        pop_signer: Some(trust_roster_test_unrelated_key()),
        ..TrustRosterTestController::genesis(&keys)
    };
    assert_eq!(
        trust_roster_test_verify_controllers(&controller, None).err(),
        Some(BootstrapTrustRosterRejectionCode::SignatureVerificationFailed)
    );
}

#[test]
fn trust_roster_rotation_refuses_new_controller_pop_signed_by_another_key() {
    let keys = TrustRosterTestKeys::fixed();
    // The old controller is the most plausible wrong signer: it signs nothing in a rotation.
    let controller = TrustRosterTestController {
        pop_signer: Some(keys.controller.clone()),
        ..TrustRosterTestController::rotation(&keys)
    };
    assert_eq!(
        trust_roster_test_verify_controllers(
            &TrustRosterTestController::genesis(&keys),
            Some(&controller)
        )
        .err(),
        Some(BootstrapTrustRosterRejectionCode::SignatureVerificationFailed)
    );
}

#[test]
fn trust_roster_genesis_refuses_controller_pop_over_the_rotation_domain() {
    let keys = TrustRosterTestKeys::fixed();
    let controller = TrustRosterTestController {
        pop_domain: ROSTER_ROTATION_NEW_CONTROLLER_POP_SIGNATURE_DOMAIN,
        ..TrustRosterTestController::genesis(&keys)
    };
    assert_eq!(
        trust_roster_test_verify_controllers(&controller, None).err(),
        Some(BootstrapTrustRosterRejectionCode::SignatureVerificationFailed)
    );
}

#[test]
fn trust_roster_rotation_refuses_new_controller_pop_over_the_genesis_domain() {
    let keys = TrustRosterTestKeys::fixed();
    let controller = TrustRosterTestController {
        pop_domain: ROSTER_GENESIS_CONTROLLER_POP_SIGNATURE_DOMAIN,
        ..TrustRosterTestController::rotation(&keys)
    };
    assert_eq!(
        trust_roster_test_verify_controllers(
            &TrustRosterTestController::genesis(&keys),
            Some(&controller)
        )
        .err(),
        Some(BootstrapTrustRosterRejectionCode::SignatureVerificationFailed)
    );
}

#[test]
fn trust_roster_genesis_refuses_controller_pop_over_an_authority_domain() {
    let keys = TrustRosterTestKeys::fixed();
    // A controller signature made for the CampaignCa slot must not double as possession.
    let controller = TrustRosterTestController {
        pop_domain: ROSTER_GENESIS_CAMPAIGN_CA_SIGNATURE_DOMAIN,
        ..TrustRosterTestController::genesis(&keys)
    };
    assert_eq!(
        trust_roster_test_verify_controllers(&controller, None).err(),
        Some(BootstrapTrustRosterRejectionCode::SignatureVerificationFailed)
    );
}

#[test]
fn trust_roster_genesis_refuses_controller_pop_naming_another_key() {
    let keys = TrustRosterTestKeys::fixed();
    let mut controller = TrustRosterTestController::genesis(&keys);
    controller.pop_metadata = Some(trust_roster_test_controller_root_from_key(
        &trust_roster_test_unrelated_key(),
    ));
    assert_eq!(
        trust_roster_test_verify_controllers(&controller, None).err(),
        Some(BootstrapTrustRosterRejectionCode::ControlRootSpkiRoleMismatch)
    );
}

#[test]
fn trust_roster_rotation_refuses_new_controller_pop_naming_another_key() {
    let keys = TrustRosterTestKeys::fixed();
    let mut controller = TrustRosterTestController::rotation(&keys);
    controller.pop_metadata =
        Some(trust_roster_test_controller_root_from_key(&keys.controller));
    assert_eq!(
        trust_roster_test_verify_controllers(
            &TrustRosterTestController::genesis(&keys),
            Some(&controller)
        )
        .err(),
        Some(BootstrapTrustRosterRejectionCode::ControlRootSpkiRoleMismatch)
    );
}

#[test]
fn trust_roster_genesis_refuses_missing_controller_pop() {
    let keys = TrustRosterTestKeys::fixed();
    let controller = TrustRosterTestController {
        pop_signer: None,
        ..TrustRosterTestController::genesis(&keys)
    };
    assert_eq!(
        trust_roster_test_verify_controllers(&controller, None).err(),
        Some(BootstrapTrustRosterRejectionCode::MissingControllerPopSignature)
    );
}

#[test]
fn trust_roster_rotation_refuses_missing_new_controller_pop() {
    let keys = TrustRosterTestKeys::fixed();
    let controller = TrustRosterTestController {
        pop_signer: None,
        ..TrustRosterTestController::rotation(&keys)
    };
    assert_eq!(
        trust_roster_test_verify_controllers(
            &TrustRosterTestController::genesis(&keys),
            Some(&controller)
        )
        .err(),
        Some(BootstrapTrustRosterRejectionCode::MissingNewControllerPopSignature)
    );
}

#[test]
fn trust_roster_genesis_digest_distinguishes_rosters_differing_only_in_controller() {
    let keys = TrustRosterTestKeys::fixed();
    let first =
        trust_roster_test_verify_controllers(&TrustRosterTestController::genesis(&keys), None)
            .expect("genesis with the default controller verifies");
    let other_key = trust_roster_test_unrelated_key();
    let second = trust_roster_test_verify_controllers(
        &TrustRosterTestController {
            root: trust_roster_test_controller_root_from_key(&other_key),
            pop_signer: Some(other_key),
            ..TrustRosterTestController::genesis(&keys)
        },
        None,
    )
    .expect("genesis with another controller verifies");
    assert_eq!(first.campaign_ca.spki_der, second.campaign_ca.spki_der);
    assert_eq!(
        first.admission_signer.spki_der,
        second.admission_signer.spki_der
    );
    assert_eq!(
        first.current_controller().key_id,
        second.current_controller().key_id
    );
    assert_ne!(
        first.current_controller().spki_der,
        second.current_controller().spki_der
    );
    assert_ne!(first.roster_sha256, second.roster_sha256);
}

#[test]
fn trust_roster_rotation_digest_distinguishes_rosters_differing_only_in_new_controller() {
    let keys = TrustRosterTestKeys::fixed();
    let genesis = TrustRosterTestController::genesis(&keys);
    let first = trust_roster_test_verify_controllers(
        &genesis,
        Some(&TrustRosterTestController::rotation(&keys)),
    )
    .expect("rotation with the default new controller verifies");
    let other_key = trust_roster_test_unrelated_key();
    let second = trust_roster_test_verify_controllers(
        &genesis,
        Some(&TrustRosterTestController {
            root: trust_roster_test_control_root(&other_key, "Controller", "controller-2"),
            pop_signer: Some(other_key),
            ..TrustRosterTestController::rotation(&keys)
        }),
    )
    .expect("rotation with another new controller verifies");
    assert_eq!(first.campaign_ca.spki_der, second.campaign_ca.spki_der);
    assert_ne!(
        first.current_controller().spki_der,
        second.current_controller().spki_der
    );
    assert_ne!(first.roster_sha256, second.roster_sha256);
}

#[test]
fn trust_roster_rotation_replaces_the_current_controller() {
    let keys = TrustRosterTestKeys::fixed();
    let old_controller_spki = trust_roster_test_spki(&keys.controller);
    let new_controller_spki = trust_roster_test_spki(&keys.new_controller);
    let genesis =
        trust_roster_test_verify_controllers(&TrustRosterTestController::genesis(&keys), None)
            .expect("genesis verifies");
    assert_eq!(genesis.current_controller().spki_der, old_controller_spki);
    let rotated = trust_roster_test_verify_controllers(
        &TrustRosterTestController::genesis(&keys),
        Some(&TrustRosterTestController::rotation(&keys)),
    )
    .expect("rotation verifies");
    assert_eq!(rotated.current_controller().spki_der, new_controller_spki);
    assert_ne!(rotated.current_controller().spki_der, old_controller_spki);
    assert_eq!(rotated.current_controller().key_id, "controller-2");
}
trust_roster_mutation_test!(
    trust_roster_rotation_names_duplicate_control_root_key,
    rotation = true,
    roster = 1,
    rejects = DuplicateControlRootKey,
    |recipe| {
        trust_roster_test_duplicate_control_root(recipe, "newCampaignCa", "newAdmissionSigner");
    }
);
trust_roster_mutation_test!(
    trust_roster_rotation_names_control_root_role_substitution,
    rotation = true,
    roster = 1,
    rejects = ControlRootRoleSubstitution,
    |recipe| {
        trust_roster_test_nested_object_mut(recipe, "newCampaignCa")
            .insert("role".to_owned(), "AdmissionSigner".into());
    }
);
trust_roster_mutation_test!(
    trust_roster_rotation_names_malformed_control_root_spki,
    rotation = true,
    roster = 1,
    rejects = MalformedControlRootSpki,
    |recipe| {
        trust_roster_test_nested_object_mut(recipe, "newCampaignCa").insert(
            "spkiDerBase64".to_owned(),
            BASE64.encode(b"not an SPKI").into(),
        );
    }
);
trust_roster_mutation_test!(
    trust_roster_rotation_names_control_root_spki_role_mismatch,
    rotation = true,
    roster = 1,
    rejects = ControlRootSpkiRoleMismatch,
    |recipe| {
        trust_roster_test_nested_object_mut(recipe, "oldCampaignCaSignature")
            .insert("keyId".to_owned(), "other-campaign-ca".into());
    }
);
#[test]
fn trust_roster_rotation_names_every_old_roster_binding_or_version_mismatch() {
    for mutation in 0..6 {
        assert_trust_roster_mutation(
            true,
            1,
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
            |recipe| match mutation {
                0 => {
                    recipe.insert("oldRosterVersion".to_owned(), 2_u64.into());
                }
                1 => {
                    recipe.insert("oldRosterSha256".to_owned(), "11".repeat(32).into());
                }
                2 => {
                    trust_roster_test_nested_object_mut(recipe, "oldRoster")
                        .insert("carrierSha256".to_owned(), "11".repeat(32).into());
                }
                3 => {
                    recipe.insert("observedPriorRosterReceipt".to_owned(), Value::Null);
                }
                4 => {
                    recipe.insert("observedPriorRosterHead".to_owned(), Value::Null);
                }
                5 => {
                    recipe.insert("newRosterVersion".to_owned(), 3_u64.into());
                }
                _ => unreachable!("closed old-roster mutation matrix"),
            },
        );
    }
}
trust_roster_mutation_test!(
    trust_roster_rotation_names_new_marker_ceremony_mismatch,
    rotation = true,
    roster = 1,
    rejects = NewMarkerCeremonyMismatch,
    |recipe| {
        recipe.insert("newActiveMarkerDigest".to_owned(), "11".repeat(32).into());
    }
);
#[test]
fn trust_roster_rotation_names_every_control_root_algorithm_policy_mismatch() {
    for mutation in 0..2 {
        assert_trust_roster_mutation(
            true,
            1,
            BootstrapTrustRosterRejectionCode::ControlRootAlgorithmMismatch,
            |recipe| match mutation {
                0 => {
                    trust_roster_test_nested_object_mut(recipe, "newAdmissionSigner")
                        .insert("algorithm".to_owned(), "EcdsaP256Sha256LowS".into());
                }
                1 => {
                    trust_roster_test_nested_object_mut(recipe, "newCampaignCa")
                        .insert("algorithm".to_owned(), "UnregisteredAlgorithm".into());
                }
                _ => unreachable!("closed algorithm mutation matrix"),
            },
        );
    }
}
trust_roster_mutation_test!(
    trust_roster_rotation_rejects_policy_substitution,
    rotation = true,
    roster = 1,
    rejects = RosterPolicyMismatch,
    |recipe| {
        recipe.insert("newPolicy".to_owned(), "OneOfTwo".into());
    }
);
trust_roster_mutation_test!(
    trust_roster_rotation_rejects_new_roster_digest_mismatch,
    rotation = true,
    roster = 1,
    rejects = RosterDigestMismatch,
    |recipe| {
        recipe.insert("newRosterSha256".to_owned(), "11".repeat(32).into());
    }
);
trust_roster_mutation_test!(
    trust_roster_rotation_rejects_recipe_digest_mismatch,
    rotation = true,
    roster = 1,
    rejects = RecipeDigestMismatch,
    |recipe| {
        recipe.insert(
            "rosterRotationRecipeSha256".to_owned(),
            "11".repeat(32).into(),
        );
    }
);
#[test]
fn trust_roster_rotation_rejects_forbidden_threshold_fallback_and_emergency_key_fields() {
    for (field, value) in [
        ("threshold", json!(2)),
        ("fallback", json!(true)),
        ("emergencyKey", json!({"keyId": "escape"})),
    ] {
        assert_trust_roster_mutation(
            true,
            1,
            BootstrapTrustRosterRejectionCode::ForbiddenRosterPolicyEscape,
            |recipe| {
                recipe.insert(field.to_owned(), value);
            },
        );
    }
}
trust_roster_mutation_test!(
    trust_roster_rotation_rejects_invalid_old_campaign_ca_signature,
    rotation = true,
    roster = 1,
    rejects = SignatureVerificationFailed,
    |recipe| {
        trust_roster_test_invalidate_signature(recipe, "oldCampaignCaSignature");
    }
);
trust_roster_mutation_test!(
    trust_roster_rotation_rejects_invalid_old_admission_signer_signature,
    rotation = true,
    roster = 1,
    rejects = SignatureVerificationFailed,
    |recipe| {
        trust_roster_test_invalidate_signature(recipe, "oldAdmissionSignerSignature");
    }
);
trust_roster_mutation_test!(
    trust_roster_rotation_rejects_invalid_new_marker_ceremony_signature,
    rotation = true,
    roster = 1,
    rejects = NewMarkerCeremonyMismatch,
    |recipe| {
        trust_roster_test_invalidate_signature(recipe, "newMarkerCeremonySignature");
    }
);

#[test]
fn trusted_bootstrap_ed25519_arm_verifies_named_vector() {
    let signing_key = test_signing_key(40);
    let key = trusted_bootstrap_test_key(
        "Runner",
        "runner-ed25519",
        "Ed25519",
        provisioning_anchor_test_spki(&signing_key),
    );
    let preimage = b"trusted-bootstrap-ed25519-arm";
    let signature = signing_key.sign(preimage).to_bytes();
    assert_eq!(
        verify_trusted_bootstrap_signature(&key, preimage, &signature),
        Ok(())
    );
}

#[test]
fn trusted_bootstrap_p256_arm_verifies_named_vector() {
    let signing_key = trust_roster_test_p256_signing_key();
    let key = trusted_bootstrap_test_key(
        "Runner",
        "runner-p256",
        "EcdsaP256Sha256LowS",
        trust_roster_test_p256_spki(&signing_key),
    );
    let preimage = b"trusted-bootstrap-p256-arm";
    let signature = trust_roster_test_p256_signature(&signing_key, preimage).to_der();
    assert_eq!(
        verify_trusted_bootstrap_signature(&key, preimage, signature.as_bytes()),
        Ok(())
    );
    assert!(key.spki_der.len() > 32);
}

#[test]
fn trusted_bootstrap_rsa_arm_verifies_named_vector() {
    let private_key = trust_roster_test_rsa_private_key();
    let key = trusted_bootstrap_test_key(
        "HostWitness",
        "host-witness-rsa",
        "RsaPssSha256Salt32",
        trust_roster_test_rsa_spki(&private_key),
    );
    let preimage = b"trusted-bootstrap-rsa-arm";
    let signature = trust_roster_test_rsa_pss_signature(&private_key, preimage, 32);
    assert_eq!(
        verify_trusted_bootstrap_signature(&key, preimage, &signature),
        Ok(())
    );
    assert!(key.spki_der.len() > 32);
}

#[test]
fn trusted_bootstrap_malformed_ed25519_key_reaches_its_own_arm() {
    assert_eq!(
        validate_trusted_bootstrap_key_material("Ed25519", b"not-ed25519-spki"),
        Err(TrustedBootstrapKeyMaterialRejection::MalformedEd25519Spki)
    );
}

#[test]
fn trusted_bootstrap_weak_ed25519_key_reaches_named_subarm() {
    let mut spki_der = SPKI_PREFIX.to_vec();
    spki_der.extend_from_slice(&[0_u8; 32]);
    assert_eq!(
        validate_trusted_bootstrap_key_material("Ed25519", &spki_der),
        Err(TrustedBootstrapKeyMaterialRejection::WeakEd25519Key)
    );
}

#[test]
fn trusted_bootstrap_malformed_p256_key_reaches_its_own_arm() {
    assert_eq!(
        validate_trusted_bootstrap_key_material("EcdsaP256Sha256LowS", b"not-p256-spki"),
        Err(TrustedBootstrapKeyMaterialRejection::MalformedP256Spki)
    );
}

#[test]
fn trusted_bootstrap_malformed_rsa_key_reaches_its_own_arm() {
    assert_eq!(
        validate_trusted_bootstrap_key_material("RsaPssSha256Salt32", b"not-rsa-spki"),
        Err(TrustedBootstrapKeyMaterialRejection::MalformedRsaSpki)
    );
}

#[test]
fn trusted_bootstrap_unknown_algorithm_reaches_named_closed_policy_arm() {
    assert_eq!(
        validate_trusted_bootstrap_key_material("UnregisteredAlgorithm", b"unused"),
        Err(TrustedBootstrapKeyMaterialRejection::UnsupportedAlgorithm)
    );
}

#[test]
fn trusted_bootstrap_same_p256_key_verifies_for_runner_and_names_provisioner_restriction() {
    let signing_key = trust_roster_test_p256_signing_key();
    let spki_der = trust_roster_test_p256_spki(&signing_key);
    let runner_key = trusted_bootstrap_test_key(
        "Runner",
        "same-p256-key",
        "EcdsaP256Sha256LowS",
        spki_der.clone(),
    );
    let preimage = b"same-p256-key-role-policy";
    let signature = trust_roster_test_p256_signature(&signing_key, preimage).to_der();
    assert_eq!(
        verify_trusted_bootstrap_signature(&runner_key, preimage, signature.as_bytes()),
        Ok(())
    );

    let mut anchor = provisioning_anchor_test_value(48);
    anchor["provisionerKey"]["keyId"] = Value::String("same-p256-key".to_owned());
    anchor["provisionerKey"]["algorithm"] = Value::String("EcdsaP256Sha256LowS".to_owned());
    anchor["provisionerKey"]["spkiDerBase64"] = Value::String(BASE64.encode(&spki_der));
    anchor["provisionerKey"]["spkiSha256"] = Value::String(digest(&spki_der));
    refresh_provisioning_anchor_test_digests(&mut anchor);
    assert_provisioning_anchor_rejection(
        verify_local_provisioning_anchor_value(&anchor),
        ProvisioningAnchorRejectionCode::ProvisionerAlgorithmMismatch,
    );
}

#[test]
fn control_root_same_p256_key_verifies_for_campaign_ca_and_names_admission_restriction() {
    let signing_key = trust_roster_test_p256_signing_key();
    let spki_der = trust_roster_test_p256_spki(&signing_key);
    let campaign_root =
        trust_roster_test_control_root_for_spki("EcdsaP256Sha256LowS", &spki_der);
    let verified = parse_bootstrap_control_root(&campaign_root, "CampaignCa")
        .expect("P-256 CampaignCa is permitted");
    let preimage = b"same-control-root-p256-key";
    let signature = trust_roster_test_p256_signature(&signing_key, preimage).to_der();
    assert_eq!(
        verify_trusted_bootstrap_signature(&verified.key, preimage, signature.as_bytes()),
        Ok(())
    );

    let mut admission_root = campaign_root;
    admission_root["role"] = Value::String("AdmissionSigner".to_owned());
    let rejection = parse_bootstrap_control_root(&admission_root, "AdmissionSigner")
        .err()
        .expect("ControlRootV2 AdmissionSigner is restricted to Ed25519");
    assert_eq!(
        rejection.code,
        BootstrapTrustRosterRejectionCode::ControlRootAlgorithmMismatch,
        "{}",
        rejection.detail
    );
}

#[test]
fn trusted_bootstrap_rejection_emitter_audit_reports_sixteen_production_emitters() {
    const MATERIAL_CODES: [&str; 6] = [
        "UnsupportedAlgorithm",
        "MalformedEd25519Spki",
        "WeakEd25519Key",
        "MalformedP256Spki",
        "MalformedRsaSpki",
        "RsaModulusBelow3072Bits",
    ];
    const SIGNATURE_CODES: [&str; 10] = [
        "MalformedTrustedKey",
        "MalformedEd25519Signature",
        "Ed25519VerificationFailed",
        "MalformedP256Signature",
        "P256SignatureNotStrictDer",
        "P256SignatureHighS",
        "P256VerificationFailed",
        "MalformedRsaPssSignature",
        "RsaPssSaltLengthMismatch",
        "RsaPssVerificationFailed",
    ];
    let production_source = audited_authority_source!("fn verify_bootstrap_roster_carriers("; "../trust_roster.rs");
    let declared = |enum_name: &str| -> BTreeSet<&str> {
        production_source
            .split_once(&format!("enum {enum_name} {{"))
            .and_then(|(_, remainder)| remainder.split_once("}\n\n"))
            .expect("trusted-key rejection declaration has a stable boundary")
            .0
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|line| {
                line.trim_end_matches(',')
                    .split_once('(')
                    .map_or(line.trim_end_matches(','), |(name, _)| name)
            })
            .collect()
    };
    assert_eq!(
        declared("TrustedBootstrapKeyMaterialRejection"),
        MATERIAL_CODES.into_iter().collect()
    );
    assert_eq!(
        declared("TrustedBootstrapSignatureRejection"),
        SIGNATURE_CODES.into_iter().collect()
    );
    for code in MATERIAL_CODES {
        assert!(
            production_source
                .contains(&format!("TrustedBootstrapKeyMaterialRejection::{code}")),
            "trusted-key material rejection {code} has no production emitter"
        );
    }
    for code in SIGNATURE_CODES {
        assert!(
            production_source.contains(&format!("TrustedBootstrapSignatureRejection::{code}")),
            "trusted-key signature rejection {code} has no production emitter"
        );
    }
}

#[test]
fn trust_roster_genesis_accepts_p256_low_s_strict_der_signature() {
    let signing_key = trust_roster_test_p256_signing_key();
    let root = trust_roster_test_control_root_for_spki(
        "EcdsaP256Sha256LowS",
        &trust_roster_test_p256_spki(&signing_key),
    );
    let fixture = trust_roster_test_campaign_algorithm_fixture(root, |preimage| {
        trust_roster_test_p256_signature(&signing_key, preimage)
            .to_der()
            .as_bytes()
            .to_vec()
    });
    assert_eq!(fixture.verdict(), BootstrapTrustRosterVerdict::Accepted);
}

#[test]
fn trust_roster_genesis_accepts_rsa_pss_sha256_salt32_modulus_3072_signature() {
    let private_key = trust_roster_test_rsa_private_key();
    let root = trust_roster_test_control_root_for_spki(
        "RsaPssSha256Salt32",
        &trust_roster_test_rsa_spki(&private_key),
    );
    let fixture = trust_roster_test_campaign_algorithm_fixture(root, |preimage| {
        trust_roster_test_rsa_pss_signature(&private_key, preimage, 32)
    });
    assert_eq!(fixture.verdict(), BootstrapTrustRosterVerdict::Accepted);
}

#[test]
fn trust_roster_p256_rejects_high_s_signature() {
    let signing_key = trust_roster_test_p256_signing_key();
    let root = trust_roster_test_control_root_for_spki(
        "EcdsaP256Sha256LowS",
        &trust_roster_test_p256_spki(&signing_key),
    );
    let fixture = trust_roster_test_campaign_algorithm_fixture(root, |preimage| {
        trust_roster_test_high_s_signature(&trust_roster_test_p256_signature(
            &signing_key,
            preimage,
        ))
        .to_der()
        .as_bytes()
        .to_vec()
    });
    assert_eq!(
        fixture.verdict(),
        BootstrapTrustRosterVerdict::Rejected(
            BootstrapTrustRosterRejectionCode::P256SignatureHighS
        )
    );
}

#[test]
fn trust_roster_p256_rejects_permissive_der_signature() {
    let signing_key = trust_roster_test_p256_signing_key();
    let root = trust_roster_test_control_root_for_spki(
        "EcdsaP256Sha256LowS",
        &trust_roster_test_p256_spki(&signing_key),
    );
    let fixture = trust_roster_test_campaign_algorithm_fixture(root, |preimage| {
        trust_roster_test_permissive_der(&trust_roster_test_p256_signature(
            &signing_key,
            preimage,
        ))
    });
    assert_eq!(
        fixture.verdict(),
        BootstrapTrustRosterVerdict::Rejected(
            BootstrapTrustRosterRejectionCode::P256SignatureNotStrictDer
        )
    );
}

#[test]
fn trust_roster_rsa_pss_rejects_wrong_salt_length() {
    let private_key = trust_roster_test_rsa_private_key();
    let root = trust_roster_test_control_root_for_spki(
        "RsaPssSha256Salt32",
        &trust_roster_test_rsa_spki(&private_key),
    );
    let fixture = trust_roster_test_campaign_algorithm_fixture(root, |preimage| {
        trust_roster_test_rsa_pss_signature(&private_key, preimage, 20)
    });
    assert_eq!(
        fixture.verdict(),
        BootstrapTrustRosterVerdict::Rejected(
            BootstrapTrustRosterRejectionCode::RsaPssSaltLengthMismatch
        )
    );
}

#[test]
fn trust_roster_rsa_pss_rejects_modulus_below_3072_bits() {
    let private_key = trust_roster_test_rsa_2048_private_key();
    let root = trust_roster_test_control_root_for_spki(
        "RsaPssSha256Salt32",
        &trust_roster_test_rsa_spki(&private_key),
    );
    let fixture = trust_roster_test_campaign_algorithm_fixture(root, |preimage| {
        trust_roster_test_rsa_pss_signature(&private_key, preimage, 32)
    });
    assert_eq!(
        fixture.verdict(),
        BootstrapTrustRosterVerdict::Rejected(
            BootstrapTrustRosterRejectionCode::RsaModulusBelow3072Bits
        )
    );
}

#[test]
fn trust_roster_genesis_positive_control_accepts_the_marker_campaign_ca_and_signer() {
    assert_eq!(
        trust_roster_test_fixture_with_keys(TrustRosterTestKeys::fixed(), false).verdict(),
        BootstrapTrustRosterVerdict::Accepted
    );
}

#[test]
fn trust_roster_genesis_rejects_a_campaign_ca_the_marker_does_not_name() {
    let mut keys = TrustRosterTestKeys::fixed();
    keys.old_campaign_ca = pre_marker_test_attacker_campaign_ca();
    assert_eq!(
        trust_roster_test_fixture_with_keys(keys, false).verdict(),
        BootstrapTrustRosterVerdict::Rejected(
            BootstrapTrustRosterRejectionCode::GenesisCampaignCaMarkerMismatch
        )
    );
}

#[test]
fn trust_roster_genesis_rejects_an_admission_signer_the_marker_does_not_name() {
    let mut keys = TrustRosterTestKeys::fixed();
    keys.old_admission_signer = pre_marker_test_attacker_admission_signer();
    assert_eq!(
        trust_roster_test_fixture_with_keys(keys, false).verdict(),
        BootstrapTrustRosterVerdict::Rejected(
            BootstrapTrustRosterRejectionCode::GenesisAdmissionSignerMarkerMismatch
        )
    );
}

#[test]
fn trust_roster_genesis_signed_two_of_two_by_two_other_keys_is_refused_by_name() {
    // Both roots are valid keys that sign the genesis correctly, and activeMarkerDigest is the
    // local marker's; only the marker's own CampaignCa and AdmissionSigner are absent.
    let mut keys = TrustRosterTestKeys::fixed();
    keys.old_campaign_ca = pre_marker_test_attacker_campaign_ca();
    keys.old_admission_signer = pre_marker_test_attacker_admission_signer();
    // Either marker comparison alone refuses this genesis, so it names whichever runs first.
    let verdict = trust_roster_test_fixture_with_keys(keys, false).verdict();
    assert!(
        matches!(
            verdict,
            BootstrapTrustRosterVerdict::Rejected(
                BootstrapTrustRosterRejectionCode::GenesisCampaignCaMarkerMismatch
                    | BootstrapTrustRosterRejectionCode::GenesisAdmissionSignerMarkerMismatch
            )
        ),
        "{verdict:?}"
    );
}

#[test]
fn trust_roster_rejection_code_emitter_audit_reports_twenty_seven_production_emitters() {
    const ALL_CODES: [BootstrapTrustRosterRejectionCode; 27] = [
        BootstrapTrustRosterRejectionCode::GenesisMarkerMismatch,
        BootstrapTrustRosterRejectionCode::GenesisRosterVersionMismatch,
        BootstrapTrustRosterRejectionCode::RosterPolicyMismatch,
        BootstrapTrustRosterRejectionCode::MissingCampaignCaSignature,
        BootstrapTrustRosterRejectionCode::MissingAdmissionSignerSignature,
        BootstrapTrustRosterRejectionCode::MissingOldCampaignCaSignature,
        BootstrapTrustRosterRejectionCode::MissingOldAdmissionSignerSignature,
        BootstrapTrustRosterRejectionCode::MissingNewMarkerCeremonySignature,
        BootstrapTrustRosterRejectionCode::MissingControllerPopSignature,
        BootstrapTrustRosterRejectionCode::MissingNewControllerPopSignature,
        BootstrapTrustRosterRejectionCode::DuplicateControlRootKey,
        BootstrapTrustRosterRejectionCode::ControlRootRoleSubstitution,
        BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
        BootstrapTrustRosterRejectionCode::ControlRootSpkiRoleMismatch,
        BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
        BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
        BootstrapTrustRosterRejectionCode::ControlRootAlgorithmMismatch,
        BootstrapTrustRosterRejectionCode::P256SignatureNotStrictDer,
        BootstrapTrustRosterRejectionCode::P256SignatureHighS,
        BootstrapTrustRosterRejectionCode::RsaPssSaltLengthMismatch,
        BootstrapTrustRosterRejectionCode::RsaModulusBelow3072Bits,
        BootstrapTrustRosterRejectionCode::RosterDigestMismatch,
        BootstrapTrustRosterRejectionCode::RecipeDigestMismatch,
        BootstrapTrustRosterRejectionCode::SignatureVerificationFailed,
        BootstrapTrustRosterRejectionCode::ForbiddenRosterPolicyEscape,
        BootstrapTrustRosterRejectionCode::GenesisCampaignCaMarkerMismatch,
        BootstrapTrustRosterRejectionCode::GenesisAdmissionSignerMarkerMismatch,
    ];
    assert_eq!(ALL_CODES.len(), 27);
    let production_source = audited_authority_source!("fn verify_bootstrap_roster_carriers("; "../trust_roster.rs");
    let declaration = production_source
        .split_once("enum BootstrapTrustRosterRejectionCode {")
        .and_then(|(_, remainder)| remainder.split_once("}\n\n#[derive(Debug)]"))
        .expect("trust-roster rejection declaration has a stable production boundary")
        .0;
    let declared: BTreeSet<_> = declaration
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.trim_end_matches(','))
        .collect();
    assert_eq!(declared.len(), 27, "declared rejection-code count drifted");
    for code in ALL_CODES {
        let code_name = format!("{code:?}");
        assert!(
            declared.contains(code_name.as_str()),
            "emitter audit omits declared trust-roster rejection {code:?}"
        );
        let emitter = format!("BootstrapTrustRosterRejectionCode::{code:?}");
        assert!(
            production_source.contains(&emitter),
            "declared trust-roster rejection {code:?} has no production emitter"
        );
    }
}

#[test]
fn bootstrap_epoch_accumulator_accepts_a_complete_ordered_epoch() {
    let frames = bootstrap_epoch_valid_frames();
    assert_eq!(frames.len(), 44);
    assert_eq!(
        bootstrap_epoch_accumulator_verdict(&frames),
        BootstrapEpochAccumulatorVerdict::Accepted
    );
    let accumulated = accumulate_bootstrap_epoch_frames(&frames).expect("accepted epoch");
    assert_eq!(accumulated.prior_frames.len(), 43);
    assert!(!accumulated.final_manifest_frame.is_empty());
    assert!(!accumulated.final_manifest_payload.is_empty());
    assert_ne!(accumulated.final_manifest_sha256.0, [0; 32]);
}

#[test]
fn bootstrap_epoch_accumulator_rejects_too_few_manifest_members() {
    let mut prior = bootstrap_epoch_prior_frames();
    bootstrap_epoch_remove_first(&mut prior, "CampaignManifestMember");
    assert_bootstrap_epoch_rejection(
        &bootstrap_epoch_with_prior(prior, |_| {}),
        BootstrapEpochRejectionCode::ManifestMemberCountBelowMinimum,
    );
}

#[test]
fn bootstrap_epoch_accumulator_rejects_too_many_manifest_members() {
    let mut prior = bootstrap_epoch_prior_frames();
    bootstrap_epoch_insert_before(
        &mut prior,
        "PreMarkerAuthorityBundle",
        "manifest-artifact",
        1,
    );
    assert_bootstrap_epoch_rejection(
        &bootstrap_epoch_with_prior(prior, |_| {}),
        BootstrapEpochRejectionCode::ManifestMemberCountAboveMaximum,
    );
}

#[test]
fn bootstrap_epoch_accumulator_rejects_roster_below_minimum() {
    let mut prior = bootstrap_epoch_prior_frames();
    bootstrap_epoch_remove_first(&mut prior, "RosterRecord");
    assert_bootstrap_epoch_rejection(
        &bootstrap_epoch_with_prior(prior, |_| {}),
        BootstrapEpochRejectionCode::RosterCountBelowMinimum,
    );
}

#[test]
fn bootstrap_epoch_accumulator_rejects_roster_above_maximum() {
    let mut prior = bootstrap_epoch_prior_frames();
    bootstrap_epoch_insert_before(&mut prior, "EnrollmentStatusRecord", "roster", 4);
    assert_bootstrap_epoch_rejection(
        &bootstrap_epoch_with_prior(prior, |_| {}),
        BootstrapEpochRejectionCode::RosterCountAboveMaximum,
    );
}

#[test]
fn bootstrap_epoch_accumulator_rejects_status_below_minimum() {
    let mut prior = bootstrap_epoch_prior_frames();
    bootstrap_epoch_remove_first(&mut prior, "EnrollmentStatusRecord");
    assert_bootstrap_epoch_rejection(
        &bootstrap_epoch_with_prior(prior, |_| {}),
        BootstrapEpochRejectionCode::StatusCountBelowMinimum,
    );
}

#[test]
fn bootstrap_epoch_accumulator_rejects_status_above_maximum() {
    let mut prior = bootstrap_epoch_prior_frames();
    bootstrap_epoch_insert_before(&mut prior, "TokenRequestObservation", "status", 7);
    assert_bootstrap_epoch_rejection(
        &bootstrap_epoch_with_prior(prior, |_| {}),
        BootstrapEpochRejectionCode::StatusCountAboveMaximum,
    );
}

#[test]
fn bootstrap_epoch_accumulator_rejects_ead_below_exact_count() {
    let mut prior = bootstrap_epoch_prior_frames();
    bootstrap_epoch_remove_first(&mut prior, "TokenRequestObservation");
    assert_bootstrap_epoch_rejection(
        &bootstrap_epoch_with_prior(prior, |_| {}),
        BootstrapEpochRejectionCode::EadCountBelowMinimum,
    );
}

#[test]
fn bootstrap_epoch_accumulator_rejects_ead_above_exact_count() {
    let mut prior = bootstrap_epoch_prior_frames();
    bootstrap_epoch_insert_before(&mut prior, "VolumeEnrollmentHead", "t12", 1);
    assert_bootstrap_epoch_rejection(
        &bootstrap_epoch_with_prior(prior, |_| {}),
        BootstrapEpochRejectionCode::EadCountAboveMaximum,
    );
}

#[test]
fn bootstrap_epoch_accumulator_rejects_volume_heads_below_minimum() {
    let mut prior = bootstrap_epoch_prior_frames();
    bootstrap_epoch_remove_first(&mut prior, "VolumeEnrollmentHead");
    assert_bootstrap_epoch_rejection(
        &bootstrap_epoch_with_prior(prior, |_| {}),
        BootstrapEpochRejectionCode::VolumeHeadCountBelowMinimum,
    );
}

#[test]
fn bootstrap_epoch_accumulator_rejects_volume_heads_above_maximum() {
    let mut prior = bootstrap_epoch_prior_frames();
    bootstrap_epoch_insert_before(&mut prior, "RuntimeObservation", "volume", 16);
    assert_bootstrap_epoch_rejection(
        &bootstrap_epoch_with_prior(prior, |_| {}),
        BootstrapEpochRejectionCode::VolumeHeadCountAboveMaximum,
    );
}

#[test]
fn bootstrap_epoch_accumulator_rejects_runtime_observations_below_exact_count() {
    let mut prior = bootstrap_epoch_prior_frames();
    bootstrap_epoch_remove_first(&mut prior, "RuntimeObservation");
    assert_bootstrap_epoch_rejection(
        &bootstrap_epoch_with_prior(prior, |_| {}),
        BootstrapEpochRejectionCode::RuntimeObservationCountBelowMinimum,
    );
}

#[test]
fn bootstrap_epoch_accumulator_rejects_runtime_observations_above_exact_count() {
    let mut prior = bootstrap_epoch_prior_frames();
    bootstrap_epoch_insert_before(&mut prior, "PreLockSessionHello", "runtime", 1);
    assert_bootstrap_epoch_rejection(
        &bootstrap_epoch_with_prior(prior, |_| {}),
        BootstrapEpochRejectionCode::RuntimeObservationCountAboveMaximum,
    );
}

#[test]
fn bootstrap_epoch_accumulator_rejects_missing_fixed_frames() {
    for frame_kind in [
        "PreMarkerAuthorityBundle",
        "PreLockSessionHello",
        "HostBootstrapBranchWitness",
    ] {
        let mut prior = bootstrap_epoch_prior_frames();
        bootstrap_epoch_remove_first(&mut prior, frame_kind);
        assert_bootstrap_epoch_rejection(
            &bootstrap_epoch_with_prior(prior, |_| {}),
            BootstrapEpochRejectionCode::FixedFrameCountMismatch,
        );
    }
}

#[test]
fn bootstrap_epoch_accumulator_rejects_every_phase_boundary_reorder() {
    let baseline = bootstrap_epoch_prior_frames();
    let boundary_indexes: Vec<usize> = baseline
        .windows(2)
        .enumerate()
        .filter_map(|(index, pair)| {
            let left_kind = bootstrap_epoch_test_frame_kind(&pair[0]);
            let right_kind = bootstrap_epoch_test_frame_kind(&pair[1]);
            let left = bootstrap_epoch_frame_class(&left_kind)?;
            let right = bootstrap_epoch_frame_class(&right_kind)?;
            (left.rank() != right.rank()).then_some(index)
        })
        .collect();
    assert_eq!(boundary_indexes.len(), 8);
    for index in boundary_indexes {
        let mut prior = baseline.clone();
        prior.swap(index, index + 1);
        assert_bootstrap_epoch_rejection(
            &bootstrap_epoch_with_prior(prior, |_| {}),
            BootstrapEpochRejectionCode::FrameOrderMismatch,
        );
    }
}

#[test]
fn bootstrap_epoch_accumulator_rejects_every_ead_reorder() {
    let baseline = bootstrap_epoch_prior_frames();
    let ead_indexes: Vec<usize> = baseline
        .iter()
        .enumerate()
        .filter_map(|(index, bytes)| {
            let kind = bootstrap_epoch_test_frame_kind(bytes);
            EAD_FRAME_ORDER.contains(&kind.as_str()).then_some(index)
        })
        .collect();
    assert_eq!(ead_indexes.len(), 12);
    for pair in ead_indexes.windows(2) {
        let mut prior = baseline.clone();
        prior.swap(pair[0], pair[1]);
        assert_bootstrap_epoch_rejection(
            &bootstrap_epoch_with_prior(prior, |_| {}),
            BootstrapEpochRejectionCode::EadOrderMismatch,
        );
    }
}

#[test]
fn bootstrap_epoch_accumulator_rejects_manifest_count_field_mismatch() {
    for field in ["rosterRecordCount", "statusRecordCount", "volumeHeadCount"] {
        let frames = bootstrap_epoch_with_prior(bootstrap_epoch_prior_frames(), |manifest| {
            let value = manifest[field].as_u64().expect("count field");
            manifest.insert(field.to_owned(), (value + 1).into());
        });
        assert_bootstrap_epoch_rejection(
            &frames,
            BootstrapEpochRejectionCode::ManifestCountFieldMismatch,
        );
    }
}

#[test]
fn bootstrap_epoch_accumulator_rejects_projection_arithmetic() {
    let frames = bootstrap_epoch_with_prior(bootstrap_epoch_prior_frames(), |manifest| {
        manifest.insert("projectionCount".to_owned(), 15_u64.into());
    });
    assert_bootstrap_epoch_rejection(
        &frames,
        BootstrapEpochRejectionCode::ProjectionCountMismatch,
    );
}

#[test]
fn bootstrap_epoch_accumulator_rejects_epoch_frame_count_mismatch() {
    let frames = bootstrap_epoch_with_prior(bootstrap_epoch_prior_frames(), |manifest| {
        manifest.insert("epochFrameCount".to_owned(), 40_u64.into());
    });
    assert_bootstrap_epoch_rejection(
        &frames,
        BootstrapEpochRejectionCode::EpochFrameCountMismatch,
    );
}

#[test]
fn bootstrap_epoch_accumulator_rejects_inbound_frame_arithmetic() {
    let frames = bootstrap_epoch_with_prior(bootstrap_epoch_prior_frames(), |manifest| {
        manifest.insert("connectionInboundFrameCount".to_owned(), 41_u64.into());
    });
    assert_bootstrap_epoch_rejection(
        &frames,
        BootstrapEpochRejectionCode::ConnectionInboundFrameCountMismatch,
    );
}

fn assert_bootstrap_epoch_vector_mismatch(field: &str, expected: BootstrapEpochRejectionCode) {
    let frames = bootstrap_epoch_with_prior(bootstrap_epoch_prior_frames(), |manifest| {
        manifest.insert(field.to_owned(), "11".repeat(32).into());
    });
    assert_bootstrap_epoch_rejection(&frames, expected);
}

#[test]
fn bootstrap_epoch_accumulator_names_manifest_vector_mismatch() {
    assert_bootstrap_epoch_vector_mismatch(
        "manifestMemberVectorSha256",
        BootstrapEpochRejectionCode::ManifestMemberVectorMismatch,
    );
}

#[test]
fn bootstrap_epoch_accumulator_names_roster_vector_mismatch() {
    assert_bootstrap_epoch_vector_mismatch(
        "rosterVectorSha256",
        BootstrapEpochRejectionCode::RosterVectorMismatch,
    );
}

#[test]
fn bootstrap_epoch_accumulator_names_status_vector_mismatch() {
    assert_bootstrap_epoch_vector_mismatch(
        "statusVectorSha256",
        BootstrapEpochRejectionCode::StatusVectorMismatch,
    );
}

#[test]
fn bootstrap_epoch_accumulator_names_ead_vector_mismatch() {
    assert_bootstrap_epoch_vector_mismatch(
        "eadVectorSha256",
        BootstrapEpochRejectionCode::EadVectorMismatch,
    );
}

#[test]
fn bootstrap_epoch_accumulator_names_volume_head_vector_mismatch() {
    assert_bootstrap_epoch_vector_mismatch(
        "volumeHeadVectorSha256",
        BootstrapEpochRejectionCode::VolumeHeadVectorMismatch,
    );
}

#[test]
fn bootstrap_epoch_accumulator_names_bootstrap_frame_vector_mismatch() {
    assert_bootstrap_epoch_vector_mismatch(
        "bootstrapFrameVectorSha256",
        BootstrapEpochRejectionCode::BootstrapFrameVectorMismatch,
    );
}

#[test]
fn bootstrap_epoch_accumulator_rejects_successor_frames() {
    for successor in [bootstrap_epoch_fixture("runtime"), b"not-json".to_vec()] {
        let mut frames = bootstrap_epoch_valid_frames();
        frames.push(successor);
        assert_bootstrap_epoch_rejection(&frames, BootstrapEpochRejectionCode::SuccessorFrame);
    }
}

#[test]
fn bootstrap_epoch_accumulator_rejects_a_manifest_own_digest() {
    let frames = bootstrap_epoch_with_prior(bootstrap_epoch_prior_frames(), |manifest| {
        manifest.insert(
            "bootstrapEpochManifestSha256".to_owned(),
            "11".repeat(32).into(),
        );
    });
    assert_bootstrap_epoch_rejection(&frames, BootstrapEpochRejectionCode::ManifestOwnDigest);
}

#[test]
fn bootstrap_epoch_accumulator_rejects_a_manifest_future_digest() {
    let frames = bootstrap_epoch_with_prior(bootstrap_epoch_prior_frames(), |manifest| {
        manifest.insert("successorFrameSha256".to_owned(), "11".repeat(32).into());
    });
    assert_bootstrap_epoch_rejection(
        &frames,
        BootstrapEpochRejectionCode::ManifestFutureDigest,
    );
}

#[test]
fn bootstrap_epoch_accumulator_requires_a_terminal_manifest() {
    assert_bootstrap_epoch_rejection(
        &bootstrap_epoch_prior_frames(),
        BootstrapEpochRejectionCode::TerminalManifestMissing,
    );
}
