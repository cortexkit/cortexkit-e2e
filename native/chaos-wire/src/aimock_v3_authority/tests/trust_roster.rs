
fn trust_roster_test_spki(signing_key: &SigningKey) -> Vec<u8> {
    let mut spki = SPKI_PREFIX.to_vec();
    spki.extend_from_slice(signing_key.verifying_key().as_bytes());
    spki
}

fn trust_roster_test_control_root(signing_key: &SigningKey, role: &str, key_id: &str) -> Value {
    let spki = trust_roster_test_spki(signing_key);
    json!({
        "role": role,
        "keyId": key_id,
        "spkiDerBase64": BASE64.encode(&spki),
        "spkiSha256": bootstrap_epoch_test_hash(&spki),
        "algorithm": "Ed25519",
    })
}

fn trust_roster_test_signature(
    signing_key: &SigningKey,
    root: &Value,
    domain: &str,
    signed_recipe: &Value,
) -> Value {
    let bytes = canonical_value(signed_recipe).into_bytes();
    let mut preimage = domain.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(
        &u32::try_from(bytes.len())
            .expect("trust roster test preimage fits u32")
            .to_be_bytes(),
    );
    preimage.extend_from_slice(&bytes);
    json!({
        "keyId": root.get("keyId").expect("test root keyId"),
        "role": root.get("role").expect("test root role"),
        "spkiDerBase64": root.get("spkiDerBase64").expect("test root SPKI"),
        "spkiSha256": root.get("spkiSha256").expect("test root digest"),
        "algorithm": root.get("algorithm").expect("test root algorithm"),
        "signatureBase64": BASE64.encode(signing_key.sign(&preimage).to_bytes()),
    })
}

fn trust_roster_test_digest(domain: &str, value: &Value) -> String {
    bootstrap_epoch_test_domain_digest(domain, value)
}

fn trust_roster_test_roster_digest(
    campaign_ca: &Value,
    admission_signer: &Value,
    controller: &Value,
    policy: &str,
) -> String {
    trust_roster_test_digest(
        ROSTER_DIGEST_DOMAIN,
        &json!({
            "campaignCa": campaign_ca,
            "admissionSigner": admission_signer,
            "controller": controller,
            "policy": policy,
        }),
    )
}

/// How a test roster recipe carries its controller root and the root's proof of possession. The
/// recipe builders recompute the roster digest, recipe digest and every signature around
/// whatever this names, so a recipe built from a non-default value differs from a valid one in
/// that value alone.
struct TrustRosterTestController {
    root: Value,
    /// Key that signs the possession proof; `None` leaves the proof out of the recipe.
    pop_signer: Option<SigningKey>,
    pop_domain: &'static str,
    /// Role, key and algorithm fields the proof claims; `None` copies them from `root`.
    pop_metadata: Option<Value>,
}

impl TrustRosterTestController {
    fn genesis(keys: &TrustRosterTestKeys) -> Self {
        Self {
            root: trust_roster_test_control_root(
                &keys.controller,
                "Controller",
                "controller-1",
            ),
            pop_signer: Some(keys.controller.clone()),
            pop_domain: ROSTER_GENESIS_CONTROLLER_POP_SIGNATURE_DOMAIN,
            pop_metadata: None,
        }
    }

    fn rotation(keys: &TrustRosterTestKeys) -> Self {
        Self {
            root: trust_roster_test_control_root(
                &keys.new_controller,
                "Controller",
                "controller-2",
            ),
            pop_signer: Some(keys.new_controller.clone()),
            pop_domain: ROSTER_ROTATION_NEW_CONTROLLER_POP_SIGNATURE_DOMAIN,
            pop_metadata: None,
        }
    }

    fn root_field_mut(&mut self) -> &mut Map<String, Value> {
        self.root.as_object_mut().expect("controller root object")
    }

    fn pop_signature(&self, signed_recipe: &Value) -> Option<Value> {
        let metadata = self.pop_metadata.as_ref().unwrap_or(&self.root);
        self.pop_signer.as_ref().map(|signer| {
            trust_roster_test_signature(signer, metadata, self.pop_domain, signed_recipe)
        })
    }
}

fn trust_roster_test_marker() -> VerifiedLocalActiveCampaignMarker {
    let bytes = active_campaign_marker_test_bytes("trust-roster-campaign");
    active_campaign_marker_test_local(&bytes)
}

fn trust_roster_test_marker_key(keys: &TrustRosterTestKeys) -> TrustedBootstrapKey {
    let spki_der = trust_roster_test_spki(&keys.marker_ceremony);
    trusted_bootstrap_key_from_parts(
        "HostPromotionProvisioner",
        "marker-ceremony",
        &bootstrap_epoch_test_hash(&spki_der),
        "Ed25519",
        spki_der,
    )
    .expect("marker-ceremony test key is valid")
}

fn trust_roster_test_genesis_recipe(
    keys: &TrustRosterTestKeys,
    active_marker_digest: &str,
) -> Value {
    trust_roster_test_genesis_recipe_with_controller(
        keys,
        active_marker_digest,
        &TrustRosterTestController::genesis(keys),
    )
}

fn trust_roster_test_genesis_recipe_with_controller(
    keys: &TrustRosterTestKeys,
    active_marker_digest: &str,
    controller: &TrustRosterTestController,
) -> Value {
    let campaign_ca =
        trust_roster_test_control_root(&keys.old_campaign_ca, "CampaignCa", "campaign-ca-1");
    let admission_signer = trust_roster_test_control_root(
        &keys.old_admission_signer,
        "AdmissionSigner",
        "admission-signer-1",
    );
    let roster_sha256 = trust_roster_test_roster_digest(
        &campaign_ca,
        &admission_signer,
        &controller.root,
        CONTROL_ROOT_POLICY,
    );
    let mut recipe = json!({
        "schemaVersion": "chaos.bootstrap-trust-roster-genesis-recipe/v2",
        "tag": "BootstrapTrustRosterGenesisRecipe",
        "activeMarkerDigest": active_marker_digest,
        "rosterVersion": 1,
        "campaignCa": campaign_ca,
        "admissionSigner": admission_signer,
        "controller": controller.root,
        "policy": CONTROL_ROOT_POLICY,
        "observedPriorRosterReceipt": null,
        "observedPriorRosterHead": {
            "ledgerId": "bootstrap-roster.v2.jsonl",
            "fileIdentitySha256": "00".repeat(32),
            "sequence": 0,
            "endOffset": 0,
            "headSha256": "00".repeat(32),
        },
        "rosterSha256": roster_sha256,
    });
    let recipe_digest = trust_roster_test_digest(ROSTER_GENESIS_RECIPE_DIGEST_DOMAIN, &recipe);
    recipe
        .as_object_mut()
        .expect("genesis recipe object")
        .insert("rosterGenesisRecipeSha256".to_owned(), recipe_digest.into());
    let signed_recipe = recipe.clone();
    let campaign_signature = trust_roster_test_signature(
        &keys.old_campaign_ca,
        recipe.get("campaignCa").expect("campaign root"),
        ROSTER_GENESIS_CAMPAIGN_CA_SIGNATURE_DOMAIN,
        &signed_recipe,
    );
    let admission_signature = trust_roster_test_signature(
        &keys.old_admission_signer,
        recipe.get("admissionSigner").expect("admission root"),
        ROSTER_GENESIS_ADMISSION_SIGNER_SIGNATURE_DOMAIN,
        &signed_recipe,
    );
    let controller_pop_signature = controller.pop_signature(&signed_recipe);
    let object = recipe.as_object_mut().expect("genesis recipe object");
    object.insert("campaignCaSignature".to_owned(), campaign_signature);
    object.insert("admissionSignerSignature".to_owned(), admission_signature);
    if let Some(controller_pop_signature) = controller_pop_signature {
        object.insert(
            "controllerPopSignature".to_owned(),
            controller_pop_signature,
        );
    }
    recipe
}

fn trust_roster_test_frame(fixture: &str, recipe: &Value) -> Vec<u8> {
    let mut wrapper = bootstrap_epoch_test_wrapper(&bootstrap_epoch_fixture(fixture));
    let payload_bytes = canonical_value(recipe).into_bytes();
    let object = wrapper.as_object_mut().expect("roster wrapper object");
    object.insert(
        "payloadBase64".to_owned(),
        BASE64.encode(&payload_bytes).into(),
    );
    object.insert(
        "decodedLength".to_owned(),
        u64::try_from(payload_bytes.len())
            .expect("trust roster payload length fits u64")
            .into(),
    );
    object.insert(
        "payloadSha256".to_owned(),
        bootstrap_epoch_test_hash(&payload_bytes).into(),
    );
    canonical_value(&wrapper).into_bytes()
}

fn trust_roster_test_rotation_recipe_with_controller(
    keys: &TrustRosterTestKeys,
    active_marker_digest: &str,
    genesis_recipe: &Value,
    genesis_frame: &[u8],
    new_controller: &TrustRosterTestController,
) -> Value {
    let fixture_wrapper =
        bootstrap_epoch_test_wrapper(&bootstrap_epoch_fixture("roster-rotation"));
    let fixture_recipe = bootstrap_epoch_test_payload(&fixture_wrapper);
    let old_roster_receipt = fixture_recipe
        .pointer("/oldRoster/receipt")
        .expect("rotation fixture receipt")
        .clone();
    let old_roster_head = fixture_recipe
        .pointer("/oldRoster/head")
        .expect("rotation fixture head")
        .clone();
    let new_campaign_ca =
        trust_roster_test_control_root(&keys.new_campaign_ca, "CampaignCa", "campaign-ca-2");
    let new_admission_signer = trust_roster_test_control_root(
        &keys.new_admission_signer,
        "AdmissionSigner",
        "admission-signer-2",
    );
    let new_roster_sha256 = trust_roster_test_roster_digest(
        &new_campaign_ca,
        &new_admission_signer,
        &new_controller.root,
        CONTROL_ROOT_POLICY,
    );
    let old_roster_sha256 = genesis_recipe
        .get("rosterSha256")
        .expect("genesis roster digest")
        .clone();
    let mut recipe = json!({
        "schemaVersion": "chaos.bootstrap-trust-roster-rotation-recipe/v2",
        "tag": "BootstrapTrustRosterRotationRecipe",
        "oldRosterVersion": 1,
        "oldRosterSha256": old_roster_sha256,
        "oldRoster": {
            "carrierSha256": bootstrap_epoch_test_wrapper(genesis_frame)
                .get("payloadSha256")
                .expect("genesis frame payload digest"),
            "receipt": old_roster_receipt,
            "head": old_roster_head,
        },
        "newRosterVersion": 2,
        "newActiveMarkerDigest": active_marker_digest,
        "newCampaignCa": new_campaign_ca,
        "newAdmissionSigner": new_admission_signer,
        "newController": new_controller.root,
        "newPolicy": CONTROL_ROOT_POLICY,
        "newRosterSha256": new_roster_sha256,
        "observedPriorRosterReceipt": fixture_recipe
            .pointer("/oldRoster/receipt")
            .expect("rotation fixture receipt"),
        "observedPriorRosterHead": fixture_recipe
            .pointer("/oldRoster/head")
            .expect("rotation fixture head"),
    });
    let recipe_digest = trust_roster_test_digest(ROSTER_ROTATION_RECIPE_DIGEST_DOMAIN, &recipe);
    recipe
        .as_object_mut()
        .expect("rotation recipe object")
        .insert(
            "rosterRotationRecipeSha256".to_owned(),
            recipe_digest.into(),
        );
    let signed_recipe = recipe.clone();
    let old_campaign_ca = genesis_recipe.get("campaignCa").expect("old campaign root");
    let old_admission_signer = genesis_recipe
        .get("admissionSigner")
        .expect("old admission root");
    let marker_root = trust_roster_test_control_root(
        &keys.marker_ceremony,
        "HostPromotionProvisioner",
        "marker-ceremony",
    );
    let old_campaign_signature = trust_roster_test_signature(
        &keys.old_campaign_ca,
        old_campaign_ca,
        ROSTER_ROTATION_OLD_CAMPAIGN_CA_SIGNATURE_DOMAIN,
        &signed_recipe,
    );
    let old_admission_signature = trust_roster_test_signature(
        &keys.old_admission_signer,
        old_admission_signer,
        ROSTER_ROTATION_OLD_ADMISSION_SIGNER_SIGNATURE_DOMAIN,
        &signed_recipe,
    );
    let marker_signature = trust_roster_test_signature(
        &keys.marker_ceremony,
        &marker_root,
        ROSTER_ROTATION_NEW_MARKER_CEREMONY_SIGNATURE_DOMAIN,
        &signed_recipe,
    );
    let new_controller_pop_signature = new_controller.pop_signature(&signed_recipe);
    let object = recipe.as_object_mut().expect("rotation recipe object");
    object.insert("oldCampaignCaSignature".to_owned(), old_campaign_signature);
    object.insert(
        "oldAdmissionSignerSignature".to_owned(),
        old_admission_signature,
    );
    object.insert("newMarkerCeremonySignature".to_owned(), marker_signature);
    if let Some(new_controller_pop_signature) = new_controller_pop_signature {
        object.insert(
            "newControllerPopSignature".to_owned(),
            new_controller_pop_signature,
        );
    }
    recipe
}

struct TrustRosterTestFixture {
    accumulated: AccumulatedBootstrapEpochFrames,
    active_marker: VerifiedLocalActiveCampaignMarker,
    marker_ceremony_key: TrustedBootstrapKey,
}

impl TrustRosterTestFixture {
    fn local_anchors(&self) -> BootstrapTrustRosterLocalAnchors<'_> {
        BootstrapTrustRosterLocalAnchors {
            active_marker: &self.active_marker,
            marker_ceremony_key: &self.marker_ceremony_key,
        }
    }

    fn verdict(&self) -> BootstrapTrustRosterVerdict {
        bootstrap_trust_roster_verdict(&self.accumulated, self.local_anchors())
    }

    fn verify(&self) -> Result<VerifiedBootstrapTrustRoster, BootstrapTrustRosterRejection> {
        verify_bootstrap_trust_roster(&self.accumulated, self.local_anchors())
    }

    fn vector_verdict(&self) -> BootstrapRosterCarrierVectorVerdict {
        bootstrap_roster_carrier_vector_verdict(
            selected_bootstrap_roster_carrier_vectors(&self.accumulated),
            self.local_anchors(),
        )
    }

    fn verify_vectors(
        &self,
    ) -> Result<
        VerifiedBootstrapRosterCarrierVectors,
        BootstrapRosterCarrierVerificationRejection,
    > {
        verify_bootstrap_roster_carriers(&self.accumulated, self.local_anchors())
    }
}

fn trust_roster_test_fixture(with_rotation: bool) -> TrustRosterTestFixture {
    trust_roster_test_fixture_with_keys(TrustRosterTestKeys::fixed(), with_rotation)
}

fn trust_roster_test_fixture_with_keys(
    keys: TrustRosterTestKeys,
    with_rotation: bool,
) -> TrustRosterTestFixture {
    let genesis_controller = TrustRosterTestController::genesis(&keys);
    let rotation_controller = with_rotation.then(|| TrustRosterTestController::rotation(&keys));
    trust_roster_test_fixture_with_controllers(
        &keys,
        &genesis_controller,
        rotation_controller.as_ref(),
    )
}

/// Builds a genesis, and a rotation when `rotation_controller` is given, around the named
/// controller roots and possession proofs, with every digest and signature recomputed.
fn trust_roster_test_fixture_with_controllers(
    keys: &TrustRosterTestKeys,
    genesis_controller: &TrustRosterTestController,
    rotation_controller: Option<&TrustRosterTestController>,
) -> TrustRosterTestFixture {
    let active_marker = trust_roster_test_marker();
    let active_marker_digest = active_marker.active_marker_digest.clone();
    let genesis_recipe = trust_roster_test_genesis_recipe_with_controller(
        keys,
        &active_marker_digest,
        genesis_controller,
    );
    let genesis_frame = trust_roster_test_frame("roster", &genesis_recipe);
    let mut prior = bootstrap_epoch_prior_frames();
    let genesis_index = prior
        .iter()
        .position(|frame| bootstrap_epoch_test_frame_kind(frame) == "RosterRecord")
        .expect("genesis roster position");
    prior[genesis_index] = genesis_frame.clone();
    if let Some(rotation_controller) = rotation_controller {
        let rotation_recipe = trust_roster_test_rotation_recipe_with_controller(
            keys,
            &active_marker_digest,
            &genesis_recipe,
            &genesis_frame,
            rotation_controller,
        );
        prior.insert(
            genesis_index + 1,
            trust_roster_test_frame("roster-rotation", &rotation_recipe),
        );
    }
    let frames = bootstrap_epoch_with_prior(prior, |_| {});
    let accumulated = accumulate_bootstrap_epoch_frames(&frames)
        .expect("trust roster test epoch accumulates before semantic verification");
    TrustRosterTestFixture {
        accumulated,
        active_marker,
        marker_ceremony_key: trust_roster_test_marker_key(keys),
    }
}

#[derive(Clone, Copy)]
enum StatusPopTestMutation {
    None,
    InvalidSubjectSignature,
    DigestMismatch,
    ActionJoinMismatch,
    SecondPopCopy,
    FenceMismatch,
    ActivationAliasMismatch,
}

struct StatusCarrierTestFixture {
    frames: Vec<AccumulatedBootstrapFrame>,
    roster: VerifiedBootstrapTrustRoster,
    admission_signer: SigningKey,
}

impl StatusCarrierTestFixture {
    fn selected(&self) -> UnverifiedBootstrapStatusCarrierVectors<'_> {
        UnverifiedBootstrapStatusCarrierVectors {
            carriers: self.frames.iter().collect(),
            digests: self
                .frames
                .iter()
                .map(|frame| frame.payload_sha256.clone())
                .collect(),
        }
    }

    fn verdict(&self) -> BootstrapStatusCarrierVectorVerdict {
        bootstrap_status_carrier_vector_verdict(
            self.selected(),
            &self.roster.admission_roots,
            ZERO_SHA256,
        )
    }

    fn verify(
        &self,
    ) -> Result<VerifiedBootstrapStatusCarrierVectors, BootstrapStatusCarrierVectorRejection>
    {
        verify_bootstrap_status_carrier_vectors(
            self.selected(),
            &self.roster.admission_roots,
            ZERO_SHA256,
        )
    }

    fn frame_mut(&mut self, arm: BootstrapStatusRecipeArm) -> &mut AccumulatedBootstrapFrame {
        self.frames
            .iter_mut()
            .find(|frame| BootstrapStatusRecipeArm::from_route(frame) == Some(arm))
            .expect("status test fixture contains every recipe arm")
    }

    fn replace_first(
        &mut self,
        old_arm: BootstrapStatusRecipeArm,
        new_arm: BootstrapStatusRecipeArm,
        subject_key: EnrollmentRecipeTestSubjectKey,
        pop_mutation: StatusPopTestMutation,
    ) {
        let replacement = status_test_frame(
            new_arm,
            &subject_key,
            &self.roster.admission_signer,
            &self.admission_signer,
            ZERO_SHA256,
            pop_mutation,
        );
        *self.frame_mut(old_arm) = replacement;
    }

    fn resign_recipe(&mut self, arm: BootstrapStatusRecipeArm) {
        let admission_root = self.roster.admission_signer.clone();
        let admission_signer = self.admission_signer.clone();
        let frame = self.frame_mut(arm);
        status_test_finish_recipe(&mut frame.payload, arm, &admission_root, &admission_signer);
        status_test_sync_frame_bytes(frame);
    }
}

fn status_test_sample(path: &str) -> Value {
    let source = match path {
        "status" => include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/chaos-wire/bootstrap-v2-schema/bootstrap-trust-status-recipe.v2.valid.json"
        )),
        "runner" => include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/chaos-wire/bootstrap-v2-schema/bootstrap-runner-enrollment-recipe.v2.valid.json"
        )),
        "host" => include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/chaos-wire/bootstrap-v2-schema/bootstrap-host-witness-enrollment-recipe.v2.valid.json"
        )),
        "verifier" => include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/chaos-wire/bootstrap-v2-schema/bootstrap-executor-admission-verifier-enrollment-recipe.v2.valid.json"
        )),
        "pop" => include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/chaos-wire/bootstrap-v2-schema/enrollment-role-proof-of-possession.v2.valid.json"
        )),
        "action" => include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/chaos-wire/bootstrap-v2-schema/admission-control-action-recipe.v2.valid.json"
        )),
        "record" => include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/chaos-wire/bootstrap-v2-schema/admission-authority-record.v2.valid.json"
        )),
        _ => panic!("unknown status test sample {path}"),
    };
    serde_json::from_str(source).expect("status semantic test sample parses")
}

fn status_test_wrapper(schema_id: &str, value: &Value) -> Value {
    let bytes = canonical(value);
    json!({
        "schemaVersion": "chaos.canonical-bytes/v2",
        "schemaId": schema_id,
        "encoding": "CanonicalJson",
        "bytesBase64": BASE64.encode(&bytes),
        "byteLength": bytes.len(),
        "sha256": digest(&bytes),
    })
}

fn status_test_signature(
    signing_key: &SigningKey,
    key: &TrustedBootstrapKey,
    domain: &str,
    value: &Value,
) -> Value {
    let preimage = status_signature_preimage(
        domain,
        value,
        BootstrapStatusCarrierVectorRejectionCode::AdmissionRootSignatureInvalid,
        "test signature",
    )
    .expect("status test signature preimage");
    json!({
        "keyId": key.key_id,
        "role": key.role,
        "spkiDerBase64": BASE64.encode(&key.spki_der),
        "spkiSha256": key.spki_sha256,
        "algorithm": key.algorithm,
        "signatureBase64": BASE64.encode(signing_key.sign(&preimage).to_bytes()),
    })
}

fn status_test_finish_recipe(
    recipe: &mut Value,
    arm: BootstrapStatusRecipeArm,
    admission_root: &VerifiedBootstrapControlRoot,
    admission_signer: &SigningKey,
) {
    let object = recipe.as_object_mut().expect("status recipe object");
    object.remove(arm.digest_field());
    object.remove("admissionRootSignature");
    let digest_preimage = Value::Object(object.clone());
    let recipe_digest = domain_digest(arm.digest_domain(), &digest_preimage)
        .expect("status test recipe digest");
    object.insert(arm.digest_field().to_owned(), recipe_digest.into());
    let signed_recipe = Value::Object(object.clone());
    object.insert(
        "admissionRootSignature".to_owned(),
        status_test_signature(
            admission_signer,
            &admission_root.key,
            arm.signature_domain(),
            &signed_recipe,
        ),
    );
}

fn status_test_enrollment_activation(
    recipe: &Value,
    arm: BootstrapStatusRecipeArm,
    subject_key: &EnrollmentRecipeTestSubjectKey,
    admission_root: &VerifiedBootstrapControlRoot,
    admission_signer: &SigningKey,
    current_fence_record_sha256: &str,
    mutation: StatusPopTestMutation,
) -> (Value, String) {
    let role = arm.expected_role().expect("enrollment arm role");
    let mut pop = status_test_sample("pop");
    pop["subjectRole"] = role.into();
    pop["fenceRecordSha256"] = if matches!(mutation, StatusPopTestMutation::FenceMismatch) {
        "11".repeat(32).into()
    } else {
        current_fence_record_sha256.into()
    };
    pop["subjectKey"] = recipe["subjectKey"].clone();
    pop["enrollmentId"] = recipe["enrollmentId"].clone();
    pop["enrollmentEpoch"] = recipe["enrollmentEpoch"].clone();
    let pop_digest_preimage = status_value_without_fields(
        &pop,
        &["roleProofOfPossessionSha256", "subjectSignature"],
        BootstrapStatusCarrierVectorRejectionCode::PopDigestMismatch,
        "test POP",
    )
    .expect("test POP preimage");
    let mut pop_digest = domain_digest(ENROLLMENT_ROLE_POP_DIGEST_DOMAIN, &pop_digest_preimage)
        .expect("test POP digest");
    if matches!(mutation, StatusPopTestMutation::DigestMismatch) {
        pop_digest = "11".repeat(32);
    }
    pop["roleProofOfPossessionSha256"] = pop_digest.into();
    let signed_pop = status_value_without_fields(
        &pop,
        &["subjectSignature"],
        BootstrapStatusCarrierVectorRejectionCode::PopSignatureInvalid,
        "test POP",
    )
    .expect("test signed POP");
    let pop_preimage = status_signature_preimage(
        arm.pop_signature_domain().expect("POP signature domain"),
        &signed_pop,
        BootstrapStatusCarrierVectorRejectionCode::PopSignatureInvalid,
        "test POP",
    )
    .expect("test POP signature preimage");
    pop["subjectSignature"] = subject_key.signature_value(role, &pop_preimage, 0);
    if matches!(mutation, StatusPopTestMutation::InvalidSubjectSignature) {
        pop["subjectSignature"]["signatureBase64"] = BASE64.encode([0_u8; 64]).into();
    }
    let evidence = status_test_wrapper("chaos.enrollment-role-proof-of-possession/v2", &pop);
    let evidence_digest = evidence["sha256"]
        .as_str()
        .expect("test evidence digest")
        .to_owned();

    let mut action = status_test_sample("action");
    action["campaign"] = recipe["campaign"].clone();
    action["subjectAfter"] = recipe["subject"].clone();
    action["subjectKeyAfter"] = recipe["subjectKey"].clone();
    action["enrollmentIdAfter"] = recipe["enrollmentId"].clone();
    action["validity"] = recipe["validity"].clone();
    action["evidence"] = evidence;
    if matches!(mutation, StatusPopTestMutation::SecondPopCopy) {
        action["secondEvidence"] = action["evidence"].clone();
    }
    if matches!(mutation, StatusPopTestMutation::ActionJoinMismatch) {
        action["enrollmentIdAfter"] = "ab".repeat(32).into();
    }
    let action_preimage = status_value_without_fields(
        &action,
        &["actionRecipeSha256"],
        BootstrapStatusCarrierVectorRejectionCode::PopWitnessInvalid,
        "test action",
    )
    .expect("test action preimage");
    action["actionRecipeSha256"] = domain_digest(
        ADMISSION_CONTROL_ACTION_RECIPE_DIGEST_DOMAIN,
        &action_preimage,
    )
    .expect("test action digest")
    .into();
    let action_wrapper =
        status_test_wrapper("chaos.admission-control-action-recipe/v2", &action);
    let signed_frame = json!({
        "schemaVersion": "chaos.admission-authority-signed-frame/v2",
        "recordKind": "EnrollmentActivated",
        "signedRecipe": action_wrapper,
        "signatures": [status_test_signature(
            admission_signer,
            &admission_root.key,
            "cortexkit-chaos-admission-control-action-recipe/v2",
            &action,
        )],
    });

    let mut record = status_test_sample("record");
    record["recordKind"] = "EnrollmentActivated".into();
    record["signedFrame"] =
        status_test_wrapper("chaos.admission-authority-signed-frame/v2", &signed_frame);
    let record_preimage = status_value_without_fields(
        &record,
        &["recordSha256"],
        BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
        "test record",
    )
    .expect("test record preimage");
    record["recordSha256"] =
        domain_digest(ADMISSION_AUTHORITY_RECORD_DIGEST_DOMAIN, &record_preimage)
            .expect("test record digest")
            .into();
    let mut activation = json!({
        "record": status_test_wrapper("chaos.admission-authority-record/v2", &record),
        "recordSha256": record["recordSha256"],
        "receipt": record["receipt"],
        "head": record["resultingHead"],
        "position": record["receipt"]["position"],
    });
    if matches!(mutation, StatusPopTestMutation::ActivationAliasMismatch) {
        activation["recordSha256"] = "cd".repeat(32).into();
    }
    (activation, evidence_digest)
}

fn status_test_recipe(
    arm: BootstrapStatusRecipeArm,
    subject_key: &EnrollmentRecipeTestSubjectKey,
    admission_root: &VerifiedBootstrapControlRoot,
    admission_signer: &SigningKey,
    current_fence_record_sha256: &str,
    pop_mutation: StatusPopTestMutation,
) -> Value {
    let sample = match arm {
        BootstrapStatusRecipeArm::TrustStatus => "status",
        BootstrapStatusRecipeArm::RunnerEnrollment => "runner",
        BootstrapStatusRecipeArm::HostWitnessEnrollment => "host",
        BootstrapStatusRecipeArm::VerifierEnrollment => "verifier",
    };
    let mut recipe = status_test_sample(sample);
    let role = arm.expected_role().unwrap_or("Runner");
    recipe["subjectKey"] = subject_key.key_value(role);
    recipe["subject"]["role"] = role.into();
    if arm != BootstrapStatusRecipeArm::TrustStatus {
        let (activation, evidence_digest) = status_test_enrollment_activation(
            &recipe,
            arm,
            subject_key,
            admission_root,
            admission_signer,
            current_fence_record_sha256,
            pop_mutation,
        );
        recipe["activationAuthority"] = activation;
        recipe["roleProofOfPossessionSha256"] = evidence_digest.into();
    }
    status_test_finish_recipe(&mut recipe, arm, admission_root, admission_signer);
    recipe
}

fn status_test_route(arm: BootstrapStatusRecipeArm) -> (&'static str, &'static str) {
    match arm {
        BootstrapStatusRecipeArm::TrustStatus => (
            "schema.bootstrap-trust-status-recipe",
            "chaos.bootstrap-trust-status-recipe/v2",
        ),
        BootstrapStatusRecipeArm::RunnerEnrollment => (
            "schema.bootstrap-runner-enrollment-recipe",
            "chaos.bootstrap-runner-enrollment-recipe/v2",
        ),
        BootstrapStatusRecipeArm::HostWitnessEnrollment => (
            "schema.bootstrap-host-witness-enrollment-recipe",
            "chaos.bootstrap-host-witness-enrollment-recipe/v2",
        ),
        BootstrapStatusRecipeArm::VerifierEnrollment => (
            "schema.bootstrap-executor-admission-verifier-enrollment-recipe",
            "chaos.bootstrap-executor-admission-verifier-enrollment-recipe/v2",
        ),
    }
}

fn status_test_sync_frame_bytes(frame: &mut AccumulatedBootstrapFrame) {
    frame.payload_bytes = canonical(&frame.payload);
    frame.payload_sha256 = digest(&frame.payload_bytes);
}

fn status_test_frame(
    arm: BootstrapStatusRecipeArm,
    subject_key: &EnrollmentRecipeTestSubjectKey,
    admission_root: &VerifiedBootstrapControlRoot,
    admission_signer: &SigningKey,
    current_fence_record_sha256: &str,
    pop_mutation: StatusPopTestMutation,
) -> AccumulatedBootstrapFrame {
    let (registration_id, schema_id) = status_test_route(arm);
    let payload = status_test_recipe(
        arm,
        subject_key,
        admission_root,
        admission_signer,
        current_fence_record_sha256,
        pop_mutation,
    );
    let payload_bytes = canonical(&payload);
    AccumulatedBootstrapFrame {
        frame_kind: "EnrollmentStatusRecord".to_owned(),
        registration_id: registration_id.to_owned(),
        schema_id: schema_id.to_owned(),
        encoding: "CanonicalJson".to_owned(),
        frame_bytes: Vec::new(),
        payload_sha256: digest(&payload_bytes),
        payload_bytes,
        payload,
    }
}

fn status_test_verified_fence() -> VerifiedFence {
    PreMarkerAuthorityTestFixture::new()
        .verify()
        .expect("status tests require a verified current fence")
        .1
}

fn status_carrier_test_fixture_for_fence(
    current_fence_record_sha256: &str,
) -> StatusCarrierTestFixture {
    let roster = trust_roster_test_fixture(false)
        .verify()
        .expect("status tests begin from a verified roster");
    let admission_signer = SigningKey::from_bytes(&[32; 32]);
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
            status_test_frame(
                arm,
                &EnrollmentRecipeTestSubjectKey::ed25519(
                    u8::try_from(index + 71).expect("test key seed"),
                ),
                &roster.admission_signer,
                &admission_signer,
                current_fence_record_sha256,
                StatusPopTestMutation::None,
            )
        })
        .collect();
    StatusCarrierTestFixture {
        frames,
        roster,
        admission_signer,
    }
}

fn status_carrier_test_fixture() -> StatusCarrierTestFixture {
    status_carrier_test_fixture_for_fence(ZERO_SHA256)
}

fn trust_roster_test_recipe_mut(
    accumulated: &mut AccumulatedBootstrapEpochFrames,
    roster_index: usize,
) -> &mut Map<String, Value> {
    accumulated
        .prior_frames
        .iter_mut()
        .filter(|frame| frame.frame_kind == "RosterRecord")
        .nth(roster_index)
        .expect("roster frame to mutate")
        .payload
        .as_object_mut()
        .expect("roster payload object")
}

fn trust_roster_test_nested_object_mut<'a>(
    recipe: &'a mut Map<String, Value>,
    field_name: &str,
) -> &'a mut Map<String, Value> {
    recipe
        .get_mut(field_name)
        .and_then(Value::as_object_mut)
        .expect("nested trust roster object")
}

fn assert_trust_roster_mutation(
    with_rotation: bool,
    roster_index: usize,
    expected: BootstrapTrustRosterRejectionCode,
    mutate: impl FnOnce(&mut Map<String, Value>),
) {
    let mut fixture = trust_roster_test_fixture(with_rotation);
    assert_eq!(fixture.verdict(), BootstrapTrustRosterVerdict::Accepted);
    mutate(trust_roster_test_recipe_mut(
        &mut fixture.accumulated,
        roster_index,
    ));
    assert_eq!(
        fixture.verdict(),
        BootstrapTrustRosterVerdict::Rejected(expected)
    );
}

fn trust_roster_test_invalidate_signature(recipe: &mut Map<String, Value>, field_name: &str) {
    trust_roster_test_nested_object_mut(recipe, field_name).insert(
        "signatureBase64".to_owned(),
        BASE64.encode([0_u8; 64]).into(),
    );
}

fn trust_roster_test_duplicate_control_root(
    recipe: &mut Map<String, Value>,
    campaign_field: &str,
    admission_field: &str,
) {
    let admission = recipe
        .get(admission_field)
        .and_then(Value::as_object)
        .expect("admission root")
        .clone();
    let campaign = trust_roster_test_nested_object_mut(recipe, campaign_field);
    for field in ["keyId", "spkiDerBase64", "spkiSha256"] {
        campaign.insert(
            field.to_owned(),
            admission.get(field).expect("admission key field").clone(),
        );
    }
}

fn trust_roster_test_control_root_for_spki(algorithm: &str, spki: &[u8]) -> Value {
    json!({
        "role": "CampaignCa",
        "keyId": "campaign-ca-1",
        "spkiDerBase64": BASE64.encode(spki),
        "spkiSha256": bootstrap_epoch_test_hash(spki),
        "algorithm": algorithm,
    })
}

fn trust_roster_test_signature_from_bytes(root: &Value, signature: &[u8]) -> Value {
    json!({
        "keyId": root.get("keyId").expect("test root keyId"),
        "role": root.get("role").expect("test root role"),
        "spkiDerBase64": root.get("spkiDerBase64").expect("test root SPKI"),
        "spkiSha256": root.get("spkiSha256").expect("test root digest"),
        "algorithm": root.get("algorithm").expect("test root algorithm"),
        "signatureBase64": BASE64.encode(signature),
    })
}

fn trust_roster_test_install_campaign_root(
    recipe: &mut Value,
    campaign_root: Value,
    admission_signer: &SigningKey,
    campaign_signer: impl FnOnce(&[u8]) -> Vec<u8>,
) {
    let object = recipe.as_object_mut().expect("genesis recipe object");
    object.remove("campaignCaSignature");
    object.remove("admissionSignerSignature");
    object.remove("controllerPopSignature");
    object.insert("campaignCa".to_owned(), campaign_root);

    let campaign = object.get("campaignCa").expect("campaign root");
    let admission = object.get("admissionSigner").expect("admission root");
    let controller = object.get("controller").expect("controller root");
    let roster_sha256 =
        trust_roster_test_roster_digest(campaign, admission, controller, CONTROL_ROOT_POLICY);
    object.insert("rosterSha256".to_owned(), roster_sha256.into());
    let mut digest_fields = object.clone();
    digest_fields.remove("rosterGenesisRecipeSha256");
    let recipe_digest = trust_roster_test_digest(
        ROSTER_GENESIS_RECIPE_DIGEST_DOMAIN,
        &Value::Object(digest_fields),
    );
    object.insert("rosterGenesisRecipeSha256".to_owned(), recipe_digest.into());

    let signed_recipe = Value::Object(object.clone());
    let campaign_preimage = trust_roster_signature_preimage(
        ROSTER_GENESIS_CAMPAIGN_CA_SIGNATURE_DOMAIN,
        &signed_recipe,
    )
    .expect("campaign signature preimage");
    let campaign_signature = trust_roster_test_signature_from_bytes(
        signed_recipe.get("campaignCa").expect("campaign root"),
        &campaign_signer(&campaign_preimage),
    );
    let admission_signature = trust_roster_test_signature(
        admission_signer,
        signed_recipe
            .get("admissionSigner")
            .expect("admission root"),
        ROSTER_GENESIS_ADMISSION_SIGNER_SIGNATURE_DOMAIN,
        &signed_recipe,
    );
    let controller_pop_signature = trust_roster_test_signature(
        &TrustRosterTestKeys::fixed().controller,
        signed_recipe.get("controller").expect("controller root"),
        ROSTER_GENESIS_CONTROLLER_POP_SIGNATURE_DOMAIN,
        &signed_recipe,
    );
    object.insert("campaignCaSignature".to_owned(), campaign_signature);
    object.insert("admissionSignerSignature".to_owned(), admission_signature);
    object.insert(
        "controllerPopSignature".to_owned(),
        controller_pop_signature,
    );
}

fn trust_roster_test_p256_signing_key() -> P256SigningKey {
    P256SigningKey::from_slice(&[41; 32]).expect("fixed P-256 test scalar")
}

fn trust_roster_test_p256_spki(signing_key: &P256SigningKey) -> Vec<u8> {
    const P256_SPKI_PREFIX: &[u8] = &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
        0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    let mut spki = P256_SPKI_PREFIX.to_vec();
    spki.extend_from_slice(signing_key.verifying_key().to_sec1_point(false).as_bytes());
    spki
}

fn trust_roster_test_p256_signature(
    signing_key: &P256SigningKey,
    preimage: &[u8],
) -> P256Signature {
    let signature: P256Signature = signing_key.sign(preimage);
    signature.normalize_s()
}

fn trust_roster_test_high_s_signature(signature: &P256Signature) -> P256Signature {
    const P256_ORDER: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2,
        0xfc, 0x63, 0x25, 0x51,
    ];
    let scalars = signature.to_bytes();
    let mut r = [0u8; 32];
    r.copy_from_slice(&scalars[..32]);
    let mut high_s = [0u8; 32];
    let mut borrow = 0u16;
    for index in (0..32).rev() {
        let minuend = u16::from(P256_ORDER[index]);
        let subtrahend = u16::from(scalars[32 + index]) + borrow;
        if minuend >= subtrahend {
            high_s[index] = u8::try_from(minuend - subtrahend).expect("P-256 byte");
            borrow = 0;
        } else {
            high_s[index] = u8::try_from(minuend + 256 - subtrahend).expect("P-256 byte");
            borrow = 1;
        }
    }
    assert_eq!(borrow, 0, "P-256 order exceeds low S");
    P256Signature::from_scalars(r, high_s).expect("high-S P-256 signature")
}

fn trust_roster_test_permissive_der(signature: &P256Signature) -> Vec<u8> {
    fn integer(value: &[u8], redundant_zero: bool) -> Vec<u8> {
        let first_nonzero = value
            .iter()
            .position(|byte| *byte != 0)
            .expect("ECDSA scalar is non-zero");
        let value = &value[first_nonzero..];
        let mut encoded = vec![0x02];
        let required_zero = value[0] & 0x80 != 0;
        encoded.push(
            u8::try_from(
                value.len() + usize::from(required_zero) + usize::from(redundant_zero),
            )
            .expect("P-256 DER integer length"),
        );
        if redundant_zero {
            encoded.push(0);
        }
        if required_zero {
            encoded.push(0);
        }
        encoded.extend_from_slice(value);
        encoded
    }

    let scalars = signature.to_bytes();
    let r = integer(&scalars[..32], true);
    let s = integer(&scalars[32..], false);
    let mut encoded = vec![
        0x30,
        u8::try_from(r.len() + s.len()).expect("P-256 DER sequence length"),
    ];
    encoded.extend_from_slice(&r);
    encoded.extend_from_slice(&s);
    encoded
}

struct TrustRosterTestRng;

impl RngCore for TrustRosterTestRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, destination: &mut [u8]) {
        getrandom::fill(destination).expect("operating-system randomness for RSA test key");
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), RsaRngError> {
        getrandom::fill(destination).map_err(|_| {
            RsaRngError::from(NonZeroU32::new(1).expect("non-zero RNG error code"))
        })
    }
}

impl CryptoRng for TrustRosterTestRng {}

fn trust_roster_test_rsa_private_key() -> RsaPrivateKey {
    static KEY: OnceLock<RsaPrivateKey> = OnceLock::new();
    KEY.get_or_init(|| {
        RsaPrivateKey::new(&mut TrustRosterTestRng, 3072)
            .expect("generate 3072-bit RSA test key")
    })
    .clone()
}

fn trust_roster_test_rsa_2048_private_key() -> RsaPrivateKey {
    static KEY: OnceLock<RsaPrivateKey> = OnceLock::new();
    KEY.get_or_init(|| {
        RsaPrivateKey::new(&mut TrustRosterTestRng, 2048)
            .expect("generate 2048-bit RSA test key")
    })
    .clone()
}

fn trust_roster_test_rsa_spki(private_key: &RsaPrivateKey) -> Vec<u8> {
    RsaPublicKey::from(private_key)
        .to_public_key_der()
        .expect("RSA test SPKI")
        .as_bytes()
        .to_vec()
}

fn trusted_bootstrap_test_key(
    role: &str,
    key_id: &str,
    algorithm: &str,
    spki_der: Vec<u8>,
) -> TrustedBootstrapKey {
    trusted_bootstrap_key_from_parts(role, key_id, &digest(&spki_der), algorithm, spki_der)
        .expect("trusted bootstrap test key is valid")
}

fn trust_roster_test_rsa_pss_signature(
    private_key: &RsaPrivateKey,
    preimage: &[u8],
    salt_length: usize,
) -> Vec<u8> {
    let public_key = RsaPublicKey::from(private_key);
    let modulus_bits = public_key.n().bits();
    let encoded_bits = modulus_bits - 1;
    let encoded_length = encoded_bits.div_ceil(8);
    let message_hash = Sha256Hasher::digest(preimage);
    let salt = vec![0xa5; salt_length];
    let mut hash_preimage = vec![0u8; 8];
    hash_preimage.extend_from_slice(&message_hash);
    hash_preimage.extend_from_slice(&salt);
    let hash = Sha256Hasher::digest(&hash_preimage);
    let padding_length = encoded_length
        .checked_sub(salt_length + hash.len() + 2)
        .expect("RSA-PSS salt fits modulus");
    let mut database = vec![0u8; padding_length];
    database.push(1);
    database.extend_from_slice(&salt);
    let mask = mgf1_sha256(&hash, database.len());
    for (byte, mask) in database.iter_mut().zip(mask) {
        *byte ^= mask;
    }
    let unused_bits = encoded_length * 8 - encoded_bits;
    database[0] &= 0xff >> unused_bits;
    let mut encoded = database;
    encoded.extend_from_slice(&hash);
    encoded.push(0xbc);
    let signature = BigUint::from_bytes_be(&encoded).modpow(private_key.d(), private_key.n());
    let signature = signature.to_bytes_be();
    let mut padded = vec![0u8; public_key.size()];
    padded[public_key.size() - signature.len()..].copy_from_slice(&signature);
    padded
}

fn trust_roster_test_fixture_from_genesis_recipe(
    keys: &TrustRosterTestKeys,
    active_marker: VerifiedLocalActiveCampaignMarker,
    genesis_recipe: &Value,
) -> TrustRosterTestFixture {
    let genesis_frame = trust_roster_test_frame("roster", genesis_recipe);
    let mut prior = bootstrap_epoch_prior_frames();
    let genesis_index = prior
        .iter()
        .position(|frame| bootstrap_epoch_test_frame_kind(frame) == "RosterRecord")
        .expect("genesis roster position");
    prior[genesis_index] = genesis_frame;
    let frames = bootstrap_epoch_with_prior(prior, |_| {});
    let accumulated = accumulate_bootstrap_epoch_frames(&frames)
        .expect("policy-permitted roster reaches semantic verification");
    TrustRosterTestFixture {
        accumulated,
        active_marker,
        marker_ceremony_key: trust_roster_test_marker_key(keys),
    }
}

fn trust_roster_test_campaign_algorithm_fixture(
    campaign_root: Value,
    campaign_signer: impl FnOnce(&[u8]) -> Vec<u8>,
) -> TrustRosterTestFixture {
    let keys = TrustRosterTestKeys::fixed();
    // These fixtures exercise the CampaignCa algorithm paths, so the marker must name the
    // CampaignCa under test. A root whose SPKI text and digest disagree cannot be written into a
    // marker, and is refused before the marker comparison anyway, so it keeps the default marker.
    let mut marker_value = active_campaign_marker_test_value("trust-roster-campaign");
    let root_spki = campaign_root["spkiDerBase64"].as_str().unwrap_or_default();
    if BASE64.decode(root_spki).is_ok_and(|spki| {
        BASE64.encode(&spki) == root_spki
            && Some(digest(&spki).as_str()) == campaign_root["spkiSha256"].as_str()
    }) {
        marker_value["campaignCaSpkiBase64"] = campaign_root["spkiDerBase64"].clone();
        marker_value["campaignCaSpkiSha256"] = campaign_root["spkiSha256"].clone();
    }
    let active_marker = active_campaign_marker_test_local(&canonical(&marker_value));
    let active_marker_digest = active_marker.active_marker_digest.clone();
    let mut genesis_recipe = trust_roster_test_genesis_recipe(&keys, &active_marker_digest);
    trust_roster_test_install_campaign_root(
        &mut genesis_recipe,
        campaign_root,
        &keys.old_admission_signer,
        campaign_signer,
    );
    trust_roster_test_fixture_from_genesis_recipe(&keys, active_marker, &genesis_recipe)
}

macro_rules! trust_roster_mutation_test {
    (
        $name:ident,
        rotation = $rotation:expr,
        roster = $roster_index:expr,
        rejects = $code:ident,
        |$recipe:ident| $body:block
    ) => {
        #[test]
        fn $name() {
            assert_trust_roster_mutation(
                $rotation,
                $roster_index,
                BootstrapTrustRosterRejectionCode::$code,
                |$recipe| $body,
            );
        }
    };
}

fn ead_test_wrapper(cut: BootstrapEadCut) -> Value {
    let fixture = match cut {
        BootstrapEadCut::T0 => "t0",
        BootstrapEadCut::T1 => "t1",
        BootstrapEadCut::T2 => "t2",
        BootstrapEadCut::T3 => "t3",
        BootstrapEadCut::T4 => "t4",
        BootstrapEadCut::T5 => "t5",
        BootstrapEadCut::T6 => "t6",
        BootstrapEadCut::T7 => "t7",
        BootstrapEadCut::T8 => "t8",
        BootstrapEadCut::T9 => "t9",
        BootstrapEadCut::T11 => "t11",
        BootstrapEadCut::T12 => "t12",
    };
    bootstrap_epoch_test_wrapper(&bootstrap_epoch_fixture(fixture))
}

fn ead_test_signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn ead_test_trusted_key(
    signing_key: &SigningKey,
    role: &str,
    key_id: &str,
) -> TrustedBootstrapKey {
    let spki = trust_roster_test_spki(signing_key);
    trusted_bootstrap_key_from_parts(
        role,
        key_id,
        &bootstrap_epoch_test_hash(&spki),
        "Ed25519",
        spki,
    )
    .expect("EAD test key is valid")
}

fn ead_test_signature(
    signing_key: &SigningKey,
    trusted_key: &TrustedBootstrapKey,
    domain: &str,
    value: &Value,
) -> Value {
    let preimage = ead_signature_preimage(
        domain,
        value,
        BootstrapEadVectorRejectionCode::VerifierSignatureInvalid,
        "EAD test",
    )
    .expect("EAD test signature preimage");
    json!({
        "role": trusted_key.role,
        "keyId": trusted_key.key_id,
        "spkiDerBase64": BASE64.encode(&trusted_key.spki_der),
        "spkiSha256": trusted_key.spki_sha256,
        "algorithm": trusted_key.algorithm,
        "signatureBase64": BASE64.encode(signing_key.sign(&preimage).to_bytes()),
    })
}

fn ead_test_sync_digest(value: &mut Value, cut: BootstrapEadCut) {
    let signature_field = cut.detached_signature().map(|(field, _)| field);
    let omitted = match signature_field {
        Some(field) => vec![cut.digest_field(), field],
        None => vec![cut.digest_field()],
    };
    let preimage = ead_value_without_fields(
        value,
        &omitted,
        BootstrapEadVectorRejectionCode::RecipeDigestMismatch,
        "EAD test",
    )
    .expect("EAD test digest preimage");
    let computed = domain_digest(cut.digest_domain(), &preimage).expect("EAD test digest");
    value[cut.digest_field()] = computed.into();
}

fn ead_test_resign_detached(
    value: &mut Value,
    cut: BootstrapEadCut,
    verifier: &SigningKey,
    verifier_key: &TrustedBootstrapKey,
    host_witness: &SigningKey,
    host_witness_key: &TrustedBootstrapKey,
) {
    let Some((field, domain)) = cut.detached_signature() else {
        return;
    };
    ead_test_sync_digest(value, cut);
    let signed = ead_value_without_fields(
        value,
        &[field],
        BootstrapEadVectorRejectionCode::VerifierSignatureInvalid,
        "EAD test",
    )
    .expect("EAD signed value");
    let (signing_key, trusted_key) = if cut == BootstrapEadCut::T1 {
        (host_witness, host_witness_key)
    } else {
        (verifier, verifier_key)
    };
    value[field] = ead_test_signature(signing_key, trusted_key, domain, &signed);
}

fn ead_test_frame(cut: BootstrapEadCut, payload: Value) -> AccumulatedBootstrapFrame {
    let wrapper = ead_test_wrapper(cut);
    let payload_bytes = canonical(&payload);
    AccumulatedBootstrapFrame {
        frame_kind: cut.frame_kind().to_owned(),
        registration_id: cut.registration_id().to_owned(),
        schema_id: cut.schema_id().to_owned(),
        encoding: "CanonicalJson".to_owned(),
        frame_bytes: canonical(&wrapper),
        payload_sha256: digest(&payload_bytes),
        payload_bytes,
        payload,
    }
}

struct VolumeHeadVectorTestFixture {
    frames: Vec<AccumulatedBootstrapFrame>,
    digests: Vec<String>,
    hello_coverage: VerifiedPreLockSessionHello,
}

impl VolumeHeadVectorTestFixture {
    fn selected(&self) -> UnverifiedBootstrapVolumeHeadVectors<'_> {
        UnverifiedBootstrapVolumeHeadVectors {
            heads: self.frames.iter().collect(),
            digests: self.digests.clone(),
        }
    }

    fn verdict(&self) -> BootstrapVolumeHeadVectorVerdict {
        bootstrap_volume_head_vector_verdict(self.selected(), &self.hello_coverage)
    }

    fn sync_payloads(&mut self) {
        for (frame, digest_element) in self.frames.iter_mut().zip(&mut self.digests) {
            frame.payload_bytes = canonical(&frame.payload);
            frame.payload_sha256 = digest(&frame.payload_bytes);
            *digest_element = frame.payload_sha256.clone();
        }
    }

    fn rechain(&mut self) {
        for index in 0..self.frames.len() {
            let prior_digest = if index == 0 {
                ZERO_SHA256.to_owned()
            } else {
                digest(&canonical(&self.frames[index - 1].payload))
            };
            self.frames[index].payload["priorDigest"] = prior_digest.into();
        }
        self.sync_payloads();
    }
}

fn volume_head_test_journal(
    value: &mut Value,
    receipt_field: &str,
    head_field: &str,
    journal_id: &str,
    sequence: u64,
) {
    let mut receipt = sample_definition(
        V3Schema::VolumeEnrollmentHead,
        "StoreAppendReceipt",
        &format!("volume-receipt-{journal_id}-{sequence}"),
    );
    let mut head = sample_definition(
        V3Schema::VolumeEnrollmentHead,
        "JournalHeadBinding",
        &format!("volume-head-{journal_id}-{sequence}"),
    );
    let start_offset = (sequence - 1) * 100;
    let end_offset = sequence * 100;
    let head_digest = digest(format!("{journal_id}-head-{sequence}").as_bytes());
    let file_identity = json!({"device":"7","inode":"11"});
    receipt["journalId"] = journal_id.into();
    receipt["fileIdentity"] = file_identity.clone();
    receipt["sequence"] = sequence.to_string().into();
    receipt["startOffset"] = start_offset.to_string().into();
    receipt["endOffset"] = end_offset.to_string().into();
    receipt["framedLength"] = "100".into();
    receipt["previousHeadDigest"] =
        digest(format!("{journal_id}-prior-{sequence}").as_bytes()).into();
    receipt["payloadSha256"] =
        digest(format!("{journal_id}-payload-{sequence}").as_bytes()).into();
    receipt["frameDigest"] = digest(format!("{journal_id}-frame-{sequence}").as_bytes()).into();
    receipt["headDigest"] = head_digest.clone().into();
    head["journalId"] = journal_id.into();
    head["fileIdentity"] = file_identity;
    head["sequence"] = sequence.to_string().into();
    head["endOffset"] = end_offset.to_string().into();
    head["headDigest"] = head_digest.into();
    value[receipt_field] = receipt;
    value[head_field] = head;
}

fn volume_head_test_zero_journal(
    value: &mut Value,
    receipt_field: &str,
    head_field: &str,
    journal_id: &str,
) {
    value[receipt_field] = Value::Null;
    value[head_field]["journalId"] = journal_id.into();
    value[head_field]["fileIdentity"] = json!({"device":"7","inode":"11"});
    value[head_field]["sequence"] = "0".into();
    value[head_field]["endOffset"] = "0".into();
    value[head_field]["headDigest"] = ZERO_SHA256.into();
}

fn volume_head_vector_test_fixture() -> VolumeHeadVectorTestFixture {
    let journal_axes = [
        ("authorityReceipt", "authorityHead", AUTHORITY_JOURNAL_ID),
        ("episodesReceipt", "episodesHead", EPISODE_JOURNAL_ID),
        ("commandsReceipt", "commandsHead", COMMAND_JOURNAL_ID),
        ("auditReceipt", "auditHead", AUDIT_JOURNAL_ID),
    ];
    let mut payloads = Vec::new();
    for index in 0..3 {
        let mut payload = sample_artifact(
            V3Schema::VolumeEnrollmentHead,
            &format!("bootstrap-volume-head-{index}"),
        );
        payload["campaignId"] = "campaign".into();
        payload["scenarioId"] = "scenario".into();
        payload["universe"] = 7_u64.into();
        payload["pvcUid"] = "pvc".into();
        payload["volumeHandle"] = "volume".into();
        payload["volumeGeneration"] = (index + 1).to_string().into();
        payload["everEnrolled"] = (index != 0).into();
        payload["provisioningRecordDigest"] = "11".repeat(32).into();
        payload["activeMarkerDigest"] = "22".repeat(32).into();
        payload["admissionHeadDigest"] = format!("{:02x}", 0x30 + index).repeat(32).into();
        payload["immutableBundleRoot"] = format!("{:02x}", 0x40 + index).repeat(32).into();
        payload["ingressBodyRoot"] = format!("{:02x}", 0x50 + index).repeat(32).into();
        payload["handlerClosureRoot"] = format!("{:02x}", 0x60 + index).repeat(32).into();
        payload["episodeBoundaryRoot"] = format!("{:02x}", 0x70 + index).repeat(32).into();
        payload["sequence"] = (index + 1).to_string().into();
        payload["priorDigest"] = ZERO_SHA256.into();
        for (receipt, head, journal_id) in journal_axes {
            if index == 0 {
                volume_head_test_zero_journal(&mut payload, receipt, head, journal_id);
            } else {
                volume_head_test_journal(
                    &mut payload,
                    receipt,
                    head,
                    journal_id,
                    (index + 1) as u64,
                );
            }
        }
        payloads.push(payload);
    }
    let frames = payloads
        .into_iter()
        .map(|payload| {
            let payload_bytes = canonical(&payload);
            let payload_sha256 = digest(&payload_bytes);
            AccumulatedBootstrapFrame {
                frame_kind: "VolumeEnrollmentHead".to_owned(),
                registration_id: "schema.volume-enrollment-head-v1".to_owned(),
                schema_id: "chaos.aimock-volume-enrollment-head/v1".to_owned(),
                encoding: "CanonicalJson".to_owned(),
                frame_bytes: Vec::new(),
                payload_bytes,
                payload_sha256,
                payload,
            }
        })
        .collect::<Vec<_>>();
    let digests = frames
        .iter()
        .map(|frame| frame.payload_sha256.clone())
        .collect();
    let hello_coverage = VerifiedPreLockSessionHello {
        hello: test_canonical_bytes(Vec::new(), VerifiedPreLockSessionHelloProjection),
        volume_head_count: 3,
        volume_head_vector_sha256: Sha256([0; 32]),
        current_volume_head_sha256: Sha256([0; 32]),
        runner_runtime_observation_sha256: Sha256([0; 32]),
        sidecar_runtime_observation_sha256: Sha256([0; 32]),
    };
    let mut fixture = VolumeHeadVectorTestFixture {
        frames,
        digests,
        hello_coverage,
    };
    fixture.rechain();
    fixture
}

#[test]
fn volume_head_payload_and_envelope_digests_are_distinct_and_joinable() {
    let fixture = volume_head_vector_test_fixture();
    let verified =
        verify_bootstrap_volume_head_vectors(fixture.selected(), &fixture.hello_coverage)
            .expect("known direct payloads pass the shipped bootstrap verifier");
    let payload = &verified
        .volume_heads
        .as_slice()
        .last()
        .expect("verified vector is nonempty")
        .bytes;
    let bootstrap_payload_digest = verified
        .volume_head_digests
        .as_slice()
        .last()
        .expect("verified digest vector is nonempty")
        .to_hex();

    let signing_key = test_signing_key(0x6e);
    let trusted = trusted_key("authority-sidecar", "digest-split-proof", &signing_key);
    let secret = ReceiverSecret {
        seed: Zeroizing::new(signing_key.to_bytes()),
        receiver_id: "receiver".to_owned(),
        receiver_incarnation: "2".repeat(64),
        enrollment_id: "3".repeat(64),
        key_id: trusted.key_id,
        spki_sha256: trusted.spki_sha256,
    };
    let envelope = secret
        .sign_envelope(
            payload,
            V3Schema::VolumeEnrollmentHead,
            "VolumeEnrollmentHead",
            "runner",
            "cortexkit-chaos-volume-enrollment-head/v1",
        )
        .expect("shipped serializer emits a valid volume-head envelope");
    let envelope_value =
        parse_v3_artifact_for_parity(&envelope, V3Schema::SingleSignerEnvelope)
            .expect("shipped parser accepts the serialized envelope");
    let decoded_payload = decode(&envelope_value, "payloadBase64", MAX_LIFECYCLE_BYTES)
        .expect("shipped decoder recovers exact payload bytes");
    let envelope_payload_digest = text(&envelope_value, "payloadSha256").unwrap();
    let envelope_digest = digest(&envelope);

    assert_eq!(digest(&decoded_payload), envelope_payload_digest);
    assert_eq!(envelope_payload_digest, bootstrap_payload_digest);
    assert_ne!(envelope_digest, bootstrap_payload_digest);
    println!("payload_sha256={bootstrap_payload_digest}");
    println!("envelope_payload_sha256={envelope_payload_digest}");
    println!("envelope_sha256={envelope_digest}");
}

fn assert_volume_head_vector_rejected(
    fixture: &VolumeHeadVectorTestFixture,
    expected: BootstrapVolumeHeadVectorRejectionCode,
) {
    assert_eq!(
        fixture.verdict(),
        BootstrapVolumeHeadVectorVerdict::Rejected(expected)
    );
}

#[test]
fn volume_head_vector_accepts_all_three_exact_direct_payloads() {
    let fixture = volume_head_vector_test_fixture();
    let verified =
        verify_bootstrap_volume_head_vectors(fixture.selected(), &fixture.hello_coverage)
            .expect("authentic coherent volume-head vector");
    assert_eq!(verified.volume_heads.as_slice().len(), 3);
    assert_eq!(verified.volume_head_digests.as_slice().len(), 3);
    for (index, head) in verified.volume_heads.as_slice().iter().enumerate() {
        assert_eq!(head.bytes, fixture.frames[index].payload_bytes);
        assert_eq!(
            verified.volume_head_digests.as_slice()[index].0,
            <[u8; 32]>::from(Sha256Hasher::digest(&head.bytes))
        );
    }
}

#[test]
fn volume_head_vector_accepts_retained_window_starting_after_genesis() {
    let fixture = volume_head_vector_test_fixture();
    let selected = UnverifiedBootstrapVolumeHeadVectors {
        heads: fixture.frames[1..].iter().collect(),
        digests: fixture.digests[1..].to_vec(),
    };
    assert_eq!(
        bootstrap_volume_head_vector_verdict(selected, &fixture.hello_coverage),
        BootstrapVolumeHeadVectorVerdict::Accepted
    );
}

#[test]
fn volume_head_vector_allows_advancing_snapshot_digests() {
    let fixture = volume_head_vector_test_fixture();
    assert_ne!(
        fixture.frames[0].payload["admissionHeadDigest"],
        fixture.frames[1].payload["admissionHeadDigest"]
    );
    assert_ne!(
        fixture.frames[0].payload["immutableBundleRoot"],
        fixture.frames[1].payload["immutableBundleRoot"]
    );
    assert_eq!(
        fixture.verdict(),
        BootstrapVolumeHeadVectorVerdict::Accepted
    );
}

#[test]
fn volume_head_cardinality_below_one_isolated_among_2() {
    let fixture = volume_head_vector_test_fixture();
    assert_eq!(
        fixture.verdict(),
        BootstrapVolumeHeadVectorVerdict::Accepted
    );
    assert_eq!(
        bootstrap_volume_head_vector_verdict(
            UnverifiedBootstrapVolumeHeadVectors {
                heads: Vec::new(),
                digests: Vec::new(),
            },
            &fixture.hello_coverage,
        ),
        BootstrapVolumeHeadVectorVerdict::Rejected(
            BootstrapVolumeHeadVectorRejectionCode::CardinalityBelowMinimum
        )
    );
}

#[test]
fn volume_head_cardinality_above_sixteen_isolated_among_2() {
    let fixture = volume_head_vector_test_fixture();
    assert_eq!(
        fixture.verdict(),
        BootstrapVolumeHeadVectorVerdict::Accepted
    );
    assert_eq!(
        bootstrap_volume_head_vector_verdict(
            UnverifiedBootstrapVolumeHeadVectors {
                heads: vec![&fixture.frames[0]; 17],
                digests: vec![fixture.digests[0].clone(); 17],
            },
            &fixture.hello_coverage,
        ),
        BootstrapVolumeHeadVectorVerdict::Rejected(
            BootstrapVolumeHeadVectorRejectionCode::CardinalityAboveMaximum
        )
    );
}

#[test]
fn volume_head_vector_length_mismatch_isolated_as_single_length_arm() {
    let fixture = volume_head_vector_test_fixture();
    let selected = UnverifiedBootstrapVolumeHeadVectors {
        heads: fixture.frames.iter().collect(),
        digests: fixture.digests[..2].to_vec(),
    };
    assert_eq!(
        bootstrap_volume_head_vector_verdict(selected, &fixture.hello_coverage),
        BootstrapVolumeHeadVectorVerdict::Rejected(
            BootstrapVolumeHeadVectorRejectionCode::VectorLengthMismatch
        )
    );
}

#[test]
fn volume_head_wrong_kind_isolated_among_5_frame_bindings() {
    let mut fixture = volume_head_vector_test_fixture();
    assert_eq!(
        fixture.verdict(),
        BootstrapVolumeHeadVectorVerdict::Accepted
    );
    fixture.frames[1].frame_kind = "RuntimeObservation".to_owned();
    assert_volume_head_vector_rejected(
        &fixture,
        BootstrapVolumeHeadVectorRejectionCode::FrameKindMismatch,
    );
}

#[test]
fn volume_head_wrong_single_route_isolated_among_5_frame_bindings() {
    let mut fixture = volume_head_vector_test_fixture();
    fixture.frames[1].registration_id = "manifest-member.active-campaign-marker".to_owned();
    assert_volume_head_vector_rejected(
        &fixture,
        BootstrapVolumeHeadVectorRejectionCode::SchemaRouteMismatch,
    );
}

#[test]
fn volume_head_wrong_encoding_isolated_among_5_frame_bindings() {
    let mut fixture = volume_head_vector_test_fixture();
    assert_eq!(
        fixture.verdict(),
        BootstrapVolumeHeadVectorVerdict::Accepted
    );
    fixture.frames[1].encoding = "CanonicalYaml".to_owned();
    assert_volume_head_vector_rejected(
        &fixture,
        BootstrapVolumeHeadVectorRejectionCode::EncodingMismatch,
    );
}

#[test]
fn volume_head_noncanonical_payload_isolated_among_5_frame_bindings() {
    let mut fixture = volume_head_vector_test_fixture();
    assert_eq!(
        fixture.verdict(),
        BootstrapVolumeHeadVectorVerdict::Accepted
    );
    fixture.frames[1].payload_bytes.push(b' ');
    fixture.frames[1].payload_sha256 = digest(&fixture.frames[1].payload_bytes);
    fixture.digests[1] = fixture.frames[1].payload_sha256.clone();
    assert_volume_head_vector_rejected(
        &fixture,
        BootstrapVolumeHeadVectorRejectionCode::NonCanonicalPayload,
    );
}

#[test]
fn volume_head_digest_mismatch_isolated_among_5_frame_bindings() {
    let mut fixture = volume_head_vector_test_fixture();
    assert_eq!(
        fixture.verdict(),
        BootstrapVolumeHeadVectorVerdict::Accepted
    );
    fixture.digests[1] = ZERO_SHA256.to_owned();
    assert_volume_head_vector_rejected(
        &fixture,
        BootstrapVolumeHeadVectorRejectionCode::ElementDigestMismatch,
    );
}

#[test]
fn volume_head_missing_required_field_isolated_among_3_schema_arms() {
    let mut fixture = volume_head_vector_test_fixture();
    fixture.frames[1]
        .payload
        .as_object_mut()
        .expect("volume object")
        .remove("campaignId");
    fixture.rechain();
    assert_volume_head_vector_rejected(
        &fixture,
        BootstrapVolumeHeadVectorRejectionCode::MissingRequiredField,
    );
}

#[test]
fn volume_head_unknown_property_isolated_among_3_schema_arms() {
    let mut fixture = volume_head_vector_test_fixture();
    fixture.frames[1].payload["unknownVolumeHeadProperty"] = true.into();
    fixture.rechain();
    assert_volume_head_vector_rejected(
        &fixture,
        BootstrapVolumeHeadVectorRejectionCode::UnknownProperty,
    );
}

#[test]
fn volume_head_closed_schema_violation_isolated_among_3_schema_arms() {
    let mut fixture = volume_head_vector_test_fixture();
    fixture.frames[1].payload["tag"] = "NotVolumeEnrollmentHead".into();
    fixture.rechain();
    assert_volume_head_vector_rejected(
        &fixture,
        BootstrapVolumeHeadVectorRejectionCode::SchemaViolation,
    );
}

#[test]
fn volume_head_sequence_outside_u64_isolated_among_2_numeric_arms() {
    let mut fixture = volume_head_vector_test_fixture();
    fixture.frames[1].payload["sequence"] = "99999999999999999999".into();
    fixture.rechain();
    assert_volume_head_vector_rejected(
        &fixture,
        BootstrapVolumeHeadVectorRejectionCode::SequenceInvalid,
    );
}

#[test]
fn volume_head_generation_outside_u64_isolated_among_2_numeric_arms() {
    let mut fixture = volume_head_vector_test_fixture();
    fixture.frames[1].payload["volumeGeneration"] = "99999999999999999999".into();
    fixture.rechain();
    assert_volume_head_vector_rejected(
        &fixture,
        BootstrapVolumeHeadVectorRejectionCode::VolumeGenerationInvalid,
    );
}

#[test]
fn volume_head_sequence_gap_isolated_among_4_chain_arms() {
    let mut fixture = volume_head_vector_test_fixture();
    assert_eq!(
        fixture.verdict(),
        BootstrapVolumeHeadVectorVerdict::Accepted
    );
    fixture.frames[1].payload["sequence"] = "3".into();
    fixture.rechain();
    assert_volume_head_vector_rejected(
        &fixture,
        BootstrapVolumeHeadVectorRejectionCode::SequenceGap,
    );
}

#[test]
fn volume_head_prior_digest_mismatch_isolated_among_4_chain_arms() {
    let mut fixture = volume_head_vector_test_fixture();
    assert_eq!(
        fixture.verdict(),
        BootstrapVolumeHeadVectorVerdict::Accepted
    );
    fixture.frames[1].payload["priorDigest"] = "ff".repeat(32).into();
    fixture.sync_payloads();
    assert_volume_head_vector_rejected(
        &fixture,
        BootstrapVolumeHeadVectorRejectionCode::PriorDigestMismatch,
    );
}

#[test]
fn volume_head_missing_predecessor_isolated_among_4_chain_arms() {
    let mut fixture = volume_head_vector_test_fixture();
    assert_eq!(
        fixture.verdict(),
        BootstrapVolumeHeadVectorVerdict::Accepted
    );
    fixture.frames.remove(1);
    fixture.digests.remove(1);
    assert_volume_head_vector_rejected(
        &fixture,
        BootstrapVolumeHeadVectorRejectionCode::MissingPredecessor,
    );
}

#[test]
fn volume_head_reordering_isolated_among_4_chain_arms() {
    let mut fixture = volume_head_vector_test_fixture();
    assert_eq!(
        fixture.verdict(),
        BootstrapVolumeHeadVectorVerdict::Accepted
    );
    fixture.frames.swap(1, 2);
    fixture.digests.swap(1, 2);
    assert_volume_head_vector_rejected(
        &fixture,
        BootstrapVolumeHeadVectorRejectionCode::Reordered,
    );
}

macro_rules! volume_head_constant_isolation_test {
    ($name:ident, $field:literal, $replacement:expr, $code:ident) => {
        #[test]
        fn $name() {
            let mut fixture = volume_head_vector_test_fixture();
            assert_eq!(
                fixture.verdict(),
                BootstrapVolumeHeadVectorVerdict::Accepted
            );
            fixture.frames[1].payload[$field] = $replacement;
            fixture.rechain();
            assert_volume_head_vector_rejected(
                &fixture,
                BootstrapVolumeHeadVectorRejectionCode::$code,
            );
        }
    };
}

volume_head_constant_isolation_test!(
    volume_head_campaign_id_invariant_isolated_among_7,
    "campaignId",
    "other-campaign".into(),
    CampaignIdMismatch
);
volume_head_constant_isolation_test!(
    volume_head_scenario_id_invariant_isolated_among_7,
    "scenarioId",
    "other-scenario".into(),
    ScenarioIdMismatch
);
volume_head_constant_isolation_test!(
    volume_head_universe_invariant_isolated_among_7,
    "universe",
    8_u64.into(),
    UniverseMismatch
);
volume_head_constant_isolation_test!(
    volume_head_pvc_uid_invariant_isolated_among_7,
    "pvcUid",
    "other-pvc".into(),
    PvcUidMismatch
);
volume_head_constant_isolation_test!(
    volume_head_volume_handle_invariant_isolated_among_7,
    "volumeHandle",
    "other-volume".into(),
    VolumeHandleMismatch
);
volume_head_constant_isolation_test!(
    volume_head_provisioning_digest_invariant_isolated_among_7,
    "provisioningRecordDigest",
    "aa".repeat(32).into(),
    ProvisioningRecordDigestMismatch
);
volume_head_constant_isolation_test!(
    volume_head_active_marker_invariant_isolated_among_7,
    "activeMarkerDigest",
    "bb".repeat(32).into(),
    ActiveMarkerDigestMismatch
);

#[test]
fn volume_head_generation_regression_isolated_among_8_progression_arms() {
    let mut fixture = volume_head_vector_test_fixture();
    assert_eq!(
        fixture.verdict(),
        BootstrapVolumeHeadVectorVerdict::Accepted
    );
    fixture.frames[2].payload["volumeGeneration"] = "1".into();
    fixture.rechain();
    assert_volume_head_vector_rejected(
        &fixture,
        BootstrapVolumeHeadVectorRejectionCode::VolumeGenerationRegression,
    );
}

#[test]
fn volume_head_ever_enrolled_regression_isolated_among_8_progression_arms() {
    let mut fixture = volume_head_vector_test_fixture();
    assert_eq!(
        fixture.verdict(),
        BootstrapVolumeHeadVectorVerdict::Accepted
    );
    fixture.frames[2].payload["everEnrolled"] = false.into();
    fixture.rechain();
    assert_volume_head_vector_rejected(
        &fixture,
        BootstrapVolumeHeadVectorRejectionCode::EverEnrolledRegression,
    );
}

macro_rules! volume_head_journal_regression_test {
    ($name:ident, $receipt:literal, $head:literal, $code:ident) => {
        #[test]
        fn $name() {
            let mut fixture = volume_head_vector_test_fixture();
            assert_eq!(
                fixture.verdict(),
                BootstrapVolumeHeadVectorVerdict::Accepted
            );
            fixture.frames[2].payload[$receipt]["sequence"] = "1".into();
            fixture.frames[2].payload[$receipt]["startOffset"] = "0".into();
            fixture.frames[2].payload[$receipt]["endOffset"] = "100".into();
            fixture.frames[2].payload[$receipt]["framedLength"] = "100".into();
            fixture.frames[2].payload[$head]["sequence"] = "1".into();
            fixture.frames[2].payload[$head]["endOffset"] = "100".into();
            fixture.rechain();
            assert_volume_head_vector_rejected(
                &fixture,
                BootstrapVolumeHeadVectorRejectionCode::$code,
            );
        }
    };
}

volume_head_journal_regression_test!(
    volume_head_authority_regression_isolated_among_8_progression_arms,
    "authorityReceipt",
    "authorityHead",
    AuthorityHeadRegression
);
volume_head_journal_regression_test!(
    volume_head_episodes_regression_isolated_among_8_progression_arms,
    "episodesReceipt",
    "episodesHead",
    EpisodesHeadRegression
);
volume_head_journal_regression_test!(
    volume_head_commands_regression_isolated_among_8_progression_arms,
    "commandsReceipt",
    "commandsHead",
    CommandsHeadRegression
);
