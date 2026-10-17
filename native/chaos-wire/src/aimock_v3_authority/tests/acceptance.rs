
fn acceptance_test_authority_key(role: &str, signing_key: &SigningKey) -> Value {
    let mut spki = SPKI_PREFIX.to_vec();
    spki.extend_from_slice(signing_key.verifying_key().as_bytes());
    json!({
        "role": role,
        "keyId": format!("{}-acceptance-key", role.to_ascii_lowercase()),
        "spkiDerBase64": BASE64.encode(&spki),
        "spkiSha256": digest(&spki),
        "algorithm": "Ed25519",
    })
}

fn acceptance_test_signature_metadata(authority_key: &Value, role: &str) -> Value {
    json!({
        "keyId": authority_key["keyId"],
        "role": role,
        "spkiDerBase64": authority_key["spkiDerBase64"],
        "spkiSha256": authority_key["spkiSha256"],
        "algorithm": authority_key["algorithm"],
        "signatureBase64": "",
    })
}

fn acceptance_test_refresh_observation_digest(
    observation: &mut Value,
    digest_field: &str,
    domain: &str,
) {
    let mut preimage = observation.as_object().expect("observation object").clone();
    preimage.remove(digest_field);
    observation[digest_field] = Value::String(
        domain_digest(domain, &Value::Object(preimage)).expect("observation digest"),
    );
}

fn acceptance_test_install_observation(
    recipe: &mut Value,
    wrapper_field: &str,
    outer_digest_field: &str,
    schema_id: &str,
    digest_field: &str,
    observation: &Value,
) {
    let bytes = canonical(observation);
    recipe[wrapper_field] = json!({
        "schemaVersion": "chaos.canonical-bytes/v2",
        "schemaId": schema_id,
        "encoding": "CanonicalJson",
        "bytesBase64": BASE64.encode(&bytes),
        "byteLength": bytes.len(),
        "sha256": digest(&bytes),
    });
    recipe[outer_digest_field] = observation[digest_field].clone();
}

fn acceptance_test_observation(recipe: &Value, wrapper_field: &str) -> Value {
    let encoded = recipe[wrapper_field]["bytesBase64"]
        .as_str()
        .expect("observation bytes");
    serde_json::from_slice(&BASE64.decode(encoded).expect("observation base64"))
        .expect("observation JSON")
}

fn acceptance_test_stable_binding(recipe: &Value) -> String {
    let subject = &recipe["runnerAuthority"]["subject"];
    domain_digest(
        "cortexkit-chaos-bootstrap-runner-stable-subject-key-binding-digest/v2",
        &json!({
            "role": "Runner",
            "machineIdSha256": subject["machineIdSha256"],
            "bootId": subject["bootId"],
            "nodeUid": subject["nodeUid"],
            "hostIncarnation": subject["hostIncarnation"],
            "subjectKey": recipe["runnerAuthority"]["subjectKey"],
        }),
    )
    .expect("stable Runner binding")
}

fn acceptance_test_refresh_uniqueness(recipe: &mut Value) {
    let challenge = BASE64
        .decode(
            recipe["challengeBase64"]
                .as_str()
                .expect("challenge base64"),
        )
        .expect("challenge");
    recipe["challengeSha256"] = Value::String(digest(&challenge));
    let stable_binding = acceptance_test_stable_binding(recipe);
    recipe["challengeUniquenessKey"] = Value::String(
        domain_digest(
            "cortexkit-chaos-bootstrap-challenge-uniqueness-key/v2",
            &json!({
                "activeMarkerDigest": recipe["campaign"]["activeMarkerDigest"],
                "runnerStableSubjectKeyBindingSha256": stable_binding,
                "challengeSha256": recipe["challengeSha256"],
            }),
        )
        .expect("challenge uniqueness key"),
    );
}

fn acceptance_test_refresh_epoch(recipe: &mut Value) {
    recipe["bootstrapEpochId"] = Value::String(
        domain_digest(
            "cortexkit-chaos-bootstrap-epoch-id/v2",
            &json!({
                "connectionAttemptId": recipe["connectionAttemptId"],
                "challengeUniquenessKey": recipe["challengeUniquenessKey"],
                "challengeSha256": recipe["challengeSha256"],
                "observedPriorSessionHead": recipe["observedPriorSessionHead"],
            }),
        )
        .expect("bootstrap epoch id"),
    );
}

fn acceptance_test_sign_only(
    recipe: &mut Value,
    runner_signing_key: &SigningKey,
    host_signing_key: &SigningKey,
) {
    let acceptance =
        recipe["schemaVersion"] == "chaos.bootstrap-challenge-acceptance-recipe/v2";
    let runner_domain = if acceptance {
        "cortexkit-chaos-bootstrap-challenge-acceptance-runner/v2"
    } else {
        "cortexkit-chaos-bootstrap-challenge-refusal-runner/v2"
    };
    let host_domain = if acceptance {
        "cortexkit-chaos-bootstrap-challenge-acceptance-host-witness/v2"
    } else {
        "cortexkit-chaos-bootstrap-challenge-refusal-host-witness/v2"
    };
    let runner_key = recipe["runnerAuthority"]["subjectKey"].clone();
    let host_key = recipe["hostAuthority"]["subjectKey"].clone();
    recipe["runnerSignature"] = acceptance_test_signature_metadata(&runner_key, "Runner");
    recipe["hostWitnessSignature"] =
        acceptance_test_signature_metadata(&host_key, "HostWitness");
    let mut fields = recipe.as_object().expect("recipe object").clone();
    fields.remove("runnerSignature");
    fields.remove("hostWitnessSignature");
    let signature_value = Value::Object(fields);
    let runner_preimage =
        recipe_signature_preimage(runner_domain, &signature_value).expect("Runner preimage");
    let host_preimage =
        recipe_signature_preimage(host_domain, &signature_value).expect("host preimage");
    recipe["runnerSignature"]["signatureBase64"] =
        Value::String(BASE64.encode(runner_signing_key.sign(&runner_preimage).to_bytes()));
    recipe["hostWitnessSignature"]["signatureBase64"] =
        Value::String(BASE64.encode(host_signing_key.sign(&host_preimage).to_bytes()));
}

fn acceptance_test_refresh_recipe(
    recipe: &mut Value,
    runner_signing_key: &SigningKey,
    host_signing_key: &SigningKey,
) {
    let (digest_field, digest_domain) =
        if recipe["schemaVersion"] == "chaos.bootstrap-challenge-acceptance-recipe/v2" {
            (
                "acceptanceRecipeSha256",
                "cortexkit-chaos-bootstrap-challenge-acceptance-recipe-digest/v2",
            )
        } else {
            (
                "refusalRecipeSha256",
                "cortexkit-chaos-bootstrap-challenge-refusal-recipe-digest/v2",
            )
        };
    let mut preimage = recipe.as_object().expect("recipe object").clone();
    preimage.remove(digest_field);
    preimage.remove("runnerSignature");
    preimage.remove("hostWitnessSignature");
    recipe[digest_field] = Value::String(
        domain_digest(digest_domain, &Value::Object(preimage)).expect("recipe digest"),
    );
    acceptance_test_sign_only(recipe, runner_signing_key, host_signing_key);
}

fn acceptance_test_post_append_carrier(recipe: &Value) -> Value {
    let mut framed_bytes = canonical(recipe);
    framed_bytes.push(b'\n');
    json!({
        "schemaVersion": "chaos.canonical-bytes/v2",
        "schemaId": "chaos.runner-durable-record/v2",
        "encoding": "CanonicalJson",
        "bytesBase64": BASE64.encode(&framed_bytes),
        "byteLength": framed_bytes.len(),
        "sha256": digest(&framed_bytes),
    })
}

fn acceptance_test_first_carrier(record: &Value) -> Value {
    let bytes = canonical(record);
    let carrier_sha256 = digest(&bytes);
    json!({
        "carrier": {
            "schemaVersion": "chaos.canonical-bytes/v2",
            "schemaId": "chaos.runner-durable-record/v2",
            "encoding": "CanonicalJson",
            "bytesBase64": BASE64.encode(&bytes),
            "byteLength": bytes.len(),
            "sha256": carrier_sha256,
        },
        "carrierSha256": carrier_sha256,
        "receipt": record["receipt"],
        "head": record["resultingHead"],
    })
}

fn acceptance_test_ledger_with_first_recipe(
    recipe: &mut Value,
    runner_signing_key: &SigningKey,
    host_signing_key: &SigningKey,
) -> RunnerLedgerTestFixture {
    let (root_guard, root, _) = prepared_store("acceptance-first-carrier");
    let path = root.join(RunnerLedgerId::Session.as_str());
    File::create(&path).expect("create acceptance ledger");
    let file = File::open(&path).expect("open acceptance ledger for identity");
    let identity = RunnerLedgerMetadata::from_file(&file)
        .expect("acceptance ledger metadata")
        .stable_identity();
    let identity_digest = domain_digest(RUNNER_LEDGER_FILE_IDENTITY_DIGEST_DOMAIN, &identity)
        .expect("acceptance ledger identity digest");
    let previous_head = runner_ledger_genesis_head(RunnerLedgerId::Session, &identity_digest);
    recipe["observedPriorSessionReceipt"] = Value::Null;
    recipe["observedPriorSessionHead"] = previous_head.clone();
    acceptance_test_refresh_epoch(recipe);
    acceptance_test_refresh_recipe(recipe, runner_signing_key, host_signing_key);
    let recipe_bytes = canonical(recipe);
    let mut framed_bytes = recipe_bytes.clone();
    framed_bytes.push(b'\n');
    let end_offset = u64::try_from(framed_bytes.len()).expect("acceptance framed length");
    let mut receipt = json!({
        "schemaVersion": "chaos.runner-ledger-receipt/v2",
        "ledgerId": RunnerLedgerId::Session.as_str(),
        "fileIdentity": identity,
        "fileObservationBefore": {
            "stableIdentity": identity,
            "size": "0",
        },
        "fileObservationAfter": {
            "stableIdentity": identity,
            "size": end_offset.to_string(),
        },
        "sequence": 1,
        "startOffset": 0,
        "endOffset": end_offset,
        "framedLength": end_offset,
        "previousHeadSha256": previous_head["headSha256"],
        "payloadSha256": digest(&recipe_bytes),
        "frameSha256": digest(&framed_bytes),
        "headSha256": ZERO_SHA256,
    });
    let mut receipt_preimage = receipt.as_object().expect("acceptance receipt").clone();
    receipt_preimage.remove("headSha256");
    receipt["headSha256"] = Value::String(
        domain_digest(
            RUNNER_LEDGER_HEAD_DIGEST_DOMAIN,
            &Value::Object(receipt_preimage),
        )
        .expect("acceptance receipt head"),
    );
    let resulting_head = json!({
        "ledgerId": RunnerLedgerId::Session.as_str(),
        "fileIdentitySha256": identity_digest,
        "sequence": 1,
        "endOffset": end_offset,
        "headSha256": receipt["headSha256"],
    });
    let mut record = json!({
        "schemaVersion": "chaos.runner-durable-record/v2",
        "recordKind": "ChallengeAccepted",
        "signedRecipe": runner_ledger_test_wrapper(
            RunnerRecordKind::ChallengeAccepted.recipe_schema(),
            &recipe_bytes,
        ),
        "receipt": receipt,
        "resultingHead": resulting_head,
        "recordSha256": ZERO_SHA256,
    });
    refresh_runner_ledger_test_record_digest(&mut record);
    std::fs::write(&path, framed_bytes).expect("write acceptance ledger");
    RunnerLedgerTestFixture {
        _root: root_guard,
        path,
        ledger_id: RunnerLedgerId::Session,
        records: vec![record],
        observed_head: resulting_head,
    }
}

fn acceptance_artifacts_test_acceptance_fixture(label: &str) -> AcceptanceArtifactsTestFixture {
    let runner_signing_key = test_signing_key(0x81);
    let host_signing_key = test_signing_key(0x82);
    let marker_bytes = active_campaign_marker_test_bytes("acceptance-campaign");
    let marker = active_campaign_marker_test_local(&marker_bytes);
    let ledger = runner_ledger_test_fixture(label, RunnerLedgerId::Session, &[], false);
    let replay = verify_runner_ledger(
        &ledger.path,
        ledger.ledger_id,
        &ledger.records,
        &ledger.observed_head,
    )
    .expect("verified genesis replay");
    let mut recipe: Value = serde_json::from_str(include_str!(
        "../../../../../fixtures/chaos-wire/bootstrap-v2-schema/bootstrap-challenge-acceptance-recipe.v2.valid.json"
    ))
    .expect("acceptance fixture");
    recipe["campaign"]["campaignId"] = Value::String("acceptance-campaign".to_owned());
    recipe["campaign"]["activeMarkerDigest"] =
        Value::String(marker.active_marker_digest.clone());
    recipe["runnerAuthority"]["subjectKey"] =
        acceptance_test_authority_key("Runner", &runner_signing_key);
    recipe["hostAuthority"]["subjectKey"] =
        acceptance_test_authority_key("HostWitness", &host_signing_key);
    recipe["connectionAttemptId"] = Value::String("21".repeat(32));
    recipe["challengeBase64"] = Value::String(BASE64.encode([0x31; 32]));
    recipe["observedPriorSessionReceipt"] = Value::Null;
    recipe["observedPriorSessionHead"] = replay.current_head.clone();
    recipe["acceptedAtBoottime"] = Value::String("10".to_owned());
    recipe["expiresAtBoottime"] = Value::String("20".to_owned());

    let mut sidecar_observation: Value = serde_json::from_str(include_str!(
        "../../../../../fixtures/chaos-wire/bootstrap-v2-schema/sidecar-local-observation.v2.valid.json"
    ))
    .expect("sidecar observation fixture");
    sidecar_observation["activeMarkerDigest"] =
        Value::String(marker.active_marker_digest.clone());
    sidecar_observation["connectionAttemptId"] = recipe["connectionAttemptId"].clone();
    acceptance_test_refresh_observation_digest(
        &mut sidecar_observation,
        "sidecarLocalObservationSha256",
        "cortexkit-chaos-aimock-sidecar-local-observation-digest/v2",
    );
    acceptance_test_install_observation(
        &mut recipe,
        "sidecarLocalObservation",
        "sidecarLocalObservationSha256",
        "chaos.sidecar-local-observation/v2",
        "sidecarLocalObservationSha256",
        &sidecar_observation,
    );

    let mut runner_observation: Value = serde_json::from_str(include_str!(
        "../../../../../fixtures/chaos-wire/bootstrap-v2-schema/runner-connection-observation.v2.valid.json"
    ))
    .expect("Runner observation fixture");
    runner_observation["activeMarkerDigest"] =
        Value::String(marker.active_marker_digest.clone());
    runner_observation["connectionAttemptId"] = recipe["connectionAttemptId"].clone();
    runner_observation["challengeSha256"] = Value::String(digest(&[0x31; 32]));
    acceptance_test_refresh_observation_digest(
        &mut runner_observation,
        "runnerConnectionObservationSha256",
        "cortexkit-chaos-bootstrap-runner-connection-observation-digest/v2",
    );
    acceptance_test_install_observation(
        &mut recipe,
        "runnerConnectionObservation",
        "runnerConnectionObservationSha256",
        "chaos.runner-connection-observation/v2",
        "runnerConnectionObservationSha256",
        &runner_observation,
    );
    acceptance_test_refresh_uniqueness(&mut recipe);
    acceptance_test_refresh_epoch(&mut recipe);
    acceptance_test_refresh_recipe(&mut recipe, &runner_signing_key, &host_signing_key);
    AcceptanceArtifactsTestFixture {
        recipe,
        runner_signing_key,
        host_signing_key,
        marker,
        replay,
        _ledger: ledger,
    }
}

fn acceptance_test_append_recipe(
    ledger: &mut RunnerLedgerTestFixture,
    recipe: &Value,
) -> Value {
    let recipe_bytes = canonical(recipe);
    let mut framed_bytes = recipe_bytes.clone();
    framed_bytes.push(b'\n');
    let previous_head = ledger.observed_head.clone();
    let previous_sequence = previous_head["sequence"]
        .as_u64()
        .expect("previous sequence");
    let sequence = previous_sequence + 1;
    let start_offset = previous_head["endOffset"].as_u64().expect("start offset");
    let framed_length = u64::try_from(framed_bytes.len()).expect("framed length");
    let end_offset = start_offset + framed_length;
    let identity = ledger.records[0]["receipt"]["fileIdentity"].clone();
    let mut receipt = json!({
        "schemaVersion": "chaos.runner-ledger-receipt/v2",
        "ledgerId": RunnerLedgerId::Session.as_str(),
        "fileIdentity": identity,
        "fileObservationBefore": {
            "stableIdentity": identity,
            "size": start_offset.to_string(),
        },
        "fileObservationAfter": {
            "stableIdentity": identity,
            "size": end_offset.to_string(),
        },
        "sequence": sequence,
        "startOffset": start_offset,
        "endOffset": end_offset,
        "framedLength": framed_length,
        "previousHeadSha256": previous_head["headSha256"],
        "payloadSha256": digest(&recipe_bytes),
        "frameSha256": digest(&framed_bytes),
        "headSha256": ZERO_SHA256,
    });
    let mut receipt_preimage = receipt.as_object().expect("response receipt").clone();
    receipt_preimage.remove("headSha256");
    receipt["headSha256"] = Value::String(
        domain_digest(
            RUNNER_LEDGER_HEAD_DIGEST_DOMAIN,
            &Value::Object(receipt_preimage),
        )
        .expect("response receipt head"),
    );
    let resulting_head = json!({
        "ledgerId": RunnerLedgerId::Session.as_str(),
        "fileIdentitySha256": previous_head["fileIdentitySha256"],
        "sequence": sequence,
        "endOffset": end_offset,
        "headSha256": receipt["headSha256"],
    });
    let refused = recipe["schemaVersion"] == "chaos.bootstrap-challenge-refusal-recipe/v2";
    let kind = if refused {
        RunnerRecordKind::ChallengeRefused
    } else {
        RunnerRecordKind::ChallengeAccepted
    };
    let mut record = json!({
        "schemaVersion": "chaos.runner-durable-record/v2",
        "recordKind": if refused { "ChallengeRefused" } else { "ChallengeAccepted" },
        "signedRecipe": runner_ledger_test_wrapper(kind.recipe_schema(), &recipe_bytes),
        "receipt": receipt,
        "resultingHead": resulting_head,
        "recordSha256": ZERO_SHA256,
    });
    refresh_runner_ledger_test_record_digest(&mut record);
    let mut physical_bytes = std::fs::read(&ledger.path).expect("read prior ledger");
    physical_bytes.extend_from_slice(&framed_bytes);
    std::fs::write(&ledger.path, physical_bytes).expect("append response ledger frame");
    ledger.observed_head = resulting_head;
    ledger.records.push(record.clone());
    record
}

fn acceptance_artifacts_test_refusal_fixture() -> (AcceptanceArtifactsTestFixture, Value) {
    let first = acceptance_artifacts_test_acceptance_fixture("acceptance-first-genesis");
    let first_recipe = first.recipe.clone();
    let uniqueness_key = first_recipe["challengeUniquenessKey"]
        .as_str()
        .expect("uniqueness key")
        .to_owned();
    let bootstrap_epoch_id = first_recipe["bootstrapEpochId"]
        .as_str()
        .expect("epoch id")
        .to_owned();
    assert_eq!(
        first_recipe["challengeUniquenessKey"],
        Value::String(uniqueness_key),
    );
    assert_eq!(
        first_recipe["bootstrapEpochId"],
        Value::String(bootstrap_epoch_id),
    );
    let mut first_recipe = first_recipe;
    let ledger = acceptance_test_ledger_with_first_recipe(
        &mut first_recipe,
        &first.runner_signing_key,
        &first.host_signing_key,
    );
    let replay = verify_runner_ledger(
        &ledger.path,
        ledger.ledger_id,
        &ledger.records,
        &ledger.observed_head,
    )
    .expect("verified replay with first acceptance");

    let mut refusal = first_recipe.clone();
    refusal["schemaVersion"] =
        Value::String("chaos.bootstrap-challenge-refusal-recipe/v2".to_owned());
    refusal["tag"] = Value::String("BootstrapChallengeRefusalRecipe".to_owned());
    let object = refusal.as_object_mut().expect("refusal object");
    object.remove("bootstrapEpochId");
    object.remove("acceptedAtBoottime");
    object.remove("expiresAtBoottime");
    object.remove("acceptanceRecipeSha256");
    object.insert(
        "duplicateOfBootstrapEpochId".to_owned(),
        Value::String(
            first_recipe["bootstrapEpochId"]
                .as_str()
                .expect("first epoch")
                .to_owned(),
        ),
    );
    object.insert(
        "observedPriorSessionReceipt".to_owned(),
        ledger.records[0]["receipt"].clone(),
    );
    object.insert(
        "observedPriorSessionHead".to_owned(),
        replay.current_head.clone(),
    );
    object.insert(
        "refusalReason".to_owned(),
        Value::String("DuplicateChallenge".to_owned()),
    );
    object.insert(
        "priorAccepted".to_owned(),
        acceptance_test_first_carrier(&ledger.records[0]),
    );
    object.insert(
        "refusedAtBoottime".to_owned(),
        Value::String("30".to_owned()),
    );
    object.insert(
        "refusalRecipeSha256".to_owned(),
        Value::String(ZERO_SHA256.to_owned()),
    );
    acceptance_test_refresh_recipe(
        &mut refusal,
        &first.runner_signing_key,
        &first.host_signing_key,
    );
    (
        AcceptanceArtifactsTestFixture {
            recipe: refusal,
            runner_signing_key: first.runner_signing_key,
            host_signing_key: first.host_signing_key,
            marker: first.marker,
            replay,
            _ledger: ledger,
        },
        first_recipe,
    )
}

fn acceptance_artifacts_test_verdict(
    fixture: &AcceptanceArtifactsTestFixture,
) -> AcceptanceArtifactsTestVerdict {
    match verified_acceptance_artifacts::verify_acceptance_artifacts(
        &canonical(&fixture.recipe),
        &fixture.replay,
        &fixture.marker,
    ) {
        Ok(_) => AcceptanceArtifactsTestVerdict::Accepted,
        Err(error) => AcceptanceArtifactsTestVerdict::Rejected(error.code),
    }
}

fn assert_acceptance_artifacts_rejection(
    fixture: &AcceptanceArtifactsTestFixture,
    expected: verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode,
) {
    assert_eq!(
        acceptance_artifacts_test_verdict(fixture),
        AcceptanceArtifactsTestVerdict::Rejected(expected)
    );
}

fn acceptance_test_reinstall_sidecar(
    fixture: &mut AcceptanceArtifactsTestFixture,
    observation: &Value,
) {
    acceptance_test_install_observation(
        &mut fixture.recipe,
        "sidecarLocalObservation",
        "sidecarLocalObservationSha256",
        "chaos.sidecar-local-observation/v2",
        "sidecarLocalObservationSha256",
        observation,
    );
}

fn acceptance_test_reinstall_runner(
    fixture: &mut AcceptanceArtifactsTestFixture,
    observation: &Value,
) {
    acceptance_test_install_observation(
        &mut fixture.recipe,
        "runnerConnectionObservation",
        "runnerConnectionObservationSha256",
        "chaos.runner-connection-observation/v2",
        "runnerConnectionObservationSha256",
        observation,
    );
}

#[test]
fn acceptance_artifacts_positive_acceptance_arm_verifies_real_dual_signatures() {
    let fixture = acceptance_artifacts_test_acceptance_fixture("acceptance-positive");
    assert_eq!(
        acceptance_artifacts_test_verdict(&fixture),
        AcceptanceArtifactsTestVerdict::Accepted
    );
}

#[test]
fn acceptance_artifacts_positive_refusal_arm_cites_exact_first_acceptance() {
    let (fixture, first_recipe) = acceptance_artifacts_test_refusal_fixture();
    assert_eq!(
        fixture.recipe["duplicateOfBootstrapEpochId"], first_recipe["bootstrapEpochId"],
        "duplicate refusal must cite the first accepted epoch, not merely refuse"
    );
    assert_eq!(
        acceptance_artifacts_test_verdict(&fixture),
        AcceptanceArtifactsTestVerdict::Accepted
    );
    let verified = verified_acceptance_artifacts::verify_acceptance_artifacts(
        &canonical(&fixture.recipe),
        &fixture.replay,
        &fixture.marker,
    )
    .expect("duplicate refusal verifies as first-class evidence");
    assert!(
        verified_acceptance_artifacts::project_accepted_carrier_epoch(verified).is_none(),
        "a verified refusal cannot start an epoch",
    );
}

#[test]
fn acceptance_artifacts_recomputes_uniqueness_from_runner_authority_and_exact_challenge() {
    let mut fixture =
        acceptance_artifacts_test_acceptance_fixture("acceptance-non-recomputing-digest");
    let carried_uniqueness = fixture.recipe["challengeUniquenessKey"].clone();
    fixture.recipe["runnerAuthority"]["subject"]["machineIdSha256"] =
        Value::String("a7".repeat(32));
    assert_eq!(
        fixture.recipe["challengeUniquenessKey"], carried_uniqueness,
        "the forged response keeps an internally consistent carried digest"
    );
    acceptance_test_refresh_epoch(&mut fixture.recipe);
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::ChallengeUniquenessKeyMismatch,
    );
}

#[test]
fn acceptance_artifacts_positive_runner_process_is_excluded_from_stable_binding() {
    let mut fixture =
        acceptance_artifacts_test_acceptance_fixture("acceptance-process-exclusion");
    fixture.recipe["runnerAuthority"]["subject"]["process"]["hostPid"] = json!(4242);
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_eq!(
        acceptance_artifacts_test_verdict(&fixture),
        AcceptanceArtifactsTestVerdict::Accepted
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_sidecar_wrapper_digest() {
    let mut fixture =
        acceptance_artifacts_test_acceptance_fixture("acceptance-sidecar-wrapper");
    fixture.recipe["sidecarLocalObservation"]["sha256"] = Value::String("91".repeat(32));
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::SidecarObservationWrapperDigestMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_observation_wrapper_field_set_arm() {
    let mut fixture =
        acceptance_artifacts_test_acceptance_fixture("acceptance-wrapper-field-set");
    fixture.recipe["sidecarLocalObservation"]
        .as_object_mut()
        .expect("sidecar wrapper")
        .insert("unexpected".to_owned(), Value::Bool(true));
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::SidecarObservationWrapperDigestMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_observation_wrapper_schema_version_arm() {
    let mut fixture =
        acceptance_artifacts_test_acceptance_fixture("acceptance-wrapper-version");
    fixture.recipe["sidecarLocalObservation"]["schemaVersion"] =
        Value::String("chaos.canonical-bytes/v1".to_owned());
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::SidecarObservationWrapperDigestMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_observation_wrapper_schema_id_arm() {
    let mut fixture =
        acceptance_artifacts_test_acceptance_fixture("acceptance-wrapper-schema-id");
    fixture.recipe["sidecarLocalObservation"]["schemaId"] =
        Value::String("chaos.runner-connection-observation/v2".to_owned());
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::SidecarObservationWrapperDigestMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_observation_wrapper_encoding_arm() {
    let mut fixture =
        acceptance_artifacts_test_acceptance_fixture("acceptance-wrapper-encoding");
    fixture.recipe["sidecarLocalObservation"]["encoding"] =
        Value::String("OpaqueBinary".to_owned());
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::SidecarObservationWrapperDigestMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_observation_wrapper_cap_arm() {
    let mut fixture = acceptance_artifacts_test_acceptance_fixture("acceptance-wrapper-cap");
    let mut observation =
        acceptance_test_observation(&fixture.recipe, "sidecarLocalObservation");
    observation["markerDescriptor"]["path"] =
        Value::String(BASE64.encode(vec![0_u8; 13 * 1024]));
    acceptance_test_refresh_observation_digest(
        &mut observation,
        "sidecarLocalObservationSha256",
        "cortexkit-chaos-aimock-sidecar-local-observation-digest/v2",
    );
    acceptance_test_reinstall_sidecar(&mut fixture, &observation);
    assert!(
        fixture.recipe["sidecarLocalObservation"]["byteLength"]
            .as_u64()
            .expect("sidecar byte length")
            > 16 * 1024
    );
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::SidecarObservationWrapperDigestMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_observation_wrapper_byte_length_arm() {
    let mut fixture =
        acceptance_artifacts_test_acceptance_fixture("acceptance-wrapper-byte-length");
    let length = fixture.recipe["sidecarLocalObservation"]["byteLength"]
        .as_u64()
        .expect("sidecar byte length");
    fixture.recipe["sidecarLocalObservation"]["byteLength"] = json!(length + 1);
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::SidecarObservationWrapperDigestMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_sidecar_nested_digest() {
    let mut fixture = acceptance_artifacts_test_acceptance_fixture("acceptance-sidecar-nested");
    let mut observation =
        acceptance_test_observation(&fixture.recipe, "sidecarLocalObservation");
    observation["sidecarLocalObservationSha256"] = Value::String("92".repeat(32));
    acceptance_test_reinstall_sidecar(&mut fixture, &observation);
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::SidecarObservationDigestMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_sidecar_outer_digest() {
    let mut fixture = acceptance_artifacts_test_acceptance_fixture("acceptance-sidecar-outer");
    fixture.recipe["sidecarLocalObservationSha256"] = Value::String("93".repeat(32));
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::SidecarObservationOuterDigestMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_runner_wrapper_digest() {
    let mut fixture = acceptance_artifacts_test_acceptance_fixture("acceptance-runner-wrapper");
    fixture.recipe["runnerConnectionObservation"]["sha256"] = Value::String("94".repeat(32));
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::RunnerObservationWrapperDigestMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_runner_nested_digest() {
    let mut fixture = acceptance_artifacts_test_acceptance_fixture("acceptance-runner-nested");
    let mut observation =
        acceptance_test_observation(&fixture.recipe, "runnerConnectionObservation");
    observation["runnerConnectionObservationSha256"] = Value::String("95".repeat(32));
    acceptance_test_reinstall_runner(&mut fixture, &observation);
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::RunnerObservationDigestMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_runner_outer_digest() {
    let mut fixture = acceptance_artifacts_test_acceptance_fixture("acceptance-runner-outer");
    fixture.recipe["runnerConnectionObservationSha256"] = Value::String("96".repeat(32));
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::RunnerObservationOuterDigestMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_local_active_marker_mismatch() {
    let mut fixture =
        acceptance_artifacts_test_acceptance_fixture("acceptance-marker-mismatch");
    fixture.recipe["campaign"]["activeMarkerDigest"] = Value::String("97".repeat(32));
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::ActiveMarkerDigestMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_sidecar_active_marker_mismatch() {
    let mut fixture =
        acceptance_artifacts_test_acceptance_fixture("acceptance-sidecar-marker-mismatch");
    let mut observation =
        acceptance_test_observation(&fixture.recipe, "sidecarLocalObservation");
    observation["activeMarkerDigest"] = Value::String("a4".repeat(32));
    acceptance_test_refresh_observation_digest(
        &mut observation,
        "sidecarLocalObservationSha256",
        "cortexkit-chaos-aimock-sidecar-local-observation-digest/v2",
    );
    acceptance_test_reinstall_sidecar(&mut fixture, &observation);
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::ActiveMarkerDigestMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_runner_active_marker_mismatch() {
    let mut fixture =
        acceptance_artifacts_test_acceptance_fixture("acceptance-runner-marker-mismatch");
    let mut observation =
        acceptance_test_observation(&fixture.recipe, "runnerConnectionObservation");
    observation["activeMarkerDigest"] = Value::String("a5".repeat(32));
    acceptance_test_refresh_observation_digest(
        &mut observation,
        "runnerConnectionObservationSha256",
        "cortexkit-chaos-bootstrap-runner-connection-observation-digest/v2",
    );
    acceptance_test_reinstall_runner(&mut fixture, &observation);
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::ActiveMarkerDigestMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_observation_binding_mismatch() {
    let mut fixture =
        acceptance_artifacts_test_acceptance_fixture("acceptance-observation-binding");
    let mut observation =
        acceptance_test_observation(&fixture.recipe, "sidecarLocalObservation");
    observation["connectionAttemptId"] = Value::String("98".repeat(32));
    acceptance_test_refresh_observation_digest(
        &mut observation,
        "sidecarLocalObservationSha256",
        "cortexkit-chaos-aimock-sidecar-local-observation-digest/v2",
    );
    acceptance_test_reinstall_sidecar(&mut fixture, &observation);
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::ObservationBindingMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_runner_observation_binding_mismatch() {
    let mut fixture =
        acceptance_artifacts_test_acceptance_fixture("acceptance-runner-observation-binding");
    let mut observation =
        acceptance_test_observation(&fixture.recipe, "runnerConnectionObservation");
    observation["connectionAttemptId"] = Value::String("a6".repeat(32));
    acceptance_test_refresh_observation_digest(
        &mut observation,
        "runnerConnectionObservationSha256",
        "cortexkit-chaos-bootstrap-runner-connection-observation-digest/v2",
    );
    acceptance_test_reinstall_runner(&mut fixture, &observation);
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::ObservationBindingMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_challenge_digest() {
    let mut fixture =
        acceptance_artifacts_test_acceptance_fixture("acceptance-challenge-digest");
    fixture.recipe["challengeSha256"] = Value::String("99".repeat(32));
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::ChallengeDigestMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_challenge_length_arm() {
    let mut fixture =
        acceptance_artifacts_test_acceptance_fixture("acceptance-challenge-length");
    let challenge = [0x31_u8; 31];
    let challenge_sha256 = digest(&challenge);
    fixture.recipe["challengeBase64"] = Value::String(BASE64.encode(challenge));
    fixture.recipe["challengeSha256"] = Value::String(challenge_sha256.clone());
    let mut observation =
        acceptance_test_observation(&fixture.recipe, "runnerConnectionObservation");
    observation["challengeSha256"] = Value::String(challenge_sha256);
    acceptance_test_refresh_observation_digest(
        &mut observation,
        "runnerConnectionObservationSha256",
        "cortexkit-chaos-bootstrap-runner-connection-observation-digest/v2",
    );
    acceptance_test_reinstall_runner(&mut fixture, &observation);
    acceptance_test_refresh_uniqueness(&mut fixture.recipe);
    acceptance_test_refresh_epoch(&mut fixture.recipe);
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::ChallengeDigestMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_post_append_head_as_observed_prior() {
    let mut fixture = acceptance_artifacts_test_acceptance_fixture("acceptance-replay-head");
    let appended = runner_ledger_test_fixture(
        "acceptance-post-append-head",
        RunnerLedgerId::Session,
        &[runner_ledger_test_record(
            "ChallengeAccepted",
            RunnerRecordKind::ChallengeAccepted,
            1,
            0x92,
            0x93,
        )],
        false,
    );
    assert_eq!(
        appended.observed_head["sequence"],
        json!(1),
        "the substituted head is a verified post-append shape",
    );
    assert_eq!(
        fixture.replay.current_head["sequence"],
        json!(0),
        "acceptance must bind the complete replay cut before response append",
    );
    fixture.recipe["observedPriorSessionHead"] = appended.observed_head.clone();
    acceptance_test_refresh_epoch(&mut fixture.recipe);
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::ObservedPriorSessionHeadMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_stable_subject_change_without_new_key() {
    let mut fixture = acceptance_artifacts_test_acceptance_fixture("acceptance-stable-binding");
    fixture.recipe["runnerAuthority"]["subject"]["bootId"] =
        Value::String("different-boot".to_owned());
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::ChallengeUniquenessKeyMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_challenge_uniqueness_key() {
    let mut fixture = acceptance_artifacts_test_acceptance_fixture("acceptance-uniqueness-key");
    fixture.recipe["challengeUniquenessKey"] = Value::String("9b".repeat(32));
    acceptance_test_refresh_epoch(&mut fixture.recipe);
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::ChallengeUniquenessKeyMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_bootstrap_epoch_id() {
    let mut fixture = acceptance_artifacts_test_acceptance_fixture("acceptance-epoch-id");
    fixture.recipe["bootstrapEpochId"] = Value::String("9c".repeat(32));
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::BootstrapEpochIdMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_acceptance_recipe_digest() {
    let mut fixture = acceptance_artifacts_test_acceptance_fixture("acceptance-recipe-digest");
    fixture.recipe["acceptanceRecipeSha256"] = Value::String("9d".repeat(32));
    acceptance_test_sign_only(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::AcceptanceRecipeDigestMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_refusal_recipe_digest() {
    let (mut fixture, _) = acceptance_artifacts_test_refusal_fixture();
    fixture.recipe["refusalRecipeSha256"] = Value::String("9e".repeat(32));
    acceptance_test_sign_only(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::RefusalRecipeDigestMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_signature_key_join_arm() {
    let mut fixture =
        acceptance_artifacts_test_acceptance_fixture("acceptance-signature-key-join");
    fixture.recipe["runnerSignature"]["keyId"] = Value::String("wrong-runner-key".to_owned());
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::RunnerSignatureInvalid,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_invalid_runner_signature() {
    let mut fixture =
        acceptance_artifacts_test_acceptance_fixture("acceptance-runner-signature");
    fixture.recipe["runnerSignature"]["signatureBase64"] =
        Value::String(BASE64.encode([0x9f; 64]));
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::RunnerSignatureInvalid,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_invalid_host_signature() {
    let mut fixture = acceptance_artifacts_test_acceptance_fixture("acceptance-host-signature");
    fixture.recipe["hostWitnessSignature"]["signatureBase64"] =
        Value::String(BASE64.encode([0xa0; 64]));
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::HostWitnessSignatureInvalid,
    );
}

#[test]
fn acceptance_artifacts_falsification_forbids_duplicate_acceptance() {
    let (mut fixture, mut first_recipe) = acceptance_artifacts_test_refusal_fixture();
    first_recipe["observedPriorSessionReceipt"] = fixture._ledger.records[0]["receipt"].clone();
    first_recipe["observedPriorSessionHead"] = fixture.replay.current_head.clone();
    acceptance_test_refresh_epoch(&mut first_recipe);
    acceptance_test_refresh_recipe(
        &mut first_recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    fixture.recipe = first_recipe;
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::DuplicateAcceptanceForbidden,
    );
}

#[test]
fn acceptance_artifacts_falsification_refuses_without_duplicate() {
    let acceptance = acceptance_artifacts_test_acceptance_fixture("refusal-without-duplicate");
    let mut refusal = acceptance.recipe.clone();
    refusal["schemaVersion"] =
        Value::String("chaos.bootstrap-challenge-refusal-recipe/v2".to_owned());
    refusal["tag"] = Value::String("BootstrapChallengeRefusalRecipe".to_owned());
    let object = refusal.as_object_mut().expect("refusal object");
    object.remove("bootstrapEpochId");
    object.remove("acceptedAtBoottime");
    object.remove("expiresAtBoottime");
    object.remove("acceptanceRecipeSha256");
    object.insert(
        "duplicateOfBootstrapEpochId".to_owned(),
        Value::String("a1".repeat(32)),
    );
    object.insert(
        "refusalReason".to_owned(),
        Value::String("DuplicateChallenge".to_owned()),
    );
    object.insert("priorAccepted".to_owned(), json!({}));
    object.insert(
        "refusedAtBoottime".to_owned(),
        Value::String("30".to_owned()),
    );
    object.insert(
        "refusalRecipeSha256".to_owned(),
        Value::String(ZERO_SHA256.to_owned()),
    );
    acceptance_test_refresh_recipe(
        &mut refusal,
        &acceptance.runner_signing_key,
        &acceptance.host_signing_key,
    );
    let fixture = AcceptanceArtifactsTestFixture {
        recipe: refusal,
        runner_signing_key: acceptance.runner_signing_key,
        host_signing_key: acceptance.host_signing_key,
        marker: acceptance.marker,
        replay: acceptance.replay,
        _ledger: acceptance._ledger,
    };
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::RefusalWithoutDuplicate,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_wrong_first_epoch_citation() {
    let (mut fixture, _) = acceptance_artifacts_test_refusal_fixture();
    fixture.recipe["duplicateOfBootstrapEpochId"] = Value::String("a2".repeat(32));
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::DuplicateEpochCitationMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_rejects_wrong_first_carrier_citation() {
    let (mut fixture, _) = acceptance_artifacts_test_refusal_fixture();
    fixture.recipe["priorAccepted"]["carrierSha256"] = Value::String("a3".repeat(32));
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    assert_acceptance_artifacts_rejection(
        &fixture,
        verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::PriorAcceptedCitationMismatch,
    );
}

#[test]
fn acceptance_artifacts_falsification_matrix_reports_both_directions_as_a_table() {
    const MATRIX: [(&str, &str, &str); 15] = [
        (
            "sidecar wrapper sha256",
            "acceptance_artifacts_falsification_rejects_sidecar_wrapper_digest",
            "acceptance_artifacts_positive_acceptance_arm_verifies_real_dual_signatures",
        ),
        (
            "sidecar trailing digest",
            "acceptance_artifacts_falsification_rejects_sidecar_nested_digest",
            "acceptance_artifacts_positive_acceptance_arm_verifies_real_dual_signatures",
        ),
        (
            "sidecar outer digest",
            "acceptance_artifacts_falsification_rejects_sidecar_outer_digest",
            "acceptance_artifacts_positive_acceptance_arm_verifies_real_dual_signatures",
        ),
        (
            "runner wrapper sha256",
            "acceptance_artifacts_falsification_rejects_runner_wrapper_digest",
            "acceptance_artifacts_positive_acceptance_arm_verifies_real_dual_signatures",
        ),
        (
            "runner trailing digest",
            "acceptance_artifacts_falsification_rejects_runner_nested_digest",
            "acceptance_artifacts_positive_acceptance_arm_verifies_real_dual_signatures",
        ),
        (
            "runner outer digest",
            "acceptance_artifacts_falsification_rejects_runner_outer_digest",
            "acceptance_artifacts_positive_acceptance_arm_verifies_real_dual_signatures",
        ),
        (
            "campaign activeMarkerDigest",
            "acceptance_artifacts_falsification_rejects_local_active_marker_mismatch",
            "acceptance_artifacts_positive_acceptance_arm_verifies_real_dual_signatures",
        ),
        (
            "sidecar observation activeMarkerDigest",
            "acceptance_artifacts_falsification_rejects_sidecar_active_marker_mismatch",
            "acceptance_artifacts_positive_acceptance_arm_verifies_real_dual_signatures",
        ),
        (
            "runner observation activeMarkerDigest",
            "acceptance_artifacts_falsification_rejects_runner_active_marker_mismatch",
            "acceptance_artifacts_positive_acceptance_arm_verifies_real_dual_signatures",
        ),
        (
            "challengeSha256",
            "acceptance_artifacts_falsification_rejects_challenge_digest",
            "acceptance_artifacts_positive_acceptance_arm_verifies_real_dual_signatures",
        ),
        (
            "runner stable binding (derived only)",
            "acceptance_artifacts_falsification_rejects_stable_subject_change_without_new_key",
            "acceptance_artifacts_positive_runner_process_is_excluded_from_stable_binding",
        ),
        (
            "challengeUniquenessKey",
            "acceptance_artifacts_falsification_rejects_challenge_uniqueness_key",
            "acceptance_artifacts_positive_acceptance_arm_verifies_real_dual_signatures",
        ),
        (
            "bootstrapEpochId",
            "acceptance_artifacts_falsification_rejects_bootstrap_epoch_id",
            "acceptance_artifacts_positive_acceptance_arm_verifies_real_dual_signatures",
        ),
        (
            "acceptanceRecipeSha256",
            "acceptance_artifacts_falsification_rejects_acceptance_recipe_digest",
            "acceptance_artifacts_positive_acceptance_arm_verifies_real_dual_signatures",
        ),
        (
            "refusalRecipeSha256",
            "acceptance_artifacts_falsification_rejects_refusal_recipe_digest",
            "acceptance_artifacts_positive_refusal_arm_cites_exact_first_acceptance",
        ),
    ];
    let source = audited_authority_source!("struct VerifiedAcceptanceArtifacts {"; "../verified_acceptance_artifacts.rs", "acceptance.rs");
    println!(
        "| Recomputed field | Wrong supplied value rejects | Correct supplied value survives |"
    );
    println!("| --- | --- | --- |");
    for (field, rejects, survives) in MATRIX {
        assert!(source.contains(&format!("fn {rejects}()")));
        assert!(source.contains(&format!("fn {survives}()")));
        println!("| {field} | {rejects} | {survives} |");
    }
}

#[test]
fn acceptance_artifacts_multi_arm_audit_reports_six_conditions_and_eighteen_arms() {
    const CONDITIONS: [(&str, usize, usize, usize); 6] = [
        ("observation wrapper metadata", 4, 4, 0),
        ("observation wrapper bytes", 4, 3, 1),
        ("challenge bytes", 3, 2, 1),
        ("signature metadata", 2, 1, 1),
        ("active marker cross-check", 3, 3, 0),
        ("observation connection binding", 2, 2, 0),
    ];
    const OBSERVED_ARMS: [(&str, &str); 15] = [
        (
            "wrapper field set",
            "acceptance_artifacts_falsification_rejects_observation_wrapper_field_set_arm",
        ),
        (
            "wrapper schema version",
            "acceptance_artifacts_falsification_rejects_observation_wrapper_schema_version_arm",
        ),
        (
            "wrapper schema id",
            "acceptance_artifacts_falsification_rejects_observation_wrapper_schema_id_arm",
        ),
        (
            "wrapper encoding",
            "acceptance_artifacts_falsification_rejects_observation_wrapper_encoding_arm",
        ),
        (
            "wrapper cap",
            "acceptance_artifacts_falsification_rejects_observation_wrapper_cap_arm",
        ),
        (
            "wrapper byte length",
            "acceptance_artifacts_falsification_rejects_observation_wrapper_byte_length_arm",
        ),
        (
            "wrapper digest",
            "acceptance_artifacts_falsification_rejects_sidecar_wrapper_digest",
        ),
        (
            "challenge length",
            "acceptance_artifacts_falsification_rejects_challenge_length_arm",
        ),
        (
            "challenge digest",
            "acceptance_artifacts_falsification_rejects_challenge_digest",
        ),
        (
            "signature key join",
            "acceptance_artifacts_falsification_rejects_signature_key_join_arm",
        ),
        (
            "campaign marker",
            "acceptance_artifacts_falsification_rejects_local_active_marker_mismatch",
        ),
        (
            "sidecar marker",
            "acceptance_artifacts_falsification_rejects_sidecar_active_marker_mismatch",
        ),
        (
            "runner marker",
            "acceptance_artifacts_falsification_rejects_runner_active_marker_mismatch",
        ),
        (
            "sidecar attempt",
            "acceptance_artifacts_falsification_rejects_observation_binding_mismatch",
        ),
        (
            "runner attempt",
            "acceptance_artifacts_falsification_rejects_runner_observation_binding_mismatch",
        ),
    ];
    let source = audited_authority_source!("struct VerifiedAcceptanceArtifacts {"; "../verified_acceptance_artifacts.rs", "acceptance.rs");
    assert_eq!(
        CONDITIONS
            .iter()
            .map(|condition| condition.1)
            .sum::<usize>(),
        18
    );
    assert_eq!(
        CONDITIONS
            .iter()
            .map(|condition| condition.2)
            .sum::<usize>(),
        15
    );
    assert_eq!(
        CONDITIONS
            .iter()
            .map(|condition| condition.3)
            .sum::<usize>(),
        3
    );
    println!("| Multi-arm condition | Total arms | Observed | Dominated |");
    println!("| --- | ---: | ---: | ---: |");
    for (condition, total, observed, dominated) in CONDITIONS {
        println!("| {condition} | {total} | {observed} | {dominated} |");
    }
    for (arm, vector) in OBSERVED_ARMS {
        assert!(
            source.contains(&format!("fn {vector}()")),
            "reachable multi-arm branch {arm} has no isolated vector"
        );
    }
    assert!(source.contains("re-encode comparison is a dominated defensive invariant"));
    assert!(source.contains("re-encode arm is dominated by decoding"));
    assert!(source.contains("role arm is dominated by schema validation"));
}

#[test]
fn acceptance_artifacts_rejection_emitter_audit_reports_twenty_four_production_emitters() {
    use verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode as Code;
    const ALL_CODES: [Code; 24] = [
        Code::InvalidCanonicalRecipe,
        Code::RecipeSchemaViolation,
        Code::SidecarObservationWrapperDigestMismatch,
        Code::SidecarObservationDigestMismatch,
        Code::SidecarObservationOuterDigestMismatch,
        Code::RunnerObservationWrapperDigestMismatch,
        Code::RunnerObservationDigestMismatch,
        Code::RunnerObservationOuterDigestMismatch,
        Code::ActiveMarkerDigestMismatch,
        Code::ObservationBindingMismatch,
        Code::ChallengeDigestMismatch,
        Code::ObservedPriorSessionHeadMismatch,
        Code::ChallengeUniquenessKeyMismatch,
        Code::BootstrapEpochIdMismatch,
        Code::AcceptanceRecipeDigestMismatch,
        Code::RefusalRecipeDigestMismatch,
        Code::RunnerAuthorityKeyInvalid,
        Code::HostAuthorityKeyInvalid,
        Code::RunnerSignatureInvalid,
        Code::HostWitnessSignatureInvalid,
        Code::DuplicateAcceptanceForbidden,
        Code::RefusalWithoutDuplicate,
        Code::DuplicateEpochCitationMismatch,
        Code::PriorAcceptedCitationMismatch,
    ];
    let production_source = audited_authority_source!("struct VerifiedAcceptanceArtifacts {"; "../verified_acceptance_artifacts.rs");
    let declaration = production_source
        .split_once("pub(super) enum AcceptanceArtifactsRejectionCode {")
        .and_then(|(_, remainder)| remainder.split_once("}\n\n#[derive(Debug)]"))
        .expect("acceptance rejection declaration has a stable boundary")
        .0;
    let declared = declaration
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.trim_end_matches(','))
        .collect::<BTreeSet<_>>();
    assert_eq!(declared.len(), 24, "declared rejection-code count drifted");
    for code in ALL_CODES {
        let code_name = format!("{code:?}");
        assert!(
            declared.contains(code_name.as_str()),
            "emitter audit omits {code:?}"
        );
        let emitter = format!("AcceptanceArtifactsRejectionCode::{code:?}");
        assert!(
            production_source.contains(&emitter),
            "declared acceptance rejection {code:?} has no production emitter"
        );
    }
}

#[test]
fn acceptance_artifacts_exchange_caller_tripwire_keeps_sole_constructor() {
    let production_source = audited_authority_source!("struct VerifiedAcceptanceArtifacts {"; "../provisioning.rs", "../enrollment.rs", "../session_anchor.rs", "../promotion_ledger.rs", "../host_promotion.rs", "../runner_ledger.rs", "../admission_stream.rs", "../verified_runner_carrier_ref.rs", "../verified_admission_record_ref.rs", "../verified_pre_marker_authority.rs", "../verified_bounded_vectors.rs", "../bootstrap_accumulator.rs", "../verified_bootstrap_epoch.rs", "../active_marker.rs", "../manifest_members.rs", "../verified_acceptance_artifacts.rs", "../trust_roster.rs", "../volume_heads.rs", "../ead.rs", "../status_carriers.rs", "../runtime_observations.rs", "../branch_witness.rs", "../session_hello.rs", "../projected_authority_anchors.rs", "../receiver_store.rs", "../clock.rs", "../journals.rs", "../filesystem.rs", "../recovery.rs", "../lifecycle_records.rs", "../lifecycle/receiver.rs", "../lifecycle/runner_events.rs", "../lifecycle/transitions.rs", "../lifecycle/current.rs", "../lifecycle_evidence.rs", "../lifecycle/bun_authority.rs");
    let exchange_source = include_str!("../sidecar_bootstrap_exchange.rs");
    assert_eq!(
        production_source
            .matches("verify_acceptance_artifacts(")
            .count(),
        1,
        "the acceptance verifier keeps one function definition",
    );
    assert_eq!(
        exchange_source
            .matches("::verify_acceptance_artifacts(")
            .count(),
        1,
        "the sidecar exchange is the sole production caller",
    );
    for verifier_call in [
        "verify_runner_ledger(",
        "verify_admission_authority_stream(",
        "::verify_acceptance_artifacts(",
    ] {
        assert!(
            exchange_source.contains(verifier_call),
            "the sidecar exchange omits production verifier call {verifier_call}",
        );
    }
    assert_eq!(
        production_source
            .matches("struct VerifiedAcceptanceArtifacts {")
            .count(),
        1,
        "VerifiedAcceptanceArtifacts declaration must remain unique",
    );
    assert_eq!(
        production_source
            .matches("Ok(VerifiedAcceptanceArtifacts {")
            .count(),
        1,
        "VerifiedAcceptanceArtifacts must have exactly one production constructor inside its verifier module",
    );
    assert_eq!(
        production_source
            .matches("VerifiedAcceptanceArtifacts {")
            .count(),
        2,
        "VerifiedAcceptanceArtifacts must not gain a struct-literal constructor outside its verifier",
    );
}

#[test]
fn acceptance_artifacts_private_submodule_literal_fails_inside_authority_module() {
    let source = r#"
mod authority {
mod verifier {
    pub(super) struct VerifiedAcceptanceArtifacts { recipe: () }
    pub(super) fn verify() -> VerifiedAcceptanceArtifacts {
        VerifiedAcceptanceArtifacts { recipe: () }
    }
}
mod in_module_resolver {
    use super::verifier::VerifiedAcceptanceArtifacts;
    fn forge() -> VerifiedAcceptanceArtifacts {
        VerifiedAcceptanceArtifacts { recipe: () }
    }
}
}
"#;
    let (_guard, root, _) = prepared_store("acceptance-private-compile-probe");
    let source_path = root.join("acceptance_private_probe.rs");
    let output_path = root.join("acceptance_private_probe.rlib");
    std::fs::write(&source_path, source).expect("write compile probe");
    let output =
        std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .arg("--crate-type=lib")
            .arg("--edition=2024")
            .arg("--out-dir")
            .arg(&root)
            .arg("-o")
            .arg(&output_path)
            .arg(&source_path)
            .output()
            .expect("run rustc compile probe");
    assert!(
        !output.status.success(),
        "in-module forgery unexpectedly compiled"
    );
    let stderr = String::from_utf8(output.stderr).expect("rustc stderr");
    let expected =
        "error[E0451]: field `recipe` of struct `VerifiedAcceptanceArtifacts` is private";
    assert!(
        stderr.contains(expected),
        "expected exact private-field rustc error {expected:?}, got:\n{stderr}"
    );
}
