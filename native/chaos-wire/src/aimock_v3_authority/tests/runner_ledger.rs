
#[test]
fn admission_record_resolver_missing_record_vector_isolated() {
    let fixture = admission_authority_test_fixture(
        "admission-record-resolver-missing",
        &[admission_authority_test_fence("Genesis", 1, 1, 0)],
    );
    let replay = verified_admission_record_test_replay(&fixture);
    let mut pointer = admission_record_pointer(&fixture.records[0]);
    pointer.record_sha256 = Sha256([0xf4; 32]);
    assert_admission_record_resolution_rejection(
        &pointer,
        &replay,
        AdmissionRecordResolutionRejectionCode::MissingRecord,
    );
}

#[test]
fn admission_record_resolver_ambiguous_record_vector_isolated() {
    let fixture = admission_authority_test_fixture(
        "admission-record-resolver-ambiguous",
        &[admission_authority_test_fence("Genesis", 1, 1, 0)],
    );
    let mut replay = verified_admission_record_test_replay(&fixture);
    let pointer = admission_record_pointer(&fixture.records[0]);
    let lookup_key = hex::encode(pointer.record_sha256.0);
    let retained = &replay.retained_records_by_sha256[&lookup_key][0];
    let duplicate = RetainedAdmissionAuthorityRecord {
        record_bytes: retained.record_bytes.clone(),
        receipt: retained.receipt.clone(),
        head: retained.head.clone(),
        position: retained.position.clone(),
    };
    replay
        .retained_records_by_sha256
        .get_mut(&lookup_key)
        .expect("retained admission digest")
        .push(duplicate);
    assert_admission_record_resolution_rejection(
        &pointer,
        &replay,
        AdmissionRecordResolutionRejectionCode::AmbiguousRecord,
    );
}

#[test]
fn admission_record_resolver_record_digest_vector_isolated() {
    let fixture = admission_authority_test_fixture(
        "admission-record-resolver-digest",
        &[admission_authority_test_fence("Genesis", 1, 1, 0)],
    );
    let mut replay = verified_admission_record_test_replay(&fixture);
    let pointer = admission_record_pointer(&fixture.records[0]);
    let lookup_key = hex::encode(pointer.record_sha256.0);
    let record_bytes = &mut replay
        .retained_records_by_sha256
        .get_mut(&lookup_key)
        .expect("retained admission digest")[0]
        .record_bytes;
    let mut tampered_record: Value =
        serde_json::from_slice(record_bytes).expect("retained admission record JSON");
    tampered_record["recordKind"] = Value::String("HostLeaseAcquired".to_owned());
    *record_bytes = canonical(&tampered_record);
    assert_eq!(
        canonical(
            &serde_json::from_slice::<Value>(record_bytes).expect("tampered record JSON")
        ),
        *record_bytes,
        "the digest vector must remain exact canonical bytes"
    );
    assert_admission_record_resolution_rejection(
        &pointer,
        &replay,
        AdmissionRecordResolutionRejectionCode::RecordDigestMismatch,
    );
}

#[test]
fn admission_record_resolver_receipt_vector_isolated() {
    let fixture = admission_authority_test_fixture(
        "admission-record-resolver-receipt",
        &[admission_authority_test_fence("Genesis", 1, 1, 0)],
    );
    let replay = verified_admission_record_test_replay(&fixture);
    let mut pointer = admission_record_pointer(&fixture.records[0]);
    pointer.receipt = json!({ "substituted": true });
    assert_admission_record_resolution_rejection(
        &pointer,
        &replay,
        AdmissionRecordResolutionRejectionCode::ReceiptMismatch,
    );
}

#[test]
fn admission_record_resolver_head_vector_isolated() {
    let fixture = admission_authority_test_fixture(
        "admission-record-resolver-head",
        &[admission_authority_test_fence("Genesis", 1, 1, 0)],
    );
    let replay = verified_admission_record_test_replay(&fixture);
    let mut pointer = admission_record_pointer(&fixture.records[0]);
    pointer.head = json!({ "substituted": true });
    assert_admission_record_resolution_rejection(
        &pointer,
        &replay,
        AdmissionRecordResolutionRejectionCode::HeadMismatch,
    );
}

#[test]
fn admission_record_resolver_position_vector_isolated() {
    let fixture = admission_authority_test_fixture(
        "admission-record-resolver-position",
        &[admission_authority_test_fence("Genesis", 1, 1, 0)],
    );
    let replay = verified_admission_record_test_replay(&fixture);
    let mut pointer = admission_record_pointer(&fixture.records[0]);
    pointer.position = json!({ "substituted": true });
    assert_admission_record_resolution_rejection(
        &pointer,
        &replay,
        AdmissionRecordResolutionRejectionCode::PositionMismatch,
    );
}

#[test]
fn admission_record_resolver_accepts_a_record_from_a_prior_fence_term() {
    let configured = [
        admission_authority_test_fence("Genesis", 1, 1, 0),
        admission_authority_test_record("HostLeaseAcquired", 2, 1),
        admission_authority_test_fence("Supersession", 3, 2, 1),
        admission_authority_test_record("HostLeaseAcquired", 4, 2),
    ];
    let fixture = admission_authority_test_fixture(
        "admission-record-resolver-prior-fence-term",
        &configured,
    );
    let replay = verified_admission_record_test_replay(&fixture);
    assert_eq!(replay.latest_fence_term, 2);
    let pointer = admission_record_pointer(&fixture.records[1]);
    assert_eq!(
        pointer.position["executorTerm"],
        Value::from(1),
        "the witness must precede the current fence term"
    );
    assert_eq!(
        admission_record_resolver_test_verdict(&pointer, &replay),
        AdmissionRecordResolverTestVerdict::Resolved
    );
}

#[test]
fn admission_record_resolver_rejection_arm_denominator_is_six() {
    const ARM_VECTORS: [&str; 6] = [
        "admission_record_resolver_missing_record_vector_isolated",
        "admission_record_resolver_ambiguous_record_vector_isolated",
        "admission_record_resolver_record_digest_vector_isolated",
        "admission_record_resolver_receipt_vector_isolated",
        "admission_record_resolver_head_vector_isolated",
        "admission_record_resolver_position_vector_isolated",
    ];
    assert_eq!(ARM_VECTORS.len(), 6, "resolver arm denominator drifted");
    let source = audited_authority_source!("fn verify_admission_authority_stream("; "../admission_stream.rs", "../verified_admission_record_ref.rs", "runner_ledger.rs");
    for vector in ARM_VECTORS {
        assert!(
            source.contains(&format!("fn {vector}()")),
            "resolver arm vector {vector} is missing"
        );
    }
}

#[test]
fn admission_record_resolver_rejection_code_emitter_audit_reports_six_emitters() {
    const ALL_CODES: [AdmissionRecordResolutionRejectionCode; 6] = [
        AdmissionRecordResolutionRejectionCode::MissingRecord,
        AdmissionRecordResolutionRejectionCode::AmbiguousRecord,
        AdmissionRecordResolutionRejectionCode::RecordDigestMismatch,
        AdmissionRecordResolutionRejectionCode::ReceiptMismatch,
        AdmissionRecordResolutionRejectionCode::HeadMismatch,
        AdmissionRecordResolutionRejectionCode::PositionMismatch,
    ];
    let production_source = audited_authority_source!("fn verify_admission_authority_stream("; "../admission_stream.rs", "../verified_admission_record_ref.rs");
    let declaration = production_source
        .split_once("enum AdmissionRecordResolutionRejectionCode {")
        .and_then(|(_, remainder)| remainder.split_once("}\n\n#[derive(Debug)]"))
        .expect("admission-record rejection declaration has a stable boundary")
        .0;
    let declared = declaration
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.trim_end_matches(','))
        .collect::<BTreeSet<_>>();
    assert_eq!(
        declared.len(),
        6,
        "admission-record rejection count drifted"
    );
    for code in ALL_CODES {
        let code_name = format!("{code:?}");
        assert!(
            declared.contains(code_name.as_str()),
            "emitter audit omits {code:?}"
        );
        let emitter = format!("AdmissionRecordResolutionRejectionCode::{code:?}");
        assert!(
            production_source.contains(&emitter),
            "declared admission-record rejection {code:?} has no production emitter"
        );
    }
}

#[derive(Clone)]
struct RunnerLedgerTestRecord {
    outer_kind: &'static str,
    recipe_kind: RunnerRecordKind,
    sequence: u64,
    uniqueness_key: String,
    bootstrap_epoch_id: String,
}

struct RunnerLedgerTestFixture {
    _root: TempStore,
    path: PathBuf,
    ledger_id: RunnerLedgerId,
    records: Vec<Value>,
    observed_head: Value,
}

fn runner_ledger_test_record(
    outer_kind: &'static str,
    recipe_kind: RunnerRecordKind,
    sequence: u64,
    uniqueness_seed: u8,
    epoch_seed: u8,
) -> RunnerLedgerTestRecord {
    RunnerLedgerTestRecord {
        outer_kind,
        recipe_kind,
        sequence,
        uniqueness_key: format!("{uniqueness_seed:02x}").repeat(32),
        bootstrap_epoch_id: format!("{epoch_seed:02x}").repeat(32),
    }
}

fn runner_ledger_test_signed_recipe(
    configured: &RunnerLedgerTestRecord,
    previous_receipt: Option<&Value>,
    previous_head: &Value,
) -> Value {
    let tag = match configured.recipe_kind {
        RunnerRecordKind::ChallengeAccepted => "BootstrapChallengeAcceptanceRecipe",
        RunnerRecordKind::ChallengeRefused => "BootstrapChallengeRefusalRecipe",
        _ => "RunnerLedgerTestRecipe",
    };
    let mut recipe = json!({
        "schemaVersion": configured.recipe_kind.recipe_schema(),
        "tag": tag,
    });
    if matches!(
        configured.recipe_kind,
        RunnerRecordKind::ChallengeAccepted | RunnerRecordKind::ChallengeRefused
    ) {
        recipe["challengeUniquenessKey"] = Value::String(configured.uniqueness_key.clone());
    }
    if configured.recipe_kind == RunnerRecordKind::ChallengeAccepted {
        recipe["bootstrapEpochId"] = Value::String(configured.bootstrap_epoch_id.clone());
    }
    if configured.recipe_kind == RunnerRecordKind::ChallengeRefused {
        recipe["duplicateOfBootstrapEpochId"] =
            Value::String(configured.bootstrap_epoch_id.clone());
    }
    if let Some((receipt_field, head_field)) = configured.recipe_kind.prior_fields() {
        recipe[receipt_field] = previous_receipt.cloned().unwrap_or(Value::Null);
        recipe[head_field] = previous_head.clone();
    }
    recipe
}

fn runner_ledger_test_wrapper(schema_id: &str, bytes: &[u8]) -> Value {
    json!({
        "schemaVersion": "chaos.canonical-bytes/v2",
        "schemaId": schema_id,
        "encoding": "CanonicalJson",
        "bytesBase64": BASE64.encode(bytes),
        "byteLength": bytes.len(),
        "sha256": digest(bytes),
    })
}

fn refresh_runner_ledger_test_record_digest(record: &mut Value) {
    let mut preimage = record.as_object().expect("runner record").clone();
    preimage.remove("recordSha256");
    record["recordSha256"] = Value::String(
        domain_digest(
            RUNNER_DURABLE_RECORD_DIGEST_DOMAIN,
            &Value::Object(preimage),
        )
        .expect("runner record digest"),
    );
}

fn runner_ledger_test_fixture(
    label: &str,
    ledger_id: RunnerLedgerId,
    configured_records: &[RunnerLedgerTestRecord],
    substitute_file_identity: bool,
) -> RunnerLedgerTestFixture {
    let (root_guard, root, _) = prepared_store(label);
    let path = root.join(ledger_id.as_str());
    File::create(&path).expect("create runner ledger");
    let file = File::open(&path).expect("open runner ledger for identity");
    let actual_identity = RunnerLedgerMetadata::from_file(&file)
        .expect("runner ledger metadata")
        .stable_identity();
    let mut receipt_identity = actual_identity.clone();
    if substitute_file_identity {
        let inode = receipt_identity["inode"]
            .as_str()
            .expect("inode")
            .parse::<u64>()
            .expect("u64 inode")
            .wrapping_add(1);
        receipt_identity["inode"] = Value::String(inode.to_string());
    }
    let identity_digest =
        domain_digest(RUNNER_LEDGER_FILE_IDENTITY_DIGEST_DOMAIN, &receipt_identity)
            .expect("identity digest");
    let mut previous_head = runner_ledger_genesis_head(ledger_id, &identity_digest);
    let mut previous_receipt: Option<Value> = None;
    let mut physical_bytes = Vec::new();
    let mut records = Vec::new();

    for configured in configured_records {
        let recipe = runner_ledger_test_signed_recipe(
            configured,
            previous_receipt.as_ref(),
            &previous_head,
        );
        let recipe_bytes = canonical(&recipe);
        let start_offset = previous_head["endOffset"].as_u64().expect("start offset");
        let framed_length = u64::try_from(recipe_bytes.len() + 1).expect("framed length");
        let end_offset = start_offset + framed_length;
        let mut framed_bytes = recipe_bytes.clone();
        framed_bytes.push(b'\n');
        let mut receipt = json!({
            "schemaVersion": "chaos.runner-ledger-receipt/v2",
            "ledgerId": ledger_id.as_str(),
            "fileIdentity": receipt_identity,
            "fileObservationBefore": {
                "stableIdentity": receipt_identity,
                "size": start_offset.to_string(),
            },
            "fileObservationAfter": {
                "stableIdentity": receipt_identity,
                "size": end_offset.to_string(),
            },
            "sequence": configured.sequence,
            "startOffset": start_offset,
            "endOffset": end_offset,
            "framedLength": framed_length,
            "previousHeadSha256": previous_head["headSha256"],
            "payloadSha256": digest(&recipe_bytes),
            "frameSha256": digest(&framed_bytes),
            "headSha256": ZERO_SHA256,
        });
        let mut receipt_preimage = receipt.as_object().expect("receipt").clone();
        receipt_preimage.remove("headSha256");
        receipt["headSha256"] = Value::String(
            domain_digest(
                RUNNER_LEDGER_HEAD_DIGEST_DOMAIN,
                &Value::Object(receipt_preimage),
            )
            .expect("receipt head digest"),
        );
        let resulting_head = json!({
            "ledgerId": ledger_id.as_str(),
            "fileIdentitySha256": identity_digest,
            "sequence": configured.sequence,
            "endOffset": end_offset,
            "headSha256": receipt["headSha256"],
        });
        let mut record = json!({
            "schemaVersion": "chaos.runner-durable-record/v2",
            "recordKind": configured.outer_kind,
            "signedRecipe": runner_ledger_test_wrapper(
                configured.recipe_kind.recipe_schema(),
                &recipe_bytes,
            ),
            "receipt": receipt,
            "resultingHead": resulting_head,
            "recordSha256": ZERO_SHA256,
        });
        refresh_runner_ledger_test_record_digest(&mut record);
        physical_bytes.extend_from_slice(&framed_bytes);
        previous_receipt = Some(record["receipt"].clone());
        previous_head = record["resultingHead"].clone();
        records.push(record);
    }
    std::fs::write(&path, physical_bytes).expect("write runner ledger frames");
    RunnerLedgerTestFixture {
        _root: root_guard,
        path,
        ledger_id,
        records,
        observed_head: previous_head,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RunnerSessionLedgerTestVerdict {
    Accepted,
    Rejected(RunnerLedgerRejectionCode),
}

fn runner_session_ledger_test_verdict(
    fixture: &RunnerLedgerTestFixture,
) -> RunnerSessionLedgerTestVerdict {
    match verify_runner_ledger(
        &fixture.path,
        fixture.ledger_id,
        &fixture.records,
        &fixture.observed_head,
    ) {
        Ok(_) => RunnerSessionLedgerTestVerdict::Accepted,
        Err(error) => RunnerSessionLedgerTestVerdict::Rejected(error.code),
    }
}

fn assert_runner_session_ledger_rejection(
    fixture: &RunnerLedgerTestFixture,
    expected: RunnerLedgerRejectionCode,
) {
    assert_eq!(
        runner_session_ledger_test_verdict(fixture),
        RunnerSessionLedgerTestVerdict::Rejected(expected)
    );
}

fn runner_carrier_pointer(record: &Value) -> RunnerCarrierPointerV2 {
    let carrier_bytes = canonical(record);
    RunnerCarrierPointerV2 {
        carrier_sha256: test_sha256(&digest(&carrier_bytes)),
        receipt: RunnerLedgerReceiptV2(record["receipt"].clone()),
        head: RunnerLedgerHeadV2(record["resultingHead"].clone()),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RunnerCarrierResolverTestVerdict {
    Resolved,
    Rejected(RunnerCarrierResolutionRejectionCode),
}

fn runner_carrier_resolver_test_verdict(
    pointer: &RunnerCarrierPointerV2,
    replay: &VerifiedRunnerLedgerReplay,
) -> RunnerCarrierResolverTestVerdict {
    match resolve_runner_carrier(pointer, replay) {
        Ok(_) => RunnerCarrierResolverTestVerdict::Resolved,
        Err(error) => RunnerCarrierResolverTestVerdict::Rejected(error.code),
    }
}

fn assert_runner_carrier_resolution_rejection(
    pointer: &RunnerCarrierPointerV2,
    replay: &VerifiedRunnerLedgerReplay,
    expected: RunnerCarrierResolutionRejectionCode,
) {
    assert_eq!(
        runner_carrier_resolver_test_verdict(pointer, replay),
        RunnerCarrierResolverTestVerdict::Rejected(expected)
    );
}

#[test]
fn runner_session_ledger_positive_genesis_replays_to_the_opened_file_head() {
    let fixture = runner_ledger_test_fixture(
        "runner-ledger-genesis",
        RunnerLedgerId::Session,
        &[],
        false,
    );
    assert_eq!(
        runner_session_ledger_test_verdict(&fixture),
        RunnerSessionLedgerTestVerdict::Accepted
    );
    let replay = verify_runner_ledger(
        &fixture.path,
        fixture.ledger_id,
        &fixture.records,
        &fixture.observed_head,
    )
    .expect("genesis replay");
    assert_eq!(replay.current_head, fixture.observed_head);
    assert!(replay.first_accepted_challenges.is_empty());
}

#[test]
fn runner_session_ledger_rejects_runner_records_that_disagree_with_the_opened_file() {
    let configured = [runner_ledger_test_record(
        "ChallengeAccepted",
        RunnerRecordKind::ChallengeAccepted,
        1,
        0x31,
        0x32,
    )];
    let file_source = runner_ledger_test_fixture(
        "runner-ledger-file-source",
        RunnerLedgerId::Session,
        &configured,
        false,
    );
    let runner_source = runner_ledger_test_fixture(
        "runner-ledger-public-record-source",
        RunnerLedgerId::Session,
        &configured,
        false,
    );
    let result = verify_runner_ledger(
        &file_source.path,
        file_source.ledger_id,
        &runner_source.records,
        &file_source.observed_head,
    );
    assert_eq!(
        result
            .expect_err("independent file and runner records must disagree")
            .code,
        RunnerLedgerRejectionCode::FileIdentityMismatch,
    );
}

#[test]
fn runner_session_ledger_positive_multi_record_accepted_refused_pair_replays() {
    let records = [
        runner_ledger_test_record(
            "ChallengeAccepted",
            RunnerRecordKind::ChallengeAccepted,
            1,
            0x41,
            0x51,
        ),
        runner_ledger_test_record(
            "ChallengeRefused",
            RunnerRecordKind::ChallengeRefused,
            2,
            0x41,
            0x51,
        ),
    ];
    let fixture = runner_ledger_test_fixture(
        "runner-ledger-accepted-refused",
        RunnerLedgerId::Session,
        &records,
        false,
    );
    assert_eq!(
        runner_session_ledger_test_verdict(&fixture),
        RunnerSessionLedgerTestVerdict::Accepted
    );
    let replay = verify_runner_ledger(
        &fixture.path,
        fixture.ledger_id,
        &fixture.records,
        &fixture.observed_head,
    )
    .expect("multi-record replay");
    let first = replay
        .first_accepted_challenges
        .get(&records[0].uniqueness_key)
        .expect("first acceptance");
    assert_eq!(first.bootstrap_epoch_id, records[0].bootstrap_epoch_id);
    assert_eq!(first.carrier_bytes, canonical(&fixture.records[0]));
    assert_eq!(first.receipt.0, fixture.records[0]["receipt"]);
    assert_eq!(first.head.0, fixture.records[0]["resultingHead"]);
}

#[test]
fn runner_session_ledger_rejects_second_acceptance_for_same_uniqueness_key() {
    let records = [
        runner_ledger_test_record(
            "ChallengeAccepted",
            RunnerRecordKind::ChallengeAccepted,
            1,
            0x62,
            0x71,
        ),
        runner_ledger_test_record(
            "ChallengeAccepted",
            RunnerRecordKind::ChallengeAccepted,
            2,
            0x62,
            0x72,
        ),
    ];
    let fixture = runner_ledger_test_fixture(
        "runner-ledger-first-acceptance",
        RunnerLedgerId::Session,
        &records,
        false,
    );
    assert_runner_session_ledger_rejection(
        &fixture,
        RunnerLedgerRejectionCode::DuplicateAcceptance,
    );
}

#[test]
fn runner_carrier_resolver_positive_vector_recomputes_real_carrier_bytes() {
    let records = [runner_ledger_test_record(
        "ChallengeAccepted",
        RunnerRecordKind::ChallengeAccepted,
        1,
        0x73,
        0x83,
    )];
    let fixture = runner_ledger_test_fixture(
        "runner-carrier-resolver-positive",
        RunnerLedgerId::Session,
        &records,
        false,
    );
    let replay = verify_runner_ledger(
        &fixture.path,
        fixture.ledger_id,
        &fixture.records,
        &fixture.observed_head,
    )
    .expect("verified runner replay");
    let pointer = runner_carrier_pointer(&fixture.records[0]);
    assert_eq!(
        runner_carrier_resolver_test_verdict(&pointer, &replay),
        RunnerCarrierResolverTestVerdict::Resolved
    );

    let resolved: RunnerCarrierRefV2 =
        resolve_runner_carrier(&pointer, &replay).expect("resolved carrier ref");
    let exact_bytes = canonical(&fixture.records[0]);
    assert_eq!(resolved.carrier_bytes(), exact_bytes);
    assert_eq!(
        hex::encode(resolved.carrier_sha256().0),
        digest(&exact_bytes)
    );
    assert_eq!(resolved.receipt(), &pointer.receipt);
    assert_eq!(resolved.head(), &pointer.head);
    assert_eq!(
        <RunnerDurableRecordV2 as CanonicalSchemaBinding>::SCHEMA_ID,
        "chaos.runner-durable-record/v2"
    );
    assert_eq!(
        <CanonicalJsonV2 as CanonicalEncodingBinding>::ENCODING,
        "CanonicalJson"
    );
}

#[test]
fn runner_carrier_resolver_falsification_rejects_pointer_without_witness() {
    let records = [runner_ledger_test_record(
        "ChallengeAccepted",
        RunnerRecordKind::ChallengeAccepted,
        1,
        0x74,
        0x84,
    )];
    let fixture = runner_ledger_test_fixture(
        "runner-carrier-resolver-missing",
        RunnerLedgerId::Session,
        &records,
        false,
    );
    let replay = verify_runner_ledger(
        &fixture.path,
        fixture.ledger_id,
        &fixture.records,
        &fixture.observed_head,
    )
    .expect("verified runner replay");
    let mut pointer = runner_carrier_pointer(&fixture.records[0]);
    pointer.carrier_sha256 = Sha256([0xf4; 32]);
    assert_runner_carrier_resolution_rejection(
        &pointer,
        &replay,
        RunnerCarrierResolutionRejectionCode::MissingWitness,
    );
}

#[test]
fn runner_carrier_resolver_falsification_rejects_duplicate_digest_only_alias() {
    let records = [runner_ledger_test_record(
        "ChallengeAccepted",
        RunnerRecordKind::ChallengeAccepted,
        1,
        0x75,
        0x85,
    )];
    let fixture = runner_ledger_test_fixture(
        "runner-carrier-resolver-alias",
        RunnerLedgerId::Session,
        &records,
        false,
    );
    let mut replay = verify_runner_ledger(
        &fixture.path,
        fixture.ledger_id,
        &fixture.records,
        &fixture.observed_head,
    )
    .expect("verified runner replay");
    let pointer = runner_carrier_pointer(&fixture.records[0]);
    let lookup_key = hex::encode(pointer.carrier_sha256.0);
    let duplicate = replay.retained_carriers_by_sha256[&lookup_key][0].clone();
    replay
        .retained_carriers_by_sha256
        .get_mut(&lookup_key)
        .expect("retained digest")
        .push(duplicate);
    assert_runner_carrier_resolution_rejection(
        &pointer,
        &replay,
        RunnerCarrierResolutionRejectionCode::DuplicateDigestAlias,
    );
}

#[test]
fn runner_carrier_resolver_falsification_hashes_object_after_pointer_is_written() {
    let records = [runner_ledger_test_record(
        "ChallengeAccepted",
        RunnerRecordKind::ChallengeAccepted,
        1,
        0x76,
        0x86,
    )];
    let fixture = runner_ledger_test_fixture(
        "runner-carrier-resolver-tampered-object",
        RunnerLedgerId::Session,
        &records,
        false,
    );
    let mut replay = verify_runner_ledger(
        &fixture.path,
        fixture.ledger_id,
        &fixture.records,
        &fixture.observed_head,
    )
    .expect("verified runner replay");
    let pointer = runner_carrier_pointer(&fixture.records[0]);
    let lookup_key = hex::encode(pointer.carrier_sha256.0);
    replay
        .retained_carriers_by_sha256
        .get_mut(&lookup_key)
        .expect("retained digest")[0]
        .carrier_bytes
        .push(b' ');
    assert_runner_carrier_resolution_rejection(
        &pointer,
        &replay,
        RunnerCarrierResolutionRejectionCode::CarrierDigestMismatch,
    );
}

#[test]
fn runner_carrier_resolver_falsification_rejects_pointer_receipt_substitution() {
    let records = [runner_ledger_test_record(
        "ChallengeAccepted",
        RunnerRecordKind::ChallengeAccepted,
        1,
        0x77,
        0x87,
    )];
    let fixture = runner_ledger_test_fixture(
        "runner-carrier-resolver-receipt",
        RunnerLedgerId::Session,
        &records,
        false,
    );
    let replay = verify_runner_ledger(
        &fixture.path,
        fixture.ledger_id,
        &fixture.records,
        &fixture.observed_head,
    )
    .expect("verified runner replay");
    let mut pointer = runner_carrier_pointer(&fixture.records[0]);
    pointer.receipt = RunnerLedgerReceiptV2(json!({ "substituted": true }));
    assert_runner_carrier_resolution_rejection(
        &pointer,
        &replay,
        RunnerCarrierResolutionRejectionCode::ReceiptMismatch,
    );
}

#[test]
fn runner_carrier_resolver_falsification_rejects_pointer_head_substitution() {
    let records = [runner_ledger_test_record(
        "ChallengeAccepted",
        RunnerRecordKind::ChallengeAccepted,
        1,
        0x78,
        0x88,
    )];
    let fixture = runner_ledger_test_fixture(
        "runner-carrier-resolver-head",
        RunnerLedgerId::Session,
        &records,
        false,
    );
    let replay = verify_runner_ledger(
        &fixture.path,
        fixture.ledger_id,
        &fixture.records,
        &fixture.observed_head,
    )
    .expect("verified runner replay");
    let mut pointer = runner_carrier_pointer(&fixture.records[0]);
    pointer.head = RunnerLedgerHeadV2(json!({ "substituted": true }));
    assert_runner_carrier_resolution_rejection(
        &pointer,
        &replay,
        RunnerCarrierResolutionRejectionCode::HeadMismatch,
    );
}

#[test]
fn runner_carrier_resolver_evidence_retention_keeps_distinct_accepted_carriers() {
    let records = [
        runner_ledger_test_record(
            "ChallengeAccepted",
            RunnerRecordKind::ChallengeAccepted,
            1,
            0x79,
            0x89,
        ),
        runner_ledger_test_record(
            "ChallengeAccepted",
            RunnerRecordKind::ChallengeAccepted,
            2,
            0x7a,
            0x8a,
        ),
    ];
    let fixture = runner_ledger_test_fixture(
        "runner-carrier-resolver-retention",
        RunnerLedgerId::Session,
        &records,
        false,
    );
    let replay = verify_runner_ledger(
        &fixture.path,
        fixture.ledger_id,
        &fixture.records,
        &fixture.observed_head,
    )
    .expect("distinct accepted challenges replay");
    let first_pointer = runner_carrier_pointer(&fixture.records[0]);
    let second_pointer = runner_carrier_pointer(&fixture.records[1]);
    assert_ne!(
        first_pointer.carrier_sha256.0,
        second_pointer.carrier_sha256.0
    );
    assert_eq!(
        runner_carrier_resolver_test_verdict(&first_pointer, &replay),
        RunnerCarrierResolverTestVerdict::Resolved
    );
    assert_eq!(
        runner_carrier_resolver_test_verdict(&second_pointer, &replay),
        RunnerCarrierResolverTestVerdict::Resolved
    );
    assert_eq!(
        resolve_runner_carrier(&first_pointer, &replay)
            .expect("first historical carrier")
            .carrier_bytes(),
        canonical(&fixture.records[0])
    );
    assert_eq!(
        resolve_runner_carrier(&second_pointer, &replay)
            .expect("second historical carrier")
            .carrier_bytes(),
        canonical(&fixture.records[1])
    );
}

#[test]
fn runner_session_ledger_falsification_rejects_physical_eof_mismatch() {
    let short_claim = runner_ledger_test_fixture(
        "runner-ledger-short-claim",
        RunnerLedgerId::Session,
        &[],
        false,
    );
    std::fs::write(&short_claim.path, b"\n").expect("append unclaimed physical byte");
    assert_runner_session_ledger_rejection(
        &short_claim,
        RunnerLedgerRejectionCode::PhysicalEndOffsetMismatch,
    );

    let mut past_claim = runner_ledger_test_fixture(
        "runner-ledger-past-claim",
        RunnerLedgerId::Session,
        &[],
        false,
    );
    past_claim.observed_head["endOffset"] = Value::from(1);
    assert_runner_session_ledger_rejection(
        &past_claim,
        RunnerLedgerRejectionCode::PhysicalEndOffsetMismatch,
    );
}

#[test]
fn runner_session_ledger_falsification_rejects_file_identity_digest_not_from_receipt() {
    let records = [runner_ledger_test_record(
        "ChallengeAccepted",
        RunnerRecordKind::ChallengeAccepted,
        1,
        0x10,
        0x20,
    )];
    let mut fixture = runner_ledger_test_fixture(
        "runner-ledger-identity-digest",
        RunnerLedgerId::Session,
        &records,
        false,
    );
    fixture.records[0]["resultingHead"]["fileIdentitySha256"] = Value::String("f0".repeat(32));
    refresh_runner_ledger_test_record_digest(&mut fixture.records[0]);
    fixture.observed_head = fixture.records[0]["resultingHead"].clone();
    assert_runner_session_ledger_rejection(
        &fixture,
        RunnerLedgerRejectionCode::FileIdentityDigestMismatch,
    );
}

#[test]
fn runner_session_ledger_falsification_rejects_head_digest_not_from_replay() {
    let records = [runner_ledger_test_record(
        "ChallengeAccepted",
        RunnerRecordKind::ChallengeAccepted,
        1,
        0x11,
        0x21,
    )];
    let mut fixture = runner_ledger_test_fixture(
        "runner-ledger-head-digest",
        RunnerLedgerId::Session,
        &records,
        false,
    );
    let substituted = Value::String("e0".repeat(32));
    fixture.records[0]["receipt"]["headSha256"] = substituted.clone();
    fixture.records[0]["resultingHead"]["headSha256"] = substituted;
    refresh_runner_ledger_test_record_digest(&mut fixture.records[0]);
    fixture.observed_head = fixture.records[0]["resultingHead"].clone();
    assert_runner_session_ledger_rejection(
        &fixture,
        RunnerLedgerRejectionCode::HeadDigestMismatch,
    );
}

#[test]
fn runner_session_ledger_falsification_rejects_sequence_gap() {
    let records = [runner_ledger_test_record(
        "ChallengeAccepted",
        RunnerRecordKind::ChallengeAccepted,
        2,
        0x12,
        0x22,
    )];
    let fixture = runner_ledger_test_fixture(
        "runner-ledger-sequence-gap",
        RunnerLedgerId::Session,
        &records,
        false,
    );
    assert_runner_session_ledger_rejection(&fixture, RunnerLedgerRejectionCode::SequenceGap);
}

#[test]
fn runner_session_ledger_falsification_rejects_sequence_duplicate() {
    let records = [
        runner_ledger_test_record(
            "ChallengeAccepted",
            RunnerRecordKind::ChallengeAccepted,
            1,
            0x13,
            0x23,
        ),
        runner_ledger_test_record(
            "ChallengeRefused",
            RunnerRecordKind::ChallengeRefused,
            1,
            0x13,
            0x23,
        ),
    ];
    let fixture = runner_ledger_test_fixture(
        "runner-ledger-sequence-duplicate",
        RunnerLedgerId::Session,
        &records,
        false,
    );
    assert_runner_session_ledger_rejection(
        &fixture,
        RunnerLedgerRejectionCode::SequenceDuplicate,
    );
}

#[test]
fn runner_session_ledger_falsification_rejects_sequence_regression() {
    let records = [
        runner_ledger_test_record(
            "ChallengeAccepted",
            RunnerRecordKind::ChallengeAccepted,
            1,
            0x14,
            0x24,
        ),
        runner_ledger_test_record(
            "ChallengeRefused",
            RunnerRecordKind::ChallengeRefused,
            2,
            0x14,
            0x24,
        ),
        runner_ledger_test_record(
            "ChallengeRefused",
            RunnerRecordKind::ChallengeRefused,
            1,
            0x14,
            0x24,
        ),
    ];
    let fixture = runner_ledger_test_fixture(
        "runner-ledger-sequence-regression",
        RunnerLedgerId::Session,
        &records,
        false,
    );
    assert_runner_session_ledger_rejection(
        &fixture,
        RunnerLedgerRejectionCode::SequenceRegression,
    );
}

#[test]
fn runner_session_ledger_falsification_rejects_wrong_ledger_for_record_kind() {
    let records = [runner_ledger_test_record(
        "ChallengeAccepted",
        RunnerRecordKind::ChallengeAccepted,
        1,
        0x15,
        0x25,
    )];
    let fixture = runner_ledger_test_fixture(
        "runner-ledger-cross-ledger",
        RunnerLedgerId::Roster,
        &records,
        false,
    );
    assert_runner_session_ledger_rejection(
        &fixture,
        RunnerLedgerRejectionCode::LedgerIdMismatch,
    );
}

#[test]
fn runner_session_ledger_falsification_rejects_opened_file_identity_mismatch() {
    let records = [runner_ledger_test_record(
        "ChallengeAccepted",
        RunnerRecordKind::ChallengeAccepted,
        1,
        0x16,
        0x26,
    )];
    let mut fixture = runner_ledger_test_fixture(
        "runner-ledger-file-identity",
        RunnerLedgerId::Session,
        &records,
        false,
    );
    let mut substituted_identity = fixture.records[0]["receipt"]["fileIdentity"].clone();
    let inode = substituted_identity["inode"]
        .as_str()
        .expect("inode")
        .parse::<u64>()
        .expect("u64 inode")
        .wrapping_add(1);
    substituted_identity["inode"] = Value::String(inode.to_string());
    fixture.records[0]["receipt"]["fileIdentity"] = substituted_identity.clone();
    fixture.records[0]["receipt"]["fileObservationBefore"]["stableIdentity"] =
        substituted_identity.clone();
    fixture.records[0]["receipt"]["fileObservationAfter"]["stableIdentity"] =
        substituted_identity.clone();
    fixture.records[0]["resultingHead"]["fileIdentitySha256"] = Value::String(
        domain_digest(
            RUNNER_LEDGER_FILE_IDENTITY_DIGEST_DOMAIN,
            &substituted_identity,
        )
        .expect("substituted identity digest"),
    );
    let mut receipt_preimage = fixture.records[0]["receipt"]
        .as_object()
        .expect("receipt")
        .clone();
    receipt_preimage.remove("headSha256");
    let refreshed_head = Value::String(
        domain_digest(
            RUNNER_LEDGER_HEAD_DIGEST_DOMAIN,
            &Value::Object(receipt_preimage),
        )
        .expect("refreshed receipt head"),
    );
    fixture.records[0]["receipt"]["headSha256"] = refreshed_head.clone();
    fixture.records[0]["resultingHead"]["headSha256"] = refreshed_head;
    refresh_runner_ledger_test_record_digest(&mut fixture.records[0]);
    fixture.observed_head = fixture.records[0]["resultingHead"].clone();
    assert_runner_session_ledger_rejection(
        &fixture,
        RunnerLedgerRejectionCode::FileIdentityMismatch,
    );
}

#[test]
fn runner_session_ledger_falsification_rejects_unknown_record_kind() {
    let records = [runner_ledger_test_record(
        "UnknownRunnerRecord",
        RunnerRecordKind::ChallengeAccepted,
        1,
        0x17,
        0x27,
    )];
    let fixture = runner_ledger_test_fixture(
        "runner-ledger-unknown-kind",
        RunnerLedgerId::Session,
        &records,
        false,
    );
    assert_runner_session_ledger_rejection(
        &fixture,
        RunnerLedgerRejectionCode::UnknownRecordKind,
    );
}

#[test]
fn runner_session_ledger_rejection_code_emitter_audit_reports_fifteen_emitters() {
    const ALL_CODES: [RunnerLedgerRejectionCode; 15] = [
        RunnerLedgerRejectionCode::OpenFailed,
        RunnerLedgerRejectionCode::DescriptorInvalid,
        RunnerLedgerRejectionCode::RegularFileRequired,
        RunnerLedgerRejectionCode::MetadataChanged,
        RunnerLedgerRejectionCode::PhysicalEndOffsetMismatch,
        RunnerLedgerRejectionCode::MalformedRecord,
        RunnerLedgerRejectionCode::FileIdentityMismatch,
        RunnerLedgerRejectionCode::FileIdentityDigestMismatch,
        RunnerLedgerRejectionCode::HeadDigestMismatch,
        RunnerLedgerRejectionCode::SequenceGap,
        RunnerLedgerRejectionCode::SequenceDuplicate,
        RunnerLedgerRejectionCode::SequenceRegression,
        RunnerLedgerRejectionCode::LedgerIdMismatch,
        RunnerLedgerRejectionCode::UnknownRecordKind,
        RunnerLedgerRejectionCode::DuplicateAcceptance,
    ];
    let production_source = audited_authority_source!("fn verify_runner_ledger("; "../runner_ledger.rs");
    let declaration = production_source
        .split_once("enum RunnerLedgerRejectionCode {")
        .and_then(|(_, remainder)| remainder.split_once("}\n\n#[derive(Debug)]"))
        .expect("runner-ledger rejection declaration has a stable boundary")
        .0;
    let declared = declaration
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.trim_end_matches(','))
        .collect::<BTreeSet<_>>();
    assert_eq!(declared.len(), 15, "runner-ledger rejection count drifted");
    for code in ALL_CODES {
        let code_name = format!("{code:?}");
        assert!(
            declared.contains(code_name.as_str()),
            "emitter audit omits {code:?}"
        );
        let emitter = format!("RunnerLedgerRejectionCode::{code:?}");
        assert!(
            production_source.contains(&emitter),
            "declared runner-ledger rejection {code:?} has no production emitter"
        );
    }
}

#[test]
fn runner_carrier_resolution_rejection_code_emitter_audit_reports_five_emitters() {
    const ALL_CODES: [RunnerCarrierResolutionRejectionCode; 5] = [
        RunnerCarrierResolutionRejectionCode::MissingWitness,
        RunnerCarrierResolutionRejectionCode::DuplicateDigestAlias,
        RunnerCarrierResolutionRejectionCode::CarrierDigestMismatch,
        RunnerCarrierResolutionRejectionCode::ReceiptMismatch,
        RunnerCarrierResolutionRejectionCode::HeadMismatch,
    ];
    let production_source = audited_authority_source!("fn verify_runner_ledger("; "../runner_ledger.rs", "../verified_runner_carrier_ref.rs");
    let declaration = production_source
        .split_once("enum RunnerCarrierResolutionRejectionCode {")
        .and_then(|(_, remainder)| remainder.split_once("}\n\n#[derive(Debug)]"))
        .expect("runner-carrier resolution rejection declaration has a stable boundary")
        .0;
    let declared = declaration
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.trim_end_matches(','))
        .collect::<BTreeSet<_>>();
    assert_eq!(
        declared.len(),
        5,
        "runner-carrier resolution rejection count drifted"
    );
    for code in ALL_CODES {
        let code_name = format!("{code:?}");
        assert!(
            declared.contains(code_name.as_str()),
            "emitter audit omits {code:?}"
        );
        let emitter = format!("RunnerCarrierResolutionRejectionCode::{code:?}");
        assert!(
            production_source.contains(&emitter),
            "declared runner-carrier resolution rejection {code:?} has no production emitter"
        );
    }
}

#[test]
fn runner_carrier_ref_has_one_constructor_and_one_branch_production_caller() {
    let production_source = audited_authority_source!("struct RunnerCarrierRefV2 {"; "../provisioning.rs", "../enrollment.rs", "../session_anchor.rs", "../promotion_ledger.rs", "../host_promotion.rs", "../runner_ledger.rs", "../admission_stream.rs", "../verified_runner_carrier_ref.rs", "../verified_admission_record_ref.rs", "../verified_pre_marker_authority.rs", "../verified_bounded_vectors.rs", "../bootstrap_accumulator.rs", "../verified_bootstrap_epoch.rs", "../active_marker.rs", "../manifest_members.rs", "../verified_acceptance_artifacts.rs", "../trust_roster.rs", "../volume_heads.rs", "../ead.rs", "../status_carriers.rs", "../runtime_observations.rs", "../branch_witness.rs", "../session_hello.rs", "../projected_authority_anchors.rs", "../receiver_store.rs", "../clock.rs", "../journals.rs", "../filesystem.rs", "../recovery.rs", "../lifecycle_records.rs", "../lifecycle/receiver.rs", "../lifecycle/runner_events.rs", "../lifecycle/transitions.rs", "../lifecycle/current.rs", "../lifecycle_evidence.rs", "../lifecycle/bun_authority.rs");
    let resolver_module = include_str!("../verified_runner_carrier_ref.rs");
    assert_eq!(
        resolver_module
            .matches("pub(super) struct RunnerCarrierRefV2 {")
            .count(),
        1,
        "RunnerCarrierRefV2 must have one declaration"
    );
    assert_eq!(
        resolver_module
            .matches("    Ok(RunnerCarrierRefV2 {")
            .count(),
        1,
        "RunnerCarrierRefV2 must have one struct-literal constructor"
    );
    assert_eq!(
        resolver_module
            .matches("pub(super) fn resolve_runner_carrier(")
            .count(),
        1,
        "resolve_runner_carrier must remain the sole constructor entry point"
    );
    assert_eq!(
        production_source.matches("resolve_runner_carrier(").count(),
        2,
        "resolve_runner_carrier has one declaration and one branch-witness caller"
    );
    assert!(
        !resolver_module.contains("impl From<")
            && !resolver_module.contains("fn new(")
            && !resolver_module.contains("from_parts"),
        "RunnerCarrierRefV2 must not gain a constructor from unverified parts"
    );
}

#[test]
fn runner_carrier_ref_private_submodule_literal_fails_inside_authority_module() {
    let source = r#"
mod authority {
struct CanonicalBytesV2;
struct Sha256;
struct RunnerLedgerReceiptV2;
struct RunnerLedgerHeadV2;

mod verified_runner_carrier_ref {
    use super::*;
    pub(super) struct RunnerCarrierRefV2 {
        carrier: CanonicalBytesV2,
        carrier_sha256: Sha256,
        receipt: RunnerLedgerReceiptV2,
        head: RunnerLedgerHeadV2,
    }
    pub(super) fn resolve_runner_carrier() -> RunnerCarrierRefV2 {
        RunnerCarrierRefV2 {
            carrier: CanonicalBytesV2,
            carrier_sha256: Sha256,
            receipt: RunnerLedgerReceiptV2,
            head: RunnerLedgerHeadV2,
        }
    }
}

mod in_module_consumer {
    use super::verified_runner_carrier_ref::RunnerCarrierRefV2;
    use super::*;
    fn forge() -> RunnerCarrierRefV2 {
        RunnerCarrierRefV2 {
            carrier: CanonicalBytesV2,
            carrier_sha256: Sha256,
            receipt: RunnerLedgerReceiptV2,
            head: RunnerLedgerHeadV2,
        }
    }
}
}
"#;
    let (_guard, root, _) = prepared_store("runner-carrier-ref-private-compile-probe");
    let source_path = root.join("runner_carrier_ref_private_probe.rs");
    let output_path = root.join("runner_carrier_ref_private_probe.rlib");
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
        "in-module runner-carrier-ref forgery unexpectedly compiled"
    );
    let stderr = String::from_utf8(output.stderr).expect("rustc stderr");
    let expected = "error[E0451]: fields `carrier`, `carrier_sha256`, `receipt` and `head` of struct `RunnerCarrierRefV2` are private";
    assert!(
        stderr.contains(expected),
        "expected exact private-field rustc error {expected:?}, got:\n{stderr}"
    );
}
