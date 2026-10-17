
#[derive(Clone)]
struct AdmissionAuthorityTestRecord {
    record_kind: &'static str,
    sequence: u64,
    executor_term: u64,
    fence: Option<(&'static str, u64)>,
}

struct AdmissionAuthorityTestFixture {
    _root: TempStore,
    path: PathBuf,
    records: Vec<Value>,
    observed_head: Value,
    uid: u32,
    gid: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AdmissionAuthorityTestVerdict {
    Accepted,
    Rejected(AdmissionAuthorityReplayRejectionCode),
}

fn admission_authority_test_record(
    record_kind: &'static str,
    sequence: u64,
    executor_term: u64,
) -> AdmissionAuthorityTestRecord {
    AdmissionAuthorityTestRecord {
        record_kind,
        sequence,
        executor_term,
        fence: None,
    }
}

fn admission_authority_test_fence(
    arm: &'static str,
    sequence: u64,
    executor_term: u64,
    prior_fence_term: u64,
) -> AdmissionAuthorityTestRecord {
    AdmissionAuthorityTestRecord {
        record_kind: "FenceAcquisition",
        sequence,
        executor_term,
        fence: Some((arm, prior_fence_term)),
    }
}

fn admission_authority_test_wrapper(schema_id: &str, bytes: &[u8]) -> Value {
    json!({
        "schemaVersion": "chaos.canonical-bytes/v2",
        "schemaId": schema_id,
        "encoding": "CanonicalJson",
        "bytesBase64": BASE64.encode(bytes),
        "byteLength": bytes.len(),
        "sha256": digest(bytes),
    })
}

fn refresh_admission_authority_test_record_digest(record: &mut Value) {
    let mut preimage = record.as_object().expect("admission test record").clone();
    preimage.remove("recordSha256");
    record["recordSha256"] = Value::String(
        domain_digest(
            ADMISSION_AUTHORITY_RECORD_DIGEST_DOMAIN,
            &Value::Object(preimage),
        )
        .expect("admission record digest"),
    );
}

fn admission_authority_test_fixture(
    label: &str,
    configured_records: &[AdmissionAuthorityTestRecord],
) -> AdmissionAuthorityTestFixture {
    let (root_guard, root, _) = prepared_store(label);
    let path = root.join(ADMISSION_AUTHORITY_LEDGER_FILE);
    File::create(&path).expect("create admission-authority stream");
    std::fs::set_permissions(&path, Permissions::from_mode(0o600))
        .expect("set admission-authority stream mode");
    let file = File::open(&path).expect("open admission-authority stream for identity");
    let metadata = AdmissionAuthorityMetadata::from_file(&file)
        .expect("admission-authority test metadata");
    let uid = metadata.stable_identity.uid;
    let gid = metadata.stable_identity.gid;
    let identity = metadata.stable_identity.as_value();
    let file_id = domain_digest(ADMISSION_AUTHORITY_FILE_IDENTITY_DIGEST_DOMAIN, &identity)
        .expect("admission-authority file id");
    let mut previous_head = admission_authority_genesis_head(&file_id);
    let mut physical_bytes = Vec::new();
    let mut records = Vec::new();

    for configured in configured_records {
        let recipe_schema = admission_authority_recipe_schema(configured.record_kind)
            .expect("closed admission record kind");
        let mut recipe = json!({
            "schemaVersion": recipe_schema,
            "tag": "AdmissionAuthorityReplayTestRecipe",
            "priorHead": previous_head,
        });
        if let Some((arm, prior_fence_term)) = configured.fence {
            recipe["arm"] = Value::String(arm.to_owned());
            recipe["requestedNextTerm"] = Value::from(configured.executor_term);
            recipe["priorFence"] = if arm == "Genesis" {
                Value::Null
            } else {
                json!({ "executorTerm": prior_fence_term })
            };
        }
        let recipe_bytes = canonical(&recipe);
        let signed_frame = json!({
            "schemaVersion": "chaos.admission-authority-signed-frame/v2",
            "recordKind": configured.record_kind,
            "signedRecipe": admission_authority_test_wrapper(recipe_schema, &recipe_bytes),
            "signatures": [],
        });
        let signed_frame_bytes = canonical(&signed_frame);
        let mut framed_bytes = signed_frame_bytes.clone();
        framed_bytes.push(b'\n');
        let start_offset = previous_head["endOffset"]
            .as_u64()
            .expect("admission start offset");
        let framed_length = u64::try_from(framed_bytes.len()).expect("admission frame length");
        let end_offset = start_offset + framed_length;
        let mut receipt = json!({
            "schemaVersion": "chaos.admission-authority-receipt/v2",
            "sourceId": ADMISSION_AUTHORITY_SOURCE_ID,
            "ledgerFile": ADMISSION_AUTHORITY_LEDGER_FILE,
            "fileIdentity": identity,
            "fileObservationBefore": {
                "stableIdentity": identity,
                "size": start_offset.to_string(),
            },
            "fileObservationAfter": {
                "stableIdentity": identity,
                "size": end_offset.to_string(),
            },
            "fileId": file_id,
            "executorTerm": configured.executor_term,
            "sequence": configured.sequence,
            "startOffset": start_offset,
            "endOffset": end_offset,
            "framedLength": framed_length,
            "previousHeadSha256": previous_head["headSha256"],
            "payloadSha256": digest(&signed_frame_bytes),
            "frameSha256": digest(&framed_bytes),
        });
        let head_sha256 = domain_digest(ADMISSION_AUTHORITY_HEAD_DIGEST_DOMAIN, &receipt)
            .expect("admission head digest");
        receipt["headSha256"] = Value::String(head_sha256.clone());
        receipt["position"] = json!({
            "sourceId": ADMISSION_AUTHORITY_SOURCE_ID,
            "fileId": file_id,
            "executorTerm": configured.executor_term,
            "sequence": configured.sequence,
            "offset": start_offset,
            "recordSha256": head_sha256,
        });
        let resulting_head = json!({
            "sourceId": ADMISSION_AUTHORITY_SOURCE_ID,
            "ledgerFile": ADMISSION_AUTHORITY_LEDGER_FILE,
            "fileId": file_id,
            "executorTerm": configured.executor_term,
            "sequence": configured.sequence,
            "endOffset": end_offset,
            "headSha256": receipt["headSha256"],
        });
        let mut record = json!({
            "schemaVersion": "chaos.admission-authority-record/v2",
            "recordKind": configured.record_kind,
            "signedFrame": admission_authority_test_wrapper(
                "chaos.admission-authority-signed-frame/v2",
                &signed_frame_bytes,
            ),
            "receipt": receipt,
            "resultingHead": resulting_head,
        });
        refresh_admission_authority_test_record_digest(&mut record);
        physical_bytes.extend_from_slice(&framed_bytes);
        previous_head = record["resultingHead"].clone();
        records.push(record);
    }
    std::fs::write(&path, physical_bytes).expect("write admission-authority frames");
    AdmissionAuthorityTestFixture {
        _root: root_guard,
        path,
        records,
        observed_head: previous_head,
        uid,
        gid,
    }
}

fn admission_authority_result_verdict<T>(
    result: &Result<T, AdmissionAuthorityReplayRejection>,
) -> AdmissionAuthorityTestVerdict {
    match result {
        Ok(_) => AdmissionAuthorityTestVerdict::Accepted,
        Err(error) => AdmissionAuthorityTestVerdict::Rejected(error.code),
    }
}

fn admission_authority_test_verdict(
    fixture: &AdmissionAuthorityTestFixture,
    records: &[Value],
) -> AdmissionAuthorityTestVerdict {
    let file = match open_admission_authority_test_descriptor(&fixture.path) {
        Ok(file) => file,
        Err(error) => return AdmissionAuthorityTestVerdict::Rejected(error.code),
    };
    let result = verify_opened_admission_authority_stream(
        file,
        fixture.uid,
        fixture.gid,
        records,
        &fixture.observed_head,
    );
    admission_authority_result_verdict(&result)
}

fn assert_admission_authority_test_rejection(
    fixture: &AdmissionAuthorityTestFixture,
    records: &[Value],
    expected: AdmissionAuthorityReplayRejectionCode,
) {
    assert_eq!(
        admission_authority_test_verdict(fixture, records),
        AdmissionAuthorityTestVerdict::Rejected(expected)
    );
}

fn refresh_admission_authority_test_receipt(record: &mut Value) {
    let mut receipt_preimage = record["receipt"]
        .as_object()
        .expect("admission test receipt")
        .clone();
    receipt_preimage.remove("headSha256");
    receipt_preimage.remove("position");
    let head_sha256 = domain_digest(
        ADMISSION_AUTHORITY_HEAD_DIGEST_DOMAIN,
        &Value::Object(receipt_preimage),
    )
    .expect("refreshed admission head digest");
    record["receipt"]["headSha256"] = Value::String(head_sha256.clone());
    record["receipt"]["position"]["recordSha256"] = Value::String(head_sha256.clone());
    record["resultingHead"]["headSha256"] = Value::String(head_sha256);
    refresh_admission_authority_test_record_digest(record);
}

#[test]
fn admission_authority_replay_positive_genesis_fence_mints_non_clone_capability() {
    let fixture = admission_authority_test_fixture(
        "admission-replay-genesis",
        &[admission_authority_test_fence("Genesis", 1, 1, 0)],
    );
    let file = open_admission_authority_test_descriptor(&fixture.path)
        .expect("open admission replay fixture");
    let result = verify_opened_admission_authority_stream(
        file,
        fixture.uid,
        fixture.gid,
        &fixture.records,
        &fixture.observed_head,
    );
    assert_eq!(
        admission_authority_result_verdict(&result),
        AdmissionAuthorityTestVerdict::Accepted
    );
    let replay = result.expect("verify genesis-fence replay");
    assert_eq!(replay.current_receipt, fixture.records[0]["receipt"]);
    assert_eq!(replay.current_head, fixture.observed_head);
    assert_eq!(replay.latest_fence_term, 1);
    assert_eq!(replay.retained_records_by_sha256.len(), 1);
    let retained = replay
        .retained_records_by_sha256
        .values()
        .next()
        .and_then(|records| records.first())
        .expect("retained genesis record");
    assert_eq!(retained.record_bytes, canonical(&fixture.records[0]));
    assert_eq!(retained.receipt, fixture.records[0]["receipt"]);
    assert_eq!(retained.head, fixture.records[0]["resultingHead"]);
    assert_eq!(retained.position, fixture.records[0]["receipt"]["position"]);
}

#[test]
fn admission_authority_replay_positive_spans_fence_supersession_and_prior_term_records() {
    let configured = [
        admission_authority_test_fence("Genesis", 1, 1, 0),
        admission_authority_test_record("HostLeaseAcquired", 2, 1),
        admission_authority_test_fence("Supersession", 3, 2, 1),
        admission_authority_test_record("HostLeaseAcquired", 4, 2),
    ];
    let fixture =
        admission_authority_test_fixture("admission-replay-supersession", &configured);
    assert_eq!(
        admission_authority_test_verdict(&fixture, &fixture.records),
        AdmissionAuthorityTestVerdict::Accepted
    );
    let file = open_admission_authority_test_descriptor(&fixture.path)
        .expect("open supersession fixture");
    let result = verify_opened_admission_authority_stream(
        file,
        fixture.uid,
        fixture.gid,
        &fixture.records,
        &fixture.observed_head,
    );
    assert_eq!(
        admission_authority_result_verdict(&result),
        AdmissionAuthorityTestVerdict::Accepted
    );
    let replay = result.expect("verify supersession replay");
    assert_eq!(replay.latest_fence_term, 2);
    assert_eq!(replay.retained_records_by_sha256.len(), 4);
}

#[test]
fn admission_authority_replay_refuses_unreadable_and_empty_sources() {
    let fixture = admission_authority_test_fixture(
        "admission-replay-empty",
        &[admission_authority_test_fence("Genesis", 1, 1, 0)],
    );
    let missing = fixture.path.with_extension("missing");
    let missing_result = open_admission_authority_test_descriptor(&missing);
    assert_eq!(
        admission_authority_result_verdict(&missing_result),
        AdmissionAuthorityTestVerdict::Rejected(
            AdmissionAuthorityReplayRejectionCode::OpenFailed
        )
    );
    missing_result.expect_err("missing admission stream must reject");

    std::fs::write(&fixture.path, []).expect("empty admission stream");
    assert_admission_authority_test_rejection(
        &fixture,
        &fixture.records,
        AdmissionAuthorityReplayRejectionCode::EmptySource,
    );
}

#[test]
fn admission_authority_replay_refuses_empty_public_record_source_separately() {
    let fixture = admission_authority_test_fixture(
        "admission-replay-empty-record-source",
        &[admission_authority_test_fence("Genesis", 1, 1, 0)],
    );
    assert_admission_authority_test_rejection(
        &fixture,
        &[],
        AdmissionAuthorityReplayRejectionCode::EmptySource,
    );
}

#[test]
fn admission_authority_replay_rejects_records_that_disagree_with_the_opened_descriptor() {
    let configured = [admission_authority_test_fence("Genesis", 1, 1, 0)];
    let file_source =
        admission_authority_test_fixture("admission-replay-file-source", &configured);
    let runner_source =
        admission_authority_test_fixture("admission-replay-public-record-source", &configured);
    let file = open_admission_authority_test_descriptor(&file_source.path)
        .expect("open admission descriptor source");
    let result = verify_opened_admission_authority_stream(
        file,
        file_source.uid,
        file_source.gid,
        &runner_source.records,
        &file_source.observed_head,
    );
    assert_eq!(
        admission_authority_result_verdict(&result),
        AdmissionAuthorityTestVerdict::Rejected(
            AdmissionAuthorityReplayRejectionCode::FileIdentityMismatch
        ),
    );
}

#[test]
fn admission_authority_replay_refuses_descriptor_eof_different_from_head() {
    let fixture = admission_authority_test_fixture(
        "admission-replay-eof",
        &[admission_authority_test_fence("Genesis", 1, 1, 0)],
    );
    let mut bytes = std::fs::read(&fixture.path).expect("read admission stream");
    bytes.push(b' ');
    std::fs::write(&fixture.path, bytes).expect("extend admission stream");
    assert_admission_authority_test_rejection(
        &fixture,
        &fixture.records,
        AdmissionAuthorityReplayRejectionCode::PhysicalEndOffsetMismatch,
    );
}

#[test]
fn admission_authority_replay_sequence_gap_vector_isolated() {
    let fixture = admission_authority_test_fixture(
        "admission-replay-sequence-gap",
        &[admission_authority_test_fence("Genesis", 2, 1, 0)],
    );
    assert_admission_authority_test_rejection(
        &fixture,
        &fixture.records,
        AdmissionAuthorityReplayRejectionCode::SequenceGap,
    );
}

#[test]
fn admission_authority_replay_sequence_duplicate_vector_isolated() {
    let fixture = admission_authority_test_fixture(
        "admission-replay-sequence-duplicate",
        &[
            admission_authority_test_fence("Genesis", 1, 1, 0),
            admission_authority_test_record("HostLeaseAcquired", 1, 1),
        ],
    );
    assert_admission_authority_test_rejection(
        &fixture,
        &fixture.records,
        AdmissionAuthorityReplayRejectionCode::SequenceDuplicate,
    );
}

#[test]
fn admission_authority_replay_sequence_regression_vector_isolated() {
    let fixture = admission_authority_test_fixture(
        "admission-replay-sequence-regression",
        &[
            admission_authority_test_fence("Genesis", 1, 1, 0),
            admission_authority_test_record("HostLeaseAcquired", 2, 1),
            admission_authority_test_record("HostLeaseAcquired", 1, 1),
        ],
    );
    assert_admission_authority_test_rejection(
        &fixture,
        &fixture.records,
        AdmissionAuthorityReplayRejectionCode::SequenceRegression,
    );
}

#[test]
fn admission_authority_replay_sequence_omitted_successor_vector_isolated() {
    let fixture = admission_authority_test_fixture(
        "admission-replay-sequence-omitted",
        &[
            admission_authority_test_fence("Genesis", 1, 1, 0),
            admission_authority_test_record("HostLeaseAcquired", 2, 1),
        ],
    );
    assert_admission_authority_test_rejection(
        &fixture,
        &fixture.records[..1],
        AdmissionAuthorityReplayRejectionCode::SequenceSuccessorOmitted,
    );
}

#[test]
fn admission_authority_replay_refuses_forged_head_digest() {
    let mut fixture = admission_authority_test_fixture(
        "admission-replay-head-digest",
        &[admission_authority_test_fence("Genesis", 1, 1, 0)],
    );
    let forged = Value::String("f0".repeat(32));
    fixture.records[0]["receipt"]["headSha256"] = forged.clone();
    fixture.records[0]["receipt"]["position"]["recordSha256"] = forged.clone();
    fixture.records[0]["resultingHead"]["headSha256"] = forged;
    refresh_admission_authority_test_record_digest(&mut fixture.records[0]);
    fixture.observed_head = fixture.records[0]["resultingHead"].clone();
    assert_admission_authority_test_rejection(
        &fixture,
        &fixture.records,
        AdmissionAuthorityReplayRejectionCode::HeadDigestMismatch,
    );
}

#[test]
fn admission_authority_replay_refuses_previous_head_digest_not_chaining_predecessor() {
    let mut fixture = admission_authority_test_fixture(
        "admission-replay-previous-head",
        &[
            admission_authority_test_fence("Genesis", 1, 1, 0),
            admission_authority_test_record("HostLeaseAcquired", 2, 1),
        ],
    );
    fixture.records[1]["receipt"]["previousHeadSha256"] = Value::String("e0".repeat(32));
    refresh_admission_authority_test_receipt(&mut fixture.records[1]);
    fixture.observed_head = fixture.records[1]["resultingHead"].clone();
    assert_admission_authority_test_rejection(
        &fixture,
        &fixture.records,
        AdmissionAuthorityReplayRejectionCode::PreviousHeadMismatch,
    );
}

#[test]
fn admission_authority_replay_non_null_genesis_receipt_vector_isolated() {
    let fixture = admission_authority_test_fixture(
        "admission-replay-genesis-receipt",
        &[admission_authority_test_fence("Genesis", 0, 1, 0)],
    );
    assert_admission_authority_test_rejection(
        &fixture,
        &fixture.records,
        AdmissionAuthorityReplayRejectionCode::GenesisReceiptNonNull,
    );
}

#[test]
fn admission_authority_replay_null_prior_receipt_after_genesis_vector_isolated() {
    let after_genesis = json!({ "sequence": 1 });
    let result = assert_admission_authority_prior_receipt_state(&after_genesis, None);
    assert_eq!(
        admission_authority_result_verdict(&result),
        AdmissionAuthorityTestVerdict::Rejected(
            AdmissionAuthorityReplayRejectionCode::PriorReceiptNull
        )
    );
}

fn admission_authority_supersession_fixture(
    label: &str,
    requested_next_term: u64,
    prior_fence_term: u64,
) -> AdmissionAuthorityTestFixture {
    admission_authority_test_fixture(
        label,
        &[
            admission_authority_test_fence("Genesis", 1, 1, 0),
            admission_authority_test_fence(
                "Supersession",
                2,
                requested_next_term,
                prior_fence_term,
            ),
        ],
    )
}

#[test]
fn admission_authority_replay_prior_fence_term_skipped_vector_isolated() {
    let fixture = admission_authority_supersession_fixture(
        "admission-replay-prior-fence-term-skipped",
        2,
        0,
    );
    assert_admission_authority_test_rejection(
        &fixture,
        &fixture.records,
        AdmissionAuthorityReplayRejectionCode::FenceTermSkipped,
    );
}

#[test]
fn admission_authority_replay_prior_fence_term_regressed_vector_isolated() {
    let fixture = admission_authority_supersession_fixture(
        "admission-replay-prior-fence-term-regressed",
        2,
        2,
    );
    assert_admission_authority_test_rejection(
        &fixture,
        &fixture.records,
        AdmissionAuthorityReplayRejectionCode::FenceTermRegressed,
    );
}

#[test]
fn admission_authority_replay_latest_fence_term_skipped_vector_isolated() {
    let fixture = admission_authority_supersession_fixture(
        "admission-replay-latest-fence-term-skipped",
        3,
        2,
    );
    assert_admission_authority_test_rejection(
        &fixture,
        &fixture.records,
        AdmissionAuthorityReplayRejectionCode::FenceTermSkipped,
    );
}

#[test]
fn admission_authority_replay_latest_fence_term_regressed_vector_isolated() {
    let fixture = admission_authority_supersession_fixture(
        "admission-replay-latest-fence-term-regressed",
        1,
        0,
    );
    assert_admission_authority_test_rejection(
        &fixture,
        &fixture.records,
        AdmissionAuthorityReplayRejectionCode::FenceTermRegressed,
    );
}

fn assert_admission_authority_identity_drift_vector(
    label: &str,
    mutate: fn(&mut AdmissionAuthorityStableIdentity),
) {
    let fixture = admission_authority_test_fixture(
        &format!("admission-replay-identity-{label}"),
        &[admission_authority_test_fence("Genesis", 1, 1, 0)],
    );
    let file = File::open(&fixture.path).expect("open identity fixture");
    let before = AdmissionAuthorityMetadata::from_file(&file).expect("identity metadata");
    let mut after = before.clone();
    mutate(&mut after.stable_identity);
    let result = assert_admission_authority_identity_stable(&before, &after);
    assert_eq!(
        admission_authority_result_verdict(&result),
        AdmissionAuthorityTestVerdict::Rejected(
            AdmissionAuthorityReplayRejectionCode::UnstableFileIdentity
        ),
        "stable-identity field {label} was not observed"
    );
}

#[test]
fn admission_authority_replay_file_identity_device_vector_isolated() {
    assert_admission_authority_identity_drift_vector("device", |identity| {
        identity.device = identity.device.wrapping_add(1)
    });
}

#[test]
fn admission_authority_replay_file_identity_inode_vector_isolated() {
    assert_admission_authority_identity_drift_vector("inode", |identity| {
        identity.inode = identity.inode.wrapping_add(1)
    });
}

#[test]
fn admission_authority_replay_file_identity_uid_vector_isolated() {
    assert_admission_authority_identity_drift_vector("uid", |identity| {
        identity.uid = identity.uid.wrapping_add(1)
    });
}

#[test]
fn admission_authority_replay_file_identity_gid_vector_isolated() {
    assert_admission_authority_identity_drift_vector("gid", |identity| {
        identity.gid = identity.gid.wrapping_add(1)
    });
}

#[test]
fn admission_authority_replay_file_identity_mode_vector_isolated() {
    assert_admission_authority_identity_drift_vector("mode", |identity| identity.mode ^= 0o020);
}

#[test]
fn admission_authority_replay_file_identity_nlink_vector_isolated() {
    assert_admission_authority_identity_drift_vector("nlink", |identity| {
        identity.nlink = identity.nlink.wrapping_add(1)
    });
}

#[test]
fn admission_authority_replay_file_identity_allows_size_and_mtime_advancement() {
    let fixture = admission_authority_test_fixture(
        "admission-replay-identity-permitted-drift",
        &[admission_authority_test_fence("Genesis", 1, 1, 0)],
    );
    let file = File::open(&fixture.path).expect("open identity fixture");
    let before = AdmissionAuthorityMetadata::from_file(&file).expect("identity metadata");
    let mut after = before.clone();
    after.size = after.size.wrapping_add(1);
    after.modified_seconds = after.modified_seconds.wrapping_add(1);
    after.modified_nanoseconds ^= 1;
    assert_admission_authority_identity_stable(&before, &after)
        .expect("size and mtime advancement are permitted");
}

#[test]
fn admission_authority_replay_file_identity_receipt_vectors_cover_all_three_joins() {
    let cases = [
        "fileIdentity",
        "fileObservationBefore",
        "fileObservationAfter",
    ];
    assert_eq!(cases.len(), 3, "receipt identity-join denominator drifted");
    for field in cases {
        let mut fixture = admission_authority_test_fixture(
            &format!("admission-replay-receipt-identity-{field}"),
            &[admission_authority_test_fence("Genesis", 1, 1, 0)],
        );
        let substituted = json!({
            "device": "1",
            "inode": "2",
            "nodeType": "Regular",
            "uid": fixture.uid,
            "gid": fixture.gid,
            "mode": "0600",
            "nlink": 1,
        });
        match field {
            "fileIdentity" => fixture.records[0]["receipt"]["fileIdentity"] = substituted,
            "fileObservationBefore" => {
                fixture.records[0]["receipt"]["fileObservationBefore"]["stableIdentity"] =
                    substituted
            }
            "fileObservationAfter" => {
                fixture.records[0]["receipt"]["fileObservationAfter"]["stableIdentity"] =
                    substituted
            }
            _ => unreachable!(),
        }
        refresh_admission_authority_test_receipt(&mut fixture.records[0]);
        fixture.observed_head = fixture.records[0]["resultingHead"].clone();
        assert_admission_authority_test_rejection(
            &fixture,
            &fixture.records,
            AdmissionAuthorityReplayRejectionCode::FileIdentityMismatch,
        );
    }
}

#[test]
fn admission_authority_replay_descriptor_flag_vectors_cover_read_only_and_cloexec() {
    let fixture = admission_authority_test_fixture(
        "admission-replay-descriptor-flags",
        &[admission_authority_test_fence("Genesis", 1, 1, 0)],
    );
    let writable = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&fixture.path)
        .expect("open writable admission descriptor");
    let result = assert_admission_authority_descriptor(&writable);
    assert_eq!(
        admission_authority_result_verdict(&result),
        AdmissionAuthorityTestVerdict::Rejected(
            AdmissionAuthorityReplayRejectionCode::DescriptorInvalid
        )
    );

    let no_cloexec = File::open(&fixture.path).expect("open admission descriptor");
    assert_eq!(
        unsafe { libc::fcntl(no_cloexec.as_raw_fd(), libc::F_SETFD, 0) },
        0,
        "clear FD_CLOEXEC"
    );
    let result = assert_admission_authority_descriptor(&no_cloexec);
    assert_eq!(
        admission_authority_result_verdict(&result),
        AdmissionAuthorityTestVerdict::Rejected(
            AdmissionAuthorityReplayRejectionCode::DescriptorInvalid
        )
    );
}

#[test]
fn admission_authority_replay_metadata_contract_vectors_cover_each_field() {
    let fixture = admission_authority_test_fixture(
        "admission-replay-metadata-contract",
        &[admission_authority_test_fence("Genesis", 1, 1, 0)],
    );
    let file = File::open(&fixture.path).expect("open metadata fixture");
    let metadata = AdmissionAuthorityMetadata::from_file(&file).expect("metadata fixture");
    let mut cases = Vec::new();
    let mut non_regular = metadata.clone();
    non_regular.node_type = 0;
    cases.push((
        non_regular,
        AdmissionAuthorityReplayRejectionCode::RegularFileRequired,
    ));
    let mut wrong_uid = metadata.clone();
    wrong_uid.stable_identity.uid = wrong_uid.stable_identity.uid.wrapping_add(1);
    cases.push((
        wrong_uid,
        AdmissionAuthorityReplayRejectionCode::OwnerMismatch,
    ));
    let mut wrong_gid = metadata.clone();
    wrong_gid.stable_identity.gid = wrong_gid.stable_identity.gid.wrapping_add(1);
    cases.push((
        wrong_gid,
        AdmissionAuthorityReplayRejectionCode::OwnerMismatch,
    ));
    let mut special = metadata.clone();
    special.stable_identity.mode |= 0o4000;
    cases.push((
        special,
        AdmissionAuthorityReplayRejectionCode::SpecialBitsPresent,
    ));
    let mut linked = metadata.clone();
    linked.stable_identity.nlink = 2;
    cases.push((
        linked,
        AdmissionAuthorityReplayRejectionCode::LinkCountMismatch,
    ));
    assert_eq!(cases.len(), 5, "metadata-contract arm denominator drifted");
    for (candidate, expected) in cases {
        let result = assert_admission_authority_metadata_contract(
            &candidate,
            metadata.stable_identity.uid,
            metadata.stable_identity.gid,
        );
        assert_eq!(
            admission_authority_result_verdict(&result),
            AdmissionAuthorityTestVerdict::Rejected(expected)
        );
    }
}

#[test]
fn admission_authority_replay_snapshot_vectors_cover_both_overlap_arms() {
    let cases = [(1, 2, 2), (2, 2, 3)];
    assert_eq!(cases.len(), 2, "snapshot-overlap arm denominator drifted");
    for (bytes_read, descriptor_end, observed_size_after) in cases {
        let result = assert_admission_authority_snapshot_complete(
            bytes_read,
            descriptor_end,
            observed_size_after,
        );
        assert_eq!(
            admission_authority_result_verdict(&result),
            AdmissionAuthorityTestVerdict::Rejected(
                AdmissionAuthorityReplayRejectionCode::UnstableSnapshot
            )
        );
    }
}

#[test]
fn admission_authority_replay_multi_arm_denominator_is_sixteen() {
    const ARM_VECTORS: [&str; 16] = [
        "admission_authority_replay_sequence_gap_vector_isolated",
        "admission_authority_replay_sequence_duplicate_vector_isolated",
        "admission_authority_replay_sequence_regression_vector_isolated",
        "admission_authority_replay_sequence_omitted_successor_vector_isolated",
        "admission_authority_replay_non_null_genesis_receipt_vector_isolated",
        "admission_authority_replay_null_prior_receipt_after_genesis_vector_isolated",
        "admission_authority_replay_prior_fence_term_skipped_vector_isolated",
        "admission_authority_replay_prior_fence_term_regressed_vector_isolated",
        "admission_authority_replay_latest_fence_term_skipped_vector_isolated",
        "admission_authority_replay_latest_fence_term_regressed_vector_isolated",
        "admission_authority_replay_file_identity_device_vector_isolated",
        "admission_authority_replay_file_identity_inode_vector_isolated",
        "admission_authority_replay_file_identity_uid_vector_isolated",
        "admission_authority_replay_file_identity_gid_vector_isolated",
        "admission_authority_replay_file_identity_mode_vector_isolated",
        "admission_authority_replay_file_identity_nlink_vector_isolated",
    ];
    assert_eq!(ARM_VECTORS.len(), 16, "replay arm denominator drifted");
    let source = audited_authority_source!("fn verify_admission_authority_stream("; "../admission_stream.rs", "admission_stream.rs");
    for vector in ARM_VECTORS {
        assert!(
            source.contains(&format!("fn {vector}()")),
            "replay arm vector {vector} is missing"
        );
    }
}

#[test]
fn admission_authority_replay_rejection_code_emitter_audit_reports_twenty_two_emitters() {
    const ALL_CODES: [AdmissionAuthorityReplayRejectionCode; 22] = [
        AdmissionAuthorityReplayRejectionCode::OpenFailed,
        AdmissionAuthorityReplayRejectionCode::DescriptorInvalid,
        AdmissionAuthorityReplayRejectionCode::RegularFileRequired,
        AdmissionAuthorityReplayRejectionCode::OwnerMismatch,
        AdmissionAuthorityReplayRejectionCode::SpecialBitsPresent,
        AdmissionAuthorityReplayRejectionCode::LinkCountMismatch,
        AdmissionAuthorityReplayRejectionCode::UnstableFileIdentity,
        AdmissionAuthorityReplayRejectionCode::UnstableSnapshot,
        AdmissionAuthorityReplayRejectionCode::EmptySource,
        AdmissionAuthorityReplayRejectionCode::PhysicalEndOffsetMismatch,
        AdmissionAuthorityReplayRejectionCode::MalformedRecord,
        AdmissionAuthorityReplayRejectionCode::FileIdentityMismatch,
        AdmissionAuthorityReplayRejectionCode::SequenceGap,
        AdmissionAuthorityReplayRejectionCode::SequenceDuplicate,
        AdmissionAuthorityReplayRejectionCode::SequenceSuccessorOmitted,
        AdmissionAuthorityReplayRejectionCode::SequenceRegression,
        AdmissionAuthorityReplayRejectionCode::PreviousHeadMismatch,
        AdmissionAuthorityReplayRejectionCode::HeadDigestMismatch,
        AdmissionAuthorityReplayRejectionCode::GenesisReceiptNonNull,
        AdmissionAuthorityReplayRejectionCode::PriorReceiptNull,
        AdmissionAuthorityReplayRejectionCode::FenceTermSkipped,
        AdmissionAuthorityReplayRejectionCode::FenceTermRegressed,
    ];
    let production_source = audited_authority_source!("fn verify_admission_authority_stream("; "../admission_stream.rs");
    let declaration = production_source
        .split_once("enum AdmissionAuthorityReplayRejectionCode {")
        .and_then(|(_, remainder)| remainder.split_once("}\n\n#[derive(Debug)]"))
        .expect("admission replay rejection declaration has a stable boundary")
        .0;
    let declared = declaration
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.trim_end_matches(','))
        .collect::<BTreeSet<_>>();
    assert_eq!(
        declared.len(),
        22,
        "admission replay rejection count drifted"
    );
    for code in ALL_CODES {
        let code_name = format!("{code:?}");
        assert!(
            declared.contains(code_name.as_str()),
            "emitter audit omits {code:?}"
        );
        let emitter = format!("AdmissionAuthorityReplayRejectionCode::{code:?}");
        assert!(
            production_source.contains(&emitter),
            "declared admission replay rejection {code:?} has no production emitter"
        );
    }
}

#[test]
fn admission_authority_replay_capability_has_one_constructor_and_is_not_clone() {
    let production_source = audited_authority_source!("struct VerifiedAdmissionAuthorityReplay {"; "../provisioning.rs", "../enrollment.rs", "../session_anchor.rs", "../promotion_ledger.rs", "../host_promotion.rs", "../runner_ledger.rs", "../admission_stream.rs", "../verified_runner_carrier_ref.rs", "../verified_admission_record_ref.rs", "../verified_pre_marker_authority.rs", "../verified_bounded_vectors.rs", "../bootstrap_accumulator.rs", "../verified_bootstrap_epoch.rs", "../active_marker.rs", "../manifest_members.rs", "../verified_acceptance_artifacts.rs", "../trust_roster.rs", "../volume_heads.rs", "../ead.rs", "../status_carriers.rs", "../runtime_observations.rs", "../branch_witness.rs", "../session_hello.rs", "../projected_authority_anchors.rs", "../receiver_store.rs", "../clock.rs", "../journals.rs", "../filesystem.rs", "../recovery.rs", "../lifecycle_records.rs", "../lifecycle/receiver.rs", "../lifecycle/runner_events.rs", "../lifecycle/transitions.rs", "../lifecycle/current.rs", "../lifecycle_evidence.rs", "../lifecycle/bun_authority.rs");
    assert_eq!(
        production_source
            .matches("struct VerifiedAdmissionAuthorityReplay {")
            .count(),
        1,
        "verified admission replay must have one declaration"
    );
    assert_eq!(
        production_source
            .matches("Ok(VerifiedAdmissionAuthorityReplay {")
            .count(),
        1,
        "verified admission replay must have one constructor"
    );
    let declaration_prefix = production_source
        .split_once("struct VerifiedAdmissionAuthorityReplay {")
        .expect("verified admission replay declaration")
        .0;
    assert!(
        !declaration_prefix.ends_with("#[derive(Clone)]\n"),
        "verified admission replay must remain non-Clone"
    );
    assert_eq!(
        production_source
            .matches("fn verify_admission_authority_stream(")
            .count(),
        1,
        "production exposes exactly one pinned-path verifier"
    );
    assert_eq!(
        ADMISSION_AUTHORITY_STREAM_PATH,
        "/var/lib/cortexkit-chaos/admission-authority.v2.jsonl"
    );
}

fn admission_record_pointer(record: &Value) -> AdmissionRecordPointerV2 {
    AdmissionRecordPointerV2 {
        record_sha256: test_sha256(
            record["recordSha256"]
                .as_str()
                .expect("admission record digest"),
        ),
        receipt: record["receipt"].clone(),
        head: record["resultingHead"].clone(),
        position: record["receipt"]["position"].clone(),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AdmissionRecordResolverTestVerdict {
    Resolved,
    Rejected(AdmissionRecordResolutionRejectionCode),
}

fn admission_record_resolver_test_verdict(
    pointer: &AdmissionRecordPointerV2,
    replay: &VerifiedAdmissionAuthorityReplay,
) -> AdmissionRecordResolverTestVerdict {
    match resolve_admission_record(pointer, replay) {
        Ok(_) => AdmissionRecordResolverTestVerdict::Resolved,
        Err(error) => AdmissionRecordResolverTestVerdict::Rejected(error.code),
    }
}

fn assert_admission_record_resolution_rejection(
    pointer: &AdmissionRecordPointerV2,
    replay: &VerifiedAdmissionAuthorityReplay,
    expected: AdmissionRecordResolutionRejectionCode,
) {
    assert_eq!(
        admission_record_resolver_test_verdict(pointer, replay),
        AdmissionRecordResolverTestVerdict::Rejected(expected)
    );
}

fn verified_admission_record_test_replay(
    fixture: &AdmissionAuthorityTestFixture,
) -> VerifiedAdmissionAuthorityReplay {
    let file = open_admission_authority_test_descriptor(&fixture.path)
        .expect("open admission-record resolver fixture");
    verify_opened_admission_authority_stream(
        file,
        fixture.uid,
        fixture.gid,
        &fixture.records,
        &fixture.observed_head,
    )
    .expect("verified admission-authority replay")
}

#[test]
fn admission_record_resolver_positive_vector_recomputes_exact_record_bytes() {
    let fixture = admission_authority_test_fixture(
        "admission-record-resolver-positive",
        &[admission_authority_test_fence("Genesis", 1, 1, 0)],
    );
    let replay = verified_admission_record_test_replay(&fixture);
    let pointer = admission_record_pointer(&fixture.records[0]);
    assert_eq!(
        admission_record_resolver_test_verdict(&pointer, &replay),
        AdmissionRecordResolverTestVerdict::Resolved
    );

    let resolved: VerifiedAdmissionRecordRefV2 =
        resolve_admission_record(&pointer, &replay).expect("resolved admission record");
    assert_eq!(resolved.record_bytes(), canonical(&fixture.records[0]));
    assert_eq!(
        hex::encode(resolved.record_sha256().0),
        fixture.records[0]["recordSha256"]
            .as_str()
            .expect("admission record digest")
    );
    assert_eq!(resolved.receipt(), &pointer.receipt);
    assert_eq!(resolved.head(), &pointer.head);
    assert_eq!(resolved.position(), &pointer.position);
    assert_eq!(
        <AdmissionAuthorityRecordV2 as CanonicalSchemaBinding>::SCHEMA_ID,
        "chaos.admission-authority-record/v2"
    );
    assert_eq!(
        <CanonicalJsonV2 as CanonicalEncodingBinding>::ENCODING,
        "CanonicalJson"
    );
}

#[test]
fn admission_record_resolution_rejection_code_emitter_audit_reports_six_emitters() {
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
        ALL_CODES.len(),
        "admission-record rejection count drifted"
    );
    for code in ALL_CODES {
        let code_name = format!("{code:?}");
        assert!(
            declared.contains(code_name.as_str()),
            "emitter audit omits {code:?}"
        );
        let emitter = format!("AdmissionRecordResolutionRejectionCode::{code:?}");
        assert_eq!(
            production_source.matches(&emitter).count(),
            1,
            "declared admission-record rejection {code:?} must have one production emitter"
        );
    }
}
