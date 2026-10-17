
fn host_promotion_ledger_acquisition_test_file(
    label: &str,
    kind: LongLivedRecipeKind,
    record_count: usize,
) -> (TempStore, PathBuf, Vec<Vec<u8>>, Value) {
    let (root_guard, root, _) = prepared_store(label);
    let path = root.join(kind.ledger_id());
    File::create(&path).expect("create host-promotion ledger");
    let mut recipes = Vec::new();
    let mut stream = Vec::new();
    for sequence in 1..=record_count {
        let recipe = json!({
            "kind": kind.kind(),
            "sequence": sequence,
        });
        let bytes = canonical(&recipe);
        stream.extend_from_slice(&bytes);
        stream.push(b'\n');
        recipes.push(bytes);
    }
    std::fs::write(&path, stream).expect("write host-promotion ledger stream");
    (root_guard, path, recipes, Value::from(record_count))
}

fn host_promotion_ledger_acquisition_code<T>(
    result: &Result<T, HostPromotionLedgerAcquisitionRejection>,
) -> Option<HostPromotionLedgerAcquisitionRejectionCode> {
    result.as_ref().err().map(|error| error.code)
}

fn valid_host_promotion_ledger_metadata() -> HostPromotionLedgerMetadata {
    HostPromotionLedgerMetadata {
        device: 1,
        inode: 2,
        node_type: REGULAR_FILE_TYPE,
        uid: 0,
        gid: 0,
        mode: 0o600,
        nlink: 1,
        size: 100,
        modified_seconds: 3,
        modified_nanoseconds: 4,
        changed_seconds: 5,
        changed_nanoseconds: 6,
    }
}

#[test]
fn promotion_ledger_acquisition_reads_complete_history_and_current_head_once() {
    let (_root, path, expected_recipes, expected_sequence) =
        host_promotion_ledger_acquisition_test_file(
            "promotion-acquisition-positive",
            LongLivedRecipeKind::Machine,
            2,
        );
    let file = open_host_promotion_ledger_test_descriptor(&path).expect("open test ledger");
    let replay = read_opened_host_promotion_ledger_once(file, LongLivedRecipeKind::Machine)
        .expect("read host-promotion ledger history");
    assert_eq!(replay.kind, LongLivedRecipeKind::Machine);
    assert_eq!(replay.record_bytes.len(), expected_recipes.len());
    assert_eq!(
        replay.observed_current_head.get("sequence"),
        Some(&expected_sequence)
    );
    for (record_bytes, recipe_bytes) in replay.record_bytes.iter().zip(expected_recipes) {
        let record: Value = serde_json::from_slice(record_bytes).expect("reconstructed record");
        let decoded_recipe = BASE64
            .decode(
                record["recipe"]["bytesBase64"]
                    .as_str()
                    .expect("recipe base64"),
            )
            .expect("decode reconstructed recipe");
        assert_eq!(decoded_recipe, recipe_bytes);
    }
}

#[test]
fn promotion_ledger_acquisition_rejects_missing_file() {
    let (_root, path, _, _) = host_promotion_ledger_acquisition_test_file(
        "promotion-acquisition-missing",
        LongLivedRecipeKind::Machine,
        1,
    );
    std::fs::remove_file(&path).expect("remove test ledger");
    let result = open_host_promotion_ledger_test_descriptor(&path);
    assert_eq!(
        host_promotion_ledger_acquisition_code(&result),
        Some(HostPromotionLedgerAcquisitionRejectionCode::OpenFailed)
    );
}

#[test]
fn promotion_ledger_acquisition_rejects_descriptor_not_read_only() {
    let (_root, path, _, _) = host_promotion_ledger_acquisition_test_file(
        "promotion-acquisition-descriptor-flags",
        LongLivedRecipeKind::Machine,
        1,
    );
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("open writable test ledger descriptor");
    let result = read_opened_host_promotion_ledger_once(file, LongLivedRecipeKind::Machine);
    assert_eq!(
        host_promotion_ledger_acquisition_code(&result),
        Some(HostPromotionLedgerAcquisitionRejectionCode::DescriptorInvalid)
    );
}

#[test]
fn promotion_ledger_acquisition_rejects_non_regular_file() {
    let (_root, root, _) = prepared_store("promotion-acquisition-directory");
    let file = open_host_promotion_ledger_test_descriptor(&root).expect("open test directory");
    let result = read_opened_host_promotion_ledger_once(file, LongLivedRecipeKind::Machine);
    assert_eq!(
        host_promotion_ledger_acquisition_code(&result),
        Some(HostPromotionLedgerAcquisitionRejectionCode::RegularFileRequired)
    );
}

#[test]
fn promotion_ledger_acquisition_rejects_metadata_drift_across_read() {
    let before = valid_host_promotion_ledger_metadata();
    let mut after = before.clone();
    after.changed_nanoseconds += 1;
    let result = assert_host_promotion_ledger_snapshot_complete(
        &before,
        &after,
        before.size as usize,
        before.size,
    );
    assert_eq!(
        host_promotion_ledger_acquisition_code(&result),
        Some(HostPromotionLedgerAcquisitionRejectionCode::MetadataChanged)
    );
}

#[test]
fn promotion_ledger_acquisition_rejects_byte_count_different_from_eof() {
    let metadata = valid_host_promotion_ledger_metadata();
    let result = assert_host_promotion_ledger_snapshot_complete(
        &metadata,
        &metadata,
        metadata.size as usize - 1,
        metadata.size,
    );
    assert_eq!(
        host_promotion_ledger_acquisition_code(&result),
        Some(HostPromotionLedgerAcquisitionRejectionCode::ByteCountEofMismatch)
    );
}

#[test]
fn promotion_ledger_acquisition_rejects_empty_ledger() {
    let (_root, path, _, _) = host_promotion_ledger_acquisition_test_file(
        "promotion-acquisition-empty",
        LongLivedRecipeKind::Machine,
        0,
    );
    let file = open_host_promotion_ledger_test_descriptor(&path).expect("open test ledger");
    let result = read_opened_host_promotion_ledger_once(file, LongLivedRecipeKind::Machine);
    assert_eq!(
        host_promotion_ledger_acquisition_code(&result),
        Some(HostPromotionLedgerAcquisitionRejectionCode::EmptyLedger)
    );
}

#[test]
fn promotion_ledger_acquisition_rejects_malformed_jsonl_line() {
    let (_root, path, _, _) = host_promotion_ledger_acquisition_test_file(
        "promotion-acquisition-malformed",
        LongLivedRecipeKind::Machine,
        1,
    );
    std::fs::write(&path, b"not-json\n").expect("write malformed ledger line");
    let file = open_host_promotion_ledger_test_descriptor(&path).expect("open test ledger");
    let result = read_opened_host_promotion_ledger_once(file, LongLivedRecipeKind::Machine);
    assert_eq!(
        host_promotion_ledger_acquisition_code(&result),
        Some(HostPromotionLedgerAcquisitionRejectionCode::MalformedJsonlLine)
    );
}

#[test]
fn promotion_ledger_acquisition_rejects_wrong_kind_for_fixed_path() {
    let (_root, path, _, _) = host_promotion_ledger_acquisition_test_file(
        "promotion-acquisition-kind",
        LongLivedRecipeKind::Runner,
        1,
    );
    let file = open_host_promotion_ledger_test_descriptor(&path).expect("open test ledger");
    let result = read_opened_host_promotion_ledger_once(file, LongLivedRecipeKind::Machine);
    assert_eq!(
        host_promotion_ledger_acquisition_code(&result),
        Some(HostPromotionLedgerAcquisitionRejectionCode::KindPathMismatch)
    );
}

#[test]
fn promotion_ledger_acquisition_reconstructs_opened_file_identity_receipts() {
    let (_root, path, _, _) = host_promotion_ledger_acquisition_test_file(
        "promotion-acquisition-identity",
        LongLivedRecipeKind::Machine,
        1,
    );
    let file = open_host_promotion_ledger_test_descriptor(&path).expect("open test ledger");
    let expected_identity = HostPromotionLedgerMetadata::from_file(&file)
        .expect("test ledger metadata")
        .stable_identity();
    let replay = read_opened_host_promotion_ledger_once(file, LongLivedRecipeKind::Machine)
        .expect("read host-promotion ledger history");
    let record: Value =
        serde_json::from_slice(&replay.record_bytes[0]).expect("reconstructed record");
    assert_eq!(
        record.pointer("/receipt/fileIdentity"),
        Some(&expected_identity)
    );
}

#[test]
fn promotion_ledger_acquisition_root_reader_has_no_path_input_and_fixed_order() {
    let production_source = audited_authority_source!("fn read_host_promotion_ledger_replays_before_bootstrap()"; "../promotion_ledger.rs");
    let reader = production_source
        .split_once("fn read_host_promotion_ledger_replays_before_bootstrap()")
        .and_then(|(_, suffix)| suffix.split_once("\n}"))
        .expect("fixed-path replay reader has a stable boundary")
        .0;
    assert!(reader.starts_with(
        "\n-> Result<[HostPromotionLedgerReplay; 3], HostPromotionLedgerAcquisitionRejection>"
    ));
    let machine = reader
        .find("read_one_host_promotion_ledger_replay(LongLivedRecipeKind::Machine)")
        .expect("Machine acquisition");
    let runner = reader
        .find("read_one_host_promotion_ledger_replay(LongLivedRecipeKind::Runner)")
        .expect("Runner acquisition");
    let host_witness = reader
        .find("read_one_host_promotion_ledger_replay(LongLivedRecipeKind::HostWitness)")
        .expect("HostWitness acquisition");
    assert!(machine < runner && runner < host_witness);
    assert!(!reader.contains("Path"));
}

#[test]
fn promotion_ledger_acquisition_rejection_code_emitter_audit_reports_nine_emitters() {
    const ALL_CODES: [HostPromotionLedgerAcquisitionRejectionCode; 9] = [
        HostPromotionLedgerAcquisitionRejectionCode::OpenFailed,
        HostPromotionLedgerAcquisitionRejectionCode::DescriptorInvalid,
        HostPromotionLedgerAcquisitionRejectionCode::RegularFileRequired,
        HostPromotionLedgerAcquisitionRejectionCode::MetadataChanged,
        HostPromotionLedgerAcquisitionRejectionCode::ByteCountEofMismatch,
        HostPromotionLedgerAcquisitionRejectionCode::DescriptorEofSizeMismatch,
        HostPromotionLedgerAcquisitionRejectionCode::EmptyLedger,
        HostPromotionLedgerAcquisitionRejectionCode::MalformedJsonlLine,
        HostPromotionLedgerAcquisitionRejectionCode::KindPathMismatch,
    ];
    let production_source = audited_authority_source!("fn read_host_promotion_ledger_replays_before_bootstrap()"; "../promotion_ledger.rs");
    let declaration = production_source
        .split_once("enum HostPromotionLedgerAcquisitionRejectionCode {")
        .and_then(|(_, remainder)| remainder.split_once("}\n\n#[derive(Debug)]"))
        .expect("acquisition rejection declaration has a stable boundary")
        .0;
    let declared = declaration
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.trim_end_matches(','))
        .collect::<BTreeSet<_>>();
    assert_eq!(declared.len(), 9, "declared acquisition code count drifted");
    for code in ALL_CODES {
        let code_name = format!("{code:?}");
        assert!(
            declared.contains(code_name.as_str()),
            "emitter audit omits {code:?}"
        );
        let emitter = format!("HostPromotionLedgerAcquisitionRejectionCode::{code:?}");
        assert!(
            production_source.matches(&emitter).count() >= 1,
            "declared acquisition rejection {code:?} has no production emitter"
        );
    }
}

#[derive(Clone)]
struct HostPromotionLedgerTestFixture {
    anchor_seed: u8,
    authority: Value,
    replays: [HostPromotionLedgerReplay; 3],
    runner_key: EnrollmentRecipeTestSubjectKey,
    host_witness_key: EnrollmentRecipeTestSubjectKey,
}

fn host_promotion_ledger_test_recipe(
    fixture: &EnrollmentRecipeTestFixture,
    kind: LongLivedRecipeKind,
    sequence: u64,
    prior_receipt: Option<&Value>,
    prior_head: &Value,
) -> Value {
    let mut recipe = match kind {
        LongLivedRecipeKind::Machine => fixture.machine_recipe.clone(),
        LongLivedRecipeKind::Runner => fixture.runner_recipe.clone(),
        LongLivedRecipeKind::HostWitness => fixture.host_witness_recipe.clone(),
    };
    recipe["enrollmentEpoch"] = Value::from(sequence);
    recipe["enrollmentId"] = Value::String(
        format!("{:02x}", kind.binding_index() as u64 * 16 + sequence).repeat(32),
    );
    recipe["observedPriorLedgerReceipt"] = prior_receipt.cloned().unwrap_or(Value::Null);
    recipe["observedPriorLedgerHead"] = prior_head.clone();
    match kind {
        LongLivedRecipeKind::Machine => {
            enrollment_recipe_test_sign_machine(&mut recipe, &fixture.provisioner);
        }
        LongLivedRecipeKind::Runner => {
            let challenge = [0x30_u8.wrapping_add(sequence as u8); 32];
            recipe["subjectPopChallengeBase64"] = Value::String(BASE64.encode(challenge));
            enrollment_recipe_test_sign_subject(
                &mut recipe,
                kind,
                &fixture.runner_key,
                &fixture.provisioner,
                0,
                true,
            );
        }
        LongLivedRecipeKind::HostWitness => {
            let challenge = [0x70_u8.wrapping_add(sequence as u8); 32];
            recipe["subjectPopChallengeBase64"] = Value::String(BASE64.encode(challenge));
            enrollment_recipe_test_sign_subject(
                &mut recipe,
                kind,
                &fixture.host_witness_key,
                &fixture.provisioner,
                0,
                true,
            );
        }
    }
    recipe
}

fn host_promotion_ledger_test_head(
    kind: LongLivedRecipeKind,
    binding: &Value,
    receipt: &Value,
) -> Value {
    json!({
        "ledgerId": kind.ledger_id(),
        "fileIdentitySha256": binding["fileIdentitySha256"],
        "sequence": receipt["sequence"],
        "endOffset": receipt["endOffset"],
        "headSha256": receipt["headSha256"],
    })
}

fn host_promotion_ledger_test_root(
    kind: LongLivedRecipeKind,
    record: &Value,
    anchor_digest: &str,
) -> Value {
    json!({
        "kind": kind.kind(),
        "currentRecordSha256": record["recordSha256"],
        "receipt": record["receipt"],
        "head": record["resultingHead"],
        "provisioningAnchorSha256": anchor_digest,
    })
}

fn host_promotion_ledger_test_record(
    fixture: &EnrollmentRecipeTestFixture,
    anchor: &Value,
    kind: LongLivedRecipeKind,
    sequence: u64,
    prior_receipt: Option<&Value>,
    prior_head: &Value,
) -> Value {
    let binding = &anchor["ledgerBindings"][kind.binding_index()];
    let recipe =
        host_promotion_ledger_test_recipe(fixture, kind, sequence, prior_receipt, prior_head);
    let recipe_bytes = canonical(&recipe);
    let start_offset = prior_head["endOffset"].as_u64().expect("prior end offset");
    let framed_length = u64::try_from(recipe_bytes.len() + 1).expect("recipe framed length");
    let end_offset = start_offset + framed_length;
    let mut framed_bytes = recipe_bytes.clone();
    framed_bytes.push(b'\n');
    let mut receipt = json!({
        "schemaVersion": "chaos.host-promotion-ledger-receipt/v2",
        "ledgerId": kind.ledger_id(),
        "fileIdentity": binding["fileIdentity"],
        "fileObservationBefore": {
            "stableIdentity": binding["fileIdentity"],
            "size": start_offset.to_string(),
        },
        "fileObservationAfter": {
            "stableIdentity": binding["fileIdentity"],
            "size": end_offset.to_string(),
        },
        "sequence": sequence,
        "startOffset": start_offset,
        "endOffset": end_offset,
        "framedLength": framed_length,
        "previousHeadSha256": prior_head["headSha256"],
        "payloadSha256": digest(&recipe_bytes),
        "frameSha256": digest(&framed_bytes),
        "headSha256": ZERO_SHA256,
    });
    let mut receipt_preimage = receipt.as_object().expect("receipt").clone();
    receipt_preimage.remove("headSha256");
    receipt["headSha256"] = Value::String(
        domain_digest(
            HOST_PROMOTION_LEDGER_HEAD_DIGEST_DOMAIN,
            &Value::Object(receipt_preimage),
        )
        .expect("receipt head digest"),
    );
    let resulting_head = host_promotion_ledger_test_head(kind, binding, &receipt);
    let mut record = json!({
        "schemaVersion": kind.carrier_schema_version(),
        "recordKind": kind.kind(),
        "tag": "LongLivedEnrollmentRecord",
        "recipe": enrollment_recipe_test_wrapper(kind.schema_version(), &recipe_bytes),
        "receipt": receipt,
        "resultingHead": resulting_head,
        "recordSha256": ZERO_SHA256,
    });
    let mut record_preimage = record.as_object().expect("record").clone();
    record_preimage.remove("recordSha256");
    record["recordSha256"] = Value::String(
        domain_digest(
            HOST_PROMOTION_ENROLLMENT_RECORD_DIGEST_DOMAIN,
            &Value::Object(record_preimage),
        )
        .expect("record digest"),
    );
    record
}

fn host_promotion_ledger_test_chain(
    fixture: &EnrollmentRecipeTestFixture,
    anchor: &Value,
    kind: LongLivedRecipeKind,
    record_count: usize,
) -> (Vec<Value>, Value) {
    let binding = &anchor["ledgerBindings"][kind.binding_index()];
    let mut prior_head = json!({
        "ledgerId": kind.ledger_id(),
        "fileIdentitySha256": binding["fileIdentitySha256"],
        "sequence": 0,
        "endOffset": 0,
        "headSha256": ZERO_SHA256,
    });
    let mut records = Vec::with_capacity(record_count);
    for sequence in 1..=record_count {
        let record = host_promotion_ledger_test_record(
            fixture,
            anchor,
            kind,
            u64::try_from(sequence).expect("test sequence"),
            records.last().map(|record: &Value| &record["receipt"]),
            &prior_head,
        );
        prior_head = record["resultingHead"].clone();
        records.push(record);
    }
    (records, prior_head)
}

/// The signature domain a witness in `kind`'s slot signs under, written out from the design's
/// signature-domain registry rather than read from the production constants.
fn host_promotion_test_witness_domain(kind: LongLivedRecipeKind) -> &'static str {
    match kind {
        LongLivedRecipeKind::Runner => "cortexkit-chaos-host-promotion-runner-witness/v2",
        LongLivedRecipeKind::HostWitness => "cortexkit-chaos-host-promotion-host-witness/v2",
        LongLivedRecipeKind::Machine => unreachable!("Machine fills no witness slot"),
    }
}

/// Recomputes `witness`'s hostPromotionWitnessSha256 over every field except that digest and
/// the signature, then signs every field except the signature with `key`, stating `role`, under
/// `domain`. The digest and preimage follow the design's registry independently of the
/// production verifier.
fn host_promotion_test_sign_witness(
    witness: &mut Value,
    key: &EnrollmentRecipeTestSubjectKey,
    role: &str,
    domain: &str,
) {
    let mut digest_fields = witness.as_object().expect("test witness object").clone();
    digest_fields.remove("hostPromotionWitnessSha256");
    digest_fields.remove("signature");
    witness["hostPromotionWitnessSha256"] = Value::String(
        domain_digest(
            "cortexkit-chaos-host-promotion-witness-digest/v2",
            &Value::Object(digest_fields),
        )
        .expect("test witness digest"),
    );
    host_promotion_test_sign_witness_keeping_digest(witness, key, role, domain);
}

/// Signs every field of `witness` except the signature, leaving its stated
/// hostPromotionWitnessSha256 as it is.
fn host_promotion_test_sign_witness_keeping_digest(
    witness: &mut Value,
    key: &EnrollmentRecipeTestSubjectKey,
    role: &str,
    domain: &str,
) {
    let mut signed_fields = witness.as_object().expect("test witness object").clone();
    signed_fields.remove("signature");
    let bytes = canonical(&Value::Object(signed_fields));
    let mut preimage = domain.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
    preimage.extend_from_slice(&bytes);
    witness["signature"] = key.signature_value(role, &preimage, 0);
}

/// Builds a complete, schema-valid HostPromotionWitnessV2 from the schema sample: the subject
/// and key are the ones `current_record`'s recipe enrolled, the enrollment records and roots
/// are the current ones, and the anchor digest and validity are given. The intent and lease
/// digests keep the sample's placeholders until an authority fixture binds its own intent and
/// lease. The witness digest and signature are then computed with `key`.
#[allow(clippy::too_many_arguments)]
fn host_promotion_ledger_test_witness(
    kind: LongLivedRecipeKind,
    key: &EnrollmentRecipeTestSubjectKey,
    current_record: &Value,
    current_root: &Value,
    machine_record: &Value,
    machine_root: &Value,
    anchor_digest: &str,
    validity: &Value,
) -> Value {
    let recipe: Value = BASE64
        .decode(
            current_record["recipe"]["bytesBase64"]
                .as_str()
                .expect("current record recipe bytes"),
        )
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .expect("current record recipe");
    let mut witness: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/chaos-wire/bootstrap-v2-schema/host-promotion-witness.v2.valid.json"
    )))
    .expect("host promotion witness sample");
    witness["witnessRole"] = json!(kind.kind());
    witness["subject"] = recipe["subject"].clone();
    witness["key"] = recipe["subjectKey"].clone();
    witness["longLivedEnrollment"] = enrollment_recipe_test_wrapper(
        kind.carrier_schema_version(),
        &canonical(current_record),
    );
    witness["longLivedEnrollmentRoot"] = current_root.clone();
    witness["machineEnrollment"] = enrollment_recipe_test_wrapper(
        LongLivedRecipeKind::Machine.carrier_schema_version(),
        &canonical(machine_record),
    );
    witness["machineEnrollmentRoot"] = machine_root.clone();
    witness["provisioningAnchorSha256"] = json!(anchor_digest);
    witness["validity"] = validity.clone();
    host_promotion_test_sign_witness(
        &mut witness,
        key,
        kind.kind(),
        host_promotion_test_witness_domain(kind),
    );
    enrollment_recipe_test_wrapper("chaos.host-promotion-witness/v2", &canonical(&witness))
}

fn host_promotion_test_witness_field(kind: LongLivedRecipeKind) -> &'static str {
    match kind {
        LongLivedRecipeKind::Runner => "runnerWitness",
        LongLivedRecipeKind::HostWitness => "hostWitness",
        LongLivedRecipeKind::Machine => unreachable!("Machine fills no witness slot"),
    }
}

impl HostPromotionLedgerTestFixture {
    fn new(record_count: usize) -> Self {
        Self::new_with_subject_keys(
            record_count,
            EnrollmentRecipeTestSubjectKey::ed25519(72),
            EnrollmentRecipeTestSubjectKey::ed25519(73),
        )
    }

    fn new_with_subject_keys(
        record_count: usize,
        runner_key: EnrollmentRecipeTestSubjectKey,
        host_witness_key: EnrollmentRecipeTestSubjectKey,
    ) -> Self {
        let recipe_fixture =
            EnrollmentRecipeTestFixture::new(runner_key.clone(), host_witness_key.clone());
        let anchor_seed = recipe_fixture.anchor_seed;
        let anchor = provisioning_anchor_test_value(anchor_seed);
        let mut chain_values = Vec::with_capacity(3);
        let mut observed_heads = Vec::with_capacity(3);
        for kind in [
            LongLivedRecipeKind::Machine,
            LongLivedRecipeKind::Runner,
            LongLivedRecipeKind::HostWitness,
        ] {
            let (records, observed_head) =
                host_promotion_ledger_test_chain(&recipe_fixture, &anchor, kind, record_count);
            chain_values.push(records);
            observed_heads.push(observed_head);
        }
        let anchor_digest = anchor["hostPromotionProvisioningAnchorSha256"]
            .as_str()
            .expect("anchor digest");
        let current_records = chain_values
            .iter()
            .map(|records| records.last().expect("current record").clone())
            .collect::<Vec<_>>();
        let roots = [
            host_promotion_ledger_test_root(
                LongLivedRecipeKind::Machine,
                &current_records[0],
                anchor_digest,
            ),
            host_promotion_ledger_test_root(
                LongLivedRecipeKind::Runner,
                &current_records[1],
                anchor_digest,
            ),
            host_promotion_ledger_test_root(
                LongLivedRecipeKind::HostWitness,
                &current_records[2],
                anchor_digest,
            ),
        ];
        let anchor_bytes = canonical(&anchor);
        let mut authority = provisioning_anchor_test_authority(&anchor_bytes);
        authority["machineEnrollment"] = enrollment_recipe_test_wrapper(
            LongLivedRecipeKind::Machine.carrier_schema_version(),
            &canonical(&current_records[0]),
        );
        authority["machineEnrollmentRoot"] = roots[0].clone();
        authority["validity"] = json!({
            "notBeforeBoottime": "10",
            "expiresAtBoottime": "20",
        });
        authority["runnerWitness"] = host_promotion_ledger_test_witness(
            LongLivedRecipeKind::Runner,
            &runner_key,
            &current_records[1],
            &roots[1],
            &current_records[0],
            &roots[0],
            anchor_digest,
            &authority["validity"],
        );
        authority["hostWitness"] = host_promotion_ledger_test_witness(
            LongLivedRecipeKind::HostWitness,
            &host_witness_key,
            &current_records[2],
            &roots[2],
            &current_records[0],
            &roots[0],
            anchor_digest,
            &authority["validity"],
        );
        let replays = [
            HostPromotionLedgerReplay {
                kind: LongLivedRecipeKind::Machine,
                record_bytes: chain_values.remove(0).iter().map(canonical).collect(),
                observed_current_head: observed_heads.remove(0),
            },
            HostPromotionLedgerReplay {
                kind: LongLivedRecipeKind::Runner,
                record_bytes: chain_values.remove(0).iter().map(canonical).collect(),
                observed_current_head: observed_heads.remove(0),
            },
            HostPromotionLedgerReplay {
                kind: LongLivedRecipeKind::HostWitness,
                record_bytes: chain_values.remove(0).iter().map(canonical).collect(),
                observed_current_head: observed_heads.remove(0),
            },
        ];
        Self {
            anchor_seed,
            authority,
            replays,
            runner_key,
            host_witness_key,
        }
    }

    fn replay_record(&self, chain: usize, record: usize) -> Value {
        serde_json::from_slice(&self.replays[chain].record_bytes[record])
            .expect("ledger test record")
    }

    fn set_replay_record(&mut self, chain: usize, record: usize, value: Value) {
        self.replays[chain].record_bytes[record] = canonical(&value);
    }

    fn mutate_replay_record(
        &mut self,
        chain: usize,
        record: usize,
        mutate: impl FnOnce(&mut Value),
    ) {
        let mut value = self.replay_record(chain, record);
        mutate(&mut value);
        self.set_replay_record(chain, record, value);
    }

    fn mutate_replay_recipe(
        &mut self,
        chain: usize,
        record: usize,
        mutate: impl FnOnce(&mut Value),
    ) {
        self.mutate_replay_record(chain, record, |value| {
            let wrapper = &mut value["recipe"];
            let bytes = BASE64
                .decode(wrapper["bytesBase64"].as_str().expect("recipe base64"))
                .expect("recipe bytes");
            let mut recipe: Value = serde_json::from_slice(&bytes).expect("recipe");
            mutate(&mut recipe);
            *wrapper = enrollment_recipe_test_wrapper(
                LongLivedRecipeKind::Machine.schema_version(),
                &canonical(&recipe),
            );
        });
    }

    fn witness_value(&self, field_name: &str) -> Value {
        let bytes = BASE64
            .decode(
                self.authority[field_name]["bytesBase64"]
                    .as_str()
                    .expect("witness base64"),
            )
            .expect("witness bytes");
        serde_json::from_slice(&bytes).expect("witness")
    }

    fn set_witness_value(&mut self, field_name: &str, witness: &Value) {
        self.authority[field_name] = enrollment_recipe_test_wrapper(
            "chaos.host-promotion-witness/v2",
            &canonical(witness),
        );
    }

    /// Applies `edit` to the witness in `kind`'s slot, then recomputes its digest and signs it
    /// with `key`, stating `role`, under `domain`. A vector passes another role's key, role, or
    /// domain here to differ from the positive control in exactly that.
    fn sign_witness_with(
        &mut self,
        kind: LongLivedRecipeKind,
        key: &EnrollmentRecipeTestSubjectKey,
        role: &str,
        domain: &str,
        edit: &dyn Fn(&mut Value),
    ) {
        let field_name = host_promotion_test_witness_field(kind);
        let mut witness = self.witness_value(field_name);
        edit(&mut witness);
        host_promotion_test_sign_witness(&mut witness, key, role, domain);
        self.set_witness_value(field_name, &witness);
    }

    /// Applies `edit` to the witness in `kind`'s slot, then recomputes its digest and signs it
    /// with that slot's own key, role, and domain.
    fn resign_witness(&mut self, kind: LongLivedRecipeKind, edit: &dyn Fn(&mut Value)) {
        let key = match kind {
            LongLivedRecipeKind::Runner => self.runner_key.clone(),
            LongLivedRecipeKind::HostWitness => self.host_witness_key.clone(),
            LongLivedRecipeKind::Machine => unreachable!("Machine fills no witness slot"),
        };
        self.sign_witness_with(
            kind,
            &key,
            kind.kind(),
            host_promotion_test_witness_domain(kind),
            edit,
        );
    }

    fn current_root(&self, chain: usize) -> Value {
        match chain {
            0 => self.authority["machineEnrollmentRoot"].clone(),
            1 => self.witness_value("runnerWitness")["longLivedEnrollmentRoot"].clone(),
            2 => self.witness_value("hostWitness")["longLivedEnrollmentRoot"].clone(),
            _ => unreachable!("three ledger chains"),
        }
    }

    fn set_current_root(&mut self, chain: usize, root: Value) {
        match chain {
            0 => self.authority["machineEnrollmentRoot"] = root,
            1 | 2 => {
                let field_name = if chain == 1 {
                    "runnerWitness"
                } else {
                    "hostWitness"
                };
                let mut witness = self.witness_value(field_name);
                witness["longLivedEnrollmentRoot"] = root;
                self.set_witness_value(field_name, &witness);
            }
            _ => unreachable!("three ledger chains"),
        }
    }

    fn verdict(&self) -> HostPromotionLedgerVerdict {
        let local_anchor = provisioning_anchor_test_local(self.anchor_seed);
        let authority_bytes = canonical(&self.authority);
        let root = match verify_provisioning_anchor_convergence(local_anchor, &authority_bytes)
        {
            Ok(root) => root,
            Err(_) => {
                return HostPromotionLedgerVerdict::Rejected(
                    HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
                );
            }
        };
        match verify_host_promotion_enrollment_ledgers(root, &self.replays) {
            Ok(_) => HostPromotionLedgerVerdict::Accepted,
            Err(error) => HostPromotionLedgerVerdict::Rejected(error.code),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HostPromotionLedgerVerdict {
    Accepted,
    Rejected(HostPromotionLedgerRejectionCode),
}

#[derive(Clone, Copy)]
enum HostPromotionLedgerTestMutation {
    KindSelectedLedgerMismatch,
    LedgerFileIdentityMismatch,
    CrossLedgerReplay,
    CrossAnchorReplay,
    RunnerBootstrapLedgerSubstitution,
    EnrollmentRecipeMissing,
    EnrollmentRecipeForged,
    EnrollmentRecipeReordered,
    EnrollmentRecordMissing,
    EnrollmentRecordForged,
    EnrollmentRecordReordered,
    EnrollmentRootMissing,
    EnrollmentRootForged,
    EnrollmentRootReordered,
    EnrollmentReceiptMissing,
    EnrollmentReceiptForged,
    EnrollmentReceiptReordered,
    EnrollmentHeadMissing,
    EnrollmentHeadForged,
    EnrollmentHeadReordered,
    SuccessorGap,
    DuplicateSuccessor,
    OmittedSuccessor,
    StaleNonCurrentRoot,
    NullPriorReceiptAfterGenesis,
    NonNullGenesisReceipt,
    EnrollmentEpochSkipped,
    EnrollmentEpochRegressed,
    ReceiptSequenceSkipped,
    ReceiptSequenceRegressed,
    RecipeCarriesOwnReceiptOrHead,
    RecipeCarriesFutureReceiptOrHead,
    RunnerLedgerDomainSubstitution,
}

fn apply_host_promotion_ledger_test_mutation(
    fixture: &mut HostPromotionLedgerTestFixture,
    mutation: HostPromotionLedgerTestMutation,
) {
    match mutation {
        HostPromotionLedgerTestMutation::KindSelectedLedgerMismatch => {
            fixture.mutate_replay_record(0, 0, |record| {
                record["receipt"]["ledgerId"] =
                    Value::String(LongLivedRecipeKind::Runner.ledger_id().to_owned());
            });
        }
        HostPromotionLedgerTestMutation::LedgerFileIdentityMismatch => {
            fixture.mutate_replay_record(0, 0, |record| {
                record["receipt"]["fileIdentity"]["inode"] = Value::String("999".to_owned());
            });
        }
        HostPromotionLedgerTestMutation::CrossLedgerReplay => {
            fixture.replays[0].kind = LongLivedRecipeKind::Runner;
        }
        HostPromotionLedgerTestMutation::CrossAnchorReplay => {
            fixture.mutate_replay_recipe(0, 0, |recipe| {
                recipe["provisioningAnchorSha256"] = Value::String("e".repeat(64));
            });
        }
        HostPromotionLedgerTestMutation::RunnerBootstrapLedgerSubstitution => {
            fixture.mutate_replay_record(0, 0, |record| {
                record["receipt"]["schemaVersion"] =
                    Value::String("chaos.runner-ledger-receipt/v2".to_owned());
                record["receipt"]["ledgerId"] =
                    Value::String("bootstrap-roster.v2.jsonl".to_owned());
            });
        }
        HostPromotionLedgerTestMutation::EnrollmentRecipeMissing => {
            fixture.mutate_replay_record(0, 0, |record| {
                record["recipe"] = Value::Null;
            });
        }
        HostPromotionLedgerTestMutation::EnrollmentRecipeForged => {
            fixture.mutate_replay_recipe(0, 0, |recipe| {
                recipe["bootId"] = Value::String("forged-boot".to_owned());
            });
        }
        HostPromotionLedgerTestMutation::EnrollmentRecipeReordered => {
            let first = fixture.replay_record(0, 0)["recipe"].clone();
            let second = fixture.replay_record(0, 1)["recipe"].clone();
            fixture.mutate_replay_record(0, 0, |record| record["recipe"] = second);
            fixture.mutate_replay_record(0, 1, |record| record["recipe"] = first);
        }
        HostPromotionLedgerTestMutation::EnrollmentRecordMissing => {
            fixture.replays[0].record_bytes.clear();
        }
        HostPromotionLedgerTestMutation::EnrollmentRecordForged => {
            fixture.mutate_replay_record(0, 0, |record| {
                record["recordSha256"] = Value::String("f".repeat(64));
            });
        }
        HostPromotionLedgerTestMutation::EnrollmentRecordReordered => {
            fixture.replays[0].record_bytes.swap(0, 1);
        }
        HostPromotionLedgerTestMutation::EnrollmentRootMissing => {
            fixture.set_current_root(1, Value::Null);
        }
        HostPromotionLedgerTestMutation::EnrollmentRootForged => {
            let mut root = fixture.current_root(1);
            root["currentRecordSha256"] = Value::String("f".repeat(64));
            fixture.set_current_root(1, root);
        }
        HostPromotionLedgerTestMutation::EnrollmentRootReordered => {
            let runner_root = fixture.current_root(1);
            let host_root = fixture.current_root(2);
            fixture.set_current_root(1, host_root);
            fixture.set_current_root(2, runner_root);
        }
        HostPromotionLedgerTestMutation::EnrollmentReceiptMissing => {
            fixture.mutate_replay_record(0, 0, |record| {
                record["receipt"] = Value::Null;
            });
        }
        HostPromotionLedgerTestMutation::EnrollmentReceiptForged => {
            fixture.mutate_replay_record(0, 0, |record| {
                record["receipt"]["payloadSha256"] = Value::String("f".repeat(64));
            });
        }
        HostPromotionLedgerTestMutation::EnrollmentReceiptReordered => {
            let first = fixture.replay_record(0, 0)["receipt"].clone();
            let second = fixture.replay_record(0, 1)["receipt"].clone();
            fixture.mutate_replay_record(0, 0, |record| record["receipt"] = second);
            fixture.mutate_replay_record(0, 1, |record| record["receipt"] = first);
        }
        HostPromotionLedgerTestMutation::EnrollmentHeadMissing => {
            fixture.mutate_replay_record(0, 0, |record| {
                record["resultingHead"] = Value::Null;
            });
        }
        HostPromotionLedgerTestMutation::EnrollmentHeadForged => {
            fixture.mutate_replay_record(0, 0, |record| {
                record["resultingHead"]["headSha256"] = Value::String("f".repeat(64));
            });
        }
        HostPromotionLedgerTestMutation::EnrollmentHeadReordered => {
            let first = fixture.replay_record(0, 0)["resultingHead"].clone();
            let second = fixture.replay_record(0, 1)["resultingHead"].clone();
            fixture.mutate_replay_record(0, 0, |record| record["resultingHead"] = second);
            fixture.mutate_replay_record(0, 1, |record| record["resultingHead"] = first);
        }
        HostPromotionLedgerTestMutation::SuccessorGap => {
            fixture.mutate_replay_record(0, 1, |record| {
                let start = record["receipt"]["startOffset"].as_u64().expect("start") + 1;
                record["receipt"]["startOffset"] = Value::from(start);
                record["receipt"]["fileObservationBefore"]["size"] =
                    Value::String(start.to_string());
            });
        }
        HostPromotionLedgerTestMutation::DuplicateSuccessor => {
            let duplicate = fixture.replays[0].record_bytes[0].clone();
            fixture.replays[0].record_bytes.insert(1, duplicate);
        }
        HostPromotionLedgerTestMutation::OmittedSuccessor => {
            fixture.replays[0].record_bytes.pop();
        }
        HostPromotionLedgerTestMutation::StaleNonCurrentRoot => {
            let first = fixture.replay_record(1, 0);
            let anchor_digest = fixture.current_root(1)["provisioningAnchorSha256"]
                .as_str()
                .expect("anchor digest")
                .to_owned();
            fixture.set_current_root(
                1,
                host_promotion_ledger_test_root(
                    LongLivedRecipeKind::Runner,
                    &first,
                    &anchor_digest,
                ),
            );
        }
        HostPromotionLedgerTestMutation::NullPriorReceiptAfterGenesis => {
            fixture.mutate_replay_recipe(0, 1, |recipe| {
                recipe["observedPriorLedgerReceipt"] = Value::Null;
            });
        }
        HostPromotionLedgerTestMutation::NonNullGenesisReceipt => {
            let receipt = fixture.replay_record(0, 0)["receipt"].clone();
            fixture.mutate_replay_recipe(0, 0, |recipe| {
                recipe["observedPriorLedgerReceipt"] = receipt;
            });
        }
        HostPromotionLedgerTestMutation::EnrollmentEpochSkipped => {
            fixture.mutate_replay_recipe(0, 1, |recipe| {
                recipe["enrollmentEpoch"] = Value::from(3);
            });
        }
        HostPromotionLedgerTestMutation::EnrollmentEpochRegressed => {
            fixture.mutate_replay_recipe(0, 1, |recipe| {
                recipe["enrollmentEpoch"] = Value::from(1);
            });
        }
        HostPromotionLedgerTestMutation::ReceiptSequenceSkipped => {
            fixture.mutate_replay_record(0, 1, |record| {
                record["receipt"]["sequence"] = Value::from(3);
            });
        }
        HostPromotionLedgerTestMutation::ReceiptSequenceRegressed => {
            fixture.mutate_replay_record(0, 1, |record| {
                record["receipt"]["sequence"] = Value::from(1);
            });
        }
        HostPromotionLedgerTestMutation::RecipeCarriesOwnReceiptOrHead => {
            let receipt = fixture.replay_record(0, 1)["receipt"].clone();
            fixture.mutate_replay_recipe(0, 1, |recipe| {
                recipe["observedPriorLedgerReceipt"] = receipt;
            });
        }
        HostPromotionLedgerTestMutation::RecipeCarriesFutureReceiptOrHead => {
            fixture.mutate_replay_recipe(0, 1, |recipe| {
                recipe["observedPriorLedgerHead"]["sequence"] = Value::from(3);
            });
        }
        HostPromotionLedgerTestMutation::RunnerLedgerDomainSubstitution => {
            fixture.mutate_replay_record(0, 0, |record| {
                let mut preimage = record["receipt"].as_object().expect("receipt").clone();
                preimage.remove("headSha256");
                record["receipt"]["headSha256"] = Value::String(
                    domain_digest(RUNNER_LEDGER_HEAD_DIGEST_DOMAIN, &Value::Object(preimage))
                        .expect("runner receipt domain digest"),
                );
            });
        }
    }
}

fn assert_host_promotion_ledger_rejection(
    mutation: HostPromotionLedgerTestMutation,
    expected: HostPromotionLedgerRejectionCode,
) {
    let mut fixture = HostPromotionLedgerTestFixture::new(2);
    apply_host_promotion_ledger_test_mutation(&mut fixture, mutation);
    assert_eq!(
        fixture.verdict(),
        HostPromotionLedgerVerdict::Rejected(expected)
    );
    match mutation {
        HostPromotionLedgerTestMutation::RecipeCarriesOwnReceiptOrHead => {
            let own_head = fixture.replay_record(0, 1)["resultingHead"].clone();
            let mut head_fixture = HostPromotionLedgerTestFixture::new(2);
            head_fixture.mutate_replay_recipe(0, 1, |recipe| {
                recipe["observedPriorLedgerHead"] = own_head;
            });
            assert_eq!(
                head_fixture.verdict(),
                HostPromotionLedgerVerdict::Rejected(expected)
            );
        }
        HostPromotionLedgerTestMutation::RecipeCarriesFutureReceiptOrHead => {
            let mut future_receipt = fixture.replay_record(0, 1)["receipt"].clone();
            future_receipt["sequence"] = Value::from(3);
            let mut receipt_fixture = HostPromotionLedgerTestFixture::new(2);
            receipt_fixture.mutate_replay_recipe(0, 1, |recipe| {
                recipe["observedPriorLedgerReceipt"] = future_receipt;
            });
            assert_eq!(
                receipt_fixture.verdict(),
                HostPromotionLedgerVerdict::Rejected(expected)
            );
        }
        _ => {}
    }
}

#[test]
fn promotion_ledger_acquisition_reconstruction_matches_consumer_records_for_all_kinds() {
    let fixture = HostPromotionLedgerTestFixture::new(2);
    let anchor_bytes = BASE64
        .decode(
            fixture.authority["provisioningAnchor"]["bytesBase64"]
                .as_str()
                .expect("anchor base64"),
        )
        .expect("anchor bytes");
    let anchor: Value = serde_json::from_slice(&anchor_bytes).expect("anchor value");
    for replay in &fixture.replays {
        let binding = &anchor["ledgerBindings"][replay.kind.binding_index()];
        let file_identity = &binding["fileIdentity"];
        let file_identity_sha256 = binding["fileIdentitySha256"]
            .as_str()
            .expect("file identity digest");
        let mut previous_head = json!({
            "ledgerId": replay.kind.ledger_id(),
            "fileIdentitySha256": file_identity_sha256,
            "sequence": 0,
            "endOffset": 0,
            "headSha256": ZERO_SHA256,
        });
        let mut start_offset = 0_u64;
        for (index, expected_record_bytes) in replay.record_bytes.iter().enumerate() {
            let expected_record: Value =
                serde_json::from_slice(expected_record_bytes).expect("expected record");
            let recipe_bytes = BASE64
                .decode(
                    expected_record["recipe"]["bytesBase64"]
                        .as_str()
                        .expect("recipe base64"),
                )
                .expect("recipe bytes");
            let (record_bytes, resulting_head) = reconstruct_host_promotion_ledger_record(
                replay.kind,
                &recipe_bytes,
                file_identity,
                file_identity_sha256,
                u64::try_from(index + 1).expect("sequence"),
                start_offset,
                &previous_head,
            )
            .expect("reconstruct host-promotion record");
            assert_eq!(record_bytes, *expected_record_bytes);
            assert_eq!(resulting_head, expected_record["resultingHead"]);
            start_offset = resulting_head["endOffset"].as_u64().expect("end offset");
            previous_head = resulting_head;
        }
    }
}

#[test]
fn host_promotion_ledger_positive_genesis_accepts_all_three_kind_selected_chains() {
    assert_eq!(
        HostPromotionLedgerTestFixture::new(1).verdict(),
        HostPromotionLedgerVerdict::Accepted
    );
}

#[test]
fn host_promotion_ledger_positive_multi_record_current_chains_accept() {
    assert_eq!(
        HostPromotionLedgerTestFixture::new(2).verdict(),
        HostPromotionLedgerVerdict::Accepted
    );
}

#[test]
fn promotion_ledger_positional_replay_order_is_enforced_by_consumer() {
    let mut fixture = HostPromotionLedgerTestFixture::new(2);
    fixture.replays.swap(0, 1);
    assert_eq!(
        fixture.verdict(),
        HostPromotionLedgerVerdict::Rejected(
            HostPromotionLedgerRejectionCode::CrossLedgerReplay
        )
    );
}

macro_rules! host_promotion_ledger_rejection_test {
    ($name:ident, $mutation:ident, $code:ident) => {
        #[test]
        fn $name() {
            assert_host_promotion_ledger_rejection(
                HostPromotionLedgerTestMutation::$mutation,
                HostPromotionLedgerRejectionCode::$code,
            );
        }
    };
}

host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_wrong_kind_selected_ledger,
    KindSelectedLedgerMismatch,
    KindSelectedLedgerMismatch
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_wrong_file_identity,
    LedgerFileIdentityMismatch,
    LedgerFileIdentityMismatch
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_cross_ledger_replay,
    CrossLedgerReplay,
    CrossLedgerReplay
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_cross_anchor_replay,
    CrossAnchorReplay,
    CrossAnchorReplay
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_runner_bootstrap_ledger_substitution,
    RunnerBootstrapLedgerSubstitution,
    RunnerBootstrapLedgerSubstitution
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_missing_enrollment_recipe,
    EnrollmentRecipeMissing,
    EnrollmentRecipeMissing
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_forged_enrollment_recipe,
    EnrollmentRecipeForged,
    EnrollmentRecipeForged
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_reordered_enrollment_recipe,
    EnrollmentRecipeReordered,
    EnrollmentRecipeReordered
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_missing_enrollment_record,
    EnrollmentRecordMissing,
    EnrollmentRecordMissing
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_forged_enrollment_record,
    EnrollmentRecordForged,
    EnrollmentRecordForged
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_reordered_enrollment_record,
    EnrollmentRecordReordered,
    EnrollmentRecordReordered
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_missing_enrollment_root,
    EnrollmentRootMissing,
    EnrollmentRootMissing
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_forged_enrollment_root,
    EnrollmentRootForged,
    EnrollmentRootForged
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_reordered_enrollment_root,
    EnrollmentRootReordered,
    EnrollmentRootReordered
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_missing_enrollment_receipt,
    EnrollmentReceiptMissing,
    EnrollmentReceiptMissing
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_forged_enrollment_receipt,
    EnrollmentReceiptForged,
    EnrollmentReceiptForged
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_reordered_enrollment_receipt,
    EnrollmentReceiptReordered,
    EnrollmentReceiptReordered
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_missing_enrollment_head,
    EnrollmentHeadMissing,
    EnrollmentHeadMissing
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_forged_enrollment_head,
    EnrollmentHeadForged,
    EnrollmentHeadForged
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_reordered_enrollment_head,
    EnrollmentHeadReordered,
    EnrollmentHeadReordered
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_successor_gap,
    SuccessorGap,
    SuccessorGap
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_duplicate_successor,
    DuplicateSuccessor,
    DuplicateSuccessor
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_omitted_successor,
    OmittedSuccessor,
    OmittedSuccessor
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_stale_non_current_root,
    StaleNonCurrentRoot,
    StaleNonCurrentRoot
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_null_prior_receipt_after_genesis,
    NullPriorReceiptAfterGenesis,
    NullPriorReceiptAfterGenesis
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_non_null_genesis_receipt,
    NonNullGenesisReceipt,
    NonNullGenesisReceipt
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_skipped_enrollment_epoch,
    EnrollmentEpochSkipped,
    EnrollmentEpochSkipped
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_regressed_enrollment_epoch,
    EnrollmentEpochRegressed,
    EnrollmentEpochRegressed
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_skipped_receipt_sequence,
    ReceiptSequenceSkipped,
    ReceiptSequenceSkipped
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_regressed_receipt_sequence,
    ReceiptSequenceRegressed,
    ReceiptSequenceRegressed
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_recipe_carrying_own_receipt_or_head,
    RecipeCarriesOwnReceiptOrHead,
    RecipeCarriesOwnReceiptOrHead
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_recipe_carrying_future_receipt_or_head,
    RecipeCarriesFutureReceiptOrHead,
    RecipeCarriesFutureReceiptOrHead
);
host_promotion_ledger_rejection_test!(
    host_promotion_ledger_falsification_rejects_runner_ledger_domain_substitution,
    RunnerLedgerDomainSubstitution,
    RunnerLedgerDomainSubstitution
);

#[test]
fn host_promotion_ledger_rejection_code_emitter_audit_reports_thirty_three_emitters() {
    const ALL_CODES: [HostPromotionLedgerRejectionCode; 33] = [
        HostPromotionLedgerRejectionCode::KindSelectedLedgerMismatch,
        HostPromotionLedgerRejectionCode::LedgerFileIdentityMismatch,
        HostPromotionLedgerRejectionCode::CrossLedgerReplay,
        HostPromotionLedgerRejectionCode::CrossAnchorReplay,
        HostPromotionLedgerRejectionCode::RunnerBootstrapLedgerSubstitution,
        HostPromotionLedgerRejectionCode::EnrollmentRecipeMissing,
        HostPromotionLedgerRejectionCode::EnrollmentRecipeForged,
        HostPromotionLedgerRejectionCode::EnrollmentRecipeReordered,
        HostPromotionLedgerRejectionCode::EnrollmentRecordMissing,
        HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
        HostPromotionLedgerRejectionCode::EnrollmentRecordReordered,
        HostPromotionLedgerRejectionCode::EnrollmentRootMissing,
        HostPromotionLedgerRejectionCode::EnrollmentRootForged,
        HostPromotionLedgerRejectionCode::EnrollmentRootReordered,
        HostPromotionLedgerRejectionCode::EnrollmentReceiptMissing,
        HostPromotionLedgerRejectionCode::EnrollmentReceiptForged,
        HostPromotionLedgerRejectionCode::EnrollmentReceiptReordered,
        HostPromotionLedgerRejectionCode::EnrollmentHeadMissing,
        HostPromotionLedgerRejectionCode::EnrollmentHeadForged,
        HostPromotionLedgerRejectionCode::EnrollmentHeadReordered,
        HostPromotionLedgerRejectionCode::SuccessorGap,
        HostPromotionLedgerRejectionCode::DuplicateSuccessor,
        HostPromotionLedgerRejectionCode::OmittedSuccessor,
        HostPromotionLedgerRejectionCode::StaleNonCurrentRoot,
        HostPromotionLedgerRejectionCode::NullPriorReceiptAfterGenesis,
        HostPromotionLedgerRejectionCode::NonNullGenesisReceipt,
        HostPromotionLedgerRejectionCode::EnrollmentEpochSkipped,
        HostPromotionLedgerRejectionCode::EnrollmentEpochRegressed,
        HostPromotionLedgerRejectionCode::ReceiptSequenceSkipped,
        HostPromotionLedgerRejectionCode::ReceiptSequenceRegressed,
        HostPromotionLedgerRejectionCode::RecipeCarriesOwnReceiptOrHead,
        HostPromotionLedgerRejectionCode::RecipeCarriesFutureReceiptOrHead,
        HostPromotionLedgerRejectionCode::RunnerLedgerDomainSubstitution,
    ];
    let production_source = audited_authority_source!("fn read_host_promotion_ledger_replays_before_bootstrap()"; "../promotion_ledger.rs");
    let declaration = production_source
        .split_once("enum HostPromotionLedgerRejectionCode {")
        .and_then(|(_, remainder)| remainder.split_once("}\n\n#[derive(Debug)]"))
        .expect("ledger rejection declaration has a stable boundary")
        .0;
    let declared = declaration
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.trim_end_matches(','))
        .collect::<BTreeSet<_>>();
    assert_eq!(
        declared.len(),
        33,
        "declared ledger rejection-code count drifted"
    );
    for code in ALL_CODES {
        let code_name = format!("{code:?}");
        assert!(
            declared.contains(code_name.as_str()),
            "emitter audit omits {code:?}"
        );
        let emitter = format!("HostPromotionLedgerRejectionCode::{code:?}");
        assert!(
            production_source.contains(&emitter),
            "declared ledger rejection {code:?} has no production emitter",
        );
    }
}
