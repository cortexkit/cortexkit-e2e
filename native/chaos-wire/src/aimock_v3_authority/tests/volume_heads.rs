volume_head_journal_regression_test!(
    volume_head_audit_regression_isolated_among_8_progression_arms,
    "auditReceipt",
    "auditHead",
    AuditHeadRegression
);

#[test]
fn volume_head_nullability_isolated_among_8_progression_arms() {
    let mut fixture = volume_head_vector_test_fixture();
    fixture.frames[1].payload["authorityReceipt"] = Value::Null;
    fixture.frames[1].payload["authorityHead"]["sequence"] = "0".into();
    fixture.frames[1].payload["authorityHead"]["endOffset"] = "0".into();
    fixture.frames[1].payload["authorityHead"]["headDigest"] = ZERO_SHA256.into();
    fixture.rechain();
    assert_volume_head_vector_rejected(
        &fixture,
        BootstrapVolumeHeadVectorRejectionCode::ReceiptNullabilityInvalid,
    );
}

#[test]
fn volume_head_receipt_head_join_isolated_among_8_progression_arms() {
    let mut fixture = volume_head_vector_test_fixture();
    fixture.frames[1].payload["authorityReceipt"]["headDigest"] = "ee".repeat(32).into();
    fixture.rechain();
    assert_volume_head_vector_rejected(
        &fixture,
        BootstrapVolumeHeadVectorRejectionCode::ReceiptHeadMismatch,
    );
}

fn ead_test_record_kind(cut: BootstrapEadCut) -> &'static str {
    cut.admission_record()
        .map(|(record_kind, _, _)| record_kind)
        .expect("authority EAD cut has a record kind")
}

fn ead_test_recipe_schema_id(cut: BootstrapEadCut) -> &'static str {
    admission_authority_recipe_schema(ead_test_record_kind(cut))
        .expect("authority EAD cut has a recipe schema")
}

fn ead_test_recipe_digest(value: &mut Value, cut: BootstrapEadCut) {
    let (field, domain) = cut.admission_recipe_digest().expect("authority EAD digest");
    let preimage = ead_value_without_fields(
        value,
        &[field],
        BootstrapEadVectorRejectionCode::RecipeDigestMismatch,
        "EAD test admission recipe",
    )
    .expect("authority recipe digest preimage");
    value[field] = domain_digest(domain, &preimage)
        .expect("authority recipe digest")
        .into();
}

struct EadTestAdmissionRecord {
    cut: BootstrapEadCut,
    record_sha256: Sha256,
    signed_frame_bytes: Vec<u8>,
    bytes: Vec<u8>,
    receipt: Value,
    head: Value,
    position: Value,
}

fn ead_test_signed_record(
    cut: BootstrapEadCut,
    recipe: &Value,
    signing_key: &SigningKey,
    trusted_key: &TrustedBootstrapKey,
) -> (AdmissionRecordPointerV2, EadTestAdmissionRecord) {
    let (_, signature_domain, _) = cut.admission_record().expect("authority EAD cut");
    let recipe_bytes = canonical(recipe);
    let recipe_wrapper = json!({
        "schemaVersion": "chaos.canonical-bytes/v2",
        "schemaId": ead_test_recipe_schema_id(cut),
        "encoding": "CanonicalJson",
        "bytesBase64": BASE64.encode(&recipe_bytes),
        "byteLength": recipe_bytes.len(),
        "sha256": digest(&recipe_bytes),
    });
    let signed_frame = json!({
        "schemaVersion": "chaos.admission-authority-signed-frame/v2",
        "recordKind": ead_test_record_kind(cut),
        "signedRecipe": recipe_wrapper,
        "signatures": [ead_test_signature(signing_key, trusted_key, signature_domain, recipe)],
    });
    let signed_frame_bytes = canonical(&signed_frame);
    let signed_frame_wrapper = json!({
        "schemaVersion": "chaos.canonical-bytes/v2",
        "schemaId": "chaos.admission-authority-signed-frame/v2",
        "encoding": "CanonicalJson",
        "bytesBase64": BASE64.encode(&signed_frame_bytes),
        "byteLength": signed_frame_bytes.len(),
        "sha256": digest(&signed_frame_bytes),
    });
    let position = json!({
        "sourceId": ADMISSION_AUTHORITY_SOURCE_ID,
        "fileId": "11".repeat(32),
        "executorTerm": 7,
        "sequence": 1,
        "offset": 3584,
        "recordSha256": "44".repeat(32),
    });
    let receipt = json!({
        "schemaVersion": "chaos.admission-authority-receipt/v2",
        "ledgerFile": ADMISSION_AUTHORITY_LEDGER_FILE,
        "sourceId": ADMISSION_AUTHORITY_SOURCE_ID,
        "fileId": "11".repeat(32),
        "executorTerm": 7,
        "sequence": 1,
        "startOffset": 3584,
        "endOffset": 4096,
        "framedLength": 512,
        "previousHeadSha256": "00".repeat(32),
        "headSha256": "22".repeat(32),
        "payloadSha256": digest(&signed_frame_bytes),
        "frameSha256": "33".repeat(32),
        "position": position,
        "fileIdentity": {"device":"1","inode":"2","nodeType":"Regular","uid":0,"gid":0,"mode":"0600","nlink":1},
        "fileObservationBefore": {"stableIdentity":{"device":"1","inode":"2","nodeType":"Regular","uid":0,"gid":0,"mode":"0600","nlink":1},"size":"3584"},
        "fileObservationAfter": {"stableIdentity":{"device":"1","inode":"2","nodeType":"Regular","uid":0,"gid":0,"mode":"0600","nlink":1},"size":"4096"},
    });
    let head = json!({
        "ledgerFile": ADMISSION_AUTHORITY_LEDGER_FILE,
        "sourceId": ADMISSION_AUTHORITY_SOURCE_ID,
        "fileId": "11".repeat(32),
        "executorTerm": 7,
        "sequence": 1,
        "endOffset": 4096,
        "headSha256": "22".repeat(32),
    });
    let mut record = json!({
        "schemaVersion": "chaos.admission-authority-record/v2",
        "recordKind": ead_test_record_kind(cut),
        "signedFrame": signed_frame_wrapper,
        "receipt": receipt,
        "resultingHead": head,
        "recordSha256": ZERO_SHA256,
    });
    let record_preimage = ead_value_without_fields(
        &record,
        &["recordSha256"],
        BootstrapEadVectorRejectionCode::AdmissionRecordResolutionInvalid,
        "EAD test record",
    )
    .expect("record digest preimage");
    let record_digest =
        domain_digest(ADMISSION_AUTHORITY_RECORD_DIGEST_DOMAIN, &record_preimage)
            .expect("record digest");
    record["recordSha256"] = record_digest.clone().into();
    let bytes = canonical(&record);
    let record_sha256 = Sha256(
        hex::decode(&record_digest)
            .expect("record digest hex")
            .try_into()
            .expect("record digest length"),
    );
    let receipt = record["receipt"].clone();
    let pointer = AdmissionRecordPointerV2 {
        record_sha256: Sha256(record_sha256.0),
        receipt: receipt.clone(),
        head: head.clone(),
        position: position.clone(),
    };
    (
        pointer,
        EadTestAdmissionRecord {
            cut,
            record_sha256,
            signed_frame_bytes,
            bytes,
            receipt,
            head,
            position,
        },
    )
}
