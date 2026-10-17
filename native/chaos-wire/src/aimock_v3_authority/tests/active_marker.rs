
#[test]
fn provisioning_anchor_falsification_rejects_unknown_authority_shape() {
    let anchor_bytes = provisioning_anchor_test_bytes(59);
    let mut authority = provisioning_anchor_test_authority(&anchor_bytes);
    authority["alternateAuthorityField"] = Value::Bool(true);
    assert_eq!(
        provisioning_anchor_convergence_verdict(
            provisioning_anchor_test_local(59),
            &canonical(&authority),
        ),
        ProvisioningAnchorVerdict::Rejected(
            ProvisioningAnchorRejectionCode::AuthoritySchemaViolation
        )
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_authority_anchor_wrapper_drift() {
    let anchor_bytes = provisioning_anchor_test_bytes(56);
    let mut authority = provisioning_anchor_test_authority(&anchor_bytes);
    authority["provisioningAnchor"]["byteLength"] = Value::from(anchor_bytes.len() as u64 + 1);
    assert_eq!(
        provisioning_anchor_convergence_verdict(
            provisioning_anchor_test_local(56),
            &canonical(&authority),
        ),
        ProvisioningAnchorVerdict::Rejected(
            ProvisioningAnchorRejectionCode::AuthorityAnchorWrapperMismatch
        )
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_alternate_spki_by_byte_identity() {
    let local = provisioning_anchor_test_local(57);
    let alternate_anchor_bytes = provisioning_anchor_test_bytes(58);
    let authority_bytes = provisioning_anchor_test_authority_bytes(&alternate_anchor_bytes);
    assert_eq!(
        provisioning_anchor_convergence_verdict(local, &authority_bytes),
        ProvisioningAnchorVerdict::Rejected(
            ProvisioningAnchorRejectionCode::AuthorityAnchorBytesMismatch
        )
    );
}

#[test]
fn provisioning_anchor_rejection_code_emitter_audit_reports_thirty_production_emitters() {
    const ALL_CODES: [ProvisioningAnchorRejectionCode; 30] = [
        ProvisioningAnchorRejectionCode::AlternatePath,
        ProvisioningAnchorRejectionCode::OpenFailed,
        ProvisioningAnchorRejectionCode::DescriptorNotReadOnly,
        ProvisioningAnchorRejectionCode::DescriptorNotCloseOnExec,
        ProvisioningAnchorRejectionCode::OwnerMismatch,
        ProvisioningAnchorRejectionCode::RegularFileRequired,
        ProvisioningAnchorRejectionCode::ModeMismatch,
        ProvisioningAnchorRejectionCode::SpecialBitsPresent,
        ProvisioningAnchorRejectionCode::LinkCountMismatch,
        ProvisioningAnchorRejectionCode::SizeLimitExceeded,
        ProvisioningAnchorRejectionCode::MetadataChanged,
        ProvisioningAnchorRejectionCode::BytesChanged,
        ProvisioningAnchorRejectionCode::InvalidJson,
        ProvisioningAnchorRejectionCode::DuplicateJsonKey,
        ProvisioningAnchorRejectionCode::LoneSurrogate,
        ProvisioningAnchorRejectionCode::CanonicalJsonMismatch,
        ProvisioningAnchorRejectionCode::SchemaViolation,
        ProvisioningAnchorRejectionCode::ProvisionerRoleMismatch,
        ProvisioningAnchorRejectionCode::ProvisionerAlgorithmMismatch,
        ProvisioningAnchorRejectionCode::ProvisionerKeyIdMissing,
        ProvisioningAnchorRejectionCode::MalformedProvisionerSpki,
        ProvisioningAnchorRejectionCode::ProvisionerSpkiDigestMismatch,
        ProvisioningAnchorRejectionCode::ProvisionerKeyDigestMismatch,
        ProvisioningAnchorRejectionCode::AnchorDigestMismatch,
        ProvisioningAnchorRejectionCode::CallerKeyringForbidden,
        ProvisioningAnchorRejectionCode::DigestOnlyAnchorForbidden,
        ProvisioningAnchorRejectionCode::SecondFullAnchorForbidden,
        ProvisioningAnchorRejectionCode::AuthoritySchemaViolation,
        ProvisioningAnchorRejectionCode::AuthorityAnchorWrapperMismatch,
        ProvisioningAnchorRejectionCode::AuthorityAnchorBytesMismatch,
    ];
    let production_source = audited_authority_source!("fn read_local_provisioning_anchor_before_promotion("; "../provisioning.rs");
    let declaration = production_source
        .split_once("enum ProvisioningAnchorRejectionCode {")
        .and_then(|(_, remainder)| remainder.split_once("}\n\n#[derive(Debug)]"))
        .expect("provisioning-anchor rejection declaration has a stable boundary")
        .0;
    let declared: BTreeSet<_> = declaration
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.trim_end_matches(','))
        .collect();
    assert_eq!(declared.len(), 30, "declared rejection-code count drifted");
    for code in ALL_CODES {
        let code_name = format!("{code:?}");
        assert!(
            declared.contains(code_name.as_str()),
            "emitter audit omits declared provisioning-anchor rejection {code:?}"
        );
        let emitter = format!("ProvisioningAnchorRejectionCode::{code:?}");
        assert!(
            production_source.contains(&emitter),
            "declared provisioning-anchor rejection {code:?} has no production emitter"
        );
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ActiveCampaignMarkerVerdict {
    Accepted,
    Rejected(ActiveCampaignMarkerRejectionCode),
}

fn active_campaign_marker_read_verdict<T>(
    result: &Result<T, ActiveCampaignMarkerRejection>,
) -> ActiveCampaignMarkerVerdict {
    match result {
        Ok(_) => ActiveCampaignMarkerVerdict::Accepted,
        Err(error) => ActiveCampaignMarkerVerdict::Rejected(error.code),
    }
}

fn assert_active_campaign_marker_rejection<T>(
    result: Result<T, ActiveCampaignMarkerRejection>,
    expected: ActiveCampaignMarkerRejectionCode,
) {
    assert_eq!(
        active_campaign_marker_read_verdict(&result),
        ActiveCampaignMarkerVerdict::Rejected(expected)
    );
    let error = result.err().expect("active-campaign marker must reject");
    assert_eq!(error.code, expected, "{}", error.detail);
}

#[test]
fn active_campaign_marker_positive_vector_accepts_exact_source_json_and_expected_digest() {
    let mut marker_bytes = active_campaign_marker_test_bytes("positive-vector");
    marker_bytes.push(b'\n');
    let (_temporary, path, owner) =
        active_campaign_marker_test_file("marker-positive", &marker_bytes);
    let result = read_active_campaign_marker_test_file(&path, owner);
    assert_eq!(
        active_campaign_marker_read_verdict(&result),
        ActiveCampaignMarkerVerdict::Accepted
    );
    let verified = result.expect("well-formed active-campaign marker");
    assert_eq!(verified.exact_fixed_bytes, marker_bytes);
    assert_eq!(
        verified.active_marker_digest,
        "79c04a2ab52a8be17e78fb47d8180d2e407f5c9d2ee9d324d91ff5b38735af9b"
    );
}

#[test]
fn active_campaign_marker_digest_binds_the_exact_bytes_read_on_exact_values() {
    let mut first_bytes = active_campaign_marker_test_bytes("digest-vector-a");
    first_bytes.push(b'\n');
    let mut second_bytes = active_campaign_marker_test_bytes("digest-vector-b");
    second_bytes.push(b'\n');
    let first = active_campaign_marker_test_local(&first_bytes);
    let second = active_campaign_marker_test_local(&second_bytes);
    assert_eq!(
        first.active_marker_digest,
        "a890573cf3417e00c216d996a421ba80580bfa2af30b2c41a7c30777abe3a806"
    );
    assert_eq!(
        second.active_marker_digest,
        "131299e5708f3c64423be62b669efe1ac7d4d3538839461bc33836e9acb04b84"
    );
    assert_eq!(first.exact_fixed_bytes, first_bytes);
    assert_eq!(second.exact_fixed_bytes, second_bytes);
}

#[test]
fn active_campaign_marker_falsification_root_reader_accepts_no_input() {
    let source = audited_authority_source!("fn read_local_active_campaign_marker_before_bootstrap()"; "../active_marker.rs");
    let signature = source
        .split_once("fn read_local_active_campaign_marker_before_bootstrap")
        .and_then(|(_, suffix)| suffix.split_once('{'))
        .map(|(signature, _)| signature)
        .expect("active-campaign marker root-reader signature");
    let parameters = signature
        .split_once("->")
        .map(|(parameters, _)| parameters.trim())
        .expect("root reader has an explicit result type");
    assert_eq!(parameters, "()");
}

#[test]
fn active_campaign_marker_falsification_binds_fixed_path_root_owner_and_one_mib_cap() {
    assert_eq!(
        LOCAL_ACTIVE_CAMPAIGN_MARKER_PATH,
        "/var/lib/cortexkit-chaos/active-campaign.json"
    );
    assert_eq!(MAX_LOCAL_ACTIVE_CAMPAIGN_MARKER_BYTES, 1_048_576);
    let source = audited_authority_source!("fn read_local_active_campaign_marker_before_bootstrap()"; "../active_marker.rs");
    let fixed_path_reader = source
        .split_once("fn read_local_active_campaign_marker_at_fixed_path")
        .and_then(|(_, suffix)| {
            suffix.split_once("fn read_local_active_campaign_marker_before_bootstrap")
        })
        .map(|(body, _)| body)
        .expect("fixed-path active-campaign marker reader source");
    assert!(
        fixed_path_reader.contains("verify_opened_local_active_campaign_marker(file, (0, 0))")
    );
}

#[test]
fn active_campaign_marker_falsification_opens_and_reads_one_descriptor_once() {
    let source = audited_authority_source!("fn read_local_active_campaign_marker_before_bootstrap()"; "../active_marker.rs");
    let opened_verifier = source
        .split_once("fn verify_opened_local_active_campaign_marker")
        .and_then(|(_, suffix)| suffix.split_once("fn open_active_campaign_marker_descriptor"))
        .map(|(body, _)| body)
        .expect("opened active-campaign marker verifier source");
    assert_eq!(
        opened_verifier
            .matches("read_active_campaign_marker_descriptor_bytes(&mut file)?")
            .count(),
        1,
        "the exact bytes and their digest must come from one descriptor read"
    );
    let fixed_path_reader = source
        .split_once("fn read_local_active_campaign_marker_at_fixed_path")
        .and_then(|(_, suffix)| {
            suffix.split_once("fn read_local_active_campaign_marker_before_bootstrap")
        })
        .map(|(body, _)| body)
        .expect("fixed-path active-campaign marker reader source");
    assert_eq!(
        fixed_path_reader
            .matches("open_active_campaign_marker_descriptor(path)?")
            .count(),
        1,
        "the fixed local root must be opened once"
    );
}

#[test]
fn active_campaign_marker_falsification_rejects_alternate_path() {
    assert_active_campaign_marker_rejection(
        read_local_active_campaign_marker_at_fixed_path(Path::new(
            "/tmp/alternate-active-campaign.json",
        )),
        ActiveCampaignMarkerRejectionCode::AlternatePath,
    );
}

#[test]
fn active_campaign_marker_falsification_rejects_symlink_without_following() {
    let bytes = active_campaign_marker_test_bytes("symlink-vector");
    let (_temporary, path, owner) = active_campaign_marker_test_file("marker-symlink", &bytes);
    let symlink = path.with_file_name("active-campaign-link.json");
    std::os::unix::fs::symlink(&path, &symlink).expect("create active-campaign symlink");
    assert_active_campaign_marker_rejection(
        read_active_campaign_marker_test_file(&symlink, owner),
        ActiveCampaignMarkerRejectionCode::OpenFailed,
    );
}

#[test]
fn active_campaign_marker_falsification_rejects_descriptor_not_read_only() {
    let bytes = active_campaign_marker_test_bytes("read-only-vector");
    let (_temporary, path, _owner) =
        active_campaign_marker_test_file("marker-read-only", &bytes);
    std::fs::set_permissions(&path, Permissions::from_mode(0o644))
        .expect("make test marker writable");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("open read-write test marker");
    assert_active_campaign_marker_rejection(
        assert_active_campaign_marker_descriptor_flags(&file),
        ActiveCampaignMarkerRejectionCode::DescriptorNotReadOnly,
    );
}

#[test]
fn active_campaign_marker_falsification_rejects_descriptor_without_cloexec() {
    let bytes = active_campaign_marker_test_bytes("cloexec-vector");
    let (_temporary, path, _owner) = active_campaign_marker_test_file("marker-cloexec", &bytes);
    let file = open_active_campaign_marker_descriptor(&path).expect("open test marker");
    let descriptor_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
    assert!(descriptor_flags >= 0);
    assert_eq!(
        unsafe {
            libc::fcntl(
                file.as_raw_fd(),
                libc::F_SETFD,
                descriptor_flags & !libc::FD_CLOEXEC,
            )
        },
        0
    );
    assert_active_campaign_marker_rejection(
        assert_active_campaign_marker_descriptor_flags(&file),
        ActiveCampaignMarkerRejectionCode::DescriptorNotCloseOnExec,
    );
}

#[test]
fn active_campaign_marker_falsification_rejects_non_root_owner() {
    let metadata = valid_active_campaign_marker_metadata();
    assert_active_campaign_marker_rejection(
        assert_active_campaign_marker_metadata(&metadata, (metadata.uid + 1, metadata.gid)),
        ActiveCampaignMarkerRejectionCode::OwnerMismatch,
    );
}

#[test]
fn active_campaign_marker_falsification_rejects_non_regular_file() {
    let mut metadata = valid_active_campaign_marker_metadata();
    metadata.node_type = crate::aimock_v3::DIRECTORY_FILE_TYPE;
    assert_active_campaign_marker_rejection(
        assert_active_campaign_marker_metadata(&metadata, (metadata.uid, metadata.gid)),
        ActiveCampaignMarkerRejectionCode::RegularFileRequired,
    );
}

#[test]
fn active_campaign_marker_falsification_rejects_mode_other_than_0444() {
    let mut metadata = valid_active_campaign_marker_metadata();
    metadata.permissions = 0o440;
    assert_active_campaign_marker_rejection(
        assert_active_campaign_marker_metadata(&metadata, (metadata.uid, metadata.gid)),
        ActiveCampaignMarkerRejectionCode::ModeMismatch,
    );
}

#[test]
fn active_campaign_marker_falsification_rejects_special_mode_bits() {
    let mut metadata = valid_active_campaign_marker_metadata();
    metadata.special_bits = 0o4000;
    assert_active_campaign_marker_rejection(
        assert_active_campaign_marker_metadata(&metadata, (metadata.uid, metadata.gid)),
        ActiveCampaignMarkerRejectionCode::SpecialBitsPresent,
    );
}

#[test]
fn active_campaign_marker_falsification_rejects_link_count_other_than_one() {
    let mut metadata = valid_active_campaign_marker_metadata();
    metadata.nlink = 2;
    assert_active_campaign_marker_rejection(
        assert_active_campaign_marker_metadata(&metadata, (metadata.uid, metadata.gid)),
        ActiveCampaignMarkerRejectionCode::LinkCountMismatch,
    );
}

#[test]
fn active_campaign_marker_falsification_rejects_oversize_metadata() {
    let mut metadata = valid_active_campaign_marker_metadata();
    metadata.size = (MAX_LOCAL_ACTIVE_CAMPAIGN_MARKER_BYTES + 1) as u64;
    assert_active_campaign_marker_rejection(
        assert_active_campaign_marker_metadata(&metadata, (metadata.uid, metadata.gid)),
        ActiveCampaignMarkerRejectionCode::SizeLimitExceeded,
    );
}

#[test]
fn active_campaign_marker_falsification_rejects_oversize_descriptor_read() {
    let bytes = vec![b' '; MAX_LOCAL_ACTIVE_CAMPAIGN_MARKER_BYTES + 1];
    let (_temporary, path, _owner) =
        active_campaign_marker_test_file("marker-read-cap", &bytes);
    let mut file = open_active_campaign_marker_descriptor(&path).expect("open oversize marker");
    assert_active_campaign_marker_rejection(
        read_active_campaign_marker_descriptor_bytes(&mut file),
        ActiveCampaignMarkerRejectionCode::SizeLimitExceeded,
    );
}

#[test]
fn active_campaign_marker_falsification_rejects_metadata_drift_across_read() {
    let before = valid_active_campaign_marker_metadata();
    let mut after = before.clone();
    after.changed_nanoseconds += 1;
    assert_active_campaign_marker_rejection(
        assert_active_campaign_marker_metadata_stable(&before, &after),
        ActiveCampaignMarkerRejectionCode::MetadataChanged,
    );
}

#[test]
fn active_campaign_marker_falsification_rejects_invalid_json() {
    assert_active_campaign_marker_rejection(
        strict_active_campaign_marker_json(br#"{"#),
        ActiveCampaignMarkerRejectionCode::InvalidJson,
    );
}

#[test]
fn active_campaign_marker_falsification_rejects_duplicate_json_keys() {
    assert_active_campaign_marker_rejection(
        strict_active_campaign_marker_json(br#"{"schemaVersion":1,"schemaVersion":2}"#),
        ActiveCampaignMarkerRejectionCode::DuplicateJsonKey,
    );
}

#[test]
fn active_campaign_marker_falsification_rejects_lone_surrogate() {
    assert_active_campaign_marker_rejection(
        strict_active_campaign_marker_json(br#"{"value":"\ud800"}"#),
        ActiveCampaignMarkerRejectionCode::LoneSurrogate,
    );
}

#[test]
fn active_campaign_marker_falsification_rejects_schema_violation() {
    let mut value = active_campaign_marker_test_value("schema-vector");
    value
        .as_object_mut()
        .expect("test marker object")
        .remove("campaignId");
    let bytes = canonical(&value);
    let (_temporary, path, owner) = active_campaign_marker_test_file("marker-schema", &bytes);
    assert_active_campaign_marker_rejection(
        read_active_campaign_marker_test_file(&path, owner),
        ActiveCampaignMarkerRejectionCode::SchemaViolation,
    );
}

#[test]
fn active_campaign_marker_reader_keeps_the_marker_campaign_ca_and_admission_signer() {
    let marker = active_campaign_marker_test_local(&active_campaign_marker_test_bytes(
        "control-key-vector",
    ));
    let campaign_ca_spki = trust_roster_test_spki(&active_campaign_marker_test_campaign_ca());
    let signer_spki = trust_roster_test_spki(&active_campaign_marker_test_admission_signer());
    assert_eq!(
        marker.campaign_ca.spki_der_base64,
        BASE64.encode(&campaign_ca_spki)
    );
    assert_eq!(marker.campaign_ca.spki_sha256, digest(&campaign_ca_spki));
    assert_eq!(marker.admission_signer.key_id, "admission-signer-1");
    assert_eq!(
        marker.admission_signer.spki_der_base64,
        BASE64.encode(&signer_spki)
    );
    assert_eq!(marker.admission_signer.spki_sha256, digest(&signer_spki));
}

#[test]
fn active_campaign_marker_falsification_rejects_campaign_ca_spki_digest_drift() {
    let mut value = active_campaign_marker_test_value("campaign-ca-digest-vector");
    value["campaignCaSpkiSha256"] = Value::String("1".repeat(64));
    let bytes = canonical(&value);
    let (_temporary, path, owner) =
        active_campaign_marker_test_file("marker-campaign-ca-digest", &bytes);
    assert_active_campaign_marker_rejection(
        read_active_campaign_marker_test_file(&path, owner),
        ActiveCampaignMarkerRejectionCode::ControlKeySpkiDigestMismatch,
    );
}

#[test]
fn active_campaign_marker_falsification_rejects_admission_signer_spki_digest_drift() {
    let mut value = active_campaign_marker_test_value("signer-digest-vector");
    value["admissionSignerSpkiSha256"] = Value::String("2".repeat(64));
    let bytes = canonical(&value);
    let (_temporary, path, owner) =
        active_campaign_marker_test_file("marker-signer-digest", &bytes);
    assert_active_campaign_marker_rejection(
        read_active_campaign_marker_test_file(&path, owner),
        ActiveCampaignMarkerRejectionCode::ControlKeySpkiDigestMismatch,
    );
}

#[test]
fn active_campaign_marker_rejection_code_emitter_audit_reports_sixteen_production_emitters() {
    const ALL_CODES: [ActiveCampaignMarkerRejectionCode; 16] = [
        ActiveCampaignMarkerRejectionCode::AlternatePath,
        ActiveCampaignMarkerRejectionCode::OpenFailed,
        ActiveCampaignMarkerRejectionCode::DescriptorNotReadOnly,
        ActiveCampaignMarkerRejectionCode::DescriptorNotCloseOnExec,
        ActiveCampaignMarkerRejectionCode::OwnerMismatch,
        ActiveCampaignMarkerRejectionCode::RegularFileRequired,
        ActiveCampaignMarkerRejectionCode::ModeMismatch,
        ActiveCampaignMarkerRejectionCode::SpecialBitsPresent,
        ActiveCampaignMarkerRejectionCode::LinkCountMismatch,
        ActiveCampaignMarkerRejectionCode::SizeLimitExceeded,
        ActiveCampaignMarkerRejectionCode::MetadataChanged,
        ActiveCampaignMarkerRejectionCode::InvalidJson,
        ActiveCampaignMarkerRejectionCode::DuplicateJsonKey,
        ActiveCampaignMarkerRejectionCode::LoneSurrogate,
        ActiveCampaignMarkerRejectionCode::SchemaViolation,
        ActiveCampaignMarkerRejectionCode::ControlKeySpkiDigestMismatch,
    ];
    let production_source = audited_authority_source!("fn read_local_active_campaign_marker_before_bootstrap()"; "../active_marker.rs");
    let declaration = production_source
        .split_once("enum ActiveCampaignMarkerRejectionCode {")
        .and_then(|(_, remainder)| remainder.split_once("}\n\n#[derive(Debug)]"))
        .expect("active-campaign marker rejection declaration has a stable boundary")
        .0;
    let declared: BTreeSet<_> = declaration
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.trim_end_matches(','))
        .collect();
    assert_eq!(declared.len(), 16, "declared rejection-code count drifted");
    for code in ALL_CODES {
        let code_name = format!("{code:?}");
        assert!(
            declared.contains(code_name.as_str()),
            "emitter audit omits declared active-campaign marker rejection {code:?}"
        );
        let emitter = format!("ActiveCampaignMarkerRejectionCode::{code:?}");
        assert!(
            production_source.contains(&emitter),
            "declared active-campaign marker rejection {code:?} has no production emitter"
        );
    }
}
