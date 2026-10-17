
fn valid_provisioning_anchor_metadata() -> ProvisioningAnchorMetadata {
    ProvisioningAnchorMetadata {
        device: 1,
        inode: 2,
        node_type: REGULAR_FILE_TYPE,
        uid: 71,
        gid: 72,
        permissions: 0o444,
        special_bits: 0,
        nlink: 1,
        size: 512,
        modified_seconds: 3,
        modified_nanoseconds: 4,
        changed_seconds: 5,
        changed_nanoseconds: 6,
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProvisioningAnchorVerdict {
    Accepted,
    Rejected(ProvisioningAnchorRejectionCode),
}

#[cfg(test)]
fn provisioning_anchor_convergence_verdict(
    local_anchor: VerifiedLocalProvisioningAnchor,
    authority_bytes: &[u8],
) -> ProvisioningAnchorVerdict {
    match verify_provisioning_anchor_convergence(local_anchor, authority_bytes) {
        Ok(_) => ProvisioningAnchorVerdict::Accepted,
        Err(error) => ProvisioningAnchorVerdict::Rejected(error.code),
    }
}

#[test]
fn provisioning_anchor_positive_vector_accepts_and_retains_exact_descriptor_bytes() {
    let anchor_bytes = provisioning_anchor_test_bytes(41);
    let (_temporary, path, owner) =
        provisioning_anchor_test_file("anchor-positive", &anchor_bytes);
    let local = read_provisioning_anchor_test_file(&path, owner).expect("valid local anchor");
    assert_eq!(local.canonical_bytes.bytes, anchor_bytes);
    assert_eq!(local.descriptor.bytes, anchor_bytes);
    assert_eq!(local.provisioner_key.role, "HostPromotionProvisioner");
    assert_eq!(local.provisioner_key.key_id, "provisioner-41");
    assert_eq!(local.provisioner_key.algorithm, "Ed25519");
    assert_eq!(local.provisioner_key.spki_der.len(), SPKI_PREFIX.len() + 32);
    assert_eq!(local.anchor_digest.len(), 64);
    let authority_bytes = provisioning_anchor_test_authority_bytes(&anchor_bytes);
    assert_eq!(
        provisioning_anchor_convergence_verdict(
            provisioning_anchor_test_local(41),
            &authority_bytes,
        ),
        ProvisioningAnchorVerdict::Accepted
    );
    let verified = verify_provisioning_anchor_convergence(local, &authority_bytes)
        .expect("local and transmitted anchors converge");
    assert_eq!(verified.local_anchor.descriptor.bytes, anchor_bytes);
    assert_eq!(verified.authority_bytes, authority_bytes);
}

#[test]
fn provisioning_anchor_falsification_root_reader_accepts_no_promotion_input() {
    let source = audited_authority_source!("fn read_local_provisioning_anchor_before_promotion("; "../provisioning.rs");
    let signature = source
        .split_once("fn read_local_provisioning_anchor_before_promotion")
        .and_then(|(_, suffix)| suffix.split_once('{'))
        .map(|(signature, _)| signature)
        .expect("fixed local reader has a source-visible signature");
    assert_eq!(
        signature.split_whitespace().collect::<Vec<_>>().join(" "),
        "() -> Result<VerifiedLocalProvisioningAnchor, ProvisioningAnchorRejection>"
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_alternate_path() {
    assert_provisioning_anchor_rejection(
        read_local_provisioning_anchor_at_fixed_path(Path::new("/tmp/alternate-anchor.json")),
        ProvisioningAnchorRejectionCode::AlternatePath,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_symlink_without_following() {
    let bytes = provisioning_anchor_test_bytes(42);
    let (_temporary, path, owner) = provisioning_anchor_test_file("anchor-symlink", &bytes);
    let symlink = path.with_file_name("alternate-anchor-link.json");
    std::os::unix::fs::symlink(&path, &symlink).expect("create anchor symlink");
    assert_provisioning_anchor_rejection(
        read_provisioning_anchor_test_file(&symlink, owner),
        ProvisioningAnchorRejectionCode::OpenFailed,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_descriptor_not_read_only() {
    let bytes = provisioning_anchor_test_bytes(43);
    let (_temporary, path, _owner) = provisioning_anchor_test_file("anchor-read-only", &bytes);
    std::fs::set_permissions(&path, Permissions::from_mode(0o644))
        .expect("make test anchor writable");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("open test anchor read-write");
    assert_provisioning_anchor_rejection(
        assert_provisioning_anchor_descriptor_flags(&file),
        ProvisioningAnchorRejectionCode::DescriptorNotReadOnly,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_descriptor_without_cloexec() {
    let bytes = provisioning_anchor_test_bytes(44);
    let (_temporary, path, _owner) = provisioning_anchor_test_file("anchor-cloexec", &bytes);
    let file = open_provisioning_anchor_descriptor(&path).expect("open test anchor");
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
    assert!(flags >= 0);
    assert_eq!(
        unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, flags & !libc::FD_CLOEXEC) },
        0
    );
    assert_provisioning_anchor_rejection(
        assert_provisioning_anchor_descriptor_flags(&file),
        ProvisioningAnchorRejectionCode::DescriptorNotCloseOnExec,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_non_root_owner() {
    let metadata = valid_provisioning_anchor_metadata();
    assert_provisioning_anchor_rejection(
        assert_provisioning_anchor_metadata(&metadata, (metadata.uid + 1, metadata.gid)),
        ProvisioningAnchorRejectionCode::OwnerMismatch,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_non_regular_file() {
    let mut metadata = valid_provisioning_anchor_metadata();
    metadata.node_type = crate::aimock_v3::DIRECTORY_FILE_TYPE;
    assert_provisioning_anchor_rejection(
        assert_provisioning_anchor_metadata(&metadata, (metadata.uid, metadata.gid)),
        ProvisioningAnchorRejectionCode::RegularFileRequired,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_mode_other_than_0444() {
    let mut metadata = valid_provisioning_anchor_metadata();
    metadata.permissions = 0o440;
    assert_provisioning_anchor_rejection(
        assert_provisioning_anchor_metadata(&metadata, (metadata.uid, metadata.gid)),
        ProvisioningAnchorRejectionCode::ModeMismatch,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_special_mode_bits() {
    let mut metadata = valid_provisioning_anchor_metadata();
    metadata.special_bits = 0o4000;
    assert_provisioning_anchor_rejection(
        assert_provisioning_anchor_metadata(&metadata, (metadata.uid, metadata.gid)),
        ProvisioningAnchorRejectionCode::SpecialBitsPresent,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_link_count_other_than_one() {
    let mut metadata = valid_provisioning_anchor_metadata();
    metadata.nlink = 2;
    assert_provisioning_anchor_rejection(
        assert_provisioning_anchor_metadata(&metadata, (metadata.uid, metadata.gid)),
        ProvisioningAnchorRejectionCode::LinkCountMismatch,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_more_than_eight_kibibytes() {
    let mut metadata = valid_provisioning_anchor_metadata();
    metadata.size = (MAX_LOCAL_PROVISIONING_ANCHOR_BYTES + 1) as u64;
    assert_provisioning_anchor_rejection(
        assert_provisioning_anchor_metadata(&metadata, (metadata.uid, metadata.gid)),
        ProvisioningAnchorRejectionCode::SizeLimitExceeded,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_metadata_drift_across_read() {
    let before = valid_provisioning_anchor_metadata();
    let mut after = before.clone();
    after.changed_nanoseconds += 1;
    assert_provisioning_anchor_rejection(
        assert_provisioning_anchor_metadata_stable(&before, &after),
        ProvisioningAnchorRejectionCode::MetadataChanged,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_byte_drift_across_read() {
    assert_provisioning_anchor_rejection(
        assert_provisioning_anchor_bytes_stable(b"first bytes", b"other bytes"),
        ProvisioningAnchorRejectionCode::BytesChanged,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_duplicate_json_keys() {
    assert_provisioning_anchor_rejection(
        strict_canonical_provisioning_json(
            br#"{"schemaVersion":"one","schemaVersion":"two"}"#,
            MAX_LOCAL_PROVISIONING_ANCHOR_BYTES,
            ProvisioningAnchorRejectionCode::SizeLimitExceeded,
        ),
        ProvisioningAnchorRejectionCode::DuplicateJsonKey,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_lone_surrogate() {
    assert_provisioning_anchor_rejection(
        strict_canonical_provisioning_json(
            br#"{"keyId":"\uD800"}"#,
            MAX_LOCAL_PROVISIONING_ANCHOR_BYTES,
            ProvisioningAnchorRejectionCode::SizeLimitExceeded,
        ),
        ProvisioningAnchorRejectionCode::LoneSurrogate,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_noncanonical_json_bytes() {
    let value = provisioning_anchor_test_value(45);
    let bytes = serde_json::to_vec_pretty(&value).expect("pretty test anchor");
    assert_provisioning_anchor_rejection(
        strict_canonical_provisioning_json(
            &bytes,
            MAX_LOCAL_PROVISIONING_ANCHOR_BYTES,
            ProvisioningAnchorRejectionCode::SizeLimitExceeded,
        ),
        ProvisioningAnchorRejectionCode::CanonicalJsonMismatch,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_invalid_json() {
    assert_provisioning_anchor_rejection(
        strict_canonical_provisioning_json(
            b"not-json",
            MAX_LOCAL_PROVISIONING_ANCHOR_BYTES,
            ProvisioningAnchorRejectionCode::SizeLimitExceeded,
        ),
        ProvisioningAnchorRejectionCode::InvalidJson,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_second_ed25519_public_key_encoding() {
    let mut anchor = provisioning_anchor_test_value(46);
    anchor["provisionerKey"]["rawPublicKeyBase64"] = Value::String(BASE64.encode([7_u8; 32]));
    refresh_provisioning_anchor_test_digests(&mut anchor);
    assert_provisioning_anchor_rejection(
        verify_local_provisioning_anchor_value(&anchor),
        ProvisioningAnchorRejectionCode::SchemaViolation,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_wrong_provisioner_role() {
    let mut anchor = provisioning_anchor_test_value(47);
    anchor["provisionerKey"]["role"] = Value::String("Runner".to_owned());
    refresh_provisioning_anchor_test_digests(&mut anchor);
    assert_provisioning_anchor_rejection(
        verify_local_provisioning_anchor_value(&anchor),
        ProvisioningAnchorRejectionCode::ProvisionerRoleMismatch,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_non_ed25519_algorithm() {
    let mut anchor = provisioning_anchor_test_value(48);
    anchor["provisionerKey"]["algorithm"] = Value::String("EcdsaP256Sha256LowS".to_owned());
    refresh_provisioning_anchor_test_digests(&mut anchor);
    assert_provisioning_anchor_rejection(
        verify_local_provisioning_anchor_value(&anchor),
        ProvisioningAnchorRejectionCode::ProvisionerAlgorithmMismatch,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_empty_provisioner_key_id() {
    let mut anchor = provisioning_anchor_test_value(60);
    anchor["provisionerKey"]["keyId"] = Value::String(String::new());
    refresh_provisioning_anchor_test_digests(&mut anchor);
    assert_provisioning_anchor_rejection(
        verify_local_provisioning_anchor_value(&anchor),
        ProvisioningAnchorRejectionCode::ProvisionerKeyIdMissing,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_noncanonical_ed25519_spki() {
    let mut anchor = provisioning_anchor_test_value(49);
    anchor["provisionerKey"]["spkiDerBase64"] = Value::String(BASE64.encode([9_u8; 32]));
    anchor["provisionerKey"]["spkiSha256"] = Value::String(digest(&[9_u8; 32]));
    refresh_provisioning_anchor_test_digests(&mut anchor);
    assert_provisioning_anchor_rejection(
        verify_local_provisioning_anchor_value(&anchor),
        ProvisioningAnchorRejectionCode::MalformedProvisionerSpki,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_spki_digest_mismatch() {
    let mut anchor = provisioning_anchor_test_value(50);
    anchor["provisionerKey"]["spkiSha256"] = Value::String("a".repeat(64));
    refresh_provisioning_anchor_test_digests(&mut anchor);
    assert_provisioning_anchor_rejection(
        verify_local_provisioning_anchor_value(&anchor),
        ProvisioningAnchorRejectionCode::ProvisionerSpkiDigestMismatch,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_provisioner_key_digest_mismatch() {
    let mut anchor = provisioning_anchor_test_value(51);
    anchor["provisionerKeyDigest"] = Value::String("b".repeat(64));
    let preimage =
        provisioning_anchor_without_field(&anchor, "hostPromotionProvisioningAnchorSha256")
            .expect("test anchor");
    anchor["hostPromotionProvisioningAnchorSha256"] = Value::String(
        domain_digest(PROVISIONING_ANCHOR_DIGEST_DOMAIN, &preimage)
            .expect("test anchor digest"),
    );
    assert_provisioning_anchor_rejection(
        verify_local_provisioning_anchor_value(&anchor),
        ProvisioningAnchorRejectionCode::ProvisionerKeyDigestMismatch,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_anchor_domain_digest_mismatch() {
    let mut anchor = provisioning_anchor_test_value(52);
    anchor["hostPromotionProvisioningAnchorSha256"] = Value::String("c".repeat(64));
    assert_provisioning_anchor_rejection(
        verify_local_provisioning_anchor_value(&anchor),
        ProvisioningAnchorRejectionCode::AnchorDigestMismatch,
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_caller_supplied_keyring() {
    let anchor_bytes = provisioning_anchor_test_bytes(53);
    let mut authority = provisioning_anchor_test_authority(&anchor_bytes);
    authority["callerKeyring"] = json!([]);
    assert_eq!(
        provisioning_anchor_convergence_verdict(
            provisioning_anchor_test_local(53),
            &canonical(&authority),
        ),
        ProvisioningAnchorVerdict::Rejected(
            ProvisioningAnchorRejectionCode::CallerKeyringForbidden
        )
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_digest_only_anchor() {
    let anchor_bytes = provisioning_anchor_test_bytes(54);
    let mut authority = provisioning_anchor_test_authority(&anchor_bytes);
    authority["provisioningAnchor"] = Value::String("d".repeat(64));
    assert_eq!(
        provisioning_anchor_convergence_verdict(
            provisioning_anchor_test_local(54),
            &canonical(&authority),
        ),
        ProvisioningAnchorVerdict::Rejected(
            ProvisioningAnchorRejectionCode::DigestOnlyAnchorForbidden
        )
    );
}

#[test]
fn provisioning_anchor_falsification_rejects_second_full_anchor() {
    let anchor_bytes = provisioning_anchor_test_bytes(55);
    let mut authority = provisioning_anchor_test_authority(&anchor_bytes);
    authority["secondProvisioningAnchor"] = authority["provisioningAnchor"].clone();
    assert_eq!(
        provisioning_anchor_convergence_verdict(
            provisioning_anchor_test_local(55),
            &canonical(&authority),
        ),
        ProvisioningAnchorVerdict::Rejected(
            ProvisioningAnchorRejectionCode::SecondFullAnchorForbidden
        )
    );
}
