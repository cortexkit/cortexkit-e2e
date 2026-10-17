use super::*;

impl ProvisioningAnchorRejection {
    pub(super) fn new(code: ProvisioningAnchorRejectionCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

pub(super) fn provisioning_anchor_rejection(
    code: ProvisioningAnchorRejectionCode,
    detail: impl Into<String>,
) -> ProvisioningAnchorRejection {
    ProvisioningAnchorRejection::new(code, detail)
}

impl ProvisioningAnchorMetadata {
    pub(super) fn from_file(file: &File) -> Result<Self, ProvisioningAnchorRejection> {
        let metadata = file.metadata().map_err(|error| {
            provisioning_anchor_rejection(
                ProvisioningAnchorRejectionCode::OpenFailed,
                format!("cannot inspect local provisioning-anchor descriptor: {error}"),
            )
        })?;
        let mode = metadata.mode();
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            node_type: mode & FILE_TYPE_MASK,
            uid: metadata.uid(),
            gid: metadata.gid(),
            permissions: mode & 0o777,
            special_bits: mode & 0o7000,
            nlink: metadata.nlink(),
            size: metadata.size(),
            modified_seconds: metadata.mtime(),
            modified_nanoseconds: metadata.mtime_nsec(),
            changed_seconds: metadata.ctime(),
            changed_nanoseconds: metadata.ctime_nsec(),
        })
    }
}

pub(super) fn assert_provisioning_anchor_descriptor_flags(
    file: &File,
) -> Result<(), ProvisioningAnchorRejection> {
    let status_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if status_flags < 0 {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::OpenFailed,
            format!(
                "cannot inspect local provisioning-anchor status flags: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    if status_flags & libc::O_ACCMODE != libc::O_RDONLY {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::DescriptorNotReadOnly,
            "local provisioning-anchor descriptor is not O_RDONLY",
        ));
    }
    let descriptor_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
    if descriptor_flags < 0 {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::OpenFailed,
            format!(
                "cannot inspect local provisioning-anchor descriptor flags: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    if descriptor_flags & libc::FD_CLOEXEC == 0 {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::DescriptorNotCloseOnExec,
            "local provisioning-anchor descriptor is not O_CLOEXEC",
        ));
    }
    Ok(())
}

pub(super) fn assert_provisioning_anchor_metadata(
    metadata: &ProvisioningAnchorMetadata,
    required_owner: (u32, u32),
) -> Result<(), ProvisioningAnchorRejection> {
    if (metadata.uid, metadata.gid) != required_owner {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::OwnerMismatch,
            "local provisioning anchor must be owned by root:root",
        ));
    }
    if metadata.node_type != REGULAR_FILE_TYPE {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::RegularFileRequired,
            "local provisioning anchor must be a regular file",
        ));
    }
    if metadata.permissions != 0o444 {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::ModeMismatch,
            "local provisioning anchor permissions must be exactly 0444",
        ));
    }
    if metadata.special_bits != 0 {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::SpecialBitsPresent,
            "local provisioning anchor must not carry setuid, setgid, or sticky bits",
        ));
    }
    if metadata.nlink != 1 {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::LinkCountMismatch,
            "local provisioning anchor link count must be exactly one",
        ));
    }
    if metadata.size > MAX_LOCAL_PROVISIONING_ANCHOR_BYTES as u64 {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::SizeLimitExceeded,
            "local provisioning anchor exceeds 8 KiB",
        ));
    }
    Ok(())
}

pub(super) fn assert_provisioning_anchor_metadata_stable(
    before: &ProvisioningAnchorMetadata,
    after: &ProvisioningAnchorMetadata,
) -> Result<(), ProvisioningAnchorRejection> {
    if before != after {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::MetadataChanged,
            "local provisioning-anchor metadata changed across descriptor reads",
        ));
    }
    Ok(())
}

pub(super) fn assert_provisioning_anchor_bytes_stable(
    first_read: &[u8],
    second_read: &[u8],
) -> Result<(), ProvisioningAnchorRejection> {
    if first_read != second_read {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::BytesChanged,
            "local provisioning-anchor bytes changed across descriptor reads",
        ));
    }
    Ok(())
}

pub(super) fn read_provisioning_anchor_descriptor_bytes(
    file: &mut File,
) -> Result<Vec<u8>, ProvisioningAnchorRejection> {
    file.seek(SeekFrom::Start(0)).map_err(|error| {
        provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::OpenFailed,
            format!("cannot seek local provisioning-anchor descriptor: {error}"),
        )
    })?;
    let mut bytes = Vec::new();
    file.take((MAX_LOCAL_PROVISIONING_ANCHOR_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            provisioning_anchor_rejection(
                ProvisioningAnchorRejectionCode::OpenFailed,
                format!("cannot read local provisioning-anchor descriptor: {error}"),
            )
        })?;
    if bytes.len() > MAX_LOCAL_PROVISIONING_ANCHOR_BYTES {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::SizeLimitExceeded,
            "local provisioning anchor exceeds 8 KiB",
        ));
    }
    Ok(bytes)
}

pub(super) fn strict_canonical_provisioning_json(
    bytes: &[u8],
    maximum: usize,
    size_code: ProvisioningAnchorRejectionCode,
) -> Result<Value, ProvisioningAnchorRejection> {
    if bytes.is_empty() || bytes.len() > maximum {
        return Err(provisioning_anchor_rejection(
            size_code,
            "provisioning JSON exceeds its exact byte cap",
        ));
    }
    match canonicalize_bootstrap_v2_for_parity(
        bytes,
        BootstrapV2SourceFormatForParity::CanonicalJson,
    ) {
        BootstrapV2CanonicalizationResultForParity::Canonicalized {
            canonical_bytes, ..
        } => {
            if canonical_bytes != bytes {
                return Err(provisioning_anchor_rejection(
                    ProvisioningAnchorRejectionCode::CanonicalJsonMismatch,
                    "provisioning JSON is not byte-equal to CanonicalJsonV2",
                ));
            }
            serde_json::from_slice(bytes).map_err(|error| {
                provisioning_anchor_rejection(
                    ProvisioningAnchorRejectionCode::InvalidJson,
                    format!("provisioning JSON cannot be parsed: {error}"),
                )
            })
        }
        BootstrapV2CanonicalizationResultForParity::Rejected { error, .. } => {
            let code = match error.code {
                BootstrapV2ParityErrorCode::DuplicateJsonKey => {
                    ProvisioningAnchorRejectionCode::DuplicateJsonKey
                }
                BootstrapV2ParityErrorCode::JsonForbiddenLoneSurrogate => {
                    ProvisioningAnchorRejectionCode::LoneSurrogate
                }
                _ => ProvisioningAnchorRejectionCode::InvalidJson,
            };
            Err(provisioning_anchor_rejection(
                code,
                format!("provisioning JSON parser rejected with {:?}", error.code),
            ))
        }
    }
}

pub(super) fn assert_closed_provisioning_schema(
    value: &Value,
    schema_source: &str,
    code: ProvisioningAnchorRejectionCode,
    label: &str,
) -> Result<(), ProvisioningAnchorRejection> {
    let schema: Value = serde_json::from_str(schema_source).map_err(|error| {
        provisioning_anchor_rejection(code, format!("{label} schema cannot be parsed: {error}"))
    })?;
    let validator = jsonschema::draft7::new(&schema).map_err(|error| {
        provisioning_anchor_rejection(code, format!("{label} schema cannot compile: {error}"))
    })?;
    let errors = validator
        .iter_errors(value)
        .map(|error| format!("{} {error}", error.instance_path()))
        .collect::<Vec<_>>();
    if !errors.is_empty() {
        return Err(provisioning_anchor_rejection(
            code,
            format!("{label} violates its closed schema: {}", errors.join("; ")),
        ));
    }
    Ok(())
}

pub(super) fn provisioning_anchor_without_field(
    value: &Value,
    field_name: &str,
) -> Result<Value, ProvisioningAnchorRejection> {
    let mut fields = value.as_object().cloned().ok_or_else(|| {
        provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::SchemaViolation,
            "local provisioning anchor is not an object",
        )
    })?;
    fields.remove(field_name);
    Ok(Value::Object(fields))
}

pub(super) fn verify_local_provisioning_anchor_value(
    value: &Value,
) -> Result<(TrustedBootstrapKey, String), ProvisioningAnchorRejection> {
    let key = value
        .get("provisionerKey")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            provisioning_anchor_rejection(
                ProvisioningAnchorRejectionCode::SchemaViolation,
                "local provisioning anchor has no provisioner key object",
            )
        })?;
    let role = key.get("role").and_then(Value::as_str).unwrap_or_default();
    if role != "HostPromotionProvisioner" {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::ProvisionerRoleMismatch,
            "local provisioning anchor key role is not HostPromotionProvisioner",
        ));
    }
    let algorithm = key
        .get("algorithm")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if algorithm != "Ed25519" {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::ProvisionerAlgorithmMismatch,
            "local provisioning anchor key algorithm is not Ed25519",
        ));
    }
    let key_id = key.get("keyId").and_then(Value::as_str).unwrap_or_default();
    if key_id.is_empty() {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::ProvisionerKeyIdMissing,
            "local provisioning anchor provisioner key ID is empty",
        ));
    }
    let spki_der_base64 = key
        .get("spkiDerBase64")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let spki_der = BASE64.decode(spki_der_base64).map_err(|_| {
        provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::MalformedProvisionerSpki,
            "local provisioning anchor SPKI is not base64",
        )
    })?;
    if BASE64.encode(&spki_der) != spki_der_base64 {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::MalformedProvisionerSpki,
            "local provisioning anchor SPKI is not canonical base64",
        ));
    }
    validate_trusted_bootstrap_key_material(algorithm, &spki_der).map_err(|rejection| {
        provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::MalformedProvisionerSpki,
            format!("local provisioning anchor SPKI was rejected by the {rejection:?} arm"),
        )
    })?;
    let spki_sha256 = key
        .get("spkiSha256")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if digest(&spki_der) != spki_sha256 {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::ProvisionerSpkiDigestMismatch,
            "local provisioning anchor SPKI digest does not match its canonical DER",
        ));
    }
    let key_value = Value::Object(key.clone());
    let expected_key_digest =
        domain_digest(PROVISIONER_KEY_DIGEST_DOMAIN, &key_value).map_err(|error| {
            provisioning_anchor_rejection(
                ProvisioningAnchorRejectionCode::ProvisionerKeyDigestMismatch,
                error.0,
            )
        })?;
    if value.get("provisionerKeyDigest").and_then(Value::as_str)
        != Some(expected_key_digest.as_str())
    {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::ProvisionerKeyDigestMismatch,
            "local provisioning anchor provisioner-key domain digest is incorrect",
        ));
    }
    let anchor_preimage =
        provisioning_anchor_without_field(value, "hostPromotionProvisioningAnchorSha256")?;
    let expected_anchor_digest = domain_digest(PROVISIONING_ANCHOR_DIGEST_DOMAIN, &anchor_preimage)
        .map_err(|error| {
            provisioning_anchor_rejection(
                ProvisioningAnchorRejectionCode::AnchorDigestMismatch,
                error.0,
            )
        })?;
    if value
        .get("hostPromotionProvisioningAnchorSha256")
        .and_then(Value::as_str)
        != Some(expected_anchor_digest.as_str())
    {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::AnchorDigestMismatch,
            "local provisioning-anchor domain digest is incorrect",
        ));
    }
    assert_closed_provisioning_schema(
        value,
        HOST_PROMOTION_PROVISIONING_ANCHOR_SCHEMA,
        ProvisioningAnchorRejectionCode::SchemaViolation,
        "local provisioning anchor",
    )?;
    Ok((
        TrustedBootstrapKey {
            role: role.to_owned(),
            key_id: key_id.to_owned(),
            spki_sha256: spki_sha256.to_owned(),
            algorithm: algorithm.to_owned(),
            spki_der,
        },
        expected_anchor_digest,
    ))
}

impl VerifiedLocalProvisioningAnchor {
    pub(super) fn sidecar_signing_key_enrollment_public_keys(
        &self,
    ) -> SidecarSigningKeyEnrollmentPublicKeys {
        SidecarSigningKeyEnrollmentPublicKeys {
            provisioner_key: self.provisioner_key.clone(),
            runner_key: None,
            host_witness_key: None,
        }
    }
}

pub(super) fn verify_opened_local_provisioning_anchor(
    mut file: File,
    required_owner: (u32, u32),
) -> Result<VerifiedLocalProvisioningAnchor, ProvisioningAnchorRejection> {
    assert_provisioning_anchor_descriptor_flags(&file)?;
    let before = ProvisioningAnchorMetadata::from_file(&file)?;
    assert_provisioning_anchor_metadata(&before, required_owner)?;
    let first_read = read_provisioning_anchor_descriptor_bytes(&mut file)?;
    let second_read = read_provisioning_anchor_descriptor_bytes(&mut file)?;
    let after = ProvisioningAnchorMetadata::from_file(&file)?;
    assert_provisioning_anchor_metadata_stable(&before, &after)?;
    assert_provisioning_anchor_bytes_stable(&first_read, &second_read)?;
    let value = strict_canonical_provisioning_json(
        &first_read,
        MAX_LOCAL_PROVISIONING_ANCHOR_BYTES,
        ProvisioningAnchorRejectionCode::SizeLimitExceeded,
    )?;
    let (provisioner_key, anchor_digest) = verify_local_provisioning_anchor_value(&value)?;
    Ok(VerifiedLocalProvisioningAnchor {
        canonical_bytes: CanonicalBytesV2 {
            bytes: first_read.clone(),
            verified_projection: VerifiedLocalProvisioningAnchorProjection,
            binding: PhantomData,
        },
        descriptor: DescriptorObservationV2 {
            bytes: first_read,
            role: PhantomData,
        },
        provisioner_key,
        anchor_digest,
    })
}

pub(super) fn open_provisioning_anchor_descriptor(
    path: &Path,
) -> Result<File, ProvisioningAnchorRejection> {
    let path_bytes = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::OpenFailed,
            "local provisioning-anchor path contains NUL",
        )
    })?;
    let descriptor = unsafe {
        libc::open(
            path_bytes.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if descriptor < 0 {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::OpenFailed,
            format!(
                "cannot open local provisioning anchor: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

pub(super) fn read_local_provisioning_anchor_at_fixed_path(
    path: &Path,
) -> Result<VerifiedLocalProvisioningAnchor, ProvisioningAnchorRejection> {
    if path != Path::new(LOCAL_PROVISIONING_ANCHOR_PATH) {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::AlternatePath,
            "local provisioning anchor may only be read from its fixed path",
        ));
    }
    let file = open_provisioning_anchor_descriptor(path)?;
    verify_opened_local_provisioning_anchor(file, (0, 0))
}

/// Opens the fixed local trust root without accepting a path or promotion payload from its caller.
pub(super) fn read_local_provisioning_anchor_before_promotion()
-> Result<VerifiedLocalProvisioningAnchor, ProvisioningAnchorRejection> {
    read_local_provisioning_anchor_at_fixed_path(Path::new(LOCAL_PROVISIONING_ANCHOR_PATH))
}

pub(super) fn verify_provisioning_anchor_convergence(
    local_anchor: VerifiedLocalProvisioningAnchor,
    authority_bytes: &[u8],
) -> Result<VerifiedProvisioningAnchorRoot, ProvisioningAnchorRejection> {
    let authority = strict_canonical_provisioning_json(
        authority_bytes,
        MAX_HOST_PROMOTION_AUTHORITY_BYTES,
        ProvisioningAnchorRejectionCode::AuthoritySchemaViolation,
    )?;
    let authority_object = authority.as_object().ok_or_else(|| {
        provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::AuthoritySchemaViolation,
            "HostPromotionAuthority is not an object",
        )
    })?;
    if authority_object.contains_key("callerKeyring") {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::CallerKeyringForbidden,
            "HostPromotionAuthority cannot supply a provisioning keyring",
        ));
    }
    if !authority_object
        .get("provisioningAnchor")
        .is_some_and(Value::is_object)
    {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::DigestOnlyAnchorForbidden,
            "HostPromotionAuthority must carry the one complete provisioning anchor",
        ));
    }
    if authority_object.contains_key("secondProvisioningAnchor")
        || authority_object.contains_key("provisioningAnchors")
    {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::SecondFullAnchorForbidden,
            "HostPromotionAuthority cannot carry a second provisioning anchor",
        ));
    }
    assert_closed_provisioning_schema(
        &authority,
        HOST_PROMOTION_AUTHORITY_SCHEMA,
        ProvisioningAnchorRejectionCode::AuthoritySchemaViolation,
        "HostPromotionAuthority",
    )?;
    let wrapper = authority_object["provisioningAnchor"]
        .as_object()
        .expect("closed authority schema requires a provisioning-anchor object");
    let encoded = wrapper["bytesBase64"]
        .as_str()
        .expect("closed CanonicalBytesV2 schema requires bytesBase64");
    let transmitted_anchor = BASE64.decode(encoded).map_err(|_| {
        provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::AuthorityAnchorWrapperMismatch,
            "authority provisioning-anchor bytes are not base64",
        )
    })?;
    let wrapper_length = wrapper["byteLength"]
        .as_u64()
        .expect("closed CanonicalBytesV2 schema requires byteLength");
    let wrapper_sha256 = wrapper["sha256"]
        .as_str()
        .expect("closed CanonicalBytesV2 schema requires sha256");
    if BASE64.encode(&transmitted_anchor) != encoded
        || transmitted_anchor.len() > MAX_LOCAL_PROVISIONING_ANCHOR_BYTES
        || u64::try_from(transmitted_anchor.len()).ok() != Some(wrapper_length)
        || digest(&transmitted_anchor) != wrapper_sha256
    {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::AuthorityAnchorWrapperMismatch,
            "authority provisioning-anchor CanonicalBytesV2 wrapper is inconsistent",
        ));
    }
    if transmitted_anchor != local_anchor.descriptor.bytes {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::AuthorityAnchorBytesMismatch,
            "authority provisioning anchor is not byte-identical to the local descriptor read",
        ));
    }
    Ok(VerifiedProvisioningAnchorRoot {
        local_anchor,
        authority_bytes: authority_bytes.to_vec(),
    })
}
