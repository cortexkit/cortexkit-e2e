use super::*;

pub(super) fn sidecar_signing_key_rejection(
    code: SidecarSigningKeyRejectionCode,
    detail: impl Into<String>,
) -> SidecarSigningKeyRejection {
    SidecarSigningKeyRejection {
        code,
        detail: detail.into(),
    }
}

impl VerifiedSidecarSigningKey {
    pub(super) fn trusted_public(&self) -> &TrustedBootstrapKey {
        &self.current_key
    }

    pub(super) fn session_anchor_authority(&self) -> SidecarSessionAnchorAuthority {
        SidecarSessionAnchorAuthority {
            current_key: self.current_key.clone(),
            superseded_keys: self.superseded_keys.clone(),
            revoked_keys: self.revoked_keys.clone(),
        }
    }

    pub(super) fn sign_session_anchor(
        &self,
        unsigned_anchor: &Value,
    ) -> Result<[u8; 64], SidecarSessionAnchorRejection> {
        let preimage = session_anchor_signature_preimage(unsigned_anchor)?;
        Ok(SigningKey::from_bytes(&self.seed)
            .sign(&preimage)
            .to_bytes())
    }
}

pub(super) fn sidecar_signing_key_signature_preimage(
    domain: &str,
    value: &Value,
) -> Result<Vec<u8>, SidecarSigningKeyRejection> {
    let payload = canonical(value);
    let length = u32::try_from(payload.len()).map_err(|_| {
        sidecar_signing_key_rejection(
            SidecarSigningKeyRejectionCode::CorruptPublicBundle,
            "sidecar signing-key signature payload exceeds u32",
        )
    })?;
    let mut preimage = domain.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&length.to_be_bytes());
    preimage.extend_from_slice(&payload);
    Ok(preimage)
}

pub(super) fn sidecar_signing_key_exact_fields(value: &Value, fields: &[&str]) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    object.keys().map(String::as_str).collect::<BTreeSet<_>>()
        == fields.iter().copied().collect::<BTreeSet<_>>()
}

pub(super) fn parse_sidecar_signing_public_key(
    value: &Value,
    code: SidecarSigningKeyRejectionCode,
) -> Result<TrustedBootstrapKey, SidecarSigningKeyRejection> {
    const FIELDS: [&str; 5] = ["role", "keyId", "spkiDerBase64", "spkiSha256", "algorithm"];
    if !sidecar_signing_key_exact_fields(value, &FIELDS)
        || value.get("role").and_then(Value::as_str) != Some("SidecarAnchorSigningKey")
        || value.get("algorithm").and_then(Value::as_str) != Some("Ed25519")
    {
        return Err(sidecar_signing_key_rejection(
            code,
            "sidecar signing public key has the wrong closed shape, role, or algorithm",
        ));
    }
    let encoded_spki = value
        .get("spkiDerBase64")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let spki_der = BASE64.decode(encoded_spki).map_err(|_| {
        sidecar_signing_key_rejection(code, "sidecar signing-key SPKI is not base64")
    })?;
    let spki_sha256 = value
        .get("spkiSha256")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let key_id = value
        .get("keyId")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if BASE64.encode(&spki_der) != encoded_spki
        || digest(&spki_der) != spki_sha256
        || key_id != format!("sidecar-anchor:{spki_sha256}")
    {
        return Err(sidecar_signing_key_rejection(
            code,
            "sidecar signing public key identity does not match its exact SPKI",
        ));
    }
    trusted_bootstrap_key_from_parts(
        "SidecarAnchorSigningKey",
        key_id,
        spki_sha256,
        "Ed25519",
        spki_der,
    )
    .map_err(|rejection| {
        sidecar_signing_key_rejection(
            code,
            format!("sidecar signing public key was rejected by the {rejection:?} arm"),
        )
    })
}

pub(super) fn signing_metadata_matches_key(signature: &Value, key: &TrustedBootstrapKey) -> bool {
    signature.get("role").and_then(Value::as_str) == Some(key.role.as_str())
        && signature.get("keyId").and_then(Value::as_str) == Some(key.key_id.as_str())
        && signature.get("spkiDerBase64").and_then(Value::as_str)
            == Some(BASE64.encode(&key.spki_der).as_str())
        && signature.get("spkiSha256").and_then(Value::as_str) == Some(key.spki_sha256.as_str())
        && signature.get("algorithm").and_then(Value::as_str) == Some(key.algorithm.as_str())
}

pub(super) fn verify_sidecar_signing_key_issuer(
    bundle: &Value,
    enrollment: &SidecarSigningKeyEnrollmentPublicKeys,
) -> Result<(), SidecarSigningKeyRejection> {
    let signature = bundle.get("provisionerSignature").unwrap_or(&Value::Null);
    if signature.get("role").and_then(Value::as_str) != Some("HostPromotionProvisioner") {
        let enrolled_non_issuer = enrollment
            .runner_key
            .as_ref()
            .is_some_and(|key| signing_metadata_matches_key(signature, key))
            || enrollment
                .host_witness_key
                .as_ref()
                .is_some_and(|key| signing_metadata_matches_key(signature, key));
        return Err(sidecar_signing_key_rejection(
            SidecarSigningKeyRejectionCode::WrongSignerClass,
            if enrolled_non_issuer {
                "an enrolled non-issuer key cannot issue sidecar anchor signing power"
            } else {
                "sidecar signing-key issuer role is not HostPromotionProvisioner"
            },
        ));
    }
    assert_provisioner_signature_metadata(signature, &enrollment.provisioner_key).map_err(
        |error| {
            sidecar_signing_key_rejection(
                SidecarSigningKeyRejectionCode::IssuerKeyNotEnrolled,
                format!(
                    "sidecar signing-key issuer does not equal the enrolled provisioner: {}",
                    error.detail
                ),
            )
        },
    )?;
    let encoded_signature = signature
        .get("signatureBase64")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let signature_bytes = BASE64.decode(encoded_signature).map_err(|_| {
        sidecar_signing_key_rejection(
            SidecarSigningKeyRejectionCode::ProvisionerSignatureInvalid,
            "sidecar signing-key provisioner signature is not base64",
        )
    })?;
    if BASE64.encode(&signature_bytes) != encoded_signature {
        return Err(sidecar_signing_key_rejection(
            SidecarSigningKeyRejectionCode::ProvisionerSignatureInvalid,
            "sidecar signing-key provisioner signature is not canonical base64",
        ));
    }
    let mut unsigned = bundle
        .as_object()
        .expect("closed sidecar signing-key bundle is an object")
        .clone();
    unsigned.remove("provisionerSignature");
    let preimage = sidecar_signing_key_signature_preimage(
        SIDECAR_SIGNING_KEY_BUNDLE_SIGNATURE_DOMAIN,
        &Value::Object(unsigned),
    )?;
    verify_trusted_bootstrap_signature(&enrollment.provisioner_key, &preimage, &signature_bytes)
        .map_err(|rejection| {
            sidecar_signing_key_rejection(
                SidecarSigningKeyRejectionCode::ProvisionerSignatureInvalid,
                format!("sidecar signing-key provisioner signature failed: {rejection:?}"),
            )
        })
}

pub(super) fn verified_sidecar_signing_key_history(
    bundle: &Value,
    current_key: &TrustedBootstrapKey,
) -> Result<VerifiedSidecarSigningKeyHistory, SidecarSigningKeyRejection> {
    let superseded = bundle
        .get("supersededKeys")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            sidecar_signing_key_rejection(
                SidecarSigningKeyRejectionCode::HistoryInvalid,
                "sidecar signing-key supersession history is not an array",
            )
        })?;
    let revoked = bundle
        .get("revokedKeys")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            sidecar_signing_key_rejection(
                SidecarSigningKeyRejectionCode::HistoryInvalid,
                "sidecar signing-key revocation history is not an array",
            )
        })?;
    let mut superseded_keys = BTreeMap::new();
    let mut successors = BTreeMap::new();
    for record in superseded {
        const FIELDS: [&str; 3] = ["key", "supersededByKeyId", "supersessionProvenanceSha256"];
        if !sidecar_signing_key_exact_fields(record, &FIELDS) {
            return Err(sidecar_signing_key_rejection(
                SidecarSigningKeyRejectionCode::HistoryInvalid,
                "sidecar signing-key supersession record is not closed",
            ));
        }
        let key = parse_sidecar_signing_public_key(
            record.get("key").unwrap_or(&Value::Null),
            SidecarSigningKeyRejectionCode::HistoryInvalid,
        )?;
        let successor = record
            .get("supersededByKeyId")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                sidecar_signing_key_rejection(
                    SidecarSigningKeyRejectionCode::HistoryInvalid,
                    "sidecar signing-key supersession has no successor identity",
                )
            })?;
        let mut preimage = record
            .as_object()
            .expect("closed supersession record is an object")
            .clone();
        preimage.remove("supersessionProvenanceSha256");
        let expected = domain_digest(
            SIDECAR_SIGNING_KEY_SUPERSESSION_PROVENANCE_DOMAIN,
            &Value::Object(preimage),
        )
        .map_err(|error| {
            sidecar_signing_key_rejection(SidecarSigningKeyRejectionCode::HistoryInvalid, error.0)
        })?;
        if record
            .get("supersessionProvenanceSha256")
            .and_then(Value::as_str)
            != Some(expected.as_str())
            || key.key_id == successor
            || superseded_keys
                .insert(key.key_id.clone(), key.clone())
                .is_some()
        {
            return Err(sidecar_signing_key_rejection(
                SidecarSigningKeyRejectionCode::HistoryInvalid,
                "sidecar signing-key supersession provenance is invalid or duplicated",
            ));
        }
        successors.insert(key.key_id, successor.to_owned());
    }
    let mut revoked_keys = BTreeMap::new();
    for record in revoked {
        const FIELDS: [&str; 2] = ["key", "revocationProvenanceSha256"];
        if !sidecar_signing_key_exact_fields(record, &FIELDS) {
            return Err(sidecar_signing_key_rejection(
                SidecarSigningKeyRejectionCode::HistoryInvalid,
                "sidecar signing-key revocation record is not closed",
            ));
        }
        let key = parse_sidecar_signing_public_key(
            record.get("key").unwrap_or(&Value::Null),
            SidecarSigningKeyRejectionCode::HistoryInvalid,
        )?;
        let mut preimage = record
            .as_object()
            .expect("closed revocation record is an object")
            .clone();
        preimage.remove("revocationProvenanceSha256");
        let expected = domain_digest(
            SIDECAR_SIGNING_KEY_REVOCATION_PROVENANCE_DOMAIN,
            &Value::Object(preimage),
        )
        .map_err(|error| {
            sidecar_signing_key_rejection(SidecarSigningKeyRejectionCode::HistoryInvalid, error.0)
        })?;
        if record
            .get("revocationProvenanceSha256")
            .and_then(Value::as_str)
            != Some(expected.as_str())
            || revoked_keys.insert(key.key_id.clone(), key).is_some()
        {
            return Err(sidecar_signing_key_rejection(
                SidecarSigningKeyRejectionCode::HistoryInvalid,
                "sidecar signing-key revocation provenance is invalid or duplicated",
            ));
        }
    }
    if superseded_keys.contains_key(&current_key.key_id)
        || revoked_keys.contains_key(&current_key.key_id)
        || superseded_keys
            .keys()
            .any(|key_id| revoked_keys.contains_key(key_id))
    {
        return Err(sidecar_signing_key_rejection(
            SidecarSigningKeyRejectionCode::HistoryInvalid,
            "sidecar signing key appears in more than one trust state",
        ));
    }
    for key_id in superseded_keys.keys() {
        let mut visited = BTreeSet::new();
        let mut cursor = key_id.as_str();
        loop {
            if !visited.insert(cursor.to_owned()) {
                return Err(sidecar_signing_key_rejection(
                    SidecarSigningKeyRejectionCode::HistoryInvalid,
                    "sidecar signing-key supersession provenance contains a cycle",
                ));
            }
            let successor = successors.get(cursor).ok_or_else(|| {
                sidecar_signing_key_rejection(
                    SidecarSigningKeyRejectionCode::HistoryInvalid,
                    "sidecar signing-key supersession provenance is incomplete",
                )
            })?;
            if successor == &current_key.key_id {
                break;
            }
            if !superseded_keys.contains_key(successor) {
                return Err(sidecar_signing_key_rejection(
                    SidecarSigningKeyRejectionCode::HistoryInvalid,
                    "sidecar signing-key supersession does not terminate at the current key",
                ));
            }
            cursor = successor;
        }
    }
    Ok(VerifiedSidecarSigningKeyHistory {
        superseded_keys,
        revoked_keys,
    })
}

pub(super) fn verify_sidecar_signing_key_delivery(
    enrollment: &SidecarSigningKeyEnrollmentPublicKeys,
    expected_campaign_id: &str,
    public_bundle_bytes: &[u8],
    secret_bytes: &[u8],
) -> Result<VerifiedSidecarSigningKey, SidecarSigningKeyRejection> {
    if public_bundle_bytes.is_empty()
        || public_bundle_bytes.len() > MAX_SIDECAR_SIGNING_KEY_BUNDLE_BYTES
    {
        return Err(sidecar_signing_key_rejection(
            SidecarSigningKeyRejectionCode::CorruptPublicBundle,
            "sidecar signing-key public bundle exceeds its exact byte cap",
        ));
    }
    let bundle: Value = match canonicalize_bootstrap_v2_for_parity(
        public_bundle_bytes,
        BootstrapV2SourceFormatForParity::CanonicalJson,
    ) {
        BootstrapV2CanonicalizationResultForParity::Canonicalized {
            canonical_bytes, ..
        } if canonical_bytes == public_bundle_bytes => serde_json::from_slice(public_bundle_bytes)
            .map_err(|error| {
                sidecar_signing_key_rejection(
                    SidecarSigningKeyRejectionCode::CorruptPublicBundle,
                    format!("sidecar signing-key public bundle is not JSON: {error}"),
                )
            })?,
        BootstrapV2CanonicalizationResultForParity::Canonicalized { .. }
        | BootstrapV2CanonicalizationResultForParity::Rejected { .. } => {
            return Err(sidecar_signing_key_rejection(
                SidecarSigningKeyRejectionCode::CorruptPublicBundle,
                "sidecar signing-key public bundle is not exact CanonicalJsonV2",
            ));
        }
    };
    const FIELDS: [&str; 7] = [
        "schemaVersion",
        "tag",
        "campaignId",
        "currentKey",
        "supersededKeys",
        "revokedKeys",
        "provisionerSignature",
    ];
    if !sidecar_signing_key_exact_fields(&bundle, &FIELDS)
        || bundle.get("schemaVersion").and_then(Value::as_str)
            != Some(SIDECAR_SIGNING_KEY_BUNDLE_SCHEMA)
        || bundle.get("tag").and_then(Value::as_str) != Some("SidecarAnchorSigningKeyBundle")
    {
        return Err(sidecar_signing_key_rejection(
            SidecarSigningKeyRejectionCode::CorruptPublicBundle,
            "sidecar signing-key public bundle has the wrong closed schema or tag",
        ));
    }
    verify_sidecar_signing_key_issuer(&bundle, enrollment)?;
    let campaign_id = bundle
        .get("campaignId")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            sidecar_signing_key_rejection(
                SidecarSigningKeyRejectionCode::CorruptPublicBundle,
                "sidecar signing-key public bundle has no campaign id",
            )
        })?;
    if campaign_id != expected_campaign_id {
        return Err(sidecar_signing_key_rejection(
            SidecarSigningKeyRejectionCode::CampaignMismatch,
            "sidecar signing key was issued for another campaign",
        ));
    }
    let current_key = parse_sidecar_signing_public_key(
        bundle.get("currentKey").unwrap_or(&Value::Null),
        SidecarSigningKeyRejectionCode::CurrentKeyInvalid,
    )?;
    let history = verified_sidecar_signing_key_history(&bundle, &current_key)?;
    if secret_bytes.len() != SIDECAR_SIGNING_KEY_SECRET_BYTES {
        return Err(sidecar_signing_key_rejection(
            SidecarSigningKeyRejectionCode::CorruptSecretBytes,
            "sidecar signing-key secret is not exactly 32 bytes",
        ));
    }
    let mut seed = Zeroizing::new([0_u8; SIDECAR_SIGNING_KEY_SECRET_BYTES]);
    seed.copy_from_slice(secret_bytes);
    let signing_key = SigningKey::from_bytes(&seed);
    let mut spki_der = SPKI_PREFIX.to_vec();
    spki_der.extend_from_slice(signing_key.verifying_key().as_bytes());
    if current_key.spki_der != spki_der
        || current_key.spki_sha256 != digest(&spki_der)
        || current_key.key_id != format!("sidecar-anchor:{}", digest(&spki_der))
    {
        return Err(sidecar_signing_key_rejection(
            SidecarSigningKeyRejectionCode::SecretPublicKeyMismatch,
            "sidecar signing-key secret does not match the provisioner-attested public identity",
        ));
    }
    Ok(VerifiedSidecarSigningKey {
        seed,
        campaign_id: campaign_id.to_owned(),
        current_key,
        superseded_keys: history.superseded_keys,
        revoked_keys: history.revoked_keys,
    })
}

impl SidecarSigningKeyFileMetadata {
    pub(super) fn from_file(
        file: &File,
        code: SidecarSigningKeyRejectionCode,
        label: &str,
    ) -> Result<Self, SidecarSigningKeyRejection> {
        let metadata = file.metadata().map_err(|error| {
            sidecar_signing_key_rejection(code, format!("cannot inspect {label}: {error}"))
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

pub(super) fn assert_sidecar_signing_key_descriptor_flags(
    file: &File,
    code: SidecarSigningKeyRejectionCode,
    label: &str,
) -> Result<(), SidecarSigningKeyRejection> {
    let status_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    let descriptor_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
    if status_flags < 0
        || descriptor_flags < 0
        || status_flags & libc::O_ACCMODE != libc::O_RDONLY
        || descriptor_flags & libc::FD_CLOEXEC == 0
    {
        return Err(sidecar_signing_key_rejection(
            code,
            format!("{label} descriptor is not exact O_RDONLY and O_CLOEXEC"),
        ));
    }
    Ok(())
}

pub(super) fn open_sidecar_signing_key_directory(
    path: &Path,
    required_owner: (u32, u32),
) -> Result<File, SidecarSigningKeyRejection> {
    let encoded_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        sidecar_signing_key_rejection(
            SidecarSigningKeyRejectionCode::DirectoryOpenFailed,
            "sidecar signing-key directory path contains NUL",
        )
    })?;
    let descriptor = unsafe {
        libc::open(
            encoded_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if descriptor < 0 {
        return Err(sidecar_signing_key_rejection(
            SidecarSigningKeyRejectionCode::DirectoryOpenFailed,
            format!(
                "cannot open sidecar signing-key directory: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    let directory = unsafe { File::from_raw_fd(descriptor) };
    assert_sidecar_signing_key_descriptor_flags(
        &directory,
        SidecarSigningKeyRejectionCode::DirectoryDescriptorInvalid,
        "sidecar signing-key directory",
    )?;
    let metadata = SidecarSigningKeyFileMetadata::from_file(
        &directory,
        SidecarSigningKeyRejectionCode::DirectoryDescriptorInvalid,
        "sidecar signing-key directory",
    )?;
    if (metadata.uid, metadata.gid) != required_owner {
        return Err(sidecar_signing_key_rejection(
            SidecarSigningKeyRejectionCode::DirectoryOwnerMismatch,
            "sidecar signing-key directory is not owned by the sidecar",
        ));
    }
    if metadata.node_type != DIRECTORY_FILE_TYPE
        || metadata.permissions != 0o700
        || metadata.special_bits != 0
    {
        return Err(sidecar_signing_key_rejection(
            SidecarSigningKeyRejectionCode::DirectoryModeMismatch,
            "sidecar signing-key directory must be exactly 0700 without special bits",
        ));
    }
    Ok(directory)
}

pub(super) fn open_sidecar_signing_key_file(
    directory: &File,
    entry: &str,
    open_code: SidecarSigningKeyRejectionCode,
) -> Result<File, SidecarSigningKeyRejection> {
    let entry = CString::new(entry).expect("fixed sidecar signing-key entry has no NUL");
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            entry.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if descriptor < 0 {
        return Err(sidecar_signing_key_rejection(
            open_code,
            format!(
                "cannot open sidecar signing-key delivery file: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn read_sidecar_signing_key_file(
    directory: &File,
    entry: &str,
    required_owner: (u32, u32),
    maximum: usize,
    open_code: SidecarSigningKeyRejectionCode,
    descriptor_code: SidecarSigningKeyRejectionCode,
    owner_code: SidecarSigningKeyRejectionCode,
    mode_code: SidecarSigningKeyRejectionCode,
    changed_code: SidecarSigningKeyRejectionCode,
    label: &str,
) -> Result<Vec<u8>, SidecarSigningKeyRejection> {
    let mut file = open_sidecar_signing_key_file(directory, entry, open_code)?;
    assert_sidecar_signing_key_descriptor_flags(&file, descriptor_code, label)?;
    let before = SidecarSigningKeyFileMetadata::from_file(&file, descriptor_code, label)?;
    if (before.uid, before.gid) != required_owner {
        return Err(sidecar_signing_key_rejection(
            owner_code,
            format!("{label} is not owned by the sidecar"),
        ));
    }
    if before.node_type != REGULAR_FILE_TYPE
        || before.permissions != 0o600
        || before.special_bits != 0
        || before.nlink != 1
        || before.size > u64::try_from(maximum).unwrap_or(u64::MAX)
    {
        return Err(sidecar_signing_key_rejection(
            mode_code,
            format!("{label} must be one bounded regular 0600 file without special bits"),
        ));
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(u64::try_from(maximum).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| {
            sidecar_signing_key_rejection(open_code, format!("cannot read {label}: {error}"))
        })?;
    let after = SidecarSigningKeyFileMetadata::from_file(&file, changed_code, label)?;
    if before != after
        || bytes.len() > maximum
        || u64::try_from(bytes.len()).ok() != Some(before.size)
    {
        return Err(sidecar_signing_key_rejection(
            changed_code,
            format!("{label} metadata changed across its bounded descriptor read"),
        ));
    }
    Ok(bytes)
}

pub(super) fn read_verified_sidecar_signing_key_from_directory(
    directory_path: &Path,
    required_owner: (u32, u32),
    enrollment: &SidecarSigningKeyEnrollmentPublicKeys,
    expected_campaign_id: &str,
) -> Result<VerifiedSidecarSigningKey, SidecarSigningKeyRejection> {
    let directory = open_sidecar_signing_key_directory(directory_path, required_owner)?;
    let public_bundle = read_sidecar_signing_key_file(
        &directory,
        SIDECAR_SIGNING_KEY_BUNDLE_ENTRY,
        required_owner,
        MAX_SIDECAR_SIGNING_KEY_BUNDLE_BYTES,
        SidecarSigningKeyRejectionCode::BundleOpenFailed,
        SidecarSigningKeyRejectionCode::BundleDescriptorInvalid,
        SidecarSigningKeyRejectionCode::BundleOwnerMismatch,
        SidecarSigningKeyRejectionCode::BundleModeMismatch,
        SidecarSigningKeyRejectionCode::BundleStorageChanged,
        "sidecar signing-key public bundle",
    )?;
    let secret = Zeroizing::new(read_sidecar_signing_key_file(
        &directory,
        SIDECAR_SIGNING_KEY_SECRET_ENTRY,
        required_owner,
        SIDECAR_SIGNING_KEY_SECRET_BYTES,
        SidecarSigningKeyRejectionCode::SecretOpenFailed,
        SidecarSigningKeyRejectionCode::SecretDescriptorInvalid,
        SidecarSigningKeyRejectionCode::SecretOwnerMismatch,
        SidecarSigningKeyRejectionCode::SecretModeMismatch,
        SidecarSigningKeyRejectionCode::SecretStorageChanged,
        "sidecar signing-key secret",
    )?);
    verify_sidecar_signing_key_delivery(enrollment, expected_campaign_id, &public_bundle, &secret)
}

pub(super) fn read_verified_sidecar_signing_key_at_fixed_path(
    path: &Path,
    enrollment: &SidecarSigningKeyEnrollmentPublicKeys,
    expected_campaign_id: &str,
) -> Result<VerifiedSidecarSigningKey, SidecarSigningKeyRejection> {
    if path != Path::new(LOCAL_SIDECAR_SIGNING_KEY_DIRECTORY_PATH) {
        return Err(sidecar_signing_key_rejection(
            SidecarSigningKeyRejectionCode::AlternatePath,
            "sidecar signing key may only be read from its fixed directory",
        ));
    }
    read_verified_sidecar_signing_key_from_directory(
        path,
        (SIDECAR_UID, SIDECAR_GID),
        enrollment,
        expected_campaign_id,
    )
}

pub(super) fn read_verified_sidecar_signing_key_before_bootstrap(
    enrollment: &SidecarSigningKeyEnrollmentPublicKeys,
    expected_campaign_id: &str,
) -> Result<VerifiedSidecarSigningKey, SidecarSigningKeyRejection> {
    read_verified_sidecar_signing_key_at_fixed_path(
        Path::new(LOCAL_SIDECAR_SIGNING_KEY_DIRECTORY_PATH),
        enrollment,
        expected_campaign_id,
    )
}

pub(super) fn sidecar_session_anchor_rejection(
    code: SidecarSessionAnchorRejectionCode,
    detail: impl Into<String>,
) -> SidecarSessionAnchorRejection {
    SidecarSessionAnchorRejection {
        code,
        detail: detail.into(),
    }
}

impl SidecarSessionAnchorAuthority {
    pub(super) fn resolve_signer(
        &self,
        key_id: &str,
        spki_sha256: &str,
    ) -> Result<(&TrustedBootstrapKey, SidecarSigningKeyDisposition), SidecarSessionAnchorRejection>
    {
        if self.current_key.key_id == key_id && self.current_key.spki_sha256 == spki_sha256 {
            return Ok((&self.current_key, SidecarSigningKeyDisposition::Current));
        }
        if let Some(key) = self.superseded_keys.get(key_id)
            && key.spki_sha256 == spki_sha256
        {
            return Ok((key, SidecarSigningKeyDisposition::SupersededWithProvenance));
        }
        if let Some(key) = self.revoked_keys.get(key_id)
            && key.spki_sha256 == spki_sha256
        {
            return Err(sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::RevokedSigningKey,
                "retained session anchor was signed by a revoked sidecar signing key",
            ));
        }
        Err(sidecar_session_anchor_rejection(
            SidecarSessionAnchorRejectionCode::SigningKeyNotEnrolled,
            "retained session anchor signer is absent from the provisioner-attested key history",
        ))
    }
}

pub(super) fn sidecar_session_anchor_campaign_id(
    marker: &VerifiedLocalActiveCampaignMarker,
) -> String {
    let value: Value = serde_json::from_slice(&marker.exact_fixed_bytes)
        .expect("verified local active-campaign marker remains JSON");
    value
        .get("campaignId")
        .and_then(Value::as_str)
        .expect("verified active-campaign schema requires campaignId")
        .to_owned()
}

impl ExplicitSessionGenesisCeremony {
    pub(super) fn from_local_marker(marker: &VerifiedLocalActiveCampaignMarker) -> Self {
        Self {
            campaign_id: sidecar_session_anchor_campaign_id(marker),
        }
    }
}

impl SessionAnchorReplayStart {
    pub(super) fn bootstrap_v2_replay_mode(
        &self,
    ) -> crate::aimock_v3_transport::BootstrapV2ReplayMode {
        match self {
            Self::Genesis(_) => crate::aimock_v3_transport::BootstrapV2ReplayMode::Genesis,
            Self::Retained(_) => crate::aimock_v3_transport::BootstrapV2ReplayMode::Retained,
        }
    }
}

pub(super) fn session_anchor_head_parts(
    head: &Value,
) -> Result<(&str, u64, u64, &str), SidecarSessionAnchorRejection> {
    const FIELDS: [&str; 5] = [
        "ledgerId",
        "fileIdentitySha256",
        "sequence",
        "endOffset",
        "headSha256",
    ];
    if !runner_ledger_exact_fields(head, &FIELDS)
        || head.get("ledgerId").and_then(Value::as_str) != Some(RunnerLedgerId::Session.as_str())
    {
        return Err(sidecar_session_anchor_rejection(
            SidecarSessionAnchorRejectionCode::CorruptAnchorBytes,
            "session anchor head is not the closed runner-session head shape",
        ));
    }
    let file_identity_sha256 = head
        .get("fileIdentitySha256")
        .and_then(Value::as_str)
        .filter(|value| is_lower_hex_64(value))
        .ok_or_else(|| {
            sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::CorruptAnchorBytes,
                "session anchor file identity digest is not lowercase SHA-256",
            )
        })?;
    let sequence = head
        .get("sequence")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::CorruptAnchorBytes,
                "session anchor sequence is not u64",
            )
        })?;
    let end_offset = head
        .get("endOffset")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::CorruptAnchorBytes,
                "session anchor end offset is not u64",
            )
        })?;
    let head_sha256 = head
        .get("headSha256")
        .and_then(Value::as_str)
        .filter(|value| is_lower_hex_64(value))
        .ok_or_else(|| {
            sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::CorruptAnchorBytes,
                "session anchor head digest is not lowercase SHA-256",
            )
        })?;
    Ok((file_identity_sha256, sequence, end_offset, head_sha256))
}

pub(super) fn session_anchor_signature_preimage(
    unsigned_anchor: &Value,
) -> Result<Vec<u8>, SidecarSessionAnchorRejection> {
    let payload = canonical(unsigned_anchor);
    let length = u32::try_from(payload.len()).map_err(|_| {
        sidecar_session_anchor_rejection(
            SidecarSessionAnchorRejectionCode::CorruptAnchorBytes,
            "session anchor signature payload exceeds u32",
        )
    })?;
    let mut preimage = SIDECAR_SESSION_ANCHOR_SIGNATURE_DOMAIN.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&length.to_be_bytes());
    preimage.extend_from_slice(&payload);
    Ok(preimage)
}

impl SidecarSessionAnchorStore {
    pub(super) fn under_receiver_lock(
        receiver_lock: &ReceiverLockGuard,
    ) -> Result<Self, SidecarSessionAnchorRejection> {
        receiver_lock
            .assert_identity_and_locks_held()
            .map_err(|error| {
                sidecar_session_anchor_rejection(
                    SidecarSessionAnchorRejectionCode::StorageInvalid,
                    format!("receiver lock is not live while opening anchor storage: {error}"),
                )
            })?;
        let directory = receiver_lock.root_directory.try_clone().map_err(|error| {
            sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::StorageInvalid,
                format!("could not duplicate locked Store directory: {error}"),
            )
        })?;
        assert_descriptor_cloexec(&directory, "session-anchor Store directory").map_err(
            |error| {
                sidecar_session_anchor_rejection(
                    SidecarSessionAnchorRejectionCode::StorageInvalid,
                    error.0,
                )
            },
        )?;
        let metadata = directory.metadata().map_err(|error| {
            sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::StorageInvalid,
                format!("could not inspect session-anchor Store directory: {error}"),
            )
        })?;
        if metadata.mode() & FILE_TYPE_MASK != DIRECTORY_FILE_TYPE
            || metadata.mode() & 0o7777 != 0o750
            || metadata.uid() != receiver_lock.owner.uid
            || metadata.gid() != receiver_lock.owner.gid
        {
            return Err(sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::StorageInvalid,
                "session-anchor Store directory type, mode, or owner drifted",
            ));
        }
        Ok(Self {
            identity: SidecarSessionAnchorStoreIdentity {
                device: metadata.dev(),
                inode: metadata.ino(),
            },
            directory,
            owner: receiver_lock.owner,
        })
    }

    pub(super) fn begin_explicit_genesis(
        &self,
        ceremony: ExplicitSessionGenesisCeremony,
    ) -> Result<SessionAnchorReplayStart, SidecarSessionAnchorRejection> {
        let name = CString::new(SIDECAR_SESSION_ANCHOR_ENTRY)
            .expect("fixed session-anchor entry contains no NUL");
        let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
        let result = unsafe {
            libc::fstatat(
                self.directory.as_raw_fd(),
                name.as_ptr(),
                metadata.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if result == 0 {
            return Err(sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::GenesisAlreadyEstablished,
                "explicit genesis refused because retained anchor state already exists",
            ));
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENOENT) {
            return Err(sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::StorageInvalid,
                format!("could not inspect session-anchor genesis slot: {error}"),
            ));
        }
        Ok(SessionAnchorReplayStart::Genesis(
            ExplicitSessionGenesisWitness {
                campaign_id: ceremony.campaign_id,
                store_identity: self.identity,
            },
        ))
    }

    pub(super) fn load_retained(
        &self,
        local_marker: &VerifiedLocalActiveCampaignMarker,
        authority: &SidecarSessionAnchorAuthority,
    ) -> Result<SessionAnchorReplayStart, SidecarSessionAnchorRejection> {
        self.read_retained(&sidecar_session_anchor_campaign_id(local_marker), authority)
            .map(SessionAnchorReplayStart::Retained)
    }

    pub(super) fn read_anchor_bytes(&self) -> Result<Vec<u8>, SidecarSessionAnchorRejection> {
        let name = CString::new(SIDECAR_SESSION_ANCHOR_ENTRY)
            .expect("fixed session-anchor entry contains no NUL");
        let descriptor = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if descriptor < 0 {
            let error = std::io::Error::last_os_error();
            let code = if error.raw_os_error() == Some(libc::ENOENT) {
                SidecarSessionAnchorRejectionCode::MissingRetainedAnchor
            } else {
                SidecarSessionAnchorRejectionCode::StorageInvalid
            };
            return Err(sidecar_session_anchor_rejection(
                code,
                format!("could not open required retained session anchor: {error}"),
            ));
        }
        let mut file = unsafe { File::from_raw_fd(descriptor) };
        let status_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        let descriptor_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
        if status_flags < 0
            || descriptor_flags < 0
            || status_flags & libc::O_ACCMODE != libc::O_RDONLY
            || descriptor_flags & libc::FD_CLOEXEC == 0
        {
            return Err(sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::StorageInvalid,
                "retained session-anchor descriptor flags drifted",
            ));
        }
        let before = file.metadata().map_err(|error| {
            sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::StorageInvalid,
                format!("could not inspect retained session anchor: {error}"),
            )
        })?;
        if before.mode() & FILE_TYPE_MASK != REGULAR_FILE_TYPE
            || before.mode() & 0o7777 != 0o640
            || before.nlink() != 1
            || before.uid() != self.owner.uid
            || before.gid() != self.owner.gid
            || before.size() > MAX_SIDECAR_SESSION_ANCHOR_BYTES as u64
        {
            return Err(sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::StorageInvalid,
                "retained session-anchor type, link count, mode, owner, or size drifted",
            ));
        }
        let mut bytes = Vec::new();
        (&mut file)
            .take((MAX_SIDECAR_SESSION_ANCHOR_BYTES as u64).saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|error| {
                sidecar_session_anchor_rejection(
                    SidecarSessionAnchorRejectionCode::StorageInvalid,
                    format!("could not read retained session anchor: {error}"),
                )
            })?;
        let after = file.metadata().map_err(|error| {
            sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::StorageInvalid,
                format!("could not re-inspect retained session anchor: {error}"),
            )
        })?;
        if before.dev() != after.dev()
            || before.ino() != after.ino()
            || before.size() != after.size()
            || before.mtime() != after.mtime()
            || before.mtime_nsec() != after.mtime_nsec()
            || bytes.len() > MAX_SIDECAR_SESSION_ANCHOR_BYTES
            || u64::try_from(bytes.len()).ok() != Some(before.size())
        {
            return Err(sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::StorageInvalid,
                "retained session-anchor metadata changed across its bounded read",
            ));
        }
        Ok(bytes)
    }

    pub(super) fn read_retained(
        &self,
        expected_campaign_id: &str,
        authority: &SidecarSessionAnchorAuthority,
    ) -> Result<VerifiedRetainedSessionAnchor, SidecarSessionAnchorRejection> {
        const FIELDS: [&str; 9] = [
            "schemaVersion",
            "tag",
            "campaignId",
            "runnerSessionHead",
            "signerRole",
            "signerKeyId",
            "signerSpkiSha256",
            "signatureAlgorithm",
            "sidecarCountersignatureBase64",
        ];
        let bytes = self.read_anchor_bytes()?;
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| {
            sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::CorruptAnchorBytes,
                "retained session anchor is not JSON",
            )
        })?;
        if canonical(&value) != bytes || !runner_ledger_exact_fields(&value, &FIELDS) {
            return Err(sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::CorruptAnchorBytes,
                "retained session anchor is not exact canonical JSON with its closed fields",
            ));
        }
        let campaign_id = value
            .get("campaignId")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                sidecar_session_anchor_rejection(
                    SidecarSessionAnchorRejectionCode::CorruptAnchorBytes,
                    "retained session anchor has no campaign id",
                )
            })?;
        if campaign_id != expected_campaign_id {
            return Err(sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::CampaignMismatch,
                "retained session anchor belongs to another campaign",
            ));
        }
        if value.get("schemaVersion").and_then(Value::as_str) != Some(SIDECAR_SESSION_ANCHOR_SCHEMA)
            || value.get("tag").and_then(Value::as_str) != Some("SidecarSessionCheckpoint")
            || value.get("signatureAlgorithm").and_then(Value::as_str) != Some("Ed25519")
        {
            return Err(sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::CorruptAnchorBytes,
                "retained session anchor has the wrong schema, tag, or signature algorithm",
            ));
        }
        if value.get("signerRole").and_then(Value::as_str) != Some("Sidecar") {
            return Err(sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::WrongSignerClass,
                "retained session anchor signer is not the sidecar anchor-signing key class",
            ));
        }
        let runner_session_head = value.get("runnerSessionHead").cloned().ok_or_else(|| {
            sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::CorruptAnchorBytes,
                "retained session anchor omits its runner head",
            )
        })?;
        let _ = session_anchor_head_parts(&runner_session_head)?;
        let signer_key_id = value
            .get("signerKeyId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let signer_spki_sha256 = value
            .get("signerSpkiSha256")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let (trusted_signing_key, signer_disposition) =
            authority.resolve_signer(signer_key_id, signer_spki_sha256)?;
        if trusted_signing_key.role != "SidecarAnchorSigningKey"
            || trusted_signing_key.algorithm != "Ed25519"
        {
            return Err(sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::WrongSignerClass,
                "provisioner-attested anchor signer has the wrong key class",
            ));
        }
        let encoded_signature = value
            .get("sidecarCountersignatureBase64")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                sidecar_session_anchor_rejection(
                    SidecarSessionAnchorRejectionCode::CorruptAnchorBytes,
                    "retained session anchor omits its countersignature",
                )
            })?;
        let signature = BASE64.decode(encoded_signature).map_err(|_| {
            sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::CorruptAnchorBytes,
                "retained session anchor countersignature is not base64",
            )
        })?;
        if signature.len() != 64 || BASE64.encode(&signature) != encoded_signature {
            return Err(sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::CorruptAnchorBytes,
                "retained session anchor countersignature is not canonical Ed25519",
            ));
        }
        let mut unsigned = value
            .as_object()
            .expect("closed session-anchor fields require object")
            .clone();
        unsigned.remove("sidecarCountersignatureBase64");
        let preimage = session_anchor_signature_preimage(&Value::Object(unsigned))?;
        verify_trusted_bootstrap_signature(trusted_signing_key, &preimage, &signature).map_err(
            |error| {
                sidecar_session_anchor_rejection(
                    SidecarSessionAnchorRejectionCode::CountersignatureInvalid,
                    format!("retained session anchor countersignature failed: {error:?}"),
                )
            },
        )?;
        Ok(VerifiedRetainedSessionAnchor {
            campaign_id: campaign_id.to_owned(),
            runner_session_head,
            signer_key_id: signer_key_id.to_owned(),
            signer_spki_sha256: signer_spki_sha256.to_owned(),
            signer_disposition,
            exact_bytes: bytes,
            store_identity: self.identity,
        })
    }

    pub(super) fn persist_anchor_bytes(
        &self,
        bytes: &[u8],
        interrupt_before_rename: bool,
    ) -> Result<(), SidecarSessionAnchorRejection> {
        if bytes.len() > MAX_SIDECAR_SESSION_ANCHOR_BYTES {
            return Err(sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::PersistenceFailed,
                "minted session anchor exceeds its exact byte cap",
            ));
        }
        let mut nonce = [0_u8; 8];
        getrandom::fill(&mut nonce).map_err(|error| {
            sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::PersistenceFailed,
                format!("session-anchor temporary-name entropy failed: {error}"),
            )
        })?;
        let temporary_name = format!(
            ".runner-session-anchor.{}.{}.tmp",
            std::process::id(),
            hex::encode(nonce)
        );
        let temporary = CString::new(temporary_name)
            .expect("generated session-anchor temporary name contains no NUL");
        let anchor = CString::new(SIDECAR_SESSION_ANCHOR_ENTRY)
            .expect("fixed session-anchor entry contains no NUL");
        let descriptor = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                temporary.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o640,
            )
        };
        if descriptor < 0 {
            return Err(sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::PersistenceFailed,
                format!(
                    "could not create session-anchor temporary file: {}",
                    std::io::Error::last_os_error()
                ),
            ));
        }
        let mut file = unsafe { File::from_raw_fd(descriptor) };
        let result = (|| {
            if unsafe { libc::fchmod(file.as_raw_fd(), 0o640) } != 0 {
                return Err(sidecar_session_anchor_rejection(
                    SidecarSessionAnchorRejectionCode::PersistenceFailed,
                    format!(
                        "could not set session-anchor temporary mode: {}",
                        std::io::Error::last_os_error()
                    ),
                ));
            }
            file.write_all(bytes).map_err(|error| {
                sidecar_session_anchor_rejection(
                    SidecarSessionAnchorRejectionCode::PersistenceFailed,
                    format!("could not write session-anchor temporary file: {error}"),
                )
            })?;
            file.sync_all().map_err(|error| {
                sidecar_session_anchor_rejection(
                    SidecarSessionAnchorRejectionCode::PersistenceFailed,
                    format!("could not fsync session-anchor temporary file: {error}"),
                )
            })?;
            let metadata = file.metadata().map_err(|error| {
                sidecar_session_anchor_rejection(
                    SidecarSessionAnchorRejectionCode::PersistenceFailed,
                    format!("could not inspect session-anchor temporary file: {error}"),
                )
            })?;
            if metadata.mode() & FILE_TYPE_MASK != REGULAR_FILE_TYPE
                || metadata.mode() & 0o7777 != 0o640
                || metadata.nlink() != 1
                || metadata.uid() != self.owner.uid
                || metadata.gid() != self.owner.gid
                || metadata.size() != u64::try_from(bytes.len()).unwrap_or(u64::MAX)
            {
                return Err(sidecar_session_anchor_rejection(
                    SidecarSessionAnchorRejectionCode::PersistenceFailed,
                    "session-anchor temporary file metadata drifted",
                ));
            }
            if interrupt_before_rename {
                return Err(sidecar_session_anchor_rejection(
                    SidecarSessionAnchorRejectionCode::PersistenceFailed,
                    "session ended before anchor durability; completion acknowledgement withheld",
                ));
            }
            if unsafe {
                libc::renameat(
                    self.directory.as_raw_fd(),
                    temporary.as_ptr(),
                    self.directory.as_raw_fd(),
                    anchor.as_ptr(),
                )
            } != 0
            {
                return Err(sidecar_session_anchor_rejection(
                    SidecarSessionAnchorRejectionCode::PersistenceFailed,
                    format!(
                        "could not atomically install session anchor: {}",
                        std::io::Error::last_os_error()
                    ),
                ));
            }
            self.directory.sync_all().map_err(|error| {
                sidecar_session_anchor_rejection(
                    SidecarSessionAnchorRejectionCode::PersistenceFailed,
                    format!("could not fsync session-anchor directory: {error}"),
                )
            })?;
            Ok(())
        })();
        drop(file);
        if result.is_err() {
            unsafe {
                libc::unlinkat(self.directory.as_raw_fd(), temporary.as_ptr(), 0);
            }
        }
        result
    }

    pub(super) fn retain_verified_session(
        &self,
        start: SessionAnchorReplayStart,
        replay: &VerifiedRunnerLedgerReplay,
        signing_key: &VerifiedSidecarSigningKey,
    ) -> Result<DurableSessionAnchorAcknowledgement, SidecarSessionAnchorRejection> {
        self.retain_verified_session_inner(start, replay, signing_key, false)
    }

    #[cfg(test)]
    pub(super) fn retain_verified_session_with_interruption(
        &self,
        start: SessionAnchorReplayStart,
        replay: &VerifiedRunnerLedgerReplay,
        signing_key: &VerifiedSidecarSigningKey,
    ) -> Result<DurableSessionAnchorAcknowledgement, SidecarSessionAnchorRejection> {
        self.retain_verified_session_inner(start, replay, signing_key, true)
    }

    pub(super) fn retain_verified_session_inner(
        &self,
        start: SessionAnchorReplayStart,
        replay: &VerifiedRunnerLedgerReplay,
        signing_key: &VerifiedSidecarSigningKey,
        interrupt_before_rename: bool,
    ) -> Result<DurableSessionAnchorAcknowledgement, SidecarSessionAnchorRejection> {
        let (campaign_id, previous) = match start {
            SessionAnchorReplayStart::Genesis(witness) => {
                if witness.store_identity != self.identity {
                    return Err(sidecar_session_anchor_rejection(
                        SidecarSessionAnchorRejectionCode::StorageInvalid,
                        "explicit genesis witness belongs to another anchor store",
                    ));
                }
                (witness.campaign_id, None)
            }
            SessionAnchorReplayStart::Retained(anchor) => {
                if anchor.store_identity != self.identity {
                    return Err(sidecar_session_anchor_rejection(
                        SidecarSessionAnchorRejectionCode::StorageInvalid,
                        "retained anchor witness belongs to another anchor store",
                    ));
                }
                let signer = signing_key.trusted_public();
                let signer_is_current = anchor.signer_key_id == signer.key_id
                    && anchor.signer_spki_sha256 == signer.spki_sha256
                    && anchor.signer_disposition == SidecarSigningKeyDisposition::Current;
                let signer_is_superseded = anchor.signer_disposition
                    == SidecarSigningKeyDisposition::SupersededWithProvenance
                    && signing_key
                        .superseded_keys
                        .get(&anchor.signer_key_id)
                        .is_some_and(|key| key.spki_sha256 == anchor.signer_spki_sha256);
                if !signer_is_current && !signer_is_superseded {
                    return Err(sidecar_session_anchor_rejection(
                        SidecarSessionAnchorRejectionCode::SigningAuthorityMismatch,
                        "retained anchor signer is neither current nor superseded with provisioner provenance",
                    ));
                }
                (anchor.campaign_id.clone(), Some(anchor))
            }
        };
        if campaign_id != signing_key.campaign_id {
            return Err(sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::SigningAuthorityMismatch,
                "sidecar signing key belongs to another campaign",
            ));
        }
        let (file_identity, sequence, end_offset, _) =
            session_anchor_head_parts(&replay.current_head)?;
        if sequence == 0 {
            return Err(sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::AnchorDoesNotAdvance,
                "a completed session cannot retain the runner genesis head",
            ));
        }
        if let Some(previous) = &previous {
            let (previous_identity, previous_sequence, previous_end_offset, _) =
                session_anchor_head_parts(&previous.runner_session_head)?;
            if previous_identity != file_identity {
                return Err(sidecar_session_anchor_rejection(
                    SidecarSessionAnchorRejectionCode::FileIdentityChanged,
                    "new verified session head names another runner-ledger file identity",
                ));
            }
            if sequence <= previous_sequence || end_offset <= previous_end_offset {
                return Err(sidecar_session_anchor_rejection(
                    SidecarSessionAnchorRejectionCode::AnchorDoesNotAdvance,
                    "new verified session head does not strictly extend the retained anchor",
                ));
            }
        }
        let signer = signing_key.trusted_public();
        let unsigned = json!({
            "schemaVersion": SIDECAR_SESSION_ANCHOR_SCHEMA,
            "tag": "SidecarSessionCheckpoint",
            "campaignId": campaign_id,
            "runnerSessionHead": replay.current_head,
            "signerRole": "Sidecar",
            "signerKeyId": signer.key_id,
            "signerSpkiSha256": signer.spki_sha256,
            "signatureAlgorithm": "Ed25519",
        });
        let signature = signing_key.sign_session_anchor(&unsigned)?;
        let mut signed = unsigned
            .as_object()
            .expect("session anchor unsigned payload is object")
            .clone();
        signed.insert(
            "sidecarCountersignatureBase64".to_owned(),
            Value::String(BASE64.encode(signature)),
        );
        let bytes = canonical(&Value::Object(signed));
        self.persist_anchor_bytes(&bytes, interrupt_before_rename)?;
        let retained = self.read_retained(&campaign_id, &signing_key.session_anchor_authority())?;
        if retained.exact_bytes != bytes || retained.runner_session_head != replay.current_head {
            return Err(sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::PersistenceFailed,
                "durable session-anchor readback differs from the countersigned verified head",
            ));
        }
        Ok(DurableSessionAnchorAcknowledgement { retained })
    }
}

impl PreBootstrapReceiverStore {
    pub(super) fn acquire(path: &Path, owner: RequiredStoreOwner) -> Result<Self, WireError> {
        let store_root = VerifiedStoreDirectory::open(path)?;
        let receiver_lock = ReceiverLockGuard::acquire(&store_root, owner)?;
        let connection_history = if receiver_lock.created {
            ReceiverConnectionHistory::FirstConnection
        } else {
            ReceiverConnectionHistory::Established
        };
        let session_anchor_store = SidecarSessionAnchorStore::under_receiver_lock(&receiver_lock)
            .map_err(|error| {
            failure(format!(
                "pre-bootstrap session-anchor Store rejected with {:?}: {}",
                error.code, error.detail
            ))
        })?;
        Ok(Self {
            store_root,
            receiver_lock,
            session_anchor_store,
            owner,
            connection_history,
        })
    }

    pub(super) fn select_session_anchor_replay_start(
        &self,
        local_marker: &VerifiedLocalActiveCampaignMarker,
        authority: &SidecarSessionAnchorAuthority,
    ) -> Result<SessionAnchorReplayStart, SidecarSessionAnchorRejection> {
        self.receiver_lock
            .assert_identity_and_locks_held()
            .map_err(|error| {
                sidecar_session_anchor_rejection(
                    SidecarSessionAnchorRejectionCode::StorageInvalid,
                    format!("receiver lock is not live while selecting replay start: {error}"),
                )
            })?;
        match self.connection_history {
            // Durably creating receiver.lock marks the one allowed first-connection ceremony.
            // On every later connection, a missing session anchor is an error, not permission to repeat genesis.
            ReceiverConnectionHistory::FirstConnection => {
                self.session_anchor_store.begin_explicit_genesis(
                    ExplicitSessionGenesisCeremony::from_local_marker(local_marker),
                )
            }
            ReceiverConnectionHistory::Established => self
                .session_anchor_store
                .load_retained(local_marker, authority),
        }
    }
}
