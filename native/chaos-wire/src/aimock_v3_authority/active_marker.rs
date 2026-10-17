use super::*;

pub(super) fn active_campaign_marker_rejection(
    code: ActiveCampaignMarkerRejectionCode,
    detail: impl Into<String>,
) -> ActiveCampaignMarkerRejection {
    ActiveCampaignMarkerRejection {
        code,
        detail: detail.into(),
    }
}

impl ActiveCampaignMarkerMetadata {
    pub(super) fn from_file(file: &File) -> Result<Self, ActiveCampaignMarkerRejection> {
        let metadata = file.metadata().map_err(|error| {
            active_campaign_marker_rejection(
                ActiveCampaignMarkerRejectionCode::OpenFailed,
                format!("cannot inspect local active-campaign marker descriptor: {error}"),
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

pub(super) fn assert_active_campaign_marker_descriptor_flags(
    file: &File,
) -> Result<(), ActiveCampaignMarkerRejection> {
    let status_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if status_flags < 0 {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::OpenFailed,
            format!(
                "cannot inspect local active-campaign marker status flags: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    if status_flags & libc::O_ACCMODE != libc::O_RDONLY {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::DescriptorNotReadOnly,
            "local active-campaign marker descriptor is not O_RDONLY",
        ));
    }
    let descriptor_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
    if descriptor_flags < 0 {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::OpenFailed,
            format!(
                "cannot inspect local active-campaign marker descriptor flags: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    if descriptor_flags & libc::FD_CLOEXEC == 0 {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::DescriptorNotCloseOnExec,
            "local active-campaign marker descriptor is not O_CLOEXEC",
        ));
    }
    Ok(())
}

pub(super) fn assert_active_campaign_marker_metadata(
    metadata: &ActiveCampaignMarkerMetadata,
    required_owner: (u32, u32),
) -> Result<(), ActiveCampaignMarkerRejection> {
    if (metadata.uid, metadata.gid) != required_owner {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::OwnerMismatch,
            "local active-campaign marker must be owned by root:root",
        ));
    }
    if metadata.node_type != REGULAR_FILE_TYPE {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::RegularFileRequired,
            "local active-campaign marker must be a regular file",
        ));
    }
    if metadata.permissions != 0o444 {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::ModeMismatch,
            "local active-campaign marker permissions must be exactly 0444",
        ));
    }
    if metadata.special_bits != 0 {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::SpecialBitsPresent,
            "local active-campaign marker must not carry setuid, setgid, or sticky bits",
        ));
    }
    if metadata.nlink != 1 {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::LinkCountMismatch,
            "local active-campaign marker link count must be exactly one",
        ));
    }
    if metadata.size > MAX_LOCAL_ACTIVE_CAMPAIGN_MARKER_BYTES as u64 {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::SizeLimitExceeded,
            "local active-campaign marker exceeds 1 MiB",
        ));
    }
    Ok(())
}

pub(super) fn assert_active_campaign_marker_metadata_stable(
    before: &ActiveCampaignMarkerMetadata,
    after: &ActiveCampaignMarkerMetadata,
) -> Result<(), ActiveCampaignMarkerRejection> {
    if before != after {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::MetadataChanged,
            "local active-campaign marker metadata changed across its descriptor read",
        ));
    }
    Ok(())
}

pub(super) fn active_campaign_marker_file_observation(
    metadata: &ActiveCampaignMarkerMetadata,
) -> Value {
    json!({
        "stableIdentity": {
            "device": metadata.device.to_string(),
            "inode": metadata.inode.to_string(),
            "nodeType": "Regular",
            "uid": metadata.uid,
            "gid": metadata.gid,
            "mode": format!("{:04o}", metadata.permissions),
            "nlink": metadata.nlink,
        },
        "size": metadata.size.to_string(),
    })
}

pub(super) fn active_campaign_marker_descriptor_observation(
    before: &ActiveCampaignMarkerMetadata,
    after: &ActiveCampaignMarkerMetadata,
) -> Value {
    json!({
        "role": "Marker",
        "path": BASE64.encode(LOCAL_ACTIVE_CAMPAIGN_MARKER_PATH.as_bytes()),
        "openFlags": ["O_RDONLY", "O_NOFOLLOW", "O_CLOEXEC"],
        "resolveFlags": [],
        "before": active_campaign_marker_file_observation(before),
        "after": active_campaign_marker_file_observation(after),
        "stableIdentityEqual": true,
        "sizePolicy": "MustEqual",
    })
}

pub(super) fn read_active_campaign_marker_descriptor_bytes(
    file: &mut File,
) -> Result<Vec<u8>, ActiveCampaignMarkerRejection> {
    let mut exact_fixed_bytes = Vec::new();
    file.take((MAX_LOCAL_ACTIVE_CAMPAIGN_MARKER_BYTES + 1) as u64)
        .read_to_end(&mut exact_fixed_bytes)
        .map_err(|error| {
            active_campaign_marker_rejection(
                ActiveCampaignMarkerRejectionCode::OpenFailed,
                format!("cannot read local active-campaign marker descriptor: {error}"),
            )
        })?;
    if exact_fixed_bytes.len() > MAX_LOCAL_ACTIVE_CAMPAIGN_MARKER_BYTES {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::SizeLimitExceeded,
            "local active-campaign marker exceeds 1 MiB",
        ));
    }
    Ok(exact_fixed_bytes)
}

pub(super) fn strict_active_campaign_marker_json(
    exact_fixed_bytes: &[u8],
) -> Result<Value, ActiveCampaignMarkerRejection> {
    match canonicalize_bootstrap_v2_for_parity(
        exact_fixed_bytes,
        BootstrapV2SourceFormatForParity::ExactSourceJson,
    ) {
        BootstrapV2CanonicalizationResultForParity::Canonicalized { .. } => {
            serde_json::from_slice(exact_fixed_bytes).map_err(|error| {
                active_campaign_marker_rejection(
                    ActiveCampaignMarkerRejectionCode::InvalidJson,
                    format!("active-campaign marker JSON cannot be parsed: {error}"),
                )
            })
        }
        BootstrapV2CanonicalizationResultForParity::Rejected { error, .. } => {
            let code = match error.code {
                BootstrapV2ParityErrorCode::DuplicateJsonKey => {
                    ActiveCampaignMarkerRejectionCode::DuplicateJsonKey
                }
                BootstrapV2ParityErrorCode::JsonForbiddenLoneSurrogate => {
                    ActiveCampaignMarkerRejectionCode::LoneSurrogate
                }
                _ => ActiveCampaignMarkerRejectionCode::InvalidJson,
            };
            Err(active_campaign_marker_rejection(
                code,
                format!(
                    "active-campaign marker JSON parser rejected with {:?}",
                    error.code
                ),
            ))
        }
    }
}

pub(super) fn assert_active_campaign_marker_schema(
    value: &Value,
) -> Result<(), ActiveCampaignMarkerRejection> {
    let schema: Value = serde_json::from_str(ACTIVE_CAMPAIGN_MARKER_SCHEMA).map_err(|error| {
        active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::SchemaViolation,
            format!("active-campaign marker schema cannot be parsed: {error}"),
        )
    })?;
    let validator = jsonschema::draft7::new(&schema).map_err(|error| {
        active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::SchemaViolation,
            format!("active-campaign marker schema cannot compile: {error}"),
        )
    })?;
    let errors = validator
        .iter_errors(value)
        .map(|error| format!("{} {error}", error.instance_path()))
        .collect::<Vec<_>>();
    if !errors.is_empty() {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::SchemaViolation,
            format!(
                "active-campaign marker violates its closed schema: {}",
                errors.join("; ")
            ),
        ));
    }
    Ok(())
}

/// Reads one marker SPKI and checks that it is canonical base64 whose SHA-256 is the digest the
/// marker states beside it. Callers then compare the canonical text, so text equality is byte
/// equality.
pub(super) fn active_campaign_marker_spki(
    value: &Value,
    base64_field: &str,
    sha256_field: &str,
) -> Result<(String, String), ActiveCampaignMarkerRejection> {
    let (Some(encoded), Some(spki_sha256)) = (
        value.get(base64_field).and_then(Value::as_str),
        value.get(sha256_field).and_then(Value::as_str),
    ) else {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::SchemaViolation,
            format!("active-campaign marker omits {base64_field} or {sha256_field}"),
        ));
    };
    let spki_der = BASE64.decode(encoded).map_err(|_| {
        active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::ControlKeySpkiDigestMismatch,
            format!("active-campaign marker {base64_field} is not base64"),
        )
    })?;
    if spki_der.is_empty()
        || BASE64.encode(&spki_der) != encoded
        || digest(&spki_der) != spki_sha256
    {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::ControlKeySpkiDigestMismatch,
            format!(
                "active-campaign marker {sha256_field} is not the SHA-256 of canonical {base64_field}"
            ),
        ));
    }
    Ok((encoded.to_owned(), spki_sha256.to_owned()))
}

pub(super) fn active_campaign_marker_control_keys(
    value: &Value,
) -> Result<(MarkerCampaignCaKey, MarkerAdmissionSignerKey), ActiveCampaignMarkerRejection> {
    let (campaign_ca_spki, campaign_ca_sha256) =
        active_campaign_marker_spki(value, "campaignCaSpkiBase64", "campaignCaSpkiSha256")?;
    let (signer_spki, signer_sha256) = active_campaign_marker_spki(
        value,
        "admissionSignerSpkiBase64",
        "admissionSignerSpkiSha256",
    )?;
    let key_id = value
        .get("admissionSignerKeyId")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            active_campaign_marker_rejection(
                ActiveCampaignMarkerRejectionCode::SchemaViolation,
                "active-campaign marker omits admissionSignerKeyId",
            )
        })?;
    Ok((
        MarkerCampaignCaKey {
            spki_der_base64: campaign_ca_spki,
            spki_sha256: campaign_ca_sha256,
        },
        MarkerAdmissionSignerKey {
            key_id: key_id.to_owned(),
            spki_der_base64: signer_spki,
            spki_sha256: signer_sha256,
        },
    ))
}

// This reader intentionally stays separate from the provisioning-anchor reader. The marker has a
// 1 MiB ExactSourceJson cap and one content read whose bytes define its digest; the anchor has an
// 8 KiB CanonicalJson cap and two content reads. A shared policy/configuration helper would hide
// those security-relevant differences at both call sites.
pub(super) fn verify_opened_local_active_campaign_marker(
    mut file: File,
    required_owner: (u32, u32),
) -> Result<VerifiedLocalActiveCampaignMarker, ActiveCampaignMarkerRejection> {
    assert_active_campaign_marker_descriptor_flags(&file)?;
    let before = ActiveCampaignMarkerMetadata::from_file(&file)?;
    assert_active_campaign_marker_metadata(&before, required_owner)?;
    let exact_fixed_bytes = read_active_campaign_marker_descriptor_bytes(&mut file)?;
    let after = ActiveCampaignMarkerMetadata::from_file(&file)?;
    assert_active_campaign_marker_metadata_stable(&before, &after)?;
    let value = strict_active_campaign_marker_json(&exact_fixed_bytes)?;
    assert_active_campaign_marker_schema(&value)?;
    let (campaign_ca, admission_signer) = active_campaign_marker_control_keys(&value)?;
    let active_marker_digest = digest(&exact_fixed_bytes);
    let descriptor_observation = active_campaign_marker_descriptor_observation(&before, &after);
    Ok(VerifiedLocalActiveCampaignMarker {
        exact_fixed_bytes,
        active_marker_digest,
        descriptor_observation,
        strict_exact_json: StrictExactJsonV2Attestation,
        active_campaign_marker_v1_schema: ActiveCampaignMarkerV1SchemaAttestation,
        campaign_ca,
        admission_signer,
    })
}

pub(super) fn open_active_campaign_marker_descriptor(
    path: &Path,
) -> Result<File, ActiveCampaignMarkerRejection> {
    let path_bytes = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::OpenFailed,
            "local active-campaign marker path contains NUL",
        )
    })?;
    let descriptor = unsafe {
        libc::open(
            path_bytes.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if descriptor < 0 {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::OpenFailed,
            format!(
                "cannot open local active-campaign marker: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

pub(super) fn read_local_active_campaign_marker_at_fixed_path(
    path: &Path,
) -> Result<VerifiedLocalActiveCampaignMarker, ActiveCampaignMarkerRejection> {
    if path != Path::new(LOCAL_ACTIVE_CAMPAIGN_MARKER_PATH) {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::AlternatePath,
            "local active-campaign marker may only be read from its fixed path",
        ));
    }
    let file = open_active_campaign_marker_descriptor(path)?;
    verify_opened_local_active_campaign_marker(file, (0, 0))
}

/// Opens the campaign-marker root at its built-in path without accepting caller-supplied marker content.
pub(super) fn read_local_active_campaign_marker_before_bootstrap()
-> Result<VerifiedLocalActiveCampaignMarker, ActiveCampaignMarkerRejection> {
    read_local_active_campaign_marker_at_fixed_path(Path::new(LOCAL_ACTIVE_CAMPAIGN_MARKER_PATH))
}
