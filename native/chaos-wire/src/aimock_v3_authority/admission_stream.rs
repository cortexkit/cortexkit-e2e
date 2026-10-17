use super::*;

pub(super) fn admission_authority_replay_rejection(
    code: AdmissionAuthorityReplayRejectionCode,
    detail: impl Into<String>,
) -> AdmissionAuthorityReplayRejection {
    AdmissionAuthorityReplayRejection {
        code,
        detail: detail.into(),
    }
}

impl AdmissionAuthorityStableIdentity {
    pub(super) fn as_value(&self) -> Value {
        json!({
            "device": self.device.to_string(),
            "inode": self.inode.to_string(),
            "nodeType": "Regular",
            "uid": self.uid,
            "gid": self.gid,
            "mode": format!("{:04o}", self.mode),
            "nlink": self.nlink,
        })
    }
}

impl AdmissionAuthorityMetadata {
    pub(super) fn from_file(file: &File) -> Result<Self, AdmissionAuthorityReplayRejection> {
        let metadata = file.metadata().map_err(|error| {
            admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::OpenFailed,
                format!("cannot inspect admission-authority descriptor: {error}"),
            )
        })?;
        let mode = metadata.mode();
        Ok(Self {
            stable_identity: AdmissionAuthorityStableIdentity {
                device: metadata.dev(),
                inode: metadata.ino(),
                uid: metadata.uid(),
                gid: metadata.gid(),
                mode: mode & 0o7777,
                nlink: metadata.nlink(),
            },
            node_type: mode & FILE_TYPE_MASK,
            size: metadata.size(),
            modified_seconds: metadata.mtime(),
            modified_nanoseconds: metadata.mtime_nsec(),
        })
    }
}

pub(super) fn assert_admission_authority_metadata_contract(
    metadata: &AdmissionAuthorityMetadata,
    expected_uid: u32,
    expected_gid: u32,
) -> Result<(), AdmissionAuthorityReplayRejection> {
    if metadata.node_type != REGULAR_FILE_TYPE {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::RegularFileRequired,
            "admission-authority stream must be a regular file",
        ));
    }
    if metadata.stable_identity.uid != expected_uid {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::OwnerMismatch,
            "admission-authority stream has the wrong uid",
        ));
    }
    if metadata.stable_identity.gid != expected_gid {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::OwnerMismatch,
            "admission-authority stream has the wrong gid",
        ));
    }
    if metadata.stable_identity.mode & 0o7000 != 0 {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::SpecialBitsPresent,
            "admission-authority stream must not have special mode bits",
        ));
    }
    if metadata.stable_identity.nlink != 1 {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::LinkCountMismatch,
            "admission-authority stream must have exactly one link",
        ));
    }
    Ok(())
}

pub(super) fn assert_admission_authority_identity_stable(
    before: &AdmissionAuthorityMetadata,
    after: &AdmissionAuthorityMetadata,
) -> Result<(), AdmissionAuthorityReplayRejection> {
    if before.stable_identity.device != after.stable_identity.device {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::UnstableFileIdentity,
            "admission-authority descriptor device changed during replay",
        ));
    }
    if before.stable_identity.inode != after.stable_identity.inode {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::UnstableFileIdentity,
            "admission-authority descriptor inode changed during replay",
        ));
    }
    if before.stable_identity.uid != after.stable_identity.uid {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::UnstableFileIdentity,
            "admission-authority descriptor uid changed during replay",
        ));
    }
    if before.stable_identity.gid != after.stable_identity.gid {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::UnstableFileIdentity,
            "admission-authority descriptor gid changed during replay",
        ));
    }
    if before.stable_identity.mode != after.stable_identity.mode {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::UnstableFileIdentity,
            "admission-authority descriptor mode changed during replay",
        ));
    }
    if before.stable_identity.nlink != after.stable_identity.nlink {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::UnstableFileIdentity,
            "admission-authority descriptor link count changed during replay",
        ));
    }
    Ok(())
}

pub(super) fn assert_admission_authority_snapshot_complete(
    bytes_read: usize,
    descriptor_end: u64,
    observed_size_after: u64,
) -> Result<(), AdmissionAuthorityReplayRejection> {
    if u64::try_from(bytes_read).ok() != Some(descriptor_end) {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::UnstableSnapshot,
            "admission-authority append overlapped descriptor content and EOF observations",
        ));
    }
    if descriptor_end != observed_size_after {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::UnstableSnapshot,
            "admission-authority append advanced size after descriptor EOF was observed",
        ));
    }
    Ok(())
}

pub(super) fn open_admission_authority_c_path(
    path: &CString,
) -> Result<File, AdmissionAuthorityReplayRejection> {
    let descriptor = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if descriptor < 0 {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::OpenFailed,
            format!(
                "cannot open admission-authority stream: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

pub(super) fn open_admission_authority_descriptor()
-> Result<File, AdmissionAuthorityReplayRejection> {
    let path = CString::new(ADMISSION_AUTHORITY_STREAM_PATH)
        .expect("pinned admission-authority path contains no NUL");
    open_admission_authority_c_path(&path)
}

#[cfg(test)]
pub(super) fn open_admission_authority_test_descriptor(
    path: &Path,
) -> Result<File, AdmissionAuthorityReplayRejection> {
    let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::OpenFailed,
            "admission-authority test path contains NUL",
        )
    })?;
    open_admission_authority_c_path(&path)
}

pub(super) fn assert_admission_authority_descriptor(
    file: &File,
) -> Result<(), AdmissionAuthorityReplayRejection> {
    let status_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if status_flags < 0 {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::DescriptorInvalid,
            "cannot inspect admission-authority descriptor status flags",
        ));
    }
    if status_flags & libc::O_ACCMODE != libc::O_RDONLY {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::DescriptorInvalid,
            "admission-authority descriptor must remain O_RDONLY",
        ));
    }
    let descriptor_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
    if descriptor_flags < 0 {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::DescriptorInvalid,
            "cannot inspect admission-authority descriptor flags",
        ));
    }
    if descriptor_flags & libc::FD_CLOEXEC == 0 {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::DescriptorInvalid,
            "admission-authority descriptor must remain O_CLOEXEC",
        ));
    }
    Ok(())
}

pub(super) fn read_admission_authority_descriptor_once(
    mut file: File,
    expected_uid: u32,
    expected_gid: u32,
) -> Result<(Vec<u8>, Value, u64), AdmissionAuthorityReplayRejection> {
    assert_admission_authority_descriptor(&file)?;
    let before = AdmissionAuthorityMetadata::from_file(&file)?;
    assert_admission_authority_metadata_contract(&before, expected_uid, expected_gid)?;

    // Every byte and both metadata observations come from this retained descriptor. Size and mtime
    // are intentionally absent from the stable-identity comparison because appenders may advance
    // them while a reader is open.
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|error| {
        admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::OpenFailed,
            format!("cannot read admission-authority descriptor: {error}"),
        )
    })?;
    let descriptor_end = file.seek(SeekFrom::End(0)).map_err(|error| {
        admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::OpenFailed,
            format!("cannot observe admission-authority descriptor EOF: {error}"),
        )
    })?;
    let after = AdmissionAuthorityMetadata::from_file(&file)?;
    assert_admission_authority_identity_stable(&before, &after)?;
    assert_admission_authority_metadata_contract(&after, expected_uid, expected_gid)?;
    assert_admission_authority_snapshot_complete(bytes.len(), descriptor_end, after.size)?;
    Ok((bytes, before.stable_identity.as_value(), descriptor_end))
}

pub(super) fn admission_authority_exact_fields(value: &Value, fields: &[&str]) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    object.keys().map(String::as_str).collect::<BTreeSet<_>>()
        == fields.iter().copied().collect::<BTreeSet<_>>()
}

pub(super) fn admission_authority_u64(
    value: &Value,
    name: &str,
) -> Result<u64, AdmissionAuthorityReplayRejection> {
    value.get(name).and_then(Value::as_u64).ok_or_else(|| {
        admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::MalformedRecord,
            format!("admission-authority {name} is not an unsigned integer"),
        )
    })
}

pub(super) fn admission_authority_text<'a>(
    value: &'a Value,
    name: &str,
) -> Result<&'a str, AdmissionAuthorityReplayRejection> {
    value.get(name).and_then(Value::as_str).ok_or_else(|| {
        admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::MalformedRecord,
            format!("admission-authority {name} is not a string"),
        )
    })
}

pub(super) fn admission_authority_recipe_schema(record_kind: &str) -> Option<&'static str> {
    match record_kind {
        "FenceAcquisition" => Some("chaos.fence-acquisition-recipe/v2"),
        "HostLeaseAcquired" => Some("chaos.host-lease-acquired-recipe/v2"),
        "CampaignCaCreated" => Some("chaos.campaign-ca-created-recipe/v2"),
        "AdmissionSignerCreated" => Some("chaos.admission-signer-created-recipe/v2"),
        "CapabilityEvaluated" => Some("chaos.capability-evaluated-recipe/v2"),
        "NetworkCompiled" => Some("chaos.network-compiled-recipe/v2"),
        "CampaignDeclared" => Some("chaos.campaign-declared-recipe/v2"),
        "EnrollmentActivated"
        | "SubjectReplaced"
        | "SubjectRevoked"
        | "CampaignClosed"
        | "PolicyRotation" => Some("chaos.admission-control-action-recipe/v2"),
        "ExecutorEpochAdmission" => Some("chaos.executor-epoch-admission-recipe/v2"),
        "CredentialUnsealLeaseIssued" => Some("chaos.credential-unseal-lease-issued-recipe/v2"),
        "CredentialUnsealLeaseConsumed" => Some("chaos.credential-unseal-lease-consumed-recipe/v2"),
        "CredentialReceiveReleased" => Some("chaos.credential-receive-released-recipe/v2"),
        "EadDurableDecision" => Some("chaos.ead-durable-decision-recipe/v2"),
        "CampaignAdmitted" => Some("chaos.campaign-admitted-recipe/v2"),
        _ => None,
    }
}

pub(super) fn decode_admission_authority_canonical_json(
    wrapper: &Value,
    expected_schema_id: &str,
    label: &str,
) -> Result<(Vec<u8>, Value), AdmissionAuthorityReplayRejection> {
    const FIELDS: &[&str] = &[
        "schemaVersion",
        "schemaId",
        "encoding",
        "bytesBase64",
        "byteLength",
        "sha256",
    ];
    if !admission_authority_exact_fields(wrapper, FIELDS) {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::MalformedRecord,
            format!("{label} has the wrong closed byte-wrapper fields"),
        ));
    }
    if admission_authority_text(wrapper, "schemaVersion")? != "chaos.canonical-bytes/v2" {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::MalformedRecord,
            format!("{label} has the wrong canonical-bytes version"),
        ));
    }
    if admission_authority_text(wrapper, "schemaId")? != expected_schema_id {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::MalformedRecord,
            format!("{label} carries the wrong schemaId"),
        ));
    }
    if admission_authority_text(wrapper, "encoding")? != "CanonicalJson" {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::MalformedRecord,
            format!("{label} is not CanonicalJson"),
        ));
    }
    let encoded = admission_authority_text(wrapper, "bytesBase64")?;
    let bytes = BASE64.decode(encoded).map_err(|_| {
        admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::MalformedRecord,
            format!("{label} contains invalid base64"),
        )
    })?;
    if bytes.is_empty() {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::MalformedRecord,
            format!("{label} contains no bytes"),
        ));
    }
    if bytes.len() > MAX_ADMISSION_AUTHORITY_SIGNED_FRAME_BYTES {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::MalformedRecord,
            format!("{label} exceeds the 256 KiB decoded cap"),
        ));
    }
    if BASE64.encode(&bytes) != encoded {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::MalformedRecord,
            format!("{label} base64 is not canonical"),
        ));
    }
    if admission_authority_u64(wrapper, "byteLength")?
        != u64::try_from(bytes.len()).unwrap_or(u64::MAX)
    {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::MalformedRecord,
            format!("{label} byteLength does not match decoded bytes"),
        ));
    }
    if admission_authority_text(wrapper, "sha256")? != digest(&bytes) {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::MalformedRecord,
            format!("{label} sha256 does not match decoded bytes"),
        ));
    }
    let value = match canonicalize_bootstrap_v2_for_parity(
        &bytes,
        BootstrapV2SourceFormatForParity::CanonicalJson,
    ) {
        BootstrapV2CanonicalizationResultForParity::Canonicalized {
            canonical_bytes, ..
        } if canonical_bytes == bytes => serde_json::from_slice::<Value>(&bytes).ok(),
        BootstrapV2CanonicalizationResultForParity::Canonicalized { .. }
        | BootstrapV2CanonicalizationResultForParity::Rejected { .. } => None,
    }
    .ok_or_else(|| {
        admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::MalformedRecord,
            format!("{label} bytes are not exact CanonicalJson"),
        )
    })?;
    Ok((bytes, value))
}

pub(super) fn assert_admission_authority_record_schema(
    record: &Value,
) -> Result<(), AdmissionAuthorityReplayRejection> {
    let schema: Value =
        serde_json::from_str(ADMISSION_AUTHORITY_RECORD_SCHEMA).map_err(|error| {
            admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                format!("admission-authority record schema cannot be parsed: {error}"),
            )
        })?;
    let validator = jsonschema::draft7::new(&schema).map_err(|error| {
        admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::MalformedRecord,
            format!("admission-authority record schema cannot compile: {error}"),
        )
    })?;
    let errors = validator
        .iter_errors(record)
        .map(|error| format!("{} {error}", error.instance_path()))
        .collect::<Vec<_>>();
    if !errors.is_empty() {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::MalformedRecord,
            format!(
                "admission-authority record violates its closed schema: {}",
                errors.join("; ")
            ),
        ));
    }
    Ok(())
}

pub(super) fn admission_authority_genesis_head(file_id: &str) -> Value {
    json!({
        "sourceId": ADMISSION_AUTHORITY_SOURCE_ID,
        "fileId": file_id,
        "executorTerm": 0,
        "sequence": 0,
        "endOffset": 0,
        "headSha256": ZERO_SHA256,
    })
}

pub(super) fn admission_record_resolution_rejection(
    code: AdmissionRecordResolutionRejectionCode,
    detail: impl Into<String>,
) -> AdmissionRecordResolutionRejection {
    AdmissionRecordResolutionRejection {
        code,
        detail: detail.into(),
    }
}

pub(super) fn assert_admission_authority_prior_receipt_state(
    prior_head: &Value,
    prior_receipt: Option<&Value>,
) -> Result<(), AdmissionAuthorityReplayRejection> {
    let sequence = admission_authority_u64(prior_head, "sequence")?;
    if sequence != 0 && prior_receipt.is_none() {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::PriorReceiptNull,
            "an admission-authority predecessor after genesis cannot have a null receipt",
        ));
    }
    Ok(())
}

/// Opens and replays the one production admission-authority stream.
///
/// Content, descriptor EOF, and both metadata observations come from one retained descriptor; no
/// path metadata is consulted after open. Concurrent size and mtime advancement is allowed, but an
/// append overlapping content and EOF observations rejects rather than combining different cuts.
pub(super) fn verify_admission_authority_stream(
    durable_records: &[Value],
    observed_head: &Value,
) -> Result<VerifiedAdmissionAuthorityReplay, AdmissionAuthorityReplayRejection> {
    let file = open_admission_authority_descriptor()?;
    verify_opened_admission_authority_stream(file, 0, 0, durable_records, observed_head)
}

pub(super) fn verify_opened_admission_authority_stream(
    file: File,
    expected_uid: u32,
    expected_gid: u32,
    durable_records: &[Value],
    observed_head: &Value,
) -> Result<VerifiedAdmissionAuthorityReplay, AdmissionAuthorityReplayRejection> {
    const SIGNED_FRAME_FIELDS: &[&str] =
        &["schemaVersion", "recordKind", "signedRecipe", "signatures"];
    const HEAD_FIELDS: &[&str] = &[
        "sourceId",
        "ledgerFile",
        "fileId",
        "executorTerm",
        "sequence",
        "endOffset",
        "headSha256",
    ];

    let (file_bytes, actual_file_identity, descriptor_end) =
        read_admission_authority_descriptor_once(file, expected_uid, expected_gid)?;
    if file_bytes.is_empty() {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::EmptySource,
            "admission-authority descriptor is empty and proves no stream state",
        ));
    }
    if durable_records.is_empty() {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::EmptySource,
            "admission-authority record source is empty and proves no stream state",
        ));
    }
    if !admission_authority_exact_fields(observed_head, HEAD_FIELDS) {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::MalformedRecord,
            "observed admission-authority head has the wrong closed field set",
        ));
    }
    if admission_authority_text(observed_head, "sourceId")? != ADMISSION_AUTHORITY_SOURCE_ID {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::MalformedRecord,
            "observed admission-authority head has the wrong sourceId",
        ));
    }
    if admission_authority_text(observed_head, "ledgerFile")? != ADMISSION_AUTHORITY_LEDGER_FILE {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::MalformedRecord,
            "observed admission-authority head has the wrong ledgerFile",
        ));
    }
    let claimed_end_offset = admission_authority_u64(observed_head, "endOffset")?;
    if claimed_end_offset != descriptor_end {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::PhysicalEndOffsetMismatch,
            format!(
                "admission-authority head ends at {claimed_end_offset}, descriptor EOF is {descriptor_end}"
            ),
        ));
    }

    let actual_file_id = domain_digest(
        ADMISSION_AUTHORITY_FILE_IDENTITY_DIGEST_DOMAIN,
        &actual_file_identity,
    )
    .map_err(|error| {
        admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::MalformedRecord,
            format!("cannot hash admission-authority file identity: {error}"),
        )
    })?;
    if admission_authority_text(observed_head, "fileId")? != actual_file_id {
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::FileIdentityMismatch,
            "observed admission-authority head fileId is not derived from the opened file",
        ));
    }

    let mut previous_head = admission_authority_genesis_head(&actual_file_id);
    let mut previous_receipt: Option<Value> = None;
    let mut latest_fence_term = 0_u64;
    let mut retained_records_by_sha256: BTreeMap<String, Vec<RetainedAdmissionAuthorityRecord>> =
        BTreeMap::new();

    for (index, record) in durable_records.iter().enumerate() {
        assert_admission_authority_prior_receipt_state(&previous_head, previous_receipt.as_ref())?;
        let receipt = record.get("receipt").ok_or_else(|| {
            admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                "admission-authority record omits receipt",
            )
        })?;
        let sequence = admission_authority_u64(receipt, "sequence")?;
        if sequence == 0 {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::GenesisReceiptNonNull,
                "canonical admission-authority genesis cannot carry a receipt",
            ));
        }
        let previous_sequence = admission_authority_u64(&previous_head, "sequence")?;
        let expected_sequence = previous_sequence.checked_add(1).ok_or_else(|| {
            admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                "admission-authority sequence exceeds u64",
            )
        })?;
        if sequence > expected_sequence {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::SequenceGap,
                "admission-authority sequence leaves a gap",
            ));
        }
        if sequence == previous_sequence {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::SequenceDuplicate,
                "admission-authority sequence duplicates its predecessor",
            ));
        }
        if sequence < previous_sequence {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::SequenceRegression,
                "admission-authority sequence regresses",
            ));
        }
        assert_admission_authority_record_schema(record)?;

        let record_kind = admission_authority_text(record, "recordKind")?;
        let recipe_schema = admission_authority_recipe_schema(record_kind).ok_or_else(|| {
            admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                format!("admission-authority record kind {record_kind:?} is not closed"),
            )
        })?;
        if index == 0 && record_kind != "FenceAcquisition" {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                "the first admission-authority append must be a genesis FenceAcquisition",
            ));
        }
        let resulting_head = record.get("resultingHead").ok_or_else(|| {
            admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                "admission-authority record omits resultingHead",
            )
        })?;

        if receipt.get("fileIdentity") != Some(&actual_file_identity) {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::FileIdentityMismatch,
                "admission-authority receipt identity differs from the opened file",
            ));
        }
        if receipt.pointer("/fileObservationBefore/stableIdentity") != Some(&actual_file_identity) {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::FileIdentityMismatch,
                "admission-authority before observation has another stable identity",
            ));
        }
        if receipt.pointer("/fileObservationAfter/stableIdentity") != Some(&actual_file_identity) {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::FileIdentityMismatch,
                "admission-authority after observation has another stable identity",
            ));
        }
        if admission_authority_text(receipt, "fileId")? != actual_file_id {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::FileIdentityMismatch,
                "admission-authority receipt fileId is not derived from fileIdentity",
            ));
        }

        let signed_frame_wrapper = record.get("signedFrame").ok_or_else(|| {
            admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                "admission-authority record omits signedFrame",
            )
        })?;
        let (signed_frame_bytes, signed_frame) = decode_admission_authority_canonical_json(
            signed_frame_wrapper,
            "chaos.admission-authority-signed-frame/v2",
            "admission-authority signed frame",
        )?;
        if !admission_authority_exact_fields(&signed_frame, SIGNED_FRAME_FIELDS) {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                "admission-authority signed frame has the wrong closed field set",
            ));
        }
        if admission_authority_text(&signed_frame, "schemaVersion")?
            != "chaos.admission-authority-signed-frame/v2"
        {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                "admission-authority signed frame has the wrong schemaVersion",
            ));
        }
        if admission_authority_text(&signed_frame, "recordKind")? != record_kind {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                "admission-authority signed-frame kind differs from its record",
            ));
        }
        if !signed_frame.get("signatures").is_some_and(Value::is_array) {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                "admission-authority signed frame signatures are not an array",
            ));
        }
        let (_, signed_recipe) = decode_admission_authority_canonical_json(
            signed_frame.get("signedRecipe").unwrap_or(&Value::Null),
            recipe_schema,
            "admission-authority signed recipe",
        )?;
        if admission_authority_text(&signed_recipe, "schemaVersion")? != recipe_schema {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                "admission-authority signed recipe has the wrong schemaVersion",
            ));
        }
        if signed_recipe.get("priorHead") != Some(&previous_head) {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::PreviousHeadMismatch,
                "admission-authority signed recipe does not name the replay predecessor",
            ));
        }

        let start_offset = admission_authority_u64(receipt, "startOffset")?;
        let end_offset = admission_authority_u64(receipt, "endOffset")?;
        let framed_length = admission_authority_u64(receipt, "framedLength")?;
        let expected_start = admission_authority_u64(&previous_head, "endOffset")?;
        let expected_framed_length = u64::try_from(signed_frame_bytes.len())
            .ok()
            .and_then(|length| length.checked_add(1))
            .ok_or_else(|| {
                admission_authority_replay_rejection(
                    AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                    "admission-authority signed-frame length exceeds u64",
                )
            })?;
        let expected_end = expected_start
            .checked_add(expected_framed_length)
            .ok_or_else(|| {
                admission_authority_replay_rejection(
                    AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                    "admission-authority end offset exceeds u64",
                )
            })?;
        let before_size = receipt
            .pointer("/fileObservationBefore/size")
            .and_then(Value::as_str)
            .and_then(|value| canonical_decimal(value, "admission before size").ok());
        let after_size = receipt
            .pointer("/fileObservationAfter/size")
            .and_then(Value::as_str)
            .and_then(|value| canonical_decimal(value, "admission after size").ok());
        let mut framed_bytes = signed_frame_bytes.clone();
        framed_bytes.push(b'\n');
        let physical_frame = usize::try_from(start_offset)
            .ok()
            .zip(usize::try_from(end_offset).ok())
            .and_then(|(start, end)| file_bytes.get(start..end));
        if start_offset != expected_start {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                "admission-authority receipt startOffset is not its predecessor endOffset",
            ));
        }
        if framed_length != expected_framed_length {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                "admission-authority receipt framedLength is not exact",
            ));
        }
        if end_offset != expected_end {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                "admission-authority receipt endOffset is not exact",
            ));
        }
        if before_size != Some(start_offset) {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                "admission-authority before observation does not reproduce startOffset",
            ));
        }
        if after_size != Some(end_offset) {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                "admission-authority after observation does not reproduce endOffset",
            ));
        }
        if physical_frame != Some(framed_bytes.as_slice()) {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                "admission-authority receipt does not describe the physical frame",
            ));
        }
        if admission_authority_text(receipt, "previousHeadSha256")?
            != admission_authority_text(&previous_head, "headSha256")?
        {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::PreviousHeadMismatch,
                "admission-authority receipt does not chain its predecessor head digest",
            ));
        }
        if admission_authority_text(receipt, "payloadSha256")? != digest(&signed_frame_bytes) {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                "admission-authority receipt payload digest is forged",
            ));
        }
        if admission_authority_text(receipt, "frameSha256")? != digest(&framed_bytes) {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                "admission-authority receipt frame digest is forged",
            ));
        }

        let mut receipt_preimage = receipt
            .as_object()
            .expect("closed admission receipt is an object")
            .clone();
        let claimed_head_sha256 = receipt_preimage
            .remove("headSha256")
            .and_then(|value| value.as_str().map(ToOwned::to_owned));
        receipt_preimage.remove("position");
        let expected_head_sha256 = domain_digest(
            ADMISSION_AUTHORITY_HEAD_DIGEST_DOMAIN,
            &Value::Object(receipt_preimage),
        )
        .ok();
        if claimed_head_sha256 != expected_head_sha256 {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::HeadDigestMismatch,
                "admission-authority head digest does not recompute over its receipt",
            ));
        }
        let expected_position = json!({
            "sourceId": ADMISSION_AUTHORITY_SOURCE_ID,
            "fileId": actual_file_id,
            "executorTerm": receipt["executorTerm"],
            "sequence": sequence,
            "offset": start_offset,
            "recordSha256": receipt["headSha256"],
        });
        let expected_head = json!({
            "sourceId": ADMISSION_AUTHORITY_SOURCE_ID,
            "ledgerFile": ADMISSION_AUTHORITY_LEDGER_FILE,
            "fileId": actual_file_id,
            "executorTerm": receipt["executorTerm"],
            "sequence": sequence,
            "endOffset": end_offset,
            "headSha256": receipt["headSha256"],
        });
        if receipt.get("position") != Some(&expected_position) {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::HeadDigestMismatch,
                "admission-authority receipt position does not reproduce its append",
            ));
        }
        if resulting_head != &expected_head {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::HeadDigestMismatch,
                "admission-authority resulting head does not reproduce its receipt",
            ));
        }

        let mut record_preimage = record
            .as_object()
            .expect("closed admission record is an object")
            .clone();
        let claimed_record_sha256 = record_preimage
            .remove("recordSha256")
            .and_then(|value| value.as_str().map(ToOwned::to_owned));
        let expected_record_sha256 = domain_digest(
            ADMISSION_AUTHORITY_RECORD_DIGEST_DOMAIN,
            &Value::Object(record_preimage),
        )
        .ok();
        if claimed_record_sha256 != expected_record_sha256 {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                "admission-authority record digest is forged",
            ));
        }

        if record_kind == "FenceAcquisition" {
            let requested_next_term = admission_authority_u64(&signed_recipe, "requestedNextTerm")?;
            let prior_fence_term = match admission_authority_text(&signed_recipe, "arm")? {
                "Genesis" => {
                    if !signed_recipe.get("priorFence").is_some_and(Value::is_null) {
                        return Err(admission_authority_replay_rejection(
                            AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                            "genesis fence must have a null priorFence",
                        ));
                    }
                    0
                }
                "Supersession" => signed_recipe
                    .pointer("/priorFence/executorTerm")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| {
                        admission_authority_replay_rejection(
                            AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                            "supersession fence omits priorFence.executorTerm",
                        )
                    })?,
                _ => {
                    return Err(admission_authority_replay_rejection(
                        AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                        "fence arm is not Genesis or Supersession",
                    ));
                }
            };
            let expected_from_prior_fence = prior_fence_term.checked_add(1).ok_or_else(|| {
                admission_authority_replay_rejection(
                    AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                    "prior fence term exceeds u64",
                )
            })?;
            if requested_next_term > expected_from_prior_fence {
                return Err(admission_authority_replay_rejection(
                    AdmissionAuthorityReplayRejectionCode::FenceTermSkipped,
                    "fence requestedNextTerm skips priorFence.executorTerm + 1",
                ));
            }
            if requested_next_term < expected_from_prior_fence {
                return Err(admission_authority_replay_rejection(
                    AdmissionAuthorityReplayRejectionCode::FenceTermRegressed,
                    "fence requestedNextTerm does not advance priorFence.executorTerm",
                ));
            }
            let expected_from_replay = latest_fence_term.checked_add(1).ok_or_else(|| {
                admission_authority_replay_rejection(
                    AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                    "latest replayed fence term exceeds u64",
                )
            })?;
            if requested_next_term > expected_from_replay {
                return Err(admission_authority_replay_rejection(
                    AdmissionAuthorityReplayRejectionCode::FenceTermSkipped,
                    "fence requestedNextTerm skips the latest replayed fence term",
                ));
            }
            if requested_next_term < expected_from_replay {
                return Err(admission_authority_replay_rejection(
                    AdmissionAuthorityReplayRejectionCode::FenceTermRegressed,
                    "fence requestedNextTerm regresses the latest replayed fence term",
                ));
            }
            if admission_authority_u64(receipt, "executorTerm")? != requested_next_term {
                return Err(admission_authority_replay_rejection(
                    AdmissionAuthorityReplayRejectionCode::MalformedRecord,
                    "fence receipt executorTerm differs from requestedNextTerm",
                ));
            }
            latest_fence_term = requested_next_term;
        }

        let record_sha256 =
            claimed_record_sha256.expect("verified admission record has a string recordSha256");
        // Per-digest replacement is DOMINATED by the record digest's position binding. The digest
        // covers the receipt, whose AdmissionAuthorityPositionV2 carries `sequence` and `offset`;
        // a legitimate record at another append position therefore occupies another map key.
        // Reaching a bucket length above one requires a duplicate digest alias, which the resolver
        // rejects as ambiguous, but retaining the Vec preserves that evidence if the schema's
        // position binding changes in a future revision.
        retained_records_by_sha256
            .entry(record_sha256)
            .or_default()
            .push(RetainedAdmissionAuthorityRecord {
                record_bytes: canonical(record),
                receipt: receipt.clone(),
                head: resulting_head.clone(),
                position: receipt["position"].clone(),
            });
        previous_head = resulting_head.clone();
        previous_receipt = Some(receipt.clone());
    }

    if &previous_head != observed_head {
        let replayed_sequence = admission_authority_u64(&previous_head, "sequence")?;
        let observed_sequence = admission_authority_u64(observed_head, "sequence")?;
        if observed_sequence > replayed_sequence {
            return Err(admission_authority_replay_rejection(
                AdmissionAuthorityReplayRejectionCode::SequenceSuccessorOmitted,
                "admission-authority record source omits a physical successor",
            ));
        }
        return Err(admission_authority_replay_rejection(
            AdmissionAuthorityReplayRejectionCode::HeadDigestMismatch,
            "observed admission-authority head differs from complete physical replay",
        ));
    }
    assert_admission_authority_prior_receipt_state(&previous_head, previous_receipt.as_ref())?;
    let current_receipt = previous_receipt.expect("nonempty verified replay has a receipt");
    Ok(VerifiedAdmissionAuthorityReplay {
        current_receipt,
        current_head: previous_head,
        latest_fence_term,
        retained_records_by_sha256,
    })
}
