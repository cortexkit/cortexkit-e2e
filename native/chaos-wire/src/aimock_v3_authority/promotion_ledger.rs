use super::*;

pub(super) fn host_promotion_ledger_rejection(
    code: HostPromotionLedgerRejectionCode,
    detail: impl Into<String>,
) -> HostPromotionLedgerRejection {
    HostPromotionLedgerRejection {
        code,
        detail: detail.into(),
    }
}

pub(super) fn host_promotion_ledger_acquisition_rejection(
    code: HostPromotionLedgerAcquisitionRejectionCode,
    detail: impl Into<String>,
) -> HostPromotionLedgerAcquisitionRejection {
    HostPromotionLedgerAcquisitionRejection {
        code,
        detail: detail.into(),
    }
}

impl HostPromotionLedgerMetadata {
    pub(super) fn from_file(file: &File) -> Result<Self, HostPromotionLedgerAcquisitionRejection> {
        let metadata = file.metadata().map_err(|error| {
            host_promotion_ledger_acquisition_rejection(
                HostPromotionLedgerAcquisitionRejectionCode::OpenFailed,
                format!("cannot inspect host-promotion ledger descriptor: {error}"),
            )
        })?;
        let mode = metadata.mode();
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            node_type: mode & FILE_TYPE_MASK,
            uid: metadata.uid(),
            gid: metadata.gid(),
            mode: mode & 0o7777,
            nlink: metadata.nlink(),
            size: metadata.size(),
            modified_seconds: metadata.mtime(),
            modified_nanoseconds: metadata.mtime_nsec(),
            changed_seconds: metadata.ctime(),
            changed_nanoseconds: metadata.ctime_nsec(),
        })
    }

    pub(super) fn stable_identity(&self) -> Value {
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

pub(super) fn open_host_promotion_ledger_descriptor(
    kind: LongLivedRecipeKind,
) -> Result<File, HostPromotionLedgerAcquisitionRejection> {
    let path = CString::new(kind.ledger_path()).expect("fixed host-promotion path contains no NUL");
    let descriptor = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if descriptor < 0 {
        return Err(host_promotion_ledger_acquisition_rejection(
            HostPromotionLedgerAcquisitionRejectionCode::OpenFailed,
            format!(
                "cannot open fixed {} host-promotion ledger: {}",
                kind.kind(),
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

#[cfg(test)]
pub(super) fn open_host_promotion_ledger_test_descriptor(
    path: &Path,
) -> Result<File, HostPromotionLedgerAcquisitionRejection> {
    let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        host_promotion_ledger_acquisition_rejection(
            HostPromotionLedgerAcquisitionRejectionCode::OpenFailed,
            "host-promotion ledger test path contains NUL",
        )
    })?;
    let descriptor = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if descriptor < 0 {
        return Err(host_promotion_ledger_acquisition_rejection(
            HostPromotionLedgerAcquisitionRejectionCode::OpenFailed,
            format!(
                "cannot open host-promotion ledger test descriptor: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

pub(super) fn assert_host_promotion_ledger_descriptor(
    file: &File,
) -> Result<(), HostPromotionLedgerAcquisitionRejection> {
    let status_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    let descriptor_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
    if status_flags < 0
        || descriptor_flags < 0
        || status_flags & libc::O_ACCMODE != libc::O_RDONLY
        || descriptor_flags & libc::FD_CLOEXEC == 0
    {
        return Err(host_promotion_ledger_acquisition_rejection(
            HostPromotionLedgerAcquisitionRejectionCode::DescriptorInvalid,
            "host-promotion ledger descriptor must remain O_RDONLY and O_CLOEXEC",
        ));
    }
    Ok(())
}

pub(super) fn assert_host_promotion_ledger_snapshot_complete(
    before: &HostPromotionLedgerMetadata,
    after: &HostPromotionLedgerMetadata,
    byte_count: usize,
    descriptor_end: u64,
) -> Result<(), HostPromotionLedgerAcquisitionRejection> {
    if before != after {
        return Err(host_promotion_ledger_acquisition_rejection(
            HostPromotionLedgerAcquisitionRejectionCode::MetadataChanged,
            "host-promotion ledger metadata changed across its single descriptor read",
        ));
    }
    if u64::try_from(byte_count).ok() != Some(descriptor_end) {
        return Err(host_promotion_ledger_acquisition_rejection(
            HostPromotionLedgerAcquisitionRejectionCode::ByteCountEofMismatch,
            "host-promotion ledger byte count differs from retained-descriptor EOF",
        ));
    }
    // Metadata equality normally makes this arm unreachable when stat and seek agree. It remains
    // necessary at a trust boundary because a filesystem can report a size that disagrees with EOF.
    if descriptor_end != before.size {
        return Err(host_promotion_ledger_acquisition_rejection(
            HostPromotionLedgerAcquisitionRejectionCode::DescriptorEofSizeMismatch,
            "host-promotion ledger retained-descriptor EOF differs from its recorded size",
        ));
    }
    Ok(())
}

pub(super) fn reconstruct_host_promotion_ledger_record(
    kind: LongLivedRecipeKind,
    recipe_bytes: &[u8],
    file_identity: &Value,
    file_identity_sha256: &str,
    sequence: u64,
    start_offset: u64,
    previous_head: &Value,
) -> Result<(Vec<u8>, Value), HostPromotionLedgerAcquisitionRejection> {
    let framed_length = u64::try_from(recipe_bytes.len())
        .ok()
        .and_then(|length| length.checked_add(1))
        .ok_or_else(|| {
            host_promotion_ledger_acquisition_rejection(
                HostPromotionLedgerAcquisitionRejectionCode::MalformedJsonlLine,
                "host-promotion JSONL frame length exceeds u64",
            )
        })?;
    let end_offset = start_offset.checked_add(framed_length).ok_or_else(|| {
        host_promotion_ledger_acquisition_rejection(
            HostPromotionLedgerAcquisitionRejectionCode::MalformedJsonlLine,
            "host-promotion JSONL end offset exceeds u64",
        )
    })?;
    let mut framed_bytes = recipe_bytes.to_vec();
    framed_bytes.push(b'\n');
    let mut receipt = json!({
        "schemaVersion": "chaos.host-promotion-ledger-receipt/v2",
        "ledgerId": kind.ledger_id(),
        "fileIdentity": file_identity,
        "fileObservationBefore": {
            "stableIdentity": file_identity,
            "size": start_offset.to_string(),
        },
        "fileObservationAfter": {
            "stableIdentity": file_identity,
            "size": end_offset.to_string(),
        },
        "sequence": sequence,
        "startOffset": start_offset,
        "endOffset": end_offset,
        "framedLength": framed_length,
        "previousHeadSha256": previous_head.get("headSha256").cloned().unwrap_or(Value::Null),
        "payloadSha256": digest(recipe_bytes),
        "frameSha256": digest(&framed_bytes),
    });
    let receipt_head_sha256 = domain_digest(HOST_PROMOTION_LEDGER_HEAD_DIGEST_DOMAIN, &receipt)
        .map_err(|error| {
            host_promotion_ledger_acquisition_rejection(
                HostPromotionLedgerAcquisitionRejectionCode::MalformedJsonlLine,
                format!("cannot derive host-promotion receipt head: {}", error.0),
            )
        })?;
    receipt["headSha256"] = Value::String(receipt_head_sha256.clone());
    let resulting_head = json!({
        "ledgerId": kind.ledger_id(),
        "fileIdentitySha256": file_identity_sha256,
        "sequence": sequence,
        "endOffset": end_offset,
        "headSha256": receipt_head_sha256,
    });
    let recipe_wrapper = json!({
        "schemaVersion": "chaos.canonical-bytes/v2",
        "schemaId": kind.schema_version(),
        "encoding": "CanonicalJson",
        "bytesBase64": BASE64.encode(recipe_bytes),
        "byteLength": recipe_bytes.len(),
        "sha256": digest(recipe_bytes),
    });
    let mut record = json!({
        "schemaVersion": kind.carrier_schema_version(),
        "recordKind": kind.kind(),
        "tag": "LongLivedEnrollmentRecord",
        "recipe": recipe_wrapper,
        "receipt": receipt,
        "resultingHead": resulting_head,
    });
    let record_sha256 = domain_digest(HOST_PROMOTION_ENROLLMENT_RECORD_DIGEST_DOMAIN, &record)
        .map_err(|error| {
            host_promotion_ledger_acquisition_rejection(
                HostPromotionLedgerAcquisitionRejectionCode::MalformedJsonlLine,
                format!(
                    "cannot derive host-promotion enrollment record: {}",
                    error.0
                ),
            )
        })?;
    record["recordSha256"] = Value::String(record_sha256);
    Ok((canonical(&record), resulting_head))
}

pub(super) fn parse_host_promotion_ledger_jsonl(
    kind: LongLivedRecipeKind,
    file_bytes: &[u8],
    actual_file_identity: &Value,
) -> Result<HostPromotionLedgerReplay, HostPromotionLedgerAcquisitionRejection> {
    if file_bytes.is_empty() {
        return Err(host_promotion_ledger_acquisition_rejection(
            HostPromotionLedgerAcquisitionRejectionCode::EmptyLedger,
            format!("{} host-promotion ledger is empty", kind.kind()),
        ));
    }
    if !file_bytes.ends_with(b"\n") {
        return Err(host_promotion_ledger_acquisition_rejection(
            HostPromotionLedgerAcquisitionRejectionCode::MalformedJsonlLine,
            format!(
                "{} host-promotion ledger has an unterminated JSONL line",
                kind.kind()
            ),
        ));
    }

    let actual_file_identity_sha256 = domain_digest(
        HOST_PROMOTION_LEDGER_FILE_IDENTITY_DIGEST_DOMAIN,
        actual_file_identity,
    )
    .map_err(|error| {
        host_promotion_ledger_acquisition_rejection(
            HostPromotionLedgerAcquisitionRejectionCode::MalformedJsonlLine,
            format!("cannot derive host-promotion file identity: {}", error.0),
        )
    })?;
    let mut previous_head = json!({
        "ledgerId": kind.ledger_id(),
        "fileIdentitySha256": actual_file_identity_sha256,
        "sequence": 0,
        "endOffset": 0,
        "headSha256": ZERO_SHA256,
    });
    let mut record_bytes = Vec::new();
    let mut start_offset = 0_u64;
    for (index, framed_line) in file_bytes
        .split_inclusive(|byte| *byte == b'\n')
        .enumerate()
    {
        let line = &framed_line[..framed_line.len() - 1];
        let recipe = host_promotion_ledger_json(
            line,
            MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES,
            HostPromotionLedgerRejectionCode::EnrollmentRecipeForged,
            "host-promotion JSONL recipe",
        )
        .map_err(|error| {
            host_promotion_ledger_acquisition_rejection(
                HostPromotionLedgerAcquisitionRejectionCode::MalformedJsonlLine,
                format!(
                    "{} host-promotion ledger line {} is malformed: {}",
                    kind.kind(),
                    index + 1,
                    error.detail
                ),
            )
        })?;
        if ledger_value_text(&recipe, "kind") != Some(kind.kind()) {
            return Err(host_promotion_ledger_acquisition_rejection(
                HostPromotionLedgerAcquisitionRejectionCode::KindPathMismatch,
                format!(
                    "{} fixed ledger path contains a different recipe kind at line {}",
                    kind.kind(),
                    index + 1
                ),
            ));
        }
        let sequence = u64::try_from(index)
            .ok()
            .and_then(|value| value.checked_add(1))
            .ok_or_else(|| {
                host_promotion_ledger_acquisition_rejection(
                    HostPromotionLedgerAcquisitionRejectionCode::MalformedJsonlLine,
                    "host-promotion ledger sequence exceeds u64",
                )
            })?;
        let (record, resulting_head) = reconstruct_host_promotion_ledger_record(
            kind,
            line,
            actual_file_identity,
            &actual_file_identity_sha256,
            sequence,
            start_offset,
            &previous_head,
        )?;
        start_offset = resulting_head
            .get("endOffset")
            .and_then(Value::as_u64)
            .expect("reconstructed host-promotion head has a u64 end offset");
        previous_head = resulting_head;
        record_bytes.push(record);
    }
    Ok(HostPromotionLedgerReplay {
        kind,
        record_bytes,
        observed_current_head: previous_head,
    })
}

pub(super) fn read_opened_host_promotion_ledger_once(
    mut file: File,
    kind: LongLivedRecipeKind,
) -> Result<HostPromotionLedgerReplay, HostPromotionLedgerAcquisitionRejection> {
    assert_host_promotion_ledger_descriptor(&file)?;
    let before = HostPromotionLedgerMetadata::from_file(&file)?;
    if before.node_type != REGULAR_FILE_TYPE {
        return Err(host_promotion_ledger_acquisition_rejection(
            HostPromotionLedgerAcquisitionRejectionCode::RegularFileRequired,
            format!(
                "{} host-promotion ledger must be a regular file",
                kind.kind()
            ),
        ));
    }

    // All replay bytes, EOF, and metadata observations come from this retained descriptor. A second
    // content read would reopen the race between history validation and current-head validation.
    let mut file_bytes = Vec::new();
    (&mut file)
        .take(before.size.saturating_add(1))
        .read_to_end(&mut file_bytes)
        .map_err(|error| {
            host_promotion_ledger_acquisition_rejection(
                HostPromotionLedgerAcquisitionRejectionCode::OpenFailed,
                format!("cannot read host-promotion ledger descriptor: {error}"),
            )
        })?;
    let descriptor_end = file.seek(SeekFrom::End(0)).map_err(|error| {
        host_promotion_ledger_acquisition_rejection(
            HostPromotionLedgerAcquisitionRejectionCode::OpenFailed,
            format!("cannot observe host-promotion ledger descriptor EOF: {error}"),
        )
    })?;
    let after = HostPromotionLedgerMetadata::from_file(&file)?;
    assert_host_promotion_ledger_snapshot_complete(
        &before,
        &after,
        file_bytes.len(),
        descriptor_end,
    )?;
    parse_host_promotion_ledger_jsonl(kind, &file_bytes, &before.stable_identity())
}

pub(super) fn read_one_host_promotion_ledger_replay(
    kind: LongLivedRecipeKind,
) -> Result<HostPromotionLedgerReplay, HostPromotionLedgerAcquisitionRejection> {
    read_opened_host_promotion_ledger_once(open_host_promotion_ledger_descriptor(kind)?, kind)
}

/// Reads complete fixed-path ledger histories in the consumer's load-bearing positional order.
///
/// Each JSONL frame is the exact signed recipe appended before its receipt existed. This reader
/// reconstructs every receipt, resulting head, and outer enrollment record from those retained
/// bytes, their offsets, and the opened descriptor identity; it never substitutes the authority's
/// already-selected current record for unread history.
///
/// Index 0 is Machine, index 1 is Runner, and index 2 is HostWitness. The verifier selects current
/// authority roots in exactly that order, so neither callers nor collection iteration may reorder
/// this array. Paths are obtained only from `LongLivedRecipeKind::ledger_path`.
pub(super) fn read_host_promotion_ledger_replays_before_bootstrap()
-> Result<[HostPromotionLedgerReplay; 3], HostPromotionLedgerAcquisitionRejection> {
    Ok([
        read_one_host_promotion_ledger_replay(LongLivedRecipeKind::Machine)?,
        read_one_host_promotion_ledger_replay(LongLivedRecipeKind::Runner)?,
        read_one_host_promotion_ledger_replay(LongLivedRecipeKind::HostWitness)?,
    ])
}

pub(super) fn ledger_value_u64(value: &Value, field_name: &str) -> Option<u64> {
    value.get(field_name).and_then(Value::as_u64)
}

pub(super) fn ledger_value_text<'a>(value: &'a Value, field_name: &str) -> Option<&'a str> {
    value.get(field_name).and_then(Value::as_str)
}

pub(super) fn host_promotion_ledger_json(
    bytes: &[u8],
    maximum: usize,
    code: HostPromotionLedgerRejectionCode,
    label: &str,
) -> Result<Value, HostPromotionLedgerRejection> {
    if bytes.is_empty() || bytes.len() > maximum {
        return Err(host_promotion_ledger_rejection(
            code,
            format!("{label} exceeds its exact byte cap"),
        ));
    }
    match canonicalize_bootstrap_v2_for_parity(
        bytes,
        BootstrapV2SourceFormatForParity::CanonicalJson,
    ) {
        BootstrapV2CanonicalizationResultForParity::Canonicalized {
            canonical_bytes, ..
        } if canonical_bytes == bytes => serde_json::from_slice(bytes).map_err(|error| {
            host_promotion_ledger_rejection(code, format!("{label} cannot be parsed: {error}"))
        }),
        BootstrapV2CanonicalizationResultForParity::Canonicalized { .. }
        | BootstrapV2CanonicalizationResultForParity::Rejected { .. } => Err(
            host_promotion_ledger_rejection(code, format!("{label} is not CanonicalJsonV2")),
        ),
    }
}

pub(super) fn host_promotion_ledger_wrapper_bytes(
    wrapper: &Value,
    expected_schema: &str,
    maximum: usize,
    missing_code: HostPromotionLedgerRejectionCode,
    forged_code: HostPromotionLedgerRejectionCode,
    label: &str,
) -> Result<Vec<u8>, HostPromotionLedgerRejection> {
    if wrapper.is_null() {
        return Err(host_promotion_ledger_rejection(
            missing_code,
            format!("{label} is missing"),
        ));
    }
    canonical_recipe_wrapper_bytes(wrapper, expected_schema, maximum).map_err(|error| {
        host_promotion_ledger_rejection(forged_code, format!("{label}: {}", error.detail))
    })
}

pub(super) fn current_host_promotion_ledger_artifacts(
    enrollment: &VerifiedLongLivedEnrollmentRecipes,
) -> Result<CurrentHostPromotionLedgerArtifacts, HostPromotionLedgerRejection> {
    let authority: Value =
        serde_json::from_slice(&enrollment.root.authority_bytes).map_err(|error| {
            host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
                format!("verified HostPromotionAuthority no longer parses: {error}"),
            )
        })?;
    let machine_record_bytes = host_promotion_ledger_wrapper_bytes(
        authority.get("machineEnrollment").unwrap_or(&Value::Null),
        LongLivedRecipeKind::Machine.carrier_schema_version(),
        MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES,
        HostPromotionLedgerRejectionCode::EnrollmentRecordMissing,
        HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
        "Machine current enrollment record",
    )?;
    let machine_root = authority
        .get("machineEnrollmentRoot")
        .filter(|root| !root.is_null())
        .cloned()
        .ok_or_else(|| {
            host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentRootMissing,
                "Machine current enrollment root is missing",
            )
        })?;

    let mut witness_records = Vec::with_capacity(2);
    let mut witness_roots = Vec::with_capacity(2);
    for (field_name, kind) in [
        ("runnerWitness", LongLivedRecipeKind::Runner),
        ("hostWitness", LongLivedRecipeKind::HostWitness),
    ] {
        let witness_bytes = host_promotion_ledger_wrapper_bytes(
            authority.get(field_name).unwrap_or(&Value::Null),
            "chaos.host-promotion-witness/v2",
            MAX_HOST_PROMOTION_AUTHORITY_BYTES,
            HostPromotionLedgerRejectionCode::EnrollmentRecordMissing,
            HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
            field_name,
        )?;
        let witness = host_promotion_ledger_json(
            &witness_bytes,
            MAX_HOST_PROMOTION_AUTHORITY_BYTES,
            HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
            field_name,
        )?;
        let record_bytes = host_promotion_ledger_wrapper_bytes(
            witness.get("longLivedEnrollment").unwrap_or(&Value::Null),
            kind.carrier_schema_version(),
            MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES,
            HostPromotionLedgerRejectionCode::EnrollmentRecordMissing,
            HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
            &format!("{} current enrollment record", kind.kind()),
        )?;
        let root = witness
            .get("longLivedEnrollmentRoot")
            .filter(|root| !root.is_null())
            .cloned()
            .ok_or_else(|| {
                host_promotion_ledger_rejection(
                    HostPromotionLedgerRejectionCode::EnrollmentRootMissing,
                    format!("{} current enrollment root is missing", kind.kind()),
                )
            })?;
        let witness_machine_bytes = host_promotion_ledger_wrapper_bytes(
            witness.get("machineEnrollment").unwrap_or(&Value::Null),
            LongLivedRecipeKind::Machine.carrier_schema_version(),
            MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES,
            HostPromotionLedgerRejectionCode::EnrollmentRecordMissing,
            HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
            &format!("{field_name} Machine enrollment record"),
        )?;
        if witness_machine_bytes != machine_record_bytes {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
                format!("{field_name} carries a different Machine enrollment record"),
            ));
        }
        if witness.get("machineEnrollmentRoot") != Some(&machine_root) {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentRootForged,
                format!("{field_name} carries a different Machine enrollment root"),
            ));
        }
        witness_records.push(record_bytes);
        witness_roots.push(root);
    }

    Ok(CurrentHostPromotionLedgerArtifacts {
        record_bytes: [
            machine_record_bytes,
            witness_records.remove(0),
            witness_records.remove(0),
        ],
        roots: [
            machine_root,
            witness_roots.remove(0),
            witness_roots.remove(0),
        ],
    })
}

pub(super) fn parse_host_promotion_ledger_record(
    bytes: &[u8],
    kind: LongLivedRecipeKind,
) -> Result<ParsedHostPromotionLedgerRecord, HostPromotionLedgerRejection> {
    let value = host_promotion_ledger_json(
        bytes,
        MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES,
        HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
        "long-lived enrollment record",
    )?;
    let object = value.as_object().ok_or_else(|| {
        host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
            "long-lived enrollment record is not an object",
        )
    })?;
    let recipe_wrapper = object.get("recipe").ok_or_else(|| {
        host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentRecipeMissing,
            "long-lived enrollment record has no recipe",
        )
    })?;
    let receipt = object
        .get("receipt")
        .filter(|value| !value.is_null())
        .cloned()
        .ok_or_else(|| {
            host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentReceiptMissing,
                "long-lived enrollment record has no receipt",
            )
        })?;
    let resulting_head = object
        .get("resultingHead")
        .filter(|value| !value.is_null())
        .cloned()
        .ok_or_else(|| {
            host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentHeadMissing,
                "long-lived enrollment record has no resulting head",
            )
        })?;
    let recipe_bytes = host_promotion_ledger_wrapper_bytes(
        recipe_wrapper,
        kind.schema_version(),
        MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES,
        HostPromotionLedgerRejectionCode::EnrollmentRecipeMissing,
        HostPromotionLedgerRejectionCode::EnrollmentRecipeForged,
        "long-lived enrollment recipe",
    )?;
    let recipe = host_promotion_ledger_json(
        &recipe_bytes,
        MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES,
        HostPromotionLedgerRejectionCode::EnrollmentRecipeForged,
        "long-lived enrollment recipe",
    )?;
    Ok(ParsedHostPromotionLedgerRecord {
        bytes: bytes.to_vec(),
        value,
        recipe_bytes,
        recipe,
        receipt,
        resulting_head,
    })
}

pub(super) fn reordered_permutation(values: &[u64]) -> bool {
    if values.len() < 2 {
        return false;
    }
    let expected = (1..=values.len())
        .filter_map(|value| u64::try_from(value).ok())
        .collect::<Vec<_>>();
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    sorted == expected && values != expected
}

pub(super) fn host_promotion_record_is_forged(
    record: &ParsedHostPromotionLedgerRecord,
    kind: LongLivedRecipeKind,
) -> bool {
    const FIELDS: &[&str] = &[
        "schemaVersion",
        "recordKind",
        "tag",
        "recipe",
        "receipt",
        "resultingHead",
        "recordSha256",
    ];
    let Some(object) = record.value.as_object() else {
        return true;
    };
    let actual = object.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected = FIELDS.iter().copied().collect::<BTreeSet<_>>();
    if actual != expected
        || ledger_value_text(&record.value, "schemaVersion") != Some(kind.carrier_schema_version())
        || ledger_value_text(&record.value, "recordKind") != Some(kind.kind())
        || ledger_value_text(&record.value, "tag") != Some("LongLivedEnrollmentRecord")
    {
        return true;
    }
    let mut preimage = object.clone();
    let claimed_digest = preimage
        .remove("recordSha256")
        .and_then(|value| value.as_str().map(ToOwned::to_owned));
    let expected_digest = domain_digest(
        HOST_PROMOTION_ENROLLMENT_RECORD_DIGEST_DOMAIN,
        &Value::Object(preimage),
    )
    .ok();
    if claimed_digest != expected_digest {
        return true;
    }
    let Ok(schema) = serde_json::from_str::<Value>(kind.carrier_schema_source()) else {
        return true;
    };
    let Ok(validator) = jsonschema::draft7::new(&schema) else {
        return true;
    };
    !validator.is_valid(&record.value)
}

pub(super) fn host_promotion_receipt_is_forged(
    record: &ParsedHostPromotionLedgerRecord,
    binding: &Value,
    previous_head: &Value,
) -> bool {
    const FIELDS: &[&str] = &[
        "schemaVersion",
        "ledgerId",
        "fileIdentity",
        "fileObservationBefore",
        "fileObservationAfter",
        "sequence",
        "startOffset",
        "endOffset",
        "framedLength",
        "previousHeadSha256",
        "payloadSha256",
        "frameSha256",
        "headSha256",
    ];
    let Some(receipt) = record.receipt.as_object() else {
        return true;
    };
    let actual = receipt.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected = FIELDS.iter().copied().collect::<BTreeSet<_>>();
    let start = ledger_value_u64(&record.receipt, "startOffset");
    let end = ledger_value_u64(&record.receipt, "endOffset");
    let framed = ledger_value_u64(&record.receipt, "framedLength");
    let before_size = record
        .receipt
        .pointer("/fileObservationBefore/size")
        .and_then(Value::as_str);
    let after_size = record
        .receipt
        .pointer("/fileObservationAfter/size")
        .and_then(Value::as_str);
    let mut framed_bytes = record.recipe_bytes.clone();
    framed_bytes.push(b'\n');
    let mut preimage = receipt.clone();
    let claimed_head = preimage
        .remove("headSha256")
        .and_then(|value| value.as_str().map(ToOwned::to_owned));
    let expected_head = domain_digest(
        HOST_PROMOTION_LEDGER_HEAD_DIGEST_DOMAIN,
        &Value::Object(preimage),
    )
    .ok();
    actual != expected
        || canonical(&record.receipt).len() > MAX_HOST_PROMOTION_LEDGER_RECEIPT_BYTES
        || ledger_value_text(&record.receipt, "schemaVersion")
            != Some("chaos.host-promotion-ledger-receipt/v2")
        || record.receipt.get("fileIdentity") != binding.get("fileIdentity")
        || record
            .receipt
            .pointer("/fileObservationBefore/stableIdentity")
            != binding.get("fileIdentity")
        || record
            .receipt
            .pointer("/fileObservationAfter/stableIdentity")
            != binding.get("fileIdentity")
        || start
            .zip(framed)
            .and_then(|(start, framed)| start.checked_add(framed))
            != end
        || before_size.and_then(|size| canonical_decimal(size, "before size").ok()) != start
        || after_size.and_then(|size| canonical_decimal(size, "after size").ok()) != end
        || ledger_value_text(&record.receipt, "previousHeadSha256")
            != ledger_value_text(previous_head, "headSha256")
        || ledger_value_text(&record.receipt, "payloadSha256")
            != Some(digest(&record.recipe_bytes).as_str())
        || ledger_value_text(&record.receipt, "frameSha256") != Some(digest(&framed_bytes).as_str())
        || claimed_head != expected_head
}

pub(super) fn host_promotion_head_is_forged(
    head: &Value,
    receipt: &Value,
    binding: &Value,
    kind: LongLivedRecipeKind,
) -> bool {
    const FIELDS: &[&str] = &[
        "ledgerId",
        "fileIdentitySha256",
        "sequence",
        "endOffset",
        "headSha256",
    ];
    let Some(object) = head.as_object() else {
        return true;
    };
    let actual = object.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected = FIELDS.iter().copied().collect::<BTreeSet<_>>();
    actual != expected
        || canonical(head).len() > MAX_HOST_PROMOTION_LEDGER_HEAD_BYTES
        || ledger_value_text(head, "ledgerId") != Some(kind.ledger_id())
        || head.get("fileIdentitySha256") != binding.get("fileIdentitySha256")
        || ledger_value_u64(head, "sequence") != ledger_value_u64(receipt, "sequence")
        || ledger_value_u64(head, "endOffset") != ledger_value_u64(receipt, "endOffset")
        || ledger_value_text(head, "headSha256") != ledger_value_text(receipt, "headSha256")
}

pub(super) fn host_promotion_root_is_forged(
    root: &Value,
    record: &ParsedHostPromotionLedgerRecord,
    kind: LongLivedRecipeKind,
    anchor_digest: &str,
) -> bool {
    const FIELDS: &[&str] = &[
        "kind",
        "currentRecordSha256",
        "receipt",
        "head",
        "provisioningAnchorSha256",
    ];
    let Some(object) = root.as_object() else {
        return true;
    };
    let actual = object.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected = FIELDS.iter().copied().collect::<BTreeSet<_>>();
    actual != expected
        || ledger_value_text(root, "kind") != Some(kind.kind())
        || root.get("currentRecordSha256") != record.value.get("recordSha256")
        || root.get("receipt") != Some(&record.receipt)
        || root.get("head") != Some(&record.resulting_head)
        || ledger_value_text(root, "provisioningAnchorSha256") != Some(anchor_digest)
}

pub(super) fn verify_host_promotion_record_recipe(
    record: &ParsedHostPromotionLedgerRecord,
    kind: LongLivedRecipeKind,
    anchor: &Value,
    local_anchor: &VerifiedLocalProvisioningAnchor,
) -> bool {
    match kind {
        LongLivedRecipeKind::Machine => {
            verify_machine_recipe(&record.recipe, anchor, local_anchor).is_ok()
        }
        LongLivedRecipeKind::Runner | LongLivedRecipeKind::HostWitness => {
            verify_subject_recipe(&record.recipe, kind, anchor, local_anchor).is_ok()
        }
    }
}

pub(super) fn verify_one_host_promotion_ledger_chain(
    enrollment: &VerifiedLongLivedEnrollmentRecipes,
    replay: &HostPromotionLedgerReplay,
    current_record_bytes: &[u8],
    current_root: &Value,
    kind: LongLivedRecipeKind,
) -> Result<(), HostPromotionLedgerRejection> {
    if replay.kind != kind {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::CrossLedgerReplay,
            format!(
                "{} replay was supplied in the {} slot",
                replay.kind.kind(),
                kind.kind()
            ),
        ));
    }
    if replay.record_bytes.is_empty() {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentRecordMissing,
            format!("{} ledger has no enrollment record", kind.kind()),
        ));
    }
    let anchor: Value = serde_json::from_slice(&enrollment.root.local_anchor.canonical_bytes.bytes)
        .map_err(|error| {
            host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::CrossAnchorReplay,
                format!("verified provisioning anchor no longer parses: {error}"),
            )
        })?;
    let binding = anchor
        .get("ledgerBindings")
        .and_then(Value::as_array)
        .and_then(|bindings| bindings.get(kind.binding_index()))
        .ok_or_else(|| {
            host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::KindSelectedLedgerMismatch,
                format!("{} anchor ledger binding is missing", kind.kind()),
            )
        })?;
    let encoded_path = BASE64.encode(kind.ledger_path().as_bytes());
    if ledger_value_text(binding, "kind") != Some(kind.kind())
        || ledger_value_text(binding, "ledgerId") != Some(kind.ledger_id())
        || ledger_value_text(binding, "path") != Some(encoded_path.as_str())
    {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::KindSelectedLedgerMismatch,
            format!(
                "{} anchor binding selects the wrong ledger or path",
                kind.kind()
            ),
        ));
    }
    let expected_file_identity_digest = binding.get("fileIdentity").and_then(|identity| {
        domain_digest(HOST_PROMOTION_LEDGER_FILE_IDENTITY_DIGEST_DOMAIN, identity).ok()
    });
    if binding.get("fileIdentitySha256").and_then(Value::as_str)
        != expected_file_identity_digest.as_deref()
    {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::LedgerFileIdentityMismatch,
            format!(
                "{} anchor ledger file identity digest is forged",
                kind.kind()
            ),
        ));
    }

    let records = replay
        .record_bytes
        .iter()
        .map(|bytes| parse_host_promotion_ledger_record(bytes, kind))
        .collect::<Result<Vec<_>, _>>()?;
    if records
        .windows(2)
        .any(|pair| pair[0].bytes == pair[1].bytes)
    {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::DuplicateSuccessor,
            format!("{} ledger repeats a successor record", kind.kind()),
        ));
    }
    let recipe_sequences = records
        .iter()
        .filter_map(|record| ledger_value_u64(&record.recipe, "enrollmentEpoch"))
        .collect::<Vec<_>>();
    let receipt_sequences = records
        .iter()
        .filter_map(|record| ledger_value_u64(&record.receipt, "sequence"))
        .collect::<Vec<_>>();
    let head_sequences = records
        .iter()
        .filter_map(|record| ledger_value_u64(&record.resulting_head, "sequence"))
        .collect::<Vec<_>>();
    if recipe_sequences == receipt_sequences
        && receipt_sequences == head_sequences
        && reordered_permutation(&receipt_sequences)
    {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentRecordReordered,
            format!("{} enrollment records are reordered", kind.kind()),
        ));
    }
    if reordered_permutation(&recipe_sequences)
        && receipt_sequences
            == (1..=records.len())
                .filter_map(|n| u64::try_from(n).ok())
                .collect::<Vec<_>>()
        && head_sequences == receipt_sequences
    {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentRecipeReordered,
            format!("{} enrollment recipes are reordered", kind.kind()),
        ));
    }
    if reordered_permutation(&receipt_sequences)
        && recipe_sequences
            == (1..=records.len())
                .filter_map(|n| u64::try_from(n).ok())
                .collect::<Vec<_>>()
        && head_sequences == recipe_sequences
    {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentReceiptReordered,
            format!("{} enrollment receipts are reordered", kind.kind()),
        ));
    }
    if reordered_permutation(&head_sequences)
        && recipe_sequences
            == (1..=records.len())
                .filter_map(|n| u64::try_from(n).ok())
                .collect::<Vec<_>>()
        && receipt_sequences == recipe_sequences
    {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentHeadReordered,
            format!("{} enrollment heads are reordered", kind.kind()),
        ));
    }

    let genesis_head = json!({
        "ledgerId": kind.ledger_id(),
        "fileIdentitySha256": binding["fileIdentitySha256"],
        "sequence": 0,
        "endOffset": 0,
        "headSha256": ZERO_SHA256,
    });
    let mut previous_head = genesis_head;
    let mut previous_receipt: Option<&Value> = None;
    for (index, record) in records.iter().enumerate() {
        let record_kind = ledger_value_text(&record.value, "recordKind");
        if record_kind.is_some() && record_kind != Some(kind.kind()) {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::CrossLedgerReplay,
                format!("{} ledger contains a {record_kind:?} record", kind.kind()),
            ));
        }
        let receipt_schema = ledger_value_text(&record.receipt, "schemaVersion");
        let receipt_ledger = ledger_value_text(&record.receipt, "ledgerId");
        if receipt_schema == Some("chaos.runner-ledger-receipt/v2")
            || receipt_ledger.is_some_and(|ledger| ledger.starts_with("bootstrap-"))
        {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::RunnerBootstrapLedgerSubstitution,
                format!("{} ledger contains a runner-bootstrap receipt", kind.kind()),
            ));
        }
        if receipt_ledger != Some(kind.ledger_id())
            || ledger_value_text(&record.resulting_head, "ledgerId") != Some(kind.ledger_id())
        {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::KindSelectedLedgerMismatch,
                format!(
                    "{} record selects a different host-promotion ledger",
                    kind.kind()
                ),
            ));
        }
        if record.receipt.get("fileIdentity") != binding.get("fileIdentity")
            || record.resulting_head.get("fileIdentitySha256") != binding.get("fileIdentitySha256")
        {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::LedgerFileIdentityMismatch,
                format!(
                    "{} record uses a different ledger file identity",
                    kind.kind()
                ),
            ));
        }
        if ledger_value_text(&record.recipe, "provisioningAnchorSha256")
            != Some(enrollment.root.local_anchor.anchor_digest.as_str())
            || record.recipe.get("provisioningAnchorId") != anchor.get("anchorId")
            || record.recipe.get("provisioningAnchorGeneration") != anchor.get("anchorGeneration")
        {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::CrossAnchorReplay,
                format!(
                    "{} record was replayed across provisioning anchors",
                    kind.kind()
                ),
            ));
        }

        let expected_sequence = u64::try_from(index + 1).expect("bounded ledger index");
        let prior_receipt = record.recipe.get("observedPriorLedgerReceipt");
        let prior_head = record.recipe.get("observedPriorLedgerHead");
        if index == 0 && prior_receipt.is_some_and(|receipt| !receipt.is_null()) {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::NonNullGenesisReceipt,
                format!("{} genesis recipe has a prior receipt", kind.kind()),
            ));
        }
        if index > 0 && prior_receipt.is_none_or(Value::is_null) {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::NullPriorReceiptAfterGenesis,
                format!("{} successor recipe has a null prior receipt", kind.kind()),
            ));
        }
        let current_receipt_sequence = ledger_value_u64(&record.receipt, "sequence");
        let prior_receipt_sequence =
            prior_receipt.and_then(|receipt| ledger_value_u64(receipt, "sequence"));
        let prior_head_sequence = prior_head.and_then(|head| ledger_value_u64(head, "sequence"));
        let enrollment_epoch = ledger_value_u64(&record.recipe, "enrollmentEpoch").unwrap_or(0);
        if enrollment_epoch > expected_sequence {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentEpochSkipped,
                format!("{} enrollment epoch skips a successor", kind.kind()),
            ));
        }
        if enrollment_epoch < expected_sequence {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentEpochRegressed,
                format!("{} enrollment epoch regresses or repeats", kind.kind()),
            ));
        }
        let receipt_sequence = current_receipt_sequence.unwrap_or(0);
        if receipt_sequence > expected_sequence {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::ReceiptSequenceSkipped,
                format!("{} receipt sequence skips a successor", kind.kind()),
            ));
        }
        if receipt_sequence < expected_sequence {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::ReceiptSequenceRegressed,
                format!("{} receipt sequence regresses or repeats", kind.kind()),
            ));
        }
        if prior_receipt_sequence == current_receipt_sequence
            || prior_head_sequence == current_receipt_sequence
        {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::RecipeCarriesOwnReceiptOrHead,
                format!("{} recipe carries its own receipt or head", kind.kind()),
            ));
        }
        if prior_receipt_sequence
            .zip(current_receipt_sequence)
            .is_some_and(|(prior, current)| prior > current)
            || prior_head_sequence
                .zip(current_receipt_sequence)
                .is_some_and(|(prior, current)| prior > current)
        {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::RecipeCarriesFutureReceiptOrHead,
                format!("{} recipe carries a future receipt or head", kind.kind()),
            ));
        }
        let prior_end = ledger_value_u64(&previous_head, "endOffset").unwrap_or(0);
        let start = ledger_value_u64(&record.receipt, "startOffset").unwrap_or(0);
        if start > prior_end {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::SuccessorGap,
                format!("{} receipt leaves an offset gap", kind.kind()),
            ));
        }
        if !verify_host_promotion_record_recipe(
            record,
            kind,
            &anchor,
            &enrollment.root.local_anchor,
        ) {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentRecipeForged,
                format!("{} enrollment recipe is forged", kind.kind()),
            ));
        }
        let mut receipt_preimage = record.receipt.as_object().cloned().unwrap_or_default();
        let claimed_receipt_head = receipt_preimage
            .remove("headSha256")
            .and_then(|value| value.as_str().map(ToOwned::to_owned));
        let runner_domain_head = domain_digest(
            RUNNER_LEDGER_HEAD_DIGEST_DOMAIN,
            &Value::Object(receipt_preimage),
        )
        .ok();
        if runner_domain_head.is_some() && claimed_receipt_head == runner_domain_head {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::RunnerLedgerDomainSubstitution,
                format!("{} receipt uses the runner-ledger head domain", kind.kind()),
            ));
        }
        if host_promotion_receipt_is_forged(record, binding, &previous_head) {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentReceiptForged,
                format!("{} enrollment receipt is forged", kind.kind()),
            ));
        }
        if host_promotion_head_is_forged(&record.resulting_head, &record.receipt, binding, kind) {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentHeadForged,
                format!("{} enrollment head is forged", kind.kind()),
            ));
        }
        if prior_head != Some(&previous_head) || (index > 0 && prior_receipt != previous_receipt) {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentRecipeForged,
                format!(
                    "{} recipe does not name its immediate predecessor",
                    kind.kind()
                ),
            ));
        }
        if host_promotion_record_is_forged(record, kind) {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
                format!("{} enrollment record is forged", kind.kind()),
            ));
        }
        previous_head = record.resulting_head.clone();
        previous_receipt = Some(&record.receipt);
    }

    let current_record = records.last().expect("non-empty records");
    let observed_sequence =
        ledger_value_u64(&replay.observed_current_head, "sequence").unwrap_or(0);
    let final_sequence = ledger_value_u64(&current_record.resulting_head, "sequence").unwrap_or(0);
    if observed_sequence > final_sequence {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::OmittedSuccessor,
            format!(
                "{} replay omits a successor present at the observed file head",
                kind.kind()
            ),
        ));
    }
    let root_sequence = current_root
        .pointer("/head/sequence")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if root_sequence < final_sequence || root_sequence < observed_sequence {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::StaleNonCurrentRoot,
            format!(
                "{} root does not select the current ledger record",
                kind.kind()
            ),
        ));
    }
    if replay.observed_current_head != current_record.resulting_head {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentHeadForged,
            format!("{} observed current head differs from replay", kind.kind()),
        ));
    }
    if host_promotion_root_is_forged(
        current_root,
        current_record,
        kind,
        &enrollment.root.local_anchor.anchor_digest,
    ) {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentRootForged,
            format!("{} current enrollment root is forged", kind.kind()),
        ));
    }
    if current_record.bytes != current_record_bytes {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
            format!(
                "{} authority record is not the replay current record",
                kind.kind()
            ),
        ));
    }
    let expected_recipe = match kind {
        LongLivedRecipeKind::Machine => &enrollment.machine_recipe,
        LongLivedRecipeKind::Runner => &enrollment.runner_recipe,
        LongLivedRecipeKind::HostWitness => &enrollment.host_witness_recipe,
    };
    if &current_record.recipe != expected_recipe {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentRecipeForged,
            format!(
                "{} current recipe differs from the verified authority recipe",
                kind.kind()
            ),
        ));
    }
    Ok(())
}

pub(super) fn verify_host_promotion_enrollment_ledgers(
    root: VerifiedProvisioningAnchorRoot,
    replays: &[HostPromotionLedgerReplay; 3],
) -> Result<VerifiedHostPromotionLedgerChains, HostPromotionLedgerRejection> {
    let enrollment = verify_long_lived_enrollment_recipes(root).map_err(|error| {
        let code = if error.code == LongLivedRecipeRejectionCode::RecipeMissing {
            HostPromotionLedgerRejectionCode::EnrollmentRecipeMissing
        } else {
            HostPromotionLedgerRejectionCode::EnrollmentRecipeForged
        };
        host_promotion_ledger_rejection(code, error.detail)
    })?;
    let current = current_host_promotion_ledger_artifacts(&enrollment)?;
    let root_kinds = current
        .roots
        .iter()
        .filter_map(|root| ledger_value_text(root, "kind"))
        .collect::<Vec<_>>();
    if root_kinds.len() == 3
        && root_kinds.iter().copied().collect::<BTreeSet<_>>()
            == ["Machine", "Runner", "HostWitness"].into_iter().collect()
        && root_kinds != ["Machine", "Runner", "HostWitness"]
    {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentRootReordered,
            "kind-selected current enrollment roots are reordered",
        ));
    }
    for (index, kind) in [
        LongLivedRecipeKind::Machine,
        LongLivedRecipeKind::Runner,
        LongLivedRecipeKind::HostWitness,
    ]
    .into_iter()
    .enumerate()
    {
        verify_one_host_promotion_ledger_chain(
            &enrollment,
            &replays[index],
            &current.record_bytes[index],
            &current.roots[index],
            kind,
        )?;
    }
    Ok(VerifiedHostPromotionLedgerChains { enrollment })
}
