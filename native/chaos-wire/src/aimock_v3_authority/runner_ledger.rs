use super::*;

impl RunnerLedgerId {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Roster => "bootstrap-roster.v2.jsonl",
            Self::Status => "bootstrap-status.v2.jsonl",
            Self::Session => "bootstrap-session.v2.jsonl",
            Self::ExportAudit => "bootstrap-export-audit.v2.jsonl",
        }
    }
}

impl RunnerRecordKind {
    pub(super) fn from_name(name: &str) -> Option<Self> {
        match name {
            "ChallengeAccepted" => Some(Self::ChallengeAccepted),
            "ChallengeRefused" => Some(Self::ChallengeRefused),
            "RosterGenesis" => Some(Self::RosterGenesis),
            "RosterRotation" => Some(Self::RosterRotation),
            "RunnerEnrollment" => Some(Self::RunnerEnrollment),
            "HostWitnessEnrollment" => Some(Self::HostWitnessEnrollment),
            "VerifierEnrollment" => Some(Self::VerifierEnrollment),
            "TrustStatus" => Some(Self::TrustStatus),
            "ExportAudit" => Some(Self::ExportAudit),
            _ => None,
        }
    }

    pub(super) fn ledger_id(self) -> RunnerLedgerId {
        match self {
            Self::ChallengeAccepted | Self::ChallengeRefused => RunnerLedgerId::Session,
            Self::RosterGenesis | Self::RosterRotation => RunnerLedgerId::Roster,
            Self::RunnerEnrollment
            | Self::HostWitnessEnrollment
            | Self::VerifierEnrollment
            | Self::TrustStatus => RunnerLedgerId::Status,
            Self::ExportAudit => RunnerLedgerId::ExportAudit,
        }
    }

    pub(super) fn recipe_schema(self) -> &'static str {
        match self {
            Self::ChallengeAccepted => "chaos.bootstrap-challenge-acceptance-recipe/v2",
            Self::ChallengeRefused => "chaos.bootstrap-challenge-refusal-recipe/v2",
            Self::RosterGenesis => "chaos.bootstrap-trust-roster-genesis-recipe/v2",
            Self::RosterRotation => "chaos.bootstrap-trust-roster-rotation-recipe/v2",
            Self::RunnerEnrollment => "chaos.bootstrap-runner-enrollment-recipe/v2",
            Self::HostWitnessEnrollment => "chaos.bootstrap-host-witness-enrollment-recipe/v2",
            Self::VerifierEnrollment => {
                "chaos.bootstrap-executor-admission-verifier-enrollment-recipe/v2"
            }
            Self::TrustStatus => "chaos.bootstrap-trust-status-recipe/v2",
            Self::ExportAudit => "chaos.runner-export-audit-recipe/v2",
        }
    }

    pub(super) fn prior_fields(self) -> Option<(&'static str, &'static str)> {
        match self.ledger_id() {
            RunnerLedgerId::Roster => {
                Some(("observedPriorRosterReceipt", "observedPriorRosterHead"))
            }
            RunnerLedgerId::Status => {
                Some(("observedPriorStatusReceipt", "observedPriorStatusHead"))
            }
            RunnerLedgerId::Session => {
                Some(("observedPriorSessionReceipt", "observedPriorSessionHead"))
            }
            RunnerLedgerId::ExportAudit => None,
        }
    }
}

pub(super) fn runner_ledger_rejection(
    code: RunnerLedgerRejectionCode,
    detail: impl Into<String>,
) -> RunnerLedgerRejection {
    RunnerLedgerRejection {
        code,
        detail: detail.into(),
    }
}

impl RunnerLedgerMetadata {
    pub(super) fn from_file(file: &File) -> Result<Self, RunnerLedgerRejection> {
        let metadata = file.metadata().map_err(|error| {
            runner_ledger_rejection(
                RunnerLedgerRejectionCode::OpenFailed,
                format!("cannot inspect runner-ledger descriptor: {error}"),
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

pub(super) fn open_runner_ledger_descriptor(path: &Path) -> Result<File, RunnerLedgerRejection> {
    let path_bytes = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        runner_ledger_rejection(
            RunnerLedgerRejectionCode::OpenFailed,
            "runner-ledger path contains NUL",
        )
    })?;
    let descriptor = unsafe {
        libc::open(
            path_bytes.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if descriptor < 0 {
        return Err(runner_ledger_rejection(
            RunnerLedgerRejectionCode::OpenFailed,
            format!(
                "cannot open runner ledger: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

pub(super) fn assert_runner_ledger_descriptor(file: &File) -> Result<(), RunnerLedgerRejection> {
    let status_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    let descriptor_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
    if status_flags < 0
        || descriptor_flags < 0
        || status_flags & libc::O_ACCMODE != libc::O_RDONLY
        || descriptor_flags & libc::FD_CLOEXEC == 0
    {
        return Err(runner_ledger_rejection(
            RunnerLedgerRejectionCode::DescriptorInvalid,
            "runner-ledger descriptor must remain O_RDONLY and O_CLOEXEC",
        ));
    }
    Ok(())
}

pub(super) fn read_runner_ledger_once(
    path: &Path,
) -> Result<(Vec<u8>, Value, u64), RunnerLedgerRejection> {
    let mut file = open_runner_ledger_descriptor(path)?;
    assert_runner_ledger_descriptor(&file)?;
    let before = RunnerLedgerMetadata::from_file(&file)?;
    if before.node_type != REGULAR_FILE_TYPE {
        return Err(runner_ledger_rejection(
            RunnerLedgerRejectionCode::RegularFileRequired,
            "runner ledger must be a regular file",
        ));
    }

    // The retained descriptor is read once, and every replay hash below uses this one buffer.
    // A second read would reopen the race between content validation and head validation.
    let mut bytes = Vec::new();
    (&mut file)
        .take(before.size.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| {
            runner_ledger_rejection(
                RunnerLedgerRejectionCode::OpenFailed,
                format!("cannot read runner-ledger descriptor: {error}"),
            )
        })?;
    let descriptor_end = file.seek(SeekFrom::End(0)).map_err(|error| {
        runner_ledger_rejection(
            RunnerLedgerRejectionCode::OpenFailed,
            format!("cannot observe runner-ledger descriptor EOF: {error}"),
        )
    })?;
    let after = RunnerLedgerMetadata::from_file(&file)?;
    // The third arm is DOMINATED and retained deliberately: RunnerLedgerMetadata compares size,
    // so any growth or truncation that moves the descriptor's EOF away from the recorded size
    // also moves `after`, and `before != after` fires first. No vector can isolate it, which is
    // why no test names it -- that is domination, not a coverage gap. It stays because it is the
    // only arm that survives a kernel or filesystem whose stat and seek disagree, and this is a
    // trust boundary where a lying size is exactly the input worth refusing.
    if before != after
        || u64::try_from(bytes.len()).ok() != Some(descriptor_end)
        || descriptor_end != before.size
    {
        return Err(runner_ledger_rejection(
            RunnerLedgerRejectionCode::MetadataChanged,
            "runner-ledger metadata or descriptor EOF changed across its single read",
        ));
    }
    let identity = before.stable_identity();
    Ok((bytes, identity, descriptor_end))
}

pub(super) fn runner_ledger_exact_fields(value: &Value, fields: &[&str]) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    object.keys().map(String::as_str).collect::<BTreeSet<_>>()
        == fields.iter().copied().collect::<BTreeSet<_>>()
}

pub(super) fn runner_ledger_u64(value: &Value, name: &str) -> Result<u64, RunnerLedgerRejection> {
    value.get(name).and_then(Value::as_u64).ok_or_else(|| {
        runner_ledger_rejection(
            RunnerLedgerRejectionCode::MalformedRecord,
            format!("runner-ledger {name} is not a u64"),
        )
    })
}

pub(super) fn runner_ledger_text<'a>(
    value: &'a Value,
    name: &str,
) -> Result<&'a str, RunnerLedgerRejection> {
    value.get(name).and_then(Value::as_str).ok_or_else(|| {
        runner_ledger_rejection(
            RunnerLedgerRejectionCode::MalformedRecord,
            format!("runner-ledger {name} is not a string"),
        )
    })
}

pub(super) fn runner_ledger_recipe_bytes(
    wrapper: &Value,
    kind: RunnerRecordKind,
) -> Result<(Vec<u8>, Value), RunnerLedgerRejection> {
    const FIELDS: &[&str] = &[
        "schemaVersion",
        "schemaId",
        "encoding",
        "bytesBase64",
        "byteLength",
        "sha256",
    ];
    if !runner_ledger_exact_fields(wrapper, FIELDS)
        || runner_ledger_text(wrapper, "schemaVersion")? != "chaos.canonical-bytes/v2"
        || runner_ledger_text(wrapper, "schemaId")? != kind.recipe_schema()
        || runner_ledger_text(wrapper, "encoding")? != "CanonicalJson"
    {
        return Err(runner_ledger_rejection(
            RunnerLedgerRejectionCode::MalformedRecord,
            "runner durable record carries the wrong signed-recipe wrapper",
        ));
    }
    let encoded = runner_ledger_text(wrapper, "bytesBase64")?;
    let bytes = BASE64.decode(encoded).map_err(|_| {
        runner_ledger_rejection(
            RunnerLedgerRejectionCode::MalformedRecord,
            "runner signed-recipe wrapper contains invalid base64",
        )
    })?;
    if BASE64.encode(&bytes) != encoded
        || runner_ledger_u64(wrapper, "byteLength")?
            != u64::try_from(bytes.len()).unwrap_or(u64::MAX)
        || runner_ledger_text(wrapper, "sha256")? != digest(&bytes)
    {
        return Err(runner_ledger_rejection(
            RunnerLedgerRejectionCode::MalformedRecord,
            "runner signed-recipe byte wrapper is inconsistent",
        ));
    }
    let recipe = match canonicalize_bootstrap_v2_for_parity(
        &bytes,
        BootstrapV2SourceFormatForParity::CanonicalJson,
    ) {
        BootstrapV2CanonicalizationResultForParity::Canonicalized {
            canonical_bytes, ..
        } if canonical_bytes == bytes => serde_json::from_slice::<Value>(&bytes).ok(),
        BootstrapV2CanonicalizationResultForParity::Canonicalized { .. }
        | BootstrapV2CanonicalizationResultForParity::Rejected { .. } => None,
    }
    .filter(|recipe| {
        recipe.get("schemaVersion").and_then(Value::as_str) == Some(kind.recipe_schema())
    })
    .ok_or_else(|| {
        runner_ledger_rejection(
            RunnerLedgerRejectionCode::MalformedRecord,
            "runner signed recipe is not its claimed canonical recipe type",
        )
    })?;
    Ok((bytes, recipe))
}

pub(super) fn runner_ledger_genesis_head(
    ledger_id: RunnerLedgerId,
    file_identity_sha256: &str,
) -> Value {
    json!({
        "ledgerId": ledger_id.as_str(),
        "fileIdentitySha256": file_identity_sha256,
        "sequence": 0,
        "endOffset": 0,
        "headSha256": ZERO_SHA256,
    })
}

/// Replays one descriptor snapshot without assuming that a writer is quiesced.
///
/// Content, descriptor EOF, and both metadata observations come from one retained descriptor;
/// no path metadata is consulted after open. An append overlapping those observations rejects as
/// an unstable snapshot instead of mixing file cuts.
pub(super) fn verify_runner_ledger(
    path: &Path,
    ledger_id: RunnerLedgerId,
    durable_records: &[Value],
    observed_head: &Value,
) -> Result<VerifiedRunnerLedgerReplay, RunnerLedgerRejection> {
    const RECORD_FIELDS: &[&str] = &[
        "schemaVersion",
        "recordKind",
        "signedRecipe",
        "receipt",
        "resultingHead",
        "recordSha256",
    ];
    const RECEIPT_FIELDS: &[&str] = &[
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
    const HEAD_FIELDS: &[&str] = &[
        "ledgerId",
        "fileIdentitySha256",
        "sequence",
        "endOffset",
        "headSha256",
    ];

    let (file_bytes, actual_file_identity, physical_end_offset) = read_runner_ledger_once(path)?;
    let claimed_end_offset = runner_ledger_u64(observed_head, "endOffset")?;
    if claimed_end_offset != physical_end_offset {
        return Err(runner_ledger_rejection(
            RunnerLedgerRejectionCode::PhysicalEndOffsetMismatch,
            format!(
                "runner-ledger head ends at {claimed_end_offset}, physical EOF is {physical_end_offset}"
            ),
        ));
    }
    if !runner_ledger_exact_fields(observed_head, HEAD_FIELDS)
        || runner_ledger_text(observed_head, "ledgerId")? != ledger_id.as_str()
    {
        return Err(runner_ledger_rejection(
            RunnerLedgerRejectionCode::LedgerIdMismatch,
            "observed runner-ledger head selects another ledger",
        ));
    }

    let actual_identity_digest = domain_digest(
        RUNNER_LEDGER_FILE_IDENTITY_DIGEST_DOMAIN,
        &actual_file_identity,
    )
    .map_err(|error| {
        runner_ledger_rejection(
            RunnerLedgerRejectionCode::MalformedRecord,
            format!("cannot hash actual runner-ledger file identity: {error}"),
        )
    })?;
    let mut previous_head = runner_ledger_genesis_head(ledger_id, &actual_identity_digest);
    let mut previous_receipt: Option<Value> = None;
    let mut first_accepted_challenges = BTreeMap::new();
    let mut retained_carriers_by_sha256: BTreeMap<String, Vec<RetainedRunnerCarrier>> =
        BTreeMap::new();

    for record in durable_records {
        if !runner_ledger_exact_fields(record, RECORD_FIELDS)
            || runner_ledger_text(record, "schemaVersion")? != "chaos.runner-durable-record/v2"
        {
            return Err(runner_ledger_rejection(
                RunnerLedgerRejectionCode::MalformedRecord,
                "runner durable record has the wrong closed field set",
            ));
        }
        let record_kind_name = runner_ledger_text(record, "recordKind")?;
        let parsed_record_kind = RunnerRecordKind::from_name(record_kind_name);
        if parsed_record_kind.is_none() {
            return Err(runner_ledger_rejection(
                RunnerLedgerRejectionCode::UnknownRecordKind,
                format!("runner durable record kind {record_kind_name:?} is not closed"),
            ));
        }
        let record_kind = parsed_record_kind.unwrap_or(RunnerRecordKind::ChallengeAccepted);
        let receipt = record.get("receipt").ok_or_else(|| {
            runner_ledger_rejection(
                RunnerLedgerRejectionCode::MalformedRecord,
                "runner durable record has no receipt",
            )
        })?;
        let resulting_head = record.get("resultingHead").ok_or_else(|| {
            runner_ledger_rejection(
                RunnerLedgerRejectionCode::MalformedRecord,
                "runner durable record has no resulting head",
            )
        })?;
        if record_kind.ledger_id() != ledger_id
            || runner_ledger_text(receipt, "ledgerId")? != ledger_id.as_str()
            || runner_ledger_text(resulting_head, "ledgerId")? != ledger_id.as_str()
        {
            return Err(runner_ledger_rejection(
                RunnerLedgerRejectionCode::LedgerIdMismatch,
                format!("{record_kind_name} was replayed in the wrong runner ledger"),
            ));
        }
        if !runner_ledger_exact_fields(receipt, RECEIPT_FIELDS)
            || !runner_ledger_exact_fields(resulting_head, HEAD_FIELDS)
            || runner_ledger_text(receipt, "schemaVersion")? != "chaos.runner-ledger-receipt/v2"
        {
            return Err(runner_ledger_rejection(
                RunnerLedgerRejectionCode::MalformedRecord,
                "runner receipt or resulting head has the wrong closed field set",
            ));
        }

        let sequence = runner_ledger_u64(receipt, "sequence")?;
        let previous_sequence = runner_ledger_u64(&previous_head, "sequence")?;
        let next_sequence = previous_sequence.checked_add(1).ok_or_else(|| {
            runner_ledger_rejection(
                RunnerLedgerRejectionCode::MalformedRecord,
                "runner-ledger sequence exceeds u64",
            )
        })?;
        if sequence > next_sequence {
            return Err(runner_ledger_rejection(
                RunnerLedgerRejectionCode::SequenceGap,
                "runner-ledger receipt sequence leaves a gap",
            ));
        }
        if sequence == previous_sequence {
            return Err(runner_ledger_rejection(
                RunnerLedgerRejectionCode::SequenceDuplicate,
                "runner-ledger receipt sequence duplicates its predecessor",
            ));
        }
        if sequence < previous_sequence {
            return Err(runner_ledger_rejection(
                RunnerLedgerRejectionCode::SequenceRegression,
                "runner-ledger receipt sequence regresses",
            ));
        }

        let receipt_identity = receipt.get("fileIdentity").ok_or_else(|| {
            runner_ledger_rejection(
                RunnerLedgerRejectionCode::MalformedRecord,
                "runner-ledger receipt omits fileIdentity",
            )
        })?;
        if receipt_identity != &actual_file_identity
            || receipt.pointer("/fileObservationBefore/stableIdentity")
                != Some(&actual_file_identity)
            || receipt.pointer("/fileObservationAfter/stableIdentity")
                != Some(&actual_file_identity)
        {
            return Err(runner_ledger_rejection(
                RunnerLedgerRejectionCode::FileIdentityMismatch,
                "runner-ledger receipt identity differs from the opened file",
            ));
        }
        let receipt_identity_digest =
            domain_digest(RUNNER_LEDGER_FILE_IDENTITY_DIGEST_DOMAIN, receipt_identity).map_err(
                |error| {
                    runner_ledger_rejection(
                        RunnerLedgerRejectionCode::MalformedRecord,
                        format!("cannot hash runner-ledger receipt file identity: {error}"),
                    )
                },
            )?;
        if runner_ledger_text(resulting_head, "fileIdentitySha256")? != receipt_identity_digest {
            return Err(runner_ledger_rejection(
                RunnerLedgerRejectionCode::FileIdentityDigestMismatch,
                "runner-ledger head file-identity digest is not recomputed from its receipt",
            ));
        }

        let (recipe_bytes, recipe) = runner_ledger_recipe_bytes(
            record.get("signedRecipe").unwrap_or(&Value::Null),
            record_kind,
        )?;
        let start_offset = runner_ledger_u64(receipt, "startOffset")?;
        let end_offset = runner_ledger_u64(receipt, "endOffset")?;
        let framed_length = runner_ledger_u64(receipt, "framedLength")?;
        let expected_start = runner_ledger_u64(&previous_head, "endOffset")?;
        let expected_framed_length = u64::try_from(recipe_bytes.len())
            .ok()
            .and_then(|length| length.checked_add(1))
            .ok_or_else(|| {
                runner_ledger_rejection(
                    RunnerLedgerRejectionCode::MalformedRecord,
                    "runner signed-recipe frame length exceeds u64",
                )
            })?;
        let expected_end = expected_start
            .checked_add(expected_framed_length)
            .ok_or_else(|| {
                runner_ledger_rejection(
                    RunnerLedgerRejectionCode::MalformedRecord,
                    "runner-ledger end offset exceeds u64",
                )
            })?;
        let before_size = receipt
            .pointer("/fileObservationBefore/size")
            .and_then(Value::as_str)
            .and_then(|size| canonical_decimal(size, "runner before size").ok());
        let after_size = receipt
            .pointer("/fileObservationAfter/size")
            .and_then(Value::as_str)
            .and_then(|size| canonical_decimal(size, "runner after size").ok());
        let mut framed_bytes = recipe_bytes.clone();
        framed_bytes.push(b'\n');
        let start_index = usize::try_from(start_offset).ok();
        let end_index = usize::try_from(end_offset).ok();
        let physical_frame_matches = start_index
            .zip(end_index)
            .and_then(|(start, end)| file_bytes.get(start..end))
            == Some(framed_bytes.as_slice());
        if start_offset != expected_start
            || framed_length != expected_framed_length
            || end_offset != expected_end
            || before_size != Some(start_offset)
            || after_size != Some(end_offset)
            || !physical_frame_matches
            || runner_ledger_text(receipt, "previousHeadSha256")?
                != runner_ledger_text(&previous_head, "headSha256")?
            || runner_ledger_text(receipt, "payloadSha256")? != digest(&recipe_bytes)
            || runner_ledger_text(receipt, "frameSha256")? != digest(&framed_bytes)
        {
            return Err(runner_ledger_rejection(
                RunnerLedgerRejectionCode::MalformedRecord,
                "runner receipt does not describe the replayed physical frame",
            ));
        }

        if let Some((prior_receipt_field, prior_head_field)) = record_kind.prior_fields()
            && (recipe.get(prior_head_field) != Some(&previous_head)
                || recipe.get(prior_receipt_field) != previous_receipt.as_ref())
        {
            let genesis_null = previous_receipt.is_none()
                && recipe.get(prior_receipt_field).is_some_and(Value::is_null)
                && recipe.get(prior_head_field) == Some(&previous_head);
            if !genesis_null {
                return Err(runner_ledger_rejection(
                    RunnerLedgerRejectionCode::MalformedRecord,
                    "runner signed recipe does not name its exact replay predecessor",
                ));
            }
        }

        let receipt_object = receipt
            .as_object()
            .expect("exact receipt fields require object");
        let mut receipt_preimage = receipt_object.clone();
        let claimed_head_sha256 = receipt_preimage
            .remove("headSha256")
            .and_then(|value| value.as_str().map(ToOwned::to_owned));
        let expected_head_sha256 = domain_digest(
            RUNNER_LEDGER_HEAD_DIGEST_DOMAIN,
            &Value::Object(receipt_preimage),
        )
        .ok();
        if claimed_head_sha256 != expected_head_sha256
            || resulting_head.get("sequence") != receipt.get("sequence")
            || resulting_head.get("endOffset") != receipt.get("endOffset")
            || resulting_head.get("headSha256") != receipt.get("headSha256")
        {
            return Err(runner_ledger_rejection(
                RunnerLedgerRejectionCode::HeadDigestMismatch,
                "runner-ledger head does not recompute over the replayed receipt and content",
            ));
        }

        let record_object = record
            .as_object()
            .expect("exact record fields require object");
        let mut record_preimage = record_object.clone();
        let claimed_record_digest = record_preimage
            .remove("recordSha256")
            .and_then(|value| value.as_str().map(ToOwned::to_owned));
        let expected_record_digest = domain_digest(
            RUNNER_DURABLE_RECORD_DIGEST_DOMAIN,
            &Value::Object(record_preimage),
        )
        .ok();
        if claimed_record_digest != expected_record_digest {
            return Err(runner_ledger_rejection(
                RunnerLedgerRejectionCode::MalformedRecord,
                "runner durable-record digest is forged",
            ));
        }

        let carrier_bytes = canonical(record);
        let carrier_sha256 = digest(&carrier_bytes);
        let retained_receipt = RunnerLedgerReceiptV2(receipt.clone());
        let retained_head = RunnerLedgerHeadV2(resulting_head.clone());
        // The accumulation here is DOMINATED by the key geometry and no vector can observe it:
        // the index is keyed by carrier_sha256, so two distinct carriers occupy two distinct
        // keys and per-key replacement could not lose either. A Vec longer than one entry would
        // require the same canonical bytes to recur, which cannot happen legitimately because a
        // record binds its own ledger position -- SessionRunnerLedgerHeadV2 carries `sequence`
        // and `endOffset`, and the receipt additionally chains `previousHeadSha256`, all inside
        // the canonical content the digest covers. A carrier re-attested at a later position
        // therefore has different bytes and a different key; identical bytes twice is a replay,
        // which the resolver rejects as a duplicate alias.
        //
        // Those three field names are load-bearing rather than decorative: if a schema revision
        // ever drops position binding from the embedded head, this domination stops holding and
        // the Vec becomes the only thing preserving re-attested evidence. Named so the claim is
        // checkable rather than an appeal to the design in general.
        retained_carriers_by_sha256
            .entry(carrier_sha256)
            .or_default()
            .push(RetainedRunnerCarrier {
                carrier_bytes: carrier_bytes.clone(),
                receipt: retained_receipt.clone(),
                head: retained_head.clone(),
            });

        if record_kind == RunnerRecordKind::ChallengeAccepted {
            let key = runner_ledger_text(&recipe, "challengeUniquenessKey")?.to_owned();
            let bootstrap_epoch_id = runner_ledger_text(&recipe, "bootstrapEpochId")?.to_owned();
            // Capture the receipt and head already verified for this record before the replay cursor
            // advances. Re-reading them from a later pointer would make the pointer its own witness.
            if first_accepted_challenges.contains_key(&key) {
                return Err(runner_ledger_rejection(
                    RunnerLedgerRejectionCode::DuplicateAcceptance,
                    "runner session ledger contains a second accepted carrier for one challenge uniqueness key",
                ));
            }
            first_accepted_challenges.insert(
                key,
                FirstAcceptedRunnerChallenge {
                    bootstrap_epoch_id,
                    carrier_bytes,
                    receipt: retained_receipt,
                    head: retained_head,
                },
            );
        }
        previous_head = resulting_head.clone();
        previous_receipt = Some(receipt.clone());
    }

    if &previous_head != observed_head {
        return Err(runner_ledger_rejection(
            RunnerLedgerRejectionCode::HeadDigestMismatch,
            "observed runner-ledger head differs from complete physical replay",
        ));
    }
    Ok(VerifiedRunnerLedgerReplay {
        current_head: previous_head,
        first_accepted_challenges,
        retained_carriers_by_sha256,
    })
}

pub(super) fn runner_carrier_resolution_rejection(
    code: RunnerCarrierResolutionRejectionCode,
    detail: impl Into<String>,
) -> RunnerCarrierResolutionRejection {
    RunnerCarrierResolutionRejection {
        code,
        detail: detail.into(),
    }
}
