use super::*;

impl BootstrapBranchKind {
    pub(super) fn from_value(value: &Value) -> Option<Self> {
        match value.get("branchKind").and_then(Value::as_str) {
            Some("Genesis") => Some(Self::Genesis),
            Some("Supersession") => Some(Self::Supersession),
            _ => None,
        }
    }
}

pub(super) fn branch_witness_rejection(
    code: BootstrapBranchWitnessRejectionCode,
    detail: impl Into<String>,
) -> BootstrapBranchWitnessRejection {
    BootstrapBranchWitnessRejection {
        code,
        detail: detail.into(),
    }
}

pub(super) fn branch_value_without_fields(
    value: &Value,
    fields: &[&str],
    code: BootstrapBranchWitnessRejectionCode,
    label: &str,
) -> Result<Value, BootstrapBranchWitnessRejection> {
    let mut object = value
        .as_object()
        .cloned()
        .ok_or_else(|| branch_witness_rejection(code, format!("{label} is not a JSON object")))?;
    for field in fields {
        object.remove(*field);
    }
    Ok(Value::Object(object))
}

pub(super) fn branch_signature_preimage(
    branch: &Value,
    domain: &str,
    code: BootstrapBranchWitnessRejectionCode,
) -> Result<Vec<u8>, BootstrapBranchWitnessRejection> {
    // Both role signatures cover the selected arm and terminal digest. Excluding both signatures
    // avoids a circular preimage while keeping either signature independently replaceable.
    let signed = branch_value_without_fields(
        branch,
        &["runnerSignature", "hostWitnessSignature"],
        code,
        "branch signature preimage",
    )?;
    let bytes = canonical(&signed);
    let length = u32::try_from(bytes.len())
        .map_err(|_| branch_witness_rejection(code, "branch signature preimage exceeds u32"))?;
    let mut preimage = domain.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&length.to_be_bytes());
    preimage.extend_from_slice(&bytes);
    Ok(preimage)
}

pub(super) fn branch_signer_key<'a>(
    signature: &Value,
    status: &'a VerifiedBootstrapStatusCarrierVectors,
    role: &str,
    code: BootstrapBranchWitnessRejectionCode,
) -> Result<&'a TrustedBootstrapKey, BootstrapBranchWitnessRejection> {
    let matches = status
        .status_carriers
        .as_slice()
        .iter()
        .filter_map(|carrier| carrier.verified_projection.active_trusted_key.as_ref())
        .filter(|key| {
            key.role == role
                && signature.get("role").and_then(Value::as_str) == Some(role)
                && authority_signature_joins_enrolled_key(signature, key)
        })
        .collect::<Vec<_>>();
    match matches.as_slice() {
        [key] => Ok(*key),
        _ => Err(branch_witness_rejection(
            code,
            format!(
                "{role} branch signature does not select exactly one active key from the verified enrollment/status vector"
            ),
        )),
    }
}

pub(super) fn verify_branch_role_signature(
    branch: &Value,
    status: &VerifiedBootstrapStatusCarrierVectors,
    field_name: &str,
    role: &str,
    domain: &str,
    key_code: BootstrapBranchWitnessRejectionCode,
    signature_code: BootstrapBranchWitnessRejectionCode,
) -> Result<(), BootstrapBranchWitnessRejection> {
    let signature = branch.get(field_name).ok_or_else(|| {
        branch_witness_rejection(signature_code, format!("{field_name} is missing"))
    })?;
    let key = branch_signer_key(signature, status, role, key_code)?;
    let encoded = signature
        .get("signatureBase64")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            branch_witness_rejection(
                signature_code,
                format!("{field_name} omits signatureBase64"),
            )
        })?;
    let signature_bytes = BASE64.decode(encoded).map_err(|_| {
        branch_witness_rejection(signature_code, format!("{field_name} is not base64"))
    })?;
    if BASE64.encode(&signature_bytes) != encoded {
        return Err(branch_witness_rejection(
            signature_code,
            format!("{field_name} is not canonical base64"),
        ));
    }
    let preimage = branch_signature_preimage(branch, domain, signature_code)?;
    verify_trusted_bootstrap_signature(key, &preimage, &signature_bytes).map_err(|rejection| {
        branch_witness_rejection(
            signature_code,
            format!("{field_name} was rejected by the {rejection:?} arm"),
        )
    })
}

pub(super) fn branch_runner_carrier_pointer(
    value: &Value,
    label: &str,
) -> Result<RunnerCarrierPointerV2, BootstrapBranchWitnessRejection> {
    let carrier_sha256 = value
        .get("carrierSha256")
        .and_then(Value::as_str)
        .and_then(|value| hex::decode(value).ok())
        .and_then(|bytes| bytes.try_into().ok())
        .map(Sha256)
        .ok_or_else(|| {
            branch_witness_rejection(
                BootstrapBranchWitnessRejectionCode::EnrollmentStatusResolutionInvalid,
                format!("{label} has no SHA-256 carrier digest"),
            )
        })?;
    Ok(RunnerCarrierPointerV2 {
        carrier_sha256,
        receipt: RunnerLedgerReceiptV2(value.get("receipt").cloned().unwrap_or(Value::Null)),
        head: RunnerLedgerHeadV2(value.get("head").cloned().unwrap_or(Value::Null)),
    })
}

pub(super) fn resolve_branch_status_carrier(
    pointer: &Value,
    status: &VerifiedBootstrapStatusCarrierVectors,
    replay: &VerifiedRunnerLedgerReplay,
    label: &str,
) -> Result<Value, BootstrapBranchWitnessRejection> {
    let pointer = branch_runner_carrier_pointer(pointer, label)?;
    let resolved = resolve_runner_carrier(&pointer, replay).map_err(|error| {
        branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::EnrollmentStatusResolutionInvalid,
            format!("{label} resolver rejected with {:?}", error.code),
        )
    })?;
    let record: Value = serde_json::from_slice(resolved.carrier_bytes()).map_err(|error| {
        branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::EnrollmentStatusResolutionInvalid,
            format!("{label} resolved carrier cannot parse: {error}"),
        )
    })?;
    let record_kind = record
        .get("recordKind")
        .and_then(Value::as_str)
        .and_then(RunnerRecordKind::from_name)
        .filter(|kind| kind.ledger_id() == RunnerLedgerId::Status)
        .ok_or_else(|| {
            branch_witness_rejection(
                BootstrapBranchWitnessRejectionCode::EnrollmentStatusResolutionInvalid,
                format!("{label} resolves another runner-ledger family"),
            )
        })?;
    let (recipe_bytes, recipe) = runner_ledger_recipe_bytes(
        record.get("signedRecipe").unwrap_or(&Value::Null),
        record_kind,
    )
    .map_err(|error| {
        branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::EnrollmentStatusResolutionInvalid,
            format!("{label} signed recipe was rejected with {:?}", error.code),
        )
    })?;
    // The pointer resolves the full durable runner record, while the epoch transports its exact
    // signed recipe as the EnrollmentStatusRecord payload. Both verified sources must converge.
    if !status
        .status_carriers
        .as_slice()
        .iter()
        .any(|carrier| carrier.bytes == recipe_bytes)
    {
        return Err(branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::EnrollmentStatusResolutionInvalid,
            format!("{label} signed recipe is absent from the verified enrollment/status vector"),
        ));
    }
    Ok(recipe)
}

pub(super) fn resolve_branch_enrollment_status_authority(
    pointer: &Value,
    status_vectors: &VerifiedBootstrapStatusCarrierVectors,
    status_replay: &VerifiedRunnerLedgerReplay,
    label: &str,
) -> Result<ResolvedBranchStatusAuthority, BootstrapBranchWitnessRejection> {
    let subject_role = pointer
        .get("subjectRole")
        .and_then(Value::as_str)
        .unwrap_or("");
    let enrollment_schema = match subject_role {
        "Runner" => "chaos.bootstrap-runner-enrollment-recipe/v2",
        "HostWitness" => "chaos.bootstrap-host-witness-enrollment-recipe/v2",
        "ExecutorAdmissionVerifier" => {
            "chaos.bootstrap-executor-admission-verifier-enrollment-recipe/v2"
        }
        _ => {
            return Err(branch_witness_rejection(
                BootstrapBranchWitnessRejectionCode::EnrollmentStatusResolutionInvalid,
                format!("{label} selects a non-enrollable subject role"),
            ));
        }
    };
    let enrollment_pointer = pointer.get("enrollment").cloned().unwrap_or(Value::Null);
    let enrollment = resolve_branch_status_carrier(
        &enrollment_pointer,
        status_vectors,
        status_replay,
        &format!("{label}.enrollment"),
    )?;
    let status = resolve_branch_status_carrier(
        pointer.get("status").unwrap_or(&Value::Null),
        status_vectors,
        status_replay,
        &format!("{label}.status"),
    )?;
    let subject = pointer.get("subject").cloned().unwrap_or(Value::Null);
    let subject_key = pointer.get("subjectKey").cloned().unwrap_or(Value::Null);
    let enrollment_id = enrollment
        .get("enrollmentId")
        .cloned()
        .unwrap_or(Value::Null);
    let campaign = enrollment.get("campaign").cloned().unwrap_or(Value::Null);
    if enrollment.get("schemaVersion").and_then(Value::as_str) != Some(enrollment_schema)
        || status.get("schemaVersion").and_then(Value::as_str)
            != Some("chaos.bootstrap-trust-status-recipe/v2")
        || enrollment.pointer("/subject/role").and_then(Value::as_str) != Some(subject_role)
        || enrollment
            .pointer("/subjectKey/role")
            .and_then(Value::as_str)
            != Some(subject_role)
        || status.pointer("/subject/role").and_then(Value::as_str) != Some(subject_role)
        || status.pointer("/subjectKey/role").and_then(Value::as_str) != Some(subject_role)
        || pointer.get("subject") != enrollment.get("subject")
        || pointer.get("subject") != status.get("subject")
        || pointer.get("subjectKey") != enrollment.get("subjectKey")
        || pointer.get("subjectKey") != status.get("subjectKey")
        || status.get("enrollmentId") != Some(&enrollment_id)
        || status.get("campaign") != Some(&campaign)
    {
        return Err(branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::EnrollmentStatusResolutionInvalid,
            format!("{label} does not cross-join its verified enrollment and status carriers"),
        ));
    }
    let status_enrollment_pointer = match status.get("statusKind").and_then(Value::as_str) {
        Some("Active") => status.get("activationEnrollment"),
        Some("Replaced") => status.get("oldEnrollment"),
        _ => None,
    };
    if status_enrollment_pointer != Some(&enrollment_pointer) {
        return Err(branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::EnrollmentStatusResolutionInvalid,
            format!("{label} status does not select its resolved enrollment carrier"),
        ));
    }
    Ok(ResolvedBranchStatusAuthority {
        subject_role: subject_role.to_owned(),
        subject,
        subject_key,
        enrollment_id,
        campaign,
        enrollment_pointer,
        enrollment,
        status,
    })
}

pub(super) fn branch_admission_record_pointer(
    value: &Value,
    label: &str,
) -> Result<AdmissionRecordPointerV2, BootstrapBranchWitnessRejection> {
    let record_sha256 = value
        .get("recordSha256")
        .and_then(Value::as_str)
        .and_then(|value| hex::decode(value).ok())
        .and_then(|bytes| bytes.try_into().ok())
        .map(Sha256)
        .ok_or_else(|| {
            branch_witness_rejection(
                BootstrapBranchWitnessRejectionCode::AdmissionRecordResolutionInvalid,
                format!("{label} has no SHA-256 record digest"),
            )
        })?;
    Ok(AdmissionRecordPointerV2 {
        record_sha256,
        receipt: value.get("receipt").cloned().unwrap_or(Value::Null),
        head: value.get("head").cloned().unwrap_or(Value::Null),
        position: value.get("position").cloned().unwrap_or(Value::Null),
    })
}

pub(super) fn branch_admission_pointer_aliases_equal(left: &Value, right: &Value) -> bool {
    ["recordSha256", "receipt", "head", "position"]
        .iter()
        .all(|field| left.get(*field) == right.get(*field))
}

pub(super) fn resolve_branch_admission_record(
    reference: &Value,
    replay: &VerifiedAdmissionAuthorityReplay,
    expected_kind: &str,
    require_full_reference: bool,
    label: &str,
) -> Result<ResolvedBranchAdmission, BootstrapBranchWitnessRejection> {
    let pointer = branch_admission_record_pointer(reference, label)?;
    let resolved = resolve_admission_record(&pointer, replay).map_err(|error| {
        branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::AdmissionRecordResolutionInvalid,
            format!("{label} resolver rejected with {:?}", error.code),
        )
    })?;
    let record: Value = serde_json::from_slice(resolved.record_bytes()).map_err(|error| {
        branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::AdmissionRecordResolutionInvalid,
            format!("{label} resolved record cannot parse: {error}"),
        )
    })?;
    if record.get("recordKind").and_then(Value::as_str) != Some(expected_kind) {
        return Err(branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::BranchAuthorityMismatch,
            format!("{label} resolves another admission record kind"),
        ));
    }
    match reference.get("record") {
        Some(wrapper) => {
            let (record_bytes, carried_record) = decode_admission_authority_canonical_json(
                wrapper,
                "chaos.admission-authority-record/v2",
                label,
            )
            .map_err(|error| {
                branch_witness_rejection(
                    BootstrapBranchWitnessRejectionCode::AdmissionRecordResolutionInvalid,
                    format!("{label} full record was rejected with {:?}", error.code),
                )
            })?;
            if record_bytes != resolved.record_bytes() || carried_record != record {
                return Err(branch_witness_rejection(
                    BootstrapBranchWitnessRejectionCode::AdmissionRecordResolutionInvalid,
                    format!("{label} carried record differs from verified replay"),
                ));
            }
        }
        None if require_full_reference => {
            return Err(branch_witness_rejection(
                BootstrapBranchWitnessRejectionCode::AdmissionRecordResolutionInvalid,
                format!("{label} omits its required full record witness"),
            ));
        }
        None => {}
    }
    let (_, signed_frame) = decode_admission_authority_canonical_json(
        record.get("signedFrame").unwrap_or(&Value::Null),
        "chaos.admission-authority-signed-frame/v2",
        &format!("{label} signed frame"),
    )
    .map_err(|error| {
        branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::AdmissionRecordResolutionInvalid,
            format!("{label} signed frame was rejected with {:?}", error.code),
        )
    })?;
    let (_, action) = decode_admission_authority_canonical_json(
        signed_frame.get("signedRecipe").unwrap_or(&Value::Null),
        "chaos.admission-control-action-recipe/v2",
        &format!("{label} action"),
    )
    .map_err(|error| {
        branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::AdmissionRecordResolutionInvalid,
            format!("{label} action was rejected with {:?}", error.code),
        )
    })?;
    assert_status_closed_schema(
        &action,
        ADMISSION_CONTROL_ACTION_RECIPE_SCHEMA,
        BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
        &format!("{label} action"),
    )
    .map_err(|error| {
        branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::AdmissionRecordResolutionInvalid,
            error.detail,
        )
    })?;
    let action_preimage = status_value_without_fields(
        &action,
        &["actionRecipeSha256"],
        BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
        &format!("{label} action"),
    )
    .map_err(|error| {
        branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::AdmissionRecordResolutionInvalid,
            error.detail,
        )
    })?;
    let expected_action_digest = domain_digest(
        ADMISSION_CONTROL_ACTION_RECIPE_DIGEST_DOMAIN,
        &action_preimage,
    )
    .map_err(|error| {
        branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::AdmissionRecordResolutionInvalid,
            error.0,
        )
    })?;
    if action.get("actionRecipeSha256").and_then(Value::as_str)
        != Some(expected_action_digest.as_str())
    {
        return Err(branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::AdmissionRecordResolutionInvalid,
            format!("{label} action digest does not cover its selected closed arm"),
        ));
    }
    Ok(ResolvedBranchAdmission { record, action })
}

pub(super) fn verify_branch_admission_action_signature(
    admission: &ResolvedBranchAdmission,
    roster: &VerifiedBootstrapTrustRoster,
) -> Result<(), BootstrapBranchWitnessRejection> {
    let (_, signed_frame) = decode_admission_authority_canonical_json(
        admission.record.get("signedFrame").unwrap_or(&Value::Null),
        "chaos.admission-authority-signed-frame/v2",
        "branch authority signed frame",
    )
    .map_err(|error| {
        branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::AdmissionRecordSignatureInvalid,
            format!(
                "branch authority signed frame was rejected with {:?}",
                error.code
            ),
        )
    })?;
    let signatures = signed_frame
        .get("signatures")
        .and_then(Value::as_array)
        .filter(|signatures| signatures.len() == 1)
        .ok_or_else(|| {
            branch_witness_rejection(
                BootstrapBranchWitnessRejectionCode::AdmissionRecordSignatureInvalid,
                "branch authority signed frame must carry one admission-root signature",
            )
        })?;
    let signature = &signatures[0];
    let root = status_admission_root_for_signature(signature, &roster.admission_roots).ok_or_else(
        || {
            branch_witness_rejection(
                BootstrapBranchWitnessRejectionCode::AdmissionRecordSignatureInvalid,
                "branch authority signature does not join a verified roster admission root",
            )
        },
    )?;
    let preimage = status_signature_preimage(
        "cortexkit-chaos-admission-control-action-recipe/v2",
        &admission.action,
        BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
        "branch authority action",
    )
    .map_err(|error| {
        branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::AdmissionRecordSignatureInvalid,
            error.detail,
        )
    })?;
    verify_status_signature_metadata_and_crypto(
        signature,
        &root.key,
        &preimage,
        BootstrapStatusCarrierVectorRejectionCode::ActivationAuthorityInvalid,
        "branch authority action signature",
    )
    .map_err(|error| {
        branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::AdmissionRecordSignatureInvalid,
            error.detail,
        )
    })
}

pub(super) fn assert_genesis_branch_authority(
    branch: &Value,
    status: &VerifiedBootstrapStatusCarrierVectors,
    status_replay: &VerifiedRunnerLedgerReplay,
    admission_replay: &VerifiedAdmissionAuthorityReplay,
    roster: &VerifiedBootstrapTrustRoster,
) -> Result<(), BootstrapBranchWitnessRejection> {
    let subject = resolve_branch_enrollment_status_authority(
        branch.get("subjectAuthority").unwrap_or(&Value::Null),
        status,
        status_replay,
        "subjectAuthority",
    )?;
    if subject.status.get("statusKind").and_then(Value::as_str) != Some("Active")
        || !subject
            .status
            .get("priorStatusCarrierSha256")
            .is_some_and(Value::is_null)
        || !subject
            .status
            .get("observedPriorStatusReceipt")
            .is_some_and(Value::is_null)
    {
        return Err(branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::BranchAuthorityMismatch,
            "Genesis subjectAuthority is not the first Active status",
        ));
    }
    let activation_reference = branch.get("activationAuthority").unwrap_or(&Value::Null);
    let admission = resolve_branch_admission_record(
        activation_reference,
        admission_replay,
        "EnrollmentActivated",
        false,
        "activationAuthority",
    )?;
    verify_branch_admission_action_signature(&admission, roster)?;
    if !branch_admission_pointer_aliases_equal(
        activation_reference,
        subject
            .status
            .get("activationAuthority")
            .unwrap_or(&Value::Null),
    ) || !branch_admission_pointer_aliases_equal(
        activation_reference,
        subject
            .enrollment
            .get("activationAuthority")
            .unwrap_or(&Value::Null),
    ) || admission.action.get("actionKind").and_then(Value::as_str)
        != Some("EnrollmentActivated")
        || admission.action.get("campaign") != Some(&subject.campaign)
        || admission.action.get("subjectAfter") != Some(&subject.subject)
        || admission.action.get("subjectKeyAfter") != Some(&subject.subject_key)
        || admission.action.get("enrollmentIdAfter") != Some(&subject.enrollment_id)
    {
        return Err(branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::BranchAuthorityMismatch,
            "Genesis activation authority does not establish its exact first Active subject",
        ));
    }
    Ok(())
}

pub(super) fn assert_supersession_branch_authority(
    branch: &Value,
    status: &VerifiedBootstrapStatusCarrierVectors,
    status_replay: &VerifiedRunnerLedgerReplay,
    admission_replay: &VerifiedAdmissionAuthorityReplay,
    roster: &VerifiedBootstrapTrustRoster,
) -> Result<(), BootstrapBranchWitnessRejection> {
    let predecessor = resolve_branch_enrollment_status_authority(
        branch.get("predecessorAuthority").unwrap_or(&Value::Null),
        status,
        status_replay,
        "predecessorAuthority",
    )?;
    let replacement = resolve_branch_enrollment_status_authority(
        branch.get("replacementAuthority").unwrap_or(&Value::Null),
        status,
        status_replay,
        "replacementAuthority",
    )?;
    let supersession_reference = branch.get("supersessionAuthority").unwrap_or(&Value::Null);
    let admission = resolve_branch_admission_record(
        supersession_reference,
        admission_replay,
        "SubjectReplaced",
        true,
        "supersessionAuthority",
    )?;
    verify_branch_admission_action_signature(&admission, roster)?;
    if predecessor.status.get("statusKind").and_then(Value::as_str) != Some("Replaced")
        || replacement.status.get("statusKind").and_then(Value::as_str) != Some("Active")
        || predecessor.subject_role != replacement.subject_role
        || predecessor.campaign != replacement.campaign
        || predecessor.status.get("newEnrollment") != Some(&replacement.enrollment_pointer)
        || !branch_admission_pointer_aliases_equal(
            supersession_reference,
            predecessor
                .status
                .get("replacementAuthority")
                .unwrap_or(&Value::Null),
        )
        || !branch_admission_pointer_aliases_equal(
            supersession_reference,
            replacement
                .status
                .get("activationAuthority")
                .unwrap_or(&Value::Null),
        )
        || admission.action.get("actionKind").and_then(Value::as_str) != Some("SubjectReplaced")
        || admission.action.get("campaign") != Some(&predecessor.campaign)
        || admission.action.get("subjectBefore") != Some(&predecessor.subject)
        || admission.action.get("subjectAfter") != Some(&replacement.subject)
        || admission.action.get("subjectKeyBefore") != Some(&predecessor.subject_key)
        || admission.action.get("subjectKeyAfter") != Some(&replacement.subject_key)
        || admission.action.get("enrollmentIdBefore") != Some(&predecessor.enrollment_id)
        || admission.action.get("enrollmentIdAfter") != Some(&replacement.enrollment_id)
    {
        return Err(branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::BranchAuthorityMismatch,
            "Supersession authority does not reproduce the replaced and new Active subjects",
        ));
    }
    Ok(())
}

pub(super) fn exact_branch_payload(
    frame: &AccumulatedBootstrapFrame,
    index: usize,
) -> Result<(Value, BootstrapBranchKind), BootstrapBranchWitnessRejection> {
    let value = match canonicalize_bootstrap_v2_for_parity(
        &frame.payload_bytes,
        BootstrapV2SourceFormatForParity::CanonicalJson,
    ) {
        BootstrapV2CanonicalizationResultForParity::Canonicalized {
            canonical_bytes, ..
        } if canonical_bytes == frame.payload_bytes => {
            serde_json::from_slice::<Value>(&frame.payload_bytes).ok()
        }
        BootstrapV2CanonicalizationResultForParity::Canonicalized { .. }
        | BootstrapV2CanonicalizationResultForParity::Rejected { .. } => None,
    }
    .filter(|value| value == &frame.payload)
    .ok_or_else(|| {
        branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::NonCanonicalPayload,
            format!("branch witness {index} is not its exact CanonicalJson payload"),
        )
    })?;
    let kind = BootstrapBranchKind::from_value(&value).ok_or_else(|| {
        branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::BranchKindInvalid,
            format!("branch witness {index} does not select Genesis or Supersession"),
        )
    })?;
    let required: &[&str] = match kind {
        BootstrapBranchKind::Genesis => &[
            "schemaVersion",
            "tag",
            "branchKind",
            "subjectAuthority",
            "activationAuthority",
            "branchSha256",
            "runnerSignature",
            "hostWitnessSignature",
        ],
        BootstrapBranchKind::Supersession => &[
            "schemaVersion",
            "tag",
            "branchKind",
            "predecessorAuthority",
            "replacementAuthority",
            "supersessionAuthority",
            "branchSha256",
            "runnerSignature",
            "hostWitnessSignature",
        ],
    };
    let object = value.as_object().ok_or_else(|| {
        branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::SchemaViolation,
            format!("branch witness {index} is not an object"),
        )
    })?;
    if let Some(field) = required.iter().find(|field| !object.contains_key(**field)) {
        let code = match *field {
            "runnerSignature" => BootstrapBranchWitnessRejectionCode::RunnerSignatureInvalid,
            "hostWitnessSignature" => {
                BootstrapBranchWitnessRejectionCode::HostWitnessSignatureInvalid
            }
            _ => BootstrapBranchWitnessRejectionCode::MissingRequiredField,
        };
        return Err(branch_witness_rejection(
            code,
            format!("branch witness {index} omits required field {field}"),
        ));
    }
    if let Some(field) = object
        .keys()
        .find(|field| !required.contains(&field.as_str()))
    {
        return Err(branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::UnknownProperty,
            format!("branch witness {index} contains arm-incompatible or unknown property {field}"),
        ));
    }
    let schema: Value =
        serde_json::from_str(HOST_BOOTSTRAP_BRANCH_WITNESS_SCHEMA).map_err(|error| {
            branch_witness_rejection(
                BootstrapBranchWitnessRejectionCode::SchemaViolation,
                format!("branch witness schema cannot parse: {error}"),
            )
        })?;
    let validator = jsonschema::draft7::new(&schema).map_err(|error| {
        branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::SchemaViolation,
            format!("branch witness schema cannot compile: {error}"),
        )
    })?;
    let errors = validator
        .iter_errors(&value)
        .map(|error| format!("{} {error}", error.instance_path()))
        .collect::<Vec<_>>();
    if !errors.is_empty() {
        return Err(branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::SchemaViolation,
            format!(
                "branch witness {index} violates its selected closed arm: {}",
                errors.join("; ")
            ),
        ));
    }
    Ok((value, kind))
}

pub(super) fn verify_bootstrap_branch_witnesses(
    selected: UnverifiedBootstrapBranchWitnesses<'_>,
    status: &VerifiedBootstrapStatusCarrierVectors,
    status_replay: &VerifiedRunnerLedgerReplay,
    admission_replay: &VerifiedAdmissionAuthorityReplay,
    roster: &VerifiedBootstrapTrustRoster,
) -> Result<VerifiedBootstrapBranchWitness, BootstrapBranchWitnessRejection> {
    if selected.frames.len() != selected.payload_digests.len() {
        return Err(branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::VectorLengthMismatch,
            format!(
                "branch byte vector has {} elements but its digest vector has {}",
                selected.frames.len(),
                selected.payload_digests.len()
            ),
        ));
    }
    if selected.frames.is_empty() {
        return Err(branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::CardinalityBelowMinimum,
            "bootstrap epoch contains no branch witness",
        ));
    }
    if selected.frames.len() > 1 {
        return Err(branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::CardinalityAboveMaximum,
            format!(
                "bootstrap epoch contains {} branch witnesses",
                selected.frames.len()
            ),
        ));
    }
    let frame = selected.frames[0];
    if frame.frame_kind != "HostBootstrapBranchWitness" {
        return Err(branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::FrameKindMismatch,
            format!("branch slot contains {}", frame.frame_kind),
        ));
    }
    if frame.registration_id != "schema.host-bootstrap-branch-witness"
        || frame.schema_id != "chaos.host-bootstrap-branch-witness/v2"
    {
        return Err(branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::SchemaRouteMismatch,
            "branch witness is outside its single catalog route",
        ));
    }
    if frame.encoding != "CanonicalJson" {
        return Err(branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::EncodingMismatch,
            "branch witness is not CanonicalJson",
        ));
    }
    if frame.payload_bytes.len() > MAX_HOST_BOOTSTRAP_BRANCH_WITNESS_BYTES {
        return Err(branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::CapExceeded,
            format!(
                "branch witness has {} bytes; its inclusive cap is {}",
                frame.payload_bytes.len(),
                MAX_HOST_BOOTSTRAP_BRANCH_WITNESS_BYTES
            ),
        ));
    }
    let exact_payload_digest = digest(&frame.payload_bytes);
    if frame.payload_sha256 != exact_payload_digest
        || selected.payload_digests[0] != exact_payload_digest
    {
        return Err(branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::ElementDigestMismatch,
            "branch witness payload digest claims do not hash its exact bytes",
        ));
    }
    let (branch, kind) = exact_branch_payload(frame, 0)?;
    // The terminal digest covers only the selected arm fields before it. Both signatures cover this
    // digest separately, so including either signature here would introduce a fixed point.
    let digest_preimage = branch_value_without_fields(
        &branch,
        &["branchSha256", "runnerSignature", "hostWitnessSignature"],
        BootstrapBranchWitnessRejectionCode::BranchDigestMismatch,
        "branch digest preimage",
    )?;
    let expected_digest = domain_digest(
        HOST_BOOTSTRAP_BRANCH_WITNESS_DIGEST_DOMAIN,
        &digest_preimage,
    )
    .map_err(|error| {
        branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::BranchDigestMismatch,
            error.0,
        )
    })?;
    if branch.get("branchSha256").and_then(Value::as_str) != Some(expected_digest.as_str()) {
        return Err(branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::BranchDigestMismatch,
            "branchSha256 does not cover every field in the selected arm before the digest",
        ));
    }
    verify_branch_role_signature(
        &branch,
        status,
        "runnerSignature",
        "Runner",
        HOST_BOOTSTRAP_BRANCH_WITNESS_RUNNER_SIGNATURE_DOMAIN,
        BootstrapBranchWitnessRejectionCode::RunnerKeyNotEnrolledOrWrongRole,
        BootstrapBranchWitnessRejectionCode::RunnerSignatureInvalid,
    )?;
    verify_branch_role_signature(
        &branch,
        status,
        "hostWitnessSignature",
        "HostWitness",
        HOST_BOOTSTRAP_BRANCH_WITNESS_HOST_SIGNATURE_DOMAIN,
        BootstrapBranchWitnessRejectionCode::HostWitnessKeyNotEnrolledOrWrongRole,
        BootstrapBranchWitnessRejectionCode::HostWitnessSignatureInvalid,
    )?;
    match kind {
        BootstrapBranchKind::Genesis => assert_genesis_branch_authority(
            &branch,
            status,
            status_replay,
            admission_replay,
            roster,
        )?,
        BootstrapBranchKind::Supersession => assert_supersession_branch_authority(
            &branch,
            status,
            status_replay,
            admission_replay,
            roster,
        )?,
    }
    Ok(VerifiedBootstrapBranchWitness {
        branch: CanonicalBytesV2 {
            bytes: frame.payload_bytes.clone(),
            verified_projection: VerifiedBootstrapBranchWitnessProjection,
            binding: PhantomData,
        },
        branch_sha256: Sha256(
            hex::decode(expected_digest)
                .expect("domain digest is hexadecimal SHA-256")
                .try_into()
                .expect("SHA-256 is 32 bytes"),
        ),
    })
}

pub(super) fn selected_bootstrap_branch_witnesses(
    accumulated: &AccumulatedBootstrapEpochFrames,
) -> UnverifiedBootstrapBranchWitnesses<'_> {
    let frames = accumulated
        .prior_frames
        .iter()
        .filter(|frame| frame.frame_kind == "HostBootstrapBranchWitness")
        .collect::<Vec<_>>();
    let payload_digests = frames
        .iter()
        .map(|frame| frame.payload_sha256.clone())
        .collect();
    UnverifiedBootstrapBranchWitnesses {
        frames,
        payload_digests,
    }
}

pub(super) fn verify_bootstrap_branch_witness(
    accumulated: &AccumulatedBootstrapEpochFrames,
    status: &VerifiedBootstrapStatusCarrierVectors,
    status_replay: &VerifiedRunnerLedgerReplay,
    admission_replay: &VerifiedAdmissionAuthorityReplay,
    roster: &VerifiedBootstrapTrustRoster,
) -> Result<VerifiedBootstrapBranchWitness, BootstrapBranchWitnessRejection> {
    // The epoch accumulator guarantees exactly one Branch, so zero-Branch and multiple-Branch
    // rejections cannot be reached through accumulated epoch data. Generated validation already
    // enforces dispatch, size, payload hashing, canonical encoding, and the closed oneOf; direct test
    // inputs keep those lower-level errors observable.
    //
    // The Hello frame authenticates roster, status, EAD, volume, and runtime digests. This verifier
    // selects the branch and resolves its authorities. The later epoch-minting step must compare this
    // recomputed branch digest with the terminal manifest instead of repeating either verifier.
    verify_bootstrap_branch_witnesses(
        selected_bootstrap_branch_witnesses(accumulated),
        status,
        status_replay,
        admission_replay,
        roster,
    )
}

#[cfg(test)]
pub(super) fn bootstrap_branch_witness_verdict(
    selected: UnverifiedBootstrapBranchWitnesses<'_>,
    status: &VerifiedBootstrapStatusCarrierVectors,
    status_replay: &VerifiedRunnerLedgerReplay,
    admission_replay: &VerifiedAdmissionAuthorityReplay,
    roster: &VerifiedBootstrapTrustRoster,
) -> BootstrapBranchWitnessVerdict {
    match verify_bootstrap_branch_witnesses(
        selected,
        status,
        status_replay,
        admission_replay,
        roster,
    ) {
        Ok(_) => BootstrapBranchWitnessVerdict::Accepted,
        Err(error) => BootstrapBranchWitnessVerdict::Rejected(error.code),
    }
}
