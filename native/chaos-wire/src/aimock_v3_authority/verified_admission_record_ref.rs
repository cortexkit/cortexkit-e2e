use super::*;

/// A full admission-authority stream witness minted only from a verified replay.
///
/// This capability is deliberately separate from the pre-marker bundle's nested
/// `AdmissionRecordRefV2`: the two records arrive through different verified sources.
pub(super) struct VerifiedAdmissionRecordRefV2 {
    record: CanonicalBytesV2<AdmissionAuthorityRecordV2, CanonicalJsonV2>,
    record_sha256: Sha256,
    receipt: Value,
    head: Value,
    position: Value,
}

fn recompute_record_sha256(record_bytes: &[u8]) -> Option<([u8; 32], bool)> {
    let record: Value = serde_json::from_slice(record_bytes).ok()?;
    if canonical(&record) != record_bytes {
        return None;
    }
    let mut preimage = record.as_object()?.clone();
    let embedded_sha256 = preimage.remove("recordSha256")?.as_str()?.to_owned();
    let recomputed_sha256 = domain_digest(
        ADMISSION_AUTHORITY_RECORD_DIGEST_DOMAIN,
        &Value::Object(preimage),
    )
    .ok()?;
    let recomputed_bytes = hex::decode(&recomputed_sha256).ok()?.try_into().ok()?;
    Some((recomputed_bytes, embedded_sha256 == recomputed_sha256))
}

/// Resolves a pointer against all records retained by the verified stream replay.
///
/// Lookup uses the pointer claim only to locate candidates. The selected record's exact
/// canonical bytes independently reproduce the domain-separated record digest before the
/// pointer-carried receipt, head, or position can contribute authority.
pub(super) fn resolve_admission_record(
    pointer: &AdmissionRecordPointerV2,
    replay: &VerifiedAdmissionAuthorityReplay,
) -> Result<VerifiedAdmissionRecordRefV2, AdmissionRecordResolutionRejection> {
    let lookup_key = hex::encode(pointer.record_sha256.0);
    let candidates = replay
        .retained_records_by_sha256
        .get(&lookup_key)
        .ok_or_else(|| {
            admission_record_resolution_rejection(
                AdmissionRecordResolutionRejectionCode::MissingRecord,
                "admission-record pointer has no retained full record",
            )
        })?;
    let candidate = candidates
        .first()
        .expect("verified admission replay retains nonempty digest buckets");
    if candidates.len() > 1 {
        return Err(admission_record_resolution_rejection(
            AdmissionRecordResolutionRejectionCode::AmbiguousRecord,
            "admission-record digest resolves to more than one retained record",
        ));
    }

    let recomputed_sha256 = recompute_record_sha256(&candidate.record_bytes);
    if !matches!(
        recomputed_sha256,
        Some((digest, true)) if digest == pointer.record_sha256.0
    ) {
        return Err(admission_record_resolution_rejection(
            AdmissionRecordResolutionRejectionCode::RecordDigestMismatch,
            "admission-record digest does not reproduce the located exact canonical bytes",
        ));
    }
    if candidate.receipt != pointer.receipt {
        return Err(admission_record_resolution_rejection(
            AdmissionRecordResolutionRejectionCode::ReceiptMismatch,
            "admission-record pointer receipt differs from its retained record",
        ));
    }
    if candidate.head != pointer.head {
        return Err(admission_record_resolution_rejection(
            AdmissionRecordResolutionRejectionCode::HeadMismatch,
            "admission-record pointer head differs from its retained record",
        ));
    }
    if candidate.position != pointer.position {
        return Err(admission_record_resolution_rejection(
            AdmissionRecordResolutionRejectionCode::PositionMismatch,
            "admission-record pointer position differs from its retained record",
        ));
    }

    Ok(VerifiedAdmissionRecordRefV2 {
        record: CanonicalBytesV2 {
            bytes: candidate.record_bytes.clone(),
            verified_projection: (),
            binding: PhantomData,
        },
        record_sha256: Sha256(
            recomputed_sha256
                .expect("verified digest comparison produced SHA-256 bytes")
                .0,
        ),
        receipt: candidate.receipt.clone(),
        head: candidate.head.clone(),
        position: candidate.position.clone(),
    })
}

impl VerifiedAdmissionRecordRefV2 {
    pub(super) fn record_bytes(&self) -> &[u8] {
        &self.record.bytes
    }

    pub(super) fn record_sha256(&self) -> &Sha256 {
        &self.record_sha256
    }

    pub(super) fn receipt(&self) -> &Value {
        &self.receipt
    }

    pub(super) fn head(&self) -> &Value {
        &self.head
    }

    pub(super) fn position(&self) -> &Value {
        &self.position
    }
}
