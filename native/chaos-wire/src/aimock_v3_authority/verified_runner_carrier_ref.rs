use super::*;

/// A full runner-ledger carrier witness minted only from a verified replay.
///
/// The fields remain private to this resolver submodule. Authority flows from the verified
/// replay into this ref; neither pointer fields nor adjacent digest claims can mint one.
pub(super) struct RunnerCarrierRefV2 {
    carrier: CanonicalBytesV2<RunnerDurableRecordV2, CanonicalJsonV2>,
    carrier_sha256: Sha256,
    receipt: RunnerLedgerReceiptV2,
    head: RunnerLedgerHeadV2,
}

/// Resolves the pointer's wire digest against all retained ledger evidence.
///
/// The digest is recomputed from the located record's exact bytes before any pointer-carried
/// receipt or head is trusted. The index retains every historical carrier; current-authority
/// selection belongs to a later projection and must not compact this evidence.
pub(super) fn resolve_runner_carrier(
    pointer: &RunnerCarrierPointerV2,
    replay: &VerifiedRunnerLedgerReplay,
) -> Result<RunnerCarrierRefV2, RunnerCarrierResolutionRejection> {
    let lookup_key = hex::encode(pointer.carrier_sha256.0);
    let candidates = replay
        .retained_carriers_by_sha256
        .get(&lookup_key)
        .ok_or_else(|| {
            runner_carrier_resolution_rejection(
                RunnerCarrierResolutionRejectionCode::MissingWitness,
                "runner-carrier pointer has no retained full witness",
            )
        })?;
    let candidate = candidates
        .first()
        .expect("verified runner replay retains nonempty digest buckets");
    if candidates.len() > 1 {
        return Err(runner_carrier_resolution_rejection(
            RunnerCarrierResolutionRejectionCode::DuplicateDigestAlias,
            "runner-carrier digest resolves to more than one retained witness",
        ));
    }

    let recomputed_sha256: [u8; 32] = Sha256Hasher::digest(&candidate.carrier_bytes).into();
    if recomputed_sha256 != pointer.carrier_sha256.0 {
        return Err(runner_carrier_resolution_rejection(
            RunnerCarrierResolutionRejectionCode::CarrierDigestMismatch,
            "runner-carrier digest is not the SHA-256 of the located exact bytes",
        ));
    }
    if candidate.receipt != pointer.receipt {
        return Err(runner_carrier_resolution_rejection(
            RunnerCarrierResolutionRejectionCode::ReceiptMismatch,
            "runner-carrier pointer receipt differs from its retained witness",
        ));
    }
    if candidate.head != pointer.head {
        return Err(runner_carrier_resolution_rejection(
            RunnerCarrierResolutionRejectionCode::HeadMismatch,
            "runner-carrier pointer head differs from its retained witness",
        ));
    }

    Ok(RunnerCarrierRefV2 {
        carrier: CanonicalBytesV2 {
            bytes: candidate.carrier_bytes.clone(),
            verified_projection: (),
            binding: PhantomData,
        },
        carrier_sha256: Sha256(recomputed_sha256),
        receipt: candidate.receipt.clone(),
        head: candidate.head.clone(),
    })
}

impl RunnerCarrierRefV2 {
    pub(super) fn carrier_bytes(&self) -> &[u8] {
        &self.carrier.bytes
    }

    #[cfg(test)]
    pub(super) fn carrier_sha256(&self) -> &Sha256 {
        &self.carrier_sha256
    }

    #[cfg(test)]
    pub(super) fn receipt(&self) -> &RunnerLedgerReceiptV2 {
        &self.receipt
    }

    #[cfg(test)]
    pub(super) fn head(&self) -> &RunnerLedgerHeadV2 {
        &self.head
    }
}
