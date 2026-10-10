//! Admission-signer leases are durable evidence, but only runner ingress establishes currency.

use super::*;
use crate::aimock_v3_freshness_lease::verify_freshness_lease_delivery_against_supplied_keys;

fn reject(
    code: RunnerLifecycleAdmissionRejectionCode,
    error: impl std::fmt::Display,
) -> RunnerLifecycleAdmissionRejection {
    runner_lifecycle_rejection(code, error.to_string())
}

pub(super) fn parse_delivery(bytes: &[u8]) -> Result<Value, RunnerLifecycleAdmissionRejection> {
    parse_v3_artifact_for_parity(bytes, V3Schema::FreshnessLeaseDelivery).map_err(|error| {
        let code = if error.0.contains("signed-control payload/signer mapping") {
            RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrongSigner
        } else {
            RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrapperMalformed
        };
        reject(code, error)
    })
}

// Keeping the token's fields in a child module prevents the authority module, its tests,
// and the state machine below from constructing a verified value with a struct literal.
mod verified {
    use super::*;

    #[derive(Debug)]
    pub(super) struct VerifiedFreshnessLease {
        envelope: Vec<u8>,
        digest: String,
        payload: Value,
        validity: ValidityWindow,
    }

    impl VerifiedFreshnessLease {
        pub(super) fn envelope(&self) -> &[u8] {
            &self.envelope
        }
        pub(super) fn digest(&self) -> &str {
            &self.digest
        }
        pub(super) fn payload(&self) -> &Value {
            &self.payload
        }
        pub(super) fn validity(&self) -> &ValidityWindow {
            &self.validity
        }
    }

    pub(super) fn verify(
        bytes: &[u8],
        keys: &[TrustedBootstrapKey],
    ) -> Result<VerifiedFreshnessLease, RunnerLifecycleAdmissionRejection> {
        let delivery = parse_delivery(bytes)?;
        let envelope_bytes = decode(&delivery, "freshnessLeaseEnvelopeBytesBase64", 192 * 1024)
            .map_err(|error| {
                reject(
                    RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrapperMalformed,
                    error,
                )
            })?;
        let header = parse_v3_artifact_for_parity(&envelope_bytes, V3Schema::SignedControlEnvelope)
            .map_err(|error| {
                reject(
                    RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrongSigner,
                    error,
                )
            })?;
        // Roster history is chronological, may repeat roots, and may reuse a key ID for a new SPKI.
        // Select the exact verified root before forming the shared verifier's sorted, unique vector.
        let key = keys
            .iter()
            .find(|key| {
                lifecycle_signer_role(&key.role) == "admission-signer"
                    && header["signerKeyId"].as_str() == Some(key.key_id.as_str())
                    && header["signerSpkiSha256"].as_str() == Some(key.spki_sha256.as_str())
            })
            .ok_or_else(|| {
                runner_lifecycle_rejection(
                    RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrongSigner,
                    "lease signer does not match a verified admission-signer root",
                )
            })?;
        let token = verify_freshness_lease_delivery_against_supplied_keys(
            bytes,
            &ed25519_supplied_lifecycle_keys(std::slice::from_ref(key)),
        )
        .map_err(|error| {
            reject(
                RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrongSigner,
                error,
            )
        })?;
        let envelope = token.bytes_for_offline_inspection().to_vec();
        let parsed = parse_v3_artifact_for_parity(&envelope, V3Schema::SignedControlEnvelope)
            .map_err(|error| {
                reject(
                    RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrongSigner,
                    error,
                )
            })?;
        let payload_bytes = decode(&parsed, "payloadBase64", 192 * 1024).map_err(|error| {
            reject(
                RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrapperMalformed,
                error,
            )
        })?;
        let payload = parse_v3_artifact_for_parity(&payload_bytes, V3Schema::AimockFreshnessLease)
            .map_err(|error| {
                reject(
                    RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrapperMalformed,
                    error,
                )
            })?;
        let validity = ValidityWindow::from_payload(&payload).map_err(|error| {
            reject(
                RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseOutsideValidity,
                error,
            )
        })?;
        Ok(VerifiedFreshnessLease {
            digest: digest(&envelope),
            envelope,
            payload,
            validity,
        })
    }
}

use verified::VerifiedFreshnessLease;

pub(super) fn verify_delivery_signature(
    bytes: &[u8],
    roots: &VerifiedAuthorityAnchors,
) -> Result<(), RunnerLifecycleAdmissionRejection> {
    // Replay may verify old roster signatures as evidence; live ingress selects only the current root.
    verified::verify(bytes, roots.admission_signer_history()).map(|_| ())
}

fn check_joins(
    lease: &VerifiedFreshnessLease,
    roots: &VerifiedAuthorityAnchors,
    lifecycle: &ReplayedLifecycle,
    historical: bool,
    boot_id: &str,
) -> Result<(), RunnerLifecycleAdmissionRejection> {
    let check = || -> Result<(), WireError> {
        let enrollment = lifecycle
            .enrollment
            .as_ref()
            .ok_or_else(|| failure("lease has no enrollment cut"))?;
        let activation = lifecycle
            .activation
            .as_ref()
            .ok_or_else(|| failure("lease has no activation cut"))?;
        let expected = if historical {
            // These are the signed values at this journal position, not the restarting sidecar's cut.
            let payload = signed_lifecycle_payload(&enrollment.0, V3Schema::ReceiverEnrollment)?;
            json!({
                "campaignId": payload["campaignId"], "scenarioId": payload["scenarioId"],
                "universe": payload["universe"], "pvcUid": payload["pvcUid"],
                "volumeHandle": payload["volumeHandle"], "volumeGeneration": payload["volumeGeneration"],
                "volumeEnrollmentHeadDigest": payload["volumeEnrollmentHeadDigest"],
                "signingAdmissionHeadDigest": payload["admissionHeadDigest"],
            })
        } else {
            json!({
                "campaignId": roots.campaign_id(), "scenarioId": roots.scenario_id(),
                "universe": roots.universe(), "pvcUid": roots.pvc_uid(),
                "volumeHandle": roots.volume_handle(), "volumeGeneration": roots.volume_generation().to_string(),
                "volumeEnrollmentHeadDigest": roots.volume_enrollment_head_digest(),
                "signingAdmissionHeadDigest": roots.admission_head_digest(),
            })
        };
        // No live source is mapped for witnessValidityEpoch, rootGeneration, or storageGeneration.
        // Their action-identity cross-joins belong to command admission, not lease ingress.
        for (name, value) in object(&expected, "lease cut")? {
            if field(lease.payload(), name)? != value {
                return Err(failure(format!("lease {name} differs from authority cut")));
            }
        }
        if text(lease.payload(), "receiverEnrollmentDigest")? != digest(&enrollment.0)
            || text(lease.payload(), "processActivationDigest")? != digest(&activation.0)
            || lease.validity().boot_id != boot_id
        {
            return Err(failure(
                "lease enrollment, activation, or signed boot differs from authority cut",
            ));
        }
        Ok(())
    };
    check().map_err(|error| {
        reject(
            RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseJoinMismatch,
            error,
        )
    })
}

fn check_not_before(
    lease: &VerifiedFreshnessLease,
    predecessor: Option<u64>,
) -> Result<(), RunnerLifecycleAdmissionRejection> {
    if predecessor.is_some_and(|prior| lease.validity().not_before < prior) {
        return Err(runner_lifecycle_rejection(
            RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseNotBeforeRegression,
            "lease notBefore regressed within the activation",
        ));
    }
    Ok(())
}

fn check_live(
    lease: &VerifiedFreshnessLease,
    clock: &dyn TrustedMonotonicClock,
) -> Result<(), RunnerLifecycleAdmissionRejection> {
    lease.validity().assert_live(clock).map_err(|error| {
        reject(
            RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseOutsideValidity,
            error,
        )
    })
}

#[derive(Debug)]
pub(super) struct CurrentFreshnessLease {
    lease: VerifiedFreshnessLease,
    pub(super) sequence: u64,
    pub(super) receipt: StoreAppendReceipt,
}

impl CurrentFreshnessLease {
    pub(super) fn digest(&self) -> &str {
        self.lease.digest()
    }
    pub(super) fn envelope(&self) -> &[u8] {
        self.lease.envelope()
    }
}

#[derive(Debug)]
struct PendingFreshnessLease {
    lease: VerifiedFreshnessLease,
    delivery: Vec<u8>,
    sequence: u64,
}

#[derive(Default, Debug)]
pub(super) struct FreshnessLeaseState {
    pub(super) current: Option<CurrentFreshnessLease>,
    pub(super) admitted: BTreeMap<String, ValidityWindow>,
    pub(super) not_before: Option<u64>,
    pending: Option<PendingFreshnessLease>,
    // Receipts index historical evidence, including expired leases and earlier activations.
    pub(super) evidence: BTreeMap<String, LeaseEvidence>,
}

#[derive(Debug)]
pub(super) struct LeaseEvidence {
    pub(super) receipt: StoreAppendReceipt,
    activation_digest: String,
    validity: ValidityWindow,
    live_admission: bool,
}

impl FreshnessLeaseState {
    pub(super) fn clear_activation(&mut self) {
        self.current = None;
        self.admitted.clear();
        self.not_before = None;
        for evidence in self.evidence.values_mut() {
            evidence.live_admission = false;
        }
        self.clear_pending();
    }

    pub(super) fn clear_pending(&mut self) {
        self.pending = None;
    }

    #[cfg(test)]
    pub(super) fn pending_digest(&self) -> Option<&str> {
        self.pending.as_ref().map(|pending| pending.lease.digest())
    }
}

pub(super) fn replay_admitted_lease(
    lifecycle: &mut ReplayedLifecycle,
    roots: &VerifiedAuthorityAnchors,
    delivery: &[u8],
    receipt: &StoreAppendReceipt,
    predecessor: &mut Option<u64>,
) -> Result<(), WireError> {
    let replay = || -> Result<VerifiedFreshnessLease, RunnerLifecycleAdmissionRejection> {
        let lease = verified::verify(delivery, roots.admission_signer_history())?;
        let activation = lifecycle.activation.as_ref().ok_or_else(|| {
            reject(
                RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseJoinMismatch,
                "historical lease has no activation",
            )
        })?;
        let payload = signed_lifecycle_payload(&activation.0, V3Schema::ProcessActivation)
            .map_err(|error| {
                reject(
                    RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseJoinMismatch,
                    error,
                )
            })?;
        let boot = text(&payload, "bootId").map_err(|error| {
            reject(
                RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseJoinMismatch,
                error,
            )
        })?;
        check_joins(&lease, roots, lifecycle, true, boot)?;
        check_not_before(&lease, *predecessor)?;
        Ok(lease)
    };
    let lease = replay().map_err(|rejection| failure(rejection.to_string()))?;
    // Never perform a clock-validity check or install current/admitted/pending state during replay.
    *predecessor = Some(lease.validity().not_before);
    lifecycle.leases.evidence.insert(
        lease.digest().to_owned(),
        LeaseEvidence {
            receipt: receipt.clone(),
            activation_digest: digest(
                &lifecycle
                    .activation
                    .as_ref()
                    .expect("verified activation")
                    .0,
            ),
            validity: lease.validity().clone(),
            live_admission: false,
        },
    );
    Ok(())
}

impl AuthorityLifecycleAdapter {
    pub(super) fn admit_freshness_lease(
        &mut self,
        delivery: &[u8],
        sequence: u64,
    ) -> Result<(), RunnerLifecycleAdmissionRejection> {
        self.assert_runtime_capabilities()
            .map_err(lifecycle_record_admission_rejection)?;
        parse_delivery(delivery)?;
        let phase = self.lifecycle.phase.get();
        if phase == LifecyclePhase::Revoked {
            return Err(runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::FreshnessLeasePhaseIllegalArrival,
                "revocation has closed lease admission",
            ));
        }
        if !matches!(
            phase,
            LifecyclePhase::Activated
                | LifecyclePhase::Fresh
                | LifecyclePhase::RecoverySealed
                | LifecyclePhase::AuthorityReady
        ) {
            return Err(runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::FreshnessLeasePhaseDeferred,
                "lease arrived before an activation and was discarded",
            ));
        }
        let lease = verified::verify(
            delivery,
            std::slice::from_ref(self.roots.current_admission_signer()),
        )?;
        let boot = self.clock.boot_id().map_err(|error| {
            reject(
                RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseJoinMismatch,
                error,
            )
        })?;
        check_joins(&lease, &self.roots, &self.lifecycle, false, &boot)?;
        check_live(&lease, self.clock.as_ref())?;
        let predecessor = if phase == LifecyclePhase::AuthorityReady {
            self.lifecycle.leases.not_before
        } else {
            self.lifecycle
                .leases
                .pending
                .as_ref()
                .map(|pending| pending.lease.validity().not_before)
        };
        check_not_before(&lease, predecessor)?;
        let pending = PendingFreshnessLease {
            lease,
            delivery: delivery.to_vec(),
            sequence,
        };
        if phase != LifecyclePhase::AuthorityReady {
            self.lifecycle.leases.pending = Some(pending);
            return Err(runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::FreshnessLeasePhaseDeferred,
                "verified lease retained only in the single pending slot until readiness",
            ));
        }
        self.persist_freshness_lease(pending)
    }

    fn persist_freshness_lease(
        &mut self,
        pending: PendingFreshnessLease,
    ) -> Result<(), RunnerLifecycleAdmissionRejection> {
        let receipt = self
            .append_wrapped(
                AuthorityRecordKind::FreshnessLeaseAdmitted,
                &pending.delivery,
            )
            .map_err(lifecycle_record_admission_rejection)?;
        let now = self.clock.now_boottime().map_err(|error| {
            reject(
                RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseOutsideValidity,
                error,
            )
        })?;
        let state = &mut self.lifecycle.leases;
        state
            .admitted
            .retain(|_, validity| validity.expires_at > now);
        state.not_before = Some(pending.lease.validity().not_before);
        state.admitted.insert(
            pending.lease.digest().to_owned(),
            pending.lease.validity().clone(),
        );
        state.evidence.insert(
            pending.lease.digest().to_owned(),
            LeaseEvidence {
                receipt: receipt.clone(),
                activation_digest: digest(
                    &self
                        .lifecycle
                        .activation
                        .as_ref()
                        .expect("verified activation")
                        .0,
                ),
                validity: pending.lease.validity().clone(),
                live_admission: true,
            },
        );
        state.current = Some(CurrentFreshnessLease {
            lease: pending.lease,
            sequence: pending.sequence,
            receipt,
        });
        Ok(())
    }

    pub(super) fn admit_pending_lease(
        &mut self,
    ) -> Result<Option<RunnerLifecycleAdmissionRejection>, WireError> {
        let Some(pending) = self.lifecycle.leases.pending.take() else {
            return Ok(None);
        };
        let recheck = self
            .clock
            .boot_id()
            .map_err(|error| {
                reject(
                    RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseJoinMismatch,
                    error,
                )
            })
            .and_then(|boot| {
                check_joins(&pending.lease, &self.roots, &self.lifecycle, false, &boot)
            })
            .and_then(|()| check_live(&pending.lease, self.clock.as_ref()));
        if let Err(rejection) = recheck {
            // stderr is the fixed inherited diagnostic descriptor, never a caller path.
            let diagnostic = runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::FreshnessLeasePendingDiscarded,
                rejection.to_string(),
            );
            eprintln!("{diagnostic}");
            return Ok(Some(diagnostic));
        }
        self.persist_freshness_lease(pending)
            .map(|()| None)
            .map_err(|rejection| failure(rejection.to_string()))
    }

    pub(super) fn precheck_event_freshness_lease(
        &mut self,
        kind: RunnerLifecycleEventKind,
        event_bytes: &[u8],
    ) -> Result<(), RunnerLifecycleAdmissionRejection> {
        let payload = match kind {
            RunnerLifecycleEventKind::ClientDeathAttested => {
                parse_v3_artifact_for_parity(event_bytes, V3Schema::ClientDeathAttested)
            }
            RunnerLifecycleEventKind::ClientReplacementEligibility => {
                signed_lifecycle_payload(event_bytes, V3Schema::ClientReplacementEligibility)
            }
            _ => unreachable!("lease-use precheck is only for death and replacement events"),
        }
        .map_err(|error| {
            reject(
                RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrapperMalformed,
                error,
            )
        })?;
        let envelope =
            decode(&payload, "freshnessLeaseEnvelopeBytesBase64", 192 * 1024).map_err(|error| {
                reject(
                    RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseWrapperMalformed,
                    error,
                )
            })?;
        let activation = self
            .lifecycle
            .activation
            .as_ref()
            .map(|activation| digest(&activation.0));
        let lease_digest = digest(&envelope);
        let now = self.clock.now_boottime().map_err(|error| {
            reject(
                RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseExpired,
                error,
            )
        })?;
        let state = &mut self.lifecycle.leases;
        let evidence = state
            .evidence
            .get(&lease_digest)
            .filter(|evidence| {
                evidence.live_admission
                    && (state.admitted.contains_key(&lease_digest)
                        || evidence.validity.expires_at <= now)
                    && self.lifecycle.phase.get() == LifecyclePhase::AuthorityReady
                    && activation.as_deref() == Some(evidence.activation_digest.as_str())
            })
            .ok_or_else(|| {
                runner_lifecycle_rejection(
                    RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseNotAdmitted,
                    "event lease was not admitted in this activation",
                )
            })?;
        // Expired admitted entries may already have been pruned; historical evidence still
        // distinguishes an expired admission of this activation from a lease never admitted here.
        let valid = evidence.validity.assert_live(self.clock.as_ref());
        state
            .admitted
            .retain(|_, validity| validity.expires_at > now);
        valid.map_err(|error| {
            reject(
                RunnerLifecycleAdmissionRejectionCode::FreshnessLeaseExpired,
                error,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn historical_delivery() -> (Vec<u8>, TrustedBootstrapKey) {
        let corpus: Value = serde_json::from_str(include_str!(
            "../../../../fixtures/chaos-wire/aimock-authority.v3.normalized.json"
        ))
        .unwrap();
        let input = |name: &str| {
            let row = corpus["fixedNonKernelInputs"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["inputName"] == name)
                .unwrap();
            BASE64
                .decode(row["exactBytes"]["bytesBase64"].as_str().unwrap())
                .unwrap()
        };
        let event: Value =
            serde_json::from_slice(&input("real-signature-freshness-lease-delivery")).unwrap();
        let delivery = BASE64
            .decode(event["payloadBytesBase64"].as_str().unwrap())
            .unwrap();
        let supplied: SuppliedPublicKeyVector =
            serde_json::from_slice(&input("real-signature-supplied-public-keys")).unwrap();
        let signer = supplied
            .items
            .iter()
            .find(|key| key.role == "admission-signer")
            .unwrap();
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend(BASE64.decode(&signer.public_key_base64).unwrap());
        let root = trusted_bootstrap_key_from_parts(
            "AdmissionSigner",
            &signer.key_id,
            &signer.spki_sha256,
            "Ed25519",
            spki,
        )
        .unwrap();
        (delivery, root)
    }

    fn other_root(key_id: &str) -> TrustedBootstrapKey {
        let key = SigningKey::from_bytes(&[91; 32]);
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend(key.verifying_key().to_bytes());
        trusted_bootstrap_key_from_parts("AdmissionSigner", key_id, &digest(&spki), "Ed25519", spki)
            .unwrap()
    }

    #[test]
    fn historical_lease_verification_accepts_duplicate_identical_roots() {
        let (delivery, root) = historical_delivery();
        verified::verify(&delivery, &[root.clone(), root]).unwrap();
    }

    #[test]
    fn historical_lease_verification_accepts_unsorted_root_ids() {
        let (delivery, root) = historical_delivery();
        let other = other_root("a-before");
        assert!(
            other.key_id < root.key_id,
            "fixture must be deliberately unsorted"
        );
        verified::verify(&delivery, &[root, other]).unwrap();
    }

    #[test]
    fn historical_lease_verification_selects_exact_spki_for_reused_key_id() {
        let (delivery, root) = historical_delivery();
        let other = other_root(&root.key_id);
        assert_ne!(other.spki_sha256, root.spki_sha256);
        verified::verify(&delivery, &[other, root]).unwrap();
    }

    #[test]
    fn historical_lease_verification_selects_exact_key_id_for_shared_spki() {
        let (delivery, root) = historical_delivery();
        let mut alias = root.clone();
        alias.key_id = "a-alias".into();
        verified::verify(&delivery, &[alias, root]).unwrap();
    }

    #[test]
    fn historical_lease_root_selection_preserves_signer_role_separation() {
        let (delivery, root) = historical_delivery();
        let mut other_role = root.clone();
        other_role.role = "HostWitness".into();
        verified::verify(&delivery, &[other_role, root]).unwrap();
    }
}
