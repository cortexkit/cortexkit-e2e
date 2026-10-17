use super::*;

impl AuthorityRecordKind {
    pub(super) fn parse(value: &str) -> Result<Self, WireError> {
        match value {
            "NoPriorEnrollment" => Ok(Self::NoPriorEnrollment),
            "ReceiverSuperseded" => Ok(Self::ReceiverSuperseded),
            "ReceiverEnrollment" => Ok(Self::ReceiverEnrollment),
            "StoreReplayHeadReceipt" => Ok(Self::StoreReplayHeadReceipt),
            "VolumeEnrollmentHeadAcknowledged" => Ok(Self::VolumeEnrollmentHeadAcknowledged),
            "ProcessActivation" => Ok(Self::ProcessActivation),
            "FreshnessHead" => Ok(Self::FreshnessHead),
            "FreshnessLeaseAdmitted" => Ok(Self::FreshnessLeaseAdmitted),
            "Revocation" => Ok(Self::Revocation),
            "SafePrefixRecoveryCompleted" => Ok(Self::SafePrefixRecoveryCompleted),
            "AuthorityReadiness" => Ok(Self::AuthorityReadiness),
            _ => Err(failure("unknown authority record kind")),
        }
    }

    pub(super) fn wire_name(self) -> &'static str {
        match self {
            Self::NoPriorEnrollment => "NoPriorEnrollment",
            Self::ReceiverSuperseded => "ReceiverSuperseded",
            Self::ReceiverEnrollment => "ReceiverEnrollment",
            Self::StoreReplayHeadReceipt => "StoreReplayHeadReceipt",
            Self::VolumeEnrollmentHeadAcknowledged => "VolumeEnrollmentHeadAcknowledged",
            Self::ProcessActivation => "ProcessActivation",
            Self::FreshnessHead => "FreshnessHead",
            Self::FreshnessLeaseAdmitted => "FreshnessLeaseAdmitted",
            Self::Revocation => "Revocation",
            Self::SafePrefixRecoveryCompleted => "SafePrefixRecoveryCompleted",
            Self::AuthorityReadiness => "AuthorityReadiness",
        }
    }

    pub(super) fn schema(self) -> V3Schema {
        match self {
            Self::NoPriorEnrollment => V3Schema::NoPriorEnrollment,
            Self::ReceiverSuperseded => V3Schema::ReceiverSupersession,
            Self::ReceiverEnrollment => V3Schema::ReceiverEnrollment,
            Self::StoreReplayHeadReceipt => V3Schema::StoreReplayHeadReceipt,
            Self::VolumeEnrollmentHeadAcknowledged => V3Schema::VolumeEnrollmentHead,
            Self::ProcessActivation => V3Schema::ProcessActivation,
            Self::FreshnessHead => V3Schema::FreshnessHead,
            Self::FreshnessLeaseAdmitted => V3Schema::FreshnessLeaseDelivery,
            Self::Revocation => V3Schema::Revocation,
            Self::SafePrefixRecoveryCompleted => V3Schema::SafePrefixRecoveryCompleted,
            Self::AuthorityReadiness => V3Schema::AuthorityReadiness,
        }
    }

    pub(super) fn tag(self) -> &'static str {
        match self {
            Self::ReceiverSuperseded => "ReceiverSupersession",
            Self::VolumeEnrollmentHeadAcknowledged => "VolumeEnrollmentHead",
            Self::FreshnessLeaseAdmitted => "FreshnessLeaseDelivery",
            other => other.wire_name(),
        }
    }

    pub(super) fn encoding(self) -> &'static str {
        match self {
            Self::NoPriorEnrollment | Self::ReceiverSuperseded | Self::Revocation => {
                "DualSignerEnvelope"
            }
            Self::SafePrefixRecoveryCompleted | Self::FreshnessLeaseAdmitted => "CanonicalPayload",
            _ => "SingleSignerEnvelope",
        }
    }

    pub(super) fn signer(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::ReceiverEnrollment => {
                Some(("host-witness", "cortexkit-chaos-receiver-enrollment/v1"))
            }
            Self::StoreReplayHeadReceipt => Some((
                "authority-sidecar",
                "cortexkit-chaos-aimock-store-replay-head-receipt/v1",
            )),
            Self::VolumeEnrollmentHeadAcknowledged => {
                Some(("runner", "cortexkit-chaos-volume-enrollment-head/v1"))
            }
            Self::ProcessActivation => {
                Some(("host-witness", "cortexkit-chaos-process-activation/v1"))
            }
            Self::FreshnessHead => Some(("host-witness", "cortexkit-chaos-freshness-head/v1")),
            Self::AuthorityReadiness => Some((
                "authority-sidecar",
                "cortexkit-chaos-aimock-authority-readiness/v1",
            )),
            _ => None,
        }
    }

    pub(super) fn dual_domain(self) -> Option<&'static str> {
        match self {
            Self::NoPriorEnrollment => Some("cortexkit-chaos-no-prior-enrollment/v1"),
            Self::ReceiverSuperseded => Some("cortexkit-chaos-aimock-receiver-supersession/v1"),
            Self::Revocation => Some("cortexkit-chaos-aimock-revocation/v1"),
            _ => None,
        }
    }
}

pub(super) fn lifecycle_signer_role(role: &str) -> &str {
    match role {
        "Runner" => "runner",
        "HostWitness" => "host-witness",
        "AdmissionSigner" => "admission-signer",
        _ => role,
    }
}

pub(super) fn trusted_lifecycle_keys(
    roots: &VerifiedAuthorityAnchors,
    receiver: Option<&TrustedBootstrapKey>,
) -> Vec<TrustedBootstrapKey> {
    let mut keys = roots.trusted_keys().to_vec();
    if let Some(receiver) = receiver {
        keys.push(receiver.clone());
    }
    keys.sort_by(|left, right| {
        (lifecycle_signer_role(&left.role), &left.key_id)
            .cmp(&(lifecycle_signer_role(&right.role), &right.key_id))
    });
    keys
}

pub(super) fn selected_trusted_lifecycle_key<'a>(
    keys: &'a [TrustedBootstrapKey],
    role: &str,
    key_id: &str,
    spki_sha256: &str,
) -> Result<&'a TrustedBootstrapKey, WireError> {
    let mut prior: Option<(&str, &str)> = None;
    for key in keys {
        let identity = (lifecycle_signer_role(&key.role), key.key_id.as_str());
        if prior.is_some_and(|prior| identity <= prior) {
            return Err(failure("trusted lifecycle keys are not unique and sorted"));
        }
        prior = Some(identity);
    }
    keys.iter()
        .find(|key| {
            lifecycle_signer_role(&key.role) == role
                && key.key_id == key_id
                && key.spki_sha256 == spki_sha256
        })
        .ok_or_else(|| failure("trusted lifecycle key role/SPKI mismatch"))
}

pub(super) fn assert_lifecycle_envelope_ed25519_contract(
    bytes: &[u8],
    signer_fields: &[(&str, &str, &str)],
    keys: &[TrustedBootstrapKey],
) -> Result<(), WireError> {
    // `docs/chaos-suite-design.md` pins v3 lifecycle-envelope signatures to 64-byte Ed25519.
    // Bootstrap-v2 AuthorityKeyV2 permits more algorithms, but it does not widen this transport.
    let Ok(envelope) = serde_json::from_slice::<Value>(bytes) else {
        return Ok(());
    };
    for (role, key_id_field, digest_field) in signer_fields {
        let Some(key_id) = envelope.get(*key_id_field).and_then(Value::as_str) else {
            continue;
        };
        let Some(spki_sha256) = envelope.get(*digest_field).and_then(Value::as_str) else {
            continue;
        };
        let Ok(key) = selected_trusted_lifecycle_key(keys, role, key_id, spki_sha256) else {
            continue;
        };
        if key.algorithm != "Ed25519" {
            return Err(failure(format!(
                "{V3_LIFECYCLE_ED25519_ONLY_REJECTION}: docs/chaos-suite-design.md restricts v3 lifecycle envelopes to Ed25519; {} is not permitted",
                key.algorithm
            )));
        }
    }
    Ok(())
}

pub(super) fn ed25519_supplied_lifecycle_keys(
    keys: &[TrustedBootstrapKey],
) -> SuppliedPublicKeyVector {
    let items = keys
        .iter()
        .filter(|key| key.algorithm == "Ed25519")
        .map(|key| {
            validate_trusted_bootstrap_key_material(&key.algorithm, &key.spki_der)
                .expect("trusted Ed25519 lifecycle key remains valid");
            let public_key = key
                .spki_der
                .strip_prefix(SPKI_PREFIX)
                .expect("validated Ed25519 SPKI prefix");
            SuppliedPublicKey {
                schema_version: "chaos.offline.aimock-supplied-public-key/v1".to_owned(),
                tag: "SuppliedPublicKey".to_owned(),
                role: lifecycle_signer_role(&key.role).to_owned(),
                key_id: key.key_id.clone(),
                spki_sha256: key.spki_sha256.clone(),
                public_key_base64: BASE64.encode(public_key),
            }
        })
        .collect();
    SuppliedPublicKeyVector {
        schema_version: "chaos.offline.aimock-supplied-public-keys/v1".to_owned(),
        tag: "SuppliedPublicKeyVector".to_owned(),
        items,
    }
}

pub(super) fn verify_single_signer_envelope_against_trusted_keys(
    bytes: &[u8],
    expected_payload: V3Schema,
    expected_tag: &str,
    expected_role: &str,
    domain: &str,
    keys: &[TrustedBootstrapKey],
) -> Result<(), WireError> {
    assert_lifecycle_envelope_ed25519_contract(
        bytes,
        &[(expected_role, "signerKeyId", "signerSpkiSha256")],
        keys,
    )?;
    verify_single_signer_envelope_against_supplied_keys(
        bytes,
        expected_payload,
        expected_tag,
        expected_role,
        domain,
        &ed25519_supplied_lifecycle_keys(keys),
    )
    .map(|_| ())
}

pub(super) fn verify_dual_signer_envelope_against_trusted_keys(
    bytes: &[u8],
    expected_payload: V3Schema,
    expected_tag: &str,
    domain: &str,
    keys: &[TrustedBootstrapKey],
) -> Result<(), WireError> {
    assert_lifecycle_envelope_ed25519_contract(
        bytes,
        &[
            ("runner", "runnerKeyId", "runnerSpkiSha256"),
            ("host-witness", "hostWitnessKeyId", "hostWitnessSpkiSha256"),
        ],
        keys,
    )?;
    verify_dual_signer_envelope_against_supplied_keys(
        bytes,
        expected_payload,
        expected_tag,
        domain,
        &ed25519_supplied_lifecycle_keys(keys),
    )
    .map(|_| ())
}

pub(super) fn parse_authority_record(
    bytes: &[u8],
    roots: &VerifiedAuthorityAnchors,
    receiver: Option<&TrustedBootstrapKey>,
) -> Result<ParsedAuthorityRecord, WireError> {
    let record = parse_v3_artifact_for_parity(bytes, V3Schema::AuthorityRecord)?;
    let kind = AuthorityRecordKind::parse(text(&record, "recordKind")?)?;
    let encoded = decode(&record, "payloadBytesBase64", MAX_LIFECYCLE_BYTES)?;
    let inner_bytes = if kind.encoding() == "CanonicalPayload" {
        encoded.clone()
    } else {
        let envelope = parse_v3_artifact_for_parity(
            &encoded,
            if kind.encoding() == "SingleSignerEnvelope" {
                V3Schema::SingleSignerEnvelope
            } else {
                V3Schema::DualSignerEnvelope
            },
        )?;
        decode(&envelope, "payloadBase64", MAX_LIFECYCLE_BYTES)?
    };
    let inner = parse_v3_artifact_for_parity(&inner_bytes, kind.schema())?;
    let keys = trusted_lifecycle_keys(roots, receiver);
    if kind == AuthorityRecordKind::FreshnessLeaseAdmitted {
        freshness_lease::verify_delivery_signature(&encoded, roots)
            .map_err(|rejection| failure(rejection.to_string()))?;
    }
    if let Some((role, domain)) = kind.signer() {
        verify_single_signer_envelope_against_trusted_keys(
            &encoded,
            kind.schema(),
            kind.tag(),
            role,
            domain,
            &keys,
        )?;
    } else if let Some(domain) = kind.dual_domain() {
        verify_dual_signer_envelope_against_trusted_keys(
            &encoded,
            kind.schema(),
            kind.tag(),
            domain,
            &keys,
        )?;
    }
    Ok(ParsedAuthorityRecord {
        kind,
        encoded_payload: encoded,
        inner,
    })
}

impl LifecyclePhase {
    pub(super) fn transition(self, kind: AuthorityRecordKind) -> Result<Self, WireError> {
        match (self, kind) {
            (Self::Empty, AuthorityRecordKind::NoPriorEnrollment) => Ok(Self::GenesisProof),
            (Self::Empty | Self::Revoked, AuthorityRecordKind::ReceiverSuperseded) => {
                Ok(Self::Superseded)
            }
            (Self::GenesisProof | Self::Superseded, AuthorityRecordKind::ReceiverEnrollment) => {
                Ok(Self::Enrolled)
            }
            (Self::Enrolled, AuthorityRecordKind::StoreReplayHeadReceipt) => {
                Ok(Self::ReplayAttested)
            }
            (Self::ReplayAttested, AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged) => {
                Ok(Self::VolumeAcknowledged)
            }
            (Self::VolumeAcknowledged, AuthorityRecordKind::ProcessActivation) => {
                Ok(Self::Activated)
            }
            (Self::Activated | Self::Fresh, AuthorityRecordKind::FreshnessHead) => Ok(Self::Fresh),
            (Self::Ready, AuthorityRecordKind::FreshnessHead) => Ok(Self::Ready),
            (Self::AuthorityReady, AuthorityRecordKind::FreshnessHead) => Ok(Self::AuthorityReady),
            (Self::Ready, AuthorityRecordKind::FreshnessLeaseAdmitted) => Ok(Self::Ready),
            (Self::AuthorityReady, AuthorityRecordKind::FreshnessLeaseAdmitted) => {
                Ok(Self::AuthorityReady)
            }
            (Self::Fresh, AuthorityRecordKind::SafePrefixRecoveryCompleted) => {
                Ok(Self::RecoverySealed)
            }
            (Self::RecoverySealed, AuthorityRecordKind::AuthorityReadiness) => Ok(Self::Ready),
            (
                Self::Activated
                | Self::Fresh
                | Self::RecoverySealed
                | Self::Ready
                | Self::AuthorityReady,
                AuthorityRecordKind::Revocation,
            ) => Ok(Self::Revoked),
            _ => Err(failure("authority lifecycle record order is illegal")),
        }
    }
}

impl ReplayedLifecycle {
    pub(super) fn empty(phase: LiveAuthorityLifecyclePhase) -> Self {
        phase.set(LifecyclePhase::Empty);
        Self {
            phase,
            current_start: None,
            current_start_payload: None,
            receiver_key: None,
            enrollment: None,
            store_replay: None,
            volume_acknowledgement: None,
            activation: None,
            freshness: None,
            recovery_seal: None,
            readiness: None,
            revocation: None,
            revoked: false,
            leases: freshness_lease::FreshnessLeaseState::default(),
        }
    }
}

pub(super) fn receiver_key_from_enrollment(
    inner: &Value,
) -> Result<TrustedBootstrapKey, WireError> {
    let spki = decode(inner, "receiverPublicKeySpkiBase64", 1024)?;
    if digest(&spki) != text(inner, "receiverSpkiSha256")? {
        return Err(failure("receiver enrollment SPKI digest mismatch"));
    }
    trusted_bootstrap_key_from_parts(
        "authority-sidecar",
        text(inner, "receiverKeyId")?,
        text(inner, "receiverSpkiSha256")?,
        "Ed25519",
        spki,
    )
    .map_err(|rejection| {
        failure(format!(
            "receiver enrollment SPKI was rejected by the {rejection:?} arm"
        ))
    })
}

pub(super) fn replay_authority_lifecycle(
    replay: &JournalReplay,
    roots: &VerifiedAuthorityAnchors,
    phase: LiveAuthorityLifecyclePhase,
) -> Result<ReplayedLifecycle, WireError> {
    let mut lifecycle = ReplayedLifecycle::empty(phase);
    let mut previous: Option<&StoreAppendReceipt> = None;
    // Historical ordering is evidence only; it must not seed live lease currency after replay.
    let mut replay_lease_not_before = None;
    for frame in &replay.frames {
        if frame.schema != V3Schema::AuthorityRecord {
            return Err(failure(
                "lifecycle inner payload was appended without authority wrapper",
            ));
        }
        let parsed =
            parse_authority_record(&frame.payload, roots, lifecycle.receiver_key.as_ref())?;
        let wrapped_prior = field(&frame.value, "priorAuthorityReceipt")?;
        match previous {
            Some(receipt) if wrapped_prior != &receipt.to_embedded_value() => {
                return Err(failure(
                    "authority wrapper does not name its immediate prior receipt",
                ));
            }
            None if !wrapped_prior.is_null() => {
                return Err(failure(
                    "first authority wrapper has a synthetic prior receipt",
                ));
            }
            None if parsed.kind != AuthorityRecordKind::NoPriorEnrollment => {
                return Err(failure("first authority record is not canonical genesis"));
            }
            _ => {}
        }
        if let Some(inner_prior) = parsed.inner.get("priorAuthorityReceipt") {
            match previous {
                Some(receipt) if inner_prior != &receipt.to_embedded_value() => {
                    return Err(failure("lifecycle inner prior receipt is not immediate"));
                }
                None if !inner_prior.is_null() => {
                    return Err(failure("genesis inner payload carries a synthetic receipt"));
                }
                _ => {}
            }
        }
        let next_phase = lifecycle.phase.get().transition(parsed.kind)?;
        lifecycle.phase.set(next_phase);
        match parsed.kind {
            AuthorityRecordKind::NoPriorEnrollment | AuthorityRecordKind::ReceiverSuperseded => {
                lifecycle.current_start = Some(parsed.kind);
                lifecycle.current_start_payload = Some(parsed.inner.clone());
            }
            AuthorityRecordKind::ReceiverEnrollment => {
                lifecycle.leases.clear_activation();
                replay_lease_not_before = None;
                lifecycle.receiver_key = Some(receiver_key_from_enrollment(&parsed.inner)?);
                lifecycle.enrollment = Some((parsed.encoded_payload, frame.receipt.clone()));
                lifecycle.store_replay = None;
                lifecycle.volume_acknowledgement = None;
                lifecycle.activation = None;
                lifecycle.freshness = None;
                lifecycle.recovery_seal = None;
                lifecycle.readiness = None;
                lifecycle.revocation = None;
                lifecycle.revoked = false;
            }
            AuthorityRecordKind::StoreReplayHeadReceipt => {
                lifecycle.store_replay = Some(VerifiedStoreReplayHeadReceipt {
                    envelope: parsed.encoded_payload,
                    payload: parsed.inner,
                    append_receipt: frame.receipt.clone(),
                });
            }
            AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged => {
                lifecycle.volume_acknowledgement =
                    Some((parsed.encoded_payload, frame.receipt.clone()));
            }
            AuthorityRecordKind::ProcessActivation => {
                lifecycle.leases.clear_activation();
                replay_lease_not_before = None;
                lifecycle.activation = Some((parsed.encoded_payload, frame.receipt.clone()));
            }
            AuthorityRecordKind::FreshnessHead => {
                let validity = ValidityWindow::from_payload(&parsed.inner)?;
                lifecycle.freshness =
                    Some((parsed.encoded_payload, frame.receipt.clone(), validity));
            }
            AuthorityRecordKind::FreshnessLeaseAdmitted => {
                freshness_lease::replay_admitted_lease(
                    &mut lifecycle,
                    roots,
                    &parsed.encoded_payload,
                    &frame.receipt,
                    &mut replay_lease_not_before,
                )?;
            }
            AuthorityRecordKind::SafePrefixRecoveryCompleted => {
                lifecycle.recovery_seal = Some(frame.receipt.clone());
            }
            AuthorityRecordKind::AuthorityReadiness => {
                let seal = lifecycle
                    .recovery_seal
                    .as_ref()
                    .ok_or_else(|| failure("readiness appears before recovery seal"))?;
                if field(&parsed.inner, "recoverySealReceipt")? != &seal.to_embedded_value() {
                    return Err(failure(
                        "readiness does not bind the exact recovery seal receipt",
                    ));
                }
                lifecycle.readiness = Some((
                    parsed.encoded_payload,
                    frame.receipt.clone(),
                    ValidityWindow::from_payload(&parsed.inner)?,
                ));
            }
            AuthorityRecordKind::Revocation => {
                lifecycle.leases.clear_pending();
                lifecycle.revoked = true;
                lifecycle.readiness = None;
                lifecycle.revocation =
                    Some((parsed.encoded_payload, frame.receipt.clone(), parsed.inner));
            }
        }
        previous = Some(&frame.receipt);
    }
    Ok(lifecycle)
}
