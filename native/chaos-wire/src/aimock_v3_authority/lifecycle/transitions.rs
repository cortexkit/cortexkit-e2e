use super::super::*;

impl AuthorityLifecycleAdapter {
    /// Uses the existing pre-bootstrap receiver store for the legacy bootstrap entry point instead of creating a second receiver-lock guard.
    pub(in crate::aimock_v3_authority) fn bootstrap_unavailable_boundary(
        roots: VerifiedAuthorityAnchors,
        hardening: InheritedFdProcessHardeningProof,
        clock: Box<dyn TrustedMonotonicClock + Send + Sync>,
        pre_bootstrap: PreBootstrapReceiverStore,
    ) -> Result<Self, WireError> {
        Self::bootstrap_with_store(roots, hardening, clock, pre_bootstrap)
    }

    pub(in crate::aimock_v3_authority) fn bootstrap_with_store(
        roots: VerifiedAuthorityAnchors,
        hardening: InheritedFdProcessHardeningProof,
        clock: Box<dyn TrustedMonotonicClock + Send + Sync>,
        pre_bootstrap: PreBootstrapReceiverStore,
    ) -> Result<Self, WireError> {
        Self::bootstrap_with_store_and_phase(
            roots,
            hardening,
            clock,
            pre_bootstrap,
            LiveAuthorityLifecyclePhase::new(LifecyclePhase::Empty),
        )
    }

    pub(in crate::aimock_v3_authority) fn bootstrap_with_store_and_phase(
        roots: VerifiedAuthorityAnchors,
        hardening: InheritedFdProcessHardeningProof,
        clock: Box<dyn TrustedMonotonicClock + Send + Sync>,
        pre_bootstrap: PreBootstrapReceiverStore,
        phase: LiveAuthorityLifecyclePhase,
    ) -> Result<Self, WireError> {
        let PreBootstrapReceiverStore {
            store_root,
            receiver_lock,
            session_anchor_store: _session_anchor_store,
            owner,
            connection_history: _connection_history,
        } = pre_bootstrap;
        let hello = parse_v3_artifact_for_parity(
            roots.pre_lock_session_hello_bytes(),
            V3Schema::PreLockSessionHello,
        )?;
        verify_bootstrap_exactness(&roots, &hardening, &hello)?;
        receiver_lock.assert_identity_and_locks_held()?;
        verify_hardening_capability_evidence(&hardening, &store_root, &receiver_lock)?;
        let directories = FixedDirectoryCapabilities::open(&store_root, owner)?;
        directories.assert_live()?;
        let journals = StoreJournals::open(&store_root)?;
        let lifecycle =
            replay_authority_lifecycle(journals.replay(AUTHORITY_JOURNAL_ID)?, &roots, phase)?;
        if let Some((_, _, validity)) = lifecycle.readiness.as_ref() {
            validity.assert_live(clock.as_ref())?;
        }
        Ok(Self {
            roots,
            hardening,
            store_root,
            receiver_lock,
            directories,
            journals,
            lifecycle,
            receiver_secret: None,
            receiver_key_publication_emitted: false,
            recovery: None,
            clock,
        })
    }

    pub(in crate::aimock_v3_authority) fn assert_runtime_capabilities(
        &self,
    ) -> Result<(), WireError> {
        self.receiver_lock.assert_identity_and_locks_held()?;
        self.directories.assert_live()
    }

    pub(in crate::aimock_v3_authority) fn receiver_identity_for_next_enrollment(
        &self,
    ) -> Result<(String, String), WireError> {
        let start = self
            .lifecycle
            .current_start_payload
            .as_ref()
            .ok_or_else(|| failure("receiver enrollment has no current genesis or supersession"))?;
        match self.lifecycle.current_start {
            Some(AuthorityRecordKind::NoPriorEnrollment) => Ok((
                text(start, "receiverId")?.to_owned(),
                text(start, "receiverIncarnation")?.to_owned(),
            )),
            Some(AuthorityRecordKind::ReceiverSuperseded) => {
                let prior_enrollment =
                    self.lifecycle.enrollment.as_ref().ok_or_else(|| {
                        failure("receiver supersession lost its prior enrollment")
                    })?;
                let envelope = parse_v3_artifact_for_parity(
                    &prior_enrollment.0,
                    V3Schema::SingleSignerEnvelope,
                )?;
                let payload = decode(&envelope, "payloadBase64", MAX_LIFECYCLE_BYTES)?;
                let payload = parse_v3_artifact_for_parity(&payload, V3Schema::ReceiverEnrollment)?;
                let mut incarnation = [0_u8; 32];
                getrandom::fill(&mut incarnation).map_err(|source| {
                    failure(format!("receiver incarnation generation failed: {source}"))
                })?;
                let incarnation = hex::encode(incarnation);
                if incarnation == text(&payload, "receiverIncarnation")? {
                    return Err(failure(
                        "receiver incarnation generation repeated the superseded incarnation",
                    ));
                }
                Ok((text(&payload, "receiverId")?.to_owned(), incarnation))
            }
            _ => Err(failure(
                "receiver enrollment current start is not genesis or supersession",
            )),
        }
    }

    pub(in crate::aimock_v3_authority) fn begin_receiver_enrollment(
        &mut self,
    ) -> Result<EnrollmentPublicMaterial, WireError> {
        self.assert_runtime_capabilities()?;
        if !matches!(
            self.lifecycle.phase.get(),
            LifecyclePhase::GenesisProof | LifecyclePhase::Superseded
        ) {
            return Err(failure("receiver enrollment is not the next lifecycle cut"));
        }
        if self.receiver_secret.is_some() {
            return Err(failure("receiver enrollment key was already generated"));
        }
        let (receiver_id, receiver_incarnation) = self.receiver_identity_for_next_enrollment()?;
        self.receiver_secret = Some(ReceiverSecret::generate(receiver_id, receiver_incarnation)?);
        let secret = self
            .receiver_secret
            .as_ref()
            .expect("receiver secret was just installed");
        Ok(secret.public_material())
    }

    pub(in crate::aimock_v3_authority) fn emit_receiver_key_publication(
        &mut self,
        channel: &mut crate::aimock_v3_transport::PostBootstrapRunnerChannel,
    ) -> Result<Vec<u8>, ReceiverKeyPublicationRejection> {
        if !matches!(
            self.lifecycle.phase.get(),
            LifecyclePhase::GenesisProof | LifecyclePhase::Superseded
        ) {
            let code = if self.lifecycle.enrollment.is_some() {
                ReceiverKeyPublicationRejectionCode::PublicationAfterEnrollment
            } else {
                ReceiverKeyPublicationRejectionCode::IdentityUnavailable
            };
            return Err(receiver_key_publication_rejection(
                code,
                "receiver key publication is legal only immediately before enrollment",
            ));
        }
        if self.receiver_key_publication_emitted {
            return Err(receiver_key_publication_rejection(
                ReceiverKeyPublicationRejectionCode::SecondPublication,
                "one retained runner connection cannot publish a second receiver key",
            ));
        }
        let material = self.begin_receiver_enrollment().map_err(|error| {
            receiver_key_publication_rejection(
                ReceiverKeyPublicationRejectionCode::IdentityUnavailable,
                error.to_string(),
            )
        })?;
        let challenge_base64 = BASE64.encode(self.roots.connection_challenge());
        let possession_preimage = receiver_key_possession_preimage(
            self.roots.connection_attempt_id(),
            &challenge_base64,
        )?;
        let possession_signature = self
            .receiver_secret
            .as_ref()
            .expect("receiver secret was installed with public material")
            .sign_possession(&possession_preimage)
            .to_bytes();
        let frame = canonical(&json!({
            "schemaVersion": RECEIVER_KEY_PUBLICATION_SCHEMA,
            "tag": "ReceiverKeyPublication",
            "campaignId": self.roots.campaign_id(),
            "scenarioId": self.roots.scenario_id(),
            "universe": self.roots.universe(),
            "activeMarkerDigest": self.roots.active_marker_digest(),
            "admissionHeadDigest": self.roots.admission_head_digest(),
            "receiverRole": "authority-sidecar",
            "receiverId": material.receiver_id,
            "receiverIncarnation": material.receiver_incarnation,
            "enrollmentId": material.enrollment_id,
            "receiverKeyId": material.key_id,
            "receiverSpkiSha256": material.spki_sha256,
            "connectionAttemptId": self.roots.connection_attempt_id(),
            "challengeBase64": challenge_base64,
            "receiverPublicKeySpkiBase64": material.spki_base64,
            "possessionSignatureBase64": BASE64.encode(possession_signature),
            "possessionSignatureSha256": digest(&possession_signature),
        }));
        verify_receiver_key_publication(
            &frame,
            self.roots.connection_attempt_id(),
            &self.roots.connection_challenge(),
        )?;
        channel.send_frame(&frame).map_err(|error| {
            receiver_key_publication_rejection(
                ReceiverKeyPublicationRejectionCode::TransportFailure,
                error.to_string(),
            )
        })?;
        self.receiver_key_publication_emitted = true;
        Ok(frame)
    }

    pub(in crate::aimock_v3_authority) fn admit_volume_enrollment_head(
        &mut self,
        envelope_bytes: &[u8],
    ) -> Result<(), RunnerLifecycleAdmissionRejection> {
        self.assert_runtime_capabilities()
            .map_err(lifecycle_record_admission_rejection)?;
        if self.lifecycle.phase.get() != LifecyclePhase::ReplayAttested {
            return Err(runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::VolumeHeadPhaseIllegalArrival,
                "VolumeEnrollmentHead is admissible only after Store replay attestation",
            ));
        }
        let payload = self
            .verify_lifecycle_envelope(
                AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged,
                envelope_bytes,
            )
            .map_err(|error| {
                runner_lifecycle_rejection(
                    RunnerLifecycleAdmissionRejectionCode::VolumeHeadWrongSigner,
                    error.to_string(),
                )
            })?;
        let prior_payload = parse_v3_artifact_for_parity(
            self.roots.current_volume_head_payload_bytes(),
            V3Schema::VolumeEnrollmentHead,
        )
        .map_err(|error| {
            runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::VolumeHeadDigestOrReceiptMismatch,
                error.to_string(),
            )
        })?;
        let prior_sequence = canonical_decimal(
            text(&prior_payload, "sequence").map_err(|error| {
                runner_lifecycle_rejection(
                    RunnerLifecycleAdmissionRejectionCode::VolumeHeadSequenceOrPriorDigestViolation,
                    error.to_string(),
                )
            })?,
            "volume head sequence",
        )
        .map_err(|error| {
            runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::VolumeHeadSequenceOrPriorDigestViolation,
                error.to_string(),
            )
        })?;
        let expected_sequence = prior_sequence.checked_add(1).ok_or_else(|| {
            runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::VolumeHeadSequenceOrPriorDigestViolation,
                "volume head sequence overflow",
            )
        })?;
        let observed_sequence = canonical_decimal(
            text(&payload, "sequence").map_err(|error| {
                runner_lifecycle_rejection(
                    RunnerLifecycleAdmissionRejectionCode::VolumeHeadSequenceOrPriorDigestViolation,
                    error.to_string(),
                )
            })?,
            "volume head sequence",
        )
        .map_err(|error| {
            runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::VolumeHeadSequenceOrPriorDigestViolation,
                error.to_string(),
            )
        })?;
        if observed_sequence != expected_sequence
            || text(&payload, "priorDigest").ok()
                != Some(self.roots.volume_enrollment_head_digest())
        {
            return Err(runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::VolumeHeadSequenceOrPriorDigestViolation,
                format!(
                    "expected volume sequence {expected_sequence} and prior digest {}, received sequence {observed_sequence}",
                    self.roots.volume_enrollment_head_digest()
                ),
            ));
        }
        self.verify_volume_enrollment_head_durable_effect(&payload)
            .map_err(|error| {
                runner_lifecycle_rejection(
                    RunnerLifecycleAdmissionRejectionCode::VolumeHeadDigestOrReceiptMismatch,
                    error.to_string(),
                )
            })?;
        self.append_host_lifecycle_envelope(
            AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged,
            envelope_bytes,
        )
        .map_err(lifecycle_record_admission_rejection)?;
        Ok(())
    }

    pub(in crate::aimock_v3_authority) fn verify_volume_enrollment_head_durable_effect(
        &self,
        payload: &Value,
    ) -> Result<(), WireError> {
        verify_lifecycle_join(
            &self.roots,
            &self.hardening,
            AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged,
            payload,
        )?;
        let prior_payload = parse_v3_artifact_for_parity(
            self.roots.current_volume_head_payload_bytes(),
            V3Schema::VolumeEnrollmentHead,
        )?;
        if digest(self.roots.current_volume_head_payload_bytes())
            != self.roots.volume_enrollment_head_digest()
            || field(&prior_payload, "everEnrolled")? != &Value::Bool(false)
            || field(payload, "everEnrolled")? != &Value::Bool(true)
        {
            return Err(failure(
                "volume acknowledgement does not advance the authenticated false head",
            ));
        }
        verify_equal_lifecycle_fields(
            payload,
            &prior_payload,
            &[
                "campaignId",
                "scenarioId",
                "universe",
                "pvcUid",
                "volumeHandle",
                "volumeGeneration",
                "provisioningRecordDigest",
                "activeMarkerDigest",
                "admissionHeadDigest",
            ],
            "volume acknowledgement",
        )?;
        let replay_envelope = &self
            .lifecycle
            .store_replay
            .as_ref()
            .ok_or_else(|| failure("volume acknowledgement has no retained replay receipt"))?
            .envelope;
        let replay_payload =
            signed_lifecycle_payload(replay_envelope, V3Schema::StoreReplayHeadReceipt)?;
        verify_non_regressing_lifecycle_head_vector(payload, &replay_payload, &self.journals)
    }

    pub(in crate::aimock_v3_authority) fn admit_process_activation(
        &mut self,
        envelope_bytes: &[u8],
    ) -> Result<(), RunnerLifecycleAdmissionRejection> {
        self.assert_runtime_capabilities()
            .map_err(lifecycle_record_admission_rejection)?;
        if self.lifecycle.phase.get() != LifecyclePhase::VolumeAcknowledged {
            return Err(runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::ProcessActivationPhaseIllegalArrival,
                "ProcessActivation is admissible only after the runner volume acknowledgement",
            ));
        }
        let payload = self
            .verify_lifecycle_envelope(AuthorityRecordKind::ProcessActivation, envelope_bytes)
            .map_err(|error| {
                runner_lifecycle_rejection(
                    RunnerLifecycleAdmissionRejectionCode::ProcessActivationWrongSigner,
                    error.to_string(),
                )
            })?;
        self.verify_process_activation_durable_effect(&payload)
            .map_err(|error| {
                runner_lifecycle_rejection(
                    RunnerLifecycleAdmissionRejectionCode::ProcessActivationDigestOrReceiptMismatch,
                    error.to_string(),
                )
            })?;
        self.append_host_lifecycle_envelope(AuthorityRecordKind::ProcessActivation, envelope_bytes)
            .map_err(lifecycle_record_admission_rejection)?;
        Ok(())
    }

    pub(in crate::aimock_v3_authority) fn verify_process_activation_durable_effect(
        &self,
        payload: &Value,
    ) -> Result<(), WireError> {
        verify_lifecycle_join(
            &self.roots,
            &self.hardening,
            AuthorityRecordKind::ProcessActivation,
            payload,
        )?;
        let (enrollment_envelope, enrollment_receipt) = self
            .lifecycle
            .enrollment
            .as_ref()
            .ok_or_else(|| failure("process activation has no retained receiver enrollment"))?;
        let enrollment_payload =
            signed_lifecycle_payload(enrollment_envelope, V3Schema::ReceiverEnrollment)?;
        verify_equal_lifecycle_fields(
            payload,
            &enrollment_payload,
            &LIFECYCLE_RECEIVER_IDENTITY_FIELDS,
            "process activation receiver identity",
        )?;
        if text(payload, "receiverEnrollmentDigest")? != digest(enrollment_envelope)
            || field(payload, "receiverEnrollmentReceipt")?
                != &enrollment_receipt.to_embedded_value()
        {
            return Err(failure(
                "process activation receiver enrollment digest or receipt mismatch",
            ));
        }

        let (volume_envelope, volume_receipt) = self
            .lifecycle
            .volume_acknowledgement
            .as_ref()
            .ok_or_else(|| failure("process activation has no retained volume acknowledgement"))?;
        let volume_payload_bytes =
            signed_lifecycle_payload_bytes(volume_envelope, V3Schema::VolumeEnrollmentHead)?;
        let volume_payload =
            parse_v3_artifact_for_parity(&volume_payload_bytes, V3Schema::VolumeEnrollmentHead)?;
        verify_exact_canonical_bytes_field(
            payload,
            "signedVolumeHeadEnvelopeBytes",
            volume_envelope,
            "process activation volume envelope",
        )?;
        if text(payload, "signedVolumeHeadEnvelopeSha256")? != digest(volume_envelope)
            || field(payload, "volumeHeadAcknowledgementReceipt")?
                != &volume_receipt.to_embedded_value()
        {
            return Err(failure(
                "process activation volume acknowledgement digest or receipt mismatch",
            ));
        }
        verify_equal_lifecycle_fields(
            payload,
            &volume_payload,
            &["pvcUid", "volumeHandle", "volumeGeneration"],
            "process activation volume identity",
        )?;
        if text(payload, "volumeEnrollmentHeadDigest")? != digest(&volume_payload_bytes) {
            return Err(failure(
                "process activation volume digest does not hash the acknowledged direct payload",
            ));
        }
        verify_equal_lifecycle_fields(
            payload,
            &enrollment_payload,
            &["rootGeneration", "storageGeneration"],
            "process activation volume generation",
        )?;

        let replay_envelope = &self
            .lifecycle
            .store_replay
            .as_ref()
            .ok_or_else(|| failure("process activation has no retained Store replay receipt"))?
            .envelope;
        let replay_payload =
            signed_lifecycle_payload(replay_envelope, V3Schema::StoreReplayHeadReceipt)?;
        verify_exact_canonical_bytes_field(
            payload,
            "storeReplayHeadReceiptEnvelopeBytes",
            replay_envelope,
            "process activation Store replay receipt",
        )?;
        if text(payload, "storeReplayHeadReceiptDigest")? != digest(replay_envelope) {
            return Err(failure(
                "process activation Store replay receipt digest mismatch",
            ));
        }

        let attestation_envelope =
            canonical_bytes(field(payload, "storeReplayHeadAttestationEnvelopeBytes")?)?;
        if text(payload, "storeReplayHeadAttestationDigest")? != digest(&attestation_envelope) {
            return Err(failure(
                "process activation Store replay attestation digest mismatch",
            ));
        }
        let keys = trusted_lifecycle_keys(&self.roots, self.lifecycle.receiver_key.as_ref());
        verify_single_signer_envelope_against_trusted_keys(
            &attestation_envelope,
            V3Schema::StoreReplayHeadAttestation,
            "StoreReplayHeadAttestation",
            "host-witness",
            "cortexkit-chaos-aimock-store-replay-head-attestation/v1",
            &keys,
        )?;
        let attestation_payload =
            signed_lifecycle_payload(&attestation_envelope, V3Schema::StoreReplayHeadAttestation)?;
        ValidityWindow::from_payload(&attestation_payload)?.assert_live(self.clock.as_ref())?;
        verify_lifecycle_join(
            &self.roots,
            &self.hardening,
            AuthorityRecordKind::StoreReplayHeadReceipt,
            &attestation_payload,
        )?;
        verify_exact_canonical_bytes_field(
            &attestation_payload,
            "storeReplayHeadReceiptEnvelopeBytes",
            replay_envelope,
            "Store replay attestation receipt",
        )?;
        if text(&attestation_payload, "storeReplayHeadReceiptDigest")? != digest(replay_envelope) {
            return Err(failure(
                "Store replay attestation does not digest the retained receipt envelope",
            ));
        }
        verify_equal_lifecycle_fields(
            &attestation_payload,
            &replay_payload,
            &LIFECYCLE_HEAD_VECTOR_FIELDS,
            "Store replay attestation head vector",
        )?;
        verify_equal_lifecycle_fields(
            &attestation_payload,
            &replay_payload,
            &[
                "pvcUid",
                "volumeHandle",
                "volumeGeneration",
                "volumeEnrollmentHeadDigest",
                "sidecarProcess",
            ],
            "Store replay attestation identity",
        )?;

        let lifecycle_start = self
            .lifecycle
            .current_start_payload
            .as_ref()
            .ok_or_else(|| failure("process activation has no current lifecycle start"))?;
        if field(payload, "eadAdmission")? != field(lifecycle_start, "eadAdmission")?
            || text(payload, "currentFreshnessHeadDigest")? != ZERO_SHA256
            || field(payload, "priorAuthorityReceipt")? != &volume_receipt.to_embedded_value()
        {
            return Err(failure(
                "process activation EAD, initial freshness, or prior receipt mismatch",
            ));
        }
        Ok(())
    }

    pub(in crate::aimock_v3_authority) fn admit_freshness_head(
        &mut self,
        envelope_bytes: &[u8],
    ) -> Result<(), RunnerLifecycleAdmissionRejection> {
        self.assert_runtime_capabilities()
            .map_err(lifecycle_record_admission_rejection)?;
        if !matches!(
            self.lifecycle.phase.get(),
            LifecyclePhase::Activated | LifecyclePhase::Fresh | LifecyclePhase::AuthorityReady
        ) {
            return Err(runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::FreshnessHeadPhaseIllegalArrival,
                "FreshnessHead requires an activated, unrevoked receiver",
            ));
        }
        let payload = self
            .verify_lifecycle_envelope(AuthorityRecordKind::FreshnessHead, envelope_bytes)
            .map_err(|error| {
                runner_lifecycle_rejection(
                    RunnerLifecycleAdmissionRejectionCode::FreshnessHeadWrongSigner,
                    error.to_string(),
                )
            })?;
        let (expected_sequence, expected_prior_digest) = match self.lifecycle.freshness.as_ref() {
            Some((prior_envelope, _, _)) => {
                let prior_payload =
                    signed_lifecycle_payload(prior_envelope, V3Schema::FreshnessHead).map_err(
                        |error| {
                            runner_lifecycle_rejection(
                                RunnerLifecycleAdmissionRejectionCode::FreshnessHeadSequenceOrPriorDigestViolation,
                                error.to_string(),
                            )
                        },
                    )?;
                let prior_sequence = canonical_decimal(
                    text(&prior_payload, "sequence").map_err(|error| {
                        runner_lifecycle_rejection(
                            RunnerLifecycleAdmissionRejectionCode::FreshnessHeadSequenceOrPriorDigestViolation,
                            error.to_string(),
                        )
                    })?,
                    "freshness sequence",
                )
                .map_err(|error| {
                    runner_lifecycle_rejection(
                        RunnerLifecycleAdmissionRejectionCode::FreshnessHeadSequenceOrPriorDigestViolation,
                        error.to_string(),
                    )
                })?;
                (
                    prior_sequence.checked_add(1).ok_or_else(|| {
                        runner_lifecycle_rejection(
                            RunnerLifecycleAdmissionRejectionCode::FreshnessHeadSequenceOrPriorDigestViolation,
                            "freshness sequence overflow",
                        )
                    })?,
                    digest(prior_envelope),
                )
            }
            None => (1, ZERO_SHA256.to_owned()),
        };
        let observed_sequence = canonical_decimal(
            text(&payload, "sequence").map_err(|error| {
                runner_lifecycle_rejection(
                    RunnerLifecycleAdmissionRejectionCode::FreshnessHeadSequenceOrPriorDigestViolation,
                    error.to_string(),
                )
            })?,
            "freshness sequence",
        )
        .map_err(|error| {
            runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::FreshnessHeadSequenceOrPriorDigestViolation,
                error.to_string(),
            )
        })?;
        if observed_sequence != expected_sequence
            || text(&payload, "priorFreshnessHeadDigest").ok()
                != Some(expected_prior_digest.as_str())
        {
            return Err(runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::FreshnessHeadSequenceOrPriorDigestViolation,
                format!(
                    "expected freshness sequence {expected_sequence} and prior digest {expected_prior_digest}, received sequence {observed_sequence}"
                ),
            ));
        }
        self.verify_freshness_head_durable_effect(&payload)
            .map_err(|error| {
                runner_lifecycle_rejection(
                    RunnerLifecycleAdmissionRejectionCode::FreshnessHeadDigestOrReceiptMismatch,
                    error.to_string(),
                )
            })?;
        self.append_host_lifecycle_envelope(AuthorityRecordKind::FreshnessHead, envelope_bytes)
            .map_err(lifecycle_record_admission_rejection)?;
        Ok(())
    }

    pub(in crate::aimock_v3_authority) fn verify_freshness_head_durable_effect(
        &self,
        payload: &Value,
    ) -> Result<(), WireError> {
        if self.lifecycle.revoked {
            return Err(failure("freshness cannot revive a revoked receiver"));
        }
        verify_lifecycle_join(
            &self.roots,
            &self.hardening,
            AuthorityRecordKind::FreshnessHead,
            payload,
        )?;
        let (enrollment_envelope, _) = self
            .lifecycle
            .enrollment
            .as_ref()
            .ok_or_else(|| failure("freshness has no retained receiver enrollment"))?;
        let enrollment_payload =
            signed_lifecycle_payload(enrollment_envelope, V3Schema::ReceiverEnrollment)?;
        verify_equal_lifecycle_fields(
            payload,
            &enrollment_payload,
            &LIFECYCLE_RECEIVER_IDENTITY_FIELDS,
            "freshness receiver identity",
        )?;
        if text(payload, "receiverEnrollmentDigest")? != digest(enrollment_envelope) {
            return Err(failure("freshness receiver enrollment digest mismatch"));
        }
        let (activation_envelope, activation_receipt) = self
            .lifecycle
            .activation
            .as_ref()
            .ok_or_else(|| failure("freshness has no retained process activation"))?;
        let activation_payload =
            signed_lifecycle_payload(activation_envelope, V3Schema::ProcessActivation)?;
        if text(payload, "processActivationDigest")? != digest(activation_envelope)
            || field(payload, "processActivationReceipt")?
                != &activation_receipt.to_embedded_value()
        {
            return Err(failure(
                "freshness process activation digest or receipt mismatch",
            ));
        }
        verify_equal_lifecycle_fields(
            payload,
            &activation_payload,
            &LIFECYCLE_VOLUME_IDENTITY_FIELDS,
            "freshness volume identity",
        )?;
        if field(payload, "eadAdmission")? != field(&activation_payload, "eadAdmission")?
            || text(payload, "bootId")? != text(&activation_payload, "bootId")?
            || field(payload, "priorAuthorityReceipt")?
                != &self.current_authority_receipt_value()?
        {
            return Err(failure(
                "freshness EAD, boot, or immediate prior authority receipt mismatch",
            ));
        }
        Ok(())
    }

    pub(in crate::aimock_v3_authority) fn append_host_lifecycle_envelope(
        &mut self,
        kind: AuthorityRecordKind,
        envelope_bytes: &[u8],
    ) -> Result<StoreAppendReceipt, WireError> {
        let parsed = self.verify_lifecycle_envelope(kind, envelope_bytes)?;
        verify_lifecycle_join(&self.roots, &self.hardening, kind, &parsed)?;
        match kind {
            AuthorityRecordKind::NoPriorEnrollment => verify_no_prior_enrollment_durable_effect(
                &parsed,
                &self.roots,
                &self.hardening,
                &self.journals,
                &self.directories,
            )?,
            AuthorityRecordKind::ReceiverSuperseded => verify_receiver_supersession_durable_effect(
                &parsed,
                &self.roots,
                &self.hardening,
                &self.lifecycle,
                &self.journals,
            )?,
            _ => {}
        }
        if kind == AuthorityRecordKind::ReceiverEnrollment {
            let expected = self
                .receiver_secret
                .as_ref()
                .ok_or_else(|| failure("enrollment cannot precede private key generation"))?;
            let public = receiver_key_from_enrollment(&parsed)?;
            if text(&parsed, "receiverId")? != expected.receiver_id
                || text(&parsed, "receiverIncarnation")? != expected.receiver_incarnation
                || text(&parsed, "enrollmentId")? != expected.enrollment_id
                || public.key_id != expected.key_id
                || public.spki_sha256 != expected.spki_sha256
                || public.algorithm != "Ed25519"
                || public.spki_der != {
                    let mut spki_der = SPKI_PREFIX.to_vec();
                    spki_der.extend_from_slice(
                        SigningKey::from_bytes(&expected.seed)
                            .verifying_key()
                            .as_bytes(),
                    );
                    spki_der
                }
            {
                return Err(failure(
                    "host enrollment does not bind the published receiver identity and key",
                ));
            }
        }
        if kind == AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged
            && field(&parsed, "everEnrolled")? != &Value::Bool(true)
        {
            return Err(failure("volume acknowledgment is not everEnrolled:true"));
        }
        self.append_wrapped(kind, envelope_bytes)
    }

    pub(in crate::aimock_v3_authority) fn mint_store_replay_head_receipt(
        &mut self,
    ) -> Result<StoreAppendReceipt, WireError> {
        if self.lifecycle.phase.get() != LifecyclePhase::Enrolled {
            return Err(store_replay_head_mint_rejection(
                StoreReplayHeadMintRejectionCode::EnrollmentBindingMismatch,
                "the lifecycle is not at the enrolled cut",
            ));
        }
        self.receiver_lock
            .assert_identity_and_locks_held()
            .map_err(|error| {
                store_replay_head_mint_rejection(
                    StoreReplayHeadMintRejectionCode::ReceiverLockNotHeld,
                    error.to_string(),
                )
            })?;
        let completed = self
            .journals
            .complete_descriptor_replay()
            .map_err(|rejection| match rejection {
                CompletedStoreReplayRejection::ReplayIncomplete(error) => {
                    store_replay_head_mint_rejection(
                        StoreReplayHeadMintRejectionCode::ReplayNotCompleted,
                        error.to_string(),
                    )
                }
                CompletedStoreReplayRejection::HeadVectorMismatch(journal_id) => {
                    store_replay_head_mint_rejection(
                        StoreReplayHeadMintRejectionCode::ReplayHeadVectorMismatch,
                        format!(
                            "descriptor replay for {journal_id} disagrees with the retained replay"
                        ),
                    )
                }
            })?;
        let (enrollment_bytes, enrollment_receipt) =
            self.lifecycle.enrollment.as_ref().cloned().ok_or_else(|| {
                store_replay_head_mint_rejection(
                    StoreReplayHeadMintRejectionCode::EnrollmentBindingMismatch,
                    "the enrolled lifecycle has no receiver enrollment",
                )
            })?;
        let observed_enrollment = completed
            .replay(AUTHORITY_JOURNAL_ID)
            .and_then(|replay| {
                replay
                    .frames
                    .last()
                    .ok_or_else(|| failure("completed authority replay is empty"))
            })
            .map_err(|error| {
                store_replay_head_mint_rejection(
                    StoreReplayHeadMintRejectionCode::EnrollmentBindingMismatch,
                    error.to_string(),
                )
            })?;
        let observed_enrollment_bytes =
            authority_encoded_payload(observed_enrollment).map_err(|error| {
                store_replay_head_mint_rejection(
                    StoreReplayHeadMintRejectionCode::EnrollmentBindingMismatch,
                    error.to_string(),
                )
            })?;
        if observed_enrollment.receipt != enrollment_receipt
            || observed_enrollment_bytes != enrollment_bytes
            || text(&observed_enrollment.value, "recordKind").ok()
                != Some(AuthorityRecordKind::ReceiverEnrollment.wire_name())
        {
            return Err(store_replay_head_mint_rejection(
                StoreReplayHeadMintRejectionCode::EnrollmentBindingMismatch,
                "enrollment digest or receipt differs from the completed authority replay",
            ));
        }
        let enrollment = self
            .verify_lifecycle_envelope(AuthorityRecordKind::ReceiverEnrollment, &enrollment_bytes)
            .map_err(|error| {
                store_replay_head_mint_rejection(
                    StoreReplayHeadMintRejectionCode::EnrollmentBindingMismatch,
                    error.to_string(),
                )
            })?;
        ValidityWindow::from_payload(&enrollment)
            .and_then(|validity| validity.assert_live(self.clock.as_ref()))
            .map_err(|error| {
                store_replay_head_mint_rejection(
                    StoreReplayHeadMintRejectionCode::ArtifactInvalid,
                    error.to_string(),
                )
            })?;

        let secret = self.receiver_secret.as_ref().ok_or_else(|| {
            store_replay_head_mint_rejection(
                StoreReplayHeadMintRejectionCode::SignerDoesNotMatchEnrollment,
                "the enrolled receiver seed is absent",
            )
        })?;
        let signing_key = SigningKey::from_bytes(&secret.seed);
        let mut signer_spki = SPKI_PREFIX.to_vec();
        signer_spki.extend_from_slice(signing_key.verifying_key().as_bytes());
        let signer_spki_sha256 = digest(&signer_spki);
        let signer_key_id = format!("receiver:{signer_spki_sha256}");
        let enrolled_key = self.lifecycle.receiver_key.as_ref().ok_or_else(|| {
            store_replay_head_mint_rejection(
                StoreReplayHeadMintRejectionCode::SignerDoesNotMatchEnrollment,
                "the enrolled receiver public key is absent",
            )
        })?;
        if secret.key_id != signer_key_id
            || secret.spki_sha256 != signer_spki_sha256
            || enrolled_key.key_id != signer_key_id
            || enrolled_key.spki_sha256 != signer_spki_sha256
            || enrolled_key.spki_der != signer_spki
            || text(&enrollment, "receiverId").ok() != Some(secret.receiver_id.as_str())
            || text(&enrollment, "receiverIncarnation").ok()
                != Some(secret.receiver_incarnation.as_str())
            || text(&enrollment, "enrollmentId").ok() != Some(secret.enrollment_id.as_str())
            || text(&enrollment, "receiverKeyId").ok() != Some(signer_key_id.as_str())
            || text(&enrollment, "receiverSpkiSha256").ok() != Some(signer_spki_sha256.as_str())
        {
            return Err(store_replay_head_mint_rejection(
                StoreReplayHeadMintRejectionCode::SignerDoesNotMatchEnrollment,
                "the live signing seed does not equal the admitted receiver enrollment",
            ));
        }

        let lifecycle_start = self
            .lifecycle
            .current_start_payload
            .as_ref()
            .ok_or_else(|| {
                store_replay_head_mint_rejection(
                    StoreReplayHeadMintRejectionCode::ReplayRootsMismatch,
                    "the enrollment has no genesis or supersession volume identity",
                )
            })?;
        for field_name in [
            "pvcUid",
            "volumeHandle",
            "volumeGeneration",
            "volumeEnrollmentHeadDigest",
            "rootGeneration",
            "storageGeneration",
        ] {
            if enrollment.get(field_name) != lifecycle_start.get(field_name) {
                return Err(store_replay_head_mint_rejection(
                    StoreReplayHeadMintRejectionCode::ReplayRootsMismatch,
                    format!("enrollment {field_name} differs from the lifecycle start"),
                ));
            }
        }
        if text(&enrollment, "pvcUid").ok() != Some(self.roots.pvc_uid())
            || text(&enrollment, "volumeHandle").ok() != Some(self.roots.volume_handle())
            || text(&enrollment, "volumeGeneration")
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                != Some(self.roots.volume_generation())
            || text(&enrollment, "volumeEnrollmentHeadDigest").ok()
                != Some(self.roots.volume_enrollment_head_digest())
        {
            return Err(store_replay_head_mint_rejection(
                StoreReplayHeadMintRejectionCode::ReplayRootsMismatch,
                "enrollment volume identity differs from the trusted bootstrap roots",
            ));
        }

        let inventory_roots = store_replay_inventory_roots(
            &completed,
            &self.journals,
            &self.directories,
            &self.roots,
        )
        .map_err(|error| {
            store_replay_head_mint_rejection(
                StoreReplayHeadMintRejectionCode::ReplayRootsMismatch,
                error.to_string(),
            )
        })?;
        let head_vector =
            completed_lifecycle_head_vector(&completed, &self.journals, &inventory_roots).map_err(
                |error| {
                    store_replay_head_mint_rejection(
                        StoreReplayHeadMintRejectionCode::ReplayHeadVectorMismatch,
                        error.to_string(),
                    )
                },
            )?;
        let mut payload = json!({
            "schemaVersion": V3Schema::StoreReplayHeadReceipt.version(),
            "tag": "StoreReplayHeadReceipt",
            "campaignId": self.roots.campaign_id(),
            "scenarioId": self.roots.scenario_id(),
            "universe": self.roots.universe(),
            "activeMarkerDigest": self.roots.active_marker_digest(),
            "admissionHeadDigest": self.roots.admission_head_digest(),
            "receiverRole": "authority-sidecar",
            "receiverId": field(&enrollment, "receiverId").cloned().map_err(|error| store_replay_head_mint_rejection(StoreReplayHeadMintRejectionCode::EnrollmentBindingMismatch, error.to_string()))?,
            "receiverIncarnation": field(&enrollment, "receiverIncarnation").cloned().map_err(|error| store_replay_head_mint_rejection(StoreReplayHeadMintRejectionCode::EnrollmentBindingMismatch, error.to_string()))?,
            "enrollmentId": field(&enrollment, "enrollmentId").cloned().map_err(|error| store_replay_head_mint_rejection(StoreReplayHeadMintRejectionCode::EnrollmentBindingMismatch, error.to_string()))?,
            "receiverKeyId": field(&enrollment, "receiverKeyId").cloned().map_err(|error| store_replay_head_mint_rejection(StoreReplayHeadMintRejectionCode::EnrollmentBindingMismatch, error.to_string()))?,
            "receiverSpkiSha256": field(&enrollment, "receiverSpkiSha256").cloned().map_err(|error| store_replay_head_mint_rejection(StoreReplayHeadMintRejectionCode::EnrollmentBindingMismatch, error.to_string()))?,
            "receiverEnrollmentDigest": digest(&enrollment_bytes),
            "receiverEnrollmentReceipt": enrollment_receipt.to_embedded_value(),
            "pvcUid": self.roots.pvc_uid(),
            "volumeHandle": self.roots.volume_handle(),
            "volumeGeneration": self.roots.volume_generation().to_string(),
            "volumeEnrollmentHeadDigest": self.roots.volume_enrollment_head_digest(),
            "rootGeneration": field(&enrollment, "rootGeneration").cloned().map_err(|error| store_replay_head_mint_rejection(StoreReplayHeadMintRejectionCode::ReplayRootsMismatch, error.to_string()))?,
            "storageGeneration": field(&enrollment, "storageGeneration").cloned().map_err(|error| store_replay_head_mint_rejection(StoreReplayHeadMintRejectionCode::ReplayRootsMismatch, error.to_string()))?,
            "heldLockProof": self.hardening.held_receiver_lock_evidence.clone(),
            "sidecarProcess": self.hardening.sidecar_process.clone(),
            "replayCompleted": true,
            "bootId": field(&enrollment, "bootId").cloned().map_err(|error| store_replay_head_mint_rejection(StoreReplayHeadMintRejectionCode::ArtifactInvalid, error.to_string()))?,
            "notBefore": field(&enrollment, "notBefore").cloned().map_err(|error| store_replay_head_mint_rejection(StoreReplayHeadMintRejectionCode::ArtifactInvalid, error.to_string()))?,
            "expiresAt": field(&enrollment, "expiresAt").cloned().map_err(|error| store_replay_head_mint_rejection(StoreReplayHeadMintRejectionCode::ArtifactInvalid, error.to_string()))?,
        });
        payload
            .as_object_mut()
            .expect("minted Store replay receipt is an object")
            .extend(
                head_vector
                    .as_object()
                    .expect("completed lifecycle head vector is an object")
                    .clone(),
            );
        let payload_bytes = canonical(&payload);
        parse_v3_artifact_for_parity(&payload_bytes, V3Schema::StoreReplayHeadReceipt)
            .and_then(|parsed| {
                verify_lifecycle_join(
                    &self.roots,
                    &self.hardening,
                    AuthorityRecordKind::StoreReplayHeadReceipt,
                    &parsed,
                )?;
                verify_lifecycle_head_vector(&parsed, &self.journals)
            })
            .map_err(|error| {
                store_replay_head_mint_rejection(
                    StoreReplayHeadMintRejectionCode::ArtifactInvalid,
                    error.to_string(),
                )
            })?;
        self.receiver_lock
            .assert_identity_and_locks_held()
            .map_err(|error| {
                store_replay_head_mint_rejection(
                    StoreReplayHeadMintRejectionCode::ReceiverLockNotHeld,
                    error.to_string(),
                )
            })?;
        self.append_sidecar_lifecycle_payload(
            AuthorityRecordKind::StoreReplayHeadReceipt,
            &payload_bytes,
        )
        .map_err(|error| {
            store_replay_head_mint_rejection(
                StoreReplayHeadMintRejectionCode::AppendFailed,
                error.to_string(),
            )
        })
    }

    pub(in crate::aimock_v3_authority) fn append_sidecar_lifecycle_payload(
        &mut self,
        kind: AuthorityRecordKind,
        payload_bytes: &[u8],
    ) -> Result<StoreAppendReceipt, WireError> {
        if !matches!(
            kind,
            AuthorityRecordKind::StoreReplayHeadReceipt | AuthorityRecordKind::AuthorityReadiness
        ) {
            return Err(failure(
                "sidecar signing is closed to typed lifecycle artifacts",
            ));
        }
        let parsed = parse_v3_artifact_for_parity(payload_bytes, kind.schema())?;
        verify_lifecycle_join(&self.roots, &self.hardening, kind, &parsed)?;
        ValidityWindow::from_payload(&parsed)?.assert_live(self.clock.as_ref())?;
        let secret = self
            .receiver_secret
            .as_ref()
            .ok_or_else(|| failure("sidecar lifecycle signing has no live receiver seed"))?;
        let (role, domain) = kind
            .signer()
            .expect("sidecar lifecycle kind has signer mapping");
        let envelope =
            secret.sign_envelope(payload_bytes, kind.schema(), kind.tag(), role, domain)?;
        ValidityWindow::from_payload(&parsed)?.assert_live(self.clock.as_ref())?;
        self.append_wrapped(kind, &envelope)
    }

    pub(in crate::aimock_v3_authority) fn verify_lifecycle_envelope(
        &self,
        kind: AuthorityRecordKind,
        envelope: &[u8],
    ) -> Result<Value, WireError> {
        let keys = trusted_lifecycle_keys(
            &self.roots,
            self.receiver_secret
                .as_ref()
                .map(ReceiverSecret::trusted_public)
                .as_ref(),
        );
        if let Some((role, domain)) = kind.signer() {
            verify_single_signer_envelope_against_trusted_keys(
                envelope,
                kind.schema(),
                kind.tag(),
                role,
                domain,
                &keys,
            )?;
        } else if let Some(domain) = kind.dual_domain() {
            verify_dual_signer_envelope_against_trusted_keys(
                envelope,
                kind.schema(),
                kind.tag(),
                domain,
                &keys,
            )?;
        } else {
            return Err(failure("unsigned lifecycle artifact is not accepted here"));
        }
        let envelope_value = parse_v3_artifact_for_parity(
            envelope,
            if kind.encoding() == "DualSignerEnvelope" {
                V3Schema::DualSignerEnvelope
            } else {
                V3Schema::SingleSignerEnvelope
            },
        )?;
        let payload = decode(&envelope_value, "payloadBase64", MAX_LIFECYCLE_BYTES)?;
        let payload = parse_v3_artifact_for_parity(&payload, kind.schema())?;
        if payload.get("notBefore").is_some() {
            ValidityWindow::from_payload(&payload)?.assert_live(self.clock.as_ref())?;
        }
        Ok(payload)
    }

    pub(in crate::aimock_v3_authority) fn append_wrapped(
        &mut self,
        kind: AuthorityRecordKind,
        encoded_payload: &[u8],
    ) -> Result<StoreAppendReceipt, WireError> {
        let prior = self.current_authority_receipt_value()?;
        let wrapper = json!({
            "schemaVersion": AUTHORITY_RECORD_SCHEMA,
            "recordKind": kind.wire_name(),
            "payloadEncoding": kind.encoding(),
            "payloadSchemaVersion": kind.schema().version(),
            "payloadTag": kind.tag(),
            "payloadBytesBase64": BASE64.encode(encoded_payload),
            "payloadByteLength": encoded_payload.len().to_string(),
            "payloadSha256": digest(encoded_payload),
            "priorAuthorityReceipt": prior,
        });
        let bytes = canonical(&wrapper);
        self.append_wrapped_record(kind, encoded_payload, &bytes)
    }

    pub(in crate::aimock_v3_authority) fn append_wrapped_record(
        &mut self,
        kind: AuthorityRecordKind,
        encoded_payload: &[u8],
        wrapper_bytes: &[u8],
    ) -> Result<StoreAppendReceipt, WireError> {
        self.assert_runtime_capabilities()?;
        let expected_phase = self.lifecycle.phase.get().transition(kind)?;
        let expected_prior = self.current_authority_receipt_value()?;
        let wrapper = parse_v3_artifact_for_parity(wrapper_bytes, V3Schema::AuthorityRecord)?;
        let wrapped_prior = field(&wrapper, "priorAuthorityReceipt")?;
        if wrapped_prior != &expected_prior {
            return Err(failure(
                "authority wrapper does not name its immediate prior receipt",
            ));
        }
        let receiver = self
            .receiver_secret
            .as_ref()
            .map(ReceiverSecret::trusted_public);
        let parsed_record = parse_authority_record(wrapper_bytes, &self.roots, receiver.as_ref())?;
        if parsed_record.kind != kind || parsed_record.encoded_payload != encoded_payload {
            return Err(failure(
                "authority wrapper inner payload differs from the append input",
            ));
        }
        if let Some(inner_prior) = parsed_record.inner.get("priorAuthorityReceipt")
            && inner_prior != wrapped_prior
        {
            return Err(failure(
                "lifecycle inner prior receipt disagrees with its authority wrapper",
            ));
        }
        let receipt = self.journals.append(
            AUTHORITY_JOURNAL_ID,
            wrapper_bytes,
            V3Schema::AuthorityRecord,
        )?;
        self.lifecycle.phase.set(expected_phase);
        match kind {
            AuthorityRecordKind::NoPriorEnrollment | AuthorityRecordKind::ReceiverSuperseded => {
                self.lifecycle.current_start = Some(kind);
                self.lifecycle.current_start_payload = Some(parsed_record.inner);
            }
            AuthorityRecordKind::ReceiverEnrollment => {
                self.lifecycle.leases.clear_activation();
                self.lifecycle.receiver_key = receiver;
                self.lifecycle.enrollment = Some((encoded_payload.to_vec(), receipt.clone()));
                self.lifecycle.store_replay = None;
                self.lifecycle.volume_acknowledgement = None;
                self.lifecycle.activation = None;
                self.lifecycle.freshness = None;
                self.lifecycle.recovery_seal = None;
                self.lifecycle.readiness = None;
                self.lifecycle.revocation = None;
                self.lifecycle.revoked = false;
            }
            AuthorityRecordKind::StoreReplayHeadReceipt => {
                self.lifecycle.store_replay = Some(VerifiedStoreReplayHeadReceipt {
                    envelope: encoded_payload.to_vec(),
                    payload: parsed_record.inner,
                    append_receipt: receipt.clone(),
                });
            }
            AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged => {
                self.lifecycle.volume_acknowledgement =
                    Some((encoded_payload.to_vec(), receipt.clone()));
            }
            AuthorityRecordKind::ProcessActivation => {
                self.lifecycle.leases.clear_activation();
                self.lifecycle.activation = Some((encoded_payload.to_vec(), receipt.clone()));
            }
            AuthorityRecordKind::FreshnessHead => {
                let parsed = self.verify_lifecycle_envelope(kind, encoded_payload)?;
                let validity = ValidityWindow::from_payload(&parsed)?;
                validity.assert_live(self.clock.as_ref())?;
                self.lifecycle.freshness =
                    Some((encoded_payload.to_vec(), receipt.clone(), validity));
            }
            // Currency is installed by lease admission only after this durable append returns.
            AuthorityRecordKind::FreshnessLeaseAdmitted => {}
            AuthorityRecordKind::SafePrefixRecoveryCompleted => {
                self.lifecycle.recovery_seal = Some(receipt.clone());
            }
            AuthorityRecordKind::AuthorityReadiness => {
                let envelope =
                    parse_v3_artifact_for_parity(encoded_payload, V3Schema::SingleSignerEnvelope)?;
                let readiness_bytes = decode(&envelope, "payloadBase64", MAX_LIFECYCLE_BYTES)?;
                let readiness =
                    parse_v3_artifact_for_parity(&readiness_bytes, V3Schema::AuthorityReadiness)?;
                let validity = ValidityWindow::from_payload(&readiness)?;
                validity.assert_live(self.clock.as_ref())?;
                self.lifecycle.readiness =
                    Some((encoded_payload.to_vec(), receipt.clone(), validity));
            }
            AuthorityRecordKind::Revocation => {
                self.lifecycle.leases.clear_pending();
                self.lifecycle.revoked = true;
                self.lifecycle.readiness = None;
                self.lifecycle.revocation = Some((
                    encoded_payload.to_vec(),
                    receipt.clone(),
                    parsed_record.inner,
                ));
            }
        }
        Ok(receipt)
    }

    pub(in crate::aimock_v3_authority) fn compile_and_append_recovery(
        &mut self,
    ) -> Result<(), WireError> {
        self.assert_runtime_capabilities()?;
        if self.lifecycle.phase.get() != LifecyclePhase::Fresh {
            return Err(failure(
                "recovery cannot begin before a current freshness head",
            ));
        }
        self.lifecycle
            .freshness
            .as_ref()
            .ok_or_else(|| failure("fresh lifecycle phase has no freshness evidence"))?
            .2
            .assert_live(self.clock.as_ref())?;
        if self.recovery.is_some() {
            return Err(failure("a recovery plan is already active"));
        }
        let anchor = self
            .lifecycle
            .store_replay
            .as_ref()
            .ok_or_else(|| failure("recovery compiler lacks verified Store replay evidence"))?
            .clone();
        let plan = recovery_compiler::compile_recovery_from_verified_store_replay(
            &anchor,
            &mut self.journals,
            &self.directories,
            &self.roots,
        )?;
        plan.assert_initial_cut(&self.journals, &self.lifecycle, &self.roots)?;
        self.recovery = Some(RecoveryExecution::append_plan(plan, &mut self.journals)?);
        Ok(())
    }

    pub(in crate::aimock_v3_authority) fn drive_recovery_to_readiness(
        mut self,
    ) -> Result<AuthorityReady, WireError> {
        let (
            expected_prerequisite_count,
            old_receiver_enrollment_digest,
            old_process_activation_digest,
        ) = match self.lifecycle.current_start {
            Some(AuthorityRecordKind::NoPriorEnrollment) => (7, Value::Null, Value::Null),
            Some(AuthorityRecordKind::ReceiverSuperseded) => {
                let start = self
                    .lifecycle
                    .current_start_payload
                    .as_ref()
                    .ok_or_else(|| failure("replacement recovery lacks supersession payload"))?;
                (
                    11,
                    field(start, "oldReceiverEnrollmentDigest")?.clone(),
                    field(start, "oldProcessActivationDigest")?.clone(),
                )
            }
            _ => {
                return Err(failure(
                    "recovery driver received no recognized genesis or replacement start",
                ));
            }
        };
        self.compile_and_append_recovery()?;

        let (plan_id, plan_receipt, elements, plan_value) = {
            let recovery = self
                .recovery
                .as_ref()
                .ok_or_else(|| failure("compiled recovery plan was not appended"))?;
            (
                text(&recovery.plan.value, "planId")?.to_owned(),
                recovery.plan_receipt.clone(),
                field(&recovery.plan.value, "orderedIntents")?
                    .as_array()
                    .ok_or_else(|| failure("compiled recovery intents are not an array"))?
                    .clone(),
                recovery.plan.value.clone(),
            )
        };
        if elements.len() != expected_prerequisite_count
            || elements
                .iter()
                .any(|element| text(element, "kind").ok() != Some("ReconcileAuthorityPrerequisite"))
        {
            return Err(failure(
                "current recovery produced an incomplete authority prerequisite plan",
            ));
        }
        for field_name in [
            "preRecoveryImmutableBundlesInventory",
            "preRecoveryIngressBodiesInventory",
            "preRecoveryHandlerClosuresInventory",
            "preRecoveryEpisodeBoundariesInventory",
        ] {
            if plan_value
                .get(field_name)
                .and_then(|value| value.get("itemCount"))
                .and_then(Value::as_str)
                != Some("0")
            {
                return Err(failure(
                    "current recovery inventory is not empty before recovery",
                ));
            }
        }

        for element in &elements {
            let operation = json!({
                "schemaVersion": "chaos.aimock-recovery-nested/v1",
                "tag": "ReconcileAuthorityPrerequisiteOperation",
                "kind": "ReconcileAuthorityPrerequisite",
                "targetIdentity": element["targetIdentity"],
                "intendedLegalDisposition": element["intendedLegalDisposition"],
                "effectClass": "VerifyOnly",
                "appendExpectation": null,
                "forbidSigning": true,
                "forbidKeyCreation": true,
                "forbidTokenCreation": true,
                "requiredFsyncPlan": [],
            });
            let intent = canonical(&json!({
                "schemaVersion": V3Schema::RepairIntent.version(),
                "planId": plan_id,
                "recoveryPlanReceipt": plan_receipt.to_embedded_value(),
                "repairId": element["repairId"],
                "kind": element["kind"],
                "targetIdentity": element["targetIdentity"],
                "expectedPriorReceipt": element["expectedPriorReceipt"],
                "plannedDependency": element["plannedDependency"],
                "resolvedDependency": null,
                "expectedHead": element["expectedHead"],
                "observedTargetBytesSha256": element["observedTargetBytesSha256"],
                "intendedLegalDisposition": element["intendedLegalDisposition"],
                "operationParameters": operation,
            }));
            let performed = self.execute_next_recovery_repair(&intent)?;
            let completion = canonical(&json!({
                "schemaVersion": V3Schema::RepairCompletion.version(),
                "planId": plan_id,
                "recoveryPlanReceipt": plan_receipt.to_embedded_value(),
                "repairId": element["repairId"],
                "repairIntentReceipt": performed.intent_receipt.to_embedded_value(),
                "result": {
                    "schemaVersion": "chaos.aimock-recovery-nested/v1",
                    "tag": "NoOp",
                    "priorTargetReceipt": element["expectedPriorReceipt"],
                    "priorTargetDigest": element["observedTargetBytesSha256"],
                    "priorTargetHead": element["expectedHead"],
                    "intendedDisposition": element["intendedLegalDisposition"],
                    "proofReason": "AlreadyAtExactDisposition",
                },
            }));
            self.append_recovery_completion(&completion, &performed)?;
        }

        for category in [
            "ImmutableBundles",
            "IngressBodies",
            "HandlerClosures",
            "EpisodeBoundaries",
        ] {
            let items = Value::Array(Vec::new());
            let source_journal_prefix_heads = json!({
                "schemaVersion": "chaos.aimock-recovery-nested/v1",
                "tag": "SourceJournalPrefixHeads",
                "authority": self.journals.replay(AUTHORITY_JOURNAL_ID)?
                    .latest_receipt()
                    .map(StoreAppendReceipt::to_embedded_value)
                    .unwrap_or(Value::Null),
                "episodes": self.journals.replay(EPISODE_JOURNAL_ID)?
                    .latest_receipt()
                    .map(StoreAppendReceipt::to_embedded_value)
                    .unwrap_or(Value::Null),
                "commands": self.journals.replay(COMMAND_JOURNAL_ID)?
                    .latest_receipt()
                    .map(StoreAppendReceipt::to_embedded_value)
                    .unwrap_or(Value::Null),
                "audit": self.journals.replay(AUDIT_JOURNAL_ID)?
                    .latest_receipt()
                    .map(StoreAppendReceipt::to_embedded_value)
                    .unwrap_or(Value::Null),
            });
            let inventory = canonical(&json!({
                "schemaVersion": V3Schema::RecoveryInventory.version(),
                "planId": plan_id,
                "recoveryPlanReceipt": plan_receipt.to_embedded_value(),
                "category": category,
                "items": items,
                "itemCount": "0",
                "totalByteLength": "0",
                "itemVectorDigest": domain_digest(
                    "cortexkit-chaos-aimock-recovery-inventory-items/v1",
                    &items,
                )?,
                "sourceJournalPrefixHeads": source_journal_prefix_heads,
            }));
            self.append_recovery_inventory(&inventory)?;
        }

        let journal_head = |journal_id: &str| -> Result<Value, WireError> {
            let receipt = self.journals.replay(journal_id)?.latest_receipt();
            let (device, inode) = self.journals.journal(journal_id)?.descriptor_identity();
            Ok(json!({
                "schemaVersion": "chaos.aimock-journal-head-binding/v1",
                "tag": "JournalHeadBinding",
                "journalId": journal_id,
                "fileIdentity": {"device": device, "inode": inode},
                "sequence": receipt.map_or("0", StoreAppendReceipt::sequence),
                "endOffset": receipt.map_or("0", StoreAppendReceipt::end_offset),
                "headDigest": receipt.map_or(ZERO_SHA256, StoreAppendReceipt::head_digest),
            }))
        };
        let (completion_entries, inventory_receipts) = {
            let recovery = self
                .recovery
                .as_ref()
                .ok_or_else(|| failure("current recovery execution disappeared"))?;
            let receipts = [
                "ImmutableBundles",
                "IngressBodies",
                "HandlerClosures",
                "EpisodeBoundaries",
            ]
            .into_iter()
            .map(|category| {
                recovery
                    .inventories
                    .get(category)
                    .map(|(receipt, _)| receipt.clone())
                    .ok_or_else(|| failure("current recovery inventory is missing"))
            })
            .collect::<Result<Vec<_>, _>>()?;
            (recovery.completion_entries.clone(), receipts)
        };
        let completion_vector = Value::Array(completion_entries.clone());
        let authority_prerequisite_vector = elements
            .iter()
            .map(|element| {
                json!({
                    "schemaVersion": "chaos.aimock-recovery-nested/v1",
                    "tag": "AuthorityPrerequisiteVectorEntry",
                    "prerequisite": element["targetIdentity"]["prerequisite"],
                    "authorityReceipt": element["targetIdentity"]["authorityPriorReceipt"],
                    "evidenceReceipt": null,
                    "disposition": "VerifiedExistingExact",
                })
            })
            .collect::<Vec<_>>();
        let enrollment_envelope = self
            .lifecycle
            .enrollment
            .as_ref()
            .ok_or_else(|| failure("current recovery seal lacks enrollment"))?
            .0
            .clone();
        let activation_envelope = self
            .lifecycle
            .activation
            .as_ref()
            .ok_or_else(|| failure("current recovery seal lacks activation"))?
            .0
            .clone();
        let freshness_receipt = self
            .lifecycle
            .freshness
            .as_ref()
            .ok_or_else(|| failure("current recovery seal lacks freshness"))?
            .1
            .clone();
        let final_audit_receipt = self
            .journals
            .replay(AUDIT_JOURNAL_ID)?
            .latest_receipt()
            .ok_or_else(|| failure("current recovery seal lacks audit head"))?
            .clone();
        let seal = canonical(&json!({
            "schemaVersion": V3Schema::SafePrefixRecoveryCompleted.version(),
            "tag": "SafePrefixRecoveryCompleted",
            "campaignId": self.roots.campaign_id(),
            "pvcUid": self.roots.pvc_uid(),
            "volumeHandle": self.roots.volume_handle(),
            "volumeGeneration": self.roots.volume_generation().to_string(),
            "volumeEnrollmentHeadDigest": self.roots.volume_enrollment_head_digest(),
            "oldReceiverEnrollmentDigest": old_receiver_enrollment_digest,
            "oldProcessActivationDigest": old_process_activation_digest,
            "newReceiverEnrollmentDigest": digest(&enrollment_envelope),
            "newProcessActivationDigest": digest(&activation_envelope),
            "priorAuthorityReceipt": freshness_receipt.to_embedded_value(),
            "finalEpisodesHead": journal_head(EPISODE_JOURNAL_ID)?,
            "finalCommandsHead": journal_head(COMMAND_JOURNAL_ID)?,
            "finalAuditReceipt": final_audit_receipt.to_embedded_value(),
            "recoveryPlanReceipt": plan_receipt.to_embedded_value(),
            "orderedRepairCompletionVectorDigest": domain_digest(
                "cortexkit-chaos-aimock-repair-completion-vector/v1",
                &completion_vector,
            )?,
            "orderedRepairCompletionCount": completion_entries.len().to_string(),
            "immutableBundlesInventoryReceipt": inventory_receipts[0].to_embedded_value(),
            "ingressBodiesInventoryReceipt": inventory_receipts[1].to_embedded_value(),
            "handlerClosuresInventoryReceipt": inventory_receipts[2].to_embedded_value(),
            "episodeBoundariesInventoryReceipt": inventory_receipts[3].to_embedded_value(),
            "authorityPrerequisiteVector": authority_prerequisite_vector,
            "terminalSummary": [],
            "handlerSummary": [],
            "episodeBoundarySummary": [],
            "pendingRepairCount": "0",
            "noPendingRepairs": true,
        }));
        let seal_receipt = self.append_recovery_seal(&seal)?;

        let (enrollment_envelope, enrollment_receipt) = self
            .lifecycle
            .enrollment
            .as_ref()
            .ok_or_else(|| failure("readiness lacks receiver enrollment"))?
            .clone();
        let enrollment_payload =
            signed_lifecycle_payload(&enrollment_envelope, V3Schema::ReceiverEnrollment)?;
        let (activation_envelope, activation_receipt) = self
            .lifecycle
            .activation
            .as_ref()
            .ok_or_else(|| failure("readiness lacks process activation"))?
            .clone();
        let (freshness_envelope, freshness_receipt, _) = self
            .lifecycle
            .freshness
            .as_ref()
            .ok_or_else(|| failure("readiness lacks freshness"))?
            .clone();
        let freshness_payload =
            signed_lifecycle_payload(&freshness_envelope, V3Schema::FreshnessHead)?;
        let volume_envelope = self
            .lifecycle
            .volume_acknowledgement
            .as_ref()
            .ok_or_else(|| failure("readiness lacks volume acknowledgement"))?
            .0
            .clone();
        let completed = self
            .journals
            .complete_descriptor_replay()
            .map_err(|rejection| {
                failure(format!(
                    "readiness descriptor replay rejected: {rejection:?}"
                ))
            })?;
        let inventory_roots = store_replay_inventory_roots(
            &completed,
            &self.journals,
            &self.directories,
            &self.roots,
        )?;
        let head_vector =
            completed_lifecycle_head_vector(&completed, &self.journals, &inventory_roots)?;
        let canonical_volume_envelope = json!({
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": "CanonicalBytes",
            "bytesBase64": BASE64.encode(&volume_envelope),
            "byteLength": volume_envelope.len().to_string(),
            "sha256": digest(&volume_envelope),
        });
        let mut readiness = json!({
            "schemaVersion": V3Schema::AuthorityReadiness.version(),
            "tag": "AuthorityReadiness",
            "campaignId": self.roots.campaign_id(),
            "scenarioId": self.roots.scenario_id(),
            "universe": self.roots.universe(),
            "activeMarkerDigest": self.roots.active_marker_digest(),
            "admissionHeadDigest": self.roots.admission_head_digest(),
            "receiverRole": field(&enrollment_payload, "receiverRole")?.clone(),
            "receiverId": field(&enrollment_payload, "receiverId")?.clone(),
            "receiverIncarnation": field(&enrollment_payload, "receiverIncarnation")?.clone(),
            "enrollmentId": field(&enrollment_payload, "enrollmentId")?.clone(),
            "receiverKeyId": field(&enrollment_payload, "receiverKeyId")?.clone(),
            "receiverSpkiSha256": field(&enrollment_payload, "receiverSpkiSha256")?.clone(),
            "receiverEnrollmentDigest": digest(&enrollment_envelope),
            "receiverEnrollmentReceipt": enrollment_receipt.to_embedded_value(),
            "processActivationDigest": digest(&activation_envelope),
            "processActivationReceipt": activation_receipt.to_embedded_value(),
            "currentFreshnessHeadDigest": digest(&freshness_envelope),
            "currentFreshnessHeadReceipt": freshness_receipt.to_embedded_value(),
            "eadAdmission": field(&freshness_payload, "eadAdmission")?.clone(),
            "pvcUid": self.roots.pvc_uid(),
            "volumeHandle": self.roots.volume_handle(),
            "volumeGeneration": self.roots.volume_generation().to_string(),
            "volumeEnrollmentHeadDigest": self.roots.volume_enrollment_head_digest(),
            "rootGeneration": field(&freshness_payload, "rootGeneration")?.clone(),
            "storageGeneration": field(&freshness_payload, "storageGeneration")?.clone(),
            "signedVolumeHeadEnvelopeBytes": canonical_volume_envelope,
            "signedVolumeHeadEnvelopeSha256": digest(&volume_envelope),
            "recoverySealReceipt": seal_receipt.to_embedded_value(),
            "priorAuthorityReceipt": seal_receipt.to_embedded_value(),
            "ready": true,
            "bootId": field(&freshness_payload, "bootId")?.clone(),
            "notBefore": field(&freshness_payload, "notBefore")?.clone(),
            "expiresAt": field(&freshness_payload, "expiresAt")?.clone(),
        });
        readiness
            .as_object_mut()
            .expect("readiness payload is an object")
            .extend(
                head_vector
                    .as_object()
                    .expect("lifecycle head vector is an object")
                    .clone(),
            );
        self.finish_readiness(&canonical(&readiness))
    }

    pub(in crate::aimock_v3_authority) fn execute_next_recovery_repair(
        &mut self,
        intent_bytes: &[u8],
    ) -> Result<PerformedRepair, WireError> {
        self.assert_runtime_capabilities()?;
        self.lifecycle
            .freshness
            .as_ref()
            .ok_or_else(|| failure("recovery intent lacks current freshness"))?
            .2
            .assert_live(self.clock.as_ref())?;
        let activation_digest = digest(
            &self
                .lifecycle
                .activation
                .as_ref()
                .ok_or_else(|| failure("repair intent lacks process activation"))?
                .0,
        );
        self.recovery
            .as_mut()
            .ok_or_else(|| failure("repair intent has no active recovery plan"))?
            .execute_intent(
                intent_bytes,
                &mut self.journals,
                &self.directories,
                &activation_digest,
                &self.lifecycle,
                &self.roots,
            )
    }

    pub(in crate::aimock_v3_authority) fn append_recovery_completion(
        &mut self,
        bytes: &[u8],
        performed: &PerformedRepair,
    ) -> Result<StoreAppendReceipt, WireError> {
        self.assert_runtime_capabilities()?;
        self.lifecycle
            .freshness
            .as_ref()
            .ok_or_else(|| failure("recovery completion lacks current freshness"))?
            .2
            .assert_live(self.clock.as_ref())?;
        self.recovery
            .as_mut()
            .ok_or_else(|| failure("repair completion has no active recovery plan"))?
            .append_completion(bytes, performed, &mut self.journals)
    }

    pub(in crate::aimock_v3_authority) fn append_recovery_inventory(
        &mut self,
        bytes: &[u8],
    ) -> Result<StoreAppendReceipt, WireError> {
        self.assert_runtime_capabilities()?;
        self.lifecycle
            .freshness
            .as_ref()
            .ok_or_else(|| failure("recovery inventory lacks current freshness"))?
            .2
            .assert_live(self.clock.as_ref())?;
        self.recovery
            .as_mut()
            .ok_or_else(|| failure("recovery inventory has no active recovery plan"))?
            .append_inventory(bytes, &mut self.journals, &self.directories)
    }

    pub(in crate::aimock_v3_authority) fn append_recovery_seal(
        &mut self,
        bytes: &[u8],
    ) -> Result<StoreAppendReceipt, WireError> {
        self.assert_runtime_capabilities()?;
        let recovery = self
            .recovery
            .as_ref()
            .ok_or_else(|| failure("recovery seal has no active recovery plan"))?;
        if !recovery.is_complete() {
            return Err(failure("recovery seal precedes completion or inventory"));
        }
        let seal = parse_v3_artifact_for_parity(bytes, V3Schema::SafePrefixRecoveryCompleted)?;
        let prior = self
            .journals
            .replay(AUTHORITY_JOURNAL_ID)?
            .latest_receipt()
            .ok_or_else(|| failure("recovery seal lacks prior authority receipt"))?;
        let final_audit = self
            .journals
            .replay(AUDIT_JOURNAL_ID)?
            .latest_receipt()
            .ok_or_else(|| failure("recovery seal lacks final audit receipt"))?;
        if field(&seal, "priorAuthorityReceipt")? != &prior.to_embedded_value()
            || field(&seal, "finalAuditReceipt")? != &final_audit.to_embedded_value()
            || field(&seal, "recoveryPlanReceipt")? != &recovery.plan_receipt.to_embedded_value()
            || text(&seal, "pendingRepairCount")? != "0"
            || field(&seal, "noPendingRepairs")? != &Value::Bool(true)
            || text(&seal, "campaignId")? != self.roots.campaign_id()
            || text(&seal, "pvcUid")? != self.roots.pvc_uid()
            || text(&seal, "volumeHandle")? != self.roots.volume_handle()
            || canonical_decimal(text(&seal, "volumeGeneration")?, "volumeGeneration")?
                != self.roots.volume_generation()
            || text(&seal, "volumeEnrollmentHeadDigest")?
                != self.roots.volume_enrollment_head_digest()
        {
            return Err(failure(
                "recovery seal does not bind the completed safe prefix",
            ));
        }
        verify_journal_head_binding(
            field(&seal, "finalEpisodesHead")?,
            EPISODE_JOURNAL_ID,
            self.journals.replay(EPISODE_JOURNAL_ID)?.latest_receipt(),
        )?;
        verify_journal_head_binding(
            field(&seal, "finalCommandsHead")?,
            COMMAND_JOURNAL_ID,
            self.journals.replay(COMMAND_JOURNAL_ID)?.latest_receipt(),
        )?;
        let enrollment = self
            .lifecycle
            .enrollment
            .as_ref()
            .ok_or_else(|| failure("recovery seal lacks current enrollment"))?;
        let activation = self
            .lifecycle
            .activation
            .as_ref()
            .ok_or_else(|| failure("recovery seal lacks current activation"))?;
        let freshness = self
            .lifecycle
            .freshness
            .as_ref()
            .ok_or_else(|| failure("recovery seal lacks current freshness"))?;
        freshness.2.assert_live(self.clock.as_ref())?;
        if text(&seal, "newReceiverEnrollmentDigest")? != digest(&enrollment.0)
            || text(&seal, "newProcessActivationDigest")? != digest(&activation.0)
        {
            return Err(failure("recovery seal activation/enrollment digest drift"));
        }
        let start_payload = self
            .lifecycle
            .current_start_payload
            .as_ref()
            .ok_or_else(|| failure("recovery seal lacks lifecycle start payload"))?;
        match self.lifecycle.current_start {
            Some(AuthorityRecordKind::NoPriorEnrollment) => {
                if !field(&seal, "oldReceiverEnrollmentDigest")?.is_null()
                    || !field(&seal, "oldProcessActivationDigest")?.is_null()
                {
                    return Err(failure(
                        "genesis recovery seal invents old authority digests",
                    ));
                }
            }
            Some(AuthorityRecordKind::ReceiverSuperseded) => {
                if field(&seal, "oldReceiverEnrollmentDigest")?
                    != field(start_payload, "oldReceiverEnrollmentDigest")?
                    || field(&seal, "oldProcessActivationDigest")?
                        != field(start_payload, "oldProcessActivationDigest")?
                {
                    return Err(failure(
                        "replacement recovery seal old authority digest drift",
                    ));
                }
            }
            _ => return Err(failure("recovery seal lifecycle start kind is invalid")),
        }
        let completion_vector = Value::Array(recovery.completion_entries.clone());
        if canonical_decimal(
            text(&seal, "orderedRepairCompletionCount")?,
            "orderedRepairCompletionCount",
        )? != recovery.completion_entries.len() as u64
            || recovery.completion_entries.len() != recovery.plan.repairs.len()
            || text(&seal, "orderedRepairCompletionVectorDigest")?
                != domain_digest(
                    "cortexkit-chaos-aimock-repair-completion-vector/v1",
                    &completion_vector,
                )?
        {
            return Err(failure("recovery seal ordered completion vector drift"));
        }
        for (category, field_name) in [
            ("ImmutableBundles", "immutableBundlesInventoryReceipt"),
            ("IngressBodies", "ingressBodiesInventoryReceipt"),
            ("HandlerClosures", "handlerClosuresInventoryReceipt"),
            ("EpisodeBoundaries", "episodeBoundariesInventoryReceipt"),
        ] {
            if field(&seal, field_name)?
                != &recovery
                    .inventories
                    .get(category)
                    .ok_or_else(|| failure("recovery seal omits an inventory category"))?
                    .0
                    .to_embedded_value()
            {
                return Err(failure("recovery seal inventory receipt drift"));
            }
        }
        verify_seal_prerequisites(
            field(&seal, "authorityPrerequisiteVector")?,
            recovery,
            self.lifecycle.current_start,
            &self.journals,
            &self.lifecycle,
            &self.roots,
        )?;
        verify_seal_summaries(&seal, recovery, &self.journals)?;
        self.append_wrapped(AuthorityRecordKind::SafePrefixRecoveryCompleted, bytes)
    }

    pub(in crate::aimock_v3_authority) fn finish_readiness(
        mut self,
        payload: &[u8],
    ) -> Result<AuthorityReady, WireError> {
        self.receiver_lock.assert_identity_and_locks_held()?;
        self.directories.assert_live()?;
        if self.lifecycle.phase.get() != LifecyclePhase::RecoverySealed {
            return Err(failure(
                "AuthorityReady cannot exist before the recovery seal",
            ));
        }
        let readiness = parse_v3_artifact_for_parity(payload, V3Schema::AuthorityReadiness)?;
        let validity = ValidityWindow::from_payload(&readiness)?;
        validity.assert_live(self.clock.as_ref())?;
        let seal = self
            .lifecycle
            .recovery_seal
            .as_ref()
            .ok_or_else(|| failure("readiness has no observed recovery seal"))?;
        let enrollment = self
            .lifecycle
            .enrollment
            .as_ref()
            .ok_or_else(|| failure("readiness has no receiver enrollment"))?;
        let activation = self
            .lifecycle
            .activation
            .as_ref()
            .ok_or_else(|| failure("readiness has no process activation"))?;
        let volume_acknowledgement = self
            .lifecycle
            .volume_acknowledgement
            .as_ref()
            .ok_or_else(|| failure("readiness has no volume acknowledgement"))?;
        let freshness = self
            .lifecycle
            .freshness
            .as_ref()
            .ok_or_else(|| failure("readiness has no freshness head"))?;
        let freshness_envelope =
            parse_v3_artifact_for_parity(&freshness.0, V3Schema::SingleSignerEnvelope)?;
        let freshness_payload = decode(&freshness_envelope, "payloadBase64", MAX_LIFECYCLE_BYTES)?;
        let freshness_payload =
            parse_v3_artifact_for_parity(&freshness_payload, V3Schema::FreshnessHead)?;
        if field(&readiness, "recoverySealReceipt")? != &seal.to_embedded_value()
            || field(&readiness, "priorAuthorityReceipt")? != &seal.to_embedded_value()
            || text(&readiness, "receiverEnrollmentDigest")? != digest(&enrollment.0)
            || field(&readiness, "receiverEnrollmentReceipt")? != &enrollment.1.to_embedded_value()
            || text(&readiness, "processActivationDigest")? != digest(&activation.0)
            || field(&readiness, "processActivationReceipt")? != &activation.1.to_embedded_value()
            || text(&readiness, "currentFreshnessHeadDigest")? != digest(&freshness.0)
            || field(&readiness, "currentFreshnessHeadReceipt")? != &freshness.1.to_embedded_value()
            || field(&readiness, "eadAdmission")? != field(&freshness_payload, "eadAdmission")?
            || text(&readiness, "admissionHeadDigest")? != self.roots.admission_head_digest()
            || text(&readiness, "volumeEnrollmentHeadDigest")?
                != self.roots.volume_enrollment_head_digest()
            || canonical_bytes(field(&readiness, "signedVolumeHeadEnvelopeBytes")?)?
                != volume_acknowledgement.0
            || text(&readiness, "signedVolumeHeadEnvelopeSha256")?
                != digest(&volume_acknowledgement.0)
        {
            return Err(failure("readiness does not bind the current lifecycle cut"));
        }
        verify_lifecycle_head_vector(&readiness, &self.journals)?;
        let receiver_enrollment_digest = digest(&enrollment.0);
        let process_activation_digest = digest(&activation.0);
        let freshness_head_digest = digest(&freshness.0);
        let receipt = self
            .append_sidecar_lifecycle_payload(AuthorityRecordKind::AuthorityReadiness, payload)?;
        // The persisted Ready phase permits the pending append, but is still unready to probes.
        // Publish AuthorityReady only after the complete readiness transaction is revalidated.
        let _ = self.admit_pending_lease()?;
        let secret = self
            .receiver_secret
            .take()
            .ok_or_else(|| failure("readiness has no live receiver seed"))?;
        let admission_head_digest = self.roots.admission_head_digest().to_owned();
        let volume_enrollment_head_digest = self.roots.volume_enrollment_head_digest().to_owned();
        let context = AuthorityContext {
            receiver_secret: secret,
            roots: self.roots,
            hardening: self.hardening,
            store_root: self.store_root,
            receiver_lock: self.receiver_lock,
            directories: self.directories,
            journals: self.journals,
            lifecycle: self.lifecycle,
            clock: self.clock,
            receiver_enrollment_digest,
            process_activation_digest,
            freshness_head_digest,
            admission_head_digest,
            volume_enrollment_head_digest,
            readiness_receipt: receipt,
            validity,
            revoked: false,
        };
        context.assert_current_before_authority_ready()?;
        context.lifecycle.phase.set(LifecyclePhase::AuthorityReady);
        Ok(AuthorityReady { context })
    }

    pub(in crate::aimock_v3_authority) fn current_authority_receipt_value(
        &self,
    ) -> Result<Value, WireError> {
        Ok(self
            .journals
            .replay(AUTHORITY_JOURNAL_ID)?
            .latest_receipt()
            .map(StoreAppendReceipt::to_embedded_value)
            .unwrap_or(Value::Null))
    }
}

pub(in crate::aimock_v3_authority) fn lifecycle_record_admission_rejection(
    error: WireError,
) -> RunnerLifecycleAdmissionRejection {
    let detail = error.to_string();
    let code = if detail == VOLUME_ENVELOPE_PAYLOAD_DIGEST_MISMATCH {
        RunnerLifecycleAdmissionRejectionCode::EmbeddedVolumeEnvelopeMalformed
    } else if detail == VOLUME_PAYLOAD_ANCHOR_MISMATCH {
        RunnerLifecycleAdmissionRejectionCode::VolumePayloadAnchorMismatchQuarantined
    } else if detail == SUPERSESSION_EAD_ANCHOR_MISMATCH {
        RunnerLifecycleAdmissionRejectionCode::SupersessionEadAnchorMismatch
    } else if detail == SUPERSESSION_EAD_DECISION_MISMATCH {
        RunnerLifecycleAdmissionRejectionCode::SupersessionEadDecisionMismatch
    } else {
        RunnerLifecycleAdmissionRejectionCode::LifecycleRecordRejected
    };
    runner_lifecycle_rejection(code, detail)
}

pub(in crate::aimock_v3_authority) fn admit_runner_lifecycle_event(
    channel: &mut crate::aimock_v3_transport::PostBootstrapRunnerChannel,
    adapter: &mut AuthorityLifecycleAdapter,
    expected_sequence: &mut u64,
    event: RunnerLifecycleEvent,
) -> Result<(), RunnerLifecycleAdmissionRejection> {
    match event.kind {
        RunnerLifecycleEventKind::GenesisNoPriorEnrollment => {
            adapter
                .append_host_lifecycle_envelope(
                    AuthorityRecordKind::NoPriorEnrollment,
                    &event.payload_bytes,
                )
                .map_err(lifecycle_record_admission_rejection)?;
            adapter
                .emit_receiver_key_publication(channel)
                .map_err(|error| {
                    runner_lifecycle_rejection(
                        RunnerLifecycleAdmissionRejectionCode::ReceiverKeyPublicationRejected,
                        format!("{:?}: {}", error.code, error.detail),
                    )
                })?;
        }
        RunnerLifecycleEventKind::ReceiverSupersession => {
            // Supersession is admitted before replacement enrollment so the recovery compiler can
            // later bind its prerequisite vector to the exact durable start record.
            adapter
                .append_host_lifecycle_envelope(
                    AuthorityRecordKind::ReceiverSuperseded,
                    &event.payload_bytes,
                )
                .map_err(lifecycle_record_admission_rejection)?;
            adapter
                .emit_receiver_key_publication(channel)
                .map_err(|error| {
                    runner_lifecycle_rejection(
                        RunnerLifecycleAdmissionRejectionCode::ReceiverKeyPublicationRejected,
                        format!("{:?}: {}", error.code, error.detail),
                    )
                })?;
        }
        RunnerLifecycleEventKind::ReceiverEnrollment => {
            adapter
                .append_host_lifecycle_envelope(
                    AuthorityRecordKind::ReceiverEnrollment,
                    &event.payload_bytes,
                )
                .map_err(lifecycle_record_admission_rejection)?;
            adapter
                .mint_store_replay_head_receipt()
                .map_err(lifecycle_record_admission_rejection)?;
        }
        RunnerLifecycleEventKind::VolumeEnrollmentHead => {
            adapter.admit_volume_enrollment_head(&event.payload_bytes)?;
        }
        RunnerLifecycleEventKind::ProcessActivation => {
            adapter.admit_process_activation(&event.payload_bytes)?;
        }
        RunnerLifecycleEventKind::FreshnessHead => {
            adapter.admit_freshness_head(&event.payload_bytes)?;
        }
        RunnerLifecycleEventKind::FreshnessLeaseDelivery => {
            if let Err(rejection) =
                adapter.admit_freshness_lease(&event.payload_bytes, *expected_sequence)
            {
                if rejection.code
                    == RunnerLifecycleAdmissionRejectionCode::FreshnessLeasePhaseDeferred
                {
                    *expected_sequence = expected_sequence.checked_add(1).ok_or_else(|| {
                        runner_lifecycle_rejection(
                            RunnerLifecycleAdmissionRejectionCode::SequenceMismatch,
                            "runner event sequence overflowed u64",
                        )
                    })?;
                }
                return Err(rejection);
            }
        }
        RunnerLifecycleEventKind::Revocation => {
            adapter
                .append_host_lifecycle_envelope(
                    AuthorityRecordKind::Revocation,
                    &event.payload_bytes,
                )
                .map_err(lifecycle_record_admission_rejection)?;
        }
        RunnerLifecycleEventKind::ClientDeathAttested
        | RunnerLifecycleEventKind::ClientReplacementEligibility => {
            adapter.precheck_event_freshness_lease(event.kind, &event.payload_bytes)?;
            // Lease membership is necessary but not sufficient: full death/replacement admission
            // still requires live episode state, which the operational ingress has not built yet.
            return Err(runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::OperationalEventUnavailable,
                "runner operation event requires an activated authority",
            ));
        }
    }
    *expected_sequence = expected_sequence.checked_add(1).ok_or_else(|| {
        runner_lifecycle_rejection(
            RunnerLifecycleAdmissionRejectionCode::SequenceMismatch,
            "runner event sequence overflowed u64",
        )
    })?;
    Ok(())
}

pub(in crate::aimock_v3_authority) fn admit_one_runner_lifecycle_event(
    channel: &mut crate::aimock_v3_transport::PostBootstrapRunnerChannel,
    adapter: &mut AuthorityLifecycleAdapter,
    expected_sequence: &mut u64,
) -> Result<(), RunnerLifecycleAdmissionRejection> {
    let frame = channel.receive_frame().map_err(|error| {
        runner_lifecycle_rejection(
            RunnerLifecycleAdmissionRejectionCode::TransportFailure,
            error.to_string(),
        )
    })?;
    let event = parse_runner_lifecycle_event(&frame, *expected_sequence)?;
    admit_runner_lifecycle_event(channel, adapter, expected_sequence, event)
}
