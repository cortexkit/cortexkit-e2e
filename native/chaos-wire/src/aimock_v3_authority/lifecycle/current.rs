use super::super::*;

pub(in crate::aimock_v3_authority) fn controller_signature_rejection(
    code: ControllerSignatureRejectionCode,
    detail: impl ToString,
) -> ControllerSignatureRejection {
    ControllerSignatureRejection {
        code,
        detail: detail.to_string(),
    }
}

impl AuthorityContext {
    /// Verifies canonical envelope bytes, current controller key identity and signature only.
    /// AcceptControlCommand dispatch is not built, so this method is not called on live commands.
    /// Revalidating this context does not prove the signed action declares the same authority cut.
    /// The action's scope/enrollment/activation and signingFreshnessLeaseDigest still need live joins.
    /// Lease evidence is retained; phaseAdmissionSha256 has no independently verified live source.
    /// signingAdmissionHeadDigest must join the retained admissionHeadDigest checksum.
    /// Only a future action-to-authority verifier may authorize effects after these joins pass.
    pub(in crate::aimock_v3_authority) fn controller_signed_action_identity(
        &self,
        bytes: &[u8],
    ) -> Result<ControllerSignedActionIdentity, ControllerSignatureRejection> {
        self.assert_current().map_err(|error| {
            controller_signature_rejection(
                ControllerSignatureRejectionCode::ContextNotCurrent,
                error.0,
            )
        })?;
        let envelope = parse_v3_artifact_for_parity(bytes, V3Schema::SignedControlEnvelope)
            .map_err(|error| {
                controller_signature_rejection(
                    ControllerSignatureRejectionCode::EnvelopeSchema,
                    error.0,
                )
            })?;
        if envelope["payloadType"] != "action-identity" {
            return Err(controller_signature_rejection(
                ControllerSignatureRejectionCode::PayloadType,
                &envelope["payloadType"],
            ));
        }
        if envelope["signerRole"] != "controller" {
            return Err(controller_signature_rejection(
                ControllerSignatureRejectionCode::SignerRole,
                &envelope["signerRole"],
            ));
        }
        let payload_base64 = envelope["payloadBase64"]
            .as_str()
            .expect("closed schema string");
        let payload = BASE64.decode(payload_base64).map_err(|error| {
            controller_signature_rejection(ControllerSignatureRejectionCode::PayloadEncoding, error)
        })?;
        // The envelope parser recursively enforces the payload's dedicated catalog cap class.
        let payload_sha256 = digest(&payload);
        if envelope["payloadSha256"] != payload_sha256 {
            return Err(controller_signature_rejection(
                ControllerSignatureRejectionCode::PayloadDigest,
                "payload digest mismatch",
            ));
        }
        let controller = self.roots.current_controller();
        if envelope["signerKeyId"] != controller.key_id {
            return Err(controller_signature_rejection(
                ControllerSignatureRejectionCode::ControllerKeyId,
                "signer is not the current controller",
            ));
        }
        if envelope["signerSpkiSha256"] != controller.spki_sha256 {
            return Err(controller_signature_rejection(
                ControllerSignatureRejectionCode::ControllerSpki,
                "signer SPKI is not the current controller",
            ));
        }
        let signature_bytes = BASE64
            .decode(
                envelope["signatureBase64"]
                    .as_str()
                    .expect("closed schema string"),
            )
            .map_err(|error| {
                controller_signature_rejection(
                    ControllerSignatureRejectionCode::SignatureEncoding,
                    error,
                )
            })?;
        let signature = Signature::from_slice(&signature_bytes).map_err(|error| {
            controller_signature_rejection(
                ControllerSignatureRejectionCode::SignatureEncoding,
                error,
            )
        })?;
        let preimage = signed_control_preimage_v3(&envelope, &payload)
            .expect("closed envelope fields fit the v3 preimage");
        // This key comes from the verified roster's Ed25519 controller root, not subject enrollment.
        let public: [u8; 32] = controller.spki_der[SPKI_PREFIX.len()..]
            .try_into()
            .expect("verified controller Ed25519 SPKI width");
        let key = VerifyingKey::from_bytes(&public).expect("verified controller Ed25519 key");
        key.verify_strict(&preimage, &signature).map_err(|error| {
            controller_signature_rejection(ControllerSignatureRejectionCode::Signature, error)
        })?;
        let action_identity = parse_v3_artifact_for_parity(&payload, V3Schema::ActionIdentity)
            .map_err(|error| {
                controller_signature_rejection(
                    ControllerSignatureRejectionCode::ActionSchema,
                    error.0,
                )
            })?;
        Ok(ControllerSignedActionIdentity {
            action_identity,
            envelope_sha256: digest(bytes),
            payload_sha256,
            controller_key_id: controller.key_id.clone(),
            controller_spki_sha256: controller.spki_sha256.clone(),
            controller_spki_der: controller.spki_der.clone(),
        })
    }

    pub(in crate::aimock_v3_authority) fn assert_current(&self) -> Result<(), WireError> {
        self.assert_current_at_phase(LifecyclePhase::AuthorityReady)
    }

    pub(in crate::aimock_v3_authority) fn assert_current_before_authority_ready(
        &self,
    ) -> Result<(), WireError> {
        self.assert_current_at_phase(LifecyclePhase::Ready)
    }

    pub(in crate::aimock_v3_authority) fn assert_current_at_phase(
        &self,
        expected_phase: LifecyclePhase,
    ) -> Result<(), WireError> {
        self.store_root.assert_live()?;
        self.receiver_lock.assert_identity_and_locks_held()?;
        verify_hardening_capability_evidence(
            &self.hardening,
            &self.store_root,
            &self.receiver_lock,
        )?;
        self.directories.assert_live()?;
        self.journals.assert_live()?;
        self.validity.assert_live(self.clock.as_ref())?;
        let (readiness_bytes, readiness_receipt, readiness_validity) = self
            .lifecycle
            .readiness
            .as_ref()
            .ok_or_else(|| failure("authority context has no retained readiness cut"))?;
        readiness_validity.assert_live(self.clock.as_ref())?;
        if self.revoked || self.lifecycle.revoked || self.lifecycle.phase.get() != expected_phase {
            return Err(failure(
                "authority context is not at the live readiness phase",
            ));
        }
        let authority_replay = self.journals.replay(AUTHORITY_JOURNAL_ID)?;
        let readiness_position = authority_replay.frames.iter().position(|frame| {
            frame.receipt == self.readiness_receipt
                && frame.schema == V3Schema::AuthorityRecord
                && frame.value["recordKind"] == "AuthorityReadiness"
                && frame.value["payloadBytesBase64"] == BASE64.encode(readiness_bytes)
        });
        // Readiness remains the admission boundary when renewals extend the journal.
        // Only freshness heads and admitted leases may follow it without changing that cut.
        if readiness_receipt != &self.readiness_receipt
            || readiness_position.is_none_or(|position| {
                authority_replay.frames[position + 1..].iter().any(|frame| {
                    frame.schema != V3Schema::AuthorityRecord
                        || !matches!(
                            frame.value["recordKind"].as_str(),
                            Some("FreshnessHead" | "FreshnessLeaseAdmitted")
                        )
                })
            })
        {
            return Err(failure(
                "authority readiness receipt is not the live authority head",
            ));
        }
        let readiness_envelope =
            parse_v3_artifact_for_parity(readiness_bytes, V3Schema::SingleSignerEnvelope)?;
        let readiness_payload = decode(&readiness_envelope, "payloadBase64", MAX_LIFECYCLE_BYTES)?;
        let readiness =
            parse_v3_artifact_for_parity(&readiness_payload, V3Schema::AuthorityReadiness)?;
        let enrollment = self
            .lifecycle
            .enrollment
            .as_ref()
            .ok_or_else(|| failure("authority context lost receiver enrollment"))?;
        let activation = self
            .lifecycle
            .activation
            .as_ref()
            .ok_or_else(|| failure("authority context lost process activation"))?;
        let freshness = self
            .lifecycle
            .freshness
            .as_ref()
            .ok_or_else(|| failure("authority context lost current freshness"))?;
        freshness.2.assert_live(self.clock.as_ref())?;
        let retained_public = self.receiver_secret.trusted_public();
        let lifecycle_public = self
            .lifecycle
            .receiver_key
            .as_ref()
            .ok_or_else(|| failure("authority context lost receiver public key"))?;
        if retained_public.key_id != lifecycle_public.key_id
            || retained_public.spki_sha256 != lifecycle_public.spki_sha256
            || retained_public.algorithm != lifecycle_public.algorithm
            || retained_public.spki_der != lifecycle_public.spki_der
            || digest(&enrollment.0) != self.receiver_enrollment_digest
            || digest(&activation.0) != self.process_activation_digest
            || digest(&freshness.0) != self.freshness_head_digest
            || self.roots.admission_head_digest() != self.admission_head_digest
            || self.roots.volume_enrollment_head_digest() != self.volume_enrollment_head_digest
            || text(&readiness, "receiverEnrollmentDigest")? != self.receiver_enrollment_digest
            || text(&readiness, "processActivationDigest")? != self.process_activation_digest
            || text(&readiness, "currentFreshnessHeadDigest")? != self.freshness_head_digest
            || text(&readiness, "admissionHeadDigest")? != self.admission_head_digest
            || text(&readiness, "volumeEnrollmentHeadDigest")? != self.volume_enrollment_head_digest
            || field(&readiness, "receiverEnrollmentReceipt")? != &enrollment.1.to_embedded_value()
            || field(&readiness, "processActivationReceipt")? != &activation.1.to_embedded_value()
            || field(&readiness, "currentFreshnessHeadReceipt")? != &freshness.1.to_embedded_value()
        {
            return Err(failure("authority context retained lifecycle cut drift"));
        }
        let seal = self
            .lifecycle
            .recovery_seal
            .as_ref()
            .ok_or_else(|| failure("authority context lost recovery seal"))?;
        if field(&readiness, "recoverySealReceipt")? != &seal.to_embedded_value()
            || field(&readiness, "priorAuthorityReceipt")? != &seal.to_embedded_value()
        {
            return Err(failure("authority context readiness/seal cut drift"));
        }
        for (axis, journal_id) in [
            ("episodes", EPISODE_JOURNAL_ID),
            ("commands", COMMAND_JOURNAL_ID),
            ("audit", AUDIT_JOURNAL_ID),
        ] {
            let receipt = self.journals.replay(journal_id)?.latest_receipt();
            let supplied = field(&readiness, &format!("{axis}Receipt"))?;
            if !(matches!(receipt, Some(value) if supplied == &value.to_embedded_value())
                || receipt.is_none() && supplied.is_null())
            {
                return Err(failure("authority context readiness journal receipt drift"));
            }
            verify_journal_head_binding(
                field(&readiness, &format!("{axis}Head"))?,
                journal_id,
                receipt,
            )?;
        }
        verify_journal_head_binding(
            field(&readiness, "authorityHead")?,
            AUTHORITY_JOURNAL_ID,
            Some(seal),
        )?;
        if field(&readiness, "authorityReceipt")? != &seal.to_embedded_value() {
            return Err(failure(
                "authority context readiness authority predecessor drift",
            ));
        }
        Ok(())
    }

    pub(in crate::aimock_v3_authority) fn authority_cut(
        &self,
    ) -> Result<AuthorityUse<'_>, WireError> {
        self.assert_current()?;
        Ok(AuthorityUse { context: self })
    }
}

impl AuthorityUse<'_> {
    pub(in crate::aimock_v3_authority) fn receiver_enrollment_digest(&self) -> &str {
        &self.context.receiver_enrollment_digest
    }

    pub(in crate::aimock_v3_authority) fn process_activation_digest(&self) -> &str {
        &self.context.process_activation_digest
    }

    pub(in crate::aimock_v3_authority) fn freshness_head_digest(&self) -> &str {
        &self.context.freshness_head_digest
    }

    pub(in crate::aimock_v3_authority) fn admission_head_digest(&self) -> &str {
        &self.context.admission_head_digest
    }

    pub(in crate::aimock_v3_authority) fn volume_enrollment_head_digest(&self) -> &str {
        &self.context.volume_enrollment_head_digest
    }

    pub(in crate::aimock_v3_authority) fn readiness_receipt(&self) -> &StoreAppendReceipt {
        &self.context.readiness_receipt
    }
}

impl AuthorityReady {
    pub(in crate::aimock_v3_authority) fn use_authority(
        &self,
    ) -> Result<AuthorityUse<'_>, WireError> {
        self.context.authority_cut()
    }

    pub(in crate::aimock_v3_authority) fn into_lifecycle_adapter(
        self,
    ) -> AuthorityLifecycleAdapter {
        let AuthorityContext {
            receiver_secret,
            roots,
            hardening,
            store_root,
            receiver_lock,
            directories,
            journals,
            lifecycle,
            clock,
            receiver_enrollment_digest: _,
            process_activation_digest: _,
            freshness_head_digest: _,
            admission_head_digest: _,
            volume_enrollment_head_digest: _,
            readiness_receipt: _,
            validity: _,
            revoked: _,
        } = self.context;
        AuthorityLifecycleAdapter {
            roots,
            hardening,
            store_root,
            receiver_lock,
            directories,
            journals,
            lifecycle,
            receiver_secret: Some(receiver_secret),
            receiver_key_publication_emitted: true,
            recovery: None,
            clock,
        }
    }
}
