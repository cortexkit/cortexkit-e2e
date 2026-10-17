use super::super::*;

impl ReceiverSecret {
    pub(in crate::aimock_v3_authority) fn generate(
        receiver_id: String,
        receiver_incarnation: String,
    ) -> Result<Self, WireError> {
        let mut seed = Zeroizing::new([0_u8; 32]);
        getrandom::fill(seed.as_mut())
            .map_err(|source| failure(format!("receiver key generation failed: {source}")))?;
        let mut enrollment_id = [0_u8; 32];
        getrandom::fill(&mut enrollment_id).map_err(|source| {
            failure(format!(
                "receiver enrollment ID generation failed: {source}"
            ))
        })?;
        let signing_key = SigningKey::from_bytes(&seed);
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(signing_key.verifying_key().as_bytes());
        let spki_sha256 = digest(&spki);
        let key_id = format!("receiver:{spki_sha256}");
        Ok(Self {
            seed,
            receiver_id,
            receiver_incarnation,
            enrollment_id: hex::encode(enrollment_id),
            key_id,
            spki_sha256,
        })
    }

    pub(in crate::aimock_v3_authority) fn trusted_public(&self) -> TrustedBootstrapKey {
        let signing_key = SigningKey::from_bytes(&self.seed);
        let mut spki_der = SPKI_PREFIX.to_vec();
        spki_der.extend_from_slice(signing_key.verifying_key().as_bytes());
        trusted_bootstrap_key_from_parts(
            "authority-sidecar",
            &self.key_id,
            &self.spki_sha256,
            "Ed25519",
            spki_der,
        )
        .expect("generated receiver key is valid Ed25519")
    }

    pub(in crate::aimock_v3_authority) fn spki_base64(&self) -> String {
        let signing_key = SigningKey::from_bytes(&self.seed);
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(signing_key.verifying_key().as_bytes());
        BASE64.encode(spki)
    }

    pub(in crate::aimock_v3_authority) fn public_material(&self) -> EnrollmentPublicMaterial {
        EnrollmentPublicMaterial {
            receiver_id: self.receiver_id.clone(),
            receiver_incarnation: self.receiver_incarnation.clone(),
            enrollment_id: self.enrollment_id.clone(),
            key_id: self.key_id.clone(),
            spki_sha256: self.spki_sha256.clone(),
            spki_base64: self.spki_base64(),
        }
    }

    pub(in crate::aimock_v3_authority) fn sign_possession(&self, preimage: &[u8]) -> Signature {
        SigningKey::from_bytes(&self.seed).sign(preimage)
    }

    pub(in crate::aimock_v3_authority) fn sign_envelope(
        &self,
        payload: &[u8],
        schema: V3Schema,
        tag: &str,
        role: &str,
        domain: &str,
    ) -> Result<Vec<u8>, WireError> {
        parse_v3_artifact_for_parity(payload, schema)?;
        let mut preimage = domain.as_bytes().to_vec();
        preimage.push(0);
        let length = u32::try_from(payload.len())
            .map_err(|_| failure("lifecycle signing payload exceeds u32"))?;
        preimage.extend_from_slice(&length.to_be_bytes());
        preimage.extend_from_slice(payload);
        let signing_key = SigningKey::from_bytes(&self.seed);
        let signature = signing_key.sign(&preimage);
        let envelope = json!({
            "schemaVersion": SINGLE_SIGNER_SCHEMA,
            "tag": "SingleSignerEnvelope",
            "innerPayloadSchemaVersion": schema.version(),
            "innerPayloadTag": tag,
            "signerRole": role,
            "signerKeyId": self.key_id,
            "signerSpkiSha256": self.spki_sha256,
            "payloadBase64": BASE64.encode(payload),
            "payloadSha256": digest(payload),
            "signatureBase64": BASE64.encode(signature.to_bytes()),
        });
        let bytes = canonical(&envelope);
        parse_v3_artifact_for_parity(&bytes, V3Schema::SingleSignerEnvelope)?;
        Ok(bytes)
    }
}

pub(in crate::aimock_v3_authority) fn receiver_key_publication_rejection(
    code: ReceiverKeyPublicationRejectionCode,
    detail: impl Into<String>,
) -> ReceiverKeyPublicationRejection {
    ReceiverKeyPublicationRejection {
        code,
        detail: detail.into(),
    }
}

pub(in crate::aimock_v3_authority) fn receiver_key_possession_preimage(
    connection_attempt_id: &str,
    challenge_base64: &str,
) -> Result<Vec<u8>, ReceiverKeyPublicationRejection> {
    let material = canonical(&json!({
        "connectionAttemptId": connection_attempt_id,
        "challengeBase64": challenge_base64,
    }));
    let length = u32::try_from(material.len()).map_err(|_| {
        receiver_key_publication_rejection(
            ReceiverKeyPublicationRejectionCode::FrameInvalid,
            "receiver possession material exceeds u32",
        )
    })?;
    let mut preimage = RECEIVER_KEY_POSSESSION_DOMAIN.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&length.to_be_bytes());
    preimage.extend_from_slice(&material);
    Ok(preimage)
}

pub(in crate::aimock_v3_authority) fn verify_receiver_key_publication(
    frame_bytes: &[u8],
    expected_connection_attempt_id: &str,
    expected_challenge: &[u8; 32],
) -> Result<Value, ReceiverKeyPublicationRejection> {
    let frame = parse_v3_artifact_for_parity(frame_bytes, V3Schema::ReceiverKeyPublication)
        .map_err(|error| {
            receiver_key_publication_rejection(
                ReceiverKeyPublicationRejectionCode::FrameInvalid,
                error.to_string(),
            )
        })?;
    let connection_attempt_id = text(&frame, "connectionAttemptId").map_err(|error| {
        receiver_key_publication_rejection(
            ReceiverKeyPublicationRejectionCode::FrameInvalid,
            error.to_string(),
        )
    })?;
    let challenge_base64 = text(&frame, "challengeBase64").map_err(|error| {
        receiver_key_publication_rejection(
            ReceiverKeyPublicationRejectionCode::FrameInvalid,
            error.to_string(),
        )
    })?;
    if connection_attempt_id != expected_connection_attempt_id
        || challenge_base64 != BASE64.encode(expected_challenge)
    {
        return Err(receiver_key_publication_rejection(
            ReceiverKeyPublicationRejectionCode::ConnectionBindingMismatch,
            "receiver possession material differs from the retained bootstrap connection",
        ));
    }

    let spki = decode(&frame, "receiverPublicKeySpkiBase64", 1024).map_err(|error| {
        receiver_key_publication_rejection(
            ReceiverKeyPublicationRejectionCode::FrameInvalid,
            error.to_string(),
        )
    })?;
    let spki_sha256 = text(&frame, "receiverSpkiSha256").map_err(|error| {
        receiver_key_publication_rejection(
            ReceiverKeyPublicationRejectionCode::FrameInvalid,
            error.to_string(),
        )
    })?;
    if digest(&spki) != spki_sha256 {
        return Err(receiver_key_publication_rejection(
            ReceiverKeyPublicationRejectionCode::FrameInvalid,
            "receiver publication SPKI digest mismatch",
        ));
    }
    let trusted = trusted_bootstrap_key_from_parts(
        "authority-sidecar",
        text(&frame, "receiverKeyId").map_err(|error| {
            receiver_key_publication_rejection(
                ReceiverKeyPublicationRejectionCode::FrameInvalid,
                error.to_string(),
            )
        })?,
        spki_sha256,
        "Ed25519",
        spki,
    )
    .map_err(|rejection| {
        receiver_key_publication_rejection(
            ReceiverKeyPublicationRejectionCode::FrameInvalid,
            format!("receiver publication SPKI rejected by {rejection:?}"),
        )
    })?;
    let public_bytes: [u8; 32] = trusted
        .spki_der
        .strip_prefix(SPKI_PREFIX)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| {
            receiver_key_publication_rejection(
                ReceiverKeyPublicationRejectionCode::FrameInvalid,
                "receiver publication is not an Ed25519 SPKI",
            )
        })?;
    let verifying_key = VerifyingKey::from_bytes(&public_bytes).map_err(|_| {
        receiver_key_publication_rejection(
            ReceiverKeyPublicationRejectionCode::FrameInvalid,
            "receiver publication Ed25519 key is invalid",
        )
    })?;
    let signature_bytes = decode(&frame, "possessionSignatureBase64", 64).map_err(|error| {
        receiver_key_publication_rejection(
            ReceiverKeyPublicationRejectionCode::FrameInvalid,
            error.to_string(),
        )
    })?;
    if signature_bytes.len() != 64
        || digest(&signature_bytes)
            != text(&frame, "possessionSignatureSha256").map_err(|error| {
                receiver_key_publication_rejection(
                    ReceiverKeyPublicationRejectionCode::FrameInvalid,
                    error.to_string(),
                )
            })?
    {
        return Err(receiver_key_publication_rejection(
            ReceiverKeyPublicationRejectionCode::FrameInvalid,
            "receiver possession signature length or digest mismatch",
        ));
    }
    let signature = Signature::from_slice(&signature_bytes).map_err(|_| {
        receiver_key_publication_rejection(
            ReceiverKeyPublicationRejectionCode::FrameInvalid,
            "receiver possession signature encoding is invalid",
        )
    })?;
    let preimage = receiver_key_possession_preimage(connection_attempt_id, challenge_base64)?;
    verifying_key.verify(&preimage, &signature).map_err(|_| {
        receiver_key_publication_rejection(
            ReceiverKeyPublicationRejectionCode::PossessionSignatureInvalid,
            "receiver possession signature does not verify under the published key",
        )
    })?;
    Ok(frame)
}
