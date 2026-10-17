use super::*;

pub(super) fn host_promotion_authority_rejection(
    code: HostPromotionAuthorityRejectionCode,
    detail: impl Into<String>,
) -> HostPromotionAuthorityRejection {
    HostPromotionAuthorityRejection {
        code,
        detail: detail.into(),
    }
}

pub(super) fn assert_host_promotion_authority_roles_and_signatures(
    authority: &Value,
) -> Result<(), HostPromotionAuthorityRejection> {
    let Some(authority) = authority.as_object() else {
        return Ok(());
    };
    if !authority.contains_key("runnerSignature") {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::RunnerSignatureMissing,
            "HostPromotionAuthority has no Runner signature",
        ));
    }
    if !authority.contains_key("hostWitnessSignature") {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::HostWitnessSignatureMissing,
            "HostPromotionAuthority has no HostWitness signature",
        ));
    }
    if authority
        .get("runnerSignature")
        .and_then(|signature| signature.get("role"))
        .and_then(Value::as_str)
        != Some("Runner")
        || authority
            .get("hostWitnessSignature")
            .and_then(|signature| signature.get("role"))
            .and_then(Value::as_str)
            != Some("HostWitness")
    {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::SignatureRoleSubstitution,
            "Runner and HostWitness authority signature roles are not interchangeable",
        ));
    }
    if authority
        .get("admissionAuthority")
        .and_then(|subject| subject.get("role"))
        .and_then(Value::as_str)
        != Some("AdmissionAuthority")
    {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::AdmissionAuthorityRoleMismatch,
            "admissionAuthority role is not AdmissionAuthority",
        ));
    }
    if authority
        .get("admissionAuthorityKey")
        .and_then(|key| key.get("role"))
        .and_then(Value::as_str)
        != Some("AdmissionAuthority")
    {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::AdmissionAuthorityKeyRoleMismatch,
            "admissionAuthorityKey role is not AdmissionAuthority",
        ));
    }
    if authority
        .get("admissionAuthorityKeyProof")
        .and_then(|signature| signature.get("role"))
        .and_then(Value::as_str)
        != Some("AdmissionAuthority")
    {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::AdmissionAuthorityKeyProofRoleMismatch,
            "admissionAuthorityKeyProof role is not AdmissionAuthority",
        ));
    }
    Ok(())
}

pub(super) fn assert_host_promotion_authority_anchor_digest(
    authority: &Value,
    local_anchor: &VerifiedLocalProvisioningAnchor,
) -> Result<(), HostPromotionAuthorityRejection> {
    if authority
        .get("provisioningAnchorSha256")
        .and_then(Value::as_str)
        != Some(local_anchor.anchor_digest.as_str())
    {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::ProvisioningAnchorDomainDigestMismatch,
            "provisioningAnchorSha256 is not the decoded local anchor's domain digest",
        ));
    }
    Ok(())
}

pub(super) fn host_promotion_authority_digest_preimage(
    authority: &Value,
) -> Result<Value, HostPromotionAuthorityRejection> {
    let mut fields = authority.as_object().cloned().ok_or_else(|| {
        host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::AuthorityDigestMismatch,
            "HostPromotionAuthority digest preimage is not an object",
        )
    })?;
    fields.remove("hostPromotionAuthoritySha256");
    fields.remove("runnerSignature");
    fields.remove("hostWitnessSignature");
    Ok(Value::Object(fields))
}

pub(super) fn host_promotion_authority_signature_preimage(
    authority: &Value,
    domain: &str,
    code: HostPromotionAuthorityRejectionCode,
) -> Result<Vec<u8>, HostPromotionAuthorityRejection> {
    let mut fields = authority.as_object().cloned().ok_or_else(|| {
        host_promotion_authority_rejection(code, "authority signature preimage is not an object")
    })?;
    fields.remove("runnerSignature");
    fields.remove("hostWitnessSignature");
    let bytes = canonical(&Value::Object(fields));
    let length = u32::try_from(bytes.len()).map_err(|_| {
        host_promotion_authority_rejection(code, "authority signature preimage exceeds u32")
    })?;
    let mut preimage = domain.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&length.to_be_bytes());
    preimage.extend_from_slice(&bytes);
    Ok(preimage)
}

pub(super) fn verify_runner_host_promotion_authority_signature(
    authority: &Value,
    key: &TrustedBootstrapKey,
) -> Result<(), HostPromotionAuthorityRejection> {
    let signature = &authority["runnerSignature"];
    if !authority_signature_joins_enrolled_key(signature, key) {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::RunnerKeyNotEnrolled,
            "Runner authority signature key was not derived from the verified Runner recipe",
        ));
    }
    let preimage = host_promotion_authority_signature_preimage(
        authority,
        HOST_PROMOTION_AUTHORITY_RUNNER_SIGNATURE_DOMAIN,
        HostPromotionAuthorityRejectionCode::RunnerSignatureInvalid,
    )?;
    verify_subject_signature_crypto(signature, key, &preimage).map_err(|error| {
        host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::RunnerSignatureInvalid,
            format!(
                "Runner authority signature does not verify: {}",
                error.detail
            ),
        )
    })
}

pub(super) fn verify_host_witness_host_promotion_authority_signature(
    authority: &Value,
    key: &TrustedBootstrapKey,
) -> Result<(), HostPromotionAuthorityRejection> {
    let signature = &authority["hostWitnessSignature"];
    if !authority_signature_joins_enrolled_key(signature, key) {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::HostWitnessKeyNotEnrolled,
            "HostWitness authority signature key was not derived from the verified HostWitness recipe",
        ));
    }
    let preimage = host_promotion_authority_signature_preimage(
        authority,
        HOST_PROMOTION_AUTHORITY_HOST_WITNESS_SIGNATURE_DOMAIN,
        HostPromotionAuthorityRejectionCode::HostWitnessSignatureInvalid,
    )?;
    verify_subject_signature_crypto(signature, key, &preimage).map_err(|error| {
        host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::HostWitnessSignatureInvalid,
            format!(
                "HostWitness authority signature does not verify: {}",
                error.detail
            ),
        )
    })
}

pub(super) fn verify_host_promotion_authority_signatures(
    ledger_chains: VerifiedHostPromotionLedgerChains,
    authority: &Value,
    now_boottime: u64,
) -> Result<(VerifiedHostPromotionLedgerChains, String), HostPromotionAuthorityRejection> {
    let validity = &authority["validity"];
    let not_before = validity
        .get("notBeforeBoottime")
        .and_then(Value::as_str)
        .and_then(|value| canonical_decimal(value, "notBeforeBoottime").ok())
        .ok_or_else(|| {
            host_promotion_authority_rejection(
                HostPromotionAuthorityRejectionCode::ValidityWindowInverted,
                "authority validity not-before is not canonical boottime",
            )
        })?;
    let expires_at = validity
        .get("expiresAtBoottime")
        .and_then(Value::as_str)
        .and_then(|value| canonical_decimal(value, "expiresAtBoottime").ok())
        .ok_or_else(|| {
            host_promotion_authority_rejection(
                HostPromotionAuthorityRejectionCode::ValidityWindowInverted,
                "authority validity expiry is not canonical boottime",
            )
        })?;
    if not_before >= expires_at {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::ValidityWindowInverted,
            "authority validity window is not strictly increasing",
        ));
    }
    if now_boottime < not_before {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::ValidityNotYetValid,
            "authority validity window has not started",
        ));
    }
    if now_boottime >= expires_at {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::ValidityExpired,
            "authority validity window has expired",
        ));
    }

    let digest_preimage = host_promotion_authority_digest_preimage(authority)?;
    let expected_digest = domain_digest(HOST_PROMOTION_AUTHORITY_DIGEST_DOMAIN, &digest_preimage)
        .map_err(|error| {
        host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::AuthorityDigestMismatch,
            error.0,
        )
    })?;
    if authority
        .get("hostPromotionAuthoritySha256")
        .and_then(Value::as_str)
        != Some(expected_digest.as_str())
    {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::AuthorityDigestMismatch,
            "hostPromotionAuthoritySha256 does not cover the exact authority fields before the digest",
        ));
    }

    verify_runner_host_promotion_authority_signature(
        authority,
        &ledger_chains.enrollment.runner_key,
    )?;
    verify_host_witness_host_promotion_authority_signature(
        authority,
        &ledger_chains.enrollment.host_witness_key,
    )?;
    Ok((ledger_chains, expected_digest))
}

/// Decodes one CanonicalBytesV2 member of a HostPromotionAuthority and validates the decoded value
/// against its closed schema. Empty bytes are refused: the outer authority schema admits a
/// zero-length wrapper, but a zero-length intent or lease names nothing.
pub(super) fn decode_host_promotion_authority_member(
    authority: &Value,
    field_name: &str,
    schema_id: &str,
    schema_source: &str,
    maximum: usize,
    code: HostPromotionAuthorityRejectionCode,
) -> Result<Value, HostPromotionAuthorityRejection> {
    let wrapper = authority.get(field_name).unwrap_or(&Value::Null);
    let encoded = wrapper
        .get("bytesBase64")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            host_promotion_authority_rejection(
                code,
                format!("{field_name} carries no CanonicalBytesV2 bytes"),
            )
        })?;
    let bytes = BASE64.decode(encoded).map_err(|_| {
        host_promotion_authority_rejection(code, format!("{field_name} bytes are not base64"))
    })?;
    if bytes.is_empty()
        || bytes.len() > maximum
        || BASE64.encode(&bytes) != encoded
        || wrapper.get("schemaVersion").and_then(Value::as_str) != Some("chaos.canonical-bytes/v2")
        || wrapper.get("schemaId").and_then(Value::as_str) != Some(schema_id)
        || wrapper.get("encoding").and_then(Value::as_str) != Some("CanonicalJson")
        || wrapper.get("byteLength").and_then(Value::as_u64) != u64::try_from(bytes.len()).ok()
        || wrapper.get("sha256").and_then(Value::as_str) != Some(digest(&bytes).as_str())
    {
        return Err(host_promotion_authority_rejection(
            code,
            format!("{field_name} CanonicalBytesV2 wrapper is empty, oversized, or inconsistent"),
        ));
    }
    let value = strict_canonical_provisioning_json(
        &bytes,
        maximum,
        ProvisioningAnchorRejectionCode::AuthoritySchemaViolation,
    )
    .map_err(|error| {
        host_promotion_authority_rejection(
            code,
            format!("{field_name} is not CanonicalJsonV2: {}", error.detail),
        )
    })?;
    assert_closed_provisioning_schema(
        &value,
        schema_source,
        ProvisioningAnchorRejectionCode::AuthoritySchemaViolation,
        field_name,
    )
    .map_err(|error| host_promotion_authority_rejection(code, error.detail))?;
    Ok(value)
}

/// Recomputes a trailing domain digest over every field of `value` except `digest_field`.
pub(super) fn host_promotion_trailing_digest(
    value: &Value,
    digest_field: &str,
    domain: &str,
) -> Option<String> {
    let mut fields = value.as_object()?.clone();
    fields.remove(digest_field);
    domain_digest(domain, &Value::Object(fields)).ok()
}

pub(super) fn admission_authority_key_from_authority(
    authority: &Value,
) -> Result<TrustedBootstrapKey, HostPromotionAuthorityRejection> {
    let malformed = |detail: &str| {
        host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::AdmissionAuthorityKeyMalformed,
            format!("admissionAuthorityKey {detail}"),
        )
    };
    let key = authority
        .get("admissionAuthorityKey")
        .unwrap_or(&Value::Null);
    let text = |field_name: &str| {
        key.get(field_name)
            .and_then(Value::as_str)
            .ok_or_else(|| malformed(&format!("has no {field_name}")))
    };
    let key_id = text("keyId")?;
    let spki_der_base64 = text("spkiDerBase64")?;
    let spki_sha256 = text("spkiSha256")?;
    let algorithm = text("algorithm")?;
    let spki_der = BASE64
        .decode(spki_der_base64)
        .map_err(|_| malformed("SPKI is not base64"))?;
    if BASE64.encode(&spki_der) != spki_der_base64 {
        return Err(malformed("SPKI is not canonical base64"));
    }
    if digest(&spki_der) != spki_sha256 {
        return Err(malformed("spkiSha256 is not the digest of its SPKI"));
    }
    trusted_bootstrap_key_from_parts(
        "AdmissionAuthority",
        key_id,
        spki_sha256,
        algorithm,
        spki_der,
    )
    .map_err(|rejection| malformed(&format!("key material was rejected: {rejection:?}")))
}

/// Verifies `admissionAuthorityKeyProof` against `admissionAuthorityKey` over the registered
/// preimage. The preimage names the exclusive lease by its decoded `hostLeaseSha256`, under that
/// same field name, and signs no containing-object digest.
pub(super) fn verify_admission_authority_key_proof(
    authority: &Value,
    lease: &Value,
) -> Result<(), HostPromotionAuthorityRejection> {
    let key = admission_authority_key_from_authority(authority)?;
    let proof = authority
        .get("admissionAuthorityKeyProof")
        .unwrap_or(&Value::Null);
    if !authority_signature_joins_enrolled_key(proof, &key) {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::AdmissionAuthorityKeyProofKeyMismatch,
            "admissionAuthorityKeyProof is not made by admissionAuthorityKey",
        ));
    }
    let invalid = |detail: String| {
        host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::AdmissionAuthorityKeyProofInvalid,
            detail,
        )
    };
    let preimage_value = json!({
        "admissionAuthority": authority["admissionAuthority"],
        "admissionAuthorityKey": authority["admissionAuthorityKey"],
        "campaignPromotionIntentSha256": authority["campaignPromotionIntentSha256"],
        "hostLeaseSha256": lease["hostLeaseSha256"],
        "machineEnrollmentRoot": authority["machineEnrollmentRoot"],
        "provisioningAnchorSha256": authority["provisioningAnchorSha256"],
        "validity": authority["validity"],
    });
    let preimage = recipe_signature_preimage(
        HOST_PROMOTION_ADMISSION_AUTHORITY_KEY_POP_DOMAIN,
        &preimage_value,
    )
    .map_err(|error| invalid(error.detail))?;
    let encoded = proof
        .get("signatureBase64")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("admissionAuthorityKeyProof has no signature bytes".to_owned()))?;
    let signature_bytes = BASE64
        .decode(encoded)
        .map_err(|_| invalid("admissionAuthorityKeyProof signature is not base64".to_owned()))?;
    if BASE64.encode(&signature_bytes) != encoded {
        return Err(invalid(
            "admissionAuthorityKeyProof signature is not canonical base64".to_owned(),
        ));
    }
    verify_trusted_bootstrap_signature(&key, &preimage, &signature_bytes).map_err(|rejection| {
        invalid(format!(
            "admissionAuthorityKeyProof does not verify: {rejection:?}"
        ))
    })
}

/// Decodes the authority's own CampaignPromotionIntentV2 and ExclusiveHostPromotionLeaseV2 and
/// requires them to agree with each other, with the authority, and with the local anchor; then
/// verifies the AdmissionAuthority key proof that binds the AdmissionAuthority key to this intent
/// and lease.
pub(super) fn verify_host_promotion_intent_lease_and_key_proof(
    authority: &Value,
    local_anchor: &VerifiedLocalProvisioningAnchor,
) -> Result<VerifiedHostPromotionIntentAndLease, HostPromotionAuthorityRejection> {
    let intent = decode_host_promotion_authority_member(
        authority,
        "campaignPromotionIntent",
        "chaos.campaign-promotion-intent/v2",
        CAMPAIGN_PROMOTION_INTENT_SCHEMA,
        MAX_CAMPAIGN_PROMOTION_INTENT_BYTES,
        HostPromotionAuthorityRejectionCode::CampaignPromotionIntentMalformed,
    )?;
    // The lease has no decoded cap of its own, so the enclosing authority's cap bounds it.
    let lease = decode_host_promotion_authority_member(
        authority,
        "exclusiveHostLease",
        "chaos.exclusive-host-promotion-lease/v2",
        EXCLUSIVE_HOST_PROMOTION_LEASE_SCHEMA,
        MAX_HOST_PROMOTION_AUTHORITY_BYTES,
        HostPromotionAuthorityRejectionCode::ExclusiveHostLeaseMalformed,
    )?;
    let text = |value: &Value, field_name: &str| {
        value
            .get(field_name)
            .and_then(Value::as_str)
            .map(str::to_owned)
    };

    let intent_digest = host_promotion_trailing_digest(
        &intent,
        "campaignPromotionIntentSha256",
        CAMPAIGN_PROMOTION_INTENT_DIGEST_DOMAIN,
    );
    if intent_digest.is_none() || text(&intent, "campaignPromotionIntentSha256") != intent_digest {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::CampaignPromotionIntentDigestMismatch,
            "campaignPromotionIntentSha256 does not cover the intent fields before it",
        ));
    }
    if text(authority, "campaignPromotionIntentSha256") != intent_digest {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::AuthorityIntentDigestMismatch,
            "authority campaignPromotionIntentSha256 is not the digest of its own intent",
        ));
    }
    let lease_digest = host_promotion_trailing_digest(
        &lease,
        "hostLeaseSha256",
        EXCLUSIVE_HOST_PROMOTION_LEASE_DIGEST_DOMAIN,
    );
    if lease_digest.is_none() || text(&lease, "hostLeaseSha256") != lease_digest {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::ExclusiveHostLeaseDigestMismatch,
            "hostLeaseSha256 does not cover the exclusive lease fields before it",
        ));
    }
    if text(&intent, "exclusiveHostLeaseSha256") != lease_digest {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::IntentExclusiveHostLeaseDigestMismatch,
            "intent exclusiveHostLeaseSha256 is not the authority's exclusive lease digest",
        ));
    }

    // The local anchor was verified when it was read, so its bytes parse; a missing generation
    // compares unequal below rather than passing.
    let anchor_generation = serde_json::from_slice::<Value>(&local_anchor.canonical_bytes.bytes)
        .ok()
        .and_then(|anchor| anchor.get("anchorGeneration").and_then(Value::as_u64));
    if anchor_generation.is_none()
        || intent.get("rootGeneration").and_then(Value::as_u64) != anchor_generation
    {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::IntentRootGenerationAnchorMismatch,
            "intent rootGeneration is not the local anchor's anchorGeneration",
        ));
    }
    if lease.get("rootGeneration").and_then(Value::as_u64) != anchor_generation {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::LeaseRootGenerationAnchorMismatch,
            "exclusive lease rootGeneration is not the local anchor's anchorGeneration",
        ));
    }
    // The holder is the complete AdmissionAuthority subject, process identity included, not only
    // the host fields the lease also states at its top level.
    if lease.get("holder").is_none() || lease.get("holder") != authority.get("admissionAuthority") {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::LeaseHolderSubjectMismatch,
            "exclusive lease holder is not the authority's complete AdmissionAuthority subject",
        ));
    }
    verify_admission_authority_key_proof(authority, &lease)?;
    Ok(VerifiedHostPromotionIntentAndLease { intent, lease })
}

/// Verifies one HostPromotionWitnessV2 carried in the authority's `field_name` slot.
///
/// The enrollment-ledger step has already required the witness's `witnessRole` to be the slot's
/// role, its long-lived enrollment record to be the slot's verified current record, and its
/// Machine record and root to equal the authority's. This step checks the rest: the witness's
/// closed schema, whose role arms also force `subject`, `key`, and `signature` to carry the
/// witness role; its subject and key against those the slot's verified enrollment recipe
/// enrolled; its provisioning-anchor, intent, and lease digests against the authority's own
/// verified values; its recomputed witness digest; and its signature, which must be made by the
/// enrolled key under the slot's own signature domain over every witness field except the
/// signature. Returns the decoded witness so the caller can join its validity window.
pub(super) fn verify_host_promotion_witness(
    authority: &Value,
    field_name: &str,
    signature_domain: &str,
    enrolled_recipe: &Value,
    enrolled_key: &TrustedBootstrapKey,
    intent_and_lease: &VerifiedHostPromotionIntentAndLease,
) -> Result<Value, HostPromotionAuthorityRejection> {
    let witness = decode_host_promotion_authority_member(
        authority,
        field_name,
        "chaos.host-promotion-witness/v2",
        HOST_PROMOTION_WITNESS_SCHEMA,
        MAX_HOST_PROMOTION_AUTHORITY_BYTES,
        HostPromotionAuthorityRejectionCode::WitnessSchemaViolation,
    )?;
    let reject = |code: HostPromotionAuthorityRejectionCode, detail: &str| {
        host_promotion_authority_rejection(code, format!("{field_name} {detail}"))
    };
    if Some(&witness["key"]) != enrolled_recipe.get("subjectKey") {
        return Err(reject(
            HostPromotionAuthorityRejectionCode::WitnessKeyNotEnrolled,
            "key is not the subject key its verified enrollment recipe enrolled",
        ));
    }
    if Some(&witness["subject"]) != enrolled_recipe.get("subject") {
        return Err(reject(
            HostPromotionAuthorityRejectionCode::WitnessSubjectNotEnrolled,
            "subject is not the subject its verified enrollment recipe enrolled",
        ));
    }
    for host_field in ["machineIdSha256", "bootId", "nodeUid", "hostIncarnation"] {
        if witness["subject"].get(host_field) != intent_and_lease.intent.get(host_field) {
            return Err(reject(
                HostPromotionAuthorityRejectionCode::WitnessHostIdentityMismatch,
                &format!("subject {host_field} is not the promotion intent's {host_field}"),
            ));
        }
    }
    if witness.get("provisioningAnchorSha256") != authority.get("provisioningAnchorSha256") {
        return Err(reject(
            HostPromotionAuthorityRejectionCode::WitnessProvisioningAnchorDigestMismatch,
            "provisioningAnchorSha256 is not the authority's verified anchor digest",
        ));
    }
    if witness.get("campaignPromotionIntentSha256")
        != intent_and_lease.intent.get("campaignPromotionIntentSha256")
    {
        return Err(reject(
            HostPromotionAuthorityRejectionCode::WitnessIntentDigestMismatch,
            "campaignPromotionIntentSha256 is not the authority's verified intent digest",
        ));
    }
    if witness.get("hostLeaseSha256") != intent_and_lease.lease.get("hostLeaseSha256") {
        return Err(reject(
            HostPromotionAuthorityRejectionCode::WitnessLeaseDigestMismatch,
            "hostLeaseSha256 is not the authority's verified exclusive lease digest",
        ));
    }
    let mut digest_fields = witness.as_object().cloned().unwrap_or_default();
    digest_fields.remove("hostPromotionWitnessSha256");
    digest_fields.remove("signature");
    let expected_digest = domain_digest(
        HOST_PROMOTION_WITNESS_DIGEST_DOMAIN,
        &Value::Object(digest_fields),
    )
    .ok();
    if expected_digest.is_none()
        || witness
            .get("hostPromotionWitnessSha256")
            .and_then(Value::as_str)
            != expected_digest.as_deref()
    {
        return Err(reject(
            HostPromotionAuthorityRejectionCode::WitnessDigestMismatch,
            "hostPromotionWitnessSha256 does not cover the witness fields before it",
        ));
    }
    let signature = &witness["signature"];
    if !authority_signature_joins_enrolled_key(signature, enrolled_key) {
        return Err(reject(
            HostPromotionAuthorityRejectionCode::WitnessSignatureKeyNotEnrolled,
            "signature is not made by the key its verified enrollment recipe enrolled",
        ));
    }
    // The signature covers every field but itself, so it covers the witness digest and through it
    // the intent, lease, and anchor digests, the complete enrollment records, and the roots.
    let mut signed_fields = witness.as_object().cloned().unwrap_or_default();
    signed_fields.remove("signature");
    let preimage = recipe_signature_preimage(signature_domain, &Value::Object(signed_fields))
        .map_err(|error| {
            reject(
                HostPromotionAuthorityRejectionCode::WitnessSignatureInvalid,
                &error.detail,
            )
        })?;
    verify_subject_signature_crypto(signature, enrolled_key, &preimage).map_err(|error| {
        reject(
            HostPromotionAuthorityRejectionCode::WitnessSignatureInvalid,
            &format!("signature does not verify: {}", error.detail),
        )
    })?;
    Ok(witness)
}

/// Reads a ValidityWindowV2 as canonical boottime bounds, or None when either bound is absent or
/// not a canonical decimal.
pub(super) fn host_promotion_validity_bounds(validity: Option<&Value>) -> Option<(u64, u64)> {
    let bound = |name: &str| {
        validity?
            .get(name)?
            .as_str()
            .and_then(|value| canonical_decimal(value, name).ok())
    };
    Some((bound("notBeforeBoottime")?, bound("expiresAtBoottime")?))
}

/// Requires the authority's validity window to be exactly the intersection of the exclusive
/// lease's and both witnesses' windows, and that intersection to be non-empty. An authority may
/// therefore neither outlive nor start before any member it was assembled from, and members whose
/// windows never overlap cannot be assembled into an authority at all.
pub(super) fn assert_host_promotion_validity_intersection(
    authority: &Value,
    lease: &Value,
    runner_witness: &Value,
    host_witness: &Value,
) -> Result<(), HostPromotionAuthorityRejection> {
    let mut not_before = 0_u64;
    let mut expires_at = u64::MAX;
    for (label, member) in [
        ("exclusive lease", lease),
        ("runnerWitness", runner_witness),
        ("hostWitness", host_witness),
    ] {
        let (member_not_before, member_expires_at) =
            host_promotion_validity_bounds(member.get("validity")).ok_or_else(|| {
                host_promotion_authority_rejection(
                    HostPromotionAuthorityRejectionCode::ValidityIntersectionMismatch,
                    format!("{label} validity is not canonical boottime"),
                )
            })?;
        not_before = not_before.max(member_not_before);
        expires_at = expires_at.min(member_expires_at);
    }
    if not_before >= expires_at {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::ValidityIntersectionEmpty,
            "the exclusive lease and witness validity windows have no common instant",
        ));
    }
    if host_promotion_validity_bounds(authority.get("validity")) != Some((not_before, expires_at)) {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::ValidityIntersectionMismatch,
            "authority validity is not the intersection of the exclusive lease and witness windows",
        ));
    }
    Ok(())
}

pub(super) fn verify_host_promotion_authority(
    local_anchor: VerifiedLocalProvisioningAnchor,
    authority_bytes: &[u8],
    replays: &[HostPromotionLedgerReplay; 3],
    clock: &dyn TrustedMonotonicClock,
) -> Result<VerifiedHostPromotionAuthoritySignatures, HostPromotionAuthorityVerificationRejection> {
    let authority = strict_canonical_provisioning_json(
        authority_bytes,
        MAX_HOST_PROMOTION_AUTHORITY_BYTES,
        ProvisioningAnchorRejectionCode::AuthoritySchemaViolation,
    )
    .map_err(HostPromotionAuthorityVerificationRejection::ProvisioningAnchor)?;
    assert_host_promotion_authority_roles_and_signatures(&authority)
        .map_err(HostPromotionAuthorityVerificationRejection::Authority)?;
    assert_host_promotion_authority_anchor_digest(&authority, &local_anchor)
        .map_err(HostPromotionAuthorityVerificationRejection::Authority)?;
    let root = verify_provisioning_anchor_convergence(local_anchor, authority_bytes)
        .map_err(HostPromotionAuthorityVerificationRejection::ProvisioningAnchor)?;
    // The witnesses are checked in two places. The enrollment-ledger step requires each witness's
    // witnessRole to be its slot's role, extracts and verifies its long-lived enrollment record
    // and root against the replayed ledger, and requires its Machine record and root to equal the
    // authority's. After the authority's own intent and lease are verified,
    // verify_host_promotion_witness checks each witness's closed schema, enrolled subject and
    // key, anchor, intent, and lease digests, recomputed witness digest, and
    // signature under its own role's domain; and the authority's validity must then be exactly
    // the intersection of the lease's and both witnesses' windows.
    let ledger_chains = verify_host_promotion_enrollment_ledgers(root, replays)
        .map_err(HostPromotionAuthorityVerificationRejection::EnrollmentLedger)?;
    let now_boottime = clock
        .now_boottime()
        .map_err(HostPromotionAuthorityVerificationRejection::TrustedClock)?;
    let (ledger_chains, authority_digest) =
        verify_host_promotion_authority_signatures(ledger_chains, &authority, now_boottime)
            .map_err(HostPromotionAuthorityVerificationRejection::Authority)?;
    let intent_and_lease = verify_host_promotion_intent_lease_and_key_proof(
        &authority,
        &ledger_chains.enrollment.root.local_anchor,
    )
    .map_err(HostPromotionAuthorityVerificationRejection::Authority)?;
    let enrollment = &ledger_chains.enrollment;
    let runner_witness = verify_host_promotion_witness(
        &authority,
        "runnerWitness",
        HOST_PROMOTION_RUNNER_WITNESS_SIGNATURE_DOMAIN,
        &enrollment.runner_recipe,
        &enrollment.runner_key,
        &intent_and_lease,
    )
    .map_err(HostPromotionAuthorityVerificationRejection::Authority)?;
    let host_witness = verify_host_promotion_witness(
        &authority,
        "hostWitness",
        HOST_PROMOTION_HOST_WITNESS_SIGNATURE_DOMAIN,
        &enrollment.host_witness_recipe,
        &enrollment.host_witness_key,
        &intent_and_lease,
    )
    .map_err(HostPromotionAuthorityVerificationRejection::Authority)?;
    assert_host_promotion_validity_intersection(
        &authority,
        &intent_and_lease.lease,
        &runner_witness,
        &host_witness,
    )
    .map_err(HostPromotionAuthorityVerificationRejection::Authority)?;
    Ok(VerifiedHostPromotionAuthoritySignatures {
        ledger_chains,
        authority_digest,
        intent_and_lease,
    })
}
