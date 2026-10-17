use super::*;

impl BootstrapTrustRosterRejection {
    pub(super) fn new(code: BootstrapTrustRosterRejectionCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

impl std::ops::Deref for VerifiedBootstrapControlRoot {
    type Target = TrustedBootstrapKey;

    fn deref(&self) -> &Self::Target {
        &self.key
    }
}

impl VerifiedBootstrapTrustRoster {
    /// The campaign controller's action-signing root named by the current roster. No production path
    /// verifies controller-signed control envelopes yet; when one does, this is the only controller
    /// key it may trust.
    pub(super) fn current_controller(&self) -> &TrustedBootstrapKey {
        &self.controller
    }
}

pub(super) fn roster_carrier_vector_rejection(
    code: BootstrapRosterCarrierVectorRejectionCode,
    detail: impl Into<String>,
) -> BootstrapRosterCarrierVectorRejection {
    BootstrapRosterCarrierVectorRejection {
        code,
        detail: detail.into(),
    }
}

pub(super) fn trust_roster_rejection(
    code: BootstrapTrustRosterRejectionCode,
    detail: impl Into<String>,
) -> BootstrapTrustRosterRejection {
    BootstrapTrustRosterRejection::new(code, detail)
}

pub(super) fn trust_roster_object<'a>(
    value: &'a Value,
    code: BootstrapTrustRosterRejectionCode,
    label: &str,
) -> Result<&'a Map<String, Value>, BootstrapTrustRosterRejection> {
    value
        .as_object()
        .ok_or_else(|| trust_roster_rejection(code, format!("{label} is not an object")))
}

pub(super) fn trust_roster_text<'a>(
    value: &'a Value,
    name: &str,
    code: BootstrapTrustRosterRejectionCode,
) -> Result<&'a str, BootstrapTrustRosterRejection> {
    value
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| trust_roster_rejection(code, format!("trust roster {name} is not a string")))
}

pub(super) fn trust_roster_u64(
    value: &Value,
    name: &str,
    code: BootstrapTrustRosterRejectionCode,
) -> Result<u64, BootstrapTrustRosterRejection> {
    value
        .get(name)
        .and_then(Value::as_u64)
        .ok_or_else(|| trust_roster_rejection(code, format!("trust roster {name} is not a u53")))
}

pub(super) fn trust_roster_has_only_fields(
    recipe: &Value,
    allowed: &[&str],
) -> Result<(), BootstrapTrustRosterRejection> {
    let object = trust_roster_object(
        recipe,
        BootstrapTrustRosterRejectionCode::ForbiddenRosterPolicyEscape,
        "trust roster recipe",
    )?;
    if let Some(field) = object
        .keys()
        .find(|field| !allowed.contains(&field.as_str()))
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::ForbiddenRosterPolicyEscape,
            format!("trust roster recipe contains forbidden field {field}"),
        ));
    }
    Ok(())
}

pub(super) fn trust_roster_without_fields(
    recipe: &Value,
    excluded: &[&str],
) -> Result<Value, BootstrapTrustRosterRejection> {
    let mut object = trust_roster_object(
        recipe,
        BootstrapTrustRosterRejectionCode::RecipeDigestMismatch,
        "trust roster recipe",
    )?
    .clone();
    for field in excluded {
        object.remove(*field);
    }
    Ok(Value::Object(object))
}

pub(super) fn trust_roster_domain_digest(
    domain: &str,
    value: &Value,
    code: BootstrapTrustRosterRejectionCode,
) -> Result<String, BootstrapTrustRosterRejection> {
    domain_digest(domain, value).map_err(|error| trust_roster_rejection(code, error.0))
}

pub(super) fn trust_roster_signature_preimage(
    domain: &str,
    value: &Value,
) -> Result<Vec<u8>, BootstrapTrustRosterRejection> {
    let bytes = canonical(value);
    let length = u32::try_from(bytes.len()).map_err(|_| {
        trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::SignatureVerificationFailed,
            "trust roster signature preimage exceeds u32",
        )
    })?;
    let mut preimage = domain.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&length.to_be_bytes());
    preimage.extend_from_slice(&bytes);
    Ok(preimage)
}

pub(super) fn parse_bootstrap_control_root(
    value: &Value,
    expected_role: &str,
) -> Result<VerifiedBootstrapControlRoot, BootstrapTrustRosterRejection> {
    let role = trust_roster_text(
        value,
        "role",
        BootstrapTrustRosterRejectionCode::ControlRootRoleSubstitution,
    )?;
    if role != expected_role {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::ControlRootRoleSubstitution,
            format!("{role} cannot substitute for {expected_role}"),
        ));
    }
    let algorithm = trust_roster_text(
        value,
        "algorithm",
        BootstrapTrustRosterRejectionCode::ControlRootAlgorithmMismatch,
    )?;
    match (expected_role, algorithm) {
        (_, "Ed25519") | ("CampaignCa", "EcdsaP256Sha256LowS" | "RsaPssSha256Salt32") => {}
        _ => {
            return Err(trust_roster_rejection(
                BootstrapTrustRosterRejectionCode::ControlRootAlgorithmMismatch,
                format!("{algorithm} is not permitted for {expected_role}"),
            ));
        }
    }

    let key_id = trust_roster_text(
        value,
        "keyId",
        BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
    )?;
    let spki_der_base64 = trust_roster_text(
        value,
        "spkiDerBase64",
        BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
    )?;
    let spki_sha256 = trust_roster_text(
        value,
        "spkiSha256",
        BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
    )?;
    let spki_der = BASE64.decode(spki_der_base64).map_err(|_| {
        trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
            format!("{expected_role} SPKI is not base64"),
        )
    })?;
    if BASE64.encode(&spki_der) != spki_der_base64 || digest(&spki_der) != spki_sha256 {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
            format!("{expected_role} SPKI is not canonical base64 with its exact digest"),
        ));
    }

    validate_trusted_bootstrap_key_material(algorithm, &spki_der).map_err(|rejection| {
        trust_roster_rejection(
            if rejection == TrustedBootstrapKeyMaterialRejection::RsaModulusBelow3072Bits {
                BootstrapTrustRosterRejectionCode::RsaModulusBelow3072Bits
            } else {
                BootstrapTrustRosterRejectionCode::MalformedControlRootSpki
            },
            format!("{expected_role} SPKI was rejected by the {rejection:?} arm"),
        )
    })?;

    Ok(VerifiedBootstrapControlRoot {
        key: TrustedBootstrapKey {
            role: role.to_owned(),
            key_id: key_id.to_owned(),
            spki_sha256: spki_sha256.to_owned(),
            algorithm: algorithm.to_owned(),
            spki_der,
        },
        spki_der_base64: spki_der_base64.to_owned(),
    })
}

pub(super) fn bootstrap_control_roots_are_duplicate(
    campaign_ca: &VerifiedBootstrapControlRoot,
    admission_signer: &VerifiedBootstrapControlRoot,
) -> bool {
    campaign_ca.spki_der == admission_signer.spki_der
        || campaign_ca.spki_sha256 == admission_signer.spki_sha256
}

// Controller, CampaignCa and AdmissionSigner are non-interchangeable roles, so one key may not hold
// two of them in the same roster record. Each pair is compared separately so a refusal names the
// root the controller collides with.
pub(super) fn require_distinct_controller_root(
    controller: &VerifiedBootstrapControlRoot,
    campaign_ca: &VerifiedBootstrapControlRoot,
    admission_signer: &VerifiedBootstrapControlRoot,
) -> Result<(), BootstrapTrustRosterRejection> {
    if bootstrap_control_roots_are_duplicate(campaign_ca, controller) {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::DuplicateControlRootKey,
            "controller and campaign CA must be distinct public keys",
        ));
    }
    if bootstrap_control_roots_are_duplicate(admission_signer, controller) {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::DuplicateControlRootKey,
            "controller and admission signer must be distinct public keys",
        ));
    }
    Ok(())
}

// The roster digest covers all three control roots. Downstream records name the roster only by
// `rosterSha256` (through `CampaignScopeV2`), so two rosters that differ only in their controller
// must not share one digest.
pub(super) fn expected_roster_digest(
    campaign_ca: &Value,
    admission_signer: &Value,
    controller: &Value,
    policy: &str,
) -> Result<String, BootstrapTrustRosterRejection> {
    trust_roster_domain_digest(
        ROSTER_DIGEST_DOMAIN,
        &json!({
            "campaignCa": campaign_ca,
            "admissionSigner": admission_signer,
            "controller": controller,
            "policy": policy,
        }),
        BootstrapTrustRosterRejectionCode::RosterDigestMismatch,
    )
}

pub(super) fn required_trust_roster_signature<'a>(
    recipe: &'a Value,
    field_name: &str,
    missing_code: BootstrapTrustRosterRejectionCode,
) -> Result<&'a Value, BootstrapTrustRosterRejection> {
    let Some(signature) = recipe.get(field_name) else {
        return Err(trust_roster_rejection(
            missing_code,
            format!("trust roster omits {field_name}"),
        ));
    };
    let Some(signature_base64) = signature.get("signatureBase64").and_then(Value::as_str) else {
        return Err(trust_roster_rejection(
            missing_code,
            format!("trust roster {field_name} omits signature bytes"),
        ));
    };
    if signature_base64.is_empty() {
        return Err(trust_roster_rejection(
            missing_code,
            format!("trust roster {field_name} has no signature bytes"),
        ));
    }
    Ok(signature)
}

pub(super) fn verify_control_root_signature(
    signature: &Value,
    root: &VerifiedBootstrapControlRoot,
    preimage: &[u8],
) -> Result<(), BootstrapTrustRosterRejection> {
    let signature_role = trust_roster_text(
        signature,
        "role",
        BootstrapTrustRosterRejectionCode::ControlRootRoleSubstitution,
    )?;
    if signature_role != root.role {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::ControlRootRoleSubstitution,
            format!(
                "{signature_role} signature cannot substitute for {}",
                root.role
            ),
        ));
    }
    let signature_algorithm = trust_roster_text(
        signature,
        "algorithm",
        BootstrapTrustRosterRejectionCode::ControlRootAlgorithmMismatch,
    )?;
    if signature_algorithm != root.algorithm {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::ControlRootAlgorithmMismatch,
            "control-root signature algorithm does not equal its root algorithm",
        ));
    }
    let joined = trust_roster_text(
        signature,
        "keyId",
        BootstrapTrustRosterRejectionCode::ControlRootSpkiRoleMismatch,
    )? == root.key_id
        && trust_roster_text(
            signature,
            "spkiDerBase64",
            BootstrapTrustRosterRejectionCode::ControlRootSpkiRoleMismatch,
        )? == root.spki_der_base64
        && trust_roster_text(
            signature,
            "spkiSha256",
            BootstrapTrustRosterRejectionCode::ControlRootSpkiRoleMismatch,
        )? == root.spki_sha256;
    if !joined {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::ControlRootSpkiRoleMismatch,
            "control-root signature metadata does not exactly join its role-selected root",
        ));
    }
    let signature_bytes = BASE64
        .decode(trust_roster_text(
            signature,
            "signatureBase64",
            BootstrapTrustRosterRejectionCode::SignatureVerificationFailed,
        )?)
        .map_err(|_| {
            trust_roster_rejection(
                BootstrapTrustRosterRejectionCode::SignatureVerificationFailed,
                "control-root signature is not base64",
            )
        })?;

    verify_trusted_bootstrap_signature(&root.key, preimage, &signature_bytes).map_err(|rejection| {
        let code = match rejection {
            TrustedBootstrapSignatureRejection::MalformedTrustedKey(_) => {
                BootstrapTrustRosterRejectionCode::MalformedControlRootSpki
            }
            TrustedBootstrapSignatureRejection::MalformedP256Signature
            | TrustedBootstrapSignatureRejection::P256SignatureNotStrictDer => {
                BootstrapTrustRosterRejectionCode::P256SignatureNotStrictDer
            }
            TrustedBootstrapSignatureRejection::P256SignatureHighS => {
                BootstrapTrustRosterRejectionCode::P256SignatureHighS
            }
            TrustedBootstrapSignatureRejection::RsaPssSaltLengthMismatch => {
                BootstrapTrustRosterRejectionCode::RsaPssSaltLengthMismatch
            }
            _ => BootstrapTrustRosterRejectionCode::SignatureVerificationFailed,
        };
        trust_roster_rejection(
            code,
            format!("control-root signature was rejected by the {rejection:?} arm"),
        )
    })
}

pub(super) fn verify_marker_ceremony_signature(
    signature: &Value,
    marker_ceremony_key: &TrustedBootstrapKey,
    preimage: &[u8],
) -> Result<(), BootstrapTrustRosterRejection> {
    if marker_ceremony_key.role != "HostPromotionProvisioner"
        || marker_ceremony_key.algorithm != "Ed25519"
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
            "HostPromotionProvisioner marker-ceremony keys are restricted to Ed25519",
        ));
    }
    let joined = trust_roster_text(
        signature,
        "role",
        BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
    )? == marker_ceremony_key.role
        && trust_roster_text(
            signature,
            "keyId",
            BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
        )? == marker_ceremony_key.key_id
        && trust_roster_text(
            signature,
            "spkiDerBase64",
            BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
        )? == BASE64.encode(&marker_ceremony_key.spki_der)
        && trust_roster_text(
            signature,
            "spkiSha256",
            BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
        )? == marker_ceremony_key.spki_sha256
        && trust_roster_text(
            signature,
            "algorithm",
            BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
        )? == marker_ceremony_key.algorithm
        && digest(&marker_ceremony_key.spki_der) == marker_ceremony_key.spki_sha256;
    if !joined {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
            "new-marker ceremony signature does not join the local provisioner anchor",
        ));
    }
    let signature_bytes = BASE64
        .decode(trust_roster_text(
            signature,
            "signatureBase64",
            BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
        )?)
        .map_err(|_| {
            trust_roster_rejection(
                BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
                "new-marker ceremony signature is not base64",
            )
        })?;
    verify_trusted_bootstrap_signature(marker_ceremony_key, preimage, &signature_bytes).map_err(
        |rejection| {
            trust_roster_rejection(
                BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
                format!("new-marker ceremony signature was rejected by the {rejection:?} arm"),
            )
        },
    )
}

pub(super) fn verify_bootstrap_trust_roster_genesis(
    recipe: &Value,
    carrier_sha256: &str,
    active_marker: &VerifiedLocalActiveCampaignMarker,
) -> Result<VerifiedBootstrapTrustRoster, BootstrapTrustRosterRejection> {
    let active_marker_digest = active_marker.active_marker_digest.as_str();
    const FIELDS: &[&str] = &[
        "schemaVersion",
        "tag",
        "activeMarkerDigest",
        "rosterVersion",
        "campaignCa",
        "admissionSigner",
        "controller",
        "policy",
        "observedPriorRosterReceipt",
        "observedPriorRosterHead",
        "rosterSha256",
        "rosterGenesisRecipeSha256",
        "campaignCaSignature",
        "admissionSignerSignature",
        "controllerPopSignature",
    ];
    trust_roster_has_only_fields(recipe, FIELDS)?;
    if trust_roster_text(
        recipe,
        "schemaVersion",
        BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
    )? != "chaos.bootstrap-trust-roster-genesis-recipe/v2"
        || trust_roster_text(
            recipe,
            "tag",
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
        )? != "BootstrapTrustRosterGenesisRecipe"
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
            "first roster record is not the genesis recipe",
        ));
    }
    if trust_roster_text(
        recipe,
        "activeMarkerDigest",
        BootstrapTrustRosterRejectionCode::GenesisMarkerMismatch,
    )? != active_marker_digest
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::GenesisMarkerMismatch,
            "genesis activeMarkerDigest does not equal the independently read local marker",
        ));
    }
    if trust_roster_u64(
        recipe,
        "rosterVersion",
        BootstrapTrustRosterRejectionCode::GenesisRosterVersionMismatch,
    )? != 1
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::GenesisRosterVersionMismatch,
            "genesis rosterVersion must equal one",
        ));
    }
    let policy = trust_roster_text(
        recipe,
        "policy",
        BootstrapTrustRosterRejectionCode::RosterPolicyMismatch,
    )?;
    if policy != CONTROL_ROOT_POLICY {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::RosterPolicyMismatch,
            "genesis policy is not the fixed two-of-two plus marker-ceremony policy",
        ));
    }
    let campaign_ca_value = recipe.get("campaignCa").ok_or_else(|| {
        trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
            "genesis omits campaignCa",
        )
    })?;
    let admission_signer_value = recipe.get("admissionSigner").ok_or_else(|| {
        trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
            "genesis omits admissionSigner",
        )
    })?;
    let controller_value = recipe.get("controller").ok_or_else(|| {
        trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
            "genesis omits controller",
        )
    })?;
    let campaign_ca = parse_bootstrap_control_root(campaign_ca_value, "CampaignCa")?;
    let admission_signer = parse_bootstrap_control_root(admission_signer_value, "AdmissionSigner")?;
    // Parsing under the Controller role refuses any other role and any algorithm but Ed25519.
    let controller = parse_bootstrap_control_root(controller_value, "Controller")?;
    if bootstrap_control_roots_are_duplicate(&campaign_ca, &admission_signer) {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::DuplicateControlRootKey,
            "campaign CA and admission signer must be distinct public keys",
        ));
    }
    require_distinct_controller_root(&controller, &campaign_ca, &admission_signer)?;
    let roster_sha256 = expected_roster_digest(
        campaign_ca_value,
        admission_signer_value,
        controller_value,
        policy,
    )?;
    if trust_roster_text(
        recipe,
        "rosterSha256",
        BootstrapTrustRosterRejectionCode::RosterDigestMismatch,
    )? != roster_sha256
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::RosterDigestMismatch,
            "genesis rosterSha256 does not cover the exact roots and policy",
        ));
    }
    let recipe_without_digest_and_signatures = trust_roster_without_fields(
        recipe,
        &[
            "rosterGenesisRecipeSha256",
            "campaignCaSignature",
            "admissionSignerSignature",
            "controllerPopSignature",
        ],
    )?;
    let expected_recipe_digest = trust_roster_domain_digest(
        ROSTER_GENESIS_RECIPE_DIGEST_DOMAIN,
        &recipe_without_digest_and_signatures,
        BootstrapTrustRosterRejectionCode::RecipeDigestMismatch,
    )?;
    if trust_roster_text(
        recipe,
        "rosterGenesisRecipeSha256",
        BootstrapTrustRosterRejectionCode::RecipeDigestMismatch,
    )? != expected_recipe_digest
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::RecipeDigestMismatch,
            "genesis recipe digest does not cover every field before the digest",
        ));
    }
    let campaign_ca_signature = required_trust_roster_signature(
        recipe,
        "campaignCaSignature",
        BootstrapTrustRosterRejectionCode::MissingCampaignCaSignature,
    )?;
    let admission_signer_signature = required_trust_roster_signature(
        recipe,
        "admissionSignerSignature",
        BootstrapTrustRosterRejectionCode::MissingAdmissionSignerSignature,
    )?;
    let controller_pop_signature = required_trust_roster_signature(
        recipe,
        "controllerPopSignature",
        BootstrapTrustRosterRejectionCode::MissingControllerPopSignature,
    )?;
    // The campaign CA and admission signer signatures cover the recipe with every signature field
    // removed, controller possession signature included. What they sign therefore contains the
    // controller root and the recipe digest over it, but not the possession signature.
    let signed_recipe = trust_roster_without_fields(
        recipe,
        &[
            "campaignCaSignature",
            "admissionSignerSignature",
            "controllerPopSignature",
        ],
    )?;
    verify_control_root_signature(
        campaign_ca_signature,
        &campaign_ca,
        &trust_roster_signature_preimage(
            ROSTER_GENESIS_CAMPAIGN_CA_SIGNATURE_DOMAIN,
            &signed_recipe,
        )?,
    )?;
    verify_control_root_signature(
        admission_signer_signature,
        &admission_signer,
        &trust_roster_signature_preimage(
            ROSTER_GENESIS_ADMISSION_SIGNER_SIGNATURE_DOMAIN,
            &signed_recipe,
        )?,
    )?;
    // The controller's proof of possession covers the same preimage as the two authority signatures
    // under its own domain. It proves the controller key is held; it authorizes nothing, and the
    // 2-of-2 above stays the only genesis authority.
    verify_control_root_signature(
        controller_pop_signature,
        &controller,
        &trust_roster_signature_preimage(
            ROSTER_GENESIS_CONTROLLER_POP_SIGNATURE_DOMAIN,
            &signed_recipe,
        )?,
    )?;
    // The local marker names the current CampaignCa and AdmissionSigner. Without these two checks a
    // genesis signed 2-of-2 by two other valid keys, carrying this marker's activeMarkerDigest,
    // would found the roster on roots the marker never trusted. The marker has no CampaignCa key ID
    // or algorithm, so the CampaignCa binding is its exact SPKI and digest; the parsed root has
    // already checked that its algorithm describes that SPKI.
    if campaign_ca.spki_der_base64 != active_marker.campaign_ca.spki_der_base64
        || campaign_ca.spki_sha256 != active_marker.campaign_ca.spki_sha256
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::GenesisCampaignCaMarkerMismatch,
            "genesis campaignCa is not the CampaignCa named by the local marker",
        ));
    }
    if admission_signer.key_id != active_marker.admission_signer.key_id
        || admission_signer.spki_der_base64 != active_marker.admission_signer.spki_der_base64
        || admission_signer.spki_sha256 != active_marker.admission_signer.spki_sha256
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::GenesisAdmissionSignerMarkerMismatch,
            "genesis admissionSigner is not the AdmissionSigner named by the local marker",
        ));
    }
    Ok(VerifiedBootstrapTrustRoster {
        roster_version: 1,
        active_marker_digest: active_marker_digest.to_owned(),
        roster_sha256,
        campaign_ca,
        admission_roots: vec![admission_signer.clone()],
        admission_signer,
        controller,
        carrier_sha256: carrier_sha256.to_owned(),
    })
}

pub(super) fn verify_bootstrap_trust_roster_rotation(
    prior: VerifiedBootstrapTrustRoster,
    recipe: &Value,
    carrier_sha256: &str,
    active_marker_digest: &str,
    marker_ceremony_key: &TrustedBootstrapKey,
) -> Result<VerifiedBootstrapTrustRoster, BootstrapTrustRosterRejection> {
    const FIELDS: &[&str] = &[
        "schemaVersion",
        "tag",
        "oldRosterVersion",
        "oldRosterSha256",
        "oldRoster",
        "newRosterVersion",
        "newActiveMarkerDigest",
        "newCampaignCa",
        "newAdmissionSigner",
        "newController",
        "newPolicy",
        "newRosterSha256",
        "observedPriorRosterReceipt",
        "observedPriorRosterHead",
        "rosterRotationRecipeSha256",
        "oldCampaignCaSignature",
        "oldAdmissionSignerSignature",
        "newMarkerCeremonySignature",
        "newControllerPopSignature",
    ];
    trust_roster_has_only_fields(recipe, FIELDS)?;
    if trust_roster_text(
        recipe,
        "schemaVersion",
        BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
    )? != "chaos.bootstrap-trust-roster-rotation-recipe/v2"
        || trust_roster_text(
            recipe,
            "tag",
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
        )? != "BootstrapTrustRosterRotationRecipe"
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
            "non-initial roster record is not a rotation recipe",
        ));
    }
    let old_campaign_ca_signature = required_trust_roster_signature(
        recipe,
        "oldCampaignCaSignature",
        BootstrapTrustRosterRejectionCode::MissingOldCampaignCaSignature,
    )?;
    let old_admission_signer_signature = required_trust_roster_signature(
        recipe,
        "oldAdmissionSignerSignature",
        BootstrapTrustRosterRejectionCode::MissingOldAdmissionSignerSignature,
    )?;
    let new_marker_ceremony_signature = required_trust_roster_signature(
        recipe,
        "newMarkerCeremonySignature",
        BootstrapTrustRosterRejectionCode::MissingNewMarkerCeremonySignature,
    )?;
    let new_controller_pop_signature = required_trust_roster_signature(
        recipe,
        "newControllerPopSignature",
        BootstrapTrustRosterRejectionCode::MissingNewControllerPopSignature,
    )?;

    let old_roster = recipe.get("oldRoster").ok_or_else(|| {
        trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
            "rotation omits oldRoster",
        )
    })?;
    let old_roster_object = trust_roster_object(
        old_roster,
        BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
        "rotation oldRoster",
    )?;
    let old_roster_matches = trust_roster_u64(
        recipe,
        "oldRosterVersion",
        BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
    )? == prior.roster_version
        && trust_roster_text(
            recipe,
            "oldRosterSha256",
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
        )? == prior.roster_sha256
        && trust_roster_text(
            old_roster,
            "carrierSha256",
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
        )? == prior.carrier_sha256
        && recipe.get("observedPriorRosterReceipt") == old_roster_object.get("receipt")
        && recipe.get("observedPriorRosterHead") == old_roster_object.get("head");
    if !old_roster_matches {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
            "rotation does not bind the exact old roster carrier, receipt, and head",
        ));
    }
    let expected_version = prior.roster_version.checked_add(1).ok_or_else(|| {
        trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
            "old roster version cannot be incremented",
        )
    })?;
    if trust_roster_u64(
        recipe,
        "newRosterVersion",
        BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
    )? != expected_version
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
            "newRosterVersion does not equal oldRosterVersion plus one",
        ));
    }
    if trust_roster_text(
        recipe,
        "newActiveMarkerDigest",
        BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
    )? != active_marker_digest
        || prior.active_marker_digest != active_marker_digest
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
            "rotation marker does not equal the independently read local marker",
        ));
    }
    let policy = trust_roster_text(
        recipe,
        "newPolicy",
        BootstrapTrustRosterRejectionCode::RosterPolicyMismatch,
    )?;
    if policy != CONTROL_ROOT_POLICY {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::RosterPolicyMismatch,
            "rotation policy is not the fixed two-of-two plus marker-ceremony policy",
        ));
    }
    let campaign_ca_value = recipe.get("newCampaignCa").ok_or_else(|| {
        trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
            "rotation omits newCampaignCa",
        )
    })?;
    let admission_signer_value = recipe.get("newAdmissionSigner").ok_or_else(|| {
        trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
            "rotation omits newAdmissionSigner",
        )
    })?;
    let controller_value = recipe.get("newController").ok_or_else(|| {
        trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
            "rotation omits newController",
        )
    })?;
    let campaign_ca = parse_bootstrap_control_root(campaign_ca_value, "CampaignCa")?;
    let admission_signer = parse_bootstrap_control_root(admission_signer_value, "AdmissionSigner")?;
    let controller = parse_bootstrap_control_root(controller_value, "Controller")?;
    if bootstrap_control_roots_are_duplicate(&campaign_ca, &admission_signer) {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::DuplicateControlRootKey,
            "new campaign CA and admission signer must be distinct public keys",
        ));
    }
    require_distinct_controller_root(&controller, &campaign_ca, &admission_signer)?;
    let roster_sha256 = expected_roster_digest(
        campaign_ca_value,
        admission_signer_value,
        controller_value,
        policy,
    )?;
    if trust_roster_text(
        recipe,
        "newRosterSha256",
        BootstrapTrustRosterRejectionCode::RosterDigestMismatch,
    )? != roster_sha256
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::RosterDigestMismatch,
            "newRosterSha256 does not cover the exact new roots and policy",
        ));
    }
    let recipe_without_digest_and_signatures = trust_roster_without_fields(
        recipe,
        &[
            "rosterRotationRecipeSha256",
            "oldCampaignCaSignature",
            "oldAdmissionSignerSignature",
            "newMarkerCeremonySignature",
            "newControllerPopSignature",
        ],
    )?;
    let expected_recipe_digest = trust_roster_domain_digest(
        ROSTER_ROTATION_RECIPE_DIGEST_DOMAIN,
        &recipe_without_digest_and_signatures,
        BootstrapTrustRosterRejectionCode::RecipeDigestMismatch,
    )?;
    if trust_roster_text(
        recipe,
        "rosterRotationRecipeSha256",
        BootstrapTrustRosterRejectionCode::RecipeDigestMismatch,
    )? != expected_recipe_digest
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::RecipeDigestMismatch,
            "rotation recipe digest does not cover every field before the digest",
        ));
    }
    let signed_recipe = trust_roster_without_fields(
        recipe,
        &[
            "oldCampaignCaSignature",
            "oldAdmissionSignerSignature",
            "newMarkerCeremonySignature",
            "newControllerPopSignature",
        ],
    )?;
    verify_control_root_signature(
        old_campaign_ca_signature,
        &prior.campaign_ca,
        &trust_roster_signature_preimage(
            ROSTER_ROTATION_OLD_CAMPAIGN_CA_SIGNATURE_DOMAIN,
            &signed_recipe,
        )?,
    )?;
    verify_control_root_signature(
        old_admission_signer_signature,
        &prior.admission_signer,
        &trust_roster_signature_preimage(
            ROSTER_ROTATION_OLD_ADMISSION_SIGNER_SIGNATURE_DOMAIN,
            &signed_recipe,
        )?,
    )?;
    verify_marker_ceremony_signature(
        new_marker_ceremony_signature,
        marker_ceremony_key,
        &trust_roster_signature_preimage(
            ROSTER_ROTATION_NEW_MARKER_CEREMONY_SIGNATURE_DOMAIN,
            &signed_recipe,
        )?,
    )?;
    // The new controller proves possession of its key. The old controller signs nothing here, so
    // losing it never blocks rotation, and this proof is not one of the rotation's authorities.
    verify_control_root_signature(
        new_controller_pop_signature,
        &controller,
        &trust_roster_signature_preimage(
            ROSTER_ROTATION_NEW_CONTROLLER_POP_SIGNATURE_DOMAIN,
            &signed_recipe,
        )?,
    )?;

    let mut admission_roots = prior.admission_roots;
    admission_roots.push(admission_signer.clone());
    // `prior.controller` is dropped here: the new controller replaces it rather than joining a list.
    Ok(VerifiedBootstrapTrustRoster {
        roster_version: expected_version,
        active_marker_digest: active_marker_digest.to_owned(),
        roster_sha256,
        campaign_ca,
        admission_signer,
        admission_roots,
        controller,
        carrier_sha256: carrier_sha256.to_owned(),
    })
}

pub(super) fn verify_bootstrap_trust_roster_sequence(
    roster_frames: &[&AccumulatedBootstrapFrame],
    local_anchors: BootstrapTrustRosterLocalAnchors<'_>,
) -> Result<VerifiedBootstrapTrustRoster, BootstrapTrustRosterRejection> {
    let active_marker_digest = &local_anchors.active_marker.active_marker_digest;
    let mut verified = None;
    for (index, frame) in roster_frames.iter().enumerate() {
        verified = Some(if index == 0 {
            verify_bootstrap_trust_roster_genesis(
                &frame.payload,
                &frame.payload_sha256,
                local_anchors.active_marker,
            )?
        } else {
            verify_bootstrap_trust_roster_rotation(
                verified.take().ok_or_else(|| {
                    trust_roster_rejection(
                        BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
                        "rotation has no verified predecessor roster",
                    )
                })?,
                &frame.payload,
                &frame.payload_sha256,
                active_marker_digest,
                local_anchors.marker_ceremony_key,
            )?
        });
    }
    verified.ok_or_else(|| {
        trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
            "accumulated epoch contains no trust roster record",
        )
    })
}

pub(super) fn selected_bootstrap_roster_carrier_vectors(
    accumulated: &AccumulatedBootstrapEpochFrames,
) -> UnverifiedBootstrapRosterCarrierVectors<'_> {
    let carriers: Vec<_> = accumulated
        .prior_frames
        .iter()
        .filter(|frame| frame.frame_kind == "RosterRecord")
        .collect();
    let digests = carriers
        .iter()
        .map(|frame| frame.payload_sha256.clone())
        .collect();
    UnverifiedBootstrapRosterCarrierVectors { carriers, digests }
}

pub(super) fn bootstrap_roster_vector_cardinality_rejection(
    rejection: VerifiedBoundedVectorCardinalityRejection,
    vector_name: &str,
) -> BootstrapRosterCarrierVerificationRejection {
    let (code, relation) = match rejection {
        VerifiedBoundedVectorCardinalityRejection::BelowMinimum => (
            BootstrapRosterCarrierVectorRejectionCode::CardinalityBelowMinimum,
            "below its minimum of one",
        ),
        VerifiedBoundedVectorCardinalityRejection::AboveMaximum => (
            BootstrapRosterCarrierVectorRejectionCode::CardinalityAboveMaximum,
            "above its maximum of four",
        ),
    };
    BootstrapRosterCarrierVerificationRejection::Vector(roster_carrier_vector_rejection(
        code,
        format!("{vector_name} cardinality is {relation}"),
    ))
}

pub(super) fn verify_bootstrap_roster_carrier_vectors(
    selected: UnverifiedBootstrapRosterCarrierVectors<'_>,
    local_anchors: BootstrapTrustRosterLocalAnchors<'_>,
) -> Result<VerifiedBootstrapRosterCarrierVectors, BootstrapRosterCarrierVerificationRejection> {
    if selected.carriers.len() != selected.digests.len() {
        return Err(BootstrapRosterCarrierVerificationRejection::Vector(
            roster_carrier_vector_rejection(
                BootstrapRosterCarrierVectorRejectionCode::VectorLengthMismatch,
                format!(
                    "roster byte vector has {} elements but its digest vector has {}",
                    selected.carriers.len(),
                    selected.digests.len()
                ),
            ),
        ));
    }

    let mut carriers = Vec::with_capacity(selected.carriers.len());
    let mut digests = Vec::with_capacity(selected.digests.len());
    for (index, (frame, claimed_digest)) in
        selected.carriers.iter().zip(&selected.digests).enumerate()
    {
        if frame.frame_kind != "RosterRecord" {
            return Err(BootstrapRosterCarrierVerificationRejection::Vector(
                roster_carrier_vector_rejection(
                    BootstrapRosterCarrierVectorRejectionCode::FrameClassMismatch,
                    format!(
                        "roster carrier {index} has frame class {}",
                        frame.frame_kind
                    ),
                ),
            ));
        }
        let fixed_route = matches!(
            (
                frame.registration_id.as_str(),
                frame.schema_id.as_str(),
                frame.encoding.as_str(),
            ),
            (
                "schema.bootstrap-trust-roster-genesis-recipe",
                "chaos.bootstrap-trust-roster-genesis-recipe/v2",
                "CanonicalJson",
            ) | (
                "schema.bootstrap-trust-roster-rotation-recipe",
                "chaos.bootstrap-trust-roster-rotation-recipe/v2",
                "CanonicalJson",
            )
        );
        if !fixed_route {
            return Err(BootstrapRosterCarrierVerificationRejection::Vector(
                roster_carrier_vector_rejection(
                    BootstrapRosterCarrierVectorRejectionCode::SchemaRouteMismatch,
                    format!("roster carrier {index} does not use either catalog roster route"),
                ),
            ));
        }
        if frame.payload_bytes.len() > MAX_BOOTSTRAP_ROSTER_CARRIER_BYTES {
            return Err(BootstrapRosterCarrierVerificationRejection::Vector(
                roster_carrier_vector_rejection(
                    BootstrapRosterCarrierVectorRejectionCode::CapExceeded,
                    format!(
                        "roster carrier {index} has {} bytes; its inclusive cap is {}",
                        frame.payload_bytes.len(),
                        MAX_BOOTSTRAP_ROSTER_CARRIER_BYTES
                    ),
                ),
            ));
        }
        let exact_digest = digest(&frame.payload_bytes);
        if frame.payload_sha256 != exact_digest || claimed_digest != &exact_digest {
            return Err(BootstrapRosterCarrierVerificationRejection::Vector(
                roster_carrier_vector_rejection(
                    BootstrapRosterCarrierVectorRejectionCode::ElementDigestMismatch,
                    format!(
                        "roster carrier {index} payloadSha256 and digest-vector element must both hash its exact bytes"
                    ),
                ),
            ));
        }
        carriers.push(CanonicalBytesV2 {
            bytes: frame.payload_bytes.clone(),
            verified_projection: RosterCarrierAuthorityProjection,
            binding: PhantomData,
        });
        digests.push(Sha256(Sha256Hasher::digest(&frame.payload_bytes).into()));
    }

    let roster_carriers = VerifiedBoundedVector::try_new(carriers).map_err(|error| {
        bootstrap_roster_vector_cardinality_rejection(error, "roster carrier vector")
    })?;
    let roster_carrier_digests = VerifiedBoundedVector::try_new(digests).map_err(|error| {
        bootstrap_roster_vector_cardinality_rejection(error, "roster digest vector")
    })?;
    let final_roster = verify_bootstrap_trust_roster_sequence(&selected.carriers, local_anchors)
        .map_err(BootstrapRosterCarrierVerificationRejection::TrustRoster)?;

    Ok(VerifiedBootstrapRosterCarrierVectors {
        roster_carriers,
        roster_carrier_digests,
        final_roster,
    })
}

pub(super) fn verify_bootstrap_roster_carriers(
    accumulated: &AccumulatedBootstrapEpochFrames,
    local_anchors: BootstrapTrustRosterLocalAnchors<'_>,
) -> Result<VerifiedBootstrapRosterCarrierVectors, BootstrapRosterCarrierVerificationRejection> {
    // Because the accumulator accepts only 1..4 roster frames, the selector cannot receive an empty
    // or over-limit roster. It also selects only roster frames, so `FrameClassMismatch` cannot occur.
    let selected = selected_bootstrap_roster_carrier_vectors(accumulated);
    // `VectorLengthMismatch` cannot occur because the selector emits exactly one digest copied from
    // each selected frame. The bootstrap-v2 parser also validates payloadSha256 against the decoded
    // bytes and enforces cap.frame.roster-record, preventing `ElementDigestMismatch` and
    // `CapExceeded`. Its generated dispatch table permits only genesis and rotation routes for
    // RosterRecord, preventing `SchemaRouteMismatch`. The lower verifier keeps every check because
    // other code in this module can construct its input directly.
    verify_bootstrap_roster_carrier_vectors(selected, local_anchors)
}

pub(super) fn verify_bootstrap_trust_roster(
    accumulated: &AccumulatedBootstrapEpochFrames,
    local_anchors: BootstrapTrustRosterLocalAnchors<'_>,
) -> Result<VerifiedBootstrapTrustRoster, BootstrapTrustRosterRejection> {
    let selected = selected_bootstrap_roster_carrier_vectors(accumulated);
    verify_bootstrap_trust_roster_sequence(&selected.carriers, local_anchors)
}
