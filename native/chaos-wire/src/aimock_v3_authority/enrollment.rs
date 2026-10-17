use super::*;

pub(super) fn long_lived_recipe_rejection(
    code: LongLivedRecipeRejectionCode,
    detail: impl Into<String>,
) -> LongLivedRecipeRejection {
    LongLivedRecipeRejection {
        code,
        detail: detail.into(),
    }
}

impl LongLivedRecipeKind {
    pub(super) fn kind(self) -> &'static str {
        match self {
            Self::Machine => "Machine",
            Self::Runner => "Runner",
            Self::HostWitness => "HostWitness",
        }
    }

    pub(super) fn schema_version(self) -> &'static str {
        match self {
            Self::Machine => "chaos.long-lived-machine-enrollment-recipe/v2",
            Self::Runner => "chaos.long-lived-runner-enrollment-recipe/v2",
            Self::HostWitness => "chaos.long-lived-host-witness-enrollment-recipe/v2",
        }
    }

    pub(super) fn carrier_schema_version(self) -> &'static str {
        match self {
            Self::Machine => "chaos.long-lived-machine-enrollment/v2",
            Self::Runner => "chaos.long-lived-runner-enrollment/v2",
            Self::HostWitness => "chaos.long-lived-host-witness-enrollment/v2",
        }
    }

    pub(super) fn ledger_id(self) -> &'static str {
        match self {
            Self::Machine => "host-promotion-machine-enrollment.v2.jsonl",
            Self::Runner => "host-promotion-runner-enrollment.v2.jsonl",
            Self::HostWitness => "host-promotion-host-witness-enrollment.v2.jsonl",
        }
    }

    pub(super) fn ledger_path(self) -> &'static str {
        match self {
            Self::Machine => "/var/lib/cortexkit-chaos/host-promotion-machine-enrollment.v2.jsonl",
            Self::Runner => "/var/lib/cortexkit-chaos/host-promotion-runner-enrollment.v2.jsonl",
            Self::HostWitness => {
                "/var/lib/cortexkit-chaos/host-promotion-host-witness-enrollment.v2.jsonl"
            }
        }
    }

    pub(super) fn binding_index(self) -> usize {
        match self {
            Self::Machine => 0,
            Self::Runner => 1,
            Self::HostWitness => 2,
        }
    }

    pub(super) fn carrier_schema_source(self) -> &'static str {
        match self {
            Self::Machine => LONG_LIVED_MACHINE_ENROLLMENT_RECORD_SCHEMA,
            Self::Runner => LONG_LIVED_RUNNER_ENROLLMENT_RECORD_SCHEMA,
            Self::HostWitness => LONG_LIVED_HOST_WITNESS_ENROLLMENT_RECORD_SCHEMA,
        }
    }

    pub(super) fn tag(self) -> &'static str {
        match self {
            Self::Machine => "LongLivedMachineEnrollmentRecipe",
            Self::Runner => "LongLivedRunnerEnrollmentRecipe",
            Self::HostWitness => "LongLivedHostWitnessEnrollmentRecipe",
        }
    }

    pub(super) fn schema_source(self) -> &'static str {
        match self {
            Self::Machine => LONG_LIVED_MACHINE_ENROLLMENT_RECIPE_SCHEMA,
            Self::Runner => LONG_LIVED_RUNNER_ENROLLMENT_RECIPE_SCHEMA,
            Self::HostWitness => LONG_LIVED_HOST_WITNESS_ENROLLMENT_RECIPE_SCHEMA,
        }
    }

    pub(super) fn recipe_digest_field(self) -> &'static str {
        match self {
            Self::Machine => "longLivedMachineEnrollmentRecipeSha256",
            Self::Runner => "longLivedRunnerEnrollmentRecipeSha256",
            Self::HostWitness => "longLivedHostWitnessEnrollmentRecipeSha256",
        }
    }

    pub(super) fn recipe_digest_domain(self) -> &'static str {
        match self {
            Self::Machine => LONG_LIVED_MACHINE_RECIPE_DIGEST_DOMAIN,
            Self::Runner => LONG_LIVED_RUNNER_RECIPE_DIGEST_DOMAIN,
            Self::HostWitness => LONG_LIVED_HOST_WITNESS_RECIPE_DIGEST_DOMAIN,
        }
    }

    pub(super) fn provisioner_domain(self) -> &'static str {
        match self {
            Self::Machine => LONG_LIVED_MACHINE_PROVISIONER_DOMAIN,
            Self::Runner => LONG_LIVED_RUNNER_PROVISIONER_DOMAIN,
            Self::HostWitness => LONG_LIVED_HOST_WITNESS_PROVISIONER_DOMAIN,
        }
    }

    pub(super) fn subject_pop_digest_domain(self) -> Option<&'static str> {
        match self {
            Self::Machine => None,
            Self::Runner => Some(LONG_LIVED_RUNNER_SUBJECT_POP_DIGEST_DOMAIN),
            Self::HostWitness => Some(LONG_LIVED_HOST_WITNESS_SUBJECT_POP_DIGEST_DOMAIN),
        }
    }

    pub(super) fn subject_pop_domain(self) -> Option<&'static str> {
        match self {
            Self::Machine => None,
            Self::Runner => Some(LONG_LIVED_RUNNER_SUBJECT_POP_DOMAIN),
            Self::HostWitness => Some(LONG_LIVED_HOST_WITNESS_SUBJECT_POP_DOMAIN),
        }
    }

    pub(super) fn fields(self) -> &'static [&'static str] {
        const MACHINE: &[&str] = &[
            "schemaVersion",
            "tag",
            "kind",
            "provisioningAnchorId",
            "provisioningAnchorGeneration",
            "provisioningAnchorSha256",
            "provisionerKeyDigest",
            "machineIdSha256",
            "bootId",
            "nodeUid",
            "hostIncarnation",
            "enrollmentId",
            "enrollmentEpoch",
            "validity",
            "observedPriorLedgerReceipt",
            "observedPriorLedgerHead",
            "longLivedMachineEnrollmentRecipeSha256",
            "provisionerSignature",
        ];
        const SUBJECT: &[&str] = &[
            "schemaVersion",
            "tag",
            "kind",
            "provisioningAnchorId",
            "provisioningAnchorGeneration",
            "provisioningAnchorSha256",
            "provisionerKeyDigest",
            "machineIdSha256",
            "bootId",
            "nodeUid",
            "hostIncarnation",
            "enrollmentId",
            "enrollmentEpoch",
            "subject",
            "subjectKey",
            "subjectPopChallengeBase64",
            "subjectPopChallengeSha256",
            "validity",
            "observedPriorLedgerReceipt",
            "observedPriorLedgerHead",
            "subjectPopSha256",
            "subjectPopSignature",
            "longLivedRunnerEnrollmentRecipeSha256",
            "provisionerSignature",
        ];
        const HOST_WITNESS: &[&str] = &[
            "schemaVersion",
            "tag",
            "kind",
            "provisioningAnchorId",
            "provisioningAnchorGeneration",
            "provisioningAnchorSha256",
            "provisionerKeyDigest",
            "machineIdSha256",
            "bootId",
            "nodeUid",
            "hostIncarnation",
            "enrollmentId",
            "enrollmentEpoch",
            "subject",
            "subjectKey",
            "subjectPopChallengeBase64",
            "subjectPopChallengeSha256",
            "validity",
            "observedPriorLedgerReceipt",
            "observedPriorLedgerHead",
            "subjectPopSha256",
            "subjectPopSignature",
            "longLivedHostWitnessEnrollmentRecipeSha256",
            "provisionerSignature",
        ];
        match self {
            Self::Machine => MACHINE,
            Self::Runner => SUBJECT,
            Self::HostWitness => HOST_WITNESS,
        }
    }
}

pub(super) fn recipe_value_text<'a>(
    value: &'a Value,
    field_name: &str,
    code: LongLivedRecipeRejectionCode,
) -> Result<&'a str, LongLivedRecipeRejection> {
    value
        .get(field_name)
        .and_then(Value::as_str)
        .ok_or_else(|| long_lived_recipe_rejection(code, format!("{field_name} must be text")))
}

pub(super) fn strict_canonical_recipe_json(
    bytes: &[u8],
    maximum: usize,
    code: LongLivedRecipeRejectionCode,
) -> Result<Value, LongLivedRecipeRejection> {
    if bytes.is_empty() || bytes.len() > maximum {
        return Err(long_lived_recipe_rejection(
            code,
            "long-lived enrollment JSON exceeds its exact byte cap",
        ));
    }
    match canonicalize_bootstrap_v2_for_parity(
        bytes,
        BootstrapV2SourceFormatForParity::CanonicalJson,
    ) {
        BootstrapV2CanonicalizationResultForParity::Canonicalized {
            canonical_bytes, ..
        } if canonical_bytes == bytes => serde_json::from_slice(bytes).map_err(|error| {
            long_lived_recipe_rejection(code, format!("enrollment JSON cannot be parsed: {error}"))
        }),
        BootstrapV2CanonicalizationResultForParity::Canonicalized { .. }
        | BootstrapV2CanonicalizationResultForParity::Rejected { .. } => Err(
            long_lived_recipe_rejection(code, "enrollment JSON is not exact CanonicalJsonV2"),
        ),
    }
}

pub(super) fn canonical_recipe_wrapper_bytes(
    wrapper: &Value,
    expected_schema: &str,
    maximum: usize,
) -> Result<Vec<u8>, LongLivedRecipeRejection> {
    const FIELDS: &[&str] = &[
        "schemaVersion",
        "schemaId",
        "encoding",
        "bytesBase64",
        "byteLength",
        "sha256",
    ];
    let object = wrapper.as_object().ok_or_else(|| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::CanonicalBytesWrapperMismatch,
            "long-lived enrollment CanonicalBytesV2 wrapper is not an object",
        )
    })?;
    let actual = object.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected = FIELDS.iter().copied().collect::<BTreeSet<_>>();
    if actual != expected
        || object.get("schemaVersion").and_then(Value::as_str) != Some("chaos.canonical-bytes/v2")
        || object.get("schemaId").and_then(Value::as_str) != Some(expected_schema)
        || object.get("encoding").and_then(Value::as_str) != Some("CanonicalJson")
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::CanonicalBytesWrapperMismatch,
            "long-lived enrollment CanonicalBytesV2 metadata is not exact",
        ));
    }
    let encoded = object
        .get("bytesBase64")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let bytes = BASE64.decode(encoded).map_err(|_| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::CanonicalBytesWrapperMismatch,
            "long-lived enrollment wrapper bytes are not base64",
        )
    })?;
    if BASE64.encode(&bytes) != encoded
        || bytes.len() > maximum
        || object.get("byteLength").and_then(Value::as_u64) != u64::try_from(bytes.len()).ok()
        || object.get("sha256").and_then(Value::as_str) != Some(digest(&bytes).as_str())
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::CanonicalBytesWrapperMismatch,
            "long-lived enrollment CanonicalBytesV2 bytes, length, or digest drifted",
        ));
    }
    Ok(bytes)
}

pub(super) fn recipe_from_enrollment_carrier(
    carrier_wrapper: &Value,
    kind: LongLivedRecipeKind,
) -> Result<Value, LongLivedRecipeRejection> {
    let carrier_bytes = canonical_recipe_wrapper_bytes(
        carrier_wrapper,
        kind.carrier_schema_version(),
        MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES,
    )?;
    let carrier = strict_canonical_recipe_json(
        &carrier_bytes,
        MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES,
        LongLivedRecipeRejectionCode::CarrierInvalidJson,
    )?;
    let carrier = carrier.as_object().ok_or_else(|| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::CarrierInvalidJson,
            "long-lived enrollment carrier is not an object",
        )
    })?;
    if carrier.contains_key("signedRecipe") {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::UnsignedSignedRecipe,
            "signedRecipe is not a signed enrollment carrier field",
        ));
    }
    let recipe_wrapper = carrier.get("recipe").ok_or_else(|| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::RecipeMissing,
            "long-lived enrollment carrier has no complete recipe",
        )
    })?;
    let recipe_bytes = canonical_recipe_wrapper_bytes(
        recipe_wrapper,
        kind.schema_version(),
        MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES,
    )?;
    strict_canonical_recipe_json(
        &recipe_bytes,
        MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES,
        LongLivedRecipeRejectionCode::RecipeInvalidJson,
    )
}

pub(super) fn witness_recipe_from_authority(
    authority: &Value,
    authority_field: &str,
    kind: LongLivedRecipeKind,
) -> Result<Value, LongLivedRecipeRejection> {
    let witness_bytes = canonical_recipe_wrapper_bytes(
        authority.get(authority_field).unwrap_or(&Value::Null),
        "chaos.host-promotion-witness/v2",
        MAX_HOST_PROMOTION_AUTHORITY_BYTES,
    )?;
    let witness = strict_canonical_recipe_json(
        &witness_bytes,
        MAX_HOST_PROMOTION_AUTHORITY_BYTES,
        LongLivedRecipeRejectionCode::CarrierInvalidJson,
    )?;
    if witness.get("witnessRole").and_then(Value::as_str) != Some(kind.kind()) {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::WitnessRoleMismatch,
            format!(
                "{authority_field} does not carry the {} witness arm",
                kind.kind()
            ),
        ));
    }
    recipe_from_enrollment_carrier(
        witness.get("longLivedEnrollment").unwrap_or(&Value::Null),
        kind,
    )
}

pub(super) fn assert_recipe_top_level_shape(
    recipe: &Value,
    kind: LongLivedRecipeKind,
) -> Result<(), LongLivedRecipeRejection> {
    let object = recipe.as_object().ok_or_else(|| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::RecipeSchemaViolation,
            "long-lived enrollment recipe is not an object",
        )
    })?;
    if object.get("schemaVersion").and_then(Value::as_str) != Some(kind.schema_version()) {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SchemaVersionMismatch,
            format!("{} recipe schemaVersion is not exact", kind.kind()),
        ));
    }
    if object.get("tag").and_then(Value::as_str) != Some(kind.tag()) {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::TagMismatch,
            format!("{} recipe tag is not exact", kind.kind()),
        ));
    }
    if object.get("kind").and_then(Value::as_str) != Some(kind.kind()) {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::KindMismatch,
            format!("{} recipe kind is not exact", kind.kind()),
        ));
    }
    if !object.contains_key("provisionerSignature") {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::ProvisionerSignatureMissing,
            format!("{} recipe has no provisioner signature", kind.kind()),
        ));
    }
    if !matches!(kind, LongLivedRecipeKind::Machine) && !object.contains_key("subjectPopSignature")
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectSignatureMissing,
            format!("{} recipe has no subject POP signature", kind.kind()),
        ));
    }
    if matches!(kind, LongLivedRecipeKind::Machine)
        && [
            "subject",
            "subjectKey",
            "subjectPopChallengeBase64",
            "subjectPopChallengeSha256",
            "subjectPopSha256",
            "subjectPopSignature",
        ]
        .iter()
        .any(|field_name| object.contains_key(*field_name))
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::MachinePopForbidden,
            "Machine enrollment cannot invent a subject POP arm",
        ));
    }
    let actual = object.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected = kind.fields().iter().copied().collect::<BTreeSet<_>>();
    if actual != expected {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::FieldClosureMismatch,
            format!("{} recipe field closure is not exact", kind.kind()),
        ));
    }
    Ok(())
}

pub(super) fn assert_recipe_schema(
    recipe: &Value,
    kind: LongLivedRecipeKind,
) -> Result<(), LongLivedRecipeRejection> {
    let schema: Value = serde_json::from_str(kind.schema_source()).map_err(|error| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::RecipeSchemaViolation,
            format!("{} recipe schema cannot be parsed: {error}", kind.kind()),
        )
    })?;
    let validator = jsonschema::draft7::new(&schema).map_err(|error| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::RecipeSchemaViolation,
            format!("{} recipe schema cannot compile: {error}", kind.kind()),
        )
    })?;
    let errors = validator
        .iter_errors(recipe)
        .map(|error| format!("{} {error}", error.instance_path()))
        .collect::<Vec<_>>();
    if !errors.is_empty() {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::RecipeSchemaViolation,
            format!(
                "{} recipe schema rejected: {}",
                kind.kind(),
                errors.join("; ")
            ),
        ));
    }
    Ok(())
}

pub(super) fn assert_recipe_anchor_joins(
    recipe: &Value,
    anchor: &Value,
    anchor_digest: &str,
) -> Result<(), LongLivedRecipeRejection> {
    if recipe.get("provisioningAnchorId") != anchor.get("anchorId") {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::AnchorIdMismatch,
            "recipe provisioning-anchor identity differs from the fixed local anchor",
        ));
    }
    if recipe.get("provisioningAnchorGeneration") != anchor.get("anchorGeneration") {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::AnchorGenerationMismatch,
            "recipe provisioning-anchor generation differs from the fixed local anchor",
        ));
    }
    if recipe
        .get("provisioningAnchorSha256")
        .and_then(Value::as_str)
        != Some(anchor_digest)
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::AuthorityAnchorDigestMismatch,
            "recipe provisioning-anchor digest differs from the fixed local anchor",
        ));
    }
    if recipe.get("provisionerKeyDigest") != anchor.get("provisionerKeyDigest") {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::AnchorKeyDigestMismatch,
            "recipe provisioner-key digest differs from the fixed local anchor",
        ));
    }
    if recipe.get("machineIdSha256") != anchor.get("machineIdSha256") {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::AnchorMachineMismatch,
            "recipe machine digest differs from the fixed local anchor",
        ));
    }
    Ok(())
}

pub(super) fn assert_provisioner_signature_metadata(
    signature: &Value,
    provisioner_key: &TrustedBootstrapKey,
) -> Result<(), LongLivedRecipeRejection> {
    if provisioner_key.role != "HostPromotionProvisioner"
        || signature.get("role").and_then(Value::as_str) != Some("HostPromotionProvisioner")
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::ProvisionerRoleMismatch,
            "recipe signature role is not HostPromotionProvisioner",
        ));
    }
    if signature.get("keyId").and_then(Value::as_str) != Some(&provisioner_key.key_id) {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::ProvisionerKeyMismatch,
            "recipe provisioner signature key ID differs from the local anchor key",
        ));
    }
    if signature.get("spkiDerBase64").and_then(Value::as_str)
        != Some(BASE64.encode(&provisioner_key.spki_der).as_str())
        || signature.get("spkiSha256").and_then(Value::as_str) != Some(&provisioner_key.spki_sha256)
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::ProvisionerSpkiMismatch,
            "recipe provisioner signature SPKI differs from the local anchor key",
        ));
    }
    if provisioner_key.algorithm != "Ed25519"
        || signature.get("algorithm").and_then(Value::as_str) != Some("Ed25519")
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::ProvisionerAlgorithmMismatch,
            "HostPromotionProvisioner is restricted to Ed25519",
        ));
    }
    Ok(())
}

pub(super) fn recipe_signature_preimage(
    domain: &str,
    value: &Value,
) -> Result<Vec<u8>, LongLivedRecipeRejection> {
    let bytes = canonical(value);
    let length = u32::try_from(bytes.len()).map_err(|_| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::RecipeSchemaViolation,
            "long-lived recipe signature preimage exceeds u32",
        )
    })?;
    let mut preimage = domain.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&length.to_be_bytes());
    preimage.extend_from_slice(&bytes);
    Ok(preimage)
}

pub(super) fn verify_provisioner_signature(
    recipe: &Value,
    kind: LongLivedRecipeKind,
    provisioner_key: &TrustedBootstrapKey,
) -> Result<(), LongLivedRecipeRejection> {
    let signature = recipe.get("provisionerSignature").unwrap_or(&Value::Null);
    assert_provisioner_signature_metadata(signature, provisioner_key)?;
    let signature_bytes = BASE64
        .decode(recipe_value_text(
            signature,
            "signatureBase64",
            LongLivedRecipeRejectionCode::ProvisionerSignatureInvalid,
        )?)
        .map_err(|_| {
            long_lived_recipe_rejection(
                LongLivedRecipeRejectionCode::ProvisionerSignatureInvalid,
                "provisioner signature is not base64",
            )
        })?;
    let mut preimage = recipe.clone();
    preimage
        .as_object_mut()
        .expect("closed recipe is an object")
        .remove("provisionerSignature");
    verify_trusted_bootstrap_signature(
        provisioner_key,
        &recipe_signature_preimage(kind.provisioner_domain(), &preimage)?,
        &signature_bytes,
    )
    .map_err(|rejection| {
        long_lived_recipe_rejection(
            if matches!(kind, LongLivedRecipeKind::Machine) {
                LongLivedRecipeRejectionCode::ProvisionerSignatureInvalid
            } else {
                LongLivedRecipeRejectionCode::SubjectSignatureAfterProvisionerSigning
            },
            format!(
                "provisioner signature does not cover the exact complete recipe preimage: {rejection:?}"
            ),
        )
    })
}

pub(super) fn parse_subject_key(
    recipe: &Value,
    kind: LongLivedRecipeKind,
) -> Result<TrustedBootstrapKey, LongLivedRecipeRejection> {
    let key = recipe.get("subjectKey").unwrap_or(&Value::Null);
    if key.get("role").and_then(Value::as_str) != Some(kind.kind()) {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectKeyRoleMismatch,
            "subject-key role does not equal the recipe role",
        ));
    }
    let key_id = recipe_value_text(
        key,
        "keyId",
        LongLivedRecipeRejectionCode::SubjectKeyMalformedSpki,
    )?;
    let spki_der_base64 = recipe_value_text(
        key,
        "spkiDerBase64",
        LongLivedRecipeRejectionCode::SubjectKeyMalformedSpki,
    )?;
    let spki_der = BASE64.decode(spki_der_base64).map_err(|_| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectKeyMalformedSpki,
            "subject-key SPKI is not base64",
        )
    })?;
    if BASE64.encode(&spki_der) != spki_der_base64 {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectKeyMalformedSpki,
            "subject-key SPKI is not canonical base64",
        ));
    }
    let spki_sha256 = recipe_value_text(
        key,
        "spkiSha256",
        LongLivedRecipeRejectionCode::SubjectKeySpkiDigestMismatch,
    )?;
    if digest(&spki_der) != spki_sha256 {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectKeySpkiDigestMismatch,
            "subject-key SPKI digest is incorrect",
        ));
    }
    let algorithm = recipe_value_text(
        key,
        "algorithm",
        LongLivedRecipeRejectionCode::SubjectKeyMalformedSpki,
    )?;
    trusted_bootstrap_key_from_parts(kind.kind(), key_id, spki_sha256, algorithm, spki_der).map_err(
        |rejection| {
            long_lived_recipe_rejection(
                LongLivedRecipeRejectionCode::SubjectKeyMalformedSpki,
                format!("subject key was rejected by the {rejection:?} arm"),
            )
        },
    )
}

pub(super) fn assert_subject_signature_metadata(
    signature: &Value,
    key: &TrustedBootstrapKey,
) -> Result<(), LongLivedRecipeRejection> {
    if signature.get("role").and_then(Value::as_str) != Some(&key.role) {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectSignatureRoleMismatch,
            "subject POP signature role does not equal the recipe role",
        ));
    }
    if signature.get("keyId").and_then(Value::as_str) != Some(&key.key_id) {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectSignatureKeyMismatch,
            "subject POP signature key ID does not equal subjectKey",
        ));
    }
    if signature.get("spkiDerBase64").and_then(Value::as_str)
        != Some(BASE64.encode(&key.spki_der).as_str())
        || signature.get("spkiSha256").and_then(Value::as_str) != Some(&key.spki_sha256)
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectSignatureSpkiMismatch,
            "subject POP signature SPKI does not equal subjectKey",
        ));
    }
    if signature.get("algorithm").and_then(Value::as_str) != Some(&key.algorithm) {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectSignatureAlgorithmMismatch,
            "subject POP signature algorithm does not equal subjectKey",
        ));
    }
    Ok(())
}

pub(super) fn verify_subject_signature_crypto(
    signature: &Value,
    key: &TrustedBootstrapKey,
    preimage: &[u8],
) -> Result<(), LongLivedRecipeRejection> {
    let encoded = recipe_value_text(
        signature,
        "signatureBase64",
        LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
    )?;
    let signature_bytes = BASE64.decode(encoded).map_err(|_| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
            "subject POP signature is not base64",
        )
    })?;
    if BASE64.encode(&signature_bytes) != encoded {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
            "subject POP signature is not canonical base64",
        ));
    }
    verify_trusted_bootstrap_signature(key, preimage, &signature_bytes).map_err(|rejection| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
            format!("subject POP signature was rejected by the {rejection:?} arm"),
        )
    })
}

pub(super) fn subject_pop_digest_preimage(recipe: &Value) -> Value {
    let mut fields = Map::new();
    for field_name in [
        "kind",
        "provisioningAnchorId",
        "provisioningAnchorGeneration",
        "provisioningAnchorSha256",
        "provisionerKeyDigest",
        "machineIdSha256",
        "bootId",
        "nodeUid",
        "hostIncarnation",
        "enrollmentId",
        "enrollmentEpoch",
        "subject",
        "subjectKey",
        "subjectPopChallengeBase64",
        "subjectPopChallengeSha256",
        "validity",
        "observedPriorLedgerReceipt",
        "observedPriorLedgerHead",
    ] {
        fields.insert(field_name.to_owned(), recipe[field_name].clone());
    }
    Value::Object(fields)
}

pub(super) fn subject_pop_signature_preimage(recipe: &Value) -> Value {
    json!({
        "subjectPopSha256": recipe["subjectPopSha256"],
        "subjectPopChallengeBase64": recipe["subjectPopChallengeBase64"],
        "subjectPopChallengeSha256": recipe["subjectPopChallengeSha256"],
        "subject": recipe["subject"],
        "subjectKey": recipe["subjectKey"],
    })
}

pub(super) fn recipe_digest_preimage(recipe: &Value, kind: LongLivedRecipeKind) -> Value {
    let mut preimage = recipe.clone();
    let object = preimage
        .as_object_mut()
        .expect("closed long-lived recipe is an object");
    object.remove(kind.recipe_digest_field());
    object.remove("provisionerSignature");
    preimage
}

pub(super) fn assert_subject_recipe_digest(
    recipe: &Value,
    kind: LongLivedRecipeKind,
) -> Result<(), LongLivedRecipeRejection> {
    let supplied = recipe_value_text(
        recipe,
        kind.recipe_digest_field(),
        LongLivedRecipeRejectionCode::RecipeDigestMismatch,
    )?;
    let full_preimage = recipe_digest_preimage(recipe, kind);
    let expected = domain_digest(kind.recipe_digest_domain(), &full_preimage).map_err(|error| {
        long_lived_recipe_rejection(LongLivedRecipeRejectionCode::RecipeDigestMismatch, error.0)
    })?;
    if supplied == expected {
        return Ok(());
    }

    let mut legacy_preimage = full_preimage.clone();
    legacy_preimage
        .as_object_mut()
        .expect("recipe digest preimage is an object")
        .remove("subjectPopSignature");
    let legacy = domain_digest(kind.recipe_digest_domain(), &legacy_preimage).map_err(|error| {
        long_lived_recipe_rejection(LongLivedRecipeRejectionCode::RecipeDigestMismatch, error.0)
    })?;
    let old_domain = domain_digest(kind.provisioner_domain(), &full_preimage).map_err(|error| {
        long_lived_recipe_rejection(LongLivedRecipeRejectionCode::RecipeDigestMismatch, error.0)
    })?;
    if supplied == legacy || supplied == old_domain {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::LegacyRecipeDigestOrdering,
            "role recipe digest uses the old pre-signature ordering or domain",
        ));
    }

    let mut signature_bytes_excluded = full_preimage;
    signature_bytes_excluded["subjectPopSignature"]
        .as_object_mut()
        .expect("closed subject signature is an object")
        .remove("signatureBase64");
    let excluded =
        domain_digest(kind.recipe_digest_domain(), &signature_bytes_excluded).map_err(|error| {
            long_lived_recipe_rejection(LongLivedRecipeRejectionCode::RecipeDigestMismatch, error.0)
        })?;
    if supplied == excluded {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::RecipeDigestExcludesSubjectSignatureBytes,
            "role recipe digest excludes the exact subject-signature bytes",
        ));
    }
    Err(long_lived_recipe_rejection(
        LongLivedRecipeRejectionCode::ValidSubjectSignatureSubstitution,
        "a valid subject signature was substituted without its exact recipe digest",
    ))
}

pub(super) fn verify_machine_recipe(
    recipe: &Value,
    anchor: &Value,
    local_anchor: &VerifiedLocalProvisioningAnchor,
) -> Result<(), LongLivedRecipeRejection> {
    let kind = LongLivedRecipeKind::Machine;
    assert_recipe_top_level_shape(recipe, kind)?;
    assert_provisioner_signature_metadata(
        &recipe["provisionerSignature"],
        &local_anchor.provisioner_key,
    )?;
    assert_recipe_schema(recipe, kind)?;
    assert_recipe_anchor_joins(recipe, anchor, &local_anchor.anchor_digest)?;
    let supplied = recipe_value_text(
        recipe,
        kind.recipe_digest_field(),
        LongLivedRecipeRejectionCode::RecipeDigestMismatch,
    )?;
    let expected = domain_digest(
        kind.recipe_digest_domain(),
        &recipe_digest_preimage(recipe, kind),
    )
    .map_err(|error| {
        long_lived_recipe_rejection(LongLivedRecipeRejectionCode::RecipeDigestMismatch, error.0)
    })?;
    if supplied != expected {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::RecipeDigestMismatch,
            "Machine recipe digest does not cover its exact preimage",
        ));
    }
    verify_provisioner_signature(recipe, kind, &local_anchor.provisioner_key)
}

pub(super) fn verify_subject_recipe(
    recipe: &Value,
    kind: LongLivedRecipeKind,
    anchor: &Value,
    local_anchor: &VerifiedLocalProvisioningAnchor,
) -> Result<(TrustedBootstrapKey, [u8; 32]), LongLivedRecipeRejection> {
    assert_recipe_top_level_shape(recipe, kind)?;
    assert_provisioner_signature_metadata(
        &recipe["provisionerSignature"],
        &local_anchor.provisioner_key,
    )?;
    let subject_key = parse_subject_key(recipe, kind)?;
    let subject_signature = &recipe["subjectPopSignature"];
    assert_subject_signature_metadata(subject_signature, &subject_key)?;
    assert_recipe_anchor_joins(recipe, anchor, &local_anchor.anchor_digest)?;
    let subject = &recipe["subject"];
    if subject.get("role").and_then(Value::as_str) != Some(kind.kind())
        || ["machineIdSha256", "bootId", "nodeUid", "hostIncarnation"]
            .iter()
            .any(|field_name| subject.get(*field_name) != recipe.get(*field_name))
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectIdentityMismatch,
            "subject identity does not join the role recipe host identity",
        ));
    }
    let challenge = BASE64
        .decode(recipe_value_text(
            recipe,
            "subjectPopChallengeBase64",
            LongLivedRecipeRejectionCode::SubjectPopChallengeLength,
        )?)
        .map_err(|_| {
            long_lived_recipe_rejection(
                LongLivedRecipeRejectionCode::SubjectPopChallengeLength,
                "subject POP challenge is not base64",
            )
        })?;
    let challenge: [u8; 32] = challenge.try_into().map_err(|_| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectPopChallengeLength,
            "subject POP challenge is not exactly 32 bytes",
        )
    })?;
    if challenge.iter().all(|byte| *byte == 0) {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectPopChallengeAllZero,
            "subject POP challenge is all zero",
        ));
    }
    if recipe
        .get("subjectPopChallengeSha256")
        .and_then(Value::as_str)
        != Some(digest(&challenge).as_str())
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectPopChallengeDigestMismatch,
            "subject POP challenge digest does not hash the exact challenge bytes",
        ));
    }
    assert_recipe_schema(recipe, kind)?;
    let pop_digest_domain = kind
        .subject_pop_digest_domain()
        .expect("subject-bearing recipe has POP digest domain");
    let expected_pop_digest =
        domain_digest(pop_digest_domain, &subject_pop_digest_preimage(recipe)).map_err(
            |error| {
                long_lived_recipe_rejection(
                    LongLivedRecipeRejectionCode::SubjectPopDigestMismatch,
                    error.0,
                )
            },
        )?;
    if recipe.get("subjectPopSha256").and_then(Value::as_str) != Some(expected_pop_digest.as_str())
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectPopDigestMismatch,
            "subject POP digest does not cover the exact role-selected fields",
        ));
    }
    let pop_signature_preimage = subject_pop_signature_preimage(recipe);
    verify_subject_signature_crypto(
        subject_signature,
        &subject_key,
        &recipe_signature_preimage(
            kind.subject_pop_domain()
                .expect("subject-bearing recipe has POP signature domain"),
            &pop_signature_preimage,
        )?,
    )?;
    assert_subject_recipe_digest(recipe, kind)?;
    verify_provisioner_signature(recipe, kind, &local_anchor.provisioner_key)?;
    Ok((subject_key, challenge))
}

pub(super) fn verify_long_lived_enrollment_recipes(
    root: VerifiedProvisioningAnchorRoot,
) -> Result<VerifiedLongLivedEnrollmentRecipes, LongLivedRecipeRejection> {
    let authority: Value = serde_json::from_slice(&root.authority_bytes).map_err(|error| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::CarrierInvalidJson,
            format!("verified HostPromotionAuthority no longer parses: {error}"),
        )
    })?;
    if authority
        .get("provisioningAnchorSha256")
        .and_then(Value::as_str)
        != Some(&root.local_anchor.anchor_digest)
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::AuthorityAnchorDigestMismatch,
            "HostPromotionAuthority anchor digest alias differs from the local anchor",
        ));
    }
    let anchor: Value =
        serde_json::from_slice(&root.local_anchor.canonical_bytes.bytes).map_err(|error| {
            long_lived_recipe_rejection(
                LongLivedRecipeRejectionCode::CarrierInvalidJson,
                format!("verified local anchor no longer parses: {error}"),
            )
        })?;
    let machine_recipe = recipe_from_enrollment_carrier(
        authority.get("machineEnrollment").unwrap_or(&Value::Null),
        LongLivedRecipeKind::Machine,
    )?;
    let runner_recipe =
        witness_recipe_from_authority(&authority, "runnerWitness", LongLivedRecipeKind::Runner)?;
    let host_witness_recipe =
        witness_recipe_from_authority(&authority, "hostWitness", LongLivedRecipeKind::HostWitness)?;
    verify_machine_recipe(&machine_recipe, &anchor, &root.local_anchor)?;
    let (runner_key, runner_challenge) = verify_subject_recipe(
        &runner_recipe,
        LongLivedRecipeKind::Runner,
        &anchor,
        &root.local_anchor,
    )?;
    let (host_witness_key, host_witness_challenge) = verify_subject_recipe(
        &host_witness_recipe,
        LongLivedRecipeKind::HostWitness,
        &anchor,
        &root.local_anchor,
    )?;
    if runner_challenge == host_witness_challenge {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectPopChallengeReused,
            "Runner and HostWitness POP challenges are reused",
        ));
    }
    Ok(VerifiedLongLivedEnrollmentRecipes {
        root,
        machine_recipe,
        runner_recipe,
        host_witness_recipe,
        runner_key,
        host_witness_key,
    })
}

impl VerifiedLongLivedEnrollmentRecipes {
    pub(super) fn sidecar_signing_key_enrollment_public_keys(
        &self,
    ) -> SidecarSigningKeyEnrollmentPublicKeys {
        SidecarSigningKeyEnrollmentPublicKeys {
            provisioner_key: self.root.local_anchor.provisioner_key.clone(),
            runner_key: Some(self.runner_key.clone()),
            host_witness_key: Some(self.host_witness_key.clone()),
        }
    }
}
