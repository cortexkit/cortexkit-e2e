
fn provisioning_anchor_test_value(seed: u8) -> Value {
    let signing_key = test_signing_key(seed);
    let spki = provisioning_anchor_test_spki(&signing_key);
    let mut anchor = json!({
        "schemaVersion": "chaos.host-promotion-provisioning-anchor/v2",
        "tag": "HostPromotionProvisioningAnchor",
        "anchorId": format!("{seed:02x}").repeat(32),
        "anchorGeneration": 1,
        "machineIdSha256": "1".repeat(64),
        "provisionerKey": {
            "role": "HostPromotionProvisioner",
            "keyId": format!("provisioner-{seed}"),
            "spkiDerBase64": BASE64.encode(&spki),
            "spkiSha256": digest(&spki),
            "algorithm": "Ed25519"
        },
        "provisionerKeyDigest": ZERO_SHA256,
        "ledgerBindings": [
            provisioning_anchor_test_ledger_binding(
                "Machine",
                "host-promotion-machine-enrollment.v2.jsonl",
                "/var/lib/cortexkit-chaos/host-promotion-machine-enrollment.v2.jsonl",
                "101",
            ),
            provisioning_anchor_test_ledger_binding(
                "Runner",
                "host-promotion-runner-enrollment.v2.jsonl",
                "/var/lib/cortexkit-chaos/host-promotion-runner-enrollment.v2.jsonl",
                "102",
            ),
            provisioning_anchor_test_ledger_binding(
                "HostWitness",
                "host-promotion-host-witness-enrollment.v2.jsonl",
                "/var/lib/cortexkit-chaos/host-promotion-host-witness-enrollment.v2.jsonl",
                "103",
            )
        ],
        "hostPromotionProvisioningAnchorSha256": ZERO_SHA256
    });
    refresh_provisioning_anchor_test_digests(&mut anchor);
    anchor
}

fn provisioning_anchor_test_bytes(seed: u8) -> Vec<u8> {
    canonical(&provisioning_anchor_test_value(seed))
}

fn provisioning_anchor_test_local(seed: u8) -> VerifiedLocalProvisioningAnchor {
    let bytes = provisioning_anchor_test_bytes(seed);
    let value: Value = serde_json::from_slice(&bytes).expect("test anchor JSON");
    let (provisioner_key, anchor_digest) =
        verify_local_provisioning_anchor_value(&value).expect("valid local test anchor");
    VerifiedLocalProvisioningAnchor {
        canonical_bytes: test_canonical_bytes(
            bytes.clone(),
            VerifiedLocalProvisioningAnchorProjection,
        ),
        descriptor: DescriptorObservationV2 {
            bytes,
            role: PhantomData,
        },
        provisioner_key,
        anchor_digest,
    }
}

fn set_test_authority_anchor(authority: &mut Value, anchor_bytes: &[u8]) {
    authority["provisioningAnchor"] = json!({
        "schemaVersion": "chaos.canonical-bytes/v2",
        "schemaId": "chaos.host-promotion-provisioning-anchor/v2",
        "encoding": "CanonicalJson",
        "bytesBase64": BASE64.encode(anchor_bytes),
        "byteLength": anchor_bytes.len(),
        "sha256": digest(anchor_bytes)
    });
    let anchor: Value = serde_json::from_slice(anchor_bytes).expect("test anchor JSON");
    authority["provisioningAnchorSha256"] =
        anchor["hostPromotionProvisioningAnchorSha256"].clone();
}

fn provisioning_anchor_test_authority(anchor_bytes: &[u8]) -> Value {
    let mut authority: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/chaos-wire/bootstrap-v2-schema/host-promotion-authority.v2.valid.json"
    )))
    .expect("host-promotion authority sample");
    set_test_authority_anchor(&mut authority, anchor_bytes);
    authority
}

fn provisioning_anchor_test_authority_bytes(anchor_bytes: &[u8]) -> Vec<u8> {
    canonical(&provisioning_anchor_test_authority(anchor_bytes))
}

fn provisioning_anchor_test_file(
    label: &str,
    bytes: &[u8],
) -> (TempStore, PathBuf, (u32, u32)) {
    let (temporary, root, owner) = prepared_store(label);
    let path = root.join("host-promotion-provisioning-anchor.json");
    std::fs::write(&path, bytes).expect("write test provisioning anchor");
    std::fs::set_permissions(&path, Permissions::from_mode(0o444))
        .expect("set test anchor mode");
    (temporary, path, (owner.uid, owner.gid))
}

fn read_provisioning_anchor_test_file(
    path: &Path,
    owner: (u32, u32),
) -> Result<VerifiedLocalProvisioningAnchor, ProvisioningAnchorRejection> {
    let file = open_provisioning_anchor_descriptor(path)?;
    verify_opened_local_provisioning_anchor(file, owner)
}

fn assert_provisioning_anchor_rejection<T>(
    result: Result<T, ProvisioningAnchorRejection>,
    expected: ProvisioningAnchorRejectionCode,
) {
    let error = result.err().expect("provisioning anchor must reject");
    assert_eq!(error.code, expected, "{}", error.detail);
}

#[derive(Clone)]
enum EnrollmentRecipeTestSubjectKey {
    Ed25519(SigningKey),
    P256(P256SigningKey),
    Rsa(RsaPrivateKey),
}

struct EnrollmentRecipeP256Rng(u64);

impl p256::elliptic_curve::rand_core::TryRng for EnrollmentRecipeP256Rng {
    type Error = p256::elliptic_curve::rand_core::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.try_next_u64()? as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        Ok(self.0)
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in destination.chunks_mut(8) {
            let bytes = self.try_next_u64()?.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

impl p256::elliptic_curve::rand_core::TryCryptoRng for EnrollmentRecipeP256Rng {}

impl EnrollmentRecipeTestSubjectKey {
    fn ed25519(seed: u8) -> Self {
        Self::Ed25519(test_signing_key(seed))
    }

    fn p256(seed: u8) -> Self {
        Self::P256(P256SigningKey::from_slice(&[seed; 32]).expect("P-256 test scalar"))
    }

    fn rsa() -> Self {
        Self::Rsa(trust_roster_test_rsa_private_key())
    }

    fn algorithm(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => "Ed25519",
            Self::P256(_) => "EcdsaP256Sha256LowS",
            Self::Rsa(_) => "RsaPssSha256Salt32",
        }
    }

    fn spki(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(key) => provisioning_anchor_test_spki(key),
            Self::P256(key) => trust_roster_test_p256_spki(key),
            Self::Rsa(key) => trust_roster_test_rsa_spki(key),
        }
    }

    fn key_value(&self, role: &str) -> Value {
        let spki = self.spki();
        json!({
            "role": role,
            "keyId": format!("{}-subject-key", role.to_ascii_lowercase()),
            "spkiDerBase64": BASE64.encode(&spki),
            "spkiSha256": digest(&spki),
            "algorithm": self.algorithm(),
        })
    }

    fn signature_value(&self, role: &str, preimage: &[u8], variant: u8) -> Value {
        let key = self.key_value(role);
        let signature = match self {
            Self::Ed25519(signing_key) => signing_key.sign(preimage).to_bytes().to_vec(),
            Self::P256(signing_key) if variant == 0 => {
                let signature: P256Signature = signing_key.sign(preimage);
                signature.normalize_s().to_der().as_bytes().to_vec()
            }
            Self::P256(signing_key) => {
                use p256::ecdsa::signature::RandomizedSigner as _;

                let mut rng = EnrollmentRecipeP256Rng(u64::from(variant) + 1);
                let signature: P256Signature = signing_key.sign_with_rng(&mut rng, preimage);
                signature.normalize_s().to_der().as_bytes().to_vec()
            }
            Self::Rsa(private_key) => enrollment_recipe_test_rsa_signature(
                private_key,
                preimage,
                0xa5_u8.wrapping_add(variant),
            ),
        };
        json!({
            "keyId": key["keyId"],
            "role": role,
            "spkiDerBase64": key["spkiDerBase64"],
            "spkiSha256": key["spkiSha256"],
            "algorithm": key["algorithm"],
            "signatureBase64": BASE64.encode(signature),
        })
    }
}

fn enrollment_recipe_test_rsa_signature(
    private_key: &RsaPrivateKey,
    preimage: &[u8],
    salt_byte: u8,
) -> Vec<u8> {
    let public_key = RsaPublicKey::from(private_key);
    let encoded_bits = public_key.n().bits() - 1;
    let encoded_length = encoded_bits.div_ceil(8);
    let message_hash = Sha256Hasher::digest(preimage);
    let salt = vec![salt_byte; 32];
    let mut hash_preimage = vec![0u8; 8];
    hash_preimage.extend_from_slice(&message_hash);
    hash_preimage.extend_from_slice(&salt);
    let hash = Sha256Hasher::digest(&hash_preimage);
    let mut database = vec![0u8; encoded_length - salt.len() - hash.len() - 2];
    database.push(1);
    database.extend_from_slice(&salt);
    let mask = mgf1_sha256(&hash, database.len());
    for (byte, mask) in database.iter_mut().zip(mask) {
        *byte ^= mask;
    }
    database[0] &= 0xff >> (encoded_length * 8 - encoded_bits);
    let mut encoded = database;
    encoded.extend_from_slice(&hash);
    encoded.push(0xbc);
    let signature = BigUint::from_bytes_be(&encoded).modpow(private_key.d(), private_key.n());
    let signature = signature.to_bytes_be();
    let mut padded = vec![0u8; public_key.size()];
    padded[public_key.size() - signature.len()..].copy_from_slice(&signature);
    padded
}

struct EnrollmentRecipeTestFixture {
    anchor_seed: u8,
    provisioner: SigningKey,
    machine_recipe: Value,
    runner_recipe: Value,
    host_witness_recipe: Value,
    runner_key: EnrollmentRecipeTestSubjectKey,
    host_witness_key: EnrollmentRecipeTestSubjectKey,
}

impl EnrollmentRecipeTestFixture {
    fn new(
        runner_key: EnrollmentRecipeTestSubjectKey,
        host_witness_key: EnrollmentRecipeTestSubjectKey,
    ) -> Self {
        let anchor_seed = 71;
        let provisioner = test_signing_key(anchor_seed);
        let anchor = provisioning_anchor_test_value(anchor_seed);
        let mut fixture = Self {
            anchor_seed,
            provisioner,
            machine_recipe: enrollment_recipe_test_machine(&anchor),
            runner_recipe: enrollment_recipe_test_subject_recipe(
                &anchor,
                LongLivedRecipeKind::Runner,
                &runner_key,
                0x31,
            ),
            host_witness_recipe: enrollment_recipe_test_subject_recipe(
                &anchor,
                LongLivedRecipeKind::HostWitness,
                &host_witness_key,
                0x42,
            ),
            runner_key,
            host_witness_key,
        };
        fixture.resign_all();
        fixture
    }

    fn ed25519() -> Self {
        Self::new(
            EnrollmentRecipeTestSubjectKey::ed25519(72),
            EnrollmentRecipeTestSubjectKey::ed25519(73),
        )
    }

    fn resign_all(&mut self) {
        enrollment_recipe_test_sign_machine(&mut self.machine_recipe, &self.provisioner);
        enrollment_recipe_test_sign_subject(
            &mut self.runner_recipe,
            LongLivedRecipeKind::Runner,
            &self.runner_key,
            &self.provisioner,
            0,
            true,
        );
        enrollment_recipe_test_sign_subject(
            &mut self.host_witness_recipe,
            LongLivedRecipeKind::HostWitness,
            &self.host_witness_key,
            &self.provisioner,
            0,
            true,
        );
    }

    fn authority_value(&self) -> Value {
        self.authority_value_with_machine_carrier_field("recipe")
    }

    fn authority_value_with_machine_carrier_field(&self, field_name: &str) -> Value {
        let anchor_bytes = provisioning_anchor_test_bytes(self.anchor_seed);
        let mut authority = provisioning_anchor_test_authority(&anchor_bytes);
        authority["machineEnrollment"] = enrollment_recipe_test_carrier(
            &self.machine_recipe,
            LongLivedRecipeKind::Machine,
            field_name,
        );
        authority["runnerWitness"] =
            enrollment_recipe_test_witness(&self.runner_recipe, LongLivedRecipeKind::Runner);
        authority["hostWitness"] = enrollment_recipe_test_witness(
            &self.host_witness_recipe,
            LongLivedRecipeKind::HostWitness,
        );
        authority
    }

    fn verdict(&self) -> LongLivedRecipeVerdict {
        long_lived_enrollment_recipe_verdict(
            provisioning_anchor_test_local(self.anchor_seed),
            &canonical(&self.authority_value()),
        )
    }

    fn verify(self) -> Result<VerifiedLongLivedEnrollmentRecipes, LongLivedRecipeRejection> {
        let authority_bytes = canonical(&self.authority_value());
        let root = verify_provisioning_anchor_convergence(
            provisioning_anchor_test_local(self.anchor_seed),
            &authority_bytes,
        )
        .expect("test anchor converges");
        verify_long_lived_enrollment_recipes(root)
    }
}

fn enrollment_recipe_test_machine(anchor: &Value) -> Value {
    let mut recipe: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/chaos-wire/bootstrap-v2-schema/long-lived-machine-enrollment-recipe.v2.valid.json"
    )))
    .expect("Machine recipe sample");
    enrollment_recipe_test_common_fields(&mut recipe, anchor, LongLivedRecipeKind::Machine);
    recipe
}

fn enrollment_recipe_test_subject_recipe(
    anchor: &Value,
    kind: LongLivedRecipeKind,
    key: &EnrollmentRecipeTestSubjectKey,
    challenge_byte: u8,
) -> Value {
    let source = match kind {
        LongLivedRecipeKind::Runner => include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/chaos-wire/bootstrap-v2-schema/long-lived-runner-enrollment-recipe.v2.valid.json"
        )),
        LongLivedRecipeKind::HostWitness => include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/chaos-wire/bootstrap-v2-schema/long-lived-host-witness-enrollment-recipe.v2.valid.json"
        )),
        LongLivedRecipeKind::Machine => unreachable!("Machine has no subject recipe"),
    };
    let mut recipe: Value = serde_json::from_str(source).expect("subject recipe sample");
    enrollment_recipe_test_common_fields(&mut recipe, anchor, kind);
    recipe["subjectKey"] = key.key_value(kind.kind());
    recipe["subject"]["role"] = Value::String(kind.kind().to_owned());
    for field_name in ["machineIdSha256", "bootId", "nodeUid", "hostIncarnation"] {
        recipe["subject"][field_name] = recipe[field_name].clone();
    }
    let challenge = [challenge_byte; 32];
    recipe["subjectPopChallengeBase64"] = Value::String(BASE64.encode(challenge));
    recipe["subjectPopChallengeSha256"] = Value::String(digest(&challenge));
    recipe
}

fn enrollment_recipe_test_common_fields(
    recipe: &mut Value,
    anchor: &Value,
    kind: LongLivedRecipeKind,
) {
    recipe["provisioningAnchorId"] = anchor["anchorId"].clone();
    recipe["provisioningAnchorGeneration"] = anchor["anchorGeneration"].clone();
    recipe["provisioningAnchorSha256"] =
        anchor["hostPromotionProvisioningAnchorSha256"].clone();
    recipe["provisionerKeyDigest"] = anchor["provisionerKeyDigest"].clone();
    recipe["machineIdSha256"] = anchor["machineIdSha256"].clone();
    recipe["bootId"] = Value::String("boot-71".to_owned());
    recipe["nodeUid"] = Value::String("node-71".to_owned());
    // The same host incarnation the active-campaign marker fixture leases, so an authority
    // assembled from these enrollments can name one host throughout.
    recipe["hostIncarnation"] = Value::String("host-incarnation".to_owned());
    recipe["enrollmentId"] = Value::String(
        match kind {
            LongLivedRecipeKind::Machine => "a",
            LongLivedRecipeKind::Runner => "b",
            LongLivedRecipeKind::HostWitness => "c",
        }
        .repeat(64),
    );
    recipe["enrollmentEpoch"] = Value::from(1);
    recipe["validity"] = json!({
        "notBeforeBoottime": "1",
        "expiresAtBoottime": "2",
    });
    recipe["observedPriorLedgerReceipt"] = Value::Null;
    recipe["observedPriorLedgerHead"] = json!({
        "ledgerId": match kind {
            LongLivedRecipeKind::Machine => "host-promotion-machine-enrollment.v2.jsonl",
            LongLivedRecipeKind::Runner => "host-promotion-runner-enrollment.v2.jsonl",
            LongLivedRecipeKind::HostWitness => "host-promotion-host-witness-enrollment.v2.jsonl",
        },
        "fileIdentitySha256": "d".repeat(64),
        "sequence": 0,
        "endOffset": 0,
        "headSha256": ZERO_SHA256,
    });
}

fn enrollment_recipe_test_provisioner_signature(
    recipe: &Value,
    provisioner: &SigningKey,
    domain: &str,
) -> Value {
    let spki = provisioning_anchor_test_spki(provisioner);
    let preimage =
        recipe_signature_preimage(domain, recipe).expect("test provisioner preimage");
    json!({
        "keyId": format!("provisioner-{}", 71),
        "role": "HostPromotionProvisioner",
        "spkiDerBase64": BASE64.encode(&spki),
        "spkiSha256": digest(&spki),
        "algorithm": "Ed25519",
        "signatureBase64": BASE64.encode(provisioner.sign(&preimage).to_bytes()),
    })
}

fn enrollment_recipe_test_sign_machine(recipe: &mut Value, provisioner: &SigningKey) {
    let kind = LongLivedRecipeKind::Machine;
    recipe[kind.recipe_digest_field()] = Value::String(
        domain_digest(
            kind.recipe_digest_domain(),
            &recipe_digest_preimage(recipe, kind),
        )
        .expect("Machine test digest"),
    );
    let mut preimage = recipe.clone();
    preimage
        .as_object_mut()
        .expect("Machine recipe")
        .remove("provisionerSignature");
    recipe["provisionerSignature"] = enrollment_recipe_test_provisioner_signature(
        &preimage,
        provisioner,
        kind.provisioner_domain(),
    );
}

fn enrollment_recipe_test_sign_subject(
    recipe: &mut Value,
    kind: LongLivedRecipeKind,
    subject_key: &EnrollmentRecipeTestSubjectKey,
    provisioner: &SigningKey,
    signature_variant: u8,
    sign_provisioner: bool,
) {
    recipe["subjectPopChallengeSha256"] = Value::String(digest(
        &BASE64
            .decode(
                recipe["subjectPopChallengeBase64"]
                    .as_str()
                    .expect("challenge"),
            )
            .expect("challenge base64"),
    ));
    recipe["subjectPopSha256"] = Value::String(
        domain_digest(
            kind.subject_pop_digest_domain()
                .expect("subject POP digest"),
            &subject_pop_digest_preimage(recipe),
        )
        .expect("subject POP digest"),
    );
    let signature_preimage = recipe_signature_preimage(
        kind.subject_pop_domain().expect("subject POP domain"),
        &subject_pop_signature_preimage(recipe),
    )
    .expect("subject POP signature preimage");
    recipe["subjectPopSignature"] =
        subject_key.signature_value(kind.kind(), &signature_preimage, signature_variant);
    recipe[kind.recipe_digest_field()] = Value::String(
        domain_digest(
            kind.recipe_digest_domain(),
            &recipe_digest_preimage(recipe, kind),
        )
        .expect("subject recipe digest"),
    );
    if sign_provisioner {
        let mut preimage = recipe.clone();
        preimage
            .as_object_mut()
            .expect("subject recipe")
            .remove("provisionerSignature");
        recipe["provisionerSignature"] = enrollment_recipe_test_provisioner_signature(
            &preimage,
            provisioner,
            kind.provisioner_domain(),
        );
    }
}

fn enrollment_recipe_test_wrapper(schema_id: &str, bytes: &[u8]) -> Value {
    json!({
        "schemaVersion": "chaos.canonical-bytes/v2",
        "schemaId": schema_id,
        "encoding": "CanonicalJson",
        "bytesBase64": BASE64.encode(bytes),
        "byteLength": bytes.len(),
        "sha256": digest(bytes),
    })
}

fn enrollment_recipe_test_carrier(
    recipe: &Value,
    kind: LongLivedRecipeKind,
    field_name: &str,
) -> Value {
    let recipe_bytes = canonical(recipe);
    let carrier = Value::Object(Map::from_iter([(
        field_name.to_owned(),
        enrollment_recipe_test_wrapper(kind.schema_version(), &recipe_bytes),
    )]));
    enrollment_recipe_test_wrapper(kind.carrier_schema_version(), &canonical(&carrier))
}

fn enrollment_recipe_test_witness(recipe: &Value, kind: LongLivedRecipeKind) -> Value {
    let witness = json!({
        "witnessRole": kind.kind(),
        "longLivedEnrollment": enrollment_recipe_test_carrier(recipe, kind, "recipe"),
    });
    enrollment_recipe_test_wrapper("chaos.host-promotion-witness/v2", &canonical(&witness))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LongLivedRecipeVerdict {
    Accepted,
    Rejected(LongLivedRecipeRejectionCode),
}

fn long_lived_enrollment_recipe_verdict(
    local_anchor: VerifiedLocalProvisioningAnchor,
    authority_bytes: &[u8],
) -> LongLivedRecipeVerdict {
    let root = match verify_provisioning_anchor_convergence(local_anchor, authority_bytes) {
        Ok(root) => root,
        Err(_) => {
            return LongLivedRecipeVerdict::Rejected(
                LongLivedRecipeRejectionCode::CarrierInvalidJson,
            );
        }
    };
    match verify_long_lived_enrollment_recipes(root) {
        Ok(_) => LongLivedRecipeVerdict::Accepted,
        Err(error) => LongLivedRecipeVerdict::Rejected(error.code),
    }
}

fn assert_enrollment_recipe_rejection(
    fixture: &EnrollmentRecipeTestFixture,
    expected: LongLivedRecipeRejectionCode,
) {
    assert_eq!(
        fixture.verdict(),
        LongLivedRecipeVerdict::Rejected(expected)
    );
}

#[test]
fn enrollment_recipe_machine_positive_vector_accepts_real_signature() {
    let verified = EnrollmentRecipeTestFixture::ed25519()
        .verify()
        .expect("three signed recipes verify");
    assert_eq!(verified.machine_recipe["kind"], "Machine");
    assert_eq!(
        verified.root.local_anchor.provisioner_key.key_id,
        "provisioner-71"
    );
}

#[test]
fn enrollment_recipe_runner_positive_vector_accepts_real_signature() {
    let verified = EnrollmentRecipeTestFixture::ed25519()
        .verify()
        .expect("three signed recipes verify");
    assert_eq!(verified.runner_recipe["kind"], "Runner");
    assert_eq!(verified.runner_key.role, "Runner");
}

#[test]
fn enrollment_recipe_host_witness_positive_vector_accepts_real_signature() {
    let verified = EnrollmentRecipeTestFixture::ed25519()
        .verify()
        .expect("three signed recipes verify");
    assert_eq!(verified.host_witness_recipe["kind"], "HostWitness");
    assert_eq!(verified.host_witness_key.role, "HostWitness");
}

#[test]
fn enrollment_recipe_p256_and_rsa_positive_vectors_accept_real_signatures() {
    assert_eq!(
        EnrollmentRecipeTestFixture::new(
            EnrollmentRecipeTestSubjectKey::p256(74),
            EnrollmentRecipeTestSubjectKey::rsa(),
        )
        .verdict(),
        LongLivedRecipeVerdict::Accepted,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_wrong_schema_version() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.machine_recipe["schemaVersion"] = Value::String("chaos.unsigned-recipe/v2".into());
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::SchemaVersionMismatch,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_wrong_tag() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.runner_recipe["tag"] = Value::String("SignedRecipe".into());
    assert_enrollment_recipe_rejection(&fixture, LongLivedRecipeRejectionCode::TagMismatch);
}

#[test]
fn enrollment_recipe_falsification_rejects_wrong_kind() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.host_witness_recipe["kind"] = Value::String("Runner".into());
    assert_enrollment_recipe_rejection(&fixture, LongLivedRecipeRejectionCode::KindMismatch);
}

#[test]
fn enrollment_recipe_falsification_rejects_open_field_set() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.runner_recipe["unsignedAlias"] = Value::Bool(true);
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::FieldClosureMismatch,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_nested_schema_drift() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.host_witness_recipe["validity"]["unknown"] = Value::Bool(true);
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::RecipeSchemaViolation,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_inconsistent_recipe_wrapper() {
    let fixture = EnrollmentRecipeTestFixture::ed25519();
    let mut authority = fixture.authority_value();
    authority["machineEnrollment"]["byteLength"] = Value::from(1);
    assert_eq!(
        long_lived_enrollment_recipe_verdict(
            provisioning_anchor_test_local(fixture.anchor_seed),
            &canonical(&authority),
        ),
        LongLivedRecipeVerdict::Rejected(
            LongLivedRecipeRejectionCode::CanonicalBytesWrapperMismatch,
        ),
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_missing_complete_recipe() {
    let fixture = EnrollmentRecipeTestFixture::ed25519();
    let anchor_bytes = provisioning_anchor_test_bytes(fixture.anchor_seed);
    let mut authority = provisioning_anchor_test_authority(&anchor_bytes);
    authority["machineEnrollment"] = enrollment_recipe_test_wrapper(
        LongLivedRecipeKind::Machine.carrier_schema_version(),
        &canonical(&json!({})),
    );
    authority["runnerWitness"] =
        enrollment_recipe_test_witness(&fixture.runner_recipe, LongLivedRecipeKind::Runner);
    authority["hostWitness"] = enrollment_recipe_test_witness(
        &fixture.host_witness_recipe,
        LongLivedRecipeKind::HostWitness,
    );
    assert_eq!(
        long_lived_enrollment_recipe_verdict(
            provisioning_anchor_test_local(fixture.anchor_seed),
            &canonical(&authority),
        ),
        LongLivedRecipeVerdict::Rejected(LongLivedRecipeRejectionCode::RecipeMissing),
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_unsigned_signed_recipe_alias() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture
        .machine_recipe
        .as_object_mut()
        .expect("Machine recipe")
        .remove("provisionerSignature");
    let authority = fixture.authority_value_with_machine_carrier_field("signedRecipe");
    assert_eq!(
        long_lived_enrollment_recipe_verdict(
            provisioning_anchor_test_local(fixture.anchor_seed),
            &canonical(&authority),
        ),
        LongLivedRecipeVerdict::Rejected(LongLivedRecipeRejectionCode::UnsignedSignedRecipe,),
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_machine_fake_pop() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.machine_recipe["subjectPopSignature"] =
        fixture.runner_recipe["subjectPopSignature"].clone();
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::MachinePopForbidden,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_missing_provisioner_signature() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture
        .machine_recipe
        .as_object_mut()
        .expect("Machine recipe")
        .remove("provisionerSignature");
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::ProvisionerSignatureMissing,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_wrong_provisioner_role() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.machine_recipe["provisionerSignature"]["role"] = Value::String("Runner".into());
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::ProvisionerRoleMismatch,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_wrong_provisioner_key() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.machine_recipe["provisionerSignature"]["keyId"] = Value::String("other-key".into());
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::ProvisionerKeyMismatch,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_wrong_provisioner_spki() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.machine_recipe["provisionerSignature"]["spkiSha256"] =
        Value::String("e".repeat(64));
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::ProvisionerSpkiMismatch,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_wrong_provisioner_algorithm() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.machine_recipe["provisionerSignature"]["algorithm"] =
        Value::String("EcdsaP256Sha256LowS".into());
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::ProvisionerAlgorithmMismatch,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_wrong_provisioner_signature_key() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    let mut preimage = fixture.machine_recipe.clone();
    preimage
        .as_object_mut()
        .expect("Machine recipe")
        .remove("provisionerSignature");
    let signature_preimage =
        recipe_signature_preimage(LONG_LIVED_MACHINE_PROVISIONER_DOMAIN, &preimage)
            .expect("provisioner preimage");
    fixture.machine_recipe["provisionerSignature"]["signatureBase64"] =
        Value::String(BASE64.encode(test_signing_key(99).sign(&signature_preimage).to_bytes()));
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::ProvisionerSignatureInvalid,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_wrong_provisioner_domain() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    let mut preimage = fixture.machine_recipe.clone();
    preimage
        .as_object_mut()
        .expect("Machine recipe")
        .remove("provisionerSignature");
    fixture.machine_recipe["provisionerSignature"] =
        enrollment_recipe_test_provisioner_signature(
            &preimage,
            &fixture.provisioner,
            "cortexkit-chaos-bootstrap-runner-enrollment/v2",
        );
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::ProvisionerSignatureInvalid,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_wrong_anchor_identity() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.runner_recipe["provisioningAnchorId"] = Value::String("f".repeat(64));
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::AnchorIdMismatch,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_wrong_anchor_generation() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.runner_recipe["provisioningAnchorGeneration"] = Value::from(2);
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::AnchorGenerationMismatch,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_wrong_anchor_key_digest() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.runner_recipe["provisionerKeyDigest"] = Value::String("f".repeat(64));
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::AnchorKeyDigestMismatch,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_wrong_anchor_machine() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.runner_recipe["machineIdSha256"] = Value::String("f".repeat(64));
    fixture.runner_recipe["subject"]["machineIdSha256"] = Value::String("f".repeat(64));
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::AnchorMachineMismatch,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_wrong_authority_anchor_digest_alias() {
    let fixture = EnrollmentRecipeTestFixture::ed25519();
    let mut authority = fixture.authority_value();
    authority["provisioningAnchorSha256"] = Value::String("f".repeat(64));
    assert_eq!(
        long_lived_enrollment_recipe_verdict(
            provisioning_anchor_test_local(fixture.anchor_seed),
            &canonical(&authority),
        ),
        LongLivedRecipeVerdict::Rejected(
            LongLivedRecipeRejectionCode::AuthorityAnchorDigestMismatch,
        ),
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_subject_identity_drift() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.runner_recipe["subject"]["bootId"] = Value::String("other-boot".into());
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::SubjectIdentityMismatch,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_subject_key_role_drift() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.runner_recipe["subjectKey"]["role"] = Value::String("HostWitness".into());
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::SubjectKeyRoleMismatch,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_malformed_subject_key_spki() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.runner_recipe["subjectKey"]["spkiDerBase64"] =
        Value::String(BASE64.encode([1; 32]));
    fixture.runner_recipe["subjectKey"]["spkiSha256"] = Value::String(digest(&[1; 32]));
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::SubjectKeyMalformedSpki,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_subject_key_spki_digest_drift() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.runner_recipe["subjectKey"]["spkiSha256"] = Value::String("f".repeat(64));
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::SubjectKeySpkiDigestMismatch,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_wrong_witness_role() {
    let fixture = EnrollmentRecipeTestFixture::ed25519();
    let anchor_bytes = provisioning_anchor_test_bytes(fixture.anchor_seed);
    let mut authority = fixture.authority_value();
    let wrong_witness = json!({
        "witnessRole": "HostWitness",
        "longLivedEnrollment": enrollment_recipe_test_carrier(
            &fixture.runner_recipe,
            LongLivedRecipeKind::Runner,
            "recipe",
        ),
    });
    authority["runnerWitness"] = enrollment_recipe_test_wrapper(
        "chaos.host-promotion-witness/v2",
        &canonical(&wrong_witness),
    );
    set_test_authority_anchor(&mut authority, &anchor_bytes);
    assert_eq!(
        long_lived_enrollment_recipe_verdict(
            provisioning_anchor_test_local(fixture.anchor_seed),
            &canonical(&authority),
        ),
        LongLivedRecipeVerdict::Rejected(LongLivedRecipeRejectionCode::WitnessRoleMismatch),
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_short_subject_challenge() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.runner_recipe["subjectPopChallengeBase64"] = Value::String(BASE64.encode([1; 31]));
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::SubjectPopChallengeLength,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_all_zero_subject_challenge() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.runner_recipe["subjectPopChallengeBase64"] = Value::String(BASE64.encode([0; 32]));
    enrollment_recipe_test_sign_subject(
        &mut fixture.runner_recipe,
        LongLivedRecipeKind::Runner,
        &fixture.runner_key,
        &fixture.provisioner,
        0,
        true,
    );
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::SubjectPopChallengeAllZero,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_subject_challenge_digest_drift() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.runner_recipe["subjectPopChallengeSha256"] = Value::String("f".repeat(64));
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::SubjectPopChallengeDigestMismatch,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_reused_subject_challenge() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.host_witness_recipe["subjectPopChallengeBase64"] =
        fixture.runner_recipe["subjectPopChallengeBase64"].clone();
    enrollment_recipe_test_sign_subject(
        &mut fixture.host_witness_recipe,
        LongLivedRecipeKind::HostWitness,
        &fixture.host_witness_key,
        &fixture.provisioner,
        0,
        true,
    );
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::SubjectPopChallengeReused,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_missing_subject_signature() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture
        .runner_recipe
        .as_object_mut()
        .expect("Runner recipe")
        .remove("subjectPopSignature");
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::SubjectSignatureMissing,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_wrong_subject_signature_role() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.runner_recipe["subjectPopSignature"]["role"] = Value::String("HostWitness".into());
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::SubjectSignatureRoleMismatch,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_wrong_subject_signature_key() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.runner_recipe["subjectPopSignature"]["keyId"] = Value::String("other-key".into());
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::SubjectSignatureKeyMismatch,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_wrong_subject_signature_spki() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.runner_recipe["subjectPopSignature"]["spkiSha256"] = Value::String("f".repeat(64));
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::SubjectSignatureSpkiMismatch,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_wrong_subject_signature_algorithm() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.runner_recipe["subjectPopSignature"]["algorithm"] =
        Value::String("EcdsaP256Sha256LowS".into());
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::SubjectSignatureAlgorithmMismatch,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_subject_pop_digest_drift() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.runner_recipe["subjectPopSha256"] = Value::String("f".repeat(64));
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::SubjectPopDigestMismatch,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_wrong_subject_preimage() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.runner_recipe["subjectPopSignature"] = fixture.runner_key.signature_value(
        "Runner",
        &recipe_signature_preimage(
            LONG_LIVED_RUNNER_SUBJECT_POP_DOMAIN,
            &json!({"wrong": "preimage"}),
        )
        .expect("wrong POP preimage"),
        0,
    );
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_wrong_subject_domain() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    fixture.runner_recipe["subjectPopSignature"] = fixture.runner_key.signature_value(
        "Runner",
        &recipe_signature_preimage(
            "cortexkit-chaos-bootstrap-runner-enrollment-pop/v2",
            &subject_pop_signature_preimage(&fixture.runner_recipe),
        )
        .expect("wrong POP domain"),
        0,
    );
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_cryptographic_wrong_subject_key() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    let preimage = recipe_signature_preimage(
        LONG_LIVED_RUNNER_SUBJECT_POP_DOMAIN,
        &subject_pop_signature_preimage(&fixture.runner_recipe),
    )
    .expect("subject POP preimage");
    fixture.runner_recipe["subjectPopSignature"]["signatureBase64"] =
        Value::String(BASE64.encode(test_signing_key(98).sign(&preimage).to_bytes()));
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_valid_p256_signature_substitution() {
    let mut fixture = EnrollmentRecipeTestFixture::new(
        EnrollmentRecipeTestSubjectKey::p256(75),
        EnrollmentRecipeTestSubjectKey::ed25519(76),
    );
    let original = fixture.runner_recipe["subjectPopSignature"]["signatureBase64"].clone();
    let preimage = recipe_signature_preimage(
        LONG_LIVED_RUNNER_SUBJECT_POP_DOMAIN,
        &subject_pop_signature_preimage(&fixture.runner_recipe),
    )
    .expect("subject POP preimage");
    fixture.runner_recipe["subjectPopSignature"] =
        fixture.runner_key.signature_value("Runner", &preimage, 1);
    assert_ne!(
        fixture.runner_recipe["subjectPopSignature"]["signatureBase64"],
        original
    );
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::ValidSubjectSignatureSubstitution,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_valid_rsa_signature_substitution() {
    let mut fixture = EnrollmentRecipeTestFixture::new(
        EnrollmentRecipeTestSubjectKey::rsa(),
        EnrollmentRecipeTestSubjectKey::ed25519(77),
    );
    let original = fixture.runner_recipe["subjectPopSignature"]["signatureBase64"].clone();
    let preimage = recipe_signature_preimage(
        LONG_LIVED_RUNNER_SUBJECT_POP_DOMAIN,
        &subject_pop_signature_preimage(&fixture.runner_recipe),
    )
    .expect("subject POP preimage");
    fixture.runner_recipe["subjectPopSignature"] =
        fixture.runner_key.signature_value("Runner", &preimage, 1);
    assert_ne!(
        fixture.runner_recipe["subjectPopSignature"]["signatureBase64"],
        original
    );
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::ValidSubjectSignatureSubstitution,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_subject_bytes_changed_after_provisioner_signing() {
    let mut fixture = EnrollmentRecipeTestFixture::new(
        EnrollmentRecipeTestSubjectKey::rsa(),
        EnrollmentRecipeTestSubjectKey::ed25519(78),
    );
    let preimage = recipe_signature_preimage(
        LONG_LIVED_RUNNER_SUBJECT_POP_DOMAIN,
        &subject_pop_signature_preimage(&fixture.runner_recipe),
    )
    .expect("subject POP preimage");
    fixture.runner_recipe["subjectPopSignature"] =
        fixture.runner_key.signature_value("Runner", &preimage, 2);
    fixture.runner_recipe[LongLivedRecipeKind::Runner.recipe_digest_field()] = Value::String(
        domain_digest(
            LONG_LIVED_RUNNER_RECIPE_DIGEST_DOMAIN,
            &recipe_digest_preimage(&fixture.runner_recipe, LongLivedRecipeKind::Runner),
        )
        .expect("replacement recipe digest"),
    );
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::SubjectSignatureAfterProvisionerSigning,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_legacy_digest_before_subject_signature() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    let kind = LongLivedRecipeKind::Runner;
    let mut legacy = recipe_digest_preimage(&fixture.runner_recipe, kind);
    legacy
        .as_object_mut()
        .expect("recipe preimage")
        .remove("subjectPopSignature");
    fixture.runner_recipe[kind.recipe_digest_field()] = Value::String(
        domain_digest(kind.recipe_digest_domain(), &legacy).expect("legacy digest"),
    );
    let mut provisioner_preimage = fixture.runner_recipe.clone();
    provisioner_preimage
        .as_object_mut()
        .expect("Runner recipe")
        .remove("provisionerSignature");
    fixture.runner_recipe["provisionerSignature"] =
        enrollment_recipe_test_provisioner_signature(
            &provisioner_preimage,
            &fixture.provisioner,
            kind.provisioner_domain(),
        );
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::LegacyRecipeDigestOrdering,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_old_recipe_digest_domain() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    let kind = LongLivedRecipeKind::Runner;
    fixture.runner_recipe[kind.recipe_digest_field()] = Value::String(
        domain_digest(
            kind.provisioner_domain(),
            &recipe_digest_preimage(&fixture.runner_recipe, kind),
        )
        .expect("old-domain digest"),
    );
    let mut provisioner_preimage = fixture.runner_recipe.clone();
    provisioner_preimage
        .as_object_mut()
        .expect("Runner recipe")
        .remove("provisionerSignature");
    fixture.runner_recipe["provisionerSignature"] =
        enrollment_recipe_test_provisioner_signature(
            &provisioner_preimage,
            &fixture.provisioner,
            kind.provisioner_domain(),
        );
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::LegacyRecipeDigestOrdering,
    );
}

#[test]
fn enrollment_recipe_falsification_rejects_digest_excluding_signature_bytes() {
    let mut fixture = EnrollmentRecipeTestFixture::ed25519();
    let kind = LongLivedRecipeKind::Runner;
    let mut excluded = recipe_digest_preimage(&fixture.runner_recipe, kind);
    excluded["subjectPopSignature"]
        .as_object_mut()
        .expect("subject signature")
        .remove("signatureBase64");
    fixture.runner_recipe[kind.recipe_digest_field()] = Value::String(
        domain_digest(kind.recipe_digest_domain(), &excluded).expect("signatureless digest"),
    );
    let mut provisioner_preimage = fixture.runner_recipe.clone();
    provisioner_preimage
        .as_object_mut()
        .expect("Runner recipe")
        .remove("provisionerSignature");
    fixture.runner_recipe["provisionerSignature"] =
        enrollment_recipe_test_provisioner_signature(
            &provisioner_preimage,
            &fixture.provisioner,
            kind.provisioner_domain(),
        );
    assert_enrollment_recipe_rejection(
        &fixture,
        LongLivedRecipeRejectionCode::RecipeDigestExcludesSubjectSignatureBytes,
    );
}

#[test]
fn enrollment_recipe_rejection_code_emitter_audit_reports_forty_three_production_emitters() {
    const ALL_CODES: [LongLivedRecipeRejectionCode; 43] = [
        LongLivedRecipeRejectionCode::AuthorityAnchorDigestMismatch,
        LongLivedRecipeRejectionCode::CanonicalBytesWrapperMismatch,
        LongLivedRecipeRejectionCode::CarrierInvalidJson,
        LongLivedRecipeRejectionCode::RecipeMissing,
        LongLivedRecipeRejectionCode::UnsignedSignedRecipe,
        LongLivedRecipeRejectionCode::RecipeInvalidJson,
        LongLivedRecipeRejectionCode::SchemaVersionMismatch,
        LongLivedRecipeRejectionCode::TagMismatch,
        LongLivedRecipeRejectionCode::KindMismatch,
        LongLivedRecipeRejectionCode::FieldClosureMismatch,
        LongLivedRecipeRejectionCode::RecipeSchemaViolation,
        LongLivedRecipeRejectionCode::MachinePopForbidden,
        LongLivedRecipeRejectionCode::ProvisionerSignatureMissing,
        LongLivedRecipeRejectionCode::ProvisionerRoleMismatch,
        LongLivedRecipeRejectionCode::ProvisionerKeyMismatch,
        LongLivedRecipeRejectionCode::ProvisionerSpkiMismatch,
        LongLivedRecipeRejectionCode::ProvisionerAlgorithmMismatch,
        LongLivedRecipeRejectionCode::ProvisionerSignatureInvalid,
        LongLivedRecipeRejectionCode::AnchorIdMismatch,
        LongLivedRecipeRejectionCode::AnchorGenerationMismatch,
        LongLivedRecipeRejectionCode::AnchorKeyDigestMismatch,
        LongLivedRecipeRejectionCode::AnchorMachineMismatch,
        LongLivedRecipeRejectionCode::SubjectIdentityMismatch,
        LongLivedRecipeRejectionCode::SubjectKeyRoleMismatch,
        LongLivedRecipeRejectionCode::SubjectKeyMalformedSpki,
        LongLivedRecipeRejectionCode::SubjectKeySpkiDigestMismatch,
        LongLivedRecipeRejectionCode::SubjectSignatureMissing,
        LongLivedRecipeRejectionCode::SubjectSignatureRoleMismatch,
        LongLivedRecipeRejectionCode::SubjectSignatureKeyMismatch,
        LongLivedRecipeRejectionCode::SubjectSignatureSpkiMismatch,
        LongLivedRecipeRejectionCode::SubjectSignatureAlgorithmMismatch,
        LongLivedRecipeRejectionCode::SubjectPopChallengeLength,
        LongLivedRecipeRejectionCode::SubjectPopChallengeAllZero,
        LongLivedRecipeRejectionCode::SubjectPopChallengeDigestMismatch,
        LongLivedRecipeRejectionCode::SubjectPopChallengeReused,
        LongLivedRecipeRejectionCode::SubjectPopDigestMismatch,
        LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
        LongLivedRecipeRejectionCode::ValidSubjectSignatureSubstitution,
        LongLivedRecipeRejectionCode::SubjectSignatureAfterProvisionerSigning,
        LongLivedRecipeRejectionCode::LegacyRecipeDigestOrdering,
        LongLivedRecipeRejectionCode::RecipeDigestExcludesSubjectSignatureBytes,
        LongLivedRecipeRejectionCode::RecipeDigestMismatch,
        LongLivedRecipeRejectionCode::WitnessRoleMismatch,
    ];
    let production_source = audited_authority_source!("fn verify_long_lived_enrollment_recipes("; "../enrollment.rs");
    let declaration = production_source
        .split_once("enum LongLivedRecipeRejectionCode {")
        .and_then(|(_, remainder)| remainder.split_once("}\n\n#[derive(Debug)]"))
        .expect("recipe rejection declaration has a stable boundary")
        .0;
    let declared: BTreeSet<_> = declaration
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.trim_end_matches(','))
        .collect();
    assert_eq!(
        declared.len(),
        43,
        "declared recipe rejection-code count drifted"
    );
    for code in ALL_CODES {
        let code_name = format!("{code:?}");
        assert!(
            declared.contains(code_name.as_str()),
            "emitter audit omits {code:?}"
        );
        let emitter = format!("LongLivedRecipeRejectionCode::{code:?}");
        assert!(
            production_source.contains(&emitter),
            "declared recipe rejection {code:?} has no production emitter",
        );
    }
}
