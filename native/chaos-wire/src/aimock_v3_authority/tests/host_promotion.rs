
struct HostPromotionAuthorityTestClock {
    now_boottime: u64,
}

impl TrustedMonotonicClock for HostPromotionAuthorityTestClock {
    fn boot_id(&self) -> Result<String, WireError> {
        Ok("boot-71".to_owned())
    }

    fn now_boottime(&self) -> Result<u64, WireError> {
        Ok(self.now_boottime)
    }
}

#[derive(Clone)]
struct HostPromotionAuthorityTestFixture {
    ledger: HostPromotionLedgerTestFixture,
    admission_authority_key: EnrollmentRecipeTestSubjectKey,
    now_boottime: u64,
}

impl HostPromotionAuthorityTestFixture {
    fn new() -> Self {
        Self::new_with_subject_keys(
            EnrollmentRecipeTestSubjectKey::ed25519(72),
            EnrollmentRecipeTestSubjectKey::ed25519(73),
        )
    }

    fn new_with_subject_keys(
        runner_key: EnrollmentRecipeTestSubjectKey,
        host_witness_key: EnrollmentRecipeTestSubjectKey,
    ) -> Self {
        let admission_authority_key = EnrollmentRecipeTestSubjectKey::ed25519(74);
        let mut fixture = Self {
            ledger: HostPromotionLedgerTestFixture::new_with_subject_keys(
                1,
                runner_key,
                host_witness_key,
            ),
            admission_authority_key,
            now_boottime: 15,
        };
        fixture.ledger.authority["admissionAuthorityKey"] = fixture
            .admission_authority_key
            .key_value("AdmissionAuthority");
        // The AdmissionAuthority runs on the host the long-lived enrollments name, so the
        // intent and lease built from its subject name that same host.
        let runner_subject = fixture.ledger.witness_value("runnerWitness")["subject"].clone();
        for field in ["machineIdSha256", "bootId", "nodeUid", "hostIncarnation"] {
            fixture.ledger.authority["admissionAuthority"][field] =
                runner_subject[field].clone();
        }
        host_promotion_authority_test_bind_intent_and_lease(&mut fixture, &|_, _| {});
        fixture
    }

    /// Points both witnesses at `intent`'s and `lease`'s stated digests, the authority's anchor
    /// digest, and the authority's validity, and re-signs each with its own key. The authority
    /// itself is not resealed here.
    fn bind_witnesses(&mut self, intent: &Value, lease: &Value) {
        let intent_digest = intent["campaignPromotionIntentSha256"].clone();
        let lease_digest = lease["hostLeaseSha256"].clone();
        let anchor_digest = self.ledger.authority["provisioningAnchorSha256"].clone();
        let validity = self.ledger.authority["validity"].clone();
        for kind in [
            LongLivedRecipeKind::Runner,
            LongLivedRecipeKind::HostWitness,
        ] {
            self.ledger.resign_witness(kind, &|witness| {
                witness["campaignPromotionIntentSha256"] = intent_digest.clone();
                witness["hostLeaseSha256"] = lease_digest.clone();
                witness["provisioningAnchorSha256"] = anchor_digest.clone();
                witness["validity"] = validity.clone();
            });
        }
    }

    /// Applies `edit` to the witness in `kind`'s slot, recomputes that witness's digest and
    /// signature with its own key, role, and domain, and re-signs the authority, so the vector
    /// differs from the positive control only in the edit.
    fn resign_witness(&mut self, kind: LongLivedRecipeKind, edit: &dyn Fn(&mut Value)) {
        self.ledger.resign_witness(kind, edit);
        self.resign();
    }

    /// Re-signs the AdmissionAuthority key proof with the fixture's own AdmissionAuthority key,
    /// then recomputes the authority digest and both authority signatures.
    fn resign(&mut self) {
        let key = self.admission_authority_key.clone();
        self.sign_admission_authority_key_proof_with(&key, &|_| {});
        self.reseal();
    }

    /// Signs `admissionAuthorityKeyProof` with `key` over the seven-field key-proof preimage
    /// (admissionAuthority, admissionAuthorityKey, campaignPromotionIntentSha256, the lease's
    /// hostLeaseSha256, machineEnrollmentRoot, provisioningAnchorSha256, validity), after
    /// `edit` changes that preimage. The preimage is assembled here from the design's field
    /// list in docs/chaos-aimock-bootstrap-v2-regate.md, independently of the production
    /// verifier.
    fn sign_admission_authority_key_proof_with(
        &mut self,
        key: &EnrollmentRecipeTestSubjectKey,
        edit: &dyn Fn(&mut Value),
    ) {
        let authority = &self.ledger.authority;
        let host_lease_sha256 = authority["exclusiveHostLease"]["bytesBase64"]
            .as_str()
            .and_then(|encoded| BASE64.decode(encoded).ok())
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .map(|lease| lease["hostLeaseSha256"].clone())
            .unwrap_or(Value::Null);
        let mut preimage = json!({
            "admissionAuthority": authority["admissionAuthority"],
            "admissionAuthorityKey": authority["admissionAuthorityKey"],
            "campaignPromotionIntentSha256": authority["campaignPromotionIntentSha256"],
            "hostLeaseSha256": host_lease_sha256,
            "machineEnrollmentRoot": authority["machineEnrollmentRoot"],
            "provisioningAnchorSha256": authority["provisioningAnchorSha256"],
            "validity": authority["validity"],
        });
        edit(&mut preimage);
        let bytes = canonical(&preimage);
        let mut signed =
            b"cortexkit-chaos-host-promotion-admission-authority-key-pop/v2".to_vec();
        signed.push(0);
        signed.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
        signed.extend_from_slice(&bytes);
        self.ledger.authority["admissionAuthorityKeyProof"] =
            key.signature_value("AdmissionAuthority", &signed, 0);
    }

    /// Recomputes the authority digest and both authority signatures without touching the
    /// AdmissionAuthority key proof.
    fn reseal(&mut self) {
        let digest_preimage = host_promotion_authority_digest_preimage(&self.ledger.authority)
            .expect("test authority digest preimage");
        self.ledger.authority["hostPromotionAuthoritySha256"] = Value::String(
            domain_digest(HOST_PROMOTION_AUTHORITY_DIGEST_DOMAIN, &digest_preimage)
                .expect("test authority digest"),
        );
        self.sign_current_digest();
    }

    fn sign_current_digest(&mut self) {
        let runner_preimage = host_promotion_authority_signature_preimage(
            &self.ledger.authority,
            HOST_PROMOTION_AUTHORITY_RUNNER_SIGNATURE_DOMAIN,
            HostPromotionAuthorityRejectionCode::RunnerSignatureInvalid,
        )
        .expect("Runner authority signature preimage");
        let host_witness_preimage = host_promotion_authority_signature_preimage(
            &self.ledger.authority,
            HOST_PROMOTION_AUTHORITY_HOST_WITNESS_SIGNATURE_DOMAIN,
            HostPromotionAuthorityRejectionCode::HostWitnessSignatureInvalid,
        )
        .expect("HostWitness authority signature preimage");
        let runner_signature =
            self.ledger
                .runner_key
                .signature_value("Runner", &runner_preimage, 0);
        let host_witness_signature = self.ledger.host_witness_key.signature_value(
            "HostWitness",
            &host_witness_preimage,
            0,
        );
        self.ledger.authority["runnerSignature"] = runner_signature;
        self.ledger.authority["hostWitnessSignature"] = host_witness_signature;
    }

    fn verify(
        &self,
    ) -> Result<
        VerifiedHostPromotionAuthoritySignatures,
        HostPromotionAuthorityVerificationRejection,
    > {
        verify_host_promotion_authority(
            provisioning_anchor_test_local(self.ledger.anchor_seed),
            &canonical(&self.ledger.authority),
            &self.ledger.replays,
            &HostPromotionAuthorityTestClock {
                now_boottime: self.now_boottime,
            },
        )
    }

    fn verdict(&self) -> HostPromotionAuthorityTestVerdict {
        match self.verify() {
            Ok(_) => HostPromotionAuthorityTestVerdict::Accepted,
            Err(HostPromotionAuthorityVerificationRejection::Authority(error)) => {
                HostPromotionAuthorityTestVerdict::AuthorityRejected(error.code)
            }
            Err(HostPromotionAuthorityVerificationRejection::ProvisioningAnchor(error)) => {
                HostPromotionAuthorityTestVerdict::ProvisioningRejected(error.code)
            }
            Err(HostPromotionAuthorityVerificationRejection::EnrollmentLedger(error)) => {
                HostPromotionAuthorityTestVerdict::LedgerRejected(error.code)
            }
            Err(HostPromotionAuthorityVerificationRejection::TrustedClock(_)) => {
                HostPromotionAuthorityTestVerdict::ClockRejected
            }
        }
    }
}

fn pre_marker_test_canonical_wrapper(schema_id: &str, bytes: &[u8]) -> Value {
    json!({
        "schemaVersion": "chaos.canonical-bytes/v2",
        "schemaId": schema_id,
        "encoding": "CanonicalJson",
        "bytesBase64": BASE64.encode(bytes),
        "byteLength": bytes.len(),
        "sha256": digest(bytes),
    })
}

/// Gives the HostPromotionAuthority a schema-valid CampaignPromotionIntent and exclusive lease
/// that agree with `marker` and with the authority's AdmissionAuthority subject, then recomputes
/// the lease, intent, and authority digests and the authority signatures.
///
/// The intent takes campaign, release, lease ID, host incarnation, and root generation from the
/// marker, and machine, boot, and node identity from the subject; the subject's host
/// incarnation is set to the marker's. `edit` changes the intent, lease, or subject after they
/// agree and before any digest is computed, so a vector built with it differs from the positive
/// control only in the edited field.
fn pre_marker_test_bind_campaign_intent(
    host: &mut HostPromotionAuthorityTestFixture,
    marker: &Value,
    edit: &dyn Fn(&mut Value, &mut Value, &mut Value),
) {
    let authority = &mut host.ledger.authority;
    let mut subject = authority["admissionAuthority"].clone();
    subject["hostIncarnation"] = marker["hostLease"]["hostIncarnation"].clone();
    let mut intent: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/chaos-wire/bootstrap-v2-schema/campaign-promotion-intent.v2.valid.json"
    )))
    .expect("campaign intent sample");
    intent["campaignId"] = marker["campaignId"].clone();
    intent["releaseManifestSha256"] = marker["releaseManifestSha256"].clone();
    intent["runtimeImagePolicySha256"] = marker["runtimeImagePolicySha256"].clone();
    intent["releaseIdentity"] = marker["releaseIdentity"].clone();
    intent["hostLeaseId"] = marker["hostLease"]["leaseId"].clone();
    intent["rootGeneration"] = marker["hostLease"]["rootGeneration"].clone();
    let mut lease: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/chaos-wire/bootstrap-v2-schema/exclusive-host-promotion-lease.v2.valid.json"
    )))
    .expect("exclusive lease sample");
    lease["leaseId"] = intent["hostLeaseId"].clone();
    lease["rootGeneration"] = intent["rootGeneration"].clone();
    for field in ["machineIdSha256", "bootId", "nodeUid", "hostIncarnation"] {
        intent[field] = subject[field].clone();
        lease[field] = subject[field].clone();
    }
    lease["validity"] = authority["validity"].clone();
    edit(&mut intent, &mut lease, &mut subject);
    host_promotion_authority_test_seal_intent_and_lease(
        host,
        intent,
        lease,
        subject,
        &|_, _| {},
    );
}

fn host_promotion_authority_test_campaign_intent_sample() -> Value {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/chaos-wire/bootstrap-v2-schema/campaign-promotion-intent.v2.valid.json"
    )))
    .expect("campaign intent sample")
}

fn host_promotion_authority_test_exclusive_lease_sample() -> Value {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/chaos-wire/bootstrap-v2-schema/exclusive-host-promotion-lease.v2.valid.json"
    )))
    .expect("exclusive lease sample")
}

/// Recomputes the intent's trailing digest over its current fields.
fn host_promotion_authority_test_refresh_intent_digest(intent: &mut Value) {
    let mut preimage = intent.as_object().expect("test intent object").clone();
    preimage.remove("campaignPromotionIntentSha256");
    intent["campaignPromotionIntentSha256"] = Value::String(
        domain_digest(
            "cortexkit-chaos-campaign-promotion-intent-digest/v2",
            &Value::Object(preimage),
        )
        .expect("test intent digest"),
    );
}

/// Recomputes the lease's trailing digest, points the intent at it, and recomputes the intent
/// digest, so an edit to either value leaves both digests and the link between them correct.
fn host_promotion_authority_test_relink_intent_and_lease(
    intent: &mut Value,
    lease: &mut Value,
) {
    let mut preimage = lease.as_object().expect("test lease object").clone();
    preimage.remove("hostLeaseSha256");
    lease["hostLeaseSha256"] = Value::String(
        domain_digest(
            "cortexkit-chaos-host-promotion-exclusive-lease-digest/v2",
            &Value::Object(preimage),
        )
        .expect("test lease digest"),
    );
    intent["exclusiveHostLeaseSha256"] = lease["hostLeaseSha256"].clone();
    host_promotion_authority_test_refresh_intent_digest(intent);
}

/// Makes `subject` the lease holder and the authority's AdmissionAuthority, computes the lease
/// and intent digests, applies `after_digests`, and stores the intent and lease in the
/// authority, whose intent digest alias takes the intent's stated digest. Then re-signs the
/// AdmissionAuthority key proof, the authority digest, and both authority signatures.
///
/// `after_digests` lets a falsifying vector change a value after its digest is computed; a
/// vector that must keep the digests correct calls
/// `host_promotion_authority_test_relink_intent_and_lease` itself.
fn host_promotion_authority_test_seal_intent_and_lease(
    host: &mut HostPromotionAuthorityTestFixture,
    mut intent: Value,
    mut lease: Value,
    subject: Value,
    after_digests: &dyn Fn(&mut Value, &mut Value),
) {
    lease["holder"] = subject.clone();
    host_promotion_authority_test_relink_intent_and_lease(&mut intent, &mut lease);
    after_digests(&mut intent, &mut lease);
    // Both witnesses name the intent and lease digests exactly as stated, so a vector that
    // breaks the intent or lease itself is refused by that check, not by a witness join.
    host.bind_witnesses(&intent, &lease);
    let authority = &mut host.ledger.authority;
    authority["admissionAuthority"] = subject;
    authority["campaignPromotionIntentSha256"] =
        intent["campaignPromotionIntentSha256"].clone();
    authority["campaignPromotionIntent"] = pre_marker_test_canonical_wrapper(
        "chaos.campaign-promotion-intent/v2",
        &canonical(&intent),
    );
    authority["exclusiveHostLease"] = pre_marker_test_canonical_wrapper(
        "chaos.exclusive-host-promotion-lease/v2",
        &canonical(&lease),
    );
    host.resign();
}

/// Gives the authority a schema-valid intent and exclusive lease that name its own
/// AdmissionAuthority subject as host and holder, the test anchor's generation (1), and the
/// authority's validity; then seals them with `after_digests` as
/// `host_promotion_authority_test_seal_intent_and_lease` describes.
fn host_promotion_authority_test_bind_intent_and_lease(
    host: &mut HostPromotionAuthorityTestFixture,
    after_digests: &dyn Fn(&mut Value, &mut Value),
) {
    let subject = host.ledger.authority["admissionAuthority"].clone();
    let mut intent = host_promotion_authority_test_campaign_intent_sample();
    let mut lease = host_promotion_authority_test_exclusive_lease_sample();
    intent["rootGeneration"] = json!(1);
    lease["rootGeneration"] = json!(1);
    lease["leaseId"] = intent["hostLeaseId"].clone();
    for field in ["machineIdSha256", "bootId", "nodeUid", "hostIncarnation"] {
        intent[field] = subject[field].clone();
        lease[field] = subject[field].clone();
    }
    lease["validity"] = host.ledger.authority["validity"].clone();
    host_promotion_authority_test_seal_intent_and_lease(
        host,
        intent,
        lease,
        subject,
        after_digests,
    );
}

fn pre_marker_test_receipt_and_head(
    signed_frame_bytes: &[u8],
    position: &Value,
    verify_exact_receipt: bool,
) -> (Value, Value, Value) {
    let file_identity = pre_marker_test_file_identity();
    let start_offset = position["offset"].as_u64().expect("test position offset");
    let framed_length =
        u64::try_from(signed_frame_bytes.len() + 1).expect("test signed frame length");
    let end_offset = start_offset + framed_length;
    let mut frame_bytes = signed_frame_bytes.to_vec();
    frame_bytes.push(b'\n');
    let mut receipt = json!({
        "schemaVersion": "chaos.admission-authority-receipt/v2",
        "sourceId": position["sourceId"],
        "ledgerFile": ADMISSION_AUTHORITY_LEDGER_FILE,
        "fileIdentity": file_identity,
        "fileObservationBefore": {
            "stableIdentity": pre_marker_test_file_identity(),
            "size": start_offset.to_string(),
        },
        "fileObservationAfter": {
            "stableIdentity": pre_marker_test_file_identity(),
            "size": end_offset.to_string(),
        },
        "fileId": position["fileId"],
        "executorTerm": position["executorTerm"],
        "sequence": position["sequence"],
        "startOffset": start_offset,
        "endOffset": end_offset,
        "framedLength": framed_length,
        "previousHeadSha256": ZERO_SHA256,
        "payloadSha256": digest(signed_frame_bytes),
        "frameSha256": digest(&frame_bytes),
    });
    let head_sha256 = if verify_exact_receipt {
        domain_digest(
            "cortexkit-chaos-admission-authority-head-digest/v2",
            &receipt,
        )
        .expect("test admission receipt head digest")
    } else {
        position["recordSha256"]
            .as_str()
            .expect("test position digest")
            .to_owned()
    };
    let actual_position = json!({
        "sourceId": position["sourceId"],
        "fileId": position["fileId"],
        "executorTerm": position["executorTerm"],
        "sequence": position["sequence"],
        "offset": start_offset,
        "recordSha256": head_sha256,
    });
    receipt["headSha256"] = Value::String(head_sha256.clone());
    receipt["position"] = actual_position.clone();
    let head = json!({
        "sourceId": position["sourceId"],
        "ledgerFile": ADMISSION_AUTHORITY_LEDGER_FILE,
        "fileId": position["fileId"],
        "executorTerm": position["executorTerm"],
        "sequence": position["sequence"],
        "endOffset": end_offset,
        "headSha256": head_sha256,
    });
    (receipt, head, actual_position)
}

fn pre_marker_test_record_ref(
    record_kind: &str,
    recipe_schema_id: &str,
    recipe: &Value,
    signatures: Vec<Value>,
    position: &Value,
    verify_exact_receipt: bool,
) -> Value {
    let recipe_bytes = canonical(recipe);
    let signed_frame = json!({
        "schemaVersion": "chaos.admission-authority-signed-frame/v2",
        "recordKind": record_kind,
        "signedRecipe": pre_marker_test_canonical_wrapper(recipe_schema_id, &recipe_bytes),
        "signatures": signatures,
    });
    let signed_frame_bytes = canonical(&signed_frame);
    let (receipt, head, actual_position) =
        pre_marker_test_receipt_and_head(&signed_frame_bytes, position, verify_exact_receipt);
    let mut record = json!({
        "schemaVersion": "chaos.admission-authority-record/v2",
        "recordKind": record_kind,
        "signedFrame": pre_marker_test_canonical_wrapper(
            "chaos.admission-authority-signed-frame/v2",
            &signed_frame_bytes,
        ),
        "receipt": receipt,
        "resultingHead": head,
    });
    let record_sha256 = domain_digest(
        "cortexkit-chaos-admission-authority-record-digest/v2",
        &record,
    )
    .expect("test admission record digest");
    record["recordSha256"] = Value::String(record_sha256.clone());
    let record_bytes = canonical(&record);
    json!({
        "record": pre_marker_test_canonical_wrapper(
            "chaos.admission-authority-record/v2",
            &record_bytes,
        ),
        "recordSha256": record_sha256,
        "receipt": record["receipt"],
        "head": record["resultingHead"],
        "position": actual_position,
    })
}

fn pre_marker_test_fence_ref(host: &HostPromotionAuthorityTestFixture) -> Value {
    let authority = &host.ledger.authority;
    let mut recipe = json!({
        "schemaVersion": "chaos.fence-acquisition-recipe/v2",
        "tag": "FenceAcquisitionRecipe",
        "arm": "Genesis",
        "requestedNextTerm": 1,
        "fenceLeaseId": "ab".repeat(32),
        "holder": authority["admissionAuthority"],
        "holderKey": authority["admissionAuthorityKey"],
        "hostPromotionAuthoritySha256": authority["hostPromotionAuthoritySha256"],
        "campaignPromotionIntentSha256": authority["campaignPromotionIntentSha256"],
        "validity": authority["validity"],
        "priorHead": {
            "sourceId": "chaos-admission-authority",
            "fileId": pre_marker_test_file_id(),
            "executorTerm": 0,
            "sequence": 0,
            "endOffset": 0,
            "headSha256": ZERO_SHA256,
        },
        "priorFence": null,
        "priorHolderDeathProof": null,
        "supersessionAuthorization": null,
    });
    let recipe_digest = domain_digest(
        "cortexkit-chaos-admission-fence-acquisition-recipe-digest/v2",
        &recipe,
    )
    .expect("test fence recipe digest");
    recipe["fenceAcquisitionRecipeSha256"] = Value::String(recipe_digest);
    let sign = |key: &EnrollmentRecipeTestSubjectKey, role: &str, domain: &str| {
        let bytes = canonical(&recipe);
        let mut preimage = domain.as_bytes().to_vec();
        preimage.push(0);
        preimage.extend_from_slice(
            &u32::try_from(bytes.len())
                .expect("test fence preimage length")
                .to_be_bytes(),
        );
        preimage.extend_from_slice(&bytes);
        key.signature_value(role, &preimage, 0)
    };
    let position = json!({
        "sourceId": "chaos-admission-authority",
        "fileId": pre_marker_test_file_id(),
        "executorTerm": 1,
        "sequence": 1,
        "offset": 0,
        "recordSha256": ZERO_SHA256,
    });
    pre_marker_test_record_ref(
        "FenceAcquisition",
        "chaos.fence-acquisition-recipe/v2",
        &recipe,
        vec![
            sign(
                &host.ledger.runner_key,
                "Runner",
                "cortexkit-chaos-admission-fence-acquisition-runner/v2",
            ),
            sign(
                &host.ledger.host_witness_key,
                "HostWitness",
                "cortexkit-chaos-admission-fence-acquisition-host-witness/v2",
            ),
        ],
        &position,
        true,
    )
}

/// The keys that sign each marker-rooted slot of positions 2 through 6. `marker()` uses the keys
/// the test marker names everywhere; a falsifying vector swaps exactly one slot for a valid key
/// the attacker controls, so the record is still correctly signed by the key it names.
#[derive(Clone)]
struct PreMarkerTestSigners {
    /// The Runner and HostWitness signers of HostLeaseAcquired and CampaignCaCreated, the slots
    /// the provisioning-anchor chain verifies. `None` signs with the Runner or HostWitness key
    /// the HostPromotionAuthority fixture enrolls.
    host_lease_runner: Option<EnrollmentRecipeTestSubjectKey>,
    host_lease_host_witness: Option<EnrollmentRecipeTestSubjectKey>,
    campaign_ca_runner: Option<EnrollmentRecipeTestSubjectKey>,
    campaign_ca_host_witness: Option<EnrollmentRecipeTestSubjectKey>,
    campaign_ca_root: SigningKey,
    campaign_ca_pop: SigningKey,
    signer_creation_campaign_ca: SigningKey,
    admission_signer_root: SigningKey,
    admission_signer_pop: SigningKey,
    capability_evaluated: SigningKey,
    network_compiled: SigningKey,
    campaign_declared: SigningKey,
}

impl PreMarkerTestSigners {
    fn marker() -> Self {
        let campaign_ca = active_campaign_marker_test_campaign_ca();
        let admission_signer = active_campaign_marker_test_admission_signer();
        Self {
            host_lease_runner: None,
            host_lease_host_witness: None,
            campaign_ca_runner: None,
            campaign_ca_host_witness: None,
            campaign_ca_root: campaign_ca.clone(),
            campaign_ca_pop: campaign_ca.clone(),
            signer_creation_campaign_ca: campaign_ca,
            admission_signer_root: admission_signer.clone(),
            admission_signer_pop: admission_signer.clone(),
            capability_evaluated: admission_signer.clone(),
            network_compiled: admission_signer.clone(),
            campaign_declared: admission_signer,
        }
    }

    /// A self-consistent chain rooted at a CampaignCa and AdmissionSigner the marker does not
    /// name: every record is signed by exactly the key it claims.
    fn attacker() -> Self {
        let campaign_ca = pre_marker_test_attacker_campaign_ca();
        let admission_signer = pre_marker_test_attacker_admission_signer();
        Self {
            host_lease_runner: None,
            host_lease_host_witness: None,
            campaign_ca_runner: None,
            campaign_ca_host_witness: None,
            campaign_ca_root: campaign_ca.clone(),
            campaign_ca_pop: campaign_ca.clone(),
            signer_creation_campaign_ca: campaign_ca,
            admission_signer_root: admission_signer.clone(),
            admission_signer_pop: admission_signer.clone(),
            capability_evaluated: admission_signer.clone(),
            network_compiled: admission_signer.clone(),
            campaign_declared: admission_signer,
        }
    }
}

fn pre_marker_test_attacker_campaign_ca() -> SigningKey {
    SigningKey::from_bytes(&[91; 32])
}

fn pre_marker_test_attacker_admission_signer() -> SigningKey {
    SigningKey::from_bytes(&[92; 32])
}

fn pre_marker_test_campaign_ca_signature(
    key: &SigningKey,
    domain: &str,
    recipe: &Value,
) -> Value {
    trust_roster_test_signature(
        key,
        &trust_roster_test_control_root(key, "CampaignCa", "campaign-ca-1"),
        domain,
        recipe,
    )
}

fn pre_marker_test_admission_signer_signature(
    key: &SigningKey,
    domain: &str,
    recipe: &Value,
) -> Value {
    trust_roster_test_signature(
        key,
        &trust_roster_test_control_root(key, "AdmissionSigner", "admission-signer-1"),
        domain,
        recipe,
    )
}

/// The bundle field names of the seven pre-marker records, in position order.
const PRE_MARKER_TEST_RECORD_FIELDS: [&str; 7] = [
    "fence",
    "hostLeaseAcquired",
    "campaignCaCreated",
    "admissionSignerCreated",
    "capabilityEvaluated",
    "networkCompiled",
    "campaignDeclared",
];

/// What one recipe needs from the rest of the bundle: the campaign intent and ID every recipe
/// carries, and the digest of each earlier record, keyed by bundle field name.
fn pre_marker_test_links_from_bundle(bundle: &Value, marker_bytes: &[u8]) -> Value {
    let marker: Value = serde_json::from_slice(marker_bytes).expect("test marker JSON");
    let mut links = json!({
        "campaignPromotionIntentSha256": bundle["campaignPromotionIntentSha256"],
        "campaignId": marker["campaignId"],
    });
    for field_name in PRE_MARKER_TEST_RECORD_FIELDS {
        links[field_name] = bundle[field_name]["recordSha256"].clone();
    }
    links
}

/// A complete recipe for one non-fence pre-marker record. It starts from the schema-valid sample
/// for its kind and fills every field the verifier joins: the campaign intent, the full
/// HostPromotionAuthority digest, exclusive lease, and validity, the created key, and the digest
/// of each earlier record that `links` already knows.
fn pre_marker_test_recipe(
    host: &HostPromotionAuthorityTestFixture,
    record_kind: &str,
    links: &Value,
    signers: &PreMarkerTestSigners,
) -> Value {
    let sample = match record_kind {
        "HostLeaseAcquired" => include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/chaos-wire/bootstrap-v2-schema/host-lease-acquired-recipe.v2.valid.json"
        )),
        "CampaignCaCreated" => include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/chaos-wire/bootstrap-v2-schema/campaign-ca-created-recipe.v2.valid.json"
        )),
        "AdmissionSignerCreated" => include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/chaos-wire/bootstrap-v2-schema/admission-signer-created-recipe.v2.valid.json"
        )),
        "CapabilityEvaluated" => include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/chaos-wire/bootstrap-v2-schema/capability-evaluated-recipe.v2.valid.json"
        )),
        "NetworkCompiled" => include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/chaos-wire/bootstrap-v2-schema/network-compiled-recipe.v2.valid.json"
        )),
        "CampaignDeclared" => include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/chaos-wire/bootstrap-v2-schema/campaign-declared-recipe.v2.valid.json"
        )),
        _ => panic!("{record_kind} is not a non-fence pre-marker record"),
    };
    let mut recipe: Value = serde_json::from_str(sample).expect("sample recipe JSON");
    let authority = &host.ledger.authority;
    recipe["campaignId"] = links["campaignId"].clone();
    recipe["campaignPromotionIntentSha256"] = links["campaignPromotionIntentSha256"].clone();
    recipe["validity"] = authority["validity"].clone();
    let link = |recipe: &mut Value, recipe_field: &str, record_field: &str| {
        if links[record_field].is_string() {
            recipe[recipe_field] = links[record_field].clone();
        }
    };
    match record_kind {
        "HostLeaseAcquired" => {
            recipe["hostPromotionAuthoritySha256"] =
                authority["hostPromotionAuthoritySha256"].clone();
            recipe["hostLease"] = authority["exclusiveHostLease"].clone();
            link(&mut recipe, "fenceAuthorityRecordSha256", "fence");
        }
        "CampaignCaCreated" => {
            recipe["hostPromotionAuthoritySha256"] =
                authority["hostPromotionAuthoritySha256"].clone();
            recipe["campaignCa"] = trust_roster_test_control_root(
                &signers.campaign_ca_root,
                "CampaignCa",
                "campaign-ca-1",
            );
            link(&mut recipe, "hostLeaseRecordSha256", "hostLeaseAcquired");
        }
        "AdmissionSignerCreated" => {
            recipe["admissionSigner"] = trust_roster_test_control_root(
                &signers.admission_signer_root,
                "AdmissionSigner",
                "admission-signer-1",
            );
            link(&mut recipe, "campaignCaRecordSha256", "campaignCaCreated");
        }
        "CapabilityEvaluated" => {
            link(
                &mut recipe,
                "admissionSignerRecordSha256",
                "admissionSignerCreated",
            );
        }
        "NetworkCompiled" => {
            link(&mut recipe, "capabilityRecordSha256", "capabilityEvaluated");
        }
        "CampaignDeclared" => {
            recipe["fencedExecutorTerm"] = Value::from(1);
            link(&mut recipe, "fenceAuthorityRecordSha256", "fence");
            link(&mut recipe, "hostLeaseRecordSha256", "hostLeaseAcquired");
            link(&mut recipe, "campaignCaRecordSha256", "campaignCaCreated");
            link(
                &mut recipe,
                "admissionSignerRecordSha256",
                "admissionSignerCreated",
            );
            link(&mut recipe, "capabilityRecordSha256", "capabilityEvaluated");
            link(&mut recipe, "networkRecordSha256", "networkCompiled");
        }
        _ => unreachable!("record kind was matched above"),
    }
    recipe
}

fn pre_marker_test_signature_preimage(domain: &str, recipe: &Value) -> Vec<u8> {
    let bytes = canonical(recipe);
    let mut preimage = domain.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(
        &u32::try_from(bytes.len())
            .expect("test preimage length")
            .to_be_bytes(),
    );
    preimage.extend_from_slice(&bytes);
    preimage
}

/// The ordered signature set one non-fence pre-marker record requires, each slot signed over
/// `recipe` by the key `signers` assigns to it.
fn pre_marker_test_record_signatures(
    host: &HostPromotionAuthorityTestFixture,
    record_kind: &str,
    recipe: &Value,
    signers: &PreMarkerTestSigners,
) -> Vec<Value> {
    let anchor_rooted = |runner: &Option<EnrollmentRecipeTestSubjectKey>,
                         host_witness: &Option<EnrollmentRecipeTestSubjectKey>,
                         runner_domain: &str,
                         host_witness_domain: &str| {
        vec![
            runner
                .as_ref()
                .unwrap_or(&host.ledger.runner_key)
                .signature_value(
                    "Runner",
                    &pre_marker_test_signature_preimage(runner_domain, recipe),
                    0,
                ),
            host_witness
                .as_ref()
                .unwrap_or(&host.ledger.host_witness_key)
                .signature_value(
                    "HostWitness",
                    &pre_marker_test_signature_preimage(host_witness_domain, recipe),
                    0,
                ),
        ]
    };
    match record_kind {
        "HostLeaseAcquired" => anchor_rooted(
            &signers.host_lease_runner,
            &signers.host_lease_host_witness,
            "cortexkit-chaos-admission-host-lease-acquired-runner/v2",
            "cortexkit-chaos-admission-host-lease-acquired-host-witness/v2",
        ),
        "CampaignCaCreated" => {
            let mut signatures = anchor_rooted(
                &signers.campaign_ca_runner,
                &signers.campaign_ca_host_witness,
                "cortexkit-chaos-admission-campaign-ca-created-runner/v2",
                "cortexkit-chaos-admission-campaign-ca-created-host-witness/v2",
            );
            signatures.push(pre_marker_test_campaign_ca_signature(
                &signers.campaign_ca_pop,
                "cortexkit-chaos-admission-campaign-ca-created-pop/v2",
                recipe,
            ));
            signatures
        }
        "AdmissionSignerCreated" => vec![
            pre_marker_test_campaign_ca_signature(
                &signers.signer_creation_campaign_ca,
                "cortexkit-chaos-admission-admission-signer-created-campaign-ca/v2",
                recipe,
            ),
            pre_marker_test_admission_signer_signature(
                &signers.admission_signer_pop,
                "cortexkit-chaos-admission-admission-signer-created-pop/v2",
                recipe,
            ),
        ],
        "CapabilityEvaluated" => vec![pre_marker_test_admission_signer_signature(
            &signers.capability_evaluated,
            "cortexkit-chaos-admission-capability-evaluated/v2",
            recipe,
        )],
        "NetworkCompiled" => vec![pre_marker_test_admission_signer_signature(
            &signers.network_compiled,
            "cortexkit-chaos-admission-network-compiled/v2",
            recipe,
        )],
        "CampaignDeclared" => vec![pre_marker_test_admission_signer_signature(
            &signers.campaign_declared,
            "cortexkit-chaos-admission-campaign-declared/v2",
            recipe,
        )],
        _ => panic!("{record_kind} is not a non-fence pre-marker record"),
    }
}

/// Complete recipe and ordered signature set for one non-fence pre-marker record.
fn pre_marker_test_generic_record_parts(
    host: &HostPromotionAuthorityTestFixture,
    record_kind: &str,
    links: &Value,
    signers: &PreMarkerTestSigners,
) -> (Value, Vec<Value>) {
    let recipe = pre_marker_test_recipe(host, record_kind, links, signers);
    let signatures = pre_marker_test_record_signatures(host, record_kind, &recipe, signers);
    (recipe, signatures)
}

fn pre_marker_test_bundle_value(
    host: &HostPromotionAuthorityTestFixture,
    marker_bytes: &[u8],
) -> Value {
    pre_marker_test_bundle_value_with_signers(
        host,
        marker_bytes,
        &PreMarkerTestSigners::marker(),
    )
}

fn pre_marker_test_bundle_value_with_signers(
    host: &HostPromotionAuthorityTestFixture,
    marker_bytes: &[u8],
    signers: &PreMarkerTestSigners,
) -> Value {
    pre_marker_test_bundle_value_tampered(
        host,
        marker_bytes,
        signers,
        &|_, _| {},
        &|_, _, _| {},
    )
}

/// Builds the bundle in position order so every recipe binds the real digest of each earlier
/// record. `recipe_hook` edits a recipe before it is signed, so the signatures still cover the
/// edited recipe; `signature_hook` edits the signed set afterwards. Later records bind whatever
/// record the hooks produced, so a vector differs from the positive control in one place only.
fn pre_marker_test_bundle_value_tampered(
    host: &HostPromotionAuthorityTestFixture,
    marker_bytes: &[u8],
    signers: &PreMarkerTestSigners,
    recipe_hook: &dyn Fn(&str, &mut Value),
    signature_hook: &dyn Fn(&str, &Value, &mut Vec<Value>),
) -> Value {
    let marker: Value = serde_json::from_slice(marker_bytes).expect("test marker JSON");
    let authority_bytes = canonical(&host.ledger.authority);
    let intent = host.ledger.authority["campaignPromotionIntentSha256"].clone();
    let record_specs = [
        (
            "hostLeaseAcquired",
            "HostLeaseAcquired",
            "chaos.host-lease-acquired-recipe/v2",
            marker["hostLease"]["acquiredPosition"].clone(),
        ),
        (
            "campaignCaCreated",
            "CampaignCaCreated",
            "chaos.campaign-ca-created-recipe/v2",
            marker["campaignCaCreatedPosition"].clone(),
        ),
        (
            "admissionSignerCreated",
            "AdmissionSignerCreated",
            "chaos.admission-signer-created-recipe/v2",
            marker["admissionSignerCreatedPosition"].clone(),
        ),
        (
            "capabilityEvaluated",
            "CapabilityEvaluated",
            "chaos.capability-evaluated-recipe/v2",
            marker["capabilityEvaluationPosition"].clone(),
        ),
        (
            "networkCompiled",
            "NetworkCompiled",
            "chaos.network-compiled-recipe/v2",
            marker["networkCompilationPosition"].clone(),
        ),
        (
            "campaignDeclared",
            "CampaignDeclared",
            "chaos.campaign-declared-recipe/v2",
            marker["admissionPosition"].clone(),
        ),
    ];
    let fence = pre_marker_test_fence_ref(host);
    let mut links = json!({
        "campaignPromotionIntentSha256": intent,
        "campaignId": marker["campaignId"],
        "fence": fence["recordSha256"],
    });
    let mut records = Map::new();
    for (field_name, record_kind, recipe_schema, position) in &record_specs {
        let mut recipe = pre_marker_test_recipe(host, record_kind, &links, signers);
        recipe_hook(record_kind, &mut recipe);
        let mut signatures =
            pre_marker_test_record_signatures(host, record_kind, &recipe, signers);
        signature_hook(record_kind, &recipe, &mut signatures);
        let record = pre_marker_test_record_ref(
            record_kind,
            recipe_schema,
            &recipe,
            signatures,
            position,
            false,
        );
        links[*field_name] = record["recordSha256"].clone();
        records.insert((*field_name).to_owned(), record);
    }
    let campaign_declared = &records["campaignDeclared"];
    let lifecycle = json!({
        "schemaVersion": "chaos.campaign-lifecycle/v1",
        "campaignId": marker["campaignId"],
        "admissionHeadSha256": campaign_declared["head"]["headSha256"],
        "entries": [{
            "state": "Declared",
            "position": campaign_declared["position"],
            "eadEvidenceSha256": null,
        }],
    });
    let fence_position = fence["position"].clone();
    let mut bundle = json!({
        "schemaVersion": "chaos.pre-marker-authority-bundle/v2",
        "tag": "PreMarkerAuthorityBundle",
        "activeMarkerDigest": digest(marker_bytes),
        "campaignPromotionIntentSha256": intent.clone(),
        "hostPromotionAuthority": pre_marker_test_canonical_wrapper(
            "chaos.host-promotion-authority/v2",
            &authority_bytes,
        ),
        "fence": fence,
        "hostLeaseAcquired": records.remove("hostLeaseAcquired").expect("test host lease"),
        "campaignCaCreated": records.remove("campaignCaCreated").expect("test campaign CA"),
        "admissionSignerCreated": records.remove("admissionSignerCreated").expect("test signer"),
        "capabilityEvaluated": records.remove("capabilityEvaluated").expect("test capability"),
        "networkCompiled": records.remove("networkCompiled").expect("test network"),
        "campaignDeclared": records.remove("campaignDeclared").expect("test declaration"),
        "declaredLifecycle": pre_marker_test_canonical_wrapper(
            "chaos.campaign-lifecycle/v1",
            &canonical(&lifecycle),
        ),
        "positionVector": [
            { "index": 0, "recordKind": "FenceAcquisition", "markerField": null, "position": fence_position },
            { "index": 1, "recordKind": "HostLeaseAcquired", "markerField": "hostLease.acquiredPosition", "position": marker["hostLease"]["acquiredPosition"] },
            { "index": 2, "recordKind": "CampaignCaCreated", "markerField": "campaignCaCreatedPosition", "position": marker["campaignCaCreatedPosition"] },
            { "index": 3, "recordKind": "AdmissionSignerCreated", "markerField": "admissionSignerCreatedPosition", "position": marker["admissionSignerCreatedPosition"] },
            { "index": 4, "recordKind": "CapabilityEvaluated", "markerField": "capabilityEvaluationPosition", "position": marker["capabilityEvaluationPosition"] },
            { "index": 5, "recordKind": "NetworkCompiled", "markerField": "networkCompilationPosition", "position": marker["networkCompilationPosition"] },
            { "index": 6, "recordKind": "CampaignDeclared", "markerField": "admissionPosition", "position": marker["admissionPosition"] },
        ],
    });
    let bundle_digest = domain_digest(
        "cortexkit-chaos-bootstrap-pre-marker-authority-bundle-digest/v2",
        &bundle,
    )
    .expect("test pre-marker bundle digest");
    bundle["preMarkerAuthorityBundleSha256"] = Value::String(bundle_digest);
    bundle
}

#[derive(Clone)]
struct PreMarkerAuthorityTestFixture {
    host: HostPromotionAuthorityTestFixture,
    marker_bytes: Vec<u8>,
    bundle: Value,
}

impl PreMarkerAuthorityTestFixture {
    fn new() -> Self {
        Self::new_with_subject_keys(
            EnrollmentRecipeTestSubjectKey::ed25519(72),
            EnrollmentRecipeTestSubjectKey::ed25519(73),
        )
    }

    fn new_with_subject_keys(
        runner_key: EnrollmentRecipeTestSubjectKey,
        host_witness_key: EnrollmentRecipeTestSubjectKey,
    ) -> Self {
        let mut host = HostPromotionAuthorityTestFixture::new_with_subject_keys(
            runner_key,
            host_witness_key,
        );
        let marker = active_campaign_marker_test_value("campaign");
        pre_marker_test_bind_campaign_intent(&mut host, &marker, &|_, _, _| {});
        let marker_bytes = canonical(&marker);
        let bundle = pre_marker_test_bundle_value(&host, &marker_bytes);
        Self {
            host,
            marker_bytes,
            bundle,
        }
    }

    /// Binds the intent, lease, and subject to the default test marker, applies `edit` to
    /// them, then builds the whole bundle against that marker after `marker_edit`. Every
    /// record, digest, and signature is computed from the edited values, so only a join
    /// between the marker, intent, lease, and subject can refuse the result.
    fn new_with_intent_edits(
        marker_edit: &dyn Fn(&mut Value),
        edit: &dyn Fn(&mut Value, &mut Value, &mut Value),
    ) -> Self {
        let mut host = HostPromotionAuthorityTestFixture::new();
        let mut marker = active_campaign_marker_test_value("campaign");
        pre_marker_test_bind_campaign_intent(&mut host, &marker, edit);
        marker_edit(&mut marker);
        let marker_bytes = canonical(&marker);
        let bundle = pre_marker_test_bundle_value(&host, &marker_bytes);
        Self {
            host,
            marker_bytes,
            bundle,
        }
    }

    fn resign_bundle(&mut self) {
        let mut preimage = self.bundle.as_object().expect("test bundle object").clone();
        preimage.remove("preMarkerAuthorityBundleSha256");
        self.bundle["preMarkerAuthorityBundleSha256"] = Value::String(
            domain_digest(
                "cortexkit-chaos-bootstrap-pre-marker-authority-bundle-digest/v2",
                &Value::Object(preimage),
            )
            .expect("test bundle digest"),
        );
    }

    fn sync_host_authority_wrapper(&mut self) {
        let authority_bytes = canonical(&self.host.ledger.authority);
        self.bundle["hostPromotionAuthority"] = pre_marker_test_canonical_wrapper(
            "chaos.host-promotion-authority/v2",
            &authority_bytes,
        );
        self.resign_bundle();
    }

    fn mutate_fence_recipe(
        &mut self,
        mutation: impl FnOnce(&mut Value),
        resign_signatures: bool,
    ) {
        let record_bytes = BASE64
            .decode(
                self.bundle["fence"]["record"]["bytesBase64"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        let record: Value = serde_json::from_slice(&record_bytes).unwrap();
        let signed_frame_bytes = BASE64
            .decode(record["signedFrame"]["bytesBase64"].as_str().unwrap())
            .unwrap();
        let signed_frame: Value = serde_json::from_slice(&signed_frame_bytes).unwrap();
        let recipe_bytes = BASE64
            .decode(
                signed_frame["signedRecipe"]["bytesBase64"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        let mut recipe: Value = serde_json::from_slice(&recipe_bytes).unwrap();
        mutation(&mut recipe);
        let signatures = if resign_signatures {
            let signature = |key: &EnrollmentRecipeTestSubjectKey, role: &str, domain: &str| {
                let bytes = canonical(&recipe);
                let mut preimage = domain.as_bytes().to_vec();
                preimage.push(0);
                preimage.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
                preimage.extend_from_slice(&bytes);
                key.signature_value(role, &preimage, 0)
            };
            vec![
                signature(
                    &self.host.ledger.runner_key,
                    "Runner",
                    "cortexkit-chaos-admission-fence-acquisition-runner/v2",
                ),
                signature(
                    &self.host.ledger.host_witness_key,
                    "HostWitness",
                    "cortexkit-chaos-admission-fence-acquisition-host-witness/v2",
                ),
            ]
        } else {
            signed_frame["signatures"].as_array().unwrap().clone()
        };
        let position = self.bundle["fence"]["position"].clone();
        let fence = pre_marker_test_record_ref(
            "FenceAcquisition",
            "chaos.fence-acquisition-recipe/v2",
            &recipe,
            signatures,
            &position,
            true,
        );
        self.bundle["positionVector"][0]["position"] = fence["position"].clone();
        self.bundle["fence"] = fence;
        self.resign_bundle();
    }

    fn mutate_fence_signatures(&mut self, mutation: impl FnOnce(&mut Vec<Value>)) {
        let record_bytes = BASE64
            .decode(
                self.bundle["fence"]["record"]["bytesBase64"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        let record: Value = serde_json::from_slice(&record_bytes).unwrap();
        let signed_frame_bytes = BASE64
            .decode(record["signedFrame"]["bytesBase64"].as_str().unwrap())
            .unwrap();
        let signed_frame: Value = serde_json::from_slice(&signed_frame_bytes).unwrap();
        let recipe_bytes = BASE64
            .decode(
                signed_frame["signedRecipe"]["bytesBase64"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        let recipe: Value = serde_json::from_slice(&recipe_bytes).unwrap();
        let mut signatures = signed_frame["signatures"].as_array().unwrap().clone();
        mutation(&mut signatures);
        let position = self.bundle["fence"]["position"].clone();
        let fence = pre_marker_test_record_ref(
            "FenceAcquisition",
            "chaos.fence-acquisition-recipe/v2",
            &recipe,
            signatures,
            &position,
            true,
        );
        self.bundle["positionVector"][0]["position"] = fence["position"].clone();
        self.bundle["fence"] = fence;
        self.resign_bundle();
    }

    fn replace_generic_record(
        &mut self,
        field_name: &str,
        record_kind: &str,
        recipe_schema: &str,
        position: Value,
    ) {
        let links = pre_marker_test_links_from_bundle(&self.bundle, &self.marker_bytes);
        let (recipe, signatures) = pre_marker_test_generic_record_parts(
            &self.host,
            record_kind,
            &links,
            &PreMarkerTestSigners::marker(),
        );
        let record = pre_marker_test_record_ref(
            record_kind,
            recipe_schema,
            &recipe,
            signatures,
            &position,
            false,
        );
        let vector_index = [
            "fence",
            "hostLeaseAcquired",
            "campaignCaCreated",
            "admissionSignerCreated",
            "capabilityEvaluated",
            "networkCompiled",
            "campaignDeclared",
        ]
        .iter()
        .position(|name| *name == field_name)
        .unwrap();
        self.bundle["positionVector"][vector_index]["position"] = record["position"].clone();
        self.bundle[field_name] = record;
        self.resign_bundle();
    }

    fn replace_declared_lifecycle(&mut self, lifecycle: &Value) {
        self.bundle["declaredLifecycle"] = pre_marker_test_canonical_wrapper(
            "chaos.campaign-lifecycle/v1",
            &canonical(lifecycle),
        );
        self.resign_bundle();
    }

    fn frame(&self) -> AccumulatedBootstrapFrame {
        let payload_bytes = canonical(&self.bundle);
        AccumulatedBootstrapFrame {
            frame_kind: "PreMarkerAuthorityBundle".to_owned(),
            registration_id: "schema.pre-marker-authority-bundle".to_owned(),
            schema_id: "chaos.pre-marker-authority-bundle/v2".to_owned(),
            encoding: "CanonicalJson".to_owned(),
            frame_bytes: Vec::new(),
            payload_sha256: digest(&payload_bytes),
            payload_bytes,
            payload: self.bundle.clone(),
        }
    }

    fn verify_frame(
        &self,
        frame: &AccumulatedBootstrapFrame,
    ) -> Result<
        (PreMarkerAuthorityBundleV2, VerifiedFence),
        PreMarkerAuthorityVerificationRejection,
    > {
        let marker = active_campaign_marker_test_local(&self.marker_bytes);
        verify_pre_marker_authority_test_frame(
            frame,
            &marker,
            provisioning_anchor_test_local(self.host.ledger.anchor_seed),
            &self.host.ledger.replays,
            &HostPromotionAuthorityTestClock {
                now_boottime: self.host.now_boottime,
            },
        )
    }

    fn verify(
        &self,
    ) -> Result<
        (PreMarkerAuthorityBundleV2, VerifiedFence),
        PreMarkerAuthorityVerificationRejection,
    > {
        self.verify_frame(&self.frame())
    }

    fn verdict(&self) -> PreMarkerAuthorityTestVerdict {
        match self.verify() {
            Ok(_) => PreMarkerAuthorityTestVerdict::Accepted,
            Err(PreMarkerAuthorityVerificationRejection::Bundle(error)) => {
                PreMarkerAuthorityTestVerdict::BundleRejected(error.code)
            }
            Err(PreMarkerAuthorityVerificationRejection::Fence(error)) => {
                PreMarkerAuthorityTestVerdict::FenceRejected(error.code)
            }
            Err(PreMarkerAuthorityVerificationRejection::HostPromotionAuthority(_)) => {
                PreMarkerAuthorityTestVerdict::HostAuthorityRejected
            }
            Err(PreMarkerAuthorityVerificationRejection::HostPromotionLedgerAcquisition(_)) => {
                PreMarkerAuthorityTestVerdict::LedgerAcquisitionRejected
            }
            Err(PreMarkerAuthorityVerificationRejection::ActiveCampaignMarker(_)) => {
                PreMarkerAuthorityTestVerdict::MarkerRejected
            }
        }
    }
}

fn verified_pre_marker_test_artifacts(
    marker: &VerifiedLocalActiveCampaignMarker,
) -> (PreMarkerAuthorityBundleV2, VerifiedFence) {
    let mut host = HostPromotionAuthorityTestFixture::new();
    let marker_value: Value =
        serde_json::from_slice(&marker.exact_fixed_bytes).expect("test marker JSON");
    pre_marker_test_bind_campaign_intent(&mut host, &marker_value, &|_, _, _| {});
    let bundle = pre_marker_test_bundle_value(&host, &marker.exact_fixed_bytes);
    let payload_bytes = canonical(&bundle);
    let frame = AccumulatedBootstrapFrame {
        frame_kind: "PreMarkerAuthorityBundle".to_owned(),
        registration_id: "schema.pre-marker-authority-bundle".to_owned(),
        schema_id: "chaos.pre-marker-authority-bundle/v2".to_owned(),
        encoding: "CanonicalJson".to_owned(),
        frame_bytes: Vec::new(),
        payload_sha256: digest(&payload_bytes),
        payload_bytes,
        payload: bundle,
    };
    verify_pre_marker_authority_test_frame(
        &frame,
        marker,
        provisioning_anchor_test_local(host.ledger.anchor_seed),
        &host.ledger.replays,
        &HostPromotionAuthorityTestClock {
            now_boottime: host.now_boottime,
        },
    )
    .expect("projection fixture passes the production PreMarker verifier")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PreMarkerAuthorityTestVerdict {
    Accepted,
    BundleRejected(PreMarkerAuthorityBundleRejectionCode),
    FenceRejected(VerifiedFenceRejectionCode),
    HostAuthorityRejected,
    LedgerAcquisitionRejected,
    MarkerRejected,
}

fn assert_pre_marker_bundle_rejection(
    fixture: &PreMarkerAuthorityTestFixture,
    expected: PreMarkerAuthorityBundleRejectionCode,
) {
    assert_eq!(
        fixture.verdict(),
        PreMarkerAuthorityTestVerdict::BundleRejected(expected)
    );
}

fn assert_verified_fence_rejection(
    fixture: &PreMarkerAuthorityTestFixture,
    expected: VerifiedFenceRejectionCode,
) {
    assert_eq!(
        fixture.verdict(),
        PreMarkerAuthorityTestVerdict::FenceRejected(expected)
    );
}

#[test]
fn admission_authority_head_schema_requires_the_pinned_ledger_file() {
    let fixture = PreMarkerAuthorityTestFixture::new();
    let record_bytes = BASE64
        .decode(
            fixture.bundle["fence"]["record"]["bytesBase64"]
                .as_str()
                .expect("fence record bytes"),
        )
        .expect("decode fence record bytes");
    let mut record: Value =
        serde_json::from_slice(&record_bytes).expect("parse fence record bytes");
    record["resultingHead"]
        .as_object_mut()
        .expect("resulting head object")
        .remove("ledgerFile");

    let (code, detail) = admission_authority_record_schema_error_for_test(&record)
        .expect("missing Head ledgerFile must violate the production schema");
    assert_eq!(code, PreMarkerAuthorityBundleRejectionCode::SchemaViolation);
    assert!(
        detail.contains("ledgerFile"),
        "SchemaViolation must name ledgerFile: {detail}"
    );
}

#[test]
fn pre_marker_authority_falsification_positive_control_accepts_real_ed25519_signatures() {
    assert_eq!(
        PreMarkerAuthorityTestFixture::new().verdict(),
        PreMarkerAuthorityTestVerdict::Accepted
    );
}

fn pre_marker_test_fixture_with_signers(
    signers: PreMarkerTestSigners,
) -> PreMarkerAuthorityTestFixture {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    fixture.bundle = pre_marker_test_bundle_value_with_signers(
        &fixture.host,
        &fixture.marker_bytes,
        &signers,
    );
    fixture
}

#[test]
fn pre_marker_marker_rooted_positive_control_accepts_the_marker_keys_through_the_signer_builder()
 {
    assert_eq!(
        pre_marker_test_fixture_with_signers(PreMarkerTestSigners::marker()).verdict(),
        PreMarkerAuthorityTestVerdict::Accepted
    );
}

#[test]
fn pre_marker_rejects_a_self_consistent_chain_rooted_at_keys_the_marker_does_not_name() {
    // Every record is correctly signed by the key it names, and the marker digest, positions,
    // and bundle digest are all correct; only the CampaignCa and AdmissionSigner are not the
    // marker's. The same builder with the marker's keys is the positive control above.
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_with_signers(PreMarkerTestSigners::attacker()),
        PreMarkerAuthorityBundleRejectionCode::CampaignCaMarkerKeyMismatch,
    );
}

#[test]
fn pre_marker_rejects_campaign_ca_created_recipe_creating_another_campaign_ca() {
    let mut signers = PreMarkerTestSigners::marker();
    signers.campaign_ca_root = pre_marker_test_attacker_campaign_ca();
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_with_signers(signers),
        PreMarkerAuthorityBundleRejectionCode::CampaignCaMarkerKeyMismatch,
    );
}

#[test]
fn pre_marker_rejects_campaign_ca_created_pop_by_another_campaign_ca() {
    let mut signers = PreMarkerTestSigners::marker();
    signers.campaign_ca_pop = pre_marker_test_attacker_campaign_ca();
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_with_signers(signers),
        PreMarkerAuthorityBundleRejectionCode::CampaignCaMarkerKeyMismatch,
    );
}

#[test]
fn pre_marker_rejects_admission_signer_created_authorized_by_another_campaign_ca() {
    let mut signers = PreMarkerTestSigners::marker();
    signers.signer_creation_campaign_ca = pre_marker_test_attacker_campaign_ca();
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_with_signers(signers),
        PreMarkerAuthorityBundleRejectionCode::CampaignCaMarkerKeyMismatch,
    );
}

#[test]
fn pre_marker_rejects_admission_signer_created_recipe_creating_another_signer() {
    let mut signers = PreMarkerTestSigners::marker();
    signers.admission_signer_root = pre_marker_test_attacker_admission_signer();
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_with_signers(signers),
        PreMarkerAuthorityBundleRejectionCode::AdmissionSignerMarkerKeyMismatch,
    );
}

#[test]
fn pre_marker_rejects_admission_signer_created_pop_by_another_signer() {
    let mut signers = PreMarkerTestSigners::marker();
    signers.admission_signer_pop = pre_marker_test_attacker_admission_signer();
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_with_signers(signers),
        PreMarkerAuthorityBundleRejectionCode::AdmissionSignerMarkerKeyMismatch,
    );
}

#[test]
fn pre_marker_rejects_capability_evaluated_signed_by_another_signer() {
    let mut signers = PreMarkerTestSigners::marker();
    signers.capability_evaluated = pre_marker_test_attacker_admission_signer();
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_with_signers(signers),
        PreMarkerAuthorityBundleRejectionCode::AdmissionSignerMarkerKeyMismatch,
    );
}

#[test]
fn pre_marker_rejects_network_compiled_signed_by_another_signer() {
    let mut signers = PreMarkerTestSigners::marker();
    signers.network_compiled = pre_marker_test_attacker_admission_signer();
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_with_signers(signers),
        PreMarkerAuthorityBundleRejectionCode::AdmissionSignerMarkerKeyMismatch,
    );
}

#[test]
fn pre_marker_rejects_campaign_declared_signed_by_another_signer() {
    let mut signers = PreMarkerTestSigners::marker();
    signers.campaign_declared = pre_marker_test_attacker_admission_signer();
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_with_signers(signers),
        PreMarkerAuthorityBundleRejectionCode::AdmissionSignerMarkerKeyMismatch,
    );
}

/// Replaces the signature bytes in one signature slot of a non-fence record with a signature by
/// `forger`, keeping the slot's key metadata, so only the cryptographic check can refuse it.
fn pre_marker_test_forge_signature_bytes(
    fixture: &mut PreMarkerAuthorityTestFixture,
    field_name: &str,
    record_kind: &str,
    recipe_schema: &str,
    slot: usize,
    forger: &SigningKey,
) {
    let (recipe, mut signatures) = pre_marker_test_generic_record_parts(
        &fixture.host,
        record_kind,
        &pre_marker_test_links_from_bundle(&fixture.bundle, &fixture.marker_bytes),
        &PreMarkerTestSigners::marker(),
    );
    signatures[slot]["signatureBase64"] =
        Value::String(BASE64.encode(forger.sign(b"not the record preimage").to_bytes()));
    let position = fixture.bundle[field_name]["position"].clone();
    fixture.bundle[field_name] = pre_marker_test_record_ref(
        record_kind,
        recipe_schema,
        &recipe,
        signatures,
        &position,
        false,
    );
    fixture.resign_bundle();
}

#[test]
fn pre_marker_rejects_campaign_ca_pop_whose_bytes_do_not_verify_under_the_marker_key() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    pre_marker_test_forge_signature_bytes(
        &mut fixture,
        "campaignCaCreated",
        "CampaignCaCreated",
        "chaos.campaign-ca-created-recipe/v2",
        2,
        &pre_marker_test_attacker_campaign_ca(),
    );
    assert_pre_marker_bundle_rejection(
        &fixture,
        PreMarkerAuthorityBundleRejectionCode::CampaignCaSignatureInvalid,
    );
}

#[test]
fn pre_marker_rejects_campaign_declared_signature_whose_bytes_do_not_verify_under_the_marker_key()
 {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    pre_marker_test_forge_signature_bytes(
        &mut fixture,
        "campaignDeclared",
        "CampaignDeclared",
        "chaos.campaign-declared-recipe/v2",
        0,
        &pre_marker_test_attacker_admission_signer(),
    );
    assert_pre_marker_bundle_rejection(
        &fixture,
        PreMarkerAuthorityBundleRejectionCode::AdmissionSignerSignatureInvalid,
    );
}

#[test]
fn pre_marker_rejects_signer_creation_authorization_whose_bytes_do_not_verify_under_the_marker_ca()
 {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    pre_marker_test_forge_signature_bytes(
        &mut fixture,
        "admissionSignerCreated",
        "AdmissionSignerCreated",
        "chaos.admission-signer-created-recipe/v2",
        0,
        &pre_marker_test_attacker_campaign_ca(),
    );
    assert_pre_marker_bundle_rejection(
        &fixture,
        PreMarkerAuthorityBundleRejectionCode::CampaignCaSignatureInvalid,
    );
}

#[test]
fn pre_marker_rejects_admission_signer_pop_whose_bytes_do_not_verify_under_the_marker_key() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    pre_marker_test_forge_signature_bytes(
        &mut fixture,
        "admissionSignerCreated",
        "AdmissionSignerCreated",
        "chaos.admission-signer-created-recipe/v2",
        1,
        &pre_marker_test_attacker_admission_signer(),
    );
    assert_pre_marker_bundle_rejection(
        &fixture,
        PreMarkerAuthorityBundleRejectionCode::AdmissionSignerSignatureInvalid,
    );
}

#[test]
fn pre_marker_rejects_capability_evaluated_signature_whose_bytes_do_not_verify_under_the_marker_key()
 {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    pre_marker_test_forge_signature_bytes(
        &mut fixture,
        "capabilityEvaluated",
        "CapabilityEvaluated",
        "chaos.capability-evaluated-recipe/v2",
        0,
        &pre_marker_test_attacker_admission_signer(),
    );
    assert_pre_marker_bundle_rejection(
        &fixture,
        PreMarkerAuthorityBundleRejectionCode::AdmissionSignerSignatureInvalid,
    );
}

#[test]
fn pre_marker_rejects_network_compiled_signature_whose_bytes_do_not_verify_under_the_marker_key()
 {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    pre_marker_test_forge_signature_bytes(
        &mut fixture,
        "networkCompiled",
        "NetworkCompiled",
        "chaos.network-compiled-recipe/v2",
        0,
        &pre_marker_test_attacker_admission_signer(),
    );
    assert_pre_marker_bundle_rejection(
        &fixture,
        PreMarkerAuthorityBundleRejectionCode::AdmissionSignerSignatureInvalid,
    );
}

#[test]
fn pre_marker_rejects_campaign_ca_created_without_its_runner_and_host_witness_signatures() {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    let (recipe, signatures) = pre_marker_test_generic_record_parts(
        &fixture.host,
        "CampaignCaCreated",
        &pre_marker_test_links_from_bundle(&fixture.bundle, &fixture.marker_bytes),
        &PreMarkerTestSigners::marker(),
    );
    let position = fixture.bundle["campaignCaCreated"]["position"].clone();
    fixture.bundle["campaignCaCreated"] = pre_marker_test_record_ref(
        "CampaignCaCreated",
        "chaos.campaign-ca-created-recipe/v2",
        &recipe,
        vec![signatures[2].clone()],
        &position,
        false,
    );
    fixture.resign_bundle();
    assert_pre_marker_bundle_rejection(
        &fixture,
        PreMarkerAuthorityBundleRejectionCode::MarkerRootedSignatureSetMismatch,
    );
}

fn pre_marker_test_fixture_tampered(
    signers: PreMarkerTestSigners,
    recipe_hook: &dyn Fn(&str, &mut Value),
    signature_hook: &dyn Fn(&str, &Value, &mut Vec<Value>),
) -> PreMarkerAuthorityTestFixture {
    let mut fixture = PreMarkerAuthorityTestFixture::new();
    fixture.bundle = pre_marker_test_bundle_value_tampered(
        &fixture.host,
        &fixture.marker_bytes,
        &signers,
        recipe_hook,
        signature_hook,
    );
    fixture
}

/// A bundle in which the recipe of the record named by the `record_kind` argument is edited
/// before it is signed, and every later record binds the edited record, so the edit is the only
/// difference from the positive control.
fn pre_marker_test_fixture_with_recipe_edit(
    record_kind: &str,
    edit: impl Fn(&mut Value),
) -> PreMarkerAuthorityTestFixture {
    pre_marker_test_fixture_tampered(
        PreMarkerTestSigners::marker(),
        &|kind, recipe| {
            if kind == record_kind {
                edit(recipe);
            }
        },
        &|_, _, _| {},
    )
}

/// A bundle in which the signature set of the record named by the `record_kind` argument is
/// edited after signing.
fn pre_marker_test_fixture_with_signature_edit(
    record_kind: &str,
    edit: impl Fn(&mut Vec<Value>),
) -> PreMarkerAuthorityTestFixture {
    pre_marker_test_fixture_tampered(
        PreMarkerTestSigners::marker(),
        &|_, _| {},
        &|kind, _, signatures| {
            if kind == record_kind {
                edit(signatures);
            }
        },
    )
}

/// A valid Ed25519 key that the HostPromotionAuthority fixture does not enroll as its Runner or
/// HostWitness.
fn pre_marker_test_unenrolled_anchor_key() -> EnrollmentRecipeTestSubjectKey {
    EnrollmentRecipeTestSubjectKey::ed25519(94)
}

fn pre_marker_test_forge_slot(signatures: &mut [Value], slot: usize) {
    signatures[slot]["signatureBase64"] = Value::String(
        BASE64.encode(
            SigningKey::from_bytes(&[95; 32])
                .sign(b"not the record preimage")
                .to_bytes(),
        ),
    );
}

#[test]
fn pre_marker_anchor_rooted_positive_control_accepts_complete_recipes_through_the_tampering_builder()
 {
    assert_eq!(
        pre_marker_test_fixture_tampered(
            PreMarkerTestSigners::marker(),
            &|_, _| {},
            &|_, _, _| {}
        )
        .verdict(),
        PreMarkerAuthorityTestVerdict::Accepted
    );
}

#[test]
fn pre_marker_rejects_host_lease_acquired_runner_signature_by_an_unenrolled_key() {
    let mut signers = PreMarkerTestSigners::marker();
    signers.host_lease_runner = Some(pre_marker_test_unenrolled_anchor_key());
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_tampered(signers, &|_, _| {}, &|_, _, _| {}),
        PreMarkerAuthorityBundleRejectionCode::AnchorRootedSignatureKeyMismatch,
    );
}

#[test]
fn pre_marker_rejects_host_lease_acquired_host_witness_signature_by_an_unenrolled_key() {
    let mut signers = PreMarkerTestSigners::marker();
    signers.host_lease_host_witness = Some(pre_marker_test_unenrolled_anchor_key());
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_tampered(signers, &|_, _| {}, &|_, _, _| {}),
        PreMarkerAuthorityBundleRejectionCode::AnchorRootedSignatureKeyMismatch,
    );
}

#[test]
fn pre_marker_rejects_campaign_ca_created_runner_signature_by_an_unenrolled_key() {
    let mut signers = PreMarkerTestSigners::marker();
    signers.campaign_ca_runner = Some(pre_marker_test_unenrolled_anchor_key());
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_tampered(signers, &|_, _| {}, &|_, _, _| {}),
        PreMarkerAuthorityBundleRejectionCode::AnchorRootedSignatureKeyMismatch,
    );
}

#[test]
fn pre_marker_rejects_campaign_ca_created_host_witness_signature_by_an_unenrolled_key() {
    let mut signers = PreMarkerTestSigners::marker();
    signers.campaign_ca_host_witness = Some(pre_marker_test_unenrolled_anchor_key());
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_tampered(signers, &|_, _| {}, &|_, _, _| {}),
        PreMarkerAuthorityBundleRejectionCode::AnchorRootedSignatureKeyMismatch,
    );
}

#[test]
fn pre_marker_rejects_host_lease_acquired_without_its_host_witness_signature() {
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_with_signature_edit("HostLeaseAcquired", |signatures| {
            signatures.pop();
        }),
        PreMarkerAuthorityBundleRejectionCode::AnchorRootedSignatureSetMismatch,
    );
}

#[test]
fn pre_marker_rejects_host_lease_acquired_signatures_in_the_wrong_order() {
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_with_signature_edit("HostLeaseAcquired", |signatures| {
            signatures.swap(0, 1);
        }),
        PreMarkerAuthorityBundleRejectionCode::AnchorRootedSignatureSetMismatch,
    );
}

#[test]
fn pre_marker_rejects_host_lease_acquired_runner_signature_whose_bytes_do_not_verify() {
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_with_signature_edit("HostLeaseAcquired", |signatures| {
            pre_marker_test_forge_slot(signatures, 0);
        }),
        PreMarkerAuthorityBundleRejectionCode::AnchorRootedSignatureInvalid,
    );
}

#[test]
fn pre_marker_rejects_host_lease_acquired_host_witness_signature_whose_bytes_do_not_verify() {
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_with_signature_edit("HostLeaseAcquired", |signatures| {
            pre_marker_test_forge_slot(signatures, 1);
        }),
        PreMarkerAuthorityBundleRejectionCode::AnchorRootedSignatureInvalid,
    );
}

#[test]
fn pre_marker_rejects_campaign_ca_created_runner_signature_whose_bytes_do_not_verify() {
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_with_signature_edit("CampaignCaCreated", |signatures| {
            pre_marker_test_forge_slot(signatures, 0);
        }),
        PreMarkerAuthorityBundleRejectionCode::AnchorRootedSignatureInvalid,
    );
}

#[test]
fn pre_marker_rejects_campaign_ca_created_host_witness_signature_whose_bytes_do_not_verify() {
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_with_signature_edit("CampaignCaCreated", |signatures| {
            pre_marker_test_forge_slot(signatures, 1);
        }),
        PreMarkerAuthorityBundleRejectionCode::AnchorRootedSignatureInvalid,
    );
}

#[test]
fn pre_marker_rejects_host_lease_acquired_naming_another_host_promotion_authority() {
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_with_recipe_edit("HostLeaseAcquired", |recipe| {
            recipe["hostPromotionAuthoritySha256"] = Value::String("e".repeat(64));
        }),
        PreMarkerAuthorityBundleRejectionCode::HostPromotionAuthorityConvergenceMismatch,
    );
}

#[test]
fn pre_marker_rejects_campaign_ca_created_naming_another_host_promotion_authority() {
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_with_recipe_edit("CampaignCaCreated", |recipe| {
            recipe["hostPromotionAuthoritySha256"] = Value::String("e".repeat(64));
        }),
        PreMarkerAuthorityBundleRejectionCode::HostPromotionAuthorityConvergenceMismatch,
    );
}

#[test]
fn pre_marker_rejects_host_lease_acquired_lease_other_than_the_authority_exclusive_lease() {
    assert_pre_marker_bundle_rejection(
        &pre_marker_test_fixture_with_recipe_edit("HostLeaseAcquired", |recipe| {
            recipe["hostLease"]["sha256"] = Value::String("e".repeat(64));
        }),
        PreMarkerAuthorityBundleRejectionCode::ExclusiveLeaseConvergenceMismatch,
    );
}
