

#[test]
fn bootstrap_epoch_projection_emits_no_rejection_codes() {
    let module = audited_authority_source!(@module "struct VerifiedBootstrapEpoch {"; "../verified_bootstrap_epoch.rs");
    assert!(
        !module.contains("RejectionCode") && !module.contains("rejection("),
        "the infallible projection must not add hidden rejection emitters",
    );
}

#[test]
fn declared_lifecycle_tripwire_finds_no_verified_lifecycle_type() {
    let production_source = audited_authority_source!("struct VerifiedBootstrapEpoch {"; "../provisioning.rs", "../enrollment.rs", "../session_anchor.rs", "../promotion_ledger.rs", "../host_promotion.rs", "../runner_ledger.rs", "../admission_stream.rs", "../verified_runner_carrier_ref.rs", "../verified_admission_record_ref.rs", "../verified_pre_marker_authority.rs", "../verified_bounded_vectors.rs", "../bootstrap_accumulator.rs", "../verified_bootstrap_epoch.rs", "../active_marker.rs", "../manifest_members.rs", "../verified_acceptance_artifacts.rs", "../trust_roster.rs", "../volume_heads.rs", "../ead.rs", "../status_carriers.rs", "../runtime_observations.rs", "../branch_witness.rs", "../session_hello.rs", "../projected_authority_anchors.rs", "../receiver_store.rs", "../clock.rs", "../journals.rs", "../filesystem.rs", "../recovery.rs", "../lifecycle_records.rs", "../lifecycle/receiver.rs", "../lifecycle/runner_events.rs", "../lifecycle/transitions.rs", "../lifecycle/current.rs", "../lifecycle_evidence.rs", "../lifecycle/bun_authority.rs");
    let verified_types = production_source
        .lines()
        .map(str::trim)
        .filter_map(|line| {
            line.strip_prefix("struct Verified")
                .or_else(|| line.strip_prefix("enum Verified"))
                .and_then(|tail| {
                    tail.split(|character: char| {
                        character == '<' || character == ' ' || character == '{'
                    })
                    .next()
                })
                .map(|name| format!("Verified{name}"))
        })
        .collect::<Vec<_>>();
    assert!(
        !verified_types.is_empty(),
        "verified type discovery is non-vacuous"
    );
    let lifecycle_types = verified_types
        .iter()
        .filter(|name| name.to_ascii_lowercase().contains("lifecycle"))
        .collect::<Vec<_>>();
    assert!(
        lifecycle_types.is_empty(),
        "a lifecycle verifier now exists; upgrade the declared_lifecycle field to carry its projection: {lifecycle_types:?}",
    );
}

#[test]
fn epoch_shape_binds_normative_schemas_encodings_and_cardinalities() {
    let production_source = audited_authority_source!("struct VerifiedBootstrapEpoch {"; "../verified_bootstrap_epoch.rs");
    let declaration = production_source
        .split_once("pub(super) struct VerifiedBootstrapEpoch {")
        .and_then(|(_, remainder)| {
            remainder.split_once("\n}\n\nimpl VerifiedBootstrapEpoch")
        })
        .expect("verified epoch declaration has a stable boundary")
        .0;
    let compact = declaration.split_whitespace().collect::<Vec<_>>().join(" ");
    for binding in [
        "HostPromotionProvisioningAnchorV2, CanonicalJsonV2, VerifiedLocalProvisioningAnchorProjection",
        "PreMarkerAuthorityBundleFrameV2, CanonicalJsonV2, VerifiedPreMarkerAuthorityBundleFrame",
        "DeclaredCampaignLifecycleV1OneEntry, CanonicalJsonV2",
        "AdmittedCampaignLifecycleV1TwoEntries, CanonicalJsonV2, CampaignLifecycleAuthorityProjection",
        "ManifestMemberAuthorityProjection, >; 15]",
        "manifest_member_digests: [Sha256; 16]",
        "VerifiedBootstrapEadFrame>; 12]",
        "ead_frame_digests: [Sha256; 12]",
        "VerifiedBootstrapRuntimeObservation, >; 2]",
    ] {
        assert!(
            compact.contains(binding),
            "epoch binding missing: {binding}"
        );
    }
    assert!(compact.contains("roster_carriers: VerifiedBoundedVector<"));
    assert!(compact.contains("status_carriers: VerifiedBoundedVector<"));
    assert!(compact.contains("volume_heads: VerifiedBoundedVector<"));
}

#[test]
fn verified_bootstrap_epoch_constructor_is_private_and_has_no_bypass() {
    let module = audited_authority_source!(@module "struct VerifiedBootstrapEpoch {"; "../verified_bootstrap_epoch.rs");
    let public_items = module
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("pub(super)"))
        .collect::<Vec<_>>();
    assert_eq!(
        public_items,
        [
            "pub(super) struct VerifiedBootstrapEpoch {",
            "pub(super) fn into_authority_parts(self) -> VerifiedBootstrapEpochAuthorityParts {",
            "pub(super) fn project_verified_bootstrap_epoch(",
        ]
    );
    assert!(!module.contains("impl From<"));
    assert!(!module.contains("fn new("));
    assert!(!module.contains("for_test"));
    assert!(!module.contains("pub(super) fn from_"));
    assert_eq!(
        module.matches("VerifiedBootstrapEpoch {").count(),
        3,
        "one declaration, one destructure, and one production literal",
    );
    assert_eq!(
        module
            .matches("        VerifiedBootstrapEpoch {")
            .count(),
        1
    );
}

#[test]
fn host_witness_enrollment_bytes_come_only_from_the_enrollment_status_family() {
    let status_key = trusted_key("runner", "status-family-sentinel", &test_signing_key(20));
    let mut sources = default_test_anchor_sources(vec![status_key]);
    sources.host_witness_enrollment_bytes = b"enrollment/status host witness bytes".to_vec();
    let (epoch, marker) = test_epoch(sources);

    let roots = project_verified_authority_anchors(epoch, marker);
    assert_eq!(
        roots.host_witness_enrollment_bytes(),
        b"enrollment/status host witness bytes"
    );
    assert_ne!(
        roots.host_witness_enrollment_bytes(),
        b"roster policy carrier bytes"
    );
}

#[test]
fn authority_projection_derives_each_anchor_from_its_named_attested_source() {
    let runner = trusted_key("runner", "runner-source-key", &test_signing_key(21));
    let host = trusted_key("host-witness", "host-source-key", &test_signing_key(22));
    let mut sources = default_test_anchor_sources(vec![runner, host]);
    sources.pre_lock_session_hello_bytes = b"epoch hello bytes".to_vec();
    let active_campaign_bytes = active_campaign_marker_test_bytes("campaign-from-local-marker");
    sources.active_campaign_bytes = active_campaign_bytes.clone();
    sources.host_witness_enrollment_bytes = b"epoch host enrollment bytes".to_vec();
    sources.campaign_id = "campaign-from-accepted".to_owned();
    sources.scenario_id = "scenario-from-manifest-members".to_owned();
    sources.universe = 73;
    sources.admission_head_digest = "5".repeat(64);
    sources.pvc_uid = "pvc-from-volume-head".to_owned();
    sources.volume_handle = "handle-from-volume-head".to_owned();
    sources.volume_generation = 91;
    sources.volume_enrollment_head_digest = "6".repeat(64);
    sources.current_volume_head_payload_bytes = b"current direct volume head payload".to_vec();
    sources.connection_challenge = [0x7a; 32];

    let roots = test_roots_from_sources(sources);
    assert_eq!(
        roots.pre_lock_session_hello_bytes(),
        b"epoch hello bytes",
        "pre_lock_session_hello_bytes must derive from epoch.hello"
    );
    assert_eq!(
        roots.active_campaign_bytes(),
        active_campaign_bytes,
        "active_campaign_bytes must derive from the verified local marker read"
    );
    assert_eq!(
        roots.host_witness_enrollment_bytes(),
        b"epoch host enrollment bytes",
        "host_witness_enrollment_bytes must derive from epoch.status_carriers"
    );
    assert_eq!(roots.campaign_id(), "campaign-from-accepted");
    assert_eq!(roots.scenario_id(), "scenario-from-manifest-members");
    assert_eq!(roots.universe(), 73);
    assert_eq!(roots.active_marker_digest(), digest(&active_campaign_bytes));
    assert_eq!(roots.admission_head_digest(), "5".repeat(64));
    assert_eq!(roots.pvc_uid(), "pvc-from-volume-head");
    assert_eq!(roots.volume_handle(), "handle-from-volume-head");
    assert_eq!(roots.volume_generation(), 91);
    assert_eq!(roots.volume_enrollment_head_digest(), "6".repeat(64));
    assert_eq!(
        roots.current_volume_head_payload_bytes(),
        b"current direct volume head payload"
    );
    assert_eq!(roots.connection_challenge(), [0x7a; 32]);
    assert_eq!(roots.trusted_keys().len(), 2);
    assert_eq!(roots.trusted_keys()[0].key_id, "runner-source-key");
    assert_eq!(roots.trusted_keys()[1].key_id, "host-source-key");
}

struct BootstrapExactnessFixture {
    roots: VerifiedAuthorityAnchors,
    hardening: InheritedFdProcessHardeningProof,
    hello: Value,
}

fn bootstrap_exactness_fixture() -> BootstrapExactnessFixture {
    let mut sources = default_test_anchor_sources(Vec::new());
    let mut hello = sample_artifact(V3Schema::PreLockSessionHello, "bootstrap-exactness");
    patch_lifecycle_scope(&mut hello, &sources.admission_head_digest);
    patch_lifecycle_volume(&mut hello, &sources.volume_enrollment_head_digest);
    patch_lifecycle_validity(&mut hello);
    hello["activeMarkerDigest"] = Value::String(digest(&sources.active_campaign_bytes));
    hello["connectionChallengeBase64"] =
        Value::String(BASE64.encode(sources.connection_challenge));

    let sidecar_process = hello["newSidecarProcess"].clone();
    sources.pre_lock_session_hello_bytes = canonical(&hello);
    let roots = test_roots_from_sources(sources);
    let hardening = InheritedFdProcessHardeningProof {
        sidecar_process,
        held_receiver_lock_evidence: Value::Null,
        store_mount_identity: Value::Null,
    };

    parse_v3_artifact_for_parity(&canonical(&hello), V3Schema::PreLockSessionHello)
        .expect("exactness fixture follows the production hello schema");
    verify_bootstrap_exactness(&roots, &hardening, &hello)
        .expect("exactness fixture matches its trusted roots");
    BootstrapExactnessFixture {
        roots,
        hardening,
        hello,
    }
}

fn different_text(value: &Value) -> Value {
    Value::String(format!(
        "{}-different",
        value.as_str().expect("text comparison fixture")
    ))
}

fn different_digest(value: &Value) -> Value {
    let mut bytes = value
        .as_str()
        .expect("digest comparison fixture")
        .as_bytes()
        .to_vec();
    bytes[0] = if bytes[0] == b'0' { b'1' } else { b'0' };
    Value::String(String::from_utf8(bytes).expect("lowercase digest stays UTF-8"))
}

fn different_universe(value: &Value) -> Value {
    json!(value.as_u64().expect("universe comparison fixture") + 1)
}

fn different_decimal(value: &Value) -> Value {
    Value::String(
        (value
            .as_str()
            .expect("decimal comparison fixture")
            .parse::<u64>()
            .expect("canonical decimal fixture")
            + 1)
        .to_string(),
    )
}

fn different_challenge(value: &Value) -> Value {
    let mut bytes = BASE64
        .decode(value.as_str().expect("challenge comparison fixture"))
        .expect("canonical challenge base64");
    bytes[0] ^= 1;
    Value::String(BASE64.encode(bytes))
}

fn different_sidecar_process(value: &Value) -> Value {
    let mut process = value.clone();
    process["hostPid"] = json!(
        process["hostPid"]
            .as_u64()
            .expect("sidecar process host PID")
            + 1
    );
    process
}

fn assert_bootstrap_exactness_rejects(
    field_name: &str,
    replacement: fn(&Value) -> Value,
    expected_error: &str,
) {
    let BootstrapExactnessFixture {
        roots,
        hardening,
        mut hello,
    } = bootstrap_exactness_fixture();
    let accepted_hello = hello.clone();
    let original = hello
        .get(field_name)
        .expect("comparison field exists in constructed hello");
    let replacement = replacement(original);
    assert_ne!(
        *original, replacement,
        "comparison vector must falsify its field"
    );
    hello[field_name] = replacement;

    let changed_fields = accepted_hello
        .as_object()
        .expect("constructed hello is an object")
        .keys()
        .filter(|name| accepted_hello.get(*name) != hello.get(*name))
        .map(String::as_str)
        .collect::<Vec<_>>();
    assert_eq!(changed_fields, vec![field_name]);
    parse_v3_artifact_for_parity(&canonical(&hello), V3Schema::PreLockSessionHello)
        .expect("falsifying vector remains a schema-valid hello");
    assert_error_contains(
        verify_bootstrap_exactness(&roots, &hardening, &hello),
        expected_error,
    );
}

#[test]
fn bootstrap_exactness_rejects_surviving_hello_campaign_mismatch() {
    assert_bootstrap_exactness_rejects(
        "campaignId",
        different_text,
        "bootstrap lifecycle scope differs from trusted roots",
    );
}

#[test]
fn bootstrap_exactness_rejects_surviving_hello_scenario_mismatch() {
    assert_bootstrap_exactness_rejects(
        "scenarioId",
        different_text,
        "bootstrap lifecycle scope differs from trusted roots",
    );
}

#[test]
fn bootstrap_exactness_rejects_surviving_hello_universe_mismatch() {
    assert_bootstrap_exactness_rejects(
        "universe",
        different_universe,
        "bootstrap lifecycle scope differs from trusted roots",
    );
}

#[test]
fn bootstrap_exactness_rejects_surviving_hello_active_marker_mismatch() {
    assert_bootstrap_exactness_rejects(
        "activeMarkerDigest",
        different_digest,
        "bootstrap lifecycle scope differs from trusted roots",
    );
}

#[test]
fn bootstrap_exactness_rejects_surviving_hello_admission_head_mismatch() {
    assert_bootstrap_exactness_rejects(
        "admissionHeadDigest",
        different_digest,
        "bootstrap lifecycle scope differs from trusted roots",
    );
}

#[test]
fn bootstrap_exactness_rejects_surviving_hello_pvc_mismatch() {
    assert_bootstrap_exactness_rejects(
        "pvcUid",
        different_text,
        "bootstrap bytes differ from trusted host evidence",
    );
}

#[test]
fn bootstrap_exactness_rejects_surviving_hello_volume_handle_mismatch() {
    assert_bootstrap_exactness_rejects(
        "volumeHandle",
        different_text,
        "bootstrap bytes differ from trusted host evidence",
    );
}

#[test]
fn bootstrap_exactness_rejects_surviving_hello_volume_generation_mismatch() {
    assert_bootstrap_exactness_rejects(
        "volumeGeneration",
        different_decimal,
        "bootstrap bytes differ from trusted host evidence",
    );
}

#[test]
fn bootstrap_exactness_rejects_surviving_hello_volume_enrollment_head_mismatch() {
    assert_bootstrap_exactness_rejects(
        "volumeEnrollmentHeadDigest",
        different_digest,
        "bootstrap bytes differ from trusted host evidence",
    );
}

#[test]
fn bootstrap_exactness_rejects_surviving_hello_connection_challenge_mismatch() {
    assert_bootstrap_exactness_rejects(
        "connectionChallengeBase64",
        different_challenge,
        "bootstrap bytes differ from trusted host evidence",
    );
}

#[test]
fn bootstrap_exactness_rejects_surviving_hello_sidecar_process_mismatch() {
    assert_bootstrap_exactness_rejects(
        "newSidecarProcess",
        different_sidecar_process,
        "bootstrap bytes differ from trusted host evidence",
    );
}

fn set_canonical_test_bytes(value: &mut Value, bytes: &[u8]) {
    value["bytesBase64"] = Value::String(BASE64.encode(bytes));
    value["byteLength"] = Value::String(bytes.len().to_string());
    value["sha256"] = Value::String(digest(bytes));
}

fn patch_lifecycle_scope(value: &mut Value, admission: &str) {
    value["campaignId"] = Value::String("campaign".to_owned());
    value["scenarioId"] = Value::String("scenario".to_owned());
    value["universe"] = json!(1);
    if value.get("activeMarkerDigest").is_some() {
        value["activeMarkerDigest"] = Value::String("1".repeat(64));
    }
    if value.get("admissionHeadDigest").is_some() {
        value["admissionHeadDigest"] = Value::String(admission.to_owned());
    }
}

fn patch_lifecycle_volume(value: &mut Value, volume_digest: &str) {
    value["pvcUid"] = Value::String("pvc".to_owned());
    value["volumeHandle"] = Value::String("volume".to_owned());
    value["volumeGeneration"] = Value::String("1".to_owned());
    if value.get("volumeEnrollmentHeadDigest").is_some() {
        value["volumeEnrollmentHeadDigest"] = Value::String(volume_digest.to_owned());
    }
    if value.get("rootGeneration").is_some() {
        value["rootGeneration"] = Value::String("1".to_owned());
    }
}

fn patch_lifecycle_validity(value: &mut Value) {
    value["bootId"] = Value::String("boot".to_owned());
    value["notBefore"] = Value::String("1".to_owned());
    value["expiresAt"] = Value::String("100".to_owned());
}

fn set_lifecycle_head_vector(value: &mut Value, journals: &StoreJournals) {
    for (axis, journal_id, journal) in [
        ("authority", AUTHORITY_JOURNAL_ID, &journals.authority),
        ("episodes", EPISODE_JOURNAL_ID, &journals.episodes),
        ("commands", COMMAND_JOURNAL_ID, &journals.commands),
        ("audit", AUDIT_JOURNAL_ID, &journals.audit),
    ] {
        let receipt = journals.replay(journal_id).unwrap().latest_receipt();
        value[format!("{axis}Receipt")] = receipt
            .map(StoreAppendReceipt::to_embedded_value)
            .unwrap_or(Value::Null);
        let (device, inode) = journal.descriptor_identity();
        value[format!("{axis}Head")] = json!({
            "schemaVersion": "chaos.aimock-journal-head-binding/v1",
            "tag": "JournalHeadBinding",
            "journalId": journal_id,
            "fileIdentity": {"device": device, "inode": inode},
            "sequence": receipt.map_or("0", StoreAppendReceipt::sequence),
            "endOffset": receipt.map_or("0", StoreAppendReceipt::end_offset),
            "headDigest": receipt.map_or(ZERO_SHA256, StoreAppendReceipt::head_digest),
        });
    }
}

fn copy_lifecycle_head_vector(value: &mut Value, source: &Value) {
    for field_name in LIFECYCLE_HEAD_VECTOR_FIELDS {
        value[field_name] = source[field_name].clone();
    }
}

struct AdapterTestClock(std::sync::Arc<std::sync::atomic::AtomicU64>);

impl AdapterTestClock {
    fn fixed() -> Self {
        Self(std::sync::Arc::new(std::sync::atomic::AtomicU64::new(10)))
    }
}

impl TrustedMonotonicClock for AdapterTestClock {
    fn boot_id(&self) -> Result<String, WireError> {
        Ok("boot".to_owned())
    }

    fn now_boottime(&self) -> Result<u64, WireError> {
        Ok(self.0.load(std::sync::atomic::Ordering::SeqCst))
    }
}

struct AdapterFixture {
    _cleanup: TempStore,
    root: PathBuf,
    // Connection tests can advance time without changing the production clock source.
    #[allow(dead_code)]
    clock_ticks: std::sync::Arc<std::sync::atomic::AtomicU64>,
    pre_bootstrap_lock_identity: (u64, u64),
    adapter: AuthorityLifecycleAdapter,
    runner_signing: SigningKey,
    host_signing: SigningKey,
    runner: TrustedBootstrapKey,
    host: TrustedBootstrapKey,
    admission: String,
    initial_volume: String,
    active_marker_digest: String,
    no_prior: Value,
    ead_admission: Value,
    sidecar_process: Value,
}

struct EnrollmentStep {
    payload: Value,
    envelope: Vec<u8>,
    receipt: StoreAppendReceipt,
}

fn lifecycle_adapter_fixture(label: &str) -> AdapterFixture {
    let (cleanup, path, owner) = prepared_store(label);
    let pre_bootstrap = PreBootstrapReceiverStore::acquire(&path, owner)
        .expect("receiver lock and session-anchor Store open before authority anchors exist");
    let pre_bootstrap_lock_identity = pre_bootstrap.receiver_lock.identity();
    let lock_metadata = pre_bootstrap.receiver_lock.descriptor.metadata().unwrap();
    let root_metadata = pre_bootstrap
        .store_root
        .duplicate_descriptor()
        .unwrap()
        .metadata()
        .unwrap();

    let runner_signing = test_signing_key(11);
    let host_signing = test_signing_key(12);
    let runner = trusted_key("runner", "runner-key", &runner_signing);
    let host = trusted_key("host-witness", "host-key", &host_signing);
    let admission = "a".repeat(64);
    let active_campaign_bytes = active_campaign_marker_test_bytes("adapter-campaign");
    let active_marker_digest = digest(&active_campaign_bytes);
    let host_enrollment_bytes = b"exact host enrollment bytes".to_vec();
    let empty = json!([]);
    let empty_roots = [
        (
            "immutableBundleRoot",
            "cortexkit-chaos-aimock-empty-root/immutable-bundle/v1",
        ),
        (
            "ingressBodyRoot",
            "cortexkit-chaos-aimock-empty-root/ingress-body/v1",
        ),
        (
            "handlerClosureRoot",
            "cortexkit-chaos-aimock-empty-root/handler-closure/v1",
        ),
        (
            "episodeBoundaryRoot",
            "cortexkit-chaos-aimock-empty-root/episode-boundary/v1",
        ),
    ]
    .map(|(field, domain)| (field, domain_digest(domain, &empty).unwrap()));
    let journal_handles = StoreJournals::open(&pre_bootstrap.store_root).unwrap();
    let mut volume_head = sample_artifact(V3Schema::VolumeEnrollmentHead, "volume-head");
    patch_lifecycle_scope(&mut volume_head, &admission);
    patch_lifecycle_volume(&mut volume_head, ZERO_SHA256);
    volume_head["activeMarkerDigest"] = Value::String(active_marker_digest.clone());
    volume_head["everEnrolled"] = Value::Bool(false);
    volume_head["sequence"] = Value::String("1".to_owned());
    volume_head["priorDigest"] = Value::String(ZERO_SHA256.to_owned());
    set_lifecycle_head_vector(&mut volume_head, &journal_handles);
    for (field, root) in &empty_roots {
        volume_head[*field] = Value::String(root.clone());
    }
    let current_volume_head_payload_bytes = canonical(&volume_head);
    let initial_volume = digest(&current_volume_head_payload_bytes);
    let signed_volume_head = single_envelope(
        V3Schema::VolumeEnrollmentHead,
        "VolumeEnrollmentHead",
        "runner",
        "cortexkit-chaos-volume-enrollment-head/v1",
        &volume_head,
        &runner,
        &runner_signing,
    );

    let mut ead_admission =
        sample_artifact(V3Schema::ProcessActivation, "ead-admission")["eadAdmission"].clone();
    ead_admission["campaignId"] = Value::String("campaign".to_owned());
    ead_admission["admissionHeadSha256"] = Value::String(admission.clone());
    ead_admission["eadDecision"]["producer"] =
        Value::String("ExecutorAdmissionVerifier".to_owned());
    ead_admission["eadDecision"]["evidenceType"] = Value::String("EadDecision".to_owned());
    set_canonical_test_bytes(
        &mut ead_admission["eadDecision"],
        b"verified campaign EAD decision",
    );
    ead_admission["eadDecisionSha256"] = ead_admission["eadDecision"]["sha256"].clone();
    ead_admission["verifiedNativeEvidence"]["producer"] =
        Value::String("ExecutorAdmissionVerifier".to_owned());
    ead_admission["verifiedNativeEvidence"]["evidenceType"] =
        Value::String("EadNativeEvidence".to_owned());
    set_canonical_test_bytes(
        &mut ead_admission["verifiedNativeEvidence"],
        b"verified campaign EAD native evidence",
    );
    ead_admission["verifiedNativeEvidenceSha256"] =
        ead_admission["verifiedNativeEvidence"]["sha256"].clone();

    let mut no_prior = sample_artifact(V3Schema::NoPriorEnrollment, "no-prior");
    patch_lifecycle_scope(&mut no_prior, &admission);
    patch_lifecycle_volume(&mut no_prior, &initial_volume);
    patch_lifecycle_validity(&mut no_prior);
    no_prior["activeMarkerDigest"] = Value::String(active_marker_digest.clone());
    no_prior["volumeEnrollmentHeadSequence"] = volume_head["sequence"].clone();
    no_prior["provisioningRecordDigest"] = volume_head["provisioningRecordDigest"].clone();
    set_canonical_test_bytes(
        &mut no_prior["signedVolumeHeadEnvelopeBytes"],
        &signed_volume_head,
    );
    no_prior["eadAdmission"] = ead_admission.clone();
    let sidecar_process = no_prior["newSidecarProcess"].clone();
    no_prior["heldLockProof"]["lockDevice"] = Value::String(lock_metadata.dev().to_string());
    no_prior["heldLockProof"]["lockInode"] = Value::String(lock_metadata.ino().to_string());
    no_prior["heldLockProof"]["ownerProcess"] = sidecar_process.clone();
    no_prior["storeMountIdentity"]["mountDevice"] =
        Value::String(root_metadata.dev().to_string());
    no_prior["storeMountIdentity"]["mountInode"] =
        Value::String(root_metadata.ino().to_string());
    no_prior["storeMountIdentity"]["rootDirectoryIdentity"]["device"] =
        Value::String(root_metadata.dev().to_string());
    no_prior["storeMountIdentity"]["rootDirectoryIdentity"]["inode"] =
        Value::String(root_metadata.ino().to_string());
    no_prior["emptyStoreInventory"]["storeMountIdentity"] =
        no_prior["storeMountIdentity"].clone();
    no_prior["emptyStoreInventory"]["sortedEntryVectorDigest"] = Value::String(
        domain_digest("cortexkit-chaos-aimock-empty-store-entries/v1", &empty).unwrap(),
    );
    no_prior["emptyStoreInventory"]["emptyDirectoryDigest"] = Value::String(
        domain_digest("cortexkit-chaos-aimock-empty-store-directory/v1", &empty).unwrap(),
    );
    set_lifecycle_head_vector(
        &mut no_prior["emptyStoreInventory"]["emptyJournalHeads"],
        &journal_handles,
    );
    for (field, root) in &empty_roots {
        no_prior["emptyStoreInventory"]["emptyJournalHeads"][*field] =
            Value::String(root.clone());
    }
    drop(journal_handles);

    let mut hello = sample_artifact(V3Schema::PreLockSessionHello, "hello");
    patch_lifecycle_scope(&mut hello, &admission);
    patch_lifecycle_volume(&mut hello, &initial_volume);
    patch_lifecycle_validity(&mut hello);
    hello["activeMarkerDigest"] = Value::String(active_marker_digest.clone());
    hello["newSidecarProcess"] = sidecar_process.clone();
    hello["connectionChallengeBase64"] = Value::String(BASE64.encode([0_u8; 32]));

    let roots = test_roots_from_sources(TestAnchorSources {
        pre_lock_session_hello_bytes: canonical(&hello),
        active_campaign_bytes,
        host_witness_enrollment_bytes: host_enrollment_bytes,
        campaign_id: "campaign".to_owned(),
        scenario_id: "scenario".to_owned(),
        universe: 1,
        admission_head_digest: admission.clone(),
        pvc_uid: "pvc".to_owned(),
        volume_handle: "volume".to_owned(),
        volume_generation: 1,
        volume_enrollment_head_digest: initial_volume.clone(),
        current_volume_head_payload_bytes,
        connection_attempt_id: "4".repeat(64),
        connection_challenge: [0_u8; 32],
        trusted_keys: vec![host.clone(), runner.clone()],
        rotated_controller: false,
    });
    let hardening = InheritedFdProcessHardeningProof {
        sidecar_process: sidecar_process.clone(),
        held_receiver_lock_evidence: no_prior["heldLockProof"].clone(),
        store_mount_identity: no_prior["storeMountIdentity"].clone(),
    };
    let clock = AdapterTestClock::fixed();
    let clock_ticks = std::sync::Arc::clone(&clock.0);
    let adapter = AuthorityLifecycleAdapter::bootstrap_with_store(
        roots,
        hardening,
        Box::new(clock),
        pre_bootstrap,
    )
    .unwrap();
    AdapterFixture {
        _cleanup: cleanup,
        root: path,
        clock_ticks,
        pre_bootstrap_lock_identity,
        adapter,
        runner_signing,
        host_signing,
        runner,
        host,
        admission,
        initial_volume,
        active_marker_digest,
        no_prior,
        ead_admission,
        sidecar_process,
    }
}
