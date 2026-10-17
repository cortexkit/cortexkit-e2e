#[test]
fn run_sidecar_drives_authority_layer_end_to_end() {
    let production = crate::run_sidecar();
    assert!(
        production.is_err(),
        "production sidecar must not mint without local roots and runner evidence: {production:?}",
    );

    let pre_marker_anchor = provisioning_anchor_test_local(0x51);
    let mint_anchor = provisioning_anchor_test_local(0x51);
    let local_marker = active_campaign_marker_test_local(&active_campaign_marker_test_bytes(
        "sidecar-authority-end-to-end",
    ));
    let frame_bytes = bootstrap_epoch_valid_frames();
    let mut entropy = bootstrap_exchange_entropy(vec![Ok(vec![0x21; 32]), Ok(vec![0x31; 32])]);
    let mut boottime = bootstrap_exchange_clock(vec![Ok(7_000_000_000)]);
    let challenge = bootstrap_exchange_emit(&local_marker, &mut entropy, &mut boottime)
        .expect("end-to-end fixture can emit a challenge");
    let session_records = [];
    let session_observed_head = serde_json::json!({});
    let admission_records = [];
    let admission_observed_head = serde_json::json!({});
    let response_carrier = serde_json::json!({});
    let response_post_append_carrier = serde_json::json!({});
    let runner_evidence = sidecar_bootstrap_exchange::RunnerBootstrapPublicEvidence {
        session_records: &session_records,
        session_observed_head: &session_observed_head,
        admission_records: &admission_records,
        admission_observed_head: &admission_observed_head,
        response_carrier: &response_carrier,
        response_post_append_carrier: &response_post_append_carrier,
    };
    let session_ledger = std::env::temp_dir().join(format!(
        "chaos-sidecar-authority-end-to-end-{}.jsonl",
        std::process::id(),
    ));
    std::fs::write(&session_ledger, []).expect("create empty session ledger");
    let clock = TestClock {
        boot: "sidecar-authority-end-to-end".to_owned(),
        now: 1,
    };
    let signing_key =
        verified_sidecar_signing_key_for_test("sidecar-authority-end-to-end", 81, &[], &[]);
    let result = sidecar_authority::verify_sidecar_bootstrap_authority(
        pre_marker_anchor,
        mint_anchor,
        local_marker,
        signing_key,
        &frame_bytes,
        challenge,
        &session_ledger,
        runner_evidence,
        &clock,
        &mut boottime,
    );
    let _ = std::fs::remove_file(&session_ledger);
    match result {
        Err(
            sidecar_authority::SidecarAuthorityRejection::BootstrapEpoch(_)
            | sidecar_authority::SidecarAuthorityRejection::BootstrapExchange(_),
        ) => {}
        Ok(_) => panic!("end-to-end sidecar wiring must not mint from empty runner evidence"),
        Err(error) => {
            panic!("end-to-end sidecar wiring must enter the authority chain, got {error:?}")
        }
    }
}

struct TempStore(PathBuf);

impl Drop for TempStore {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn create_store_tree(root: &Path) {
    std::fs::create_dir(root).expect("create Store root");
    std::fs::set_permissions(root, Permissions::from_mode(0o750)).expect("root mode");
    for relative in [
        "command-bundles",
        "command-bundles/sha256",
        "ingress-bodies",
        "quarantine",
    ] {
        let path = root.join(relative);
        std::fs::create_dir(&path).expect("create fixed directory");
        std::fs::set_permissions(&path, Permissions::from_mode(0o750))
            .expect("fixed directory mode");
    }
}

fn prepared_store(label: &str) -> (TempStore, PathBuf, RequiredStoreOwner) {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nonce = NEXT.fetch_add(1, Ordering::Relaxed);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "chaos-authority-trust-root-{label}-{}-{now}-{nonce}",
        std::process::id()
    ));
    create_store_tree(&root);
    let owner = RequiredStoreOwner {
        uid: unsafe { libc::geteuid() },
        gid: unsafe { libc::getegid() },
    };
    (TempStore(root.clone()), root, owner)
}

fn sidecar_signing_key_test_public_value(seed: u8) -> Value {
    let signing_key = test_signing_key(seed);
    let spki = provisioning_anchor_test_spki(&signing_key);
    let spki_sha256 = digest(&spki);
    json!({
        "role": "SidecarAnchorSigningKey",
        "keyId": format!("sidecar-anchor:{spki_sha256}"),
        "spkiDerBase64": BASE64.encode(spki),
        "spkiSha256": spki_sha256,
        "algorithm": "Ed25519",
    })
}

fn sidecar_signing_key_test_enrollment_public_keys() -> SidecarSigningKeyEnrollmentPublicKeys {
    EnrollmentRecipeTestFixture::ed25519()
        .verify()
        .expect("test enrollment recipes verify")
        .sidecar_signing_key_enrollment_public_keys()
}

fn sidecar_signing_key_test_delivery(
    campaign_id: &str,
    current_seed: u8,
    superseded_seeds: &[u8],
    revoked_seeds: &[u8],
) -> (SidecarSigningKeyEnrollmentPublicKeys, Vec<u8>, Vec<u8>) {
    let enrollment = sidecar_signing_key_test_enrollment_public_keys();
    let current_key = sidecar_signing_key_test_public_value(current_seed);
    let mut superseded_keys = Vec::new();
    for (index, seed) in superseded_seeds.iter().enumerate() {
        let key = sidecar_signing_key_test_public_value(*seed);
        let successor = superseded_seeds
            .get(index + 1)
            .map(|seed| sidecar_signing_key_test_public_value(*seed)["keyId"].clone())
            .unwrap_or_else(|| current_key["keyId"].clone());
        let mut record = json!({
            "key": key,
            "supersededByKeyId": successor,
        });
        let provenance =
            domain_digest(SIDECAR_SIGNING_KEY_SUPERSESSION_PROVENANCE_DOMAIN, &record)
                .expect("test supersession provenance digest");
        record["supersessionProvenanceSha256"] = Value::String(provenance);
        superseded_keys.push(record);
    }
    let revoked_keys = revoked_seeds
        .iter()
        .map(|seed| {
            let mut record = json!({
                "key": sidecar_signing_key_test_public_value(*seed),
            });
            let provenance =
                domain_digest(SIDECAR_SIGNING_KEY_REVOCATION_PROVENANCE_DOMAIN, &record)
                    .expect("test revocation provenance digest");
            record["revocationProvenanceSha256"] = Value::String(provenance);
            record
        })
        .collect::<Vec<_>>();
    let mut bundle = json!({
        "schemaVersion": SIDECAR_SIGNING_KEY_BUNDLE_SCHEMA,
        "tag": "SidecarAnchorSigningKeyBundle",
        "campaignId": campaign_id,
        "currentKey": current_key,
        "supersededKeys": superseded_keys,
        "revokedKeys": revoked_keys,
    });
    let preimage = sidecar_signing_key_signature_preimage(
        SIDECAR_SIGNING_KEY_BUNDLE_SIGNATURE_DOMAIN,
        &bundle,
    )
    .expect("test bundle signature preimage");
    let provisioner = test_signing_key(71);
    bundle["provisionerSignature"] = json!({
        "role": enrollment.provisioner_key.role,
        "keyId": enrollment.provisioner_key.key_id,
        "spkiDerBase64": BASE64.encode(&enrollment.provisioner_key.spki_der),
        "spkiSha256": enrollment.provisioner_key.spki_sha256,
        "algorithm": enrollment.provisioner_key.algorithm,
        "signatureBase64": BASE64.encode(provisioner.sign(&preimage).to_bytes()),
    });
    (
        enrollment,
        canonical(&bundle),
        vec![current_seed; SIDECAR_SIGNING_KEY_SECRET_BYTES],
    )
}

fn sidecar_signing_key_test_resign_bundle(
    bundle: &mut Value,
    signer: &SigningKey,
    signer_metadata: &TrustedBootstrapKey,
) {
    bundle
        .as_object_mut()
        .expect("test bundle is an object")
        .remove("provisionerSignature");
    let preimage = sidecar_signing_key_signature_preimage(
        SIDECAR_SIGNING_KEY_BUNDLE_SIGNATURE_DOMAIN,
        bundle,
    )
    .expect("test bundle signature preimage");
    bundle["provisionerSignature"] = json!({
        "role": signer_metadata.role,
        "keyId": signer_metadata.key_id,
        "spkiDerBase64": BASE64.encode(&signer_metadata.spki_der),
        "spkiSha256": signer_metadata.spki_sha256,
        "algorithm": signer_metadata.algorithm,
        "signatureBase64": BASE64.encode(signer.sign(&preimage).to_bytes()),
    });
}

fn sidecar_signing_key_test_key(role: &str, seed: u8) -> TrustedBootstrapKey {
    let signing_key = test_signing_key(seed);
    let spki = provisioning_anchor_test_spki(&signing_key);
    trusted_bootstrap_key_from_parts(
        role,
        &format!("{role}-test-{seed}"),
        &digest(&spki),
        "Ed25519",
        spki,
    )
    .expect("test Ed25519 key is valid")
}

fn write_sidecar_signing_key_test_delivery(
    directory: &Path,
    public_bundle: &[u8],
    secret: &[u8],
) {
    if !directory.exists() {
        std::fs::create_dir(directory).expect("create sidecar signing-key directory");
    }
    std::fs::set_permissions(directory, Permissions::from_mode(0o700))
        .expect("sidecar signing-key directory mode");
    for (entry, bytes) in [
        (SIDECAR_SIGNING_KEY_BUNDLE_ENTRY, public_bundle),
        (SIDECAR_SIGNING_KEY_SECRET_ENTRY, secret),
    ] {
        let path = directory.join(entry);
        std::fs::write(&path, bytes).expect("write test sidecar signing-key delivery");
        std::fs::set_permissions(&path, Permissions::from_mode(0o600))
            .expect("sidecar signing-key file mode");
    }
}

fn verified_sidecar_signing_key_for_test(
    campaign_id: &str,
    current_seed: u8,
    superseded_seeds: &[u8],
    revoked_seeds: &[u8],
) -> VerifiedSidecarSigningKey {
    let (enrollment, bundle, secret) = sidecar_signing_key_test_delivery(
        campaign_id,
        current_seed,
        superseded_seeds,
        revoked_seeds,
    );
    verify_sidecar_signing_key_delivery(&enrollment, campaign_id, &bundle, &secret)
        .expect("test sidecar signing-key delivery verifies")
}

fn session_anchor_fixture(
    label: &str,
) -> (
    TempStore,
    PathBuf,
    ReceiverLockGuard,
    SidecarSessionAnchorStore,
    VerifiedSidecarSigningKey,
) {
    let (temporary, root, owner) = prepared_store(label);
    let directory = VerifiedStoreDirectory::open(&root).expect("open anchor Store root");
    let guard = ReceiverLockGuard::acquire(&directory, owner).expect("acquire receiver lock");
    let store = SidecarSessionAnchorStore::under_receiver_lock(&guard)
        .expect("construct anchor store only under receiver lock");
    let signing_key = verified_sidecar_signing_key_for_test("campaign-anchor", 81, &[], &[]);
    (temporary, root, guard, store, signing_key)
}

fn session_anchor_replay(sequence: u64, end_offset: u64) -> VerifiedRunnerLedgerReplay {
    VerifiedRunnerLedgerReplay {
        current_head: json!({
            "ledgerId": RunnerLedgerId::Session.as_str(),
            "fileIdentitySha256": "11".repeat(32),
            "sequence": sequence,
            "endOffset": end_offset,
            "headSha256": format!("{sequence:064x}"),
        }),
        first_accepted_challenges: BTreeMap::new(),
        retained_carriers_by_sha256: BTreeMap::new(),
    }
}

fn session_anchor_marker(campaign_id: &str) -> VerifiedLocalActiveCampaignMarker {
    active_campaign_marker_test_local(&active_campaign_marker_test_bytes(campaign_id))
}

fn explicit_session_anchor_genesis(
    store: &SidecarSessionAnchorStore,
    campaign_id: &str,
) -> SessionAnchorReplayStart {
    let marker = session_anchor_marker(campaign_id);
    store
        .begin_explicit_genesis(ExplicitSessionGenesisCeremony::from_local_marker(&marker))
        .expect("empty anchor slot accepts explicit genesis")
}

fn retain_first_session_anchor(
    store: &SidecarSessionAnchorStore,
    signing_key: &VerifiedSidecarSigningKey,
    campaign_id: &str,
) -> DurableSessionAnchorAcknowledgement {
    store
        .retain_verified_session(
            explicit_session_anchor_genesis(store, campaign_id),
            &session_anchor_replay(1, 128),
            signing_key,
        )
        .expect("verified first session is retained durably")
}

fn session_anchor_process_command(role: &str, root: &Path, key_directory: &Path) -> Command {
    let mut command = Command::new(std::env::current_exe().expect("unit test executable"));
    command
        .arg("--exact")
        .arg("aimock_v3_authority::tests::sidecar_session_anchor_process_helper")
        .arg("--nocapture")
        .env("CKE2E_SESSION_ANCHOR_PROCESS", role)
        .env("CKE2E_SESSION_ANCHOR_STORE", root)
        .env("CKE2E_SESSION_ANCHOR_KEY_DIRECTORY", key_directory)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

#[test]
fn sidecar_session_anchor_process_helper() {
    let Ok(role) = std::env::var("CKE2E_SESSION_ANCHOR_PROCESS") else {
        return;
    };
    let root = PathBuf::from(
        std::env::var_os("CKE2E_SESSION_ANCHOR_STORE")
            .expect("session-anchor process store path"),
    );
    let owner = RequiredStoreOwner {
        uid: unsafe { libc::geteuid() },
        gid: unsafe { libc::getegid() },
    };
    let directory =
        VerifiedStoreDirectory::open(&root).expect("open process anchor Store root");
    if role == "contend-lock" {
        let error = match ReceiverLockGuard::acquire(&directory, owner) {
            Err(error) => error,
            Ok(_) => panic!("a distinct process acquired the held receiver lock"),
        };
        assert!(
            error.to_string().contains("receiver.lock is already held"),
            "unexpected receiver-lock contention error: {error}"
        );
        return;
    }
    let key_directory = PathBuf::from(
        std::env::var_os("CKE2E_SESSION_ANCHOR_KEY_DIRECTORY")
            .expect("session-anchor process key directory path"),
    );
    let enrollment = sidecar_signing_key_test_enrollment_public_keys();
    let signing_key = read_verified_sidecar_signing_key_from_directory(
        &key_directory,
        (owner.uid, owner.gid),
        &enrollment,
        "campaign-cross-process",
    )
    .expect("process reads its provisioned signing key independently");
    let pre_bootstrap = PreBootstrapReceiverStore::acquire(&root, owner)
        .expect("process acquires the pre-bootstrap receiver Store independently");
    let replay_start = pre_bootstrap.select_session_anchor_replay_start(
        &session_anchor_marker("campaign-cross-process"),
        &signing_key.session_anchor_authority(),
    );
    match role.as_str() {
        "select-genesis-and-write" => {
            let replay_start = replay_start.expect("process A selects explicit genesis");
            assert!(matches!(replay_start, SessionAnchorReplayStart::Genesis(_)));
            pre_bootstrap
                .session_anchor_store
                .retain_verified_session(
                    replay_start,
                    &session_anchor_replay(1, 128),
                    &signing_key,
                )
                .expect("process A retains its verified first session");
        }
        "select-retained" => {
            let retained = replay_start
                .expect("process B loads the anchor written before process A exited");
            let SessionAnchorReplayStart::Retained(retained) = retained else {
                panic!("process B cannot infer genesis from retained state");
            };
            assert_eq!(
                retained.signer_disposition,
                SidecarSigningKeyDisposition::SupersededWithProvenance
            );
        }
        "select-missing" => {
            let error = replay_start
                .expect_err("process B must refuse an anchor deleted after connection one");
            assert_eq!(
                error.code,
                SidecarSessionAnchorRejectionCode::MissingRetainedAnchor
            );
        }
        _ => panic!("unknown session-anchor process role {role}"),
    }
}

#[test]
fn receiver_lock_refuses_a_real_second_process_while_pre_bootstrap_store_holds_it() {
    let (_temporary, root, owner) = prepared_store("receiver-lock-process-contention");
    let pre_bootstrap = PreBootstrapReceiverStore::acquire(&root, owner)
        .expect("first process acquires receiver lock and opens anchor storage");
    let contender = session_anchor_process_command("contend-lock", &root, &root)
        .status()
        .expect("launch receiver-lock contender process");
    assert!(
        contender.success(),
        "contender process must observe and report receiver-lock exclusion"
    );
    pre_bootstrap
        .receiver_lock
        .assert_identity_and_locks_held()
        .expect("the first process retains both lock arms after contention");
}

#[test]
fn sidecar_session_anchor_production_selection_names_genesis_then_retained_across_processes() {
    let (_temporary, root, _owner) = prepared_store("anchor-cross-process");
    let key_directory = root.join("sidecar-signing-key");
    let (_, old_bundle, old_secret) =
        sidecar_signing_key_test_delivery("campaign-cross-process", 91, &[], &[]);
    write_sidecar_signing_key_test_delivery(&key_directory, &old_bundle, &old_secret);
    let writer =
        session_anchor_process_command("select-genesis-and-write", &root, &key_directory)
            .status()
            .expect("launch process A");
    assert!(writer.success(), "process A writes the durable anchor");

    let (_, rotated_bundle, rotated_secret) =
        sidecar_signing_key_test_delivery("campaign-cross-process", 92, &[91], &[]);
    write_sidecar_signing_key_test_delivery(&key_directory, &rotated_bundle, &rotated_secret);
    let reader = session_anchor_process_command("select-retained", &root, &key_directory)
        .status()
        .expect("launch process B after process A exits");
    assert!(reader.success(), "process B loads the retained anchor");
}

#[test]
fn sidecar_signing_key_refuses_an_enrolled_key_from_the_wrong_signer_class() {
    let (enrollment, bundle, secret) =
        sidecar_signing_key_test_delivery("campaign-anchor", 81, &[], &[]);
    let mut bundle: Value = serde_json::from_slice(&bundle).expect("decode test bundle");
    sidecar_signing_key_test_resign_bundle(
        &mut bundle,
        &test_signing_key(72),
        enrollment
            .runner_key
            .as_ref()
            .expect("test enrollment includes Runner"),
    );
    let error = verify_sidecar_signing_key_delivery(
        &enrollment,
        "campaign-anchor",
        &canonical(&bundle),
        &secret,
    )
    .err()
    .expect("Runner cannot issue sidecar signing power");
    assert_eq!(error.code, SidecarSigningKeyRejectionCode::WrongSignerClass);
}

#[test]
fn sidecar_signing_key_refuses_a_provisioner_key_that_is_not_enrolled() {
    let (enrollment, bundle, secret) =
        sidecar_signing_key_test_delivery("campaign-anchor", 81, &[], &[]);
    let mut bundle: Value = serde_json::from_slice(&bundle).expect("decode test bundle");
    let unenrolled = sidecar_signing_key_test_key("HostPromotionProvisioner", 99);
    sidecar_signing_key_test_resign_bundle(&mut bundle, &test_signing_key(99), &unenrolled);
    let error = verify_sidecar_signing_key_delivery(
        &enrollment,
        "campaign-anchor",
        &canonical(&bundle),
        &secret,
    )
    .err()
    .expect("an unrooted provisioner cannot issue sidecar signing power");
    assert_eq!(
        error.code,
        SidecarSigningKeyRejectionCode::IssuerKeyNotEnrolled
    );
}

#[test]
fn sidecar_signing_key_refuses_corrupt_secret_bytes() {
    let (enrollment, bundle, mut secret) =
        sidecar_signing_key_test_delivery("campaign-anchor", 81, &[], &[]);
    secret.pop();
    let error =
        verify_sidecar_signing_key_delivery(&enrollment, "campaign-anchor", &bundle, &secret)
            .err()
            .expect("truncated key bytes cannot produce signing power");
    assert_eq!(
        error.code,
        SidecarSigningKeyRejectionCode::CorruptSecretBytes
    );
}

#[test]
fn sidecar_signing_key_refuses_a_secret_that_does_not_join_the_attested_public_key() {
    let (enrollment, bundle, _secret) =
        sidecar_signing_key_test_delivery("campaign-anchor", 81, &[], &[]);
    let wrong_secret = vec![82; SIDECAR_SIGNING_KEY_SECRET_BYTES];
    let error = verify_sidecar_signing_key_delivery(
        &enrollment,
        "campaign-anchor",
        &bundle,
        &wrong_secret,
    )
    .err()
    .expect("independently valid delivery halves must join");
    assert_eq!(
        error.code,
        SidecarSigningKeyRejectionCode::SecretPublicKeyMismatch
    );
}

#[test]
fn sidecar_signing_key_refuses_the_wrong_secret_file_mode() {
    let (temporary, root, owner) = prepared_store("signing-key-secret-mode");
    let key_directory = root.join("sidecar-signing-key");
    let (enrollment, bundle, secret) =
        sidecar_signing_key_test_delivery("campaign-anchor", 81, &[], &[]);
    write_sidecar_signing_key_test_delivery(&key_directory, &bundle, &secret);
    std::fs::set_permissions(
        key_directory.join(SIDECAR_SIGNING_KEY_SECRET_ENTRY),
        Permissions::from_mode(0o640),
    )
    .expect("drift secret mode");
    let error = read_verified_sidecar_signing_key_from_directory(
        &key_directory,
        (owner.uid, owner.gid),
        &enrollment,
        "campaign-anchor",
    )
    .err()
    .expect("sidecar secret must remain exactly 0600");
    assert_eq!(
        error.code,
        SidecarSigningKeyRejectionCode::SecretModeMismatch
    );
    drop(temporary);
}

#[test]
fn sidecar_session_anchor_signed_by_a_revoked_key_is_tampering_equivalent() {
    let (_temporary, _root, _guard, store, old_key) =
        session_anchor_fixture("anchor-revoked-key");
    let _ = retain_first_session_anchor(&store, &old_key, "campaign-anchor");
    let rotated_key = verified_sidecar_signing_key_for_test("campaign-anchor", 82, &[], &[81]);
    let error = store
        .load_retained(
            &session_anchor_marker("campaign-anchor"),
            &rotated_key.session_anchor_authority(),
        )
        .expect_err("a revoked anchor signer is a tampering-equivalent refusal");
    assert_eq!(
        error.code,
        SidecarSessionAnchorRejectionCode::RevokedSigningKey
    );
}

#[test]
fn sidecar_session_anchor_signed_by_a_superseded_key_is_recoverable_with_provenance() {
    let (_temporary, _root, _guard, store, old_key) =
        session_anchor_fixture("anchor-superseded-key");
    let _ = retain_first_session_anchor(&store, &old_key, "campaign-anchor");
    let rotated_key = verified_sidecar_signing_key_for_test("campaign-anchor", 82, &[81], &[]);
    let retained = store
        .load_retained(
            &session_anchor_marker("campaign-anchor"),
            &rotated_key.session_anchor_authority(),
        )
        .expect("superseded signer with provisioner provenance remains recoverable");
    let SessionAnchorReplayStart::Retained(retained) = retained else {
        panic!("supersession recovery cannot become genesis");
    };
    assert_eq!(
        retained.signer_disposition,
        SidecarSigningKeyDisposition::SupersededWithProvenance
    );
    let acknowledgement = store
        .retain_verified_session(
            SessionAnchorReplayStart::Retained(retained),
            &session_anchor_replay(2, 256),
            &rotated_key,
        )
        .expect("current key advances a superseded recoverable anchor");
    assert_eq!(
        acknowledgement.retained.signer_disposition,
        SidecarSigningKeyDisposition::Current
    );
}

#[test]
fn sidecar_session_anchor_mints_countersigned_head_and_loads_only_as_retained_witness() {
    let (_temporary, _root, _guard, store, secret) = session_anchor_fixture("anchor-mint-load");
    let acknowledgement = retain_first_session_anchor(&store, &secret, "campaign-anchor");
    assert_eq!(
        acknowledgement.retained.runner_session_head,
        session_anchor_replay(1, 128).current_head
    );
    assert_eq!(
        acknowledgement.retained.signer_key_id,
        secret.trusted_public().key_id
    );
    assert_eq!(
        acknowledgement.retained.signer_spki_sha256,
        secret.trusted_public().spki_sha256
    );
    assert!(matches!(
        store
            .load_retained(
                &session_anchor_marker("campaign-anchor"),
                &secret.session_anchor_authority(),
            )
            .expect("retained anchor verifies"),
        SessionAnchorReplayStart::Retained(_)
    ));
}

#[test]
fn sidecar_session_anchor_deleted_after_connection_one_is_named_missing_refusal_not_genesis() {
    let (_temporary, root, _owner) = prepared_store("anchor-delete-downgrade");
    let key_directory = root.join("sidecar-signing-key");
    let (_, bundle, secret) =
        sidecar_signing_key_test_delivery("campaign-cross-process", 91, &[], &[]);
    write_sidecar_signing_key_test_delivery(&key_directory, &bundle, &secret);
    let writer =
        session_anchor_process_command("select-genesis-and-write", &root, &key_directory)
            .status()
            .expect("launch connection-one process");
    assert!(writer.success(), "connection one writes the durable anchor");
    std::fs::remove_file(root.join(SIDECAR_SESSION_ANCHOR_ENTRY))
        .expect("delete retained anchor after connection one exits");

    let reader = session_anchor_process_command("select-missing", &root, &key_directory)
        .status()
        .expect("launch later connection process");
    assert!(
        reader.success(),
        "later process names MissingRetainedAnchor instead of selecting genesis"
    );
}

#[test]
fn sidecar_session_anchor_from_different_campaign_is_rejected() {
    let (_temporary, _root, _guard, store, _default_key) =
        session_anchor_fixture("anchor-campaign-mismatch");
    let secret = verified_sidecar_signing_key_for_test("campaign-a", 81, &[], &[]);
    let _acknowledgement = retain_first_session_anchor(&store, &secret, "campaign-a");
    let error = store
        .load_retained(
            &session_anchor_marker("campaign-b"),
            &secret.session_anchor_authority(),
        )
        .expect_err("cross-campaign anchor must reject");
    assert_eq!(
        error.code,
        SidecarSessionAnchorRejectionCode::CampaignMismatch
    );
}

#[test]
fn sidecar_session_anchor_with_failed_countersignature_is_rejected() {
    let (_temporary, root, _guard, store, secret) =
        session_anchor_fixture("anchor-bad-signature");
    let _acknowledgement = retain_first_session_anchor(&store, &secret, "campaign-anchor");
    let path = root.join(SIDECAR_SESSION_ANCHOR_ENTRY);
    let mut anchor: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("read countersigned anchor"))
            .expect("decode countersigned anchor");
    anchor["sidecarCountersignatureBase64"] = Value::String(BASE64.encode([0_u8; 64]));
    std::fs::write(&path, canonical(&anchor)).expect("forge anchor countersignature");

    let error = store
        .load_retained(
            &session_anchor_marker("campaign-anchor"),
            &secret.session_anchor_authority(),
        )
        .expect_err("runner cannot forge the sidecar countersignature");
    assert_eq!(
        error.code,
        SidecarSessionAnchorRejectionCode::CountersignatureInvalid
    );
}

#[test]
fn sidecar_session_anchor_refuses_the_receiver_secret_signer_class() {
    let (_temporary, root, _guard, store, signing_key) =
        session_anchor_fixture("anchor-wrong-signer-class");
    let _ = retain_first_session_anchor(&store, &signing_key, "campaign-anchor");
    let path = root.join(SIDECAR_SESSION_ANCHOR_ENTRY);
    let mut anchor: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("read countersigned anchor"))
            .expect("decode countersigned anchor");
    anchor["signerRole"] = Value::String("ReceiverSecret".to_owned());
    std::fs::write(&path, canonical(&anchor)).expect("install receiver-class anchor");
    let error = store
        .load_retained(
            &session_anchor_marker("campaign-anchor"),
            &signing_key.session_anchor_authority(),
        )
        .expect_err("receiver-secret signer class cannot authenticate a durable anchor");
    assert_eq!(
        error.code,
        SidecarSessionAnchorRejectionCode::WrongSignerClass
    );
}

#[test]
fn sidecar_session_anchor_refuses_a_signing_key_that_is_not_enrolled() {
    let (_temporary, root, _guard, store, signing_key) =
        session_anchor_fixture("anchor-unenrolled-key");
    let _ = retain_first_session_anchor(&store, &signing_key, "campaign-anchor");
    let path = root.join(SIDECAR_SESSION_ANCHOR_ENTRY);
    let mut anchor: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("read countersigned anchor"))
            .expect("decode countersigned anchor");
    let untrusted = sidecar_signing_key_test_public_value(83);
    anchor["signerKeyId"] = untrusted["keyId"].clone();
    anchor["signerSpkiSha256"] = untrusted["spkiSha256"].clone();
    std::fs::write(&path, canonical(&anchor)).expect("install unenrolled signer identity");
    let error = store
        .load_retained(
            &session_anchor_marker("campaign-anchor"),
            &signing_key.session_anchor_authority(),
        )
        .expect_err("anchor signer must appear in provisioner-attested history");
    assert_eq!(
        error.code,
        SidecarSessionAnchorRejectionCode::SigningKeyNotEnrolled
    );
}

#[test]
fn sidecar_session_anchor_rejects_a_well_formed_signature_from_the_old_domain() {
    let (_temporary, root, _guard, store, signing_key) =
        session_anchor_fixture("anchor-old-domain");
    let _ = retain_first_session_anchor(&store, &signing_key, "campaign-anchor");
    let path = root.join(SIDECAR_SESSION_ANCHOR_ENTRY);
    let mut anchor: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("read countersigned anchor"))
            .expect("decode countersigned anchor");
    let mut unsigned = anchor
        .as_object()
        .expect("session anchor is an object")
        .clone();
    unsigned.remove("sidecarCountersignatureBase64");
    let payload = canonical(&Value::Object(unsigned));
    let mut old_preimage = b"cortexkit-chaos-aimock-sidecar-session-checkpoint/v2".to_vec();
    old_preimage.push(0);
    old_preimage.extend_from_slice(
        &u32::try_from(payload.len())
            .expect("test anchor payload fits u32")
            .to_be_bytes(),
    );
    old_preimage.extend_from_slice(&payload);
    let signature = SigningKey::from_bytes(&signing_key.seed).sign(&old_preimage);
    anchor["sidecarCountersignatureBase64"] =
        Value::String(BASE64.encode(signature.to_bytes()));
    std::fs::write(&path, canonical(&anchor)).expect("install old-domain signature");
    let error = store
        .load_retained(
            &session_anchor_marker("campaign-anchor"),
            &signing_key.session_anchor_authority(),
        )
        .expect_err("old receiver-compatible domain cannot authenticate the new key class");
    assert_eq!(
        error.code,
        SidecarSessionAnchorRejectionCode::CountersignatureInvalid
    );
}

#[test]
fn sidecar_session_anchor_rejects_a_well_formed_signature_from_a_neighboring_domain() {
    let (_temporary, root, _guard, store, secret) =
        session_anchor_fixture("anchor-neighbor-domain");
    let _acknowledgement = retain_first_session_anchor(&store, &secret, "campaign-anchor");
    let path = root.join(SIDECAR_SESSION_ANCHOR_ENTRY);
    let mut anchor: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("read countersigned anchor"))
            .expect("decode countersigned anchor");
    let mut unsigned = anchor
        .as_object()
        .expect("session anchor is an object")
        .clone();
    unsigned.remove("sidecarCountersignatureBase64");
    let payload = canonical(&Value::Object(unsigned));
    let mut neighboring_preimage =
        b"cortexkit-chaos-aimock-sidecar-receiver-enrollment/v1".to_vec();
    neighboring_preimage.push(0);
    neighboring_preimage.extend_from_slice(
        &u32::try_from(payload.len())
            .expect("test anchor payload fits u32")
            .to_be_bytes(),
    );
    neighboring_preimage.extend_from_slice(&payload);
    let signature = SigningKey::from_bytes(&secret.seed).sign(&neighboring_preimage);
    anchor["sidecarCountersignatureBase64"] =
        Value::String(BASE64.encode(signature.to_bytes()));
    std::fs::write(&path, canonical(&anchor)).expect("install neighboring-domain signature");

    let error = store
        .load_retained(
            &session_anchor_marker("campaign-anchor"),
            &secret.session_anchor_authority(),
        )
        .expect_err("neighboring-domain signature cannot authenticate an anchor");
    assert_eq!(
        error.code,
        SidecarSessionAnchorRejectionCode::CountersignatureInvalid
    );
}

#[test]
fn sidecar_session_anchor_corrupt_bytes_are_rejected() {
    let (_temporary, root, _guard, store, secret) = session_anchor_fixture("anchor-corrupt");
    let _acknowledgement = retain_first_session_anchor(&store, &secret, "campaign-anchor");
    std::fs::write(root.join(SIDECAR_SESSION_ANCHOR_ENTRY), b"not-json")
        .expect("replace anchor with corrupt bytes");
    let error = store
        .load_retained(
            &session_anchor_marker("campaign-anchor"),
            &secret.session_anchor_authority(),
        )
        .expect_err("corrupt anchor must reject");
    assert_eq!(
        error.code,
        SidecarSessionAnchorRejectionCode::CorruptAnchorBytes
    );
}

#[test]
fn sidecar_session_anchor_genesis_is_explicit_and_refuses_existing_state() {
    let (_temporary, _root, _guard, store, secret) =
        session_anchor_fixture("anchor-explicit-genesis");
    let _acknowledgement = retain_first_session_anchor(&store, &secret, "campaign-anchor");
    let error = store
        .begin_explicit_genesis(ExplicitSessionGenesisCeremony::from_local_marker(
            &session_anchor_marker("campaign-anchor"),
        ))
        .expect_err("genesis ceremony cannot overwrite retained state");
    assert_eq!(
        error.code,
        SidecarSessionAnchorRejectionCode::GenesisAlreadyEstablished
    );
}

#[test]
fn sidecar_session_anchor_production_selection_names_genesis_already_established() {
    let (_temporary, root, owner) = prepared_store("anchor-selection-genesis-established");
    let signing_key = verified_sidecar_signing_key_for_test("campaign-anchor", 81, &[], &[]);
    let first = PreBootstrapReceiverStore::acquire(&root, owner)
        .expect("first connection acquires receiver Store");
    let replay_start = first
        .select_session_anchor_replay_start(
            &session_anchor_marker("campaign-anchor"),
            &signing_key.session_anchor_authority(),
        )
        .expect("first connection selects explicit genesis");
    first
        .session_anchor_store
        .retain_verified_session(replay_start, &session_anchor_replay(1, 128), &signing_key)
        .expect("first connection retains an anchor");
    drop(first);
    std::fs::remove_file(root.join(RECEIVER_LOCK_ENTRY))
        .expect("remove connection-history witness for rejection vector");

    let recreated = PreBootstrapReceiverStore::acquire(&root, owner)
        .expect("recreate receiver Store witness");
    let error = recreated
        .select_session_anchor_replay_start(
            &session_anchor_marker("campaign-anchor"),
            &signing_key.session_anchor_authority(),
        )
        .expect_err("explicit genesis cannot coexist with retained anchor state");
    assert_eq!(
        error.code,
        SidecarSessionAnchorRejectionCode::GenesisAlreadyEstablished
    );
}

#[test]
fn sidecar_session_anchor_invalid_storage_metadata_is_rejected() {
    let (_temporary, root, _guard, store, secret) =
        session_anchor_fixture("anchor-storage-invalid");
    let _acknowledgement = retain_first_session_anchor(&store, &secret, "campaign-anchor");
    std::fs::set_permissions(
        root.join(SIDECAR_SESSION_ANCHOR_ENTRY),
        Permissions::from_mode(0o600),
    )
    .expect("weaken anchor mode");
    let error = store
        .load_retained(
            &session_anchor_marker("campaign-anchor"),
            &secret.session_anchor_authority(),
        )
        .expect_err("anchor metadata drift must reject");
    assert_eq!(
        error.code,
        SidecarSessionAnchorRejectionCode::StorageInvalid
    );
}

#[test]
fn sidecar_session_anchor_rejects_rewritten_runner_ledger_identity() {
    let (_temporary, _root, _guard, store, secret) =
        session_anchor_fixture("anchor-rewritten-ledger");
    let _acknowledgement = retain_first_session_anchor(&store, &secret, "campaign-anchor");
    let retained = store
        .load_retained(
            &session_anchor_marker("campaign-anchor"),
            &secret.session_anchor_authority(),
        )
        .expect("load retained first session");
    let mut rewritten = session_anchor_replay(2, 256);
    rewritten.current_head["fileIdentitySha256"] = Value::String("22".repeat(32));
    let error = store
        .retain_verified_session(retained, &rewritten, &secret)
        .expect_err("rewritten ledger identity cannot extend the retained anchor");
    assert_eq!(
        error.code,
        SidecarSessionAnchorRejectionCode::FileIdentityChanged
    );
}

#[test]
fn sidecar_session_anchor_refuses_rotation_to_an_untrusted_live_signer() {
    let (_temporary, _root, _guard, store, secret) =
        session_anchor_fixture("anchor-live-signer-mismatch");
    let _acknowledgement = retain_first_session_anchor(&store, &secret, "campaign-anchor");
    let retained = store
        .load_retained(
            &session_anchor_marker("campaign-anchor"),
            &secret.session_anchor_authority(),
        )
        .expect("load retained first session");
    let other_secret = verified_sidecar_signing_key_for_test("campaign-anchor", 82, &[], &[]);
    let error = store
        .retain_verified_session(retained, &session_anchor_replay(2, 256), &other_secret)
        .expect_err("untrusted live signer cannot mint the successor anchor");
    assert_eq!(
        error.code,
        SidecarSessionAnchorRejectionCode::SigningAuthorityMismatch
    );
}

#[test]
fn sidecar_session_anchor_must_strictly_advance_the_verified_head() {
    let (_temporary, _root, _guard, store, secret) =
        session_anchor_fixture("anchor-does-not-advance");
    let _acknowledgement = retain_first_session_anchor(&store, &secret, "campaign-anchor");
    let retained = store
        .load_retained(
            &session_anchor_marker("campaign-anchor"),
            &secret.session_anchor_authority(),
        )
        .expect("load retained first session");
    let error = store
        .retain_verified_session(retained, &session_anchor_replay(1, 128), &secret)
        .expect_err("same head cannot close another session");
    assert_eq!(
        error.code,
        SidecarSessionAnchorRejectionCode::AnchorDoesNotAdvance
    );
}

#[test]
fn sidecar_session_anchor_write_then_ack_closes_the_crash_window() {
    let (_temporary, _root, _guard, store, secret) =
        session_anchor_fixture("anchor-crash-window");
    let first = retain_first_session_anchor(&store, &secret, "campaign-anchor");
    let retained = store
        .load_retained(
            &session_anchor_marker("campaign-anchor"),
            &secret.session_anchor_authority(),
        )
        .expect("load first durable anchor");

    let error = store
        .retain_verified_session_with_interruption(
            retained,
            &session_anchor_replay(2, 256),
            &secret,
        )
        .expect_err("interruption before rename must withhold completion acknowledgement");
    assert_eq!(
        error.code,
        SidecarSessionAnchorRejectionCode::PersistenceFailed
    );

    let recovered = store
        .load_retained(
            &session_anchor_marker("campaign-anchor"),
            &secret.session_anchor_authority(),
        )
        .expect("old durable anchor remains a recoverable replay start");
    let SessionAnchorReplayStart::Retained(recovered) = recovered else {
        panic!("continued connection cannot become genesis");
    };
    assert_eq!(recovered.exact_bytes, first.retained.exact_bytes);
    assert_eq!(
        recovered.runner_session_head,
        session_anchor_replay(1, 128).current_head
    );
    assert_ne!(
        recovered.runner_session_head,
        session_anchor_replay(2, 256).current_head
    );
}

#[test]
fn sidecar_session_anchor_rejection_code_emitter_audit_is_complete() {
    let source = audited_authority_source!("fn read_verified_sidecar_signing_key_before_bootstrap("; "../session_anchor.rs");
    let production = source
        .split("#[cfg(test)]\nmod tests")
        .next()
        .expect("production source precedes tests");
    for code in [
        "MissingRetainedAnchor",
        "GenesisAlreadyEstablished",
        "CampaignMismatch",
        "WrongSignerClass",
        "SigningKeyNotEnrolled",
        "RevokedSigningKey",
        "CountersignatureInvalid",
        "CorruptAnchorBytes",
        "StorageInvalid",
        "PersistenceFailed",
        "AnchorDoesNotAdvance",
        "SigningAuthorityMismatch",
        "FileIdentityChanged",
    ] {
        assert!(
            production.contains(&format!("SidecarSessionAnchorRejectionCode::{code}")),
            "declared session-anchor rejection code {code} has no production emitter"
        );
    }
}

#[test]
fn sidecar_signing_key_rejection_code_emitter_audit_is_complete() {
    let source = audited_authority_source!("fn read_verified_sidecar_signing_key_before_bootstrap("; "../session_anchor.rs");
    let production = source
        .split("#[cfg(test)]\nmod tests")
        .next()
        .expect("production source precedes tests");
    for code in [
        "AlternatePath",
        "DirectoryOpenFailed",
        "DirectoryDescriptorInvalid",
        "DirectoryOwnerMismatch",
        "DirectoryModeMismatch",
        "BundleOpenFailed",
        "BundleDescriptorInvalid",
        "BundleOwnerMismatch",
        "BundleModeMismatch",
        "BundleStorageChanged",
        "SecretOpenFailed",
        "SecretDescriptorInvalid",
        "SecretOwnerMismatch",
        "SecretModeMismatch",
        "SecretStorageChanged",
        "CorruptPublicBundle",
        "WrongSignerClass",
        "IssuerKeyNotEnrolled",
        "ProvisionerSignatureInvalid",
        "CampaignMismatch",
        "CurrentKeyInvalid",
        "HistoryInvalid",
        "CorruptSecretBytes",
        "SecretPublicKeyMismatch",
    ] {
        assert!(
            production.contains(&format!("SidecarSigningKeyRejectionCode::{code}")),
            "declared sidecar signing-key rejection code {code} has no production emitter"
        );
    }
}

#[test]
fn sidecar_session_anchor_api_has_no_optional_missing_file_downgrade() {
    let source = audited_authority_source!("fn read_verified_sidecar_signing_key_before_bootstrap("; "../session_anchor.rs");
    let production = source
        .split("#[cfg(test)]\nmod tests")
        .next()
        .expect("production source precedes tests");
    assert!(production.contains("fn begin_explicit_genesis("));
    assert!(production.contains("fn load_retained("));
    assert!(!production.contains("fn load_or_genesis("));
    assert!(!production.contains("fn for_campaign("));
    assert!(!production.contains("Option<SessionAnchorReplayStart>"));
    assert!(production.contains("replay: &VerifiedRunnerLedgerReplay"));
}
