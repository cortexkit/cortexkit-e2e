
struct TestClock {
    boot: String,
    now: u64,
}

impl TrustedMonotonicClock for TestClock {
    fn boot_id(&self) -> Result<String, WireError> {
        Ok(self.boot.clone())
    }

    fn now_boottime(&self) -> Result<u64, WireError> {
        Ok(self.now)
    }
}

#[test]
fn production_clock_is_not_constructible_from_test_clock() {
    fn accepts_production(_: LinuxBoottimeClock) {}
    accepts_production(LinuxBoottimeClock);
    let test = TestClock {
        boot: "boot".to_owned(),
        now: 1,
    };
    assert_eq!(test.now_boottime().unwrap(), 1);
}

fn bootstrap_epoch_fixture(name: &str) -> Vec<u8> {
    match name {
        "manifest-campaign" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.campaign-provenance-admission.frame.json"
        )
        .to_vec(),
        "manifest-release" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.release-manifest.frame.json"
        )
        .to_vec(),
        "manifest-runtime" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.runtime-image-policy.frame.json"
        )
        .to_vec(),
        "manifest-source" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.source-lock.frame.json"
        )
        .to_vec(),
        "manifest-checkout" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.checkout-record-set.frame.json"
        )
        .to_vec(),
        "manifest-artifact" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.artifact-manifest.frame.json"
        )
        .to_vec(),
        "manifest-scenario" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.scenario-catalog.frame.json"
        )
        .to_vec(),
        "manifest-workload" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.workload-catalog.frame.json"
        )
        .to_vec(),
        "manifest-host" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.host-witness-manifest.frame.json"
        )
        .to_vec(),
        "manifest-network-input" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.network-compiler-input.frame.json"
        )
        .to_vec(),
        "manifest-allowlist" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.network-allowlist.frame.json"
        )
        .to_vec(),
        "manifest-forbidden" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.network-forbidden.frame.json"
        )
        .to_vec(),
        "pre-marker" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.pre-marker-authority-bundle.frame.json"
        )
        .to_vec(),
        "roster" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.bootstrap-trust-roster-genesis-recipe.frame.json"
        )
        .to_vec(),
        "roster-rotation" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.bootstrap-trust-roster-rotation-recipe.frame.json"
        )
        .to_vec(),
        "status" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.bootstrap-trust-status-recipe.frame.json"
        )
        .to_vec(),
        "t0" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.tokenrequest-response-observation.frame.json"
        )
        .to_vec(),
        "t1" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.credentialless-executor-attestation.frame.json"
        )
        .to_vec(),
        "t2" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.executor-epoch-admission-recipe.frame.json"
        )
        .to_vec(),
        "t3" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.executor-pre-lease-admission-evidence.frame.json"
        )
        .to_vec(),
        "t4" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.credential-unseal-lease-issued.frame.json"
        )
        .to_vec(),
        "t5" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.credential-unseal-lease-consumed.frame.json"
        )
        .to_vec(),
        "t6" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.credential-receive-released.frame.json"
        )
        .to_vec(),
        "t7" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.secret-free-delivery-receipt.frame.json"
        )
        .to_vec(),
        "t8" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.executor-post-release-evidence.frame.json"
        )
        .to_vec(),
        "t9" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.ead-durable-decision-recipe.frame.json"
        )
        .to_vec(),
        "t11" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.executor-admission-proof.frame.json"
        )
        .to_vec(),
        "t12" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.campaign-admitted-recipe.frame.json"
        )
        .to_vec(),
        "post-append" => {
            let framed_bytes = b"{}\n";
            let payload = json!({
                "schemaVersion": "chaos.canonical-bytes/v2",
                "schemaId": "chaos.admission-authority-record/v2",
                "encoding": "CanonicalJson",
                "bytesBase64": BASE64.encode(framed_bytes),
                "byteLength": framed_bytes.len(),
                "sha256": bootstrap_epoch_test_hash(framed_bytes),
            });
            let payload_bytes = canonical(&payload);
            canonical(&json!({
                "schemaVersion": "chaos.bootstrap-frame/v2",
                "tag": "BootstrapFrame",
                "frameKind": "PostAppendAcceptanceCarrier",
                "schemaId": "chaos.canonical-bytes/v2",
                "encoding": "CanonicalJson",
                "payloadBase64": BASE64.encode(&payload_bytes),
                "decodedLength": payload_bytes.len(),
                "payloadSha256": bootstrap_epoch_test_hash(&payload_bytes),
            }))
        }
        "volume" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.volume-enrollment-head-v1.frame.json"
        )
        .to_vec(),
        "runtime" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.runtime-process-observation.frame.json"
        )
        .to_vec(),
        "hello" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.pre-lock-session-hello.frame.json"
        )
        .to_vec(),
        "branch" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.host-bootstrap-branch-witness.frame.json"
        )
        .to_vec(),
        "manifest" => include_bytes!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.bootstrap-epoch-manifest.frame.json"
        )
        .to_vec(),
        _ => panic!("unknown bootstrap epoch fixture {name}"),
    }
}

fn bootstrap_epoch_test_wrapper(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).expect("fixture frame wrapper")
}

fn bootstrap_epoch_test_frame_kind(bytes: &[u8]) -> String {
    bootstrap_epoch_test_wrapper(bytes)
        .get("frameKind")
        .and_then(Value::as_str)
        .expect("fixture frameKind")
        .to_owned()
}

fn bootstrap_epoch_test_payload(wrapper: &Value) -> Value {
    let bytes = BASE64
        .decode(
            wrapper
                .get("payloadBase64")
                .and_then(Value::as_str)
                .expect("fixture payloadBase64"),
        )
        .expect("fixture payload base64");
    serde_json::from_slice(&bytes).expect("fixture JSON payload")
}

fn bootstrap_epoch_test_hash(bytes: &[u8]) -> String {
    hex::encode(Sha256Hasher::digest(bytes))
}

fn bootstrap_epoch_test_domain_digest(domain: &str, value: &Value) -> String {
    let bytes = canonical_value(value).into_bytes();
    let mut preimage = domain.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(
        &u32::try_from(bytes.len())
            .expect("test vector canonical bytes fit u32")
            .to_be_bytes(),
    );
    preimage.extend_from_slice(&bytes);
    bootstrap_epoch_test_hash(&preimage)
}

fn bootstrap_epoch_test_member_kind(schema_id: &str) -> &str {
    match schema_id {
        "chaos.campaign-provenance-admission/v1" => "CampaignProvenanceAdmission",
        "chaos.release-manifest/v1" => "ReleaseManifest",
        "chaos.runtime-image-policy/v1" => "RuntimeImagePolicy",
        "chaos.source-lock/v1" => "SourceLock",
        "chaos.checkout-record/v1" => "CheckoutRecordSet",
        "chaos.artifact-manifest/v1" => "ArtifactManifest",
        "chaos.scenario-catalog/v1" => "ScenarioCatalog",
        "chaos.workload-catalog/v1" => "WorkloadCatalog",
        "chaos.host-witness-manifest/v2" => "HostWitnessManifest",
        "chaos.network-compiler-input/v1" => "NetworkCompilerInput",
        "chaos.network-allowlist/v1" => "NetworkAllowlist",
        "chaos.network-forbidden/v1" => "NetworkForbidden",
        _ => panic!("unexpected manifest member schema {schema_id}"),
    }
}

fn bootstrap_epoch_test_vector(
    prior: &[Vec<u8>],
    frame_kinds: &[&str],
    domain: &str,
    full_frame_digest: bool,
) -> String {
    let entries: Vec<Value> = prior
        .iter()
        .filter_map(|bytes| {
            let wrapper = bootstrap_epoch_test_wrapper(bytes);
            let kind = wrapper.get("frameKind")?.as_str()?.to_owned();
            frame_kinds
                .contains(&kind.as_str())
                .then_some((bytes, wrapper, kind))
        })
        .enumerate()
        .map(|(index, (bytes, wrapper, kind))| {
            json!({
                "index": index,
                "kind": kind,
                "sha256": if full_frame_digest {
                    bootstrap_epoch_test_hash(bytes)
                } else {
                    wrapper
                        .get("payloadSha256")
                        .and_then(Value::as_str)
                        .expect("fixture payloadSha256")
                        .to_owned()
                },
            })
        })
        .collect();
    bootstrap_epoch_test_domain_digest(
        domain,
        &json!({"count": entries.len(), "entries": entries}),
    )
}

fn bootstrap_epoch_test_manifest_vector(prior: &[Vec<u8>], manifest: &Value) -> String {
    let mut projections = vec![
        manifest
            .get("localMarkerProjection")
            .expect("fixture local marker projection")
            .clone(),
    ];
    for bytes in prior {
        let wrapper = bootstrap_epoch_test_wrapper(bytes);
        if wrapper.get("frameKind").and_then(Value::as_str) != Some("CampaignManifestMember") {
            continue;
        }
        let schema_id = wrapper
            .get("schemaId")
            .and_then(Value::as_str)
            .expect("fixture schemaId");
        projections.push(json!({
            "memberKind": bootstrap_epoch_test_member_kind(schema_id),
            "encoding": wrapper.get("encoding").expect("fixture encoding"),
            "schemaId": schema_id,
            "byteLength": wrapper.get("decodedLength").expect("fixture decodedLength"),
            "sha256": wrapper.get("payloadSha256").expect("fixture payloadSha256"),
            "source": "RunnerExactBytes",
        }));
    }
    bootstrap_epoch_test_domain_digest(
        MANIFEST_MEMBER_VECTOR_DOMAIN,
        &json!({
            "projectionCount": projections.len(),
            "projections": projections,
        }),
    )
}

fn bootstrap_epoch_test_count(prior: &[Vec<u8>], frame_kinds: &[&str]) -> usize {
    prior
        .iter()
        .filter(|bytes| {
            let kind = bootstrap_epoch_test_frame_kind(bytes);
            frame_kinds.contains(&kind.as_str())
        })
        .count()
}

fn bootstrap_epoch_terminal_frame(
    prior: &[Vec<u8>],
    mutate: impl FnOnce(&mut Map<String, Value>),
) -> Vec<u8> {
    let mut wrapper = bootstrap_epoch_test_wrapper(&bootstrap_epoch_fixture("manifest"));
    let mut manifest = bootstrap_epoch_test_payload(&wrapper);
    let object = manifest.as_object_mut().expect("manifest object");
    object.insert(
        "rosterRecordCount".to_owned(),
        bootstrap_epoch_test_count(prior, &["RosterRecord"])
            .clamp(1, 4)
            .into(),
    );
    object.insert(
        "statusRecordCount".to_owned(),
        bootstrap_epoch_test_count(prior, &["EnrollmentStatusRecord"])
            .clamp(6, 12)
            .into(),
    );
    object.insert("eadFrameCount".to_owned(), 12_u64.into());
    object.insert(
        "volumeHeadCount".to_owned(),
        bootstrap_epoch_test_count(prior, &["VolumeEnrollmentHead"])
            .clamp(1, 16)
            .into(),
    );
    object.insert("transmittedMemberCount".to_owned(), 15_u64.into());
    object.insert("projectionCount".to_owned(), 16_u64.into());
    object.insert(
        "epochFrameCount".to_owned(),
        u64::try_from(prior.len() + 1)
            .expect("test epoch count fits u64")
            .into(),
    );
    object.insert(
        "connectionInboundFrameCount".to_owned(),
        u64::try_from(prior.len() + 3)
            .expect("test inbound count includes the handshake recipe and its carrier")
            .into(),
    );
    object.insert(
        "rosterVectorSha256".to_owned(),
        bootstrap_epoch_test_vector(prior, &["RosterRecord"], ROSTER_VECTOR_DOMAIN, false)
            .into(),
    );
    object.insert(
        "statusVectorSha256".to_owned(),
        bootstrap_epoch_test_vector(
            prior,
            &["EnrollmentStatusRecord"],
            STATUS_VECTOR_DOMAIN,
            false,
        )
        .into(),
    );
    object.insert(
        "eadVectorSha256".to_owned(),
        bootstrap_epoch_test_vector(prior, &EAD_FRAME_ORDER, EAD_VECTOR_DOMAIN, false).into(),
    );
    object.insert(
        "volumeHeadVectorSha256".to_owned(),
        bootstrap_epoch_test_vector(
            prior,
            &["VolumeEnrollmentHead"],
            VOLUME_HEAD_VECTOR_DOMAIN,
            false,
        )
        .into(),
    );
    object.insert(
        "bootstrapFrameVectorSha256".to_owned(),
        bootstrap_epoch_test_vector(
            prior,
            &[
                "CampaignManifestMember",
                "PreMarkerAuthorityBundle",
                "RosterRecord",
                "EnrollmentStatusRecord",
                "TokenRequestObservation",
                "CredentiallessAttestation",
                "ExecutorEpochAdmission",
                "PreLeaseEvidence",
                "CredentialLeaseIssued",
                "CredentialLeaseConsumed",
                "CredentialReceiveReleased",
                "SecretFreeDeliveryReceipt",
                "PostReleaseEvidence",
                "EadDurableDecision",
                "ExecutorAdmissionProof",
                "CampaignAdmitted",
                "PostAppendAcceptanceCarrier",
                "VolumeEnrollmentHead",
                "RuntimeObservation",
                "PreLockSessionHello",
                "HostBootstrapBranchWitness",
            ],
            BOOTSTRAP_FRAME_VECTOR_DOMAIN,
            true,
        )
        .into(),
    );
    let manifest_vector = bootstrap_epoch_test_manifest_vector(prior, &manifest);
    manifest.as_object_mut().expect("manifest object").insert(
        "manifestMemberVectorSha256".to_owned(),
        manifest_vector.into(),
    );
    mutate(manifest.as_object_mut().expect("manifest object"));

    let payload_bytes = canonical_value(&manifest).into_bytes();
    let wrapper_object = wrapper.as_object_mut().expect("wrapper object");
    wrapper_object.insert(
        "payloadBase64".to_owned(),
        BASE64.encode(&payload_bytes).into(),
    );
    wrapper_object.insert(
        "decodedLength".to_owned(),
        u64::try_from(payload_bytes.len())
            .expect("test manifest bytes fit u64")
            .into(),
    );
    wrapper_object.insert(
        "payloadSha256".to_owned(),
        bootstrap_epoch_test_hash(&payload_bytes).into(),
    );
    canonical_value(&wrapper).into_bytes()
}

fn bootstrap_epoch_prior_frames() -> Vec<Vec<u8>> {
    let manifest_members = [
        "manifest-campaign",
        "manifest-release",
        "manifest-runtime",
        "manifest-source",
        "manifest-checkout",
        "manifest-artifact",
        "manifest-scenario",
        "manifest-workload",
        "manifest-host",
        "manifest-network-input",
        "manifest-allowlist",
        "manifest-forbidden",
        "manifest-artifact",
        "manifest-source",
        "manifest-host",
    ];
    let mut frames: Vec<Vec<u8>> = manifest_members
        .into_iter()
        .map(bootstrap_epoch_fixture)
        .collect();
    frames.push(bootstrap_epoch_fixture("pre-marker"));
    frames.push(bootstrap_epoch_fixture("roster"));
    frames.extend((0..6).map(|_| bootstrap_epoch_fixture("status")));
    for fixture in [
        "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "t11", "t12",
    ] {
        frames.push(bootstrap_epoch_fixture(fixture));
        if matches!(fixture, "t2" | "t9" | "t12") {
            frames.push(bootstrap_epoch_fixture("post-append"));
        }
    }
    frames.push(bootstrap_epoch_fixture("volume"));
    frames.extend((0..2).map(|_| bootstrap_epoch_fixture("runtime")));
    frames.push(bootstrap_epoch_fixture("hello"));
    frames.push(bootstrap_epoch_fixture("branch"));
    frames
}

fn bootstrap_epoch_with_prior(
    prior: Vec<Vec<u8>>,
    mutate: impl FnOnce(&mut Map<String, Value>),
) -> Vec<Vec<u8>> {
    let terminal = bootstrap_epoch_terminal_frame(&prior, mutate);
    prior.into_iter().chain([terminal]).collect()
}

fn bootstrap_epoch_valid_frames() -> Vec<Vec<u8>> {
    bootstrap_epoch_with_prior(bootstrap_epoch_prior_frames(), |_| {})
}

fn bootstrap_epoch_remove_first(prior: &mut Vec<Vec<u8>>, frame_kind: &str) {
    let index = prior
        .iter()
        .position(|bytes| bootstrap_epoch_test_frame_kind(bytes) == frame_kind)
        .expect("frame kind to remove");
    prior.remove(index);
}

fn bootstrap_epoch_insert_before(
    prior: &mut Vec<Vec<u8>>,
    before_kind: &str,
    fixture: &str,
    count: usize,
) {
    let index = prior
        .iter()
        .position(|bytes| bootstrap_epoch_test_frame_kind(bytes) == before_kind)
        .expect("following frame kind");
    prior.splice(
        index..index,
        (0..count).map(|_| bootstrap_epoch_fixture(fixture)),
    );
}

fn assert_bootstrap_epoch_rejection(frames: &[Vec<u8>], expected: BootstrapEpochRejectionCode) {
    assert_eq!(
        bootstrap_epoch_accumulator_verdict(frames),
        BootstrapEpochAccumulatorVerdict::Rejected(expected)
    );
}

fn manifest_member_test_fixture_name(kind: ManifestMemberKind) -> &'static str {
    match kind {
        ManifestMemberKind::CampaignProvenanceAdmission => "manifest-campaign",
        ManifestMemberKind::ReleaseManifest => "manifest-release",
        ManifestMemberKind::RuntimeImagePolicy => "manifest-runtime",
        ManifestMemberKind::SourceLock => "manifest-source",
        ManifestMemberKind::CheckoutRecordSet => "manifest-checkout",
        ManifestMemberKind::ArtifactManifest => "manifest-artifact",
        ManifestMemberKind::ScenarioCatalog => "manifest-scenario",
        ManifestMemberKind::WorkloadCatalog => "manifest-workload",
        ManifestMemberKind::HostWitnessManifest => "manifest-host",
        ManifestMemberKind::NetworkCompilerInput => "manifest-network-input",
        _ => panic!("manifest kind has no fully verified JSON fixture"),
    }
}

fn manifest_member_test_wrapper_with_payload(
    fixture_name: &str,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut wrapper = bootstrap_epoch_test_wrapper(&bootstrap_epoch_fixture(fixture_name));
    wrapper["payloadBase64"] = Value::String(BASE64.encode(payload_bytes));
    wrapper["decodedLength"] = Value::from(payload_bytes.len());
    wrapper["payloadSha256"] = Value::String(digest(payload_bytes));
    canonical(&wrapper)
}

fn manifest_member_test_checkout_value() -> Value {
    let reviewed: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../chaos/reviewed-source-pins.json"
    )))
    .expect("reviewed source pins fixture");
    let checkouts = reviewed["repositories"]
        .as_array()
        .expect("reviewed repositories")
        .iter()
        .enumerate()
        .map(|(index, pin)| {
            let mut row = json!({
                "sourceRepository": pin["repository"],
                "expectedGitSha": pin["headSha"],
                "observedGitSha": pin["headSha"],
                "originUrl": pin["repository"],
                "headTreeSha": pin["headSha"],
                "detachedHead": true,
                "cleanTrackedAndUntracked": true,
                "recursiveSubmodulesClean": true,
                "checkoutPath": format!("checkout-{index}"),
            });
            if let Some(tag) = pin.get("tag") {
                row["declaredTag"] = tag.clone();
                row["observedTagCommitSha"] = pin["headSha"].clone();
            }
            row
        })
        .collect::<Vec<_>>();
    json!({
        "schemaVersion": "chaos.checkout-record/v1",
        "checkouts": checkouts,
    })
}

#[test]
fn checkout_origin_alias_typescript_parity() {
    let vectors: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/chaos/support/checkout-origin-alias-cases.json"
    )))
    .expect("shared checkout-origin vectors");
    let aliases: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../chaos/source-fetch-aliases.json"
    )))
    .expect("tracked fetch alias table");
    let pin = json!({ "repository": vectors["repository"], "headSha": vectors["headSha"] });
    for case in vectors["cases"].as_array().expect("shared cases") {
        let row = json!({
            "sourceRepository": case.get("sourceRepository").unwrap_or(&vectors["repository"]),
            "originUrl": case["originUrl"],
            "observedGitSha": case.get("observedGitSha").unwrap_or(&vectors["headSha"]),
        });
        assert_eq!(
            checkout_origin_matches_pin(&pin, &row, case.get("aliases").unwrap_or(&aliases)),
            case["accepted"]
                .as_bool()
                .expect("explicit expected decision"),
            "{}",
            case["name"]
        );
    }
}

fn broca_checkout_row(value: &mut Value) -> &mut Value {
    value["checkouts"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|row| row["sourceRepository"] == "https://github.com/cortexkit/broca")
        .unwrap()
}

fn checkout_with_broca_alias() -> Value {
    let mut value = manifest_member_test_checkout_value();
    broca_checkout_row(&mut value)["originUrl"] =
        json!("https://github.com/cortexkit/broca-private");
    value
}

#[test]
fn checkout_origin_alias_consumer_accepts_reviewed_sha() {
    assert_checkout_record_reviewed_vector(&checkout_with_broca_alias()).unwrap();
}

#[test]
fn checkout_origin_alias_consumer_refuses_unlisted_origin() {
    let mut value = checkout_with_broca_alias();
    broca_checkout_row(&mut value)["originUrl"] =
        json!("https://github.com/cortexkit/unlisted");
    assert!(assert_checkout_record_reviewed_vector(&value).is_err());
}

#[test]
fn checkout_origin_alias_consumer_refuses_different_sha() {
    let mut value = checkout_with_broca_alias();
    broca_checkout_row(&mut value)["observedGitSha"] =
        json!("ffffffffffffffffffffffffffffffffffffffff");
    assert!(assert_checkout_record_reviewed_vector(&value).is_err());
}

#[test]
fn checkout_origin_alias_consumer_refuses_different_source_repository() {
    let mut value = checkout_with_broca_alias();
    broca_checkout_row(&mut value)["sourceRepository"] =
        json!("https://github.com/cortexkit/broca-private");
    assert!(assert_checkout_record_reviewed_vector(&value).is_err());
}

fn manifest_member_test_frame(spec: ManifestMemberSpec) -> AccumulatedBootstrapFrame {
    let fixture_name = manifest_member_test_fixture_name(spec.kind);
    let frame_bytes = if spec.kind == ManifestMemberKind::CheckoutRecordSet {
        let payload_bytes = canonical(&manifest_member_test_checkout_value());
        manifest_member_test_wrapper_with_payload(fixture_name, &payload_bytes)
    } else {
        bootstrap_epoch_fixture(fixture_name)
    };
    parse_accumulated_bootstrap_frame(&frame_bytes).expect("valid manifest-member frame")
}

fn manifest_member_test_frames() -> Vec<AccumulatedBootstrapFrame> {
    let mut frames = VERIFIED_JSON_MANIFEST_MEMBER_SPECS
        .iter()
        .copied()
        .map(manifest_member_test_frame)
        .collect::<Vec<_>>();
    frames.extend(MANIFEST_MEMBER_DEFERRALS.map(|deferral| {
        let (registration_id, schema_id, encoding) = match deferral.kind {
            ManifestMemberKind::ReviewedBrocaProvenance => (
                "manifest-member.reviewed-broca-provenance",
                "chaos.reviewed-dependency-provenance/v1",
                "CanonicalYaml",
            ),
            ManifestMemberKind::CapabilityManifest => (
                "manifest-member.capability-manifest",
                "chaos.capability-manifest/v1",
                "ExactSourceYaml",
            ),
            ManifestMemberKind::SelectedValues => (
                "manifest-member.selected-values",
                "SelectedValuesExactYaml/v2",
                "ExactSourceYaml",
            ),
            ManifestMemberKind::NetworkAllowlist => (
                "manifest-member.network-allowlist",
                "chaos.network-allowlist/v1",
                "ExactSourceJson",
            ),
            ManifestMemberKind::NetworkForbidden => (
                "manifest-member.network-forbidden",
                "chaos.network-forbidden/v1",
                "ExactSourceJson",
            ),
            _ => unreachable!("the five deferral rows are closed"),
        };
        let payload_bytes =
            format!("byte-pinned deferred {}", deferral.blocking_surface).into_bytes();
        AccumulatedBootstrapFrame {
            frame_kind: "CampaignManifestMember".to_owned(),
            registration_id: registration_id.to_owned(),
            schema_id: schema_id.to_owned(),
            encoding: encoding.to_owned(),
            frame_bytes: Vec::new(),
            payload_sha256: digest(&payload_bytes),
            payload_bytes,
            payload: Value::Null,
        }
    }));
    frames
}

fn manifest_member_test_marker() -> VerifiedLocalActiveCampaignMarker {
    let bytes = active_campaign_marker_test_bytes("manifest-member-campaign");
    active_campaign_marker_test_local(&bytes)
}

fn manifest_member_test_scope() -> VerifiedManifestAuthorityScope {
    VerifiedManifestAuthorityScope(ManifestAuthorityScope {
        scenario_id: "C01".to_owned(),
        universe: 1,
    })
}

fn manifest_member_test_replace_payload(
    frame: &mut AccumulatedBootstrapFrame,
    payload_bytes: Vec<u8>,
    payload: Value,
) {
    frame.payload_sha256 = digest(&payload_bytes);
    frame.payload_bytes = payload_bytes;
    frame.payload = payload;
}

fn manifest_member_test_rejection<T>(
    result: Result<T, ManifestMemberRejection>,
) -> ManifestMemberRejection {
    match result {
        Ok(_) => panic!("manifest-member vector must reject"),
        Err(rejection) => rejection,
    }
}

fn manifest_member_test_code(
    result: Result<VerifiedJsonManifestMembers, ManifestMemberRejection>,
) -> ManifestMemberRejectionCode {
    manifest_member_test_rejection(result).code
}

#[test]
fn manifest_member_partition_is_exhaustive_and_disjoint() {
    let all = BTreeSet::from([
        ManifestMemberKind::ActiveCampaignMarker,
        ManifestMemberKind::CampaignProvenanceAdmission,
        ManifestMemberKind::ReleaseManifest,
        ManifestMemberKind::RuntimeImagePolicy,
        ManifestMemberKind::SourceLock,
        ManifestMemberKind::CheckoutRecordSet,
        ManifestMemberKind::ReviewedBrocaProvenance,
        ManifestMemberKind::ArtifactManifest,
        ManifestMemberKind::CapabilityManifest,
        ManifestMemberKind::ScenarioCatalog,
        ManifestMemberKind::WorkloadCatalog,
        ManifestMemberKind::HostWitnessManifest,
        ManifestMemberKind::SelectedValues,
        ManifestMemberKind::NetworkCompilerInput,
        ManifestMemberKind::NetworkAllowlist,
        ManifestMemberKind::NetworkForbidden,
    ]);
    let mut verified = VERIFIED_JSON_MANIFEST_MEMBER_SPECS
        .iter()
        .map(|spec| spec.kind)
        .collect::<BTreeSet<_>>();
    verified.insert(ManifestMemberKind::ActiveCampaignMarker);
    let deferred = MANIFEST_MEMBER_DEFERRALS
        .iter()
        .map(|entry| {
            assert!(!entry.blocking_surface.is_empty());
            entry.kind
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(verified.len(), 11, "verified partition denominator");
    assert_eq!(deferred.len(), 5, "deferred partition denominator");
    assert!(verified.is_disjoint(&deferred));
    assert_eq!(
        verified.union(&deferred).copied().collect::<BTreeSet<_>>(),
        all
    );
}

#[test]
fn manifest_member_verifier_returns_fifteen_byte_pinned_members_and_sixteen_digests() {
    let expected_marker_digest = manifest_member_test_marker().active_marker_digest;
    let verified = verify_json_manifest_members(
        &manifest_member_test_frames(),
        manifest_member_test_marker(),
        manifest_member_test_scope(),
    )
    .expect("fully verified JSON manifest partition");
    assert_eq!(
        verified.local_marker.active_marker_digest,
        expected_marker_digest
    );
    assert_eq!(verified.transmitted.len(), 15);
    assert_eq!(verified.manifest_member_digests.len(), 16);
    for (member, spec) in verified
        .transmitted
        .iter()
        .take(VERIFIED_JSON_MANIFEST_MEMBER_COUNT)
        .zip(VERIFIED_JSON_MANIFEST_MEMBER_SPECS)
    {
        assert_eq!(member.kind, spec.kind);
        assert!(!member.exact_bytes.bytes.is_empty());
        assert_eq!(
            member.sha256.0,
            <[u8; 32]>::from(Sha256Hasher::digest(&member.exact_bytes.bytes))
        );
    }
    for (member, deferral) in verified
        .transmitted
        .iter()
        .skip(VERIFIED_JSON_MANIFEST_MEMBER_COUNT)
        .zip(MANIFEST_MEMBER_DEFERRALS)
    {
        assert_eq!(member.kind, deferral.kind);
        assert!(matches!(
            member.exact_bytes.verified_projection,
            ManifestMemberAuthorityProjection::SemanticallyDeferred(row)
                if row.kind == deferral.kind && row.blocking_surface == deferral.blocking_surface
        ));
    }
}

#[test]
fn manifest_member_schema_rejections_are_isolated_across_ten_semantic_arms() {
    let frames = manifest_member_test_frames();
    assert_eq!(frames.len(), 15);
    for (index, spec) in VERIFIED_JSON_MANIFEST_MEMBER_SPECS
        .iter()
        .copied()
        .enumerate()
    {
        let mut invalid = frames[index].payload.clone();
        invalid
            .as_object_mut()
            .expect("manifest fixture object")
            .insert("unexpectedManifestField".to_owned(), Value::Bool(true));
        let bytes = canonical(&invalid);
        let mut frame = manifest_member_test_frame(spec);
        manifest_member_test_replace_payload(&mut frame, bytes, invalid);
        let rejection =
            manifest_member_test_rejection(verify_one_json_manifest_member(&frame, spec));
        assert_eq!(
            rejection.code,
            ManifestMemberRejectionCode::SchemaValidationFailure
        );
        assert_eq!(rejection.member_kind, Some(spec.kind));

        let survivors = frames[..VERIFIED_JSON_MANIFEST_MEMBER_COUNT]
            .iter()
            .enumerate()
            .filter(|(other, frame)| {
                *other != index
                    && verify_one_json_manifest_member(
                        frame,
                        VERIFIED_JSON_MANIFEST_MEMBER_SPECS[*other],
                    )
                    .is_ok()
            })
            .count();
        assert_eq!(survivors, VERIFIED_JSON_MANIFEST_MEMBER_COUNT - 1);
    }
}

#[test]
fn manifest_member_required_kind_rejections_are_isolated_per_arm() {
    for (index, spec) in VERIFIED_JSON_MANIFEST_MEMBER_SPECS
        .iter()
        .copied()
        .enumerate()
    {
        let mut frames = manifest_member_test_frames();
        frames.remove(index);
        let rejection = manifest_member_test_rejection(verify_json_manifest_members(
            &frames,
            manifest_member_test_marker(),
            manifest_member_test_scope(),
        ));
        assert_eq!(
            rejection.code,
            ManifestMemberRejectionCode::RequiredMemberKindAbsent
        );
        assert_eq!(rejection.member_kind, Some(spec.kind));
        assert_eq!(
            frames
                .iter()
                .filter(|frame| {
                    manifest_member_spec(
                        ManifestMemberKind::from_registration(&frame.registration_id)
                            .expect("closed test registration"),
                    )
                    .is_some_and(|other_spec| {
                        verify_one_json_manifest_member(frame, other_spec).is_ok()
                    })
                })
                .count(),
            VERIFIED_JSON_MANIFEST_MEMBER_COUNT - 1,
        );
    }
}

#[test]
fn manifest_member_digest_and_cap_rejections_cover_every_verified_arm() {
    for spec in VERIFIED_JSON_MANIFEST_MEMBER_SPECS {
        let mut digest_mismatch = manifest_member_test_frame(spec);
        digest_mismatch.payload_sha256 = ZERO_SHA256.to_owned();
        assert_eq!(
            manifest_member_test_rejection(verify_one_json_manifest_member(
                &digest_mismatch,
                spec,
            ))
            .code,
            ManifestMemberRejectionCode::PayloadDigestMismatch,
        );

        let mut oversized = manifest_member_test_frame(spec);
        let bytes = vec![b' '; spec.inclusive_cap + 1];
        manifest_member_test_replace_payload(&mut oversized, bytes, Value::Null);
        assert_eq!(
            manifest_member_test_rejection(verify_one_json_manifest_member(&oversized, spec))
                .code,
            ManifestMemberRejectionCode::CapExceeded,
        );
    }
}

#[test]
fn manifest_member_set_rejects_duplicates_unknown_kinds_and_a_local_only_frame() {
    let mut duplicate = manifest_member_test_frames();
    duplicate.push(manifest_member_test_frame(
        VERIFIED_JSON_MANIFEST_MEMBER_SPECS[0],
    ));
    assert_eq!(
        manifest_member_test_code(verify_json_manifest_members(
            &duplicate,
            manifest_member_test_marker(),
            manifest_member_test_scope(),
        )),
        ManifestMemberRejectionCode::DuplicateMemberKind,
    );

    let mut unknown = manifest_member_test_frames();
    let mut unknown_frame = manifest_member_test_frame(VERIFIED_JSON_MANIFEST_MEMBER_SPECS[0]);
    unknown_frame.registration_id = "manifest-member.not-closed".to_owned();
    unknown.push(unknown_frame);
    assert_eq!(
        manifest_member_test_code(verify_json_manifest_members(
            &unknown,
            manifest_member_test_marker(),
            manifest_member_test_scope(),
        )),
        ManifestMemberRejectionCode::MemberKindNotClosed,
    );

    let mut local = manifest_member_test_frames();
    let mut local_frame = manifest_member_test_frame(VERIFIED_JSON_MANIFEST_MEMBER_SPECS[0]);
    local_frame.registration_id = "manifest-member.active-campaign-marker".to_owned();
    local_frame.schema_id = "chaos.active-campaign-marker/v1".to_owned();
    local.push(local_frame);
    assert_eq!(
        manifest_member_test_code(verify_json_manifest_members(
            &local,
            manifest_member_test_marker(),
            manifest_member_test_scope(),
        )),
        ManifestMemberRejectionCode::LocalOnlyFramePresent,
    );
}

#[test]
fn manifest_member_strict_json_names_utf8_duplicate_and_lone_surrogate_rejections() {
    let spec = VERIFIED_JSON_MANIFEST_MEMBER_SPECS[1];
    for (bytes, expected) in [
        (vec![0xff], ManifestMemberRejectionCode::InvalidJson),
        (
            br#"{"schemaVersion":"chaos.release-manifest/v1","schemaVersion":"chaos.release-manifest/v1"}"#.to_vec(),
            ManifestMemberRejectionCode::DuplicateJsonKey,
        ),
        (
            br#"{"value":"\ud800"}"#.to_vec(),
            ManifestMemberRejectionCode::LoneSurrogate,
        ),
    ] {
        let mut frame = manifest_member_test_frame(spec);
        manifest_member_test_replace_payload(&mut frame, bytes, Value::Null);
        assert_eq!(
            manifest_member_test_rejection(verify_one_json_manifest_member(&frame, spec)).code,
            expected,
        );
    }
}

#[test]
fn manifest_member_host_witness_requires_exact_rfc8785_bytes() {
    let spec = VERIFIED_JSON_MANIFEST_MEMBER_SPECS
        .iter()
        .copied()
        .find(|spec| spec.kind == ManifestMemberKind::HostWitnessManifest)
        .expect("host witness spec");
    let mut frame = manifest_member_test_frame(spec);
    let bytes = serde_json::to_vec_pretty(&frame.payload).expect("pretty host manifest");
    let value = frame.payload.clone();
    manifest_member_test_replace_payload(&mut frame, bytes, value);
    assert_eq!(
        manifest_member_test_rejection(verify_one_json_manifest_member(&frame, spec)).code,
        ManifestMemberRejectionCode::CanonicalJsonMismatch,
    );
}

#[test]
fn manifest_member_checkout_fixture_without_the_reviewed_vector_now_reddens() {
    let spec = VERIFIED_JSON_MANIFEST_MEMBER_SPECS
        .iter()
        .copied()
        .find(|spec| spec.kind == ManifestMemberKind::CheckoutRecordSet)
        .expect("checkout spec");
    let frame =
        parse_accumulated_bootstrap_frame(&bootstrap_epoch_fixture("manifest-checkout"))
            .expect("structurally accepted checkout fixture");
    assert_eq!(
        manifest_member_test_rejection(verify_one_json_manifest_member(&frame, spec)).code,
        ManifestMemberRejectionCode::SemanticValidationFailure,
    );
}

#[test]
fn manifest_member_frame_binding_is_fixed_per_arm() {
    for spec in VERIFIED_JSON_MANIFEST_MEMBER_SPECS {
        let mut frame = manifest_member_test_frame(spec);
        frame.encoding = "CallerSelectedEncoding".to_owned();
        assert_eq!(
            manifest_member_test_rejection(verify_one_json_manifest_member(&frame, spec)).code,
            ManifestMemberRejectionCode::FrameBindingMismatch,
        );
    }
}

#[test]
fn every_manifest_member_rejection_code_has_a_production_emitter() {
    let declared = BTreeSet::from([
        ManifestMemberRejectionCode::MemberKindNotClosed,
        ManifestMemberRejectionCode::FrameBindingMismatch,
        ManifestMemberRejectionCode::InvalidJson,
        ManifestMemberRejectionCode::DuplicateJsonKey,
        ManifestMemberRejectionCode::LoneSurrogate,
        ManifestMemberRejectionCode::SchemaValidationFailure,
        ManifestMemberRejectionCode::PayloadDigestMismatch,
        ManifestMemberRejectionCode::CapExceeded,
        ManifestMemberRejectionCode::CanonicalJsonMismatch,
        ManifestMemberRejectionCode::SemanticValidationFailure,
        ManifestMemberRejectionCode::DuplicateMemberKind,
        ManifestMemberRejectionCode::RequiredMemberKindAbsent,
        ManifestMemberRejectionCode::LocalOnlyFramePresent,
    ]);
    assert_eq!(declared.len(), 13);

    let source = audited_authority_source!("fn verify_json_manifest_members("; "../manifest_members.rs", "manifest.rs");
    for code in declared {
        assert!(
            source
                .matches(&format!("ManifestMemberRejectionCode::{code:?}"))
                .count()
                >= 2,
            "{code:?} must occur in its declaration audit and a production emitter",
        );
    }
}

struct TrustRosterTestKeys {
    old_campaign_ca: SigningKey,
    old_admission_signer: SigningKey,
    new_campaign_ca: SigningKey,
    new_admission_signer: SigningKey,
    marker_ceremony: SigningKey,
    controller: SigningKey,
    new_controller: SigningKey,
}

impl TrustRosterTestKeys {
    fn fixed() -> Self {
        Self {
            // Genesis roots are the keys the test marker names.
            old_campaign_ca: active_campaign_marker_test_campaign_ca(),
            old_admission_signer: active_campaign_marker_test_admission_signer(),
            new_campaign_ca: SigningKey::from_bytes(&[33; 32]),
            new_admission_signer: SigningKey::from_bytes(&[34; 32]),
            marker_ceremony: SigningKey::from_bytes(&[35; 32]),
            controller: SigningKey::from_bytes(&[36; 32]),
            new_controller: SigningKey::from_bytes(&[37; 32]),
        }
    }
}

fn provisioning_anchor_test_spki(signing_key: &SigningKey) -> Vec<u8> {
    let mut spki = SPKI_PREFIX.to_vec();
    spki.extend_from_slice(signing_key.verifying_key().as_bytes());
    spki
}

fn provisioning_anchor_test_ledger_binding(
    kind: &str,
    ledger_id: &str,
    path: &str,
    device: &str,
) -> Value {
    let file_identity = json!({
        "device": device,
        "inode": "11",
        "nodeType": "Regular",
        "uid": 0,
        "gid": 0,
        "mode": "0600",
        "nlink": 1
    });
    json!({
        "kind": kind,
        "ledgerId": ledger_id,
        "path": BASE64.encode(path.as_bytes()),
        "fileIdentitySha256": domain_digest(
            "cortexkit-chaos-host-promotion-ledger-file-identity-digest/v2",
            &file_identity,
        )
        .expect("test ledger identity digest"),
        "fileIdentity": file_identity
    })
}

fn refresh_provisioning_anchor_test_digests(anchor: &mut Value) {
    let key = anchor["provisionerKey"].clone();
    anchor["provisionerKeyDigest"] = Value::String(
        domain_digest(PROVISIONER_KEY_DIGEST_DOMAIN, &key).expect("test key digest"),
    );
    let preimage =
        provisioning_anchor_without_field(anchor, "hostPromotionProvisioningAnchorSha256")
            .expect("test anchor object");
    anchor["hostPromotionProvisioningAnchorSha256"] = Value::String(
        domain_digest(PROVISIONING_ANCHOR_DIGEST_DOMAIN, &preimage)
            .expect("test anchor digest"),
    );
}
