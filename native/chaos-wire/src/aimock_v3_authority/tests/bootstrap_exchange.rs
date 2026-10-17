
struct ScriptedBootstrapEntropy {
    calls: Vec<Result<Vec<u8>, sidecar_bootstrap_exchange::EntropyCallFailure>>,
    index: usize,
}

impl sidecar_bootstrap_exchange::BootstrapEntropySource for ScriptedBootstrapEntropy {
    fn fill_once(
        &mut self,
        destination: &mut [u8; 32],
    ) -> Result<usize, sidecar_bootstrap_exchange::EntropyCallFailure> {
        let result = self.calls[self.index].clone();
        self.index += 1;
        let bytes = result?;
        let copied = bytes.len().min(destination.len());
        destination[..copied].copy_from_slice(&bytes[..copied]);
        Ok(bytes.len())
    }
}

struct ScriptedBootstrapClock {
    values: Vec<Result<u64, ()>>,
    index: usize,
}

impl sidecar_bootstrap_exchange::BootstrapBoottimeClock for ScriptedBootstrapClock {
    fn now_boottime_ns(&mut self) -> Result<u64, ()> {
        let value = self.values[self.index];
        self.index += 1;
        value
    }
}

struct FixtureSidecarObservationSource {
    observation: Value,
}

impl sidecar_bootstrap_exchange::SidecarLocalObservationSource for FixtureSidecarObservationSource {
    fn observe(
        &mut self,
    ) -> Result<sidecar_bootstrap_exchange::SidecarLocalObservationInputs, ()> {
        Ok(sidecar_bootstrap_exchange::SidecarLocalObservationInputs {
            socket_parent_descriptor: self.observation["socketParentDescriptor"].clone(),
            socket_node_descriptor: self.observation["socketNodeDescriptor"].clone(),
            peer_uid: self.observation["peerUid"].as_u64().expect("peer uid") as u32,
            peer_gid: self.observation["peerGid"].as_u64().expect("peer gid") as u32,
            process: self.observation["process"].clone(),
        })
    }
}

fn bootstrap_exchange_entropy(
    calls: Vec<Result<Vec<u8>, sidecar_bootstrap_exchange::EntropyCallFailure>>,
) -> ScriptedBootstrapEntropy {
    ScriptedBootstrapEntropy { calls, index: 0 }
}

fn bootstrap_exchange_clock(values: Vec<Result<u64, ()>>) -> ScriptedBootstrapClock {
    ScriptedBootstrapClock { values, index: 0 }
}

fn bootstrap_exchange_observation_source() -> FixtureSidecarObservationSource {
    FixtureSidecarObservationSource {
        observation: serde_json::from_str(include_str!(
            "../../../../../fixtures/chaos-wire/bootstrap-v2-schema/sidecar-local-observation.v2.valid.json"
        ))
        .expect("sidecar observation fixture"),
    }
}

fn bootstrap_exchange_emit_from_replay_start(
    marker: &VerifiedLocalActiveCampaignMarker,
    replay_start: &SessionAnchorReplayStart,
    entropy: &mut dyn sidecar_bootstrap_exchange::BootstrapEntropySource,
    clock: &mut dyn sidecar_bootstrap_exchange::BootstrapBoottimeClock,
) -> Result<
    sidecar_bootstrap_exchange::VerifiedSidecarBootstrapChallenge,
    sidecar_bootstrap_exchange::SidecarBootstrapExchangeRejection,
> {
    sidecar_bootstrap_exchange::emit_sidecar_bootstrap_challenge(
        marker,
        replay_start,
        &mut bootstrap_exchange_observation_source(),
        entropy,
        clock,
    )
}

fn bootstrap_exchange_emit(
    marker: &VerifiedLocalActiveCampaignMarker,
    entropy: &mut dyn sidecar_bootstrap_exchange::BootstrapEntropySource,
    clock: &mut dyn sidecar_bootstrap_exchange::BootstrapBoottimeClock,
) -> Result<
    sidecar_bootstrap_exchange::VerifiedSidecarBootstrapChallenge,
    sidecar_bootstrap_exchange::SidecarBootstrapExchangeRejection,
> {
    let replay_start = SessionAnchorReplayStart::Genesis(ExplicitSessionGenesisWitness {
        campaign_id: sidecar_session_anchor_campaign_id(marker),
        store_identity: SidecarSessionAnchorStoreIdentity {
            device: 0,
            inode: 0,
        },
    });
    bootstrap_exchange_emit_from_replay_start(marker, &replay_start, entropy, clock)
}

#[test]
fn bootstrap_exchange_emits_exact_length_prefixed_v2_challenge_from_two_entropy_calls() {
    let marker = active_campaign_marker_test_local(&active_campaign_marker_test_bytes(
        "bootstrap-exchange-positive",
    ));
    let mut entropy = bootstrap_exchange_entropy(vec![Ok(vec![0x21; 32]), Ok(vec![0x31; 32])]);
    let mut clock = bootstrap_exchange_clock(vec![Ok(7_000_000_000)]);
    let challenge = bootstrap_exchange_emit(&marker, &mut entropy, &mut clock)
        .expect("emit sidecar challenge");
    assert_eq!(entropy.index, 2, "entropy operations remain independent");
    let framed = challenge.framed_bytes();
    assert_eq!(
        u64::from_be_bytes(framed[..8].try_into().expect("length prefix")) as usize,
        challenge.payload_bytes().len(),
    );
    assert_eq!(&framed[8..], challenge.payload_bytes());
    let value = sidecar_bootstrap_exchange::verify_challenge_frame_for_protocol(
        challenge.payload_bytes(),
        sidecar_bootstrap_exchange::SidecarBootstrapProtocol::V2,
    )
    .expect("exact v2 challenge verifies");
    assert_eq!(value["connectionAttemptId"], Value::String("21".repeat(32)));
    assert_eq!(
        value["challengeBase64"],
        Value::String(BASE64.encode([0x31; 32]))
    );
    assert_eq!(
        value["expiresAtBoottime"],
        Value::String("12000000000".to_owned())
    );
    assert!(value["sidecarLocalObservation"].is_object());
    assert_eq!(value["sessionCheckpoint"], Value::Null);
}

#[test]
fn bootstrap_exchange_genesis_session_checkpoint_is_explicit_null_on_wire() {
    let marker = active_campaign_marker_test_local(&active_campaign_marker_test_bytes(
        "bootstrap-exchange-genesis-checkpoint",
    ));
    let mut entropy = bootstrap_exchange_entropy(vec![Ok(vec![0x41; 32]), Ok(vec![0x51; 32])]);
    let mut clock = bootstrap_exchange_clock(vec![Ok(7_000_000_000)]);
    let challenge = bootstrap_exchange_emit(&marker, &mut entropy, &mut clock)
        .expect("explicit genesis emits a schema-valid challenge");
    let value: Value =
        serde_json::from_slice(challenge.payload_bytes()).expect("decode genesis challenge");

    assert!(
        value
            .as_object()
            .expect("challenge object")
            .contains_key("sessionCheckpoint")
    );
    assert_eq!(value["sessionCheckpoint"], Value::Null);
}

#[test]
fn bootstrap_exchange_retained_session_checkpoint_is_full_countersigned_record_on_wire() {
    let (_temporary, _root, _guard, store, _default_key) =
        session_anchor_fixture("bootstrap-exchange-retained-checkpoint");
    let signing_key = verified_sidecar_signing_key_for_test(
        "bootstrap-exchange-retained-checkpoint",
        81,
        &[],
        &[],
    );
    let acknowledgement = retain_first_session_anchor(
        &store,
        &signing_key,
        "bootstrap-exchange-retained-checkpoint",
    );
    let expected: Value = serde_json::from_slice(&acknowledgement.retained.exact_bytes)
        .expect("retained checkpoint bytes");
    let replay_start = SessionAnchorReplayStart::Retained(acknowledgement.retained);
    let marker = session_anchor_marker("bootstrap-exchange-retained-checkpoint");
    let mut entropy = bootstrap_exchange_entropy(vec![Ok(vec![0x61; 32]), Ok(vec![0x71; 32])]);
    let mut clock = bootstrap_exchange_clock(vec![Ok(7_000_000_000)]);
    let challenge = bootstrap_exchange_emit_from_replay_start(
        &marker,
        &replay_start,
        &mut entropy,
        &mut clock,
    )
    .expect("retained checkpoint emits a schema-valid challenge");
    let value: Value =
        serde_json::from_slice(challenge.payload_bytes()).expect("decode retained challenge");

    assert_eq!(value["sessionCheckpoint"], expected);
    assert_eq!(
        value["sessionCheckpoint"]["schemaVersion"],
        "chaos.aimock-sidecar-session-checkpoint/v2"
    );
    assert_eq!(value["sessionCheckpoint"]["signerRole"], "Sidecar");
    assert_eq!(value["sessionCheckpoint"]["signatureAlgorithm"], "Ed25519");
    assert!(value["sessionCheckpoint"]["sidecarCountersignatureBase64"].is_string());
    assert_ne!(value["sessionCheckpoint"], Value::Null);
}

fn bootstrap_exchange_assert_entropy_rejection(
    calls: Vec<Result<Vec<u8>, sidecar_bootstrap_exchange::EntropyCallFailure>>,
    expected: sidecar_bootstrap_exchange::SidecarBootstrapExchangeRejectionCode,
) {
    let marker = active_campaign_marker_test_local(&active_campaign_marker_test_bytes(
        "bootstrap-exchange-entropy",
    ));
    let mut entropy = bootstrap_exchange_entropy(calls);
    let mut clock = bootstrap_exchange_clock(vec![Ok(1)]);
    assert_eq!(
        bootstrap_exchange_emit(&marker, &mut entropy, &mut clock)
            .expect_err("entropy fault must reject")
            .code,
        expected,
    );
}

#[test]
fn bootstrap_exchange_rejects_short_interrupted_errored_and_all_zero_entropy() {
    use sidecar_bootstrap_exchange::{
        EntropyCallFailure, SidecarBootstrapExchangeRejectionCode as Code,
    };
    let cases = [
        (vec![Ok(vec![1; 31])], Code::EntropyShort),
        (
            vec![Err(EntropyCallFailure::Interrupted)],
            Code::EntropyInterrupted,
        ),
        (vec![Err(EntropyCallFailure::Failed)], Code::EntropyFailed),
        (vec![Ok(vec![0; 32])], Code::EntropyAllZero),
        (vec![Ok(vec![1; 32]), Ok(vec![2; 31])], Code::EntropyShort),
        (
            vec![Ok(vec![1; 32]), Err(EntropyCallFailure::Interrupted)],
            Code::EntropyInterrupted,
        ),
        (
            vec![Ok(vec![1; 32]), Err(EntropyCallFailure::Failed)],
            Code::EntropyFailed,
        ),
        (vec![Ok(vec![1; 32]), Ok(vec![0; 32])], Code::EntropyAllZero),
    ];
    assert_eq!(cases.len(), 8, "both entropy-call positions are covered");
    for (calls, expected) in cases {
        bootstrap_exchange_assert_entropy_rejection(calls, expected);
    }
}

#[test]
fn bootstrap_exchange_cap_boundaries_and_v1_rejection_are_exact() {
    use sidecar_bootstrap_exchange::{
        SidecarBootstrapExchangeRejectionCode as Code, SidecarBootstrapProtocol as Protocol,
    };
    assert!(
        sidecar_bootstrap_exchange::enforce_challenge_payload_cap(4096, Protocol::V1).is_ok()
    );
    assert_eq!(
        sidecar_bootstrap_exchange::enforce_challenge_payload_cap(4097, Protocol::V1)
            .expect_err("v1 plus-one")
            .code,
        Code::OutboundChallengeLimitExceeded,
    );
    assert!(
        sidecar_bootstrap_exchange::enforce_challenge_payload_cap(32768, Protocol::V2).is_ok()
    );
    assert!(sidecar_bootstrap_exchange::enforce_observation_cap(16384).is_ok());
    assert_eq!(
        sidecar_bootstrap_exchange::enforce_observation_cap(16385)
            .expect_err("observation plus-one")
            .code,
        Code::ObservationLimitExceeded,
    );
    assert!(sidecar_bootstrap_exchange::enforce_generated_challenge_cap(24576).is_ok());
    assert_eq!(
        sidecar_bootstrap_exchange::enforce_generated_challenge_cap(24577)
            .expect_err("generated plus-one")
            .code,
        Code::GeneratedChallengeLimitExceeded,
    );
    assert_eq!(
        sidecar_bootstrap_exchange::enforce_challenge_payload_cap(32769, Protocol::V2)
            .expect_err("v2 plus-one")
            .code,
        Code::OutboundChallengeLimitExceeded,
    );
    let marker = active_campaign_marker_test_local(&active_campaign_marker_test_bytes(
        "bootstrap-exchange-v1",
    ));
    let mut entropy = bootstrap_exchange_entropy(vec![Ok(vec![1; 32]), Ok(vec![2; 32])]);
    let mut clock = bootstrap_exchange_clock(vec![Ok(1)]);
    let challenge =
        bootstrap_exchange_emit(&marker, &mut entropy, &mut clock).expect("emit v2 challenge");
    assert_eq!(
        sidecar_bootstrap_exchange::verify_challenge_frame_for_protocol(
            challenge.payload_bytes(),
            Protocol::V1,
        )
        .expect_err("v1 must not consume v2")
        .code,
        Code::V1ProtocolRejected,
    );
}

#[test]
fn bootstrap_exchange_rejects_challenge_missing_required_session_checkpoint() {
    use sidecar_bootstrap_exchange::{
        SidecarBootstrapExchangeRejectionCode as Code, SidecarBootstrapProtocol as Protocol,
    };
    let marker = active_campaign_marker_test_local(&active_campaign_marker_test_bytes(
        "bootstrap-exchange-missing-checkpoint",
    ));
    let mut entropy = bootstrap_exchange_entropy(vec![Ok(vec![1; 32]), Ok(vec![2; 32])]);
    let mut clock = bootstrap_exchange_clock(vec![Ok(1)]);
    let challenge =
        bootstrap_exchange_emit(&marker, &mut entropy, &mut clock).expect("emit v2 challenge");
    let mut value: Value =
        serde_json::from_slice(challenge.payload_bytes()).expect("challenge");
    value
        .as_object_mut()
        .expect("challenge object")
        .remove("sessionCheckpoint");

    assert_eq!(
        sidecar_bootstrap_exchange::verify_challenge_frame_for_protocol(
            &canonical(&value),
            Protocol::V2,
        )
        .expect_err("missing session checkpoint must remain a schema rejection")
        .code,
        Code::InvalidChallengeFrame,
    );
}

#[test]
fn bootstrap_exchange_rejects_digest_only_and_digest_disagreeing_observations() {
    use sidecar_bootstrap_exchange::{
        SidecarBootstrapExchangeRejectionCode as Code, SidecarBootstrapProtocol as Protocol,
    };
    let marker = active_campaign_marker_test_local(&active_campaign_marker_test_bytes(
        "bootstrap-exchange-observation",
    ));
    let mut entropy = bootstrap_exchange_entropy(vec![Ok(vec![1; 32]), Ok(vec![2; 32])]);
    let mut clock = bootstrap_exchange_clock(vec![Ok(1)]);
    let challenge =
        bootstrap_exchange_emit(&marker, &mut entropy, &mut clock).expect("emit v2 challenge");
    let mut value: Value =
        serde_json::from_slice(challenge.payload_bytes()).expect("challenge");
    value["sidecarLocalObservationSha256"] = Value::String("f1".repeat(32));
    assert_eq!(
        sidecar_bootstrap_exchange::verify_challenge_frame_for_protocol(
            &canonical(&value),
            Protocol::V2,
        )
        .expect_err("outer digest drift")
        .code,
        Code::ResponseObservationMismatch,
    );
    value
        .as_object_mut()
        .expect("challenge object")
        .remove("sidecarLocalObservation");
    assert_eq!(
        sidecar_bootstrap_exchange::verify_challenge_frame_for_protocol(
            &canonical(&value),
            Protocol::V2,
        )
        .expect_err("digest-only observation")
        .code,
        Code::InvalidChallengeFrame,
    );
}

#[test]
fn bootstrap_exchange_response_cap_constants_keep_their_derived_boundaries() {
    use crate::aimock_v3::{
        MAX_BOOTSTRAP_ACCEPTANCE_RESPONSE_BYTES, MAX_BOOTSTRAP_REFUSAL_RESPONSE_BYTES,
    };
    use sidecar_bootstrap_exchange::SidecarBootstrapExchangeRejectionCode as Code;

    assert_eq!(MAX_BOOTSTRAP_ACCEPTANCE_RESPONSE_BYTES, 128 * 1024);
    assert_eq!(MAX_BOOTSTRAP_REFUSAL_RESPONSE_BYTES, 512 * 1024);
    const {
        assert!(
            MAX_BOOTSTRAP_ACCEPTANCE_RESPONSE_BYTES
                > 2 * sidecar_bootstrap_exchange::MAX_SIDECAR_OBSERVATION_BYTES
        );
        assert!(MAX_BOOTSTRAP_REFUSAL_RESPONSE_BYTES > MAX_BOOTSTRAP_ACCEPTANCE_RESPONSE_BYTES);
    }

    let accepted = json!({ "schemaVersion": "chaos.bootstrap-challenge-acceptance-recipe/v2" });
    let accepted_boundary = vec![0; MAX_BOOTSTRAP_ACCEPTANCE_RESPONSE_BYTES];
    assert!(
        sidecar_bootstrap_exchange::enforce_response_cap(&accepted_boundary, &accepted).is_ok()
    );
    let accepted_plus_one = vec![0; MAX_BOOTSTRAP_ACCEPTANCE_RESPONSE_BYTES + 1];
    assert_eq!(
        sidecar_bootstrap_exchange::enforce_response_cap(&accepted_plus_one, &accepted)
            .expect_err("acceptance plus-one")
            .code,
        Code::AcceptanceResponseLimitExceeded,
    );

    let refused = json!({ "schemaVersion": "chaos.bootstrap-challenge-refusal-recipe/v2" });
    let refusal_boundary = vec![0; MAX_BOOTSTRAP_REFUSAL_RESPONSE_BYTES];
    assert!(
        sidecar_bootstrap_exchange::enforce_response_cap(&refusal_boundary, &refused).is_ok()
    );
    let refusal_plus_one = vec![0; MAX_BOOTSTRAP_REFUSAL_RESPONSE_BYTES + 1];
    assert_eq!(
        sidecar_bootstrap_exchange::enforce_response_cap(&refusal_plus_one, &refused)
            .expect_err("refusal plus-one")
            .code,
        Code::RefusalResponseLimitExceeded,
    );
}

#[test]
fn sidecar_bootstrap_exchange_rejection_code_emitter_audit_is_complete() {
    use sidecar_bootstrap_exchange::SidecarBootstrapExchangeRejectionCode as Code;
    const ALL_CODES: [Code; 25] = [
        Code::EntropyShort,
        Code::EntropyInterrupted,
        Code::EntropyFailed,
        Code::EntropyAllZero,
        Code::ClockUnavailable,
        Code::ObservationUnavailable,
        Code::ObservationLimitExceeded,
        Code::ObservationSchemaViolation,
        Code::GeneratedChallengeLimitExceeded,
        Code::OutboundChallengeLimitExceeded,
        Code::V1ProtocolRejected,
        Code::InvalidChallengeFrame,
        Code::ChallengeExpired,
        Code::AcceptanceResponseLimitExceeded,
        Code::RefusalResponseLimitExceeded,
        Code::ResponseChallengeMismatch,
        Code::ResponseObservationMismatch,
        Code::ResponseTimeMismatch,
        Code::RunnerLedgerRejected,
        Code::AdmissionStreamRejected,
        Code::CarrierShapeRejected,
        Code::CarrierResolutionRejected,
        Code::CarrierNotLatest,
        Code::PostAppendCarrierRejected,
        Code::AcceptanceArtifactsRejected,
    ];
    let production_source = include_str!("../sidecar_bootstrap_exchange.rs");
    let declaration = production_source
        .split_once("pub(super) enum SidecarBootstrapExchangeRejectionCode {")
        .and_then(|(_, remainder)| remainder.split_once("}\n\n#[derive(Debug)]"))
        .expect("exchange rejection declaration boundary")
        .0;
    let declared = declaration
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| line.trim_end_matches(','))
        .collect::<BTreeSet<_>>();
    assert_eq!(declared.len(), ALL_CODES.len());
    for code in ALL_CODES {
        let name = format!("{code:?}");
        assert!(declared.contains(name.as_str()), "audit omits {code:?}");
        assert!(
            production_source
                .contains(&format!("SidecarBootstrapExchangeRejectionCode::{code:?}")),
            "declared exchange rejection {code:?} has no production emitter",
        );
    }
}

#[test]
fn bootstrap_exchange_rejects_expired_response() {
    let fixture = acceptance_artifacts_test_acceptance_fixture("bootstrap-exchange-expired");
    let challenge_value =
        acceptance_test_observation(&fixture.recipe, "sidecarLocalObservation");
    let challenge_bytes = canonical(&challenge_value);
    let challenge =
        sidecar_bootstrap_exchange::VerifiedSidecarBootstrapChallenge::from_test_parts(
            sidecar_bootstrap_exchange::SidecarBootstrapChallengeTestParts {
                connection_attempt_id: fixture.recipe["connectionAttemptId"]
                    .as_str()
                    .expect("connection attempt")
                    .to_owned(),
                active_marker_digest: fixture.marker.active_marker_digest.clone(),
                observation_bytes: challenge_bytes,
                observation_digest: fixture.recipe["sidecarLocalObservationSha256"]
                    .as_str()
                    .expect("observation digest")
                    .to_owned(),
                challenge_base64: fixture.recipe["challengeBase64"]
                    .as_str()
                    .expect("challenge base64")
                    .to_owned(),
                challenge_sha256: fixture.recipe["challengeSha256"]
                    .as_str()
                    .expect("challenge digest")
                    .to_owned(),
                issued_at_boottime: 10,
                expires_at_boottime: 20,
            },
        );
    let mut clock = bootstrap_exchange_clock(vec![Ok(20)]);
    let result = challenge.verify_response_and_project(
        &canonical(&fixture.recipe),
        &fixture.replay,
        &fixture.marker,
        &mut clock,
    );
    assert_eq!(
        result
            .err()
            .expect("challenge expires at the exclusive boundary")
            .code,
        sidecar_bootstrap_exchange::SidecarBootstrapExchangeRejectionCode::ChallengeExpired,
    );
}

#[test]
fn bootstrap_exchange_rejects_response_with_other_sidecar_observation() {
    let mut fixture =
        acceptance_artifacts_test_acceptance_fixture("bootstrap-exchange-observation-return");
    let emitted_observation =
        acceptance_test_observation(&fixture.recipe, "sidecarLocalObservation");
    let emitted_bytes = canonical(&emitted_observation);
    let emitted_digest = fixture.recipe["sidecarLocalObservationSha256"]
        .as_str()
        .expect("emitted digest")
        .to_owned();
    let mut returned_observation = emitted_observation;
    returned_observation["observedAtBoottime"] = Value::String("11".to_owned());
    acceptance_test_refresh_observation_digest(
        &mut returned_observation,
        "sidecarLocalObservationSha256",
        "cortexkit-chaos-aimock-sidecar-local-observation-digest/v2",
    );
    acceptance_test_reinstall_sidecar(&mut fixture, &returned_observation);
    acceptance_test_refresh_recipe(
        &mut fixture.recipe,
        &fixture.runner_signing_key,
        &fixture.host_signing_key,
    );
    let challenge =
        sidecar_bootstrap_exchange::VerifiedSidecarBootstrapChallenge::from_test_parts(
            sidecar_bootstrap_exchange::SidecarBootstrapChallengeTestParts {
                connection_attempt_id: fixture.recipe["connectionAttemptId"]
                    .as_str()
                    .expect("connection attempt")
                    .to_owned(),
                active_marker_digest: fixture.marker.active_marker_digest.clone(),
                observation_bytes: emitted_bytes,
                observation_digest: emitted_digest,
                challenge_base64: fixture.recipe["challengeBase64"]
                    .as_str()
                    .expect("challenge base64")
                    .to_owned(),
                challenge_sha256: fixture.recipe["challengeSha256"]
                    .as_str()
                    .expect("challenge digest")
                    .to_owned(),
                issued_at_boottime: 10,
                expires_at_boottime: 20,
            },
        );
    let mut clock = bootstrap_exchange_clock(vec![Ok(12)]);
    let result = challenge.verify_response_and_project(
        &canonical(&fixture.recipe),
        &fixture.replay,
        &fixture.marker,
        &mut clock,
    );
    assert_eq!(
        result.err().expect("runner cannot replace sidecar observation").code,
        sidecar_bootstrap_exchange::SidecarBootstrapExchangeRejectionCode::ResponseObservationMismatch,
    );
}

#[test]
fn bootstrap_exchange_session_acceptance_post_append_carrier_mismatch_fails_before_projection()
{
    let expected = b"{\"accepted\":true}\n";
    let mut carrier = json!({
        "schemaVersion": "chaos.canonical-bytes/v2",
        "schemaId": "chaos.runner-durable-record/v2",
        "encoding": "CanonicalJson",
        "bytesBase64": BASE64.encode(expected),
        "byteLength": expected.len(),
        "sha256": digest(expected),
    });
    let wrong = b"{\"accepted\":false}\n";
    carrier["bytesBase64"] = Value::String(BASE64.encode(wrong));
    carrier["byteLength"] = Value::from(wrong.len());
    carrier["sha256"] = Value::String(digest(wrong));
    assert_eq!(
        sidecar_bootstrap_exchange::verify_post_append_carrier(
            &carrier,
            "chaos.runner-durable-record/v2",
            expected,
        )
        .expect_err("acceptance append evidence must match replay")
        .code,
        sidecar_bootstrap_exchange::SidecarBootstrapExchangeRejectionCode::PostAppendCarrierRejected,
    );
}

#[test]
fn bootstrap_exchange_session_refusal_post_append_carrier_mismatch_fails_before_terminal_result()
 {
    let expected = b"{\"refused\":true}\n";
    let mut carrier = json!({
        "schemaVersion": "chaos.canonical-bytes/v2",
        "schemaId": "chaos.runner-durable-record/v2",
        "encoding": "CanonicalJson",
        "bytesBase64": BASE64.encode(expected),
        "byteLength": expected.len(),
        "sha256": digest(expected),
    });
    let wrong = b"{\"refused\":false}\n";
    carrier["bytesBase64"] = Value::String(BASE64.encode(wrong));
    carrier["byteLength"] = Value::from(wrong.len());
    carrier["sha256"] = Value::String(digest(wrong));
    assert_eq!(
        sidecar_bootstrap_exchange::verify_post_append_carrier(
            &carrier,
            "chaos.runner-durable-record/v2",
            expected,
        )
        .expect_err("refusal append evidence must match before closure")
        .code,
        sidecar_bootstrap_exchange::SidecarBootstrapExchangeRejectionCode::PostAppendCarrierRejected,
    );
}

#[test]
fn bootstrap_exchange_verifies_full_accepted_carrier_and_projects_its_exact_bytes() {
    let base = acceptance_artifacts_test_acceptance_fixture("bootstrap-exchange-carrier-base");
    let mut recipe = base.recipe.clone();
    let ledger = acceptance_test_ledger_with_first_recipe(
        &mut recipe,
        &base.runner_signing_key,
        &base.host_signing_key,
    );
    let replay = verify_runner_ledger(
        &ledger.path,
        ledger.ledger_id,
        &ledger.records,
        &ledger.observed_head,
    )
    .expect("complete post-append replay");
    let carrier_ref = acceptance_test_first_carrier(&ledger.records[0]);
    let observation = acceptance_test_observation(&recipe, "sidecarLocalObservation");
    let challenge =
        sidecar_bootstrap_exchange::VerifiedSidecarBootstrapChallenge::from_test_parts(
            sidecar_bootstrap_exchange::SidecarBootstrapChallengeTestParts {
                connection_attempt_id: recipe["connectionAttemptId"]
                    .as_str()
                    .expect("connection attempt")
                    .to_owned(),
                active_marker_digest: base.marker.active_marker_digest.clone(),
                observation_bytes: canonical(&observation),
                observation_digest: recipe["sidecarLocalObservationSha256"]
                    .as_str()
                    .expect("observation digest")
                    .to_owned(),
                challenge_base64: recipe["challengeBase64"]
                    .as_str()
                    .expect("challenge base64")
                    .to_owned(),
                challenge_sha256: recipe["challengeSha256"]
                    .as_str()
                    .expect("challenge digest")
                    .to_owned(),
                issued_at_boottime: 10,
                expires_at_boottime: 20,
            },
        );
    let post_append_carrier = acceptance_test_post_append_carrier(&recipe);
    let mut clock = bootstrap_exchange_clock(vec![Ok(12)]);
    let projection = sidecar_bootstrap_exchange::verify_response_carrier(
        challenge,
        &carrier_ref,
        &post_append_carrier,
        &replay,
        &base.marker,
        &mut clock,
    )
    .expect("full accepted carrier verifies")
    .expect("acceptance projects an epoch");
    assert_eq!(projection.carrier_bytes, canonical(&ledger.records[0]));
}

#[test]
fn bootstrap_exchange_verifies_terminal_refusal_without_projecting_an_epoch() {
    let (mut fixture, _) = acceptance_artifacts_test_refusal_fixture();
    let refusal_record = acceptance_test_append_recipe(&mut fixture._ledger, &fixture.recipe);
    let replay = verify_runner_ledger(
        &fixture._ledger.path,
        fixture._ledger.ledger_id,
        &fixture._ledger.records,
        &fixture._ledger.observed_head,
    )
    .expect("complete refusal replay");
    let carrier_ref = acceptance_test_first_carrier(&refusal_record);
    let observation = acceptance_test_observation(&fixture.recipe, "sidecarLocalObservation");
    let challenge =
        sidecar_bootstrap_exchange::VerifiedSidecarBootstrapChallenge::from_test_parts(
            sidecar_bootstrap_exchange::SidecarBootstrapChallengeTestParts {
                connection_attempt_id: fixture.recipe["connectionAttemptId"]
                    .as_str()
                    .expect("connection attempt")
                    .to_owned(),
                active_marker_digest: fixture.marker.active_marker_digest.clone(),
                observation_bytes: canonical(&observation),
                observation_digest: fixture.recipe["sidecarLocalObservationSha256"]
                    .as_str()
                    .expect("observation digest")
                    .to_owned(),
                challenge_base64: fixture.recipe["challengeBase64"]
                    .as_str()
                    .expect("challenge base64")
                    .to_owned(),
                challenge_sha256: fixture.recipe["challengeSha256"]
                    .as_str()
                    .expect("challenge digest")
                    .to_owned(),
                issued_at_boottime: 10,
                expires_at_boottime: 5_000_000_010,
            },
        );
    let post_append_carrier = acceptance_test_post_append_carrier(&fixture.recipe);
    let mut clock = bootstrap_exchange_clock(vec![Ok(31)]);
    let projection = sidecar_bootstrap_exchange::verify_response_carrier(
        challenge,
        &carrier_ref,
        &post_append_carrier,
        &replay,
        &fixture.marker,
        &mut clock,
    )
    .expect("full refusal carrier verifies");
    assert!(projection.is_none(), "a refusal cannot start an epoch");
}

#[test]
fn sidecar_authority_refusal_first_verifies_terminal_carrier_before_epoch_manifest() {
    let (mut fixture, _) = acceptance_artifacts_test_refusal_fixture();
    let refusal_record = acceptance_test_append_recipe(&mut fixture._ledger, &fixture.recipe);
    let response_carrier = acceptance_test_first_carrier(&refusal_record);
    let response_post_append_carrier = acceptance_test_post_append_carrier(&fixture.recipe);
    let admission_path = fixture
        ._ledger
        .path
        .parent()
        .expect("session ledger parent")
        .join(ADMISSION_AUTHORITY_LEDGER_FILE);
    File::create(&admission_path).expect("create colocated admission stream");
    std::fs::set_permissions(&admission_path, Permissions::from_mode(0o600))
        .expect("set admission stream mode");
    let admission_file = File::open(&admission_path).expect("open admission stream");
    let admission_identity = AdmissionAuthorityMetadata::from_file(&admission_file)
        .expect("admission identity")
        .stable_identity
        .as_value();
    let admission_file_id = domain_digest(
        ADMISSION_AUTHORITY_FILE_IDENTITY_DIGEST_DOMAIN,
        &admission_identity,
    )
    .expect("admission file ID");
    let admission_observed_head = admission_authority_genesis_head(&admission_file_id);
    let admission_records = [];
    let observation = acceptance_test_observation(&fixture.recipe, "sidecarLocalObservation");
    let challenge =
        sidecar_bootstrap_exchange::VerifiedSidecarBootstrapChallenge::from_test_parts(
            sidecar_bootstrap_exchange::SidecarBootstrapChallengeTestParts {
                connection_attempt_id: fixture.recipe["connectionAttemptId"]
                    .as_str()
                    .expect("connection attempt")
                    .to_owned(),
                active_marker_digest: fixture.marker.active_marker_digest.clone(),
                observation_bytes: canonical(&observation),
                observation_digest: fixture.recipe["sidecarLocalObservationSha256"]
                    .as_str()
                    .expect("observation digest")
                    .to_owned(),
                challenge_base64: fixture.recipe["challengeBase64"]
                    .as_str()
                    .expect("challenge base64")
                    .to_owned(),
                challenge_sha256: fixture.recipe["challengeSha256"]
                    .as_str()
                    .expect("challenge digest")
                    .to_owned(),
                issued_at_boottime: 10,
                expires_at_boottime: 5_000_000_010,
            },
        );
    let runner_evidence = sidecar_bootstrap_exchange::RunnerBootstrapPublicEvidence {
        session_records: &fixture._ledger.records,
        session_observed_head: &fixture._ledger.observed_head,
        admission_records: &admission_records,
        admission_observed_head: &admission_observed_head,
        response_carrier: &response_carrier,
        response_post_append_carrier: &response_post_append_carrier,
    };
    let signing_key =
        verified_sidecar_signing_key_for_test("refusal-first-order", 91, &[], &[]);
    let clock = TestClock {
        boot: "refusal-first-order".to_owned(),
        now: 1,
    };
    let mut boottime = bootstrap_exchange_clock(vec![Ok(31)]);
    let result = sidecar_authority::verify_sidecar_bootstrap_authority(
        provisioning_anchor_test_local(0x51),
        provisioning_anchor_test_local(0x51),
        fixture.marker,
        signing_key,
        &[],
        challenge,
        &fixture._ledger.path,
        runner_evidence,
        &clock,
        &mut boottime,
    );
    match result {
        Err(sidecar_authority::SidecarAuthorityRejection::AcceptedEpochMissing) => {}
        Err(error) => panic!(
            "verified refusal must reach its terminal result before success-path manifest handling: {error:?}"
        ),
        Ok(_) => panic!("a refusal cannot mint accepted authority anchors"),
    }
}

struct AcceptanceArtifactsTestFixture {
    recipe: Value,
    runner_signing_key: SigningKey,
    host_signing_key: SigningKey,
    marker: VerifiedLocalActiveCampaignMarker,
    replay: VerifiedRunnerLedgerReplay,
    _ledger: RunnerLedgerTestFixture,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AcceptanceArtifactsTestVerdict {
    Accepted,
    Rejected(verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode),
}
