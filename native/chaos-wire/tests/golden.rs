use std::fs;
use std::path::PathBuf;

use chaos_wire::{SignerRole, TrustedKeyring, ValidatedPayload, parse_signed_envelope};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdverseFixtureSet {
    default_trusted_keyring: TrustedKeyring,
    default_expected_signer_role: SignerRole,
    cases: Vec<AdverseFixture>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdverseFixture {
    name: String,
    error_contains: String,
    trusted_keyring: Option<TrustedKeyring>,
    expected_signer_role: Option<SignerRole>,
    envelope: Value,
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/chaos-wire")
        .join(name)
}

fn trusted_keyring() -> TrustedKeyring {
    let bytes = fs::read(fixture("trusted-keyring.valid.json")).expect("read trusted keyring");
    serde_json::from_slice(&bytes).expect("parse trusted keyring")
}

#[test]
fn verifies_and_dispatches_exact_payload_bytes_from_shared_golden_fixture() {
    let bytes = fs::read(fixture("signed-envelope.valid.json")).expect("read valid fixture");
    let validated = parse_signed_envelope(&bytes, &trusted_keyring(), SignerRole::Controller)
        .expect("validate envelope");
    match validated.payload {
        ValidatedPayload::ActionIdentity(payload) => {
            assert_eq!(payload.schema_version, "chaos.action-identity/v1");
            assert_eq!(payload.action_id, "action-001");
            assert_eq!(payload.target, "broca-module");
        }
        payload => panic!("expected action identity payload, got {payload:?}"),
    }
}

#[test]
fn rejects_every_shared_adverse_fixture() {
    let bytes = fs::read(fixture("signed-envelope.adverse.json")).expect("read adverse fixtures");
    let fixture_set: AdverseFixtureSet =
        serde_json::from_slice(&bytes).expect("parse adverse fixtures");
    assert!(!fixture_set.cases.is_empty());
    for fixture in fixture_set.cases {
        let encoded = serde_json::to_vec(&fixture.envelope).expect("encode adverse envelope");
        let keyring = fixture
            .trusted_keyring
            .as_ref()
            .unwrap_or(&fixture_set.default_trusted_keyring);
        let expected_role = fixture
            .expected_signer_role
            .unwrap_or(fixture_set.default_expected_signer_role);
        let error = parse_signed_envelope(&encoded, keyring, expected_role)
            .expect_err(&format!("{} should fail", fixture.name))
            .to_string();
        assert!(
            error.contains(&fixture.error_contains),
            "{}: expected {error:?} to contain {:?}",
            fixture.name,
            fixture.error_contains
        );
    }
}
