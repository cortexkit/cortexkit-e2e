use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use chaos_wire::parse_signed_envelope;
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdverseFixtureSet {
    default_trusted_keyring: BTreeMap<String, String>,
    cases: Vec<AdverseFixture>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdverseFixture {
    name: String,
    error_contains: String,
    trusted_keyring: Option<BTreeMap<String, String>>,
    envelope: Value,
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/chaos-wire")
        .join(name)
}

fn trusted_keyring() -> BTreeMap<String, String> {
    let bytes = fs::read(fixture("trusted-keyring.valid.json")).expect("read trusted keyring");
    serde_json::from_slice(&bytes).expect("parse trusted keyring")
}

#[test]
fn verifies_signature_over_exact_payload_bytes_from_shared_golden_fixture() {
    let bytes = fs::read(fixture("signed-envelope.valid.json")).expect("read valid fixture");
    let validated = parse_signed_envelope(&bytes, &trusted_keyring()).expect("validate envelope");
    assert_eq!(
        validated.payload_bytes,
        br#"{"action":"freeze","actionId":"action-001"}"#
    );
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
        let error = parse_signed_envelope(&encoded, keyring)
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
