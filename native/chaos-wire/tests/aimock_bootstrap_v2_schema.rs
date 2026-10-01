//! Canonicalization parity tests for `canonicalize_bootstrap_v2_for_parity` and the
//! deterministic error framework (Rust mirror of the TypeScript test). Expectations
//! are the F0 language-neutral canonicalization corpus (an independent deliverable
//! derived from the normative appendices), not values produced by the
//! implementation under test. The multi-candidate selection cases state the expected
//! winning code from the appendix ordinals directly.

use std::collections::HashMap;
use std::fs;

use base64::Engine;
use chaos_wire::aimock_bootstrap_v2::{
    BootstrapV2ArtifactResultForParity, BootstrapV2CanonicalizationResultForParity,
    BootstrapV2CapResultForParity, BootstrapV2ParityErrorCode, BootstrapV2SourceFormatForParity,
    canonicalize_bootstrap_v2_for_parity, enforce_bootstrap_v2_cap_for_parity,
    parse_bootstrap_v2_artifact_for_parity,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn corpus_value() -> Value {
    let path = format!(
        "{}/../../fixtures/chaos-wire/bootstrap-v2-canonicalization/corpus.v1.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = fs::read_to_string(path).expect("corpus readable");
    serde_json::from_str(&text).expect("corpus parses")
}

fn blob_map(corpus: &Value) -> HashMap<String, Vec<u8>> {
    let mut map = HashMap::new();
    for blob in corpus
        .get("blobs")
        .and_then(Value::as_array)
        .expect("blobs array")
    {
        let id = blob
            .get("blobId")
            .and_then(Value::as_str)
            .expect("blobId")
            .to_string();
        let base64_bytes = blob
            .get("bytesBase64")
            .and_then(Value::as_str)
            .expect("bytesBase64");
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(base64_bytes)
            .expect("blob base64 decodes");
        map.insert(id, decoded);
    }
    map
}

fn format_from_str(value: &str) -> BootstrapV2SourceFormatForParity {
    match value {
        "CanonicalJson" => BootstrapV2SourceFormatForParity::CanonicalJson,
        "CanonicalYaml" => BootstrapV2SourceFormatForParity::CanonicalYaml,
        "ExactSourceJson" => BootstrapV2SourceFormatForParity::ExactSourceJson,
        "ExactSourceYaml" => BootstrapV2SourceFormatForParity::ExactSourceYaml,
        "OpaqueBinary" => BootstrapV2SourceFormatForParity::OpaqueBinary,
        other => panic!("unknown source format {other}"),
    }
}

fn is_json_or_opaque(format: BootstrapV2SourceFormatForParity) -> bool {
    matches!(
        format,
        BootstrapV2SourceFormatForParity::CanonicalJson
            | BootstrapV2SourceFormatForParity::ExactSourceJson
            | BootstrapV2SourceFormatForParity::OpaqueBinary
    )
}

#[test]
fn corpus_json_and_opaque_rows_match_byte_for_byte() {
    let corpus = corpus_value();
    let blobs = blob_map(&corpus);
    let rows = corpus
        .get("rows")
        .and_then(Value::as_array)
        .expect("rows array");
    let mut checked = 0usize;

    for row in rows {
        let case_id = row.get("caseId").and_then(Value::as_str).expect("caseId");
        let format = format_from_str(
            row.get("sourceFormat")
                .and_then(Value::as_str)
                .expect("sourceFormat"),
        );
        if !is_json_or_opaque(format) {
            continue;
        }
        let source_blob_id = row
            .get("sourceBlobId")
            .and_then(Value::as_str)
            .expect("sourceBlobId");
        let source = blobs
            .get(source_blob_id)
            .expect("source blob present")
            .clone();
        let expected = row.get("expected").expect("expected");
        let expected_tag = expected
            .get("tag")
            .and_then(Value::as_str)
            .expect("expected tag");

        let result = canonicalize_bootstrap_v2_for_parity(&source, format);

        if expected_tag == "Rejected" {
            let expected_error = expected.get("error").expect("expected error");
            let expected_code = expected_error
                .get("code")
                .and_then(Value::as_str)
                .expect("expected code");
            let expected_path = expected_error
                .get("path")
                .and_then(Value::as_str)
                .expect("expected path");
            match result {
                BootstrapV2CanonicalizationResultForParity::Rejected {
                    error,
                    semantic_authority,
                } => {
                    assert!(
                        !semantic_authority,
                        "{case_id}: semantic_authority must be false"
                    );
                    assert_eq!(error.code.as_str(), expected_code, "{case_id}: code");
                    assert_eq!(error.path, expected_path, "{case_id}: path");
                    // The corpus JSON rejections carry no observed/limit for these codes.
                    assert_eq!(error.observed, None, "{case_id}: observed");
                    assert_eq!(error.limit, None, "{case_id}: limit");
                }
                BootstrapV2CanonicalizationResultForParity::Canonicalized { .. } => {
                    panic!("{case_id}: expected Rejected, got Canonicalized");
                }
            }
        } else {
            // JsonData and OpaqueBinary both map to the parity Canonicalized arm.
            let canonical_blob_id = expected
                .get("canonicalBlobId")
                .and_then(Value::as_str)
                .expect("canonicalBlobId");
            let expected_sha = expected
                .get("canonicalSha256")
                .and_then(Value::as_str)
                .expect("canonicalSha256");
            let expected_bytes = blobs
                .get(canonical_blob_id)
                .expect("canonical blob present")
                .clone();
            match result {
                BootstrapV2CanonicalizationResultForParity::Canonicalized {
                    canonical_bytes,
                    canonical_sha256,
                    semantic_authority,
                } => {
                    assert!(
                        !semantic_authority,
                        "{case_id}: semantic_authority must be false"
                    );
                    assert_eq!(
                        canonical_sha256, expected_sha,
                        "{case_id}: canonical sha256"
                    );
                    assert_eq!(
                        canonical_bytes, expected_bytes,
                        "{case_id}: canonical bytes"
                    );
                }
                BootstrapV2CanonicalizationResultForParity::Rejected { error, .. } => {
                    panic!(
                        "{case_id}: expected Canonicalized, got Rejected {:?}",
                        error.code
                    );
                }
            }
        }
        checked += 1;
    }
    assert!(
        checked >= 13,
        "expected at least 13 JSON/Opaque corpus rows, got {checked}"
    );
}

#[test]
fn opaque_binary_retains_exact_bytes_even_for_invalid_utf8() {
    let corpus = corpus_value();
    let blobs = blob_map(&corpus);
    let rows = corpus
        .get("rows")
        .and_then(Value::as_array)
        .expect("rows array");
    let row = rows
        .iter()
        .find(|row| row.get("caseId").and_then(Value::as_str) == Some("opaque-invalid-utf8"))
        .expect("opaque-invalid-utf8 row");
    let source = blobs
        .get(
            row.get("sourceBlobId")
                .and_then(Value::as_str)
                .expect("sourceBlobId"),
        )
        .expect("source blob")
        .clone();
    match canonicalize_bootstrap_v2_for_parity(
        &source,
        BootstrapV2SourceFormatForParity::OpaqueBinary,
    ) {
        BootstrapV2CanonicalizationResultForParity::Canonicalized {
            canonical_bytes,
            semantic_authority,
            ..
        } => {
            assert!(!semantic_authority);
            assert_eq!(canonical_bytes, source, "OpaqueBinary retains exact bytes");
        }
        BootstrapV2CanonicalizationResultForParity::Rejected { .. } => {
            panic!("OpaqueBinary must succeed")
        }
    }
}

/// Assert a result is the deferred-format `Rejected` arm carrying
/// `SourceFormatNotImplemented` at `/sourceFormat`, with no observed/limit.
fn assert_source_format_not_implemented(
    result: BootstrapV2CanonicalizationResultForParity,
    context: &str,
) {
    match result {
        BootstrapV2CanonicalizationResultForParity::Rejected {
            error,
            semantic_authority,
        } => {
            assert!(
                !semantic_authority,
                "{context}: semantic_authority must be false"
            );
            assert_eq!(
                error.code,
                BootstrapV2ParityErrorCode::SourceFormatNotImplemented,
                "{context}: code"
            );
            assert_eq!(error.path, "/sourceFormat", "{context}: path");
            assert_eq!(error.observed, None, "{context}: observed");
            assert_eq!(error.limit, None, "{context}: limit");
        }
        BootstrapV2CanonicalizationResultForParity::Canonicalized { .. } => {
            panic!("{context}: deferred format must reject, not succeed");
        }
    }
}

#[test]
fn yaml_formats_fail_closed_with_source_format_not_implemented() {
    let corpus = corpus_value();
    let blobs = blob_map(&corpus);
    let rows = corpus
        .get("rows")
        .and_then(Value::as_array)
        .expect("rows array");
    let mut checked = 0usize;
    for row in rows {
        let format = format_from_str(
            row.get("sourceFormat")
                .and_then(Value::as_str)
                .expect("sourceFormat"),
        );
        if is_json_or_opaque(format) {
            continue;
        }
        let source = blobs
            .get(
                row.get("sourceBlobId")
                    .and_then(Value::as_str)
                    .expect("sourceBlobId"),
            )
            .expect("source blob")
            .clone();
        // The deferred-format rejection vector: a closed ABI arm naming an absence
        // in the implementation, not an input-defect code, and never a panic.
        let result = canonicalize_bootstrap_v2_for_parity(&source, format);
        assert_source_format_not_implemented(result, &format!("YAML corpus {format:?}"));
        checked += 1;
    }
    assert!(
        checked >= 2,
        "expected at least 2 YAML corpus rows, got {checked}"
    );
}

#[test]
fn well_formed_yaml_still_fails_closed_without_panic() {
    let yaml = b"a: 1\nb: 2\n";
    let canonical =
        canonicalize_bootstrap_v2_for_parity(yaml, BootstrapV2SourceFormatForParity::CanonicalYaml);
    assert_source_format_not_implemented(canonical, "CanonicalYaml");
    let exact = canonicalize_bootstrap_v2_for_parity(
        yaml,
        BootstrapV2SourceFormatForParity::ExactSourceYaml,
    );
    assert_source_format_not_implemented(exact, "ExactSourceYaml");
}

// JSON is a subset of YAML, so this input is valid under both grammars. If a YAML
// format ever reached the JSON path instead of the deferred-format rejection, it would
// canonicalize SUCCESSFULLY and return plausible bytes produced by the wrong grammar.
// That failure emits no error code at all, so neither a rejection-code assertion nor a
// does-not-panic assertion can observe it; only requiring the deferred-format rejection
// for an input JSON would accept catches it.
#[test]
fn json_compatible_yaml_is_rejected_rather_than_canonicalized_by_the_json_path() {
    let json_compatible_yaml = br#"{"a": 1}"#;
    let canonical = canonicalize_bootstrap_v2_for_parity(
        json_compatible_yaml,
        BootstrapV2SourceFormatForParity::CanonicalYaml,
    );
    assert_source_format_not_implemented(canonical, "CanonicalYaml");
    let exact = canonicalize_bootstrap_v2_for_parity(
        json_compatible_yaml,
        BootstrapV2SourceFormatForParity::ExactSourceYaml,
    );
    assert_source_format_not_implemented(exact, "ExactSourceYaml");

    // Control: the same bytes under a JSON format DO canonicalize, proving the input is
    // genuinely acceptable to the JSON path and the rejections above come from the format
    // arm rather than from the bytes being malformed.
    let control = canonicalize_bootstrap_v2_for_parity(
        json_compatible_yaml,
        BootstrapV2SourceFormatForParity::CanonicalJson,
    );
    assert!(
        matches!(
            control,
            BootstrapV2CanonicalizationResultForParity::Canonicalized { .. }
        ),
        "control input must canonicalize under a JSON format"
    );
}

// OpaqueBinary retains input bytes exactly; CanonicalJson re-emits them under RFC 8785.
// Those two paths produce IDENTICAL output for input that is already canonical JSON, so no
// assertion over such an input can tell which one ran. This vector therefore uses JSON
// whose canonical form differs from its source bytes — the only shape where exact retention
// and canonical emission disagree. The one OpaqueBinary corpus row is invalid UTF-8, so a
// mistaken fall-through to JSON currently fails on decoding instead, which catches the
// defect for a reason unrelated to what is being asserted.
#[test]
fn opaque_binary_retains_decodable_json_exactly_rather_than_canonicalizing_it() {
    let noncanonical_json = br#"{ "a" : 1 }"#;
    let retained = canonicalize_bootstrap_v2_for_parity(
        noncanonical_json,
        BootstrapV2SourceFormatForParity::OpaqueBinary,
    );
    match retained {
        BootstrapV2CanonicalizationResultForParity::Canonicalized {
            canonical_bytes, ..
        } => {
            assert_eq!(canonical_bytes.as_slice(), noncanonical_json.as_slice());
        }
        other => panic!("OpaqueBinary must retain exact bytes, got {other:?}"),
    }

    // Control: the same bytes under CanonicalJson are re-emitted canonically. Without this
    // the assertion above would also pass if OpaqueBinary had silently routed through JSON
    // and the input had happened to be canonical already.
    let canonicalized = canonicalize_bootstrap_v2_for_parity(
        noncanonical_json,
        BootstrapV2SourceFormatForParity::CanonicalJson,
    );
    match canonicalized {
        BootstrapV2CanonicalizationResultForParity::Canonicalized {
            canonical_bytes, ..
        } => {
            assert_eq!(canonical_bytes.as_slice(), br#"{"a":1}"#.as_slice());
        }
        other => panic!("CanonicalJson must canonicalize the control input, got {other:?}"),
    }
}

#[test]
fn canonicalize_is_total_over_the_closed_source_format_enum() {
    // Totality: every declared member of the closed five-member source-format enum
    // returns a Canonicalized or Rejected arm rather than panicking. This is the test
    // that catches a restored panicking deferred-format guard: reverting the YAML
    // arms to a panic makes the CanonicalYaml and ExactSourceYaml iterations fail.
    let all_formats = [
        BootstrapV2SourceFormatForParity::CanonicalJson,
        BootstrapV2SourceFormatForParity::CanonicalYaml,
        BootstrapV2SourceFormatForParity::ExactSourceJson,
        BootstrapV2SourceFormatForParity::ExactSourceYaml,
        BootstrapV2SourceFormatForParity::OpaqueBinary,
    ];
    let source = b"{\"a\":1}";
    for format in all_formats {
        let outcome =
            std::panic::catch_unwind(|| canonicalize_bootstrap_v2_for_parity(source, format));
        let result =
            outcome.unwrap_or_else(|_| panic!("{format:?} panicked; canonicalize must be total"));
        match result {
            BootstrapV2CanonicalizationResultForParity::Canonicalized {
                semantic_authority,
                ..
            }
            | BootstrapV2CanonicalizationResultForParity::Rejected {
                semantic_authority, ..
            } => {
                assert!(
                    !semantic_authority,
                    "{format:?}: semantic_authority must be false"
                );
            }
        }
    }
}

#[test]
fn standalone_raw_source_bound_limit_minus_one_limit_limit_plus_one() {
    let limit = 2_097_152usize;
    let within = vec![0u8; limit - 1];
    let at_limit = vec![0u8; limit];
    let over = vec![0u8; limit + 1];

    assert!(matches!(
        canonicalize_bootstrap_v2_for_parity(
            &within,
            BootstrapV2SourceFormatForParity::OpaqueBinary
        ),
        BootstrapV2CanonicalizationResultForParity::Canonicalized { .. }
    ));
    assert!(matches!(
        canonicalize_bootstrap_v2_for_parity(
            &at_limit,
            BootstrapV2SourceFormatForParity::OpaqueBinary
        ),
        BootstrapV2CanonicalizationResultForParity::Canonicalized { .. }
    ));

    match canonicalize_bootstrap_v2_for_parity(
        &over,
        BootstrapV2SourceFormatForParity::OpaqueBinary,
    ) {
        BootstrapV2CanonicalizationResultForParity::Rejected {
            error,
            semantic_authority,
        } => {
            assert!(!semantic_authority);
            // The canonicalize raw-bound vector: the standalone bound emits the
            // raw-frame safety code at the catalog path /frameBytes.
            assert_eq!(
                error.code,
                BootstrapV2ParityErrorCode::ArtifactRawFrameLimitExceeded
            );
            assert_eq!(error.path, "/frameBytes");
            assert_eq!(error.observed, Some((limit + 1) as u64));
            assert_eq!(error.limit, Some(limit as u64));
        }
        BootstrapV2CanonicalizationResultForParity::Canonicalized { .. } => {
            panic!("over-limit must reject")
        }
    }
}

#[test]
fn raw_bound_enforced_before_text_decoding_for_json_formats() {
    let limit = 2_097_152usize;
    let over = vec![0u8; limit + 1];
    match canonicalize_bootstrap_v2_for_parity(
        &over,
        BootstrapV2SourceFormatForParity::CanonicalJson,
    ) {
        BootstrapV2CanonicalizationResultForParity::Rejected { error, .. } => {
            assert_eq!(
                error.code,
                BootstrapV2ParityErrorCode::ArtifactRawFrameLimitExceeded
            );
            assert_eq!(error.path, "/frameBytes");
            assert_eq!(error.observed, Some((limit + 1) as u64));
            assert_eq!(error.limit, Some(limit as u64));
        }
        BootstrapV2CanonicalizationResultForParity::Canonicalized { .. } => {
            panic!("over-limit must reject")
        }
    }
}

// The multi-candidate minimum-selection cases. Ordinals are read from
// validation-errors.v1.json: all four EnvelopeLexical JSON codes share stageOrdinal
// 3, propertyOrdinal 0, logicalPathOrdinal 0, encodedInnerOrdinal 0 and differ only
// by validationOrdinal: JsonSyntaxInvalid=2, DuplicateJsonKey=3,
// JsonForbiddenLoneSurrogate=4, IntegerNotSafe=7. The minimum validationOrdinal wins
// regardless of source position.

fn rejected_code(source: &str) -> BootstrapV2ParityErrorCode {
    match canonicalize_bootstrap_v2_for_parity(
        source.as_bytes(),
        BootstrapV2SourceFormatForParity::CanonicalJson,
    ) {
        BootstrapV2CanonicalizationResultForParity::Rejected {
            error,
            semantic_authority,
        } => {
            assert!(!semantic_authority);
            error.code
        }
        BootstrapV2CanonicalizationResultForParity::Canonicalized { .. } => {
            panic!("expected rejection for {source}")
        }
    }
}

#[test]
fn duplicate_key_plus_unsafe_integer_selects_duplicate_json_key() {
    assert_eq!(
        rejected_code("{\"a\":1,\"a\":9007199254740992}"),
        BootstrapV2ParityErrorCode::DuplicateJsonKey,
        "DuplicateJsonKey (3) must beat IntegerNotSafe (7)"
    );
}

#[test]
fn selection_is_independent_of_source_order() {
    assert_eq!(
        rejected_code("{\"a\":9007199254740992,\"a\":1}"),
        BootstrapV2ParityErrorCode::DuplicateJsonKey,
        "selection must not depend on which violation appears first"
    );
}

#[test]
fn lone_surrogate_plus_unsafe_integer_selects_lone_surrogate() {
    assert_eq!(
        rejected_code("{\"a\":\"\\ud800\",\"b\":9007199254740992}"),
        BootstrapV2ParityErrorCode::JsonForbiddenLoneSurrogate,
        "JsonForbiddenLoneSurrogate (4) must beat IntegerNotSafe (7)"
    );
}

#[test]
fn syntax_plus_duplicate_selects_syntax() {
    assert_eq!(
        rejected_code("{\"a\":1,\"a\":}"),
        BootstrapV2ParityErrorCode::JsonSyntaxInvalid,
        "JsonSyntaxInvalid (2) must beat DuplicateJsonKey (3)"
    );
}

#[test]
fn deferred_yaml_dispatch_routes_resolve_then_reject_as_unavailable() {
    let routes = [
        ("SelectedValuesExactYaml/v2", "ExactSourceYaml"),
        ("chaos.capability-manifest/v1", "ExactSourceYaml"),
        ("chaos.reviewed-dependency-provenance/v1", "CanonicalYaml"),
    ];
    for (schema_id, encoding) in routes {
        let frame = format!(
            r#"{{"schemaVersion":"chaos.bootstrap-frame/v2","tag":"BootstrapFrame","frameKind":"CampaignManifestMember","schemaId":"{schema_id}","encoding":"{encoding}","payloadBase64":"e30=","decodedLength":2,"payloadSha256":"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"}}"#
        );
        match parse_bootstrap_v2_artifact_for_parity(frame.as_bytes()) {
            BootstrapV2ArtifactResultForParity::Rejected {
                error,
                semantic_authority,
            } => {
                assert!(!semantic_authority, "{schema_id}: authority marker");
                assert_eq!(
                    error.code,
                    BootstrapV2ParityErrorCode::SourceFormatNotImplemented,
                    "{schema_id}: code"
                );
                assert_eq!(error.path, "/sourceFormat", "{schema_id}: path");
                assert_eq!(error.observed, None, "{schema_id}: observed");
                assert_eq!(error.limit, None, "{schema_id}: limit");
            }
            BootstrapV2ArtifactResultForParity::Parsed { .. } => {
                panic!("{schema_id}: deferred route must not parse")
            }
        }
    }
}

fn parser_catalog_routes() -> Vec<(String, String, String)> {
    let path = format!(
        "{}/aimock-bootstrap-v2-schema-catalog.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let catalog: Value = serde_json::from_str(&fs::read_to_string(path).expect("catalog readable"))
        .expect("catalog parses");
    catalog
        .pointer("/catalogRegistrations/dispatchRoutes")
        .and_then(Value::as_array)
        .expect("dispatch routes")
        .iter()
        .filter_map(|route| {
            let encoding = route.get("encoding").and_then(Value::as_str)?;
            if encoding != "CanonicalJson" && encoding != "ExactSourceJson" {
                return None;
            }
            Some((
                route.get("frameKind").and_then(Value::as_str)?.to_string(),
                route.get("schemaId").and_then(Value::as_str)?.to_string(),
                encoding.to_string(),
            ))
        })
        .collect()
}

fn assert_artifact_error(frame: &[u8], code: BootstrapV2ParityErrorCode, path: &str) {
    match parse_bootstrap_v2_artifact_for_parity(frame) {
        BootstrapV2ArtifactResultForParity::Rejected {
            error,
            semantic_authority,
        } => {
            assert!(!semantic_authority, "rejected artifact authority marker");
            assert_eq!(error.code, code, "rejection code");
            assert_eq!(error.path, path, "rejection path");
        }
        BootstrapV2ArtifactResultForParity::Parsed { .. } => panic!("expected parser rejection"),
    }
}

#[test]
fn every_reachable_json_route_reaches_its_resolved_schema() {
    let routes = parser_catalog_routes();
    assert_eq!(routes.len(), 40, "reachable JSON route count");
    let digest = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
    for (frame_kind, schema_id, encoding) in routes {
        // `{}` has a valid base64 envelope and digest. The selected schema, rather
        // than a prior frame or source guard, must produce this rejection.
        let frame = format!(
            r#"{{"schemaVersion":"chaos.bootstrap-frame/v2","tag":"BootstrapFrame","frameKind":"{frame_kind}","schemaId":"{schema_id}","encoding":"{encoding}","payloadBase64":"e30=","decodedLength":2,"payloadSha256":"{digest}"}}"#
        );
        assert_artifact_error(
            frame.as_bytes(),
            BootstrapV2ParityErrorCode::SchemaClosedShapeViolation,
            "/payload",
        );
    }
}

#[test]
fn base64_and_digest_fail_before_the_resolved_schema() {
    let route = parser_catalog_routes()
        .into_iter()
        .find(|(_, _, encoding)| encoding == "ExactSourceJson")
        .expect("exact-source route");
    let invalid_base64 = format!(
        r#"{{"schemaVersion":"chaos.bootstrap-frame/v2","tag":"BootstrapFrame","frameKind":"{}","schemaId":"{}","encoding":"{}","payloadBase64":"e30","decodedLength":2,"payloadSha256":"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"}}"#,
        route.0, route.1, route.2
    );
    assert_artifact_error(
        invalid_base64.as_bytes(),
        BootstrapV2ParityErrorCode::Base64SyntaxInvalid,
        "/payloadBase64",
    );

    let digest_before_source = format!(
        r#"{{"schemaVersion":"chaos.bootstrap-frame/v2","tag":"BootstrapFrame","frameKind":"{}","schemaId":"{}","encoding":"{}","payloadBase64":"ew==","decodedLength":1,"payloadSha256":"0000000000000000000000000000000000000000000000000000000000000000"}}"#,
        route.0, route.1, route.2
    );
    assert_artifact_error(
        digest_before_source.as_bytes(),
        BootstrapV2ParityErrorCode::DigestMismatch,
        "/payloadSha256",
    );
}

fn test_sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn campaign_provenance_payload_json() -> String {
    let hash = "0".repeat(64);
    let mut value = serde_json::Map::new();
    value.insert(
        "schemaVersion".to_string(),
        Value::String("chaos.campaign-provenance-payload/v1".to_string()),
    );
    value.insert(
        "campaignId".to_string(),
        Value::String("campaign".to_string()),
    );
    for name in [
        "githubReleaseEvidenceSha256",
        "archiveSha256",
        "extractionIndexSha256",
        "releaseManifestSha256",
        "runtimeImagePolicySha256",
        "sourceLockSha256",
        "checkoutRecordSha256",
        "brocaProvenanceSha256",
        "artifactManifestSha256",
        "chartSha256",
        "valuesSha256",
        "capabilitySha256",
        "scenarioSha256",
        "workloadSha256",
        "hostWitnessBundleSha256",
        "networkCompilerInputSha256",
        "networkAllowlistSha256",
        "networkForbiddenSha256",
        "campaignCaSpkiSha256",
        "admissionSignerSpkiSha256",
    ] {
        value.insert(name.to_string(), Value::String(hash.clone()));
    }
    value.insert(
        "runtimeImageManifestDigest".to_string(),
        Value::String(format!("sha256:{hash}")),
    );
    value.insert(
        "pauseImageManifestDigest".to_string(),
        Value::String(format!("sha256:{hash}")),
    );
    serde_json::to_string(&Value::Object(value)).expect("payload serializes")
}

fn campaign_provenance_frame(inner_source: &str) -> Vec<u8> {
    let hash = "0".repeat(64);
    let mut parent = serde_json::Map::new();
    parent.insert(
        "schemaVersion".to_string(),
        Value::String("chaos.campaign-provenance-admission/v1".to_string()),
    );
    parent.insert(
        "payloadBase64".to_string(),
        Value::String(base64::engine::general_purpose::STANDARD.encode(inner_source)),
    );
    parent.insert("payloadSha256".to_string(), Value::String(hash.clone()));
    parent.insert(
        "admissionSignerKeyId".to_string(),
        Value::String("admission-key".to_string()),
    );
    parent.insert("admissionSignerSpkiSha256".to_string(), Value::String(hash));
    parent.insert(
        "signatureBase64".to_string(),
        Value::String(base64::engine::general_purpose::STANDARD.encode([0u8; 64])),
    );
    let payload = serde_json::to_string(&Value::Object(parent)).expect("parent serializes");
    let mut frame = serde_json::Map::new();
    frame.insert(
        "schemaVersion".to_string(),
        Value::String("chaos.bootstrap-frame/v2".to_string()),
    );
    frame.insert(
        "tag".to_string(),
        Value::String("BootstrapFrame".to_string()),
    );
    frame.insert(
        "frameKind".to_string(),
        Value::String("CampaignManifestMember".to_string()),
    );
    frame.insert(
        "schemaId".to_string(),
        Value::String("chaos.campaign-provenance-admission/v1".to_string()),
    );
    frame.insert(
        "encoding".to_string(),
        Value::String("ExactSourceJson".to_string()),
    );
    frame.insert(
        "payloadBase64".to_string(),
        Value::String(base64::engine::general_purpose::STANDARD.encode(payload.as_bytes())),
    );
    frame.insert(
        "decodedLength".to_string(),
        Value::Number((payload.len() as u64).into()),
    );
    frame.insert(
        "payloadSha256".to_string(),
        Value::String(test_sha256_hex(payload.as_bytes())),
    );
    serde_json::to_vec(&Value::Object(frame)).expect("frame serializes")
}

#[test]
fn encoded_inner_base64_decoded_json_reaches_the_existing_v1_child() {
    let frame = campaign_provenance_frame(&campaign_provenance_payload_json());
    match parse_bootstrap_v2_artifact_for_parity(&frame) {
        BootstrapV2ArtifactResultForParity::Parsed {
            artifact,
            semantic_authority,
        } => {
            assert!(!semantic_authority);
            assert_eq!(
                artifact.resolved_registration_id(),
                "manifest-member.campaign-provenance-admission"
            );
        }
        BootstrapV2ArtifactResultForParity::Rejected { error, .. } => {
            panic!("expected parsed artifact, got {:?}", error.code)
        }
    }
}

#[test]
fn encoded_inner_base64_decoded_json_returns_its_closed_rejection_arm() {
    let frame = campaign_provenance_frame("{");
    assert_artifact_error(
        &frame,
        BootstrapV2ParityErrorCode::EncodedInnerParseRejected,
        "/payload",
    );
}

fn materialized_frame(registration_id: &str) -> Vec<u8> {
    let manifest_path = format!(
        "{}/../../fixtures/chaos-wire/bootstrap-v2-frames/manifest.v1.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let manifest: Value = serde_json::from_str(
        &fs::read_to_string(manifest_path).expect("materialized frame manifest readable"),
    )
    .expect("materialized frame manifest parses");
    let frame_path = manifest
        .get("frames")
        .and_then(Value::as_array)
        .expect("materialized frames")
        .iter()
        .find(|frame| frame.get("registrationId").and_then(Value::as_str) == Some(registration_id))
        .and_then(|frame| frame.get("framePath"))
        .and_then(Value::as_str)
        .expect("materialized frame path");
    fs::read(format!("{}/../../{frame_path}", env!("CARGO_MANIFEST_DIR")))
        .expect("materialized frame readable")
}

fn serialize_materialized_boundary_frame(frame: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut value: Value = serde_json::from_slice(frame).expect("materialized frame parses");
    let object = value.as_object_mut().expect("materialized frame object");
    object.insert(
        "payloadBase64".to_string(),
        Value::String(base64::engine::general_purpose::STANDARD.encode(payload)),
    );
    object.insert(
        "decodedLength".to_string(),
        Value::Number((payload.len() as u64).into()),
    );
    object.insert(
        "payloadSha256".to_string(),
        Value::String(test_sha256_hex(payload)),
    );
    serde_json::to_vec(&value).expect("boundary frame serializes")
}

fn assert_materialized_frame_parsed(registration_id: &str) {
    let frame = materialized_frame(registration_id);
    let envelope: Value = serde_json::from_slice(&frame).expect("materialized frame parses");
    let payload = base64::engine::general_purpose::STANDARD
        .decode(
            envelope
                .get("payloadBase64")
                .and_then(Value::as_str)
                .expect("payload base64"),
        )
        .expect("payload base64 decodes");
    match parse_bootstrap_v2_artifact_for_parity(&frame) {
        BootstrapV2ArtifactResultForParity::Parsed {
            artifact,
            semantic_authority,
        } => {
            assert!(!semantic_authority, "parsed artifact authority marker");
            assert_eq!(artifact.resolved_registration_id(), registration_id);
            assert_eq!(artifact.exact_payload_bytes(), payload);
            assert_eq!(
                artifact.exact_payload_bytes().len() as u64,
                envelope
                    .get("decodedLength")
                    .and_then(Value::as_u64)
                    .expect("decoded length"),
            );
            assert_eq!(
                artifact.exact_payload_sha256(),
                envelope
                    .get("payloadSha256")
                    .and_then(Value::as_str)
                    .expect("payload digest"),
            );
        }
        BootstrapV2ArtifactResultForParity::Rejected { error, .. } => {
            panic!("expected parsed materialized frame, got {:?}", error.code)
        }
    }
}

fn artifact_manifest_all_of_violation_frame() -> Vec<u8> {
    let mut frame: Value =
        serde_json::from_slice(&materialized_frame("manifest-member.artifact-manifest"))
            .expect("materialized artifact frame parses");
    let payload_bytes = base64::engine::general_purpose::STANDARD
        .decode(
            frame
                .get("payloadBase64")
                .and_then(Value::as_str)
                .expect("payload base64"),
        )
        .expect("payload base64 decodes");
    let mut payload: Value =
        serde_json::from_slice(&payload_bytes).expect("artifact payload parses");
    *payload
        .pointer_mut("/artifacts/0/kind")
        .expect("first artifact kind") = Value::String("invalid-artifact-kind".to_string());
    let payload_bytes = serde_json::to_vec(&payload).expect("artifact payload serializes");
    let frame_object = frame.as_object_mut().expect("frame object");
    frame_object.insert(
        "payloadBase64".to_string(),
        Value::String(base64::engine::general_purpose::STANDARD.encode(&payload_bytes)),
    );
    frame_object.insert(
        "decodedLength".to_string(),
        Value::Number((payload_bytes.len() as u64).into()),
    );
    frame_object.insert(
        "payloadSha256".to_string(),
        Value::String(test_sha256_hex(&payload_bytes)),
    );
    serde_json::to_vec(&frame).expect("frame serializes")
}

macro_rules! materialized_parser_defect {
    ($name:ident, $registration_id:literal) => {
        #[test]
        fn $name() {
            assert_materialized_frame_parsed($registration_id);
        }
    };
}

materialized_parser_defect!(
    materialized_bootstrap_trust_roster_rotation_recipe_parses,
    "schema.bootstrap-trust-roster-rotation-recipe"
);
materialized_parser_defect!(
    materialized_bootstrap_host_witness_enrollment_recipe_parses,
    "schema.bootstrap-host-witness-enrollment-recipe"
);
materialized_parser_defect!(
    materialized_bootstrap_executor_admission_verifier_enrollment_recipe_parses,
    "schema.bootstrap-executor-admission-verifier-enrollment-recipe"
);
materialized_parser_defect!(
    materialized_bootstrap_challenge_acceptance_recipe_parses,
    "schema.bootstrap-challenge-acceptance-recipe"
);
materialized_parser_defect!(
    materialized_bootstrap_runner_enrollment_recipe_parses,
    "schema.bootstrap-runner-enrollment-recipe"
);
materialized_parser_defect!(
    materialized_ead_durable_decision_recipe_parses,
    "schema.ead-durable-decision-recipe"
);
materialized_parser_defect!(
    materialized_bootstrap_trust_status_recipe_parses,
    "schema.bootstrap-trust-status-recipe"
);
materialized_parser_defect!(
    materialized_bootstrap_trust_roster_genesis_recipe_parses,
    "schema.bootstrap-trust-roster-genesis-recipe"
);
/// Rewrites one top-level member of a materialized frame's decoded payload and re-frames it with a
/// matching length and digest, so the generated schema, not the envelope checks, decides the result.
fn materialized_payload_mutation_frame(
    registration_id: &str,
    mutate: impl FnOnce(&mut serde_json::Map<String, Value>),
) -> Vec<u8> {
    let frame = materialized_frame(registration_id);
    let envelope: Value = serde_json::from_slice(&frame).expect("materialized frame parses");
    let payload_bytes = base64::engine::general_purpose::STANDARD
        .decode(
            envelope
                .get("payloadBase64")
                .and_then(Value::as_str)
                .expect("payload base64"),
        )
        .expect("payload base64 decodes");
    let mut payload: Value = serde_json::from_slice(&payload_bytes).expect("payload parses");
    mutate(payload.as_object_mut().expect("payload object"));
    // The materialized payload is canonical JSON with sorted keys, so removing a member or
    // replacing a string keeps the re-serialized bytes canonical.
    let payload_bytes = serde_json::to_vec(&payload).expect("payload serializes");
    serialize_materialized_boundary_frame(&frame, &payload_bytes)
}

/// Installs a genesis `controller` member built from the recipe's own admission-signer root, with
/// the given role and algorithm. Building it from another member keeps these tests independent of
/// the fixture's controller value, which the positive materialized-frame test covers on its own.
fn install_genesis_controller_root(
    payload: &mut serde_json::Map<String, Value>,
    role: &str,
    algorithm: &str,
) {
    let mut root = payload
        .get("admissionSigner")
        .and_then(Value::as_object)
        .expect("genesis admission-signer root")
        .clone();
    root.insert("role".to_string(), Value::String(role.to_string()));
    root.insert(
        "algorithm".to_string(),
        Value::String(algorithm.to_string()),
    );
    payload.insert("controller".to_string(), Value::Object(root));
}

#[test]
fn trust_roster_genesis_without_controller_root_is_refused() {
    let frame = materialized_payload_mutation_frame(
        "schema.bootstrap-trust-roster-genesis-recipe",
        |payload| {
            payload.remove("controller");
        },
    );
    assert_artifact_error(
        &frame,
        BootstrapV2ParityErrorCode::SchemaClosedShapeViolation,
        "/payload",
    );
}

#[test]
fn trust_roster_genesis_without_controller_pop_signature_is_refused() {
    let frame = materialized_payload_mutation_frame(
        "schema.bootstrap-trust-roster-genesis-recipe",
        |payload| {
            payload.remove("controllerPopSignature");
        },
    );
    assert_artifact_error(
        &frame,
        BootstrapV2ParityErrorCode::SchemaClosedShapeViolation,
        "/payload",
    );
}

#[test]
fn trust_roster_genesis_controller_root_role_is_fixed() {
    let frame = materialized_payload_mutation_frame(
        "schema.bootstrap-trust-roster-genesis-recipe",
        |payload| {
            install_genesis_controller_root(payload, "AdmissionSigner", "Ed25519");
        },
    );
    assert_artifact_error(
        &frame,
        BootstrapV2ParityErrorCode::SchemaConstMismatch,
        "/payload",
    );
}

#[test]
fn trust_roster_genesis_controller_root_is_ed25519_only() {
    let frame = materialized_payload_mutation_frame(
        "schema.bootstrap-trust-roster-genesis-recipe",
        |payload| {
            install_genesis_controller_root(payload, "Controller", "EcdsaP256Sha256LowS");
        },
    );
    assert_artifact_error(
        &frame,
        BootstrapV2ParityErrorCode::SchemaConstMismatch,
        "/payload",
    );
}

#[test]
fn trust_roster_rotation_without_new_controller_root_is_refused() {
    let frame = materialized_payload_mutation_frame(
        "schema.bootstrap-trust-roster-rotation-recipe",
        |payload| {
            payload.remove("newController");
        },
    );
    assert_artifact_error(
        &frame,
        BootstrapV2ParityErrorCode::SchemaClosedShapeViolation,
        "/payload",
    );
}

#[test]
fn trust_roster_rotation_without_new_controller_pop_signature_is_refused() {
    let frame = materialized_payload_mutation_frame(
        "schema.bootstrap-trust-roster-rotation-recipe",
        |payload| {
            payload.remove("newControllerPopSignature");
        },
    );
    assert_artifact_error(
        &frame,
        BootstrapV2ParityErrorCode::SchemaClosedShapeViolation,
        "/payload",
    );
}

materialized_parser_defect!(
    materialized_bootstrap_challenge_refusal_recipe_parses,
    "schema.bootstrap-challenge-refusal-recipe"
);
materialized_parser_defect!(
    materialized_campaign_admitted_recipe_parses,
    "schema.campaign-admitted-recipe"
);
materialized_parser_defect!(
    materialized_executor_epoch_admission_recipe_parses,
    "schema.executor-epoch-admission-recipe"
);
materialized_parser_defect!(
    materialized_pre_marker_authority_bundle_parses,
    "schema.pre-marker-authority-bundle"
);
materialized_parser_defect!(
    materialized_credential_receive_released_parses,
    "schema.credential-receive-released"
);
materialized_parser_defect!(
    materialized_credential_unseal_lease_issued_parses,
    "schema.credential-unseal-lease-issued"
);
materialized_parser_defect!(
    materialized_credential_unseal_lease_consumed_parses,
    "schema.credential-unseal-lease-consumed"
);
materialized_parser_defect!(
    materialized_credentialless_executor_attestation_parses,
    "schema.credentialless-executor-attestation"
);

#[test]
fn cap_coverage_manifest_is_exhaustive_and_partitioned() {
    let coverage_path = format!(
        "{}/../../fixtures/chaos-wire/bootstrap-v2-cap-boundary-coverage.v1.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let caps_path = format!(
        "{}/../../docs/chaos-aimock-bootstrap-v2-normative/caps-counts.v1.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let coverage: Value =
        serde_json::from_str(&fs::read_to_string(coverage_path).expect("coverage readable"))
            .expect("coverage parses");
    let caps: Value =
        serde_json::from_str(&fs::read_to_string(caps_path).expect("normative caps readable"))
            .expect("normative caps parse");
    let coverage_rows = coverage
        .get("rows")
        .and_then(Value::as_array)
        .expect("coverage rows");
    let normative_rows = caps
        .get("rows")
        .and_then(Value::as_array)
        .expect("normative rows");
    assert_eq!(coverage.get("rowCount").and_then(Value::as_u64), Some(105));
    assert_eq!(
        coverage.get("provenCount").and_then(Value::as_u64),
        Some(55)
    );
    assert_eq!(
        coverage.get("deferredCount").and_then(Value::as_u64),
        Some(50)
    );
    assert_eq!(coverage_rows.len(), 105);
    assert_eq!(normative_rows.len(), 105);
    let normative_ids: std::collections::HashSet<&str> = normative_rows
        .iter()
        .map(|row| {
            row.get("capId")
                .and_then(Value::as_str)
                .expect("normative cap ID")
        })
        .collect();
    let manifest_ids: std::collections::HashSet<&str> = coverage_rows
        .iter()
        .map(|row| {
            row.get("capId")
                .and_then(Value::as_str)
                .expect("coverage cap ID")
        })
        .collect();
    assert_eq!(
        manifest_ids, normative_ids,
        "coverage must be bijective with normative IDs"
    );
    let vocabulary: std::collections::HashSet<&str> = coverage
        .get("blockingSurfaceVocabulary")
        .and_then(Value::as_array)
        .expect("blocking surface vocabulary")
        .iter()
        .map(|value| value.as_str().expect("blocking surface string"))
        .collect();
    let expected_vocabulary: std::collections::HashSet<&str> = [
        "connection-accounting",
        "epoch-aggregate",
        "filesystem-scan",
        "frame-version-migration",
        "non-parser-local-surface",
        "frame-envelope-metadata",
        "enclosing-cap-dominates",
    ]
    .into_iter()
    .collect();
    assert_eq!(vocabulary, expected_vocabulary);
    let mut proven = 0usize;
    let mut deferred = 0usize;
    for row in coverage_rows {
        match row.get("vectorStatus").and_then(Value::as_str) {
            Some("proven") => {
                proven += 1;
                assert_eq!(
                    row.get("vectors").and_then(Value::as_array).map(Vec::len),
                    Some(2)
                );
                assert!(row.get("blockingSurface").is_none());
            }
            Some("deferred") => {
                deferred += 1;
                assert_eq!(
                    row.get("vectors").and_then(Value::as_array).map(Vec::len),
                    Some(0)
                );
                let surface = row
                    .get("blockingSurface")
                    .and_then(Value::as_str)
                    .expect("deferred blocking surface");
                assert!(vocabulary.contains(surface));
                assert!(row.get("enclosingRoutes").is_some());
                if surface == "enclosing-cap-dominates" {
                    assert!(
                        row.get("dominatingRoutes")
                            .and_then(Value::as_array)
                            .is_some_and(|routes| !routes.is_empty())
                    );
                    let evidence = row
                        .get("dominanceEvidence")
                        .and_then(Value::as_object)
                        .expect("dominance evidence");
                    assert!(
                        evidence
                            .get("accountingDomain")
                            .and_then(Value::as_str)
                            .is_some()
                    );
                    assert!(evidence.get("proofMode").and_then(Value::as_str).is_some());
                }
            }
            other => panic!("unexpected vectorStatus {other:?}"),
        }
    }
    assert_eq!((proven, deferred), (55, 50));
}

#[test]
fn materialized_caps_report_resolved_identity_and_measured_value() {
    let manifest_path = format!(
        "{}/../../fixtures/chaos-wire/bootstrap-v2-frames/manifest.v1.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let manifest: Value = serde_json::from_str(
        &fs::read_to_string(manifest_path).expect("materialized manifest readable"),
    )
    .expect("materialized manifest parses");
    for frame in manifest
        .get("frames")
        .and_then(Value::as_array)
        .expect("materialized frames")
    {
        let registration_id = frame
            .get("registrationId")
            .and_then(Value::as_str)
            .expect("registration ID");
        let frame_bytes = materialized_frame(registration_id);
        let frame_value: Value =
            serde_json::from_slice(&frame_bytes).expect("materialized frame object");
        let expected_observed = base64::engine::general_purpose::STANDARD
            .decode(
                frame_value
                    .get("payloadBase64")
                    .and_then(Value::as_str)
                    .expect("payload base64"),
            )
            .expect("payload base64 decodes")
            .len() as u64;
        match parse_bootstrap_v2_artifact_for_parity(&frame_bytes) {
            BootstrapV2ArtifactResultForParity::Parsed { artifact, .. } => {
                match enforce_bootstrap_v2_cap_for_parity(&artifact) {
                    BootstrapV2CapResultForParity::WithinCap {
                        resolved_registration_id,
                        observed,
                        limit,
                        semantic_authority,
                    } => {
                        assert_eq!(resolved_registration_id, registration_id);
                        assert_eq!(
                            observed, expected_observed,
                            "{registration_id}: measured value differs from serialized payload bytes"
                        );
                        assert!(
                            observed <= limit,
                            "{registration_id}: measured value exceeds limit"
                        );
                        assert!(!semantic_authority);
                    }
                    BootstrapV2CapResultForParity::Rejected { error, .. } => {
                        panic!(
                            "{registration_id}: materialized cap rejected with {:?}",
                            error.code
                        )
                    }
                }
            }
            BootstrapV2ArtifactResultForParity::Rejected { error, .. } => {
                panic!(
                    "{registration_id}: materialized frame rejected with {:?}",
                    error.code
                )
            }
        }
    }
}

#[test]
fn materialized_json_routes_agree() {
    let manifest_path = format!(
        "{}/../../fixtures/chaos-wire/bootstrap-v2-frames/manifest.v1.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let manifest: Value = serde_json::from_str(
        &fs::read_to_string(manifest_path).expect("materialized frame manifest readable"),
    )
    .expect("materialized frame manifest parses");
    assert_eq!(
        manifest
            .get("reachableJsonRouteCount")
            .and_then(Value::as_u64),
        Some(40)
    );
    let frames = manifest
        .get("frames")
        .and_then(Value::as_array)
        .expect("materialized frames");
    assert_eq!(frames.len(), 40);
    for frame in frames {
        let registration_id = frame
            .get("registrationId")
            .and_then(Value::as_str)
            .expect("registration id");
        assert_materialized_frame_parsed(registration_id);
    }
}

#[test]
fn materialized_payload_at_cap_plus_one_is_refused() {
    let base = materialized_frame("manifest-member.artifact-manifest");
    let envelope: Value = serde_json::from_slice(&base).expect("materialized frame parses");
    let original = base64::engine::general_purpose::STANDARD
        .decode(
            envelope
                .get("payloadBase64")
                .and_then(Value::as_str)
                .expect("payload base64"),
        )
        .expect("payload base64 decodes");
    let limit = 524_288usize;
    let mut payload = vec![b' '; limit + 1];
    payload[..original.len()].copy_from_slice(&original);
    let frame = serialize_materialized_boundary_frame(&base, &payload);
    match parse_bootstrap_v2_artifact_for_parity(&frame) {
        BootstrapV2ArtifactResultForParity::Parsed { artifact, .. } => {
            match enforce_bootstrap_v2_cap_for_parity(&artifact) {
                BootstrapV2CapResultForParity::Rejected { error, .. } => {
                    assert_eq!(
                        error.code,
                        BootstrapV2ParityErrorCode::FramePayloadLimitExceeded
                    );
                    assert_eq!(error.path, "/payload");
                    assert_eq!(error.observed, Some((limit + 1) as u64));
                    assert_eq!(error.limit, Some(limit as u64));
                }
                BootstrapV2CapResultForParity::WithinCap { .. } => {
                    panic!("over-cap payload was accepted")
                }
            }
        }
        BootstrapV2ArtifactResultForParity::Rejected { error, .. } => {
            panic!("boundary payload failed before cap with {:?}", error.code)
        }
    }
}

#[test]
fn artifact_kind_constrained_by_all_of_is_rejected() {
    assert_artifact_error(
        &artifact_manifest_all_of_violation_frame(),
        BootstrapV2ParityErrorCode::SchemaConstMismatch,
        "/payload",
    );
}

fn generated_fixture_value(name: &str) -> Value {
    let path = format!(
        "{}/../../fixtures/chaos-wire/bootstrap-v2-schema/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&fs::read_to_string(path).expect("generated fixture readable"))
        .expect("generated fixture parses")
}

fn canonical_bytes_wrapper(schema_id: &str, value: &Value) -> Value {
    let bytes = serde_json::to_vec(value).expect("canonical test JSON serializes");
    json!({
        "schemaVersion": "chaos.canonical-bytes/v2",
        "schemaId": schema_id,
        "encoding": "CanonicalJson",
        "bytesBase64": base64::engine::general_purpose::STANDARD.encode(&bytes),
        "byteLength": bytes.len(),
        "sha256": test_sha256_hex(&bytes),
    })
}

fn discriminator_mismatch_frame() -> Vec<u8> {
    let mut frame: Value =
        serde_json::from_slice(&materialized_frame("schema.credential-receive-released"))
            .expect("materialized frame parses");
    let payload_bytes = base64::engine::general_purpose::STANDARD
        .decode(
            frame
                .get("payloadBase64")
                .and_then(Value::as_str)
                .expect("payload base64"),
        )
        .expect("payload base64 decodes");
    let mut payload: Value = serde_json::from_slice(&payload_bytes).expect("payload parses");
    let mut action = generated_fixture_value("admission-control-action-recipe.v2.valid.json");
    let proof = generated_fixture_value("enrollment-role-proof-of-possession.v2.valid.json");
    action.as_object_mut().expect("action object").insert(
        "evidence".to_string(),
        canonical_bytes_wrapper("chaos.enrollment-role-proof-of-possession/v2", &proof),
    );
    let signed_frame = json!({
        "schemaVersion": "chaos.admission-authority-signed-frame/v2",
        "recordKind": "SubjectRevoked",
        "signedRecipe": canonical_bytes_wrapper("chaos.admission-control-action-recipe/v2", &action),
        "signatures": [{
            "keyId": "x",
            "role": "AdmissionSigner",
            "spkiDerBase64": "",
            "spkiSha256": "0".repeat(64),
            "algorithm": "Ed25519",
            "signatureBase64": "",
        }],
    });
    *payload
        .pointer_mut("/authorityRecord/signedFrame")
        .expect("signed frame wrapper") =
        canonical_bytes_wrapper("chaos.admission-authority-signed-frame/v2", &signed_frame);
    let payload_bytes = serde_json::to_vec(&payload).expect("canonical payload serializes");
    let frame_object = frame.as_object_mut().expect("frame object");
    frame_object.insert(
        "payloadBase64".to_string(),
        Value::String(base64::engine::general_purpose::STANDARD.encode(&payload_bytes)),
    );
    frame_object.insert(
        "decodedLength".to_string(),
        Value::Number((payload_bytes.len() as u64).into()),
    );
    frame_object.insert(
        "payloadSha256".to_string(),
        Value::String(test_sha256_hex(&payload_bytes)),
    );
    serde_json::to_vec(&frame).expect("frame serializes")
}

#[test]
fn mismatched_admission_action_reaches_the_signed_frame_discriminator() {
    assert_artifact_error(
        &discriminator_mismatch_frame(),
        BootstrapV2ParityErrorCode::EncodedInnerDiscriminatorMismatch,
        "/payload",
    );
}

fn rewritten_materialized_frame(registration_id: &str, mutate: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut frame: Value = serde_json::from_slice(&materialized_frame(registration_id))
        .expect("materialized frame parses");
    let payload_bytes = base64::engine::general_purpose::STANDARD
        .decode(
            frame
                .get("payloadBase64")
                .and_then(Value::as_str)
                .expect("payload base64"),
        )
        .expect("payload base64 decodes");
    let mut payload: Value = serde_json::from_slice(&payload_bytes).expect("payload parses");
    mutate(&mut payload);
    let payload_bytes = serde_json::to_vec(&payload).expect("mutated payload serializes");
    let frame_object = frame.as_object_mut().expect("frame object");
    frame_object.insert(
        "payloadBase64".to_string(),
        Value::String(base64::engine::general_purpose::STANDARD.encode(&payload_bytes)),
    );
    frame_object.insert(
        "decodedLength".to_string(),
        Value::Number((payload_bytes.len() as u64).into()),
    );
    frame_object.insert(
        "payloadSha256".to_string(),
        Value::String(test_sha256_hex(&payload_bytes)),
    );
    serde_json::to_vec(&frame).expect("mutated frame serializes")
}

fn schema_keyword_vectors() -> Vec<(&'static str, Vec<u8>, BootstrapV2ParityErrorCode)> {
    let any_of = rewritten_materialized_frame("schema.volume-enrollment-head-v1", |payload| {
        *payload
            .pointer_mut("/authorityReceipt")
            .expect("authority receipt") = json!({"bogusField": "not a StoreAppendReceipt"});
    });
    let min_properties =
        rewritten_materialized_frame("manifest-member.release-manifest", |payload| {
            *payload
                .pointer_mut("/valuesVariants")
                .expect("values variants") = json!({});
        });
    let property_names =
        rewritten_materialized_frame("manifest-member.runtime-image-policy", |payload| {
            let templates = payload
                .pointer_mut("/archiveMembers/scenarioTemplates")
                .and_then(Value::as_object_mut)
                .expect("scenario templates");
            templates.remove("C01");
            templates.insert(
                "UnrecognizedScenario".to_string(),
                Value::String("scenario-template".to_string()),
            );
        });
    let max_properties =
        rewritten_materialized_frame("manifest-member.runtime-image-policy", |payload| {
            let templates = payload
                .pointer_mut("/archiveMembers/scenarioTemplates")
                .and_then(Value::as_object_mut)
                .expect("scenario templates");
            templates.insert(
                "UnrecognizedScenario".to_string(),
                Value::String("scenario-template".to_string()),
            );
        });
    vec![
        (
            "anyOf",
            any_of,
            BootstrapV2ParityErrorCode::SchemaTypeMismatch,
        ),
        (
            "minProperties",
            min_properties,
            BootstrapV2ParityErrorCode::SchemaClosedShapeViolation,
        ),
        (
            "propertyNames",
            property_names,
            BootstrapV2ParityErrorCode::SchemaEnumMismatch,
        ),
        // This schema pins minProperties and maxProperties to 23 while propertyNames
        // enumerates exactly 23 names. A 24th member must fail both checks, and the
        // enum code wins before the closed-shape code under minimum selection.
        (
            "maxProperties",
            max_properties,
            BootstrapV2ParityErrorCode::SchemaEnumMismatch,
        ),
    ]
}

fn assert_schema_keyword_vector(keyword: &str) {
    let (_, frame, code) = schema_keyword_vectors()
        .into_iter()
        .find(|(candidate, _, _)| *candidate == keyword)
        .expect("schema keyword vector");
    match parse_bootstrap_v2_artifact_for_parity(&frame) {
        BootstrapV2ArtifactResultForParity::Rejected { error, .. } => {
            assert_eq!(error.code, code, "{keyword}: code");
            assert_eq!(error.path, "/payload", "{keyword}: path");
        }
        BootstrapV2ArtifactResultForParity::Parsed { .. } => {
            panic!("{keyword}: expected rejection")
        }
    }
}

#[test]
fn any_of_keyword_vector() {
    assert_schema_keyword_vector("anyOf");
}

#[test]
fn min_properties_keyword_vector() {
    assert_schema_keyword_vector("minProperties");
}

#[test]
fn property_names_keyword_vector() {
    assert_schema_keyword_vector("propertyNames");
}

#[test]
fn max_properties_keyword_vector() {
    assert_schema_keyword_vector("maxProperties");
}

fn assert_resolvable_local_references(schema_id: &str, root: &Value, node: &Value) {
    match node {
        Value::Object(object) => {
            if let Some(reference) = object.get("$ref").and_then(Value::as_str) {
                let (container, name) = reference
                    .strip_prefix("#/definitions/")
                    .map(|name| ("definitions", name))
                    .or_else(|| {
                        reference
                            .strip_prefix("#/$defs/")
                            .map(|name| ("$defs", name))
                    })
                    .unwrap_or_else(|| panic!("{schema_id} contains unsupported $ref {reference}"));
                if root
                    .get(container)
                    .and_then(Value::as_object)
                    .is_none_or(|definitions| !definitions.contains_key(name))
                {
                    panic!("{schema_id} contains unresolved $ref {reference}");
                }
            }
            for value in object.values() {
                assert_resolvable_local_references(schema_id, root, value);
            }
        }
        Value::Array(values) => {
            for value in values {
                assert_resolvable_local_references(schema_id, root, value);
            }
        }
        _ => {}
    }
}

#[test]
fn every_bound_schema_reference_resolves() {
    let catalog: Value = serde_json::from_str(
        &fs::read_to_string(format!(
            "{}/aimock-bootstrap-v2-schema-catalog.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("catalog readable"),
    )
    .expect("catalog parses");
    let generated = catalog
        .pointer("/schemaDefinitions/rows")
        .and_then(Value::as_array)
        .expect("generated schemas");
    let bindings = catalog
        .pointer("/existingV1Bindings/rows")
        .and_then(Value::as_array)
        .expect("existing bindings");
    assert_eq!(
        generated.len() + bindings.len(),
        96,
        "bound schema root count"
    );
    for row in generated {
        let schema_id = row
            .get("schemaId")
            .and_then(Value::as_str)
            .expect("schema id");
        let root = row.get("draft07Schema").expect("Draft-07 schema");
        assert_resolvable_local_references(schema_id, root, root);
    }
    for binding in bindings {
        let schema_id = binding
            .get("schemaId")
            .and_then(Value::as_str)
            .expect("schema id");
        let path = binding
            .get("repositoryPath")
            .and_then(Value::as_str)
            .expect("schema path");
        let root: Value = serde_json::from_str(
            &fs::read_to_string(format!("{}/../../{path}", env!("CARGO_MANIFEST_DIR")))
                .expect("bound schema readable"),
        )
        .expect("bound schema parses");
        assert_resolvable_local_references(schema_id, &root, &root);
    }
}

#[test]
fn unresolved_reference_is_named_as_a_schema_set_defect() {
    let catalog: Value = serde_json::from_str(
        &fs::read_to_string(format!(
            "{}/aimock-bootstrap-v2-schema-catalog.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("catalog readable"),
    )
    .expect("catalog parses");
    let binding = catalog
        .pointer("/existingV1Bindings/rows")
        .and_then(Value::as_array)
        .expect("existing bindings")
        .iter()
        .find(|row| {
            row.get("schemaId").and_then(Value::as_str)
                == Some("chaos.aimock-volume-enrollment-head/v1")
        })
        .expect("volume enrollment binding");
    let path = binding
        .get("repositoryPath")
        .and_then(Value::as_str)
        .expect("schema path");
    let mut root: Value = serde_json::from_str(
        &fs::read_to_string(format!("{}/../../{path}", env!("CARGO_MANIFEST_DIR")))
            .expect("bound schema readable"),
    )
    .expect("bound schema parses");
    *root
        .pointer_mut("/properties/authorityReceipt/anyOf/0/$ref")
        .expect("authority receipt reference") =
        Value::String("#/$defs/MissingStoreAppendReceipt".to_string());
    let defect = std::panic::catch_unwind(|| {
        assert_resolvable_local_references("chaos.aimock-volume-enrollment-head/v1", &root, &root);
    })
    .expect_err("broken schema must fail integrity verification");
    let message = defect
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| defect.downcast_ref::<&str>().copied())
        .expect("panic message");
    assert_eq!(
        message,
        "chaos.aimock-volume-enrollment-head/v1 contains unresolved $ref #/$defs/MissingStoreAppendReceipt"
    );
}
