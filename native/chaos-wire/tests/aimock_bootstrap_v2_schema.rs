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
    BootstrapV2CanonicalizationResultForParity, BootstrapV2ParityErrorCode,
    BootstrapV2SourceFormatForParity, canonicalize_bootstrap_v2_for_parity,
};
use serde_json::Value;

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
