//! Bootstrap-v2 contract foundation — canonicalization parity surface (Rust).
//!
//! This module mirrors src/chaos/aimock-bootstrap-v2-schema.ts. It provides the
//! format-independent deterministic error framework, standalone canonicalization,
//! and catalog-selected artifact parsing for JSON payloads. The cap enforcer remains
//! a separate operation, while YAML routes return their closed unavailable-format arm
//! rather than attempting an unpinned YAML implementation.
//!
//! Every result arm carries the literal `semantic_authority: false`. Nothing this
//! module produces grants semantic validity, promotion, or authority.
//!
//! The 58-code error vocabulary, the stage/path/validation ordinals, and the
//! minimum-selection rule are parsed privately from the embedded generated catalog
//! bytes (single source of truth); they are never re-declared as typed constants.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::OnceLock;

use base64::Engine;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The embedded generated catalog bytes (single source of truth for all
/// registration/schema/encoding/policy/cap/error data). Parsed privately below.
const CATALOG_JSON: &str = include_str!("../aimock-bootstrap-v2-schema-catalog.json");

#[rustfmt::skip]
#[path = "aimock_bootstrap_v2_registry.generated.rs"]
mod aimock_bootstrap_v2_registry;

/// Inclusive standalone raw-source byte bound (`cap.frame.bootstrap-v2-payload`).
/// Standalone canonicalization accepts up to and including this length and rejects
/// at one byte above it (2,097,153).
const STANDALONE_RAW_SOURCE_INCLUSIVE_LIMIT: usize = 2_097_152;

/// Largest IEEE-754 double that is still a JSON safe integer (2^53 - 1).
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

// ---------------------------------------------------------------------------
// Closed ABI types (taken verbatim from parity-abi.v1.json)
// ---------------------------------------------------------------------------

/// The closed set of source formats. The enum has exactly five members and stays
/// closed. The two YAML members are declared for ABI closure but are unreachable
/// by catalog in this campaign (see `assert_yaml_format_reachable`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootstrapV2SourceFormatForParity {
    CanonicalJson,
    CanonicalYaml,
    ExactSourceJson,
    ExactSourceYaml,
    OpaqueBinary,
}

/// The closed 58-code parity error vocabulary from parity-abi.v1.json.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum BootstrapV2ParityErrorCode {
    AggregateLimitExceeded,
    AmbiguousDispatchTriple,
    ArtifactRawFrameLimitExceeded,
    Base64NonCanonical,
    Base64SyntaxInvalid,
    CanonicalJsonMismatch,
    CanonicalYamlMismatch,
    CapObservedInvalid,
    DecodedLengthMismatch,
    DigestMismatch,
    DuplicateConceptualRegistration,
    DuplicateDispatchTriple,
    DuplicateJsonKey,
    DuplicateYamlKey,
    EncodedInnerCapExceeded,
    EncodedInnerDigestMismatch,
    EncodedInnerDiscriminatorMismatch,
    EncodedInnerParseRejected,
    FrameCountOutOfRange,
    FrameDispatchMismatch,
    FrameMetadataLimitExceeded,
    FramePayloadLimitExceeded,
    FramePrefixLengthInvalid,
    FramePrefixPayloadMismatch,
    IntegerNotSafe,
    JsonForbiddenLoneSurrogate,
    JsonInvalidUtf8,
    JsonSyntaxInvalid,
    JsonTopLevelKindInvalid,
    MissingRequiredProperty,
    NonCanonicalNumber,
    RecursiveInnerOrderMismatch,
    SchemaArrayCountMismatch,
    SchemaArrayOrderMismatch,
    SchemaClosedShapeViolation,
    SchemaConstMismatch,
    SchemaDigestAliasMismatch,
    SchemaEnumMismatch,
    SchemaPatternMismatch,
    SchemaRangeMismatch,
    SchemaTypeMismatch,
    SourceBytesMismatch,
    SourceFormatMismatch,
    SourceFormatNotImplemented,
    TrailingFrameForbidden,
    TransportAggregateLimitExceeded,
    UnexpectedFrame,
    UnexpectedProperty,
    UnknownDispatchTriple,
    V1BootstrapWrapperRejected,
    YamlAliasForbidden,
    YamlAnchorForbidden,
    YamlCustomTagForbidden,
    YamlInvalidUtf8,
    YamlMergeKeyForbidden,
    YamlNonJsonScalarForbidden,
    YamlParserDifferential,
    YamlSyntaxInvalid,
}

impl BootstrapV2ParityErrorCode {
    /// The canonical string spelling used in the catalog and for the row-sort-key
    /// tie-break (lexicographically smaller code wins when all ordinals are equal).
    pub fn as_str(self) -> &'static str {
        match self {
            BootstrapV2ParityErrorCode::AggregateLimitExceeded => "AggregateLimitExceeded",
            BootstrapV2ParityErrorCode::AmbiguousDispatchTriple => "AmbiguousDispatchTriple",
            BootstrapV2ParityErrorCode::ArtifactRawFrameLimitExceeded => {
                "ArtifactRawFrameLimitExceeded"
            }
            BootstrapV2ParityErrorCode::Base64NonCanonical => "Base64NonCanonical",
            BootstrapV2ParityErrorCode::Base64SyntaxInvalid => "Base64SyntaxInvalid",
            BootstrapV2ParityErrorCode::CanonicalJsonMismatch => "CanonicalJsonMismatch",
            BootstrapV2ParityErrorCode::CanonicalYamlMismatch => "CanonicalYamlMismatch",
            BootstrapV2ParityErrorCode::CapObservedInvalid => "CapObservedInvalid",
            BootstrapV2ParityErrorCode::DecodedLengthMismatch => "DecodedLengthMismatch",
            BootstrapV2ParityErrorCode::DigestMismatch => "DigestMismatch",
            BootstrapV2ParityErrorCode::DuplicateConceptualRegistration => {
                "DuplicateConceptualRegistration"
            }
            BootstrapV2ParityErrorCode::DuplicateDispatchTriple => "DuplicateDispatchTriple",
            BootstrapV2ParityErrorCode::DuplicateJsonKey => "DuplicateJsonKey",
            BootstrapV2ParityErrorCode::DuplicateYamlKey => "DuplicateYamlKey",
            BootstrapV2ParityErrorCode::EncodedInnerCapExceeded => "EncodedInnerCapExceeded",
            BootstrapV2ParityErrorCode::EncodedInnerDigestMismatch => "EncodedInnerDigestMismatch",
            BootstrapV2ParityErrorCode::EncodedInnerDiscriminatorMismatch => {
                "EncodedInnerDiscriminatorMismatch"
            }
            BootstrapV2ParityErrorCode::EncodedInnerParseRejected => "EncodedInnerParseRejected",
            BootstrapV2ParityErrorCode::FrameCountOutOfRange => "FrameCountOutOfRange",
            BootstrapV2ParityErrorCode::FrameDispatchMismatch => "FrameDispatchMismatch",
            BootstrapV2ParityErrorCode::FrameMetadataLimitExceeded => "FrameMetadataLimitExceeded",
            BootstrapV2ParityErrorCode::FramePayloadLimitExceeded => "FramePayloadLimitExceeded",
            BootstrapV2ParityErrorCode::FramePrefixLengthInvalid => "FramePrefixLengthInvalid",
            BootstrapV2ParityErrorCode::FramePrefixPayloadMismatch => "FramePrefixPayloadMismatch",
            BootstrapV2ParityErrorCode::IntegerNotSafe => "IntegerNotSafe",
            BootstrapV2ParityErrorCode::JsonForbiddenLoneSurrogate => "JsonForbiddenLoneSurrogate",
            BootstrapV2ParityErrorCode::JsonInvalidUtf8 => "JsonInvalidUtf8",
            BootstrapV2ParityErrorCode::JsonSyntaxInvalid => "JsonSyntaxInvalid",
            BootstrapV2ParityErrorCode::JsonTopLevelKindInvalid => "JsonTopLevelKindInvalid",
            BootstrapV2ParityErrorCode::MissingRequiredProperty => "MissingRequiredProperty",
            BootstrapV2ParityErrorCode::NonCanonicalNumber => "NonCanonicalNumber",
            BootstrapV2ParityErrorCode::RecursiveInnerOrderMismatch => {
                "RecursiveInnerOrderMismatch"
            }
            BootstrapV2ParityErrorCode::SchemaArrayCountMismatch => "SchemaArrayCountMismatch",
            BootstrapV2ParityErrorCode::SchemaArrayOrderMismatch => "SchemaArrayOrderMismatch",
            BootstrapV2ParityErrorCode::SchemaClosedShapeViolation => "SchemaClosedShapeViolation",
            BootstrapV2ParityErrorCode::SchemaConstMismatch => "SchemaConstMismatch",
            BootstrapV2ParityErrorCode::SchemaDigestAliasMismatch => "SchemaDigestAliasMismatch",
            BootstrapV2ParityErrorCode::SchemaEnumMismatch => "SchemaEnumMismatch",
            BootstrapV2ParityErrorCode::SchemaPatternMismatch => "SchemaPatternMismatch",
            BootstrapV2ParityErrorCode::SchemaRangeMismatch => "SchemaRangeMismatch",
            BootstrapV2ParityErrorCode::SchemaTypeMismatch => "SchemaTypeMismatch",
            BootstrapV2ParityErrorCode::SourceBytesMismatch => "SourceBytesMismatch",
            BootstrapV2ParityErrorCode::SourceFormatMismatch => "SourceFormatMismatch",
            BootstrapV2ParityErrorCode::SourceFormatNotImplemented => "SourceFormatNotImplemented",
            BootstrapV2ParityErrorCode::TrailingFrameForbidden => "TrailingFrameForbidden",
            BootstrapV2ParityErrorCode::TransportAggregateLimitExceeded => {
                "TransportAggregateLimitExceeded"
            }
            BootstrapV2ParityErrorCode::UnexpectedFrame => "UnexpectedFrame",
            BootstrapV2ParityErrorCode::UnexpectedProperty => "UnexpectedProperty",
            BootstrapV2ParityErrorCode::UnknownDispatchTriple => "UnknownDispatchTriple",
            BootstrapV2ParityErrorCode::V1BootstrapWrapperRejected => "V1BootstrapWrapperRejected",
            BootstrapV2ParityErrorCode::YamlAliasForbidden => "YamlAliasForbidden",
            BootstrapV2ParityErrorCode::YamlAnchorForbidden => "YamlAnchorForbidden",
            BootstrapV2ParityErrorCode::YamlCustomTagForbidden => "YamlCustomTagForbidden",
            BootstrapV2ParityErrorCode::YamlInvalidUtf8 => "YamlInvalidUtf8",
            BootstrapV2ParityErrorCode::YamlMergeKeyForbidden => "YamlMergeKeyForbidden",
            BootstrapV2ParityErrorCode::YamlNonJsonScalarForbidden => "YamlNonJsonScalarForbidden",
            BootstrapV2ParityErrorCode::YamlParserDifferential => "YamlParserDifferential",
            BootstrapV2ParityErrorCode::YamlSyntaxInvalid => "YamlSyntaxInvalid",
        }
    }
}

fn error_code_from_str(value: &str) -> Option<BootstrapV2ParityErrorCode> {
    use BootstrapV2ParityErrorCode::*;
    let code = match value {
        "AggregateLimitExceeded" => AggregateLimitExceeded,
        "AmbiguousDispatchTriple" => AmbiguousDispatchTriple,
        "ArtifactRawFrameLimitExceeded" => ArtifactRawFrameLimitExceeded,
        "Base64NonCanonical" => Base64NonCanonical,
        "Base64SyntaxInvalid" => Base64SyntaxInvalid,
        "CanonicalJsonMismatch" => CanonicalJsonMismatch,
        "CanonicalYamlMismatch" => CanonicalYamlMismatch,
        "CapObservedInvalid" => CapObservedInvalid,
        "DecodedLengthMismatch" => DecodedLengthMismatch,
        "DigestMismatch" => DigestMismatch,
        "DuplicateConceptualRegistration" => DuplicateConceptualRegistration,
        "DuplicateDispatchTriple" => DuplicateDispatchTriple,
        "DuplicateJsonKey" => DuplicateJsonKey,
        "DuplicateYamlKey" => DuplicateYamlKey,
        "EncodedInnerCapExceeded" => EncodedInnerCapExceeded,
        "EncodedInnerDigestMismatch" => EncodedInnerDigestMismatch,
        "EncodedInnerDiscriminatorMismatch" => EncodedInnerDiscriminatorMismatch,
        "EncodedInnerParseRejected" => EncodedInnerParseRejected,
        "FrameCountOutOfRange" => FrameCountOutOfRange,
        "FrameDispatchMismatch" => FrameDispatchMismatch,
        "FrameMetadataLimitExceeded" => FrameMetadataLimitExceeded,
        "FramePayloadLimitExceeded" => FramePayloadLimitExceeded,
        "FramePrefixLengthInvalid" => FramePrefixLengthInvalid,
        "FramePrefixPayloadMismatch" => FramePrefixPayloadMismatch,
        "IntegerNotSafe" => IntegerNotSafe,
        "JsonForbiddenLoneSurrogate" => JsonForbiddenLoneSurrogate,
        "JsonInvalidUtf8" => JsonInvalidUtf8,
        "JsonSyntaxInvalid" => JsonSyntaxInvalid,
        "JsonTopLevelKindInvalid" => JsonTopLevelKindInvalid,
        "MissingRequiredProperty" => MissingRequiredProperty,
        "NonCanonicalNumber" => NonCanonicalNumber,
        "RecursiveInnerOrderMismatch" => RecursiveInnerOrderMismatch,
        "SchemaArrayCountMismatch" => SchemaArrayCountMismatch,
        "SchemaArrayOrderMismatch" => SchemaArrayOrderMismatch,
        "SchemaClosedShapeViolation" => SchemaClosedShapeViolation,
        "SchemaConstMismatch" => SchemaConstMismatch,
        "SchemaDigestAliasMismatch" => SchemaDigestAliasMismatch,
        "SchemaEnumMismatch" => SchemaEnumMismatch,
        "SchemaPatternMismatch" => SchemaPatternMismatch,
        "SchemaRangeMismatch" => SchemaRangeMismatch,
        "SchemaTypeMismatch" => SchemaTypeMismatch,
        "SourceBytesMismatch" => SourceBytesMismatch,
        "SourceFormatMismatch" => SourceFormatMismatch,
        "SourceFormatNotImplemented" => SourceFormatNotImplemented,
        "TrailingFrameForbidden" => TrailingFrameForbidden,
        "TransportAggregateLimitExceeded" => TransportAggregateLimitExceeded,
        "UnexpectedFrame" => UnexpectedFrame,
        "UnexpectedProperty" => UnexpectedProperty,
        "UnknownDispatchTriple" => UnknownDispatchTriple,
        "V1BootstrapWrapperRejected" => V1BootstrapWrapperRejected,
        "YamlAliasForbidden" => YamlAliasForbidden,
        "YamlAnchorForbidden" => YamlAnchorForbidden,
        "YamlCustomTagForbidden" => YamlCustomTagForbidden,
        "YamlInvalidUtf8" => YamlInvalidUtf8,
        "YamlMergeKeyForbidden" => YamlMergeKeyForbidden,
        "YamlNonJsonScalarForbidden" => YamlNonJsonScalarForbidden,
        "YamlParserDifferential" => YamlParserDifferential,
        "YamlSyntaxInvalid" => YamlSyntaxInvalid,
        _ => return None,
    };
    Some(code)
}

/// A normalized parity error. `code` and `path` are always present; `observed`
/// and `limit` are nonnegative u64 values present only when the selected
/// validation-errors row explicitly allows them.
#[derive(Clone, Debug, PartialEq)]
pub struct BootstrapV2ParityError {
    pub code: BootstrapV2ParityErrorCode,
    pub path: String,
    pub observed: Option<u64>,
    pub limit: Option<u64>,
}

/// The closed canonicalization result. `Canonicalized` carries the RFC 8785 bytes
/// (or exact retained bytes for OpaqueBinary) and their SHA-256; `Rejected` carries
/// the selected parity error. `semantic_authority` is always the literal `false`.
#[derive(Clone, Debug, PartialEq)]
pub enum BootstrapV2CanonicalizationResultForParity {
    Canonicalized {
        canonical_bytes: Vec<u8>,
        canonical_sha256: String,
        semantic_authority: bool,
    },
    Rejected {
        error: BootstrapV2ParityError,
        semantic_authority: bool,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub enum BootstrapV2CapResultForParity {
    WithinCap {
        resolved_registration_id: String,
        observed: u64,
        limit: u64,
        semantic_authority: bool,
    },
    Rejected {
        error: BootstrapV2ParityError,
        semantic_authority: bool,
    },
}

// ---------------------------------------------------------------------------
// Error framework: parsed privately from the embedded generated catalog bytes.
// ---------------------------------------------------------------------------

struct ValidationErrorRow {
    code_str: &'static str,
    stage_ordinal: i64,
    property_ordinal: i64,
    logical_path_ordinal: i64,
    validation_ordinal: i64,
    encoded_inner_ordinal: i64,
    path: String,
    applicable_operations: Vec<String>,
    allows_observed: bool,
    allows_limit: bool,
}

struct ParsedErrorTable {
    rows_by_code: HashMap<BootstrapV2ParityErrorCode, ValidationErrorRow>,
}

static ERROR_TABLE: OnceLock<ParsedErrorTable> = OnceLock::new();

fn error_table() -> &'static ParsedErrorTable {
    ERROR_TABLE.get_or_init(parse_error_table)
}

/// Parse the embedded generated catalog bytes into the validation-error row table.
/// The catalog is the single source of truth for ordinals, paths, and field
/// allowances; this reads it once and memoizes the typed lookup. It extracts only
/// the error rows so the framework stays format-independent.
fn parse_error_table() -> ParsedErrorTable {
    let catalog: Value =
        serde_json::from_str(CATALOG_JSON).expect("embedded bootstrap-v2 catalog parses");
    let rows = catalog
        .get("validationErrors")
        .and_then(|node| node.get("errorRows"))
        .and_then(Value::as_array)
        .expect("catalog has validationErrors.errorRows");
    let mut rows_by_code = HashMap::new();
    for raw in rows {
        let code_str = raw
            .get("errorCode")
            .and_then(Value::as_str)
            .expect("error row has errorCode");
        let code =
            error_code_from_str(code_str).expect("error row code is in the closed vocabulary");
        let applicable_operations = raw
            .get("applicableOperations")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let row = ValidationErrorRow {
            code_str: code.as_str(),
            stage_ordinal: raw.get("stageOrdinal").and_then(Value::as_i64).unwrap_or(0),
            property_ordinal: raw
                .get("propertyOrdinal")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            logical_path_ordinal: raw
                .get("logicalPathOrdinal")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            validation_ordinal: raw
                .get("validationOrdinal")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            encoded_inner_ordinal: raw
                .get("encodedInnerOrdinal")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            path: raw
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            applicable_operations,
            allows_observed: raw
                .get("allowsObserved")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            allows_limit: raw
                .get("allowsLimit")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        };
        rows_by_code.insert(code, row);
    }
    ParsedErrorTable { rows_by_code }
}

/// A candidate error before selection: a row code plus the concrete observed/limit
/// measurements (if any) captured at the active stage. Path and ordinals come from
/// the row, never from library diagnostic order/text.
struct ErrorCandidate {
    code: BootstrapV2ParityErrorCode,
    observed: Option<u64>,
    limit: Option<u64>,
}

/// Compare two error rows by the authoritative row sort key:
/// `(stageOrdinal, propertyOrdinal, logicalPathOrdinal, validationOrdinal,
/// encodedInnerOrdinal, errorCode)`.
fn compare_rows(left: &ValidationErrorRow, right: &ValidationErrorRow) -> Ordering {
    left.stage_ordinal
        .cmp(&right.stage_ordinal)
        .then_with(|| left.property_ordinal.cmp(&right.property_ordinal))
        .then_with(|| left.logical_path_ordinal.cmp(&right.logical_path_ordinal))
        .then_with(|| left.validation_ordinal.cmp(&right.validation_ordinal))
        .then_with(|| left.encoded_inner_ordinal.cmp(&right.encoded_inner_ordinal))
        .then_with(|| left.code_str.cmp(right.code_str))
}

/// Deterministic error selection. Filters the live candidates to the selected
/// operation, collapses conceptual duplicates (same code) to one, sorts by the
/// authoritative row sort key, and returns the first as a normalized error.
/// `observed`/`limit` are emitted only when the selected row allows them.
fn select_parity_error(
    operation: &str,
    candidates: &[ErrorCandidate],
) -> Option<BootstrapV2ParityError> {
    let table = error_table();
    let mut deduped: Vec<ErrorCandidate> = Vec::new();
    let mut seen: HashSet<BootstrapV2ParityErrorCode> = HashSet::new();
    for candidate in candidates {
        if seen.insert(candidate.code) {
            deduped.push(ErrorCandidate {
                code: candidate.code,
                observed: candidate.observed,
                limit: candidate.limit,
            });
        }
    }
    let mut live: Vec<&ErrorCandidate> = deduped
        .iter()
        .filter(|candidate| match table.rows_by_code.get(&candidate.code) {
            Some(row) => row.applicable_operations.iter().any(|op| op == operation),
            None => false,
        })
        .collect();
    if live.is_empty() {
        return None;
    }
    live.sort_by(|a, b| compare_rows(&table.rows_by_code[&a.code], &table.rows_by_code[&b.code]));
    let winner = live[0];
    let winner_row = &table.rows_by_code[&winner.code];
    Some(BootstrapV2ParityError {
        code: winner.code,
        path: winner_row.path.clone(),
        observed: if winner_row.allows_observed {
            winner.observed
        } else {
            None
        },
        limit: if winner_row.allows_limit {
            winner.limit
        } else {
            None
        },
    })
}

// ---------------------------------------------------------------------------
// SHA-256
// ---------------------------------------------------------------------------

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex_string = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex_string.push_str(&format!("{byte:02x}"));
    }
    hex_string
}

// ---------------------------------------------------------------------------
// YAML fail-closed guard
// ---------------------------------------------------------------------------

/// The two YAML source formats are declared for ABI closure but are
/// unreachable-by-catalog in this campaign. The three YAML dispatch routes
/// (`manifest-member.reviewed-broca-provenance`, `manifest-member.capability-manifest`,
/// `manifest-member.selected-values`) are deferred by ruling: CanonicalYaml source
/// equality would require reproducing the pinned npm `yaml@2.8.1` serializer bytes,
/// and no pinned Rust side exists, so the two ExactSourceYaml parser routes defer
/// alongside it to keep the YAML surface whole rather than half-implemented.
/// Implementing them is out of scope here and is expected to require its own
/// review of the serializer-equality problem above.
///
/// These arms fail closed and can never yield a success result. canonicalize returns
/// a `Rejected` arm carrying `SourceFormatNotImplemented` for them. The code names an
/// absence in the implementation, not a defect in the input, so a well-formed YAML
/// source is not misrepresented by an input-defect code. Returning a closed ABI arm
/// (rather than panicking) keeps canonicalize total over the closed five-member
/// source-format enum: every declared member yields a result, never a panic.
fn yaml_format_rejected(
    source_format: BootstrapV2SourceFormatForParity,
) -> Option<BootstrapV2CanonicalizationResultForParity> {
    match source_format {
        BootstrapV2SourceFormatForParity::CanonicalYaml
        | BootstrapV2SourceFormatForParity::ExactSourceYaml => {
            let selected = select_parity_error(
                "canonicalize",
                &[ErrorCandidate {
                    code: BootstrapV2ParityErrorCode::SourceFormatNotImplemented,
                    observed: None,
                    limit: None,
                }],
            );
            Some(rejected(selected.unwrap_or(BootstrapV2ParityError {
                code: BootstrapV2ParityErrorCode::SourceFormatNotImplemented,
                path: "/sourceFormat".to_string(),
                observed: None,
                limit: None,
            })))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Strict JSON scanning (collecting, deterministic)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum JsonIssue {
    Syntax,
    Duplicate,
    LoneSurrogate,
    UnsafeInteger,
}

fn is_hex_digit(c: char) -> bool {
    c.is_ascii_hexdigit()
}

/// Walk one JSON string token starting at the opening quote, recording every
/// detectable violation into `issues` while ALWAYS advancing to the closing quote
/// so the enclosing structure scan can continue. Returns a best-effort decoded
/// value (used for duplicate-key detection on object keys) and the index just past
/// the closing quote. A lone surrogate is recorded but still contributes a
/// placeholder to the value so two identical malformed keys are still recognized
/// as duplicates.
fn scan_string_token(
    chars: &[char],
    start: usize,
    issues: &mut HashSet<JsonIssue>,
) -> (usize, String) {
    let mut index = start + 1;
    let mut value = String::new();
    while index < chars.len() {
        let c = chars[index];
        if c == '"' {
            return (index + 1, value);
        }
        if (c as u32) < 0x20 {
            issues.insert(JsonIssue::Syntax);
            index += 1;
            continue;
        }
        if c != '\\' {
            value.push(c);
            index += 1;
            continue;
        }
        index += 1;
        if index >= chars.len() {
            issues.insert(JsonIssue::Syntax);
            return (index, value);
        }
        let escape = chars[index];
        if escape == 'u' {
            let hex: String = chars
                .get(index + 1..index + 5)
                .map(|slice| slice.iter().collect())
                .unwrap_or_default();
            if hex.len() != 4 || !hex.chars().all(is_hex_digit) {
                issues.insert(JsonIssue::Syntax);
                value.push(escape);
                index += 1;
                continue;
            }
            let code_unit = u16::from_str_radix(&hex, 16).unwrap();
            index += 5;
            if (0xd800..=0xdbff).contains(&code_unit) {
                let next_two: String = chars
                    .get(index..index + 2)
                    .map(|slice| slice.iter().collect())
                    .unwrap_or_default();
                if next_two != "\\u" {
                    issues.insert(JsonIssue::LoneSurrogate);
                    value.push('\u{FFFD}');
                    continue;
                }
                let low_hex: String = chars
                    .get(index + 2..index + 6)
                    .map(|slice| slice.iter().collect())
                    .unwrap_or_default();
                let low_chars: Vec<char> = low_hex.chars().collect();
                let low_ok = low_chars.len() == 4
                    && (low_chars[0] == 'd' || low_chars[0] == 'D')
                    && ((low_chars[1] >= 'c' && low_chars[1] <= 'f')
                        || (low_chars[1] >= 'C' && low_chars[1] <= 'F'))
                    && low_chars[2].is_ascii_hexdigit()
                    && low_chars[3].is_ascii_hexdigit();
                if !low_ok {
                    issues.insert(JsonIssue::LoneSurrogate);
                    value.push('\u{FFFD}');
                    index += 2;
                    continue;
                }
                let low = u16::from_str_radix(&low_hex, 16).unwrap();
                let code_point =
                    0x10000 + (((code_unit as u32) - 0xd800) << 10) + ((low as u32) - 0xdc00);
                value.push(char::from_u32(code_point).unwrap_or('\u{FFFD}'));
                index += 6;
            } else if (0xdc00..=0xdfff).contains(&code_unit) {
                issues.insert(JsonIssue::LoneSurrogate);
                value.push('\u{FFFD}');
            } else {
                value.push(char::from_u32(code_unit as u32).unwrap_or('\u{FFFD}'));
            }
            continue;
        }
        let replacement = match escape {
            '"' => '"',
            '\\' => '\\',
            '/' => '/',
            'b' => '\u{08}',
            'f' => '\u{0C}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            _ => {
                issues.insert(JsonIssue::Syntax);
                value.push(escape);
                index += 1;
                continue;
            }
        };
        value.push(replacement);
        index += 1;
    }
    issues.insert(JsonIssue::Syntax);
    (index, value)
}

fn skip_whitespace(chars: &[char], index: &mut usize) {
    while *index < chars.len() && matches!(chars[*index], '\t' | '\n' | '\r' | ' ') {
        *index += 1;
    }
}

fn starts_with_literal(chars: &[char], index: usize, literal: &str) -> bool {
    let literal_chars: Vec<char> = literal.chars().collect();
    chars.get(index..index + literal_chars.len()) == Some(literal_chars.as_slice())
}

/// Scan a JSON number token at `index`, advancing past it and recording an
/// unsafe-integer issue when the value is non-finite or an integer outside the safe
/// range. Mirrors the strict grammar `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`.
fn scan_number(chars: &[char], index: &mut usize, issues: &mut HashSet<JsonIssue>) {
    let start = *index;
    let mut i = start;
    if i < chars.len() && chars[i] == '-' {
        i += 1;
    }
    if i < chars.len() && chars[i] == '0' {
        i += 1;
    } else if i < chars.len() && chars[i].is_ascii_digit() {
        while i < chars.len() && chars[i].is_ascii_digit() {
            i += 1;
        }
    } else {
        issues.insert(JsonIssue::Syntax);
        *index = if i > start { i } else { start + 1 };
        return;
    }
    if i < chars.len() && chars[i] == '.' {
        i += 1;
        let frac_start = i;
        while i < chars.len() && chars[i].is_ascii_digit() {
            i += 1;
        }
        if i == frac_start {
            issues.insert(JsonIssue::Syntax);
            *index = i;
            return;
        }
    }
    if i < chars.len() && (chars[i] == 'e' || chars[i] == 'E') {
        i += 1;
        if i < chars.len() && (chars[i] == '+' || chars[i] == '-') {
            i += 1;
        }
        let exp_start = i;
        while i < chars.len() && chars[i].is_ascii_digit() {
            i += 1;
        }
        if i == exp_start {
            issues.insert(JsonIssue::Syntax);
            *index = i;
            return;
        }
    }
    let token: String = chars[start..i].iter().collect();
    match token.parse::<f64>() {
        Ok(parsed) => {
            let integer_out_of_safe_range =
                parsed.fract() == 0.0 && !(-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&parsed);
            if !parsed.is_finite() || integer_out_of_safe_range {
                issues.insert(JsonIssue::UnsafeInteger);
            }
        }
        Err(_) => {
            issues.insert(JsonIssue::Syntax);
        }
    }
    *index = i;
}

fn scan_value(chars: &[char], index: &mut usize, issues: &mut HashSet<JsonIssue>) {
    skip_whitespace(chars, index);
    if *index >= chars.len() {
        issues.insert(JsonIssue::Syntax);
        return;
    }
    match chars[*index] {
        '"' => {
            let (end, _) = scan_string_token(chars, *index, issues);
            *index = end;
        }
        '{' => {
            *index += 1;
            skip_whitespace(chars, index);
            let mut keys: HashSet<String> = HashSet::new();
            if *index < chars.len() && chars[*index] == '}' {
                *index += 1;
                return;
            }
            loop {
                if *index >= chars.len() {
                    issues.insert(JsonIssue::Syntax);
                    return;
                }
                skip_whitespace(chars, index);
                if *index >= chars.len() || chars[*index] != '"' {
                    issues.insert(JsonIssue::Syntax);
                    return;
                }
                let (end, key) = scan_string_token(chars, *index, issues);
                if !keys.insert(key) {
                    issues.insert(JsonIssue::Duplicate);
                }
                *index = end;
                skip_whitespace(chars, index);
                if *index >= chars.len() || chars[*index] != ':' {
                    issues.insert(JsonIssue::Syntax);
                    return;
                }
                *index += 1;
                scan_value(chars, index, issues);
                skip_whitespace(chars, index);
                if *index >= chars.len() {
                    issues.insert(JsonIssue::Syntax);
                    return;
                }
                if chars[*index] == '}' {
                    *index += 1;
                    return;
                }
                if chars[*index] != ',' {
                    issues.insert(JsonIssue::Syntax);
                    return;
                }
                *index += 1;
            }
        }
        '[' => {
            *index += 1;
            skip_whitespace(chars, index);
            if *index < chars.len() && chars[*index] == ']' {
                *index += 1;
                return;
            }
            loop {
                if *index >= chars.len() {
                    issues.insert(JsonIssue::Syntax);
                    return;
                }
                scan_value(chars, index, issues);
                skip_whitespace(chars, index);
                if *index >= chars.len() {
                    issues.insert(JsonIssue::Syntax);
                    return;
                }
                if chars[*index] == ']' {
                    *index += 1;
                    return;
                }
                if chars[*index] != ',' {
                    issues.insert(JsonIssue::Syntax);
                    return;
                }
                *index += 1;
            }
        }
        _ => {
            if starts_with_literal(chars, *index, "true") {
                *index += 4;
            } else if starts_with_literal(chars, *index, "false") {
                *index += 5;
            } else if starts_with_literal(chars, *index, "null") {
                *index += 4;
            } else {
                scan_number(chars, index, issues);
            }
        }
    }
}

/// Scan a decoded JSON source and collect EVERY detectable violation rather than
/// stopping at the first. Both languages derive every candidate at the active stage
/// and then select the minimum by ordinal, so a single input may surface several
/// live candidates (for example a duplicate key and an unsafe integer in the same
/// object).
fn scan_json_collecting(source: &str) -> HashSet<JsonIssue> {
    let chars: Vec<char> = source.chars().collect();
    let mut issues: HashSet<JsonIssue> = HashSet::new();
    let mut index = 0usize;
    scan_value(&chars, &mut index, &mut issues);
    skip_whitespace(&chars, &mut index);
    if index != chars.len() {
        issues.insert(JsonIssue::Syntax);
    }
    issues
}

// ---------------------------------------------------------------------------
// RFC 8785 canonical JSON
// ---------------------------------------------------------------------------

/// Format a finite f64 using the ES6 `Number::toString` algorithm (which RFC 8785
/// adopts). The shortest round-tripping significant digits and decimal exponent are
/// found by increasing precision until the value round-trips, then formatted per the
/// ES6 rules. `-0` normalizes to `0`.
fn es6_number_to_string(value: f64) -> String {
    if value == 0.0 {
        return "0".to_string();
    }
    if value < 0.0 {
        return format!("-{}", es6_number_to_string(-value));
    }
    let mut digits = String::from("0");
    let mut n: i64 = 0;
    for precision in 0..=16 {
        let scientific = format!("{:.*e}", precision, value);
        let parsed: f64 = scientific.parse().unwrap_or(f64::NAN);
        if parsed == value {
            let e_position = scientific.find('e').expect("scientific format contains e");
            let mantissa = &scientific[..e_position];
            let exponent: i64 = scientific[e_position + 1..]
                .parse()
                .expect("exponent parses");
            digits = mantissa.chars().filter(|c| *c != '.').collect();
            n = exponent + 1;
            break;
        }
    }
    es6_format_digits(&digits, n)
}

fn es6_format_digits(digits: &str, n: i64) -> String {
    let k = digits.len() as i64;
    if k <= n && n <= 21 {
        let mut out = digits.to_string();
        for _ in 0..(n - k) {
            out.push('0');
        }
        out
    } else if n > 0 && n <= 21 {
        let split = n as usize;
        format!("{}.{}", &digits[..split], &digits[split..])
    } else if n > -6 && n <= 0 {
        format!("0.{}{}", "0".repeat((-n) as usize), digits)
    } else {
        let exponent = n - 1;
        let mantissa = if k == 1 {
            digits.to_string()
        } else {
            format!("{}.{}", &digits[..1], &digits[1..])
        };
        let sign = if exponent >= 0 { "+" } else { "-" };
        format!("{mantissa}e{sign}{}", exponent.unsigned_abs())
    }
}

/// Serialize a string with standard JSON escaping matching `JSON.stringify`: the
/// five named control escapes, `\"` and `\\`, other control characters as lowercase
/// `\u00xx`, and all other characters (including non-ASCII) as literal UTF-8.
fn json_stringify(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Order object keys by UTF-16 code units (RFC 8785 key order, matching the default
/// JS string comparison used by the TypeScript side).
fn utf16_cmp(left: &str, right: &str) -> Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

/// Serialize a JSON-data value to RFC 8785 canonical JSON.
fn canonical_json(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(flag) => {
            if *flag {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        Value::Number(number) => {
            let as_f64 = number
                .as_f64()
                .expect("JSON number is representable as f64");
            es6_number_to_string(as_f64)
        }
        Value::String(text) => json_stringify(text),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|left, right| utf16_cmp(left, right));
            let parts: Vec<String> = keys
                .iter()
                .map(|key| format!("{}:{}", json_stringify(key), canonical_json(&map[*key])))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

// ---------------------------------------------------------------------------
// Canonicalization
// ---------------------------------------------------------------------------

fn rejected(error: BootstrapV2ParityError) -> BootstrapV2CanonicalizationResultForParity {
    BootstrapV2CanonicalizationResultForParity::Rejected {
        error,
        semantic_authority: false,
    }
}

fn canonicalized(canonical_bytes: Vec<u8>) -> BootstrapV2CanonicalizationResultForParity {
    let canonical_sha256 = sha256_hex(&canonical_bytes);
    BootstrapV2CanonicalizationResultForParity::Canonicalized {
        canonical_bytes,
        canonical_sha256,
        semantic_authority: false,
    }
}

/// Standalone canonicalization for parity (Rust mirror of the TypeScript operation).
/// Enforces the standalone raw-source bound, then dispatches on the closed
/// source-format arm: OpaqueBinary retains exact bytes; CanonicalJson/ExactSourceJson
/// apply the strict JSON grammar and emit RFC 8785 bytes; CanonicalYaml/ExactSourceYaml
/// fail closed (unreachable-by-catalog) with a `Rejected` arm carrying
/// `SourceFormatNotImplemented`.
///
/// Total over the closed source-format enum: every declared member returns a
/// `Canonicalized` or `Rejected` arm. Malformed, over-limit, and deferred-format
/// inputs all return a `Rejected` arm with the deterministically selected parity
/// error; canonicalize never panics on any input it accepts.
pub fn canonicalize_bootstrap_v2_for_parity(
    source_bytes: &[u8],
    source_format: BootstrapV2SourceFormatForParity,
) -> BootstrapV2CanonicalizationResultForParity {
    // Standalone raw-source bound, enforced before any text allocation. This is the
    // universal byte-acceptance precondition (validation-errors stage
    // ArtifactRawFrameSafety, the first stage in the order): canonicalize accepts a
    // raw source and bounds it, so the bound applies here exactly as it does to parse.
    // The error path and observed/limit allowances come from the catalog row.
    if source_bytes.len() > STANDALONE_RAW_SOURCE_INCLUSIVE_LIMIT {
        return match select_parity_error(
            "canonicalize",
            &[ErrorCandidate {
                code: BootstrapV2ParityErrorCode::ArtifactRawFrameLimitExceeded,
                observed: Some(source_bytes.len() as u64),
                limit: Some(STANDALONE_RAW_SOURCE_INCLUSIVE_LIMIT as u64),
            }],
        ) {
            Some(error) => rejected(error),
            None => rejected(BootstrapV2ParityError {
                code: BootstrapV2ParityErrorCode::ArtifactRawFrameLimitExceeded,
                path: "/frameBytes".to_string(),
                observed: Some(source_bytes.len() as u64),
                limit: Some(STANDALONE_RAW_SOURCE_INCLUSIVE_LIMIT as u64),
            }),
        };
    }

    // YAML formats are unreachable-by-catalog and fail closed with a Rejected arm
    // (never a panic), keeping canonicalize total over the closed source-format enum.
    if let Some(rejection) = yaml_format_rejected(source_format) {
        return rejection;
    }

    if source_format == BootstrapV2SourceFormatForParity::OpaqueBinary {
        // Retain exact input bytes; perform no UTF-8 or semantic parse.
        return canonicalized(source_bytes.to_vec());
    }

    // JSON formats: fatal UTF-8, then strict grammar, then RFC 8785 emission.
    let source = match std::str::from_utf8(source_bytes) {
        Ok(text) => text,
        Err(_) => {
            return match select_parity_error(
                "canonicalize",
                &[ErrorCandidate {
                    code: BootstrapV2ParityErrorCode::JsonInvalidUtf8,
                    observed: None,
                    limit: None,
                }],
            ) {
                Some(error) => rejected(error),
                None => rejected(BootstrapV2ParityError {
                    code: BootstrapV2ParityErrorCode::JsonInvalidUtf8,
                    path: String::new(),
                    observed: None,
                    limit: None,
                }),
            };
        }
    };

    let issues = scan_json_collecting(source);
    if !issues.is_empty() {
        let mut candidates: Vec<ErrorCandidate> = Vec::new();
        if issues.contains(&JsonIssue::Syntax) {
            candidates.push(ErrorCandidate {
                code: BootstrapV2ParityErrorCode::JsonSyntaxInvalid,
                observed: None,
                limit: None,
            });
        }
        if issues.contains(&JsonIssue::Duplicate) {
            candidates.push(ErrorCandidate {
                code: BootstrapV2ParityErrorCode::DuplicateJsonKey,
                observed: None,
                limit: None,
            });
        }
        if issues.contains(&JsonIssue::LoneSurrogate) {
            candidates.push(ErrorCandidate {
                code: BootstrapV2ParityErrorCode::JsonForbiddenLoneSurrogate,
                observed: None,
                limit: None,
            });
        }
        if issues.contains(&JsonIssue::UnsafeInteger) {
            candidates.push(ErrorCandidate {
                code: BootstrapV2ParityErrorCode::IntegerNotSafe,
                observed: None,
                limit: None,
            });
        }
        if let Some(error) = select_parity_error("canonicalize", &candidates) {
            return rejected(error);
        }
    }

    let parsed: Value = match serde_json::from_str(source) {
        Ok(value) => value,
        Err(_) => {
            return match select_parity_error(
                "canonicalize",
                &[ErrorCandidate {
                    code: BootstrapV2ParityErrorCode::JsonSyntaxInvalid,
                    observed: None,
                    limit: None,
                }],
            ) {
                Some(error) => rejected(error),
                None => rejected(BootstrapV2ParityError {
                    code: BootstrapV2ParityErrorCode::JsonSyntaxInvalid,
                    path: String::new(),
                    observed: None,
                    limit: None,
                }),
            };
        }
    };

    let canonical_text = canonical_json(&parsed);
    canonicalized(canonical_text.into_bytes())
}

/// These fields retain the parser-produced frame, payload, and resolved route metadata
/// so later validation can enforce configured size caps. They remain private so callers
/// cannot replace those values with forged ones.
pub struct ParsedBootstrapV2ArtifactForParity {
    tag: &'static str,
    resolved_registration_id: String,
    source_format: BootstrapV2SourceFormatForParity,
    frame_bytes: Vec<u8>,
    exact_payload_bytes: Vec<u8>,
    exact_payload_sha256: String,
    json_value: Value,
    canonical_json_bytes: Vec<u8>,
    canonical_json_sha256: String,
    #[allow(dead_code)]
    measurements: Vec<ParserMeasurement>,
    semantic_authority: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ParserMeasurement {
    cap_id: String,
    observed: u64,
    direct: bool,
}

impl ParsedBootstrapV2ArtifactForParity {
    pub fn tag(&self) -> &str {
        self.tag
    }
    pub fn resolved_registration_id(&self) -> &str {
        &self.resolved_registration_id
    }
    pub fn source_format(&self) -> BootstrapV2SourceFormatForParity {
        self.source_format
    }
    pub fn frame_bytes(&self) -> &[u8] {
        &self.frame_bytes
    }
    pub fn exact_payload_bytes(&self) -> &[u8] {
        &self.exact_payload_bytes
    }
    pub fn exact_payload_sha256(&self) -> &str {
        &self.exact_payload_sha256
    }
    pub fn json_value(&self) -> &Value {
        &self.json_value
    }
    pub fn canonical_json_bytes(&self) -> &[u8] {
        &self.canonical_json_bytes
    }
    pub fn canonical_json_sha256(&self) -> &str {
        &self.canonical_json_sha256
    }
    pub fn semantic_authority(&self) -> bool {
        self.semantic_authority
    }
}

pub enum BootstrapV2ArtifactResultForParity {
    Parsed {
        artifact: ParsedBootstrapV2ArtifactForParity,
        semantic_authority: bool,
    },
    Rejected {
        error: BootstrapV2ParityError,
        semantic_authority: bool,
    },
}

fn artifact_rejected(error: BootstrapV2ParityError) -> BootstrapV2ArtifactResultForParity {
    BootstrapV2ArtifactResultForParity::Rejected {
        error,
        semantic_authority: false,
    }
}

fn cap_rejected(
    code: BootstrapV2ParityErrorCode,
    observed: Option<u64>,
    limit: Option<u64>,
) -> BootstrapV2CapResultForParity {
    BootstrapV2CapResultForParity::Rejected {
        error: select_parity_error(
            "cap",
            &[ErrorCandidate {
                code,
                observed,
                limit,
            }],
        )
        .unwrap_or(BootstrapV2ParityError {
            code,
            path: "/decodedLength".to_string(),
            observed: None,
            limit: None,
        }),
        semantic_authority: false,
    }
}

fn parser_error(
    code: BootstrapV2ParityErrorCode,
    observed: Option<u64>,
    limit: Option<u64>,
) -> BootstrapV2ArtifactResultForParity {
    let fallback_path = if code == BootstrapV2ParityErrorCode::SourceFormatNotImplemented {
        "/sourceFormat"
    } else {
        ""
    };
    artifact_rejected(
        select_parity_error(
            "parse",
            &[ErrorCandidate {
                code,
                observed,
                limit,
            }],
        )
        .unwrap_or(BootstrapV2ParityError {
            code,
            path: fallback_path.to_string(),
            observed: None,
            limit: None,
        }),
    )
}

/// Enforce every parser measurement belonging to a resolved artifact. The parser owns
/// the cap IDs and observations; callers cannot select a cap or substitute a byte count.
pub fn enforce_bootstrap_v2_cap_for_parity(
    parsed: &ParsedBootstrapV2ArtifactForParity,
) -> BootstrapV2CapResultForParity {
    let catalog: Value = match serde_json::from_str(CATALOG_JSON) {
        Ok(value) => value,
        Err(_) => return cap_rejected(BootstrapV2ParityErrorCode::CapObservedInvalid, None, None),
    };
    if parsed.measurements.is_empty() {
        return cap_rejected(BootstrapV2ParityErrorCode::CapObservedInvalid, None, None);
    }
    let primary = parsed
        .measurements
        .iter()
        .find(|measurement| measurement.direct)
        .unwrap_or(&parsed.measurements[0]);
    for measurement in &parsed.measurements {
        let limit = match cap_limit(&catalog, &measurement.cap_id) {
            Some(limit) => limit,
            None => {
                return cap_rejected(BootstrapV2ParityErrorCode::CapObservedInvalid, None, None);
            }
        };
        if measurement.observed > limit {
            let code = if measurement.direct {
                BootstrapV2ParityErrorCode::FramePayloadLimitExceeded
            } else {
                BootstrapV2ParityErrorCode::EncodedInnerCapExceeded
            };
            return cap_rejected(code, Some(measurement.observed), Some(limit));
        }
    }
    let primary_limit = match cap_limit(&catalog, &primary.cap_id) {
        Some(limit) => limit,
        None => return cap_rejected(BootstrapV2ParityErrorCode::CapObservedInvalid, None, None),
    };
    BootstrapV2CapResultForParity::WithinCap {
        resolved_registration_id: parsed.resolved_registration_id.clone(),
        observed: primary.observed,
        limit: primary_limit,
        semantic_authority: false,
    }
}

/// Parse one unprefixed BootstrapFrameV2 using the catalog-selected route and schema.
pub fn parse_bootstrap_v2_artifact_for_parity(
    frame_bytes: &[u8],
) -> BootstrapV2ArtifactResultForParity {
    let catalog: Value = match serde_json::from_str(CATALOG_JSON) {
        Ok(value) => value,
        Err(_) => {
            return parser_error(
                BootstrapV2ParityErrorCode::UnknownDispatchTriple,
                None,
                None,
            );
        }
    };
    let raw_limit = match cap_limit(&catalog, "cap.frame.bootstrap-v2-payload") {
        Some(limit) => limit,
        None => {
            return parser_error(
                BootstrapV2ParityErrorCode::UnknownDispatchTriple,
                None,
                None,
            );
        }
    };
    if frame_bytes.len() as u64 > raw_limit {
        return parser_error(
            BootstrapV2ParityErrorCode::ArtifactRawFrameLimitExceeded,
            Some(frame_bytes.len() as u64),
            Some(raw_limit),
        );
    }
    let source = match std::str::from_utf8(frame_bytes) {
        Ok(source) => source,
        Err(_) => return parser_error(BootstrapV2ParityErrorCode::JsonInvalidUtf8, None, None),
    };
    let issues = scan_json_collecting(source);
    if !issues.is_empty() {
        let mut codes = Vec::new();
        if issues.contains(&JsonIssue::Syntax) {
            codes.push(BootstrapV2ParityErrorCode::JsonSyntaxInvalid);
        }
        if issues.contains(&JsonIssue::Duplicate) {
            codes.push(BootstrapV2ParityErrorCode::DuplicateJsonKey);
        }
        if issues.contains(&JsonIssue::LoneSurrogate) {
            codes.push(BootstrapV2ParityErrorCode::JsonForbiddenLoneSurrogate);
        }
        if issues.contains(&JsonIssue::UnsafeInteger) {
            codes.push(BootstrapV2ParityErrorCode::IntegerNotSafe);
        }
        return parser_candidates(&codes).unwrap_or_else(|| {
            parser_error(BootstrapV2ParityErrorCode::JsonSyntaxInvalid, None, None)
        });
    }
    let frame: Value = match serde_json::from_str::<Value>(source) {
        Ok(value) if value.is_object() => value,
        Ok(_) => {
            return parser_error(
                BootstrapV2ParityErrorCode::JsonTopLevelKindInvalid,
                None,
                None,
            );
        }
        Err(_) => return parser_error(BootstrapV2ParityErrorCode::JsonSyntaxInvalid, None, None),
    };
    let object = match frame.as_object() {
        Some(object) => object,
        None => {
            return parser_error(
                BootstrapV2ParityErrorCode::JsonTopLevelKindInvalid,
                None,
                None,
            );
        }
    };
    let required = [
        "schemaVersion",
        "tag",
        "frameKind",
        "schemaId",
        "encoding",
        "payloadBase64",
        "decodedLength",
        "payloadSha256",
    ];
    if required.iter().any(|name| !object.contains_key(*name)) {
        return parser_error(
            BootstrapV2ParityErrorCode::MissingRequiredProperty,
            None,
            None,
        );
    }
    if object.keys().any(|name| !required.contains(&name.as_str())) {
        return parser_error(BootstrapV2ParityErrorCode::UnexpectedProperty, None, None);
    }
    if object.get("schemaVersion").and_then(Value::as_str) != Some("chaos.bootstrap-frame/v2")
        || object.get("tag").and_then(Value::as_str) != Some("BootstrapFrame")
    {
        return parser_error(
            BootstrapV2ParityErrorCode::FrameDispatchMismatch,
            None,
            None,
        );
    }
    let frame_kind = match object.get("frameKind").and_then(Value::as_str) {
        Some(value) => value,
        None => return parser_error(BootstrapV2ParityErrorCode::SchemaTypeMismatch, None, None),
    };
    let schema_id = match object.get("schemaId").and_then(Value::as_str) {
        Some(value) => value,
        None => return parser_error(BootstrapV2ParityErrorCode::SchemaTypeMismatch, None, None),
    };
    let encoding = match object.get("encoding").and_then(Value::as_str) {
        Some(value) => value,
        None => return parser_error(BootstrapV2ParityErrorCode::SchemaTypeMismatch, None, None),
    };
    let metadata_limit = match cap_limit(&catalog, "cap.metadata.bootstrap-frame") {
        Some(limit) => limit,
        None => {
            return parser_error(
                BootstrapV2ParityErrorCode::UnknownDispatchTriple,
                None,
                None,
            );
        }
    };
    let mut metadata = object.clone();
    metadata.remove("payloadBase64");
    let metadata_bytes = canonical_json(&Value::Object(metadata)).into_bytes();
    if metadata_bytes.len() as u64 > metadata_limit {
        return parser_error(
            BootstrapV2ParityErrorCode::FrameMetadataLimitExceeded,
            Some(metadata_bytes.len() as u64),
            Some(metadata_limit),
        );
    }
    let matches: Vec<&Value> = match catalog_routes(&catalog) {
        Some(routes) => routes
            .iter()
            .filter(|route| {
                route.get("frameKind").and_then(Value::as_str) == Some(frame_kind)
                    && route.get("schemaId").and_then(Value::as_str) == Some(schema_id)
                    && route.get("encoding").and_then(Value::as_str) == Some(encoding)
            })
            .collect(),
        None => {
            return parser_error(
                BootstrapV2ParityErrorCode::UnknownDispatchTriple,
                None,
                None,
            );
        }
    };
    if matches.is_empty() {
        return parser_error(
            BootstrapV2ParityErrorCode::UnknownDispatchTriple,
            None,
            None,
        );
    }
    if matches.len() > 1 {
        return parser_error(
            BootstrapV2ParityErrorCode::AmbiguousDispatchTriple,
            None,
            None,
        );
    }
    let route = matches[0];
    let registration_id = match route.get("registrationId").and_then(Value::as_str) {
        Some(value) => value,
        None => {
            return parser_error(
                BootstrapV2ParityErrorCode::DuplicateConceptualRegistration,
                None,
                None,
            );
        }
    };
    let registration = match find_registration_by_id(&catalog, registration_id) {
        Some(value) => value,
        None => {
            return parser_error(
                BootstrapV2ParityErrorCode::DuplicateConceptualRegistration,
                None,
                None,
            );
        }
    };
    if matches!(encoding, "CanonicalYaml" | "ExactSourceYaml") {
        return parser_error(
            BootstrapV2ParityErrorCode::SourceFormatNotImplemented,
            None,
            None,
        );
    }
    let payload_base64 = match object.get("payloadBase64").and_then(Value::as_str) {
        Some(value) => value,
        None => return parser_error(BootstrapV2ParityErrorCode::Base64SyntaxInvalid, None, None),
    };
    let payload = match canonical_base64(payload_base64) {
        Some(value) => value,
        None => return parser_error(BootstrapV2ParityErrorCode::Base64SyntaxInvalid, None, None),
    };
    let decoded_length = object.get("decodedLength").and_then(Value::as_u64);
    if decoded_length != Some(payload.len() as u64) {
        return parser_error(
            BootstrapV2ParityErrorCode::DecodedLengthMismatch,
            Some(payload.len() as u64),
            decoded_length,
        );
    }
    if object.get("payloadSha256").and_then(Value::as_str) != Some(sha256_hex(&payload).as_str()) {
        return parser_error(BootstrapV2ParityErrorCode::DigestMismatch, None, None);
    }
    let value = match strict_json(&payload) {
        Some(value) => value,
        None => return parser_error(BootstrapV2ParityErrorCode::JsonSyntaxInvalid, None, None),
    };
    if encoding == "CanonicalJson"
        && std::str::from_utf8(&payload).ok() != Some(canonical_json(&value).as_str())
    {
        return parser_error(
            BootstrapV2ParityErrorCode::CanonicalJsonMismatch,
            None,
            None,
        );
    }
    let schema = match schema_for_registration(&catalog, registration) {
        Some(schema) => schema,
        None => {
            return parser_error(
                BootstrapV2ParityErrorCode::SchemaClosedShapeViolation,
                None,
                None,
            );
        }
    };
    let schema_errors = schema_errors(&value, &schema);
    if !schema_errors.is_empty() {
        return parser_candidates(&schema_errors).unwrap_or_else(|| {
            parser_error(
                BootstrapV2ParityErrorCode::SchemaClosedShapeViolation,
                None,
                None,
            )
        });
    }
    let mut measurements = Vec::new();
    if let Some(cap_id) = registration.get("directCapId").and_then(Value::as_str) {
        measurements.push(ParserMeasurement {
            cap_id: cap_id.to_string(),
            observed: payload.len() as u64,
            direct: true,
        });
    }
    if let Some(rejected) = parse_encoded_inner(&catalog, registration, &value, &mut measurements) {
        return rejected;
    }
    let source_format = match source_format_from_str(encoding) {
        Some(value) => value,
        None => return parser_error(BootstrapV2ParityErrorCode::SourceFormatMismatch, None, None),
    };
    let canonical_json_bytes = canonical_json(&value).into_bytes();
    BootstrapV2ArtifactResultForParity::Parsed {
        artifact: ParsedBootstrapV2ArtifactForParity {
            tag: "JsonData",
            resolved_registration_id: registration_id.to_string(),
            source_format,
            frame_bytes: frame_bytes.to_vec(),
            exact_payload_sha256: sha256_hex(&payload),
            exact_payload_bytes: payload,
            json_value: value,
            canonical_json_sha256: sha256_hex(&canonical_json_bytes),
            canonical_json_bytes,
            measurements,
            semantic_authority: false,
        },
        semantic_authority: false,
    }
}

fn parser_candidates(
    codes: &[BootstrapV2ParityErrorCode],
) -> Option<BootstrapV2ArtifactResultForParity> {
    let candidates: Vec<ErrorCandidate> = codes
        .iter()
        .map(|code| ErrorCandidate {
            code: *code,
            observed: None,
            limit: None,
        })
        .collect();
    select_parity_error("parse", &candidates).map(artifact_rejected)
}

fn catalog_routes(catalog: &Value) -> Option<&Vec<Value>> {
    catalog
        .pointer("/catalogRegistrations/dispatchRoutes")?
        .as_array()
}

fn catalog_registrations(catalog: &Value) -> Option<&Vec<Value>> {
    catalog
        .pointer("/catalogRegistrations/registrations")?
        .as_array()
}

fn find_registration_by_id<'a>(catalog: &'a Value, registration_id: &str) -> Option<&'a Value> {
    catalog_registrations(catalog)?.iter().find(|registration| {
        registration.get("registrationId").and_then(Value::as_str) == Some(registration_id)
    })
}

fn find_registration_by_schema<'a>(catalog: &'a Value, schema_id: &str) -> Option<&'a Value> {
    let mut matches = catalog_registrations(catalog)?
        .iter()
        .filter(|registration| {
            registration.get("schemaId").and_then(Value::as_str) == Some(schema_id)
        });
    let first = matches.next()?;
    if matches.next().is_some() {
        None
    } else {
        Some(first)
    }
}

fn cap_limit(catalog: &Value, cap_id: &str) -> Option<u64> {
    catalog
        .pointer("/capsCounts/rows")?
        .as_array()?
        .iter()
        .find(|row| row.get("capId").and_then(Value::as_str) == Some(cap_id))?
        .get("inclusiveLimitBytes")?
        .as_u64()
}

fn canonical_base64(value: &str) -> Option<Vec<u8>> {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(value)
        .ok()?;
    if base64::engine::general_purpose::STANDARD.encode(&decoded) == value {
        Some(decoded)
    } else {
        None
    }
}

fn strict_json(bytes: &[u8]) -> Option<Value> {
    let source = std::str::from_utf8(bytes).ok()?;
    if !scan_json_collecting(source).is_empty() {
        return None;
    }
    serde_json::from_str(source).ok()
}

fn json_type_matches(value: &Value, expected: &str) -> bool {
    match expected {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        "number" => value.is_number(),
        "integer" => value.as_f64().is_some_and(|number| {
            number.is_finite() && number.fract() == 0.0 && number.abs() <= MAX_SAFE_INTEGER
        }),
        _ => false,
    }
}

fn referenced_schema<'a>(schema: &'a Value, root: &'a Value) -> Option<&'a Value> {
    let reference = schema.get("$ref")?.as_str()?;
    let (definitions, name) = reference
        .strip_prefix("#/definitions/")
        .map(|name| ("definitions", name))
        .or_else(|| {
            reference
                .strip_prefix("#/$defs/")
                .map(|name| ("$defs", name))
        })?;
    root.pointer(&format!("/{definitions}/{name}"))
}

fn collect_schema_candidates(
    value: &Value,
    schema: &Value,
    root: &Value,
    candidates: &mut Vec<BootstrapV2ParityErrorCode>,
) {
    if schema.get("$ref").is_some() {
        if let Some(reference) = referenced_schema(schema, root) {
            collect_schema_candidates(value, reference, root, candidates);
        } else {
            // The schema-set integrity test proves this branch is unreachable for
            // checked-in schemas. Keep the parser total if a future catalog loses
            // a local reference.
            candidates.push(BootstrapV2ParityErrorCode::SchemaClosedShapeViolation);
        }
        return;
    }
    if let Some(expected) = schema.get("type").and_then(Value::as_str) {
        if !json_type_matches(value, expected) {
            candidates.push(BootstrapV2ParityErrorCode::SchemaTypeMismatch);
        }
    } else if let Some(types) = schema.get("type").and_then(Value::as_array)
        && !types
            .iter()
            .filter_map(Value::as_str)
            .any(|expected| json_type_matches(value, expected))
    {
        candidates.push(BootstrapV2ParityErrorCode::SchemaTypeMismatch);
    }
    if let Some(expected) = schema.get("const")
        && canonical_json(value) != canonical_json(expected)
    {
        candidates.push(BootstrapV2ParityErrorCode::SchemaConstMismatch);
    }
    if let Some(values) = schema.get("enum").and_then(Value::as_array)
        && !values
            .iter()
            .any(|expected| canonical_json(value) == canonical_json(expected))
    {
        candidates.push(BootstrapV2ParityErrorCode::SchemaEnumMismatch);
    }
    if let Some(text) = value.as_str() {
        let length = text.chars().count() as u64;
        if schema
            .get("minLength")
            .and_then(Value::as_u64)
            .is_some_and(|minimum| length < minimum)
            || schema
                .get("maxLength")
                .and_then(Value::as_u64)
                .is_some_and(|maximum| length > maximum)
        {
            candidates.push(BootstrapV2ParityErrorCode::SchemaRangeMismatch);
        }
    }
    if let Some(number) = value.as_f64()
        && (schema
            .get("minimum")
            .and_then(Value::as_f64)
            .is_some_and(|minimum| number < minimum)
            || schema
                .get("maximum")
                .and_then(Value::as_f64)
                .is_some_and(|maximum| number > maximum))
    {
        candidates.push(BootstrapV2ParityErrorCode::SchemaRangeMismatch);
    }
    if let Some(array) = value.as_array() {
        let length = array.len() as u64;
        if schema
            .get("minItems")
            .and_then(Value::as_u64)
            .is_some_and(|minimum| length < minimum)
            || schema
                .get("maxItems")
                .and_then(Value::as_u64)
                .is_some_and(|maximum| length > maximum)
        {
            candidates.push(BootstrapV2ParityErrorCode::SchemaArrayCountMismatch);
        }
        if schema.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
            let mut seen = HashSet::new();
            for item in array {
                if !seen.insert(canonical_json(item)) {
                    candidates.push(BootstrapV2ParityErrorCode::SchemaArrayOrderMismatch);
                    break;
                }
            }
        }
        match schema.get("items") {
            Some(Value::Array(items)) => {
                for (index, item) in array.iter().enumerate().take(items.len()) {
                    collect_schema_candidates(item, &items[index], root, candidates);
                }
                if schema.get("additionalItems").and_then(Value::as_bool) == Some(false)
                    && array.len() > items.len()
                {
                    candidates.push(BootstrapV2ParityErrorCode::SchemaArrayCountMismatch);
                }
                if let Some(additional) = schema
                    .get("additionalItems")
                    .filter(|additional| additional.is_object())
                {
                    for item in array.iter().skip(items.len()) {
                        collect_schema_candidates(item, additional, root, candidates);
                    }
                }
            }
            Some(items) if items.is_object() => {
                for item in array {
                    collect_schema_candidates(item, items, root, candidates);
                }
            }
            _ => {}
        }
    }
    if let Some(object) = value.as_object() {
        let properties = schema.get("properties").and_then(Value::as_object);
        let length = object.len() as u64;
        if schema
            .get("minProperties")
            .and_then(Value::as_u64)
            .is_some_and(|minimum| length < minimum)
            || schema
                .get("maxProperties")
                .and_then(Value::as_u64)
                .is_some_and(|maximum| length > maximum)
        {
            candidates.push(BootstrapV2ParityErrorCode::SchemaClosedShapeViolation);
        }
        if let Some(property_names) = schema.get("propertyNames") {
            for name in object.keys() {
                collect_schema_candidates(
                    &Value::String(name.clone()),
                    property_names,
                    root,
                    candidates,
                );
            }
        }
        if let Some(required) = schema.get("required").and_then(Value::as_array) {
            for name in required.iter().filter_map(Value::as_str) {
                if !object.contains_key(name) {
                    candidates.push(BootstrapV2ParityErrorCode::SchemaClosedShapeViolation);
                }
            }
        }
        if schema.get("additionalProperties").and_then(Value::as_bool) == Some(false) {
            for name in object.keys() {
                if !properties.is_some_and(|properties| properties.contains_key(name)) {
                    candidates.push(BootstrapV2ParityErrorCode::SchemaClosedShapeViolation);
                }
            }
        }
        if let Some(properties) = properties {
            for (name, property_schema) in properties {
                if let Some(property) = object.get(name) {
                    collect_schema_candidates(property, property_schema, root, candidates);
                }
            }
        }
    }
    if let Some(branches) = schema.get("allOf").and_then(Value::as_array) {
        for branch in branches {
            collect_schema_candidates(value, branch, root, candidates);
        }
    }
    if let Some(branches) = schema.get("anyOf").and_then(Value::as_array) {
        let mut branch_errors = Vec::new();
        let mut valid = false;
        for branch in branches {
            let mut errors = Vec::new();
            collect_schema_candidates(value, branch, root, &mut errors);
            valid |= errors.is_empty();
            branch_errors.extend(errors);
        }
        if !valid {
            candidates.extend(branch_errors);
        }
    }
    if let Some(branches) = schema.get("oneOf").and_then(Value::as_array) {
        let mut branch_errors = Vec::new();
        let mut valid_count = 0usize;
        for branch in branches {
            let mut errors = Vec::new();
            collect_schema_candidates(value, branch, root, &mut errors);
            if errors.is_empty() {
                valid_count += 1;
            }
            branch_errors.extend(errors);
        }
        if valid_count == 0 {
            candidates.extend(branch_errors);
        }
        if valid_count > 1 {
            candidates.push(BootstrapV2ParityErrorCode::SchemaEnumMismatch);
        }
    }
}

fn schema_errors(value: &Value, schema: &Value) -> Vec<BootstrapV2ParityErrorCode> {
    let mut candidates = Vec::new();
    collect_schema_candidates(value, schema, schema, &mut candidates);
    if candidates.is_empty()
        && !jsonschema::validator_for(schema)
            .map(|validator| validator.is_valid(value))
            .unwrap_or(false)
    {
        candidates.push(BootstrapV2ParityErrorCode::SchemaPatternMismatch);
    }
    candidates
}

fn existing_v1_schema(catalog: &Value, schema_id: &str) -> Value {
    let binding = catalog
        .pointer("/existingV1Bindings/rows")
        .and_then(Value::as_array)
        .and_then(|rows| {
            rows.iter()
                .find(|binding| binding.get("schemaId").and_then(Value::as_str) == Some(schema_id))
        });
    let binding_id = binding
        .and_then(|row| row.get("bindingId"))
        .and_then(Value::as_str)
        .unwrap_or(schema_id);
    let repository_path = binding
        .and_then(|row| row.get("repositoryPath"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let embedded = aimock_bootstrap_v2_registry::CHAOS_AIMOCK_BOOTSTRAP_V2_EXISTING_V1_BINDINGS
        .iter()
        .find(|row| row.schema_id == schema_id && row.repository_path == repository_path)
        .unwrap_or_else(|| {
            panic!("existing-v1 schema binding {binding_id} has no embedded content")
        });
    if embedded.content.is_empty() {
        panic!("existing-v1 schema binding {binding_id} has no embedded content");
    }
    if sha256_hex(embedded.content.as_bytes()) != embedded.raw_file_sha256 {
        panic!("existing-v1 schema binding {binding_id} has an embedded hash mismatch");
    }
    let schema: Value = serde_json::from_str(embedded.content).unwrap_or_else(|_| {
        panic!("existing-v1 schema binding {binding_id} has invalid embedded JSON")
    });
    if !schema.is_object() {
        panic!("existing-v1 schema binding {binding_id} has a non-object embedded schema");
    }
    schema
}

fn schema_for_registration(catalog: &Value, registration: &Value) -> Option<Value> {
    let registration_id = registration.get("registrationId")?.as_str()?;
    let schema_id = match registration.get("schemaId")?.as_str() {
        Some(schema_id) => schema_id,
        None if matches!(
            registration_id,
            "wire.post-append-acceptance-carrier" | "wire.post-append-refusal-carrier"
        ) =>
        {
            "chaos.canonical-bytes/v2"
        }
        None => return None,
    };
    match registration.get("validationMode")?.as_str()? {
        "GeneratedClosedSchema" => catalog
            .pointer("/schemaDefinitions/rows")?
            .as_array()?
            .iter()
            .find(|row| row.get("schemaId").and_then(Value::as_str) == Some(schema_id))?
            .get("draft07Schema")
            .cloned(),
        "ExistingV1Binding" => Some(existing_v1_schema(catalog, schema_id)),
        "PureNonSchemaValidator"
            if matches!(
                registration_id,
                "wire.post-append-acceptance-carrier" | "wire.post-append-refusal-carrier"
            ) =>
        {
            catalog
                .pointer("/schemaDefinitions/rows")?
                .as_array()?
                .iter()
                .find(|row| row.get("schemaId").and_then(Value::as_str) == Some(schema_id))?
                .get("draft07Schema")
                .cloned()
        }
        _ => None,
    }
}

fn pointer_value<'a>(
    value: &'a Value,
    absolute_path: &str,
    enclosing_route: &str,
) -> Option<&'a Value> {
    let suffix = absolute_path.strip_prefix(enclosing_route)?;
    if suffix.is_empty() {
        Some(value)
    } else if suffix.starts_with('/') {
        value.pointer(suffix)
    } else {
        None
    }
}

fn source_format_from_str(value: &str) -> Option<BootstrapV2SourceFormatForParity> {
    match value {
        "CanonicalJson" => Some(BootstrapV2SourceFormatForParity::CanonicalJson),
        "CanonicalYaml" => Some(BootstrapV2SourceFormatForParity::CanonicalYaml),
        "ExactSourceJson" => Some(BootstrapV2SourceFormatForParity::ExactSourceJson),
        "ExactSourceYaml" => Some(BootstrapV2SourceFormatForParity::ExactSourceYaml),
        "OpaqueBinary" => Some(BootstrapV2SourceFormatForParity::OpaqueBinary),
        _ => None,
    }
}

fn parse_encoded_inner(
    catalog: &Value,
    parent: &Value,
    parent_value: &Value,
    measurements: &mut Vec<ParserMeasurement>,
) -> Option<BootstrapV2ArtifactResultForParity> {
    let enclosing_route = parent.get("enclosingRoute")?.as_str()?;
    let routes = parent.get("encodedInnerRoutes")?.as_array()?;
    let mut index = 0usize;
    while index < routes.len() {
        let first = &routes[index];
        let logical_path = first.get("logicalPath")?.as_str()?;
        let route_kind = first.get("routeKind")?.as_str()?;
        let mut group = vec![first];
        index += 1;
        while index < routes.len()
            && routes[index].get("logicalPath").and_then(Value::as_str) == Some(logical_path)
            && routes[index].get("routeKind").and_then(Value::as_str) == Some(route_kind)
        {
            group.push(&routes[index]);
            index += 1;
        }
        let encoded = match pointer_value(parent_value, logical_path, enclosing_route) {
            Some(value) => value,
            None => {
                return Some(parser_error(
                    BootstrapV2ParityErrorCode::EncodedInnerParseRejected,
                    None,
                    None,
                ));
            }
        };
        if route_kind == "ExternalStandard" {
            continue;
        }
        let (bytes, child_schema_id, child_encoding) = if route_kind == "Base64DecodedJson" {
            let text = match encoded.as_str() {
                Some(text) => text,
                None => {
                    return Some(parser_error(
                        BootstrapV2ParityErrorCode::EncodedInnerParseRejected,
                        None,
                        None,
                    ));
                }
            };
            let bytes = match canonical_base64(text) {
                Some(bytes) => bytes,
                None => {
                    return Some(parser_error(
                        BootstrapV2ParityErrorCode::EncodedInnerParseRejected,
                        None,
                        None,
                    ));
                }
            };
            let schema_id = match first.get("schemaId").and_then(Value::as_str) {
                Some(schema_id) => schema_id,
                None => {
                    return Some(parser_error(
                        BootstrapV2ParityErrorCode::EncodedInnerParseRejected,
                        None,
                        None,
                    ));
                }
            };
            (
                bytes,
                schema_id,
                BootstrapV2SourceFormatForParity::ExactSourceJson,
            )
        } else {
            let object = match encoded.as_object() {
                Some(object) => object,
                None => {
                    return Some(parser_error(
                        BootstrapV2ParityErrorCode::EncodedInnerParseRejected,
                        None,
                        None,
                    ));
                }
            };
            let bytes = match object
                .get("bytesBase64")
                .and_then(Value::as_str)
                .and_then(canonical_base64)
            {
                Some(bytes) => bytes,
                None => {
                    return Some(parser_error(
                        BootstrapV2ParityErrorCode::EncodedInnerParseRejected,
                        None,
                        None,
                    ));
                }
            };
            if object.get("byteLength").and_then(Value::as_u64) != Some(bytes.len() as u64) {
                return Some(parser_error(
                    BootstrapV2ParityErrorCode::EncodedInnerParseRejected,
                    None,
                    None,
                ));
            }
            if object.get("sha256").and_then(Value::as_str) != Some(sha256_hex(&bytes).as_str()) {
                return Some(parser_error(
                    BootstrapV2ParityErrorCode::EncodedInnerDigestMismatch,
                    None,
                    None,
                ));
            }
            let schema_id = match object.get("schemaId").and_then(Value::as_str) {
                Some(schema_id) => schema_id,
                None => {
                    return Some(parser_error(
                        BootstrapV2ParityErrorCode::EncodedInnerParseRejected,
                        None,
                        None,
                    ));
                }
            };
            let encoding = match object
                .get("encoding")
                .and_then(Value::as_str)
                .and_then(source_format_from_str)
            {
                Some(encoding) => encoding,
                None => {
                    return Some(parser_error(
                        BootstrapV2ParityErrorCode::EncodedInnerParseRejected,
                        None,
                        None,
                    ));
                }
            };
            (bytes, schema_id, encoding)
        };
        let matching_routes = group
            .iter()
            .filter(|route| route.get("schemaId").and_then(Value::as_str) == Some(child_schema_id))
            .count();
        if matching_routes != 1 {
            return Some(parser_error(
                BootstrapV2ParityErrorCode::RecursiveInnerOrderMismatch,
                None,
                None,
            ));
        }
        let child = match find_registration_by_schema(catalog, child_schema_id) {
            Some(child) => child,
            None => {
                return Some(parser_error(
                    BootstrapV2ParityErrorCode::EncodedInnerParseRejected,
                    None,
                    None,
                ));
            }
        };
        let expected_encoding = match child
            .get("encoding")
            .and_then(Value::as_str)
            .and_then(source_format_from_str)
        {
            Some(encoding) => encoding,
            None => {
                return Some(parser_error(
                    BootstrapV2ParityErrorCode::EncodedInnerParseRejected,
                    None,
                    None,
                ));
            }
        };
        if expected_encoding != child_encoding
            || !matches!(
                expected_encoding,
                BootstrapV2SourceFormatForParity::CanonicalJson
                    | BootstrapV2SourceFormatForParity::ExactSourceJson
            )
        {
            return Some(parser_error(
                BootstrapV2ParityErrorCode::EncodedInnerParseRejected,
                None,
                None,
            ));
        }
        // Opaque external bytes are carried without parsing their content. The canonical
        // wrapper, declared byte length, and digest are verified above.
        if child.get("validationMode").and_then(Value::as_str) == Some("OpaqueExternalBytes") {
            if let Some(cap_id) = child.get("directCapId").and_then(Value::as_str) {
                measurements.push(ParserMeasurement {
                    cap_id: cap_id.to_string(),
                    observed: bytes.len() as u64,
                    direct: false,
                });
            }
            continue;
        }
        let child_value = match strict_json(&bytes) {
            Some(value) => value,
            None => {
                return Some(parser_error(
                    BootstrapV2ParityErrorCode::EncodedInnerParseRejected,
                    None,
                    None,
                ));
            }
        };
        if expected_encoding == BootstrapV2SourceFormatForParity::CanonicalJson
            && std::str::from_utf8(&bytes).ok() != Some(canonical_json(&child_value).as_str())
        {
            return Some(parser_error(
                BootstrapV2ParityErrorCode::EncodedInnerParseRejected,
                None,
                None,
            ));
        }
        let schema = match schema_for_registration(catalog, child) {
            Some(schema) => schema,
            None => {
                return Some(parser_error(
                    BootstrapV2ParityErrorCode::EncodedInnerParseRejected,
                    None,
                    None,
                ));
            }
        };
        if !schema_errors(&child_value, &schema).is_empty() {
            return Some(parser_error(
                BootstrapV2ParityErrorCode::EncodedInnerParseRejected,
                None,
                None,
            ));
        }
        if route_kind == "AdmissionSignedFrameRecipe"
            && child_value
                .get("actionKind")
                .and_then(Value::as_str)
                .is_some()
            && parent_value.get("recordKind") != child_value.get("actionKind")
        {
            return Some(parser_error(
                BootstrapV2ParityErrorCode::EncodedInnerDiscriminatorMismatch,
                None,
                None,
            ));
        }
        if let Some(cap_id) = child.get("directCapId").and_then(Value::as_str) {
            measurements.push(ParserMeasurement {
                cap_id: cap_id.to_string(),
                observed: bytes.len() as u64,
                direct: false,
            });
        }
        if let Some(rejected) = parse_encoded_inner(catalog, child, &child_value, measurements) {
            return Some(rejected);
        }
    }
    None
}
