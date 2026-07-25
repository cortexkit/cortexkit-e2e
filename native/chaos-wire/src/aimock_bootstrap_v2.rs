//! Bootstrap-v2 contract foundation — canonicalization parity surface (Rust).
//!
//! This module is the Rust mirror of the TypeScript parity surface in
//! src/chaos/aimock-bootstrap-v2-schema.ts. It
//! provides the format-independent deterministic error framework and the standalone
//! canonicalization operation for the JSON and opaque-binary source formats. It is
//! intentionally NOT the complete parity ABI: the artifact parser, the cap
//! enforcer, and the recursive encoded-inner routes are delivered by later stages,
//! while the YAML source formats are deferred as unreachable-by-catalog (see the
//! YAML note below) and are not implemented by any later stage of this campaign.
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

use serde_json::Value;
use sha2::{Digest, Sha256};

/// The embedded generated catalog bytes (single source of truth for all
/// registration/schema/encoding/policy/cap/error data). Parsed privately below.
const CATALOG_JSON: &str = include_str!("../aimock-bootstrap-v2-schema-catalog.json");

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
