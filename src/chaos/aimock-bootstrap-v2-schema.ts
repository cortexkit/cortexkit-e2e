/**
 * Bootstrap-v2 contract foundation — canonicalization parity surface (TypeScript).
 *
 * Provides the format-independent deterministic error framework and the standalone
 * canonicalization operation for the JSON and opaque-binary source formats. This is
 * intentionally NOT the complete parity ABI: the artifact parser, the cap enforcer,
 * and the recursive encoded-inner routes are not implemented here, and the YAML
 * source formats are deferred as unreachable-by-catalog (see the YAML note below).
 * The Rust module native/chaos-wire/src/aimock_bootstrap_v2.rs mirrors this surface
 * and must agree with it byte-for-byte and error-for-error.
 *
 * Every result arm carries the literal `semanticAuthority: false`. Nothing this
 * module produces grants semantic validity, promotion, or authority; it only
 * parses and canonicalizes bytes and reports deterministic, language-neutral
 * errors.
 *
 * The 58-code error vocabulary, the stage/path/validation ordinals, and the
 * minimum-selection rule come from the generated catalog bytes (single source of
 * truth). This module parses those embedded bytes privately into typed lookups;
 * it never re-declares the catalog data as typed constants.
 */

import { createHash } from "node:crypto";
import { CHAOS_AIMOCK_BOOTSTRAP_V2_CATALOG_JSON } from "./aimock-bootstrap-v2-schema-registry.generated";

// ---------------------------------------------------------------------------
// Closed ABI types (taken verbatim from parity-abi.v1.json)
// ---------------------------------------------------------------------------

/**
 * The closed set of source formats. The enum has exactly five members and stays
 * closed. The two YAML members are declared for ABI closure but are unreachable
 * by catalog in this campaign (see `assertYamlFormatReachable`).
 */
export type BootstrapV2SourceFormatForParity =
  | "CanonicalJson"
  | "CanonicalYaml"
  | "ExactSourceJson"
  | "ExactSourceYaml"
  | "OpaqueBinary";

/**
 * The closed 58-code parity error vocabulary from parity-abi.v1.json. A result
 * arm never carries a code outside this set.
 */
export type BootstrapV2ParityErrorCode =
  | "AggregateLimitExceeded"
  | "AmbiguousDispatchTriple"
  | "ArtifactRawFrameLimitExceeded"
  | "Base64NonCanonical"
  | "Base64SyntaxInvalid"
  | "CanonicalJsonMismatch"
  | "CanonicalYamlMismatch"
  | "CapObservedInvalid"
  | "DecodedLengthMismatch"
  | "DigestMismatch"
  | "DuplicateConceptualRegistration"
  | "DuplicateDispatchTriple"
  | "DuplicateJsonKey"
  | "DuplicateYamlKey"
  | "EncodedInnerCapExceeded"
  | "EncodedInnerDigestMismatch"
  | "EncodedInnerDiscriminatorMismatch"
  | "EncodedInnerParseRejected"
  | "FrameCountOutOfRange"
  | "FrameDispatchMismatch"
  | "FrameMetadataLimitExceeded"
  | "FramePayloadLimitExceeded"
  | "FramePrefixLengthInvalid"
  | "FramePrefixPayloadMismatch"
  | "IntegerNotSafe"
  | "JsonForbiddenLoneSurrogate"
  | "JsonInvalidUtf8"
  | "JsonSyntaxInvalid"
  | "JsonTopLevelKindInvalid"
  | "MissingRequiredProperty"
  | "NonCanonicalNumber"
  | "RecursiveInnerOrderMismatch"
  | "SchemaArrayCountMismatch"
  | "SchemaArrayOrderMismatch"
  | "SchemaClosedShapeViolation"
  | "SchemaConstMismatch"
  | "SchemaDigestAliasMismatch"
  | "SchemaEnumMismatch"
  | "SchemaPatternMismatch"
  | "SchemaRangeMismatch"
  | "SchemaTypeMismatch"
  | "SourceBytesMismatch"
  | "SourceFormatMismatch"
  | "SourceFormatNotImplemented"
  | "TrailingFrameForbidden"
  | "TransportAggregateLimitExceeded"
  | "UnexpectedFrame"
  | "UnexpectedProperty"
  | "UnknownDispatchTriple"
  | "V1BootstrapWrapperRejected"
  | "YamlAliasForbidden"
  | "YamlAnchorForbidden"
  | "YamlCustomTagForbidden"
  | "YamlInvalidUtf8"
  | "YamlMergeKeyForbidden"
  | "YamlNonJsonScalarForbidden"
  | "YamlParserDifferential"
  | "YamlSyntaxInvalid";

/**
 * A normalized parity error. `code` and `path` are always present; `observed`
 * and `limit` are nonnegative safe integers present only when the selected
 * validation-errors row explicitly allows them. Free-form parser/validator
 * diagnostic text is never parity output and is discarded.
 */
export interface BootstrapV2ParityError {
  readonly code: BootstrapV2ParityErrorCode;
  readonly path: string;
  readonly observed?: number;
  readonly limit?: number;
}

/**
 * The closed canonicalization result. `Canonicalized` carries the RFC 8785 bytes
 * (or exact retained bytes for OpaqueBinary) and their SHA-256; `Rejected`
 * carries the selected parity error. Both arms assert size/shape only and carry
 * `semanticAuthority: false`.
 */
export type BootstrapV2CanonicalizationResultForParity =
  | {
      readonly tag: "Canonicalized";
      readonly canonicalBytes: Uint8Array;
      readonly canonicalSha256: string;
      readonly semanticAuthority: false;
    }
  | {
      readonly tag: "Rejected";
      readonly error: BootstrapV2ParityError;
      readonly semanticAuthority: false;
    };

// ---------------------------------------------------------------------------
// Frame accounting bounds (from caps-counts.v1.json / design interfaces)
// ---------------------------------------------------------------------------

/**
 * Inclusive standalone raw-source byte bound. Standalone canonicalization
 * accepts source bytes up to and including this length and rejects at one byte
 * above it (2,097,153). This is the canonical-frame-payload boundary
 * (`cap.frame.bootstrap-v2-payload`).
 */
const STANDALONE_RAW_SOURCE_INCLUSIVE_LIMIT = 2_097_152;

// ---------------------------------------------------------------------------
// Error framework: parsed privately from the embedded generated catalog bytes.
// ---------------------------------------------------------------------------

type ParityOperation = "canonicalize" | "parse" | "cap" | "future-private-transport";

interface ValidationErrorRow {
  readonly errorCode: BootstrapV2ParityErrorCode;
  readonly stageOrdinal: number;
  readonly propertyOrdinal: number;
  readonly logicalPathOrdinal: number;
  readonly validationOrdinal: number;
  readonly encodedInnerOrdinal: number;
  readonly path: string;
  readonly applicableOperations: readonly ParityOperation[];
  readonly allowsObserved: boolean;
  readonly allowsLimit: boolean;
}

interface ParsedErrorTable {
  readonly rowsByCode: ReadonlyMap<string, ValidationErrorRow>;
}

let cachedErrorTable: ParsedErrorTable | null = null;

/**
 * Parse the embedded generated catalog bytes into the validation-error row
 * table. The catalog is the single source of truth for ordinals, paths, and
 * field allowances; this function reads it once and memoizes the typed lookup.
 * It deliberately extracts only the error rows so the framework stays
 * format-independent and free of any registration/schema assumption.
 */
function errorTable(): ParsedErrorTable {
  if (cachedErrorTable !== null) return cachedErrorTable;
  const catalog = JSON.parse(CHAOS_AIMOCK_BOOTSTRAP_V2_CATALOG_JSON) as {
    validationErrors?: { errorRows?: ReadonlyArray<Record<string, unknown>> };
  };
  const errorRows = catalog.validationErrors?.errorRows;
  if (!Array.isArray(errorRows)) {
    throw new Error("bootstrap-v2 catalog is missing validationErrors.errorRows");
  }
  const rowsByCode = new Map<string, ValidationErrorRow>();
  for (const raw of errorRows) {
    const row: ValidationErrorRow = {
      errorCode: raw.errorCode as BootstrapV2ParityErrorCode,
      stageOrdinal: raw.stageOrdinal as number,
      propertyOrdinal: raw.propertyOrdinal as number,
      logicalPathOrdinal: raw.logicalPathOrdinal as number,
      validationOrdinal: raw.validationOrdinal as number,
      encodedInnerOrdinal: raw.encodedInnerOrdinal as number,
      path: raw.path as string,
      applicableOperations: raw.applicableOperations as readonly ParityOperation[],
      allowsObserved: raw.allowsObserved as boolean,
      allowsLimit: raw.allowsLimit as boolean,
    };
    rowsByCode.set(row.errorCode, row);
  }
  cachedErrorTable = { rowsByCode };
  return cachedErrorTable;
}

/**
 * A candidate error before selection: a row code plus the concrete observed/limit
 * measurements (if any) captured at the active stage. The path and ordinals come
 * from the row, not from the candidate, so library diagnostic order/text never
 * influences selection.
 */
interface ErrorCandidate {
  readonly code: BootstrapV2ParityErrorCode;
  readonly observed?: number;
  readonly limit?: number;
}

/**
 * Compare two error rows by the authoritative row sort key:
 * `(stageOrdinal, propertyOrdinal, logicalPathOrdinal, validationOrdinal,
 * encodedInnerOrdinal, errorCode)`. Numeric ordinals ascend; if every numeric
 * ordinal is equal the lexicographically smaller errorCode wins.
 */
function compareRows(left: ValidationErrorRow, right: ValidationErrorRow): number {
  if (left.stageOrdinal !== right.stageOrdinal) return left.stageOrdinal - right.stageOrdinal;
  if (left.propertyOrdinal !== right.propertyOrdinal) return left.propertyOrdinal - right.propertyOrdinal;
  if (left.logicalPathOrdinal !== right.logicalPathOrdinal) return left.logicalPathOrdinal - right.logicalPathOrdinal;
  if (left.validationOrdinal !== right.validationOrdinal) return left.validationOrdinal - right.validationOrdinal;
  if (left.encodedInnerOrdinal !== right.encodedInnerOrdinal) return left.encodedInnerOrdinal - right.encodedInnerOrdinal;
  if (left.errorCode < right.errorCode) return -1;
  if (left.errorCode > right.errorCode) return 1;
  return 0;
}

/**
 * Deterministic error selection. Filters the live candidates to the selected
 * operation, collapses conceptual duplicates (same code) to one, sorts by the
 * authoritative row sort key, and returns the first as a normalized
 * `BootstrapV2ParityError`. `observed`/`limit` are emitted only when the selected
 * row allows them. Returns null when no candidate applies.
 */
function selectParityError(operation: ParityOperation, candidates: readonly ErrorCandidate[]): BootstrapV2ParityError | null {
  const table = errorTable();
  const deduped = new Map<BootstrapV2ParityErrorCode, ErrorCandidate>();
  for (const candidate of candidates) {
    if (!deduped.has(candidate.code)) deduped.set(candidate.code, candidate);
  }
  const live: ErrorCandidate[] = [];
  for (const candidate of deduped.values()) {
    const row = table.rowsByCode.get(candidate.code);
    if (row === undefined) continue;
    if (!row.applicableOperations.includes(operation)) continue;
    live.push(candidate);
  }
  if (live.length === 0) return null;
  live.sort((a, b) => compareRows(table.rowsByCode.get(a.code)!, table.rowsByCode.get(b.code)!));
  const winner = live[0]!;
  const winnerRow = table.rowsByCode.get(winner.code)!;
  const error: { code: BootstrapV2ParityErrorCode; path: string; observed?: number; limit?: number } = {
    code: winner.code,
    path: winnerRow.path,
  };
  if (winnerRow.allowsObserved && winner.observed !== undefined) error.observed = winner.observed;
  if (winnerRow.allowsLimit && winner.limit !== undefined) error.limit = winner.limit;
  return error;
}

// ---------------------------------------------------------------------------
// SHA-256
// ---------------------------------------------------------------------------

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

// ---------------------------------------------------------------------------
// YAML fail-closed guard
// ---------------------------------------------------------------------------

/**
 * The two YAML source formats are declared for ABI closure but are
 * unreachable-by-catalog in this campaign. The three YAML dispatch routes
 * (`manifest-member.reviewed-broca-provenance`, `manifest-member.capability-manifest`,
 * `manifest-member.selected-values`) are deferred by ruling: CanonicalYaml source
 * equality would require reproducing the pinned npm `yaml@2.8.1` serializer bytes,
 * and no pinned Rust side exists, so the two ExactSourceYaml parser routes defer
 * alongside it to keep the YAML surface whole rather than half-implemented.
 * Implementing them is out of scope here and is expected to require its own
 * review of the serializer-equality problem above.
 *
 * These arms fail closed and can never yield a success result. canonicalize returns
 * a `Rejected` arm carrying `SourceFormatNotImplemented` for them. The code names an
 * absence in the implementation, not a defect in the input, so a well-formed YAML
 * source is not misrepresented by an input-defect code. Returning a closed ABI arm
 * (rather than throwing) keeps canonicalize total over the closed five-member
 * source-format enum: every declared member yields a result, never a throw.
 */
function yamlFormatRejected(
  sourceFormat: BootstrapV2SourceFormatForParity,
): BootstrapV2CanonicalizationResultForParity | null {
  if (sourceFormat !== "CanonicalYaml" && sourceFormat !== "ExactSourceYaml") return null;
  const selected = selectParityError("canonicalize", [{ code: "SourceFormatNotImplemented" }]);
  return rejected(selected ?? { code: "SourceFormatNotImplemented", path: "/sourceFormat" });
}

// ---------------------------------------------------------------------------
// Strict JSON scanning (collecting, deterministic)
// ---------------------------------------------------------------------------

type JsonIssue = "syntax" | "duplicate" | "lone-surrogate" | "unsafe-integer";

class JsonScanSignal extends Error {
  readonly kind: JsonIssue;

  constructor(kind: JsonIssue) {
    super(kind);
    this.kind = kind;
  }
}

const JSON_STRING_ESCAPES: Record<string, string> = {
  '"': '"',
  "\\": "\\",
  "/": "/",
  b: "\b",
  f: "\f",
  n: "\n",
  r: "\r",
  t: "\t",
};

/**
 * Walk one JSON string token starting at the opening quote, recording every
 * detectable violation (control character, malformed escape, unpaired surrogate)
 * into `issues` while ALWAYS advancing to the closing quote so the enclosing
 * structure scan can continue. Returns a best-effort decoded value (used for
 * duplicate-key detection on object keys) and the index just past the closing
 * quote. A lone surrogate is recorded but still contributes its code unit to the
 * value so two identical malformed keys are still recognized as duplicates.
 */
function scanStringToken(source: string, start: number, issues: Set<JsonIssue>): { end: number; value: string } {
  let index = start + 1;
  let value = "";
  while (index < source.length) {
    const code = source.charCodeAt(index);
    if (code === 0x22) return { end: index + 1, value };
    if (code < 0x20) {
      issues.add("syntax");
      index += 1;
      continue;
    }
    if (code !== 0x5c) {
      value += source[index];
      index += 1;
      continue;
    }
    index += 1;
    if (index >= source.length) {
      issues.add("syntax");
      return { end: index, value };
    }
    const escape = source[index] ?? "";
    if (escape === "u") {
      const hex = source.slice(index + 1, index + 5);
      if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
        issues.add("syntax");
        value += escape;
        index += 1;
        continue;
      }
      const codeUnit = Number.parseInt(hex, 16);
      index += 5;
      if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
        if (source.slice(index, index + 2) !== "\\u") {
          issues.add("lone-surrogate");
          value += String.fromCharCode(codeUnit);
          continue;
        }
        const lowHex = source.slice(index + 2, index + 6);
        if (!/^[dD][c-fC][0-9a-fA-F]{2}$/.test(lowHex)) {
          issues.add("lone-surrogate");
          value += String.fromCharCode(codeUnit);
          index += 2;
          continue;
        }
        value += String.fromCodePoint(0x10000 + ((codeUnit - 0xd800) << 10) + (Number.parseInt(lowHex, 16) - 0xdc00));
        index += 6;
      } else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
        issues.add("lone-surrogate");
        value += String.fromCharCode(codeUnit);
      } else {
        value += String.fromCharCode(codeUnit);
      }
      continue;
    }
    const replacement = JSON_STRING_ESCAPES[escape];
    if (replacement === undefined) {
      issues.add("syntax");
      value += escape;
      index += 1;
      continue;
    }
    value += replacement;
    index += 1;
  }
  issues.add("syntax");
  return { end: index, value };
}

/**
 * Scan a decoded JSON source and collect EVERY detectable violation rather than
 * stopping at the first. Both languages derive every candidate at the active
 * stage and then select the minimum by ordinal, so a single input may surface
 * several live candidates (for example a duplicate key and an unsafe integer in
 * the same object). A hard structural break records `syntax` and stops that
 * branch, since nothing reliable can be detected past a malformed structure.
 */
function scanJsonCollecting(source: string): Set<JsonIssue> {
  const issues = new Set<JsonIssue>();
  let index = 0;

  const whitespace = (): void => {
    while (index < source.length && /[\t\n\r ]/.test(source[index] ?? "")) index += 1;
  };

  const scanNumber = (): void => {
    const match = source.slice(index).match(/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/);
    const token = match?.[0];
    if (token === undefined || token === "") {
      issues.add("syntax");
      index += 1;
      return;
    }
    const parsed = Number(token);
    if (!Number.isFinite(parsed)) issues.add("unsafe-integer");
    else if (Number.isInteger(parsed) && !Number.isSafeInteger(parsed)) issues.add("unsafe-integer");
    index += token.length;
  };

  const value = (): void => {
    whitespace();
    const current = source[index];
    if (current === '"') {
      const parsed = scanStringToken(source, index, issues);
      index = parsed.end;
      return;
    }
    if (current === "{") {
      index += 1;
      whitespace();
      const keys = new Set<string>();
      if (source[index] === "}") {
        index += 1;
        return;
      }
      while (index < source.length) {
        whitespace();
        if (source[index] !== '"') {
          issues.add("syntax");
          return;
        }
        const key = scanStringToken(source, index, issues);
        if (keys.has(key.value)) issues.add("duplicate");
        keys.add(key.value);
        index = key.end;
        whitespace();
        if (source[index] !== ":") {
          issues.add("syntax");
          return;
        }
        index += 1;
        value();
        whitespace();
        if (source[index] === "}") {
          index += 1;
          return;
        }
        if (source[index] !== ",") {
          issues.add("syntax");
          return;
        }
        index += 1;
      }
      issues.add("syntax");
      return;
    }
    if (current === "[") {
      index += 1;
      whitespace();
      if (source[index] === "]") {
        index += 1;
        return;
      }
      while (index < source.length) {
        value();
        whitespace();
        if (source[index] === "]") {
          index += 1;
          return;
        }
        if (source[index] !== ",") {
          issues.add("syntax");
          return;
        }
        index += 1;
      }
      issues.add("syntax");
      return;
    }
    if (source.startsWith("true", index)) {
      index += 4;
      return;
    }
    if (source.startsWith("false", index)) {
      index += 5;
      return;
    }
    if (source.startsWith("null", index)) {
      index += 4;
      return;
    }
    scanNumber();
  };

  value();
  whitespace();
  if (index !== source.length) issues.add("syntax");
  return issues;
}

// ---------------------------------------------------------------------------
// RFC 8785 canonical JSON
// ---------------------------------------------------------------------------

type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };

/**
 * Serialize a JSON-data value to RFC 8785 canonical JSON: object keys sorted by
 * UTF-16 code units (the default JS string order), no insignificant whitespace,
 * and ES6 `Number::toString` number serialization (which `JSON.stringify`
 * produces, including normalizing `-0` to `0`). Strings use standard JSON
 * escaping and emit non-ASCII characters as literal UTF-8.
 */
function canonicalJson(value: JsonValue): string {
  if (value === null) return "null";
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((child) => canonicalJson(child)).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key] as JsonValue)}`).join(",")}}`;
}

/**
 * Assert a parsed value is closed JSON-data (no undefined, bigint, non-finite
 * number, or lone surrogate). After the collecting scan this always holds for a
 * structurally valid source; the guard keeps the canonicalizer safe regardless.
 */
function assertJsonData(value: unknown): asserts value is JsonValue {
  if (value === null || typeof value === "boolean" || typeof value === "string") return;
  if (typeof value === "number") {
    if (!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value))) {
      throw new JsonScanSignal("unsafe-integer");
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((child) => assertJsonData(child));
    return;
  }
  if (typeof value !== "object") throw new JsonScanSignal("syntax");
  for (const child of Object.values(value)) assertJsonData(child);
}

// ---------------------------------------------------------------------------
// Canonicalization
// ---------------------------------------------------------------------------

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

function rejected(error: BootstrapV2ParityError): BootstrapV2CanonicalizationResultForParity {
  return { tag: "Rejected", error, semanticAuthority: false };
}

function canonicalized(canonicalBytes: Uint8Array): BootstrapV2CanonicalizationResultForParity {
  return { tag: "Canonicalized", canonicalBytes, canonicalSha256: sha256Hex(canonicalBytes), semanticAuthority: false };
}

/**
 * Standalone canonicalization for parity. Enforces the standalone raw-source
 * bound, then dispatches on the closed source-format arm:
 * - OpaqueBinary succeeds by retaining the exact input bytes (no UTF-8 or
 *   semantic parse).
 * - CanonicalJson / ExactSourceJson apply the strict JSON grammar and emit
 *   RFC 8785 bytes. (Source-equality checking is a parser concern, not a
 *   standalone canonicalization concern, so it is not performed here.)
 * - CanonicalYaml / ExactSourceYaml fail closed (unreachable-by-catalog) with a
 *   `Rejected` arm carrying `SourceFormatNotImplemented`.
 *
 * Total over the closed source-format enum: every declared member returns a
 * `Canonicalized` or `Rejected` arm. Malformed, over-limit, and deferred-format
 * inputs all return a `Rejected` arm with the deterministically selected parity
 * error; canonicalize never throws on any input it accepts.
 */
export function canonicalizeBootstrapV2ForParity(
  sourceBytes: Uint8Array,
  sourceFormat: BootstrapV2SourceFormatForParity,
): BootstrapV2CanonicalizationResultForParity {
  // Standalone raw-source bound, enforced before any text allocation. This is the
  // universal byte-acceptance precondition (validation-errors stage
  // ArtifactRawFrameSafety, the first stage in the order): canonicalize accepts a
  // raw source and bounds it, so the bound applies here exactly as it does to parse.
  // The error path and observed/limit allowances come from the catalog row.
  if (sourceBytes.length > STANDALONE_RAW_SOURCE_INCLUSIVE_LIMIT) {
    const selected = selectParityError("canonicalize", [
      {
        code: "ArtifactRawFrameLimitExceeded",
        observed: sourceBytes.length,
        limit: STANDALONE_RAW_SOURCE_INCLUSIVE_LIMIT,
      },
    ]);
    return rejected(
      selected ?? {
        code: "ArtifactRawFrameLimitExceeded",
        path: "/frameBytes",
        observed: sourceBytes.length,
        limit: STANDALONE_RAW_SOURCE_INCLUSIVE_LIMIT,
      },
    );
  }

  // YAML formats are unreachable-by-catalog and fail closed with a Rejected arm
  // (never a throw), keeping canonicalize total over the closed source-format enum.
  const yamlRejection = yamlFormatRejected(sourceFormat);
  if (yamlRejection !== null) return yamlRejection;

  if (sourceFormat === "OpaqueBinary") {
    // Retain exact input bytes; perform no UTF-8 or semantic parse.
    return canonicalized(sourceBytes.slice());
  }

  // JSON formats: fatal UTF-8, then strict grammar, then RFC 8785 emission.
  let source: string;
  try {
    source = textDecoder.decode(sourceBytes);
  } catch {
    const selected = selectParityError("canonicalize", [{ code: "JsonInvalidUtf8" }]);
    return rejected(selected ?? { code: "JsonInvalidUtf8", path: "" });
  }

  const issues = scanJsonCollecting(source);
  if (issues.size > 0) {
    const candidates: ErrorCandidate[] = [];
    if (issues.has("syntax")) candidates.push({ code: "JsonSyntaxInvalid" });
    if (issues.has("duplicate")) candidates.push({ code: "DuplicateJsonKey" });
    if (issues.has("lone-surrogate")) candidates.push({ code: "JsonForbiddenLoneSurrogate" });
    if (issues.has("unsafe-integer")) candidates.push({ code: "IntegerNotSafe" });
    const selected = selectParityError("canonicalize", candidates);
    if (selected !== null) return rejected(selected);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(source);
    assertJsonData(parsed);
  } catch (error) {
    if (error instanceof JsonScanSignal) {
      const code: BootstrapV2ParityErrorCode =
        error.kind === "unsafe-integer"
          ? "IntegerNotSafe"
          : error.kind === "lone-surrogate"
            ? "JsonForbiddenLoneSurrogate"
            : "JsonSyntaxInvalid";
      const selected = selectParityError("canonicalize", [{ code }]);
      return rejected(selected ?? { code, path: "" });
    }
    const selected = selectParityError("canonicalize", [{ code: "JsonSyntaxInvalid" }]);
    return rejected(selected ?? { code: "JsonSyntaxInvalid", path: "" });
  }

  const canonicalText = canonicalJson(parsed);
  return canonicalized(textEncoder.encode(canonicalText));
}
