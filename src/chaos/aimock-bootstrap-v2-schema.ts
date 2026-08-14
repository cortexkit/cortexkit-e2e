/**
 * Bootstrap-v2 contract foundation — canonicalization parity surface (TypeScript).
 * Provides the format-independent deterministic error framework, standalone
 * canonicalization, and catalog-selected artifact parsing for JSON payloads. The
 * cap enforcer remains a separate operation, while YAML routes return their closed
 * unavailable-format arm rather than attempting an unpinned YAML implementation.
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
import {
  CHAOS_AIMOCK_BOOTSTRAP_V2_CATALOG_JSON,
  CHAOS_AIMOCK_BOOTSTRAP_V2_EXISTING_V1_BINDINGS,
} from "./aimock-bootstrap-v2-schema-registry.generated";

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


interface ParserMeasurement {
  readonly capId: string;
  readonly observed: number;
  readonly direct: boolean;
}

const PARSED_ARTIFACT_TOKEN = Symbol("BootstrapV2ArtifactParser");

/**
 * A parser-created artifact retains copied byte containers and parser measurements.
 * The construction token is module-private so callers cannot substitute a route or
 * measured byte count before the cap operation consumes the artifact.
 */
export class ParsedBootstrapV2ArtifactForParity {
  readonly #brand = PARSED_ARTIFACT_TOKEN;
  readonly #tag: "JsonData";
  readonly #resolvedRegistrationId: string;
  readonly #sourceFormat: BootstrapV2SourceFormatForParity;
  readonly #frameBytes: Uint8Array;
  readonly #exactPayloadBytes: Uint8Array;
  readonly #exactPayloadSha256: string;
  readonly #jsonValue: JsonValue;
  readonly #canonicalJsonBytes: Uint8Array;
  readonly #canonicalJsonSha256: string;
  readonly #measurements: readonly ParserMeasurement[];

  private constructor(
    registrationId: string,
    sourceFormat: BootstrapV2SourceFormatForParity,
    frameBytes: Uint8Array,
    payload: Uint8Array,
    value: JsonValue,
    measurements: readonly ParserMeasurement[],
  ) {
    this.#tag = "JsonData";
    this.#resolvedRegistrationId = registrationId;
    this.#sourceFormat = sourceFormat;
    this.#frameBytes = frameBytes.slice();
    this.#exactPayloadBytes = payload.slice();
    this.#exactPayloadSha256 = sha256Hex(payload);
    this.#jsonValue = JSON.parse(canonicalJson(value)) as JsonValue;
    this.#canonicalJsonBytes = textEncoder.encode(canonicalJson(value));
    this.#canonicalJsonSha256 = sha256Hex(this.#canonicalJsonBytes);
    this.#measurements = measurements.map((measurement) => ({ ...measurement }));
  }

  get tag(): "JsonData" { return this.#tag; }
  get resolvedRegistrationId(): string { return this.#resolvedRegistrationId; }
  get sourceFormat(): BootstrapV2SourceFormatForParity { return this.#sourceFormat; }
  get frameBytes(): Uint8Array { return this.#frameBytes.slice(); }
  get exactPayloadBytes(): Uint8Array { return this.#exactPayloadBytes.slice(); }
  get exactPayloadSha256(): string { return this.#exactPayloadSha256; }
  get jsonValue(): JsonValue { return JSON.parse(canonicalJson(this.#jsonValue)) as JsonValue; }
  get canonicalJsonBytes(): Uint8Array { return this.#canonicalJsonBytes.slice(); }
  get canonicalJsonSha256(): string { return this.#canonicalJsonSha256; }
  get semanticAuthority(): false { return false; }

  static fromParser(
    token: symbol,
    registrationId: string,
    sourceFormat: BootstrapV2SourceFormatForParity,
    frameBytes: Uint8Array,
    payload: Uint8Array,
    value: JsonValue,
    measurements: readonly ParserMeasurement[],
  ): ParsedBootstrapV2ArtifactForParity {
    if (token !== PARSED_ARTIFACT_TOKEN) throw new TypeError("parser construction token required");
    return new ParsedBootstrapV2ArtifactForParity(registrationId, sourceFormat, frameBytes, payload, value, measurements);
  }

  /** The private token proves parser origin before a later size-cap check reads parser measurements. */
  static measurementsFromParser(token: symbol, artifact: ParsedBootstrapV2ArtifactForParity): readonly ParserMeasurement[] {
    if (token !== PARSED_ARTIFACT_TOKEN || artifact.#brand !== PARSED_ARTIFACT_TOKEN) {
      throw new TypeError("parser-created artifact required");
    }
    return artifact.#measurements.map((measurement) => ({ ...measurement }));
  }
}

export type BootstrapV2ArtifactResultForParity =
  | { readonly tag: "Parsed"; readonly artifact: ParsedBootstrapV2ArtifactForParity; readonly semanticAuthority: false }
  | { readonly tag: "Rejected"; readonly error: BootstrapV2ParityError; readonly semanticAuthority: false };

export type BootstrapV2CapResultForParity =
  | {
      readonly tag: "WithinCap";
      readonly resolvedRegistrationId: string;
      readonly observed: number;
      readonly limit: number;
      readonly semanticAuthority: false;
    }
  | { readonly tag: "Rejected"; readonly error: BootstrapV2ParityError; readonly semanticAuthority: false };

interface CatalogRoute {
  readonly frameKind: string;
  readonly schemaId: string;
  readonly encoding: string;
  readonly registrationId: string;
  readonly payloadSchemaVersion: string | null;
  readonly payloadTag: string | null;
  readonly payloadRecordKind: string | null;
}

interface CatalogInnerRoute {
  readonly logicalPath: string;
  readonly routeKind: "AdmissionSignedFrameRecipe" | "Base64DecodedJson" | "CanonicalBytes" | "ExternalStandard" | "RunnerDurableRecipe";
  readonly schemaId: string;
}

interface CatalogRegistration {
  readonly registrationId: string;
  readonly schemaId: string | null;
  readonly encoding: BootstrapV2SourceFormatForParity;
  readonly validationMode: "DeferredSelectedValuesChartValidation" | "ExistingV1Binding" | "OpaqueExternalBytes" | "GeneratedClosedSchema" | "PureNonSchemaValidator";
  readonly directCapId: string | null;
  readonly enclosingRoute: string;
  readonly encodedInnerRoutes: readonly CatalogInnerRoute[];
}

interface CatalogSchemaRow {
  readonly schemaId: string;
  readonly draft07Schema: JsonSchema;
}

type JsonSchema = Record<string, unknown>;

interface ParserCatalog {
  readonly routes: readonly CatalogRoute[];
  readonly registrations: readonly CatalogRegistration[];
  readonly schemas: readonly CatalogSchemaRow[];
  readonly existingV1Bindings: readonly { readonly bindingId: string; readonly schemaId: string; readonly repositoryPath: string }[];
  readonly caps: ReadonlyMap<string, number>;
  readonly rawLimit: number;
  readonly metadataLimit: number;
}

let cachedParserCatalog: ParserCatalog | null = null;

function artifactRejected(error: BootstrapV2ParityError): BootstrapV2ArtifactResultForParity {
  return { tag: "Rejected", error, semanticAuthority: false };
}

function capRejected(error: BootstrapV2ParityError): BootstrapV2CapResultForParity {
  return { tag: "Rejected", error, semanticAuthority: false };
}

function parserCatalog(): ParserCatalog {
  if (cachedParserCatalog !== null) return cachedParserCatalog;
  const catalog = JSON.parse(CHAOS_AIMOCK_BOOTSTRAP_V2_CATALOG_JSON) as {
    catalogRegistrations?: { dispatchRoutes?: CatalogRoute[]; registrations?: CatalogRegistration[] };
    schemaDefinitions?: { rows?: CatalogSchemaRow[] };
    existingV1Bindings?: { rows?: Array<{ bindingId?: string; schemaId?: string; repositoryPath?: string }> };
    capsCounts?: { rows?: Array<{ capId?: string; inclusiveLimitBytes?: number | null }> };
  };
  const routes = catalog.catalogRegistrations?.dispatchRoutes;
  const registrations = catalog.catalogRegistrations?.registrations;
  const schemas = catalog.schemaDefinitions?.rows;
  const caps = new Map<string, number>();
  for (const row of catalog.capsCounts?.rows ?? []) {
    if (typeof row.capId === "string" && typeof row.inclusiveLimitBytes === "number") caps.set(row.capId, row.inclusiveLimitBytes);
  }
  const rawLimit = caps.get("cap.frame.bootstrap-v2-payload");
  const metadataLimit = caps.get("cap.metadata.bootstrap-frame");
  const existingV1Bindings = (catalog.existingV1Bindings?.rows ?? []).flatMap((row) =>
    typeof row.bindingId === "string" && typeof row.schemaId === "string" && typeof row.repositoryPath === "string"
      ? [{ bindingId: row.bindingId, schemaId: row.schemaId, repositoryPath: row.repositoryPath }]
      : [],
  );
  if (!Array.isArray(routes) || !Array.isArray(registrations) || !Array.isArray(schemas) || rawLimit === undefined || metadataLimit === undefined) {
    throw new Error("bootstrap-v2 catalog lacks parser data");
  }
  cachedParserCatalog = { routes, registrations, schemas, existingV1Bindings, caps, rawLimit, metadataLimit };
  return cachedParserCatalog;
}

function parserError(code: BootstrapV2ParityErrorCode, observed?: number, limit?: number): BootstrapV2ArtifactResultForParity {
  const selected = selectParityError("parse", [{ code, observed, limit }]);
  return artifactRejected(selected ?? { code, path: code === "SourceFormatNotImplemented" ? "/sourceFormat" : "" });
}

function parsedErrorFromCandidates(candidates: readonly ErrorCandidate[]): BootstrapV2ArtifactResultForParity | null {
  const error = selectParityError("parse", candidates);
  return error === null ? null : artifactRejected(error);
}

function isRecord(value: unknown): value is Record<string, JsonValue> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function sameJson(left: JsonValue, right: JsonValue): boolean {
  return canonicalJson(left) === canonicalJson(right);
}

function resolvedRef(schema: JsonSchema, root: JsonSchema): JsonSchema | null {
  const ref = schema.$ref;
  if (typeof ref !== "string") return null;
  const prefix = ref.startsWith("#/definitions/") ? "#/definitions/" : ref.startsWith("#/$defs/") ? "#/$defs/" : null;
  if (prefix === null) return null;
  const definitions = root[prefix === "#/definitions/" ? "definitions" : "$defs"];
  if (!isRecord(definitions)) return null;
  const value = definitions[ref.slice(prefix.length)];
  return isRecord(value) ? value : null;
}

function schemaCandidates(value: JsonValue, schema: JsonSchema, root: JsonSchema): ErrorCandidate[] {
  const ref = resolvedRef(schema, root);
  if (ref !== null) return schemaCandidates(value, ref, root);
  // The schema-set integrity test proves this branch is unreachable for checked-in
  // schemas. Keep the parser total if a future catalog loses a local reference.
  if (typeof schema.$ref === "string") return [{ code: "SchemaClosedShapeViolation" }];
  const candidates: ErrorCandidate[] = [];
  const type = schema.type;
  const typeMatches = (expected: string): boolean => {
    if (expected === "object") return isRecord(value);
    if (expected === "array") return Array.isArray(value);
    if (expected === "string") return typeof value === "string";
    if (expected === "boolean") return typeof value === "boolean";
    if (expected === "null") return value === null;
    if (expected === "number") return typeof value === "number" && Number.isFinite(value);
    if (expected === "integer") return typeof value === "number" && Number.isSafeInteger(value);
    return false;
  };
  if (typeof type === "string" && !typeMatches(type)) candidates.push({ code: "SchemaTypeMismatch" });
  if (Array.isArray(type) && !type.some((entry) => typeof entry === "string" && typeMatches(entry))) candidates.push({ code: "SchemaTypeMismatch" });
  if (Object.prototype.hasOwnProperty.call(schema, "const") && !sameJson(value, schema.const as JsonValue)) candidates.push({ code: "SchemaConstMismatch" });
  if (Array.isArray(schema.enum) && !schema.enum.some((entry) => sameJson(value, entry as JsonValue))) candidates.push({ code: "SchemaEnumMismatch" });
  if (typeof value === "string") {
    if (typeof schema.pattern === "string" && !new RegExp(schema.pattern).test(value)) candidates.push({ code: "SchemaPatternMismatch" });
    if ((typeof schema.minLength === "number" && value.length < schema.minLength) || (typeof schema.maxLength === "number" && value.length > schema.maxLength)) candidates.push({ code: "SchemaRangeMismatch" });
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    if ((typeof schema.minimum === "number" && value < schema.minimum) || (typeof schema.maximum === "number" && value > schema.maximum)) candidates.push({ code: "SchemaRangeMismatch" });
  }
  if (Array.isArray(value)) {
    if ((typeof schema.minItems === "number" && value.length < schema.minItems) || (typeof schema.maxItems === "number" && value.length > schema.maxItems)) candidates.push({ code: "SchemaArrayCountMismatch", observed: value.length, limit: typeof schema.maxItems === "number" ? schema.maxItems : schema.minItems as number });
    if (schema.uniqueItems === true) {
      const seen = new Set<string>();
      for (const entry of value) {
        const key = canonicalJson(entry);
        if (seen.has(key)) { candidates.push({ code: "SchemaArrayOrderMismatch" }); break; }
        seen.add(key);
      }
    }
    if (Array.isArray(schema.items)) {
      for (let index = 0; index < Math.min(value.length, schema.items.length); index++) {
        const itemSchema = schema.items[index];
        if (isRecord(itemSchema)) candidates.push(...schemaCandidates(value[index]!, itemSchema, root));
      }
      if (schema.additionalItems === false && value.length > schema.items.length) candidates.push({ code: "SchemaArrayCountMismatch", observed: value.length, limit: schema.items.length });
      else if (isRecord(schema.additionalItems)) for (let index = schema.items.length; index < value.length; index++) candidates.push(...schemaCandidates(value[index]!, schema.additionalItems, root));
    } else if (isRecord(schema.items)) {
      for (const entry of value) candidates.push(...schemaCandidates(entry, schema.items, root));
    }
  }
  if (isRecord(value)) {
    const properties = isRecord(schema.properties) ? schema.properties : {};
    const names = Object.keys(value);
    if ((typeof schema.minProperties === "number" && names.length < schema.minProperties) || (typeof schema.maxProperties === "number" && names.length > schema.maxProperties)) candidates.push({ code: "SchemaClosedShapeViolation" });
    if (isRecord(schema.propertyNames)) for (const name of names) candidates.push(...schemaCandidates(name, schema.propertyNames, root));
    if (Array.isArray(schema.required)) for (const name of schema.required) if (typeof name === "string" && !Object.prototype.hasOwnProperty.call(value, name)) candidates.push({ code: "SchemaClosedShapeViolation" });
    if (schema.additionalProperties === false) for (const name of names) if (!Object.prototype.hasOwnProperty.call(properties, name)) candidates.push({ code: "SchemaClosedShapeViolation" });
    for (const [name, propertySchema] of Object.entries(properties)) if (Object.prototype.hasOwnProperty.call(value, name) && isRecord(propertySchema)) candidates.push(...schemaCandidates(value[name]!, propertySchema, root));
  }
  if (Array.isArray(schema.allOf)) {
    for (const branch of schema.allOf) {
      if (isRecord(branch)) candidates.push(...schemaCandidates(value, branch, root));
    }
  }
  if (Array.isArray(schema.anyOf)) {
    const branches = schema.anyOf.filter(isRecord).map((branch) => schemaCandidates(value, branch, root));
    if (branches.some((branch) => branch.length === 0)) return candidates;
    candidates.push(...branches.flat());
  }
  if (Array.isArray(schema.oneOf)) {
    const branches = schema.oneOf.filter(isRecord).map((branch) => schemaCandidates(value, branch, root));
    const valid = branches.filter((branch) => branch.length === 0);
    if (valid.length === 1) return candidates;
    if (valid.length > 1) candidates.push({ code: "SchemaEnumMismatch" });
    else candidates.push(...branches.flat());
  }
  return candidates;
}

function existingV1Schema(catalog: ParserCatalog, schemaId: string): JsonSchema {
  const binding = catalog.existingV1Bindings.find((entry) => entry.schemaId === schemaId);
  const bindingName = binding?.bindingId ?? `schema ${schemaId}`;
  if (binding === undefined) throw new Error(`existing-v1 schema binding ${bindingName} is absent from the catalog`);
  const embedded = CHAOS_AIMOCK_BOOTSTRAP_V2_EXISTING_V1_BINDINGS.find(
    (entry) => entry.schemaId === schemaId && entry.repositoryPath === binding.repositoryPath,
  );
  if (embedded === undefined || embedded.content.length === 0) {
    throw new Error(`existing-v1 schema binding ${bindingName} has no embedded content`);
  }
  if (sha256Hex(textEncoder.encode(embedded.content)) !== embedded.rawFileSha256) {
    throw new Error(`existing-v1 schema binding ${bindingName} has an embedded hash mismatch`);
  }
  let value: unknown;
  try {
    value = JSON.parse(embedded.content) as unknown;
  } catch {
    throw new Error(`existing-v1 schema binding ${bindingName} has invalid embedded JSON`);
  }
  if (!isRecord(value)) throw new Error(`existing-v1 schema binding ${bindingName} has a non-object embedded schema`);
  return value;
}

function schemaForRegistration(catalog: ParserCatalog, registration: CatalogRegistration): JsonSchema | null {
  const schemaId = registration.schemaId;
  if (schemaId === null) return null;
  const postAppendCarrier =
    schemaId === "chaos.canonical-bytes/v2"
    && registration.validationMode === "PureNonSchemaValidator"
    && (registration.registrationId === "wire.post-append-acceptance-carrier" || registration.registrationId === "wire.post-append-refusal-carrier");
  if (registration.validationMode === "GeneratedClosedSchema" || postAppendCarrier) {
    // Carrier schema validation covers the envelope; its exact decoded bytes remain under the non-schema validator.
    return catalog.schemas.find((row) => row.schemaId === schemaId)?.draft07Schema ?? null;
  }
  if (registration.validationMode === "ExistingV1Binding") return existingV1Schema(catalog, schemaId);
  return null;
}

function registrationForSchema(catalog: ParserCatalog, schemaId: string): CatalogRegistration | null {
  const matches = catalog.registrations.filter(
    (registration) => registration.schemaId === schemaId
      && registration.validationMode !== "PureNonSchemaValidator"
      && registration.validationMode !== "DeferredSelectedValuesChartValidation",
  );
  return matches.length === 1 ? matches[0]! : null;
}

function decodeCanonicalBase64(value: string): Uint8Array | null {
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) return null;
  try {
    const decoded = new Uint8Array(Buffer.from(value, "base64"));
    return Buffer.from(decoded).toString("base64") === value ? decoded : null;
  } catch {
    return null;
  }
}

function parseStrictJson(bytes: Uint8Array): JsonValue | null {
  let source: string;
  try { source = textDecoder.decode(bytes); } catch { return null; }
  if (scanJsonCollecting(source).size > 0) return null;
  try {
    const value = JSON.parse(source) as JsonValue;
    assertJsonData(value);
    return value;
  } catch { return null; }
}

function pointerValue(value: JsonValue, absolutePath: string, enclosingRoute: string): JsonValue | null {
  if (!absolutePath.startsWith(enclosingRoute)) return null;
  const suffix = absolutePath.slice(enclosingRoute.length);
  if (suffix === "") return value;
  if (!suffix.startsWith("/")) return null;
  let current: JsonValue = value;
  for (const raw of suffix.slice(1).split("/")) {
    const segment = raw.replaceAll("~1", "/").replaceAll("~0", "~");
    if (Array.isArray(current)) {
      if (!/^(?:0|[1-9][0-9]*)$/.test(segment)) return null;
      const index = Number(segment);
      if (index >= current.length) return null;
      current = current[index]!;
    } else if (isRecord(current) && Object.prototype.hasOwnProperty.call(current, segment)) current = current[segment]!;
    else return null;
  }
  return current;
}

function innerRegistrationCandidates(catalog: ParserCatalog, routes: readonly CatalogInnerRoute[], schemaId: string): CatalogInnerRoute[] {
  return routes.filter((route) => route.schemaId === schemaId && registrationForSchema(catalog, route.schemaId) !== null);
}

function parseEncodedInner(
  catalog: ParserCatalog,
  parent: CatalogRegistration,
  parentValue: JsonValue,
  measurements: ParserMeasurement[],
): BootstrapV2ArtifactResultForParity | null {
  const routes = parent.encodedInnerRoutes;
  for (let index = 0; index < routes.length;) {
    const first = routes[index]!;
    const group: CatalogInnerRoute[] = [first];
    index += 1;
    while (index < routes.length && routes[index]!.logicalPath === first.logicalPath && routes[index]!.routeKind === first.routeKind) group.push(routes[index++]!);
    const encoded = pointerValue(parentValue, first.logicalPath, parent.enclosingRoute);
    if (encoded === null) return parserError("EncodedInnerParseRejected");
    if (first.routeKind === "ExternalStandard") continue;
    let bytes: Uint8Array | null = null;
    let childSchemaId: string | null = null;
    let childEncoding: BootstrapV2SourceFormatForParity | null = null;
    if (first.routeKind === "Base64DecodedJson") {
      if (typeof encoded !== "string") return parserError("EncodedInnerParseRejected");
      bytes = decodeCanonicalBase64(encoded);
      childSchemaId = first.schemaId;
      childEncoding = "ExactSourceJson";
    } else {
      if (!isRecord(encoded) || typeof encoded.bytesBase64 !== "string" || typeof encoded.byteLength !== "number" || typeof encoded.sha256 !== "string" || typeof encoded.schemaId !== "string" || typeof encoded.encoding !== "string") return parserError("EncodedInnerParseRejected");
      bytes = decodeCanonicalBase64(encoded.bytesBase64);
      if (bytes === null || !Number.isSafeInteger(encoded.byteLength) || encoded.byteLength < 0 || encoded.byteLength !== bytes.length) return parserError("EncodedInnerParseRejected");
      if (encoded.sha256 !== sha256Hex(bytes)) return parserError("EncodedInnerDigestMismatch");
      childSchemaId = encoded.schemaId;
      childEncoding = encoded.encoding as BootstrapV2SourceFormatForParity;
    }
    if (bytes === null || childSchemaId === null || childEncoding === null || innerRegistrationCandidates(catalog, group, childSchemaId).length !== 1) return parserError("RecursiveInnerOrderMismatch");
    const child = registrationForSchema(catalog, childSchemaId);
    if (child === null || child.encoding !== childEncoding || (child.encoding !== "CanonicalJson" && child.encoding !== "ExactSourceJson")) return parserError("EncodedInnerParseRejected");
    // Opaque external bytes are carried without parsing their content. The canonical
    // wrapper, declared byte length, and digest are verified above.
    if (child.validationMode === "OpaqueExternalBytes") {
      if (child.directCapId !== null) measurements.push({ capId: child.directCapId, observed: bytes.length, direct: false });
      continue;
    }
    const childValue = parseStrictJson(bytes);
    if (childValue === null) return parserError("EncodedInnerParseRejected");
    if (child.encoding === "CanonicalJson" && textDecoder.decode(bytes) !== canonicalJson(childValue)) return parserError("EncodedInnerParseRejected");
    const childSchema = schemaForRegistration(catalog, child);
    if (childSchema === null || schemaCandidates(childValue, childSchema, childSchema).length > 0) return parserError("EncodedInnerParseRejected");
    if (first.routeKind === "AdmissionSignedFrameRecipe" && isRecord(childValue) && typeof childValue.actionKind === "string") {
      const outerKind = isRecord(parentValue) ? parentValue.recordKind : null;
      if (outerKind !== childValue.actionKind) return parserError("EncodedInnerDiscriminatorMismatch");
    }
    if (child.directCapId !== null) measurements.push({ capId: child.directCapId, observed: bytes.length, direct: false });
    const nested = parseEncodedInner(catalog, child, childValue, measurements);
    if (nested !== null) return nested;
  }
  return null;
}

/**
 * Enforce every parser measurement belonging to a resolved artifact. The parser owns
 * the cap IDs and observations; callers cannot select a cap or substitute a byte count.
 */
export function enforceBootstrapV2CapForParity(parsed: ParsedBootstrapV2ArtifactForParity): BootstrapV2CapResultForParity {
  let measurements: readonly ParserMeasurement[];
  try {
    measurements = ParsedBootstrapV2ArtifactForParity.measurementsFromParser(PARSED_ARTIFACT_TOKEN, parsed);
  } catch {
    const selected = selectParityError("cap", [{ code: "CapObservedInvalid" }]);
    return capRejected(selected ?? { code: "CapObservedInvalid", path: "/decodedLength" });
  }
  const catalog = parserCatalog();
  if (measurements.length === 0) {
    const selected = selectParityError("cap", [{ code: "CapObservedInvalid" }]);
    return capRejected(selected ?? { code: "CapObservedInvalid", path: "/decodedLength" });
  }
  const primary = measurements.find((measurement) => measurement.direct) ?? measurements[0]!;
  for (const measurement of measurements) {
    const limit = catalog.caps.get(measurement.capId);
    if (limit === undefined || !Number.isSafeInteger(measurement.observed) || measurement.observed < 0) {
      const selected = selectParityError("cap", [{ code: "CapObservedInvalid" }]);
      return capRejected(selected ?? { code: "CapObservedInvalid", path: "/decodedLength" });
    }
    if (measurement.observed > limit) {
      const code: BootstrapV2ParityErrorCode = measurement.direct ? "FramePayloadLimitExceeded" : "EncodedInnerCapExceeded";
      const selected = selectParityError("cap", [{ code, observed: measurement.observed, limit }]);
      return capRejected(selected ?? { code, path: "/payload", observed: measurement.observed, limit });
    }
  }
  const primaryLimit = catalog.caps.get(primary.capId);
  if (primaryLimit === undefined) {
    const selected = selectParityError("cap", [{ code: "CapObservedInvalid" }]);
    return capRejected(selected ?? { code: "CapObservedInvalid", path: "/decodedLength" });
  }
  return {
    tag: "WithinCap",
    resolvedRegistrationId: parsed.resolvedRegistrationId,
    observed: primary.observed,
    limit: primaryLimit,
    semanticAuthority: false,
  };
}

/**
 * Parse one unprefixed BootstrapFrameV2. Dispatch, schema selection, and every
 * byte measurement are derived from catalog metadata rather than caller input.
 */
export function parseBootstrapV2ArtifactForParity(frameBytes: Uint8Array): BootstrapV2ArtifactResultForParity {
  let catalog: ParserCatalog;
  try { catalog = parserCatalog(); } catch { return parserError("UnknownDispatchTriple"); }
  if (frameBytes.length > catalog.rawLimit) return parserError("ArtifactRawFrameLimitExceeded", frameBytes.length, catalog.rawLimit);
  let source: string;
  try { source = textDecoder.decode(frameBytes); } catch { return parserError("JsonInvalidUtf8"); }
  const issues = scanJsonCollecting(source);
  if (issues.size > 0) {
    const candidates: ErrorCandidate[] = [];
    if (issues.has("syntax")) candidates.push({ code: "JsonSyntaxInvalid" });
    if (issues.has("duplicate")) candidates.push({ code: "DuplicateJsonKey" });
    if (issues.has("lone-surrogate")) candidates.push({ code: "JsonForbiddenLoneSurrogate" });
    if (issues.has("unsafe-integer")) candidates.push({ code: "IntegerNotSafe" });
    return parsedErrorFromCandidates(candidates) ?? parserError("JsonSyntaxInvalid");
  }
  let frame: Record<string, JsonValue>;
  try {
    const parsed = JSON.parse(source) as JsonValue;
    if (!isRecord(parsed)) return parserError("JsonTopLevelKindInvalid");
    frame = parsed;
  } catch { return parserError("JsonSyntaxInvalid"); }
  const required = ["schemaVersion", "tag", "frameKind", "schemaId", "encoding", "payloadBase64", "decodedLength", "payloadSha256"];
  if (required.some((name) => !Object.prototype.hasOwnProperty.call(frame, name))) return parserError("MissingRequiredProperty");
  if (Object.keys(frame).some((name) => !required.includes(name))) return parserError("UnexpectedProperty");
  if (frame.schemaVersion !== "chaos.bootstrap-frame/v2" || frame.tag !== "BootstrapFrame") return parserError("FrameDispatchMismatch");
  if (typeof frame.frameKind !== "string" || typeof frame.schemaId !== "string" || typeof frame.encoding !== "string") return parserError("SchemaTypeMismatch");
  const metadata = { ...frame } as Record<string, JsonValue>;
  delete metadata.payloadBase64;
  const metadataBytes = textEncoder.encode(canonicalJson(metadata));
  if (metadataBytes.length > catalog.metadataLimit) return parserError("FrameMetadataLimitExceeded", metadataBytes.length, catalog.metadataLimit);
  const matches = catalog.routes.filter((route) => route.frameKind === frame.frameKind && route.schemaId === frame.schemaId && route.encoding === frame.encoding);
  if (matches.length === 0) return parserError("UnknownDispatchTriple");
  if (matches.length > 1) return parserError("AmbiguousDispatchTriple");
  const route = matches[0]!;
  const registration = catalog.registrations.find((entry) => entry.registrationId === route.registrationId);
  if (registration === undefined) return parserError("DuplicateConceptualRegistration");
  if (route.encoding === "CanonicalYaml" || route.encoding === "ExactSourceYaml") return parserError("SourceFormatNotImplemented");
  if (typeof frame.payloadBase64 !== "string") return parserError("Base64SyntaxInvalid");
  const payload = decodeCanonicalBase64(frame.payloadBase64);
  if (payload === null) return parserError("Base64SyntaxInvalid");
  if (typeof frame.decodedLength !== "number" || !Number.isSafeInteger(frame.decodedLength) || frame.decodedLength < 0 || frame.decodedLength !== payload.length) return parserError("DecodedLengthMismatch", payload.length, typeof frame.decodedLength === "number" ? frame.decodedLength : 0);
  if (typeof frame.payloadSha256 !== "string" || frame.payloadSha256 !== sha256Hex(payload)) return parserError("DigestMismatch");
  const value = parseStrictJson(payload);
  if (value === null) return parserError("JsonSyntaxInvalid");
  if (route.encoding === "CanonicalJson" && textDecoder.decode(payload) !== canonicalJson(value)) return parserError("CanonicalJsonMismatch");
  const schema = schemaForRegistration(catalog, registration);
  if (schema === null || schemaCandidates(value, schema, schema).length > 0) {
    const candidates = schema === null ? [{ code: "SchemaClosedShapeViolation" as const }] : schemaCandidates(value, schema, schema);
    return parsedErrorFromCandidates(candidates) ?? parserError("SchemaClosedShapeViolation");
  }
  const measurements: ParserMeasurement[] = [];
  if (registration.directCapId !== null) measurements.push({ capId: registration.directCapId, observed: payload.length, direct: true });
  const nested = parseEncodedInner(catalog, registration, value, measurements);
  if (nested !== null) return nested;
  return { tag: "Parsed", artifact: ParsedBootstrapV2ArtifactForParity.fromParser(PARSED_ARTIFACT_TOKEN, route.registrationId, route.encoding as BootstrapV2SourceFormatForParity, frameBytes, payload, value, measurements), semanticAuthority: false };
}
