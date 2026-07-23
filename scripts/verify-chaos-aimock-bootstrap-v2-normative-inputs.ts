import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isAlias, isMap, isNode, isScalar, isSeq, parseDocument } from "yaml";
import type { Node, Pair } from "yaml";

type JsonPrimitive = null | boolean | number | string;
type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };
type JsonObject = { [key: string]: JsonValue };
type SourceFormat = "CanonicalJson" | "CanonicalYaml" | "ExactSourceJson" | "ExactSourceYaml" | "OpaqueBinary";
type CorpusError = { readonly code: string; readonly path: string; readonly observed?: number; readonly limit?: number };

type NormativeInputs = {
  readonly index: JsonObject;
  readonly catalog: JsonObject;
  readonly parity: JsonObject;
  readonly validation: JsonObject;
  readonly bindings: JsonObject;
  readonly caps: JsonObject;
};

type CorpusBlob = {
  readonly blobId: string;
  readonly bytesBase64: string;
  readonly byteLength: number;
  readonly sha256: string;
};

type CorpusRow = {
  readonly caseId: string;
  readonly sourceFormat: SourceFormat;
  readonly sourceBlobId: string;
  readonly expected:
    | {
        readonly tag: "JsonData";
        readonly canonicalBlobId: string;
        readonly canonicalSha256: string;
        readonly semanticValue: JsonValue;
        readonly semanticAuthority: false;
      }
    | {
        readonly tag: "OpaqueBinary";
        readonly canonicalBlobId: string;
        readonly canonicalSha256: string;
        readonly semanticAuthority: false;
      }
    | { readonly tag: "Rejected"; readonly error: CorpusError; readonly semanticAuthority: false };
};

type CoveragePredicate = { readonly predicateId: string; readonly caseIds: string[] };
type BoundaryObservation = { readonly observed: number; readonly expectedDisposition: "ExpectedWithinCap" | "ExpectedOverCap" };
type BoundaryProof = {
  readonly proofId: string;
  readonly boundaryKind: "bytes" | "count" | "formula";
  readonly capId: string | null;
  readonly accountingDomain: string | null;
  readonly evaluated: false;
  readonly evaluationOwner: "F2";
  readonly observations: BoundaryObservation[];
};

type Corpus = {
  readonly schemaVersion: "chaos.bootstrap-v2-canonicalization-corpus/v1";
  readonly tag: "BootstrapV2CanonicalizationCorpus";
  readonly caseCount: number;
  readonly rowArrayRfc8785Sha256: string;
  readonly blobs: CorpusBlob[];
  readonly rows: CorpusRow[];
  readonly coveragePredicates: CoveragePredicate[];
  readonly deferredSentinels: [{ readonly sentinelId: "YamlParserDifferential"; readonly operation: "canonicalize"; readonly status: "deferred"; readonly evaluationOwner: "F2" }];
  readonly boundaryEvaluation: { readonly evaluated: false; readonly evaluationOwner: "F2" };
  readonly boundaryProofs: BoundaryProof[];
};

type JsonScanError = "syntax" | "duplicate" | "lone-surrogate" | "unsafe-integer";

class JsonScanSignal extends Error {
  readonly kind: JsonScanError;

  constructor(kind: JsonScanError) {
    super(kind);
    this.kind = kind;
  }
}
type JsonDataCanonicalization = { readonly tag: "JsonData"; readonly semanticValue: JsonValue; readonly canonicalBytes: Uint8Array; readonly semanticAuthority: false };
type OpaqueCanonicalization = { readonly tag: "OpaqueBinary"; readonly canonicalBytes: Uint8Array; readonly semanticAuthority: false };
type CanonicalizationResult = JsonDataCanonicalization | OpaqueCanonicalization;
type SourceFailureCode = typeof REQUIRED_CANONICALIZE_ERROR_CODES[number];

class SourceCanonicalizationFailure extends Error {
  readonly code: SourceFailureCode;
  readonly path: string;

  constructor(code: SourceFailureCode, path: string) {
    super(code);
    this.name = "SourceCanonicalizationFailure";
    this.code = code;
    this.path = path;
  }
}

function sourceFailure(code: SourceFailureCode, path: string): never {
  throw new SourceCanonicalizationFailure(code, path);
}

export function isSourceCanonicalizationFailure(error: unknown): error is SourceCanonicalizationFailure {
  return error instanceof SourceCanonicalizationFailure;
}

const REQUIRED_SOURCE_FORMATS = ["CanonicalJson", "CanonicalYaml", "ExactSourceJson", "ExactSourceYaml", "OpaqueBinary"] as const;
const REQUIRED_CASE_IDS = [
  "json-bmp-non-bmp-escapes-numbers",
  "json-canonical-empty-array",
  "json-exact-source-reordered",
  "json-invalid-utf8",
  "json-invalid-syntax",
  "json-duplicate-key",
  "json-lone-surrogate",
  "json-noncanonical-numbers",
  "json-safe-integer-boundary",
  "json-unsafe-integer",
  "json-scalar-string",
  "json-nested-unicode-array",
  "yaml-canonical-data",
  "yaml-exact-source-reordered",
  "yaml-json-array",
  "yaml-quoted-metacharacters",
  "yaml-plain-metacharacters",
  "yaml-invalid-utf8",
  "yaml-invalid-syntax",
  "yaml-lone-surrogate",
  "yaml-duplicate-key",
  "yaml-anchor",
  "yaml-alias",
  "yaml-merge-key",
  "yaml-mixed-anchor-alias-merge",
  "yaml-custom-tag",
  "yaml-non-json-scalar",
  "opaque-invalid-utf8",
] as const;
const REQUIRED_PREDICATE_CASES: Record<string, readonly string[]> = {
  "json-bmp-and-non-bmp": ["json-bmp-non-bmp-escapes-numbers", "json-nested-unicode-array"],
  "json-key-order-and-number": ["json-bmp-non-bmp-escapes-numbers", "json-exact-source-reordered"],
  "json-exact-source-retention": ["json-exact-source-reordered", "json-scalar-string"],
  "json-duplicate-keys": ["json-duplicate-key"],
  "json-lone-surrogates": ["json-lone-surrogate"],
  "json-invalid-utf8-and-syntax": ["json-invalid-utf8", "json-invalid-syntax"],
  "json-noncanonical-number-lexemes": ["json-noncanonical-numbers"],
  "json-unsafe-integer-rejection": ["json-unsafe-integer"],
  "yaml-canonical-and-exact-source": ["yaml-canonical-data", "yaml-exact-source-reordered", "yaml-json-array"],
  "yaml-quoted-metacharacter-contrast": ["yaml-quoted-metacharacters"],
  "yaml-plain-metacharacter-contrast": ["yaml-plain-metacharacters"],
  "yaml-duplicate-keys": ["yaml-duplicate-key"],
  "yaml-anchors-aliases-merges": ["yaml-anchor", "yaml-alias", "yaml-merge-key"],
  "yaml-mixed-precedence": ["yaml-mixed-anchor-alias-merge"],
  "yaml-custom-tags": ["yaml-custom-tag"],
  "yaml-non-json-scalars": ["yaml-non-json-scalar"],
  "yaml-invalid-utf8-and-syntax": ["yaml-invalid-utf8", "yaml-invalid-syntax"],
  "yaml-lone-surrogates": ["yaml-lone-surrogate"],
  "opaque-exact-byte-retention": ["opaque-invalid-utf8"],
};
const REQUIRED_PREDICATE_IDS = [
  "json-bmp-and-non-bmp",
  "json-key-order-and-number",
  "json-exact-source-retention",
  "json-duplicate-keys",
  "json-lone-surrogates",
  "json-invalid-utf8-and-syntax",
  "json-noncanonical-number-lexemes",
  "json-unsafe-integer-rejection",
  "yaml-canonical-and-exact-source",
  "yaml-quoted-metacharacter-contrast",
  "yaml-plain-metacharacter-contrast",
  "yaml-duplicate-keys",
  "yaml-anchors-aliases-merges",
  "yaml-mixed-precedence",
  "yaml-custom-tags",
  "yaml-non-json-scalars",
  "yaml-invalid-utf8-and-syntax",
  "yaml-lone-surrogates",
  "opaque-exact-byte-retention",
] as const;
const REQUIRED_CANONICALIZE_ERROR_CODES = [
  "JsonInvalidUtf8",
  "JsonSyntaxInvalid",
  "DuplicateJsonKey",
  "JsonForbiddenLoneSurrogate",
  "IntegerNotSafe",
  "YamlInvalidUtf8",
  "YamlSyntaxInvalid",
  "DuplicateYamlKey",
  "YamlAnchorForbidden",
  "YamlAliasForbidden",
  "YamlMergeKeyForbidden",
  "YamlCustomTagForbidden",
  "YamlNonJsonScalarForbidden",
] as const;

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const NORMATIVE_ROOT = join(ROOT, "docs/chaos-aimock-bootstrap-v2-normative");
const CORPUS_PATH = join(ROOT, "fixtures/chaos-wire/bootstrap-v2-canonicalization/corpus.v1.json");
const CAMPAIGN_BASE = "3cd333305918da3cffb5def7e10ea9756b589f72";
const DESIGN_CONTENT_COMMIT = "a00428d697c093e5c8deb61fb4aa2d1dec5e4f74";
const AUTHORIZATION_COMMIT = "3cd333305918da3cffb5def7e10ea9756b589f72";
const PREF0_SUCCESSOR = "f6b05ea135e3c3c2cecf6fd23c2ea74cf7419ab9";
const CARGO_LOCK_SHA256 = "fde5e1c25d09ce5bb4333db16aeaff4f2047972c8806473464246726d9306069";
const BUN_LOCK_SHA256 = "32d1de799d3b385c19ecd9fabd389912c200d27b1f2656495951ded20b375523";
const NORMATIVE_INDEX_SHA256 = "9926394ba68319df6bf000ea85d80bd8b58fd2f55dd9e2744c2bca817158a429";
const SELECTED_VALUES_RULING = "pm_01825a7a";
const SELECTED_VALUES_OBLIGATION_RULING = "pm_01825a7a";
const PREF0_PATHS = [
  "docs/chaos-aimock-bootstrap-v2-normative/README.md",
  "docs/chaos-aimock-bootstrap-v2-normative/caps-counts.v1.json",
  "docs/chaos-aimock-bootstrap-v2-normative/catalog-registrations.v1.json",
  "docs/chaos-aimock-bootstrap-v2-normative/existing-v1-bindings.v1.json",
  "docs/chaos-aimock-bootstrap-v2-normative/normative-index.v1.json",
  "docs/chaos-aimock-bootstrap-v2-normative/parity-abi.v1.json",
  "docs/chaos-aimock-bootstrap-v2-normative/validation-errors.v1.json",
] as const;
const APPENDIX_PATHS = [
  "docs/chaos-aimock-bootstrap-v2-normative/caps-counts.v1.json",
  "docs/chaos-aimock-bootstrap-v2-normative/catalog-registrations.v1.json",
  "docs/chaos-aimock-bootstrap-v2-normative/existing-v1-bindings.v1.json",
  "docs/chaos-aimock-bootstrap-v2-normative/parity-abi.v1.json",
  "docs/chaos-aimock-bootstrap-v2-normative/validation-errors.v1.json",
] as const;
const EXPECTED_APPENDIX_RAW_HASHES: Record<string, string> = {
  "docs/chaos-aimock-bootstrap-v2-normative/caps-counts.v1.json": "fa7c84b21f0ba6f91d6f7c896ed558be4b076853cb528a54639cd6cf93470826",
  "docs/chaos-aimock-bootstrap-v2-normative/catalog-registrations.v1.json": "f802683b71045679ccfdcb312fdc61eb30bc538b0dcd0cf2bac8613da8a8e343",
  "docs/chaos-aimock-bootstrap-v2-normative/existing-v1-bindings.v1.json": "aa9ac9c4446b7f7131709175844c85e6361119117dbf5ee1efebcfac6810815b",
  "docs/chaos-aimock-bootstrap-v2-normative/parity-abi.v1.json": "a7f8f3be3897986d2edd8638fea68d8aaba7adf23530f2b0de008e17ffbf2b6c",
  "docs/chaos-aimock-bootstrap-v2-normative/validation-errors.v1.json": "48f43fa35b11394670c7ace3ce5a5a318512ea576d5d2e642f307d5c58cc832d",
};
const EXPECTED_ROW_COUNTS: Record<string, number> = {
  "caps-counts.v1.json": 103,
  "catalog-registrations.v1.json": 100,
  "existing-v1-bindings.v1.json": 18,
  "parity-abi.v1.json": 3,
  "validation-errors.v1.json": 56,
};

function fail(message: string): never {
  throw new Error(`bootstrap-v2 F0 verification failed: ${message}`);
}

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) fail(message);
}

function isObject(value: JsonValue | unknown): value is JsonObject {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function object(value: JsonValue | unknown, path: string): JsonObject {
  assert(isObject(value), `${path} must be an object`);
  return value;
}

function array(value: JsonValue | unknown, path: string): JsonValue[] {
  assert(Array.isArray(value), `${path} must be an array`);
  return value;
}

function string(value: JsonValue | unknown, path: string): string {
  assert(typeof value === "string", `${path} must be a string`);
  return value;
}

function number(value: JsonValue | unknown, path: string): number {
  assert(typeof value === "number" && Number.isFinite(value), `${path} must be a finite number`);
  return value;
}

function exactKeys(value: JsonObject, expected: readonly string[], path: string): void {
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  assert(actual.length === wanted.length && actual.every((key, index) => key === wanted[index]), `${path} has unexpected or missing members`);
}

function sha256(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function utf8(bytes: Uint8Array, path: string): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    fail(`${path} is not valid UTF-8`);
  }
}

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  return left.byteLength === right.byteLength && left.every((byte, index) => byte === right[index]);
}

function parseStringToken(source: string, start: number): { readonly end: number; readonly value: string } {
  let index = start + 1;
  let value = "";
  while (index < source.length) {
    const code = source.charCodeAt(index);
    if (code === 0x22) return { end: index + 1, value };
    if (code < 0x20) throw new JsonScanSignal("syntax");
    if (code !== 0x5c) {
      value += source[index];
      index += 1;
      continue;
    }
    index += 1;
    if (index >= source.length) throw new JsonScanSignal("syntax");
    const escape = source[index] ?? "";
    if (escape === "u") {
      const hex = source.slice(index + 1, index + 5);
      if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw new JsonScanSignal("syntax");
      const codeUnit = Number.parseInt(hex, 16);
      index += 5;
      if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
        if (source.slice(index, index + 2) !== "\\u") throw new JsonScanSignal("lone-surrogate");
        const lowHex = source.slice(index + 2, index + 6);
        if (!/^[dD][c-fC][0-9a-fA-F]{2}$/.test(lowHex)) throw new JsonScanSignal("lone-surrogate");
        value += String.fromCodePoint(0x10000 + ((codeUnit - 0xd800) << 10) + (Number.parseInt(lowHex, 16) - 0xdc00));
        index += 6;
      } else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
        throw new JsonScanSignal("lone-surrogate");
      } else {
        value += String.fromCharCode(codeUnit);
      }
      continue;
    }
    const escapes: Record<string, string> = { '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
    const replacement = escapes[escape];
    if (replacement === undefined) throw new JsonScanSignal("syntax");
    value += replacement;
    index += 1;
  }
  throw new JsonScanSignal("syntax");
}

function scanJson(source: string): void {
  let index = 0;
  const whitespace = (): void => {
    while (index < source.length && /[\t\n\r ]/.test(source[index] ?? "")) index += 1;
  };
  const value = (): void => {
    whitespace();
    const current = source[index];
    if (current === '"') {
      const parsed = parseStringToken(source, index);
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
        if (source[index] !== '"') throw new JsonScanSignal("syntax");
        const key = parseStringToken(source, index);
        if (keys.has(key.value)) throw new JsonScanSignal("duplicate");
        keys.add(key.value);
        index = key.end;
        whitespace();
        if (source[index] !== ":") throw new JsonScanSignal("syntax");
        index += 1;
        value();
        whitespace();
        if (source[index] === "}") {
          index += 1;
          return;
        }
        if (source[index] !== ",") throw new JsonScanSignal("syntax");
        index += 1;
      }
      throw new JsonScanSignal("syntax");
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
        if (source[index] !== ",") throw new JsonScanSignal("syntax");
        index += 1;
      }
      throw new JsonScanSignal("syntax");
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
    const numberMatch = source.slice(index).match(/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/);
    if (numberMatch?.[0] !== undefined) {
      const token = numberMatch[0];
      const parsed = Number(token);
      if (!Number.isFinite(parsed)) throw new JsonScanSignal("unsafe-integer");
      if (Number.isInteger(parsed) && !Number.isSafeInteger(parsed)) throw new JsonScanSignal("unsafe-integer");
      index += token.length;
      return;
    }
    throw new JsonScanSignal("syntax");
  };
  value();
  whitespace();
  if (index !== source.length) throw new JsonScanSignal("syntax");
}

function strictJson(bytes: Uint8Array): JsonValue {
  let source: string;
  try {
    source = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    sourceFailure("JsonInvalidUtf8", "");
  }
  try {
    scanJson(source);
  } catch (error) {
    if (!(error instanceof JsonScanSignal)) throw error;
    if (error.kind === "duplicate") sourceFailure("DuplicateJsonKey", "");
    if (error.kind === "lone-surrogate") sourceFailure("JsonForbiddenLoneSurrogate", "");
    if (error.kind === "unsafe-integer") sourceFailure("IntegerNotSafe", "");
    sourceFailure("JsonSyntaxInvalid", "");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(source) as unknown;
  } catch {
    sourceFailure("JsonSyntaxInvalid", "");
  }
  assertSourceJsonValue(parsed);
  return parsed;
}

function assertWellFormedString(value: string, path: string): void {
  for (let index = 0; index < value.length; index += 1) {
    const codeUnit = value.charCodeAt(index);
    if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      assert(next >= 0xdc00 && next <= 0xdfff, `${path} contains a lone surrogate`);
      index += 1;
    } else assert(!(codeUnit >= 0xdc00 && codeUnit <= 0xdfff), `${path} contains a lone surrogate`);
  }
}

function assertSourceJsonValue(value: unknown): asserts value is JsonValue {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    if (typeof value === "string") {
      try {
        assertWellFormedString(value, "");
      } catch {
        sourceFailure("JsonForbiddenLoneSurrogate", "");
      }
    }
    return;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value))) sourceFailure("IntegerNotSafe", "");
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((child) => assertSourceJsonValue(child));
    return;
  }
  assert(isObject(value), "JSON source is not JSON data");
  for (const child of Object.values(value)) assertSourceJsonValue(child);
}

function assertJsonValue(value: unknown, path: string): asserts value is JsonValue {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    if (typeof value === "string") assertWellFormedString(value, path);
    return;
  }
  if (typeof value === "number") {
    assert(Number.isFinite(value), `${path} contains a non-finite number`);
    if (Number.isInteger(value)) assert(Number.isSafeInteger(value), `${path} contains a non-safe integer`);
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((child, index) => assertJsonValue(child, `${path}/${index}`));
    return;
  }
  assert(isObject(value), `${path} is not JSON data`);
  for (const [key, child] of Object.entries(value)) {
    assertJsonValue(key, `${path} property name`);
    assertJsonValue(child, `${path}/${key}`);
  }
}

function canonicalJson(value: JsonValue): string {
  if (value === null) return "null";
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    assert(Number.isFinite(value), "canonical JSON cannot contain a non-finite number");
    assert(!Number.isInteger(value) || Number.isSafeInteger(value), "canonical JSON cannot contain a non-safe integer");
    return JSON.stringify(value) as string;
  }
  if (Array.isArray(value)) return `[${value.map((child) => canonicalJson(child)).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key] as JsonValue)}`).join(",")}}`;
}

function walkYamlNode(node: Node | Pair<Node, Node | null> | null | undefined, visit: (current: Node | Pair<Node, Node | null>) => string | null): string | null {
  if (node === null || node === undefined) return null;
  const found = visit(node);
  if (found !== null) return found;
  if (isMap(node)) {
    for (const pair of node.items) {
      const pairResult = walkYamlNode(pair as Pair<Node, Node | null>, visit);
      if (pairResult !== null) return pairResult;
    }
  } else if (isSeq(node)) {
    for (const item of node.items) {
      const itemResult = walkYamlNode(item as Node | null, visit);
      if (itemResult !== null) return itemResult;
    }
  } else if ("key" in node && "value" in node) {
    const keyResult = walkYamlNode(node.key as Node | null, visit);
    if (keyResult !== null) return keyResult;
    return walkYamlNode(node.value as Node | null, visit);
  }
  return null;
}

type YamlForbiddenCode = "YamlAnchorForbidden" | "YamlAliasForbidden" | "YamlMergeKeyForbidden" | "YamlCustomTagForbidden";

function yamlHasCategory(document: ReturnType<typeof parseDocument>, category: YamlForbiddenCode): boolean {
  const root = document.contents as Node | null;
  return walkYamlNode(root, (node) => {
    if (category === "YamlAliasForbidden") return isAlias(node) ? category : null;
    if (category === "YamlAnchorForbidden") return isNode(node) && "anchor" in node && node.anchor !== undefined ? category : null;
    if (category === "YamlCustomTagForbidden") return isNode(node) && "tag" in node && node.tag !== undefined ? category : null;
    if ("key" in node && isScalar(node.key)) return node.key.type === "PLAIN" && node.key.value === "<<" ? category : null;
    return null;
  }) !== null;
}

function classifyYamlForbidden(document: ReturnType<typeof parseDocument>): YamlForbiddenCode | null {
  const categories: YamlForbiddenCode[] = ["YamlAnchorForbidden", "YamlAliasForbidden", "YamlMergeKeyForbidden", "YamlCustomTagForbidden"];
  return categories.find((category) => yamlHasCategory(document, category)) ?? null;
}

function assertSourceYamlJsonData(value: unknown): asserts value is JsonValue {
  if (value === null || typeof value === "boolean") return;
  if (typeof value === "string") {
    try {
      assertWellFormedString(value, "");
    } catch {
      sourceFailure("JsonForbiddenLoneSurrogate", "");
    }
    return;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value))) sourceFailure("YamlNonJsonScalarForbidden", "/payload");
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((child) => assertSourceYamlJsonData(child));
    return;
  }
  if (value instanceof Date || value instanceof Uint8Array || value instanceof Map || value instanceof Set || !isObject(value)) sourceFailure("YamlNonJsonScalarForbidden", "/payload");
  for (const [key, child] of Object.entries(value)) {
    try {
      assertWellFormedString(key, "");
    } catch {
      sourceFailure("JsonForbiddenLoneSurrogate", "");
    }
    assertSourceYamlJsonData(child);
  }
}

function strictYaml(bytes: Uint8Array): JsonValue {
  let source: string;
  try {
    source = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    sourceFailure("YamlInvalidUtf8", "/payload");
  }
  const document = parseDocument(source, { uniqueKeys: true });
  if (document.errors.some((error) => error.code !== "DUPLICATE_KEY")) sourceFailure("YamlSyntaxInvalid", "/payload");
  if (document.errors.some((error) => error.code === "DUPLICATE_KEY")) sourceFailure("DuplicateYamlKey", "/payload");
  const forbidden = classifyYamlForbidden(document);
  if (forbidden !== null) sourceFailure(forbidden, "/payload");
  let value: unknown;
  try {
    value = document.toJS({ mapAsMap: false });
  } catch {
    sourceFailure("YamlSyntaxInvalid", "/payload");
  }
  assertSourceYamlJsonData(value);
  return value;
}

function parseSource(bytes: Uint8Array, format: SourceFormat): JsonValue {
  return format.endsWith("Json") ? strictJson(bytes) : strictYaml(bytes);
}

function canonicalizeSource(bytes: Uint8Array, format: SourceFormat): CanonicalizationResult {
  if (format === "OpaqueBinary") return { tag: "OpaqueBinary", canonicalBytes: bytes.slice(), semanticAuthority: false };
  const parsedValue = parseSource(bytes, format);
  const canonicalText = canonicalJson(parsedValue);
  const semanticValue = JSON.parse(canonicalText) as JsonValue;
  return { tag: "JsonData", semanticValue, canonicalBytes: new TextEncoder().encode(canonicalText), semanticAuthority: false };
}

async function readJson(relativePath: string): Promise<{ readonly bytes: Uint8Array; readonly value: JsonObject }> {
  const bytes = await readFile(join(ROOT, relativePath));
  const value = strictJson(bytes);
  return { bytes, value: object(value, relativePath) };
}

async function gitShow(relativePath: string, revision: string): Promise<Uint8Array> {
  const process = Bun.spawn(["git", "show", `${revision}:${relativePath}`], { cwd: ROOT, stdout: "pipe", stderr: "pipe" });
  const [status, stdout, stderr] = await Promise.all([process.exited, new Response(process.stdout).arrayBuffer(), new Response(process.stderr).text()]);
  assert(status === 0, `git show ${revision}:${relativePath} failed: ${stderr.trim()}`);
  return new Uint8Array(stdout);
}

async function verifyGitPin(revision: string, relativePath: string): Promise<Uint8Array> {
  const process = Bun.spawn(["git", "cat-file", "-e", `${revision}^{commit}`], { cwd: ROOT, stdout: "ignore", stderr: "pipe" });
  const [status, stderr] = await Promise.all([process.exited, new Response(process.stderr).text()]);
  assert(status === 0, `required commit ${revision} is unavailable: ${stderr.trim()}`);
  return gitShow(relativePath, revision);
}

function verifyIndexShape(index: JsonObject): void {
  exactKeys(index, ["schemaVersion", "tag", "campaignBaseCommit", "designContentCommit", "authorizationCommit", "cargoLockSha256", "bunLockSha256", "rawHashAlgorithm", "semanticHashAlgorithm", "selfExclusionRule", "appendixSortKey", "status", "adjudicationStatus", "pendingRegistrationId", "deferredObligations", "appendices"], "normative index");
  assert(index.schemaVersion === "chaos.bootstrap-v2-normative-index/v1", "normative index schemaVersion mismatch");
  assert(index.tag === "BootstrapV2NormativeIndex", "normative index tag mismatch");
  assert(index.campaignBaseCommit === CAMPAIGN_BASE, "campaign base commit mismatch");
  assert(index.designContentCommit === DESIGN_CONTENT_COMMIT, "design content commit mismatch");
  assert(index.authorizationCommit === AUTHORIZATION_COMMIT, "authorization commit mismatch");
  assert(index.cargoLockSha256 === CARGO_LOCK_SHA256, "Cargo.lock pin mismatch");
  assert(index.bunLockSha256 === BUN_LOCK_SHA256, "bun.lock pin mismatch");
  assert(index.rawHashAlgorithm === "SHA-256 over exact repository file bytes", "raw hash algorithm mismatch");
  assert(index.semanticHashAlgorithm === "SHA-256 over RFC 8785 JSON Canonicalization Scheme bytes of the parsed JSON value", "semantic hash algorithm mismatch");
  assert(index.selfExclusionRule === "normative-index.v1.json and README.md are not members of appendices and are not included in this hash inventory", "index self-exclusion rule mismatch");
  assert(index.appendixSortKey === "path", "index appendix sort key mismatch");
  assert(index.status === "ready_for_f0_final_adjudication", "index status mismatch");
  assert(index.adjudicationStatus === "final", "index adjudication status mismatch");
  assert(index.pendingRegistrationId === null, "index pending registration mismatch");
  const deferred = array(index.deferredObligations, "normative index deferredObligations");
  assert(deferred.length === 1, "normative index must contain one deferred obligation");
  const obligation = object(deferred[0], "deferred obligation");
  exactKeys(obligation, ["obligationId", "registrationId", "campaignOneRulingRef", "campaignOneContractStatus", "runtimeResultTag", "chartValidationStatus", "semanticAuthority", "deferredOwner", "futureConversionTarget", "futureHelmChartGoRef", "activationRule"], "deferred obligation");
  assert(obligation.registrationId === "manifest-member.selected-values", "deferred registration mismatch");
  assert(obligation.campaignOneRulingRef === SELECTED_VALUES_OBLIGATION_RULING, "deferred ruling mismatch");
  assert(obligation.campaignOneContractStatus === "final" && obligation.runtimeResultTag === "SyntaxValidatedPendingChart" && obligation.chartValidationStatus === "pending" && obligation.semanticAuthority === false, "deferred obligation state mismatch");
  assert(obligation.futureHelmChartGoRef === null, "deferred obligation must not name a future chart GO");
  const appendices = array(index.appendices, "normative index appendices");
  assert(appendices.length === APPENDIX_PATHS.length, "normative index appendix count mismatch");
  const paths = appendices.map((row, indexValue) => string(object(row, `appendix ${indexValue}`).path, `appendix ${indexValue}.path`));
  assert(paths.every((path, indexValue) => path === APPENDIX_PATHS[indexValue]), "normative index appendix order or path set mismatch");
  for (const rowValue of appendices) {
    const row = object(rowValue, "normative index appendix");
    exactKeys(row, ["path", "rawFileSha256", "rfc8785SemanticSha256", "rowCount", "rowCountBasis", "status"], "normative index appendix");
    assert(row.status === "final", `normative appendix ${String(row.path)} is not final`);
    assert(typeof row.rowCount === "number" && Number.isSafeInteger(row.rowCount) && row.rowCount >= 0, `normative appendix ${String(row.path)} rowCount invalid`);
  }
}

function verifyCatalogShape(catalog: JsonObject): void {
  exactKeys(catalog, ["schemaVersion", "tag", "primaryRowCount", "campaignBaseCommit", "rowSortKey", "dispatchRouteSortKey", "dispatchRouteCount", "sliceDefinitions", "vocabularies", "signerTierRules", "domainVocabularies", "dispatchRoutes", "selectedValuesDecision", "registrations"], "catalog");
  assert(catalog.schemaVersion === "chaos.bootstrap-v2-catalog-registrations/v1" && catalog.tag === "BootstrapV2CatalogRegistrations", "catalog identity mismatch");
  assert(catalog.primaryRowCount === 100 && catalog.campaignBaseCommit === CAMPAIGN_BASE && catalog.rowSortKey === "registrationId" && catalog.dispatchRouteSortKey === "dispatchKey" && catalog.dispatchRouteCount === 41, "catalog count or pin mismatch");
  const slices = object(catalog.sliceDefinitions, "catalog sliceDefinitions");
  exactKeys(slices, ["F0", "F1", "F2"], "catalog sliceDefinitions");
  const vocabularies = object(catalog.vocabularies, "catalog vocabularies");
  exactKeys(vocabularies, ["frameKinds", "encodings", "sourcePolicies", "validationModes", "classifications", "adjudicationStatuses", "roles", "domains", "admissionRecordKinds", "runnerRecordKinds", "signerTiers", "innerRouteKinds", "capIds"], "catalog vocabularies");
  for (const [name, values] of Object.entries(vocabularies)) {
    const entries = array(values, `catalog vocabularies.${name}`).map((value, index) => string(value, `catalog vocabularies.${name}[${index}]`));
    assert(new Set(entries).size === entries.length, `catalog vocabulary ${name} contains duplicates`);
  }
  assert(array(vocabularies.capIds, "catalog vocabularies.capIds").length === 103, "catalog cap vocabulary count mismatch");
  const domainVocabularies = object(catalog.domainVocabularies, "catalog domainVocabularies");
  exactKeys(domainVocabularies, ["signature", "digest", "vector"], "catalog domainVocabularies");
  for (const [name, values] of Object.entries(domainVocabularies)) assert(array(values, `catalog domainVocabularies.${name}`).every((value) => typeof value === "string"), `catalog domain vocabulary ${name} is invalid`);
  const routes = array(catalog.dispatchRoutes, "catalog dispatchRoutes");
  assert(routes.length === 41, "catalog dispatch route count mismatch");
  let previousRoute = "";
  const routeKeys = new Set<string>();
  for (const [index, routeValue] of routes.entries()) {
    const route = object(routeValue, `catalog dispatchRoutes[${index}]`);
    exactKeys(route, ["dispatchKey", "frameKind", "schemaId", "encoding", "registrationId", "payloadSchemaVersion", "payloadTag", "payloadRecordKind"], "catalog dispatch route");
    const dispatchKey = string(route.dispatchKey, "catalog dispatch route.dispatchKey");
    assert(dispatchKey > previousRoute && !routeKeys.has(dispatchKey), "catalog dispatch routes are not strictly sorted and unique");
    previousRoute = dispatchKey;
    routeKeys.add(dispatchKey);
    assert(dispatchKey === `${String(route.frameKind)}|${String(route.schemaId)}|${String(route.encoding)}`, `dispatch route ${dispatchKey} does not serialize its triple`);
  }
  const registrations = array(catalog.registrations, "catalog registrations");
  assert(registrations.length === 100, "catalog registration count mismatch");
  let previousRegistration = "";
  const registrationIds = new Set<string>();
  const conceptualKeys = new Set<string>();
  for (const [index, registrationValue] of registrations.entries()) {
    const registration = object(registrationValue, `catalog registrations[${index}]`);
    exactKeys(registration, ["registrationId", "schemaId", "generatedFilename", "classification", "frameKind", "encoding", "sourcePolicy", "validationMode", "directCapId", "enclosingRoute", "encodedInnerRoutes", "designCitation", "owningSlice", "adjudicationStatus"], "catalog registration");
    const registrationId = string(registration.registrationId, "catalog registration.registrationId");
    assert(registrationId > previousRegistration && !registrationIds.has(registrationId), "catalog registrations are not strictly sorted and unique");
    previousRegistration = registrationId;
    registrationIds.add(registrationId);
    const conceptualKey = `${String(registration.schemaId)}|${String(registration.enclosingRoute)}`;
    assert(!conceptualKeys.has(conceptualKey), `duplicate conceptual registration ${conceptualKey}`);
    conceptualKeys.add(conceptualKey);
    assert(registration.adjudicationStatus === "final", `catalog registration ${registrationId} is not final`);
    const classification = string(registration.classification, `${registrationId}.classification`);
    const validationMode = string(registration.validationMode, `${registrationId}.validationMode`);
    const generatedFilename = registration.generatedFilename;
    if (classification === "existing" || classification === "existing-schema-proposed-artifact") {
      assert(validationMode === "ExistingV1Binding" && generatedFilename === null, `existing registration ${registrationId} does not use an existing binding`);
    } else if (classification === "proposed") {
      assert(validationMode === "GeneratedClosedSchema" && typeof generatedFilename === "string", `proposed registration ${registrationId} lacks a generated schema filename`);
    } else if (classification === "schema-less-policy") {
      assert((validationMode === "PureNonSchemaValidator" || validationMode === "DeferredSelectedValuesChartValidation") && generatedFilename === null, `schema-less registration ${registrationId} is not a pure or deferred validator`);
    } else {
      assert(classification === "external-standard" && validationMode === "ExternalCanonicalProfile" && generatedFilename === null, `external registration ${registrationId} has an invalid validation mode`);
    }
    const innerRoutes = array(registration.encodedInnerRoutes, `${registrationId}.encodedInnerRoutes`);
    for (const [innerIndex, innerValue] of innerRoutes.entries()) {
      const inner = object(innerValue, `${registrationId}.encodedInnerRoutes[${innerIndex}]`);
      exactKeys(inner, ["routeKind", "logicalPath", "schemaId"], "catalog encoded-inner route");
    }
  }
  const selected = object(catalog.selectedValuesDecision, "catalog selectedValuesDecision");
  exactKeys(selected, ["registrationId", "rulingRef", "campaignOneContractStatus", "validationMode", "schemaId", "generatedFilename", "runtimeResultTag", "chartValidationStatus", "semanticAuthority", "deferredOwner", "futureConversionTarget", "futureChartGoRef", "futureConversionRule"], "catalog selectedValuesDecision");
  assert(selected.registrationId === "manifest-member.selected-values" && selected.rulingRef === SELECTED_VALUES_RULING && selected.campaignOneContractStatus === "final" && selected.validationMode === "DeferredSelectedValuesChartValidation" && selected.chartValidationStatus === "pending" && selected.semanticAuthority === false && selected.futureChartGoRef === null, "selected-values catalog ruling mismatch");
}

function verifyValidationShape(validation: JsonObject, parity: JsonObject): void {
  exactKeys(validation, ["schemaVersion", "tag", "primaryRowCount", "rowSortKey", "operationVocabulary", "errorOutputContract", "precedence", "publicCanonicalizationOrder", "publicParserValidationOrder", "publicCapValidationOrder", "futurePrivateTransportValidationOrder", "strictJsonContract", "strictYamlJsonDataV2Contract", "sourceEqualityRules", "deferredSelectedValuesChartValidation", "errorRows"], "validation errors");
  assert(validation.schemaVersion === "chaos.bootstrap-v2-validation-errors/v1" && validation.tag === "BootstrapV2ValidationErrors" && validation.primaryRowCount === 56, "validation error identity or count mismatch");
  const rows = array(validation.errorRows, "validation error rows");
  assert(rows.length === 56, "validation error row count mismatch");
  const tuple = (row: JsonObject): [number, number, number, number, number, string] => [number(row.stageOrdinal, "validation stageOrdinal"), number(row.propertyOrdinal, "validation propertyOrdinal"), number(row.logicalPathOrdinal, "validation logicalPathOrdinal"), number(row.validationOrdinal, "validation validationOrdinal"), number(row.encodedInnerOrdinal, "validation encodedInnerOrdinal"), string(row.errorCode, "validation errorCode")];
  let previous: [number, number, number, number, number, string] | null = null;
  const compareTuples = (left: [number, number, number, number, number, string], right: [number, number, number, number, number, string]): number => {
    for (let index = 0; index < 5; index += 1) {
      const leftValue = left[index] as number;
      const rightValue = right[index] as number;
      if (leftValue !== rightValue) return leftValue - rightValue;
    }
    return left[5].localeCompare(right[5]);
  };
  const codes = new Set<string>();
  for (const [index, rowValue] of rows.entries()) {
    const row = object(rowValue, `validation error row ${index}`);
    exactKeys(row, ["errorCode", "applicableOperations", "stage", "stageOrdinal", "propertyOrdinal", "logicalPathOrdinal", "validationOrdinal", "encodedInnerOrdinal", "path", "allowsObserved", "allowsLimit"], "validation error row");
    const current = tuple(row);
    if (previous !== null) assert(compareTuples(current, previous) > 0, "validation error rows are not strictly sorted");
    previous = current;
    const code = string(row.errorCode, "validation error code");
    assert(!codes.has(code), `duplicate validation error code ${code}`);
    codes.add(code);
    assert(array(row.applicableOperations, `${code}.applicableOperations`).every((operation) => ["canonicalize", "parse", "cap", "future-private-transport"].includes(String(operation))), `${code} has an unknown operation`);
    assert(typeof row.allowsObserved === "boolean" && typeof row.allowsLimit === "boolean", `${code} optional-field flags are invalid`);
    if (code.includes("Prefix") || code.includes("Aggregate") || code === "FrameCountOutOfRange" || code === "TrailingFrameForbidden") assert(array(row.applicableOperations, `${code}.applicableOperations`).every((operation) => operation === "future-private-transport"), `${code} leaks future transport into public operations`);
  }
  const operationSet = (code: string): string[] => {
    const row = rows.map((value) => object(value, "validation error row")).find((candidate) => candidate.errorCode === code);
    assert(row !== undefined, `validation error row ${code} is missing`);
    return array(row.applicableOperations, `${code}.applicableOperations`).map((operation) => String(operation));
  };
  assert(operationSet("JsonTopLevelKindInvalid").join("|") === "parse", "JsonTopLevelKindInvalid must remain parse-only");
  assert(operationSet("NonCanonicalNumber").join("|") === "parse", "NonCanonicalNumber must remain parse-only");
  assert(operationSet("IntegerNotSafe").join("|") === "canonicalize|parse", "IntegerNotSafe must apply to canonicalize and parse");
  const errorVocabulary = array(parity.errorCodeVocabulary, "parity.errorCodeVocabulary").map((value, index) => string(value, `parity.errorCodeVocabulary[${index}]`));
  assert(errorVocabulary.length === codes.size && errorVocabulary.every((code) => codes.has(code)), "parity and validation error vocabularies differ");
  const parserOrder = array(validation.publicParserValidationOrder, "validation publicParserValidationOrder").map((value, index) => string(value, `parser validation order[${index}]`));
  assert(parserOrder.every((step) => !/prefix|aggregate|frame-count|trailing-frame|terminal/i.test(step)), "public parser validation order contains private transport stages");
  const deferred = object(validation.deferredSelectedValuesChartValidation, "validation deferred selected-values");
  assert(deferred.registrationId === "manifest-member.selected-values" && deferred.adjudicationStatus === "final" && deferred.rulingRef === SELECTED_VALUES_RULING && deferred.campaignOneSemanticAuthority === false, "validation deferred selected-values ruling mismatch");
  const gate = object(deferred.futureChartConversionGate, "validation future chart conversion gate");
  assert(gate.futureHelmChartGoRef === null && gate.allSatisfied === false && gate.activationState === "blocked", "future chart conversion gate is not blocked");
}

function verifyParityShape(parity: JsonObject): void {
  exactKeys(parity, ["schemaVersion", "tag", "primaryRowCount", "byteContainerRepresentation", "sourceFormatType", "typescriptRuntimeFunctions", "rustRuntimeFunctions", "publicInputContract", "parserInputContract", "capInputContract", "supportTypeConcepts", "parityErrorType", "resultAuthorityContract", "resultTypes", "parsedArtifactType", "errorCodeVocabulary"], "parity ABI");
  assert(parity.schemaVersion === "chaos.bootstrap-v2-parity-abi/v1" && parity.tag === "BootstrapV2ParityAbi" && parity.primaryRowCount === 3, "parity ABI identity or count mismatch");
  const sourceType = object(parity.sourceFormatType, "parity sourceFormatType");
  exactKeys(sourceType, ["name", "members", "typescript", "rust"], "parity sourceFormatType");
  const members = array(sourceType.members, "parity sourceFormatType.members").map((value, index) => string(value, `parity sourceFormatType.members[${index}]`));
  assert(members.join("|") === "CanonicalJson|CanonicalYaml|ExactSourceJson|ExactSourceYaml|OpaqueBinary", "parity source formats mismatch");
  const tsFunctions = array(parity.typescriptRuntimeFunctions, "parity TypeScript runtime functions").map((value, index) => string(value, `parity TypeScript runtime function ${index}`));
  assert(tsFunctions.length === 3 && tsFunctions.some((value) => value.includes("canonicalizeBootstrapV2ForParity")) && tsFunctions.some((value) => value.includes("parseBootstrapV2ArtifactForParity")) && tsFunctions.some((value) => value.includes("enforceBootstrapV2CapForParity")), "parity TypeScript function ABI mismatch");
  const support = array(parity.supportTypeConcepts, "parity supportTypeConcepts");
  assert(support.length === 7, "parity support type count mismatch");
  for (const [index, value] of support.entries()) exactKeys(object(value, `parity support type ${index}`), ["concept", "typescriptName", "rustName"], "parity support type");
  const authority = object(parity.resultAuthorityContract, "parity resultAuthorityContract");
  assert(authority.markerField === "semanticAuthority" && authority.literal === false, "parity authority marker mismatch");
  const resultTypes = object(parity.resultTypes, "parity resultTypes");
  for (const [name, value] of Object.entries(resultTypes)) {
    const resultType = object(value, `parity result type ${name}`);
    exactKeys(resultType, ["discriminant", "arms"], `parity result type ${name}`);
    for (const [armIndex, armValue] of array(resultType.arms, `${name}.arms`).entries()) exactKeys(object(armValue, `${name}.arms[${armIndex}]`), ["tag", "fields"], "parity result arm");
  }
}

function verifyCapsShape(caps: JsonObject): void {
  exactKeys(caps, ["schemaVersion", "tag", "primaryRowCount", "byteUnit", "prefixBytes", "rowSortKey", "proofModeVocabulary", "accountingDomainVocabulary", "formulaRows", "rows", "representativeMeasurements", "requiredBoundaryProofs"], "caps-counts");
  assert(caps.schemaVersion === "chaos.bootstrap-v2-caps-counts/v1" && caps.tag === "BootstrapV2CapsCounts" && caps.primaryRowCount === 103 && caps.prefixBytes === 8, "caps identity or count mismatch");
  const rows = array(caps.rows, "caps rows");
  assert(rows.length === 103, "caps row count mismatch");
  let previous = "";
  const ids = new Set<string>();
  for (const [index, value] of rows.entries()) {
    const row = object(value, `caps row ${index}`);
    exactKeys(row, ["capId", "boundaryKind", "accountingDomain", "inclusiveLimitBytes", "inclusiveCountRange", "proofMode", "prerequisiteStages", "designCitation"], "caps row");
    const capId = string(row.capId, "cap row capId");
    assert(capId > previous && !ids.has(capId), "caps rows are not strictly sorted and unique");
    previous = capId;
    ids.add(capId);
    if (row.boundaryKind === "bytes") assert(typeof row.inclusiveLimitBytes === "number" && Number.isSafeInteger(row.inclusiveLimitBytes) && row.inclusiveLimitBytes >= 0 && row.inclusiveCountRange === null, `${capId} byte row shape mismatch`);
    else assert(row.boundaryKind === "count" && row.inclusiveLimitBytes === null && isObject(row.inclusiveCountRange), `${capId} count row shape mismatch`);
  }
  const formulaRows = array(caps.formulaRows, "caps formula rows");
  for (const [index, value] of formulaRows.entries()) exactKeys(object(value, `formula row ${index}`), ["formulaId", "expression", "result", "designCitation"], "caps formula row");
  const proofs = object(caps.requiredBoundaryProofs, "caps requiredBoundaryProofs");
  exactKeys(proofs, ["byteRule", "countRule", "aggregateRule", "metadataRule", "frameMigrationRule", "designCitation"], "caps requiredBoundaryProofs");
}

export function verifySuppliedAppendixRawHashes(appendixBytes: ReadonlyMap<string, Uint8Array>): void {
  assert(appendixBytes.size === APPENDIX_PATHS.length, "supplied appendix set is not exact");
  for (const relativePath of APPENDIX_PATHS) {
    const bytes = appendixBytes.get(relativePath);
    assert(bytes !== undefined, `supplied appendix is missing: ${relativePath}`);
    assert(sha256(bytes) === EXPECTED_APPENDIX_RAW_HASHES[relativePath], `supplied appendix raw SHA-256 mismatch: ${relativePath}`);
    const value = strictJson(bytes);
    const appendixName = relativePath.split("/").at(-1) as string;
    const expectedCount = EXPECTED_ROW_COUNTS[appendixName];
    const parsed = object(value, relativePath);
    const rowField = appendixName === "catalog-registrations.v1.json" ? "registrations" : appendixName === "validation-errors.v1.json" ? "errorRows" : appendixName === "caps-counts.v1.json" || appendixName === "existing-v1-bindings.v1.json" ? "rows" : null;
    if (rowField !== null) assert(array(parsed[rowField], `${relativePath}.${rowField}`).length === expectedCount, `${relativePath} supplied row count mismatch`);
    if (appendixName === "parity-abi.v1.json") assert(parsed.primaryRowCount === expectedCount, `${relativePath} supplied primaryRowCount mismatch`);
  }
}

async function verifyImmutableInputs(): Promise<NormativeInputs> {
  for (const relativePath of PREF0_PATHS) {
    const current = await readFile(join(ROOT, relativePath));
    const campaignBytes = await gitShow(relativePath, PREF0_SUCCESSOR);
    assert(bytesEqual(current, campaignBytes), `immutable PreF0 path changed: ${relativePath}`);
  }
  const indexData = await readJson("docs/chaos-aimock-bootstrap-v2-normative/normative-index.v1.json");
  assert(sha256(indexData.bytes) === NORMATIVE_INDEX_SHA256, "normative-index raw SHA-256 mismatch");
  verifyIndexShape(indexData.value);
  const designBytes = await verifyGitPin(DESIGN_CONTENT_COMMIT, "docs/chaos-aimock-bootstrap-v2-regate.md");
  const authorizationBytes = await verifyGitPin(AUTHORIZATION_COMMIT, "docs/chaos-aimock-bootstrap-v2-implementation-authorization.md");
  const designText = utf8(designBytes, "design content");
  const authorizationText = utf8(authorizationBytes, "authorization content");
  assert(designText.includes("CanonicalJson") && designText.includes("RFC 8785") && designText.includes("Counts, caps"), "design content canonicalization or cap reference missing");
  assert(authorizationText.includes("isolated") && authorizationText.includes("implementation-gate") && authorizationText.includes("Authorized work"), "authorization content pin missing");
  const cargo = await readFile(join(ROOT, "Cargo.lock"));
  const bun = await readFile(join(ROOT, "bun.lock"));
  assert(sha256(cargo) === CARGO_LOCK_SHA256, "Cargo.lock SHA-256 mismatch");
  assert(sha256(bun) === BUN_LOCK_SHA256, "bun.lock SHA-256 mismatch");
  const appendixBytes = new Map<string, Uint8Array>();
  for (const relativePath of APPENDIX_PATHS) appendixBytes.set(relativePath, await readFile(join(ROOT, relativePath)));
  verifySuppliedAppendixRawHashes(appendixBytes);
  const values = new Map<string, JsonObject>();
  for (const relativePath of APPENDIX_PATHS) {
    const data = await readJson(relativePath);
    const rawHash = sha256(data.bytes);
    assert(rawHash === EXPECTED_APPENDIX_RAW_HASHES[relativePath], `${relativePath} raw SHA-256 mismatch`);
    const appendixName = relativePath.split("/").at(-1) as string;
    const indexRow = array(indexData.value.appendices, "normative index appendices").map((row) => object(row, "index appendix")).find((row) => row.path === relativePath);
    assert(indexRow !== undefined, `${relativePath} is absent from normative index`);
    assert(indexRow.rawFileSha256 === rawHash && indexRow.rfc8785SemanticSha256 === sha256(new TextEncoder().encode(canonicalJson(data.value))), `${relativePath} semantic hash mismatch`);
    const expectedCount = EXPECTED_ROW_COUNTS[appendixName];
    assert(indexRow.rowCount === expectedCount, `${relativePath} row count mismatch in index`);
    values.set(relativePath, data.value);
  }
  const catalog = values.get(APPENDIX_PATHS[1]);
  const parity = values.get(APPENDIX_PATHS[3]);
  const validation = values.get(APPENDIX_PATHS[4]);
  const bindings = values.get(APPENDIX_PATHS[2]);
  const caps = values.get(APPENDIX_PATHS[0]);
  assert(catalog !== undefined && parity !== undefined && validation !== undefined && bindings !== undefined && caps !== undefined, "appendix set is incomplete");
  verifyParityShape(parity);
  verifyCatalogShape(catalog);
  verifyValidationShape(validation, parity);
  verifyCapsShape(caps);
  const bindingRows = array(bindings.rows, "existing binding rows");
  assert(bindingRows.length === 18, "existing binding count mismatch");
  for (const [index, value] of bindingRows.entries()) {
    const row = object(value, `existing binding ${index}`);
    exactKeys(row, ["bindingId", "schemaId", "repositoryPath", "rawFileSha256", "classification", "allowedV2FrameKinds", "encoding", "capId", "encodedInnerRoutes", "designCitation"], "existing binding row");
    const path = string(row.repositoryPath, "existing binding repositoryPath");
    const bytes = await readFile(join(ROOT, path));
    assert(sha256(bytes) === row.rawFileSha256, `existing binding hash mismatch: ${path}`);
    const baseline = await gitShow(path, CAMPAIGN_BASE);
    assert(bytesEqual(bytes, baseline), `existing v1 binding changed: ${path}`);
  }
  const selected = array(catalog.registrations, "catalog registrations").map((value) => object(value, "catalog registration")).find((value) => value.registrationId === "manifest-member.selected-values");
  assert(selected !== undefined && selected.adjudicationStatus === "final" && selected.validationMode === "DeferredSelectedValuesChartValidation", "selected-values registration closure mismatch");
  return { index: indexData.value, catalog, parity, validation, bindings, caps };
}

function errorFromInputs(inputs: NormativeInputs, code: string): CorpusError {
  const rows = array(inputs.validation.errorRows, "validation error rows");
  const rowValue = rows.map((value) => object(value, "validation error row")).find((row) => row.errorCode === code && array(row.applicableOperations, `${code}.applicableOperations`).includes("canonicalize"));
  assert(rowValue !== undefined, `corpus error ${code} is not an inventoried canonicalize error`);
  const result: { code: string; path: string; observed?: number; limit?: number } = { code, path: string(rowValue.path, `${code}.path`) };
  if (rowValue.allowsObserved === true) result.observed = 0;
  if (rowValue.allowsLimit === true) result.limit = 0;
  return result;
}

function generateCorpus(inputs: NormativeInputs): Corpus {
  const blobs = new Map<string, CorpusBlob>();
  const hashes = new Map<string, string>();
  const addBlob = (blobId: string, bytes: Uint8Array): string => {
    const digest = sha256(bytes);
    const existing = hashes.get(digest);
    if (existing !== undefined) return existing;
    const blob: CorpusBlob = { blobId, bytesBase64: Buffer.from(bytes).toString("base64"), byteLength: bytes.byteLength, sha256: digest };
    blobs.set(blobId, blob);
    hashes.set(digest, blobId);
    return blobId;
  };
  const rows: CorpusRow[] = [];
  const accepted = (caseId: string, sourceFormat: SourceFormat, source: Uint8Array): void => {
    const sourceBlobId = addBlob(`source.${caseId}`, source);
    const result = canonicalizeSource(source, sourceFormat);
    const canonicalBlobId = addBlob(`canonical.${caseId}`, result.canonicalBytes);
    rows.push({ caseId, sourceFormat, sourceBlobId, expected: result.tag === "JsonData" ? { tag: "JsonData", canonicalBlobId, canonicalSha256: sha256(result.canonicalBytes), semanticValue: result.semanticValue, semanticAuthority: false } : { tag: "OpaqueBinary", canonicalBlobId, canonicalSha256: sha256(result.canonicalBytes), semanticAuthority: false } });
  };
  const rejected = (caseId: string, sourceFormat: SourceFormat, source: Uint8Array, code: string): void => {
    const sourceBlobId = addBlob(`source.${caseId}`, source);
    rows.push({ caseId, sourceFormat, sourceBlobId, expected: { tag: "Rejected", error: errorFromInputs(inputs, code), semanticAuthority: false } });
  };
  const text = (value: string): Uint8Array => new TextEncoder().encode(value);
  accepted("json-bmp-non-bmp-escapes-numbers", "CanonicalJson", text('{"z":"\\u00e9","a":"𝄞","number":1e-7,"order":[3,2,1]}'));
  accepted("json-exact-source-reordered", "ExactSourceJson", text('{\n  "b": 2,\n  "a": 1\n}\n'));
  accepted("json-canonical-empty-array", "CanonicalJson", text("[]"));
  accepted("json-scalar-string", "ExactSourceJson", text('"plain text"'));
  accepted("json-safe-integer-boundary", "CanonicalJson", text('{"maximum":9007199254740991,"minimum":0}'));
  accepted("json-nested-unicode-array", "ExactSourceJson", text('{"items":["é","𝄞",null,false]}'));
  accepted("json-noncanonical-numbers", "CanonicalJson", text('{"one":1.0,"negativeZero":-0,"exponent":1E+0,"small":1e-7}'));
  accepted("yaml-canonical-data", "CanonicalYaml", text('name: Ada\ncount: 2\nactive: true\n'));
  accepted("yaml-exact-source-reordered", "ExactSourceYaml", text('b: 2\na: 1\n'));
  accepted("yaml-json-array", "ExactSourceYaml", text('- 1\n- 2\n- 3\n'));
  accepted("yaml-quoted-metacharacters", "ExactSourceYaml", text('text: "&name *name !tag <<"\n'));
  accepted("yaml-plain-metacharacters", "ExactSourceYaml", text('text: contains &name *name !tag <<\n'));
  accepted("opaque-invalid-utf8", "OpaqueBinary", new Uint8Array([0xff, 0x00, 0x26, 0x6e, 0x61, 0x6d, 0x65]));
  rejected("json-invalid-utf8", "CanonicalJson", new Uint8Array([0x7b, 0x22, 0x61, 0x22, 0x3a, 0xc3, 0x28, 0x7d]), "JsonInvalidUtf8");
  rejected("json-invalid-syntax", "CanonicalJson", text('{"a":}'), "JsonSyntaxInvalid");
  rejected("json-duplicate-key", "ExactSourceJson", text('{"a":1,"a":2}'), "DuplicateJsonKey");
  rejected("json-lone-surrogate", "CanonicalJson", text('{"bad":"\\ud800"}'), "JsonForbiddenLoneSurrogate");
  rejected("json-unsafe-integer", "CanonicalJson", text('{"tooLarge":9007199254740992}'), "IntegerNotSafe");  rejected("yaml-invalid-utf8", "CanonicalYaml", new Uint8Array([0x61, 0x3a, 0x20, 0xc3, 0x28, 0x0a]), "YamlInvalidUtf8");
  rejected("yaml-invalid-syntax", "ExactSourceYaml", text('a: [\n'), "YamlSyntaxInvalid");
  rejected("yaml-lone-surrogate", "ExactSourceYaml", text('a: "\\ud800"\n'), "JsonForbiddenLoneSurrogate");
  rejected("yaml-duplicate-key", "ExactSourceYaml", text('a: 1\na: 2\n'), "DuplicateYamlKey");
  rejected("yaml-anchor", "CanonicalYaml", text('a: &value 1\n'), "YamlAnchorForbidden");
  rejected("yaml-alias", "CanonicalYaml", text('a: *value\n'), "YamlAliasForbidden");
  rejected("yaml-merge-key", "CanonicalYaml", text('<<: {x: 1}\n'), "YamlMergeKeyForbidden");
  rejected("yaml-mixed-anchor-alias-merge", "CanonicalYaml", text('anchor: &x 1\nalias: *x\n<<: {x: 1}\n'), "YamlAnchorForbidden");
  rejected("yaml-custom-tag", "CanonicalYaml", text('a: !!timestamp 2020-01-01\n'), "YamlCustomTagForbidden");
  rejected("yaml-non-json-scalar", "CanonicalYaml", text('a: .nan\n'), "YamlNonJsonScalarForbidden");
  const capRows = array(inputs.caps.rows, "caps rows").map((value) => object(value, "caps row"));
  const byteCap = capRows.find((row) => row.capId === "cap.frame.bootstrap-v2-payload");
  assert(byteCap !== undefined && typeof byteCap.inclusiveLimitBytes === "number", "bootstrap v2 payload cap missing");
  const byteLimit = byteCap.inclusiveLimitBytes as number;
  const coveragePredicates: CoveragePredicate[] = [
    { predicateId: "json-bmp-and-non-bmp", caseIds: ["json-bmp-non-bmp-escapes-numbers", "json-nested-unicode-array"] },
    { predicateId: "json-key-order-and-number", caseIds: ["json-bmp-non-bmp-escapes-numbers", "json-exact-source-reordered"] },
    { predicateId: "json-exact-source-retention", caseIds: ["json-exact-source-reordered", "json-scalar-string"] },
    { predicateId: "json-duplicate-keys", caseIds: ["json-duplicate-key"] },
    { predicateId: "json-lone-surrogates", caseIds: ["json-lone-surrogate"] },
    { predicateId: "json-invalid-utf8-and-syntax", caseIds: ["json-invalid-utf8", "json-invalid-syntax"] },
    { predicateId: "json-noncanonical-number-lexemes", caseIds: ["json-noncanonical-numbers"] },
    { predicateId: "json-unsafe-integer-rejection", caseIds: ["json-unsafe-integer"] },
    { predicateId: "yaml-canonical-and-exact-source", caseIds: ["yaml-canonical-data", "yaml-exact-source-reordered", "yaml-json-array"] },
    { predicateId: "yaml-quoted-metacharacter-contrast", caseIds: ["yaml-quoted-metacharacters"] },
    { predicateId: "yaml-plain-metacharacter-contrast", caseIds: ["yaml-plain-metacharacters"] },
    { predicateId: "yaml-duplicate-keys", caseIds: ["yaml-duplicate-key"] },
    { predicateId: "yaml-anchors-aliases-merges", caseIds: ["yaml-anchor", "yaml-alias", "yaml-merge-key"] },
    { predicateId: "yaml-mixed-precedence", caseIds: ["yaml-mixed-anchor-alias-merge"] },
    { predicateId: "yaml-custom-tags", caseIds: ["yaml-custom-tag"] },
    { predicateId: "yaml-non-json-scalars", caseIds: ["yaml-non-json-scalar"] },
    { predicateId: "yaml-invalid-utf8-and-syntax", caseIds: ["yaml-invalid-utf8", "yaml-invalid-syntax"] },
    { predicateId: "yaml-lone-surrogates", caseIds: ["yaml-lone-surrogate"] },
    { predicateId: "opaque-exact-byte-retention", caseIds: ["opaque-invalid-utf8"] },
  ];
  const boundaryProofs: BoundaryProof[] = [];
  for (const rowValue of capRows) {
    const capId = string(rowValue.capId, "cap row capId");
    if (rowValue.boundaryKind === "bytes") {
      const limit = number(rowValue.inclusiveLimitBytes, `${capId}.inclusiveLimitBytes`);
      boundaryProofs.push({ proofId: `${capId}.boundary`, boundaryKind: "bytes", capId, accountingDomain: string(rowValue.accountingDomain, `${capId}.accountingDomain`), evaluated: false, evaluationOwner: "F2", observations: [{ observed: Math.max(0, limit - 1), expectedDisposition: "ExpectedWithinCap" }, { observed: limit, expectedDisposition: "ExpectedWithinCap" }, { observed: limit + 1, expectedDisposition: "ExpectedOverCap" }] });
    } else {
      const range = object(rowValue.inclusiveCountRange, `${capId}.inclusiveCountRange`);
      const minimum = number(range.minimum, `${capId}.minimum`);
      const maximum = number(range.maximum, `${capId}.maximum`);
      const observations: BoundaryObservation[] = [];
      if (minimum > 0) observations.push({ observed: minimum - 1, expectedDisposition: "ExpectedOverCap" });
      observations.push({ observed: minimum, expectedDisposition: "ExpectedWithinCap" }, { observed: maximum, expectedDisposition: "ExpectedWithinCap" }, { observed: maximum + 1, expectedDisposition: "ExpectedOverCap" });
      boundaryProofs.push({ proofId: `${capId}.boundary`, boundaryKind: "count", capId, accountingDomain: string(rowValue.accountingDomain, `${capId}.accountingDomain`), evaluated: false, evaluationOwner: "F2", observations });
    }
  }
  const metadataCap = capRows.find((row) => row.capId === "cap.metadata.bootstrap-frame");
  assert(metadataCap !== undefined && typeof metadataCap.inclusiveLimitBytes === "number", "metadata cap missing");
  boundaryProofs.push({ proofId: "formula.metadata-boundary", boundaryKind: "formula", capId: "cap.metadata.bootstrap-frame", accountingDomain: "metadata-bytes", evaluated: false, evaluationOwner: "F2", observations: [{ observed: (metadataCap.inclusiveLimitBytes as number), expectedDisposition: "ExpectedWithinCap" }, { observed: (metadataCap.inclusiveLimitBytes as number) + 1, expectedDisposition: "ExpectedOverCap" }] });
  boundaryProofs.push({ proofId: "formula.frame-migration-boundary", boundaryKind: "formula", capId: "cap.frame.bootstrap-v2-payload", accountingDomain: "canonical-frame-payload-bytes", evaluated: false, evaluationOwner: "F2", observations: [{ observed: 1048576, expectedDisposition: "ExpectedOverCap" }, { observed: 2097152, expectedDisposition: "ExpectedWithinCap" }, { observed: 2097153, expectedDisposition: "ExpectedOverCap" }] });
  boundaryProofs.push({ proofId: "formula.aggregate-boundary", boundaryKind: "formula", capId: "cap.aggregate.bootstrap-v2", accountingDomain: "transport-wire-bytes", evaluated: false, evaluationOwner: "F2", observations: [{ observed: 25165824, expectedDisposition: "ExpectedWithinCap" }, { observed: 25165825, expectedDisposition: "ExpectedOverCap" }] });
  assert(byteLimit === 2097152, "bootstrap v2 payload cap changed from the fixed boundary");
  rows.sort((left, right) => left.caseId.localeCompare(right.caseId));
  const rowArrayRfc8785Sha256 = sha256(new TextEncoder().encode(canonicalJson(rows as unknown as JsonValue)));
  return {
    schemaVersion: "chaos.bootstrap-v2-canonicalization-corpus/v1",
    tag: "BootstrapV2CanonicalizationCorpus",
    caseCount: rows.length,
    rowArrayRfc8785Sha256,
    blobs: [...blobs.values()].sort((left, right) => left.blobId.localeCompare(right.blobId)),
    rows,
    coveragePredicates: coveragePredicates.sort((left, right) => left.predicateId.localeCompare(right.predicateId)),
    deferredSentinels: [{ sentinelId: "YamlParserDifferential", operation: "canonicalize", status: "deferred", evaluationOwner: "F2" }],
    boundaryEvaluation: { evaluated: false, evaluationOwner: "F2" },
    boundaryProofs: boundaryProofs.sort((left, right) => left.proofId.localeCompare(right.proofId)),
  };
}

function serialize(value: JsonValue): Uint8Array {
  return new TextEncoder().encode(`${JSON.stringify(value, null, 2)}\n`);
}

function verifyCorpusShape(corpus: JsonObject): void {
  exactKeys(corpus, ["schemaVersion", "tag", "caseCount", "rowArrayRfc8785Sha256", "blobs", "rows", "coveragePredicates", "deferredSentinels", "boundaryEvaluation", "boundaryProofs"], "canonicalization corpus");
  assert(corpus.schemaVersion === "chaos.bootstrap-v2-canonicalization-corpus/v1" && corpus.tag === "BootstrapV2CanonicalizationCorpus", "canonicalization corpus identity mismatch");
  const rows = array(corpus.rows, "canonicalization corpus rows");
  assert(corpus.caseCount === rows.length && corpus.caseCount === REQUIRED_CASE_IDS.length, "canonicalization corpus case count mismatch");
  assert(corpus.rowArrayRfc8785Sha256 === sha256(new TextEncoder().encode(canonicalJson(rows as unknown as JsonValue))), "canonicalization corpus row-array digest mismatch");
  const blobs = array(corpus.blobs, "canonicalization corpus blobs");
  const blobIds = new Set<string>();
  const blobHashes = new Set<string>();
  const blobValues = new Map<string, Uint8Array>();
  for (const [index, value] of blobs.entries()) {
    const blob = object(value, `canonicalization corpus blob ${index}`);
    exactKeys(blob, ["blobId", "bytesBase64", "byteLength", "sha256"], "canonicalization corpus blob");
    const id = string(blob.blobId, "corpus blob ID");
    const encoded = string(blob.bytesBase64, `${id}.bytesBase64`);
    assert(!blobIds.has(id) && !blobHashes.has(String(blob.sha256)), `corpus blob inventory has duplicate ${id}`);
    blobIds.add(id);
    const decoded = Buffer.from(encoded, "base64");
    assert(decoded.toString("base64") === encoded, `${id} is not canonical base64`);
    assert(blob.byteLength === decoded.byteLength && blob.sha256 === sha256(decoded), `${id} length or hash mismatch`);
    blobHashes.add(String(blob.sha256));
    blobValues.set(id, decoded);
  }
  const rowIds = new Set<string>();
  const formats = new Set<string>();
  const errorCodes = new Set<string>();
  for (const [index, value] of rows.entries()) {
    const row = object(value, `canonicalization corpus row ${index}`);
    exactKeys(row, ["caseId", "sourceFormat", "sourceBlobId", "expected"], "canonicalization corpus row");
    const id = string(row.caseId, "corpus case ID");
    assert(!rowIds.has(id), `duplicate corpus case ${id}`);
    rowIds.add(id);
    const format = string(row.sourceFormat, `${id}.sourceFormat`);
    assert(REQUIRED_SOURCE_FORMATS.includes(format as (typeof REQUIRED_SOURCE_FORMATS)[number]), `${id} has an unknown source format`);
    formats.add(format);
    const source = blobValues.get(string(row.sourceBlobId, `${id}.sourceBlobId`));
    assert(source !== undefined, `${id} references an unknown source blob`);
    const expected = object(row.expected, `${id}.expected`);
    const expectedTag = string(expected.tag, `${id}.expected.tag`);
    assert(expected.semanticAuthority === false, `${id} expected result is authoritative`);
    if (expectedTag === "JsonData") {
      assert(format !== "OpaqueBinary", `${id} uses JsonData for opaque input`);
      exactKeys(expected, ["tag", "canonicalBlobId", "canonicalSha256", "semanticValue", "semanticAuthority"], `${id}.expected`);
      assertJsonValue(expected.semanticValue, `${id}.semanticValue`);
      const canonical = blobValues.get(string(expected.canonicalBlobId, `${id}.canonicalBlobId`));
      assert(canonical !== undefined && typeof expected.canonicalSha256 === "string" && expected.canonicalSha256 === sha256(canonical), `${id} canonical bytes/hash are not inventoried`);
      const result = canonicalizeSource(source, format as SourceFormat);
      assert(result.tag === "JsonData" && bytesEqual(result.canonicalBytes, canonical), `${id} canonical result mismatch`);
      assert(bytesEqual(result.canonicalBytes, new TextEncoder().encode(canonicalJson(expected.semanticValue))), `${id} semantic value does not produce canonical bytes`);
    } else if (expectedTag === "OpaqueBinary") {
      assert(format === "OpaqueBinary", `${id} uses OpaqueBinary for textual input`);
      exactKeys(expected, ["tag", "canonicalBlobId", "canonicalSha256", "semanticAuthority"], `${id}.expected`);
      const canonical = blobValues.get(string(expected.canonicalBlobId, `${id}.canonicalBlobId`));
      assert(canonical !== undefined && bytesEqual(source, canonical) && expected.canonicalSha256 === sha256(canonical), `${id} opaque bytes/hash mismatch`);
      const result = canonicalizeSource(source, "OpaqueBinary");
      assert(result.tag === "OpaqueBinary" && bytesEqual(result.canonicalBytes, source), `${id} opaque retention mismatch`);
    } else {
      assert(expectedTag === "Rejected", `${id} has an unknown result tag`);
      exactKeys(expected, ["tag", "error", "semanticAuthority"], `${id}.expected`);
      const error = object(expected.error, `${id}.expected.error`);
      assert(Object.keys(error).every((key) => ["code", "path", "observed", "limit"].includes(key)), `${id} error contains an unknown member`);
      assert(typeof error.code === "string" && typeof error.path === "string" && REQUIRED_CANONICALIZE_ERROR_CODES.includes(error.code as (typeof REQUIRED_CANONICALIZE_ERROR_CODES)[number]), `${id} error tuple is not an inventoried canonicalize error`);
      errorCodes.add(error.code);
      if (error.observed !== undefined) assert(typeof error.observed === "number" && Number.isSafeInteger(error.observed) && error.observed >= 0, `${id} observed value is invalid`);
      if (error.limit !== undefined) assert(typeof error.limit === "number" && Number.isSafeInteger(error.limit) && error.limit >= 0, `${id} limit value is invalid`);
      let thrown: unknown;
      try {
        canonicalizeSource(source, format as SourceFormat);
      } catch (error) {
        thrown = error;
      }
      assert(isSourceCanonicalizationFailure(thrown), `${id} did not throw the typed source failure`);
      assert(thrown.code === error.code && thrown.path === error.path, `${id} source failure tuple mismatch`);
    }
  }
  assert([...rowIds].sort().join("|") === [...REQUIRED_CASE_IDS].sort().join("|"), "canonicalization corpus case ID set mismatch");
  assert([...formats].sort().join("|") === [...REQUIRED_SOURCE_FORMATS].sort().join("|"), "canonicalization corpus source-format set mismatch");
  assert([...errorCodes].sort().join("|") === [...REQUIRED_CANONICALIZE_ERROR_CODES].sort().join("|"), "canonicalization corpus canonicalize error coverage mismatch");
  assert(!errorCodes.has("JsonTopLevelKindInvalid") && !errorCodes.has("NonCanonicalNumber"), "parse-only errors leaked into canonicalization corpus");
  const predicates = array(corpus.coveragePredicates, "canonicalization corpus coveragePredicates");
  const predicateIds = new Set<string>();
  for (const [index, value] of predicates.entries()) {
    const predicate = object(value, `coverage predicate ${index}`);
    exactKeys(predicate, ["predicateId", "caseIds"], "coverage predicate");
    const id = string(predicate.predicateId, "coverage predicate ID");
    assert(!predicateIds.has(id) && REQUIRED_PREDICATE_IDS.includes(id as (typeof REQUIRED_PREDICATE_IDS)[number]), `unknown or duplicate coverage predicate ${id}`);
    predicateIds.add(id);
    const caseIds = array(predicate.caseIds, `${id}.caseIds`).map((caseId) => string(caseId, `${id}.caseId`));
    assert(caseIds.join("|") === (REQUIRED_PREDICATE_CASES[id] ?? []).join("|"), `${id} coverage cases are not exact`);
    assert(caseIds.length > 0 && caseIds.every((caseId) => rowIds.has(caseId)), `${id} is vacuous or references an unknown case`);
  }
  assert([...predicateIds].sort().join("|") === [...REQUIRED_PREDICATE_IDS].sort().join("|"), "canonicalization corpus predicate set mismatch");
  const deferred = array(corpus.deferredSentinels, "canonicalization corpus deferredSentinels");
  assert(deferred.length === 1, "canonicalization corpus deferred sentinel count mismatch");
  const sentinel = object(deferred[0], "deferred sentinel");
  exactKeys(sentinel, ["sentinelId", "operation", "status", "evaluationOwner"], "deferred sentinel");
  assert(sentinel.sentinelId === "YamlParserDifferential" && sentinel.operation === "canonicalize" && sentinel.status === "deferred" && sentinel.evaluationOwner === "F2", "YAML differential sentinel mismatch");
  const evaluation = object(corpus.boundaryEvaluation, "canonicalization corpus boundaryEvaluation");
  exactKeys(evaluation, ["evaluated", "evaluationOwner"], "boundary evaluation");
  assert(evaluation.evaluated === false && evaluation.evaluationOwner === "F2", "F0 must not claim runtime boundary evaluation");
  const proofIds = new Set<string>();
  for (const [index, value] of array(corpus.boundaryProofs, "canonicalization corpus boundaryProofs").entries()) {
    const proof = object(value, `boundary proof ${index}`);
    exactKeys(proof, ["proofId", "boundaryKind", "capId", "accountingDomain", "evaluated", "evaluationOwner", "observations"], "boundary proof");
    const id = string(proof.proofId, "boundary proof ID");
    assert(!proofIds.has(id), `duplicate boundary proof ${id}`);
    proofIds.add(id);
    assert(proof.evaluated === false && proof.evaluationOwner === "F2", `${id} claims F0 runtime evaluation`);
    for (const observation of array(proof.observations, `${id}.observations`)) {
      const item = object(observation, `${id}.observation`);
      exactKeys(item, ["observed", "expectedDisposition"], "boundary observation");
      assert(typeof item.observed === "number" && Number.isSafeInteger(item.observed) && item.observed >= 0 && (item.expectedDisposition === "ExpectedWithinCap" || item.expectedDisposition === "ExpectedOverCap"), `${id} contains an invalid expected boundary vector`);
    }
  }
  assert(proofIds.size === 106 && proofIds.has("formula.aggregate-boundary") && proofIds.has("formula.metadata-boundary") && proofIds.has("formula.frame-migration-boundary"), "required boundary vectors are missing");
}

function verifyBoundaryProofArithmetic(corpus: JsonObject, caps: JsonObject): void {
  const proofValues = array(corpus.boundaryProofs, "corpus boundaryProofs").map((value) => object(value, "boundary proof"));
  const proofs = new Map(proofValues.map((proof) => [String(proof.proofId), proof]));
  const capRows = array(caps.rows, "caps rows").map((value) => object(value, "caps row"));
  for (const cap of capRows) {
    const capId = string(cap.capId, "cap ID");
    const proof = proofs.get(`${capId}.boundary`);
    assert(proof !== undefined, `boundary proof is missing for ${capId}`);
    const observations = array(proof.observations, `${capId}.observations`).map((value) => object(value, `${capId}.observation`));
    const expected: Array<{ observed: number; expectedDisposition: string }> = [];
    if (cap.boundaryKind === "bytes") {
      const limit = number(cap.inclusiveLimitBytes, `${capId}.inclusiveLimitBytes`);
      expected.push({ observed: Math.max(0, limit - 1), expectedDisposition: "ExpectedWithinCap" }, { observed: limit, expectedDisposition: "ExpectedWithinCap" }, { observed: limit + 1, expectedDisposition: "ExpectedOverCap" });
    } else {
      const range = object(cap.inclusiveCountRange, `${capId}.inclusiveCountRange`);
      const minimum = number(range.minimum, `${capId}.minimum`);
      const maximum = number(range.maximum, `${capId}.maximum`);
      if (minimum > 0) expected.push({ observed: minimum - 1, expectedDisposition: "ExpectedOverCap" });
      expected.push({ observed: minimum, expectedDisposition: "ExpectedWithinCap" }, { observed: maximum, expectedDisposition: "ExpectedWithinCap" }, { observed: maximum + 1, expectedDisposition: "ExpectedOverCap" });
    }
    assert(observations.length === expected.length && observations.every((observation, index) => observation.observed === expected[index]?.observed && observation.expectedDisposition === expected[index]?.expectedDisposition), `${capId} boundary arithmetic mismatch`);
  }
  const metadata = proofs.get("formula.metadata-boundary");
  const metadataCap = capRows.find((cap) => cap.capId === "cap.metadata.bootstrap-frame");
  assert(metadata !== undefined && metadataCap !== undefined, "metadata formula proof inputs are missing");
  const metadataLimit = number(metadataCap.inclusiveLimitBytes, "metadata cap");
  const metadataObservations = array(metadata.observations, "metadata formula observations").map((value) => object(value, "metadata formula observation"));
  assert(metadataObservations.length === 2 && metadataObservations[0]?.observed === metadataLimit && metadataObservations[1]?.observed === metadataLimit + 1, "metadata formula boundary mismatch");
  const migration = proofs.get("formula.frame-migration-boundary");
  const v1 = capRows.find((cap) => cap.capId === "cap.frame.bootstrap-v1-payload");
  const v2 = capRows.find((cap) => cap.capId === "cap.frame.bootstrap-v2-payload");
  assert(migration !== undefined && v1 !== undefined && v2 !== undefined, "frame migration formula inputs are missing");
  const migrationObservations = array(migration.observations, "frame migration observations").map((value) => object(value, "frame migration observation"));
  assert(migrationObservations.length === 3 && migrationObservations[0]?.observed === v1.inclusiveLimitBytes && migrationObservations[1]?.observed === v2.inclusiveLimitBytes && migrationObservations[2]?.observed === number(v2.inclusiveLimitBytes, "v2 frame cap") + 1, "frame migration formula boundary mismatch");
  const aggregate = proofs.get("formula.aggregate-boundary");
  const aggregateCap = capRows.find((cap) => cap.capId === "cap.aggregate.bootstrap-v2");
  assert(aggregate !== undefined && aggregateCap !== undefined, "aggregate formula inputs are missing");
  const aggregateObservations = array(aggregate.observations, "aggregate observations").map((value) => object(value, "aggregate observation"));
  assert(aggregateObservations.length === 2 && aggregateObservations[0]?.observed === aggregateCap.inclusiveLimitBytes && aggregateObservations[1]?.observed === number(aggregateCap.inclusiveLimitBytes, "aggregate cap") + 1, "aggregate formula boundary mismatch");
}

function compareBytes(actual: Uint8Array, expected: Uint8Array, label: string): void {
  assert(bytesEqual(actual, expected), `${label} is not byte-identical to the generated corpus`);
}

export { canonicalJson, canonicalizeSource, generateCorpus, serialize, verifyBoundaryProofArithmetic, verifyCorpusShape, verifyImmutableInputs };

async function main(): Promise<void> {
  const inputs = await verifyImmutableInputs();
  const generated = generateCorpus(inputs);
  verifyCorpusShape(generated as unknown as JsonObject);
  verifyBoundaryProofArithmetic(generated as unknown as JsonObject, inputs.caps);
  const generatedBytes = serialize(generated as unknown as JsonValue);
  assert(process.argv.every((argument) => argument === process.argv[0] || argument === process.argv[1] || argument === "--write"), "unsupported CLI argument; output paths are not configurable");
  if (process.argv.includes("--write")) await writeFile(CORPUS_PATH, generatedBytes);
  if (!process.argv.includes("--write")) {
    const storedBytes = await readFile(CORPUS_PATH);
    compareBytes(storedBytes, generatedBytes, "stored corpus");
    const stored = strictJson(storedBytes);
    const storedCorpus = object(stored, "stored corpus");
    verifyCorpusShape(storedCorpus);
    verifyBoundaryProofArithmetic(storedCorpus, inputs.caps);
  }
  const second = serialize(generateCorpus(inputs) as unknown as JsonValue);
  const third = serialize(generateCorpus(inputs) as unknown as JsonValue);
  compareBytes(generatedBytes, second, "second corpus generation");
  compareBytes(generatedBytes, third, "third corpus generation");
  process.stdout.write(`F0 normative inputs and canonicalization corpus verified: ${generated.caseCount} cases, ${generated.blobs.length} blobs\n`);
}

if (import.meta.main) await main();
