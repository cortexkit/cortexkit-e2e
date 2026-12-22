import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import Ajv, { type AnySchema } from "ajv";
import { isAlias, isMap, isNode, isScalar, isSeq, parseDocument } from "yaml";
import type { Node, Pair } from "yaml";

import { commitAliases, resolveCommit, type CommitAliases, type ResolvedCommit } from "./commit-aliases.js";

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
  readonly schemaDefinitions: JsonObject;
  readonly documents: ReadonlyMap<string, JsonObject>;
  readonly normativeSourceBytes: ReadonlyMap<string, Uint8Array>;
  readonly graphProof: EncodedInnerRouteGraphProof;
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
const CARGO_LOCK_SHA256 = "96a194dc7cc6ce00efb6730f7efba5a85bcc744e326724ad99c7ad899c5af995";
const BUN_LOCK_SHA256 = "d6d0da32ae3aa730fe33fc24f0f7a01ebc0c44d50d5fb7e9395dfe48ab8efb6e";
const NORMATIVE_INDEX_SHA256 = "c3f60a8ab1bd62086faa58b41e51fc176e175e7184c1ca61abb1926c451ac79a";
const SELECTED_VALUES_RULING = "pm_01825a7a";
const SELECTED_VALUES_OBLIGATION_RULING = "pm_01825a7a";
const SECCOMP_RULING = "pm_739fb07c";
const APPENDIX_PATHS = [
  "docs/chaos-aimock-bootstrap-v2-normative/caps-counts.v1.json",
  "docs/chaos-aimock-bootstrap-v2-normative/catalog-registrations.v1.json",
  "docs/chaos-aimock-bootstrap-v2-normative/existing-v1-bindings.v1.json",
  "docs/chaos-aimock-bootstrap-v2-normative/parity-abi.v1.json",
  "docs/chaos-aimock-bootstrap-v2-normative/schema-definitions.v1.json",
  "docs/chaos-aimock-bootstrap-v2-normative/validation-errors.v1.json",
] as const;
const EXPECTED_APPENDIX_RAW_HASHES: Record<string, string> = {
  "docs/chaos-aimock-bootstrap-v2-normative/caps-counts.v1.json": "6096eff09581f212910a4c5d7920ffbbf35d2c6da3650f3d5ebdcc9cfbc65c08",
  "docs/chaos-aimock-bootstrap-v2-normative/catalog-registrations.v1.json": "3d8e327329701b85eb2d1f291d05eb1106c00add5a876dff6c0eedd9d2cc93e8",
  "docs/chaos-aimock-bootstrap-v2-normative/existing-v1-bindings.v1.json": "aa9ac9c4446b7f7131709175844c85e6361119117dbf5ee1efebcfac6810815b",
  "docs/chaos-aimock-bootstrap-v2-normative/parity-abi.v1.json": "b19fcb262181d797a5e081a96a3dd0428da0c3ffb7a2a6760234121db4776dc7",
  "docs/chaos-aimock-bootstrap-v2-normative/schema-definitions.v1.json": "09b46bdc449cf8ce3a6a2b5892e86df1d1ccfca7763ea66ca3f0240fcfa71ad0",
  "docs/chaos-aimock-bootstrap-v2-normative/validation-errors.v1.json": "08c194612dde0bf0a014ec1f93681c9ef4b9610a39c5ff3c6712f84093f9bc89",
};
const EXPECTED_ROW_COUNTS: Record<string, number> = {
  "caps-counts.v1.json": 105,
  "catalog-registrations.v1.json": 103,
  "existing-v1-bindings.v1.json": 18,
  "parity-abi.v1.json": 3,
  "schema-definitions.v1.json": 78,
  "validation-errors.v1.json": 58,
};
const NORMATIVE_SOURCE_PINS = [
  { path: "docs/chaos-aimock-bootstrap-v2-action-kind-amendment.md", rawFileSha256: "9ca1ac5c277fde83a59ddfb66bbe55f522f7fad81ab76b59efa520f3b8a2856a" },
  { path: "docs/chaos-aimock-bootstrap-v2-dispatch-amendment.md", rawFileSha256: "80ecfbdaf377a484c2fdb2e44503ae24ced5c7a3eebbd88d1ff51223c038bc89" },
  { path: "docs/chaos-aimock-bootstrap-v2-graph-quotient-amendment.md", rawFileSha256: "f29e677627a76b433e5225bb46cf16871825dad6c6c3b0dbbe8cd2165ec9ad5c" },
  { path: "docs/chaos-aimock-bootstrap-v2-post-append-carriage.md", rawFileSha256: "48b93d9e97eff8ea96a51715e123c366bd0d63de403edd0e12e3168fddc6b640" },
  { path: "docs/chaos-aimock-bootstrap-v2-regate.md", rawFileSha256: "ef6fa4f6e29f2b227a352337fa240dd957cdea76c78375cb6cfbfaeccd073d4a" },
  { path: "docs/chaos-aimock-bootstrap-v2-schema-definition-amendment.md", rawFileSha256: "651374461e4763c45f6d74d93b58d01824726997d9496a50be5fcbcc26b7ef47" },
] as const;
const EXPECTED_EMPTY_REGISTRATION_ASSIGNMENTS: readonly string[] = [];
const FORBIDDEN_SEMANTIC_IDS = new Set(["artifact.bootstrap-frame.outer-dispatch-length-metadata"]);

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

/**
 * Reads one blob out of a commit's tree.
 *
 * `git show <rev>:<path>` addresses a path inside a tree, so it returns the file
 * or fails. It never produces a changed-file list, which is what makes it safe
 * here: the list forms of git (`git log --name-only`, `git show <sha>`) print
 * nothing at all for a merge commit unless given `-m --first-parent`, so any
 * enumeration built on them silently omits every merge it walks past. Reading
 * the tree has no such blind spot. Prefer this form over a history walk
 * whenever the question is "what are the bytes at this revision".
 *
 * The status check below is load-bearing rather than defensive tidiness: it is
 * what makes a missing path fail loudly instead of returning empty output that
 * a caller would hash as if it were content.
 */
async function gitShow(relativePath: string, commit: ResolvedCommit): Promise<Uint8Array> {
  const process = Bun.spawn(["git", "show", `${commit.resolved}:${relativePath}`], { cwd: ROOT, stdout: "pipe", stderr: "pipe" });
  const [status, stdout, stderr] = await Promise.all([process.exited, new Response(process.stdout).arrayBuffer(), new Response(process.stderr).text()]);
  assert(status === 0, `git show of ${relativePath} at ${commit.label} failed: ${stderr.trim()}`);
  return new Uint8Array(stdout);
}

async function verifyGitPin(revision: string, relativePath: string, aliases: CommitAliases = commitAliases): Promise<Uint8Array> {
  const commit = resolveCommit(revision, aliases);
  const process = Bun.spawn(["git", "cat-file", "-e", `${commit.resolved}^{commit}`], { cwd: ROOT, stdout: "ignore", stderr: "pipe" });
  const [status, stderr] = await Promise.all([process.exited, new Response(process.stderr).text()]);
  assert(status === 0, `required commit ${commit.label} is unavailable: ${stderr.trim()}`);
  return gitShow(relativePath, commit);
}

export function verifyIndexShape(index: JsonObject): void {
  exactKeys(index, ["schemaVersion", "tag", "campaignBaseCommit", "designContentCommit", "authorizationCommit", "cargoLockSha256", "bunLockSha256", "rawHashAlgorithm", "semanticHashAlgorithm", "selfExclusionRule", "appendixSortKey", "status", "adjudicationStatus", "pendingRegistrationId", "normativeSources", "deferredObligations", "appendices"], "normative index");
  assert(index.schemaVersion === "chaos.bootstrap-v2-normative-index/v1", "normative index schemaVersion mismatch");
  assert(index.tag === "BootstrapV2NormativeIndex", "normative index tag mismatch");
  assert(index.campaignBaseCommit === CAMPAIGN_BASE, "campaign base commit mismatch");
  assert(index.designContentCommit === DESIGN_CONTENT_COMMIT, "design content commit mismatch");
  assert(index.authorizationCommit === AUTHORIZATION_COMMIT, "authorization commit mismatch");
  assert(index.cargoLockSha256 === CARGO_LOCK_SHA256, "Cargo.lock pin mismatch");
  assert(index.bunLockSha256 === BUN_LOCK_SHA256, "bun.lock pin mismatch");
  assert(index.rawHashAlgorithm === "SHA-256 over exact repository file bytes", "raw hash algorithm mismatch");
  assert(index.semanticHashAlgorithm === "SHA-256 over RFC 8785 JSON Canonicalization Scheme bytes of the parsed JSON value", "semantic hash algorithm mismatch");
  assert(index.selfExclusionRule === "normative-index.v1.json, README.md, and the schema-definition, action-kind, and graph-quotient amendments are not members of appendices and are not included in this hash inventory", "index self-exclusion rule mismatch");
  assert(index.appendixSortKey === "path", "index appendix sort key mismatch");
  assert(index.status === "ready_for_f0_final_adjudication" && index.adjudicationStatus === "final" && index.pendingRegistrationId === null, "normative index final state mismatch");

  const sourceRows = array(index.normativeSources, "normative index normativeSources");
  assert(sourceRows.length === NORMATIVE_SOURCE_PINS.length, "normative source count mismatch");
  for (const [sourceIndex, pin] of NORMATIVE_SOURCE_PINS.entries()) {
    const source = object(sourceRows[sourceIndex], `normative source ${sourceIndex}`);
    const sourceKeys = Object.keys(source);
    assert(sourceKeys.includes("path") && sourceKeys.includes("rawFileSha256") && sourceKeys.every((key) => key === "path" || key === "rawFileSha256" || key === "sourceCommit"), `normative source shape mismatch: ${pin.path}`);
    assert(source.path === pin.path && source.rawFileSha256 === pin.rawFileSha256, `normative source pin mismatch: ${pin.path}`);
    assert(source.sourceCommit === undefined || source.sourceCommit === null || typeof source.sourceCommit === "string" && /^[0-9a-f]{40}$/.test(source.sourceCommit), `normative source optional provenance is malformed: ${pin.path}`);
  }

  const deferred = array(index.deferredObligations, "normative index deferredObligations");
  assert(deferred.length === 2, "normative index must contain two deferred obligations");
  const selected = object(deferred[0], "selected-values deferred obligation");
  exactKeys(selected, ["obligationId", "registrationId", "campaignOneRulingRef", "campaignOneContractStatus", "runtimeResultTag", "chartValidationStatus", "semanticAuthority", "deferredOwner", "futureConversionTarget", "futureHelmChartGoRef", "activationRule"], "selected-values deferred obligation");
  assert(selected.obligationId === "selected-values-chart-validation" && selected.registrationId === "manifest-member.selected-values" && selected.campaignOneRulingRef === SELECTED_VALUES_OBLIGATION_RULING && selected.campaignOneContractStatus === "final" && selected.runtimeResultTag === "SyntaxValidatedPendingChart" && selected.chartValidationStatus === "pending" && selected.semanticAuthority === false && selected.deferredOwner === "SelectedValuesChartV2" && selected.futureConversionTarget === "SelectedValuesChartValidated" && selected.futureHelmChartGoRef === null && selected.activationRule === "A separate immutable Helm/chart design and implementation GO plus a reviewed, rehashed, independently approved successor active as a unit is required; pm_01825a7a does not authorize conversion.", "selected-values deferred obligation mismatch");
  const seccomp = object(deferred[1], "seccomp deferred obligation");
  exactKeys(seccomp, ["obligationId", "registrationId", "schemaId", "currentState", "semanticAuthority", "rulingRef", "futureGoRef", "deferredOwner", "futureConversionTarget", "activationRule"], "seccomp deferred obligation");
  assert(seccomp.obligationId === "seccomp-policy-validation" && seccomp.registrationId === "schema.oci-seccomp-profile" && seccomp.schemaId === "chaos.oci-seccomp-profile/v2" && seccomp.currentState === "PendingReviewedSeccompPolicy" && seccomp.semanticAuthority === false && seccomp.rulingRef === SECCOMP_RULING && seccomp.futureGoRef === null && seccomp.deferredOwner === "HelmSeccompPolicyGate" && seccomp.futureConversionTarget === "SeccompPolicyValidated" && seccomp.activationRule === "Ruling pm_739fb07c authorizes only the deferred PendingReviewedSeccompPolicy contract and does not authorize conversion; only the future Helm/seccomp gate may write SeccompPolicyValidated.", "seccomp deferred obligation mismatch");

  const appendices = array(index.appendices, "normative index appendices");
  assert(appendices.length === APPENDIX_PATHS.length, "normative index appendix count mismatch");
  const paths = appendices.map((row, indexValue) => string(object(row, `appendix ${indexValue}`).path, `appendix ${indexValue}.path`));
  assert(paths.every((path, indexValue) => path === APPENDIX_PATHS[indexValue]), "normative index appendix order or path set mismatch");
  for (const rowValue of appendices) {
    const row = object(rowValue, "normative index appendix");
    exactKeys(row, ["path", "rawFileSha256", "rfc8785SemanticSha256", "rowCount", "rowCountBasis", "status"], "normative index appendix");
    const path = string(row.path, "normative index appendix path");
    const appendixName = path.split("/").at(-1) as string;
    assert(row.rawFileSha256 === EXPECTED_APPENDIX_RAW_HASHES[path] && row.rowCount === EXPECTED_ROW_COUNTS[appendixName] && row.status === "final", `normative appendix pin mismatch: ${path}`);
    assert(typeof row.rfc8785SemanticSha256 === "string" && /^[0-9a-f]{64}$/.test(row.rfc8785SemanticSha256), `normative appendix semantic hash shape mismatch: ${path}`);
  }
}

function verifyCatalogShape(catalog: JsonObject): void {
  exactKeys(catalog, ["schemaVersion", "tag", "primaryRowCount", "campaignBaseCommit", "rowSortKey", "dispatchRouteSortKey", "dispatchRouteCount", "sliceDefinitions", "vocabularies", "signerTierRules", "domainVocabularies", "dispatchRoutes", "selectedValuesDecision", "registrations"], "catalog");
  assert(catalog.schemaVersion === "chaos.bootstrap-v2-catalog-registrations/v1" && catalog.tag === "BootstrapV2CatalogRegistrations", "catalog identity mismatch");
  assert(catalog.primaryRowCount === 103 && catalog.campaignBaseCommit === CAMPAIGN_BASE && catalog.rowSortKey === "registrationId" && catalog.dispatchRouteSortKey === "dispatchKey" && catalog.dispatchRouteCount === 43, "catalog count or pin mismatch");
  const slices = object(catalog.sliceDefinitions, "catalog sliceDefinitions");
  exactKeys(slices, ["F0", "F1", "F2"], "catalog sliceDefinitions");
  const vocabularies = object(catalog.vocabularies, "catalog vocabularies");
  exactKeys(vocabularies, ["frameKinds", "encodings", "sourcePolicies", "validationModes", "classifications", "adjudicationStatuses", "roles", "domains", "admissionRecordKinds", "runnerRecordKinds", "signerTiers", "innerRouteKinds", "capIds"], "catalog vocabularies");
  for (const [name, values] of Object.entries(vocabularies)) {
    const entries = array(values, `catalog vocabularies.${name}`).map((value, index) => string(value, `catalog vocabularies.${name}[${index}]`));
    assert(new Set(entries).size === entries.length, `catalog vocabulary ${name} contains duplicates`);
  }
  assert(array(vocabularies.capIds, "catalog vocabularies.capIds").length === 105, "catalog cap vocabulary count mismatch");
  const domainVocabularies = object(catalog.domainVocabularies, "catalog domainVocabularies");
  exactKeys(domainVocabularies, ["signature", "digest", "vector"], "catalog domainVocabularies");
  for (const [name, values] of Object.entries(domainVocabularies)) assert(array(values, `catalog domainVocabularies.${name}`).every((value) => typeof value === "string"), `catalog domain vocabulary ${name} is invalid`);
  const routes = array(catalog.dispatchRoutes, "catalog dispatchRoutes");
  assert(routes.length === 43, "catalog dispatch route count mismatch");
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
  assert(registrations.length === 103, "catalog registration count mismatch");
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
      assert(classification === "external-standard" && validationMode === "OpaqueExternalBytes" && generatedFilename === null, `external registration ${registrationId} has an invalid validation mode`);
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
  assert(validation.schemaVersion === "chaos.bootstrap-v2-validation-errors/v1" && validation.tag === "BootstrapV2ValidationErrors" && validation.primaryRowCount === 58, "validation error identity or count mismatch");
  const rows = array(validation.errorRows, "validation error rows");
  assert(rows.length === 58, "validation error row count mismatch");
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
  const discriminatorMismatch = rows.map((value) => object(value, "validation error row")).find((row) => row.errorCode === "EncodedInnerDiscriminatorMismatch");
  assert(discriminatorMismatch !== undefined && discriminatorMismatch.stage === "RecursiveEncodedInner" && discriminatorMismatch.validationOrdinal === 5 && discriminatorMismatch.path === "/payload" && operationSet("EncodedInnerDiscriminatorMismatch").join("|") === "parse", "EncodedInnerDiscriminatorMismatch precedence or operation mismatch");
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
  assert(caps.schemaVersion === "chaos.bootstrap-v2-caps-counts/v1" && caps.tag === "BootstrapV2CapsCounts" && caps.primaryRowCount === 105 && caps.prefixBytes === 8, "caps identity or count mismatch");
  const rows = array(caps.rows, "caps rows");
  assert(rows.length === 105, "caps row count mismatch");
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

const SEMANTIC_CLASSES = ["ArtifactLocalParity", "AuthorityJoinBeforePromotion", "RuntimeObservationBeforeSigning", "SelectedValuesDeferredPolicy", "SeccompDeferredPolicy"] as const;
const EXPECTED_CLASS_TOTALS: Record<(typeof SEMANTIC_CLASSES)[number], number> = {
  ArtifactLocalParity: 354,
  AuthorityJoinBeforePromotion: 78,
  RuntimeObservationBeforeSigning: 30,
  SelectedValuesDeferredPolicy: 1,
  SeccompDeferredPolicy: 1,
};
const DRAFT7_KEYS = new Set([
  "$schema", "$id", "$ref", "title", "description", "default", "multipleOf", "maximum", "exclusiveMaximum", "minimum", "exclusiveMinimum", "maxLength", "minLength", "pattern", "additionalItems", "items", "maxItems", "minItems", "uniqueItems", "contains", "maxProperties", "minProperties", "required", "additionalProperties", "definitions", "properties", "dependencies", "propertyNames", "const", "enum", "type", "format", "contentMediaType", "contentEncoding", "if", "then", "else", "allOf", "anyOf", "oneOf", "not",
]);

function exactStringArray(value: JsonValue | unknown, path: string): string[] {
  const values = array(value, path).map((item, index) => string(item, `${path}[${index}]`));
  let previous: string | null = null;
  const seen = new Set<string>();
  for (const item of values) {
    assert(previous === null || item > previous, `${path} is not strictly UTF-16 sorted`);
    assert(!seen.has(item), `${path} contains duplicate ${item}`);
    previous = item;
    seen.add(item);
  }
  return values;
}

function sameStrings(actual: readonly string[], expected: readonly string[], path: string): void {
  assert(actual.length === expected.length && actual.every((value, index) => value === expected[index]), `${path} differs from its audited exact vector`);
}

function schemaRowById(rows: readonly JsonObject[], schemaId: string): JsonObject {
  const row = rows.find((candidate) => candidate.schemaId === schemaId);
  assert(row !== undefined, `schema definition row is missing: ${schemaId}`);
  return row;
}

function verifyMachineCitation(citation: string, documents: ReadonlyMap<string, JsonObject>): JsonValue {
  const selectors = [
    { prefix: "docs/chaos-aimock-bootstrap-v2-normative/caps-counts.v1.json#/rows/capId=", document: "docs/chaos-aimock-bootstrap-v2-normative/caps-counts.v1.json", collection: "rows", field: "capId" },
    { prefix: "docs/chaos-aimock-bootstrap-v2-normative/catalog-registrations.v1.json#/dispatchRoutes/dispatchKey=", document: "docs/chaos-aimock-bootstrap-v2-normative/catalog-registrations.v1.json", collection: "dispatchRoutes", field: "dispatchKey" },
    { prefix: "docs/chaos-aimock-bootstrap-v2-normative/catalog-registrations.v1.json#/registrations/registrationId=", document: "docs/chaos-aimock-bootstrap-v2-normative/catalog-registrations.v1.json", collection: "registrations", field: "registrationId" },
    { prefix: "docs/chaos-aimock-bootstrap-v2-normative/existing-v1-bindings.v1.json#/rows/bindingId=", document: "docs/chaos-aimock-bootstrap-v2-normative/existing-v1-bindings.v1.json", collection: "rows", field: "bindingId" },
    { prefix: "docs/chaos-aimock-bootstrap-v2-normative/normative-index.v1.json#/deferredObligations/obligationId=", document: "docs/chaos-aimock-bootstrap-v2-normative/normative-index.v1.json", collection: "deferredObligations", field: "obligationId" },
  ] as const;
  const vocabularySelectors = [
    { prefix: "docs/chaos-aimock-bootstrap-v2-normative/catalog-registrations.v1.json#/vocabularies/sourcePolicies/value=", vocabulary: "sourcePolicies" },
    { prefix: "docs/chaos-aimock-bootstrap-v2-normative/catalog-registrations.v1.json#/vocabularies/validationModes/value=", vocabulary: "validationModes" },
  ] as const;
  const selector = selectors.find((candidate) => citation.startsWith(candidate.prefix));
  if (selector !== undefined) {
    const encodedKey = citation.slice(selector.prefix.length);
    assert(encodedKey.length > 0 && !encodedKey.includes("/"), `machine citation selector is invalid: ${citation}`);
    let key: string;
    try {
      key = decodeURIComponent(encodedKey);
    } catch {
      fail(`machine citation selector is not URI encoded: ${citation}`);
    }
    const document = documents.get(selector.document);
    assert(document !== undefined, `machine citation document is unavailable: ${selector.document}`);
    const matches = array(document[selector.collection], `${selector.document}.${selector.collection}`).map((value) => object(value, `machine citation ${citation}`)).filter((value) => value[selector.field] === key);
    assert(matches.length === 1, `machine citation must select exactly one row: ${citation}`);
    return matches[0] as JsonValue;
  }
  const vocabularySelector = vocabularySelectors.find((candidate) => citation.startsWith(candidate.prefix));
  assert(vocabularySelector !== undefined, `machine citation path or selector is not closed: ${citation}`);
  const encodedValue = citation.slice(vocabularySelector.prefix.length);
  assert(encodedValue.length > 0 && !encodedValue.includes("/"), `machine vocabulary selector is invalid: ${citation}`);
  let value: string;
  try {
    value = decodeURIComponent(encodedValue);
  } catch {
    return fail(`machine vocabulary selector is not URI encoded: ${citation}`);
  }
  const catalog = documents.get("docs/chaos-aimock-bootstrap-v2-normative/catalog-registrations.v1.json");
  assert(catalog !== undefined, "machine citation catalog is unavailable");
  const vocabulary = array(object(catalog.vocabularies, "catalog vocabularies")[vocabularySelector.vocabulary], `catalog vocabulary ${vocabularySelector.vocabulary}`);
  const matches = vocabulary.filter((candidate) => candidate === value);
  assert(matches.length === 1, `machine citation must select exactly one vocabulary value: ${citation}`);
  return value;
}

function verifySemanticCitations(validators: readonly JsonObject[], index: JsonObject, documents: ReadonlyMap<string, JsonObject>, normativeSourceBytes: ReadonlyMap<string, Uint8Array>): void {
  const sourceRows = array(index.normativeSources, "normative sources").map((value) => object(value, "normative source"));
  const sources = new Map(sourceRows.map((source) => [string(source.path, "normative source path"), source]));
  assert(normativeSourceBytes.size === sources.size, "normative source byte set is not exact");
  const markdownPaths = new Set<string>();
  for (const validator of validators) {
    const citation = string(validator.designCitation, "semantic validator designCitation");
    const rule = string(validator.normativeRule, "semantic validator normativeRule");
    assert(rule.length > 0, "semantic validator normativeRule is empty");
    const markdown = /^(docs\/[A-Za-z0-9._/-]+\.md)#lines-([1-9][0-9]*)-([1-9][0-9]*)$/.exec(citation);
    if (markdown === null) {
      assert(rule === canonicalJson(verifyMachineCitation(citation, documents)), `machine citation RFC 8785 value mismatch: ${citation}`);
      continue;
    }
    const path = markdown[1]!;
    const firstText = markdown[2]!;
    const lastText = markdown[3]!;
    const source = sources.get(path);
    assert(source !== undefined, `Markdown citation has no normative source: ${citation}`);
    const bytes = normativeSourceBytes.get(path);
    assert(bytes !== undefined && sha256(bytes) === source.rawFileSha256, `Markdown citation source hash mismatch: ${path}`);
    const first = Number(firstText);
    const last = Number(lastText);
    assert(Number.isSafeInteger(first) && Number.isSafeInteger(last) && first <= last, `Markdown citation range is invalid: ${citation}`);
    const fullSource = utf8(bytes, path);
    const lines = fullSource.split("\n");
    assert(last <= lines.length, `Markdown citation range is outside its source: ${citation}`);
    const quotedRange = lines.slice(first - 1, last).join("\n");
    assert(quotedRange.includes(rule), `Markdown normativeRule is not contiguous inside its cited range: ${citation}`);
    const occurrences = fullSource.split(rule).length - 1;
    assert(occurrences === 1, `Markdown normativeRule is not unique in its source: ${citation}`);
    markdownPaths.add(path);
  }
  assert(markdownPaths.size === sources.size && [...markdownPaths].every((path) => sources.has(path)), "normativeSources are not the exact Markdown citation path set");
}

function verifyDraft07Schema(schema: JsonObject, schemaId: string): void {
  const rootKeys = Object.keys(schema).sort().join("|");
  assert(rootKeys === "$id|$schema|additionalProperties|definitions|properties|required|type" || rootKeys === "$id|$schema|definitions|oneOf", `${schemaId} root keys are not exact`);
  assert(schema.$schema === "http://json-schema.org/draft-07/schema#" && schema.$id === schemaId, `${schemaId} Draft-07 identity mismatch`);
  const definitions = object(schema.definitions, `${schemaId}.definitions`);
  assert(Object.keys(definitions).length > 0, `${schemaId} definitions are empty`);
  const definitionRefs = new Map<string, Set<string>>();
  let currentDefinition: string | null = null;
  const validate = (nodeValue: JsonValue, path: string): void => {
    assert(nodeValue !== true, `${path} is an AnyValue schema`);
    if (nodeValue === false) return;
    const node = object(nodeValue, path);
    const keys = Object.keys(node);
    assert(keys.length > 0, `${path} is an AnyValue schema`);
    if (node.patternProperties !== undefined) fail(`DRAFT07_PATTERN_PROPERTIES_FORBIDDEN: ${path} uses patternProperties, which can admit undeclared matching properties`);
    for (const key of keys) assert(DRAFT7_KEYS.has(key), `${path} uses unsupported, post-Draft-07, or custom keyword ${key}`);
    assert(node.$comment === undefined, `${path} uses $comment as authority`);
    assert(node.format === undefined && node.contentEncoding === undefined && node.contentMediaType === undefined, `${path} uses format or content authority`);
    if (node.$ref !== undefined) {
      assert(keys.length === 1 && typeof node.$ref === "string", `${path} $ref shape is not exact`);
      const match = /^#\/definitions\/([A-Za-z0-9_]+)$/.exec(node.$ref);
      assert(match !== null, `${path} has remote or non-local $ref`);
      const definitionName = match[1]!;
      assert(Object.prototype.hasOwnProperty.call(definitions, definitionName), `${path} references an unknown definition ${definitionName}`);
      if (currentDefinition !== null) {
        const references = definitionRefs.get(currentDefinition) ?? new Set<string>();
        references.add(definitionName);
        definitionRefs.set(currentDefinition, references);
      }
      return;
    }
    assert(node.type !== undefined || node.const !== undefined || node.enum !== undefined || node.oneOf !== undefined || node.anyOf !== undefined || node.allOf !== undefined || node.not !== undefined, `${path} is an AnyValue schema`);
    if (node.type !== undefined) assert(typeof node.type === "string" && ["object", "array", "string", "integer", "null", "number", "boolean"].includes(node.type), `${path} type is not a closed Draft-07 scalar`);
    if (node.additionalProperties !== undefined) assert(node.additionalProperties === false, `${path}.additionalProperties must be false rather than a subschema`);
    if (node.type === "object" || node.properties !== undefined) {
      assert(node.additionalProperties === false, `${path} object is open`);
      const properties = object(node.properties, `${path}.properties`);
      const propertyNames = Object.keys(properties);
      assert(propertyNames.length > 0, `${path} object has no declared properties`);
      const required = array(node.required, `${path}.required`).map((value, index) => string(value, `${path}.required[${index}]`));
      assert(required.length === propertyNames.length && new Set(required).size === required.length && required.every((name) => Object.prototype.hasOwnProperty.call(properties, name)), `${path} required fields are not an exact closed object set`);
      for (const propertyName of propertyNames) validate(properties[propertyName] as JsonValue, `${path}.properties.${propertyName}`);
    }
    if (node.definitions !== undefined) {
      const nestedDefinitions = object(node.definitions, `${path}.definitions`);
      for (const [name, definition] of Object.entries(nestedDefinitions)) {
        const priorDefinition = currentDefinition;
        currentDefinition = name;
        validate(definition, `${path}.definitions.${name}`);
        currentDefinition = priorDefinition;
      }
    }
    if (node.additionalItems !== undefined) assert(node.additionalItems === false, `${path}.additionalItems must be false rather than a subschema`);
    if (node.items !== undefined) {
      if (Array.isArray(node.items)) {
        assert(node.items.length > 0 && node.additionalItems === false, `${path} tuple is not closed`);
        for (const [index, item] of node.items.entries()) validate(item, `${path}.items[${index}]`);
      } else validate(node.items, `${path}.items`);
    }
    for (const keyword of ["oneOf", "anyOf", "allOf"] as const) {
      if (node[keyword] !== undefined) {
        const branches = array(node[keyword], `${path}.${keyword}`);
        assert(branches.length > 0, `${path}.${keyword} is empty`);
        for (const [index, branch] of branches.entries()) validate(branch, `${path}.${keyword}[${index}]`);
      }
    }
    for (const keyword of ["not", "if", "then", "else", "contains", "propertyNames"] as const) if (node[keyword] !== undefined) validate(node[keyword] as JsonValue, `${path}.${keyword}`);
    if (node.dependencies !== undefined) {
      for (const [name, dependency] of Object.entries(object(node.dependencies, `${path}.dependencies`))) {
        if (isObject(dependency)) validate(dependency, `${path}.dependencies.${name}`);
        else {
          const propertyDependencies = array(dependency, `${path}.dependencies.${name}`).map((value, index) => string(value, `${path}.dependencies.${name}[${index}]`));
          assert(propertyDependencies.length > 0 && new Set(propertyDependencies).size === propertyDependencies.length, `${path}.dependencies.${name} is not a non-empty unique property dependency`);
        }
      }
    }
  };
  validate(schema, schemaId);
  const visiting = new Set<string>();
  const visited = new Set<string>();
  const visitDefinition = (name: string): void => {
    assert(!visiting.has(name), `${schemaId} local definition graph is cyclic at ${name}`);
    if (visited.has(name)) return;
    visiting.add(name);
    for (const target of definitionRefs.get(name) ?? []) visitDefinition(target);
    visiting.delete(name);
    visited.add(name);
  };
  for (const name of Object.keys(definitions)) visitDefinition(name);
}

export const ENCODED_INNER_GRAPH_ERROR = {
  registry: "GRAPH_REGISTRY",
  nullRoute: "GRAPH_NULL_ROUTE",
  routeShape: "GRAPH_ROUTE_SHAPE",
  routeTarget: "GRAPH_ROUTE_TARGET",
  routeActivity: "GRAPH_ROUTE_ACTIVITY",
  routeBijection: "GRAPH_ROUTE_BIJECTION",
  dispatchBijection: "GRAPH_DISPATCH_BIJECTION",
  dispatchTarget: "GRAPH_DISPATCH_TARGET",
  dispatchSemantic: "GRAPH_DISPATCH_SEMANTIC",
  dispatchSourceHash: "GRAPH_DISPATCH_SOURCE_HASH",
  dispatchSourceQuote: "GRAPH_DISPATCH_SOURCE_QUOTE",
  graphSemantic: "GRAPH_QUOTIENT_SEMANTIC",
  graphSourceHash: "GRAPH_QUOTIENT_SOURCE_HASH",
  graphSourceQuote: "GRAPH_QUOTIENT_SOURCE_QUOTE",
  credentialSemantic: "GRAPH_CREDENTIAL_PRECONDITION",
  credentialSourceHash: "GRAPH_CREDENTIAL_SOURCE_HASH",
  credentialSourceQuote: "GRAPH_CREDENTIAL_SOURCE_QUOTE",
  credentialLiteral: "GRAPH_CREDENTIAL_LITERAL",
  credentialGenericFan: "GRAPH_CREDENTIAL_GENERIC_FAN",
  actionKind: "GRAPH_ACTION_KIND_PRECONDITION",
  actionKindSourceHash: "GRAPH_ACTION_KIND_SOURCE_HASH",
  actionKindSourceQuote: "GRAPH_ACTION_KIND_SOURCE_QUOTE",
  priorConstraint: "GRAPH_PRIOR_CONSTRAINT",
  terminalInvariant: "GRAPH_TERMINAL_INVARIANT",
  partition: "GRAPH_PARTITION_REFINEMENT",
  behaviorClass: "GRAPH_BEHAVIOR_CLASS_GUARD",
  stateTarget: "GRAPH_STATE_TARGET",
  cycle: "GRAPH_CYCLE",
  count: "GRAPH_COUNT_GUARD",
} as const;

type EncodedInnerGraphError = (typeof ENCODED_INNER_GRAPH_ERROR)[keyof typeof ENCODED_INNER_GRAPH_ERROR];

export type EncodedInnerRouteGraphProof = {
  readonly splitRegistrationCount: number;
  readonly rawGraphRelevantArmCount: number;
  readonly behavioralClassCount: number;
  readonly stateCount: number;
  readonly edgeCount: number;
  readonly dispatchEdgeCount: number;
  readonly innerEdgeCount: number;
  readonly innerAlternativeCount: number;
};

type QuotientRoute = {
  readonly registrationId: string;
  readonly routeKind: string;
  readonly logicalPath: string;
  readonly schemaId: string;
  readonly fullKey: string;
  readonly identity: string;
};

type QuotientRawState = {
  readonly id: string;
  readonly registrationId: string;
  readonly armIndex: number | null;
  readonly schema: JsonObject | null;
  readonly node: JsonObject | null;
};

type QuotientRawEdge = {
  readonly source: string;
  readonly target: string;
  readonly kind: "dispatch" | "inner";
  readonly identity: string;
};

type QuotientUnionInfo = {
  readonly registration: JsonObject;
  readonly schema: JsonObject;
  readonly arms: readonly JsonObject[];
};

type MarkdownSemanticSpec = {
  readonly semanticValidationId: string;
  readonly registrationId: string;
  readonly path: string;
  readonly line: number;
  readonly expectedRule?: string;
};

const GRAPH_SEMANTIC_SPEC: MarkdownSemanticSpec = {
  semanticValidationId: "artifact.resolution-graph.behavioral-arm-quotient",
  registrationId: "schema.bootstrap-frame",
  path: "docs/chaos-aimock-bootstrap-v2-graph-quotient-amendment.md",
  line: 9,
};

const DISPATCH_SEMANTIC_ID = "artifact.bootstrap-frame.closed-schema-encoding-dispatch";
const DISPATCH_SOURCE_PATH = "docs/chaos-aimock-bootstrap-v2-dispatch-amendment.md";
const DISPATCH_NORMATIVE_RULE = "`BootstrapFrame` dispatch MUST derive exclusively from the exact ordered triple `(frameKind, schemaId, encoding)`. There MUST be exactly one dispatch row for each permitted triple: zero matching rows MUST reject, and more than one matching row MUST reject. `frameKind` alone MUST NEVER select or disambiguate a payload schema or encoding. One `frameKind` may admit multiple `schemaId`/`encoding` combinations, so frameKind-only selection is ambiguous and could widen dispatch. This amendment supersedes the applicability of the conflicting frameKind-only clause in a004 line 567; this rule is self-contained and does not require reading that line.";

const ACTION_SEMANTIC_SPEC: MarkdownSemanticSpec = {
  semanticValidationId: "artifact.admission-signed-frame.action-kind-equality",
  registrationId: "schema.admission-authority-signed-frame",
  path: "docs/chaos-aimock-bootstrap-v2-action-kind-amendment.md",
  line: 13,
};

const EXPECTED_BEHAVIORAL_CLASS_BREAKDOWN = {
  "schema.admission-authority-signed-frame": { rawArms: 18, stableClasses: 18 },
  "schema.admission-control-action-recipe": { rawArms: 5, stableClasses: 5 },
  "schema.bootstrap-trust-status-recipe": { rawArms: 3, stableClasses: 2 },
  "schema.fence-acquisition-recipe": { rawArms: 2, stableClasses: 2 },
  "schema.host-promotion-witness": { rawArms: 2, stableClasses: 2 },
  "schema.process-death-proof": { rawArms: 6, stableClasses: 2 },
  "schema.revocation-source-report": { rawArms: 5, stableClasses: 2 },
  "schema.runner-durable-record": { rawArms: 9, stableClasses: 9 },
} as const;

const CREDENTIAL_SEMANTIC_SPECS = [
  {
    semanticValidationId: "artifact.credential-unseal-lease-issued.authority-record-kind-equality",
    registrationId: "schema.credential-unseal-lease-issued",
    path: "docs/chaos-aimock-bootstrap-v2-regate.md",
    line: 339,
    expectedRule: "`authorityRecord:AdmissionAuthorityRecordV2` restricted to kind CredentialUnsealLeaseIssued",
    recordKind: "CredentialUnsealLeaseIssued",
    targetArmIndex: 13,
  },
  {
    semanticValidationId: "artifact.credential-unseal-lease-consumed.authority-record-kind-equality",
    registrationId: "schema.credential-unseal-lease-consumed",
    path: "docs/chaos-aimock-bootstrap-v2-regate.md",
    line: 341,
    expectedRule: "`authorityRecord:AdmissionAuthorityRecordV2` restricted to kind CredentialUnsealLeaseConsumed",
    recordKind: "CredentialUnsealLeaseConsumed",
    targetArmIndex: 14,
  },
  {
    semanticValidationId: "artifact.credential-receive-released.authority-record-kind-equality",
    registrationId: "schema.credential-receive-released",
    path: "docs/chaos-aimock-bootstrap-v2-regate.md",
    line: 343,
    expectedRule: "`authorityRecord:AdmissionAuthorityRecordV2` restricted to kind CredentialReceiveReleased",
    recordKind: "CredentialReceiveReleased",
    targetArmIndex: 15,
  },
] as const;

function quotientFail(code: EncodedInnerGraphError, message: string): never {
  fail(`${code}: ${message}`);
}

function quotientAssert(condition: unknown, code: EncodedInnerGraphError, message: string): asserts condition {
  if (!condition) quotientFail(code, message);
}

function quotientObject(value: JsonValue | unknown, code: EncodedInnerGraphError, message: string): JsonObject {
  quotientAssert(isObject(value), code, message);
  return value;
}

function quotientExactKeys(value: JsonObject, expected: readonly string[], code: EncodedInnerGraphError, message: string): void {
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  quotientAssert(actual.length === wanted.length && actual.every((key, index) => key === wanted[index]), code, message);
}

function quotientLocalRefName(node: JsonObject): string | null {
  const match = typeof node.$ref === "string" ? /^#\/definitions\/([A-Za-z0-9_]+)$/.exec(node.$ref) : null;
  return match?.[1] ?? null;
}

function quotientDereference(schema: JsonObject, node: JsonObject, code: EncodedInnerGraphError, message: string): JsonObject {
  let current = node;
  const visited = new Set<string>();
  while (quotientLocalRefName(current) !== null) {
    const name = quotientLocalRefName(current) as string;
    quotientAssert(!visited.has(name), code, `${message}: local reference cycle at ${name}`);
    visited.add(name);
    const definitions = quotientObject(schema.definitions, code, `${message}: definitions are missing`);
    current = quotientObject(definitions[name], code, `${message}: local definition ${name} is missing`);
  }
  return current;
}

function quotientExpand(schema: JsonObject, node: JsonObject, code: EncodedInnerGraphError, message: string): JsonObject[] {
  const resolved = quotientDereference(schema, node, code, message);
  if (!Array.isArray(resolved.oneOf)) return [resolved];
  return resolved.oneOf.flatMap((value, index) => quotientExpand(schema, quotientObject(value, code, `${message}: oneOf arm ${index} is not an object`), code, message));
}

function quotientResolvePath(schema: JsonObject, start: JsonObject, segments: readonly string[], code: EncodedInnerGraphError, message: string): JsonObject[] {
  let candidates = [start];
  for (const segment of segments) {
    const next: JsonObject[] = [];
    for (const candidate of candidates) {
      for (const expanded of quotientExpand(schema, candidate, code, message)) {
        if (!isObject(expanded.properties)) continue;
        const property = expanded.properties[segment];
        if (property !== undefined) next.push(quotientObject(property, code, `${message}: ${segment} is not a schema object`));
      }
    }
    candidates = next;
  }
  return candidates.flatMap((candidate) => quotientExpand(schema, candidate, code, message));
}

function quotientSchemaId(node: JsonObject): string | null {
  return isObject(node.properties) && isObject(node.properties.schemaId) && typeof node.properties.schemaId.const === "string" ? node.properties.schemaId.const : null;
}

function quotientRelativeSegments(registration: JsonObject, logicalPath: string): string[] {
  const registrationId = String(registration.registrationId);
  quotientAssert(typeof registration.enclosingRoute === "string", ENCODED_INNER_GRAPH_ERROR.routeShape, `${registrationId} has no enclosing route`);
  const prefix = `${registration.enclosingRoute}/`;
  quotientAssert(logicalPath.startsWith(prefix), ENCODED_INNER_GRAPH_ERROR.routeShape, `${registrationId} route ${logicalPath} is outside ${registration.enclosingRoute}`);
  const segments = logicalPath.slice(prefix.length).split("/");
  quotientAssert(segments.length > 0 && segments.every((segment) => /^[A-Za-z0-9]+$/.test(segment)), ENCODED_INNER_GRAPH_ERROR.routeShape, `${registrationId} route ${logicalPath} is not a closed property path`);
  return segments;
}

function quotientSetEquals(left: ReadonlySet<string>, right: ReadonlySet<string>): boolean {
  return left.size === right.size && [...left].every((value) => right.has(value));
}

function verifyGraphMarkdownSemantic(
  definitions: JsonObject,
  index: JsonObject,
  normativeSourceBytes: ReadonlyMap<string, Uint8Array>,
  spec: MarkdownSemanticSpec,
  semanticCode: EncodedInnerGraphError,
  sourceHashCode: EncodedInnerGraphError,
  sourceQuoteCode: EncodedInnerGraphError,
): JsonObject {
  const validators = array(definitions.semanticValidators, "graph semantic validators").map((value) => quotientObject(value, semanticCode, "graph semantic validator is not an object"));
  const matches = validators.filter((validator) => validator.semanticValidationId === spec.semanticValidationId);
  quotientAssert(matches.length === 1, semanticCode, `${spec.semanticValidationId} occurs ${matches.length} times`);
  const validator = matches[0]!;
  quotientAssert(validator.validationClass === "ArtifactLocalParity", semanticCode, `${spec.semanticValidationId} is not ArtifactLocalParity`);
  const assignments = array(definitions.registrationSemanticAssignments, "graph semantic assignments").map((value) => quotientObject(value, semanticCode, "graph semantic assignment is not an object"));
  const placements = assignments.filter((assignment) => Array.isArray(assignment.semanticValidationIds) && assignment.semanticValidationIds.includes(spec.semanticValidationId));
  quotientAssert(placements.length === 1 && placements[0]!.registrationId === spec.registrationId, semanticCode, `${spec.semanticValidationId} is not assigned only to ${spec.registrationId}`);
  const rows = array(definitions.rows, "graph schema rows").map((value) => quotientObject(value, semanticCode, "graph schema row is not an object"));
  quotientAssert(rows.every((row) => !Array.isArray(row.semanticValidationIds) || !row.semanticValidationIds.includes(spec.semanticValidationId)), semanticCode, `${spec.semanticValidationId} is misplaced on a schema row`);
  quotientAssert(validator.designCitation === `${spec.path}#lines-${spec.line}-${spec.line}` && typeof validator.normativeRule === "string", sourceQuoteCode, `${spec.semanticValidationId} citation or rule is not exact`);
  if (spec.expectedRule !== undefined) quotientAssert(validator.normativeRule === spec.expectedRule, sourceQuoteCode, `${spec.semanticValidationId} fixed rule literal drifted`);
  const sourceRows = array(index.normativeSources, "graph normative sources").map((value) => quotientObject(value, sourceHashCode, "graph normative source is not an object"));
  const sourceMatches = sourceRows.filter((source) => source.path === spec.path);
  const compiledPin = NORMATIVE_SOURCE_PINS.find((pin) => pin.path === spec.path);
  quotientAssert(sourceMatches.length === 1 && compiledPin !== undefined && sourceMatches[0]!.rawFileSha256 === compiledPin.rawFileSha256, sourceHashCode, `${spec.path} has no exact compiled current-source pin`);
  const bytes = normativeSourceBytes.get(spec.path);
  quotientAssert(bytes !== undefined && sha256(bytes) === sourceMatches[0]!.rawFileSha256, sourceHashCode, `${spec.path} current bytes do not match the source pin`);
  let source = "";
  try {
    source = utf8(bytes, spec.path);
  } catch {
    quotientFail(sourceQuoteCode, `${spec.path} is not valid UTF-8`);
  }
  const lines = source.split("\n");
  quotientAssert(spec.line <= lines.length && lines[spec.line - 1]!.includes(validator.normativeRule) && source.split(validator.normativeRule).length - 1 === 1, sourceQuoteCode, `${spec.semanticValidationId} rule is not uniquely quoted on its current-source line`);
  return validator;
}

function verifyDispatchSemantic(
  definitions: JsonObject,
  index: JsonObject,
  normativeSourceBytes: ReadonlyMap<string, Uint8Array>,
): void {
  const validators = array(definitions.semanticValidators, "dispatch semantic validators").map((value) => quotientObject(value, ENCODED_INNER_GRAPH_ERROR.dispatchSemantic, "dispatch semantic validator is not an object"));
  const matches = validators.filter((validator) => validator.semanticValidationId === DISPATCH_SEMANTIC_ID);
  quotientAssert(matches.length === 1 && matches[0]!.validationClass === "ArtifactLocalParity", ENCODED_INNER_GRAPH_ERROR.dispatchSemantic, `${DISPATCH_SEMANTIC_ID} is missing, duplicated, or misclassified`);
  const validator = matches[0]!;
  quotientAssert(validator.designCitation === `${DISPATCH_SOURCE_PATH}#lines-9-9` && validator.normativeRule === DISPATCH_NORMATIVE_RULE, ENCODED_INNER_GRAPH_ERROR.dispatchSourceQuote, "exact-triple dispatch citation or rule drifted");
  const assignments = array(definitions.registrationSemanticAssignments, "dispatch semantic assignments").map((value) => quotientObject(value, ENCODED_INNER_GRAPH_ERROR.dispatchSemantic, "dispatch semantic assignment is not an object"));
  quotientAssert(assignments.every((assignment) => !Array.isArray(assignment.semanticValidationIds) || !assignment.semanticValidationIds.includes(DISPATCH_SEMANTIC_ID)), ENCODED_INNER_GRAPH_ERROR.dispatchSemantic, "exact-triple dispatch semantic ID is misplaced on a registration assignment");
  const rows = array(definitions.rows, "dispatch schema rows").map((value) => quotientObject(value, ENCODED_INNER_GRAPH_ERROR.dispatchSemantic, "dispatch schema row is not an object"));
  const placements = rows.filter((row) => Array.isArray(row.semanticValidationIds) && row.semanticValidationIds.includes(DISPATCH_SEMANTIC_ID));
  quotientAssert(placements.length === 1 && placements[0]!.schemaId === "chaos.bootstrap-frame/v2", ENCODED_INNER_GRAPH_ERROR.dispatchSemantic, "exact-triple dispatch semantic ID is not placed only on BootstrapFrame");
  const sourceRows = array(index.normativeSources, "dispatch normative sources").map((value) => quotientObject(value, ENCODED_INNER_GRAPH_ERROR.dispatchSourceHash, "dispatch normative source is not an object"));
  const sourceMatches = sourceRows.filter((source) => source.path === DISPATCH_SOURCE_PATH);
  const compiledPin = NORMATIVE_SOURCE_PINS.find((pin) => pin.path === DISPATCH_SOURCE_PATH);
  quotientAssert(sourceMatches.length === 1 && compiledPin !== undefined && sourceMatches[0]!.rawFileSha256 === compiledPin.rawFileSha256, ENCODED_INNER_GRAPH_ERROR.dispatchSourceHash, "dispatch amendment has no exact compiled current-source pin");
  const bytes = normativeSourceBytes.get(DISPATCH_SOURCE_PATH);
  quotientAssert(bytes !== undefined && sha256(bytes) === sourceMatches[0]!.rawFileSha256, ENCODED_INNER_GRAPH_ERROR.dispatchSourceHash, "dispatch amendment current bytes do not match the source pin");
  let source = "";
  try {
    source = utf8(bytes, DISPATCH_SOURCE_PATH);
  } catch {
    quotientFail(ENCODED_INNER_GRAPH_ERROR.dispatchSourceQuote, "dispatch amendment is not valid UTF-8");
  }
  const lines = source.split("\n");
  quotientAssert(lines.length >= 9 && lines[8]!.includes(DISPATCH_NORMATIVE_RULE) && source.split(DISPATCH_NORMATIVE_RULE).length - 1 === 1, ENCODED_INNER_GRAPH_ERROR.dispatchSourceQuote, "exact-triple dispatch rule is not uniquely quoted on current line 9");
}

export function verifyEncodedInnerRouteGraph(
  catalog: JsonObject,
  schemaDefinitions: JsonObject,
  index: JsonObject,
  normativeSourceBytes: ReadonlyMap<string, Uint8Array>,
): EncodedInnerRouteGraphProof {
  verifyGraphMarkdownSemantic(schemaDefinitions, index, normativeSourceBytes, GRAPH_SEMANTIC_SPEC, ENCODED_INNER_GRAPH_ERROR.graphSemantic, ENCODED_INNER_GRAPH_ERROR.graphSourceHash, ENCODED_INNER_GRAPH_ERROR.graphSourceQuote);
  verifyDispatchSemantic(schemaDefinitions, index, normativeSourceBytes);

  const registrations = array(catalog.registrations, "graph registrations").map((value, indexValue) => quotientObject(value, ENCODED_INNER_GRAPH_ERROR.registry, `registration ${indexValue} is not an object`));
  const rows = array(schemaDefinitions.rows, "graph schema rows").map((value, indexValue) => quotientObject(value, ENCODED_INNER_GRAPH_ERROR.registry, `schema row ${indexValue} is not an object`));
  const byRegistration = new Map<string, JsonObject>();
  const bySchema = new Map<string, JsonObject>();
  const rowBySchema = new Map<string, JsonObject>();
  for (const registration of registrations) {
    quotientAssert(typeof registration.registrationId === "string" && !byRegistration.has(registration.registrationId), ENCODED_INNER_GRAPH_ERROR.registry, `registration ID is missing or duplicated: ${String(registration.registrationId)}`);
    byRegistration.set(registration.registrationId, registration);
    if (registration.schemaId !== null && registration.validationMode !== "PureNonSchemaValidator" && registration.validationMode !== "DeferredSelectedValuesChartValidation") {
      quotientAssert(typeof registration.schemaId === "string" && !bySchema.has(registration.schemaId), ENCODED_INNER_GRAPH_ERROR.registry, `schema target is missing or ambiguous: ${String(registration.schemaId)}`);
      bySchema.set(registration.schemaId, registration);
    }
  }
  for (const row of rows) {
    quotientAssert(typeof row.schemaId === "string" && !rowBySchema.has(row.schemaId), ENCODED_INNER_GRAPH_ERROR.registry, `schema row ID is missing or duplicated: ${String(row.schemaId)}`);
    rowBySchema.set(row.schemaId, row);
  }

  const routeKinds = new Set(array(quotientObject(catalog.vocabularies, ENCODED_INNER_GRAPH_ERROR.routeShape, "catalog vocabularies are missing").innerRouteKinds, "inner route kinds").map(String));
  const routes: QuotientRoute[] = [];
  const routesByRegistration = new Map<string, QuotientRoute[]>();
  const duplicateRoutes = new Set<string>();
  for (const registration of registrations) {
    const registrationId = String(registration.registrationId);
    quotientAssert(Array.isArray(registration.encodedInnerRoutes), ENCODED_INNER_GRAPH_ERROR.routeShape, `${registrationId} routes are missing`);
    for (const [routeIndex, value] of registration.encodedInnerRoutes.entries()) {
      const route = quotientObject(value, ENCODED_INNER_GRAPH_ERROR.routeShape, `${registrationId} route ${routeIndex} is not an object`);
      quotientExactKeys(route, ["routeKind", "logicalPath", "schemaId"], ENCODED_INNER_GRAPH_ERROR.routeShape, `${registrationId} route ${routeIndex} has a caller selector or unknown field`);
      quotientAssert(route.schemaId !== null, ENCODED_INNER_GRAPH_ERROR.nullRoute, `${registrationId} route ${routeIndex} has a null target`);
      quotientAssert(typeof route.routeKind === "string" && routeKinds.has(route.routeKind) && typeof route.logicalPath === "string" && /^\/[A-Za-z0-9/]+$/.test(route.logicalPath) && typeof route.schemaId === "string", ENCODED_INNER_GRAPH_ERROR.routeShape, `${registrationId} route ${routeIndex} is not closed`);
      quotientAssert(bySchema.has(route.schemaId), ENCODED_INNER_GRAPH_ERROR.routeTarget, `${registrationId} route target does not resolve: ${route.schemaId}`);
      const fullKey = JSON.stringify([registrationId, route.routeKind, route.logicalPath, route.schemaId]);
      quotientAssert(!duplicateRoutes.has(fullKey), ENCODED_INNER_GRAPH_ERROR.routeBijection, `${registrationId} has a duplicate route alternative at ${route.logicalPath}: ${route.schemaId}`);
      duplicateRoutes.add(fullKey);
      const normalized: QuotientRoute = { registrationId, routeKind: route.routeKind, logicalPath: route.logicalPath, schemaId: route.schemaId, fullKey, identity: `${route.routeKind}|${route.logicalPath}` };
      routes.push(normalized);
      const owned = routesByRegistration.get(registrationId) ?? [];
      owned.push(normalized);
      routesByRegistration.set(registrationId, owned);
    }
  }

  const frame = byRegistration.get("schema.bootstrap-frame");
  const canonical = byRegistration.get("schema.canonical-bytes");
  quotientAssert(frame !== undefined && canonical !== undefined && Array.isArray(frame.encodedInnerRoutes) && frame.encodedInnerRoutes.length === 0, ENCODED_INNER_GRAPH_ERROR.terminalInvariant, "BootstrapFrame is not dispatch-only");
  quotientAssert(Array.isArray(canonical.encodedInnerRoutes) && canonical.encodedInnerRoutes.length === 0 && typeof canonical.schemaId === "string" && !routes.some((route) => route.schemaId === canonical.schemaId), ENCODED_INNER_GRAPH_ERROR.terminalInvariant, "CanonicalBytes is outgoing or an inner caller target");

  const unionByRegistration = new Map<string, QuotientUnionInfo>();
  for (const registration of registrations) {
    if (typeof registration.schemaId !== "string") continue;
    const row = rowBySchema.get(registration.schemaId);
    if (row === undefined) continue;
    const schema = quotientObject(row.draft07Schema, ENCODED_INNER_GRAPH_ERROR.registry, `${String(registration.registrationId)} Draft-07 schema is missing`);
    if (!Array.isArray(schema.oneOf)) continue;
    const arms = schema.oneOf.map((value, armIndex) => quotientObject(value, ENCODED_INNER_GRAPH_ERROR.registry, `${String(registration.registrationId)} arm ${armIndex} is not an object`));
    quotientAssert(arms.length > 1 && arms.every((arm) => arm.type === "object" && arm.additionalProperties === false), ENCODED_INNER_GRAPH_ERROR.registry, `${String(registration.registrationId)} root oneOf is not a closed multi-arm union`);
    unionByRegistration.set(String(registration.registrationId), { registration, schema, arms });
  }

  const rawStates: QuotientRawState[] = [];
  const statesByRegistration = new Map<string, QuotientRawState[]>();
  const stateByArm = new Map<string, QuotientRawState>();
  for (const registration of registrations) {
    const registrationId = String(registration.registrationId);
    const union = unionByRegistration.get(registrationId);
    const row = typeof registration.schemaId === "string" ? rowBySchema.get(registration.schemaId) : undefined;
    const schema = row === undefined ? null : quotientObject(row.draft07Schema, ENCODED_INNER_GRAPH_ERROR.registry, `${registrationId} Draft-07 schema is missing`);
    const states = union !== undefined && registrationId !== "schema.bootstrap-frame"
      ? union.arms.map((arm, armIndex): QuotientRawState => ({ id: `${registrationId}::raw=${armIndex}`, registrationId, armIndex, schema: union.schema, node: arm }))
      : [{ id: `${registrationId}::raw=*`, registrationId, armIndex: null, schema, node: schema }];
    statesByRegistration.set(registrationId, states);
    for (const state of states) {
      rawStates.push(state);
      if (state.armIndex !== null) stateByArm.set(`${registrationId}|${state.armIndex}`, state);
    }
  }
  const rawStateById = new Map(rawStates.map((state) => [state.id, state]));

  const activeSources = new Map<string, QuotientRawState[]>();
  for (const registration of registrations) {
    const registrationId = String(registration.registrationId);
    const sourceStates = statesByRegistration.get(registrationId)!;
    const ownedRoutes = routesByRegistration.get(registrationId) ?? [];
    for (const route of ownedRoutes) {
      const active: QuotientRawState[] = [];
      const observedTargets = new Set<string>();
      for (const state of sourceStates) {
        if (state.schema === null || state.node === null) {
          active.push(state);
          continue;
        }
        const terminals = quotientResolvePath(state.schema, state.node, quotientRelativeSegments(registration, route.logicalPath), ENCODED_INNER_GRAPH_ERROR.routeActivity, `${registrationId} route ${route.logicalPath}`);
        const constrained = new Set(terminals.map(quotientSchemaId).filter((value): value is string => value !== null));
        for (const schemaId of constrained) observedTargets.add(schemaId);
        if (constrained.has(route.schemaId)) active.push(state);
      }
      if (active.length === 0) {
        quotientFail(observedTargets.size === 0 ? ENCODED_INNER_GRAPH_ERROR.routeActivity : ENCODED_INNER_GRAPH_ERROR.routeBijection, `${registrationId} route ${route.identity} -> ${route.schemaId} is not active in any source arm; observed targets=${[...observedTargets].sort().join("|") || "none"}`);
      }
      activeSources.set(route.fullKey, active);
    }
    if (typeof registration.schemaId === "string" && rowBySchema.has(registration.schemaId)) {
      const groups = new Map<string, QuotientRoute[]>();
      for (const route of ownedRoutes) {
        const key = route.logicalPath;
        const grouped = groups.get(key) ?? [];
        grouped.push(route);
        groups.set(key, grouped);
      }
      for (const [logicalPath, grouped] of groups) {
        const derived = new Set<string>();
        for (const state of sourceStates) {
          if (state.schema === null || state.node === null) continue;
          for (const terminal of quotientResolvePath(state.schema, state.node, quotientRelativeSegments(registration, logicalPath), ENCODED_INNER_GRAPH_ERROR.routeBijection, `${registrationId} route ${logicalPath}`)) {
            const schemaId = quotientSchemaId(terminal);
            if (schemaId !== null) derived.add(schemaId);
          }
        }
        const actual = new Set(grouped.map((route) => route.schemaId));
        quotientAssert(quotientSetEquals(actual, derived), ENCODED_INNER_GRAPH_ERROR.routeBijection, `${registrationId} alternatives at ${logicalPath} are not bidirectional with source arms`);
      }
    }
  }

  const rawStateForConst = (registrationId: string, property: string, value: string, code: EncodedInnerGraphError): QuotientRawState => {
    const union = unionByRegistration.get(registrationId);
    quotientAssert(union !== undefined, code, `${registrationId} has no root oneOf`);
    const matches = union.arms.map((arm, armIndex) => ({ arm, armIndex })).filter(({ arm }) => isObject(arm.properties) && isObject(arm.properties[property]) && arm.properties[property].const === value);
    quotientAssert(matches.length === 1, code, `${registrationId} has no unique ${property}=${value} arm`);
    return stateByArm.get(`${registrationId}|${matches[0]!.armIndex}`)!;
  };

  const exactTargets = new Map<string, QuotientRawState>();
  const incomingSelectors = new Map<string, Set<string>>();
  const installExactTarget = (source: QuotientRawState, route: QuotientRoute, target: QuotientRawState, selector: string): void => {
    const key = `${source.id}|${route.fullKey}`;
    quotientAssert(!exactTargets.has(key), ENCODED_INNER_GRAPH_ERROR.registry, `duplicate exact narrowing for ${key}`);
    exactTargets.set(key, target);
    const selectors = incomingSelectors.get(target.id) ?? new Set<string>();
    selectors.add(selector);
    incomingSelectors.set(target.id, selectors);
  };

  verifyGraphMarkdownSemantic(schemaDefinitions, index, normativeSourceBytes, ACTION_SEMANTIC_SPEC, ENCODED_INNER_GRAPH_ERROR.actionKind, ENCODED_INNER_GRAPH_ERROR.actionKindSourceHash, ENCODED_INNER_GRAPH_ERROR.actionKindSourceQuote);
  const actionValues = ["EnrollmentActivated", "SubjectReplaced", "SubjectRevoked", "CampaignClosed", "PolicyRotation"] as const;
  const outerActionValues = new Set<string>();
  const childActionValues = new Set<string>();
  for (const value of actionValues) {
    const source = rawStateForConst("schema.admission-authority-signed-frame", "recordKind", value, ENCODED_INNER_GRAPH_ERROR.actionKind);
    const target = rawStateForConst("schema.admission-control-action-recipe", "actionKind", value, ENCODED_INNER_GRAPH_ERROR.actionKind);
    const actionRoutes = routes.filter((route) => route.registrationId === source.registrationId && route.schemaId === "chaos.admission-control-action-recipe/v2" && activeSources.get(route.fullKey)?.some((candidate) => candidate.id === source.id));
    quotientAssert(actionRoutes.length === 1, ENCODED_INNER_GRAPH_ERROR.actionKind, `action-kind ${value} has no unique outer route`);
    outerActionValues.add(value);
    childActionValues.add(value);
    installExactTarget(source, actionRoutes[0]!, target, `action-kind:${value}`);
  }
  quotientAssert(quotientSetEquals(outerActionValues, new Set(actionValues)) && quotientSetEquals(childActionValues, new Set(actionValues)), ENCODED_INNER_GRAPH_ERROR.actionKind, "action-kind sets are not the exact sourced five values");

  for (const spec of CREDENTIAL_SEMANTIC_SPECS) {
    verifyGraphMarkdownSemantic(schemaDefinitions, index, normativeSourceBytes, spec, ENCODED_INNER_GRAPH_ERROR.credentialSemantic, ENCODED_INNER_GRAPH_ERROR.credentialSourceHash, ENCODED_INNER_GRAPH_ERROR.credentialSourceQuote);
    const registration = byRegistration.get(spec.registrationId)!;
    const source = statesByRegistration.get(spec.registrationId)![0]!;
    quotientAssert(source.schema !== null && source.node !== null, ENCODED_INNER_GRAPH_ERROR.credentialLiteral, `${spec.registrationId} source schema is missing`);
    const routesForCredential = routes.filter((route) => route.registrationId === spec.registrationId && route.logicalPath === "/payload/authorityRecord/signedFrame" && route.schemaId === "chaos.admission-authority-signed-frame/v2");
    quotientAssert(routesForCredential.length === 1, ENCODED_INNER_GRAPH_ERROR.credentialLiteral, `${spec.registrationId} has no unique fixed AdmissionSignedFrame route`);
    const parentNodes = quotientResolvePath(source.schema, source.node, ["authorityRecord"], ENCODED_INNER_GRAPH_ERROR.credentialLiteral, `${spec.registrationId} authorityRecord`);
    quotientAssert(parentNodes.length === 1 && isObject(parentNodes[0]!.properties) && isObject(parentNodes[0]!.properties.recordKind) && parentNodes[0]!.properties.recordKind.const === spec.recordKind, ENCODED_INNER_GRAPH_ERROR.credentialLiteral, `${spec.registrationId} parent recordKind does not equal ${spec.recordKind}`);
    const target = rawStateForConst("schema.admission-authority-signed-frame", "recordKind", spec.recordKind, ENCODED_INNER_GRAPH_ERROR.credentialLiteral);
    quotientAssert(target.armIndex === spec.targetArmIndex, ENCODED_INNER_GRAPH_ERROR.credentialLiteral, `${spec.registrationId} does not resolve fixed AdmissionSignedFrame arm ${spec.targetArmIndex}`);
    installExactTarget(source, routesForCredential[0]!, target, `credential:${spec.recordKind}`);
  }
  quotientAssert(CREDENTIAL_SEMANTIC_SPECS.every((spec) => {
    const source = statesByRegistration.get(spec.registrationId)![0]!;
    const route = routes.find((candidate) => candidate.registrationId === spec.registrationId && candidate.logicalPath === "/payload/authorityRecord/signedFrame");
    return route !== undefined && exactTargets.has(`${source.id}|${route.fullKey}`);
  }), ENCODED_INNER_GRAPH_ERROR.credentialGenericFan, "a credential rule would silently fan to all AdmissionSignedFrame arms");

  const refusalRegistration = byRegistration.get("schema.bootstrap-challenge-refusal-recipe");
  quotientAssert(refusalRegistration !== undefined && typeof refusalRegistration.schemaId === "string", ENCODED_INNER_GRAPH_ERROR.priorConstraint, "ChallengeRefusal registration is missing");
  const refusalState = statesByRegistration.get("schema.bootstrap-challenge-refusal-recipe")![0]!;
  quotientAssert(refusalState.schema !== null && refusalState.node !== null, ENCODED_INNER_GRAPH_ERROR.priorConstraint, "ChallengeRefusal schema is missing");
  const priorRoutes = routes.filter((route) => route.registrationId === refusalState.registrationId && route.logicalPath === "/payload/signedRecipe/priorAccepted/carrier" && route.schemaId === "chaos.runner-durable-record/v2");
  quotientAssert(priorRoutes.length === 1, ENCODED_INNER_GRAPH_ERROR.routeBijection, "priorAccepted carrier route is missing or duplicated");
  const priorProperty = quotientResolvePath(refusalState.schema, refusalState.node, ["priorAccepted"], ENCODED_INNER_GRAPH_ERROR.priorConstraint, "priorAccepted");
  quotientAssert(priorProperty.length === 1 && isObject(priorProperty[0]!.properties) && isObject(priorProperty[0]!.properties.carrier), ENCODED_INNER_GRAPH_ERROR.priorConstraint, "priorAccepted carrier property is missing");
  const carrierRef = priorProperty[0]!.properties.carrier.$ref;
  quotientAssert(carrierRef === "#/definitions/ChallengeAcceptedRunnerDurableRecordBytesV2", ENCODED_INNER_GRAPH_ERROR.priorConstraint, `priorAccepted carrier reference is not the exact ChallengeAccepted wrapper: ${String(carrierRef)}`);
  const priorTarget = rawStateForConst("schema.runner-durable-record", "recordKind", "ChallengeAccepted", ENCODED_INNER_GRAPH_ERROR.priorConstraint);
  const priorTargetRoutes = routes.filter((route) => route.registrationId === priorTarget.registrationId && activeSources.get(route.fullKey)?.some((state) => state.id === priorTarget.id));
  quotientAssert(priorTargetRoutes.length === 1 && priorTargetRoutes[0]!.schemaId === "chaos.bootstrap-challenge-acceptance-recipe/v2", ENCODED_INNER_GRAPH_ERROR.priorConstraint, "ChallengeAccepted target arm does not have its matching signedRecipe route");
  installExactTarget(refusalState, priorRoutes[0]!, priorTarget, "priorAccepted:ChallengeAccepted");

  quotientAssert(exactTargets.size === 9, ENCODED_INNER_GRAPH_ERROR.registry, `derived ${exactTargets.size} sourced narrowings instead of exactly nine`);

  const rawEdgesByKey = new Map<string, QuotientRawEdge>();
  const addRawEdge = (edge: QuotientRawEdge): void => {
    quotientAssert(rawStateById.has(edge.source) && rawStateById.has(edge.target), ENCODED_INNER_GRAPH_ERROR.stateTarget, `raw edge target is absent: ${edge.source} -> ${edge.target}`);
    rawEdgesByKey.set(JSON.stringify([edge.source, edge.target, edge.kind, edge.identity]), edge);
  };

  quotientAssert(typeof frame.schemaId === "string", ENCODED_INNER_GRAPH_ERROR.dispatchBijection, "BootstrapFrame schemaId is missing");
  const frameSchema = quotientObject(rowBySchema.get(frame.schemaId)?.draft07Schema, ENCODED_INNER_GRAPH_ERROR.dispatchBijection, "BootstrapFrame schema definition is missing");
  quotientAssert(Array.isArray(frameSchema.oneOf), ENCODED_INNER_GRAPH_ERROR.dispatchBijection, "BootstrapFrame oneOf is missing");
  const frameKeys = new Set<string>();
  for (const [armIndex, value] of frameSchema.oneOf.entries()) {
    const arm = quotientObject(value, ENCODED_INNER_GRAPH_ERROR.dispatchBijection, `BootstrapFrame arm ${armIndex} is not an object`);
    const properties = quotientObject(arm.properties, ENCODED_INNER_GRAPH_ERROR.dispatchBijection, `BootstrapFrame arm ${armIndex} properties are missing`);
    const frameKind = quotientObject(properties.frameKind, ENCODED_INNER_GRAPH_ERROR.dispatchBijection, `BootstrapFrame arm ${armIndex} frameKind is missing`).const;
    const schemaId = quotientObject(properties.schemaId, ENCODED_INNER_GRAPH_ERROR.dispatchBijection, `BootstrapFrame arm ${armIndex} schemaId is missing`).const;
    const encoding = quotientObject(properties.encoding, ENCODED_INNER_GRAPH_ERROR.dispatchBijection, `BootstrapFrame arm ${armIndex} encoding is missing`).const;
    quotientAssert(typeof frameKind === "string" && typeof schemaId === "string" && typeof encoding === "string", ENCODED_INNER_GRAPH_ERROR.dispatchBijection, `BootstrapFrame arm ${armIndex} dispatch triple is not closed`);
    const key = `${frameKind}|${schemaId}|${encoding}`;
    quotientAssert(!frameKeys.has(key), ENCODED_INNER_GRAPH_ERROR.dispatchBijection, `duplicate BootstrapFrame dispatch arm ${key}`);
    frameKeys.add(key);
  }
  const dispatchRows = array(catalog.dispatchRoutes, "dispatch routes").map((value, routeIndex) => quotientObject(value, ENCODED_INNER_GRAPH_ERROR.dispatchBijection, `dispatch route ${routeIndex} is not an object`));
  const dispatchKeys = new Set<string>();
  const dispatchByExactTriple = new Map<string, JsonObject>();
  for (const [routeIndex, dispatch] of dispatchRows.entries()) {
    quotientExactKeys(dispatch, ["dispatchKey", "frameKind", "schemaId", "encoding", "registrationId", "payloadSchemaVersion", "payloadTag", "payloadRecordKind"], ENCODED_INNER_GRAPH_ERROR.dispatchBijection, `dispatch route ${routeIndex} has an unknown field`);
    const key = `${String(dispatch.frameKind)}|${String(dispatch.schemaId)}|${String(dispatch.encoding)}`;
    quotientAssert(dispatch.dispatchKey === key && !dispatchKeys.has(key), ENCODED_INNER_GRAPH_ERROR.dispatchBijection, `dispatch route ${routeIndex} key is invalid or duplicated`);
    dispatchKeys.add(key);
    dispatchByExactTriple.set(key, dispatch);
  }
  quotientAssert(dispatchByExactTriple.size === 43 && quotientSetEquals(frameKeys, dispatchKeys), ENCODED_INNER_GRAPH_ERROR.dispatchBijection, "BootstrapFrame arms and dispatch routes are not an exact 43-triple bijection");
  const dispatchByFrameKind = new Map<string, JsonObject[]>();
  for (const dispatch of dispatchRows) {
    const grouped = dispatchByFrameKind.get(String(dispatch.frameKind)) ?? [];
    grouped.push(dispatch);
    dispatchByFrameKind.set(String(dispatch.frameKind), grouped);
  }
  const contrastiveGroups = [...dispatchByFrameKind.values()].filter((group) => group.length > 1);
  quotientAssert(contrastiveGroups.length > 0 && contrastiveGroups.every((group) => group.every((dispatch) => dispatchByExactTriple.get(String(dispatch.dispatchKey)) === dispatch)), ENCODED_INNER_GRAPH_ERROR.dispatchBijection, "same-frameKind contrastive rows do not resolve independently by exact triple");
  const bootstrapState = statesByRegistration.get("schema.bootstrap-frame")![0]!;
  for (const frameKey of frameKeys) {
    const dispatch = dispatchByExactTriple.get(frameKey);
    quotientAssert(dispatch !== undefined, ENCODED_INNER_GRAPH_ERROR.dispatchBijection, `no exact dispatch row resolves ${frameKey}`);
    const targetRegistration = typeof dispatch.registrationId === "string" ? byRegistration.get(dispatch.registrationId) : undefined;
    quotientAssert(targetRegistration !== undefined && targetRegistration.frameKind === dispatch.frameKind && targetRegistration.encoding === dispatch.encoding && (targetRegistration.schemaId === null || targetRegistration.schemaId === dispatch.schemaId), ENCODED_INNER_GRAPH_ERROR.dispatchTarget, `dispatch target is incompatible: ${String(dispatch.dispatchKey)}`);
    const postAppendCarrier = dispatch.schemaId === canonical.schemaId
      && targetRegistration.schemaId === canonical.schemaId
      && targetRegistration.validationMode === "PureNonSchemaValidator"
      && (targetRegistration.registrationId === "wire.post-append-acceptance-carrier" || targetRegistration.registrationId === "wire.post-append-refusal-carrier");
    quotientAssert(
      postAppendCarrier || targetRegistration.registrationId !== canonical.registrationId && dispatch.schemaId !== canonical.schemaId,
      ENCODED_INNER_GRAPH_ERROR.terminalInvariant,
      "CanonicalBytes is a dispatch target outside the two closed post-append carrier specializations",
    );
    for (const target of statesByRegistration.get(String(targetRegistration.registrationId)) ?? []) addRawEdge({ source: bootstrapState.id, target: target.id, kind: "dispatch", identity: String(dispatch.dispatchKey) });
  }

  for (const route of routes) {
    const targetRegistration = bySchema.get(route.schemaId)!;
    const genericTargets = statesByRegistration.get(String(targetRegistration.registrationId))!;
    for (const source of activeSources.get(route.fullKey) ?? []) {
      const exact = exactTargets.get(`${source.id}|${route.fullKey}`);
      const targets = exact === undefined ? genericTargets : [exact];
      for (const target of targets) addRawEdge({ source: source.id, target: target.id, kind: "inner", identity: route.identity });
    }
  }
  const rawEdges = [...rawEdgesByKey.values()];
  const outgoingRaw = new Map<string, QuotientRawEdge[]>(rawStates.map((state) => [state.id, []]));
  for (const edge of rawEdges) outgoingRaw.get(edge.source)!.push(edge);

  const observableLabel = new Map<string, string>();
  for (const state of rawStates) {
    observableLabel.set(state.id, canonicalJson({ terminal: outgoingRaw.get(state.id)!.length === 0, incomingSelectors: [...incomingSelectors.get(state.id) ?? []].sort() }));
  }

  let partitions = new Map<string, QuotientRawState[][]>();
  for (const registration of registrations) {
    const registrationId = String(registration.registrationId);
    const grouped = new Map<string, QuotientRawState[]>();
    for (const state of statesByRegistration.get(registrationId)!) {
      const label = observableLabel.get(state.id)!;
      const group = grouped.get(label) ?? [];
      group.push(state);
      grouped.set(label, group);
    }
    partitions.set(registrationId, [...grouped.values()]);
  }

  let refinementIterations = 0;
  for (;;) {
    refinementIterations += 1;
    quotientAssert(refinementIterations <= rawStates.length + 1, ENCODED_INNER_GRAPH_ERROR.partition, "behavioral partition refinement did not terminate within the finite raw-state bound");
    const classByState = new Map<string, string>();
    for (const [registrationId, groups] of partitions) for (const [classIndex, group] of groups.entries()) for (const state of group) classByState.set(state.id, `${registrationId}#${classIndex}`);
    const next = new Map<string, QuotientRawState[][]>();
    let split = false;
    for (const [registrationId, groups] of partitions) {
      const nextGroups: QuotientRawState[][] = [];
      for (const group of groups) {
        const bySignature = new Map<string, QuotientRawState[]>();
        for (const state of group) {
          const signature = [...new Set(outgoingRaw.get(state.id)!.map((edge) => {
            const target = rawStateById.get(edge.target)!;
            return JSON.stringify([edge.kind, edge.identity, target.registrationId, classByState.get(edge.target)]);
          }))].sort();
          const key = JSON.stringify(signature);
          const same = bySignature.get(key) ?? [];
          same.push(state);
          bySignature.set(key, same);
        }
        if (bySignature.size > 1) split = true;
        nextGroups.push(...bySignature.values());
      }
      next.set(registrationId, nextGroups);
    }
    partitions = next;
    if (!split) break;
  }

  const quotientStateIds = new Set<string>();
  const quotientClassByRawState = new Map<string, string>();
  for (const [registrationId, groups] of partitions) {
    for (const [classIndex, group] of groups.entries()) {
      const id = `${registrationId}::class=${classIndex}`;
      quotientStateIds.add(id);
      for (const state of group) quotientClassByRawState.set(state.id, id);
    }
  }
  const quotientEdges = new Map<string, { readonly source: string; readonly target: string; readonly kind: "dispatch" | "inner"; readonly identity: string }>();
  for (const edge of rawEdges) {
    const source = quotientClassByRawState.get(edge.source);
    const target = quotientClassByRawState.get(edge.target);
    quotientAssert(source !== undefined && target !== undefined, ENCODED_INNER_GRAPH_ERROR.stateTarget, `quotient edge cannot resolve ${edge.source} -> ${edge.target}`);
    quotientEdges.set(JSON.stringify([source, target, edge.kind, edge.identity]), { source, target, kind: edge.kind, identity: edge.identity });
  }

  const outgoingQuotient = new Map<string, string[]>([...quotientStateIds].map((state) => [state, []]));
  for (const edge of quotientEdges.values()) {
    quotientAssert(outgoingQuotient.has(edge.source) && outgoingQuotient.has(edge.target), ENCODED_INNER_GRAPH_ERROR.stateTarget, `quotient target is absent: ${edge.source} -> ${edge.target}`);
    outgoingQuotient.get(edge.source)!.push(edge.target);
  }
  const colors = new Map<string, 0 | 1 | 2>();
  const topological: string[] = [];
  const visit = (state: string): void => {
    const color = colors.get(state) ?? 0;
    quotientAssert(color !== 1, ENCODED_INNER_GRAPH_ERROR.cycle, `back edge reaches active quotient state ${state}`);
    if (color === 2) return;
    colors.set(state, 1);
    for (const target of outgoingQuotient.get(state) ?? []) visit(target);
    colors.set(state, 2);
    topological.push(state);
  };
  for (const state of quotientStateIds) visit(state);
  quotientAssert(topological.length === quotientStateIds.size, ENCODED_INNER_GRAPH_ERROR.partition, "topological traversal did not cover every quotient state");

  const distinguishing = [...partitions].filter(([registrationId, groups]) => registrationId !== "schema.bootstrap-frame" && groups.length > 1);
  const expectedDistinguishing = new Set(Object.keys(EXPECTED_BEHAVIORAL_CLASS_BREAKDOWN));
  const actualDistinguishing = new Set(distinguishing.map(([registrationId]) => registrationId));
  for (const [registrationId, expected] of Object.entries(EXPECTED_BEHAVIORAL_CLASS_BREAKDOWN)) {
    const union = unionByRegistration.get(registrationId);
    const stableClasses = partitions.get(registrationId)?.length;
    quotientAssert(union !== undefined && union.arms.length === expected.rawArms, ENCODED_INNER_GRAPH_ERROR.behaviorClass, `${registrationId} has ${union?.arms.length ?? 0} raw arms instead of sourced guard ${expected.rawArms}`);
    quotientAssert(actualDistinguishing.has(registrationId) && stableClasses === expected.stableClasses, ENCODED_INNER_GRAPH_ERROR.behaviorClass, `${registrationId} has ${stableClasses ?? 0} stable classes instead of sourced guard ${expected.stableClasses}`);
  }
  for (const [registrationId] of distinguishing) quotientAssert(expectedDistinguishing.has(registrationId), ENCODED_INNER_GRAPH_ERROR.behaviorClass, `${registrationId} is an extra graph-distinguishing registration`);
  for (const [registrationId] of unionByRegistration) {
    if (expectedDistinguishing.has(registrationId)) continue;
    const stableClasses = partitions.get(registrationId)?.length;
    quotientAssert(stableClasses === 1, ENCODED_INNER_GRAPH_ERROR.behaviorClass, `${registrationId} is a structural root oneOf with ${stableClasses ?? 0} stable classes instead of one`);
  }

  const proof: EncodedInnerRouteGraphProof = {
    splitRegistrationCount: distinguishing.length,
    rawGraphRelevantArmCount: distinguishing.reduce((count, [registrationId]) => count + (unionByRegistration.get(registrationId)?.arms.length ?? 0), 0),
    behavioralClassCount: distinguishing.reduce((count, [, groups]) => count + groups.length, 0),
    stateCount: quotientStateIds.size,
    edgeCount: quotientEdges.size,
    dispatchEdgeCount: [...quotientEdges.values()].filter((edge) => edge.kind === "dispatch").length,
    innerEdgeCount: [...quotientEdges.values()].filter((edge) => edge.kind === "inner").length,
    innerAlternativeCount: routes.length,
  };
  quotientAssert(proof.splitRegistrationCount === 8 && proof.rawGraphRelevantArmCount === 50, ENCODED_INNER_GRAPH_ERROR.behaviorClass, `derived ${proof.splitRegistrationCount} graph-distinguishing registrations and ${proof.rawGraphRelevantArmCount} relevant arms`);
  quotientAssert(proof.behavioralClassCount === 42 && proof.stateCount === 137, ENCODED_INNER_GRAPH_ERROR.behaviorClass, `derived ${proof.behavioralClassCount} behavioral classes and ${proof.stateCount} states`);
  quotientAssert(proof.edgeCount === 165 && proof.dispatchEdgeCount === 44 && proof.innerEdgeCount === 121, ENCODED_INNER_GRAPH_ERROR.count, `derived ${proof.edgeCount} edges (${proof.dispatchEdgeCount} dispatch, ${proof.innerEdgeCount} inner)`);
  quotientAssert(proof.innerAlternativeCount === 84, ENCODED_INNER_GRAPH_ERROR.routeBijection, `derived ${proof.innerAlternativeCount} catalog alternatives instead of 84`);
  return proof;
}

export function verifySchemaDefinitionsShape(definitions: JsonObject, catalog: JsonObject, index: JsonObject, documents: ReadonlyMap<string, JsonObject>, normativeSourceBytes: ReadonlyMap<string, Uint8Array>): EncodedInnerRouteGraphProof {
  verifyCatalogShape(catalog);
  verifyIndexShape(index);
  exactKeys(definitions, ["schemaVersion", "tag", "primaryRowCount", "semanticValidationCount", "semanticValidators", "registrationSemanticAssignmentCount", "registrationSemanticAssignments", "rows"], "schema definitions");
  assert(definitions.schemaVersion === "chaos.bootstrap-v2-schema-definitions/v1" && definitions.tag === "BootstrapV2SchemaDefinitions" && definitions.primaryRowCount === 78 && definitions.semanticValidationCount === 464 && definitions.registrationSemanticAssignmentCount === 103, "schema definitions identity or count mismatch");
  const validators = array(definitions.semanticValidators, "semantic validators").map((value) => object(value, "semantic validator"));
  assert(validators.length === 464, "semantic validator count mismatch");
  const semanticIds = new Set<string>();
  const normativeRules = new Set<string>();
  const classTotals: Record<string, number> = {};
  let previousId: string | null = null;
  for (const validator of validators) {
    exactKeys(validator, ["semanticValidationId", "validationClass", "designCitation", "normativeRule"], "semantic validator");
    const semanticId = string(validator.semanticValidationId, "semanticValidationId");
    const validationClass = string(validator.validationClass, `${semanticId}.validationClass`);
    assert(previousId === null || semanticId > previousId, "semantic validators are not strictly UTF-16 sorted and unique");
    assert(!semanticIds.has(semanticId) && !FORBIDDEN_SEMANTIC_IDS.has(semanticId) && !semanticId.includes("omnibus"), `semantic validator ID is duplicate or forbidden: ${semanticId}`);
    assert(SEMANTIC_CLASSES.includes(validationClass as (typeof SEMANTIC_CLASSES)[number]), `semantic validator class is unknown: ${semanticId}`);
    assert(!normativeRules.has(string(validator.normativeRule, `${semanticId}.normativeRule`)), `semantic validator normativeRule is duplicated: ${semanticId}`);
    semanticIds.add(semanticId);
    normativeRules.add(string(validator.normativeRule, `${semanticId}.normativeRule`));
    classTotals[validationClass] = (classTotals[validationClass] ?? 0) + 1;
    previousId = semanticId;
  }
  for (const validationClass of SEMANTIC_CLASSES) assert(classTotals[validationClass] === EXPECTED_CLASS_TOTALS[validationClass], `semantic validator class total mismatch: ${validationClass}`);
  verifySemanticCitations(validators, index, documents, normativeSourceBytes);

  const registrations = array(catalog.registrations, "catalog registrations").map((value) => object(value, "catalog registration"));
  const assignments = array(definitions.registrationSemanticAssignments, "registration semantic assignments").map((value) => object(value, "registration semantic assignment"));
  assert(assignments.length === 103, "registration semantic assignment count mismatch");
  const assignmentByRegistration = new Map<string, string[]>();
  const referencedSemanticIds = new Set<string>();
  let previousRegistration: string | null = null;
  for (const assignment of assignments) {
    exactKeys(assignment, ["registrationId", "semanticValidationIds"], "registration semantic assignment");
    const registrationId = string(assignment.registrationId, "registration semantic assignment registrationId");
    assert(previousRegistration === null || registrationId > previousRegistration && !assignmentByRegistration.has(registrationId), "registration semantic assignments are not strictly UTF-16 sorted and unique");
    const ids = exactStringArray(assignment.semanticValidationIds, `${registrationId}.semanticValidationIds`);
    assert(ids.length > 0 || EXPECTED_EMPTY_REGISTRATION_ASSIGNMENTS.includes(registrationId), `${registrationId} has an unaudited empty semantic assignment`);
    assert(ids.includes(`artifact.registration-contract.${registrationId}`), `${registrationId} lacks its direct registration contract`);
    for (const id of ids) {
      assert(semanticIds.has(id), `${registrationId} references an unknown semantic validator ${id}`);
      assert(!FORBIDDEN_SEMANTIC_IDS.has(id), `${registrationId} references forbidden semantic validator ${id}`);
      referencedSemanticIds.add(id);
    }
    assignmentByRegistration.set(registrationId, ids);
    previousRegistration = registrationId;
  }
  const catalogRegistrationIds = registrations.map((registration) => string(registration.registrationId, "catalog registration ID"));
  assert(assignmentByRegistration.size === catalogRegistrationIds.length && catalogRegistrationIds.every((id) => assignmentByRegistration.has(id)), "registration semantic assignment bijection mismatch");

  const rows = array(definitions.rows, "schema definition rows").map((value) => object(value, "schema definition row"));
  assert(rows.length === 78, "schema definition row count mismatch");
  const rowBySchema = new Map<string, JsonObject>();
  let previousSchemaId: string | null = null;
  for (const row of rows) {
    exactKeys(row, ["schemaId", "generatedFilename", "draft07Schema", "semanticValidationIds"], "schema definition row");
    const schemaId = string(row.schemaId, "schema definition schemaId");
    assert(previousSchemaId === null || schemaId > previousSchemaId && !rowBySchema.has(schemaId), "schema definition rows are not strictly UTF-16 sorted and unique");
    const ids = exactStringArray(row.semanticValidationIds, `${schemaId}.semanticValidationIds`);
    for (const id of ids) {
      assert(semanticIds.has(id), `${schemaId} references an unknown semantic validator ${id}`);
      referencedSemanticIds.add(id);
    }
    rowBySchema.set(schemaId, row);
    previousSchemaId = schemaId;
  }
  const generatedRegistrations = registrations.filter((registration) => registration.generatedFilename !== null);
  assert(generatedRegistrations.length === 78 && generatedRegistrations.every((registration) => rowBySchema.has(string(registration.schemaId, "generated registration schemaId"))), "catalog generated schema bijection mismatch");
  for (const registration of generatedRegistrations) {
    const registrationId = string(registration.registrationId, "generated registration ID");
    const schemaId = string(registration.schemaId, `${registrationId}.schemaId`);
    const row = schemaRowById(rows, schemaId);
    assert(row.generatedFilename === registration.generatedFilename, `${registrationId} generated filename mismatch`);
    const assigned = assignmentByRegistration.get(registrationId);
    assert(assigned !== undefined, `${registrationId} lacks a semantic assignment`);
    const schemaIds = exactStringArray(row.semanticValidationIds, `${schemaId}.semanticValidationIds`);
    assert(schemaIds.every((id) => !assigned.includes(id)), `${registrationId} schema and assignment semantic validators overlap`);
  }
  assert(referencedSemanticIds.size === semanticIds.size && [...semanticIds].every((id) => referencedSemanticIds.has(id)), "semantic validator registry contains an orphan or missing ID");

  const bootstrapFrame = schemaRowById(rows, "chaos.bootstrap-frame/v2");
  sameStrings(exactStringArray(bootstrapFrame.semanticValidationIds, "BootstrapFrame semantic validators"), ["artifact.bootstrap-frame.closed-schema-encoding-dispatch", "artifact.bootstrap-frame.decoded-length-equality", "artifact.bootstrap-frame.metadata-cap-971", "artifact.scalar.canonical-base64"], "BootstrapFrame semantic validators");
  const epochManifest = schemaRowById(rows, "chaos.bootstrap-epoch-manifest/v2");
  sameStrings(exactStringArray(epochManifest.semanticValidationIds, "BootstrapEpochManifest semantic validators"), ["artifact.digest.runner-ledger-file-identity", "artifact.digest.runner-ledger-head", "artifact.scalar.decimal-u64", "artifact.scalar.nonempty-text-bytes", "artifact.vector.domain-literals", "authority.epoch-manifest.complete-terminal-frame-vector", "authority.epoch-manifest.member-cap-vector-wrapper-wire-proof", "authority.epoch-manifest.ordered-entry-vector-preimage", "authority.epoch-manifest.predecessor-replay-connection-count", "authority.epoch-manifest.runtime-partition-three-frame-proof", "authority.pointer.unique-full-reference", "authority.runner-ledger.receipt-head-fsync-chain"], "BootstrapEpochManifest semantic validators");
  const durable = schemaRowById(rows, "chaos.runner-durable-record/v2");
  sameStrings(exactStringArray(durable.semanticValidationIds, "RunnerDurableRecord semantic validators"), ["artifact.canonical-bytes.decoded-length-sha256", "artifact.digest.chaos-runner-durable-record-v2", "artifact.digest.runner-ledger-file-identity", "artifact.digest.runner-ledger-head", "artifact.runner-durable.closed-record-dispatch", "artifact.scalar.canonical-base64", "artifact.scalar.decimal-u64", "authority.runner-durable.export-ledger-parent-ownership", "authority.runner-ledger.receipt-head-fsync-chain"], "RunnerDurableRecord semantic validators");
  const exportAudit = schemaRowById(rows, "chaos.runner-export-audit-recipe/v2");
  const exportAuditIds = exactStringArray(exportAudit.semanticValidationIds, "ExportAudit semantic validators");
  assert(!exportAuditIds.includes("authority.runner-durable.export-ledger-parent-ownership") && !exportAuditIds.includes("authority.runner-ledger.receipt-head-fsync-chain") && exportAuditIds.includes("authority.export-audit.transported-record-session-authorization"), "ExportAudit ownership leaked from its parent");
  sameStrings(assignmentByRegistration.get("manifest-member.selected-values") ?? [], ["artifact.cap.cap-member-selected-values", "artifact.dispatch.manifest-member.selected-values", "artifact.encoding.exact-source-yaml", "artifact.encoding.strict-yaml-json-data-v2", "artifact.registration-contract.manifest-member.selected-values", "artifact.source-policy.runner-exact-bytes", "deferred.selected-values.pending-chart"], "SelectedValues assignment");
  sameStrings(assignmentByRegistration.get("schema.oci-seccomp-profile") ?? [], ["artifact.encoding.canonical-json-v2", "artifact.registration-contract.schema.oci-seccomp-profile", "artifact.source-policy.embedded-canonical-bytes", "deferred.seccomp.pending-reviewed-policy"], "Seccomp assignment");
  for (const [registrationId, ids] of assignmentByRegistration) for (const id of ids) if (id.startsWith("deferred.")) assert((registrationId === "manifest-member.selected-values" && id === "deferred.selected-values.pending-chart") || (registrationId === "schema.oci-seccomp-profile" && id === "deferred.seccomp.pending-reviewed-policy"), `deferred semantic validator leaked to ${registrationId}`);
  const seccomp = schemaRowById(rows, "chaos.oci-seccomp-profile/v2");
  assert(canonicalJson(object(seccomp.draft07Schema, "seccomp Draft-07 schema")).includes("PendingReviewedSeccompPolicy") && !canonicalJson(object(seccomp.draft07Schema, "seccomp Draft-07 schema")).includes("SeccompPolicyValidated"), "seccomp schema promotes a deferred policy");

  for (const row of rows) verifyDraft07Schema(object(row.draft07Schema, `${String(row.schemaId)}.draft07Schema`), string(row.schemaId, "schema definition schemaId"));
  const ajv = new Ajv({ allErrors: true, strict: true });
  for (const row of rows) {
    try {
      ajv.compile(row.draft07Schema as AnySchema);
    } catch (error) {
      fail(`${String(row.schemaId)} does not compile as Draft-07: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  return verifyEncodedInnerRouteGraph(catalog, definitions, index, normativeSourceBytes);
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
    const rowField = appendixName === "catalog-registrations.v1.json" ? "registrations" : appendixName === "validation-errors.v1.json" ? "errorRows" : appendixName === "caps-counts.v1.json" || appendixName === "existing-v1-bindings.v1.json" || appendixName === "schema-definitions.v1.json" ? "rows" : null;
    if (rowField !== null) assert(array(parsed[rowField], `${relativePath}.${rowField}`).length === expectedCount, `${relativePath} supplied row count mismatch`);
    if (appendixName === "parity-abi.v1.json") assert(parsed.primaryRowCount === expectedCount, `${relativePath} supplied primaryRowCount mismatch`);
  }
}

export async function verifyImmutableInputs(aliases: CommitAliases = commitAliases): Promise<NormativeInputs> {
  const indexPath = "docs/chaos-aimock-bootstrap-v2-normative/normative-index.v1.json";
  const indexData = await readJson(indexPath);
  assert(sha256(indexData.bytes) === NORMATIVE_INDEX_SHA256, "normative-index raw SHA-256 mismatch");
  verifyIndexShape(indexData.value);

  const cargo = await readFile(join(ROOT, "Cargo.lock"));
  const bun = await readFile(join(ROOT, "bun.lock"));
  assert(sha256(cargo) === CARGO_LOCK_SHA256, "Cargo.lock SHA-256 mismatch");
  assert(sha256(bun) === BUN_LOCK_SHA256, "bun.lock SHA-256 mismatch");

  const appendixBytes = new Map<string, Uint8Array>();
  for (const relativePath of APPENDIX_PATHS) appendixBytes.set(relativePath, await readFile(join(ROOT, relativePath)));
  verifySuppliedAppendixRawHashes(appendixBytes);

  const values = new Map<string, JsonObject>([[indexPath, indexData.value]]);
  for (const relativePath of APPENDIX_PATHS) {
    const data = await readJson(relativePath);
    const rawHash = sha256(data.bytes);
    assert(rawHash === EXPECTED_APPENDIX_RAW_HASHES[relativePath], `${relativePath} raw SHA-256 mismatch`);
    const appendixName = relativePath.split("/").at(-1) as string;
    const indexRow = array(indexData.value.appendices, "normative index appendices").map((row) => object(row, "index appendix")).find((row) => row.path === relativePath);
    assert(indexRow !== undefined, `${relativePath} is absent from normative index`);
    assert(indexRow.rawFileSha256 === rawHash && indexRow.rfc8785SemanticSha256 === sha256(new TextEncoder().encode(canonicalJson(data.value))), `${relativePath} semantic hash mismatch`);
    assert(indexRow.rowCount === EXPECTED_ROW_COUNTS[appendixName], `${relativePath} row count mismatch in index`);
    values.set(relativePath, data.value);
  }

  const catalog = values.get(APPENDIX_PATHS[1]);
  const parity = values.get(APPENDIX_PATHS[3]);
  const schemaDefinitions = values.get(APPENDIX_PATHS[4]);
  const validation = values.get(APPENDIX_PATHS[5]);
  const bindings = values.get(APPENDIX_PATHS[2]);
  const caps = values.get(APPENDIX_PATHS[0]);
  assert(catalog !== undefined && parity !== undefined && schemaDefinitions !== undefined && validation !== undefined && bindings !== undefined && caps !== undefined, "appendix set is incomplete");
  verifyParityShape(parity);
  verifyCatalogShape(catalog);
  verifyValidationShape(validation, parity);
  verifyCapsShape(caps);

  const bindingRows = array(bindings.rows, "existing binding rows");
  assert(bindingRows.length === 18, "existing binding count mismatch");
  const campaignBase = resolveCommit(CAMPAIGN_BASE, aliases);
  for (const [index, value] of bindingRows.entries()) {
    const row = object(value, `existing binding ${index}`);
    exactKeys(row, ["bindingId", "schemaId", "repositoryPath", "rawFileSha256", "classification", "allowedV2FrameKinds", "encoding", "capId", "encodedInnerRoutes", "designCitation"], "existing binding row");
    const path = string(row.repositoryPath, "existing binding repositoryPath");
    const bytes = await readFile(join(ROOT, path));
    assert(sha256(bytes) === row.rawFileSha256, `existing binding hash mismatch: ${path}`);
    const baseline = await gitShow(path, campaignBase);
    assert(sha256(baseline) === row.rawFileSha256, `existing v1 binding at ${campaignBase.label} does not match its pinned SHA-256: ${path}`);
    assert(bytesEqual(bytes, baseline), `existing v1 binding changed: ${path}`);
  }

  const normativeSourceBytes = new Map<string, Uint8Array>();
  for (const pin of NORMATIVE_SOURCE_PINS) {
    const bytes = await readFile(join(ROOT, pin.path));
    assert(sha256(bytes) === pin.rawFileSha256, `current normative source raw SHA-256 mismatch: ${pin.path}`);
    normativeSourceBytes.set(pin.path, bytes);
  }
  const graphProof = verifySchemaDefinitionsShape(schemaDefinitions, catalog, indexData.value, values, normativeSourceBytes);

  const selected = array(catalog.registrations, "catalog registrations").map((value) => object(value, "catalog registration")).find((value) => value.registrationId === "manifest-member.selected-values");
  assert(selected !== undefined && selected.adjudicationStatus === "final" && selected.validationMode === "DeferredSelectedValuesChartValidation", "selected-values registration closure mismatch");
  return { index: indexData.value, catalog, parity, validation, bindings, caps, schemaDefinitions, documents: values, normativeSourceBytes, graphProof };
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
  assert(proofIds.size === 108 && proofIds.has("formula.aggregate-boundary") && proofIds.has("formula.metadata-boundary") && proofIds.has("formula.frame-migration-boundary"), "required boundary vectors are missing");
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

export { canonicalJson, canonicalizeSource, generateCorpus, serialize, verifyBoundaryProofArithmetic, verifyCorpusShape };

async function main(): Promise<void> {
  if (process.argv.length !== 2) fail(`CLI_ARGUMENT_FORBIDDEN: verifier accepts no arguments; received ${process.argv.slice(2).join(" ")}`);
  const inputs = await verifyImmutableInputs();
  const generated = generateCorpus(inputs);
  verifyCorpusShape(generated as unknown as JsonObject);
  verifyBoundaryProofArithmetic(generated as unknown as JsonObject, inputs.caps);
  const generatedBytes = serialize(generated as unknown as JsonValue);
  const storedBytes = await readFile(CORPUS_PATH);
  compareBytes(storedBytes, generatedBytes, "stored corpus");
  const stored = strictJson(storedBytes);
  const storedCorpus = object(stored, "stored corpus");
  verifyCorpusShape(storedCorpus);
  verifyBoundaryProofArithmetic(storedCorpus, inputs.caps);
  const second = serialize(generateCorpus(inputs) as unknown as JsonValue);
  const third = serialize(generateCorpus(inputs) as unknown as JsonValue);
  compareBytes(generatedBytes, second, "second corpus generation");
  compareBytes(generatedBytes, third, "third corpus generation");
  process.stdout.write(`F0 normative inputs and canonicalization corpus verified: ${generated.caseCount} cases, ${generated.blobs.length} blobs; quotient ${inputs.graphProof.splitRegistrationCount} split registrations, ${inputs.graphProof.rawGraphRelevantArmCount} relevant arms, ${inputs.graphProof.behavioralClassCount} classes, ${inputs.graphProof.stateCount} states, ${inputs.graphProof.edgeCount} edges (${inputs.graphProof.dispatchEdgeCount} dispatch, ${inputs.graphProof.innerEdgeCount} inner), ${inputs.graphProof.innerAlternativeCount} alternatives\n`);
}

if (import.meta.main) await main();
