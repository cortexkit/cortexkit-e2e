import { createHash } from "node:crypto";
import { copyFile, link, mkdir, mkdtemp, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";

import { describe, expect, test } from "bun:test";
import Ajv, { type AnySchema, type ErrorObject, type ValidateFunction } from "ajv";

import {
  CHAOS_AIMOCK_BOOTSTRAP_V2_CATALOG_BYTE_LENGTH,
  CHAOS_AIMOCK_BOOTSTRAP_V2_CATALOG_JSON,
  CHAOS_AIMOCK_BOOTSTRAP_V2_CATALOG_SHA256,
  CHAOS_AIMOCK_BOOTSTRAP_V2_DISPATCH,
  CHAOS_AIMOCK_BOOTSTRAP_V2_GENERATED_SCHEMAS,
  CHAOS_AIMOCK_BOOTSTRAP_V2_REGISTRATIONS,
} from "../../src/chaos/aimock-bootstrap-v2-schema-registry.generated.js";
import {
  BOOTSTRAP_V2_FIXTURE_ROOT,
  BOOTSTRAP_V2_MANIFEST_PATH,
  BOOTSTRAP_V2_NATIVE_CATALOG_PATH,
  BOOTSTRAP_V2_RUST_REGISTRY_PATH,
  BOOTSTRAP_V2_SCHEMA_ROOT,
  BOOTSTRAP_V2_TS_REGISTRY_PATH,
  type BootstrapV2ApprovedDocuments,
  type JsonObject,
  type JsonValue,
  asJsonObject,
  buildBootstrapV2CatalogModel,
  canonicalJson,
  collectReachableSchemaNodes,
  isJsonObject,
  sha256Hex,
  synthesizeDraft07Instance,
  validateClosedDraft07Schema,
} from "../../scripts/aimock-bootstrap-v2-schema-catalog.js";

const ROOT = resolve(import.meta.dir, "../..");
const GENERATOR = resolve(ROOT, "scripts/generate-chaos-aimock-bootstrap-v2-schemas.ts");
const DOCUMENT_PATHS = {
  normativeIndex: "docs/chaos-aimock-bootstrap-v2-normative/normative-index.v1.json",
  catalogRegistrations: "docs/chaos-aimock-bootstrap-v2-normative/catalog-registrations.v1.json",
  schemaDefinitions: "docs/chaos-aimock-bootstrap-v2-normative/schema-definitions.v1.json",
  validationErrors: "docs/chaos-aimock-bootstrap-v2-normative/validation-errors.v1.json",
  capsCounts: "docs/chaos-aimock-bootstrap-v2-normative/caps-counts.v1.json",
  existingV1Bindings: "docs/chaos-aimock-bootstrap-v2-normative/existing-v1-bindings.v1.json",
  parityAbi: "docs/chaos-aimock-bootstrap-v2-normative/parity-abi.v1.json",
} as const;

const EXPECTED_STATIC_INPUT_PATHS = [
  "Cargo.lock",
  "bun.lock",
  "package.json",
  "docs/chaos-aimock-bootstrap-v2-implementation-authorization.md",
  "fixtures/chaos-wire/bootstrap-v2-canonicalization/corpus.v1.json",
  "scripts/verify-chaos-aimock-bootstrap-v2-normative-inputs.ts",
  "scripts/aimock-bootstrap-v2-schema-catalog.ts",
  "scripts/generate-chaos-aimock-bootstrap-v2-schemas.ts",
] as const;

interface CorpusRow {
  readonly schemaId: string;
  readonly schemaPath: string;
  readonly schemaSha256: string;
  readonly samplePath: string;
  readonly sampleSha256: string;
}

interface MutationCounts {
  requiredOmissions: number;
  unexpectedProperties: number;
  wrongTypes: number;
  illegalNulls: number;
  lowerBoundaries: number;
  upperBoundaries: number;
  enums: number;
  constants: number;
  patterns: number;
  uniqueItems: number;
  oneOfNoArm: number;
  oneOfAmbiguity: number;
  localReferences: number;
  reachableNodes: number;
}

// The structural walk finds 63 nested Head, Receipt, and PreMarkerAuthorityPointer pins plus the
// top-level Receipt and Pointer pins. Position is excluded because its exact six-field value is
// joined to the frozen active-marker v1 schema. Each of these 65 sites adds one string/const schema
// node, so compared with the same mutation run before ledgerFile pins were added,
// requiredOmissions, wrongTypes, illegalNulls, constants, and reachableNodes each increase by 65;
// every other category is unchanged. The nested sidecar session-checkpoint arm then adds 15
// required fields, two closed objects, three typed fields, 17 null rejections, five constants,
// one closed oneOf partition, ten local references, and 19 reachable nodes. Its dedicated exact
// 64-byte countersignature scalar adds one wrong-type/null/lower/upper/pattern/reachable vector.
// Those independently observed deltas are pinned here so removing the session checkpoint or allowing
// properties outside its closed Sidecar schema cannot silently reduce negative-test coverage.
// Independently, the two closed post-append frame schemas add 16 required fields, two closed objects,
// two typed fields, 18 null rejections, ten constants, six local references, and 18 reachable nodes.
// The roster genesis and rotation recipes each gain a closed Controller control root and a closed
// Controller possession signature: per recipe 13 required fields (two recipe fields, five root
// fields, six signature fields), two closed objects, three typed fields, 15 null rejections, one
// algorithm enum, three constants, nine local references, and 15 reachable nodes.
const EXPECTED_MUTATION_COUNTS: Readonly<MutationCounts> = {
  requiredOmissions: 10_246,
  unexpectedProperties: 1_704,
  wrongTypes: 3_102,
  illegalNulls: 12_653,
  lowerBoundaries: 615,
  upperBoundaries: 717,
  enums: 416,
  constants: 3_138,
  patterns: 440,
  uniqueItems: 120,
  oneOfNoArm: 34,
  oneOfAmbiguity: 34,
  localReferences: 6_541,
  reachableNodes: 12_756,
};

function verifyExactMutationCounts(counts: MutationCounts): void {
  if (canonicalJson(counts as unknown as JsonValue) !== canonicalJson(EXPECTED_MUTATION_COUNTS as unknown as JsonValue)) {
    throw new Error(`structural mutation coverage map mismatch: ${JSON.stringify(counts)}`);
  }
}

function array(value: unknown, path: string): JsonValue[] {
  expect(Array.isArray(value), `${path} must be an array`).toBe(true);
  return value as JsonValue[];
}

function string(value: unknown, path: string): string {
  expect(typeof value, `${path} must be a string`).toBe("string");
  return value as string;
}

function clone<T>(value: T): T {
  return structuredClone(value);
}

async function readBytes(path: string): Promise<Uint8Array> {
  return new Uint8Array(await Bun.file(resolve(ROOT, path)).arrayBuffer());
}

async function readBytesFrom(root: string, path: string): Promise<Uint8Array> {
  return new Uint8Array(await Bun.file(resolve(root, path)).arrayBuffer());
}

async function readJson(path: string): Promise<JsonObject> {
  return asJsonObject(await Bun.file(resolve(ROOT, path)).json(), path);
}

async function loadDocuments(): Promise<BootstrapV2ApprovedDocuments> {
  const entries = await Promise.all(
    (Object.entries(DOCUMENT_PATHS) as [keyof typeof DOCUMENT_PATHS, string][]).map(async ([name, path]) => [name, await readJson(path)] as const),
  );
  return Object.fromEntries(entries) as unknown as BootstrapV2ApprovedDocuments;
}

function expectedGeneratorInputPaths(documents: BootstrapV2ApprovedDocuments): string[] {
  const sourcePaths = array(documents.normativeIndex.normativeSources, "normative sources").map((row) =>
    string(asJsonObject(row, "normative source").path, "normative source path"),
  );
  const bindingPaths = array(documents.existingV1Bindings.rows, "existing bindings").map((row) =>
    string(asJsonObject(row, "existing binding").repositoryPath, "existing binding path"),
  );
  return [...new Set([...Object.values(DOCUMENT_PATHS), ...EXPECTED_STATIC_INPUT_PATHS, ...sourcePaths, ...bindingPaths])].sort();
}

function verifyExactGeneratorInputPaths(actual: readonly string[], expected: readonly string[]): void {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) throw new Error(`generator input path inventory mismatch: ${JSON.stringify(actual)}`);
}

async function copyRelativeFiles(paths: readonly string[], destinationRoot: string): Promise<void> {
  for (const path of paths) {
    const destination = resolve(destinationRoot, path);
    await mkdir(dirname(destination), { recursive: true });
    await copyFile(resolve(ROOT, path), destination);
  }
}

async function runCopiedGenerator(destinationRoot: string, ...args: string[]): Promise<{ readonly status: number; readonly stderr: string }> {
  const child = Bun.spawn([process.execPath, resolve(destinationRoot, "scripts/generate-chaos-aimock-bootstrap-v2-schemas.ts"), ...args], {
    env: process.env,
    cwd: destinationRoot,
    stdout: "pipe",
    stderr: "pipe",
  });
  const [status, stderr] = await Promise.all([child.exited, new Response(child.stderr).text()]);
  return { status, stderr };
}

function schemaRows(documents: BootstrapV2ApprovedDocuments): JsonObject[] {
  return array(documents.schemaDefinitions.rows, "schemaDefinitions.rows").map((row, index) => asJsonObject(row, `schema row ${index}`));
}

/**
 * The set of directories that can hold a generator temporary file, derived independently
 * from the committed manifest rather than from the generator's internal output map.
 * atomicWriteRelative creates its temporary in dirname(path) for every output it
 * publishes, so the dirname of each manifest generatedFiles row is a temporary-bearing
 * directory. The manifest lists every generated output except itself (it cannot record
 * its own hash before it exists), so the manifest's own directory is added explicitly.
 * Tests seed orphans from this set and assert the generator scans precisely these
 * directories, so a generator that scans fewer directories than it writes into fails the
 * set-equality assertion instead of leaving crash-residue temporaries unscanned.
 */
async function expectedTemporaryBearingDirectories(): Promise<Set<string>> {
  const manifest = await readJson(BOOTSTRAP_V2_MANIFEST_PATH);
  const directories = new Set<string>();
  for (const row of array(manifest.generatedFiles, "manifest.generatedFiles")) {
    directories.add(dirname(string(asJsonObject(row, "generatedFiles row").path, "generatedFiles row path")));
  }
  directories.add(dirname(BOOTSTRAP_V2_MANIFEST_PATH));
  return directories;
}

async function actualSchemaBytes(documents: BootstrapV2ApprovedDocuments): Promise<Map<string, Uint8Array>> {
  const result = new Map<string, Uint8Array>();
  for (const row of schemaRows(documents)) {
    const path = `${BOOTSTRAP_V2_SCHEMA_ROOT}/${string(row.generatedFilename, "generatedFilename")}`;
    result.set(path, await readBytes(path));
  }
  return result;
}

function canonicalEqual(left: JsonValue, right: JsonValue): boolean {
  return canonicalJson(left) === canonicalJson(right);
}

async function listFiles(root: string): Promise<string[]> {
  const result: string[] = [];
  const walk = async (relativeDirectory: string): Promise<void> => {
    for (const entry of await readdir(resolve(ROOT, relativeDirectory), { withFileTypes: true })) {
      const path = `${relativeDirectory}/${entry.name}`;
      if (entry.isDirectory()) await walk(path);
      else if (entry.isFile()) result.push(path);
      else throw new Error(`non-file generated entry: ${path}`);
    }
  };
  await walk(root);
  return result.sort();
}

function errorHas(validate: ValidateFunction, keyword: string, predicate?: (error: ErrorObject) => boolean): boolean {
  return (validate.errors ?? []).some((error) => error.keyword === keyword && (predicate === undefined || predicate(error)));
}

function expectInvalid(
  validate: ValidateFunction,
  value: unknown,
  keyword: string,
  label: string,
  predicate?: (error: ErrorObject) => boolean,
): void {
  expect(validate(value), `${label} unexpectedly validated`).toBe(false);
  expect(errorHas(validate, keyword, predicate), `${label} did not fail for ${keyword}: ${JSON.stringify(validate.errors)}`).toBe(true);
}

function differentValue(value: JsonValue): JsonValue {
  if (value === null) return "__drift__";
  if (typeof value === "string") return `${value}__drift__`;
  if (typeof value === "number") return value + 1;
  if (typeof value === "boolean") return !value;
  if (Array.isArray(value)) return [...value, "__drift__"];
  return { ...value, __drift__: true };
}

function invalidPatternValue(node: JsonObject): string {
  const minimum = typeof node.minLength === "number" ? node.minLength : 0;
  const maximum = typeof node.maxLength === "number" ? node.maxLength : Math.max(minimum, 32);
  const length = Math.max(minimum, 1);
  expect(length).toBeLessThanOrEqual(maximum);
  const pattern = new RegExp(string(node.pattern, "pattern"), "u");
  for (const character of ["!", " ", "X", "\u0000", "~"]) {
    const candidate = character.repeat(length);
    if (!pattern.test(candidate)) return candidate;
  }
  throw new Error(`could not construct a pattern drift for ${String(node.pattern)}`);
}

function wrapperForNode(root: JsonObject, node: JsonObject, id: string): JsonObject {
  const wrapper = clone(node);
  delete wrapper.$id;
  delete wrapper.$schema;
  delete wrapper.definitions;
  return {
    $schema: "http://json-schema.org/draft-07/schema#",
    $id: id,
    definitions: clone(root.definitions!),
    ...wrapper,
  };
}

function runExhaustiveStructuralNegatives(
  rows: readonly JsonObject[],
  skippedBranch?: { readonly schemaId: string; readonly pointerPrefix: string },
): MutationCounts {
  const counts: MutationCounts = {
    requiredOmissions: 0,
    unexpectedProperties: 0,
    wrongTypes: 0,
    illegalNulls: 0,
    lowerBoundaries: 0,
    upperBoundaries: 0,
    enums: 0,
    constants: 0,
    patterns: 0,
    uniqueItems: 0,
    oneOfNoArm: 0,
    oneOfAmbiguity: 0,
    localReferences: 0,
    reachableNodes: 0,
  };
  const ajv = new Ajv({ allErrors: true, strict: true });
  for (const row of rows) ajv.addSchema(row.draft07Schema as AnySchema);

  let ambiguityOrdinal = 0;
  for (const row of rows) {
    const schemaId = string(row.schemaId, "schemaId");
    const root = asJsonObject(row.draft07Schema, `${schemaId}.draft07Schema`);
    const reachable = collectReachableSchemaNodes(root).filter(
      ({ pointer }) =>
        skippedBranch === undefined ||
        schemaId !== skippedBranch.schemaId ||
        (pointer !== skippedBranch.pointerPrefix && !pointer.startsWith(`${skippedBranch.pointerPrefix}/`)),
    );
    counts.reachableNodes += reachable.length;
    let sawLocalReference = false;
    let sawObject = false;

    for (const { pointer, node: nodeValue } of reachable) {
      expect(nodeValue === false || isJsonObject(nodeValue), `${schemaId}#${pointer} must be a non-AnyValue schema`).toBe(true);
      if (nodeValue === false) continue;
      const node = asJsonObject(nodeValue, `${schemaId}#${pointer}`);
      const validate = ajv.getSchema(`${schemaId}#${pointer}`);
      expect(validate, `Ajv did not expose ${schemaId}#${pointer}`).toBeDefined();
      const validator = validate!;
      const positive = synthesizeDraft07Instance(root, node);
      expect(validator(positive), `${schemaId}#${pointer} generic positive failed: ${JSON.stringify(validator.errors)}`).toBe(true);

      if (node.$ref !== undefined) {
        const reference = string(node.$ref, `${schemaId}#${pointer}.$ref`);
        expect(reference).toMatch(/^#\/definitions\/[A-Za-z0-9_]+$/);
        expect(asJsonObject(root.definitions, `${schemaId}.definitions`)[reference.slice("#/definitions/".length)]).toBeDefined();
        counts.localReferences += 1;
        sawLocalReference = true;
      }

      if (node.type === "object") {
        sawObject = true;
        const objectValue = asJsonObject(positive, `${schemaId}#${pointer} positive object`);
        for (const requiredName of array(node.required, `${schemaId}#${pointer}.required`).map((value) => string(value, "required field"))) {
          const candidate = clone(objectValue);
          delete candidate[requiredName];
          expectInvalid(
            validator,
            candidate,
            "required",
            `${schemaId}#${pointer} omission ${requiredName}`,
            (error) => (error.params as { missingProperty?: string }).missingProperty === requiredName,
          );
          counts.requiredOmissions += 1;
        }
        const extra = { ...clone(objectValue), __unexpected_property__: null };
        expectInvalid(
          validator,
          extra,
          "additionalProperties",
          `${schemaId}#${pointer} unexpected property`,
          (error) => (error.params as { additionalProperty?: string }).additionalProperty === "__unexpected_property__",
        );
        counts.unexpectedProperties += 1;
      }

      if (typeof node.type === "string") {
        const wrongType: JsonValue = node.type === "object" || node.type === "array" || node.type === "integer" ? "__wrong_type__" : {};
        expectInvalid(validator, wrongType, "type", `${schemaId}#${pointer} wrong type for ${node.type}`);
        counts.wrongTypes += 1;
      }

      if (validator(null) === false && node.type !== "null") {
        const reasonKeywords = new Set((validator.errors ?? []).map((error) => error.keyword));
        expect(
          [...reasonKeywords].some((keyword) => ["type", "const", "enum", "oneOf"].includes(keyword)),
          `${schemaId}#${pointer} illegal null lacked a closed reason: ${JSON.stringify(validator.errors)}`,
        ).toBe(true);
        counts.illegalNulls += 1;
      }

      if (node.const !== undefined) {
        expectInvalid(validator, differentValue(node.const), "const", `${schemaId}#${pointer} const drift`);
        counts.constants += 1;
      }
      if (node.enum !== undefined) {
        const enumValues = array(node.enum, `${schemaId}#${pointer}.enum`);
        let drift: JsonValue = "__enum_drift__";
        while (enumValues.some((value) => canonicalEqual(value, drift))) drift = `${String(drift)}_`;
        expectInvalid(validator, drift, "enum", `${schemaId}#${pointer} enum drift`);
        counts.enums += 1;
      }
      if (node.pattern !== undefined) {
        expectInvalid(validator, invalidPatternValue(node), "pattern", `${schemaId}#${pointer} pattern drift`);
        counts.patterns += 1;
      }

      if (node.type === "string" && typeof node.minLength === "number" && node.minLength > 0) {
        expectInvalid(validator, "x".repeat(node.minLength - 1), "minLength", `${schemaId}#${pointer} minLength lower boundary`);
        counts.lowerBoundaries += 1;
      }
      if (node.type === "string" && typeof node.maxLength === "number") {
        expectInvalid(validator, "x".repeat(node.maxLength + 1), "maxLength", `${schemaId}#${pointer} maxLength upper boundary`);
        counts.upperBoundaries += 1;
      }
      if (node.type === "integer" && typeof node.minimum === "number") {
        expectInvalid(validator, node.minimum - 1, "minimum", `${schemaId}#${pointer} minimum lower boundary`);
        counts.lowerBoundaries += 1;
      }
      if (node.type === "integer" && typeof node.maximum === "number") {
        expectInvalid(validator, node.maximum + 1, "maximum", `${schemaId}#${pointer} maximum upper boundary`);
        counts.upperBoundaries += 1;
      }
      if (node.type === "array" && typeof node.minItems === "number" && node.minItems > 0) {
        expectInvalid(validator, [], "minItems", `${schemaId}#${pointer} minItems lower boundary`);
        counts.lowerBoundaries += 1;
      }
      if (node.type === "array" && typeof node.maxItems === "number") {
        const candidate = Array.from({ length: node.maxItems + 1 }, () => null);
        expectInvalid(validator, candidate, "maxItems", `${schemaId}#${pointer} maxItems upper boundary`);
        counts.upperBoundaries += 1;
      }
      if (node.type === "array" && node.uniqueItems === true && typeof node.maxItems === "number" && node.maxItems >= 2) {
        const itemSchema = Array.isArray(node.items) ? node.items[0] : node.items;
        expect(itemSchema, `${schemaId}#${pointer} unique array must have items`).toBeDefined();
        const item = synthesizeDraft07Instance(root, itemSchema!);
        expectInvalid(validator, [item, clone(item)], "uniqueItems", `${schemaId}#${pointer} duplicate array item`);
        counts.uniqueItems += 1;
      }

      if (node.oneOf !== undefined) {
        const noArmCandidates: JsonValue[] = [null, "__no_arm__", {}, [], 0, true];
        const noArm = noArmCandidates.find((candidate) => validator(candidate) === false && errorHas(validator, "oneOf"));
        expect(noArm, `${schemaId}#${pointer} has no generic oneOf no-arm witness`).not.toBeUndefined();
        expectInvalid(validator, noArm!, "oneOf", `${schemaId}#${pointer} oneOf no-arm`);
        counts.oneOfNoArm += 1;
        const arms = array(node.oneOf, `${schemaId}#${pointer}.oneOf`);
        const ambiguous = wrapperForNode(root, { ...clone(node), oneOf: [...clone(arms), clone(arms[0]!)] }, `urn:bootstrap-v2-ambiguity:${ambiguityOrdinal}`);
        ambiguityOrdinal += 1;
        const ambiguousValidator = ajv.compile(ambiguous as AnySchema);
        const armValue = synthesizeDraft07Instance(root, arms[0]!);
        expectInvalid(ambiguousValidator, armValue, "oneOf", `${schemaId}#${pointer} duplicate-arm ambiguity`);
        counts.oneOfAmbiguity += 1;
      }
    }

    expect(sawObject, `${schemaId} must reach at least one closed object`).toBe(true);
    if (sawLocalReference) {
      const missingRefSchema: JsonObject = {
        $schema: "http://json-schema.org/draft-07/schema#",
        $id: `urn:bootstrap-v2-missing-ref:${schemaId.replaceAll("/", ":")}`,
        definitions: clone(root.definitions!),
        $ref: "#/definitions/__missing_target__",
      };
      expect(() => ajv.compile(missingRefSchema as AnySchema), `${schemaId} missing local ref target compiled`).toThrow(/can't resolve reference|can't be resolved/);
    }
  }
  return counts;
}

function setRows(document: JsonObject, key: string, mode: "delete" | "insert", identityField: string): void {
  const rows = array(document[key], `${key} rows`);
  if (mode === "delete") rows.pop();
  else {
    const extra = clone(asJsonObject(rows.at(-1), `${key} last row`));
    extra[identityField] = `${String(extra[identityField])}.unexpected`;
    rows.push(extra);
  }
  document.primaryRowCount = rows.length;
}

function expectInventoryMutation(
  base: BootstrapV2ApprovedDocuments,
  schemaBytes: ReadonlyMap<string, Uint8Array>,
  inputBytes: ReadonlyMap<string, Uint8Array>,
  mutate: (documents: BootstrapV2ApprovedDocuments, outputs: Map<string, Uint8Array>) => void,
  reason: RegExp,
): void {
  const documents = clone(base);
  const outputs = new Map(schemaBytes);
  mutate(documents, outputs);
  expect(() => buildBootstrapV2CatalogModel(documents, outputs, inputBytes)).toThrow(reason);
}

interface ParsedRustSchemaTuple {
  readonly registrationId: string;
  readonly schemaId: string;
  readonly path: string;
  readonly sha256: string;
  readonly directSemanticValidatorIds: readonly string[];
}

interface ParsedRustRegistrationTuple {
  readonly registrationId: string;
  readonly classification: string;
  readonly schemaId: string | null;
  readonly generatedPath: string | null;
  readonly validationMode: string;
  readonly directSemanticValidatorIds: readonly string[];
}

interface ParsedRustDispatchTuple {
  readonly dispatchKey: string;
  readonly registrationId: string;
}

const RUST_JSON_STRING = String.raw`"(?:[^"\\]|\\.)*"`;

function rustConstantBody(source: string, declaration: string): string[] {
  const marker = `${declaration} = &[\n`;
  const start = source.indexOf(marker);
  if (start < 0 || source.indexOf(marker, start + marker.length) >= 0) throw new Error(`Rust constant declaration is missing or duplicated: ${declaration}`);
  const bodyStart = start + marker.length;
  const bodyEnd = source.indexOf("\n];", bodyStart);
  if (bodyEnd < 0) throw new Error(`Rust constant body is unterminated: ${declaration}`);
  return source.slice(bodyStart, bodyEnd).split("\n").filter((line) => line.length > 0);
}

function parseRustString(token: string): string {
  const value = JSON.parse(token) as unknown;
  if (typeof value !== "string") throw new Error(`Rust string token is not a JSON string: ${token}`);
  return value;
}

function parseRustOption(token: string): string | null {
  if (token === "None") return null;
  if (!token.startsWith("Some(") || !token.endsWith(")")) throw new Error(`Rust option token is invalid: ${token}`);
  return parseRustString(token.slice(5, -1));
}

function parseRustStringSlice(content: string): string[] {
  const parsed = JSON.parse(`[${content}]`) as unknown;
  if (!Array.isArray(parsed) || parsed.some((value) => typeof value !== "string")) throw new Error("Rust direct semantic ID slice is not a closed string list");
  return parsed as string[];
}

function verifyRustRegistryParity(source: string): void {
  const schemaPattern = new RegExp(
    `^    BootstrapV2GeneratedSchemaIndexRow \\{ registration_id: (${RUST_JSON_STRING}), schema_id: (${RUST_JSON_STRING}), path: (${RUST_JSON_STRING}), sha256: (${RUST_JSON_STRING}), direct_semantic_validator_ids: &\\[(.*)\\] \\},$`,
  );
  const registrationPattern = new RegExp(
    `^    BootstrapV2RegistrationIndexRow \\{ registration_id: (${RUST_JSON_STRING}), classification: (${RUST_JSON_STRING}), schema_id: (None|Some\\(${RUST_JSON_STRING}\\)), generated_path: (None|Some\\(${RUST_JSON_STRING}\\)), validation_mode: (${RUST_JSON_STRING}), direct_semantic_validator_ids: &\\[(.*)\\] \\},$`,
  );
  const dispatchPattern = new RegExp(`^    \\((${RUST_JSON_STRING}), (${RUST_JSON_STRING})\\),$`);

  const schemas: ParsedRustSchemaTuple[] = rustConstantBody(
    source,
    "pub const CHAOS_AIMOCK_BOOTSTRAP_V2_GENERATED_SCHEMAS: &[BootstrapV2GeneratedSchemaIndexRow]",
  ).map((line, index) => {
    const match = schemaPattern.exec(line);
    if (match === null) throw new Error(`Rust generated-schema constant has unknown or unparsed residue at row ${index}`);
    return {
      registrationId: parseRustString(match[1]!),
      schemaId: parseRustString(match[2]!),
      path: parseRustString(match[3]!),
      sha256: parseRustString(match[4]!),
      directSemanticValidatorIds: parseRustStringSlice(match[5]!),
    };
  });
  const registrations: ParsedRustRegistrationTuple[] = rustConstantBody(
    source,
    "pub const CHAOS_AIMOCK_BOOTSTRAP_V2_REGISTRATIONS: &[BootstrapV2RegistrationIndexRow]",
  ).map((line, index) => {
    const match = registrationPattern.exec(line);
    if (match === null) throw new Error(`Rust registration constant has unknown or unparsed residue at row ${index}`);
    return {
      registrationId: parseRustString(match[1]!),
      classification: parseRustString(match[2]!),
      schemaId: parseRustOption(match[3]!),
      generatedPath: parseRustOption(match[4]!),
      validationMode: parseRustString(match[5]!),
      directSemanticValidatorIds: parseRustStringSlice(match[6]!),
    };
  });
  const dispatch: ParsedRustDispatchTuple[] = rustConstantBody(
    source,
    "pub const CHAOS_AIMOCK_BOOTSTRAP_V2_DISPATCH: &[(&str, &str)]",
  ).map((line, index) => {
    const match = dispatchPattern.exec(line);
    if (match === null) throw new Error(`Rust dispatch constant has unknown or unparsed residue at row ${index}`);
    return { dispatchKey: parseRustString(match[1]!), registrationId: parseRustString(match[2]!) };
  });

  if (!canonicalEqual(schemas as unknown as JsonValue, CHAOS_AIMOCK_BOOTSTRAP_V2_GENERATED_SCHEMAS as unknown as JsonValue)) {
    throw new Error("Rust generated-schema tuple mismatch");
  }
  if (!canonicalEqual(registrations as unknown as JsonValue, CHAOS_AIMOCK_BOOTSTRAP_V2_REGISTRATIONS as unknown as JsonValue)) {
    throw new Error("Rust registration tuple mismatch");
  }
  if (!canonicalEqual(dispatch as unknown as JsonValue, CHAOS_AIMOCK_BOOTSTRAP_V2_DISPATCH as unknown as JsonValue)) {
    throw new Error("Rust dispatch tuple mismatch");
  }
}

describe("Bootstrap-v2 exact generated schemas", () => {
  test(
    "all 78 output ASTs and positive fixtures independently compile and validate with pinned Ajv Draft-07",
    async () => {
      const documents = await loadDocuments();
      const rows = schemaRows(documents);
      const corpus = await readJson(`${BOOTSTRAP_V2_FIXTURE_ROOT}/corpus.v1.json`);
      const corpusRows = array(corpus.rows, "corpus.rows").map((row, index) => asJsonObject(row, `corpus row ${index}`) as unknown as CorpusRow);
      expect(Object.keys(corpus)).toEqual(["schemaVersion", "validationScope", "semanticAuthority", "positiveSampleCount", "rows"]);
      expect(corpus.schemaVersion).toBe("chaos.bootstrap-v2-generated-schema-corpus/v1");
      expect(corpus.validationScope).toBe("draft07-structural-only");
      expect(corpus.semanticAuthority).toBe(false);
      expect(rows).toHaveLength(78);
      expect(corpus.positiveSampleCount).toBe(78);
      expect(corpusRows).toHaveLength(78);
      expect(new Set(corpusRows.map((row) => row.schemaId)).size).toBe(78);
      expect(new Set(corpusRows.map((row) => row.schemaPath)).size).toBe(78);
      expect(new Set(corpusRows.map((row) => row.samplePath)).size).toBe(78);

      const corpusBySchema = new Map(corpusRows.map((row) => [row.schemaId, row]));
      const ajv = new Ajv({ allErrors: true, strict: true });
      for (const row of rows) {
        const schemaId = string(row.schemaId, "schemaId");
        const path = `${BOOTSTRAP_V2_SCHEMA_ROOT}/${string(row.generatedFilename, "generatedFilename")}`;
        const bytes = await readBytes(path);
        const output = asJsonObject(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)), path);
        expect(canonicalEqual(output, row.draft07Schema!), `${schemaId} output AST drift`).toBe(true);
        expect(output.$id).toBe(schemaId);
        const validate = ajv.compile(output as AnySchema);
        const fixture = corpusBySchema.get(schemaId);
        expect(fixture, `${schemaId} fixture row missing`).toBeDefined();
        expect(fixture!.schemaPath).toBe(path);
        expect(fixture!.schemaSha256).toBe(sha256Hex(bytes));
        const sampleBytes = await readBytes(fixture!.samplePath);
        expect(fixture!.sampleSha256).toBe(sha256Hex(sampleBytes));
        const sample = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(sampleBytes));
        expect(validate(sample), `${schemaId} positive sample failed: ${JSON.stringify(validate.errors)}`).toBe(true);
      }
    },
    120_000,
  );

  test(
    "every reachable constraint has reason-specific structural negative coverage",
    async () => {
      const documents = await loadDocuments();
      const rows = schemaRows(documents);
      const counts = runExhaustiveStructuralNegatives(rows);
      console.log(`Bootstrap-v2 structural mutation counts: ${JSON.stringify(counts)}`);
      verifyExactMutationCounts(counts);

      const skippedBranchCounts = runExhaustiveStructuralNegatives(rows, {
        schemaId: "chaos.bootstrap-frame/v2",
        pointerPrefix: "/oneOf/0",
      });
      expect(skippedBranchCounts.reachableNodes).toBeLessThan(counts.reachableNodes);
      expect(() => verifyExactMutationCounts(skippedBranchCounts)).toThrow(/structural mutation coverage map mismatch/);
    },
    120_000,
  );

  test("closed-schema guard rejects prior failure classes without field-name inference", async () => {
    const documents = await loadDocuments();
    const first = schemaRows(documents)[0]!;
    const schemaId = string(first.schemaId, "schemaId");
    const identityOnly: JsonObject = {
      $schema: "http://json-schema.org/draft-07/schema#",
      $id: schemaId,
      definitions: {},
      type: "object",
      additionalProperties: false,
      required: ["schemaVersion", "tag"],
      properties: {
        schemaVersion: { const: schemaId },
        tag: { const: "IdentityOnly" },
      },
    };
    expect(() => validateClosedDraft07Schema(identityOnly, schemaId)).toThrow(/identity-only schemas are forbidden/);

    const anyValue = clone(first.draft07Schema!);
    const anyValueRoot = asJsonObject(anyValue, "AnyValue root");
    const anyValueDefinitions = asJsonObject(anyValueRoot.definitions, "AnyValue definitions");
    const firstDefinition = asJsonObject(anyValueDefinitions[Object.keys(anyValueDefinitions)[0]!]!, "first definition");
    if (firstDefinition.type === "object") {
      const firstProperty = Object.keys(asJsonObject(firstDefinition.properties, "first definition properties"))[0]!;
      asJsonObject(firstDefinition.properties, "first definition properties")[firstProperty] = {};
    } else {
      const rootProperties = asJsonObject(anyValueRoot.properties, "root properties");
      rootProperties[Object.keys(rootProperties)[0]!] = {};
    }
    expect(() => validateClosedDraft07Schema(anyValue, schemaId)).toThrow(/unrestricted catch-all schema/);

    const omittedRequired = clone(first.draft07Schema!);
    const omittedRoot = asJsonObject(omittedRequired, "omitted root");
    const objectNode = collectReachableSchemaNodes(omittedRoot)
      .map((entry) => entry.node)
      .find((node) => isJsonObject(node) && node.type === "object" && Array.isArray(node.required) && node.required.length > 2);
    expect(objectNode).toBeDefined();
    asJsonObject(objectNode, "nested object").required = array(asJsonObject(objectNode, "nested object").required, "nested required").slice(1);
    expect(() => validateClosedDraft07Schema(omittedRequired, schemaId)).toThrow(/omitted nested required fields are forbidden/);

    const openObject = clone(first.draft07Schema!);
    const openNode = collectReachableSchemaNodes(openObject)
      .map((entry) => entry.node)
      .find((node) => isJsonObject(node) && node.type === "object");
    expect(openNode).toBeDefined();
    asJsonObject(openNode, "open-object mutation").additionalProperties = true;
    expect(() => validateClosedDraft07Schema(openObject, schemaId)).toThrow(/object is open/);

    const postDraft = asJsonObject(clone(first.draft07Schema!), "post-Draft mutation");
    const postDraftNode = collectReachableSchemaNodes(postDraft)
      .filter((entry) => entry.pointer.length > 0)
      .map((entry) => entry.node)
      .find((node) => isJsonObject(node));
    expect(postDraftNode).toBeDefined();
    asJsonObject(postDraftNode, "post-Draft node").unevaluatedProperties = false;
    expect(() => validateClosedDraft07Schema(postDraft, schemaId)).toThrow(/unsupported or post-Draft-07 keyword unevaluatedProperties/);

    const deceptiveNameSchema: JsonObject = {
      $schema: "http://json-schema.org/draft-07/schema#",
      $id: "chaos.test.field-name-independence/v1",
      definitions: {
        ClosedUnusedDefinition: { type: "string", minLength: 1, maxLength: 1 },
      },
      type: "object",
      additionalProperties: false,
      required: ["sha256"],
      properties: {
        sha256: { type: "integer", minimum: 7, maximum: 7 },
      },
    };
    validateClosedDraft07Schema(deceptiveNameSchema, "chaos.test.field-name-independence/v1");
    expect(synthesizeDraft07Instance(deceptiveNameSchema)).toEqual({ sha256: 7 });
  });
});

describe("Bootstrap-v2 closed generated catalog and registries", () => {
  test("native catalog contains exact approved projections and independent closed indexes", async () => {
    const documents = await loadDocuments();
    const schemaBytes = await actualSchemaBytes(documents);
    const inputBytes = new Map(
      await Promise.all(expectedGeneratorInputPaths(documents).map(async (path) => [path, await readBytes(path)] as const)),
    );
    const expected = buildBootstrapV2CatalogModel(documents, schemaBytes, inputBytes);
    const nativeBytes = await readBytes(BOOTSTRAP_V2_NATIVE_CATALOG_PATH);
    const native = await readJson(BOOTSTRAP_V2_NATIVE_CATALOG_PATH);
    expect(new TextDecoder().decode(nativeBytes)).toBe(canonicalJson(native));
    expect(canonicalEqual(native, expected.catalog)).toBe(true);
    expect(Object.keys(native).sort()).toEqual(
      ["schemaVersion", "normativeIndex", "catalogRegistrations", "schemaDefinitions", "validationErrors", "capsCounts", "existingV1Bindings", "parityAbi", "generatedIndexes"].sort(),
    );
    const indexes = asJsonObject(native.generatedIndexes, "generatedIndexes");
    expect(array(indexes.schemas, "indexes.schemas")).toHaveLength(78);
    expect(array(indexes.registrations, "indexes.registrations")).toHaveLength(103);
    expect(array(indexes.dispatch, "indexes.dispatch")).toHaveLength(43);
    expect(array(indexes.encodedInnerAlternatives, "indexes.encodedInnerAlternatives")).toHaveLength(84);
    expect(array(indexes.capIds, "indexes.capIds")).toHaveLength(105);
    expect(array(indexes.validationErrorCodes, "indexes.validationErrorCodes")).toHaveLength(58);
    expect(array(indexes.semanticValidationIds, "indexes.semanticValidationIds")).toHaveLength(464);
    expect(array(indexes.existingBindingIds, "indexes.existingBindingIds")).toHaveLength(18);

    const registrations = array(documents.catalogRegistrations.registrations, "registrations").map((row) => asJsonObject(row, "registration"));
    expect(registrations.filter((row) => row.schemaId === null)).toHaveLength(2);
    expect(
      registrations
        .filter((row) => string(row.registrationId, "registrationId").startsWith("wire.post-append-"))
        .map((row) => row.schemaId),
    ).toEqual(["chaos.canonical-bytes/v2", "chaos.canonical-bytes/v2"]);
    expect(registrations.filter((row) => row.generatedFilename !== null)).toHaveLength(78);
    expect(registrations.filter((row) => row.generatedFilename === null)).toHaveLength(25);
    const frameGroups = new Map<string, JsonObject[]>();
    for (const route of array(documents.catalogRegistrations.dispatchRoutes, "dispatchRoutes").map((row) => asJsonObject(row, "dispatch route"))) {
      const frameKind = string(route.frameKind, "frameKind");
      frameGroups.set(frameKind, [...(frameGroups.get(frameKind) ?? []), route]);
    }
    expect([...frameGroups.values()].filter((group) => group.length > 1).length).toBeGreaterThan(0);
    expect(new Set(array(documents.catalogRegistrations.dispatchRoutes, "dispatchRoutes").map((row) => string(asJsonObject(row, "dispatch route").dispatchKey, "dispatchKey"))).size).toBe(43);
  });

  test("TypeScript and Rust embed the exact native catalog and identical tuple inventories", async () => {
    const nativeBytes = await readBytes(BOOTSTRAP_V2_NATIVE_CATALOG_PATH);
    const nativeText = new TextDecoder("utf-8", { fatal: true }).decode(nativeBytes);
    expect(String(CHAOS_AIMOCK_BOOTSTRAP_V2_CATALOG_JSON)).toBe(nativeText);
    expect(Number(CHAOS_AIMOCK_BOOTSTRAP_V2_CATALOG_BYTE_LENGTH)).toBe(nativeBytes.byteLength);
    expect(String(CHAOS_AIMOCK_BOOTSTRAP_V2_CATALOG_SHA256)).toBe(sha256Hex(nativeBytes));
    const native = asJsonObject(JSON.parse(nativeText), "native catalog");
    const indexes = asJsonObject(native.generatedIndexes, "generatedIndexes");
    expect(canonicalEqual(CHAOS_AIMOCK_BOOTSTRAP_V2_GENERATED_SCHEMAS as unknown as JsonValue, indexes.schemas!)).toBe(true);
    expect(canonicalEqual(CHAOS_AIMOCK_BOOTSTRAP_V2_REGISTRATIONS as unknown as JsonValue, indexes.registrations!)).toBe(true);
    expect(canonicalEqual(CHAOS_AIMOCK_BOOTSTRAP_V2_DISPATCH as unknown as JsonValue, indexes.dispatch!)).toBe(true);

    const rust = new TextDecoder("utf-8", { fatal: true }).decode(await readBytes(BOOTSTRAP_V2_RUST_REGISTRY_PATH));
    expect(rust).toContain('include_str!("../aimock-bootstrap-v2-schema-catalog.json")');
    expect(rust).toContain(`CHAOS_AIMOCK_BOOTSTRAP_V2_CATALOG_SHA256: &str =\n    "${sha256Hex(nativeBytes)}"`);
    expect(rust).toContain(`CHAOS_AIMOCK_BOOTSTRAP_V2_CATALOG_BYTE_LENGTH: usize = ${nativeBytes.byteLength}`);
    verifyRustRegistryParity(rust);

    const firstSemanticId = CHAOS_AIMOCK_BOOTSTRAP_V2_GENERATED_SCHEMAS[0]!.directSemanticValidatorIds[0]!;
    const semanticToken = JSON.stringify(firstSemanticId);
    const alteredSemantic = rust.replace(semanticToken, JSON.stringify(`${firstSemanticId}.mutated`));
    expect(alteredSemantic).not.toBe(rust);
    expect(() => verifyRustRegistryParity(alteredSemantic)).toThrow(/Rust generated-schema tuple mismatch/);
    const removedSemantic = rust.replace(`${semanticToken}, `, "");
    expect(removedSemantic).not.toBe(rust);
    expect(() => verifyRustRegistryParity(removedSemantic)).toThrow(/Rust generated-schema tuple mismatch/);

    const classificationToken = `classification: ${JSON.stringify(CHAOS_AIMOCK_BOOTSTRAP_V2_REGISTRATIONS[0]!.classification)}`;
    const alteredClassification = rust.replace(classificationToken, 'classification: "unexpected-classification"');
    expect(alteredClassification).not.toBe(rust);
    expect(() => verifyRustRegistryParity(alteredClassification)).toThrow(/Rust registration tuple mismatch/);

    const residueAnchor = `sha256: ${JSON.stringify(CHAOS_AIMOCK_BOOTSTRAP_V2_GENERATED_SCHEMAS[0]!.sha256)}, direct_semantic_validator_ids:`;
    const unknownResidue = rust.replace(residueAnchor, `${residueAnchor} unknown_field: true,`);
    expect(unknownResidue).not.toBe(rust);
    expect(() => verifyRustRegistryParity(unknownResidue)).toThrow(/unknown or unparsed residue/);

    for (const text of [nativeText, CHAOS_AIMOCK_BOOTSTRAP_V2_CATALOG_JSON, rust]) {
      expect(text).not.toMatch(/readFileSync|read_to_string|std::fs|fetch\(|listen\(|createServer|child_process|Command::new/);
      expect(text).not.toContain("SeccompPolicyValidated\":true");
      expect(text).not.toContain(BOOTSTRAP_V2_FIXTURE_ROOT);
      expect(text).not.toContain(".valid.json");
      expect(text).not.toContain("draft07-structural-only");
    }
  });

  // The compile is fast (67-297ms warm locally), but this spawns `rustc`, and on a
  // fresh CI image rustup resolves the pinned toolchain on first use. That fetch
  // happens inside the test's budget and has overrun Bun's 5s default, failing
  // under this test's name rather than the toolchain sync that actually took the
  // time. 30s matches the budget the frame-materializer tests already use for
  // spawned work: headroom for the fetch, not for the compile.
  test("generated Rust registry compiles independently without lib.rs wiring", async () => {
    const temporaryRoot = await mkdtemp(join(tmpdir(), "bootstrap-v2-rust-registry-"));
    try {
      const output = resolve(temporaryRoot, "aimock_bootstrap_v2_registry_generated.rmeta");
      const child = Bun.spawn(
        [
          "rustc",
          "--edition=2021",
          "--crate-name",
          "aimock_bootstrap_v2_registry_generated",
          "--crate-type",
          "lib",
          "--emit",
          "metadata",
          resolve(ROOT, BOOTSTRAP_V2_RUST_REGISTRY_PATH),
          "-o",
          output,
        ],
        { env: process.env, cwd: ROOT, stdout: "pipe", stderr: "pipe" },
      );
      const [status, stderr] = await Promise.all([child.exited, new Response(child.stderr).text()]);
      expect(status, stderr).toBe(0);
      expect(await Bun.file(output).exists()).toBe(true);
    } finally {
      await rm(temporaryRoot, { recursive: true, force: true });
    }
  }, { timeout: 30_000 });

  test("independent design inventories reject every missing and extra category with a specific reason", async () => {
    const documents = await loadDocuments();
    const bytes = await actualSchemaBytes(documents);
    const inputBytes = new Map(
      await Promise.all(expectedGeneratorInputPaths(documents).map(async (path) => [path, await readBytes(path)] as const)),
    );
    const cases: Array<{
      readonly label: string;
      readonly reason: RegExp;
      readonly mutate: (candidate: BootstrapV2ApprovedDocuments, outputs: Map<string, Uint8Array>, mode: "delete" | "insert") => void;
    }> = [
      {
        label: "registration",
        reason: /catalog registrations exact approved count mismatch/,
        mutate: (candidate, _outputs, mode) => setRows(candidate.catalogRegistrations, "registrations", mode, "registrationId"),
      },
      {
        label: "schema",
        reason: /schema definitions exact approved count mismatch/,
        mutate: (candidate, _outputs, mode) => setRows(candidate.schemaDefinitions, "rows", mode, "schemaId"),
      },
      {
        label: "output",
        reason: /generated output inventory (is missing expected schema path|has an extra schema path)/,
        mutate: (_candidate, outputs, mode) => {
          if (mode === "delete") outputs.delete(outputs.keys().next().value!);
          else outputs.set(`${BOOTSTRAP_V2_SCHEMA_ROOT}/unexpected.v2.schema.json`, new TextEncoder().encode("{}\n"));
        },
      },
      {
        label: "route",
        reason: /dispatch route exact approved count mismatch/,
        mutate: (candidate, _outputs, mode) => {
          const routes = array(candidate.catalogRegistrations.dispatchRoutes, "dispatchRoutes");
          if (mode === "delete") routes.pop();
          else routes.push({ ...clone(asJsonObject(routes.at(-1), "last dispatch")), dispatchKey: "Unexpected|chaos.unexpected/v2|CanonicalJson" });
          candidate.catalogRegistrations.dispatchRouteCount = routes.length;
        },
      },
      {
        label: "cap",
        reason: /cap\/count rows exact approved count mismatch/,
        mutate: (candidate, _outputs, mode) => setRows(candidate.capsCounts, "rows", mode, "capId"),
      },
      {
        label: "error",
        reason: /validation errors exact approved count mismatch/,
        mutate: (candidate, _outputs, mode) => setRows(candidate.validationErrors, "errorRows", mode, "errorCode"),
      },
    ];
    for (const entry of cases) {
      for (const mode of ["delete", "insert"] as const) {
        expectInventoryMutation(documents, bytes, inputBytes, (candidate, outputs) => entry.mutate(candidate, outputs, mode), entry.reason);
      }
    }
  });

  test("existing-v1 bindings are hash-verified references and never copied outputs", async () => {
    const documents = await loadDocuments();
    const bindings = array(documents.existingV1Bindings.rows, "existing binding rows").map((row) => asJsonObject(row, "existing binding"));
    const manifest = await readJson(BOOTSTRAP_V2_MANIFEST_PATH);
    const generatedPaths = new Set(array(manifest.generatedFiles, "generatedFiles").map((row) => string(asJsonObject(row, "generated file").path, "generated path")));
    expect(bindings).toHaveLength(18);
    for (const binding of bindings) {
      const path = string(binding.repositoryPath, "binding repositoryPath");
      expect(sha256Hex(await readBytes(path))).toBe(string(binding.rawFileSha256, "binding rawFileSha256"));
      expect(generatedPaths.has(path)).toBe(false);
      expect(generatedPaths.has(`${BOOTSTRAP_V2_SCHEMA_ROOT}/${basename(path)}`)).toBe(false);
    }
  });
});

// Tests that run the copied generator start it as a separate Bun process one to three
// times, so their run time follows the runner, not Bun's 5 s default. Measured on Sengi
// 4 vCPU runners: the three-run "write mode" test took 1.7 s in one job and was killed at
// 5 s in another (run 37646865418), so one run there took more than 1.7 s. 30 s gives each
// run about 10 s, roughly six times the slowest observed, and still fails a hung
// generator within half a minute.
const COPIED_GENERATOR_TEST_TIMEOUT_MS = 30_000;

describe("Bootstrap-v2 generator closure", () => {
  test("manifest hashes every generated output and every explicit byte-affecting input", async () => {
    const manifest = await readJson(BOOTSTRAP_V2_MANIFEST_PATH);
    expect(Object.keys(manifest)).toEqual(["schemaVersion", "generatedFiles", "generatorInputs", "generatorInputSetSha256"]);
    expect(string(manifest.schemaVersion, "manifest schemaVersion")).toBe("chaos.bootstrap-v2-contract-foundation-manifest/v1");
    const generated = array(manifest.generatedFiles, "generatedFiles").map((row) => asJsonObject(row, "generated file"));
    const inputs = array(manifest.generatorInputs, "generatorInputs").map((row) => asJsonObject(row, "generator input"));
    const generatedPaths = generated.map((row) => string(row.path, "generated path"));
    const inputPaths = inputs.map((row) => string(row.path, "input path"));
    expect(generatedPaths).toEqual([...generatedPaths].sort());
    expect(inputPaths).toEqual([...inputPaths].sort());
    expect(new Set(generatedPaths).size).toBe(generatedPaths.length);
    expect(new Set(inputPaths).size).toBe(inputPaths.length);
    expect(generatedPaths).toHaveLength(160);
    expect(generatedPaths).not.toContain(BOOTSTRAP_V2_MANIFEST_PATH);
    expect(generated.filter((row) => row.class === "schema")).toHaveLength(78);
    expect(generated.filter((row) => row.class === "registry")).toHaveLength(2);
    expect(generated.filter((row) => row.class === "native-catalog")).toHaveLength(1);
    expect(generated.filter((row) => row.class === "generated-fixture")).toHaveLength(79);
    for (const row of generated) {
      expect(["schema", "registry", "native-catalog", "generated-fixture"]).toContain(string(row.class, "generated class"));
      expect(string(row.sha256, "generated sha256")).toBe(sha256Hex(await readBytes(string(row.path, "generated path"))));
    }
    for (const row of inputs) expect(string(row.sha256, "input sha256")).toBe(sha256Hex(await readBytes(string(row.path, "input path"))));
    expect(string(manifest.generatorInputSetSha256, "generatorInputSetSha256")).toBe(sha256Hex(new TextEncoder().encode(canonicalJson(inputs as JsonValue))));

    const documents = await loadDocuments();
    const expectedInputPaths = expectedGeneratorInputPaths(documents);
    expect(expectedInputPaths).toHaveLength(39);
    expect(inputPaths).toHaveLength(39);
    verifyExactGeneratorInputPaths(inputPaths, expectedInputPaths);
    expect(inputPaths).not.toContain("docs/chaos-aimock-bootstrap-v2-normative/README.md");
    expect(() => verifyExactGeneratorInputPaths(inputPaths.slice(1), expectedInputPaths)).toThrow(/generator input path inventory mismatch/);
    expect(() =>
      verifyExactGeneratorInputPaths(
        [...inputPaths, "docs/chaos-aimock-bootstrap-v2-normative/README.md"].sort(),
        expectedInputPaths,
      ),
    ).toThrow(/generator input path inventory mismatch/);

    const observed = [
      ...(await listFiles(BOOTSTRAP_V2_SCHEMA_ROOT)),
      ...(await listFiles(BOOTSTRAP_V2_FIXTURE_ROOT)),
      BOOTSTRAP_V2_NATIVE_CATALOG_PATH,
      BOOTSTRAP_V2_TS_REGISTRY_PATH,
      BOOTSTRAP_V2_RUST_REGISTRY_PATH,
    ].sort();
    expect(observed).toEqual(generatedPaths);
  });

  test("immutable normative-index root rejects before parsing or indexed reads", async () => {
    const temporaryRoot = await mkdtemp(join(tmpdir(), "bootstrap-v2-index-root-"));
    try {
      const requiredBeforeRootCheck = [
        "scripts/aimock-bootstrap-v2-schema-catalog.ts",
        "scripts/generate-chaos-aimock-bootstrap-v2-schemas.ts",
        DOCUMENT_PATHS.normativeIndex,
      ];
      await copyRelativeFiles(requiredBeforeRootCheck, temporaryRoot);
      const indexPath = resolve(temporaryRoot, DOCUMENT_PATHS.normativeIndex);
      const bytes = new Uint8Array(await Bun.file(indexPath).arrayBuffer());
      bytes[0] = bytes[0] === 0x7b ? 0x5b : 0x7b;
      await writeFile(indexPath, bytes);
      const result = await runCopiedGenerator(temporaryRoot);
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain("normative-index immutable root SHA-256 mismatch");
      expect(result.stderr).not.toMatch(/JSON|appendix|source bytes are missing/);
    } finally {
      await rm(temporaryRoot, { recursive: true, force: true });
    }
  }, COPIED_GENERATOR_TEST_TIMEOUT_MS);

  test("generator refuses an output symlink without changing its victim", async () => {
    const temporaryRoot = await mkdtemp(join(tmpdir(), "bootstrap-v2-output-root-"));
    const victimRoot = await mkdtemp(join(tmpdir(), "bootstrap-v2-output-victim-"));
    try {
      const documents = await loadDocuments();
      await copyRelativeFiles(expectedGeneratorInputPaths(documents), temporaryRoot);
      const victimPath = resolve(victimRoot, "victim.txt");
      const victimBytes = new TextEncoder().encode("victim-must-remain-unchanged\n");
      await writeFile(victimPath, victimBytes);
      const firstSchema = schemaRows(documents)[0]!;
      const outputPath = resolve(
        temporaryRoot,
        `${BOOTSTRAP_V2_SCHEMA_ROOT}/${string(firstSchema.generatedFilename, "generated filename")}`,
      );
      await mkdir(dirname(outputPath), { recursive: true });
      await symlink(victimPath, outputPath);

      const result = await runCopiedGenerator(temporaryRoot);
      expect(result.status).not.toBe(0);
      expect(result.stderr).toMatch(/generated output path contains a symbolic link|repository path contains a symbolic-link component/);
      expect(new Uint8Array(await Bun.file(victimPath).arrayBuffer())).toEqual(victimBytes);
    } finally {
      await rm(temporaryRoot, { recursive: true, force: true });
      await rm(victimRoot, { recursive: true, force: true });
    }
  }, COPIED_GENERATOR_TEST_TIMEOUT_MS);

  test("generator rejects every argument other than the exact optional --check", async () => {
    const child = Bun.spawn([process.execPath, GENERATOR, "--output", "elsewhere"], { env: process.env, cwd: ROOT, stdout: "pipe", stderr: "pipe" });
    const [status, stderr] = await Promise.all([child.exited, new Response(child.stderr).text()]);
    expect(status).not.toBe(0);
    expect(stderr).toContain("usage: bun scripts/generate-chaos-aimock-bootstrap-v2-schemas.ts [--check]");
  });

  test("--check reports recognized temporary orphans without mutating them", async () => {
    const documents = await loadDocuments();
    const temporaryRoot = await mkdtemp(join(tmpdir(), "bootstrap-v2-orphan-check-"));
    try {
      await copyRelativeFiles(expectedGeneratorInputPaths(documents), temporaryRoot);
      const writeResult = await runCopiedGenerator(temporaryRoot);
      expect(writeResult.status).toBe(0);

      const orphanName = `.99999-${"a".repeat(32)}.tmp`;
      const temporaryBearingDirectories = await expectedTemporaryBearingDirectories();
      for (const dir of temporaryBearingDirectories) {
        const dirPath = resolve(temporaryRoot, dir);
        await mkdir(dirPath, { recursive: true });
        await writeFile(resolve(dirPath, orphanName), new TextEncoder().encode("orphan"));
      }

      const checkResult = await runCopiedGenerator(temporaryRoot, "--check");
      expect(checkResult.status).not.toBe(0);
      expect(checkResult.stderr).toContain("recognized temporary orphan present");

      // Set-equality guard: the directories the generator reported orphans in must be
      // exactly the directories it writes into (derived independently from the manifest).
      // Every seeded directory holds one orphan, so a generator that scanned fewer
      // directories would report a strict subset and fail this equality.
      const reportedLine = checkResult.stderr.match(/recognized temporary orphan present: (.*)/);
      expect(reportedLine).not.toBeNull();
      const reportedDirectories = new Set(reportedLine![1]!.split(", ").map((path) => dirname(path)));
      expect([...reportedDirectories].sort()).toEqual([...temporaryBearingDirectories].sort());

      for (const dir of temporaryBearingDirectories) {
        expect(await Bun.file(resolve(temporaryRoot, dir, orphanName)).exists(), `orphan must remain in ${dir}`).toBe(true);
      }
    } finally {
      await rm(temporaryRoot, { recursive: true, force: true });
    }
  }, COPIED_GENERATOR_TEST_TIMEOUT_MS);

  test("write mode reconciles recognized temporary orphans and regenerates byte-identical outputs", async () => {
    const documents = await loadDocuments();
    const temporaryRoot = await mkdtemp(join(tmpdir(), "bootstrap-v2-orphan-write-"));
    try {
      await copyRelativeFiles(expectedGeneratorInputPaths(documents), temporaryRoot);
      const firstResult = await runCopiedGenerator(temporaryRoot);
      expect(firstResult.status).toBe(0);

      const outputHashesBefore = new Map<string, string>();
      const manifestBefore = await Bun.file(resolve(temporaryRoot, BOOTSTRAP_V2_MANIFEST_PATH)).json();
      for (const row of manifestBefore.generatedFiles) {
        outputHashesBefore.set(row.path, sha256Hex(await readBytesFrom(temporaryRoot, row.path)));
      }

      const orphanName = `.99999-${"b".repeat(32)}.tmp`;
      const temporaryBearingDirectories = await expectedTemporaryBearingDirectories();
      for (const dir of temporaryBearingDirectories) {
        await writeFile(resolve(temporaryRoot, dir, orphanName), new TextEncoder().encode("orphan"));
      }

      const secondResult = await runCopiedGenerator(temporaryRoot);
      expect(secondResult.status).toBe(0);

      // Reconciliation must reach every temporary-bearing directory: if the generator
      // scanned fewer directories than it writes into, the orphan seeded in the skipped
      // directory would survive and fail this per-directory check.
      for (const dir of temporaryBearingDirectories) {
        expect(await Bun.file(resolve(temporaryRoot, dir, orphanName)).exists(), `orphan must be reconciled in ${dir}`).toBe(false);
      }

      for (const [path, hashBefore] of outputHashesBefore) {
        expect(sha256Hex(await readBytesFrom(temporaryRoot, path)), `output must be byte-identical: ${path}`).toBe(hashBefore);
      }

      const checkResult = await runCopiedGenerator(temporaryRoot, "--check");
      expect(checkResult.status).toBe(0);
    } finally {
      await rm(temporaryRoot, { recursive: true, force: true });
    }
  }, COPIED_GENERATOR_TEST_TIMEOUT_MS);

  // No writer holds the FIFO open. A blocking O_RDONLY open would wait for one forever, so
  // this fails by timeout if the generator ever stops opening inputs non-blocking.
  test("generator rejects a writer-less FIFO input without blocking", async () => {
    const documents = await loadDocuments();
    const temporaryRoot = await mkdtemp(join(tmpdir(), "bootstrap-v2-fifo-"));
    try {
      await copyRelativeFiles(expectedGeneratorInputPaths(documents), temporaryRoot);
      const fifoRelative = "fixtures/chaos-wire/bootstrap-v2-canonicalization/corpus.v1.json";
      const fifoPath = resolve(temporaryRoot, fifoRelative);
      await rm(fifoPath);
      const mkfifo = Bun.spawn(["mkfifo", fifoPath], { env: process.env });
      expect(await mkfifo.exited).toBe(0);

      const result = await runCopiedGenerator(temporaryRoot);
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain("generator input is a FIFO, not a regular file");
    } finally {
      await rm(temporaryRoot, { recursive: true, force: true });
    }
  }, 30_000);

  test("exclusively owned roots reject an unrecognized empty directory", async () => {
    const documents = await loadDocuments();
    const temporaryRoot = await mkdtemp(join(tmpdir(), "bootstrap-v2-empty-dir-"));
    try {
      await copyRelativeFiles(expectedGeneratorInputPaths(documents), temporaryRoot);
      expect((await runCopiedGenerator(temporaryRoot)).status).toBe(0);

      // An empty directory contributes no file, so a file-only inventory would not observe it.
      for (const ownedRoot of [BOOTSTRAP_V2_SCHEMA_ROOT, BOOTSTRAP_V2_FIXTURE_ROOT]) {
        const intruder = `${ownedRoot}/unexpected-empty-dir`;
        await mkdir(resolve(temporaryRoot, intruder), { recursive: true });
        const result = await runCopiedGenerator(temporaryRoot, "--check");
        expect(result.status, `${ownedRoot} must fail closed`).not.toBe(0);
        expect(result.stderr).toContain(`unexpected generated output exists: ${intruder}`);
        await rm(resolve(temporaryRoot, intruder), { recursive: true });
      }

      expect((await runCopiedGenerator(temporaryRoot, "--check")).status).toBe(0);
    } finally {
      await rm(temporaryRoot, { recursive: true, force: true });
    }
  }, COPIED_GENERATOR_TEST_TIMEOUT_MS);

  test("orphan reconciliation refuses a symlinked temporary-bearing directory without mutating its target", async () => {
    const documents = await loadDocuments();
    const temporaryRoot = await mkdtemp(join(tmpdir(), "bootstrap-v2-orphan-escape-"));
    const victimRoot = await mkdtemp(join(tmpdir(), "bootstrap-v2-orphan-victim-"));
    try {
      await copyRelativeFiles(expectedGeneratorInputPaths(documents), temporaryRoot);
      const writeResult = await runCopiedGenerator(temporaryRoot);
      expect(writeResult.status).toBe(0);

      // A recognized temporary name inside an external directory the generator must never reach.
      const orphanName = `.99999-${"c".repeat(32)}.tmp`;
      const victimOrphan = resolve(victimRoot, orphanName);
      await writeFile(victimOrphan, new TextEncoder().encode("victim"));

      // Replace a real temporary-bearing output directory with a symlink to that external directory.
      const escapedDirectory = resolve(temporaryRoot, BOOTSTRAP_V2_SCHEMA_ROOT);
      await rm(escapedDirectory, { recursive: true, force: true });
      await symlink(victimRoot, escapedDirectory);

      for (const mode of [[], ["--check"]] as const) {
        const label = mode.length === 0 ? "write" : "--check";
        const result = await runCopiedGenerator(temporaryRoot, ...mode);
        expect(result.status, `${label} mode must fail closed`).not.toBe(0);
        expect(result.stderr).toContain("temporary-bearing directory contains a symbolic-link component");
        expect(await Bun.file(victimOrphan).exists(), `${label} mode must not unlink outside ROOT`).toBe(true);
      }
    } finally {
      await rm(temporaryRoot, { recursive: true, force: true });
      await rm(victimRoot, { recursive: true, force: true });
    }
  }, COPIED_GENERATOR_TEST_TIMEOUT_MS);

  test("post-rename identity verification passes for normal writes and rename replaces the target inode", async () => {
    const documents = await loadDocuments();
    const temporaryRoot = await mkdtemp(join(tmpdir(), "bootstrap-v2-rename-identity-"));
    try {
      await copyRelativeFiles(expectedGeneratorInputPaths(documents), temporaryRoot);
      const firstSchema = schemaRows(documents)[0]!;
      const outputRelative = `${BOOTSTRAP_V2_SCHEMA_ROOT}/${string(firstSchema.generatedFilename, "generated filename")}`;
      const outputPath = resolve(temporaryRoot, outputRelative);
      await mkdir(dirname(outputPath), { recursive: true });
      await writeFile(outputPath, new TextEncoder().encode("stale-content"));
      const witnessPath = resolve(temporaryRoot, "witness-hard-link");
      await link(outputPath, witnessPath);

      const result = await runCopiedGenerator(temporaryRoot);
      expect(result.status).toBe(0);

      // The rename must have replaced the target inode; the hard-link witness retains the old bytes.
      expect(new TextDecoder().decode(await readBytesFrom(temporaryRoot, outputRelative))).not.toBe("stale-content");
      expect(new TextDecoder().decode(new Uint8Array(await Bun.file(witnessPath).arrayBuffer()))).toBe("stale-content");

      const checkResult = await runCopiedGenerator(temporaryRoot, "--check");
      expect(checkResult.status).toBe(0);
    } finally {
      await rm(temporaryRoot, { recursive: true, force: true });
    }
  }, COPIED_GENERATOR_TEST_TIMEOUT_MS);
});
