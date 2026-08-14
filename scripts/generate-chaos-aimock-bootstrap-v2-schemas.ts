import { randomBytes } from "node:crypto";
import { constants } from "node:fs";
import { type FileHandle, lstat, mkdir, open, readdir, realpath, rename, unlink } from "node:fs/promises";
import { dirname, isAbsolute, normalize, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  BOOTSTRAP_V2_FIXTURE_INDEX_PATH,
  BOOTSTRAP_V2_FIXTURE_ROOT,
  BOOTSTRAP_V2_MANIFEST_PATH,
  BOOTSTRAP_V2_NATIVE_CATALOG_PATH,
  BOOTSTRAP_V2_RUST_REGISTRY_PATH,
  BOOTSTRAP_V2_SCHEMA_ROOT,
  BOOTSTRAP_V2_TS_REGISTRY_PATH,
  type BootstrapV2ApprovedDocuments,
  type BootstrapV2CatalogModel,
  type JsonObject,
  type JsonValue,
  asJsonObject,
  buildBootstrapV2CatalogModel,
  canonicalJson,
  sha256Hex,
  synthesizeDraft07Instance,
} from "./aimock-bootstrap-v2-schema-catalog.js";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });
const APPROVED_NORMATIVE_INDEX_SHA256 = "40c5381627762c5e1bc580cd6c98ab1d9f13e51e44828d014a50cf1956d1c56e";

const DOCUMENT_PATHS = {
  normativeIndex: "docs/chaos-aimock-bootstrap-v2-normative/normative-index.v1.json",
  catalogRegistrations: "docs/chaos-aimock-bootstrap-v2-normative/catalog-registrations.v1.json",
  schemaDefinitions: "docs/chaos-aimock-bootstrap-v2-normative/schema-definitions.v1.json",
  validationErrors: "docs/chaos-aimock-bootstrap-v2-normative/validation-errors.v1.json",
  capsCounts: "docs/chaos-aimock-bootstrap-v2-normative/caps-counts.v1.json",
  existingV1Bindings: "docs/chaos-aimock-bootstrap-v2-normative/existing-v1-bindings.v1.json",
  parityAbi: "docs/chaos-aimock-bootstrap-v2-normative/parity-abi.v1.json",
} as const;

const APPROVED_APPENDIX_PATHS = [
  DOCUMENT_PATHS.capsCounts,
  DOCUMENT_PATHS.catalogRegistrations,
  DOCUMENT_PATHS.existingV1Bindings,
  DOCUMENT_PATHS.parityAbi,
  DOCUMENT_PATHS.schemaDefinitions,
  DOCUMENT_PATHS.validationErrors,
] as const;

const APPROVED_NORMATIVE_SOURCE_PATHS = [
  "docs/chaos-aimock-bootstrap-v2-action-kind-amendment.md",
  "docs/chaos-aimock-bootstrap-v2-dispatch-amendment.md",
  "docs/chaos-aimock-bootstrap-v2-graph-quotient-amendment.md",
  "docs/chaos-aimock-bootstrap-v2-post-append-carriage.md",
  "docs/chaos-aimock-bootstrap-v2-regate.md",
  "docs/chaos-aimock-bootstrap-v2-schema-definition-amendment.md",
] as const;

const REQUIRED_STATIC_INPUT_PATHS = [
  "Cargo.lock",
  "bun.lock",
  "package.json",
  "docs/chaos-aimock-bootstrap-v2-implementation-authorization.md",
  "fixtures/chaos-wire/bootstrap-v2-canonicalization/corpus.v1.json",
  "scripts/verify-chaos-aimock-bootstrap-v2-normative-inputs.ts",
  "scripts/aimock-bootstrap-v2-schema-catalog.ts",
  "scripts/generate-chaos-aimock-bootstrap-v2-schemas.ts",
] as const;

/**
 * Recognized temporary file name shape: .<pid>-<32 lowercase hex>.tmp
 * Matches the durable publisher form in src/chaos/durable.ts (publishDurableBytesNoReplace).
 * The pid is a positive integer without leading zeros; the suffix is 32 hex characters
 * from randomBytes(16). This shape is matchable by TEMPORARY_NAME_PATTERN below.
 *
 * The name space is reserved for the atomic-publish temporaries below, and write mode
 * deletes anything matching it in a temporary-bearing directory. Matching is by name, so it
 * cannot distinguish real crash residue from an unrelated file that happens to take this
 * shape; that is why the shape is this specific, and why --check reports rather than deletes.
 */
const TEMPORARY_NAME_PATTERN = /^\.[1-9][0-9]*-[a-f0-9]{32}\.tmp$/;

interface GeneratorInputRow {
  readonly path: string;
  readonly sha256: string;
}

interface GeneratedFileRow {
  readonly path: string;
  readonly class: "schema" | "registry" | "native-catalog" | "generated-fixture";
  readonly sha256: string;
}

function fail(message: string): never {
  throw new Error(message);
}

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) fail(message);
}

function jsonArray(value: JsonValue | undefined, path: string): JsonValue[] {
  assert(Array.isArray(value), `${path} must be an array`);
  return value;
}

function jsonString(value: JsonValue | undefined, path: string): string {
  assert(typeof value === "string", `${path} must be a string`);
  return value;
}

function strictSort<T>(values: readonly T[], select: (value: T) => string): T[] {
  return [...values].sort((left, right) => {
    const leftKey = select(left);
    const rightKey = select(right);
    return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
  });
}

function prettyJson(value: JsonValue): Uint8Array {
  return TEXT_ENCODER.encode(`${JSON.stringify(value, null, 2)}\n`);
}

function canonicalJsonBytes(value: JsonValue): Uint8Array {
  return TEXT_ENCODER.encode(canonicalJson(value));
}

function decodeJson(bytes: Uint8Array, path: string): JsonObject {
  const parsed = JSON.parse(TEXT_DECODER.decode(bytes)) as unknown;
  return asJsonObject(parsed, path);
}

function canonicalRepositoryPath(path: string): string {
  assert(path.length > 0 && !isAbsolute(path), `repository path must be non-empty and relative: ${path}`);
  assert(!path.includes("\\") && !path.includes("\0"), `repository path uses a separator alias or NUL: ${path}`);
  assert(normalize(path) === path && path.split("/").every((segment) => segment.length > 0 && segment !== "." && segment !== ".."), `repository path is noncanonical or traverses directories: ${path}`);
  const absolute = resolve(ROOT, path);
  const fromRoot = relative(ROOT, absolute);
  assert(fromRoot === path && !fromRoot.startsWith("..") && !isAbsolute(fromRoot), `repository path escapes ROOT: ${path}`);
  return absolute;
}

async function assertNoSymlinkComponents(path: string, allowMissing: boolean): Promise<{ readonly dev: bigint; readonly ino: bigint } | null> {
  canonicalRepositoryPath(path);
  const segments = path.split("/");
  let current = ROOT;
  let finalIdentity: { readonly dev: bigint; readonly ino: bigint } | null = null;
  for (const [index, segment] of segments.entries()) {
    current = resolve(current, segment);
    let status;
    try {
      status = await lstat(current, { bigint: true });
    } catch (error) {
      if (allowMissing && (error as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw error;
    }
    assert(!status.isSymbolicLink(), `repository path contains a symbolic-link component: ${path}`);
    if (index < segments.length - 1) assert(status.isDirectory(), `repository path parent is not a directory: ${path}`);
    if (index === segments.length - 1) finalIdentity = { dev: status.dev, ino: status.ino };
  }
  return finalIdentity;
}

async function readRelative(path: string): Promise<Uint8Array> {
  const absolute = canonicalRepositoryPath(path);
  const walkIdentity = await assertNoSymlinkComponents(path, false);
  // O_NONBLOCK keeps the open itself from blocking: opening a FIFO for reading waits for a
  // writer indefinitely, which would hang before the type check below could reject it.
  // On a regular file the flag has no effect on subsequent reads.
  const handle = await open(absolute, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stats = await handle.stat({ bigint: true });
    if (stats.isFIFO()) fail(`generator input is a FIFO, not a regular file: ${path}`);
    if (stats.isSocket()) fail(`generator input is a socket, not a regular file: ${path}`);
    if (stats.isCharacterDevice() || stats.isBlockDevice()) fail(`generator input is a device, not a regular file: ${path}`);
    if (stats.isDirectory()) fail(`generator input is a directory, not a regular file: ${path}`);
    assert(stats.isFile(), `generator input is not a regular file: ${path}`);
    assert(
      walkIdentity !== null && stats.dev === walkIdentity.dev && stats.ino === walkIdentity.ino,
      `generator input identity changed between component walk and open: ${path}`,
    );
    return new Uint8Array(await handle.readFile());
  } finally {
    await handle.close();
  }
}

async function loadApprovedInputs(): Promise<{ readonly documents: BootstrapV2ApprovedDocuments; readonly bytes: ReadonlyMap<string, Uint8Array> }> {
  const indexPath = DOCUMENT_PATHS.normativeIndex;
  const indexBytes = await readRelative(indexPath);
  assert(sha256Hex(indexBytes) === APPROVED_NORMATIVE_INDEX_SHA256, "normative-index immutable root SHA-256 mismatch");

  // Do not decode the index or follow its paths until its raw bytes match the approved SHA-256 hash above.
  const normativeIndex = decodeJson(indexBytes, indexPath);
  const appendixRows = jsonArray(normativeIndex.appendices, "normativeIndex.appendices").map((row, ordinal) => asJsonObject(row, `appendices[${ordinal}]`));
  const appendixPaths = appendixRows.map((row) => jsonString(row.path, "appendix.path"));
  assert(JSON.stringify(appendixPaths) === JSON.stringify(APPROVED_APPENDIX_PATHS), "normative appendix path inventory is not the exact approved six-file set");
  const sourceRows = jsonArray(normativeIndex.normativeSources, "normativeIndex.normativeSources").map((row, ordinal) => asJsonObject(row, `normativeSources[${ordinal}]`));
  const sourcePaths = sourceRows.map((row) => jsonString(row.path, "normative source path"));
  assert(JSON.stringify(sourcePaths) === JSON.stringify(APPROVED_NORMATIVE_SOURCE_PATHS), "normative Markdown source path inventory is not the exact approved six-file set");
  for (const path of [...appendixPaths, ...sourcePaths]) canonicalRepositoryPath(path);

  const bytes = new Map<string, Uint8Array>([[indexPath, indexBytes]]);
  const documents = { normativeIndex } as Record<keyof typeof DOCUMENT_PATHS, JsonObject>;
  const appendixByPath = new Map(appendixRows.map((row) => [jsonString(row.path, "appendix.path"), row]));
  for (const [name, path] of Object.entries(DOCUMENT_PATHS) as [keyof typeof DOCUMENT_PATHS, string][]) {
    if (name === "normativeIndex") continue;
    const fileBytes = await readRelative(path);
    const appendix = appendixByPath.get(path);
    assert(appendix !== undefined, `fixed appendix is absent from the pinned index: ${path}`);
    assert(sha256Hex(fileBytes) === appendix.rawFileSha256, `indexed appendix raw SHA-256 mismatch: ${path}`);
    const document = decodeJson(fileBytes, path);
    assert(sha256Hex(canonicalJsonBytes(document)) === appendix.rfc8785SemanticSha256, `indexed appendix RFC 8785 SHA-256 mismatch: ${path}`);
    bytes.set(path, fileBytes);
    documents[name] = document;
  }

  const bindingRows = jsonArray(documents.existingV1Bindings.rows, "existingV1Bindings.rows").map((row, ordinal) =>
    asJsonObject(row, `existingV1Bindings.rows[${ordinal}]`),
  );
  assert(documents.existingV1Bindings.primaryRowCount === 18 && bindingRows.length === 18, "existing-v1 binding path inventory is not the exact approved 18-row set");
  const bindingPaths = bindingRows.map((row) => jsonString(row.repositoryPath, "existing binding path"));
  assert(new Set(bindingPaths).size === bindingPaths.length, "existing-v1 binding paths are duplicated");
  for (const path of bindingPaths) canonicalRepositoryPath(path);

  const allPaths = new Set<string>([
    ...Object.values(DOCUMENT_PATHS),
    ...REQUIRED_STATIC_INPUT_PATHS,
    ...sourcePaths,
    ...bindingPaths,
  ]);
  assert(allPaths.size === 39, `generator input path inventory must contain exactly 39 paths, observed ${allPaths.size}`);
  for (const path of allPaths) {
    canonicalRepositoryPath(path);
    if (!bytes.has(path)) bytes.set(path, await readRelative(path));
  }

  const approved = documents as BootstrapV2ApprovedDocuments;
  verifyIndexedInputs(approved, bytes);
  return { documents: approved, bytes };
}

function verifyIndexedInputs(documents: BootstrapV2ApprovedDocuments, inputBytes: ReadonlyMap<string, Uint8Array>): void {
  const index = documents.normativeIndex;
  const appendixRows = jsonArray(index.appendices, "normativeIndex.appendices").map((row, ordinal) => asJsonObject(row, `appendices[${ordinal}]`));
  const observedAppendixPaths = appendixRows.map((row) => jsonString(row.path, "appendix.path"));
  assert(JSON.stringify(observedAppendixPaths) === JSON.stringify(APPROVED_APPENDIX_PATHS), "normative appendix path inventory is not the exact approved six-file set");
  for (const row of appendixRows) {
    const path = jsonString(row.path, "appendix.path");
    const bytes = inputBytes.get(path);
    assert(bytes !== undefined, `indexed appendix bytes are missing: ${path}`);
    assert(sha256Hex(bytes) === row.rawFileSha256, `indexed appendix raw SHA-256 mismatch: ${path}`);
    const value = decodeJson(bytes, path);
    assert(sha256Hex(canonicalJsonBytes(value)) === row.rfc8785SemanticSha256, `indexed appendix RFC 8785 SHA-256 mismatch: ${path}`);
  }

  const sourceRows = jsonArray(index.normativeSources, "normativeIndex.normativeSources").map((row, ordinal) => asJsonObject(row, `normativeSources[${ordinal}]`));
  assert(sourceRows.length === 6, `normative Markdown source count mismatch: ${sourceRows.length}`);
  const sourcePaths = sourceRows.map((row) => jsonString(row.path, "normative source path"));
  assert(JSON.stringify(sourcePaths) === JSON.stringify(APPROVED_NORMATIVE_SOURCE_PATHS), "normative Markdown source path inventory is not the exact approved six-file set");
  for (const row of sourceRows) {
    const path = jsonString(row.path, "normative source path");
    const bytes = inputBytes.get(path);
    assert(bytes !== undefined, `normative Markdown source bytes are missing: ${path}`);
    assert(sha256Hex(bytes) === row.rawFileSha256, `normative Markdown source raw SHA-256 mismatch: ${path}`);
  }

  const cargo = inputBytes.get("Cargo.lock");
  const bun = inputBytes.get("bun.lock");
  assert(cargo !== undefined && sha256Hex(cargo) === index.cargoLockSha256, "Cargo.lock does not match the normative index pin");
  assert(bun !== undefined && sha256Hex(bun) === index.bunLockSha256, "bun.lock does not match the normative index pin");

  const bindingRows = jsonArray(documents.existingV1Bindings.rows, "existingV1Bindings.rows").map((row, ordinal) => asJsonObject(row, `existing binding ${ordinal}`));
  for (const row of bindingRows) {
    const path = jsonString(row.repositoryPath, "existing binding repositoryPath");
    const bytes = inputBytes.get(path);
    assert(bytes !== undefined, `existing-v1 bound schema bytes are missing: ${path}`);
    assert(sha256Hex(bytes) === row.rawFileSha256, `existing-v1 bound schema raw SHA-256 mismatch: ${path}`);
  }
}



function schemaOutputs(documents: BootstrapV2ApprovedDocuments): Map<string, Uint8Array> {
  const outputs = new Map<string, Uint8Array>();
  const rows = jsonArray(documents.schemaDefinitions.rows, "schemaDefinitions.rows").map((row, ordinal) => asJsonObject(row, `schema row ${ordinal}`));
  for (const row of rows) {
    const filename = jsonString(row.generatedFilename, `${String(row.schemaId)}.generatedFilename`);
    const path = `${BOOTSTRAP_V2_SCHEMA_ROOT}/${filename}`;
    assert(!outputs.has(path), `schema output collision: ${path}`);
    outputs.set(path, prettyJson(row.draft07Schema!));
  }
  return outputs;
}

function fixtureOutputs(documents: BootstrapV2ApprovedDocuments, model: BootstrapV2CatalogModel): Map<string, Uint8Array> {
  const outputs = new Map<string, Uint8Array>();
  const schemaRows = jsonArray(documents.schemaDefinitions.rows, "schemaDefinitions.rows").map((row, ordinal) => asJsonObject(row, `schema row ${ordinal}`));
  const rowBySchema = new Map(schemaRows.map((row) => [jsonString(row.schemaId, "schemaId"), row]));
  const corpusRows: JsonValue[] = [];
  for (const indexRow of model.generatedSchemas) {
    const schemaRow = rowBySchema.get(indexRow.schemaId);
    assert(schemaRow !== undefined, `fixture schema row is missing: ${indexRow.schemaId}`);
    const filename = jsonString(schemaRow.generatedFilename, `${indexRow.schemaId}.generatedFilename`);
    const sampleFilename = filename.replace(/\.schema\.json$/, ".valid.json");
    assert(sampleFilename !== filename, `fixture filename cannot be derived from noncanonical schema filename ${filename}`);
    const samplePath = `${BOOTSTRAP_V2_FIXTURE_ROOT}/${sampleFilename}`;
    assert(!outputs.has(samplePath), `fixture output collision: ${samplePath}`);
    const sample = synthesizeDraft07Instance(schemaRow.draft07Schema!);
    const sampleBytes = prettyJson(sample);
    outputs.set(samplePath, sampleBytes);
    corpusRows.push({
      schemaId: indexRow.schemaId,
      schemaPath: indexRow.path,
      schemaSha256: indexRow.sha256,
      samplePath,
      sampleSha256: sha256Hex(sampleBytes),
    });
  }
  const corpus: JsonObject = {
    schemaVersion: "chaos.bootstrap-v2-generated-schema-corpus/v1",
    validationScope: "draft07-structural-only",
    semanticAuthority: false,
    positiveSampleCount: corpusRows.length,
    rows: corpusRows,
  };
  outputs.set(BOOTSTRAP_V2_FIXTURE_INDEX_PATH, prettyJson(corpus));
  return outputs;
}

function typescriptStringLiteral(value: string): string {
  return JSON.stringify(value).replaceAll("\u2028", "\\u2028").replaceAll("\u2029", "\\u2029");
}

function renderTypescriptRegistry(catalogBytes: Uint8Array, model: BootstrapV2CatalogModel): Uint8Array {
  const catalogText = TEXT_DECODER.decode(catalogBytes);
  const text = `// Generated by bun scripts/generate-chaos-aimock-bootstrap-v2-schemas.ts.\n// Embedded metadata and existing-v1 schema content; do not edit this file directly.\nexport const CHAOS_AIMOCK_BOOTSTRAP_V2_CATALOG_JSON = ${typescriptStringLiteral(catalogText)} as const;\nexport const CHAOS_AIMOCK_BOOTSTRAP_V2_CATALOG_SHA256 = "${sha256Hex(catalogBytes)}" as const;\nexport const CHAOS_AIMOCK_BOOTSTRAP_V2_CATALOG_BYTE_LENGTH = ${catalogBytes.byteLength} as const;\nexport const CHAOS_AIMOCK_BOOTSTRAP_V2_GENERATED_SCHEMAS = ${JSON.stringify(model.generatedSchemas, null, 2)} as const;\nexport const CHAOS_AIMOCK_BOOTSTRAP_V2_REGISTRATIONS = ${JSON.stringify(model.registrations, null, 2)} as const;\nexport const CHAOS_AIMOCK_BOOTSTRAP_V2_EXISTING_V1_BINDINGS = ${JSON.stringify(model.existingV1Bindings, null, 2)} as const;\nexport const CHAOS_AIMOCK_BOOTSTRAP_V2_DISPATCH = ${JSON.stringify(model.dispatch, null, 2)} as const;\n`;
  return TEXT_ENCODER.encode(text);
}

function rustString(value: string): string {
  return JSON.stringify(value);
}

function rustOption(value: string | null): string {
  return value === null ? "None" : `Some(${rustString(value)})`;
}

function renderRustRegistry(catalogBytes: Uint8Array, model: BootstrapV2CatalogModel): Uint8Array {
  const schemaRows = model.generatedSchemas
    .map(
      (row) => `    BootstrapV2GeneratedSchemaIndexRow { registration_id: ${rustString(row.registrationId)}, schema_id: ${rustString(row.schemaId)}, path: ${rustString(row.path)}, sha256: ${rustString(row.sha256)}, direct_semantic_validator_ids: &[${row.directSemanticValidatorIds.map(rustString).join(", ")}] },`,
    )
    .join("\n");
  const registrationRows = model.registrations
    .map(
      (row) => `    BootstrapV2RegistrationIndexRow { registration_id: ${rustString(row.registrationId)}, classification: ${rustString(row.classification)}, schema_id: ${rustOption(row.schemaId)}, generated_path: ${rustOption(row.generatedPath)}, validation_mode: ${rustString(row.validationMode)}, direct_semantic_validator_ids: &[${row.directSemanticValidatorIds.map(rustString).join(", ")}] },`,
    )
    .join("\n");
  const existingV1BindingRows = model.existingV1Bindings
    .map(
      (row) => `    BootstrapV2ExistingV1BindingIndexRow { binding_id: ${rustString(row.bindingId)}, schema_id: ${rustString(row.schemaId)}, repository_path: ${rustString(row.repositoryPath)}, raw_file_sha256: ${rustString(row.rawFileSha256)}, content: include_str!(${rustString(`../../../${row.repositoryPath}`)}) },`,
    )
    .join("\n");
  const dispatchRows = model.dispatch.map((row) => `    (${rustString(row.dispatchKey)}, ${rustString(row.registrationId)}),`).join("\n");
  const text = `// Generated by bun scripts/generate-chaos-aimock-bootstrap-v2-schemas.ts.\n// Embedded metadata and existing-v1 schema content; do not edit this file directly.\n#![allow(dead_code)]\n#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub struct BootstrapV2GeneratedSchemaIndexRow {\n    pub registration_id: &'static str,\n    pub schema_id: &'static str,\n    pub path: &'static str,\n    pub sha256: &'static str,\n    pub direct_semantic_validator_ids: &'static [&'static str],\n}\n\n#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub struct BootstrapV2RegistrationIndexRow {\n    pub registration_id: &'static str,\n    pub classification: &'static str,\n    pub schema_id: Option<&'static str>,\n    pub generated_path: Option<&'static str>,\n    pub validation_mode: &'static str,\n    pub direct_semantic_validator_ids: &'static [&'static str],\n}\n\n#[derive(Clone, Copy, Debug, Eq, PartialEq)]\npub struct BootstrapV2ExistingV1BindingIndexRow {\n    pub binding_id: &'static str,\n    pub schema_id: &'static str,\n    pub repository_path: &'static str,\n    pub raw_file_sha256: &'static str,\n    pub content: &'static str,\n}\n\npub const CHAOS_AIMOCK_BOOTSTRAP_V2_CATALOG_JSON: &str =\n    include_str!("../aimock-bootstrap-v2-schema-catalog.json");\npub const CHAOS_AIMOCK_BOOTSTRAP_V2_CATALOG_SHA256: &str =\n    "${sha256Hex(catalogBytes)}";\npub const CHAOS_AIMOCK_BOOTSTRAP_V2_CATALOG_BYTE_LENGTH: usize = ${catalogBytes.byteLength};\npub const CHAOS_AIMOCK_BOOTSTRAP_V2_GENERATED_SCHEMAS: &[BootstrapV2GeneratedSchemaIndexRow] = &[\n${schemaRows}\n];\npub const CHAOS_AIMOCK_BOOTSTRAP_V2_REGISTRATIONS: &[BootstrapV2RegistrationIndexRow] = &[\n${registrationRows}\n];\npub const CHAOS_AIMOCK_BOOTSTRAP_V2_EXISTING_V1_BINDINGS: &[BootstrapV2ExistingV1BindingIndexRow] = &[\n${existingV1BindingRows}\n];\npub const CHAOS_AIMOCK_BOOTSTRAP_V2_DISPATCH: &[(&str, &str)] = &[\n${dispatchRows}\n];\n`;
  return TEXT_ENCODER.encode(text);
}

function manifestBytes(outputs: ReadonlyMap<string, Uint8Array>, inputBytes: ReadonlyMap<string, Uint8Array>): Uint8Array {
  const generatedFiles: GeneratedFileRow[] = [];
  for (const [path, bytes] of outputs) {
    if (path === BOOTSTRAP_V2_MANIFEST_PATH) continue;
    let fileClass: GeneratedFileRow["class"];
    if (path.startsWith(`${BOOTSTRAP_V2_SCHEMA_ROOT}/`)) fileClass = "schema";
    else if (path === BOOTSTRAP_V2_NATIVE_CATALOG_PATH) fileClass = "native-catalog";
    else if (path === BOOTSTRAP_V2_TS_REGISTRY_PATH || path === BOOTSTRAP_V2_RUST_REGISTRY_PATH) fileClass = "registry";
    else if (path.startsWith(`${BOOTSTRAP_V2_FIXTURE_ROOT}/`)) fileClass = "generated-fixture";
    else fail(`manifest cannot classify generated output ${path}`);
    generatedFiles.push({ path, class: fileClass, sha256: sha256Hex(bytes) });
  }
  const sortedGeneratedFiles = strictSort(generatedFiles, (row) => row.path);
  assert(new Set(sortedGeneratedFiles.map((row) => row.path)).size === sortedGeneratedFiles.length, "manifest generated file paths are not unique");

  const generatorInputs = strictSort(
    [...inputBytes].map(([path, bytes]): GeneratorInputRow => ({ path, sha256: sha256Hex(bytes) })),
    (row) => row.path,
  );
  assert(new Set(generatorInputs.map((row) => row.path)).size === generatorInputs.length, "manifest generator input paths are not unique");
  const manifest: JsonObject = {
    schemaVersion: "chaos.bootstrap-v2-contract-foundation-manifest/v1",
    generatedFiles: sortedGeneratedFiles as unknown as JsonValue,
    generatorInputs: generatorInputs as unknown as JsonValue,
    generatorInputSetSha256: sha256Hex(canonicalJsonBytes(generatorInputs as unknown as JsonValue)),
  };
  return prettyJson(manifest);
}

async function expectedOutputs(documents: BootstrapV2ApprovedDocuments, inputBytes: ReadonlyMap<string, Uint8Array>): Promise<Map<string, Uint8Array>> {
  const outputs = schemaOutputs(documents);
  const model = buildBootstrapV2CatalogModel(documents, outputs, inputBytes);
  const catalogBytes = canonicalJsonBytes(model.catalog);
  outputs.set(BOOTSTRAP_V2_NATIVE_CATALOG_PATH, catalogBytes);
  outputs.set(BOOTSTRAP_V2_TS_REGISTRY_PATH, renderTypescriptRegistry(catalogBytes, model));
  outputs.set(BOOTSTRAP_V2_RUST_REGISTRY_PATH, renderRustRegistry(catalogBytes, model));
  for (const [path, bytes] of fixtureOutputs(documents, model)) outputs.set(path, bytes);
  outputs.set(BOOTSTRAP_V2_MANIFEST_PATH, manifestBytes(outputs, inputBytes));
  return outputs;
}

// Filesystem trust boundary for generated outputs.
//
// Enforced:
// - Every path this script opens, lists, or unlinks is checked for symbolic-link
//   components and realpath containment against ROOT before access.
// - Every opened descriptor is fstat-verified to be a regular file; FIFOs, sockets,
//   devices, and directories are each rejected with a specific message. Inputs open
//   O_NONBLOCK so a FIFO cannot stall the open before that check runs.
// - The opened descriptor's dev/ino must match the pre-open lstat component walk,
//   binding the walk to the actual opened object.
// - Temporary files use unique unpredictable names in the .<pid>-<32-hex>.tmp shape
//   and are published via atomic rename.
// - The published path's dev/ino/size is verified against the temporary descriptor's
//   fstat after rename.
// - Recognized temporary orphans (matching the .<pid>-<32-hex>.tmp pattern) are
//   reported as a distinct failure in --check mode and reconciled (unlinked with a
//   directory fsync) in write mode.
//
// Directory ownership, which is why extra-entry handling is asymmetric: the schema and
// fixture roots are owned exclusively by this generator, so they are inventoried
// recursively and any unrecognized entry fails closed. The catalog, registry, and
// manifest each live in a directory shared with unrelated repository files, so only
// their exact declared paths and recognized temporaries are in scope there; treating
// unrecognized siblings as errors would reject the repository's own sources.
//
// Not prevented: a time-of-check-to-time-of-use race. Every check above resolves a
// pathname, and the kernel resolves that pathname again when the following syscall runs,
// so another process running as the same user can change what the path points at in
// between — typically by swapping a directory for a symlink. The window exists wherever
// this script acts on a path it checked earlier: when publishing an output, and equally
// in the orphan scan, whose unlink and directory fsync run after their containment check.
//
// Comparing the published file's identity (device and inode) against the temporary's
// narrows the publication case but does not close it. It catches a swap that makes the
// output land on a different file, and misses any swap where the output still lands on
// the same file. Two ways to achieve that: move the checked directory and leave a symlink
// to it behind, or hard-link the temporary into an external directory before swapping the
// parent, so the rename resolves through the symlink onto that same file. So the accurate
// statement is that this comparison detects no substitution that preserves file identity.
//
// Closing this needs descriptor-relative syscalls throughout — openat, renameat,
// unlinkat — which Node does not expose and which are out of scope for a build-time
// generator. The residual grants no authority: it requires a same-UID process that
// already holds write and delete authority over every path this script can touch.
async function ensureSafeOutputParent(path: string): Promise<void> {
  canonicalRepositoryPath(path);
  const parentPath = dirname(path);
  let current = ROOT;
  for (const segment of parentPath.split("/")) {
    current = resolve(current, segment);
    try {
      const status = await lstat(current);
      assert(!status.isSymbolicLink() && status.isDirectory(), `output parent contains a symlink or non-directory component: ${path}`);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      // Prove the missing component's own parent is still contained before creating anything,
      // so a raced ancestor cannot cause a directory to be created outside ROOT and rejected
      // only afterwards.
      await assertContainedDirectory(relative(ROOT, dirname(current)));
      try {
        await mkdir(current);
      } catch (mkdirError) {
        if ((mkdirError as NodeJS.ErrnoException).code !== "EEXIST") throw mkdirError;
      }
      const created = await lstat(current);
      assert(!created.isSymbolicLink() && created.isDirectory(), `output parent creation resolved through a symlink: ${path}`);
    }
  }
  const rootRealPath = await realpath(ROOT);
  const parentRealPath = await realpath(resolve(ROOT, parentPath));
  assert(parentRealPath === resolve(rootRealPath, parentPath), `output parent resolves outside ROOT: ${path}`);
}

async function assertSafeOutputTarget(path: string): Promise<void> {
  await assertNoSymlinkComponents(path, true);
  try {
    const status = await lstat(canonicalRepositoryPath(path));
    assert(!status.isSymbolicLink(), `output target is a symbolic link: ${path}`);
    assert(status.isFile(), `output target is not a regular file: ${path}`);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
}

async function atomicWriteRelative(path: string, bytes: Uint8Array): Promise<void> {
  await ensureSafeOutputParent(path);
  await assertSafeOutputTarget(path);
  const temporaryName = `.${process.pid}-${randomBytes(16).toString("hex")}.tmp`;
  const temporaryRelative = `${dirname(path)}/${temporaryName}`;
  const temporaryAbsolute = canonicalRepositoryPath(temporaryRelative);
  const targetAbsolute = canonicalRepositoryPath(path);
  let handle: FileHandle | undefined;
  let temporaryCreated = false;
  try {
    handle = await open(
      temporaryAbsolute,
      constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
      0o600,
    );
    temporaryCreated = true;
    await handle.writeFile(bytes);
    await handle.sync();
    const temporaryStats = await handle.stat({ bigint: true });
    assert(temporaryStats.isFile(), `temporary output is not a regular file: ${path}`);
    assert(temporaryStats.size === BigInt(bytes.byteLength), `temporary output size changed before publication: ${path}`);
    await ensureSafeOutputParent(path);
    await assertSafeOutputTarget(path);
    await rename(temporaryAbsolute, targetAbsolute);
    temporaryCreated = false;
    const publishedStats = await lstat(targetAbsolute, { bigint: true });
    assert(
      publishedStats.dev === temporaryStats.dev &&
        publishedStats.ino === temporaryStats.ino &&
        publishedStats.size === temporaryStats.size,
      `published output identity does not match its temporary descriptor: ${path}`,
    );
  } finally {
    if (handle !== undefined) await handle.close();
    if (temporaryCreated) {
      try {
        await unlink(temporaryAbsolute);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
    }
  }
}

async function listFiles(relativeRoot: string): Promise<string[]> {
  const absoluteRoot = canonicalRepositoryPath(relativeRoot);
  await assertNoSymlinkComponents(relativeRoot, true);
  const result: string[] = [];
  const walk = async (absoluteDirectory: string, relativeDirectory: string): Promise<void> => {
    let entries;
    try {
      entries = await readdir(absoluteDirectory, { withFileTypes: true });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
      throw error;
    }
    for (const entry of entries) {
      const absolutePath = resolve(absoluteDirectory, entry.name);
      const relativePath = `${relativeDirectory}/${entry.name}`;
      if (entry.isSymbolicLink()) fail(`generated output path contains a symbolic link: ${relativePath}`);
      // Directories are reported as observed paths in their own right. Recursing alone would
      // let an empty directory contribute no entry and so escape the expected-path comparison.
      if (entry.isDirectory()) {
        result.push(relativePath);
        await walk(absolutePath, relativePath);
      } else if (entry.isFile()) result.push(relativePath);
      else fail(`generated output root contains a non-file entry: ${relativePath}`);
    }
  };
  await walk(absoluteRoot, relativeRoot);
  return result.sort();
}

async function verifyNoExtraOutputs(outputs: ReadonlyMap<string, Uint8Array>): Promise<void> {
  const expected = new Set(outputs.keys());
  const observed = [
    ...(await listFiles(BOOTSTRAP_V2_SCHEMA_ROOT)),
    ...(await listFiles(BOOTSTRAP_V2_FIXTURE_ROOT)),
  ];
  for (const exactPath of [BOOTSTRAP_V2_NATIVE_CATALOG_PATH, BOOTSTRAP_V2_TS_REGISTRY_PATH, BOOTSTRAP_V2_RUST_REGISTRY_PATH, BOOTSTRAP_V2_MANIFEST_PATH]) {
    try {
      await readRelative(exactPath);
      observed.push(exactPath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
  }
  for (const path of observed) assert(expected.has(path), `unexpected generated output exists: ${path}`);
}

/**
 * The set of directories that can hold a generator temporary file, derived from the
 * output paths themselves. atomicWriteRelative creates its temporary in dirname(path)
 * for each output it publishes, so the dirname of every output key is exactly the set
 * of temporary-bearing directories. Deriving the scan set from the same output map that
 * drives the writes keeps the two structurally bound together: a future output added to
 * a new directory is scanned there automatically, with no hand-maintained list that can
 * drift out of sync and leave crash-residue temporaries unscanned.
 */
function temporaryBearingDirectories(outputs: ReadonlyMap<string, Uint8Array>): Set<string> {
  const directories = new Set<string>();
  for (const path of outputs.keys()) directories.add(dirname(path));
  return directories;
}

/**
 * Proves a temporary-bearing directory lies inside ROOT before it is read from or mutated.
 * The orphan paths come from directory listings rather than from the declared output set, so
 * they are resolved here under the same symlink-component and realpath containment rules the
 * publication path applies. Without this, a substituted directory symlink would redirect the
 * unlink and fsync below to an external target, mutating outside ROOT before any later check
 * could reject it.
 */
async function assertContainedDirectory(relativeDirectory: string): Promise<void> {
  if (relativeDirectory === "") return;
  canonicalRepositoryPath(relativeDirectory);
  let current = ROOT;
  for (const segment of relativeDirectory.split("/")) {
    current = resolve(current, segment);
    let status;
    try {
      status = await lstat(current);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
      throw error;
    }
    assert(!status.isSymbolicLink(), `temporary-bearing directory contains a symbolic-link component: ${relativeDirectory}`);
    assert(status.isDirectory(), `temporary-bearing directory component is not a directory: ${relativeDirectory}`);
  }
  const rootRealPath = await realpath(ROOT);
  const directoryRealPath = await realpath(resolve(ROOT, relativeDirectory));
  assert(
    directoryRealPath === resolve(rootRealPath, relativeDirectory),
    `temporary-bearing directory resolves outside ROOT: ${relativeDirectory}`,
  );
}

async function scanTemporaryOrphans(directories: Iterable<string>): Promise<string[]> {
  const orphans: string[] = [];
  for (const relativeDirectory of directories) {
    await assertContainedDirectory(relativeDirectory);
    const absoluteDirectory = canonicalRepositoryPath(relativeDirectory);
    let entries: string[];
    try {
      entries = await readdir(absoluteDirectory);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") continue;
      throw error;
    }
    for (const name of entries) {
      if (TEMPORARY_NAME_PATTERN.test(name)) orphans.push(`${relativeDirectory}/${name}`);
    }
  }
  return orphans.sort();
}

async function assertNoTemporaryOrphans(outputs: ReadonlyMap<string, Uint8Array>): Promise<void> {
  const orphans = await scanTemporaryOrphans(temporaryBearingDirectories(outputs));
  assert(orphans.length === 0, `recognized temporary orphan present: ${orphans.join(", ")}`);
}

async function reconcileTemporaryOrphans(outputs: ReadonlyMap<string, Uint8Array>): Promise<void> {
  const orphans = await scanTemporaryOrphans(temporaryBearingDirectories(outputs));
  const directoriesToSync = new Set<string>();
  for (const orphanRelative of orphans) {
    const orphanAbsolute = canonicalRepositoryPath(orphanRelative);
    await unlink(orphanAbsolute);
    directoriesToSync.add(dirname(orphanAbsolute));
  }
  for (const directory of directoriesToSync) {
    const dirHandle = await open(directory, constants.O_RDONLY);
    try {
      await dirHandle.sync();
    } finally {
      await dirHandle.close();
    }
  }
}

async function checkOutputs(outputs: ReadonlyMap<string, Uint8Array>): Promise<void> {
  await assertNoTemporaryOrphans(outputs);
  await verifyNoExtraOutputs(outputs);
  for (const [path, expected] of outputs) {
    let actual: Uint8Array;
    try {
      actual = await readRelative(path);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") fail(`generated output is missing: ${path}`);
      throw error;
    }
    assert(actual.byteLength === expected.byteLength && actual.every((byte, index) => byte === expected[index]), `generated output drift: ${path}`);
  }
}

async function writeOutputs(outputs: ReadonlyMap<string, Uint8Array>): Promise<void> {
  await reconcileTemporaryOrphans(outputs);
  await verifyNoExtraOutputs(outputs);
  for (const [path, bytes] of outputs) await atomicWriteRelative(path, bytes);
}

async function main(): Promise<void> {
  const arguments_ = process.argv.slice(2);
  assert(arguments_.length === 0 || (arguments_.length === 1 && arguments_[0] === "--check"), "usage: bun scripts/generate-chaos-aimock-bootstrap-v2-schemas.ts [--check]");
  const loaded = await loadApprovedInputs();
  const outputs = await expectedOutputs(loaded.documents, loaded.bytes);
  if (arguments_[0] === "--check") await checkOutputs(outputs);
  else await writeOutputs(outputs);
  console.log(`${arguments_[0] === "--check" ? "verified" : "generated"} ${outputs.size} Bootstrap-v2 F1 files`);
}

await main();
