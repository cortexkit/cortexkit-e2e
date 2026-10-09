import { mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";

import Ajv, { type AnySchema, type ValidateFunction } from "ajv";

import {
  canonicalJson,
  sha256Hex,
  synthesizeDraft07Instance,
  type JsonObject,
  type JsonValue,
} from "./aimock-bootstrap-v2-schema-catalog.js";
import type { BootstrapV2ParityErrorCode } from "../src/chaos/aimock-bootstrap-v2-schema.js";

const ROOT = resolve(import.meta.dir, "..");
const TEXT_ENCODER = new TextEncoder();

export const BOOTSTRAP_V2_FRAME_FIXTURE_ROOT = "fixtures/chaos-wire/bootstrap-v2-frames";
export const BOOTSTRAP_V2_FRAME_MANIFEST_PATH = `${BOOTSTRAP_V2_FRAME_FIXTURE_ROOT}/manifest.v1.json`;

const CATALOG_PATH = "docs/chaos-aimock-bootstrap-v2-normative/catalog-registrations.v1.json";
const SCHEMA_DEFINITIONS_PATH = "docs/chaos-aimock-bootstrap-v2-normative/schema-definitions.v1.json";
const EXISTING_BINDINGS_PATH = "docs/chaos-aimock-bootstrap-v2-normative/existing-v1-bindings.v1.json";
const VALIDATION_ERRORS_PATH = "docs/chaos-aimock-bootstrap-v2-normative/validation-errors.v1.json";
const HAND_AUTHORED_ROOT = `${BOOTSTRAP_V2_FRAME_FIXTURE_ROOT}/hand-authored-v1`;

/**
 * The generic Draft-07 synthesizer cannot construct instances for these existing
 * schemas. Each fixed payload records the route and schema construct that require it.
 */
const EXPECTED_HAND_AUTHORED_PAYLOAD_COUNT = 15;

const HAND_AUTHORED_PAYLOADS = [
  {
    schemaId: "chaos.artifact-manifest/v1",
    filename: "artifact-manifest.v1.json",
    provenance: "Positive evidence for CampaignManifestMember|chaos.artifact-manifest/v1|ExactSourceJson: #/definitions/sha256 uses the ^[a-f0-9]{64}$ pattern, for which the generic Draft-07 synthesizer has no approved witness.",
  },
  {
    schemaId: "chaos.campaign-provenance-admission/v1",
    filename: "campaign-provenance-admission.v1.json",
    provenance: "Positive evidence for CampaignManifestMember|chaos.campaign-provenance-admission/v1|ExactSourceJson: payloadSha256 uses the ^[a-f0-9]{64}$ pattern, for which the generic Draft-07 synthesizer has no approved witness.",
  },
  {
    schemaId: "chaos.campaign-lifecycle/v1",
    filename: "campaign-lifecycle.v1.json",
    provenance: "Positive evidence for CampaignAdmitted|chaos.campaign-admitted-recipe/v2|CanonicalJson at /payload/record/signedFrame/signedRecipe/declaredLifecycle, PreLockSessionHello|chaos.pre-lock-session-hello/v2|CanonicalJson at /payload/campaignLifecycle, and PreMarkerAuthorityBundle|chaos.pre-marker-authority-bundle/v2|CanonicalJson at /payload/declaredLifecycle: campaignId uses the ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ pattern, for which the generic Draft-07 synthesizer has no approved witness.",
  },
  {
    schemaId: "chaos.campaign-provenance-payload/v1",
    filename: "campaign-provenance-payload.v1.json",
    provenance: "Positive evidence for CampaignManifestMember|chaos.campaign-provenance-admission/v1|ExactSourceJson at /payload/payloadBase64: githubReleaseEvidenceSha256 references #/definitions/sha256, whose ^[a-f0-9]{64}$ pattern has no generic Draft-07 synthesizer witness.",
  },
  {
    schemaId: "chaos.checkout-record/v1",
    filename: "checkout-record.v1.json",
    provenance: "Positive evidence for CampaignManifestMember|chaos.checkout-record/v1|ExactSourceJson: checkouts.items.sourceRepository uses the ^https:// pattern, for which the generic Draft-07 synthesizer has no approved witness.",
  },
  {
    schemaId: "chaos.network-allowlist/v1",
    filename: "network-allowlist.v1.json",
    provenance: "Positive evidence for CampaignManifestMember|chaos.network-allowlist/v1|ExactSourceJson: denyOnlyPreflight.selectorSha256 references #/definitions/sha256, whose ^[a-f0-9]{64}$ pattern has no generic Draft-07 synthesizer witness.",
  },
  {
    schemaId: "chaos.network-compiler-input/v1",
    filename: "network-compiler-input.v1.json",
    provenance: "Positive evidence for CampaignManifestMember|chaos.network-compiler-input/v1|ExactSourceJson: roles.controller.podIp references #/definitions/ip, whose ^[0-9a-fA-F:.]+$ pattern has no generic Draft-07 synthesizer witness.",
  },
  {
    schemaId: "chaos.network-forbidden/v1",
    filename: "network-forbidden.v1.json",
    provenance: "Positive evidence for CampaignManifestMember|chaos.network-forbidden/v1|ExactSourceJson: wrongIdentityProbes.items is an unconstrained type: object schema without properties, which the generic Draft-07 synthesizer requires before it can construct an object.",
  },
  {
    schemaId: "chaos.release-manifest/v1",
    filename: "release-manifest.v1.json",
    provenance: "Positive evidence for CampaignManifestMember|chaos.release-manifest/v1|ExactSourceJson: runtimeImagePolicySha256 references #/definitions/sha256, whose ^[a-f0-9]{64}$ pattern has no generic Draft-07 synthesizer witness.",
  },
  {
    schemaId: "chaos.runtime-image-policy/v1",
    filename: "runtime-image-policy.v1.json",
    provenance: "Positive evidence for CampaignManifestMember|chaos.runtime-image-policy/v1|ExactSourceJson: release.workflowPath uses the ^\\.github/workflows/[A-Za-z0-9_.-]+\\.ya?ml$ pattern, for which the generic Draft-07 synthesizer has no approved witness.",
  },
  {
    schemaId: "chaos.scenario-catalog/v1",
    filename: "scenario-catalog.v1.json",
    provenance: "Positive evidence for CampaignManifestMember|chaos.scenario-catalog/v1|ExactSourceJson: scenarios.items.templateSha256 uses the ^[a-f0-9]{64}$ pattern, for which the generic Draft-07 synthesizer has no approved witness.",
  },
  {
    schemaId: "chaos.source-lock/v1",
    filename: "source-lock.v1.json",
    provenance: "Positive evidence for CampaignManifestMember|chaos.source-lock/v1|ExactSourceJson: runtimeImagePolicySha256 references #/definitions/sha256, whose ^[a-f0-9]{64}$ pattern has no generic Draft-07 synthesizer witness.",
  },
  {
    schemaId: "chaos.workload-catalog/v1",
    filename: "workload-catalog.v1.json",
    provenance: "Positive evidence for CampaignManifestMember|chaos.workload-catalog/v1|ExactSourceJson: workloads.items.id uses the ^[a-z0-9][a-z0-9._-]*$ pattern, for which the generic Draft-07 synthesizer has no approved witness.",
  },
  {
    schemaId: "chaos.aimock-freshness-lease/v1",
    filename: "aimock-freshness-lease.v1.json",
    provenance: "Positive evidence for ExecutorEpochAdmission|chaos.executor-epoch-admission-recipe/v2|CanonicalJson at /payload/record/signedFrame/signedRecipe/freshness/lease and PreLeaseEvidence|chaos.executor-pre-lease-admission-evidence/v2|CanonicalJson at /payload/freshness/lease: headSha256 references #/definitions/sha256, whose ^[a-f0-9]{64}$ pattern has no generic Draft-07 synthesizer witness.",
  },
  {
    schemaId: "chaos.aimock-volume-enrollment-head/v1",
    filename: "aimock-volume-enrollment-head.v1.json",
    provenance: "Positive evidence for VolumeEnrollmentHead|chaos.aimock-volume-enrollment-head/v1|CanonicalJson: volumeGeneration uses the ^[1-9][0-9]*$ pattern, for which the generic Draft-07 synthesizer has no approved witness.",
  },
] as const;
const HAND_AUTHORED_BY_SCHEMA = new Map<string, string>(HAND_AUTHORED_PAYLOADS.map(({ schemaId, filename }) => [schemaId, filename]));

type JsonRecord = Record<string, JsonValue>;

type CatalogRoute = {
  readonly dispatchKey: string;
  readonly frameKind: string;
  readonly schemaId: string;
  readonly encoding: string;
  readonly registrationId: string;
};

type EncodedInnerRoute = {
  readonly routeKind: "AdmissionSignedFrameRecipe" | "Base64DecodedJson" | "CanonicalBytes" | "ExternalStandard" | "RunnerDurableRecipe";
  readonly logicalPath: string;
  readonly schemaId: string;
};

type Registration = {
  readonly registrationId: string;
  readonly schemaId: string | null;
  readonly encoding: string;
  readonly validationMode: string;
  readonly enclosingRoute: string;
  readonly encodedInnerRoutes: readonly EncodedInnerRoute[];
};

type ExistingBinding = {
  readonly bindingId: string;
  readonly schemaId: string;
  readonly repositoryPath: string;
  readonly rawFileSha256: string;
  readonly encoding: string;
};

type SchemaRow = {
  readonly schemaId: string;
  readonly draft07Schema: JsonObject;
};

type MaterializerInputs = {
  readonly routes: readonly CatalogRoute[];
  readonly registrationById: ReadonlyMap<string, Registration>;
  readonly registrationBySchemaId: ReadonlyMap<string, Registration>;
  readonly generatedSchemaById: ReadonlyMap<string, JsonObject>;
  readonly existingBindingBySchemaId: ReadonlyMap<string, ExistingBinding>;
  readonly frameSchema: JsonObject;
  readonly validationErrorPaths: ReadonlyMap<string, string>;
};

export interface MaterializedFrame {
  readonly registrationId: string;
  readonly frameKind: string;
  readonly schemaId: string;
  readonly encoding: string;
  readonly framePath: string;
  readonly frameBytes: Uint8Array<ArrayBuffer>;
  readonly frameValue: JsonObject;
  readonly payloadValue: JsonValue;
  readonly payloadSchema: JsonObject;
  readonly payloadSchemaSource: string;
  readonly payloadSchemaRawFileSha256: string | null;
}

export interface MaterializedAdverseFrame {
  readonly id: string;
  readonly mutation: string;
  readonly expectedErrorCode: BootstrapV2ParityErrorCode;
  readonly expectedErrorPath: string;
  readonly framePath: string;
  readonly frameBytes: Uint8Array<ArrayBuffer>;
}

export interface BootstrapV2FrameMaterialization {
  readonly outputs: ReadonlyMap<string, Uint8Array>;
  readonly frames: readonly MaterializedFrame[];
  readonly adverseFrames: readonly MaterializedAdverseFrame[];
  readonly manifest: JsonObject;
}

function fail(message: string): never {
  throw new Error(message);
}

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) fail(message);
}

function isObject(value: unknown): value is JsonRecord {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function object(value: unknown, label: string): JsonRecord {
  assert(isObject(value), `${label} must be an object`);
  return value;
}

function array(value: unknown, label: string): JsonValue[] {
  assert(Array.isArray(value), `${label} must be an array`);
  return value as JsonValue[];
}

function string(value: unknown, label: string): string {
  assert(typeof value === "string", `${label} must be a string`);
  return value;
}

function nullableString(value: unknown, label: string): string | null {
  assert(value === null || typeof value === "string", `${label} must be a string or null`);
  return value;
}

function clone<T extends JsonValue>(value: T): T {
  return structuredClone(value);
}

function canonicalBytes(value: JsonValue): Uint8Array {
  return TEXT_ENCODER.encode(canonicalJson(value));
}

function prettyBytes(value: JsonValue): Uint8Array<ArrayBuffer> {
  return TEXT_ENCODER.encode(`${JSON.stringify(value, null, 2)}\n`);
}

async function readBytes(path: string): Promise<Uint8Array> {
  return new Uint8Array(await readFile(resolve(ROOT, path)));
}

async function readJson(path: string): Promise<JsonObject> {
  return object(JSON.parse(await readFile(resolve(ROOT, path), "utf8")), path);
}

function routeFrom(value: JsonValue, label: string): CatalogRoute {
  const route = object(value, label);
  return {
    dispatchKey: string(route.dispatchKey, `${label}.dispatchKey`),
    frameKind: string(route.frameKind, `${label}.frameKind`),
    schemaId: string(route.schemaId, `${label}.schemaId`),
    encoding: string(route.encoding, `${label}.encoding`),
    registrationId: string(route.registrationId, `${label}.registrationId`),
  };
}

function encodedInnerRouteFrom(value: JsonValue, label: string): EncodedInnerRoute {
  const route = object(value, label);
  const routeKind = string(route.routeKind, `${label}.routeKind`);
  assert(
    ["AdmissionSignedFrameRecipe", "Base64DecodedJson", "CanonicalBytes", "ExternalStandard", "RunnerDurableRecipe"].includes(routeKind),
    `${label}.routeKind is not an approved encoded-inner kind`,
  );
  return {
    routeKind: routeKind as EncodedInnerRoute["routeKind"],
    logicalPath: string(route.logicalPath, `${label}.logicalPath`),
    schemaId: string(route.schemaId, `${label}.schemaId`),
  };
}

function registrationFrom(value: JsonValue, label: string): Registration {
  const registration = object(value, label);
  return {
    registrationId: string(registration.registrationId, `${label}.registrationId`),
    schemaId: nullableString(registration.schemaId, `${label}.schemaId`),
    encoding: string(registration.encoding, `${label}.encoding`),
    validationMode: string(registration.validationMode, `${label}.validationMode`),
    enclosingRoute: string(registration.enclosingRoute, `${label}.enclosingRoute`),
    encodedInnerRoutes: array(registration.encodedInnerRoutes, `${label}.encodedInnerRoutes`).map((route, index) =>
      encodedInnerRouteFrom(route, `${label}.encodedInnerRoutes[${index}]`),
    ),
  };
}

function existingBindingFrom(value: JsonValue, label: string): ExistingBinding {
  const binding = object(value, label);
  return {
    bindingId: string(binding.bindingId, `${label}.bindingId`),
    schemaId: string(binding.schemaId, `${label}.schemaId`),
    repositoryPath: string(binding.repositoryPath, `${label}.repositoryPath`),
    rawFileSha256: string(binding.rawFileSha256, `${label}.rawFileSha256`),
    encoding: string(binding.encoding, `${label}.encoding`),
  };
}

function schemaRowFrom(value: JsonValue, label: string): SchemaRow {
  const row = object(value, label);
  return {
    schemaId: string(row.schemaId, `${label}.schemaId`),
    draft07Schema: object(row.draft07Schema, `${label}.draft07Schema`),
  };
}

async function loadInputs(): Promise<MaterializerInputs> {
  const [catalogDocument, definitionsDocument, bindingsDocument, validationErrorsDocument] = await Promise.all([
    readJson(CATALOG_PATH),
    readJson(SCHEMA_DEFINITIONS_PATH),
    readJson(EXISTING_BINDINGS_PATH),
    readJson(VALIDATION_ERRORS_PATH),
  ]);

  const routes = array(catalogDocument.dispatchRoutes, "catalog.dispatchRoutes").map((route, index) => routeFrom(route, `catalog.dispatchRoutes[${index}]`));
  const registrations = array(catalogDocument.registrations, "catalog.registrations").map((registration, index) =>
    registrationFrom(registration, `catalog.registrations[${index}]`),
  );
  const schemaRows = array(definitionsDocument.rows, "schema definitions.rows").map((row, index) => schemaRowFrom(row, `schema definitions.rows[${index}]`));
  const bindings = array(bindingsDocument.rows, "existing bindings.rows").map((binding, index) => existingBindingFrom(binding, `existing bindings.rows[${index}]`));

  const registrationById = new Map(registrations.map((registration) => [registration.registrationId, registration]));
  const registrationBySchemaId = new Map<string, Registration>();
  for (const registration of registrations) {
    if (registration.schemaId === null || registration.validationMode === "PureNonSchemaValidator" || registration.validationMode === "DeferredSelectedValuesChartValidation") continue;
    assert(!registrationBySchemaId.has(registration.schemaId), `schema registration is ambiguous: ${registration.schemaId}`);
    registrationBySchemaId.set(registration.schemaId, registration);
  }
  const generatedSchemaById = new Map(schemaRows.map((row) => [row.schemaId, row.draft07Schema]));
  const existingBindingBySchemaId = new Map(bindings.map((binding) => [binding.schemaId, binding]));
  const frameSchema = generatedSchemaById.get("chaos.bootstrap-frame/v2");
  assert(frameSchema !== undefined, "frozen schema definitions omit chaos.bootstrap-frame/v2");

  const validationErrorPaths = new Map(
    array(validationErrorsDocument.errorRows, "validation errors.errorRows").map((row, index) => {
      const value = object(row, `validation errors.errorRows[${index}]`);
      return [string(value.errorCode, "validation error code"), string(value.path, "validation error path")];
    }),
  );

  return { routes, registrationById, registrationBySchemaId, generatedSchemaById, existingBindingBySchemaId, frameSchema, validationErrorPaths };
}

function sourceForGeneratedSchema(schemaId: string): string {
  return `${SCHEMA_DEFINITIONS_PATH}#/rows/schemaId=${schemaId}`;
}

function relativeSegments(logicalPath: string, enclosingRoute: string): string[] {
  assert(logicalPath === enclosingRoute || logicalPath.startsWith(`${enclosingRoute}/`), `${logicalPath} is outside ${enclosingRoute}`);
  const suffix = logicalPath.slice(enclosingRoute.length);
  if (suffix === "") return [];
  return suffix.slice(1).split("/").map((segment) => segment.replaceAll("~1", "/").replaceAll("~0", "~"));
}

function pointerValue(root: JsonValue, logicalPath: string, enclosingRoute: string): JsonValue {
  let value = root;
  for (const segment of relativeSegments(logicalPath, enclosingRoute)) {
    if (Array.isArray(value)) {
      assert(/^(?:0|[1-9][0-9]*)$/.test(segment), `${logicalPath} has an invalid array segment`);
      const index = Number(segment);
      assert(index < value.length, `${logicalPath} points outside an array`);
      value = value[index]!;
    } else {
      const record = object(value, logicalPath);
      assert(Object.prototype.hasOwnProperty.call(record, segment), `${logicalPath} is absent from the schema-derived object`);
      value = record[segment]!;
    }
  }
  return value;
}

function setPointerValue(root: JsonValue, logicalPath: string, enclosingRoute: string, replacement: JsonValue): void {
  const segments = relativeSegments(logicalPath, enclosingRoute);
  assert(segments.length > 0, `${logicalPath} must name a child rather than the enclosing value`);
  const parentPath = segments.slice(0, -1);
  const name = segments.at(-1)!;
  let parent = root;
  for (const segment of parentPath) {
    if (Array.isArray(parent)) {
      assert(/^(?:0|[1-9][0-9]*)$/.test(segment), `${logicalPath} has an invalid array segment`);
      parent = parent[Number(segment)]!;
    } else parent = object(parent, logicalPath)[segment]!;
  }
  if (Array.isArray(parent)) {
    assert(/^(?:0|[1-9][0-9]*)$/.test(name), `${logicalPath} has an invalid array segment`);
    const index = Number(name);
    assert(index < parent.length, `${logicalPath} points outside an array`);
    parent[index] = replacement;
  } else {
    const record = object(parent, logicalPath);
    assert(Object.prototype.hasOwnProperty.call(record, name), `${logicalPath} is absent from the schema-derived object`);
    record[name] = replacement;
  }
}

function canonicalBytesEnvelope(template: JsonValue, schemaId: string, encoding: string, bytes: Uint8Array): JsonObject {
  const envelope = clone(object(template, "canonical-bytes template"));
  for (const name of ["schemaVersion", "schemaId", "encoding", "bytesBase64", "byteLength", "sha256"]) {
    assert(Object.prototype.hasOwnProperty.call(envelope, name), `canonical-bytes template omits ${name}`);
  }
  envelope.schemaVersion = "chaos.canonical-bytes/v2";
  envelope.schemaId = schemaId;
  envelope.encoding = encoding;
  envelope.bytesBase64 = Buffer.from(bytes).toString("base64");
  envelope.byteLength = bytes.byteLength;
  envelope.sha256 = sha256Hex(bytes);
  return envelope;
}

function payloadBytes(value: JsonValue, encoding: string): Uint8Array {
  assert(encoding === "CanonicalJson" || encoding === "ExactSourceJson", `YAML payload materialization is deferred: ${encoding}`);
  return canonicalBytes(value);
}

function opaqueExternalBytes(schemaId: string): Uint8Array {
  // The registered OCI and Pod media types are opaque bytes: the enclosing
  // CanonicalBytes schema, not a profile-specific JSON structure, is authoritative here.
  return TEXT_ENCODER.encode(`bootstrap-v2 opaque ${schemaId}\n`);
}


function localReference(root: JsonObject, node: JsonObject): JsonObject | null {
  const reference = node.$ref;
  if (typeof reference !== "string" || !reference.startsWith("#/definitions/")) return null;
  const definitions = object(root.definitions, "schema definitions");
  return object(definitions[reference.slice("#/definitions/".length)], reference);
}

function matchingFrameArm(frameSchema: JsonObject, route: CatalogRoute): JsonObject {
  const arms = array(frameSchema.oneOf, "BootstrapFrame.oneOf");
  const matches = arms.filter((arm) => {
    const properties = object(object(arm, "BootstrapFrame arm").properties, "BootstrapFrame arm properties");
    return properties.frameKind !== undefined && properties.schemaId !== undefined && properties.encoding !== undefined
      && object(properties.frameKind, "frameKind").const === route.frameKind
      && object(properties.schemaId, "schemaId").const === route.schemaId
      && object(properties.encoding, "encoding").const === route.encoding;
  });
  assert(matches.length === 1, `frozen BootstrapFrame schema has ${matches.length} wrapper arms for ${route.dispatchKey}`);
  return object(matches[0]!, `BootstrapFrame arm for ${route.dispatchKey}`);
}

function errorPath(inputs: MaterializerInputs, code: string): string {
  const path = inputs.validationErrorPaths.get(code);
  assert(path !== undefined, `frozen validation errors omit ${code}`);
  return path;
}

function setPath(root: JsonValue, path: readonly string[], replacement: JsonValue): void {
  assert(path.length > 0, "a root value cannot be changed by an adverse mutation");
  let value = root;
  for (const segment of path.slice(0, -1)) value = Array.isArray(value) ? value[Number(segment)]! : object(value, "adverse path")[segment]!;
  const finalSegment = path.at(-1)!;
  if (Array.isArray(value)) value[Number(finalSegment)] = replacement;
  else object(value, "adverse path")[finalSegment] = replacement;
}

function findSchemaMutation(
  rootSchema: JsonObject,
  nodeValue: JsonValue,
  value: JsonValue,
  predicate: (node: JsonObject, candidate: JsonValue) => JsonValue | null,
  path: readonly string[] = [],
): { readonly path: readonly string[]; readonly replacement: JsonValue } | null {
  const node = object(nodeValue, "schema mutation node");
  const resolved = localReference(rootSchema, node);
  if (resolved !== null) return findSchemaMutation(rootSchema, resolved, value, predicate, path);
  const replacement = predicate(node, value);
  if (replacement !== null && path.length > 0) return { path, replacement };
  if (isObject(value) && node.properties !== undefined) {
    const properties = object(node.properties, "schema mutation properties");
    for (const [name, property] of Object.entries(properties)) {
      if (!Object.prototype.hasOwnProperty.call(value, name)) continue;
      const found = findSchemaMutation(rootSchema, property, value[name]!, predicate, [...path, name]);
      if (found !== null) return found;
    }
  }
  if (Array.isArray(value) && node.items !== undefined) {
    if (Array.isArray(node.items)) {
      for (const [index, item] of node.items.entries()) {
        if (index >= value.length) break;
        const found = findSchemaMutation(rootSchema, item, value[index]!, predicate, [...path, String(index)]);
        if (found !== null) return found;
      }
    } else {
      for (const [index, item] of value.entries()) {
        const found = findSchemaMutation(rootSchema, node.items, item, predicate, [...path, String(index)]);
        if (found !== null) return found;
      }
    }
  }
  for (const composition of ["allOf", "anyOf", "oneOf"] as const) {
    if (node[composition] === undefined) continue;
    for (const branch of array(node[composition], `schema mutation ${composition}`)) {
      const found = findSchemaMutation(rootSchema, branch, value, predicate, path);
      if (found !== null) return found;
    }
  }
  return null;
}

class FrameMaterializer {
  readonly #inputs: MaterializerInputs;
  readonly #payloadCache = new Map<string, JsonValue>();
  readonly #inProgress = new Set<string>();
  readonly #existingSchemaCache = new Map<string, JsonObject>();
  readonly #handAuthoredCache = new Map<string, JsonValue>();
  readonly #validators = new WeakMap<JsonObject, ValidateFunction>();

  constructor(inputs: MaterializerInputs) {
    this.#inputs = inputs;
  }

  #validateInstance(schema: JsonObject, value: JsonValue, label: string): void {
    let validator = this.#validators.get(schema);
    if (validator === undefined) {
      validator = new Ajv({ allErrors: true, strict: false }).compile(schema as unknown as AnySchema);
      this.#validators.set(schema, validator);
    }
    assert(validator(value), `${label} does not validate: ${JSON.stringify(validator.errors)}`);
  }

  async #schemaForRegistration(registration: Registration): Promise<{ readonly schema: JsonObject; readonly source: string; readonly rawFileSha256: string | null }> {
    assert(registration.schemaId !== null, `${registration.registrationId} has no materializable schema`);
    if (registration.validationMode === "GeneratedClosedSchema") {
      const schema = this.#inputs.generatedSchemaById.get(registration.schemaId);
      assert(schema !== undefined, `frozen schema definitions omit ${registration.schemaId}`);
      return { schema, source: sourceForGeneratedSchema(registration.schemaId), rawFileSha256: null };
    }
    if (registration.validationMode === "ExistingV1Binding") {
      const binding = this.#inputs.existingBindingBySchemaId.get(registration.schemaId);
      assert(binding !== undefined, `frozen existing-v1 bindings omit ${registration.schemaId}`);
      let schema = this.#existingSchemaCache.get(registration.schemaId);
      if (schema === undefined) {
        const bytes = await readBytes(binding.repositoryPath);
        assert(sha256Hex(bytes) === binding.rawFileSha256, `${binding.repositoryPath} no longer has the frozen rawFileSha256 for ${registration.schemaId}`);
        schema = object(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)), binding.repositoryPath);
        this.#existingSchemaCache.set(registration.schemaId, schema);
      }
      return { schema, source: binding.repositoryPath, rawFileSha256: binding.rawFileSha256 };
    }
    const postAppendCarrier =
      registration.validationMode === "PureNonSchemaValidator"
      && registration.schemaId === "chaos.canonical-bytes/v2"
      && (registration.registrationId === "wire.post-append-acceptance-carrier" || registration.registrationId === "wire.post-append-refusal-carrier");
    if (postAppendCarrier) {
      // The named schema validates the carrier envelope; the non-schema validator still owns the exact ledger bytes inside it.
      const schema = this.#inputs.generatedSchemaById.get(registration.schemaId);
      assert(schema !== undefined, `frozen schema definitions omit ${registration.schemaId}`);
      return { schema, source: sourceForGeneratedSchema(registration.schemaId), rawFileSha256: null };
    }
    fail(`${registration.registrationId} uses unsupported materialization mode ${registration.validationMode}`);
  }

  async #handAuthoredPayload(schemaId: string): Promise<JsonValue | null> {
    const filename = HAND_AUTHORED_BY_SCHEMA.get(schemaId);
    if (filename === undefined) return null;
    const cached = this.#handAuthoredCache.get(schemaId);
    if (cached !== undefined) return clone(cached);
    const path = `${HAND_AUTHORED_ROOT}/${filename}`;
    const bytes = await readBytes(path);
    const value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as JsonValue;
    this.#handAuthoredCache.set(schemaId, value);
    return clone(value);
  }

  async materializePayload(schemaId: string): Promise<JsonValue> {
    const cached = this.#payloadCache.get(schemaId);
    if (cached !== undefined) return clone(cached);
    assert(!this.#inProgress.has(schemaId), `encoded-inner schema graph is cyclic at ${schemaId}`);
    this.#inProgress.add(schemaId);
    try {
      const registration = this.#inputs.registrationBySchemaId.get(schemaId);
      assert(registration !== undefined, `catalog has no registration for encoded schema ${schemaId}`);
      assert(registration.validationMode !== "OpaqueExternalBytes", `${schemaId} is opaque and cannot be parsed as a payload`);
      const { schema } = await this.#schemaForRegistration(registration);
      const handAuthored = await this.#handAuthoredPayload(schemaId);
      let candidates: JsonValue[];
      try {
        candidates = handAuthored === null
          ? schema.oneOf === undefined
            ? [synthesizeDraft07Instance(schema)]
            : array(schema.oneOf, `${schemaId}.oneOf`).map((arm) => synthesizeDraft07Instance(schema, arm))
          : [handAuthored];
      } catch (error) {
        throw new Error(`cannot synthesize ${schemaId} from its pinned schema: ${(error as Error).message}`);
      }

      let lastError: unknown = null;
      for (const candidate of candidates) {
        try {
          const value = clone(candidate);
          for (let index = 0; index < registration.encodedInnerRoutes.length;) {
            const first = registration.encodedInnerRoutes[index]!;
            const group: EncodedInnerRoute[] = [first];
            index += 1;
            while (
              index < registration.encodedInnerRoutes.length
              && registration.encodedInnerRoutes[index]!.logicalPath === first.logicalPath
              && registration.encodedInnerRoutes[index]!.routeKind === first.routeKind
            ) group.push(registration.encodedInnerRoutes[index++]!);

            // Alternatives share one field. Catalog order makes the selected arm stable.
            const selected = group[0]!;
            const childRegistration = this.#inputs.registrationBySchemaId.get(selected.schemaId);
            assert(childRegistration !== undefined, `catalog has no child registration for ${selected.schemaId}`);
            const template = pointerValue(value, selected.logicalPath, registration.enclosingRoute);
            if (selected.routeKind === "ExternalStandard" || childRegistration.validationMode === "OpaqueExternalBytes") {
              assert(isObject(template), `${schemaId} ${selected.logicalPath} is not an opaque CanonicalBytes wrapper`);
              setPointerValue(
                value,
                selected.logicalPath,
                registration.enclosingRoute,
                canonicalBytesEnvelope(template, selected.schemaId, childRegistration.encoding, opaqueExternalBytes(selected.schemaId)),
              );
              continue;
            }

            const child = await this.materializePayload(selected.schemaId);
            const childBytes = payloadBytes(child, childRegistration.encoding);
            if (selected.routeKind === "Base64DecodedJson") {
              assert(typeof template === "string", `${selected.logicalPath} is not a schema-derived base64 string`);
              setPointerValue(value, selected.logicalPath, registration.enclosingRoute, Buffer.from(childBytes).toString("base64"));
            } else {
              assert(isObject(template), `${schemaId} ${selected.logicalPath} is not a CanonicalBytes wrapper for ${selected.routeKind}`);
              setPointerValue(
                value,
                selected.logicalPath,
                registration.enclosingRoute,
                canonicalBytesEnvelope(template, selected.schemaId, childRegistration.encoding, childBytes),
              );
            }
            if (selected.routeKind === "AdmissionSignedFrameRecipe") {
              const parent = object(value, `${schemaId} payload`);
              const childRecord = object(child, `${selected.schemaId} payload`);
              if (typeof childRecord.actionKind === "string") {
                assert(Object.prototype.hasOwnProperty.call(parent, "recordKind"), `${schemaId} has no schema-derived recordKind`);
                parent.recordKind = childRecord.actionKind;
              }
              // Some frozen child schemas do not declare actionKind. Their closed
              // parent schema remains authoritative, so this materializer leaves
              // its recordKind untouched instead of inventing a child field.
            }
          }

          this.#validateInstance(schema, value, `${schemaId} materialized payload`);
          this.#payloadCache.set(schemaId, clone(value));
          return clone(value);
        } catch (error) {
          lastError = error;
        }
      }
      throw new Error(`cannot materialize ${schemaId} from its frozen schema: ${(lastError as Error | null)?.message ?? String(lastError)}`);
    } finally {
      this.#inProgress.delete(schemaId);
    }
  }

  async materializeFrame(route: CatalogRoute): Promise<MaterializedFrame> {
    assert(route.encoding === "CanonicalJson" || route.encoding === "ExactSourceJson", `YAML dispatch route is deferred: ${route.dispatchKey}`);
    const registration = this.#inputs.registrationById.get(route.registrationId);
    assert(registration !== undefined, `dispatch route references unknown registration ${route.registrationId}`);
    assert(registration.schemaId === route.schemaId && registration.encoding === route.encoding, `dispatch route disagrees with ${route.registrationId}`);
    const payloadValue = await this.materializePayload(route.schemaId);
    const payload = payloadBytes(payloadValue, route.encoding);
    const arm = matchingFrameArm(this.#inputs.frameSchema, route);
    const frameValue = object(synthesizeDraft07Instance(this.#inputs.frameSchema, arm), `${route.dispatchKey} BootstrapFrame wrapper`);
    frameValue.schemaVersion = "chaos.bootstrap-frame/v2";
    frameValue.tag = "BootstrapFrame";
    frameValue.frameKind = route.frameKind;
    frameValue.schemaId = route.schemaId;
    frameValue.encoding = route.encoding;
    frameValue.payloadBase64 = Buffer.from(payload).toString("base64");
    frameValue.decodedLength = payload.byteLength;
    frameValue.payloadSha256 = sha256Hex(payload);
    this.#validateInstance(this.#inputs.frameSchema, frameValue, `${route.dispatchKey} BootstrapFrame wrapper`);

    const schema = await this.#schemaForRegistration(registration);
    const framePath = `${BOOTSTRAP_V2_FRAME_FIXTURE_ROOT}/frames/${route.registrationId}.frame.json`;
    return {
      registrationId: route.registrationId,
      frameKind: route.frameKind,
      schemaId: route.schemaId,
      encoding: route.encoding,
      framePath,
      frameBytes: prettyBytes(frameValue),
      frameValue,
      payloadValue,
      payloadSchema: schema.schema,
      payloadSchemaSource: schema.source,
      payloadSchemaRawFileSha256: schema.rawFileSha256,
    };
  }
}

export function serializeMaterializedBoundaryFrame(frameBytes: Uint8Array, payloadBytes: Uint8Array): Uint8Array {
  const frame = object(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(frameBytes)), "materialized BootstrapFrame");
  frame.payloadBase64 = Buffer.from(payloadBytes).toString("base64");
  frame.decodedLength = payloadBytes.byteLength;
  frame.payloadSha256 = sha256Hex(payloadBytes);
  return prettyBytes(frame);
}

function frameWithPayload(inputs: MaterializerInputs, route: MaterializedFrame, payloadValue: JsonValue): Uint8Array<ArrayBuffer> {
  const payload = payloadBytes(payloadValue, route.encoding);
  const arm = matchingFrameArm(inputs.frameSchema, {
    dispatchKey: `${route.frameKind}|${route.schemaId}|${route.encoding}`,
    frameKind: route.frameKind,
    schemaId: route.schemaId,
    encoding: route.encoding,
    registrationId: route.registrationId,
  });
  const frame = object(synthesizeDraft07Instance(inputs.frameSchema, arm), "adverse BootstrapFrame wrapper");
  frame.schemaVersion = "chaos.bootstrap-frame/v2";
  frame.tag = "BootstrapFrame";
  frame.frameKind = route.frameKind;
  frame.schemaId = route.schemaId;
  frame.encoding = route.encoding;
  frame.payloadBase64 = Buffer.from(payload).toString("base64");
  frame.decodedLength = payload.byteLength;
  frame.payloadSha256 = sha256Hex(payload);
  return prettyBytes(frame);
}

function adverseFrames(inputs: MaterializerInputs, frames: readonly MaterializedFrame[]): MaterializedAdverseFrame[] {
  assert(frames.length > 0, "cannot derive adverse frames without a valid dispatch frame");
  const reference = frames[0]!;
  const missingProperty = clone(reference.frameValue);
  delete missingProperty.payloadSha256;

  const constMutation = findSchemaMutation(
    reference.payloadSchema,
    reference.payloadSchema,
    reference.payloadValue,
    (node, value) => (node.const !== undefined && canonicalJson(node.const as JsonValue) === canonicalJson(value) ? "__wrong_const__" : null),
  );
  assert(constMutation !== null, `${reference.schemaId} has no schema-derived const to mutate`);
  const wrongConstPayload = clone(reference.payloadValue);
  setPath(wrongConstPayload, constMutation.path, constMutation.replacement);

  let rangeReference: MaterializedFrame | null = null;
  let rangeMutation: { readonly path: readonly string[]; readonly replacement: JsonValue } | null = null;
  for (const frame of frames) {
    const candidate = findSchemaMutation(
      frame.payloadSchema,
      frame.payloadSchema,
      frame.payloadValue,
      (node, value) =>
        typeof value === "number" && typeof node.maximum === "number" && node.maximum < Number.MAX_SAFE_INTEGER
          ? node.maximum + 1
          : null,
    );
    if (candidate !== null) {
      rangeReference = frame;
      rangeMutation = candidate;
      break;
    }
  }
  assert(rangeReference !== null && rangeMutation !== null, "no frozen payload schema has a safely representable upper bound to mutate");
  const outOfRangePayload = clone(rangeReference.payloadValue);
  setPath(outOfRangePayload, rangeMutation.path, rangeMutation.replacement);

  const brokenDigest = clone(reference.frameValue);
  brokenDigest.payloadSha256 = "0".repeat(64);

  const rows: Array<Omit<MaterializedAdverseFrame, "framePath">> = [
    {
      id: "missing-required-property",
      mutation: "omit payloadSha256 from the BootstrapFrame wrapper",
      expectedErrorCode: "MissingRequiredProperty",
      expectedErrorPath: errorPath(inputs, "MissingRequiredProperty"),
      frameBytes: prettyBytes(missingProperty),
    },
    {
      id: "wrong-payload-const",
      mutation: "replace one frozen payload const",
      expectedErrorCode: "SchemaConstMismatch",
      expectedErrorPath: errorPath(inputs, "SchemaConstMismatch"),
      frameBytes: frameWithPayload(inputs, reference, wrongConstPayload),
    },
    {
      id: "payload-range-overflow",
      mutation: "increase one frozen bounded payload integer past its maximum",
      expectedErrorCode: "SchemaRangeMismatch",
      expectedErrorPath: errorPath(inputs, "SchemaRangeMismatch"),
      frameBytes: frameWithPayload(inputs, rangeReference, outOfRangePayload),
    },
    {
      id: "broken-payload-digest",
      mutation: "replace the true payload digest with zeros",
      expectedErrorCode: "DigestMismatch",
      expectedErrorPath: errorPath(inputs, "DigestMismatch"),
      frameBytes: prettyBytes(brokenDigest),
    },
  ];
  return rows.map((row) => ({ ...row, framePath: `${BOOTSTRAP_V2_FRAME_FIXTURE_ROOT}/adverse/${row.id}.frame.json` }));
}

async function handAuthoredManifestRows(inputs: MaterializerInputs): Promise<JsonValue[]> {
  const rows: JsonValue[] = [];
  for (const { schemaId, filename, provenance } of HAND_AUTHORED_PAYLOADS) {
    const binding = inputs.existingBindingBySchemaId.get(schemaId);
    assert(binding !== undefined, `frozen existing-v1 binding is missing for ${schemaId}`);
    const path = `${HAND_AUTHORED_ROOT}/${filename}`;
    const bytes = await readBytes(path);
    rows.push({
      schemaId,
      path,
      rawFileSha256: sha256Hex(bytes),
      pinnedSchemaPath: binding.repositoryPath,
      pinnedSchemaRawFileSha256: binding.rawFileSha256,
      provenance,
    });
  }
  return rows;
}

function deferredYamlRoutes(inputs: MaterializerInputs): JsonValue[] {
  return inputs.routes
    .filter((route) => route.encoding === "CanonicalYaml" || route.encoding === "ExactSourceYaml")
    .map((route) => ({ dispatchKey: route.dispatchKey, frameKind: route.frameKind, schemaId: route.schemaId, encoding: route.encoding, registrationId: route.registrationId }));
}

export async function materializeBootstrapV2Frames(): Promise<BootstrapV2FrameMaterialization> {
  assert(
    HAND_AUTHORED_PAYLOADS.length === EXPECTED_HAND_AUTHORED_PAYLOAD_COUNT,
    `expected ${EXPECTED_HAND_AUTHORED_PAYLOAD_COUNT} hand-authored payload witnesses, observed ${HAND_AUTHORED_PAYLOADS.length}`,
  );
  const inputs = await loadInputs();
  const jsonRoutes = inputs.routes.filter((route) => route.encoding === "CanonicalJson" || route.encoding === "ExactSourceJson");
  assert(jsonRoutes.length === 40, `expected 40 reachable JSON dispatch routes, observed ${jsonRoutes.length}`);
  const materializer = new FrameMaterializer(inputs);
  const frames: MaterializedFrame[] = [];
  for (const route of jsonRoutes) frames.push(await materializer.materializeFrame(route));
  const adverse = adverseFrames(inputs, frames);
  const outputs = new Map<string, Uint8Array>();
  for (const frame of frames) outputs.set(frame.framePath, frame.frameBytes);
  for (const frame of adverse) outputs.set(frame.framePath, frame.frameBytes);

  const manifest: JsonObject = {
    schemaVersion: "chaos.bootstrap-v2-frame-materialization/v1",
    frameSchemaId: "chaos.bootstrap-frame/v2",
    frameSchemaSource: sourceForGeneratedSchema("chaos.bootstrap-frame/v2"),
    reachableJsonRouteCount: frames.length,
    deferredYamlRoutes: deferredYamlRoutes(inputs),
    handAuthoredPayloads: await handAuthoredManifestRows(inputs),
    frames: frames.map((frame) => ({
      registrationId: frame.registrationId,
      dispatchKey: `${frame.frameKind}|${frame.schemaId}|${frame.encoding}`,
      frameKind: frame.frameKind,
      schemaId: frame.schemaId,
      encoding: frame.encoding,
      framePath: frame.framePath,
      frameSha256: sha256Hex(frame.frameBytes),
      payloadSha256: sha256Hex(payloadBytes(frame.payloadValue, frame.encoding)),
      payloadSchemaSource: frame.payloadSchemaSource,
      payloadSchemaRawFileSha256: frame.payloadSchemaRawFileSha256,
      wrapperDerivedFromSchemaId: "chaos.bootstrap-frame/v2",
    })),
    adverseFrames: adverse.map((frame) => ({
      id: frame.id,
      mutation: frame.mutation,
      framePath: frame.framePath,
      frameSha256: sha256Hex(frame.frameBytes),
      expectedRejection: { code: frame.expectedErrorCode, path: frame.expectedErrorPath },
    })),
  };
  outputs.set(BOOTSTRAP_V2_FRAME_MANIFEST_PATH, prettyBytes(manifest));
  return { outputs, frames, adverseFrames: adverse, manifest };
}

async function listGeneratedFixtureFiles(): Promise<string[]> {
  const result: string[] = [];
  const walk = async (directory: string): Promise<void> => {
    for (const entry of await readdir(resolve(ROOT, directory), { withFileTypes: true })) {
      const path = `${directory}/${entry.name}`;
      if (path === HAND_AUTHORED_ROOT) continue;
      if (entry.isDirectory()) await walk(path);
      else if (entry.isFile()) result.push(path);
      else fail(`frame fixture root contains a non-file entry: ${path}`);
    }
  };
  await walk(BOOTSTRAP_V2_FRAME_FIXTURE_ROOT);
  return result.sort();
}

async function checkOutputs(outputs: ReadonlyMap<string, Uint8Array>): Promise<void> {
  const expectedPaths = [...outputs.keys()].sort();
  const actualPaths = await listGeneratedFixtureFiles();
  assert(JSON.stringify(actualPaths) === JSON.stringify(expectedPaths), `frame fixture inventory drift: ${JSON.stringify(actualPaths)}`);
  for (const [path, expected] of outputs) {
    const actual = await readBytes(path);
    assert(actual.byteLength === expected.byteLength && actual.every((byte, index) => byte === expected[index]), `frame fixture drift: ${path}`);
  }
}

async function writeOutputs(outputs: ReadonlyMap<string, Uint8Array>): Promise<void> {
  const expectedPaths = [...outputs.keys()].sort();
  try {
    const actualPaths = await listGeneratedFixtureFiles();
    if (actualPaths.length > 0) {
      assert(JSON.stringify(actualPaths) === JSON.stringify(expectedPaths), `frame fixture inventory drift: ${JSON.stringify(actualPaths)}`);
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  for (const [path, bytes] of outputs) {
    await mkdir(dirname(resolve(ROOT, path)), { recursive: true });
    await writeFile(resolve(ROOT, path), bytes);
  }
}

async function main(): Promise<void> {
  const arguments_ = process.argv.slice(2);
  assert(arguments_.length === 0 || (arguments_.length === 1 && arguments_[0] === "--check"), "usage: bun scripts/materialize-chaos-aimock-bootstrap-v2-frames.ts [--check]");
  const materialization = await materializeBootstrapV2Frames();
  if (arguments_[0] === "--check") await checkOutputs(materialization.outputs);
  else await writeOutputs(materialization.outputs);
  console.log(`${arguments_[0] === "--check" ? "verified" : "generated"} ${materialization.frames.length} Bootstrap-v2 frames and ${materialization.adverseFrames.length} adverse frames`);
}

if (import.meta.main) await main();
