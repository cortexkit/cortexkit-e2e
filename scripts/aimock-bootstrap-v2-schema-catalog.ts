import { createHash } from "node:crypto";

export type JsonPrimitive = null | boolean | number | string;
export type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };
export type JsonObject = { [key: string]: JsonValue };

export interface BootstrapV2ApprovedDocuments {
  readonly normativeIndex: JsonObject;
  readonly catalogRegistrations: JsonObject;
  readonly schemaDefinitions: JsonObject;
  readonly validationErrors: JsonObject;
  readonly capsCounts: JsonObject;
  readonly existingV1Bindings: JsonObject;
  readonly parityAbi: JsonObject;
}

export interface BootstrapV2GeneratedSchemaIndexRow {
  readonly registrationId: string;
  readonly schemaId: string;
  readonly path: string;
  readonly sha256: string;
  readonly directSemanticValidatorIds: readonly string[];
}

export interface BootstrapV2RegistrationIndexRow {
  readonly registrationId: string;
  readonly classification: string;
  readonly schemaId: string | null;
  readonly generatedPath: string | null;
  readonly validationMode: string;
  readonly directSemanticValidatorIds: readonly string[];
}

export interface BootstrapV2ExistingV1BindingIndexRow {
  readonly bindingId: string;
  readonly schemaId: string;
  readonly repositoryPath: string;
  readonly rawFileSha256: string;
  readonly content: string;
}

export interface BootstrapV2DispatchIndexRow {
  readonly dispatchKey: string;
  readonly registrationId: string;
}

export interface BootstrapV2CatalogModel {
  readonly generatedSchemas: readonly BootstrapV2GeneratedSchemaIndexRow[];
  readonly registrations: readonly BootstrapV2RegistrationIndexRow[];
  readonly existingV1Bindings: readonly BootstrapV2ExistingV1BindingIndexRow[];
  readonly dispatch: readonly BootstrapV2DispatchIndexRow[];
  readonly catalog: JsonObject;
}

export interface ReachableSchemaNode {
  readonly pointer: string;
  readonly node: JsonValue;
}

export const BOOTSTRAP_V2_SCHEMA_ROOT = "src/chaos/schema/aimock-bootstrap-v2";
export const BOOTSTRAP_V2_FIXTURE_ROOT = "fixtures/chaos-wire/bootstrap-v2-schema";
export const BOOTSTRAP_V2_NATIVE_CATALOG_PATH = "native/chaos-wire/aimock-bootstrap-v2-schema-catalog.json";
export const BOOTSTRAP_V2_TS_REGISTRY_PATH = "src/chaos/aimock-bootstrap-v2-schema-registry.generated.ts";
export const BOOTSTRAP_V2_RUST_REGISTRY_PATH = "native/chaos-wire/src/aimock_bootstrap_v2_registry.generated.rs";
export const BOOTSTRAP_V2_MANIFEST_PATH = "fixtures/chaos-wire/bootstrap-v2-contract-foundation-manifest.json";
export const BOOTSTRAP_V2_FIXTURE_INDEX_PATH = `${BOOTSTRAP_V2_FIXTURE_ROOT}/corpus.v1.json`;

const DRAFT_07_KEYS = new Set([
  "$schema",
  "$id",
  "$ref",
  "$comment",
  "title",
  "description",
  "default",
  "readOnly",
  "writeOnly",
  "examples",
  "multipleOf",
  "maximum",
  "exclusiveMaximum",
  "minimum",
  "exclusiveMinimum",
  "maxLength",
  "minLength",
  "pattern",
  "additionalItems",
  "items",
  "maxItems",
  "minItems",
  "uniqueItems",
  "contains",
  "maxProperties",
  "minProperties",
  "required",
  "additionalProperties",
  "definitions",
  "properties",
  "patternProperties",
  "dependencies",
  "propertyNames",
  "const",
  "enum",
  "type",
  "format",
  "contentMediaType",
  "contentEncoding",
  "if",
  "then",
  "else",
  "allOf",
  "anyOf",
  "oneOf",
  "not",
]);

const RECOGNIZED_SCHEMA_KEYS = new Set([
  "$schema",
  "$id",
  "$ref",
  "additionalItems",
  "additionalProperties",
  "const",
  "definitions",
  "enum",
  "items",
  "maxItems",
  "maxLength",
  "maximum",
  "minItems",
  "minLength",
  "minimum",
  "oneOf",
  "pattern",
  "properties",
  "required",
  "type",
  "uniqueItems",
]);

const SOCKET_NODE_DEFINITION_PATHS = new Set([
  "chaos.aimock-sidecar-bootstrap-challenge/v2.definitions.SocketNodeDescriptorObservationV2",
  "chaos.sidecar-local-observation/v2.definitions.SocketNodeDescriptorObservationV2",
]);
const SOCKET_NODE_DESCRIPTION =
  "An O_PATH descriptor cannot read the object, which is correct here because this observation only ever calls fstat on the descriptor.";

const EXPECTED_COUNTS = {
  registrations: 101,
  generatedSchemas: 78,
  semanticValidators: 458,
  validationErrors: 58,
  caps: 104,
  dispatchRoutes: 41,
  encodedInnerAlternatives: 84,
  existingBindings: 18,
} as const;

const PATTERN_WITNESSES: Readonly<Record<string, string>> = {
  "^(?:0|[1-9][0-9]{0,18}|1[0-7][0-9]{18}|18[0-3][0-9]{17}|184[0-3][0-9]{16}|1844[0-5][0-9]{15}|18446[0-6][0-9]{14}|184467[0-3][0-9]{13}|1844674[0-3][0-9]{12}|184467440[0-6][0-9]{10}|1844674407[0-2][0-9]{9}|18446744073[0-6][0-9]{8}|1844674407370[0-8][0-9]{6}|18446744073709[0-4][0-9]{5}|184467440737095[0-4][0-9]{4}|18446744073709550[0-9]{3}|18446744073709551[0-5][0-9]{2}|1844674407370955160[0-9]{1}|1844674407370955161[0-4]|18446744073709551615)$": "0",
  "^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$": "",
  "^/api/v1/namespaces/[^/]+/serviceaccounts/[^/]+/token$": "/api/v1/namespaces/x/serviceaccounts/x/token",
  "^[0-7]{4}$": "0000",
  "^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\\.[0-9]{1,9})?Z$": "0000-01-01T00:00:00Z",
  "^[0-9a-f]{40}$": "0".repeat(40),
  "^[0-9a-f]{64}$": "0".repeat(64),
  "^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$": "00000000-0000-1000-8000-000000000000",
  "^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$": `${"A".repeat(43)}=`,
  "^[A-Za-z0-9+/]{85}[AQgw]==$": `${"A".repeat(86)}==`,
  "^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$": "A",
  "^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$": "A/A",
  "^[^\\u0000]+$": "x",
  "^[a-z0-9._-]+://[a-f0-9]{64}$": `a://${"0".repeat(64)}`,
  "^[a-z0-9][a-z0-9-]{0,62}$": "a",
  "^[a-z0-9_]+$": "a",
  "^refs/heads/": "refs/heads/",
};

function fail(message: string): never {
  throw new Error(message);
}

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) fail(message);
}

export function isJsonObject(value: unknown): value is JsonObject {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function asJsonObject(value: unknown, path: string): JsonObject {
  assert(isJsonObject(value), `${path} must be an object`);
  return value;
}

function asArray(value: unknown, path: string): JsonValue[] {
  assert(Array.isArray(value), `${path} must be an array`);
  return value as JsonValue[];
}

function asString(value: unknown, path: string): string {
  assert(typeof value === "string", `${path} must be a string`);
  return value;
}

function asInteger(value: unknown, path: string): number {
  assert(typeof value === "number" && Number.isSafeInteger(value), `${path} must be a safe integer`);
  return value;
}

function stringArray(value: unknown, path: string): string[] {
  const values = asArray(value, path).map((entry, index) => asString(entry, `${path}[${index}]`));
  assert(new Set(values).size === values.length, `${path} must be unique`);
  return values;
}

function exactKeys(value: JsonObject, expected: readonly string[], path: string): void {
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  assert(actual.length === wanted.length && actual.every((key, index) => key === wanted[index]), `${path} has an unknown, missing, or inferred field`);
}

function assertStrictSort(values: readonly string[], path: string): void {
  for (let index = 1; index < values.length; index += 1) {
    assert(values[index - 1]! < values[index]!, `${path} must be strictly UTF-16 sorted and unique`);
  }
}

function cloneJson<T extends JsonValue>(value: T): T {
  return structuredClone(value);
}

export function sha256Hex(bytes: Uint8Array | string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export function canonicalJson(value: JsonValue): string {
  if (value === null || typeof value === "boolean" || typeof value === "number" || typeof value === "string") {
    const encoded = JSON.stringify(value);
    assert(encoded !== undefined, "value is not canonical JSON data");
    return encoded;
  }
  if (Array.isArray(value)) return `[${value.map((entry) => canonicalJson(entry)).join(",")}]`;
  return `{${Object.keys(value)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key]!)}`)
    .join(",")}}`;
}

function jsonEqual(left: JsonValue, right: JsonValue): boolean {
  return canonicalJson(left) === canonicalJson(right);
}

function resolveLocalRef(root: JsonObject, reference: string, path: string): JsonValue {
  const match = /^#\/definitions\/([A-Za-z0-9_]+)$/.exec(reference);
  assert(match !== null, `${path} has a remote, dynamic, or noncanonical reference`);
  const definitions = asJsonObject(root.definitions, `${path}.definitions`);
  const target = definitions[match[1]!];
  assert(target !== undefined, `${path} references missing local definition ${match[1]}`);
  return target;
}

export function validateClosedDraft07Schema(schemaValue: JsonValue, schemaId: string): void {
  const schema = asJsonObject(schemaValue, `${schemaId}.draft07Schema`);
  const rootKeys = Object.keys(schema).sort().join("|");
  assert(
    rootKeys === "$id|$schema|additionalProperties|definitions|properties|required|type" || rootKeys === "$id|$schema|definitions|oneOf",
    `${schemaId} root shape is not the exact closed Draft-07 shape`,
  );
  assert(schema.$schema === "http://json-schema.org/draft-07/schema#" && schema.$id === schemaId, `${schemaId} Draft-07 identity mismatch`);
  const definitions = asJsonObject(schema.definitions, `${schemaId}.definitions`);
  assert(Object.keys(definitions).length > 0, `${schemaId} definitions must be non-empty; identity-only schemas are forbidden`);
  const definitionEdges = new Map<string, Set<string>>();
  let currentDefinition: string | null = null;

  const visit = (nodeValue: JsonValue, path: string): void => {
    assert(nodeValue !== true, `${path} is an unrestricted AnyValue schema`);
    if (nodeValue === false) return;
    const node = asJsonObject(nodeValue, path);
    const keys = Object.keys(node);
    assert(keys.length > 0, `${path} is an unrestricted catch-all schema`);
    assert(node.patternProperties === undefined, `${path} uses forbidden patternProperties catch-all behavior`);
    for (const key of keys) {
      assert(DRAFT_07_KEYS.has(key), `${path} uses unsupported or post-Draft-07 keyword ${key}`);
      const approvedSocketNodeDescription =
        key === "description" && SOCKET_NODE_DEFINITION_PATHS.has(path) && node.description === SOCKET_NODE_DESCRIPTION;
      assert(RECOGNIZED_SCHEMA_KEYS.has(key) || approvedSocketNodeDescription, `${path} uses unsupported schema keyword ${key}`);
    }
    assert(node.$comment === undefined && node.format === undefined && node.contentEncoding === undefined && node.contentMediaType === undefined, `${path} claims non-schema authority`);

    if (node.$ref !== undefined) {
      exactKeys(node, ["$ref"], path);
      const reference = asString(node.$ref, `${path}.$ref`);
      const target = resolveLocalRef(schema, reference, path);
      const name = reference.slice("#/definitions/".length);
      if (currentDefinition !== null) {
        const edges = definitionEdges.get(currentDefinition) ?? new Set<string>();
        edges.add(name);
        definitionEdges.set(currentDefinition, edges);
      }
      assert(target !== undefined, `${path} local reference target is absent`);
      return;
    }

    assert(node.type !== undefined || node.const !== undefined || node.enum !== undefined || node.oneOf !== undefined, `${path} is an unrestricted catch-all schema`);
    if (node.type !== undefined) {
      assert(typeof node.type === "string" && ["object", "array", "string", "integer", "null"].includes(node.type), `${path}.type is not in the closed generated vocabulary`);
    }
    if (node.enum !== undefined) assert(asArray(node.enum, `${path}.enum`).length > 0, `${path}.enum must be non-empty`);

    if (node.type === "object" || node.properties !== undefined) {
      assert(node.type === "object" && node.additionalProperties === false, `${path} object is open`);
      const properties = asJsonObject(node.properties, `${path}.properties`);
      const propertyNames = Object.keys(properties);
      assert(propertyNames.length > 0, `${path} object has no declared fields`);
      const required = stringArray(node.required, `${path}.required`);
      assert(
        required.length === propertyNames.length && required.every((name) => Object.prototype.hasOwnProperty.call(properties, name)),
        `${path} required fields are not the exact property set; omitted nested required fields are forbidden`,
      );
      for (const propertyName of propertyNames) visit(properties[propertyName]!, `${path}.properties.${propertyName}`);
    }

    if (node.type === "array") {
      assert(node.items !== undefined, `${path} array has no item schema`);
      const minimum = node.minItems === undefined ? 0 : asInteger(node.minItems, `${path}.minItems`);
      const maximum = node.maxItems === undefined ? Number.MAX_SAFE_INTEGER : asInteger(node.maxItems, `${path}.maxItems`);
      assert(minimum >= 0 && maximum >= minimum, `${path} array bounds are invalid`);
      if (Array.isArray(node.items)) {
        assert(node.items.length > 0 && node.additionalItems === false, `${path} tuple is open`);
        for (const [index, item] of node.items.entries()) visit(item, `${path}.items[${index}]`);
      } else {
        assert(node.additionalItems === undefined, `${path} homogeneous array has additionalItems`);
        visit(node.items, `${path}.items`);
      }
    }

    if (node.type === "string") {
      const minimum = node.minLength === undefined ? 0 : asInteger(node.minLength, `${path}.minLength`);
      const maximum = node.maxLength === undefined ? Number.MAX_SAFE_INTEGER : asInteger(node.maxLength, `${path}.maxLength`);
      assert(minimum >= 0 && maximum >= minimum, `${path} string bounds are invalid`);
      if (node.pattern !== undefined) {
        const pattern = asString(node.pattern, `${path}.pattern`);
        assert(PATTERN_WITNESSES[pattern] !== undefined, `${path} has an unsupported pattern and sample synthesis must fail closed`);
      }
    }

    if (node.type === "integer") {
      const minimum = node.minimum === undefined ? Number.MIN_SAFE_INTEGER : asInteger(node.minimum, `${path}.minimum`);
      const maximum = node.maximum === undefined ? Number.MAX_SAFE_INTEGER : asInteger(node.maximum, `${path}.maximum`);
      assert(maximum >= minimum, `${path} integer bounds are invalid`);
    }

    if (node.oneOf !== undefined) {
      const arms = asArray(node.oneOf, `${path}.oneOf`);
      assert(arms.length > 1, `${path}.oneOf must have at least two closed arms`);
      for (const [index, arm] of arms.entries()) visit(arm, `${path}.oneOf[${index}]`);
    }
  };

  visit(schema, schemaId);
  for (const [name, definition] of Object.entries(definitions)) {
    const previous: string | null = currentDefinition;
    currentDefinition = name;
    visit(definition, `${schemaId}.definitions.${name}`);
    currentDefinition = previous;
  }

  const visiting = new Set<string>();
  const visited = new Set<string>();
  const proveAcyclic = (name: string): void => {
    assert(!visiting.has(name), `${schemaId} local reference graph is cyclic at ${name}`);
    if (visited.has(name)) return;
    visiting.add(name);
    for (const target of definitionEdges.get(name) ?? []) proveAcyclic(target);
    visiting.delete(name);
    visited.add(name);
  };
  for (const name of Object.keys(definitions)) proveAcyclic(name);
}

function matchesSchema(root: JsonObject, nodeValue: JsonValue, value: JsonValue, seen: Set<string> = new Set()): boolean {
  if (nodeValue === false) return false;
  if (nodeValue === true) return true;
  const node = asJsonObject(nodeValue, "schema node");
  if (node.$ref !== undefined) {
    const reference = asString(node.$ref, "$ref");
    if (seen.has(reference)) fail(`cyclic sample reference ${reference}`);
    return matchesSchema(root, resolveLocalRef(root, reference, "sample"), value, new Set([...seen, reference]));
  }
  if (node.const !== undefined && !jsonEqual(node.const, value)) return false;
  if (node.enum !== undefined && !asArray(node.enum, "enum").some((entry) => jsonEqual(entry, value))) return false;
  if (node.oneOf !== undefined && asArray(node.oneOf, "oneOf").filter((arm) => matchesSchema(root, arm, value, seen)).length !== 1) return false;

  if (node.type === "null" && value !== null) return false;
  if (node.type === "string") {
    if (typeof value !== "string") return false;
    if (node.minLength !== undefined && value.length < Number(node.minLength)) return false;
    if (node.maxLength !== undefined && value.length > Number(node.maxLength)) return false;
    if (node.pattern !== undefined && !new RegExp(String(node.pattern), "u").test(value)) return false;
  }
  if (node.type === "integer") {
    if (typeof value !== "number" || !Number.isSafeInteger(value)) return false;
    if (node.minimum !== undefined && value < Number(node.minimum)) return false;
    if (node.maximum !== undefined && value > Number(node.maximum)) return false;
  }
  if (node.type === "array") {
    if (!Array.isArray(value)) return false;
    if (node.minItems !== undefined && value.length < Number(node.minItems)) return false;
    if (node.maxItems !== undefined && value.length > Number(node.maxItems)) return false;
    if (node.uniqueItems === true && new Set(value.map((entry) => canonicalJson(entry))).size !== value.length) return false;
    if (Array.isArray(node.items)) {
      if (node.additionalItems === false && value.length > node.items.length) return false;
      for (let index = 0; index < Math.min(value.length, node.items.length); index += 1) {
        if (!matchesSchema(root, node.items[index]!, value[index]!, seen)) return false;
      }
    } else {
      const itemSchema = node.items;
      if (itemSchema === undefined || !value.every((entry) => matchesSchema(root, itemSchema, entry, seen))) return false;
    }
  }
  if (node.type === "object") {
    if (!isJsonObject(value)) return false;
    const properties = asJsonObject(node.properties, "properties");
    const required = stringArray(node.required, "required");
    if (!required.every((name) => Object.prototype.hasOwnProperty.call(value, name))) return false;
    if (node.additionalProperties === false && Object.keys(value).some((name) => !Object.prototype.hasOwnProperty.call(properties, name))) return false;
    for (const [name, propertyValue] of Object.entries(value)) {
      const propertySchema = properties[name];
      if (propertySchema !== undefined && !matchesSchema(root, propertySchema, propertyValue, seen)) return false;
    }
  }
  return true;
}

function synthesizeNode(root: JsonObject, nodeValue: JsonValue, path: string, seen: Set<string>): JsonValue {
  assert(nodeValue !== false && nodeValue !== true, `${path} cannot synthesize a boolean schema`);
  const node = asJsonObject(nodeValue, path);
  if (node.$ref !== undefined) {
    const reference = asString(node.$ref, `${path}.$ref`);
    assert(!seen.has(reference), `${path} has a cyclic sample reference`);
    return synthesizeNode(root, resolveLocalRef(root, reference, path), `${path}->${reference}`, new Set([...seen, reference]));
  }
  if (node.const !== undefined) return cloneJson(node.const);
  if (node.enum !== undefined) {
    const values = asArray(node.enum, `${path}.enum`);
    assert(values.length > 0, `${path}.enum is empty`);
    return cloneJson(values[0]!);
  }
  if (node.oneOf !== undefined) {
    const arms = asArray(node.oneOf, `${path}.oneOf`);
    for (const [index, arm] of arms.entries()) {
      const candidate = synthesizeNode(root, arm, `${path}.oneOf[${index}]`, seen);
      const matchingArms = arms.filter((entry) => matchesSchema(root, entry, candidate));
      if (matchingArms.length === 1 && matchesSchema(root, node, candidate)) return candidate;
    }
    fail(`${path}.oneOf has no unambiguous generically synthesized arm`);
  }
  if (node.type === "null") return null;
  if (node.type === "integer") {
    const candidate = node.minimum === undefined ? 0 : asInteger(node.minimum, `${path}.minimum`);
    assert(matchesSchema(root, node, candidate), `${path} integer bounds are ambiguous`);
    return candidate;
  }
  if (node.type === "string") {
    const minimum = node.minLength === undefined ? 0 : asInteger(node.minLength, `${path}.minLength`);
    const pattern = node.pattern === undefined ? null : asString(node.pattern, `${path}.pattern`);
    const candidate = pattern === null ? "x".repeat(minimum) : PATTERN_WITNESSES[pattern];
    assert(candidate !== undefined && matchesSchema(root, node, candidate), `${path} pattern or length constraints have no approved generic witness`);
    return candidate;
  }
  if (node.type === "array") {
    const minimum = node.minItems === undefined ? 0 : asInteger(node.minItems, `${path}.minItems`);
    const result: JsonValue[] = [];
    if (Array.isArray(node.items)) {
      for (const [index, item] of node.items.entries()) result.push(synthesizeNode(root, item, `${path}.items[${index}]`, seen));
      assert(result.length >= minimum, `${path} tuple cannot satisfy minItems`);
    } else {
      assert(node.items !== undefined, `${path} array has no item schema`);
      for (let index = 0; index < minimum; index += 1) result.push(synthesizeNode(root, node.items, `${path}.items[${index}]`, seen));
    }
    assert(matchesSchema(root, node, result), `${path} array constraints are ambiguous or require name-based synthesis`);
    return result;
  }
  if (node.type === "object") {
    const properties = asJsonObject(node.properties, `${path}.properties`);
    const required = stringArray(node.required, `${path}.required`);
    const result: JsonObject = {};
    for (const name of required) {
      const propertySchema = properties[name];
      assert(propertySchema !== undefined, `${path} required field ${name} is absent`);
      result[name] = synthesizeNode(root, propertySchema, `${path}.properties.${name}`, seen);
    }
    assert(matchesSchema(root, node, result), `${path} object constraints are ambiguous or require field-name inference`);
    return result;
  }
  fail(`${path} uses an unsupported or ambiguous Draft-07 synthesis node`);
}

export function synthesizeDraft07Instance(schemaValue: JsonValue, nodeValue: JsonValue = schemaValue): JsonValue {
  const root = asJsonObject(schemaValue, "Draft-07 root");
  return synthesizeNode(root, nodeValue, "instance", new Set());
}

function escapePointer(value: string): string {
  return value.replaceAll("~", "~0").replaceAll("/", "~1");
}

export function collectReachableSchemaNodes(schemaValue: JsonValue): ReachableSchemaNode[] {
  const root = asJsonObject(schemaValue, "Draft-07 root");
  const result: ReachableSchemaNode[] = [];
  const visited = new Set<string>();
  const walk = (nodeValue: JsonValue, pointer: string): void => {
    if (visited.has(pointer)) return;
    visited.add(pointer);
    result.push({ pointer, node: nodeValue });
    if (nodeValue === false || nodeValue === true) return;
    const node = asJsonObject(nodeValue, pointer || "root");
    if (node.$ref !== undefined) {
      const reference = asString(node.$ref, `${pointer}/$ref`);
      const name = reference.slice("#/definitions/".length);
      walk(resolveLocalRef(root, reference, pointer), `/definitions/${escapePointer(name)}`);
      return;
    }
    if (node.properties !== undefined) {
      for (const [name, child] of Object.entries(asJsonObject(node.properties, `${pointer}/properties`))) {
        walk(child, `${pointer}/properties/${escapePointer(name)}`);
      }
    }
    if (node.items !== undefined) {
      if (Array.isArray(node.items)) node.items.forEach((child, index) => walk(child, `${pointer}/items/${index}`));
      else walk(node.items, `${pointer}/items`);
    }
    if (node.oneOf !== undefined) asArray(node.oneOf, `${pointer}/oneOf`).forEach((child, index) => walk(child, `${pointer}/oneOf/${index}`));
  };
  walk(root, "");
  return result;
}

function validatePrimaryRows(document: JsonObject, arrayKey: string, expected: number, label: string): JsonObject[] {
  const rows = asArray(document[arrayKey], `${label}.${arrayKey}`).map((row, index) => asJsonObject(row, `${label}.${arrayKey}[${index}]`));
  assert(asInteger(document.primaryRowCount, `${label}.primaryRowCount`) === rows.length, `${label} primary row count does not equal its independent row inventory`);
  assert(rows.length === expected, `${label} exact approved count mismatch: expected ${expected}, observed ${rows.length}`);
  return rows;
}

export function buildBootstrapV2CatalogModel(
  documents: BootstrapV2ApprovedDocuments,
  generatedSchemaBytes: ReadonlyMap<string, Uint8Array>,
  inputBytes: ReadonlyMap<string, Uint8Array>,
): BootstrapV2CatalogModel {
  const catalogDocument = documents.catalogRegistrations;
  const schemaDocument = documents.schemaDefinitions;
  const registrations = validatePrimaryRows(catalogDocument, "registrations", EXPECTED_COUNTS.registrations, "catalog registrations");
  const registrationIds = registrations.map((row) => asString(row.registrationId, "registrationId"));
  assertStrictSort(registrationIds, "catalog registration IDs");
  const registrationById = new Map(registrations.map((row) => [asString(row.registrationId, "registrationId"), row]));

  const dispatchRows = asArray(catalogDocument.dispatchRoutes, "catalog dispatchRoutes").map((row, index) => asJsonObject(row, `dispatchRoutes[${index}]`));
  assert(asInteger(catalogDocument.dispatchRouteCount, "catalog dispatchRouteCount") === dispatchRows.length, "dispatch route count does not equal the independent route inventory");
  assert(dispatchRows.length === EXPECTED_COUNTS.dispatchRoutes, `dispatch route exact approved count mismatch: ${dispatchRows.length}`);
  const dispatchKeys = dispatchRows.map((row) => asString(row.dispatchKey, "dispatchKey"));
  assertStrictSort(dispatchKeys, "dispatch keys");
  for (const row of dispatchRows) {
    exactKeys(row, ["dispatchKey", "frameKind", "schemaId", "encoding", "registrationId", "payloadSchemaVersion", "payloadTag", "payloadRecordKind"], "dispatch route");
    const key = `${asString(row.frameKind, "dispatch frameKind")}|${asString(row.schemaId, "dispatch schemaId")}|${asString(row.encoding, "dispatch encoding")}`;
    assert(row.dispatchKey === key, `dispatch route key is not the exact triple: ${String(row.dispatchKey)}`);
    assert(registrationById.has(asString(row.registrationId, "dispatch registrationId")), `dispatch route target registration is missing: ${String(row.registrationId)}`);
  }

  let encodedInnerAlternativeCount = 0;
  for (const registration of registrations) {
    const routes = asArray(registration.encodedInnerRoutes, `${String(registration.registrationId)}.encodedInnerRoutes`);
    encodedInnerAlternativeCount += routes.length;
    for (const routeValue of routes) {
      const route = asJsonObject(routeValue, `${String(registration.registrationId)} encoded-inner route`);
      exactKeys(route, ["routeKind", "logicalPath", "schemaId"], "encoded-inner route");
      assert(typeof route.schemaId === "string" && route.schemaId.length > 0, `${String(registration.registrationId)} has a null or missing encoded-inner target`);
    }
  }
  assert(encodedInnerAlternativeCount === EXPECTED_COUNTS.encodedInnerAlternatives, `encoded-inner alternative exact approved count mismatch: ${encodedInnerAlternativeCount}`);

  const schemaRows = validatePrimaryRows(schemaDocument, "rows", EXPECTED_COUNTS.generatedSchemas, "schema definitions");
  const schemaIds = schemaRows.map((row) => asString(row.schemaId, "schemaId"));
  assertStrictSort(schemaIds, "schema definition IDs");
  const rowBySchema = new Map(schemaRows.map((row) => [asString(row.schemaId, "schemaId"), row]));
  for (const row of schemaRows) {
    exactKeys(row, ["schemaId", "generatedFilename", "draft07Schema", "semanticValidationIds"], `${String(row.schemaId)} schema row`);
    validateClosedDraft07Schema(row.draft07Schema!, asString(row.schemaId, "schemaId"));
  }

  const generatedRegistrations = registrations.filter((row) => row.validationMode === "GeneratedClosedSchema");
  assert(generatedRegistrations.length === EXPECTED_COUNTS.generatedSchemas, `generated registration exact approved count mismatch: ${generatedRegistrations.length}`);
  const generatedPaths = new Set<string>();
  const generatedSchemaIndex: BootstrapV2GeneratedSchemaIndexRow[] = [];
  for (const registration of generatedRegistrations) {
    const registrationId = asString(registration.registrationId, "generated registrationId");
    const schemaId = asString(registration.schemaId, `${registrationId}.schemaId`);
    const filename = asString(registration.generatedFilename, `${registrationId}.generatedFilename`);
    assert(/^[a-z0-9][a-z0-9.-]*\.schema\.json$/.test(filename) && !filename.includes(".."), `${registrationId} generated filename is noncanonical or traverses directories`);
    const path = `${BOOTSTRAP_V2_SCHEMA_ROOT}/${filename}`;
    assert(!generatedPaths.has(path), `${registrationId} generated path collides: ${path}`);
    generatedPaths.add(path);
    const row = rowBySchema.get(schemaId);
    assert(row !== undefined, `${registrationId} has no exact schema-definition row`);
    assert(row.generatedFilename === filename, `${registrationId} generated filename differs from its schema-definition row`);
    const bytes = generatedSchemaBytes.get(path);
    assert(bytes !== undefined, `generated output inventory is missing expected schema path ${path}`);
    const parsed = JSON.parse(new TextDecoder().decode(bytes)) as JsonValue;
    assert(jsonEqual(parsed, row.draft07Schema!), `${path} output AST differs from the approved row`);
    generatedSchemaIndex.push({
      registrationId,
      schemaId,
      path,
      sha256: sha256Hex(bytes),
      directSemanticValidatorIds: stringArray(row.semanticValidationIds, `${schemaId}.semanticValidationIds`),
    });
  }
  assert(generatedSchemaBytes.size === generatedPaths.size, "generated output inventory has an extra schema path and cannot self-authorize it");
  for (const path of generatedSchemaBytes.keys()) assert(generatedPaths.has(path), `generated output inventory has unexpected schema path ${path}`);
  assert(rowBySchema.size === generatedSchemaIndex.length && generatedSchemaIndex.every((row) => rowBySchema.has(row.schemaId)), "generated schema rows and registrations are not bijective");
  generatedSchemaIndex.sort((left, right) => (left.schemaId < right.schemaId ? -1 : left.schemaId > right.schemaId ? 1 : 0));

  const validators = asArray(schemaDocument.semanticValidators, "semanticValidators").map((row, index) => asJsonObject(row, `semanticValidators[${index}]`));
  assert(asInteger(schemaDocument.semanticValidationCount, "semanticValidationCount") === validators.length, "semantic validator count does not equal its independent inventory");
  assert(validators.length === EXPECTED_COUNTS.semanticValidators, `semantic validator exact approved count mismatch: ${validators.length}`);
  const semanticIds = validators.map((row) => asString(row.semanticValidationId, "semanticValidationId"));
  assertStrictSort(semanticIds, "semantic validator IDs");
  const semanticClasses = new Map<string, number>();
  for (const row of validators) {
    const classification = asString(row.validationClass, `${String(row.semanticValidationId)}.validationClass`);
    semanticClasses.set(classification, (semanticClasses.get(classification) ?? 0) + 1);
  }
  const exactClassTotals = {
    ArtifactLocalParity: 348,
    AuthorityJoinBeforePromotion: 78,
    RuntimeObservationBeforeSigning: 30,
    SelectedValuesDeferredPolicy: 1,
    SeccompDeferredPolicy: 1,
  } as const;
  assert(
    semanticClasses.size === Object.keys(exactClassTotals).length &&
      Object.entries(exactClassTotals).every(([name, count]) => semanticClasses.get(name) === count),
    "semantic validator class partition differs from the approved five-class inventory",
  );

  const assignments = asArray(schemaDocument.registrationSemanticAssignments, "registrationSemanticAssignments").map((row, index) =>
    asJsonObject(row, `registrationSemanticAssignments[${index}]`),
  );
  assert(asInteger(schemaDocument.registrationSemanticAssignmentCount, "registrationSemanticAssignmentCount") === assignments.length, "registration assignment count does not equal its independent inventory");
  assert(assignments.length === EXPECTED_COUNTS.registrations, `registration assignment exact approved count mismatch: ${assignments.length}`);
  const assignmentIds = assignments.map((row) => asString(row.registrationId, "assignment registrationId"));
  assertStrictSort(assignmentIds, "registration assignment IDs");
  assert(assignmentIds.every((id, index) => id === registrationIds[index]), "registration semantic assignments are not an exact registration bijection");
  const assignmentByRegistration = new Map(
    assignments.map((row) => [asString(row.registrationId, "assignment registrationId"), stringArray(row.semanticValidationIds, `${String(row.registrationId)}.semanticValidationIds`)]),
  );

  const errorRows = validatePrimaryRows(documents.validationErrors, "errorRows", EXPECTED_COUNTS.validationErrors, "validation errors");
  const capRows = validatePrimaryRows(documents.capsCounts, "rows", EXPECTED_COUNTS.caps, "cap/count rows");
  const bindingRows = validatePrimaryRows(documents.existingV1Bindings, "rows", EXPECTED_COUNTS.existingBindings, "existing-v1 bindings");
  const bindingIds = bindingRows.map((row) => asString(row.bindingId, "bindingId"));
  assertStrictSort(bindingIds, "existing binding IDs");
  const boundSchemaIds = new Set(bindingRows.map((row) => asString(row.schemaId, "binding schemaId")));
  assert(generatedSchemaIndex.every((row) => !boundSchemaIds.has(row.schemaId)), "existing-v1 schema was copied into the generated schema set");
  const existingV1Bindings: BootstrapV2ExistingV1BindingIndexRow[] = bindingRows.map((row) => {
    const bindingId = asString(row.bindingId, "bindingId");
    const schemaId = asString(row.schemaId, `${bindingId}.schemaId`);
    const repositoryPath = asString(row.repositoryPath, `${bindingId}.repositoryPath`);
    const rawFileSha256 = asString(row.rawFileSha256, `${bindingId}.rawFileSha256`);
    const bytes = inputBytes.get(repositoryPath);
    assert(bytes !== undefined, `embedded existing-v1 input is missing: ${repositoryPath}`);
    assert(sha256Hex(bytes) === rawFileSha256, `existing-v1 input hash differs from its binding: ${bindingId}`);
    let content: string;
    try {
      content = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
      fail(`existing-v1 input is not valid UTF-8: ${bindingId}`);
    }
    assert(content.length > 0, `existing-v1 input is empty: ${bindingId}`);
    return { bindingId, schemaId, repositoryPath, rawFileSha256, content };
  });

  const registrationIndex: BootstrapV2RegistrationIndexRow[] = registrations.map((registration) => {
    const registrationId = asString(registration.registrationId, "registrationId");
    const schemaId = registration.schemaId === null ? null : asString(registration.schemaId, `${registrationId}.schemaId`);
    const generatedFilename = registration.generatedFilename === null ? null : asString(registration.generatedFilename, `${registrationId}.generatedFilename`);
    return {
      registrationId,
      classification: asString(registration.classification, `${registrationId}.classification`),
      schemaId,
      generatedPath: generatedFilename === null ? null : `${BOOTSTRAP_V2_SCHEMA_ROOT}/${generatedFilename}`,
      validationMode: asString(registration.validationMode, `${registrationId}.validationMode`),
      directSemanticValidatorIds: assignmentByRegistration.get(registrationId) ?? fail(`${registrationId} has no direct semantic assignment`),
    };
  });

  const encodedInnerIndex: JsonValue[] = [];
  for (const registration of registrations) {
    const registrationId = asString(registration.registrationId, "registrationId");
    for (const [ordinal, routeValue] of asArray(registration.encodedInnerRoutes, `${registrationId}.encodedInnerRoutes`).entries()) {
      const route = asJsonObject(routeValue, `${registrationId}.encodedInnerRoutes[${ordinal}]`);
      encodedInnerIndex.push({
        registrationId,
        ordinal,
        routeKind: asString(route.routeKind, "routeKind"),
        logicalPath: asString(route.logicalPath, "logicalPath"),
        schemaId: asString(route.schemaId, "route schemaId"),
      });
    }
  }

  const catalog: JsonObject = {
    schemaVersion: "chaos.bootstrap-v2-generated-schema-catalog/v1",
    normativeIndex: cloneJson(documents.normativeIndex),
    catalogRegistrations: cloneJson(documents.catalogRegistrations),
    schemaDefinitions: cloneJson(documents.schemaDefinitions),
    validationErrors: cloneJson(documents.validationErrors),
    capsCounts: cloneJson(documents.capsCounts),
    existingV1Bindings: cloneJson(documents.existingV1Bindings),
    parityAbi: cloneJson(documents.parityAbi),
    generatedIndexes: {
      schemas: generatedSchemaIndex as unknown as JsonValue,
      registrations: registrationIndex as unknown as JsonValue,
      dispatch: dispatchRows.map((row) => ({ dispatchKey: row.dispatchKey!, registrationId: row.registrationId! })),
      encodedInnerAlternatives: encodedInnerIndex,
      capIds: capRows.map((row) => row.capId!),
      validationErrorCodes: errorRows.map((row) => row.errorCode!),
      semanticValidationIds: semanticIds,
      existingBindingIds: bindingIds,
    },
  };

  return {
    generatedSchemas: generatedSchemaIndex,
    registrations: registrationIndex,
    existingV1Bindings,
    dispatch: dispatchRows.map((row) => ({ dispatchKey: asString(row.dispatchKey, "dispatchKey"), registrationId: asString(row.registrationId, "registrationId") })),
    catalog,
  };
}
