import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import Ajv, { type ErrorObject, type ValidateFunction } from "ajv";
import { parse as parseYaml } from "yaml";

export const CHECKER_NAMES = ["ACT", "DUR", "DS", "HH", "SET", "ISO", "BUD", "REC", "BYT", "FEN", "FED", "WDG"] as const;
export type CheckerName = (typeof CHECKER_NAMES)[number];

const SCHEMA_FILES = {
  "chaos.action-identity/v1": "action-identity.v1.schema.json",
  "chaos.artifact-manifest/v1": "artifact-manifest.v1.schema.json",
  "chaos.campaign-input/v1": "campaign-input.v1.schema.json",
  "chaos.capability-manifest/v1": "capability-manifest.v1.schema.json",
  "chaos.generation-grant-request/v1": "generation-grant-request.v1.schema.json",
  "chaos.generation-grant-response/v1": "generation-grant-response.v1.schema.json",
  "chaos.receiver-attestation/v1": "receiver-attestation.v1.schema.json",
  "chaos.platform-dependencies/v1": "platform-dependencies.v1.schema.json",
  "chaos.signed-control-envelope/v1": "signed-control-envelope.v1.schema.json",
  "chaos.specimen-declaration/v1": "specimen-declaration.v1.schema.json",
} as const;

export type KnownSchemaVersion = keyof typeof SCHEMA_FILES;

export interface SignedControlEnvelope {
  schemaVersion: "chaos.signed-control-envelope/v1";
  protocolVersion: 1;
  payloadType: "action-identity" | "generation-grant-request" | "generation-grant-response" | "receiver-attestation";
  payloadBase64: string;
  payloadSha256: string;
  keyId: string;
  signatureBase64: string;
}

export interface CapabilityManifest {
  schemaVersion: "chaos.capability-manifest/v1";
  checkers: Array<{ id: CheckerName; positiveEvidence: string; rejects: string }>;
  capabilities: Array<{ id: string; requiredPlatformPrimitives: string[] }>;
  scenarios: Array<{ id: string; requiredCheckers: CheckerName[]; requiredCapabilities: string[] }>;
}

export interface SpecimenDeclaration {
  schemaVersion: "chaos.specimen-declaration/v1";
  campaignId: string;
  scenarioId: string;
  universe: number;
  seed: number;
  requiredCapabilities: string[];
  selectedCheckers: CheckerName[];
  assertions: Array<{ id: string; checker: CheckerName; positiveEvidence: string; rejects: string }>;
}

const ajv = new Ajv({ allErrors: true, strict: true });
const validators = new Map<KnownSchemaVersion, ValidateFunction<unknown>>();
const schemaDirectory = fileURLToPath(new URL("./schema/", import.meta.url));

for (const [version, fileName] of Object.entries(SCHEMA_FILES) as Array<[KnownSchemaVersion, string]>) {
  const schema = JSON.parse(readFileSync(`${schemaDirectory}/${fileName}`, "utf8"));
  validators.set(version, ajv.compile(schema));
}

function validationMessage(errors: ErrorObject[] | null | undefined): string {
  return (errors ?? []).map((error) => `${error.instancePath || "/"} ${error.message ?? "is invalid"}`).join("; ");
}

function requireRecord(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error("schema document must be an object");
  return value as Record<string, unknown>;
}

function assertUniqueIds(values: readonly unknown[], label: string): void {
  const seen = new Set<string>();
  for (const value of values) {
    const record = requireRecord(value);
    const id = record.id;
    if (typeof id !== "string") throw new Error(`${label} entry is missing an id`);
    if (seen.has(id)) throw new Error(`${label} contains duplicate id ${id}`);
    seen.add(id);
  }
}

export function validateVersionedDocument(value: unknown, expectedVersion?: KnownSchemaVersion): Record<string, unknown> {
  const record = requireRecord(value);
  const version = record.schemaVersion;
  if (typeof version !== "string" || !(version in SCHEMA_FILES)) {
    throw new Error(`unknown schema version in schemaVersion: ${String(version)}`);
  }
  if (expectedVersion !== undefined && version !== expectedVersion) {
    throw new Error(`expected schema version ${expectedVersion}, got ${version}`);
  }
  const validator = validators.get(version as KnownSchemaVersion);
  if (validator === undefined || !validator(value)) throw new Error(`${version} validation failed: ${validationMessage(validator?.errors)}`);

  if (version === "chaos.artifact-manifest/v1" || version === "chaos.campaign-input/v1") {
    assertUniqueIds(record.artifacts as unknown[], "artifacts");
  } else if (version === "chaos.capability-manifest/v1") {
    assertUniqueIds(record.checkers as unknown[], "checkers");
    assertUniqueIds(record.capabilities as unknown[], "capabilities");
    assertUniqueIds(record.scenarios as unknown[], "scenarios");
  } else if (version === "chaos.specimen-declaration/v1") {
    assertUniqueIds(record.assertions as unknown[], "assertions");
  }
  return record;
}

export function parseVersionedText(text: string, expectedVersion?: KnownSchemaVersion): Record<string, unknown> {
  let value: unknown;
  try {
    value = parseYaml(text);
  } catch (error) {
    throw new Error(`document parsing failed: ${error instanceof Error ? error.message : String(error)}`);
  }
  return validateVersionedDocument(value, expectedVersion);
}

export function loadVersionedFile(path: string, expectedVersion?: KnownSchemaVersion): Record<string, unknown> {
  return parseVersionedText(readFileSync(path, "utf8"), expectedVersion);
}

export function validateSignedEnvelope(value: unknown): { envelope: SignedControlEnvelope; payloadBytes: Uint8Array } {
  validateVersionedDocument(value, "chaos.signed-control-envelope/v1");
  const envelope = value as SignedControlEnvelope;
  const payloadBytes = Buffer.from(envelope.payloadBase64, "base64");
  if (payloadBytes.toString("base64") !== envelope.payloadBase64) throw new Error("payloadBase64 is not canonical base64");
  const actualDigest = createHash("sha256").update(payloadBytes).digest("hex");
  if (actualDigest !== envelope.payloadSha256) throw new Error(`payload digest mismatch: expected ${envelope.payloadSha256}, got ${actualDigest}`);
  return { envelope, payloadBytes };
}

export function validateCapabilityManifest(value: unknown): CapabilityManifest {
  validateVersionedDocument(value, "chaos.capability-manifest/v1");
  const manifest = value as CapabilityManifest;
  assertUniqueIds(manifest.checkers, "checkers");
  assertUniqueIds(manifest.capabilities, "capabilities");
  assertUniqueIds(manifest.scenarios, "scenarios");

  const capabilityIds = new Set(manifest.capabilities.map((capability) => capability.id));
  const checkerIds = new Set(manifest.checkers.map((checker) => checker.id));
  for (const scenario of manifest.scenarios) {
    for (const capability of scenario.requiredCapabilities) {
      if (!capabilityIds.has(capability)) throw new Error(`scenario ${scenario.id} references undeclared capability ${capability}`);
    }
    for (const checker of scenario.requiredCheckers) {
      if (!checkerIds.has(checker)) throw new Error(`scenario ${scenario.id} references undeclared checker ${checker}`);
    }
  }
  const expectedScenarios = Array.from({ length: 12 }, (_, index) => `C${String(index + 1).padStart(2, "0")}`);
  const scenarioIds = [...manifest.scenarios.map((scenario) => scenario.id)].sort();
  if (JSON.stringify(scenarioIds) !== JSON.stringify(expectedScenarios)) throw new Error("capability manifest must declare each C01-C12 scenario exactly once");
  return manifest;
}

export function validateSpecimenDeclaration(value: unknown, capabilities: CapabilityManifest): SpecimenDeclaration {
  validateVersionedDocument(value, "chaos.specimen-declaration/v1");
  const specimen = value as SpecimenDeclaration;
  assertUniqueIds(specimen.assertions, "assertions");

  const capabilityIds = new Set(capabilities.capabilities.map((capability) => capability.id));
  const checkerIds = new Set(capabilities.checkers.map((checker) => checker.id));
  for (const capability of specimen.requiredCapabilities) {
    if (!capabilityIds.has(capability)) throw new Error(`specimen references undeclared capability ${capability}`);
  }
  for (const checker of specimen.selectedCheckers) {
    if (!checkerIds.has(checker)) throw new Error(`specimen references undeclared checker ${checker}`);
  }
  const selected = new Set(specimen.selectedCheckers);
  for (const assertion of specimen.assertions) {
    if (!selected.has(assertion.checker)) throw new Error(`assertion ${assertion.id} uses unselected checker ${assertion.checker}`);
  }

  const scenario = capabilities.scenarios.find((entry) => entry.id === specimen.scenarioId);
  if (scenario === undefined) throw new Error(`specimen references undeclared scenario ${specimen.scenarioId}`);
  for (const required of scenario.requiredCapabilities) {
    if (!specimen.requiredCapabilities.includes(required)) throw new Error(`specimen omits scenario capability ${required}`);
  }
  for (const required of scenario.requiredCheckers) {
    if (!selected.has(required)) throw new Error(`specimen omits scenario checker ${required}`);
  }
  return specimen;
}
