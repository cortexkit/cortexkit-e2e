import { createHash, createPublicKey, verify as verifyEd25519 } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import Ajv, { type ErrorObject, type ValidateFunction } from "ajv";
import { parse as parseYaml } from "yaml";

export const CHECKER_NAMES = ["ACT", "DUR", "DS", "HH", "SET", "ISO", "BUD", "REC", "BYT", "FEN", "FED", "WDG"] as const;
export type CheckerName = (typeof CHECKER_NAMES)[number];
export type ChaosTier = "D" | "S" | "O";
export type BudgetMode = "boundary" | "reset" | "shared";

export const APPROVED_SCENARIO_IDS = [
  "C01", "C02I", "C02T", "C03", "C04", "C05", "C06", "C07", "C08D", "C08C", "C09", "C10", "C11", "C12", "C12F", "C13", "C14", "C15N", "C15R", "C15O", "C16", "C17", "C18",
] as const;

const SIGNING_DOMAIN = Buffer.from("cortexkit-chaos-control-envelope\0", "utf8");
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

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
  scenarios: Array<{
    id: string;
    tiers: ChaosTier[];
    capabilityGated: boolean;
    requiredCheckers: CheckerName[];
    checkerModes?: { BUD: BudgetMode };
    requiredCapabilities: string[];
  }>;
}

interface ApprovedScenarioRow {
  id: string;
  tiers: ChaosTier[];
  capabilityGated: boolean;
  requiredCheckers: CheckerName[];
  checkerModes: { BUD: BudgetMode } | null;
  requiredCapabilities: string[];
}

const APPROVED_SCENARIO_ROWS: ApprovedScenarioRow[] = [
  { id: "C01", tiers: ["D", "S"], capabilityGated: false, requiredCheckers: ["ACT", "DS", "HH", "ISO", "SET", "REC", "BYT"], checkerModes: null, requiredCapabilities: ["inherited-fd-limit", "multi-root-aft-load"] },
  { id: "C02I", tiers: ["D", "S"], capabilityGated: false, requiredCheckers: ["ACT", "DS", "HH", "ISO", "SET", "REC", "BYT"], checkerModes: null, requiredCapabilities: ["separated-supervision-cpu-pressure"] },
  { id: "C02T", tiers: ["D", "S"], capabilityGated: false, requiredCheckers: ["ACT", "DS", "HH", "ISO", "SET", "REC", "BYT"], checkerModes: null, requiredCapabilities: ["separated-supervision-cpu-pressure"] },
  { id: "C03", tiers: ["D", "S"], capabilityGated: false, requiredCheckers: ["ACT", "DUR", "DS", "HH", "ISO", "BUD", "SET", "REC", "BYT"], checkerModes: { BUD: "reset" }, requiredCapabilities: ["guarded-process-signals", "durable-provider-latch"] },
  { id: "C04", tiers: ["D", "S"], capabilityGated: false, requiredCheckers: ["ACT", "DUR", "DS", "HH", "ISO", "BUD", "SET", "REC", "BYT"], checkerModes: { BUD: "shared" }, requiredCapabilities: ["guarded-process-signals", "aft-read-magic-fifo"] },
  { id: "C05", tiers: ["D", "S"], capabilityGated: false, requiredCheckers: ["ACT", "DUR", "DS", "HH", "ISO", "SET", "REC", "BYT"], checkerModes: null, requiredCapabilities: ["guarded-process-signals", "slow-configure-bind-evidence"] },
  { id: "C06", tiers: ["D", "S"], capabilityGated: false, requiredCheckers: ["ACT", "DUR", "DS", "HH", "ISO", "SET", "REC", "BYT"], checkerModes: null, requiredCapabilities: ["thread-group-ptrace-exit", "durable-provider-latch"] },
  { id: "C07", tiers: ["D", "S"], capabilityGated: false, requiredCheckers: ["ACT", "DUR", "FEN", "SET", "REC", "BYT"], checkerModes: null, requiredCapabilities: ["port-squatter-attestation", "stack-container-generation-fencing"] },
  { id: "C08D", tiers: ["D", "S"], capabilityGated: false, requiredCheckers: ["ACT", "WDG", "SET", "REC", "BYT"], checkerModes: null, requiredCapabilities: ["watchdog-connection-file"] },
  { id: "C08C", tiers: ["D", "S"], capabilityGated: false, requiredCheckers: ["ACT", "WDG", "SET", "REC", "BYT"], checkerModes: null, requiredCapabilities: ["watchdog-connection-file"] },
  { id: "C09", tiers: ["D", "S"], capabilityGated: false, requiredCheckers: ["ACT", "DS", "HH", "ISO", "SET", "REC", "BYT"], checkerModes: null, requiredCapabilities: ["mount-namespace-enospc"] },
  { id: "C10", tiers: ["D", "S"], capabilityGated: false, requiredCheckers: ["ACT", "DUR", "DS", "HH", "ISO", "BUD", "SET", "REC", "BYT"], checkerModes: { BUD: "boundary" }, requiredCapabilities: ["thread-group-ptrace-exit", "torn-wal-tail", "durable-provider-latch"] },
  { id: "C11", tiers: ["D", "S"], capabilityGated: false, requiredCheckers: ["ACT", "DUR", "FEN", "SET", "REC", "BYT"], checkerModes: null, requiredCapabilities: ["stack-container-generation-fencing"] },
  { id: "C12", tiers: ["D", "S"], capabilityGated: false, requiredCheckers: ["ACT", "DUR", "FEN", "SET", "REC", "BYT"], checkerModes: null, requiredCapabilities: ["whole-pod-generation-fencing", "durable-provider-latch"] },
  { id: "C12F", tiers: ["D", "S"], capabilityGated: true, requiredCheckers: ["ACT", "DUR", "FEN", "FED", "SET", "REC", "BYT"], checkerModes: null, requiredCapabilities: ["whole-pod-generation-fencing", "durable-provider-latch", "federation-store-persistence"] },
  { id: "C13", tiers: ["D", "S"], capabilityGated: false, requiredCheckers: ["ACT", "DUR", "DS", "HH", "ISO", "SET", "REC", "BYT"], checkerModes: null, requiredCapabilities: ["guarded-process-signals", "synapse-worker-identity"] },
  { id: "C14", tiers: ["S"], capabilityGated: false, requiredCheckers: ["ACT", "DS", "HH", "ISO", "SET", "REC", "BYT"], checkerModes: null, requiredCapabilities: ["device-mapper-sync-delay"] },
  { id: "C15N", tiers: ["D", "S"], capabilityGated: false, requiredCheckers: ["ACT", "SET", "REC", "BYT"], checkerModes: null, requiredCapabilities: ["provider-network-chaos"] },
  { id: "C15R", tiers: ["D", "S"], capabilityGated: false, requiredCheckers: ["ACT", "SET", "REC", "BYT"], checkerModes: null, requiredCapabilities: ["scripted-provider-faults"] },
  { id: "C15O", tiers: ["O"], capabilityGated: false, requiredCheckers: ["SET", "REC", "BYT"], checkerModes: null, requiredCapabilities: ["organic-provider-observation"] },
  { id: "C16", tiers: ["D", "S"], capabilityGated: true, requiredCheckers: ["ACT", "FED", "SET", "REC", "BYT"], checkerModes: null, requiredCapabilities: ["provider-network-chaos", "two-universe-federation"] },
  { id: "C17", tiers: ["S"], capabilityGated: false, requiredCheckers: ["ACT", "DS", "HH", "ISO", "SET", "REC", "BYT"], checkerModes: null, requiredCapabilities: ["target-fd-exhaustion"] },
  { id: "C18", tiers: ["D", "S"], capabilityGated: false, requiredCheckers: ["ACT", "DS", "HH", "SET", "REC", "BYT"], checkerModes: null, requiredCapabilities: ["bounded-memory-pressure"] },
];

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

export type TrustedEd25519Keyring = Readonly<Record<string, string>>;

function decodeCanonicalBase64(value: string, field: string): Buffer {
  const bytes = Buffer.from(value, "base64");
  if (bytes.toString("base64") !== value) throw new Error(`${field} is not canonical base64`);
  return bytes;
}

export function signedEnvelopePreimage(envelope: SignedControlEnvelope, payloadBytes: Uint8Array): Buffer {
  return Buffer.concat([
    SIGNING_DOMAIN,
    Buffer.from(envelope.schemaVersion, "utf8"),
    Buffer.from([0]),
    Buffer.from(String(envelope.protocolVersion), "ascii"),
    Buffer.from([0]),
    Buffer.from(envelope.payloadType, "utf8"),
    Buffer.from([0]),
    payloadBytes,
  ]);
}

export function validateSignedEnvelope(
  value: unknown,
  trustedKeyring: TrustedEd25519Keyring,
): { envelope: SignedControlEnvelope; payloadBytes: Uint8Array } {
  validateVersionedDocument(value, "chaos.signed-control-envelope/v1");
  const envelope = value as SignedControlEnvelope;
  const payloadBytes = decodeCanonicalBase64(envelope.payloadBase64, "payloadBase64");
  const actualDigest = createHash("sha256").update(payloadBytes).digest("hex");
  if (actualDigest !== envelope.payloadSha256) throw new Error(`payload digest mismatch: expected ${envelope.payloadSha256}, got ${actualDigest}`);

  if (!Object.hasOwn(trustedKeyring, envelope.keyId)) throw new Error(`unknown keyId: ${envelope.keyId}`);
  const encodedPublicKey = trustedKeyring[envelope.keyId];
  if (encodedPublicKey === undefined) throw new Error(`unknown keyId: ${envelope.keyId}`);
  const publicKeyBytes = decodeCanonicalBase64(encodedPublicKey, "trusted public key");
  if (publicKeyBytes.byteLength !== 32) throw new Error("trusted public key must contain exactly 32 bytes");
  const signatureBytes = decodeCanonicalBase64(envelope.signatureBase64, "signatureBase64");
  if (signatureBytes.byteLength !== 64) throw new Error("signatureBase64 must contain exactly 64 signature bytes");

  let publicKey;
  try {
    publicKey = createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, publicKeyBytes]), format: "der", type: "spki" });
  } catch (error) {
    throw new Error(`trusted public key is invalid: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (!verifyEd25519(null, signedEnvelopePreimage(envelope, payloadBytes), publicKey, signatureBytes)) {
    throw new Error("Ed25519 signature verification failed");
  }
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
  const rows: ApprovedScenarioRow[] = manifest.scenarios.map((scenario) => ({
    id: scenario.id,
    tiers: scenario.tiers,
    capabilityGated: scenario.capabilityGated,
    requiredCheckers: scenario.requiredCheckers,
    checkerModes: scenario.checkerModes ?? null,
    requiredCapabilities: scenario.requiredCapabilities,
  }));
  if (JSON.stringify(rows) !== JSON.stringify(APPROVED_SCENARIO_ROWS)) {
    throw new Error(`capability manifest does not match the exact approved scenario rows: ${APPROVED_SCENARIO_IDS.join(", ")}`);
  }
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
