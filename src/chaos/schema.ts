import { createHash, createPublicKey, verify as verifyEd25519 } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import Ajv, { type ErrorObject, type ValidateFunction } from "ajv";
import { parse as parseYaml } from "yaml";

import { canonicalJson } from "./durable.js";
import { type NativeExecutorEadDecisionAuthority, type NativeServiceAccountTokenReviewAuthority, type NativeSpawnConsumeAuthority, type NativeTokenRequestResponseAuthority, verifyExecutorEadDecisionAuthority, verifyGrantLifecycleAuthority, verifyHostWitnessEnrollmentAuthority, verifyServiceAccountTokenReviewAuthority, verifySpawnConsumeAuthority, verifySpawnLifecycleAuthority, verifyTokenRequestResponseAuthority } from './native-authority.js';

export const CHECKER_NAMES = ["EAD", "ACT", "DUR", "DS", "HH", "SET", "ISO", "BUD", "REC", "BYT", "FEN", "FED", "WDG"] as const;
export type CheckerName = (typeof CHECKER_NAMES)[number];
export type ChaosTier = "D" | "S" | "O";
export type BudgetMode = "boundary" | "reset" | "shared";

export const APPROVED_SCENARIO_IDS = [
  "C01", "C02I", "C02T", "C03", "C04", "C05", "C06", "C07", "C08D", "C08C", "C09", "C10", "C11", "C12", "C12F", "C13", "C14", "C15N", "C15R", "C15O", "C16", "C17", "C18",
] as const;

const SIGNING_DOMAIN = Buffer.from("cortexkit-chaos-control-envelope/v2\0", "utf8");
export const GENERATION_GRANT_TOKEN_AUDIENCE = "chaos.cortexkit.dev/generation-grant";
export const EAD_TOKEN_AUDIENCE = "chaos.cortexkit.dev/executor";
export const CANONICAL_RFC3339_GRAMMAR = "YYYY-MM-DDTHH:mm:ss[.1-9 digits](Z|+HH:MM|-HH:MM), uppercase T/Z, years 0001-9999, seconds 00-59, offsets 00:00-23:59, excluding -00:00 (unknown offset)";
const CANONICAL_RFC3339_PATTERN = /^(?<year>[0-9]{4})-(?<month>0[1-9]|1[0-2])-(?<day>0[1-9]|[12][0-9]|3[01])T(?<hour>[01][0-9]|2[0-3]):(?<minute>[0-5][0-9]):(?<second>[0-5][0-9])(?:\.(?<fraction>[0-9]{1,9}))?(?<offset>Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$/;
const NANOSECONDS_PER_SECOND = 1_000_000_000n;
const SECONDS_PER_DAY = 86_400n;
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const APPROVED_CHECKER_CONTRACT_SHA256 = "b26020c92c182a9c2540bb343bef576f282f073f4b1bb8105cd5004404f70ce1";
const APPROVED_CAPABILITY_CONTRACT_SHA256 = "4bf24bd4273113559238bf5e33494b287799151875de9ce3ff1ba7e88a118080";

const SCHEMA_FILES = {
  "chaos.action-identity/v1": "action-identity.v1.schema.json",
  "chaos.active-campaign-marker/v1": "active-campaign-marker.v1.schema.json",
  "chaos.artifact-manifest/v1": "artifact-manifest.v1.schema.json",
  "chaos.artifact-measurements/v1": "artifact-measurements.v1.schema.json",
  "chaos.campaign-lifecycle/v1": "campaign-lifecycle.v1.schema.json",
  "chaos.campaign-provenance-admission/v1": "campaign-provenance-admission.v1.schema.json",
  "chaos.campaign-provenance-payload/v1": "campaign-provenance-payload.v1.schema.json",
  "chaos.checkout-record/v1": "checkout-record.v1.schema.json",
  "chaos.credential-unseal-lease/v1": "credential-unseal-lease.v1.schema.json",
  "chaos.capability-manifest/v1": "capability-manifest.v1.schema.json",
  "chaos.extraction-index/v1": "extraction-index.v1.schema.json",
  "chaos.generation-grant-lifecycle/v1": "generation-grant-lifecycle.v1.schema.json",
  "chaos.generation-grant-request/v1": "generation-grant-request.v1.schema.json",
  "chaos.github-release-evidence/v1": "github-release-evidence.v1.schema.json",
  "chaos.generation-grant-response/v1": "generation-grant-response.v1.schema.json",
  "chaos.helm-values-descriptor/v1": "helm-values-descriptor.v1.schema.json",
  "chaos.network-allowlist/v1": "network-allowlist.v1.schema.json",
  "chaos.network-compiler-input/v1": "network-compiler-input.v1.schema.json",
  "chaos.network-forbidden/v1": "network-forbidden.v1.schema.json",
  "chaos.host-witness/v1": "host-witness.v1.schema.json",
  "chaos.receiver-attestation/v1": "receiver-attestation.v1.schema.json",
  "chaos.platform-dependencies/v1": "platform-dependencies.v1.schema.json",
  "chaos.reviewed-dependency-provenance/v1": "reviewed-dependency-provenance.v1.schema.json",
  "chaos.reviewed-source-pins/v1": "reviewed-source-pins.v1.schema.json",
  "chaos.reviewed-toolchain-pins/v1": "reviewed-toolchain-pins.v1.schema.json",
  "chaos.release-manifest/v1": "release-manifest.v1.schema.json",
  "chaos.runtime-artifact-report/v1": "runtime-artifact-report.v1.schema.json",
  "chaos.runtime-image-policy/v1": "runtime-image-policy.v1.schema.json",
  "chaos.scenario-catalog/v1": "scenario-catalog.v1.schema.json",
  "chaos.source-lock/v1": "source-lock.v1.schema.json",
  "chaos.signed-control-envelope/v2": "signed-control-envelope.v2.schema.json",
  "chaos.spawn-lease-lifecycle/v1": "spawn-lease-lifecycle.v1.schema.json",
  "chaos.spawn-lease/v1": "spawn-lease.v1.schema.json",
  "chaos.specimen-declaration/v1": "specimen-declaration.v1.schema.json",
  "chaos.workload-catalog/v1": "workload-catalog.v1.schema.json",
} as const;

export type KnownSchemaVersion = keyof typeof SCHEMA_FILES;

export interface ReviewedSourcePin {
  repository: string;
  headSha: string;
  tag?: string;
}

export interface ReviewedSourcePins {
  schemaVersion: "chaos.reviewed-source-pins/v1";
  repositories: ReviewedSourcePin[];
}

const REVIEWED_SOURCE_REPOSITORY_ORDER = [
  "https://github.com/cortexkit/subconscious",
  "https://github.com/cortexkit/broca",
  "https://github.com/cortexkit/synapse",
  "https://github.com/cortexkit/subc-federation",
  "https://github.com/cortexkit/commons",
  "https://github.com/cortexkit/magic-context",
] as const;

export interface ActionIdentityPayload {
  schemaVersion: "chaos.action-identity/v1";
  campaignId: string;
  scenarioId: string;
  actionId: string;
  episode: number;
  phase: "activation" | "effect" | "heal" | "validation";
  admissionHeadSha256: string;
  rootGeneration: number;
  storageGeneration: number | null;
  freshnessLeaseId: string;
  freshnessLeaseSha256: string;
  witnessValidityEpoch: number;
  capabilityManifestSha256: string;
  campaignAdmissionSha256: string;
  phaseTuple: { scenarioId: string; universe: number; episode: number; phase: "activation" | "effect" | "heal" | "validation" };
  actionType: ActionType;
  expectedReceiver: ReceiverIdentity;
  executorTerm: number;
  universe: number;
  target: string;
  leaseHolderIncarnation: string;
  leaseAcquisitionId: string;
  leaseAcquisitionTokenSha256: string;
  evidenceTemplateSha256: string;
  bindingRootSha256: string;
  requestSha256: string;
}

export interface GenerationGrantRequestPayload {
  schemaVersion: "chaos.generation-grant-request/v1";
  campaignId: string;
  universe: number;
  podUid: string;
  namespace: string;
  serviceAccountName: string;
  containerName: string;
  ephemeralPublicKeyBase64: string;
  bootNonceBase64: string;
  serviceAccountTokenAudience: string;
  serviceAccountTokenSha256: string;
  requestId: string;
}

export interface NestedHostWitness {
  payloadBase64: string;
  payloadSha256: string;
  keyId: string;
  signatureBase64: string;
}

export interface HostWitnessPayload {
  schemaVersion: "chaos.host-witness/v1";
  campaignId: string;
  universe: number;
  podUid: string;
  containerName: string;
  agentIncarnationId: string;
  canonicalContainerId: string;
  initPid: number;
  initStartTimeTicks: number;
  bootNonceBase64: string;
  ephemeralPublicKeyBase64: string;
  podResourceVersion: string;
  containerStartedAt: string;
  generationEpoch: number;
  executorTerm: number;
  leaseHolderIncarnation: string;
  leaseAcquisitionId: string;
  leaseAcquisitionTokenSha256: string;
  requestSha256: string;
  witnessedAt: string;
}

export interface DurablePosition { sourceId: string; fileId: string; executorTerm: number; sequence: number; offset: number; recordSha256: string }

export interface GenerationGrantResponsePayload {
  schemaVersion: "chaos.generation-grant-response/v1";
  campaignId: string;
  universe: number;
  grantId: string;
  requestId: string;
  podUid: string;
  containerName: string;
  ephemeralPublicKeyBase64: string;
  bootNonceBase64: string;
  generationEpoch: number;
  executorTerm: number;
  leaseHolderIncarnation: string;
  leaseAcquisitionId: string;
  leaseAcquisitionTokenSha256: string;
  requestSha256: string;
  grantLifecycleSha256: string;
  releaseAuthorizedPosition: DurablePosition;
  state: "ReleaseAuthorized" | "Prepared" | "Delivered" | "Consumed";
  hostWitness: NestedHostWitness;
}

export type ActionType = "process-signal" | "container-restart" | "pod-kill" | "network-fault" | "storage-fault" | "provider-fault" | "resource-pressure";
export interface ReceiverIdentity { role: "agent" | "effect-executor"; id: string; incarnation: string }

export interface ReceiverAttestationPayload {
  schemaVersion: "chaos.receiver-attestation/v1";
  campaignId: string;
  scenarioId: string;
  universe: number;
  episode: number;
  phase: ActionIdentityPayload["phase"];
  actionId: string;
  actionEnvelopeSha256: string;
  actionType: ActionType;
  executorTerm: number;
  admissionHeadSha256: string;
  rootGeneration: number;
  storageGeneration: number | null;
  freshnessLeaseId: string;
  freshnessLeaseSha256: string;
  witnessValidityEpoch: number;
  expectedReceiver: ReceiverIdentity;
  receiverRole: "agent" | "effect-executor";
  receiverId: string;
  receiverIncarnation: string;
  leaseHolderIncarnation: string;
  leaseAcquisitionId: string;
  leaseAcquisitionTokenSha256: string;
  effectSha256: string;
  requestSha256: string;
  resultSha256: string;
  journal: { fileId: string; sequence: number; offset: number; recordSha256: string };
  status: "Accepted" | "Activated" | "Healed" | "Rejected";
  observedAtMonotonicNs: number;
}

export interface CredentialUnsealLeasePayload {
  schemaVersion: "chaos.credential-unseal-lease/v1"; leaseId: string; campaignId: string; eadEvidenceSha256: string; executorPodUid: string; canonicalContainerId: string; rootGeneration: number; admissionHeadSha256: string; freshnessLeaseSha256: string;
  credentiallessAttestationSha256: string; executorEpochAdmissionSha256: string; executorEpochAdmissionPosition: DurablePosition; tokenAudience: typeof EAD_TOKEN_AUDIENCE; tokenPodUid: string; tokenExpiresAt: string; tokenResponseSha256: string; generationKeyFingerprintSha256: string;
  credentialState: "Issued" | "Consumed"; receiveGateState: "Held" | "Released"; casTransition: "Issued->Consumed"; issuedPosition: DurablePosition; consumePosition: DurablePosition | null; releasePosition: DurablePosition | null;
  acknowledgementState: "Unknown"; ackPolicy: "NoRetransmit"; crashAfterConsumeOutcome: "InfrastructureFailed"; executorReplacementAllowed: false;
}

export interface SpawnLeasePayload {
  schemaVersion: "chaos.spawn-lease/v1"; campaignId: string; grantId: string; spawnLeaseId: string; grantConsumedSha256: string; releaseManifestSha256: string; machineId: string; bootId: string; nodeId: string; hostIncarnation: string; enrollmentEpoch: number; hostWitnessSignerSpkiSha256: string;
  freshnessLease: { leaseId: string; digestSha256: string; clockId: string; bootId: string; consumeEpoch: number; expiresAtTicks: number; policy: "MustBeFreshAtConsume" }; admissionHeadSha256: string; witnessValidityEpoch: number; rootGeneration: number; storageGeneration: number | null; executorTerm: number; monotonicClockId: string; consumeEpoch: number;
  executableRootLease: { leaseId: string; digestSha256: string; clockId: string; bootId: string; consumeEpoch: number; expiresAtTicks: number; policy: "FinalExecutableRoot" }; containerId: string; launcherFd: { fd: number; identity: string; sha256: string }; executableFd: { fd: number; identity: string; sha256: string }; intendedChildIdentity: string; issuedPosition: DurablePosition; expiresAtTicks: number; singleUseRow: { rowKey: string; expectedState: "Issued" };
}

export type ValidatedControlPayload = ActionIdentityPayload | GenerationGrantRequestPayload | GenerationGrantResponsePayload | ReceiverAttestationPayload | SpawnLeasePayload;
export type SignerRole = "controller" | "effect-executor" | "stackd" | "host-witness" | "agent";

export interface SignedControlEnvelope {
  schemaVersion: "chaos.signed-control-envelope/v2";
  protocolVersion: 2;
  payloadType: "action-identity" | "generation-grant-request" | "generation-grant-response" | "receiver-attestation" | "spawn-lease";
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
    fencingMode: "none" | "genesis" | "replacement";
    securityProfile: "process-deterministic" | "storage-deterministic" | "platform-real";
    networkClass: "aimock-only" | "federation-direct-aimock" | "federation-direct-only" | "free-provider-observe";
    requiredCheckers: CheckerName[];
    checkerModes?: { BUD: BudgetMode };
    requiredCapabilities: string[];
  }>;
}

interface ApprovedScenarioBaseRow {
  id: string;
  tiers: ChaosTier[];
  capabilityGated: boolean;
  requiredCheckers: CheckerName[];
  checkerModes: { BUD: BudgetMode } | null;
  requiredCapabilities: string[];
}

type ApprovedScenarioRow = ApprovedScenarioBaseRow & {
  fencingMode: "none" | "genesis" | "replacement";
  securityProfile: "process-deterministic" | "storage-deterministic" | "platform-real";
  networkClass: "aimock-only" | "federation-direct-aimock" | "federation-direct-only" | "free-provider-observe";
};

const APPROVED_SCENARIO_BASE_ROWS: ApprovedScenarioBaseRow[] = [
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

const APPROVED_SCENARIO_ROWS: ApprovedScenarioRow[] = APPROVED_SCENARIO_BASE_ROWS.map((row) => ({
  ...row,
  fencingMode: row.id === "C01" ? "genesis" : ["C07", "C11", "C12", "C12F"].includes(row.id) ? "replacement" : "none",
  securityProfile: ["C09", "C14"].includes(row.id) ? "storage-deterministic" : ["C02I", "C02T", "C15N", "C15O", "C16", "C18"].includes(row.id) ? "platform-real" : "process-deterministic",
  networkClass: row.id === "C12F" ? "federation-direct-aimock" : row.id === "C16" ? "federation-direct-only" : row.id === "C15O" ? "free-provider-observe" : "aimock-only",
  requiredCheckers: ["EAD", ...(row.id === "C01" ? (["ACT", "FEN", ...row.requiredCheckers.slice(1)] as CheckerName[]) : row.requiredCheckers)],
}));

export interface SpecimenDeclaration {
  evidenceScope: "campaign";
  schemaVersion: "chaos.specimen-declaration/v1";
  campaignId: string;
  scenarioId: string;
  universe: number;
  seed: number;
  requiredCapabilities: string[];
  selectedCheckers: CheckerName[];
  assertions: Array<{ id: string; checker: CheckerName; positiveEvidence: string; rejects: string; mode?: BudgetMode }>;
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

function requireExactFields(value: unknown, fields: readonly string[], label: string): Record<string, unknown> {
  const record = requireRecord(value);
  const actual = Object.keys(record).sort();
  const expected = [...fields].sort();
  if (actual.length !== expected.length || actual.some((field, index) => field !== expected[index])) throw new Error(`${label} must contain exactly the approved fields`);
  return record;
}

function requireNonemptyString(value: unknown, field: string): string {
  if (typeof value !== "string" || value.length === 0) throw new Error(`${field} must be a nonempty string`);
  return value;
}

function daysBeforeYear(year: number): number {
  const prior = year - 1;
  return 365 * prior + Math.floor(prior / 4) - Math.floor(prior / 100) + Math.floor(prior / 400);
}

function isGregorianLeapYear(year: number): boolean {
  return year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
}

export function parseCanonicalRfc3339Instant(value: string): bigint {
  const match = CANONICAL_RFC3339_PATTERN.exec(value);
  if (match?.groups === undefined) throw new Error(`timestamp does not match ${CANONICAL_RFC3339_GRAMMAR}`);
  const year = Number(match.groups.year); const month = Number(match.groups.month); const day = Number(match.groups.day);
  const hour = Number(match.groups.hour); const minute = Number(match.groups.minute); const second = Number(match.groups.second);
  if (year === 0) throw new Error("RFC3339 year 0000 is outside the canonical authority range");
  const monthLengths = [31, isGregorianLeapYear(year) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (day > monthLengths[month - 1]!) throw new Error("timestamp contains an impossible Gregorian date");
  const daysBeforeMonth = monthLengths.slice(0, month - 1).reduce((sum, length) => sum + length, 0);
  const localSeconds = (BigInt(daysBeforeYear(year) + daysBeforeMonth + day - 1) * SECONDS_PER_DAY) + BigInt(hour * 3600 + minute * 60 + second);
  const offset = match.groups.offset!;
  let offsetSeconds = 0;
  if (offset !== "Z") {
    const magnitude = Number(offset.slice(1, 3)) * 3600 + Number(offset.slice(4, 6)) * 60;
    if (offset[0] === "-" && magnitude === 0) throw new Error("RFC3339 -00:00 denotes an unknown offset and cannot identify an authority instant");
    offsetSeconds = offset[0] === "+" ? magnitude : -magnitude;
  }
  const fraction = BigInt((match.groups.fraction ?? "").padEnd(9, "0") || "0");
  const instant = (localSeconds - BigInt(offsetSeconds)) * NANOSECONDS_PER_SECOND + fraction;
  const endExclusive = BigInt(daysBeforeYear(10_000)) * SECONDS_PER_DAY * NANOSECONDS_PER_SECOND;
  if (instant < 0n || instant >= endExclusive) throw new Error("timestamp offset normalizes outside years 0001-9999");
  return instant;
}

function assertUniqueField(values: readonly unknown[], field: string, label: string): void {
  const seen = new Set<string>();
  for (const value of values) {
    const record = requireRecord(value);
    const identity = record[field];
    if (typeof identity !== "string") throw new Error(`${label} entry is missing ${field}`);
    if (seen.has(identity)) throw new Error(`${label} contains duplicate ${field} ${identity}`);
    seen.add(identity);
  }
}

function assertUniqueIds(values: readonly unknown[], label: string): void {
  assertUniqueField(values, "id", label);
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

  if (version === "chaos.artifact-manifest/v1" || version === "chaos.artifact-measurements/v1") {
    const artifacts = record.artifacts as unknown[];
    assertUniqueIds(artifacts, "artifacts");
    if (version === "chaos.artifact-manifest/v1") {
      const ids = artifacts.map((artifact) => String(requireRecord(artifact).id));
      if (JSON.stringify(ids) !== JSON.stringify([...ids].sort())) throw new Error("artifact manifest entries must be canonically sorted by id");
    }
  } else if (version === "chaos.checkout-record/v1") {
    const checkouts = record.checkouts as Array<Record<string, unknown>>;
    assertUniqueField(checkouts, "sourceRepository", "checkout record repositories");
    assertUniqueField(checkouts, "checkoutPath", "checkout record paths");
    for (const checkout of checkouts) {
      if (checkout.expectedGitSha !== checkout.observedGitSha) throw new Error(`checkout record expected and observed Git SHA differ for ${String(checkout.sourceRepository)}`);
      if ((checkout.tag === undefined) !== (checkout.tagCommitSha === undefined) || (checkout.tag !== undefined && checkout.tagCommitSha !== checkout.expectedGitSha)) throw new Error(`checkout reviewed tag does not resolve to expected Git SHA for ${String(checkout.sourceRepository)}`);
    }
  } else if (version === "chaos.scenario-catalog/v1") {
    const scenarioIds = (record.scenarios as Array<Record<string, unknown>>).map((scenario) => scenario.id);
    if (canonicalJson(scenarioIds) !== canonicalJson(APPROVED_SCENARIO_IDS)) throw new Error("scenario catalog must contain the exact approved 23 rows in order");
  } else if (version === "chaos.workload-catalog/v1") {
    assertUniqueField(record.workloads as unknown[], "id", "workload IDs");
  } else if (version === "chaos.runtime-image-policy/v1") {
    assertUniqueField(record.runtimeArtifacts as unknown[], "id", "runtime policy artifacts");
    const repositories = (record.sourceRepositories as Array<Record<string, unknown>>).map((entry) => String(entry.repository));
    if (new Set(repositories).size !== repositories.length) throw new Error("runtime policy source repositories must be unique");
    const members = record.archiveMembers as Record<string, unknown>;
    const values = members.valuesVariants as Record<string, string>;
    const valuesDescriptors = members.valuesDescriptors as Record<string, string>;
    const scenarioTemplates = members.scenarioTemplates as Record<string, string>;
    const workloadCommands = members.workloadCommands as Record<string, string>;
    const memberPaths = [members.runtimePolicy, members.releaseManifest, members.sourceLock, members.artifacts, members.chart, ...Object.values(values), ...Object.values(valuesDescriptors), members.capability, members.scenario, ...Object.values(scenarioTemplates), members.workload, ...Object.values(workloadCommands), members.hostWitnessBundle];
    if (canonicalJson(Object.keys(scenarioTemplates)) !== canonicalJson(APPROVED_SCENARIO_IDS)) throw new Error("runtime policy template members must exactly cover the approved 23 scenario IDs in order");
    if (canonicalJson(Object.keys(values).sort()) !== canonicalJson(Object.keys(valuesDescriptors).sort())) throw new Error("runtime policy values bytes and descriptor variants must exactly cover each other");
    if (new Set(memberPaths).size !== memberPaths.length) throw new Error("runtime policy archive member paths must be unique");
    const content = record.contentDigests as Record<string, unknown>;
    const contentValues = content.valuesVariants as Record<string, string>;
    const contentDescriptors = content.valuesDescriptors as Record<string, string>;
    if (canonicalJson(Object.keys(values).sort()) !== canonicalJson(Object.keys(contentValues).sort()) || canonicalJson(Object.keys(valuesDescriptors).sort()) !== canonicalJson(Object.keys(contentDescriptors).sort())) throw new Error("runtime policy values member and digest variants must exactly cover each other");
    for (const artifact of record.runtimeArtifacts as Array<Record<string, unknown>>) {
      const join = artifact.join as Record<string, unknown>;
      if (artifact.kind === "source-built-binary" && !repositories.includes(String(join.sourceRepository))) throw new Error(`runtime policy artifact ${String(artifact.id)} references an undeclared source repository`);
    }
  } else if (version === "chaos.extraction-index/v1") {
    assertUniqueField(record.entries as unknown[], "path", "extraction paths");
  } else if (version === "chaos.capability-manifest/v1") {
    assertUniqueIds(record.checkers as unknown[], "checkers");
    assertUniqueIds(record.capabilities as unknown[], "capabilities");
    assertUniqueIds(record.scenarios as unknown[], "scenarios");
  } else if (version === "chaos.reviewed-source-pins/v1") {
    const repositories = record.repositories as Array<Record<string, unknown>>;
    assertUniqueField(repositories, "repository", "reviewed source pin repositories");
    if (canonicalJson(repositories.map((pin) => pin.repository)) !== canonicalJson(REVIEWED_SOURCE_REPOSITORY_ORDER)) {
      throw new Error("reviewed source pins must exactly cover the reviewed repository set in canonical order");
    }
  } else if (version === "chaos.specimen-declaration/v1") {
    assertUniqueIds(record.assertions as unknown[], "assertions");
  }
  return record;
}

export function validateReviewedSourcePins(value: unknown): ReviewedSourcePins {
  return validateVersionedDocument(value, "chaos.reviewed-source-pins/v1") as unknown as ReviewedSourcePins;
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

export interface TrustedEd25519Key {
  role: SignerRole;
  publicKeyBase64: string;
  receiverId?: string;
  receiverIncarnation?: string;
}

export type TrustedEd25519Keyring = Readonly<Record<string, TrustedEd25519Key>>;

const MAX_SIGNED_PAYLOAD_BYTES = 1024 * 1024;
export const MAX_SIGNED_ENVELOPE_BYTES = 1_402_200;
const MAX_PAYLOAD_BASE64_LENGTH = 1_398_104;
const HOST_WITNESS_DOMAIN = Buffer.from("cortexkit-chaos-host-witness\0", "utf8");
const ED25519_GROUP_ORDER = 2n ** 252n + 27742317777372353535851937790883648493n;
const ED25519_FIELD = (1n << 255n) - 19n;

function modulo(value: bigint): bigint {
  const reduced = value % ED25519_FIELD;
  return reduced < 0n ? reduced + ED25519_FIELD : reduced;
}

function modularPower(base: bigint, exponent: bigint): bigint {
  let result = 1n;
  let factor = modulo(base);
  let remaining = exponent;
  while (remaining > 0n) {
    if ((remaining & 1n) === 1n) result = modulo(result * factor);
    factor = modulo(factor * factor);
    remaining >>= 1n;
  }
  return result;
}

function modularInverse(value: bigint): bigint {
  return modularPower(value, ED25519_FIELD - 2n);
}

const ED25519_D = modulo(-121665n * modularInverse(121666n));
const ED25519_SQRT_MINUS_ONE = modularPower(2n, (ED25519_FIELD - 1n) / 4n);

function littleEndianInteger(bytes: Uint8Array): bigint {
  let value = 0n;
  for (let index = bytes.byteLength - 1; index >= 0; index -= 1) value = (value << 8n) + BigInt(bytes[index]!);
  return value;
}

function isWeakEd25519PublicKey(bytes: Uint8Array): boolean {
  const encoded = Uint8Array.from(bytes);
  const sign = encoded[31]! >>> 7;
  encoded[31] = encoded[31]! & 0x7f;
  const y = littleEndianInteger(encoded);
  if (y >= ED25519_FIELD) throw new Error("Ed25519 public key or signature point has a non-canonical encoding");
  const ySquared = modulo(y * y);
  const xSquared = modulo((ySquared - 1n) * modularInverse(ED25519_D * ySquared + 1n));
  let x = modularPower(xSquared, (ED25519_FIELD + 3n) / 8n);
  if (modulo(x * x) !== xSquared) x = modulo(x * ED25519_SQRT_MINUS_ONE);
  if (modulo(x * x) !== xSquared || (x === 0n && sign === 1)) throw new Error("Ed25519 public key or signature point is not a valid curve point");
  if (Number(x & 1n) !== sign) x = modulo(-x);

  type ExtendedPoint = readonly [x: bigint, y: bigint, z: bigint, t: bigint];
  // Complete a=-1 extended-Edwards addition (Hisil et al. 2008, EFD add-2008-hwcd-3) avoids inversions while checking public points.
  const add = (left: ExtendedPoint, right: ExtendedPoint): ExtendedPoint => {
    const [x1, y1, z1, t1] = left; const [x2, y2, z2, t2] = right;
    const a = modulo((y1 - x1) * (y2 - x2)); const b = modulo((y1 + x1) * (y2 + x2));
    const c = modulo(2n * ED25519_D * t1 * t2); const d = modulo(2n * z1 * z2);
    const e = modulo(b - a); const f = modulo(d - c); const g = modulo(d + c); const h = modulo(b + a);
    return [modulo(e * f), modulo(g * h), modulo(f * g), modulo(e * h)];
  };
  const multiply = (point: ExtendedPoint, scalar: bigint): ExtendedPoint => {
    let result: ExtendedPoint = [0n, 1n, 1n, 0n]; let factor = point; let remaining = scalar;
    while (remaining > 0n) { if ((remaining & 1n) === 1n) result = add(result, factor); factor = add(factor, factor); remaining >>= 1n; }
    return result;
  };
  const identity = ([pointX, pointY, pointZ]: ExtendedPoint) => pointX === 0n && modulo(pointY - pointZ) === 0n;
  const point: ExtendedPoint = [x, y, 1n, modulo(x * y)];
  return identity(multiply(point, 8n)) || !identity(multiply(point, ED25519_GROUP_ORDER));
}

function decodeCanonicalBase64(value: string, field: string, maximumEncodedLength = Number.MAX_SAFE_INTEGER): Buffer {
  if (value.length > maximumEncodedLength) throw new Error(`${field} exceeds its encoded size limit`);
  const bytes = Buffer.from(value, "base64");
  if (bytes.toString("base64") !== value) throw new Error(`${field} is not canonical base64`);
  return bytes;
}

function lengthPrefixed(bytes: Uint8Array): Buffer {
  if (bytes.byteLength > 0xffff_ffff) throw new Error("signed envelope preimage field exceeds uint32 framing");
  const length = Buffer.allocUnsafe(4);
  length.writeUInt32BE(bytes.byteLength);
  return Buffer.concat([length, bytes]);
}

export function signedEnvelopePreimage(envelope: SignedControlEnvelope, payloadBytes: Uint8Array): Buffer {
  return Buffer.concat([
    SIGNING_DOMAIN,
    lengthPrefixed(Buffer.from(envelope.schemaVersion, "utf8")),
    lengthPrefixed(Buffer.from(String(envelope.protocolVersion), "ascii")),
    lengthPrefixed(Buffer.from(envelope.payloadType, "utf8")),
    lengthPrefixed(Buffer.from(envelope.keyId, "utf8")),
    lengthPrefixed(payloadBytes),
  ]);
}

const PAYLOAD_SCHEMA_BY_TYPE = {
  "action-identity": "chaos.action-identity/v1",
  "generation-grant-request": "chaos.generation-grant-request/v1",
  "generation-grant-response": "chaos.generation-grant-response/v1",
  "receiver-attestation": "chaos.receiver-attestation/v1",
  "spawn-lease": "chaos.spawn-lease/v1",
} as const satisfies Record<SignedControlEnvelope["payloadType"], KnownSchemaVersion>;

function assertCanonicalEd25519Signature(signature: Buffer): void {
  if (isWeakEd25519PublicKey(signature.subarray(0, 32))) throw new Error("Ed25519 signature R is small-order or outside the prime-order subgroup");
  let scalar = 0n;
  for (let index = 63; index >= 32; index -= 1) scalar = (scalar << 8n) | BigInt(signature[index]!);
  if (scalar >= ED25519_GROUP_ORDER) throw new Error("Ed25519 signature scalar is non-canonical");
}

function rejectNoncanonicalJsonNumbers(bytes: Uint8Array): void {
  let inString = false; let escaped = false;
  for (let index = 0; index < bytes.byteLength; index += 1) { const byte = bytes[index]!; if (inString) { if (escaped) escaped = false; else if (byte === 0x5c) escaped = true; else if (byte === 0x22) inString = false; continue; } if (byte === 0x22) { inString = true; continue; } if (byte === 0x2d || (byte >= 0x30 && byte <= 0x39)) { let end = index + 1; while (end < bytes.byteLength && ![0x2c, 0x5d, 0x7d, 0x3a, 0x20, 0x0a, 0x0d, 0x09].includes(bytes[end]!)) end += 1; const token = Buffer.from(bytes.subarray(index, end)).toString("ascii"); if (token === "-0" || /[.eE]/.test(token)) throw new Error("signed payload JSON numbers must use canonical integer lexical form"); index = end - 1; } }
}

function parseJsonPayload<T>(payloadBytes: Uint8Array, expectedVersion: KnownSchemaVersion, label: string): T {
  rejectNoncanonicalJsonNumbers(payloadBytes);
  let payload: unknown;
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(payloadBytes);
    payload = JSON.parse(text) as unknown;
  } catch (error) {
    throw new Error(`${label} is not strict UTF-8 JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  try {
    validateVersionedDocument(payload, expectedVersion);
  } catch (error) {
    throw new Error(`${label} validation failed: ${error instanceof Error ? error.message : String(error)}`);
  }
  return payload as T;
}

function assertSpawnLeasePayloadSemantics(spawn: SpawnLeasePayload): void {
  const freshness = spawn.freshnessLease; const root = spawn.executableRootLease;
  if (freshness.policy !== "MustBeFreshAtConsume" || root.policy !== "FinalExecutableRoot" || freshness.clockId !== spawn.monotonicClockId || root.clockId !== spawn.monotonicClockId || freshness.bootId !== spawn.bootId || root.bootId !== spawn.bootId || freshness.consumeEpoch !== spawn.consumeEpoch || root.consumeEpoch !== spawn.consumeEpoch || spawn.issuedPosition.executorTerm !== spawn.executorTerm) {
    throw new Error("spawn lease fields do not bind one policy, clock, boot, consume epoch, and executor term");
  }
}

export function validateSpawnLeasePayload(value: unknown): SpawnLeasePayload {
  validateVersionedDocument(value, "chaos.spawn-lease/v1");
  const spawn = value as SpawnLeasePayload;
  assertSpawnLeasePayloadSemantics(spawn);
  return spawn;
}

function assertControlPayloadSemantics(payloadType: SignedControlEnvelope["payloadType"], payload: ValidatedControlPayload): void {
  if (payloadType === "spawn-lease") {
    assertSpawnLeasePayloadSemantics(payload as SpawnLeasePayload);
    return;
  }
  if (payloadType !== "action-identity") return;
  const action = payload as ActionIdentityPayload;
  if (action.episode < 1 || action.phaseTuple.scenarioId !== action.scenarioId || action.phaseTuple.universe !== action.universe || action.phaseTuple.episode !== action.episode || action.phaseTuple.phase !== action.phase) {
    throw new Error("action phaseTuple must exactly equal top-level scenario, universe, episode, and phase");
  }
}

type PreparedKey = { role: SignerRole; publicKey: ReturnType<typeof createPublicKey>; spkiSha256: string; receiverId?: string; receiverIncarnation?: string };
type PreparedKeyring = Map<string, PreparedKey>;

function prepareTrustedKeyring(trustedKeyring: TrustedEd25519Keyring): PreparedKeyring {
  const prepared: PreparedKeyring = new Map();
  const publicKeyOwners = new Map<string, string>();
  for (const [keyId, entry] of Object.entries(trustedKeyring)) {
    const keyBytes = decodeCanonicalBase64(entry.publicKeyBase64, `trusted public key ${keyId}`, 44);
    if (keyBytes.byteLength !== 32) throw new Error(`trusted public key ${keyId} must contain exactly 32 bytes`);
    const keyHex = keyBytes.toString("hex");
    if (isWeakEd25519PublicKey(keyBytes)) throw new Error(`trusted public key ${keyId} is small-order or outside the prime-order subgroup`);
    const priorOwner = publicKeyOwners.get(keyHex);
    if (priorOwner !== undefined) throw new Error(`trusted public key is duplicated by key IDs ${priorOwner} and ${keyId}`);
    publicKeyOwners.set(keyHex, keyId);
    try {
      prepared.set(keyId, {
        role: entry.role,
        publicKey: createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, keyBytes]), format: "der", type: "spki" }),
        spkiSha256: createHash("sha256").update(Buffer.concat([ED25519_SPKI_PREFIX, keyBytes])).digest("hex"),
        ...(entry.receiverId === undefined ? {} : { receiverId: entry.receiverId }),
        ...(entry.receiverIncarnation === undefined ? {} : { receiverIncarnation: entry.receiverIncarnation }),
      });
    } catch (error) {
      throw new Error(`trusted public key ${keyId} is invalid: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  return prepared;
}

function verifySignature(
  keyring: PreparedKeyring,
  keyId: string,
  requiredRole: SignerRole,
  preimage: Uint8Array,
  signatureBase64: string,
): string {
  const trustedKey = keyring.get(keyId);
  if (trustedKey === undefined) throw new Error(`unknown keyId: ${keyId}`);
  if (trustedKey.role !== requiredRole) {
    throw new Error(`signer role mismatch for ${keyId}: expected ${requiredRole}, got ${trustedKey.role}`);
  }
  const signatureBytes = decodeCanonicalBase64(signatureBase64, "signatureBase64", 88);
  if (signatureBytes.byteLength !== 64) throw new Error("signatureBase64 must contain exactly 64 signature bytes");
  assertCanonicalEd25519Signature(signatureBytes);
  if (!verifyEd25519(null, preimage, trustedKey.publicKey, signatureBytes)) throw new Error("Ed25519 signature verification failed");
  return trustedKey.spkiSha256;
}

function verifyGrantRequestProofOfPossession(envelope: SignedControlEnvelope, payload: GenerationGrantRequestPayload, payloadBytes: Uint8Array): string {
  const keyBytes = decodeCanonicalBase64(payload.ephemeralPublicKeyBase64, "ephemeralPublicKeyBase64", 44);
  if (keyBytes.byteLength !== 32) throw new Error("ephemeralPublicKeyBase64 must contain exactly 32 bytes");
  if (isWeakEd25519PublicKey(keyBytes)) throw new Error("embedded ephemeral Ed25519 key is small-order or outside the prime-order subgroup");
  const spki = Buffer.concat([ED25519_SPKI_PREFIX, keyBytes]);
  const spkiSha256 = createHash("sha256").update(spki).digest("hex");
  if (envelope.keyId !== `ed25519-spki-sha256:${spkiSha256}`) throw new Error("generation grant request keyId must be the canonical embedded ephemeral key fingerprint");
  const signatureBytes = decodeCanonicalBase64(envelope.signatureBase64, "signatureBase64", 88);
  if (signatureBytes.byteLength !== 64) throw new Error("signatureBase64 must contain exactly 64 signature bytes");
  assertCanonicalEd25519Signature(signatureBytes);
  const publicKey = createPublicKey({ key: spki, format: "der", type: "spki" });
  if (!verifyEd25519(null, signedEnvelopePreimage(envelope, payloadBytes), publicKey, signatureBytes)) throw new Error("generation grant request proof-of-possession failed");
  return spkiSha256;
}

function requiredSignerRole(payloadType: SignedControlEnvelope["payloadType"], payload: ValidatedControlPayload): SignerRole {
  if (payloadType === "action-identity") return "controller";
  if (payloadType === "generation-grant-request") return "stackd";
  if (payloadType === "generation-grant-response") return "effect-executor";
  if (payloadType === "spawn-lease") return "host-witness";
  const attestation = payload as ReceiverAttestationPayload;
  if (attestation.expectedReceiver.id !== attestation.receiverId || attestation.expectedReceiver.role !== attestation.receiverRole) {
    throw new Error("receiver attestation does not match its signed expected receiver identity");
  }
  return attestation.receiverRole;
}

function verifyHostWitness(response: GenerationGrantResponsePayload, keyring: PreparedKeyring): { payload: HostWitnessPayload; signerSpkiSha256: string } {
  const nested = response.hostWitness;
  const bytes = decodeCanonicalBase64(nested.payloadBase64, "hostWitness.payloadBase64", MAX_PAYLOAD_BASE64_LENGTH);
  if (bytes.byteLength > MAX_SIGNED_PAYLOAD_BYTES) throw new Error("host witness payload exceeds 1 MiB");
  const digest = createHash("sha256").update(bytes).digest("hex");
  if (digest !== nested.payloadSha256) throw new Error("host witness payload digest mismatch");
  const signerSpkiSha256 = verifySignature(keyring, nested.keyId, "host-witness", Buffer.concat([HOST_WITNESS_DOMAIN, bytes]), nested.signatureBase64);
  const witness = parseJsonPayload<HostWitnessPayload>(bytes, "chaos.host-witness/v1", "host-witness payload");
  const bindings: Array<[unknown, unknown, string]> = [
    [response.campaignId, witness.campaignId, "campaignId"],
    [response.universe, witness.universe, "universe"],
    [response.podUid, witness.podUid, "podUid"],
    [response.containerName, witness.containerName, "containerName"],
    [response.ephemeralPublicKeyBase64, witness.ephemeralPublicKeyBase64, "ephemeralPublicKeyBase64"],
    [response.bootNonceBase64, witness.bootNonceBase64, "bootNonceBase64"],
    [response.generationEpoch, witness.generationEpoch, "generationEpoch"],
    [response.executorTerm, witness.executorTerm, "executorTerm"],
    [response.leaseHolderIncarnation, witness.leaseHolderIncarnation, "leaseHolderIncarnation"],
    [response.leaseAcquisitionId, witness.leaseAcquisitionId, "leaseAcquisitionId"],
    [response.leaseAcquisitionTokenSha256, witness.leaseAcquisitionTokenSha256, "leaseAcquisitionTokenSha256"],
    [response.requestSha256, witness.requestSha256, "requestSha256"],
  ];
  for (const [outer, observed, field] of bindings) {
    if (outer !== observed) throw new Error(`host witness ${field} does not match generation grant response`);
  }
  return { payload: witness, signerSpkiSha256 };
}

const VERIFIED_SIGNED_ENVELOPE = Symbol("verified-signed-envelope");
export interface VerifiedSignedEnvelope { readonly [VERIFIED_SIGNED_ENVELOPE]: true }
interface VerifiedSignedEnvelopeState { envelope: SignedControlEnvelope; payloadBytes: Uint8Array; payload: ValidatedControlPayload; signerSpkiSha256: string; rawBytes: Uint8Array; rawSha256: string; hostWitness?: HostWitnessPayload; nestedHostWitnessSignerSpkiSha256?: string }
const verifiedSignedEnvelopes = new WeakMap<object, VerifiedSignedEnvelopeState>();

export function validateSignedEnvelopeBytes(bytes: Uint8Array, trustedKeyring: TrustedEd25519Keyring): VerifiedSignedEnvelope {
  if (bytes.byteLength > MAX_SIGNED_ENVELOPE_BYTES) throw new Error(`signed envelope exceeds ${MAX_SIGNED_ENVELOPE_BYTES} bytes`);
  if (bytes[0] !== 0x7b || bytes[bytes.byteLength - 1] !== 0x7d) throw new Error("signed envelope must be exact JSON bytes without leading or trailing whitespace");
  let value: unknown; let rawText: string; try { rawText = new TextDecoder("utf-8", { fatal: true }).decode(bytes); value = JSON.parse(rawText) as unknown; } catch { throw new Error("signed envelope is not strict UTF-8 JSON"); }
  if (canonicalJson(value) !== rawText) throw new Error("signed envelope wrapper must be exact canonical JSON bytes");
  const validated = validateSignedEnvelope(value, trustedKeyring); const token = Object.freeze({ [VERIFIED_SIGNED_ENVELOPE]: true as const });
  verifiedSignedEnvelopes.set(token, { ...structuredClone(validated), payloadBytes: Uint8Array.from(validated.payloadBytes), rawBytes: Uint8Array.from(bytes), rawSha256: createHash("sha256").update(bytes).digest("hex") }); return token;
}
export function inspectVerifiedSignedEnvelope(token: VerifiedSignedEnvelope): VerifiedSignedEnvelopeState { const state = verifiedSignedEnvelopes.get(token); if (state === undefined) throw new Error("unrecognized verified envelope token"); return { ...structuredClone(state), payloadBytes: Uint8Array.from(state.payloadBytes), rawBytes: Uint8Array.from(state.rawBytes) }; }
function validateSignedEnvelope(
  value: unknown,
  trustedKeyring: TrustedEd25519Keyring,
): { envelope: SignedControlEnvelope; payloadBytes: Uint8Array; payload: ValidatedControlPayload; signerSpkiSha256: string; hostWitness?: HostWitnessPayload } {
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    const encodedPayload = (value as Record<string, unknown>).payloadBase64;
    if (typeof encodedPayload === "string" && encodedPayload.length > MAX_PAYLOAD_BASE64_LENGTH) {
      throw new Error("payloadBase64 exceeds its encoded size limit");
    }
  }
  validateVersionedDocument(value, "chaos.signed-control-envelope/v2");
  const envelope = value as SignedControlEnvelope;
  const payloadBytes = decodeCanonicalBase64(envelope.payloadBase64, "payloadBase64", MAX_PAYLOAD_BASE64_LENGTH);
  if (payloadBytes.byteLength > MAX_SIGNED_PAYLOAD_BYTES) throw new Error("signed payload exceeds 1 MiB");
  const actualDigest = createHash("sha256").update(payloadBytes).digest("hex");
  if (actualDigest !== envelope.payloadSha256) throw new Error(`payload digest mismatch: expected ${envelope.payloadSha256}, got ${actualDigest}`);
  const payload = parseJsonPayload<ValidatedControlPayload>(payloadBytes, PAYLOAD_SCHEMA_BY_TYPE[envelope.payloadType], `${envelope.payloadType} payload`);
  assertControlPayloadSemantics(envelope.payloadType, payload);
  const keyring = prepareTrustedKeyring(trustedKeyring);
  const signerSpkiSha256 = envelope.payloadType === "generation-grant-request"
    ? verifyGrantRequestProofOfPossession(envelope, payload as GenerationGrantRequestPayload, payloadBytes)
    : verifySignature(keyring, envelope.keyId, requiredSignerRole(envelope.payloadType, payload), signedEnvelopePreimage(envelope, payloadBytes), envelope.signatureBase64);
  if (envelope.payloadType === "receiver-attestation") {
    const attestation = payload as ReceiverAttestationPayload;
    const trustedReceiver = keyring.get(envelope.keyId);
    if (trustedReceiver?.receiverId !== attestation.receiverId || trustedReceiver.receiverIncarnation !== attestation.receiverIncarnation) throw new Error("receiver signing key is not enrolled for the exact receiverId and incarnationId");
  }
  const hostWitness = envelope.payloadType === "generation-grant-response"
    ? verifyHostWitness(payload as GenerationGrantResponsePayload, keyring)
    : undefined;
  return { envelope, payloadBytes, payload, signerSpkiSha256, ...(hostWitness === undefined ? {} : { hostWitness: hostWitness.payload, nestedHostWitnessSignerSpkiSha256: hostWitness.signerSpkiSha256 }) };
}

export function validateCapabilityManifest(value: unknown): CapabilityManifest {
  validateVersionedDocument(value, "chaos.capability-manifest/v1");
  const manifest = value as CapabilityManifest;
  assertUniqueIds(manifest.checkers, "checkers");
  assertUniqueIds(manifest.capabilities, "capabilities");
  assertUniqueIds(manifest.scenarios, "scenarios");

  const checkerContractDigest = createHash("sha256").update(canonicalJson(manifest.checkers)).digest("hex");
  if (checkerContractDigest !== APPROVED_CHECKER_CONTRACT_SHA256) {
    throw new Error("checker evidence and rejection contracts do not match the approved source-owned definitions");
  }
  const capabilityContractDigest = createHash("sha256").update(canonicalJson(manifest.capabilities)).digest("hex");
  if (capabilityContractDigest !== APPROVED_CAPABILITY_CONTRACT_SHA256) {
    throw new Error("capability primitive sets do not match the approved source-owned definitions");
  }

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
    fencingMode: scenario.fencingMode,
    securityProfile: scenario.securityProfile,
    networkClass: scenario.networkClass,
    requiredCheckers: scenario.requiredCheckers,
    checkerModes: scenario.checkerModes ?? null,
    requiredCapabilities: scenario.requiredCapabilities,
  }));
  if (canonicalJson(rows) !== canonicalJson(APPROVED_SCENARIO_ROWS)) {
    throw new Error(`capability manifest does not match the exact approved scenario rows: ${APPROVED_SCENARIO_IDS.join(", ")}`);
  }
  return manifest;
}

export function validateSpecimenDeclaration(value: unknown, capabilities: CapabilityManifest): SpecimenDeclaration {
  if (typeof value === "object" && value !== null && "evidenceScope" in value && value.evidenceScope === "local-posix-c03-only") throw new Error("local POSIX C03 evidence cannot be promoted to a campaign specimen");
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
  const assertionCounts = new Map<CheckerName, number>();
  for (const assertion of specimen.assertions) {
    if (!selected.has(assertion.checker)) throw new Error(`assertion ${assertion.id} uses unselected checker ${assertion.checker}`);
    if (assertion.checker !== "BUD" && assertion.mode !== undefined) {
      throw new Error(`assertion ${assertion.id} declares a budget mode for non-BUD checker ${assertion.checker}`);
    }
    assertionCounts.set(assertion.checker, (assertionCounts.get(assertion.checker) ?? 0) + 1);
  }
  for (const checker of selected) {
    if ((assertionCounts.get(checker) ?? 0) === 0) throw new Error(`selected checker ${checker} has no consuming assertion`);
  }

  const scenario = capabilities.scenarios.find((entry) => entry.id === specimen.scenarioId);
  if (scenario === undefined) throw new Error(`specimen references undeclared scenario ${specimen.scenarioId}`);
  for (const required of scenario.requiredCapabilities) {
    if (!specimen.requiredCapabilities.includes(required)) throw new Error(`specimen omits scenario capability ${required}`);
  }
  for (const required of scenario.requiredCheckers) {
    if (!selected.has(required)) throw new Error(`specimen omits scenario checker ${required}`);
    if ((assertionCounts.get(required) ?? 0) === 0) throw new Error(`scenario checker ${required} has no consuming assertion`);
  }
  if (scenario.checkerModes !== undefined) {
    const matchingMode = specimen.assertions.some((assertion) => assertion.checker === "BUD" && assertion.mode === scenario.checkerModes?.BUD);
    if (!matchingMode) throw new Error(`scenario ${scenario.id} requires a consuming BUD assertion with mode ${scenario.checkerModes.BUD}`);
  }
  return specimen;
}

const GRANT_STATES = ["AwaitingIncarnationAttestation", "AwaitingSpawnRelease", "ReleaseAuthorized", "Prepared", "Delivered", "Consumed"] as const;
const SPAWN_STATES = ["SpawnLeaseIssued", "ChildExecHeld", "SpawnLeaseConsumed", "ChildReleased"] as const;

function comparePosition(left: Record<string, unknown>, right: Record<string, unknown>): number {
  const sequence = Number(left.sequence) - Number(right.sequence);
  return sequence === 0 ? Number(left.offset) - Number(right.offset) : sequence;
}

function validatePositionSequence(entries: Array<Record<string, unknown>>, states: readonly string[], label: string): void {
  const first = entries[0];
  if (first === undefined) throw new Error(`${label} requires at least one durable state`);
  const firstPosition = first.position as Record<string, unknown>;
  for (let index = 0; index < entries.length; index += 1) {
    const entry = entries[index]!; const position = entry.position as Record<string, unknown>;
    if (entry.state !== states[index]) throw new Error(`${label} skips or reverses the required state transition at ${String(entry.state)}`);
    if (position.sourceId !== firstPosition.sourceId || position.fileId !== firstPosition.fileId || position.executorTerm !== firstPosition.executorTerm) throw new Error(`${label} positions must share one durable source and executor term`);
    if (index > 0) { const prior = entries[index - 1]!.position as Record<string, unknown>; if (Number(position.sequence) < Number(prior.sequence) || (position.sequence === prior.sequence && Number(position.offset) <= Number(prior.offset))) throw new Error(`${label} durable positions must be strictly monotonic`); }
  }
}

const VERIFIED_CAMPAIGN_EAD = Symbol("verified-campaign-ead");
export interface VerifiedCampaignEad { readonly [VERIFIED_CAMPAIGN_EAD]: true }
const verifiedCampaignEads = new WeakMap<object, { campaignId: string; admissionHeadSha256: string; digest: string; credentialLeaseSha256: string; durableDecisionPosition: Record<string, unknown>; durableHeadSha256: string }>();

export function validateCampaignLifecycle(value: unknown): Record<string, unknown> {
  const record = validateVersionedDocument(value, "chaos.campaign-lifecycle/v1"); const entries = record.entries as Array<Record<string, unknown>>;
  validatePositionSequence(entries, ["Declared", "CampaignAdmitted"], "campaign lifecycle");
  if (entries[0]?.eadEvidenceSha256 !== null || (entries.length === 2 && typeof entries[1]?.eadEvidenceSha256 !== "string")) throw new Error("CampaignAdmitted requires structural EAD evidence after Declared");
  return record;
}

export function verifyCampaignLifecycle(value: unknown, eadToken: VerifiedCampaignEad): Record<string, unknown> {
  const lifecycle = validateCampaignLifecycle(value); const ead = verifiedCampaignEads.get(eadToken); const admitted = (lifecycle.entries as Array<Record<string, unknown>>)[1];
  if (ead === undefined || admitted === undefined || lifecycle.campaignId !== ead.campaignId || admitted?.eadEvidenceSha256 !== ead.digest || lifecycle.admissionHeadSha256 !== ead.admissionHeadSha256) throw new Error("campaign lifecycle requires native verified EAD authority");
  const admittedPosition = requireRecord(admitted.position); const decisionPosition = ead.durableDecisionPosition;
  if (admittedPosition.sourceId !== decisionPosition.sourceId || admittedPosition.fileId !== decisionPosition.fileId || admittedPosition.executorTerm !== decisionPosition.executorTerm || comparePosition(decisionPosition, admittedPosition) >= 0) throw new Error("CampaignAdmitted must durably follow the exact verified EAD decision position and head");
  return lifecycle;
}
export function validateGenerationGrantLifecycle(value: unknown): Record<string, unknown> {
  const record = validateVersionedDocument(value, "chaos.generation-grant-lifecycle/v1");
  const entries = record.entries as Array<Record<string, unknown>>; validatePositionSequence(entries, GRANT_STATES, "generation grant lifecycle");
  if (entries.some((entry) => (entry.position as Record<string, unknown>).executorTerm !== record.executorTerm)) throw new Error("generation grant lifecycle top-level executorTerm must bind every durable position");
  return record;
}

export function validateSpawnLeaseLifecycle(value: unknown): Record<string, unknown> {
  const record = validateVersionedDocument(value, "chaos.spawn-lease-lifecycle/v1");
  const entries = record.entries as Array<Record<string, unknown>>; validatePositionSequence(entries, SPAWN_STATES, "spawn lease lifecycle");
  if (entries.some((entry) => (entry.position as Record<string, unknown>).executorTerm !== record.executorTerm)) throw new Error("spawn lifecycle top-level executorTerm must bind every durable position");
  return record;
}

export function validateGenerationGrantResponseLifecycle(responseValue: unknown, lifecycleValue: unknown): GenerationGrantResponsePayload {
  validateVersionedDocument(responseValue, "chaos.generation-grant-response/v1");
  const response = responseValue as GenerationGrantResponsePayload; const lifecycle = validateGenerationGrantLifecycle(lifecycleValue); const entries = lifecycle.entries as Array<Record<string, unknown>>;
  if (lifecycle.grantId !== response.grantId || lifecycle.campaignId !== response.campaignId || lifecycle.executorTerm !== response.executorTerm || createHash("sha256").update(canonicalJson(lifecycle)).digest("hex") !== response.grantLifecycleSha256) throw new Error("signed grant response does not bind the exact durable grant lifecycle");
  const releaseIndex = GRANT_STATES.indexOf("ReleaseAuthorized"); const responseIndex = GRANT_STATES.indexOf(response.state);
  if (entries.length <= releaseIndex || entries.length <= responseIndex) throw new Error("signed grant response exists before its legal durable lifecycle state");
  if (canonicalJson(entries[releaseIndex]!.position) !== canonicalJson(response.releaseAuthorizedPosition)) throw new Error("signed grant response does not bind prior ReleaseAuthorized position");
  return response;
}

const SERVICE_ACCOUNT_TOKEN_REVIEW_FIELDS = ["tokenSha256", "audience", "podUid", "namespace", "serviceAccountName", "containerName", "expiresAt", "reviewUid", "reviewResourceVersion", "reviewedAt", "validAtReview", "freshnessVerified", "observedBeforeExpiry"] as const;

export function validateServiceAccountTokenReviewAuthority(value: unknown): NativeServiceAccountTokenReviewAuthority {
  const review = requireExactFields(value, SERVICE_ACCOUNT_TOKEN_REVIEW_FIELDS, "service-account TokenReview authority");
  if (typeof review.tokenSha256 !== "string" || !/^[a-f0-9]{64}$/.test(review.tokenSha256)) throw new Error("TokenReview tokenSha256 must be one lowercase SHA-256 digest");
  if (review.audience !== GENERATION_GRANT_TOKEN_AUDIENCE) throw new Error("TokenReview audience is not approved for generation grants");
  for (const field of ["podUid", "namespace", "serviceAccountName", "containerName", "reviewUid", "reviewResourceVersion"] as const) requireNonemptyString(review[field], `TokenReview ${field}`);
  if (typeof review.reviewedAt !== "string" || typeof review.expiresAt !== "string") throw new Error("TokenReview timestamps must be strings");
  const reviewedAt = parseCanonicalRfc3339Instant(review.reviewedAt); const expiresAt = parseCanonicalRfc3339Instant(review.expiresAt);
  if (review.validAtReview !== true || review.freshnessVerified !== true || review.observedBeforeExpiry !== true || reviewedAt >= expiresAt) throw new Error("TokenReview lacks validity, freshness, observed-before-expiry, or strict review/expiry ordering");
  return structuredClone(review) as unknown as NativeServiceAccountTokenReviewAuthority;
}

const VERIFIED_SERVICE_ACCOUNT_TOKEN_REVIEW = Symbol("verified-service-account-token-review");
export interface VerifiedServiceAccountTokenReview { readonly [VERIFIED_SERVICE_ACCOUNT_TOKEN_REVIEW]: true }
const verifiedServiceAccountTokenReviews = new WeakMap<object, NativeServiceAccountTokenReviewAuthority>();
export function loadVerifiedServiceAccountTokenReview(nativeProof: never): VerifiedServiceAccountTokenReview {
  const authority = validateServiceAccountTokenReviewAuthority(verifyServiceAccountTokenReviewAuthority(nativeProof));
  const token = Object.freeze({ [VERIFIED_SERVICE_ACCOUNT_TOKEN_REVIEW]: true as const });
  verifiedServiceAccountTokenReviews.set(token, authority);
  return token;
}

const VERIFIED_GRANT_REQUEST = Symbol("verified-grant-request");
export interface VerifiedGrantRequest { readonly [VERIFIED_GRANT_REQUEST]: true }
const verifiedGrantRequests = new WeakMap<object, { envelope: VerifiedSignedEnvelope; payload: GenerationGrantRequestPayload; rawSha256: string }>();
export function assertGrantRequestAuthorityShape(token: VerifiedSignedEnvelope, value: unknown): void {
  const state = verifiedSignedEnvelopes.get(token);
  if (state === undefined || state.envelope.payloadType !== "generation-grant-request") throw new Error("grant request authority requires raw-byte-verified ephemeral proof-of-possession envelope");
  const review = validateServiceAccountTokenReviewAuthority(value);
  const payload = state.payload as GenerationGrantRequestPayload;
  const bindings: Array<[unknown, unknown, string]> = [
    [payload.serviceAccountTokenSha256, review.tokenSha256, "token digest"], [payload.serviceAccountTokenAudience, review.audience, "audience"],
    [payload.podUid, review.podUid, "Pod UID"], [payload.namespace, review.namespace, "namespace"], [payload.serviceAccountName, review.serviceAccountName, "service account"], [payload.containerName, review.containerName, "container"],
  ];
  for (const [observed, expected, field] of bindings) if (observed !== expected) throw new Error(`grant request does not bind verified TokenReview ${field}`);
}

export function verifyGrantRequest(token: VerifiedSignedEnvelope, tokenReviewToken: VerifiedServiceAccountTokenReview): VerifiedGrantRequest {
  const state = verifiedSignedEnvelopes.get(token);
  const review = verifiedServiceAccountTokenReviews.get(tokenReviewToken);
  if (review === undefined) throw new Error("grant request requires opaque native Kubernetes TokenReview authority");
  assertGrantRequestAuthorityShape(token, review);
  if (state === undefined || state.envelope.payloadType !== "generation-grant-request") throw new Error("grant request authority requires raw-byte-verified ephemeral proof-of-possession envelope");
  const payload = state.payload as GenerationGrantRequestPayload;
  const verified = Object.freeze({ [VERIFIED_GRANT_REQUEST]: true as const });
  verifiedGrantRequests.set(verified, { envelope: token, payload: structuredClone(payload), rawSha256: state.rawSha256 });
  return verified;
}

const VERIFIED_GRANT_CONSUMED = Symbol("verified-grant-consumed");
export interface VerifiedGrantConsumed { readonly [VERIFIED_GRANT_CONSUMED]: true }
interface VerifiedGrantConsumedState { signedEnvelope: VerifiedSignedEnvelope; request: VerifiedGrantRequest; lifecycle: Record<string, unknown>; rawEnvelopeSha256: string; nestedHostWitnessSignerSpkiSha256: string; canonicalContainerId: string }
const verifiedGrantConsumed = new WeakMap<object, VerifiedGrantConsumedState>();
const VERIFIED_GRANT_LIFECYCLE = Symbol("verified-grant-lifecycle");
export interface VerifiedGrantLifecycle { readonly [VERIFIED_GRANT_LIFECYCLE]: true }
const verifiedGrantLifecycles = new WeakMap<object, Record<string, unknown>>();
const VERIFIED_SPAWN_LIFECYCLE = Symbol("verified-spawn-lifecycle");
export interface VerifiedSpawnLifecycle { readonly [VERIFIED_SPAWN_LIFECYCLE]: true }
const verifiedSpawnLifecycles = new WeakMap<object, Record<string, unknown>>();
const VERIFIED_HOST_WITNESS_ENROLLMENT = Symbol("verified-host-witness-enrollment");
export interface VerifiedHostWitnessEnrollment { readonly [VERIFIED_HOST_WITNESS_ENROLLMENT]: true }
interface HostWitnessEnrollmentAuthority { keyId: string; signerSpkiSha256: string; campaignId: string; releaseManifestSha256: string; machineId: string; bootId: string; nodeId: string; hostIncarnation: string; enrollmentEpoch: number; validityEpoch: number; admissionHeadSha256: string; rootGeneration: number; validFromEpoch: number; validThroughEpoch: number; revocationEpoch: number | null }
const verifiedHostWitnessEnrollments = new WeakMap<object, HostWitnessEnrollmentAuthority>();

export function loadVerifiedGrantLifecycle(nativeJournalProof: never): VerifiedGrantLifecycle { const value = validateGenerationGrantLifecycle(verifyGrantLifecycleAuthority(nativeJournalProof)); const token = Object.freeze({ [VERIFIED_GRANT_LIFECYCLE]: true as const }); verifiedGrantLifecycles.set(token, structuredClone(value)); return token; }
export function loadVerifiedSpawnLifecycle(nativeJournalProof: never): VerifiedSpawnLifecycle { const value = validateSpawnLeaseLifecycle(verifySpawnLifecycleAuthority(nativeJournalProof)); const token = Object.freeze({ [VERIFIED_SPAWN_LIFECYCLE]: true as const }); verifiedSpawnLifecycles.set(token, structuredClone(value)); return token; }

export function verifyGrantConsumed(token: VerifiedSignedEnvelope, requestToken: VerifiedGrantRequest, lifecycleToken: VerifiedGrantLifecycle): VerifiedGrantConsumed {
  const envelope = verifiedSignedEnvelopes.get(token); const request = verifiedGrantRequests.get(requestToken); const lifecycle = verifiedGrantLifecycles.get(lifecycleToken);
  if (envelope === undefined || envelope.envelope.payloadType !== "generation-grant-response" || request === undefined || lifecycle === undefined || envelope.hostWitness === undefined || envelope.nestedHostWitnessSignerSpkiSha256 === undefined) throw new Error("grant-Consumed authority requires raw request/response envelopes, nested witness, and native durable lifecycle tokens");
  const response = validateGenerationGrantResponseLifecycle(envelope.payload, lifecycle); const bindings: Array<[unknown, unknown, string]> = [[response.requestSha256, request.rawSha256, "request envelope digest"], [response.requestId, request.payload.requestId, "requestId"], [response.campaignId, request.payload.campaignId, "campaignId"], [response.universe, request.payload.universe, "universe"], [response.podUid, request.payload.podUid, "podUid"], [response.containerName, request.payload.containerName, "containerName"], [response.ephemeralPublicKeyBase64, request.payload.ephemeralPublicKeyBase64, "ephemeral key"], [response.bootNonceBase64, request.payload.bootNonceBase64, "boot nonce"]]; for (const [observed, expected, field] of bindings) if (observed !== expected) throw new Error(`grant response does not bind exact verified request ${field}`);
  if (response.state !== "Consumed" || (lifecycle.entries as unknown[]).length !== GRANT_STATES.length) throw new Error("spawn lease is ineligible before complete signed grant Consumed");
  const verified = Object.freeze({ [VERIFIED_GRANT_CONSUMED]: true as const }); verifiedGrantConsumed.set(verified, { signedEnvelope: token, request: requestToken, lifecycle: structuredClone(lifecycle), rawEnvelopeSha256: envelope.rawSha256, nestedHostWitnessSignerSpkiSha256: envelope.nestedHostWitnessSignerSpkiSha256, canonicalContainerId: envelope.hostWitness.canonicalContainerId }); return verified;
}

export function loadVerifiedHostWitnessEnrollment(nativeEnrollmentProof: never): VerifiedHostWitnessEnrollment {
  const authority = verifyHostWitnessEnrollmentAuthority(nativeEnrollmentProof) as unknown as HostWitnessEnrollmentAuthority;
  const token = Object.freeze({ [VERIFIED_HOST_WITNESS_ENROLLMENT]: true as const }); verifiedHostWitnessEnrollments.set(token, structuredClone(authority)); return token;
}

const VERIFIED_SPAWN_CONSUME_CONTEXT = Symbol("verified-spawn-consume-context");
export interface VerifiedSpawnConsumeContext { readonly [VERIFIED_SPAWN_CONSUME_CONTEXT]: true }
const verifiedSpawnConsumeContexts = new WeakMap<object, NativeSpawnConsumeAuthority>();
export function loadVerifiedSpawnConsumeContext(nativeProof: never): VerifiedSpawnConsumeContext { const authority = verifySpawnConsumeAuthority(nativeProof); const token = Object.freeze({ [VERIFIED_SPAWN_CONSUME_CONTEXT]: true as const }); verifiedSpawnConsumeContexts.set(token, structuredClone(authority)); return token; }

export function validateSpawnLeaseEligibility(grantToken: VerifiedGrantConsumed, signedSpawnLeaseToken: VerifiedSignedEnvelope, spawnLifecycleToken: VerifiedSpawnLifecycle, enrollmentToken: VerifiedHostWitnessEnrollment, consumeContextToken: VerifiedSpawnConsumeContext): Record<string, unknown> {
  const grant = verifiedGrantConsumed.get(grantToken); const signedSpawnLease = verifiedSignedEnvelopes.get(signedSpawnLeaseToken); const lifecycle = verifiedSpawnLifecycles.get(spawnLifecycleToken); const enrollment = verifiedHostWitnessEnrollments.get(enrollmentToken); const consumeContext = verifiedSpawnConsumeContexts.get(consumeContextToken);
  if (grant === undefined) throw new Error("spawn lease requires authentic verified grant-Consumed authority");
  if (signedSpawnLease === undefined || signedSpawnLease.envelope.payloadType !== "spawn-lease") throw new Error("spawn lease must be a raw-byte-verified host-witness signed control payload");
  if (enrollment === undefined || signedSpawnLease.envelope.keyId !== enrollment.keyId || signedSpawnLease.signerSpkiSha256 !== enrollment.signerSpkiSha256 || grant.nestedHostWitnessSignerSpkiSha256 !== enrollment.signerSpkiSha256 || lifecycle === undefined || consumeContext === undefined) throw new Error("spawn lease requires exact matching enrolled host-witness, durable lifecycle, and native monotonic consume authorities");
  const spawn = signedSpawnLease.payload as unknown as Record<string, unknown>; if (spawn.grantConsumedSha256 !== grant.rawEnvelopeSha256) throw new Error("spawn lease does not bind exact signed grant-Consumed envelope digest");
  const grantEnvelope = verifiedSignedEnvelopes.get(grant.signedEnvelope); if (grantEnvelope === undefined) throw new Error("grant token lost envelope authority"); const response = grantEnvelope.payload as GenerationGrantResponsePayload;
  if (spawn.campaignId !== response.campaignId || spawn.grantId !== response.grantId || spawn.executorTerm !== response.executorTerm || spawn.containerId !== grant.canonicalContainerId) throw new Error("spawn lease does not bind exact consumed grant and witnessed container identity");
  if (spawn.campaignId !== enrollment.campaignId || spawn.releaseManifestSha256 !== enrollment.releaseManifestSha256 || spawn.machineId !== enrollment.machineId || spawn.bootId !== enrollment.bootId || spawn.nodeId !== enrollment.nodeId || spawn.hostIncarnation !== enrollment.hostIncarnation || spawn.enrollmentEpoch !== enrollment.enrollmentEpoch || spawn.hostWitnessSignerSpkiSha256 !== enrollment.signerSpkiSha256 || spawn.admissionHeadSha256 !== enrollment.admissionHeadSha256 || spawn.rootGeneration !== enrollment.rootGeneration || spawn.witnessValidityEpoch !== enrollment.validityEpoch) throw new Error("spawn lease does not bind every enrolled host-witness identity and epoch");
  const witnessEpoch = Number(spawn.witnessValidityEpoch); if (!Number.isSafeInteger(witnessEpoch) || witnessEpoch < enrollment.validFromEpoch || witnessEpoch >= enrollment.validThroughEpoch || (enrollment.revocationEpoch !== null && witnessEpoch >= enrollment.revocationEpoch)) throw new Error("spawn lease witness epoch is outside nonrevoked enrollment validity bounds");
  if (lifecycle.signedSpawnLeaseSha256 !== signedSpawnLease.rawSha256 || lifecycle.campaignId !== response.campaignId || lifecycle.grantId !== response.grantId || lifecycle.spawnLeaseId !== spawn.spawnLeaseId || lifecycle.executorTerm !== spawn.executorTerm || lifecycle.rowKey !== (spawn.singleUseRow as Record<string, unknown>).rowKey) throw new Error("spawn lifecycle does not bind exact signed spawn lease identity");
  const entries = lifecycle.entries as Array<Record<string, unknown>>; const consumed = lifecycle.singleUseCas as Record<string, unknown>; if (entries.length !== SPAWN_STATES.length || canonicalJson(spawn.issuedPosition) !== canonicalJson(entries[0]!.position) || consumed.rowKey !== (spawn.singleUseRow as Record<string, unknown>).rowKey || consumed.from !== "Issued" || consumed.to !== "Consumed" || consumed.affectedRows !== 1 || canonicalJson(consumed.position) !== canonicalJson(entries[2]!.position)) throw new Error("spawn lifecycle does not bind exact four states, issuance, row, and SpawnLeaseConsumed CAS");
  const typedSpawn = spawn as unknown as SpawnLeasePayload; const freshness = typedSpawn.freshnessLease; const root = typedSpawn.executableRootLease;
  if (freshness.policy !== "MustBeFreshAtConsume" || root.policy !== "FinalExecutableRoot") throw new Error("spawn lease freshness policies are not the exact consume-time contracts");
  if (typedSpawn.monotonicClockId !== consumeContext.clockId || typedSpawn.bootId !== consumeContext.bootId || typedSpawn.consumeEpoch !== consumeContext.consumeEpoch || freshness.clockId !== consumeContext.clockId || root.clockId !== consumeContext.clockId || freshness.bootId !== consumeContext.bootId || root.bootId !== consumeContext.bootId || freshness.consumeEpoch !== consumeContext.consumeEpoch || root.consumeEpoch !== consumeContext.consumeEpoch) throw new Error("spawn lease does not bind one native monotonic clock, boot, and consume epoch");
  if (typedSpawn.expiresAtTicks <= consumeContext.consumeTicks || freshness.expiresAtTicks <= consumeContext.consumeTicks || root.expiresAtTicks <= consumeContext.consumeTicks) throw new Error("spawn lease is expired at native monotonic consume position");
  if (canonicalJson(consumeContext.consumePosition) !== canonicalJson(consumed.position)) throw new Error("spawn consume authority does not bind the exact durable CAS position");
  return structuredClone(lifecycle);
}

export function validateCredentialUnsealLease(value: unknown): CredentialUnsealLeasePayload {
  const lease = validateVersionedDocument(value, "chaos.credential-unseal-lease/v1");
  if (lease.tokenPodUid !== lease.executorPodUid) throw new Error("credential unseal token Pod UID must equal executor Pod UID");
  if (lease.tokenAudience !== EAD_TOKEN_AUDIENCE) throw new Error("credential unseal token audience is not the approved TokenRequest audience");
  parseCanonicalRfc3339Instant(requireNonemptyString(lease.tokenExpiresAt, "credential unseal tokenExpiresAt"));
  const admission = requireRecord(lease.executorEpochAdmissionPosition); const issued = requireRecord(lease.issuedPosition);
  const consume = lease.consumePosition === null ? null : requireRecord(lease.consumePosition); const release = lease.releasePosition === null ? null : requireRecord(lease.releasePosition);
  const positions = [admission, issued, ...(consume === null ? [] : [consume]), ...(release === null ? [] : [release])];
  for (const position of positions) if (position.sourceId !== admission.sourceId || position.fileId !== admission.fileId || position.executorTerm !== admission.executorTerm) throw new Error("credential unseal lifecycle positions must share exact sourceId, fileId, and executorTerm");
  if (comparePosition(admission, issued) >= 0) throw new Error("credentialless executor epoch admission must durably precede credential lease issuance");
  if (lease.credentialState === "Issued") {
    if (lease.receiveGateState !== "Held" || consume !== null || release !== null) throw new Error("Issued+Held credential lease cannot contain consume or release positions");
  } else {
    if (lease.casTransition !== "Issued->Consumed" || consume === null || comparePosition(issued, consume) >= 0) throw new Error("Issued->Consumed CAS must bind an exact consume position strictly after issuance");
    if (lease.receiveGateState === "Held") {
      if (release !== null) throw new Error("Consumed+Held credential lease cannot contain a release position");
    } else if (release === null || comparePosition(consume, release) >= 0) throw new Error("Consumed+Released receive position must strictly follow the CAS consume position");
  }
  return lease as unknown as CredentialUnsealLeasePayload;
}

const TOKEN_REQUEST_RESPONSE_FIELDS = ["tokenResponseSha256", "audience", "podUid", "expiresAt", "requestUid", "requestResourceVersion"] as const;

export function validateTokenRequestResponseAuthority(value: unknown): NativeTokenRequestResponseAuthority {
  const authority = requireExactFields(value, TOKEN_REQUEST_RESPONSE_FIELDS, "TokenRequest response authority");
  if (typeof authority.tokenResponseSha256 !== "string" || !/^[a-f0-9]{64}$/.test(authority.tokenResponseSha256)) throw new Error("TokenRequest response digest must be one lowercase SHA-256 digest");
  if (authority.audience !== EAD_TOKEN_AUDIENCE) throw new Error("TokenRequest response audience is not approved for executor credentials");
  for (const field of ["podUid", "requestUid", "requestResourceVersion"] as const) requireNonemptyString(authority[field], `TokenRequest response ${field}`);
  if (typeof authority.expiresAt !== "string") throw new Error("TokenRequest response expiry must be a string");
  parseCanonicalRfc3339Instant(authority.expiresAt);
  return structuredClone(authority) as unknown as NativeTokenRequestResponseAuthority;
}

export function validateCredentialUnsealAuthorityShape(value: unknown, responseValue: unknown): CredentialUnsealLeasePayload {
  const lease = validateCredentialUnsealLease(value); const authority = validateTokenRequestResponseAuthority(responseValue);
  if (lease.tokenResponseSha256 !== authority.tokenResponseSha256 || lease.tokenAudience !== authority.audience || lease.tokenPodUid !== authority.podUid || lease.tokenExpiresAt !== authority.expiresAt) throw new Error("credential unseal requires exact TokenRequest response digest, audience, Pod UID, and expiry");
  if (lease.credentialState !== "Consumed" || lease.receiveGateState !== "Released" || lease.releasePosition === null) throw new Error("credential unseal authority requires Consumed+Released durable state");
  return lease;
}

const VERIFIED_TOKEN_REQUEST_RESPONSE = Symbol("verified-token-request-response");
export interface VerifiedTokenRequestResponse { readonly [VERIFIED_TOKEN_REQUEST_RESPONSE]: true }
const verifiedTokenRequestResponses = new WeakMap<object, NativeTokenRequestResponseAuthority>();
export function loadVerifiedTokenRequestResponse(nativeProof: never): VerifiedTokenRequestResponse {
  let authority: NativeTokenRequestResponseAuthority;
  try { authority = validateTokenRequestResponseAuthority(verifyTokenRequestResponseAuthority(nativeProof)); } catch (error) { throw new Error(`credential unseal requires exact opaque verified TokenRequest response authority: ${error instanceof Error ? error.message : String(error)}`); }
  const token = Object.freeze({ [VERIFIED_TOKEN_REQUEST_RESPONSE]: true as const }); verifiedTokenRequestResponses.set(token, authority); return token;
}
const VERIFIED_CREDENTIAL_UNSEAL_LEASE = Symbol("verified-credential-unseal-lease");
export interface VerifiedCredentialUnsealLease { readonly [VERIFIED_CREDENTIAL_UNSEAL_LEASE]: true }
const verifiedCredentialUnsealLeases = new WeakMap<object, { lease: CredentialUnsealLeasePayload; digest: string }>();
export function verifyCredentialUnsealLease(value: unknown, tokenResponse: VerifiedTokenRequestResponse): VerifiedCredentialUnsealLease {
  const authority = verifiedTokenRequestResponses.get(tokenResponse);
  if (authority === undefined) throw new Error("credential unseal requires exact opaque verified TokenRequest response authority");
  let lease: CredentialUnsealLeasePayload;
  try { lease = validateCredentialUnsealAuthorityShape(value, authority); } catch (error) { throw new Error(`credential unseal requires exact opaque verified TokenRequest response, digest, identity, and expiry: ${error instanceof Error ? error.message : String(error)}`); }
  const token = Object.freeze({ [VERIFIED_CREDENTIAL_UNSEAL_LEASE]: true as const });
  verifiedCredentialUnsealLeases.set(token, { lease: structuredClone(lease), digest: createHash("sha256").update(canonicalJson(lease)).digest("hex") });
  return token;
}

export function loadVerifiedCampaignEad(credentialToken: VerifiedCredentialUnsealLease, nativeDecisionProof: never): VerifiedCampaignEad {
  const credential = verifiedCredentialUnsealLeases.get(credentialToken);
  if (credential === undefined) throw new Error("campaign EAD requires opaque verified credential-unseal authority");
  const decision: NativeExecutorEadDecisionAuthority = verifyExecutorEadDecisionAuthority(nativeDecisionProof);
  const lease = credential.lease; const release = requireRecord(lease.releasePosition); const position = requireRecord(decision.durableDecisionPosition); const admissionPosition = requireRecord(decision.executorEpochAdmissionPosition);
  const bindings: Array<[unknown, unknown, string]> = [
    [decision.credentialLeaseSha256, credential.digest, "credential lease digest"], [decision.campaignId, lease.campaignId, "campaignId"], [decision.admissionHeadSha256, lease.admissionHeadSha256, "admission head"], [decision.credentiallessAttestationSha256, lease.credentiallessAttestationSha256, "credentialless attestation digest"], [decision.executorEpochAdmissionSha256, lease.executorEpochAdmissionSha256, "executor epoch admission digest"], [canonicalJson(admissionPosition), canonicalJson(lease.executorEpochAdmissionPosition), "executor epoch admission position"], [decision.eadEvidenceSha256, lease.eadEvidenceSha256, "EAD evidence"], [decision.executorPodUid, lease.executorPodUid, "executor Pod UID"],
    [decision.tokenResponseSha256, lease.tokenResponseSha256, "TokenRequest response digest"], [decision.tokenAudience, lease.tokenAudience, "TokenRequest audience"], [decision.tokenExpiresAt, lease.tokenExpiresAt, "TokenRequest expiry"], [decision.durableHeadSha256, position.recordSha256, "durable decision head"],
  ];
  for (const [observed, expected, field] of bindings) if (observed !== expected) throw new Error(`campaign EAD decision does not bind exact ${field}`);
  if (decision.tokenAudience !== EAD_TOKEN_AUDIENCE || !/^[a-f0-9]{64}$/.test(decision.eadEvidenceSha256) || !/^[a-f0-9]{64}$/.test(decision.durableHeadSha256)) throw new Error("campaign EAD decision has invalid reviewed audience or digest");
  if (position.sourceId !== release.sourceId || position.fileId !== release.fileId || position.executorTerm !== release.executorTerm || comparePosition(release, position) >= 0) throw new Error("campaign EAD decision must durably follow credential release on the same authority stream");
  const token = Object.freeze({ [VERIFIED_CAMPAIGN_EAD]: true as const });
  verifiedCampaignEads.set(token, { campaignId: decision.campaignId, admissionHeadSha256: decision.admissionHeadSha256, digest: decision.eadEvidenceSha256, credentialLeaseSha256: credential.digest, durableDecisionPosition: structuredClone(position), durableHeadSha256: decision.durableHeadSha256 });
  return token;
}

export function verifyActionReceiverAttestation(actionToken: VerifiedSignedEnvelope, attestationToken: VerifiedSignedEnvelope): ReceiverAttestationPayload {
  const actionState = verifiedSignedEnvelopes.get(actionToken); const attestationState = verifiedSignedEnvelopes.get(attestationToken);
  if (actionState?.envelope.payloadType !== "action-identity" || attestationState?.envelope.payloadType !== "receiver-attestation") throw new Error("action/receiver join requires verified signed action and receiver envelopes");
  const action = actionState.payload as ActionIdentityPayload; const attestation = attestationState.payload as ReceiverAttestationPayload;
  const bindings: Array<[unknown, unknown, string]> = [
    [attestation.campaignId, action.campaignId, "campaignId"], [attestation.scenarioId, action.scenarioId, "scenarioId"], [attestation.universe, action.universe, "universe"], [attestation.episode, action.episode, "episode"], [attestation.phase, action.phase, "phase"], [attestation.actionId, action.actionId, "actionId"],
    [attestation.actionType, action.actionType, "actionType"], [attestation.executorTerm, action.executorTerm, "executorTerm"], [attestation.admissionHeadSha256, action.admissionHeadSha256, "admissionHeadSha256"], [attestation.rootGeneration, action.rootGeneration, "rootGeneration"], [attestation.storageGeneration, action.storageGeneration, "storageGeneration"], [attestation.freshnessLeaseId, action.freshnessLeaseId, "freshnessLeaseId"], [attestation.freshnessLeaseSha256, action.freshnessLeaseSha256, "freshnessLeaseSha256"], [attestation.witnessValidityEpoch, action.witnessValidityEpoch, "witnessValidityEpoch"],
    [attestation.receiverRole, action.expectedReceiver.role, "receiverRole"], [attestation.receiverId, action.expectedReceiver.id, "receiverId"], [attestation.receiverIncarnation, action.expectedReceiver.incarnation, "receiverIncarnation"], [attestation.leaseHolderIncarnation, action.leaseHolderIncarnation, "leaseHolderIncarnation"], [attestation.leaseAcquisitionId, action.leaseAcquisitionId, "leaseAcquisitionId"], [attestation.leaseAcquisitionTokenSha256, action.leaseAcquisitionTokenSha256, "leaseAcquisitionTokenSha256"], [attestation.requestSha256, action.requestSha256, "requestSha256"], [attestation.actionEnvelopeSha256, actionState.rawSha256, "action envelope digest"],
  ];
  for (const [observed, expected, field] of bindings) if (observed !== expected) throw new Error(`receiver attestation does not bind exact action ${field}`);
  return structuredClone(attestation);
}
