import { createHash, createPublicKey, verify as verifyEd25519 } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import Ajv, { type ErrorObject, type ValidateFunction } from "ajv";
import { parse as parseYaml } from "yaml";

import { CHAOS_AIMOCK_V3_SCHEMA_FILES } from './aimock-v3-schema-registry.generated.js';
import { assertFsyncConfirmedDurableAppendResult, type DurableJournalAppendResult } from "./durable.js";
import { type NativeExecutorEadDecisionAuthority, type NativeServiceAccountTokenReviewAuthority, type NativeSpawnConsumeAuthority, type NativeTokenRequestResponseAuthority, verifyExecutorEadDecisionAuthority, verifyGrantLifecycleAuthority, verifyHostWitnessEnrollmentAuthority, verifyServiceAccountTokenReviewAuthority, verifySpawnConsumeAuthority, verifySpawnLifecycleAuthority, verifyTokenRequestResponseAuthority } from './native-authority.js';

export * from "./aimock-authority-v3.js";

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

export const SCHEMA_FILES = {
  ...CHAOS_AIMOCK_V3_SCHEMA_FILES,
  "chaos.action-identity/v1": "action-identity.v1.schema.json",
  "chaos.aft-release-pin/v1": "aft-release-pin.v1.schema.json",
  "chaos.aft-release-pin/v2": "aft-release-pin.v2.schema.json",
  "chaos.action-identity/v2": "action-identity.v2.schema.json",
  "chaos.aimock-client-death/v1": "aimock-client-death.v1.schema.json",
  "chaos.aimock-client-replacement/v1": "aimock-client-replacement.v1.schema.json",
  "chaos.aimock-command-bundle/v2": "aimock-command-bundle.v2.schema.json",
  "chaos.aimock-command-record/v2": "aimock-command-record.v2.schema.json",
  "chaos.aimock-control-request/v2": "aimock-control-request.v2.schema.json",
  "chaos.aimock-freshness-lease/v1": "aimock-freshness-lease.v1.schema.json",
  "chaos.aimock-witness/v2": "aimock-witness.v2.schema.json",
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
  "chaos.receiver-attestation/v2": "receiver-attestation.v2.schema.json",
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

export interface AftReleaseAssetPin {
  name: string;
  id: number;
  size: number;
  sha256: string;
  apiUrl: string;
}

interface AftReleasePinFields {
  repository: "cortexkit/aft";
  tag: string;
  release: { id: number; createdAt: string; publishedAt: string; immutable: boolean; draft: false; prerelease: false };
  // v1 required attempt 1. v2 records whichever attempt succeeded (AFT's v0.63.4 release ran on
  // its second), and acquisition still refuses unless GitHub reports that exact attempt, so a
  // later re-run fails closed.
  workflowRun: { id: number; event: "push"; headBranch: string; headSha: string; runAttempt: number; workflowId: number; path: ".github/workflows/release.yml"; status: "completed"; conclusion: "success" };
  assets: AftReleaseAssetPin[];
  checksumAssetName: "checksums.sha256";
  platforms: Record<"darwin-arm64" | "darwin-x64" | "linux-arm64" | "linux-x64" | "win32-arm64" | "win32-x64", { assetName: string; assetId: number }>;
  allowedRedirectOrigins: string[];
  limits: { deadlineMs: number; maxMetadataBytes: number; maxChecksumBytes: number; maxBinaryBytes: number; maxRedirects: number };
  probe: { argv: ["--version"]; stdout: string; stderr: ""; exitCode: 0; maxOutputBytes: number };
}

type AftLightweightTagRef = { ref: string; objectType: "commit"; commitSha: string };
type AftAnnotatedTagRef = { ref: string; objectType: "tag"; tagObjectSha: string; commitSha: string };

export type AftReleasePin = AftReleasePinFields & (
  | { schemaVersion: "chaos.aft-release-pin/v1"; tagRef: AftLightweightTagRef; probe: AftReleasePinFields["probe"] & { stdout: "aft 0.47.0\n" } }
  | { schemaVersion: "chaos.aft-release-pin/v2"; tagRef: AftLightweightTagRef | AftAnnotatedTagRef }
);

const AFT_ASSET_NAMES = ["checksums.sha256", "aft-darwin-arm64", "aft-darwin-x64", "aft-linux-arm64", "aft-linux-x64", "aft-win32-arm64.exe", "aft-win32-x64.exe"] as const;
const AFT_PLATFORM_NAMES = ["darwin-arm64", "darwin-x64", "linux-arm64", "linux-x64", "win32-arm64", "win32-x64"] as const;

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
  "https://github.com/cortexkit/callosum",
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

export type ChaosAimockOperation = "ArmLatch" | "ReleaseLatch" | "AbortLatch";
export const MAX_CHAOS_AIMOCK_MATCHER_BYTES = 128 * 1024;
export const MAX_CHAOS_AIMOCK_RESPONSE_SCRIPT_BYTES = 512 * 1024;
export const MAX_CHAOS_AIMOCK_DEATH_PROOF_BYTES = 256 * 1024;
export const MAX_CHAOS_AIMOCK_COMMAND_BUNDLE_BYTES = 10 * 1024 * 1024;
export const CHAOS_AIMOCK_EPISODE_JOURNAL_ID = "aimock-episodes.v2.jsonl" as const;

/** Lexicographic UTF-16 code-unit order, matching ECMAScript property ordering for non-BMP keys. */
function compareAuthorityKeys(left: string, right: string): number {
  const length = Math.min(left.length, right.length);
  for (let index = 0; index < length; index += 1) {
    const difference = left.charCodeAt(index) - right.charCodeAt(index);
    if (difference !== 0) return difference;
  }
  return left.length - right.length;
}

/** Canonical authority JSON recursively uses the shared UTF-16 key comparator. */
export function canonicalAuthorityJson(value: unknown): string {
  if (value === null || typeof value === "string" || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("canonical authority JSON rejects non-finite numbers");
    return JSON.stringify(value);
  }
  if (value === undefined || typeof value === "bigint" || typeof value === "function" || typeof value === "symbol") {
    throw new Error(`canonical authority JSON rejects ${typeof value}`);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalAuthorityJson).join(",")}]`;
  const object = value as Record<string, unknown>;
  return `{${Object.keys(object)
    .sort(compareAuthorityKeys)
    .map((key) => `${JSON.stringify(key)}:${canonicalAuthorityJson(object[key])}`)
    .join(",")}}`;
}
export type ChaosAimockEpisodeState = "NoEpisode" | "Armed" | "Held" | "ReleaseAuthorized" | "AbortAuthorized" | "DeliveryStarted" | "Delivered" | "Aborted" | "Abandoned" | "DeliveryAmbiguous";
export type ChaosAimockTerminalCause = "ResponseFlushed" | "SignedAbortBeforeDelivery" | "UpstreamFailedBeforeDelivery" | "ClientLostBeforeDelivery" | "ServiceShutdownBeforeDelivery" | "CrashRecoveredBeforeDelivery" | "CrashRecoveredBeforeAbortTerminal" | "AuthorityRevokedBeforeDelivery" | "UpstreamFailedAfterDeliveryStarted" | "ClientLostAfterDeliveryStarted" | "ServiceShutdownAfterDeliveryStarted" | "CrashRecoveredAfterDeliveryStarted" | "AuthorityRevokedAfterDeliveryStarted";

export interface ChaosAimockJournalFileIdentity {
  readonly device: string;
  readonly inode: string;
}

export interface ChaosAimockDurablePosition {
  readonly journalId: string;
  readonly fileIdentity: ChaosAimockJournalFileIdentity;
  readonly sequence: number;
  readonly startOffset: string;
  readonly endOffset: string;
  readonly framedLength: number;
  readonly frameDigest: string;
  readonly headDigest: string;
}

export interface ChaosAimockJournalPosition extends ChaosAimockDurablePosition {
  readonly episodeState: ChaosAimockEpisodeState;
}

export interface ChaosAimockPhaseAdmission {
  readonly phase: "activation" | "effect" | "heal" | "validation";
  readonly campaignAdmissionSha256: string;
  readonly phaseAdmissionSha256: string;
  readonly admissionHeadSha256: string;
  readonly capabilityManifestSha256: string;
}

export interface ChaosAimockWireProcessIdentity {
  readonly pid: number;
  readonly startTicks: string;
  readonly executableDevice: string;
  readonly executableInode: string;
  readonly executableSize: string;
  readonly executableSha256: string;
  readonly verifiedContainerId: string;
}

/** Stable clientBindingId names the Arm target; process and clientIncarnation are replaceable signed facts. Local ProcessDeathProof is never accepted here. */
export interface ChaosAimockBoundClientIdentity {
  readonly role: "broca";
  readonly clientBindingId: string;
  readonly clientIncarnation: string;
  readonly podUid: string;
  readonly canonicalContainerId: string;
  readonly processIdentity: ChaosAimockWireProcessIdentity;
}

export interface ChaosAimockArmSpec {
  readonly matcherBytesBase64: string;
  readonly matcherSha256: string;
  readonly responseScriptBytesBase64: string;
  readonly responseScriptSha256: string;
  readonly boundClient: ChaosAimockBoundClientIdentity;
}

export interface ChaosAimockCommandBundleV2 {
  readonly schemaVersion: "chaos.aimock-command-bundle/v2";
  readonly actionEnvelopeBase64: string;
  readonly actionEnvelopeSha256: string;
  readonly controlRequestBase64: string;
  readonly controlRequestSha256: string;
  readonly witnessEnvelopeBase64: string;
  readonly witnessEnvelopeSha256: string;
  readonly freshnessLeaseEnvelopeBase64: string;
  readonly freshnessLeaseEnvelopeSha256: string;
  readonly receiverResultBase64: string;
  readonly receiverResultSha256: string;
  readonly receiverDisposition: "CommittedNew";
  readonly resultingState: ChaosAimockEpisodeState;
  readonly terminalCause: ChaosAimockTerminalCause | null;
  readonly nonce: string;
  readonly commandOrdinal: number;
  readonly operation: ChaosAimockOperation;
  readonly episode: number;
}

export interface ChaosAimockCommandRecordV2 {
  readonly schemaVersion: "chaos.aimock-command-record/v2";
  readonly commandBundleSha256: string;
  readonly actionIdentitySha256: string;
  readonly actionEnvelopeSha256: string;
  readonly controlRequestSha256: string;
  readonly providerRequestIdentitySha256: string | null;
  readonly witnessEnvelopeSha256: string;
  readonly freshnessLeaseEnvelopeSha256: string;
  readonly nonce: string;
  readonly commandOrdinal: number;
  readonly operation: ChaosAimockOperation;
  readonly episode: number;
  readonly disposition: "CommittedNew";
  readonly priorJournal: ChaosAimockJournalPosition;
  /** Exact initial CommandApplied episode-frame position, rather than the position of this containing command record. */
  readonly committedJournal: ChaosAimockJournalPosition;
  readonly resultingState: ChaosAimockEpisodeState;
  readonly terminalCause: ChaosAimockTerminalCause | null;
  readonly persistedResultSha256: string;
}

export interface ChaosAimockControlRequestV2 {
  readonly schemaVersion: "chaos.aimock-control-request/v2";
  readonly actionId: string;
  readonly episode: number;
  readonly operation: ChaosAimockOperation;
  readonly nonce: string;
  readonly commandOrdinal: number;
  readonly providerRequestIdentitySha256: string | null;
  readonly expectedPriorJournal: ChaosAimockJournalPosition;
  readonly armSpec: ChaosAimockArmSpec | null;
}

export interface ChaosAimockGenerations {
  readonly rootGeneration: number;
  readonly phaseGeneration: number;
  readonly mutationGeneration: number;
  readonly networkGeneration: number;
  readonly storageGeneration: number | null;
  readonly receiverGeneration: number;
  /** Stable wire name for exactly the runner admission-head revocationSequence, never a second counter. */
  readonly revocationEpoch: number;
}

export interface ChaosAimockExecutorFence {
  readonly executorTerm: number;
  readonly leaseUid: string;
  readonly holderIdentity: string;
  readonly leaseTransitions: number;
  readonly observedResourceVersion: string;
  readonly acquisitionId: string;
  readonly acquisitionTokenSha256: string;
  readonly fenceSha256: string;
}

export interface ChaosAimockWitnessIdentity {
  readonly envelopeSha256: string;
  readonly payloadSha256: string;
  readonly signerId: string;
  readonly keyId: string;
  readonly signerSpkiSha256: string;
  readonly enrollmentId: string;
  readonly incarnation: string;
  readonly validityEpoch: number;
  readonly proofType: "ArmLatchWitness" | "ReleaseLatchWitness" | "AbortLatchWitness";
  readonly armSpecSha256: string | null;
}

export interface ChaosAimockReceiverIdentity {
  readonly role: "chaos-aimock";
  readonly id: string;
  readonly incarnation: string;
  readonly keyId: string;
  readonly spkiSha256: string;
}

export interface ChaosAimockFreshnessBinding {
  readonly headId: string;
  readonly headSha256: string;
  readonly leaseId: string;
  readonly leaseEnvelopeSha256: string;
  readonly leasePayloadSha256: string;
  readonly witnessValidityEpoch: number;
  readonly rootGeneration: number;
  /** Stable wire name for exactly the runner admission-head revocationSequence, never a second counter. */
  readonly revocationEpoch: number;
  readonly receiverIncarnation: string;
  readonly receiverBootId: string;
  readonly maxAgeNs: string;
  readonly persistedHeadPosition: ChaosAimockDurablePosition;
}

export interface ChaosAimockFreshnessLeasePayload {
  readonly schemaVersion: "chaos.aimock-freshness-lease/v1";
  readonly campaignId: string;
  readonly headId: string;
  readonly headSha256: string;
  readonly admissionHeadSha256: string;
  readonly rootGeneration: number;
  /** Stable wire name for exactly the runner admission-head revocationSequence, never a second counter. */
  readonly revocationEpoch: number;
  readonly witnessValidityEpoch: number;
  readonly receiver: ChaosAimockReceiverIdentity;
  readonly receiverBootId: string;
  readonly leaseId: string;
  readonly monotonicClockId: string;
  readonly issuedAtMonotonicNs: string;
  readonly deadlineMonotonicNs: string;
  readonly maxAgeNs: string;
  readonly persistedHeadPosition: ChaosAimockDurablePosition;
}

export interface ActionIdentityPayloadV2 {
  readonly schemaVersion: "chaos.action-identity/v2";
  readonly campaignId: string;
  readonly scenarioId: string;
  readonly universe: number;
  readonly phaseAdmission: ChaosAimockPhaseAdmission;
  readonly generations: ChaosAimockGenerations;
  readonly executorFence: ChaosAimockExecutorFence;
  readonly actionId: string;
  readonly episode: number;
  readonly operation: ChaosAimockOperation;
  readonly nonce: string;
  readonly commandOrdinal: number;
  readonly controlRequestSha256: string;
  readonly providerRequestIdentitySha256: string | null;
  readonly witness: ChaosAimockWitnessIdentity;
  readonly expectedReceiver: ChaosAimockReceiverIdentity;
  readonly freshness: ChaosAimockFreshnessBinding;
  readonly expectedPriorJournal: ChaosAimockJournalPosition;
}

export interface ChaosAimockWitnessPayload {
  readonly schemaVersion: "chaos.aimock-witness/v2";
  readonly campaignId: string;
  readonly scenarioId: string;
  readonly universe: number;
  readonly phaseAdmission: ChaosAimockPhaseAdmission;
  readonly generations: ChaosAimockGenerations;
  readonly executorFence: ChaosAimockExecutorFence;
  readonly actionId: string;
  readonly episode: number;
  readonly operation: ChaosAimockOperation;
  readonly providerRequestIdentitySha256: string | null;
  readonly expectedPriorJournal: ChaosAimockJournalPosition;
  readonly expectedReceiver: ChaosAimockReceiverIdentity;
  readonly freshness: ChaosAimockFreshnessBinding;
  readonly proofType: ChaosAimockWitnessIdentity["proofType"];
  readonly signerId: string;
  readonly enrollmentId: string;
  readonly signerIncarnation: string;
  readonly validityEpoch: number;
  readonly evidenceSha256: string;
  readonly armSpecSha256: string | null;
  readonly boundClient: ChaosAimockBoundClientIdentity | null;
}

export interface ChaosAimockClientDeathWitnessSigner {
  readonly signerId: string;
  readonly keyId: string;
  readonly signerSpkiSha256: string;
  readonly enrollmentId: string;
  readonly incarnation: string;
  readonly validityEpoch: number;
}

/** A signed host-witness attempt fact. It is not a latch command and has no nonce or command ordinal. */
export interface ChaosAimockClientDeathPayload {
  readonly schemaVersion: "chaos.aimock-client-death/v1";
  readonly campaignId: string;
  readonly scenarioId: string;
  readonly universe: number;
  readonly phaseAdmission: ChaosAimockPhaseAdmission;
  readonly generations: ChaosAimockGenerations;
  readonly executorFence: ChaosAimockExecutorFence;
  readonly actionId: string;
  readonly episode: number;
  readonly expectedPriorJournal: ChaosAimockJournalPosition;
  readonly attemptOrdinal: number;
  readonly attemptIdentity: string | null;
  readonly handlerIdentity: string | null;
  readonly providerRequestIdentitySha256: string | null;
  readonly boundClient: ChaosAimockBoundClientIdentity;
  readonly deathOutcome: "gone" | "zombie" | "pid_reused";
  readonly deathProofBase64: string;
  readonly deathProofSha256: string;
  readonly witnessSigner: ChaosAimockClientDeathWitnessSigner;
  readonly freshness: ChaosAimockFreshnessBinding;
  readonly expectedReceiver: ChaosAimockReceiverIdentity;
}

export interface ChaosAimockClientReplacementPayload {
  readonly schemaVersion: "chaos.aimock-client-replacement/v1";
  readonly campaignId: string;
  readonly scenarioId: string;
  readonly universe: number;
  readonly phaseAdmission: ChaosAimockPhaseAdmission;
  readonly generations: ChaosAimockGenerations;
  readonly executorFence: ChaosAimockExecutorFence;
  readonly actionId: string;
  readonly episode: number;
  readonly expectedPriorJournal: ChaosAimockJournalPosition;
  readonly providerRequestIdentitySha256: string;
  readonly oldAttemptOrdinal: 1;
  readonly oldAttemptIdentity: string;
  readonly oldHandlerIdentity: string;
  readonly oldBoundClient: ChaosAimockBoundClientIdentity;
  readonly oldClientDeathEnvelopeSha256: string;
  readonly oldClientDeathProofSha256: string;
  /** Exact fsynced same-state death closure frame, not the death fact's pre-append position. */
  readonly oldDeathCommittedJournal: ChaosAimockJournalPosition;
  readonly clientBindingId: string;
  readonly replacementAttemptOrdinal: 2;
  readonly newAttemptIdentity: string;
  readonly newHandlerIdentity: string;
  readonly newBoundClient: ChaosAimockBoundClientIdentity;
  readonly witnessSigner: ChaosAimockClientDeathWitnessSigner;
  readonly freshness: ChaosAimockFreshnessBinding;
  readonly expectedReceiver: ChaosAimockReceiverIdentity;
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

export interface ReceiverAttestationPayloadV2 {
  readonly schemaVersion: "chaos.receiver-attestation/v2";
  readonly campaignId: string;
  readonly scenarioId: string;
  readonly universe: number;
  readonly phaseAdmission: ChaosAimockPhaseAdmission;
  readonly generations: ChaosAimockGenerations;
  readonly executorFence: ChaosAimockExecutorFence;
  readonly receiver: ChaosAimockReceiverIdentity;
  readonly actionId: string;
  readonly actionIdentitySha256: string;
  readonly actionEnvelopeSha256: string;
  readonly controlRequestSha256: string;
  readonly providerRequestIdentitySha256: string | null;
  readonly witnessEnvelopeSha256: string;
  readonly nonce: string;
  readonly commandOrdinal: number;
  readonly operation: ChaosAimockOperation;
  readonly episode: number;
  readonly disposition: "CommittedNew";
  readonly priorJournal: ChaosAimockJournalPosition;
  readonly committedJournal: ChaosAimockJournalPosition;
  readonly resultingState: ChaosAimockEpisodeState;
  readonly terminalCause: ChaosAimockTerminalCause | null;
  readonly persistedResultSha256: string;
  readonly commandRecordSha256: string;
  readonly freshness: ChaosAimockFreshnessBinding;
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

export type ValidatedControlPayload = ActionIdentityPayload | ActionIdentityPayloadV2 | ChaosAimockClientDeathPayload | ChaosAimockClientReplacementPayload | ChaosAimockFreshnessLeasePayload | ChaosAimockWitnessPayload | GenerationGrantRequestPayload | GenerationGrantResponsePayload | ReceiverAttestationPayload | ReceiverAttestationPayloadV2 | SpawnLeasePayload;
export type SignerRole = "controller" | "effect-executor" | "stackd" | "host-witness" | "agent" | "chaos-aimock" | "admission-signer";

export interface SignedControlEnvelope {
  schemaVersion: "chaos.signed-control-envelope/v2";
  protocolVersion: 2;
  payloadType: "action-identity" | "aimock-client-death" | "aimock-client-replacement" | "aimock-freshness-lease" | "aimock-witness" | "generation-grant-request" | "generation-grant-response" | "receiver-attestation" | "spawn-lease";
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

function validatorFor(version: KnownSchemaVersion): ValidateFunction<unknown> | undefined {
  // Prototype property names historically reached the validation-failed error,
  // but are not registered schemas and must not be treated as file names.
  if (!Object.hasOwn(SCHEMA_FILES, version)) return undefined;
  let validator = validators.get(version);
  if (validator === undefined) {
    const schema = JSON.parse(readFileSync(`${schemaDirectory}/${SCHEMA_FILES[version]}`, "utf8"));
    validator = ajv.compile(schema);
    validators.set(version, validator);
  }
  return validator;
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

const MAX_JSON_STRING_VALIDATION_DEPTH = 128;
const MAX_JSON_STRING_VALIDATION_NODES = 1_000_000;

function assertWellFormedUtf16String(value: string, label: string): void {
  for (let index = 0; index < value.length; index += 1) {
    const codeUnit = value.charCodeAt(index);
    if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (index + 1 >= value.length || next < 0xdc00 || next > 0xdfff) throw new Error(`${label} contains an unpaired high UTF-16 surrogate`);
      index += 1;
    } else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
      throw new Error(`${label} contains an unpaired low UTF-16 surrogate`);
    }
  }
}

function assertWellFormedJsonStrings(value: unknown, label: string): void {
  const activeObjects = new WeakSet<object>();
  const validatedObjects = new WeakSet<object>();
  let visitedNodes = 0;
  const visit = (current: unknown, depth: number): void => {
    visitedNodes += 1;
    if (visitedNodes > MAX_JSON_STRING_VALIDATION_NODES) throw new Error(`${label} exceeds the JSON string-validation node limit`);
    if (typeof current === "string") {
      assertWellFormedUtf16String(current, label);
      return;
    }
    if (current === null || typeof current !== "object") return;
    if (depth >= MAX_JSON_STRING_VALIDATION_DEPTH) throw new Error(`${label} exceeds the JSON string-validation depth limit`);
    if (validatedObjects.has(current)) return;
    if (activeObjects.has(current)) throw new Error(`${label} contains a cyclic object graph`);
    activeObjects.add(current);
    if (Array.isArray(current)) {
      for (const child of current) visit(child, depth + 1);
    } else {
      for (const [key, child] of Object.entries(current)) {
        assertWellFormedUtf16String(key, `${label} object key`);
        visit(child, depth + 1);
      }
    }
    activeObjects.delete(current);
    validatedObjects.add(current);
  };
  visit(value, 0);
}

export function validateVersionedDocument(value: unknown, expectedVersion?: KnownSchemaVersion): Record<string, unknown> {
  assertWellFormedJsonStrings(value, "versioned document");
  const record = requireRecord(value);
  const version = record.schemaVersion;
  if (typeof version !== "string" || !(version in SCHEMA_FILES)) {
    throw new Error(`unknown schema version in schemaVersion: ${String(version)}`);
  }
  if (expectedVersion !== undefined && version !== expectedVersion) {
    throw new Error(`expected schema version ${expectedVersion}, got ${version}`);
  }
  const validator = validatorFor(version as KnownSchemaVersion);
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
    if (canonicalAuthorityJson(scenarioIds) !== canonicalAuthorityJson(APPROVED_SCENARIO_IDS)) throw new Error("scenario catalog must contain the exact approved 23 rows in order");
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
    if (canonicalAuthorityJson(Object.keys(scenarioTemplates)) !== canonicalAuthorityJson(APPROVED_SCENARIO_IDS)) throw new Error("runtime policy template members must exactly cover the approved 23 scenario IDs in order");
    if (canonicalAuthorityJson(Object.keys(values).sort()) !== canonicalAuthorityJson(Object.keys(valuesDescriptors).sort())) throw new Error("runtime policy values bytes and descriptor variants must exactly cover each other");
    if (new Set(memberPaths).size !== memberPaths.length) throw new Error("runtime policy archive member paths must be unique");
    const content = record.contentDigests as Record<string, unknown>;
    const contentValues = content.valuesVariants as Record<string, string>;
    const contentDescriptors = content.valuesDescriptors as Record<string, string>;
    if (canonicalAuthorityJson(Object.keys(values).sort()) !== canonicalAuthorityJson(Object.keys(contentValues).sort()) || canonicalAuthorityJson(Object.keys(valuesDescriptors).sort()) !== canonicalAuthorityJson(Object.keys(contentDescriptors).sort())) throw new Error("runtime policy values member and digest variants must exactly cover each other");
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
  } else if (version === "chaos.aft-release-pin/v1" || version === "chaos.aft-release-pin/v2") {
    if (version === "chaos.aft-release-pin/v2") {
      const tagRef = requireRecord(record.tagRef);
      const workflowRun = requireRecord(record.workflowRun);
      if (tagRef.ref !== `refs/tags/${String(record.tag)}`) throw new Error("reviewed AFT tag ref must name the release tag");
      if (workflowRun.headBranch !== record.tag || workflowRun.headSha !== tagRef.commitSha) throw new Error("reviewed AFT workflow must build the release tag's exact commit");
      if (requireRecord(record.probe).stdout !== `aft ${String(record.tag).slice(1)}\n`) throw new Error("reviewed AFT probe must match the release tag version");
    }
    const assets = record.assets as Array<Record<string, unknown>>;
    assertUniqueField(assets, "name", "reviewed AFT release asset names");
    const assetIds = assets.map((asset) => asset.id);
    if (new Set(assetIds).size !== assetIds.length) throw new Error("reviewed AFT release asset IDs must be unique");
    // v1 pins exactly the canonical set. v2 pins every asset the release has, because acquisition
    // refuses a release whose asset list differs from the pin and newer AFT releases publish more
    // than the binaries (debug symbols, ck-aft zips). The canonical set still comes first, in order.
    const canonicalNames = version === "chaos.aft-release-pin/v2" ? assets.slice(0, AFT_ASSET_NAMES.length) : assets;
    if (canonicalAuthorityJson(canonicalNames.map((asset) => asset.name)) !== canonicalAuthorityJson(AFT_ASSET_NAMES)) {
      throw new Error("reviewed AFT release assets must exactly cover the canonical platform asset set");
    }
    const assetByName = new Map(assets.map((asset) => [String(asset.name), asset]));
    const platforms = requireRecord(record.platforms);
    if (canonicalAuthorityJson(Object.keys(platforms)) !== canonicalAuthorityJson(AFT_PLATFORM_NAMES)) {
      throw new Error("reviewed AFT release platforms must exactly cover the supported platform mapping");
    }
    for (const platform of AFT_PLATFORM_NAMES) {
      const mapping = requireRecord(platforms[platform]);
      const asset = assetByName.get(String(mapping.assetName));
      if (asset === undefined || mapping.assetId !== asset.id) throw new Error(`reviewed AFT platform ${platform} does not map to its exact asset identity`);
    }
    const checksum = assetByName.get("checksums.sha256");
    if (checksum === undefined) throw new Error("reviewed AFT release is missing its checksum asset");
    for (const asset of assets) {
      if (asset.apiUrl !== `https://api.github.com/repos/cortexkit/aft/releases/assets/${String(asset.id)}`) throw new Error(`reviewed AFT asset ${String(asset.name)} has a non-canonical API URL`);
    }
  } else if (version === "chaos.reviewed-source-pins/v1") {
    const repositories = record.repositories as Array<Record<string, unknown>>;
    assertUniqueField(repositories, "repository", "reviewed source pin repositories");
    if (canonicalAuthorityJson(repositories.map((pin) => pin.repository)) !== canonicalAuthorityJson(REVIEWED_SOURCE_REPOSITORY_ORDER)) {
      throw new Error("reviewed source pins must exactly cover the reviewed repository set in canonical order");
    }
  } else if (version === "chaos.specimen-declaration/v1") {
    assertUniqueIds(record.assertions as unknown[], "assertions");
  }
  return record;
}

export function validateAftReleasePin(value: unknown): AftReleasePin {
  const version = requireRecord(value).schemaVersion;
  if (version !== "chaos.aft-release-pin/v1" && version !== "chaos.aft-release-pin/v2") throw new Error(`expected AFT release pin schema version, got ${String(version)}`);
  return validateVersionedDocument(value, version) as unknown as AftReleasePin;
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
  witnessId?: string;
  witnessEnrollmentId?: string;
  witnessIncarnation?: string;
  witnessValidityEpoch?: number;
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

export function chaosAimockSigningPreimage(envelope: SignedControlEnvelope, payloadBytes: Uint8Array): Buffer {
  if (!["action-identity", "aimock-client-death", "aimock-client-replacement", "aimock-freshness-lease", "aimock-witness", "receiver-attestation"].includes(envelope.payloadType)) {
    throw new Error("chaos-aimock signing preimages are defined only for registered chaos-aimock signed-control payloads");
  }
  return signedEnvelopePreimage(envelope, payloadBytes);
}

const PAYLOAD_SCHEMA_BY_TYPE = {
  "action-identity": "chaos.action-identity/v1",
  "aimock-client-death": "chaos.aimock-client-death/v1",
  "aimock-client-replacement": "chaos.aimock-client-replacement/v1",
  "aimock-freshness-lease": "chaos.aimock-freshness-lease/v1",
  "aimock-witness": "chaos.aimock-witness/v2",
  "generation-grant-request": "chaos.generation-grant-request/v1",
  "generation-grant-response": "chaos.generation-grant-response/v1",
  "receiver-attestation": "chaos.receiver-attestation/v1",
  "spawn-lease": "chaos.spawn-lease/v1",
} as const satisfies Record<SignedControlEnvelope["payloadType"], KnownSchemaVersion>;

const AIMOCK_PRODUCTION_SCHEMA_BY_TYPE = {
  ...PAYLOAD_SCHEMA_BY_TYPE,
  "action-identity": "chaos.action-identity/v2",
  "receiver-attestation": "chaos.receiver-attestation/v2",
} as const satisfies Record<SignedControlEnvelope["payloadType"], KnownSchemaVersion>;

type PayloadSchemaByType = Readonly<Record<SignedControlEnvelope["payloadType"], KnownSchemaVersion>>;

function assertCanonicalEd25519Signature(signature: Buffer): void {
  if (isWeakEd25519PublicKey(signature.subarray(0, 32))) throw new Error("Ed25519 signature R is small-order or outside the prime-order subgroup");
  let scalar = 0n;
  for (let index = 63; index >= 32; index -= 1) scalar = (scalar << 8n) | BigInt(signature[index]!);
  if (scalar >= ED25519_GROUP_ORDER) throw new Error("Ed25519 signature scalar is non-canonical");
}

export function assertOfflineSuppliedEd25519PublicKeyForParity(bytes:Uint8Array):void { if(bytes.byteLength!==32||isWeakEd25519PublicKey(bytes)) throw new Error("offline supplied Ed25519 public key is not prime-order"); }
export function assertOfflineSuppliedEd25519SignatureForParity(bytes:Uint8Array):void { if(bytes.byteLength!==64) throw new Error("offline supplied Ed25519 signature length drift"); assertCanonicalEd25519Signature(Buffer.from(bytes)); }

function rejectNoncanonicalJsonNumbers(bytes: Uint8Array, label = "authority JSON"): void {
  let inString = false;
  let escaped = false;
  for (let index = 0; index < bytes.byteLength; index += 1) {
    const byte = bytes[index]!;
    if (inString) {
      if (escaped) escaped = false;
      else if (byte === 0x5c) escaped = true;
      else if (byte === 0x22) inString = false;
      continue;
    }
    if (byte === 0x22) {
      inString = true;
      continue;
    }
    if (byte !== 0x2d && (byte < 0x30 || byte > 0x39)) continue;
    let end = index + 1;
    while (end < bytes.byteLength && ![0x2c, 0x5d, 0x7d, 0x3a, 0x20, 0x0a, 0x0d, 0x09].includes(bytes[end]!)) end += 1;
    const token = Buffer.from(bytes.subarray(index, end)).toString("ascii");
    if (!/^-?(?:0|[1-9][0-9]*)$/.test(token) || token === "-0") throw new Error(`${label} numbers must use canonical integer lexical form`);
    const integer = BigInt(token);
    if (integer < BigInt(Number.MIN_SAFE_INTEGER) || integer > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error(`${label} integers must be within the shared safe-integer range`);
    index = end - 1;
  }
}

function parseJsonPayload<T>(payloadBytes: Uint8Array, expectedVersion: KnownSchemaVersion, label: string): T {
  rejectNoncanonicalJsonNumbers(payloadBytes, label);
  let payload: unknown;
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(payloadBytes);
    payload = JSON.parse(text) as unknown;
  } catch (error) {
    throw new Error(`${label} is not strict UTF-8 JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  assertWellFormedJsonStrings(payload, label);
  if (["chaos.action-identity/v2", "chaos.aimock-client-death/v1", "chaos.aimock-client-replacement/v1", "chaos.aimock-freshness-lease/v1", "chaos.aimock-witness/v2", "chaos.receiver-attestation/v2"].includes(expectedVersion) && canonicalAuthorityJson(payload) !== text) throw new Error(`${label} must be exact canonical JSON bytes`);
  try {
    validateVersionedDocument(payload, expectedVersion);
  } catch (error) {
    throw new Error(`${label} validation failed: ${error instanceof Error ? error.message : String(error)}`);
  }
  return payload as T;
}

const U64_MAX = 18_446_744_073_709_551_615n;
const GENESIS_DIGEST = "0".repeat(64);
const AIMOCK_PROOF_BY_OPERATION = {
  ArmLatch: "ArmLatchWitness",
  ReleaseLatch: "ReleaseLatchWitness",
  AbortLatch: "AbortLatchWitness",
} as const satisfies Record<ChaosAimockOperation, ChaosAimockWitnessIdentity["proofType"]>;
const AIMOCK_RESULT_STATE_BY_OPERATION = {
  ArmLatch: "Armed",
  ReleaseLatch: "ReleaseAuthorized",
  AbortLatch: "AbortAuthorized",
} as const satisfies Record<ChaosAimockOperation, ChaosAimockEpisodeState>;
const AIMOCK_CONTROL_REQUEST_FIELDS = ["schemaVersion", "actionId", "episode", "operation", "nonce", "commandOrdinal", "providerRequestIdentitySha256", "expectedPriorJournal", "armSpec"] as const;
const AIMOCK_CLIENT_DEATH_PROOF_FIELDS = ["schemaVersion", "campaignId", "scenarioId", "universe", "phaseAdmission", "generations", "executorFence", "actionId", "episode", "expectedPriorJournal", "deathOutcome", "attemptOrdinal", "attemptIdentity", "handlerIdentity", "providerRequestIdentitySha256", "boundClient", "freshness", "expectedReceiver"] as const;
const AIMOCK_COMMAND_RECORD_FIELDS = ["schemaVersion", "commandBundleSha256", "actionIdentitySha256", "actionEnvelopeSha256", "controlRequestSha256", "providerRequestIdentitySha256", "witnessEnvelopeSha256", "freshnessLeaseEnvelopeSha256", "nonce", "commandOrdinal", "operation", "episode", "disposition", "priorJournal", "committedJournal", "resultingState", "terminalCause", "persistedResultSha256"] as const;
const AIMOCK_RESULT_FIELDS = ["schemaVersion", "actionId", "operation", "episode", "resultingState", "terminalCause"] as const;

function deepFreezePlain<T>(value: T): T {
  if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
    for (const child of Object.values(value as Record<string, unknown>)) deepFreezePlain(child);
    Object.freeze(value);
  }
  return value;
}

function parseU64Decimal(value: string, field: string): bigint {
  if (!/^(0|[1-9][0-9]*)$/.test(value)) throw new Error(`${field} must be an exact canonical unsigned decimal`);
  const parsed = BigInt(value);
  if (parsed > U64_MAX) throw new Error(`${field} exceeds uint64`);
  return parsed;
}

function assertBoundClientIdentity(identity: ChaosAimockBoundClientIdentity, label: string): void {
  const process = identity.processIdentity;
  parseU64Decimal(process.startTicks, `${label}.processIdentity.startTicks`);
  parseU64Decimal(process.executableDevice, `${label}.processIdentity.executableDevice`);
  parseU64Decimal(process.executableInode, `${label}.processIdentity.executableInode`);
  parseU64Decimal(process.executableSize, `${label}.processIdentity.executableSize`);
  if (process.verifiedContainerId !== identity.canonicalContainerId) {
    throw new Error(`${label} process and Pod binding must use the same exact canonical container identity`);
  }
}

/** Parity-only raw authority lexer used by shared TS/Rust embedded JSON vectors. */
export function validateAuthorityRawJsonLexemesForParity(bytes: Uint8Array): void {
  rejectNoncanonicalJsonNumbers(bytes, "authority JSON");
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as unknown;
  } catch (error) {
    throw new Error(`authority JSON is not strict UTF-8 JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  assertWellFormedJsonStrings(value, "authority JSON");
}

function parseCanonicalEmbeddedJson(bytes: Uint8Array, label: string): unknown {
  rejectNoncanonicalJsonNumbers(bytes, label);
  let value: unknown;
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    value = JSON.parse(text) as unknown;
  } catch {
    throw new Error(`${label} is not strict UTF-8 JSON`);
  }
  assertWellFormedJsonStrings(value, label);
  if (canonicalAuthorityJson(value) !== text) throw new Error(`${label} must be exact canonical JSON bytes`);
  return value;
}

function decodeBoundCanonicalJson(value: string, digest: string, label: string, maximumDecodedBytes: number): Buffer {
  const maximumEncodedLength = 4 * Math.ceil(maximumDecodedBytes / 3);
  const bytes = decodeCanonicalBase64(value, `${label}Base64`, maximumEncodedLength);
  if (bytes.byteLength > maximumDecodedBytes) throw new Error(`${label} exceeds its decoded size limit`);
  if (createHash("sha256").update(bytes).digest("hex") !== digest) throw new Error(`${label} digest does not match its exact decoded bytes`);
  parseCanonicalEmbeddedJson(bytes, label);
  return bytes;
}

function assertArmSpecSemantics(request: ChaosAimockControlRequestV2): void {
  if (request.operation !== "ArmLatch") {
    if (request.armSpec !== null) throw new Error("ReleaseLatch and AbortLatch armSpec must be null");
    return;
  }
  if (request.armSpec === null) throw new Error("ArmLatch requires an exact armSpec");
  const armSpec = request.armSpec;
  decodeBoundCanonicalJson(armSpec.matcherBytesBase64, armSpec.matcherSha256, "armSpec.matcherBytes", MAX_CHAOS_AIMOCK_MATCHER_BYTES);
  decodeBoundCanonicalJson(armSpec.responseScriptBytesBase64, armSpec.responseScriptSha256, "armSpec.responseScriptBytes", MAX_CHAOS_AIMOCK_RESPONSE_SCRIPT_BYTES);
  assertBoundClientIdentity(armSpec.boundClient, "armSpec.boundClient");
}

function armSpecSha256(armSpec: ChaosAimockArmSpec): string {
  return createHash("sha256").update(canonicalAuthorityJson(armSpec)).digest("hex");
}

function assertAimockPosition(position: ChaosAimockDurablePosition, label: string, allowGenesis: boolean): void {
  parseU64Decimal(position.fileIdentity.device, `${label}.fileIdentity.device`);
  parseU64Decimal(position.fileIdentity.inode, `${label}.fileIdentity.inode`);
  const start = parseU64Decimal(position.startOffset, `${label}.startOffset`);
  const end = parseU64Decimal(position.endOffset, `${label}.endOffset`);
  if (position.sequence === 0) {
    const episodeState = (position as Partial<ChaosAimockJournalPosition>).episodeState;
    if (!allowGenesis || start !== 0n || end !== 0n || position.framedLength !== 0 || position.frameDigest !== GENESIS_DIGEST || position.headDigest !== GENESIS_DIGEST || (episodeState !== undefined && episodeState !== "NoEpisode")) {
      throw new Error(`${label} has an invalid genesis position`);
    }
    return;
  }
  if (position.framedLength < 1 || end <= start || end - start !== BigInt(position.framedLength)) {
    throw new Error(`${label} offsets must satisfy endOffset - startOffset = framedLength`);
  }
}

function assertAimockEpisodePosition(position: ChaosAimockJournalPosition, label: string, allowGenesis: boolean): void {
  assertAimockPosition(position, label, allowGenesis);
  if (position.journalId !== CHAOS_AIMOCK_EPISODE_JOURNAL_ID) throw new Error(`${label}.journalId must be ${CHAOS_AIMOCK_EPISODE_JOURNAL_ID}`);
}

function sameAimockStream(left: ChaosAimockDurablePosition, right: ChaosAimockDurablePosition): boolean {
  return left.journalId === right.journalId
    && left.fileIdentity.device === right.fileIdentity.device
    && left.fileIdentity.inode === right.fileIdentity.inode;
}

function assertContiguousAimockAppend(prior: ChaosAimockJournalPosition, committed: ChaosAimockJournalPosition): void {
  assertAimockEpisodePosition(prior, "priorJournal", true);
  assertAimockEpisodePosition(committed, "committedJournal", false);
  if (!sameAimockStream(prior, committed)
    || committed.sequence !== prior.sequence + 1
    || committed.startOffset !== prior.endOffset) {
    throw new Error("committed journal position must be the next contiguous append on the exact configured device/inode stream");
  }
}

function assertDistinctContiguousAppend(prior: ChaosAimockJournalPosition, committed: ChaosAimockJournalPosition, label: string): void {
  assertContiguousAimockAppend(prior, committed);
  if (committed.frameDigest === GENESIS_DIGEST
    || committed.headDigest === GENESIS_DIGEST
    || committed.frameDigest === committed.headDigest
    || committed.frameDigest === prior.frameDigest
    || committed.headDigest === prior.headDigest) {
    throw new Error(`${label} must be a distinct nonzero contiguous episode frame`);
  }
}

function assertSameStateClosureAppend(prior: ChaosAimockJournalPosition, committed: ChaosAimockJournalPosition, label: string): void {
  assertDistinctContiguousAppend(prior, committed, label);
  if (committed.episodeState !== prior.episodeState) throw new Error(`${label} must preserve the episode state`);
}

/** Parity-only mapper. Production episode positions are created by the unavailable native store adapter. */
export function chaosAimockEpisodePositionFromAppendForParity(
  append: DurableJournalAppendResult,
  episodeState: ChaosAimockEpisodeState,
): Readonly<ChaosAimockJournalPosition> {
  assertFsyncConfirmedDurableAppendResult(append);
  const position: ChaosAimockJournalPosition = {
    journalId: CHAOS_AIMOCK_EPISODE_JOURNAL_ID,
    fileIdentity: structuredClone(append.position.fileIdentity),
    sequence: append.position.sequence,
    startOffset: String(append.position.startOffset),
    endOffset: String(append.position.endOffset),
    framedLength: append.position.framedLength,
    frameDigest: append.position.frameDigest,
    headDigest: append.position.headDigest,
    episodeState,
  };
  assertAimockEpisodePosition(position, "parity mapped episode append position", false);
  return deepFreezePlain(position);
}

/** Parity-only genesis mapper with the one production logical episode journal identity. */
export function chaosAimockEpisodeGenesisPositionForParity(
  fileIdentity: ChaosAimockJournalFileIdentity,
): Readonly<ChaosAimockJournalPosition> {
  const genesis: ChaosAimockJournalPosition = {
    journalId: CHAOS_AIMOCK_EPISODE_JOURNAL_ID,
    fileIdentity: structuredClone(fileIdentity),
    sequence: 0,
    startOffset: "0",
    endOffset: "0",
    framedLength: 0,
    frameDigest: GENESIS_DIGEST,
    headDigest: GENESIS_DIGEST,
    episodeState: "NoEpisode",
  };
  assertAimockEpisodePosition(genesis, "parity episode genesis", true);
  return deepFreezePlain(genesis);
}

function assertFreshnessBinding(freshness: ChaosAimockFreshnessBinding, action: Pick<ActionIdentityPayloadV2, "generations" | "expectedReceiver">): void {
  assertAimockPosition(freshness.persistedHeadPosition, "freshness.persistedHeadPosition", false);
  parseU64Decimal(freshness.maxAgeNs, "freshness.maxAgeNs");
  if (freshness.rootGeneration !== action.generations.rootGeneration
    || freshness.revocationEpoch !== action.generations.revocationEpoch
    || freshness.receiverIncarnation !== action.expectedReceiver.incarnation) {
    throw new Error("freshness binding must match the exact root, revocation, and receiver incarnation");
  }
}

function assertFreshnessLeaseSemantics(lease: ChaosAimockFreshnessLeasePayload): void {
  const issued = parseU64Decimal(lease.issuedAtMonotonicNs, "freshness lease issuedAtMonotonicNs");
  const deadline = parseU64Decimal(lease.deadlineMonotonicNs, "freshness lease deadlineMonotonicNs");
  const maxAge = parseU64Decimal(lease.maxAgeNs, "freshness lease maxAgeNs");
  assertAimockPosition(lease.persistedHeadPosition, "freshness lease persistedHeadPosition", false);
  if (maxAge === 0n || deadline <= issued || deadline - issued > maxAge) throw new Error("freshness lease deadline must be positive and bounded by maxAgeNs");
}

function assertAimockPriorState(operation: ChaosAimockOperation, priorState: ChaosAimockEpisodeState, providerRequestIdentitySha256: string | null): void {
  const legal = operation === "ArmLatch"
    ? priorState === "NoEpisode"
    : operation === "ReleaseLatch"
      ? priorState === "Held"
      : priorState === "Armed" || priorState === "Held" || priorState === "ReleaseAuthorized";
  if (!legal) throw new Error(`${operation} is not legal from prior episode state ${priorState}`);
  const providerKnown = priorState === "Held" || priorState === "ReleaseAuthorized";
  if (providerKnown !== (providerRequestIdentitySha256 !== null)) throw new Error("provider request identity must be non-null if and only if the exact prior state has locked it");
}

function assertActionIdentityV2Semantics(action: ActionIdentityPayloadV2): void {
  assertAimockEpisodePosition(action.expectedPriorJournal, "expectedPriorJournal", true);
  assertFreshnessBinding(action.freshness, action);
  if (action.witness.proofType !== AIMOCK_PROOF_BY_OPERATION[action.operation]) throw new Error("witness proofType must match the exact latch operation");
  if ((action.operation === "ArmLatch") !== (action.witness.armSpecSha256 !== null)) throw new Error("action witness armSpec digest must be non-null exactly for ArmLatch");
  if (action.witness.validityEpoch !== action.freshness.witnessValidityEpoch) throw new Error("witness validity epoch must match the direct-runner freshness lease");
  assertAimockPriorState(action.operation, action.expectedPriorJournal.episodeState, action.providerRequestIdentitySha256);
}

function assertWitnessPayloadSemantics(witness: ChaosAimockWitnessPayload): void {
  assertAimockEpisodePosition(witness.expectedPriorJournal, "witness.expectedPriorJournal", true);
  assertFreshnessBinding(witness.freshness, { generations: witness.generations, expectedReceiver: witness.expectedReceiver });
  if (witness.proofType !== AIMOCK_PROOF_BY_OPERATION[witness.operation] || witness.validityEpoch !== witness.freshness.witnessValidityEpoch) throw new Error("witness proof and validity epoch must match its exact operation and freshness lease");
  const armWitness = witness.operation === "ArmLatch";
  if (armWitness !== (witness.armSpecSha256 !== null) || armWitness !== (witness.boundClient !== null)) throw new Error("ArmLatch witness alone must bind non-null armSpec digest and bound client identity");
  if (witness.boundClient !== null) assertBoundClientIdentity(witness.boundClient, "witness.boundClient");
  assertAimockPriorState(witness.operation, witness.expectedPriorJournal.episodeState, witness.providerRequestIdentitySha256);
}

function assertClientDeathPayloadSemantics(death: ChaosAimockClientDeathPayload): void {
  assertAimockEpisodePosition(death.expectedPriorJournal, "client death expectedPriorJournal", false);
  if (!["Armed", "Held", "ReleaseAuthorized", "DeliveryStarted"].includes(death.expectedPriorJournal.episodeState)) throw new Error("client death requires an Armed or live attempt position");
  const beforeAttempt = death.expectedPriorJournal.episodeState === "Armed";
  if (beforeAttempt) {
    if (death.attemptOrdinal !== 0 || death.attemptIdentity !== null || death.handlerIdentity !== null || death.providerRequestIdentitySha256 !== null) {
      throw new Error("Armed client death requires attempt ordinal zero and null attempt, handler, and provider identities");
    }
  } else if (death.attemptOrdinal < 1 || death.attemptIdentity === null || death.handlerIdentity === null || death.providerRequestIdentitySha256 === null) {
    throw new Error("attempt-state client death requires positive ordinal and non-null attempt, handler, and provider identities");
  }
  assertFreshnessBinding(death.freshness, { generations: death.generations, expectedReceiver: death.expectedReceiver });
  if (death.witnessSigner.validityEpoch !== death.freshness.witnessValidityEpoch) throw new Error("client death witness validity epoch must match direct-runner freshness");
  assertBoundClientIdentity(death.boundClient, "clientDeath.boundClient");
  const proofBytes = decodeBoundCanonicalJson(death.deathProofBase64, death.deathProofSha256, "clientDeath.deathProof", MAX_CHAOS_AIMOCK_DEATH_PROOF_BYTES);
  const proof = parseCanonicalRecord(proofBytes, "canonical chaos-aimock client-death proof", AIMOCK_CLIENT_DEATH_PROOF_FIELDS);
  if (proof.schemaVersion !== "chaos.aimock-client-death-proof/v1") throw new Error("client-death proof has the wrong schemaVersion");
  const scalarBindings: Array<[unknown, unknown, string]> = [
    [proof.campaignId, death.campaignId, "campaignId"],
    [proof.scenarioId, death.scenarioId, "scenarioId"],
    [proof.universe, death.universe, "universe"],
    [proof.actionId, death.actionId, "actionId"],
    [proof.episode, death.episode, "episode"],
    [proof.deathOutcome, death.deathOutcome, "deathOutcome"],
    [proof.attemptOrdinal, death.attemptOrdinal, "attemptOrdinal"],
    [proof.attemptIdentity, death.attemptIdentity, "attemptIdentity"],
    [proof.handlerIdentity, death.handlerIdentity, "handlerIdentity"],
    [proof.providerRequestIdentitySha256, death.providerRequestIdentitySha256, "providerRequestIdentitySha256"],
  ];
  for (const [observed, expected, field] of scalarBindings) if (observed !== expected) throw new Error(`client-death proof does not bind exact ${field}`);
  const objectBindings: Array<[unknown, unknown, string]> = [
    [proof.phaseAdmission, death.phaseAdmission, "phaseAdmission"],
    [proof.generations, death.generations, "generations"],
    [proof.executorFence, death.executorFence, "executorFence"],
    [proof.expectedPriorJournal, death.expectedPriorJournal, "expectedPriorJournal"],
    [proof.boundClient, death.boundClient, "boundClient"],
    [proof.freshness, death.freshness, "freshness"],
    [proof.expectedReceiver, death.expectedReceiver, "expectedReceiver"],
  ];
  for (const [observed, expected, field] of objectBindings) if (!sameCanonicalValue(observed, expected)) throw new Error(`client-death proof does not bind exact ${field}`);
}

function assertClientReplacementPayloadSemantics(replacement: ChaosAimockClientReplacementPayload): void {
  assertAimockEpisodePosition(replacement.expectedPriorJournal, "client replacement expectedPriorJournal", false);
  assertAimockEpisodePosition(replacement.oldDeathCommittedJournal, "client replacement oldDeathCommittedJournal", false);
  if (replacement.expectedPriorJournal.episodeState !== "ReleaseAuthorized") throw new Error("client replacement requires the exact ReleaseAuthorized prior position");
  if (replacement.oldAttemptOrdinal !== 1 || replacement.replacementAttemptOrdinal !== 2) throw new Error("client replacement must close attempt 1 and authorize exactly attempt 2");
  assertFreshnessBinding(replacement.freshness, { generations: replacement.generations, expectedReceiver: replacement.expectedReceiver });
  if (replacement.witnessSigner.validityEpoch !== replacement.freshness.witnessValidityEpoch) throw new Error("client replacement witness validity epoch must match direct-runner freshness");
  assertBoundClientIdentity(replacement.oldBoundClient, "clientReplacement.oldBoundClient");
  assertBoundClientIdentity(replacement.newBoundClient, "clientReplacement.newBoundClient");
  if (replacement.clientBindingId !== replacement.oldBoundClient.clientBindingId || replacement.clientBindingId !== replacement.newBoundClient.clientBindingId) {
    throw new Error("client replacement must preserve the exact Arm clientBindingId");
  }
  if (replacement.newBoundClient.clientIncarnation === replacement.oldBoundClient.clientIncarnation
    || sameCanonicalValue(replacement.newBoundClient.processIdentity, replacement.oldBoundClient.processIdentity)) {
    throw new Error("client replacement requires a new client incarnation and a different complete process identity");
  }
  if (replacement.newAttemptIdentity === replacement.oldAttemptIdentity || replacement.newHandlerIdentity === replacement.oldHandlerIdentity) {
    throw new Error("replacement attempt and handler identities must differ from closed attempt 1");
  }
}

function assertTerminalCause(state: ChaosAimockEpisodeState, cause: ChaosAimockTerminalCause | null): void {
  const legal = state === "Delivered"
    ? cause === "ResponseFlushed"
    : state === "Aborted"
      ? cause === "SignedAbortBeforeDelivery"
      : state === "Abandoned"
        ? cause === "UpstreamFailedBeforeDelivery" || cause === "ClientLostBeforeDelivery" || cause === "ServiceShutdownBeforeDelivery" || cause === "CrashRecoveredBeforeDelivery" || cause === "AuthorityRevokedBeforeDelivery"
        : state === "DeliveryAmbiguous"
          ? cause === "UpstreamFailedAfterDeliveryStarted" || cause === "ClientLostAfterDeliveryStarted" || cause === "ServiceShutdownAfterDeliveryStarted" || cause === "CrashRecoveredAfterDeliveryStarted" || cause === "AuthorityRevokedAfterDeliveryStarted"
          : cause === null;
  if (!legal) throw new Error("terminal cause does not match the resulting episode state");
}

function sameCanonicalValue(left: unknown, right: unknown): boolean {
  return canonicalAuthorityJson(left) === canonicalAuthorityJson(right);
}

function assertReceiverAttestationV2Semantics(attestation: ReceiverAttestationPayloadV2): void {
  assertFreshnessBinding(attestation.freshness, { generations: attestation.generations, expectedReceiver: attestation.receiver });
  assertAimockPriorState(attestation.operation, attestation.priorJournal.episodeState, attestation.providerRequestIdentitySha256);
  assertContiguousAimockAppend(attestation.priorJournal, attestation.committedJournal);
  if (attestation.disposition !== "CommittedNew") throw new Error("receiver attestation disposition must identify the original committed command");
  if (attestation.resultingState !== AIMOCK_RESULT_STATE_BY_OPERATION[attestation.operation] || attestation.committedJournal.episodeState !== attestation.resultingState) {
    throw new Error("receiver result and committed journal state must match the latch operation");
  }
  assertTerminalCause(attestation.resultingState, attestation.terminalCause);
}

export function validateActionIdentityPayloadV2(value: unknown): Readonly<ActionIdentityPayloadV2> {
  validateVersionedDocument(value, "chaos.action-identity/v2");
  const action = structuredClone(value) as ActionIdentityPayloadV2;
  assertActionIdentityV2Semantics(action);
  return deepFreezePlain(action);
}

export function validateChaosAimockClientDeathPayload(value: unknown): Readonly<ChaosAimockClientDeathPayload> {
  validateVersionedDocument(value, "chaos.aimock-client-death/v1");
  const death = structuredClone(value) as ChaosAimockClientDeathPayload;
  assertClientDeathPayloadSemantics(death);
  return deepFreezePlain(death);
}

export function validateChaosAimockClientReplacementPayload(value: unknown): Readonly<ChaosAimockClientReplacementPayload> {
  validateVersionedDocument(value, "chaos.aimock-client-replacement/v1");
  const replacement = structuredClone(value) as ChaosAimockClientReplacementPayload;
  assertClientReplacementPayloadSemantics(replacement);
  return deepFreezePlain(replacement);
}

export function validateChaosAimockFreshnessLeasePayload(value: unknown): Readonly<ChaosAimockFreshnessLeasePayload> {
  validateVersionedDocument(value, "chaos.aimock-freshness-lease/v1");
  const lease = structuredClone(value) as ChaosAimockFreshnessLeasePayload;
  assertFreshnessLeaseSemantics(lease);
  return deepFreezePlain(lease);
}

export function validateChaosAimockWitnessPayload(value: unknown): Readonly<ChaosAimockWitnessPayload> {
  validateVersionedDocument(value, "chaos.aimock-witness/v2");
  const witness = structuredClone(value) as ChaosAimockWitnessPayload;
  assertWitnessPayloadSemantics(witness);
  return deepFreezePlain(witness);
}

export function validateReceiverAttestationPayloadV2(value: unknown): Readonly<ReceiverAttestationPayloadV2> {
  validateVersionedDocument(value, "chaos.receiver-attestation/v2");
  const attestation = structuredClone(value) as ReceiverAttestationPayloadV2;
  assertReceiverAttestationV2Semantics(attestation);
  return deepFreezePlain(attestation);
}

function parseCanonicalRecord(bytes: Uint8Array, label: string, expectedFields: readonly string[]): Record<string, unknown> {
  if (bytes.byteLength > MAX_SIGNED_PAYLOAD_BYTES) throw new Error(`${label} exceeds 1 MiB`);
  rejectNoncanonicalJsonNumbers(bytes, label);
  let value: unknown;
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    value = JSON.parse(text) as unknown;
  } catch {
    throw new Error(`${label} is not strict UTF-8 JSON`);
  }
  assertWellFormedJsonStrings(value, label);
  if (canonicalAuthorityJson(value) !== text) throw new Error(`${label} must be exact canonical JSON bytes`);
  const record = requireRecord(value);
  requireExactFields(record, expectedFields, label);
  return record;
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
  if (payloadType === "aimock-client-death") {
    assertClientDeathPayloadSemantics(payload as ChaosAimockClientDeathPayload);
    return;
  }
  if (payloadType === "aimock-client-replacement") {
    assertClientReplacementPayloadSemantics(payload as ChaosAimockClientReplacementPayload);
    return;
  }
  if (payloadType === "aimock-freshness-lease") {
    assertFreshnessLeaseSemantics(payload as ChaosAimockFreshnessLeasePayload);
    return;
  }
  if (payloadType === "aimock-witness") {
    assertWitnessPayloadSemantics(payload as ChaosAimockWitnessPayload);
    return;
  }
  if (payloadType === "spawn-lease") {
    assertSpawnLeasePayloadSemantics(payload as SpawnLeasePayload);
    return;
  }
  if (payloadType === "receiver-attestation" && payload.schemaVersion === "chaos.receiver-attestation/v2") {
    assertReceiverAttestationV2Semantics(payload);
    return;
  }
  if (payloadType !== "action-identity") return;
  if (payload.schemaVersion === "chaos.action-identity/v2") {
    assertActionIdentityV2Semantics(payload);
    return;
  }
  const action = payload as ActionIdentityPayload;
  if (action.episode < 1 || action.phaseTuple.scenarioId !== action.scenarioId || action.phaseTuple.universe !== action.universe || action.phaseTuple.episode !== action.episode || action.phaseTuple.phase !== action.phase) {
    throw new Error("action phaseTuple must exactly equal top-level scenario, universe, episode, and phase");
  }
}

type PreparedKey = { role: SignerRole; publicKey: ReturnType<typeof createPublicKey>; spkiSha256: string; receiverId?: string; receiverIncarnation?: string; witnessId?: string; witnessEnrollmentId?: string; witnessIncarnation?: string; witnessValidityEpoch?: number };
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
        ...(entry.witnessId === undefined ? {} : { witnessId: entry.witnessId }),
        ...(entry.witnessEnrollmentId === undefined ? {} : { witnessEnrollmentId: entry.witnessEnrollmentId }),
        ...(entry.witnessIncarnation === undefined ? {} : { witnessIncarnation: entry.witnessIncarnation }),
        ...(entry.witnessValidityEpoch === undefined ? {} : { witnessValidityEpoch: entry.witnessValidityEpoch }),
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
  if (payloadType === "aimock-client-death" || payloadType === "aimock-client-replacement") return "host-witness";
  if (payloadType === "aimock-freshness-lease") return "admission-signer";
  if (payloadType === "aimock-witness") return "host-witness";
  if (payloadType === "generation-grant-request") return "stackd";
  if (payloadType === "generation-grant-response") return "effect-executor";
  if (payloadType === "spawn-lease") return "host-witness";
  if (payload.schemaVersion === "chaos.receiver-attestation/v2") return "chaos-aimock";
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
interface VerifiedSignedEnvelopeState { envelope: SignedControlEnvelope; payloadBytes: Uint8Array; payload: ValidatedControlPayload; signerSpkiSha256: string; signingPreimageSha256: string; rawBytes: Uint8Array; rawSha256: string; hostWitness?: HostWitnessPayload; nestedHostWitnessSignerSpkiSha256?: string }
const verifiedSignedEnvelopes = new WeakMap<object, VerifiedSignedEnvelopeState>();

function validateSignedEnvelopeBytesWithSchemas(bytes: Uint8Array, trustedKeyring: TrustedEd25519Keyring, schemas: PayloadSchemaByType): VerifiedSignedEnvelope {
  if (bytes.byteLength > MAX_SIGNED_ENVELOPE_BYTES) throw new Error(`signed envelope exceeds ${MAX_SIGNED_ENVELOPE_BYTES} bytes`);
  rejectNoncanonicalJsonNumbers(bytes, "signed envelope wrapper");
  if (bytes[0] !== 0x7b || bytes[bytes.byteLength - 1] !== 0x7d) throw new Error("signed envelope must be exact JSON bytes without leading or trailing whitespace");
  let value: unknown;
  let rawText: string;
  try {
    rawText = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    value = JSON.parse(rawText) as unknown;
  } catch {
    throw new Error("signed envelope is not strict UTF-8 JSON");
  }
  assertWellFormedJsonStrings(value, "signed envelope wrapper");
  if (canonicalAuthorityJson(value) !== rawText) throw new Error("signed envelope wrapper must be exact canonical JSON bytes");
  const validated = validateSignedEnvelope(value, trustedKeyring, schemas);
  const token = Object.freeze({ [VERIFIED_SIGNED_ENVELOPE]: true as const });
  verifiedSignedEnvelopes.set(token, {
    ...structuredClone(validated),
    payloadBytes: Uint8Array.from(validated.payloadBytes),
    rawBytes: Uint8Array.from(bytes),
    rawSha256: createHash("sha256").update(bytes).digest("hex"),
    signingPreimageSha256: createHash("sha256").update(signedEnvelopePreimage(validated.envelope, validated.payloadBytes)).digest("hex"),
  });
  return token;
}

export function validateSignedEnvelopeBytes(bytes: Uint8Array, trustedKeyring: TrustedEd25519Keyring): VerifiedSignedEnvelope {
  return validateSignedEnvelopeBytesWithSchemas(bytes, trustedKeyring, PAYLOAD_SCHEMA_BY_TYPE);
}

export function inspectVerifiedSignedEnvelope(token: VerifiedSignedEnvelope): VerifiedSignedEnvelopeState {
  const state = verifiedSignedEnvelopes.get(token);
  if (state === undefined) throw new Error("unrecognized verified envelope token");
  return { ...structuredClone(state), payloadBytes: Uint8Array.from(state.payloadBytes), rawBytes: Uint8Array.from(state.rawBytes) };
}

function validateSignedEnvelope(
  value: unknown,
  trustedKeyring: TrustedEd25519Keyring,
  schemas: PayloadSchemaByType,
): { envelope: SignedControlEnvelope; payloadBytes: Uint8Array; payload: ValidatedControlPayload; signerSpkiSha256: string; hostWitness?: HostWitnessPayload } {
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    const encodedPayload = (value as Record<string, unknown>).payloadBase64;
    if (typeof encodedPayload === "string" && encodedPayload.length > MAX_PAYLOAD_BASE64_LENGTH) throw new Error("payloadBase64 exceeds its encoded size limit");
  }
  validateVersionedDocument(value, "chaos.signed-control-envelope/v2");
  const envelope = value as SignedControlEnvelope;
  const payloadBytes = decodeCanonicalBase64(envelope.payloadBase64, "payloadBase64", MAX_PAYLOAD_BASE64_LENGTH);
  if (payloadBytes.byteLength > MAX_SIGNED_PAYLOAD_BYTES) throw new Error("signed payload exceeds 1 MiB");
  const actualDigest = createHash("sha256").update(payloadBytes).digest("hex");
  if (actualDigest !== envelope.payloadSha256) throw new Error(`payload digest mismatch: expected ${envelope.payloadSha256}, got ${actualDigest}`);
  const payload = parseJsonPayload<ValidatedControlPayload>(payloadBytes, schemas[envelope.payloadType], `${envelope.payloadType} payload`);
  assertControlPayloadSemantics(envelope.payloadType, payload);
  const keyring = prepareTrustedKeyring(trustedKeyring);
  const signerSpkiSha256 = envelope.payloadType === "generation-grant-request"
    ? verifyGrantRequestProofOfPossession(envelope, payload as GenerationGrantRequestPayload, payloadBytes)
    : verifySignature(keyring, envelope.keyId, requiredSignerRole(envelope.payloadType, payload), signedEnvelopePreimage(envelope, payloadBytes), envelope.signatureBase64);
  if (envelope.payloadType === "receiver-attestation") {
    const trustedReceiver = keyring.get(envelope.keyId);
    if (payload.schemaVersion === "chaos.receiver-attestation/v2") {
      const attestation = payload;
      if (envelope.keyId !== attestation.receiver.keyId || signerSpkiSha256 !== attestation.receiver.spkiSha256 || trustedReceiver?.receiverId !== attestation.receiver.id || trustedReceiver.receiverIncarnation !== attestation.receiver.incarnation) {
        throw new Error("receiver signing key is not enrolled for the exact chaos-aimock receiver identity, incarnation, key ID, and SPKI");
      }
    } else {
      const attestation = payload as ReceiverAttestationPayload;
      if (trustedReceiver?.receiverId !== attestation.receiverId || trustedReceiver.receiverIncarnation !== attestation.receiverIncarnation) throw new Error("receiver signing key is not enrolled for the exact receiverId and incarnationId");
    }
  }
  const hostWitness = envelope.payloadType === "generation-grant-response"
    ? verifyHostWitness(payload as GenerationGrantResponsePayload, keyring)
    : undefined;
  return { envelope, payloadBytes, payload, signerSpkiSha256, ...(hostWitness === undefined ? {} : { hostWitness: hostWitness.payload, nestedHostWitnessSignerSpkiSha256: hostWitness.signerSpkiSha256 }) };
}

const VALIDATED_CHAOS_AIMOCK_CLIENT_DEATH_FOR_PARITY = Symbol("validated-chaos-aimock-client-death-for-parity");
export interface ValidatedChaosAimockClientDeathForParity { readonly [VALIDATED_CHAOS_AIMOCK_CLIENT_DEATH_FOR_PARITY]: true }
interface ValidatedChaosAimockClientDeathForParityState {
  envelope: SignedControlEnvelope;
  payload: ChaosAimockClientDeathPayload;
  envelopeBytes: Uint8Array;
  payloadBytes: Uint8Array;
  deathProofBytes: Uint8Array;
  freshnessLeaseEnvelopeBytes: Uint8Array;
  envelopeSha256: string;
  payloadSha256: string;
  signingPreimageSha256: string;
}
const validatedChaosAimockClientDeathsForParity = new WeakMap<object, ValidatedChaosAimockClientDeathForParityState>();

const VALIDATED_CHAOS_AIMOCK_CLIENT_REPLACEMENT_FOR_PARITY = Symbol("validated-chaos-aimock-client-replacement-for-parity");
export interface ValidatedChaosAimockClientReplacementForParity { readonly [VALIDATED_CHAOS_AIMOCK_CLIENT_REPLACEMENT_FOR_PARITY]: true }
interface ValidatedChaosAimockClientReplacementForParityState {
  envelope: SignedControlEnvelope;
  payload: ChaosAimockClientReplacementPayload;
  envelopeBytes: Uint8Array;
  payloadBytes: Uint8Array;
  oldClientDeathEnvelopeBytes: Uint8Array;
  oldClientDeathFreshnessLeaseEnvelopeBytes: Uint8Array;
  freshnessLeaseEnvelopeBytes: Uint8Array;
  envelopeSha256: string;
  payloadSha256: string;
  signingPreimageSha256: string;
}
const validatedChaosAimockClientReplacementsForParity = new WeakMap<object, ValidatedChaosAimockClientReplacementForParityState>();

const VALIDATED_CHAOS_AIMOCK_ACTION_FOR_PARITY = Symbol("validated-chaos-aimock-action-for-parity");
export interface ValidatedChaosAimockActionForParity { readonly [VALIDATED_CHAOS_AIMOCK_ACTION_FOR_PARITY]: true }
interface ValidatedChaosAimockActionForParityState {
  envelope: SignedControlEnvelope;
  payload: ActionIdentityPayloadV2;
  envelopeBytes: Uint8Array;
  payloadBytes: Uint8Array;
  controlRequestBytes: Uint8Array;
  witnessEnvelopeBytes: Uint8Array;
  freshnessLeaseEnvelopeBytes: Uint8Array;
  envelopeSha256: string;
  payloadSha256: string;
  signingPreimageSha256: string;
}
const validatedChaosAimockActionsForParity = new WeakMap<object, ValidatedChaosAimockActionForParityState>();

const VALIDATED_CHAOS_AIMOCK_ATTESTATION_FOR_PARITY = Symbol("validated-chaos-aimock-attestation-for-parity");
export interface ValidatedChaosAimockReceiverAttestationForParity { readonly [VALIDATED_CHAOS_AIMOCK_ATTESTATION_FOR_PARITY]: true }
interface ValidatedChaosAimockAttestationForParityState {
  envelope: SignedControlEnvelope;
  payload: ReceiverAttestationPayloadV2;
  envelopeBytes: Uint8Array;
  payloadBytes: Uint8Array;
  commandBundleBytes: Uint8Array;
  commandRecordBytes: Uint8Array;
  persistedResultBytes: Uint8Array;
  envelopeSha256: string;
  payloadSha256: string;
  signingPreimageSha256: string;
}
const validatedChaosAimockAttestationsForParity = new WeakMap<object, ValidatedChaosAimockAttestationForParityState>();

const VERIFIED_CHAOS_AIMOCK_CAMPAIGN_CONTEXT = Symbol("verified-chaos-aimock-campaign-context");
const VERIFIED_CHAOS_AIMOCK_CURRENT_FRESHNESS = Symbol("verified-chaos-aimock-current-freshness");
const VERIFIED_CHAOS_AIMOCK_EPISODE_CUT = Symbol("verified-chaos-aimock-episode-cut");
const VERIFIED_CHAOS_AIMOCK_ACTION_AUTHORITY = Symbol("verified-chaos-aimock-action-authority");
const VERIFIED_CHAOS_AIMOCK_COMMITTED_APPEND = Symbol("verified-chaos-aimock-committed-append");
const VERIFIED_CHAOS_AIMOCK_RECEIVER_ATTESTATION = Symbol("verified-chaos-aimock-receiver-attestation");
const VERIFIED_CHAOS_AIMOCK_CLIENT_DEATH = Symbol("verified-chaos-aimock-client-death");
const VERIFIED_CHAOS_AIMOCK_CLIENT_REPLACEMENT = Symbol("verified-chaos-aimock-client-replacement");
export interface VerifiedChaosAimockCampaignContext { readonly [VERIFIED_CHAOS_AIMOCK_CAMPAIGN_CONTEXT]: true }
export interface VerifiedChaosAimockCurrentFreshness { readonly [VERIFIED_CHAOS_AIMOCK_CURRENT_FRESHNESS]: true }
export interface VerifiedChaosAimockEpisodeCut { readonly [VERIFIED_CHAOS_AIMOCK_EPISODE_CUT]: true }
export interface VerifiedChaosAimockActionAuthority { readonly [VERIFIED_CHAOS_AIMOCK_ACTION_AUTHORITY]: true }
export interface VerifiedChaosAimockCommittedAppend { readonly [VERIFIED_CHAOS_AIMOCK_COMMITTED_APPEND]: true }
export interface VerifiedChaosAimockReceiverAttestation { readonly [VERIFIED_CHAOS_AIMOCK_RECEIVER_ATTESTATION]: true }
export interface VerifiedChaosAimockClientDeath { readonly [VERIFIED_CHAOS_AIMOCK_CLIENT_DEATH]: true }
export interface VerifiedChaosAimockClientReplacement { readonly [VERIFIED_CHAOS_AIMOCK_CLIENT_REPLACEMENT]: true }

function requireAimockActionParityState(token: ValidatedChaosAimockActionForParity): ValidatedChaosAimockActionForParityState {
  const state = validatedChaosAimockActionsForParity.get(token);
  if (state === undefined) throw new Error("unrecognized parity-only chaos-aimock action validation");
  return state;
}

function assertControlRequestMatchesAction(controlRequestBytes: Uint8Array, action: ActionIdentityPayloadV2, witness: ChaosAimockWitnessPayload): void {
  if (controlRequestBytes.byteLength > MAX_SIGNED_PAYLOAD_BYTES) throw new Error("canonical chaos-aimock control request exceeds the 1 MiB authority cap");
  const requestRecord = parseCanonicalRecord(controlRequestBytes, "canonical chaos-aimock control request", AIMOCK_CONTROL_REQUEST_FIELDS);
  validateVersionedDocument(requestRecord, "chaos.aimock-control-request/v2");
  const request = requestRecord as unknown as ChaosAimockControlRequestV2;
  assertArmSpecSemantics(request);
  const bindings: Array<[unknown, unknown, string]> = [
    [request.actionId, action.actionId, "actionId"],
    [request.episode, action.episode, "episode"],
    [request.operation, action.operation, "operation"],
    [request.nonce, action.nonce, "nonce"],
    [request.commandOrdinal, action.commandOrdinal, "commandOrdinal"],
    [request.providerRequestIdentitySha256, action.providerRequestIdentitySha256, "providerRequestIdentitySha256"],
  ];
  for (const [observed, expected, field] of bindings) if (observed !== expected) throw new Error(`canonical control request does not bind exact ${field}`);
  if (!sameCanonicalValue(request.expectedPriorJournal, action.expectedPriorJournal)) throw new Error("canonical control request does not bind the exact expected prior journal position and state");
  if (request.armSpec === null) {
    if (action.witness.armSpecSha256 !== null || witness.armSpecSha256 !== null || witness.boundClient !== null) throw new Error("non-arm authority cannot carry an armSpec binding");
  } else {
    const digest = armSpecSha256(request.armSpec);
    if (action.witness.armSpecSha256 !== digest || witness.armSpecSha256 !== digest || !sameCanonicalValue(witness.boundClient, request.armSpec.boundClient)) {
      throw new Error("Arm witness does not independently bind the exact canonical armSpec digest and bound client identity");
    }
  }
}

function assertExpectedReceiverEnrollmentForParity(action: Pick<ActionIdentityPayloadV2, "expectedReceiver">, trustedKeyring: TrustedEd25519Keyring): void {
  const receiver = action.expectedReceiver;
  const enrolled = prepareTrustedKeyring(trustedKeyring).get(receiver.keyId);
  if (enrolled === undefined || enrolled.role !== "chaos-aimock" || enrolled.receiverId !== receiver.id || enrolled.receiverIncarnation !== receiver.incarnation || enrolled.spkiSha256 !== receiver.spkiSha256) {
    throw new Error("parity keyring does not contain the exact expected receiver enrollment");
  }
}

function assertExpectedHostWitnessEnrollmentForParity(
  signer: ChaosAimockClientDeathWitnessSigner,
  verified: VerifiedSignedEnvelopeState,
  trustedKeyring: TrustedEd25519Keyring,
): void {
  const enrolled = prepareTrustedKeyring(trustedKeyring).get(signer.keyId);
  if (enrolled === undefined
    || enrolled.role !== "host-witness"
    || verified.envelope.keyId !== signer.keyId
    || verified.signerSpkiSha256 !== signer.signerSpkiSha256
    || enrolled.spkiSha256 !== signer.signerSpkiSha256
    || enrolled.witnessId !== signer.signerId
    || enrolled.witnessEnrollmentId !== signer.enrollmentId
    || enrolled.witnessIncarnation !== signer.incarnation
    || enrolled.witnessValidityEpoch !== signer.validityEpoch) {
    throw new Error("parity keyring does not contain the exact enrolled host-witness role, SPKI, identity, incarnation, and validity epoch");
  }
}

function requireAimockEnvelope(
  bytes: Uint8Array,
  trustedKeyring: TrustedEd25519Keyring,
  payloadType: "action-identity" | "aimock-client-death" | "aimock-client-replacement" | "aimock-freshness-lease" | "aimock-witness" | "receiver-attestation",
): VerifiedSignedEnvelopeState {
  const token = validateSignedEnvelopeBytesWithSchemas(bytes, trustedKeyring, AIMOCK_PRODUCTION_SCHEMA_BY_TYPE);
  const state = verifiedSignedEnvelopes.get(token);
  if (state?.envelope.payloadType !== payloadType) throw new Error(`expected exact ${payloadType} signed-control envelope bytes`);
  return state;
}

function assertFreshnessLeaseBindsAction(
  verified: VerifiedSignedEnvelopeState,
  action: ActionIdentityPayloadV2,
): void {
  if (verified.payload.schemaVersion !== "chaos.aimock-freshness-lease/v1") throw new Error("parity action validation accepts only aimock-freshness-lease/v1");
  const lease = verified.payload;
  const freshness = action.freshness;
  const scalarBindings: Array<[unknown, unknown, string]> = [
    [lease.campaignId, action.campaignId, "campaignId"],
    [lease.headId, freshness.headId, "headId"],
    [lease.headSha256, freshness.headSha256, "headSha256"],
    [lease.admissionHeadSha256, action.phaseAdmission.admissionHeadSha256, "admissionHeadSha256"],
    [lease.rootGeneration, action.generations.rootGeneration, "rootGeneration"],
    [lease.revocationEpoch, action.generations.revocationEpoch, "revocationEpoch"],
    [lease.witnessValidityEpoch, freshness.witnessValidityEpoch, "witnessValidityEpoch"],
    [lease.receiverBootId, freshness.receiverBootId, "receiverBootId"],
    [lease.leaseId, freshness.leaseId, "leaseId"],
    [lease.maxAgeNs, freshness.maxAgeNs, "maxAgeNs"],
    [verified.rawSha256, freshness.leaseEnvelopeSha256, "exact lease envelope bytes digest"],
    [verified.envelope.payloadSha256, freshness.leasePayloadSha256, "lease payload bytes digest"],
  ];
  for (const [observed, expected, field] of scalarBindings) if (observed !== expected) throw new Error(`freshness lease does not bind exact action ${field}`);
  if (!sameCanonicalValue(lease.receiver, action.expectedReceiver) || !sameCanonicalValue(lease.persistedHeadPosition, freshness.persistedHeadPosition)) {
    throw new Error("freshness lease does not bind the exact receiver enrollment and persisted freshness position");
  }
}

function assertWitnessBindsAction(verified: VerifiedSignedEnvelopeState, action: ActionIdentityPayloadV2): void {
  if (verified.payload.schemaVersion !== "chaos.aimock-witness/v2") throw new Error("parity action validation accepts only aimock-witness/v2");
  const witness = verified.payload;
  const identity = action.witness;
  const scalarBindings: Array<[unknown, unknown, string]> = [
    [verified.rawSha256, identity.envelopeSha256, "exact witness envelope bytes digest"],
    [verified.envelope.payloadSha256, identity.payloadSha256, "witness payload bytes digest"],
    [verified.envelope.keyId, identity.keyId, "witness keyId"],
    [verified.signerSpkiSha256, identity.signerSpkiSha256, "witness signer SPKI"],
    [witness.campaignId, action.campaignId, "campaignId"],
    [witness.scenarioId, action.scenarioId, "scenarioId"],
    [witness.universe, action.universe, "universe"],
    [witness.actionId, action.actionId, "actionId"],
    [witness.episode, action.episode, "episode"],
    [witness.operation, action.operation, "operation"],
    [witness.providerRequestIdentitySha256, action.providerRequestIdentitySha256, "providerRequestIdentitySha256"],
    [witness.proofType, identity.proofType, "proofType"],
    [witness.signerId, identity.signerId, "signerId"],
    [witness.enrollmentId, identity.enrollmentId, "enrollmentId"],
    [witness.signerIncarnation, identity.incarnation, "signer incarnation"],
    [witness.validityEpoch, identity.validityEpoch, "validityEpoch"],
    [witness.armSpecSha256, identity.armSpecSha256, "armSpecSha256"],
  ];
  for (const [observed, expected, field] of scalarBindings) if (observed !== expected) throw new Error(`witness does not bind exact action ${field}`);
  const objectBindings: Array<[unknown, unknown, string]> = [
    [witness.phaseAdmission, action.phaseAdmission, "phase admission and current head"],
    [witness.generations, action.generations, "generation and revocation tuple"],
    [witness.executorFence, action.executorFence, "effect-executor term and fence"],
    [witness.expectedPriorJournal, action.expectedPriorJournal, "expected prior journal cut"],
    [witness.expectedReceiver, action.expectedReceiver, "expected receiver enrollment"],
    [witness.freshness, action.freshness, "freshness lease and persisted head"],
  ];
  for (const [observed, expected, field] of objectBindings) if (!sameCanonicalValue(observed, expected)) throw new Error(`witness does not bind exact action ${field}`);
}

function assertFreshnessLeaseBindsHostWitnessFact(
  verified: VerifiedSignedEnvelopeState,
  fact: ChaosAimockClientDeathPayload | ChaosAimockClientReplacementPayload,
  label: "client-death" | "client-replacement",
): void {
  if (verified.payload.schemaVersion !== "chaos.aimock-freshness-lease/v1") throw new Error(`parity ${label} validation accepts only aimock-freshness-lease/v1`);
  const lease = verified.payload;
  const freshness = fact.freshness;
  const scalarBindings: Array<[unknown, unknown, string]> = [
    [lease.campaignId, fact.campaignId, "campaignId"],
    [lease.headId, freshness.headId, "headId"],
    [lease.headSha256, freshness.headSha256, "headSha256"],
    [lease.admissionHeadSha256, fact.phaseAdmission.admissionHeadSha256, "admissionHeadSha256"],
    [lease.rootGeneration, fact.generations.rootGeneration, "rootGeneration"],
    [lease.revocationEpoch, fact.generations.revocationEpoch, "revocationSequence"],
    [lease.witnessValidityEpoch, fact.witnessSigner.validityEpoch, "witnessValidityEpoch"],
    [lease.receiverBootId, freshness.receiverBootId, "receiverBootId"],
    [lease.leaseId, freshness.leaseId, "leaseId"],
    [lease.maxAgeNs, freshness.maxAgeNs, "maxAgeNs"],
    [verified.rawSha256, freshness.leaseEnvelopeSha256, "exact lease envelope bytes digest"],
    [verified.envelope.payloadSha256, freshness.leasePayloadSha256, "lease payload bytes digest"],
  ];
  for (const [observed, expected, field] of scalarBindings) if (observed !== expected) throw new Error(`freshness lease does not bind exact ${label} ${field}`);
  if (!sameCanonicalValue(lease.receiver, fact.expectedReceiver) || !sameCanonicalValue(lease.persistedHeadPosition, freshness.persistedHeadPosition)) {
    throw new Error(`freshness lease does not bind the exact ${label} receiver enrollment and persisted head position`);
  }
}

/** Plain-keyring parser for TS/Rust parity only; this token is not production death authority. */
export function validateChaosAimockClientDeathForParity(
  deathEnvelopeBytes: Uint8Array,
  freshnessLeaseEnvelopeBytes: Uint8Array,
  trustedKeyring: TrustedEd25519Keyring,
): ValidatedChaosAimockClientDeathForParity {
  const verified = requireAimockEnvelope(deathEnvelopeBytes, trustedKeyring, "aimock-client-death");
  if (verified.payload.schemaVersion !== "chaos.aimock-client-death/v1") throw new Error("parity chaos-aimock client-death validation accepts only aimock-client-death/v1");
  const payload = verified.payload;
  const freshness = requireAimockEnvelope(freshnessLeaseEnvelopeBytes, trustedKeyring, "aimock-freshness-lease");
  assertFreshnessLeaseBindsHostWitnessFact(freshness, payload, "client-death");
  assertExpectedHostWitnessEnrollmentForParity(payload.witnessSigner, verified, trustedKeyring);
  assertExpectedReceiverEnrollmentForParity(payload, trustedKeyring);
  const deathProofBytes = decodeCanonicalBase64(payload.deathProofBase64, "clientDeath.deathProofBase64", 4 * Math.ceil(MAX_CHAOS_AIMOCK_DEATH_PROOF_BYTES / 3));
  const token = Object.freeze({ [VALIDATED_CHAOS_AIMOCK_CLIENT_DEATH_FOR_PARITY]: true as const });
  validatedChaosAimockClientDeathsForParity.set(token, {
    envelope: structuredClone(verified.envelope),
    payload: structuredClone(payload),
    envelopeBytes: Uint8Array.from(verified.rawBytes),
    payloadBytes: Uint8Array.from(verified.payloadBytes),
    deathProofBytes: Uint8Array.from(deathProofBytes),
    freshnessLeaseEnvelopeBytes: Uint8Array.from(freshnessLeaseEnvelopeBytes),
    envelopeSha256: verified.rawSha256,
    payloadSha256: verified.envelope.payloadSha256,
    signingPreimageSha256: verified.signingPreimageSha256,
  });
  return token;
}

export function inspectValidatedChaosAimockClientDeathForParity(token: ValidatedChaosAimockClientDeathForParity): ValidatedChaosAimockClientDeathForParityState {
  const state = validatedChaosAimockClientDeathsForParity.get(token);
  if (state === undefined) throw new Error("unrecognized parity-only chaos-aimock client-death validation");
  return {
    ...structuredClone(state),
    envelopeBytes: Uint8Array.from(state.envelopeBytes),
    payloadBytes: Uint8Array.from(state.payloadBytes),
    deathProofBytes: Uint8Array.from(state.deathProofBytes),
    freshnessLeaseEnvelopeBytes: Uint8Array.from(state.freshnessLeaseEnvelopeBytes),
  };
}

export function areExactChaosAimockClientDeathParityBytesEqual(left: ValidatedChaosAimockClientDeathForParity, right: ValidatedChaosAimockClientDeathForParity): boolean {
  const leftState = validatedChaosAimockClientDeathsForParity.get(left);
  const rightState = validatedChaosAimockClientDeathsForParity.get(right);
  if (leftState === undefined || rightState === undefined) throw new Error("unrecognized parity-only chaos-aimock client-death validation");
  return Buffer.from(leftState.envelopeBytes).equals(rightState.envelopeBytes)
    && Buffer.from(leftState.deathProofBytes).equals(rightState.deathProofBytes)
    && Buffer.from(leftState.freshnessLeaseEnvelopeBytes).equals(rightState.freshnessLeaseEnvelopeBytes);
}

/** Plain-keyring parser for TS/Rust parity only; this token is not production replacement authority. */
export function validateChaosAimockClientReplacementForParity(
  replacementEnvelopeBytes: Uint8Array,
  oldClientDeathEnvelopeBytes: Uint8Array,
  oldClientDeathFreshnessLeaseEnvelopeBytes: Uint8Array,
  freshnessLeaseEnvelopeBytes: Uint8Array,
  trustedKeyring: TrustedEd25519Keyring,
): ValidatedChaosAimockClientReplacementForParity {
  const oldDeathToken = validateChaosAimockClientDeathForParity(oldClientDeathEnvelopeBytes, oldClientDeathFreshnessLeaseEnvelopeBytes, trustedKeyring);
  const oldDeath = validatedChaosAimockClientDeathsForParity.get(oldDeathToken)!;
  const verified = requireAimockEnvelope(replacementEnvelopeBytes, trustedKeyring, "aimock-client-replacement");
  if (verified.payload.schemaVersion !== "chaos.aimock-client-replacement/v1") throw new Error("parity chaos-aimock client-replacement validation accepts only aimock-client-replacement/v1");
  const payload = verified.payload;
  const freshness = requireAimockEnvelope(freshnessLeaseEnvelopeBytes, trustedKeyring, "aimock-freshness-lease");
  assertFreshnessLeaseBindsHostWitnessFact(freshness, payload, "client-replacement");
  assertExpectedHostWitnessEnrollmentForParity(payload.witnessSigner, verified, trustedKeyring);
  assertExpectedReceiverEnrollmentForParity(payload, trustedKeyring);
  const oldDeathPrior = oldDeath.payload.expectedPriorJournal;
  const oldDeathCommitted = payload.oldDeathCommittedJournal;
  if (oldDeath.payload.attemptOrdinal !== 1 || !["Held", "ReleaseAuthorized"].includes(oldDeathPrior.episodeState)) {
    throw new Error("client replacement requires an exact enrolled attempt-1 Held or ReleaseAuthorized client-death fact");
  }
  assertSameStateClosureAppend(oldDeathPrior, oldDeathCommitted, "old client death closure");
  if (oldDeathPrior.episodeState === "Held") {
    assertDistinctContiguousAppend(oldDeathCommitted, payload.expectedPriorJournal, "post-death ReleaseAuthorized append");
    if (oldDeathCommitted.episodeState !== "Held" || payload.expectedPriorJournal.episodeState !== "ReleaseAuthorized") {
      throw new Error("death-before-release chronology must close Held and immediately append ReleaseAuthorized");
    }
  } else if (!sameCanonicalValue(payload.expectedPriorJournal, oldDeathCommitted)) {
    throw new Error("death-after-release chronology must use the exact committed ReleaseAuthorized death closure as the current cut");
  }
  const scalarBindings: Array<[unknown, unknown, string]> = [
    [oldDeath.payload.campaignId, payload.campaignId, "campaignId"],
    [oldDeath.payload.scenarioId, payload.scenarioId, "scenarioId"],
    [oldDeath.payload.universe, payload.universe, "universe"],
    [oldDeath.payload.actionId, payload.actionId, "actionId"],
    [oldDeath.payload.episode, payload.episode, "episode"],
    [oldDeath.payload.providerRequestIdentitySha256, payload.providerRequestIdentitySha256, "providerRequestIdentitySha256"],
    [oldDeath.payload.attemptOrdinal, payload.oldAttemptOrdinal, "oldAttemptOrdinal"],
    [oldDeath.payload.attemptIdentity, payload.oldAttemptIdentity, "oldAttemptIdentity"],
    [oldDeath.payload.handlerIdentity, payload.oldHandlerIdentity, "oldHandlerIdentity"],
    [oldDeath.envelopeSha256, payload.oldClientDeathEnvelopeSha256, "oldClientDeathEnvelopeSha256"],
    [oldDeath.payload.deathProofSha256, payload.oldClientDeathProofSha256, "oldClientDeathProofSha256"],
    [oldDeath.payload.boundClient.clientBindingId, payload.clientBindingId, "clientBindingId"],
  ];
  for (const [observed, expected, field] of scalarBindings) if (observed !== expected) throw new Error(`client replacement does not bind exact ${field}`);
  const objectBindings: Array<[unknown, unknown, string]> = [
    [oldDeath.payload.phaseAdmission, payload.phaseAdmission, "phaseAdmission"],
    [oldDeath.payload.generations, payload.generations, "generations"],
    [oldDeath.payload.executorFence, payload.executorFence, "executorFence"],
    [oldDeath.payload.expectedReceiver, payload.expectedReceiver, "expectedReceiver"],
    [oldDeath.payload.boundClient, payload.oldBoundClient, "oldBoundClient"],
  ];
  for (const [observed, expected, field] of objectBindings) if (!sameCanonicalValue(observed, expected)) throw new Error(`client replacement does not bind exact ${field}`);
  const token = Object.freeze({ [VALIDATED_CHAOS_AIMOCK_CLIENT_REPLACEMENT_FOR_PARITY]: true as const });
  validatedChaosAimockClientReplacementsForParity.set(token, {
    envelope: structuredClone(verified.envelope),
    payload: structuredClone(payload),
    envelopeBytes: Uint8Array.from(verified.rawBytes),
    payloadBytes: Uint8Array.from(verified.payloadBytes),
    oldClientDeathEnvelopeBytes: Uint8Array.from(oldClientDeathEnvelopeBytes),
    oldClientDeathFreshnessLeaseEnvelopeBytes: Uint8Array.from(oldClientDeathFreshnessLeaseEnvelopeBytes),
    freshnessLeaseEnvelopeBytes: Uint8Array.from(freshnessLeaseEnvelopeBytes),
    envelopeSha256: verified.rawSha256,
    payloadSha256: verified.envelope.payloadSha256,
    signingPreimageSha256: verified.signingPreimageSha256,
  });
  return token;
}

export function inspectValidatedChaosAimockClientReplacementForParity(token: ValidatedChaosAimockClientReplacementForParity): ValidatedChaosAimockClientReplacementForParityState {
  const state = validatedChaosAimockClientReplacementsForParity.get(token);
  if (state === undefined) throw new Error("unrecognized parity-only chaos-aimock client-replacement validation");
  return {
    ...structuredClone(state),
    envelopeBytes: Uint8Array.from(state.envelopeBytes),
    payloadBytes: Uint8Array.from(state.payloadBytes),
    oldClientDeathEnvelopeBytes: Uint8Array.from(state.oldClientDeathEnvelopeBytes),
    oldClientDeathFreshnessLeaseEnvelopeBytes: Uint8Array.from(state.oldClientDeathFreshnessLeaseEnvelopeBytes),
    freshnessLeaseEnvelopeBytes: Uint8Array.from(state.freshnessLeaseEnvelopeBytes),
  };
}

export function areExactChaosAimockClientReplacementParityBytesEqual(left: ValidatedChaosAimockClientReplacementForParity, right: ValidatedChaosAimockClientReplacementForParity): boolean {
  const leftState = validatedChaosAimockClientReplacementsForParity.get(left);
  const rightState = validatedChaosAimockClientReplacementsForParity.get(right);
  if (leftState === undefined || rightState === undefined) throw new Error("unrecognized parity-only chaos-aimock client-replacement validation");
  return Buffer.from(leftState.envelopeBytes).equals(rightState.envelopeBytes)
    && Buffer.from(leftState.oldClientDeathEnvelopeBytes).equals(rightState.oldClientDeathEnvelopeBytes)
    && Buffer.from(leftState.oldClientDeathFreshnessLeaseEnvelopeBytes).equals(rightState.oldClientDeathFreshnessLeaseEnvelopeBytes)
    && Buffer.from(leftState.freshnessLeaseEnvelopeBytes).equals(rightState.freshnessLeaseEnvelopeBytes);
}

export function validateChaosAimockActionForParity(
  envelopeBytes: Uint8Array,
  controlRequestBytes: Uint8Array,
  witnessEnvelopeBytes: Uint8Array,
  freshnessLeaseEnvelopeBytes: Uint8Array,
  trustedKeyring: TrustedEd25519Keyring,
): ValidatedChaosAimockActionForParity {
  const verified = requireAimockEnvelope(envelopeBytes, trustedKeyring, "action-identity");
  if (verified.payload.schemaVersion !== "chaos.action-identity/v2") throw new Error("parity chaos-aimock action validation accepts only action-identity/v2");
  const payload = verified.payload;
  const freshness = requireAimockEnvelope(freshnessLeaseEnvelopeBytes, trustedKeyring, "aimock-freshness-lease");
  const witness = requireAimockEnvelope(witnessEnvelopeBytes, trustedKeyring, "aimock-witness");
  assertFreshnessLeaseBindsAction(freshness, payload);
  assertWitnessBindsAction(witness, payload);
  assertExpectedHostWitnessEnrollmentForParity(payload.witness, witness, trustedKeyring);
  if (witness.payload.schemaVersion !== "chaos.aimock-witness/v2") throw new Error("parity action validation accepts only aimock-witness/v2");
  assertControlRequestMatchesAction(controlRequestBytes, payload, witness.payload);
  assertExpectedReceiverEnrollmentForParity(payload, trustedKeyring);
  const controlRequestSha256 = createHash("sha256").update(controlRequestBytes).digest("hex");
  if (controlRequestSha256 !== payload.controlRequestSha256) throw new Error("canonical control request digest does not match the signed action identity");
  const token = Object.freeze({ [VALIDATED_CHAOS_AIMOCK_ACTION_FOR_PARITY]: true as const });
  validatedChaosAimockActionsForParity.set(token, {
    envelope: structuredClone(verified.envelope),
    payload: structuredClone(payload),
    envelopeBytes: Uint8Array.from(verified.rawBytes),
    payloadBytes: Uint8Array.from(verified.payloadBytes),
    controlRequestBytes: Uint8Array.from(controlRequestBytes),
    witnessEnvelopeBytes: Uint8Array.from(witnessEnvelopeBytes),
    freshnessLeaseEnvelopeBytes: Uint8Array.from(freshnessLeaseEnvelopeBytes),
    envelopeSha256: verified.rawSha256,
    payloadSha256: verified.envelope.payloadSha256,
    signingPreimageSha256: verified.signingPreimageSha256,
  });
  return token;
}

export function inspectValidatedChaosAimockActionForParity(token: ValidatedChaosAimockActionForParity): ValidatedChaosAimockActionForParityState {
  const state = requireAimockActionParityState(token);
  return {
    ...structuredClone(state),
    envelopeBytes: Uint8Array.from(state.envelopeBytes),
    payloadBytes: Uint8Array.from(state.payloadBytes),
    controlRequestBytes: Uint8Array.from(state.controlRequestBytes),
    witnessEnvelopeBytes: Uint8Array.from(state.witnessEnvelopeBytes),
    freshnessLeaseEnvelopeBytes: Uint8Array.from(state.freshnessLeaseEnvelopeBytes),
  };
}

export function areExactChaosAimockActionParityBytesEqual(left: ValidatedChaosAimockActionForParity, right: ValidatedChaosAimockActionForParity): boolean {
  const leftState = requireAimockActionParityState(left);
  const rightState = requireAimockActionParityState(right);
  return Buffer.from(leftState.envelopeBytes).equals(rightState.envelopeBytes)
    && Buffer.from(leftState.controlRequestBytes).equals(rightState.controlRequestBytes)
    && Buffer.from(leftState.witnessEnvelopeBytes).equals(rightState.witnessEnvelopeBytes)
    && Buffer.from(leftState.freshnessLeaseEnvelopeBytes).equals(rightState.freshnessLeaseEnvelopeBytes);
}

function assertAttestationBindsAction(attestation: ReceiverAttestationPayloadV2, action: ValidatedChaosAimockActionForParityState): void {
  const scalarBindings: Array<[unknown, unknown, string]> = [
    [attestation.campaignId, action.payload.campaignId, "campaignId"],
    [attestation.scenarioId, action.payload.scenarioId, "scenarioId"],
    [attestation.universe, action.payload.universe, "universe"],
    [attestation.actionId, action.payload.actionId, "actionId"],
    [attestation.actionIdentitySha256, action.payloadSha256, "action identity bytes digest"],
    [attestation.actionEnvelopeSha256, action.envelopeSha256, "action envelope bytes digest"],
    [attestation.controlRequestSha256, action.payload.controlRequestSha256, "control request digest"],
    [attestation.providerRequestIdentitySha256, action.payload.providerRequestIdentitySha256, "provider request identity digest"],
    [attestation.witnessEnvelopeSha256, action.payload.witness.envelopeSha256, "witness envelope bytes digest"],
    [attestation.nonce, action.payload.nonce, "nonce"],
    [attestation.commandOrdinal, action.payload.commandOrdinal, "commandOrdinal"],
    [attestation.operation, action.payload.operation, "operation"],
    [attestation.episode, action.payload.episode, "episode"],
  ];
  for (const [observed, expected, field] of scalarBindings) if (observed !== expected) throw new Error(`receiver attestation does not bind exact action ${field}`);
  const objectBindings: Array<[unknown, unknown, string]> = [
    [attestation.phaseAdmission, action.payload.phaseAdmission, "phase admission and current head"],
    [attestation.generations, action.payload.generations, "generation and revocation tuple"],
    [attestation.executorFence, action.payload.executorFence, "effect-executor term and fence"],
    [attestation.receiver, action.payload.expectedReceiver, "receiver enrollment"],
    [attestation.priorJournal, action.payload.expectedPriorJournal, "prior journal position and state"],
    [attestation.freshness, action.payload.freshness, "direct-runner freshness lease and persisted head"],
  ];
  for (const [observed, expected, field] of objectBindings) if (!sameCanonicalValue(observed, expected)) throw new Error(`receiver attestation does not bind exact action ${field}`);
}

function assertPersistedResult(attestation: ReceiverAttestationPayloadV2, persistedResultBytes: Uint8Array): void {
  const result = parseCanonicalRecord(persistedResultBytes, "persisted chaos-aimock result", AIMOCK_RESULT_FIELDS);
  if (result.schemaVersion !== "chaos.aimock-command-result/v1") throw new Error("persisted result has the wrong schemaVersion");
  if (createHash("sha256").update(persistedResultBytes).digest("hex") !== attestation.persistedResultSha256) throw new Error("persisted result digest does not match receiver attestation");
  const bindings: Array<[unknown, unknown, string]> = [
    [result.actionId, attestation.actionId, "actionId"],
    [result.operation, attestation.operation, "operation"],
    [result.episode, attestation.episode, "episode"],
    [result.resultingState, attestation.resultingState, "resultingState"],
    [result.terminalCause, attestation.terminalCause, "terminalCause"],
  ];
  for (const [observed, expected, field] of bindings) if (observed !== expected) throw new Error(`persisted result does not bind exact ${field}`);
}

function assertCommandBundle(
  action: ValidatedChaosAimockActionForParityState,
  attestation: ReceiverAttestationPayloadV2,
  commandBundleBytes: Uint8Array,
  persistedResultBytes: Uint8Array,
): string {
  if (commandBundleBytes.byteLength > MAX_CHAOS_AIMOCK_COMMAND_BUNDLE_BYTES) throw new Error("chaos-aimock command bundle exceeds its reviewed 10 MiB limit");
  const parsed = parseCanonicalEmbeddedJson(commandBundleBytes, "chaos-aimock command bundle");
  validateVersionedDocument(parsed, "chaos.aimock-command-bundle/v2");
  const bundle = parsed as ChaosAimockCommandBundleV2;
  const exactBytes: Array<[string, string, Uint8Array, string, number]> = [
    [bundle.actionEnvelopeBase64, bundle.actionEnvelopeSha256, action.envelopeBytes, "action envelope", MAX_SIGNED_ENVELOPE_BYTES],
    [bundle.controlRequestBase64, bundle.controlRequestSha256, action.controlRequestBytes, "control request", MAX_SIGNED_PAYLOAD_BYTES],
    [bundle.witnessEnvelopeBase64, bundle.witnessEnvelopeSha256, action.witnessEnvelopeBytes, "witness envelope", MAX_SIGNED_ENVELOPE_BYTES],
    [bundle.freshnessLeaseEnvelopeBase64, bundle.freshnessLeaseEnvelopeSha256, action.freshnessLeaseEnvelopeBytes, "freshness lease envelope", MAX_SIGNED_ENVELOPE_BYTES],
    [bundle.receiverResultBase64, bundle.receiverResultSha256, persistedResultBytes, "receiver result", MAX_SIGNED_PAYLOAD_BYTES],
  ];
  for (const [encoded, expectedDigest, expectedBytes, label, maximumBytes] of exactBytes) {
    const decoded = decodeCanonicalBase64(encoded, `command bundle ${label}`, 4 * Math.ceil(maximumBytes / 3));
    if (!decoded.equals(expectedBytes) || createHash("sha256").update(decoded).digest("hex") !== expectedDigest) throw new Error(`command bundle does not bind exact ${label} bytes and digest`);
  }
  const bindings: Array<[unknown, unknown, string]> = [
    [bundle.actionEnvelopeSha256, action.envelopeSha256, "actionEnvelopeSha256"],
    [bundle.controlRequestSha256, action.payload.controlRequestSha256, "controlRequestSha256"],
    [bundle.witnessEnvelopeSha256, action.payload.witness.envelopeSha256, "witnessEnvelopeSha256"],
    [bundle.freshnessLeaseEnvelopeSha256, action.payload.freshness.leaseEnvelopeSha256, "freshnessLeaseEnvelopeSha256"],
    [bundle.receiverResultSha256, attestation.persistedResultSha256, "receiverResultSha256"],
    [bundle.receiverDisposition, attestation.disposition, "receiverDisposition"],
    [bundle.resultingState, attestation.resultingState, "resultingState"],
    [bundle.terminalCause, attestation.terminalCause, "terminalCause"],
    [bundle.nonce, action.payload.nonce, "nonce"],
    [bundle.commandOrdinal, action.payload.commandOrdinal, "commandOrdinal"],
    [bundle.operation, action.payload.operation, "operation"],
    [bundle.episode, action.payload.episode, "episode"],
  ];
  for (const [observed, expected, field] of bindings) if (observed !== expected) throw new Error(`command bundle does not bind exact ${field}`);
  return createHash("sha256").update(commandBundleBytes).digest("hex");
}

function assertCommittedCommandRecord(attestation: ReceiverAttestationPayloadV2, commandRecordBytes: Uint8Array, commandBundleSha256: string): void {
  const recordValue = parseCanonicalRecord(commandRecordBytes, "committed chaos-aimock command record", AIMOCK_COMMAND_RECORD_FIELDS);
  validateVersionedDocument(recordValue, "chaos.aimock-command-record/v2");
  const record = recordValue as unknown as ChaosAimockCommandRecordV2;
  if (record.schemaVersion !== "chaos.aimock-command-record/v2") throw new Error("committed command record has the wrong schemaVersion");
  if (createHash("sha256").update(commandRecordBytes).digest("hex") !== attestation.commandRecordSha256) throw new Error("committed command record digest does not match receiver attestation");
  const scalarBindings: Array<[unknown, unknown, string]> = [
    [record.commandBundleSha256, commandBundleSha256, "commandBundleSha256"],
    [record.actionIdentitySha256, attestation.actionIdentitySha256, "actionIdentitySha256"],
    [record.actionEnvelopeSha256, attestation.actionEnvelopeSha256, "actionEnvelopeSha256"],
    [record.controlRequestSha256, attestation.controlRequestSha256, "controlRequestSha256"],
    [record.providerRequestIdentitySha256, attestation.providerRequestIdentitySha256, "providerRequestIdentitySha256"],
    [record.witnessEnvelopeSha256, attestation.witnessEnvelopeSha256, "witnessEnvelopeSha256"],
    [record.freshnessLeaseEnvelopeSha256, attestation.freshness.leaseEnvelopeSha256, "freshnessLeaseEnvelopeSha256"],
    [record.nonce, attestation.nonce, "nonce"],
    [record.commandOrdinal, attestation.commandOrdinal, "commandOrdinal"],
    [record.operation, attestation.operation, "operation"],
    [record.episode, attestation.episode, "episode"],
    [record.disposition, attestation.disposition, "disposition"],
    [record.resultingState, attestation.resultingState, "resultingState"],
    [record.terminalCause, attestation.terminalCause, "terminalCause"],
    [record.persistedResultSha256, attestation.persistedResultSha256, "persistedResultSha256"],
  ];
  for (const [observed, expected, field] of scalarBindings) if (observed !== expected) throw new Error(`committed command record does not bind exact ${field}`);
  // CommandCommitted wraps this record only after the initial CommandApplied episode frame exists. committedJournal identifies that episode frame, not this wrapping record, so neither the record nor its bundle self-hashes.
  if (!sameCanonicalValue(record.priorJournal, attestation.priorJournal) || !sameCanonicalValue(record.committedJournal, attestation.committedJournal)) {
    throw new Error("committed command record does not bind exact prior and committed journal positions");
  }
}

export function validateChaosAimockReceiverAttestationForParity(
  actionToken: ValidatedChaosAimockActionForParity,
  attestationEnvelopeBytes: Uint8Array,
  commandBundleBytes: Uint8Array,
  commandRecordBytes: Uint8Array,
  persistedResultBytes: Uint8Array,
  trustedKeyring: TrustedEd25519Keyring,
): ValidatedChaosAimockReceiverAttestationForParity {
  const action = requireAimockActionParityState(actionToken);
  const verified = requireAimockEnvelope(attestationEnvelopeBytes, trustedKeyring, "receiver-attestation");
  if (verified.payload.schemaVersion !== "chaos.receiver-attestation/v2") throw new Error("parity chaos-aimock receiver validation accepts only receiver-attestation/v2");
  const payload = verified.payload;
  assertAttestationBindsAction(payload, action);
  assertPersistedResult(payload, persistedResultBytes);
  const commandBundleSha256 = assertCommandBundle(action, payload, commandBundleBytes, persistedResultBytes);
  assertCommittedCommandRecord(payload, commandRecordBytes, commandBundleSha256);
  const token = Object.freeze({ [VALIDATED_CHAOS_AIMOCK_ATTESTATION_FOR_PARITY]: true as const });
  validatedChaosAimockAttestationsForParity.set(token, {
    envelope: structuredClone(verified.envelope),
    payload: structuredClone(payload),
    envelopeBytes: Uint8Array.from(verified.rawBytes),
    payloadBytes: Uint8Array.from(verified.payloadBytes),
    commandBundleBytes: Uint8Array.from(commandBundleBytes),
    commandRecordBytes: Uint8Array.from(commandRecordBytes),
    persistedResultBytes: Uint8Array.from(persistedResultBytes),
    envelopeSha256: verified.rawSha256,
    payloadSha256: verified.envelope.payloadSha256,
    signingPreimageSha256: verified.signingPreimageSha256,
  });
  return token;
}

export function inspectValidatedChaosAimockReceiverAttestationForParity(token: ValidatedChaosAimockReceiverAttestationForParity): ValidatedChaosAimockAttestationForParityState {
  const state = validatedChaosAimockAttestationsForParity.get(token);
  if (state === undefined) throw new Error("unrecognized parity-only chaos-aimock receiver attestation validation");
  return {
    ...structuredClone(state),
    envelopeBytes: Uint8Array.from(state.envelopeBytes),
    payloadBytes: Uint8Array.from(state.payloadBytes),
    commandBundleBytes: Uint8Array.from(state.commandBundleBytes),
    commandRecordBytes: Uint8Array.from(state.commandRecordBytes),
    persistedResultBytes: Uint8Array.from(state.persistedResultBytes),
  };
}

export function areExactChaosAimockReceiverAttestationParityBytesEqual(left: ValidatedChaosAimockReceiverAttestationForParity, right: ValidatedChaosAimockReceiverAttestationForParity): boolean {
  const leftState = validatedChaosAimockAttestationsForParity.get(left);
  const rightState = validatedChaosAimockAttestationsForParity.get(right);
  if (leftState === undefined || rightState === undefined) throw new Error("unrecognized parity-only chaos-aimock receiver attestation validation");
  return Buffer.from(leftState.envelopeBytes).equals(rightState.envelopeBytes)
    && Buffer.from(leftState.commandBundleBytes).equals(rightState.commandBundleBytes)
    && Buffer.from(leftState.commandRecordBytes).equals(rightState.commandRecordBytes)
    && Buffer.from(leftState.persistedResultBytes).equals(rightState.persistedResultBytes);
}

function unavailableNativeAimockAuthority(): never {
  throw new Error("production chaos-aimock authority requires the unavailable native opaque authority bridge");
}

export function loadVerifiedChaosAimockCampaignContext(_nativeProof: never): VerifiedChaosAimockCampaignContext {
  return unavailableNativeAimockAuthority();
}

export function loadVerifiedChaosAimockCurrentFreshness(_nativeProof: never): VerifiedChaosAimockCurrentFreshness {
  return unavailableNativeAimockAuthority();
}

export function loadVerifiedChaosAimockEpisodeCut(_nativeProof: never): VerifiedChaosAimockEpisodeCut {
  return unavailableNativeAimockAuthority();
}

export function loadVerifiedChaosAimockCommittedAppend(_nativeProof: never): VerifiedChaosAimockCommittedAppend {
  return unavailableNativeAimockAuthority();
}

export function verifyChaosAimockClientDeathAuthority(
  _context: VerifiedChaosAimockCampaignContext,
  _currentFreshness: VerifiedChaosAimockCurrentFreshness,
  _episodeCut: VerifiedChaosAimockEpisodeCut,
  _deathEnvelopeBytes: Uint8Array,
  _freshnessLeaseEnvelopeBytes: Uint8Array,
): VerifiedChaosAimockClientDeath {
  return unavailableNativeAimockAuthority();
}

export function verifyChaosAimockClientReplacementAuthority(
  _context: VerifiedChaosAimockCampaignContext,
  _currentFreshness: VerifiedChaosAimockCurrentFreshness,
  _episodeCut: VerifiedChaosAimockEpisodeCut,
  _replacementEnvelopeBytes: Uint8Array,
  _oldClientDeathEnvelopeBytes: Uint8Array,
  _oldClientDeathFreshnessLeaseEnvelopeBytes: Uint8Array,
  _freshnessLeaseEnvelopeBytes: Uint8Array,
): VerifiedChaosAimockClientReplacement {
  return unavailableNativeAimockAuthority();
}

export function verifyChaosAimockActionAuthority(
  _context: VerifiedChaosAimockCampaignContext,
  _currentFreshness: VerifiedChaosAimockCurrentFreshness,
  _envelopeBytes: Uint8Array,
  _controlRequestBytes: Uint8Array,
  _witnessEnvelopeBytes: Uint8Array,
  _freshnessLeaseEnvelopeBytes: Uint8Array,
): VerifiedChaosAimockActionAuthority {
  return unavailableNativeAimockAuthority();
}

export function verifyChaosAimockReceiverAttestationAuthority(
  _context: VerifiedChaosAimockCampaignContext,
  _currentFreshness: VerifiedChaosAimockCurrentFreshness,
  _action: VerifiedChaosAimockActionAuthority,
  _committedAppend: VerifiedChaosAimockCommittedAppend,
  _attestationEnvelopeBytes: Uint8Array,
  _commandBundleBytes: Uint8Array,
  _commandRecordBytes: Uint8Array,
  _persistedResultBytes: Uint8Array,
): VerifiedChaosAimockReceiverAttestation {
  return unavailableNativeAimockAuthority();
}

export function validateCapabilityManifest(value: unknown): CapabilityManifest {
  validateVersionedDocument(value, "chaos.capability-manifest/v1");
  const manifest = value as CapabilityManifest;
  assertUniqueIds(manifest.checkers, "checkers");
  assertUniqueIds(manifest.capabilities, "capabilities");
  assertUniqueIds(manifest.scenarios, "scenarios");

  const checkerContractDigest = createHash("sha256").update(canonicalAuthorityJson(manifest.checkers)).digest("hex");
  if (checkerContractDigest !== APPROVED_CHECKER_CONTRACT_SHA256) {
    throw new Error("checker evidence and rejection contracts do not match the approved source-owned definitions");
  }
  const capabilityContractDigest = createHash("sha256").update(canonicalAuthorityJson(manifest.capabilities)).digest("hex");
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
  if (canonicalAuthorityJson(rows) !== canonicalAuthorityJson(APPROVED_SCENARIO_ROWS)) {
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
  if (lifecycle.grantId !== response.grantId || lifecycle.campaignId !== response.campaignId || lifecycle.executorTerm !== response.executorTerm || createHash("sha256").update(canonicalAuthorityJson(lifecycle)).digest("hex") !== response.grantLifecycleSha256) throw new Error("signed grant response does not bind the exact durable grant lifecycle");
  const releaseIndex = GRANT_STATES.indexOf("ReleaseAuthorized"); const responseIndex = GRANT_STATES.indexOf(response.state);
  if (entries.length <= releaseIndex || entries.length <= responseIndex) throw new Error("signed grant response exists before its legal durable lifecycle state");
  if (canonicalAuthorityJson(entries[releaseIndex]!.position) !== canonicalAuthorityJson(response.releaseAuthorizedPosition)) throw new Error("signed grant response does not bind prior ReleaseAuthorized position");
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
  const entries = lifecycle.entries as Array<Record<string, unknown>>; const consumed = lifecycle.singleUseCas as Record<string, unknown>; if (entries.length !== SPAWN_STATES.length || canonicalAuthorityJson(spawn.issuedPosition) !== canonicalAuthorityJson(entries[0]!.position) || consumed.rowKey !== (spawn.singleUseRow as Record<string, unknown>).rowKey || consumed.from !== "Issued" || consumed.to !== "Consumed" || consumed.affectedRows !== 1 || canonicalAuthorityJson(consumed.position) !== canonicalAuthorityJson(entries[2]!.position)) throw new Error("spawn lifecycle does not bind exact four states, issuance, row, and SpawnLeaseConsumed CAS");
  const typedSpawn = spawn as unknown as SpawnLeasePayload; const freshness = typedSpawn.freshnessLease; const root = typedSpawn.executableRootLease;
  if (freshness.policy !== "MustBeFreshAtConsume" || root.policy !== "FinalExecutableRoot") throw new Error("spawn lease freshness policies are not the exact consume-time contracts");
  if (typedSpawn.monotonicClockId !== consumeContext.clockId || typedSpawn.bootId !== consumeContext.bootId || typedSpawn.consumeEpoch !== consumeContext.consumeEpoch || freshness.clockId !== consumeContext.clockId || root.clockId !== consumeContext.clockId || freshness.bootId !== consumeContext.bootId || root.bootId !== consumeContext.bootId || freshness.consumeEpoch !== consumeContext.consumeEpoch || root.consumeEpoch !== consumeContext.consumeEpoch) throw new Error("spawn lease does not bind one native monotonic clock, boot, and consume epoch");
  if (typedSpawn.expiresAtTicks <= consumeContext.consumeTicks || freshness.expiresAtTicks <= consumeContext.consumeTicks || root.expiresAtTicks <= consumeContext.consumeTicks) throw new Error("spawn lease is expired at native monotonic consume position");
  if (canonicalAuthorityJson(consumeContext.consumePosition) !== canonicalAuthorityJson(consumed.position)) throw new Error("spawn consume authority does not bind the exact durable CAS position");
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
  verifiedCredentialUnsealLeases.set(token, { lease: structuredClone(lease), digest: createHash("sha256").update(canonicalAuthorityJson(lease)).digest("hex") });
  return token;
}

export function loadVerifiedCampaignEad(credentialToken: VerifiedCredentialUnsealLease, nativeDecisionProof: never): VerifiedCampaignEad {
  const credential = verifiedCredentialUnsealLeases.get(credentialToken);
  if (credential === undefined) throw new Error("campaign EAD requires opaque verified credential-unseal authority");
  const decision: NativeExecutorEadDecisionAuthority = verifyExecutorEadDecisionAuthority(nativeDecisionProof);
  const lease = credential.lease; const release = requireRecord(lease.releasePosition); const position = requireRecord(decision.durableDecisionPosition); const admissionPosition = requireRecord(decision.executorEpochAdmissionPosition);
  const bindings: Array<[unknown, unknown, string]> = [
    [decision.credentialLeaseSha256, credential.digest, "credential lease digest"], [decision.campaignId, lease.campaignId, "campaignId"], [decision.admissionHeadSha256, lease.admissionHeadSha256, "admission head"], [decision.credentiallessAttestationSha256, lease.credentiallessAttestationSha256, "credentialless attestation digest"], [decision.executorEpochAdmissionSha256, lease.executorEpochAdmissionSha256, "executor epoch admission digest"], [canonicalAuthorityJson(admissionPosition), canonicalAuthorityJson(lease.executorEpochAdmissionPosition), "executor epoch admission position"], [decision.eadEvidenceSha256, lease.eadEvidenceSha256, "EAD evidence"], [decision.executorPodUid, lease.executorPodUid, "executor Pod UID"],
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
