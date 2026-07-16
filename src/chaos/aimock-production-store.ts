import { createHash } from "node:crypto";
import {
  closeSync,
  constants,
  existsSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import type { BigIntStats } from "node:fs";
import { dirname, join, parse, relative, resolve, sep } from "node:path";

import {
  AIMOCK_TERMINAL_STATES,
  inspectAimockReduction,
  reduceAimock,
  validateAimockSnapshot,
  type AimockDraft,
  type AimockFact,
  type AimockPendingPosition,
  type AimockPosition,
  type AimockReduction,
  type AimockSnapshot,
  type AimockState,
} from "./aimock-reducer.js";
import {
  DurableJournal,
  assertFsyncConfirmedDurableAppendResult,
  canonicalJson,
  sha256,
  type DurableJournalAppendResult,
  type DurableJournalEntry,
  type DurableJournalPosition,
  type JournalFileIdentity,
  type JournalRecord,
} from "./durable.js";
import {
  CHAOS_AIMOCK_EPISODE_JOURNAL_ID,
  MAX_CHAOS_AIMOCK_COMMAND_BUNDLE_BYTES,
  canonicalAuthorityJson,
  validateActionIdentityPayloadV2,
  validateReceiverAttestationPayloadV2,
  validateVersionedDocument,
  type ActionIdentityPayloadV2,
  type ChaosAimockCommandBundleV2,
  type ChaosAimockCommandRecordV2,
  type ChaosAimockDurablePosition,
  type ChaosAimockEpisodeState,
  type ChaosAimockJournalPosition,
  type ChaosAimockOperation,
  type ChaosAimockTerminalCause,
  type ReceiverAttestationPayloadV2,
  type SignedControlEnvelope,
  type VerifiedChaosAimockActionAuthority,
} from "./schema.js";

export const CHAOS_AIMOCK_PRODUCTION_ROOT = "/var/lib/cortexkit/chaos-aimock" as const;
export const CHAOS_AIMOCK_RECEIVER_LOCK_PATH = "/var/lib/cortexkit/chaos-aimock/receiver.lock" as const;
export const CHAOS_AIMOCK_EPISODE_PATH = "/var/lib/cortexkit/chaos-aimock/aimock-episodes.v2.jsonl" as const;
export const CHAOS_AIMOCK_COMMAND_PATH = "/var/lib/cortexkit/chaos-aimock/aimock-commands.v2.jsonl" as const;
export const CHAOS_AIMOCK_AUDIT_PATH = "/var/lib/cortexkit/chaos-aimock/aimock-audit.v2.jsonl" as const;
export const CHAOS_AIMOCK_COMMAND_BUNDLE_ROOT = "/var/lib/cortexkit/chaos-aimock/command-bundles/sha256" as const;

export const CHAOS_AIMOCK_PRODUCTION_PATHS = Object.freeze({
  root: CHAOS_AIMOCK_PRODUCTION_ROOT,
  receiverLock: CHAOS_AIMOCK_RECEIVER_LOCK_PATH,
  episodeJournal: CHAOS_AIMOCK_EPISODE_PATH,
  commandJournal: CHAOS_AIMOCK_COMMAND_PATH,
  auditJournal: CHAOS_AIMOCK_AUDIT_PATH,
  commandBundleRoot: CHAOS_AIMOCK_COMMAND_BUNDLE_ROOT,
});

const COMMAND_STREAM_ID = "aimock-commands.v2.jsonl";
const AUDIT_STREAM_ID = "aimock-audit.v2.jsonl";
const ZERO_SHA256 = "0".repeat(64);
const SHA256_PATTERN = /^[a-f0-9]{64}$/;
const CANONICAL_BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const U64_DECIMAL = /^(0|[1-9][0-9]*)$/;
const MAX_U64 = (1n << 64n) - 1n;
const DIRECTORY_MODE = 0o700;
const FILE_MODE = 0o600;
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
const MAX_REDUCER_RECORD_BYTES = 1024 * 1024;
const MAX_AUDIT_REASON_BYTES = 512;
const JOURNAL_BASE_FIELDS = ["seq", "at", "kind"] as const;
const TERMINAL_STATES = new Set<string>(AIMOCK_TERMINAL_STATES);
const OPERATIONS = new Set<string>(["ArmLatch", "ReleaseLatch", "AbortLatch"]);
const EPISODE_STATES = new Set<string>([
  "NoEpisode",
  "Armed",
  "Held",
  "ReleaseAuthorized",
  "AbortAuthorized",
  "DeliveryStarted",
  "Delivered",
  "Aborted",
  "Abandoned",
  "DeliveryAmbiguous",
]);

export class ProductionAimockCorruptionError extends Error {
  constructor(reason: string, options?: ErrorOptions) {
    super(`production chaos-aimock corruption: ${reason}`, options);
    this.name = "ProductionAimockCorruptionError";
  }
}

export interface AimockJournalImage {
  readonly journalId: string;
  readonly fileIdentity: JournalFileIdentity;
  readonly entries: readonly DurableJournalEntry[];
}

export interface AimockRecoveryInput {
  readonly episodeJournal: AimockJournalImage;
  readonly commandJournal: AimockJournalImage;
  readonly auditJournal: AimockJournalImage;
  /** Exact immutable bundle bytes keyed by lowercase SHA-256. Unreferenced bundle-only T0 artifacts are allowed. */
  readonly commandBundles: Readonly<Record<string, Uint8Array>>;
}

export interface AimockAcceptedReplayEntry {
  readonly actionId: string;
  readonly episode: number;
  readonly operation: ChaosAimockOperation;
  readonly nonce: string;
  readonly commandOrdinal: number;
  readonly authenticatedRequestSha256: string;
  readonly commandBundleSha256: string;
  readonly commandAppliedPosition: ChaosAimockJournalPosition;
  readonly commandCommittedPosition: ChaosAimockDurablePosition | null;
  readonly attestationStoredPosition: ChaosAimockDurablePosition | null;
  readonly commandRecordBytes: Uint8Array | null;
  readonly responseBytes: Uint8Array | null;
  readonly snapshot: AimockSnapshot;
}

export interface AimockRejectedReplayEntry {
  readonly nonce: string;
  readonly authenticatedRequestSha256: string;
  readonly responseBytes: Uint8Array;
  readonly auditPosition: ChaosAimockDurablePosition;
  readonly reasonCode: string;
}

export interface AimockReplayIndex {
  readonly health: "healthy" | "quarantined";
  readonly acceptedCommandOrdinal: number;
  readonly nextAcceptedCommandOrdinal: number;
  readonly currentEpisodePosition: ChaosAimockJournalPosition;
  readonly currentSnapshot: AimockSnapshot | null;
  readonly accepted: readonly AimockAcceptedReplayEntry[];
  readonly rejected: readonly AimockRejectedReplayEntry[];
  readonly boundaryPositions: readonly ChaosAimockJournalPosition[];
  readonly quarantineEvidenceSha256: readonly string[];
}

export type AimockRecoveryRepair =
  | {
      readonly kind: "AppendCommandCommitted";
      readonly commandOrdinal: number;
      readonly fields: Readonly<Record<string, unknown>>;
      readonly commandRecordBytes: Uint8Array;
    }
  | {
      readonly kind: "SignAndAppendAttestation";
      readonly commandOrdinal: number;
      readonly commandBundleSha256: string;
      readonly commandAppliedPosition: ChaosAimockJournalPosition;
      readonly commandCommittedPosition: ChaosAimockDurablePosition;
      readonly commandRecordSha256: string;
      readonly attestationPayloadBytes: Uint8Array;
    }
  | {
      readonly kind: "AppendRecoveryFact";
      readonly fields: Readonly<Record<string, unknown>>;
    }
  | {
      readonly kind: "AppendEpisodeBoundary";
      readonly fields: Readonly<Record<string, unknown>>;
    };

export interface AimockRecoveryPlan {
  readonly index: AimockReplayIndex;
  readonly repairs: readonly AimockRecoveryRepair[];
}

export type AimockDuplicateLookup =
  | { readonly disposition: "new" }
  | { readonly disposition: "accepted-duplicate"; readonly responseBytes: Uint8Array }
  | { readonly disposition: "rejected-duplicate"; readonly responseBytes: Uint8Array }
  | { readonly disposition: "conflict"; readonly reservedRequestSha256: string };

export interface AimockAuthenticatedRequestBytes {
  readonly nonce: string;
  readonly actionEnvelopeBytes: Uint8Array;
  readonly controlRequestBytes: Uint8Array;
  readonly witnessEnvelopeBytes: Uint8Array;
  readonly freshnessLeaseEnvelopeBytes: Uint8Array;
}

interface ParsedBundle {
  readonly value: ChaosAimockCommandBundleV2;
  readonly bytes: Uint8Array;
  readonly digest: string;
  readonly action: ActionIdentityPayloadV2;
  readonly actionEnvelope: SignedControlEnvelope;
  readonly authenticatedRequestSha256: string;
}

interface ParsedCommandApplied {
  readonly record: JournalRecord;
  readonly actionId: string;
  readonly episode: number;
  readonly operation: ChaosAimockOperation;
  readonly nonce: string;
  readonly commandOrdinal: number;
  readonly commandBundleSha256: string;
  readonly priorJournal: ChaosAimockJournalPosition;
  readonly resultingState: ChaosAimockEpisodeState;
  readonly terminalCause: ChaosAimockTerminalCause | null;
  readonly fact: AimockFact;
  readonly reducerRecordBytes: Uint8Array;
  readonly draft: AimockDraft;
}

interface ParsedFactApplied {
  readonly record: JournalRecord;
  readonly priorJournal: ChaosAimockJournalPosition;
  readonly resultingState: ChaosAimockEpisodeState;
  readonly fact: AimockFact;
  readonly reducerRecordBytes: Uint8Array;
  readonly draft: AimockDraft;
}

interface ParsedCommandCommitted {
  readonly commandBundleSha256: string;
  readonly commandAppliedPosition: ChaosAimockJournalPosition;
  readonly commandRecordBytes: Uint8Array;
  readonly commandRecordSha256: string;
}

interface ParsedAttestationStored {
  readonly commandBundleSha256: string;
  readonly commandAppliedPosition: ChaosAimockJournalPosition;
  readonly commandCommittedPosition: ChaosAimockDurablePosition;
  readonly commandRecordSha256: string;
  readonly responseBytes: Uint8Array;
  readonly responseSha256: string;
}

interface ParsedBoundary {
  readonly actionId: string;
  readonly episode: number;
  readonly terminalState: ChaosAimockEpisodeState;
  readonly terminalCause: ChaosAimockTerminalCause;
  readonly priorJournal: ChaosAimockJournalPosition;
  readonly closedHandlerAttempts: readonly number[];
  readonly handlerClosureProofSha256: string;
  readonly retainedSummarySha256: string;
}

interface AcceptedWorkingEntry extends AimockAcceptedReplayEntry {
  readonly bundle: ParsedBundle;
  readonly frame: ParsedCommandApplied;
}

function fail(reason: string, cause?: unknown): never {
  throw new ProductionAimockCorruptionError(reason, cause === undefined ? undefined : { cause });
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function exactKeys(value: unknown, label: string, keys: readonly string[]): asserts value is Record<string, unknown> {
  if (!isObject(value)) fail(`${label} is not an object`);
  const expected = [...keys].sort().join(",");
  const observed = Object.keys(value).sort().join(",");
  if (observed !== expected) fail(`${label} fields are not exact; expected ${expected}, got ${observed}`);
}

function stringValue(value: unknown, label: string, maximumBytes = 512): asserts value is string {
  if (typeof value !== "string" || value.length === 0 || Buffer.byteLength(value, "utf8") > maximumBytes) fail(`${label} is invalid`);
}

function shaValue(value: unknown, label: string): asserts value is string {
  if (typeof value !== "string" || !SHA256_PATTERN.test(value)) fail(`${label} is not lowercase SHA-256`);
}

function integerValue(value: unknown, label: string, minimum = 0): asserts value is number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < minimum) fail(`${label} is not a safe integer at least ${minimum}`);
}

function operationValue(value: unknown, label: string): asserts value is ChaosAimockOperation {
  if (typeof value !== "string" || !OPERATIONS.has(value)) fail(`${label} is not a chaos-aimock operation`);
}

function stateValue(value: unknown, label: string): asserts value is ChaosAimockEpisodeState {
  if (typeof value !== "string" || !EPISODE_STATES.has(value)) fail(`${label} is not a chaos-aimock episode state`);
}

function terminalCauseValue(value: unknown, label: string): asserts value is ChaosAimockTerminalCause | null {
  if (value === null) return;
  stringValue(value, label);
  const causes = new Set([
    "ResponseFlushed",
    "SignedAbortBeforeDelivery",
    "UpstreamFailedBeforeDelivery",
    "ClientLostBeforeDelivery",
    "ServiceShutdownBeforeDelivery",
    "CrashRecoveredBeforeDelivery",
    "AuthorityRevokedBeforeDelivery",
    "UpstreamFailedAfterDeliveryStarted",
    "ClientLostAfterDeliveryStarted",
    "ServiceShutdownAfterDeliveryStarted",
    "CrashRecoveredAfterDeliveryStarted",
    "AuthorityRevokedAfterDeliveryStarted",
  ]);
  if (!causes.has(value)) fail(`${label} is not a terminal cause`);
}

function cloneFrozen<T>(value: T): T {
  const copy = structuredClone(value);
  const freeze = (current: unknown): void => {
    if (current === null || typeof current !== "object" || Object.isFrozen(current) || ArrayBuffer.isView(current)) return;
    for (const child of Object.values(current)) freeze(child);
    Object.freeze(current);
  };
  freeze(copy);
  return copy;
}

function sameCanonical(left: unknown, right: unknown): boolean {
  return canonicalAuthorityJson(left) === canonicalAuthorityJson(right);
}

function decodeCanonicalBase64(value: unknown, label: string, maximumBytes: number): Uint8Array {
  if (typeof value !== "string" || value.length === 0 || !CANONICAL_BASE64.test(value)) fail(`${label} is not canonical base64`);
  const bytes = Buffer.from(value, "base64");
  if (bytes.byteLength > maximumBytes || bytes.toString("base64") !== value) fail(`${label} exceeds its limit or is not canonical base64`);
  return Uint8Array.from(bytes);
}

function parseCanonicalJsonBytes(bytes: Uint8Array, label: string, maximumBytes: number): Record<string, unknown> {
  if (bytes.byteLength === 0 || bytes.byteLength > maximumBytes) fail(`${label} has invalid byte length`);
  let text: string;
  let parsed: unknown;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    parsed = JSON.parse(text) as unknown;
  } catch (error) {
    fail(`${label} is not strict UTF-8 JSON`, error);
  }
  if (!isObject(parsed)) fail(`${label} is not a JSON object`);
  if (canonicalAuthorityJson(parsed) !== text) fail(`${label} is not exact canonical JSON`);
  return parsed;
}

function parseEnvelope(bytes: Uint8Array, label: string, payloadType: SignedControlEnvelope["payloadType"]): {
  readonly envelope: SignedControlEnvelope;
  readonly payload: Record<string, unknown>;
  readonly payloadBytes: Uint8Array;
} {
  const value = parseCanonicalJsonBytes(bytes, label, MAX_RESPONSE_BYTES);
  exactKeys(value, label, ["schemaVersion", "protocolVersion", "payloadType", "payloadBase64", "payloadSha256", "keyId", "signatureBase64"]);
  if (value.schemaVersion !== "chaos.signed-control-envelope/v2" || value.protocolVersion !== 2 || value.payloadType !== payloadType) {
    fail(`${label} has the wrong signed-envelope version, protocol, or payload type`);
  }
  stringValue(value.keyId, `${label}.keyId`, 256);
  shaValue(value.payloadSha256, `${label}.payloadSha256`);
  const payloadBytes = decodeCanonicalBase64(value.payloadBase64, `${label}.payloadBase64`, 1024 * 1024);
  if (sha256(payloadBytes) !== value.payloadSha256) fail(`${label} payload digest mismatch`);
  decodeCanonicalBase64(value.signatureBase64, `${label}.signatureBase64`, 128);
  const payload = parseCanonicalJsonBytes(payloadBytes, `${label} payload`, 1024 * 1024);
  return { envelope: value as unknown as SignedControlEnvelope, payload, payloadBytes };
}

function parsePosition(value: unknown, label: string, expectedJournalId?: string): ChaosAimockDurablePosition {
  exactKeys(value, label, ["journalId", "fileIdentity", "sequence", "startOffset", "endOffset", "framedLength", "frameDigest", "headDigest"]);
  stringValue(value.journalId, `${label}.journalId`, 128);
  if (expectedJournalId !== undefined && value.journalId !== expectedJournalId) fail(`${label} has the wrong journalId`);
  exactKeys(value.fileIdentity, `${label}.fileIdentity`, ["device", "inode"]);
  for (const field of ["device", "inode"] as const) {
    const part = value.fileIdentity[field];
    if (typeof part !== "string" || !U64_DECIMAL.test(part) || BigInt(part) > MAX_U64) fail(`${label}.fileIdentity.${field} is not canonical u64`);
  }
  integerValue(value.sequence, `${label}.sequence`);
  integerValue(value.framedLength, `${label}.framedLength`);
  for (const field of ["startOffset", "endOffset"] as const) {
    const part = value[field];
    if (typeof part !== "string" || !U64_DECIMAL.test(part) || BigInt(part) > MAX_U64) fail(`${label}.${field} is not canonical u64`);
  }
  shaValue(value.frameDigest, `${label}.frameDigest`);
  shaValue(value.headDigest, `${label}.headDigest`);
  const start = BigInt(value.startOffset as string);
  const end = BigInt(value.endOffset as string);
  if (end < start || end - start !== BigInt(value.framedLength as number)) fail(`${label} offsets disagree with framedLength`);
  if (value.sequence === 0) {
    if (start !== 0n || end !== 0n || value.framedLength !== 0 || value.frameDigest !== ZERO_SHA256 || value.headDigest !== ZERO_SHA256) fail(`${label} genesis is malformed`);
  } else if (value.framedLength === 0 || value.frameDigest === ZERO_SHA256 || value.headDigest === ZERO_SHA256) {
    fail(`${label} non-genesis position is malformed`);
  }
  return cloneFrozen(value as unknown as ChaosAimockDurablePosition);
}

function parseEpisodePosition(value: unknown, label: string): ChaosAimockJournalPosition {
  if (!isObject(value)) fail(`${label} is not an object`);
  exactKeys(value, label, ["journalId", "fileIdentity", "sequence", "startOffset", "endOffset", "framedLength", "frameDigest", "headDigest", "episodeState"]);
  const { episodeState, ...base } = value;
  stateValue(episodeState, `${label}.episodeState`);
  const position = parsePosition(base, label, CHAOS_AIMOCK_EPISODE_JOURNAL_ID);
  return cloneFrozen({ ...position, episodeState });
}

function positionFromDurable(position: DurableJournalPosition, journalId: string): ChaosAimockDurablePosition {
  return cloneFrozen({
    journalId,
    fileIdentity: structuredClone(position.fileIdentity),
    sequence: position.sequence,
    startOffset: String(position.startOffset),
    endOffset: String(position.endOffset),
    framedLength: position.framedLength,
    frameDigest: position.frameDigest,
    headDigest: position.headDigest,
  });
}

function episodePositionFromEntry(entry: DurableJournalEntry, state: ChaosAimockEpisodeState): ChaosAimockJournalPosition {
  return cloneFrozen({ ...positionFromDurable(entry.position, CHAOS_AIMOCK_EPISODE_JOURNAL_ID), episodeState: state });
}

function genesisPosition(identity: JournalFileIdentity): ChaosAimockJournalPosition {
  return cloneFrozen({
    journalId: CHAOS_AIMOCK_EPISODE_JOURNAL_ID,
    fileIdentity: structuredClone(identity),
    sequence: 0,
    startOffset: "0",
    endOffset: "0",
    framedLength: 0,
    frameDigest: ZERO_SHA256,
    headDigest: ZERO_SHA256,
    episodeState: "NoEpisode",
  });
}

function assertJournalImage(image: AimockJournalImage, expectedId: string): void {
  if (image.journalId !== expectedId) fail(`journal image id must be ${expectedId}`);
  exactKeys(image.fileIdentity, `${expectedId} file identity`, ["device", "inode"]);
  for (const value of [image.fileIdentity.device, image.fileIdentity.inode]) if (!U64_DECIMAL.test(value) || BigInt(value) > MAX_U64) fail(`${expectedId} file identity is invalid`);
  let previousEnd = 0;
  for (const [index, entry] of image.entries.entries()) {
    if (!entry.integrityFramed) fail(`${expectedId} contains a legacy unframed record`);
    if (entry.record.seq !== index + 1 || entry.position.sequence !== index + 1) fail(`${expectedId} sequence has a gap or fork`);
    if (!sameCanonical(entry.position.fileIdentity, image.fileIdentity)) fail(`${expectedId} entry has a substituted file identity`);
    if (entry.position.startOffset !== previousEnd || entry.position.endOffset - entry.position.startOffset !== entry.position.framedLength) fail(`${expectedId} positions are not contiguous`);
    previousEnd = entry.position.endOffset;
  }
}

function parseBundle(bytes: Uint8Array, expectedDigest: string): ParsedBundle {
  if (!SHA256_PATTERN.test(expectedDigest)) fail("command bundle key is not lowercase SHA-256");
  if (bytes.byteLength > MAX_CHAOS_AIMOCK_COMMAND_BUNDLE_BYTES) fail("command bundle exceeds the reviewed 10 MiB cap");
  if (sha256(bytes) !== expectedDigest) fail(`command bundle digest mismatch for ${expectedDigest}`);
  const parsed = parseCanonicalJsonBytes(bytes, `command bundle ${expectedDigest}`, MAX_CHAOS_AIMOCK_COMMAND_BUNDLE_BYTES);
  try {
    validateVersionedDocument(parsed, "chaos.aimock-command-bundle/v2");
  } catch (error) {
    fail(`command bundle ${expectedDigest} fails v2 schema`, error);
  }
  const value = parsed as unknown as ChaosAimockCommandBundleV2;
  const exactBytes: Array<[unknown, unknown, string, number]> = [
    [value.actionEnvelopeBase64, value.actionEnvelopeSha256, "action envelope", MAX_RESPONSE_BYTES],
    [value.controlRequestBase64, value.controlRequestSha256, "control request", 1024 * 1024],
    [value.witnessEnvelopeBase64, value.witnessEnvelopeSha256, "witness envelope", MAX_RESPONSE_BYTES],
    [value.freshnessLeaseEnvelopeBase64, value.freshnessLeaseEnvelopeSha256, "freshness lease envelope", MAX_RESPONSE_BYTES],
    [value.receiverResultBase64, value.receiverResultSha256, "receiver result", 1024 * 1024],
  ];
  const decoded: Uint8Array[] = [];
  for (const [encoded, digest, label, maximum] of exactBytes) {
    shaValue(digest, `command bundle ${label} digest`);
    const part = decodeCanonicalBase64(encoded, `command bundle ${label}`, maximum);
    if (sha256(part) !== digest) fail(`command bundle ${label} digest mismatch`);
    decoded.push(part);
  }
  const actionBytes = decoded[0];
  if (actionBytes === undefined) fail("command bundle action envelope is missing");
  const parsedAction = parseEnvelope(actionBytes, "command bundle action envelope", "action-identity");
  let action: Readonly<ActionIdentityPayloadV2>;
  try {
    action = validateActionIdentityPayloadV2(parsedAction.payload);
  } catch (error) {
    fail("command bundle action identity fails v2 semantics", error);
  }
  const bindings: Array<[unknown, unknown, string]> = [
    [value.actionEnvelopeSha256, sha256(actionBytes), "actionEnvelopeSha256"],
    [value.controlRequestSha256, action.controlRequestSha256, "controlRequestSha256"],
    [value.witnessEnvelopeSha256, action.witness.envelopeSha256, "witnessEnvelopeSha256"],
    [value.freshnessLeaseEnvelopeSha256, action.freshness.leaseEnvelopeSha256, "freshnessLeaseEnvelopeSha256"],
    [value.nonce, action.nonce, "nonce"],
    [value.commandOrdinal, action.commandOrdinal, "commandOrdinal"],
    [value.operation, action.operation, "operation"],
    [value.episode, action.episode, "episode"],
  ];
  for (const [observed, expected, label] of bindings) if (observed !== expected) fail(`command bundle does not bind exact ${label}`);
  const requestParts = decoded.slice(0, 4);
  return cloneFrozen({
    value,
    bytes: Uint8Array.from(bytes),
    digest: expectedDigest,
    action,
    actionEnvelope: parsedAction.envelope,
    authenticatedRequestSha256: digestAuthenticatedParts(requestParts),
  });
}

function digestAuthenticatedParts(parts: readonly Uint8Array[]): string {
  const hash = createHash("sha256");
  hash.update("chaos-aimock-authenticated-request/v1\0");
  for (const part of parts) {
    const length = Buffer.alloc(8);
    length.writeBigUInt64BE(BigInt(part.byteLength));
    hash.update(length);
    hash.update(part);
  }
  return hash.digest("hex");
}

export function aimockAuthenticatedRequestSha256(request: Omit<AimockAuthenticatedRequestBytes, "nonce">): string {
  return digestAuthenticatedParts([
    request.actionEnvelopeBytes,
    request.controlRequestBytes,
    request.witnessEnvelopeBytes,
    request.freshnessLeaseEnvelopeBytes,
  ]);
}

function parseReducerRecord(encoded: unknown, digest: unknown, label: string): Uint8Array {
  shaValue(digest, `${label} digest`);
  const bytes = decodeCanonicalBase64(encoded, label, MAX_REDUCER_RECORD_BYTES);
  const parsed = parseCanonicalJsonBytes(bytes, label, MAX_REDUCER_RECORD_BYTES);
  if (sha256(bytes) !== digest || canonicalJson(parsed) !== Buffer.from(bytes).toString("utf8")) fail(`${label} bytes or digest are not canonical`);
  return bytes;
}

function parseCommandApplied(record: JournalRecord): ParsedCommandApplied {
  exactKeys(record, "CommandApplied", [
    ...JOURNAL_BASE_FIELDS,
    "schemaVersion",
    "actionId",
    "episode",
    "operation",
    "nonce",
    "commandOrdinal",
    "commandBundleSha256",
    "priorJournal",
    "resultingState",
    "terminalCause",
    "fact",
    "reducerRecordBase64",
    "reducerRecordSha256",
    "draft",
  ]);
  if (record.kind !== "CommandApplied" || record.schemaVersion !== "chaos.aimock-command-applied/v2") fail("CommandApplied has the wrong kind or version");
  stringValue(record.actionId, "CommandApplied.actionId", 256);
  integerValue(record.episode, "CommandApplied.episode", 1);
  operationValue(record.operation, "CommandApplied.operation");
  shaValue(record.nonce, "CommandApplied.nonce");
  integerValue(record.commandOrdinal, "CommandApplied.commandOrdinal", 1);
  shaValue(record.commandBundleSha256, "CommandApplied.commandBundleSha256");
  const priorJournal = parseEpisodePosition(record.priorJournal, "CommandApplied.priorJournal");
  stateValue(record.resultingState, "CommandApplied.resultingState");
  terminalCauseValue(record.terminalCause, "CommandApplied.terminalCause");
  if (!isObject(record.fact)) fail("CommandApplied.fact is not an object");
  if (!isObject(record.draft)) fail("CommandApplied.draft is not an object");
  const reducerRecordBytes = parseReducerRecord(record.reducerRecordBase64, record.reducerRecordSha256, "CommandApplied.reducerRecord");
  return {
    record,
    actionId: record.actionId,
    episode: record.episode,
    operation: record.operation,
    nonce: record.nonce,
    commandOrdinal: record.commandOrdinal,
    commandBundleSha256: record.commandBundleSha256,
    priorJournal,
    resultingState: record.resultingState,
    terminalCause: record.terminalCause,
    fact: cloneFrozen(record.fact as unknown as AimockFact),
    reducerRecordBytes,
    draft: cloneFrozen(record.draft as unknown as AimockDraft),
  };
}

function parseFactApplied(record: JournalRecord): ParsedFactApplied {
  exactKeys(record, "FactApplied", [...JOURNAL_BASE_FIELDS, "schemaVersion", "priorJournal", "resultingState", "fact", "reducerRecordBase64", "reducerRecordSha256", "draft"]);
  if (record.kind !== "FactApplied" || record.schemaVersion !== "chaos.aimock-fact-applied/v2") fail("FactApplied has the wrong kind or version");
  const priorJournal = parseEpisodePosition(record.priorJournal, "FactApplied.priorJournal");
  stateValue(record.resultingState, "FactApplied.resultingState");
  if (!isObject(record.fact) || !isObject(record.draft)) fail("FactApplied fact or draft is not an object");
  return {
    record,
    priorJournal,
    resultingState: record.resultingState,
    fact: cloneFrozen(record.fact as unknown as AimockFact),
    reducerRecordBytes: parseReducerRecord(record.reducerRecordBase64, record.reducerRecordSha256, "FactApplied.reducerRecord"),
    draft: cloneFrozen(record.draft as unknown as AimockDraft),
  };
}

function parseCommandCommitted(record: JournalRecord): ParsedCommandCommitted {
  exactKeys(record, "CommandCommitted", [...JOURNAL_BASE_FIELDS, "schemaVersion", "commandBundleSha256", "commandAppliedPosition", "commandRecordBase64", "commandRecordSha256"]);
  if (record.kind !== "CommandCommitted" || record.schemaVersion !== "chaos.aimock-command-committed/v2") fail("CommandCommitted has the wrong kind or version");
  shaValue(record.commandBundleSha256, "CommandCommitted.commandBundleSha256");
  const commandAppliedPosition = parseEpisodePosition(record.commandAppliedPosition, "CommandCommitted.commandAppliedPosition");
  shaValue(record.commandRecordSha256, "CommandCommitted.commandRecordSha256");
  const commandRecordBytes = decodeCanonicalBase64(record.commandRecordBase64, "CommandCommitted.commandRecordBase64", 1024 * 1024);
  if (sha256(commandRecordBytes) !== record.commandRecordSha256) fail("CommandCommitted command record digest mismatch");
  const parsed = parseCanonicalJsonBytes(commandRecordBytes, "CommandCommitted command record", 1024 * 1024);
  try {
    validateVersionedDocument(parsed, "chaos.aimock-command-record/v2");
  } catch (error) {
    fail("CommandCommitted command record fails v2 schema", error);
  }
  return { commandBundleSha256: record.commandBundleSha256, commandAppliedPosition, commandRecordBytes, commandRecordSha256: record.commandRecordSha256 };
}

function parseAttestationStored(record: JournalRecord): ParsedAttestationStored {
  exactKeys(record, "AttestationStored", [
    ...JOURNAL_BASE_FIELDS,
    "schemaVersion",
    "commandBundleSha256",
    "commandAppliedPosition",
    "commandCommittedPosition",
    "commandRecordSha256",
    "responseBytesBase64",
    "responseSha256",
  ]);
  if (record.kind !== "AttestationStored" || record.schemaVersion !== "chaos.aimock-attestation-stored/v2") fail("AttestationStored has the wrong kind or version");
  shaValue(record.commandBundleSha256, "AttestationStored.commandBundleSha256");
  const commandAppliedPosition = parseEpisodePosition(record.commandAppliedPosition, "AttestationStored.commandAppliedPosition");
  const commandCommittedPosition = parsePosition(record.commandCommittedPosition, "AttestationStored.commandCommittedPosition", COMMAND_STREAM_ID);
  shaValue(record.commandRecordSha256, "AttestationStored.commandRecordSha256");
  shaValue(record.responseSha256, "AttestationStored.responseSha256");
  const responseBytes = decodeCanonicalBase64(record.responseBytesBase64, "AttestationStored.responseBytesBase64", MAX_RESPONSE_BYTES);
  if (sha256(responseBytes) !== record.responseSha256) fail("AttestationStored response digest mismatch");
  return {
    commandBundleSha256: record.commandBundleSha256,
    commandAppliedPosition,
    commandCommittedPosition,
    commandRecordSha256: record.commandRecordSha256,
    responseBytes,
    responseSha256: record.responseSha256,
  };
}

function boundarySummary(boundary: Omit<ParsedBoundary, "retainedSummarySha256">): string {
  return sha256(canonicalAuthorityJson({
    schemaVersion: "chaos.aimock-episode-boundary-summary/v1",
    actionId: boundary.actionId,
    episode: boundary.episode,
    terminalState: boundary.terminalState,
    terminalCause: boundary.terminalCause,
    priorJournal: boundary.priorJournal,
    closedHandlerAttempts: boundary.closedHandlerAttempts,
    handlerClosureProofSha256: boundary.handlerClosureProofSha256,
  }));
}

function parseBoundary(record: JournalRecord): ParsedBoundary {
  exactKeys(record, "EpisodeBoundary", [
    ...JOURNAL_BASE_FIELDS,
    "schemaVersion",
    "actionId",
    "episode",
    "terminalState",
    "terminalCause",
    "priorJournal",
    "closedHandlerAttempts",
    "handlerClosureProofSha256",
    "retainedSummarySha256",
  ]);
  if (record.kind !== "EpisodeBoundary" || record.schemaVersion !== "chaos.aimock-episode-boundary/v2") fail("EpisodeBoundary has the wrong kind or version");
  stringValue(record.actionId, "EpisodeBoundary.actionId", 256);
  integerValue(record.episode, "EpisodeBoundary.episode", 1);
  stateValue(record.terminalState, "EpisodeBoundary.terminalState");
  if (!TERMINAL_STATES.has(record.terminalState)) fail("EpisodeBoundary state is not terminal");
  terminalCauseValue(record.terminalCause, "EpisodeBoundary.terminalCause");
  if (record.terminalCause === null) fail("EpisodeBoundary requires a terminal cause");
  if (!Array.isArray(record.closedHandlerAttempts) || record.closedHandlerAttempts.some((value) => value !== 1 && value !== 2) || new Set(record.closedHandlerAttempts).size !== record.closedHandlerAttempts.length) {
    fail("EpisodeBoundary.closedHandlerAttempts is invalid");
  }
  shaValue(record.handlerClosureProofSha256, "EpisodeBoundary.handlerClosureProofSha256");
  shaValue(record.retainedSummarySha256, "EpisodeBoundary.retainedSummarySha256");
  const parsed: ParsedBoundary = {
    actionId: record.actionId,
    episode: record.episode,
    terminalState: record.terminalState,
    terminalCause: record.terminalCause,
    priorJournal: parseEpisodePosition(record.priorJournal, "EpisodeBoundary.priorJournal"),
    closedHandlerAttempts: [...record.closedHandlerAttempts].sort() as number[],
    handlerClosureProofSha256: record.handlerClosureProofSha256,
    retainedSummarySha256: record.retainedSummarySha256,
  };
  if (boundarySummary({ ...parsed }) !== parsed.retainedSummarySha256) fail("EpisodeBoundary retained cryptographic summary mismatch");
  return cloneFrozen(parsed);
}

function baseSnapshotFromDraft(draft: AimockDraft, prior: ChaosAimockJournalPosition): AimockSnapshot {
  if (!isObject(draft)) fail("initial reducer draft is invalid");
  const snapshot: AimockSnapshot = {
    actionId: draft.actionId,
    episode: draft.episode,
    scenarioId: draft.scenarioId,
    universe: draft.universe,
    deathPolicy: draft.deathPolicy,
    state: "NoEpisode",
    position: {
      ...prior,
      journalId: CHAOS_AIMOCK_EPISODE_JOURNAL_ID,
      recordId: prior.sequence === 0 ? "genesis" : `aimock-boundary:${prior.sequence}:${prior.frameDigest}`,
    },
    arm: null,
    lockedProviderIdentity: null,
    attempts: [],
    commands: { arm: null, release: null, abort: null },
    delivery: { attempt: null, watermark: null },
    terminal: null,
    diagnosticDetail: null,
  };
  validateAimockSnapshot(snapshot);
  return snapshot;
}

function assertPending(pending: AimockPendingPosition, position: AimockPosition, label: string): void {
  if (pending.kind !== "pending-position" || pending.recordId !== position.recordId || pending.episodeState !== position.episodeState || pending.expectedSequence !== position.sequence) {
    fail(`${label} does not identify the exact current episode append`);
  }
}

function materializeDraftAtPosition(draft: AimockDraft, position: AimockPosition): AimockSnapshot {
  if (!("kind" in draft.position)) fail("reducer draft does not carry a pending current position");
  assertPending(draft.position, position, "draft position");
  const attempts = draft.attempts.map((attempt, index) => {
    const closed = attempt.closedAtPosition;
    if (closed !== null && "kind" in closed) {
      assertPending(closed, position, `attempt ${index + 1} closure position`);
      return { ...attempt, closedAtPosition: position };
    }
    return attempt;
  });
  const watermark = draft.delivery.watermark;
  const delivery = watermark !== null && "kind" in watermark
    ? (() => {
        assertPending(watermark.position, position, "delivery watermark position");
        if (watermark.recordId !== position.recordId) fail("delivery watermark record does not match current append");
        return { attempt: watermark.attempt, watermark: { recordId: watermark.recordId, position, attempt: watermark.attempt } };
      })()
    : draft.delivery;
  const snapshot = cloneFrozen({ ...draft, position, attempts, delivery } as AimockSnapshot);
  validateAimockSnapshot(snapshot);
  return snapshot;
}

/**
 * Materialize reducer pending markers only from a real fsync-confirmed append whose exact
 * CommandApplied/FactApplied reducer record matches the issued reduction. This inspection
 * function returns state only; it never creates an executable effect permit.
 */
export function materializeAimockReductionForInspection(
  reduction: AimockReduction,
  append: DurableJournalAppendResult,
): Readonly<AimockSnapshot> {
  assertFsyncConfirmedDurableAppendResult(append);
  const view = inspectAimockReduction(reduction);
  if (view.recordIntent === null || view.recordIntent.recordClass !== "episode") fail("reduction has no episode append to materialize");
  if (append.record.kind !== "CommandApplied" && append.record.kind !== "FactApplied") fail("append is not an episode state frame");
  const encoded = append.record.reducerRecordBase64;
  const digest = append.record.reducerRecordSha256;
  const reducerRecord = parseReducerRecord(encoded, digest, "materialized reducer record");
  if (Buffer.from(reducerRecord).toString("utf8") !== view.recordIntent.canonicalRecord) fail("append reducer record differs from the issued reduction");
  const position = episodePositionFromAppend(append, view.nextDraft.state, view.recordIntent.recordId);
  return materializeDraftAtPosition(view.nextDraft, position as AimockPosition);
}

function episodePositionFromAppend(
  append: DurableJournalAppendResult,
  state: AimockState,
  recordId: string,
): ChaosAimockJournalPosition & { readonly recordId: string } {
  return cloneFrozen({ ...positionFromDurable(append.position, CHAOS_AIMOCK_EPISODE_JOURNAL_ID), episodeState: state, recordId });
}

function replayReduction(
  current: AimockSnapshot | null,
  prior: ChaosAimockJournalPosition,
  fact: AimockFact,
  draft: AimockDraft,
  reducerRecordBytes: Uint8Array,
  entry: DurableJournalEntry,
  resultingState: ChaosAimockEpisodeState,
): AimockSnapshot {
  const base = current ?? baseSnapshotFromDraft(draft, prior);
  let view: ReturnType<typeof inspectAimockReduction>;
  try {
    view = inspectAimockReduction(reduceAimock(base, fact));
  } catch (error) {
    fail("episode frame contains an illegal reducer transition", error);
  }
  if (view.recordIntent === null || view.recordIntent.recordClass !== "episode") fail("episode frame reducer transition is not accepted state");
  if (Buffer.from(reducerRecordBytes).toString("utf8") !== view.recordIntent.canonicalRecord) fail("episode frame reducer record differs from deterministic reduction");
  if (!sameCanonical(draft, view.nextDraft)) fail("episode frame draft differs from deterministic reduction");
  if (view.nextDraft.state !== resultingState) fail("episode frame resulting state differs from deterministic reduction");
  const position = { ...episodePositionFromEntry(entry, resultingState), recordId: view.recordIntent.recordId } as AimockPosition;
  return materializeDraftAtPosition(draft, position);
}

function expectedCommandRecord(accepted: AcceptedWorkingEntry): Uint8Array {
  const action = accepted.bundle.action;
  const bundle = accepted.bundle.value;
  const value: ChaosAimockCommandRecordV2 = {
    schemaVersion: "chaos.aimock-command-record/v2",
    commandBundleSha256: accepted.commandBundleSha256,
    actionIdentitySha256: accepted.bundle.actionEnvelope.payloadSha256,
    actionEnvelopeSha256: bundle.actionEnvelopeSha256,
    controlRequestSha256: bundle.controlRequestSha256,
    providerRequestIdentitySha256: action.providerRequestIdentitySha256,
    witnessEnvelopeSha256: bundle.witnessEnvelopeSha256,
    freshnessLeaseEnvelopeSha256: bundle.freshnessLeaseEnvelopeSha256,
    nonce: accepted.nonce,
    commandOrdinal: accepted.commandOrdinal,
    operation: accepted.operation,
    episode: accepted.episode,
    disposition: "CommittedNew",
    priorJournal: accepted.frame.priorJournal,
    committedJournal: accepted.commandAppliedPosition,
    resultingState: accepted.frame.resultingState,
    terminalCause: accepted.frame.terminalCause,
    persistedResultSha256: bundle.receiverResultSha256,
  };
  return Buffer.from(canonicalAuthorityJson(value));
}

function expectedAttestationPayload(accepted: AcceptedWorkingEntry, commandRecordBytes: Uint8Array): ReceiverAttestationPayloadV2 {
  const action = accepted.bundle.action;
  return {
    schemaVersion: "chaos.receiver-attestation/v2",
    campaignId: action.campaignId,
    scenarioId: action.scenarioId,
    universe: action.universe,
    phaseAdmission: structuredClone(action.phaseAdmission),
    generations: structuredClone(action.generations),
    executorFence: structuredClone(action.executorFence),
    receiver: structuredClone(action.expectedReceiver),
    actionId: action.actionId,
    actionIdentitySha256: accepted.bundle.actionEnvelope.payloadSha256,
    actionEnvelopeSha256: accepted.bundle.value.actionEnvelopeSha256,
    controlRequestSha256: accepted.bundle.value.controlRequestSha256,
    providerRequestIdentitySha256: action.providerRequestIdentitySha256,
    witnessEnvelopeSha256: accepted.bundle.value.witnessEnvelopeSha256,
    nonce: accepted.nonce,
    commandOrdinal: accepted.commandOrdinal,
    operation: accepted.operation,
    episode: accepted.episode,
    disposition: "CommittedNew",
    priorJournal: accepted.frame.priorJournal,
    committedJournal: accepted.commandAppliedPosition,
    resultingState: accepted.frame.resultingState,
    terminalCause: accepted.frame.terminalCause,
    persistedResultSha256: accepted.bundle.value.receiverResultSha256,
    commandRecordSha256: sha256(commandRecordBytes),
    freshness: structuredClone(action.freshness),
  };
}

function recoveryFactFields(snapshot: AimockSnapshot): Readonly<Record<string, unknown>> {
  const suffix = `${snapshot.position.sequence}:${snapshot.position.frameDigest}`;
  const fact: AimockFact = snapshot.state === "AbortAuthorized"
    ? {
        factId: `recovery-authorized-abort:${suffix}`,
        kind: "CompleteAuthorizedAbort",
        commandId: snapshot.commands.abort?.commandId ?? fail("AbortAuthorized recovery lacks its abort command"),
      }
    : {
        factId: `crash-recovery:${suffix}`,
        kind: "CrashRecovered",
        proofRef: `receiver-restart:${suffix}`,
      };
  const view = inspectAimockReduction(reduceAimock(snapshot, fact));
  if (view.recordIntent === null || view.recordIntent.recordClass !== "episode") fail("recovery fact does not produce a terminal episode append");
  if (!TERMINAL_STATES.has(view.nextDraft.state)) fail("recovery fact does not produce a terminal state");
  const reducerRecordBytes = Buffer.from(view.recordIntent.canonicalRecord);
  return cloneFrozen({
    schemaVersion: "chaos.aimock-fact-applied/v2",
    priorJournal: wireEpisodePosition(snapshot.position),
    resultingState: view.nextDraft.state,
    fact,
    reducerRecordBase64: reducerRecordBytes.toString("base64"),
    reducerRecordSha256: sha256(reducerRecordBytes),
    draft: view.nextDraft,
  });
}

function wireEpisodePosition(position: AimockPosition): ChaosAimockJournalPosition {
  return cloneFrozen({
    journalId: CHAOS_AIMOCK_EPISODE_JOURNAL_ID,
    fileIdentity: structuredClone(position.fileIdentity),
    sequence: position.sequence,
    startOffset: position.startOffset,
    endOffset: position.endOffset,
    framedLength: position.framedLength,
    frameDigest: position.frameDigest,
    headDigest: position.headDigest,
    episodeState: position.episodeState,
  });
}

function episodeBoundaryFields(snapshot: AimockSnapshot): Readonly<Record<string, unknown>> {
  if (!TERMINAL_STATES.has(snapshot.state) || snapshot.terminal === null) fail("EpisodeBoundary planning requires terminal state and cause");
  const priorJournal = wireEpisodePosition(snapshot.position);
  const closedHandlerAttempts = snapshot.attempts.map((attempt) => attempt.attempt).sort();
  const handlerClosureProofSha256 = sha256(canonicalAuthorityJson({
    schemaVersion: "chaos.aimock-handler-closure-proof/v1",
    actionId: snapshot.actionId,
    episode: snapshot.episode,
    terminalPosition: priorJournal,
    attempts: snapshot.attempts.map((attempt) => ({
      attempt: attempt.attempt,
      handlerRef: attempt.handlerRef,
      handlerIncarnationRef: attempt.handlerIncarnationRef,
    })),
  }));
  const summary = {
    actionId: snapshot.actionId,
    episode: snapshot.episode,
    terminalState: snapshot.state,
    terminalCause: snapshot.terminal.cause,
    priorJournal,
    closedHandlerAttempts,
    handlerClosureProofSha256,
  };
  return cloneFrozen({
    schemaVersion: "chaos.aimock-episode-boundary/v2",
    ...summary,
    retainedSummarySha256: boundarySummary(summary),
  });
}

function commandCommittedFields(accepted: AcceptedWorkingEntry, commandRecordBytes: Uint8Array): Readonly<Record<string, unknown>> {
  return cloneFrozen({
    schemaVersion: "chaos.aimock-command-committed/v2",
    commandBundleSha256: accepted.commandBundleSha256,
    commandAppliedPosition: accepted.commandAppliedPosition,
    commandRecordBase64: Buffer.from(commandRecordBytes).toString("base64"),
    commandRecordSha256: sha256(commandRecordBytes),
  });
}

export function aimockAttestationStoredFields(
  commandBundleSha256: string,
  commandAppliedPosition: ChaosAimockJournalPosition,
  commandCommittedPosition: ChaosAimockDurablePosition,
  commandRecordSha256: string,
  responseBytes: Uint8Array,
): Readonly<Record<string, unknown>> {
  shaValue(commandBundleSha256, "attestation command bundle digest");
  shaValue(commandRecordSha256, "attestation command record digest");
  if (responseBytes.byteLength === 0 || responseBytes.byteLength > MAX_RESPONSE_BYTES) fail("attestation response size is invalid");
  return cloneFrozen({
    schemaVersion: "chaos.aimock-attestation-stored/v2",
    commandBundleSha256,
    commandAppliedPosition,
    commandCommittedPosition,
    commandRecordSha256,
    responseBytesBase64: Buffer.from(responseBytes).toString("base64"),
    responseSha256: sha256(responseBytes),
  });
}

function parseRejected(record: JournalRecord, entry: DurableJournalEntry): AimockRejectedReplayEntry {
  exactKeys(record, "CommandRejected", [
    ...JOURNAL_BASE_FIELDS,
    "schemaVersion",
    "nonce",
    "authenticatedRequestSha256",
    "responseBytesBase64",
    "responseSha256",
    "reasonCode",
  ]);
  if (record.kind !== "CommandRejected" || record.schemaVersion !== "chaos.aimock-command-rejected/v2") fail("CommandRejected has the wrong kind or version");
  shaValue(record.nonce, "CommandRejected.nonce");
  shaValue(record.authenticatedRequestSha256, "CommandRejected.authenticatedRequestSha256");
  shaValue(record.responseSha256, "CommandRejected.responseSha256");
  stringValue(record.reasonCode, "CommandRejected.reasonCode", MAX_AUDIT_REASON_BYTES);
  const responseBytes = decodeCanonicalBase64(record.responseBytesBase64, "CommandRejected.responseBytesBase64", MAX_RESPONSE_BYTES);
  if (sha256(responseBytes) !== record.responseSha256) fail("CommandRejected response digest mismatch");
  return cloneFrozen({
    nonce: record.nonce,
    authenticatedRequestSha256: record.authenticatedRequestSha256,
    responseBytes,
    auditPosition: positionFromDurable(entry.position, AUDIT_STREAM_ID),
    reasonCode: record.reasonCode,
  });
}

function parseAudit(
  image: AimockJournalImage,
): { rejected: AimockRejectedReplayEntry[]; quarantine: string[] } {
  const rejected: AimockRejectedReplayEntry[] = [];
  const quarantine: string[] = [];
  const rejectedByNonce = new Map<string, AimockRejectedReplayEntry>();
  for (const entry of image.entries) {
    const record = entry.record;
    if (record.kind === "CommandRejected") {
      const parsed = parseRejected(record, entry);
      const prior = rejectedByNonce.get(parsed.nonce);
      if (prior !== undefined && prior.authenticatedRequestSha256 !== parsed.authenticatedRequestSha256) fail(`rejected nonce ${parsed.nonce} has conflicting authenticated bytes`);
      if (prior !== undefined && !Buffer.from(prior.responseBytes).equals(parsed.responseBytes)) fail(`rejected nonce ${parsed.nonce} has conflicting persisted responses`);
      if (prior !== undefined) fail(`rejected nonce ${parsed.nonce} was appended more than once instead of returning the stored rejection`);
      rejectedByNonce.set(parsed.nonce, parsed);
      rejected.push(parsed);
      continue;
    }
    if (record.kind === "CommandConflict") {
      exactKeys(record, "CommandConflict", [...JOURNAL_BASE_FIELDS, "schemaVersion", "nonce", "reservedRequestSha256", "presentedRequestSha256", "reasonCode"]);
      if (record.schemaVersion !== "chaos.aimock-command-conflict/v2") fail("CommandConflict has the wrong version");
      shaValue(record.nonce, "CommandConflict.nonce");
      shaValue(record.reservedRequestSha256, "CommandConflict.reservedRequestSha256");
      shaValue(record.presentedRequestSha256, "CommandConflict.presentedRequestSha256");
      stringValue(record.reasonCode, "CommandConflict.reasonCode", MAX_AUDIT_REASON_BYTES);
      continue;
    }
    if (record.kind === "CorruptionQuarantined") {
      exactKeys(record, "CorruptionQuarantined", [...JOURNAL_BASE_FIELDS, "schemaVersion", "sourceJournal", "sourceSequence", "reasonCode", "evidenceSha256"]);
      if (record.schemaVersion !== "chaos.aimock-corruption-quarantined/v2") fail("CorruptionQuarantined has the wrong version");
      stringValue(record.sourceJournal, "CorruptionQuarantined.sourceJournal", 128);
      if (record.sourceSequence !== null) integerValue(record.sourceSequence, "CorruptionQuarantined.sourceSequence", 1);
      stringValue(record.reasonCode, "CorruptionQuarantined.reasonCode", MAX_AUDIT_REASON_BYTES);
      shaValue(record.evidenceSha256, "CorruptionQuarantined.evidenceSha256");
      quarantine.push(record.evidenceSha256);
      continue;
    }
    if (record.kind === "IngressReceived") {
      exactKeys(record, "IngressReceived", [
        ...JOURNAL_BASE_FIELDS,
        "schemaVersion",
        "ingressOrdinal",
        "episodePosition",
        "method",
        "rawTarget",
        "normalizedHeadersSha256",
        "bodyPath",
        "bodySize",
        "bodySha256",
        "providerRequestIdentitySha256",
        "matcherOutcome",
      ]);
      if (record.schemaVersion !== "chaos.aimock-ingress-received/v2") fail("IngressReceived has the wrong version");
      integerValue(record.ingressOrdinal, "IngressReceived.ingressOrdinal", 1);
      parseEpisodePosition(record.episodePosition, "IngressReceived.episodePosition");
      stringValue(record.method, "IngressReceived.method", 32);
      stringValue(record.rawTarget, "IngressReceived.rawTarget", 4096);
      shaValue(record.normalizedHeadersSha256, "IngressReceived.normalizedHeadersSha256");
      stringValue(record.bodyPath, "IngressReceived.bodyPath", 512);
      if (!/^ingress-bodies\/[1-9][0-9]*-[a-f0-9]{64}\.bin$/.test(record.bodyPath)) fail("IngressReceived.bodyPath is outside the fixed layout");
      integerValue(record.bodySize, "IngressReceived.bodySize");
      shaValue(record.bodySha256, "IngressReceived.bodySha256");
      if (record.providerRequestIdentitySha256 !== null) shaValue(record.providerRequestIdentitySha256, "IngressReceived.providerRequestIdentitySha256");
      if (record.matcherOutcome !== "Matched" && record.matcherOutcome !== "Unmatched" && record.matcherOutcome !== "Rejected") fail("IngressReceived.matcherOutcome is invalid");
      continue;
    }
    fail(`unknown audit record kind ${record.kind}`);
  }
  return { rejected, quarantine };
}

function withArtifacts(
  accepted: AcceptedWorkingEntry,
  command: Partial<Pick<AimockAcceptedReplayEntry, "commandCommittedPosition" | "attestationStoredPosition" | "commandRecordBytes" | "responseBytes">>,
): AcceptedWorkingEntry {
  return cloneFrozen({ ...accepted, ...command });
}

export function planProductionAimockRecovery(input: AimockRecoveryInput): Readonly<AimockRecoveryPlan> {
  assertJournalImage(input.episodeJournal, CHAOS_AIMOCK_EPISODE_JOURNAL_ID);
  assertJournalImage(input.commandJournal, COMMAND_STREAM_ID);
  assertJournalImage(input.auditJournal, AUDIT_STREAM_ID);
  const audit = parseAudit(input.auditJournal);
  const rejectedByNonce = new Map(audit.rejected.map((item) => [item.nonce, item]));
  const acceptedByNonce = new Map<string, AcceptedWorkingEntry>();
  let accepted: AcceptedWorkingEntry[] = [];
  const boundaries: ChaosAimockJournalPosition[] = [];
  let currentPosition = genesisPosition(input.episodeJournal.fileIdentity);
  let currentSnapshot: AimockSnapshot | null = null;
  let acceptedOrdinal = 0;
  let lastCommandAppliedSequence = 0;

  for (const entry of input.episodeJournal.entries) {
    const record = entry.record;
    if (record.kind === "CommandApplied") {
      const frame = parseCommandApplied(record);
      if (!sameCanonical(frame.priorJournal, currentPosition)) fail(`CommandApplied ${record.seq} prior position is stale, gapped, or forked`);
      if (frame.commandOrdinal !== acceptedOrdinal + 1) fail(`CommandApplied ${record.seq} accepted ordinal is not receiver-wide contiguous`);
      if (acceptedByNonce.has(frame.nonce)) fail(`accepted nonce ${frame.nonce} is duplicated`);
      if (rejectedByNonce.has(frame.nonce)) fail(`nonce ${frame.nonce} appears in accepted and rejected truth`);
      const bundleBytes = input.commandBundles[frame.commandBundleSha256];
      if (bundleBytes === undefined) fail(`CommandApplied ${record.seq} has no immutable bundle`);
      const bundle = parseBundle(bundleBytes, frame.commandBundleSha256);
      const bindings: Array<[unknown, unknown, string]> = [
        [frame.actionId, bundle.action.actionId, "actionId"],
        [frame.episode, bundle.value.episode, "episode"],
        [frame.operation, bundle.value.operation, "operation"],
        [frame.nonce, bundle.value.nonce, "nonce"],
        [frame.commandOrdinal, bundle.value.commandOrdinal, "commandOrdinal"],
        [frame.resultingState, bundle.value.resultingState, "resultingState"],
        [frame.terminalCause, bundle.value.terminalCause, "terminalCause"],
      ];
      for (const [observed, expected, label] of bindings) if (observed !== expected) fail(`CommandApplied ${record.seq} does not bind bundle ${label}`);
      if (!sameCanonical(frame.priorJournal, bundle.action.expectedPriorJournal)) fail(`CommandApplied ${record.seq} does not bind action prior position`);
      const snapshot = replayReduction(currentSnapshot, frame.priorJournal, frame.fact, frame.draft, frame.reducerRecordBytes, entry, frame.resultingState);
      const commandAppliedPosition = episodePositionFromEntry(entry, frame.resultingState);
      const working: AcceptedWorkingEntry = cloneFrozen({
        actionId: frame.actionId,
        episode: frame.episode,
        operation: frame.operation,
        nonce: frame.nonce,
        commandOrdinal: frame.commandOrdinal,
        authenticatedRequestSha256: bundle.authenticatedRequestSha256,
        commandBundleSha256: frame.commandBundleSha256,
        commandAppliedPosition,
        commandCommittedPosition: null,
        attestationStoredPosition: null,
        commandRecordBytes: null,
        responseBytes: null,
        snapshot,
        bundle,
        frame,
      });
      accepted.push(working);
      acceptedByNonce.set(frame.nonce, working);
      currentPosition = commandAppliedPosition;
      currentSnapshot = snapshot;
      acceptedOrdinal = frame.commandOrdinal;
      lastCommandAppliedSequence = entry.position.sequence;
      continue;
    }
    if (record.kind === "FactApplied") {
      const frame = parseFactApplied(record);
      if (!sameCanonical(frame.priorJournal, currentPosition)) fail(`FactApplied ${record.seq} prior position is stale, gapped, or forked`);
      if (currentSnapshot === null) fail(`FactApplied ${record.seq} has no active episode`);
      const snapshot = replayReduction(currentSnapshot, frame.priorJournal, frame.fact, frame.draft, frame.reducerRecordBytes, entry, frame.resultingState);
      currentPosition = episodePositionFromEntry(entry, frame.resultingState);
      currentSnapshot = snapshot;
      continue;
    }
    if (record.kind === "EpisodeBoundary") {
      const boundary = parseBoundary(record);
      if (currentSnapshot === null || !TERMINAL_STATES.has(currentSnapshot.state)) fail(`EpisodeBoundary ${record.seq} is not after terminal state`);
      if (!sameCanonical(boundary.priorJournal, currentPosition)) fail(`EpisodeBoundary ${record.seq} does not bind the exact terminal position`);
      if (boundary.actionId !== currentSnapshot.actionId || boundary.episode !== currentSnapshot.episode || boundary.terminalState !== currentSnapshot.state || boundary.terminalCause !== currentSnapshot.terminal?.cause) {
        fail(`EpisodeBoundary ${record.seq} does not bind the terminal snapshot`);
      }
      const attempts = currentSnapshot.attempts.map((attempt) => attempt.attempt).sort();
      if (!sameCanonical(boundary.closedHandlerAttempts, attempts)) fail(`EpisodeBoundary ${record.seq} lacks exact handler closure proof coverage`);
      currentPosition = episodePositionFromEntry(entry, "NoEpisode");
      boundaries.push(currentPosition);
      currentSnapshot = null;
      continue;
    }
    fail(`unknown episode record kind ${record.kind}`);
  }

  const repairs: AimockRecoveryRepair[] = [];
  if (input.commandJournal.entries.length > accepted.length * 2) fail("command journal has more artifacts than accepted commands");
  let commandCursor = 0;
  for (let index = 0; index < accepted.length; index += 1) {
    let item = accepted[index];
    if (item === undefined) fail("accepted replay index is sparse");
    const expectedRecordBytes = expectedCommandRecord(item);
    const commandEntry = input.commandJournal.entries[commandCursor];
    if (commandEntry === undefined || commandEntry.record.kind !== "CommandCommitted") {
      if (index !== accepted.length - 1 || lastCommandAppliedSequence !== input.episodeJournal.entries.length || commandEntry !== undefined) {
        fail(`accepted command ordinal ${item.commandOrdinal} is missing a non-tail CommandCommitted artifact`);
      }
      repairs.push({
        kind: "AppendCommandCommitted",
        commandOrdinal: item.commandOrdinal,
        fields: commandCommittedFields(item, expectedRecordBytes),
        commandRecordBytes: Uint8Array.from(expectedRecordBytes),
      });
      accepted[index] = item;
      break;
    }
    const committed = parseCommandCommitted(commandEntry.record);
    if (committed.commandBundleSha256 !== item.commandBundleSha256 || !sameCanonical(committed.commandAppliedPosition, item.commandAppliedPosition)) {
      fail(`CommandCommitted for ordinal ${item.commandOrdinal} does not join T0/T1`);
    }
    if (!Buffer.from(committed.commandRecordBytes).equals(expectedRecordBytes) || committed.commandRecordSha256 !== sha256(expectedRecordBytes)) {
      fail(`CommandCommitted for ordinal ${item.commandOrdinal} is not the exact reconstructed v2 record`);
    }
    const commandCommittedPosition = positionFromDurable(commandEntry.position, COMMAND_STREAM_ID);
    item = withArtifacts(item, { commandCommittedPosition, commandRecordBytes: committed.commandRecordBytes });
    commandCursor += 1;
    const attestationEntry = input.commandJournal.entries[commandCursor];
    if (attestationEntry === undefined || attestationEntry.record.kind !== "AttestationStored") {
      if (index !== accepted.length - 1 || attestationEntry !== undefined) fail(`accepted command ordinal ${item.commandOrdinal} is missing a non-tail AttestationStored artifact`);
      const payloadBytes = Buffer.from(canonicalAuthorityJson(expectedAttestationPayload(item, expectedRecordBytes)));
      repairs.push({
        kind: "SignAndAppendAttestation",
        commandOrdinal: item.commandOrdinal,
        commandBundleSha256: item.commandBundleSha256,
        commandAppliedPosition: item.commandAppliedPosition,
        commandCommittedPosition,
        commandRecordSha256: sha256(expectedRecordBytes),
        attestationPayloadBytes: Uint8Array.from(payloadBytes),
      });
      accepted[index] = item;
      break;
    }
    const stored = parseAttestationStored(attestationEntry.record);
    if (
      stored.commandBundleSha256 !== item.commandBundleSha256 ||
      !sameCanonical(stored.commandAppliedPosition, item.commandAppliedPosition) ||
      !sameCanonical(stored.commandCommittedPosition, commandCommittedPosition) ||
      stored.commandRecordSha256 !== sha256(expectedRecordBytes)
    ) {
      fail(`AttestationStored for ordinal ${item.commandOrdinal} does not join exact T0/T1/T2`);
    }
    const parsedEnvelope = parseEnvelope(stored.responseBytes, `AttestationStored response for ordinal ${item.commandOrdinal}`, "receiver-attestation");
    let attestation: Readonly<ReceiverAttestationPayloadV2>;
    try {
      attestation = validateReceiverAttestationPayloadV2(parsedEnvelope.payload);
    } catch (error) {
      fail(`AttestationStored response for ordinal ${item.commandOrdinal} fails receiver v2 semantics`, error);
    }
    const expectedPayload = expectedAttestationPayload(item, expectedRecordBytes);
    if (!sameCanonical(attestation, expectedPayload)) fail(`AttestationStored response for ordinal ${item.commandOrdinal} does not bind exact transaction artifacts`);
    item = withArtifacts(item, {
      attestationStoredPosition: positionFromDurable(attestationEntry.position, COMMAND_STREAM_ID),
      responseBytes: stored.responseBytes,
    });
    accepted[index] = item;
    commandCursor += 1;
  }
  if (commandCursor !== input.commandJournal.entries.length) fail("command journal has an unmatched, reordered, or ambiguous artifact suffix");

  if (repairs.length === 0 && audit.quarantine.length === 0 && currentSnapshot !== null) {
    if (TERMINAL_STATES.has(currentSnapshot.state)) repairs.push({ kind: "AppendEpisodeBoundary", fields: episodeBoundaryFields(currentSnapshot) });
    else repairs.push({ kind: "AppendRecoveryFact", fields: recoveryFactFields(currentSnapshot) });
  }

  const index: AimockReplayIndex = cloneFrozen({
    health: audit.quarantine.length === 0 ? "healthy" : "quarantined",
    acceptedCommandOrdinal: acceptedOrdinal,
    nextAcceptedCommandOrdinal: acceptedOrdinal + 1,
    currentEpisodePosition: currentPosition,
    currentSnapshot,
    accepted: accepted.map(({ bundle: _bundle, frame: _frame, ...item }) => item),
    rejected: audit.rejected,
    boundaryPositions: boundaries,
    quarantineEvidenceSha256: audit.quarantine,
  });
  return cloneFrozen({ index, repairs });
}

export function lookupProductionAimockDuplicate(
  index: AimockReplayIndex,
  request: AimockAuthenticatedRequestBytes,
): Readonly<AimockDuplicateLookup> {
  shaValue(request.nonce, "duplicate lookup nonce");
  const requestDigest = aimockAuthenticatedRequestSha256(request);
  const accepted = index.accepted.find((item) => item.nonce === request.nonce);
  if (accepted !== undefined) {
    if (accepted.authenticatedRequestSha256 !== requestDigest) return Object.freeze({ disposition: "conflict", reservedRequestSha256: accepted.authenticatedRequestSha256 });
    if (accepted.responseBytes === null) fail("exact accepted duplicate has no terminal T3 response");
    return Object.freeze({ disposition: "accepted-duplicate", responseBytes: Uint8Array.from(accepted.responseBytes) });
  }
  const rejected = index.rejected.find((item) => item.nonce === request.nonce);
  if (rejected !== undefined) {
    if (rejected.authenticatedRequestSha256 !== requestDigest) return Object.freeze({ disposition: "conflict", reservedRequestSha256: rejected.authenticatedRequestSha256 });
    return Object.freeze({ disposition: "rejected-duplicate", responseBytes: Uint8Array.from(rejected.responseBytes) });
  }
  return Object.freeze({ disposition: "new" });
}

export interface AimockCompactionEligibility {
  readonly eligible: boolean;
  readonly boundaryPosition: ChaosAimockJournalPosition | null;
  readonly retainedSummarySha256: string | null;
  readonly reason: string;
}

/** Compaction is planning-only: append-only evidence is never deleted or truncated by this layer. */
export function inspectProductionAimockCompactionEligibility(input: AimockRecoveryInput): Readonly<AimockCompactionEligibility> {
  const plan = planProductionAimockRecovery(input);
  if (plan.repairs.length > 0) return Object.freeze({ eligible: false, boundaryPosition: null, retainedSummarySha256: null, reason: "transaction repair is pending" });
  if (plan.index.health !== "healthy") return Object.freeze({ eligible: false, boundaryPosition: null, retainedSummarySha256: null, reason: "store is quarantined" });
  const last = input.episodeJournal.entries.at(-1);
  if (last === undefined || last.record.kind !== "EpisodeBoundary") return Object.freeze({ eligible: false, boundaryPosition: null, retainedSummarySha256: null, reason: "the exact durable tail is not EpisodeBoundary" });
  const boundary = parseBoundary(last.record);
  const position = episodePositionFromEntry(last, "NoEpisode");
  return Object.freeze({ eligible: true, boundaryPosition: position, retainedSummarySha256: boundary.retainedSummarySha256, reason: "terminal state and handler closure are covered by the durable boundary" });
}

function modeOf(stat: BigIntStats): number {
  return Number(stat.mode & 0o777n);
}

function effectiveUid(): bigint {
  if (typeof process.geteuid !== "function") fail("production Store requires POSIX effective uid");
  return BigInt(process.geteuid());
}

function assertNoSymlinkComponents(path: string): void {
  const absolute = resolve(path);
  const root = parse(absolute).root;
  let current = root;
  for (const component of absolute.slice(root.length).split(sep).filter((part) => part.length > 0)) {
    current = join(current, component);
    if (!existsSync(current)) continue;
    const metadata = lstatSync(current, { bigint: true });
    if (metadata.isSymbolicLink()) fail(`production path contains a symlink component: ${current}`);
  }
}

function assertSecureDirectory(path: string, requireOwnerAndMode: boolean): void {
  assertNoSymlinkComponents(path);
  const metadata = lstatSync(path, { bigint: true });
  if (!metadata.isDirectory() || metadata.isSymbolicLink()) fail(`production directory is not a real directory: ${path}`);
  if (requireOwnerAndMode && (metadata.uid !== effectiveUid() || modeOf(metadata) !== DIRECTORY_MODE)) fail(`production directory has wrong owner or mode: ${path}`);
}

function makeSecureDirectory(path: string): void {
  assertNoSymlinkComponents(dirname(path));
  if (!existsSync(path)) mkdirSync(path, { mode: DIRECTORY_MODE });
  assertSecureDirectory(path, true);
  syncDirectory(dirname(path));
}

function ensureProductionDirectories(): void {
  assertNoSymlinkComponents("/var/lib");
  assertSecureDirectory("/", false);
  assertSecureDirectory("/var", false);
  assertSecureDirectory("/var/lib", false);
  makeSecureDirectory("/var/lib/cortexkit");
  makeSecureDirectory(CHAOS_AIMOCK_PRODUCTION_ROOT);
  makeSecureDirectory(join(CHAOS_AIMOCK_PRODUCTION_ROOT, "command-bundles"));
  makeSecureDirectory(CHAOS_AIMOCK_COMMAND_BUNDLE_ROOT);
}

function assertOwnedRegularFile(path: string, metadata: BigIntStats): void {
  if (!metadata.isFile() || metadata.isSymbolicLink() || metadata.nlink !== 1n || metadata.uid !== effectiveUid() || modeOf(metadata) !== FILE_MODE) {
    fail(`production file is not an owned mode-0600 single-link regular file: ${path}`);
  }
}

function assertStableMetadata(path: string, before: BigIntStats, after: BigIntStats): void {
  if (before.dev !== after.dev || before.ino !== after.ino || before.mode !== after.mode || before.uid !== after.uid || before.gid !== after.gid || before.nlink !== after.nlink || before.size !== after.size || before.mtimeNs !== after.mtimeNs || before.ctimeNs !== after.ctimeNs) {
    fail(`production file metadata changed while accessed: ${path}`);
  }
}

function readSecureFile(path: string, maximumBytes: number): Uint8Array {
  assertNoSymlinkComponents(path);
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const before = fstatSync(fd, { bigint: true });
    assertOwnedRegularFile(path, before);
    if (before.size > BigInt(maximumBytes)) fail(`production file exceeds byte cap: ${path}`);
    const bytes = Buffer.alloc(Number(before.size));
    let offset = 0;
    while (offset < bytes.byteLength) {
      const count = readSync(fd, bytes, offset, bytes.byteLength - offset, offset);
      if (count <= 0) fail(`production file changed while read: ${path}`);
      offset += count;
    }
    const after = fstatSync(fd, { bigint: true });
    assertOwnedRegularFile(path, after);
    assertStableMetadata(path, before, after);
    const pathMetadata = lstatSync(path, { bigint: true });
    assertStableMetadata(path, after, pathMetadata);
    return Uint8Array.from(bytes);
  } finally {
    closeSync(fd);
  }
}

/** Read-only evidence check for an immutable Store artifact without creating path or write authority. */
export function inspectOwnedAimockArtifactForEvidence(path: string, expectedSha256: string): Uint8Array {
  shaValue(expectedSha256, "immutable artifact expected digest");
  const bytes = readSecureFile(path, MAX_CHAOS_AIMOCK_COMMAND_BUNDLE_BYTES);
  if (sha256(bytes) !== expectedSha256) fail(`immutable artifact digest mismatch: ${path}`);
  return Uint8Array.from(bytes);
}

function writeAll(fd: number, bytes: Uint8Array): void {
  let offset = 0;
  while (offset < bytes.byteLength) {
    const written = writeSync(fd, bytes, offset, bytes.byteLength - offset);
    if (written <= 0) fail("immutable command bundle write made no progress");
    offset += written;
  }
}

function syncDirectory(path: string): void {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

function commandBundlePath(digest: string): string {
  shaValue(digest, "command bundle path digest");
  return join(CHAOS_AIMOCK_COMMAND_BUNDLE_ROOT, digest.slice(0, 2), `${digest}.json`);
}

function publishProductionCommandBundle(bytes: Uint8Array): string {
  if (bytes.byteLength > MAX_CHAOS_AIMOCK_COMMAND_BUNDLE_BYTES) fail("command bundle exceeds the reviewed 10 MiB cap");
  const digest = sha256(bytes);
  parseBundle(bytes, digest);
  const shard = join(CHAOS_AIMOCK_COMMAND_BUNDLE_ROOT, digest.slice(0, 2));
  makeSecureDirectory(shard);
  const target = commandBundlePath(digest);
  if (existsSync(target)) {
    const existing = readSecureFile(target, MAX_CHAOS_AIMOCK_COMMAND_BUNDLE_BYTES);
    if (!Buffer.from(existing).equals(bytes)) fail(`immutable command bundle collision or substitution at ${target}`);
    return digest;
  }
  const temporary = join(shard, `.${digest}.${process.pid}.${Date.now()}.tmp`);
  const fd = openSync(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, FILE_MODE);
  try {
    const opened = fstatSync(fd, { bigint: true });
    assertOwnedRegularFile(temporary, opened);
    writeAll(fd, bytes);
    fsyncSync(fd);
    const persisted = fstatSync(fd, { bigint: true });
    assertOwnedRegularFile(temporary, persisted);
    if (persisted.size !== BigInt(bytes.byteLength)) fail("immutable command bundle size changed before publication");
  } catch (error) {
    try { unlinkSync(temporary); } catch { /* preserve the original persistence error */ }
    throw error;
  } finally {
    closeSync(fd);
  }
  try {
    renameSync(temporary, target);
    syncDirectory(shard);
    syncDirectory(CHAOS_AIMOCK_COMMAND_BUNDLE_ROOT);
    const persisted = readSecureFile(target, MAX_CHAOS_AIMOCK_COMMAND_BUNDLE_BYTES);
    if (!Buffer.from(persisted).equals(bytes) || sha256(persisted) !== digest) fail("published command bundle bytes are not exact");
    return digest;
  } catch (error) {
    if (existsSync(temporary)) unlinkSync(temporary);
    throw error;
  }
}

function scanProductionBundles(): Readonly<Record<string, Uint8Array>> {
  const result: Record<string, Uint8Array> = {};
  for (const shard of readdirSync(CHAOS_AIMOCK_COMMAND_BUNDLE_ROOT)) {
    if (!/^[a-f0-9]{2}$/.test(shard)) fail(`unexpected command-bundle shard ${shard}`);
    const shardPath = join(CHAOS_AIMOCK_COMMAND_BUNDLE_ROOT, shard);
    assertSecureDirectory(shardPath, true);
    for (const name of readdirSync(shardPath)) {
      const match = /^([a-f0-9]{64})\.json$/.exec(name);
      if (match === null || match[1]?.slice(0, 2) !== shard) fail(`unexpected command-bundle path ${join(shard, name)}`);
      const digest = match[1];
      const bytes = readSecureFile(join(shardPath, name), MAX_CHAOS_AIMOCK_COMMAND_BUNDLE_BYTES);
      parseBundle(bytes, digest);
      result[digest] = bytes;
    }
  }
  return Object.freeze(result);
}

function assertJournalFile(path: string): void {
  assertNoSymlinkComponents(path);
  const metadata = statSync(path, { bigint: true });
  assertOwnedRegularFile(path, metadata);
}

function image(journalId: string, journal: DurableJournal): AimockJournalImage {
  return cloneFrozen({ journalId, fileIdentity: journal.fileIdentity(), entries: journal.entries() });
}

export class ProductionAimockStore {
  readonly root = CHAOS_AIMOCK_PRODUCTION_ROOT;
  private readonly receiverOwner: DurableJournal;
  private readonly episodes: DurableJournal;
  private readonly commands: DurableJournal;
  private readonly audit: DurableJournal;
  private closed = false;
  private plan: Readonly<AimockRecoveryPlan> | undefined;
  private quarantineReason: string | undefined;

  constructor(...configuration: never[]) {
    if (configuration.length !== 0) throw new Error("ProductionAimockStore does not accept caller configuration; its root and dependencies are fixed");
    ensureProductionDirectories();
    let receiverOwner: DurableJournal | undefined;
    let episodes: DurableJournal | undefined;
    let commands: DurableJournal | undefined;
    let audit: DurableJournal | undefined;
    try {
      receiverOwner = new DurableJournal(CHAOS_AIMOCK_RECEIVER_LOCK_PATH, { maxJournalBytes: 4096, maxRecordBytes: 1024 });
      assertJournalFile(CHAOS_AIMOCK_RECEIVER_LOCK_PATH);
      episodes = new DurableJournal(CHAOS_AIMOCK_EPISODE_PATH);
      commands = new DurableJournal(CHAOS_AIMOCK_COMMAND_PATH);
      audit = new DurableJournal(CHAOS_AIMOCK_AUDIT_PATH);
      for (const path of [CHAOS_AIMOCK_EPISODE_PATH, CHAOS_AIMOCK_COMMAND_PATH, CHAOS_AIMOCK_AUDIT_PATH]) assertJournalFile(path);
      this.receiverOwner = receiverOwner;
      this.episodes = episodes;
      this.commands = commands;
      this.audit = audit;
      try {
        this.plan = planProductionAimockRecovery(this.recoveryInput());
        if (this.plan.index.health === "quarantined") this.quarantineReason = "a durable corruption quarantine already exists";
      } catch (error) {
        this.quarantineReason = error instanceof Error ? error.message : "unknown replay corruption";
        this.appendQuarantine(this.quarantineReason);
      }
    } catch (error) {
      const closeErrors: unknown[] = [];
      for (const journal of [audit, commands, episodes, receiverOwner]) {
        if (journal === undefined) continue;
        try { journal.close(); } catch (closeError) { closeErrors.push(closeError); }
      }
      if (closeErrors.length > 0) throw new AggregateError([error, ...closeErrors], "failed to open and close production chaos-aimock Store");
      throw error;
    }
  }

  private recoveryInput(): AimockRecoveryInput {
    return {
      episodeJournal: image(CHAOS_AIMOCK_EPISODE_JOURNAL_ID, this.episodes),
      commandJournal: image(COMMAND_STREAM_ID, this.commands),
      auditJournal: image(AUDIT_STREAM_ID, this.audit),
      commandBundles: scanProductionBundles(),
    };
  }

  private appendQuarantine(reason: string): void {
    const evidenceSha256 = sha256(reason);
    try {
      const existing = this.audit.records().some((record) => record.kind === "CorruptionQuarantined" && record.evidenceSha256 === evidenceSha256);
      if (!existing) this.audit.append("CorruptionQuarantined", {
        schemaVersion: "chaos.aimock-corruption-quarantined/v2",
        sourceJournal: "recovery",
        sourceSequence: null,
        reasonCode: Buffer.from(reason, "utf8").subarray(0, MAX_AUDIT_REASON_BYTES).toString("utf8") || "recovery-corruption",
        evidenceSha256,
      });
    } catch (error) {
      throw new AggregateError([new ProductionAimockCorruptionError(reason), error], "recovery corruption could not be quarantined");
    }
  }

  /** Read-only replay evidence. Returned values cannot mint command authority or effect permits. */
  inspect(): Readonly<AimockReplayIndex> {
    if (this.closed) throw new Error("ProductionAimockStore is closed");
    if (this.quarantineReason !== undefined) throw new ProductionAimockCorruptionError(this.quarantineReason);
    const current = planProductionAimockRecovery(this.recoveryInput());
    this.plan = current;
    return cloneFrozen(current.index);
  }

  /**
   * Recovery can reconstruct exact T2 bytes. T3 signing remains fail-closed until the native
   * receiver-key bridge exists; no caller-provided signer can be injected here.
   */
  recover(): Readonly<AimockReplayIndex> {
    if (this.closed) throw new Error("ProductionAimockStore is closed");
    if (this.quarantineReason !== undefined) throw new ProductionAimockCorruptionError(this.quarantineReason);
    let plan = planProductionAimockRecovery(this.recoveryInput());
    while (plan.repairs.length > 0) {
      const repair = plan.repairs[0];
      if (repair === undefined) fail("recovery plan is unexpectedly sparse");
      if (repair.kind === "AppendCommandCommitted") this.commands.append("CommandCommitted", { ...repair.fields });
      else if (repair.kind === "AppendRecoveryFact") this.episodes.append("FactApplied", { ...repair.fields });
      else if (repair.kind === "AppendEpisodeBoundary") this.episodes.append("EpisodeBoundary", { ...repair.fields });
      else throw new Error("production chaos-aimock T3 recovery requires the unavailable opaque native receiver signing bridge");
      plan = planProductionAimockRecovery(this.recoveryInput());
    }
    this.plan = plan;
    return cloneFrozen(plan.index);
  }

  /** Public production command admission is deliberately unavailable until native authority and signing bridges exist. */
  acceptCommand(_authority: VerifiedChaosAimockActionAuthority): never {
    throw new Error("production chaos-aimock command admission requires unavailable opaque native authority and receiver signing bridges");
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    const errors: unknown[] = [];
    for (const journal of [this.audit, this.commands, this.episodes, this.receiverOwner]) {
      try { journal.close(); } catch (error) { errors.push(error); }
    }
    if (errors.length > 0) throw new AggregateError(errors, "failed to close ProductionAimockStore");
  }

  /** Kept private so only the future opaque-authority command path can publish T0. */
  private publishCommandBundle(bytes: Uint8Array): string {
    if (this.closed) throw new Error("ProductionAimockStore is closed");
    return publishProductionCommandBundle(bytes);
  }
}

export function openProductionAimockStore(...configuration: never[]): ProductionAimockStore {
  if (configuration.length !== 0) throw new Error("openProductionAimockStore does not accept caller configuration");
  return new ProductionAimockStore();
}

/** Static path audit useful to evidence collectors without opening, configuring, or mutating the Store. */
export function inspectProductionAimockPaths(): typeof CHAOS_AIMOCK_PRODUCTION_PATHS {
  return CHAOS_AIMOCK_PRODUCTION_PATHS;
}

/** Reject relative or escaped evidence paths before an inspector joins them to the fixed root. */
export function isFixedProductionAimockRelativePath(path: string): boolean {
  if (path.length === 0 || path.startsWith(sep)) return false;
  const resolved = resolve(CHAOS_AIMOCK_PRODUCTION_ROOT, path);
  const rel = relative(CHAOS_AIMOCK_PRODUCTION_ROOT, resolved);
  return rel.length > 0 && !rel.startsWith(`..${sep}`) && rel !== ".." && !rel.startsWith(sep);
}
