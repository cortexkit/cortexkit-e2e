import { assertFsyncConfirmedDurableAppendResult, canonicalJson, type DurableJournalAppendResult, type JournalRecord } from "./durable.js";
import type { ChaosAimockJournalPosition } from "./schema.js";

export const AIMOCK_EPISODE_STREAM = "aimock-episodes.v2.jsonl" as const;
export const AIMOCK_AUDIT_STREAM = "aimock-episodes-audit.v2.jsonl" as const;
export const AIMOCK_QUARANTINE_STREAM = "aimock-episodes-quarantine.v2.jsonl" as const;
export type AimockStream = typeof AIMOCK_EPISODE_STREAM | typeof AIMOCK_AUDIT_STREAM | typeof AIMOCK_QUARANTINE_STREAM;

export const AIMOCK_STATES = ["NoEpisode", "Armed", "Held", "ReleaseAuthorized", "AbortAuthorized", "DeliveryStarted", "Delivered", "Aborted", "Abandoned", "DeliveryAmbiguous"] as const;
export type AimockState = (typeof AIMOCK_STATES)[number];
export const AIMOCK_TERMINAL_STATES = ["Delivered", "Aborted", "Abandoned", "DeliveryAmbiguous"] as const;
export type AimockTerminalState = (typeof AIMOCK_TERMINAL_STATES)[number];
export type AimockDeathPolicy = "ordinary" | "c12";
export type AimockTerminalCause =
  | "ResponseFlushed" | "SignedAbortBeforeDelivery"
  | "UpstreamFailedBeforeDelivery" | "ClientLostBeforeDelivery" | "ServiceShutdownBeforeDelivery" | "CrashRecoveredBeforeDelivery" | "AuthorityRevokedBeforeDelivery"
  | "UpstreamFailedAfterDeliveryStarted" | "ClientLostAfterDeliveryStarted" | "ServiceShutdownAfterDeliveryStarted" | "CrashRecoveredAfterDeliveryStarted" | "AuthorityRevokedAfterDeliveryStarted";

const ZERO_SHA256 = "0".repeat(64);
const REF_MAX_BYTES = 512;
const SHA256 = /^[0-9a-f]{64}$/;
const UNSIGNED_DECIMAL = /^(0|[1-9][0-9]*)$/;
const MAX_U64 = (1n << 64n) - 1n;

export interface AimockPosition extends ChaosAimockJournalPosition {
  readonly recordId: string;
  readonly stream: AimockStream;
}

export interface AimockArmReferences {
  readonly matcherRef: string;
  readonly matcherDigest: string;
  readonly scriptRef: string;
  readonly scriptDigest: string;
  readonly boundClientRef: string;
  readonly clientBindingId: string;
}

export interface AimockProviderIdentity {
  readonly method: string;
  readonly target: string;
  readonly normalizedHeadersDigest: string;
  readonly bodyDigest: string;
  readonly identityDigest: string;
}

export interface AimockCommandRef {
  readonly commandId: string;
  readonly authority: "signed" | "local";
  readonly authorityRef: string;
  readonly expectedPriorPosition: AimockPosition;
}

export interface AimockDeathProof {
  readonly proofId: string;
  readonly enrollmentId: string;
  readonly witnessRef: string;
  readonly outcome: "conclusive-death";
  readonly actionId: string;
  readonly episode: number;
  readonly expectedPriorPosition: AimockPosition;
  readonly boundClientRef: string;
  readonly clientBindingId: string;
  readonly handlerRef: string | null;
  readonly clientRef: string | null;
  readonly clientIncarnationRef: string | null;
  readonly handlerIncarnationRef: string | null;
  readonly lockedProviderIdentityDigest: string | null;
  readonly attempt: 0 | 1 | 2;
}

export interface AimockHandlerAttempt {
  readonly attempt: 1 | 2;
  readonly handlerRef: string;
  readonly handlerIncarnationRef: string;
  readonly clientRef: string;
  readonly clientIncarnationRef: string;
  readonly clientBindingId: string;
  readonly providerIdentity: AimockProviderIdentity;
  readonly status: "open" | "closed";
  readonly closedByRecordId: string | null;
  readonly closedAtPosition: AimockPosition | null;
  readonly deathProof: AimockDeathProof | null;
}

export interface AimockDeliveryWatermark {
  readonly recordId: string;
  readonly stream: typeof AIMOCK_EPISODE_STREAM;
  readonly attempt: 1 | 2;
}

export interface AimockDeliveryState {
  readonly attempt: 1 | 2 | null;
  readonly watermark: AimockDeliveryWatermark | null;
}

export type AimockTerminalProofKind = "response-flush" | "signed-abort" | "enrolled-death" | "upstream-failure" | "service-shutdown" | "crash-recovery" | "authority-revocation";
export interface AimockTerminalProof {
  readonly cause: AimockTerminalCause;
  readonly proofKind: AimockTerminalProofKind;
  readonly proofRef: string;
}

export interface AimockCommandRefs {
  readonly arm: AimockCommandRef | null;
  readonly release: AimockCommandRef | null;
  readonly abort: AimockCommandRef | null;
}

export interface AimockSnapshot {
  readonly actionId: string;
  readonly episode: number;
  readonly scenarioId: string;
  readonly universe: number;
  readonly deathPolicy: AimockDeathPolicy;
  readonly state: AimockState;
  readonly position: AimockPosition;
  readonly arm: AimockArmReferences | null;
  readonly lockedProviderIdentity: AimockProviderIdentity | null;
  readonly attempts: readonly AimockHandlerAttempt[];
  readonly commands: AimockCommandRefs;
  readonly delivery: AimockDeliveryState;
  readonly terminal: AimockTerminalProof | null;
  readonly diagnosticDetail: string | null;
}

export interface AimockDraft extends Omit<AimockSnapshot, "position"> {
  readonly position: null;
}

interface AimockFactBase {
  readonly factId: string;
  readonly diagnosticDetail?: string;
}
export interface ArmAuthorizedFact extends AimockFactBase { readonly kind: "ArmAuthorized"; readonly command: AimockCommandRef; readonly arm: AimockArmReferences; }
export interface InitialHandlerEnteredFact extends AimockFactBase { readonly kind: "InitialHandlerEntered"; readonly arm: AimockArmReferences; readonly handlerRef: string; readonly handlerIncarnationRef: string; readonly clientRef: string; readonly clientIncarnationRef: string; readonly clientBindingId: string; readonly providerIdentity: AimockProviderIdentity; }
export interface ReleaseAuthorizedFact extends AimockFactBase { readonly kind: "ReleaseAuthorized"; readonly command: AimockCommandRef; }
export interface AbortAuthorizedFact extends AimockFactBase { readonly kind: "AbortAuthorized"; readonly command: AimockCommandRef; }
export interface CompleteAuthorizedAbortFact extends AimockFactBase { readonly kind: "CompleteAuthorizedAbort"; readonly commandId: string; readonly proofRef: string; }
export interface OriginalHandlerReadyFact extends AimockFactBase { readonly kind: "OriginalHandlerReady"; readonly attempt: 1; readonly handlerRef: string; readonly handlerIncarnationRef: string; readonly clientRef: string; readonly clientIncarnationRef: string; readonly providerIdentity: AimockProviderIdentity; }
export interface C12ReplacementReadyFact extends AimockFactBase { readonly kind: "C12ReplacementReady"; readonly authorityEnvelopeRef: string; readonly expectedPriorPosition: AimockPosition; readonly clientBindingId: string; readonly handlerRef: string; readonly handlerIncarnationRef: string; readonly clientRef: string; readonly clientIncarnationRef: string; readonly providerIdentity: AimockProviderIdentity; }
export interface ClientDeathFact extends AimockFactBase { readonly kind: "ClientDeath"; readonly proof: AimockDeathProof; }
export interface UpstreamFailedFact extends AimockFactBase { readonly kind: "UpstreamFailed"; readonly proofRef: string; }
export interface ServiceShutdownFact extends AimockFactBase { readonly kind: "ServiceShutdown"; readonly proofRef: string; }
export interface CrashRecoveredFact extends AimockFactBase { readonly kind: "CrashRecovered"; readonly proofRef: string; }
export interface AuthorityRevokedFact extends AimockFactBase { readonly kind: "AuthorityRevoked"; readonly proofRef: string; }
export interface ConfirmedResponseFlushFact extends AimockFactBase { readonly kind: "ConfirmedResponseFlush"; readonly attempt: 1 | 2; readonly proofRef: string; }
export interface TransportAuditFact extends AimockFactBase { readonly kind: "TransportAudit"; readonly transport: "TcpReset" | "HttpClose" | "SocketEof" | "Timeout"; readonly auditRef: string; }
export type AimockFact = ArmAuthorizedFact | InitialHandlerEnteredFact | ReleaseAuthorizedFact | AbortAuthorizedFact | CompleteAuthorizedAbortFact | OriginalHandlerReadyFact | C12ReplacementReadyFact | ClientDeathFact | UpstreamFailedFact | ServiceShutdownFact | CrashRecoveredFact | AuthorityRevokedFact | ConfirmedResponseFlushFact | TransportAuditFact;

export interface AimockDurableRecordIntent {
  readonly recordId: string;
  readonly targetStream: AimockStream;
  readonly kind: "EpisodeStateChanged" | "HandlerAttemptClosed" | "EpisodeInputRejected";
  readonly record: Readonly<Record<string, unknown>>;
  readonly canonicalRecord: string;
}
export interface AimockUnchangedPositionPlan { readonly kind: "unchanged"; readonly position: AimockPosition; }
export interface AimockAdvancePositionPlan { readonly kind: "advance"; readonly from: AimockPosition; readonly recordId: string; readonly targetStream: AimockStream; readonly state: AimockState; }
export type AimockPositionPlan = AimockUnchangedPositionPlan | AimockAdvancePositionPlan;
declare const AIMOCK_REDUCTION_TOKEN: unique symbol;
export interface AimockReduction { readonly [AIMOCK_REDUCTION_TOKEN]: true; }
export interface AimockReductionView {
  readonly nextDraft: AimockDraft;
  readonly durableIntents: readonly AimockDurableRecordIntent[];
  readonly positionPlan: AimockPositionPlan;
}

export interface AimockAppendReceipt {
  readonly targetStream: AimockStream;
  readonly append: DurableJournalAppendResult;
  readonly position: AimockPosition;
}
export interface AimockReadyEffect {
  readonly kind: "CloseHandlerAttempt" | "DeliverResponseAttempt";
  readonly effectId: string;
  readonly requiresRecordId: string;
  readonly requiresPosition: AimockPosition;
  readonly attempt: 1 | 2;
  readonly scriptRef?: string;
  readonly scriptDigest?: string;
  readonly providerIdentity?: AimockProviderIdentity;
}

declare const AIMOCK_MATERIALIZED_COMMIT_TOKEN: unique symbol;
export interface AimockMaterializedCommit { readonly [AIMOCK_MATERIALIZED_COMMIT_TOKEN]: true; }
export interface AimockMaterializedCommitView { readonly snapshot: AimockSnapshot; readonly readyEffects: readonly AimockReadyEffect[]; }

const reductionViews = new WeakMap<object, AimockReductionView>();
const materializedCommitViews = new WeakMap<object, AimockMaterializedCommitView>();

export class AimockReducerCorruptionError extends Error { constructor(reason: string) { super(`chaos aimock reducer corruption: ${reason}`); this.name = "AimockReducerCorruptionError"; } }
export class AimockAppendReceiptError extends Error { constructor(reason: string) { super(`chaos aimock append receipt rejected: ${reason}`); this.name = "AimockAppendReceiptError"; } }

const TERMINAL_CAUSES: Record<AimockTerminalState, readonly AimockTerminalCause[]> = {
  Delivered: ["ResponseFlushed"], Aborted: ["SignedAbortBeforeDelivery"],
  Abandoned: ["UpstreamFailedBeforeDelivery", "ClientLostBeforeDelivery", "ServiceShutdownBeforeDelivery", "CrashRecoveredBeforeDelivery", "AuthorityRevokedBeforeDelivery"],
  DeliveryAmbiguous: ["UpstreamFailedAfterDeliveryStarted", "ClientLostAfterDeliveryStarted", "ServiceShutdownAfterDeliveryStarted", "CrashRecoveredAfterDeliveryStarted", "AuthorityRevokedAfterDeliveryStarted"],
};
const PROOF_KIND: Record<AimockTerminalCause, AimockTerminalProofKind> = {
  ResponseFlushed: "response-flush", SignedAbortBeforeDelivery: "signed-abort", UpstreamFailedBeforeDelivery: "upstream-failure", ClientLostBeforeDelivery: "enrolled-death", ServiceShutdownBeforeDelivery: "service-shutdown", CrashRecoveredBeforeDelivery: "crash-recovery", AuthorityRevokedBeforeDelivery: "authority-revocation", UpstreamFailedAfterDeliveryStarted: "upstream-failure", ClientLostAfterDeliveryStarted: "enrolled-death", ServiceShutdownAfterDeliveryStarted: "service-shutdown", CrashRecoveredAfterDeliveryStarted: "crash-recovery", AuthorityRevokedAfterDeliveryStarted: "authority-revocation",
};

function cloneFrozen<T>(value: T): T {
  const copy = structuredClone(value);
  const freeze = (entry: unknown): void => { if (entry === null || typeof entry !== "object" || Object.isFrozen(entry)) return; for (const child of Object.values(entry)) freeze(child); Object.freeze(entry); };
  freeze(copy); return copy;
}
function isObject(value: unknown): value is Record<string, unknown> { return value !== null && typeof value === "object" && !Array.isArray(value); }
function exact(value: unknown, label: string, keys: readonly string[]): void { if (!isObject(value)) throw new AimockReducerCorruptionError(`${label} is not an object`); const allowed = new Set(keys); for (const key of Object.keys(value)) if (!allowed.has(key)) throw new AimockReducerCorruptionError(`${label} contains unknown field ${key}`); }
function ref(value: string, label: string): void { if (typeof value !== "string" || value.length === 0 || new TextEncoder().encode(value).byteLength > REF_MAX_BYTES) throw new AimockReducerCorruptionError(`${label} is empty or exceeds ${REF_MAX_BYTES} UTF-8 bytes`); }
function digest(value: string, label: string): void { ref(value, label); if (!SHA256.test(value)) throw new AimockReducerCorruptionError(`${label} is not a lowercase sha256 digest`); }
function integer(value: number, label: string, minimum = 0): void { if (!Number.isSafeInteger(value) || value < minimum) throw new AimockReducerCorruptionError(`${label} is outside the safe integer range`); }
function jsonEqual(left: unknown, right: unknown): boolean { return canonicalJson(left) === canonicalJson(right); }
function physicalPositionEqual(left: AimockPosition, right: AimockPosition): boolean { return jsonEqual(left, right); }
function validatePosition(position: AimockPosition, state: AimockState): void {
  exact(position, "position", ["journalId", "fileIdentity", "sequence", "startOffset", "endOffset", "framedLength", "frameDigest", "headDigest", "episodeState", "recordId", "stream"]); exact(position.fileIdentity, "position.fileIdentity", ["device", "inode"]);
  ref(position.journalId, "position.journalId"); ref(position.recordId, "position.recordId");
  if (!isObject(position.fileIdentity) || typeof position.fileIdentity.device !== "string" || typeof position.fileIdentity.inode !== "string" || !UNSIGNED_DECIMAL.test(position.fileIdentity.device) || !UNSIGNED_DECIMAL.test(position.fileIdentity.inode)) throw new AimockReducerCorruptionError("position file identity is not canonical unsigned decimal");
  if (typeof position.startOffset !== "string" || typeof position.endOffset !== "string" || !UNSIGNED_DECIMAL.test(position.startOffset) || !UNSIGNED_DECIMAL.test(position.endOffset)) throw new AimockReducerCorruptionError("position offset is not canonical unsigned decimal");
  integer(position.sequence, "position.sequence"); integer(position.framedLength, "position.framedLength");
  const device = BigInt(position.fileIdentity.device); const inode = BigInt(position.fileIdentity.inode); const start = BigInt(position.startOffset); const end = BigInt(position.endOffset); if (device > MAX_U64 || inode > MAX_U64 || start > MAX_U64 || end > MAX_U64 || end < start || end - start !== BigInt(position.framedLength)) throw new AimockReducerCorruptionError("position integer fields exceed exact u64 limits or are inconsistent"); if (position.sequence === 0) { if (position.startOffset !== "0" || position.endOffset !== "0" || position.framedLength !== 0 || position.frameDigest !== ZERO_SHA256 || position.headDigest !== ZERO_SHA256 || position.episodeState !== "NoEpisode") throw new AimockReducerCorruptionError("genesis position is malformed"); } else if (position.framedLength <= 0 || position.frameDigest === ZERO_SHA256 || position.headDigest === ZERO_SHA256) throw new AimockReducerCorruptionError("non-genesis position is malformed");
  digest(position.frameDigest, "position.frameDigest"); digest(position.headDigest, "position.headDigest");
  if (position.episodeState !== state) throw new AimockReducerCorruptionError("position state disagrees with snapshot state");
  if (position.stream !== AIMOCK_EPISODE_STREAM && position.stream !== AIMOCK_AUDIT_STREAM && position.stream !== AIMOCK_QUARANTINE_STREAM) throw new AimockReducerCorruptionError("position stream is invalid");
}
function validateProvider(identity: AimockProviderIdentity, label: string): void { exact(identity, label, ["method", "target", "normalizedHeadersDigest", "bodyDigest", "identityDigest"]); ref(identity.method, `${label}.method`); ref(identity.target, `${label}.target`); digest(identity.normalizedHeadersDigest, `${label}.normalizedHeadersDigest`); digest(identity.bodyDigest, `${label}.bodyDigest`); digest(identity.identityDigest, `${label}.identityDigest`); }
function validateArm(arm: AimockArmReferences, label: string): void { exact(arm, label, ["matcherRef", "matcherDigest", "scriptRef", "scriptDigest", "boundClientRef", "clientBindingId"]); ref(arm.matcherRef, `${label}.matcherRef`); digest(arm.matcherDigest, `${label}.matcherDigest`); ref(arm.scriptRef, `${label}.scriptRef`); digest(arm.scriptDigest, `${label}.scriptDigest`); ref(arm.boundClientRef, `${label}.boundClientRef`); ref(arm.clientBindingId, `${label}.clientBindingId`); }
function validateCommand(command: AimockCommandRef, label: string): void { exact(command, label, ["commandId", "authority", "authorityRef", "expectedPriorPosition"]); ref(command.commandId, `${label}.commandId`); ref(command.authorityRef, `${label}.authorityRef`); if (command.authority !== "signed" && command.authority !== "local") throw new AimockReducerCorruptionError(`${label}.authority is invalid`); if (!isObject(command.expectedPriorPosition)) throw new AimockReducerCorruptionError(`${label}.expectedPriorPosition is invalid`); validatePosition(command.expectedPriorPosition, command.expectedPriorPosition.episodeState); }
function validateDeathProof(proof: AimockDeathProof, label: string): void {
  exact(proof, label, ["proofId", "enrollmentId", "witnessRef", "outcome", "actionId", "episode", "expectedPriorPosition", "boundClientRef", "clientBindingId", "handlerRef", "clientRef", "clientIncarnationRef", "handlerIncarnationRef", "lockedProviderIdentityDigest", "attempt"]);
  ref(proof.proofId, `${label}.proofId`); ref(proof.enrollmentId, `${label}.enrollmentId`); ref(proof.witnessRef, `${label}.witnessRef`); ref(proof.actionId, `${label}.actionId`); integer(proof.episode, `${label}.episode`, 1); if (!isObject(proof.expectedPriorPosition)) throw new AimockReducerCorruptionError(`${label}.expectedPriorPosition is invalid`); validatePosition(proof.expectedPriorPosition, proof.expectedPriorPosition.episodeState); ref(proof.boundClientRef, `${label}.boundClientRef`); ref(proof.clientBindingId, `${label}.clientBindingId`); if (proof.handlerRef !== null) ref(proof.handlerRef, `${label}.handlerRef`); if (proof.clientRef !== null) ref(proof.clientRef, `${label}.clientRef`); if (proof.outcome !== "conclusive-death") throw new AimockReducerCorruptionError(`${label}.outcome is invalid`); if (![0, 1, 2].includes(proof.attempt)) throw new AimockReducerCorruptionError(`${label}.attempt is invalid`); if (proof.attempt === 0 && (proof.handlerRef !== null || proof.clientRef !== null || proof.clientIncarnationRef !== null || proof.handlerIncarnationRef !== null || proof.lockedProviderIdentityDigest !== null)) throw new AimockReducerCorruptionError(`${label}.attempt zero has handler identity data`); if (proof.attempt > 0 && (proof.handlerRef === null || proof.clientRef === null || proof.clientIncarnationRef === null || proof.handlerIncarnationRef === null || proof.lockedProviderIdentityDigest === null)) throw new AimockReducerCorruptionError(`${label}.handler death proof is incomplete`); if (proof.lockedProviderIdentityDigest !== null) digest(proof.lockedProviderIdentityDigest, `${label}.lockedProviderIdentityDigest`); if (proof.clientIncarnationRef !== null) ref(proof.clientIncarnationRef, `${label}.clientIncarnationRef`); if (proof.handlerIncarnationRef !== null) ref(proof.handlerIncarnationRef, `${label}.handlerIncarnationRef`);
}
function validateAttempt(attempt: AimockHandlerAttempt, index: number, snapshot: AimockSnapshot): void {
  exact(attempt, "attempt", ["attempt", "handlerRef", "handlerIncarnationRef", "clientRef", "clientIncarnationRef", "clientBindingId", "providerIdentity", "status", "closedByRecordId", "closedAtPosition", "deathProof"]);
  if (attempt.attempt !== index + 1 || (attempt.attempt === 2 && snapshot.deathPolicy !== "c12")) throw new AimockReducerCorruptionError("handler attempts are not contiguous or attempt 2 is outside C12");
  ref(attempt.handlerRef, "attempt.handlerRef"); ref(attempt.handlerIncarnationRef, "attempt.handlerIncarnationRef"); ref(attempt.clientRef, "attempt.clientRef"); ref(attempt.clientIncarnationRef, "attempt.clientIncarnationRef"); ref(attempt.clientBindingId, "attempt.clientBindingId"); validateProvider(attempt.providerIdentity, "attempt.providerIdentity");
  if (attempt.status !== "open" && attempt.status !== "closed") throw new AimockReducerCorruptionError("attempt status is invalid");
  if (attempt.status === "open" && (attempt.closedByRecordId !== null || attempt.closedAtPosition !== null || attempt.deathProof !== null)) throw new AimockReducerCorruptionError("open attempt contains closure data");
  if (attempt.status === "closed") { ref(attempt.closedByRecordId ?? "", "attempt.closedByRecordId"); if (attempt.closedAtPosition === null || attempt.deathProof === null) throw new AimockReducerCorruptionError("closed attempt lacks closure position or death proof"); if (attempt.deathProof.attempt !== attempt.attempt) throw new AimockReducerCorruptionError("closed attempt and death proof ordinals disagree"); validatePosition(attempt.closedAtPosition, attempt.closedAtPosition.episodeState); validateDeathProof(attempt.deathProof, "attempt.deathProof"); }
  if (snapshot.lockedProviderIdentity === null || !jsonEqual(snapshot.lockedProviderIdentity, attempt.providerIdentity)) throw new AimockReducerCorruptionError("provider identity drift");
}
function validateTerminal(terminal: AimockTerminalProof, state: AimockTerminalState): void { if (!TERMINAL_CAUSES[state].includes(terminal.cause) || terminal.proofKind !== PROOF_KIND[terminal.cause]) throw new AimockReducerCorruptionError("terminal proof and cause disagree"); ref(terminal.proofRef, "terminal.proofRef"); }

export function validateAimockSnapshot(snapshot: AimockSnapshot): void {
  exact(snapshot, "snapshot", ["actionId", "episode", "scenarioId", "universe", "deathPolicy", "state", "position", "arm", "lockedProviderIdentity", "attempts", "commands", "delivery", "terminal", "diagnosticDetail"]);
  if (!isObject(snapshot)) throw new AimockReducerCorruptionError("snapshot must be an object");
  ref(snapshot.actionId, "actionId"); integer(snapshot.episode, "episode", 1); ref(snapshot.scenarioId, "scenarioId"); integer(snapshot.universe, "universe"); if (snapshot.deathPolicy !== "ordinary" && snapshot.deathPolicy !== "c12") throw new AimockReducerCorruptionError("death policy is invalid"); if (!AIMOCK_STATES.includes(snapshot.state)) throw new AimockReducerCorruptionError("state is invalid"); if (!isObject(snapshot.position) || !isObject(snapshot.commands) || !isObject(snapshot.delivery)) throw new AimockReducerCorruptionError("snapshot structural fields are invalid"); if (!Object.hasOwn(snapshot.commands, "arm") || !Object.hasOwn(snapshot.commands, "release") || !Object.hasOwn(snapshot.commands, "abort")) throw new AimockReducerCorruptionError("command references are incomplete");
  validatePosition(snapshot.position, snapshot.state); if (snapshot.position.stream !== AIMOCK_EPISODE_STREAM || snapshot.position.journalId !== AIMOCK_EPISODE_STREAM) throw new AimockReducerCorruptionError("snapshot state position is not the episode journal"); if (snapshot.diagnosticDetail !== null && (typeof snapshot.diagnosticDetail !== "string" || new TextEncoder().encode(snapshot.diagnosticDetail).byteLength > REF_MAX_BYTES)) throw new AimockReducerCorruptionError("diagnosticDetail exceeds 512 UTF-8 bytes");
  if (!Array.isArray(snapshot.attempts) || snapshot.attempts.length > 2) throw new AimockReducerCorruptionError("attempt list is invalid"); if (snapshot.arm !== null) { if (!isObject(snapshot.arm)) throw new AimockReducerCorruptionError("arm references are invalid"); validateArm(snapshot.arm, "arm"); } if (snapshot.lockedProviderIdentity !== null) { if (!isObject(snapshot.lockedProviderIdentity)) throw new AimockReducerCorruptionError("locked provider identity is invalid"); validateProvider(snapshot.lockedProviderIdentity, "lockedProviderIdentity"); } for (const [index, attempt] of snapshot.attempts.entries()) { if (!isObject(attempt)) throw new AimockReducerCorruptionError("attempt must be an object"); validateAttempt(attempt as unknown as AimockHandlerAttempt, index, snapshot); }
  exact(snapshot.commands, "commands", ["arm", "release", "abort"]); for (const command of [snapshot.commands.arm, snapshot.commands.release, snapshot.commands.abort]) if (command !== null) { if (!isObject(command)) throw new AimockReducerCorruptionError("command reference is invalid"); validateCommand(command, "command"); } if (snapshot.commands.abort !== null && snapshot.commands.abort.authority !== "signed") throw new AimockReducerCorruptionError("abort command is not signed");
  exact(snapshot.delivery, "delivery", ["attempt", "watermark"]); if (snapshot.delivery.attempt !== null && snapshot.delivery.attempt !== 1 && snapshot.delivery.attempt !== 2) throw new AimockReducerCorruptionError("delivery attempt is invalid"); if (snapshot.delivery.watermark !== null) { exact(snapshot.delivery.watermark, "delivery.watermark", ["recordId", "stream", "attempt"]); if (!isObject(snapshot.delivery.watermark)) throw new AimockReducerCorruptionError("delivery watermark is invalid"); ref(snapshot.delivery.watermark.recordId, "watermark.recordId"); if (snapshot.delivery.watermark.stream !== AIMOCK_EPISODE_STREAM || snapshot.delivery.attempt !== snapshot.delivery.watermark.attempt) throw new AimockReducerCorruptionError("delivery watermark is inconsistent"); } else if (snapshot.delivery.attempt !== null) throw new AimockReducerCorruptionError("delivery attempt lacks watermark");
  if (snapshot.state === "NoEpisode") { if (snapshot.arm !== null || snapshot.lockedProviderIdentity !== null || snapshot.attempts.length !== 0 || snapshot.commands.arm !== null || snapshot.commands.release !== null || snapshot.commands.abort !== null || snapshot.delivery.watermark !== null || snapshot.terminal !== null) throw new AimockReducerCorruptionError("NoEpisode is not empty"); return; }
  if (snapshot.arm === null || snapshot.commands.arm === null) throw new AimockReducerCorruptionError("episode lacks Arm authority/references");
  if (snapshot.state === "Armed" && (snapshot.lockedProviderIdentity !== null || snapshot.attempts.length !== 0 || snapshot.commands.release !== null || snapshot.commands.abort !== null || snapshot.delivery.watermark !== null || snapshot.terminal !== null)) throw new AimockReducerCorruptionError("Armed has forbidden state data");
  if (snapshot.state === "Held" && (snapshot.lockedProviderIdentity === null || snapshot.attempts.length !== 1 || snapshot.commands.release !== null || snapshot.commands.abort !== null || snapshot.delivery.watermark !== null || snapshot.terminal !== null)) throw new AimockReducerCorruptionError("Held shape is invalid");
  if (snapshot.state === "ReleaseAuthorized" && (snapshot.lockedProviderIdentity === null || snapshot.attempts.length !== 1 || snapshot.commands.release === null || snapshot.commands.abort !== null || snapshot.delivery.watermark !== null || snapshot.terminal !== null)) throw new AimockReducerCorruptionError("ReleaseAuthorized shape is invalid");
  if (snapshot.state === "AbortAuthorized" && (snapshot.commands.abort === null || snapshot.commands.abort.authority !== "signed" || snapshot.delivery.watermark !== null || snapshot.terminal !== null)) throw new AimockReducerCorruptionError("AbortAuthorized shape is invalid");
  if (snapshot.state === "DeliveryStarted" || snapshot.state === "Delivered" || snapshot.state === "DeliveryAmbiguous") { if (snapshot.lockedProviderIdentity === null || snapshot.attempts.length === 0 || snapshot.commands.release === null || snapshot.delivery.watermark === null) throw new AimockReducerCorruptionError(`${snapshot.state} shape is invalid`); const selected = snapshot.attempts[(snapshot.delivery.attempt ?? 1) - 1]; if (selected === undefined || (snapshot.state === "DeliveryStarted" && selected.status !== "open") || selected.attempt !== snapshot.delivery.attempt) throw new AimockReducerCorruptionError("selected delivery attempt is invalid"); }
  if (snapshot.state === "Abandoned" && snapshot.delivery.watermark !== null) throw new AimockReducerCorruptionError("Abandoned has a watermark"); if (AIMOCK_TERMINAL_STATES.includes(snapshot.state as AimockTerminalState)) { if (snapshot.terminal === null || !isObject(snapshot.terminal)) throw new AimockReducerCorruptionError("terminal lacks proof"); validateTerminal(snapshot.terminal, snapshot.state as AimockTerminalState); if ((snapshot.state === "Delivered" || snapshot.state === "DeliveryAmbiguous") && snapshot.delivery.watermark === null) throw new AimockReducerCorruptionError("post-delivery terminal lacks watermark"); if (snapshot.state === "Aborted" && (snapshot.commands.abort === null || snapshot.commands.abort.authority !== "signed")) throw new AimockReducerCorruptionError("Aborted lacks signed abort"); } else if (snapshot.terminal !== null) throw new AimockReducerCorruptionError("nonterminal has terminal proof");
}

function recordId(snapshot: AimockSnapshot, fact: AimockFact, suffix: string): string { return `aimock:${snapshot.actionId}:${snapshot.episode}:${snapshot.position.recordId}:${fact.factId}:${suffix}`; }
function armEqual(left: AimockArmReferences, right: AimockArmReferences): boolean { return jsonEqual(left, right); }
function providerEqual(left: AimockProviderIdentity | null, right: AimockProviderIdentity): boolean { return left !== null && jsonEqual(left, right); }
function factDetail(fact: AimockFact): string | null { return fact.diagnosticDetail ?? null; }
function commandAtCurrent(snapshot: AimockSnapshot, command: AimockCommandRef, signedOnly: boolean): boolean { return (!signedOnly || command.authority === "signed") && physicalPositionEqual(command.expectedPriorPosition, snapshot.position); }
function deathMatches(snapshot: AimockSnapshot, proof: AimockDeathProof): boolean {
  if (proof.actionId !== snapshot.actionId || proof.episode !== snapshot.episode || !physicalPositionEqual(proof.expectedPriorPosition, snapshot.position) || snapshot.arm === null || proof.boundClientRef !== snapshot.arm.boundClientRef || proof.clientBindingId !== snapshot.arm.clientBindingId) return false;
  if (proof.attempt === 0) return (snapshot.state === "Armed" || snapshot.state === "AbortAuthorized") && proof.handlerRef === null && proof.clientRef === null && proof.clientIncarnationRef === null && proof.handlerIncarnationRef === null && proof.lockedProviderIdentityDigest === null;
  const current = snapshot.attempts[proof.attempt - 1]; if (current === undefined || current.status !== "open" || proof.handlerRef !== current.handlerRef || proof.clientRef !== current.clientRef || proof.clientIncarnationRef !== current.clientIncarnationRef || proof.handlerIncarnationRef !== current.handlerIncarnationRef || proof.lockedProviderIdentityDigest !== current.providerIdentity.identityDigest) return false;
  return proof.attempt === current.attempt && proof.clientIncarnationRef !== null && proof.handlerIncarnationRef !== null;
}
function closureProof(fact: UpstreamFailedFact | ClientDeathFact | ServiceShutdownFact | CrashRecoveredFact | AuthorityRevokedFact, after: boolean): AimockTerminalProof {
  if (fact.kind === "ClientDeath") return { cause: after ? "ClientLostAfterDeliveryStarted" : "ClientLostBeforeDelivery", proofKind: "enrolled-death", proofRef: fact.proof.proofId };
  const suffix = after ? "AfterDeliveryStarted" : "BeforeDelivery"; if (fact.kind === "UpstreamFailed") return { cause: `UpstreamFailed${suffix}`, proofKind: "upstream-failure", proofRef: fact.proofRef }; if (fact.kind === "ServiceShutdown") return { cause: `ServiceShutdown${suffix}`, proofKind: "service-shutdown", proofRef: fact.proofRef }; if (fact.kind === "CrashRecovered") return { cause: `CrashRecovered${suffix}`, proofKind: "crash-recovery", proofRef: fact.proofRef }; return { cause: `AuthorityRevoked${suffix}`, proofKind: "authority-revocation", proofRef: fact.proofRef };
}
function isClosure(fact: AimockFact): fact is UpstreamFailedFact | ClientDeathFact | ServiceShutdownFact | CrashRecoveredFact | AuthorityRevokedFact { return fact.kind === "UpstreamFailed" || fact.kind === "ClientDeath" || fact.kind === "ServiceShutdown" || fact.kind === "CrashRecovered" || fact.kind === "AuthorityRevoked"; }
function validateFact(fact: AimockFact): void { ref(fact.factId, "factId"); if (fact.diagnosticDetail !== undefined && new TextEncoder().encode(fact.diagnosticDetail).byteLength > REF_MAX_BYTES) throw new AimockReducerCorruptionError("fact diagnosticDetail exceeds 512 UTF-8 bytes"); if (fact.kind === "ArmAuthorized") { validateArm(fact.arm, "ArmAuthorized.arm"); validateCommand(fact.command, "ArmAuthorized.command"); } else if (fact.kind === "InitialHandlerEntered") { validateArm(fact.arm, "InitialHandlerEntered.arm"); ref(fact.handlerRef, "handlerRef"); ref(fact.handlerIncarnationRef, "handlerIncarnationRef"); ref(fact.clientRef, "clientRef"); ref(fact.clientIncarnationRef, "clientIncarnationRef"); ref(fact.clientBindingId, "clientBindingId"); validateProvider(fact.providerIdentity, "providerIdentity"); } else if (fact.kind === "ReleaseAuthorized" || fact.kind === "AbortAuthorized") validateCommand(fact.command, `${fact.kind}.command`); else if (fact.kind === "CompleteAuthorizedAbort") { ref(fact.commandId, "commandId"); ref(fact.proofRef, "proofRef"); } else if (fact.kind === "OriginalHandlerReady") { ref(fact.handlerRef, "handlerRef"); ref(fact.handlerIncarnationRef, "handlerIncarnationRef"); ref(fact.clientRef, "clientRef"); ref(fact.clientIncarnationRef, "clientIncarnationRef"); validateProvider(fact.providerIdentity, "providerIdentity"); } else if (fact.kind === "C12ReplacementReady") { ref(fact.authorityEnvelopeRef, "authorityEnvelopeRef"); validatePosition(fact.expectedPriorPosition, fact.expectedPriorPosition.episodeState); ref(fact.clientBindingId, "clientBindingId"); ref(fact.handlerRef, "handlerRef"); ref(fact.handlerIncarnationRef, "handlerIncarnationRef"); ref(fact.clientRef, "clientRef"); ref(fact.clientIncarnationRef, "clientIncarnationRef"); validateProvider(fact.providerIdentity, "providerIdentity"); } else if (fact.kind === "ClientDeath") validateDeathProof(fact.proof, "deathProof"); else if (fact.kind === "ConfirmedResponseFlush") ref(fact.proofRef, "flushProof"); else if (fact.kind === "TransportAudit") ref(fact.auditRef, "auditRef"); else if (isClosure(fact)) ref(fact.proofRef, "closureProof"); }
function newAttempt(attempt: 1 | 2, fact: InitialHandlerEnteredFact | C12ReplacementReadyFact, providerIdentity: AimockProviderIdentity): AimockHandlerAttempt { return { attempt, handlerRef: fact.handlerRef, handlerIncarnationRef: fact.handlerIncarnationRef, clientRef: fact.clientRef, clientIncarnationRef: fact.clientIncarnationRef, clientBindingId: fact.kind === "InitialHandlerEntered" ? fact.clientBindingId : fact.clientBindingId, providerIdentity, status: "open", closedByRecordId: null, closedAtPosition: null, deathProof: null }; }
function makeIntent(snapshot: AimockSnapshot, fact: AimockFact, state: AimockState, kind: AimockDurableRecordIntent["kind"], fields: Record<string, unknown>): AimockDurableRecordIntent { const id = recordId(snapshot, fact, kind); const record = cloneFrozen({ schemaVersion: "chaos.aimock-episode-record/v2", recordId: id, actionId: snapshot.actionId, episode: snapshot.episode, factId: fact.factId, kind, state, ...fields }); return cloneFrozen({ recordId: id, targetStream: kind === "EpisodeInputRejected" ? AIMOCK_AUDIT_STREAM : AIMOCK_EPISODE_STREAM, kind, record, canonicalRecord: canonicalJson(record) }); }
function draft(snapshot: AimockSnapshot, changes: Partial<Omit<AimockSnapshot, "position">> & { state: AimockState }): AimockDraft { return cloneFrozen({ ...snapshot, ...changes, position: null }); }
function accepted(snapshot: AimockSnapshot, fact: AimockFact, changes: Partial<Omit<AimockSnapshot, "position">> & { state: AimockState }, kind: AimockDurableRecordIntent["kind"], fields: Record<string, unknown>): AimockReductionView { const intent = makeIntent(snapshot, fact, changes.state, kind, fields); return cloneFrozen({ nextDraft: draft(snapshot, changes), durableIntents: [intent], positionPlan: { kind: "advance", from: snapshot.position, recordId: intent.recordId, targetStream: intent.targetStream, state: changes.state } }); }
function rejected(snapshot: AimockSnapshot, fact: AimockFact, reason: string): AimockReductionView { const intent = makeIntent(snapshot, fact, snapshot.state, "EpisodeInputRejected", { reason, diagnosticDetail: factDetail(fact) }); return cloneFrozen({ nextDraft: draft(snapshot, { state: snapshot.state }), durableIntents: [intent], positionPlan: { kind: "unchanged", position: snapshot.position } }); }
function noOp(snapshot: AimockSnapshot): AimockReductionView { return cloneFrozen({ nextDraft: draft(snapshot, { state: snapshot.state }), durableIntents: [], positionPlan: { kind: "unchanged", position: snapshot.position } }); }
function closeAttempt(snapshot: AimockSnapshot, proof: AimockDeathProof, closedByRecordId: string): readonly AimockHandlerAttempt[] { return snapshot.attempts.map((attempt) => attempt.attempt === proof.attempt ? { ...attempt, status: "closed", closedByRecordId, closedAtPosition: null, deathProof: proof } : attempt); }

function reduceInternal(snapshot: AimockSnapshot, fact: AimockFact): AimockReductionView {
  if (snapshot.state === "NoEpisode") { if (fact.kind === "ServiceShutdown" || fact.kind === "CrashRecovered") return noOp(snapshot); if (fact.kind === "ArmAuthorized" && commandAtCurrent(snapshot, fact.command, false)) return accepted(snapshot, fact, { ...snapshot, state: "Armed", arm: fact.arm, commands: { arm: fact.command, release: null, abort: null }, diagnosticDetail: factDetail(fact) }, "EpisodeStateChanged", { arm: fact.arm, command: fact.command }); return rejected(snapshot, fact, "fact is not legal for NoEpisode"); }
  if (snapshot.state === "Armed") { if (fact.kind === "InitialHandlerEntered" && snapshot.arm !== null && armEqual(snapshot.arm, fact.arm) && fact.clientRef === snapshot.arm.boundClientRef && fact.clientBindingId === snapshot.arm.clientBindingId) { const attempt = newAttempt(1, fact, fact.providerIdentity); return accepted(snapshot, fact, { ...snapshot, state: "Held", lockedProviderIdentity: fact.providerIdentity, attempts: [attempt], commands: { ...snapshot.commands }, delivery: { attempt: null, watermark: null }, diagnosticDetail: factDetail(fact) }, "EpisodeStateChanged", { arm: fact.arm, providerIdentity: fact.providerIdentity, attempt }); } if (fact.kind === "AbortAuthorized" && commandAtCurrent(snapshot, fact.command, true)) return accepted(snapshot, fact, { ...snapshot, state: "AbortAuthorized", commands: { ...snapshot.commands, abort: fact.command }, diagnosticDetail: factDetail(fact) }, "EpisodeStateChanged", { command: fact.command }); if (isClosure(fact)) { if (fact.kind === "ClientDeath" && (!deathMatches(snapshot, fact.proof) || fact.proof.attempt !== 0)) return rejected(snapshot, fact, "death target does not match bound client before handler"); const terminal = closureProof(fact, false); return accepted(snapshot, fact, { ...snapshot, state: "Abandoned", terminal, diagnosticDetail: factDetail(fact) }, "EpisodeStateChanged", { terminal, closedAttempt: fact.kind === "ClientDeath" ? 0 : null }); } return rejected(snapshot, fact, "fact is not legal for Armed"); }
  if (snapshot.state === "Held") { if (fact.kind === "ReleaseAuthorized" && commandAtCurrent(snapshot, fact.command, false)) return accepted(snapshot, fact, { ...snapshot, state: "ReleaseAuthorized", commands: { ...snapshot.commands, release: fact.command }, diagnosticDetail: factDetail(fact) }, "EpisodeStateChanged", { command: fact.command }); if (fact.kind === "AbortAuthorized" && commandAtCurrent(snapshot, fact.command, true)) return accepted(snapshot, fact, { ...snapshot, state: "AbortAuthorized", commands: { ...snapshot.commands, abort: fact.command }, diagnosticDetail: factDetail(fact) }, "EpisodeStateChanged", { command: fact.command }); if (fact.kind === "ClientDeath") { if (!deathMatches(snapshot, fact.proof) || fact.proof.attempt !== 1) return rejected(snapshot, fact, "death target does not match current attempt"); if (snapshot.deathPolicy === "c12") { const intent = makeIntent(snapshot, fact, "Held", "HandlerAttemptClosed", { attempt: 1, closedAttempt: 1, proof: fact.proof }); const closed = closeAttempt(snapshot, fact.proof, intent.recordId); return cloneFrozen({ nextDraft: draft(snapshot, { ...snapshot, state: "Held", attempts: closed }), durableIntents: [intent], positionPlan: { kind: "advance", from: snapshot.position, recordId: intent.recordId, targetStream: intent.targetStream, state: "Held" } }); } const terminal = closureProof(fact, false); const intent = makeIntent(snapshot, fact, "Abandoned", "EpisodeStateChanged", { terminal, closedAttempt: 1 }); return cloneFrozen({ nextDraft: draft(snapshot, { ...snapshot, state: "Abandoned", attempts: closeAttempt(snapshot, fact.proof, intent.recordId), terminal, diagnosticDetail: factDetail(fact) }), durableIntents: [intent], positionPlan: { kind: "advance", from: snapshot.position, recordId: intent.recordId, targetStream: intent.targetStream, state: "Abandoned" } }); } if (isClosure(fact)) { const terminal = closureProof(fact, false); return accepted(snapshot, fact, { ...snapshot, state: "Abandoned", terminal, diagnosticDetail: factDetail(fact) }, "EpisodeStateChanged", { terminal }); } return rejected(snapshot, fact, "fact is not legal for Held"); }
  if (snapshot.state === "ReleaseAuthorized") { if (fact.kind === "AbortAuthorized" && commandAtCurrent(snapshot, fact.command, true)) return accepted(snapshot, fact, { ...snapshot, state: "AbortAuthorized", commands: { ...snapshot.commands, abort: fact.command }, diagnosticDetail: factDetail(fact) }, "EpisodeStateChanged", { command: fact.command }); if (fact.kind === "OriginalHandlerReady") { const current = snapshot.attempts[0]; if (current !== undefined && current.status === "open" && current.handlerRef === fact.handlerRef && current.handlerIncarnationRef === fact.handlerIncarnationRef && current.clientRef === fact.clientRef && current.clientIncarnationRef === fact.clientIncarnationRef && providerEqual(snapshot.lockedProviderIdentity, fact.providerIdentity)) { const watermark = { recordId: recordId(snapshot, fact, "EpisodeStateChanged"), stream: AIMOCK_EPISODE_STREAM, attempt: 1 as const }; return accepted(snapshot, fact, { ...snapshot, state: "DeliveryStarted", delivery: { attempt: 1, watermark }, diagnosticDetail: factDetail(fact) }, "EpisodeStateChanged", { attempt: 1, watermark }); } return rejected(snapshot, fact, "original handler identity/provider drift"); } if (fact.kind === "C12ReplacementReady") { const old = snapshot.attempts[0]; if (snapshot.deathPolicy !== "c12" || old === undefined || old.status !== "closed" || old.deathProof === null || old.closedAtPosition === null || snapshot.arm === null || fact.clientBindingId !== snapshot.arm.clientBindingId || !physicalPositionEqual(fact.expectedPriorPosition, snapshot.position) || fact.providerIdentity.identityDigest !== snapshot.lockedProviderIdentity?.identityDigest || fact.clientIncarnationRef === old.clientIncarnationRef || fact.handlerIncarnationRef === old.handlerIncarnationRef || !physicalPositionEqual(snapshot.commands.release?.expectedPriorPosition ?? snapshot.position, old.closedAtPosition) || fact.authorityEnvelopeRef.length === 0) return rejected(snapshot, fact, "replacement is not exactly eligible"); const watermark = { recordId: recordId(snapshot, fact, "EpisodeStateChanged"), stream: AIMOCK_EPISODE_STREAM, attempt: 2 as const }; const replacement = newAttempt(2, fact, fact.providerIdentity); return accepted(snapshot, fact, { ...snapshot, state: "DeliveryStarted", attempts: [old, replacement], delivery: { attempt: 2, watermark }, diagnosticDetail: factDetail(fact) }, "EpisodeStateChanged", { attempt: 2, watermark, replacement, authorityEnvelopeRef: fact.authorityEnvelopeRef }); } if (fact.kind === "ClientDeath") { if (!deathMatches(snapshot, fact.proof) || fact.proof.attempt !== 1) return rejected(snapshot, fact, "death target does not match current attempt"); if (snapshot.deathPolicy === "c12") { const intent = makeIntent(snapshot, fact, "ReleaseAuthorized", "HandlerAttemptClosed", { attempt: 1, closedAttempt: 1, proof: fact.proof }); return cloneFrozen({ nextDraft: draft(snapshot, { ...snapshot, state: "ReleaseAuthorized", attempts: closeAttempt(snapshot, fact.proof, intent.recordId) }), durableIntents: [intent], positionPlan: { kind: "advance", from: snapshot.position, recordId: intent.recordId, targetStream: intent.targetStream, state: "ReleaseAuthorized" } }); } const terminal = closureProof(fact, false); const intent = makeIntent(snapshot, fact, "Abandoned", "EpisodeStateChanged", { terminal, closedAttempt: 1 }); return cloneFrozen({ nextDraft: draft(snapshot, { ...snapshot, state: "Abandoned", attempts: closeAttempt(snapshot, fact.proof, intent.recordId), terminal, diagnosticDetail: factDetail(fact) }), durableIntents: [intent], positionPlan: { kind: "advance", from: snapshot.position, recordId: intent.recordId, targetStream: intent.targetStream, state: "Abandoned" } }); } if (isClosure(fact)) { const terminal = closureProof(fact, false); return accepted(snapshot, fact, { ...snapshot, state: "Abandoned", terminal, diagnosticDetail: factDetail(fact) }, "EpisodeStateChanged", { terminal }); } return rejected(snapshot, fact, "fact is not legal for ReleaseAuthorized"); }
  if (snapshot.state === "AbortAuthorized") { if (fact.kind === "CompleteAuthorizedAbort" && snapshot.commands.abort?.authority === "signed" && fact.commandId === snapshot.commands.abort.commandId) { const terminal = { cause: "SignedAbortBeforeDelivery" as const, proofKind: "signed-abort" as const, proofRef: fact.proofRef }; return accepted(snapshot, fact, { ...snapshot, state: "Aborted", terminal, diagnosticDetail: factDetail(fact) }, "EpisodeStateChanged", { terminal }); } if (isClosure(fact)) { if (fact.kind === "ClientDeath") { const current = fact.proof.attempt === 0 ? null : snapshot.attempts[fact.proof.attempt - 1]; if (!deathMatches(snapshot, fact.proof) || (fact.proof.attempt > 0 && (current == null || current.status !== "open"))) return rejected(snapshot, fact, "death target does not match current client in AbortAuthorized"); const terminal = { cause: "SignedAbortBeforeDelivery" as const, proofKind: "signed-abort" as const, proofRef: snapshot.commands.abort?.authorityRef ?? "" }; const intent = makeIntent(snapshot, fact, "Aborted", "EpisodeStateChanged", { terminal, closedAttempt: fact.proof.attempt || null }); return cloneFrozen({ nextDraft: draft(snapshot, { ...snapshot, state: "Aborted", attempts: fact.proof.attempt > 0 ? closeAttempt(snapshot, fact.proof, intent.recordId) : snapshot.attempts, terminal, diagnosticDetail: factDetail(fact) }), durableIntents: [intent], positionPlan: { kind: "advance", from: snapshot.position, recordId: intent.recordId, targetStream: intent.targetStream, state: "Aborted" } }); } return accepted(snapshot, fact, { ...snapshot, state: "Aborted", terminal: { cause: "SignedAbortBeforeDelivery", proofKind: "signed-abort", proofRef: snapshot.commands.abort?.authorityRef ?? "" }, diagnosticDetail: factDetail(fact) }, "EpisodeStateChanged", { terminal: { cause: "SignedAbortBeforeDelivery", proofKind: "signed-abort", proofRef: snapshot.commands.abort?.authorityRef ?? "" } }); } return rejected(snapshot, fact, "fact is not legal for AbortAuthorized"); }
  if (snapshot.state === "DeliveryStarted") { if (fact.kind === "ConfirmedResponseFlush" && snapshot.delivery.attempt === fact.attempt) { const terminal = { cause: "ResponseFlushed" as const, proofKind: "response-flush" as const, proofRef: fact.proofRef }; return accepted(snapshot, fact, { ...snapshot, state: "Delivered", terminal, diagnosticDetail: factDetail(fact) }, "EpisodeStateChanged", { terminal }); } if (isClosure(fact)) { if (fact.kind === "ClientDeath" && (!deathMatches(snapshot, fact.proof) || fact.proof.attempt !== snapshot.delivery.attempt)) return rejected(snapshot, fact, "death target does not match delivery attempt"); const terminal = closureProof(fact, true); const intent = makeIntent(snapshot, fact, "DeliveryAmbiguous", "EpisodeStateChanged", { terminal, closedAttempt: fact.kind === "ClientDeath" ? fact.proof.attempt : null }); return cloneFrozen({ nextDraft: draft(snapshot, { ...snapshot, state: "DeliveryAmbiguous", attempts: fact.kind === "ClientDeath" ? closeAttempt(snapshot, fact.proof, intent.recordId) : snapshot.attempts, terminal, diagnosticDetail: factDetail(fact) }), durableIntents: [intent], positionPlan: { kind: "advance", from: snapshot.position, recordId: intent.recordId, targetStream: intent.targetStream, state: "DeliveryAmbiguous" } }); } return rejected(snapshot, fact, "fact is not legal for DeliveryStarted"); }
  return rejected(snapshot, fact, "terminal states are immutable");
}

export function reduceAimock(snapshot: AimockSnapshot, fact: AimockFact): AimockReduction {
  validateAimockSnapshot(snapshot);
  validateFact(fact);
  const view = reduceInternal(cloneFrozen(snapshot), cloneFrozen(fact));
  const token = Object.freeze({});
  reductionViews.set(token, view);
  return token as AimockReduction;
}

function readReduction(reduction: AimockReduction): AimockReductionView {
  if (reduction === null || typeof reduction !== "object") throw new AimockAppendReceiptError("reduction is not an issued plan token");
  const view = reductionViews.get(reduction);
  if (view === undefined) throw new AimockAppendReceiptError("reduction is not an issued plan token");
  return view;
}

export function inspectAimockReduction(reduction: AimockReduction): AimockReductionView {
  return cloneFrozen(readReduction(reduction));
}

function appendRecordWithoutJournalFields(record: Readonly<Record<string, unknown>>): Record<string, unknown> { const { seq: _seq, at: _at, ...fields } = record; return fields; }
function durablePositionEqual(left: AimockPosition, right: DurableJournalAppendResult["position"]): boolean {
  return jsonEqual(left.fileIdentity, right.fileIdentity) && left.sequence === right.sequence && left.startOffset === String(right.startOffset) && left.endOffset === String(right.endOffset) && left.framedLength === right.framedLength && left.frameDigest === right.frameDigest && left.headDigest === right.headDigest;
}
function verifyReceipt(intent: AimockDurableRecordIntent, receipt: AimockAppendReceipt): void {
  let append: DurableJournalAppendResult;
  try { append = assertFsyncConfirmedDurableAppendResult(receipt.append); } catch { throw new AimockAppendReceiptError("append result is not an issued fsync-confirmed result"); }
  if (receipt.targetStream !== intent.targetStream) throw new AimockAppendReceiptError("wrong target stream");
  if (append.record.recordId !== intent.recordId || append.record.kind !== intent.kind || append.record.seq !== append.position.sequence) throw new AimockAppendReceiptError("wrong record id, kind, or sequence");
  if (canonicalJson(appendRecordWithoutJournalFields(append.record)) !== intent.canonicalRecord) throw new AimockAppendReceiptError("persisted record fields differ from the intent");
  if (!durablePositionEqual(receipt.position, append.position)) throw new AimockAppendReceiptError("physical position differs from durable append result");
  validatePosition(receipt.position, receipt.position.episodeState);
  if (receipt.position.recordId !== intent.recordId) throw new AimockAppendReceiptError("physical position has the wrong record id");
}
function readyEffects(snapshot: AimockSnapshot, intent: AimockDurableRecordIntent, position: AimockPosition): readonly AimockReadyEffect[] {
  const requestedAttempt = typeof intent.record.attempt === "number" && intent.record.attempt > 0 ? intent.record.attempt as 1 | 2 : null;
  const attempt = requestedAttempt ?? snapshot.delivery.attempt ?? snapshot.attempts.find((item) => item.status === "open")?.attempt;
  if (attempt === undefined) return [];
  if (String(intent.record.state) === "DeliveryStarted") return cloneFrozen([{
    kind: "DeliverResponseAttempt",
    effectId: `${intent.recordId}:deliver`,
    requiresRecordId: intent.recordId,
    requiresPosition: position,
    attempt,
    scriptRef: snapshot.arm?.scriptRef,
    scriptDigest: snapshot.arm?.scriptDigest,
    providerIdentity: snapshot.lockedProviderIdentity ?? undefined,
  }]);
  const close = intent.kind === "HandlerAttemptClosed" || (intent.kind === "EpisodeStateChanged" && (String(intent.record.state) === "Abandoned" || String(intent.record.state) === "Aborted" || String(intent.record.state) === "DeliveryAmbiguous"));
  return close ? cloneFrozen([{ kind: "CloseHandlerAttempt", effectId: `${intent.recordId}:close`, requiresRecordId: intent.recordId, attempt, requiresPosition: position }]) : [];
}

export function materializeAimockReduction(reduction: AimockReduction, receipts: readonly AimockAppendReceipt[]): AimockMaterializedCommit {
  const view = readReduction(reduction);
  if (receipts.length !== view.durableIntents.length) throw new AimockAppendReceiptError("missing or extra append receipt");
  for (const [index, intent] of view.durableIntents.entries()) {
    const receipt = receipts[index];
    if (receipt === undefined) throw new AimockAppendReceiptError("missing append receipt");
    verifyReceipt(intent, receipt);
  }
  if (view.durableIntents.length === 0) {
    if (view.positionPlan.kind !== "unchanged") throw new AimockAppendReceiptError("empty reduction cannot advance position");
    const materialized: AimockMaterializedCommitView = { snapshot: { ...view.nextDraft, position: view.positionPlan.position } as AimockSnapshot, readyEffects: [] };
    const token = Object.freeze({});
    materializedCommitViews.set(token, cloneFrozen(materialized));
    return token as AimockMaterializedCommit;
  }
  const intent = view.durableIntents[0];
  const receipt = receipts[0];
  if (intent === undefined || receipt === undefined) throw new AimockAppendReceiptError("missing ordered append");
  const prior = view.positionPlan.kind === "unchanged" ? view.positionPlan.position : view.positionPlan.from;
  if (intent.kind === "EpisodeInputRejected") {
    if (receipt.position.journalId !== AIMOCK_AUDIT_STREAM || receipt.position.stream !== AIMOCK_AUDIT_STREAM || receipt.position.episodeState !== prior.episodeState) throw new AimockAppendReceiptError("audit receipt is not from the audit journal");
    const materialized: AimockMaterializedCommitView = { snapshot: { ...view.nextDraft, position: prior } as AimockSnapshot, readyEffects: [] };
    const token = Object.freeze({});
    materializedCommitViews.set(token, cloneFrozen(materialized));
    return token as AimockMaterializedCommit;
  }
  if (receipt.position.journalId !== prior.journalId || receipt.position.fileIdentity.device !== prior.fileIdentity.device || receipt.position.fileIdentity.inode !== prior.fileIdentity.inode || receipt.position.sequence !== prior.sequence + 1 || receipt.position.startOffset !== prior.endOffset || receipt.position.episodeState !== view.nextDraft.state || receipt.position.stream !== AIMOCK_EPISODE_STREAM || receipt.position.framedLength <= 0 || receipt.position.frameDigest === ZERO_SHA256 || receipt.position.headDigest === ZERO_SHA256) throw new AimockAppendReceiptError("episode append has a noncontiguous or wrong state position");
  let attempts = view.nextDraft.attempts;
  const closedAttempt = intent.record.closedAttempt;
  if (typeof closedAttempt === "number" && closedAttempt > 0) attempts = attempts.map((attempt) => attempt.attempt === closedAttempt ? { ...attempt, closedAtPosition: receipt.position } : attempt);
  const position: AimockPosition = { ...receipt.position, recordId: intent.recordId, stream: receipt.targetStream };
  const snapshot: AimockSnapshot = { ...view.nextDraft, attempts, position } as AimockSnapshot;
  validateAimockSnapshot(snapshot);
  const materialized: AimockMaterializedCommitView = { snapshot, readyEffects: readyEffects(snapshot, intent, position) };
  const token = Object.freeze({});
  materializedCommitViews.set(token, cloneFrozen(materialized));
  return token as AimockMaterializedCommit;
}

export function inspectAimockMaterializedCommit(commit: AimockMaterializedCommit): AimockMaterializedCommitView {
  if (commit === null || typeof commit !== "object") throw new AimockAppendReceiptError("materialized commit is not an issued token");
  const view = materializedCommitViews.get(commit);
  if (view === undefined) throw new AimockAppendReceiptError("materialized commit is not an issued token");
  return cloneFrozen(view);
}
