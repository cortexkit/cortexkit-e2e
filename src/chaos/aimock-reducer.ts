import { CHAOS_AIMOCK_EPISODE_JOURNAL_ID, type ChaosAimockJournalPosition } from "./schema.js";

export const AIMOCK_EPISODE_STREAM = CHAOS_AIMOCK_EPISODE_JOURNAL_ID;
export const AIMOCK_STATES = ["NoEpisode", "Armed", "Held", "ReleaseAuthorized", "AbortAuthorized", "DeliveryStarted", "Delivered", "Aborted", "Abandoned", "DeliveryAmbiguous"] as const;
export type AimockState = (typeof AIMOCK_STATES)[number];
export const AIMOCK_TERMINAL_STATES = ["Delivered", "Aborted", "Abandoned", "DeliveryAmbiguous"] as const;
export type AimockTerminalState = (typeof AIMOCK_TERMINAL_STATES)[number];
export type AimockDeathPolicy = "ordinary" | "c12";
export type AimockTerminalCause = "ResponseFlushed" | "SignedAbortBeforeDelivery" | "UpstreamFailedBeforeDelivery" | "ClientLostBeforeDelivery" | "ServiceShutdownBeforeDelivery" | "CrashRecoveredBeforeDelivery" | "AuthorityRevokedBeforeDelivery" | "UpstreamFailedAfterDeliveryStarted" | "ClientLostAfterDeliveryStarted" | "ServiceShutdownAfterDeliveryStarted" | "CrashRecoveredAfterDeliveryStarted" | "AuthorityRevokedAfterDeliveryStarted";

const ZERO_SHA256 = "0".repeat(64);
const SHA256 = /^[0-9a-f]{64}$/;
const MAX_REF_BYTES = 512;

declare const REDUCTION_TOKEN: unique symbol;

export interface AimockPosition extends ChaosAimockJournalPosition {
  readonly journalId: typeof AIMOCK_EPISODE_STREAM;
  readonly recordId: string;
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
  readonly authorityRef: string;
  readonly expectedPriorPosition: AimockPosition;
}

export interface AimockDeathProof {
  readonly proofId: string;
  readonly proofDigest: string;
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
  readonly processRef: string | null;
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
  readonly processRef: string;
  readonly clientIncarnationRef: string;
  readonly clientBindingId: string;
  readonly providerIdentity: AimockProviderIdentity;
  readonly status: "open" | "closed";
  readonly closedByRecordId: string | null;
  readonly closedAtPosition: AimockPosition | null;
  readonly deathProof: AimockDeathProof | null;
}

export interface AimockDeliveryWatermark { readonly recordId: string; readonly position: AimockPosition; readonly attempt: 1 | 2; }
export interface AimockDeliveryState { readonly attempt: 1 | 2 | null; readonly watermark: AimockDeliveryWatermark | null; }
export interface AimockPendingPosition { readonly kind: "pending-position"; readonly recordId: string; readonly episodeState: AimockState; readonly expectedSequence: number; }
export interface AimockPendingWatermark { readonly kind: "pending-watermark"; readonly recordId: string; readonly position: AimockPendingPosition; readonly attempt: 1 | 2; }
export type AimockDraftPosition = AimockPosition | AimockPendingPosition;
export type AimockDraftWatermark = AimockDeliveryWatermark | AimockPendingWatermark;
export interface AimockDraftAttempt extends Omit<AimockHandlerAttempt, "closedAtPosition"> { readonly closedAtPosition: AimockPosition | AimockPendingPosition | null; }
export interface AimockDraftDeliveryState { readonly attempt: 1 | 2 | null; readonly watermark: AimockDraftWatermark | null; }
export type AimockTerminalProofKind = "response-flush" | "signed-abort" | "enrolled-death" | "upstream-failure" | "service-shutdown" | "crash-recovery" | "authority-revocation";
export interface AimockTerminalProof { readonly cause: AimockTerminalCause; readonly proofKind: AimockTerminalProofKind; readonly proofRef: string; }
export interface AimockCommandRefs { readonly arm: AimockCommandRef | null; readonly release: AimockCommandRef | null; readonly abort: AimockCommandRef | null; }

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
export interface AimockDraft extends Omit<AimockSnapshot, "position" | "attempts" | "delivery"> { readonly position: AimockDraftPosition; readonly attempts: readonly AimockDraftAttempt[]; readonly delivery: AimockDraftDeliveryState; }

interface FactBase { readonly factId: string; readonly diagnosticDetail?: string; }
export interface ArmAuthorizedFact extends FactBase { readonly kind: "ArmAuthorized"; readonly command: AimockCommandRef; readonly arm: AimockArmReferences; }
export interface InitialHandlerEnteredFact extends FactBase { readonly kind: "InitialHandlerEntered"; readonly arm: AimockArmReferences; readonly handlerRef: string; readonly handlerIncarnationRef: string; readonly clientRef: string; readonly processRef: string; readonly clientIncarnationRef: string; readonly clientBindingId: string; readonly providerIdentity: AimockProviderIdentity; }
export interface ReleaseAuthorizedFact extends FactBase { readonly kind: "ReleaseAuthorized"; readonly command: AimockCommandRef; }
export interface AbortAuthorizedFact extends FactBase { readonly kind: "AbortAuthorized"; readonly command: AimockCommandRef; }
export interface CompleteAuthorizedAbortFact extends FactBase { readonly kind: "CompleteAuthorizedAbort"; readonly commandId: string; }
export interface OriginalHandlerReadyFact extends FactBase { readonly kind: "OriginalHandlerReady"; readonly attempt: 1; readonly handlerRef: string; readonly handlerIncarnationRef: string; readonly clientRef: string; readonly processRef: string; readonly clientIncarnationRef: string; readonly clientBindingId: string; readonly providerIdentity: AimockProviderIdentity; }
export interface C12ReplacementReadyFact extends FactBase { readonly kind: "C12ReplacementReady"; readonly authorityEnvelopeRef: string; readonly authorityEnvelopeDigest: string; readonly expectedPriorPosition: AimockPosition; readonly clientBindingId: string; readonly oldAttempt: 1; readonly oldHandlerRef: string; readonly oldHandlerIncarnationRef: string; readonly oldClientRef: string; readonly oldProcessRef: string; readonly oldClientIncarnationRef: string; readonly oldDeathProofRef: string; readonly oldDeathProofDigest: string; readonly providerIdentity: AimockProviderIdentity; readonly replacementAttempt: 2; readonly handlerRef: string; readonly handlerIncarnationRef: string; readonly clientRef: string; readonly processRef: string; readonly clientIncarnationRef: string; }
export interface ClientDeathFact extends FactBase { readonly kind: "ClientDeath"; readonly proof: AimockDeathProof; }
export interface UpstreamFailedFact extends FactBase { readonly kind: "UpstreamFailed"; readonly proofRef: string; }
export interface ServiceShutdownFact extends FactBase { readonly kind: "ServiceShutdown"; readonly proofRef: string; }
export interface CrashRecoveredFact extends FactBase { readonly kind: "CrashRecovered"; readonly proofRef: string; }
export interface AuthorityRevokedFact extends FactBase { readonly kind: "AuthorityRevoked"; readonly proofRef: string; }
export interface ConfirmedResponseFlushFact extends FactBase { readonly kind: "ConfirmedResponseFlush"; readonly attempt: 1 | 2; readonly proofRef: string; }
export interface TransportAuditFact extends FactBase { readonly kind: "TransportAudit"; readonly transport: "TcpReset" | "HttpClose" | "SocketEof" | "Timeout"; readonly auditRef: string; }
export type AimockFact = ArmAuthorizedFact | InitialHandlerEnteredFact | ReleaseAuthorizedFact | AbortAuthorizedFact | CompleteAuthorizedAbortFact | OriginalHandlerReadyFact | C12ReplacementReadyFact | ClientDeathFact | UpstreamFailedFact | ServiceShutdownFact | CrashRecoveredFact | AuthorityRevokedFact | ConfirmedResponseFlushFact | TransportAuditFact;

export type AimockRecordClass = "episode" | "audit";
export interface AimockRecordIntent { readonly recordId: string; readonly recordClass: AimockRecordClass; readonly canonicalRecord: string; readonly record: Readonly<Record<string, unknown>>; }
export type AimockEffectIntent = { readonly kind: "deliver-response-attempt"; readonly attempt: 1 | 2; readonly scriptRef: string; readonly scriptDigest: string; readonly providerIdentity: AimockProviderIdentity } | { readonly kind: "close-handler-attempt"; readonly attempt: 1 | 2 };
export interface AimockReductionView { readonly nextDraft: AimockDraft; readonly recordIntent: AimockRecordIntent | null; readonly expectedPriorPosition: AimockPosition; readonly effectIntent: AimockEffectIntent | null; }
export interface AimockReduction { readonly [REDUCTION_TOKEN]: true; }

const reductionViews = new WeakMap<object, AimockReductionView>();
export class AimockReducerCorruptionError extends Error { constructor(reason: string) { super(`chaos aimock reducer corruption: ${reason}`); this.name = "AimockReducerCorruptionError"; } }

function canonicalJson(value: unknown): string { if (value === null || typeof value === "string" || typeof value === "boolean") return JSON.stringify(value); if (typeof value === "number") { if (!Number.isFinite(value)) throw new AimockReducerCorruptionError("canonical JSON rejects non-finite numbers"); return JSON.stringify(value); } if (value === undefined || typeof value === "bigint" || typeof value === "function" || typeof value === "symbol") throw new AimockReducerCorruptionError("canonical JSON rejects unsupported value"); if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`; if (!isRecord(value)) throw new AimockReducerCorruptionError("canonical JSON rejects value"); return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`; }
function cloneFrozen<T>(value: T): T { const copy = structuredClone(value); const freeze = (current: unknown): void => { if (current === null || typeof current !== "object" || Object.isFrozen(current)) return; for (const child of Object.values(current)) freeze(child); Object.freeze(current); }; freeze(copy); return copy; }
function isRecord(value: unknown): value is Record<string, unknown> { return value !== null && typeof value === "object" && !Array.isArray(value); }
function exact(value: unknown, label: string, keys: readonly string[]): void { if (!isRecord(value)) throw new AimockReducerCorruptionError(`${label} is not an object`); const allowed = new Set(keys); for (const key of Object.keys(value)) if (!allowed.has(key)) throw new AimockReducerCorruptionError(`${label} has unknown field ${key}`); }
function ref(value: unknown, label: string): asserts value is string { if (typeof value !== "string" || value.length === 0 || new TextEncoder().encode(value).byteLength > MAX_REF_BYTES) throw new AimockReducerCorruptionError(`${label} is invalid`); }
function sha(value: unknown, label: string): asserts value is string { ref(value, label); if (!SHA256.test(value)) throw new AimockReducerCorruptionError(`${label} is not lowercase sha256`); }
function integer(value: unknown, label: string, minimum = 0): asserts value is number { if (typeof value !== "number" || !Number.isSafeInteger(value) || value < minimum) throw new AimockReducerCorruptionError(`${label} is invalid`); }
function equal(left: unknown, right: unknown): boolean { return canonicalJson(left) === canonicalJson(right); }
function providerIdentityEqual(left: AimockProviderIdentity | null, right: AimockProviderIdentity): boolean { return left !== null && equal(left, right); }
function pendingPosition(snapshot: AimockSnapshot, recordId: string, episodeState: AimockState): AimockPendingPosition { return { kind: "pending-position", recordId, episodeState, expectedSequence: snapshot.position.sequence + 1 }; }
function pendingWatermark(recordId: string, attempt: 1 | 2, position: AimockPendingPosition): AimockPendingWatermark { return { kind: "pending-watermark", recordId, position, attempt }; }

function validatePosition(position: AimockPosition, expectedState?: AimockState): void {
  exact(position, "position", ["journalId", "recordId", "sequence", "episodeState", "fileIdentity", "startOffset", "endOffset", "framedLength", "frameDigest", "headDigest"]);
  if (position.journalId !== AIMOCK_EPISODE_STREAM) throw new AimockReducerCorruptionError("position is not the episode journal");
  ref(position.recordId, "position.recordId"); integer(position.sequence, "position.sequence");
  exact(position.fileIdentity, "position.fileIdentity", ["device", "inode"]);
  for (const value of [position.fileIdentity.device, position.fileIdentity.inode, position.startOffset, position.endOffset]) { if (typeof value !== "string" || !/^(0|[1-9][0-9]*)$/.test(value) || BigInt(value) > ((1n << 64n) - 1n)) throw new AimockReducerCorruptionError("position integer field is not canonical u64"); }
  integer(position.framedLength, "position.framedLength"); if (BigInt(position.framedLength) > ((1n << 64n) - 1n)) throw new AimockReducerCorruptionError("position frame length exceeds u64");
  sha(position.frameDigest, "position.frameDigest"); sha(position.headDigest, "position.headDigest");
  if (!AIMOCK_STATES.includes(position.episodeState)) throw new AimockReducerCorruptionError("position state is invalid");
  if (expectedState !== undefined && position.episodeState !== expectedState) throw new AimockReducerCorruptionError("position state disagrees with snapshot");
  const start = BigInt(position.startOffset); const end = BigInt(position.endOffset);
  if (end < start || end - start !== BigInt(position.framedLength)) throw new AimockReducerCorruptionError("position offsets disagree with frame length");
  if (position.sequence === 0) { if (position.recordId !== "genesis" || position.episodeState !== "NoEpisode" || position.startOffset !== "0" || position.endOffset !== "0" || position.framedLength !== 0 || position.frameDigest !== ZERO_SHA256 || position.headDigest !== ZERO_SHA256) throw new AimockReducerCorruptionError("genesis position is malformed"); }
  else if (position.recordId === "genesis" || position.framedLength <= 0 || position.frameDigest === ZERO_SHA256 || position.headDigest === ZERO_SHA256) throw new AimockReducerCorruptionError("non-genesis position is malformed");
}
function validateProvider(value: AimockProviderIdentity, label: string): void { exact(value, label, ["method", "target", "normalizedHeadersDigest", "bodyDigest", "identityDigest"]); ref(value.method, `${label}.method`); ref(value.target, `${label}.target`); sha(value.normalizedHeadersDigest, `${label}.normalizedHeadersDigest`); sha(value.bodyDigest, `${label}.bodyDigest`); sha(value.identityDigest, `${label}.identityDigest`); }
function validateArm(value: AimockArmReferences, label: string): void { exact(value, label, ["matcherRef", "matcherDigest", "scriptRef", "scriptDigest", "boundClientRef", "clientBindingId"]); ref(value.matcherRef, `${label}.matcherRef`); sha(value.matcherDigest, `${label}.matcherDigest`); ref(value.scriptRef, `${label}.scriptRef`); sha(value.scriptDigest, `${label}.scriptDigest`); ref(value.boundClientRef, `${label}.boundClientRef`); ref(value.clientBindingId, `${label}.clientBindingId`); }
function validateCommand(value: AimockCommandRef, label: string): void { exact(value, label, ["commandId", "authorityRef", "expectedPriorPosition"]); ref(value.commandId, `${label}.commandId`); ref(value.authorityRef, `${label}.authorityRef`); validatePosition(value.expectedPriorPosition); }
function validateProof(value: AimockDeathProof): void { exact(value, "deathProof", ["proofId", "proofDigest", "enrollmentId", "witnessRef", "outcome", "actionId", "episode", "expectedPriorPosition", "boundClientRef", "clientBindingId", "handlerRef", "clientRef", "processRef", "clientIncarnationRef", "handlerIncarnationRef", "lockedProviderIdentityDigest", "attempt"]); ref(value.proofId, "proofId"); sha(value.proofDigest, "proofDigest"); ref(value.enrollmentId, "enrollmentId"); ref(value.witnessRef, "witnessRef"); if (value.outcome !== "conclusive-death") throw new AimockReducerCorruptionError("death outcome is invalid"); ref(value.actionId, "death.actionId"); integer(value.episode, "death.episode", 1); validatePosition(value.expectedPriorPosition); ref(value.boundClientRef, "death.boundClientRef"); ref(value.clientBindingId, "death.clientBindingId"); if (![0, 1, 2].includes(value.attempt)) throw new AimockReducerCorruptionError("death attempt is invalid"); for (const item of [value.handlerRef, value.clientRef, value.processRef, value.clientIncarnationRef, value.handlerIncarnationRef]) if (item !== null) ref(item, "death identity"); if (value.lockedProviderIdentityDigest !== null) sha(value.lockedProviderIdentityDigest, "death.providerDigest"); }
const TERMINAL_CAUSES: Readonly<Record<AimockTerminalState, readonly AimockTerminalCause[]>> = { Delivered: ["ResponseFlushed"], Aborted: ["SignedAbortBeforeDelivery"], Abandoned: ["UpstreamFailedBeforeDelivery", "ClientLostBeforeDelivery", "ServiceShutdownBeforeDelivery", "CrashRecoveredBeforeDelivery", "AuthorityRevokedBeforeDelivery"], DeliveryAmbiguous: ["UpstreamFailedAfterDeliveryStarted", "ClientLostAfterDeliveryStarted", "ServiceShutdownAfterDeliveryStarted", "CrashRecoveredAfterDeliveryStarted", "AuthorityRevokedAfterDeliveryStarted"] };
const PROOF_KIND: Readonly<Record<AimockTerminalCause, AimockTerminalProofKind>> = { ResponseFlushed: "response-flush", SignedAbortBeforeDelivery: "signed-abort", UpstreamFailedBeforeDelivery: "upstream-failure", ClientLostBeforeDelivery: "enrolled-death", ServiceShutdownBeforeDelivery: "service-shutdown", CrashRecoveredBeforeDelivery: "crash-recovery", AuthorityRevokedBeforeDelivery: "authority-revocation", UpstreamFailedAfterDeliveryStarted: "upstream-failure", ClientLostAfterDeliveryStarted: "enrolled-death", ServiceShutdownAfterDeliveryStarted: "service-shutdown", CrashRecoveredAfterDeliveryStarted: "crash-recovery", AuthorityRevokedAfterDeliveryStarted: "authority-revocation" };
function validateTerminal(value: AimockTerminalProof, snapshot: AimockSnapshot): void { exact(value, "terminal", ["cause", "proofKind", "proofRef"]); ref(value.proofRef, "terminal.proofRef"); if (!TERMINAL_CAUSES[snapshot.state as AimockTerminalState]?.includes(value.cause) || PROOF_KIND[value.cause] !== value.proofKind) throw new AimockReducerCorruptionError("terminal cause and proof kind disagree"); if (snapshot.state === "Aborted" && (snapshot.commands.abort === null || value.proofRef !== snapshot.commands.abort.authorityRef)) throw new AimockReducerCorruptionError("Aborted proof is not the durable abort authority"); if (value.cause === "ClientLostAfterDeliveryStarted") { const attempt = snapshot.delivery.attempt === null ? undefined : snapshot.attempts[snapshot.delivery.attempt - 1]; if (attempt?.deathProof === null || attempt?.deathProof === undefined || attempt.deathProof.proofId !== value.proofRef) throw new AimockReducerCorruptionError("post-start terminal death proof does not match selected delivery attempt"); } else if (value.cause === "ClientLostBeforeDelivery") { const closed = snapshot.attempts.filter((attempt) => attempt.deathProof !== null); if (closed.length > 1 || (closed.length === 1 && closed[0]?.deathProof?.proofId !== value.proofRef)) throw new AimockReducerCorruptionError("before-delivery terminal death proof is ambiguous or mismatched"); } }
function validateAttempt(value: AimockHandlerAttempt, index: number, snapshot: AimockSnapshot): void {
  exact(value, "attempt", ["attempt", "handlerRef", "handlerIncarnationRef", "clientRef", "processRef", "clientIncarnationRef", "clientBindingId", "providerIdentity", "status", "closedByRecordId", "closedAtPosition", "deathProof"]);
  if (value.attempt !== index + 1 || (value.attempt === 2 && snapshot.deathPolicy !== "c12")) throw new AimockReducerCorruptionError("attempt ordinals are invalid");
  for (const item of [value.handlerRef, value.handlerIncarnationRef, value.clientRef, value.processRef, value.clientIncarnationRef, value.clientBindingId]) ref(item, "attempt identity");
  validateProvider(value.providerIdentity, "attempt.providerIdentity");
  if (value.status !== "open" && value.status !== "closed") throw new AimockReducerCorruptionError("attempt status is invalid");
  if (value.status === "open" && (value.closedByRecordId !== null || value.closedAtPosition !== null || value.deathProof !== null)) throw new AimockReducerCorruptionError("open attempt has closure data");
  if (value.status === "closed") {
    ref(value.closedByRecordId, "closedByRecordId");
    if (value.closedAtPosition === null || value.deathProof === null) throw new AimockReducerCorruptionError("closed attempt lacks death data");
    validatePosition(value.closedAtPosition);
    validateProof(value.deathProof);
    if (snapshot.arm === null || value.deathProof.actionId !== snapshot.actionId || value.deathProof.episode !== snapshot.episode || value.deathProof.boundClientRef !== snapshot.arm.boundClientRef || value.deathProof.clientBindingId !== snapshot.arm.clientBindingId || value.deathProof.handlerRef !== value.handlerRef || value.deathProof.clientRef !== value.clientRef || value.deathProof.processRef !== value.processRef || value.deathProof.clientIncarnationRef !== value.clientIncarnationRef || value.deathProof.handlerIncarnationRef !== value.handlerIncarnationRef || value.deathProof.lockedProviderIdentityDigest !== value.providerIdentity.identityDigest) throw new AimockReducerCorruptionError("closed death proof does not match its attempt and snapshot");
    const prior = value.deathProof.expectedPriorPosition;
    if (value.deathProof.attempt !== value.attempt || value.closedAtPosition.recordId !== value.closedByRecordId || value.closedAtPosition.sequence !== prior.sequence + 1 || value.closedAtPosition.journalId !== prior.journalId || value.closedAtPosition.fileIdentity.device !== prior.fileIdentity.device || value.closedAtPosition.fileIdentity.inode !== prior.fileIdentity.inode || value.closedAtPosition.startOffset !== prior.endOffset) throw new AimockReducerCorruptionError("closed attempt is not the exact contiguous death append");
  }
  if (snapshot.lockedProviderIdentity === null || !equal(snapshot.lockedProviderIdentity, value.providerIdentity)) throw new AimockReducerCorruptionError("provider identity drift");
}

export function validateAimockSnapshot(snapshot: AimockSnapshot): void {
  exact(snapshot, "snapshot", ["actionId", "episode", "scenarioId", "universe", "deathPolicy", "state", "position", "arm", "lockedProviderIdentity", "attempts", "commands", "delivery", "terminal", "diagnosticDetail"]);
  ref(snapshot.actionId, "actionId"); integer(snapshot.episode, "episode", 1); ref(snapshot.scenarioId, "scenarioId"); integer(snapshot.universe, "universe"); if (!AIMOCK_STATES.includes(snapshot.state)) throw new AimockReducerCorruptionError("state is invalid"); if (snapshot.deathPolicy !== "ordinary" && snapshot.deathPolicy !== "c12") throw new AimockReducerCorruptionError("death policy is invalid"); validatePosition(snapshot.position, snapshot.state); if (snapshot.diagnosticDetail !== null) ref(snapshot.diagnosticDetail, "diagnosticDetail");
  if (!Array.isArray(snapshot.attempts) || snapshot.attempts.length > 2) throw new AimockReducerCorruptionError("attempt list is invalid"); for (const [index, attempt] of snapshot.attempts.entries()) validateAttempt(attempt, index, snapshot);
  exact(snapshot.commands, "commands", ["arm", "release", "abort"]); for (const command of [snapshot.commands.arm, snapshot.commands.release, snapshot.commands.abort]) if (command !== null) validateCommand(command, "command");
  exact(snapshot.delivery, "delivery", ["attempt", "watermark"]); if (snapshot.delivery.attempt !== null && snapshot.delivery.attempt !== 1 && snapshot.delivery.attempt !== 2) throw new AimockReducerCorruptionError("delivery attempt is invalid"); if (snapshot.delivery.watermark !== null) { exact(snapshot.delivery.watermark, "watermark", ["recordId", "position", "attempt"]); ref(snapshot.delivery.watermark.recordId, "watermark.recordId"); validatePosition(snapshot.delivery.watermark.position, "DeliveryStarted"); if (snapshot.delivery.watermark.recordId !== snapshot.delivery.watermark.position.recordId || snapshot.delivery.attempt !== snapshot.delivery.watermark.attempt) throw new AimockReducerCorruptionError("watermark attempt disagrees"); } else if (snapshot.delivery.attempt !== null) throw new AimockReducerCorruptionError("delivery attempt lacks watermark");
  if (snapshot.arm !== null) validateArm(snapshot.arm, "arm"); if (snapshot.lockedProviderIdentity !== null) validateProvider(snapshot.lockedProviderIdentity, "lockedProviderIdentity");
  if (snapshot.state === "NoEpisode") { if (snapshot.arm !== null || snapshot.lockedProviderIdentity !== null || snapshot.attempts.length !== 0 || snapshot.commands.arm !== null || snapshot.commands.release !== null || snapshot.commands.abort !== null || snapshot.delivery.attempt !== null || snapshot.delivery.watermark !== null || snapshot.terminal !== null) throw new AimockReducerCorruptionError("NoEpisode is not empty"); return; }
  if (snapshot.arm === null || snapshot.commands.arm === null) throw new AimockReducerCorruptionError("episode lacks arm references");
  if (snapshot.state === "Armed" && (snapshot.lockedProviderIdentity !== null || snapshot.attempts.length !== 0 || snapshot.commands.release !== null || snapshot.commands.abort !== null || snapshot.delivery.attempt !== null || snapshot.terminal !== null)) throw new AimockReducerCorruptionError("Armed shape is invalid");
  if (snapshot.state === "Held" && (snapshot.lockedProviderIdentity === null || snapshot.attempts.length !== 1 || snapshot.commands.release !== null || snapshot.commands.abort !== null || snapshot.delivery.attempt !== null || snapshot.terminal !== null || (snapshot.deathPolicy === "ordinary" && snapshot.attempts[0]?.status !== "open"))) throw new AimockReducerCorruptionError("Held shape is invalid");
  if (snapshot.state === "ReleaseAuthorized" && (snapshot.lockedProviderIdentity === null || snapshot.attempts.length !== 1 || snapshot.commands.release === null || snapshot.delivery.attempt !== null || snapshot.terminal !== null || (snapshot.deathPolicy === "ordinary" && snapshot.attempts[0]?.status !== "open"))) throw new AimockReducerCorruptionError("ReleaseAuthorized shape is invalid");
  if (snapshot.state === "AbortAuthorized" && (snapshot.commands.abort === null || snapshot.delivery.attempt !== null || snapshot.terminal !== null)) throw new AimockReducerCorruptionError("AbortAuthorized shape is invalid");
  if (["DeliveryStarted", "Delivered", "DeliveryAmbiguous"].includes(snapshot.state)) { if (snapshot.lockedProviderIdentity === null || snapshot.attempts.length === 0 || snapshot.commands.release === null || snapshot.delivery.attempt === null || snapshot.delivery.watermark === null) throw new AimockReducerCorruptionError("delivery shape is invalid"); const selected = snapshot.attempts[snapshot.delivery.attempt - 1]; if (selected === undefined || (snapshot.state === "DeliveryStarted" && selected.status !== "open")) throw new AimockReducerCorruptionError("selected attempt is invalid"); }
  if (snapshot.state === "DeliveryStarted" && snapshot.delivery.watermark !== null && !equal(snapshot.delivery.watermark.position, snapshot.position)) throw new AimockReducerCorruptionError("DeliveryStarted watermark is not the state position");
  if (snapshot.state === "Abandoned" && snapshot.delivery.attempt !== null) throw new AimockReducerCorruptionError("Abandoned has delivery data");
  if (AIMOCK_TERMINAL_STATES.includes(snapshot.state as AimockTerminalState)) { if (snapshot.terminal === null) throw new AimockReducerCorruptionError("terminal lacks proof"); validateTerminal(snapshot.terminal, snapshot); if (snapshot.state === "Aborted" && snapshot.delivery.attempt !== null) throw new AimockReducerCorruptionError("Aborted has delivery data"); }
  else if (snapshot.terminal !== null) throw new AimockReducerCorruptionError("nonterminal has terminal proof");
}

function exactFact(fact: AimockFact, fields: readonly string[]): void { exact(fact, "fact", ["factId", "diagnosticDetail", "kind", ...fields]); }
function factCheck(fact: AimockFact): void {
  if (!isRecord(fact)) throw new AimockReducerCorruptionError("fact is not an object");
  ref(fact.factId, "factId");
  if (fact.diagnosticDetail !== undefined) ref(fact.diagnosticDetail, "diagnosticDetail");
  switch (fact.kind) {
    case "ArmAuthorized":
      exactFact(fact, ["command", "arm"]);
      validateArm(fact.arm, "arm fact"); validateCommand(fact.command, "command fact"); return;
    case "InitialHandlerEntered":
      exactFact(fact, ["arm", "handlerRef", "handlerIncarnationRef", "clientRef", "processRef", "clientIncarnationRef", "clientBindingId", "providerIdentity"]);
      validateArm(fact.arm, "entry arm"); for (const value of [fact.handlerRef, fact.handlerIncarnationRef, fact.clientRef, fact.processRef, fact.clientIncarnationRef, fact.clientBindingId]) ref(value, "entry identity"); validateProvider(fact.providerIdentity, "entry provider"); return;
    case "ReleaseAuthorized":
    case "AbortAuthorized":
      exactFact(fact, ["command"]);
      validateCommand(fact.command, "command fact"); return;
    case "CompleteAuthorizedAbort":
      exactFact(fact, ["commandId"]);
      ref(fact.commandId, "abort command"); return;
    case "OriginalHandlerReady":
      exactFact(fact, ["attempt", "handlerRef", "handlerIncarnationRef", "clientRef", "processRef", "clientIncarnationRef", "clientBindingId", "providerIdentity"]);
      if (fact.attempt !== 1) throw new AimockReducerCorruptionError("OriginalHandlerReady attempt is not one"); for (const value of [fact.handlerRef, fact.handlerIncarnationRef, fact.clientRef, fact.processRef, fact.clientIncarnationRef, fact.clientBindingId]) ref(value, "ready identity"); validateProvider(fact.providerIdentity, "ready provider"); return;
    case "C12ReplacementReady":
      exactFact(fact, ["authorityEnvelopeRef", "authorityEnvelopeDigest", "expectedPriorPosition", "clientBindingId", "oldAttempt", "oldHandlerRef", "oldHandlerIncarnationRef", "oldClientRef", "oldProcessRef", "oldClientIncarnationRef", "oldDeathProofRef", "oldDeathProofDigest", "providerIdentity", "replacementAttempt", "handlerRef", "handlerIncarnationRef", "clientRef", "processRef", "clientIncarnationRef"]);
      for (const value of [fact.authorityEnvelopeRef, fact.clientBindingId, fact.oldHandlerRef, fact.oldHandlerIncarnationRef, fact.oldClientRef, fact.oldProcessRef, fact.oldClientIncarnationRef, fact.oldDeathProofRef, fact.handlerRef, fact.handlerIncarnationRef, fact.clientRef, fact.processRef, fact.clientIncarnationRef]) ref(value, "replacement identity"); sha(fact.authorityEnvelopeDigest, "authorityEnvelopeDigest"); sha(fact.oldDeathProofDigest, "oldDeathProofDigest"); validatePosition(fact.expectedPriorPosition); validateProvider(fact.providerIdentity, "replacement provider"); if (fact.oldAttempt !== 1 || fact.replacementAttempt !== 2) throw new AimockReducerCorruptionError("replacement ordinals are invalid"); return;
    case "ClientDeath": exactFact(fact, ["proof"]); validateProof(fact.proof); return;
    case "ConfirmedResponseFlush": exactFact(fact, ["attempt", "proofRef"]); ref(fact.proofRef, "flush proof"); if (fact.attempt !== 1 && fact.attempt !== 2) throw new AimockReducerCorruptionError("flush attempt is invalid"); return;
    case "TransportAudit": exactFact(fact, ["transport", "auditRef"]); ref(fact.auditRef, "audit ref"); if (!["TcpReset", "HttpClose", "SocketEof", "Timeout"].includes(fact.transport)) throw new AimockReducerCorruptionError("transport audit is invalid"); return;
    case "UpstreamFailed":
    case "ServiceShutdown":
    case "CrashRecovered":
    case "AuthorityRevoked": exactFact(fact, ["proofRef"]); ref(fact.proofRef, "closure proof"); return;
    default: throw new AimockReducerCorruptionError("fact kind is unknown");
  }
}
function factDetail(fact: AimockFact): string | null { return fact.diagnosticDetail ?? null; }
function recordId(snapshot: AimockSnapshot, fact: AimockFact, state: AimockState): string { return `aimock:${snapshot.actionId}:${snapshot.episode}:${snapshot.position.recordId}:${fact.factId}:${state}`; }
function deathRecordFields(proof: AimockDeathProof): Record<string, unknown> { return { deathProof: proof, attempt: proof.attempt, handlerRef: proof.handlerRef, clientRef: proof.clientRef, processRef: proof.processRef, clientIncarnationRef: proof.clientIncarnationRef, handlerIncarnationRef: proof.handlerIncarnationRef, lockedProviderIdentityDigest: proof.lockedProviderIdentityDigest }; }
function makeRecord(snapshot: AimockSnapshot, fact: AimockFact, state: AimockState, recordClass: AimockRecordClass, fields: Record<string, unknown>): AimockRecordIntent { const id = recordId(snapshot, fact, state); const record = cloneFrozen({ recordId: id, actionId: snapshot.actionId, episode: snapshot.episode, factId: fact.factId, factKind: fact.kind, state, ...fields }); return cloneFrozen({ recordId: id, recordClass, record, canonicalRecord: canonicalJson(record) }); }
function draft(snapshot: AimockSnapshot, changes: Partial<Omit<AimockSnapshot, "position" | "attempts" | "delivery">> & { state: AimockState; attempts?: readonly AimockDraftAttempt[]; delivery?: AimockDraftDeliveryState }, position: AimockDraftPosition): AimockDraft {
  return cloneFrozen({ ...snapshot, ...changes, attempts: changes.attempts ?? snapshot.attempts, delivery: changes.delivery ?? snapshot.delivery, position });
}
function accepted(snapshot: AimockSnapshot, fact: AimockFact, changes: Partial<Omit<AimockSnapshot, "position" | "attempts" | "delivery">> & { state: AimockState; attempts?: readonly AimockDraftAttempt[]; delivery?: AimockDraftDeliveryState }, fields: Record<string, unknown>, effectIntent: AimockEffectIntent | null = null): AimockReductionView {
  const record = makeRecord(snapshot, fact, changes.state, "episode", fields);
  const pending = pendingPosition(snapshot, record.recordId, changes.state);
  const delivery = changes.delivery ?? snapshot.delivery;
  const draftDelivery = changes.state === "DeliveryStarted" && delivery.attempt !== null ? { attempt: delivery.attempt, watermark: pendingWatermark(record.recordId, delivery.attempt, pending) } : delivery;
  return cloneFrozen({ nextDraft: draft(snapshot, { ...changes, delivery: draftDelivery }, pending), recordIntent: record, expectedPriorPosition: snapshot.position, effectIntent });
}
function rejected(snapshot: AimockSnapshot, fact: AimockFact, reason: string): AimockReductionView { return cloneFrozen({ nextDraft: draft(snapshot, { state: snapshot.state }, snapshot.position), recordIntent: makeRecord(snapshot, fact, snapshot.state, "audit", { reason, diagnosticDetail: factDetail(fact) }), expectedPriorPosition: snapshot.position, effectIntent: null }); }
function noOp(snapshot: AimockSnapshot): AimockReductionView { return cloneFrozen({ nextDraft: draft(snapshot, { state: snapshot.state }, snapshot.position), recordIntent: null, expectedPriorPosition: snapshot.position, effectIntent: null }); }
function commandAtCurrent(snapshot: AimockSnapshot, command: AimockCommandRef): boolean { return equal(command.expectedPriorPosition, snapshot.position); }
function closure(fact: UpstreamFailedFact | ClientDeathFact | ServiceShutdownFact | CrashRecoveredFact | AuthorityRevokedFact, after: boolean): AimockTerminalProof { if (fact.kind === "ClientDeath") return { cause: after ? "ClientLostAfterDeliveryStarted" : "ClientLostBeforeDelivery", proofKind: "enrolled-death", proofRef: fact.proof.proofId }; const suffix = after ? "AfterDeliveryStarted" : "BeforeDelivery"; const map = { UpstreamFailed: ["UpstreamFailed", "upstream-failure"], ServiceShutdown: ["ServiceShutdown", "service-shutdown"], CrashRecovered: ["CrashRecovered", "crash-recovery"], AuthorityRevoked: ["AuthorityRevoked", "authority-revocation"] } as const; const [name, proofKind] = map[fact.kind]; return { cause: `${name}${suffix}` as AimockTerminalCause, proofKind, proofRef: fact.proofRef } as AimockTerminalProof; }
function isClosure(fact: AimockFact): fact is UpstreamFailedFact | ClientDeathFact | ServiceShutdownFact | CrashRecoveredFact | AuthorityRevokedFact { return ["UpstreamFailed", "ClientDeath", "ServiceShutdown", "CrashRecovered", "AuthorityRevoked"].includes(fact.kind); }
function deathMatches(snapshot: AimockSnapshot, proof: AimockDeathProof): boolean { if (proof.actionId !== snapshot.actionId || proof.episode !== snapshot.episode || !equal(proof.expectedPriorPosition, snapshot.position) || snapshot.arm === null || proof.boundClientRef !== snapshot.arm.boundClientRef || proof.clientBindingId !== snapshot.arm.clientBindingId) return false; if (proof.attempt === 0) return snapshot.state === "Armed" || (snapshot.state === "AbortAuthorized" && snapshot.attempts.length === 0); const current = snapshot.attempts[proof.attempt - 1]; return current !== undefined && current.status === "open" && proof.handlerRef === current.handlerRef && proof.clientRef === current.clientRef && proof.processRef === current.processRef && proof.clientIncarnationRef === current.clientIncarnationRef && proof.handlerIncarnationRef === current.handlerIncarnationRef && proof.lockedProviderIdentityDigest === current.providerIdentity.identityDigest; }
function closeAttempt(snapshot: AimockSnapshot, proof: AimockDeathProof, closedAt: AimockPendingPosition, recordIdValue: string): readonly AimockDraftAttempt[] { return snapshot.attempts.map((attempt) => attempt.attempt === proof.attempt ? { ...attempt, status: "closed", closedByRecordId: recordIdValue, closedAtPosition: closedAt, deathProof: proof } : attempt); }
function replacementRecordFields(fact: C12ReplacementReadyFact): Record<string, unknown> { return { authorityEnvelopeRef: fact.authorityEnvelopeRef, authorityEnvelopeDigest: fact.authorityEnvelopeDigest, expectedPriorPosition: fact.expectedPriorPosition, clientBindingId: fact.clientBindingId, oldAttempt: fact.oldAttempt, oldHandlerRef: fact.oldHandlerRef, oldHandlerIncarnationRef: fact.oldHandlerIncarnationRef, oldClientRef: fact.oldClientRef, oldProcessRef: fact.oldProcessRef, oldClientIncarnationRef: fact.oldClientIncarnationRef, oldDeathProofRef: fact.oldDeathProofRef, oldDeathProofDigest: fact.oldDeathProofDigest, replacementAttempt: fact.replacementAttempt, providerIdentity: fact.providerIdentity, handlerRef: fact.handlerRef, handlerIncarnationRef: fact.handlerIncarnationRef, clientRef: fact.clientRef, processRef: fact.processRef, clientIncarnationRef: fact.clientIncarnationRef }; }
function replacementEligible(snapshot: AimockSnapshot, fact: C12ReplacementReadyFact, old: AimockHandlerAttempt | undefined): old is AimockHandlerAttempt {
  return snapshot.deathPolicy === "c12" && old !== undefined && old.status === "closed" && old.deathProof !== null && snapshot.arm !== null && fact.expectedPriorPosition.episodeState === "ReleaseAuthorized" && equal(fact.expectedPriorPosition, snapshot.position) && fact.clientBindingId === snapshot.arm.clientBindingId && fact.oldAttempt === 1 && fact.oldHandlerRef === old.handlerRef && fact.oldHandlerIncarnationRef === old.handlerIncarnationRef && fact.oldClientRef === old.clientRef && fact.oldProcessRef === old.processRef && fact.oldClientIncarnationRef === old.clientIncarnationRef && fact.oldDeathProofRef === old.deathProof.proofId && fact.oldDeathProofDigest === old.deathProof.proofDigest && providerIdentityEqual(snapshot.lockedProviderIdentity, fact.providerIdentity) && fact.replacementAttempt === 2 && fact.handlerIncarnationRef !== old.handlerIncarnationRef && fact.clientIncarnationRef !== old.clientIncarnationRef && fact.processRef !== old.processRef;
}

function reduceInternal(snapshot: AimockSnapshot, fact: AimockFact): AimockReductionView {
  switch (snapshot.state) {
    case "NoEpisode":
      return reduceNoEpisode(snapshot, fact);
    case "Armed":
      return reduceArmed(snapshot, fact);
    case "Held":
      return reduceHeld(snapshot, fact);
    case "ReleaseAuthorized":
      return reduceReleaseAuthorized(snapshot, fact);
    case "AbortAuthorized":
      return reduceAbortAuthorized(snapshot, fact);
    case "DeliveryStarted":
      return reduceDeliveryStarted(snapshot, fact);
    default:
      return rejected(snapshot, fact, "terminal states are immutable");
  }
}

function reduceNoEpisode(snapshot: AimockSnapshot, fact: AimockFact): AimockReductionView {
  if (fact.kind === "ServiceShutdown" || fact.kind === "CrashRecovered") return noOp(snapshot);
  if (fact.kind === "ArmAuthorized" && commandAtCurrent(snapshot, fact.command)) {
    return accepted(snapshot, fact, {
      ...snapshot,
      state: "Armed",
      arm: fact.arm,
      commands: { arm: fact.command, release: null, abort: null },
      diagnosticDetail: factDetail(fact),
    }, { arm: fact.arm });
  }
  return rejected(snapshot, fact, "fact is not legal for NoEpisode");
}

function reduceArmed(snapshot: AimockSnapshot, fact: AimockFact): AimockReductionView {
  if (fact.kind === "InitialHandlerEntered" && snapshot.arm !== null && equal(snapshot.arm, fact.arm) && fact.clientRef === snapshot.arm.boundClientRef && fact.clientBindingId === snapshot.arm.clientBindingId) {
    const attempt: AimockHandlerAttempt = {
      attempt: 1,
      handlerRef: fact.handlerRef,
      handlerIncarnationRef: fact.handlerIncarnationRef,
      clientRef: fact.clientRef,
      processRef: fact.processRef,
      clientIncarnationRef: fact.clientIncarnationRef,
      clientBindingId: fact.clientBindingId,
      providerIdentity: fact.providerIdentity,
      status: "open",
      closedByRecordId: null,
      closedAtPosition: null,
      deathProof: null,
    };
    return accepted(snapshot, fact, {
      ...snapshot,
      state: "Held",
      lockedProviderIdentity: fact.providerIdentity,
      attempts: [attempt],
      diagnosticDetail: factDetail(fact),
    }, { attempt });
  }
  if (fact.kind === "AbortAuthorized" && commandAtCurrent(snapshot, fact.command)) {
    return accepted(snapshot, fact, {
      ...snapshot,
      state: "AbortAuthorized",
      commands: { ...snapshot.commands, abort: fact.command },
      diagnosticDetail: factDetail(fact),
    }, { command: fact.command });
  }
  if (isClosure(fact)) {
    if (fact.kind === "ClientDeath" && (!deathMatches(snapshot, fact.proof) || fact.proof.attempt !== 0)) return rejected(snapshot, fact, "death target mismatch");
    const terminal = closure(fact, false);
    return accepted(snapshot, fact, { ...snapshot, state: "Abandoned", terminal, diagnosticDetail: factDetail(fact) }, fact.kind === "ClientDeath" ? { terminal, ...deathRecordFields(fact.proof) } : { terminal });
  }
  return rejected(snapshot, fact, "fact is not legal for Armed");
}

function reduceHeld(snapshot: AimockSnapshot, fact: AimockFact): AimockReductionView {
  if (fact.kind === "ReleaseAuthorized" && commandAtCurrent(snapshot, fact.command)) {
    return accepted(snapshot, fact, { ...snapshot, state: "ReleaseAuthorized", commands: { ...snapshot.commands, release: fact.command }, diagnosticDetail: factDetail(fact) }, { command: fact.command });
  }
  if (fact.kind === "AbortAuthorized" && commandAtCurrent(snapshot, fact.command)) {
    return accepted(snapshot, fact, { ...snapshot, state: "AbortAuthorized", commands: { ...snapshot.commands, abort: fact.command }, diagnosticDetail: factDetail(fact) }, { command: fact.command });
  }
  if (fact.kind === "ClientDeath") {
    if (!deathMatches(snapshot, fact.proof) || fact.proof.attempt !== 1) return rejected(snapshot, fact, "death target mismatch");
    const id = recordId(snapshot, fact, snapshot.deathPolicy === "c12" ? "Held" : "Abandoned");
    if (snapshot.deathPolicy === "c12") {
      const pending = pendingPosition(snapshot, id, "Held");
      return cloneFrozen({
        nextDraft: draft(snapshot, { ...snapshot, state: "Held", attempts: closeAttempt(snapshot, fact.proof, pending, id) }, pending),
        recordIntent: makeRecord(snapshot, fact, "Held", "episode", { ...deathRecordFields(fact.proof) }),
        expectedPriorPosition: snapshot.position,
        effectIntent: { kind: "close-handler-attempt", attempt: 1 },
      });
    }
    const terminal = closure(fact, false);
    const pending = pendingPosition(snapshot, id, "Abandoned");
    return accepted(snapshot, fact, { ...snapshot, state: "Abandoned", attempts: closeAttempt(snapshot, fact.proof, pending, id), terminal, diagnosticDetail: factDetail(fact) }, { terminal, ...deathRecordFields(fact.proof) }, { kind: "close-handler-attempt", attempt: 1 });
  }
  if (isClosure(fact)) {
    const terminal = closure(fact, false);
    return accepted(snapshot, fact, { ...snapshot, state: "Abandoned", terminal, diagnosticDetail: factDetail(fact) }, { terminal });
  }
  return rejected(snapshot, fact, "fact is not legal for Held");
}

function reduceReleaseAuthorized(snapshot: AimockSnapshot, fact: AimockFact): AimockReductionView {
  if (fact.kind === "AbortAuthorized" && commandAtCurrent(snapshot, fact.command)) {
    return accepted(snapshot, fact, { ...snapshot, state: "AbortAuthorized", commands: { ...snapshot.commands, abort: fact.command } }, { command: fact.command });
  }
  if (fact.kind === "OriginalHandlerReady") {
    const current = snapshot.attempts[0];
    const matches = current !== undefined && current.status === "open" && current.handlerRef === fact.handlerRef && current.handlerIncarnationRef === fact.handlerIncarnationRef && current.clientRef === fact.clientRef && current.processRef === fact.processRef && current.clientIncarnationRef === fact.clientIncarnationRef && providerIdentityEqual(snapshot.lockedProviderIdentity, fact.providerIdentity);
    if (!matches) return rejected(snapshot, fact, "original handler mismatch");
    return accepted(snapshot, fact, { ...snapshot, state: "DeliveryStarted", delivery: { attempt: 1, watermark: null } }, { attempt: 1, providerIdentity: fact.providerIdentity }, { kind: "deliver-response-attempt", attempt: 1, scriptRef: snapshot.arm!.scriptRef, scriptDigest: snapshot.arm!.scriptDigest, providerIdentity: fact.providerIdentity });
  }
  if (fact.kind === "C12ReplacementReady") {
    const old = snapshot.attempts[0];
    if (!replacementEligible(snapshot, fact, old)) return rejected(snapshot, fact, "replacement identity or closed death does not match");
    const replacement: AimockHandlerAttempt = { attempt: 2, handlerRef: fact.handlerRef, handlerIncarnationRef: fact.handlerIncarnationRef, clientRef: fact.clientRef, processRef: fact.processRef, clientIncarnationRef: fact.clientIncarnationRef, clientBindingId: fact.clientBindingId, providerIdentity: fact.providerIdentity, status: "open", closedByRecordId: null, closedAtPosition: null, deathProof: null };
    return accepted(snapshot, fact, { ...snapshot, state: "DeliveryStarted", attempts: [old, replacement], delivery: { attempt: 2, watermark: null } }, { attempt: 2, ...replacementRecordFields(fact) }, { kind: "deliver-response-attempt", attempt: 2, scriptRef: snapshot.arm!.scriptRef, scriptDigest: snapshot.arm!.scriptDigest, providerIdentity: fact.providerIdentity });
  }
  if (fact.kind === "ClientDeath") {
    if (!deathMatches(snapshot, fact.proof) || fact.proof.attempt !== 1) return rejected(snapshot, fact, "death target mismatch");
    if (snapshot.deathPolicy === "c12") {
      const id = recordId(snapshot, fact, "ReleaseAuthorized");
      const pending = pendingPosition(snapshot, id, "ReleaseAuthorized");
      return cloneFrozen({ nextDraft: draft(snapshot, { ...snapshot, state: "ReleaseAuthorized", attempts: closeAttempt(snapshot, fact.proof, pending, id) }, pending), recordIntent: makeRecord(snapshot, fact, "ReleaseAuthorized", "episode", { ...deathRecordFields(fact.proof) }), expectedPriorPosition: snapshot.position, effectIntent: { kind: "close-handler-attempt", attempt: 1 } });
    }
    const terminal = closure(fact, false);
    const id = recordId(snapshot, fact, "Abandoned"); const pending = pendingPosition(snapshot, id, "Abandoned"); return accepted(snapshot, fact, { ...snapshot, state: "Abandoned", attempts: closeAttempt(snapshot, fact.proof, pending, id), terminal }, { terminal, ...deathRecordFields(fact.proof) }, { kind: "close-handler-attempt", attempt: 1 });
  }
  if (isClosure(fact)) {
    const terminal = closure(fact, false);
    return accepted(snapshot, fact, { ...snapshot, state: "Abandoned", terminal, diagnosticDetail: factDetail(fact) }, { terminal });
  }
  return rejected(snapshot, fact, "fact is not legal for ReleaseAuthorized");
}

function reduceAbortAuthorized(snapshot: AimockSnapshot, fact: AimockFact): AimockReductionView {
  if (fact.kind === "CompleteAuthorizedAbort" && snapshot.commands.abort !== null && fact.commandId === snapshot.commands.abort.commandId) {
    const terminal = { cause: "SignedAbortBeforeDelivery" as const, proofKind: "signed-abort" as const, proofRef: snapshot.commands.abort?.authorityRef ?? "" };
    return accepted(snapshot, fact, { ...snapshot, state: "Aborted", terminal }, { terminal });
  }
  if (fact.kind === "ClientDeath") {
    if (!deathMatches(snapshot, fact.proof)) return rejected(snapshot, fact, "death target mismatch");
    const terminal = { cause: "SignedAbortBeforeDelivery" as const, proofKind: "signed-abort" as const, proofRef: snapshot.commands.abort?.authorityRef ?? "" };
    if (fact.proof.attempt > 0) {
      const id = recordId(snapshot, fact, "Aborted");
      const pending = pendingPosition(snapshot, id, "Aborted");
      return accepted(snapshot, fact, { ...snapshot, state: "Aborted", attempts: closeAttempt(snapshot, fact.proof, pending, id), terminal }, { terminal, ...deathRecordFields(fact.proof) }, { kind: "close-handler-attempt", attempt: fact.proof.attempt as 1 | 2 });
    }
    return accepted(snapshot, fact, { ...snapshot, state: "Aborted", terminal }, { terminal, ...deathRecordFields(fact.proof) });
  }
  if (isClosure(fact)) {
    const terminal = { cause: "SignedAbortBeforeDelivery" as const, proofKind: "signed-abort" as const, proofRef: snapshot.commands.abort?.authorityRef ?? "" };
    return accepted(snapshot, fact, { ...snapshot, state: "Aborted", terminal }, { terminal });
  }
  return rejected(snapshot, fact, "fact is not legal for AbortAuthorized");
}

function reduceDeliveryStarted(snapshot: AimockSnapshot, fact: AimockFact): AimockReductionView {
  if (fact.kind === "ConfirmedResponseFlush" && snapshot.delivery.attempt === fact.attempt) {
    const terminal = { cause: "ResponseFlushed" as const, proofKind: "response-flush" as const, proofRef: fact.proofRef };
    return accepted(snapshot, fact, { ...snapshot, state: "Delivered", terminal }, { terminal });
  }
  if (fact.kind === "ClientDeath") {
    if (!deathMatches(snapshot, fact.proof) || fact.proof.attempt !== snapshot.delivery.attempt) return rejected(snapshot, fact, "death target mismatch");
    const terminal = closure(fact, true);
    const id = recordId(snapshot, fact, "DeliveryAmbiguous");
    const pending = pendingPosition(snapshot, id, "DeliveryAmbiguous");
    return accepted(snapshot, fact, { ...snapshot, state: "DeliveryAmbiguous", attempts: closeAttempt(snapshot, fact.proof, pending, id), terminal }, { terminal, ...deathRecordFields(fact.proof) }, { kind: "close-handler-attempt", attempt: fact.proof.attempt as 1 | 2 });
  }
  if (isClosure(fact)) {
    const terminal = closure(fact, true);
    return accepted(snapshot, fact, { ...snapshot, state: "DeliveryAmbiguous", terminal }, { terminal });
  }
  return rejected(snapshot, fact, "fact is not legal for DeliveryStarted");
}

export function reduceAimock(snapshot: AimockSnapshot, fact: AimockFact): AimockReduction { validateAimockSnapshot(snapshot); factCheck(fact); const view = reduceInternal(cloneFrozen(snapshot), cloneFrozen(fact)); const token = Object.freeze({}) as AimockReduction; reductionViews.set(token, view); return token; }
export function inspectAimockReduction(reduction: AimockReduction): AimockReductionView { if (reduction === null || typeof reduction !== "object") throw new AimockReducerCorruptionError("reduction is not an issued plan"); const view = reductionViews.get(reduction); if (view === undefined) throw new AimockReducerCorruptionError("reduction is not an issued plan"); return cloneFrozen(view); }
