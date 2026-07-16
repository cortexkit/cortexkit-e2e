import { canonicalJson } from "./durable.js";

export const AIMOCK_EPISODE_STREAM = "aimock-episodes.v2.jsonl" as const;
export const AIMOCK_AUDIT_STREAM = "aimock-episodes-audit.v2.jsonl" as const;
export const AIMOCK_QUARANTINE_STREAM = "aimock-episodes-quarantine.v2.jsonl" as const;

export const AIMOCK_STATES = [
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
] as const;
export type AimockState = (typeof AIMOCK_STATES)[number];

export const AIMOCK_TERMINAL_STATES = ["Delivered", "Aborted", "Abandoned", "DeliveryAmbiguous"] as const;
export type AimockTerminalState = (typeof AIMOCK_TERMINAL_STATES)[number];
export const AIMOCK_NONTERMINAL_STATES = ["NoEpisode", "Armed", "Held", "ReleaseAuthorized", "AbortAuthorized", "DeliveryStarted"] as const;

export type AimockDeathPolicy = "ordinary" | "c12";
export type AimockStream = typeof AIMOCK_EPISODE_STREAM | typeof AIMOCK_AUDIT_STREAM | typeof AIMOCK_QUARANTINE_STREAM;

export type AimockTerminalCause =
  | "ResponseFlushed"
  | "SignedAbortBeforeDelivery"
  | "UpstreamFailedBeforeDelivery"
  | "ClientLostBeforeDelivery"
  | "ServiceShutdownBeforeDelivery"
  | "CrashRecoveredBeforeDelivery"
  | "AuthorityRevokedBeforeDelivery"
  | "UpstreamFailedAfterDeliveryStarted"
  | "ClientLostAfterDeliveryStarted"
  | "ServiceShutdownAfterDeliveryStarted"
  | "CrashRecoveredAfterDeliveryStarted"
  | "AuthorityRevokedAfterDeliveryStarted";

export interface AimockPosition {
  readonly stream: AimockStream;
  readonly recordId: string;
  readonly sequence: number;
  readonly state: AimockState;
}

export interface AimockArmReferences {
  readonly matcherRef: string;
  readonly matcherDigest: string;
  readonly scriptRef: string;
  readonly scriptDigest: string;
  readonly boundClientRef: string;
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
}

export interface AimockEnrolledDeathProof {
  readonly proofId: string;
  readonly enrollmentId: string;
  readonly witnessRef: string;
}

export interface AimockHandlerAttempt {
  readonly attempt: 1 | 2;
  readonly handlerRef: string;
  readonly clientRef: string;
  readonly providerIdentity: AimockProviderIdentity;
  readonly status: "open" | "closed";
  readonly closedByRecordId: string | null;
  readonly deathProof: AimockEnrolledDeathProof | null;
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

export type AimockTerminalProofKind =
  | "response-flush"
  | "signed-abort"
  | "enrolled-death"
  | "upstream-failure"
  | "service-shutdown"
  | "crash-recovery"
  | "authority-revocation";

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

interface AimockFactBase {
  readonly factId: string;
  readonly diagnosticDetail?: string;
}

export interface ArmAuthorizedFact extends AimockFactBase {
  readonly kind: "ArmAuthorized";
  readonly command: AimockCommandRef;
  readonly arm: AimockArmReferences;
}

export interface InitialHandlerEnteredFact extends AimockFactBase {
  readonly kind: "InitialHandlerEntered";
  readonly arm: AimockArmReferences;
  readonly handlerRef: string;
  readonly clientRef: string;
  readonly providerIdentity: AimockProviderIdentity;
}

export interface ReleaseAuthorizedFact extends AimockFactBase {
  readonly kind: "ReleaseAuthorized";
  readonly command: AimockCommandRef;
}

export interface AbortAuthorizedFact extends AimockFactBase {
  readonly kind: "AbortAuthorized";
  readonly command: AimockCommandRef;
}

export interface CompleteAuthorizedAbortFact extends AimockFactBase {
  readonly kind: "CompleteAuthorizedAbort";
  readonly commandId: string;
  readonly proofRef: string;
}

export interface OriginalHandlerReadyFact extends AimockFactBase {
  readonly kind: "OriginalHandlerReady";
  readonly attempt: 1;
  readonly handlerRef: string;
  readonly clientRef: string;
  readonly providerIdentity: AimockProviderIdentity;
}

export interface C12ReplacementReadyFact extends AimockFactBase {
  readonly kind: "C12ReplacementReady";
  readonly handlerRef: string;
  readonly clientRef: string;
  readonly providerIdentity: AimockProviderIdentity;
}

export interface ClientDeathFact extends AimockFactBase {
  readonly kind: "ClientDeath";
  readonly attempt: number;
  readonly proof: AimockEnrolledDeathProof;
}

export interface UpstreamFailedFact extends AimockFactBase {
  readonly kind: "UpstreamFailed";
  readonly proofRef: string;
}

export interface ServiceShutdownFact extends AimockFactBase {
  readonly kind: "ServiceShutdown";
  readonly proofRef: string;
}

export interface CrashRecoveredFact extends AimockFactBase {
  readonly kind: "CrashRecovered";
  readonly proofRef: string;
}

export interface AuthorityRevokedFact extends AimockFactBase {
  readonly kind: "AuthorityRevoked";
  readonly proofRef: string;
}

export interface ConfirmedResponseFlushFact extends AimockFactBase {
  readonly kind: "ConfirmedResponseFlush";
  readonly attempt: 1 | 2;
  readonly proofRef: string;
}

export interface TransportAuditFact extends AimockFactBase {
  readonly kind: "TransportAudit";
  readonly transport: "TcpReset" | "HttpClose" | "SocketEof" | "Timeout";
  readonly auditRef: string;
}

export type AimockFact =
  | ArmAuthorizedFact
  | InitialHandlerEnteredFact
  | ReleaseAuthorizedFact
  | AbortAuthorizedFact
  | CompleteAuthorizedAbortFact
  | OriginalHandlerReadyFact
  | C12ReplacementReadyFact
  | ClientDeathFact
  | UpstreamFailedFact
  | ServiceShutdownFact
  | CrashRecoveredFact
  | AuthorityRevokedFact
  | ConfirmedResponseFlushFact
  | TransportAuditFact;

export interface AimockDurableRecordIntent {
  readonly recordId: string;
  readonly targetStream: AimockStream;
  readonly kind: "EpisodeStateChanged" | "HandlerAttemptClosed" | "EpisodeInputRejected";
  readonly record: Readonly<Record<string, unknown>>;
  readonly canonicalRecord: string;
}

export interface AimockUnchangedPositionPlan {
  readonly kind: "unchanged";
  readonly position: AimockPosition;
}

export interface AimockAdvancePositionPlan {
  readonly kind: "advance";
  readonly fromRecordId: string;
  readonly recordId: string;
  readonly targetStream: typeof AIMOCK_EPISODE_STREAM | typeof AIMOCK_AUDIT_STREAM;
  readonly state: AimockState;
}

export type AimockPositionPlan = AimockUnchangedPositionPlan | AimockAdvancePositionPlan;

export type AimockPostCommitEffect =
  | {
      readonly kind: "CloseHandlerAttempt";
      readonly effectId: string;
      readonly requiresRecordId: string;
      readonly attempt: 1 | 2;
    }
  | {
      readonly kind: "PrepareResponse";
      readonly effectId: string;
      readonly requiresRecordId: string;
      readonly attempt: 1 | 2;
    }
  | {
      readonly kind: "WriteResponseHeaders" | "WriteResponseBody" | "EndResponse" | "DeliverSocketBytes";
      readonly effectId: string;
      readonly requiresRecordId: string;
      readonly attempt: 1 | 2;
    };

export interface AimockReduction {
  readonly nextDraft: AimockSnapshot;
  readonly durableIntents: readonly AimockDurableRecordIntent[];
  readonly positionPlan: AimockPositionPlan;
  readonly postCommitEffects: readonly AimockPostCommitEffect[];
}

export interface AimockAppendReceipt {
  readonly recordId: string;
  readonly targetStream: AimockStream;
  readonly position: AimockPosition;
  readonly fsyncAcknowledged: true;
}

export class AimockReducerCorruptionError extends Error {
  constructor(reason: string) {
    super(`chaos aimock reducer corruption: ${reason}`);
    this.name = "AimockReducerCorruptionError";
  }
}

export class AimockAppendReceiptError extends Error {
  constructor(reason: string) {
    super(`chaos aimock append receipt rejected: ${reason}`);
    this.name = "AimockAppendReceiptError";
  }
}

const TERMINAL_CAUSES: Record<AimockTerminalState, readonly AimockTerminalCause[]> = {
  Delivered: ["ResponseFlushed"],
  Aborted: ["SignedAbortBeforeDelivery"],
  Abandoned: [
    "UpstreamFailedBeforeDelivery",
    "ClientLostBeforeDelivery",
    "ServiceShutdownBeforeDelivery",
    "CrashRecoveredBeforeDelivery",
    "AuthorityRevokedBeforeDelivery",
  ],
  DeliveryAmbiguous: [
    "UpstreamFailedAfterDeliveryStarted",
    "ClientLostAfterDeliveryStarted",
    "ServiceShutdownAfterDeliveryStarted",
    "CrashRecoveredAfterDeliveryStarted",
    "AuthorityRevokedAfterDeliveryStarted",
  ],
};

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function requiredString(value: string, label: string): void {
  if (typeof value !== "string" || value.length === 0) throw new AimockReducerCorruptionError(`${label} must be non-empty`);
}

function validateDiagnosticDetail(value: string | null | undefined, label: string): void {
  if (value === null || value === undefined) return;
  if (typeof value !== "string") throw new AimockReducerCorruptionError(`${label} must be text`);
  if (new TextEncoder().encode(value).byteLength > 512) throw new AimockReducerCorruptionError(`${label} exceeds 512 UTF-8 bytes`);
}

function equalJson(left: unknown, right: unknown): boolean {
  return canonicalJson(left) === canonicalJson(right);
}

function validateProviderIdentity(identity: AimockProviderIdentity, label: string): void {
  requiredString(identity.method, `${label}.method`);
  requiredString(identity.target, `${label}.target`);
  requiredString(identity.normalizedHeadersDigest, `${label}.normalizedHeadersDigest`);
  requiredString(identity.bodyDigest, `${label}.bodyDigest`);
  requiredString(identity.identityDigest, `${label}.identityDigest`);
}

function validateArm(arm: AimockArmReferences, label: string): void {
  requiredString(arm.matcherRef, `${label}.matcherRef`);
  requiredString(arm.matcherDigest, `${label}.matcherDigest`);
  requiredString(arm.scriptRef, `${label}.scriptRef`);
  requiredString(arm.scriptDigest, `${label}.scriptDigest`);
  requiredString(arm.boundClientRef, `${label}.boundClientRef`);
}

function validateCommand(command: AimockCommandRef, label: string): void {
  requiredString(command.commandId, `${label}.commandId`);
  requiredString(command.authorityRef, `${label}.authorityRef`);
  if (command.authority !== "signed" && command.authority !== "local") throw new AimockReducerCorruptionError(`${label}.authority is invalid`);
}

function validatePosition(position: AimockPosition, snapshotState: AimockState): void {
  if (!Object.values(AIMOCK_STATES).includes(position.state)) throw new AimockReducerCorruptionError("position state is invalid");
  if (position.state !== snapshotState) throw new AimockReducerCorruptionError("state and exact position disagree");
  if (position.stream !== AIMOCK_EPISODE_STREAM && position.stream !== AIMOCK_AUDIT_STREAM && position.stream !== AIMOCK_QUARANTINE_STREAM) {
    throw new AimockReducerCorruptionError("position stream is invalid");
  }
  requiredString(position.recordId, "position.recordId");
  if (!Number.isSafeInteger(position.sequence) || position.sequence < 0) throw new AimockReducerCorruptionError("position sequence is invalid");
}

function validateAttempt(attempt: AimockHandlerAttempt, index: number, lockedProvider: AimockProviderIdentity | null, policy: AimockDeathPolicy): void {
  if (attempt.attempt !== index + 1 || (attempt.attempt !== 1 && attempt.attempt !== 2)) throw new AimockReducerCorruptionError("handler attempts are not contiguous");
  if (attempt.attempt === 2 && policy !== "c12") throw new AimockReducerCorruptionError("attempt 2 exists outside C12");
  requiredString(attempt.handlerRef, `attempt ${attempt.attempt}.handlerRef`);
  requiredString(attempt.clientRef, `attempt ${attempt.attempt}.clientRef`);
  validateProviderIdentity(attempt.providerIdentity, `attempt ${attempt.attempt}.providerIdentity`);
  if (lockedProvider !== null && !equalJson(attempt.providerIdentity, lockedProvider)) throw new AimockReducerCorruptionError("provider identity drift");
  if (attempt.status !== "open" && attempt.status !== "closed") throw new AimockReducerCorruptionError(`attempt ${attempt.attempt} status is invalid`);
  if (attempt.status === "open" && attempt.closedByRecordId !== null) throw new AimockReducerCorruptionError("open attempt has a close record");
  if (attempt.status === "closed") {
    requiredString(attempt.closedByRecordId ?? "", `attempt ${attempt.attempt}.closedByRecordId`);
    if (attempt.deathProof === null) throw new AimockReducerCorruptionError("closed attempt has no enrolled death proof");
    validateDeathProof(attempt.deathProof, `attempt ${attempt.attempt}.deathProof`);
  } else if (attempt.deathProof !== null) {
    throw new AimockReducerCorruptionError("open attempt has a death proof");
  }
}

function validateDeathProof(proof: AimockEnrolledDeathProof, label: string): void {
  requiredString(proof.proofId, `${label}.proofId`);
  requiredString(proof.enrollmentId, `${label}.enrollmentId`);
  requiredString(proof.witnessRef, `${label}.witnessRef`);
}

function validateTerminal(terminal: AimockTerminalProof, state: AimockTerminalState): void {
  if (!TERMINAL_CAUSES[state].includes(terminal.cause)) throw new AimockReducerCorruptionError("terminal and cause disagree");
  requiredString(terminal.proofRef, "terminal.proofRef");
  const expectedProofKind: Record<AimockTerminalCause, AimockTerminalProofKind> = {
    ResponseFlushed: "response-flush",
    SignedAbortBeforeDelivery: "signed-abort",
    UpstreamFailedBeforeDelivery: "upstream-failure",
    ClientLostBeforeDelivery: "enrolled-death",
    ServiceShutdownBeforeDelivery: "service-shutdown",
    CrashRecoveredBeforeDelivery: "crash-recovery",
    AuthorityRevokedBeforeDelivery: "authority-revocation",
    UpstreamFailedAfterDeliveryStarted: "upstream-failure",
    ClientLostAfterDeliveryStarted: "enrolled-death",
    ServiceShutdownAfterDeliveryStarted: "service-shutdown",
    CrashRecoveredAfterDeliveryStarted: "crash-recovery",
    AuthorityRevokedAfterDeliveryStarted: "authority-revocation",
  };
  if (terminal.proofKind !== expectedProofKind[terminal.cause]) throw new AimockReducerCorruptionError("terminal proof and cause disagree");
}

export function validateAimockSnapshot(snapshot: AimockSnapshot): void {
  if (!isObject(snapshot)) throw new AimockReducerCorruptionError("snapshot must be an object");
  requiredString(snapshot.actionId, "actionId");
  if (!Number.isSafeInteger(snapshot.episode) || snapshot.episode < 1) throw new AimockReducerCorruptionError("episode must be a positive 1-based integer");
  requiredString(snapshot.scenarioId, "scenarioId");
  if (!Number.isSafeInteger(snapshot.universe) || snapshot.universe < 0) throw new AimockReducerCorruptionError("universe must be a non-negative integer");
  if (snapshot.deathPolicy !== "ordinary" && snapshot.deathPolicy !== "c12") throw new AimockReducerCorruptionError("death policy is invalid");
  if (!AIMOCK_STATES.includes(snapshot.state)) throw new AimockReducerCorruptionError("state is invalid");
  if (!isObject(snapshot.position)) throw new AimockReducerCorruptionError("position must be an object");
  if (!isObject(snapshot.commands)) throw new AimockReducerCorruptionError("command references must be an object");
  if (!isObject(snapshot.delivery)) throw new AimockReducerCorruptionError("delivery state must be an object");
  validatePosition(snapshot.position, snapshot.state);
  validateDiagnosticDetail(snapshot.diagnosticDetail, "snapshot diagnosticDetail");
  if (!Array.isArray(snapshot.attempts)) throw new AimockReducerCorruptionError("attempts must be an array");
  if (snapshot.attempts.length > 2) throw new AimockReducerCorruptionError("more than two handler attempts exist");
  if (snapshot.arm !== null && snapshot.arm !== undefined) validateArm(snapshot.arm, "arm");
  if (snapshot.lockedProviderIdentity !== null && snapshot.lockedProviderIdentity !== undefined) validateProviderIdentity(snapshot.lockedProviderIdentity, "lockedProviderIdentity");
  for (const [index, attempt] of snapshot.attempts.entries()) {
    if (!isObject(attempt)) throw new AimockReducerCorruptionError("handler attempt must be an object");
    validateAttempt(attempt as unknown as AimockHandlerAttempt, index, snapshot.lockedProviderIdentity ?? null, snapshot.deathPolicy);
  }
  if (snapshot.attempts.length > 0 && snapshot.lockedProviderIdentity === null) throw new AimockReducerCorruptionError("handler attempt has no locked provider identity");
  if (snapshot.attempts.length > 0 && snapshot.attempts[0]?.attempt !== 1) throw new AimockReducerCorruptionError("attempt 1 is missing");
  if (!Object.hasOwn(snapshot.commands, "arm") || !Object.hasOwn(snapshot.commands, "release") || !Object.hasOwn(snapshot.commands, "abort")) throw new AimockReducerCorruptionError("command references are incomplete");
  for (const command of [snapshot.commands.arm, snapshot.commands.release, snapshot.commands.abort]) if (command !== null && command !== undefined) {
    if (!isObject(command)) throw new AimockReducerCorruptionError("command reference must be an object");
    validateCommand(command, "command");
  }
  if (snapshot.commands.abort !== null && snapshot.commands.abort !== undefined && snapshot.commands.abort.authority !== "signed") throw new AimockReducerCorruptionError("abort command is not signed");
  if (snapshot.delivery.attempt !== null && snapshot.delivery.attempt !== 1 && snapshot.delivery.attempt !== 2) throw new AimockReducerCorruptionError("delivery attempt is invalid");
  if (snapshot.delivery.watermark !== null && snapshot.delivery.watermark !== undefined) {
    requiredString(snapshot.delivery.watermark.recordId, "delivery watermark recordId");
    if (snapshot.delivery.watermark.stream !== AIMOCK_EPISODE_STREAM) throw new AimockReducerCorruptionError("delivery watermark stream is invalid");
    if (snapshot.delivery.attempt !== snapshot.delivery.watermark.attempt) throw new AimockReducerCorruptionError("delivery attempt and watermark disagree");
  } else if (snapshot.delivery.attempt !== null) {
    throw new AimockReducerCorruptionError("delivery attempt has no watermark");
  }
  if (snapshot.state === "NoEpisode") {
    if (snapshot.arm !== null || snapshot.lockedProviderIdentity !== null || snapshot.attempts.length !== 0 || snapshot.terminal !== null || snapshot.delivery.watermark !== null || snapshot.commands.arm !== null || snapshot.commands.release !== null || snapshot.commands.abort !== null) throw new AimockReducerCorruptionError("NoEpisode contains episode data");
  } else {
    if (snapshot.arm === null || snapshot.commands.arm === null) throw new AimockReducerCorruptionError("episode has no durable Arm references");
  }
  if (snapshot.state === "Held" || snapshot.state === "ReleaseAuthorized" || snapshot.state === "DeliveryStarted" || snapshot.state === "Delivered" || snapshot.state === "DeliveryAmbiguous") {
    if (snapshot.lockedProviderIdentity === null || snapshot.attempts.length === 0) throw new AimockReducerCorruptionError(`${snapshot.state} lacks locked provider/attempt 1`);
  }
  if (snapshot.state === "ReleaseAuthorized" && snapshot.commands.release === null) throw new AimockReducerCorruptionError("ReleaseAuthorized lacks release command");
  if (snapshot.state === "AbortAuthorized" && (snapshot.commands.abort === null || snapshot.commands.abort.authority !== "signed")) throw new AimockReducerCorruptionError("AbortAuthorized lacks signed abort command");
  if (snapshot.state === "DeliveryStarted" || snapshot.state === "Delivered" || snapshot.state === "DeliveryAmbiguous") {
    if (snapshot.delivery.watermark === null) throw new AimockReducerCorruptionError(`${snapshot.state} lacks DeliveryStarted watermark`);
  }
  if (snapshot.state === "Abandoned" && snapshot.delivery.watermark !== null) throw new AimockReducerCorruptionError("Abandoned contains a delivery watermark");
  if (snapshot.state === "Aborted" && (snapshot.commands.abort === null || snapshot.commands.abort.authority !== "signed" || snapshot.terminal?.proofKind !== "signed-abort")) throw new AimockReducerCorruptionError("Aborted lacks signed abort authority");
  if (AIMOCK_TERMINAL_STATES.includes(snapshot.state as AimockTerminalState)) {
    if (snapshot.terminal === null || snapshot.terminal === undefined || !isObject(snapshot.terminal)) throw new AimockReducerCorruptionError(`${snapshot.state} lacks terminal proof`);
    validateTerminal(snapshot.terminal, snapshot.state as AimockTerminalState);
  } else if (snapshot.terminal !== null) {
    throw new AimockReducerCorruptionError("nonterminal state has terminal proof");
  }
  if (snapshot.state !== "DeliveryStarted" && snapshot.state !== "Delivered" && snapshot.state !== "DeliveryAmbiguous" && snapshot.delivery.watermark !== null) throw new AimockReducerCorruptionError("position has an early delivery watermark");
  if (snapshot.attempts.length === 2 && snapshot.attempts[1]?.attempt !== 2) throw new AimockReducerCorruptionError("attempt 2 is malformed");
}

function cloneFrozen<T>(value: T): T {
  const copy = structuredClone(value);
  const freeze = (current: unknown): void => {
    if (current === null || typeof current !== "object" || Object.isFrozen(current)) return;
    for (const child of Object.values(current)) freeze(child);
    Object.freeze(current);
  };
  freeze(copy);
  return copy;
}

function recordId(snapshot: AimockSnapshot, fact: AimockFact, suffix: string): string {
  return `aimock:${snapshot.actionId}:${snapshot.episode}:${snapshot.position.recordId}:${fact.factId}:${suffix}`;
}

function makeIntent(record: Record<string, unknown>, targetStream: AimockStream, kind: AimockDurableRecordIntent["kind"]): AimockDurableRecordIntent {
  const immutableRecord = cloneFrozen(record);
  return cloneFrozen({
    recordId: String(immutableRecord.recordId),
    targetStream,
    kind,
    record: immutableRecord,
    canonicalRecord: canonicalJson(immutableRecord),
  });
}

function makeNextSnapshot(snapshot: AimockSnapshot, state: AimockState, nextPosition: AimockPosition, changes: Partial<AimockSnapshot>): AimockSnapshot {
  return cloneFrozen({ ...snapshot, ...changes, state, position: nextPosition });
}

function makePositionPlan(snapshot: AimockSnapshot, intent: AimockDurableRecordIntent, state: AimockState): AimockAdvancePositionPlan {
  return cloneFrozen({ kind: "advance", fromRecordId: snapshot.position.recordId, recordId: intent.recordId, targetStream: intent.targetStream as typeof AIMOCK_EPISODE_STREAM | typeof AIMOCK_AUDIT_STREAM, state });
}

function makeEffects(snapshot: AimockSnapshot, intent: AimockDurableRecordIntent, state: AimockState, attempt: 1 | 2 | null): readonly AimockPostCommitEffect[] {
  if (attempt === null) return [];
  const effects: AimockPostCommitEffect[] = [];
  if (intent.kind === "HandlerAttemptClosed") {
    effects.push({ kind: "CloseHandlerAttempt", effectId: `${intent.recordId}:close`, requiresRecordId: intent.recordId, attempt });
  } else if (state === "DeliveryStarted") {
    effects.push(
      { kind: "PrepareResponse", effectId: `${intent.recordId}:prepare`, requiresRecordId: intent.recordId, attempt },
      { kind: "WriteResponseHeaders", effectId: `${intent.recordId}:headers`, requiresRecordId: intent.recordId, attempt },
      { kind: "WriteResponseBody", effectId: `${intent.recordId}:body`, requiresRecordId: intent.recordId, attempt },
      { kind: "EndResponse", effectId: `${intent.recordId}:end`, requiresRecordId: intent.recordId, attempt },
      { kind: "DeliverSocketBytes", effectId: `${intent.recordId}:socket`, requiresRecordId: intent.recordId, attempt },
    );
  } else if (state === "Aborted" || state === "Abandoned" || state === "DeliveryAmbiguous") {
    effects.push({ kind: "CloseHandlerAttempt", effectId: `${intent.recordId}:close`, requiresRecordId: intent.recordId, attempt });
  }
  return cloneFrozen(effects);
}

function acceptedReduction(snapshot: AimockSnapshot, fact: AimockFact, next: Omit<AimockSnapshot, "position" | "state"> & { state: AimockState }, kind: AimockDurableRecordIntent["kind"], fields: Record<string, unknown>, attempt: 1 | 2 | null = null): AimockReduction {
  const nextRecordId = recordId(snapshot, fact, next.state);
  const intent = makeIntent({
    schemaVersion: "chaos.aimock-episode-record/v2",
    recordId: nextRecordId,
    actionId: snapshot.actionId,
    episode: snapshot.episode,
    factId: fact.factId,
    kind,
    state: next.state,
    ...fields,
  }, kind === "EpisodeInputRejected" ? AIMOCK_AUDIT_STREAM : AIMOCK_EPISODE_STREAM, kind);
  const nextPosition = { stream: intent.targetStream, recordId: intent.recordId, sequence: snapshot.position.sequence + 1, state: next.state } as AimockPosition;
  const nextDraft = makeNextSnapshot(snapshot, next.state, nextPosition, next);
  const effects = makeEffects(snapshot, intent, next.state, attempt);
  return cloneFrozen({ nextDraft, durableIntents: [intent], positionPlan: makePositionPlan(snapshot, intent, next.state), postCommitEffects: effects });
}

function unchangedReduction(snapshot: AimockSnapshot, fact: AimockFact, reason: string): AimockReduction {
  const rejectionId = recordId(snapshot, fact, "rejected");
  const intent = makeIntent({
    schemaVersion: "chaos.aimock-episode-record/v2",
    recordId: rejectionId,
    actionId: snapshot.actionId,
    episode: snapshot.episode,
    factId: fact.factId,
    kind: "EpisodeInputRejected",
    state: snapshot.state,
    reason,
  }, AIMOCK_AUDIT_STREAM, "EpisodeInputRejected");
  return cloneFrozen({
    nextDraft: cloneFrozen(snapshot),
    durableIntents: [intent],
    positionPlan: { kind: "unchanged", position: cloneFrozen(snapshot.position) },
    postCommitEffects: [],
  });
}

function noOpReduction(snapshot: AimockSnapshot): AimockReduction {
  return cloneFrozen({
    nextDraft: cloneFrozen(snapshot),
    durableIntents: [],
    positionPlan: { kind: "unchanged", position: cloneFrozen(snapshot.position) },
    postCommitEffects: [],
  });
}

function commonFields(fact: AimockFact): Record<string, unknown> {
  return { diagnosticDetail: fact.diagnosticDetail ?? null };
}

function commandIsUsable(command: AimockCommandRef, signedOnly: boolean): boolean {
  return (command.authority === "signed" || (!signedOnly && command.authority === "local")) && command.commandId.length > 0 && command.authorityRef.length > 0;
}

function armMatches(left: AimockArmReferences, right: AimockArmReferences): boolean {
  return equalJson(left, right);
}

function providerMatches(snapshot: AimockSnapshot, identity: AimockProviderIdentity): boolean {
  return snapshot.lockedProviderIdentity !== null && equalJson(snapshot.lockedProviderIdentity, identity);
}

function closureCause(fact: UpstreamFailedFact | ClientDeathFact | ServiceShutdownFact | CrashRecoveredFact | AuthorityRevokedFact, afterDelivery: boolean): AimockTerminalProof {
  if (fact.kind === "ClientDeath") {
    validateDeathProof(fact.proof, "client death proof");
    return { cause: afterDelivery ? "ClientLostAfterDeliveryStarted" : "ClientLostBeforeDelivery", proofKind: "enrolled-death", proofRef: fact.proof.proofId };
  }
  const suffix = afterDelivery ? "AfterDeliveryStarted" : "BeforeDelivery";
  if (fact.kind === "UpstreamFailed") return { cause: `UpstreamFailed${suffix}`, proofKind: "upstream-failure", proofRef: fact.proofRef };
  if (fact.kind === "ServiceShutdown") return { cause: `ServiceShutdown${suffix}`, proofKind: "service-shutdown", proofRef: fact.proofRef };
  if (fact.kind === "CrashRecovered") return { cause: `CrashRecovered${suffix}`, proofKind: "crash-recovery", proofRef: fact.proofRef };
  return { cause: `AuthorityRevoked${suffix}`, proofKind: "authority-revocation", proofRef: fact.proofRef };
}

function isClosureFact(fact: AimockFact): fact is UpstreamFailedFact | ClientDeathFact | ServiceShutdownFact | CrashRecoveredFact | AuthorityRevokedFact {
  return fact.kind === "UpstreamFailed" || fact.kind === "ClientDeath" || fact.kind === "ServiceShutdown" || fact.kind === "CrashRecovered" || fact.kind === "AuthorityRevoked";
}

function validateFact(fact: AimockFact): void {
  requiredString(fact.factId, "factId");
  validateDiagnosticDetail(fact.diagnosticDetail, "fact diagnosticDetail");
  if (fact.kind === "ArmAuthorized") {
    validateCommand(fact.command, "ArmAuthorized.command");
    validateArm(fact.arm, "ArmAuthorized.arm");
  } else if (fact.kind === "InitialHandlerEntered") {
    validateArm(fact.arm, "InitialHandlerEntered.arm");
    validateProviderIdentity(fact.providerIdentity, "InitialHandlerEntered.providerIdentity");
    requiredString(fact.handlerRef, "InitialHandlerEntered.handlerRef");
    requiredString(fact.clientRef, "InitialHandlerEntered.clientRef");
  } else if (fact.kind === "ReleaseAuthorized") {
    validateCommand(fact.command, "ReleaseAuthorized.command");
  } else if (fact.kind === "AbortAuthorized") {
    validateCommand(fact.command, "AbortAuthorized.command");
  } else if (fact.kind === "CompleteAuthorizedAbort") {
    requiredString(fact.commandId, "CompleteAuthorizedAbort.commandId");
    requiredString(fact.proofRef, "CompleteAuthorizedAbort.proofRef");
  } else if (fact.kind === "OriginalHandlerReady") {
    validateProviderIdentity(fact.providerIdentity, "OriginalHandlerReady.providerIdentity");
    requiredString(fact.handlerRef, "OriginalHandlerReady.handlerRef");
    requiredString(fact.clientRef, "OriginalHandlerReady.clientRef");
  } else if (fact.kind === "C12ReplacementReady") {
    validateProviderIdentity(fact.providerIdentity, "C12ReplacementReady.providerIdentity");
    requiredString(fact.handlerRef, "C12ReplacementReady.handlerRef");
    requiredString(fact.clientRef, "C12ReplacementReady.clientRef");
  } else if (fact.kind === "ClientDeath") {
    if (!Number.isSafeInteger(fact.attempt) || fact.attempt < 1) throw new AimockReducerCorruptionError("ClientDeath.attempt is invalid");
    validateDeathProof(fact.proof, "ClientDeath.proof");
  } else if (fact.kind === "UpstreamFailed" || fact.kind === "ServiceShutdown" || fact.kind === "CrashRecovered" || fact.kind === "AuthorityRevoked") {
    requiredString(fact.proofRef, `${fact.kind}.proofRef`);
  } else if (fact.kind === "ConfirmedResponseFlush") {
    requiredString(fact.proofRef, "ConfirmedResponseFlush.proofRef");
  } else if (fact.kind === "TransportAudit") {
    requiredString(fact.auditRef, "TransportAudit.auditRef");
  }
}

function makeAttempt(attempt: 1 | 2, handlerRef: string, clientRef: string, providerIdentity: AimockProviderIdentity): AimockHandlerAttempt {
  return { attempt, handlerRef, clientRef, providerIdentity, status: "open", closedByRecordId: null, deathProof: null };
}

function matchCurrentHandler(snapshot: AimockSnapshot, attempt: number, handlerRef: string, clientRef: string, providerIdentity: AimockProviderIdentity): boolean {
  const current = snapshot.attempts[attempt - 1];
  return current?.attempt === attempt && current.status === "open" && current.handlerRef === handlerRef && current.clientRef === clientRef && providerMatches(snapshot, providerIdentity);
}

function reduceInternal(snapshot: AimockSnapshot, fact: AimockFact): AimockReduction {
  if (snapshot.state === "NoEpisode") {
    if (fact.kind === "ServiceShutdown" || fact.kind === "CrashRecovered") return noOpReduction(snapshot);
    if (fact.kind === "ArmAuthorized" && commandIsUsable(fact.command, false)) {
      return acceptedReduction(snapshot, fact, {
        ...snapshot,
        state: "Armed",
        arm: fact.arm,
        commands: { arm: fact.command, release: null, abort: null },
        diagnosticDetail: fact.diagnosticDetail ?? null,
      }, "EpisodeStateChanged", { command: fact.command, arm: fact.arm, ...commonFields(fact) });
    }
    return unchangedReduction(snapshot, fact, "fact is not legal for NoEpisode");
  }

  if (snapshot.state === "Armed") {
    if (fact.kind === "InitialHandlerEntered" && snapshot.arm !== null && armMatches(snapshot.arm, fact.arm) && fact.clientRef === snapshot.arm.boundClientRef) {
      const attempt = makeAttempt(1, fact.handlerRef, fact.clientRef, fact.providerIdentity);
      return acceptedReduction(snapshot, fact, {
        ...snapshot,
        state: "Held",
        lockedProviderIdentity: fact.providerIdentity,
        attempts: [attempt],
        delivery: { attempt: null, watermark: null },
        diagnosticDetail: fact.diagnosticDetail ?? null,
      }, "EpisodeStateChanged", { arm: fact.arm, providerIdentity: fact.providerIdentity, attempt, ...commonFields(fact) });
    }
    if (fact.kind === "AbortAuthorized" && commandIsUsable(fact.command, true)) {
      return acceptedReduction(snapshot, fact, {
        ...snapshot,
        state: "AbortAuthorized",
        commands: { ...snapshot.commands, abort: fact.command },
        diagnosticDetail: fact.diagnosticDetail ?? null,
      }, "EpisodeStateChanged", { command: fact.command, ...commonFields(fact) });
    }
    if (isClosureFact(fact)) {
      const terminal = closureCause(fact, false);
      return acceptedReduction(snapshot, fact, {
        ...snapshot,
        state: "Abandoned",
        terminal,
        diagnosticDetail: fact.diagnosticDetail ?? null,
      }, "EpisodeStateChanged", { terminal, ...commonFields(fact) }, null);
    }
    return unchangedReduction(snapshot, fact, "fact is not legal for Armed");
  }

  if (snapshot.state === "Held") {
    if (fact.kind === "ReleaseAuthorized" && commandIsUsable(fact.command, false)) {
      return acceptedReduction(snapshot, fact, {
        ...snapshot,
        state: "ReleaseAuthorized",
        commands: { ...snapshot.commands, release: fact.command },
        diagnosticDetail: fact.diagnosticDetail ?? null,
      }, "EpisodeStateChanged", { command: fact.command, ...commonFields(fact) });
    }
    if (fact.kind === "AbortAuthorized" && commandIsUsable(fact.command, true)) {
      return acceptedReduction(snapshot, fact, {
        ...snapshot,
        state: "AbortAuthorized",
        commands: { ...snapshot.commands, abort: fact.command },
        diagnosticDetail: fact.diagnosticDetail ?? null,
      }, "EpisodeStateChanged", { command: fact.command, ...commonFields(fact) });
    }
    if (fact.kind === "ClientDeath" && fact.attempt !== 1) return unchangedReduction(snapshot, fact, "death proof names a non-current handler attempt");
    if (fact.kind === "ClientDeath" && snapshot.deathPolicy === "c12" && fact.attempt === 1) {
      const current = snapshot.attempts[0];
      if (current !== undefined && current.status === "open" && providerMatches(snapshot, current.providerIdentity)) {
        const closedRecordId = recordId(snapshot, fact, "HandlerAttemptClosed");
        const closed: AimockHandlerAttempt = { ...current, status: "closed", closedByRecordId: closedRecordId, deathProof: fact.proof };
        return acceptedReduction(snapshot, fact, {
          ...snapshot,
          state: "Held",
          attempts: [closed],
          diagnosticDetail: fact.diagnosticDetail ?? null,
        }, "HandlerAttemptClosed", { attempt: 1, proof: fact.proof, ...commonFields(fact) }, 1);
      }
      return unchangedReduction(snapshot, fact, "C12 attempt 1 is already closed or not current");
    }
    if (isClosureFact(fact)) {
      const terminal = closureCause(fact, false);
      return acceptedReduction(snapshot, fact, {
        ...snapshot,
        state: "Abandoned",
        terminal,
        diagnosticDetail: fact.diagnosticDetail ?? null,
      }, "EpisodeStateChanged", { terminal, ...commonFields(fact) }, snapshot.attempts[0]?.status === "open" ? 1 : null);
    }
    return unchangedReduction(snapshot, fact, "fact is not legal for Held");
  }

  if (snapshot.state === "ReleaseAuthorized") {
    if (fact.kind === "AbortAuthorized" && commandIsUsable(fact.command, true)) {
      return acceptedReduction(snapshot, fact, {
        ...snapshot,
        state: "AbortAuthorized",
        commands: { ...snapshot.commands, abort: fact.command },
        diagnosticDetail: fact.diagnosticDetail ?? null,
      }, "EpisodeStateChanged", { command: fact.command, ...commonFields(fact) });
    }
    if (fact.kind === "OriginalHandlerReady" && matchCurrentHandler(snapshot, 1, fact.handlerRef, fact.clientRef, fact.providerIdentity)) {
      const watermark: AimockDeliveryWatermark = { recordId: recordId(snapshot, fact, "DeliveryStarted"), stream: AIMOCK_EPISODE_STREAM, attempt: 1 };
      const terminalFree: AimockSnapshot = { ...snapshot, state: "DeliveryStarted", delivery: { attempt: 1, watermark }, diagnosticDetail: fact.diagnosticDetail ?? null };
      return acceptedReduction(snapshot, fact, terminalFree, "EpisodeStateChanged", { attempt: 1, watermark, ...commonFields(fact) }, 1);
    }
    if (fact.kind === "C12ReplacementReady" && snapshot.deathPolicy === "c12" && snapshot.attempts[0]?.status === "closed" && providerMatches(snapshot, fact.providerIdentity)) {
      const watermark: AimockDeliveryWatermark = { recordId: recordId(snapshot, fact, "DeliveryStarted"), stream: AIMOCK_EPISODE_STREAM, attempt: 2 };
      const replacement = makeAttempt(2, fact.handlerRef, fact.clientRef, fact.providerIdentity);
      const terminalFree: AimockSnapshot = { ...snapshot, state: "DeliveryStarted", attempts: [snapshot.attempts[0], replacement], delivery: { attempt: 2, watermark }, diagnosticDetail: fact.diagnosticDetail ?? null };
      return acceptedReduction(snapshot, fact, terminalFree, "EpisodeStateChanged", { attempt: 2, watermark, replacement, ...commonFields(fact) }, 2);
    }
    if (fact.kind === "ClientDeath" && fact.attempt !== 1) return unchangedReduction(snapshot, fact, "death proof names a non-current handler attempt");
    if (fact.kind === "ClientDeath" && snapshot.deathPolicy === "c12" && fact.attempt === 1) {
      const current = snapshot.attempts[0];
      if (current === undefined || current.status !== "open") return unchangedReduction(snapshot, fact, "C12 attempt 1 is already closed or not current");
      if (matchCurrentHandler(snapshot, 1, current.handlerRef, current.clientRef, current.providerIdentity)) {
        const closedRecordId = recordId(snapshot, fact, "HandlerAttemptClosed");
        const closed: AimockHandlerAttempt = { ...current, status: "closed", closedByRecordId: closedRecordId, deathProof: fact.proof };
        return acceptedReduction(snapshot, fact, { ...snapshot, state: "ReleaseAuthorized", attempts: [closed], diagnosticDetail: fact.diagnosticDetail ?? null }, "HandlerAttemptClosed", { attempt: 1, proof: fact.proof, ...commonFields(fact) }, 1);
      }
      return unchangedReduction(snapshot, fact, "C12 attempt 1 is not current");
    }
    if (isClosureFact(fact)) {
      const terminal = closureCause(fact, false);
      return acceptedReduction(snapshot, fact, { ...snapshot, state: "Abandoned", terminal, diagnosticDetail: fact.diagnosticDetail ?? null }, "EpisodeStateChanged", { terminal, ...commonFields(fact) }, snapshot.attempts[0]?.status === "open" ? 1 : null);
    }
    return unchangedReduction(snapshot, fact, "fact is not legal for ReleaseAuthorized");
  }

  if (snapshot.state === "AbortAuthorized") {
    if (fact.kind === "CompleteAuthorizedAbort" && snapshot.commands.abort?.authority === "signed" && fact.commandId === snapshot.commands.abort.commandId) {
      const terminal: AimockTerminalProof = { cause: "SignedAbortBeforeDelivery", proofKind: "signed-abort", proofRef: fact.proofRef };
      return acceptedReduction(snapshot, fact, { ...snapshot, state: "Aborted", terminal, diagnosticDetail: fact.diagnosticDetail ?? null }, "EpisodeStateChanged", { terminal, ...commonFields(fact) }, snapshot.attempts[0]?.status === "open" ? 1 : null);
    }
    if (isClosureFact(fact)) {
      const terminal: AimockTerminalProof = { cause: "SignedAbortBeforeDelivery", proofKind: "signed-abort", proofRef: snapshot.commands.abort?.authorityRef ?? "" };
      return acceptedReduction(snapshot, fact, { ...snapshot, state: "Aborted", terminal, diagnosticDetail: fact.diagnosticDetail ?? null }, "EpisodeStateChanged", { terminal, ...commonFields(fact) }, snapshot.attempts[0]?.status === "open" ? 1 : null);
    }
    return unchangedReduction(snapshot, fact, "fact is not legal for AbortAuthorized");
  }

  if (snapshot.state === "DeliveryStarted") {
    if (fact.kind === "ConfirmedResponseFlush" && snapshot.delivery.attempt === fact.attempt) {
      const terminal: AimockTerminalProof = { cause: "ResponseFlushed", proofKind: "response-flush", proofRef: fact.proofRef };
      return acceptedReduction(snapshot, fact, { ...snapshot, state: "Delivered", terminal, diagnosticDetail: fact.diagnosticDetail ?? null }, "EpisodeStateChanged", { terminal, ...commonFields(fact) });
    }
    if (isClosureFact(fact) && (fact.kind !== "ClientDeath" || fact.attempt === snapshot.delivery.attempt)) {
      const terminal = closureCause(fact, true);
      return acceptedReduction(snapshot, fact, { ...snapshot, state: "DeliveryAmbiguous", terminal, diagnosticDetail: fact.diagnosticDetail ?? null }, "EpisodeStateChanged", { terminal, ...commonFields(fact) }, snapshot.delivery.attempt);
    }
    return unchangedReduction(snapshot, fact, "fact is not legal for DeliveryStarted");
  }

  return unchangedReduction(snapshot, fact, "terminal states are immutable");
}

export function reduceAimock(snapshot: AimockSnapshot, fact: AimockFact): AimockReduction {
  validateAimockSnapshot(snapshot);
  validateFact(fact);
  return reduceInternal(cloneFrozen(snapshot), cloneFrozen(fact));
}

export const reduceAimockSnapshot = reduceAimock;
export const applyAimockFact = reduceAimock;

export function materializeAimockReduction(reduction: AimockReduction, receipts: readonly AimockAppendReceipt[]): AimockSnapshot {
  if (!Object.isFrozen(reduction) || !Object.isFrozen(reduction.nextDraft) || !Object.isFrozen(reduction.durableIntents)) throw new AimockAppendReceiptError("reduction is not immutable");
  if (receipts.length !== reduction.durableIntents.length) throw new AimockAppendReceiptError("missing or extra append receipt");
  for (const [index, intent] of reduction.durableIntents.entries()) {
    const receipt = receipts[index];
    if (receipt === undefined) throw new AimockAppendReceiptError("missing append receipt");
    if (receipt.recordId !== intent.recordId) throw new AimockAppendReceiptError(`receipt ${index} is reordered or has the wrong record`);
    if (receipt.targetStream !== intent.targetStream) throw new AimockAppendReceiptError(`receipt ${index} targets the wrong stream`);
    if (receipt.fsyncAcknowledged !== true) throw new AimockAppendReceiptError(`receipt ${index} is not a durable fsync acknowledgement`);
    if (receipt.position.recordId !== intent.recordId || receipt.position.stream !== intent.targetStream || receipt.position.state !== reduction.nextDraft.state || receipt.position.sequence !== reduction.nextDraft.position.sequence) throw new AimockAppendReceiptError(`receipt ${index} has the wrong committed position`);
  }
  return cloneFrozen(reduction.nextDraft);
}

export const materializeAimock = materializeAimockReduction;
