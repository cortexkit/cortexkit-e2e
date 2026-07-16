import { canonicalJson } from "./durable.js";
import { AIMOCK_EPISODE_STREAM, AIMOCK_QUARANTINE_STREAM, type AimockTerminalCause } from "./aimock-reducer.js";
export { AIMOCK_EPISODE_STREAM, AIMOCK_QUARANTINE_STREAM } from "./aimock-reducer.js";

export const AIMOCK_LEGACY_MIGRATION_VERSION = "chaos.aimock-legacy-migration/v1" as const;
export type LegacyEpisodeState = "Armed" | "Matched" | "HandlerEntered" | "Held" | "Released" | "DeliveryStarted" | "DeliveryComplete" | "AbandonAuthorized" | "Abandoned" | "AbortAuthorized" | "AbortedBeforeDelivery" | "DeliveryFailedBeforeStart" | "Disarmed" | "DeliveryAmbiguous";
export type LegacyNonStateKind = "IngressObserved" | "TransportAudit" | "CommandRejected" | "ScriptSelected" | "HandlerAttemptClosed" | "EpisodeInputRejected";
export type LegacyRecordKind = LegacyEpisodeState | LegacyNonStateKind;

export interface LegacySourceFileIdentity { readonly device: string; readonly inode: string; }
export interface LegacySourceFile { readonly sourceFileIdentity: LegacySourceFileIdentity; readonly sourceFileSize: number; readonly sourceFileSha256: string; readonly sourceFinalHead: string; readonly mappingVersion?: typeof AIMOCK_LEGACY_MIGRATION_VERSION; }
export interface LegacyMigrationBinding extends LegacySourceFile { readonly mappingVersion: typeof AIMOCK_LEGACY_MIGRATION_VERSION; }
export type LegacyProof =
  | { readonly kind: "signed-release"; readonly valid: boolean; readonly proofRef: string }
  | { readonly kind: "local-direct-release"; readonly provenanceRef: string }
  | { readonly kind: "signed-abort"; readonly valid: boolean; readonly proofRef: string }
  | { readonly kind: "enrolled-death"; readonly proofRef: string; readonly enrollmentId: string }
  | { readonly kind: "upstream-failure"; readonly proofRef: string }
  | { readonly kind: "service-shutdown"; readonly proofRef: string }
  | { readonly kind: "crash-recovery"; readonly proofRef: string }
  | { readonly kind: "authority-revocation"; readonly proofRef: string }
  | { readonly kind: "response-flush"; readonly valid: boolean; readonly proofRef: string };
export interface LegacyRecord {
  readonly recordId: string;
  readonly sequence: number;
  readonly kind: LegacyRecordKind;
  readonly actionId?: string;
  readonly episode?: number;
  readonly state?: LegacyEpisodeState;
  readonly auditRef?: string;
  readonly proof?: LegacyProof;
  readonly deliveryWatermark?: { readonly recordId: string; readonly fsyncAcknowledged: boolean };
}
export interface LegacyJournal { readonly version?: string; readonly source: LegacySourceFile | null; readonly records: readonly LegacyRecord[]; }
export interface ExistingAimockV2Journal { readonly exists: true; readonly migrationBinding?: LegacyMigrationBinding; }
export interface AimockLegacyMigrationRequest { readonly scope: "production" | "local"; readonly legacy: LegacyJournal; readonly existingV2Journal?: ExistingAimockV2Journal; }
export interface AimockLegacyMigrationIntent {
  readonly recordId: string;
  readonly targetStream: typeof AIMOCK_EPISODE_STREAM | typeof AIMOCK_QUARANTINE_STREAM;
  readonly kind: "LegacyMigrationAccepted" | "LegacyStateMapped" | "LegacyAbortRejected" | "LegacyMigrationQuarantined";
  readonly record: Readonly<Record<string, unknown>>;
  readonly canonicalRecord: string;
}
export interface AimockLegacyMigrationPlan { readonly status: "accepted" | "already-migrated" | "quarantined"; readonly intents: readonly AimockLegacyMigrationIntent[]; readonly binding: LegacyMigrationBinding | null; readonly reason: string | null; }

const STATES = new Set<LegacyEpisodeState>(["Armed", "Matched", "HandlerEntered", "Held", "Released", "DeliveryStarted", "DeliveryComplete", "AbandonAuthorized", "Abandoned", "AbortAuthorized", "AbortedBeforeDelivery", "DeliveryFailedBeforeStart", "Disarmed", "DeliveryAmbiguous"]);
const NON_STATES = new Set<LegacyNonStateKind>(["IngressObserved", "TransportAudit", "CommandRejected", "ScriptSelected", "HandlerAttemptClosed", "EpisodeInputRejected"]);
const NEXT: Readonly<Record<LegacyEpisodeState, readonly LegacyEpisodeState[]>> = {
  Armed: ["Matched", "Disarmed"], Matched: ["HandlerEntered", "Disarmed"], HandlerEntered: ["Held", "Disarmed"], Held: ["Released", "AbandonAuthorized", "AbortAuthorized"], Released: ["DeliveryStarted", "DeliveryFailedBeforeStart"], DeliveryStarted: ["DeliveryComplete", "DeliveryAmbiguous"], DeliveryComplete: [], AbandonAuthorized: ["Abandoned"], Abandoned: [], AbortAuthorized: ["AbortedBeforeDelivery"], AbortedBeforeDelivery: [], DeliveryFailedBeforeStart: [], Disarmed: [], DeliveryAmbiguous: [],
};
const SHA256 = /^[0-9a-f]{64}$/;
const UNSIGNED = /^(0|[1-9][0-9]*)$/;
const MAX_REF_BYTES = 512;

function freeze<T>(value: T): T { const copy = structuredClone(value); const walk = (entry: unknown): void => { if (entry === null || typeof entry !== "object" || Object.isFrozen(entry)) return; for (const child of Object.values(entry)) walk(child); Object.freeze(entry); }; walk(copy); return copy; }
function validRef(value: unknown): value is string { return typeof value === "string" && value.length > 0 && new TextEncoder().encode(value).byteLength <= MAX_REF_BYTES; }
function validSource(source: LegacySourceFile | null): source is LegacySourceFile { return source !== null && validRef(source.sourceFileIdentity?.device) && validRef(source.sourceFileIdentity?.inode) && UNSIGNED.test(source.sourceFileIdentity.device) && UNSIGNED.test(source.sourceFileIdentity.inode) && Number.isSafeInteger(source.sourceFileSize) && source.sourceFileSize >= 0 && validRef(source.sourceFileSha256) && SHA256.test(source.sourceFileSha256) && validRef(source.sourceFinalHead) && SHA256.test(source.sourceFinalHead) && (source.mappingVersion === undefined || source.mappingVersion === AIMOCK_LEGACY_MIGRATION_VERSION); }
function makeBinding(source: LegacySourceFile): LegacyMigrationBinding { return freeze({ sourceFileIdentity: { device: source.sourceFileIdentity.device, inode: source.sourceFileIdentity.inode }, sourceFileSize: source.sourceFileSize, sourceFileSha256: source.sourceFileSha256, sourceFinalHead: source.sourceFinalHead, mappingVersion: AIMOCK_LEGACY_MIGRATION_VERSION }); }
function same(left: unknown, right: unknown): boolean { return canonicalJson(left) === canonicalJson(right); }
function makeIntent(id: string, kind: AimockLegacyMigrationIntent["kind"], fields: Record<string, unknown>, stream: AimockLegacyMigrationIntent["targetStream"]): AimockLegacyMigrationIntent { const record = freeze({ schemaVersion: AIMOCK_LEGACY_MIGRATION_VERSION, recordId: id, kind, ...fields }); return freeze({ recordId: id, targetStream: stream, kind, record, canonicalRecord: canonicalJson(record) }); }
function quarantine(request: AimockLegacyMigrationRequest, reason: string): AimockLegacyMigrationPlan { const source = request.legacy.source; const id = `aimock:legacy:${validRef(source?.sourceFinalHead) ? source.sourceFinalHead : "unknown"}:quarantined`; const intent = makeIntent(id, "LegacyMigrationQuarantined", { scope: request.scope, reason, source: source ?? null }, AIMOCK_QUARANTINE_STREAM); return freeze({ status: "quarantined", intents: [intent], binding: null, reason }); }
function normalizedState(record: LegacyRecord): LegacyEpisodeState | null { const kindIsState = STATES.has(record.kind as LegacyEpisodeState); if (record.state !== undefined) { if (!STATES.has(record.state) || !kindIsState || record.kind !== record.state) return null; return record.state; } return kindIsState ? record.kind as LegacyEpisodeState : null; }
function proofRef(proof: LegacyProof | undefined, kind: LegacyProof["kind"]): string | null { if (proof === undefined || proof.kind !== kind) return null; if (proof.kind === "signed-release" || proof.kind === "signed-abort" || proof.kind === "response-flush") return proof.valid && validRef(proof.proofRef) ? proof.proofRef : null; if (proof.kind === "local-direct-release") return validRef(proof.provenanceRef) ? proof.provenanceRef : null; return validRef(proof.proofRef) ? proof.proofRef : null; }
function stateRecords(journal: LegacyJournal): { states: Map<string, LegacyRecord[]>; audits: Map<string, string[]> } | string {
  if (journal.records.length === 0) return "legacy journal is empty"; const states = new Map<string, LegacyRecord[]>(); const audits = new Map<string, string[]>(); let expected = 1;
  for (const record of journal.records) {
    if (!Number.isSafeInteger(record.sequence) || record.sequence !== expected++) return "legacy journal sequence is missing or reordered"; if (!validRef(record.recordId)) return "legacy record identity is invalid";
    if (record.state !== undefined && !STATES.has(record.kind as LegacyEpisodeState)) return "non-state record carries a contradictory state";
    const state = normalizedState(record); if (state !== null) { const episode = record.episode; if (!validRef(record.actionId) || episode === undefined || !Number.isSafeInteger(episode) || episode < 0) return "legacy state identity is invalid"; const key = `${record.actionId}\0${episode}`; const list = states.get(key) ?? []; list.push({ ...record, state, episode }); states.set(key, list); } else if (NON_STATES.has(record.kind as LegacyNonStateKind)) { if (!validRef(record.auditRef ?? record.recordId)) return "legacy audit reference is invalid"; const key = record.actionId !== undefined && record.episode !== undefined ? `${record.actionId}\0${record.episode}` : "global"; const list = audits.get(key) ?? []; list.push(record.auditRef ?? record.recordId); audits.set(key, list); } else return "legacy journal contains an unknown record kind";
  }
  return { states, audits };
}
function validateChains(grouped: Map<string, LegacyRecord[]>): string | null {
  const byAction = new Map<string, number[]>();
  for (const [key, records] of grouped) { const [actionId, episodeText] = key.split("\0"); const episode = Number(episodeText); const episodes = byAction.get(actionId ?? "") ?? []; episodes.push(episode); byAction.set(actionId ?? "", episodes); if (records[0]?.state !== "Armed") return "legacy episode does not begin Armed"; for (let index = 1; index < records.length; index += 1) { const previous = records[index - 1]?.state; const current = records[index]?.state; if (previous === undefined || current === undefined || !NEXT[previous].includes(current)) return "legacy episode violates the old transition graph"; } }
  for (const episodes of byAction.values()) { episodes.sort((left, right) => left - right); for (let index = 0; index < episodes.length; index += 1) if (episodes[index] !== index) return "legacy action episodes are not contiguous from zero"; }
  return null;
}
function mappingFor(request: AimockLegacyMigrationRequest, key: string, records: readonly LegacyRecord[], audits: readonly string[], binding: LegacyMigrationBinding): AimockLegacyMigrationIntent[] | string {
  const final = records.at(-1); if (final === undefined || final.state === undefined) return "legacy episode has no final state"; const actionId = final.actionId ?? ""; const oldEpisode = final.episode ?? -1; const base = { actionId, episode: oldEpisode + 1, sourceRecordIds: records.map((record) => record.recordId), auditRecordIds: audits };
  const mapped = (state: string, cause: AimockTerminalCause | null, proof: LegacyProof | null, ordinal: number): AimockLegacyMigrationIntent => makeIntent(`aimock:legacy:${binding.sourceFinalHead}:mapped:${actionId}:${oldEpisode}:${ordinal}`, "LegacyStateMapped", { ...base, state, cause, proof }, AIMOCK_EPISODE_STREAM);
  const watermark = records.find((record) => record.state === "DeliveryStarted")?.deliveryWatermark; const flushRef = proofRef(final.proof, "response-flush");
  if (final.state === "Armed" || final.state === "Matched" || final.state === "HandlerEntered" || final.state === "Held") return [mapped("Abandoned", "CrashRecoveredBeforeDelivery", { kind: "crash-recovery", proofRef: `legacy:${final.recordId}` }, 1)];
  if (final.state === "Released") { const releaseRef = proofRef(final.proof, "signed-release"); const local = final.proof?.kind === "local-direct-release" && validRef(final.proof.provenanceRef); if (releaseRef === null && !local) return "Released lacks valid release provenance"; return [mapped("ReleaseAuthorized", null, final.proof ?? null, 1), mapped("Abandoned", "CrashRecoveredBeforeDelivery", { kind: "crash-recovery", proofRef: `legacy:${final.recordId}` }, 2)]; }
  if (final.state === "DeliveryStarted") { if (watermark?.fsyncAcknowledged !== true) return "DeliveryStarted lacks durable watermark"; return [mapped("DeliveryAmbiguous", "CrashRecoveredAfterDeliveryStarted", { kind: "crash-recovery", proofRef: `legacy:${final.recordId}` }, 1)]; }
  if (final.state === "DeliveryComplete") { if (watermark?.fsyncAcknowledged !== true || flushRef === null) return "DeliveryComplete lacks prior watermark or durable flush"; return [mapped("Delivered", "ResponseFlushed", final.proof ?? null, 1)]; }
  if (final.state === "AbandonAuthorized" || final.state === "Abandoned") { if (final.proof?.kind !== "enrolled-death" || !validRef(final.proof.enrollmentId)) return "abandonment lacks enrolled death proof"; return [mapped("Abandoned", "ClientLostBeforeDelivery", final.proof, 1)]; }
  if (final.state === "AbortAuthorized" || final.state === "AbortedBeforeDelivery") { const abortRef = proofRef(final.proof, "signed-abort"); if (abortRef !== null) return [mapped("Aborted", "SignedAbortBeforeDelivery", final.proof ?? null, 1)]; if (request.scope === "local" && records.every((record) => record.state !== "DeliveryStarted" && record.deliveryWatermark === undefined)) return [makeIntent(`aimock:legacy:${binding.sourceFinalHead}:abort-rejected:${actionId}:${oldEpisode}`, "LegacyAbortRejected", { ...base, reason: "missing signed abort authority" }, AIMOCK_EPISODE_STREAM), mapped("Abandoned", "CrashRecoveredBeforeDelivery", { kind: "crash-recovery", proofRef: `legacy:${final.recordId}` }, 2)]; return "abort lacks signed authority"; }
  if (final.state === "DeliveryFailedBeforeStart") { if (final.proof?.kind === "upstream-failure") return [mapped("Abandoned", "UpstreamFailedBeforeDelivery", final.proof, 1)]; if (final.proof?.kind === "enrolled-death") return [mapped("Abandoned", "ClientLostBeforeDelivery", final.proof, 1)]; return "DeliveryFailedBeforeStart lacks typed failure proof"; }
  if (final.state === "Disarmed") { if (final.proof?.kind === "service-shutdown") return [mapped("Abandoned", "ServiceShutdownBeforeDelivery", final.proof, 1)]; if (final.proof?.kind === "crash-recovery") return [mapped("Abandoned", "CrashRecoveredBeforeDelivery", final.proof, 1)]; if (final.proof?.kind === "authority-revocation") return [mapped("Abandoned", "AuthorityRevokedBeforeDelivery", final.proof, 1)]; return "Disarmed lacks typed closure proof"; }
  return "ambiguous legacy terminal requires quarantine";
}

export function planAimockLegacyMigration(request: AimockLegacyMigrationRequest): AimockLegacyMigrationPlan {
  if (request.scope === "production") return quarantine(request, "production quarantines every legacy or unsigned journal");
  if (!validSource(request.legacy.source)) return quarantine(request, "legacy source binding is malformed or not canonical");
  const binding = makeBinding(request.legacy.source); if (request.existingV2Journal?.exists === true) { if (request.existingV2Journal.migrationBinding === undefined) return quarantine(request, "existing v2 journal lacks migration binding"); if (!same(request.existingV2Journal.migrationBinding, binding)) return quarantine(request, "existing v2 journal migration binding differs"); return freeze({ status: "already-migrated", intents: [], binding, reason: null }); }
  const decoded = stateRecords(request.legacy); if (typeof decoded === "string") return quarantine(request, decoded); const chainError = validateChains(decoded.states); if (chainError !== null) return quarantine(request, chainError);
  const mappings: AimockLegacyMigrationIntent[] = []; const actionKeys = [...decoded.states.keys()].sort(); for (const key of actionKeys) { const perEpisode = mappingFor(request, key, decoded.states.get(key) ?? [], [...(decoded.audits.get(key) ?? []), ...(decoded.audits.get("global") ?? [])], binding); if (typeof perEpisode === "string") return quarantine(request, perEpisode); mappings.push(...perEpisode); }
  const accepted = makeIntent(`aimock:legacy:${binding.sourceFinalHead}:accepted`, "LegacyMigrationAccepted", { binding, sourceRecordCount: request.legacy.records.length, sourceFinalHead: binding.sourceFinalHead }, AIMOCK_EPISODE_STREAM);
  return freeze({ status: "accepted", intents: [accepted, ...mappings], binding, reason: null });
}
