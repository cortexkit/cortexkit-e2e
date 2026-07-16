export const AIMOCK_LOCAL_EPISODE_STREAM = "aimock-local-episodes.v1.jsonl" as const;
export const AIMOCK_LOCAL_QUARANTINE_STREAM = "aimock-local-episodes-quarantine.v1.jsonl" as const;
type AimockTerminalCause = "ResponseFlushed" | "SignedAbortBeforeDelivery" | "UpstreamFailedBeforeDelivery" | "ClientLostBeforeDelivery" | "ServiceShutdownBeforeDelivery" | "CrashRecoveredBeforeDelivery" | "AuthorityRevokedBeforeDelivery" | "UpstreamFailedAfterDeliveryStarted" | "ClientLostAfterDeliveryStarted" | "ServiceShutdownAfterDeliveryStarted" | "CrashRecoveredAfterDeliveryStarted" | "AuthorityRevokedAfterDeliveryStarted";

export const AIMOCK_LEGACY_MIGRATION_VERSION = "chaos.aimock-legacy-migration/v1" as const;
export const AIMOCK_LOCAL_RECORD_VERSION = "chaos.aimock-local-episode-record/v1" as const;
export type LegacyEpisodeState = "Armed" | "Matched" | "HandlerEntered" | "Held" | "Released" | "DeliveryStarted" | "DeliveryComplete" | "AbandonAuthorized" | "Abandoned" | "AbortAuthorized" | "AbortedBeforeDelivery" | "DeliveryFailedBeforeStart" | "Disarmed" | "DeliveryAmbiguous";
export type LegacyNonStateKind = "IngressObserved" | "TransportAudit" | "CommandRejected" | "HandlerAttemptClosed" | "ScriptSelected";
export type LegacyRecordKind = LegacyEpisodeState | LegacyNonStateKind;
export interface LegacySourceFileIdentity { readonly device: string; readonly inode: string; }
export interface LegacySourcePosition { readonly stream: "legacy.jsonl"; readonly fileIdentity: LegacySourceFileIdentity; readonly sequence: number; readonly startOffset: string; readonly endOffset: string; readonly framedLength: number; readonly frameDigest: string; readonly headDigest: string; }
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
  | { readonly kind: "post-start-cause"; readonly cause: "UpstreamFailedAfterDeliveryStarted" | "ClientLostAfterDeliveryStarted" | "ServiceShutdownAfterDeliveryStarted" | "CrashRecoveredAfterDeliveryStarted" | "AuthorityRevokedAfterDeliveryStarted"; readonly proofRef: string; readonly sourceRecordId: string };
export interface LegacyRecord { readonly recordId: string; readonly kind: LegacyRecordKind; readonly sequence: number; readonly position: LegacySourcePosition; readonly actionId?: string; readonly episode?: number; readonly state?: LegacyEpisodeState; readonly proof?: LegacyProof; readonly auditRef?: string; }
export interface LegacyJournal { readonly version?: "unversioned" | "legacy/v1"; readonly source: LegacySourceFile | null; readonly records: readonly LegacyRecord[]; }
export interface ExistingAimockV2Journal { readonly exists: true; readonly migrationBinding?: LegacyMigrationBinding; }
export interface AimockLegacyMigrationRequest { readonly scope: "production" | "local"; readonly legacy: LegacyJournal; readonly existingV2Journal?: ExistingAimockV2Journal; }
export interface AimockLegacyMigrationIntent { readonly recordId: string; readonly targetStream: typeof AIMOCK_LOCAL_EPISODE_STREAM | typeof AIMOCK_LOCAL_QUARANTINE_STREAM; readonly kind: "LegacyMigrationAccepted" | "LegacyStateMapped" | "LegacyAbortRejected" | "LegacyMigrationQuarantined"; readonly record: Readonly<Record<string, unknown>>; readonly canonicalRecord: string; }
export interface AimockLegacyMigrationPlan { readonly status: "accepted" | "already-migrated" | "quarantined"; readonly intents: readonly AimockLegacyMigrationIntent[]; readonly binding: LegacyMigrationBinding | null; readonly reason: string | null; }

const STATES = new Set<LegacyEpisodeState>(["Armed", "Matched", "HandlerEntered", "Held", "Released", "DeliveryStarted", "DeliveryComplete", "AbandonAuthorized", "Abandoned", "AbortAuthorized", "AbortedBeforeDelivery", "DeliveryFailedBeforeStart", "Disarmed", "DeliveryAmbiguous"]);
const NON_STATES = new Set<LegacyNonStateKind>(["IngressObserved", "TransportAudit", "CommandRejected", "HandlerAttemptClosed", "ScriptSelected"]);
const NEXT: Readonly<Record<LegacyEpisodeState, readonly LegacyEpisodeState[]>> = { Armed: ["Matched", "Disarmed"], Matched: ["HandlerEntered", "Disarmed"], HandlerEntered: ["Held", "Disarmed"], Held: ["Released", "AbandonAuthorized", "AbortAuthorized"], Released: ["DeliveryStarted", "DeliveryFailedBeforeStart"], DeliveryStarted: ["DeliveryComplete", "DeliveryAmbiguous"], DeliveryComplete: [], AbandonAuthorized: ["Abandoned"], Abandoned: [], AbortAuthorized: ["AbortedBeforeDelivery"], AbortedBeforeDelivery: [], DeliveryFailedBeforeStart: [], Disarmed: [], DeliveryAmbiguous: [] };
const SHA256 = /^[0-9a-f]{64}$/;
const UNSIGNED = /^(0|[1-9][0-9]*)$/;
const MAX_REF_BYTES = 512;
const MAX_U64 = (1n << 64n) - 1n;
function canonicalJson(value: unknown): string { if (value === null || typeof value === "string" || typeof value === "boolean") return JSON.stringify(value); if (typeof value === "number") { if (!Number.isFinite(value)) throw new Error("canonical JSON rejects non-finite numbers"); return JSON.stringify(value); } if (value === undefined || typeof value === "bigint" || typeof value === "function" || typeof value === "symbol") throw new Error("canonical JSON rejects unsupported value"); if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`; if (value === null || typeof value !== "object") throw new Error("canonical JSON rejects value"); const object = value as Record<string, unknown>; return `{${Object.keys(object).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(object[key])}`).join(",")}}`; }
function freeze<T>(value: T): T { const copy = structuredClone(value); const walk = (current: unknown): void => { if (current === null || typeof current !== "object" || Object.isFrozen(current)) return; for (const child of Object.values(current)) walk(child); Object.freeze(current); }; walk(copy); return copy; }
function validRef(value: unknown): value is string { return typeof value === "string" && value.length > 0 && new TextEncoder().encode(value).byteLength <= MAX_REF_BYTES; }
function exactLegacy(value: unknown, keys: readonly string[]): boolean { if (value === null || typeof value !== "object" || Array.isArray(value)) return false; const allowed = new Set(keys); return Object.keys(value).every((key) => allowed.has(key)); }
function validU64(value: unknown): value is string { if (typeof value !== "string" || !UNSIGNED.test(value)) return false; return BigInt(value) <= MAX_U64; }
function validIdentity(value: unknown): value is LegacySourceFileIdentity { return exactLegacy(value, ["device", "inode"]) && validU64((value as LegacySourceFileIdentity).device) && validU64((value as LegacySourceFileIdentity).inode); }
function validProof(value: unknown): value is LegacyProof {
  if (value === undefined) return true;
  if (value === null || typeof value !== "object") return false;
  const proof = value as Record<string, unknown>;
  if (proof.kind === "signed-release" || proof.kind === "signed-abort") return exactLegacy(proof, ["kind", "valid", "proofRef"]) && proof.valid === true && validRef(proof.proofRef);
  if (proof.kind === "local-direct-release") return exactLegacy(proof, ["kind", "provenanceRef"]) && validRef(proof.provenanceRef);
  if (proof.kind === "enrolled-death") return exactLegacy(proof, ["kind", "proofRef", "enrollmentId"]) && validRef(proof.proofRef) && validRef(proof.enrollmentId);
  if (["upstream-failure", "service-shutdown", "crash-recovery", "authority-revocation"].includes(String(proof.kind))) return exactLegacy(proof, ["kind", "proofRef"]) && validRef(proof.proofRef);
  return proof.kind === "post-start-cause" && exactLegacy(proof, ["kind", "cause", "proofRef", "sourceRecordId"]) && ["UpstreamFailedAfterDeliveryStarted", "ClientLostAfterDeliveryStarted", "ServiceShutdownAfterDeliveryStarted", "CrashRecoveredAfterDeliveryStarted", "AuthorityRevokedAfterDeliveryStarted"].includes(String(proof.cause)) && validRef(proof.proofRef) && validRef(proof.sourceRecordId);
}
function validPosition(value: unknown): value is LegacySourcePosition { if (value === null || typeof value !== "object" || !exactLegacy(value, ["stream", "fileIdentity", "sequence", "startOffset", "endOffset", "framedLength", "frameDigest", "headDigest"])) return false; const position = value as LegacySourcePosition; return position.stream === "legacy.jsonl" && validIdentity(position.fileIdentity) && Number.isSafeInteger(position.sequence) && position.sequence > 0 && validU64(position.startOffset) && validU64(position.endOffset) && Number.isSafeInteger(position.framedLength) && position.framedLength > 0 && typeof position.frameDigest === "string" && typeof position.headDigest === "string" && SHA256.test(position.frameDigest) && SHA256.test(position.headDigest); }
function validSource(source: LegacySourceFile | null): source is LegacySourceFile { return source !== null && exactLegacy(source, ["sourceFileIdentity", "sourceFileSize", "sourceFileSha256", "sourceFinalHead", "mappingVersion"]) && validIdentity(source.sourceFileIdentity) && Number.isSafeInteger(source.sourceFileSize) && source.sourceFileSize >= 0 && source.sourceFileSize <= Number.MAX_SAFE_INTEGER && typeof source.sourceFileSha256 === "string" && SHA256.test(source.sourceFileSha256) && typeof source.sourceFinalHead === "string" && SHA256.test(source.sourceFinalHead) && (source.mappingVersion === undefined || source.mappingVersion === AIMOCK_LEGACY_MIGRATION_VERSION); }
function binding(source: LegacySourceFile): LegacyMigrationBinding { return freeze({ sourceFileIdentity: { device: source.sourceFileIdentity.device, inode: source.sourceFileIdentity.inode }, sourceFileSize: source.sourceFileSize, sourceFileSha256: source.sourceFileSha256, sourceFinalHead: source.sourceFinalHead, mappingVersion: AIMOCK_LEGACY_MIGRATION_VERSION }); }
function validMigrationBinding(value: unknown): value is LegacyMigrationBinding { return value !== null && typeof value === "object" && validSource(value as LegacySourceFile) && exactLegacy(value, ["sourceFileIdentity", "sourceFileSize", "sourceFileSha256", "sourceFinalHead", "mappingVersion"]) && Object.hasOwn(value, "mappingVersion") && (value as LegacyMigrationBinding).mappingVersion === AIMOCK_LEGACY_MIGRATION_VERSION; }
function same(left: LegacyMigrationBinding, right: LegacyMigrationBinding): boolean { return canonicalJson(left) === canonicalJson(right); }
function intent(id: string, kind: AimockLegacyMigrationIntent["kind"], fields: Record<string, unknown>, stream: AimockLegacyMigrationIntent["targetStream"]): AimockLegacyMigrationIntent { const record = freeze({ schemaVersion: AIMOCK_LOCAL_RECORD_VERSION, recordId: id, kind, ...fields }); return freeze({ recordId: id, targetStream: stream, kind, record, canonicalRecord: canonicalJson(record) }); }
function quarantine(request: AimockLegacyMigrationRequest, reason: string): AimockLegacyMigrationPlan { const head = validRef(request.legacy.source?.sourceFinalHead) ? request.legacy.source.sourceFinalHead : "unknown"; return freeze({ status: "quarantined", intents: [intent(`aimock:legacy:${head}:quarantine`, "LegacyMigrationQuarantined", { scope: request.scope, reason }, AIMOCK_LOCAL_QUARANTINE_STREAM)], binding: null, reason }); }
function sanitizePosition(position: LegacySourcePosition): LegacySourcePosition { return { stream: "legacy.jsonl", fileIdentity: { device: position.fileIdentity.device, inode: position.fileIdentity.inode }, sequence: position.sequence, startOffset: position.startOffset, endOffset: position.endOffset, framedLength: position.framedLength, frameDigest: position.frameDigest, headDigest: position.headDigest }; }
function sanitizeProof(proof: LegacyProof): LegacyProof { switch (proof.kind) { case "signed-release": return { kind: proof.kind, valid: true, proofRef: proof.proofRef }; case "signed-abort": return { kind: proof.kind, valid: true, proofRef: proof.proofRef }; case "local-direct-release": return { kind: proof.kind, provenanceRef: proof.provenanceRef }; case "enrolled-death": return { kind: proof.kind, proofRef: proof.proofRef, enrollmentId: proof.enrollmentId }; case "post-start-cause": return { kind: proof.kind, cause: proof.cause, proofRef: proof.proofRef, sourceRecordId: proof.sourceRecordId }; default: return { kind: proof.kind, proofRef: proof.proofRef }; } }
function stateOf(record: LegacyRecord): LegacyEpisodeState | null { if (record.state !== undefined) return STATES.has(record.state) && record.kind === record.state ? record.state : null; return STATES.has(record.kind as LegacyEpisodeState) ? record.kind as LegacyEpisodeState : null; }
function validateSourceRecords(journal: LegacyJournal): { states: Map<string, LegacyRecord[]>; audits: Map<string, string[]> } | string {
  if (!exactLegacy(journal, ["version", "source", "records"]) || (journal.version !== undefined && journal.version !== "unversioned" && journal.version !== "legacy/v1")) return "legacy journal shape is malformed";
  if (!Array.isArray(journal.records) || journal.records.length === 0) return "legacy journal is empty";
  if (!validSource(journal.source)) return "legacy source binding is malformed";

  const states = new Map<string, LegacyRecord[]>();
  const audits = new Map<string, string[]>();
  let expected = 1;
  let previousEnd = "0";

  for (const record of journal.records) {
    if (record === undefined || !exactLegacy(record, ["recordId", "kind", "sequence", "position", "actionId", "episode", "state", "proof", "auditRef"]) || !validPosition(record.position) || !validProof(record.proof) || !Number.isSafeInteger(record.sequence) || !Number.isSafeInteger(record.position.sequence) || record.sequence !== expected || record.position.sequence !== expected) return "legacy journal sequence is missing or reordered";
    expected += 1;
    if (!validRef(record.recordId) || !record.position.fileIdentity || !Number.isSafeInteger(record.position.framedLength) || record.position.framedLength <= 0 || record.position.stream !== "legacy.jsonl" || record.position.fileIdentity.device !== journal.source.sourceFileIdentity.device || record.position.fileIdentity.inode !== journal.source.sourceFileIdentity.inode || !validU64(record.position.startOffset) || !validU64(record.position.endOffset) || record.position.startOffset !== previousEnd || BigInt(record.position.endOffset) - BigInt(record.position.startOffset) !== BigInt(record.position.framedLength) || !SHA256.test(record.position.frameDigest) || !SHA256.test(record.position.headDigest) || record.position.frameDigest === "0".repeat(64) || record.position.headDigest === "0".repeat(64)) return "legacy record physical position is malformed or noncontiguous";
    previousEnd = record.position.endOffset;

    const state = stateOf(record);
    if (state !== null) {
      const episode = record.episode ?? -1;
      if (!validRef(record.actionId) || !Number.isSafeInteger(episode) || episode < 0) return "legacy state identity is malformed";
      const key = `${record.actionId}\0${episode}`;
      const rows = states.get(key) ?? [];
      rows.push(record);
      states.set(key, rows);
    } else if (NON_STATES.has(record.kind as LegacyNonStateKind)) {
      if (record.state !== undefined || (record.actionId === undefined) !== (record.episode === undefined) || !validRef(record.auditRef ?? record.recordId)) return "legacy audit record binding is malformed";
      const key = record.actionId === undefined ? "global" : `${record.actionId}\0${record.episode}`;
      const rows = audits.get(key) ?? [];
      rows.push(record.auditRef ?? record.recordId);
      audits.set(key, rows);
    } else {
      return "legacy journal contains an unknown or contradictory record kind";
    }
  }

  const last = journal.records.at(-1);
  if (last === undefined || last.position.endOffset !== String(journal.source.sourceFileSize) || last.position.headDigest !== journal.source.sourceFinalHead) return "legacy final head does not bind source";
  return { states, audits };
}
function validateChains(states: Map<string, LegacyRecord[]>): string | null {
  const episodes = new Map<string, number[]>();
  for (const [key, rows] of states) {
    const first = rows[0];
    if (first === undefined || stateOf(first) !== "Armed") return "legacy episode does not begin Armed";
    for (let index = 1; index < rows.length; index += 1) {
      const previous = stateOf(rows[index - 1]!);
      const current = stateOf(rows[index]!);
      if (previous === null || current === null || !NEXT[previous].includes(current)) return "legacy state chain contradicts old transition graph";
    }
    const [actionId, episodeText] = key.split("\0");
    const list = episodes.get(actionId!) ?? [];
    list.push(Number(episodeText));
    episodes.set(actionId!, list);
  }
  for (const list of episodes.values()) {
    list.sort((left, right) => left - right);
    for (let index = 0; index < list.length; index += 1) if (list[index] !== index) return "legacy episodes are not contiguous from zero";
  }
  return null;
}
function proofRef(proof: LegacyProof | undefined, kind: LegacyProof["kind"]): string | null { if (proof === undefined || proof.kind !== kind) return null; if (proof.kind === "signed-release" || proof.kind === "signed-abort") return proof.valid && validRef(proof.proofRef) ? proof.proofRef : null; if (proof.kind === "local-direct-release") return validRef(proof.provenanceRef) ? proof.provenanceRef : null; return "proofRef" in proof && validRef(proof.proofRef) ? proof.proofRef : null; }
function mapped(record: LegacyRecord, state: string, cause: AimockTerminalCause | null, proof: LegacyProof | null, auditRecordIds: readonly string[], ordinal: number, extra: Record<string, unknown> = {}): AimockLegacyMigrationIntent { return intent(`aimock:legacy:${record.actionId}:${record.episode}:${ordinal}:${record.recordId}`, "LegacyStateMapped", { sourceRecordId: record.recordId, sourcePosition: sanitizePosition(record.position), auditRecordIds: [...auditRecordIds], actionId: record.actionId, episode: (record.episode ?? 0) + 1, state, cause, proof: proof === null ? null : sanitizeProof(proof), ...extra }, AIMOCK_LOCAL_EPISODE_STREAM); }
function mapEpisode(request: AimockLegacyMigrationRequest, rows: LegacyRecord[], auditRecordIds: readonly string[]): AimockLegacyMigrationIntent[] | string {
  const final = rows.at(-1)!;
  const state = stateOf(final)!;
  const started = rows.find((record) => stateOf(record) === "DeliveryStarted");
  const output: AimockLegacyMigrationIntent[] = [];

  if (["Armed", "Matched", "HandlerEntered", "Held"].includes(state)) {
    output.push(mapped(final, "Abandoned", "CrashRecoveredBeforeDelivery", { kind: "crash-recovery", proofRef: final.recordId }, auditRecordIds, 1));
    return output;
  }
  if (state === "Released") {
    const release = proofRef(final.proof, "signed-release") ?? (request.scope === "local" ? final.recordId : null);
    if (release === null) return "legacy Released lacks valid release authority";
    output.push(mapped(final, "ReleaseAuthorized", null, final.proof ?? { kind: "local-direct-release", provenanceRef: final.recordId }, auditRecordIds, 1));
    output.push(mapped(final, "Abandoned", "CrashRecoveredBeforeDelivery", { kind: "crash-recovery", proofRef: final.recordId }, auditRecordIds, 2));
    return output;
  }
  if (state === "DeliveryStarted") {
    output.push(mapped(final, "DeliveryAmbiguous", "CrashRecoveredAfterDeliveryStarted", { kind: "crash-recovery", proofRef: final.recordId }, auditRecordIds, 1, { watermark: { sourceRecordId: final.recordId, sourcePosition: sanitizePosition(final.position), frameDigest: final.position.frameDigest, headDigest: final.position.headDigest } }));
    return output;
  }
  if (state === "DeliveryComplete") {
    if (started === undefined) return "legacy DeliveryComplete lacks prior DeliveryStarted frame";
    output.push(mapped(final, "Delivered", "ResponseFlushed", null, auditRecordIds, 1, { watermark: started === undefined ? null : { sourceRecordId: started.recordId, sourcePosition: sanitizePosition(started.position), frameDigest: started.position.frameDigest, headDigest: started.position.headDigest } }));
    return output;
  }
  if (state === "DeliveryAmbiguous") {
    if (started === undefined || final.proof?.kind !== "post-start-cause" || final.proof.sourceRecordId !== final.recordId) return "legacy DeliveryAmbiguous lacks prior watermark or bound post-start cause";
    output.push(mapped(final, "DeliveryAmbiguous", final.proof.cause, final.proof, auditRecordIds, 1, { watermark: { sourceRecordId: started.recordId, sourcePosition: sanitizePosition(started.position), frameDigest: started.position.frameDigest, headDigest: started.position.headDigest } }));
    return output;
  }
  if (state === "AbandonAuthorized" || state === "Abandoned") {
    if (final.proof?.kind !== "enrolled-death") return "legacy abandonment lacks enrolled death proof";
    output.push(mapped(final, "Abandoned", "ClientLostBeforeDelivery", final.proof, auditRecordIds, 1));
    return output;
  }
  if (state === "AbortAuthorized" || state === "AbortedBeforeDelivery") {
    const signed = proofRef(final.proof, "signed-abort");
    if (signed !== null) {
      output.push(mapped(final, "Aborted", "SignedAbortBeforeDelivery", final.proof ?? null, auditRecordIds, 1));
      return output;
    }
    if (request.scope === "local" && started === undefined) {
      output.push(intent(`aimock:legacy:${final.recordId}:abort-rejected`, "LegacyAbortRejected", { sourceRecordId: final.recordId, actionId: final.actionId, episode: (final.episode ?? 0) + 1, auditRecordIds }, AIMOCK_LOCAL_EPISODE_STREAM));
      output.push(mapped(final, "Abandoned", "CrashRecoveredBeforeDelivery", { kind: "crash-recovery", proofRef: final.recordId }, auditRecordIds, 2));
      return output;
    }
    return "legacy abort lacks signed authority";
  }
  if (state === "DeliveryFailedBeforeStart") {
    if (final.proof?.kind === "upstream-failure") output.push(mapped(final, "Abandoned", "UpstreamFailedBeforeDelivery", final.proof, auditRecordIds, 1));
    else if (final.proof?.kind === "enrolled-death") output.push(mapped(final, "Abandoned", "ClientLostBeforeDelivery", final.proof, auditRecordIds, 1));
    else return "legacy DeliveryFailedBeforeStart lacks typed failure";
    return output;
  }
  if (state === "Disarmed") {
    const causes: Readonly<Record<string, AimockTerminalCause>> = { "service-shutdown": "ServiceShutdownBeforeDelivery", "crash-recovery": "CrashRecoveredBeforeDelivery", "authority-revocation": "AuthorityRevokedBeforeDelivery" };
    const cause = final.proof === undefined ? undefined : causes[final.proof.kind];
    if (cause === undefined) return "legacy Disarmed lacks typed closure";
    output.push(mapped(final, "Abandoned", cause, final.proof ?? null, auditRecordIds, 1));
    return output;
  }
  return "legacy state cannot be mapped";
}
export function planAimockLegacyMigration(request: AimockLegacyMigrationRequest): AimockLegacyMigrationPlan {
  if (request.scope === "production") return quarantine(request, "production rejects every legacy journal");
  const source = request.legacy.source;
  if (source === null && request.existingV2Journal?.exists === true && request.existingV2Journal.migrationBinding !== undefined && validMigrationBinding(request.existingV2Journal.migrationBinding)) return freeze({ status: "already-migrated", intents: [], binding: binding(request.existingV2Journal.migrationBinding), reason: null });
  if (!validSource(source)) return quarantine(request, "legacy source binding is malformed");
  const grouped = validateSourceRecords(request.legacy);
  if (typeof grouped === "string") return quarantine(request, grouped);
  const chainError = validateChains(grouped.states);
  if (chainError !== null) return quarantine(request, chainError);

  const bound = binding(source);
  if (request.existingV2Journal?.exists === true) {
    if (request.existingV2Journal.migrationBinding === undefined || !validMigrationBinding(request.existingV2Journal.migrationBinding)) return quarantine(request, "existing v2 journal lacks exact migration binding");
    if (same(bound, request.existingV2Journal.migrationBinding)) return freeze({ status: "already-migrated", intents: [], binding: bound, reason: null });
    return quarantine(request, "existing v2 journal binding differs");
  }

  const accepted = intent(`aimock:legacy:${bound.sourceFinalHead}:accepted`, "LegacyMigrationAccepted", { binding: bound, sourceRecordCount: request.legacy.records.length }, AIMOCK_LOCAL_EPISODE_STREAM);
  const outputs: AimockLegacyMigrationIntent[] = [accepted];
  for (const [key, rows] of [...grouped.states.entries()].sort(([left], [right]) => left.localeCompare(right))) {
    const audits = [...(grouped.audits.get(key) ?? []), ...(grouped.audits.get("global") ?? [])];
    const mappedRows = mapEpisode(request, rows, audits);
    if (typeof mappedRows === "string") return quarantine(request, mappedRows);
    outputs.push(...mappedRows);
  }
  return freeze({ status: "accepted", intents: outputs, binding: bound, reason: null });
}
