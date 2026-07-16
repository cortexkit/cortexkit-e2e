import { canonicalJson } from "./durable.js";
import {
  AIMOCK_EPISODE_STREAM,
  AIMOCK_QUARANTINE_STREAM,
  type AimockTerminalCause,
} from "./aimock-reducer.js";

export { AIMOCK_EPISODE_STREAM, AIMOCK_QUARANTINE_STREAM } from "./aimock-reducer.js";

export const AIMOCK_LEGACY_MIGRATION_VERSION = "chaos.aimock-legacy-migration/v1" as const;

export type LegacyEpisodeState =
  | "Armed"
  | "Matched"
  | "HandlerEntered"
  | "Held"
  | "Released"
  | "DeliveryStarted"
  | "DeliveryComplete"
  | "AbandonAuthorized"
  | "Abandoned"
  | "AbortAuthorized"
  | "AbortedBeforeDelivery"
  | "DeliveryFailedBeforeStart"
  | "Disarmed"
  | "DeliveryAmbiguous";

export interface LegacySourceFileIdentity {
  readonly device: string;
  readonly inode: string;
}

export interface LegacySourceFile {
  readonly sourceFileIdentity: LegacySourceFileIdentity;
  readonly sourceFileSize: number;
  readonly sourceFileSha256: string;
  readonly sourceFinalHead: string;
  readonly mappingVersion?: typeof AIMOCK_LEGACY_MIGRATION_VERSION;
}

export interface LegacyMigrationBinding extends LegacySourceFile {
  readonly mappingVersion: typeof AIMOCK_LEGACY_MIGRATION_VERSION;
}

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
  readonly actionId: string;
  readonly episode: number;
  readonly state: LegacyEpisodeState;
  readonly headDigest?: string;
  readonly deliveryWatermark?: {
    readonly recordId: string;
    readonly fsyncAcknowledged: boolean;
  };
  readonly proof?: LegacyProof;
}

export interface LegacyJournal {
  readonly version?: "unversioned" | "chaos.aimock-legacy/v1";
  readonly source: LegacySourceFile;
  readonly records: readonly LegacyRecord[];
}

export interface ExistingAimockV2Journal {
  readonly exists: true;
  readonly migrationBinding?: LegacyMigrationBinding;
}

export interface AimockLegacyMigrationRequest {
  readonly scope: "production" | "local";
  readonly legacy: LegacyJournal;
  readonly existingV2Journal?: ExistingAimockV2Journal;
}

export interface AimockLegacyMigrationIntent {
  readonly recordId: string;
  readonly targetStream: typeof AIMOCK_EPISODE_STREAM | typeof AIMOCK_QUARANTINE_STREAM;
  readonly kind: "LegacyMigrationAccepted" | "LegacyStateMapped" | "LegacyAbortRejected" | "LegacyMigrationQuarantined";
  readonly record: Readonly<Record<string, unknown>>;
  readonly canonicalRecord: string;
}

export interface AimockLegacyMigrationPlan {
  readonly status: "accepted" | "quarantined";
  readonly intents: readonly AimockLegacyMigrationIntent[];
  readonly binding: LegacyMigrationBinding;
  readonly reason: string | null;
}

function frozen<T>(value: T): T {
  const copy = structuredClone(value);
  const freeze = (current: unknown): void => {
    if (current === null || typeof current !== "object" || Object.isFrozen(current)) return;
    for (const child of Object.values(current)) freeze(child);
    Object.freeze(current);
  };
  freeze(copy);
  return copy;
}

function binding(value: LegacySourceFile): LegacyMigrationBinding {
  return frozen({
    sourceFileIdentity: { device: value.sourceFileIdentity.device, inode: value.sourceFileIdentity.inode },
    sourceFileSize: value.sourceFileSize,
    sourceFileSha256: value.sourceFileSha256,
    sourceFinalHead: value.sourceFinalHead,
    mappingVersion: AIMOCK_LEGACY_MIGRATION_VERSION,
  });
}

function validBinding(value: LegacySourceFile): boolean {
  return value.sourceFileIdentity !== undefined
    && value.sourceFileIdentity.device.length > 0
    && value.sourceFileIdentity.inode.length > 0
    && Number.isSafeInteger(value.sourceFileSize)
    && value.sourceFileSize >= 0
    && value.sourceFileSha256.length > 0
    && value.sourceFinalHead.length > 0
    && (value.mappingVersion === undefined || value.mappingVersion === AIMOCK_LEGACY_MIGRATION_VERSION);
}

function sameBinding(left: LegacyMigrationBinding, right: LegacyMigrationBinding): boolean {
  return canonicalJson(left) === canonicalJson(right);
}

function intent(
  recordId: string,
  kind: AimockLegacyMigrationIntent["kind"],
  record: Record<string, unknown>,
  targetStream: AimockLegacyMigrationIntent["targetStream"],
): AimockLegacyMigrationIntent {
  const immutable = frozen({ ...record, recordId, kind, schemaVersion: AIMOCK_LEGACY_MIGRATION_VERSION });
  return frozen({ recordId, targetStream, kind, record: immutable, canonicalRecord: canonicalJson(immutable) });
}

function quarantine(request: AimockLegacyMigrationRequest, reason: string): AimockLegacyMigrationPlan {
  const sourceHead = typeof request.legacy.source?.sourceFinalHead === "string" && request.legacy.source.sourceFinalHead.length > 0
    ? request.legacy.source.sourceFinalHead
    : "unknown";
  const recordId = `aimock:legacy:${sourceHead}:quarantined`;
  const quarantineIntent = intent(recordId, "LegacyMigrationQuarantined", {
    scope: request.scope,
    reason,
    sourceFileIdentity: request.legacy.source?.sourceFileIdentity ?? null,
    sourceFileSize: request.legacy.source?.sourceFileSize ?? null,
    sourceFileSha256: request.legacy.source?.sourceFileSha256 ?? null,
    sourceFinalHead: request.legacy.source?.sourceFinalHead ?? null,
  }, AIMOCK_QUARANTINE_STREAM);
  return frozen({ status: "quarantined", intents: [quarantineIntent], binding: binding(request.legacy.source), reason });
}

function validateContiguousHistory(journal: LegacyJournal): string | null {
  if (!validBinding(journal.source)) return "legacy source binding is incomplete or has the wrong mapping version";
  if (journal.records.length === 0) return "legacy history is empty";
  const first = journal.records[0];
  if (first === undefined) return "legacy history has no first record";
  if (first.sequence !== 1) return "legacy history does not start at sequence one";
  if (first.state !== "Armed") return "legacy history is incomplete before Armed";
  for (const [index, record] of journal.records.entries()) {
    if (record === undefined) return "legacy history has a missing or reordered record";
    if (record.sequence !== index + 1) return "legacy history has a missing or reordered sequence";
    if (record.actionId !== first.actionId || record.episode !== first.episode) return "legacy history changes action identity or episode";
    if (record.episode < 0 || !Number.isSafeInteger(record.episode)) return "legacy episode is not a 0-based integer";
    if (record.recordId.length === 0) return "legacy record has no record identity";
    if (record.headDigest !== undefined && record.headDigest.length === 0) return "legacy record has an empty head digest";
    if (record.deliveryWatermark !== undefined && (record.deliveryWatermark.recordId.length === 0 || record.deliveryWatermark.fsyncAcknowledged !== true)) return "legacy delivery watermark is not durable";
  }
  const finalHead = journal.records[journal.records.length - 1]?.headDigest;
  if (finalHead !== undefined && finalHead !== journal.source.sourceFinalHead) return "legacy final head does not bind the source file";
  return null;
}

function proofRef(proof: LegacyProof | undefined, kind: LegacyProof["kind"]): string | null {
  if (proof === undefined || proof.kind !== kind) return null;
  if (proof.kind === "signed-release" || proof.kind === "signed-abort" || proof.kind === "response-flush") return proof.valid ? proof.proofRef : null;
  if (proof.kind === "local-direct-release") return proof.provenanceRef;
  return proof.proofRef;
}
function isNoWatermarkHistory(records: readonly LegacyRecord[]): boolean {
  return records.every((record) => record.state !== "DeliveryStarted" && record.deliveryWatermark === undefined);
}

function mappedIntent(
  source: LegacyRecord,
  bindingValue: LegacyMigrationBinding,
  state: string,
  cause: AimockTerminalCause | null,
  proof: LegacyProof | undefined,
  ordinal: number,
): AimockLegacyMigrationIntent {
  return intent(`aimock:legacy:${bindingValue.sourceFinalHead}:mapped:${ordinal}:${source.recordId}`, "LegacyStateMapped", {
    sourceRecordId: source.recordId,
    sourceSequence: source.sequence,
    actionId: source.actionId,
    episode: source.episode + 1,
    state,
    cause,
    proof: proof ?? null,
  }, AIMOCK_EPISODE_STREAM);
}

function mapHistory(request: AimockLegacyMigrationRequest, journal: LegacyJournal, bindingValue: LegacyMigrationBinding): AimockLegacyMigrationIntent[] | string {
  const records = journal.records;
  const final = records[records.length - 1];
  if (final === undefined) return "legacy history is empty";
  const output: AimockLegacyMigrationIntent[] = [];
  const hasDeliveryWatermark = records.some((record) => record.state === "DeliveryStarted" && record.deliveryWatermark?.fsyncAcknowledged === true);
  const finalProof = final.proof;

  if (final.state === "Armed" || final.state === "Matched" || final.state === "HandlerEntered" || final.state === "Held") {
    output.push(mappedIntent(final, bindingValue, "Abandoned", "CrashRecoveredBeforeDelivery", { kind: "crash-recovery", proofRef: `legacy:${final.recordId}` }, 1));
    return output;
  }
  if (final.state === "Released") {
    const signedRelease = proofRef(finalProof, "signed-release");
    const localRelease = finalProof?.kind === "local-direct-release" && finalProof.provenanceRef.length > 0 ? finalProof.provenanceRef : null;
    if (signedRelease === null && localRelease === null) return "legacy Released has no valid signed release or explicit local provenance";
    output.push(mappedIntent(final, bindingValue, "ReleaseAuthorized", null, finalProof, 1));
    output.push(mappedIntent(final, bindingValue, "Abandoned", "CrashRecoveredBeforeDelivery", { kind: "crash-recovery", proofRef: `legacy:${final.recordId}` }, 2));
    return output;
  }
  if (final.state === "DeliveryStarted") {
    if (final.deliveryWatermark?.fsyncAcknowledged !== true) return "legacy DeliveryStarted lacks a durable watermark";
    output.push(mappedIntent(final, bindingValue, "DeliveryAmbiguous", "CrashRecoveredAfterDeliveryStarted", { kind: "crash-recovery", proofRef: `legacy:${final.recordId}` }, 1));
    return output;
  }
  if (final.state === "DeliveryComplete") {
    const flushRef = proofRef(finalProof, "response-flush");
    if (!hasDeliveryWatermark || flushRef === null) return "legacy DeliveryComplete lacks a prior watermark or durable response flush";
    output.push(mappedIntent(final, bindingValue, "Delivered", "ResponseFlushed", finalProof, 1));
    return output;
  }
  if (final.state === "AbandonAuthorized" || final.state === "Abandoned") {
    if (finalProof?.kind !== "enrolled-death" || finalProof.enrollmentId.length === 0) return "legacy abandonment lacks enrolled death proof";
    output.push(mappedIntent(final, bindingValue, "Abandoned", "ClientLostBeforeDelivery", finalProof, 1));
    return output;
  }
  if (final.state === "AbortAuthorized" || final.state === "AbortedBeforeDelivery") {
    const abortRef = proofRef(finalProof, "signed-abort");
    if (abortRef !== null) {
      output.push(mappedIntent(final, bindingValue, "Aborted", "SignedAbortBeforeDelivery", finalProof, 1));
      return output;
    }
    if (request.scope === "local" && isNoWatermarkHistory(records)) {
      output.push(intent(`aimock:legacy:${bindingValue.sourceFinalHead}:abort-rejected:${final.recordId}`, "LegacyAbortRejected", {
        sourceRecordId: final.recordId,
        actionId: final.actionId,
        episode: final.episode + 1,
        reason: "missing signed abort authority",
      }, AIMOCK_EPISODE_STREAM));
      output.push(mappedIntent(final, bindingValue, "Abandoned", "CrashRecoveredBeforeDelivery", { kind: "crash-recovery", proofRef: `legacy:${final.recordId}` }, 2));
      return output;
    }
    return "legacy abort has no valid signed authority";
  }
  if (final.state === "DeliveryFailedBeforeStart") {
    if (finalProof?.kind === "upstream-failure") {
      output.push(mappedIntent(final, bindingValue, "Abandoned", "UpstreamFailedBeforeDelivery", finalProof, 1));
      return output;
    }
    if (finalProof?.kind === "enrolled-death") {
      output.push(mappedIntent(final, bindingValue, "Abandoned", "ClientLostBeforeDelivery", finalProof, 1));
      return output;
    }
    return "legacy DeliveryFailedBeforeStart lacks a typed upstream or client fact";
  }
  if (final.state === "Disarmed") {
    if (finalProof?.kind === "service-shutdown") {
      output.push(mappedIntent(final, bindingValue, "Abandoned", "ServiceShutdownBeforeDelivery", finalProof, 1));
      return output;
    }
    if (finalProof?.kind === "crash-recovery") {
      output.push(mappedIntent(final, bindingValue, "Abandoned", "CrashRecoveredBeforeDelivery", finalProof, 1));
      return output;
    }
    if (finalProof?.kind === "authority-revocation") {
      output.push(mappedIntent(final, bindingValue, "Abandoned", "AuthorityRevokedBeforeDelivery", finalProof, 1));
      return output;
    }
    return "legacy Disarmed lacks a typed closure fact";
  }
  return "legacy history contains an ambiguous or unsupported terminal proof";
}

export function planAimockLegacyMigration(request: AimockLegacyMigrationRequest): AimockLegacyMigrationPlan {
  if (request.scope === "production" && (request.legacy.version === undefined || request.legacy.version === "unversioned")) return quarantine(request, "production rejects unversioned legacy journals");
  const contiguousError = validateContiguousHistory(request.legacy);
  if (contiguousError !== null) return quarantine(request, contiguousError);
  const bound = binding(request.legacy.source);
  if (request.existingV2Journal?.exists === true && (request.existingV2Journal.migrationBinding === undefined || !sameBinding(request.existingV2Journal.migrationBinding, bound))) {
    return quarantine(request, "existing v2 journal does not contain the exact migration binding");
  }
  const mapped = mapHistory(request, request.legacy, bound);
  if (typeof mapped === "string") return quarantine(request, mapped);
  const firstRecord = request.legacy.records[0];
  if (firstRecord === undefined) return quarantine(request, "legacy history is empty");
  const accepted = intent(`aimock:legacy:${bound.sourceFinalHead}:accepted`, "LegacyMigrationAccepted", {
    binding: bound,
    sourceRecordCount: request.legacy.records.length,
    sourceFirstRecordId: firstRecord.recordId,
    sourceLastRecordId: request.legacy.records[request.legacy.records.length - 1]?.recordId,
    mappedEpisode: firstRecord.episode + 1,
  }, AIMOCK_EPISODE_STREAM);
  return frozen({ status: "accepted", intents: [accepted, ...mapped], binding: bound, reason: null });
}

export const planLegacyMigration = planAimockLegacyMigration;
export const migrateLegacyAimock = planAimockLegacyMigration;
