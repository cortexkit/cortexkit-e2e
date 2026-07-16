import { expect, test } from "bun:test";
import {
  AIMOCK_EPISODE_STREAM,
  AIMOCK_LEGACY_MIGRATION_VERSION,
  AIMOCK_QUARANTINE_STREAM,
  type AimockLegacyMigrationRequest,
  planAimockLegacyMigration,
  type LegacyEpisodeState,
  type LegacyJournal,
  type LegacyProof,
} from "../../src/chaos/aimock-legacy.js";

const source = {
  sourceFileIdentity: { device: "dev-1", inode: "ino-1" },
  sourceFileSize: 2048,
  sourceFileSha256: "legacy-file-digest",
  sourceFinalHead: "legacy-head",
  mappingVersion: AIMOCK_LEGACY_MIGRATION_VERSION,
} as const;

function journal(finalState: LegacyEpisodeState, proof?: LegacyProof, options: { episode?: number; deliveryStarted?: boolean } = {}): LegacyJournal {
  const records: Array<{
    recordId: string;
    sequence: number;
    actionId: string;
    episode: number;
    state: LegacyEpisodeState;
    headDigest?: string;
    deliveryWatermark?: { recordId: string; fsyncAcknowledged: boolean };
    proof?: LegacyProof;
  }> = [{ recordId: "legacy:arm", sequence: 1, actionId: "action-1", episode: options.episode ?? 0, state: "Armed" }];
  if (options.deliveryStarted === true) records.push({ recordId: "legacy:started", sequence: 2, actionId: "action-1", episode: options.episode ?? 0, state: "DeliveryStarted", deliveryWatermark: { recordId: "legacy:started", fsyncAcknowledged: true } });
  records.push({ recordId: `legacy:${finalState}`, sequence: records.length + 1, actionId: "action-1", episode: options.episode ?? 0, state: finalState, proof, headDigest: source.sourceFinalHead, deliveryWatermark: finalState === "DeliveryStarted" ? { recordId: `legacy:${finalState}`, fsyncAcknowledged: true } : undefined });
  return { version: "unversioned", source, records };
}

function request(legacy: LegacyJournal, scope: "local" | "production" = "local"): AimockLegacyMigrationRequest {
  return { scope, legacy };
}

const crashProof: LegacyProof = { kind: "crash-recovery", proofRef: "crash" };
const signedRelease: LegacyProof = { kind: "signed-release", valid: true, proofRef: "signed-release" };
const localRelease: LegacyProof = { kind: "local-direct-release", provenanceRef: "local-provenance" };
const signedAbort: LegacyProof = { kind: "signed-abort", valid: true, proofRef: "signed-abort" };
const enrolledDeath: LegacyProof = { kind: "enrolled-death", proofRef: "death", enrollmentId: "enrollment" };
const upstreamFailure: LegacyProof = { kind: "upstream-failure", proofRef: "upstream" };
const flush: LegacyProof = { kind: "response-flush", valid: true, proofRef: "flush" };

test("maps the complete legacy vector into one v2 stream with exactly four terminals", () => {
  const vectors: ReadonlyArray<[LegacyEpisodeState, LegacyProof | undefined, boolean | undefined, string]> = [
    ["Armed", undefined, undefined, "Abandoned"],
    ["Matched", undefined, undefined, "Abandoned"],
    ["HandlerEntered", undefined, undefined, "Abandoned"],
    ["Held", undefined, undefined, "Abandoned"],
    ["Released", signedRelease, undefined, "Abandoned"],
    ["Released", localRelease, undefined, "Abandoned"],
    ["DeliveryStarted", undefined, undefined, "DeliveryAmbiguous"],
    ["DeliveryComplete", flush, true, "Delivered"],
    ["AbandonAuthorized", enrolledDeath, undefined, "Abandoned"],
    ["Abandoned", enrolledDeath, undefined, "Abandoned"],
    ["AbortAuthorized", signedAbort, undefined, "Aborted"],
    ["AbortedBeforeDelivery", signedAbort, undefined, "Aborted"],
    ["DeliveryFailedBeforeStart", upstreamFailure, undefined, "Abandoned"],
    ["DeliveryFailedBeforeStart", enrolledDeath, undefined, "Abandoned"],
    ["Disarmed", { kind: "service-shutdown", proofRef: "shutdown" }, undefined, "Abandoned"],
    ["Disarmed", crashProof, undefined, "Abandoned"],
    ["Disarmed", { kind: "authority-revocation", proofRef: "revoked" }, undefined, "Abandoned"],
  ];
  const terminalStates = new Set(["Delivered", "Aborted", "Abandoned", "DeliveryAmbiguous"]);
  for (const [state, proof, deliveryStarted, expected] of vectors) {
    const plan = planAimockLegacyMigration(request(journal(state, proof, { deliveryStarted })));
    expect(plan.status, state).toBe("accepted");
    expect(plan.intents[0]?.kind, state).toBe("LegacyMigrationAccepted");
    expect(plan.intents[0]?.targetStream, state).toBe(AIMOCK_EPISODE_STREAM);
    expect(plan.intents.every((item) => item.targetStream === AIMOCK_EPISODE_STREAM), state).toBe(true);
    expect(Object.isFrozen(plan)).toBe(true);
    expect(Object.isFrozen(plan.intents)).toBe(true);
    const mapped = plan.intents.filter((item) => item.kind === "LegacyStateMapped");
    expect(mapped.at(-1)?.record.state, state).toBe(expected);
    if (expected === "Aborted") expect(mapped.at(-1)?.record.cause).toBe("SignedAbortBeforeDelivery");
    if (expected === "Delivered") expect(mapped.at(-1)?.record.cause).toBe("ResponseFlushed");
    expect(terminalStates.has(String(mapped.at(-1)?.record.state))).toBe(true);
  }
});

test("maps old zero-based episodes to positive episodes and binds untouched source identity", () => {
  const plan = planAimockLegacyMigration(request(journal("Held", undefined, { episode: 0 })));
  expect(plan.status).toBe("accepted");
  expect(plan.binding).toEqual(source);
  expect(plan.intents[0]?.record.binding).toEqual(source);
  expect(plan.intents[1]?.record.episode).toBe(1);
  expect(plan.intents[0]?.canonicalRecord).toContain("sourceFileSha256");
  expect(plan.intents.some((item) => String(item.targetStream) === "legacy.jsonl")).toBe(false);
});

test("requires the exact migration binding when both journals exist", () => {
  const legacy = journal("Held");
  const accepted = planAimockLegacyMigration({
    scope: "local",
    legacy,
    existingV2Journal: { exists: true, migrationBinding: source },
  });
  expect(accepted.status).toBe("accepted");
  const mismatched = planAimockLegacyMigration({
    scope: "local",
    legacy,
    existingV2Journal: { exists: true, migrationBinding: { ...source, sourceFileSize: source.sourceFileSize + 1 } },
  });
  expect(mismatched.status).toBe("quarantined");
  expect(mismatched.intents[0]?.targetStream).toBe(AIMOCK_QUARANTINE_STREAM);
  const missing = planAimockLegacyMigration({ scope: "local", legacy, existingV2Journal: { exists: true } });
  expect(missing.status).toBe("quarantined");
});

test("production rejects unversioned journals while local migration remains one-way", () => {
  const legacy = journal("Held");
  const production = planAimockLegacyMigration(request(legacy, "production"));
  expect(production.status).toBe("quarantined");
  expect(production.reason).toContain("production rejects unversioned");
  expect(production.intents[0]?.kind).toBe("LegacyMigrationQuarantined");
  expect(production.intents[0]?.targetStream).toBe(AIMOCK_QUARANTINE_STREAM);
  expect(production.intents.every((item) => item.targetStream !== AIMOCK_EPISODE_STREAM)).toBe(true);
});

test("rejects missing or contradictory proof instead of guessing a terminal", () => {
  const invalid: ReadonlyArray<[LegacyEpisodeState, LegacyProof | undefined, string]> = [
    ["Released", { kind: "signed-release", valid: false, proofRef: "bad" }, "signed release"],
    ["DeliveryStarted", undefined, "watermark"],
    ["DeliveryComplete", undefined, "watermark or durable response flush"],
    ["Abandoned", undefined, "enrolled death"],
    ["AbortAuthorized", { kind: "signed-abort", valid: false, proofRef: "bad" }, "signed authority"],
    ["DeliveryFailedBeforeStart", crashProof, "typed upstream or client"],
    ["Disarmed", upstreamFailure, "typed closure"],
    ["DeliveryAmbiguous", undefined, "ambiguous"],
  ];
  for (const [state, proof, phrase] of invalid) {
    const deliveryStarted = state === "DeliveryComplete" || state === "AbortAuthorized";
    const candidate = journal(state, proof, { deliveryStarted });
    const malformedWatermark = state === "DeliveryStarted"
      ? { ...candidate, records: candidate.records.map((record) => ({ ...record, deliveryWatermark: undefined })) }
      : candidate;
    const plan = planAimockLegacyMigration(request(malformedWatermark));
    expect(plan.status, state).toBe("quarantined");
    expect(plan.reason, state).toContain(phrase);
  }
});

test("local incomplete abort history records LegacyAbortRejected then crash abandonment without a watermark", () => {
  const plan = planAimockLegacyMigration(request(journal("AbortAuthorized")));
  expect(plan.status).toBe("accepted");
  expect(plan.intents.map((item) => item.kind)).toEqual(["LegacyMigrationAccepted", "LegacyAbortRejected", "LegacyStateMapped"]);
  expect(plan.intents.at(-1)?.record.state).toBe("Abandoned");
  expect(plan.intents.at(-1)?.record.cause).toBe("CrashRecoveredBeforeDelivery");
  expect(plan.intents.at(-1)?.record["watermark"]).toBeUndefined();
});

test("rejects missing, reordered, contradictory, and truncated histories", () => {
  const base = journal("Held");
  const missing = { ...base, records: [base.records[0]!, base.records[2]!] };
  expect(planAimockLegacyMigration(request(missing)).status).toBe("quarantined");
  const reordered = { ...base, records: base.records.map((record, index) => ({ ...record, sequence: index === 0 ? 1 : index === 1 ? 3 : 2 })) };
  expect(planAimockLegacyMigration(request(reordered)).status).toBe("quarantined");
  const contradictory = { ...base, records: base.records.map((record) => ({ ...record, actionId: record.sequence === 2 ? "other-action" : record.actionId })) };
  expect(planAimockLegacyMigration(request(contradictory)).status).toBe("quarantined");
  const truncated = { ...base, records: [] };
  expect(planAimockLegacyMigration(request(truncated)).status).toBe("quarantined");
});
