import { expect, test } from "bun:test";
import { AIMOCK_EPISODE_STREAM, AIMOCK_LEGACY_MIGRATION_VERSION, AIMOCK_QUARANTINE_STREAM, planAimockLegacyMigration, type AimockLegacyMigrationRequest, type LegacyEpisodeState, type LegacyJournal, type LegacyProof, type LegacyRecord } from "../../src/chaos/aimock-legacy.js";

const SHA = "b".repeat(64);
const source = { sourceFileIdentity: { device: "10", inode: "20" }, sourceFileSize: 4096, sourceFileSha256: SHA, sourceFinalHead: SHA, mappingVersion: AIMOCK_LEGACY_MIGRATION_VERSION } as const;
const signedRelease: LegacyProof = { kind: "signed-release", valid: true, proofRef: "release" };
const localRelease: LegacyProof = { kind: "local-direct-release", provenanceRef: "local" };
const signedAbort: LegacyProof = { kind: "signed-abort", valid: true, proofRef: "abort" };
const death: LegacyProof = { kind: "enrolled-death", proofRef: "death", enrollmentId: "enrollment" };
const flush: LegacyProof = { kind: "response-flush", valid: true, proofRef: "flush" };

function makeJournal(chains: ReadonlyArray<{ actionId: string; episode: number; states: readonly LegacyEpisodeState[]; proof?: LegacyProof; watermark?: boolean }>, audits: ReadonlyArray<{ actionId?: string; episode?: number; kind?: "IngressObserved" | "TransportAudit" }> = []): LegacyJournal {
  const records: LegacyRecord[] = [];
  let sequence = 1;
  for (const chain of chains) {
    for (const state of chain.states) {
      records.push({ recordId: `${chain.actionId}:${chain.episode}:${state}`, sequence, kind: state, actionId: chain.actionId, episode: chain.episode, proof: state === chain.states.at(-1) ? chain.proof : undefined, deliveryWatermark: state === "DeliveryStarted" && chain.watermark === true ? { recordId: `${chain.actionId}:${chain.episode}:DeliveryStarted`, fsyncAcknowledged: true } : undefined });
      sequence += 1;
    }
  }
  for (const audit of audits) { records.push({ recordId: `audit:${sequence}`, sequence, kind: audit.kind ?? "IngressObserved", actionId: audit.actionId, episode: audit.episode, auditRef: `audit-ref:${sequence}` }); sequence += 1; }
  return { version: "legacy/v1", source, records };
}
function request(legacy: LegacyJournal, scope: "local" | "production" = "local"): AimockLegacyMigrationRequest { return { scope, legacy }; }
function plan(states: readonly LegacyEpisodeState[], proof?: LegacyProof, watermark?: boolean, actionId = "action", episode = 0) { return planAimockLegacyMigration(request(makeJournal([{ actionId, episode, states, proof, watermark }]))); }

const vectors: ReadonlyArray<[readonly LegacyEpisodeState[], LegacyProof | undefined, boolean | undefined, string]> = [
  [["Armed"], undefined, undefined, "Abandoned"],
  [["Armed", "Matched"], undefined, undefined, "Abandoned"],
  [["Armed", "Matched", "HandlerEntered", "Held"], undefined, undefined, "Abandoned"],
  [["Armed", "Matched", "HandlerEntered", "Held", "Released"], signedRelease, undefined, "Abandoned"],
  [["Armed", "Matched", "HandlerEntered", "Held", "Released"], localRelease, undefined, "Abandoned"],
  [["Armed", "Matched", "HandlerEntered", "Held", "Released", "DeliveryStarted"], undefined, true, "DeliveryAmbiguous"],
  [["Armed", "Matched", "HandlerEntered", "Held", "Released", "DeliveryStarted", "DeliveryComplete"], flush, true, "Delivered"],
  [["Armed", "Matched", "HandlerEntered", "Held", "AbandonAuthorized", "Abandoned"], death, undefined, "Abandoned"],
  [["Armed", "Matched", "HandlerEntered", "Held", "AbortAuthorized", "AbortedBeforeDelivery"], signedAbort, undefined, "Aborted"],
  [["Armed", "Matched", "HandlerEntered", "Held", "Released", "DeliveryFailedBeforeStart"], { kind: "upstream-failure", proofRef: "upstream" }, undefined, "Abandoned"],
  [["Armed", "Disarmed"], { kind: "service-shutdown", proofRef: "shutdown" }, undefined, "Abandoned"],
];

test("maps all legal legacy chains into four public terminals", () => {
  for (const [states, proof, watermark, expected] of vectors) {
    const result = plan(states, proof, watermark);
    expect(result.status).toBe("accepted");
    expect(result.intents[0]?.kind).toBe("LegacyMigrationAccepted");
    expect(result.intents.every((item) => item.targetStream === AIMOCK_EPISODE_STREAM)).toBe(true);
    expect(result.intents.at(-1)?.record.state).toBe(expected);
    expect(result.intents.at(-1)?.record.episode).toBe(1);
  }
});

test("migrates multiple actions and episodes with interleaved known audit records", () => {
  const journal = makeJournal([
    { actionId: "a", episode: 0, states: ["Armed", "Matched", "HandlerEntered", "Held"] },
    { actionId: "a", episode: 1, states: ["Armed", "Disarmed"], proof: { kind: "crash-recovery", proofRef: "crash" } },
    { actionId: "b", episode: 0, states: ["Armed", "Matched", "HandlerEntered", "Held", "AbortAuthorized", "AbortedBeforeDelivery"], proof: signedAbort },
  ], [{ actionId: "a", episode: 0 }, { actionId: "b", episode: 0 }, { kind: "TransportAudit" }]);
  const result = planAimockLegacyMigration(request(journal));
  expect(result.status).toBe("accepted");
  const mapped = result.intents.filter((item) => item.kind === "LegacyStateMapped");
  expect(mapped).toHaveLength(3);
  expect(mapped.map((item) => item.record.episode)).toEqual([1, 2, 1]);
  expect(mapped.find((item) => item.record.actionId === "a" && item.record.episode === 1)?.record.auditRecordIds).toHaveLength(2);
  expect(result.intents[0]?.record.binding).toEqual({ ...source, mappingVersion: AIMOCK_LEGACY_MIGRATION_VERSION });
});

test("requires episode zero, Armed starts, contiguous sequence, and exact old transitions", () => {
  expect(plan(["Armed"], undefined, undefined, "action", 1).status).toBe("quarantined");
  expect(plan(["Armed", "Held", "DeliveryComplete"], flush, true).status).toBe("quarantined");
  expect(plan(["Armed", "Disarmed", "Held"]).status).toBe("quarantined");
  const normal = makeJournal([{ actionId: "action", episode: 0, states: ["Armed", "Matched"] }]);
  const reordered = { ...normal, records: normal.records.map((record, index) => index === 1 ? { ...record, sequence: 1 } : record) };
  expect(planAimockLegacyMigration(request(reordered)).status).toBe("quarantined");
});

test("quarantines whole migration before acceptance when proof or watermark is missing", () => {
  const missingDeath = plan(["Armed", "Matched", "HandlerEntered", "Held", "Abandoned"]);
  const missingWatermark = plan(["Armed", "Matched", "HandlerEntered", "Held", "Released", "DeliveryStarted"], undefined, false);
  const wrongProof = plan(["Armed", "Disarmed"], signedAbort);
  for (const result of [missingDeath, missingWatermark, wrongProof]) { expect(result.status).toBe("quarantined"); expect(result.intents[0]?.kind).toBe("LegacyMigrationQuarantined"); }
});

test("local unsigned abort fallback is bounded by complete no-watermark history", () => {
  const result = plan(["Armed", "Matched", "HandlerEntered", "Held", "AbortAuthorized"]);
  expect(result.status).toBe("accepted");
  expect(result.intents.map((item) => item.kind)).toEqual(["LegacyMigrationAccepted", "LegacyAbortRejected", "LegacyStateMapped"]);
  const watermarked = plan(["Armed", "Matched", "HandlerEntered", "Held", "Released", "DeliveryStarted", "AbortAuthorized"], undefined, true);
  expect(watermarked.status).toBe("quarantined");
  const production = planAimockLegacyMigration(request(makeJournal([{ actionId: "action", episode: 0, states: ["Armed", "AbortAuthorized"] }]), "production"));
  expect(production.status).toBe("quarantined");
});

test("production rejects versioned journals, malformed source quarantines, and exact existing binding is idempotent", () => {
  const journal = makeJournal([{ actionId: "action", episode: 0, states: ["Armed"] }]);
  expect(planAimockLegacyMigration(request(journal, "production")).intents[0]?.targetStream).toBe(AIMOCK_QUARANTINE_STREAM);
  expect(planAimockLegacyMigration(request({ ...journal, source: null })).binding).toBeNull();
  expect(planAimockLegacyMigration(request({ ...journal, source: { ...source, sourceFileSha256: "UPPER" } })).status).toBe("quarantined");
  const existing = { exists: true as const, migrationBinding: { ...source, mappingVersion: AIMOCK_LEGACY_MIGRATION_VERSION } };
  const already = planAimockLegacyMigration({ scope: "local", legacy: journal, existingV2Journal: existing });
  expect(already.status).toBe("already-migrated");
  expect(already.intents).toHaveLength(0);
  const changed = planAimockLegacyMigration({ scope: "local", legacy: journal, existingV2Journal: { exists: true, migrationBinding: { ...existing.migrationBinding, sourceFinalHead: "c".repeat(64) } } });
  expect(changed.status).toBe("quarantined");
});
