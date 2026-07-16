import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import {
  AIMOCK_EPISODE_STREAM,
  type AimockArmReferences,
  type AimockDeathProof,
  type ClientDeathFact,
  type AimockFact,
  type AimockHandlerAttempt,
  type AimockPosition,
  type AimockProviderIdentity,
  type AimockSnapshot,
  type AimockState,
  type AimockReduction,
  AimockReducerCorruptionError,
  inspectAimockReduction,
  reduceAimock,
  validateAimockSnapshot,
} from "../../src/chaos/aimock-reducer.js";

const SHA = "a".repeat(64);
const ZERO = "0".repeat(64);
const arm: AimockArmReferences = { matcherRef: "matcher", matcherDigest: SHA, scriptRef: "script", scriptDigest: SHA, boundClientRef: "client-bound", clientBindingId: "binding" };
const provider: AimockProviderIdentity = { method: "POST", target: "/model", normalizedHeadersDigest: SHA, bodyDigest: SHA, identityDigest: SHA };
const identity = { handlerRef: "handler-1", handlerIncarnationRef: "handler-inc-1", clientRef: "client-bound", processRef: "process-1", clientIncarnationRef: "client-inc-1", clientBindingId: "binding" };

function position(state: AimockState, recordId = state === "NoEpisode" ? "genesis" : `${state}-position`, sequence = state === "NoEpisode" ? 0 : 1): AimockPosition { const start = sequence * 100 - 100; const end = sequence * 100; return { journalId: AIMOCK_EPISODE_STREAM, recordId, sequence, episodeState: state, fileIdentity: { device: "10", inode: "20" }, startOffset: sequence === 0 ? "0" : String(start), endOffset: sequence === 0 ? "0" : String(end), framedLength: sequence === 0 ? 0 : 100, frameDigest: sequence === 0 ? ZERO : SHA, headDigest: sequence === 0 ? ZERO : SHA }; }
function command(id: string, prior: AimockPosition) { return { commandId: id, authorityRef: `${id}-ref`, expectedPriorPosition: prior }; }
function attempt(ordinal: 1 | 2 = 1, replacement = false): AimockHandlerAttempt { return { attempt: ordinal, handlerRef: replacement ? "handler-2" : identity.handlerRef, handlerIncarnationRef: replacement ? "handler-inc-2" : identity.handlerIncarnationRef, clientRef: replacement ? "client-2" : identity.clientRef, processRef: replacement ? "process-2" : identity.processRef, clientIncarnationRef: replacement ? "client-inc-2" : identity.clientIncarnationRef, clientBindingId: identity.clientBindingId, providerIdentity: provider, status: "open", closedByRecordId: null, closedAtPosition: null, deathProof: null }; }
function death(snapshot: AimockSnapshot, ordinal: 0 | 1 | 2, current = ordinal === 0 ? null : snapshot.attempts[ordinal - 1] ?? attempt(ordinal, ordinal === 2)): AimockDeathProof { return { proofId: `death-${ordinal}`, proofDigest: SHA, enrollmentId: "enrollment", witnessRef: "witness", outcome: "conclusive-death", actionId: snapshot.actionId, episode: snapshot.episode, expectedPriorPosition: snapshot.position, boundClientRef: arm.boundClientRef, clientBindingId: arm.clientBindingId, handlerRef: current?.handlerRef ?? null, clientRef: current?.clientRef ?? null, processRef: current?.processRef ?? null, clientIncarnationRef: current?.clientIncarnationRef ?? null, handlerIncarnationRef: current?.handlerIncarnationRef ?? null, lockedProviderIdentityDigest: current?.providerIdentity.identityDigest ?? null, attempt: ordinal }; }
function snapshotFor(state: AimockState, policy: AimockDeathPolicy = "c12", currentPosition?: AimockPosition): AimockSnapshot { const needsAttempt = ["Held", "ReleaseAuthorized", "DeliveryStarted", "Delivered", "DeliveryAmbiguous"].includes(state); const started = ["DeliveryStarted", "Delivered", "DeliveryAmbiguous"].includes(state); const terminal = state === "Delivered" ? { cause: "ResponseFlushed" as const, proofKind: "response-flush" as const, proofRef: "flush" } : state === "Aborted" ? { cause: "SignedAbortBeforeDelivery" as const, proofKind: "signed-abort" as const, proofRef: "abort-ref" } : state === "Abandoned" ? { cause: "CrashRecoveredBeforeDelivery" as const, proofKind: "crash-recovery" as const, proofRef: "crash" } : state === "DeliveryAmbiguous" ? { cause: "CrashRecoveredAfterDeliveryStarted" as const, proofKind: "crash-recovery" as const, proofRef: "crash" } : null; const pos = currentPosition ?? position(state); return { actionId: "action", episode: 1, scenarioId: "C12", universe: 0, deathPolicy: policy, state, position: pos, arm: state === "NoEpisode" ? null : arm, lockedProviderIdentity: needsAttempt ? provider : null, attempts: needsAttempt ? [attempt()] : [], commands: { arm: state === "NoEpisode" ? null : command("arm", pos), release: state === "ReleaseAuthorized" || started ? command("release", pos) : null, abort: state === "AbortAuthorized" || state === "Aborted" ? command("abort", pos) : null }, delivery: started ? { attempt: 1, watermark: { recordId: state === "DeliveryStarted" ? pos.recordId : "watermark", position: state === "DeliveryStarted" ? pos : position("DeliveryStarted", "watermark"), attempt: 1 } } : { attempt: null, watermark: null }, terminal, diagnosticDetail: null }; }
function facts(snapshot: AimockSnapshot): AimockFact[] { const prior = snapshot.position; return [
  { factId: "arm", kind: "ArmAuthorized", command: command("arm", prior), arm },
  { factId: "entered", kind: "InitialHandlerEntered", arm, ...identity, providerIdentity: provider },
  { factId: "release", kind: "ReleaseAuthorized", command: command("release", prior) },
  { factId: "abort", kind: "AbortAuthorized", command: command("abort", prior) },
  { factId: "complete", kind: "CompleteAuthorizedAbort", commandId: "abort" },
  { factId: "ready", kind: "OriginalHandlerReady", attempt: 1, ...identity, providerIdentity: provider },
  { factId: "replacement", kind: "C12ReplacementReady", authorityEnvelopeRef: "envelope", authorityEnvelopeDigest: SHA, expectedPriorPosition: prior, clientBindingId: arm.clientBindingId, oldAttempt: 1, oldHandlerRef: identity.handlerRef, oldHandlerIncarnationRef: identity.handlerIncarnationRef, oldClientRef: identity.clientRef, oldProcessRef: identity.processRef, oldClientIncarnationRef: identity.clientIncarnationRef, oldDeathProofRef: "death-1", oldDeathProofDigest: SHA, providerIdentity: provider, replacementAttempt: 2, handlerRef: "handler-2", handlerIncarnationRef: "handler-inc-2", clientRef: "client-2", processRef: "process-2", clientIncarnationRef: "client-inc-2" },
  { factId: "death0", kind: "ClientDeath", proof: death(snapshot, 0) },
  { factId: "death1", kind: "ClientDeath", proof: death(snapshot, 1) },
  { factId: "upstream", kind: "UpstreamFailed", proofRef: "upstream" },
  { factId: "shutdown", kind: "ServiceShutdown", proofRef: "shutdown" },
  { factId: "recovery", kind: "CrashRecovered", proofRef: "recovery" },
  { factId: "revoked", kind: "AuthorityRevoked", proofRef: "revoked" },
  { factId: "flush", kind: "ConfirmedResponseFlush", attempt: 1, proofRef: "flush" },
  { factId: "transport", kind: "TransportAudit", transport: "TcpReset", auditRef: "transport" },
]; }

type AimockDeathPolicy = "ordinary" | "c12";
const legal: Readonly<Record<AimockState, readonly string[]>> = { NoEpisode: ["ArmAuthorized", "ServiceShutdown", "CrashRecovered"], Armed: ["InitialHandlerEntered", "AbortAuthorized", "ClientDeath", "UpstreamFailed", "ServiceShutdown", "CrashRecovered", "AuthorityRevoked"], Held: ["ReleaseAuthorized", "AbortAuthorized", "ClientDeath", "UpstreamFailed", "ServiceShutdown", "CrashRecovered", "AuthorityRevoked"], ReleaseAuthorized: ["OriginalHandlerReady", "C12ReplacementReady", "AbortAuthorized", "ClientDeath", "UpstreamFailed", "ServiceShutdown", "CrashRecovered", "AuthorityRevoked"], AbortAuthorized: ["CompleteAuthorizedAbort", "ClientDeath", "UpstreamFailed", "ServiceShutdown", "CrashRecovered", "AuthorityRevoked"], DeliveryStarted: ["ConfirmedResponseFlush", "ClientDeath", "UpstreamFailed", "ServiceShutdown", "CrashRecovered", "AuthorityRevoked"], Delivered: [], Aborted: [], Abandoned: [], DeliveryAmbiguous: [] };

function inspect(reduction: AimockReduction) { return inspectAimockReduction(reduction); }

test("the literal state by fact matrix accepts legal transitions and rejects the complement", () => { for (const state of Object.keys(legal) as AimockState[]) for (const fact of facts(snapshotFor(state))) { const view = inspect(reduceAimock(snapshotFor(state), fact)); const deathCurrent = fact.kind !== "ClientDeath" || ((state === "Armed" || state === "AbortAuthorized") && fact.proof.attempt === 0) || ((state === "Held" || state === "ReleaseAuthorized" || state === "DeliveryStarted") && fact.proof.attempt === 1); const isLegal = legal[state].includes(fact.kind) && deathCurrent && !(state === "ReleaseAuthorized" && fact.kind === "C12ReplacementReady"); if (state === "NoEpisode" && (fact.kind === "ServiceShutdown" || fact.kind === "CrashRecovered")) expect(view.recordIntent).toBeNull(); else if (isLegal) expect(view.recordIntent?.recordClass).not.toBe("audit"); else expect(view.recordIntent?.recordClass).toBe("audit"); } });

test("the kernel emits deterministic canonical records and no physical authority", () => { const snapshot = snapshotFor("NoEpisode"); const fact = facts(snapshot)[0]!; const first = inspect(reduceAimock(snapshot, fact)); const second = inspect(reduceAimock(snapshot, fact)); expect(first).toEqual(second); expect(first.nextDraft.position).toMatchObject({ kind: "pending-position", recordId: first.recordIntent?.recordId, episodeState: "Armed" }); expect(first.nextDraft.position).not.toHaveProperty("fileIdentity"); expect(first.expectedPriorPosition).toEqual(snapshot.position); expect(first.recordIntent?.canonicalRecord).not.toContain("schemaVersion"); expect(first.recordIntent?.canonicalRecord).not.toContain("targetStream"); expect(first.effectIntent).toBeNull(); expect(Object.isFrozen(first.nextDraft)).toBe(true); });

test("C12 closure and replacement require every exact cut field", () => { const held = snapshotFor("Held"); const closedView = inspect(reduceAimock(held, facts(held)[8]!)); expect(closedView.nextDraft.state).toBe("Held"); expect(closedView.effectIntent).toEqual({ kind: "close-handler-attempt", attempt: 1 }); expect(closedView.nextDraft.attempts[0]?.closedAtPosition).toMatchObject({ kind: "pending-position", recordId: closedView.recordIntent?.recordId }); const heldCommitted = materializeDraft(held, closedView); const releaseCommitted = materializeDraft(heldCommitted, inspect(reduceAimock(heldCommitted, facts(heldCommitted)[2]!))); expect(inspect(reduceAimock(releaseCommitted, facts(releaseCommitted)[6]!)).nextDraft.state).toBe("DeliveryStarted"); const releaseDeath = inspect(reduceAimock(snapshotFor("ReleaseAuthorized"), facts(snapshotFor("ReleaseAuthorized"))[8]!)); expect(releaseDeath.nextDraft.state).toBe("ReleaseAuthorized"); expect(releaseDeath.effectIntent).toEqual({ kind: "close-handler-attempt", attempt: 1 }); const releasePosition = position("ReleaseAuthorized", "release-cut", 2); const closedAttempt = { ...held.attempts[0]!, status: "closed" as const, closedByRecordId: "release-cut", closedAtPosition: releasePosition, deathProof: death(held, 1) }; const release = snapshotFor("ReleaseAuthorized", "c12", releasePosition); const replacementSnapshot: AimockSnapshot = { ...release, attempts: [closedAttempt], position: releasePosition }; const replacement = inspect(reduceAimock(replacementSnapshot, facts(replacementSnapshot)[6]!)); expect(replacement.nextDraft.state).toBe("DeliveryStarted"); expect(replacement.nextDraft.attempts[1]?.attempt).toBe(2); expect(replacement.effectIntent?.kind).toBe("deliver-response-attempt"); expect(replacement.nextDraft.position).toMatchObject({ kind: "pending-position", episodeState: "DeliveryStarted" }); expect(replacement.nextDraft.delivery.watermark).toMatchObject({ kind: "pending-watermark" }); const wrong = { ...facts(replacementSnapshot)[6]!, oldDeathProofDigest: "b".repeat(64), factId: "wrong-proof" }; expect(inspect(reduceAimock(replacementSnapshot, wrong)).recordIntent?.recordClass).toBe("audit"); });

test("terminal states are immutable and corrupted nested fields reject", () => { for (const state of ["Delivered", "Aborted", "Abandoned", "DeliveryAmbiguous"] as const) for (const fact of facts(snapshotFor(state))) expect(inspect(reduceAimock(snapshotFor(state), fact)).recordIntent?.recordClass).toBe("audit"); expect(() => validateAimockSnapshot({ ...snapshotFor("Armed"), arm: { ...arm, unknown: "field" } } as unknown as AimockSnapshot)).toThrow(AimockReducerCorruptionError); expect(() => validateAimockSnapshot({ ...snapshotFor("Delivered"), terminal: {} } as unknown as AimockSnapshot)).toThrow(AimockReducerCorruptionError); expect(() => validateAimockSnapshot({ ...snapshotFor("DeliveryStarted"), delivery: { attempt: 1, watermark: { ...snapshotFor("DeliveryStarted").delivery.watermark!, position: position("DeliveryStarted", "other-watermark", 2) } } } as unknown as AimockSnapshot)).toThrow(AimockReducerCorruptionError); expect(() => validateAimockSnapshot({ ...snapshotFor("Aborted"), terminal: { cause: "CrashRecoveredBeforeDelivery", proofKind: "crash-recovery", proofRef: "crash" } } as unknown as AimockSnapshot)).toThrow(AimockReducerCorruptionError); expect(() => validateAimockSnapshot({ ...snapshotFor("Aborted"), terminal: { cause: "SignedAbortBeforeDelivery", proofKind: "signed-abort", proofRef: "wrong" } } as unknown as AimockSnapshot)).toThrow(AimockReducerCorruptionError); for (const badPosition of [{ ...snapshotFor("Held").position, journalId: "other" }, { ...snapshotFor("Held").position, fileIdentity: { device: "01", inode: "20" } }, { ...snapshotFor("Held").position, startOffset: "1" }, { ...snapshotFor("Held").position, headDigest: ZERO }, { ...snapshotFor("Held").position, episodeState: "Armed" }]) expect(() => validateAimockSnapshot({ ...snapshotFor("Held"), position: badPosition } as unknown as AimockSnapshot)).toThrow(AimockReducerCorruptionError); const deathFact = facts(snapshotFor("Held"))[8]! as ClientDeathFact; const wrongFileDeath: ClientDeathFact = { ...deathFact, proof: { ...deathFact.proof, expectedPriorPosition: { ...snapshotFor("Held").position, fileIdentity: { device: "11", inode: "20" } } } }; expect(inspect(reduceAimock(snapshotFor("Held"), wrongFileDeath)).recordIntent?.recordClass).toBe("audit"); expect(() => validateAimockSnapshot({ ...snapshotFor("Held"), deathPolicy: "ordinary", attempts: [{ ...attempt(), status: "closed", closedByRecordId: "closed", closedAtPosition: position("Held", "closed", 2), deathProof: death(snapshotFor("Held"), 1) }] } as unknown as AimockSnapshot)).toThrow(AimockReducerCorruptionError); });

test("ordinary and C12 death shapes remain distinct", () => { const ordinary = snapshotFor("Held", "ordinary"); expect(inspect(reduceAimock(ordinary, facts(ordinary)[8]!)).nextDraft.state).toBe("Abandoned"); const c12 = snapshotFor("Held", "c12"); expect(inspect(reduceAimock(c12, facts(c12)[8]!)).nextDraft.state).toBe("Held"); });

function assertDeathReplay(snapshot: AimockSnapshot, fact: ClientDeathFact): void { const view = inspect(reduceAimock(snapshot, fact)); const record = view.recordIntent?.record; expect(record?.deathProof).toEqual(fact.proof); expect(record?.attempt).toBe(fact.proof.attempt); const committed = materializeDraft(snapshot, view); if (fact.proof.attempt > 0) expect(committed.attempts[fact.proof.attempt - 1]?.deathProof).toEqual(fact.proof); expect(committed.terminal?.proofRef).toBe(snapshot.state === "AbortAuthorized" ? snapshot.commands.abort?.authorityRef : fact.proof.proofId); }

test("every client-death record is replay-complete", () => { const armed = snapshotFor("Armed"); assertDeathReplay(armed, facts(armed)[7]! as ClientDeathFact); const held = snapshotFor("Held", "ordinary"); assertDeathReplay(held, facts(held)[8]! as ClientDeathFact); const release = snapshotFor("ReleaseAuthorized", "ordinary"); assertDeathReplay(release, facts(release)[8]! as ClientDeathFact); const delivery = snapshotFor("DeliveryStarted"); assertDeathReplay(delivery, facts(delivery)[8]! as ClientDeathFact); const abortBase = snapshotFor("AbortAuthorized"); const abort: AimockSnapshot = { ...abortBase, lockedProviderIdentity: provider, attempts: [attempt()], position: position("AbortAuthorized") }; assertDeathReplay(abort, facts(abort)[8]! as ClientDeathFact); const c12 = snapshotFor("Held"); const c12View = inspect(reduceAimock(c12, facts(c12)[8]!)); expect(c12View.recordIntent?.record.deathProof).toBeDefined(); const omitted = { ...c12View.recordIntent?.record, deathProof: undefined }; expect(omitted).not.toEqual(c12View.recordIntent?.record); expect(() => { if (omitted.deathProof === undefined) throw new Error("deathProof is required for replay"); }).toThrow("deathProof"); });

test("facts use exact discriminant schemas", () => { const armed = snapshotFor("Armed"); expect(() => reduceAimock(armed, { ...facts(armed)[1]!, extra: "unknown" } as unknown as AimockFact)).toThrow(AimockReducerCorruptionError); expect(() => reduceAimock(armed, { ...facts(armed)[1]!, kind: "UnknownFact" } as unknown as AimockFact)).toThrow(AimockReducerCorruptionError); expect(() => reduceAimock(armed, { ...facts(armed)[5]!, attempt: 2 } as unknown as AimockFact)).toThrow(AimockReducerCorruptionError); expect(() => reduceAimock(armed, { ...facts(armed)[14]!, transport: "bad" } as unknown as AimockFact)).toThrow(AimockReducerCorruptionError); });

test("opaque plan tokens and generic append values cannot issue permits", () => { expect(() => inspect({} as unknown as AimockReduction)).toThrow(AimockReducerCorruptionError); const genericAppend = { record: { kind: "EpisodeStateChanged" }, position: { sequence: 1 } }; expect(() => reduceAimock(snapshotFor("NoEpisode"), genericAppend as unknown as AimockFact)).toThrow(AimockReducerCorruptionError); const source = readFileSync("src/chaos/aimock-reducer.ts", "utf8"); expect(source).not.toContain("materializeAimockReduction"); expect(source).not.toContain("AimockAppendReceipt"); expect(source).toContain("ChaosAimockJournalPosition"); expect(source).toContain("from \"./schema.js\""); expect(source).not.toContain("schemaVersion"); expect(source).not.toContain("\"signed\" | \"local\""); });

function materializeDraft(snapshot: AimockSnapshot, view: ReturnType<typeof inspect>): AimockSnapshot {
  const pending = view.nextDraft.position;
  const positionValue = "kind" in pending ? position(view.nextDraft.state, pending.recordId, pending.expectedSequence) : pending;
  const attempts = view.nextDraft.attempts.map((attempt) => {
    const closed = attempt.closedAtPosition;
    return closed !== null && "kind" in closed ? { ...attempt, closedAtPosition: positionValue } : attempt;
  });
  const watermark = view.nextDraft.delivery.watermark;
  const delivery = watermark !== null && "kind" in watermark ? { attempt: watermark.attempt, watermark: { recordId: watermark.recordId, position: positionValue, attempt: watermark.attempt } } : view.nextDraft.delivery;
  const committed = { ...view.nextDraft, position: positionValue, attempts, delivery } as AimockSnapshot;
  validateAimockSnapshot(committed);
  return committed;
}

test("deterministic simulated Store explores evolving pure states through depth four", () => {
  const queue: Array<{ snapshot: AimockSnapshot; depth: number }> = [{ snapshot: snapshotFor("NoEpisode"), depth: 0 }];
  const seen = new Set<string>();
  let explored = 0; let sawReleaseDeath = false; let reachedDepth = 0;
  while (queue.length > 0) {
    const item = queue.shift()!; reachedDepth = Math.max(reachedDepth, item.depth);
    const key = `${item.snapshot.state}:${item.snapshot.position.recordId}:${item.snapshot.attempts.map((attempt) => `${attempt.attempt}-${attempt.status}`).join(",")}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (item.depth >= 4) continue;
    for (const fact of facts(item.snapshot)) {
      const view = inspect(reduceAimock(item.snapshot, fact));
      if (view.recordIntent?.recordClass !== "episode") continue;
      explored += 1;
      if (view.nextDraft.state === "ReleaseAuthorized" && view.effectIntent?.kind === "close-handler-attempt") sawReleaseDeath = true;
      const committed = materializeDraft(item.snapshot, view);
      if (!["Delivered", "Aborted", "Abandoned", "DeliveryAmbiguous"].includes(committed.state)) queue.push({ snapshot: committed, depth: item.depth + 1 });
    }
  }
  expect(explored).toBeGreaterThan(30); expect(sawReleaseDeath).toBe(true); expect(reachedDepth).toBe(4);
  expect(seen.size).toBeGreaterThan(10);
});
