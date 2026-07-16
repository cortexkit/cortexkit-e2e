import { expect, test } from "bun:test";
import { lstatSync, mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { DurableJournal, canonicalJson, type JournalRecord } from "../../src/chaos/durable.js";
import {
  AIMOCK_AUDIT_STREAM,
  AIMOCK_EPISODE_STREAM,
  type AimockAppendReceipt,
  type AimockArmReferences,
  type AimockDeathProof,
  type AimockFact,
  type AimockHandlerAttempt,
  type AimockMaterializedCommit,
  type AimockReadyEffect,
  type AimockPosition,
  type AimockProviderIdentity,
  type AimockSnapshot,
  type AimockState,
  AimockAppendReceiptError,
  AimockReducerCorruptionError,
  materializeAimockReduction,
  reduceAimock,
  validateAimockSnapshot,
} from "../../src/chaos/aimock-reducer.js";

const SHA = "a".repeat(64);
const ZERO = "0".repeat(64);
const arm: AimockArmReferences = { matcherRef: "matcher", matcherDigest: SHA, scriptRef: "script", scriptDigest: SHA, boundClientRef: "client-bound", boundClientIdentity: "stable-client" };
const provider: AimockProviderIdentity = { method: "POST", target: "/v1/chat/completions", normalizedHeadersDigest: SHA, bodyDigest: SHA, identityDigest: SHA };
const identity = { handlerRef: "handler", handlerIncarnationRef: "handler-inc-1", clientRef: "client-bound", clientIncarnationRef: "client-inc-1", stableClientIdentity: "stable-client" };
const journalIdentity = { device: "10", inode: "20" };

function position(state: AimockState, recordId: string, sequence = 0): AimockPosition {
  return { journalId: "journal-1", fileIdentity: journalIdentity, sequence, startOffset: String(sequence === 0 ? 0 : sequence * 100), endOffset: String(sequence === 0 ? 0 : sequence * 100 + 90), framedLength: sequence === 0 ? 0 : 90, frameDigest: sequence === 0 ? ZERO : SHA, headDigest: sequence === 0 ? ZERO : SHA, episodeState: state, recordId, stream: AIMOCK_EPISODE_STREAM };
}
function command(id: string, authority: "signed" | "local", prior: AimockPosition) { return { commandId: id, authority, authorityRef: `${id}-authority`, expectedPriorPosition: prior }; }
function death(snapshot: AimockSnapshot, attempt: 0 | 1 | 2): AimockDeathProof {
  const current = attempt === 0 ? null : snapshot.attempts[attempt - 1] ?? openAttempt(attempt, attempt === 2);
  return { proofId: `death-${attempt}`, enrollmentId: "enrollment", witnessRef: "witness", outcome: "conclusive-death", actionId: snapshot.actionId, episode: snapshot.episode, expectedPriorPosition: snapshot.position, boundClientRef: arm.boundClientRef, boundClientIdentity: arm.boundClientIdentity, handlerRef: current?.handlerRef ?? null, clientRef: current?.clientRef ?? null, clientIncarnationRef: current?.clientIncarnationRef ?? null, handlerIncarnationRef: current?.handlerIncarnationRef ?? null, lockedProviderIdentityDigest: current?.providerIdentity.identityDigest ?? null, attempt };
}
function openAttempt(attemptOrdinal: 1 | 2 = 1, replacement = false): AimockHandlerAttempt {
  return { attempt: attemptOrdinal, handlerRef: replacement ? "handler-2" : identity.handlerRef, handlerIncarnationRef: replacement ? "handler-inc-2" : identity.handlerIncarnationRef, clientRef: replacement ? "client-replacement" : identity.clientRef, clientIncarnationRef: replacement ? "client-inc-2" : identity.clientIncarnationRef, stableClientIdentity: identity.stableClientIdentity, providerIdentity: provider, status: "open", closedByRecordId: null, closedAtPosition: null, deathProof: null };
}
function snapshotFor(state: AimockState, options: { closed?: boolean; position?: AimockPosition } = {}): AimockSnapshot {
  const pos = options.position ?? position(state, state === "NoEpisode" ? "genesis" : `position-${state}`, state === "NoEpisode" ? 0 : 1);
  const hasAttempt = state === "Held" || state === "ReleaseAuthorized" || state === "DeliveryStarted" || state === "Delivered" || state === "DeliveryAmbiguous";
  const attempt = openAttempt();
  const attempts = hasAttempt ? [options.closed ? { ...attempt, status: "closed" as const, closedByRecordId: "death-record", closedAtPosition: pos, deathProof: { ...death({ ...({ actionId: "action", episode: 1, position: pos, arm, attempts: [attempt], lockedProviderIdentity: provider } as unknown as AimockSnapshot), }, 1) } } : attempt] : [];
  const delivered = state === "Delivered";
  const ambiguous = state === "DeliveryAmbiguous";
  const started = state === "DeliveryStarted" || delivered || ambiguous;
  const terminal = delivered ? { cause: "ResponseFlushed" as const, proofKind: "response-flush" as const, proofRef: "flush-proof" } : state === "Aborted" ? { cause: "SignedAbortBeforeDelivery" as const, proofKind: "signed-abort" as const, proofRef: "abort-proof" } : state === "Abandoned" ? { cause: "CrashRecoveredBeforeDelivery" as const, proofKind: "crash-recovery" as const, proofRef: "crash-proof" } : ambiguous ? { cause: "CrashRecoveredAfterDeliveryStarted" as const, proofKind: "crash-recovery" as const, proofRef: "crash-proof" } : null;
  return { actionId: "action", episode: 1, scenarioId: "C12", universe: 0, deathPolicy: "c12", state, position: pos, arm: state === "NoEpisode" ? null : arm, lockedProviderIdentity: hasAttempt ? provider : null, attempts, commands: { arm: state === "NoEpisode" ? null : command("arm", "signed", pos), release: state === "ReleaseAuthorized" || started ? command("release", "signed", pos) : null, abort: state === "AbortAuthorized" || state === "Aborted" ? command("abort", "signed", pos) : null }, delivery: started ? { attempt: 1, watermark: { recordId: "watermark", stream: AIMOCK_EPISODE_STREAM, attempt: 1 } } : { attempt: null, watermark: null }, terminal, diagnosticDetail: null };
}
function factsFor(snapshot: AimockSnapshot): AimockFact[] {
  const prior = snapshot.position;
  return [
    { factId: "arm", kind: "ArmAuthorized", command: command("arm", "signed", prior), arm },
    { factId: "entered", kind: "InitialHandlerEntered", arm, ...identity, providerIdentity: provider },
    { factId: "release", kind: "ReleaseAuthorized", command: command("release", "signed", prior) },
    { factId: "abort", kind: "AbortAuthorized", command: command("abort", "signed", prior) },
    { factId: "complete-abort", kind: "CompleteAuthorizedAbort", commandId: "abort", proofRef: "abort-proof" },
    { factId: "ready", kind: "OriginalHandlerReady", attempt: 1, ...identity, providerIdentity: provider },
    { factId: "replacement", kind: "C12ReplacementReady", eligibilityRef: "eligibility", stableClientIdentity: arm.boundClientIdentity, handlerRef: "handler-2", handlerIncarnationRef: "handler-inc-2", clientRef: "client-replacement", clientIncarnationRef: "client-inc-2", providerIdentity: provider },
    { factId: "death-0", kind: "ClientDeath", proof: death(snapshot, 0) },
    { factId: "death-1", kind: "ClientDeath", proof: death(snapshot, 1) },
    { factId: "upstream", kind: "UpstreamFailed", proofRef: "upstream-proof" },
    { factId: "shutdown", kind: "ServiceShutdown", proofRef: "shutdown-proof" },
    { factId: "recovery", kind: "CrashRecovered", proofRef: "recovery-proof" },
    { factId: "revoked", kind: "AuthorityRevoked", proofRef: "revoked-proof" },
    { factId: "flush", kind: "ConfirmedResponseFlush", attempt: 1, proofRef: "flush-proof" },
    { factId: "transport", kind: "TransportAudit", transport: "TcpReset", auditRef: "tcp-reset" },
  ];
}
function receiptFrom(reduction: ReturnType<typeof reduceAimock>, index: number, sequence: number): AimockAppendReceipt {
  const intent = reduction.durableIntents[index]; if (intent === undefined) throw new Error("missing intent");
  const record: JournalRecord = { ...intent.record, seq: sequence, at: "2026-01-01T00:00:00.000Z", kind: intent.kind };
  const durable = { fileIdentity: journalIdentity, sequence, startOffset: sequence * 100, endOffset: sequence * 100 + 90, framedLength: 90, frameDigest: SHA, headDigest: SHA };
  const exact: AimockPosition = { ...durable, journalId: "journal-1", startOffset: String(durable.startOffset), endOffset: String(durable.endOffset), episodeState: reduction.nextDraft.state, recordId: intent.recordId, stream: intent.targetStream };
  return { targetStream: intent.targetStream, append: { record, position: durable }, position: exact, persistedRecordBytes: canonicalJson(record), fsyncAcknowledged: true };
}
function syntheticCommit(snapshot: AimockSnapshot, fact: AimockFact, sequence: number): AimockMaterializedCommit { const reduction = reduceAimock(snapshot, fact); return materializeAimockReduction(reduction, reduction.durableIntents.map((_, index) => receiptFrom(reduction, index, sequence))); }
function deathFact(snapshot: AimockSnapshot, attempt: 0 | 1 | 2): Extract<AimockFact, { kind: "ClientDeath" }> { const result = factsFor(snapshot).find((fact): fact is Extract<AimockFact, { kind: "ClientDeath" }> => fact.kind === "ClientDeath" && fact.proof.attempt === attempt); if (result === undefined) throw new Error("missing death fact"); return result; }
function realGenesis(path: string): AimockPosition { const stat = lstatSync(path, { bigint: true }); return { journalId: "real-journal", fileIdentity: { device: stat.dev.toString(), inode: stat.ino.toString() }, sequence: 0, startOffset: "0", endOffset: "0", framedLength: 0, frameDigest: ZERO, headDigest: ZERO, episodeState: "NoEpisode", recordId: "genesis", stream: AIMOCK_EPISODE_STREAM }; }
function appendReal(journal: DurableJournal, reduction: ReturnType<typeof reduceAimock>, sequence: number): AimockMaterializedCommit { const intent = reduction.durableIntents[0]; if (intent === undefined) return materializeAimockReduction(reduction, []); const result = journal.append(intent.kind, Object.fromEntries(Object.entries(intent.record).filter(([key]) => key !== "kind"))); const exact: AimockPosition = { ...result.position, journalId: "real-journal", startOffset: String(result.position.startOffset), endOffset: String(result.position.endOffset), episodeState: reduction.nextDraft.state, recordId: intent.recordId, stream: intent.targetStream }; return materializeAimockReduction(reduction, [{ targetStream: intent.targetStream, append: result, position: exact, persistedRecordBytes: canonicalJson(result.record), fsyncAcknowledged: true }]); }

const legalByState: Readonly<Record<AimockState, readonly string[]>> = { NoEpisode: ["ArmAuthorized", "ServiceShutdown", "CrashRecovered"], Armed: ["InitialHandlerEntered", "AbortAuthorized", "ClientDeath", "UpstreamFailed", "ServiceShutdown", "CrashRecovered", "AuthorityRevoked"], Held: ["ReleaseAuthorized", "AbortAuthorized", "ClientDeath", "UpstreamFailed", "ServiceShutdown", "CrashRecovered", "AuthorityRevoked"], ReleaseAuthorized: ["OriginalHandlerReady", "C12ReplacementReady", "AbortAuthorized", "ClientDeath", "UpstreamFailed", "ServiceShutdown", "CrashRecovered", "AuthorityRevoked"], AbortAuthorized: ["CompleteAuthorizedAbort", "ClientDeath", "UpstreamFailed", "ServiceShutdown", "CrashRecovered", "AuthorityRevoked"], DeliveryStarted: ["ConfirmedResponseFlush", "ClientDeath", "UpstreamFailed", "ServiceShutdown", "CrashRecovered", "AuthorityRevoked"], Delivered: [], Aborted: [], Abandoned: [], DeliveryAmbiguous: [] };

test("generates the complete state by fact matrix and rejects its complement", () => {
  for (const state of Object.keys(legalByState) as AimockState[]) for (const fact of factsFor(snapshotFor(state))) {
    const reduction = reduceAimock(snapshotFor(state), fact); const deathIsCurrent = fact.kind !== "ClientDeath" || ((state === "Armed" || state === "AbortAuthorized") && fact.proof.attempt === 0) || ((state === "Held" || state === "ReleaseAuthorized" || state === "DeliveryStarted") && fact.proof.attempt === 1); const legal = legalByState[state].includes(fact.kind) && deathIsCurrent && !(state === "ReleaseAuthorized" && fact.kind === "C12ReplacementReady");
    if (state === "NoEpisode" && (fact.kind === "ServiceShutdown" || fact.kind === "CrashRecovered")) expect(reduction.durableIntents).toHaveLength(0);
    else if (!legal) { expect(reduction.durableIntents[0]?.kind, `${state}/${fact.kind}`).toBe("EpisodeInputRejected"); expect(reduction.positionPlan.kind).toBe("unchanged"); }
    else expect(reduction.durableIntents[0]?.kind).not.toBe("EpisodeInputRejected");
    expect(reduction.postCommitEffects).toHaveLength(0);
  }
});

test("uses real DurableJournal append receipts and preserves audit rejection position", () => {
  const root = mkdtempSync(join("/tmp", "aimock-reducer-real-")); const path = join(root, "episodes.jsonl"); const journal = new DurableJournal(path); try {
    let snapshot = snapshotFor("NoEpisode", { position: realGenesis(path) });
    snapshot = appendReal(journal, reduceAimock(snapshot, factsFor(snapshot)[0]!), 1).snapshot;
    const rejected = reduceAimock(snapshot, { ...factsFor(snapshot)[13]!, factId: "tcp-rejection" });
    const audit = appendReal(journal, rejected, 2);
    expect(audit.snapshot.position).toEqual(snapshot.position);
    const entered = appendReal(journal, reduceAimock(audit.snapshot, factsFor(audit.snapshot)[1]!), 3);
    expect(entered.snapshot.position.episodeState).toBe("Held");
    expect(entered.readyEffects).toHaveLength(0);
  } finally { journal.close(); rmSync(root, { recursive: true, force: true }); }
});

function fakeExecutor(fsyncAcknowledged: boolean, effects: readonly AimockReadyEffect[], kind: AimockReadyEffect["kind"]): string {
  if (!fsyncAcknowledged) throw new Error("delivery watermark fsync is not acknowledged");
  const effect = effects.find((candidate) => candidate.kind === kind);
  if (effect === undefined) throw new Error("effect is not committed and ready");
  return effect.requiresPosition.recordId;
}

test("ready effects do not exist before materialization and require the exact fsync position", () => {
  const reduction = reduceAimock(snapshotFor("ReleaseAuthorized"), factsFor(snapshotFor("ReleaseAuthorized"))[5]!);
  expect(reduction.postCommitEffects).toHaveLength(0);
  expect(() => fakeExecutor(false, [], "WriteResponseHeaders")).toThrow("fsync");
  expect(() => materializeAimockReduction(reduction, [])).toThrow(AimockAppendReceiptError);
  const committed = syntheticCommit(snapshotFor("ReleaseAuthorized"), factsFor(snapshotFor("ReleaseAuthorized"))[5]!, 2);
  expect(committed.readyEffects.map((effect) => effect.kind)).toEqual(["PrepareResponse", "WriteResponseHeaders", "WriteResponseBody", "EndResponse", "DeliverSocketBytes"]);
  expect(committed.readyEffects.every((effect) => canonicalJson(effect.requiresPosition) === canonicalJson(committed.snapshot.position))).toBe(true);
  expect(fakeExecutor(true, committed.readyEffects, "WriteResponseHeaders")).toBe(committed.snapshot.position.recordId);
  expect(fakeExecutor(true, committed.readyEffects, "WriteResponseBody")).toBe(committed.snapshot.position.recordId);
  expect(fakeExecutor(true, committed.readyEffects, "EndResponse")).toBe(committed.snapshot.position.recordId);
  expect(fakeExecutor(true, committed.readyEffects, "DeliverSocketBytes")).toBe(committed.snapshot.position.recordId);
  const uncertain = receiptFrom(reduction, 0, 2); expect(() => materializeAimockReduction(reduction, [{ ...uncertain, fsyncAcknowledged: false }])).toThrow(AimockAppendReceiptError);
  expect(() => materializeAimockReduction(reduction, [{ ...uncertain, targetStream: AIMOCK_AUDIT_STREAM }])).toThrow(AimockAppendReceiptError);
  expect(() => materializeAimockReduction(reduction, [{ ...uncertain, persistedRecordBytes: "wrong-bytes" }])).toThrow(AimockAppendReceiptError);
  expect(() => materializeAimockReduction(reduction, [{ ...uncertain, position: { ...uncertain.position, recordId: "wrong-record" } }])).toThrow(AimockAppendReceiptError);
});

test("binds death to the exact client, attempt, provider, and physical prior position", () => {
  const armed = snapshotFor("Armed"); const valid = deathFact(armed, 0); expect(syntheticCommit(armed, valid, 2).snapshot.terminal?.cause).toBe("ClientLostBeforeDelivery");
  const wrong = { ...valid, factId: "wrong-prior", proof: { ...valid.proof, expectedPriorPosition: position("Armed", "other", 1) } }; const rejected = reduceAimock(armed, wrong); expect(rejected.durableIntents[0]?.kind).toBe("EpisodeInputRejected");
  const held = snapshotFor("Held"); const handlerDeath = deathFact(held, 1); expect(syntheticCommit(held, handlerDeath, 2).snapshot.state).toBe("Held");
  const wrongIncarnation = { ...handlerDeath, factId: "wrong-incarnation", proof: { ...handlerDeath.proof, clientIncarnationRef: "other" } }; expect(reduceAimock(held, wrongIncarnation).durableIntents[0]?.kind).toBe("EpisodeInputRejected");
});

test("C12 requires release at the post-death position and one different replacement incarnation", () => {
  const held = snapshotFor("Held"); const deathFactValue = deathFact(held, 1); const closedCommit = syntheticCommit(held, deathFactValue, 2); expect(closedCommit.readyEffects[0]).toMatchObject({ kind: "CloseHandlerAttempt", requiresPosition: closedCommit.snapshot.position }); const closed = closedCommit.snapshot; const release = factsFor(closed).find((fact) => fact.kind === "ReleaseAuthorized")!; const released = syntheticCommit(closed, release, 3).snapshot; const replacement = factsFor(released).find((fact) => fact.kind === "C12ReplacementReady")!; const started = syntheticCommit(released, replacement, 4); expect(started.snapshot.attempts).toHaveLength(2); expect(started.snapshot.delivery.attempt).toBe(2); const duplicate = reduceAimock(started.snapshot, { ...replacement, factId: "second-replacement", clientIncarnationRef: "client-inc-3", handlerIncarnationRef: "handler-inc-3" }); expect(duplicate.durableIntents[0]?.kind).toBe("EpisodeInputRejected");
});

test("ordinary bound-client death terminalizes while C12 closes only the current attempt", () => {
  const ordinary: AimockSnapshot = { ...snapshotFor("Held"), deathPolicy: "ordinary" };
  const result = syntheticCommit(ordinary, deathFact(ordinary, 1), 2);
  expect(result.snapshot.state).toBe("Abandoned");
  expect(result.snapshot.terminal?.cause).toBe("ClientLostBeforeDelivery");
  expect(result.snapshot.attempts[0]?.status).toBe("closed");
});

test("rejects every corrupt state shape and keeps terminals immutable", () => {
  const cases: AimockSnapshot[] = [
    { ...snapshotFor("Armed"), lockedProviderIdentity: provider },
    { ...snapshotFor("Held"), commands: { ...snapshotFor("Held").commands, release: command("release", "signed", snapshotFor("Held").position) } },
    { ...snapshotFor("ReleaseAuthorized"), delivery: { attempt: 1, watermark: { recordId: "bad", stream: AIMOCK_EPISODE_STREAM, attempt: 1 } } },
    { ...snapshotFor("Delivered"), commands: { ...snapshotFor("Delivered").commands, release: null } },
    { ...snapshotFor("Abandoned"), delivery: { attempt: 1, watermark: { recordId: "bad", stream: AIMOCK_EPISODE_STREAM, attempt: 1 } } },
    { ...snapshotFor("NoEpisode"), position: { ...snapshotFor("NoEpisode").position, episodeState: "Held" } },
    { ...snapshotFor("Held"), lockedProviderIdentity: null },
    { ...snapshotFor("DeliveryStarted"), deathPolicy: "ordinary", attempts: [openAttempt(1), openAttempt(2, true)] },
    { ...snapshotFor("Delivered"), terminal: { cause: "ResponseFlushed", proofKind: "crash-recovery", proofRef: "bad" } },
    { ...snapshotFor("Held"), position: { ...snapshotFor("Held").position, framedLength: 1 } },
    { ...snapshotFor("Held"), arm: { ...arm, matcherDigest: "BAD" } },
  ];
  for (const corrupt of cases) expect(() => validateAimockSnapshot(corrupt)).toThrow(AimockReducerCorruptionError);
  for (const terminal of ["Delivered", "Aborted", "Abandoned", "DeliveryAmbiguous"] as const) { const result = reduceAimock(snapshotFor(terminal), factsFor(snapshotFor(terminal))[0]!); expect(result.durableIntents[0]?.kind).toBe("EpisodeInputRejected"); }
});

test("exhaustively explores the bounded fact alphabet", () => {
  const queue: Array<{ snapshot: AimockSnapshot; depth: number }> = [{ snapshot: snapshotFor("NoEpisode"), depth: 0 }]; const seen = new Set<string>(); let explored = 0;
  while (queue.length > 0) { const item = queue.shift()!; const key = `${item.snapshot.state}:${item.snapshot.position.recordId}:${item.snapshot.attempts.length}:${item.snapshot.delivery.attempt}`; if (seen.has(key) || item.depth > 4) continue; seen.add(key); for (const fact of factsFor(item.snapshot)) { const reduction = reduceAimock(item.snapshot, fact); explored += 1; if (reduction.durableIntents[0]?.kind === "EpisodeInputRejected" || reduction.durableIntents.length === 0) continue; const next = syntheticCommit(item.snapshot, fact, item.snapshot.position.sequence + 1).snapshot; validateAimockSnapshot(next); if (next.state === "Aborted") { expect(next.terminal?.proofKind).toBe("signed-abort"); expect(next.delivery.watermark).toBeNull(); } if (next.state === "Abandoned") expect(next.delivery.watermark).toBeNull(); if (next.state === "Delivered" || next.state === "DeliveryAmbiguous") expect(next.delivery.watermark).not.toBeNull(); if (item.depth < 4) queue.push({ snapshot: next, depth: item.depth + 1 }); } }
  expect(explored).toBe(615); expect(seen.size).toBeGreaterThan(20);
});
