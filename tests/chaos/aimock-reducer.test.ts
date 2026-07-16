import { expect, test } from "bun:test";
import { lstatSync, mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { DurableJournal, assertFsyncConfirmedDurableAppendResult, canonicalJson, type JournalRecord } from "../../src/chaos/durable.js";
import {
  AIMOCK_AUDIT_STREAM,
  AIMOCK_EPISODE_STREAM,
  type AimockAppendReceipt,
  type AimockArmReferences,
  type AimockDeathProof,
  type AimockFact,
  type AimockHandlerAttempt,
  type AimockMaterializedCommit,
  type AimockPosition,
  type AimockProviderIdentity,
  type AimockReduction,
  type AimockSnapshot,
  type AimockState,
  AimockAppendReceiptError,
  AimockReducerCorruptionError,
  inspectAimockMaterializedCommit,
  inspectAimockReduction,
  materializeAimockReduction,
  reduceAimock,
  validateAimockSnapshot,
} from "../../src/chaos/aimock-reducer.js";

const SHA = "a".repeat(64);
const ZERO = "0".repeat(64);
const arm: AimockArmReferences = { matcherRef: "matcher", matcherDigest: SHA, scriptRef: "script", scriptDigest: SHA, boundClientRef: "client-bound", clientBindingId: "stable-client" };
const provider: AimockProviderIdentity = { method: "POST", target: "/v1/chat/completions", normalizedHeadersDigest: SHA, bodyDigest: SHA, identityDigest: SHA };
const identity = { handlerRef: "handler-1", handlerIncarnationRef: "handler-inc-1", clientRef: "client-bound", clientIncarnationRef: "client-inc-1", clientBindingId: "stable-client" };
const command = (id: string, authority: "signed" | "local", prior: AimockPosition) => ({ commandId: id, authority, authorityRef: `${id}-authority`, expectedPriorPosition: prior });
function position(state: AimockState, recordId: string, stream: typeof AIMOCK_EPISODE_STREAM | typeof AIMOCK_AUDIT_STREAM = AIMOCK_EPISODE_STREAM, journalId = stream): AimockPosition { const genesis = state === "NoEpisode"; return { journalId, fileIdentity: { device: "10", inode: "20" }, sequence: genesis ? 0 : 1, startOffset: "0", endOffset: genesis ? "0" : "100", framedLength: genesis ? 0 : 100, frameDigest: genesis ? ZERO : SHA, headDigest: genesis ? ZERO : SHA, episodeState: state, recordId, stream }; }
function attempt(ordinal: 1 | 2 = 1, replacement = false): AimockHandlerAttempt { return { attempt: ordinal, handlerRef: replacement ? "handler-2" : identity.handlerRef, handlerIncarnationRef: replacement ? "handler-inc-2" : identity.handlerIncarnationRef, clientRef: replacement ? "client-replacement" : identity.clientRef, clientIncarnationRef: replacement ? "client-inc-2" : identity.clientIncarnationRef, clientBindingId: identity.clientBindingId, providerIdentity: provider, status: "open", closedByRecordId: null, closedAtPosition: null, deathProof: null }; }
function snapshotFor(state: AimockState, policy: "ordinary" | "c12" = "c12", currentPosition?: AimockPosition): AimockSnapshot {
  const pos = currentPosition ?? position(state, state === "NoEpisode" ? "genesis" : `${state}-position`);
  const hasAttempt = state === "Held" || state === "ReleaseAuthorized" || state === "DeliveryStarted" || state === "Delivered" || state === "DeliveryAmbiguous";
  const started = state === "DeliveryStarted" || state === "Delivered" || state === "DeliveryAmbiguous";
  const terminal = state === "Delivered" ? { cause: "ResponseFlushed" as const, proofKind: "response-flush" as const, proofRef: "flush" } : state === "Aborted" ? { cause: "SignedAbortBeforeDelivery" as const, proofKind: "signed-abort" as const, proofRef: "abort" } : state === "Abandoned" ? { cause: "CrashRecoveredBeforeDelivery" as const, proofKind: "crash-recovery" as const, proofRef: "crash" } : state === "DeliveryAmbiguous" ? { cause: "CrashRecoveredAfterDeliveryStarted" as const, proofKind: "crash-recovery" as const, proofRef: "crash" } : null;
  return { actionId: "action", episode: 1, scenarioId: "C12", universe: 0, deathPolicy: policy, state, position: pos, arm: state === "NoEpisode" ? null : arm, lockedProviderIdentity: hasAttempt ? provider : null, attempts: hasAttempt ? [attempt()] : [], commands: { arm: state === "NoEpisode" ? null : command("arm", "signed", pos), release: state === "ReleaseAuthorized" || started ? command("release", "signed", pos) : null, abort: state === "AbortAuthorized" || state === "Aborted" ? command("abort", "signed", pos) : null }, delivery: started ? { attempt: 1, watermark: { recordId: "watermark", stream: AIMOCK_EPISODE_STREAM, attempt: 1 } } : { attempt: null, watermark: null }, terminal, diagnosticDetail: null };
}
function death(snapshot: AimockSnapshot, ordinal: 0 | 1 | 2): AimockDeathProof { const current = ordinal === 0 ? null : snapshot.attempts[ordinal - 1] ?? attempt(ordinal, ordinal === 2); return { proofId: `death-${ordinal}`, enrollmentId: "enrollment", witnessRef: "witness", outcome: "conclusive-death", actionId: snapshot.actionId, episode: snapshot.episode, expectedPriorPosition: snapshot.position, boundClientRef: arm.boundClientRef, clientBindingId: arm.clientBindingId, handlerRef: current?.handlerRef ?? null, clientRef: current?.clientRef ?? null, clientIncarnationRef: current?.clientIncarnationRef ?? null, handlerIncarnationRef: current?.handlerIncarnationRef ?? null, lockedProviderIdentityDigest: current?.providerIdentity.identityDigest ?? null, attempt: ordinal }; }
function facts(snapshot: AimockSnapshot): AimockFact[] { const prior = snapshot.position; return [{ factId: "arm", kind: "ArmAuthorized", command: command("arm", "signed", prior), arm }, { factId: "entered", kind: "InitialHandlerEntered", arm, ...identity, providerIdentity: provider }, { factId: "release", kind: "ReleaseAuthorized", command: command("release", "signed", prior) }, { factId: "abort", kind: "AbortAuthorized", command: command("abort", "signed", prior) }, { factId: "complete", kind: "CompleteAuthorizedAbort", commandId: "abort", proofRef: "abort" }, { factId: "ready", kind: "OriginalHandlerReady", attempt: 1, ...identity, providerIdentity: provider }, { factId: "replacement", kind: "C12ReplacementReady", authorityEnvelopeRef: "opaque-eligibility", expectedPriorPosition: prior, clientBindingId: arm.clientBindingId, handlerRef: "handler-2", handlerIncarnationRef: "handler-inc-2", clientRef: "client-replacement", clientIncarnationRef: "client-inc-2", providerIdentity: provider }, { factId: "death0", kind: "ClientDeath", proof: death(snapshot, 0) }, { factId: "death1", kind: "ClientDeath", proof: death(snapshot, 1) }, { factId: "upstream", kind: "UpstreamFailed", proofRef: "upstream" }, { factId: "shutdown", kind: "ServiceShutdown", proofRef: "shutdown" }, { factId: "recovery", kind: "CrashRecovered", proofRef: "recovery" }, { factId: "revoked", kind: "AuthorityRevoked", proofRef: "revoked" }, { factId: "flush", kind: "ConfirmedResponseFlush", attempt: 1, proofRef: "flush" }, { factId: "transport", kind: "TransportAudit", transport: "TcpReset", auditRef: "transport" }]; }
function genesis(path: string, stream: typeof AIMOCK_EPISODE_STREAM | typeof AIMOCK_AUDIT_STREAM): AimockPosition {
  const stat = lstatSync(path, { bigint: true });
  return { ...position("NoEpisode", "genesis", stream, stream), fileIdentity: { device: stat.dev.toString(), inode: stat.ino.toString() } };
}
function appendReal(journal: DurableJournal, stream: typeof AIMOCK_EPISODE_STREAM | typeof AIMOCK_AUDIT_STREAM, reduction: AimockReduction): AimockMaterializedCommit { const view = inspectAimockReduction(reduction); const intent = view.durableIntents[0]; if (intent === undefined) return materializeAimockReduction(reduction, []); const result = journal.append(intent.kind, Object.fromEntries(Object.entries(intent.record).filter(([key]) => key !== "kind"))); const exact: AimockPosition = { ...result.position, journalId: stream, startOffset: String(result.position.startOffset), endOffset: String(result.position.endOffset), episodeState: view.nextDraft.state, recordId: intent.recordId, stream }; return materializeAimockReduction(reduction, [{ targetStream: stream, append: result, position: exact }]); }
function view(reduction: AimockReduction) { return inspectAimockReduction(reduction); }
function commit(journal: DurableJournal, stream: typeof AIMOCK_EPISODE_STREAM, snapshot: AimockSnapshot, fact: AimockFact): AimockSnapshot { return inspectAimockMaterializedCommit(appendReal(journal, stream, reduceAimock(snapshot, fact))).snapshot; }

const legal: Readonly<Record<AimockState, readonly string[]>> = { NoEpisode: ["ArmAuthorized", "ServiceShutdown", "CrashRecovered"], Armed: ["InitialHandlerEntered", "AbortAuthorized", "ClientDeath", "UpstreamFailed", "ServiceShutdown", "CrashRecovered", "AuthorityRevoked"], Held: ["ReleaseAuthorized", "AbortAuthorized", "ClientDeath", "UpstreamFailed", "ServiceShutdown", "CrashRecovered", "AuthorityRevoked"], ReleaseAuthorized: ["OriginalHandlerReady", "C12ReplacementReady", "AbortAuthorized", "ClientDeath", "UpstreamFailed", "ServiceShutdown", "CrashRecovered", "AuthorityRevoked"], AbortAuthorized: ["CompleteAuthorizedAbort", "ClientDeath", "UpstreamFailed", "ServiceShutdown", "CrashRecovered", "AuthorityRevoked"], DeliveryStarted: ["ConfirmedResponseFlush", "ClientDeath", "UpstreamFailed", "ServiceShutdown", "CrashRecovered", "AuthorityRevoked"], Delivered: [], Aborted: [], Abandoned: [], DeliveryAmbiguous: [] };

test("state by fact matrix rejects every complement without pre-commit effects", () => { for (const state of Object.keys(legal) as AimockState[]) for (const fact of facts(snapshotFor(state))) { const reduction = reduceAimock(snapshotFor(state), fact); const reductionView = view(reduction); const deathCurrent = fact.kind !== "ClientDeath" || ((state === "Armed" || state === "AbortAuthorized") && fact.proof.attempt === 0) || ((state === "Held" || state === "ReleaseAuthorized" || state === "DeliveryStarted") && fact.proof.attempt === 1); const isLegal = legal[state].includes(fact.kind) && deathCurrent && !(state === "ReleaseAuthorized" && fact.kind === "C12ReplacementReady"); if (state === "NoEpisode" && (fact.kind === "ServiceShutdown" || fact.kind === "CrashRecovered")) expect(reductionView.durableIntents).toHaveLength(0); else if (isLegal) expect(reductionView.durableIntents[0]?.kind).not.toBe("EpisodeInputRejected"); else expect(reductionView.durableIntents[0]?.kind).toBe("EpisodeInputRejected"); } });

test("real distinct journals brand append authority and preserve audit rejection position", () => { const root = mkdtempSync(join("/tmp", "aimock-real-")); const episodePath = join(root, "episodes.jsonl"); const auditPath = join(root, "audit.jsonl"); const episode = new DurableJournal(episodePath); const audit = new DurableJournal(auditPath); try { let snapshot = snapshotFor("NoEpisode", "c12", genesis(episodePath, AIMOCK_EPISODE_STREAM)); snapshot = commit(episode, AIMOCK_EPISODE_STREAM, snapshot, facts(snapshot)[0]!); const rejected = reduceAimock(snapshot, { ...facts(snapshot)[14]!, factId: "transport-rejected" }); const auditCommit = appendReal(audit, AIMOCK_AUDIT_STREAM, rejected); expect(inspectAimockMaterializedCommit(auditCommit).snapshot.position).toEqual(snapshot.position); snapshot = commit(episode, AIMOCK_EPISODE_STREAM, snapshot, facts(snapshot)[1]!); expect(snapshot.state).toBe("Held"); } finally { episode.close(); audit.close(); rmSync(root, { recursive: true, force: true }); } });

test("structural plans, commits, and append results cannot forge authority", () => {
  expect(() => inspectAimockReduction({} as unknown as AimockReduction)).toThrow(AimockAppendReceiptError);
  expect(() => inspectAimockMaterializedCommit({} as never)).toThrow(AimockAppendReceiptError);
});

test("structural append results and stale/wrong physical positions cannot materialize", () => {
  const snapshot = snapshotFor("NoEpisode");
  const reduction = reduceAimock(snapshot, facts(snapshot)[0]!);
  const reductionView = view(reduction);
  const intent = reductionView.durableIntents[0]!;
  const fake = { record: { ...intent.record, seq: 1, at: "2026-01-01T00:00:00.000Z", kind: intent.kind }, position: { fileIdentity: { device: "10", inode: "20" }, sequence: 1, startOffset: 0, endOffset: 90, framedLength: 90, frameDigest: SHA, headDigest: SHA } };
  expect(() => assertFsyncConfirmedDurableAppendResult(fake as unknown as never)).toThrow();
  const receipt = { targetStream: AIMOCK_EPISODE_STREAM, append: fake, position: { ...position("Armed", intent.recordId, AIMOCK_EPISODE_STREAM), sequence: 1, startOffset: "0", endOffset: "90", framedLength: 90, frameDigest: SHA, headDigest: SHA, episodeState: "Armed" } } as unknown as AimockAppendReceipt;
  expect(() => materializeAimockReduction(reduction, [receipt])).toThrow(AimockAppendReceiptError);
});

test("materialized delivery has one ordered response effect and no pre-commit effect", () => { const root = mkdtempSync(join("/tmp", "aimock-effect-")); const path = join(root, "episodes.jsonl"); const journal = new DurableJournal(path); try { let snapshot = snapshotFor("NoEpisode", "c12", genesis(path, AIMOCK_EPISODE_STREAM)); snapshot = commit(journal, AIMOCK_EPISODE_STREAM, snapshot, facts(snapshot)[0]!); snapshot = commit(journal, AIMOCK_EPISODE_STREAM, snapshot, facts(snapshot)[1]!); snapshot = commit(journal, AIMOCK_EPISODE_STREAM, snapshot, facts(snapshot)[2]!); const reduction = reduceAimock(snapshot, facts(snapshot)[5]!); expect(view(reduction).durableIntents).toHaveLength(1); const result = inspectAimockMaterializedCommit(appendReal(journal, AIMOCK_EPISODE_STREAM, reduction)); expect(view(reduction).durableIntents).toHaveLength(1); expect(result.readyEffects).toHaveLength(1); expect(result.readyEffects[0]).toMatchObject({ kind: "DeliverResponseAttempt", requiresPosition: result.snapshot.position, scriptRef: arm.scriptRef, scriptDigest: arm.scriptDigest, providerIdentity: provider }); } finally { journal.close(); rmSync(root, { recursive: true, force: true }); } });

test("death and replacement bind every identity and exact prior position", () => { const root = mkdtempSync(join("/tmp", "aimock-c12-")); const path = join(root, "episodes.jsonl"); const journal = new DurableJournal(path); try { let snapshot = snapshotFor("NoEpisode", "c12", genesis(path, AIMOCK_EPISODE_STREAM)); snapshot = commit(journal, AIMOCK_EPISODE_STREAM, snapshot, facts(snapshot)[0]!); const armedDeath = facts(snapshot)[7]!; const abandoned = reduceAimock(snapshot, armedDeath); expect(view(abandoned).durableIntents[0]?.kind).toBe("EpisodeStateChanged"); snapshot = commit(journal, AIMOCK_EPISODE_STREAM, snapshot, facts(snapshot)[1]!); const heldDeath = facts(snapshot)[8]!; const closed = appendReal(journal, AIMOCK_EPISODE_STREAM, reduceAimock(snapshot, heldDeath)); const closedView = inspectAimockMaterializedCommit(closed); expect(closedView.snapshot.state).toBe("Held"); expect(closedView.readyEffects[0]?.kind).toBe("CloseHandlerAttempt"); snapshot = commit(journal, AIMOCK_EPISODE_STREAM, closedView.snapshot, facts(closedView.snapshot)[2]!); const replacement = facts(snapshot).find((fact) => fact.kind === "C12ReplacementReady")!; const started = inspectAimockMaterializedCommit(appendReal(journal, AIMOCK_EPISODE_STREAM, reduceAimock(snapshot, replacement))); expect(started.snapshot.attempts).toHaveLength(2); const bad = reduceAimock(started.snapshot, { ...replacement, factId: "second", clientIncarnationRef: "client-inc-3" }); expect(view(bad).durableIntents[0]?.kind).toBe("EpisodeInputRejected"); } finally { journal.close(); rmSync(root, { recursive: true, force: true }); } });

test("ordinary death terminalizes, terminals are immutable, and corrupt shapes throw", () => { const ordinary = snapshotFor("Held", "ordinary"); const deathFact = facts(ordinary)[8]!; const reduction = reduceAimock(ordinary, deathFact); expect(view(reduction).nextDraft.state).toBe("Abandoned"); const corrupt = { ...snapshotFor("Armed"), lockedProviderIdentity: provider }; expect(() => validateAimockSnapshot(corrupt)).toThrow(AimockReducerCorruptionError); expect(() => validateAimockSnapshot({ ...snapshotFor("Armed"), arm: { ...arm, extra: "unknown" } } as unknown as AimockSnapshot)).toThrow(AimockReducerCorruptionError); for (const state of ["Delivered", "Aborted", "Abandoned", "DeliveryAmbiguous"] as const) expect(view(reduceAimock(snapshotFor(state), facts(snapshotFor(state))[0]!)).durableIntents[0]?.kind).toBe("EpisodeInputRejected"); });

test("bounded exhaustive paths use production materialization before exploring the next fact", () => {
  function replay(path: readonly number[]): AimockSnapshot {
    const root = mkdtempSync(join("/tmp", "aimock-exhaustive-"));
    const file = join(root, "episodes.jsonl");
    const journal = new DurableJournal(file);
    try {
      let snapshot = snapshotFor("NoEpisode", "c12", genesis(file, AIMOCK_EPISODE_STREAM));
      for (const index of path) {
        const fact = facts(snapshot)[index];
        if (fact === undefined) break;
        const reduction = reduceAimock(snapshot, fact);
        const reductionView = view(reduction);
        if (reductionView.durableIntents.length === 0 || reductionView.durableIntents[0]?.kind === "EpisodeInputRejected") break;
        snapshot = inspectAimockMaterializedCommit(appendReal(journal, AIMOCK_EPISODE_STREAM, reduction)).snapshot;
      }
      return snapshot;
    } finally { journal.close(); rmSync(root, { recursive: true, force: true }); }
  }
  const queue: number[][] = [[]];
  const seen = new Set<string>();
  let explored = 0;
  while (queue.length > 0) {
    const path = queue.shift()!;
    const snapshot = replay(path);
    const key = `${snapshot.state}:${snapshot.attempts.map((attempt) => `${attempt.attempt}-${attempt.status}`).join(",")}:${path.length}`;
    if (seen.has(key) || path.length > 4) continue;
    seen.add(key);
    const alphabet = facts(snapshot);
    for (let index = 0; index < alphabet.length; index += 1) {
      const reduction = reduceAimock(snapshot, alphabet[index]!);
      const reductionView = view(reduction);
      explored += 1;
      expect(reductionView.nextDraft.position).toBeNull();
      if (reductionView.durableIntents[0]?.kind !== "EpisodeInputRejected" && reductionView.durableIntents.length !== 0 && path.length < 4) queue.push([...path, index]);
    }
  }
  expect(explored).toBe(270);
  expect(seen.size).toBeGreaterThan(10);
});


test("issued append results still reject wrong file, sequence gap, and offset continuity", () => {
  const root = mkdtempSync(join("/tmp", "aimock-position-"));
  const path = join(root, "episodes.jsonl");
  const journal = new DurableJournal(path);
  try {
    const snapshot = snapshotFor("NoEpisode", "c12", genesis(path, AIMOCK_EPISODE_STREAM));
    const reduction = reduceAimock(snapshot, facts(snapshot)[0]!);
    const reductionView = view(reduction);
    const intent = reductionView.durableIntents[0]!;
    const append = journal.append(intent.kind, Object.fromEntries(Object.entries(intent.record).filter(([key]) => key !== "kind")));
    const exact: AimockPosition = { ...append.position, journalId: AIMOCK_EPISODE_STREAM, startOffset: String(append.position.startOffset), endOffset: String(append.position.endOffset), episodeState: "Armed", recordId: intent.recordId, stream: AIMOCK_EPISODE_STREAM };
    for (const positionValue of [
      { ...exact, fileIdentity: { ...exact.fileIdentity, inode: "21" } },
      { ...exact, sequence: exact.sequence + 1 },
      { ...exact, startOffset: "1" },
    ]) expect(() => materializeAimockReduction(reduction, [{ targetStream: AIMOCK_EPISODE_STREAM, append, position: positionValue }])).toThrow(AimockAppendReceiptError);
  } finally { journal.close(); rmSync(root, { recursive: true, force: true }); }
});
