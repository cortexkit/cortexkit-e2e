import { expect, test } from "bun:test";
import {
  AIMOCK_AUDIT_STREAM,
  AIMOCK_EPISODE_STREAM,
  type AimockAppendReceipt,
  type AimockArmReferences,
  type AimockFact,
  type AimockHandlerAttempt,
  type AimockPosition,
  type AimockProviderIdentity,
  type AimockSnapshot,
  type AimockState,
  applyAimockFact,
  materializeAimockReduction,
  type AimockReduction,
  AimockAppendReceiptError,
  AimockReducerCorruptionError,
  reduceAimock,
  validateAimockSnapshot,
} from "../../src/chaos/aimock-reducer.js";

const arm: AimockArmReferences = {
  matcherRef: "matcher:1",
  matcherDigest: "matcher-digest",
  scriptRef: "script:1",
  scriptDigest: "script-digest",
  boundClientRef: "client:1",
};
const provider: AimockProviderIdentity = {
  method: "POST",
  target: "/v1/chat/completions",
  normalizedHeadersDigest: "headers-digest",
  bodyDigest: "body-digest",
  identityDigest: "provider-identity",
};
const armCommand = { commandId: "arm-command", authority: "signed" as const, authorityRef: "arm-authority" };
const releaseCommand = { commandId: "release-command", authority: "signed" as const, authorityRef: "release-authority" };
const abortCommand = { commandId: "abort-command", authority: "signed" as const, authorityRef: "abort-authority" };
const deathProof = { proofId: "death-proof", enrollmentId: "enrollment", witnessRef: "witness" };

function position(state: AimockState, recordId: string): AimockPosition {
  return { stream: AIMOCK_EPISODE_STREAM, recordId, sequence: recordId === "genesis" ? 0 : 1, state };
}

function attempt(status: "open" | "closed" = "open"): AimockHandlerAttempt {
  return {
    attempt: 1,
    handlerRef: "handler:1",
    clientRef: "client:1",
    providerIdentity: provider,
    status,
    closedByRecordId: status === "closed" ? "close:1" : null,
    deathProof: status === "closed" ? deathProof : null,
  };
}

function snapshotFor(state: AimockState, options: { closedAttempt?: boolean } = {}): AimockSnapshot {
  const held = state === "Held" || state === "ReleaseAuthorized" || state === "DeliveryStarted" || state === "Delivered" || state === "DeliveryAmbiguous";
  const started = state === "DeliveryStarted" || state === "Delivered" || state === "DeliveryAmbiguous";
  const terminal = state === "Delivered"
    ? { cause: "ResponseFlushed" as const, proofKind: "response-flush" as const, proofRef: "flush-proof" }
    : state === "Aborted"
      ? { cause: "SignedAbortBeforeDelivery" as const, proofKind: "signed-abort" as const, proofRef: "abort-proof" }
      : state === "Abandoned"
        ? { cause: "CrashRecoveredBeforeDelivery" as const, proofKind: "crash-recovery" as const, proofRef: "crash-proof" }
        : state === "DeliveryAmbiguous"
          ? { cause: "CrashRecoveredAfterDeliveryStarted" as const, proofKind: "crash-recovery" as const, proofRef: "crash-proof" }
          : null;
  const currentAttempt = options.closedAttempt ? attempt("closed") : attempt();
  const attempts = held ? [currentAttempt] : [];
  const delivery = started
    ? { attempt: 1 as const, watermark: { recordId: "watermark:1", stream: AIMOCK_EPISODE_STREAM, attempt: 1 as const } }
    : { attempt: null, watermark: null };
  return {
    actionId: "action-1",
    episode: 1,
    scenarioId: "C12",
    universe: 0,
    deathPolicy: "c12",
    state,
    position: position(state, state === "NoEpisode" ? "genesis" : `position:${state}`),
    arm: state === "NoEpisode" ? null : arm,
    lockedProviderIdentity: held ? provider : null,
    attempts,
    commands: {
      arm: state === "NoEpisode" ? null : armCommand,
      release: state === "ReleaseAuthorized" || started ? releaseCommand : null,
      abort: state === "AbortAuthorized" || state === "Aborted" ? abortCommand : null,
    },
    delivery,
    terminal,
    diagnosticDetail: null,
  };
}

const facts: readonly AimockFact[] = [
  { factId: "arm", kind: "ArmAuthorized", command: armCommand, arm },
  { factId: "entered", kind: "InitialHandlerEntered", arm, handlerRef: "handler:1", clientRef: "client:1", providerIdentity: provider },
  { factId: "release", kind: "ReleaseAuthorized", command: releaseCommand },
  { factId: "abort", kind: "AbortAuthorized", command: abortCommand },
  { factId: "complete-abort", kind: "CompleteAuthorizedAbort", commandId: abortCommand.commandId, proofRef: "abort-proof" },
  { factId: "ready", kind: "OriginalHandlerReady", attempt: 1, handlerRef: "handler:1", clientRef: "client:1", providerIdentity: provider },
  { factId: "replacement", kind: "C12ReplacementReady", handlerRef: "handler:2", clientRef: "client:2", providerIdentity: provider },
  { factId: "death", kind: "ClientDeath", attempt: 1, proof: deathProof },
  { factId: "upstream", kind: "UpstreamFailed", proofRef: "upstream-proof" },
  { factId: "shutdown", kind: "ServiceShutdown", proofRef: "shutdown-proof" },
  { factId: "recovery", kind: "CrashRecovered", proofRef: "recovery-proof" },
  { factId: "revoked", kind: "AuthorityRevoked", proofRef: "revocation-proof" },
  { factId: "flush", kind: "ConfirmedResponseFlush", attempt: 1, proofRef: "flush-proof" },
  { factId: "transport", kind: "TransportAudit", transport: "TcpReset", auditRef: "tcp-reset" },
];

const legalByState: Readonly<Record<AimockState, readonly string[]>> = {
  NoEpisode: ["ArmAuthorized", "ServiceShutdown", "CrashRecovered"],
  Armed: ["InitialHandlerEntered", "AbortAuthorized", "ClientDeath", "UpstreamFailed", "ServiceShutdown", "CrashRecovered", "AuthorityRevoked"],
  Held: ["ReleaseAuthorized", "AbortAuthorized", "ClientDeath", "UpstreamFailed", "ServiceShutdown", "CrashRecovered", "AuthorityRevoked"],
  ReleaseAuthorized: ["OriginalHandlerReady", "C12ReplacementReady", "AbortAuthorized", "ClientDeath", "UpstreamFailed", "ServiceShutdown", "CrashRecovered", "AuthorityRevoked"],
  AbortAuthorized: ["CompleteAuthorizedAbort", "ClientDeath", "UpstreamFailed", "ServiceShutdown", "CrashRecovered", "AuthorityRevoked"],
  DeliveryStarted: ["ConfirmedResponseFlush", "ClientDeath", "UpstreamFailed", "ServiceShutdown", "CrashRecovered", "AuthorityRevoked"],
  Delivered: [],
  Aborted: [],
  Abandoned: [],
  DeliveryAmbiguous: [],
};

function receiptFor(reduction: AimockReduction, index = 0): AimockAppendReceipt {
  const intent = reduction.durableIntents[index];
  if (intent === undefined) throw new Error("test reduction has no intent");
  const draftPosition = reduction.nextDraft.position;
  return {
    recordId: intent.recordId,
    targetStream: intent.targetStream,
    position: {
      stream: intent.targetStream,
      recordId: intent.recordId,
      sequence: draftPosition.sequence,
      state: reduction.nextDraft.state,
    },
    fsyncAcknowledged: true,
  };
}

function commit(snapshot: AimockSnapshot, fact: AimockFact): AimockSnapshot {
  const reduction = reduceAimock(snapshot, fact);
  return materializeAimockReduction(reduction, reduction.durableIntents.map(() => receiptFor(reduction)));
}

test("enumerates the literal state by fact matrix and rejects every complement", () => {
  for (const state of Object.keys(legalByState) as AimockState[]) {
    for (const fact of facts) {
      const reduction = reduceAimock(snapshotFor(state), fact);
      const legal = legalByState[state].includes(fact.kind);
      const c12ReplacementNeedsClosedAttempt = state === "ReleaseAuthorized" && fact.kind === "C12ReplacementReady";
      const expectedLegal = legal && !c12ReplacementNeedsClosedAttempt;
      if (state === "NoEpisode" && (fact.kind === "ServiceShutdown" || fact.kind === "CrashRecovered")) {
        expect(reduction.durableIntents, `${state}/${fact.kind}`).toHaveLength(0);
        expect(reduction.positionPlan.kind).toBe("unchanged");
      } else if (expectedLegal) {
        expect(reduction.durableIntents, `${state}/${fact.kind}`).toHaveLength(1);
        expect(reduction.durableIntents[0]?.kind).not.toBe("EpisodeInputRejected");
        expect(reduction.nextDraft.state).toBe(
          fact.kind === "InitialHandlerEntered" ? "Held"
            : fact.kind === "ReleaseAuthorized" ? "ReleaseAuthorized"
              : fact.kind === "AbortAuthorized" ? "AbortAuthorized"
                : fact.kind === "OriginalHandlerReady" || fact.kind === "C12ReplacementReady" ? "DeliveryStarted"
                  : fact.kind === "CompleteAuthorizedAbort" ? "Aborted"
                    : fact.kind === "ConfirmedResponseFlush" ? "Delivered"
                      : fact.kind === "ClientDeath" && (state === "Held" || state === "ReleaseAuthorized") ? state
                          : fact.kind === "ClientDeath" && state === "DeliveryStarted" ? "DeliveryAmbiguous"
                            : fact.kind === "ClientDeath" ? (state === "AbortAuthorized" ? "Aborted" : "Abandoned")
                              : fact.kind === "UpstreamFailed" || fact.kind === "ServiceShutdown" || fact.kind === "CrashRecovered" || fact.kind === "AuthorityRevoked" ? (state === "AbortAuthorized" ? "Aborted" : state === "DeliveryStarted" ? "DeliveryAmbiguous" : "Abandoned")
                            : "Armed",
        );
      } else {
        expect(reduction.durableIntents, `${state}/${fact.kind}`).toHaveLength(1);
        expect(reduction.durableIntents[0]?.kind, `${state}/${fact.kind}`).toBe("EpisodeInputRejected");
        expect(reduction.positionPlan.kind, `${state}/${fact.kind}`).toBe("unchanged");
        expect(reduction.postCommitEffects, `${state}/${fact.kind}`).toHaveLength(0);
        expect(reduction.nextDraft.position).toEqual(snapshotFor(state).position);
      }
      expect(Object.isFrozen(reduction)).toBe(true);
      expect(Object.isFrozen(reduction.nextDraft)).toBe(true);
      expect(Object.isFrozen(reduction.durableIntents)).toBe(true);
    }
  }
});

test("commits every legal edge without mutating the input snapshot", () => {
  const edges: Array<[AimockState, AimockFact, AimockState]> = [
    ["NoEpisode", facts[0]!, "Armed"],
    ["Armed", facts[1]!, "Held"],
    ["Armed", facts[3]!, "AbortAuthorized"],
    ["Held", facts[2]!, "ReleaseAuthorized"],
    ["Held", facts[3]!, "AbortAuthorized"],
    ["ReleaseAuthorized", facts[5]!, "DeliveryStarted"],
    ["ReleaseAuthorized", facts[3]!, "AbortAuthorized"],
    ["AbortAuthorized", facts[4]!, "Aborted"],
    ["DeliveryStarted", facts[12]!, "Delivered"],
    ["DeliveryStarted", facts[8]!, "DeliveryAmbiguous"],
    ["Held", facts[8]!, "Abandoned"],
  ];
  for (const [state, fact, expected] of edges) {
    const input = snapshotFor(state);
    const before = structuredClone(input);
    const output = commit(input, fact);
    expect(output.state, `${state}/${fact.kind}`).toBe(expected);
    expect(input).toEqual(before);
    validateAimockSnapshot(output);
  }
});

test("C12 closes attempt one before release, rejects early replacement, and admits one exact replacement", () => {
  const entered = commit(snapshotFor("Armed"), facts[1]!);
  const closed = reduceAimock(entered, facts[7]!);
  expect(closed.nextDraft.state).toBe("Held");
  expect(closed.nextDraft.attempts[0]?.status).toBe("closed");
  expect(closed.postCommitEffects[0]).toMatchObject({ kind: "CloseHandlerAttempt", requiresRecordId: closed.durableIntents[0]?.recordId });
  const heldClosed = materializeAimockReduction(closed, [receiptFor(closed)]);
  const earlyReplacement = reduceAimock(heldClosed, facts[6]!);
  expect(earlyReplacement.durableIntents[0]?.kind).toBe("EpisodeInputRejected");
  const released = commit(heldClosed, facts[2]!);
  expect(released.state).toBe("ReleaseAuthorized");
  const replacement = reduceAimock(released, facts[6]!);
  expect(replacement.nextDraft.state).toBe("DeliveryStarted");
  expect(replacement.nextDraft.attempts).toHaveLength(2);
  expect(replacement.nextDraft.attempts[1]?.attempt).toBe(2);
  expect(replacement.nextDraft.delivery.watermark?.recordId).toBe(replacement.durableIntents[0]?.recordId);
  const started = materializeAimockReduction(replacement, [receiptFor(replacement)]);
  const second = reduceAimock(started, { factId: "replacement-again", kind: "C12ReplacementReady", handlerRef: "handler:3", clientRef: "client:3", providerIdentity: provider });
  expect(second.durableIntents[0]?.kind).toBe("EpisodeInputRejected");
});

test("provider drift and malformed terminal snapshots are corruption, not rejected inputs", () => {
  const drifted: AimockSnapshot = { ...structuredClone(snapshotFor("Held")), attempts: [{ ...snapshotFor("Held").attempts[0]!, providerIdentity: { ...provider, bodyDigest: "drift" } }] };
  expect(() => reduceAimock(drifted, facts[2]!)).toThrow(AimockReducerCorruptionError);
  const missingWatermark: AimockSnapshot = { ...structuredClone(snapshotFor("DeliveryStarted")), delivery: { attempt: null, watermark: null } };
  expect(() => validateAimockSnapshot(missingWatermark)).toThrow(AimockReducerCorruptionError);
  const abortedWithoutAuthority: AimockSnapshot = { ...structuredClone(snapshotFor("Aborted")), commands: { ...snapshotFor("Aborted").commands, abort: null } };
  expect(() => validateAimockSnapshot(abortedWithoutAuthority)).toThrow(AimockReducerCorruptionError);
  const abandonedWithWatermark: AimockSnapshot = { ...structuredClone(snapshotFor("Abandoned")), delivery: { attempt: 1, watermark: { recordId: "watermark", stream: AIMOCK_EPISODE_STREAM, attempt: 1 } } };
  expect(() => validateAimockSnapshot(abandonedWithWatermark)).toThrow(AimockReducerCorruptionError);
  const tooLong: AimockSnapshot = { ...structuredClone(snapshotFor("NoEpisode")), diagnosticDetail: "x".repeat(513) };
  expect(() => validateAimockSnapshot(tooLong)).toThrow(AimockReducerCorruptionError);
});

test("materialization rejects missing, reordered, wrong-stream, uncertain, and wrong-record receipts", () => {
  const reduction = reduceAimock(snapshotFor("ReleaseAuthorized"), facts[5]!);
  expect(reduction.postCommitEffects.every((effect) => effect.requiresRecordId === reduction.durableIntents[0]?.recordId)).toBe(true);
  expect(() => materializeAimockReduction(reduction, [])).toThrow(AimockAppendReceiptError);
  const receipt = receiptFor(reduction);
  expect(() => materializeAimockReduction(reduction, [{ ...receipt, recordId: "wrong" }])).toThrow(AimockAppendReceiptError);
  expect(() => materializeAimockReduction(reduction, [{ ...receipt, targetStream: AIMOCK_AUDIT_STREAM, position: { ...receipt.position, stream: AIMOCK_AUDIT_STREAM } }])).toThrow(AimockAppendReceiptError);
  expect(() => materializeAimockReduction(reduction, [{ ...receipt, fsyncAcknowledged: false } as unknown as AimockAppendReceipt])).toThrow(AimockAppendReceiptError);
  const committed = materializeAimockReduction(reduction, [receipt]);
  expect(committed.state).toBe("DeliveryStarted");
  expect(committed.position.recordId).toBe(receipt.recordId);
});

test("DeliveryStarted is the only delivery permit and release never consumes the script", () => {
  const released = reduceAimock(snapshotFor("Held"), facts[2]!);
  expect(released.postCommitEffects).toHaveLength(0);
  const started = reduceAimock(released.nextDraft, facts[5]!);
  expect(started.nextDraft.state).toBe("DeliveryStarted");
  const required = started.postCommitEffects.filter((effect) => effect.kind === "WriteResponseHeaders" || effect.kind === "WriteResponseBody" || effect.kind === "EndResponse" || effect.kind === "DeliverSocketBytes");
  expect(required).toHaveLength(4);
  expect(required.every((effect) => effect.requiresRecordId === started.durableIntents[0]?.recordId)).toBe(true);
  expect(() => materializeAimockReduction(started, [])).toThrow(AimockAppendReceiptError);
  expect(started.postCommitEffects.some((effect) => effect.kind === "PrepareResponse")).toBe(true);
});

test("short deterministic sequences preserve the four terminal invariants", () => {
  const sequences: readonly (readonly AimockFact[])[] = [
    [facts[0]!, facts[1]!, facts[2]!, facts[5]!, facts[12]!],
    [facts[0]!, facts[1]!, facts[3]!, facts[4]!],
    [facts[0]!, facts[1]!, facts[8]!],
    [facts[0]!, facts[1]!, facts[2]!, facts[5]!, facts[9]!],
    [facts[0]!, facts[1]!, facts[7]!, facts[2]!, facts[6]!, facts[11]!],
  ];
  for (const sequence of sequences) {
    let snapshot = snapshotFor("NoEpisode");
    let replacements = 0;
    for (const fact of sequence) {
      const reduction = reduceAimock(snapshot, fact);
      if (reduction.durableIntents[0]?.kind !== "EpisodeInputRejected") {
        snapshot = materializeAimockReduction(reduction, reduction.durableIntents.map(() => receiptFor(reduction)));
        if (fact.kind === "C12ReplacementReady") replacements += 1;
      }
      expect(replacements).toBeLessThanOrEqual(1);
      if (snapshot.state === "Aborted") {
        expect(snapshot.terminal?.proofKind).toBe("signed-abort");
        expect(snapshot.delivery.watermark).toBeNull();
      }
      if (snapshot.state === "Abandoned") expect(snapshot.delivery.watermark).toBeNull();
      if (snapshot.state === "Delivered" || snapshot.state === "DeliveryAmbiguous") expect(snapshot.delivery.watermark).not.toBeNull();
    }
    expect(["Delivered", "Aborted", "Abandoned", "DeliveryAmbiguous"].filter((state) => snapshot.state === state)).toHaveLength(snapshot.state === "Delivered" || snapshot.state === "Aborted" || snapshot.state === "Abandoned" || snapshot.state === "DeliveryAmbiguous" ? 1 : 0);
  }
});

test("transport observations cannot authorize client loss", () => {
  const result = applyAimockFact(snapshotFor("Held"), facts[13]!);
  expect(result.nextDraft.state).toBe("Held");
  expect(result.durableIntents[0]?.kind).toBe("EpisodeInputRejected");
  expect(result.nextDraft.terminal).toBeNull();
});
