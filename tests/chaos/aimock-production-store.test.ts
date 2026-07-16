import { afterEach, describe, expect, test } from "bun:test";
import {
  chmodSync,
  closeSync,
  linkSync,
  lstatSync,
  mkdtempSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  CHAOS_AIMOCK_AUDIT_PATH,
  CHAOS_AIMOCK_COMMAND_BUNDLE_ROOT,
  CHAOS_AIMOCK_COMMAND_PATH,
  CHAOS_AIMOCK_EPISODE_PATH,
  CHAOS_AIMOCK_PRODUCTION_ROOT,
  CHAOS_AIMOCK_RECEIVER_LOCK_PATH,
  ProductionAimockStore,
  aimockAuthenticatedRequestSha256,
  inspectOwnedAimockArtifactForEvidence,
  inspectProductionAimockCompactionEligibility,
  inspectProductionAimockPaths,
  isFixedProductionAimockRelativePath,
  lookupProductionAimockDuplicate,
  materializeAimockReductionForInspection,
  planProductionAimockRecovery,
} from "../../src/chaos/aimock-production-store.js";
import { inspectAimockReduction, type AimockFact } from "../../src/chaos/aimock-reducer.js";
import {
  DurableJournal,
  DurableJournalCorruptionError,
  DurableJournalOwnershipError,
  sha256,
} from "../../src/chaos/durable.js";
import {
  canonicalAuthorityJson,
  validateChaosAimockActionForParity,
  validateChaosAimockReceiverAttestationForParity,
} from "../../src/chaos/schema.js";
import {
  AimockProductionStoreHarness,
  appendBoundary,
  authorityFixtureKeyring,
  createArmTransactionFixture,
  type ArmTransactionFixture,
} from "./support/aimock-production-store-harness.js";

const roots: string[] = [];

function root(): string {
  const path = mkdtempSync(join(tmpdir(), "aimock-production-store-"));
  roots.push(path);
  return path;
}

function openHarness(): AimockProductionStoreHarness {
  return new AimockProductionStoreHarness(root());
}

function requestBytes(fixture: ArmTransactionFixture) {
  return {
    nonce: fixture.action.nonce,
    actionEnvelopeBytes: fixture.actionEnvelopeBytes,
    controlRequestBytes: fixture.controlRequestBytes,
    witnessEnvelopeBytes: fixture.witnessEnvelopeBytes,
    freshnessLeaseEnvelopeBytes: fixture.freshnessLeaseEnvelopeBytes,
  };
}

function throughT1(harness: AimockProductionStoreHarness): { fixture: ArmTransactionFixture; snapshot: ReturnType<typeof materializeAimockReductionForInspection> } {
  const fixture = createArmTransactionFixture(harness);
  expect(harness.publishBundle(fixture.bundleBytes)).toBe(fixture.bundleSha256);
  const append = harness.appendCommandApplied(fixture);
  const snapshot = materializeAimockReductionForInspection(fixture.reduction, append);
  return { fixture, snapshot };
}

function throughT3(harness: AimockProductionStoreHarness) {
  const transaction = throughT1(harness);
  const t1Plan = harness.plan();
  const t2 = harness.appendNextCommandRepair(t1Plan);
  const t2Plan = harness.plan();
  const t3 = harness.appendNextAttestationRepair(t2Plan);
  const complete = harness.plan();
  return { ...transaction, t2, ...t3, complete };
}

function finishStateRecovery(harness: AimockProductionStoreHarness): void {
  for (;;) {
    const plan = harness.plan();
    const repair = plan.repairs[0];
    if (repair === undefined) return;
    if (repair.kind !== "AppendRecoveryFact" && repair.kind !== "AppendEpisodeBoundary") throw new Error(`unexpected transaction repair ${repair.kind}`);
    harness.appendNextStateRepair(plan);
  }
}

afterEach(() => {
  for (const path of roots.splice(0)) rmSync(path, { recursive: true, force: true });
});

test("production paths are fixed and construction rejects every caller-selected root", () => {
  expect(inspectProductionAimockPaths()).toEqual({
    root: "/var/lib/cortexkit/chaos-aimock",
    receiverLock: "/var/lib/cortexkit/chaos-aimock/receiver.lock",
    episodeJournal: "/var/lib/cortexkit/chaos-aimock/aimock-episodes.v2.jsonl",
    commandJournal: "/var/lib/cortexkit/chaos-aimock/aimock-commands.v2.jsonl",
    auditJournal: "/var/lib/cortexkit/chaos-aimock/aimock-audit.v2.jsonl",
    commandBundleRoot: "/var/lib/cortexkit/chaos-aimock/command-bundles/sha256",
  });
  expect(CHAOS_AIMOCK_PRODUCTION_ROOT).toBe("/var/lib/cortexkit/chaos-aimock");
  expect(CHAOS_AIMOCK_RECEIVER_LOCK_PATH).toBe(`${CHAOS_AIMOCK_PRODUCTION_ROOT}/receiver.lock`);
  expect(CHAOS_AIMOCK_EPISODE_PATH).toBe(`${CHAOS_AIMOCK_PRODUCTION_ROOT}/aimock-episodes.v2.jsonl`);
  expect(CHAOS_AIMOCK_COMMAND_PATH).toBe(`${CHAOS_AIMOCK_PRODUCTION_ROOT}/aimock-commands.v2.jsonl`);
  expect(CHAOS_AIMOCK_AUDIT_PATH).toBe(`${CHAOS_AIMOCK_PRODUCTION_ROOT}/aimock-audit.v2.jsonl`);
  expect(CHAOS_AIMOCK_COMMAND_BUNDLE_ROOT).toBe(`${CHAOS_AIMOCK_PRODUCTION_ROOT}/command-bundles/sha256`);
  expect(() => Reflect.construct(ProductionAimockStore, [root()])).toThrow("does not accept caller configuration");
  expect(isFixedProductionAimockRelativePath("command-bundles/sha256/aa/file.json")).toBe(true);
  expect(isFixedProductionAimockRelativePath("../aimock-local-episodes.v1.jsonl")).toBe(false);
});

test("the receiver owner is a kernel-released advisory lock", () => {
  const path = root();
  const first = new DurableJournal(join(path, "receiver.lock"), { maxJournalBytes: 4096, maxRecordBytes: 1024 });
  expect(() => new DurableJournal(join(path, "receiver.lock"), { maxJournalBytes: 4096, maxRecordBytes: 1024 })).toThrow(DurableJournalOwnershipError);
  first.close();
  const replacement = new DurableJournal(join(path, "receiver.lock"), { maxJournalBytes: 4096, maxRecordBytes: 1024 });
  replacement.close();
  expect(readFileSync(join(path, "receiver.lock"))).toHaveLength(0);
});

test("T0, T1, T2, and T3 have exact immutable identities and physical positions", () => {
  const harness = openHarness();
  try {
    const { fixture, snapshot, t2, responseBytes, complete } = throughT3(harness);
    expect(complete.repairs.map((repair) => repair.kind)).toEqual(["AppendRecoveryFact"]);
    expect(complete.index.acceptedCommandOrdinal).toBe(1);
    expect(complete.index.nextAcceptedCommandOrdinal).toBe(2);
    const accepted = complete.index.accepted[0]!;
    expect(accepted.commandBundleSha256).toBe(fixture.bundleSha256);
    expect(accepted.snapshot).toEqual(snapshot);
    expect(accepted.commandAppliedPosition.fileIdentity).toEqual(harness.episodes.fileIdentity());
    expect(accepted.commandAppliedPosition.sequence).toBe(1);
    expect(accepted.commandCommittedPosition?.fileIdentity).toEqual(harness.commands.fileIdentity());
    expect(accepted.commandCommittedPosition?.sequence).toBe(t2.position.sequence);
    expect(accepted.attestationStoredPosition?.sequence).toBe(2);
    expect(accepted.responseBytes).toEqual(responseBytes);
    expect(accepted.commandAppliedPosition.frameDigest).not.toBe(accepted.commandCommittedPosition?.frameDigest);

    const actionToken = validateChaosAimockActionForParity(
      fixture.actionEnvelopeBytes,
      fixture.controlRequestBytes,
      fixture.witnessEnvelopeBytes,
      fixture.freshnessLeaseEnvelopeBytes,
      authorityFixtureKeyring,
    );
    expect(() => validateChaosAimockReceiverAttestationForParity(
      actionToken,
      responseBytes,
      fixture.bundleBytes,
      accepted.commandRecordBytes!,
      fixture.persistedResultBytes,
      authorityFixtureKeyring,
    )).not.toThrow();

    const bundlePath = join(harness.bundleRoot, fixture.bundleSha256.slice(0, 2), `${fixture.bundleSha256}.json`);
    const metadata = lstatSync(bundlePath, { bigint: true });
    expect(metadata.isFile()).toBe(true);
    expect(metadata.isSymbolicLink()).toBe(false);
    expect(metadata.nlink).toBe(1n);
    expect(Number(metadata.mode & 0o777n)).toBe(0o600);
    expect(sha256(readFileSync(bundlePath))).toBe(fixture.bundleSha256);
  } finally {
    harness.close();
  }
});

test("every T0-T3 crash prefix has one deterministic idempotent repair plan", () => {
  for (const cut of ["before-t0", "after-t0", "after-t1", "after-t2", "after-t3"] as const) {
    const harness = openHarness();
    try {
      const fixture = createArmTransactionFixture(harness);
      if (cut !== "before-t0") harness.publishBundle(fixture.bundleBytes);
      if (cut === "before-t0" || cut === "after-t0") {
        const first = harness.plan();
        const second = harness.plan();
        expect(first).toEqual(second);
        expect(first.repairs).toEqual([]);
        expect(first.index.acceptedCommandOrdinal).toBe(0);
        continue;
      }
      harness.appendCommandApplied(fixture);
      let plan = harness.plan();
      expect(plan).toEqual(harness.plan());
      if (cut === "after-t1") {
        expect(plan.repairs.map((repair) => repair.kind)).toEqual(["AppendCommandCommitted"]);
        harness.appendNextCommandRepair(plan);
        plan = harness.plan();
        expect(plan.repairs.map((repair) => repair.kind)).toEqual(["SignAndAppendAttestation"]);
        harness.appendNextAttestationRepair(plan);
        finishStateRecovery(harness);
        expect(harness.plan().repairs).toEqual([]);
        expect(harness.plan()).toEqual(harness.plan());
        continue;
      }
      harness.appendNextCommandRepair(plan);
      plan = harness.plan();
      if (cut === "after-t2") {
        expect(plan.repairs.map((repair) => repair.kind)).toEqual(["SignAndAppendAttestation"]);
        harness.appendNextAttestationRepair(plan);
        finishStateRecovery(harness);
        expect(harness.plan().repairs).toEqual([]);
        continue;
      }
      harness.appendNextAttestationRepair(plan);
      finishStateRecovery(harness);
      expect(harness.plan().repairs).toEqual([]);
      expect(harness.plan()).toEqual(harness.plan());
    } finally {
      harness.close();
    }
  }
});

test("an exact duplicate returns original T3 bytes without changing any journal", () => {
  const harness = openHarness();
  try {
    const { fixture, responseBytes, complete } = throughT3(harness);
    const before = {
      episodeEntries: harness.episodes.entries(),
      commandEntries: harness.commands.entries(),
      auditEntries: harness.audit.entries(),
      episodeSize: statSync(join(harness.root, "aimock-episodes.v2.jsonl")).size,
      commandSize: statSync(join(harness.root, "aimock-commands.v2.jsonl")).size,
      auditSize: statSync(join(harness.root, "aimock-audit.v2.jsonl")).size,
    };
    const duplicate = lookupProductionAimockDuplicate(complete.index, requestBytes(fixture));
    expect(duplicate.disposition).toBe("accepted-duplicate");
    if (duplicate.disposition !== "accepted-duplicate") throw new Error("expected exact accepted duplicate");
    expect(duplicate.responseBytes).toEqual(responseBytes);
    expect(harness.episodes.entries()).toEqual(before.episodeEntries);
    expect(harness.commands.entries()).toEqual(before.commandEntries);
    expect(harness.audit.entries()).toEqual(before.auditEntries);
    expect(statSync(join(harness.root, "aimock-episodes.v2.jsonl")).size).toBe(before.episodeSize);
    expect(statSync(join(harness.root, "aimock-commands.v2.jsonl")).size).toBe(before.commandSize);
    expect(statSync(join(harness.root, "aimock-audit.v2.jsonl")).size).toBe(before.auditSize);
  } finally {
    harness.close();
  }
});

test("same nonce with changed bytes conflicts and only the audit stream advances", () => {
  const harness = openHarness();
  try {
    const { fixture, complete } = throughT3(harness);
    const changed = { ...requestBytes(fixture), controlRequestBytes: Buffer.concat([Buffer.from(fixture.controlRequestBytes), Buffer.from("\n")]) };
    const conflict = lookupProductionAimockDuplicate(complete.index, changed);
    expect(conflict.disposition).toBe("conflict");
    if (conflict.disposition !== "conflict") throw new Error("expected conflict");
    const beforeEpisode = harness.episodes.entries();
    const beforeCommand = harness.commands.entries();
    harness.audit.append("CommandConflict", {
      schemaVersion: "chaos.aimock-command-conflict/v2",
      nonce: fixture.action.nonce,
      reservedRequestSha256: conflict.reservedRequestSha256,
      presentedRequestSha256: aimockAuthenticatedRequestSha256(changed),
      reasonCode: "same-nonce-different-authenticated-bytes",
    });
    expect(harness.plan().index.acceptedCommandOrdinal).toBe(1);
    expect(harness.episodes.entries()).toEqual(beforeEpisode);
    expect(harness.commands.entries()).toEqual(beforeCommand);
    expect(harness.audit.entries()).toHaveLength(1);
  } finally {
    harness.close();
  }
});

test("authenticated rejected nonces burn without episode or ordinal advance", () => {
  const harness = openHarness();
  try {
    const fixture = createArmTransactionFixture(harness);
    const request = requestBytes(fixture);
    const response = Buffer.from(canonicalAuthorityJson({ disposition: "Rejected", reason: "stale-prior" }));
    harness.audit.append("CommandRejected", {
      schemaVersion: "chaos.aimock-command-rejected/v2",
      nonce: fixture.action.nonce,
      authenticatedRequestSha256: aimockAuthenticatedRequestSha256(request),
      responseBytesBase64: response.toString("base64"),
      responseSha256: sha256(response),
      reasonCode: "stale-prior",
    });
    const plan = harness.plan();
    expect(plan.index.acceptedCommandOrdinal).toBe(0);
    expect(plan.index.nextAcceptedCommandOrdinal).toBe(1);
    expect(plan.index.currentEpisodePosition.sequence).toBe(0);
    expect(plan.index.rejected).toHaveLength(1);
    const duplicate = lookupProductionAimockDuplicate(plan.index, request);
    expect(duplicate.disposition).toBe("rejected-duplicate");
    if (duplicate.disposition === "rejected-duplicate") expect(duplicate.responseBytes).toEqual(response);
  } finally {
    harness.close();
  }
});

test("receiver-wide accepted ordinal gaps, replays, and nonce forks fail closed", () => {
  for (const mutation of ["gap", "nonce", "prior"] as const) {
    const harness = openHarness();
    try {
      const fixture = createArmTransactionFixture(harness);
      harness.publishBundle(fixture.bundleBytes);
      const fields: Record<string, unknown> = structuredClone(fixture.frameFields);
      if (mutation === "gap") fields.commandOrdinal = 2;
      if (mutation === "nonce") fields.nonce = "f".repeat(64);
      if (mutation === "prior") {
        const prior = structuredClone(fields.priorJournal) as Record<string, unknown>;
        prior.headDigest = "f".repeat(64);
        fields.priorJournal = prior;
      }
      harness.episodes.append("CommandApplied", fields);
      expect(() => harness.plan(), mutation).toThrow();
    } finally {
      harness.close();
    }
  }
});

describe("hostile storage and artifact substitutions", () => {
  test("journal symlinks, hardlinks, and live substitution are rejected", () => {
    const path = root();
    const real = join(path, "real.jsonl");
    writeFileSync(real, "", { mode: 0o600 });
    symlinkSync(real, join(path, "symlink.jsonl"));
    expect(() => new DurableJournal(join(path, "symlink.jsonl"))).toThrow();
    linkSync(real, join(path, "hardlink.jsonl"));
    expect(() => new DurableJournal(real)).toThrow(DurableJournalCorruptionError);
    rmSync(join(path, "hardlink.jsonl"));
    const journal = new DurableJournal(real);
    const replacement = join(path, "replacement.jsonl");
    writeFileSync(replacement, "", { mode: 0o600 });
    renameSync(replacement, real);
    expect(() => journal.entries()).toThrow(DurableJournalCorruptionError);
    expect(() => journal.close()).not.toThrow();
  });

  test("bundle symlinks, hardlinks, substitutions, and wrong modes are rejected", () => {
    const path = mkdtempSync(join(process.cwd(), ".aimock-artifact-safety-"));
    roots.push(path);
    const bytes = Buffer.from(canonicalAuthorityJson({ schemaVersion: "fixture/v1", value: "immutable" }));
    const digest = sha256(bytes);
    const regular = join(path, "regular.json");
    writeFileSync(regular, bytes, { mode: 0o600 });
    expect(inspectOwnedAimockArtifactForEvidence(regular, digest)).toEqual(bytes);

    const linked = join(path, "linked.json");
    linkSync(regular, linked);
    expect(() => inspectOwnedAimockArtifactForEvidence(regular, digest)).toThrow("single-link regular file");
    rmSync(linked);

    const symbolic = join(path, "symbolic.json");
    symlinkSync(regular, symbolic);
    expect(() => inspectOwnedAimockArtifactForEvidence(symbolic, digest)).toThrow("symlink component");

    const targetDirectory = join(path, "target");
    mkdirSync(targetDirectory, { mode: 0o700 });
    const targetFile = join(targetDirectory, "artifact.json");
    writeFileSync(targetFile, bytes, { mode: 0o600 });
    const linkedDirectory = join(path, "linked-directory");
    symlinkSync(targetDirectory, linkedDirectory);
    expect(() => inspectOwnedAimockArtifactForEvidence(join(linkedDirectory, "artifact.json"), digest)).toThrow("symlink component");

    writeFileSync(regular, Buffer.from("substituted"), { mode: 0o600 });
    expect(() => inspectOwnedAimockArtifactForEvidence(regular, digest)).toThrow("digest mismatch");
    writeFileSync(regular, bytes, { mode: 0o600 });
    chmodSync(regular, 0o644);
    expect(() => inspectOwnedAimockArtifactForEvidence(regular, digest)).toThrow("mode-0600");
  });

  test("oversize and digest-mismatched immutable bundles are rejected", () => {
    const harness = openHarness();
    try {
      const { fixture } = throughT1(harness);
      expect(() => planProductionAimockRecovery(harness.input({ commandBundles: { [fixture.bundleSha256]: Buffer.alloc(10 * 1024 * 1024 + 1) } }))).toThrow("10 MiB");
      expect(() => planProductionAimockRecovery(harness.input({ commandBundles: { [fixture.bundleSha256]: Buffer.from("{}") } }))).toThrow("digest mismatch");
    } finally {
      harness.close();
    }
  });
});

test("T1, T2, and T3 cross-join mismatches refuse ambiguous prefixes", () => {
  for (const artifact of ["t2-bundle", "t2-position", "t3-record"] as const) {
    const harness = openHarness();
    try {
      throughT1(harness);
      const t1Plan = harness.plan();
      const t2Repair = t1Plan.repairs[0];
      if (t2Repair?.kind !== "AppendCommandCommitted") throw new Error("missing T2 repair");
      const t2Fields: Record<string, unknown> = structuredClone(t2Repair.fields);
      if (artifact === "t2-bundle") t2Fields.commandBundleSha256 = "f".repeat(64);
      if (artifact === "t2-position") {
        const position = structuredClone(t2Fields.commandAppliedPosition) as Record<string, unknown>;
        position.frameDigest = "f".repeat(64);
        t2Fields.commandAppliedPosition = position;
      }
      harness.commands.append("CommandCommitted", t2Fields);
      if (artifact !== "t3-record") {
        expect(() => harness.plan(), artifact).toThrow();
        continue;
      }
      const t2Plan = harness.plan();
      const t3Repair = t2Plan.repairs[0];
      if (t3Repair?.kind !== "SignAndAppendAttestation") throw new Error("missing T3 repair");
      const response = Buffer.from(canonicalAuthorityJson({ fake: true }));
      harness.commands.append("AttestationStored", {
        schemaVersion: "chaos.aimock-attestation-stored/v2",
        commandBundleSha256: t3Repair.commandBundleSha256,
        commandAppliedPosition: t3Repair.commandAppliedPosition,
        commandCommittedPosition: t3Repair.commandCommittedPosition,
        commandRecordSha256: "f".repeat(64),
        responseBytesBase64: response.toString("base64"),
        responseSha256: sha256(response),
      });
      expect(() => harness.plan()).toThrow();
    } finally {
      harness.close();
    }
  }
});

test("pending reducer markers materialize only from the exact real fsync receipt", () => {
  const harness = openHarness();
  try {
    const fixture = createArmTransactionFixture(harness);
    harness.publishBundle(fixture.bundleBytes);
    const view = inspectAimockReduction(fixture.reduction);
    expect(view.nextDraft.position).toMatchObject({ kind: "pending-position", expectedSequence: 1 });
    const forged = {
      record: { seq: 1, at: new Date().toISOString(), kind: "CommandApplied" },
      position: { fileIdentity: harness.episodes.fileIdentity(), sequence: 1, startOffset: 0, endOffset: 1, framedLength: 1, frameDigest: "a".repeat(64), headDigest: "b".repeat(64) },
    };
    expect(() => materializeAimockReductionForInspection(fixture.reduction, forged)).toThrow("not an issued fsync-confirmed result");
    const append = harness.appendCommandApplied(fixture);
    const snapshot = materializeAimockReductionForInspection(fixture.reduction, append);
    expect(snapshot.position.sequence).toBe(append.position.sequence);
    expect(snapshot.position.startOffset).toBe(String(append.position.startOffset));
    expect(snapshot.position.endOffset).toBe(String(append.position.endOffset));
    expect(snapshot.position.frameDigest).toBe(append.position.frameDigest);
    expect(snapshot.position.headDigest).toBe(append.position.headDigest);
    if (view.recordIntent === null) throw new Error("arm reduction lost its record intent");
    expect(snapshot.position.recordId).toBe(view.recordIntent.recordId);
    expect(snapshot).not.toHaveProperty("effectPermit");
  } finally {
    harness.close();
  }
});

test("unknown schema, legacy framing, torn journals, and illegal transitions refuse recovery", () => {
  const legacyRoot = root();
  const legacyEpisodePath = join(legacyRoot, "aimock-episodes.v2.jsonl");
  writeFileSync(legacyEpisodePath, `${JSON.stringify({ seq: 1, at: "2026-01-01T00:00:00.000Z", kind: "EpisodeBoundary" })}\n`, { mode: 0o600 });
  const legacyEpisodes = new DurableJournal(legacyEpisodePath);
  const legacyCommands = new DurableJournal(join(legacyRoot, "aimock-commands.v2.jsonl"));
  const legacyAudit = new DurableJournal(join(legacyRoot, "aimock-audit.v2.jsonl"));
  try {
    expect(legacyEpisodes.entries()[0]?.integrityFramed).toBe(false);
    expect(() => planProductionAimockRecovery({
      episodeJournal: { journalId: "aimock-episodes.v2.jsonl", fileIdentity: legacyEpisodes.fileIdentity(), entries: legacyEpisodes.entries() },
      commandJournal: { journalId: "aimock-commands.v2.jsonl", fileIdentity: legacyCommands.fileIdentity(), entries: legacyCommands.entries() },
      auditJournal: { journalId: "aimock-audit.v2.jsonl", fileIdentity: legacyAudit.fileIdentity(), entries: legacyAudit.entries() },
      commandBundles: {},
    })).toThrow("legacy unframed record");
  } finally {
    legacyAudit.close();
    legacyCommands.close();
    legacyEpisodes.close();
  }

  const unknown = openHarness();
  try {
    unknown.episodes.append("UnknownStateFrame", { schemaVersion: "chaos.unknown/v1" });
    expect(() => unknown.plan()).toThrow("unknown episode record kind");
  } finally {
    unknown.close();
  }

  const illegal = openHarness();
  try {
    const fixture = createArmTransactionFixture(illegal);
    illegal.publishBundle(fixture.bundleBytes);
    const fields: Record<string, unknown> = structuredClone(fixture.frameFields);
    const fact = structuredClone(fields.fact) as Record<string, unknown>;
    fact.kind = "ConfirmedResponseFlush";
    fact.attempt = 1;
    fact.proofRef = "flush";
    delete fact.command;
    delete fact.arm;
    fields.fact = fact;
    illegal.episodes.append("CommandApplied", fields);
    expect(() => illegal.plan()).toThrow("not accepted state");
  } finally {
    illegal.close();
  }

  const path = root();
  const journalPath = join(path, "torn.jsonl");
  const journal = new DurableJournal(journalPath);
  journal.append("Fact", { value: 1 });
  journal.close();
  const fd = openSync(journalPath, "a");
  try { writeFileSync(fd, "{\"torn\":true}"); } finally { closeSync(fd); }
  expect(() => DurableJournal.read(journalPath)).toThrow("torn or truncated final record");
});

test("EpisodeBoundary requires terminal state and complete handler closure and alone enables compaction", () => {
  const harness = openHarness();
  try {
    const { snapshot } = throughT3(harness);
    expect(inspectProductionAimockCompactionEligibility(harness.input()).eligible).toBe(false);
    const fact: AimockFact = { factId: "recovery-terminal", kind: "CrashRecovered", proofRef: "receiver-restart" };
    const terminal = harness.appendFact(snapshot, fact).snapshot;
    expect(terminal.state).toBe("Abandoned");
    const proof = sha256("all-handler-attempts-closed");
    appendBoundary(harness, terminal, proof);
    const plan = harness.plan();
    expect(plan.index.currentSnapshot).toBeNull();
    expect(plan.index.currentEpisodePosition.episodeState).toBe("NoEpisode");
    expect(plan.index.boundaryPositions).toHaveLength(1);
    const eligibility = inspectProductionAimockCompactionEligibility(harness.input());
    expect(eligibility.eligible).toBe(true);
    expect(eligibility.retainedSummarySha256).toMatch(/^[a-f0-9]{64}$/);
  } finally {
    harness.close();
  }

  const premature = openHarness();
  try {
    const { snapshot } = throughT3(premature);
    const prior = {
      journalId: "aimock-episodes.v2.jsonl",
      fileIdentity: snapshot.position.fileIdentity,
      sequence: snapshot.position.sequence,
      startOffset: snapshot.position.startOffset,
      endOffset: snapshot.position.endOffset,
      framedLength: snapshot.position.framedLength,
      frameDigest: snapshot.position.frameDigest,
      headDigest: snapshot.position.headDigest,
      episodeState: snapshot.position.episodeState,
    };
    const closure = sha256("closure");
    const summary = {
      schemaVersion: "chaos.aimock-episode-boundary-summary/v1",
      actionId: snapshot.actionId,
      episode: snapshot.episode,
      terminalState: "Abandoned",
      terminalCause: "CrashRecoveredBeforeDelivery",
      priorJournal: prior,
      closedHandlerAttempts: [],
      handlerClosureProofSha256: closure,
    };
    premature.episodes.append("EpisodeBoundary", {
      schemaVersion: "chaos.aimock-episode-boundary/v2",
      actionId: snapshot.actionId,
      episode: snapshot.episode,
      terminalState: "Abandoned",
      terminalCause: "CrashRecoveredBeforeDelivery",
      priorJournal: prior,
      closedHandlerAttempts: [],
      handlerClosureProofSha256: closure,
      retainedSummarySha256: sha256(canonicalAuthorityJson(summary)),
    });
    expect(() => premature.plan()).toThrow("not after terminal state");
  } finally {
    premature.close();
  }
});

test("production Store has no local, parity, path, signer, or authority injection surface", () => {
  const source = readFileSync("src/chaos/aimock-production-store.ts", "utf8");
  expect(source).not.toContain('from "./aimock.js"');
  expect(source).not.toContain("AimockLocal");
  expect(source).not.toContain("TrustedEd25519Keyring");
  expect(source).not.toContain("validateChaosAimockActionForParity");
  expect(source).not.toContain("allowUnsigned");
  expect(source).not.toContain("localMode");
  expect(source).not.toContain("process.env");
  expect(source).not.toContain(" as any");
  expect(source).not.toContain("@ts-ignore");
  expect(source).not.toContain("@ts-expect-error");
  expect(ProductionAimockStore.length).toBe(0);
  expect(() => Reflect.construct(ProductionAimockStore, [{ root: root() }])).toThrow("does not accept caller configuration");
  expect(source).toContain("VerifiedChaosAimockActionAuthority");
  expect(source).toContain("unavailable opaque native authority and receiver signing bridges");
});
