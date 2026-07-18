import { afterEach, describe, expect, test } from "bun:test";
import {
  closeSync,
  existsSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";

import {
  CHAOS_AIMOCK_AUDIT_PATH,
  CHAOS_AIMOCK_COMMAND_BUNDLE_ROOT,
  CHAOS_AIMOCK_COMMAND_PATH,
  CHAOS_AIMOCK_EPISODE_PATH,
  CHAOS_AIMOCK_PRODUCTION_ROOT,
  CHAOS_AIMOCK_RECEIVER_LOCK_PATH,
  ProductionAimockCorruptionError,
  ProductionAimockStore,
  aimockAuthenticatedRequestSha256,
  inspectProductionAimockCommandBundleForEvidence,
  inspectProductionAimockCompactionEligibilityForInspection,
  inspectProductionAimockPaths,
  lookupProductionAimockDuplicateForInspection,
  materializeAimockReductionForInspection,
  planProductionAimockRecoveryForInspection,
} from "../../src/chaos/aimock-production-store.js";
import { inspectAimockReduction, type AimockDeathProof, type AimockFact, type AimockSnapshot } from "../../src/chaos/aimock-reducer.js";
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

function storeBackedByHarness(harness: AimockProductionStoreHarness): ProductionAimockStore {
  const store = Object.create(ProductionAimockStore.prototype) as ProductionAimockStore;
  Object.assign(store, {
    closed: false,
    quarantineReason: undefined,
    receiverOwner: harness.receiverOwner,
    episodes: harness.episodes,
    commands: harness.commands,
    audit: harness.audit,
    recoveryInput: () => harness.input(),
  });
  return store;
}

function invokeConstructorReplay(store: ProductionAimockStore): void {
  const initialize = Reflect.get(store, "initializeReplay") as (() => void) | undefined;
  if (initialize === undefined) throw new Error("ProductionAimockStore constructor replay method is missing");
  initialize.call(store);
}

function durableStoreSnapshot(harness: AimockProductionStoreHarness) {
  const bundleDirectories = [harness.bundleRoot, ...readdirSync(harness.bundleRoot).sort().map((name) => join(harness.bundleRoot, name))];
  const directoryState = [harness.root, ...bundleDirectories].map((path) => {
    const metadata = lstatSync(path, { bigint: true });
    return {
      path: relative(harness.root, path) || ".",
      entries: readdirSync(path).sort(),
      device: metadata.dev,
      inode: metadata.ino,
      mode: metadata.mode,
      links: metadata.nlink,
      size: metadata.size,
      modified: metadata.mtimeNs,
      changed: metadata.ctimeNs,
    };
  });
  const bundleFiles = bundleDirectories.slice(1).flatMap((directory) => readdirSync(directory).sort().map((name) => join(directory, name))).map((path) => {
    const metadata = lstatSync(path, { bigint: true });
    return {
      path: relative(harness.root, path),
      device: metadata.dev,
      inode: metadata.ino,
      mode: metadata.mode,
      links: metadata.nlink,
      size: metadata.size,
      modified: metadata.mtimeNs,
      changed: metadata.ctimeNs,
      bytes: metadata.isFile() ? readFileSync(path).toString("base64") : null,
    };
  });
  return {
    directories: directoryState,
    bundleFiles,
    journals: ["receiver.lock", "aimock-episodes.v2.jsonl", "aimock-commands.v2.jsonl", "aimock-audit.v2.jsonl"].map((name) => ({ name, bytes: readFileSync(join(harness.root, name)).toString("base64") })),
  };
}

function expectStructuralCorruptionIsReadOnly(harness: AimockProductionStoreHarness, request: ReturnType<typeof requestBytes>): void {
  const before = durableStoreSnapshot(harness);
  const store = storeBackedByHarness(harness);
  invokeConstructorReplay(store);
  expect(store.inspect()).toMatchObject({ health: "quarantined", plan: null });
  expect(() => store.lookupDuplicate(request)).toThrow(ProductionAimockCorruptionError);
  expect(() => store.inspectCompactionEligibility()).toThrow(ProductionAimockCorruptionError);
  expect(harness.audit.entries()).toHaveLength(0);
  expect(durableStoreSnapshot(harness)).toEqual(before);
}

function seedPublisherCrashRemnant(
  harness: AimockProductionStoreHarness,
  bytes: Uint8Array,
  phase: "before-link" | "after-link",
  marker = "a".repeat(32),
  shardOverride?: string,
): { temporary: string; target: string; digest: string } {
  const digest = sha256(bytes);
  const shard = shardOverride ?? digest.slice(0, 2);
  const shardPath = join(harness.bundleRoot, shard);
  mkdirSync(shardPath, { recursive: true, mode: 0o700 });
  const temporary = join(shardPath, `.4242-${marker}.tmp`);
  const target = join(shardPath, `${digest}.json`);
  const fd = openSync(temporary, "wx", 0o600);
  try {
    writeFileSync(fd, bytes);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  if (phase === "after-link") linkSync(temporary, target);
  return { temporary, target, digest };
}

function requestBytes(fixture: ArmTransactionFixture) {
  return {
    actionEnvelopeBytes: Uint8Array.from(fixture.actionEnvelopeBytes),
    controlRequestBytes: Uint8Array.from(fixture.controlRequestBytes),
    witnessEnvelopeBytes: Uint8Array.from(fixture.witnessEnvelopeBytes),
    freshnessLeaseEnvelopeBytes: Uint8Array.from(fixture.freshnessLeaseEnvelopeBytes),
  };
}

function envelopeWithDifferentSignature(bytes: Uint8Array): Uint8Array {
  const envelope = JSON.parse(Buffer.from(bytes).toString("utf8")) as Record<string, unknown>;
  envelope.signatureBase64 = Buffer.alloc(64, 0x5a).toString("base64");
  return Buffer.from(canonicalAuthorityJson(envelope));
}

function structurallyDifferentRequest(fixture: ArmTransactionFixture) {
  return { ...requestBytes(fixture), actionEnvelopeBytes: envelopeWithDifferentSignature(fixture.actionEnvelopeBytes) };
}

function openHandlerAttempt(harness: AimockProductionStoreHarness, snapshot: AimockSnapshot): AimockSnapshot {
  if (snapshot.arm === null) throw new Error("arm snapshot has no handler bindings");
  const identity = {
    method: "POST",
    target: "/v1/chat/completions",
    normalizedHeadersDigest: sha256("headers"),
    bodyDigest: sha256("body"),
    identityDigest: sha256("provider-identity"),
  };
  const fact: AimockFact = {
    factId: "handler-entered:1",
    kind: "InitialHandlerEntered",
    arm: snapshot.arm,
    handlerRef: "handler:1",
    handlerIncarnationRef: "handler-incarnation:1",
    clientRef: snapshot.arm.boundClientRef,
    processRef: "process:1",
    clientIncarnationRef: "client-incarnation:1",
    clientBindingId: snapshot.arm.clientBindingId,
    providerIdentity: identity,
  };
  return harness.appendFact(snapshot, fact).snapshot;
}

function terminalAfterCrash(harness: AimockProductionStoreHarness, snapshot: AimockSnapshot): AimockSnapshot {
  return harness.appendFact(snapshot, { factId: "crash-terminal", kind: "CrashRecovered", proofRef: "receiver-restart" }).snapshot;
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

test("public recover performs byte-for-byte zero mutation for every durable recovery prefix", () => {
  const cuts = ["before-t0", "after-t0", "after-t1", "after-t2", "after-t3", "after-recovery-fact", "after-boundary"] as const;
  for (const [ordinal, cut] of cuts.entries()) {
    const harness = openHarness();
    try {
      const fixture = createArmTransactionFixture(harness);
      if (ordinal >= 1) harness.publishBundle(fixture.bundleBytes);
      if (ordinal >= 2) harness.appendCommandApplied(fixture);
      if (ordinal >= 3) harness.appendNextCommandRepair(harness.plan());
      if (ordinal >= 4) harness.appendNextAttestationRepair(harness.plan());
      if (ordinal >= 5) harness.appendNextStateRepair(harness.plan());
      if (ordinal >= 6) harness.appendNextStateRepair(harness.plan());
      const paths = [
        join(harness.root, "receiver.lock"),
        join(harness.root, "aimock-episodes.v2.jsonl"),
        join(harness.root, "aimock-commands.v2.jsonl"),
        join(harness.root, "aimock-audit.v2.jsonl"),
      ];
      if (cut !== "before-t0") paths.push(join(harness.bundleRoot, fixture.bundleSha256.slice(0, 2), `${fixture.bundleSha256}.json`));
      const before = paths.map((path) => readFileSync(path));
      const store = Object.create(ProductionAimockStore.prototype) as ProductionAimockStore;
      Object.assign(store, {
        closed: false,
        quarantineReason: undefined,
        receiverOwner: harness.receiverOwner,
        episodes: harness.episodes,
        commands: harness.commands,
        audit: harness.audit,
      });
      expect(() => store.recover(), cut).toThrow("unavailable opaque native replay verification");
      expect(paths.map((path) => readFileSync(path)), cut).toEqual(before);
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
    const requestWithForgedLabel = { ...requestBytes(fixture), nonce: "f".repeat(64) };
    const duplicate = lookupProductionAimockDuplicateForInspection(complete.index, requestWithForgedLabel);
    expect(duplicate.disposition).toBe("accepted-duplicate");
    if (duplicate.disposition !== "accepted-duplicate") throw new Error("expected exact accepted duplicate");
    expect(duplicate.responseBytes).toEqual(responseBytes);
    duplicate.responseBytes[0] = (duplicate.responseBytes[0] ?? 0) ^ 0xff;
    const exposedResponse = complete.index.accepted[0]?.responseBytes;
    if (exposedResponse === null || exposedResponse === undefined) throw new Error("inspection index lost T3 bytes");
    exposedResponse[0] = (exposedResponse[0] ?? 0) ^ 0xff;
    const fresh = lookupProductionAimockDuplicateForInspection(harness.plan().index, requestBytes(fixture));
    expect(fresh.disposition).toBe("accepted-duplicate");
    if (fresh.disposition === "accepted-duplicate") expect(fresh.responseBytes).toEqual(responseBytes);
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

test("caller-owned typed arrays cannot mutate later replay or duplicate output", () => {
  const harness = openHarness();
  try {
    const { fixture, responseBytes } = throughT3(harness);
    const input = harness.input();
    const suppliedBundle = input.commandBundles[fixture.bundleSha256];
    if (suppliedBundle === undefined) throw new Error("inspection input lost its bundle bytes");
    suppliedBundle[0] = (suppliedBundle[0] ?? 0) ^ 0xff;
    const first = harness.plan();
    const commandRecord = first.index.accepted[0]?.commandRecordBytes;
    if (commandRecord === null || commandRecord === undefined) throw new Error("inspection replay lost T2 bytes");
    commandRecord[0] = (commandRecord[0] ?? 0) ^ 0xff;
    const second = harness.plan();
    expect(second.index.accepted[0]?.commandRecordBytes).not.toEqual(commandRecord);
    const duplicate = lookupProductionAimockDuplicateForInspection(second.index, requestBytes(fixture));
    expect(duplicate.disposition).toBe("accepted-duplicate");
    if (duplicate.disposition === "accepted-duplicate") expect(duplicate.responseBytes).toEqual(responseBytes);
  } finally {
    harness.close();
  }
});

test("same derived nonce with changed authenticated bytes conflicts and only the audit stream advances", () => {
  const harness = openHarness();
  try {
    const { fixture, complete } = throughT3(harness);
    const changed = structurallyDifferentRequest(fixture);
    const conflict = lookupProductionAimockDuplicateForInspection(complete.index, changed);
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

test("nonce identity rejects disagreement among action, control, witness, and freshness bytes", () => {
  const harness = openHarness();
  try {
    const { fixture, complete } = throughT3(harness);
    const control = JSON.parse(Buffer.from(fixture.controlRequestBytes).toString("utf8")) as Record<string, unknown>;
    control.nonce = "f".repeat(64);
    const disagreements = [
      { ...requestBytes(fixture), controlRequestBytes: Buffer.from(canonicalAuthorityJson(control)) },
      { ...requestBytes(fixture), witnessEnvelopeBytes: envelopeWithDifferentSignature(fixture.witnessEnvelopeBytes) },
      { ...requestBytes(fixture), freshnessLeaseEnvelopeBytes: envelopeWithDifferentSignature(fixture.freshnessLeaseEnvelopeBytes) },
    ];
    for (const request of disagreements) expect(() => lookupProductionAimockDuplicateForInspection(complete.index, request)).toThrow("does not bind exact");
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
    const duplicate = lookupProductionAimockDuplicateForInspection(plan.index, request);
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

test("immutable command bundle publication is idempotent and rejects a raced different target", () => {
  const idempotent = openHarness();
  try {
    const fixture = createArmTransactionFixture(idempotent);
    expect(idempotent.publishBundle(fixture.bundleBytes)).toBe(fixture.bundleSha256);
    const target = join(idempotent.bundleRoot, fixture.bundleSha256.slice(0, 2), `${fixture.bundleSha256}.json`);
    const first = readFileSync(target);
    expect(idempotent.publishBundle(fixture.bundleBytes)).toBe(fixture.bundleSha256);
    expect(readFileSync(target)).toEqual(first);
    expect(lstatSync(target, { bigint: true }).nlink).toBe(1n);
  } finally {
    idempotent.close();
  }

  const raced = openHarness();
  try {
    const fixture = createArmTransactionFixture(raced);
    raced.seedRacedBundleTarget(fixture.bundleSha256, Buffer.from("raced-different-target"));
    const target = join(raced.bundleRoot, fixture.bundleSha256.slice(0, 2), `${fixture.bundleSha256}.json`);
    const before = readFileSync(target);
    expect(() => raced.publishBundle(fixture.bundleBytes)).toThrow("contains different bytes");
    expect(readFileSync(target)).toEqual(before);
  } finally {
    raced.close();
  }
});

test("constructor and public inspection paths leave valid T0 crash remnants byte-for-byte unchanged", () => {
  for (const phase of ["before-link", "after-link"] as const) {
    const harness = openHarness();
    try {
      const fixture = createArmTransactionFixture(harness);
      const remnant = seedPublisherCrashRemnant(harness, fixture.bundleBytes, phase);
      const expectedKind = phase === "before-link" ? "DiscardUncommittedCommandBundleTemp" : "UnlinkLinkedCommandBundleTemp";
      const tempMetadata = lstatSync(remnant.temporary, { bigint: true });
      const targetMetadata = phase === "after-link" ? lstatSync(remnant.target, { bigint: true }) : null;
      const before = durableStoreSnapshot(harness);
      const store = storeBackedByHarness(harness);

      invokeConstructorReplay(store);
      const inspection = store.inspect();
      expect(inspection.health).toBe("healthy");
      expect(inspection.plan?.repairs).toEqual([expect.objectContaining({
        kind: expectedKind,
        digest: fixture.bundleSha256,
        temporaryRelativePath: `command-bundles/sha256/${fixture.bundleSha256.slice(0, 2)}/${remnant.temporary.split("/").at(-1)}`,
        targetRelativePath: `command-bundles/sha256/${fixture.bundleSha256.slice(0, 2)}/${fixture.bundleSha256}.json`,
        temporaryFileIdentity: { device: tempMetadata.dev.toString(), inode: tempMetadata.ino.toString() },
        targetFileIdentity: targetMetadata === null ? null : { device: targetMetadata.dev.toString(), inode: targetMetadata.ino.toString() },
      })]);
      expect(store.inspect()).toEqual(inspection);
      expect(store.lookupDuplicate(requestBytes(fixture))).toEqual({ disposition: "new" });
      expect(store.inspectCompactionEligibility().eligible).toBe(false);
      expect(() => store.recover()).toThrow("no durable repair was attempted");
      expect(harness.audit.entries()).toHaveLength(0);
      expect(durableStoreSnapshot(harness)).toEqual(before);
      expect(existsSync(remnant.temporary)).toBe(true);
      expect(lstatSync(remnant.temporary, { bigint: true }).nlink).toBe(phase === "before-link" ? 1n : 2n);
      if (phase === "before-link") expect(existsSync(remnant.target)).toBe(false);
      else expect(lstatSync(remnant.target, { bigint: true }).nlink).toBe(2n);
      expect(harness.plan().repairs.map((repair) => repair.kind)).toEqual([expectedKind]);
    } finally {
      harness.close();
    }
  }
});

test("planner reports a stale exact temp on a different inode without deleting it", () => {
  const harness = openHarness();
  try {
    const fixture = createArmTransactionFixture(harness);
    harness.publishBundle(fixture.bundleBytes);
    const remnant = seedPublisherCrashRemnant(harness, fixture.bundleBytes, "before-link", "b".repeat(32));
    const targetBefore = lstatSync(remnant.target, { bigint: true });
    const tempBefore = lstatSync(remnant.temporary, { bigint: true });
    expect([targetBefore.dev, targetBefore.ino]).not.toEqual([tempBefore.dev, tempBefore.ino]);
    const before = durableStoreSnapshot(harness);
    const first = harness.plan();
    const second = harness.plan();
    expect(first).toEqual(second);
    expect(first.repairs).toEqual([expect.objectContaining({
      kind: "DiscardStaleCommandBundleTemp",
      digest: fixture.bundleSha256,
      temporaryFileIdentity: { device: tempBefore.dev.toString(), inode: tempBefore.ino.toString() },
      targetFileIdentity: { device: targetBefore.dev.toString(), inode: targetBefore.ino.toString() },
    })]);
    expect(durableStoreSnapshot(harness)).toEqual(before);
    expect(existsSync(remnant.temporary)).toBe(true);
    expect(lstatSync(remnant.target, { bigint: true }).ino).toBe(targetBefore.ino);
  } finally {
    harness.close();
  }
});

test("read-only orphan inspection reports hostile temp and hardlink substitutions", () => {
  const symlinked = openHarness();
  try {
    const fixture = createArmTransactionFixture(symlinked);
    symlinked.publishBundle(fixture.bundleBytes);
    const shard = join(symlinked.bundleRoot, fixture.bundleSha256.slice(0, 2));
    symlinkSync(join(shard, `${fixture.bundleSha256}.json`), join(shard, `.4242-${"c".repeat(32)}.tmp`));
    expect(() => symlinked.inspectBundleOrphans()).toThrow();
    expectStructuralCorruptionIsReadOnly(symlinked, requestBytes(fixture));
  } finally {
    symlinked.close();
  }

  const overlinked = openHarness();
  try {
    const fixture = createArmTransactionFixture(overlinked);
    const remnant = seedPublisherCrashRemnant(overlinked, fixture.bundleBytes, "before-link", "d".repeat(32));
    linkSync(remnant.temporary, `${remnant.temporary}.extra-1`);
    linkSync(remnant.temporary, `${remnant.temporary}.extra-2`);
    expect(() => overlinked.inspectBundleOrphans()).toThrow("unexpected hardlink count");
    expectStructuralCorruptionIsReadOnly(overlinked, requestBytes(fixture));
  } finally {
    overlinked.close();
  }

  const unrelatedTarget = openHarness();
  try {
    const fixture = createArmTransactionFixture(unrelatedTarget);
    const remnant = seedPublisherCrashRemnant(unrelatedTarget, fixture.bundleBytes, "before-link", "0".repeat(32));
    linkSync(remnant.temporary, `${remnant.temporary}.unrelated-link`);
    writeFileSync(remnant.target, fixture.bundleBytes, { mode: 0o600, flag: "wx" });
    expect(() => unrelatedTarget.inspectBundleOrphans()).toThrow();
    expectStructuralCorruptionIsReadOnly(unrelatedTarget, requestBytes(fixture));
  } finally {
    unrelatedTarget.close();
  }

  const wrongTarget = openHarness();
  try {
    const fixture = createArmTransactionFixture(wrongTarget);
    const remnant = seedPublisherCrashRemnant(wrongTarget, fixture.bundleBytes, "before-link", "e".repeat(32));
    linkSync(remnant.temporary, join(wrongTarget.bundleRoot, fixture.bundleSha256.slice(0, 2), `${"f".repeat(64)}.json`));
    expect(() => wrongTarget.inspectBundleOrphans()).toThrow("no content-addressed target");
    expectStructuralCorruptionIsReadOnly(wrongTarget, requestBytes(fixture));
  } finally {
    wrongTarget.close();
  }

  const conflicting = openHarness();
  try {
    const fixture = createArmTransactionFixture(conflicting);
    const remnant = seedPublisherCrashRemnant(conflicting, fixture.bundleBytes, "before-link", "f".repeat(32));
    writeFileSync(remnant.target, "changed-target", { mode: 0o600, flag: "wx" });
    expect(() => conflicting.inspectBundleOrphans()).toThrow("conflicts with its content-addressed target");
    expectStructuralCorruptionIsReadOnly(conflicting, requestBytes(fixture));
  } finally {
    conflicting.close();
  }

  const wrongShard = openHarness();
  try {
    const fixture = createArmTransactionFixture(wrongShard);
    const shard = fixture.bundleSha256.startsWith("aa") ? "bb" : "aa";
    seedPublisherCrashRemnant(wrongShard, fixture.bundleBytes, "before-link", "1".repeat(32), shard);
    expect(() => wrongShard.inspectBundleOrphans()).toThrow("digest does not match its shard");
    expectStructuralCorruptionIsReadOnly(wrongShard, requestBytes(fixture));
  } finally {
    wrongShard.close();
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


  test("oversize and digest-mismatched immutable bundles are rejected", () => {
    const harness = openHarness();
    try {
      const { fixture } = throughT1(harness);
      expect(() => planProductionAimockRecoveryForInspection(harness.input({ commandBundles: { [fixture.bundleSha256]: Buffer.alloc(10 * 1024 * 1024 + 1) } }))).toThrow("10 MiB");
      expect(() => planProductionAimockRecoveryForInspection(harness.input({ commandBundles: { [fixture.bundleSha256]: Buffer.from("{}") } }))).toThrow("digest mismatch");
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
    expect(() => planProductionAimockRecoveryForInspection({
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

test("EpisodeBoundary waits for exact durable HandlerClosed evidence before compaction", () => {
  const harness = openHarness();
  try {
    const { snapshot } = throughT3(harness);
    const terminal = terminalAfterCrash(harness, openHandlerAttempt(harness, snapshot));
    expect(terminal.state).toBe("Abandoned");

    const missing = harness.plan();
    expect(missing.awaitingHandlerClosure).toBe(true);
    expect(missing.missingHandlerClosureAttempts).toEqual([1]);
    expect(missing.repairs).toEqual([]);
    expect(missing.index.health).toBe("healthy");
    expect(inspectProductionAimockCompactionEligibilityForInspection(harness.input())).toMatchObject({
      eligible: false,
      reason: "awaiting durable HandlerClosed evidence for attempt(s) 1",
    });

    const attempt = terminal.attempts[0]!;
    harness.audit.append("HandlerClosed", {
      schemaVersion: "chaos.aimock-handler-closed/v2",
      actionId: terminal.actionId,
      episode: terminal.episode,
      terminalPosition: {
        journalId: "aimock-episodes.v2.jsonl",
        fileIdentity: terminal.position.fileIdentity,
        sequence: terminal.position.sequence,
        startOffset: terminal.position.startOffset,
        endOffset: terminal.position.endOffset,
        framedLength: terminal.position.framedLength,
        frameDigest: terminal.position.frameDigest,
        headDigest: terminal.position.headDigest,
        episodeState: terminal.position.episodeState,
      },
      attempt: 1,
      handlerRef: attempt.handlerRef,
      handlerIncarnationRef: "changed-incarnation",
      closureKind: "response-finished",
      closureProofSha256: sha256("partial-close-proof"),
    });
    const partial = harness.plan();
    expect(partial.awaitingHandlerClosure).toBe(true);
    expect(partial.repairs).toEqual([]);
    expect(partial.index.health).toBe("healthy");

    const closureProofSha256 = sha256("exact-close-proof");
    const closeAppend = harness.appendHandlerClosed(terminal, 1, "response-finished", closureProofSha256);
    const ready = harness.plan();
    expect(ready.awaitingHandlerClosure).toBe(false);
    expect(ready.missingHandlerClosureAttempts).toEqual([]);
    expect(ready.index.authority).toBe("structural-inspection-only");
    expect(ready.index.handlerClosures.at(-1)).toMatchObject({
      actionId: terminal.actionId,
      episode: terminal.episode,
      attempt: 1,
      handlerRef: attempt.handlerRef,
      handlerIncarnationRef: attempt.handlerIncarnationRef,
      closureKind: "response-finished",
      closureProofSha256,
    });
    const boundary = ready.repairs[0];
    if (boundary?.kind !== "AppendEpisodeBoundary") throw new Error("exact closure did not make the boundary ready");
    expect(boundary.fields.handlerClosureEvidence).toEqual([{
      source: "handler-closed",
      attempt: 1,
      handlerRef: attempt.handlerRef,
      handlerIncarnationRef: attempt.handlerIncarnationRef,
      closureKind: "response-finished",
      closureProofSha256,
      auditPosition: {
        journalId: "aimock-audit.v2.jsonl",
        fileIdentity: closeAppend.position.fileIdentity,
        sequence: closeAppend.position.sequence,
        startOffset: String(closeAppend.position.startOffset),
        endOffset: String(closeAppend.position.endOffset),
        framedLength: closeAppend.position.framedLength,
        frameDigest: closeAppend.position.frameDigest,
        headDigest: closeAppend.position.headDigest,
      },
    }]);
    harness.appendNextStateRepair(ready);
    const complete = harness.plan();
    expect(complete.index.currentSnapshot).toBeNull();
    expect(complete.index.boundaryPositions).toHaveLength(1);
    expect(inspectProductionAimockCompactionEligibilityForInspection(harness.input()).eligible).toBe(true);
  } finally {
    harness.close();
  }
});

test("terminal enrolled-death evidence closes its exact handler attempt without HandlerClosed", () => {
  const harness = openHarness();
  try {
    const { snapshot } = throughT3(harness);
    const held = openHandlerAttempt(harness, snapshot);
    const attempt = held.attempts[0]!;
    if (held.arm === null) throw new Error("held snapshot lost its arm binding");
    const proof: AimockDeathProof = {
      proofId: "death-proof:1",
      proofDigest: sha256("enrolled-death-proof"),
      enrollmentId: "death-enrollment:1",
      witnessRef: "death-witness:1",
      outcome: "conclusive-death",
      actionId: held.actionId,
      episode: held.episode,
      expectedPriorPosition: held.position,
      boundClientRef: held.arm.boundClientRef,
      clientBindingId: held.arm.clientBindingId,
      handlerRef: attempt.handlerRef,
      clientRef: attempt.clientRef,
      processRef: attempt.processRef,
      clientIncarnationRef: attempt.clientIncarnationRef,
      handlerIncarnationRef: attempt.handlerIncarnationRef,
      lockedProviderIdentityDigest: attempt.providerIdentity.identityDigest,
      attempt: 1,
    };
    const terminal = harness.appendFact(held, { factId: "client-death:1", kind: "ClientDeath", proof }).snapshot;
    expect(terminal.state).toBe("Abandoned");
    const plan = harness.plan();
    expect(plan.awaitingHandlerClosure).toBe(false);
    const boundary = plan.repairs[0];
    if (boundary?.kind !== "AppendEpisodeBoundary") throw new Error("enrolled death did not cover its closed attempt");
    expect(boundary.fields.handlerClosureEvidence).toEqual([{
      source: "enrolled-death",
      attempt: 1,
      handlerRef: attempt.handlerRef,
      handlerIncarnationRef: attempt.handlerIncarnationRef,
      closureKind: "enrolled-death",
      closureProofSha256: proof.proofDigest,
      auditPosition: null,
    }]);
  } finally {
    harness.close();
  }
});

test("changed HandlerClosed evidence cannot validate an EpisodeBoundary", () => {
  const harness = openHarness();
  try {
    const { snapshot } = throughT3(harness);
    const terminal = terminalAfterCrash(harness, openHandlerAttempt(harness, snapshot));
    harness.appendHandlerClosed(terminal, 1, "response-finished", sha256("exact-close-proof"));
    const plan = harness.plan();
    const boundary = plan.repairs[0];
    if (boundary?.kind !== "AppendEpisodeBoundary") throw new Error("exact closure did not make the boundary ready");
    const fields = structuredClone(boundary.fields) as Record<string, unknown>;
    const evidence = fields.handlerClosureEvidence as Array<Record<string, unknown>>;
    evidence[0]!.closureProofSha256 = sha256("changed-close-proof");
    const { schemaVersion: _schemaVersion, retainedSummarySha256: _retained, ...summary } = fields;
    fields.retainedSummarySha256 = sha256(canonicalAuthorityJson({ schemaVersion: "chaos.aimock-episode-boundary-summary/v1", ...summary }));
    harness.episodes.append("EpisodeBoundary", fields);
    expect(() => harness.plan()).toThrow("exact durable handler closure evidence");
  } finally {
    harness.close();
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
  expect(ProductionAimockStore.prototype.lookupDuplicate.length).toBe(1);
  expect(ProductionAimockStore.prototype.inspectCompactionEligibility.length).toBe(0);
  expect(inspectProductionAimockCommandBundleForEvidence.length).toBe(1);
  expect(source).not.toContain("isFixedProductionAimockRelativePath");
  expect(source).not.toContain("inspectOwnedAimockArtifactForEvidence");
  expect(source).not.toContain("appendQuarantine");
  expect(source).not.toContain('this.audit.append("CorruptionQuarantined"');
  expect(() => Reflect.construct(ProductionAimockStore, [{ root: root() }])).toThrow("does not accept caller configuration");
  expect(source).toContain("VerifiedChaosAimockActionAuthority");
  expect(source).toContain("unavailable opaque native authority and receiver signing bridges");
});
