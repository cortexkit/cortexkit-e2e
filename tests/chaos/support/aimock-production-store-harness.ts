import { createHash, createPrivateKey, sign } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import {
  aimockAttestationStoredFieldsForInspection,
  inspectProductionAimockCommandBundleBytesForInspection,
  materializeAimockReductionForInspection,
  planProductionAimockRecoveryForInspection,
  type AimockCommandBundleOrphanInspection,
  type AimockJournalImage,
  type AimockRecoveryInputForInspection,
  type AimockRecoveryPlanForInspection,
} from "../../../src/chaos/aimock-production-store.js";
import {
  inspectAimockReduction,
  reduceAimock,
  type AimockArmReferences,
  type AimockFact,
  type AimockPosition,
  type AimockReduction,
  type AimockSnapshot,
} from "../../../src/chaos/aimock-reducer.js";
import { DurableJournal, inspectDurableSha256JsonOrphans, publishDurableBytesNoReplace, sha256, type DurableJournalAppendResult } from "../../../src/chaos/durable.js";
import {
  CHAOS_AIMOCK_EPISODE_JOURNAL_ID,
  canonicalAuthorityJson,
  signedEnvelopePreimage,
  type ActionIdentityPayloadV2,
  type ChaosAimockCommandBundleV2,
  type ChaosAimockControlRequestV2,
  type ChaosAimockJournalPosition,
  type ChaosAimockWitnessPayload,
  type ReceiverAttestationPayloadV2,
  type SignedControlEnvelope,
  type TrustedEd25519Keyring,
} from "../../../src/chaos/schema.js";

const COMMAND_STREAM_ID = "aimock-commands.v2.jsonl";
const AUDIT_STREAM_ID = "aimock-audit.v2.jsonl";
const ZERO = "0".repeat(64);
const corpus = (await Bun.file(new URL("../../../fixtures/chaos-wire/aimock-authority.v2.json", import.meta.url)).json()) as {
  keyring: TrustedEd25519Keyring;
  goldens: Array<{
    name: string;
    actionEnvelopeBase64: string;
    controlRequestBase64: string;
    witnessEnvelopeBase64: string;
    freshnessLeaseEnvelopeBase64: string;
    persistedResultBase64: string;
  }>;
};
const keyIds = { controller: "controller-fixture", witness: "witness-fixture", aimock: "aimock-fixture" } as const;
const seeds = { controller: 11, witness: 13, aimock: 14 } as const;
type KeyName = keyof typeof seeds;
const privateKeys = Object.fromEntries(Object.entries(seeds).map(([name, byte]) => [
  name,
  createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, byte)]),
    format: "der",
    type: "pkcs8",
  }),
])) as Record<KeyName, ReturnType<typeof createPrivateKey>>;

function canonicalBytes(value: unknown): Buffer {
  return Buffer.from(canonicalAuthorityJson(value));
}

function decodeEnvelope(bytes: Uint8Array): SignedControlEnvelope {
  return JSON.parse(Buffer.from(bytes).toString("utf8")) as SignedControlEnvelope;
}

function decodePayload<T>(bytes: Uint8Array): T {
  const envelope = decodeEnvelope(bytes);
  return JSON.parse(Buffer.from(envelope.payloadBase64, "base64").toString("utf8")) as T;
}

function signPayload(payloadType: SignedControlEnvelope["payloadType"], payload: unknown, keyName: KeyName): Buffer {
  const payloadBytes = canonicalBytes(payload);
  const envelope: SignedControlEnvelope = {
    schemaVersion: "chaos.signed-control-envelope/v2",
    protocolVersion: 2,
    payloadType,
    payloadBase64: payloadBytes.toString("base64"),
    payloadSha256: sha256(payloadBytes),
    keyId: keyIds[keyName],
    signatureBase64: "",
  };
  envelope.signatureBase64 = sign(null, signedEnvelopePreimage(envelope, payloadBytes), privateKeys[keyName]).toString("base64");
  return canonicalBytes(envelope);
}

export interface ArmTransactionFixture {
  readonly action: ActionIdentityPayloadV2;
  readonly actionEnvelopeBytes: Uint8Array;
  readonly controlRequestBytes: Uint8Array;
  readonly witnessEnvelopeBytes: Uint8Array;
  readonly freshnessLeaseEnvelopeBytes: Uint8Array;
  readonly persistedResultBytes: Uint8Array;
  readonly bundleBytes: Uint8Array;
  readonly bundleSha256: string;
  readonly reduction: AimockReduction;
  readonly frameFields: Readonly<Record<string, unknown>>;
}

export class AimockProductionStoreHarness {
  readonly root: string;
  readonly bundleRoot: string;
  readonly receiverOwner: DurableJournal;
  readonly episodes: DurableJournal;
  readonly commands: DurableJournal;
  readonly audit: DurableJournal;
  private readonly bundles: Record<string, Uint8Array> = {};
  private closed = false;

  constructor(root: string) {
    this.root = root;
    this.bundleRoot = join(root, "command-bundles", "sha256");
    mkdirSync(this.bundleRoot, { recursive: true, mode: 0o700 });
    this.receiverOwner = new DurableJournal(join(root, "receiver.lock"), { maxJournalBytes: 4096, maxRecordBytes: 1024 });
    this.episodes = new DurableJournal(join(root, CHAOS_AIMOCK_EPISODE_JOURNAL_ID));
    this.commands = new DurableJournal(join(root, COMMAND_STREAM_ID));
    this.audit = new DurableJournal(join(root, AUDIT_STREAM_ID));
  }

  genesis(): ChaosAimockJournalPosition {
    return {
      journalId: CHAOS_AIMOCK_EPISODE_JOURNAL_ID,
      fileIdentity: this.episodes.fileIdentity(),
      sequence: 0,
      startOffset: "0",
      endOffset: "0",
      framedLength: 0,
      frameDigest: ZERO,
      headDigest: ZERO,
      episodeState: "NoEpisode",
    };
  }

  publishBundle(bytes: Uint8Array): string {
    const exactBytes = Uint8Array.from(bytes);
    const digest = sha256(exactBytes);
    const shard = join(this.bundleRoot, digest.slice(0, 2));
    mkdirSync(shard, { recursive: true, mode: 0o700 });
    publishDurableBytesNoReplace(join(shard, `${digest}.json`), exactBytes);
    this.bundles[digest] = Uint8Array.from(exactBytes);
    return digest;
  }

  inspectBundleOrphans(): readonly AimockCommandBundleOrphanInspection[] {
    const inspections: AimockCommandBundleOrphanInspection[] = [];
    for (const shard of readdirSync(this.bundleRoot).sort()) {
      if (!/^[a-f0-9]{2}$/.test(shard)) throw new Error(`unexpected harness bundle shard ${shard}`);
      const orphans = inspectDurableSha256JsonOrphans(join(this.bundleRoot, shard), {
        digestPrefix: shard,
        maximumBytes: 10 * 1024 * 1024,
        validateBytes: inspectProductionAimockCommandBundleBytesForInspection,
      });
      inspections.push(...orphans.map((orphan) => ({ shard, ...orphan })));
    }
    return inspections;
  }

  seedRacedBundleTarget(digest: string, bytes: Uint8Array): void {
    const shard = join(this.bundleRoot, digest.slice(0, 2));
    mkdirSync(shard, { recursive: true, mode: 0o700 });
    const target = join(shard, `${digest}.json`);
    if (existsSync(target)) unlinkSync(target);
    writeFileSync(target, bytes, { mode: 0o600, flag: "wx" });
  }

  appendHandlerClosed(snapshot: AimockSnapshot, attempt: 1 | 2, closureKind: string, closureProofSha256: string): DurableJournalAppendResult {
    const handler = snapshot.attempts[attempt - 1];
    if (handler === undefined) throw new Error(`snapshot has no handler attempt ${attempt}`);
    return this.audit.append("HandlerClosed", {
      schemaVersion: "chaos.aimock-handler-closed/v2",
      actionId: snapshot.actionId,
      episode: snapshot.episode,
      terminalPosition: wirePosition(snapshot.position),
      attempt,
      handlerRef: handler.handlerRef,
      handlerIncarnationRef: handler.handlerIncarnationRef,
      closureKind,
      closureProofSha256,
    });
  }

  appendCommandApplied(fixture: ArmTransactionFixture): DurableJournalAppendResult {
    return this.episodes.append("CommandApplied", { ...fixture.frameFields });
  }

  appendFact(snapshot: AimockSnapshot, fact: AimockFact): { append: DurableJournalAppendResult; snapshot: AimockSnapshot } {
    const reduction = reduceAimock(snapshot, fact);
    const view = inspectAimockReduction(reduction);
    if (view.recordIntent?.recordClass !== "episode") throw new Error("test fact does not produce an episode frame");
    const recordBytes = Buffer.from(view.recordIntent.canonicalRecord);
    const append = this.episodes.append("FactApplied", {
      schemaVersion: "chaos.aimock-fact-applied/v2",
      priorJournal: wirePosition(snapshot.position),
      resultingState: view.nextDraft.state,
      fact,
      reducerRecordBase64: recordBytes.toString("base64"),
      reducerRecordSha256: sha256(recordBytes),
      draft: view.nextDraft,
    });
    return { append, snapshot: materializeAimockReductionForInspection(reduction, append) };
  }

  appendNextCommandRepair(plan: AimockRecoveryPlanForInspection): DurableJournalAppendResult {
    const repair = plan.repairs[0];
    if (repair?.kind !== "AppendCommandCommitted") throw new Error("recovery plan does not start with T2 repair");
    return this.commands.append("CommandCommitted", { ...repair.fields });
  }

  appendNextAttestationRepair(plan: AimockRecoveryPlanForInspection): { append: DurableJournalAppendResult; responseBytes: Uint8Array } {
    const repair = plan.repairs[0];
    if (repair?.kind !== "SignAndAppendAttestation") throw new Error("recovery plan does not start with T3 repair");
    const payload = JSON.parse(Buffer.from(repair.attestationPayloadBytes).toString("utf8")) as ReceiverAttestationPayloadV2;
    const responseBytes = signPayload("receiver-attestation", payload, "aimock");
    const fields = aimockAttestationStoredFieldsForInspection(
      repair.commandBundleSha256,
      repair.commandAppliedPosition,
      repair.commandCommittedPosition,
      repair.commandRecordSha256,
      responseBytes,
    );
    return { append: this.commands.append("AttestationStored", { ...fields }), responseBytes };
  }

  appendNextStateRepair(plan: AimockRecoveryPlanForInspection): DurableJournalAppendResult {
    const repair = plan.repairs[0];
    if (repair?.kind === "AppendRecoveryFact") return this.episodes.append("FactApplied", { ...repair.fields });
    if (repair?.kind === "AppendEpisodeBoundary") return this.episodes.append("EpisodeBoundary", { ...repair.fields });
    throw new Error("recovery plan does not start with an episode repair");
  }

  input(overrides: Partial<Pick<AimockRecoveryInputForInspection, "commandBundles">> = {}): AimockRecoveryInputForInspection {
    const commandBundleOrphans = this.inspectBundleOrphans();
    const bundles = Object.fromEntries(Object.entries(this.bundles).map(([digest, bytes]) => [digest, Uint8Array.from(bytes)])) as Record<string, Uint8Array>;
    for (const orphan of commandBundleOrphans) {
      if (orphan.targetFileIdentity !== null) bundles[orphan.digest] = Uint8Array.from(readFileSync(join(this.bundleRoot, orphan.shard, orphan.targetName)));
    }
    return {
      episodeJournal: journalImage(CHAOS_AIMOCK_EPISODE_JOURNAL_ID, this.episodes),
      commandJournal: journalImage(COMMAND_STREAM_ID, this.commands),
      auditJournal: journalImage(AUDIT_STREAM_ID, this.audit),
      commandBundles: overrides.commandBundles ?? Object.freeze(bundles),
      commandBundleOrphans,
    };
  }

  plan(): Readonly<AimockRecoveryPlanForInspection> {
    return planProductionAimockRecoveryForInspection(this.input());
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    for (const journal of [this.audit, this.commands, this.episodes, this.receiverOwner]) journal.close();
  }
}

function journalImage(journalId: string, journal: DurableJournal): AimockJournalImage {
  return { journalId, fileIdentity: journal.fileIdentity(), entries: journal.entries() };
}

function wirePosition(position: AimockPosition): ChaosAimockJournalPosition {
  return {
    journalId: CHAOS_AIMOCK_EPISODE_JOURNAL_ID,
    fileIdentity: structuredClone(position.fileIdentity),
    sequence: position.sequence,
    startOffset: position.startOffset,
    endOffset: position.endOffset,
    framedLength: position.framedLength,
    frameDigest: position.frameDigest,
    headDigest: position.headDigest,
    episodeState: position.episodeState,
  };
}

export function createArmTransactionFixture(harness: AimockProductionStoreHarness): ArmTransactionFixture {
  const golden = corpus.goldens.find((item) => item.name === "arm");
  if (golden === undefined) throw new Error("arm authority golden is missing");
  const originalAction = Buffer.from(golden.actionEnvelopeBase64, "base64");
  const originalWitness = Buffer.from(golden.witnessEnvelopeBase64, "base64");
  const freshnessLeaseEnvelopeBytes = Buffer.from(golden.freshnessLeaseEnvelopeBase64, "base64");
  const persistedResultBytes = Buffer.from(golden.persistedResultBase64, "base64");
  const prior = harness.genesis();

  const control = JSON.parse(Buffer.from(golden.controlRequestBase64, "base64").toString("utf8")) as ChaosAimockControlRequestV2;
  const controlRequestBytes = canonicalBytes({ ...control, expectedPriorJournal: prior });
  const witness = decodePayload<ChaosAimockWitnessPayload>(originalWitness);
  const witnessEnvelopeBytes = signPayload("aimock-witness", { ...witness, expectedPriorJournal: prior }, "witness");
  const witnessEnvelope = decodeEnvelope(witnessEnvelopeBytes);
  const action = decodePayload<ActionIdentityPayloadV2>(originalAction);
  const updatedAction: ActionIdentityPayloadV2 = {
    ...action,
    controlRequestSha256: sha256(controlRequestBytes),
    expectedPriorJournal: prior,
    witness: {
      ...action.witness,
      envelopeSha256: sha256(witnessEnvelopeBytes),
      payloadSha256: witnessEnvelope.payloadSha256,
    },
  };
  const actionEnvelopeBytes = signPayload("action-identity", updatedAction, "controller");
  const bundle: ChaosAimockCommandBundleV2 = {
    schemaVersion: "chaos.aimock-command-bundle/v2",
    actionEnvelopeBase64: actionEnvelopeBytes.toString("base64"),
    actionEnvelopeSha256: sha256(actionEnvelopeBytes),
    controlRequestBase64: controlRequestBytes.toString("base64"),
    controlRequestSha256: sha256(controlRequestBytes),
    witnessEnvelopeBase64: witnessEnvelopeBytes.toString("base64"),
    witnessEnvelopeSha256: sha256(witnessEnvelopeBytes),
    freshnessLeaseEnvelopeBase64: freshnessLeaseEnvelopeBytes.toString("base64"),
    freshnessLeaseEnvelopeSha256: sha256(freshnessLeaseEnvelopeBytes),
    receiverResultBase64: persistedResultBytes.toString("base64"),
    receiverResultSha256: sha256(persistedResultBytes),
    receiverDisposition: "CommittedNew",
    resultingState: "Armed",
    terminalCause: null,
    nonce: updatedAction.nonce,
    commandOrdinal: updatedAction.commandOrdinal,
    operation: updatedAction.operation,
    episode: updatedAction.episode,
  };
  const bundleBytes = canonicalBytes(bundle);
  const bundleSha256 = sha256(bundleBytes);
  const priorReducerPosition: AimockPosition = { ...prior, journalId: CHAOS_AIMOCK_EPISODE_JOURNAL_ID, recordId: "genesis" };
  const armSpec = control.armSpec;
  if (armSpec === null) throw new Error("arm fixture has no arm spec");
  const arm: AimockArmReferences = {
    matcherRef: `command-bundle:${bundleSha256}:matcher`,
    matcherDigest: armSpec.matcherSha256,
    scriptRef: `command-bundle:${bundleSha256}:response-script`,
    scriptDigest: armSpec.responseScriptSha256,
    boundClientRef: armSpec.boundClient.clientBindingId,
    clientBindingId: armSpec.boundClient.clientBindingId,
  };
  const snapshot: AimockSnapshot = {
    actionId: updatedAction.actionId,
    episode: updatedAction.episode,
    scenarioId: updatedAction.scenarioId,
    universe: updatedAction.universe,
    deathPolicy: updatedAction.scenarioId === "C12" ? "c12" : "ordinary",
    state: "NoEpisode",
    position: priorReducerPosition,
    arm: null,
    lockedProviderIdentity: null,
    attempts: [],
    commands: { arm: null, release: null, abort: null },
    delivery: { attempt: null, watermark: null },
    terminal: null,
    diagnosticDetail: null,
  };
  const fact: AimockFact = {
    factId: `command:${updatedAction.actionId}`,
    kind: "ArmAuthorized",
    command: {
      commandId: updatedAction.actionId,
      authorityRef: sha256(actionEnvelopeBytes),
      expectedPriorPosition: priorReducerPosition,
    },
    arm,
  };
  const reduction = reduceAimock(snapshot, fact);
  const view = inspectAimockReduction(reduction);
  if (view.recordIntent?.recordClass !== "episode") throw new Error("arm fixture did not reduce to an episode frame");
  const reducerRecordBytes = Buffer.from(view.recordIntent.canonicalRecord);
  const frameFields = {
    schemaVersion: "chaos.aimock-command-applied/v2",
    actionId: updatedAction.actionId,
    episode: updatedAction.episode,
    operation: updatedAction.operation,
    nonce: updatedAction.nonce,
    commandOrdinal: updatedAction.commandOrdinal,
    commandBundleSha256: bundleSha256,
    priorJournal: prior,
    resultingState: view.nextDraft.state,
    terminalCause: null,
    fact,
    reducerRecordBase64: reducerRecordBytes.toString("base64"),
    reducerRecordSha256: sha256(reducerRecordBytes),
    draft: view.nextDraft,
  };
  return {
    action: updatedAction,
    actionEnvelopeBytes,
    controlRequestBytes,
    witnessEnvelopeBytes,
    freshnessLeaseEnvelopeBytes,
    persistedResultBytes,
    bundleBytes,
    bundleSha256,
    reduction,
    frameFields,
  };
}


export const authorityFixtureKeyring = corpus.keyring;
