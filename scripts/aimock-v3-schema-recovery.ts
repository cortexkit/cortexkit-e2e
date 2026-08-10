import {
  ATTEMPT,
  HEX32,
  ID,
  OPAQUE,
  OP,
  POSINT,
  PU64,
  RECOVERY_KINDS,
  SCHEMA_ID,
  SHA,
  TERMINAL_CAUSE,
  TERMINAL_STATE,
  U64,
  add,
  arr,
  c,
  en,
  nullable,
  nul,
  obj,
  one,
  ref,
  type Schema,
  type SchemaMap,
} from "./aimock-v3-schema-core.js";
import { reg, tagged } from "./aimock-v3-schema-catalog.js";

const N = "chaos.aimock-recovery-nested/v1";
const K = en(...RECOVERY_KINDS);
const AUDIT_JOURNAL = "aimock-audit.v3.jsonl";
const RECOVERY_PHASE = en(
  "PlanOnly",
  "IntentWithoutEffect",
  "EffectWithoutCompletion",
  "CompletionWithoutInventories",
  "InventoriesWithoutSeal",
);
const EMPTY_FSYNC_PLAN: Schema = {
  type: "array",
  items: ref("FsyncRequirement"),
  maxItems: 0,
};

add(
  "PlannedRepairDependency",
  obj({
    schemaVersion: c(N),
    tag: c("PlannedRepairDependency"),
    producerRepairId: HEX32,
    producerKind: K,
    producerDispositionTag: ID,
    consumerJournalId: en(
      "aimock-authority.v1.jsonl",
      "aimock-episodes.v3.jsonl",
      "aimock-commands.v3.jsonl",
      AUDIT_JOURNAL,
    ),
  }),
);
add(
  "ResolvedRepairDependency",
  obj({
    schemaVersion: c(N),
    tag: c("ResolvedRepairDependency"),
    producerRepairId: HEX32,
    producerKind: K,
    producerDispositionTag: ID,
    consumerJournalId: en(
      "aimock-authority.v1.jsonl",
      "aimock-episodes.v3.jsonl",
      "aimock-commands.v3.jsonl",
      AUDIT_JOURNAL,
    ),
    actualProducerReceipt: ref("StoreAppendReceipt"),
  }),
);
add(
  "JournalAppendExpectation",
  obj({
    schemaVersion: c(N),
    tag: c("JournalAppendExpectation"),
    journalId: en(
      "aimock-authority.v1.jsonl",
      "aimock-episodes.v3.jsonl",
      "aimock-commands.v3.jsonl",
      AUDIT_JOURNAL,
    ),
    payloadSchemaVersion: SCHEMA_ID,
    payloadBytes: ref("CanonicalBytes"),
    priorReceipt: nullable(ref("StoreAppendReceipt")),
    genesisJournal: { type: "boolean" },
    priorHead: ref("JournalHeadBinding"),
  }),
);

const currentIntentPredecessor = (kind: Schema): Schema =>
  obj({
    schemaVersion: c(N),
    tag: c("CurrentRepairIntent"),
    planId: HEX32,
    repairId: HEX32,
    kind,
  });

const effectAuditAppendRecipe = (
  kind: Schema,
  payloadSchemaVersion: Schema,
): Schema =>
  obj({
    schemaVersion: c(N),
    tag: c("EffectAuditAppendRecipe"),
    journalId: c(AUDIT_JOURNAL),
    payloadSchemaVersion,
    payloadBytes: ref("CanonicalBytes"),
    predecessorSource: currentIntentPredecessor(kind),
  });

add("CurrentRepairIntentPredecessor", currentIntentPredecessor(K));
add(
  "EffectAuditAppendRecipe",
  obj({
    schemaVersion: c(N),
    tag: c("EffectAuditAppendRecipe"),
    journalId: c(AUDIT_JOURNAL),
    payloadSchemaVersion: SCHEMA_ID,
    payloadBytes: ref("CanonicalBytes"),
    predecessorSource: ref("CurrentRepairIntentPredecessor"),
  }),
);
add(
  "DependentPayloadRecipe",
  obj({
    schemaVersion: c(N),
    tag: c("DependentPayloadRecipe"),
    wrapperKind: en("CommandCommittedT2", "AttestationStoredT3"),
    payloadSchemaVersion: SCHEMA_ID,
    preparedIdentitySha256: SHA,
    preparationReceipt: ref("StoreAppendReceipt"),
    commandRecordBytes: ref("CanonicalBytes"),
    receiverAttestationBytes: ref("CanonicalBytes"),
    resultBytes: ref("CanonicalBytes"),
    armCommandBundleSha256: SHA,
    armT0PublicationReceipt: ref("ArmT0PublicationReceipt"),
    responseScriptIdentity: ref("ResponseScriptIdentity"),
    authorityCut: ref("AuthorityCutIdentity"),
    receiptSlot: ref("PlannedRepairDependency"),
    transitiveProjection: en(
      "None",
      "CommittedT1ReceiptFromProducerPayload",
    ),
  }),
);
add(
  "DependentJournalAppendExpectation",
  obj({
    schemaVersion: c(N),
    tag: c("DependentJournalAppendExpectation"),
    journalId: en(
      "aimock-authority.v1.jsonl",
      "aimock-episodes.v3.jsonl",
      "aimock-commands.v3.jsonl",
      AUDIT_JOURNAL,
    ),
    payloadSchemaVersion: SCHEMA_ID,
    recipe: ref("DependentPayloadRecipe"),
    appendPriorReceipt: nullable(ref("StoreAppendReceipt")),
    appendPriorDependency: nullable(ref("PlannedRepairDependency")),
    priorHead: nullable(ref("JournalHeadBinding")),
  }),
);
add(
  "ResolvedJournalAppendExpectation",
  obj({
    schemaVersion: c(N),
    tag: c("ResolvedJournalAppendExpectation"),
    journalId: en(
      "aimock-authority.v1.jsonl",
      "aimock-episodes.v3.jsonl",
      "aimock-commands.v3.jsonl",
      AUDIT_JOURNAL,
    ),
    payloadSchemaVersion: SCHEMA_ID,
    payloadBytes: ref("CanonicalBytes"),
    resolvedDependency: ref("ResolvedRepairDependency"),
    priorReceipt: ref("StoreAppendReceipt"),
    priorHead: ref("JournalHeadBinding"),
  }),
);
add(
  "PreparedCommandRecoveryIdentity",
  obj({
    schemaVersion: c(N),
    tag: c("PreparedCommandRecoveryIdentity"),
    actionId: ID,
    episode: POSINT,
    operation: OP,
    nonce: HEX32,
    prospectiveAcceptedOrdinal: POSINT,
    preparationId: HEX32,
    authenticatedRequestBytes: ref("CanonicalBytes"),
    commandBundleSha256: SHA,
    armCommandBundleSha256: SHA,
    armT0PublicationReceipt: ref("ArmT0PublicationReceipt"),
    responseScriptIdentity: ref("ResponseScriptIdentity"),
    commandRecordBytes: ref("CanonicalBytes"),
    receiverAttestationBytes: ref("CanonicalBytes"),
    resultBytes: ref("CanonicalBytes"),
    resultStatus: c("Accepted"),
    p0PayloadBytes: ref("CanonicalBytes"),
    p0Receipt: ref("StoreAppendReceipt"),
    plannedT1PayloadBytes: ref("CanonicalBytes"),
    signingAuthorityCut: ref("AuthorityCutIdentity"),
    currentAuthorityCut: ref("AuthorityCutIdentity"),
  }),
);
add(
  "AppliedT1RecoveryIdentity",
  obj({
    schemaVersion: c(N),
    tag: c("AppliedT1RecoveryIdentity"),
    preparedIdentity: ref("PreparedCommandRecoveryIdentity"),
    actualT1Receipt: ref("StoreAppendReceipt"),
  }),
);
add(
  "CommittedT2RecoveryIdentity",
  obj({
    schemaVersion: c(N),
    tag: c("CommittedT2RecoveryIdentity"),
    appliedT1Identity: ref("AppliedT1RecoveryIdentity"),
    materializedT2PayloadBytes: ref("CanonicalBytes"),
    t2Recipe: ref("DependentPayloadRecipe"),
    actualT2Receipt: ref("StoreAppendReceipt"),
  }),
);
add(
  "AcceptedAbortIdentity",
  obj({
    schemaVersion: c(N),
    tag: c("AcceptedAbortIdentity"),
    actionId: ID,
    episode: POSINT,
    operation: c("AbortLatch"),
    nonce: HEX32,
    acceptedOrdinal: POSINT,
    actionIdentityBytes: ref("CanonicalBytes"),
    actionIdentitySha256: SHA,
    actionEnvelopeBytes: ref("CanonicalBytes"),
    actionEnvelopeSha256: SHA,
    controlRequestBytes: ref("CanonicalBytes"),
    controlRequestSha256: SHA,
    witnessEnvelopeBytes: ref("CanonicalBytes"),
    witnessEnvelopeSha256: SHA,
    freshnessLeaseEnvelopeBytes: ref("CanonicalBytes"),
    freshnessLeaseEnvelopeSha256: SHA,
    authorityCut: ref("AuthorityCutIdentity"),
    armCommandBundleSha256: SHA,
    armT0PublicationReceipt: ref("ArmT0PublicationReceipt"),
    responseScriptIdentity: ref("ResponseScriptIdentity"),
    abortHandlerIdentity: ref("AbortHandlerIdentity"),
    abortAuthorizedReceipt: ref("StoreAppendReceipt"),
    commandCommittedT2Receipt: ref("StoreAppendReceipt"),
    attestationStoredT3Receipt: ref("StoreAppendReceipt"),
    resultBytes: ref("CanonicalBytes"),
    resultSha256: SHA,
    resultStatus: c("Accepted"),
  }),
);
add(
  "ReferenceReceiptVector",
  obj({
    schemaVersion: c(N),
    tag: c("ReferenceReceiptVector"),
    items: arr(ref("StoreAppendReceipt")),
  }),
);
add(
  "ValidCanonicalCommandBundleTemporary",
  obj({
    schemaVersion: c(N),
    tag: c("ValidCanonicalCommandBundleTemporary"),
    tempNonce: HEX32,
    temporaryEntry: ref("DirectoryEntryIdentity"),
    bundleBytes: ref("CanonicalBytes"),
    contentIdentity: ref("ContentIdentity"),
    commandBundleSha256: SHA,
    responseScriptIdentity: ref("ResponseScriptIdentity"),
  }),
);
add(
  "BoundedInvalidTemporary",
  obj({
    schemaVersion: c(N),
    tag: c("BoundedInvalidTemporary"),
    tempNonce: HEX32,
    temporaryEntry: ref("DirectoryEntryIdentity"),
    observedBytes: ref("CanonicalBytes"),
    observedContentIdentity: ref("ContentIdentity"),
    errorCode: en(
      "NonCanonicalJson",
      "WrongSchemaVersion",
      "CanonicalSchemaViolation",
      "DigestNameMismatch",
      "ResponseIdentityMismatch",
      "ContradictoryDestinationIdentity",
    ),
  }),
);
add(
  "TemporaryValidation",
  one(
    ref("ValidCanonicalCommandBundleTemporary"),
    ref("BoundedInvalidTemporary"),
  ),
);
add(
  "LiveHandlerClosedEvidence",
  obj({
    schemaVersion: c(N),
    tag: c("LiveHandlerClosedEvidence"),
    handlerClosedSchemaVersion: c("chaos.aimock-handler-closed/v3"),
    handlerClosedBytes: ref("CanonicalBytes"),
    handlerClosedProofSha256: SHA,
    terminalReceipt: ref("StoreAppendReceipt"),
    existingAuditReceipt: nullable(ref("StoreAppendReceipt")),
  }),
);
add(
  "EnrolledClientDeathEvidence",
  obj({
    schemaVersion: c(N),
    tag: c("EnrolledClientDeathEvidence"),
    clientDeathSchemaVersion: c("chaos.aimock-client-death-attested/v1"),
    clientDeathAttestedBytes: ref("CanonicalBytes"),
    clientDeathProofId: ID,
    clientDeathProofSha256: SHA,
    hostWitnessEnvelopeBytes: ref("CanonicalBytes"),
    freshnessEnvelopeBytes: ref("CanonicalBytes"),
    terminalReceipt: ref("StoreAppendReceipt"),
    existingAuditReceipt: nullable(ref("StoreAppendReceipt")),
  }),
);
add(
  "HistoricalJournalEffectReceipt",
  obj({
    schemaVersion: c(N),
    tag: c("HistoricalJournalEffectReceipt"),
    resultingReceipt: ref("StoreAppendReceipt"),
    resultingDispositionSha256: SHA,
  }),
);
add(
  "HistoricalFilesystemEffectReceipt",
  obj({
    schemaVersion: c(N),
    tag: c("HistoricalFilesystemEffectReceipt"),
    resultingEntries: arr(ref("DirectoryEntryIdentity")),
    requiredFsyncReceiptVector: ref("RequiredFsyncReceiptVector"),
    resultingDispositionSha256: SHA,
  }),
);
add(
  "HistoricalEffectReceipt",
  one(
    ref("HistoricalJournalEffectReceipt"),
    ref("HistoricalFilesystemEffectReceipt"),
  ),
);
add(
  "HistoricalPreRecoveryHeadVector",
  obj({
    schemaVersion: c(N),
    tag: c("HistoricalPreRecoveryHeadVector"),
    authorityHead: ref("JournalHeadBinding"),
    episodesHead: ref("JournalHeadBinding"),
    commandsHead: ref("JournalHeadBinding"),
    auditHead: ref("JournalHeadBinding"),
  }),
);
add(
  "PlanOnlyReplayAbsenceEvidence",
  obj({
    schemaVersion: c(N),
    tag: c("PlanOnlyReplayAbsenceEvidence"),
    historicalPlanId: HEX32,
    historicalRepairId: HEX32,
    historicalArtifactReceipt: ref("StoreAppendReceipt"),
    preRecoveryHeads: ref("HistoricalPreRecoveryHeadVector"),
    auditSuffixReceipts: arr(ref("StoreAppendReceipt")),
    matchingIntentReceipt: nul,
  }),
);
add(
  "VerifyOnlyEffectAbsenceEvidence",
  obj({
    schemaVersion: c(N),
    tag: c("VerifyOnlyEffectAbsenceEvidence"),
    effectClass: c("VerifyOnly"),
    operationParametersSha256: SHA,
  }),
);
add(
  "JournalAppendEffectAbsenceEvidence",
  obj({
    schemaVersion: c(N),
    tag: c("JournalAppendEffectAbsenceEvidence"),
    effectClass: c("JournalAppend"),
    appendExpectation: one(
      ref("JournalAppendExpectation"),
      ref("ResolvedJournalAppendExpectation"),
    ),
    destinationHead: ref("JournalHeadBinding"),
    destinationSuffixReceipts: arr(ref("StoreAppendReceipt")),
    matchingEffectReceipt: nul,
  }),
);
add(
  "ObservedCopyOnlyAbsenceSource",
  obj({
    schemaVersion: c(N),
    tag: c("ObservedCopyOnlyAbsenceSource"),
    historicalAppendExpectation: ref("JournalAppendExpectation"),
  }),
);
add(
  "DependentCopyOnlyAbsenceSource",
  obj({
    schemaVersion: c(N),
    tag: c("DependentCopyOnlyAbsenceSource"),
    resolvedDependency: ref("ResolvedRepairDependency"),
    resolvedAppendExpectation: ref("ResolvedJournalAppendExpectation"),
  }),
);
add(
  "JournalAppendCopyOnlyEffectAbsenceEvidence",
  obj({
    schemaVersion: c(N),
    tag: c("JournalAppendCopyOnlyEffectAbsenceEvidence"),
    effectClass: c("JournalAppendCopyOnly"),
    historicalIntentReceipt: ref("StoreAppendReceipt"),
    source: one(
      ref("ObservedCopyOnlyAbsenceSource"),
      ref("DependentCopyOnlyAbsenceSource"),
    ),
    materializedPayloadBytes: ref("CanonicalBytes"),
    materializedPayloadSha256: SHA,
    destinationHead: ref("JournalHeadBinding"),
    matchingEffectReceipt: nul,
  }),
);
add(
  "SameAuditJournalAppendEffectAbsenceEvidence",
  obj({
    schemaVersion: c(N),
    tag: c("SameAuditJournalAppendEffectAbsenceEvidence"),
    effectClass: c("JournalAppend"),
    historicalIntentReceipt: ref("StoreAppendReceipt"),
    effectAuditAppendRecipe: ref("EffectAuditAppendRecipe"),
    materializedAppendExpectation: ref("JournalAppendExpectation"),
    preRecoveryAuditHead: ref("JournalHeadBinding"),
    auditSuffixReceipts: arr(ref("StoreAppendReceipt")),
    matchingEffectReceipt: nul,
  }),
);
add(
  "FilesystemMutationEffectAbsenceEvidence",
  obj({
    schemaVersion: c(N),
    tag: c("FilesystemMutationEffectAbsenceEvidence"),
    effectClass: c("FilesystemMutation"),
    plannedTargetIdentityBytes: ref("CanonicalBytes"),
    observedTargetIdentityBytes: ref("CanonicalBytes"),
    observedTargetIdentitySha256: SHA,
  }),
);
add(
  "HistoricalEffectAbsenceEvidence",
  one(
    ref("VerifyOnlyEffectAbsenceEvidence"),
    ref("JournalAppendEffectAbsenceEvidence"),
    ref("JournalAppendCopyOnlyEffectAbsenceEvidence"),
    ref("SameAuditJournalAppendEffectAbsenceEvidence"),
    ref("FilesystemMutationEffectAbsenceEvidence"),
  ),
);
add(
  "IntentWithoutEffectReplayAbsenceEvidence",
  obj({
    schemaVersion: c(N),
    tag: c("IntentWithoutEffectReplayAbsenceEvidence"),
    historicalPlanId: HEX32,
    historicalRepairId: HEX32,
    historicalArtifactReceipt: ref("StoreAppendReceipt"),
    historicalIntentReceipt: ref("StoreAppendReceipt"),
    preRecoveryHeads: ref("HistoricalPreRecoveryHeadVector"),
    auditSuffixReceipts: arr(ref("StoreAppendReceipt")),
    effectAbsence: ref("HistoricalEffectAbsenceEvidence"),
  }),
);
add(
  "HistoricalRecoveryReplayEvidence",
  one(
    ref("PlanOnlyReplayAbsenceEvidence"),
    ref("IntentWithoutEffectReplayAbsenceEvidence"),
  ),
);

interface SameAuditRecoveryMode {
  readonly kind: string;
  readonly recipeField: string;
  readonly optional: boolean;
}

const schemaContainsEffectRecipe = (value: unknown): boolean => {
  if (Array.isArray(value)) return value.some(schemaContainsEffectRecipe);
  if (value === null || typeof value !== "object") return false;
  const schema = value as Record<string, unknown>;
  if (
    (schema.properties as Record<string, Schema> | undefined)?.tag?.const ===
    "EffectAuditAppendRecipe"
  )
    return true;
  return Object.values(schema).some(schemaContainsEffectRecipe);
};

const schemaAllowsNull = (schema: Schema): boolean =>
  Array.isArray(schema.anyOf) &&
  schema.anyOf.some(
    (branch) =>
      branch !== null &&
      typeof branch === "object" &&
      (branch as Record<string, unknown>).type === "null",
  );

const collectSameAuditModes = (
  destination: SameAuditRecoveryMode[],
  kind: string,
  fields: SchemaMap,
): void => {
  for (const [recipeField, schema] of Object.entries(fields)) {
    if (!schemaContainsEffectRecipe(schema)) continue;
    destination.push({ kind, recipeField, optional: schemaAllowsNull(schema) });
  }
};

type RecoveryPredecessorClass =
  | "NonJournal"
  | "ObservedJournal"
  | "CopyOnlyObservedOrDependent"
  | "RequiredSameAuditRecipe"
  | "OptionalSameAuditOrNonJournal"
  | "OptionalSameAuditOrObservedAudit";

const targetDefinitions: Schema[] = [];
const targetSameAuditModes: SameAuditRecoveryMode[] = [];
const operationSameAuditModes: SameAuditRecoveryMode[] = [];
const recoveryPredecessorClasses = new Map<string, RecoveryPredecessorClass>();
const classifyRecoveryPredecessor = (
  kind: string,
  fields: SchemaMap,
): void => {
  const recipe = targetSameAuditModes.find((mode) => mode.kind === kind);
  let predecessorClass: RecoveryPredecessorClass;
  if (recipe !== undefined) {
    predecessorClass = recipe.optional
      ? "auditReceipt" in fields
        ? "OptionalSameAuditOrObservedAudit"
        : "OptionalSameAuditOrNonJournal"
      : "RequiredSameAuditRecipe";
  } else if (
    "historicalAppendExpectation" in fields &&
    "dependentAppendExpectation" in fields
  ) {
    predecessorClass = "CopyOnlyObservedOrDependent";
  } else if (
    "appendExpectation" in fields &&
    fields.appendExpectation?.type !== "null"
  ) {
    predecessorClass = "ObservedJournal";
  } else {
    predecessorClass = "NonJournal";
  }
  if (recoveryPredecessorClasses.has(kind))
    throw new Error(`duplicate recovery predecessor classification for ${kind}`);
  recoveryPredecessorClasses.set(kind, predecessorClass);
};
const defineTarget = (
  name: string,
  tag: string,
  kind: string,
  fields: SchemaMap,
  constraints: Schema[] = [],
): void => {
  collectSameAuditModes(targetSameAuditModes, kind, fields);
  classifyRecoveryPredecessor(kind, fields);
  const target = obj({
    schemaVersion: c(N),
    tag: c(tag),
    kind: c(kind),
    ...fields,
  });
  add(name, constraints.length === 0 ? target : { ...target, allOf: constraints });
  targetDefinitions.push(ref(name));
};

const recipeFor = (kind: string, payloadSchemaVersion: string): Schema =>
  effectAuditAppendRecipe(c(kind), c(payloadSchemaVersion));

defineTarget("OrphanTemporaryTarget", "OrphanTemporaryTarget", "ReconcileOrphanTemporary", {
  sourceDirectory: ref("ObservedDirectoryIdentity"),
  validation: ref("TemporaryValidation"),
  publicationDestination: nullable(ref("ContentDestinationIdentity")),
  quarantineDestination: nullable(ref("ContentDestinationIdentity")),
});
defineTarget("UnreferencedT0Target", "UnreferencedT0Target", "RetainUnreferencedT0", {
  bundleEntry: ref("DirectoryEntryIdentity"),
  bundleBytes: ref("CanonicalBytes"),
  armT0PublicationReceipt: ref("ArmT0PublicationReceipt"),
  responseScriptIdentity: ref("ResponseScriptIdentity"),
  sourceReferenceStatus: c("Unreferenced"),
});
defineTarget("CompletePreparedT1Target", "CompletePreparedT1Target", "CompletePreparedT1", {
  preparedIdentity: ref("PreparedCommandRecoveryIdentity"),
  appendExpectation: ref("JournalAppendExpectation"),
});
defineTarget("AbandonPreparedCommandTarget", "AbandonPreparedCommandTarget", "AbandonPreparedCommand", {
  preparedIdentity: ref("PreparedCommandRecoveryIdentity"),
  acceptControlCommandRequestBytes: ref("CanonicalBytes"),
  abandonmentResultBytes: ref("CanonicalBytes"),
  abandonmentReason: en(
    "ReceiverIncarnationChanged",
    "ProcessActivationChanged",
    "FreshnessExpired",
    "AdmissionHeadChanged",
    "PriorEpisodeChanged",
    "ArmBundleChanged",
  ),
  effectAuditAppendRecipe: recipeFor(
    "AbandonPreparedCommand",
    "chaos.aimock-command-preparation-abandoned/v1",
  ),
});
defineTarget("RepairCommandCommittedT2Target", "RepairCommandCommittedT2Target", "RepairCommandCommittedT2", {
  preparedIdentity: ref("PreparedCommandRecoveryIdentity"),
  historicalAppliedT1: nullable(ref("AppliedT1RecoveryIdentity")),
  t1Dependency: nullable(ref("PlannedRepairDependency")),
  historicalAppendExpectation: nullable(ref("JournalAppendExpectation")),
  dependentAppendExpectation: nullable(ref("DependentJournalAppendExpectation")),
});
defineTarget("RepairAttestationStoredT3Target", "RepairAttestationStoredT3Target", "RepairAttestationStoredT3", {
  preparedIdentity: ref("PreparedCommandRecoveryIdentity"),
  historicalCommittedT2: nullable(ref("CommittedT2RecoveryIdentity")),
  t2Dependency: nullable(ref("PlannedRepairDependency")),
  historicalAppendExpectation: nullable(ref("JournalAppendExpectation")),
  dependentAppendExpectation: nullable(ref("DependentJournalAppendExpectation")),
});
defineTarget("PreDeliveryEpisodeTarget", "PreDeliveryEpisodeTarget", "TerminalizePreDeliveryEpisode", {
  actionId: ID,
  episode: POSINT,
  currentState: en("Armed", "Held", "ReleaseAuthorized"),
  currentStateReceipt: ref("StoreAppendReceipt"),
  handlerAttempts: arr(ref("HandlerAttemptIdentity")),
  providerRequestIdentitySha256: nullable(SHA),
  armCommandBundleSha256: SHA,
  armT0PublicationReceipt: ref("ArmT0PublicationReceipt"),
  oldWriterEvidence: ref("OldWriterEvidence"),
  appendExpectation: ref("JournalAppendExpectation"),
});
defineTarget("AuthorizedAbortCrashTarget", "AuthorizedAbortCrashTarget", "TerminalizeAuthorizedAbortCrash", {
  actionId: ID,
  episode: POSINT,
  currentState: c("AbortAuthorized"),
  currentStateReceipt: ref("StoreAppendReceipt"),
  acceptedAbortIdentity: ref("AcceptedAbortIdentity"),
  abortHandlerIdentity: ref("AbortHandlerIdentity"),
  oldWriterEvidence: ref("OldWriterEvidence"),
  appendExpectation: ref("JournalAppendExpectation"),
});
defineTarget("DeliveryStartedRecoveryTarget", "DeliveryStartedRecoveryTarget", "TerminalizeDeliveryAmbiguous", {
  actionId: ID,
  episode: POSINT,
  currentState: c("DeliveryStarted"),
  currentStateReceipt: ref("StoreAppendReceipt"),
  deliveryAttempt: ATTEMPT,
  deliveryWatermarkReceipt: ref("StoreAppendReceipt"),
  handlerAttempts: arr(ref("HandlerAttemptIdentity")),
  providerRequestIdentitySha256: SHA,
  armCommandBundleSha256: SHA,
  armT0PublicationReceipt: ref("ArmT0PublicationReceipt"),
  oldWriterEvidence: ref("OldWriterEvidence"),
  appendExpectation: ref("JournalAppendExpectation"),
});
defineTarget(
  "CloseHandlerAttemptTarget",
  "CloseHandlerAttemptTarget",
  "CloseHandlerAttempt",
  {
    actionId: ID,
    episode: POSINT,
    terminalReceipt: ref("StoreAppendReceipt"),
    attemptIdentity: ref("HandlerAttemptIdentity"),
    closureSource: one(
      ref("LiveHandlerClosedEvidence"),
      ref("EnrolledClientDeathEvidence"),
    ),
    effectAuditAppendRecipe: one(
      recipeFor("CloseHandlerAttempt", "chaos.aimock-handler-closed/v3"),
      recipeFor(
        "CloseHandlerAttempt",
        "chaos.aimock-client-death-attested/v1",
      ),
    ),
  },
  [
    {
      if: {
        type: "object",
        required: ["closureSource"],
        properties: {
          closureSource: {
            type: "object",
            required: ["tag"],
            properties: { tag: c("LiveHandlerClosedEvidence") },
          },
        },
      },
      then: {
        type: "object",
        required: ["effectAuditAppendRecipe"],
        properties: {
          effectAuditAppendRecipe: recipeFor(
            "CloseHandlerAttempt",
            "chaos.aimock-handler-closed/v3",
          ),
        },
      },
    },
    {
      if: {
        type: "object",
        required: ["closureSource"],
        properties: {
          closureSource: {
            type: "object",
            required: ["tag"],
            properties: { tag: c("EnrolledClientDeathEvidence") },
          },
        },
      },
      then: {
        type: "object",
        required: ["effectAuditAppendRecipe"],
        properties: {
          effectAuditAppendRecipe: recipeFor(
            "CloseHandlerAttempt",
            "chaos.aimock-client-death-attested/v1",
          ),
        },
      },
    },
  ],
);
defineTarget("AppendEpisodeBoundaryTarget", "AppendEpisodeBoundaryTarget", "AppendEpisodeBoundary", {
  actionId: ID,
  episode: POSINT,
  terminalState: TERMINAL_STATE,
  terminalCause: TERMINAL_CAUSE,
  terminalReceipt: ref("StoreAppendReceipt"),
  closureReceiptVector: arr(ref("StoreAppendReceipt")),
  closureReceiptVectorDigest: SHA,
  closureReceiptCount: U64,
  retainedSummarySha256: SHA,
  appendExpectation: ref("JournalAppendExpectation"),
});
defineTarget("IngressBodyTarget", "IngressBodyTarget", "ReconcileIngressBody", {
  contentDestination: ref("ContentDestinationIdentity"),
  expectedBodyIdentity: ref("ContentIdentity"),
  auditReferenceReceipts: ref("ReferenceReceiptVector"),
  episodeReferenceReceipts: ref("ReferenceReceiptVector"),
  quarantineDestination: ref("ContentDestinationIdentity"),
});
defineTarget("IngressAuditReferenceTarget", "IngressAuditReferenceTarget", "ReconcileIngressAuditReference", {
  bodyEntry: ref("DirectoryEntryIdentity"),
  bodyIdentity: ref("ContentIdentity"),
  auditReferenceReceipts: ref("ReferenceReceiptVector"),
  episodeReferenceReceipts: ref("ReferenceReceiptVector"),
  missingDirection: en("None", "BodyToAudit", "AuditToEpisode"),
  reconstructedReferenceRecipe: nullable(
    recipeFor(
      "ReconcileIngressAuditReference",
      "chaos.aimock-ingress-audit-reference/v1",
    ),
  ),
  quarantineDestination: ref("ContentDestinationIdentity"),
});
defineTarget("RejectedNonceBurnTarget", "RejectedNonceBurnTarget", "ReconcileRejectedNonceBurn", {
  nonce: HEX32,
  authenticatedRequestBytes: ref("CanonicalBytes"),
  rejectionResultBytes: ref("CanonicalBytes"),
  rejectionResultStatus: c("Rejected"),
  auditReceipt: nullable(ref("StoreAppendReceipt")),
  effectAuditAppendRecipe: nullable(
    recipeFor(
      "ReconcileRejectedNonceBurn",
      "chaos.aimock-command-rejected/v3",
    ),
  ),
  conflictSemantics: c("SameBytesExactResultDifferentBytesConflict"),
});
defineTarget(
  "AbandonedNonceReservationTarget",
  "AbandonedNonceReservationTarget",
  "ReconcileAbandonedNonceReservation",
  {
    nonce: HEX32,
    preparationId: HEX32,
    authenticatedRequestBytes: ref("CanonicalBytes"),
    abandonmentResultBytes: ref("CanonicalBytes"),
    abandonmentResultStatus: c("PreparationAbandoned"),
    auditReceipt: nullable(ref("StoreAppendReceipt")),
    effectAuditAppendRecipe: nullable(
      recipeFor(
        "ReconcileAbandonedNonceReservation",
        "chaos.aimock-command-preparation-abandoned/v1",
      ),
    ),
    conflictSemantics: c(
      "SameBytesExactResultDifferentBytesConflictFreshNonceRetry",
    ),
  },
);
defineTarget(
  "IncompleteRecoveryArtifactTarget",
  "IncompleteRecoveryArtifactTarget",
  "ReconcileIncompleteRecoveryArtifact",
  {
    historicalPlanId: HEX32,
    historicalRecoveryPlanReceipt: ref("StoreAppendReceipt"),
    historicalRepairId: HEX32,
    historicalKind: K,
    historicalPhase: RECOVERY_PHASE,
    historicalIntentReceipt: nullable(ref("StoreAppendReceipt")),
    historicalEffect: nullable(ref("HistoricalEffectReceipt")),
    historicalCompletionReceipt: nullable(ref("StoreAppendReceipt")),
    historicalCompletionResultTag: nullable(en("Applied", "NoOp")),
    historicalInventoryReceipts: arr(ref("StoreAppendReceipt")),
    historicalAuditHead: ref("JournalHeadBinding"),
    proofReason: nullable(
      en("AlreadyAtExactDisposition", "ContentAddressedTargetAlreadyDurable"),
    ),
    reconciliationAppendRecipe: recipeFor(
      "ReconcileIncompleteRecoveryArtifact",
      "chaos.aimock-historical-recovery-reconciled/v1",
    ),
  },
);
defineTarget(
  "AuthorityPrerequisiteTarget",
  "AuthorityPrerequisiteTarget",
  "ReconcileAuthorityPrerequisite",
  {
    prerequisite: ref("AuthorityPrerequisiteEvidence"),
    authorityPriorReceipt: ref("StoreAppendReceipt"),
    authorityPriorHead: ref("JournalHeadBinding"),
    appendExpectation: nul,
  },
);
add("RecoveryTarget", one(...targetDefinitions));

const dispositionTags: Record<string, string[]> = {
  ReconcileOrphanTemporary: [
    "PublishExactTemporaryContent",
    "RemoveTemporaryAfterExactDestinationProof",
    "QuarantineBoundedInvalidTemporary",
  ],
  RetainUnreferencedT0: ["UnreferencedT0Retained"],
  CompletePreparedT1: ["ExactPreparedT1Completed"],
  AbandonPreparedCommand: ["ExactPreparationAbandonedAndConflictReserved"],
  RepairCommandCommittedT2: ["ExactHistoricalT2Copied"],
  RepairAttestationStoredT3: ["ExactHistoricalT3Copied"],
  TerminalizePreDeliveryEpisode: ["AbandonedCrashRecoveredBeforeDelivery"],
  TerminalizeAuthorizedAbortCrash: [
    "AbandonedCrashRecoveredBeforeAbortTerminal",
  ],
  TerminalizeDeliveryAmbiguous: [
    "DeliveryAmbiguousCrashRecoveredAfterDeliveryStarted",
  ],
  CloseHandlerAttempt: [
    "ExactHandlerClosedEvidenceRecorded",
    "ExactClientDeathAttestedEvidenceRecorded",
  ],
  AppendEpisodeBoundary: ["EpisodeBoundaryAppendedAfterAllClosures"],
  ReconcileIngressBody: [
    "ExactIngressBodyRetained",
    "ContradictoryIngressBodyQuarantined",
  ],
  ReconcileIngressAuditReference: [
    "ExactIngressReferencesVerified",
    "ExactAuthenticatedIngressReferenceAppended",
    "ContradictoryIngressReferenceQuarantined",
  ],
  ReconcileRejectedNonceBurn: [
    "ExactRejectedNonceBurnVerified",
    "ExactRejectedNonceBurnAppended",
  ],
  ReconcileAbandonedNonceReservation: [
    "ExactAbandonedNonceReservationVerified",
    "ExactAbandonedNonceReservationAppended",
  ],
  ReconcileIncompleteRecoveryArtifact: [
    "HistoricalNoOpProven",
    "HistoricalEffectReconciled",
  ],
  ReconcileAuthorityPrerequisite: [
    "AuthorityPrerequisiteVerifiedExistingExact",
  ],
};
const recoveryDisposition = (kind: string, tag: string): Schema =>
  obj({ schemaVersion: c(N), tag: c(tag), kind: c(kind) });
const dispositions: Schema[] = [];
for (const [kind, tags] of Object.entries(dispositionTags)) {
  for (const tag of tags) dispositions.push(recoveryDisposition(kind, tag));
}
add("RecoveryDisposition", one(...dispositions));

const operation = (
  tag: string,
  kind: string,
  targetName: string,
  fields: SchemaMap,
): Schema => {
  collectSameAuditModes(operationSameAuditModes, kind, fields);
  return obj({
    schemaVersion: c(N),
    tag: c(tag),
    kind: c(kind),
    targetIdentity: ref(targetName),
    intendedLegalDisposition: ref("RecoveryDisposition"),
    ...fields,
  });
};

const operations: Schema[] = [
  operation(
    "ReconcileOrphanTemporaryOperation",
    "ReconcileOrphanTemporary",
    "OrphanTemporaryTarget",
    {
      effectClass: c("FilesystemMutation"),
      requiredFsyncPlan: arr(ref("FsyncRequirement")),
    },
  ),
  operation(
    "RetainUnreferencedT0Operation",
    "RetainUnreferencedT0",
    "UnreferencedT0Target",
    { effectClass: c("VerifyOnly"), requiredFsyncPlan: EMPTY_FSYNC_PLAN },
  ),
  operation(
    "CompletePreparedT1Operation",
    "CompletePreparedT1",
    "CompletePreparedT1Target",
    {
      resolvedDependency: nul,
      effectClass: c("JournalAppend"),
      appendExpectation: ref("JournalAppendExpectation"),
      requiredFsyncPlan: EMPTY_FSYNC_PLAN,
    },
  ),
  operation(
    "AbandonPreparedCommandOperation",
    "AbandonPreparedCommand",
    "AbandonPreparedCommandTarget",
    {
      effectClass: c("JournalAppend"),
      effectAuditAppendRecipe: recipeFor(
        "AbandonPreparedCommand",
        "chaos.aimock-command-preparation-abandoned/v1",
      ),
      requiredFsyncPlan: EMPTY_FSYNC_PLAN,
    },
  ),
  operation(
    "RepairCommandCommittedT2Operation",
    "RepairCommandCommittedT2",
    "RepairCommandCommittedT2Target",
    {
      resolvedDependency: nullable(ref("ResolvedRepairDependency")),
      appliedT1Identity: ref("AppliedT1RecoveryIdentity"),
      appendExpectation: nullable(ref("JournalAppendExpectation")),
      resolvedAppendExpectation: nullable(
        ref("ResolvedJournalAppendExpectation"),
      ),
      effectClass: c("JournalAppendCopyOnly"),
      requiredFsyncPlan: EMPTY_FSYNC_PLAN,
    },
  ),
  operation(
    "RepairAttestationStoredT3Operation",
    "RepairAttestationStoredT3",
    "RepairAttestationStoredT3Target",
    {
      resolvedDependency: nullable(ref("ResolvedRepairDependency")),
      committedT2Identity: ref("CommittedT2RecoveryIdentity"),
      appendExpectation: nullable(ref("JournalAppendExpectation")),
      resolvedAppendExpectation: nullable(
        ref("ResolvedJournalAppendExpectation"),
      ),
      effectClass: c("JournalAppendCopyOnly"),
      requiredFsyncPlan: EMPTY_FSYNC_PLAN,
    },
  ),
  operation(
    "TerminalizePreDeliveryEpisodeOperation",
    "TerminalizePreDeliveryEpisode",
    "PreDeliveryEpisodeTarget",
    {
      resultingState: c("Abandoned"),
      terminalCause: c("CrashRecoveredBeforeDelivery"),
      effectClass: c("JournalAppend"),
      appendExpectation: ref("JournalAppendExpectation"),
      requiredFsyncPlan: EMPTY_FSYNC_PLAN,
    },
  ),
  operation(
    "TerminalizeAuthorizedAbortCrashOperation",
    "TerminalizeAuthorizedAbortCrash",
    "AuthorizedAbortCrashTarget",
    {
      resultingState: c("Abandoned"),
      terminalCause: c("CrashRecoveredBeforeAbortTerminal"),
      forbidAborted: c(true),
      forbidCompleteAuthorizedAbortFact: c(true),
      effectClass: c("JournalAppend"),
      appendExpectation: ref("JournalAppendExpectation"),
      requiredFsyncPlan: EMPTY_FSYNC_PLAN,
    },
  ),
  operation(
    "TerminalizeDeliveryAmbiguousOperation",
    "TerminalizeDeliveryAmbiguous",
    "DeliveryStartedRecoveryTarget",
    {
      resultingState: c("DeliveryAmbiguous"),
      terminalCause: c("CrashRecoveredAfterDeliveryStarted"),
      forbidRedelivery: c(true),
      effectClass: c("JournalAppend"),
      appendExpectation: ref("JournalAppendExpectation"),
      requiredFsyncPlan: EMPTY_FSYNC_PLAN,
    },
  ),
  operation(
    "CloseHandlerAttemptOperation",
    "CloseHandlerAttempt",
    "CloseHandlerAttemptTarget",
    {
      closureChannel: c("Audit"),
      effectClass: c("JournalAppend"),
      effectAuditAppendRecipe: one(
        recipeFor(
          "CloseHandlerAttempt",
          "chaos.aimock-handler-closed/v3",
        ),
        recipeFor(
          "CloseHandlerAttempt",
          "chaos.aimock-client-death-attested/v1",
        ),
      ),
      requiredFsyncPlan: EMPTY_FSYNC_PLAN,
    },
  ),
  operation(
    "AppendEpisodeBoundaryOperation",
    "AppendEpisodeBoundary",
    "AppendEpisodeBoundaryTarget",
    {
      effectClass: c("JournalAppend"),
      appendExpectation: ref("JournalAppendExpectation"),
      requiredFsyncPlan: EMPTY_FSYNC_PLAN,
    },
  ),
  operation(
    "ReconcileIngressBodyOperation",
    "ReconcileIngressBody",
    "IngressBodyTarget",
    {
      effectClass: en("VerifyOnly", "FilesystemMutation"),
      requiredFsyncPlan: arr(ref("FsyncRequirement")),
    },
  ),
  operation(
    "ReconcileIngressAuditReferenceOperation",
    "ReconcileIngressAuditReference",
    "IngressAuditReferenceTarget",
    {
      effectClass: en("VerifyOnly", "JournalAppend", "FilesystemMutation"),
      reconstructedReferenceRecipe: nullable(
        recipeFor(
          "ReconcileIngressAuditReference",
          "chaos.aimock-ingress-audit-reference/v1",
        ),
      ),
      requiredFsyncPlan: arr(ref("FsyncRequirement")),
    },
  ),
  operation(
    "ReconcileRejectedNonceBurnOperation",
    "ReconcileRejectedNonceBurn",
    "RejectedNonceBurnTarget",
    {
      effectClass: en("VerifyOnly", "JournalAppend"),
      effectAuditAppendRecipe: nullable(
        recipeFor(
          "ReconcileRejectedNonceBurn",
          "chaos.aimock-command-rejected/v3",
        ),
      ),
      requiredFsyncPlan: EMPTY_FSYNC_PLAN,
    },
  ),
  operation(
    "ReconcileAbandonedNonceReservationOperation",
    "ReconcileAbandonedNonceReservation",
    "AbandonedNonceReservationTarget",
    {
      effectClass: en("VerifyOnly", "JournalAppend"),
      effectAuditAppendRecipe: nullable(
        recipeFor(
          "ReconcileAbandonedNonceReservation",
          "chaos.aimock-command-preparation-abandoned/v1",
        ),
      ),
      requiredFsyncPlan: EMPTY_FSYNC_PLAN,
    },
  ),
  operation(
    "ReconcileIncompleteRecoveryArtifactOperation",
    "ReconcileIncompleteRecoveryArtifact",
    "IncompleteRecoveryArtifactTarget",
    {
      newRecoveryPlanReceipt: ref("StoreAppendReceipt"),
      proofReason: nullable(
        en("AlreadyAtExactDisposition", "ContentAddressedTargetAlreadyDurable"),
      ),
      reconciliationAppendRecipe: recipeFor(
        "ReconcileIncompleteRecoveryArtifact",
        "chaos.aimock-historical-recovery-reconciled/v1",
      ),
      effectClass: c("JournalAppend"),
      requiredFsyncPlan: EMPTY_FSYNC_PLAN,
    },
  ),
  operation(
    "ReconcileAuthorityPrerequisiteOperation",
    "ReconcileAuthorityPrerequisite",
    "AuthorityPrerequisiteTarget",
    {
      effectClass: c("VerifyOnly"),
      appendExpectation: nul,
      forbidSigning: c(true),
      forbidKeyCreation: c(true),
      forbidTokenCreation: c(true),
      requiredFsyncPlan: EMPTY_FSYNC_PLAN,
    },
  ),
];
add("RecoveryOperation", one(...operations));

const sameAuditModeKey = (mode: SameAuditRecoveryMode): string =>
  `${mode.kind}:${mode.recipeField}:${mode.optional ? "optional" : "required"}`;
const sortedTargetModes = [...targetSameAuditModes].sort((left, right) =>
  sameAuditModeKey(left).localeCompare(sameAuditModeKey(right)),
);
const sortedOperationModes = [...operationSameAuditModes].sort((left, right) =>
  sameAuditModeKey(left).localeCompare(sameAuditModeKey(right)),
);
if (JSON.stringify(sortedTargetModes) !== JSON.stringify(sortedOperationModes))
  throw new Error("same-audit target and operation recipe registries differ");

export const SAME_AUDIT_RECOVERY_MODES = sortedTargetModes;
export const RECOVERY_SEMANTIC_CLASSIFICATIONS = RECOVERY_KINDS.map((kind) => {
  const predecessorClass = recoveryPredecessorClasses.get(kind);
  if (predecessorClass === undefined)
    throw new Error(`missing recovery predecessor classification for ${kind}`);
  return { kind, predecessorClass };
});
const prerequisiteBase=(tag:string,fields:SchemaMap):Schema=>obj({schemaVersion:c(N),tag:c(tag),prerequisiteKind:c(tag),volumeGeneration:PU64,volumeEnrollmentHeadDigest:SHA,...fields});
add("AuthorityPrerequisiteEvidence",one(
 prerequisiteBase("SignedVolumeHeadAcknowledgement",{signedVolumeHeadBytes:ref("CanonicalBytes"),signedVolumeHeadSha256:SHA,authorityReceipt:ref("StoreAppendReceipt")}),
 prerequisiteBase("NoPriorEnrollmentProof",{exactProofBytes:ref("CanonicalBytes"),proofSha256:SHA,authorityReceipt:ref("StoreAppendReceipt")}),
 prerequisiteBase("ReceiverSuperseded",{supersessionBytes:ref("CanonicalBytes"),supersessionSha256:SHA,authorityReceipt:ref("StoreAppendReceipt")}),
 prerequisiteBase("OldActivationRevocation",{revocation:ref("BoundSignedArtifact")}),
 prerequisiteBase("OldSidecarDeath",{component:ref("BoundReceiverSupersessionComponent")}),
 prerequisiteBase("OldBunDeath",{component:ref("BoundReceiverSupersessionComponent")}),
 prerequisiteBase("ReceiverLockRelease",{component:ref("BoundReceiverSupersessionComponent")}),
 prerequisiteBase("NewReceiverEnrollment",{enrollment:ref("BoundSignedArtifact")}),
 prerequisiteBase("NewProcessActivation",{activation:ref("BoundSignedArtifact")}),
 prerequisiteBase("CurrentFreshnessHead",{freshness:ref("BoundSignedArtifact")}),
 prerequisiteBase("CurrentAdmissionHead",{admission:ref("VerifiedEadAdmissionBinding"),acknowledgementRecordKind:en("ProcessActivation","FreshnessHead"),authorityAcknowledgementReceipt:ref("StoreAppendReceipt")}),
 prerequisiteBase("CurrentVolumeEnrollment",{signedVolumeHeadBytes:ref("CanonicalBytes"),signedVolumeHeadSha256:SHA,authorityAcknowledgementReceipt:ref("StoreAppendReceipt")})
));
const nullGenericPreconditions: Schema = {
  type: "object",
  properties: {
    expectedPriorReceipt: nul,
    plannedDependency: nul,
    expectedHead: nul,
  },
};
const sameAuditPreconditionMatrix: Schema[] = SAME_AUDIT_RECOVERY_MODES.map(
  (mode) => {
    const properties: SchemaMap = { kind: c(mode.kind) };
    const required = ["kind"];
    if (mode.optional) {
      properties.targetIdentity = {
        type: "object",
        required: [mode.recipeField],
        properties: { [mode.recipeField]: { type: "object" } },
      };
      required.push("targetIdentity");
    }
    return {
      if: { type: "object", required, properties },
      then: nullGenericPreconditions,
    };
  },
);
const recoveryPlanElement = obj({
  schemaVersion: c(N),
  tag: c("RecoveryPlanElement"),
  repairId: HEX32,
  kind: K,
  targetIdentity: ref("RecoveryTarget"),
  expectedPriorReceipt: nullable(ref("StoreAppendReceipt")),
  plannedDependency: nullable(ref("PlannedRepairDependency")),
  expectedHead: nullable(ref("JournalHeadBinding")),
  observedTargetBytesSha256: nullable(SHA),
  intendedLegalDisposition: ref("RecoveryDisposition"),
});
add("RecoveryPlanElement", {
  ...recoveryPlanElement,
  allOf: sameAuditPreconditionMatrix,
});
add("JournalAppliedEffectReceipt",obj({schemaVersion:c(N),tag:c("JournalAppliedEffectReceipt"),appendExpectation:one(ref("JournalAppendExpectation"),ref("ResolvedJournalAppendExpectation")),storeAppendReceipt:ref("StoreAppendReceipt")}));
add("QuarantineProof",obj({schemaVersion:c(N),tag:c("QuarantineProof"),sourceEntry:ref("DirectoryEntryIdentity"),quarantineEntry:ref("DirectoryEntryIdentity"),contentIdentity:ref("ContentIdentity"),fsyncOperationSequences:arr(PU64)}));
add("FilesystemAppliedEffectReceipt",obj({schemaVersion:c(N),tag:c("FilesystemAppliedEffectReceipt"),preEntries:arr(ref("DirectoryEntryIdentity")),postEntries:arr(ref("DirectoryEntryIdentity")),quarantineProof:nullable(ref("QuarantineProof")),requiredFsyncReceiptVectorSha256:SHA,effectSha256:SHA}));
add("AppliedEffectReceipt",one(ref("JournalAppliedEffectReceipt"),ref("FilesystemAppliedEffectReceipt")));
add("AppliedCompletion",obj({schemaVersion:c(N),tag:c("Applied"),resultingReceipt:ref("AppliedEffectReceipt"),resultingDisposition:ref("RecoveryDisposition"),requiredFsyncReceiptVector:ref("RequiredFsyncReceiptVector")}));
add("NoOpCompletion",obj({schemaVersion:c(N),tag:c("NoOp"),priorTargetReceipt:nullable(ref("StoreAppendReceipt")),priorTargetDigest:nullable(SHA),priorTargetHead:nullable(ref("JournalHeadBinding")),intendedDisposition:ref("RecoveryDisposition"),proofReason:en("AlreadyAtExactDisposition","ContentAddressedTargetAlreadyDurable")}));
add("PreRecoveryPhysicalInventoryItem",obj({schemaVersion:c(N),tag:c("PreRecoveryPhysicalInventoryItem"),relPath:ref("CanonicalBytes"),directoryEntryIdentity:ref("DirectoryEntryIdentity"),contentIdentity:ref("ContentIdentity")}));
add("PreRecoveryJournalInventoryItem",obj({schemaVersion:c(N),tag:c("PreRecoveryJournalInventoryItem"),position:PU64,receiptDigest:SHA,payloadDigest:SHA}));
const preRecoveryHeads:Schema={type:"array",items:ref("JournalHeadBinding"),minItems:3,maxItems:3};
const preRecoveryPreimageBase=(tag:string,category:string,items:Schema,physical=false):Schema=>obj({schemaVersion:c(N),tag:c(tag),category:c(category),volumeGeneration:PU64,volumeEnrollmentHeadDigest:SHA,preRecoveryHeads, ...(physical?{directoryIdentity:ref("ObservedDirectoryIdentity")}:{}) ,items:arr(items),itemCount:U64,vectorDigest:SHA});
add("PreRecoveryImmutableBundlesInventoryRootPreimage",preRecoveryPreimageBase("PreRecoveryImmutableBundlesInventoryRootPreimage","ImmutableBundles",ref("PreRecoveryPhysicalInventoryItem"),true));
add("PreRecoveryIngressBodiesInventoryRootPreimage",preRecoveryPreimageBase("PreRecoveryIngressBodiesInventoryRootPreimage","IngressBodies",ref("PreRecoveryPhysicalInventoryItem"),true));
add("PreRecoveryHandlerClosuresInventoryRootPreimage",preRecoveryPreimageBase("PreRecoveryHandlerClosuresInventoryRootPreimage","HandlerClosures",ref("PreRecoveryJournalInventoryItem")));
add("PreRecoveryEpisodeBoundariesInventoryRootPreimage",preRecoveryPreimageBase("PreRecoveryEpisodeBoundariesInventoryRootPreimage","EpisodeBoundaries",ref("PreRecoveryJournalInventoryItem")));
add("PreRecoveryInventoryRootPreimage",one(ref("PreRecoveryImmutableBundlesInventoryRootPreimage"),ref("PreRecoveryIngressBodiesInventoryRootPreimage"),ref("PreRecoveryHandlerClosuresInventoryRootPreimage"),ref("PreRecoveryEpisodeBoundariesInventoryRootPreimage")));
add("ImmutableBundleInventoryItem",obj({schemaVersion:c(N),tag:c("ImmutableBundleInventoryItem"),bundleContentIdentity:ref("ContentIdentity"),bundleFileIdentity:ref("ObservedFileIdentity"),armT0PublicationReceipt:ref("ArmT0PublicationReceipt"),responseScriptIdentity:ref("ResponseScriptIdentity"),sourceT0Receipt:nullable(ref("StoreAppendReceipt")),referenceStatus:en("ReferencedByAcceptedArm","Unreferenced"),legalDisposition:en("ReferencedT0Retained","UnreferencedT0Retained")}));
add("IngressBodyInventoryItem",obj({schemaVersion:c(N),tag:c("IngressBodyInventoryItem"),bodyContentIdentity:ref("ContentIdentity"),bodyFileIdentity:ref("ObservedFileIdentity"),auditReferenceReceipts:ref("ReferenceReceiptVector"),episodeReferenceReceipts:ref("ReferenceReceiptVector"),legalDisposition:en("ReferencedIngressBodyRetained","UnreferencedIngressBodyRetained","ContradictoryIngressBodyQuarantined")}));
add("HandlerClosureInventoryItem",obj({schemaVersion:c(N),tag:c("HandlerClosureInventoryItem"),actionId:ID,episode:POSINT,attempt:ATTEMPT,handlerId:ID,handlerIncarnationId:ID,sourceKind:en("HandlerClosed","ClientDeathAttested"),proofSha256:SHA,payloadByteLength:U64,payloadSha256:SHA,auditReceipt:ref("StoreAppendReceipt"),terminalReceipt:ref("StoreAppendReceipt"),legalDisposition:en("ClosedByExactHandlerClosed","ClosedByExactClientDeathAttested")}));
add("EpisodeBoundaryInventoryItem",obj({schemaVersion:c(N),tag:c("EpisodeBoundaryInventoryItem"),actionId:ID,episode:POSINT,terminalReceipt:ref("StoreAppendReceipt"),closureReceiptVector:arr(ref("StoreAppendReceipt")),closureReceiptVectorDigest:SHA,closureReceiptCount:U64,payloadByteLength:U64,payloadSha256:SHA,boundaryReceipt:ref("StoreAppendReceipt"),retainedSummarySha256:SHA,legalDisposition:c("BoundaryDurableAfterAllClosures")}));
add("InventoryItem",one(ref("ImmutableBundleInventoryItem"),ref("IngressBodyInventoryItem"),ref("HandlerClosureInventoryItem"),ref("EpisodeBoundaryInventoryItem")));
add("SourceJournalPrefixHeads",obj({schemaVersion:c(N),tag:c("SourceJournalPrefixHeads"),authority:ref("StoreAppendReceipt"),episodes:nullable(ref("StoreAppendReceipt")),commands:nullable(ref("StoreAppendReceipt")),audit:ref("StoreAppendReceipt")}));
add("AuthorityPrerequisiteVectorEntry",obj({schemaVersion:c(N),tag:c("AuthorityPrerequisiteVectorEntry"),prerequisite:ref("AuthorityPrerequisiteEvidence"),authorityReceipt:nullable(ref("StoreAppendReceipt")),evidenceReceipt:nullable(ref("StoreAppendReceipt")),disposition:c("VerifiedExistingExact")}));
add("TerminalSummaryEntry",obj({schemaVersion:c(N),tag:c("TerminalSummaryEntry"),actionId:ID,episode:POSINT,terminalState:TERMINAL_STATE,terminalCause:TERMINAL_CAUSE,terminalReceipt:ref("StoreAppendReceipt"),attemptCount:U64}));
add("HandlerSummaryEntry",obj({schemaVersion:c(N),tag:c("HandlerSummaryEntry"),actionId:ID,episode:POSINT,attempt:ATTEMPT,handlerId:ID,handlerIncarnationId:ID,sourceKind:en("HandlerClosed","ClientDeathAttested"),closureOrDeathReceipt:ref("StoreAppendReceipt"),proofSha256:SHA,terminalReceipt:ref("StoreAppendReceipt")}));
add("EpisodeBoundarySummaryEntry",obj({schemaVersion:c(N),tag:c("EpisodeBoundarySummaryEntry"),actionId:ID,episode:POSINT,terminalReceipt:ref("StoreAppendReceipt"),coveredClosureReceipts:arr(ref("StoreAppendReceipt")),coveredClosureVectorDigest:SHA,coveredClosureCount:U64,boundaryReceipt:ref("StoreAppendReceipt"),retainedSummarySha256:SHA}));
add("OrderedRepairCompletionEntry",obj({schemaVersion:c(N),tag:c("OrderedRepairCompletionEntry"),repairId:HEX32,repairIntentReceipt:ref("StoreAppendReceipt"),repairCompletionReceipt:ref("StoreAppendReceipt"),resultingDisposition:ref("RecoveryDisposition")}));
const historicalNoOpDisposition = recoveryDisposition(
  "ReconcileIncompleteRecoveryArtifact",
  "HistoricalNoOpProven",
);
const historicalEffectDisposition = recoveryDisposition(
  "ReconcileIncompleteRecoveryArtifact",
  "HistoricalEffectReconciled",
);
const historicalProofReason = en(
  "AlreadyAtExactDisposition",
  "ContentAddressedTargetAlreadyDurable",
);
const emptyHistoricalInventories: Schema = {
  ...arr(ref("StoreAppendReceipt")),
  maxItems: 0,
};
const completedHistoricalInventories: Schema = {
  ...arr(ref("StoreAppendReceipt"), 1),
  maxItems: 4,
};
const historicalPhaseMatrix = one(
  {
    type: "object",
    required: [
      "historicalPhase",
      "historicalIntentReceipt",
      "historicalEffect",
      "historicalCompletionReceipt",
      "historicalCompletionResultTag",
      "historicalInventoryReceipts",
    ],
    properties: {
      historicalPhase: c("PlanOnly"),
      historicalIntentReceipt: nul,
      historicalEffect: nul,
      historicalCompletionReceipt: nul,
      historicalCompletionResultTag: nul,
      historicalInventoryReceipts: emptyHistoricalInventories,
    },
  },
  {
    type: "object",
    required: [
      "historicalPhase",
      "historicalIntentReceipt",
      "historicalEffect",
      "historicalCompletionReceipt",
      "historicalCompletionResultTag",
      "historicalInventoryReceipts",
    ],
    properties: {
      historicalPhase: c("IntentWithoutEffect"),
      historicalIntentReceipt: ref("StoreAppendReceipt"),
      historicalEffect: nul,
      historicalCompletionReceipt: nul,
      historicalCompletionResultTag: nul,
      historicalInventoryReceipts: emptyHistoricalInventories,
    },
  },
  {
    type: "object",
    required: [
      "historicalPhase",
      "historicalIntentReceipt",
      "historicalEffect",
      "historicalCompletionReceipt",
      "historicalCompletionResultTag",
      "historicalInventoryReceipts",
    ],
    properties: {
      historicalPhase: c("EffectWithoutCompletion"),
      historicalIntentReceipt: ref("StoreAppendReceipt"),
      historicalEffect: ref("HistoricalEffectReceipt"),
      historicalCompletionReceipt: nul,
      historicalCompletionResultTag: nul,
      historicalInventoryReceipts: emptyHistoricalInventories,
    },
  },
  {
    type: "object",
    required: [
      "historicalPhase",
      "historicalIntentReceipt",
      "historicalEffect",
      "historicalCompletionReceipt",
      "historicalCompletionResultTag",
      "historicalInventoryReceipts",
    ],
    properties: {
      historicalPhase: c("CompletionWithoutInventories"),
      historicalIntentReceipt: ref("StoreAppendReceipt"),
      historicalEffect: nullable(ref("HistoricalEffectReceipt")),
      historicalCompletionReceipt: ref("StoreAppendReceipt"),
      historicalCompletionResultTag: en("Applied", "NoOp"),
      historicalInventoryReceipts: emptyHistoricalInventories,
    },
  },
  {
    type: "object",
    required: [
      "historicalPhase",
      "historicalIntentReceipt",
      "historicalEffect",
      "historicalCompletionReceipt",
      "historicalCompletionResultTag",
      "historicalInventoryReceipts",
    ],
    properties: {
      historicalPhase: c("InventoriesWithoutSeal"),
      historicalIntentReceipt: ref("StoreAppendReceipt"),
      historicalEffect: nullable(ref("HistoricalEffectReceipt")),
      historicalCompletionReceipt: ref("StoreAppendReceipt"),
      historicalCompletionResultTag: en("Applied", "NoOp"),
      historicalInventoryReceipts: completedHistoricalInventories,
    },
  },
);
const historicalAppliedEffectMatrix = one(
  {
    type: "object",
    required: ["historicalCompletionResultTag"],
    properties: { historicalCompletionResultTag: nul },
  },
  {
    type: "object",
    required: ["historicalCompletionResultTag", "historicalEffect"],
    properties: {
      historicalCompletionResultTag: c("Applied"),
      historicalEffect: ref("HistoricalEffectReceipt"),
    },
  },
  {
    type: "object",
    required: ["historicalCompletionResultTag", "historicalEffect"],
    properties: {
      historicalCompletionResultTag: c("NoOp"),
      historicalEffect: nul,
    },
  },
);
const historicalReconciliationMatrix = one(
  {
    type: "object",
    required: [
      "reconciliationDisposition",
      "historicalPhase",
      "historicalEffect",
      "proofReason",
      "replayEvidence",
    ],
    properties: {
      reconciliationDisposition: historicalNoOpDisposition,
      historicalPhase: c("PlanOnly"),
      historicalEffect: nul,
      proofReason: nul,
      replayEvidence: ref("PlanOnlyReplayAbsenceEvidence"),
    },
  },
  {
    type: "object",
    required: [
      "reconciliationDisposition",
      "historicalPhase",
      "historicalEffect",
      "proofReason",
      "replayEvidence",
    ],
    properties: {
      reconciliationDisposition: historicalNoOpDisposition,
      historicalPhase: c("IntentWithoutEffect"),
      historicalEffect: nul,
      proofReason: nul,
      replayEvidence: ref("IntentWithoutEffectReplayAbsenceEvidence"),
    },
  },
  {
    type: "object",
    required: [
      "reconciliationDisposition",
      "historicalPhase",
      "historicalEffect",
      "proofReason",
      "replayEvidence",
    ],
    properties: {
      reconciliationDisposition: historicalNoOpDisposition,
      historicalPhase: c("IntentWithoutEffect"),
      historicalEffect: nul,
      proofReason: historicalProofReason,
      replayEvidence: nul,
    },
  },
  {
    type: "object",
    required: [
      "reconciliationDisposition",
      "historicalPhase",
      "historicalCompletionResultTag",
      "historicalEffect",
      "proofReason",
      "replayEvidence",
    ],
    properties: {
      reconciliationDisposition: historicalNoOpDisposition,
      historicalPhase: en(
        "CompletionWithoutInventories",
        "InventoriesWithoutSeal",
      ),
      historicalCompletionResultTag: c("NoOp"),
      historicalEffect: nul,
      proofReason: historicalProofReason,
      replayEvidence: nul,
    },
  },
  {
    type: "object",
    required: [
      "reconciliationDisposition",
      "historicalEffect",
      "proofReason",
      "replayEvidence",
    ],
    properties: {
      reconciliationDisposition: historicalEffectDisposition,
      historicalEffect: ref("HistoricalEffectReceipt"),
      proofReason: nul,
      replayEvidence: nul,
    },
  },
);
const historicalRecoveryReconciled = obj({
  schemaVersion: c("chaos.aimock-historical-recovery-reconciled/v1"),
  tag: c("HistoricalRecoveryReconciled"),
  planId: HEX32,
  campaignId: ID,
  pvcUid: ID,
  volumeHandle: OPAQUE,
  volumeGeneration: PU64,
  volumeEnrollmentHeadDigest: SHA,
  newReceiverEnrollmentDigest: SHA,
  newProcessActivationDigest: SHA,
  currentAuthorityHeadDigest: SHA,
  repairId: HEX32,
  kind: c("ReconcileIncompleteRecoveryArtifact"),
  historicalArtifactReceipt: ref("StoreAppendReceipt"),
  historicalPlanId: HEX32,
  historicalRecoveryPlanReceipt: ref("StoreAppendReceipt"),
  historicalRepairId: HEX32,
  historicalKind: K,
  historicalPhase: RECOVERY_PHASE,
  historicalIntentReceipt: nullable(ref("StoreAppendReceipt")),
  historicalEffect: nullable(ref("HistoricalEffectReceipt")),
  historicalCompletionReceipt: nullable(ref("StoreAppendReceipt")),
  historicalCompletionResultTag: nullable(en("Applied", "NoOp")),
  historicalInventoryReceipts: arr(ref("StoreAppendReceipt")),
  historicalAuditHead: ref("JournalHeadBinding"),
  historicalIntendedDisposition: ref("RecoveryDisposition"),
  historicalIntendedDispositionSha256: SHA,
  reconciliationDisposition: one(
    historicalNoOpDisposition,
    historicalEffectDisposition,
  ),
  proofReason: nullable(historicalProofReason),
  replayEvidence: nullable(ref("HistoricalRecoveryReplayEvidence")),
});
reg(
  "chaos.aimock-historical-recovery-reconciled/v1",
  "aimock-historical-recovery-reconciled.v1.schema.json",
  "lifecycle",
  {
    ...historicalRecoveryReconciled,
    allOf: [
      historicalPhaseMatrix,
      historicalAppliedEffectMatrix,
      historicalReconciliationMatrix,
    ],
  },
);
const recoveryPlanIdentityFields: SchemaMap = {
  campaignId: ID,
  pvcUid: ID,
  volumeHandle: OPAQUE,
  volumeGeneration: PU64,
  volumeEnrollmentHeadDigest: SHA,
  newReceiverEnrollmentDigest: SHA,
  newProcessActivationDigest: SHA,
};
export const RECOVERY_PLAN_IDENTITY_FIELDS = Object.freeze(
  Object.keys(recoveryPlanIdentityFields),
);
reg(
  "chaos.aimock-recovery-plan/v1",
  "aimock-recovery-plan.v1.schema.json",
  "lifecycle",
  obj({
    schemaVersion: c("chaos.aimock-recovery-plan/v1"),
    planId: HEX32,
    ...recoveryPlanIdentityFields,
    preRecoveryAuthorityHead: ref("JournalHeadBinding"),
    preRecoveryEpisodesHead: ref("JournalHeadBinding"),
    preRecoveryCommandsHead: ref("JournalHeadBinding"),
    preRecoveryAuditHead: ref("JournalHeadBinding"),
    preRecoveryImmutableBundleInventoryRoot: SHA,
    preRecoveryImmutableBundlesInventory: ref("PreRecoveryImmutableBundlesInventoryRootPreimage"),
    preRecoveryIngressBodyInventoryRoot: SHA,
    preRecoveryIngressBodiesInventory: ref("PreRecoveryIngressBodiesInventoryRootPreimage"),
    preRecoveryHandlerClosureInventoryRoot: SHA,
    preRecoveryHandlerClosuresInventory: ref("PreRecoveryHandlerClosuresInventoryRootPreimage"),
    preRecoveryEpisodeBoundaryInventoryRoot: SHA,
    preRecoveryEpisodeBoundariesInventory: ref("PreRecoveryEpisodeBoundariesInventoryRootPreimage"),
    orderedIntents: arr(ref("RecoveryPlanElement"), 1),
  }),
);
const repairIntent = obj({
  schemaVersion: c("chaos.aimock-repair-intent/v1"),
  planId: HEX32,
  recoveryPlanReceipt: ref("StoreAppendReceipt"),
  repairId: HEX32,
  kind: K,
  targetIdentity: ref("RecoveryTarget"),
  expectedPriorReceipt: nullable(ref("StoreAppendReceipt")),
  plannedDependency: nullable(ref("PlannedRepairDependency")),
  resolvedDependency: nullable(ref("ResolvedRepairDependency")),
  expectedHead: nullable(ref("JournalHeadBinding")),
  observedTargetBytesSha256: nullable(SHA),
  intendedLegalDisposition: ref("RecoveryDisposition"),
  operationParameters: ref("RecoveryOperation"),
});
reg(
  "chaos.aimock-repair-intent/v1",
  "aimock-repair-intent.v1.schema.json",
  "lifecycle",
  { ...repairIntent, allOf: sameAuditPreconditionMatrix },
);
reg("chaos.aimock-repair-completion/v1","aimock-repair-completion.v1.schema.json","lifecycle",obj({schemaVersion:c("chaos.aimock-repair-completion/v1"),planId:HEX32,recoveryPlanReceipt:ref("StoreAppendReceipt"),repairId:HEX32,repairIntentReceipt:ref("StoreAppendReceipt"),result:one(ref("AppliedCompletion"),ref("NoOpCompletion"))}));
reg("chaos.aimock-recovery-inventory/v1","aimock-recovery-inventory.v1.schema.json","lifecycle",obj({schemaVersion:c("chaos.aimock-recovery-inventory/v1"),planId:HEX32,recoveryPlanReceipt:ref("StoreAppendReceipt"),category:en("ImmutableBundles","IngressBodies","HandlerClosures","EpisodeBoundaries"),items:arr(ref("InventoryItem")),itemCount:U64,totalByteLength:U64,itemVectorDigest:SHA,sourceJournalPrefixHeads:ref("SourceJournalPrefixHeads")}));
reg("chaos.aimock-safe-prefix-recovery-completed/v1","aimock-safe-prefix-recovery-completed.v1.schema.json","lifecycle",tagged("chaos.aimock-safe-prefix-recovery-completed/v1","SafePrefixRecoveryCompleted",{campaignId:ID,pvcUid:ID,volumeHandle:OPAQUE,volumeGeneration:PU64,volumeEnrollmentHeadDigest:SHA,oldReceiverEnrollmentDigest:nullable(SHA),oldProcessActivationDigest:nullable(SHA),newReceiverEnrollmentDigest:SHA,newProcessActivationDigest:SHA,priorAuthorityReceipt:ref("StoreAppendReceipt"),finalEpisodesHead:ref("JournalHeadBinding"),finalCommandsHead:ref("JournalHeadBinding"),finalAuditReceipt:ref("StoreAppendReceipt"),recoveryPlanReceipt:ref("StoreAppendReceipt"),orderedRepairCompletionVectorDigest:SHA,orderedRepairCompletionCount:U64,immutableBundlesInventoryReceipt:ref("StoreAppendReceipt"),ingressBodiesInventoryReceipt:ref("StoreAppendReceipt"),handlerClosuresInventoryReceipt:ref("StoreAppendReceipt"),episodeBoundariesInventoryReceipt:ref("StoreAppendReceipt"),authorityPrerequisiteVector:arr(ref("AuthorityPrerequisiteVectorEntry")),terminalSummary:arr(ref("TerminalSummaryEntry")),handlerSummary:arr(ref("HandlerSummaryEntry")),episodeBoundarySummary:arr(ref("EpisodeBoundarySummaryEntry")),pendingRepairCount:c("0"),noPendingRepairs:c(true)}));
