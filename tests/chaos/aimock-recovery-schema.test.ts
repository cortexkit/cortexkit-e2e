import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, test } from "bun:test";
import Ajv, { type ValidateFunction } from "ajv";
import {
  CHAOS_AIMOCK_V3_RECOVERY_KINDS,
  CHAOS_AIMOCK_V3_SCHEMA_FILES,
  type ChaosAimockV3SchemaVersion,
} from "../../src/chaos/aimock-v3-schema-registry.generated.js";
import {
  canonicalAimockV3Json,
  parseChaosAimockV3ArtifactForParity,
} from "../../src/chaos/aimock-authority-v3.js";
import { validateVersionedDocument } from "../../src/chaos/schema.js";

type JsonObject = Record<string, unknown>;
type JsonSchema = Record<string, unknown>;

const NESTED_VERSION = "chaos.aimock-recovery-nested/v1";
const AUDIT_JOURNAL = "aimock-audit.v3.jsonl";
const ZERO_SHA256 = "0".repeat(64);
const ajv = new Ajv({ strict: true, allErrors: true });

const sha256 = (bytes: Uint8Array): string =>
  createHash("sha256").update(bytes).digest("hex");

function schema(version: ChaosAimockV3SchemaVersion): JsonSchema {
  return JSON.parse(
    readFileSync(
      new URL(
        `../../src/chaos/schema/${CHAOS_AIMOCK_V3_SCHEMA_FILES[version]}`,
        import.meta.url,
      ),
      "utf8",
    ),
  ) as JsonSchema;
}

function resolve(root: JsonSchema, reference: string): JsonSchema {
  return (root.$defs as Record<string, JsonSchema>)[
    reference.replace("#/$defs/", "")
  ]!;
}

function sample(node: JsonSchema, root: JsonSchema, seed: string): unknown {
  if (typeof node.$ref === "string") return sample(resolve(root, node.$ref), root, seed);
  if ("const" in node) return node.const;
  if (Array.isArray(node.enum)) return node.enum[0];
  if (Array.isArray(node.oneOf))
    return sample(node.oneOf[0] as JsonSchema, root, seed);
  if (Array.isArray(node.anyOf))
    return sample(node.anyOf[0] as JsonSchema, root, seed);
  switch (node.type) {
    case "object":
      return Object.fromEntries(
        Object.entries(node.properties as Record<string, JsonSchema>).map(
          ([key, value]) => [key, sample(value, root, `${seed}:${key}`)],
        ),
      );
    case "array":
      return Array.from({ length: Number(node.minItems ?? 0) }, (_, index) =>
        sample(node.items as JsonSchema, root, `${seed}:${index}`),
      );
    case "integer":
      return Number(node.minimum ?? 0);
    case "boolean":
      return true;
    case "null":
      return null;
    case "string": {
      const pattern = String(node.pattern ?? "");
      if (pattern.includes("[0-9a-f]{64}")) return sha256(Buffer.from(seed));
      if (pattern.includes("[a-z0-9!#$&")) return "application/json";
      if (pattern.includes("A-Za-z0-9+/")) return "";
      if (pattern.includes("[1-9][0-9]") || pattern.includes("(0|[1-9]"))
        return "1";
      return "fixture";
    }
    default:
      return null;
  }
}

function repairSample(value: unknown): void {
  if (Array.isArray(value)) {
    value.forEach(repairSample);
    return;
  }
  if (value === null || typeof value !== "object") return;
  const object = value as JsonObject;
  for (const child of Object.values(object)) repairSample(child);
  if (typeof object.notBefore === "string" && typeof object.expiresAt === "string") {
    object.notBefore = "1";
    object.expiresAt = "2";
  }
  for (const [key, child] of Object.entries(object)) {
    if (!key.endsWith("Base64") || typeof child !== "string") continue;
    let bytes = Buffer.from(child, "base64");
    if ((key.includes("signature") || key.includes("Signature")) && bytes.length === 0)
      bytes = Buffer.alloc(64);
    if (key.toLowerCase().includes("challenge")) bytes = Buffer.alloc(32);
    object[key] = bytes.toString("base64");
    const prefix = key.slice(0, -6);
    const base = prefix.replace(/Bytes$/u, "");
    for (const digestKey of [
      `${prefix}Sha256`,
      `${base}Sha256`,
      `${prefix}Digest`,
      `${base}Digest`,
    ]) {
      if (digestKey in object) object[digestKey] = sha256(bytes);
    }
    for (const lengthKey of [
      `${prefix}ByteLength`,
      `${base}ByteLength`,
      "byteLength",
    ]) {
      if (lengthKey in object) object[lengthKey] = String(bytes.length);
    }
  }
  if (object.tag === "CanonicalBytes") {
    const bytes = Buffer.from(String(object.bytesBase64), "base64");
    object.byteLength = String(bytes.length);
    object.sha256 = sha256(bytes);
  }
  if (object.tag === "RequiredFsyncReceiptVector") {
    object.vectorSha256 = domainDigest(
      "cortexkit-chaos-aimock-required-fsync-receipts/v1",
      object.items,
      4,
    );
  }
}

function domainDigest(domain: string, value: unknown, lengthBytes: 4 | 8): string {
  const bytes = Buffer.from(canonicalAimockV3Json(value));
  const length = Buffer.alloc(lengthBytes);
  if (lengthBytes === 4) length.writeUInt32BE(bytes.length);
  else length.writeBigUInt64BE(BigInt(bytes.length));
  return sha256(
    Buffer.concat([Buffer.from(domain), Buffer.from([0]), length, bytes]),
  );
}

function validator(root: JsonSchema, definition: string): ValidateFunction {
  return ajv.compile({
    $schema: "http://json-schema.org/draft-07/schema#",
    $defs: root.$defs,
    $ref: `#/$defs/${definition}`,
  });
}

function receipt(
  sequence: number,
  journalId = AUDIT_JOURNAL,
  seed = `${journalId}:${sequence}`,
): JsonObject {
  const end = sequence * 100;
  return {
    journalId,
    fileIdentity: { device: "1", inode: String(journalId.length + 1) },
    sequence: String(sequence),
    startOffset: String(end - 100),
    endOffset: String(end),
    framedLength: "100",
    previousHeadDigest: sequence === 1 ? ZERO_SHA256 : sha256(Buffer.from(`${seed}:previous`)),
    payloadSha256: sha256(Buffer.from(`${seed}:payload`)),
    frameDigest: sha256(Buffer.from(`${seed}:frame`)),
    headDigest: sha256(Buffer.from(`${seed}:head`)),
  };
}

function head(receiptValue: JsonObject): JsonObject {
  return {
    schemaVersion: "chaos.aimock-journal-head-binding/v1",
    tag: "JournalHeadBinding",
    journalId: receiptValue.journalId,
    fileIdentity: structuredClone(receiptValue.fileIdentity),
    sequence: receiptValue.sequence,
    endOffset: receiptValue.endOffset,
    headDigest: receiptValue.headDigest,
  };
}

function canonicalBytes(value: unknown): JsonObject {
  const bytes = Buffer.from(canonicalAimockV3Json(value));
  return {
    schemaVersion: NESTED_VERSION,
    tag: "CanonicalBytes",
    bytesBase64: bytes.toString("base64"),
    byteLength: String(bytes.length),
    sha256: sha256(bytes),
  };
}

function materializeRecipe(
  recipe: JsonObject,
  intentReceipt: JsonObject,
): JsonObject {
  return {
    schemaVersion: NESTED_VERSION,
    tag: "JournalAppendExpectation",
    journalId: recipe.journalId,
    payloadSchemaVersion: recipe.payloadSchemaVersion,
    payloadBytes: structuredClone(recipe.payloadBytes),
    priorReceipt: structuredClone(intentReceipt),
    genesisJournal: false,
    priorHead: head(intentReceipt),
  };
}

function findDisposition(
  root: JsonSchema,
  kind: string,
  tag: string,
): JsonObject {
  const union = resolve(root, "#/$defs/RecoveryDisposition");
  const arm = (union.oneOf as JsonSchema[]).find((candidate) => {
    const properties = candidate.properties as Record<string, JsonSchema>;
    return properties.kind?.const === kind && properties.tag?.const === tag;
  });
  if (arm === undefined) throw new Error(`missing disposition ${kind}/${tag}`);
  return sample(arm, root, `${kind}:${tag}`) as JsonObject;
}

function planFor(
  root: JsonSchema,
  targetName: string,
  kind: string,
  dispositionTag: string,
): JsonObject {
  const value = sample(root, root, `plan:${kind}`) as JsonObject;
  repairSample(value);
  const planId = String(value.planId);
  const repairId = sha256(Buffer.from(`repair:${kind}`));
  const target = sample(
    resolve(root, `#/$defs/${targetName}`),
    root,
    `target:${kind}`,
  ) as JsonObject;
  repairSample(target);
  for (const recipe of directRecipes(target)) {
    recipe.predecessorSource = {
      schemaVersion: NESTED_VERSION,
      tag: "CurrentRepairIntent",
      planId,
      repairId,
      kind,
    };
  }
  value.orderedIntents = [
    {
      schemaVersion: NESTED_VERSION,
      tag: "RecoveryPlanElement",
      repairId,
      kind,
      targetIdentity: target,
      expectedPriorReceipt: null,
      plannedDependency: null,
      expectedHead: null,
      observedTargetBytesSha256: null,
      intendedLegalDisposition: findDisposition(root, kind, dispositionTag),
    },
  ];
  return value;
}

function directRecipes(object: JsonObject): JsonObject[] {
  return Object.values(object).filter(
    (value): value is JsonObject =>
      value !== null &&
      typeof value === "object" &&
      (value as JsonObject).tag === "EffectAuditAppendRecipe",
  );
}

function schemaContainsRecipe(node: unknown, root: JsonSchema): boolean {
  if (Array.isArray(node)) return node.some((item) => schemaContainsRecipe(item, root));
  if (node === null || typeof node !== "object") return false;
  const object = node as JsonSchema;
  if (typeof object.$ref === "string")
    return schemaContainsRecipe(resolve(root, object.$ref), root);
  const properties = object.properties as Record<string, JsonSchema> | undefined;
  if (properties?.tag?.const === "EffectAuditAppendRecipe") return true;
  return Object.entries(object).some(
    ([key, value]) => key !== "$defs" && schemaContainsRecipe(value, root),
  );
}

function collectRecipeSchemas(
  node: unknown,
  root: JsonSchema,
  recipes: JsonSchema[],
  visitedReferences = new Set<string>(),
): void {
  if (Array.isArray(node)) {
    node.forEach((item) => collectRecipeSchemas(item, root, recipes, visitedReferences));
    return;
  }
  if (node === null || typeof node !== "object") return;
  const object = node as JsonSchema;
  if (typeof object.$ref === "string") {
    if (visitedReferences.add(object.$ref))
      collectRecipeSchemas(resolve(root, object.$ref), root, recipes, visitedReferences);
    return;
  }
  const properties = object.properties as Record<string, JsonSchema> | undefined;
  if (properties?.tag?.const === "EffectAuditAppendRecipe") recipes.push(object);
  for (const [key, value] of Object.entries(object)) {
    if (key !== "$defs") collectRecipeSchemas(value, root, recipes, visitedReferences);
  }
}

function recipeKinds(root: JsonSchema, unionName: string): Set<string> {
  const union = resolve(root, `#/$defs/${unionName}`);
  const kinds = new Set<string>();
  for (const branch of union.oneOf as JsonSchema[]) {
    const arm = typeof branch.$ref === "string" ? resolve(root, branch.$ref) : branch;
    if (!schemaContainsRecipe(arm, root)) continue;
    const properties = arm.properties as Record<string, JsonSchema>;
    kinds.add(String(properties.kind!.const));
  }
  return kinds;
}

function mutationFor(value: unknown): unknown {
  if (value === null) return "not-null";
  if (Array.isArray(value)) return {};
  if (typeof value === "object") return [];
  if (typeof value === "string") return 1;
  if (typeof value === "number") return "not-number";
  if (typeof value === "boolean") return "not-boolean";
  return null;
}

function historicalPlanOnly(root: JsonSchema): JsonObject {
  const value = sample(root, root, "historical-plan-only") as JsonObject;
  repairSample(value);
  const planReceipt = receipt(1);
  value.historicalRecoveryPlanReceipt = planReceipt;
  value.historicalArtifactReceipt = structuredClone(planReceipt);
  value.historicalPhase = "PlanOnly";
  value.historicalIntentReceipt = null;
  value.historicalEffect = null;
  value.historicalCompletionReceipt = null;
  value.historicalCompletionResultTag = null;
  value.historicalInventoryReceipts = [];
  value.historicalAuditHead = head(planReceipt);
  value.historicalKind = "ReconcileOrphanTemporary";
  value.historicalIntendedDisposition = findDisposition(
    root,
    "ReconcileOrphanTemporary",
    "PublishExactTemporaryContent",
  );
  value.historicalIntendedDispositionSha256 = domainDigest(
    "cortexkit-chaos-historical-intended-disposition/v1",
    value.historicalIntendedDisposition,
    8,
  );
  value.reconciliationDisposition = findDisposition(
    root,
    "ReconcileIncompleteRecoveryArtifact",
    "HistoricalNoOpProven",
  );
  value.proofReason = null;
  const replay = sample(
    resolve(root, "#/$defs/PlanOnlyReplayAbsenceEvidence"),
    root,
    "plan-only-replay",
  ) as JsonObject;
  repairSample(replay);
  replay.historicalPlanId = value.historicalPlanId;
  replay.historicalRepairId = value.historicalRepairId;
  replay.historicalArtifactReceipt = structuredClone(planReceipt);
  replay.auditSuffixReceipts = [];
  replay.matchingIntentReceipt = null;
  value.replayEvidence = replay;
  return value;
}

function historicalIntentAbsence(
  root: JsonSchema,
  absence: JsonObject,
  historicalKind: string,
  dispositionTag: string,
): JsonObject {
  const value = historicalPlanOnly(root);
  const intentReceipt = receipt(2);
  value.historicalPhase = "IntentWithoutEffect";
  value.historicalIntentReceipt = intentReceipt;
  value.historicalArtifactReceipt = structuredClone(intentReceipt);
  value.historicalAuditHead = head(intentReceipt);
  value.historicalKind = historicalKind;
  value.historicalIntendedDisposition = findDisposition(
    root,
    historicalKind,
    dispositionTag,
  );
  value.historicalIntendedDispositionSha256 = domainDigest(
    "cortexkit-chaos-historical-intended-disposition/v1",
    value.historicalIntendedDisposition,
    8,
  );
  const replay = sample(
    resolve(root, "#/$defs/IntentWithoutEffectReplayAbsenceEvidence"),
    root,
    "intent-replay",
  ) as JsonObject;
  repairSample(replay);
  replay.historicalPlanId = value.historicalPlanId;
  replay.historicalRepairId = value.historicalRepairId;
  replay.historicalArtifactReceipt = structuredClone(intentReceipt);
  replay.historicalIntentReceipt = structuredClone(intentReceipt);
  replay.auditSuffixReceipts = [];
  replay.effectAbsence = absence;
  value.replayEvidence = replay;
  return value;
}

function parseHistorical(value: JsonObject): void {
  parseChaosAimockV3ArtifactForParity(
    Buffer.from(canonicalAimockV3Json(value)),
    "chaos.aimock-historical-recovery-reconciled/v1",
  );
}

describe("aimock v3 recovery schema delta", () => {
  test("plans are nonempty and accept one exact authority prerequisite row", () => {
    const root = schema("chaos.aimock-recovery-plan/v1");
    const plan = planFor(
      root,
      "AuthorityPrerequisiteTarget",
      "ReconcileAuthorityPrerequisite",
      "AuthorityPrerequisiteVerifiedExistingExact",
    );
    expect(() =>
      validateVersionedDocument(plan, "chaos.aimock-recovery-plan/v1"),
    ).not.toThrow();
    expect((plan.orderedIntents as unknown[]).length).toBe(1);
    expect(() =>
      validateVersionedDocument(
        { ...plan, orderedIntents: [] },
        "chaos.aimock-recovery-plan/v1",
      ),
    ).toThrow();
  });

  test("one generated recovery-kind list is ordered identically in TS and catalog schemas", () => {
    const root = schema("chaos.aimock-recovery-plan/v1");
    const intent = schema("chaos.aimock-repair-intent/v1");
    const historical = schema("chaos.aimock-historical-recovery-reconciled/v1");
    const catalog = JSON.parse(
      readFileSync(
        new URL(
          "../../native/chaos-wire/aimock-v3-schema-catalog.json",
          import.meta.url,
        ),
        "utf8",
      ),
    ) as JsonObject;
    const planKinds = (
      (resolve(root, "#/$defs/RecoveryPlanElement").properties as Record<
        string,
        JsonSchema
      >).kind!.enum as string[]
    );
    const generatedKinds: readonly string[] = CHAOS_AIMOCK_V3_RECOVERY_KINDS;
    expect([...generatedKinds]).toEqual(planKinds);
    expect(catalog.recoveryKinds).toEqual(planKinds);
    expect((intent.properties as Record<string, JsonSchema>).kind!.enum).toEqual(
      planKinds,
    );
    expect(
      (historical.properties as Record<string, JsonSchema>).historicalKind!.enum,
    ).toEqual(planKinds);
    expect(new Set(planKinds).size).toBe(17);
  });

  test("same-audit kinds are derived from recipe destinations with exact target/operation parity", () => {
    const plan = schema("chaos.aimock-recovery-plan/v1");
    const intent = schema("chaos.aimock-repair-intent/v1");
    const targetKinds = recipeKinds(plan, "RecoveryTarget");
    const operationKinds = recipeKinds(intent, "RecoveryOperation");
    expect(operationKinds).toEqual(targetKinds);
    expect(targetKinds.size).toBe(6);

    const historical = schema("chaos.aimock-historical-recovery-reconciled/v1");
    const recipe = resolve(historical, "#/$defs/EffectAuditAppendRecipe");
    const properties = recipe.properties as Record<string, JsonSchema>;
    expect(Object.keys(properties)).toEqual([
      "schemaVersion",
      "tag",
      "journalId",
      "payloadSchemaVersion",
      "payloadBytes",
      "predecessorSource",
    ]);
    expect(properties.journalId!.const).toBe(AUDIT_JOURNAL);
    for (const forbidden of [
      "receipt",
      "head",
      "preview",
      "position",
      "digest",
      "materializedExpectation",
    ])
      expect(forbidden in properties).toBeFalse();

    const specializedRecipes: JsonSchema[] = [];
    collectRecipeSchemas(
      resolve(plan, "#/$defs/RecoveryTarget"),
      plan,
      specializedRecipes,
    );
    expect(specializedRecipes.length).toBeGreaterThanOrEqual(6);
    for (const specialized of specializedRecipes) {
      const fields = specialized.properties as Record<string, JsonSchema>;
      expect(Object.keys(fields)).toEqual(Object.keys(properties));
      expect(fields.journalId!.const).toBe(AUDIT_JOURNAL);
      expect(fields.predecessorSource).not.toHaveProperty("oneOf");
    }

    const closeSchema = resolve(plan, "#/$defs/CloseHandlerAttemptTarget");
    const close = sample(closeSchema, plan, "close-handler-recipe") as JsonObject;
    repairSample(close);
    const validateClose = validator(plan, "CloseHandlerAttemptTarget");
    expect(validateClose(close)).toBeTrue();
    const clientDeathClose = structuredClone(close);
    clientDeathClose.closureSource = sample(
      resolve(plan, "#/$defs/EnrolledClientDeathEvidence"),
      plan,
      "client-death-close",
    );
    repairSample(clientDeathClose.closureSource);
    expect(validateClose(clientDeathClose)).toBeFalse();
    const recipeUnion = (closeSchema.properties as Record<string, JsonSchema>)
      .effectAuditAppendRecipe!.oneOf as JsonSchema[];
    clientDeathClose.effectAuditAppendRecipe = sample(
      recipeUnion[1]!,
      plan,
      "client-death-close-recipe",
    );
    repairSample(clientDeathClose.effectAuditAppendRecipe);
    expect(validateClose(clientDeathClose)).toBeTrue();
  });

  test("same-audit plan rows accept only closed current-intent recipes", () => {
    const root = schema("chaos.aimock-recovery-plan/v1");
    const plan = planFor(
      root,
      "AbandonPreparedCommandTarget",
      "AbandonPreparedCommand",
      "ExactPreparationAbandonedAndConflictReserved",
    );
    expect(() =>
      parseChaosAimockV3ArtifactForParity(
        Buffer.from(canonicalAimockV3Json(plan)),
        "chaos.aimock-recovery-plan/v1",
      ),
    ).not.toThrow();
    const element = (plan.orderedIntents as JsonObject[])[0]!;
    expect(() =>
      validateVersionedDocument(
        {
          ...plan,
          orderedIntents: [
            {
              ...element,
              expectedPriorReceipt: receipt(8),
              expectedHead: head(receipt(8)),
            },
          ],
        },
        "chaos.aimock-recovery-plan/v1",
      ),
    ).toThrow();
    const target = element.targetIdentity as JsonObject;
    const recipe = target.effectAuditAppendRecipe as JsonObject;

    const fullExpectation = materializeRecipe(recipe, receipt(3));
    const fullInPlan = structuredClone(plan);
    const changedTarget = (fullInPlan.orderedIntents as JsonObject[])[0]!
      .targetIdentity as JsonObject;
    delete changedTarget.effectAuditAppendRecipe;
    changedTarget.appendExpectation = fullExpectation;
    expect(() =>
      validateVersionedDocument(fullInPlan, "chaos.aimock-recovery-plan/v1"),
    ).toThrow();

    for (const forbidden of [
      "receipt",
      "head",
      "preview",
      "position",
      "frameDigest",
      "materializedExpectation",
    ]) {
      const changed = structuredClone(plan);
      const changedRecipe = ((changed.orderedIntents as JsonObject[])[0]!
        .targetIdentity as JsonObject).effectAuditAppendRecipe as JsonObject;
      changedRecipe[forbidden] = forbidden === "head" ? head(receipt(2)) : "forbidden";
      expect(() =>
        validateVersionedDocument(changed, "chaos.aimock-recovery-plan/v1"),
      ).toThrow();
    }

    const wrongTag = structuredClone(plan);
    (((wrongTag.orderedIntents as JsonObject[])[0]!.targetIdentity as JsonObject)
      .effectAuditAppendRecipe as JsonObject).predecessorSource = {
      ...structuredClone(recipe.predecessorSource as JsonObject),
      tag: "PriorRowIntent",
    };
    expect(() =>
      validateVersionedDocument(wrongTag, "chaos.aimock-recovery-plan/v1"),
    ).toThrow();

    for (const field of ["planId", "repairId"]) {
      const mismatch = structuredClone(plan);
      const predecessor = (((mismatch.orderedIntents as JsonObject[])[0]!
        .targetIdentity as JsonObject).effectAuditAppendRecipe as JsonObject)
        .predecessorSource as JsonObject;
      predecessor[field] = sha256(Buffer.from(`wrong-${field}`));
      expect(() =>
        parseChaosAimockV3ArtifactForParity(
          Buffer.from(canonicalAimockV3Json(mismatch)),
          "chaos.aimock-recovery-plan/v1",
        ),
      ).toThrow("predecessor mismatch");
    }
  });

  test("recipe materialization and private intent sequencing are byte-identical post-hoc", () => {
    const root = schema("chaos.aimock-recovery-plan/v1");
    const plan = planFor(
      root,
      "AbandonPreparedCommandTarget",
      "AbandonPreparedCommand",
      "ExactPreparationAbandonedAndConflictReserved",
    );
    const recipe = (((plan.orderedIntents as JsonObject[])[0]!
      .targetIdentity as JsonObject).effectAuditAppendRecipe as JsonObject);
    const currentIntentReceipt = receipt(11);
    const materialized = materializeRecipe(recipe, currentIntentReceipt);
    const independentlyReconstructed = materializeRecipe(
      structuredClone(recipe),
      structuredClone(currentIntentReceipt),
    );
    expect(canonicalAimockV3Json(materialized)).toBe(
      canonicalAimockV3Json(independentlyReconstructed),
    );
    expect(validator(root, "JournalAppendExpectation")(materialized)).toBeTrue();

    const completionRoot = schema("chaos.aimock-repair-completion/v1");
    const completionReceipt = {
      schemaVersion: NESTED_VERSION,
      tag: "JournalAppliedEffectReceipt",
      appendExpectation: materialized,
      storeAppendReceipt: receipt(12),
    };
    expect(
      validator(completionRoot, "JournalAppliedEffectReceipt")(completionReceipt),
    ).toBeTrue();
    expect(
      validator(completionRoot, "JournalAppliedEffectReceipt")({
        ...completionReceipt,
        appendExpectation: recipe,
      }),
    ).toBeFalse();

    const planReceipt = receipt(20);
    const priorCompletionReceipt = receipt(23);
    const row1Intent = canonicalBytes({ row: 1, kind: "ReconcileAuthorityPrerequisite" });
    const rowNIntent = canonicalBytes({ row: 2, kind: "AbandonPreparedCommand" });
    const row1Expectation = {
      ...materialized,
      payloadSchemaVersion: "chaos.aimock-repair-intent/v1",
      payloadBytes: row1Intent,
      priorReceipt: planReceipt,
      priorHead: head(planReceipt),
    };
    const rowNExpectation = {
      ...materialized,
      payloadSchemaVersion: "chaos.aimock-repair-intent/v1",
      payloadBytes: rowNIntent,
      priorReceipt: priorCompletionReceipt,
      priorHead: head(priorCompletionReceipt),
    };
    expect(validator(root, "JournalAppendExpectation")(row1Expectation)).toBeTrue();
    expect(validator(root, "JournalAppendExpectation")(rowNExpectation)).toBeTrue();
    expect((plan.orderedIntents as JsonObject[])[0]).not.toHaveProperty(
      "intentAppendExpectation",
    );
  });

  test("normalized corpus carries serializer-backed effect and private-intent bridges", () => {
    const corpus = JSON.parse(
      readFileSync(
        new URL(
          "../../fixtures/chaos-wire/aimock-authority.v3.normalized.json",
          import.meta.url,
        ),
        "utf8",
      ),
    ) as JsonObject;
    const fixed = corpus.fixedNonKernelInputs as JsonObject[];
    const decode = (entry: JsonObject): JsonObject =>
      JSON.parse(
        Buffer.from(
          String((entry.exactBytes as JsonObject).bytesBase64),
          "base64",
        ).toString("utf8"),
      ) as JsonObject;
    const bridges = fixed
      .filter((entry) => String(entry.inputName).startsWith("recovery-bridge-"))
      .map(decode);
    expect(bridges).toHaveLength(3);
    const bridgeKinds = new Set(bridges.map((bridge) => bridge.bridgeKind));
    expect(bridgeKinds).toEqual(
      new Set([
        "EffectRecipeMaterialization",
        "PrivateIntentSequenceRow1",
        "PrivateIntentSequenceRowN",
      ]),
    );
    for (const bridge of bridges) {
      const expectation = bridge.postHocMaterializedExpectation as JsonObject;
      const prior = (
        bridge.bridgeKind === "EffectRecipeMaterialization"
          ? bridge.actualCurrentIntentReceipt
          : bridge.predecessorReceipt
      ) as JsonObject;
      expect(expectation.priorReceipt).toEqual(prior);
      const priorHead = expectation.priorHead as JsonObject;
      for (const field of [
        "journalId",
        "fileSlot",
        "sequence",
        "endOffset",
        "headDigest",
      ])
        expect(priorHead[field], `${String(bridge.bridgeKind)}:${field}`).toEqual(
          prior[field],
        );
      if (bridge.bridgeKind === "EffectRecipeMaterialization") {
        const recipe = bridge.recipe as JsonObject;
        expect(expectation.payloadSchemaVersion).toBe(recipe.payloadSchemaVersion);
        expect(expectation.payloadBytes).toEqual(recipe.payloadBytes);
      } else {
        const actual = bridge.actualIntentReceipt as JsonObject;
        const payload = expectation.payloadBytes as JsonObject;
        expect(actual.payloadSha256).toBe(payload.sha256);
      }
    }
    const recoveryMutations = fixed.filter((entry) =>
      String(entry.inputName).startsWith("recovery-vector-"),
    );
    expect(recoveryMutations).toHaveLength(29);
  });

  test("current plan receipt is accepted only by the incomplete-reconciliation operation", () => {
    const planRoot = schema("chaos.aimock-recovery-plan/v1");
    const intentRoot = schema("chaos.aimock-repair-intent/v1");
    const historicalRoot = schema(
      "chaos.aimock-historical-recovery-reconciled/v1",
    );
    const target = sample(
      resolve(planRoot, "#/$defs/IncompleteRecoveryArtifactTarget"),
      planRoot,
      "incomplete-target",
    ) as JsonObject;
    repairSample(target);
    expect(validator(planRoot, "IncompleteRecoveryArtifactTarget")({
      ...target,
      newRecoveryPlanReceipt: receipt(5),
    })).toBeFalse();

    const operationUnion = resolve(intentRoot, "#/$defs/RecoveryOperation");
    const operationBranch = (operationUnion.oneOf as JsonSchema[]).find((branch) => {
      const properties = branch.properties as Record<string, JsonSchema>;
      return properties.kind?.const === "ReconcileIncompleteRecoveryArtifact";
    })!;
    const operation = sample(operationBranch, intentRoot, "incomplete-operation") as JsonObject;
    repairSample(operation);
    const validateOperation = validator(intentRoot, "RecoveryOperation");
    expect(validateOperation(operation)).toBeTrue();
    const missingSlot = structuredClone(operation);
    delete missingSlot.newRecoveryPlanReceipt;
    expect(validateOperation(missingSlot)).toBeFalse();
    expect(validateOperation({ ...operation, newRecoveryPlanReceipt: null })).toBeFalse();
    expect(
      validateOperation({
        ...operation,
        newRecoveryPlanReceipt: (operation as JsonObject).reconciliationAppendRecipe,
      }),
    ).toBeFalse();

    const payload = historicalPlanOnly(historicalRoot);
    expect(() => validateVersionedDocument(payload, "chaos.aimock-historical-recovery-reconciled/v1")).not.toThrow();
    expect(() =>
      validateVersionedDocument(
        { ...payload, recoveryPlanReceipt: receipt(6) },
        "chaos.aimock-historical-recovery-reconciled/v1",
      ),
    ).toThrow();
  });

  test("copy-only absence enforces source xor, selected head, bytes, digest, and producer", () => {
    const root = schema("chaos.aimock-historical-recovery-reconciled/v1");
    const prior = receipt(4, "aimock-commands.v3.jsonl");
    const payloadBytes = canonicalBytes({ copied: "historical" });
    const expectation = {
      schemaVersion: NESTED_VERSION,
      tag: "JournalAppendExpectation",
      journalId: "aimock-commands.v3.jsonl",
      payloadSchemaVersion: "chaos.aimock-command-committed/v3",
      payloadBytes,
      priorReceipt: prior,
      genesisJournal: false,
      priorHead: head(prior),
    };
    const observedSource = {
      schemaVersion: NESTED_VERSION,
      tag: "ObservedCopyOnlyAbsenceSource",
      historicalAppendExpectation: expectation,
    };
    const observedAbsence = {
      schemaVersion: NESTED_VERSION,
      tag: "JournalAppendCopyOnlyEffectAbsenceEvidence",
      effectClass: "JournalAppendCopyOnly",
      historicalIntentReceipt: receipt(2),
      source: observedSource,
      materializedPayloadBytes: payloadBytes,
      materializedPayloadSha256: payloadBytes.sha256,
      destinationHead: head(prior),
      matchingEffectReceipt: null,
    };
    const sourceValidator = validator(root, "JournalAppendCopyOnlyEffectAbsenceEvidence");
    expect(sourceValidator(observedAbsence)).toBeTrue();
    for (const source of [
      {},
      { ...observedSource, resolvedDependency: {} },
      { ...observedSource, tag: "DependentCopyOnlyAbsenceSource" },
    ])
      expect(sourceValidator({ ...observedAbsence, source })).toBeFalse();

    const valid = historicalIntentAbsence(
      root,
      observedAbsence,
      "RepairCommandCommittedT2",
      "ExactHistoricalT2Copied",
    );
    expect(() => parseHistorical(valid)).not.toThrow();
    for (const mutate of [
      (value: JsonObject) => {
        ((value.replayEvidence as JsonObject).effectAbsence as JsonObject)
          .destinationHead = head(receipt(5, "aimock-commands.v3.jsonl"));
      },
      (value: JsonObject) => {
        ((value.replayEvidence as JsonObject).effectAbsence as JsonObject)
          .materializedPayloadSha256 = ZERO_SHA256;
      },
    ]) {
      const changed = structuredClone(valid);
      mutate(changed);
      expect(() => parseHistorical(changed)).toThrow();
    }

    const dependency = {
      schemaVersion: NESTED_VERSION,
      tag: "ResolvedRepairDependency",
      producerRepairId: sha256(Buffer.from("producer")),
      producerKind: "CompletePreparedT1",
      producerDispositionTag: "ExactPreparedT1Completed",
      consumerJournalId: "aimock-commands.v3.jsonl",
      actualProducerReceipt: receipt(3, "aimock-episodes.v3.jsonl"),
    };
    const resolvedExpectation = {
      schemaVersion: NESTED_VERSION,
      tag: "ResolvedJournalAppendExpectation",
      journalId: "aimock-commands.v3.jsonl",
      payloadSchemaVersion: "chaos.aimock-command-committed/v3",
      payloadBytes,
      resolvedDependency: dependency,
      priorReceipt: prior,
      priorHead: head(prior),
    };
    const dependentAbsence = {
      ...observedAbsence,
      source: {
        schemaVersion: NESTED_VERSION,
        tag: "DependentCopyOnlyAbsenceSource",
        resolvedDependency: dependency,
        resolvedAppendExpectation: resolvedExpectation,
      },
    };
    const dependent = historicalIntentAbsence(
      root,
      dependentAbsence,
      "RepairCommandCommittedT2",
      "ExactHistoricalT2Copied",
    );
    expect(() => parseHistorical(dependent)).not.toThrow();
    const mismatch = structuredClone(dependent);
    (((mismatch.replayEvidence as JsonObject).effectAbsence as JsonObject)
      .source as JsonObject).resolvedDependency = {
      ...dependency,
      producerRepairId: sha256(Buffer.from("wrong-producer")),
    };
    expect(() => parseHistorical(mismatch)).toThrow("producer mismatch");
  });

  test("same-audit absence binds the intent, recipe, materialized expectation, and audit head", () => {
    const root = schema("chaos.aimock-historical-recovery-reconciled/v1");
    const value = historicalPlanOnly(root);
    const intentReceipt = receipt(2);
    const recipe = {
      schemaVersion: NESTED_VERSION,
      tag: "EffectAuditAppendRecipe",
      journalId: AUDIT_JOURNAL,
      payloadSchemaVersion: "chaos.aimock-command-preparation-abandoned/v1",
      payloadBytes: canonicalBytes({ effect: "abandon" }),
      predecessorSource: {
        schemaVersion: NESTED_VERSION,
        tag: "CurrentRepairIntent",
        planId: value.historicalPlanId,
        repairId: value.historicalRepairId,
        kind: "AbandonPreparedCommand",
      },
    };
    const absence = {
      schemaVersion: NESTED_VERSION,
      tag: "SameAuditJournalAppendEffectAbsenceEvidence",
      effectClass: "JournalAppend",
      historicalIntentReceipt: intentReceipt,
      effectAuditAppendRecipe: recipe,
      materializedAppendExpectation: materializeRecipe(recipe, intentReceipt),
      preRecoveryAuditHead: head(intentReceipt),
      auditSuffixReceipts: [],
      matchingEffectReceipt: null,
    };
    const historical = historicalIntentAbsence(
      root,
      absence,
      "AbandonPreparedCommand",
      "ExactPreparationAbandonedAndConflictReserved",
    );
    expect(() => parseHistorical(historical)).not.toThrow();
    for (const field of [
      "priorReceipt",
      "priorHead",
      "payloadBytes",
      "payloadSchemaVersion",
    ]) {
      const changed = structuredClone(historical);
      const materialized = (((changed.replayEvidence as JsonObject)
        .effectAbsence as JsonObject).materializedAppendExpectation as JsonObject);
      materialized[field] =
        field === "priorReceipt"
          ? receipt(9)
          : field === "priorHead"
            ? head(receipt(9))
            : field === "payloadBytes"
              ? canonicalBytes({ drift: true })
              : "chaos.aimock-command-rejected/v3";
      expect(() => parseHistorical(changed), field).toThrow();
    }
  });

  test("historical reconciliation rejects every top-level missing, extra, type, and illegal null mutation", () => {
    const root = schema("chaos.aimock-historical-recovery-reconciled/v1");
    const value = historicalPlanOnly(root);
    const validate = ajv.compile(root);
    expect(validate(value)).toBeTrue();
    const properties = root.properties as Record<string, JsonSchema>;
    for (const field of Object.keys(value)) {
      const missing = structuredClone(value);
      delete missing[field];
      expect(validate(missing), `historical missing ${field}`).toBeFalse();
      const wrongType = structuredClone(value);
      wrongType[field] = mutationFor(value[field]);
      expect(validate(wrongType), `historical type ${field}`).toBeFalse();
      const property = properties[field]!;
      const nullIsLegal = Array.isArray(property.anyOf)
        ? property.anyOf.some(
            (branch) => (branch as JsonSchema).type === "null",
          )
        : property.type === "null";
      if (!nullIsLegal) {
        const wrongNull = structuredClone(value);
        wrongNull[field] = null;
        expect(validate(wrongNull), `historical null ${field}`).toBeFalse();
      }
    }
    expect(validate({ ...value, unexpected: true })).toBeFalse();
  });

  test("new recovery nested objects reject every missing, extra, type, and null mutation", () => {
    const root = schema("chaos.aimock-historical-recovery-reconciled/v1");
    for (const name of [
      "CurrentRepairIntentPredecessor",
      "EffectAuditAppendRecipe",
      "ObservedCopyOnlyAbsenceSource",
      "DependentCopyOnlyAbsenceSource",
      "JournalAppendCopyOnlyEffectAbsenceEvidence",
      "SameAuditJournalAppendEffectAbsenceEvidence",
      "FilesystemMutationEffectAbsenceEvidence",
      "PlanOnlyReplayAbsenceEvidence",
      "IntentWithoutEffectReplayAbsenceEvidence",
    ]) {
      const definition = resolve(root, `#/$defs/${name}`);
      const value = sample(definition, root, `nested:${name}`) as JsonObject;
      repairSample(value);
      const validate = validator(root, name);
      expect(validate(value), name).toBeTrue();
      for (const field of Object.keys(value)) {
        const missing = structuredClone(value);
        delete missing[field];
        expect(validate(missing), `${name} missing ${field}`).toBeFalse();
        const wrongType = structuredClone(value);
        wrongType[field] = mutationFor(value[field]);
        expect(validate(wrongType), `${name} type ${field}`).toBeFalse();
        if (value[field] !== null) {
          const wrongNull = structuredClone(value);
          wrongNull[field] = null;
          expect(validate(wrongNull), `${name} null ${field}`).toBeFalse();
        }
      }
      expect(validate({ ...value, unexpected: true }), `${name} extra`).toBeFalse();
    }
  });

  test("recursive historical locators strictly decrease and reject same or later positions", () => {
    const compareLocator = (nested: JsonObject, current: JsonObject): void => {
      if (!sameFile(nested, current)) throw new Error("recursive locator file drift");
      const nestedPosition = [
        BigInt(String(nested.sequence)),
        BigInt(String(nested.startOffset)),
      ];
      const currentPosition = [
        BigInt(String(current.sequence)),
        BigInt(String(current.startOffset)),
      ];
      const earlier =
        nestedPosition[0]! < currentPosition[0]! ||
        (nestedPosition[0] === currentPosition[0] &&
          nestedPosition[1]! < currentPosition[1]!);
      if (!earlier) throw new Error("recursive locator is same or later");
    };
    const sameFile = (left: JsonObject, right: JsonObject): boolean =>
      left.journalId === right.journalId &&
      canonicalAimockV3Json(left.fileIdentity) ===
        canonicalAimockV3Json(right.fileIdentity);
    const current = receipt(8);
    expect(() => compareLocator(receipt(7), current)).not.toThrow();
    expect(() => compareLocator(structuredClone(current), current)).toThrow("same or later");
    expect(() => compareLocator(receipt(9), current)).toThrow("same or later");
  });

  test("same-audit replay classification distinguishes immediate, unrelated, and displaced effects", () => {
    type SuffixFrame = {
      identity: "exact" | "same-row-mismatch" | "unrelated";
      immediate: boolean;
    };
    const classify = (suffix: readonly SuffixFrame[]): "absence" | "effect" => {
      const exact = suffix.find((frame) => frame.identity === "exact");
      if (suffix[0]?.identity === "same-row-mismatch")
        throw new Error("mismatched same-row effect");
      if (exact?.immediate) return "effect";
      if (exact !== undefined) throw new Error("displaced exact effect");
      return "absence";
    };
    expect(classify([{ identity: "exact", immediate: true }])).toBe("effect");
    expect(() =>
      classify([{ identity: "same-row-mismatch", immediate: true }]),
    ).toThrow();
    expect(classify([{ identity: "unrelated", immediate: true }])).toBe("absence");
    expect(() =>
      classify([
        { identity: "unrelated", immediate: true },
        { identity: "exact", immediate: false },
      ]),
    ).toThrow("displaced");
  });
});
