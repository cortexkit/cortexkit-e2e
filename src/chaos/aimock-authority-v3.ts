import { createHash, createPublicKey, verify } from "node:crypto";
import {
  CHAOS_AIMOCK_V3_DOMAIN_SEPARATIONS,
  CHAOS_AIMOCK_V3_ENCODED_FIELDS,
  CHAOS_AIMOCK_V3_RECOVERY_SEMANTIC_CLASSIFICATIONS,
  CHAOS_AIMOCK_V3_SCHEMA_CAPS,
  CHAOS_AIMOCK_V3_SCHEMA_FILES,
  MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES,
  MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES,
  type ChaosAimockV3DomainSeparationId,
  type ChaosAimockV3SchemaVersion,
} from "./aimock-v3-schema-registry.generated.js";
import {
  assertOfflineSuppliedEd25519PublicKeyForParity,
  assertOfflineSuppliedEd25519SignatureForParity,
  validateVersionedDocument,
} from "./schema.js";
export {
  CHAOS_AIMOCK_V3_SCHEMA_FILES,
  MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES,
  MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES,
  type ChaosAimockV3SchemaVersion,
} from "./aimock-v3-schema-registry.generated.js";
export const CHAOS_AIMOCK_V3_LIMITS = Object.freeze({
  signedArtifactBytes: 192 * 1024,
  signedControlPayloadBytes: 128 * 1024,
  controlRequestBytes: 1024 * 1024,
  commandBundleBytes: 10 * 1024 * 1024,
  transactionFrameBytes: 16 * 1024 * 1024,
  lifecycleBytes: 1024 * 1024,
  providerFrameBytes: 6 * 1024 * 1024,
  providerBodyBytes: 4 * 1024 * 1024,
  responseScriptBytes: 4 * 1024 * 1024,
  resultBytes: 1024 * 1024,
  operationSmallBytes: 64 * 1024,
  operationLookupBytes: 128 * 1024,
  operationCompleteBytes: 256 * 1024,
  aggregateConnectionBytes: 16 * 1024 * 1024,
  bootstrapEpochBytes: 16 * 1024 * 1024,
  diagnosticBytes: 512,
  identityBytes: 256,
  preRecoveryEmbeddedInventoryBytes:
    MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES,
  preRecoveryInventoryContentScanBytes:
    MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES,
});
const SHA = /^[0-9a-f]{64}$/;
const U64 = /^(0|[1-9][0-9]*)$/;
const MAX_U64 = 18446744073709551615n;
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const sha = (bytes: Uint8Array) =>
  createHash("sha256").update(bytes).digest("hex");
const registeredDomainDigest = (
  id: ChaosAimockV3DomainSeparationId,
  value: unknown,
): string => {
  const row = CHAOS_AIMOCK_V3_DOMAIN_SEPARATIONS.find(
    (candidate) => candidate.id === id,
  );
  if (row === undefined)
    throw new Error(`generated aimock-v3 domain separation is absent: ${id}`);
  const bytes = Buffer.from(canonicalAimockV3Json(value));
  const length = Buffer.alloc(row.lengthEncoding === "U32BE" ? 4 : 8);
  if (row.lengthEncoding === "U32BE") length.writeUInt32BE(bytes.byteLength);
  else length.writeBigUInt64BE(BigInt(bytes.byteLength));
  return sha(
    Buffer.concat([Buffer.from(row.value), Buffer.from([0]), length, bytes]),
  );
};
const sameCanonical = (left: unknown, right: unknown): boolean =>
  canonicalAimockV3Json(left) === canonicalAimockV3Json(right);

function assertHeadProjectsReceipt(
  head: Record<string, unknown>,
  receipt: Record<string, unknown>,
  label: string,
): void {
  for (const field of [
    "journalId",
    "fileIdentity",
    "sequence",
    "endOffset",
    "headDigest",
  ]) {
    if (!sameCanonical(head[field], receipt[field]))
      throw new Error(`${label} does not equal the selected prior head`);
  }
}
function compareUtf16(a: string, b: string): number {
  const al = Array.from(a).flatMap((ch) => {
    const cp = ch.codePointAt(0)!;
    return cp <= 0xffff
      ? [cp]
      : [0xd800 + ((cp - 0x10000) >> 10), 0xdc00 + ((cp - 0x10000) & 1023)];
  });
  const bl = Array.from(b).flatMap((ch) => {
    const cp = ch.codePointAt(0)!;
    return cp <= 0xffff
      ? [cp]
      : [0xd800 + ((cp - 0x10000) >> 10), 0xdc00 + ((cp - 0x10000) & 1023)];
  });
  for (let i = 0; i < Math.min(al.length, bl.length); i++)
    if (al[i] !== bl[i]) return al[i]! - bl[i]!;
  return al.length - bl.length;
}
function unicode(value: string): void {
  if (value.normalize("NFC") !== value) throw new Error("non-NFC string");
  for (let i = 0; i < value.length; i++) {
    const unit = value.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(++i);
      if (!Number.isFinite(next) || next < 0xdc00 || next > 0xdfff)
        throw new Error("unpaired surrogate");
    } else if (unit >= 0xdc00 && unit <= 0xdfff)
      throw new Error("unpaired surrogate");
  }
}
export function canonicalAimockV3Json(value: unknown): string {
  const walk = (item: unknown): string => {
    if (item === null) return "null";
    if (typeof item === "string") {
      unicode(item);
      return JSON.stringify(item);
    }
    if (typeof item === "boolean") return item ? "true" : "false";
    if (typeof item === "number") {
      if (!Number.isFinite(item) || !Number.isSafeInteger(item))
        throw new Error("unsafe JSON number");
      return JSON.stringify(item);
    }
    if (Array.isArray(item)) return `[${item.map(walk).join(",")}]`;
    if (typeof item !== "object")
      throw new Error("unsupported canonical value");
    return `{${Object.entries(item as Record<string, unknown>)
      .sort(([a], [b]) => compareUtf16(a, b))
      .map(([k, v]) => `${JSON.stringify(k)}:${walk(v)}`)
      .join(",")}}`;
  };
  return walk(value);
}
function rejectLexemes(text: string): void {
  if (
    /^\uFEFF/.test(text) ||
    /[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(text)
  )
    throw new Error("invalid JSON encoding");
  if (/:\s*-?(?:0[0-9]|[0-9]+\.[0-9]|[0-9]+[eE])/.test(text))
    throw new Error("noncanonical numeric lexeme");
}
function parseCanonical(bytes: Uint8Array): unknown {
  const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  rejectLexemes(text);
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new Error("invalid JSON");
  }
  if (canonicalAimockV3Json(value) !== text)
    throw new Error("noncanonical RFC8785 bytes");
  return value;
}
function capFor(schema: ChaosAimockV3SchemaVersion): number {
  const key = CHAOS_AIMOCK_V3_SCHEMA_CAPS[schema];
  switch (key) {
    case "signedArtifact":
      return CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes;
    case "signedControlPayload":
      return CHAOS_AIMOCK_V3_LIMITS.signedControlPayloadBytes;
    case "controlRequest":
      return CHAOS_AIMOCK_V3_LIMITS.controlRequestBytes;
    case "commandBundle":
      return CHAOS_AIMOCK_V3_LIMITS.commandBundleBytes;
    case "transaction":
      return CHAOS_AIMOCK_V3_LIMITS.transactionFrameBytes;
    case "provider":
      return CHAOS_AIMOCK_V3_LIMITS.providerFrameBytes;
    case "operation64":
      return CHAOS_AIMOCK_V3_LIMITS.operationSmallBytes;
    case "operation128":
      return CHAOS_AIMOCK_V3_LIMITS.operationLookupBytes;
    case "operation256":
      return CHAOS_AIMOCK_V3_LIMITS.operationCompleteBytes;
    case "lifecycle":
      return CHAOS_AIMOCK_V3_LIMITS.lifecycleBytes;
    case "result":
      return CHAOS_AIMOCK_V3_LIMITS.resultBytes;
    case "nativeFrame":
    case "corpus":
      throw new Error("no generic cap for this class");
    default:
      throw new Error("unclassified v3 schema");
  }
}
export function enforceChaosAimockV3CapForParity(
  length: number,
  cap: number,
): void {
  if (!Number.isSafeInteger(length) || length < 0 || length > cap)
    throw new Error("exact inclusive cap exceeded");
}
function scanForbidden(
  value: unknown,
  path = "payload",
  forbidReceipt = false,
): void {
  if (Array.isArray(value)) {
    value.forEach((x, i) => scanForbidden(x, `${path}[${i}]`, forbidReceipt));
    return;
  }
  if (value === null || typeof value !== "object") return;
  const object = value as Record<string, unknown>;
  if (
    forbidReceipt &&
    [
      "journalId",
      "fileIdentity",
      "sequence",
      "startOffset",
      "endOffset",
      "framedLength",
      "previousHeadDigest",
      "payloadSha256",
      "frameDigest",
      "headDigest",
    ].every((field) => field in object)
  )
    throw new Error(`${path} embeds a forbidden receipt shape`);
  for (const [key, child] of Object.entries(object)) {
    if (
      /(?:currentAppend|ownAppend|futureAppend).*(?:Receipt|Preview|Head|Position|Digest)/i.test(
        key,
      )
    )
      throw new Error(`${path}.${key} is a current/future self-reference`);
    const encodedClassification = key.endsWith("Base64")
      ? CHAOS_AIMOCK_V3_ENCODED_FIELDS[
          key as keyof typeof CHAOS_AIMOCK_V3_ENCODED_FIELDS
        ]
      : undefined;
    if (
      typeof child === "string" &&
      encodedClassification !== undefined &&
      (encodedClassification.kind === "canonical" ||
        encodedClassification.kind === "dynamic-canonical")
    ) {
      let decoded: Buffer;
      try {
        decoded = Buffer.from(child, "base64");
      } catch {
        throw new Error(`${path}.${key} invalid base64`);
      }
      if (decoded.length && decoded[0] === 0x7b) {
        try {
          scanForbidden(
            parseCanonical(decoded),
            `${path}.${key}<decoded>`,
            forbidReceipt ||
              key === "matcherBytesBase64" ||
              key === "responseScriptBytesBase64",
          );
        } catch (error) {
          if (
            error instanceof Error &&
            (error.message.includes("self-reference") ||
              error.message.includes("receipt shape"))
          )
            throw error;
        }
      }
    }
    scanForbidden(child, `${path}.${key}`, forbidReceipt);
  }
}
function recursiveSemantics(value: unknown, path = "payload"): void {
  if (Array.isArray(value)) {
    value.forEach((item, index) =>
      recursiveSemantics(item, `${path}[${index}]`),
    );
    return;
  }
  if (value === null || typeof value !== "object") return;
  const object = value as Record<string, unknown>;
  if (
    typeof object.notBefore === "string" &&
    typeof object.expiresAt === "string" &&
    assertCanonicalU64ForParity(object.notBefore) >=
      assertCanonicalU64ForParity(object.expiresAt)
  )
    throw new Error(`${path} validity interval is empty`);
  if (
    "authorityReceipt" in object &&
    "authorityHead" in object &&
    "episodesHead" in object &&
    "commandsHead" in object &&
    "auditHead" in object
  ) {
    for (const axis of ["authority", "episodes", "commands", "audit"]) {
      const receipt = object[`${axis}Receipt`] as Record<
          string,
          unknown
        > | null,
        head = object[`${axis}Head`] as Record<string, unknown>;
      if (receipt === null) {
        if (
          head.sequence !== "0" ||
          head.endOffset !== "0" ||
          head.headDigest !== "0".repeat(64)
        )
          throw new Error(`${path}.${axis} synthetic genesis head`);
      } else if (
        receipt.journalId !== head.journalId ||
        receipt.fileIdentity === undefined ||
        canonicalAimockV3Json(receipt.fileIdentity) !==
          canonicalAimockV3Json(head.fileIdentity) ||
        receipt.sequence !== head.sequence ||
        receipt.endOffset !== head.endOffset ||
        receipt.headDigest !== head.headDigest
      )
        throw new Error(`${path}.${axis} receipt/head drift`);
    }
  }
  switch (object.tag) {
    case "AimockDeathProof":
      if (
        object.proofDigest !==
        registeredDomainDigest("deathProof", object.proofPayload)
      )
        throw new Error(`${path}.proofDigest drift`);
      break;
    case "ProviderRequestIdentity":
      if (
        object.providerRequestIdentitySha256 !==
        registeredDomainDigest("providerRequest", {
          method: object.method,
          rawTarget: object.rawTarget,
          normalizedHeaders: object.normalizedHeaders,
          bodyIdentity: object.bodyIdentity,
        })
      )
        throw new Error(`${path}.providerRequestIdentitySha256 drift`);
      break;
    case "HandlerClosureProof":
    case "QuiescenceEvidence":
    case "DeliveryRequest": {
      const field =
          object.tag === "HandlerClosureProof"
            ? "proofSha256"
            : object.tag === "QuiescenceEvidence"
              ? "quiescenceEvidenceSha256"
              : "deliveryRequestSha256",
        domainId: ChaosAimockV3DomainSeparationId =
          object.tag === "HandlerClosureProof"
            ? "handlerClosureProof"
            : object.tag === "QuiescenceEvidence"
              ? "quiescenceEvidence"
              : "deliveryRequest",
        copy = { ...object };
      delete copy[field];
      if (object[field] !== registeredDomainDigest(domainId, copy))
        throw new Error(`${path}.${field} drift`);
      break;
    }
    case "RequiredFsyncReceiptVector":
      if (
        object.vectorSha256 !==
        registeredDomainDigest("requiredFsyncVector", object.items)
      )
        throw new Error(`${path}.vectorSha256 drift`);
      break;
    case "JournalAppendCopyOnlyEffectAbsenceEvidence": {
      const source = object.source as Record<string, unknown>;
      const expectation =
        source.tag === "ObservedCopyOnlyAbsenceSource"
          ? (source.historicalAppendExpectation as Record<string, unknown>)
          : (source.resolvedAppendExpectation as Record<string, unknown>);
      if (
        source.tag === "DependentCopyOnlyAbsenceSource" &&
        !sameCanonical(
          source.resolvedDependency,
          expectation.resolvedDependency,
        )
      )
        throw new Error(`${path} dependent copy-only producer mismatch`);
      if (
        !sameCanonical(object.materializedPayloadBytes, expectation.payloadBytes)
      )
        throw new Error(`${path} copy-only materialized payload drift`);
      const payload = object.materializedPayloadBytes as Record<string, unknown>;
      if (object.materializedPayloadSha256 !== payload.sha256)
        throw new Error(`${path} copy-only materialized payload digest drift`);
      assertHeadProjectsReceipt(
        object.destinationHead as Record<string, unknown>,
        expectation.priorHead as Record<string, unknown>,
        `${path}.destinationHead`,
      );
      break;
    }
    case "SameAuditJournalAppendEffectAbsenceEvidence": {
      const intent = object.historicalIntentReceipt as Record<string, unknown>;
      const recipe = object.effectAuditAppendRecipe as Record<string, unknown>;
      const expectation = object.materializedAppendExpectation as Record<
        string,
        unknown
      >;
      if (
        intent.journalId !== "aimock-audit.v3.jsonl" ||
        recipe.journalId !== "aimock-audit.v3.jsonl" ||
        expectation.journalId !== "aimock-audit.v3.jsonl" ||
        expectation.genesisJournal !== false ||
        !sameCanonical(expectation.priorReceipt, intent) ||
        expectation.payloadSchemaVersion !== recipe.payloadSchemaVersion ||
        !sameCanonical(expectation.payloadBytes, recipe.payloadBytes)
      )
        throw new Error(`${path} same-audit materialization drift`);
      assertHeadProjectsReceipt(
        expectation.priorHead as Record<string, unknown>,
        intent,
        `${path}.materializedAppendExpectation.priorHead`,
      );
      if (
        (object.preRecoveryAuditHead as Record<string, unknown>).journalId !==
        "aimock-audit.v3.jsonl"
      )
        throw new Error(`${path} same-audit pre-recovery head drift`);
      break;
    }
    case "FilesystemMutationEffectAbsenceEvidence": {
      const observed = object.observedTargetIdentityBytes as Record<
        string,
        unknown
      >;
      if (
        !sameCanonical(object.plannedTargetIdentityBytes, observed) ||
        object.observedTargetIdentitySha256 !== observed.sha256
      )
        throw new Error(`${path} filesystem absence descriptor observation drift`);
      break;
    }
  }
  for (const [key, child] of Object.entries(object)) {
    if (
      typeof child === "string" &&
      /^(?:device|inode|size|mtimeNs|ctimeNs|nlink|blocks|mode|allocationUnit|sequence|startOffset|endOffset|framedLength|byteLength|.*ByteLength|.*Count|.*Generation|.*Start|notBefore|expiresAt|operationSequence|acceptedOrdinal|prospectiveAcceptedOrdinal)$/.test(
        key,
      )
    )
      assertCanonicalU64ForParity(
        child,
        (key === "sequence" && object.tag !== "JournalHeadBinding") ||
          /^(?:.*Generation|.*Start|operationSequence)$/.test(key),
      );
    if (key.endsWith("Base64") && typeof child === "string") {
      const decoded = Buffer.from(child, "base64");
      if (decoded.toString("base64") !== child)
        throw new Error(`${path}.${key} is noncanonical base64`);
      if (key.includes("signature") || key.includes("Signature")) {
        if (decoded.byteLength !== 64)
          throw new Error(`${path}.${key} signature length drift`);
      }
      if (key.toLowerCase().includes("challenge") && decoded.byteLength !== 32)
        throw new Error(`${path}.${key} challenge length drift`);
      const prefix = key.slice(0, -6);
      const base = prefix.replace(/Bytes$/u, "");
      for (const digestKey of [
        `${prefix}Sha256`,
        `${base}Sha256`,
        `${prefix}Digest`,
        `${base}Digest`,
      ])
        if (
          typeof object[digestKey] === "string" &&
          sha(decoded) !== object[digestKey]
        )
          throw new Error(
            `${path}.${digestKey} does not hash exact decoded bytes`,
          );
      for (const lengthKey of [
        `${prefix}ByteLength`,
        `${base}ByteLength`,
        "byteLength",
      ])
        if (
          typeof object[lengthKey] === "string" &&
          BigInt(object[lengthKey] as string) !== BigInt(decoded.byteLength)
        )
          throw new Error(`${path}.${lengthKey} length drift`);
      if (
        object.tag === "CanonicalBytes" &&
        (object.sha256 !== sha(decoded) ||
          object.byteLength !== String(decoded.byteLength))
      )
        throw new Error(`${path} CanonicalBytes drift`);
      const qualified = `${path}.${key}`;
      if (
        /responseScript|rawBody|bodyBytes/.test(qualified) &&
        decoded.byteLength > CHAOS_AIMOCK_V3_LIMITS.providerBodyBytes
      )
        throw new Error(`${qualified} raw body/script cap exceeded`);
      if (
        /resultBytes|rejectionResult|abandonmentResult/.test(qualified) &&
        decoded.byteLength > CHAOS_AIMOCK_V3_LIMITS.resultBytes
      )
        throw new Error(`${qualified} exact result cap exceeded`);
      if (
        /(?:action|witness|freshness|death|proof).*Envelope|DeathProof|OpaqueNativeEvidence|nativeEvidence/i.test(
          qualified,
        ) &&
        decoded.byteLength > CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes
      )
        throw new Error(`${qualified} embedded signed-artifact cap exceeded`);
      if (
        /controlRequest/i.test(qualified) &&
        decoded.byteLength > CHAOS_AIMOCK_V3_LIMITS.controlRequestBytes
      )
        throw new Error(`${qualified} control cap exceeded`);
      if (
        /commandBundle/i.test(qualified) &&
        decoded.byteLength > CHAOS_AIMOCK_V3_LIMITS.commandBundleBytes
      )
        throw new Error(`${qualified} bundle cap exceeded`);
    }
    recursiveSemantics(child, `${path}.${key}`);
  }
}
function declaredInnerSchemas(value: unknown, path = "payload"): void {
  if (Array.isArray(value)) {
    value.forEach((item, index) =>
      declaredInnerSchemas(item, `${path}[${index}]`),
    );
    return;
  }
  if (value === null || typeof value !== "object") return;
  const object = value as Record<string, unknown>;
  for (const [field, child] of Object.entries(object)) {
    if (!field.endsWith("Base64")) {
      declaredInnerSchemas(child, `${path}.${field}`);
      continue;
    }
    const classification =
      CHAOS_AIMOCK_V3_ENCODED_FIELDS[
        field as keyof typeof CHAOS_AIMOCK_V3_ENCODED_FIELDS
      ];
    if (!classification)
      throw new Error(`${path}.${field} has no encoded-field classification`);
    if (
      classification.kind !== "canonical" &&
      classification.kind !== "dynamic-canonical"
    )
      continue;
    if (child === null) continue;
    let expected: string | undefined =
      "expectedSchema" in classification
        ? classification.expectedSchema
        : undefined;
    if (
      !expected &&
      field === "payloadBase64" &&
      object.schemaVersion === "chaos.signed-control-envelope/v3"
    ) {
      expected = {
        "action-identity": "chaos.action-identity/v3",
        "aimock-witness": "chaos.aimock-witness/v3",
        "aimock-freshness-lease": "chaos.aimock-freshness-lease/v3",
      }[String(object.payloadType)];
    } else if (
      !expected &&
      field === "payloadBytesBase64" &&
      "payloadEncoding" in object
    ) {
      expected = {
        CanonicalPayload: String(object.payloadSchemaVersion),
        SingleSignerEnvelope: "chaos.aimock-single-signer-envelope/v1",
        DualSignerEnvelope: "chaos.aimock-dual-signer-envelope/v1",
      }[String(object.payloadEncoding)];
    } else if (!expected && field === "priorPayloadBytesBase64") {
      expected = {
        Held: "chaos.aimock-held/v3",
        ReleaseAuthorized: "chaos.aimock-command-applied/v3",
      }[String(object.priorState)];
    } else if (!expected && "selectorField" in classification) {
      expected = String(object[classification.selectorField]);
    }
    if (!expected || !(expected in CHAOS_AIMOCK_V3_SCHEMA_FILES))
      throw new Error(`${path}.${field} selects an unknown inner schema`);
    const bytes = Buffer.from(String(child), "base64");
    const nested = parseChaosAimockV3ArtifactForParity(
      bytes,
      expected as ChaosAimockV3SchemaVersion,
    ) as Record<string, unknown>;
    if (expected === "chaos.signed-control-envelope/v3") {
      const required = field.startsWith("actionEnvelope")
        ? "action-identity"
        : field.startsWith("witnessEnvelope")
          ? "aimock-witness"
          : field.startsWith("freshnessLeaseEnvelope")
            ? "aimock-freshness-lease"
            : undefined;
      if (required && nested.payloadType !== required)
        throw new Error(`${path}.${field} signed-control payload type drift`);
    }
  }
}
function directEffectRecipes(
  object: Record<string, unknown>,
): Record<string, unknown>[] {
  return Object.values(object).filter(
    (value): value is Record<string, unknown> =>
      value !== null &&
      typeof value === "object" &&
      (value as Record<string, unknown>).tag === "EffectAuditAppendRecipe",
  );
}

function recoveryPredecessorClass(kind: string): string {
  const classification = CHAOS_AIMOCK_V3_RECOVERY_SEMANTIC_CLASSIFICATIONS.find(
    (entry) => entry.kind === kind,
  );
  if (classification === undefined)
    throw new Error(`missing generated recovery semantic classification for ${kind}`);
  return classification.predecessorClass;
}

function validateHistoricalReconciliation(
  object: Record<string, unknown>,
): void {
  const historicalKind = String(object.historicalKind);
  const intended = object.historicalIntendedDisposition as Record<
    string,
    unknown
  >;
  const reconciliation = object.reconciliationDisposition as Record<
    string,
    unknown
  >;
  if (
    intended.kind !== historicalKind ||
    reconciliation.kind !== "ReconcileIncompleteRecoveryArtifact" ||
    object.kind !== "ReconcileIncompleteRecoveryArtifact"
  )
    throw new Error("historical reconciliation disposition kind drift");
  const intendedDigest = registeredDomainDigest(
    "historicalIntendedDisposition",
    intended,
  );
  if (object.historicalIntendedDispositionSha256 !== intendedDigest)
    throw new Error("historical intended disposition digest drift");
  const effect = object.historicalEffect as Record<string, unknown> | null;
  if (effect !== null && effect.resultingDispositionSha256 !== intendedDigest)
    throw new Error("historical effect disposition digest drift");

  const hasIntent = object.historicalIntentReceipt !== null;
  const hasEffect = effect !== null;
  const hasCompletion = object.historicalCompletionReceipt !== null;
  const completionTag = object.historicalCompletionResultTag;
  const inventories = object.historicalInventoryReceipts as unknown[];
  const phase = String(object.historicalPhase);
  const validPhase =
    (phase === "PlanOnly" &&
      !hasIntent &&
      !hasEffect &&
      !hasCompletion &&
      completionTag === null &&
      inventories.length === 0) ||
    (phase === "IntentWithoutEffect" &&
      hasIntent &&
      !hasEffect &&
      !hasCompletion &&
      completionTag === null &&
      inventories.length === 0) ||
    (phase === "EffectWithoutCompletion" &&
      hasIntent &&
      hasEffect &&
      !hasCompletion &&
      completionTag === null &&
      inventories.length === 0) ||
    (phase === "CompletionWithoutInventories" &&
      hasIntent &&
      hasCompletion &&
      completionTag !== null &&
      inventories.length === 0) ||
    (phase === "InventoriesWithoutSeal" &&
      hasIntent &&
      hasCompletion &&
      completionTag !== null &&
      inventories.length >= 1 &&
      inventories.length <= 4);
  if (
    !validPhase ||
    (completionTag === "Applied" && !hasEffect) ||
    (completionTag === "NoOp" && hasEffect)
  )
    throw new Error("historical reconciliation phase/effect shape drift");

  const proof = object.proofReason !== null;
  const replay = object.replayEvidence !== null;
  if (reconciliation.tag === "HistoricalNoOpProven") {
    if (hasEffect || proof === replay)
      throw new Error("historical no-op proof/replay xor drift");
    if (
      phase === "PlanOnly" &&
      (proof ||
        (object.replayEvidence as Record<string, unknown>).tag !==
          "PlanOnlyReplayAbsenceEvidence")
    )
      throw new Error("plan-only reconciliation requires replay absence");
    if (completionTag === "NoOp" && (!proof || replay))
      throw new Error("historical NoOp completion requires its proof");
  } else if (reconciliation.tag === "HistoricalEffectReconciled") {
    if (!hasEffect || proof || replay)
      throw new Error("historical effect reconciliation evidence drift");
  } else throw new Error("historical reconciliation disposition drift");

  const locator = object.historicalArtifactReceipt as Record<string, unknown>;
  const expectedLocator =
    phase === "PlanOnly"
      ? object.historicalRecoveryPlanReceipt
      : phase === "IntentWithoutEffect"
        ? object.historicalIntentReceipt
        : phase === "EffectWithoutCompletion" &&
            effect?.tag === "HistoricalJournalEffectReceipt" &&
            (effect.resultingReceipt as Record<string, unknown>).journalId ===
              "aimock-audit.v3.jsonl"
          ? effect.resultingReceipt
          : phase === "EffectWithoutCompletion"
            ? object.historicalIntentReceipt
            : phase === "CompletionWithoutInventories"
              ? object.historicalCompletionReceipt
              : inventories.at(-1);
  const auditHead = object.historicalAuditHead as Record<string, unknown>;
  if (
    !sameCanonical(locator, expectedLocator) ||
    locator.journalId !== "aimock-audit.v3.jsonl" ||
    auditHead.journalId !== "aimock-audit.v3.jsonl" ||
    BigInt(String(locator.sequence)) > BigInt(String(auditHead.sequence))
  )
    throw new Error("historical reconciliation locator drift");
  if (replay) {
    const evidence = object.replayEvidence as Record<string, unknown>;
    if (
      evidence.historicalPlanId !== object.historicalPlanId ||
      evidence.historicalRepairId !== object.historicalRepairId ||
      !sameCanonical(evidence.historicalArtifactReceipt, locator) ||
      (evidence.tag === "IntentWithoutEffectReplayAbsenceEvidence" &&
        !sameCanonical(
          evidence.historicalIntentReceipt,
          object.historicalIntentReceipt,
        ))
    )
      throw new Error("historical replay evidence locator drift");
    if (evidence.tag === "IntentWithoutEffectReplayAbsenceEvidence") {
      const absence = evidence.effectAbsence as Record<string, unknown>;
      if (
        "historicalIntentReceipt" in absence &&
        !sameCanonical(
          absence.historicalIntentReceipt,
          object.historicalIntentReceipt,
        )
      )
        throw new Error("historical effect absence intent receipt drift");
      if (absence.tag === "SameAuditJournalAppendEffectAbsenceEvidence") {
        const recipe = absence.effectAuditAppendRecipe as Record<
          string,
          unknown
        >;
        const predecessor = recipe.predecessorSource as Record<string, unknown>;
        if (
          predecessor.planId !== object.historicalPlanId ||
          predecessor.repairId !== object.historicalRepairId ||
          predecessor.kind !== object.historicalKind ||
          !sameCanonical(absence.preRecoveryAuditHead, object.historicalAuditHead)
        )
          throw new Error("historical same-audit current-row identity drift");
      }
    }
  }
}

export type PreRecoveryInventoryCategoryForParity =
  | "ImmutableBundles"
  | "IngressBodies"
  | "HandlerClosures"
  | "EpisodeBoundaries";
export interface PreRecoveryInventoryScopeForParity {
  readonly volumeGeneration: string;
  readonly volumeEnrollmentHeadDigest: string;
  readonly preRecoveryHeads: readonly [
    Readonly<Record<string, unknown>>,
    Readonly<Record<string, unknown>>,
    Readonly<Record<string, unknown>>,
  ];
}
export interface PreRecoveryPhysicalInventoryObservationForParity {
  readonly relPath: Uint8Array;
  readonly directoryEntryIdentity: Readonly<Record<string, unknown>>;
  readonly contentIdentity: Readonly<Record<string, unknown>>;
}
export interface RetainedStoreReplayEntryForParity {
  readonly receipt: Readonly<Record<string, unknown>>;
  readonly payloadBytes: Uint8Array;
  readonly framedBytes: Uint8Array;
}
export interface BuiltPreRecoveryInventoryRootForParity {
  readonly preimage: Readonly<Record<string, unknown>>;
  readonly rootDigest: string;
}
export interface PreRecoveryEmbeddedInventoryCategorySizes {
  readonly ImmutableBundles: number;
  readonly IngressBodies: number;
  readonly HandlerClosures: number;
  readonly EpisodeBoundaries: number;
}
export class PreRecoveryEmbeddedInventoryCapError extends Error {
  readonly categorySizes: Readonly<PreRecoveryEmbeddedInventoryCategorySizes>;
  readonly totalBytes: number;
  readonly maximumBytes = MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES;
  constructor(categorySizes: PreRecoveryEmbeddedInventoryCategorySizes) {
    const totalBytes = Object.values(categorySizes).reduce(
      (total, size) => total + size,
      0,
    );
    super(
      `pre-recovery embedded inventory cap exceeded: ImmutableBundles=${categorySizes.ImmutableBundles}, IngressBodies=${categorySizes.IngressBodies}, HandlerClosures=${categorySizes.HandlerClosures}, EpisodeBoundaries=${categorySizes.EpisodeBoundaries}, total=${totalBytes}, maximum=${MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES}`,
    );
    this.name = "PreRecoveryEmbeddedInventoryCapError";
    this.categorySizes = Object.freeze({ ...categorySizes });
    this.totalBytes = totalBytes;
  }
}
export function enforcePreRecoveryEmbeddedInventoryCapForParity(
  categorySizes: PreRecoveryEmbeddedInventoryCategorySizes,
): number {
  const sizes = Object.values(categorySizes);
  const total = sizes.reduce((sum, size) => sum + size, 0);
  if (
    sizes.some((size) => !Number.isSafeInteger(size) || size < 0) ||
    total > MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES
  )
    throw new PreRecoveryEmbeddedInventoryCapError(categorySizes);
  return total;
}
export interface PreRecoveryInventoryContentScanCategoryTotals {
  readonly ImmutableBundles: number;
  readonly IngressBodies: number;
}
export class PreRecoveryInventoryContentScanCapError extends Error {
  readonly bytesScanned: number;
  readonly offendingFileSize: number;
  readonly categoryTotals: Readonly<PreRecoveryInventoryContentScanCategoryTotals>;
  readonly maximumBytes = MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES;
  constructor(
    bytesScanned: number,
    offendingFileSize: number,
    categoryTotals: PreRecoveryInventoryContentScanCategoryTotals,
  ) {
    super(
      `pre-recovery inventory content scan cap exceeded before file read: bytesScanned=${bytesScanned}, offendingFileSize=${offendingFileSize}, ImmutableBundles=${categoryTotals.ImmutableBundles}, IngressBodies=${categoryTotals.IngressBodies}, maximum=${MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES}`,
    );
    this.name = "PreRecoveryInventoryContentScanCapError";
    this.bytesScanned = bytesScanned;
    this.offendingFileSize = offendingFileSize;
    this.categoryTotals = Object.freeze({ ...categoryTotals });
  }
}
export class PreRecoveryInventoryContentScanBudgetForParity {
  #bytesScanned = 0;
  #categoryTotals: PreRecoveryInventoryContentScanCategoryTotals = {
    ImmutableBundles: 0,
    IngressBodies: 0,
  };
  admitFileBeforeRead(
    category: "ImmutableBundles" | "IngressBodies",
    fileSize: number,
  ): void {
    if (!Number.isSafeInteger(fileSize) || fileSize < 0)
      throw new Error("pre-recovery inventory content size is not a safe nonnegative integer");
    const perFileMaximum =
      category === "ImmutableBundles"
        ? CHAOS_AIMOCK_V3_LIMITS.commandBundleBytes
        : CHAOS_AIMOCK_V3_LIMITS.providerBodyBytes;
    if (fileSize > perFileMaximum)
      throw new Error(`pre-recovery ${category} file exceeds its per-file cap`);
    if (
      fileSize >
      MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES - this.#bytesScanned
    )
      throw new PreRecoveryInventoryContentScanCapError(
        this.#bytesScanned,
        fileSize,
        this.#categoryTotals,
      );
    this.#bytesScanned += fileSize;
    this.#categoryTotals = {
      ...this.#categoryTotals,
      [category]: this.#categoryTotals[category] + fileSize,
    };
  }
  snapshot(): Readonly<{
    bytesScanned: number;
    categoryTotals: PreRecoveryInventoryContentScanCategoryTotals;
  }> {
    return Object.freeze({
      bytesScanned: this.#bytesScanned,
      categoryTotals: Object.freeze({ ...this.#categoryTotals }),
    });
  }
}
const PRE_RECOVERY_HEAD_JOURNALS = [
  "aimock-episodes.v3.jsonl",
  "aimock-commands.v3.jsonl",
  "aimock-audit.v3.jsonl",
] as const;
const PRE_RECOVERY_ARM_TAGS = {
  ImmutableBundles: "PreRecoveryImmutableBundlesInventoryRootPreimage",
  IngressBodies: "PreRecoveryIngressBodiesInventoryRootPreimage",
  HandlerClosures: "PreRecoveryHandlerClosuresInventoryRootPreimage",
  EpisodeBoundaries: "PreRecoveryEpisodeBoundariesInventoryRootPreimage",
} as const;
const PRE_RECOVERY_PLAN_BINDINGS = [
  [
    "ImmutableBundles",
    "preRecoveryImmutableBundlesInventory",
    "preRecoveryImmutableBundleInventoryRoot",
  ],
  [
    "IngressBodies",
    "preRecoveryIngressBodiesInventory",
    "preRecoveryIngressBodyInventoryRoot",
  ],
  [
    "HandlerClosures",
    "preRecoveryHandlerClosuresInventory",
    "preRecoveryHandlerClosureInventoryRoot",
  ],
  [
    "EpisodeBoundaries",
    "preRecoveryEpisodeBoundariesInventory",
    "preRecoveryEpisodeBoundaryInventoryRoot",
  ],
] as const;
const PRE_RECOVERY_PLAN_HEAD_FIELDS = [
  "preRecoveryEpisodesHead",
  "preRecoveryCommandsHead",
  "preRecoveryAuditHead",
] as const;
const compareBytes = (left: Uint8Array, right: Uint8Array): number =>
  Buffer.compare(Buffer.from(left), Buffer.from(right));
const preRecoveryVectorDigest = (items: unknown): string =>
  registeredDomainDigest("preRecoveryInventoryVector", items);
const preRecoveryRootDigest = (preimage: unknown): string =>
  registeredDomainDigest("preRecoveryInventoryRoot", preimage);
function canonicalBytesForPreRecoveryPath(bytes: Uint8Array): Record<string, unknown> {
  return {
    schemaVersion: "chaos.aimock-recovery-nested/v1",
    tag: "CanonicalBytes",
    bytesBase64: Buffer.from(bytes).toString("base64"),
    byteLength: String(bytes.byteLength),
    sha256: sha(bytes),
  };
}
function clonePreRecoveryValue<T>(value: T): T {
  return structuredClone(value);
}
function validatePreRecoveryHeads(heads: unknown): asserts heads is Array<Record<string, unknown>> {
  if (!Array.isArray(heads) || heads.length !== PRE_RECOVERY_HEAD_JOURNALS.length)
    throw new Error("preRecoveryHeads must contain the exact three-journal vector");
  heads.forEach((head, index) => {
    if (
      head === null ||
      typeof head !== "object" ||
      (head as Record<string, unknown>).journalId !==
        PRE_RECOVERY_HEAD_JOURNALS[index]
    )
      throw new Error(`preRecoveryHeads[${index}] wrong journal role or order`);
  });
}
function physicalInventoryPathBytes(
  item: Record<string, unknown>,
  directoryIdentity: Record<string, unknown>,
  category: "ImmutableBundles" | "IngressBodies",
): Buffer {
  const relPath = item.relPath as Record<string, unknown>;
  if (relPath?.tag !== "CanonicalBytes" || typeof relPath.bytesBase64 !== "string")
    throw new Error("physical inventory relPath is not CanonicalBytes");
  const bytes = Buffer.from(relPath.bytesBase64, "base64");
  if (
    bytes.toString("base64") !== relPath.bytesBase64 ||
    relPath.byteLength !== String(bytes.byteLength) ||
    relPath.sha256 !== sha(bytes)
  )
    throw new Error("physical inventory relPath CanonicalBytes drift");
  const entry = item.directoryEntryIdentity as Record<string, unknown>;
  const entryName = entry?.entryName;
  if (typeof entryName !== "string")
    throw new Error("physical inventory entryName is absent");
  if (!bytes.equals(Buffer.from(entryName, "utf8")))
    throw new Error("physical inventory relPath/entryName byte mismatch");
  if (
    bytes.byteLength === 0 ||
    bytes.byteLength > 255 ||
    entryName === "." ||
    entryName === ".." ||
    bytes.some((byte) => byte === 0 || byte < 0x20 || byte === 0x2f || byte === 0x5c)
  )
    throw new Error("physical inventory relPath is not one legal entry-name component");
  const expectedName =
    category === "ImmutableBundles"
      ? /^[0-9a-f]{64}\.json$/u
      : /^[1-9][0-9]*-[0-9a-f]{64}\.bin$/u;
  if (!expectedName.test(entryName))
    throw new Error("physical inventory relPath violates its category grammar");
  if (!sameCanonical(entry.directoryIdentity, directoryIdentity))
    throw new Error("physical inventory directory identity drift");
  const fileIdentity = entry.fileIdentity as Record<string, unknown> | null;
  if (fileIdentity === null || typeof fileIdentity !== "object")
    throw new Error("physical inventory file identity must be present");
  if (!sameCanonical(fileIdentity.contentIdentity, item.contentIdentity))
    throw new Error("physical inventory content identity drift");
  const expectedDirectoryRole =
    category === "ImmutableBundles"
      ? "CommandBundleDirectory"
      : "IngressBodyDirectory";
  const expectedFileRole =
    category === "ImmutableBundles"
      ? "ImmutableCommandBundleT0"
      : "ImmutableIngressBody";
  if (
    directoryIdentity.directoryRole !== expectedDirectoryRole ||
    fileIdentity.fileRole !== expectedFileRole
  )
    throw new Error("physical inventory category identity role drift");
  return bytes;
}
export function validatePreRecoveryInventoryRootPreimageForParity(
  value: unknown,
  expectedCategory?: PreRecoveryInventoryCategoryForParity,
): string {
  if (value === null || typeof value !== "object" || Array.isArray(value))
    throw new Error("pre-recovery inventory root preimage must be an object");
  const object = value as Record<string, unknown>;
  const category = object.category as PreRecoveryInventoryCategoryForParity;
  if (!(category in PRE_RECOVERY_ARM_TAGS))
    throw new Error("unknown pre-recovery inventory category");
  if (expectedCategory !== undefined && category !== expectedCategory)
    throw new Error("pre-recovery inventory category substitution");
  const expectedFields = [
    "schemaVersion",
    "tag",
    "category",
    "volumeGeneration",
    "volumeEnrollmentHeadDigest",
    "preRecoveryHeads",
    ...(category === "ImmutableBundles" || category === "IngressBodies"
      ? ["directoryIdentity"]
      : []),
    "items",
    "itemCount",
    "vectorDigest",
  ];
  const actualFields = Object.keys(object);
  if (
    actualFields.length !== expectedFields.length ||
    actualFields.some((field) => !expectedFields.includes(field))
  )
    throw new Error("pre-recovery inventory root preimage fields drift");
  if (
    object.schemaVersion !== "chaos.aimock-recovery-nested/v1" ||
    object.tag !== PRE_RECOVERY_ARM_TAGS[category]
  )
    throw new Error("pre-recovery inventory arm version/tag drift");
  validatePreRecoveryHeads(object.preRecoveryHeads);
  const items = object.items;
  if (!Array.isArray(items)) throw new Error("pre-recovery inventory items must be an array");
  if (
    typeof object.itemCount !== "string" ||
    assertCanonicalU64ForParity(object.itemCount) !== BigInt(items.length)
  )
    throw new Error("pre-recovery inventory itemCount drift");
  if (object.vectorDigest !== preRecoveryVectorDigest(items))
    throw new Error("pre-recovery inventory vectorDigest drift");
  if (category === "ImmutableBundles" || category === "IngressBodies") {
    const directoryIdentity = object.directoryIdentity as Record<string, unknown>;
    if (directoryIdentity === null || typeof directoryIdentity !== "object")
      throw new Error("physical inventory directory identity is absent");
    const expectedDirectoryRole =
      category === "ImmutableBundles"
        ? "CommandBundleDirectory"
        : "IngressBodyDirectory";
    if (directoryIdentity.directoryRole !== expectedDirectoryRole)
      throw new Error("physical inventory category directory role drift");
    let prior: Buffer | undefined;
    for (const itemValue of items) {
      const item = itemValue as Record<string, unknown>;
      if (item?.tag !== "PreRecoveryPhysicalInventoryItem")
        throw new Error("physical inventory item tag drift");
      const key = physicalInventoryPathBytes(item, directoryIdentity, category);
      if (prior !== undefined && compareBytes(prior, key) >= 0)
        throw new Error("physical inventory items are unsorted or duplicate relPath identities");
      prior = key;
    }
  } else {
    let prior: bigint | undefined;
    for (const itemValue of items) {
      const item = itemValue as Record<string, unknown>;
      if (item?.tag !== "PreRecoveryJournalInventoryItem")
        throw new Error("journal inventory item tag drift");
      if (typeof item.position !== "string")
        throw new Error("journal inventory position is not a PositiveU64");
      const position = assertCanonicalU64ForParity(item.position, true);
      if (prior !== undefined && prior >= position)
        throw new Error("journal inventory items are unsorted or duplicate positions");
      prior = position;
    }
  }
  return preRecoveryRootDigest(object);
}
export function buildPreRecoveryPhysicalInventoryRootForParity(
  category: "ImmutableBundles" | "IngressBodies",
  scope: PreRecoveryInventoryScopeForParity,
  directoryIdentity: Readonly<Record<string, unknown>>,
  contentScan: PreRecoveryInventoryContentScanBudgetForParity,
  observations: readonly PreRecoveryPhysicalInventoryObservationForParity[],
): BuiltPreRecoveryInventoryRootForParity {
  const items = observations.map((observation) => ({
    schemaVersion: "chaos.aimock-recovery-nested/v1",
    tag: "PreRecoveryPhysicalInventoryItem",
    relPath: canonicalBytesForPreRecoveryPath(observation.relPath),
    directoryEntryIdentity: clonePreRecoveryValue(observation.directoryEntryIdentity),
    contentIdentity: clonePreRecoveryValue(observation.contentIdentity),
  }));
  items.sort((left, right) =>
    compareBytes(
      Buffer.from(left.relPath.bytesBase64 as string, "base64"),
      Buffer.from(right.relPath.bytesBase64 as string, "base64"),
    ),
  );
  let priorPath: Buffer | undefined;
  for (const item of items) {
    const path = physicalInventoryPathBytes(
      item,
      directoryIdentity as Record<string, unknown>,
      category,
    );
    if (priorPath !== undefined && compareBytes(priorPath, path) >= 0)
      throw new Error(
        "physical inventory items are unsorted or duplicate relPath identities",
      );
    priorPath = path;
    const byteLength = (item.contentIdentity as Record<string, unknown>)
      .byteLength;
    if (typeof byteLength !== "string")
      throw new Error("physical inventory content byteLength is absent");
    const size = assertCanonicalU64ForParity(byteLength);
    if (size > BigInt(Number.MAX_SAFE_INTEGER))
      throw new Error("physical inventory content byteLength exceeds safe scan accounting");
    contentScan.admitFileBeforeRead(category, Number(size));
  }
  const preimage = {
    schemaVersion: "chaos.aimock-recovery-nested/v1",
    tag: PRE_RECOVERY_ARM_TAGS[category],
    category,
    volumeGeneration: scope.volumeGeneration,
    volumeEnrollmentHeadDigest: scope.volumeEnrollmentHeadDigest,
    preRecoveryHeads: clonePreRecoveryValue(scope.preRecoveryHeads),
    directoryIdentity: clonePreRecoveryValue(directoryIdentity),
    items,
    itemCount: String(items.length),
    vectorDigest: preRecoveryVectorDigest(items),
  };
  const rootDigest = validatePreRecoveryInventoryRootPreimageForParity(
    preimage,
    category,
  );
  return Object.freeze({ preimage: Object.freeze(preimage), rootDigest });
}
export function buildPreRecoveryJournalInventoryRootForParity(
  category: "HandlerClosures" | "EpisodeBoundaries",
  scope: PreRecoveryInventoryScopeForParity,
  retainedReplay: readonly RetainedStoreReplayEntryForParity[],
  retainedPositions: readonly string[],
): BuiltPreRecoveryInventoryRootForParity {
  const expectedJournal =
    category === "HandlerClosures"
      ? "aimock-audit.v3.jsonl"
      : "aimock-episodes.v3.jsonl";
  const replayByPosition = new Map<string, RetainedStoreReplayEntryForParity>();
  for (const replay of retainedReplay) {
    const receipt = replay.receipt;
    if (receipt.journalId !== expectedJournal) continue;
    const position = String(receipt.sequence);
    assertCanonicalU64ForParity(position, true);
    if (replayByPosition.has(position))
      throw new Error("retained descriptor replay has a duplicate position");
    if (
      receipt.payloadSha256 !== sha(replay.payloadBytes) ||
      receipt.frameDigest !== sha(replay.framedBytes)
    )
      throw new Error("retained descriptor replay receipt frame/payload drift");
    replayByPosition.set(position, replay);
  }
  const seen = new Set<string>();
  const items = retainedPositions.map((position) => {
    assertCanonicalU64ForParity(position, true);
    if (!seen.add(position))
      throw new Error("duplicate retained journal inventory position");
    const replay = replayByPosition.get(position);
    if (replay === undefined)
      throw new Error("retained journal inventory position is absent from descriptor replay");
    return {
      schemaVersion: "chaos.aimock-recovery-nested/v1",
      tag: "PreRecoveryJournalInventoryItem",
      position,
      receiptDigest: replay.receipt.frameDigest,
      payloadDigest: replay.receipt.payloadSha256,
    };
  });
  items.sort((left, right) =>
    assertCanonicalU64ForParity(left.position, true) <
    assertCanonicalU64ForParity(right.position, true)
      ? -1
      : 1,
  );
  const preimage = {
    schemaVersion: "chaos.aimock-recovery-nested/v1",
    tag: PRE_RECOVERY_ARM_TAGS[category],
    category,
    volumeGeneration: scope.volumeGeneration,
    volumeEnrollmentHeadDigest: scope.volumeEnrollmentHeadDigest,
    preRecoveryHeads: clonePreRecoveryValue(scope.preRecoveryHeads),
    items,
    itemCount: String(items.length),
    vectorDigest: preRecoveryVectorDigest(items),
  };
  const rootDigest = validatePreRecoveryInventoryRootPreimageForParity(
    preimage,
    category,
  );
  return Object.freeze({ preimage: Object.freeze(preimage), rootDigest });
}
function validatePreRecoveryPlanInventories(object: Record<string, unknown>): void {
  const categorySizes = {} as Record<
    PreRecoveryInventoryCategoryForParity,
    number
  >;
  const contentScan = new PreRecoveryInventoryContentScanBudgetForParity();
  for (const [category, preimageField, rootField] of PRE_RECOVERY_PLAN_BINDINGS) {
    const preimage = object[preimageField] as Record<string, unknown>;
    const root = validatePreRecoveryInventoryRootPreimageForParity(
      preimage,
      category,
    );
    for (const field of ["volumeGeneration", "volumeEnrollmentHeadDigest"])
      if (!sameCanonical(preimage[field], object[field]))
        throw new Error(`${preimageField}.${field} plan scope drift`);
    const heads = preimage.preRecoveryHeads as Array<unknown>;
    PRE_RECOVERY_PLAN_HEAD_FIELDS.forEach((field, index) => {
      if (!sameCanonical(heads[index], object[field]))
        throw new Error(`${preimageField}.preRecoveryHeads plan head drift`);
    });
    if (object[rootField] !== root)
      throw new Error(`${rootField} embedded preimage root drift`);
    categorySizes[category] = Buffer.byteLength(
      canonicalAimockV3Json(preimage),
    );
    if (category === "ImmutableBundles" || category === "IngressBodies") {
      for (const item of preimage.items as Array<Record<string, unknown>>) {
        const byteLength = (item.contentIdentity as Record<string, unknown>)
          .byteLength;
        if (typeof byteLength !== "string")
          throw new Error("physical inventory content byteLength is absent");
        const size = assertCanonicalU64ForParity(byteLength);
        if (size > BigInt(Number.MAX_SAFE_INTEGER))
          throw new Error(
            "physical inventory content byteLength exceeds safe scan accounting",
          );
        contentScan.admitFileBeforeRead(category, Number(size));
      }
    }
  }
  enforcePreRecoveryEmbeddedInventoryCapForParity(categorySizes);
}
function validateRecoveryPlan(object: Record<string, unknown>): void {
  validatePreRecoveryPlanInventories(object);
  const seen = new Map<string, readonly [string, string]>();
  const consumedProducers = new Set<string>();
  for (const element of object.orderedIntents as Array<
    Record<string, unknown>
  >) {
    const target = element.targetIdentity as Record<string, unknown>;
    const disposition = element.intendedLegalDisposition as Record<
      string,
      unknown
    >;
    const kind = String(element.kind);
    if (target.kind !== kind || disposition.kind !== kind)
      throw new Error("recovery plan kind drift");
    const repairId = String(element.repairId);
    if (seen.has(repairId)) throw new Error("duplicate repair ID");

    const recipes = directEffectRecipes(target);
    if (recipes.length > 1)
      throw new Error("recovery target carries multiple effect recipes");
    for (const recipe of recipes) {
      const predecessor = recipe.predecessorSource as Record<string, unknown>;
      if (
        predecessor.planId !== object.planId ||
        predecessor.repairId !== repairId ||
        predecessor.kind !== kind
      )
        throw new Error("effect recipe current intent predecessor mismatch");
    }
    if (kind === "CloseHandlerAttempt") {
      const source = target.closureSource as Record<string, unknown>;
      const expectedSchema =
        source.tag === "LiveHandlerClosedEvidence"
          ? "chaos.aimock-handler-closed/v3"
          : "chaos.aimock-client-death-attested/v1";
      if (recipes[0]?.payloadSchemaVersion !== expectedSchema)
        throw new Error("handler closure source/recipe schema drift");
    }

    const dependency = element.plannedDependency as Record<
      string,
      unknown
    > | null;
    const prior = element.expectedPriorReceipt;
    const head = element.expectedHead;
    const recipeEffect = recipes.length === 1;
    const predecessorClass = recoveryPredecessorClass(kind);
    if (predecessorClass === "RequiredSameAuditRecipe") {
      if (!recipeEffect)
        throw new Error("required same-audit recipe is absent");
      if (dependency !== null || prior !== null || head !== null)
        throw new Error("same-audit recipe generic predecessor matrix drift");
    } else if (predecessorClass === "OptionalSameAuditOrNonJournal") {
      if (dependency !== null || prior !== null || head !== null)
        throw new Error("optional same-audit/non-journal predecessor matrix drift");
    } else if (predecessorClass === "OptionalSameAuditOrObservedAudit") {
      const existing = target.auditReceipt !== null;
      if (existing === recipeEffect)
        throw new Error("optional same-audit/existing audit xor drift");
      if (
        recipeEffect
          ? dependency !== null || prior !== null || head !== null
          : dependency !== null || prior === null || head === null
      )
        throw new Error("optional same-audit/existing audit predecessor matrix drift");
    } else if (predecessorClass === "CopyOnlyObservedOrDependent") {
      const historical = target.historicalAppendExpectation !== null;
      const planned = target.dependentAppendExpectation !== null;
      if (historical === planned)
        throw new Error("copy-only observed/dependent target xor drift");
      if (
        historical
          ? dependency !== null || prior === null || head === null
          : dependency === null || prior !== null || head !== null
      )
        throw new Error("copy-only predecessor matrix drift");
    } else if (predecessorClass === "ObservedJournal") {
      if (dependency !== null || prior === null || head === null)
        throw new Error("observed journal predecessor matrix drift");
    } else if (predecessorClass === "NonJournal") {
      if (dependency !== null || prior !== null || head !== null)
        throw new Error("non-journal recovery predecessor matrix drift");
    } else {
      throw new Error(`unknown generated recovery predecessor class ${predecessorClass}`);
    }

    if (dependency !== null) {
      const producerId = String(dependency.producerRepairId);
      const producer = seen.get(producerId);
      if (producer === undefined)
        throw new Error("forward or missing recovery dependency");
      if (
        dependency.producerKind !== producer[0] ||
        dependency.producerDispositionTag !== producer[1]
      )
        throw new Error("recovery dependency producer identity drift");
      if (!consumedProducers.add(producerId))
        throw new Error("duplicate recovery dependency edge");
      if (element.observedTargetBytesSha256 !== null)
        throw new Error("planned append cannot carry observed target digest");
    }
    seen.set(repairId, [kind, String(disposition.tag)]);
  }
}

function validateRepairIntent(object: Record<string, unknown>): void {
  for (const field of [
    "targetIdentity",
    "intendedLegalDisposition",
    "operationParameters",
  ])
    if ((object[field] as Record<string, unknown>).kind !== object.kind)
      throw new Error("repair intent kind drift");
  const target = object.targetIdentity as Record<string, unknown>;
  const operation = object.operationParameters as Record<string, unknown>;
  if (
    !sameCanonical(operation.targetIdentity, target) ||
    !sameCanonical(
      operation.intendedLegalDisposition,
      object.intendedLegalDisposition,
    )
  )
    throw new Error("repair operation copy drift");
  const targetRecipes = directEffectRecipes(target);
  const operationRecipes = directEffectRecipes(operation);
  if (
    targetRecipes.length > 1 ||
    targetRecipes.length !== operationRecipes.length ||
    targetRecipes.some(
      (recipe, index) => !sameCanonical(recipe, operationRecipes[index]),
    )
  )
    throw new Error("repair operation effect recipe copy drift");
  for (const recipe of targetRecipes) {
    const predecessor = recipe.predecessorSource as Record<string, unknown>;
    if (
      predecessor.planId !== object.planId ||
      predecessor.repairId !== object.repairId ||
      predecessor.kind !== object.kind
    )
      throw new Error("effect recipe current intent predecessor mismatch");
  }

  const predecessorClass = recoveryPredecessorClass(String(object.kind));
  const recipeEffect = targetRecipes.length === 1;
  const dependency = object.plannedDependency;
  const prior = object.expectedPriorReceipt;
  const head = object.expectedHead;
  if (predecessorClass === "RequiredSameAuditRecipe" && !recipeEffect)
    throw new Error("required same-audit recipe is absent");
  if (predecessorClass === "OptionalSameAuditOrObservedAudit") {
    const existing = target.auditReceipt !== null;
    if (existing === recipeEffect)
      throw new Error("optional same-audit/existing audit xor drift");
  }
  if (
    recipeEffect &&
    (prior !== null || dependency !== null || head !== null)
  )
    throw new Error("same-audit intent generic predecessor matrix drift");
  if (
    (predecessorClass === "NonJournal" ||
      predecessorClass === "OptionalSameAuditOrNonJournal") &&
    (prior !== null || dependency !== null || head !== null)
  )
    throw new Error("non-journal intent predecessor matrix drift");
  if (
    predecessorClass === "ObservedJournal" &&
    (dependency !== null || prior === null || head === null)
  )
    throw new Error("observed journal intent predecessor matrix drift");
  if (
    predecessorClass === "OptionalSameAuditOrObservedAudit" &&
    !recipeEffect &&
    (dependency !== null || prior === null || head === null)
  )
    throw new Error("existing audit intent predecessor matrix drift");
  if (predecessorClass === "CopyOnlyObservedOrDependent") {
    const historical = target.historicalAppendExpectation !== null;
    const planned = target.dependentAppendExpectation !== null;
    if (historical === planned)
      throw new Error("copy-only observed/dependent target xor drift");
    if (
      historical
        ? dependency !== null || prior === null || head === null
        : dependency === null || prior !== null || head !== null
    )
      throw new Error("copy-only predecessor matrix drift");
  }
}

function freezePayloadMap<
  T extends Record<string, readonly [string, string, string]>,
>(map: T): Readonly<T> {
  for (const payload of Object.values(map)) Object.freeze(payload);
  return Object.freeze(map);
}

// Keep the validator's closed unions visible for comparison with generated schemas.
export const CHAOS_AIMOCK_V3_RUNNER_EVENT_PAYLOADS = freezePayloadMap({
  FreshnessHead: [
    "SingleSignerEnvelope",
    "chaos.aimock-freshness-head/v1",
    "FreshnessHead",
  ],
  Revocation: [
    "DualSignerEnvelope",
    "chaos.aimock-revocation/v1",
    "Revocation",
  ],
  VolumeEnrollmentHead: [
    "SingleSignerEnvelope",
    "chaos.aimock-volume-enrollment-head/v1",
    "VolumeEnrollmentHead",
  ],
  ReceiverSupersession: [
    "DualSignerEnvelope",
    "chaos.aimock-receiver-supersession/v1",
    "ReceiverSupersession",
  ],
  ClientDeathAttested: [
    "CanonicalPayload",
    "chaos.aimock-client-death-attested/v1",
    "ClientDeathAttested",
  ],
  ClientReplacementEligibility: [
    "SingleSignerEnvelope",
    "chaos.aimock-client-replacement-eligibility/v1",
    "ClientReplacementEligibility",
  ],
  GenesisNoPriorEnrollment: [
    "DualSignerEnvelope",
    "chaos.aimock-no-prior-enrollment/v1",
    "NoPriorEnrollment",
  ],
  ReceiverEnrollment: [
    "SingleSignerEnvelope",
    "chaos.aimock-receiver-enrollment/v1",
    "ReceiverEnrollment",
  ],
  ProcessActivation: [
    "SingleSignerEnvelope",
    "chaos.aimock-process-activation/v1",
    "ProcessActivation",
  ],
  FreshnessLeaseDelivery: [
    "CanonicalPayload",
    "chaos.aimock-freshness-lease-delivery/v1",
    "FreshnessLeaseDelivery",
  ],
} as const);

export const CHAOS_AIMOCK_V3_AUTHORITY_RECORD_PAYLOADS = freezePayloadMap({
  NoPriorEnrollment: [
    "DualSignerEnvelope",
    "chaos.aimock-no-prior-enrollment/v1",
    "NoPriorEnrollment",
  ],
  ReceiverSuperseded: [
    "DualSignerEnvelope",
    "chaos.aimock-receiver-supersession/v1",
    "ReceiverSupersession",
  ],
  ReceiverEnrollment: [
    "SingleSignerEnvelope",
    "chaos.aimock-receiver-enrollment/v1",
    "ReceiverEnrollment",
  ],
  StoreReplayHeadReceipt: [
    "SingleSignerEnvelope",
    "chaos.aimock-store-replay-head-receipt/v1",
    "StoreReplayHeadReceipt",
  ],
  VolumeEnrollmentHeadAcknowledged: [
    "SingleSignerEnvelope",
    "chaos.aimock-volume-enrollment-head/v1",
    "VolumeEnrollmentHead",
  ],
  ProcessActivation: [
    "SingleSignerEnvelope",
    "chaos.aimock-process-activation/v1",
    "ProcessActivation",
  ],
  FreshnessHead: [
    "SingleSignerEnvelope",
    "chaos.aimock-freshness-head/v1",
    "FreshnessHead",
  ],
  Revocation: [
    "DualSignerEnvelope",
    "chaos.aimock-revocation/v1",
    "Revocation",
  ],
  SafePrefixRecoveryCompleted: [
    "CanonicalPayload",
    "chaos.aimock-safe-prefix-recovery-completed/v1",
    "SafePrefixRecoveryCompleted",
  ],
  AuthorityReadiness: [
    "SingleSignerEnvelope",
    "chaos.aimock-authority-readiness/v1",
    "AuthorityReadiness",
  ],
  FreshnessLeaseAdmitted: [
    "CanonicalPayload",
    "chaos.aimock-freshness-lease-delivery/v1",
    "FreshnessLeaseDelivery",
  ],
} as const);

function schemaSemantics(
  value: unknown,
  schema: ChaosAimockV3SchemaVersion,
): void {
  const object = value as Record<string, unknown>;
  const requireJournal = (field: string, expected: string): void => {
    const nested = object[field] as Record<string, unknown> | undefined;
    if (nested?.journalId !== expected)
      throw new Error(`${field} wrong journal role`);
  };
  if (
    schema === "chaos.aimock-command-prepared/v1" ||
    schema === "chaos.aimock-command-applied/v3"
  ) {
    const cut = object.priorJournal as Record<string, unknown>;
    const receipt = cut.storeAppendReceipt as Record<string, unknown> | null;
    if (receipt !== null && receipt.journalId !== "aimock-episodes.v3.jsonl")
      throw new Error("priorJournal wrong journal role");
  } else if (schema === "chaos.aimock-command-committed/v3") {
    requireJournal("preparationReceipt", "aimock-commands.v3.jsonl");
    requireJournal("committedT1Receipt", "aimock-episodes.v3.jsonl");
  } else if (schema === "chaos.aimock-attestation-stored/v3") {
    requireJournal("preparationReceipt", "aimock-commands.v3.jsonl");
    requireJournal("committedT1Receipt", "aimock-episodes.v3.jsonl");
    requireJournal("commandCommittedT2Receipt", "aimock-commands.v3.jsonl");
  }
  const assertMap = (
    key: string,
    map: Readonly<Record<string, readonly [string, string, string]>>,
  ) => {
    const expected = map[String(object[key])];
    if (
      !expected ||
      object.payloadEncoding !== expected[0] ||
      object.payloadSchemaVersion !== expected[1] ||
      object.payloadTag !== expected[2]
    )
      throw new Error(`${schema} closed allowlist mapping drift`);
  };
  if (schema === "chaos.signed-control-envelope/v3") {
    const role: Record<string, string> = {
      "action-identity": "controller",
      "aimock-witness": "host-witness",
      "aimock-freshness-lease": "admission-signer",
    };
    if (object.signerRole !== role[String(object.payloadType)])
      throw new Error("signed-control payload/signer drift");
  } else if (schema === "chaos.aimock-authority-bootstrap/v1")
    assertMap("messageKind", {
      PreLockSessionHello: [
        "CanonicalPayload",
        "chaos.aimock-pre-lock-session-hello/v1",
        "PreLockSessionHello",
      ],
      PublicAuthorityInputs: [
        "CanonicalPayload",
        "chaos.aimock-public-authority-inputs/v1",
        "PublicAuthorityInputs",
      ],
      GenesisNoPriorEnrollment: [
        "DualSignerEnvelope",
        "chaos.aimock-no-prior-enrollment/v1",
        "NoPriorEnrollment",
      ],
      ReplacementReceiverSupersession: [
        "DualSignerEnvelope",
        "chaos.aimock-receiver-supersession/v1",
        "ReceiverSupersession",
      ],
    });
  else if (schema === "chaos.aimock-runner-event/v1")
    assertMap("eventKind", CHAOS_AIMOCK_V3_RUNNER_EVENT_PAYLOADS);
  else if (schema === "chaos.aimock-authority-record/v1")
    assertMap("recordKind", CHAOS_AIMOCK_V3_AUTHORITY_RECORD_PAYLOADS);
  else if (schema === "chaos.aimock-historical-recovery-reconciled/v1")
    validateHistoricalReconciliation(object);
  else if (schema === "chaos.aimock-recovery-plan/v1")
    validateRecoveryPlan(object);
  else if (schema === "chaos.aimock-repair-intent/v1")
    validateRepairIntent(object);
  else if (
    schema === "chaos.aimock-abandoned/v3" ||
    schema === "chaos.aimock-delivery-ambiguous/v3"
  ) {
    if ((object.causeEvidence as Record<string, unknown>).tag !== object.cause)
      throw new Error("terminal cause/evidence drift");
  } else if (schema.endsWith("-response/v1")) {
    const result = object.result as Record<string, unknown>;
    if (result.tag === "OperationError") {
      const messages: Record<string, string> = {
        AuthorityUnavailable: "authority unavailable",
        FreshnessExpired: "freshness expired",
        AdmissionMismatch: "admission mismatch",
        PriorStateConflict: "prior state conflict",
        NonceConflict: "nonce conflict",
        Corruption: "corruption detected",
      };
      if (result.message !== messages[String(result.code)])
        throw new Error("operation error fixed-message drift");
      const operation = String(object.operation),
        code = String(result.code);
      const allowed =
        operation === "AcceptControlCommand" ||
        (["Inspect", "LookupDuplicate"].includes(operation)
          ? [
              "AuthorityUnavailable",
              "FreshnessExpired",
              "AdmissionMismatch",
              "Corruption",
            ]
          : ["ProviderIngress", "BeginDelivery", "CompleteDelivery"].includes(
                operation,
              )
            ? [
                "AuthorityUnavailable",
                "FreshnessExpired",
                "AdmissionMismatch",
                "PriorStateConflict",
                "Corruption",
              ]
            : ["AuthorityUnavailable", "Corruption"]
        ).includes(code);
      if (
        !allowed ||
        (result.conflictSha256 === null) !==
          !["NonceConflict", "Corruption"].includes(code)
      )
        throw new Error("operation error matrix drift");
    }
  } else if (
    schema === "chaos.aimock-client-death-envelope/v1" ||
    schema === "chaos.aimock-death-proof/v1"
  ) {
    const death = (
      schema === "chaos.aimock-death-proof/v1" ? object.proofPayload : object
    ) as Record<string, unknown>;
    for (const field of [
      "handlerRef",
      "processRef",
      "handlerIncarnationRef",
      "lockedProviderIdentityDigest",
      "handlerEnteredReceipt",
      "currentAttemptReceipt",
    ])
      if ((death.attempt === 0) !== (death[field] === null))
        throw new Error(`${schema} death attempt nullability drift`);
  }
}
export function parseChaosAimockV3ArtifactForParity(
  bytes: Uint8Array,
  expectedSchema: ChaosAimockV3SchemaVersion,
): Readonly<Record<string, unknown>> {
  enforceChaosAimockV3CapForParity(bytes.byteLength, capFor(expectedSchema));
  const value = parseCanonical(bytes);
  validateVersionedDocument(value, expectedSchema);
  scanForbidden(value);
  recursiveSemantics(value);
  declaredInnerSchemas(value);
  schemaSemantics(value, expectedSchema);
  return Object.freeze(value as Record<string, unknown>);
}
export interface SuppliedPublicKey {
  readonly schemaVersion: "chaos.offline.aimock-supplied-public-key/v1";
  readonly tag: "SuppliedPublicKey";
  readonly role:
    | "controller"
    | "runner"
    | "host-witness"
    | "admission-signer"
    | "authority-sidecar";
  readonly keyId: string;
  readonly spkiSha256: string;
  readonly publicKeyBase64: string;
}
export interface SuppliedPublicKeyVector {
  readonly schemaVersion: "chaos.offline.aimock-supplied-public-keys/v1";
  readonly tag: "SuppliedPublicKeyVector";
  readonly items: readonly SuppliedPublicKey[];
}
const BRAND: unique symbol = Symbol("offline-supplied-keys");
export interface CryptographicallyVerifiedAgainstSuppliedKeys {
  readonly [BRAND]: never;
}
const states = new WeakMap<object, Readonly<Record<string, unknown>>>();
function keyVector(
  vector: SuppliedPublicKeyVector,
  keyId: string,
  role: SuppliedPublicKey["role"],
  digest: string,
): SuppliedPublicKey {
  if (
    vector.schemaVersion !== "chaos.offline.aimock-supplied-public-keys/v1" ||
    vector.tag !== "SuppliedPublicKeyVector"
  )
    throw new Error("wrong supplied-key vector");
  let prior = "";
  const seen = new Set<string>();
  for (const item of vector.items) {
    const order = `${item.role}\0${item.keyId}`;
    if (order <= prior || seen.has(order))
      throw new Error("supplied keys not uniquely sorted");
    prior = order;
    seen.add(order);
  }
  const key = vector.items.find(
    (item) => item.keyId === keyId && item.role === role,
  );
  if (!key || key.spkiSha256 !== digest || !SHA.test(key.spkiSha256))
    throw new Error("supplied key role/SPKI mismatch");
  const raw = Buffer.from(key.publicKeyBase64, "base64");
  assertOfflineSuppliedEd25519PublicKeyForParity(raw);
  if (sha(Buffer.concat([SPKI_PREFIX, raw])) !== digest)
    throw new Error("supplied public key mismatch");
  return key;
}
function token(
  value: Readonly<Record<string, unknown>>,
): CryptographicallyVerifiedAgainstSuppliedKeys {
  const out = Object.freeze(Object.create(null));
  states.set(out, value);
  return out as CryptographicallyVerifiedAgainstSuppliedKeys;
}
export function inspectCryptographicallyVerifiedAgainstSuppliedKeys(
  value: CryptographicallyVerifiedAgainstSuppliedKeys,
): Readonly<Record<string, unknown>> {
  const state = states.get(value as object);
  if (!state) throw new Error("not a supplied-key verification result");
  return state;
}
function length(value: Uint8Array): Buffer {
  const out = Buffer.alloc(4);
  out.writeUInt32BE(value.byteLength);
  return out;
}
export function signedControlPreimageV3ForParity(
  envelope: Readonly<Record<string, unknown>>,
  payload: Uint8Array,
): Buffer {
  const values = [
    String(envelope.schemaVersion),
    String(envelope.protocolVersion),
    String(envelope.payloadType),
    String(envelope.signerRole),
    String(envelope.signerKeyId),
    String(envelope.signerSpkiSha256),
  ].map((x) => Buffer.from(x));
  return Buffer.concat([
    Buffer.from("cortexkit-chaos-control-envelope/v3\0"),
    ...values.flatMap((v) => [length(v), v]),
    length(payload),
    Buffer.from(payload),
  ]);
}
function verifyRaw(
  key: SuppliedPublicKey,
  preimage: Uint8Array,
  signature: string,
): void {
  const raw = Buffer.from(key.publicKeyBase64, "base64");
  const spki = Buffer.concat([SPKI_PREFIX, raw]);
  const sig = Buffer.from(signature, "base64");
  assertOfflineSuppliedEd25519SignatureForParity(sig);
  if (
    !verify(
      null,
      preimage,
      createPublicKey({ key: spki, format: "der", type: "spki" }),
      sig,
    )
  )
    throw new Error("signature mismatch");
}
export function verifySignedControlEnvelopeV3AgainstSuppliedKeys(
  bytes: Uint8Array,
  expectedPayloadSchema:
    | "chaos.action-identity/v3"
    | "chaos.aimock-witness/v3"
    | "chaos.aimock-freshness-lease/v3",
  keys: SuppliedPublicKeyVector,
): CryptographicallyVerifiedAgainstSuppliedKeys {
  const envelope = parseChaosAimockV3ArtifactForParity(
    bytes,
    "chaos.signed-control-envelope/v3",
  );
  const mapping = {
    "chaos.action-identity/v3": ["action-identity", "controller"],
    "chaos.aimock-witness/v3": ["aimock-witness", "host-witness"],
    "chaos.aimock-freshness-lease/v3": [
      "aimock-freshness-lease",
      "admission-signer",
    ],
  } as const;
  const [type, role] = mapping[expectedPayloadSchema];
  if (envelope.payloadType !== type || envelope.signerRole !== role)
    throw new Error("signed-control mapping mismatch");
  const payload = Buffer.from(String(envelope.payloadBase64), "base64");
  if (sha(payload) !== envelope.payloadSha256)
    throw new Error("payload digest mismatch");
  parseChaosAimockV3ArtifactForParity(payload, expectedPayloadSchema);
  const key = keyVector(
    keys,
    String(envelope.signerKeyId),
    role,
    String(envelope.signerSpkiSha256),
  );
  verifyRaw(
    key,
    signedControlPreimageV3ForParity(envelope, payload),
    String(envelope.signatureBase64),
  );
  return token(envelope);
}
export function receiverAttestationPreimageV3ForParity(
  attestation: Readonly<Record<string, unknown>>,
): Buffer {
  const payload = { ...attestation };
  delete payload.signingKeyId;
  delete payload.signatureBase64;
  const payloadBytes = Buffer.from(canonicalAimockV3Json(payload));
  const key = Buffer.from(String(attestation.signingKeyId));
  const record = Buffer.from(String(attestation.commandRecordSha256));
  return Buffer.concat([
    Buffer.from("cortexkit-chaos-receiver-attestation/v3\0"),
    length(key),
    key,
    length(record),
    record,
    length(payloadBytes),
    payloadBytes,
  ]);
}
export function verifyReceiverAttestationV3AgainstSuppliedKeys(
  bytes: Uint8Array,
  recordBytes: Uint8Array,
  keys: SuppliedPublicKeyVector,
): CryptographicallyVerifiedAgainstSuppliedKeys {
  const att = parseChaosAimockV3ArtifactForParity(
    bytes,
    "chaos.aimock-receiver-attestation/v3",
  );
  if (
    sha(recordBytes) !== att.commandRecordSha256 ||
    att.signingKeyId !== att.receiverKeyId ||
    att.receiverRole !== "authority-sidecar"
  )
    throw new Error("attestation join mismatch");
  parseChaosAimockV3ArtifactForParity(
    recordBytes,
    "chaos.aimock-command-record/v3",
  );
  const key = keyVector(
    keys,
    String(att.signingKeyId),
    "authority-sidecar",
    String(att.receiverSpkiSha256),
  );
  verifyRaw(
    key,
    receiverAttestationPreimageV3ForParity(att),
    String(att.signatureBase64),
  );
  return token(att);
}
export function verifySingleSignerEnvelopeAgainstSuppliedKeys(
  bytes: Uint8Array,
  expectedSchema: ChaosAimockV3SchemaVersion,
  expectedTag: string,
  expectedRole: SuppliedPublicKey["role"],
  domain: string,
  keys: SuppliedPublicKeyVector,
): CryptographicallyVerifiedAgainstSuppliedKeys {
  const env = parseChaosAimockV3ArtifactForParity(
    bytes,
    "chaos.aimock-single-signer-envelope/v1",
  );
  if (
    env.innerPayloadSchemaVersion !== expectedSchema ||
    env.innerPayloadTag !== expectedTag ||
    env.signerRole !== expectedRole
  )
    throw new Error("single-signer mapping mismatch");
  const payload = Buffer.from(String(env.payloadBase64), "base64");
  if (sha(payload) !== env.payloadSha256)
    throw new Error("single-signer payload digest mismatch");
  parseChaosAimockV3ArtifactForParity(payload, expectedSchema);
  const key = keyVector(
    keys,
    String(env.signerKeyId),
    expectedRole,
    String(env.signerSpkiSha256),
  );
  verifyRaw(
    key,
    Buffer.concat([Buffer.from(`${domain}\0`), length(payload), payload]),
    String(env.signatureBase64),
  );
  return token(env);
}
export function verifyClientReplacementEligibilityAgainstSuppliedKeys(
  bytes: Uint8Array,
  keys: SuppliedPublicKeyVector,
): CryptographicallyVerifiedAgainstSuppliedKeys {
  const verified = verifySingleSignerEnvelopeAgainstSuppliedKeys(
    bytes,
    "chaos.aimock-client-replacement-eligibility/v1",
    "ClientReplacementEligibility",
    "host-witness",
    "cortexkit-chaos-aimock-client-replacement-eligibility/v1",
    keys,
  );
  const envelope = parseChaosAimockV3ArtifactForParity(
    bytes,
    "chaos.aimock-single-signer-envelope/v1",
  );
  const replacement = parseChaosAimockV3ArtifactForParity(
    Buffer.from(String(envelope.payloadBase64), "base64"),
    "chaos.aimock-client-replacement-eligibility/v1",
  );
  const deathEnvelope = Buffer.from(
    String(replacement.attempt1DeathEnvelopeBytesBase64),
    "base64",
  );
  const proofBytes = Buffer.from(
    String(replacement.attempt1DeathProofBytesBase64),
    "base64",
  );
  const freshnessEnvelope = Buffer.from(
    String(replacement.freshnessLeaseEnvelopeBytesBase64),
    "base64",
  );
  if (
    replacement.attempt1DeathEnvelopeSha256 !== sha(deathEnvelope) ||
    replacement.attempt1DeathProofSha256 !== sha(proofBytes) ||
    replacement.freshnessLeaseEnvelopeSha256 !== sha(freshnessEnvelope)
  ) {
    throw new Error("replacement embedded-byte digest drift");
  }
  const { death, proof, freshness } = verifiedDeathEvidenceAgainstSuppliedKeys(
    deathEnvelope,
    proofBytes,
    freshnessEnvelope,
    keys,
  );
  if (replacement.attempt !== 2 || death.attempt !== 1 || proof.attempt !== 1) {
    throw new Error("replacement attempt drift");
  }
  for (const field of [
    "campaignId",
    "scenarioId",
    "universe",
    "episode",
    "actionId",
    "receiverEnrollmentDigest",
    "processActivationDigest",
    "admissionHeadDigest",
    "volumeEnrollmentHeadDigest",
  ]) {
    const identity = canonicalAimockV3Json(replacement[field]);
    if (
      identity !== canonicalAimockV3Json(death[field]) ||
      identity !== canonicalAimockV3Json(proof[field])
    ) {
      throw new Error(`replacement ${field} death/proof drift`);
    }
  }
  for (const [newField, oldField] of [
    ["newClientRef", "clientRef"],
    ["newProcessRef", "processRef"],
    ["newClientIncarnationRef", "clientIncarnationRef"],
    ["clientBindingId", "clientBindingId"],
  ] as const) {
    if (replacement[newField] === death[oldField]) {
      throw new Error(
        `replacement ${newField} must differ from attempt-1 ${oldField}`,
      );
    }
  }
  if (
    replacement.newClientHostPid === death.clientHostPid &&
    replacement.newClientHostStart === death.clientHostStart
  ) {
    throw new Error(
      "replacement host PID/start pair must differ from attempt-1 client",
    );
  }
  if (
    replacement.providerRequestIdentitySha256 !==
      death.lockedProviderIdentityDigest ||
    replacement.providerRequestIdentitySha256 !==
      proof.lockedProviderIdentityDigest
  ) {
    throw new Error("replacement client/provider attempt identity drift");
  }
  if (
    replacement.priorState !== death.expectedPriorState ||
    canonicalAimockV3Json(replacement.priorStateReceipt) !==
      canonicalAimockV3Json(death.expectedPriorStoreReceipt) ||
    canonicalAimockV3Json(replacement.priorStateReceipt) !==
      canonicalAimockV3Json(proof.expectedPriorStoreReceipt)
  ) {
    throw new Error("replacement prior state/receipt death drift");
  }
  const prior = Buffer.from(
    String(replacement.priorPayloadBytesBase64),
    "base64",
  );
  if (
    replacement.priorPayloadSha256 !== sha(prior) ||
    (replacement.priorStateReceipt as Record<string, unknown>).payloadSha256 !==
      sha(prior)
  ) {
    throw new Error("replacement prior payload/receipt digest drift");
  }
  let priorPayload: Record<string, unknown>;
  if (replacement.priorState === "Held") {
    priorPayload = parseChaosAimockV3ArtifactForParity(
      prior,
      "chaos.aimock-held/v3",
    );
  } else if (replacement.priorState === "ReleaseAuthorized") {
    priorPayload = parseChaosAimockV3ArtifactForParity(
      prior,
      "chaos.aimock-command-applied/v3",
    );
    if (priorPayload.resultingState !== "ReleaseAuthorized") {
      throw new Error("replacement prior release state drift");
    }
  } else {
    throw new Error("replacement prior state is not allowlisted");
  }
  const priorProvider =
    priorPayload.lockedProviderIdentityDigest ??
    priorPayload.providerRequestIdentitySha256;
  if (replacement.providerRequestIdentitySha256 !== priorProvider) {
    throw new Error("replacement prior/provider identity drift");
  }
  for (const field of [
    "campaignId",
    "scenarioId",
    "universe",
    "episode",
    "actionId",
    "receiverEnrollmentDigest",
    "processActivationDigest",
    "armCommandBundleSha256",
    "responseScriptSha256",
    "responseScriptByteLength",
    "responseStatus",
    "responseContentType",
  ]) {
    if (
      priorPayload[field] !== undefined &&
      canonicalAimockV3Json(replacement[field]) !==
        canonicalAimockV3Json(priorPayload[field])
    ) {
      throw new Error(`replacement prior ${field} lineage drift`);
    }
  }
  const arm = replacement.armT0PublicationReceipt as Record<string, unknown>;
  const bundleBytesObject = arm.bundleBytes as Record<string, unknown>;
  const bundleBytes = Buffer.from(
    String(bundleBytesObject.bytesBase64),
    "base64",
  );
  if (
    bundleBytesObject.sha256 !== sha(bundleBytes) ||
    bundleBytesObject.byteLength !== String(bundleBytes.byteLength) ||
    replacement.armCommandBundleSha256 !== sha(bundleBytes) ||
    arm.commandBundleSha256 !== replacement.armCommandBundleSha256
  ) {
    throw new Error("replacement Arm bundle publication drift");
  }
  const bundle = parseChaosAimockV3ArtifactForParity(
    bundleBytes,
    "chaos.aimock-command-bundle/v3",
  );
  const actionBytes = Buffer.from(
    String(bundle.actionIdentityBase64),
    "base64",
  );
  if (bundle.actionIdentitySha256 !== sha(actionBytes)) {
    throw new Error("Arm action identity digest drift");
  }
  const action = parseChaosAimockV3ArtifactForParity(
    actionBytes,
    "chaos.action-identity/v3",
  );
  for (const field of [
    "campaignId",
    "scenarioId",
    "universe",
    "actionId",
    "receiverEnrollmentDigest",
    "processActivationDigest",
    "volumeEnrollmentHeadDigest",
    "executorTerm",
    "phaseAdmissionSha256",
  ]) {
    if (
      canonicalAimockV3Json(replacement[field]) !==
      canonicalAimockV3Json(action[field])
    ) {
      throw new Error(`replacement Arm action ${field} drift`);
    }
  }
  for (const field of [
    "responseScriptSha256",
    "responseScriptByteLength",
    "responseStatus",
    "responseContentType",
  ]) {
    if (
      canonicalAimockV3Json(replacement[field]) !==
      canonicalAimockV3Json(bundle[field])
    ) {
      throw new Error(`replacement Arm response ${field} drift`);
    }
  }
  for (const field of [
    "campaignId",
    "scenarioId",
    "universe",
    "receiverEnrollmentDigest",
    "processActivationDigest",
    "volumeEnrollmentHeadDigest",
  ]) {
    if (
      canonicalAimockV3Json(replacement[field]) !==
      canonicalAimockV3Json(freshness[field])
    ) {
      throw new Error(`replacement freshness ${field} drift`);
    }
  }
  if (replacement.admissionHeadDigest !== freshness.signingAdmissionHeadDigest) {
    throw new Error("replacement freshness admission drift");
  }
  return verified;
}

export function verifyClientDeathEnvelopeSignedAgainstSuppliedKeys(
  bytes: Uint8Array,
  keys: SuppliedPublicKeyVector,
): CryptographicallyVerifiedAgainstSuppliedKeys {
  const envelope = parseChaosAimockV3ArtifactForParity(
    bytes,
    "chaos.aimock-client-death-envelope-signed/v1",
  );
  if (
    envelope.innerPayloadSchemaVersion !== "chaos.aimock-client-death-envelope/v1" ||
    envelope.innerPayloadTag !== "ClientDeathEnvelope" ||
    envelope.signerRole !== "host-witness"
  ) {
    throw new Error("client death signed-envelope mapping mismatch");
  }
  const payload = Buffer.from(String(envelope.payloadBase64), "base64");
  if (sha(payload) !== envelope.payloadSha256) {
    throw new Error("client death payload digest mismatch");
  }
  parseChaosAimockV3ArtifactForParity(
    payload,
    "chaos.aimock-client-death-envelope/v1",
  );
  const key = keyVector(
    keys,
    String(envelope.signerKeyId),
    "host-witness",
    String(envelope.signerSpkiSha256),
  );
  verifyRaw(
    key,
    Buffer.concat([
      Buffer.from("cortexkit-chaos-aimock-client-death-envelope/v1\0"),
      length(payload),
      payload,
    ]),
    String(envelope.signatureBase64),
  );
  return token(envelope);
}

function verifiedDeathEvidenceAgainstSuppliedKeys(
  deathEnvelope: Uint8Array,
  proofBytes: Uint8Array,
  freshnessEnvelope: Uint8Array,
  keys: SuppliedPublicKeyVector,
): {
  death: Record<string, unknown>;
  proof: Record<string, unknown>;
  freshness: Record<string, unknown>;
} {
  verifyClientDeathEnvelopeSignedAgainstSuppliedKeys(deathEnvelope, keys);
  const signed = parseChaosAimockV3ArtifactForParity(
    deathEnvelope,
    "chaos.aimock-client-death-envelope-signed/v1",
  );
  const death = parseChaosAimockV3ArtifactForParity(
    Buffer.from(String(signed.payloadBase64), "base64"),
    "chaos.aimock-client-death-envelope/v1",
  );
  const proofOuter = parseChaosAimockV3ArtifactForParity(
    proofBytes,
    "chaos.aimock-death-proof/v1",
  );
  const proof = proofOuter.proofPayload as Record<string, unknown>;
  verifySignedControlEnvelopeV3AgainstSuppliedKeys(
    freshnessEnvelope,
    "chaos.aimock-freshness-lease/v3",
    keys,
  );
  const freshnessSigned = parseChaosAimockV3ArtifactForParity(
    freshnessEnvelope,
    "chaos.signed-control-envelope/v3",
  );
  const freshness = parseChaosAimockV3ArtifactForParity(
    Buffer.from(String(freshnessSigned.payloadBase64), "base64"),
    "chaos.aimock-freshness-lease/v3",
  );
  if (
    proof.deathEnvelopeSha256 !== sha(deathEnvelope) ||
    proof.freshnessLeaseEnvelopeSha256 !== sha(freshnessEnvelope)
  ) {
    throw new Error("death proof envelope digest drift");
  }
  for (const field of [
    "campaignId",
    "scenarioId",
    "universe",
    "episode",
    "actionId",
    "expectedPriorState",
    "expectedPriorStoreReceipt",
    "attempt",
    "boundClientRef",
    "clientBindingId",
    "clientRef",
    "clientIncarnationRef",
    "handlerRef",
    "processRef",
    "handlerIncarnationRef",
    "lockedProviderIdentityDigest",
    "handlerEnteredReceipt",
    "currentAttemptReceipt",
    "clientHostPid",
    "clientHostStart",
    "receiverEnrollmentDigest",
    "processActivationDigest",
    "admissionHeadDigest",
    "volumeEnrollmentHeadDigest",
  ]) {
    if (
      canonicalAimockV3Json(death[field]) !==
      canonicalAimockV3Json(proof[field])
    ) {
      throw new Error(`death/proof ${field} drift`);
    }
  }
  for (const [deathField, freshnessField] of [
    ["campaignId", "campaignId"],
    ["scenarioId", "scenarioId"],
    ["universe", "universe"],
    ["receiverEnrollmentDigest", "receiverEnrollmentDigest"],
    ["processActivationDigest", "processActivationDigest"],
    ["admissionHeadDigest", "signingAdmissionHeadDigest"],
    ["volumeEnrollmentHeadDigest", "volumeEnrollmentHeadDigest"],
  ] as const) {
    if (
      canonicalAimockV3Json(death[deathField]) !==
      canonicalAimockV3Json(freshness[freshnessField])
    ) {
      throw new Error(`death/freshness ${deathField} drift`);
    }
  }
  return { death, proof, freshness };
}

export function verifyClientDeathAttestedAgainstSuppliedKeys(
  bytes: Uint8Array,
  keys: SuppliedPublicKeyVector,
): CryptographicallyVerifiedAgainstSuppliedKeys {
  const outer = parseChaosAimockV3ArtifactForParity(
    bytes,
    "chaos.aimock-client-death-attested/v1",
  );
  const deathEnvelope = Buffer.from(
    String(outer.deathEnvelopeBytesBase64),
    "base64",
  );
  const proofBytes = Buffer.from(
    String(outer.aimockDeathProofBytesBase64),
    "base64",
  );
  const freshnessEnvelope = Buffer.from(
    String(outer.freshnessLeaseEnvelopeBytesBase64),
    "base64",
  );
  if (
    outer.deathEnvelopeSha256 !== sha(deathEnvelope) ||
    outer.aimockDeathProofSha256 !== sha(proofBytes) ||
    outer.freshnessLeaseEnvelopeSha256 !== sha(freshnessEnvelope)
  ) {
    throw new Error("outer death exact-byte digest drift");
  }
  const { death, proof } = verifiedDeathEvidenceAgainstSuppliedKeys(
    deathEnvelope,
    proofBytes,
    freshnessEnvelope,
    keys,
  );
  for (const field of [
    "eventId",
    "campaignId",
    "scenarioId",
    "universe",
    "episode",
    "actionId",
    "expectedPriorState",
    "expectedPriorStoreReceipt",
    "attempt",
    "clientHostPid",
    "clientHostStart",
    "receiverEnrollmentDigest",
    "processActivationDigest",
    "admissionHeadDigest",
    "volumeEnrollmentHeadDigest",
  ]) {
    const identity = canonicalAimockV3Json(outer[field]);
    if (
      identity !== canonicalAimockV3Json(death[field]) ||
      (field !== "eventId" && identity !== canonicalAimockV3Json(proof[field]))
    ) {
      throw new Error(`outer death ${field} drift`);
    }
  }
  return token(outer);
}

export function verifyDualSignerEnvelopeAgainstSuppliedKeys(
  bytes: Uint8Array,
  expectedSchema: ChaosAimockV3SchemaVersion,
  expectedTag: string,
  domain: string,
  keys: SuppliedPublicKeyVector,
): CryptographicallyVerifiedAgainstSuppliedKeys {
  const envelope = parseChaosAimockV3ArtifactForParity(
    bytes,
    "chaos.aimock-dual-signer-envelope/v1",
  );
  if (
    envelope.innerPayloadSchemaVersion !== expectedSchema ||
    envelope.innerPayloadTag !== expectedTag
  ) {
    throw new Error("dual-signer mapping mismatch");
  }
  const payload = Buffer.from(String(envelope.payloadBase64), "base64");
  if (sha(payload) !== envelope.payloadSha256) {
    throw new Error("dual-signer payload digest mismatch");
  }
  parseChaosAimockV3ArtifactForParity(payload, expectedSchema);
  const preimage = Buffer.concat([
    Buffer.from(`${domain}\0`),
    length(payload),
    payload,
  ]);
  for (const [role, prefix] of [
    ["runner", "runner"],
    ["host-witness", "hostWitness"],
  ] as const) {
    const key = keyVector(
      keys,
      String(envelope[`${prefix}KeyId`]),
      role,
      String(envelope[`${prefix}SpkiSha256`]),
    );
    verifyRaw(key, preimage, String(envelope[`${prefix}SignatureBase64`]));
  }
  return token(envelope);
}

export interface ChaosAimockV3CommandFamilyForParity {
  readonly commandBundleBytes: Uint8Array;
  readonly commandPreparedBytes: Uint8Array;
  readonly commandPreparedReceipt: Readonly<Record<string, unknown>>;
  readonly commandAppliedBytes: Uint8Array;
  readonly commandAppliedReceipt: Readonly<Record<string, unknown>>;
  readonly commandRecordBytes: Uint8Array;
  readonly receiverAttestationBytes: Uint8Array;
  readonly commandCommittedBytes: Uint8Array;
  readonly commandCommittedReceipt: Readonly<Record<string, unknown>>;
  readonly attestationStoredBytes: Uint8Array;
}
export function validateChaosAimockV3CommandFamilyForParity(
  input: ChaosAimockV3CommandFamilyForParity,
  keys: SuppliedPublicKeyVector,
): Readonly<Record<string, string>> {
  const bundle = parseChaosAimockV3ArtifactForParity(
    input.commandBundleBytes,
    "chaos.aimock-command-bundle/v3",
  );
  const p0 = parseChaosAimockV3ArtifactForParity(
    input.commandPreparedBytes,
    "chaos.aimock-command-prepared/v1",
  );
  const t1 = parseChaosAimockV3ArtifactForParity(
    input.commandAppliedBytes,
    "chaos.aimock-command-applied/v3",
  );
  const record = parseChaosAimockV3ArtifactForParity(
    input.commandRecordBytes,
    "chaos.aimock-command-record/v3",
  );
  const attestation = parseChaosAimockV3ArtifactForParity(
    input.receiverAttestationBytes,
    "chaos.aimock-receiver-attestation/v3",
  );
  const t2 = parseChaosAimockV3ArtifactForParity(
    input.commandCommittedBytes,
    "chaos.aimock-command-committed/v3",
  );
  const t3 = parseChaosAimockV3ArtifactForParity(
    input.attestationStoredBytes,
    "chaos.aimock-attestation-stored/v3",
  );
  verifyReceiverAttestationV3AgainstSuppliedKeys(
    input.receiverAttestationBytes,
    input.commandRecordBytes,
    keys,
  );

  const actionEnvelope = Buffer.from(String(bundle.actionEnvelopeBase64), "base64");
  const witnessEnvelope = Buffer.from(String(bundle.witnessEnvelopeBase64), "base64");
  const freshnessEnvelope = Buffer.from(
    String(bundle.freshnessLeaseEnvelopeBase64),
    "base64",
  );
  verifySignedControlEnvelopeV3AgainstSuppliedKeys(
    actionEnvelope,
    "chaos.action-identity/v3",
    keys,
  );
  verifySignedControlEnvelopeV3AgainstSuppliedKeys(
    witnessEnvelope,
    "chaos.aimock-witness/v3",
    keys,
  );
  verifySignedControlEnvelopeV3AgainstSuppliedKeys(
    freshnessEnvelope,
    "chaos.aimock-freshness-lease/v3",
    keys,
  );
  for (const [field, bytes] of [
    ["actionEnvelopeSha256", actionEnvelope],
    ["witnessEnvelopeSha256", witnessEnvelope],
    ["freshnessLeaseEnvelopeSha256", freshnessEnvelope],
  ] as const) {
    if (bundle[field] !== sha(bytes)) throw new Error(`${field} signed bytes drift`);
  }
  const signedPayload = (
    bytes: Buffer,
    schemaVersion: ChaosAimockV3SchemaVersion,
  ) => {
    const envelope = parseChaosAimockV3ArtifactForParity(
      bytes,
      "chaos.signed-control-envelope/v3",
    );
    const payload = Buffer.from(String(envelope.payloadBase64), "base64");
    return {
      bytes: payload,
      value: parseChaosAimockV3ArtifactForParity(payload, schemaVersion),
    };
  };
  const action = signedPayload(actionEnvelope, "chaos.action-identity/v3");
  const witness = signedPayload(witnessEnvelope, "chaos.aimock-witness/v3");
  const freshness = signedPayload(
    freshnessEnvelope,
    "chaos.aimock-freshness-lease/v3",
  );
  const actionIdentity = Buffer.from(String(bundle.actionIdentityBase64), "base64");
  if (
    !actionIdentity.equals(action.bytes) ||
    bundle.actionIdentitySha256 !== sha(actionIdentity)
  ) {
    throw new Error("action identity exact bytes drift");
  }
  for (const field of [
    "campaignId",
    "scenarioId",
    "universe",
    "phaseAdmissionSha256",
    "receiverEnrollmentDigest",
    "processActivationDigest",
    "signingAdmissionHeadDigest",
    "pvcUid",
    "volumeHandle",
    "volumeGeneration",
    "volumeEnrollmentHeadDigest",
    "actionId",
    "executorTerm",
    "leaseAcquisitionId",
    "leaseAcquisitionTokenSha256",
    "witnessValidityEpoch",
    "rootGeneration",
    "storageGeneration",
    "operation",
    "episode",
    "nonce",
    "prospectiveAcceptedOrdinal",
    "providerRequestIdentitySha256",
    "controlRequestSha256",
    "matcherSha256",
    "expectedPriorJournal",
  ]) {
    const values = [
      action.value[field],
      witness.value[field],
      record[field],
      attestation[field],
      p0[field],
      t2[field],
      t3[field],
    ]
      .filter((value) => value !== undefined)
      .map(canonicalAimockV3Json);
    if (values.some((value) => value !== values[0])) {
      throw new Error(`signed control ${field} drift`);
    }
  }
  for (const field of [
    "campaignId",
    "scenarioId",
    "universe",
    "receiverEnrollmentDigest",
    "processActivationDigest",
    "pvcUid",
    "volumeHandle",
    "volumeGeneration",
    "volumeEnrollmentHeadDigest",
    "signingAdmissionHeadDigest",
    "witnessValidityEpoch",
    "rootGeneration",
    "storageGeneration",
  ]) {
    const values = [action.value[field], witness.value[field], freshness.value[field]]
      .filter((value) => value !== undefined)
      .map(canonicalAimockV3Json);
    if (values.some((value) => value !== values[0])) {
      throw new Error(`signed freshness ${field} drift`);
    }
  }
  for (const [field, expected] of [
    ["actionIdentitySha256", sha(actionIdentity)],
    ["actionEnvelopeSha256", sha(actionEnvelope)],
    ["witnessEnvelopeSha256", sha(witnessEnvelope)],
    ["freshnessLeaseEnvelopeSha256", sha(freshnessEnvelope)],
    ["signingFreshnessLeaseDigest", sha(freshnessEnvelope)],
  ] as const) {
    for (const artifact of [bundle, record, attestation, p0, t2, t3]) {
      if (artifact[field] !== undefined && artifact[field] !== expected) {
        throw new Error(`${field} exact signed digest drift`);
      }
    }
  }

  const planned = Buffer.from(String(p0.plannedT1PayloadBytesBase64), "base64");
  if (
    !planned.equals(Buffer.from(input.commandAppliedBytes)) ||
    record.plannedT1PayloadBytesBase64 !== p0.plannedT1PayloadBytesBase64 ||
    attestation.plannedT1PayloadBytesBase64 !== p0.plannedT1PayloadBytesBase64 ||
    t2.plannedT1PayloadBytesBase64 !== p0.plannedT1PayloadBytesBase64
  ) {
    throw new Error("planned T1 payload byte drift");
  }
  const assertPayloadReceipt = (
    value: Readonly<Record<string, unknown>>,
    payload: Uint8Array,
    label: string,
  ) => {
    if (value.payloadSha256 !== sha(payload)) {
      throw new Error(`${label} payload receipt drift`);
    }
  };
  assertPayloadReceipt(input.commandPreparedReceipt, input.commandPreparedBytes, "P0");
  assertPayloadReceipt(input.commandAppliedReceipt, input.commandAppliedBytes, "T1");
  assertPayloadReceipt(input.commandCommittedReceipt, input.commandCommittedBytes, "T2");
  if (
    canonicalAimockV3Json(t2.preparationReceipt) !==
      canonicalAimockV3Json(input.commandPreparedReceipt) ||
    canonicalAimockV3Json(t3.preparationReceipt) !==
      canonicalAimockV3Json(input.commandPreparedReceipt)
  ) {
    throw new Error("P0 receipt drift");
  }
  if (
    canonicalAimockV3Json(t2.committedT1Receipt) !==
      canonicalAimockV3Json(input.commandAppliedReceipt) ||
    canonicalAimockV3Json(t3.committedT1Receipt) !==
      canonicalAimockV3Json(input.commandAppliedReceipt)
  ) {
    throw new Error("T1 receipt drift");
  }
  if (
    canonicalAimockV3Json(t3.commandCommittedT2Receipt) !==
    canonicalAimockV3Json(input.commandCommittedReceipt)
  ) {
    throw new Error("T2 receipt drift");
  }
  for (const field of [
    "commandBundleSha256",
    "armCommandBundleSha256",
    "responseScriptSha256",
    "responseScriptByteLength",
    "responseStatus",
    "responseContentType",
    "receiverEnrollmentDigest",
    "processActivationDigest",
    "signingFreshnessLeaseDigest",
    "signingAdmissionHeadDigest",
    "preparationId",
    "nonce",
    "episode",
    "operation",
    "resultSha256",
    "resultStatus",
  ]) {
    const values = [record[field], attestation[field], p0[field], t2[field], t3[field]]
      .filter((value) => value !== undefined)
      .map(canonicalAimockV3Json);
    if (values.some((value) => value !== values[0])) {
      throw new Error(`${field} staged transaction drift`);
    }
  }
  if (
    p0.commandRecordSha256 !== sha(input.commandRecordBytes) ||
    p0.receiverAttestationSha256 !== sha(input.receiverAttestationBytes) ||
    t2.commandRecordSha256 !== p0.commandRecordSha256 ||
    t3.receiverAttestationSha256 !== p0.receiverAttestationSha256
  ) {
    throw new Error("prepared artifact digest drift");
  }
  if (sha(input.commandBundleBytes) !== p0.commandBundleSha256) {
    throw new Error("bundle digest drift");
  }
  return Object.freeze({
    commandBundleSha256: sha(input.commandBundleBytes),
    commandPreparedSha256: sha(input.commandPreparedBytes),
    commandAppliedSha256: sha(input.commandAppliedBytes),
    commandCommittedSha256: sha(input.commandCommittedBytes),
    attestationStoredSha256: sha(input.attestationStoredBytes),
  });
}
export function assertCanonicalU64ForParity(
  value: string,
  positive = false,
): bigint {
  if (!U64.test(value)) throw new Error("noncanonical u64");
  const parsed = BigInt(value);
  if (parsed > MAX_U64 || (positive && parsed === 0n))
    throw new Error("u64 out of range");
  return parsed;
}
