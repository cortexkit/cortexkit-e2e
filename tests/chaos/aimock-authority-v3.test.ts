import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, test } from "bun:test";
import Ajv from "ajv";
import { CHAOS_AIMOCK_V3_DOMAIN_SEPARATIONS, CHAOS_AIMOCK_V3_ENCODED_FIELD_OCCURRENCES, CHAOS_AIMOCK_V3_ENCODED_FIELDS, CHAOS_AIMOCK_V3_SCHEMA_FILES, MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES, MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES, type ChaosAimockV3DomainSeparationId, type ChaosAimockV3SchemaVersion } from "../../src/chaos/aimock-v3-schema-registry.generated.js";
import { CHAOS_AIMOCK_V3_AUTHORITY_RECORD_PAYLOADS, CHAOS_AIMOCK_V3_RUNNER_EVENT_PAYLOADS, CHAOS_AIMOCK_V3_LIMITS, PreRecoveryEmbeddedInventoryCapError, PreRecoveryInventoryContentScanBudgetForParity, PreRecoveryInventoryContentScanCapError, buildPreRecoveryJournalInventoryRootForParity, buildPreRecoveryPhysicalInventoryRootForParity, canonicalAimockV3Json, enforceChaosAimockV3CapForParity, enforcePreRecoveryEmbeddedInventoryCapForParity, inspectCryptographicallyVerifiedAgainstSuppliedKeys, parseChaosAimockV3ArtifactForParity, signedControlPreimageV3ForParity, validateChaosAimockV3CommandFamilyForParity, validatePreRecoveryInventoryRootPreimageForParity, verifyClientDeathAttestedAgainstSuppliedKeys, verifyClientDeathEnvelopeSignedAgainstSuppliedKeys, verifyClientReplacementEligibilityAgainstSuppliedKeys, verifyDualSignerEnvelopeAgainstSuppliedKeys, verifySignedControlEnvelopeV3AgainstSuppliedKeys, verifySingleSignerEnvelopeAgainstSuppliedKeys, type CryptographicallyVerifiedAgainstSuppliedKeys, type PreRecoveryInventoryScopeForParity, type SuppliedPublicKeyVector } from "../../src/chaos/aimock-authority-v3.js";
import { validateVersionedDocument } from "../../src/chaos/schema.js";
const normalizedCorpus = JSON.parse(readFileSync(new URL("../../fixtures/chaos-wire/aimock-authority.v3.normalized.json", import.meta.url), "utf8")) as Record<string, unknown>;
type OfflineTokenHasAuthority = CryptographicallyVerifiedAgainstSuppliedKeys extends {
    authority: unknown;
} ? true : false;
const sha = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
const domainDigest = (id: ChaosAimockV3DomainSeparationId, value: unknown) => { const row = CHAOS_AIMOCK_V3_DOMAIN_SEPARATIONS.find(candidate => candidate.id === id)!; const bytes = Buffer.from(canonicalAimockV3Json(value)), length = Buffer.alloc(row.lengthEncoding === "U32BE" ? 4 : 8); if (row.lengthEncoding === "U32BE")
    length.writeUInt32BE(bytes.byteLength);
else
    length.writeBigUInt64BE(BigInt(bytes.byteLength)); return sha(Buffer.concat([Buffer.from(row.value), Buffer.from([0]), length, bytes])); };
const schema = (version: ChaosAimockV3SchemaVersion) => JSON.parse(readFileSync(new URL(`../../src/chaos/schema/${CHAOS_AIMOCK_V3_SCHEMA_FILES[version]}`, import.meta.url), "utf8")) as Record<string, unknown>;
function resolve(root: Record<string, unknown>, reference: string): Record<string, unknown> { return (root.$defs as Record<string, Record<string, unknown>>)[reference.replace("#/$defs/", "")]!; }
function sample(node: Record<string, unknown>, root: Record<string, unknown>, seed: string): unknown { if (typeof node.$ref === "string")
    return sample(resolve(root, node.$ref), root, seed); if ("const" in node)
    return node.const; if (Array.isArray(node.enum))
    return node.enum[0]; if (Array.isArray(node.oneOf))
    return sample(node.oneOf[0] as Record<string, unknown>, root, seed); if (Array.isArray(node.anyOf))
    return sample(node.anyOf[0] as Record<string, unknown>, root, seed); switch (node.type) {
    case "object": return Object.fromEntries(Object.entries(node.properties as Record<string, Record<string, unknown>>).map(([key, value]) => [key, sample(value, root, `${seed}:${key}`)]));
    case "array": return Array.from({ length: Number(node.minItems ?? 0) }, (_, index) => sample(node.items as Record<string, unknown>, root, `${seed}:${index}`));
    case "integer": return Number(node.minimum ?? 0);
    case "boolean": return true;
    case "null": return null;
    case "string": {
        const pattern = String(node.pattern ?? "");
        if (pattern.includes("[0-9a-f]{64}"))
            return sha(Buffer.from(seed));
        if (pattern.includes("slot-"))
            return "slot-00000000";
        if (pattern.includes("[a-z0-9!#$&"))
            return "application/json";
        if (pattern.includes("A-Za-z0-9+/"))
            return "";
        if (pattern.includes("[1-9][0-9]") || pattern.includes("(0|[1-9]"))
            return "1";
        return "fixture";
    }
    default: return null;
} }
function expectedInner(object: Record<string, unknown>, field: string): ChaosAimockV3SchemaVersion | undefined {
    const classification = CHAOS_AIMOCK_V3_ENCODED_FIELDS[field as keyof typeof CHAOS_AIMOCK_V3_ENCODED_FIELDS];
    if (!classification)
        throw new Error(`unclassified encoded field ${field}`);
    if (classification.kind !== "canonical" && classification.kind !== "dynamic-canonical")
        return undefined;
    if ("expectedSchema" in classification)
        return classification.expectedSchema as ChaosAimockV3SchemaVersion;
    if (field === "payloadBase64" && object.schemaVersion === "chaos.signed-control-envelope/v3")
        return ({ "action-identity": "chaos.action-identity/v3", "aimock-witness": "chaos.aimock-witness/v3", "aimock-freshness-lease": "chaos.aimock-freshness-lease/v3" } as Record<string, ChaosAimockV3SchemaVersion>)[String(object.payloadType)];
    if (field === "payloadBytesBase64" && "payloadEncoding" in object)
        return ({ CanonicalPayload: String(object.payloadSchemaVersion), SingleSignerEnvelope: "chaos.aimock-single-signer-envelope/v1", DualSignerEnvelope: "chaos.aimock-dual-signer-envelope/v1" } as Record<string, ChaosAimockV3SchemaVersion>)[String(object.payloadEncoding)];
    if (field === "priorPayloadBytesBase64")
        return ({ Held: "chaos.aimock-held/v3", ReleaseAuthorized: "chaos.aimock-command-applied/v3" } as Record<string, ChaosAimockV3SchemaVersion>)[String(object.priorState)];
    if ("selectorField" in classification)
        return object[classification.selectorField] as ChaosAimockV3SchemaVersion | undefined;
}
function fixSemantics(value: unknown): unknown { if (Array.isArray(value)) {
    value.forEach(fixSemantics);
    return value;
} if (value === null || typeof value !== "object")
    return value; const object = value as Record<string, unknown>; if (typeof object.notBefore === "string" && typeof object.expiresAt === "string") {
    object.notBefore = "1";
    object.expiresAt = "2";
} if ("authorityReceipt" in object && "authorityHead" in object && "episodesHead" in object && "commandsHead" in object && "auditHead" in object)
    for (const axis of ["authority", "episodes", "commands", "audit"]) {
        const receipt = object[`${axis}Receipt`] as Record<string, unknown> | null, head = object[`${axis}Head`] as Record<string, unknown>;
        if (receipt)
            for (const field of ["journalId", "fileIdentity", "sequence", "endOffset", "headDigest"])
                head[field] = receipt[field];
        else {
            head.sequence = "0";
            head.endOffset = "0";
            head.headDigest = "0".repeat(64);
        }
    } for (const [key, child] of Object.entries(object)) {
    fixSemantics(child);
    if (key.endsWith("Base64") && typeof child === "string") {
        let bytes = Buffer.from(child, "base64");
        const expected = (() => { try {
            return expectedInner(object, key);
        }
        catch {
            return undefined;
        } })();
        if (bytes.byteLength === 0 && expected && expected in CHAOS_AIMOCK_V3_SCHEMA_FILES) {
            const root = schema(expected);
            const inner = sample(root, root, `embedded:${key}`) as Record<string, unknown>;
            if (expected === "chaos.signed-control-envelope/v3") {
                const payloadType = { actionEnvelopeBase64: "action-identity", actionEnvelopeBytesBase64: "action-identity", witnessEnvelopeBase64: "aimock-witness", witnessEnvelopeBytesBase64: "aimock-witness", freshnessLeaseEnvelopeBase64: "aimock-freshness-lease", freshnessLeaseEnvelopeBytesBase64: "aimock-freshness-lease" }[key];
                if (payloadType)
                    inner.payloadType = payloadType;
            }
            bytes = Buffer.from(canonicalAimockV3Json(fixSemantics(inner)));
        }
        if (key.includes("signature") || key.includes("Signature"))
            bytes = Buffer.alloc(64);
        if (key.toLowerCase().includes("challenge"))
            bytes = Buffer.alloc(32);
        object[key] = bytes.toString("base64");
        const prefix = key.slice(0, -6), base = prefix.replace(/Bytes$/u, "");
        for (const digestKey of [`${prefix}Sha256`, `${base}Sha256`, `${prefix}Digest`, `${base}Digest`])
            if (digestKey in object)
                object[digestKey] = sha(bytes);
        for (const lengthKey of [`${prefix}ByteLength`, `${base}ByteLength`, "byteLength"])
            if (lengthKey in object)
                object[lengthKey] = String(bytes.byteLength);
    }
} if (object.tag === "CanonicalBytes" && typeof object.bytesBase64 === "string") {
    const exact = Buffer.from(object.bytesBase64, "base64");
    object.sha256 = sha(exact);
    object.byteLength = String(exact.byteLength);
} if (object.schemaVersion === "chaos.signed-control-envelope/v3") {
    const mapping: Record<string, [
        string,
        string
    ]> = { "action-identity": ["controller", "chaos.action-identity/v3"], "aimock-witness": ["host-witness", "chaos.aimock-witness/v3"], "aimock-freshness-lease": ["admission-signer", "chaos.aimock-freshness-lease/v3"] };
    object.signerRole = mapping[String(object.payloadType)]![0];
} if (object.schemaVersion === "chaos.aimock-authority-bootstrap/v1") {
    const map: Record<string, [
        string,
        string,
        string
    ]> = { PreLockSessionHello: ["CanonicalPayload", "chaos.aimock-pre-lock-session-hello/v1", "PreLockSessionHello"], PublicAuthorityInputs: ["CanonicalPayload", "chaos.aimock-public-authority-inputs/v1", "PublicAuthorityInputs"], GenesisNoPriorEnrollment: ["DualSignerEnvelope", "chaos.aimock-no-prior-enrollment/v1", "NoPriorEnrollment"], ReplacementReceiverSupersession: ["DualSignerEnvelope", "chaos.aimock-receiver-supersession/v1", "ReceiverSupersession"] };
    [object.payloadEncoding, object.payloadSchemaVersion, object.payloadTag] = map[String(object.messageKind)]!;
} if (object.schemaVersion === "chaos.aimock-runner-event/v1") {
    const map: Record<string, [
        string,
        string,
        string
    ]> = { FreshnessHead: ["SingleSignerEnvelope", "chaos.aimock-freshness-head/v1", "FreshnessHead"], Revocation: ["DualSignerEnvelope", "chaos.aimock-revocation/v1", "Revocation"], VolumeEnrollmentHead: ["SingleSignerEnvelope", "chaos.aimock-volume-enrollment-head/v1", "VolumeEnrollmentHead"], ReceiverSupersession: ["DualSignerEnvelope", "chaos.aimock-receiver-supersession/v1", "ReceiverSupersession"], ClientDeathAttested: ["CanonicalPayload", "chaos.aimock-client-death-attested/v1", "ClientDeathAttested"], ClientReplacementEligibility: ["SingleSignerEnvelope", "chaos.aimock-client-replacement-eligibility/v1", "ClientReplacementEligibility"] };
    [object.payloadEncoding, object.payloadSchemaVersion, object.payloadTag] = map[String(object.eventKind)]!;
} if (object.schemaVersion === "chaos.aimock-authority-record/v1") {
    const map: Record<string, [
        string,
        string,
        string
    ]> = { NoPriorEnrollment: ["DualSignerEnvelope", "chaos.aimock-no-prior-enrollment/v1", "NoPriorEnrollment"], ReceiverSuperseded: ["DualSignerEnvelope", "chaos.aimock-receiver-supersession/v1", "ReceiverSupersession"], ReceiverEnrollment: ["SingleSignerEnvelope", "chaos.aimock-receiver-enrollment/v1", "ReceiverEnrollment"], StoreReplayHeadReceipt: ["SingleSignerEnvelope", "chaos.aimock-store-replay-head-receipt/v1", "StoreReplayHeadReceipt"], VolumeEnrollmentHeadAcknowledged: ["SingleSignerEnvelope", "chaos.aimock-volume-enrollment-head/v1", "VolumeEnrollmentHead"], ProcessActivation: ["SingleSignerEnvelope", "chaos.aimock-process-activation/v1", "ProcessActivation"], FreshnessHead: ["SingleSignerEnvelope", "chaos.aimock-freshness-head/v1", "FreshnessHead"], Revocation: ["DualSignerEnvelope", "chaos.aimock-revocation/v1", "Revocation"], SafePrefixRecoveryCompleted: ["CanonicalPayload", "chaos.aimock-safe-prefix-recovery-completed/v1", "SafePrefixRecoveryCompleted"], AuthorityReadiness: ["SingleSignerEnvelope", "chaos.aimock-authority-readiness/v1", "AuthorityReadiness"] };
    [object.payloadEncoding, object.payloadSchemaVersion, object.payloadTag] = map[String(object.recordKind)]!;
} if (object.schemaVersion === "chaos.aimock-historical-recovery-reconciled/v1") {
    object.historicalPhase = "PlanOnly";
    object.historicalIntentReceipt = null;
    object.historicalEffect = null;
    object.historicalCompletionReceipt = null;
    object.historicalCompletionResultTag = null;
    object.historicalInventoryReceipts = [];
    object.proofReason = null;
} if (object.schemaVersion === "chaos.aimock-repair-intent/v1") {
    const operation = object.operationParameters as Record<string, unknown>;
    operation.targetIdentity = structuredClone(object.targetIdentity);
    operation.intendedLegalDisposition = structuredClone(object.intendedLegalDisposition);
} if ((object.schemaVersion === "chaos.aimock-abandoned/v3" || object.schemaVersion === "chaos.aimock-delivery-ambiguous/v3") && typeof object.cause === "string") {
    (object.causeEvidence as Record<string, unknown>).tag = object.cause;
} const death = object.schemaVersion === "chaos.aimock-client-death-envelope/v1" ? object : object.schemaVersion === "chaos.aimock-death-proof/v1" ? object.proofPayload as Record<string, unknown> : undefined; if (death?.attempt === 0)
    for (const field of ["handlerRef", "processRef", "handlerIncarnationRef", "lockedProviderIdentityDigest", "handlerEnteredReceipt", "currentAttemptReceipt"])
        death[field] = null; for (const key of ["payloadBase64", "payloadBytesBase64"]) {
    if (object[key] === "") {
        const expected = (() => { try {
            return expectedInner(object, key);
        }
        catch {
            return undefined;
        } })();
        if (expected && expected in CHAOS_AIMOCK_V3_SCHEMA_FILES) {
            const root = schema(expected), inner = fixSemantics(sample(root, root, `embedded:${key}`));
            const bytes = Buffer.from(canonicalAimockV3Json(inner));
            object[key] = bytes.toString("base64");
            const prefix = key.slice(0, -6), base = prefix.replace(/Bytes$/u, "");
            for (const digestKey of [`${prefix}Sha256`, `${base}Sha256`])
                if (digestKey in object)
                    object[digestKey] = sha(bytes);
            for (const lengthKey of [`${prefix}ByteLength`, `${base}ByteLength`])
                if (lengthKey in object)
                    object[lengthKey] = String(bytes.byteLength);
        }
    }
} switch (object.tag) {
    case "AimockDeathProof":
        object.proofDigest = domainDigest("deathProof", object.proofPayload);
        break;
    case "ProviderRequestIdentity":
        object.providerRequestIdentitySha256 = domainDigest("providerRequest", { method: object.method, rawTarget: object.rawTarget, normalizedHeaders: object.normalizedHeaders, bodyIdentity: object.bodyIdentity });
        break;
    case "HandlerClosureProof":
    case "QuiescenceEvidence":
    case "DeliveryRequest": {
        const field = object.tag === "HandlerClosureProof" ? "proofSha256" : object.tag === "QuiescenceEvidence" ? "quiescenceEvidenceSha256" : "deliveryRequestSha256", domain = object.tag === "HandlerClosureProof" ? "handlerClosureProof" : object.tag === "QuiescenceEvidence" ? "quiescenceEvidence" : "deliveryRequest", copy = { ...object };
        delete copy[field];
        object[field] = domainDigest(domain, copy);
        break;
    }
    case "RequiredFsyncReceiptVector":
        object.vectorSha256 = domainDigest("requiredFsyncVector", object.items);
        break;
} return value; }
function bindPriorEpisodeReceiptsForTest(value: unknown): void { if (Array.isArray(value)) {
    value.forEach(bindPriorEpisodeReceiptsForTest);
    return;
} if (value === null || typeof value !== "object")
    return; const object = value as Record<string, unknown>; if (object.tag === "PriorEpisodeCut" && object.storeAppendReceipt !== null)
    (object.storeAppendReceipt as Record<string, unknown>).journalId = "aimock-episodes.v3.jsonl"; for (const child of Object.values(object))
    bindPriorEpisodeReceiptsForTest(child); for (const [field, child] of Object.entries(object)) {
    if (!field.endsWith("Base64") || typeof child !== "string")
        continue;
    let expected: ChaosAimockV3SchemaVersion | undefined;
    try {
        expected = expectedInner(object, field);
    }
    catch { }
    if (!expected)
        continue;
    try {
        const inner = JSON.parse(Buffer.from(child, "base64").toString("utf8"));
        bindPriorEpisodeReceiptsForTest(inner);
        object[field] = Buffer.from(canonicalAimockV3Json(fixSemantics(inner))).toString("base64");
    }
    catch { }
} }
const artifactSchemas = (Object.keys(CHAOS_AIMOCK_V3_SCHEMA_FILES) as ChaosAimockV3SchemaVersion[]).filter(version => !version.includes("test-only") && !version.includes("production-actual") && version !== "chaos.native-store-frame/v3");
describe("complete aimock v3 authority wire", () => {
    test("runner event allowlist keys equal the generated eventKind enum", () => {
        const properties = schema("chaos.aimock-runner-event/v1").properties as Record<string, {
            enum: string[];
        }>;
        expect(Object.keys(CHAOS_AIMOCK_V3_RUNNER_EVENT_PAYLOADS).sort()).toEqual([...properties.eventKind!.enum].sort());
    });
    test("authority record allowlist keys equal the generated recordKind enum", () => {
        const properties = schema("chaos.aimock-authority-record/v1").properties as Record<string, {
            enum: string[];
        }>;
        expect(Object.keys(CHAOS_AIMOCK_V3_AUTHORITY_RECORD_PAYLOADS).sort()).toEqual([...properties.recordKind!.enum].sort());
    });
    test("every frozen schema is top-level closed for missing and extra fields", () => { for (const version of artifactSchemas) {
        const root = schema(version);
        const value = fixSemantics(sample(root, root, version)) as Record<string, unknown>;
        expect(() => validateVersionedDocument(value, version), version).not.toThrow();
        for (const field of Object.keys(value)) {
            const changed = { ...value };
            delete changed[field];
            expect(() => validateVersionedDocument(changed, version), `${version}.${field}`).toThrow();
        }
        expect(() => validateVersionedDocument({ ...value, unexpected: true }, version)).toThrow();
    } }, 60000);
    test("every recovery nested union arm is exact and closed", () => { const plan = schema("chaos.aimock-recovery-plan/v1"), intent = schema("chaos.aimock-repair-intent/v1"), inventory = schema("chaos.aimock-recovery-inventory/v1"); for (const name of ["RecoveryTarget", "RecoveryDisposition", "RecoveryOperation", "AuthorityPrerequisiteEvidence", "PreRecoveryInventoryRootPreimage", "InventoryItem"]) {
        const root = name === "RecoveryOperation" ? intent : name === "InventoryItem" ? inventory : plan;
        const definition = (root.$defs as Record<string, Record<string, unknown>>)[name]!;
        const validator = new Ajv({ strict: true, allErrors: true }).compile({ $schema: "http://json-schema.org/draft-07/schema#", $defs: root.$defs, $ref: `#/$defs/${name}` });
        for (const [index, arm] of (definition.oneOf as Record<string, unknown>[]).entries()) {
            const value = fixSemantics(sample(arm, root, `${name}:${index}`)) as Record<string, unknown>;
            expect(validator(value), `${name} arm ${index}`).toBeTrue();
            for (const field of Object.keys(value)) {
                const changed = { ...value };
                delete changed[field];
                expect(validator(changed), `${name} arm ${index} missing ${field}`).toBeFalse();
            }
            expect(validator({ ...value, unexpected: true }), `${name} arm ${index} extra`).toBeFalse();
        }
    } });
    test("generated normalized corpus is checked, closed, and contains the full frozen roster", () => { const corpus = normalizedCorpus as Record<string, unknown>; expect(() => validateVersionedDocument(corpus, "chaos.test-only.aimock-normalized-store-corpus/v1")).not.toThrow(); const chain = corpus.chain as Array<Record<string, unknown>>, coverage = corpus.coverageManifest as Array<Record<string, unknown>>; expect(new Set(coverage.filter(entry => entry.coverageClass === "Schema").map(entry => entry.normativeSchemaVersion))).toEqual(new Set(artifactSchemas)); for (const required of ["UnionArm", "NullArm", "ErrorArm", "CauseArm", "SignatureVector", "CapBoundary", "OrderingMutation"])
        expect(coverage.some(entry => entry.coverageClass === required), required).toBeTrue(); const fixed = corpus.fixedNonKernelInputs as Array<Record<string, unknown>>; expect(coverage.length).toBe(chain.length + fixed.length); expect(coverage.filter(entry => entry.storage === "RealChain").length).toBe(chain.length); for (const row of coverage) {
        if (row.storage === "RealChain") {
            const entry = chain.find(item => item.appendOrdinal === row.appendOrdinal)!;
            expect(row.fixedInputIndex).toBeNull();
            expect(row.vectorSha256).toBe((entry.normalizedPayloadBytes as Record<string, unknown>).sha256);
        }
        else {
            const entry = fixed[Number(row.fixedInputIndex)];
            expect(row.appendOrdinal).toBeNull();
            expect(row.vectorName).toBe(entry!.inputName);
            expect(row.vectorSha256).toBe((entry!.exactBytes as Record<string, unknown>).sha256);
        }
    } expect(new Set(chain.map(entry => entry.journalId))).toEqual(new Set(["aimock-authority.v1.jsonl", "aimock-episodes.v3.jsonl", "aimock-commands.v3.jsonl", "aimock-audit.v3.jsonl"])); const projectedTexts = [JSON.stringify(corpus), ...chain.map(entry => Buffer.from(String((entry.normalizedPayloadBytes as Record<string, unknown>).bytesBase64), "base64").toString("utf8"))]; for (const forbidden of ["device", "inode", "mtimeNs", "ctimeNs", "blocks", "allocationUnit", "nativeEvidence"])
        for (const text of projectedTexts)
            expect(text).not.toContain(`\"${forbidden}\"`); });
    test("every receipt, preview, bytes, evidence, and vector field declares an exact schema", () => { for (const version of Object.keys(CHAOS_AIMOCK_V3_SCHEMA_FILES) as ChaosAimockV3SchemaVersion[]) {
        const seen = new Set<object>();
        const visit = (node: unknown, path: string): void => { if (node === null || typeof node !== "object" || seen.has(node as object))
            return; seen.add(node as object); const record = node as Record<string, unknown>, properties = record.properties as Record<string, Record<string, unknown>> | undefined; if (properties)
            for (const [field, property] of Object.entries(properties)) {
                if (/(?:Receipt|Preview|Bytes|Evidence|Vector)(?:Base64|Sha256|Digest|Count|ByteLength)?$/.test(field))
                    expect(Boolean(property.$ref || property.type || property.const || property.enum || property.oneOf || property.anyOf), `${version}:${path}.${field}`).toBeTrue();
                visit(property, `${path}.${field}`);
            } for (const [key, child] of Object.entries(record))
            if (key !== "properties")
                visit(child, `${path}.${key}`); };
        visit(schema(version), "$");
    } });
    test("transaction receipts reject wrong journal roles", () => { const version = "chaos.aimock-command-committed/v3" as const, root = schema(version), value = fixSemantics(sample(root, root, "journal-role")) as Record<string, unknown>; bindPriorEpisodeReceiptsForTest(value); fixSemantics(value); (value.preparationReceipt as Record<string, unknown>).journalId = "aimock-commands.v3.jsonl"; (value.committedT1Receipt as Record<string, unknown>).journalId = "aimock-episodes.v3.jsonl"; expect(() => parseChaosAimockV3ArtifactForParity(Buffer.from(canonicalAimockV3Json(value)), version)).not.toThrow(); (value.preparationReceipt as Record<string, unknown>).journalId = "aimock-audit.v3.jsonl"; expect(() => parseChaosAimockV3ArtifactForParity(Buffer.from(canonicalAimockV3Json(value)), version)).toThrow("wrong journal role"); });
    test("every exact inclusive cap accepts boundary and rejects plus one", () => { for (const cap of Object.values(CHAOS_AIMOCK_V3_LIMITS)) {
        expect(() => enforceChaosAimockV3CapForParity(cap, cap)).not.toThrow();
        expect(() => enforceChaosAimockV3CapForParity(cap + 1, cap)).toThrow();
    } });
    test("canonical JSON rejects unsafe numerics, lone surrogates, and preserves UTF-16 key order", () => { expect(() => canonicalAimockV3Json({ unsafe: 9007199254740992 })).toThrow(); expect(() => canonicalAimockV3Json({ lone: "\ud800" })).toThrow(); expect(canonicalAimockV3Json({ "": 1, "𐀀": 2 })).toBe("{\"𐀀\":2,\"\":1}"); const root = schema("chaos.aimock-control-request/v3"), control = fixSemantics(sample(root, root, "self-reference")) as Record<string, unknown>; const hidden = Buffer.from(canonicalAimockV3Json({ journalId: "aimock-commands.v3.jsonl", fileIdentity: { device: "1", inode: "1" }, sequence: "1", startOffset: "0", endOffset: "1", framedLength: "1", previousHeadDigest: "0".repeat(64), payloadSha256: "0".repeat(64), frameDigest: "0".repeat(64), headDigest: "0".repeat(64) })); control.matcherBytesBase64 = hidden.toString("base64"); control.matcherSha256 = sha(hidden); expect(() => parseChaosAimockV3ArtifactForParity(Buffer.from(canonicalAimockV3Json(control)), "chaos.aimock-control-request/v3")).not.toThrow(); });
    test("supplied-key verification remains branded offline non-authority", () => { const compileTimeNoAuthority: OfflineTokenHasAuthority = false; expect(compileTimeNoAuthority).toBeFalse(); const root = schema("chaos.action-identity/v3"); const payload = Buffer.from(canonicalAimockV3Json(fixSemantics(sample(root, root, "signed-action")))); const { privateKey, publicKey } = generateKeyPairSync("ed25519"); const spki = publicKey.export({ format: "der", type: "spki" }); const raw = spki.subarray(-32); const keyId = "controller-fixture"; const unsigned = { schemaVersion: "chaos.signed-control-envelope/v3", protocolVersion: 3, payloadType: "action-identity", signerRole: "controller", signerKeyId: keyId, signerSpkiSha256: sha(spki), payloadBase64: payload.toString("base64"), payloadSha256: sha(payload) }; const signature = sign(null, signedControlPreimageV3ForParity(unsigned, payload), privateKey).toString("base64"); const envelope = Buffer.from(canonicalAimockV3Json({ ...unsigned, signatureBase64: signature })); const keys: SuppliedPublicKeyVector = { schemaVersion: "chaos.offline.aimock-supplied-public-keys/v1", tag: "SuppliedPublicKeyVector", items: [{ schemaVersion: "chaos.offline.aimock-supplied-public-key/v1", tag: "SuppliedPublicKey", role: "controller", keyId, spkiSha256: sha(spki), publicKeyBase64: raw.toString("base64") }] }; const verified = verifySignedControlEnvelopeV3AgainstSuppliedKeys(envelope, "chaos.action-identity/v3", keys); const domain = "cortexkit-chaos-action-identity/v3"; const payloadLength = Buffer.alloc(4); payloadLength.writeUInt32BE(payload.byteLength); const singleUnsigned = { schemaVersion: "chaos.aimock-single-signer-envelope/v1", tag: "SingleSignerEnvelope", innerPayloadSchemaVersion: "chaos.action-identity/v3", innerPayloadTag: "ArmLatchActionIdentity", signerRole: "controller", signerKeyId: keyId, signerSpkiSha256: sha(spki), payloadBase64: payload.toString("base64"), payloadSha256: sha(payload) }; const singleSignature = sign(null, Buffer.concat([Buffer.from(`${domain}\0`), payloadLength, payload]), privateKey).toString("base64"); const singleEnvelope = Buffer.from(canonicalAimockV3Json({ ...singleUnsigned, signatureBase64: singleSignature })); expect(inspectCryptographicallyVerifiedAgainstSuppliedKeys(verifySingleSignerEnvelopeAgainstSuppliedKeys(singleEnvelope, "chaos.action-identity/v3", "ArmLatchActionIdentity", "controller", domain, keys)).schemaVersion).toBe("chaos.aimock-single-signer-envelope/v1"); expect(typeof validateChaosAimockV3CommandFamilyForParity).toBe("function"); expect(typeof verifyDualSignerEnvelopeAgainstSuppliedKeys).toBe("function"); expect(inspectCryptographicallyVerifiedAgainstSuppliedKeys(verified).payloadType).toBe("action-identity"); expect(() => verifySignedControlEnvelopeV3AgainstSuppliedKeys(envelope, "chaos.action-identity/v3", { ...keys, items: [{ ...keys.items[0]!, role: "host-witness" }] })).toThrow(); expect(Object.keys(verified)).toEqual([]); });
    test("every normalized signature is deterministic and nonzero", () => { const corpus = normalizedCorpus; let count = 0; const visit = (value: unknown): void => { if (Array.isArray(value)) {
        value.forEach(visit);
        return;
    } if (value === null || typeof value !== "object")
        return; for (const [field, child] of Object.entries(value as Record<string, unknown>)) {
        if (field.endsWith("Base64") && typeof child === "string") {
            if (field.toLowerCase().includes("signature")) {
                count++;
                expect(Buffer.from(child, "base64").some(byte => byte !== 0), field).toBeTrue();
            }
            try {
                visit(JSON.parse(Buffer.from(child, "base64").toString("utf8")));
            }
            catch { }
        }
        else
            visit(child);
    } }; visit(corpus); expect(count).toBeGreaterThan(0); });
    test("every wrapped authority lifecycle signature verifies with exact role domain and joins", () => {
        const corpus = normalizedCorpus;
        const fixed = corpus.fixedNonKernelInputs as Array<Record<string, unknown>>;
        const decodeFixed = (name: string) => Buffer.from(String((fixed.find((item) => item.inputName === name)!.exactBytes as Record<string, unknown>).bytesBase64), "base64");
        const keys = JSON.parse(decodeFixed("real-signature-supplied-public-keys").toString("utf8")) as SuppliedPublicKeyVector;
        const spkiPrefix = Buffer.from("302a300506032b6570032100", "hex");
        const keyFor = (role: string, id: string) => keys.items.find((item) => item.role === role && item.keyId === id)!;
        const preimage = (domain: string, payload: Buffer) => { const length = Buffer.alloc(4); length.writeUInt32BE(payload.length); return Buffer.concat([Buffer.from(`${domain}\0`), length, payload]); };
        const domains: Record<string, string> = {
            NoPriorEnrollment: "cortexkit-chaos-no-prior-enrollment/v1", ReceiverEnrollment: "cortexkit-chaos-receiver-enrollment/v1", StoreReplayHeadReceipt: "cortexkit-chaos-aimock-store-replay-head-receipt/v1", VolumeEnrollmentHeadAcknowledged: "cortexkit-chaos-volume-enrollment-head/v1", ProcessActivation: "cortexkit-chaos-process-activation/v1", FreshnessHead: "cortexkit-chaos-freshness-head/v1", AuthorityReadiness: "cortexkit-chaos-aimock-authority-readiness/v1", Revocation: "cortexkit-chaos-aimock-revocation/v1", ReceiverSuperseded: "cortexkit-chaos-aimock-receiver-supersession/v1",
        };
        const authority = (corpus.chain as Array<Record<string, unknown>>).filter((entry) => entry.journalId === "aimock-authority.v1.jsonl");
        expect(authority.length).toBe(10);
        for (const [index, entry] of authority.entries()) {
            const record = JSON.parse(Buffer.from(String((entry.normalizedPayloadBytes as Record<string, unknown>).bytesBase64), "base64").toString("utf8")) as Record<string, unknown>;
            expect(String(record.schemaVersion)).toBe("chaos.aimock-authority-record/v1");
            expect(index === 0 ? record.priorAuthorityReceipt === null : record.priorAuthorityReceipt !== null).toBeTrue();
            if (record.payloadEncoding === "CanonicalPayload")
                continue;
            const envelope = JSON.parse(Buffer.from(String(record.payloadBytesBase64), "base64").toString("utf8")) as Record<string, unknown>;
            const payload = Buffer.from(String(envelope.payloadBase64), "base64");
            const domain = domains[String(record.recordKind)]!;
            const message = preimage(domain, payload);
            const verifyOne = (role: string, prefix: string, signatureField = `${prefix}SignatureBase64`) => {
                const key = keyFor(role, String(envelope[`${prefix}KeyId`]));
                const spki = Buffer.concat([spkiPrefix, Buffer.from(key.publicKeyBase64, "base64")]);
                expect(sha(spki)).toBe(String(envelope[`${prefix}SpkiSha256`]));
                const signature = Buffer.from(String(envelope[signatureField]), "base64");
                expect(verify(null, message, createPublicKey({ key: spki, format: "der", type: "spki" }), signature), `${String(record.recordKind)}:${role}`).toBeTrue();
                const drift = Buffer.from(message);
                drift[drift.length - 1]! ^= 1;
                expect(verify(null, drift, createPublicKey({ key: spki, format: "der", type: "spki" }), signature)).toBeFalse();
                const wrong = keys.items.find((item) => item.role !== role)!;
                const wrongSpki = Buffer.concat([spkiPrefix, Buffer.from(wrong.publicKeyBase64, "base64")]);
                expect(verify(null, message, createPublicKey({ key: wrongSpki, format: "der", type: "spki" }), signature)).toBeFalse();
            };
            if (record.payloadEncoding === "SingleSignerEnvelope")
                verifyOne(String(envelope.signerRole), "signer", "signatureBase64");
            else {
                verifyOne("runner", "runner");
                verifyOne("host-witness", "hostWitness");
            }
        }
    });
    test("Rust corpus deterministic signature verifies in TypeScript", () => { const corpus = normalizedCorpus as Record<string, unknown>, inputs = corpus.fixedNonKernelInputs as Array<Record<string, unknown>>, decode = (name: string) => { const entry = inputs.find(item => item.inputName === name)!; return Buffer.from(String((entry.exactBytes as Record<string, unknown>).bytesBase64), "base64"); }; const envelope = decode("real-signature-action-envelope"), keys = JSON.parse(decode("real-signature-supplied-public-keys").toString("utf8")) as SuppliedPublicKeyVector; expect(() => verifySignedControlEnvelopeV3AgainstSuppliedKeys(envelope, "chaos.action-identity/v3", keys)).not.toThrow(); });
    test("deterministic host-witness client-death verification covers attempts and rejects stale signatures", () => { const corpus = normalizedCorpus as Record<string, unknown>, fixed = corpus.fixedNonKernelInputs as Array<Record<string, unknown>>, decode = (name: string) => Buffer.from(String((fixed.find(item => item.inputName === name)!.exactBytes as Record<string, unknown>).bytesBase64), "base64"), keys = JSON.parse(decode("real-signature-supplied-public-keys").toString("utf8")) as SuppliedPublicKeyVector, host = keys.items.find(item => item.role === "host-witness")!, privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, 3)]), format: "der", type: "pkcs8" }); for (const attempt of [0, 1, 2]) {
        const root = schema("chaos.aimock-client-death-envelope/v1"), payload = fixSemantics(sample(root, root, `death-${attempt}`)) as Record<string, unknown>;
        payload.attempt = attempt;
        if (attempt === 0)
            for (const field of ["handlerRef", "processRef", "handlerIncarnationRef", "lockedProviderIdentityDigest", "handlerEnteredReceipt", "currentAttemptReceipt"])
                payload[field] = null;
        else {
            for (const field of ["handlerRef", "processRef", "handlerIncarnationRef"])
                payload[field] = "fixture";
            payload.lockedProviderIdentityDigest = sha(Buffer.from(`provider-${attempt}`));
            payload.handlerEnteredReceipt = structuredClone(payload.expectedPriorStoreReceipt);
            payload.currentAttemptReceipt = structuredClone(payload.expectedPriorStoreReceipt);
        }
        fixSemantics(payload);
        const payloadBytes = Buffer.from(canonicalAimockV3Json(payload)), length = Buffer.alloc(4);
        length.writeUInt32BE(payloadBytes.length);
        const preimage = Buffer.concat([Buffer.from("cortexkit-chaos-aimock-client-death-envelope/v1\0"), length, payloadBytes]), envelope = { schemaVersion: "chaos.aimock-client-death-envelope-signed/v1", tag: "ClientDeathEnvelopeSigned", innerPayloadSchemaVersion: "chaos.aimock-client-death-envelope/v1", innerPayloadTag: "ClientDeathEnvelope", signerRole: "host-witness", signerKeyId: host.keyId, signerSpkiSha256: host.spkiSha256, payloadBase64: payloadBytes.toString("base64"), payloadSha256: sha(payloadBytes), signatureBase64: sign(null, preimage, privateKey).toString("base64") }, bytes = Buffer.from(canonicalAimockV3Json(envelope));
        expect(() => verifyClientDeathEnvelopeSignedAgainstSuppliedKeys(bytes, keys), `attempt ${attempt}`).not.toThrow();
        for (const field of ["signerRole", "signerKeyId", "signerSpkiSha256", "payloadSha256", "signatureBase64"]) {
            const changed = { ...envelope, [field]: field.endsWith("Sha256") ? sha(Buffer.from(`wrong-${field}`)) : field.endsWith("Base64") ? Buffer.alloc(64).toString("base64") : `wrong-${field}` };
            expect(() => verifyClientDeathEnvelopeSignedAgainstSuppliedKeys(Buffer.from(canonicalAimockV3Json(changed)), keys), `${attempt}:${field}`).toThrow();
        }
        const stalePayload = { ...payload, eventId: `stale-${attempt}` }, staleBytes = Buffer.from(canonicalAimockV3Json(stalePayload)), stale = { ...envelope, payloadBase64: staleBytes.toString("base64"), payloadSha256: sha(staleBytes) };
        expect(() => verifyClientDeathEnvelopeSignedAgainstSuppliedKeys(Buffer.from(canonicalAimockV3Json(stale)), keys)).toThrow();
        const wrongDomain = { ...envelope, signatureBase64: sign(null, Buffer.concat([Buffer.from("cortexkit-chaos-aimock-client-death-envelope/wrong\0"), length, payloadBytes]), privateKey).toString("base64") };
        expect(() => verifyClientDeathEnvelopeSignedAgainstSuppliedKeys(Buffer.from(canonicalAimockV3Json(wrongDomain)), keys)).toThrow();
    } });
    test("deterministic attempt-1 death authorizes only attempt-2 replacement eligibility", () => { const corpus = normalizedCorpus as Record<string, unknown>, fixed = corpus.fixedNonKernelInputs as Array<Record<string, unknown>>, decode = (name: string) => Buffer.from(String((fixed.find(item => item.inputName === name)!.exactBytes as Record<string, unknown>).bytesBase64), "base64"), keys = JSON.parse(decode("real-signature-supplied-public-keys").toString("utf8")) as SuppliedPublicKeyVector, host = keys.items.find(item => item.role === "host-witness")!, hostPrivate = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, 3)]), format: "der", type: "pkcs8" }), signDomain = (domain: string, payload: Buffer) => { const length = Buffer.alloc(4); length.writeUInt32BE(payload.length); return sign(null, Buffer.concat([Buffer.from(`${domain}\0`), length, payload]), hostPrivate).toString("base64"); }; const heldRoot = schema("chaos.aimock-held/v3"), heldValue = fixSemantics(sample(heldRoot, heldRoot, "held")) as Record<string, unknown>; let heldBytes = Buffer.from(canonicalAimockV3Json(heldValue)); const lineageBundleRoot = schema("chaos.aimock-command-bundle/v3"), lineageBundle = fixSemantics(sample(lineageBundleRoot, lineageBundleRoot, "replacement-bundle")) as Record<string, unknown>, lineageAction = JSON.parse(Buffer.from(String(lineageBundle.actionIdentityBase64), "base64").toString("utf8")) as Record<string, unknown>; for (const field of ["campaignId", "scenarioId", "universe", "episode", "actionId", "receiverEnrollmentDigest", "processActivationDigest"]) {
        heldValue[field] = lineageAction[field];
    } const lineageBundleBytes = Buffer.from(canonicalAimockV3Json(lineageBundle)), lineageArm = heldValue.armT0PublicationReceipt as Record<string, unknown>, lineageArmBytes = lineageArm.bundleBytes as Record<string, unknown>; lineageArmBytes.bytesBase64 = lineageBundleBytes.toString("base64"); lineageArmBytes.sha256 = sha(lineageBundleBytes); lineageArmBytes.byteLength = String(lineageBundleBytes.byteLength); lineageArm.commandBundleSha256 = sha(lineageBundleBytes); heldValue.armCommandBundleSha256 = sha(lineageBundleBytes); for (const field of ["responseScriptSha256", "responseScriptByteLength", "responseStatus", "responseContentType"]) {
        heldValue[field] = lineageBundle[field];
    } heldBytes = Buffer.from(canonicalAimockV3Json(heldValue)); const deathRoot = schema("chaos.aimock-client-death-envelope/v1"), death = fixSemantics(sample(deathRoot, deathRoot, "replacement-death")) as Record<string, unknown>; death.attempt = 1; for (const field of ["campaignId", "scenarioId", "universe", "episode", "actionId", "receiverEnrollmentDigest", "processActivationDigest"]) {
        death[field] = heldValue[field];
    } for (const field of ["handlerRef", "processRef", "handlerIncarnationRef"])
        death[field] = "fixture"; death.lockedProviderIdentityDigest = heldValue.providerRequestIdentitySha256; death.handlerEnteredReceipt = structuredClone(death.expectedPriorStoreReceipt); death.currentAttemptReceipt = structuredClone(death.expectedPriorStoreReceipt); death.expectedPriorState = "Held"; (death.expectedPriorStoreReceipt as Record<string, unknown>).payloadSha256 = sha(heldBytes); fixSemantics(death); death.volumeEnrollmentHeadDigest = lineageAction.volumeEnrollmentHeadDigest; const deathPayload = Buffer.from(canonicalAimockV3Json(death)), deathEnvelope = Buffer.from(canonicalAimockV3Json({ schemaVersion: "chaos.aimock-client-death-envelope-signed/v1", tag: "ClientDeathEnvelopeSigned", innerPayloadSchemaVersion: "chaos.aimock-client-death-envelope/v1", innerPayloadTag: "ClientDeathEnvelope", signerRole: "host-witness", signerKeyId: host.keyId, signerSpkiSha256: host.spkiSha256, payloadBase64: deathPayload.toString("base64"), payloadSha256: sha(deathPayload), signatureBase64: signDomain("cortexkit-chaos-aimock-client-death-envelope/v1", deathPayload) })); const proofRoot = schema("chaos.aimock-death-proof/v1"), proof = fixSemantics(sample(proofRoot, proofRoot, "replacement-proof")) as Record<string, unknown>, proofPayload = proof.proofPayload as Record<string, unknown>; for (const field of Object.keys(death))
        if (field !== "schemaVersion" && field !== "tag" && field in proofPayload)
            proofPayload[field] = death[field]; proofPayload.attempt = 1; proofPayload.deathEnvelopeSha256 = sha(deathEnvelope); fixSemantics(proof); let proofBytes = Buffer.from(canonicalAimockV3Json(proof)); const freshnessRoot = schema("chaos.aimock-freshness-lease/v3"), freshnessPayload = Buffer.from(canonicalAimockV3Json(fixSemantics(sample(freshnessRoot, freshnessRoot, "replacement-freshness")))), admission = keys.items.find(item => item.role === "admission-signer")!, admissionPrivate = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, 4)]), format: "der", type: "pkcs8" }), freshnessUnsigned = { schemaVersion: "chaos.signed-control-envelope/v3", protocolVersion: 3, payloadType: "aimock-freshness-lease", signerRole: "admission-signer", signerKeyId: admission.keyId, signerSpkiSha256: admission.spkiSha256, payloadBase64: freshnessPayload.toString("base64"), payloadSha256: sha(freshnessPayload) }; let freshnessEnvelope = Buffer.from(canonicalAimockV3Json({ ...freshnessUnsigned, signatureBase64: sign(null, signedControlPreimageV3ForParity(freshnessUnsigned, freshnessPayload), admissionPrivate).toString("base64") })); const alignedFreshness = JSON.parse(freshnessPayload.toString("utf8")) as Record<string, unknown>; for (const [deathField, freshnessField] of [["campaignId", "campaignId"], ["scenarioId", "scenarioId"], ["universe", "universe"], ["receiverEnrollmentDigest", "receiverEnrollmentDigest"], ["processActivationDigest", "processActivationDigest"], ["admissionHeadDigest", "signingAdmissionHeadDigest"], ["volumeEnrollmentHeadDigest", "volumeEnrollmentHeadDigest"]] as const)
        alignedFreshness[freshnessField] = death[deathField]; const alignedFreshnessBytes = Buffer.from(canonicalAimockV3Json(alignedFreshness)), alignedFreshnessUnsigned = { ...freshnessUnsigned, payloadBase64: alignedFreshnessBytes.toString("base64"), payloadSha256: sha(alignedFreshnessBytes) }; freshnessEnvelope = Buffer.from(canonicalAimockV3Json({ ...alignedFreshnessUnsigned, signatureBase64: sign(null, signedControlPreimageV3ForParity(alignedFreshnessUnsigned, alignedFreshnessBytes), admissionPrivate).toString("base64") })); proofPayload.freshnessLeaseEnvelopeSha256 = sha(freshnessEnvelope); fixSemantics(proof); proofBytes = Buffer.from(canonicalAimockV3Json(proof)); const outerRoot = schema("chaos.aimock-client-death-attested/v1"), outer = fixSemantics(sample(outerRoot, outerRoot, "death-outer")) as Record<string, unknown>; for (const field of Object.keys(death))
        if (field !== "schemaVersion" && field !== "tag" && field in outer)
            outer[field] = death[field]; outer.deathEnvelopeBytesBase64 = deathEnvelope.toString("base64"); outer.deathEnvelopeSha256 = sha(deathEnvelope); outer.aimockDeathProofBytesBase64 = proofBytes.toString("base64"); outer.aimockDeathProofSha256 = sha(proofBytes); outer.freshnessLeaseEnvelopeBytesBase64 = freshnessEnvelope.toString("base64"); outer.freshnessLeaseEnvelopeSha256 = sha(freshnessEnvelope); fixSemantics(outer); const outerBytes = Buffer.from(canonicalAimockV3Json(outer)); expect(() => verifyClientDeathAttestedAgainstSuppliedKeys(outerBytes, keys)).not.toThrow(); for (const field of Object.keys(outer)) {
        const value = outer[field], mutated = typeof value === "string" ? (/(?:Sha256|Digest)$/.test(field) ? `${value[0] === "0" ? "1" : "0"}${value.slice(1)}` : `${value}-drift`) : typeof value === "number" ? value + 1 : value && typeof value === "object" ? { ...(value as Record<string, unknown>), headDigest: "1".repeat(64) } : null;
        const changed = { ...outer, [field]: mutated };
        expect(() => verifyClientDeathAttestedAgainstSuppliedKeys(Buffer.from(canonicalAimockV3Json(changed)), keys), field).toThrow();
    } const root = schema("chaos.aimock-client-replacement-eligibility/v1"), replacement = fixSemantics(sample(root, root, "replacement")) as Record<string, unknown>; for (const field of ["campaignId", "scenarioId", "universe", "episode", "actionId", "receiverEnrollmentDigest", "processActivationDigest", "admissionHeadDigest", "volumeEnrollmentHeadDigest"])
        replacement[field] = death[field]; const arm = replacement.armT0PublicationReceipt as Record<string, unknown>, armBytes = arm.bundleBytes as Record<string, unknown>, bundle = lineageBundle, action = lineageAction; for (const field of ["campaignId", "scenarioId", "universe", "episode", "actionId", "receiverEnrollmentDigest", "processActivationDigest"]) {
        heldValue[field] = action[field];
        death[field] = action[field];
        proofPayload[field] = action[field];
    } for (const field of ["armCommandBundleSha256", "armT0PublicationReceipt"]) {
        replacement[field] = heldValue[field];
    } for (const field of ["responseScriptSha256", "responseScriptByteLength", "responseStatus", "responseContentType"]) {
        heldValue[field] = bundle[field];
    } heldBytes = Buffer.from(canonicalAimockV3Json(heldValue)); for (const field of ["campaignId", "scenarioId", "universe", "actionId", "receiverEnrollmentDigest", "processActivationDigest", "volumeEnrollmentHeadDigest"])
        action[field] = replacement[field]; for (const field of ["executorTerm", "phaseAdmissionSha256", "providerRequestIdentitySha256"])
        replacement[field] = action[field]; const actionBytes = Buffer.from(canonicalAimockV3Json(action)); bundle.actionIdentityBase64 = actionBytes.toString("base64"); bundle.actionIdentitySha256 = sha(actionBytes); for (const field of ["responseScriptSha256", "responseScriptByteLength", "responseStatus", "responseContentType"])
        replacement[field] = bundle[field]; const bundleBytes = Buffer.from(canonicalAimockV3Json(bundle)); armBytes.bytesBase64 = bundleBytes.toString("base64"); armBytes.byteLength = String(bundleBytes.length); armBytes.sha256 = sha(bundleBytes); arm.commandBundleSha256 = sha(bundleBytes); replacement.armCommandBundleSha256 = sha(bundleBytes); replacement.attempt = 2; replacement.newClientRef = `${death.clientRef}-replacement`; replacement.newProcessRef = `${death.processRef}-replacement`; replacement.newClientIncarnationRef = `${death.clientIncarnationRef}-replacement`; replacement.clientBindingId = `${death.clientBindingId}-replacement`; replacement.newClientHostPid = Number(death.clientHostPid) + 1; replacement.newClientHostStart = String(Number(death.clientHostStart) + 1); replacement.providerRequestIdentitySha256 = death.lockedProviderIdentityDigest; replacement.attempt1DeathEnvelopeBytesBase64 = deathEnvelope.toString("base64"); replacement.attempt1DeathEnvelopeSha256 = sha(deathEnvelope); replacement.attempt1DeathProofBytesBase64 = proofBytes.toString("base64"); replacement.attempt1DeathProofSha256 = sha(proofBytes); replacement.priorState = "Held"; replacement.priorPayloadBytesBase64 = heldBytes.toString("base64"); replacement.priorPayloadSha256 = sha(heldBytes); replacement.priorStateReceipt = structuredClone(death.expectedPriorStoreReceipt); replacement.freshnessLeaseEnvelopeBytesBase64 = freshnessEnvelope.toString("base64"); replacement.freshnessLeaseEnvelopeSha256 = sha(freshnessEnvelope); replacement.armCommandBundleSha256 = (replacement.armT0PublicationReceipt as Record<string, unknown>).commandBundleSha256; fixSemantics(replacement); const wrap = (payload: Record<string, unknown>) => { const bytes = Buffer.from(canonicalAimockV3Json(payload)); return Buffer.from(canonicalAimockV3Json({ schemaVersion: "chaos.aimock-single-signer-envelope/v1", tag: "SingleSignerEnvelope", innerPayloadSchemaVersion: "chaos.aimock-client-replacement-eligibility/v1", innerPayloadTag: "ClientReplacementEligibility", signerRole: "host-witness", signerKeyId: host.keyId, signerSpkiSha256: host.spkiSha256, payloadBase64: bytes.toString("base64"), payloadSha256: sha(bytes), signatureBase64: signDomain("cortexkit-chaos-aimock-client-replacement-eligibility/v1", bytes) })); }; const validReplacementEnvelope = wrap(replacement); expect(() => verifyClientReplacementEligibilityAgainstSuppliedKeys(validReplacementEnvelope, keys)).not.toThrow(); for (const [newField, oldField] of [["newClientRef", "clientRef"], ["newProcessRef", "processRef"], ["newClientIncarnationRef", "clientIncarnationRef"], ["clientBindingId", "clientBindingId"]] as const) {
        const changed = { ...replacement, [newField]: death[oldField] };
        expect(() => verifyClientReplacementEligibilityAgainstSuppliedKeys(wrap(changed), keys), `replacement equality ${newField}`).toThrow();
    } const sameHost = { ...replacement, newClientHostPid: death.clientHostPid, newClientHostStart: death.clientHostStart }; expect(() => verifyClientReplacementEligibilityAgainstSuppliedKeys(wrap(sameHost), keys), "replacement host equality").toThrow(); const driftValue = (field: string, value: unknown): unknown => { if (typeof value === "number")
        return value + 1; if (typeof value === "string") {
        if (/(?:Sha256|Digest)$/.test(field))
            return `${value[0] === "0" ? "1" : "0"}${value.slice(1)}`;
        if (/(?:ByteLength|Start)$/.test(field) && /^\d+$/.test(value))
            return String(Number(value) + 1);
        if (field === "priorState")
            return "ReleaseAuthorized";
        if (field === "responseContentType")
            return "text/plain";
        return `${value}-drift`;
    } if (value && typeof value === "object")
        return { ...(value as Record<string, unknown>), headDigest: "1".repeat(64) }; return value; }; for (const field of ["campaignId", "scenarioId", "universe", "episode", "actionId", "receiverEnrollmentDigest", "processActivationDigest", "admissionHeadDigest", "volumeEnrollmentHeadDigest", "providerRequestIdentitySha256", "priorState", "priorStateReceipt", "armCommandBundleSha256", "responseScriptSha256", "responseScriptByteLength", "responseStatus", "responseContentType", "freshnessLeaseEnvelopeSha256", "executorTerm", "phaseAdmissionSha256"]) {
        const changed = { ...replacement, [field]: driftValue(field, replacement[field]) };
        expect(() => verifyClientReplacementEligibilityAgainstSuppliedKeys(wrap(changed), keys), `replacement join ${field}`).toThrow();
    } const validReplacement = JSON.parse(validReplacementEnvelope.toString("utf8")) as Record<string, unknown>; for (const field of ["signerRole", "signerKeyId", "signerSpkiSha256", "signatureBase64"]) {
        const changed = { ...validReplacement, [field]: field.endsWith("Sha256") ? sha(Buffer.from(`wrong-${field}`)) : field.endsWith("Base64") ? Buffer.alloc(64).toString("base64") : `wrong-${field}` };
        expect(() => verifyClientReplacementEligibilityAgainstSuppliedKeys(Buffer.from(canonicalAimockV3Json(changed)), keys)).toThrow();
    } const wrongDomainReplacement = { ...validReplacement, signatureBase64: signDomain("cortexkit-chaos-aimock-client-replacement-eligibility/wrong", Buffer.from(String(validReplacement.payloadBase64), "base64")) }; expect(() => verifyClientReplacementEligibilityAgainstSuppliedKeys(Buffer.from(canonicalAimockV3Json(wrongDomainReplacement)), keys)).toThrow(); const staleReplacement = { ...replacement, replacementEventId: "stale-replacement" }, staleReplacementBytes = Buffer.from(canonicalAimockV3Json(staleReplacement)), staleEnvelope = { ...validReplacement, payloadBase64: staleReplacementBytes.toString("base64"), payloadSha256: sha(staleReplacementBytes) }; expect(() => verifyClientReplacementEligibilityAgainstSuppliedKeys(Buffer.from(canonicalAimockV3Json(staleEnvelope)), keys)).toThrow(); const attempt2Death = { ...death, attempt: 2 }, attempt2Payload = Buffer.from(canonicalAimockV3Json(attempt2Death)), attempt2Envelope = Buffer.from(canonicalAimockV3Json({ schemaVersion: "chaos.aimock-client-death-envelope-signed/v1", tag: "ClientDeathEnvelopeSigned", innerPayloadSchemaVersion: "chaos.aimock-client-death-envelope/v1", innerPayloadTag: "ClientDeathEnvelope", signerRole: "host-witness", signerKeyId: host.keyId, signerSpkiSha256: host.spkiSha256, payloadBase64: attempt2Payload.toString("base64"), payloadSha256: sha(attempt2Payload), signatureBase64: signDomain("cortexkit-chaos-aimock-client-death-envelope/v1", attempt2Payload) })), invalid = { ...replacement, attempt1DeathEnvelopeBytesBase64: attempt2Envelope.toString("base64"), attempt1DeathEnvelopeSha256: sha(attempt2Envelope) }; expect(() => verifyClientReplacementEligibilityAgainstSuppliedKeys(wrap(invalid), keys)).toThrow(); });
    test("normalized command death and replacement signatures verify exact deterministic keys", () => { const corpus = normalizedCorpus as Record<string, unknown>, fixed = corpus.fixedNonKernelInputs as Array<Record<string, unknown>>, decode = (name: string) => Buffer.from(String((fixed.find(item => item.inputName === name)!.exactBytes as Record<string, unknown>).bytesBase64), "base64"), keys = JSON.parse(decode("real-signature-supplied-public-keys").toString("utf8")) as SuppliedPublicKeyVector, key = (role: string, id: string) => { const item = keys.items.find(candidate => candidate.role === role && candidate.keyId === id)!; return createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(item.publicKeyBase64, "base64")]), format: "der", type: "spki" }); }, verifyDomain = (bytes: Buffer, role: string, domain: string) => { const envelope = JSON.parse(bytes.toString("utf8")) as Record<string, unknown>, payload = Buffer.from(String(envelope.payloadBase64), "base64"), length = Buffer.alloc(4); length.writeUInt32BE(payload.length); expect(verify(null, Buffer.concat([Buffer.from(`${domain}\0`), length, payload]), key(role, String(envelope.signerKeyId)), Buffer.from(String(envelope.signatureBase64), "base64"))).toBeTrue(); }; for (const attempt of [0, 1, 2]) {
        const outer = JSON.parse(decode(`real-signature-client-death-attested-attempt-${attempt}`).toString("utf8")) as Record<string, unknown>;
        verifyDomain(Buffer.from(String(outer.deathEnvelopeBytesBase64), "base64"), "host-witness", "cortexkit-chaos-aimock-client-death-envelope/v1");
    } verifyDomain(decode("real-signature-client-replacement-attempt-1-death"), "host-witness", "cortexkit-chaos-aimock-client-replacement-eligibility/v1"); const p0 = (corpus.chain as Array<Record<string, unknown>>).find(entry => entry.payloadSchemaVersion === "chaos.aimock-command-prepared/v1")!, prepared = JSON.parse(Buffer.from(String((p0.normalizedPayloadBytes as Record<string, unknown>).bytesBase64), "base64").toString("utf8")) as Record<string, unknown>, bundle = JSON.parse(Buffer.from(String(((prepared.armT0PublicationReceipt as Record<string, unknown>).bundleBytes as Record<string, unknown>).bytesBase64), "base64").toString("utf8")) as Record<string, unknown>; for (const [field, role] of [["actionEnvelopeBase64", "controller"], ["witnessEnvelopeBase64", "host-witness"], ["freshnessLeaseEnvelopeBase64", "admission-signer"]] as const) {
        const envelope = JSON.parse(Buffer.from(String(bundle[field]), "base64").toString("utf8")) as Record<string, unknown>, payload = Buffer.from(String(envelope.payloadBase64), "base64");
        expect(verify(null, signedControlPreimageV3ForParity(envelope, payload), key(role, String(envelope.signerKeyId)), Buffer.from(String(envelope.signatureBase64), "base64")), field).toBeTrue();
    } });
    test("generated encoded-field metadata classifies every nested Base64 property exactly once", () => { const declared = new Set<string>(); const visit = (value: unknown): void => { if (Array.isArray(value)) {
        value.forEach(visit);
        return;
    } if (value === null || typeof value !== "object")
        return; const object = value as Record<string, unknown>, properties = object.properties as Record<string, unknown> | undefined; if (properties)
        for (const field of Object.keys(properties))
            if (field.endsWith("Base64"))
                declared.add(field); Object.values(object).forEach(visit); }; for (const version of Object.keys(CHAOS_AIMOCK_V3_SCHEMA_FILES) as ChaosAimockV3SchemaVersion[])
        visit(schema(version)); declared.add("publicKeyBase64"); expect([...declared].sort()).toEqual(Object.keys(CHAOS_AIMOCK_V3_ENCODED_FIELDS).sort()); const occurrences = new Set(CHAOS_AIMOCK_V3_ENCODED_FIELD_OCCURRENCES.map(entry => `${entry.schemaVersion}:${entry.jsonPointer}`)); expect(occurrences.size).toBe(CHAOS_AIMOCK_V3_ENCODED_FIELD_OCCURRENCES.length); for (const entry of CHAOS_AIMOCK_V3_ENCODED_FIELD_OCCURRENCES)
        expect(entry.classification as unknown).toEqual((CHAOS_AIMOCK_V3_ENCODED_FIELDS as Record<string, unknown>)[entry.field]); expect(() => expectedInner({}, "unknownBase64")).toThrow("unclassified"); });
});

describe("runner lifecycle event mappings", () => {
  // These tuples come from the wire contract, independently of the validator map.
  const cases = [
    {
      eventKind: "GenesisNoPriorEnrollment",
      payloadEncoding: "DualSignerEnvelope",
      payloadSchemaVersion: "chaos.aimock-no-prior-enrollment/v1",
      payloadTag: "NoPriorEnrollment",
    },
    {
      eventKind: "ReceiverEnrollment",
      payloadEncoding: "SingleSignerEnvelope",
      payloadSchemaVersion: "chaos.aimock-receiver-enrollment/v1",
      payloadTag: "ReceiverEnrollment",
    },
    {
      eventKind: "ProcessActivation",
      payloadEncoding: "SingleSignerEnvelope",
      payloadSchemaVersion: "chaos.aimock-process-activation/v1",
      payloadTag: "ProcessActivation",
    },
  ] as const;

  const runnerEvent = (
    row: (typeof cases)[number],
    encoding: "CanonicalPayload" | "SingleSignerEnvelope" | "DualSignerEnvelope" = row.payloadEncoding,
  ): Record<string, unknown> => {
    const payloadRoot = schema(row.payloadSchemaVersion);
    const payload = fixSemantics(sample(payloadRoot, payloadRoot, row.eventKind));
    let bytes = Buffer.from(canonicalAimockV3Json(payload));
    if (encoding !== "CanonicalPayload") {
      const envelopeVersion = encoding === "DualSignerEnvelope"
        ? "chaos.aimock-dual-signer-envelope/v1"
        : "chaos.aimock-single-signer-envelope/v1";
      const envelopeRoot = schema(envelopeVersion);
      const envelope = sample(envelopeRoot, envelopeRoot, `${row.eventKind}:envelope`) as Record<string, unknown>;
      Object.assign(envelope, {
        innerPayloadSchemaVersion: row.payloadSchemaVersion,
        innerPayloadTag: row.payloadTag,
        payloadBase64: bytes.toString("base64"),
      });
      if (encoding === "SingleSignerEnvelope") envelope.signerRole = "host-witness";
      bytes = Buffer.from(canonicalAimockV3Json(fixSemantics(envelope)));
    }
    const root = schema("chaos.aimock-runner-event/v1");
    const event = sample(root, root, `${row.eventKind}:event`) as Record<string, unknown>;
    Object.assign(event, row, {
      payloadEncoding: encoding,
      payloadBytesBase64: bytes.toString("base64"),
      payloadByteLength: String(bytes.byteLength),
      payloadSha256: sha(bytes),
    });
    return event;
  };

  for (const row of cases) {
    test(`accepts ${row.eventKind} runner events`, () => {
      const event = runnerEvent(row);
      expect(() => parseChaosAimockV3ArtifactForParity(
        Buffer.from(canonicalAimockV3Json(event)), "chaos.aimock-runner-event/v1",
      )).not.toThrow();
    });
    test(`refuses ${row.eventKind} runner events with the wrong encoding`, () => {
      // Keep the payload valid for the wrong encoding so only the allowlist rejects it.
      const event = runnerEvent(row, "CanonicalPayload");
      expect(() => parseChaosAimockV3ArtifactForParity(
        Buffer.from(canonicalAimockV3Json(event)), "chaos.aimock-runner-event/v1",
      )).toThrow("closed allowlist mapping drift");
    });
  }
});

describe("pre-recovery inventory root preimages", () => {
  const fixedBytes = (name: string): Buffer => {
    const fixed = normalizedCorpus.fixedNonKernelInputs as Array<
      Record<string, unknown>
    >;
    const entry = fixed.find((item) => item.inputName === name)!;
    return Buffer.from(
      String((entry.exactBytes as Record<string, unknown>).bytesBase64),
      "base64",
    );
  };
  const historicalVector = (): Record<string, unknown> =>
    JSON.parse(
      fixedBytes("pre-recovery-historical-plan-durability").toString("utf8"),
    ) as Record<string, unknown>;
  const representativePlanBytes = (): Buffer => {
    const bytes = historicalVector().historicalPlanBytes as Record<
      string,
      unknown
    >;
    return Buffer.from(String(bytes.bytesBase64), "base64");
  };
  const representativePlan = (): Record<string, unknown> =>
    JSON.parse(representativePlanBytes().toString("utf8")) as Record<
      string,
      unknown
    >;
  const refreshPreimage = (
    plan: Record<string, unknown>,
    preimageField: string,
    rootField: string,
  ): void => {
    const preimage = plan[preimageField] as Record<string, unknown>;
    preimage.vectorDigest = domainDigest(
      "preRecoveryInventoryVector",
      preimage.items,
    );
    plan[rootField] = domainDigest("preRecoveryInventoryRoot", preimage);
  };
  const scopeFrom = (
    plan: Record<string, unknown>,
  ): PreRecoveryInventoryScopeForParity => ({
    volumeGeneration: String(plan.volumeGeneration),
    volumeEnrollmentHeadDigest: String(plan.volumeEnrollmentHeadDigest),
    preRecoveryHeads: [
      plan.preRecoveryEpisodesHead as Record<string, unknown>,
      plan.preRecoveryCommandsHead as Record<string, unknown>,
      plan.preRecoveryAuditHead as Record<string, unknown>,
    ],
  });

  test("generated domains, selected cap, and raw measurements are exact", () => {
    const catalog = JSON.parse(
      readFileSync(
        new URL(
          "../../native/chaos-wire/aimock-v3-schema-catalog.json",
          import.meta.url,
        ),
        "utf8",
      ),
    ) as Record<string, unknown>;
    const expectedDomains = [
      { id: "deathProof", value: "cortexkit-chaos-aimock-death-proof/v1", lengthEncoding: "U32BE" },
      { id: "providerRequest", value: "cortexkit-chaos-aimock-provider-request/v1", lengthEncoding: "U32BE" },
      { id: "handlerClosureProof", value: "cortexkit-chaos-aimock-handler-closure-proof/v1", lengthEncoding: "U32BE" },
      { id: "quiescenceEvidence", value: "cortexkit-chaos-aimock-quiescence-evidence/v1", lengthEncoding: "U32BE" },
      { id: "deliveryRequest", value: "cortexkit-chaos-aimock-delivery-request/v1", lengthEncoding: "U32BE" },
      { id: "requiredFsyncVector", value: "cortexkit-chaos-aimock-required-fsync-vector/v1", lengthEncoding: "U32BE" },
      { id: "historicalIntendedDisposition", value: "cortexkit-chaos-historical-intended-disposition/v1", lengthEncoding: "U64BE" },
      { id: "preRecoveryInventoryVector", value: "cortexkit-chaos-aimock-pre-recovery-inventory-vector/v1", lengthEncoding: "U64BE" },
      { id: "preRecoveryInventoryRoot", value: "cortexkit-chaos-aimock-pre-recovery-inventory-root/v1", lengthEncoding: "U64BE" },
      { id: "serviceShutdown", value: "cortexkit-chaos-aimock-service-shutdown/v1", lengthEncoding: "U32BE" },
    ] as const;
    expect(CHAOS_AIMOCK_V3_DOMAIN_SEPARATIONS).toEqual(expectedDomains);
    expect(catalog.domainSeparations).toEqual(expectedDomains);
    expect(
      (catalog.caps as Record<string, unknown>)
        .maxPreRecoveryEmbeddedInventoryBytes,
    ).toBe(MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES);
    expect(MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES).toBe(262_144);
    expect(MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES).toBe(134_217_728);
    expect(
      (catalog.caps as Record<string, unknown>)
        .maxPreRecoveryInventoryContentScanBytes,
    ).toBe(MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES);
    const scan = new PreRecoveryInventoryContentScanBudgetForParity();
    for (let index = 0; index < 12; index += 1)
      scan.admitFileBeforeRead(
        "ImmutableBundles",
        CHAOS_AIMOCK_V3_LIMITS.commandBundleBytes,
      );
    for (let index = 0; index < 2; index += 1)
      scan.admitFileBeforeRead(
        "IngressBodies",
        CHAOS_AIMOCK_V3_LIMITS.providerBodyBytes,
      );
    expect(scan.snapshot()).toEqual({
      bytesScanned: MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES,
      categoryTotals: {
        ImmutableBundles: 12 * CHAOS_AIMOCK_V3_LIMITS.commandBundleBytes,
        IngressBodies: 2 * CHAOS_AIMOCK_V3_LIMITS.providerBodyBytes,
      },
    });
    try {
      scan.admitFileBeforeRead("IngressBodies", 1);
      throw new Error("content scan plus-one unexpectedly accepted");
    } catch (error) {
      expect(error).toBeInstanceOf(PreRecoveryInventoryContentScanCapError);
      const typed = error as PreRecoveryInventoryContentScanCapError;
      expect(typed.bytesScanned).toBe(134_217_728);
      expect(typed.offendingFileSize).toBe(1);
      expect(typed.categoryTotals).toEqual({
        ImmutableBundles: 125_829_120,
        IngressBodies: 8_388_608,
      });
    }
    expect(() =>
      new PreRecoveryInventoryContentScanBudgetForParity().admitFileBeforeRead(
        "ImmutableBundles",
        CHAOS_AIMOCK_V3_LIMITS.commandBundleBytes + 1,
      ),
    ).toThrow("per-file cap");
    expect(() =>
      new PreRecoveryInventoryContentScanBudgetForParity().admitFileBeforeRead(
        "IngressBodies",
        CHAOS_AIMOCK_V3_LIMITS.providerBodyBytes + 1,
      ),
    ).toThrow("per-file cap");
    expect(
      enforcePreRecoveryEmbeddedInventoryCapForParity({
        ImmutableBundles: MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES,
        IngressBodies: 0,
        HandlerClosures: 0,
        EpisodeBoundaries: 0,
      }),
    ).toBe(MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES);
    try {
      enforcePreRecoveryEmbeddedInventoryCapForParity({
        ImmutableBundles: MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES,
        IngressBodies: 1,
        HandlerClosures: 0,
        EpisodeBoundaries: 0,
      });
      throw new Error("plus-one cap unexpectedly accepted");
    } catch (error) {
      expect(error).toBeInstanceOf(PreRecoveryEmbeddedInventoryCapError);
      const typed = error as PreRecoveryEmbeddedInventoryCapError;
      expect(typed.categorySizes).toEqual({
        ImmutableBundles: 262_144,
        IngressBodies: 1,
        HandlerClosures: 0,
        EpisodeBoundaries: 0,
      });
      expect(typed.totalBytes).toBe(262_145);
    }
    const measurements = JSON.parse(
      fixedBytes("pre-recovery-inventory-measurements").toString("utf8"),
    );
    expect(measurements.categories).toEqual([
      {
        canonicalPreimageBytes: "15024",
        category: "ImmutableBundles",
        itemCount: "8",
        maxCanonicalItemBytes: "1664",
      },
      {
        canonicalPreimageBytes: "15021",
        category: "IngressBodies",
        itemCount: "8",
        maxCanonicalItemBytes: "1664",
      },
      {
        canonicalPreimageBytes: "3578",
        category: "HandlerClosures",
        itemCount: "8",
        maxCanonicalItemBytes: "272",
      },
      {
        canonicalPreimageBytes: "3309",
        category: "EpisodeBoundaries",
        itemCount: "7",
        maxCanonicalItemBytes: "272",
      },
    ]);
    expect(measurements.totalCanonicalPreimageBytes).toBe("36932");
    expect(measurements.selectedMaximumBytes).toBe("262144");
    expect(measurements.selectedHeadroomBytes).toBe("225212");
    expect(measurements.physicalContent).toEqual([
      {
        category: "CommandBundles",
        fileCount: "8",
        maxFileBytes: "115",
        totalContentBytes: "920",
      },
      {
        category: "IngressBodies",
        fileCount: "8",
        maxFileBytes: "111",
        totalContentBytes: "888",
      },
    ]);
    expect(measurements.totalPhysicalContentBytes).toBe("1808");
    expect(measurements.selectedContentScanMaximumBytes).toBe("134217728");
  });

  test("builders sort exact physical and retained-replay journal observations", () => {
    const plan = representativePlan();
    expect(() =>
      parseChaosAimockV3ArtifactForParity(
        representativePlanBytes(),
        "chaos.aimock-recovery-plan/v1",
      ),
    ).not.toThrow();
    const roots = [
      plan.preRecoveryImmutableBundleInventoryRoot,
      plan.preRecoveryIngressBodyInventoryRoot,
      plan.preRecoveryHandlerClosureInventoryRoot,
      plan.preRecoveryEpisodeBoundaryInventoryRoot,
    ];
    expect(new Set(roots).size).toBe(4);
    const immutable = plan.preRecoveryImmutableBundlesInventory as Record<
      string,
      unknown
    >;
    const immutableItems = immutable.items as Array<Record<string, unknown>>;
    const observations = immutableItems
      .map((item) => ({
        relPath: Buffer.from(
          String((item.relPath as Record<string, unknown>).bytesBase64),
          "base64",
        ),
        directoryEntryIdentity: item.directoryEntryIdentity as Record<
          string,
          unknown
        >,
        contentIdentity: item.contentIdentity as Record<string, unknown>,
      }))
      .reverse();
    const contentScan = new PreRecoveryInventoryContentScanBudgetForParity();
    const rebuilt = buildPreRecoveryPhysicalInventoryRootForParity(
      "ImmutableBundles",
      scopeFrom(plan),
      immutable.directoryIdentity as Record<string, unknown>,
      contentScan,
      observations,
    );
    expect(canonicalAimockV3Json(rebuilt.preimage)).toBe(
      canonicalAimockV3Json(immutable),
    );
    expect(rebuilt.rootDigest).toBe(
      String(plan.preRecoveryImmutableBundleInventoryRoot),
    );
    expect(contentScan.snapshot()).toEqual({
      bytesScanned: 920,
      categoryTotals: { ImmutableBundles: 920, IngressBodies: 0 },
    });
    expect(() =>
      buildPreRecoveryPhysicalInventoryRootForParity(
        "ImmutableBundles",
        scopeFrom(plan),
        immutable.directoryIdentity as Record<string, unknown>,
        new PreRecoveryInventoryContentScanBudgetForParity(),
        [observations[0]!, observations[0]!],
      ),
    ).toThrow("duplicate relPath");

    const payloadOne = Buffer.from("retained-handler-one");
    const payloadTwo = Buffer.from("retained-handler-two");
    const frameOne = Buffer.from("retained-frame-one\n");
    const frameTwo = Buffer.from("retained-frame-two\n");
    const replay = [
      {
        receipt: {
          journalId: "aimock-audit.v3.jsonl",
          sequence: "2",
          payloadSha256: sha(payloadTwo),
          frameDigest: sha(frameTwo),
        },
        payloadBytes: payloadTwo,
        framedBytes: frameTwo,
      },
      {
        receipt: {
          journalId: "aimock-audit.v3.jsonl",
          sequence: "1",
          payloadSha256: sha(payloadOne),
          frameDigest: sha(frameOne),
        },
        payloadBytes: payloadOne,
        framedBytes: frameOne,
      },
    ];
    const journal = buildPreRecoveryJournalInventoryRootForParity(
      "HandlerClosures",
      scopeFrom(plan),
      replay,
      ["2", "1"],
    );
    expect(
      (journal.preimage.items as Array<Record<string, unknown>>).map(
        (item) => item.position,
      ),
    ).toEqual(["1", "2"]);
    expect(() =>
      buildPreRecoveryJournalInventoryRootForParity(
        "HandlerClosures",
        scopeFrom(plan),
        replay,
        ["1", "1"],
      ),
    ).toThrow("duplicate positions");
    const drift = structuredClone(replay);
    drift[0]!.receipt.payloadSha256 = sha(Buffer.from("wrong"));
    expect(() =>
      buildPreRecoveryJournalInventoryRootForParity(
        "HandlerClosures",
        scopeFrom(plan),
        drift,
        ["2"],
      ),
    ).toThrow("frame/payload drift");
  });

  test("stored ordering, identity joins, digests, and plan pairs reject one-field drift", () => {
    const parse = (plan: Record<string, unknown>) =>
      parseChaosAimockV3ArtifactForParity(
        Buffer.from(canonicalAimockV3Json(plan)),
        "chaos.aimock-recovery-plan/v1",
      );
    const unsorted = representativePlan();
    const unsortedPreimage =
      unsorted.preRecoveryImmutableBundlesInventory as Record<string, unknown>;
    (unsortedPreimage.items as unknown[]).reverse();
    refreshPreimage(
      unsorted,
      "preRecoveryImmutableBundlesInventory",
      "preRecoveryImmutableBundleInventoryRoot",
    );
    expect(() => parse(unsorted)).toThrow("unsorted");

    const wrongHead = representativePlan();
    const wrongHeadPreimage =
      wrongHead.preRecoveryHandlerClosuresInventory as Record<string, unknown>;
    const heads = wrongHeadPreimage.preRecoveryHeads as unknown[];
    [heads[0], heads[1]] = [heads[1], heads[0]];
    refreshPreimage(
      wrongHead,
      "preRecoveryHandlerClosuresInventory",
      "preRecoveryHandlerClosureInventoryRoot",
    );
    expect(() => parse(wrongHead)).toThrow("wrong journal role or order");

    const unicodeMismatch = representativePlan();
    const unicodePreimage =
      unicodeMismatch.preRecoveryImmutableBundlesInventory as Record<
        string,
        unknown
      >;
    const unicodeItem = (unicodePreimage.items as Array<Record<string, unknown>>)[0]!;
    const relPath = unicodeItem.relPath as Record<string, unknown>;
    const decomposed = Buffer.from("e\u0301", "utf8");
    relPath.bytesBase64 = decomposed.toString("base64");
    relPath.byteLength = String(decomposed.byteLength);
    relPath.sha256 = sha(decomposed);
    (unicodeItem.directoryEntryIdentity as Record<string, unknown>).entryName = "é";
    refreshPreimage(
      unicodeMismatch,
      "preRecoveryImmutableBundlesInventory",
      "preRecoveryImmutableBundleInventoryRoot",
    );
    expect(() => parse(unicodeMismatch)).toThrow("relPath/entryName byte mismatch");

    const directoryDrift = representativePlan();
    const directoryPreimage =
      directoryDrift.preRecoveryIngressBodiesInventory as Record<string, unknown>;
    const directoryItem = (directoryPreimage.items as Array<Record<string, unknown>>)[0]!;
    ((directoryItem.directoryEntryIdentity as Record<string, unknown>)
      .directoryIdentity as Record<string, unknown>).inode = "1";
    refreshPreimage(
      directoryDrift,
      "preRecoveryIngressBodiesInventory",
      "preRecoveryIngressBodyInventoryRoot",
    );
    expect(() => parse(directoryDrift)).toThrow("directory identity drift");

    const contentDrift = representativePlan();
    const contentPreimage =
      contentDrift.preRecoveryImmutableBundlesInventory as Record<string, unknown>;
    const contentItem = (contentPreimage.items as Array<Record<string, unknown>>)[0]!;
    (contentItem.contentIdentity as Record<string, unknown>).contentSha256 = sha(
      Buffer.from("content-drift"),
    );
    refreshPreimage(
      contentDrift,
      "preRecoveryImmutableBundlesInventory",
      "preRecoveryImmutableBundleInventoryRoot",
    );
    expect(() => parse(contentDrift)).toThrow("content identity drift");

    const countDrift = representativePlan();
    (
      countDrift.preRecoveryEpisodeBoundariesInventory as Record<string, unknown>
    ).itemCount = "0";
    expect(() => parse(countDrift)).toThrow("itemCount drift");

    const vectorDrift = representativePlan();
    (
      vectorDrift.preRecoveryHandlerClosuresInventory as Record<string, unknown>
    ).vectorDigest = "0".repeat(64);
    expect(() => parse(vectorDrift)).toThrow("vectorDigest drift");

    const rootDrift = representativePlan();
    rootDrift.preRecoveryIngressBodyInventoryRoot = "0".repeat(64);
    expect(() => parse(rootDrift)).toThrow("embedded preimage root drift");

    const scopeDrift = representativePlan();
    const scopePreimage =
      scopeDrift.preRecoveryEpisodeBoundariesInventory as Record<string, unknown>;
    scopePreimage.volumeGeneration = "2";
    refreshPreimage(
      scopeDrift,
      "preRecoveryEpisodeBoundariesInventory",
      "preRecoveryEpisodeBoundaryInventoryRoot",
    );
    expect(() => parse(scopeDrift)).toThrow("plan scope drift");

    const receiptInsertion = representativePlan();
    const receiptInsertionPreimage =
      receiptInsertion.preRecoveryHandlerClosuresInventory as Record<
        string,
        unknown
      >;
    receiptInsertionPreimage.futureReceipt = {};
    expect(() =>
      validatePreRecoveryInventoryRootPreimageForParity(
        receiptInsertionPreimage,
        "HandlerClosures",
      ),
    ).toThrow("fields drift");
    expect(() => parse(receiptInsertion)).toThrow("validation failed");

    const substitution = representativePlan();
    substitution.preRecoveryIngressBodiesInventory = structuredClone(
      substitution.preRecoveryImmutableBundlesInventory,
    );
    substitution.preRecoveryIngressBodyInventoryRoot =
      substitution.preRecoveryImmutableBundleInventoryRoot;
    expect(() => parse(substitution)).toThrow("validation failed");
  });

  test("empty and historical fixtures remain durable while normalized arms stay test-only", () => {
    const corpus = normalizedCorpus;
    const chain = corpus.chain as Array<Record<string, unknown>>;
    const normalizedPlanEntry = chain.find(
      (entry) => entry.payloadSchemaVersion === "chaos.aimock-recovery-plan/v1",
    )!;
    const normalizedPlanBytes = Buffer.from(
      String(
        (normalizedPlanEntry.normalizedPayloadBytes as Record<string, unknown>)
          .bytesBase64,
      ),
      "base64",
    );
    expect(() =>
      parseChaosAimockV3ArtifactForParity(
        normalizedPlanBytes,
        "chaos.aimock-recovery-plan/v1",
      ),
    ).toThrow("validation failed");

    const emptyPlan = representativePlan();
    const emptyScope = scopeFrom(emptyPlan);
    const emptyContentScan = new PreRecoveryInventoryContentScanBudgetForParity();
    const emptyImmutable = buildPreRecoveryPhysicalInventoryRootForParity(
      "ImmutableBundles",
      emptyScope,
      (emptyPlan.preRecoveryImmutableBundlesInventory as Record<string, unknown>)
        .directoryIdentity as Record<string, unknown>,
      emptyContentScan,
      [],
    );
    const emptyIngress = buildPreRecoveryPhysicalInventoryRootForParity(
      "IngressBodies",
      emptyScope,
      (emptyPlan.preRecoveryIngressBodiesInventory as Record<string, unknown>)
        .directoryIdentity as Record<string, unknown>,
      emptyContentScan,
      [],
    );
    const emptyClosures = buildPreRecoveryJournalInventoryRootForParity(
      "HandlerClosures",
      emptyScope,
      [],
      [],
    );
    const emptyBoundaries = buildPreRecoveryJournalInventoryRootForParity(
      "EpisodeBoundaries",
      emptyScope,
      [],
      [],
    );
    for (const [preimage, root, built] of [
      [
        "preRecoveryImmutableBundlesInventory",
        "preRecoveryImmutableBundleInventoryRoot",
        emptyImmutable,
      ],
      [
        "preRecoveryIngressBodiesInventory",
        "preRecoveryIngressBodyInventoryRoot",
        emptyIngress,
      ],
      [
        "preRecoveryHandlerClosuresInventory",
        "preRecoveryHandlerClosureInventoryRoot",
        emptyClosures,
      ],
      [
        "preRecoveryEpisodeBoundariesInventory",
        "preRecoveryEpisodeBoundaryInventoryRoot",
        emptyBoundaries,
      ],
    ] as const) {
      emptyPlan[preimage] = built.preimage;
      emptyPlan[root] = built.rootDigest;
    }
    expect(() =>
      parseChaosAimockV3ArtifactForParity(
        Buffer.from(canonicalAimockV3Json(emptyPlan)),
        "chaos.aimock-recovery-plan/v1",
      ),
    ).not.toThrow();
    const emptyRoots = [
      emptyPlan.preRecoveryImmutableBundleInventoryRoot,
      emptyPlan.preRecoveryIngressBodyInventoryRoot,
      emptyPlan.preRecoveryHandlerClosureInventoryRoot,
      emptyPlan.preRecoveryEpisodeBoundaryInventoryRoot,
    ];
    expect(new Set(emptyRoots).size).toBe(4);
    const absent = representativePlan();
    delete absent.preRecoveryImmutableBundlesInventory;
    expect(() =>
      parseChaosAimockV3ArtifactForParity(
        Buffer.from(canonicalAimockV3Json(absent)),
        "chaos.aimock-recovery-plan/v1",
      ),
    ).toThrow("validation failed");

    const historical = historicalVector();
    const before = Buffer.from(
      String((historical.historicalPlanBytes as Record<string, unknown>).bytesBase64),
      "base64",
    );
    const roots = structuredClone(historical.historicalRoots);
    (
      historical.hypotheticalCurrentPhysicalStateMutation as Record<
        string,
        unknown
      >
    ).replacementContentSha256 = sha(Buffer.from("another-current-state"));
    const after = Buffer.from(
      String((historical.historicalPlanBytes as Record<string, unknown>).bytesBase64),
      "base64",
    );
    expect(after).toEqual(before);
    expect(historical.historicalRoots).toEqual(roots);
    expect(() =>
      parseChaosAimockV3ArtifactForParity(
        after,
        "chaos.aimock-recovery-plan/v1",
      ),
    ).not.toThrow();
    const historicalPlan = JSON.parse(after.toString("utf8"));
    for (const [preimage, root] of [
      [
        "preRecoveryImmutableBundlesInventory",
        "preRecoveryImmutableBundleInventoryRoot",
      ],
      [
        "preRecoveryIngressBodiesInventory",
        "preRecoveryIngressBodyInventoryRoot",
      ],
      [
        "preRecoveryHandlerClosuresInventory",
        "preRecoveryHandlerClosureInventoryRoot",
      ],
      [
        "preRecoveryEpisodeBoundariesInventory",
        "preRecoveryEpisodeBoundaryInventoryRoot",
      ],
    ] as const)
      expect(
        validatePreRecoveryInventoryRootPreimageForParity(
          historicalPlan[preimage],
        ),
      ).toBe(historicalPlan[root]);
  });
});

function noEpisodeInspectResponseForSchemaTest() {
  const version = "chaos.aimock-inspect-response/v1" as const;
  const root = schema(version);
  const value = fixSemantics(sample(root, root, "inspect-no-episode")) as Record<string, unknown>;
  const result = value.result as Record<string, unknown>;
  result.state = "NoEpisode";
  result.episode = null;
  result.attemptCount = "0";
  result.latestEpisodeReceipt = null;
  result.releaseAuthorizedReceipt = null;
  result.replacementEligibilityReceipt = null;
  result.handlerId = null;
  result.clientBindingId = null;
  return value;
}

test("InspectSuccess NoEpisode with both attempt identities null validates", () => {
  expect(() => validateVersionedDocument(noEpisodeInspectResponseForSchemaTest(), "chaos.aimock-inspect-response/v1")).not.toThrow();
});
test("InspectSuccess missing handlerId is rejected", () => {
  const value = noEpisodeInspectResponseForSchemaTest();
  delete (value.result as Record<string, unknown>).handlerId;
  expect(() => validateVersionedDocument(value, "chaos.aimock-inspect-response/v1")).toThrow();
});
test("InspectSuccess missing clientBindingId is rejected", () => {
  const value = noEpisodeInspectResponseForSchemaTest();
  delete (value.result as Record<string, unknown>).clientBindingId;
  expect(() => validateVersionedDocument(value, "chaos.aimock-inspect-response/v1")).toThrow();
});

function witnessForOperation(operation: "ArmLatch" | "ReleaseLatch" | "AbortLatch"): Record<string, unknown> {
  const root = schema("chaos.aimock-witness/v3");
  const value = sample(root, root, "witness-bound-client") as Record<string, unknown>;
  value.operation = operation;
  value.providerRequestIdentitySha256 = operation === "ReleaseLatch" ? "a".repeat(64) : null;
  value.boundClient = operation === "ArmLatch" ? {
    schemaVersion: "chaos.aimock-episode-nested/v1", tag: "WitnessBoundClient",
    boundClientRef: "bound-client", clientBindingId: "binding", clientRef: "client",
    clientIncarnationRef: "incarnation", clientHostPid: 1, clientHostStart: "1",
    processRef: "process", processHostPid: 2, processHostStart: "2",
  } : null;
  return value;
}
function checkWitness(value: Record<string, unknown>): void {
  validateVersionedDocument(value, "chaos.aimock-witness/v3");
  parseChaosAimockV3ArtifactForParity(Buffer.from(canonicalAimockV3Json(value)), "chaos.aimock-witness/v3");
}
// This deliberately exercises parser size, not the authority of the embedded publication receipt.
function actionAtCanonicalSize(target: number): Buffer {
  const root = schema("chaos.action-identity/v3");
  const value = fixSemantics(sample((root.oneOf as Record<string, unknown>[])[2]!, root, "payload-cap")) as Record<string, unknown>;
  bindPriorEpisodeReceiptsForTest(value);
  value.actionId = "a";
  const plan = value.abortHandlerPlanIdentity as Record<string, unknown>;
  const receipt = plan.armT0PublicationReceipt as Record<string, unknown>;
  const bundleBytes = receipt.bundleBytes as Record<string, unknown>;
  let rawLength = Math.floor(target * 3 / 4);
  for (;;) {
    const raw = Buffer.alloc(rawLength, "x");
    Object.assign(bundleBytes, { bytesBase64: raw.toString("base64"), byteLength: String(raw.length), sha256: sha(raw) });
    fixSemantics(value);
    const length = Buffer.byteLength(canonicalAimockV3Json(value));
    if (length <= target) {
      value.actionId = "a".repeat(1 + target - length);
      const bytes = Buffer.from(canonicalAimockV3Json(value));
      expect(bytes.length).toBe(target);
      return bytes;
    }
    rawLength -= Math.max(1, Math.ceil((length - target) * 3 / 4));
  }
}

describe("signed control payload caps", () => {
  test("action standalone accepts 131072 and refuses 131073 at the payload cap", () => {
    expect(() => parseChaosAimockV3ArtifactForParity(actionAtCanonicalSize(131072), "chaos.action-identity/v3")).not.toThrow();
    expect(() => parseChaosAimockV3ArtifactForParity(actionAtCanonicalSize(131073), "chaos.action-identity/v3")).toThrow("exact inclusive cap exceeded");
  });
  test("signed action envelope accepts 131072 and refuses 131073 with one- and 256-character key IDs", () => {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const spki = publicKey.export({ format: "der", type: "spki" });
    for (const keyId of ["a", "a".repeat(256)]) {
      const keys: SuppliedPublicKeyVector = { schemaVersion: "chaos.offline.aimock-supplied-public-keys/v1", tag: "SuppliedPublicKeyVector", items: [{ schemaVersion: "chaos.offline.aimock-supplied-public-key/v1", tag: "SuppliedPublicKey", role: "controller", keyId, spkiSha256: sha(spki), publicKeyBase64: spki.subarray(-32).toString("base64") }] };
      for (const size of [131072, 131073]) {
        const payload = actionAtCanonicalSize(size);
        const unsigned = { schemaVersion: "chaos.signed-control-envelope/v3", protocolVersion: 3, payloadType: "action-identity", signerRole: "controller", signerKeyId: keyId, signerSpkiSha256: sha(spki), payloadBase64: payload.toString("base64"), payloadSha256: sha(payload) };
        const envelope = Buffer.from(canonicalAimockV3Json({ ...unsigned, signatureBase64: sign(null, signedControlPreimageV3ForParity(unsigned, payload), privateKey).toString("base64") }));
        expect(envelope.length).toBeLessThan(196608);
        const check = () => verifySignedControlEnvelopeV3AgainstSuppliedKeys(envelope, "chaos.action-identity/v3", keys);
        if (size === 131072) expect(check, `key ID length ${keyId.length}`).not.toThrow();
        else expect(check).toThrow("exact inclusive cap exceeded");
      }
    }
  });
  for (const version of ["chaos.aimock-witness/v3", "chaos.aimock-freshness-lease/v3"] as const) {
    test(`${version} standalone cap stage accepts 131072 and refuses 131073 before schema validation`, () => {
      const root = schema(version);
      const value = fixSemantics(sample(root, root, "cap-stage")) as Record<string, unknown>;
      value.volumeHandle = "";
      const baseLength = Buffer.byteLength(canonicalAimockV3Json(value));
      for (const size of [131072, 131073]) {
        value.volumeHandle = "x".repeat(size - baseLength);
        const bytes = Buffer.from(canonicalAimockV3Json(value));
        expect(bytes.length).toBe(size);
        // Closed witness/lease schemas cannot reach this cap: boundary passes only the size stage.
        const check = () => parseChaosAimockV3ArtifactForParity(bytes, version);
        if (size === 131072) expect(check).toThrow("validation failed");
        else expect(check).toThrow("exact inclusive cap exceeded");
      }
    });
  }
  test("whole envelope cap remains exactly 196608 inclusive", () => {
    expect(CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes).toBe(196608);
    enforceChaosAimockV3CapForParity(196608, CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes);
    expect(() => enforceChaosAimockV3CapForParity(196609, CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes)).toThrow("exact inclusive cap exceeded");
    // An outer document of this size cannot carry a valid capped payload; pin parser cap ordering.
    const bytes = Buffer.alloc(196608, "x");
    expect(() => parseChaosAimockV3ArtifactForParity(bytes, "chaos.signed-control-envelope/v3")).toThrow("JSON");
    expect(() => parseChaosAimockV3ArtifactForParity(Buffer.alloc(196609, "x"), "chaos.signed-control-envelope/v3")).toThrow("exact inclusive cap exceeded");
  });
});
describe("witness bound client", () => {
  test("witness ArmLatch refuses null boundClient", () => {
    const value = witnessForOperation("ArmLatch");
    value.boundClient = null;
    expect(() => validateVersionedDocument(value, "chaos.aimock-witness/v3")).toThrow();
    expect(() => parseChaosAimockV3ArtifactForParity(Buffer.from(canonicalAimockV3Json(value)), "chaos.aimock-witness/v3")).toThrow();
  });
  test("witness ReleaseLatch and AbortLatch refuse non-null boundClient", () => {
    for (const operation of ["ReleaseLatch", "AbortLatch"] as const) {
      const value = witnessForOperation(operation);
      value.boundClient = witnessForOperation("ArmLatch").boundClient;
      expect(() => validateVersionedDocument(value, "chaos.aimock-witness/v3")).toThrow();
      expect(() => parseChaosAimockV3ArtifactForParity(Buffer.from(canonicalAimockV3Json(value)), "chaos.aimock-witness/v3")).toThrow();
    }
  });
  test("witness boundClient refuses extra and every missing field", () => {
    const value = witnessForOperation("ArmLatch");
    const client = value.boundClient as Record<string, unknown>;
    for (const field of Object.keys(client)) {
      const changed = { ...client }; delete changed[field];
      const invalid = { ...value, boundClient: changed };
      expect(() => validateVersionedDocument(invalid, "chaos.aimock-witness/v3"), field).toThrow();
      expect(() => parseChaosAimockV3ArtifactForParity(Buffer.from(canonicalAimockV3Json(invalid)), "chaos.aimock-witness/v3"), field).toThrow();
    }
    const invalid = { ...value, boundClient: { ...client, unexpected: true } };
    expect(() => validateVersionedDocument(invalid, "chaos.aimock-witness/v3")).toThrow();
    expect(() => parseChaosAimockV3ArtifactForParity(Buffer.from(canonicalAimockV3Json(invalid)), "chaos.aimock-witness/v3")).toThrow();
  });
  test("witness accepts conforming boundClient for each operation", () => {
    for (const operation of ["ArmLatch", "ReleaseLatch", "AbortLatch"] as const) {
      expect(() => checkWitness(witnessForOperation(operation)), operation).not.toThrow();
    }
  });
});

test("witness maximum canonical size includes the ArmLatch bound client", () => {
  const root = schema("chaos.aimock-witness/v3");
  function maximum(node: Record<string, unknown>): unknown {
    if (typeof node.$ref === "string") return maximum(resolve(root, node.$ref));
    if ("const" in node) return node.const;
    if (Array.isArray(node.enum)) return [...node.enum].sort((a, b) => String(b).length - String(a).length)[0];
    if (Array.isArray(node.anyOf)) return maximum(node.anyOf[0] as Record<string, unknown>);
    if (node.type === "object") return Object.fromEntries(Object.entries(node.properties as Record<string, Record<string, unknown>>).map(([key, child]) => [key, maximum(child)]));
    if (node.type === "integer") return node.maximum;
    if (node.type === "null") return null;
    if (node.type === "string") {
      if (node.maxLength === 512) return "\u0000".repeat(512);
      if (node.maxLength === 20) return "18446744073709551615";
      return "a".repeat(Number(node.maxLength));
    }
    throw new Error(`unsupported maximum node ${JSON.stringify(node)}`);
  }
  const sizes = (root.oneOf as Record<string, unknown>[]).map(arm => {
    const value = maximum(arm) as Record<string, unknown>;
    checkWitness(value);
    return Buffer.byteLength(canonicalAimockV3Json(value));
  });
  console.log(`witness canonical maxima: ArmLatch=${sizes[0]}, ReleaseLatch=${sizes[1]}`);
  expect(sizes).toEqual([6893, 5296]);
});

test("freshness lease valid maximum canonical size is 5161 bytes", () => {
  const root = schema("chaos.aimock-freshness-lease/v3");
  function maximum(node: Record<string, unknown>): unknown {
    if (typeof node.$ref === "string") return maximum(resolve(root, node.$ref));
    if ("const" in node) return node.const;
    if (Array.isArray(node.anyOf)) return maximum(node.anyOf[0] as Record<string, unknown>);
    if (node.type === "object") return Object.fromEntries(Object.entries(node.properties as Record<string, Record<string, unknown>>).map(([key, child]) => [key, maximum(child)]));
    if (node.type === "integer") return node.maximum;
    if (node.type === "string") {
      if (node.maxLength === 512) return "\u0000".repeat(512);
      if (node.maxLength === 20) return "18446744073709551615";
      return "a".repeat(Number(node.maxLength));
    }
    throw new Error(`unsupported maximum node ${JSON.stringify(node)}`);
  }
  const value = maximum(root) as Record<string, unknown>;
  value.notBefore = "10000000000000000000";
  const bytes = Buffer.from(canonicalAimockV3Json(value));
  expect(bytes.length).toBe(5161);
  expect(() => parseChaosAimockV3ArtifactForParity(bytes, "chaos.aimock-freshness-lease/v3")).not.toThrow();
});
