import { createHash, createPublicKey, verify as verifyEd25519, type KeyObject } from "node:crypto";

export const CHAOS_AIMOCK_V3_LIMITS = Object.freeze({
  signedArtifactBytes: 192 * 1024,
  canonicalControlRequestBytes: 1024 * 1024,
  commandBundleBytes: 10 * 1024 * 1024,
  transactionFrameBytes: 16 * 1024 * 1024,
  lifecycleRecoveryFrameBytes: 1024 * 1024,
  providerDeliveryFrameBytes: 6 * 1024 * 1024,
  providerBodyBytes: 4 * 1024 * 1024,
  responseScriptBytes: 4 * 1024 * 1024,
  resultBytes: 1024 * 1024,
  bootstrapEpochBytes: 16 * 1024 * 1024,
  aggregateConnectionBytes: 16 * 1024 * 1024,
  diagnosticDetailBytes: 512,
  identityBytes: 256,
});

export type ChaosAimockV3CapClass = "signed-artifact" | "control-request" | "command-bundle" | "transaction-frame" | "lifecycle-recovery-frame" | "provider-delivery-frame" | "provider-body" | "response-script" | "bootstrap-epoch" | "aggregate-connection";
export function enforceChaosAimockV3CapForParity(capClass: ChaosAimockV3CapClass, bytes: Uint8Array): void {
  const limits: Readonly<Record<ChaosAimockV3CapClass, number>> = { "signed-artifact": CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes, "control-request": CHAOS_AIMOCK_V3_LIMITS.canonicalControlRequestBytes, "command-bundle": CHAOS_AIMOCK_V3_LIMITS.commandBundleBytes, "transaction-frame": CHAOS_AIMOCK_V3_LIMITS.transactionFrameBytes, "lifecycle-recovery-frame": CHAOS_AIMOCK_V3_LIMITS.lifecycleRecoveryFrameBytes, "provider-delivery-frame": CHAOS_AIMOCK_V3_LIMITS.providerDeliveryFrameBytes, "provider-body": CHAOS_AIMOCK_V3_LIMITS.providerBodyBytes, "response-script": CHAOS_AIMOCK_V3_LIMITS.responseScriptBytes, "bootstrap-epoch": CHAOS_AIMOCK_V3_LIMITS.bootstrapEpochBytes, "aggregate-connection": CHAOS_AIMOCK_V3_LIMITS.aggregateConnectionBytes };
  if (bytes.byteLength > limits[capClass]) throw new Error(`${capClass} exceeds its exact inclusive v3 cap`);
}

export const CHAOS_AIMOCK_V3_EPISODE_JOURNAL_ID = "aimock-episodes.v3.jsonl" as const;
export const CHAOS_AIMOCK_V3_COMMAND_JOURNAL_ID = "aimock-commands.v3.jsonl" as const;
export const CHAOS_AIMOCK_V3_AUDIT_JOURNAL_ID = "aimock-audit.v3.jsonl" as const;
export const CHAOS_AIMOCK_V3_AUTHORITY_JOURNAL_ID = "aimock-authority.v1.jsonl" as const;

const SHA256 = /^[a-f0-9]{64}$/;
const CANONICAL_U64 = /^(?:0|[1-9][0-9]*)$/;
const U64_MAX = (1n << 64n) - 1n;
const ZERO_SHA256 = "0".repeat(64);
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const SIGNED_CONTROL_DOMAIN = Buffer.from("cortexkit-chaos-control-envelope/v3\0", "utf8");
const RECEIVER_ATTESTATION_DOMAIN = Buffer.from("cortexkit-chaos-receiver-attestation/v3\0", "utf8");
const DEATH_PROOF_DOMAIN = "cortexkit-chaos-aimock-death-proof/v1";
const REPLACEMENT_DOMAIN = "cortexkit-chaos-aimock-client-replacement-eligibility/v1";

const RECEIPT_FIELDS = ["journalId", "fileIdentity", "sequence", "startOffset", "endOffset", "framedLength", "previousHeadDigest", "payloadSha256", "frameDigest", "headDigest"] as const;
const FILE_IDENTITY_FIELDS = ["device", "inode"] as const;
const NORMALIZED_RECEIPT_FIELDS = ["journalId", "fileIdentitySlot", "sequence", "startOffset", "endOffset", "framedLength", "previousHeadDigest", "payloadSha256", "frameDigest", "headDigest"] as const;
const ARM_T0_RECEIPT_FIELDS = ["fileIdentity", "parentDirectoryIdentity", "canonicalByteLength", "commandBundleSha256", "fileFsyncCompleted", "parentDirectoryFsyncCompleted"] as const;
const RESPONSE_FIELDS = ["responseScriptSha256", "responseScriptByteLength", "responseStatus", "responseContentType"] as const;
const AUTHORITY_DIGEST_FIELDS = ["receiverEnrollmentDigest", "processActivationDigest", "signingFreshnessLeaseDigest", "signingAdmissionHeadDigest"] as const;
const AUTHENTICATED_BYTES_FIELDS = ["actionIdentityBase64", "actionIdentitySha256", "actionEnvelopeBase64", "actionEnvelopeSha256", "controlRequestBase64", "controlRequestSha256", "witnessEnvelopeBase64", "witnessEnvelopeSha256", "freshnessLeaseEnvelopeBase64", "freshnessLeaseEnvelopeSha256"] as const;
const COMMAND_IDENTITY_FIELDS = ["campaignId", "scenarioId", "universe", "phaseAdmissionSha256", "actionId", "providerRequestIdentitySha256", "executorTerm", "leaseAcquisitionId", "leaseAcquisitionTokenSha256", "witnessValidityEpoch", "rootGeneration", "storageGeneration"] as const;
const COMMAND_RECORD_FIELDS = ["schemaVersion", "commandBundleSha256", "armCommandBundleSha256", "armT0PublicationReceipt", ...RESPONSE_FIELDS, ...COMMAND_IDENTITY_FIELDS, "actionIdentitySha256", "actionEnvelopeSha256", "controlRequestSha256", "witnessEnvelopeSha256", "freshnessLeaseEnvelopeSha256", ...AUTHORITY_DIGEST_FIELDS, "preparationId", "nonce", "operation", "episode", "prospectiveAcceptedOrdinal", "priorJournal", "prospectiveCommittedT1", "resultingState", "resultStatus", "resultSha256", "terminalCause"] as const;
const COMMAND_APPLIED_FIELDS = ["kind", "schemaVersion", ...COMMAND_IDENTITY_FIELDS.slice(0, 5), "commandBundleSha256", "armCommandBundleSha256", "armT0PublicationReceipt", "actionIdentitySha256", "actionEnvelopeSha256", "controlRequestSha256", "providerRequestIdentitySha256", "witnessEnvelopeSha256", "freshnessLeaseEnvelopeSha256", ...AUTHORITY_DIGEST_FIELDS, "preparationId", "nonce", "operation", "episode", "prospectiveAcceptedOrdinal", "priorJournal", ...RESPONSE_FIELDS, "resultingState", "reducerFact"] as const;

export const CHAOS_AIMOCK_V3_SCHEMA_FIELDS = Object.freeze({
  "chaos.action-identity/v3": ["schemaVersion", ...COMMAND_IDENTITY_FIELDS, "operation", "episode", "nonce", "prospectiveAcceptedOrdinal", "expectedPriorJournal", "receiverEnrollmentDigest", "processActivationDigest", "signingFreshnessLeaseDigest", "signingAdmissionHeadDigest", "controlRequestSha256"] as const,
  "chaos.signed-control-envelope/v3": ["schemaVersion", "protocolVersion", "payloadType", "signerRole", "signerKeyId", "signerSpkiSha256", "payloadBase64", "payloadSha256", "signatureBase64"] as const,
  "chaos.aimock-witness/v3": ["schemaVersion", "campaignId", "scenarioId", "universe", "actionId", "episode", "operation", "nonce", "prospectiveAcceptedOrdinal", "providerRequestIdentitySha256", "controlRequestSha256", "receiverEnrollmentDigest", "processActivationDigest", "signingAdmissionHeadDigest", "witnessValidityEpoch"] as const,
  "chaos.aimock-freshness-lease/v3": ["schemaVersion", "campaignId", "receiverEnrollmentDigest", "processActivationDigest", "bootId", "leaseId", "notBefore", "expiresAt", "signingAdmissionHeadDigest", "witnessValidityEpoch", "rootGeneration", "storageGeneration"] as const,
  "chaos.aimock-control-request/v3": ["schemaVersion", "actionId", "episode", "operation", "nonce", "prospectiveAcceptedOrdinal", "providerRequestIdentitySha256", "expectedPriorJournal", "matcherBytesBase64", "matcherSha256"] as const,
  "chaos.aimock-command-bundle/v3": ["schemaVersion", ...AUTHENTICATED_BYTES_FIELDS, "responseScriptBytesBase64", ...RESPONSE_FIELDS, "nonce", "operation", "episode"] as const,
  "chaos.aimock-command-record/v3": COMMAND_RECORD_FIELDS,
  "chaos.aimock-receiver-attestation/v3": [...COMMAND_RECORD_FIELDS.filter((field) => field !== "schemaVersion"), "schemaVersion", "receiverId", "receiverIncarnation", "receiverRole", "receiverKeyId", "receiverSpkiSha256", "commandRecordSha256", "signingKeyId", "signatureBase64"] as const,
  "chaos.aimock-command-applied/v3": COMMAND_APPLIED_FIELDS,
  "chaos.aimock-command-prepared/v1": ["schemaVersion", "preparationId", ...AUTHENTICATED_BYTES_FIELDS, "commandBundleSha256", "armCommandBundleSha256", "armT0PublicationReceipt", ...RESPONSE_FIELDS, "priorJournal", "prospectiveCommittedT1", "commandRecordBase64", "commandRecordSha256", "receiverAttestationBase64", "receiverAttestationSha256", ...AUTHORITY_DIGEST_FIELDS, "nonce", "prospectiveAcceptedOrdinal", "episode", "operation", "resultBytesBase64", "resultSha256", "resultStatus"] as const,
  "chaos.aimock-command-preparation-abandoned/v1": ["schemaVersion", "preparationId", "commandBundleSha256", "commandRecordSha256", "receiverAttestationSha256", "priorJournal", "prospectiveCommittedT1", "nonce", "acceptControlCommandRequestBytesBase64", "acceptControlCommandRequestSha256", "abandonmentResultBytesBase64", "abandonmentResultSha256", "abandonmentResultStatus", "episode", "operation", "abandonmentReason", "observedReceiverEnrollmentDigest", "observedProcessActivationDigest", "observedFreshnessLeaseDigest", "observedAdmissionHeadDigest"] as const,
  "chaos.aimock-command-committed/v3": ["schemaVersion", "preparationId", "preparationReceipt", "commandBundleSha256", "armCommandBundleSha256", "armT0PublicationReceipt", ...RESPONSE_FIELDS, "priorJournal", "prospectiveCommittedT1", "committedT1Receipt", "commandRecordBase64", "commandRecordSha256", "receiverAttestationBase64", "receiverAttestationSha256", ...AUTHORITY_DIGEST_FIELDS, "nonce", "acceptedOrdinal", "episode", "operation", "resultBytesBase64", "resultSha256", "resultStatus"] as const,
  "chaos.aimock-attestation-stored/v3": ["schemaVersion", "preparationId", "preparationReceipt", "commandBundleSha256", "armCommandBundleSha256", "armT0PublicationReceipt", ...RESPONSE_FIELDS, "committedT1Receipt", "commandCommittedT2Receipt", "commandRecordSha256", "receiverAttestationBase64", "receiverAttestationSha256", ...AUTHORITY_DIGEST_FIELDS, "nonce", "acceptedOrdinal", "episode", "operation", "resultBytesBase64", "resultSha256", "resultStatus"] as const,
  "chaos.aimock-command-rejected/v3": ["schemaVersion", "nonce", "acceptControlCommandRequestBytesBase64", "acceptControlCommandRequestSha256", "rejectedCommandBundleBase64", "rejectedCommandBundleSha256", "rejectionResultBytesBase64", "rejectionResultSha256", "rejectionResultStatus", "priorJournal", "operation", "episode", "observedReceiverEnrollmentDigest", "observedProcessActivationDigest", "observedFreshnessLeaseDigest", "observedAdmissionHeadDigest"] as const,
  "chaos.aimock-client-death-attested/v1": ["schemaVersion", "eventId", "campaignId", "scenarioId", "universe", "episode", "actionId", "expectedPriorState", "expectedPriorStoreReceipt", "attempt", "clientHostPid", "clientHostStart", "receiverEnrollmentDigest", "processActivationDigest", "admissionHeadDigest", "deathEnvelopeBytesBase64", "deathEnvelopeSha256", "aimockDeathProofBytesBase64", "aimockDeathProofSha256", "freshnessLeaseEnvelopeBytesBase64", "freshnessLeaseEnvelopeSha256"] as const,
  "chaos.aimock-death-proof/v1": ["proofPayload", "proofDigest"] as const,
  "chaos.aimock-client-replacement-eligibility/v1": ["schemaVersion", "replacementEventId", "campaignId", "scenarioId", "universe", "episode", "actionId", "attempt", "receiverId", "receiverIncarnation", "receiverEnrollmentDigest", "processActivationDigest", "newClientRef", "newProcessRef", "newClientHostPid", "newClientHostStart", "newClientIncarnationRef", "clientBindingId", "oldDeathEnvelopeBytesBase64", "oldDeathEnvelopeSha256", "oldAimockDeathProofBytesBase64", "oldAimockDeathProofSha256", "oldDeathFrameReceipt", "priorState", "priorPayloadBase64", "priorPayloadSha256", "priorStoreReceipt", "armCommandBundleSha256", "armT0PublicationReceipt", ...RESPONSE_FIELDS, "lockedProviderIdentityDigest", "freshnessLeaseEnvelopeBytesBase64", "freshnessLeaseEnvelopeSha256", "admissionHeadDigest", "executorTerm", "phaseAdmissionSha256"] as const,
  "chaos.aimock-aborted/v3": ["kind", "schemaVersion", "campaignId", "scenarioId", "universe", "episode", "actionId", "priorJournal", "terminalState", "cause", "diagnosticDetail", "completeAuthorizedAbortProof"] as const,
  "chaos.aimock-abandoned/v3": ["kind", "schemaVersion", "campaignId", "scenarioId", "universe", "episode", "actionId", "priorJournal", "terminalState", "cause", "diagnosticDetail", "proofRef"] as const,
} as const);

export type ChaosAimockV3SchemaVersion = keyof typeof CHAOS_AIMOCK_V3_SCHEMA_FIELDS;
export interface StoreAppendReceiptWire {
  readonly journalId: string;
  readonly fileIdentity: { readonly device: string; readonly inode: string };
  readonly sequence: string;
  readonly startOffset: string;
  readonly endOffset: string;
  readonly framedLength: string;
  readonly previousHeadDigest: string;
  readonly payloadSha256: string;
  readonly frameDigest: string;
  readonly headDigest: string;
}

export interface NormalizedStoreAppendReceiptForFixture {
  readonly journalId: string;
  readonly fileIdentitySlot: string;
  readonly sequence: string;
  readonly startOffset: string;
  readonly endOffset: string;
  readonly framedLength: string;
  readonly previousHeadDigest: string;
  readonly payloadSha256: string;
  readonly frameDigest: string;
  readonly headDigest: string;
}

export interface SuppliedPublicKey {
  readonly role: "controller" | "host-witness" | "admission-signer" | "authority-sidecar" | "runner";
  readonly publicKeyBase64: string;
  readonly spkiSha256: string;
}
export type SuppliedPublicKeyring = Readonly<Record<string, SuppliedPublicKey>>;

const SUPPLIED_KEYS_BRAND: unique symbol = Symbol("CryptographicallyVerifiedAgainstSuppliedKeys");
export interface CryptographicallyVerifiedAgainstSuppliedKeys {
  readonly [SUPPLIED_KEYS_BRAND]: true;
}
const suppliedKeyStates = new WeakMap<object, { readonly schemaVersion: ChaosAimockV3SchemaVersion; readonly bytes: Uint8Array; readonly payload?: Readonly<Record<string, unknown>> }>();

function compareUtf16(left: string, right: string): number {
  const a = Array.from(left).flatMap((character) => { const point = character.codePointAt(0)!; return point <= 0xffff ? [point] : [0xd800 + ((point - 0x10000) >> 10), 0xdc00 + ((point - 0x10000) & 0x3ff)]; });
  const b = Array.from(right).flatMap((character) => { const point = character.codePointAt(0)!; return point <= 0xffff ? [point] : [0xd800 + ((point - 0x10000) >> 10), 0xdc00 + ((point - 0x10000) & 0x3ff)]; });
  for (let index = 0; index < Math.min(a.length, b.length); index += 1) if (a[index] !== b[index]) return a[index]! - b[index]!;
  return a.length - b.length;
}

function assertWellFormedUnicode(value: string, label: string): void {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) { const next = value.charCodeAt(index + 1); if (!Number.isFinite(next) || next < 0xdc00 || next > 0xdfff) throw new Error(`${label} contains an unpaired high surrogate`); index += 1; }
    else if (code >= 0xdc00 && code <= 0xdfff) throw new Error(`${label} contains an unpaired low surrogate`);
  }
}

export function canonicalAimockV3Json(value: unknown): string {
  if (value === null || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "string") { assertWellFormedUnicode(value, "canonical string"); return JSON.stringify(value); }
  if (typeof value === "number") { if (!Number.isSafeInteger(value)) throw new Error("authority numbers must be safe integers"); return JSON.stringify(value); }
  if (Array.isArray(value)) return `[${value.map(canonicalAimockV3Json).join(",")}]`;
  if (value === undefined || typeof value !== "object") throw new Error("unsupported authority JSON value");
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record).sort(compareUtf16).map((key) => { assertWellFormedUnicode(key, "canonical key"); return `${JSON.stringify(key)}:${canonicalAimockV3Json(record[key])}`; }).join(",")}}`;
}

function sha256(bytes: Uint8Array): string { return createHash("sha256").update(bytes).digest("hex"); }
function requireRecord(value: unknown, label: string): Record<string, unknown> { if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error(`${label} must be an object`); return value as Record<string, unknown>; }
function requireExact(record: Record<string, unknown>, fields: readonly string[], label: string): void { const actual = Object.keys(record).sort(compareUtf16); const expected = [...fields].sort(compareUtf16); if (actual.length !== expected.length || actual.some((field, index) => field !== expected[index])) throw new Error(`${label} must contain exactly its closed field set`); }
function assertSha(value: unknown, label: string): asserts value is string { if (typeof value !== "string" || !SHA256.test(value)) throw new Error(`${label} must be lowercase sha256`); }
function u64(value: unknown, label: string, positive = false): bigint { if (typeof value !== "string" || !CANONICAL_U64.test(value)) throw new Error(`${label} must be canonical decimal u64`); const parsed = BigInt(value); if (parsed > U64_MAX || (positive && parsed === 0n)) throw new Error(`${label} is outside its u64 range`); return parsed; }
function positiveInteger(value: unknown, label: string): asserts value is number { if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0) throw new Error(`${label} must be a positive safe integer`); }
function boundedIdentity(value: unknown, label: string): asserts value is string { if (typeof value !== "string" || value.length === 0 || Buffer.byteLength(value, "utf8") > CHAOS_AIMOCK_V3_LIMITS.identityBytes) throw new Error(`${label} is not a bounded UTF-8 identity`); assertWellFormedUnicode(value, label); }
function decodeBase64(value: unknown, label: string, maximum: number): Buffer { if (typeof value !== "string" || value.length % 4 !== 0 || value.length > 4 * Math.ceil(maximum / 3)) throw new Error(`${label} is not bounded canonical base64`); const bytes = Buffer.from(value, "base64"); if (bytes.byteLength > maximum || bytes.toString("base64") !== value) throw new Error(`${label} is not bounded canonical base64`); return bytes; }
function same(left: unknown, right: unknown): boolean { return canonicalAimockV3Json(left) === canonicalAimockV3Json(right); }

function rejectNoncanonicalNumbers(bytes: Uint8Array): void {
  const text = Buffer.from(bytes).toString("utf8"); let string = false; let escape = false;
  for (let index = 0; index < text.length; index += 1) {
    const character = text[index]!;
    if (string) { if (escape) escape = false; else if (character === "\\") escape = true; else if (character === '"') string = false; continue; }
    if (character === '"') { string = true; continue; }
    if (character === "-" || /[0-9]/.test(character)) { let end = index + 1; while (end < text.length && !/[,:}\]\s]/.test(text[end]!)) end += 1; const token = text.slice(index, end); if (!/^(?:0|[1-9][0-9]*)$/.test(token)) throw new Error("authority JSON numbers must use nonnegative canonical integer lexemes"); const number = BigInt(token); if (number > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("authority JSON integer exceeds safe range"); index = end - 1; }
  }
}

function schemaLimit(schema: ChaosAimockV3SchemaVersion): number {
  switch (schema) {
    case "chaos.action-identity/v3": case "chaos.signed-control-envelope/v3": case "chaos.aimock-witness/v3": case "chaos.aimock-freshness-lease/v3": case "chaos.aimock-receiver-attestation/v3": case "chaos.aimock-death-proof/v1": return CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes;
    case "chaos.aimock-control-request/v3": return CHAOS_AIMOCK_V3_LIMITS.canonicalControlRequestBytes;
    case "chaos.aimock-command-bundle/v3": return CHAOS_AIMOCK_V3_LIMITS.commandBundleBytes;
    case "chaos.aimock-command-record/v3": case "chaos.aimock-command-applied/v3": case "chaos.aimock-command-prepared/v1": case "chaos.aimock-command-preparation-abandoned/v1": case "chaos.aimock-command-committed/v3": case "chaos.aimock-attestation-stored/v3": case "chaos.aimock-command-rejected/v3": case "chaos.aimock-aborted/v3": case "chaos.aimock-abandoned/v3": return CHAOS_AIMOCK_V3_LIMITS.transactionFrameBytes;
    case "chaos.aimock-client-death-attested/v1": case "chaos.aimock-client-replacement-eligibility/v1": return CHAOS_AIMOCK_V3_LIMITS.lifecycleRecoveryFrameBytes;
    default: { const unreachable: never = schema; throw new Error(`unclassified v3 schema ${String(unreachable)}`); }
  }
}

function parseCanonical(bytes: Uint8Array, label: string, maximum: number): Record<string, unknown> {
  if (bytes.byteLength === 0 || bytes.byteLength > maximum) throw new Error(`${label} exceeds its exact byte cap`);
  rejectNoncanonicalNumbers(bytes);
  let text: string; let value: unknown;
  try { text = new TextDecoder("utf-8", { fatal: true }).decode(bytes); value = JSON.parse(text) as unknown; } catch (error) { throw new Error(`${label} is not strict UTF-8 JSON: ${error instanceof Error ? error.message : String(error)}`); }
  const record = requireRecord(value, label);
  if (canonicalAimockV3Json(record) !== text) throw new Error(`${label} must be exact RFC 8785 canonical JSON bytes`);
  return record;
}

function assertFileIdentity(value: unknown, label: string): void { const record = requireRecord(value, label); requireExact(record, FILE_IDENTITY_FIELDS, label); u64(record.device, `${label}.device`); u64(record.inode, `${label}.inode`); }
function assertReceipt(value: unknown, label: string, expectedJournal?: string): asserts value is StoreAppendReceiptWire {
  const receipt = requireRecord(value, label); requireExact(receipt, RECEIPT_FIELDS, label); boundedIdentity(receipt.journalId, `${label}.journalId`); if (expectedJournal !== undefined && receipt.journalId !== expectedJournal) throw new Error(`${label} journal drift`); assertFileIdentity(receipt.fileIdentity, `${label}.fileIdentity`);
  const sequence = u64(receipt.sequence, `${label}.sequence`, true); const start = u64(receipt.startOffset, `${label}.startOffset`); const end = u64(receipt.endOffset, `${label}.endOffset`); const length = u64(receipt.framedLength, `${label}.framedLength`, true); if (end - start !== length) throw new Error(`${label} offset/length drift`); for (const field of ["previousHeadDigest", "payloadSha256", "frameDigest", "headDigest"] as const) assertSha(receipt[field], `${label}.${field}`); if (sequence === 1n && receipt.previousHeadDigest !== ZERO_SHA256) throw new Error(`${label} genesis previous head drift`);
}
function assertNormalizedReceipt(value: unknown, label: string): asserts value is NormalizedStoreAppendReceiptForFixture { const receipt = requireRecord(value, label); requireExact(receipt, NORMALIZED_RECEIPT_FIELDS, label); boundedIdentity(receipt.fileIdentitySlot, `${label}.fileIdentitySlot`); const actual: Record<string, unknown> = { ...receipt, fileIdentity: { device: "1", inode: "1" } }; delete actual.fileIdentitySlot; assertReceipt(actual, label); }
function assertEpisodeCut(value: unknown, label: string): void { const cut = requireRecord(value, label); requireExact(cut, ["episodeState", "storeAppendReceipt"], label); if (cut.episodeState === "NoEpisode") { if (cut.storeAppendReceipt !== null) throw new Error(`${label} genesis receipt must be null`); } else { if (!["Armed", "Held", "ReleaseAuthorized", "AbortAuthorized", "DeliveryStarted", "Delivered", "Aborted", "Abandoned", "DeliveryAmbiguous"].includes(String(cut.episodeState))) throw new Error(`${label} episode state is invalid`); assertReceipt(cut.storeAppendReceipt, `${label}.storeAppendReceipt`, CHAOS_AIMOCK_V3_EPISODE_JOURNAL_ID); } }
function assertArmReceipt(value: unknown, label: string): void { const receipt = requireRecord(value, label); requireExact(receipt, ARM_T0_RECEIPT_FIELDS, label); assertFileIdentity(receipt.fileIdentity, `${label}.fileIdentity`); assertFileIdentity(receipt.parentDirectoryIdentity, `${label}.parentDirectoryIdentity`); u64(receipt.canonicalByteLength, `${label}.canonicalByteLength`, true); assertSha(receipt.commandBundleSha256, `${label}.commandBundleSha256`); if (receipt.fileFsyncCompleted !== true || receipt.parentDirectoryFsyncCompleted !== true) throw new Error(`${label} is not a completed T0 publication`); }

function assertArtifactSemantics(record: Record<string, unknown>, schema: ChaosAimockV3SchemaVersion): void {
  for (const [field, value] of Object.entries(record)) {
    if (/(?:Sha256|Digest)$/.test(field) && value !== null) assertSha(value, field);
    if (/(?:Id|Identity|Role|State|Status|Type|Cause|Kind)$/.test(field) && typeof value === "string") boundedIdentity(value, field);
  }
  for (const field of ["episode", "prospectiveAcceptedOrdinal", "acceptedOrdinal", "executorTerm", "witnessValidityEpoch", "rootGeneration", "volumeGeneration", "clientHostPid", "newClientHostPid"] as const) if (field in record) positiveInteger(record[field], field);
  if (record.storageGeneration !== undefined && record.storageGeneration !== null) positiveInteger(record.storageGeneration, "storageGeneration");
  if (record.priorJournal !== undefined) assertEpisodeCut(record.priorJournal, "priorJournal");
  if (record.expectedPriorJournal !== undefined) assertEpisodeCut(record.expectedPriorJournal, "expectedPriorJournal");
  for (const field of ["prospectiveCommittedT1", "preparationReceipt", "committedT1Receipt", "commandCommittedT2Receipt", "expectedPriorStoreReceipt", "oldDeathFrameReceipt", "priorStoreReceipt", "recoverySealReceipt"] as const) if (record[field] !== undefined) assertReceipt(record[field], field);
  if (record.armT0PublicationReceipt !== undefined) assertArmReceipt(record.armT0PublicationReceipt, "armT0PublicationReceipt");
  if (schema === "chaos.aimock-freshness-lease/v3") { const start = u64(record.notBefore, "notBefore"); const end = u64(record.expiresAt, "expiresAt"); if (start >= end) throw new Error("freshness interval requires notBefore < expiresAt"); }
  if (schema === "chaos.aimock-control-request/v3") {
    if (!["ArmLatch", "ReleaseLatch", "AbortLatch"].includes(String(record.operation))) throw new Error("control operation is invalid");
    if (typeof record.nonce !== "string" || !SHA256.test(record.nonce)) throw new Error("nonce must be 32-byte lowercase hex");
    if (record.operation === "ArmLatch") { const matcher = decodeBase64(record.matcherBytesBase64, "matcherBytesBase64", CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes); if (sha256(matcher) !== record.matcherSha256) throw new Error("matcher digest drift"); }
    else if (record.matcherBytesBase64 !== null || record.matcherSha256 !== null) throw new Error("non-Arm command cannot carry matcher bytes");
    if ("armCommandBundleSha256" in record) throw new Error("caller cannot supply an Arm pointer");
  }
  if (schema === "chaos.aimock-command-bundle/v3") {
    for (const [base64Field, digestField, cap] of [["actionIdentityBase64", "actionIdentitySha256", CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes], ["actionEnvelopeBase64", "actionEnvelopeSha256", CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes], ["controlRequestBase64", "controlRequestSha256", CHAOS_AIMOCK_V3_LIMITS.canonicalControlRequestBytes], ["witnessEnvelopeBase64", "witnessEnvelopeSha256", CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes], ["freshnessLeaseEnvelopeBase64", "freshnessLeaseEnvelopeSha256", CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes], ["responseScriptBytesBase64", "responseScriptSha256", CHAOS_AIMOCK_V3_LIMITS.responseScriptBytes]] as const) { const decoded = decodeBase64(record[base64Field], base64Field, cap); if (sha256(decoded) !== record[digestField]) throw new Error(`${digestField} exact-byte drift`); }
    if (u64(record.responseScriptByteLength, "responseScriptByteLength") !== BigInt(decodeBase64(record.responseScriptBytesBase64, "responseScriptBytesBase64", CHAOS_AIMOCK_V3_LIMITS.responseScriptBytes).byteLength)) throw new Error("response script byte length drift");
    if (typeof record.responseStatus !== "number" || !Number.isSafeInteger(record.responseStatus) || record.responseStatus < 100 || record.responseStatus > 599) throw new Error("response status must be 100..599");
    if ("armCommandBundleSha256" in record) throw new Error("command bundle cannot carry a caller Arm pointer");
  }
  if (schema === "chaos.aimock-command-record/v3") { assertArmReceipt(record.armT0PublicationReceipt, "armT0PublicationReceipt"); if (record.resultStatus !== "Accepted") throw new Error("new command record status must be Accepted"); }
  if (schema === "chaos.aimock-command-applied/v3") {
    if (record.kind !== "CommandApplied") throw new Error("T1 kind drift");
    const forbidden = ["commandRecordBase64", "commandRecordSha256", "receiverAttestationBase64", "receiverAttestationSha256", "preparationReceipt", "prospectiveCommittedT1", "committedT1Receipt", "sequence", "startOffset", "endOffset", "framedLength", "payloadSha256", "frameDigest", "headDigest", "resultBytesBase64"];
    for (const field of forbidden) if (field in record) throw new Error(`T1 forbids cyclic field ${field}`);
    const reducer = requireRecord(record.reducerFact, "reducerFact");
    if (record.operation === "ArmLatch") requireExact(reducer, ["kind", "matcherSha256"], "Arm reducerFact"); else if (record.operation === "ReleaseLatch") requireExact(reducer, ["kind", "heldReceipt"], "Release reducerFact"); else if (record.operation === "AbortLatch") requireExact(reducer, ["kind", "abortAuthorizedState"], "Abort reducerFact"); else throw new Error("T1 operation drift");
  }
  if (["chaos.aimock-command-prepared/v1", "chaos.aimock-command-committed/v3", "chaos.aimock-attestation-stored/v3"].includes(schema)) {
    const result = decodeBase64(record.resultBytesBase64, "resultBytesBase64", CHAOS_AIMOCK_V3_LIMITS.resultBytes); if (sha256(result) !== record.resultSha256) throw new Error("result exact-byte drift");
  }
  if (schema === "chaos.aimock-command-preparation-abandoned/v1") { const request = decodeBase64(record.acceptControlCommandRequestBytesBase64, "acceptControlCommandRequestBytesBase64", CHAOS_AIMOCK_V3_LIMITS.transactionFrameBytes); const result = decodeBase64(record.abandonmentResultBytesBase64, "abandonmentResultBytesBase64", CHAOS_AIMOCK_V3_LIMITS.resultBytes); if (sha256(request) !== record.acceptControlCommandRequestSha256 || sha256(result) !== record.abandonmentResultSha256 || record.abandonmentResultStatus !== "PreparationAbandoned") throw new Error("preparation abandonment exact-byte drift"); }
  if (schema === "chaos.aimock-command-rejected/v3") { const request = decodeBase64(record.acceptControlCommandRequestBytesBase64, "acceptControlCommandRequestBytesBase64", CHAOS_AIMOCK_V3_LIMITS.transactionFrameBytes); const result = decodeBase64(record.rejectionResultBytesBase64, "rejectionResultBytesBase64", CHAOS_AIMOCK_V3_LIMITS.resultBytes); if (sha256(request) !== record.acceptControlCommandRequestSha256 || sha256(result) !== record.rejectionResultSha256 || record.rejectionResultStatus !== "Rejected") throw new Error("command rejection exact-byte drift"); }
  if (schema === "chaos.aimock-client-death-attested/v1") {
    if (![0, 1, 2].includes(Number(record.attempt))) throw new Error("death attempt must be 0, 1, or 2");
    u64(record.clientHostStart, "clientHostStart", true);
    for (const [bytesField, digestField] of [["deathEnvelopeBytesBase64", "deathEnvelopeSha256"], ["aimockDeathProofBytesBase64", "aimockDeathProofSha256"], ["freshnessLeaseEnvelopeBytesBase64", "freshnessLeaseEnvelopeSha256"]] as const) { const decoded = decodeBase64(record[bytesField], bytesField, CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes); if (sha256(decoded) !== record[digestField]) throw new Error(`${digestField} drift`); }
  }
  if (schema === "chaos.aimock-death-proof/v1") {
    const payload = requireRecord(record.proofPayload, "proofPayload"); const fields = ["actionId", "episode", "expectedPriorStoreReceipt", "expectedPriorState", "proofId", "enrollmentId", "witnessRef", "outcome", "boundClientRef", "clientBindingId", "handlerRef", "clientRef", "processRef", "clientIncarnationRef", "handlerIncarnationRef", "lockedProviderIdentityDigest", "attempt", "handlerEnteredReceipt", "currentAttemptReceipt", "clientHostPid", "clientHostStart", "receiverEnrollmentDigest", "processActivationDigest", "admissionHeadDigest", "deathEnvelopeSha256", "freshnessLeaseEnvelopeSha256"] as const; requireExact(payload, fields, "proofPayload");
    assertReceipt(payload.expectedPriorStoreReceipt, "proofPayload.expectedPriorStoreReceipt"); positiveInteger(payload.episode, "proofPayload.episode"); positiveInteger(payload.clientHostPid, "proofPayload.clientHostPid"); u64(payload.clientHostStart, "proofPayload.clientHostStart", true); const attempt = payload.attempt; if (![0, 1, 2].includes(Number(attempt))) throw new Error("proof attempt drift");
    const nullFields = ["handlerRef", "processRef", "handlerIncarnationRef", "lockedProviderIdentityDigest", "handlerEnteredReceipt", "currentAttemptReceipt"] as const;
    if (attempt === 0) { for (const field of nullFields) if (payload[field] !== null) throw new Error(`attempt 0 requires ${field} null`); if (payload.clientRef !== payload.boundClientRef || payload.clientIncarnationRef === null) throw new Error("attempt 0 bound client identity drift"); }
    else { for (const field of ["handlerRef", "clientRef", "processRef", "clientIncarnationRef", "handlerIncarnationRef", "lockedProviderIdentityDigest"] as const) if (typeof payload[field] !== "string") throw new Error(`attempt ${attempt} requires ${field}`); assertReceipt(payload.handlerEnteredReceipt, "proofPayload.handlerEnteredReceipt"); assertReceipt(payload.currentAttemptReceipt, "proofPayload.currentAttemptReceipt"); }
    const payloadBytes = Buffer.from(canonicalAimockV3Json(payload)); if (domainPayloadDigest(DEATH_PROOF_DOMAIN, payloadBytes) !== record.proofDigest) throw new Error("death proof domain digest drift");
  }
  if (schema === "chaos.aimock-client-replacement-eligibility/v1") { if (record.attempt !== 2 || !["Held", "ReleaseAuthorized"].includes(String(record.priorState))) throw new Error("replacement attempt/prior state drift"); positiveInteger(record.newClientHostPid, "newClientHostPid"); u64(record.newClientHostStart, "newClientHostStart", true); for (const field of ["oldDeathEnvelopeBytesBase64", "oldAimockDeathProofBytesBase64", "freshnessLeaseEnvelopeBytesBase64", "priorPayloadBase64"] as const) decodeBase64(record[field], field, CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes); if ("nonce" in record || "acceptedOrdinal" in record || "prospectiveAcceptedOrdinal" in record) throw new Error("replacement cannot reserve command authority"); }
  if (schema === "chaos.aimock-aborted/v3") { if (record.kind !== "Aborted" || record.terminalState !== "Aborted" || record.cause !== "SignedAbortBeforeDelivery") throw new Error("Aborted terminal identity drift"); const proof = requireRecord(record.completeAuthorizedAbortProof, "completeAuthorizedAbortProof"); requireExact(proof, ["abortAuthorizedPriorReceipt", "actionIdentitySha256", "actionEnvelopeSha256", "controlRequestSha256", "witnessEnvelopeSha256", "freshnessLeaseEnvelopeSha256", ...AUTHORITY_DIGEST_FIELDS, "handlerIdentity", "completionCause"], "completeAuthorizedAbortProof"); assertReceipt(proof.abortAuthorizedPriorReceipt, "abortAuthorizedPriorReceipt", CHAOS_AIMOCK_V3_EPISODE_JOURNAL_ID); for (const field of ["actionIdentitySha256", "actionEnvelopeSha256", "controlRequestSha256", "witnessEnvelopeSha256", "freshnessLeaseEnvelopeSha256", ...AUTHORITY_DIGEST_FIELDS] as const) assertSha(proof[field], `completeAuthorizedAbortProof.${field}`); const handler = requireRecord(proof.handlerIdentity, "handlerIdentity"); requireExact(handler, ["kind", "handlerId", "attempt", "providerRequestIdentitySha256", "handlerEnteredReceipt"], "ExactHandlerAttempt"); if (handler.kind !== "ExactHandlerAttempt") throw new Error("NoHandlerArmed abort success is design-blocked"); boundedIdentity(handler.handlerId, "handlerId"); positiveInteger(handler.attempt, "handler attempt"); assertSha(handler.providerRequestIdentitySha256, "providerRequestIdentitySha256"); assertReceipt(handler.handlerEnteredReceipt, "handlerEnteredReceipt"); if (proof.completionCause !== "SignedAbortBeforeDelivery") throw new Error("abort completion cause drift"); }
  if (schema === "chaos.aimock-abandoned/v3" && !["ClientLostBeforeDelivery", "CrashRecoveredBeforeDelivery", "CrashRecoveredBeforeAbortTerminal", "ServiceShutdownBeforeDelivery", "AuthorityRevokedBeforeDelivery", "UpstreamFailedBeforeDelivery"].includes(String(record.cause))) throw new Error("Abandoned cause drift");
}

export function parseChaosAimockV3ArtifactForParity<T extends ChaosAimockV3SchemaVersion>(bytes: Uint8Array, expectedSchema: T): Readonly<Record<string, unknown>> {
  const record = parseCanonical(bytes, expectedSchema, schemaLimit(expectedSchema));
  if ((CHAOS_AIMOCK_V3_SCHEMA_FIELDS[expectedSchema] as readonly string[]).includes("schemaVersion") && record.schemaVersion !== expectedSchema) throw new Error(`expected ${expectedSchema}`);
  requireExact(record, CHAOS_AIMOCK_V3_SCHEMA_FIELDS[expectedSchema], expectedSchema);
  assertArtifactSemantics(record, expectedSchema);
  return Object.freeze(structuredClone(record));
}

export function domainPayloadDigest(domain: string, payloadBytes: Uint8Array): string { const domainBytes = Buffer.from(domain, "utf8"); if (domainBytes.includes(0)) throw new Error("domain cannot contain NUL"); const length = Buffer.alloc(4); length.writeUInt32BE(payloadBytes.byteLength); return sha256(Buffer.concat([domainBytes, Buffer.from([0]), length, Buffer.from(payloadBytes)])); }
function appendLength(parts: Buffer[], bytes: Uint8Array): void { const length = Buffer.alloc(4); length.writeUInt32BE(bytes.byteLength); parts.push(length, Buffer.from(bytes)); }
export function signedControlPreimageV3ForParity(envelope: Record<string, unknown>, payloadBytes: Uint8Array): Buffer { const parts = [SIGNED_CONTROL_DOMAIN]; for (const field of ["schemaVersion", "protocolVersion", "payloadType", "signerRole", "signerKeyId", "signerSpkiSha256"] as const) appendLength(parts, Buffer.from(String(envelope[field]), "utf8")); appendLength(parts, payloadBytes); return Buffer.concat(parts); }
export function receiverAttestationPreimageV3ForParity(signingKeyId: string, commandRecordSha256: string, payloadBytes: Uint8Array): Buffer { const parts = [RECEIVER_ATTESTATION_DOMAIN]; appendLength(parts, Buffer.from(signingKeyId)); appendLength(parts, Buffer.from(commandRecordSha256, "ascii")); appendLength(parts, payloadBytes); return Buffer.concat(parts); }

function preparedKey(key: SuppliedPublicKey): KeyObject { const raw = decodeBase64(key.publicKeyBase64, "publicKeyBase64", 32); if (raw.byteLength !== 32) throw new Error("Ed25519 key must be 32 bytes"); const object = createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, raw]), format: "der", type: "spki" }); if (sha256(object.export({ format: "der", type: "spki" })) !== key.spkiSha256) throw new Error("supplied key SPKI drift"); return object; }
function verifiedToken(schemaVersion: ChaosAimockV3SchemaVersion, bytes: Uint8Array, payload?: Readonly<Record<string, unknown>>): CryptographicallyVerifiedAgainstSuppliedKeys { const token = Object.freeze({ [SUPPLIED_KEYS_BRAND]: true as const }); suppliedKeyStates.set(token, { schemaVersion, bytes: Uint8Array.from(bytes), ...(payload === undefined ? {} : { payload }) }); return token; }
export function inspectCryptographicallyVerifiedAgainstSuppliedKeys(token: CryptographicallyVerifiedAgainstSuppliedKeys): Readonly<{ schemaVersion: ChaosAimockV3SchemaVersion; bytes: Uint8Array; payload?: Readonly<Record<string, unknown>> }> { const state = suppliedKeyStates.get(token); if (state === undefined) throw new Error("token was not issued by supplied-key verification"); return Object.freeze({ ...state, bytes: Uint8Array.from(state.bytes) }); }

export function verifySignedControlEnvelopeV3AgainstSuppliedKeys(bytes: Uint8Array, expectedPayloadSchema: "chaos.action-identity/v3" | "chaos.aimock-witness/v3" | "chaos.aimock-freshness-lease/v3", keys: SuppliedPublicKeyring): CryptographicallyVerifiedAgainstSuppliedKeys {
  const envelope = parseChaosAimockV3ArtifactForParity(bytes, "chaos.signed-control-envelope/v3"); const payloadBytes = decodeBase64(envelope.payloadBase64, "payloadBase64", CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes); if (sha256(payloadBytes) !== envelope.payloadSha256) throw new Error("payload digest drift"); const payload = parseChaosAimockV3ArtifactForParity(payloadBytes, expectedPayloadSchema); const key = keys[String(envelope.signerKeyId)]; if (key === undefined || key.role !== envelope.signerRole || key.spkiSha256 !== envelope.signerSpkiSha256) throw new Error("supplied signer role/key/SPKI drift"); const signature = decodeBase64(envelope.signatureBase64, "signatureBase64", 64); if (signature.byteLength !== 64 || !verifyEd25519(null, signedControlPreimageV3ForParity(envelope as Record<string, unknown>, payloadBytes), preparedKey(key), signature)) throw new Error("supplied-key signature invalid"); return verifiedToken(expectedPayloadSchema, bytes, payload);
}

export function verifyReceiverAttestationV3AgainstSuppliedKeys(bytes: Uint8Array, commandRecordBytes: Uint8Array, keys: SuppliedPublicKeyring): CryptographicallyVerifiedAgainstSuppliedKeys {
  const attestation = parseChaosAimockV3ArtifactForParity(bytes, "chaos.aimock-receiver-attestation/v3"); const record = parseChaosAimockV3ArtifactForParity(commandRecordBytes, "chaos.aimock-command-record/v3"); if (sha256(commandRecordBytes) !== attestation.commandRecordSha256) throw new Error("command record digest drift"); for (const [field, value] of Object.entries(record)) if (field !== "schemaVersion" && !same(attestation[field], value)) throw new Error(`attestation copied field ${field} drift`); const payload = structuredClone(attestation) as Record<string, unknown>; delete payload.signingKeyId; delete payload.signatureBase64; const payloadBytes = Buffer.from(canonicalAimockV3Json(payload)); const key = keys[String(attestation.signingKeyId)]; if (key === undefined || key.role !== "authority-sidecar" || key.spkiSha256 !== attestation.receiverSpkiSha256) throw new Error("attestation supplied key role/SPKI drift"); const signature = decodeBase64(attestation.signatureBase64, "signatureBase64", 64); if (!verifyEd25519(null, receiverAttestationPreimageV3ForParity(String(attestation.signingKeyId), String(attestation.commandRecordSha256), payloadBytes), preparedKey(key), signature)) throw new Error("attestation supplied-key signature invalid"); return verifiedToken("chaos.aimock-receiver-attestation/v3", bytes, attestation);
}

export function verifyClientReplacementEligibilityAgainstSuppliedKeys(envelopeBytes: Uint8Array, keys: SuppliedPublicKeyring): CryptographicallyVerifiedAgainstSuppliedKeys {
  const envelope = parseCanonical(envelopeBytes, "replacement supplied-key envelope", CHAOS_AIMOCK_V3_LIMITS.lifecycleRecoveryFrameBytes); requireExact(envelope, ["schemaVersion", "signerRole", "signerKeyId", "signerSpkiSha256", "payloadBase64", "payloadSha256", "signatureBase64"], "replacement envelope"); if (envelope.schemaVersion !== "chaos.aimock-client-replacement-eligibility-envelope/v1" || envelope.signerRole !== "host-witness") throw new Error("replacement envelope identity drift"); const payloadBytes = decodeBase64(envelope.payloadBase64, "payloadBase64", CHAOS_AIMOCK_V3_LIMITS.lifecycleRecoveryFrameBytes); if (sha256(payloadBytes) !== envelope.payloadSha256) throw new Error("replacement payload digest drift"); const payload = parseChaosAimockV3ArtifactForParity(payloadBytes, "chaos.aimock-client-replacement-eligibility/v1"); const key = keys[String(envelope.signerKeyId)]; if (key === undefined || key.role !== "host-witness" || key.spkiSha256 !== envelope.signerSpkiSha256) throw new Error("replacement signer drift"); const signature = decodeBase64(envelope.signatureBase64, "signatureBase64", 64); const length = Buffer.alloc(4); length.writeUInt32BE(payloadBytes.byteLength); const preimage = Buffer.concat([Buffer.from(REPLACEMENT_DOMAIN), Buffer.from([0]), length, payloadBytes]); if (!verifyEd25519(null, preimage, preparedKey(key), signature)) throw new Error("replacement signature invalid"); return verifiedToken("chaos.aimock-client-replacement-eligibility/v1", envelopeBytes, payload);
}

export function validateClientDeathCrossJoinsForParity(outerBytes: Uint8Array): Readonly<Record<string, unknown>> {
  const outer = parseChaosAimockV3ArtifactForParity(outerBytes, "chaos.aimock-client-death-attested/v1"); const proofBytes = decodeBase64(outer.aimockDeathProofBytesBase64, "aimockDeathProofBytesBase64", CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes); const proof = parseChaosAimockV3ArtifactForParity(proofBytes, "chaos.aimock-death-proof/v1"); const payload = requireRecord(proof.proofPayload, "proofPayload");
  for (const [outerField, proofField] of [["actionId", "actionId"], ["episode", "episode"], ["expectedPriorStoreReceipt", "expectedPriorStoreReceipt"], ["expectedPriorState", "expectedPriorState"], ["attempt", "attempt"], ["clientHostPid", "clientHostPid"], ["clientHostStart", "clientHostStart"], ["receiverEnrollmentDigest", "receiverEnrollmentDigest"], ["processActivationDigest", "processActivationDigest"], ["admissionHeadDigest", "admissionHeadDigest"], ["deathEnvelopeSha256", "deathEnvelopeSha256"], ["freshnessLeaseEnvelopeSha256", "freshnessLeaseEnvelopeSha256"]] as const) if (!same(outer[outerField], payload[proofField])) throw new Error(`death cross-join drift at ${outerField}`);
  if (outer.aimockDeathProofSha256 !== sha256(proofBytes)) throw new Error("outer proof bytes digest drift"); return outer;
}

export function validateCommandFamilyV3ForParity(input: Readonly<Record<"commandBundle" | "commandApplied" | "commandPrepared" | "commandRecord" | "receiverAttestation" | "commandCommitted" | "attestationStored", Uint8Array>> & { readonly commandPreparedReceipt: StoreAppendReceiptWire; readonly commandAppliedReceipt: StoreAppendReceiptWire; readonly commandCommittedReceipt: StoreAppendReceiptWire }, keys: SuppliedPublicKeyring): Readonly<Record<string, string>> {
  const bundle = parseChaosAimockV3ArtifactForParity(input.commandBundle, "chaos.aimock-command-bundle/v3"); const t1 = parseChaosAimockV3ArtifactForParity(input.commandApplied, "chaos.aimock-command-applied/v3"); const p0 = parseChaosAimockV3ArtifactForParity(input.commandPrepared, "chaos.aimock-command-prepared/v1"); const record = parseChaosAimockV3ArtifactForParity(input.commandRecord, "chaos.aimock-command-record/v3"); verifyReceiverAttestationV3AgainstSuppliedKeys(input.receiverAttestation, input.commandRecord, keys); const t2 = parseChaosAimockV3ArtifactForParity(input.commandCommitted, "chaos.aimock-command-committed/v3"); const t3 = parseChaosAimockV3ArtifactForParity(input.attestationStored, "chaos.aimock-attestation-stored/v3");
  const bundleDigest = sha256(input.commandBundle); const recordDigest = sha256(input.commandRecord); const attestationDigest = sha256(input.receiverAttestation); const t1PayloadDigest = sha256(input.commandApplied);
  const expected = [[p0.commandBundleSha256, bundleDigest], [t1.commandBundleSha256, bundleDigest], [record.commandBundleSha256, bundleDigest], [p0.commandRecordSha256, recordDigest], [t2.commandRecordSha256, recordDigest], [t3.commandRecordSha256, recordDigest], [p0.receiverAttestationSha256, attestationDigest], [t2.receiverAttestationSha256, attestationDigest], [t3.receiverAttestationSha256, attestationDigest], [p0.commandRecordBase64, Buffer.from(input.commandRecord).toString("base64")], [p0.receiverAttestationBase64, Buffer.from(input.receiverAttestation).toString("base64")], [t2.commandRecordBase64, Buffer.from(input.commandRecord).toString("base64")], [t2.receiverAttestationBase64, Buffer.from(input.receiverAttestation).toString("base64")], [t3.receiverAttestationBase64, Buffer.from(input.receiverAttestation).toString("base64")]];
  for (const [left, right] of expected) if (left !== right) throw new Error("P0/T1/T2/T3 exact-byte cross-join drift");
  for (const field of ["commandBundleSha256", "armCommandBundleSha256", ...RESPONSE_FIELDS, ...AUTHORITY_DIGEST_FIELDS, "preparationId", "nonce", "episode", "operation"] as const) { const values = [record[field], t1[field], p0[field], t2[field], t3[field]].map(canonicalAimockV3Json); if (values.some((value) => value !== values[0])) throw new Error(`${field} command family drift`); }
  for (const [receipt, label] of [[input.commandPreparedReceipt, "P0 receipt"], [input.commandAppliedReceipt, "T1 receipt"], [input.commandCommittedReceipt, "T2 receipt"]] as const) assertReceipt(receipt, label);
  if (!same(p0.prospectiveCommittedT1, input.commandAppliedReceipt) || !same(record.prospectiveCommittedT1, input.commandAppliedReceipt) || !same(t2.prospectiveCommittedT1, input.commandAppliedReceipt) || !same(t2.committedT1Receipt, input.commandAppliedReceipt) || !same(t3.committedT1Receipt, input.commandAppliedReceipt)) throw new Error("prospective/actual T1 receipt drift");
  if (!same(t2.preparationReceipt, input.commandPreparedReceipt) || !same(t3.preparationReceipt, input.commandPreparedReceipt) || !same(t3.commandCommittedT2Receipt, input.commandCommittedReceipt)) throw new Error("wrapper receipt drift");
  if (input.commandPreparedReceipt.payloadSha256 !== sha256(input.commandPrepared) || input.commandAppliedReceipt.payloadSha256 !== t1PayloadDigest || input.commandCommittedReceipt.payloadSha256 !== sha256(input.commandCommitted)) throw new Error("observed receipt payload digest drift");
  const preview = requireRecord(p0.prospectiveCommittedT1, "prospectiveCommittedT1"); if (preview.payloadSha256 !== t1PayloadDigest) throw new Error("P0 prospective T1 payload digest drift"); const resultBytes = decodeBase64(p0.resultBytesBase64, "resultBytesBase64", CHAOS_AIMOCK_V3_LIMITS.resultBytes); if (sha256(resultBytes) !== p0.resultSha256) throw new Error("stored result drift"); return Object.freeze({ commandBundleSha256: bundleDigest, commandRecordSha256: recordDigest, receiverAttestationSha256: attestationDigest, resultSha256: String(p0.resultSha256) });
}

export function validateTestOnlyNormalizedNativeFrameVector(payloadBytes: Uint8Array, frameBytes: Uint8Array, receipt: NormalizedStoreAppendReceiptForFixture): void {
  assertNormalizedReceipt(receipt, "normalized receipt");
  const frameText = new TextDecoder("utf-8", { fatal: true }).decode(frameBytes);
  if (!frameText.endsWith("\n") || frameText.slice(0, -1).includes("\n")) throw new Error("normalized frame must have exactly one trailing newline");
  const frame = parseCanonical(frameBytes.subarray(0, -1), "test-only normalized native frame", CHAOS_AIMOCK_V3_LIMITS.transactionFrameBytes);
  requireExact(frame, ["version", "journalId", "fileIdentitySlot", "sequence", "previousHeadDigest", "payloadBase64", "payloadSha256", "headDigest"], "test-only normalized frame");
  if (frame.version !== "chaos.test-only-normalized-native-store-frame/v1" || frame.journalId !== receipt.journalId || frame.fileIdentitySlot !== receipt.fileIdentitySlot || frame.sequence !== receipt.sequence || frame.previousHeadDigest !== receipt.previousHeadDigest || frame.payloadSha256 !== receipt.payloadSha256 || frame.headDigest !== receipt.headDigest || sha256(frameBytes) !== receipt.frameDigest || String(frameBytes.byteLength) !== receipt.framedLength || sha256(payloadBytes) !== receipt.payloadSha256 || !Buffer.from(payloadBytes).equals(decodeBase64(frame.payloadBase64, "payloadBase64", CHAOS_AIMOCK_V3_LIMITS.transactionFrameBytes))) throw new Error("normalized frame/receipt vector drift");
  const journal = Buffer.from(String(frame.journalId)); const sequence = BigInt(String(frame.sequence)); const previous = Buffer.from(String(frame.previousHeadDigest), "hex"); const journalLength = Buffer.alloc(4); journalLength.writeUInt32BE(journal.byteLength); const sequenceBytes = Buffer.alloc(8); sequenceBytes.writeBigUInt64BE(sequence); const payloadLength = Buffer.alloc(8); payloadLength.writeBigUInt64BE(BigInt(payloadBytes.byteLength));
  const expectedHead = sha256(Buffer.concat([Buffer.from("cortexkit-chaos-test-only-normalized-store-head/v1\0"), journalLength, journal, sequenceBytes, previous, payloadLength, Buffer.from(payloadBytes)]));
  if (expectedHead !== receipt.headDigest) throw new Error("normalized head digest drift");
}

function assertTestOnlyNormalizedReceipt(value: unknown, label: string): void { assertNormalizedReceipt(value, label); }
function assertTestOnlyNormalizedEpisodeCut(value: unknown, label: string): void { const cut = requireRecord(value, label); requireExact(cut, ["episodeState", "storeAppendReceipt"], label); if (cut.episodeState === "NoEpisode") { if (cut.storeAppendReceipt !== null) throw new Error(`${label} genesis receipt drift`); } else assertTestOnlyNormalizedReceipt(cut.storeAppendReceipt, `${label}.storeAppendReceipt`); }
function assertTestOnlyNormalizedArmReceipt(value: unknown): void { const receipt = requireRecord(value, "normalized Arm receipt"); requireExact(receipt, ["fileIdentitySlot", "parentDirectoryIdentitySlot", "canonicalByteLength", "commandBundleSha256", "fileFsyncCompleted", "parentDirectoryFsyncCompleted"], "normalized Arm receipt"); boundedIdentity(receipt.fileIdentitySlot, "fileIdentitySlot"); boundedIdentity(receipt.parentDirectoryIdentitySlot, "parentDirectoryIdentitySlot"); u64(receipt.canonicalByteLength, "canonicalByteLength", true); assertSha(receipt.commandBundleSha256, "commandBundleSha256"); if (receipt.fileFsyncCompleted !== true || receipt.parentDirectoryFsyncCompleted !== true) throw new Error("normalized Arm receipt completion drift"); }
function parseTestOnlyNormalizedArtifact(bytes: Uint8Array, schema: ChaosAimockV3SchemaVersion): Record<string, unknown> { const record = parseCanonical(bytes, `test-only normalized ${schema}`, schemaLimit(schema)); if ((CHAOS_AIMOCK_V3_SCHEMA_FIELDS[schema] as readonly string[]).includes("schemaVersion") && record.schemaVersion !== schema) throw new Error(`normalized expected ${schema}`); requireExact(record, CHAOS_AIMOCK_V3_SCHEMA_FIELDS[schema], `normalized ${schema}`); for (const field of ["priorJournal", "expectedPriorJournal"] as const) if (record[field] !== undefined) assertTestOnlyNormalizedEpisodeCut(record[field], field); for (const field of ["prospectiveCommittedT1", "preparationReceipt", "committedT1Receipt", "commandCommittedT2Receipt", "expectedPriorStoreReceipt", "oldDeathFrameReceipt", "priorStoreReceipt"] as const) if (record[field] !== undefined) assertTestOnlyNormalizedReceipt(record[field], field); if (record.armT0PublicationReceipt !== undefined) assertTestOnlyNormalizedArmReceipt(record.armT0PublicationReceipt); return record; }
function verifyTestOnlyNormalizedAttestationAgainstSuppliedKeys(bytes: Uint8Array, commandRecordBytes: Uint8Array, keys: SuppliedPublicKeyring): CryptographicallyVerifiedAgainstSuppliedKeys { const attestation = parseTestOnlyNormalizedArtifact(bytes, "chaos.aimock-receiver-attestation/v3"); const record = parseTestOnlyNormalizedArtifact(commandRecordBytes, "chaos.aimock-command-record/v3"); if (sha256(commandRecordBytes) !== attestation.commandRecordSha256) throw new Error("normalized command record digest drift"); for (const [field, value] of Object.entries(record)) if (field !== "schemaVersion" && !same(attestation[field], value)) throw new Error(`normalized attestation field ${field} drift`); const payload = structuredClone(attestation); delete payload.signingKeyId; delete payload.signatureBase64; const payloadBytes = Buffer.from(canonicalAimockV3Json(payload)); const key = keys[String(attestation.signingKeyId)]; if (key === undefined || key.role !== "authority-sidecar" || key.spkiSha256 !== attestation.receiverSpkiSha256) throw new Error("normalized attestation supplied key drift"); const signature = decodeBase64(attestation.signatureBase64, "signatureBase64", 64); if (!verifyEd25519(null, receiverAttestationPreimageV3ForParity(String(attestation.signingKeyId), String(attestation.commandRecordSha256), payloadBytes), preparedKey(key), signature)) throw new Error("normalized attestation signature drift"); return verifiedToken("chaos.aimock-receiver-attestation/v3", bytes, attestation); }

export function parseTestOnlyNormalizedArtifactForParity(bytes: Uint8Array, schema: ChaosAimockV3SchemaVersion): Readonly<Record<string, unknown>> { return Object.freeze(structuredClone(parseTestOnlyNormalizedArtifact(bytes, schema))); }

export function validateTestOnlyNormalizedCommandChainForParity(chainValue: unknown, keys: SuppliedPublicKeyring): void {
  const chain = requireRecord(chainValue, "normalized command chain"); requireExact(chain, ["commandRecordBytesBase64", "receiverAttestationBytesBase64", "resultBytesBase64", "P0", "T1", "T2", "T3"], "normalized command chain"); const schemas = { P0: "chaos.aimock-command-prepared/v1", T1: "chaos.aimock-command-applied/v3", T2: "chaos.aimock-command-committed/v3", T3: "chaos.aimock-attestation-stored/v3" } as const; const parsed: Record<string, Record<string, unknown>> = {}; const receipts: Record<string, Record<string, unknown>> = {};
  for (const [name, schema] of Object.entries(schemas) as Array<[keyof typeof schemas, ChaosAimockV3SchemaVersion]>) { const artifact = requireRecord(chain[name], name); requireExact(artifact, ["payloadBytesBase64", "payloadSha256", "normalizedFrameBytesBase64", "normalizedFrameSha256", "normalizedReceipt"], name); const payload = decodeBase64(artifact.payloadBytesBase64, `${name}.payload`, CHAOS_AIMOCK_V3_LIMITS.transactionFrameBytes); const frame = decodeBase64(artifact.normalizedFrameBytesBase64, `${name}.frame`, CHAOS_AIMOCK_V3_LIMITS.transactionFrameBytes); if (sha256(payload) !== artifact.payloadSha256 || sha256(frame) !== artifact.normalizedFrameSha256) throw new Error(`${name} normalized artifact digest drift`); const receipt = requireRecord(artifact.normalizedReceipt, `${name}.receipt`); validateTestOnlyNormalizedNativeFrameVector(payload, frame, receipt as unknown as NormalizedStoreAppendReceiptForFixture); parsed[name] = parseTestOnlyNormalizedArtifact(payload, schema); receipts[name] = receipt; }
  const recordBytes = decodeBase64(chain.commandRecordBytesBase64, "normalized command record", CHAOS_AIMOCK_V3_LIMITS.transactionFrameBytes); const attestationBytes = decodeBase64(chain.receiverAttestationBytesBase64, "normalized attestation", CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes); const record = parseTestOnlyNormalizedArtifact(recordBytes, "chaos.aimock-command-record/v3"); verifyTestOnlyNormalizedAttestationAgainstSuppliedKeys(attestationBytes, recordBytes, keys); const p0 = parsed.P0!; const t1 = parsed.T1!; const t2 = parsed.T2!; const t3 = parsed.T3!; if (!same(p0.prospectiveCommittedT1, receipts.T1) || !same(record.prospectiveCommittedT1, receipts.T1) || !same(t2.prospectiveCommittedT1, receipts.T1) || !same(t2.committedT1Receipt, receipts.T1) || !same(t3.committedT1Receipt, receipts.T1) || !same(t2.preparationReceipt, receipts.P0) || !same(t3.preparationReceipt, receipts.P0) || !same(t3.commandCommittedT2Receipt, receipts.T2)) throw new Error("normalized P0/T1/T2/T3 receipt-consumption drift");
  for (const field of ["commandBundleSha256", "armCommandBundleSha256", ...RESPONSE_FIELDS, ...AUTHORITY_DIGEST_FIELDS, "preparationId", "nonce", "episode", "operation"] as const) { const values = [record[field], p0[field], t1[field], t2[field], t3[field]].map(canonicalAimockV3Json); if (values.some((value) => value !== values[0])) throw new Error(`${field} normalized command drift`); }
  const result = decodeBase64(chain.resultBytesBase64, "normalized result", CHAOS_AIMOCK_V3_LIMITS.resultBytes); if (sha256(result) !== p0.resultSha256 || p0.resultBytesBase64 !== chain.resultBytesBase64 || t2.resultBytesBase64 !== chain.resultBytesBase64 || t3.resultBytesBase64 !== chain.resultBytesBase64) throw new Error("normalized result bytes drift");
}

export function validateTestOnlyNormalizedDeathVectorForParity(outerBytes: Uint8Array, proofBytes: Uint8Array, keys: SuppliedPublicKeyring): void {
  const outer = parseTestOnlyNormalizedArtifact(outerBytes, "chaos.aimock-client-death-attested/v1");
  const proof = parseTestOnlyNormalizedArtifact(proofBytes, "chaos.aimock-death-proof/v1");
  const payload = requireRecord(proof.proofPayload, "normalized proofPayload");
  requireExact(payload, ["actionId", "episode", "expectedPriorStoreReceipt", "expectedPriorState", "proofId", "enrollmentId", "witnessRef", "outcome", "boundClientRef", "clientBindingId", "handlerRef", "clientRef", "processRef", "clientIncarnationRef", "handlerIncarnationRef", "lockedProviderIdentityDigest", "attempt", "handlerEnteredReceipt", "currentAttemptReceipt", "clientHostPid", "clientHostStart", "receiverEnrollmentDigest", "processActivationDigest", "admissionHeadDigest", "deathEnvelopeSha256", "freshnessLeaseEnvelopeSha256"], "normalized proofPayload");
  assertTestOnlyNormalizedReceipt(payload.expectedPriorStoreReceipt, "proof expected receipt");
  const attempt = Number(payload.attempt);
  if (attempt === 0) {
    for (const field of ["handlerRef", "processRef", "handlerIncarnationRef", "lockedProviderIdentityDigest", "handlerEnteredReceipt", "currentAttemptReceipt"] as const) if (payload[field] !== null) throw new Error(`normalized attempt 0 ${field} drift`);
    if (payload.clientRef !== payload.boundClientRef) throw new Error("normalized attempt 0 client drift");
  } else if (attempt === 1 || attempt === 2) {
    for (const field of ["handlerRef", "clientRef", "processRef", "clientIncarnationRef", "handlerIncarnationRef", "lockedProviderIdentityDigest"] as const) boundedIdentity(payload[field], `proofPayload.${field}`);
    assertTestOnlyNormalizedReceipt(payload.handlerEnteredReceipt, "handlerEnteredReceipt");
    assertTestOnlyNormalizedReceipt(payload.currentAttemptReceipt, "currentAttemptReceipt");
  } else throw new Error("normalized death attempt drift");
  const payloadBytes = Buffer.from(canonicalAimockV3Json(payload));
  if (domainPayloadDigest(DEATH_PROOF_DOMAIN, payloadBytes) !== proof.proofDigest || sha256(proofBytes) !== outer.aimockDeathProofSha256 || Buffer.from(proofBytes).toString("base64") !== outer.aimockDeathProofBytesBase64) throw new Error("normalized death proof digest drift");
  for (const field of ["actionId", "episode", "expectedPriorStoreReceipt", "expectedPriorState", "attempt", "clientHostPid", "clientHostStart", "receiverEnrollmentDigest", "processActivationDigest", "admissionHeadDigest", "deathEnvelopeSha256", "freshnessLeaseEnvelopeSha256"] as const) if (!same(outer[field], payload[field])) throw new Error(`normalized death repeated field ${field} drift`);

  const deathEnvelopeBytes = decodeBase64(outer.deathEnvelopeBytesBase64, "deathEnvelopeBytesBase64", CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes);
  const envelope = parseCanonical(deathEnvelopeBytes, "signed death envelope", CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes);
  requireExact(envelope, ["schemaVersion", "signerRole", "signerKeyId", "signerSpkiSha256", "payloadBase64", "payloadSha256", "signatureBase64"], "signed death envelope");
  if (envelope.schemaVersion !== "chaos.aimock-client-death-envelope-signed/v1" || envelope.signerRole !== "host-witness") throw new Error("death envelope identity drift");
  const deathPayloadBytes = decodeBase64(envelope.payloadBase64, "death payload", CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes);
  if (sha256(deathPayloadBytes) !== envelope.payloadSha256 || sha256(deathEnvelopeBytes) !== outer.deathEnvelopeSha256) throw new Error("death envelope exact-byte digest drift");
  const deathPayload = parseCanonical(deathPayloadBytes, "death observation payload", CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes);
  requireExact(deathPayload, ["schemaVersion", "eventId", "campaignId", "scenarioId", "universe", "episode", "actionId", "expectedPriorState", "expectedPriorStoreReceipt", "attempt", "clientHostPid", "clientHostStart", "receiverEnrollmentDigest", "processActivationDigest", "admissionHeadDigest"], "death observation payload");
  for (const field of ["eventId", "campaignId", "scenarioId", "universe", "episode", "actionId", "expectedPriorState", "expectedPriorStoreReceipt", "attempt", "clientHostPid", "clientHostStart", "receiverEnrollmentDigest", "processActivationDigest", "admissionHeadDigest"] as const) if (!same(outer[field], deathPayload[field])) throw new Error(`death envelope repeated field ${field} drift`);
  const key = keys[String(envelope.signerKeyId)];
  if (key === undefined || key.role !== "host-witness" || key.spkiSha256 !== envelope.signerSpkiSha256) throw new Error("death envelope supplied signer drift");
  const signature = decodeBase64(envelope.signatureBase64, "death signatureBase64", 64);
  const preimage = Buffer.concat([Buffer.from("cortexkit-chaos-aimock-client-death-envelope/v1\0"), (() => { const length = Buffer.alloc(4); length.writeUInt32BE(deathPayloadBytes.byteLength); return length; })(), deathPayloadBytes]);
  if (!verifyEd25519(null, preimage, preparedKey(key), signature)) throw new Error("death envelope supplied-key signature drift");
  const freshnessBytes = decodeBase64(outer.freshnessLeaseEnvelopeBytesBase64, "freshnessLeaseEnvelopeBytesBase64", CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes);
  if (sha256(freshnessBytes) !== outer.freshnessLeaseEnvelopeSha256) throw new Error("death freshness exact-byte digest drift");
  const freshness = verifySignedControlEnvelopeV3AgainstSuppliedKeys(freshnessBytes, "chaos.aimock-freshness-lease/v3", keys);
  const freshnessPayload = requireRecord(inspectCryptographicallyVerifiedAgainstSuppliedKeys(freshness).payload, "freshness payload");
  for (const field of ["campaignId", "receiverEnrollmentDigest", "processActivationDigest"] as const) if (!same(outer[field], freshnessPayload[field])) throw new Error(`death freshness repeated field ${field} drift`);
  if (outer.admissionHeadDigest !== freshnessPayload.signingAdmissionHeadDigest) throw new Error("death freshness admission head drift");
}

export function verifyTestOnlyNormalizedReplacementAgainstSuppliedKeys(envelopeBytes: Uint8Array, keys: SuppliedPublicKeyring): CryptographicallyVerifiedAgainstSuppliedKeys { const envelope = parseCanonical(envelopeBytes, "test-only normalized replacement envelope", CHAOS_AIMOCK_V3_LIMITS.lifecycleRecoveryFrameBytes); requireExact(envelope, ["schemaVersion", "signerRole", "signerKeyId", "signerSpkiSha256", "payloadBase64", "payloadSha256", "signatureBase64"], "normalized replacement envelope"); if (envelope.schemaVersion !== "chaos.aimock-client-replacement-eligibility-envelope/v1" || envelope.signerRole !== "host-witness") throw new Error("normalized replacement envelope identity drift"); const payloadBytes = decodeBase64(envelope.payloadBase64, "payloadBase64", CHAOS_AIMOCK_V3_LIMITS.lifecycleRecoveryFrameBytes); if (sha256(payloadBytes) !== envelope.payloadSha256) throw new Error("normalized replacement payload drift"); const payload = parseTestOnlyNormalizedArtifact(payloadBytes, "chaos.aimock-client-replacement-eligibility/v1"); if (payload.attempt !== 2 || payload.priorState !== "ReleaseAuthorized") throw new Error("normalized replacement prior cut cannot authorize delivery"); const key = keys[String(envelope.signerKeyId)]; if (key === undefined || key.role !== "host-witness" || key.spkiSha256 !== envelope.signerSpkiSha256) throw new Error("normalized replacement signer drift"); const signature = decodeBase64(envelope.signatureBase64, "signatureBase64", 64); const preimage = Buffer.concat([Buffer.from(REPLACEMENT_DOMAIN), Buffer.from([0]), (() => { const length = Buffer.alloc(4); length.writeUInt32BE(payloadBytes.byteLength); return length; })(), payloadBytes]); if (!verifyEd25519(null, preimage, preparedKey(key), signature)) throw new Error("normalized replacement signature drift"); return verifiedToken("chaos.aimock-client-replacement-eligibility/v1", envelopeBytes, payload); }

const FUTURE_V3_DISPATCH = Object.freeze({ AcceptControlCommand: "chaos.aimock-accept-control-command/v1", ClientDeathAttested: "chaos.aimock-client-death-attested/v1", ClientReplacementEligibility: "chaos.aimock-client-replacement-eligibility/v1" } as const);
export function futureChaosAimockV3DispatcherAcceptsForTesting(frameType: string, schemaVersion: string): boolean { return Object.prototype.hasOwnProperty.call(FUTURE_V3_DISPATCH, frameType) && FUTURE_V3_DISPATCH[frameType as keyof typeof FUTURE_V3_DISPATCH] === schemaVersion; }
