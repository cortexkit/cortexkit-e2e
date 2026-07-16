import { createHash, createPrivateKey, sign } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, test } from "bun:test";

import { DurableJournal } from "../../src/chaos/durable.js";
import {
  areExactChaosAimockActionParityBytesEqual,
  areExactChaosAimockClientDeathParityBytesEqual,
  areExactChaosAimockClientReplacementParityBytesEqual,
  areExactChaosAimockReceiverAttestationParityBytesEqual,
  CHAOS_AIMOCK_EPISODE_JOURNAL_ID,
  canonicalAuthorityJson,
  chaosAimockEpisodeGenesisPositionForParity,
  chaosAimockEpisodePositionFromAppendForParity,
  chaosAimockSigningPreimage,
  inspectValidatedChaosAimockActionForParity,
  inspectValidatedChaosAimockClientDeathForParity,
  inspectValidatedChaosAimockClientReplacementForParity,
  inspectValidatedChaosAimockReceiverAttestationForParity,
  loadVerifiedChaosAimockCampaignContext,
  loadVerifiedChaosAimockCommittedAppend,
  loadVerifiedChaosAimockCurrentFreshness,
  loadVerifiedChaosAimockEpisodeCut,
  signedEnvelopePreimage,
  validateActionIdentityPayloadV2,
  validateAuthorityRawJsonLexemesForParity,
  validateChaosAimockActionForParity,
  validateChaosAimockClientDeathForParity,
  validateChaosAimockClientDeathPayload,
  validateChaosAimockClientReplacementForParity,
  validateChaosAimockClientReplacementPayload,
  validateChaosAimockFreshnessLeasePayload,
  validateChaosAimockReceiverAttestationForParity,
  validateChaosAimockWitnessPayload,
  validateReceiverAttestationPayloadV2,
  validateVersionedDocument,
  verifyChaosAimockClientDeathAuthority,
  verifyChaosAimockClientReplacementAuthority,
  type SignedControlEnvelope,
  type TrustedEd25519Key,
  type TrustedEd25519Keyring,
} from "../../src/chaos/schema.js";

interface Golden {
  name: string;
  operation: string;
  actionEnvelopeBase64: string;
  controlRequestBase64: string;
  witnessEnvelopeBase64: string;
  freshnessLeaseEnvelopeBase64: string;
  commandBundleBase64: string;
  commandRecordBase64: string;
  persistedResultBase64: string;
  attestationEnvelopeBase64: string;
  actionSigningPreimageSha256: string;
  witnessSigningPreimageSha256: string;
  freshnessSigningPreimageSha256: string;
  attestationSigningPreimageSha256: string;
}
interface Adverse {
  name: string;
  goldenIndex: number;
  artifact: string;
  path?: string;
  replacement?: unknown;
  mutatedSha256?: string;
  expectedParity: "accepted" | "rejected";
}
interface ClientDeathGolden {
  name: string;
  priorState: "Armed" | "Held" | "ReleaseAuthorized" | "DeliveryStarted";
  deathEnvelopeBase64: string;
  freshnessLeaseEnvelopeBase64: string;
  deathProofBase64: string;
  deathSigningPreimageSha256: string;
}
interface ClientDeathAdverse {
  name: string;
  goldenIndex: number;
  artifact: string;
  path?: string;
  replacement?: unknown;
  mutatedSha256?: string;
  expectedParity: "accepted" | "rejected";
}
interface ClientReplacementGolden {
  name: string;
  replacementEnvelopeBase64: string;
  oldClientDeathEnvelopeBase64: string;
  oldClientDeathFreshnessLeaseEnvelopeBase64: string;
  freshnessLeaseEnvelopeBase64: string;
  replacementSigningPreimageSha256: string;
}
interface Corpus {
  schemaVersion: string;
  keyring: TrustedEd25519Keyring;
  goldens: Golden[];
  adverse: Adverse[];
  clientDeaths: ClientDeathGolden[];
  clientDeathAdverse: ClientDeathAdverse[];
  clientReplacements: ClientReplacementGolden[];
  clientReplacementAdverse: ClientDeathAdverse[];
  embeddedCanonicalVectors: Array<{ name: string; bytesBase64: string; sha256: string; expected: "accepted" }>;
  embeddedStringVectors: Array<{ name: string; bytesBase64: string; sha256: string; expected: "accepted" | "rejected"; errorKind: "high" | "low" | null }>;
}

const corpus = (await Bun.file(new URL("../../fixtures/chaos-wire/aimock-authority.v2.json", import.meta.url)).json()) as Corpus;
const roots: string[] = [];
afterAll(() => { for (const root of roots) rmSync(root, { recursive: true, force: true }); });
const fromBase64 = (value: string): Buffer => Buffer.from(value, "base64");
const digest = (bytes: Uint8Array): string => createHash("sha256").update(bytes).digest("hex");
const canonicalBytes = (value: unknown): Buffer => Buffer.from(canonicalAuthorityJson(value));
const keyIds = { controller: "controller-fixture", admission: "admission-fixture", witness: "witness-fixture", witnessOther: "witness-other", aimock: "aimock-fixture", other: "aimock-other" } as const;
const seeds = { controller: 11, admission: 12, witness: 13, witnessOther: 16, aimock: 14, other: 15 } as const;
type KeyName = keyof typeof seeds;
const privateKeys = Object.fromEntries(Object.entries(seeds).map(([name, byte]) => [name, createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, byte)]), format: "der", type: "pkcs8" })])) as Record<KeyName, ReturnType<typeof createPrivateKey>>;

function decodeEnvelope(bytes: Uint8Array): SignedControlEnvelope {
  return JSON.parse(Buffer.from(bytes).toString("utf8")) as SignedControlEnvelope;
}
function decodePayload(envelopeBytes: Uint8Array): Record<string, unknown> {
  const envelope = decodeEnvelope(envelopeBytes);
  return JSON.parse(Buffer.from(envelope.payloadBase64, "base64").toString("utf8")) as Record<string, unknown>;
}
function signPayload(payloadType: SignedControlEnvelope["payloadType"], payload: unknown, keyName: KeyName): Buffer {
  return signRawPayload(payloadType, canonicalBytes(payload), keyName);
}
function signRawPayload(payloadType: SignedControlEnvelope["payloadType"], payloadBytes: Uint8Array, keyName: KeyName): Buffer {
  const envelope: SignedControlEnvelope = {
    schemaVersion: "chaos.signed-control-envelope/v2",
    protocolVersion: 2,
    payloadType,
    payloadBase64: Buffer.from(payloadBytes).toString("base64"),
    payloadSha256: digest(payloadBytes),
    keyId: keyIds[keyName],
    signatureBase64: "",
  };
  envelope.signatureBase64 = sign(null, signedEnvelopePreimage(envelope, payloadBytes), privateKeys[keyName]).toString("base64");
  return canonicalBytes(envelope);
}
function replaceJsonString(bytes: Uint8Array, original: string, escapedSurrogate: "\\ud800" | "\\udc00"): Buffer {
  const text = Buffer.from(bytes).toString("utf8");
  const needle = JSON.stringify(original);
  const index = text.indexOf(needle);
  if (index < 0 || text.indexOf(needle, index + needle.length) >= 0) throw new Error(`surrogate fixture target must occur exactly once: ${original}`);
  return Buffer.from(`${text.slice(0, index)}"${escapedSurrogate}"${text.slice(index + needle.length)}`);
}

function addEscapedSurrogateObjectKey(bytes: Uint8Array, escapedSurrogate: "\\ud800" | "\\udc00"): Buffer {
  const text = Buffer.from(bytes).toString("utf8");
  if (!text.endsWith("}")) throw new Error("surrogate object-key fixture requires an object payload");
  return Buffer.from(`${text.slice(0, -1)},"${escapedSurrogate}":"forbidden"}`);
}

function replaceRawNumber(bytes: Buffer, field: string, lexeme: string): Buffer {
  const text = bytes.toString("utf8");
  const pattern = new RegExp(`("${field}":)-?(?:0|[1-9][0-9]*)`);
  if (!pattern.test(text)) throw new Error(`fixture number field ${field} is absent`);
  return Buffer.from(text.replace(pattern, `$1${lexeme}`));
}

function mutateCurrent(value: unknown): unknown {
  if (value === null) return "f".repeat(64);
  if (typeof value === "number") return value + 1;
  if (typeof value === "string") {
    if (/^[a-f0-9]{64}$/.test(value)) return `${value[0] === "a" ? "b" : "a"}${value.slice(1)}`;
    if (/^(?:0|[1-9][0-9]*)$/.test(value)) return String(BigInt(value) + 1n);
    return `${value}-mutated`;
  }
  throw new Error("fixture mutation path must end at a scalar");
}
function mutatePath(root: Record<string, unknown>, path: string, replacement?: unknown): void {
  const segments = path.split(".");
  let current: Record<string, unknown> = root;
  for (const segment of segments.slice(0, -1)) {
    const child = current[segment];
    if (child === null || typeof child !== "object" || Array.isArray(child)) throw new Error(`invalid mutation path ${path}`);
    current = child as Record<string, unknown>;
  }
  const last = segments.at(-1)!;
  current[last] = replacement === undefined ? mutateCurrent(current[last]) : structuredClone(replacement);
}
function removePath(root: Record<string, unknown>, path: string): void {
  const segments = path.split(".");
  let current = root;
  for (const segment of segments.slice(0, -1)) current = current[segment] as Record<string, unknown>;
  delete current[segments.at(-1)!];
}
function bytesFor(golden: Golden) {
  return {
    action: fromBase64(golden.actionEnvelopeBase64),
    control: fromBase64(golden.controlRequestBase64),
    witness: fromBase64(golden.witnessEnvelopeBase64),
    freshness: fromBase64(golden.freshnessLeaseEnvelopeBase64),
    bundle: fromBase64(golden.commandBundleBase64),
    record: fromBase64(golden.commandRecordBase64),
    result: fromBase64(golden.persistedResultBase64),
    attestation: fromBase64(golden.attestationEnvelopeBase64),
  };
}
function applyAdverse(vector: Adverse): { bytes: ReturnType<typeof bytesFor>; keyring: TrustedEd25519Keyring } {
  const original = bytesFor(corpus.goldens[vector.goldenIndex]!);
  const changed = { ...original };
  const keyring: Record<string, TrustedEd25519Key> = structuredClone(corpus.keyring);
  const mutatePayload = (source: Buffer, type: SignedControlEnvelope["payloadType"], key: KeyName): Buffer => {
    const payload = decodePayload(source);
    mutatePath(payload, vector.path!, vector.replacement);
    return signPayload(type, payload, key);
  };
  if (vector.artifact === "actionPayload") changed.action = mutatePayload(original.action, "action-identity", "controller");
  else if (vector.artifact === "freshnessPayload") changed.freshness = mutatePayload(original.freshness, "aimock-freshness-lease", "admission");
  else if (vector.artifact === "witnessPayload") changed.witness = mutatePayload(original.witness, "aimock-witness", "witness");
  else if (vector.artifact === "attestationPayload") changed.attestation = mutatePayload(original.attestation, "receiver-attestation", "aimock");
  else if (vector.artifact.startsWith("rawNumber")) {
    const lexeme = String(vector.replacement);
    if (vector.artifact === "rawNumberMatcher" || vector.artifact === "rawNumberResponseScript") {
      const control = JSON.parse(original.control.toString("utf8")) as Record<string, unknown>;
      const armSpec = control.armSpec as Record<string, unknown>;
      const base64Field = vector.artifact === "rawNumberMatcher" ? "matcherBytesBase64" : "responseScriptBytesBase64";
      const digestField = vector.artifact === "rawNumberMatcher" ? "matcherSha256" : "responseScriptSha256";
      const embedded = Buffer.from(String(armSpec[base64Field]), "base64");
      const raw = vector.artifact === "rawNumberMatcher"
        ? Buffer.from(`${embedded.toString("utf8").slice(0, -1)},"numberProbe":${lexeme}}`)
        : replaceRawNumber(embedded, "delayMs", lexeme);
      armSpec[base64Field] = raw.toString("base64");
      armSpec[digestField] = digest(raw);
      changed.control = canonicalBytes(control);
    } else if (vector.artifact === "rawNumberControl") changed.control = replaceRawNumber(original.control, "commandOrdinal", lexeme);
    else if (vector.artifact === "rawNumberBundle") changed.bundle = replaceRawNumber(original.bundle, "commandOrdinal", lexeme);
    else if (vector.artifact === "rawNumberCommandRecord") changed.record = replaceRawNumber(original.record, "commandOrdinal", lexeme);
    else changed.result = replaceRawNumber(original.result, "episode", lexeme);
  }
  else if (["controlRequest", "commandBundle", "commandRecord", "persistedResult"].includes(vector.artifact)) {
    const field = vector.artifact === "controlRequest" ? "control" : vector.artifact === "commandBundle" ? "bundle" : vector.artifact === "commandRecord" ? "record" : "result";
    const value = JSON.parse(original[field].toString("utf8")) as Record<string, unknown>;
    mutatePath(value, vector.path!, vector.replacement);
    changed[field] = canonicalBytes(value);
  } else if (vector.artifact === "nullArmSpec") {
    const value = JSON.parse(original.control.toString("utf8")) as Record<string, unknown>;
    value.armSpec = null;
    changed.control = canonicalBytes(value);
  } else if (vector.artifact === "oversizedControlRequest") {
    changed.control = Buffer.alloc(1024 * 1024 + 1, 0x20);
  } else if (vector.artifact === "oversizedCommandBundle") {
    changed.bundle = Buffer.alloc(10 * 1024 * 1024 + 1, 0x20);
  } else if (vector.artifact === "oversizedMatcherBytes") {
    const value = JSON.parse(original.control.toString("utf8")) as Record<string, unknown>;
    const armSpec = value.armSpec as Record<string, unknown>;
    const oversized = Buffer.alloc(128 * 1024 + 1, 0x20);
    armSpec.matcherBytesBase64 = oversized.toString("base64");
    armSpec.matcherSha256 = digest(oversized);
    changed.control = canonicalBytes(value);
  } else if (["actionWrapper", "freshnessWrapper", "witnessWrapper", "attestationWrapper"].includes(vector.artifact)) {
    const field = vector.artifact === "actionWrapper" ? "action" : vector.artifact === "freshnessWrapper" ? "freshness" : vector.artifact === "witnessWrapper" ? "witness" : "attestation";
    changed[field] = Buffer.concat([original[field], Buffer.from("\n")]);
  } else if (vector.artifact === "v1CommandRecord") {
    const value = JSON.parse(original.record.toString("utf8")) as Record<string, unknown>;
    value.schemaVersion = "chaos.aimock-command-record/v1";
    changed.record = canonicalBytes(value);
  } else if (vector.artifact === "v1ActionPayload") {
    const payload = decodePayload(original.action); payload.schemaVersion = "chaos.action-identity/v1";
    changed.action = signPayload("action-identity", payload, "controller");
  } else if (vector.artifact === "v1AttestationPayload") {
    const payload = decodePayload(original.attestation); payload.schemaVersion = "chaos.receiver-attestation/v1";
    changed.attestation = signPayload("receiver-attestation", payload, "aimock");
  } else if (vector.artifact === "wrongActionSigner") changed.action = signPayload("action-identity", decodePayload(original.action), "aimock");
  else if (vector.artifact === "wrongFreshnessSigner") changed.freshness = signPayload("aimock-freshness-lease", decodePayload(original.freshness), "controller");
  else if (vector.artifact === "wrongWitnessSigner") changed.witness = signPayload("aimock-witness", decodePayload(original.witness), "controller");
  else if (vector.artifact === "wrongAttestationSigner") changed.attestation = signPayload("receiver-attestation", decodePayload(original.attestation), "other");
  else if (vector.artifact === "weakPublicKey") keyring[keyIds.controller] = { role: "controller", publicKeyBase64: Buffer.alloc(32).toString("base64") };
  else if (vector.artifact === "smallOrderPublicKey") { const small = Buffer.alloc(32); small[0] = 1; keyring[keyIds.controller] = { role: "controller", publicKeyBase64: small.toString("base64") }; }
  else if (vector.artifact === "smallOrderSignatureR") { const envelope = decodeEnvelope(original.action); const signature = Buffer.from(envelope.signatureBase64, "base64"); signature.fill(0, 0, 32); signature[0] = 1; envelope.signatureBase64 = signature.toString("base64"); changed.action = canonicalBytes(envelope); }
  else if (vector.artifact === "oversizedPayload") changed.action = signRawPayload("action-identity", Buffer.alloc(1024 * 1024 + 1, 0x20), "controller");
  else if (vector.artifact.startsWith("surrogateHigh") || vector.artifact.startsWith("surrogateLow")) {
    const escaped = vector.artifact.startsWith("surrogateHigh") ? "\\ud800" : "\\udc00";
    if (vector.artifact.endsWith("Wrapper")) changed.action = replaceJsonString(original.action, keyIds.controller, escaped);
    else if (vector.artifact.endsWith("ActionPayload")) changed.action = signRawPayload("action-identity", replaceJsonString(Buffer.from(decodeEnvelope(original.action).payloadBase64, "base64"), "aimock-action-ReleaseLatch", escaped), "controller");
    else if (vector.artifact.endsWith("ObjectKey")) changed.action = signRawPayload("action-identity", addEscapedSurrogateObjectKey(Buffer.from(decodeEnvelope(original.action).payloadBase64, "base64"), escaped), "controller");
    else if (vector.artifact.endsWith("Control")) changed.control = replaceJsonString(original.control, "aimock-action-ReleaseLatch", escaped);
    else if (vector.artifact.endsWith("Witness")) changed.witness = signRawPayload("aimock-witness", replaceJsonString(Buffer.from(decodeEnvelope(original.witness).payloadBase64, "base64"), "host-witness-1", escaped), "witness");
    else if (vector.artifact.endsWith("Command")) changed.record = replaceJsonString(original.record, "7777777777777777777777777777777777777777777777777777777777777779", escaped);
    else changed.result = replaceJsonString(original.result, "aimock-action-ReleaseLatch", escaped);
  }
  else throw new Error(`unknown adverse artifact ${vector.artifact}`);
  return { bytes: changed, keyring };
}
function clientDeathBytes(golden: ClientDeathGolden) {
  return {
    death: fromBase64(golden.deathEnvelopeBase64),
    freshness: fromBase64(golden.freshnessLeaseEnvelopeBase64),
    proof: fromBase64(golden.deathProofBase64),
  };
}
function applyClientDeathAdverse(vector: ClientDeathAdverse) {
  const original = clientDeathBytes(corpus.clientDeaths[vector.goldenIndex]!);
  const changed = { ...original };
  const keyring: Record<string, TrustedEd25519Key> = structuredClone(corpus.keyring);
  if (vector.artifact === "deathPayload" || vector.artifact === "removeDeathPayload") {
    const payload = decodePayload(original.death);
    if (vector.artifact === "removeDeathPayload") removePath(payload, vector.path!);
    else mutatePath(payload, vector.path!, vector.replacement);
    changed.death = signPayload("aimock-client-death", payload, "witness");
  } else if (vector.artifact === "rawNumberDeathProof") {
    const payload = decodePayload(original.death);
    changed.proof = replaceRawNumber(original.proof, "attemptOrdinal", String(vector.replacement));
    payload.deathProofBase64 = changed.proof.toString("base64");
    payload.deathProofSha256 = digest(changed.proof);
    changed.death = signPayload("aimock-client-death", payload, "witness");
  } else if (vector.artifact === "deathProofBytes") {
    const proof = JSON.parse(original.proof.toString("utf8")) as Record<string, unknown>;
    proof.deathOutcome = "pid_reused";
    changed.proof = canonicalBytes(proof);
    const payload = decodePayload(original.death);
    payload.deathProofBase64 = changed.proof.toString("base64");
    changed.death = signPayload("aimock-client-death", payload, "witness");
  } else if (vector.artifact === "oversizedDeathProof") {
    const payload = decodePayload(original.death);
    const oversized = Buffer.alloc(256 * 1024 + 1, 0x20);
    payload.deathProofBase64 = oversized.toString("base64");
    payload.deathProofSha256 = digest(oversized);
    changed.death = signPayload("aimock-client-death", payload, "witness");
  } else if (vector.artifact === "nullDeathProvider") {
    const payload = decodePayload(original.death);
    payload.providerRequestIdentitySha256 = null;
    changed.death = signPayload("aimock-client-death", payload, "witness");
  } else if (vector.artifact === "wrongDeathSigner") {
    changed.death = signPayload("aimock-client-death", decodePayload(original.death), "controller");
  } else if (vector.artifact === "deathWrapper") {
    changed.death = Buffer.concat([original.death, Buffer.from("\n")]);
  } else {
    throw new Error(`unknown client-death adverse artifact ${vector.artifact}`);
  }
  return { bytes: changed, keyring };
}
function validateClientDeath(bytes: ReturnType<typeof clientDeathBytes>, keyring: TrustedEd25519Keyring) {
  return validateChaosAimockClientDeathForParity(bytes.death, bytes.freshness, keyring);
}
function clientReplacementBytes(golden: ClientReplacementGolden) {
  return {
    replacement: fromBase64(golden.replacementEnvelopeBase64),
    oldDeath: fromBase64(golden.oldClientDeathEnvelopeBase64),
    oldDeathFreshness: fromBase64(golden.oldClientDeathFreshnessLeaseEnvelopeBase64),
    freshness: fromBase64(golden.freshnessLeaseEnvelopeBase64),
  };
}
function validateClientReplacement(bytes: ReturnType<typeof clientReplacementBytes>, keyring: TrustedEd25519Keyring) {
  return validateChaosAimockClientReplacementForParity(bytes.replacement, bytes.oldDeath, bytes.oldDeathFreshness, bytes.freshness, keyring);
}
function applyClientReplacementAdverse(vector: ClientDeathAdverse) {
  const original = clientReplacementBytes(corpus.clientReplacements[vector.goldenIndex]!);
  const changed = { ...original };
  const keyring: Record<string, TrustedEd25519Key> = structuredClone(corpus.keyring);
  if (vector.artifact === "rawNumberLinkedDeathProof") {
    const oldDeathPayload = decodePayload(original.oldDeath);
    const proof = Buffer.from(String(oldDeathPayload.deathProofBase64), "base64");
    const rawProof = replaceRawNumber(proof, "attemptOrdinal", String(vector.replacement));
    oldDeathPayload.deathProofBase64 = rawProof.toString("base64");
    oldDeathPayload.deathProofSha256 = digest(rawProof);
    changed.oldDeath = signPayload("aimock-client-death", oldDeathPayload, "witness");
    return { bytes: changed, keyring };
  }
  if (!["replacementPayload", "replacementPayloadUnsignedMutation"].includes(vector.artifact)) throw new Error(`unknown client-replacement adverse artifact ${vector.artifact}`);
  const payload = decodePayload(original.replacement);
  mutatePath(payload, vector.path!, vector.replacement);
  if (vector.artifact === "replacementPayload") changed.replacement = signPayload("aimock-client-replacement", payload, "witness");
  else {
    const envelope = decodeEnvelope(original.replacement);
    const payloadBytes = canonicalBytes(payload);
    envelope.payloadBase64 = payloadBytes.toString("base64");
    envelope.payloadSha256 = digest(payloadBytes);
    changed.replacement = canonicalBytes(envelope);
  }
  return { bytes: changed, keyring };
}
function validateAll(bytes: ReturnType<typeof bytesFor>, keyring: TrustedEd25519Keyring) {
  const action = validateChaosAimockActionForParity(bytes.action, bytes.control, bytes.witness, bytes.freshness, keyring);
  const attestation = validateChaosAimockReceiverAttestationForParity(action, bytes.attestation, bytes.bundle, bytes.record, bytes.result, keyring);
  return { action, attestation };
}

describe("production chaos-aimock v2 authority foundation", () => {
  test("shared real signatures validate Arm, Release, Abort and stable registered preimages", () => {
    expect(corpus.schemaVersion).toBe("chaos.aimock-authority-corpus/v7");
    expect(corpus.goldens.map(golden => golden.operation)).toEqual(["ArmLatch", "ReleaseLatch", "AbortLatch", "ArmLatch", "AbortLatch", "AbortLatch"]);
    for (const golden of corpus.goldens) {
      const bytes = bytesFor(golden);
      const { action, attestation } = validateAll(bytes, corpus.keyring);
      const actionState = inspectValidatedChaosAimockActionForParity(action);
      const attestationState = inspectValidatedChaosAimockReceiverAttestationForParity(attestation);
      expect(actionState.signingPreimageSha256).toBe(golden.actionSigningPreimageSha256);
      expect(attestationState.signingPreimageSha256).toBe(golden.attestationSigningPreimageSha256);
      expect(digest(chaosAimockSigningPreimage(decodeEnvelope(bytes.witness), Buffer.from(decodeEnvelope(bytes.witness).payloadBase64, "base64")))).toBe(golden.witnessSigningPreimageSha256);
      expect(digest(chaosAimockSigningPreimage(decodeEnvelope(bytes.freshness), Buffer.from(decodeEnvelope(bytes.freshness).payloadBase64, "base64")))).toBe(golden.freshnessSigningPreimageSha256);
      expect(validateChaosAimockWitnessPayload(decodePayload(bytes.witness)).schemaVersion).toBe("chaos.aimock-witness/v2");
      const freshnessLease = validateChaosAimockFreshnessLeasePayload(decodePayload(bytes.freshness));
      const commandRecord = JSON.parse(bytes.record.toString("utf8")) as Record<string, unknown>;
      expect(actionState.payload.freshness.persistedHeadPosition).toEqual(freshnessLease.persistedHeadPosition);
      expect(commandRecord.freshnessLeaseEnvelopeSha256).toBe(actionState.payload.freshness.leaseEnvelopeSha256);
      expect(validateActionIdentityPayloadV2(actionState.payload)).toEqual(actionState.payload);
      expect(validateReceiverAttestationPayloadV2(attestationState.payload)).toEqual(attestationState.payload);
      const controlRequest = JSON.parse(bytes.control.toString("utf8")) as Record<string, unknown>;
      expect(validateVersionedDocument(controlRequest, "chaos.aimock-control-request/v2")).toEqual(controlRequest);
      const commandBundle = JSON.parse(bytes.bundle.toString("utf8")) as Record<string, unknown>;
      expect(validateVersionedDocument(commandBundle, "chaos.aimock-command-bundle/v2")).toEqual(commandBundle);
      expect(commandBundle).not.toHaveProperty("commandBundleSha256");
      expect(commandBundle).not.toHaveProperty("committedJournal");
      expect(commandRecord.schemaVersion).toBe("chaos.aimock-command-record/v2");
      expect(commandRecord.commandBundleSha256).toBe(digest(bytes.bundle));
      for (const position of [actionState.payload.expectedPriorJournal, attestationState.payload.priorJournal, attestationState.payload.committedJournal, controlRequest.expectedPriorJournal, commandRecord.priorJournal, commandRecord.committedJournal]) {
        expect((position as Record<string, unknown>).journalId).toBe(CHAOS_AIMOCK_EPISODE_JOURNAL_ID);
      }
      if (golden.operation === "ArmLatch") expect(controlRequest.armSpec).not.toBeNull();
      else expect(controlRequest.armSpec).toBeNull();
      if (golden.name === "unicode") expect(actionState.payload.actionId).toBe("aimock-action-valid-😀-𝄞");
    }
  });

  test("shared canonicalization uses UTF-16 code-unit ordering for non-BMP object keys", () => {
    const vector = corpus.embeddedCanonicalVectors[0]!;
    const bytes = fromBase64(vector.bytesBase64);
    const parsed = JSON.parse(bytes.toString("utf8")) as Record<string, unknown>;
    expect(bytes.toString("utf8")).toBe('{"😀":2,"":1}');
    expect(canonicalAuthorityJson(parsed)).toBe(bytes.toString("utf8"));
    expect(digest(bytes)).toBe(vector.sha256);
  });

  test("shared raw JSON vectors reject lone surrogates without misreading valid pairs or escaped literals", () => {
    expect(corpus.embeddedStringVectors.map(vector => vector.name)).toEqual([
      "lone-high-surrogate",
      "lone-low-surrogate",
      "broken-surrogate-pair",
      "valid-surrogate-pair",
      "escaped-surrogate-literal",
    ]);
    for (const vector of corpus.embeddedStringVectors) {
      const bytes = fromBase64(vector.bytesBase64);
      expect(digest(bytes)).toBe(vector.sha256);
      if (vector.expected === "accepted") expect(() => validateAuthorityRawJsonLexemesForParity(bytes), vector.name).not.toThrow();
      else expect(() => validateAuthorityRawJsonLexemesForParity(bytes), vector.name).toThrow(new RegExp(`unpaired ${vector.errorKind} UTF-16 surrogate`));
    }
  });

  test("every shared adverse vector has the declared parity outcome", () => {
    expect(corpus.adverse.length).toBe(353);
    const names = corpus.adverse.map(vector => vector.name);
    const malformedPositionVectors = corpus.adverse.filter(vector => vector.name.startsWith("mandatory-position-u64-"));
    expect(malformedPositionVectors).toHaveLength(20);
    expect([...new Set(malformedPositionVectors.map(vector => vector.replacement))].sort()).toEqual([" 1", "+1", "-1", "01", "18446744073709551616"].sort());
    for (const required of [
      "mandatory-command-chain-v1-record",
      "mandatory-command-chain-wrong-journal-id",
      "mandatory-command-chain-wrong-t1-position",
      "mandatory-command-chain-bundle-self-digest",
      "mandatory-command-chain-bundle-future-position",
    ]) expect(names).toContain(required);
    for (const vector of corpus.adverse) {
      const { bytes, keyring } = applyAdverse(vector);
      if (vector.mutatedSha256 !== undefined) {
        const target = vector.artifact === "rawNumberBundle" ? bytes.bundle
          : vector.artifact === "rawNumberCommandRecord" ? bytes.record
            : vector.artifact === "rawNumberPersistedResult" ? bytes.result
              : bytes.control;
        expect(digest(target), vector.name).toBe(vector.mutatedSha256);
      }
      if (vector.expectedParity === "accepted") expect(() => validateAll(bytes, keyring), vector.name).not.toThrow();
      else if (vector.artifact.startsWith("rawNumber")) expect(() => validateAll(bytes, keyring), vector.name).toThrow(/number|integer/);
      else if (vector.artifact.startsWith("surrogate")) {
        try {
          validateAll(bytes, keyring);
          throw new Error("surrogate vector unexpectedly validated");
        } catch (error) {
          const message = error instanceof Error ? error.message : String(error);
          expect(message, vector.name).toMatch(/unpaired (?:high|low) UTF-16 surrogate/);
        }
      }
      else expect(() => validateAll(bytes, keyring), vector.name).toThrow();
    }
  }, 120_000);

  test("shared enrolled client-death facts validate Armed, Held, ReleaseAuthorized, and DeliveryStarted positions", () => {
    expect(corpus.clientDeaths.map(golden => golden.priorState)).toEqual(["Armed", "Held", "DeliveryStarted", "ReleaseAuthorized"]);
    const armBoundClient = ((JSON.parse(bytesFor(corpus.goldens[0]!).control.toString("utf8")) as Record<string, unknown>).armSpec as Record<string, unknown>).boundClient;
    for (const golden of corpus.clientDeaths) {
      const bytes = clientDeathBytes(golden);
      const validated = validateClientDeath(bytes, corpus.keyring);
      const state = inspectValidatedChaosAimockClientDeathForParity(validated);
      expect(state.payload.expectedPriorJournal.episodeState).toBe(golden.priorState);
      expect(state.payload.expectedPriorJournal.journalId).toBe(CHAOS_AIMOCK_EPISODE_JOURNAL_ID);
      if (golden.priorState === "Armed") {
        const proof = JSON.parse(Buffer.from(state.deathProofBytes).toString("utf8")) as Record<string, unknown>;
        expect(proof.attemptOrdinal).toBe(0);
        expect(proof.attemptIdentity).toBeNull();
        expect(proof.handlerIdentity).toBeNull();
        expect(proof.providerRequestIdentitySha256).toBeNull();
        expect(state.payload.attemptOrdinal).toBe(0);
        expect(state.payload.attemptIdentity).toBeNull();
        expect(state.payload.handlerIdentity).toBeNull();
        expect(state.payload.providerRequestIdentitySha256).toBeNull();
        expect(state.payload.boundClient as unknown).toEqual(armBoundClient);
      } else {
        expect(state.payload.attemptOrdinal).toBeGreaterThan(0);
        expect(state.payload.attemptIdentity).not.toBeNull();
        expect(state.payload.handlerIdentity).not.toBeNull();
        expect(state.payload.providerRequestIdentitySha256).not.toBeNull();
      }
      expect(state.payload.boundClient.clientBindingId).toBe("broca-arm-binding-1");
      expect("executable" in state.payload.boundClient.processIdentity).toBe(false);
      if (golden.priorState === "DeliveryStarted") expect(state.payload.boundClient.clientIncarnation).toBe("broca-client-incarnation-22-😀-𝄞");
      expect(state.deathProofBytes).toEqual(bytes.proof);
      expect(state.signingPreimageSha256).toBe(golden.deathSigningPreimageSha256);
      expect(validateChaosAimockClientDeathPayload(state.payload)).toEqual(state.payload);
      expect("nonce" in state.payload).toBe(false);
      expect("commandOrdinal" in state.payload).toBe(false);
      expect(digest(chaosAimockSigningPreimage(decodeEnvelope(bytes.death), Buffer.from(decodeEnvelope(bytes.death).payloadBase64, "base64")))).toBe(golden.deathSigningPreimageSha256);
      const duplicate = validateClientDeath(bytes, corpus.keyring);
      expect(areExactChaosAimockClientDeathParityBytesEqual(validated, duplicate)).toBe(true);
    }
  });

  test("every shared client-death mutation rejects while holding the signer role and unrelated fields constant", () => {
    expect(corpus.clientDeathAdverse.length).toBe(67);
    for (const vector of corpus.clientDeathAdverse) {
      const { bytes, keyring } = applyClientDeathAdverse(vector);
      if (vector.mutatedSha256 !== undefined) expect(digest(bytes.proof), vector.name).toBe(vector.mutatedSha256);
      if (vector.artifact === "rawNumberDeathProof") expect(() => validateClientDeath(bytes, keyring), vector.name).toThrow(/number|integer/);
      else expect(() => validateClientDeath(bytes, keyring), vector.name).toThrow();
    }
  });

  test("shared client replacements encode exactly the two legal death/release chronologies", () => {
    expect(corpus.clientReplacements.map(golden => golden.name)).toEqual(["death-before-release", "death-after-release"]);
    for (const golden of corpus.clientReplacements) {
      const bytes = clientReplacementBytes(golden);
      const validated = validateClientReplacement(bytes, corpus.keyring);
      const state = inspectValidatedChaosAimockClientReplacementForParity(validated);
      const oldDeath = decodePayload(bytes.oldDeath);
      const prior = oldDeath.expectedPriorJournal as Record<string, unknown>;
      const committed = state.payload.oldDeathCommittedJournal;
      expect(committed.sequence).toBe(Number(prior.sequence) + 1);
      expect(committed.startOffset).toBe(String(prior.endOffset));
      expect(String(committed.episodeState)).toBe(String(prior.episodeState));
      expect(committed.frameDigest).not.toBe(prior.frameDigest);
      expect(committed.headDigest).not.toBe(prior.headDigest);
      expect(committed.frameDigest).not.toBe(committed.headDigest);
      if (golden.name === "death-before-release") {
        expect(prior.episodeState).toBe("Held");
        expect(state.payload.expectedPriorJournal.sequence).toBe(committed.sequence + 1);
        expect(state.payload.expectedPriorJournal.startOffset).toBe(committed.endOffset);
        expect(state.payload.expectedPriorJournal.episodeState).toBe("ReleaseAuthorized");
      } else {
        expect(prior.episodeState).toBe("ReleaseAuthorized");
        expect(state.payload.expectedPriorJournal).toEqual(committed);
      }
      expect(state.payload.expectedPriorJournal.journalId).toBe(CHAOS_AIMOCK_EPISODE_JOURNAL_ID);
      expect(state.payload.oldAttemptOrdinal).toBe(1);
      expect(state.payload.replacementAttemptOrdinal).toBe(2);
      expect(state.payload.clientBindingId).toBe(state.payload.oldBoundClient.clientBindingId);
      expect(state.payload.clientBindingId).toBe(state.payload.newBoundClient.clientBindingId);
      expect(state.payload.oldBoundClient.clientIncarnation).not.toBe(state.payload.newBoundClient.clientIncarnation);
      expect(state.payload.oldBoundClient.processIdentity).not.toEqual(state.payload.newBoundClient.processIdentity);
      expect(state.signingPreimageSha256).toBe(golden.replacementSigningPreimageSha256);
      expect(validateChaosAimockClientReplacementPayload(state.payload)).toEqual(state.payload);
      expect("nonce" in state.payload).toBe(false);
      expect("commandOrdinal" in state.payload).toBe(false);
      const duplicate = validateClientReplacement(bytes, corpus.keyring);
      expect(areExactChaosAimockClientReplacementParityBytesEqual(validated, duplicate)).toBe(true);
    }
  });

  test("every shared client-replacement mutation rejects while retaining the enrolled host-witness role", () => {
    expect(corpus.clientReplacementAdverse).toHaveLength(46);
    for (const vector of corpus.clientReplacementAdverse) {
      const { bytes, keyring } = applyClientReplacementAdverse(vector);
      if (vector.mutatedSha256 !== undefined) {
        const proof = Buffer.from(String(decodePayload(bytes.oldDeath).deathProofBase64), "base64");
        expect(digest(proof), vector.name).toBe(vector.mutatedSha256);
      }
      if (vector.artifact === "rawNumberLinkedDeathProof") expect(() => validateClientReplacement(bytes, keyring), vector.name).toThrow(/number|integer/);
      else expect(() => validateClientReplacement(bytes, keyring), vector.name).toThrow();
    }
  });

  test("exact duplicate replay returns the original bytes and does not invent an append or attestation", () => {
    const bytes = bytesFor(corpus.goldens[1]!);
    const first = validateAll(bytes, corpus.keyring);
    const replay = validateAll(bytes, corpus.keyring);
    expect(areExactChaosAimockActionParityBytesEqual(first.action, replay.action)).toBe(true);
    expect(areExactChaosAimockReceiverAttestationParityBytesEqual(first.attestation, replay.attestation)).toBe(true);
    expect(inspectValidatedChaosAimockReceiverAttestationForParity(replay.attestation).payload.committedJournal)
      .toEqual(inspectValidatedChaosAimockReceiverAttestationForParity(first.attestation).payload.committedJournal);
    const distinct = validateAll(bytesFor(corpus.goldens[0]!), corpus.keyring);
    expect(areExactChaosAimockActionParityBytesEqual(first.action, distinct.action)).toBe(false);
    expect(areExactChaosAimockReceiverAttestationParityBytesEqual(first.attestation, distinct.attestation)).toBe(false);
  });

  test("revocationEpoch remains the stable wire spelling for the one normative revocationSequence", async () => {
    const schemaNames = [
      "action-identity.v2.schema.json",
      "aimock-client-death.v1.schema.json",
      "aimock-client-replacement.v1.schema.json",
      "aimock-freshness-lease.v1.schema.json",
      "aimock-witness.v2.schema.json",
      "receiver-attestation.v2.schema.json",
    ];
    for (const name of schemaNames) {
      const text = await Bun.file(new URL(`../../src/chaos/schema/${name}`, import.meta.url)).text();
      expect(text).toContain("revocationSequence");
      expect(text).toContain('"revocationEpoch"');
      expect(text).not.toContain('"revocationSequence":');
    }
  });

  test("bundle to T1 episode frame to command record to attestation remains acyclic", () => {
    const bytes = bytesFor(corpus.goldens[0]!);
    const validated = validateAll(bytes, corpus.keyring);
    const attestation = inspectValidatedChaosAimockReceiverAttestationForParity(validated.attestation).payload;
    const record = JSON.parse(bytes.record.toString("utf8")) as Record<string, unknown>;
    expect(record.committedJournal).toEqual(attestation.committedJournal);
    expect(record.commandBundleSha256).toBe(digest(bytes.bundle));
    expect(digest(bytes.record)).toBe(attestation.commandRecordSha256);
    expect(attestation.committedJournal.frameDigest).not.toBe(attestation.commandRecordSha256);
  });

  test("DurableJournal append positions map exactly and genesis is strict", () => {
    const root = mkdtempSync(join(tmpdir(), "aimock-position-")); roots.push(root);
    const journal = new DurableJournal(join(root, "commands.wal"));
    const append = journal.append("command", { state: "Armed" });
    const mapped = chaosAimockEpisodePositionFromAppendForParity(append, "Armed");
    expect(mapped).toEqual({ journalId: CHAOS_AIMOCK_EPISODE_JOURNAL_ID, fileIdentity: append.position.fileIdentity, sequence: append.position.sequence, startOffset: String(append.position.startOffset), endOffset: String(append.position.endOffset), framedLength: append.position.framedLength, frameDigest: append.position.frameDigest, headDigest: append.position.headDigest, episodeState: "Armed" });
    const forged = structuredClone(append);
    expect(() => chaosAimockEpisodePositionFromAppendForParity(forged, "Armed")).toThrow("not an issued fsync-confirmed result");
    const genesis = chaosAimockEpisodeGenesisPositionForParity(append.position.fileIdentity);
    expect(genesis.sequence).toBe(0); expect(genesis.endOffset).toBe("0"); expect(genesis.headDigest).toBe("0".repeat(64));
    journal.close();
  });

  test("native static context has no volatile accepted set and uses a separate private episode cut", async () => {
    const rust = await Bun.file(new URL("../../native/chaos-wire/src/lib.rs", import.meta.url)).text();
    expect(rust).toContain("pub struct VerifiedChaosAimockCampaignContext");
    expect(rust).toContain("pub struct VerifiedChaosAimockEpisodeCut");
    expect(rust).toContain("assert_send_sync::<VerifiedChaosAimockCampaignContext>()");
    expect(rust).not.toContain("accepted_client_death_attempts");
    expect(rust).not.toContain("client_death_cut");
    expect(rust).not.toContain("RefCell<HashSet");
  });

  test("caller keyrings are parity-only and the production native bridge remains fail-closed", () => {
    const goldenBytes = bytesFor(corpus.goldens[0]!);
    const validated = validateAll(goldenBytes, corpus.keyring);
    const plainLease = validateChaosAimockFreshnessLeasePayload(decodePayload(goldenBytes.freshness));
    expect(Object.isFrozen(plainLease)).toBe(true);
    expect(inspectValidatedChaosAimockActionForParity(validated.action).payload.schemaVersion).toBe("chaos.action-identity/v2");
    const deathBytes = clientDeathBytes(corpus.clientDeaths[0]!);
    const parityDeath = validateClientDeath(deathBytes, corpus.keyring);
    expect(inspectValidatedChaosAimockClientDeathForParity(parityDeath).payload.schemaVersion).toBe("chaos.aimock-client-death/v1");
    expect(() => verifyChaosAimockClientDeathAuthority(undefined as never, undefined as never, undefined as never, deathBytes.death, deathBytes.freshness)).toThrow("unavailable native opaque authority bridge");
    const replacementBytes = clientReplacementBytes(corpus.clientReplacements[0]!);
    const parityReplacement = validateClientReplacement(replacementBytes, corpus.keyring);
    expect(inspectValidatedChaosAimockClientReplacementForParity(parityReplacement).payload.schemaVersion).toBe("chaos.aimock-client-replacement/v1");
    expect(() => verifyChaosAimockClientReplacementAuthority(undefined as never, undefined as never, undefined as never, replacementBytes.replacement, replacementBytes.oldDeath, replacementBytes.oldDeathFreshness, replacementBytes.freshness)).toThrow("unavailable native opaque authority bridge");
    expect(() => loadVerifiedChaosAimockCampaignContext(undefined as never)).toThrow("unavailable native opaque authority bridge");
    expect(() => loadVerifiedChaosAimockCurrentFreshness(undefined as never)).toThrow("unavailable native opaque authority bridge");
    expect(() => loadVerifiedChaosAimockEpisodeCut(undefined as never)).toThrow("unavailable native opaque authority bridge");
    expect(() => loadVerifiedChaosAimockCommittedAppend(undefined as never)).toThrow("unavailable native opaque authority bridge");
  });
});
