import { createHash, createPrivateKey, sign } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, test } from "bun:test";

import { DurableJournal, canonicalJson } from "../../src/chaos/durable.js";
import {
  areExactChaosAimockActionParityBytesEqual,
  areExactChaosAimockClientDeathParityBytesEqual,
  areExactChaosAimockReceiverAttestationParityBytesEqual,
  chaosAimockGenesisPosition,
  chaosAimockPositionFromAppend,
  chaosAimockSigningPreimage,
  inspectValidatedChaosAimockActionForParity,
  inspectValidatedChaosAimockClientDeathForParity,
  inspectValidatedChaosAimockReceiverAttestationForParity,
  loadVerifiedChaosAimockCampaignContext,
  loadVerifiedChaosAimockCommittedAppend,
  loadVerifiedChaosAimockCurrentFreshness,
  signedEnvelopePreimage,
  validateActionIdentityPayloadV2,
  validateChaosAimockActionForParity,
  validateChaosAimockClientDeathForParity,
  validateChaosAimockClientDeathPayload,
  validateChaosAimockFreshnessLeasePayload,
  validateChaosAimockReceiverAttestationForParity,
  validateChaosAimockWitnessPayload,
  validateReceiverAttestationPayloadV2,
  validateVersionedDocument,
  verifyChaosAimockClientDeathAuthority,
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
  expectedParity: "accepted" | "rejected";
  expectedProduction: "accepted" | "rejected";
}
interface ClientDeathGolden {
  name: string;
  priorState: "Held" | "DeliveryStarted";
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
  expectedParity: "accepted" | "rejected";
  expectedProduction: "accepted" | "rejected";
}
interface Corpus {
  schemaVersion: string;
  keyring: TrustedEd25519Keyring;
  goldens: Golden[];
  adverse: Adverse[];
  clientDeaths: ClientDeathGolden[];
  clientDeathAdverse: ClientDeathAdverse[];
}

const corpus = (await Bun.file(new URL("../../fixtures/chaos-wire/aimock-authority.v2.json", import.meta.url)).json()) as Corpus;
const roots: string[] = [];
afterAll(() => { for (const root of roots) rmSync(root, { recursive: true, force: true }); });
const fromBase64 = (value: string): Buffer => Buffer.from(value, "base64");
const digest = (bytes: Uint8Array): string => createHash("sha256").update(bytes).digest("hex");
const canonicalBytes = (value: unknown): Buffer => Buffer.from(canonicalJson(value));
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
  else if (["controlRequest", "commandRecord", "persistedResult"].includes(vector.artifact)) {
    const field = vector.artifact === "controlRequest" ? "control" : vector.artifact === "commandRecord" ? "record" : "result";
    const value = JSON.parse(original[field].toString("utf8")) as Record<string, unknown>;
    mutatePath(value, vector.path!, vector.replacement);
    changed[field] = canonicalBytes(value);
  } else if (vector.artifact === "nullArmSpec") {
    const value = JSON.parse(original.control.toString("utf8")) as Record<string, unknown>;
    value.armSpec = null;
    changed.control = canonicalBytes(value);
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
  else if (!["expiredCurrentFreshness", "callerKeyringCannotMint", "exactDuplicateNoAppend", "staleLocalFreshnessPosition", "wrongOpaqueReceiverContext", "wrongCommittedAppendCapability"].includes(vector.artifact)) throw new Error(`unknown adverse artifact ${vector.artifact}`);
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
function validateAll(bytes: ReturnType<typeof bytesFor>, keyring: TrustedEd25519Keyring) {
  const action = validateChaosAimockActionForParity(bytes.action, bytes.control, bytes.witness, bytes.freshness, keyring);
  const attestation = validateChaosAimockReceiverAttestationForParity(action, bytes.attestation, bytes.record, bytes.result, keyring);
  return { action, attestation };
}

describe("production chaos-aimock v2 authority foundation", () => {
  test("shared real signatures validate Arm, Release, Abort and stable registered preimages", () => {
    expect(corpus.schemaVersion).toBe("chaos.aimock-authority-corpus/v4");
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
      if (golden.operation === "ArmLatch") expect(controlRequest.armSpec).not.toBeNull();
      else expect(controlRequest.armSpec).toBeNull();
      if (golden.name === "unicode") expect(actionState.payload.actionId).toBe("aimock-action-valid-😀-𝄞");
    }
  });

  test("every shared adverse vector has the declared parity outcome", () => {
    expect(corpus.adverse.length).toBe(286);
    for (const vector of corpus.adverse) {
      const { bytes, keyring } = applyAdverse(vector);
      if (vector.expectedParity === "accepted") expect(() => validateAll(bytes, keyring), vector.name).not.toThrow();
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

  test("shared enrolled client-death facts validate Held attempt 1 and DeliveryStarted delivery attempt", () => {
    expect(corpus.clientDeaths.map(golden => golden.priorState)).toEqual(["Held", "DeliveryStarted"]);
    for (const golden of corpus.clientDeaths) {
      const bytes = clientDeathBytes(golden);
      const validated = validateClientDeath(bytes, corpus.keyring);
      const state = inspectValidatedChaosAimockClientDeathForParity(validated);
      expect(state.payload.expectedPriorJournal.episodeState).toBe(golden.priorState);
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
    expect(corpus.clientDeathAdverse.length).toBe(52);
    for (const vector of corpus.clientDeathAdverse) {
      const { bytes, keyring } = applyClientDeathAdverse(vector);
      expect(() => validateClientDeath(bytes, keyring), vector.name).toThrow();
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

  test("nonce-table command artifacts record an already committed state append without self-hashing", () => {
    const bytes = bytesFor(corpus.goldens[0]!);
    const validated = validateAll(bytes, corpus.keyring);
    const attestation = inspectValidatedChaosAimockReceiverAttestationForParity(validated.attestation).payload;
    const record = JSON.parse(bytes.record.toString("utf8")) as Record<string, unknown>;
    expect(record.committedJournal).toEqual(attestation.committedJournal);
    expect(digest(bytes.record)).toBe(attestation.commandRecordSha256);
    expect(attestation.committedJournal.frameDigest).not.toBe(attestation.commandRecordSha256);
  });

  test("DurableJournal append positions map exactly and genesis is strict", () => {
    const root = mkdtempSync(join(tmpdir(), "aimock-position-")); roots.push(root);
    const journal = new DurableJournal(join(root, "commands.wal"));
    const append = journal.append("command", { state: "Armed" });
    const mapped = chaosAimockPositionFromAppend("aimock-command-journal", append, "Armed");
    expect(mapped).toEqual({ journalId: "aimock-command-journal", fileIdentity: append.position.fileIdentity, sequence: append.position.sequence, startOffset: String(append.position.startOffset), endOffset: String(append.position.endOffset), framedLength: append.position.framedLength, frameDigest: append.position.frameDigest, headDigest: append.position.headDigest, episodeState: "Armed" });
    const genesis = chaosAimockGenesisPosition("aimock-command-journal", append.position.fileIdentity);
    expect(genesis.sequence).toBe(0); expect(genesis.endOffset).toBe("0"); expect(genesis.headDigest).toBe("0".repeat(64));
    journal.close();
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
    expect(() => verifyChaosAimockClientDeathAuthority(undefined as never, undefined as never, deathBytes.death, deathBytes.freshness)).toThrow("unavailable native opaque authority bridge");
    expect(() => loadVerifiedChaosAimockCampaignContext(undefined as never)).toThrow("unavailable native opaque authority bridge");
    expect(() => loadVerifiedChaosAimockCurrentFreshness(undefined as never)).toThrow("unavailable native opaque authority bridge");
    expect(() => loadVerifiedChaosAimockCommittedAppend(undefined as never)).toThrow("unavailable native opaque authority bridge");
  });
});
