import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";

import {
  CHAOS_AIMOCK_V3_AUDIT_JOURNAL_ID,
  CHAOS_AIMOCK_V3_AUTHORITY_JOURNAL_ID,
  CHAOS_AIMOCK_V3_COMMAND_JOURNAL_ID,
  CHAOS_AIMOCK_V3_LIMITS,
  canonicalAimockV3Json,
  enforceChaosAimockV3CapForParity,
  futureChaosAimockV3DispatcherAcceptsForTesting,
  inspectCryptographicallyVerifiedAgainstSuppliedKeys,
  parseChaosAimockV3ArtifactForParity,
  parseTestOnlyNormalizedArtifactForParity,
  validateClientDeathCrossJoinsForParity,
  validateCommandFamilyV3ForParity,
  validateTestOnlyNormalizedCommandChainForParity,
  validateTestOnlyNormalizedDeathVectorForParity,
  validateTestOnlyNormalizedNativeFrameVector,
  verifyClientReplacementEligibilityAgainstSuppliedKeys,
  verifySignedControlEnvelopeV3AgainstSuppliedKeys,
  verifyTestOnlyNormalizedReplacementAgainstSuppliedKeys,
  type ChaosAimockV3CapClass,
  type NormalizedStoreAppendReceiptForFixture,
  type SuppliedPublicKeyring,
} from "../../src/chaos/aimock-authority-v3.js";

interface Corpus {
  readonly schemaVersion: string;
  readonly suppliedKeys: SuppliedPublicKeyring;
  readonly deterministicArtifacts: Readonly<Record<string, string>>;
  readonly normalizedCommandChain: Readonly<Record<string, unknown>>;
  readonly deathAttempts: ReadonlyArray<{ readonly attempt: number; readonly outerBytesBase64: string; readonly proofBytesBase64: string }>;
  readonly replacement: { readonly payloadBytesBase64: string; readonly envelopeBytesBase64: string };
  readonly abortCuts: { readonly proofBearingAbortedPayloadBytesBase64: string; readonly crashBeforeTerminalAbandonedPayloadBytesBase64: string };
  readonly rejection: { readonly payloadBytesBase64: string; readonly payloadSha256: string; readonly normalizedFrameBytesBase64: string; readonly normalizedFrameSha256: string; readonly normalizedReceipt: NormalizedStoreAppendReceiptForFixture };
  readonly abandonment: { readonly payloadBytesBase64: string; readonly payloadSha256: string; readonly normalizedFrameBytesBase64: string; readonly normalizedFrameSha256: string; readonly normalizedReceipt: NormalizedStoreAppendReceiptForFixture };
  readonly designBlockedDeferred: readonly string[];
}
const fixturePath = "fixtures/chaos-wire/aimock-authority.v3.normalized.json";
const corpus = JSON.parse(readFileSync(fixturePath, "utf8")) as Corpus;
const decode = (value: string): Buffer => Buffer.from(value, "base64");
const sha = (bytes: Uint8Array): string => createHash("sha256").update(bytes).digest("hex");

function mutate(value: unknown, field: string): unknown {
  if (typeof value === "string") {
    if (/(?:Sha256|Digest)$/.test(field) || ["previousHeadDigest", "payloadSha256", "frameDigest", "headDigest"].includes(field)) return `${value[0] === "a" ? "b" : "a"}${value.slice(1)}`;
    if (field.endsWith("Base64")) return Buffer.from(`mutation-${field}`).toString("base64");
    if (/^(?:sequence|startOffset|endOffset|framedLength|clientHostStart)$/.test(field)) return value === "0" ? "1" : `0${value}`;
    return `${value}-mutated`;
  }
  if (typeof value === "number") return value + 1;
  if (typeof value === "boolean") return !value;
  if (value === null) return "not-null";
  if (Array.isArray(value)) return [...value, { unexpected: true }];
  return { ...(value as Record<string, unknown>), unexpected: true };
}

function clone<T>(value: T): T { return structuredClone(value); }

function normalizedArtifact(name: "P0" | "T1" | "T2" | "T3") {
  return corpus.normalizedCommandChain[name] as { payloadBytesBase64: string; payloadSha256: string; normalizedFrameBytesBase64: string; normalizedFrameSha256: string; normalizedReceipt: NormalizedStoreAppendReceiptForFixture };
}

test("Rust-generated deterministic artifacts are strict and supplied-key verification stays non-authoritative", () => {
  expect([CHAOS_AIMOCK_V3_AUTHORITY_JOURNAL_ID, CHAOS_AIMOCK_V3_COMMAND_JOURNAL_ID, CHAOS_AIMOCK_V3_AUDIT_JOURNAL_ID]).toEqual(["aimock-authority.v1.jsonl", "aimock-commands.v3.jsonl", "aimock-audit.v3.jsonl"]);
  const artifacts = corpus.deterministicArtifacts;
  const action = decode(artifacts.actionIdentityBytesBase64!);
  const actionEnvelope = decode(artifacts.actionEnvelopeBytesBase64!);
  const control = decode(artifacts.controlRequestBytesBase64!);
  const witness = decode(artifacts.witnessPayloadBytesBase64!);
  const witnessEnvelope = decode(artifacts.witnessEnvelopeBytesBase64!);
  const freshness = decode(artifacts.freshnessPayloadBytesBase64!);
  const freshnessEnvelope = decode(artifacts.freshnessEnvelopeBytesBase64!);
  const bundle = decode(artifacts.commandBundleBytesBase64!);
  expect(parseChaosAimockV3ArtifactForParity(action, "chaos.action-identity/v3").schemaVersion).toBe("chaos.action-identity/v3");
  expect(parseChaosAimockV3ArtifactForParity(control, "chaos.aimock-control-request/v3").schemaVersion).toBe("chaos.aimock-control-request/v3");
  expect(parseChaosAimockV3ArtifactForParity(witness, "chaos.aimock-witness/v3").schemaVersion).toBe("chaos.aimock-witness/v3");
  expect(parseChaosAimockV3ArtifactForParity(freshness, "chaos.aimock-freshness-lease/v3").schemaVersion).toBe("chaos.aimock-freshness-lease/v3");
  expect(parseChaosAimockV3ArtifactForParity(bundle, "chaos.aimock-command-bundle/v3").schemaVersion).toBe("chaos.aimock-command-bundle/v3");
  const verified = verifySignedControlEnvelopeV3AgainstSuppliedKeys(actionEnvelope, "chaos.action-identity/v3", corpus.suppliedKeys);
  expect(inspectCryptographicallyVerifiedAgainstSuppliedKeys(verified).schemaVersion).toBe("chaos.action-identity/v3");
  const actionEnvelopeValue = JSON.parse(actionEnvelope.toString("utf8")) as Record<string, unknown>; const actionKeyId = String(actionEnvelopeValue.signerKeyId); const actionKey = corpus.suppliedKeys[actionKeyId]!;
  expect(() => verifySignedControlEnvelopeV3AgainstSuppliedKeys(actionEnvelope, "chaos.action-identity/v3", { ...corpus.suppliedKeys, [actionKeyId]: { ...actionKey, role: "host-witness" } })).toThrow();
  expect(() => verifySignedControlEnvelopeV3AgainstSuppliedKeys(actionEnvelope, "chaos.action-identity/v3", { ...corpus.suppliedKeys, [actionKeyId]: { ...actionKey, spkiSha256: `${actionKey.spkiSha256[0] === "a" ? "b" : "a"}${actionKey.spkiSha256.slice(1)}` } })).toThrow();
  expect(() => verifySignedControlEnvelopeV3AgainstSuppliedKeys(witnessEnvelope, "chaos.aimock-witness/v3", corpus.suppliedKeys)).not.toThrow();
  expect(() => verifySignedControlEnvelopeV3AgainstSuppliedKeys(freshnessEnvelope, "chaos.aimock-freshness-lease/v3", corpus.suppliedKeys)).not.toThrow();
  const source = readFileSync("src/chaos/aimock-authority-v3.ts", "utf8");
  expect(source).not.toContain("ValidatedChaosAimockV3");
  expect(source).not.toContain("publicKeyring");
  expect(source).not.toContain("encodeNativeStoreFrame");
  expect(source).not.toContain("AuthorityContext");
});

test("the checked normalized P0/T1/T2/T3 projection has exact frames and closed receipt flow", () => {
  expect(() => validateTestOnlyNormalizedCommandChainForParity(corpus.normalizedCommandChain, corpus.suppliedKeys)).not.toThrow();
  const chain = corpus.normalizedCommandChain as Record<string, unknown>; const chainP0 = normalizedArtifact("P0"); const chainT1 = normalizedArtifact("T1"); const chainT2 = normalizedArtifact("T2"); const chainT3 = normalizedArtifact("T3");
  expect(() => validateCommandFamilyV3ForParity({ commandBundle: decode(corpus.deterministicArtifacts.commandBundleBytesBase64!), commandApplied: decode(chainT1.payloadBytesBase64), commandPrepared: decode(chainP0.payloadBytesBase64), commandRecord: decode(String(chain.commandRecordBytesBase64)), receiverAttestation: decode(String(chain.receiverAttestationBytesBase64)), commandCommitted: decode(chainT2.payloadBytesBase64), attestationStored: decode(chainT3.payloadBytesBase64), commandPreparedReceipt: chainP0.normalizedReceipt, commandAppliedReceipt: chainT1.normalizedReceipt, commandCommittedReceipt: chainT2.normalizedReceipt } as never, corpus.suppliedKeys)).toThrow();
  for (const name of ["P0", "T1", "T2", "T3"] as const) {
    const artifact = normalizedArtifact(name);
    expect(() => validateTestOnlyNormalizedNativeFrameVector(decode(artifact.payloadBytesBase64), decode(artifact.normalizedFrameBytesBase64), artifact.normalizedReceipt), name).not.toThrow();
    expect(artifact.payloadSha256).toBe(sha(decode(artifact.payloadBytesBase64)));
    expect(artifact.normalizedFrameSha256).toBe(sha(decode(artifact.normalizedFrameBytesBase64)));
  }
  const t1 = JSON.parse(decode(normalizedArtifact("T1").payloadBytesBase64).toString("utf8")) as Record<string, unknown>;
  for (const forbidden of ["preparationReceipt", "prospectiveCommittedT1", "commandRecordSha256", "receiverAttestationSha256", "sequence", "startOffset", "endOffset", "framedLength", "payloadSha256", "frameDigest", "headDigest"]) expect(forbidden in t1, forbidden).toBe(false);
});

test("every normalized command payload and receipt field mutation is detected", () => {
  for (const name of ["P0", "T1", "T2", "T3"] as const) {
    const artifact = normalizedArtifact(name);
    const payload = JSON.parse(decode(artifact.payloadBytesBase64).toString("utf8")) as Record<string, unknown>;
    for (const [field, original] of Object.entries(payload)) {
      const changed = clone(corpus.normalizedCommandChain) as Record<string, unknown>;
      const changedArtifact = clone(changed[name]) as Record<string, unknown>;
      const changedPayload = Buffer.from(canonicalAimockV3Json({ ...payload, [field]: mutate(original, field) }));
      changedArtifact.payloadBytesBase64 = changedPayload.toString("base64");
      changedArtifact.payloadSha256 = sha(changedPayload);
      changed[name] = changedArtifact;
      expect(() => validateTestOnlyNormalizedCommandChainForParity(changed, corpus.suppliedKeys), `${name}.${field}`).toThrow();
    }
    const frameValue = JSON.parse(decode(artifact.normalizedFrameBytesBase64).subarray(0, -1).toString("utf8")) as Record<string, unknown>;
    for (const [field, original] of Object.entries(frameValue)) { const changedFrame = Buffer.from(`${canonicalAimockV3Json({ ...frameValue, [field]: mutate(original, field) })}\n`); expect(() => validateTestOnlyNormalizedNativeFrameVector(decode(artifact.payloadBytesBase64), changedFrame, artifact.normalizedReceipt), `${name}.frame.${field}`).toThrow(); }
    for (const [field, original] of Object.entries(artifact.normalizedReceipt)) {
      const changedReceipt = { ...artifact.normalizedReceipt, [field]: mutate(original, field) } as NormalizedStoreAppendReceiptForFixture;
      expect(() => validateTestOnlyNormalizedNativeFrameVector(decode(artifact.payloadBytesBase64), decode(artifact.normalizedFrameBytesBase64), changedReceipt), `${name}.receipt.${field}`).toThrow();
    }
  }
});

test("death attempts 0, 1, and 2 enforce exact nullability, bytes, digests, and repeated joins", () => {
  for (const item of corpus.deathAttempts) {
    const outer = decode(item.outerBytesBase64);
    const proof = decode(item.proofBytesBase64);
    expect(() => validateTestOnlyNormalizedDeathVectorForParity(outer, proof, corpus.suppliedKeys), `attempt ${item.attempt}`).not.toThrow();
    expect(() => validateClientDeathCrossJoinsForParity(outer), `normalized death ${item.attempt} cannot enter production`).toThrow();
    const outerValue = JSON.parse(outer.toString("utf8")) as Record<string, unknown>;
    for (const [field, original] of Object.entries(outerValue)) {
      const changed = Buffer.from(canonicalAimockV3Json({ ...outerValue, [field]: mutate(original, field) }));
      expect(() => validateTestOnlyNormalizedDeathVectorForParity(changed, proof, corpus.suppliedKeys), `outer.${item.attempt}.${field}`).toThrow();
    }
    const proofValue = JSON.parse(proof.toString("utf8")) as Record<string, unknown>;
    const proofPayload = proofValue.proofPayload as Record<string, unknown>;
    for (const [field, original] of Object.entries(proofPayload)) {
      const changedPayload = { ...proofPayload, [field]: mutate(original, field) };
      const changed = Buffer.from(canonicalAimockV3Json({ ...proofValue, proofPayload: changedPayload }));
      expect(() => validateTestOnlyNormalizedDeathVectorForParity(outer, changed, corpus.suppliedKeys), `proof.${item.attempt}.${field}`).toThrow();
    }
  }
});

test("signed C12 replacement binds ReleaseAuthorized, Arm receipt/script, and no command reservation", () => {
  const replacementEnvelopeBytes = decode(corpus.replacement.envelopeBytesBase64);
  const token = verifyTestOnlyNormalizedReplacementAgainstSuppliedKeys(replacementEnvelopeBytes, corpus.suppliedKeys);
  expect(() => verifyClientReplacementEligibilityAgainstSuppliedKeys(replacementEnvelopeBytes, corpus.suppliedKeys)).toThrow();
  expect(inspectCryptographicallyVerifiedAgainstSuppliedKeys(token).schemaVersion).toBe("chaos.aimock-client-replacement-eligibility/v1");
  const payload = JSON.parse(decode(corpus.replacement.payloadBytesBase64).toString("utf8")) as Record<string, unknown>;
  expect(payload.attempt).toBe(2);
  expect(payload.priorState).toBe("ReleaseAuthorized");
  for (const forbidden of ["nonce", "acceptedOrdinal", "prospectiveAcceptedOrdinal"]) expect(forbidden in payload).toBe(false);
  const envelope = JSON.parse(decode(corpus.replacement.envelopeBytesBase64).toString("utf8")) as Record<string, unknown>;
  for (const [field, original] of Object.entries(envelope)) {
    const changed = Buffer.from(canonicalAimockV3Json({ ...envelope, [field]: mutate(original, field) }));
    expect(() => verifyTestOnlyNormalizedReplacementAgainstSuppliedKeys(changed, corpus.suppliedKeys), field).toThrow();
  }
});

test("abort success is one proof-bearing payload and crash-before-terminal is honest abandonment", () => {
  const aborted = JSON.parse(decode(corpus.abortCuts.proofBearingAbortedPayloadBytesBase64).toString("utf8")) as Record<string, unknown>;
  const crashed = JSON.parse(decode(corpus.abortCuts.crashBeforeTerminalAbandonedPayloadBytesBase64).toString("utf8")) as Record<string, unknown>;
  expect(aborted.cause).toBe("SignedAbortBeforeDelivery");
  expect(aborted.completeAuthorizedAbortProof).toBeDefined();
  expect(crashed.cause).toBe("CrashRecoveredBeforeAbortTerminal");
  expect(crashed).not.toHaveProperty("completeAuthorizedAbortProof");
  const reducerSource = readFileSync("src/chaos/aimock-reducer.ts", "utf8");
  expect(reducerSource).not.toContain("CompleteAuthorizedAbort");
  expect(reducerSource).toContain("only a separately validated proof-bearing Aborted payload may complete abort");
});

test("rejection and abandonment are real append-derived vectors while recovery stays absent", () => {
  for (const artifact of [corpus.rejection, corpus.abandonment]) {
    expect(artifact.payloadSha256).toBe(sha(decode(artifact.payloadBytesBase64)));
    expect(artifact.normalizedFrameSha256).toBe(sha(decode(artifact.normalizedFrameBytesBase64)));
    expect(() => validateTestOnlyNormalizedNativeFrameVector(decode(artifact.payloadBytesBase64), decode(artifact.normalizedFrameBytesBase64), artifact.normalizedReceipt)).not.toThrow();
  }
  expect(parseTestOnlyNormalizedArtifactForParity(decode(corpus.rejection.payloadBytesBase64), "chaos.aimock-command-rejected/v3").rejectionResultStatus).toBe("Rejected");
  expect(parseTestOnlyNormalizedArtifactForParity(decode(corpus.abandonment.payloadBytesBase64), "chaos.aimock-command-preparation-abandoned/v1").abandonmentResultStatus).toBe("PreparationAbandoned");
  for (const schema of ["chaos.aimock-recovery-plan/v1", "chaos.aimock-repair-intent/v1", "chaos.aimock-repair-completion/v1", "chaos.aimock-recovery-inventory/v1", "chaos.aimock-safe-prefix-recovery-completed/v1", "chaos.aimock-authority-readiness/v1"] as const) expect(futureChaosAimockV3DispatcherAcceptsForTesting("AuthorityReadiness", schema), schema).toBe(false);
  expect(corpus.designBlockedDeferred).toContain("recovery kind-specific targetIdentity union");
});

test("every closed cap accepts its exact boundary and rejects plus one", () => {
  const rows: ReadonlyArray<[ChaosAimockV3CapClass, number]> = [["signed-artifact", CHAOS_AIMOCK_V3_LIMITS.signedArtifactBytes], ["control-request", CHAOS_AIMOCK_V3_LIMITS.canonicalControlRequestBytes], ["command-bundle", CHAOS_AIMOCK_V3_LIMITS.commandBundleBytes], ["transaction-frame", CHAOS_AIMOCK_V3_LIMITS.transactionFrameBytes], ["lifecycle-recovery-frame", CHAOS_AIMOCK_V3_LIMITS.lifecycleRecoveryFrameBytes], ["provider-delivery-frame", CHAOS_AIMOCK_V3_LIMITS.providerDeliveryFrameBytes], ["provider-body", CHAOS_AIMOCK_V3_LIMITS.providerBodyBytes], ["response-script", CHAOS_AIMOCK_V3_LIMITS.responseScriptBytes], ["bootstrap-epoch", CHAOS_AIMOCK_V3_LIMITS.bootstrapEpochBytes], ["aggregate-connection", CHAOS_AIMOCK_V3_LIMITS.aggregateConnectionBytes]];
  for (const [capClass, limit] of rows) {
    expect(() => enforceChaosAimockV3CapForParity(capClass, Buffer.alloc(limit)), `${capClass} boundary`).not.toThrow();
    expect(() => enforceChaosAimockV3CapForParity(capClass, Buffer.alloc(limit + 1)), `${capClass} +1`).toThrow();
  }
});

test("canonical u64, surrogate, UTF-16 key order, and future closed dispatch reject before cutover", () => {
  const rejected = decode(corpus.rejection.payloadBytesBase64).toString("utf8");
  expect(() => parseChaosAimockV3ArtifactForParity(Buffer.from(rejected.replace('"episode":1', '"episode":01')), "chaos.aimock-command-rejected/v3")).toThrow();
  expect(() => parseChaosAimockV3ArtifactForParity(Buffer.from(rejected.replace('"episode":1', '"episode":9007199254740992')), "chaos.aimock-command-rejected/v3")).toThrow();
  expect(() => canonicalAimockV3Json({ value: "\ud800" })).toThrow("surrogate");
  expect(canonicalAimockV3Json({ "\ue000": 1, "𐀀": 2 })).toBe('{"𐀀":2,"":1}');
  expect(futureChaosAimockV3DispatcherAcceptsForTesting("ClientDeathAttested", "chaos.aimock-client-death-attested/v1")).toBe(true);
  for (const schema of ["chaos.aimock-command-bundle/v2", "chaos.signed-control-envelope/v2", "chaos.unknown/v99"]) expect(futureChaosAimockV3DispatcherAcceptsForTesting("AcceptControlCommand", schema), schema).toBe(false);
  expect(existsSync("fixtures/chaos-wire/aimock-authority.v2.json")).toBe(true);
  expect(existsSync("src/chaos/aimock-production-store.ts")).toBe(true);
});
