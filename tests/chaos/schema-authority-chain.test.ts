import { describe, expect, mock, test } from "bun:test";
import { createHash, createPrivateKey, sign } from "node:crypto";
import { readFileSync } from "node:fs";

import type { SignedControlEnvelope, TrustedEd25519Keyring, VerifiedCredentialUnsealLease, VerifiedSignedEnvelope } from "../../src/chaos/schema.js";

const testNativeProofs = new WeakMap<object, unknown>();
const resolveTestNativeProof = (proof: object) => {
  const value = testNativeProofs.get(proof);
  if (value === undefined) throw new Error("unrecognized test-private native authority proof");
  return structuredClone(value);
};
mock.module("../../src/chaos/native-authority.js", () => ({
  verifyServiceAccountTokenReviewAuthority: resolveTestNativeProof,
  verifyGrantLifecycleAuthority: resolveTestNativeProof,
  verifySpawnLifecycleAuthority: resolveTestNativeProof,
  verifyHostWitnessEnrollmentAuthority: resolveTestNativeProof,
  verifySpawnConsumeAuthority: resolveTestNativeProof,
  verifyTokenRequestResponseAuthority: resolveTestNativeProof,
  verifyExecutorEadDecisionAuthority: resolveTestNativeProof,
}));

const schema = await import("../../src/chaos/schema.js");
const { canonicalJson } = await import("../../src/chaos/durable.js");

const keyring = JSON.parse(readFileSync("fixtures/chaos-wire/trusted-keyring.valid.json", "utf8")) as TrustedEd25519Keyring;
const envelopeBytes = (name: string) => readFileSync(`fixtures/chaos-wire/${name}`);
const parseEnvelope = (name: string) => schema.validateSignedEnvelopeBytes(envelopeBytes(name), keyring);
const lifecycle = (name: string) => JSON.parse(readFileSync(`fixtures/chaos-wire/${name}`, "utf8")) as Record<string, unknown>;

const tokenReview = {
  tokenSha256: "a".repeat(64),
  audience: schema.GENERATION_GRANT_TOKEN_AUDIENCE,
  podUid: "pod-1",
  namespace: "chaos-system",
  serviceAccountName: "stackd",
  containerName: "stackd",
  expiresAt: "2026-07-12T01:00:00Z",
  reviewUid: "token-review-1",
  reviewResourceVersion: "42",
  reviewedAt: "2026-07-12T00:00:00Z",
  validAtReview: true,
  freshnessVerified: true,
  observedBeforeExpiry: true,
};

const enrollment = {
  keyId: "host-rfc8032",
  signerSpkiSha256: "8d39ba50abe50f77b6bb8ae7b6927aff7ffbeba35ad2837c0e51e82bcbcc60d5",
  campaignId: "campaign-001",
  releaseManifestSha256: "5".repeat(64),
  machineId: "machine",
  bootId: "boot",
  nodeId: "node",
  hostIncarnation: "host",
  enrollmentEpoch: 1,
  validityEpoch: 1,
  admissionHeadSha256: "f".repeat(64),
  rootGeneration: 1,
  validFromEpoch: 1,
  validThroughEpoch: 2,
  revocationEpoch: null,
};

const consumeContext = {
  clockId: "linux-boottime",
  bootId: "boot",
  consumeTicks: 4_000,
  consumeEpoch: 11,
  consumePosition: {
    sourceId: "wal",
    fileId: "fen.wal",
    executorTerm: 4,
    sequence: 3,
    offset: 0,
    recordSha256: "3".repeat(64),
  },
};

function native<T>(value: T): never {
  const proof = Object.freeze({});
  testNativeProofs.set(proof, structuredClone(value));
  return proof as never;
}

function signSpawn(mutator: (payload: Record<string, unknown>) => void): VerifiedSignedEnvelope {
  const source = JSON.parse(readFileSync("fixtures/chaos-wire/signed-envelope.spawn-lease.valid.json", "utf8")) as SignedControlEnvelope;
  const payload = JSON.parse(Buffer.from(source.payloadBase64, "base64").toString("utf8")) as Record<string, unknown>;
  mutator(payload);
  const payloadBytes = Buffer.from(canonicalJson(payload));
  const envelope: SignedControlEnvelope = {
    ...source,
    payloadBase64: payloadBytes.toString("base64"),
    payloadSha256: createHash("sha256").update(payloadBytes).digest("hex"),
    signatureBase64: "",
  };
  const seed = Buffer.from("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", "hex");
  const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
  envelope.signatureBase64 = sign(null, schema.signedEnvelopePreimage(envelope, payloadBytes), privateKey).toString("base64");
  return schema.validateSignedEnvelopeBytes(Buffer.from(canonicalJson(envelope)), keyring);
}

function verifiedChain(spawnToken = parseEnvelope("signed-envelope.spawn-lease.valid.json"), enrollmentAuthority = enrollment, consumeAuthority = consumeContext) {
  const requestEnvelope = parseEnvelope("signed-envelope.generation-grant-request.valid.json");
  const request = schema.verifyGrantRequest(requestEnvelope, schema.loadVerifiedServiceAccountTokenReview(native(tokenReview)));
  const responseEnvelope = parseEnvelope("signed-envelope.generation-grant-response.valid.json");
  const grantLifecycle = schema.loadVerifiedGrantLifecycle(native(lifecycle("generation-grant-lifecycle.valid.json")));
  const grant = schema.verifyGrantConsumed(responseEnvelope, request, grantLifecycle);
  const spawnLifecycleValue = lifecycle("spawn-lease-lifecycle.valid.json");
  spawnLifecycleValue.signedSpawnLeaseSha256 = schema.inspectVerifiedSignedEnvelope(spawnToken).rawSha256;
  const spawnLifecycle = schema.loadVerifiedSpawnLifecycle(native(spawnLifecycleValue));
  const hostEnrollment = schema.loadVerifiedHostWitnessEnrollment(native(enrollmentAuthority));
  const consume = schema.loadVerifiedSpawnConsumeContext(native(consumeAuthority));
  return schema.validateSpawnLeaseEligibility(grant, spawnToken, spawnLifecycle, hostEnrollment, consume);
}

describe("test-private native authority adapters", () => {
  test("proves the shared request, response, and spawn goldens through the complete authority chain", () => {
    expect(verifiedChain()).toMatchObject({ campaignId: "campaign-001", grantId: "grant-1", spawnLeaseId: "spawn-1" });
  });

  test("rejects request key ownership and exact TokenReview binding mutations", () => {
    const adverse = JSON.parse(readFileSync("fixtures/chaos-wire/signed-envelope.generation-grant-request.adverse.json", "utf8")) as Array<{ name: string; errorContains: string; envelope: unknown }>;
    for (const fixture of adverse) {
      expect(() => schema.validateSignedEnvelopeBytes(Buffer.from(canonicalJson(fixture.envelope)), keyring), fixture.name).toThrow(fixture.errorContains);
    }
    const requestEnvelope = parseEnvelope("signed-envelope.generation-grant-request.valid.json");
    for (const changed of [
      { ...tokenReview, tokenSha256: "b".repeat(64) },
      { ...tokenReview, audience: "other" },
      { ...tokenReview, podUid: "other" },
      { ...tokenReview, namespace: "other" },
      { ...tokenReview, serviceAccountName: "other" },
      { ...tokenReview, containerName: "other" },
      { ...tokenReview, reviewUid: "" },
      { ...tokenReview, reviewResourceVersion: "" },
      { ...tokenReview, validAtReview: false },
      { ...tokenReview, freshnessVerified: false },
      { ...tokenReview, observedBeforeExpiry: false },
      { ...tokenReview, reviewedAt: "2026-07-12T02:00:00Z" },
    ]) expect(() => schema.verifyGrantRequest(requestEnvelope, schema.loadVerifiedServiceAccountTokenReview(native(changed)))).toThrow();
  });

  test("requires exact opaque TokenRequest authority before credential-unseal promotion", () => {
    const digest = "a".repeat(64);
    const position = (sequence: number) => ({ sourceId: "executor-wal", fileId: "executor.db-wal", executorTerm: 7, sequence, offset: 0, recordSha256: String(sequence).repeat(64).slice(0, 64) });
    const lease = {
      schemaVersion: "chaos.credential-unseal-lease/v1", leaseId: "lease-1", campaignId: "campaign-1", eadEvidenceSha256: digest, executorPodUid: "pod-1", canonicalContainerId: `containerd://${"b".repeat(64)}`,
      rootGeneration: 1, admissionHeadSha256: digest, freshnessLeaseSha256: digest, credentiallessAttestationSha256: "c".repeat(64), executorEpochAdmissionSha256: "d".repeat(64), executorEpochAdmissionPosition: position(0),
      tokenAudience: schema.EAD_TOKEN_AUDIENCE, tokenPodUid: "pod-1", tokenExpiresAt: "2026-07-12T01:00:00Z", tokenResponseSha256: digest, generationKeyFingerprintSha256: digest,
      credentialState: "Consumed", receiveGateState: "Released", casTransition: "Issued->Consumed", issuedPosition: position(1), consumePosition: position(2), releasePosition: position(3),
      acknowledgementState: "Unknown", ackPolicy: "NoRetransmit", crashAfterConsumeOutcome: "InfrastructureFailed", executorReplacementAllowed: false,
    };
    const authority = { tokenResponseSha256: digest, audience: schema.EAD_TOKEN_AUDIENCE, podUid: "pod-1", expiresAt: lease.tokenExpiresAt, requestUid: "request-1", requestResourceVersion: "7" };
    const credential = schema.verifyCredentialUnsealLease(lease, schema.loadVerifiedTokenRequestResponse(native(authority)));
    const decisionPosition = position(4); const decision = {
      campaignId: lease.campaignId, admissionHeadSha256: lease.admissionHeadSha256, credentiallessAttestationSha256: lease.credentiallessAttestationSha256, executorEpochAdmissionSha256: lease.executorEpochAdmissionSha256, executorEpochAdmissionPosition: lease.executorEpochAdmissionPosition, eadEvidenceSha256: lease.eadEvidenceSha256,
      credentialLeaseSha256: createHash("sha256").update(canonicalJson(lease)).digest("hex"), executorPodUid: lease.executorPodUid,
      tokenResponseSha256: lease.tokenResponseSha256, tokenAudience: lease.tokenAudience, tokenExpiresAt: lease.tokenExpiresAt,
      durableDecisionPosition: decisionPosition, durableHeadSha256: decisionPosition.recordSha256,
    };
    const ead = schema.loadVerifiedCampaignEad(credential, native(decision));
    const casPositionMismatchLease = { ...lease, consumePosition: { ...lease.consumePosition, offset: 1 } };
    const casPositionMismatchCredential = schema.verifyCredentialUnsealLease(casPositionMismatchLease, schema.loadVerifiedTokenRequestResponse(native(authority)));
    expect(() => schema.loadVerifiedCampaignEad(casPositionMismatchCredential, native(decision))).toThrow("credential lease digest");
    const campaignLifecycle = { schemaVersion: "chaos.campaign-lifecycle/v1", campaignId: lease.campaignId, admissionHeadSha256: lease.admissionHeadSha256, entries: [
      { state: "Declared", position: position(5), eadEvidenceSha256: null }, { state: "CampaignAdmitted", position: position(6), eadEvidenceSha256: lease.eadEvidenceSha256 },
    ] };
    expect(schema.verifyCampaignLifecycle(campaignLifecycle, ead)).toMatchObject({ campaignId: lease.campaignId });
    expect(() => schema.loadVerifiedCampaignEad(lease as unknown as VerifiedCredentialUnsealLease, native(decision))).toThrow("opaque verified credential");
    expect(() => schema.loadVerifiedCampaignEad(credential, decision as never)).toThrow("test-private");
    for (const changed of [
      { ...decision, credentialLeaseSha256: "b".repeat(64) }, { ...decision, tokenResponseSha256: "b".repeat(64) }, { ...decision, tokenAudience: "other" },
      { ...decision, executorPodUid: "other" }, { ...decision, tokenExpiresAt: "2026-07-12T02:00:00Z" }, { ...decision, campaignId: "other" },
      { ...decision, admissionHeadSha256: "b".repeat(64) }, { ...decision, credentiallessAttestationSha256: "b".repeat(64) }, { ...decision, executorEpochAdmissionSha256: "b".repeat(64) }, { ...decision, executorEpochAdmissionPosition: position(1) },
      { ...decision, eadEvidenceSha256: "b".repeat(64) }, { ...decision, durableHeadSha256: "b".repeat(64) }, { ...decision, durableDecisionPosition: position(2), durableHeadSha256: position(2).recordSha256 }, { ...decision, durableDecisionPosition: position(3), durableHeadSha256: position(3).recordSha256 },
    ]) expect(() => schema.loadVerifiedCampaignEad(credential, native(changed))).toThrow();
    expect(() => schema.validateCredentialUnsealLease({ ...lease, tokenPodUid: "other" })).toThrow("Pod UID");
    expect(() => schema.validateCredentialUnsealLease({ ...lease, tokenAudience: "other" })).toThrow();
    for (const changed of [{ ...authority, tokenResponseSha256: "b".repeat(64) }, { ...authority, expiresAt: "2026-07-12T02:00:00Z" }, { ...authority, requestUid: "" }]) {
      expect(() => schema.verifyCredentialUnsealLease(lease, schema.loadVerifiedTokenRequestResponse(native(changed)))).toThrow("opaque verified TokenRequest");
    }
  });

  test("rejects campaign, policy, expiry, clock, boot, epoch, and consume-position drift", () => {
    expect(() => verifiedChain(undefined, { ...enrollment, campaignId: "other" })).toThrow("enrolled");
    const invalidSpawns: Array<(payload: Record<string, unknown>) => void> = [
      (payload) => { (payload.freshnessLease as Record<string, unknown>).policy = "FinalExecutableRoot"; },
      (payload) => { (payload.executableRootLease as Record<string, unknown>).policy = "MustBeFreshAtConsume"; },
      (payload) => { payload.expiresAtTicks = 4_000; },
      (payload) => { (payload.freshnessLease as Record<string, unknown>).expiresAtTicks = 4_000; },
      (payload) => { (payload.executableRootLease as Record<string, unknown>).expiresAtTicks = 4_000; },
      (payload) => { payload.monotonicClockId = "other"; },
      (payload) => { (payload.freshnessLease as Record<string, unknown>).bootId = "other"; },
      (payload) => { (payload.executableRootLease as Record<string, unknown>).consumeEpoch = 12; },
    ];
    for (const mutate of invalidSpawns) expect(() => verifiedChain(signSpawn(mutate))).toThrow();
    expect(() => verifiedChain(undefined, enrollment, { ...consumeContext, consumePosition: { ...consumeContext.consumePosition, sequence: 4 } })).toThrow("CAS position");
  });
});
