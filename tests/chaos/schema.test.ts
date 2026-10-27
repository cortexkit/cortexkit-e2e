import { describe, expect, test } from "bun:test";
import { createHash, createPrivateKey, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import Ajv from "ajv";

import {
  inspectVerifiedSignedEnvelope,
  loadVerifiedCampaignEad,
  loadVersionedFile,
  parseVersionedText,
  SCHEMA_FILES,
  signedEnvelopePreimage,
  validateCampaignLifecycle,
  validateCapabilityManifest,
  validateCredentialUnsealLease,
  validateSignedEnvelopeBytes,
  validateGenerationGrantResponseLifecycle,
  verifyGrantConsumed,
  verifyActionReceiverAttestation,
  validateGenerationGrantLifecycle,
  validateSpawnLeaseEligibility,
  validateSpecimenDeclaration,
  validateVersionedDocument,
  type SignedControlEnvelope,
  type TrustedEd25519Keyring,
} from "../../src/chaos/schema.js";
import { canonicalJson } from "../../src/chaos/durable.js";

interface AdverseFixture {
  name: string;
  errorContains: string;
  trustedKeyring?: TrustedEd25519Keyring;
  envelope: unknown;
}

interface AdverseFixtureSet {
  defaultTrustedKeyring: TrustedEd25519Keyring;
  cases: AdverseFixture[];
}

type LegacyScenarioRow = [id: string, tiers: string, gated: boolean, checkers: string, budgetMode: string, capabilities: string];
type ExpectedScenarioRow = [id: string, tiers: string, gated: boolean, fencingMode: string, securityProfile: string, networkClass: string, checkers: string, budgetMode: string, capabilities: string];

const LEGACY_SCENARIO_ROWS: LegacyScenarioRow[] = [
  ["C01", "D,S", false, "ACT,DS,HH,ISO,SET,REC,BYT", "", "inherited-fd-limit,multi-root-aft-load"],
  ["C02I", "D,S", false, "ACT,DS,HH,ISO,SET,REC,BYT", "", "separated-supervision-cpu-pressure"],
  ["C02T", "D,S", false, "ACT,DS,HH,ISO,SET,REC,BYT", "", "separated-supervision-cpu-pressure"],
  ["C03", "D,S", false, "ACT,DUR,DS,HH,ISO,BUD,SET,REC,BYT", "reset", "guarded-process-signals,durable-provider-latch"],
  ["C04", "D,S", false, "ACT,DUR,DS,HH,ISO,BUD,SET,REC,BYT", "shared", "guarded-process-signals,aft-read-magic-fifo"],
  ["C05", "D,S", false, "ACT,DUR,DS,HH,ISO,SET,REC,BYT", "", "guarded-process-signals,slow-configure-bind-evidence"],
  ["C06", "D,S", false, "ACT,DUR,DS,HH,ISO,SET,REC,BYT", "", "thread-group-ptrace-exit,durable-provider-latch"],
  ["C07", "D,S", false, "ACT,DUR,FEN,SET,REC,BYT", "", "port-squatter-attestation,stack-container-generation-fencing"],
  ["C08D", "D,S", false, "ACT,WDG,SET,REC,BYT", "", "watchdog-connection-file"],
  ["C08C", "D,S", false, "ACT,WDG,SET,REC,BYT", "", "watchdog-connection-file"],
  ["C09", "D,S", false, "ACT,DS,HH,ISO,SET,REC,BYT", "", "mount-namespace-enospc"],
  ["C10", "D,S", false, "ACT,DUR,DS,HH,ISO,BUD,SET,REC,BYT", "boundary", "thread-group-ptrace-exit,torn-wal-tail,durable-provider-latch"],
  ["C11", "D,S", false, "ACT,DUR,FEN,SET,REC,BYT", "", "stack-container-generation-fencing"],
  ["C12", "D,S", false, "ACT,DUR,FEN,SET,REC,BYT", "", "whole-pod-generation-fencing,durable-provider-latch"],
  ["C12F", "D,S", true, "ACT,DUR,FEN,FED,SET,REC,BYT", "", "whole-pod-generation-fencing,durable-provider-latch,federation-store-persistence"],
  ["C13", "D,S", false, "ACT,DUR,DS,HH,ISO,SET,REC,BYT", "", "guarded-process-signals,synapse-worker-identity"],
  ["C14", "S", false, "ACT,DS,HH,ISO,SET,REC,BYT", "", "device-mapper-sync-delay"],
  ["C15N", "D,S", false, "ACT,SET,REC,BYT", "", "provider-network-chaos"],
  ["C15R", "D,S", false, "ACT,SET,REC,BYT", "", "scripted-provider-faults"],
  ["C15O", "O", false, "SET,REC,BYT", "", "organic-provider-observation"],
  ["C16", "D,S", true, "ACT,FED,SET,REC,BYT", "", "provider-network-chaos,two-universe-federation"],
  ["C17", "S", false, "ACT,DS,HH,ISO,SET,REC,BYT", "", "target-fd-exhaustion"],
  ["C18", "D,S", false, "ACT,DS,HH,SET,REC,BYT", "", "bounded-memory-pressure"],
];

const EXPECTED_SCENARIO_ROWS: ExpectedScenarioRow[] = LEGACY_SCENARIO_ROWS.map(([id, tiers, gated, checkers, budgetMode, requiredCapabilities]) => [
  id,
  tiers,
  gated,
  id === "C01" ? "genesis" : ["C07", "C11", "C12", "C12F"].includes(id) ? "replacement" : "none",
  ["C09", "C14"].includes(id) ? "storage-deterministic" : ["C02I", "C02T", "C15N", "C15O", "C16", "C18"].includes(id) ? "platform-real" : "process-deterministic",
  id === "C12F" ? "federation-direct-aimock" : id === "C16" ? "federation-direct-only" : id === "C15O" ? "free-provider-observe" : "aimock-only",
  `EAD,${id === "C01" ? checkers.replace("ACT,", "ACT,FEN,") : checkers}`,
  budgetMode,
  requiredCapabilities,
]);

const validateFixtureEnvelope = (value: unknown, keyring: TrustedEd25519Keyring) => validateSignedEnvelopeBytes(Buffer.from(canonicalJson(value)), keyring);

function clone<T>(value: T): T {
  return structuredClone(value);
}

const capabilities = validateCapabilityManifest(loadVersionedFile("chaos/capabilities.yaml"));

describe("versioned chaos schemas", () => {
  test("compiles every registered schema, including unused schemas", () => {
    const ajv = new Ajv({ allErrors: true, strict: true });
    for (const [version, fileName] of Object.entries(SCHEMA_FILES)) {
      const schema = JSON.parse(readFileSync(new URL(`../../src/chaos/schema/${fileName}`, import.meta.url), "utf8"));
      expect(() => ajv.compile(schema), version).not.toThrow();
    }
  }, 60_000);

  test("compiles only on first use and reuses validators in a fresh process", async () => {
    const child = Bun.spawn([process.execPath, "--eval", `
      import Ajv from "ajv";
      import { strict as assert } from "node:assert";
      const original = Ajv.prototype.compile;
      let compiles = 0;
      Ajv.prototype.compile = function (...args) {
        compiles += 1;
        return original.apply(this, args);
      };
      const { validateVersionedDocument } = await import("./src/chaos/schema.ts");
      assert.equal(compiles, 0);
      for (let index = 0; index < 2; index += 1) {
        assert.throws(() => validateVersionedDocument({ schemaVersion: "chaos.reviewed-source-pins/v1" }), /validation failed/);
        assert.equal(compiles, 1);
      }
      assert.throws(() => validateVersionedDocument({ schemaVersion: "not-registered" }), { message: "unknown schema version in schemaVersion: not-registered" });
      for (const schemaVersion of ["constructor", "toString", "__proto__"]) {
        assert.throws(() => validateVersionedDocument({ schemaVersion }), { message: schemaVersion + " validation failed: " });
      }
      assert.equal(compiles, 1);
    `], { cwd: new URL("../..", import.meta.url).pathname, env: process.env, stdout: "pipe", stderr: "pipe" });
    const stderr = await new Response(child.stderr).text();
    expect(await child.exited, stderr).toBe(0);
  });

  test("validates source-owned capabilities and pinned platform dependencies", () => {
    const scenarioRows: ExpectedScenarioRow[] = capabilities.scenarios.map((scenario) => [
      scenario.id,
      scenario.tiers.join(","),
      scenario.capabilityGated,
      scenario.fencingMode,
      scenario.securityProfile,
      scenario.networkClass,
      scenario.requiredCheckers.join(","),
      scenario.checkerModes?.BUD ?? "",
      scenario.requiredCapabilities.join(","),
    ]);
    expect(scenarioRows).toEqual(EXPECTED_SCENARIO_ROWS);
    expect(capabilities.checkers.map((checker) => checker.id)).toEqual(["EAD", "ACT", "DUR", "DS", "HH", "SET", "ISO", "BUD", "REC", "BYT", "FEN", "FED", "WDG"]);
    const platform = loadVersionedFile("chaos/platform-versions.yaml", "chaos.platform-dependencies/v1");
    const binary = (platform.k3s as { binary: { assetUrl: string; target: string; sha256: string; maxBytes: number; checksumUrl: string } }).binary;
    expect(binary).toEqual({
      assetUrl: "https://github.com/k3s-io/k3s/releases/download/v1.35.6%2Bk3s1/k3s",
      target: "x86_64-unknown-linux-gnu",
      sha256: "2b52a2c1ca6eb502e2a0ffa1a4cf79eef94875926577c1e43347ed292cc92432",
      maxBytes: 209715200,
      checksumUrl: "https://github.com/k3s-io/k3s/releases/download/v1.35.6%2Bk3s1/sha256sum-amd64.txt",
    });
    const missingDigest = clone(platform);
    delete ((missingDigest.k3s as { binary: Record<string, unknown> }).binary).sha256;
    expect(() => validateVersionedDocument(missingDigest, "chaos.platform-dependencies/v1")).toThrow("validation failed");
    const missingMaxBytes = clone(platform);
    delete ((missingMaxBytes.k3s as { binary: Record<string, unknown> }).binary).maxBytes;
    expect(() => validateVersionedDocument(missingMaxBytes, "chaos.platform-dependencies/v1")).toThrow("validation failed");
    const unreviewedMaxBytes = clone(platform);
    ((unreviewedMaxBytes.k3s as { binary: { maxBytes: number } }).binary).maxBytes = 536870913;
    expect(() => validateVersionedDocument(unreviewedMaxBytes, "chaos.platform-dependencies/v1")).toThrow("validation failed");
  });

  test("rejects unknown versions, duplicate IDs, and undeclared capabilities", () => {
    expect(() => validateVersionedDocument({ schemaVersion: "chaos.capability-manifest/v2" })).toThrow("unknown schema version");

    const duplicate = clone(capabilities);
    duplicate.capabilities.push(clone(duplicate.capabilities[0]!));
    expect(() => validateCapabilityManifest(duplicate)).toThrow("duplicate id");

    const undeclared = clone(capabilities);
    undeclared.scenarios[0]!.requiredCapabilities.push("not-declared");
    expect(() => validateCapabilityManifest(undeclared)).toThrow("undeclared capability");

    const reinterpreted = clone(capabilities);
    reinterpreted.scenarios[0]!.requiredCheckers.splice(0, 1);
    expect(() => validateCapabilityManifest(reinterpreted)).toThrow("exact approved scenario rows");

    const weakenedChecker = clone(capabilities);
    weakenedChecker.checkers[0]!.rejects = "anything";
    expect(() => validateCapabilityManifest(weakenedChecker)).toThrow("checker evidence and rejection contracts");

    const weakenedCapability = clone(capabilities);
    weakenedCapability.capabilities[0]!.requiredPlatformPrimitives.pop();
    expect(() => validateCapabilityManifest(weakenedCapability)).toThrow("capability primitive sets");

    const unsupported: unknown = clone(capabilities);
    const unsupportedRecord = unsupported as { checkers: Array<{ id: string }> };
    unsupportedRecord.checkers[0]!.id = "VACUOUS";
    expect(() => validateCapabilityManifest(unsupported)).toThrow("validation failed");
  });

  test("requires every selected checker and BUD mode to consume a non-vacuous assertion", () => {
    const selectedCheckers = ["EAD", "ACT", "DUR", "DS", "HH", "ISO", "BUD", "SET", "REC", "BYT"] as const;
    const specimen = {
      schemaVersion: "chaos.specimen-declaration/v1",
      evidenceScope: "campaign",
      campaignId: "campaign-1",
      scenarioId: "C03",
      universe: 0,
      seed: 7,
      requiredCapabilities: ["guarded-process-signals", "durable-provider-latch"],
      selectedCheckers: [...selectedCheckers],
      assertions: selectedCheckers.map((checker) => ({
        id: `assert-${checker.toLowerCase()}`,
        checker,
        positiveEvidence: `${checker} consumes an exact positive witness`,
        rejects: `${checker} rejects its explicit adverse witness`,
        ...(checker === "BUD" ? { mode: "reset" as const } : {}),
      })),
    };
    expect(validateSpecimenDeclaration(specimen, capabilities).scenarioId).toBe("C03");

    const formerlyVacuous = clone(specimen);
    formerlyVacuous.assertions = [clone(specimen.assertions[0]!)];
    expect(() => validateSpecimenDeclaration(formerlyVacuous, capabilities)).toThrow("selected checker ACT has no consuming assertion");

    const selectedButUnconsumed = clone(specimen);
    selectedButUnconsumed.assertions = selectedButUnconsumed.assertions.filter((assertion) => assertion.checker !== "HH");
    expect(() => validateSpecimenDeclaration(selectedButUnconsumed, capabilities)).toThrow("selected checker HH has no consuming assertion");

    const wrongBudgetMode = clone(specimen);
    const budgetAssertion = wrongBudgetMode.assertions.find((assertion) => assertion.checker === "BUD");
    if (budgetAssertion === undefined) throw new Error("fixture BUD assertion missing");
    (budgetAssertion as { mode?: "boundary" | "reset" | "shared" }).mode = "shared";
    expect(() => validateSpecimenDeclaration(wrongBudgetMode, capabilities)).toThrow("requires a consuming BUD assertion with mode reset");

    const missing = clone(specimen);
    missing.requiredCapabilities.pop();
    expect(() => validateSpecimenDeclaration(missing, capabilities)).toThrow("omits scenario capability");

    const duplicate = clone(specimen);
    duplicate.assertions.push(clone(duplicate.assertions[0]!));
    expect(() => validateSpecimenDeclaration(duplicate, capabilities)).toThrow("duplicate id");
  });

  test("enforces complete fencing and anti-replay payload identities", () => {
    const digest = "a".repeat(64);
    const publicKey = Buffer.alloc(32, 1).toString("base64");
    const bootNonce = Buffer.alloc(24, 2).toString("base64");
    const request = {
      schemaVersion: "chaos.generation-grant-request/v1",
      campaignId: "campaign-1",
      universe: 2,
      podUid: "pod-uid",
      namespace: "chaos-system",
      serviceAccountName: "stackd",
      containerName: "stackd",
      ephemeralPublicKeyBase64: publicKey,
      bootNonceBase64: bootNonce,
      serviceAccountTokenAudience: "chaos.cortexkit.dev/generation-grant",
      serviceAccountTokenSha256: digest,
      requestId: "request-1",
    };
    expect(() => validateVersionedDocument(request, "chaos.generation-grant-request/v1")).not.toThrow();
    expect(() => validateVersionedDocument({ ...request, containerId: "caller-asserted" }, "chaos.generation-grant-request/v1")).toThrow("validation failed");

    const response = {
      schemaVersion: "chaos.generation-grant-response/v1",
      campaignId: "campaign-1",
      universe: 2,
      generationEpoch: 9,
      executorTerm: 3,
      leaseHolderIncarnation: "executor-3",
      leaseAcquisitionId: "lease-acquisition-9",
      leaseAcquisitionTokenSha256: digest,
      requestSha256: digest,
      requestId: "request-1",
      podUid: "pod-uid",
      containerName: "stackd",
      bootNonceBase64: bootNonce,
      ephemeralPublicKeyBase64: publicKey,
      grantId: "grant-1",
      grantLifecycleSha256: digest,
      releaseAuthorizedPosition: { sourceId: "grant-wal", fileId: "grant.wal", executorTerm: 3, sequence: 3, offset: 0, recordSha256: digest },
      state: "ReleaseAuthorized",
      hostWitness: {
        payloadBase64: Buffer.from("{}").toString("base64"),
        payloadSha256: digest,
        keyId: "host-witness-1",
        signatureBase64: Buffer.alloc(64, 3).toString("base64"),
      },
    };
    expect(() => validateVersionedDocument(response, "chaos.generation-grant-response/v1")).not.toThrow();
    const missingLeaseIdentity = clone(response);
    delete (missingLeaseIdentity as { leaseAcquisitionId?: string }).leaseAcquisitionId;
    expect(() => validateVersionedDocument(missingLeaseIdentity, "chaos.generation-grant-response/v1")).toThrow("validation failed");

    const attestation = {
      schemaVersion: "chaos.receiver-attestation/v1",
      campaignId: "campaign-1",
      scenarioId: "C03",
      universe: 2,
      episode: 4,
      phase: "effect",
      actionId: "action-1",
      actionEnvelopeSha256: digest,
      actionType: "process-signal",
      executorTerm: 3,
      admissionHeadSha256: digest,
      rootGeneration: 1,
      storageGeneration: null,
      freshnessLeaseId: "fresh-1",
      freshnessLeaseSha256: digest,
      witnessValidityEpoch: 1,
      expectedReceiver: { role: "agent", id: "agent-1" },
      receiverRole: "agent",
      receiverId: "agent-1",
      receiverIncarnation: "agent-1-boot-2",
      leaseHolderIncarnation: "executor-3",
      leaseAcquisitionId: "lease-acquisition-9",
      leaseAcquisitionTokenSha256: digest,
      effectSha256: digest,
      requestSha256: digest,
      resultSha256: digest,
      journal: { fileId: "receiver.wal", sequence: 7, offset: 512, recordSha256: digest },
      status: "Activated",
      observedAtMonotonicNs: 9000,
    };
    expect(() => validateVersionedDocument(attestation, "chaos.receiver-attestation/v1")).not.toThrow();
    const missingJournal = clone(attestation);
    delete (missingJournal as { journal?: unknown }).journal;
    expect(() => validateVersionedDocument(missingJournal, "chaos.receiver-attestation/v1")).toThrow("validation failed");
  });
});

function signedActionEnvelopeWithPayloadSize(payloadSize: number): unknown {
  const digest = "a".repeat(64);
  const base = {
    schemaVersion: "chaos.action-identity/v1",
    campaignId: "campaign-size",
    scenarioId: "C03",
    actionId: "action-size",
    episode: 1,
    phase: "effect",
    admissionHeadSha256: digest,
    rootGeneration: 1,
    storageGeneration: null,
    freshnessLeaseId: "fresh-1",
    freshnessLeaseSha256: digest,
    witnessValidityEpoch: 1,
    capabilityManifestSha256: digest,
    campaignAdmissionSha256: digest,
    phaseTuple: { scenarioId: "C03", universe: 0, episode: 1, phase: "effect" },
    actionType: "process-signal",
    expectedReceiver: { role: "agent", id: "agent-1", incarnation: "agent-1-boot-1" },
    executorTerm: 1,
    universe: 0,
    target: "",
    leaseHolderIncarnation: "executor-1",
    leaseAcquisitionId: "lease-1",
    leaseAcquisitionTokenSha256: digest,
    evidenceTemplateSha256: digest,
    bindingRootSha256: digest,
    requestSha256: digest,
  };
  const emptyBytes = Buffer.from(JSON.stringify(base));
  const paddingLength = payloadSize - emptyBytes.byteLength;
  if (paddingLength < 1) throw new Error("payload fixture size is too small");
  const payloadBytes = Buffer.from(JSON.stringify({ ...base, target: "x".repeat(paddingLength) }));
  if (payloadBytes.byteLength !== payloadSize) throw new Error("payload fixture size calculation drifted");
  const envelope = {
    schemaVersion: "chaos.signed-control-envelope/v2" as const,
    protocolVersion: 2 as const,
    payloadType: "action-identity" as const,
    payloadBase64: payloadBytes.toString("base64"),
    payloadSha256: createHash("sha256").update(payloadBytes).digest("hex"),
    keyId: "controller-rfc8032",
    signatureBase64: "",
  };
  const seed = Buffer.from("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "hex");
  const privateKey = createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]),
    format: "der",
    type: "pkcs8",
  });
  envelope.signatureBase64 = sign(null, signedEnvelopePreimage(envelope, payloadBytes), privateKey).toString("base64");
  return envelope;
}

describe("campaign authority boundary", () => {
  test("begins Declared then CampaignAdmitted with EAD and rejects local-only evidence promotion", () => {
    const position = (sequence: number) => ({ sourceId: "runner", fileId: "campaign.wal", executorTerm: 1, sequence, offset: 0, recordSha256: String(sequence).repeat(64).slice(0, 64) });
    const lifecycle = { schemaVersion: "chaos.campaign-lifecycle/v1", campaignId: "campaign-1", admissionHeadSha256: "b".repeat(64), entries: [{ state: "Declared", position: position(1), eadEvidenceSha256: null }, { state: "CampaignAdmitted", position: position(2), eadEvidenceSha256: "a".repeat(64) }] };
    expect(() => validateCampaignLifecycle(lifecycle)).not.toThrow();
    expect(() => loadVerifiedCampaignEad(undefined as never, undefined as never)).toThrow("opaque verified credential");
    expect(() => validateSpecimenDeclaration({ evidenceScope: "local-posix-c03-only" }, capabilities)).toThrow("cannot be promoted");
  });
});

describe("credential-unseal durable gate", () => {
  const digest = "a".repeat(64);
  const base = {
    schemaVersion: "chaos.credential-unseal-lease/v1", leaseId: "lease-1", campaignId: "campaign-1", eadEvidenceSha256: digest, executorPodUid: "pod-1", canonicalContainerId: `containerd://${"b".repeat(64)}`,
    rootGeneration: 1, admissionHeadSha256: digest, freshnessLeaseSha256: digest, credentiallessAttestationSha256: "c".repeat(64), executorEpochAdmissionSha256: "d".repeat(64),
    tokenAudience: "chaos.cortexkit.dev/executor", tokenPodUid: "pod-1", tokenExpiresAt: "2026-07-11T00:00:00Z", tokenResponseSha256: digest, generationKeyFingerprintSha256: digest,
    casTransition: "Issued->Consumed", acknowledgementState: "Unknown", ackPolicy: "NoRetransmit", crashAfterConsumeOutcome: "InfrastructureFailed", executorReplacementAllowed: false,
  };
  const position = (sequence: number, offset: number, record: string) => ({ sourceId: "executor-wal", fileId: "executor.db-wal", executorTerm: 7, sequence, offset, recordSha256: record.repeat(64) });
  const admission = position(9, 0, "0");
  test("represents Issued/Held, Consumed/Held crash window, then Released", () => {
    const issued = { ...base, executorEpochAdmissionPosition: admission, credentialState: "Issued", receiveGateState: "Held", issuedPosition: position(10, 100, "1"), consumePosition: null, releasePosition: null };
    const consumedHeld = { ...base, executorEpochAdmissionPosition: admission, credentialState: "Consumed", receiveGateState: "Held", issuedPosition: position(10, 100, "1"), consumePosition: position(11, 20, "2"), releasePosition: null };
    const released = { ...base, executorEpochAdmissionPosition: admission, credentialState: "Consumed", receiveGateState: "Released", issuedPosition: position(10, 100, "1"), consumePosition: position(11, 20, "2"), releasePosition: position(12, 4, "3") };
    for (const state of [issued, consumedHeld, released]) expect(() => validateCredentialUnsealLease(state)).not.toThrow();
    expect(() => validateCredentialUnsealLease({ ...issued, receiveGateState: "Released" })).toThrow();
    expect(() => validateCredentialUnsealLease({ ...issued, executorEpochAdmissionPosition: position(10, 100, "0") })).toThrow("admission");
    expect(() => validateCredentialUnsealLease({ ...issued, executorEpochAdmissionPosition: position(11, 0, "0") })).toThrow("admission");
    expect(() => validateCredentialUnsealLease({ ...issued, executorEpochAdmissionPosition: { ...admission, fileId: "other" } })).toThrow("exact sourceId");
    expect(() => validateCredentialUnsealLease({ ...issued, executorEpochAdmissionPosition: { ...admission, executorTerm: 8 } })).toThrow("exact sourceId");
    expect(() => validateCredentialUnsealLease({ ...consumedHeld, consumePosition: position(10, 100, "2") })).toThrow("exact consume position");
    expect(() => validateCredentialUnsealLease({ ...consumedHeld, consumePosition: position(9, 200, "2") })).toThrow("exact consume position");
    expect(() => validateCredentialUnsealLease({ ...consumedHeld, consumePosition: { ...position(11, 20, "2"), executorTerm: 8 } })).toThrow("exact sourceId");
    expect(() => validateCredentialUnsealLease({ ...released, releasePosition: position(11, 20, "3") })).toThrow("strictly follow");
    expect(() => validateCredentialUnsealLease({ ...released, releasePosition: position(11, 10, "3") })).toThrow("strictly follow");
    expect(() => validateCredentialUnsealLease({ ...released, releasePosition: { ...position(12, 4, "3"), sourceId: "other" } })).toThrow("exact sourceId");
    expect(() => validateCredentialUnsealLease({ ...released, acknowledgementState: "Acknowledged" })).toThrow();
    expect(() => validateCredentialUnsealLease({ ...released, ackPolicy: "Retransmit" })).toThrow();
    expect(() => validateCredentialUnsealLease({ ...released, executorReplacementAllowed: true })).toThrow();
  });
});

describe("signed control envelope golden fixtures", () => {
  test("verifies and dispatches the exact signed payload bytes to their strict schema", () => {
    const envelope = JSON.parse(readFileSync("fixtures/chaos-wire/signed-envelope.valid.json", "utf8")) as unknown;
    const trustedKeyring = JSON.parse(readFileSync("fixtures/chaos-wire/trusted-keyring.valid.json", "utf8")) as TrustedEd25519Keyring;
    const { payloadBytes, payload } = inspectVerifiedSignedEnvelope(validateFixtureEnvelope(envelope, trustedKeyring));
    expect(JSON.parse(Buffer.from(payloadBytes).toString("utf8"))).toEqual(payload);
    expect(payload).toMatchObject({ schemaVersion: "chaos.action-identity/v1", actionId: "action-001", target: "broca-module" });
    const token = validateFixtureEnvelope(envelope, trustedKeyring); const inspection = inspectVerifiedSignedEnvelope(token); (inspection.payload as unknown as Record<string, unknown>).actionId = "mutated"; inspection.envelope.keyId = "mutated"; inspection.rawBytes[0] = 0; expect(inspectVerifiedSignedEnvelope(token).payload).toMatchObject({ actionId: "action-001" });
  });

  test("accepts the committed schema-valid real-signed issuance-only spawn golden", () => {
    const bytes = readFileSync("fixtures/chaos-wire/signed-envelope.spawn-lease.valid.json");
    const keyring = JSON.parse(readFileSync("fixtures/chaos-wire/trusted-keyring.spawn.valid.json", "utf8")) as TrustedEd25519Keyring;
    const inspected = inspectVerifiedSignedEnvelope(validateSignedEnvelopeBytes(bytes, keyring));
    expect(inspected.payload).toMatchObject({ schemaVersion: "chaos.spawn-lease/v1", spawnLeaseId: "spawn-1", freshnessLease: { digestSha256: "e".repeat(64) }, executableRootLease: { policy: "FinalExecutableRoot" } });
    expect(inspected.signerSpkiSha256).toBe((inspected.payload as unknown as { hostWitnessSignerSpkiSha256: string }).hostWitnessSignerSpkiSha256);
  });

  test("derives and binds a receiver signer to its signed role and identity", () => {
    const envelope = JSON.parse(readFileSync("fixtures/chaos-wire/signed-envelope.receiver-attestation.valid.json", "utf8")) as unknown;
    const trustedKeyring = JSON.parse(readFileSync("fixtures/chaos-wire/trusted-keyring.valid.json", "utf8")) as TrustedEd25519Keyring;
    expect(inspectVerifiedSignedEnvelope(validateFixtureEnvelope(envelope, trustedKeyring)).payload).toMatchObject({
      schemaVersion: "chaos.receiver-attestation/v1",
      receiverRole: "agent",
      receiverId: "agent-1",
    });
  });

  test("joins every signed action field to an exactly enrolled receiver identity", () => {
    const trustedKeyring = JSON.parse(readFileSync("fixtures/chaos-wire/trusted-keyring.valid.json", "utf8")) as TrustedEd25519Keyring;
    const action = validateSignedEnvelopeBytes(readFileSync("fixtures/chaos-wire/signed-envelope.valid.json"), trustedKeyring);
    const receiverSource = JSON.parse(readFileSync("fixtures/chaos-wire/signed-envelope.receiver-attestation.valid.json", "utf8")) as SignedControlEnvelope;
    const validReceiver = validateSignedEnvelopeBytes(Buffer.from(canonicalJson(receiverSource)), trustedKeyring);
    expect(() => verifyActionReceiverAttestation(action, validReceiver)).not.toThrow();
    const seed = Buffer.alloc(32, 1); const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
    const mutations: Array<(payload: Record<string, unknown>) => void> = [
      (payload) => { payload.campaignId = "other"; }, (payload) => { payload.scenarioId = "C04"; }, (payload) => { payload.universe = 1; },
      (payload) => { payload.episode = 2; }, (payload) => { payload.phase = "heal"; }, (payload) => { payload.actionId = "other"; },
      (payload) => { payload.actionEnvelopeSha256 = "0".repeat(64); }, (payload) => { payload.admissionHeadSha256 = "0".repeat(64); },
      (payload) => { payload.rootGeneration = 2; }, (payload) => { payload.freshnessLeaseId = "other"; }, (payload) => { payload.freshnessLeaseSha256 = "0".repeat(64); },
      (payload) => { payload.witnessValidityEpoch = 2; }, (payload) => { payload.leaseAcquisitionId = "other"; }, (payload) => { payload.requestSha256 = "0".repeat(64); },
    ];
    for (const mutate of mutations) {
      const payload = JSON.parse(Buffer.from(receiverSource.payloadBase64, "base64").toString("utf8")) as Record<string, unknown>; mutate(payload); const payloadBytes = Buffer.from(canonicalJson(payload));
      const envelope: SignedControlEnvelope = { ...receiverSource, payloadBase64: payloadBytes.toString("base64"), payloadSha256: createHash("sha256").update(payloadBytes).digest("hex"), signatureBase64: "" };
      envelope.signatureBase64 = sign(null, signedEnvelopePreimage(envelope, payloadBytes), privateKey).toString("base64");
      const receiver = validateSignedEnvelopeBytes(Buffer.from(canonicalJson(envelope)), trustedKeyring);
      expect(() => verifyActionReceiverAttestation(action, receiver)).toThrow("exact action");
    }
    const receiverIncarnationPayload = JSON.parse(Buffer.from(receiverSource.payloadBase64, "base64").toString("utf8")) as Record<string, unknown>; receiverIncarnationPayload.receiverIncarnation = "other";
    const receiverIncarnationBytes = Buffer.from(canonicalJson(receiverIncarnationPayload)); const receiverIncarnationEnvelope: SignedControlEnvelope = { ...receiverSource, payloadBase64: receiverIncarnationBytes.toString("base64"), payloadSha256: createHash("sha256").update(receiverIncarnationBytes).digest("hex"), signatureBase64: "" };
    receiverIncarnationEnvelope.signatureBase64 = sign(null, signedEnvelopePreimage(receiverIncarnationEnvelope, receiverIncarnationBytes), privateKey).toString("base64");
    const otherEnrollment: TrustedEd25519Keyring = { ...trustedKeyring, "agent-fixture": { ...trustedKeyring["agent-fixture"]!, receiverIncarnation: "other" } };
    const otherReceiver = validateSignedEnvelopeBytes(Buffer.from(canonicalJson(receiverIncarnationEnvelope)), otherEnrollment);
    expect(() => verifyActionReceiverAttestation(action, otherReceiver)).toThrow("receiverIncarnation");

    const actionSource = JSON.parse(readFileSync("fixtures/chaos-wire/signed-envelope.valid.json", "utf8")) as SignedControlEnvelope; const actionPayload = JSON.parse(Buffer.from(actionSource.payloadBase64, "base64").toString("utf8")) as Record<string, unknown>;
    (actionPayload.expectedReceiver as Record<string, unknown>).incarnation = "other"; const actionBytes = Buffer.from(canonicalJson(actionPayload)); const changedActionEnvelope: SignedControlEnvelope = { ...actionSource, payloadBase64: actionBytes.toString("base64"), payloadSha256: createHash("sha256").update(actionBytes).digest("hex"), signatureBase64: "" };
    const controllerSeed = Buffer.from("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "hex"); const controllerKey = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), controllerSeed]), format: "der", type: "pkcs8" });
    changedActionEnvelope.signatureBase64 = sign(null, signedEnvelopePreimage(changedActionEnvelope, actionBytes), controllerKey).toString("base64"); const changedAction = validateSignedEnvelopeBytes(Buffer.from(canonicalJson(changedActionEnvelope)), trustedKeyring);
    const matchingDigestPayload = JSON.parse(Buffer.from(receiverSource.payloadBase64, "base64").toString("utf8")) as Record<string, unknown>; matchingDigestPayload.actionEnvelopeSha256 = createHash("sha256").update(canonicalJson(changedActionEnvelope)).digest("hex"); const matchingDigestBytes = Buffer.from(canonicalJson(matchingDigestPayload)); const matchingDigestEnvelope: SignedControlEnvelope = { ...receiverSource, payloadBase64: matchingDigestBytes.toString("base64"), payloadSha256: createHash("sha256").update(matchingDigestBytes).digest("hex"), signatureBase64: "" };
    matchingDigestEnvelope.signatureBase64 = sign(null, signedEnvelopePreimage(matchingDigestEnvelope, matchingDigestBytes), privateKey).toString("base64"); const matchingDigestReceiver = validateSignedEnvelopeBytes(Buffer.from(canonicalJson(matchingDigestEnvelope)), trustedKeyring);
    expect(() => verifyActionReceiverAttestation(changedAction, matchingDigestReceiver)).toThrow("receiverIncarnation");

    const wrongEnrollment: TrustedEd25519Keyring = { ...trustedKeyring, "agent-fixture": { ...trustedKeyring["agent-fixture"]!, receiverIncarnation: "other" } };
    expect(() => validateSignedEnvelopeBytes(Buffer.from(canonicalJson(receiverSource)), wrongEnrollment)).toThrow("exact receiverId and incarnationId");
  });

  test("rejects pre-authorization grants and invalid durable grant transitions", () => {
    const keyring = JSON.parse(readFileSync("fixtures/chaos-wire/trusted-keyring.valid.json", "utf8")) as TrustedEd25519Keyring;
    const envelope = JSON.parse(readFileSync("fixtures/chaos-wire/signed-envelope.generation-grant-response.valid.json", "utf8")) as unknown;
    const verifiedGrantEnvelope = validateFixtureEnvelope(envelope, keyring);
    const response = inspectVerifiedSignedEnvelope(verifiedGrantEnvelope).payload;
    const lifecycle = JSON.parse(readFileSync("fixtures/chaos-wire/generation-grant-lifecycle.valid.json", "utf8")) as unknown;
    expect(() => validateGenerationGrantResponseLifecycle(response, lifecycle)).not.toThrow();
    expect(() => verifyGrantConsumed(verifiedGrantEnvelope, verifiedGrantEnvelope as unknown as Parameters<typeof verifyGrantConsumed>[1], lifecycle as unknown as Parameters<typeof verifyGrantConsumed>[2])).toThrow("native durable lifecycle tokens");
    const adverse = JSON.parse(readFileSync("fixtures/chaos-wire/generation-grant-lifecycle.adverse.json", "utf8")) as Array<{ lifecycle: unknown }>;
    for (const fixture of adverse) expect(() => validateGenerationGrantLifecycle(fixture.lifecycle)).toThrow();
  });

  test("verifies the nested host witness under the disjoint host-witness key role", () => {
    const envelope = JSON.parse(readFileSync("fixtures/chaos-wire/signed-envelope.generation-grant-response.valid.json", "utf8")) as unknown;
    const trustedKeyring = JSON.parse(readFileSync("fixtures/chaos-wire/trusted-keyring.valid.json", "utf8")) as TrustedEd25519Keyring;
    const validated = inspectVerifiedSignedEnvelope(validateFixtureEnvelope(envelope, trustedKeyring));
    expect(validated.payload).toMatchObject({ schemaVersion: "chaos.generation-grant-response/v1", grantId: "grant-1" });
    expect(validated.hostWitness).toMatchObject({ schemaVersion: "chaos.host-witness/v1", agentIncarnationId: "agent-1-boot-1", canonicalContainerId: `containerd://${"a".repeat(64)}` });
  });

  test("rejects noncanonical JSON integer lexemes identically before typed parsing", () => {
    const keyring = JSON.parse(readFileSync("fixtures/chaos-wire/trusted-keyring.valid.json", "utf8")) as TrustedEd25519Keyring; const source = JSON.parse(readFileSync("fixtures/chaos-wire/signed-envelope.valid.json", "utf8")) as SignedControlEnvelope;
    const seed = Buffer.from("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "hex"); const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
    for (const lexical of ["1.0", "1e0", "-0"]) { const bytes = Buffer.from(Buffer.from(source.payloadBase64, "base64").toString().replace('"executorTerm":7', `"executorTerm":${lexical}`)); const envelope = { ...source, payloadBase64: bytes.toString("base64"), payloadSha256: createHash("sha256").update(bytes).digest("hex"), signatureBase64: "" }; envelope.signatureBase64 = sign(null, signedEnvelopePreimage(envelope, bytes), privateKey).toString("base64"); expect(() => validateFixtureEnvelope(envelope, keyring)).toThrow("canonical integer lexical form"); }
  });

  test("accepts the safe integer maximum and rejects 2^53 and 2^53+1 from shared fixtures", () => {
    const fixture = JSON.parse(readFileSync("fixtures/chaos-wire/signed-envelope.integer-boundaries.json", "utf8")) as {
      trustedKeyring: TrustedEd25519Keyring;
      maxAccepted: unknown;
      rejected: Array<{ name: string; errorContains: string; envelope: unknown }>;
    };
    expect(inspectVerifiedSignedEnvelope(validateFixtureEnvelope(fixture.maxAccepted, fixture.trustedKeyring)).payload).toMatchObject({ executorTerm: 9_007_199_254_740_991 });
    for (const rejected of fixture.rejected) {
      expect(() => validateFixtureEnvelope(rejected.envelope, fixture.trustedKeyring), rejected.name).toThrow(rejected.errorContains);
    }
  });

  test("accepts exactly 1 MiB and rejects the first decoded byte above the shared limit", () => {
    const limits = JSON.parse(readFileSync("fixtures/chaos-wire/payload-size-boundaries.json", "utf8")) as {
      maxDecodedPayloadBytes: number;
      firstRejectedDecodedPayloadBytes: number;
    };
    const trustedKeyring = JSON.parse(readFileSync("fixtures/chaos-wire/trusted-keyring.valid.json", "utf8")) as TrustedEd25519Keyring;
    expect(inspectVerifiedSignedEnvelope(validateFixtureEnvelope(signedActionEnvelopeWithPayloadSize(limits.maxDecodedPayloadBytes), trustedKeyring)).payload).toMatchObject({ actionId: "action-size" });
    expect(() => validateFixtureEnvelope(signedActionEnvelopeWithPayloadSize(limits.firstRejectedDecodedPayloadBytes), trustedKeyring)).toThrow("exceeds 1 MiB");
  });

  test("enforces shared raw envelope byte and trailing-whitespace boundaries", () => {
    const limits = JSON.parse(readFileSync("fixtures/chaos-wire/raw-envelope-boundaries.json", "utf8")) as { firstRejectedEnvelopeBytes: number; trailingSuffixBase64: string };
    const bytes = readFileSync("fixtures/chaos-wire/signed-envelope.valid.json"); const keyring = JSON.parse(readFileSync("fixtures/chaos-wire/trusted-keyring.valid.json", "utf8")) as TrustedEd25519Keyring;
    expect(inspectVerifiedSignedEnvelope(validateSignedEnvelopeBytes(bytes, keyring)).payload).toMatchObject({ actionId: "action-001" });
    expect(() => validateSignedEnvelopeBytes(Buffer.concat([bytes, Buffer.from(limits.trailingSuffixBase64, "base64")]), keyring)).toThrow("trailing whitespace");
    expect(() => validateSignedEnvelopeBytes(Buffer.alloc(limits.firstRejectedEnvelopeBytes, 0x20), keyring)).toThrow("exceeds");
  });

  test("rejects every shared signature, trust, context, and typed-payload substitution", () => {
    const fixtureSet = JSON.parse(readFileSync("fixtures/chaos-wire/signed-envelope.adverse.json", "utf8")) as AdverseFixtureSet;
    expect(fixtureSet.cases.length).toBeGreaterThan(0);
    for (const fixture of fixtureSet.cases) {
      const keyring = fixture.trustedKeyring ?? fixtureSet.defaultTrustedKeyring;
      expect(() => validateFixtureEnvelope(fixture.envelope, keyring), fixture.name).toThrow(fixture.errorContains);
    }
  });
});


test("pins the exact committed Broca provenance bytes and every reviewed field", () => {
  const bytes = readFileSync("chaos/broca-provenance.yaml");
  const broca = parseVersionedText(bytes.toString("utf8"), "chaos.reviewed-dependency-provenance/v1");
  const mutations: Array<(value: Record<string, unknown>) => void> = [
    (value) => { value.repository = "https://github.com/other/broca"; },
    (value) => { value.tag = "v0.1.1"; },
    (value) => { value.headSha = "f".repeat(40); },
    (value) => { (value.subconsciousCompatibility as Record<string, unknown>).repository = "https://github.com/other/subconscious"; },
    (value) => { (value.subconsciousCompatibility as Record<string, unknown>).headSha = "f".repeat(40); },
    (value) => { delete value.subconsciousCompatibility; },
    (value) => { (value.expectedVersionProbes as Record<string, unknown>)["ck-broca"] = "ck-broca 0.1.1"; },
    (value) => { (value.expectedVersionProbes as Record<string, unknown>)["broca-run"] = "broca-run 0.1.1"; },
    (value) => { (value.expectedVersionProbes as Record<string, unknown>)["broca-session"] = "broca-session 0.1.1"; },
    (value) => { (value.requiredReleaseBuildInputs as string[])[0] = "other.sha256"; },
    (value) => { (value.requiredReleaseBuildInputs as string[]).pop(); },
  ];
  for (const mutate of mutations) { const changed = structuredClone(broca); mutate(changed); expect(() => validateVersionedDocument(changed, "chaos.reviewed-dependency-provenance/v1")).toThrow("validation failed"); }
});
