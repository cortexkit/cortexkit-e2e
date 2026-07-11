import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";

import {
  loadVersionedFile,
  validateCapabilityManifest,
  validateSignedEnvelope,
  validateSpecimenDeclaration,
  validateVersionedDocument,
  type SignerRole,
  type TrustedEd25519Keyring,
} from "../../src/chaos/schema.js";

interface AdverseFixture {
  name: string;
  errorContains: string;
  trustedKeyring?: TrustedEd25519Keyring;
  expectedSignerRole?: SignerRole;
  envelope: unknown;
}

interface AdverseFixtureSet {
  defaultTrustedKeyring: TrustedEd25519Keyring;
  defaultExpectedSignerRole: SignerRole;
  cases: AdverseFixture[];
}

type ExpectedScenarioRow = [id: string, tiers: string, gated: boolean, checkers: string, budgetMode: string, capabilities: string];

const EXPECTED_SCENARIO_ROWS: ExpectedScenarioRow[] = [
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

function clone<T>(value: T): T {
  return structuredClone(value);
}

const capabilities = validateCapabilityManifest(loadVersionedFile("chaos/capabilities.yaml"));

describe("versioned chaos schemas", () => {
  test("validates source-owned capabilities and pinned platform dependencies", () => {
    const scenarioRows: ExpectedScenarioRow[] = capabilities.scenarios.map((scenario) => [
      scenario.id,
      scenario.tiers.join(","),
      scenario.capabilityGated,
      scenario.requiredCheckers.join(","),
      scenario.checkerModes?.BUD ?? "",
      scenario.requiredCapabilities.join(","),
    ]);
    expect(scenarioRows).toEqual(EXPECTED_SCENARIO_ROWS);
    expect(capabilities.checkers.map((checker) => checker.id)).toContain("WDG");
    const platform = loadVersionedFile("chaos/platform-versions.yaml", "chaos.platform-dependencies/v1");
    const binary = (platform.k3s as { binary: { assetUrl: string; target: string; sha256: string; checksumUrl: string } }).binary;
    expect(binary).toEqual({
      assetUrl: "https://github.com/k3s-io/k3s/releases/download/v1.35.6%2Bk3s1/k3s",
      target: "x86_64-unknown-linux-gnu",
      sha256: "2b52a2c1ca6eb502e2a0ffa1a4cf79eef94875926577c1e43347ed292cc92432",
      checksumUrl: "https://github.com/k3s-io/k3s/releases/download/v1.35.6%2Bk3s1/sha256sum-amd64.txt",
    });
    const missingDigest = clone(platform);
    delete ((missingDigest.k3s as { binary: Record<string, unknown> }).binary).sha256;
    expect(() => validateVersionedDocument(missingDigest, "chaos.platform-dependencies/v1")).toThrow("validation failed");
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
    reinterpreted.scenarios[0]!.requiredCheckers.splice(1, 1);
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
    const selectedCheckers = ["ACT", "DUR", "DS", "HH", "ISO", "BUD", "SET", "REC", "BYT"] as const;
    const specimen = {
      schemaVersion: "chaos.specimen-declaration/v1",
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
    expect(() => validateSpecimenDeclaration(formerlyVacuous, capabilities)).toThrow("selected checker DUR has no consuming assertion");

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
      containerName: "stackd",
      ephemeralPublicKeyBase64: publicKey,
      bootNonceBase64: bootNonce,
      serviceAccountTokenAudience: "chaos.cortexkit.dev",
      serviceAccountTokenSha256: digest,
      requestId: "request-1",
    };
    expect(() => validateVersionedDocument(request, "chaos.generation-grant-request/v1")).not.toThrow();
    expect(() => validateVersionedDocument({ ...request, containerId: "caller-asserted" }, "chaos.generation-grant-request/v1")).toThrow("validation failed");

    const response = {
      schemaVersion: "chaos.generation-grant-response/v1",
      campaignId: "campaign-1",
      universe: 2,
      podUid: "pod-uid",
      containerName: "stackd",
      canonicalContainerId: `containerd://${"b".repeat(64)}`,
      initPid: 42,
      initStartTimeTicks: 12345,
      bootNonceBase64: bootNonce,
      ephemeralPublicKeyBase64: publicKey,
      podResourceVersion: "871",
      containerStartedAt: "2026-07-11T00:00:00Z",
      generationEpoch: 9,
      executorTerm: 3,
      leaseHolderIncarnation: "executor-3",
      leaseAcquisitionId: "lease-acquisition-9",
      witnessSha256: digest,
      witnessSignatureBase64: Buffer.alloc(64, 3).toString("base64"),
      requestSha256: digest,
      grantId: "grant-1",
      state: "Prepared",
    };
    expect(() => validateVersionedDocument(response, "chaos.generation-grant-response/v1")).not.toThrow();
    const missingLeaseIdentity = clone(response);
    delete (missingLeaseIdentity as { leaseAcquisitionId?: string }).leaseAcquisitionId;
    expect(() => validateVersionedDocument(missingLeaseIdentity, "chaos.generation-grant-response/v1")).toThrow("validation failed");

    const attestation = {
      schemaVersion: "chaos.receiver-attestation/v1",
      campaignId: "campaign-1",
      universe: 2,
      actionId: "action-1",
      episode: 4,
      executorTerm: 3,
      receiverId: "agent-1",
      receiverIncarnation: "agent-1-boot-2",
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

describe("signed control envelope golden fixtures", () => {
  test("verifies and dispatches the exact signed payload bytes to their strict schema", () => {
    const envelope = JSON.parse(readFileSync("fixtures/chaos-wire/signed-envelope.valid.json", "utf8")) as unknown;
    const trustedKeyring = JSON.parse(readFileSync("fixtures/chaos-wire/trusted-keyring.valid.json", "utf8")) as TrustedEd25519Keyring;
    const { payloadBytes, payload } = validateSignedEnvelope(envelope, trustedKeyring, "controller");
    expect(JSON.parse(Buffer.from(payloadBytes).toString("utf8"))).toEqual(payload);
    expect(payload).toMatchObject({ schemaVersion: "chaos.action-identity/v1", actionId: "action-001", target: "broca-module" });
  });

  test("rejects every shared signature, trust, context, and typed-payload substitution", () => {
    const fixtureSet = JSON.parse(readFileSync("fixtures/chaos-wire/signed-envelope.adverse.json", "utf8")) as AdverseFixtureSet;
    expect(fixtureSet.cases.length).toBeGreaterThan(0);
    for (const fixture of fixtureSet.cases) {
      const keyring = fixture.trustedKeyring ?? fixtureSet.defaultTrustedKeyring;
      const role = fixture.expectedSignerRole ?? fixtureSet.defaultExpectedSignerRole;
      expect(() => validateSignedEnvelope(fixture.envelope, keyring, role), fixture.name).toThrow(fixture.errorContains);
    }
  });
});
