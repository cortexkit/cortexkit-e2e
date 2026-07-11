import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";

import {
  loadVersionedFile,
  validateCapabilityManifest,
  validateSignedEnvelope,
  validateSpecimenDeclaration,
  validateVersionedDocument,
} from "../../src/chaos/schema.js";

interface AdverseFixture {
  name: string;
  errorContains: string;
  trustedKeyring?: Readonly<Record<string, string>>;
  envelope: unknown;
}

interface AdverseFixtureSet {
  defaultTrustedKeyring: Readonly<Record<string, string>>;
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
    expect(() => loadVersionedFile("chaos/platform-versions.yaml", "chaos.platform-dependencies/v1")).not.toThrow();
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

    const unsupported: unknown = clone(capabilities);
    const unsupportedRecord = unsupported as { checkers: Array<{ id: string }> };
    unsupportedRecord.checkers[0]!.id = "VACUOUS";
    expect(() => validateCapabilityManifest(unsupported)).toThrow("validation failed");
  });

  test("requires declared scenario capabilities, supported checkers, and unique assertions", () => {
    const specimen = {
      schemaVersion: "chaos.specimen-declaration/v1",
      campaignId: "campaign-1",
      scenarioId: "C03",
      universe: 0,
      seed: 7,
      requiredCapabilities: ["guarded-process-signals", "durable-provider-latch"],
      selectedCheckers: ["ACT", "DUR", "SET", "REC", "BYT", "DS", "HH", "ISO", "BUD"],
      assertions: [
        { id: "activation", checker: "ACT", positiveEvidence: "target stopped", rejects: "target still running" },
      ],
    };
    expect(validateSpecimenDeclaration(specimen, capabilities).scenarioId).toBe("C03");

    const missing = clone(specimen);
    missing.requiredCapabilities.pop();
    expect(() => validateSpecimenDeclaration(missing, capabilities)).toThrow("omits scenario capability");

    const duplicate = clone(specimen);
    duplicate.assertions.push(clone(duplicate.assertions[0]!));
    expect(() => validateSpecimenDeclaration(duplicate, capabilities)).toThrow("duplicate id");
  });
});

describe("signed control envelope golden fixtures", () => {
  test("verifies the Ed25519 signature over the exact domain-separated payload bytes", () => {
    const envelope = JSON.parse(readFileSync("fixtures/chaos-wire/signed-envelope.valid.json", "utf8")) as unknown;
    const trustedKeyring = JSON.parse(readFileSync("fixtures/chaos-wire/trusted-keyring.valid.json", "utf8")) as Readonly<Record<string, string>>;
    const { payloadBytes } = validateSignedEnvelope(envelope, trustedKeyring);
    expect(Buffer.from(payloadBytes).toString("utf8")).toBe('{"action":"freeze","actionId":"action-001"}');
  });

  test("rejects every shared signature, trust, and context substitution", () => {
    const fixtureSet = JSON.parse(readFileSync("fixtures/chaos-wire/signed-envelope.adverse.json", "utf8")) as AdverseFixtureSet;
    expect(fixtureSet.cases.length).toBeGreaterThan(0);
    for (const fixture of fixtureSet.cases) {
      const keyring = fixture.trustedKeyring ?? fixtureSet.defaultTrustedKeyring;
      expect(() => validateSignedEnvelope(fixture.envelope, keyring), fixture.name).toThrow(fixture.errorContains);
    }
  });
});
