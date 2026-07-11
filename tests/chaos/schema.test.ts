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
  envelope: unknown;
}

function clone<T>(value: T): T {
  return structuredClone(value);
}

const capabilities = validateCapabilityManifest(loadVersionedFile("chaos/capabilities.yaml"));

describe("versioned chaos schemas", () => {
  test("validates source-owned capabilities and pinned platform dependencies", () => {
    expect(capabilities.scenarios.map((scenario) => scenario.id)).toHaveLength(12);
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
      requiredCapabilities: ["process-signals", "shared-pid-namespace", "durable-provider-latch"],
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
  test("returns the exact signed payload bytes after verifying their digest", () => {
    const fixture = JSON.parse(readFileSync("fixtures/chaos-wire/signed-envelope.valid.json", "utf8")) as unknown;
    const { payloadBytes } = validateSignedEnvelope(fixture);
    expect(Buffer.from(payloadBytes).toString("utf8")).toBe('{"action":"freeze","actionId":"action-001"}');
  });

  test("rejects every shared adverse fixture", () => {
    const fixtures = JSON.parse(readFileSync("fixtures/chaos-wire/signed-envelope.adverse.json", "utf8")) as AdverseFixture[];
    expect(fixtures.length).toBeGreaterThan(0);
    for (const fixture of fixtures) {
      expect(() => validateSignedEnvelope(fixture.envelope), fixture.name).toThrow(fixture.errorContains);
    }
  });
});
