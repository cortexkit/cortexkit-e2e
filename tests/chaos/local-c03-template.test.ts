import { expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ChaosEvidence } from "../../src/chaos/evidence.js";
import { localC03EvidenceTemplate } from "../../src/chaos/local-c03-template.js";

function template() {
  return localC03EvidenceTemplate({
    campaignId: "local-c03-template-unit",
    actionId: "action-0",
    sendId: "send-0",
    targetRole: "broca",
    nonce: "nonce-0",
    inputDigest: "input-digest",
    expectedToolText: "1: nonce-0\n",
    artifactPins: {
      subcCore: "subc-digest",
      ck: "ck-digest",
      runnerModule: "broca-digest",
      runnerSession: "session-digest",
      aft: "aft-digest",
    },
  });
}

test("local C03 template validates its ordering references and honest unknown-health contract", () => {
  const spec = template();
  const assertionIds = new Set(spec.assertions.map((assertion) => assertion.id));
  for (const ordering of spec.orderings ?? []) {
    expect(assertionIds.has(ordering.beforeAssertionId)).toBe(true);
    expect(assertionIds.has(ordering.afterAssertionId)).toBe(true);
    expect(ordering.authority?.sourceId).toBe("causal-order");
    expect(spec.assertions.some((assertion) => assertion.id === `causal-${ordering.id}`)).toBe(true);
  }
  expect(spec.sources).toContainEqual({ id: "causal-order", path: "causal-order.jsonl", format: "jsonl" });
  expect(spec.assertions.find((assertion) => assertion.id === "post-wal")?.predicate.all).toContainEqual({
    path: "fenceTransitionCount",
    op: "gte",
    value: 1,
  });

  const supervisorHealthClauses = spec.assertions
    .filter((assertion) => assertion.sourceId === "supervisor")
    .flatMap((assertion) => assertion.predicate.all)
    .filter((clause) => clause.path === "health.status");
  expect(supervisorHealthClauses).toHaveLength(2);
  expect(supervisorHealthClauses.every((clause) => clause.op === "eq" && clause.value === "unknown")).toBe(true);

  const root = mkdtempSync(join(tmpdir(), "cke2e-local-c03-template-"));
  try {
    const evidence = new ChaosEvidence(root, spec);
    evidence.close();
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
