import { expect, test } from "bun:test";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ChaosEvidence, type EvidenceTemplateSpec } from "../../src/chaos/evidence.js";
import { localC03EvidenceTemplate } from "../../src/chaos/local-c03-template.js";
import { runChaosPreflight } from "../../src/chaos/preflight.js";

function template(artifactPins: Record<string, string> = {
  subcCore: "subc-digest",
  ck: "ck-digest",
  runnerModule: "broca-digest",
  runnerSession: "session-digest",
  aft: "aft-digest",
}) {
  return localC03EvidenceTemplate({
    campaignId: "local-c03-template-unit",
    actionId: "action-0",
    sendId: "send-0",
    targetRole: "broca",
    nonce: "nonce-0",
    inputDigest: "input-digest",
    expectedToolText: "1: nonce-0\n",
    artifactPins,
  });
}

const SUCCESS_STATES = [
  "PreflightPassed",
  "BaselineProven",
  "FaultArmed",
  "GateObserved",
  "PreFaultCaptured",
  "DurabilityBarrierAcknowledged",
  "InjectionGuardRequested",
  "InjectionGuardProven",
  "InjectionRequested",
  "InjectionProven",
  "InvariantsObserved",
  "HealRequested",
  "HealProven",
  "Reconciling",
  "PostHealProven",
];

function preflightOnlyTemplate(artifactPins: Record<string, string>): EvidenceTemplateSpec {
  const concrete = template(artifactPins);
  const preflight = concrete.assertions.find((assertion) => assertion.id === "preflight");
  if (!preflight) throw new Error("local C03 template is missing its preflight assertion");

  return {
    campaignId: concrete.campaignId,
    scenarioId: concrete.scenarioId,
    artifactPins,
    requiredCheckerIds: [],
    sources: [
      { id: "actions", path: "actions.jsonl", format: "jsonl", allowEmpty: true },
      { id: "preflight", path: "preflight.json", format: "json" },
    ],
    bindings: [],
    assertions: [preflight],
  };
}

function finalizePreflight(root: string, artifactPins: Record<string, string>): void {
  const evidence = new ChaosEvidence(root, preflightOnlyTemplate(artifactPins));
  try {
    for (const state of SUCCESS_STATES) evidence.transition(state);
    evidence.actions.close();
    evidence.sealAvailableSources();
    evidence.finalize();
  } finally {
    evidence.close();
  }
}

function writeObservedPreflight(specimenRoot: string, binaryPath: string): Record<string, string> {
  return runChaosPreflight({
    specimenRoot,
    platform: "linux",
    authority: "local-posix-c03-observation",
    binaries: { runnerModule: binaryPath },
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

  const preflight = spec.assertions.find((assertion) => assertion.id === "preflight");
  expect(preflight?.exact).toBe(1);
  expect(preflight?.predicate.all).toEqual([
    { path: "status", op: "eq", value: "Passed" },
    { path: "platform", op: "eq", value: "linux" },
    { path: "runnerFlavor", op: "eq", value: "broca" },
    { path: "digestAuthority", op: "eq", value: "observed-only" },
    ...Object.entries(spec.artifactPins).map(([name, digest]) => ({
      path: `observedBinaryDigests.${name}`,
      op: "eq" as const,
      value: digest,
    })),
  ]);
  expect(preflight?.predicate.all.some((clause) => clause.path.startsWith("binaries."))).toBe(false);
  expect(preflight?.predicate.all.some((clause) => clause.path.startsWith("reviewedBinaryArtifacts."))).toBe(false);

  // A crash cut before any tool call no longer ends the run: the same run, in the same step,
  // continues and completes, so no Interrupted seal (runner_crash) may be expected anywhere.
  expect(spec.assertions.find((assertion) => assertion.id === "post-heal-run-completed")?.predicate.all).toEqual(
    expect.arrayContaining([
      { path: "runId", op: "eq", value: { binding: "runId" } },
      { path: "state", op: "eq", value: "completed" },
      { path: "indeterminateToolCallCount", op: "eq", value: 0 },
    ]),
  );
  expect(spec.assertions.some((assertion) => assertion.id === "post-heal-run-status")).toBe(false);
  const expectedValues = JSON.stringify(spec.assertions.map((assertion) => assertion.predicate.all));
  for (const sealed of ["runner_crash", "previous_process_ended_unsealed", "interrupted", "Interrupted"]) {
    expect(expectedValues).not.toContain(`"${sealed}"`);
  }
  expect(spec.sources.some((source) => source.id === "wal")).toBe(false);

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

test("local C03 proves the cut run continues: identical resend, one completed end, no second run", () => {
  const spec = template();
  const find = (id: string) => spec.assertions.find((assertion) => assertion.id === id);
  const clauses = (id: string) => find(id)?.predicate.all;

  // The resent request must be the cut attempt's bytes, by digest, as its own assertion.
  expect(spec.bindings).toContainEqual({
    id: "cutRequestDigest",
    sourceId: "provider",
    predicate: { all: [{ path: "kind", op: "eq", value: "RequestCaptured" }, { path: "ordinal", op: "eq", value: 1 }] },
    selectPath: "sha256",
  });
  expect(find("resent-request-identical")).toMatchObject({ sourceId: "provider", exact: 1, checkerId: "SET" });
  expect(clauses("resent-request-identical")).toEqual([
    { path: "kind", op: "eq", value: "RequestCaptured" },
    { path: "ordinal", op: "eq", value: 2 },
    { path: "sha256", op: "eq", value: { binding: "cutRequestDigest" } },
  ]);
  expect(clauses("episode0-matched")).toContainEqual({ path: "request.ordinal", op: "eq", value: 1 });
  expect(clauses("episode1-matched")).toContainEqual({ path: "request.ordinal", op: "eq", value: 2 });
  expect(clauses("provider-response-1")).toContainEqual({ path: "request.ordinal", op: "eq", value: 2 });
  expect(clauses("provider-response-2")).toContainEqual({ path: "request.ordinal", op: "eq", value: 3 });
  expect(clauses("episode0-abandoned")).toContainEqual({ path: "episode", op: "eq", value: 0 });
  expect(clauses("episode1-delivery-complete")).toContainEqual({ path: "episode", op: "eq", value: 1 });
  expect(spec.assertions.some((assertion) => assertion.id === "provider-request-4")).toBe(false);

  // While the resend is held, the killed run is active again in the step the crash cut.
  expect(clauses("resumed-run-status")).toEqual(expect.arrayContaining([
    { path: "runId", op: "eq", value: { binding: "runId" } },
    { path: "state", op: "eq", value: "active" },
    { path: "stepId", op: "eq", value: { binding: "cutStepId" } },
    { path: "stepPhase", op: "eq", value: "awaiting_response" },
  ]));

  for (const id of ["same-send-redrive-completed", "same-send-redrive-completed-hh"]) {
    expect(clauses(id)).toContainEqual({ path: "result.state", op: "eq", value: "finished" });
    expect(clauses(id)).toContainEqual({ path: "result.reason", op: "eq", value: "completed" });
    expect(clauses(id)).toContainEqual({ path: "result.run_id", op: "eq", value: { binding: "runId" } });
  }
  for (const id of ["run-completed-set", "run-completed-rec"]) {
    expect(clauses(id)).toContainEqual({ path: "commandId", op: "eq", value: 4 });
    expect(clauses(id)).toContainEqual({ path: "result.state", op: "eq", value: "completed" });
  }
  expect(clauses("command-4-intent")).toContainEqual({ path: "params.run_id", op: "eq", value: { binding: "runId" } });
  for (const id of ["pre-fault-run-status", "pre-fault-session-head"]) {
    expect(find(id)?.checkerId).toBe("DUR");
  }
  expect(clauses("pre-fault-run-status")).toContainEqual({ path: "state", op: "eq", value: "active" });
  expect(clauses("final-control-replay")).toEqual(expect.arrayContaining([
    { path: "runStartedCount", op: "eq", value: 1 },
    { path: "runFinishedCount", op: "eq", value: 1 },
    { path: "startedRunIds.0", op: "eq", value: { binding: "runId" } },
    { path: "finishes.0.runId", op: "eq", value: { binding: "runId" } },
    { path: "finishes.0.reason", op: "eq", value: "Completed" },
    { path: "killedRunFinishReasons", op: "eq", value: ["Completed"] },
    { path: "runPausedCount", op: "eq", value: 1 },
    { path: "pauses.0.reason", op: "eq", value: "Restart" },
    { path: "stepStartedSteps", op: "eq", value: [1, 1, 2] },
    { path: "reachedHead", op: "eq", value: true },
  ]));
  expect(clauses("final-session-head")).toContainEqual({ path: "lastRunId", op: "eq", value: { binding: "runId" } });

  // No second run: the fresh send and its binding are gone, and the workload's command list
  // ends with the catalog read and close.
  expect(spec.bindings.some((binding) => binding.id === "freshRunId")).toBe(false);
  expect(JSON.stringify(spec)).not.toContain("-fresh");
  expect(spec.assertions.some((assertion) => assertion.id.startsWith("fresh-"))).toBe(false);
  expect(find("command-6-intent")).toBeUndefined();
  expect(clauses("catalog-result")).toContainEqual({ path: "commandId", op: "eq", value: 5 });
  for (const id of ["close-intent", "close-result"]) {
    expect(clauses(id)).toContainEqual({ path: "commandId", op: "eq", value: 6 });
  }
});

test("local C03 preflight classifies writer observations and rejects stale authority shapes", () => {
  const root = mkdtempSync(join(tmpdir(), "cke2e-local-c03-preflight-"));
  try {
    const binaryPath = join(root, "runner-module");
    writeFileSync(binaryPath, "fixture-runner-module");
    chmodSync(binaryPath, 0o700);

    const writerRoot = join(root, "writer-shaped");
    const digests = writeObservedPreflight(writerRoot, binaryPath);
    const artifactPins = { runnerModule: digests.runnerModule! };
    const writerRecord = JSON.parse(readFileSync(join(writerRoot, "preflight.json"), "utf8")) as Record<string, unknown>;

    finalizePreflight(writerRoot, artifactPins);

    const { observedBinaryDigests, ...withoutObservedDigests } = writerRecord;
    const staleBinariesRoot = join(root, "stale-binaries");
    writeObservedPreflight(staleBinariesRoot, binaryPath);
    writeFileSync(
      join(staleBinariesRoot, "preflight.json"),
      `${JSON.stringify({ ...withoutObservedDigests, binaries: observedBinaryDigests })}\n`,
    );
    expect(() => finalizePreflight(staleBinariesRoot, artifactPins)).toThrow("unclassified evidence record preflight#1");

    const wrongAuthorityRoot = join(root, "wrong-authority");
    writeObservedPreflight(wrongAuthorityRoot, binaryPath);
    writeFileSync(
      join(wrongAuthorityRoot, "preflight.json"),
      `${JSON.stringify({
        ...withoutObservedDigests,
        digestAuthority: "reviewed",
        reviewedBinaryArtifacts: {
          runnerModule: { artifactIdentity: "stale-runner-module", sha256: artifactPins.runnerModule },
        },
      })}\n`,
    );
    expect(() => finalizePreflight(wrongAuthorityRoot, artifactPins)).toThrow("unclassified evidence record preflight#1");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
