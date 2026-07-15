import { afterEach, describe, expect, test } from "bun:test";
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  truncateSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { canonicalJson, sha256, type JournalRecord } from "../../src/chaos/durable.js";
import { ChaosEvidence, MAX_EVIDENCE_SOURCE_BYTES, type EvidenceTemplateSpec } from "../../src/chaos/evidence.js";

const roots: string[] = [];

function template(): EvidenceTemplateSpec {
  return {
    campaignId: "campaign-unit",
    scenarioId: "C03-unit",
    artifactPins: { target: "abc123" },
    requiredCheckerIds: ["ACT", "SET", "REC"],
    sources: [
      { id: "actions", path: "actions.jsonl", format: "jsonl" },
      { id: "runtime", path: "runtime.jsonl", format: "jsonl" },
    ],
    bindings: [
      {
        id: "target",
        sourceId: "runtime",
        predicate: { all: [{ path: "kind", op: "eq", value: "TargetBaseline" }] },
        selectPath: "identity",
      },
    ],
    orderings: [
      {
        id: "death-before-terminal",
        beforeAssertionId: "exact-death",
        afterAssertionId: "settled-once",
        checkerId: "SET",
      },
    ],
    assertions: [
      {
        id: "action-classification",
        sourceId: "actions",
        predicate: { all: [{ path: "kind", op: "eq", value: "Action" }] },
        exact: 1,
      },
      {
        id: "baseline-classification",
        sourceId: "runtime",
        predicate: { all: [{ path: "kind", op: "eq", value: "TargetBaseline" }] },
        exact: 1,
      },
      {
        id: "exact-death",
        checkerId: "ACT",
        sourceId: "runtime",
        predicate: {
          all: [
            { path: "kind", op: "eq", value: "TargetDead" },
            { path: "identity", op: "eq", value: { binding: "target" } },
            { path: "signal", op: "eq", value: "SIGKILL" },
          ],
        },
        exact: 1,
      },
      {
        id: "settled-once",
        checkerId: "SET",
        sourceId: "runtime",
        predicate: { all: [{ path: "kind", op: "eq", value: "RunTerminal" }] },
        exact: 1,
        reusable: true,
      },
      {
        id: "recovered-run",
        checkerId: "REC",
        sourceId: "runtime",
        predicate: { all: [{ path: "kind", op: "eq", value: "RunTerminal" }] },
        exact: 1,
        reusable: true,
      },
    ],
  };
}

function evidence(): ChaosEvidence {
  const root = mkdtempSync(join(tmpdir(), "cke2e-chaos-evidence-"));
  roots.push(root);
  return new ChaosEvidence(root, template());
}

function closeScenario(specimen: ChaosEvidence): void {
  for (const state of [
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
  ]) {
    specimen.transition(state);
  }
}

function writeCompleteSources(specimen: ChaosEvidence): void {
  specimen.actions.append("Action", { actionId: "kill-0" });
  const runtime = specimen.openSourceJournal("runtime");
  const identity = { pid: 10, startTicks: "20", executableSha256: "abc" };
  runtime.append("TargetBaseline", { identity });
  runtime.append("TargetDead", { identity, signal: "SIGKILL", state: "Z" });
  runtime.append("RunTerminal", { runId: "run-1", terminal: "completed" });
  runtime.close();
  specimen.actions.close();
  specimen.sealSource("actions");
  specimen.sealSource("runtime");
}

function crossSourceTemplate(authoritative: boolean): EvidenceTemplateSpec {
  const spec = template();
  spec.sources.push({ id: "terminal", path: "terminal.jsonl", format: "jsonl" });
  for (const assertion of spec.assertions) {
    if (assertion.id === "settled-once" || assertion.id === "recovered-run") assertion.sourceId = "terminal";
  }
  if (authoritative) {
    spec.sources.push({ id: "causal", path: "causal.jsonl", format: "jsonl" });
    spec.assertions.push({
      id: "causal-classification",
      sourceId: "causal",
      predicate: { all: [{ path: "kind", op: "eq", value: "CausalOrder" }] },
      exact: 1,
    });
    spec.orderings![0]!.authority = {
      sourceId: "causal",
      predicate: {
        all: [
          { path: "kind", op: "eq", value: "CausalOrder" },
          { path: "orderingId", op: "eq", value: "death-before-terminal" },
        ],
      },
    };
  }
  return spec;
}

function position(sourceId: string, record: JournalRecord): Record<string, unknown> {
  return { sourceId, ordinal: record.seq, digest: sha256(canonicalJson(record)) };
}

function writeCrossSourceSources(specimen: ChaosEvidence, proof: "valid" | "reversed" | "spliced" | "none"): void {
  specimen.actions.append("Action", { actionId: "kill-0" });
  const runtime = specimen.openSourceJournal("runtime");
  const terminal = specimen.openSourceJournal("terminal");
  const identity = { pid: 10, startTicks: "20", executableSha256: "abc" };
  runtime.append("TargetBaseline", { identity });
  const death = runtime.append("TargetDead", { identity, signal: "SIGKILL", state: "Z" });
  const settled = terminal.append("RunTerminal", { runId: "run-1", terminal: "completed" });
  runtime.close();
  terminal.close();

  if (proof !== "none") {
    const causal = specimen.openSourceJournal("causal");
    const before = position("runtime", death);
    const after = position("terminal", settled);
    if (proof === "spliced") before.ordinal = death.seq + 1;
    causal.append("CausalOrder", {
      orderingId: "death-before-terminal",
      before: proof === "reversed" ? after : before,
      after: proof === "reversed" ? before : after,
    });
    causal.close();
  }

  specimen.actions.close();
  specimen.sealSource("actions");
  specimen.sealSource("runtime");
  specimen.sealSource("terminal");
  if (proof !== "none") specimen.sealSource("causal");
}

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe("compiled chaos evidence", () => {
  test("rejects finalization before the mandated post-heal state", () => {
    const specimen = evidence();
    expect(() => specimen.finalize()).toThrow("scenario state Declared");
    specimen.close();
  });

  test("resolves physical identity from a source and derives checker consumption", () => {
    const specimen = evidence();
    writeCompleteSources(specimen);
    closeScenario(specimen);
    specimen.finalize();

    const manifest = specimen.specimenManifest() as {
      checkers: string[];
      terminalState: string;
      fileCoverage: Array<{ path: string; category: string }>;
    };
    expect(manifest.checkers).toEqual(["ACT", "REC", "SET"]);
    expect(manifest.terminalState).toBe("Passed");
    expect(manifest.fileCoverage).toContainEqual(expect.objectContaining({ path: "actions.jsonl", category: "source" }));
    expect(manifest.fileCoverage).toContainEqual(
      expect.objectContaining({ path: "scenario-states.jsonl", category: "evidence-internal" }),
    );
    specimen.close();
  });

  test("rejects a reversed ordering even when both source records exist", () => {
    const reversed = template();
    reversed.orderings = [
      {
        id: "terminal-before-death",
        beforeAssertionId: "settled-once",
        afterAssertionId: "exact-death",
        checkerId: "SET",
      },
    ];
    const root = mkdtempSync(join(tmpdir(), "cke2e-chaos-evidence-order-"));
    roots.push(root);
    const specimen = new ChaosEvidence(root, reversed);
    writeCompleteSources(specimen);
    closeScenario(specimen);
    expect(() => specimen.finalize()).toThrow("ordering terminal-before-death was not proven");
    specimen.close();
  });

  test("rejects a retained file that is not predeclared or evidence-resolved", () => {
    const specimen = evidence();
    writeCompleteSources(specimen);
    closeScenario(specimen);
    writeFileSync(join(specimen.root, "undeclared.bin"), "not in the template");
    expect(() => specimen.finalize()).toThrow("unaccounted specimen files: undeclared.bin");
    expect(existsSync(join(specimen.root, "specimen-manifest.json"))).toBe(false);
    specimen.close();
  });

  test("rejects an unclassified raw record", () => {
    const specimen = evidence();
    specimen.actions.append("Action", { actionId: "kill-0" });
    const runtime = specimen.openSourceJournal("runtime");
    runtime.append("TargetBaseline", { identity: { pid: 10, startTicks: "20", executableSha256: "abc" } });
    runtime.append("Unexpected", { fabricated: true });
    runtime.close();
    specimen.actions.close();
    specimen.sealSource("actions");
    specimen.sealSource("runtime");
    closeScenario(specimen);
    expect(() => specimen.finalize()).toThrow("unclassified evidence record");
    specimen.close();
  });

  test("evaluates a negative assertion against an immutable pre-fault source boundary", () => {
    const bounded = template();
    bounded.boundaries = [{ id: "runtime-cut", sourceId: "runtime" }];
    bounded.requiredCheckerIds.push("DUR");
    bounded.assertions.push(
      {
        id: "cut-death",
        checkerId: "DUR",
        sourceId: "runtime",
        boundaryId: "runtime-cut",
        predicate: { all: [{ path: "kind", op: "eq", value: "TargetDead" }] },
        exact: 1,
      },
      {
        id: "cut-no-terminal",
        checkerId: "DUR",
        sourceId: "runtime",
        boundaryId: "runtime-cut",
        predicate: { all: [{ path: "kind", op: "eq", value: "RunTerminal" }] },
        exact: 0,
      },
    );
    const root = mkdtempSync(join(tmpdir(), "cke2e-chaos-boundary-"));
    roots.push(root);
    const specimen = new ChaosEvidence(root, bounded);
    specimen.actions.append("Action", { actionId: "kill-0" });
    const runtime = specimen.openSourceJournal("runtime");
    const identity = { pid: 10, startTicks: "20", executableSha256: "abc" };
    runtime.append("TargetBaseline", { identity });
    runtime.append("TargetDead", { identity, signal: "SIGKILL", state: "Z" });
    specimen.captureBoundary("runtime-cut");
    runtime.append("RunTerminal", { runId: "run-1", terminal: "completed" });
    runtime.close();
    specimen.actions.close();
    specimen.sealSource("actions");
    specimen.sealSource("runtime");
    closeScenario(specimen);
    specimen.finalize();
    expect(specimen.specimenManifest()).toMatchObject({ checkers: ["ACT", "DUR", "REC", "SET"] });
    specimen.close();
  });

  test("rejects mutation of bytes covered by a captured boundary", () => {
    const bounded = template();
    bounded.boundaries = [{ id: "runtime-cut", sourceId: "runtime" }];
    const root = mkdtempSync(join(tmpdir(), "cke2e-chaos-boundary-mutation-"));
    roots.push(root);
    const specimen = new ChaosEvidence(root, bounded);
    specimen.actions.append("Action", { actionId: "kill-0" });
    const runtime = specimen.openSourceJournal("runtime");
    const identity = { pid: 10, startTicks: "20", executableSha256: "abc" };
    runtime.append("TargetBaseline", { identity });
    specimen.captureBoundary("runtime-cut");
    const path = specimen.sourcePath("runtime");
    writeFileSync(path, readFileSync(path, "utf8").replace("TargetBaseline", "TargetBaseXine"));
    runtime.close();
    specimen.actions.close();
    specimen.sealSource("actions");
    specimen.sealSource("runtime");
    closeScenario(specimen);
    expect(() => specimen.finalize()).toThrow("source prefix changed");
    specimen.close();
  });

  test("rejects mutation after a source interval is sealed", () => {
    const specimen = evidence();
    writeCompleteSources(specimen);
    appendFileSync(specimen.sourcePath("runtime"), `${JSON.stringify({ seq: 4, at: new Date().toISOString(), kind: "RunTerminal" })}\n`);
    closeScenario(specimen);
    expect(() => specimen.finalize()).toThrow("changed after closure");
    specimen.close();
  });

  test("rejects replacement of the immutable template artifact before finalization", () => {
    const specimen = evidence();
    writeCompleteSources(specimen);
    closeScenario(specimen);
    writeFileSync(join(specimen.root, "expected-evidence.json"), "{}\n");
    expect(() => specimen.finalize()).toThrow("template changed after construction");
    specimen.close();
  });

  test("deep-clones the template so caller mutation cannot relax an assertion", () => {
    const mutable = template();
    const root = mkdtempSync(join(tmpdir(), "cke2e-chaos-template-clone-"));
    roots.push(root);
    const specimen = new ChaosEvidence(root, mutable);
    mutable.assertions.find((assertion) => assertion.id === "exact-death")!.exact = 0;
    mutable.orderings = [];

    specimen.actions.append("Action", { actionId: "kill-0" });
    const runtime = specimen.openSourceJournal("runtime");
    runtime.append("TargetBaseline", { identity: { pid: 10, startTicks: "20", executableSha256: "abc" } });
    runtime.append("RunTerminal", { runId: "run-1", terminal: "completed" });
    runtime.close();
    specimen.actions.close();
    specimen.sealSource("actions");
    specimen.sealSource("runtime");
    closeScenario(specimen);
    expect(() => specimen.finalize()).toThrow("assertion exact-death matched 0");
    specimen.close();
  });

  test("rejects symlink, special, oversized, invalid UTF-8, and torn JSONL sources", () => {
    const cases: Array<{ name: string; prepare: (path: string, root: string) => void; error: string }> = [
      {
        name: "symlink",
        prepare: (path, root) => {
          const target = join(root, "symlink-target.jsonl");
          writeFileSync(target, `${JSON.stringify({ seq: 1, at: new Date().toISOString(), kind: "TargetBaseline" })}\n`);
          symlinkSync(target, path);
        },
        error: "without following links",
      },
      { name: "special", prepare: (path) => mkdirSync(path), error: "not a regular file" },
      {
        name: "oversized",
        prepare: (path) => {
          writeFileSync(path, "");
          truncateSync(path, MAX_EVIDENCE_SOURCE_BYTES + 1);
        },
        error: "exceeds",
      },
      { name: "invalid UTF-8", prepare: (path) => writeFileSync(path, Buffer.from([0xc3, 0x28, 0x0a])), error: "not valid UTF-8" },
      {
        name: "torn JSONL",
        prepare: (path) => writeFileSync(path, JSON.stringify({ seq: 1, at: new Date().toISOString(), kind: "TargetBaseline" })),
        error: "truncated JSONL source",
      },
    ];

    for (const entry of cases) {
      const root = mkdtempSync(join(tmpdir(), `cke2e-chaos-source-${entry.name}-`));
      roots.push(root);
      const specimen = new ChaosEvidence(root, template());
      entry.prepare(specimen.sourcePath("runtime"), root);
      expect(() => specimen.sealSource("runtime"), entry.name).toThrow(entry.error);
      specimen.close();
    }
  });

  test("rejects wall-clock-only cross-source ordering", () => {
    const root = mkdtempSync(join(tmpdir(), "cke2e-chaos-wall-clock-order-"));
    roots.push(root);
    const specimen = new ChaosEvidence(root, crossSourceTemplate(false));
    writeCrossSourceSources(specimen, "none");
    closeScenario(specimen);
    expect(() => specimen.finalize()).toThrow("cross-source order requires an authoritative causal record");
    specimen.close();
  });

  test("accepts one causal record that binds both cross-source positions and digests", () => {
    const root = mkdtempSync(join(tmpdir(), "cke2e-chaos-causal-order-"));
    roots.push(root);
    const specimen = new ChaosEvidence(root, crossSourceTemplate(true));
    writeCrossSourceSources(specimen, "valid");
    closeScenario(specimen);
    specimen.finalize();
    expect(specimen.specimenManifest()).toMatchObject({ terminalState: "Passed" });
    specimen.close();
  });

  for (const proof of ["reversed", "spliced"] as const) {
    test(`rejects a ${proof} cross-source causal proof`, () => {
      const root = mkdtempSync(join(tmpdir(), `cke2e-chaos-${proof}-order-`));
      roots.push(root);
      const specimen = new ChaosEvidence(root, crossSourceTemplate(true));
      writeCrossSourceSources(specimen, proof);
      closeScenario(specimen);
      expect(() => specimen.finalize()).toThrow("does not bind the asserted record positions and digests");
      specimen.close();
    });
  }
});


test("failure finalization marks an incomplete source set as degraded", () => {
  const specimen = evidence();
  specimen.transition("ViolationObserved", { error: "synthetic failure" });
  specimen.transition("IsolationRequested");
  specimen.transition("QuarantineRequested");
  specimen.transition("QuarantineProven");
  const availability = specimen.sealAvailableSources();
  expect(availability.unavailable.map(({ sourceId }) => sourceId).sort()).toEqual(["actions", "runtime"]);
  specimen.finalizeFailure(new Error("synthetic failure"), availability.unavailable.length > 0, {
    sourceAvailability: availability,
  });
  const failure = JSON.parse(readFileSync(join(specimen.root, "failure-specimen-degraded.json"), "utf8"));
  expect(failure).toMatchObject({ degraded: true, terminalState: "Failed" });
  expect(failure.availableSourceIntervals).toEqual([]);
  specimen.close();
});
