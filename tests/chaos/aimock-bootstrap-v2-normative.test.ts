import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";

import { beforeAll, describe, expect, test } from "bun:test";
import Ajv, { type AnySchema } from "ajv";

import {
  canonicalJson as canonicalJsonForCopyTripwire,
  synthesizeDraft07Instance,
} from "../../scripts/aimock-bootstrap-v2-schema-catalog.js";

import {
  canonicalJson,
  canonicalizeSource,
  ENCODED_INNER_GRAPH_ERROR,
  generateCorpus,
  isSourceCanonicalizationFailure,
  serialize,
  verifyBoundaryProofArithmetic,
  verifyCorpusShape,
  verifyEncodedInnerRouteGraph,
  verifyImmutableInputs,
  verifyIndexShape,
  verifySchemaDefinitionsShape,
  verifySuppliedAppendixRawHashes,
} from "../../scripts/verify-chaos-aimock-bootstrap-v2-normative-inputs";

type JsonObject = { [key: string]: unknown };
type Corpus = JsonObject & {
  caseCount: number;
  rowArrayRfc8785Sha256: string;
  blobs: JsonObject[];
  rows: JsonObject[];
  boundaryProofs: JsonObject[];
};
type Inputs = Awaited<ReturnType<typeof verifyImmutableInputs>>;
type MutableInputs = {
  definitions: JsonObject;
  catalog: JsonObject;
  index: JsonObject;
  documents: Map<string, JsonObject>;
  sources: Map<string, Uint8Array>;
};

const ROOT = resolve(import.meta.dir, "../..");
const SCRIPT = resolve(ROOT, "scripts/verify-chaos-aimock-bootstrap-v2-normative-inputs.ts");
const CORPUS = resolve(ROOT, "fixtures/chaos-wire/bootstrap-v2-canonicalization/corpus.v1.json");
const INDEX_PATH = "docs/chaos-aimock-bootstrap-v2-normative/normative-index.v1.json";
const CATALOG_PATH = "docs/chaos-aimock-bootstrap-v2-normative/catalog-registrations.v1.json";
const DEFINITIONS_PATH = "docs/chaos-aimock-bootstrap-v2-normative/schema-definitions.v1.json";
const DISPATCH_SOURCE_PATH = "docs/chaos-aimock-bootstrap-v2-dispatch-amendment.md";
const GRAPH_SOURCE_PATH = "docs/chaos-aimock-bootstrap-v2-graph-quotient-amendment.md";
const ACTION_SOURCE_PATH = "docs/chaos-aimock-bootstrap-v2-action-kind-amendment.md";
const REGATE_SOURCE_PATH = "docs/chaos-aimock-bootstrap-v2-regate.md";
const GRAPH_SEMANTIC_ID = "artifact.resolution-graph.behavioral-arm-quotient";
const DISPATCH_SEMANTIC_ID = "artifact.bootstrap-frame.closed-schema-encoding-dispatch";
const TRACKED_INPUTS = [
  INDEX_PATH,
  "docs/chaos-aimock-bootstrap-v2-normative/caps-counts.v1.json",
  CATALOG_PATH,
  "docs/chaos-aimock-bootstrap-v2-normative/existing-v1-bindings.v1.json",
  "docs/chaos-aimock-bootstrap-v2-normative/parity-abi.v1.json",
  DEFINITIONS_PATH,
  "docs/chaos-aimock-bootstrap-v2-normative/validation-errors.v1.json",
  "fixtures/chaos-wire/bootstrap-v2-canonicalization/corpus.v1.json",
] as const;

function hash(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function object(value: unknown): JsonObject {
  expect(value).not.toBeNull();
  expect(typeof value).toBe("object");
  expect(Array.isArray(value)).toBe(false);
  return value as JsonObject;
}

function rows(value: JsonObject, key: string): JsonObject[] {
  const result = value[key];
  expect(Array.isArray(result)).toBe(true);
  return result as JsonObject[];
}

function cloneInputs(inputs: Inputs): MutableInputs {
  const definitions = structuredClone(inputs.schemaDefinitions) as JsonObject;
  const catalog = structuredClone(inputs.catalog) as JsonObject;
  const index = structuredClone(inputs.index) as JsonObject;
  const documents = new Map([...inputs.documents].map(([path, value]) => [path, structuredClone(value) as JsonObject]));
  documents.set(DEFINITIONS_PATH, definitions);
  documents.set(CATALOG_PATH, catalog);
  documents.set(INDEX_PATH, index);
  return { definitions, catalog, index, documents, sources: new Map([...inputs.normativeSourceBytes].map(([path, bytes]) => [path, new Uint8Array(bytes)])) };
}

function verifyDefinitions(inputs: MutableInputs): void {
  verifySchemaDefinitionsShape(inputs.definitions as never, inputs.catalog as never, inputs.index as never, inputs.documents as never, inputs.sources);
}

async function loadCorpus(): Promise<Corpus> {
  return JSON.parse(await readFile(CORPUS, "utf8")) as Corpus;
}

async function runVerifier(args: string[] = []): Promise<{ readonly status: number; readonly stdout: string; readonly stderr: string }> {
  const child = Bun.spawn([process.execPath, SCRIPT, ...args], { env: process.env, cwd: ROOT, stdout: "pipe", stderr: "pipe" });
  const [status, stdout, stderr] = await Promise.all([child.exited, new Response(child.stdout).text(), new Response(child.stderr).text()]);
  return { status, stdout, stderr };
}

function sorted(values: string[]): string[] {
  return values.sort((left, right) => left < right ? -1 : left > right ? 1 : 0);
}

function assignment(inputs: MutableInputs, registrationId: string): JsonObject {
  const result = rows(inputs.definitions, "registrationSemanticAssignments").find((candidate) => candidate.registrationId === registrationId);
  expect(result).toBeDefined();
  return result as JsonObject;
}

function schemaRow(inputs: MutableInputs, schemaId: string): JsonObject {
  const result = rows(inputs.definitions, "rows").find((candidate) => candidate.schemaId === schemaId);
  expect(result).toBeDefined();
  return result as JsonObject;
}

function registration(inputs: MutableInputs, registrationId: string): JsonObject {
  const result = rows(inputs.catalog, "registrations").find((candidate) => candidate.registrationId === registrationId);
  expect(result).toBeDefined();
  return result as JsonObject;
}

function draft07(inputs: MutableInputs, schemaId: string): JsonObject {
  return object(schemaRow(inputs, schemaId).draft07Schema);
}

function semanticValidator(inputs: MutableInputs, semanticValidationId: string): JsonObject {
  const result = rows(inputs.definitions, "semanticValidators").find((candidate) => candidate.semanticValidationId === semanticValidationId);
  expect(result).toBeDefined();
  return result as JsonObject;
}

function rootArms(inputs: MutableInputs, schemaId: string): JsonObject[] {
  return rows(draft07(inputs, schemaId), "oneOf");
}

function flipSourceByte(inputs: MutableInputs, path: string): void {
  const source = inputs.sources.get(path);
  expect(source).toBeDefined();
  (source as Uint8Array)[0] = ((source as Uint8Array)[0] ?? 0) ^ 1;
}

function graphProof(inputs: MutableInputs): ReturnType<typeof verifyEncodedInnerRouteGraph> {
  return verifyEncodedInnerRouteGraph(inputs.catalog as never, inputs.definitions as never, inputs.index as never, inputs.sources);
}

function expectGraphFailure(inputs: Inputs, code: string, mutate: (candidate: MutableInputs) => void): void {
  const candidate = cloneInputs(inputs);
  mutate(candidate);
  expect(() => graphProof(candidate)).toThrow(new RegExp(`\\b${code}\\b`));
}

// verifyImmutableInputs re-reads and re-verifies every normative input. It takes about
// 1 s on this Mac at normal load and 1.6-2.5 s on a CI runner, and the tests below
// used it only as setup, so each paid that cost again. Under machine load that
// pushed single tests past Bun's 5 s default timeout: 5.1 s on a slow CI runner, and
// 5.6 s locally at a load average of about 34. It now runs once, in beforeAll, and
// each test gets its own deep copy, so a test that mutates its inputs still can't
// affect another. The first test still runs the real verifier end to end, as a
// subprocess.
//
// beforeAll's timeout: the slowest run measured was 2.5 s on CI, and load has slowed
// this work up to about 5x (5.6 s against about 1.1 s), so about 12.5 s; 30 s leaves
// headroom on top of that while still failing a real hang within a minute.
let verifiedInputs: Awaited<ReturnType<typeof verifyImmutableInputs>> | undefined;
function sharedInputs(): Awaited<ReturnType<typeof verifyImmutableInputs>> {
  if (verifiedInputs === undefined) throw new Error("normative inputs were not verified in beforeAll");
  return structuredClone(verifiedInputs);
}

describe("bootstrap-v2 F0 normative inputs and corpus", () => {
  beforeAll(async () => {
    verifiedInputs = await verifyImmutableInputs();
  }, 30_000);

  test("verifies current immutable inputs without a tracked mutation", async () => {
    const before = new Map<string, Uint8Array>();
    for (const path of TRACKED_INPUTS) before.set(path, await readFile(resolve(ROOT, path)));
    const result = await runVerifier();
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain("F0 normative inputs and canonicalization corpus verified");
    for (const [path, bytes] of before) expect(await readFile(resolve(ROOT, path))).toEqual(Buffer.from(bytes));
    const index = JSON.parse(await readFile(resolve(ROOT, INDEX_PATH), "utf8")) as JsonObject;
    for (const source of rows(index, "normativeSources")) expect(hash(await readFile(resolve(ROOT, String(source.path))))).toBe(String(source.rawFileSha256));
  });

  test("rejects every CLI argument without mutating the corpus", async () => {
    const before = await readFile(CORPUS);
    const beforeDigest = hash(before);
    for (const argument of ["--write", "/tmp/bootstrap-v2-output.json"]) {
      const result = await runVerifier([argument]);
      expect(result.status).not.toBe(0);
      expect(result.stderr).toContain("CLI_ARGUMENT_FORBIDDEN");
      const after = await readFile(CORPUS);
      expect(after).toEqual(before);
      expect(hash(after)).toBe(beforeDigest);
    }
  });

  test("recomputes current rows, blobs, and all 105 cap boundary vectors", async () => {
    const corpus = await loadCorpus();
    const inputs = sharedInputs();
    verifyCorpusShape(corpus as never);
    verifyBoundaryProofArithmetic(corpus as never, inputs.caps);
    expect(corpus.caseCount).toBe(corpus.rows.length);
    expect(corpus.rowArrayRfc8785Sha256).toBe(hash(new TextEncoder().encode(canonicalJson(corpus.rows as never))));
    expect(corpus.boundaryProofs).toHaveLength(108);
    const blobs = new Map(corpus.blobs.map((blob) => [String(blob.blobId), blob]));
    for (const blob of corpus.blobs) {
      const bytes = Buffer.from(String(blob.bytesBase64), "base64");
      expect(bytes.toString("base64")).toBe(String(blob.bytesBase64));
      expect(blob.byteLength).toBe(bytes.byteLength);
      expect(blob.sha256).toBe(hash(bytes));
    }
    for (const rowValue of corpus.rows) {
      const row = object(rowValue);
      const source = blobs.get(String(row.sourceBlobId));
      expect(source).toBeDefined();
      const sourceBytes = Buffer.from(String(source?.bytesBase64), "base64");
      const expected = object(row.expected);
      if (expected.tag === "JsonData" || expected.tag === "OpaqueBinary") {
        const result = canonicalizeSource(sourceBytes, String(row.sourceFormat) as never);
        expect(result.tag).toBe(expected.tag);
      } else {
        let thrown: unknown;
        try {
          canonicalizeSource(sourceBytes, String(row.sourceFormat) as never);
        } catch (error) {
          thrown = error;
        }
        expect(isSourceCanonicalizationFailure(thrown)).toBe(true);
      }
    }
  });

  test("performs three deterministic generations without touching the fixture", async () => {
    const inputs = sharedInputs();
    const first = serialize(generateCorpus(inputs) as never);
    const second = serialize(generateCorpus(inputs) as never);
    const third = serialize(generateCorpus(inputs) as never);
    expect(second).toEqual(first);
    expect(third).toEqual(first);
    expect(await readFile(CORPUS)).toEqual(Buffer.from(first));
  });

  test("rejects stale appendix counts and raw catalog mutations", async () => {
    const inputs = sharedInputs();
    const appendixPaths = [
      "docs/chaos-aimock-bootstrap-v2-normative/caps-counts.v1.json",
      CATALOG_PATH,
      "docs/chaos-aimock-bootstrap-v2-normative/existing-v1-bindings.v1.json",
      "docs/chaos-aimock-bootstrap-v2-normative/parity-abi.v1.json",
      DEFINITIONS_PATH,
      "docs/chaos-aimock-bootstrap-v2-normative/validation-errors.v1.json",
    ];
    const original = new Map<string, Uint8Array>();
    for (const path of appendixPaths) original.set(path, await readFile(resolve(ROOT, path)));
    const stale = new Map(original);
    const catalog = structuredClone(inputs.catalog) as JsonObject;
    catalog.primaryRowCount = 100;
    stale.set(CATALOG_PATH, new TextEncoder().encode(JSON.stringify(catalog)));
    expect(() => verifySuppliedAppendixRawHashes(stale)).toThrow();
    const removed = new Map(original);
    const malformed = structuredClone(inputs.catalog) as JsonObject;
    rows(malformed, "registrations").pop();
    removed.set(CATALOG_PATH, new TextEncoder().encode(JSON.stringify(malformed)));
    expect(() => verifySuppliedAppendixRawHashes(removed)).toThrow();
  });

  test("rejects schema registry count, assignment, ownership, and class mutations", async () => {
    const inputs = sharedInputs();
    const reject = (mutate: (candidate: MutableInputs) => void): void => {
      const candidate = cloneInputs(inputs);
      mutate(candidate);
      expect(() => verifyDefinitions(candidate)).toThrow();
    };
    reject((candidate) => { candidate.definitions.primaryRowCount = 77; });
    reject((candidate) => { rows(candidate.definitions, "registrationSemanticAssignments").pop(); });
    reject((candidate) => {
      rows(candidate.definitions, "registrationSemanticAssignments").push({ registrationId: "zz-extra", semanticValidationIds: ["artifact.registration-contract.schema.bootstrap-frame"] });
    });
    reject((candidate) => { rows(candidate.catalog, "registrations").pop(); });
    reject((candidate) => { assignment(candidate, "schema.bootstrap-frame").semanticValidationIds = []; });
    reject((candidate) => {
      const row = schemaRow(candidate, "chaos.bootstrap-frame/v2");
      const ids = [...(row.semanticValidationIds as string[]), "artifact.registration-contract.schema.bootstrap-frame"];
      row.semanticValidationIds = sorted(ids);
    });
    reject((candidate) => {
      const ids = assignment(candidate, "schema.bootstrap-frame").semanticValidationIds as string[];
      ids.push("deferred.seccomp.pending-reviewed-policy");
      assignment(candidate, "schema.bootstrap-frame").semanticValidationIds = sorted(ids);
    });
    reject((candidate) => {
      const row = schemaRow(candidate, "chaos.runner-export-audit-recipe/v2");
      row.semanticValidationIds = sorted([...(row.semanticValidationIds as string[]), "authority.runner-durable.export-ledger-parent-ownership"]);
    });
    reject((candidate) => {
      const row = schemaRow(candidate, "chaos.runner-export-audit-recipe/v2");
      row.semanticValidationIds = sorted([...(row.semanticValidationIds as string[]), "authority.runner-ledger.receipt-head-fsync-chain"]);
    });
    reject((candidate) => {
      const validators = rows(candidate.definitions, "semanticValidators");
      const prior = validators.find((validator) => validator.semanticValidationId === "artifact.bootstrap-frame.metadata-cap-971") as JsonObject;
      prior.semanticValidationId = "artifact.bootstrap-frame.outer-dispatch-length-metadata";
      const frame = schemaRow(candidate, "chaos.bootstrap-frame/v2");
      frame.semanticValidationIds = sorted((frame.semanticValidationIds as string[]).map((id) => id === "artifact.bootstrap-frame.metadata-cap-971" ? "artifact.bootstrap-frame.outer-dispatch-length-metadata" : id));
    });
    reject((candidate) => {
      const validator = rows(candidate.definitions, "semanticValidators").find((item) => item.semanticValidationId === "artifact.bootstrap-frame.metadata-cap-971") as JsonObject;
      validator.validationClass = "RuntimeObservationBeforeSigning";
    });
    reject((candidate) => {
      const ids = assignment(candidate, "schema.bootstrap-frame").semanticValidationIds as string[];
      assignment(candidate, "schema.bootstrap-frame").semanticValidationIds = ids.filter((id) => id !== "artifact.registration-contract.schema.bootstrap-frame");
    });
    reject((candidate) => {
      const first = rows(candidate.definitions, "semanticValidators")[0] as JsonObject;
      const second = rows(candidate.definitions, "semanticValidators")[1] as JsonObject;
      second.normativeRule = first.normativeRule;
    });
  });

  test("rejects citation source, selector, range, and RFC 8785 mutations", async () => {
    const inputs = sharedInputs();
    const reject = (mutate: (candidate: MutableInputs) => void): void => {
      const candidate = cloneInputs(inputs);
      mutate(candidate);
      expect(() => verifyDefinitions(candidate)).toThrow();
    };
    reject((candidate) => {
      const source = candidate.sources.get("docs/chaos-aimock-bootstrap-v2-regate.md") as Uint8Array;
      source[0] = (source[0] ?? 0) ^ 1;
    });
    reject((candidate) => { candidate.sources.delete("docs/chaos-aimock-bootstrap-v2-regate.md"); });
    reject((candidate) => {
      const validator = rows(candidate.definitions, "semanticValidators").find((item) => item.semanticValidationId === "artifact.argv-entry.decoded-length-no-nul") as JsonObject;
      validator.designCitation = "docs/chaos-aimock-bootstrap-v2-regate.md#lines-999-999";
    });
    reject((candidate) => {
      const validator = rows(candidate.definitions, "semanticValidators").find((item) => item.semanticValidationId === "artifact.bootstrap-frame.closed-schema-encoding-dispatch") as JsonObject;
      validator.normativeRule = "Every";
    });
    reject((candidate) => {
      const validator = rows(candidate.definitions, "semanticValidators").find((item) => item.semanticValidationId === "artifact.cap.cap-ea" || String(item.designCitation).includes("caps-counts.v1.json#/rows/capId=")) as JsonObject;
      validator.designCitation = "docs/chaos-aimock-bootstrap-v2-normative/caps-counts.v1.json#/rows/capId=missing";
    });
    reject((candidate) => {
      const validator = rows(candidate.definitions, "semanticValidators").find((item) => String(item.designCitation).includes("caps-counts.v1.json#/rows/capId=")) as JsonObject;
      validator.normativeRule = "{}";
    });
  });

  test("derives the authorized behavioral quotient before exercising mutations", async () => {
    const inputs = sharedInputs();
    expect(graphProof(cloneInputs(inputs))).toEqual({
      splitRegistrationCount: 8,
      rawGraphRelevantArmCount: 50,
      behavioralClassCount: 42,
      stateCount: 137,
      edgeCount: 165,
      dispatchEdgeCount: 44,
      innerEdgeCount: 121,
      innerAlternativeCount: 84,
    });

    const runtimePairs = cloneInputs(inputs);
    const runtimeArms = rootArms(runtimePairs, "chaos.runtime-environment-pairs/v2");
    expect(runtimeArms).toHaveLength(128);
    runtimeArms.pop();
    expect(graphProof(runtimePairs).stateCount).toBe(137);

    const enrollmentProof = cloneInputs(inputs);
    const enrollmentArms = rootArms(enrollmentProof, "chaos.enrollment-role-proof-of-possession/v2");
    expect(enrollmentArms).toHaveLength(3);
    enrollmentArms.pop();
    expect(graphProof(enrollmentProof).behavioralClassCount).toBe(42);
  });

  test("rejects arm-conditional route loss and false behavioral collapse for all four added unions", async () => {
    const inputs = sharedInputs();

    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.routeActivity, (candidate) => {
      const arms = rootArms(candidate, "chaos.bootstrap-trust-status-recipe/v2");
      expect(arms).toHaveLength(3);
      object(arms[2]!.properties).revocationEvidence = { type: "null" };
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.behaviorClass, (candidate) => {
      const arms = rootArms(candidate, "chaos.bootstrap-trust-status-recipe/v2");
      const active = structuredClone(object(arms[2]!.properties).revocationEvidence);
      object(arms[0]!.properties).revocationEvidence = structuredClone(active);
      object(arms[1]!.properties).revocationEvidence = structuredClone(active);
    });

    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.routeActivity, (candidate) => {
      const arms = rootArms(candidate, "chaos.fence-acquisition-recipe/v2");
      expect(arms).toHaveLength(2);
      object(arms[1]!.properties).priorHolderDeathProof = { type: "null" };
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.behaviorClass, (candidate) => {
      const arms = rootArms(candidate, "chaos.fence-acquisition-recipe/v2");
      const active = object(arms[1]!.properties);
      object(arms[0]!.properties).priorHolderDeathProof = structuredClone(active.priorHolderDeathProof);
      object(arms[0]!.properties).supersessionAuthorization = structuredClone(active.supersessionAuthorization);
    });

    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.routeActivity, (candidate) => {
      const arms = rootArms(candidate, "chaos.process-death-proof/v2");
      expect(arms).toHaveLength(6);
      object(arms[4]!.properties).cgroupEvents = { type: "null" };
      object(arms[5]!.properties).cgroupEvents = { type: "null" };
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.behaviorClass, (candidate) => {
      const arms = rootArms(candidate, "chaos.process-death-proof/v2");
      const active = structuredClone(object(arms[4]!.properties).cgroupEvents);
      for (let armIndex = 0; armIndex < 4; armIndex += 1) object(arms[armIndex]!.properties).cgroupEvents = structuredClone(active);
    });

    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.routeActivity, (candidate) => {
      const arms = rootArms(candidate, "chaos.revocation-source-report/v2");
      expect(arms).toHaveLength(5);
      object(arms[1]!.properties).deathProof = { type: "null" };
      object(arms[2]!.properties).deathProof = { type: "null" };
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.behaviorClass, (candidate) => {
      const arms = rootArms(candidate, "chaos.revocation-source-report/v2");
      const active = object(arms[1]!.properties);
      for (const armIndex of [0, 3, 4]) {
        object(arms[armIndex]!.properties).deathProof = structuredClone(active.deathProof);
        object(arms[armIndex]!.properties).replacementRequest = structuredClone(active.replacementRequest);
      }
    });
  });

  test("rejects a compensating collapse and structural split despite unchanged aggregate class totals", async () => {
    const inputs = sharedInputs();
    const candidate = cloneInputs(inputs);

    const trustArms = rootArms(candidate, "chaos.bootstrap-trust-status-recipe/v2");
    const trustRoute = structuredClone(object(trustArms[2]!.properties).revocationEvidence);
    object(trustArms[0]!.properties).revocationEvidence = structuredClone(trustRoute);
    object(trustArms[1]!.properties).revocationEvidence = structuredClone(trustRoute);

    const enrollment = registration(candidate, "schema.enrollment-role-proof-of-possession");
    const enrollmentSchema = draft07(candidate, "chaos.enrollment-role-proof-of-possession/v2");
    const enrollmentArms = rootArms(candidate, "chaos.enrollment-role-proof-of-possession/v2");
    const targetSchemaId = "chaos.bootstrap-revocation-evidence/v2";
    object(enrollmentSchema.definitions).BehaviorCompensationBytesV2 = {
      type: "object",
      additionalProperties: false,
      required: ["schemaId"],
      properties: { schemaId: { const: targetSchemaId } },
    };
    object(enrollmentArms[0]!.properties).behaviorCompensation = { $ref: "#/definitions/BehaviorCompensationBytesV2" };
    rows(enrollment, "encodedInnerRoutes").push({
      routeKind: "CanonicalBytes",
      logicalPath: `${String(enrollment.enclosingRoute)}/behaviorCompensation`,
      schemaId: targetSchemaId,
    });

    expect(() => graphProof(candidate)).toThrow(/GRAPH_BEHAVIOR_CLASS_GUARD: schema\.bootstrap-trust-status-recipe has 1 stable classes instead of sourced guard 2/);
  });

  test("rejects graph quotient semantic placement and current-source drift", async () => {
    const inputs = sharedInputs();
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.graphSemantic, (candidate) => {
      candidate.definitions.semanticValidators = rows(candidate.definitions, "semanticValidators").filter((validator) => validator.semanticValidationId !== GRAPH_SEMANTIC_ID);
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.graphSemantic, (candidate) => {
      semanticValidator(candidate, GRAPH_SEMANTIC_ID).validationClass = "AuthorityJoinBeforePromotion";
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.graphSemantic, (candidate) => {
      const correct = assignment(candidate, "schema.bootstrap-frame");
      correct.semanticValidationIds = (correct.semanticValidationIds as string[]).filter((id) => id !== GRAPH_SEMANTIC_ID);
      const wrong = assignment(candidate, "schema.admission-authority-signed-frame");
      wrong.semanticValidationIds = sorted([...(wrong.semanticValidationIds as string[]), GRAPH_SEMANTIC_ID]);
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.graphSourceQuote, (candidate) => {
      semanticValidator(candidate, GRAPH_SEMANTIC_ID).normativeRule = "force a stale quotient without current graph evidence";
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.graphSourceQuote, (candidate) => {
      semanticValidator(candidate, GRAPH_SEMANTIC_ID).designCitation = `${GRAPH_SOURCE_PATH}#lines-8-8`;
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.graphSourceHash, (candidate) => {
      flipSourceByte(candidate, GRAPH_SOURCE_PATH);
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.graphSourceHash, (candidate) => {
      const source = rows(candidate.index, "normativeSources").find((row) => row.path === GRAPH_SOURCE_PATH);
      expect(source).toBeDefined();
      (source as JsonObject).rawFileSha256 = "0".repeat(64);
    });
  });

  test("binds dispatch to exact triples and rejects dispatch semantic drift", async () => {
    const inputs = sharedInputs();
    const current = graphProof(cloneInputs(inputs));
    const dispatch = rows(inputs.catalog as unknown as JsonObject, "dispatchRoutes");
    expect(dispatch).toHaveLength(43);
    expect(current.dispatchEdgeCount).toBe(44);
    const sameKind = dispatch.filter((row) => row.frameKind === "CampaignManifestMember");
    expect(sameKind.length).toBeGreaterThan(1);
    expect(new Set(sameKind.map((row) => row.dispatchKey)).size).toBe(sameKind.length);
    expect(new Set(sameKind.map((row) => `${String(row.schemaId)}|${String(row.encoding)}`)).size).toBe(sameKind.length);
    expect(dispatch.filter((row) => row.registrationId === "schema.bootstrap-trust-status-recipe")).toHaveLength(1);

    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.dispatchSemantic, (candidate) => {
      candidate.definitions.semanticValidators = rows(candidate.definitions, "semanticValidators").filter((validator) => validator.semanticValidationId !== DISPATCH_SEMANTIC_ID);
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.dispatchSemantic, (candidate) => {
      semanticValidator(candidate, DISPATCH_SEMANTIC_ID).validationClass = "AuthorityJoinBeforePromotion";
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.dispatchSemantic, (candidate) => {
      const bootstrap = schemaRow(candidate, "chaos.bootstrap-frame/v2");
      bootstrap.semanticValidationIds = (bootstrap.semanticValidationIds as string[]).filter((id) => id !== DISPATCH_SEMANTIC_ID);
      const wrong = schemaRow(candidate, "chaos.admission-authority-receipt/v2");
      wrong.semanticValidationIds = sorted([...(wrong.semanticValidationIds as string[]), DISPATCH_SEMANTIC_ID]);
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.dispatchSourceQuote, (candidate) => {
      semanticValidator(candidate, DISPATCH_SEMANTIC_ID).normativeRule = "frameKind-only fallback";
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.dispatchSourceQuote, (candidate) => {
      semanticValidator(candidate, DISPATCH_SEMANTIC_ID).designCitation = `${DISPATCH_SOURCE_PATH}#lines-8-8`;
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.dispatchSourceHash, (candidate) => {
      flipSourceByte(candidate, DISPATCH_SOURCE_PATH);
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.dispatchBijection, (candidate) => {
      const rowsForKind = rows(candidate.catalog, "dispatchRoutes").filter((row) => row.frameKind === "CampaignManifestMember");
      expect(rowsForKind.length).toBeGreaterThan(1);
      rowsForKind[0]!.dispatchKey = rowsForKind[1]!.dispatchKey;
    });
  });

  test("rejects every credential narrowing precondition and fixed relation mutation", async () => {
    const inputs = sharedInputs();
    const specs = [
      { id: "artifact.credential-unseal-lease-issued.authority-record-kind-equality", registrationId: "schema.credential-unseal-lease-issued", schemaId: "chaos.credential-unseal-lease-issued/v2", recordKind: "CredentialUnsealLeaseIssued", targetArm: 13 },
      { id: "artifact.credential-unseal-lease-consumed.authority-record-kind-equality", registrationId: "schema.credential-unseal-lease-consumed", schemaId: "chaos.credential-unseal-lease-consumed/v2", recordKind: "CredentialUnsealLeaseConsumed", targetArm: 14 },
      { id: "artifact.credential-receive-released.authority-record-kind-equality", registrationId: "schema.credential-receive-released", schemaId: "chaos.credential-receive-released/v2", recordKind: "CredentialReceiveReleased", targetArm: 15 },
    ] as const;
    for (const spec of specs) {
      expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.credentialSemantic, (candidate) => {
        candidate.definitions.semanticValidators = rows(candidate.definitions, "semanticValidators").filter((validator) => validator.semanticValidationId !== spec.id);
      });
      expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.credentialSemantic, (candidate) => {
        semanticValidator(candidate, spec.id).validationClass = "AuthorityJoinBeforePromotion";
      });
      expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.credentialSemantic, (candidate) => {
        const correct = assignment(candidate, spec.registrationId);
        correct.semanticValidationIds = (correct.semanticValidationIds as string[]).filter((id) => id !== spec.id);
        const wrong = assignment(candidate, "schema.bootstrap-frame");
        wrong.semanticValidationIds = sorted([...(wrong.semanticValidationIds as string[]), spec.id]);
      });
      expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.credentialSourceQuote, (candidate) => {
        semanticValidator(candidate, spec.id).normativeRule = `wrong ${spec.recordKind}`;
      });
      expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.credentialSourceQuote, (candidate) => {
        semanticValidator(candidate, spec.id).designCitation = `${REGATE_SOURCE_PATH}#lines-1-1`;
      });
      expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.credentialLiteral, (candidate) => {
        const schema = draft07(candidate, spec.schemaId);
        const authorityName = String(object(object(schema.properties).authorityRecord).$ref).split("/").at(-1) as string;
        const authority = object(object(schema.definitions)[authorityName]);
        object(authority.properties).recordKind = { const: `${spec.recordKind}Mismatch` };
      });
      expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.credentialLiteral, (candidate) => {
        const target = rootArms(candidate, "chaos.admission-authority-signed-frame/v2")[spec.targetArm]!;
        object(target.properties).recordKind = { const: `${spec.recordKind}Mismatch` };
      });
    }
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.credentialSourceHash, (candidate) => {
      flipSourceByte(candidate, REGATE_SOURCE_PATH);
    });
  });

  test("rejects action-kind and priorAccepted narrowing mutations", async () => {
    const inputs = sharedInputs();
    const actionId = "artifact.admission-signed-frame.action-kind-equality";
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.actionKind, (candidate) => {
      candidate.definitions.semanticValidators = rows(candidate.definitions, "semanticValidators").filter((validator) => validator.semanticValidationId !== actionId);
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.actionKind, (candidate) => {
      semanticValidator(candidate, actionId).validationClass = "AuthorityJoinBeforePromotion";
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.actionKind, (candidate) => {
      const correct = assignment(candidate, "schema.admission-authority-signed-frame");
      correct.semanticValidationIds = (correct.semanticValidationIds as string[]).filter((id) => id !== actionId);
      const wrong = assignment(candidate, "schema.admission-control-action-recipe");
      wrong.semanticValidationIds = sorted([...(wrong.semanticValidationIds as string[]), actionId]);
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.actionKind, (candidate) => {
      object(object(rootArms(candidate, "chaos.admission-control-action-recipe/v2")[0]!.properties).actionKind).const = "EnrollmentActivatedMismatch";
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.actionKindSourceHash, (candidate) => {
      flipSourceByte(candidate, ACTION_SOURCE_PATH);
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.actionKindSourceQuote, (candidate) => {
      semanticValidator(candidate, actionId).normativeRule = "action-kind drift";
    });

    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.priorConstraint, (candidate) => {
      const refusalSchema = draft07(candidate, "chaos.bootstrap-challenge-refusal-recipe/v2");
      const definitions = object(refusalSchema.definitions);
      definitions.RunnerDurableRecordBytesV2 = structuredClone(object(definitions.ChallengeAcceptedRunnerDurableRecordBytesV2));
      const carrier = object(object(object(definitions.SessionRunnerCarrierRefV2).properties).carrier);
      expect(carrier.$ref).toBe("#/definitions/ChallengeAcceptedRunnerDurableRecordBytesV2");
      carrier.$ref = "#/definitions/RunnerDurableRecordBytesV2";
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.priorConstraint, (candidate) => {
      const refusalSchema = draft07(candidate, "chaos.bootstrap-challenge-refusal-recipe/v2");
      const definitions = object(refusalSchema.definitions);
      definitions.ChallengeRefusedRunnerDurableRecordBytesV2 = structuredClone(object(definitions.ChallengeAcceptedRunnerDurableRecordBytesV2));
      const carrier = object(object(object(definitions.SessionRunnerCarrierRefV2).properties).carrier);
      carrier.$ref = "#/definitions/ChallengeRefusedRunnerDurableRecordBytesV2";
    });
  });

  test("rejects route, dispatch, target, caller-selector, and explicit cycle mutations", async () => {
    const inputs = sharedInputs();
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.nullRoute, (candidate) => {
      rows(registration(candidate, "schema.bootstrap-challenge-acceptance-recipe"), "encodedInnerRoutes")[0]!.schemaId = null;
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.routeTarget, (candidate) => {
      rows(registration(candidate, "schema.bootstrap-challenge-acceptance-recipe"), "encodedInnerRoutes")[0]!.schemaId = "chaos.missing/v2";
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.routeBijection, (candidate) => {
      rows(registration(candidate, "schema.admission-control-action-recipe"), "encodedInnerRoutes").pop();
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.routeBijection, (candidate) => {
      const alternatives = rows(registration(candidate, "schema.admission-control-action-recipe"), "encodedInnerRoutes");
      const extra = structuredClone(alternatives[0]!);
      extra.schemaId = "chaos.bootstrap-frame/v2";
      alternatives.push(extra);
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.routeBijection, (candidate) => {
      const alternatives = rows(registration(candidate, "schema.admission-control-action-recipe"), "encodedInnerRoutes");
      alternatives.push(structuredClone(alternatives[0]!));
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.routeBijection, (candidate) => {
      rows(registration(candidate, "schema.admission-control-action-recipe"), "encodedInnerRoutes")[0]!.schemaId = "chaos.bootstrap-frame/v2";
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.routeBijection, (candidate) => {
      const durable = registration(candidate, "schema.runner-durable-record");
      durable.encodedInnerRoutes = rows(durable, "encodedInnerRoutes").filter((route) => route.schemaId !== "chaos.bootstrap-challenge-refusal-recipe/v2");
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.routeBijection, (candidate) => {
      const refusal = registration(candidate, "schema.bootstrap-challenge-refusal-recipe");
      refusal.encodedInnerRoutes = rows(refusal, "encodedInnerRoutes").filter((route) => route.logicalPath !== "/payload/signedRecipe/priorAccepted/carrier");
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.routeShape, (candidate) => {
      rows(registration(candidate, "schema.bootstrap-challenge-acceptance-recipe"), "encodedInnerRoutes")[0]!.selector = "caller-choice";
    });

    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.dispatchBijection, (candidate) => {
      rows(candidate.catalog, "dispatchRoutes").pop();
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.dispatchBijection, (candidate) => {
      const dispatch = rows(candidate.catalog, "dispatchRoutes");
      const extra = structuredClone(dispatch[0]!);
      extra.frameKind = "UnexpectedFrame";
      extra.schemaId = "chaos.bootstrap-frame/v2";
      extra.encoding = "CanonicalJson";
      extra.dispatchKey = `${extra.frameKind}|${extra.schemaId}|${extra.encoding}`;
      dispatch.push(extra);
    });
    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.dispatchTarget, (candidate) => {
      rows(candidate.catalog, "dispatchRoutes")[0]!.registrationId = "schema.canonical-bytes";
    });

    expectGraphFailure(inputs, ENCODED_INNER_GRAPH_ERROR.cycle, (candidate) => {
      const acceptance = registration(candidate, "schema.bootstrap-challenge-acceptance-recipe");
      rows(acceptance, "encodedInnerRoutes")[0]!.schemaId = "chaos.bootstrap-challenge-acceptance-recipe/v2";
      const wrapper = object(object(draft07(candidate, "chaos.bootstrap-challenge-acceptance-recipe/v2").definitions).RunnerConnectionObservationBytesV2);
      object(wrapper.properties).schemaId = { const: "chaos.bootstrap-challenge-acceptance-recipe/v2" };
    });
  });

  test("rejects Draft-07 closure mutations", async () => {
    const inputs = sharedInputs();
    const reject = (mutate: (candidate: MutableInputs) => void): void => {
      const candidate = cloneInputs(inputs);
      mutate(candidate);
      expect(() => verifyDefinitions(candidate)).toThrow();
    };
    reject((candidate) => { rows(candidate.definitions, "rows").pop(); });
    reject((candidate) => {
      rows(candidate.definitions, "rows").push(structuredClone(rows(candidate.definitions, "rows")[0]) as JsonObject);
    });
    reject((candidate) => {
      const schema = object(schemaRow(candidate, "chaos.admission-authority-receipt/v2").draft07Schema);
      (schema.required as string[]).pop();
    });
    reject((candidate) => {
      const schema = object(schemaRow(candidate, "chaos.admission-authority-receipt/v2").draft07Schema);
      schema.additionalProperties = true;
    });
    reject((candidate) => {
      const schema = object(schemaRow(candidate, "chaos.admission-authority-receipt/v2").draft07Schema);
      object(schema.properties).frameKind = {};
    });
    reject((candidate) => {
      const schema = object(schemaRow(candidate, "chaos.admission-authority-receipt/v2").draft07Schema);
      object(schema.properties).frameKind = { $ref: "#/definitions/Missing" };
    });
    reject((candidate) => {
      const schema = object(schemaRow(candidate, "chaos.admission-authority-receipt/v2").draft07Schema);
      schema.unevaluatedProperties = false;
    });
    reject((candidate) => {
      const schema = object(schemaRow(candidate, "chaos.oci-seccomp-profile/v2").draft07Schema);
      const arm = object((schema.oneOf as unknown[])[0]);
      object(arm.properties).policyValidationStatus = { const: "SeccompPolicyValidated" };
    });
    reject((candidate) => {
      const schema = object(schemaRow(candidate, "chaos.runner-export-audit-recipe/v2").draft07Schema);
      object(schema.properties).unexpected = { type: "string" };
    });

    const patternCandidate = cloneInputs(inputs);
    const patternSchema = draft07(patternCandidate, "chaos.admission-authority-receipt/v2");
    const nested = object(object(patternSchema.definitions).FileObservationV2);
    nested.patternProperties = { "^x-": { type: "string" } };
    const ajv = new Ajv({ strict: true, allErrors: true });
    expect(() => ajv.compile(patternSchema)).not.toThrow();
    expect(ajv.validate({ type: "object", additionalProperties: false, properties: { known: { type: "string" } }, required: ["known"], patternProperties: { "^x-": { type: "string" } } }, { known: "value", "x-extra": "accepted by pattern" })).toBe(true);
    expect(() => verifyDefinitions(patternCandidate)).toThrow(/DRAFT07_PATTERN_PROPERTIES_FORBIDDEN/);
  });

  test("rejects a prior-five index, deferred-row, and normative-source mutation", async () => {
    const inputs = sharedInputs();
    const priorFive = structuredClone(inputs.index) as JsonObject;
    priorFive.appendices = rows(priorFive, "appendices").filter((appendix) => appendix.path !== DEFINITIONS_PATH);
    expect(() => verifyIndexShape(priorFive as never)).toThrow();
    const missingDeferred = structuredClone(inputs.index) as JsonObject;
    rows(missingDeferred, "deferredObligations").pop();
    expect(() => verifyIndexShape(missingDeferred as never)).toThrow();
    const missingSource = structuredClone(inputs.index) as JsonObject;
    rows(missingSource, "normativeSources").pop();
    expect(() => verifyIndexShape(missingSource as never)).toThrow();
  });
});


// --- hand-maintained schema-copy pins: drift tripwires and enforcement vectors ---
//
// The schema-definitions appendix is hand-authored: every row inlines its own byte copy of the
// definitions it uses, so one logical type can exist as independently maintained objects. The
// admission-authority wire types have dozens of copies, while SocketNodeDescriptorObservationV2
// has one copy in each of the two sidecar observation rows. The design (docs/chaos-aimock-bootstrap-v2-regate.md) pins
// ledgerFile:"admission-authority.v2.jsonl" on AdmissionAuthorityHeadV2,
// AdmissionAuthorityReceiptV2, and PreMarkerAuthorityPointerV2. AdmissionAuthorityPositionV2 is
// excepted because its full value is joined to the frozen active-marker v1 positions. This
// tripwire checks the appendix population itself rather than any one copy:
//
//   1. A structural walk (property-key signature plus the sourceId const, never a text grep)
//      extracts every inline copy of the four types, including the two top-level rows whose
//      roots ARE the Receipt and Pointer types modulo their $schema/$id/definitions wrappers.
//   2. The walk's per-type count is cross-checked against an independent derivation: the rows
//      whose schemas carry a $ref to the type's definition, plus the type's own top-level row
//      where one exists. A copy added or removed without a matching reference-graph change
//      fails this count cross-check.
//   3. All copies of each type must be byte-identical to each other after RFC 8785
//      canonicalization. A hand edit that touches some copies and misses others splits the
//      population into distinct canonical variants, and the tripwire fails with a message naming
//      the type and every divergent site.
//
// Two structural exceptions are pinned explicitly. Position is a six-field identity anchored to
// the frozen chaos.active-campaign-marker/v1 positions by full value equality; its enclosing Head,
// Receipt, and Pointer already locate the stream. The fence-acquisition recipe also inlines a
// canonical-genesis head (AdmissionAuthorityGenesisHeadV2) that shares the Head property keys
// but const-pins every value (term 0, sequence 0, endOffset 0, zero digest). Neither exception
// resolves a file, so the tripwire forbids ledgerFile on Position and every genesis variant.
//
// The same structural tripwire also pins both SocketNodeDescriptorObservationV2 copies to the
// role-specific O_PATH flags and description. Keeping this in the existing population walk avoids
// creating a second mechanism for the same hand-maintained-copy drift.

const AUTHORITY_LEDGER_FILE = "admission-authority.v2.jsonl";
const AUTHORITY_SOURCE_ID = "chaos-admission-authority";

type AuthorityWireType =
  | "AdmissionAuthorityPositionV2"
  | "AdmissionAuthorityHeadV2"
  | "AdmissionAuthorityReceiptV2"
  | "PreMarkerAuthorityPointerV2";

// Sorted property-key signatures of the four wire types as the design's type table defines them,
// WITHOUT ledgerFile: the walk must still recognize a copy that someone stripped the pin from,
// or the drift it exists to catch would also hide the copy from the walk. Each type therefore
// matches two key sets — this base set and the same set plus ledgerFile.
const AUTHORITY_TYPE_SIGNATURES: Readonly<Record<AuthorityWireType, string>> = {
  AdmissionAuthorityPositionV2: ["executorTerm", "fileId", "offset", "recordSha256", "sequence", "sourceId"].join("|"),
  AdmissionAuthorityHeadV2: ["endOffset", "executorTerm", "fileId", "headSha256", "sequence", "sourceId"].join("|"),
  AdmissionAuthorityReceiptV2: [
    "endOffset", "executorTerm", "fileIdentity", "fileId", "fileObservationAfter", "fileObservationBefore",
    "frameSha256", "framedLength", "headSha256", "payloadSha256", "position", "previousHeadSha256",
    "schemaVersion", "sequence", "sourceId", "startOffset",
  ].join("|"),
  PreMarkerAuthorityPointerV2: [
    "activeMarkerDigest", "admissionHeadSha256", "admissionPosition", "admissionSignerCreatedPosition",
    "bundleFrameSha256", "bundleSha256", "campaignCaCreatedPosition", "campaignPromotionIntentSha256",
    "capabilityEvaluatedPosition", "executorTerm", "fileId", "hostLeaseAcquiredPosition",
    "networkCompiledPosition", "schemaVersion", "sourceId", "tag",
  ].join("|"),
};

const AUTHORITY_PINNED_SIGNATURES: Readonly<Record<AuthorityWireType, string>> = Object.fromEntries(
  (Object.entries(AUTHORITY_TYPE_SIGNATURES) as [AuthorityWireType, string][]).map(([type, base]) => [
    type,
    [...base.split("|"), "ledgerFile"].sort().join("|"),
  ]),
) as Record<AuthorityWireType, string>;

// The two types that own a top-level schema row: that row's ROOT is the type itself, wrapped in
// $schema/$id/definitions, so it counts as a copy even though nothing $refs it.
const AUTHORITY_TOP_LEVEL_ROWS: Readonly<Partial<Record<AuthorityWireType, string>>> = {
  AdmissionAuthorityReceiptV2: "chaos.admission-authority-receipt/v2",
  PreMarkerAuthorityPointerV2: "chaos.pre-marker-authority-pointer/v2",
};

interface AuthorityCopySite {
  readonly type: AuthorityWireType;
  readonly schemaId: string;
  readonly pointer: string;
  readonly label: string;
  readonly core: JsonObject;
  readonly genesisVariant: boolean;
}

function walkAuthorityCopies(node: unknown, schemaId: string, pointer: string, sites: AuthorityCopySite[]): void {
  if (node === null || typeof node !== "object" || Array.isArray(node)) return;
  const schemaNode = node as JsonObject;
  if (schemaNode.properties !== undefined && typeof schemaNode.properties === "object" && !Array.isArray(schemaNode.properties)) {
    const properties = schemaNode.properties as JsonObject;
    const signature = Object.keys(properties).sort().join("|");
    const type = (Object.entries(AUTHORITY_TYPE_SIGNATURES) as [AuthorityWireType, string][])
      .find(([candidate, candidateSignature]) =>
        (candidateSignature === signature || AUTHORITY_PINNED_SIGNATURES[candidate] === signature) &&
        (properties.sourceId as JsonObject | undefined)?.const === AUTHORITY_SOURCE_ID)
      ?.[0];
    if (type !== undefined) {
      const core = { ...schemaNode };
      delete core.$schema;
      delete core.$id;
      delete core.definitions;
      const executorTerm = properties.executorTerm as JsonObject | undefined;
      sites.push({
        type,
        schemaId,
        pointer,
        label: `${type} copy at ${schemaId}#${pointer === "" ? "<root>" : pointer}`,
        core,
        genesisVariant: executorTerm !== undefined && executorTerm.const !== undefined,
      });
    }
    for (const [name, child] of Object.entries(properties)) walkAuthorityCopies(child, schemaId, `${pointer}/properties/${name}`, sites);
  }
  if (schemaNode.items !== undefined) {
    if (Array.isArray(schemaNode.items)) schemaNode.items.forEach((child, index) => walkAuthorityCopies(child, schemaId, `${pointer}/items/${index}`, sites));
    else walkAuthorityCopies(schemaNode.items, schemaId, `${pointer}/items`, sites);
  }
  for (const combinator of ["oneOf", "allOf", "anyOf"] as const) {
    const arms = schemaNode[combinator];
    if (Array.isArray(arms)) arms.forEach((child, index) => walkAuthorityCopies(child, schemaId, `${pointer}/${combinator}/${index}`, sites));
  }
  if (schemaNode.definitions !== undefined && typeof schemaNode.definitions === "object" && !Array.isArray(schemaNode.definitions)) {
    for (const [name, child] of Object.entries(schemaNode.definitions as JsonObject)) walkAuthorityCopies(child, schemaId, `${pointer}/definitions/${name}`, sites);
  }
}

function extractAuthorityCopies(definitions: JsonObject): readonly AuthorityCopySite[] {
  const sites: AuthorityCopySite[] = [];
  for (const row of rows(definitions, "rows")) {
    walkAuthorityCopies(row.draft07Schema, String(row.schemaId), "", sites);
  }
  return sites;
}

function countRowsReferencing(definitions: JsonObject, type: AuthorityWireType): number {
  const reference = `#/definitions/${type}`;
  let count = 0;
  const scan = (node: unknown): boolean => {
    if (node === null || typeof node !== "object") return false;
    if (Array.isArray(node)) return node.some(scan);
    const record = node as JsonObject;
    let found = record.$ref === reference;
    for (const [key, value] of Object.entries(record)) {
      if (key === "$ref") continue;
      if (scan(value)) found = true;
    }
    return found;
  };
  for (const row of rows(definitions, "rows")) {
    if (scan(row.draft07Schema)) count += 1;
  }
  return count;
}

function rowReferencesDefinition(definitions: JsonObject, schemaId: string, definitionName: string): boolean {
  const reference = `#/definitions/${definitionName}`;
  const scan = (node: unknown): boolean => {
    if (node === null || typeof node !== "object") return false;
    if (Array.isArray(node)) return node.some(scan);
    const record = node as JsonObject;
    let found = record.$ref === reference;
    for (const [key, value] of Object.entries(record)) {
      if (key === "$ref") continue;
      if (scan(value)) found = true;
    }
    return found;
  };
  const row = rows(definitions, "rows").find((candidate) => candidate.schemaId === schemaId);
  return row !== undefined && scan(row.draft07Schema);
}

const SOCKET_NODE_DEFINITION = "SocketNodeDescriptorObservationV2";
const SOCKET_NODE_SCHEMA_IDS = [
  "chaos.aimock-sidecar-bootstrap-challenge/v2",
  "chaos.sidecar-local-observation/v2",
] as const;
const SOCKET_NODE_DESCRIPTION =
  "An O_PATH descriptor cannot read the object, which is correct here because this observation only ever calls fstat on the descriptor.";

interface SocketNodeCopySite {
  readonly schemaId: string;
  readonly label: string;
  readonly core: JsonObject;
}

function extractSocketNodeCopies(definitions: JsonObject): readonly SocketNodeCopySite[] {
  const sites: SocketNodeCopySite[] = [];
  for (const row of rows(definitions, "rows")) {
    const schemaId = String(row.schemaId);
    const root = row.draft07Schema;
    if (root === null || typeof root !== "object" || Array.isArray(root)) continue;
    const schemaDefinitions = (root as JsonObject).definitions;
    if (schemaDefinitions === null || typeof schemaDefinitions !== "object" || Array.isArray(schemaDefinitions)) continue;
    const core = (schemaDefinitions as JsonObject)[SOCKET_NODE_DEFINITION];
    if (core === null || typeof core !== "object" || Array.isArray(core)) continue;
    sites.push({
      schemaId,
      label: `${SOCKET_NODE_DEFINITION} copy at ${schemaId}#/definitions/${SOCKET_NODE_DEFINITION}`,
      core: core as JsonObject,
    });
  }
  return sites;
}

function assertSocketNodeCopyConsistency(definitions: JsonObject): void {
  const sites = extractSocketNodeCopies(definitions);
  const actualSchemaIds = sites.map((site) => site.schemaId).sort();
  const expectedSchemaIds = [...SOCKET_NODE_SCHEMA_IDS].sort();
  if (JSON.stringify(actualSchemaIds) !== JSON.stringify(expectedSchemaIds)) {
    throw new Error(
      `${SOCKET_NODE_DEFINITION} drift tripwire expected exactly ${expectedSchemaIds.join(", ")}; found ${actualSchemaIds.join(", ") || "none"}`,
    );
  }

  const classes = new Map<string, string[]>();
  for (const site of sites) {
    const key = canonicalJsonForCopyTripwire(site.core as never);
    classes.set(key, [...(classes.get(key) ?? []), site.label]);
  }
  if (classes.size !== 1) {
    const report = [...classes.values()].map((members) => `[${members.join("; ")}]`).join(" vs ");
    throw new Error(`${SOCKET_NODE_DEFINITION} drift tripwire: copies are not byte-identical after canonicalization: ${report}`);
  }

  const expectedOpenFlags = {
    type: "array",
    items: { type: "string", enum: ["O_PATH", "O_NOFOLLOW", "O_CLOEXEC"] },
    minItems: 0,
    maxItems: 3,
    uniqueItems: true,
  };
  for (const site of sites) {
    const properties = site.core.properties;
    const openFlags = properties !== null && typeof properties === "object" && !Array.isArray(properties)
      ? (properties as JsonObject).openFlags
      : undefined;
    if (
      site.core.description !== SOCKET_NODE_DESCRIPTION ||
      canonicalJsonForCopyTripwire(openFlags as never) !== canonicalJsonForCopyTripwire(expectedOpenFlags as never)
    ) {
      throw new Error(
        `${SOCKET_NODE_DEFINITION} drift tripwire: ${site.label} must carry the O_PATH-only descriptor semantics and exact openFlags schema`,
      );
    }
  }
}

function assertAuthorityCopyConsistency(definitions: JsonObject): void {
  const sites = extractAuthorityCopies(definitions);
  for (const type of Object.keys(AUTHORITY_TYPE_SIGNATURES) as AuthorityWireType[]) {
    const typeSites = sites.filter((site) => site.type === type);
    if (typeSites.length === 0) {
      throw new Error(`ledgerFile drift tripwire found no copies of ${type}; the walk is broken or the type left the appendix`);
    }
    const wireSites = typeSites.filter((site) => !site.genesisVariant);
    const genesisSites = typeSites.filter((site) => site.genesisVariant);

    // Count cross-check: the signature walk and the $ref reference graph are independent
    // derivations of the wire-copy population, so they must agree. Genesis variants are excluded
    // here because they live under their own definition names, checked per site below.
    const expectedWireCount = countRowsReferencing(definitions, type) + (AUTHORITY_TOP_LEVEL_ROWS[type] !== undefined ? 1 : 0);
    if (wireSites.length !== expectedWireCount) {
      throw new Error(
        `ledgerFile drift tripwire count mismatch for ${type}: structural walk found ${wireSites.length} wire copies but the reference graph implies ${expectedWireCount}`,
      );
    }
    if (genesisSites.length > 0 && type !== "AdmissionAuthorityHeadV2") {
      throw new Error(`ledgerFile drift tripwire: ${type} has an unexpected canonical-genesis variant: ${genesisSites.map((site) => site.label).join("; ")}`);
    }
    if (genesisSites.length === 0 && type === "AdmissionAuthorityHeadV2") {
      throw new Error(`ledgerFile drift tripwire lost the canonical-genesis head variant of ${type}`);
    }

    // Every copy must be bound to its host row: a root copy may only sit in the type's own
    // top-level row, and a definition copy must be referenced there by its definition name.
    // An unreferenced copy is a hand edit nobody wired up; a renamed copy breaks the $ref name.
    for (const site of typeSites) {
      if (site.pointer === "") {
        if (AUTHORITY_TOP_LEVEL_ROWS[site.type] !== site.schemaId) {
          throw new Error(`ledgerFile drift tripwire: ${site.label} is a root copy outside the type's top-level row`);
        }
        continue;
      }
      const segments = site.pointer.split("/");
      if (segments.length !== 3 || segments[1] !== "definitions") {
        throw new Error(`ledgerFile drift tripwire: ${site.label} is not a direct definition copy`);
      }
      if (!rowReferencesDefinition(definitions, site.schemaId, segments[2]!)) {
        throw new Error(`ledgerFile drift tripwire: ${site.label} is never referenced by its host row`);
      }
    }

    for (const variant of ["wire", "genesis"] as const) {
      const variantSites = typeSites.filter((site) => (variant === "genesis") === site.genesisVariant);
      if (variantSites.length === 0) {
        if (variant === "genesis" && type === "AdmissionAuthorityHeadV2") {
          throw new Error(`ledgerFile drift tripwire lost the canonical-genesis head variant of ${type}`);
        }
        continue;
      }
      const classes = new Map<string, string[]>();
      for (const site of variantSites) {
        const key = canonicalJsonForCopyTripwire(site.core as never);
        classes.set(key, [...(classes.get(key) ?? []), site.label]);
      }
      if (classes.size !== 1) {
        const report = [...classes.values()].map((members) => `[${members.join("; ")}]`).join(" vs ");
        throw new Error(`ledgerFile drift tripwire: ${variant} copies of ${type} are not byte-identical after canonicalization: ${report}`);
      }
    }

    for (const site of typeSites) {
      const properties = site.core.properties as JsonObject;
      const required = site.core.required as string[];
      const propertyNames = Object.keys(properties);
      const ledgerFile = properties.ledgerFile as JsonObject | undefined;
      if (site.type === "AdmissionAuthorityPositionV2" || site.genesisVariant) {
        // Position is fully value-equal to frozen marker positions, while the canonical-genesis
        // head is a comparison constant. Neither resolves a file, so both must stay unpinned.
        if (ledgerFile !== undefined || required.includes("ledgerFile")) {
          const exception = site.type === "AdmissionAuthorityPositionV2" ? site.type : `the canonical-genesis variant of ${type}`;
          throw new Error(`ledgerFile drift tripwire: ${exception} must not carry ledgerFile (${site.label})`);
        }
        continue;
      }
      const expectedNode = { type: "string", const: AUTHORITY_LEDGER_FILE };
      if (
        ledgerFile === undefined ||
        canonicalJsonForCopyTripwire(ledgerFile as never) !== canonicalJsonForCopyTripwire(expectedNode as never) ||
        propertyNames[propertyNames.indexOf("sourceId") + 1] !== "ledgerFile" ||
        required[required.indexOf("sourceId") + 1] !== "ledgerFile"
      ) {
        throw new Error(
          `ledgerFile drift tripwire: ${site.label} does not require ledgerFile:"${AUTHORITY_LEDGER_FILE}" immediately after sourceId in both properties and required`,
        );
      }
    }
  }
}

describe("copy drift tripwires across the hand-maintained appendix rows", () => {
  async function readDefinitions(): Promise<JsonObject> {
    return object(JSON.parse(await readFile(resolve(ROOT, DEFINITIONS_PATH), "utf8")));
  }

  test("every inline copy is canonical-byte-identical and follows its role-specific policy", async () => {
    const definitions = await readDefinitions();
    assertAuthorityCopyConsistency(definitions);
    assertSocketNodeCopyConsistency(definitions);
  });

  test("the walk population agrees with the measured appendix structure", async () => {
    const definitions = await readDefinitions();
    const sites = extractAuthorityCopies(definitions);
    const population = new Map<AuthorityWireType, number>();
    for (const site of sites) {
      if (site.genesisVariant) continue;
      population.set(site.type, (population.get(site.type) ?? 0) + 1);
    }
    // Independent structural facts of the appendix, against which the walk is asserted:
    // the reference graph says how many rows use each wire type, and the two top-level rows are
    // their type's root. The walk itself supplies no number here. Genesis variants are counted
    // separately below because they live under their own definition names.
    for (const type of Object.keys(AUTHORITY_TYPE_SIGNATURES) as AuthorityWireType[]) {
      const expected = countRowsReferencing(definitions, type) + (AUTHORITY_TOP_LEVEL_ROWS[type] !== undefined ? 1 : 0);
      expect(population.get(type), `${type} wire copy population`).toBe(expected);
    }
    expect(population.get("AdmissionAuthorityPositionV2"), "measured Position copy population").toBe(29);
    const genesisSites = sites.filter((site) => site.genesisVariant);
    expect(genesisSites, "canonical-genesis head variants").toHaveLength(1);
    expect(genesisSites[0]!.label).toContain("chaos.fence-acquisition-recipe/v2#/definitions/AdmissionAuthorityGenesisHeadV2");
  });

  test("fails naming the type and sites when one copy drifts or an exception is violated", async () => {
    const definitions = await readDefinitions();

    const driftOne = (mutator: (candidate: JsonObject) => void): void => {
      const candidate = structuredClone(definitions) as JsonObject;
      mutator(candidate);
      expect(() => assertAuthorityCopyConsistency(candidate)).toThrow(/ledgerFile drift tripwire/);
      return;
    };

    // Adding the pin to every Position copy reaches and violates its named exception arm.
    driftOne((candidate) => {
      const sites = extractAuthorityCopies(candidate).filter((candidateSite) => candidateSite.type === "AdmissionAuthorityPositionV2");
      expect(sites).toHaveLength(29);
      for (const site of sites) {
        object(site.core.properties).ledgerFile = { type: "string", const: AUTHORITY_LEDGER_FILE };
        (site.core.required as string[]).splice(1, 0, "ledgerFile");
      }
      expect(() => assertAuthorityCopyConsistency(candidate)).toThrow(/AdmissionAuthorityPositionV2 must not carry ledgerFile/);
    });

    // Wrong filename value in one Head copy.
    driftOne((candidate) => {
      const site = extractAuthorityCopies(candidate).find((candidateSite) => candidateSite.type === "AdmissionAuthorityHeadV2" && !candidateSite.genesisVariant);
      expect(site).toBeDefined();
      const node = object(object(rows(candidate, "rows").find((row) => row.schemaId === site!.schemaId)!.draft07Schema).definitions)[site!.pointer.split("/")[2]!] as JsonObject;
      object(object(node.properties).ledgerFile).const = "wrong-file.jsonl";
      expect(() => assertAuthorityCopyConsistency(candidate)).toThrow(/AdmissionAuthorityHeadV2/);
    });

    // A reordered required array is also drift: byte identity sees ordering.
    driftOne((candidate) => {
      const site = extractAuthorityCopies(candidate).find((candidateSite) => candidateSite.type === "PreMarkerAuthorityPointerV2" && candidateSite.pointer !== "");
      expect(site).toBeDefined();
      const node = object(object(rows(candidate, "rows").find((row) => row.schemaId === site!.schemaId)!.draft07Schema).definitions)[site!.pointer.split("/")[2]!] as JsonObject;
      node.required = [...(node.required as string[])].reverse();
      expect(() => assertAuthorityCopyConsistency(candidate)).toThrow(/PreMarkerAuthorityPointerV2/);
    });

    // Adding the pin to the genesis variant violates the pinned exception.
    driftOne((candidate) => {
      const fenceRow = rows(candidate, "rows").find((row) => row.schemaId === "chaos.fence-acquisition-recipe/v2")!;
      const genesis = object(object(fenceRow.draft07Schema).definitions).AdmissionAuthorityGenesisHeadV2 as JsonObject;
      object(genesis.properties).ledgerFile = { type: "string", const: AUTHORITY_LEDGER_FILE };
      (genesis.required as string[]).splice(1, 0, "ledgerFile");
      expect(() => assertAuthorityCopyConsistency(candidate)).toThrow(/must not carry ledgerFile/);
    });

    // Drift one of the two socket-node definitions without changing the other. The report must
    // identify the type and both sites so the missed copy is actionable rather than a bare mismatch.
    const socketCandidate = structuredClone(definitions) as JsonObject;
    const targetSchemaId = SOCKET_NODE_SCHEMA_IDS[0];
    const targetRow = rows(socketCandidate, "rows").find((row) => row.schemaId === targetSchemaId)!;
    const targetNode = object(object(targetRow.draft07Schema).definitions)[SOCKET_NODE_DEFINITION] as JsonObject;
    const targetOpenFlags = object(object(targetNode.properties).openFlags);
    (object(targetOpenFlags.items).enum as unknown[]).push("O_RDONLY");
    expect(() => assertSocketNodeCopyConsistency(socketCandidate)).toThrow(
      new RegExp(`${SOCKET_NODE_DEFINITION}.*${SOCKET_NODE_SCHEMA_IDS[0]}.*${SOCKET_NODE_SCHEMA_IDS[1]}`),
    );
  });
});

// The enforcement vectors run against the regenerated appendix file itself, through the same
// Draft-07 validation path the repository already uses for schema vectors (Ajv compile over the
// shipped draft07Schema plus the shipped generic instance synthesizer), never against a model of
// the schema re-derived in the test.
describe("schema enforcement vectors on the regenerated appendix", () => {
  interface EnforcementSurface {
    readonly type: AuthorityWireType;
    readonly hostSchemaId: string;
    readonly pointer: string;
  }

  const SURFACES: readonly EnforcementSurface[] = [
    { type: "AdmissionAuthorityReceiptV2", hostSchemaId: "chaos.admission-authority-receipt/v2", pointer: "" },
    { type: "PreMarkerAuthorityPointerV2", hostSchemaId: "chaos.pre-marker-authority-pointer/v2", pointer: "" },
    { type: "AdmissionAuthorityHeadV2", hostSchemaId: "chaos.fence-acquisition-recipe/v2", pointer: "/definitions/AdmissionAuthorityHeadV2" },
  ];

  test("conforming records validate; wrong filename and omission reject on all three pinned wire surfaces", async () => {
    const definitions = object(JSON.parse(await readFile(resolve(ROOT, DEFINITIONS_PATH), "utf8")));
    const schemaRows = rows(definitions, "rows");
    const ajv = new Ajv({ allErrors: true, strict: true });
    for (const row of schemaRows) ajv.addSchema(row.draft07Schema as AnySchema);

    for (const surface of SURFACES) {
      const hostRow = schemaRows.find((row) => row.schemaId === surface.hostSchemaId);
      expect(hostRow, `${surface.hostSchemaId} row`).toBeDefined();
      const root = object(hostRow!.draft07Schema);
      const node = surface.pointer === "" ? root : object(object(root.definitions)[surface.pointer.split("/").at(-1)!]);
      const validator = ajv.getSchema(surface.pointer === "" ? surface.hostSchemaId : `${surface.hostSchemaId}#${surface.pointer}`);
      expect(validator, `Ajv schema for ${surface.type}`).toBeDefined();

      // A conforming record carries the pinned filename and validates.
      const conforming = object(synthesizeDraft07Instance(root as never, node as never));
      expect(conforming.ledgerFile, `${surface.type} synthesized record`).toBe(AUTHORITY_LEDGER_FILE);
      expect(validator!(conforming), `${surface.type} conforming record rejected: ${JSON.stringify(validator!.errors)}`).toBe(true);

      // A wrong filename value rejects on the const.
      const wrongFilename = { ...conforming, ledgerFile: "some-other-stream.jsonl" };
      expect(validator!(wrongFilename), `${surface.type} accepted a wrong ledgerFile value`).toBe(false);
      expect(
        (validator!.errors ?? []).some((error) => error.keyword === "const"),
        `${surface.type} wrong ledgerFile did not fail on const: ${JSON.stringify(validator!.errors)}`,
      ).toBe(true);

      // Omitting the field rejects on required.
      const omitted = { ...conforming };
      delete omitted.ledgerFile;
      expect(validator!(omitted), `${surface.type} accepted a record omitting ledgerFile`).toBe(false);
      expect(
        (validator!.errors ?? []).some(
          (error) => error.keyword === "required" && (error.params as { missingProperty?: string }).missingProperty === "ledgerFile",
        ),
        `${surface.type} omitted ledgerFile did not fail on required: ${JSON.stringify(validator!.errors)}`,
      ).toBe(true);
    }
  });

  test("Position remains the exact unpinned six-field shape", async () => {
    const definitions = object(JSON.parse(await readFile(resolve(ROOT, DEFINITIONS_PATH), "utf8")));
    const receiptRow = rows(definitions, "rows").find((row) => row.schemaId === "chaos.admission-authority-receipt/v2");
    expect(receiptRow).toBeDefined();
    const position = object(object(object(receiptRow!.draft07Schema).definitions).AdmissionAuthorityPositionV2);
    expect(Object.keys(object(position.properties))).toEqual([
      "sourceId", "fileId", "executorTerm", "sequence", "offset", "recordSha256",
    ]);
    expect(position.required).toEqual([
      "sourceId", "fileId", "executorTerm", "sequence", "offset", "recordSha256",
    ]);
  });

  test("SocketNode accepts the O_PATH observation flags and rejects O_RDONLY in both copies", async () => {
    const definitions = object(JSON.parse(await readFile(resolve(ROOT, DEFINITIONS_PATH), "utf8")));
    const schemaRows = rows(definitions, "rows");
    const ajv = new Ajv({ allErrors: true, strict: true });
    for (const row of schemaRows) ajv.addSchema(row.draft07Schema as AnySchema);

    for (const schemaId of SOCKET_NODE_SCHEMA_IDS) {
      const hostRow = schemaRows.find((row) => row.schemaId === schemaId);
      expect(hostRow, `${schemaId} row`).toBeDefined();
      const root = object(hostRow!.draft07Schema);
      const node = object(object(root.definitions)[SOCKET_NODE_DEFINITION]);
      const validator = ajv.getSchema(`${schemaId}#/definitions/${SOCKET_NODE_DEFINITION}`);
      expect(validator, `Ajv schema for ${schemaId} ${SOCKET_NODE_DEFINITION}`).toBeDefined();

      const conforming = object(synthesizeDraft07Instance(root as never, node as never));
      conforming.openFlags = ["O_PATH", "O_NOFOLLOW", "O_CLOEXEC"];
      expect(validator!(conforming), `${schemaId} rejected O_PATH socket-node flags: ${JSON.stringify(validator!.errors)}`).toBe(true);

      const readOnly = { ...conforming, openFlags: ["O_RDONLY"] };
      expect(validator!(readOnly), `${schemaId} accepted O_RDONLY for a socket-node descriptor`).toBe(false);
      expect(
        (validator!.errors ?? []).some((error) => error.keyword === "enum" && error.instancePath === "/openFlags/0"),
        `${schemaId} O_RDONLY rejection did not enforce the socket-node enum: ${JSON.stringify(validator!.errors)}`,
      ).toBe(true);
    }
  });
});
