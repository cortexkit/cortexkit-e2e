import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";

import { describe, expect, test } from "bun:test";

import {
  canonicalJson,
  canonicalizeSource,
  generateCorpus,
  serialize,
  verifyCorpusShape,
  verifyImmutableInputs,
} from "../../scripts/verify-chaos-aimock-bootstrap-v2-normative-inputs";

type JsonObject = { [key: string]: unknown };
type Corpus = JsonObject & {
  caseCount: number;
  rowArrayRfc8785Sha256: string;
  blobs: JsonObject[];
  rows: JsonObject[];
  coveragePredicates: JsonObject[];
  boundaryProofs: JsonObject[];
};

const ROOT = resolve(import.meta.dir, "../..");
const SCRIPT = resolve(ROOT, "scripts/verify-chaos-aimock-bootstrap-v2-normative-inputs.ts");
const CORPUS = resolve(ROOT, "fixtures/chaos-wire/bootstrap-v2-canonicalization/corpus.v1.json");
const PREF0_PATHS = [
  "docs/chaos-aimock-bootstrap-v2-normative/README.md",
  "docs/chaos-aimock-bootstrap-v2-normative/caps-counts.v1.json",
  "docs/chaos-aimock-bootstrap-v2-normative/catalog-registrations.v1.json",
  "docs/chaos-aimock-bootstrap-v2-normative/existing-v1-bindings.v1.json",
  "docs/chaos-aimock-bootstrap-v2-normative/normative-index.v1.json",
  "docs/chaos-aimock-bootstrap-v2-normative/parity-abi.v1.json",
  "docs/chaos-aimock-bootstrap-v2-normative/validation-errors.v1.json",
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

async function loadCorpus(): Promise<Corpus> {
  return JSON.parse(await readFile(CORPUS, "utf8")) as Corpus;
}

async function runVerifier(): Promise<{ readonly status: number; readonly stdout: string; readonly stderr: string }> {
  const child = Bun.spawn([process.execPath, SCRIPT], { cwd: ROOT, stdout: "pipe", stderr: "pipe" });
  const [status, stdout, stderr] = await Promise.all([child.exited, new Response(child.stdout).text(), new Response(child.stderr).text()]);
  return { status, stdout, stderr };
}

describe("bootstrap-v2 F0 normative inputs and corpus", () => {
  test("verifies immutable inputs before a read-only corpus check", async () => {
    const before = new Map<string, Uint8Array>();
    for (const relativePath of PREF0_PATHS) before.set(relativePath, await readFile(resolve(ROOT, relativePath)));
    const result = await runVerifier();
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain("F0 normative inputs and canonicalization corpus verified");
    for (const [relativePath, bytes] of before) expect(await readFile(resolve(ROOT, relativePath))).toEqual(Buffer.from(bytes));
  });

  test("independently recomputes stored rows, blobs, and boundary proofs", async () => {
    const corpus = await loadCorpus();
    verifyCorpusShape(corpus as never);
    const rows = corpus.rows;
    expect(corpus.caseCount).toBe(rows.length);
    expect(corpus.rowArrayRfc8785Sha256).toBe(hash(new TextEncoder().encode(canonicalJson(rows as never))));
    const blobs = new Map(corpus.blobs.map((blob) => [String(blob.blobId), blob]));
    for (const blob of corpus.blobs) {
      const encoded = String(blob.bytesBase64);
      const bytes = Buffer.from(encoded, "base64");
      expect(bytes.toString("base64")).toBe(encoded);
      expect(blob.byteLength).toBe(bytes.byteLength);
      expect(blob.sha256).toBe(hash(bytes));
    }
    const expectedCodes = new Set(["JsonInvalidUtf8", "JsonSyntaxInvalid", "DuplicateJsonKey", "JsonForbiddenLoneSurrogate", "YamlInvalidUtf8", "YamlSyntaxInvalid", "DuplicateYamlKey", "YamlAnchorForbidden", "YamlAliasForbidden", "YamlMergeKeyForbidden", "YamlCustomTagForbidden", "YamlNonJsonScalarForbidden"]);
    for (const rowValue of rows) {
      const row = object(rowValue);
      const source = blobs.get(String(row.sourceBlobId));
      expect(source).toBeDefined();
      const sourceBytes = Buffer.from(String(source?.bytesBase64), "base64");
      const expected = object(row.expected);
      if (expected.tag === "Canonicalized") {
        const result = canonicalizeSource(sourceBytes, String(row.sourceFormat) as never);
        const canonicalBlob = blobs.get(String(expected.canonicalBlobId));
        expect(canonicalBlob).toBeDefined();
        expect(result.canonicalBytes).toEqual(Buffer.from(String(canonicalBlob?.bytesBase64), "base64"));
        expect(expected.canonicalSha256).toBe(hash(result.canonicalBytes));
        expect(expected.semanticValue).toEqual(result.semanticValue);
      } else {
        expect(expected.tag).toBe("Rejected");
        const error = object(expected.error);
        expect(expectedCodes.has(String(error.code))).toBe(true);
        expect(() => canonicalizeSource(sourceBytes, String(row.sourceFormat) as never)).toThrow();
      }
    }
    const capInputs = await verifyImmutableInputs();
    const capRows = (capInputs.caps.rows as unknown[]).map(object);
    const proofIds = new Set(corpus.boundaryProofs.map((proof) => String(proof.proofId)));
    for (const cap of capRows) expect(proofIds.has(`${String(cap.capId)}.boundary`)).toBe(true);
    expect(proofIds.has("formula.aggregate-boundary")).toBe(true);
    expect(proofIds.has("formula.metadata-boundary")).toBe(true);
    expect(proofIds.has("formula.frame-migration-boundary")).toBe(true);
  });

  test("performs three byte-identical generations without touching the tracked fixture", async () => {
    const inputs = await verifyImmutableInputs();
    const first = serialize(generateCorpus(inputs) as never);
    const second = serialize(generateCorpus(inputs) as never);
    const third = serialize(generateCorpus(inputs) as never);
    expect(second).toEqual(first);
    expect(third).toEqual(first);
    expect(await readFile(CORPUS)).toEqual(Buffer.from(first));
  });

  test("rejects both missing and extra expected rows in disposable values", async () => {
    const corpus = await loadCorpus();
    const removed = structuredClone(corpus) as Corpus;
    removed.rows.pop();
    expect(() => verifyCorpusShape(removed as never)).toThrow();
    const extra = structuredClone(corpus) as Corpus;
    extra.rows.push(structuredClone(extra.rows[0]) as JsonObject);
    expect(() => verifyCorpusShape(extra as never)).toThrow();
  });
});
