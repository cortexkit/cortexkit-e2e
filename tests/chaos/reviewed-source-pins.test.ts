import { afterEach, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { validateReviewedSourcePins, validateVersionedDocument } from "../../src/chaos/schema.js";

interface ExpectedSource {
  outputName: string;
  repository: string;
  requiresTag?: true;
}

const EXPECTED_SOURCES: readonly ExpectedSource[] = [
  { outputName: "subconscious", repository: "https://github.com/cortexkit/subconscious" },
  { outputName: "broca", repository: "https://github.com/cortexkit/broca", requiresTag: true },
  { outputName: "synapse", repository: "https://github.com/cortexkit/synapse" },
  { outputName: "subc_federation", repository: "https://github.com/cortexkit/subc-federation" },
  { outputName: "commons", repository: "https://github.com/cortexkit/commons" },
  { outputName: "magic_context", repository: "https://github.com/cortexkit/magic-context" },
];
const FULL_LOWERCASE_GIT_SHA = /^[a-f0-9]{40}$/;
const EXPECTED_SOURCE_PINS = {
  "https://github.com/cortexkit/subconscious": "bc84e46661622fd2cbca35678567bc6620097e94",
  "https://github.com/cortexkit/broca": "5595cb4916838f60d6d5aabf1320f71097c0e801",
  "https://github.com/cortexkit/synapse": "5f58df48cdd7ccfecde3d0bb7a6288231dcf220e",
  "https://github.com/cortexkit/subc-federation": "9a3bff87c015ff08f09d090d759e0fe84a78a330",
  "https://github.com/cortexkit/commons": "16aed47fde0f12deac3340bd140fbbbe6fd3bd0d",
  "https://github.com/cortexkit/magic-context": "4dc23a9101395ffc65b7a0432a391cefd3c2e1f1",
} as const;
const roots: string[] = [];

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function temporaryRoot(): string {
  const root = mkdtempSync(join(tmpdir(), "reviewed-source-pins-"));
  roots.push(root);
  return root;
}

function sourcePins(): Record<string, unknown> {
  return JSON.parse(readFileSync("chaos/reviewed-source-pins.json", "utf8")) as Record<string, unknown>;
}

function repositories(value: Record<string, unknown>): Array<Record<string, unknown>> {
  const entries = value.repositories;
  if (!Array.isArray(entries)) throw new Error("source pin repositories are missing");
  return entries as Array<Record<string, unknown>>;
}

function pin(value: Record<string, unknown>, repository: string): Record<string, unknown> {
  const sourcePin = repositories(value).find((entry) => entry.repository === repository);
  if (sourcePin === undefined) throw new Error(`source pin missing ${repository}`);
  return sourcePin;
}

function outputLines(value: Record<string, unknown>): string[] {
  return EXPECTED_SOURCES.flatMap((source) => {
    const sourcePin = pin(value, source.repository);
    if (typeof sourcePin.headSha !== "string") throw new Error(`source pin missing SHA for ${source.repository}`);
    const lines = [`${source.outputName}_repository=${source.repository}`, `${source.outputName}_sha=${sourcePin.headSha}`];
    if (source.requiresTag === true) {
      if (typeof sourcePin.tag !== "string") throw new Error(`source pin missing tag for ${source.repository}`);
      lines.push(`${source.outputName}_tag=${sourcePin.tag}`);
    }
    return lines;
  });
}

function emit(root: string, value: Record<string, unknown>, provenancePath = "chaos/broca-provenance.yaml") {
  const pinsPath = join(root, "source-pins.json");
  const outputPath = join(root, "github-output");
  writeFileSync(pinsPath, `${JSON.stringify(value)}\n`);
  const result = Bun.spawnSync(["bun", "scripts/read-reviewed-source-pins.ts", pinsPath, provenancePath], { env: { ...process.env, GITHUB_OUTPUT: outputPath } });
  return { result, outputPath };
}

function provenanceWith(root: string, headSha: string, tag: string): string {
  const original = readFileSync("chaos/broca-provenance.yaml", "utf8");
  const changed = original.replace(/^headSha: [^\r\n]+$/m, `headSha: ${headSha}`).replace(/^tag: [^\r\n]+$/m, `tag: ${tag}`);
  if (changed === original) throw new Error("Broca provenance fixture was not updated");
  const path = join(root, "broca-provenance.yaml");
  writeFileSync(path, changed);
  return path;
}

test("validates the committed reviewed source pins and actual Broca join", () => {
  const pins = sourcePins();
  const validated = validateReviewedSourcePins(pins);
  for (const [repository, headSha] of Object.entries(EXPECTED_SOURCE_PINS)) {
    expect(pin(pins, repository).headSha).toBe(headSha);
  }
  expect(validated.repositories.map((source) => source.repository)).toEqual(EXPECTED_SOURCES.map((source) => source.repository));
  expect(validated.repositories.every((source) => FULL_LOWERCASE_GIT_SHA.test(source.headSha))).toBe(true);
  const { result, outputPath } = emit(temporaryRoot(), pins);
  expect(result.exitCode).toBe(0);
  expect(readFileSync(outputPath, "utf8").trim().split("\n")).toEqual(outputLines(pins));
});

test("accepts a valid independent source policy update and emits its changed SHA", () => {
  const original = sourcePins();
  const changed = structuredClone(original);
  const replacementSha = "a".repeat(40);
  pin(changed, "https://github.com/cortexkit/synapse").headSha = replacementSha;
  expect(() => validateVersionedDocument(changed, "chaos.reviewed-source-pins/v1")).not.toThrow();
  expect(() => validateReviewedSourcePins(changed)).not.toThrow();

  const { result, outputPath } = emit(temporaryRoot(), changed);
  expect(result.exitCode).toBe(0);
  const lines = readFileSync(outputPath, "utf8").trim().split("\n");
  expect(lines).toEqual(outputLines(changed));
  expect(lines).toContain(`synapse_sha=${replacementSha}`);
  expect(lines).not.toEqual(outputLines(original));
});

test("rejects a Subconscious pin that drifts from Broca compatibility", () => {
  const changed = sourcePins();
  pin(changed, "https://github.com/cortexkit/subconscious").headSha = "a".repeat(40);
  expect(() => validateVersionedDocument(changed, "chaos.reviewed-source-pins/v1")).not.toThrow();

  const { result } = emit(temporaryRoot(), changed);
  expect(result.exitCode).not.toBe(0);
  expect(result.stderr.toString()).toContain("Broca Subconscious compatibility headSha");
});

test("rejects malformed, duplicate, missing, reordered, and extra source-pin structure", () => {
  const mutations: Array<{ name: string; mutate: (value: Record<string, unknown>) => void }> = [
    { name: "malformed SHA", mutate: (value) => { pin(value, "https://github.com/cortexkit/subconscious").headSha = "A".repeat(40); } },
    { name: "duplicate repository", mutate: (value) => { repositories(value)[5] = structuredClone(repositories(value)[0]!); } },
    { name: "missing repository", mutate: (value) => { repositories(value).pop(); } },
    { name: "reordered repository", mutate: (value) => { repositories(value).reverse(); } },
    { name: "document extra field", mutate: (value) => { value.unreviewed = true; } },
    { name: "pin extra field", mutate: (value) => { pin(value, "https://github.com/cortexkit/subconscious").tag = "v9.9.9"; } },
    { name: "missing Broca tag", mutate: (value) => { delete pin(value, "https://github.com/cortexkit/broca").tag; } },
  ];

  for (const { name, mutate } of mutations) {
    const changed = structuredClone(sourcePins());
    mutate(changed);
    expect(() => validateVersionedDocument(changed, "chaos.reviewed-source-pins/v1"), name).toThrow();
  }
});

test("rejects a changed Broca pin until actual provenance bytes match", () => {
  const changed = sourcePins();
  const headSha = "a".repeat(40);
  const tag = "v9.9.9";
  const broca = pin(changed, "https://github.com/cortexkit/broca");
  broca.headSha = headSha;
  broca.tag = tag;
  expect(() => validateVersionedDocument(changed, "chaos.reviewed-source-pins/v1")).not.toThrow();
  expect(() => validateReviewedSourcePins(changed)).not.toThrow();

  const rejected = emit(temporaryRoot(), changed);
  expect(rejected.result.exitCode).not.toBe(0);
  expect(rejected.result.stderr.toString()).toContain("Broca");

  const root = temporaryRoot();
  const matchingProvenance = provenanceWith(root, headSha, tag);
  const accepted = emit(root, changed, matchingProvenance);
  expect(accepted.result.exitCode).toBe(0);
  expect(readFileSync(accepted.outputPath, "utf8").trim().split("\n")).toEqual(outputLines(changed));
});

test("emitter rejects malformed file-provided source SHAs", () => {
  const changed = sourcePins();
  pin(changed, "https://github.com/cortexkit/synapse").headSha = "not-a-sha";
  const { result } = emit(temporaryRoot(), changed);
  expect(result.exitCode).not.toBe(0);
  expect(result.stderr.toString()).toContain("full lowercase Git SHA");
});
