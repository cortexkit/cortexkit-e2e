import { afterEach, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { parseVersionedText, validateReviewedSourcePins, validateVersionedDocument } from "../../src/chaos/schema.js";

const roots: string[] = [];
const EXPECTED_PINS = [
  { repository: "https://github.com/cortexkit/subconscious", headSha: "b6af2df8f7bd25acaca65813068605d2476f932d" },
  { repository: "https://github.com/cortexkit/broca", headSha: "e11bab4de091afcf9fce954dead91ef280b89b05", tag: "v0.1.0" },
  { repository: "https://github.com/cortexkit/synapse", headSha: "31cc0f31cc9203b522b24be482c9573715d9fabd" },
  { repository: "https://github.com/cortexkit/subc-federation", headSha: "9a3bff87c015ff08f09d090d759e0fe84a78a330" },
] as const;

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function sourcePins(): Record<string, unknown> {
  return JSON.parse(readFileSync("chaos/reviewed-source-pins.json", "utf8")) as Record<string, unknown>;
}

function repositories(value: Record<string, unknown>): Array<Record<string, unknown>> {
  return value.repositories as Array<Record<string, unknown>>;
}

test("validates the committed reviewed source pins and Broca provenance", () => {
  const pins = sourcePins();
  const brocaProvenance = parseVersionedText(readFileSync("chaos/broca-provenance.yaml", "utf8"), "chaos.reviewed-dependency-provenance/v1");
  expect(validateReviewedSourcePins(pins, brocaProvenance).repositories).toEqual([...EXPECTED_PINS]);
});

test("rejects every reviewed source-pin field mutation and extra coverage", () => {
  const mutations: Array<{ name: string; mutate: (value: Record<string, unknown>) => void }> = [
    { name: "schema version", mutate: (value) => { value.schemaVersion = "chaos.reviewed-source-pins/v2"; } },
    { name: "subconscious repository", mutate: (value) => { repositories(value)[0]!.repository = "https://github.com/cortexkit/other"; } },
    { name: "subconscious head SHA", mutate: (value) => { repositories(value)[0]!.headSha = "f".repeat(40); } },
    { name: "Broca repository", mutate: (value) => { repositories(value)[1]!.repository = "https://github.com/cortexkit/other"; } },
    { name: "Broca head SHA", mutate: (value) => { repositories(value)[1]!.headSha = "f".repeat(40); } },
    { name: "Broca tag", mutate: (value) => { repositories(value)[1]!.tag = "v0.1.1"; } },
    { name: "Synapse repository", mutate: (value) => { repositories(value)[2]!.repository = "https://github.com/cortexkit/other"; } },
    { name: "Synapse head SHA", mutate: (value) => { repositories(value)[2]!.headSha = "f".repeat(40); } },
    { name: "subc-federation repository", mutate: (value) => { repositories(value)[3]!.repository = "https://github.com/cortexkit/other"; } },
    { name: "subc-federation head SHA", mutate: (value) => { repositories(value)[3]!.headSha = "f".repeat(40); } },
    { name: "document extra field", mutate: (value) => { value.unreviewed = true; } },
    { name: "pin extra field", mutate: (value) => { repositories(value)[0]!.tag = "v0.1.0"; } },
    { name: "duplicate repository coverage", mutate: (value) => { repositories(value)[3] = structuredClone(repositories(value)[0]!); } },
  ];

  for (const { name, mutate } of mutations) {
    const changed = structuredClone(sourcePins());
    mutate(changed);
    expect(() => validateVersionedDocument(changed, "chaos.reviewed-source-pins/v1"), name).toThrow();
  }
});

test("emits only validated workflow output values and cross-checks Broca provenance", () => {
  const root = mkdtempSync(join(tmpdir(), "reviewed-source-pins-"));
  roots.push(root);
  const outputPath = join(root, "github-output");
  const result = Bun.spawnSync(["bun", "scripts/read-reviewed-source-pins.ts"], { env: { ...process.env, GITHUB_OUTPUT: outputPath } });
  expect(result.exitCode).toBe(0);
  expect(readFileSync(outputPath, "utf8").trim().split("\n")).toEqual([
    "subconscious_repository=https://github.com/cortexkit/subconscious",
    "subconscious_sha=b6af2df8f7bd25acaca65813068605d2476f932d",
    "broca_repository=https://github.com/cortexkit/broca",
    "broca_sha=e11bab4de091afcf9fce954dead91ef280b89b05",
    "broca_tag=v0.1.0",
    "synapse_repository=https://github.com/cortexkit/synapse",
    "synapse_sha=31cc0f31cc9203b522b24be482c9573715d9fabd",
    "subc_federation_repository=https://github.com/cortexkit/subc-federation",
    "subc_federation_sha=9a3bff87c015ff08f09d090d759e0fe84a78a330",
  ]);

  const mutatedProvenancePath = join(root, "broca-provenance.yaml");
  writeFileSync(mutatedProvenancePath, readFileSync("chaos/broca-provenance.yaml", "utf8").replace("tag: v0.1.0", "tag: v0.1.1"));
  const rejected = Bun.spawnSync(["bun", "scripts/read-reviewed-source-pins.ts", "chaos/reviewed-source-pins.json", mutatedProvenancePath], { env: { ...process.env, GITHUB_OUTPUT: join(root, "rejected-output") } });
  expect(rejected.exitCode).not.toBe(0);
  expect(rejected.stderr.toString()).toContain("Broca tag does not match");
});
