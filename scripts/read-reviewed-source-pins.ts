#!/usr/bin/env bun
import { appendFileSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

interface ExpectedSource {
  outputName: string;
  repository: string;
  headSha: string;
  tag?: string;
}

const EXPECTED_SOURCES: readonly ExpectedSource[] = [
  { outputName: "subconscious", repository: "https://github.com/cortexkit/subconscious", headSha: "b6af2df8f7bd25acaca65813068605d2476f932d" },
  { outputName: "broca", repository: "https://github.com/cortexkit/broca", headSha: "e11bab4de091afcf9fce954dead91ef280b89b05", tag: "v0.1.0" },
  { outputName: "synapse", repository: "https://github.com/cortexkit/synapse", headSha: "31cc0f31cc9203b522b24be482c9573715d9fabd" },
  { outputName: "subc_federation", repository: "https://github.com/cortexkit/subc-federation", headSha: "9a3bff87c015ff08f09d090d759e0fe84a78a330" },
];

function fail(message: string): never {
  throw new Error(`reviewed source pins: ${message}`);
}

function record(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) fail(`${label} must be an object`);
  return value as Record<string, unknown>;
}

function exactKeys(value: Record<string, unknown>, expected: readonly string[], label: string): void {
  const actual = Object.keys(value).sort();
  const sortedExpected = [...expected].sort();
  if (actual.length !== sortedExpected.length || actual.some((key, index) => key !== sortedExpected[index])) fail(`${label} has unexpected fields`);
}

function readSourcePins(path: string): Map<string, Record<string, unknown>> {
  let document: unknown;
  try {
    document = JSON.parse(readFileSync(path, "utf8"));
  } catch (error) {
    fail(`cannot parse ${path}: ${error instanceof Error ? error.message : String(error)}`);
  }
  const sourcePins = record(document, "document");
  exactKeys(sourcePins, ["schemaVersion", "repositories"], "document");
  if (sourcePins.schemaVersion !== "chaos.reviewed-source-pins/v1") fail("schemaVersion is not chaos.reviewed-source-pins/v1");
  if (!Array.isArray(sourcePins.repositories) || sourcePins.repositories.length !== EXPECTED_SOURCES.length) fail("repositories must contain the exact reviewed source set");

  const byRepository = new Map<string, Record<string, unknown>>();
  for (const entry of sourcePins.repositories) {
    const pin = record(entry, "repository entry");
    const repository = pin.repository;
    if (typeof repository !== "string" || byRepository.has(repository)) fail("repository entries must have unique repository URLs");
    byRepository.set(repository, pin);
  }

  for (const expected of EXPECTED_SOURCES) {
    const pin = byRepository.get(expected.repository);
    if (pin === undefined) fail(`missing ${expected.repository}`);
    exactKeys(pin, expected.tag === undefined ? ["repository", "headSha"] : ["repository", "headSha", "tag"], expected.repository);
    if (pin.repository !== expected.repository || pin.headSha !== expected.headSha) fail(`${expected.repository} does not match its reviewed commit`);
    if (expected.tag !== undefined && pin.tag !== expected.tag) fail(`${expected.repository} does not match its reviewed tag`);
  }
  return byRepository;
}

function yamlScalar(text: string, field: string): string {
  const matches = [...text.matchAll(new RegExp(`^${field}: ([^\\r\\n]+)\\r?$`, "gm"))];
  if (matches.length !== 1 || matches[0]?.[1] === undefined) fail(`Broca provenance is missing ${field}`);
  return matches[0][1];
}

function validateBrocaProvenance(path: string, pins: Map<string, Record<string, unknown>>): void {
  const broca = pins.get("https://github.com/cortexkit/broca");
  if (broca === undefined) fail("missing Broca source pin");
  const provenance = readFileSync(path, "utf8");
  for (const field of ["repository", "headSha", "tag"] as const) {
    if (yamlScalar(provenance, field) !== broca[field]) fail(`Broca ${field} does not match ${path}`);
  }
}

const [sourcePinsPath = "chaos/reviewed-source-pins.json", brocaProvenancePath = "chaos/broca-provenance.yaml", ...extra] = process.argv.slice(2);
if (extra.length > 0) fail("usage: bun scripts/read-reviewed-source-pins.ts [source-pins.json] [broca-provenance.yaml]");
const outputPath = process.env.GITHUB_OUTPUT;
if (outputPath === undefined || outputPath === "") fail("GITHUB_OUTPUT is required");

const pins = readSourcePins(sourcePinsPath);
validateBrocaProvenance(brocaProvenancePath, pins);
const output = EXPECTED_SOURCES.flatMap((source) => {
  const pin = pins.get(source.repository);
  if (pin === undefined || typeof pin.repository !== "string" || typeof pin.headSha !== "string") fail(`missing output values for ${source.repository}`);
  return [
    `${source.outputName}_repository=${pin.repository}`,
    `${source.outputName}_sha=${pin.headSha}`,
    ...(source.tag === undefined ? [] : [`${source.outputName}_tag=${source.tag}`]),
  ];
});
appendFileSync(resolve(outputPath), `${output.join("\n")}\n`, "utf8");
