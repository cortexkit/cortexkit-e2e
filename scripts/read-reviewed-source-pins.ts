#!/usr/bin/env bun
import { appendFileSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { parse as parseYaml } from "yaml";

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
const RELEASE_TAG = /^v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?$/;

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
  const entries = sourcePins.repositories;
  if (!Array.isArray(entries) || entries.length !== EXPECTED_SOURCES.length) fail("repositories must contain the exact reviewed source set");

  const byRepository = new Map<string, Record<string, unknown>>();
  for (const [index, expected] of EXPECTED_SOURCES.entries()) {
    const pin = record(entries[index], `repository entry ${index}`);
    const repository = pin.repository;
    if (typeof repository !== "string" || byRepository.has(repository)) fail("repository entries must have unique repository URLs");
    if (repository !== expected.repository) fail(`repository entry ${index} must be ${expected.repository}`);
    exactKeys(pin, expected.requiresTag === true ? ["repository", "headSha", "tag"] : ["repository", "headSha"], expected.repository);
    if (typeof pin.headSha !== "string" || !FULL_LOWERCASE_GIT_SHA.test(pin.headSha)) fail(`${expected.repository} must have a full lowercase Git SHA`);
    if (expected.requiresTag === true && (typeof pin.tag !== "string" || !RELEASE_TAG.test(pin.tag))) fail(`${expected.repository} must have a release tag`);
    byRepository.set(repository, pin);
  }
  return byRepository;
}

function validateBrocaProvenance(path: string, pins: Map<string, Record<string, unknown>>): void {
  const expectedBroca = EXPECTED_SOURCES.find((source) => source.requiresTag === true);
  const expectedSubconscious = EXPECTED_SOURCES.find((source) => source.outputName === "subconscious");
  if (expectedBroca === undefined || expectedSubconscious === undefined) fail("Broca/Subconscious output configuration is missing");
  const broca = pins.get(expectedBroca.repository);
  const subconscious = pins.get(expectedSubconscious.repository);
  if (broca === undefined || subconscious === undefined) fail("missing Broca or Subconscious source pin");
  let provenance: Record<string, unknown>;
  try {
    provenance = record(parseYaml(readFileSync(path, "utf8")), "Broca provenance");
  } catch (error) {
    fail(`cannot parse ${path}: ${error instanceof Error ? error.message : String(error)}`);
  }
  for (const field of ["repository", "headSha", "tag"] as const) {
    if (provenance[field] !== broca[field]) fail(`Broca ${field} does not match ${path}`);
  }
  const compatibility = record(provenance.subconsciousCompatibility, "Broca Subconscious compatibility");
  exactKeys(compatibility, ["repository", "headSha"], "Broca Subconscious compatibility");
  for (const field of ["repository", "headSha"] as const) {
    if (compatibility[field] !== subconscious[field]) fail(`Broca Subconscious compatibility ${field} does not match ${path}`);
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
  if (source.requiresTag === true) {
    if (typeof pin.tag !== "string") fail(`missing output tag for ${source.repository}`);
    return [`${source.outputName}_repository=${pin.repository}`, `${source.outputName}_sha=${pin.headSha}`, `${source.outputName}_tag=${pin.tag}`];
  }
  return [`${source.outputName}_repository=${pin.repository}`, `${source.outputName}_sha=${pin.headSha}`];
});
appendFileSync(resolve(outputPath), `${output.join("\n")}\n`, "utf8");
