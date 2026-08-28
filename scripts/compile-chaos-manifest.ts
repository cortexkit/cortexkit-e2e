#!/usr/bin/env bun
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

import { compileArtifactManifest, verifySandboxProbeResults } from "../src/chaos/provenance.js";
import { parseVersionedText } from "../src/chaos/schema.js";

const policyPath = process.argv[2];
const sourceLockPath = process.argv[3];
const measurementsPath = process.argv[4];
const sandboxResultsPath = process.argv[5];
const outputPath = process.argv[6];
if (policyPath === undefined || sourceLockPath === undefined || measurementsPath === undefined || sandboxResultsPath === undefined || outputPath === undefined || process.argv.length !== 7) {
  throw new Error("usage: bun scripts/compile-chaos-manifest.ts <runtime-image-policy.yaml> <source-lock.json> <artifact-measurements.yaml> <sandbox-probe-results.json> <artifacts.json>");
}

const absoluteMeasurements = resolve(measurementsPath);
const stagingRoot = dirname(absoluteMeasurements);
const policyBytes = readFileSync(resolve(policyPath));
const sourceLockBytes = readFileSync(resolve(sourceLockPath));
const measurements = parseVersionedText(readFileSync(absoluteMeasurements, "utf8"), "chaos.artifact-measurements/v1");
const sandboxProbeResults = verifySandboxProbeResults(readFileSync(resolve(sandboxResultsPath)), policyBytes, stagingRoot);
const brocaProvenanceBytes = readFileSync(resolve(import.meta.dir, "../chaos/broca-provenance.yaml"));
const manifest = compileArtifactManifest(measurements, policyBytes, sourceLockBytes, brocaProvenanceBytes, sandboxProbeResults, stagingRoot);
writeFileSync(resolve(outputPath), `${JSON.stringify(manifest, null, 2)}\n`);
