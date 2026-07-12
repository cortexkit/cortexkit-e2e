#!/usr/bin/env bun
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

import { compileArtifactManifest } from "../src/chaos/provenance.js";
import { parseVersionedText } from "../src/chaos/schema.js";

const policyPath = process.argv[2];
const sourceLockPath = process.argv[3];
const measurementsPath = process.argv[4];
const outputPath = process.argv[5];
if (policyPath === undefined || sourceLockPath === undefined || measurementsPath === undefined || outputPath === undefined || process.argv.length !== 6) {
  throw new Error("usage: bun scripts/compile-chaos-manifest.ts <runtime-image-policy.yaml> <source-lock.json> <artifact-measurements.json> <artifacts.json>");
}
const absoluteMeasurements = resolve(measurementsPath);
const measurements = parseVersionedText(readFileSync(absoluteMeasurements, "utf8"), "chaos.artifact-measurements/v1");
const manifest = compileArtifactManifest(measurements, readFileSync(resolve(policyPath)), readFileSync(resolve(sourceLockPath)), dirname(absoluteMeasurements));
writeFileSync(resolve(outputPath), `${JSON.stringify(manifest, null, 2)}\n`, { flag: "wx", mode: 0o600 });
