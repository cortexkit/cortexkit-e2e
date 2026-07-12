#!/usr/bin/env bun
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

import { compileArtifactManifest, parseRuntimeImagePolicy } from "../src/chaos/provenance.js";
import { parseVersionedText } from "../src/chaos/schema.js";

const policyPath = process.argv[2];
const measurementsPath = process.argv[3];
const outputPath = process.argv[4];
if (policyPath === undefined || measurementsPath === undefined || outputPath === undefined || process.argv.length !== 5) {
  throw new Error("usage: bun scripts/compile-chaos-manifest.ts <runtime-image-policy.yaml> <artifact-measurements.json> <artifacts.json>");
}
const absoluteMeasurements = resolve(measurementsPath);
const measurements = parseVersionedText(readFileSync(absoluteMeasurements, "utf8"), "chaos.artifact-measurements/v1");
const manifest = compileArtifactManifest(measurements, parseRuntimeImagePolicy(resolve(policyPath)), dirname(absoluteMeasurements));
writeFileSync(resolve(outputPath), `${JSON.stringify(manifest, null, 2)}\n`, { flag: "wx", mode: 0o600 });
