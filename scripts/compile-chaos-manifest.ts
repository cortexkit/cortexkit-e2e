#!/usr/bin/env bun
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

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
const measurements = parseVersionedText(readFileSync(absoluteMeasurements, "utf8"), "chaos.artifact-measurements/v1");
void measurements; void policyPath; void sourceLockPath; void sandboxResultsPath; void outputPath; void dirname;
throw new Error("artifact manifest finalization requires protected Linux sandbox probe authority and is unavailable in this foundation slice");
