#!/usr/bin/env bun
import { readFileSync } from "node:fs";

import { measureRuntimeArtifacts } from "../src/chaos/provenance.js";

const TRUSTED_RUNTIME_ROOT = "/opt/cortexkit";
const MANIFEST_PATH = "/opt/cortexkit/artifacts.json";
if (process.argv.length !== 2) throw new Error("usage: bun scripts/verify-chaos-manifest.ts");
const manifest = JSON.parse(readFileSync(MANIFEST_PATH, "utf8")) as unknown;
const observations = measureRuntimeArtifacts(manifest, TRUSTED_RUNTIME_ROOT);
process.stdout.write(`${JSON.stringify({ observations })}\n`);
