#!/usr/bin/env bun
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

import { parseProvenanceContext, verifyArtifactManifest } from "../src/chaos/provenance.js";

const TRUSTED_RUNTIME_ROOT = "/opt/cortexkit";
const MANIFEST_PATH = "/opt/cortexkit/artifacts.json";
const contextPath = process.argv[2];
if (contextPath === undefined || process.argv.length !== 3) {
  throw new Error("usage: bun scripts/verify-chaos-manifest.ts <measured-context.yaml>");
}
const manifest = JSON.parse(readFileSync(MANIFEST_PATH, "utf8")) as unknown;
verifyArtifactManifest(manifest, parseProvenanceContext(resolve(contextPath)), TRUSTED_RUNTIME_ROOT, dirname(resolve(contextPath)));
process.stdout.write("artifact manifest startup verification passed\n");
