#!/usr/bin/env bun
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

import { parseProvenanceContext, verifyArtifactManifest } from "../src/chaos/provenance.js";

function usage(): never {
  throw new Error("usage: bun scripts/verify-chaos-manifest.ts [artifacts.json] <measured-context.yaml>");
}

const argumentsAfterScript = process.argv.slice(2);
if (argumentsAfterScript.length < 1 || argumentsAfterScript.length > 2) usage();
const manifestPath = resolve(argumentsAfterScript.length === 2 ? argumentsAfterScript[0]! : "/opt/cortexkit/artifacts.json");
const contextPath = resolve(argumentsAfterScript.at(-1)!);
const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as unknown;
verifyArtifactManifest(manifest, parseProvenanceContext(contextPath), dirname(manifestPath));
process.stdout.write("artifact manifest startup verification passed\n");
