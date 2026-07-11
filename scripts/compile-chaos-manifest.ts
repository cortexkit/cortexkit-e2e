#!/usr/bin/env bun
import { writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

import { compileArtifactManifest, parseCampaignInput, parseProvenanceContext } from "../src/chaos/provenance.js";

function usage(): never {
  throw new Error("usage: bun scripts/compile-chaos-manifest.ts <campaign-input.yaml> <measured-context.yaml> <artifacts.json>");
}

const inputPath = process.argv[2];
const contextPath = process.argv[3];
const outputPath = process.argv[4];
if (inputPath === undefined || contextPath === undefined || outputPath === undefined || process.argv.length !== 5) usage();

const absoluteInput = resolve(inputPath);
const manifest = compileArtifactManifest(
  parseCampaignInput(absoluteInput),
  parseProvenanceContext(resolve(contextPath)),
  dirname(absoluteInput),
);
writeFileSync(resolve(outputPath), `${JSON.stringify(manifest, null, 2)}\n`, { flag: "wx", mode: 0o600 });
