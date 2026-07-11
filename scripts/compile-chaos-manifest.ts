#!/usr/bin/env bun
import { writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

import { compileArtifactManifest, parseCampaignInput } from "../src/chaos/provenance.js";

function usage(): never {
  throw new Error("usage: bun scripts/compile-chaos-manifest.ts <campaign-input.yaml> <artifacts.json>");
}

const inputPath = process.argv[2];
const outputPath = process.argv[3];
if (inputPath === undefined || outputPath === undefined || process.argv.length !== 4) usage();

const absoluteInput = resolve(inputPath);
const manifest = compileArtifactManifest(parseCampaignInput(absoluteInput), dirname(absoluteInput));
writeFileSync(resolve(outputPath), `${JSON.stringify(manifest, null, 2)}\n`, { flag: "wx", mode: 0o600 });
