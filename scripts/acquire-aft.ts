#!/usr/bin/env bun
import { resolve } from "node:path";

import { acquireReviewedAftRelease, loadReviewedAftReleasePin } from "../src/chaos/aft-acquisition.js";

const USAGE = "usage: bun scripts/acquire-aft.ts --output <path> [--pin <path>]";
let output: string | undefined;
let pinPath = "chaos/aft-release-pin.json";
const args = process.argv.slice(2);
for (let index = 0; index < args.length; index += 1) {
  const option = args[index];
  if (option !== "--output" && option !== "--pin") throw new Error(USAGE);
  const value = args[index + 1];
  if (value === undefined || value.startsWith("--")) throw new Error(USAGE);
  if (option === "--output") output = value;
  else pinPath = value;
  index += 1;
}
if (output === undefined) throw new Error(USAGE);
const pin = loadReviewedAftReleasePin(pinPath);
await acquireReviewedAftRelease(resolve(output), pin, { token: process.env.GH_TOKEN });
console.log(`verified AFT ${pin.tag} binary published at ${resolve(output)}`);
