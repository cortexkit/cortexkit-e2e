#!/usr/bin/env bun
import { resolve } from "node:path";

import {
  downloadAndVerifyAndPublishK3sBinary,
  loadPinnedK3sBinary,
  readChecksumRecord,
  verifyAndPublishK3sBinary,
} from "../src/chaos/k3s-acquisition.js";

function argument(name: string): string | undefined {
  const index = process.argv.indexOf(name);
  return index < 0 ? undefined : process.argv[index + 1];
}

const platformPath = argument("--platform") ?? "chaos/platform-versions.yaml";
const outputPath = argument("--output");
if (outputPath === undefined) throw new Error("usage: bun scripts/verify-k3s-binary.ts --output <path> [--source <path> --checksum-file <path> | --network] [--platform <path>]");
const pin = loadPinnedK3sBinary(platformPath);
const network = process.argv.includes("--network");
const sourcePath = argument("--source");
if (network) {
  if (sourcePath !== undefined || argument("--checksum-file") !== undefined) throw new Error("--network cannot be combined with local source options");
  await downloadAndVerifyAndPublishK3sBinary(outputPath, pin);
} else {
  const checksumPath = argument("--checksum-file");
  if (sourcePath === undefined || checksumPath === undefined) throw new Error("local verification requires --source and --checksum-file");
  await verifyAndPublishK3sBinary(sourcePath, outputPath, pin, await readChecksumRecord(checksumPath));
}
console.log(`verified k3s binary published at ${resolve(outputPath)}`);
