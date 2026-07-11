#!/usr/bin/env bun
import { randomUUID } from "node:crypto";
import { unlinkSync } from "node:fs";
import { dirname, resolve } from "node:path";

import {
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
let sourcePath = argument("--source");
let checksumRecord: string;
let downloadedPath: string | undefined;
if (network) {
  if (sourcePath !== undefined || argument("--checksum-file") !== undefined) throw new Error("--network cannot be combined with local source options");
  const [binaryResponse, checksumResponse] = await Promise.all([fetch(pin.assetUrl), fetch(pin.checksumUrl)]);
  if (!binaryResponse.ok) throw new Error(`k3s download failed with HTTP ${binaryResponse.status}`);
  if (!checksumResponse.ok) throw new Error(`k3s checksum download failed with HTTP ${checksumResponse.status}`);
  downloadedPath = resolve(dirname(resolve(outputPath)), `.k3s-download-${randomUUID()}.tmp`);
  await Bun.write(downloadedPath, binaryResponse);
  sourcePath = downloadedPath;
  checksumRecord = await checksumResponse.text();
} else {
  const checksumPath = argument("--checksum-file");
  if (sourcePath === undefined || checksumPath === undefined) throw new Error("local verification requires --source and --checksum-file");
  checksumRecord = readChecksumRecord(checksumPath);
}
try {
  await verifyAndPublishK3sBinary(sourcePath, outputPath, pin, checksumRecord);
  console.log(`verified k3s binary published at ${resolve(outputPath)}`);
} finally {
  if (downloadedPath !== undefined) {
    try {
      unlinkSync(downloadedPath);
    } catch {
      // The download may have failed before a temporary file was created.
    }
  }
}
