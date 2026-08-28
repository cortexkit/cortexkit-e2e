#!/usr/bin/env bun
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

import { inspectUntrustedBoundedArtifact, type RuntimeImagePolicy } from "../src/chaos/provenance.js";
import { parseVersionedText } from "../src/chaos/schema.js";

const MAX_PROBE_OUTPUT_BYTES = 1024 * 1024;

const policyPath = process.argv[2];
const outputPath = process.argv[3];
if (policyPath === undefined || outputPath === undefined || process.argv.length !== 4) {
  throw new Error("usage: bun scripts/mint-chaos-sandbox-probes.ts <runtime-image-policy.yaml> <sandbox-probe-results.json>");
}

function capturedOutput(bytes: Uint8Array): string {
  const value = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  if (value.endsWith("\r\n")) return value.slice(0, -2);
  if (value.endsWith("\n")) return value.slice(0, -1);
  return value;
}

const stagingRoot = process.cwd();
const policy = parseVersionedText(readFileSync(resolve(policyPath), "utf8"), "chaos.runtime-image-policy/v1") as unknown as RuntimeImagePolicy;
const results = [];
for (const artifact of [...policy.runtimeArtifacts].filter((candidate) => candidate.kind !== "model").sort((left, right) => left.id.localeCompare(right.id))) {
  if (artifact.probe === null) throw new Error(`reviewed binary artifact ${artifact.id} lacks a probe contract`);
  const binaryPath = resolve(stagingRoot, artifact.runtimeRelativePath);
  const before = inspectUntrustedBoundedArtifact(binaryPath, artifact.id, artifact.maxBytes, false);
  const execution = spawnSync(binaryPath, ["--version"], {
    cwd: stagingRoot,
    encoding: "buffer",
    maxBuffer: MAX_PROBE_OUTPUT_BYTES,
    timeout: artifact.probe.timeoutMs,
  });
  if (execution.error !== undefined) {
    const code = (execution.error as NodeJS.ErrnoException).code;
    if (code === "ETIMEDOUT") throw new Error(`artifact ${artifact.id} --version probe exceeded reviewed timeout ${artifact.probe.timeoutMs}ms`);
    throw new Error(`artifact ${artifact.id} --version probe failed: ${execution.error.message}`);
  }
  if (execution.status !== 0) {
    const stderr = capturedOutput(execution.stderr ?? Buffer.alloc(0));
    throw new Error(`artifact ${artifact.id} --version probe exited ${String(execution.status)}${stderr === "" ? "" : `: ${stderr}`}`);
  }
  const output = capturedOutput(execution.stdout ?? Buffer.alloc(0));
  const after = inspectUntrustedBoundedArtifact(binaryPath, artifact.id, artifact.maxBytes, false);
  if (before.sha256 !== after.sha256 || before.size !== after.size || before.mode !== after.mode) throw new Error(`artifact ${artifact.id} changed while its --version probe ran`);
  results.push({ id: artifact.id, sha256: after.sha256, argv: ["--version"] as ["--version"], output });
}

writeFileSync(resolve(outputPath), `${JSON.stringify({ schemaVersion: "chaos.sandbox-probe-results/v1", results }, null, 2)}\n`);
