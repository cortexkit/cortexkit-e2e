#!/usr/bin/env bun
import { chmodSync, copyFileSync, existsSync, lstatSync, mkdirSync, readFileSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, relative, resolve, sep } from "node:path";

import { inspectUntrustedBoundedArtifact, type ArtifactManifest } from "../src/chaos/provenance.js";

const stagingRootArgument = process.argv[2];
const sourceLockArgument = process.argv[3];
const manifestArgument = process.argv[4];
const outputRootArgument = process.argv[5];
if (
  stagingRootArgument === undefined
  || sourceLockArgument === undefined
  || manifestArgument === undefined
  || outputRootArgument === undefined
  || process.argv.length !== 6
) {
  throw new Error("usage: bun scripts/assemble-chaos-runtime-root.ts <staging-root> <source-lock.json> <artifacts.json> <output-root>");
}

function containedPath(root: string, runtimeRelativePath: string, label: string): string {
  if (isAbsolute(runtimeRelativePath)) throw new Error(`${label} must be relative`);
  const path = resolve(root, runtimeRelativePath);
  const fromRoot = relative(root, path);
  if (fromRoot === "" || fromRoot === ".." || fromRoot.startsWith(`..${sep}`) || isAbsolute(fromRoot)) {
    throw new Error(`${label} escapes its root`);
  }
  return path;
}

const suppliedStagingRoot = resolve(stagingRootArgument);
const stagingRoot = realpathSync(suppliedStagingRoot);
if (stagingRoot !== suppliedStagingRoot || lstatSync(suppliedStagingRoot).isSymbolicLink()) {
  throw new Error("staging root must be a real non-symlink directory");
}

const outputRoot = resolve(outputRootArgument);
if (existsSync(outputRoot)) throw new Error("runtime output root already exists");
mkdirSync(outputRoot, { mode: 0o755, recursive: true });

const manifest = JSON.parse(readFileSync(resolve(manifestArgument), "utf8")) as ArtifactManifest;
if (manifest.schemaVersion !== "chaos.artifact-manifest/v1" || !Array.isArray(manifest.artifacts)) {
  throw new Error("artifacts manifest must use chaos.artifact-manifest/v1");
}

for (const artifact of manifest.artifacts) {
  const source = containedPath(stagingRoot, artifact.runtimeRelativePath, `artifact ${artifact.id} staged path`);
  if (realpathSync(source) !== source || lstatSync(source).isSymbolicLink()) {
    throw new Error(`artifact ${artifact.id} staged runtime path must not use symlinks`);
  }
  const staged = inspectUntrustedBoundedArtifact(source, artifact.id, artifact.size, artifact.kind !== "model");
  if (staged.sha256 !== artifact.sha256 || staged.size !== artifact.size || staged.mode !== artifact.mode) {
    throw new Error(`artifact ${artifact.id} staged runtime bytes or mode diverge from artifacts.json`);
  }

  const destination = containedPath(outputRoot, artifact.runtimeRelativePath, `artifact ${artifact.id} runtime path`);
  mkdirSync(dirname(destination), { mode: 0o755, recursive: true });
  copyFileSync(source, destination);
  chmodSync(destination, artifact.mode);
  const copied = inspectUntrustedBoundedArtifact(destination, artifact.id, artifact.size, artifact.kind !== "model");
  if (copied.sha256 !== artifact.sha256 || copied.size !== artifact.size || copied.mode !== artifact.mode) {
    throw new Error(`artifact ${artifact.id} changed while assembling the runtime root`);
  }
  const probe = artifact.probe as { measuredOutput?: unknown } | undefined;
  console.log(`staged ${artifact.id}${typeof probe?.measuredOutput === "string" ? `: ${probe.measuredOutput}` : ""}`);
}

const metadataRoot = resolve(outputRoot, "opt/cortexkit");
const bakedSourceLock = resolve(metadataRoot, "source-lock.json");
const bakedManifest = resolve(metadataRoot, "artifacts.json");
if (existsSync(bakedSourceLock) || existsSync(bakedManifest)) {
  throw new Error("runtime artifacts collide with reserved CortexKit manifest paths");
}
mkdirSync(metadataRoot, { mode: 0o755, recursive: true });
copyFileSync(resolve(sourceLockArgument), bakedSourceLock);
copyFileSync(resolve(manifestArgument), bakedManifest);
chmodSync(bakedSourceLock, 0o444);
chmodSync(bakedManifest, 0o444);
