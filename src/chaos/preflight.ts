import { existsSync, mkdirSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

import { fileSha256, writeDurableJson } from "./durable.js";

function listCampaignFiles(root: string, current = ""): string[] {
  const files: string[] = [];
  for (const entry of readdirSync(join(root, current), { withFileTypes: true }).sort((left, right) => left.name.localeCompare(right.name))) {
    const relativePath = current ? join(current, entry.name) : entry.name;
    if (entry.isSymbolicLink()) throw new Error(`campaign contains a symbolic link: ${relativePath}`);
    if (entry.isDirectory()) files.push(...listCampaignFiles(root, relativePath));
    else if (entry.isFile()) files.push(relativePath);
    else throw new Error(`campaign contains a non-regular file: ${relativePath}`);
  }
  return files;
}

export interface ChaosPreflightOptions {
  specimenRoot: string;
  platform: NodeJS.Platform;
  binaries: Record<string, string>;
}

export function writeCampaignCoverage(specimenRoot: string): void {
  const manifestPath = "campaign-files.json";
  const files = listCampaignFiles(specimenRoot).filter((path) => path !== manifestPath);
  writeDurableJson(join(specimenRoot, manifestPath), {
    files: files.map((path) => ({
      path,
      sha256: fileSha256(join(specimenRoot, path)),
      size: statSync(join(specimenRoot, path)).size,
    })),
  });
}

export function recordChaosPreflightFailure(
  specimenRoot: string,
  platform: NodeJS.Platform,
  error: unknown,
  details: Record<string, unknown> = {},
): void {
  mkdirSync(specimenRoot, { recursive: true });
  writeDurableJson(join(specimenRoot, "preflight-failure.json"), {
    status: "Failed",
    platform,
    ...details,
    error: error instanceof Error ? { name: error.name, message: error.message, stack: error.stack } : String(error),
  });
}

export function runChaosPreflight(options: ChaosPreflightOptions): Record<string, string> {
  mkdirSync(options.specimenRoot, { recursive: true });
  try {
    if (options.platform !== "linux") {
      throw new Error(`local chaos conformance requires Linux, got ${options.platform}`);
    }
    for (const [name, path] of Object.entries(options.binaries)) {
      if (!existsSync(path)) throw new Error(`${name} binary is missing: ${path}`);
      if ((statSync(path).mode & 0o111) === 0) throw new Error(`${name} binary is not executable: ${path}`);
    }
    const digests = Object.fromEntries(
      Object.entries(options.binaries).map(([name, path]) => [name, fileSha256(path)]),
    );
    writeDurableJson(join(options.specimenRoot, "preflight.json"), {
      status: "Passed",
      platform: options.platform,
      runnerFlavor: "broca",
      paths: options.binaries,
      binaries: digests,
    });
    return digests;
  } catch (error) {
    recordChaosPreflightFailure(options.specimenRoot, options.platform, error, {
      runnerFlavor: "broca",
      paths: options.binaries,
    });
    throw error;
  }
}
