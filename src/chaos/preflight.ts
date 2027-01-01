import { createHash } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  mkdirSync,
  openSync,
  readSync,
  readdirSync,
  statSync,
  type BigIntStats,
} from "node:fs";
import { join } from "node:path";

import { fileSha256, writeDurableJson } from "./durable.js";
import { MAX_PROCESS_EXECUTABLE_BYTES } from "./linux-process.js";

/** Executables above this limit are rejected before any bytes are read: what runs must pass the running process's check too. */
export const MAX_PREFLIGHT_BINARY_BYTES = MAX_PROCESS_EXECUTABLE_BYTES;

function listCampaignFiles(root: string, current = ""): string[] {
  const files: string[] = [];
  for (
    const entry of readdirSync(join(root, current), { withFileTypes: true }).sort((left, right) =>
      left.name.localeCompare(right.name)
    )
  ) {
    const relativePath = current ? join(current, entry.name) : entry.name;
    if (entry.isSymbolicLink()) throw new Error(`campaign contains a symbolic link: ${relativePath}`);
    if (entry.isDirectory()) files.push(...listCampaignFiles(root, relativePath));
    else if (entry.isFile()) files.push(relativePath);
    else throw new Error(`campaign contains a non-regular file: ${relativePath}`);
  }
  return files;
}

export interface ReviewedBinaryExpectation {
  readonly artifactIdentity: string;
  readonly sha256: string;
}

interface ChaosPreflightBaseOptions {
  specimenRoot: string;
  platform: NodeJS.Platform;
  binaries: Record<string, string>;
}

export type ChaosPreflightOptions = ChaosPreflightBaseOptions &
  (
    | {
      authority: "reviewed";
      reviewedBinaries: Record<string, ReviewedBinaryExpectation>;
    }
    | {
      authority?: "local-posix-c03-observation";
      reviewedBinaries?: never;
    }
  );

interface ExecutableMetadata {
  readonly device: string;
  readonly inode: string;
  readonly size: string;
  readonly modifiedNanoseconds: string;
  readonly changedNanoseconds: string;
  readonly mode: string;
  readonly linkCount: string;
}

function executableMetadata(stat: BigIntStats): ExecutableMetadata {
  return {
    device: stat.dev.toString(),
    inode: stat.ino.toString(),
    size: stat.size.toString(),
    modifiedNanoseconds: stat.mtimeNs.toString(),
    changedNanoseconds: stat.ctimeNs.toString(),
    mode: stat.mode.toString(),
    linkCount: stat.nlink.toString(),
  };
}

function sameExecutableMetadata(left: ExecutableMetadata, right: ExecutableMetadata): boolean {
  return Object.keys(left).every(
    (field) => left[field as keyof ExecutableMetadata] === right[field as keyof ExecutableMetadata],
  );
}

function validateExecutableMetadata(name: string, path: string, stat: BigIntStats): void {
  if (!stat.isFile()) throw new Error(`${name} binary is not a regular file: ${path}`);
  if ((stat.mode & 0o111n) === 0n) throw new Error(`${name} binary is not executable: ${path}`);
  if (stat.nlink !== 1n) throw new Error(`${name} binary has ${stat.nlink} hard links; exactly one is required: ${path}`);
  if (stat.size <= 0n) throw new Error(`${name} binary is empty: ${path}`);
  if (stat.size > BigInt(MAX_PREFLIGHT_BINARY_BYTES)) {
    throw new Error(`${name} binary exceeds ${MAX_PREFLIGHT_BINARY_BYTES}-byte size cap: ${path}`);
  }
  if (stat.blocks * 512n < stat.size) throw new Error(`${name} binary is sparse: ${path}`);
}

function openExecutable(name: string, path: string): number {
  try {
    return openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENOENT") throw new Error(`${name} binary is missing: ${path}`);
    if (code === "ELOOP") throw new Error(`${name} binary must not be a symbolic link: ${path}`);
    throw error;
  }
}

function hashStableExecutable(name: string, path: string): string {
  const descriptor = openExecutable(name, path);
  try {
    const before = fstatSync(descriptor, { bigint: true });
    validateExecutableMetadata(name, path, before);

    const size = Number(before.size);
    const hash = createHash("sha256");
    const buffer = Buffer.allocUnsafe(64 * 1024);
    let offset = 0;
    while (offset < size) {
      const count = readSync(descriptor, buffer, 0, Math.min(buffer.byteLength, size - offset), offset);
      if (count === 0) throw new Error(`${name} binary ended while hashing at byte ${offset}/${size}: ${path}`);
      hash.update(buffer.subarray(0, count));
      offset += count;
    }

    const after = fstatSync(descriptor, { bigint: true });
    validateExecutableMetadata(name, path, after);
    if (!sameExecutableMetadata(executableMetadata(before), executableMetadata(after))) {
      throw new Error(`${name} binary metadata changed while hashing: ${path}`);
    }
    return hash.digest("hex");
  } finally {
    closeSync(descriptor);
  }
}

function validateReviewedAuthority(options: ChaosPreflightOptions): void {
  if (options.authority !== "reviewed") return;
  const binaryNames = Object.keys(options.binaries).sort();
  const reviewedNames = Object.keys(options.reviewedBinaries).sort();
  if (JSON.stringify(binaryNames) !== JSON.stringify(reviewedNames)) {
    throw new Error("reviewed binary authority must exactly cover the preflight binary inventory");
  }

  const identities = new Set<string>();
  for (const name of reviewedNames) {
    const expectation = options.reviewedBinaries[name]!;
    if (!/^[a-f0-9]{64}$/.test(expectation.sha256)) {
      throw new Error(`${name} reviewed binary digest is not canonical SHA-256`);
    }
    if (expectation.artifactIdentity.length === 0 || expectation.artifactIdentity.length > 512) {
      throw new Error(`${name} reviewed artifact identity is invalid`);
    }
    if (identities.has(expectation.artifactIdentity)) {
      throw new Error(`${name} reviewed artifact identity is not unique`);
    }
    identities.add(expectation.artifactIdentity);
  }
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
    if (Object.keys(options.binaries).length === 0) throw new Error("preflight binary inventory is empty");
    validateReviewedAuthority(options);

    const digests = Object.fromEntries(
      Object.entries(options.binaries).map(([name, path]) => [name, hashStableExecutable(name, path)]),
    );
    if (options.authority === "reviewed") {
      for (const [name, digest] of Object.entries(digests)) {
        if (digest !== options.reviewedBinaries[name]!.sha256) {
          throw new Error(`${name} binary does not match its reviewed digest`);
        }
      }
    }

    const digestAuthority = options.authority === "reviewed"
      ? {
        digestAuthority: "reviewed",
        reviewedBinaryArtifacts: Object.fromEntries(
          Object.entries(options.reviewedBinaries).map(([name, expectation]) => [
            name,
            { artifactIdentity: expectation.artifactIdentity, sha256: expectation.sha256 },
          ]),
        ),
      }
      : {
        digestAuthority: "observed-only",
        observedBinaryDigests: digests,
      };
    writeDurableJson(join(options.specimenRoot, "preflight.json"), {
      status: "Passed",
      platform: options.platform,
      runnerFlavor: "broca",
      paths: options.binaries,
      ...digestAuthority,
    });
    return digests;
  } catch (error) {
    recordChaosPreflightFailure(options.specimenRoot, options.platform, error, {
      runnerFlavor: "broca",
      digestAuthority: options.authority ?? "local-posix-c03-observation",
      paths: options.binaries,
    });
    throw error;
  }
}
