import { createHash, randomUUID } from "node:crypto";
import { createReadStream, createWriteStream, linkSync, lstatSync, readFileSync, unlinkSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { pipeline } from "node:stream/promises";
import { Transform } from "node:stream";

import { loadVersionedFile } from "./schema.js";

export interface PinnedK3sBinary {
  target: "x86_64-unknown-linux-gnu";
  assetUrl: string;
  sha256: string;
  checksumUrl: string;
}

export function loadPinnedK3sBinary(platformPath: string): PinnedK3sBinary {
  const platform = loadVersionedFile(platformPath, "chaos.platform-dependencies/v1");
  const k3s = platform.k3s as { binary: PinnedK3sBinary };
  return k3s.binary;
}

export function verifyOfficialK3sChecksumRecord(record: string, pin: PinnedK3sBinary): void {
  const matches = record
    .split(/\r?\n/)
    .map((line) => /^([a-f0-9]{64})\s+\*?(\S+)$/.exec(line))
    .filter((match): match is RegExpExecArray => match !== null && match[2] === "k3s");
  if (matches.length !== 1) throw new Error("official checksum record must contain exactly one k3s entry");
  if (matches[0]![1] !== pin.sha256) throw new Error(`official checksum record disagrees with pinned k3s SHA-256`);
}

export async function verifyAndPublishK3sBinary(
  sourcePath: string,
  outputPath: string,
  pin: PinnedK3sBinary,
  officialChecksumRecord?: string,
): Promise<void> {
  if (officialChecksumRecord !== undefined) verifyOfficialK3sChecksumRecord(officialChecksumRecord, pin);
  const source = resolve(sourcePath);
  const sourceStat = lstatSync(source);
  if (!sourceStat.isFile() || sourceStat.isSymbolicLink()) throw new Error("k3s source must be a regular non-symlink file");
  const output = resolve(outputPath);
  const temporary = resolve(dirname(output), `.k3s-verified-${randomUUID()}.tmp`);
  const hash = createHash("sha256");
  const hashingStream = new Transform({
    transform(chunk: Buffer, _encoding, callback) {
      hash.update(chunk);
      callback(null, chunk);
    },
  });
  try {
    await pipeline(createReadStream(source), hashingStream, createWriteStream(temporary, { flags: "wx", mode: 0o700 }));
    const observed = hash.digest("hex");
    if (observed !== pin.sha256) throw new Error(`k3s binary SHA-256 mismatch: expected ${pin.sha256}, observed ${observed}`);
    linkSync(temporary, output);
  } finally {
    try {
      unlinkSync(temporary);
    } catch {
      // The temporary path may not exist when opening it failed.
    }
  }
}

export function readChecksumRecord(path: string): string {
  return readFileSync(path, "utf8");
}
