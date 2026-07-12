import { afterEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse as parseYaml, stringify as stringifyYaml } from "yaml";

import {
  verifyAndPublishK3sBinary,
  verifyOfficialK3sChecksumRecord,
  type PinnedK3sBinary,
} from "../../src/chaos/k3s-acquisition.js";

const roots: string[] = [];

function root(): string {
  const path = mkdtempSync(join(tmpdir(), "chaos-k3s-"));
  roots.push(path);
  return path;
}

function sha256(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

afterEach(() => {
  for (const path of roots.splice(0)) rmSync(path, { recursive: true, force: true });
});

describe("pinned k3s acquisition", () => {
  test("verifies official checksum evidence before atomic publication", async () => {
    const directory = root();
    const source = join(directory, "k3s.source");
    const output = join(directory, "k3s");
    const bytes = Buffer.from("fixture k3s binary\n");
    writeFileSync(source, bytes, { mode: 0o700 });
    const pin: PinnedK3sBinary = {
      target: "x86_64-unknown-linux-gnu",
      assetUrl: "https://example.invalid/k3s",
      checksumUrl: "https://example.invalid/sha256sum-amd64.txt",
      sha256: sha256(bytes),
    };
    const checksum = `${pin.sha256}  k3s\n`;
    await verifyAndPublishK3sBinary(source, output, pin, checksum);
    expect(readFileSync(output)).toEqual(bytes);

    expect(() => verifyOfficialK3sChecksumRecord(`${"0".repeat(64)}  k3s\n`, pin)).toThrow("disagrees");
    writeFileSync(source, Buffer.from("mutated\n"), { mode: 0o700 });
    await expect(verifyAndPublishK3sBinary(source, join(directory, "mutated-output"), pin, checksum)).rejects.toThrow("SHA-256 mismatch");

    const symlink = join(directory, "source-link");
    symlinkSync(source, symlink);
    await expect(verifyAndPublishK3sBinary(symlink, join(directory, "link-output"), pin, checksum)).rejects.toThrow("non-symlink");
    await expect(verifyAndPublishK3sBinary(output, output, pin, checksum)).rejects.toThrow();
  });

  test("runs the local compile-time verifier CLI end to end", () => {
    const directory = root();
    const source = join(directory, "k3s.source");
    const output = join(directory, "k3s");
    const checksumPath = join(directory, "sha256sum-amd64.txt");
    const platformPath = join(directory, "platform.yaml");
    const bytes = Buffer.from("CLI fixture k3s binary\n");
    const digest = sha256(bytes);
    writeFileSync(source, bytes, { mode: 0o700 });
    writeFileSync(checksumPath, `${digest}  k3s\n`);
    const platform = parseYaml(readFileSync("chaos/platform-versions.yaml", "utf8")) as {
      k3s: { binary: { sha256: string } };
    };
    platform.k3s.binary.sha256 = digest;
    writeFileSync(platformPath, stringifyYaml(platform));

    const result = Bun.spawnSync([
      "bun",
      "scripts/verify-k3s-binary.ts",
      "--platform",
      platformPath,
      "--source",
      source,
      "--checksum-file",
      checksumPath,
      "--output",
      output,
    ], { cwd: process.cwd() });
    expect(result.exitCode).toBe(0);
    expect(result.stdout.toString()).toContain("verified k3s binary published");
    expect(readFileSync(output)).toEqual(bytes);
  }, 20_000);
});

test("rejects a direct public acquisition call without official checksum evidence", async () => {
  const root = mkdtempSync(join(tmpdir(), "k3s-checksum-required-")); roots.push(root); const source = join(root, "k3s"); writeFileSync(source, "fixture");
  const call = verifyAndPublishK3sBinary as unknown as (sourcePath: string, outputPath: string, pin: { assetUrl: string; sha256: string }) => Promise<void>;
  await expect(call(source, join(root, "published"), { assetUrl: "https://example.invalid/k3s", sha256: "a".repeat(64) })).rejects.toThrow();
});
