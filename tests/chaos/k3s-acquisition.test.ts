import { afterEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, linkSync, lstatSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse as parseYaml, stringify as stringifyYaml } from "yaml";

import {
  downloadAndVerifyAndPublishK3sBinary,
  readChecksumRecord,
  verifyAndPublishK3sBinary,
  verifyOfficialK3sChecksumRecord,
  type PinnedK3sBinary,
} from "../../src/chaos/k3s-acquisition.js";

const roots: string[] = [];
const originalFetch = globalThis.fetch;

function root(): string {
  const path = realpathSync(mkdtempSync(join(tmpdir(), "chaos-k3s-")));
  roots.push(path);
  return path;
}

function sha256(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function pinFor(bytes: Uint8Array, maxBytes = bytes.byteLength): PinnedK3sBinary {
  return {
    target: "x86_64-unknown-linux-gnu",
    assetUrl: "https://example.invalid/k3s",
    checksumUrl: "https://example.invalid/sha256sum-amd64.txt",
    sha256: sha256(bytes),
    maxBytes,
  };
}

function checksumRecord(pin: PinnedK3sBinary): string {
  return `${pin.sha256}  k3s\n`;
}

function response(chunks: readonly Uint8Array[]): Response {
  return new Response(new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(chunk);
      controller.close();
    },
  }));
}

function stalledResponse(firstChunk: Uint8Array): Response {
  return new Response(new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(firstChunk);
    },
    pull() {
      return new Promise<void>(() => undefined);
    },
  }));
}

function fetcherFor(
  pin: PinnedK3sBinary,
  binary: Response,
  checksum: Response,
): (url: string, init: RequestInit) => Promise<Response> {
  return async (url) => {
    if (url === pin.assetUrl) return binary;
    if (url === pin.checksumUrl) return checksum;
    throw new Error(`unexpected fetch URL ${url}`);
  };
}

function k3sTemporaryEntries(directory: string): string[] {
  return readdirSync(directory).filter((entry) => entry.startsWith(".k3s-download-") || entry.startsWith(".k3s-verified-"));
}

async function network(
  output: string,
  pin: PinnedK3sBinary,
  fetcher: (url: string, init: RequestInit) => Promise<Response>,
  fastDeadline = false,
): Promise<void> {
  globalThis.fetch = fetcher as unknown as typeof fetch;
  const originalNow = Date.now;
  let reads = 0;
  if (fastDeadline) Date.now = () => originalNow() + (reads++ === 0 ? 0 : 120_000);
  try {
    await downloadAndVerifyAndPublishK3sBinary(output, pin);
  } finally {
    Date.now = originalNow;
    globalThis.fetch = originalFetch;
  }
}

afterEach(() => {
  globalThis.fetch = originalFetch;
  for (const path of roots.splice(0)) rmSync(path, { recursive: true, force: true });
});

describe("pinned k3s acquisition", () => {
  test("verifies official checksum evidence before atomic publication", async () => {
    const directory = root();
    const source = join(directory, "k3s.source");
    const output = join(directory, "k3s");
    const bytes = Buffer.from("fixture k3s binary\n");
    writeFileSync(source, bytes, { mode: 0o700 });
    const pin = pinFor(bytes);
    const checksum = checksumRecord(pin);
    await verifyAndPublishK3sBinary(source, output, pin, checksum);
    expect(readFileSync(output)).toEqual(bytes);
    expect(lstatSync(output).nlink).toBe(1);

    expect(() => verifyOfficialK3sChecksumRecord(`${"0".repeat(64)}  k3s\n`, pin)).toThrow("disagrees");
    writeFileSync(source, Buffer.from("mutated\n"), { mode: 0o700 });
    await expect(verifyAndPublishK3sBinary(source, join(directory, "mutated-output"), pin, checksum)).rejects.toThrow("SHA-256 mismatch");

    await expect(verifyAndPublishK3sBinary(output, output, pin, checksum)).rejects.toThrow();
  });

  test("rejects symlinked local binary and checksum inputs without following them", async () => {
    const directory = root();
    const source = join(directory, "k3s.source");
    const checksumPath = join(directory, "sha256sum-amd64.txt");
    const output = join(directory, "k3s");
    const bytes = Buffer.from("fixture k3s binary\n");
    const pin = pinFor(bytes);
    writeFileSync(source, bytes, { mode: 0o700 });
    writeFileSync(checksumPath, checksumRecord(pin));
    const sourceLink = join(directory, "source-link");
    const checksumLink = join(directory, "checksum-link");
    const hardlink = join(directory, "source-hardlink");
    symlinkSync(source, sourceLink);
    symlinkSync(checksumPath, checksumLink);
    linkSync(source, hardlink);

    await expect(verifyAndPublishK3sBinary(sourceLink, output, pin, checksumRecord(pin))).rejects.toThrow("non-symlink");
    await expect(verifyAndPublishK3sBinary(source, join(directory, "hardlink-output"), pin, checksumRecord(pin))).rejects.toThrow("exactly one hard link");
    await expect(readChecksumRecord(checksumLink)).rejects.toThrow("non-symlink");
    expect(existsSync(output)).toBe(false);
    expect(k3sTemporaryEntries(directory)).toEqual([]);
  });

  test("rejects source metadata and size drift before publication", async () => {
    const directory = root();
    const source = join(directory, "k3s.source");
    const output = join(directory, "k3s");
    const bytes = Buffer.alloc(2 * 1024 * 1024, "a");
    writeFileSync(source, bytes, { mode: 0o700 });
    const pin = pinFor(bytes, bytes.byteLength + 1);
    const verification = verifyAndPublishK3sBinary(source, output, pin, checksumRecord(pin));
    appendFileSync(source, "!");

    await expect(verification).rejects.toThrow("metadata changed");
    expect(existsSync(output)).toBe(false);
    expect(k3sTemporaryEntries(directory)).toEqual([]);
  });

  test("rejects a local source above its reviewed maxBytes policy", async () => {
    const directory = root();
    const source = join(directory, "k3s.source");
    const output = join(directory, "k3s");
    const bytes = Buffer.from("123456789");
    writeFileSync(source, bytes, { mode: 0o700 });
    const pin = pinFor(bytes, bytes.byteLength - 1);

    await expect(verifyAndPublishK3sBinary(source, output, pin, checksumRecord(pin))).rejects.toThrow("source exceeds");
    expect(existsSync(output)).toBe(false);
    expect(k3sTemporaryEntries(directory)).toEqual([]);
  });

  test("rejects an oversized chunked network body before publishing partial files", async () => {
    const directory = root();
    const output = join(directory, "k3s");
    const expected = Buffer.from("12345678");
    const pin = pinFor(expected);
    const binary = response([Buffer.from("1234"), Buffer.from("5678"), Buffer.from("9")]);
    const checksum = response([Buffer.from(checksumRecord(pin))]);

    await expect(network(output, pin, fetcherFor(pin, binary, checksum))).rejects.toThrow("k3s binary response exceeds its 8-byte limit after 9 bytes");
    expect(existsSync(output)).toBe(false);
    expect(k3sTemporaryEntries(directory)).toEqual([]);
  });

  test("ends a stalled binary body at its short deadline without retaining partial files", async () => {
    const directory = root();
    const output = join(directory, "k3s");
    const expected = Buffer.from("expected k3s bytes");
    const pin = pinFor(expected, 64);
    const binary = stalledResponse(Buffer.from("partial"));
    const checksum = response([Buffer.from(checksumRecord(pin))]);

    await expect(network(output, pin, fetcherFor(pin, binary, checksum), true)).rejects.toThrow("absolute deadline");
    expect(existsSync(output)).toBe(false);
    expect(k3sTemporaryEntries(directory)).toEqual([]);
  }, 1_000);

  test("applies the deadline and cleanup contract to a stalled checksum body", async () => {
    const directory = root();
    const output = join(directory, "k3s");
    const bytes = Buffer.from("verified binary");
    const pin = pinFor(bytes, 64);
    const binary = response([bytes]);
    const checksum = stalledResponse(Buffer.from(pin.sha256.slice(0, 8)));

    await expect(network(output, pin, fetcherFor(pin, binary, checksum), true)).rejects.toThrow("absolute deadline");
    expect(existsSync(output)).toBe(false);
    expect(k3sTemporaryEntries(directory)).toEqual([]);
  }, 1_000);

  test("caps the checksum response independently of the binary maxBytes policy", async () => {
    const directory = root();
    const output = join(directory, "k3s");
    const bytes = Buffer.from("verified binary");
    const pin = pinFor(bytes, 64);
    const binary = response([bytes]);
    const checksum = response([Buffer.alloc(64 * 1024 + 1, "x")]);

    await expect(network(output, pin, fetcherFor(pin, binary, checksum))).rejects.toThrow("k3s checksum response exceeds its 65536-byte limit");
    expect(existsSync(output)).toBe(false);
    expect(k3sTemporaryEntries(directory)).toEqual([]);
  });

  test("streams exact bytes through official checksum and pinned digest verification before publication", async () => {
    const directory = root();
    const output = join(directory, "k3s");
    const bytes = Buffer.from("exact network k3s bytes");
    const pin = pinFor(bytes);
    const binary = response([bytes.subarray(0, 5), bytes.subarray(5)]);
    const checksum = response([Buffer.from(checksumRecord(pin))]);

    await network(output, pin, fetcherFor(pin, binary, checksum));
    expect(readFileSync(output)).toEqual(bytes);
    expect(k3sTemporaryEntries(directory)).toEqual([]);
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
    ], { env: process.env, cwd: process.cwd() });
    expect(result.exitCode).toBe(0);
    expect(result.stdout.toString()).toContain("verified k3s binary published");
    expect(readFileSync(output)).toEqual(bytes);
  }, 20_000);
});

test("rejects a direct public acquisition call without official checksum evidence", async () => {
  const directory = root();
  const source = join(directory, "k3s");
  writeFileSync(source, "fixture");
  const call = verifyAndPublishK3sBinary as unknown as (
    sourcePath: string,
    outputPath: string,
    pin: Pick<PinnedK3sBinary, "assetUrl" | "sha256" | "maxBytes">,
  ) => Promise<void>;
  await expect(call(source, join(directory, "published"), {
    assetUrl: "https://example.invalid/k3s",
    sha256: "a".repeat(64),
    maxBytes: 64,
  })).rejects.toThrow();
});
