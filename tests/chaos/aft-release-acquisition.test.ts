import { afterEach, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

import {
  acquireReviewedAftRelease,
  loadReviewedAftReleasePin,
  runExactAftVersionProbe,
  type AftPlatform,
  type AftSpawn,
} from "../../src/chaos/aft-acquisition.js";
import { AbsoluteDeadline } from "../../src/chaos/bounded-network.js";
import { validateAftReleasePin, type AftReleasePin } from "../../src/chaos/schema.js";

const roots: string[] = [];
const TOKEN = "fixture-token";
const API_BASE = "https://api.github.com/repos/cortexkit/aft";

function root(): string {
  const path = mkdtempSync(join(tmpdir(), "aft-acquisition-"));
  roots.push(path);
  return path;
}

function sha256(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function stream(bytes: Uint8Array, stalled = false): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(bytes);
      if (!stalled) controller.close();
    },
    pull() {
      if (stalled) return new Promise<void>(() => undefined);
      return undefined;
    },
  });
}

function response(value: unknown, contentType = "application/vnd.github+json"): Response {
  return new Response(JSON.stringify(value), { status: 200, headers: { "content-type": contentType } });
}

function fixture(): { pin: AftReleasePin; binary: Buffer; checksum: Buffer } {
  const original = loadReviewedAftReleasePin("chaos/aft-release-pin.json");
  const binary = Buffer.from("#!/bin/sh\nprintf 'aft 0.47.0\\n'\n");
  const binaryAsset = original.assets.find((asset) => asset.name === "aft-linux-x64")!;
  const checksum = Buffer.from(`${sha256(binary)}  aft-linux-x64\n`);
  const checksumAsset = original.assets.find((asset) => asset.name === "checksums.sha256")!;
  const pin = structuredClone(original);
  pin.assets = pin.assets.map((asset) => asset.name === binaryAsset.name
    ? { ...asset, size: binary.byteLength, sha256: sha256(binary) }
    : asset.name === checksumAsset.name
      ? { ...asset, size: checksum.byteLength, sha256: sha256(checksum) }
      : asset);
  return { pin, binary, checksum };
}

function metadata(pin: AftReleasePin, name: string): Record<string, unknown> {
  const asset = pin.assets.find((candidate) => candidate.name === name)!;
  return { id: asset.id, name: asset.name, size: asset.size, digest: `sha256:${asset.sha256}`, url: asset.apiUrl };
}

function releaseMetadata(pin: AftReleasePin): Record<string, unknown> {
  return {
    id: pin.release.id,
    tag_name: pin.tag,
    created_at: pin.release.createdAt,
    published_at: pin.release.publishedAt,
    immutable: pin.release.immutable,
    draft: pin.release.draft,
    prerelease: pin.release.prerelease,
    assets: pin.assets.map((asset) => metadata(pin, asset.name)),
  };
}

function runMetadata(pin: AftReleasePin): Record<string, unknown> {
  return {
    id: pin.workflowRun.id,
    event: pin.workflowRun.event,
    head_branch: pin.workflowRun.headBranch,
    head_sha: pin.workflowRun.headSha,
    run_attempt: pin.workflowRun.runAttempt,
    workflow_id: pin.workflowRun.workflowId,
    path: pin.workflowRun.path,
    status: pin.workflowRun.status,
    conclusion: pin.workflowRun.conclusion,
    head_repository: { full_name: pin.repository },
  };
}

type FixtureChange = (url: string, init: RequestInit) => Response | undefined;

function fetcherFor(pin: AftReleasePin, binary: Uint8Array, checksum: Uint8Array, change?: FixtureChange): (url: string, init: RequestInit) => Promise<Response> {
  return async (url, init) => {
    const headers = new Headers(init.headers);
    if (url.startsWith("https://api.github.com/")) {
      expect(headers.get("authorization")).toBe(`Bearer ${TOKEN}`);
      expect(headers.get("x-github-api-version")).toBe("2022-11-28");
    }
    const changed = change?.(url, init);
    if (changed !== undefined) return changed;
    if (url === `${API_BASE}/releases/tags/${pin.tag}`) return response(releaseMetadata(pin));
    if (url === `${API_BASE}/git/ref/tags/${pin.tag}`) return response({ ref: pin.tagRef.ref, object: { type: pin.tagRef.objectType, sha: pin.tagRef.commitSha } });
    if (url === `${API_BASE}/actions/runs/${pin.workflowRun.id}`) return response(runMetadata(pin));
    const asset = pin.assets.find((candidate) => candidate.apiUrl === url);
    if (asset !== undefined) {
      if (headers.get("accept") === "application/octet-stream") return new Response(null, { status: 302, headers: { location: `https://release-assets.githubusercontent.com/aft/${asset.id}` } });
      return response(metadata(pin, asset.name));
    }
    if (url === "https://release-assets.githubusercontent.com/aft/479557645") return new Response(checksum, { status: 200, headers: { "content-type": "application/octet-stream", "content-length": String(checksum.byteLength) } });
    if (url === "https://release-assets.githubusercontent.com/aft/479557647") return new Response(binary, { status: 200, headers: { "content-type": "application/octet-stream", "content-length": String(binary.byteLength) } });
    throw new Error(`unexpected fixture request ${url}`);
  };
}

function temporaryEntries(path: string): string[] {
  return readdirSync(path).filter((entry) => entry.startsWith(".aft-download-"));
}

afterEach(() => {
  for (const path of roots.splice(0)) rmSync(path, { recursive: true, force: true });
});

test("strictly validates the reviewed AFT pin and its platform identity set", () => {
  const pin = loadReviewedAftReleasePin("chaos/aft-release-pin.json");
  expect(() => validateAftReleasePin({ ...pin, unexpected: true })).toThrow("validation failed");
  const duplicate = structuredClone(pin);
  duplicate.assets[1] = { ...duplicate.assets[1]!, id: duplicate.assets[0]!.id };
  expect(() => validateAftReleasePin(duplicate)).toThrow("asset IDs must be unique");
  expect(pin.tagRef.objectType).toBe("commit");
  expect(pin.platforms["linux-x64"]).toEqual({ assetName: "aft-linux-x64", assetId: 479557647 });
});

test("authenticates exact tag, release, workflow, and asset metadata before publishing", async () => {
  const { pin, binary, checksum } = fixture();
  const directory = root();
  const output = join(directory, "aft-bin");
  await acquireReviewedAftRelease(output, pin, { fetch: fetcherFor(pin, binary, checksum), token: TOKEN, platform: "linux-x64" });
  expect(readFileSync(output).toString("binary")).toBe(binary.toString("binary"));
  expect((await Bun.file(output).stat()).mode & 0o111).toBeGreaterThan(0);
  expect(temporaryEntries(directory)).toEqual([]);
});

test("rejects a retargeted tag and mismatched release or workflow run", async () => {
  const fixtureData = fixture();
  const directory = root();
  const badTagFetcher = fetcherFor(fixtureData.pin, fixtureData.binary, fixtureData.checksum, (url) => url.includes("/git/ref/tags/") ? response({ ref: fixtureData.pin.tagRef.ref, object: { type: "commit", sha: "f".repeat(40) } }) : undefined);
  await expect(acquireReviewedAftRelease(join(directory, "tag"), fixtureData.pin, { fetch: badTagFetcher, token: TOKEN, platform: "linux-x64" })).rejects.toThrow("tag no longer resolves");
  const badRunFetcher = fetcherFor(fixtureData.pin, fixtureData.binary, fixtureData.checksum, (url) => url.includes("/actions/runs/") ? response({ ...runMetadata(fixtureData.pin), head_sha: "f".repeat(40) }) : undefined);
  await expect(acquireReviewedAftRelease(join(directory, "run"), fixtureData.pin, { fetch: badRunFetcher, token: TOKEN, platform: "linux-x64" })).rejects.toThrow("workflow run");
  const badReleaseFetcher = fetcherFor(fixtureData.pin, fixtureData.binary, fixtureData.checksum, (url) => url.includes("/releases/tags/") ? response({ ...releaseMetadata(fixtureData.pin), immutable: true }) : undefined);
  await expect(acquireReviewedAftRelease(join(directory, "release"), fixtureData.pin, { fetch: badReleaseFetcher, token: TOKEN, platform: "linux-x64" })).rejects.toThrow("release metadata");
});

test("rejects asset metadata, checksum, digest, and size mismatches without publication", async () => {
  const fixtureData = fixture();
  const directory = root();
  const badMetadata = fetcherFor(fixtureData.pin, fixtureData.binary, fixtureData.checksum, (url, init) => url.endsWith("479557647") && new Headers(init.headers).get("accept") !== "application/octet-stream" ? response({ ...metadata(fixtureData.pin, "aft-linux-x64"), size: fixtureData.binary.byteLength + 1 }) : undefined);
  await expect(acquireReviewedAftRelease(join(directory, "metadata"), fixtureData.pin, { fetch: badMetadata, token: TOKEN, platform: "linux-x64" })).rejects.toThrow("asset aft-linux-x64");
  const wrongDigest = Buffer.alloc(fixtureData.binary.byteLength, "x");
  const wrongDigestFetcher = fetcherFor(fixtureData.pin, wrongDigest, fixtureData.checksum);
  await expect(acquireReviewedAftRelease(join(directory, "digest"), fixtureData.pin, { fetch: wrongDigestFetcher, token: TOKEN, platform: "linux-x64" })).rejects.toThrow("binary asset hash or size");
  const wrongChecksum = Buffer.from(`${"0".repeat(64)}  aft-linux-x64\n`);
  const lineMismatchPin = structuredClone(fixtureData.pin);
  const lineMismatchAsset = lineMismatchPin.assets.find((asset) => asset.name === "checksums.sha256")!;
  lineMismatchAsset.size = wrongChecksum.byteLength;
  lineMismatchAsset.sha256 = sha256(wrongChecksum);
  const wrongChecksumFetcher = fetcherFor(lineMismatchPin, fixtureData.binary, wrongChecksum);
  await expect(acquireReviewedAftRelease(join(directory, "checksum"), lineMismatchPin, { fetch: wrongChecksumFetcher, token: TOKEN, platform: "linux-x64" })).rejects.toThrow("checksum line");
  expect(existsSync(join(directory, "digest"))).toBe(false);
  expect(temporaryEntries(directory)).toEqual([]);
});

test("rejects redirects outside the reviewed public origins", async () => {
  const fixtureData = fixture();
  const directory = root();
  const fetcher = fetcherFor(fixtureData.pin, fixtureData.binary, fixtureData.checksum, (url, init) => url.endsWith("479557647") && new Headers(init.headers).get("accept") === "application/octet-stream" ? new Response(null, { status: 302, headers: { location: "https://evil.example.invalid/aft" } }) : undefined);
  await expect(acquireReviewedAftRelease(join(directory, "aft-bin"), fixtureData.pin, { fetch: fetcher, token: TOKEN, platform: "linux-x64" })).rejects.toThrow("unapproved origin");
  expect(temporaryEntries(directory)).toEqual([]);
});

test("enforces one deadline and body caps, then cleans partial temporary files", async () => {
  const fixtureData = fixture();
  const directory = root();
  const smallPin = structuredClone(fixtureData.pin);
  smallPin.limits.maxBinaryBytes = 1;
  const oversized = fetcherFor(smallPin, fixtureData.binary, fixtureData.checksum);
  await expect(acquireReviewedAftRelease(join(directory, "oversized"), smallPin, { fetch: oversized, token: TOKEN, platform: "linux-x64" })).rejects.toThrow("binary asset response exceeds");
  const stalled = fetcherFor(fixtureData.pin, fixtureData.binary, fixtureData.checksum, (url, init) => url.endsWith("479557647") && new Headers(init.headers).get("accept") === "application/octet-stream" ? new Response(stream(Buffer.from("x"), true), { status: 200, headers: { "content-type": "application/octet-stream" } }) : undefined);
  await expect(acquireReviewedAftRelease(join(directory, "deadline"), fixtureData.pin, { fetch: stalled, token: TOKEN, platform: "linux-x64", deadlineMs: 5 })).rejects.toThrow("absolute deadline");
  expect(existsSync(join(directory, "oversized"))).toBe(false);
  expect(existsSync(join(directory, "deadline"))).toBe(false);
  expect(temporaryEntries(directory)).toEqual([]);
});

test("rejects any non-exact version probe output", async () => {
  const pin = loadReviewedAftReleasePin("chaos/aft-release-pin.json");
  const spawn: AftSpawn = (_command, options) => ({
    stdout: stream(Buffer.from("aft 0.47.0\nextra")),
    stderr: stream(Buffer.alloc(0)),
    exited: Promise.resolve(0),
    kill: () => undefined,
  });
  const deadline = new AbsoluteDeadline("probe", 1000);
  try {
    await expect(runExactAftVersionProbe("/tmp/aft-fixture", pin, deadline, spawn)).rejects.toThrow("exact reviewed result");
  } finally {
    deadline.close();
  }
});

test("maps every supported host platform to a unique reviewed binary", () => {
  const pin = loadReviewedAftReleasePin("chaos/aft-release-pin.json");
  const names = Object.values(pin.platforms).map((platform) => platform.assetName);
  expect(new Set(names).size).toBe(6);
  expect((Object.keys(pin.platforms) as AftPlatform[]).sort()).toEqual(["darwin-arm64", "darwin-x64", "linux-arm64", "linux-x64", "win32-arm64", "win32-x64"]);
});
