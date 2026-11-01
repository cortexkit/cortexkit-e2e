import { afterEach, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { acquireReviewedAftRelease, loadReviewedAftReleasePin, type AftPlatform } from "../../src/chaos/aft-acquisition.js";
import { validateAftReleasePin, type AftReleasePin } from "../../src/chaos/schema.js";

const roots: string[] = [];
const inFlight: Array<Promise<unknown>> = [];
const TOKEN = "fixture-token";
const API_BASE = "https://api.github.com/repos/cortexkit/aft";
const originalFetch = globalThis.fetch;

function root(): string {
  const path = realpathSync(mkdtempSync(join(tmpdir(), "aft-acquisition-")));
  roots.push(path);
  return path;
}

function hostPlatform(): AftPlatform {
  const value = `${process.platform}-${process.arch}`;
  if (!["darwin-arm64", "darwin-x64", "linux-arm64", "linux-x64", "win32-arm64", "win32-x64"].includes(value)) throw new Error(`unsupported test platform ${value}`);
  return value as AftPlatform;
}

function sha256(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function stream(bytes: Uint8Array, stalled = false, onCancel?: () => void): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(bytes);
      if (!stalled) controller.close();
    },
    pull() {
      if (stalled) return new Promise<void>(() => undefined);
      return undefined;
    },
    cancel() {
      onCancel?.();
    },
  });
}

function response(value: unknown, contentType = "application/vnd.github+json"): Response {
  return new Response(JSON.stringify(value), { status: 200, headers: { "content-type": contentType } });
}

function fixture(binary = Buffer.from("#!/bin/sh\nfor key in LD_LIBRARY_PATH DYLD_LIBRARY_PATH LD_PRELOAD DYLD_INSERT_LIBRARIES HOME XDG_CONFIG_HOME XDG_CACHE_HOME XDG_DATA_HOME XDG_STATE_HOME; do eval \"test -z \\\${$key+x}\" || exit 41; done\nprintf 'aft 0.47.0\\n'\n")): { pin: AftReleasePin; binary: Buffer; checksum: Buffer; asset: { id: number; name: string } } {
  const original = loadReviewedAftReleasePin("chaos/aft-release-pin.json");
  const platform = original.platforms[hostPlatform()];
  const binaryAsset = original.assets.find((asset) => asset.id === platform.assetId)!;
  const checksum = Buffer.from(`${sha256(binary)}  ${binaryAsset.name}\n`);
  const checksumAsset = original.assets.find((asset) => asset.name === "checksums.sha256")!;
  // Keep the lightweight v1 coverage independent of the live release pin's tag form and version.
  const pin: AftReleasePin = {
    ...structuredClone(original),
    schemaVersion: "chaos.aft-release-pin/v1",
    tag: "v0.47.0",
    tagRef: { ref: "refs/tags/v0.47.0", objectType: "commit", commitSha: original.tagRef.commitSha },
    // v1 allows only a run's first attempt and exactly the seven canonical assets; the live v2 pin
    // may carry a later attempt and the release's extra assets, so drop both here.
    workflowRun: { ...original.workflowRun, headBranch: "v0.47.0", runAttempt: 1 },
    assets: structuredClone(original.assets.slice(0, 7)),
    probe: { ...original.probe, stdout: "aft 0.47.0\n" },
  };
  pin.assets = pin.assets.map((asset) => asset.name === binaryAsset.name
    ? { ...asset, size: binary.byteLength, sha256: sha256(binary) }
    : asset.name === checksumAsset.name
      ? { ...asset, size: checksum.byteLength, sha256: sha256(checksum) }
      : asset);
  return { pin, binary, checksum, asset: binaryAsset };
}

function annotatedFixture(): ReturnType<typeof fixture> {
  const data = fixture(Buffer.from("#!/bin/sh\nprintf 'aft 0.63.4\\n'\n"));
  return {
    ...data,
    pin: {
      ...data.pin,
      schemaVersion: "chaos.aft-release-pin/v2",
      tag: "v0.63.4",
      tagRef: { ref: "refs/tags/v0.63.4", objectType: "tag", tagObjectSha: "a".repeat(40), commitSha: data.pin.tagRef.commitSha },
      workflowRun: { ...data.pin.workflowRun, headBranch: "v0.63.4" },
      probe: { ...data.pin.probe, stdout: "aft 0.63.4\n" },
    },
  };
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
type FixtureFetcher = (url: string, init: RequestInit) => Promise<Response>;

function fetcherFor(pin: AftReleasePin, binary: Uint8Array, checksum: Uint8Array, change?: FixtureChange, redirectCancelled?: { value: boolean }): FixtureFetcher {
  return async (url: string, init: RequestInit) => {
    const headers = new Headers(init.headers);
    if (url.startsWith("https://api.github.com/")) {
      expect(headers.get("authorization")).toBe(`Bearer ${TOKEN}`);
      expect(headers.get("x-github-api-version")).toBe("2022-11-28");
    }
    if (url.startsWith("https://release-assets.githubusercontent.com/")) expect(headers.get("authorization")).toBeNull();
    const changed = change?.(url, init);
    if (changed !== undefined) return changed;
    if (url === `${API_BASE}/releases/tags/${pin.tag}`) return response(releaseMetadata(pin));
    if (url === `${API_BASE}/git/ref/tags/${pin.tag}`) return response({ ref: pin.tagRef.ref, object: { type: pin.tagRef.objectType, sha: pin.tagRef.objectType === "tag" ? pin.tagRef.tagObjectSha : pin.tagRef.commitSha } });
    if (pin.tagRef.objectType === "tag" && url === `${API_BASE}/git/tags/${pin.tagRef.tagObjectSha}`) return response({ sha: pin.tagRef.tagObjectSha, object: { type: "commit", sha: pin.tagRef.commitSha } });
    if (url === `${API_BASE}/actions/runs/${pin.workflowRun.id}`) return response(runMetadata(pin));
    const asset = pin.assets.find((candidate) => candidate.apiUrl === url);
    if (asset !== undefined) {
      if (headers.get("accept") === "application/octet-stream") {
        return new Response(stream(Buffer.alloc(0), false, () => { redirectCancelled && (redirectCancelled.value = true); }), { status: 302, headers: { location: `https://release-assets.githubusercontent.com/aft/${asset.id}` } });
      }
      return response(metadata(pin, asset.name));
    }
    const id = Number(url.match(/\/aft\/(\d+)$/u)?.[1]);
    if (id === pin.assets.find((asset) => asset.name === pin.checksumAssetName)?.id) return new Response(checksum, { status: 200, headers: { "content-type": "application/octet-stream", "content-length": String(checksum.byteLength) } });
    if (id === pin.assets.find((asset) => asset.id === pin.platforms[hostPlatform()].assetId)?.id) return new Response(binary, { status: 200, headers: { "content-type": "application/octet-stream", "content-length": String(binary.byteLength) } });
    throw new Error(`unexpected fixture request ${url}`);
  };
}

function installFetcher(fetcher: FixtureFetcher): void {
  globalThis.fetch = fetcher as unknown as typeof fetch;
}

function temporaryEntries(path: string): string[] {
  return readdirSync(path).filter((entry) => entry.startsWith(".aft-download-"));
}

/** Acquire, registered so teardown cannot delete the working tree beneath it. */
function acquire(output: string, pin: AftReleasePin, token?: string): Promise<void> {
  const task = acquireReviewedAftRelease(output, pin, token);
  inFlight.push(task);
  return task;
}

// Deleting a root while an acquisition is still in flight makes that acquisition
// observe its own files vanishing, which it correctly reports as a file-identity
// change. The resulting message names the identity check rather than the
// teardown, so a test that merely ran long presents as a substitution attack.
// Settling the in-flight operations first keeps the failure pointing at its real
// cause. allSettled, because a rejection here belongs to the test that owns it.
afterEach(async () => {
  globalThis.fetch = originalFetch;
  await Promise.allSettled(inFlight.splice(0));
  for (const path of roots.splice(0)) rmSync(path, { recursive: true, force: true });
});

test("production acquisition exposes no dependency-injection hooks", () => {
  expect(acquireReviewedAftRelease.length).toBe(3);
  const source = readFileSync("src/chaos/aft-acquisition.ts", "utf8");
  expect(source).not.toContain("fetch?:");
  expect(source).not.toContain("spawn?:");
  expect(source).not.toContain("deadlineMs?:");
  expect(source).not.toContain("platform?:");
});

test("strictly validates the reviewed AFT pin and its platform identity set", () => {
  const pin = loadReviewedAftReleasePin("chaos/aft-release-pin.json");
  expect(() => validateAftReleasePin({ ...pin, unexpected: true })).toThrow("validation failed");
  const duplicate = structuredClone(pin);
  duplicate.assets[1] = { ...duplicate.assets[1]!, id: duplicate.assets[0]!.id };
  expect(() => validateAftReleasePin(duplicate)).toThrow("asset IDs must be unique");
  expect(pin.tagRef.commitSha).toMatch(/^[a-f0-9]{40}$/);
  expect(pin.platforms[hostPlatform()].assetId).toBeGreaterThan(0);
});

test("keeps v1 lightweight-only and validates both v2 tag forms strictly", () => {
  const lightweight = fixture().pin;
  expect(validateAftReleasePin(lightweight).tagRef.objectType).toBe("commit");
  const annotated = annotatedFixture().pin;
  expect(validateAftReleasePin(annotated).tagRef.objectType).toBe("tag");
  expect(validateAftReleasePin({ ...lightweight, schemaVersion: "chaos.aft-release-pin/v2" }).tagRef.objectType).toBe("commit");
  expect(() => validateAftReleasePin({ ...lightweight, tagRef: annotated.tagRef })).toThrow("validation failed");
  expect(() => validateAftReleasePin({ ...lightweight, probe: annotated.probe })).toThrow("validation failed");
  const invalidPins = [
    { ...annotated, tagRef: { ...annotated.tagRef, tagObjectSha: undefined } },
    { ...annotated, tagRef: { ...annotated.tagRef, tagObjectSha: "invalid" } },
    { ...annotated, tagRef: { ...annotated.tagRef, objectType: "tree" } },
    { ...annotated, tagRef: { ...annotated.tagRef, unexpected: true } },
    { ...annotated, workflowRun: { ...annotated.workflowRun, headSha: "f".repeat(40) } },
    { ...annotated, workflowRun: { ...annotated.workflowRun, headBranch: "v0.47.0" } },
    { ...annotated, tagRef: { ...annotated.tagRef, ref: "refs/tags/v0.47.0" } },
    { ...annotated, probe: lightweight.probe },
    { ...annotated, schemaVersion: "chaos.reviewed-source-pins/v1" },
  ];
  for (const pin of invalidPins) expect(() => validateAftReleasePin(pin)).toThrow();
});

test("acquires an annotated tag only after verifying its reviewed tag object and commit", async () => {
  const data = annotatedFixture();
  const directory = root();
  const pinPath = join(directory, "pin.json");
  writeFileSync(pinPath, JSON.stringify(data.pin));
  const pin = loadReviewedAftReleasePin(pinPath);
  const requests: string[] = [];
  installFetcher(fetcherFor(pin, data.binary, data.checksum, (url) => { requests.push(url); return undefined; }));
  const output = join(directory, "aft-bin");
  await acquire(output, pin, TOKEN);
  expect(requests.filter((url) => url.includes("/git/tags/"))).toEqual([`${API_BASE}/git/tags/${"a".repeat(40)}`]);
  expect(requests.indexOf(`${API_BASE}/git/tags/${"a".repeat(40)}`)).toBeLessThan(requests.indexOf(`${API_BASE}/actions/runs/${pin.workflowRun.id}`));
  expect(readFileSync(output).toString("hex")).toBe(data.binary.toString("hex"));
  expect(temporaryEntries(directory)).toEqual([]);
});

test("acquires a v2 lightweight tag without fetching an annotated tag object", async () => {
  const data = fixture();
  const pin: AftReleasePin = { ...data.pin, schemaVersion: "chaos.aft-release-pin/v2" };
  installFetcher(fetcherFor(pin, data.binary, data.checksum, (url) => {
    expect(url).not.toContain("/git/tags/");
    return undefined;
  }));
  const output = join(root(), "aft-bin");
  await acquire(output, pin, TOKEN);
  expect(readFileSync(output).toString("hex")).toBe(data.binary.toString("hex"));
});

test("rejects an annotated tag ref moved to a different tag object or a lightweight commit", async () => {
  const data = annotatedFixture();
  const directory = root();
  for (const [name, object] of [
    ["moved", { type: "tag", sha: "f".repeat(40) }],
    ["lightweight", { type: "commit", sha: data.pin.tagRef.commitSha }],
  ] as const) {
    installFetcher(fetcherFor(data.pin, data.binary, data.checksum, (url) => {
      expect(url).not.toContain("/git/tags/");
      return url.includes("/git/ref/tags/") ? response({ ref: data.pin.tagRef.ref, object }) : undefined;
    }));
    await expect(acquire(join(directory, name), data.pin, TOKEN)).rejects.toThrow("tag no longer resolves to the reviewed tag ref object");
  }
  expect(readdirSync(directory)).toEqual([]);
});

test("rejects an annotated tag object pointing at a different commit", async () => {
  const data = annotatedFixture();
  const directory = root();
  installFetcher(fetcherFor(data.pin, data.binary, data.checksum, (url) => url.includes("/git/tags/")
    ? response({ sha: "a".repeat(40), object: { type: "commit", sha: "f".repeat(40) } }) : undefined));
  await expect(acquire(join(directory, "aft-bin"), data.pin, TOKEN)).rejects.toThrow("annotated tag does not peel to the reviewed commit");
  expect(readdirSync(directory)).toEqual([]);
});

test("rejects an annotated tag peeling to a non-commit, including another tag", async () => {
  const data = annotatedFixture();
  const directory = root();
  for (const type of ["tag", "tree", "blob"]) {
    installFetcher(fetcherFor(data.pin, data.binary, data.checksum, (url) => url.includes("/git/tags/")
      ? response({ sha: "a".repeat(40), object: { type, sha: data.pin.tagRef.commitSha } }) : undefined));
    await expect(acquire(join(directory, type), data.pin, TOKEN)).rejects.toThrow("annotated tag must peel directly to a commit");
  }
  expect(readdirSync(directory)).toEqual([]);
});

test("rejects an annotated tag API response with a different tag object identity", async () => {
  const data = annotatedFixture();
  const directory = root();
  installFetcher(fetcherFor(data.pin, data.binary, data.checksum, (url) => url.includes("/git/tags/")
    ? response({ sha: "f".repeat(40), object: { type: "commit", sha: data.pin.tagRef.commitSha } }) : undefined));
  await expect(acquire(join(directory, "aft-bin"), data.pin, TOKEN)).rejects.toThrow("annotated tag object does not match its reviewed SHA");
  expect(readdirSync(directory)).toEqual([]);
});

test("authenticates exact metadata, redirects without credentials, and probes a real downloaded executable", async () => {
  const fixtureData = fixture();
  const directory = root();
  const output = join(directory, "aft-bin");
  const redirects = { value: false };
  installFetcher(fetcherFor(fixtureData.pin, fixtureData.binary, fixtureData.checksum, undefined, redirects));
  const oldEnvironment = new Map<string, string | undefined>(["LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"].map((key) => [key, process.env[key]]));
  try {
    for (const key of oldEnvironment.keys()) process.env[key] = `hostile-${key}`;
    await acquire(output, fixtureData.pin, TOKEN);
  } finally {
    for (const [key, value] of oldEnvironment) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
  expect(readFileSync(output).toString("hex")).toBe(fixtureData.binary.toString("hex"));
  expect((await Bun.file(output).stat()).mode & 0o7777).toBe(0o700);
  expect(lstatSync(output).nlink).toBe(1);
  expect(redirects.value).toBe(true);
  expect(temporaryEntries(directory)).toEqual([]);
});

test("accepts an existing exact output idempotently but never replaces a wrong output", async () => {
  const fixtureData = fixture();
  const directory = root();
  const output = join(directory, "aft-bin");
  installFetcher(fetcherFor(fixtureData.pin, fixtureData.binary, fixtureData.checksum));
  await acquire(output, fixtureData.pin, TOKEN);
  globalThis.fetch = (async () => { throw new Error("idempotent output should not fetch"); }) as unknown as typeof fetch;
  await acquire(output, fixtureData.pin, TOKEN);

  const wrong = join(directory, "wrong");
  writeFileSync(wrong, "wrong", { mode: 0o700 });
  await expect(acquire(wrong, fixtureData.pin, TOKEN)).rejects.toThrow("size does not match");
  expect(readFileSync(wrong, "utf8")).toBe("wrong");
});

test("rejects hardlinked existing outputs before network access", async () => {
  const fixtureData = fixture();
  const directory = root();
  const output = join(directory, "aft-bin");
  writeFileSync(output, fixtureData.binary, { mode: 0o700 });
  linkSync(output, join(directory, "aft-bin-alias"));
  installFetcher(async () => { throw new Error("network must not run"); });
  await expect(acquire(output, fixtureData.pin, TOKEN)).rejects.toThrow("exactly one hard link");
  expect(lstatSync(output).nlink).toBe(2);
});

test("rejects symlinked output parents before network access", async () => {
  const fixtureData = fixture();
  const directory = root();
  const realParent = join(directory, "real");
  const linkParent = join(directory, "link");
  mkdirSync(realParent);
  symlinkSync(realParent, linkParent);
  installFetcher(async () => { throw new Error("network must not run"); });
  await expect(acquire(join(linkParent, "aft-bin"), fixtureData.pin, TOKEN)).rejects.toThrow("symlink component");
});

test("rejects retargeted tags, release metadata, workflow runs, and assets", async () => {
  const fixtureData = fixture();
  const directory = root();
  const cases: Array<[string, FixtureChange, string]> = [
    ["tag", (url) => url.includes("/git/ref/tags/") ? response({ ref: fixtureData.pin.tagRef.ref, object: { type: "commit", sha: "f".repeat(40) } }) : undefined, "tag no longer resolves"],
    ["run", (url) => url.includes("/actions/runs/") ? response({ ...runMetadata(fixtureData.pin), head_sha: "f".repeat(40) }) : undefined, "workflow run"],
    ["release", (url) => url.includes("/releases/tags/") ? response({ ...releaseMetadata(fixtureData.pin), immutable: true }) : undefined, "release metadata"],
    ["asset", (url, init) => url.endsWith(String(fixtureData.asset.id)) && new Headers(init.headers).get("accept") !== "application/octet-stream" ? response({ ...metadata(fixtureData.pin, fixtureData.asset.name), size: fixtureData.binary.byteLength + 1 }) : undefined, "asset"],
  ];
  for (const [name, change, message] of cases) {
    installFetcher(fetcherFor(fixtureData.pin, fixtureData.binary, fixtureData.checksum, change));
    await expect(acquire(join(directory, name), fixtureData.pin, TOKEN)).rejects.toThrow(message);
  }
});

test("rejects wrong digests, checksum lines, size caps, and leaves no temporary files", async () => {
  const fixtureData = fixture();
  const directory = root();
  const wrongDigest = Buffer.alloc(fixtureData.binary.byteLength, "x");
  installFetcher(fetcherFor(fixtureData.pin, wrongDigest, fixtureData.checksum));
  await expect(acquire(join(directory, "digest"), fixtureData.pin, TOKEN)).rejects.toThrow("binary asset hash or size");
  const wrongChecksum = Buffer.from(`${"0".repeat(64)}  ${fixtureData.asset.name}\n`);
  const linePin = structuredClone(fixtureData.pin);
  const checksumAsset = linePin.assets.find((asset) => asset.name === "checksums.sha256")!;
  checksumAsset.size = wrongChecksum.byteLength;
  checksumAsset.sha256 = sha256(wrongChecksum);
  installFetcher(fetcherFor(linePin, fixtureData.binary, wrongChecksum));
  await expect(acquire(join(directory, "checksum"), linePin, TOKEN)).rejects.toThrow("checksum line");
  const smallPin = structuredClone(fixtureData.pin);
  smallPin.limits.maxBinaryBytes = 1;
  installFetcher(fetcherFor(smallPin, fixtureData.binary, fixtureData.checksum));
  await expect(acquire(join(directory, "oversized"), smallPin, TOKEN)).rejects.toThrow("binary asset response exceeds");
  expect(temporaryEntries(directory)).toEqual([]);
});

test("cancels redirect bodies and enforces exact origin and redirect limits", async () => {
  const fixtureData = fixture();
  const directory = root();
  const cancelled = { value: false };
  const outside = fetcherFor(fixtureData.pin, fixtureData.binary, fixtureData.checksum, (url, init) => url.endsWith(String(fixtureData.asset.id)) && new Headers(init.headers).get("accept") === "application/octet-stream" ? new Response(stream(Buffer.alloc(0), false, () => { cancelled.value = true; }), { status: 302, headers: { location: "https://evil.example.invalid/aft" } }) : undefined);
  installFetcher(outside);
  await expect(acquire(join(directory, "outside"), fixtureData.pin, TOKEN)).rejects.toThrow("unapproved origin");
  expect(cancelled.value).toBe(true);
  const limited = structuredClone(fixtureData.pin);
  limited.limits.maxRedirects = 0;
  installFetcher(fetcherFor(limited, fixtureData.binary, fixtureData.checksum));
  await expect(acquire(join(directory, "limited"), limited, TOKEN)).rejects.toThrow("redirect limit");
});

test("detects source substitution during the real probe and a raced output target", async () => {
  const directory = root();
  const changing = Buffer.from("#!/bin/sh\nprintf 'aft 0.47.0\\n'\nprintf changed > \"$0\"\n");
  const changingFixture = fixture(changing);
  installFetcher(fetcherFor(changingFixture.pin, changingFixture.binary, changingFixture.checksum));
  await expect(acquire(join(directory, "changed"), changingFixture.pin, TOKEN)).rejects.toThrow("identity changed");

  const raced = fixture();
  const output = join(directory, "raced");
  installFetcher(fetcherFor(raced.pin, raced.binary, raced.checksum, (url) => {
    if (url.endsWith(String(raced.asset.id))) writeFileSync(output, "raced wrong", { mode: 0o700 });
    return undefined;
  }));
  await expect(acquire(output, raced.pin, TOKEN)).rejects.toThrow();
  expect(readFileSync(output, "utf8")).toBe("raced wrong");
});

test("rejects a symlink output itself and cleans failed publications", async () => {
  const fixtureData = fixture();
  const directory = root();
  const target = join(directory, "target");
  const output = join(directory, "output");
  writeFileSync(target, "wrong", { mode: 0o700 });
  symlinkSync(target, output);
  installFetcher(fetcherFor(fixtureData.pin, fixtureData.binary, fixtureData.checksum));
  await expect(acquire(output, fixtureData.pin, TOKEN)).rejects.toThrow("symlink");
  expect(readFileSync(target, "utf8")).toBe("wrong");
  expect(temporaryEntries(directory)).toEqual([]);
});
