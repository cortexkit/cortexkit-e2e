import { mkdtempSync, mkdirSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";

import {
  AbsoluteDeadline,
  consumeBoundedReadableStream,
  downloadResponseToTemporary,
  fetchWithDeadline,
  publishExclusiveTemporaryFile,
  readBoundedResponseBytes,
  readBoundedResponseText,
  removeTemporary,
  temporaryPath,
  type BoundedFetcher,
} from "./bounded-network.js";
import { loadVersionedFile, validateAftReleasePin, type AftReleaseAssetPin, type AftReleasePin } from "./schema.js";

const GITHUB_API_VERSION = "2022-11-28";
const GITHUB_JSON_MEDIA_TYPE = /^(?:application\/vnd\.github\+json|application\/json)$/i;
const BINARY_MEDIA_TYPE = new Set(["application/octet-stream"]);
const TEXT_MEDIA_TYPE = new Set(["application/octet-stream", "text/plain"]);

type JsonRecord = Record<string, unknown>;

export interface AftAcquisitionOptions {
  readonly fetch?: BoundedFetcher;
  readonly token?: string;
  readonly deadlineMs?: number;
  readonly platform?: AftPlatform;
  readonly spawn?: AftSpawn;
}

export type AftPlatform = "darwin-arm64" | "darwin-x64" | "linux-arm64" | "linux-x64" | "win32-arm64" | "win32-x64";

export interface AftSpawnOptions {
  readonly cwd: string;
  readonly env: Record<string, string>;
  readonly stdout: "pipe";
  readonly stderr: "pipe";
}

export interface AftSubprocess {
  readonly stdout: ReadableStream<Uint8Array> | null;
  readonly stderr: ReadableStream<Uint8Array> | null;
  readonly exited: Promise<number>;
  kill(signal?: string): void;
}

export type AftSpawn = (command: readonly string[], options: AftSpawnOptions) => AftSubprocess;

function record(value: unknown, label: string): JsonRecord {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error(`${label} must be an object`);
  return value as JsonRecord;
}

function numberField(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) throw new Error(`${label} must be a safe integer`);
  return value;
}

function stringField(value: unknown, label: string): string {
  if (typeof value !== "string") throw new Error(`${label} must be a string`);
  return value;
}

function selectedPlatform(): AftPlatform {
  const key = `${process.platform}-${process.arch}`;
  if (key === "darwin-arm64" || key === "darwin-x64" || key === "linux-arm64" || key === "linux-x64" || key === "win32-arm64" || key === "win32-x64") return key;
  throw new Error(`unsupported AFT runner platform ${key}`);
}

export function loadReviewedAftReleasePin(path: string): AftReleasePin {
  return validateAftReleasePin(loadVersionedFile(path, "chaos.aft-release-pin/v1"));
}

function apiBase(pin: AftReleasePin): string {
  return `https://api.github.com/repos/${pin.repository}`;
}

function metadataHeaders(token: string | undefined, accept: string): Record<string, string> {
  return {
    Accept: accept,
    "X-GitHub-Api-Version": GITHUB_API_VERSION,
    ...(token === undefined || token === "" ? {} : { Authorization: `Bearer ${token}` }),
  };
}

function assertJsonContentType(response: Response, label: string): void {
  const contentType = response.headers.get("content-type")?.split(";", 1)[0]?.trim();
  if (contentType === undefined || !GITHUB_JSON_MEDIA_TYPE.test(contentType)) throw new Error(`${label} has an unexpected content type`);
}

async function fetchJson(
  fetcher: BoundedFetcher,
  url: string,
  deadline: AbsoluteDeadline,
  token: string | undefined,
  maxBytes: number,
  label: string,
): Promise<JsonRecord> {
  const response = await fetchWithDeadline(fetcher, url, deadline, {
    headers: metadataHeaders(token, "application/vnd.github+json"),
    redirect: "error",
  });
  if (response.status !== 200) throw new Error(`${label} failed with HTTP ${response.status}`);
  assertJsonContentType(response, label);
  const text = await readBoundedResponseText(response, maxBytes, deadline, `${label} response`);
  try {
    return record(JSON.parse(text) as unknown, label);
  } catch (error) {
    throw new Error(`${label} is not valid bounded JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
}

function assertAssetMetadata(value: unknown, expected: AftReleaseAssetPin, label: string): void {
  const asset = record(value, label);
  if (numberField(asset.id, `${label}.id`) !== expected.id || stringField(asset.name, `${label}.name`) !== expected.name || numberField(asset.size, `${label}.size`) !== expected.size || stringField(asset.digest, `${label}.digest`) !== `sha256:${expected.sha256}` || stringField(asset.url, `${label}.url`) !== expected.apiUrl) {
    throw new Error(`${label} does not match the reviewed asset identity`);
  }
}

function assertReleaseMetadata(value: JsonRecord, pin: AftReleasePin): void {
  if (numberField(value.id, "release.id") !== pin.release.id || stringField(value.tag_name, "release.tag_name") !== pin.tag || stringField(value.created_at, "release.created_at") !== pin.release.createdAt || stringField(value.published_at, "release.published_at") !== pin.release.publishedAt || value.immutable !== pin.release.immutable || value.draft !== pin.release.draft || value.prerelease !== pin.release.prerelease) throw new Error("AFT release metadata does not match the reviewed release identity");
  const assets = value.assets;
  if (!Array.isArray(assets) || assets.length !== pin.assets.length) throw new Error("AFT release asset list does not match the reviewed asset set");
  const expectedById = new Map(pin.assets.map((asset) => [asset.id, asset]));
  const observedIds = new Set<number>();
  for (const [index, asset] of assets.entries()) {
    const observed = record(asset, `release.assets[${index}]`);
    const observedId = numberField(observed.id, `release.assets[${index}].id`);
    if (observedIds.has(observedId)) throw new Error("AFT release contains duplicate asset metadata");
    observedIds.add(observedId);
    const expected = expectedById.get(observedId);
    if (expected === undefined) throw new Error("AFT release contains an unreviewed asset ID");
    assertAssetMetadata(observed, expected, `release.assets[${index}]`);
  }
  if (observedIds.size !== expectedById.size) throw new Error("AFT release is missing reviewed asset metadata");
}

function assertTagRef(value: JsonRecord, pin: AftReleasePin): void {
  if (stringField(value.ref, "tag ref") !== pin.tagRef.ref) throw new Error("AFT tag ref name does not match the reviewed tag");
  const object = record(value.object, "tag ref object");
  if (stringField(object.type, "tag ref object type") !== pin.tagRef.objectType || stringField(object.sha, "tag ref object SHA") !== pin.tagRef.commitSha) throw new Error("AFT tag no longer resolves to the reviewed lightweight commit");
}

function assertWorkflowRun(value: JsonRecord, pin: AftReleasePin): void {
  const headRepository = record(value.head_repository, "AFT workflow head repository");
  if (numberField(value.id, "workflow run id") !== pin.workflowRun.id || stringField(value.event, "workflow run event") !== pin.workflowRun.event || stringField(value.head_branch, "workflow run head branch") !== pin.workflowRun.headBranch || stringField(value.head_sha, "workflow run head SHA") !== pin.workflowRun.headSha || numberField(value.run_attempt, "workflow run attempt") !== pin.workflowRun.runAttempt || numberField(value.workflow_id, "workflow run workflow ID") !== pin.workflowRun.workflowId || stringField(value.path, "workflow run path") !== pin.workflowRun.path || stringField(value.status, "workflow run status") !== pin.workflowRun.status || value.conclusion !== pin.workflowRun.conclusion || stringField(headRepository.full_name, "workflow run head repository") !== pin.repository) throw new Error("AFT release workflow run does not match the reviewed successful run");
}

async function authenticateAndVerifyMetadata(pin: AftReleasePin, deadline: AbsoluteDeadline, fetcher: BoundedFetcher, token: string | undefined): Promise<void> {
  const base = apiBase(pin);
  const release = await fetchJson(fetcher, `${base}/releases/tags/${pin.tag}`, deadline, token, pin.limits.maxMetadataBytes, "AFT release-by-tag metadata");
  assertReleaseMetadata(release, pin);
  const tagRef = await fetchJson(fetcher, `${base}/git/ref/tags/${pin.tag}`, deadline, token, pin.limits.maxMetadataBytes, "AFT tag ref metadata");
  assertTagRef(tagRef, pin);
  const run = await fetchJson(fetcher, `${base}/actions/runs/${pin.workflowRun.id}`, deadline, token, pin.limits.maxMetadataBytes, "AFT release workflow run metadata");
  assertWorkflowRun(run, pin);
  for (const asset of pin.assets) {
    const metadata = await fetchJson(fetcher, asset.apiUrl, deadline, token, pin.limits.maxMetadataBytes, `AFT asset ${asset.name} metadata`);
    assertAssetMetadata(metadata, asset, `AFT asset ${asset.name}`);
  }
}

function assertAllowedRedirect(location: string, origins: readonly string[], label: string): URL {
  let url: URL;
  try {
    url = new URL(location);
  } catch {
    throw new Error(`${label} returned an invalid redirect location`);
  }
  if (url.protocol !== "https:" || url.username !== "" || url.password !== "" || !origins.includes(url.origin)) throw new Error(`${label} redirected to an unapproved origin`);
  return url;
}

function contentType(response: Response, label: string, allowed: ReadonlySet<string>): void {
  const value = response.headers.get("content-type")?.split(";", 1)[0]?.trim().toLowerCase();
  if (value === undefined || !allowed.has(value)) throw new Error(`${label} has an unexpected content type`);
}

function assertContentLength(response: Response, expected: number, label: string): void {
  const value = response.headers.get("content-length");
  if (value === null) return;
  if (!/^[0-9]+$/.test(value) || Number(value) !== expected) throw new Error(`${label} content length does not match its reviewed size`);
}

async function fetchReleaseAsset(
  asset: AftReleaseAssetPin,
  pin: AftReleasePin,
  deadline: AbsoluteDeadline,
  fetcher: BoundedFetcher,
  token: string | undefined,
): Promise<Response> {
  const apiHeaders = metadataHeaders(token, "application/octet-stream");
  const binary = asset.name !== pin.checksumAssetName;
  const allowedTypes = binary ? BINARY_MEDIA_TYPE : TEXT_MEDIA_TYPE;
  let url = asset.apiUrl;
  let headers = apiHeaders;
  for (let redirectCount = 0; ; redirectCount += 1) {
    const response = await fetchWithDeadline(fetcher, url, deadline, { headers, redirect: "manual" });
    if (response.status >= 300 && response.status < 400) {
      if (![301, 302, 307, 308].includes(response.status)) throw new Error(`AFT asset ${asset.name} returned an unsupported redirect status`);
      if (redirectCount >= pin.limits.maxRedirects) throw new Error(`AFT asset ${asset.name} exceeded its redirect limit`);
      const location = response.headers.get("location");
      if (location === null) throw new Error(`AFT asset ${asset.name} redirect has no location`);
      url = assertAllowedRedirect(new URL(location, url).toString(), pin.allowedRedirectOrigins, `AFT asset ${asset.name}`).toString();
      headers = { Accept: "application/octet-stream" };
      continue;
    }
    if (response.status !== 200) throw new Error(`AFT asset ${asset.name} failed with HTTP ${response.status}`);
    contentType(response, `AFT asset ${asset.name}`, allowedTypes);
    assertContentLength(response, asset.size, `AFT asset ${asset.name}`);
    return response;
  }
}

function checksumLine(text: string, asset: AftReleaseAssetPin): void {
  const escapedName = asset.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const pattern = new RegExp(`^([a-f0-9]{64})  ${escapedName}$`);
  const matches = text.split("\n").filter((line) => pattern.test(line));
  if (matches.length !== 1) throw new Error(`AFT checksum asset must contain exactly one exact line for ${asset.name}`);
  const digest = pattern.exec(matches[0]!)?.[1];
  if (digest !== asset.sha256) throw new Error(`AFT checksum line disagrees with the pinned SHA-256 for ${asset.name}`);
}

async function readProcessOutput(stream: ReadableStream<Uint8Array>, maxBytes: number, deadline: AbsoluteDeadline, label: string): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  const size = await consumeBoundedReadableStream(stream, maxBytes, deadline, label, (chunk) => chunks.push(Uint8Array.from(chunk)));
  return Buffer.concat(chunks.map((chunk) => Buffer.from(chunk)), size);
}

function defaultSpawn(command: readonly string[], options: AftSpawnOptions): AftSubprocess {
  const child = Bun.spawn([...command], options);
  if (child.stdout === null || typeof child.stdout === "number" || child.stderr === null || typeof child.stderr === "number") throw new Error("AFT version probe did not provide bounded stdout and stderr pipes");
  return {
    stdout: child.stdout,
    stderr: child.stderr,
    exited: child.exited,
    kill: (signal?: string) => child.kill(signal as NodeJS.Signals),
  };
}

function probeEnvironment(root: string): Record<string, string> {
  const environment: Record<string, string> = {};
  for (const key of ["PATH", "SYSTEMROOT", "WINDIR", "PATHEXT", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"]) {
    const value = process.env[key];
    if (value !== undefined) environment[key] = value;
  }
  environment.HOME = root;
  environment.TMPDIR = root;
  environment.XDG_CONFIG_HOME = join(root, "config");
  environment.XDG_CACHE_HOME = join(root, "cache");
  environment.XDG_DATA_HOME = join(root, "data");
  environment.XDG_STATE_HOME = join(root, "state");
  for (const directory of ["config", "cache", "data", "state"]) mkdirSync(join(root, directory));
  return environment;
}

export async function runExactAftVersionProbe(binaryPath: string, pin: AftReleasePin, deadline: AbsoluteDeadline, spawn: AftSpawn = defaultSpawn): Promise<void> {
  const root = mkdtempSync(join(tmpdir(), "aft-version-probe-"));
  const environment = probeEnvironment(root);
  let child: AftSubprocess | undefined;
  try {
    child = spawn([resolve(binaryPath), ...pin.probe.argv], { cwd: root, env: environment, stdout: "pipe", stderr: "pipe" });
    if (child.stdout === null || child.stderr === null) throw new Error("AFT version probe did not provide stdout and stderr pipes");
    const stdout = readProcessOutput(child.stdout, pin.probe.maxOutputBytes, deadline, "AFT version probe stdout");
    const stderr = readProcessOutput(child.stderr, pin.probe.maxOutputBytes, deadline, "AFT version probe stderr");
    let result: [Uint8Array, Uint8Array, number];
    try {
      result = await deadline.race(Promise.all([stdout, stderr, child.exited]));
    } catch (error) {
      child.kill("SIGKILL");
      await Promise.allSettled([stdout, stderr, child.exited]);
      throw error;
    }
    const observedStdout = new TextDecoder("utf-8", { fatal: true }).decode(result[0]);
    const observedStderr = new TextDecoder("utf-8", { fatal: true }).decode(result[1]);
    if (result[2] !== pin.probe.exitCode || observedStdout !== pin.probe.stdout || observedStderr !== pin.probe.stderr) throw new Error("AFT --version probe did not produce the exact reviewed result");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

function platformAsset(pin: AftReleasePin, platform: AftPlatform): AftReleaseAssetPin {
  const mapping = pin.platforms[platform];
  const asset = pin.assets.find((candidate) => candidate.name === mapping.assetName && candidate.id === mapping.assetId);
  if (asset === undefined) throw new Error(`AFT platform ${platform} does not resolve to its pinned asset`);
  return asset;
}

export async function acquireReviewedAftRelease(outputPath: string, pin: AftReleasePin, options: AftAcquisitionOptions = {}): Promise<void> {
  const reviewed = validateAftReleasePin(pin);
  if (options.deadlineMs !== undefined && (!Number.isSafeInteger(options.deadlineMs) || options.deadlineMs < 1 || options.deadlineMs > reviewed.limits.deadlineMs)) throw new Error(`AFT acquisition deadline cannot exceed the reviewed ${reviewed.limits.deadlineMs}ms limit`);
  const deadline = new AbsoluteDeadline("AFT network acquisition", options.deadlineMs ?? reviewed.limits.deadlineMs);
  const fetcher = options.fetch ?? ((url: string, init: RequestInit) => fetch(url, init));
  const output = resolve(outputPath);
  const temporary = temporaryPath(output, "aft-download");
  const platform = options.platform ?? selectedPlatform();
  const binaryAsset = platformAsset(reviewed, platform);
  const checksumAsset = reviewed.assets.find((asset) => asset.name === reviewed.checksumAssetName);
  if (checksumAsset === undefined) throw new Error("reviewed AFT pin has no checksum asset");
  const bodyTasks: Promise<unknown>[] = [];
  try {
    await authenticateAndVerifyMetadata(reviewed, deadline, fetcher, options.token);
    const [checksumResponse, binaryResponse] = await Promise.all([
      fetchReleaseAsset(checksumAsset, reviewed, deadline, fetcher, options.token),
      fetchReleaseAsset(binaryAsset, reviewed, deadline, fetcher, options.token),
    ]);
    const checksumTask = readBoundedResponseBytes(checksumResponse, reviewed.limits.maxChecksumBytes, deadline, "AFT checksum asset response");
    const binaryTask = downloadResponseToTemporary(binaryResponse, temporary, reviewed.limits.maxBinaryBytes, deadline, "AFT binary asset response");
    bodyTasks.push(checksumTask, binaryTask);
    const [checksum, binary] = await Promise.all([checksumTask, binaryTask]);
    if (checksum.size !== checksumAsset.size || checksum.sha256 !== checksumAsset.sha256) throw new Error("AFT checksum asset hash or size does not match its reviewed pin");
    checksumLine(new TextDecoder("utf-8", { fatal: true }).decode(checksum.bytes), binaryAsset);
    if (binary.size !== binaryAsset.size || binary.sha256 !== binaryAsset.sha256) throw new Error("AFT binary asset hash or size does not match its reviewed pin");
    await runExactAftVersionProbe(temporary, reviewed, deadline, options.spawn);
    publishExclusiveTemporaryFile(temporary, output, 0o700);
  } catch (error) {
    deadline.abort(error instanceof Error ? error : new Error(String(error)));
    await Promise.allSettled(bodyTasks);
    throw error;
  } finally {
    deadline.close();
    removeTemporary(temporary);
  }
}
