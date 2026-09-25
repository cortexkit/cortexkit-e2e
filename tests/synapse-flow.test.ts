// The Synapse management surface proven through the real production spine:
// real consumer -> real subc-core daemon -> supervised release ck-synapse.

import { createHash } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { SubcClient } from "@cortexkit/subc-client";

import { binExists, synapseBin, synapseLlamaWorkerBin } from "../src/bin.js";
import { Rig, subcCoreBin } from "../src/rig.js";
import { routeOpenWithRetry } from "../src/route.js";
import { settleCleanup } from './helpers/cleanup.js';

const MODEL_SHA256 = "bbd7b466f6d58e646fdc2bd5fd67b2f5e93c0b687011bd4548c420f7bd46f0c5";
const TOKENIZER_SHA256 = "da0e79933b9ed51798a3ae27893d3c5fa4a201126cef75586296df9b4d2c62a0";
const GGUF_SHA256 = "797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662";

const ONNX_SNAPSHOT =
  process.env.SYNAPSE_MINILM_ONNX_SNAPSHOT ?? join(homedir(), ".cache/huggingface/hub/models--Qdrant--all-MiniLM-L6-v2-onnx/snapshots/manual");
const GGUF_SNAPSHOT =
  process.env.SYNAPSE_MINILM_GGUF_SNAPSHOT ??
  join(homedir(), ".cache/huggingface/hub/models--second-state--All-MiniLM-L6-v2-Embedding-GGUF/snapshots", "544f204f2eaa2d71361ffc74d6df7170285b286a");
const ARTIFACT_CACHE_ROOT = process.env.CKE2E_ARTIFACT_CACHE ?? join(homedir(), ".cache/cortexkit-e2e/artifacts");
const ONNX_CACHE_DIR = join(ARTIFACT_CACHE_ROOT, "synapse", "minilm-onnx", MODEL_SHA256);
const GGUF_CACHE_DIR = join(ARTIFACT_CACHE_ROOT, "synapse", "minilm-gguf", GGUF_SHA256);
const STAGED_MODEL = join(ONNX_CACHE_DIR, "model.onnx");
const STAGED_TOKENIZER = join(ONNX_CACHE_DIR, "tokenizer.json");
const STAGED_GGUF = join(GGUF_CACHE_DIR, "all-MiniLM-L6-v2-ggml-model-f16.gguf");

const SYNAPSE_BIN = synapseBin();
const LLAMA_WORKER_BIN = synapseLlamaWorkerBin();
const SUBC_CORE_BIN = subcCoreBin();
type Dependency = readonly [name: string, path: string, present: boolean];

const ONNX_MODEL_SOURCE = join(ONNX_SNAPSHOT, "model.onnx");
const ONNX_TOKENIZER_SOURCE = join(ONNX_SNAPSHOT, "tokenizer.json");
const GGUF_SOURCE = join(GGUF_SNAPSHOT, "all-MiniLM-L6-v2-ggml-model-f16.gguf");
const BASE_DEPENDENCIES: Dependency[] = [
  ["ck-synapse", SYNAPSE_BIN, binExists(SYNAPSE_BIN)],
  ["ck-subc", SUBC_CORE_BIN, binExists(SUBC_CORE_BIN)],
];
const ONNX_DEPENDENCIES: Dependency[] = [
  ["MiniLM ONNX", `${STAGED_MODEL} or ${ONNX_MODEL_SOURCE}`, existsSync(STAGED_MODEL) || existsSync(ONNX_MODEL_SOURCE)],
  ["MiniLM tokenizer", `${STAGED_TOKENIZER} or ${ONNX_TOKENIZER_SOURCE}`, existsSync(STAGED_TOKENIZER) || existsSync(ONNX_TOKENIZER_SOURCE)],
];
const GGUF_DEPENDENCIES: Dependency[] = [
  ["ck-synapse-worker-llama", LLAMA_WORKER_BIN, binExists(LLAMA_WORKER_BIN)],
  ["MiniLM GGUF", `${STAGED_GGUF} or ${GGUF_SOURCE}`, existsSync(STAGED_GGUF) || existsSync(GGUF_SOURCE)],
];
const requireDependencies = !!process.env.CKE2E_REQUIRE_BINS || process.env.CI === "true" || process.env.CI === "1";

function gatedDescribe(name: string, dependencies: Dependency[], body: () => void): void {
  const missing = dependencies.filter(([, , present]) => !present);
  if (missing.length === 0) {
    describe(name, body);
    return;
  }

  const tableName = `${name} [missing: ${missing.map(([dependency]) => dependency).join(", ")}]`;
  const details = missing.map(([dependency, path]) => `${dependency} @ ${path}`).join(", ");
  if (requireDependencies) {
    describe(tableName, () => {
      test("required dependencies are available", () => {
        throw new Error(`[synapse-flow] required dependencies missing: ${details}`);
      });
    });
    return;
  }

  // eslint-disable-next-line no-console
  console.warn(`[synapse-flow] skipping locally: ${tableName}`);
  describe.skip(tableName, body);
}

interface OnnxFixtures {
  model: string;
  tokenizer: string;
}

interface StartedSynapse {
  rig: Rig;
  client: SubcClient;
  routeChannel: Awaited<ReturnType<SubcClient["routeOpen"]>>;
}

type JsonObject = Record<string, any>;

function fileSha256(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function stageArtifact(source: string, destination: string, expectedSha256: string): void {
  if (!existsSync(destination)) {
    if (!existsSync(source)) throw new Error(`fixture source missing: ${source}`);
    mkdirSync(dirname(destination), { recursive: true });
    copyFileSync(source, destination);
  }
  const actual = fileSha256(destination);
  if (actual !== expectedSha256) {
    throw new Error(`fixture digest mismatch for ${destination}: expected ${expectedSha256}, got ${actual}`);
  }
  const sidecar = `${destination}.sha256`;
  if (!existsSync(sidecar)) writeFileSync(sidecar, `sha256:${expectedSha256}\n`);
  const recorded = readFileSync(sidecar, "utf8").trim();
  if (recorded !== `sha256:${expectedSha256}`) {
    throw new Error(`fixture sidecar mismatch for ${destination}: ${recorded}`);
  }
  chmodSync(destination, 0o444);
  chmodSync(sidecar, 0o444);
}

function stageOnnxFixtures(): OnnxFixtures {
  stageArtifact(ONNX_MODEL_SOURCE, STAGED_MODEL, MODEL_SHA256);
  stageArtifact(ONNX_TOKENIZER_SOURCE, STAGED_TOKENIZER, TOKENIZER_SHA256);
  return { model: STAGED_MODEL, tokenizer: STAGED_TOKENIZER };
}

function stageGgufFixture(): string {
  stageArtifact(GGUF_SOURCE, STAGED_GGUF, GGUF_SHA256);
  return STAGED_GGUF;
}

async function startSynapse(tag: string, root: string, config: JsonObject): Promise<StartedSynapse> {
  const leaseRoot = join(root, "leases");
  const configPath = join(root, "synapse.jsonc");
  mkdirSync(leaseRoot, { recursive: true });
  writeFileSync(configPath, JSON.stringify(config, null, 2));
  const rig = await Rig.start({
    tag,
    modules: [
      {
        moduleId: "synapse",
        program: SYNAPSE_BIN,
        env: {
          CORTEXKIT_LEASE_ROOT: leaseRoot,
          CORTEXKIT_MODEL_CACHE: join(root, "model-cache"),
          SYNAPSE_CONFIG_PATH: configPath,
        },
      },
    ],
  });
  let client: SubcClient | undefined;
  try {
    client = await SubcClient.connect({
      connectionFile: rig.connectionFile,
    });
    const routeChannel = await routeOpenWithRetry(
      client,
      { kind: "management_surface", module_id: "synapse" },
      { project_root: root, harness: "cortexkit-e2e", session: tag },
    );
    return { rig, client, routeChannel };
  } catch (error) {
    try {
      await settleCleanup([() => client?.close(), () => rig.stop()]);
    } catch (cleanupError) {
      throw new AggregateError([error, cleanupError], "Synapse startup and cleanup both failed", { cause: error });
    }
    throw error;
  }
}

async function stopSynapse(started: StartedSynapse | undefined): Promise<void> {
  if (!started) return;
  await settleCleanup([() => started.client.close(), () => started.rig.stop()]);
}

async function rpc(
  started: StartedSynapse,
  method: string,
  params: JsonObject = {},
  timeoutMs?: number,
): Promise<JsonObject> {
  return (await started.client.request(
    started.routeChannel,
    { method, params },
    timeoutMs === undefined ? {} : { timeoutMs },
  )) as JsonObject;
}

function resultOf(body: JsonObject): JsonObject {
  const result = body.result;
  if (!result || typeof result !== "object" || Array.isArray(result)) {
    throw new Error(`expected Synapse result object, got ${JSON.stringify(body)}`);
  }
  return result;
}

function pollingError(
  started: StartedSynapse,
  message: string,
  lastResult: JsonObject | undefined,
  cause?: unknown,
): Error {
  const stderr = started.rig.daemonStderr.trimEnd();
  const recentStderr = stderr.length > 8_000 ? stderr.slice(-8_000) : stderr;
  return new Error(
    `${message}\nlast polled result: ${lastResult ? JSON.stringify(lastResult) : "<none>"}` +
      `\n--- recent daemon stderr ---\n${recentStderr || "<empty>"}`,
    { cause },
  );
}

interface PollOptions {
  deadlineMs?: number;
  requestTimeoutMs?: number;
}

// These framework guards exceed every sequential startup, request, poll, and teardown deadline in each scenario.
// Inner deadlines therefore produce the evidence-rich error instead of Bun preempting the test with a generic timeout.
const STARTUP_TEST_TIMEOUT_MS = 180_000;
const SHORT_SCENARIO_TIMEOUT_MS = 180_000;
const ONNX_SCENARIO_TIMEOUT_MS = 1_800_000;
const LLAMA_SCENARIO_TIMEOUT_MS = 2_000_000;

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

async function waitForModelReady(
  started: StartedSynapse,
  jobId: string,
  options: PollOptions = {},
): Promise<JsonObject> {
  const deadlineMs = options.deadlineMs ?? 180_000;
  const deadline = Date.now() + deadlineMs;
  let lastResult: JsonObject | undefined;
  while (Date.now() < deadline) {
    try {
      lastResult = resultOf(await rpc(started, "model.status", { job_id: jobId }, options.requestTimeoutMs));
    } catch (error) {
      throw pollingError(started, `model.status request failed: ${errorMessage(error)}`, lastResult, error);
    }
    if (lastResult.state === "ready") return lastResult;
    if (lastResult.state === "failed") {
      throw pollingError(started, "model.load failed", lastResult);
    }
    await Bun.sleep(100);
  }
  throw pollingError(started, `model.load ${jobId} did not reach ready within ${deadlineMs}ms`, lastResult);
}

async function waitForProbe(
  started: StartedSynapse,
  jobId: string,
  returnFailure = false,
  options: PollOptions = {},
): Promise<JsonObject> {
  const deadlineMs = options.deadlineMs ?? 180_000;
  const deadline = Date.now() + deadlineMs;
  let lastResult: JsonObject | undefined;
  while (Date.now() < deadline) {
    try {
      lastResult = resultOf(await rpc(started, "probe.status", { job_id: jobId }, options.requestTimeoutMs));
    } catch (error) {
      throw pollingError(started, `probe.status request failed: ${errorMessage(error)}`, lastResult, error);
    }
    if (lastResult.state === "done") return lastResult;
    if (lastResult.state === "failed_transient" || lastResult.state === "failed_permanent") {
      if (returnFailure) return lastResult;
      throw pollingError(started, "probe failed", lastResult);
    }
    await Bun.sleep(100);
  }
  throw pollingError(started, `probe ${jobId} did not finish within ${deadlineMs}ms`, lastResult);
}

async function probeModels(started: StartedSynapse, requestKey: string, models: string[], returnFailure = false): Promise<JsonObject> {
  const accepted = resultOf(await rpc(started, "probe.start", { request_key: requestKey, models }));
  expect(typeof accepted.job_id).toBe("string");
  return waitForProbe(started, accepted.job_id as string, returnFailure);
}

async function waitForEmbedPage(
  started: StartedSynapse,
  jobId: string,
  page = 0,
  options: PollOptions = {},
): Promise<JsonObject> {
  const deadlineMs = options.deadlineMs ?? 30_000;
  const deadline = Date.now() + deadlineMs;
  let lastResult: JsonObject | undefined;
  while (Date.now() < deadline) {
    try {
      lastResult = resultOf(await rpc(started, "embed.result", { job_id: jobId, page }, options.requestTimeoutMs));
    } catch (error) {
      throw pollingError(started, `embed.result request failed: ${errorMessage(error)}`, lastResult, error);
    }
    if (lastResult.state === "done") return lastResult;
    if (lastResult.state === "failed_transient" || lastResult.state === "failed_permanent") {
      throw pollingError(started, "embed.batch failed", lastResult);
    }
    await Bun.sleep(100);
  }
  throw pollingError(started, `embed.batch ${jobId} did not finish within ${deadlineMs}ms`, lastResult);
}

async function completedEmbedPages(started: StartedSynapse, jobId: string): Promise<JsonObject[]> {
  const firstPage = await waitForEmbedPage(started, jobId);
  expect(firstPage.state).toBe("done");
  expect(Number.isInteger(firstPage.page_count)).toBe(true);
  expect(firstPage.page_count as number).toBeGreaterThan(0);
  expect(firstPage.pages_available).toBe(firstPage.page_count);
  const pages = [firstPage];
  for (let page = 1; page < (firstPage.page_count as number); page++) {
    try {
      pages.push(resultOf(await rpc(started, "embed.result", { job_id: jobId, page })));
    } catch (error) {
      throw pollingError(started, `embed.result page ${page} request failed: ${errorMessage(error)}`, pages.at(-1), error);
    }
  }
  return pages;
}

function assertEnvelope(result: JsonObject, engine: string): void {
  expect(typeof result.fingerprint).toBe("string");
  expect((result.fingerprint as string).length).toBeGreaterThan(0);
  expect(Number.isInteger(result.table_epoch)).toBe(true);
  expect(Number.isInteger(result.module_generation)).toBe(true);
  expect((result.provenance as JsonObject).engine).toMatchObject({ engine });
}

function assertVectors(result: JsonObject, expectedCount?: number, expectedDims = 384): JsonObject[] {
  expect(result.dims).toBe(expectedDims);
  const vectors = result.vectors;
  if (!Array.isArray(vectors)) throw new Error(`expected vectors array, got ${JSON.stringify(result)}`);
  if (expectedCount === undefined) {
    expect(vectors.length).toBeGreaterThan(0);
  } else {
    expect(vectors).toHaveLength(expectedCount);
  }
  for (const vector of vectors) {
    const values = vector.vector;
    if (!Array.isArray(values)) throw new Error(`expected numeric vector, got ${JSON.stringify(vector)}`);
    expect(values).toHaveLength(expectedDims);
    expect(values.every((value) => typeof value === "number" && Number.isFinite(value))).toBe(true);
    expect(values.some((value) => typeof value === "number" && value !== 0)).toBe(true);
  }
  return vectors as JsonObject[];
}

function cosineSimilarity(left: number[], right: number[]): number {
  expect(left).toHaveLength(right.length);
  let dot = 0;
  let leftNorm = 0;
  let rightNorm = 0;
  for (let index = 0; index < left.length; index++) {
    dot += left[index]! * right[index]!;
    leftNorm += left[index]! ** 2;
    rightNorm += right[index]! ** 2;
  }
  return dot / Math.sqrt(leftNorm * rightNorm);
}

function assertContentHashes(result: JsonObject, textsById: Map<string, string>): void {
  const vectors = result.vectors as JsonObject[];
  expect(Array.isArray(vectors)).toBe(true);
  for (const vector of vectors) {
    const text = textsById.get(vector.id as string);
    expect(text).toBeDefined();
    expect(vector.content_sha256).toBe(createHash("sha256").update(text!).digest("hex"));
  }
}

function shellQuote(path: string): string {
  return `'${path.replaceAll("'", `'"'"'`)}'`;
}

gatedDescribe("Synapse ONNX flow through real subc", [...BASE_DEPENDENCIES, ...ONNX_DEPENDENCIES], () => {
  let fixtures: OnnxFixtures;
  let mainRoot: string;
  let main: StartedSynapse;
  let completed = false;

  beforeAll(async () => {
    fixtures = stageOnnxFixtures();
    mainRoot = mkdtempSync(join(tmpdir(), "cke2e-synapse-flow-"));
    main = await startSynapse("synapse-flow", mainRoot, {
      inline: { max_items: 2 },
      jobs: {
        execution_ttl_ms: 180_000,
        result_retention_ttl_ms: 180_000,
        resume_deadline_ms: 60_000,
        result_page_bytes: 4_096,
        bulk_quantum_tokens: 16,
      },
    });
  }, STARTUP_TEST_TIMEOUT_MS);

  afterAll(async () => {
    let stopped = false;
    try {
      await stopSynapse(main);
      stopped = true;
    } finally {
      if (completed && stopped) rmSync(mainRoot, { recursive: true, force: true });
      else console.error(`Synapse ONNX failure specimen retained at ${mainRoot}`);
    }
  }, SHORT_SCENARIO_TIMEOUT_MS);

  test("boots, loads, certifies, embeds inline and by idempotent job", async () => {
    const catalog = await main.client.catalogList();
    const registered = catalog.find((entry) => entry.module_id === "synapse");
    expect(registered).toBeDefined();
    expect((registered!.roles as Array<{ role: string }>).some((role) => role.role === "management_surface")).toBe(true);

    const emptyModels = resultOf(await rpc(main, "models.list"));
    expect(emptyModels.module_generation).toBe(1);
    expect(emptyModels.models).toEqual([]);

    const accepted = resultOf(
      await rpc(main, "model.load", {
        source: "file",
        path: pathToFileURL(ONNX_CACHE_DIR).href,
        files: { model: "model.onnx", tokenizer: "tokenizer.json" },
        expected_digest: `sha256:${MODEL_SHA256}`,
        engine: "ort",
        pooling: "mean",
        task: "embed",
        pin: true,
        request_key: "synapse-flow-model-load",
        model_id: "minilm-e2e",
      }),
    );
    expect(typeof accepted.job_id).toBe("string");
    const ready = await waitForModelReady(main, accepted.job_id as string);
    expect(ready.state).toBe("ready");
    expect(ready.model_id).toBe("minilm-e2e");

    const listed = resultOf(await rpc(main, "models.list"));
    const model = (listed.models as JsonObject[]).find((entry) => entry.model_id === ready.model_id);
    expect(model).toMatchObject({ model_id: "minilm-e2e", state: "ready" });
    const ingestMeta = JSON.parse(readFileSync(join(mainRoot, "model-cache", "meta", `${MODEL_SHA256}.json`), "utf8")) as JsonObject;
    expect(ingestMeta.digest).toBe(`sha256:${MODEL_SHA256}`);
    expect(readFileSync(`${fixtures.model}.sha256`, "utf8").trim()).toBe(ingestMeta.digest);
    expect(readFileSync(`${fixtures.tokenizer}.sha256`, "utf8").trim()).toBe(`sha256:${TOKENIZER_SHA256}`);

    const probe = await probeModels(main, "synapse-flow-probe", [ready.model_id as string]);
    const probeLane = (probe.lanes as JsonObject[]).find((lane) => lane.model_id === ready.model_id);
    expect(probeLane).toMatchObject({ status: "certified" });

    const report = resultOf(await rpc(main, "probe.report"));
    const reportLane = (report.lanes as JsonObject[]).find((lane) => lane.model_id === ready.model_id);
    expect(reportLane).toMatchObject({
      certified: true,
      blocking_reason: null,
    });
    expect(reportLane!.certification).toMatchObject({
      assurance_class: "measured",
      stale: false,
    });
    expect((report.knob_assignments as JsonObject[]).some((row) => row.model_id === ready.model_id)).toBe(true);

    const queryText = "the quick brown fox crosses the Synapse wire";
    const query = resultOf(
      await rpc(main, "embed.query", {
        model: ready.model_id,
        id: "query-0",
        text: queryText,
      }),
    );
    assertEnvelope(query, "ort");
    assertVectors(query, 1);

    const items = [
      { id: "batch-0", text: "first durable embedding" },
      { id: "batch-1", text: "second durable embedding" },
      { id: "batch-2", text: "third durable embedding" },
    ];
    const textsById = new Map(items.map((item) => [item.id, item.text]));
    const inlineVectors = new Map<string, number[]>();
    for (const item of items) {
      const inline = resultOf(
        await rpc(main, "embed.query", {
          model: ready.model_id,
          id: item.id,
          text: item.text,
        }),
      );
      assertEnvelope(inline, "ort");
      const [vector] = assertVectors(inline, 1);
      assertContentHashes(inline, textsById);
      inlineVectors.set(item.id, vector!.vector as number[]);
    }

    const batchParams = {
      model: ready.model_id,
      request_key: "synapse-flow-batch",
      items,
    };
    const batch = resultOf(await rpc(main, "embed.batch", batchParams));
    expect(typeof batch.job_id).toBe("string");
    expect(["queued", "running", "done"]).toContain(batch.state);
    const duplicate = resultOf(await rpc(main, "embed.batch", batchParams));
    expect(duplicate.job_id).toBe(batch.job_id);

    const pages = await completedEmbedPages(main, batch.job_id as string);
    const jobVectors: JsonObject[] = [];
    for (const page of pages) {
      expect(page.state).toBe("done");
      assertEnvelope(page, "ort");
      jobVectors.push(...assertVectors(page));
      assertContentHashes(page, textsById);
    }
    expect(jobVectors.map((vector) => vector.id)).toEqual(items.map((item) => item.id));
    expect(jobVectors).toHaveLength(items.length);
    for (const vector of jobVectors) {
      const inline = inlineVectors.get(vector.id as string);
      expect(inline).toBeDefined();
      expect(cosineSimilarity(vector.vector as number[], inline!)).toBeGreaterThanOrEqual(0.999_999_999_999);
    }

    const replay = resultOf(await rpc(main, "embed.batch", batchParams));
    expect(replay).toMatchObject({ job_id: batch.job_id, state: "done" });
    const replayedPages = await completedEmbedPages(main, replay.job_id as string);
    expect(replayedPages).toEqual(pages);
    for (const page of replayedPages) {
      assertVectors(page);
      assertContentHashes(page, textsById);
    }

    const changedItems = items.map((item, index) => (index === 0 ? { ...item, text: "changed durable embedding" } : item));
    const conflict = resultOf(await rpc(main, "embed.batch", { ...batchParams, items: changedItems }));
    expect(conflict.error).toMatchObject({
      code: "idempotency_conflict",
      class: "permanent",
    });

    // The shipped fixtures are embedding-only, so these surfaces must reject with a typed
    // model/task error rather than pretending to exercise rerank or generation inference.
    const rerank = resultOf(
      await rpc(main, "rerank.score", {
        model: ready.model_id,
        query: "best candidate",
        candidates: ["candidate one", "candidate two"],
      }),
    );
    expect(rerank.error).toMatchObject({
      code: "artifact_invalid",
      class: "permanent",
    });
    const microllm = resultOf(
      await rpc(main, "microllm.oneshot", {
        model: ready.model_id,
        prompt: "Answer yes or no",
        max_tokens: 4,
      }),
    );
    expect(microllm.error).toMatchObject({
      code: "artifact_invalid",
      class: "permanent",
    });

    assertContentHashes(query, new Map([["query-0", queryText]]));
    completed = true;
  }, ONNX_SCENARIO_TIMEOUT_MS);
});

gatedDescribe("Synapse polling diagnostics through real subc", BASE_DEPENDENCIES, () => {
  test("request timeout evidence survives teardown", async () => {
    const root = mkdtempSync(join(tmpdir(), "cke2e-synapse-timeout-"));
    let started: StartedSynapse | undefined;
    let failure: Error | undefined;
    let stopped = false;
    try {
      started = await startSynapse("synapse-timeout", root, {});
      try {
        await waitForModelReady(started, "forced-timeout", { deadlineMs: 1_000, requestTimeoutMs: 0 });
      } catch (error) {
        failure = error as Error;
      }
    } finally {
      try {
        await stopSynapse(started);
        stopped = true;
      } finally {
        if (failure && stopped) rmSync(root, { recursive: true, force: true });
        else console.error(`Synapse timeout failure specimen retained at ${root}`);
      }
    }
    expect(existsSync(root)).toBe(false);
    expect(failure).toBeDefined();
    expect(failure?.message).toContain("model.status request failed");
    expect(failure?.message).toContain("last polled result: <none>");
    expect(failure?.message).toContain("--- recent daemon stderr ---");
    expect(errorMessage(failure?.cause)).toMatch(/deadline|timed out/i);
  }, SHORT_SCENARIO_TIMEOUT_MS);
});

gatedDescribe("Synapse llama quarantine through real subc", [...BASE_DEPENDENCIES, ...ONNX_DEPENDENCIES, ...GGUF_DEPENDENCIES], () => {
  test("worker crashes exhaust the llama budget without affecting ORT", async () => {
    const fixtures = stageOnnxFixtures();
    const gguf = stageGgufFixture();
    const root = mkdtempSync(join(tmpdir(), "cke2e-synapse-crash-"));
    const workerRuntimeDir = join(tmpdir(), `synw-${process.pid}-${Date.now().toString(36)}`);
    const wrapper = join(root, "ck-synapse-worker-llama-abort.sh");
    const workerEnvironment = process.platform === "darwin" ? "export GGML_METAL_DEVICES=0\n" : "";
    writeFileSync(wrapper, `#!/bin/sh\n${workerEnvironment}exec ${shellQuote(LLAMA_WORKER_BIN)} "$@" --test-abort\n`);
    chmodSync(wrapper, 0o755);
    let started: StartedSynapse | undefined;
    let completed = false;
    let stopped = false;
    try {
      started = await startSynapse("synapse-crash", root, {
        preload_models: [
          {
            model_id: "minilm-ort",
            engine: "ort",
            task: "embed",
            model_path: fixtures.model,
            tokenizer_path: fixtures.tokenizer,
            pooling: "mean",
            normalize: true,
            max_tokens: 512,
            quant: "fp32",
          },
          {
            model_id: "minilm-llama",
            engine: "llama",
            task: "embed",
            model_path: gguf,
            tokenizer_path: fixtures.tokenizer,
            worker_bin: wrapper,
            worker_runtime_dir: workerRuntimeDir,
            pooling: "mean",
            normalize: true,
            max_tokens: 512,
            format: "gguf",
            quant: "f16",
          },
        ],
        inline: {
          max_items: 8,
          max_tokens: 256,
          byte_budget: 1_048_576,
          max_queue_ms: 250,
          deadline_ms: 5_000,
          estimated_execution_ms: 50,
          max_concurrent_workers: 2,
        },
        jobs: {
          execution_ttl_ms: 300_000,
          result_page_bytes: 262_144,
          bulk_quantum_tokens: 65_536,
        },
      });
      const ortProbe = await probeModels(started, "synapse-crash-ort", ["minilm-ort"]);
      expect(ortProbe.lanes).toMatchObject([{ model_id: "minilm-ort", status: "certified" }]);

      const sentinelId = "ort-quarantine-sentinel";
      const sentinelText = "fixed ORT sentinel across llama quarantine";
      const sentinelBefore = resultOf(
        await rpc(started, "embed.query", {
          model: "minilm-ort",
          id: sentinelId,
          text: sentinelText,
        }),
      );
      assertEnvelope(sentinelBefore, "ort");
      assertVectors(sentinelBefore, 1);
      assertContentHashes(sentinelBefore, new Map([[sentinelId, sentinelText]]));

      let quarantineObserved = false;
      for (let attempt = 0; attempt < 5 && !quarantineObserved; attempt++) {
        const ortId = `ort-${attempt}`;
        const ortText = `ORT remains isolated during llama crash ${attempt}`;
        const ort = resultOf(
          await rpc(started, "embed.query", {
            model: "minilm-ort",
            id: ortId,
            text: ortText,
          }),
        );
        assertEnvelope(ort, "ort");
        assertVectors(ort, 1);
        assertContentHashes(ort, new Map([[ortId, ortText]]));
        const crashProbe = await probeModels(started, `synapse-crash-llama-${attempt}`, ["minilm-llama"], true);
        let probeError: JsonObject;
        if (crashProbe.state === "done") {
          const lane = (crashProbe.lanes as JsonObject[])[0]!;
          expect(lane.status).toBe("uncertified");
          probeError = lane.error as JsonObject;
        } else {
          expect(["failed_transient", "failed_permanent"]).toContain(crashProbe.state);
          probeError = crashProbe.error as JsonObject;
        }
        if (probeError.code === "engine_crashed") {
          expect(probeError).toMatchObject({ class: "transient" });
        } else {
          expect(probeError).toMatchObject({
            code: "probe_required",
            class: "permanent",
          });
          expect(probeError.message).toContain("quarantined");
          quarantineObserved = true;
        }
      }
      expect(quarantineObserved).toBe(true);

      const report = resultOf(await rpc(started, "probe.report"));
      const llamaLane = (report.lanes as JsonObject[]).find((lane) => lane.model_id === "minilm-llama")!;
      const worker = llamaLane.worker as JsonObject | null;
      if (!worker) {
        throw new Error(`llama lane omitted worker health: ${JSON.stringify(llamaLane)}`);
      }
      expect(worker.degraded).toBe(true);
      expect(worker.quarantined_models as number).toBeGreaterThanOrEqual(1);
      const sentinelAfter = resultOf(
        await rpc(started, "embed.query", {
          model: "minilm-ort",
          id: sentinelId,
          text: sentinelText,
        }),
      );
      assertEnvelope(sentinelAfter, "ort");
      assertVectors(sentinelAfter, 1);
      assertContentHashes(sentinelAfter, new Map([[sentinelId, sentinelText]]));
      expect(sentinelAfter.vectors).toEqual(sentinelBefore.vectors);
      expect(sentinelAfter.fingerprint).toBe(sentinelBefore.fingerprint);
      expect(sentinelAfter.module_generation).toBe(sentinelBefore.module_generation);
      completed = true;
    } finally {
      try {
        await stopSynapse(started);
        stopped = true;
      } finally {
        if (completed && stopped) {
          rmSync(root, { recursive: true, force: true });
          rmSync(workerRuntimeDir, { recursive: true, force: true });
        } else {
          console.error(`Synapse llama failure specimens retained at ${root} and ${workerRuntimeDir}`);
        }
      }
    }
  }, LLAMA_SCENARIO_TIMEOUT_MS);
});

gatedDescribe("Synapse singleton lease through real subc", BASE_DEPENDENCIES, () => {
  test("a second module instance refuses the same singleton lease", async () => {
    const root = mkdtempSync(join(tmpdir(), "cke2e-synapse-singleton-"));
    let started: StartedSynapse | undefined;
    let completed = false;
    let stopped = false;
    try {
      started = await startSynapse("synapse-singleton", root, {});
      // Synapse reports the refusal only as a log line (it exits 1 and prints nothing), and
      // its logger (commons cortexkit-log) writes segments under
      // $XDG_DATA_HOME/cortexkit/synapse/logs/, not to stderr. This instance runs outside the
      // rig, so give it its own data home: inheriting the test's environment wrote these
      // warnings into the developer's real Synapse log.
      const dataHome = join(root, "second-instance-data");
      const second = Bun.spawn([SYNAPSE_BIN, "--subc", started.rig.connectionFile], {
        env: {
          ...process.env,
          XDG_DATA_HOME: dataHome,
          SUBC_MODULE_ID: "synapse",
          CORTEXKIT_LEASE_ROOT: join(root, "leases"),
          SYNAPSE_CONFIG_PATH: join(root, "synapse.jsonc"),
        },
        stdout: "ignore",
        stderr: "ignore",
      });
      const timeout = setTimeout(() => second.kill(), 5_000);
      const exitCode = await second.exited;
      clearTimeout(timeout);
      expect(exitCode).toBe(1);
      const logDir = join(dataHome, "cortexkit", "synapse", "logs");
      expect(existsSync(logDir), `synapse wrote no log segment under ${logDir}`).toBe(true);
      const logText = readdirSync(logDir)
        .map((name) => readFileSync(join(logDir, name), "utf8"))
        .join("");
      const refusal = logText.split("\n").find((line) => line.includes("synapse singleton lease held"));
      expect(refusal, `no lease refusal in ${logDir}`).toBeDefined();
      expect(refusal).toContain("module=synapse scope=singleton");
      completed = true;
    } finally {
      try {
        await stopSynapse(started);
        stopped = true;
      } finally {
        if (completed && stopped) rmSync(root, { recursive: true, force: true });
        else console.error(`Synapse singleton failure specimen retained at ${root}`);
      }
    }
  }, SHORT_SCENARIO_TIMEOUT_MS);
});
