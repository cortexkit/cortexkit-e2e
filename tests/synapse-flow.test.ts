// The Synapse management surface proven through the real production spine:
// real consumer -> real subc-core daemon -> supervised release ck-synapse.

import { createHash } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";

import { describe, expect, test } from "bun:test";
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
const SHORT_SCENARIO_TIMEOUT_MS = 180_000;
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

gatedDescribe("Synapse GPU-free catalog through real subc", BASE_DEPENDENCIES, () => {
  test("lists catalog entries and refuses unavailable embedding", async () => {
    const root = mkdtempSync(join(tmpdir(), "cke2e-synapse-catalog-"));
    let started: StartedSynapse | undefined;
    let completed = false;
    try {
      started = await startSynapse("synapse-catalog", root, {});
      const listed = resultOf(await rpc(started, "models.catalog"));
      expect(Array.isArray(listed.models)).toBe(true);
      expect(listed.models.length).toBeGreaterThan(0);
      for (const entry of listed.models as JsonObject[]) {
        expect(typeof entry.id).toBe("string");
        expect(entry.id.length).toBeGreaterThan(0);
        expect(entry.install_state).toBe("not_installed");
        expect(Array.isArray(entry.backends)).toBe(true);
      }
      // Real embedding needs a GPU host and is not covered by this GPU-free gate.
      // Synapse lib.rs:21093 exposes backend runnable status; lib.rs:22150-22169
      // checks availability before installation. Entries may have no backends
      // (lib.rs:21083-21095); only the default embed entry determines this request.
      const defaultEmbed = (listed.models as JsonObject[]).find((entry) => entry.task === "embed" && entry.default_for_task);
      expect(defaultEmbed).toBeDefined();
      const runnable = (defaultEmbed!.backends as JsonObject[]).some((backend) => backend.runnable === true);
      const missingModelCode = runnable ? "model_not_installed" : "backend_unavailable";
      console.error(`[synapse-flow] ${process.platform} default embed contract: ${missingModelCode} (runnable=${runnable})`);
      const query = resultOf(await rpc(started, "embed.query", { text: "uninstalled catalog model" }, 5_000));
      expect(query.error).toMatchObject({ code: missingModelCode, class: "permanent" });
      expect(query.error.code).not.toBe("model_loading");
      expect(query.state).not.toBe("model_loading");
      const refused = rpc(started, "model.load", {
        source: "file",
        path: pathToFileURL(root).href,
        files: { model: "model.onnx", tokenizer: "tokenizer.json" },
        engine: "ort",
        task: "embed",
        model_id: "retired-ort",
        request_key: "retired-ort-load",
      });
      await expect(refused).rejects.toMatchObject({
        code: "invalid_request",
        message: "engine 'ort' is not an owned embed/rerank engine",
      });
      completed = true;
    } finally {
      await stopSynapse(started);
      if (completed) rmSync(root, { recursive: true, force: true });
      else console.error(`Synapse catalog failure specimen retained at ${root}`);
    }
  }, SHORT_SCENARIO_TIMEOUT_MS);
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
