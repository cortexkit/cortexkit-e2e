// The Synapse management surface proven through the real production spine:
// real consumer -> real subc-core daemon -> supervised release ck-synapse.

import { createHash } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { describe, expect, test } from "bun:test";
import { SubcClient } from "@cortexkit/subc-client";

import { binExists, synapseBin, synapseLlamaWorkerBin } from "../src/bin.js";
import { Rig, subcCoreBin } from "../src/rig.js";
import { routeOpenWithRetry } from "../src/route.js";
import { settleCleanup } from './helpers/cleanup.js';

const TOKENIZER_SHA256 = "da0e79933b9ed51798a3ae27893d3c5fa4a201126cef75586296df9b4d2c62a0";
const DECODE_SHA256 = "9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031";

const ONNX_SNAPSHOT =
  process.env.SYNAPSE_MINILM_ONNX_SNAPSHOT ?? join(homedir(), ".cache/huggingface/hub/models--Qdrant--all-MiniLM-L6-v2-onnx/snapshots/manual");
const DECODE_SNAPSHOT =
  process.env.SYNAPSE_DECODE_GGUF_SNAPSHOT ??
  join(homedir(), ".cache/huggingface/hub/models--Qwen--Qwen3-0.6B-GGUF/snapshots", "23749fefcc72300e3a2ad315e1317431b06b590a");
const ARTIFACT_CACHE_ROOT = process.env.CKE2E_ARTIFACT_CACHE ?? join(homedir(), ".cache/cortexkit-e2e/artifacts");
const TOKENIZER_CACHE_DIR = join(ARTIFACT_CACHE_ROOT, "synapse", "minilm-tokenizer", TOKENIZER_SHA256);
const DECODE_CACHE_DIR = join(ARTIFACT_CACHE_ROOT, "synapse", "qwen3-decode-gguf", DECODE_SHA256);
const STAGED_TOKENIZER = join(TOKENIZER_CACHE_DIR, "tokenizer.json");
const STAGED_DECODE = join(DECODE_CACHE_DIR, "Qwen3-0.6B-Q8_0.gguf");

const SYNAPSE_BIN = synapseBin();
const LLAMA_WORKER_BIN = synapseLlamaWorkerBin();
const SUBC_CORE_BIN = subcCoreBin();
type Dependency = readonly [name: string, path: string, present: boolean];

const ONNX_TOKENIZER_SOURCE = join(ONNX_SNAPSHOT, "tokenizer.json");
const DECODE_SOURCE = join(DECODE_SNAPSHOT, "Qwen3-0.6B-Q8_0.gguf");
const BASE_DEPENDENCIES: Dependency[] = [
  ["ck-synapse", SYNAPSE_BIN, binExists(SYNAPSE_BIN)],
  ["ck-subc", SUBC_CORE_BIN, binExists(SUBC_CORE_BIN)],
];
const TOKENIZER_DEPENDENCIES: Dependency[] = [
  ["MiniLM tokenizer", `${STAGED_TOKENIZER} or ${ONNX_TOKENIZER_SOURCE}`, existsSync(STAGED_TOKENIZER) || existsSync(ONNX_TOKENIZER_SOURCE)],
];
const DECODE_DEPENDENCIES: Dependency[] = [
  ["ck-synapse-worker-llama", LLAMA_WORKER_BIN, binExists(LLAMA_WORKER_BIN)],
  ["Qwen3 generation GGUF", `${STAGED_DECODE} or ${DECODE_SOURCE}`, existsSync(STAGED_DECODE) || existsSync(DECODE_SOURCE)],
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
          // Keep llama fixture execution on CPU even on a developer Mac.
          GGML_METAL_DEVICES: "0",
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

async function generateAfterLoad(started: StartedSynapse, params: JsonObject): Promise<JsonObject> {
  const deadline = Date.now() + 180_000;
  let lastResult: JsonObject | undefined;
  // Preloaded free-form models load lazily; retry only loading, never inference failures.
  while (Date.now() < deadline) {
    lastResult = resultOf(await rpc(started, "microllm.oneshot", params, 60_000));
    if (lastResult.error?.code !== "model_loading") return lastResult;
    await Bun.sleep(100);
  }
  throw pollingError(started, "generation model did not finish loading", lastResult);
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

gatedDescribe("Synapse llama quarantine through real subc", [...BASE_DEPENDENCIES, ...TOKENIZER_DEPENDENCIES, ...DECODE_DEPENDENCIES], () => {
  test("worker crashes exhaust one llama budget while a separate llama worker still generates tokens", async () => {
    stageArtifact(ONNX_TOKENIZER_SOURCE, STAGED_TOKENIZER, TOKENIZER_SHA256);
    stageArtifact(DECODE_SOURCE, STAGED_DECODE, DECODE_SHA256);
    const root = mkdtempSync(join(tmpdir(), "cke2e-synapse-crash-"));
    const workerRuntimeDir = join(tmpdir(), `synw-${process.pid}-${Date.now().toString(36)}`);
    const wrapper = join(root, "ck-synapse-worker-llama-abort.sh");
    // The real worker accepts LOAD, then --test-abort kills it on generation.
    writeFileSync(wrapper, `#!/bin/sh\nexec ${shellQuote(LLAMA_WORKER_BIN)} "$@" --test-abort\n`);
    chmodSync(wrapper, 0o755);
    let started: StartedSynapse | undefined;
    let completed = false;
    let stopped = false;
    try {
      const lane = {
        engine: "llama",
        task: "generate",
        model_path: STAGED_DECODE,
        tokenizer_path: STAGED_TOKENIZER,
        worker_runtime_dir: workerRuntimeDir,
        max_tokens: 512,
        format: "gguf",
        quant: "q8_0",
      };
      started = await startSynapse("synapse-crash", root, {
        preload_models: [
          { ...lane, model_id: "qwen-survivor", worker_bin: LLAMA_WORKER_BIN },
          { ...lane, model_id: "qwen-crashing", worker_bin: wrapper },
        ],
        inline: {
          max_items: 8,
          max_tokens: 256,
          byte_budget: 1_048_576,
          max_queue_ms: 250,
          deadline_ms: 30_000,
          estimated_execution_ms: 50,
          max_concurrent_workers: 2,
        },
      });
      const generationParams = { model: "qwen-survivor", prompt: "hello", max_tokens: 4 };
      const before = await generateAfterLoad(started, generationParams);
      expect(before.error, JSON.stringify(before)).toBeUndefined();
      expect(before.n_gen).toBeGreaterThan(0);
      expect(before.generated_token_ids).toHaveLength(before.n_gen);

      // The default worker-host budget allows two crashes in sixty seconds; the third request
      // finds the lane quarantined. That refusal is the quarantine check now: Synapse removed
      // the probe.report readout this test used to read it from, with no replacement readout.
      // Synapse is changing that refusal from permanent `probe_required` to transient
      // `engine_crashed` carrying `details.quarantined` and the cool-down's `retry_after_ms`.
      // Both forms are accepted while installed Synapse builds still send the permanent one;
      // once every build this suite runs sends the transient form, drop the other branch.
      for (let attempt = 0; attempt < 3; attempt++) {
        const crashed = await generateAfterLoad(started, {
          model: "qwen-crashing", prompt: "hello", max_tokens: 1,
        });
        if (attempt < 2) {
          expect(crashed.error, JSON.stringify(crashed)).toMatchObject({ code: "engine_crashed", class: "transient" });
        } else if (crashed.error?.code === "probe_required") {
          expect(crashed.error, JSON.stringify(crashed)).toMatchObject({ class: "permanent" });
          expect(crashed.error.message).toContain("quarantined");
        } else {
          expect(crashed.error, JSON.stringify(crashed)).toMatchObject({
            code: "engine_crashed", class: "transient", details: { quarantined: true },
          });
          expect(typeof crashed.error.retry_after_ms, JSON.stringify(crashed)).toBe("number");
        }
      }

      // Distinct model ids create distinct worker processes; prove the sibling still serves.
      const after = await generateAfterLoad(started, generationParams);
      expect(after.error, JSON.stringify(after)).toBeUndefined();
      expect(after.n_gen).toBeGreaterThan(0);
      expect(after.generated_token_ids).toHaveLength(after.n_gen);
      expect(after.generated_token_ids.every((token: unknown) => Number.isInteger(token) && Number(token) >= 0)).toBe(true);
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
