// The Synapse management surface proven through the real production spine:
// real consumer -> real subc-core daemon -> supervised release ck-synapse.

import { createHash } from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { SubcClient } from "@cortexkit/subc-client";

import { binExists, synapseBin, synapseLlamaWorkerBin } from "../src/bin.js";
import { Rig, subcCoreBin } from "../src/rig.js";
import { routeOpenWithRetry } from "../src/route.js";

const MODEL_SHA256 = "bbd7b466f6d58e646fdc2bd5fd67b2f5e93c0b687011bd4548c420f7bd46f0c5";
const TOKENIZER_SHA256 = "da0e79933b9ed51798a3ae27893d3c5fa4a201126cef75586296df9b4d2c62a0";
const GGUF_SHA256 = "797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662";

const ONNX_SNAPSHOT =
  process.env.SYNAPSE_MINILM_ONNX_SNAPSHOT ??
  join(homedir(), ".cache/huggingface/hub/models--Qdrant--all-MiniLM-L6-v2-onnx/snapshots/manual");
const GGUF_SNAPSHOT =
  process.env.SYNAPSE_MINILM_GGUF_SNAPSHOT ??
  join(
    homedir(),
    ".cache/huggingface/hub/models--second-state--All-MiniLM-L6-v2-Embedding-GGUF/snapshots",
    "544f204f2eaa2d71361ffc74d6df7170285b286a",
  );
const ARTIFACT_CACHE_ROOT =
  process.env.CKE2E_ARTIFACT_CACHE ?? join(homedir(), ".cache/cortexkit-e2e/artifacts");
const ONNX_CACHE_DIR = join(ARTIFACT_CACHE_ROOT, "synapse", "minilm-onnx", MODEL_SHA256);
const GGUF_CACHE_DIR = join(ARTIFACT_CACHE_ROOT, "synapse", "minilm-gguf", GGUF_SHA256);
const STAGED_MODEL = join(ONNX_CACHE_DIR, "model.onnx");
const STAGED_TOKENIZER = join(ONNX_CACHE_DIR, "tokenizer.json");
const STAGED_GGUF = join(GGUF_CACHE_DIR, "all-MiniLM-L6-v2-ggml-model-f16.gguf");

const SYNAPSE_BIN = synapseBin();
const LLAMA_WORKER_BIN = synapseLlamaWorkerBin();
const SUBC_CORE_BIN = subcCoreBin();
const dependencies: Array<[string, string, boolean]> = [
  ["ck-synapse", SYNAPSE_BIN, binExists(SYNAPSE_BIN)],
  ["ck-synapse-worker-llama", LLAMA_WORKER_BIN, binExists(LLAMA_WORKER_BIN)],
  ["subc-core", SUBC_CORE_BIN, binExists(SUBC_CORE_BIN)],
  [
    "MiniLM ONNX",
    join(ONNX_SNAPSHOT, "model.onnx"),
    existsSync(STAGED_MODEL) || existsSync(join(ONNX_SNAPSHOT, "model.onnx")),
  ],
  [
    "MiniLM tokenizer",
    join(ONNX_SNAPSHOT, "tokenizer.json"),
    existsSync(STAGED_TOKENIZER) || existsSync(join(ONNX_SNAPSHOT, "tokenizer.json")),
  ],
  [
    "MiniLM GGUF",
    join(GGUF_SNAPSHOT, "all-MiniLM-L6-v2-ggml-model-f16.gguf"),
    existsSync(STAGED_GGUF) || existsSync(join(GGUF_SNAPSHOT, "all-MiniLM-L6-v2-ggml-model-f16.gguf")),
  ],
];
const missing = dependencies.filter(([, , present]) => !present);
const requireDependencies =
  !!process.env.CKE2E_REQUIRE_BINS || process.env.CI === "true" || process.env.CI === "1";
if (missing.length > 0 && requireDependencies) {
  throw new Error(
    `[synapse-flow] required dependencies missing: ${missing.map(([name, path]) => `${name} @ ${path}`).join(", ")}. ` +
      "Build Synapse release binaries and provide the pinned MiniLM snapshots.",
  );
}
const available = missing.length === 0;
if (!available) {
  // eslint-disable-next-line no-console
  console.warn(`[synapse-flow] skipping locally: missing ${missing.map(([name]) => name).join(", ")}`);
}

interface Fixtures {
  model: string;
  tokenizer: string;
  gguf: string;
}

interface StartedSynapse {
  rig: Rig;
  client: SubcClient;
  routeChannel: number;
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

function stageFixtures(): Fixtures {
  stageArtifact(join(ONNX_SNAPSHOT, "model.onnx"), STAGED_MODEL, MODEL_SHA256);
  stageArtifact(join(ONNX_SNAPSHOT, "tokenizer.json"), STAGED_TOKENIZER, TOKENIZER_SHA256);
  stageArtifact(
    join(GGUF_SNAPSHOT, "all-MiniLM-L6-v2-ggml-model-f16.gguf"),
    STAGED_GGUF,
    GGUF_SHA256,
  );
  return { model: STAGED_MODEL, tokenizer: STAGED_TOKENIZER, gguf: STAGED_GGUF };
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
  try {
    const client = await SubcClient.connect({ connectionFile: rig.connectionFile });
    const routeChannel = await routeOpenWithRetry(
      client,
      { kind: "management_surface", module_id: "synapse" },
      { project_root: root, harness: "cortexkit-e2e", session: tag },
    );
    return { rig, client, routeChannel };
  } catch (error) {
    rig.stop();
    throw error;
  }
}

function stopSynapse(started: StartedSynapse | undefined): void {
  started?.client.close();
  started?.rig.stop();
}

async function rpc(
  started: StartedSynapse,
  method: string,
  params: JsonObject = {},
): Promise<JsonObject> {
  return (await started.client.request(started.routeChannel, { method, params })) as JsonObject;
}

function resultOf(body: JsonObject): JsonObject {
  const result = body.result;
  if (!result || typeof result !== "object" || Array.isArray(result)) {
    throw new Error(`expected Synapse result object, got ${JSON.stringify(body)}`);
  }
  return result;
}

async function waitForModelReady(started: StartedSynapse, jobId: string): Promise<JsonObject> {
  const deadline = Date.now() + 180_000;
  while (Date.now() < deadline) {
    const result = resultOf(await rpc(started, "model.status", { job_id: jobId }));
    if (result.state === "ready") return result;
    if (result.state === "failed") throw new Error(`model.load failed: ${JSON.stringify(result)}`);
    await Bun.sleep(100);
  }
  throw new Error(`model.load ${jobId} did not reach ready within 180s`);
}

async function waitForProbe(started: StartedSynapse, jobId: string): Promise<JsonObject> {
  const deadline = Date.now() + 180_000;
  while (Date.now() < deadline) {
    const result = resultOf(await rpc(started, "probe.status", { job_id: jobId }));
    if (result.state === "done") return result;
    if (result.state === "failed_transient" || result.state === "failed_permanent") {
      throw new Error(`probe failed: ${JSON.stringify(result)}`);
    }
    await Bun.sleep(100);
  }
  throw new Error(`probe ${jobId} did not finish within 180s`);
}

async function probeModels(
  started: StartedSynapse,
  requestKey: string,
  models: string[],
): Promise<JsonObject> {
  const accepted = resultOf(await rpc(started, "probe.start", { request_key: requestKey, models }));
  expect(typeof accepted.job_id).toBe("string");
  return waitForProbe(started, accepted.job_id as string);
}

async function waitForEmbedPage(started: StartedSynapse, jobId: string, page = 0): Promise<JsonObject> {
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    const result = resultOf(await rpc(started, "embed.result", { job_id: jobId, page }));
    if (result.state === "done") return result;
    if (result.state === "failed_transient" || result.state === "failed_permanent") {
      throw new Error(`embed.batch failed: ${JSON.stringify(result)}`);
    }
    await Bun.sleep(100);
  }
  throw new Error(`embed.batch ${jobId} did not finish within 30s`);
}

function assertEnvelope(result: JsonObject, engine: string): void {
  expect(typeof result.fingerprint).toBe("string");
  expect((result.fingerprint as string).length).toBeGreaterThan(0);
  expect(Number.isInteger(result.table_epoch)).toBe(true);
  expect(Number.isInteger(result.module_generation)).toBe(true);
  expect((result.provenance as JsonObject).engine).toMatchObject({ engine });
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

describe.if(available)("Synapse flow through real subc", () => {
  let fixtures: Fixtures;
  let mainRoot: string;
  let main: StartedSynapse;

  beforeAll(async () => {
    fixtures = stageFixtures();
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
  }, 60_000);

  afterAll(() => {
    stopSynapse(main);
    if (mainRoot) rmSync(mainRoot, { recursive: true, force: true });
  });

  test("boots, loads, certifies, embeds inline and by idempotent job", async () => {
    const catalog = await main.client.catalogList();
    const registered = catalog.find((entry) => entry.module_id === "synapse");
    expect(registered).toBeDefined();
    expect((registered!.roles as Array<{ role: string }>).some((role) => role.role === "management_surface")).toBe(
      true,
    );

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
    const ingestMeta = JSON.parse(
      readFileSync(join(mainRoot, "model-cache", "meta", `${MODEL_SHA256}.json`), "utf8"),
    ) as JsonObject;
    expect(ingestMeta.digest).toBe(`sha256:${MODEL_SHA256}`);
    expect(readFileSync(`${fixtures.model}.sha256`, "utf8").trim()).toBe(ingestMeta.digest);
    expect(readFileSync(`${fixtures.tokenizer}.sha256`, "utf8").trim()).toBe(
      `sha256:${TOKENIZER_SHA256}`,
    );

    const probe = await probeModels(main, "synapse-flow-probe", [ready.model_id as string]);
    const probeLane = (probe.lanes as JsonObject[]).find((lane) => lane.model_id === ready.model_id);
    expect(probeLane).toMatchObject({ status: "certified" });

    const report = resultOf(await rpc(main, "probe.report"));
    const reportLane = (report.lanes as JsonObject[]).find((lane) => lane.model_id === ready.model_id);
    expect(reportLane).toMatchObject({ certified: true, blocking_reason: null });
    expect(reportLane!.certification).toMatchObject({ assurance_class: "measured", stale: false });
    expect((report.knob_assignments as JsonObject[]).some((row) => row.model_id === ready.model_id)).toBe(true);

    const queryText = "the quick brown fox crosses the Synapse wire";
    const query = resultOf(
      await rpc(main, "embed.query", { model: ready.model_id, id: "query-0", text: queryText }),
    );
    assertEnvelope(query, "ort");
    expect(query.dims).toBe(384);

    const items = [
      { id: "batch-0", text: "first durable embedding" },
      { id: "batch-1", text: "second durable embedding" },
      { id: "batch-2", text: "third durable embedding" },
    ];
    const batchParams = { model: ready.model_id, request_key: "synapse-flow-batch", items };
    const batch = resultOf(await rpc(main, "embed.batch", batchParams));
    expect(typeof batch.job_id).toBe("string");
    expect(["queued", "running", "done"]).toContain(batch.state);
    const duplicate = resultOf(await rpc(main, "embed.batch", batchParams));
    expect(duplicate.job_id).toBe(batch.job_id);

    const firstPage = await waitForEmbedPage(main, batch.job_id as string);
    expect(firstPage.state).toBe("done");
    expect(firstPage.pages_available).toBe(firstPage.page_count);
    const pages = [firstPage];
    for (let page = 1; page < (firstPage.page_count as number); page++) {
      pages.push(resultOf(await rpc(main, "embed.result", { job_id: batch.job_id, page })));
    }
    const textsById = new Map(items.map((item) => [item.id, item.text]));
    const returnedIds: string[] = [];
    for (const page of pages) {
      expect(page.state).toBe("done");
      assertEnvelope(page, "ort");
      returnedIds.push(...(page.vectors as JsonObject[]).map((vector) => vector.id as string));
    }
    expect(returnedIds).toEqual(items.map((item) => item.id));

    // The shipped fixtures are embedding-only, so these surfaces must reject with a typed
    // model/task error rather than pretending to exercise rerank or generation inference.
    const rerank = resultOf(
      await rpc(main, "rerank.score", {
        model: ready.model_id,
        query: "best candidate",
        candidates: ["candidate one", "candidate two"],
      }),
    );
    expect(rerank.error).toMatchObject({ code: "artifact_invalid", class: "permanent" });
    const microllm = resultOf(
      await rpc(main, "microllm.oneshot", {
        model: ready.model_id,
        prompt: "Answer yes or no",
        max_tokens: 4,
      }),
    );
    expect(microllm.error).toMatchObject({ code: "artifact_invalid", class: "permanent" });

    assertContentHashes(query, new Map([["query-0", queryText]]));
    for (const page of pages) assertContentHashes(page, textsById);
  }, 240_000);

  test("worker crashes exhaust the llama budget without affecting ORT", async () => {
    const root = mkdtempSync(join(tmpdir(), "cke2e-synapse-crash-"));
    const workerRuntimeDir = join(tmpdir(), `synw-${process.pid}-${Date.now().toString(36)}`);
    const wrapper = join(root, "ck-synapse-worker-llama-abort.sh");
    writeFileSync(wrapper, `#!/bin/sh\nexec ${shellQuote(LLAMA_WORKER_BIN)} "$@" --test-abort\n`);
    chmodSync(wrapper, 0o755);
    let started: StartedSynapse | undefined;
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
            model_path: fixtures.gguf,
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
        jobs: { execution_ttl_ms: 300_000, result_page_bytes: 262_144, bulk_quantum_tokens: 65_536 },
      });
      const ortProbe = await probeModels(started, "synapse-crash-ort", ["minilm-ort"]);
      expect(ortProbe.lanes).toMatchObject([{ model_id: "minilm-ort", status: "certified" }]);

      for (let attempt = 0; attempt < 3; attempt++) {
        const ortId = `ort-${attempt}`;
        const ortText = `ORT remains isolated during llama crash ${attempt}`;
        const ort = resultOf(
          await rpc(started, "embed.query", {
            model: "minilm-ort",
            id: ortId,
            text: ortText,
          }),
        );
        expect(ort.dims).toBe(384);
        assertContentHashes(ort, new Map([[ortId, ortText]]));
        const crashProbe = await probeModels(started, `synapse-crash-llama-${attempt}`, ["minilm-llama"]);
        const lane = (crashProbe.lanes as JsonObject[])[0]!;
        expect(lane.status).toBe("uncertified");
        if (attempt < 2) {
          expect(lane.error).toMatchObject({ code: "engine_crashed" });
        } else {
          expect(lane.error).toMatchObject({ code: "probe_required" });
          expect((lane.error as JsonObject).message).toContain("quarantined");
        }
      }

      const report = resultOf(await rpc(started, "probe.report"));
      const llamaLane = (report.lanes as JsonObject[]).find((lane) => lane.model_id === "minilm-llama")!;
      const worker = llamaLane.worker as JsonObject;
      expect(worker.degraded).toBe(true);
      expect(worker.quarantined_models as number).toBeGreaterThanOrEqual(1);
      const ortAfterText = "ORT still answers after llama quarantine";
      const ortAfter = resultOf(
        await rpc(started, "embed.query", {
          model: "minilm-ort",
          text: ortAfterText,
        }),
      );
      expect(ortAfter.dims).toBe(384);
      assertContentHashes(ortAfter, new Map([["query", ortAfterText]]));
    } finally {
      stopSynapse(started);
      rmSync(root, { recursive: true, force: true });
      rmSync(workerRuntimeDir, { recursive: true, force: true });
    }
  }, 300_000);

  test("a second module instance refuses the same singleton lease", async () => {
    const root = mkdtempSync(join(tmpdir(), "cke2e-synapse-singleton-"));
    let started: StartedSynapse | undefined;
    try {
      started = await startSynapse("synapse-singleton", root, {});
      const second = Bun.spawn([SYNAPSE_BIN, "--subc", started.rig.connectionFile], {
        env: {
          ...process.env,
          SUBC_MODULE_ID: "synapse",
          CORTEXKIT_LEASE_ROOT: join(root, "leases"),
          SYNAPSE_CONFIG_PATH: join(root, "synapse.jsonc"),
        },
        stdout: "ignore",
        stderr: "pipe",
      });
      const timeout = setTimeout(() => second.kill(), 5_000);
      const [exitCode, stderr] = await Promise.all([second.exited, new Response(second.stderr).text()]);
      clearTimeout(timeout);
      expect(exitCode).toBe(1);
      expect(stderr).toContain("synapse singleton lease held");
      expect(stderr).toContain("module=synapse, scope=singleton");
    } finally {
      stopSynapse(started);
      rmSync(root, { recursive: true, force: true });
    }
  }, 30_000);
});
