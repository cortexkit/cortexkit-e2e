// Progress is not registration: observe the fact from our supervised Broca run
// in Astrocyte's durable store without sending Astrocyte any request.
// Ingestion and pricing are independent assertions about the same produced run.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { LLMock } from "@copilotkit/aimock";
import {
  SubcClient, SubcSocket, authenticateClient, readConnectionFile,
  buildFrame, buildFlags, encodeFrame, FrameType, Priority,
} from "@cortexkit/subc-client";
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { astrocyteBin, binExists, brocaContract, ckAuthBin, claustrumBin, fusiformBin, striatumBin } from "../src/bin.js";
import { Rig, subcCoreBin, RIG_STOP_TIMEOUT_MS } from "../src/rig.js";
import { unwrapRunnerResult } from "../src/chaos/runner-wire.js";
import { settleCleanup } from "./helpers/cleanup.js";
import { ensureFusiformStore, seedFusiformStore, WARM_STORE_HOOK_TIMEOUT_MS } from "./helpers/fusiform-store.js";

const ASTROCYTE_BIN = astrocyteBin();
const BROCA = brocaContract();
const FUSIFORM_BIN = fusiformBin();
const CLAUSTRUM_BIN = claustrumBin();
const CK_AUTH_BIN = ckAuthBin();
const STRIATUM_BIN = striatumBin();
const dependencies = [
  ["ck-astrocyte", ASTROCYTE_BIN],
  ["ck-broca", BROCA.moduleBin],
  ["ck-fusiform", FUSIFORM_BIN],
  ["ck-claustrum", CLAUSTRUM_BIN],
  ["ck-auth", CK_AUTH_BIN],
  ["ck-striatum", STRIATUM_BIN],
  ["ck-subc", subcCoreBin()],
] as const;

// Broca gets its OpenAI key from the credentials vault, the only source production uses.
// The rig runs its own claustrum on a vault seeded in the rig's own data home, so nothing
// touches the operator's real vault. Recipe from broca's own real-daemon test
// (crates/broca-module-serve/tests/it/single_turn_module_e2e.rs, seed_vault_credential and
// the claustrum module config).
// Broca sends a key only to a host its vault record lists (since broca 0.4.69), and the
// vault's built-in `openai` service lists only api.openai.com and can't be overridden. So the
// rig registers its own service for the fake provider on loopback, serving the `openai`
// provider id that routing matches on, and stores the fake key under it.
const TEST_SERVICE = "e2e-openai";
const CREDENTIAL_ID = `apikey:${TEST_SERVICE}`;
// Broca encrypts its session storage by default (since broca 0.4.42) with a key it reads
// from the vault and never generates: 32 random bytes as 64 lowercase hex characters under
// this id (broca.jsonc `session_storage.deployment_key_id`, default 1). Until the read
// succeeds every new session is refused `key_unavailable`. The rig seeds one, as an
// operator would, so it runs broca's production default rather than plain storage.
const DEPLOYMENT_KEY_ID = "opaque:broca-deployment:1";

function seedRigVault(vaultDir: string, keyPath: string): void {
  mkdirSync(vaultDir, { recursive: true });
  // ck-auth takes a credential only from a file or a hidden prompt, never from argv,
  // so the fake key goes in a file inside the rig's own data home.
  const payloadFile = join(vaultDir, "e2e-payload");
  writeFileSync(payloadFile, "e2e-not-a-real-key", { mode: 0o600 });
  const deploymentKeyFile = join(vaultDir, "e2e-deployment-key");
  writeFileSync(deploymentKeyFile, randomBytes(32).toString("hex"), { mode: 0o600 });
  const steps: string[][] = [
    ["bootstrap"],
    ["provider", "set", "--service", TEST_SERVICE, "--host", "127.0.0.1", "--auth-header", "authorization",
      "--auth-scheme", "bearer", "--provider-id", "openai", "--category", "llm-provider"],
    ["put", "--id", CREDENTIAL_ID, "--payload-file", payloadFile],
    ["put", "--id", DEPLOYMENT_KEY_ID, "--payload-file", deploymentKeyFile],
    // Broca reads credentials by grant as its supervised principal, never by handle.
    ["grant", "--principal", "reserved:broca", "--selector-kind", "exact", "--selector", CREDENTIAL_ID, "--operation", "read"],
    ["grant", "--principal", "reserved:broca", "--selector-kind", "exact", "--selector", DEPLOYMENT_KEY_ID, "--operation", "read"],
    // Routing chooses the account for every Broca run (since broca 0.4.30) from the vault's
    // credential listing, which is metadata only and never the key.
    ["grant", "--principal", "reserved:striatum", "--selector-kind", "category", "--selector", "llm-provider", "--operation", "list"],
  ];
  for (const step of steps) {
    const run = spawnSync(CK_AUTH_BIN, ["--data-dir", vaultDir, "--key-path", keyPath, ...step], { encoding: "utf8", env: process.env });
    if (run.status !== 0) {
      throw new Error(`ck-auth ${step[0]} failed (${run.error?.message ?? `exit ${run.status}`}): ${run.stderr}`);
    }
  }
}
const missing = dependencies.filter(([, path]) => !binExists(path));
const requireDependencies = !!process.env.CKE2E_REQUIRE_BINS || process.env.CI === "true" || process.env.CI === "1";

function gated(body: () => void): void {
  const title = "Astrocyte autonomous progress";
  if (missing.length === 0) {
    describe(title, body);
    return;
  }
  const details = missing.map(([name, path]) => `${name} @ ${path}`).join(", ");
  if (requireDependencies) {
    describe(title, () => {
      test("required dependencies are available", () => {
        throw new Error(`[astrocyte-progress] required dependencies missing: ${details}. ` +
          "Build astrocyte-module, broca-module-serve, fusiform-module and subc-core with cargo build --locked --bins.");
      });
    });
    return;
  }
  console.warn(`[astrocyte-progress] skipping locally: ${details}`);
  describe.skip(title, body);
}

type Catalog = { models: Record<string, Record<string, unknown>> };
const MODEL = { provider: "openai", model: "gpt-4o-mini" };
const MODEL_KEY = `${MODEL.provider}/${MODEL.model}`;
const pause = () => new Promise((resolve) => setTimeout(resolve, 100));

// Broca fetches Fusiform's catalog at start and, while Fusiform isn't answering yet, retries
// with a doubling delay from 5 s (CATALOG_RETRY_FIRST in broca-module-serve's
// catalog_refresh.rs). On a slow runner where Fusiform registers late, the fetch that
// succeeds can come a few minutes after start, so this wait covers several retries.
const BROCA_CATALOG_WAIT_MS = 180_000;

// Broca's facts usually reach Astrocyte within seconds, but the pass that is sure to pick up
// and price them runs every 30 s, and settings can't shorten it (PRODUCTION_POLL_INTERVAL_SECS
// in astrocyte-module's config.rs). Waits on Astrocyte's own work cover several passes.
const ASTROCYTE_POLL_WAIT_MS = 120_000;

async function eventually(label: string, check: () => boolean | Promise<boolean>, timeoutMs = 30_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let detail = "condition remained false";
  do {
    try {
      if (await check()) return;
    } catch (error) {
      detail = String(error);
    }
    await pause();
  } while (Date.now() < deadline);
  throw new Error(`${label}: timed out after ${timeoutMs}ms; ${detail}`);
}

gated(() => {
  let mock: LLMock;
  let baseUrl: string;
  let home: string;
  let rig: Rig | undefined;
  let starting: Promise<Rig> | undefined;
  let configurationChecked = false;
  let client: SubcClient | undefined;
  let store: Database | undefined;
  let runId: string | undefined;
  let producing: Promise<string> | undefined;

  beforeAll(async () => {
    expect(process.env.BROCA_PROVIDER_BASE_URL, "production-shaped billing requires BROCA_PROVIDER_BASE_URL to be absent").toBeUndefined();
    home = mkdtempSync(join(tmpdir(), "cke2e-astrocyte-home-"));
    mock = new LLMock({ port: 0, logLevel: "silent" });
    // No tool calls are needed for metering; aimock is the only fake peer. The usage is
    // explicit because aimock reports zero tokens unless told otherwise, and a zero-token
    // fact can't show that Astrocyte priced anything. aimock maps these field names onto
    // whichever request format broca uses.
    mock.on({ hasToolResult: false }, { content: "Astrocyte progress witness.", usage: { input_tokens: 120, output_tokens: 30 } });
    baseUrl = `${await mock.start()}/v1`;
    await ensureFusiformStore(FUSIFORM_BIN);
  }, WARM_STORE_HOOK_TIMEOUT_MS);

  function ensureRig(): Promise<Rig> {
    return starting ??= Rig.start({
      tag: "astrocyte-progress",
      modules: [
        { moduleId: "astrocyte", program: ASTROCYTE_BIN },
        {
          moduleId: "claustrum",
          program: CLAUSTRUM_BIN,
          reserved: true,
          // The master key sits outside the vault's data dir: claustrum refuses a key stored
          // beside the ciphertext it protects.
          env: () => ({ CK_MASTER_KEY_PATH: join(home, "vault-master.key") }),
        },
        {
          moduleId: "broca",
          program: BROCA.moduleBin,
          // Astrocyte reads broca's usage straight from broca's run index at
          // <data home>/cortexkit/broca/run-index.db. Broca writes that index under
          // BROCA_STATE_ROOT; without it, broca uses a directory beside the connection file,
          // which Astrocyte never reads. Production sets BROCA_STATE_ROOT to exactly that
          // data-home path in subc.jsonc, so the rig does too.
          env: ({ dataHome }) => ({
            HOME: home,
            BROCA_CREDENTIAL_VAULT_MODULE_ID: "claustrum",
            BROCA_STATE_ROOT: join(dataHome, "cortexkit", "broca"),
          }),
        },
        { moduleId: "fusiform", program: FUSIFORM_BIN },
        // Since broca 0.4.30 every run asks routing for its account at run start, and with no
        // routing module reachable Broca refuses the send (`routing_unavailable`); there is
        // deliberately no fallback that skips routing's policy.
        { moduleId: "striatum", program: STRIATUM_BIN, reserved: true },
      ],
      beforeStart: ({ configHome, dataHome }) => {
        mkdirSync(join(configHome, "cortexkit"), { recursive: true });
        seedFusiformStore(FUSIFORM_BIN, dataHome);
        // subc gives each module its store under <data home>/cortexkit/<module id>, so the
        // vault must be seeded there for the supervised claustrum to find it.
        seedRigVault(join(dataHome, "cortexkit", "claustrum"), join(home, "vault-master.key"));
        // Redirect OpenAI HTTP requests to aimock without replacing the catalog
        // provider or API-key auth. BROCA_PROVIDER_BASE_URL would disable billing.
        writeFileSync(join(configHome, "cortexkit", "broca.jsonc"), JSON.stringify({ providers: { openai: { base_url: baseUrl } } }));
        const configPath = join(configHome, "cortexkit", "astrocyte.jsonc");
        // Astrocyte's settings file is closed (`Settings` in crates/astrocyte-module/src/
        // config.rs): it rejects unknown members, and every member is optional. When
        // --check-config rejects this seed, re-derive it from that struct.
        // Astrocyte reaches Fusiform and Insula over its own daemon connection, and takes
        // pricing rules and plan facts from Fusiform and the vault rather than from settings;
        // broca is read from its store file.
        const bytes = JSON.stringify({
          // Every producer on, as in Astrocyte's docs/prod-config/astrocyte-v2.jsonc. BROCA
          // must stay enabled: this suite asserts the drain picks up the run broca produced.
          harness_ingest: { enabled: true, exclude: [] },
        });
        writeFileSync(configPath, bytes);
        // --check-config intentionally accepts an absent file as empty config.
        // The byte guard proves seeding; the production decoder proves validity.
        expect(existsSync(configPath), "configuration seed file is absent").toBe(true);
        expect(readFileSync(configPath, "utf8"), "configuration seed bytes differ").toBe(bytes);
        const checked = spawnSync(ASTROCYTE_BIN, ["--check-config", configPath], { encoding: "utf8", timeout: 10_000 });
        expect(checked.status, `astrocyte --check-config rejected configuration: ${checked.stderr} ${checked.error ?? ""}`).toBe(0);
        expect(checked.stdout, "--check-config must decode bytes, not report intentional empty").toBe("");
        configurationChecked = true;
      },
    }).then((started) => {
      rig = started;
      expect(configurationChecked, "pre-start configuration callback did not run").toBe(true);
      return started;
    });
  }

  async function consumer(): Promise<SubcClient> {
    const started = await ensureRig();
    return client ??= await SubcClient.connect({
      connectionFile: started.connectionFile,
      identity: { project_root: started.dir, harness: "runner", session: "astrocyte-progress" },
    });
  }

  async function catalog(): Promise<Catalog> {
    const connected = await consumer();
    let result: Catalog | undefined;
    await eventually("fusiform catalog precondition (module and catalog must be reachable)", async () => {
      const modules = await connected.catalogList();
      expect(modules.map((entry) => entry.module_id), "fusiform is absent from daemon catalog").toContain("fusiform");
      const route = await connected.routeOpen({ kind: "tool_provider", module_id: "fusiform" }, {
        project_root: rig!.dir, harness: "runner", session: "astrocyte-catalog",
      });
      try {
        result = await connected.request(route, { name: "catalog.get", arguments: { provider_id: MODEL.provider } }) as Catalog;
        expect(Object.keys(result.models).length, "fusiform returned an empty catalog").toBeGreaterThan(0);
        return true;
      } finally {
        await connected.closeRoute(route);
      }
    });
    return result!;
  }

  async function ratePrecondition(): Promise<void> {
    const snapshot = await catalog();
    const model = snapshot.models[MODEL_KEY];
    expect(model, `rate precondition: ${MODEL_KEY} is absent from fusiform`).toBeDefined();
    for (const role of ["input", "output"]) {
      const rate = model![`rate.${role}`] as { state?: string; units?: number; currency?: string } | undefined;
      expect(rate?.state, `rate precondition: ${MODEL_KEY} rate.${role} is not priced: ${JSON.stringify(rate)}`).toBe("priced");
      expect(rate?.units, `rate precondition: ${MODEL_KEY} rate.${role} has no positive amount`).toBeGreaterThan(0);
      expect(rate?.currency, `rate precondition: ${MODEL_KEY} rate.${role} currency`).toBe("USD");
    }
  }

  /**
   * One supervisor operation on channel zero. The TS managed-call API opens data-plane routes;
   * supervisor.health_probe and supervisor.restart are relayed by the daemon's supervisor instead.
   */
  async function supervisorCall(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const started = await ensureRig();
    const connection = await readConnectionFile(started.connectionFile);
    const endpoint = connection.endpoints[0]!;
    const deadline = Date.now() + 5_000;
    const socket = await SubcSocket.connect(endpoint.host, endpoint.port, deadline);
    try {
      await authenticateClient(socket, connection, deadline);
      await socket.write(encodeFrame(buildFrame(
        FrameType.Request, buildFlags(false, Priority.Passive, false), 0, 0, 1n, Buffer.from(JSON.stringify(body)),
      )), deadline);
      const frame = await socket.readFrame(deadline, deadline);
      const reply = JSON.parse(Buffer.from(frame.body).toString()) as Record<string, unknown>;
      expect(frame.header.ty, `${String(body.op)} failed: ${JSON.stringify(reply)}`).toBe(FrameType.Response);
      expect(frame.header.corr).toBe(1n);
      return reply;
    } finally {
      socket.close();
    }
  }

  /**
   * Routing answers from state its background loops fill: the vault's credential listing and
   * Fusiform's catalog. Its first reads may run before claustrum and fusiform register, so it is
   * restarted once they have (as striatum's own real-daemon test does), then this waits for the
   * health metrics that show both loops reached their peers.
   */
  async function routingReadiness(): Promise<void> {
    const connected = await consumer();
    await eventually("claustrum, fusiform and striatum registered", async () => {
      const ids = (await connected.catalogList()).map((entry) => entry.module_id);
      return ["claustrum", "fusiform", "striatum"].every((id) => ids.includes(id));
    });
    const restarted = await supervisorCall({ op: "supervisor.restart", module_id: "striatum" });
    expect(restarted.applied, `striatum restart: ${JSON.stringify(restarted)}`).toBe(true);
    await eventually("routing readiness (credential listing and fusiform catalog reached)", async () => {
      const health = await supervisorCall({ op: "supervisor.health_probe", module_id: "striatum" });
      const metrics = health.metrics as {
        brocaReachability?: { lastReachedAtMs?: unknown };
        fusiformCatalog?: { reach?: unknown };
      } | undefined;
      expect(health.status, `striatum health: ${JSON.stringify(health)}`).toBe("ok");
      expect(typeof metrics?.brocaReachability?.lastReachedAtMs, `striatum credential listing: ${JSON.stringify(health)}`).toBe("number");
      expect(metrics?.fusiformCatalog?.reach, `striatum fusiform catalog: ${JSON.stringify(health)}`).toBe("reached");
      return true;
    });
  }

  async function admissionReadiness(): Promise<void> {
    await eventually("broca catalog admission readiness precondition", async () => {
      const reply = await supervisorCall({ op: "supervisor.health_probe", module_id: "broca" }) as {
        op: string; module_id: string;
        metrics?: { catalog_source?: string; catalog_age_ms?: number; catalog_refusals?: number };
      };
      expect(reply.op).toBe("supervisor.health_probe");
      expect(reply.module_id).toBe("broca");
      const metrics = reply.metrics;
        // This rig's data home started without any Broca state, so there is no saved
        // last-known-good catalog and source=fusiform can only mean this rig's own Fusiform.
        // Three refusals degrade health too slowly to prove admission alone.
        expect(metrics?.catalog_source, "broca readiness: catalog source").toBe("fusiform");
        expect(metrics?.catalog_age_ms, "broca readiness: catalog age must be nonnegative").toBeGreaterThanOrEqual(0);
      expect(metrics?.catalog_refusals, "broca readiness: repeated catalog refusals").toBeLessThan(3);
      return true;
    }, BROCA_CATALOG_WAIT_MS);
  }

  async function producedRun(): Promise<string> {
    return producing ??= (async () => {
      await ratePrecondition();
      await routingReadiness();
      await admissionReadiness();
      const response = unwrapRunnerResult<{ run_id: string }>(await (await consumer()).call("broca", "session.send", {
        send_id: "astrocyte-progress-send", prompt: "Report the progress witness.", model: MODEL, tools: [],
      }, { timeoutMs: 30_000 }));
      expect(response.run_id, "supervised session.send must return its run identity").toBeString();
      expect(response.run_id.length).toBeGreaterThan(0);
      runId = response.run_id;
      // Broca takes each model's request format from Fusiform's catalog (broca 0.3.253), so the
      // run may arrive as OpenAI Responses or as Chat Completions, depending on what Fusiform
      // serves for the model. Either one is the run reaching the provider.
      await eventually("aimock must serve the supervised run", async () => {
        if (mock.journal.getAll().some((entry) => entry.path.endsWith("/responses") || entry.path.endsWith("/chat/completions"))) return true;
        // A run that ended without a request names its reason only here, not in broca's log.
        const status = unwrapRunnerResult<Record<string, unknown>>(await (await consumer()).call("broca", "run.status", { run_id: response.run_id }));
        throw new Error(`no request yet; broca says ${JSON.stringify(status)}`);
      });
      return runId;
    })();
  }

  async function database(): Promise<Database> {
    await ensureRig();
    return store ??= new Database(join(rig!.dir, "data", "cortexkit", "astrocyte", "store.db"), { readonly: true });
  }

  afterAll(async () => {
    await settleCleanup([
      () => { store?.close(); client?.close(); },
      () => mock?.stop(),
      () => rig?.stop(process.env.CKE2E_KEEP_RIG ? { removeFiles: false } : undefined),
      () => { if (home) rmSync(home, { recursive: true, force: true }); },
    ]);
  }, RIG_STOP_TIMEOUT_MS);

  test("configuration seed bytes pass the production decoder before daemon startup", async () => {
    await ensureRig();
  }, 60_000);

  test("precondition: fusiform is up and its catalog is reachable", async () => {
    await catalog();
  }, 60_000);

  test("precondition: aimock model input and output rates are resolvable", async () => {
    await ratePrecondition();
  }, 60_000);

  test("precondition: broca catalog admission is ready", async () => {
    await admissionReadiness();
  }, BROCA_CATALOG_WAIT_MS + 30_000);

  // Astrocyte treats a missing broca index as "no broca usage" and quietly drops broca's
  // runtime row, so a path mismatch between the two would otherwise surface only as the
  // drain test below timing out. This precondition fails naming the path Astrocyte reads.
  test("precondition: broca's run index is at the path Astrocyte reads", async () => {
    await producedRun();
    const index = join(rig!.dir, "data", "cortexkit", "broca", "run-index.db");
    expect(existsSync(index), `broca's run index is not at ${index}, where Astrocyte reads it`).toBe(true);
    // Astrocyte reads only the export tables in that file (broca 0.4.86 dropped its older
    // run_index table from it), so check the table Astrocyte drains, not just the file.
    const tables = new Database(index, { readonly: true });
    try {
      const exportFacts = tables.query("SELECT name FROM sqlite_master WHERE type='table' AND name='export_facts'").all();
      expect(exportFacts, `broca's run index at ${index} has no export_facts table for Astrocyte to drain`).toHaveLength(1);
    } finally {
      tables.close();
    }
  }, 60_000);

  test("progress: autonomous drain commits the produced run and advances its durable cursor", async () => {
    const id = await producedRun();
    const db = await database();
    // A drain pass over an index with no new rows can still commit cursor ordinal zero.
    // Neither a non-NULL cursor nor registration proves that the loop touched our data.
    await eventually(`autonomous drain progress for run ${id}`, () => {
      const row = db.query<{ count: number }, [string, string, string]>(`
        SELECT count(*) AS count FROM usage_event e JOIN source_runtime s ON s.source_key=e.producer
        WHERE e.producer='broca' AND e.run_ref=? AND e.provider=? AND e.model=?
          AND s.lineage IS NOT NULL AND s.consumed_ordinal > 0 AND s.high_water_ordinal >= s.consumed_ordinal
      `).get(id, MODEL.provider, MODEL.model);
      return (row?.count ?? 0) > 0;
    }, ASTROCYTE_POLL_WAIT_MS);
  }, ASTROCYTE_POLL_WAIT_MS + 120_000);

  // DeepSeek cannot witness pricing: rate_time_banded is correct, not a defect,
  // because fusiform serves no band declaration for its UTC-dependent rates.
  test("pricing: the produced metered API fact acquires input and output prices autonomously", async () => {
    const id = await producedRun();
    const db = await database();
    const snapshot = await catalog();
    const rates = snapshot.models[MODEL_KEY];
    type Fact = { event_id: string; auth_selection: string | null; charge_basis: string; account_ref: string | null };
    let facts: Fact[] = [];
    await eventually(`pricing fact arrival for run ${id}`, () => {
      facts = db.query<Fact, [string, string, string]>(`
        SELECT event_id, auth_selection, charge_basis, account_ref FROM usage_event
        WHERE producer='broca' AND run_ref=? AND provider=? AND model=?
      `).all(id, MODEL.provider, MODEL.model);
      // Astrocyte stores the fact first and learns how the credential is charged from the vault's
      // listing, so the basis can be "unknown" for a moment.
      expect(facts.map((fact) => fact.charge_basis), "charge basis of the run's facts").not.toContain("unknown");
      return facts.length > 0;
    }, ASTROCYTE_POLL_WAIT_MS);
    for (const fact of facts) {
      expect(fact.auth_selection, "broca vault auth selection hop").toBe(CREDENTIAL_ID);
      expect(fact.charge_basis, "broca API-key charge-basis routing hop").toBe("metered_api");
      expect(fact.account_ref, "ordinary API key has no vault account reference").toBeNull();
      for (const role of ["input", "output"]) {
        type Charge = { outcome: string; unpriced_reason: string | null; charge_nanos: number | null; currency: string | null; resolved_at_ms: number | null; quantity_units: number | null; quantity_exponent: number | null; role: string };
        let charge: Charge | null = null;
        await eventually(`astrocyte charge arrival for ${fact.event_id} ${role}`, () => {
          // Since astrocyte's store migration 23, measurement and priced_charge reference an
          // event by its integer event_key, and only usage_event keeps the text event_id.
          charge = db.query<Charge, [string, string]>(`
            SELECT c.outcome, c.unpriced_reason, c.charge_nanos, c.currency, c.resolved_at_ms,
              m.quantity_units, m.quantity_exponent, m.role
            FROM usage_event e
              JOIN priced_charge c ON c.event_key=e.event_key
              JOIN measurement m ON m.event_key=c.event_key AND m.role=c.role AND m.unit=c.unit
            WHERE e.event_id=? AND c.role=? AND c.unit='token'
            ORDER BY c.pricing_generation DESC LIMIT 1
          `).get(fact.event_id, role);
          return charge !== null;
        }, ASTROCYTE_POLL_WAIT_MS);
        const observed = charge! as Charge;
        const rate = rates?.[`rate.${observed.role}`] as { state: string; units: number; exponent: number } | undefined;
        const detail = `astrocyte pricing ${observed.role}: unpriced_reason=${JSON.stringify(observed.unpriced_reason)}; resolved_at_ms=${observed.resolved_at_ms}; catalog.get=${JSON.stringify(snapshot)}`;
        // A charge is meaningful only against a priced rate. Include its resolution
        // time above so a stale catalog seed can be distinguished from bad arithmetic.
        expect(rate?.state, detail).toBe("priced");
        expect(observed.outcome, detail).toBe("priced");
        expect(observed.resolved_at_ms, detail).toBeGreaterThan(0);
        expect(observed.unpriced_reason, detail).toBeNull();
        expect(observed.currency, detail).toBe("USD");
        expect(observed.charge_nanos, detail).toBeGreaterThan(0);
        expect(observed.quantity_units, detail).toBeGreaterThan(0);
        expect(observed.quantity_exponent, detail).not.toBeNull();
        // Fusiform quotes USD per million tokens; rates use a positive decimal
        // scale, while measurement exponents scale the token quantity directly.
        const expectedNanos = observed.quantity_units! * 10 ** observed.quantity_exponent!
          * rate!.units * 10 ** (9 - rate!.exponent) / 1_000_000;
        expect(Number.isSafeInteger(expectedNanos), `fixture requires an exact nanos result: ${detail}`).toBe(true);
        expect(observed.charge_nanos, detail).toBe(expectedNanos);
      }
    }
  }, 2 * ASTROCYTE_POLL_WAIT_MS + 120_000);
});
