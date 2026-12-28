// Consequence coverage: a module connection carrying many routes keeps serving
// when one client fails. This catches the class if the fence isolating a client's
// failure from the shared module transport is removed wholesale. It will NOT catch
// the late-bind-ack regression fixed by subc-core 0.17.16: a module's delayed route
// acknowledgement arriving after a client is marked closing but before its output
// sink closes.
// A disconnect never enters the fleeting closing-client/still-open-sink state
// created by forwarding.escalate_client_delivery_failure inside the daemon.
// The failure here is SIGKILL of a separate client process, not graceful close.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { SubcClient } from "@cortexkit/subc-client";
import { binExists, fusiformBin } from "../src/bin.js";
import { Rig, subcCoreBin, RIG_STOP_TIMEOUT_MS } from "../src/rig.js";
import { routeOpenWithRetry } from "../src/route.js";
import { settleCleanup } from "./helpers/cleanup.js";
import { ensureFusiformStore, FUSIFORM_VAULT_BINS, rigVaultModule, seedFusiformStore, waitForCatalog, WARM_STORE_HOOK_TIMEOUT_MS } from "./helpers/fusiform-store.js";

const FUSIFORM_BIN = fusiformBin();
const dependencies = [["ck-fusiform", FUSIFORM_BIN], ["ck-subc", subcCoreBin()], ...FUSIFORM_VAULT_BINS] as const;
const missing = dependencies.filter(([, path]) => !binExists(path));
const requireDependencies = !!process.env.CKE2E_REQUIRE_BINS || process.env.CI === "true" || process.env.CI === "1";

function gated(body: () => void): void {
  const title = "Shared module connection client failure isolation";
  if (missing.length === 0) {
    describe(title, body);
  } else if (requireDependencies) {
    describe(title, () => {
      test("required dependencies are available", () => {
        throw new Error(`Required binaries missing: ${missing.map(([name, path]) => `${name} @ ${path}`).join(", ")}. Build fusiform-module, claustrum-module, ck-auth and subc-core with cargo build --locked --bins.`);
      });
    });
  } else {
    console.warn(`[module-client-failure] skipping locally: ${missing.map(([name]) => name).join(", ")}`);
    describe.skip(title, body);
  }
}

// The child holds two real routes until killed. Its readiness line follows real
// requests, so killing a process that never connected cannot satisfy the setup.
const victimProgram = `
import { SubcClient } from "@cortexkit/subc-client";
const client = await SubcClient.connect({ connectionFile: process.env.FAILURE_CONNECTION });
const routes = [];
for (let i = 0; i < 2; i++) {
  const route = await client.routeOpen({ kind: "tool_provider", module_id: "fusiform" }, {
    project_root: process.env.FAILURE_ROOT, harness: "runner", session: "victim-" + i,
  });
  routes.push(route);
  const result = await client.request(route, { name: "catalog.get", arguments: { provider_id: "openai" } });
  if (!result.models || Object.keys(result.models).length === 0) throw new Error("victim catalog is empty");
}
console.log("two-routes-ready");
setInterval(() => {}, 1000);
`;

gated(() => {
  let rig: Rig | undefined;
  beforeAll(async () => {
    // Exactly one supervised Fusiform instance owns all eight routes. No mock
    // module or second instance can answer on behalf of a broken connection.
    await ensureFusiformStore(FUSIFORM_BIN);
    rig = await Rig.start({
      tag: "module-client-failure",
      modules: [rigVaultModule(), { moduleId: "fusiform", program: FUSIFORM_BIN }],
      beforeStart: ({ dataHome }) => seedFusiformStore(FUSIFORM_BIN, dataHome),
    });
    await waitForCatalog(rig);
  }, WARM_STORE_HOOK_TIMEOUT_MS);
  afterAll(async () => {
    await settleCleanup([() => rig?.stop()]);
  }, RIG_STOP_TIMEOUT_MS);

  test("existing routes on three surviving clients serve real calls after a fourth client is SIGKILLed", async () => {
    // This test has timed out on CI runners with nothing saying where it stopped (Bun abandons
    // a timed-out test without an error). Each step logs as it starts, so the last line names
    // the step that hung.
    const step = (name: string) => console.error(`module-client-failure: ${name}`);
    const started = rig!;
    const survivors: Array<{ client: SubcClient; routes: Array<Awaited<ReturnType<SubcClient["routeOpen"]>>> }> = [];
    let victim: ReturnType<typeof Bun.spawn> | undefined;
    try {
      for (let c = 0; c < 3; c++) {
        step(`connect survivor ${c}`);
        const client = await SubcClient.connect({ connectionFile: started.connectionFile });
        const routes: Array<Awaited<ReturnType<SubcClient["routeOpen"]>>> = [];
        survivors.push({ client, routes });
        for (let r = 0; r < 2; r++) {
          step(`open route ${c}-${r}`);
          // The first open waits for Fusiform's first-boot catalog load; on a loaded machine that
          // can pass the daemon's 12 s bind wait and come back `module_timeout`, which clears by
          // itself. The victim opens after these, against a warm module, so it needs no retry.
          routes.push(await routeOpenWithRetry(client, { kind: "tool_provider", module_id: "fusiform" }, {
            project_root: started.dir, harness: "runner", session: `survivor-${c}-${r}`,
          }));
        }
      }
      async function readCatalogs(): Promise<void> {
        for (const [c, { client, routes }] of survivors.entries()) {
          for (const [r, route] of routes.entries()) {
            step(`  catalog.get on route ${c}-${r}`);
            const result = await client.request(route, { name: "catalog.get", arguments: { provider_id: "openai" } }, { timeoutMs: 5_000 }) as { models: Record<string, unknown> };
            expect(Object.keys(result.models).length, "real catalog.get on an existing survivor route must return models").toBeGreaterThan(0);
          }
        }
      }
      step("read catalogs before the kill");
      await readCatalogs();
      step("spawn the victim client");
      victim = Bun.spawn([process.execPath, "--eval", victimProgram], {
        cwd: process.cwd(), env: { ...process.env, FAILURE_CONNECTION: started.connectionFile, FAILURE_ROOT: started.dir },
        stdout: "pipe", stderr: "pipe",
      });
      const reader = (victim.stdout as ReadableStream<Uint8Array>).getReader();
      let ready = "";
      const deadline = Date.now() + 10_000;
      while (!ready.includes("two-routes-ready\n")) {
        let timer: ReturnType<typeof setTimeout> | undefined;
        try {
          const chunk = await Promise.race([
            reader.read(),
            new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error(`victim readiness timed out: ${ready}`)), Math.max(0, deadline - Date.now())); }),
          ]);
          if (chunk.done) throw new Error(`victim exited before readiness: ${await new Response(victim.stderr as ReadableStream<Uint8Array>).text()}`);
          ready += new TextDecoder().decode(chunk.value);
        } finally {
          clearTimeout(timer);
        }
      }
      reader.releaseLock();
      step("kill the victim");
      victim.kill("SIGKILL");
      await victim.exited;
      expect(victim.signalCode).toBe("SIGKILL");
      // Allow disconnect cleanup to run, then repeatedly exercise the original
      // handles. No reconnect, rebind, managed-call retry or catalog health probe
      // can mask loss of the shared module connection. This is a bounded witness,
      // not an external acknowledgement of the daemon's internal closing state.
      await Bun.sleep(1_000);
      for (let round = 0; round < 3; round++) {
        step(`read catalogs after the kill, round ${round}`);
        await readCatalogs();
        await Bun.sleep(100);
      }
      step("done");
    } finally {
      await settleCleanup([
        async () => { if (victim) { victim.kill("SIGKILL"); await victim.exited; } },
        ...survivors.map(({ client }) => () => client.close()),
      ]);
    }
    // Measured on a 2-vCPU GitHub runner (run 41323707506): the first route open waits about
    // 5 s for fusiform, and each of the 24 catalog.get calls returns the full openai catalog
    // in 1.0 to 1.4 s, about 34 s of real work. The old 30 s limit cut it off mid-round. 90 s
    // leaves room for a slower runner; a genuine hang still fails, and the step log names it.
  }, 90_000);
});
