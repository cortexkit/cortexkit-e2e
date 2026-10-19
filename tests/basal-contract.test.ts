import { readFileSync, readdirSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { SubcClient, SubcError } from "@cortexkit/subc-client";

import { basalBin, basalWorkerBin } from "../src/bin.js";
import { Rig, subcCoreBin } from "../src/rig.js";
import { routeOpenWithRetry } from "../src/route.js";
import { requiredBinsAvailable } from "./helpers/required-bins.js";

const BASAL_BIN = basalBin();
const BASAL_WORKER_BIN = basalWorkerBin();
const SUBC_CORE_BIN = subcCoreBin();
const available = requiredBinsAvailable(
  "basal-contract",
  [["ck-basal", BASAL_BIN], ["ck-basal-worker", BASAL_WORKER_BIN], ["ck-subc", SUBC_CORE_BIN]],
  "Build basal: cargo build --locked --release -p basal-module -p basal-worker --bin ck-basal --bin ck-basal-worker; " +
    "build subconscious: cargo build --locked -p subc-core --bin ck-subc.",
);

// Every SQLite store basal created anywhere in the rig, as canonical paths. Basal's
// store is named store.db; a store created by ignoring the daemon's storage descriptor
// would land at one of basal's own fallbacks, and every fallback resolves inside the rig,
// because the rig gives each module its own HOME and XDG folders. So exactly one
// store.db in the whole rig is the claim "basal used the descriptor and nothing else".
function basalStores(root: string): string[] {
  const found: string[] = [];
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) walk(path);
      else if (entry.isFile() && entry.name === "store.db" && path.split("/").includes("basal")) {
        found.push(realpathSync(path));
      }
    }
  };
  walk(root);
  return found.sort();
}

describe.if(available)("Basal module contract", () => {
  let rig: Rig;
  let dataHome: string;
  let descriptorHome: string;

  beforeAll(async () => {
    rig = await Rig.start({
      tag: "basal-contract",
      // reserved: true matches production, but this suite doesn't prove it. The reservation
      // only sets the principal on basal's outbound routes, and every outbound route needs
      // core (an install goes through core, and live runs need the reserved operator caller),
      // so no basal op answers differently without it. basal's own rig suite (crates/basal-rig,
      // on the full stack with real core and Broca) asserts the reserved:basal sender.
      modules: [{ moduleId: "basal", program: BASAL_BIN, args: [], reserved: true }],
      beforeStart(paths) {
        dataHome = paths.dataHome;
        // A distinct daemon data home makes ignoring HELLO_ACK observable: basal's
        // XDG fallback cannot accidentally create the same store as the descriptor.
        descriptorHome = join(dataHome, "daemon-storage");
        const configPath = join(paths.configHome, "cortexkit", "subc.jsonc");
        const config = JSON.parse(readFileSync(configPath, "utf8"));
        config.storage.data_home = descriptorHome;
        writeFileSync(configPath, JSON.stringify(config));
      },
    });
  }, 30_000);

  afterAll(async () => {
    if (rig) await rig.stop();
  });

  test("registers basal under supervision", async () => {
    const client = await SubcClient.connect({ connectionFile: rig.connectionFile });
    try {
      expect((await client.catalogList()).map((entry) => entry.module_id)).toContain("basal");
    } finally {
      client.close();
    }
  });

  test("flow.list returns an empty fresh store and a current millisecond timestamp", async () => {
    const client = await SubcClient.connect({ connectionFile: rig.connectionFile });
    try {
      const channel = await routeOpenWithRetry(
        client,
        { kind: "management_surface", module_id: "basal" },
        { project_root: rig.dir, harness: "cke2e", session: "basal-contract" },
      );
      const startedAt = Date.now();
      let reply: unknown;
      // Basal accepts the bind before its asynchronous store opening finishes.
      // Retry only that explicit warming refusal; every other error is a failure.
      for (;;) {
        try {
          reply = await client.request(channel, { method: "flow.list", params: {} });
          break;
        } catch (error) {
          if (!(error instanceof SubcError) || error.code !== "module_warming" || Date.now() - startedAt >= 15_000) {
            throw error;
          }
          await Bun.sleep(50);
        }
      }
      const finishedAt = Date.now();
      const result = (reply as { result: { as_of: number; flows: unknown[] } }).result;
      // basal crates/basal-module/src/ops.rs:1177,1245 uses clock.now_ms() (i64)
      // and returns {as_of, flows}, not a health report or a flows-only envelope.
      expect(Object.keys(result).sort()).toEqual(["as_of", "flows"]);
      expect(result.flows).toEqual([]);
      expect(Number.isSafeInteger(result.as_of)).toBe(true);
      expect(result.as_of).toBeGreaterThanOrEqual(startedAt);
      expect(result.as_of).toBeLessThanOrEqual(finishedAt);
    } finally {
      client.close();
    }
  }, 30_000);

  // This doesn't compare the host's ~/.local/share/cortexkit/basal before and after: the
  // fleet's live basal writes its logs and store there at any moment, so that comparison
  // failed on production activity, not on anything this rig did. Basal under the rig can't
  // reach the host path at all, because its HOME and XDG folders are the rig's.
  test("creates its store at the daemon's storage descriptor and nowhere else in the rig", async () => {
    const store = join(descriptorHome, "cortexkit", "basal", "store.db");
    expect(realpathSync(store).startsWith(`${realpathSync(dataHome)}/`)).toBe(true);
    expect(readFileSync(store).subarray(0, 16).toString()).toBe("SQLite format 3\0");
    // Walked while the rig still exists: Rig.stop removes its folder.
    expect(basalStores(rig.dir)).toEqual([realpathSync(store)]);
  }, 30_000);
});
