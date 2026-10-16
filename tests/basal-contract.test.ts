import { lstatSync, readFileSync, readdirSync, realpathSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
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

// Compare write-sensitive metadata without reading store contents. Resolve symlinks
// so a store on another volume is checked too; ancestor references stop directory cycles.
// ENOENT is an absent store; permission errors must not masquerade as an untouched home.
function storeSnapshot(path: string, ancestors: ReadonlySet<string> = new Set()): unknown {
  let stat: ReturnType<typeof lstatSync>;
  let canonical: string;
  try {
    canonical = realpathSync(path);
    stat = lstatSync(canonical);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
  if (ancestors.has(canonical)) return { reference: canonical };
  const childrenAncestors = new Set(ancestors).add(canonical);
  return {
    canonical,
    ino: stat.ino,
    mode: stat.mode,
    size: stat.size,
    mtimeMs: stat.mtimeMs,
    ctimeMs: stat.ctimeMs,
    entries: stat.isDirectory()
      ? readdirSync(canonical).sort().map((name) => [name, storeSnapshot(join(canonical, name), childrenAncestors)])
      : undefined,
  };
}

describe.if(available)("Basal module contract", () => {
  let rig: Rig;
  let dataHome: string;
  let descriptorHome: string;
  let hostBefore: unknown;
  const hostStore = join(homedir(), ".local", "share", "cortexkit", "basal");

  beforeAll(async () => {
    hostBefore = storeSnapshot(hostStore);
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

  test("creates the descriptor-named store in the rig without touching the host store", async () => {
    const store = join(descriptorHome, "cortexkit", "basal", "store.db");
    expect(realpathSync(store).startsWith(`${realpathSync(dataHome)}/`)).toBe(true);
    expect(readFileSync(store).subarray(0, 16).toString()).toBe("SQLite format 3\0");
    expect(storeSnapshot(join(dataHome, "cortexkit", "basal", "store.db"))).toBeNull();
    expect(storeSnapshot(join(dataHome, "cortexkit", "ck-basal", "store.db"))).toBeNull();
    await rig.stop();
    expect(storeSnapshot(hostStore)).toEqual(hostBefore);
  }, 30_000);
});
