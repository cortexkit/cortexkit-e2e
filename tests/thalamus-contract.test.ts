// thalamus's harness module (ck-thalamus-harness) under the real production spine: a real
// ck-subc daemon supervising it with the identity production uses.
//
// What this proves that other suites can't: the module opens its store ONLY from the
// daemon's HELLO_ACK storage descriptor. It refuses to start without one, or with one for
// another module id, and has no conventional-path fallback
// (thalamus crates/thalamus-harness-module/src/wire.rs, storage_descriptor_for). So a module
// that registers and stays registered has consumed the descriptor, and its store has to sit
// at the descriptor's path. The daemon's data home is moved to a folder of its own below, so
// a store at the module's XDG default could never be mistaken for the descriptor's.
//
// Deliberately not covered: hosting agent sessions. With no config file the module starts
// with no host adapter (each answers "not configured"), so it registers and serves its ops
// but refuses any session.send naming a harness. thalamus tests its hosts in its own repo.

import { existsSync, readFileSync, readdirSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { SubcClient } from "@cortexkit/subc-client";

import { thalamusBin } from "../src/bin.js";
import { Rig, subcCoreBin, RIG_STOP_TIMEOUT_MS } from "../src/rig.js";
import { requiredBinsAvailable } from "./helpers/required-bins.js";

const THALAMUS_BIN = thalamusBin();
const SUBC_CORE_BIN = subcCoreBin();
const available = requiredBinsAvailable(
  "thalamus-contract",
  [["ck-thalamus-harness", THALAMUS_BIN], ["ck-subc", SUBC_CORE_BIN]],
  "Build thalamus: cargo build --locked -p thalamus-harness-module --bin ck-thalamus-harness; " +
    "build subconscious: cargo build --locked -p subc-core --bin ck-subc.",
);

// Production identity, from the deployed subc.jsonc entry: id `thalamus-harness`, no args,
// reserved.
const MODULE_ID = "thalamus-harness";

// Every store.db under a thalamus-harness folder anywhere in the rig, as canonical paths.
// The rig gives the module its own HOME and XDG folders, so any store it created by some
// other route would also land inside the rig.
function harnessStores(root: string): string[] {
  const found: string[] = [];
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) walk(path);
      else if (entry.isFile() && entry.name === "store.db" && path.split("/").includes(MODULE_ID)) {
        found.push(realpathSync(path));
      }
    }
  };
  walk(root);
  return found.sort();
}

describe.if(available)("Thalamus harness module contract", () => {
  let rig: Rig;
  let dataHome: string;
  let descriptorHome: string;

  beforeAll(async () => {
    rig = await Rig.start({
      tag: "thalamus-contract",
      modules: [{ moduleId: MODULE_ID, program: THALAMUS_BIN, args: [], reserved: true }],
      beforeStart(paths) {
        dataHome = paths.dataHome;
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
  }, RIG_STOP_TIMEOUT_MS);

  test("stays registered rather than registering and exiting", async () => {
    // Rig.start already waited for registration. A module that refused its descriptor
    // after HELLO would still have passed that gate, so look again after a settle window.
    await Bun.sleep(2_000);
    const client = await SubcClient.connect({ connectionFile: rig.connectionFile });
    try {
      const ids = (await client.catalogList()).map((module) => module.module_id);
      expect(ids).toContain(MODULE_ID);
    } finally {
      client.close();
    }
  }, 30_000);

  test("creates its store at the daemon's storage descriptor and nowhere else in the rig", async () => {
    const store = join(descriptorHome, "cortexkit", MODULE_ID, "store.db");
    // Walked while the rig still exists: Rig.stop removes its folder.
    const found = harnessStores(rig.dir);
    expect(existsSync(store), `no store at the descriptor's path ${store}; stores in the rig: ${JSON.stringify(found)}`).toBe(true);
    expect(realpathSync(store).startsWith(`${realpathSync(dataHome)}/`)).toBe(true);
    expect(readFileSync(store).subarray(0, 16).toString()).toBe("SQLite format 3\0");
    expect(found).toEqual([realpathSync(store)]);
  }, 30_000);
});
