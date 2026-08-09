// The engram module's contract through the real production spine: real ck-subc
// daemon -> supervised engram. Covers what the module owes the daemon on the
// seam only a consumer can see -- spawn, registration identity, and the managed
// storage the daemon assigns from the id it claimed.
//
// Deliberately NOT covered: engram's own memory semantics (envelopes, the
// manifest DAG, capture and restore). Those are engram's to test, and it does so
// in its own workspace where the fixtures live. What no single repository can
// check from inside itself is whether the built binary still speaks the
// supervision protocol the deployed daemon expects.

import { existsSync, readdirSync } from "node:fs";
import { join } from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { SubcClient } from "@cortexkit/subc-client";

import { binExists, engramBin } from "../src/bin.js";
import { Rig, subcCoreBin } from "../src/rig.js";
import { settleCleanup } from "./helpers/cleanup.js";

const ENGRAM_BIN = engramBin();
const SUBC_CORE_BIN = subcCoreBin();

// Production identity, mirrored from the deployed subc.jsonc entry: id `engram`,
// no arguments, no environment, and NOT reserved. Marking it reserved here would
// prove registration over a configuration production does not use.
const MODULE_ID = "engram";

const dependencies = [
  ["ck-engram", ENGRAM_BIN, binExists(ENGRAM_BIN)],
  ["ck-subc", SUBC_CORE_BIN, binExists(SUBC_CORE_BIN)],
] as const;
const requireDependencies = !!process.env.CKE2E_REQUIRE_BINS || process.env.CI === "true" || process.env.CI === "1";
const missing = dependencies.filter(([, , present]) => !present);

/**
 * Run the suite, or fail loudly when its binaries are absent and the environment
 * demands them. A plain skip is right on a laptop that has not built engram and
 * wrong in CI, where a missing binary means the build step regressed and the
 * suite would otherwise vanish while the run stayed green.
 */
function gated(body: () => void): void {
  if (missing.length === 0) {
    describe("Engram module contract", body);
    return;
  }
  const details = missing.map(([dependency, path]) => `${dependency} @ ${path}`).join(", ");
  const name = `Engram module contract [missing: ${missing.map(([dependency]) => dependency).join(", ")}]`;
  if (requireDependencies) {
    describe(name, () => {
      test("required dependencies are available", () => {
        throw new Error(
          `[engram-contract] required dependencies missing: ${details}. ` +
            `Build them: (cd engram && cargo build --locked -p engram-module --bins).`,
        );
      });
    });
    return;
  }
  // eslint-disable-next-line no-console
  console.warn(`[engram-contract] skipping locally: ${name}`);
  describe.skip(name, body);
}

gated(() => {
  let rig: Rig;

  beforeAll(async () => {
    rig = await Rig.start({
      tag: "engram-contract",
      modules: [{ moduleId: MODULE_ID, program: ENGRAM_BIN }],
    });
    // 30s, matching the other rig suites. Bun's 5s default is not enough: starting a rig
    // execs freshly-copied binaries, and on macOS the first exec of a new inode pays a
    // security-assessment cost of roughly a second per binary (CONSTRAINTS #10657).
  }, 30_000);

  afterAll(async () => {
    await settleCleanup([
      async () => {
        if (rig) await rig.stop();
      },
    ]);
  });

  test("registers under the configured id and is reachable in the catalog", async () => {
    const client = await SubcClient.connect({ connectionFile: rig.connectionFile });
    try {
      const catalog = await client.catalogList();
      const entry = catalog.find((module) => module.module_id === MODULE_ID);
      // The catalog reports the id the module CLAIMED in its HELLO rather than the
      // config key. For callosum that fact makes this assertion prove SUBC_MODULE_ID
      // reached the process, because its compiled default ("subc-federation") differs
      // from its configured id.
      //
      // IT PROVES NO SUCH THING HERE, and the difference is worth stating so nobody
      // infers it later: engram's compiled default is `engram` itself
      // (engram-module/src/main.rs:51), identical to its configured id, so a module
      // that never received SUBC_MODULE_ID falls back to exactly the string this
      // asserts. Identity RESOLUTION is therefore untested for engram, and untestable
      // in a production-shaped config -- proving it would need engram configured under
      // some other id, which would prove registration over a configuration production
      // does not use. What this does prove is that the module reached HELLO and was
      // admitted, which is the part a consumer can see.
      expect(entry, `catalog: ${catalog.map((module) => module.module_id).join(", ")}`).toBeDefined();
    } finally {
      client.close();
    }
  });

  test("opens the managed store the daemon assigned to its claimed id", async () => {
    // The daemon derives the store path from the CLAIMED id, so the store landing
    // under MODULE_ID proves both that the storage descriptor arrived on HELLO_ACK
    // and that it was keyed correctly. A mis-set identity opens a DIFFERENT store,
    // which presents as an empty database rather than as a misconfiguration.
    //
    // Waited for rather than asserted once: the module registers BEFORE it awaits the
    // descriptor and opens the store, so the rig's registration gate does not imply
    // the file exists yet. Checking immediately is a race that passes on a fast
    // machine and fails on a slow one.
    const moduleStores = join(rig.dir, "data", "cortexkit");
    const store = join(moduleStores, MODULE_ID, "store.db");
    const deadline = Date.now() + 10_000;
    while (!existsSync(store) && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 50));
    const present = existsSync(moduleStores) ? readdirSync(moduleStores) : [];
    expect(existsSync(store), `stores present: ${present.join(", ")}`).toBe(true);
  }, { timeout: 30_000 });

  test("stays registered rather than registering and exiting", async () => {
    // Registration proves the module reached HELLO; it does not prove it survived
    // what comes after. A module that registers and then dies on its first real
    // operation would satisfy the catalog check above, so spend a settle window and
    // look again. The store assertion covers the descriptor path specifically; this
    // covers everything after it.
    await new Promise((resolve) => setTimeout(resolve, 2_000));
    const client = await SubcClient.connect({ connectionFile: rig.connectionFile });
    try {
      const catalog = await client.catalogList();
      expect(catalog.map((module) => module.module_id)).toContain(MODULE_ID);
    } finally {
      client.close();
    }
  }, { timeout: 30_000 });
});
