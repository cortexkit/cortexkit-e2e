// The insula quota module's contract through the real production spine: real
// ck-subc daemon -> supervised insula. Covers the seam only a consumer can see --
// spawn, registration identity, and that it takes no managed storage.
//
// Deliberately NOT covered: quota accounting itself (budgets, windows, refusal
// semantics). That is insula's to test in its own workspace where the fixtures
// live. What no single repository can check from inside itself is whether the
// built binary still speaks the supervision protocol the deployed daemon expects.

import { mkdtempSync, existsSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { SubcClient } from "@cortexkit/subc-client";

import { binExists, engramBin, insulaBin } from "../src/bin.js";
import { Rig, subcCoreBin } from "../src/rig.js";
import { settleCleanup } from "./helpers/cleanup.js";

const INSULA_BIN = insulaBin();
const SUBC_CORE_BIN = subcCoreBin();
// A module that DOES own managed storage, supervised alongside insula purely as the
// positive control for the storage assertion below. See the comment there.
const ENGRAM_BIN = engramBin();

// Production identity, mirrored from the deployed subc.jsonc entry: id `insula`,
// no arguments, no environment, and NOT reserved. Marking it reserved here would
// prove registration over a configuration production does not use.
const MODULE_ID = "insula";
const CONTROL_MODULE_ID = "engram";

const dependencies = [
  ["ck-insula", INSULA_BIN, binExists(INSULA_BIN)],
  ["ck-subc", SUBC_CORE_BIN, binExists(SUBC_CORE_BIN)],
  ["ck-engram", ENGRAM_BIN, binExists(ENGRAM_BIN)],
] as const;
const requireDependencies = !!process.env.CKE2E_REQUIRE_BINS || process.env.CI === "true" || process.env.CI === "1";
const missing = dependencies.filter(([, , present]) => !present);

/**
 * Run the suite, or fail loudly when its binaries are absent and the environment
 * demands them. A plain skip is right on a laptop that has not built insula and
 * wrong in CI, where a missing binary means the build step regressed and the
 * suite would otherwise vanish while the run stayed green.
 */
function gated(body: () => void): void {
  if (missing.length === 0) {
    describe("Insula module contract", body);
    return;
  }
  const details = missing.map(([dependency, path]) => `${dependency} @ ${path}`).join(", ");
  const name = `Insula module contract [missing: ${missing.map(([dependency]) => dependency).join(", ")}]`;
  if (requireDependencies) {
    describe(name, () => {
      test("required dependencies are available", () => {
        throw new Error(
          `[insula-contract] required dependencies missing: ${details}. ` +
            `Build them: (cd insula && cargo build --locked -p quota-module --bins) and ` +
            `(cd engram && cargo build --locked -p engram-module --bins).`,
        );
      });
    });
    return;
  }
  // eslint-disable-next-line no-console
  console.warn(`[insula-contract] skipping locally: ${name}`);
  describe.skip(name, body);
}

gated(() => {
  let rig: Rig;

  beforeAll(async () => {
    rig = await Rig.start({
      tag: "insula-contract",
      modules: [
        { moduleId: MODULE_ID, program: INSULA_BIN },
        { moduleId: CONTROL_MODULE_ID, program: ENGRAM_BIN },
      ],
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
      // NOTE this proves ADMISSION, not identity resolution. insula's compiled default
      // is `insula` (crates/quota-module/src/main.rs), identical to its configured id,
      // so a module that never received SUBC_MODULE_ID would fall back to exactly the
      // string asserted here. Only callosum, whose compiled default differs from its
      // configured id, can prove the variable arrived. Stated so a later reader does not
      // infer coverage that is not present.
      expect(entry, `catalog: ${catalog.map((module) => module.module_id).join(", ")}`).toBeDefined();
    } finally {
      client.close();
    }
  });

  test("takes no managed store, as a module that declares no schema ownership", async () => {
    // insula declares `owns_schema: false` with every grant empty
    // (crates/quota-module/src/main.rs), so unlike engram it must materialise no store.
    //
    // THE CONTROL IS THE LOAD-BEARING PART. An absence is only evidence if a present
    // case would have been detectable the same way -- and measured on the subc-mcp
    // suite, a single-module rig materialises no store root at all, which makes the
    // absence true for the wrong reason and would pass against a module that HAD
    // acquired storage. engram is supervised here so the negative is legible: its store
    // must appear before insula's absence says anything about insula. Waiting on the
    // control also removes the timing hazard, since the daemon materialises a store
    // shortly AFTER registration.
    const moduleStores = join(rig.dir, "data", "cortexkit");
    const controlStore = join(moduleStores, CONTROL_MODULE_ID, "store.db");
    const store = join(moduleStores, MODULE_ID, "store.db");
    const deadline = Date.now() + 10_000;
    while (!existsSync(controlStore) && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 50));

    const present = existsSync(moduleStores) ? readdirSync(moduleStores) : [];
    expect(existsSync(controlStore), `control store missing; stores present: ${present.join(", ")}`).toBe(true);
    expect(existsSync(store), `stores present: ${present.join(", ")}`).toBe(false);
  }, { timeout: 30_000 });

  test("stays registered rather than registering and exiting", async () => {
    // Registration proves the module reached HELLO; it does not prove it survived what
    // comes after. A module that registers and then dies would satisfy the catalog
    // check above, so spend a settle window and look again.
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
