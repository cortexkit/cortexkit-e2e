// The astrocyte module's contract through the real production spine: real ck-subc
// daemon -> supervised astrocyte. Covers the seam only a consumer can see -- spawn,
// registration identity, and where its store actually lands.
//
// WHY THIS SUITE EXISTS AT ALL, beyond parity with the other module legs. On
// 2026-08-15 a subc-* version bump in subconscious invalidated the committed
// Cargo.lock of every path-dependent sibling. CI surfaced them one at a time as each
// earlier failure cleared -- except astrocyte, which had no leg here and so could
// never be named by any run. It was found only by enumerating the repositories that
// depend on the bumped crates. A module with no leg is unfalsified, not verified.
//
// Deliberately NOT covered: capacity accounting and provider-usage semantics. Those
// are astrocyte's to test where its fixtures live. What no single repository can
// check from inside itself is whether the built binary still speaks the supervision
// protocol the deployed daemon expects.

import { existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { SubcClient } from "@cortexkit/subc-client";

import { astrocyteBin, binExists, engramBin } from "../src/bin.js";
import { Rig, subcCoreBin } from "../src/rig.js";
import { settleCleanup } from "./helpers/cleanup.js";

const ASTROCYTE_BIN = astrocyteBin();
const SUBC_CORE_BIN = subcCoreBin();
// A module whose store IS materialised by the daemon, supervised alongside astrocyte
// as the positive control for the storage assertion below. See the comment there.
const ENGRAM_BIN = engramBin();

// Production identity, mirrored from the deployed subc.jsonc entry: id `astrocyte`,
// not reserved. Marking it reserved here would prove registration over a
// configuration production does not use.
const MODULE_ID = "astrocyte";
const CONTROL_MODULE_ID = "engram";

const dependencies = [
  ["ck-astrocyte", ASTROCYTE_BIN, binExists(ASTROCYTE_BIN)],
  ["ck-subc", SUBC_CORE_BIN, binExists(SUBC_CORE_BIN)],
  ["ck-engram", ENGRAM_BIN, binExists(ENGRAM_BIN)],
] as const;
const requireDependencies = !!process.env.CKE2E_REQUIRE_BINS || process.env.CI === "true" || process.env.CI === "1";
const missing = dependencies.filter(([, , present]) => !present);

/**
 * Run the suite, or fail loudly when its binaries are absent and the environment
 * demands them. A plain skip is right on a laptop that has not built astrocyte and
 * wrong in CI, where a missing binary means the build step regressed and the suite
 * would otherwise vanish while the run stayed green.
 */
function gated(body: () => void): void {
  if (missing.length === 0) {
    describe("Astrocyte module contract", body);
    return;
  }
  const details = missing.map(([dependency, path]) => `${dependency} @ ${path}`).join(", ");
  const name = `Astrocyte module contract [missing: ${missing.map(([dependency]) => dependency).join(", ")}]`;
  if (requireDependencies) {
    describe(name, () => {
      test("required dependencies are available", () => {
        throw new Error(
          `[astrocyte-contract] required dependencies missing: ${details}. ` +
            `Build them: (cd astrocyte && cargo build --locked -p astrocyte-module --bins) and ` +
            `(cd engram && cargo build --locked -p engram-module --bins).`,
        );
      });
    });
    return;
  }
  // eslint-disable-next-line no-console
  console.warn(`[astrocyte-contract] skipping locally: ${name}`);
  describe.skip(name, body);
}

gated(() => {
  let rig: Rig;

  beforeAll(async () => {
    rig = await Rig.start({
      tag: "astrocyte-contract",
      modules: [
        { moduleId: MODULE_ID, program: ASTROCYTE_BIN },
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
      // NOTE this proves ADMISSION, not identity resolution. astrocyte's compiled default
      // is `astrocyte` (crates/astrocyte-module/src/main.rs:61 DEFAULT_MODULE_ID), identical
      // to its configured id, so a module that never received SUBC_MODULE_ID would fall back
      // to exactly the string asserted here. Only subc-mcp, which refuses to start without
      // the variable, proves delivery. Stated so a later reader does not infer coverage that
      // is not present.
      expect(entry, `catalog: ${catalog.map((module) => module.module_id).join(", ")}`).toBeDefined();
    } finally {
      client.close();
    }
  });

  test("stays registered rather than registering and exiting", async () => {
    // Registration proves the module reached HELLO; it does not prove it survived what
    // comes after. A module that registers and then dies would satisfy the catalog check
    // above, so spend a settle window and look again. This matters more for astrocyte
    // than for most: it opens its SQLite store BEFORE connecting to the daemon
    // (main.rs:83 open_state() precedes main.rs:84 run()), so a storage failure kills it
    // on a path that registration alone would never reveal.
    await new Promise((resolve) => setTimeout(resolve, 2_000));
    const client = await SubcClient.connect({ connectionFile: rig.connectionFile });
    try {
      const catalog = await client.catalogList();
      expect(catalog.map((module) => module.module_id)).toContain(MODULE_ID);
    } finally {
      client.close();
    }
  }, { timeout: 30_000 });

  test("materialises exactly one store segment, never the doubled path", async () => {
    // WHAT THIS CAN AND CANNOT PROVE, because the answer changed under us and the previous
    // version of this test asserted a capability astrocyte no longer has.
    //
    // It used to point ASTROCYTE_DATA_DIR at a directory the daemon would never choose, so
    // that the store's location distinguished "astrocyte read its own variable" from
    // "astrocyte agreed with the shared convention". Astrocyte has since REMOVED that
    // override while fixing a real production defect: assembling a data home at the call
    // site produced a DOUBLED path, `<home>/cortexkit/astrocyte/cortexkit/astrocyte`, and
    // the fix moved both halves into module_store_path so nothing at a two-argument call
    // site can confuse a module directory with a data home. Their source says it outright:
    // "Rigs relocate the whole tree via XDG_DATA_HOME; there is no per-module override."
    //
    // SO THE DESCRIPTOR QUESTION IS NOW UNPROVABLE FROM HERE, and saying so is the point.
    // Astrocyte still opens its store before connecting and still keys it to its COMPILED
    // DEFAULT id, which equals its configured id -- and the daemon would assign the same
    // path. Module and daemon now agree BY CONSTRUCTION, so no observation of where the
    // store lands can separate consumption from coincidence. Do not restore an assertion
    // that claims otherwise.
    //
    // WHAT REMAINS FALSIFIABLE IS WORTH KEEPING: the doubled path is a defect that reached
    // production once, and its signature is visible from out here. The engram control
    // proves the shared root is materialised in this rig at all, so astrocyte's absence
    // from it would be evidence rather than an artefact of nothing having been written yet.
    const daemonShaped = join(rig.dir, "data", "cortexkit");
    const controlStore = join(daemonShaped, CONTROL_MODULE_ID, "store.db");
    const astrocyteStore = join(daemonShaped, MODULE_ID, "store.db");
    const doubledStore = join(daemonShaped, MODULE_ID, "cortexkit", MODULE_ID, "store.db");

    const deadline = Date.now() + 15_000;
    while ((!existsSync(controlStore) || !existsSync(astrocyteStore)) && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 50));
    }

    const daemonSide = existsSync(daemonShaped) ? readdirSync(daemonShaped) : [];
    expect(existsSync(controlStore), `control store missing; daemon-shaped dir holds: ${daemonSide.join(", ")}`).toBe(
      true,
    );
    expect(existsSync(astrocyteStore), `no store at ${astrocyteStore}; dir holds: ${daemonSide.join(", ")}`).toBe(true);
    expect(existsSync(doubledStore), `astrocyte re-materialised the doubled path at ${doubledStore}`).toBe(false);
  }, { timeout: 30_000 });
});
