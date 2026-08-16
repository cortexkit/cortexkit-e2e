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
  // A data home DELIBERATELY OUTSIDE the rig's XDG_DATA_HOME. This is what makes the
  // storage test below able to fail: see its comment.
  let astrocyteDataHome: string;

  beforeAll(async () => {
    astrocyteDataHome = mkdtempSync(join(tmpdir(), "cke2e-astrocyte-home-"));
    rig = await Rig.start({
      tag: "astrocyte-contract",
      modules: [
        { moduleId: MODULE_ID, program: ASTROCYTE_BIN, env: { ASTROCYTE_DATA_DIR: astrocyteDataHome } },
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
      async () => {
        // After the rig, so the module is dead before its data home is removed.
        if (astrocyteDataHome) rmSync(astrocyteDataHome, { recursive: true, force: true });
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

  test("opens the store its own environment selects, not the one the daemon would assign", async () => {
    // THE SHAPE OF THIS ASSERTION IS THE POINT, and it is deliberately not the shape used
    // by the engram/insula/prefrontal suites.
    //
    // Those modules take their store path from the id they claimed via the daemon's
    // HELLO_ACK storage descriptor, so "a store landed under MODULE_ID" proves the
    // descriptor arrived and was keyed correctly. Astrocyte does not consume that
    // descriptor at all: open_state() (main.rs:108-127) resolves a data home from
    // ASTROCYTE_DATA_DIR, falling back to XDG_DATA_HOME, and keys the path to its
    // COMPILED DEFAULT id.
    //
    // So asserting a store under the daemon-shaped path would be VACUOUS HERE: the rig
    // sets XDG_DATA_HOME, astrocyte would fall back to it, and the store would land in
    // exactly the asserted place -- by astrocyte agreeing with the convention rather than
    // by reading anything the daemon sent. The test would pass against a module that had
    // never received a descriptor at all.
    //
    // Pointing ASTROCYTE_DATA_DIR somewhere the daemon would never choose separates the
    // two: if the store appears under the rig's XDG data home, astrocyte ignored its own
    // variable; if it appears under the override, the variable is what selected it. The
    // engram control proves the daemon-shaped path is reachable in this rig at all, so a
    // store's ABSENCE there is evidence rather than an artefact of nothing being
    // materialised yet.
    const daemonShaped = join(rig.dir, "data", "cortexkit");
    const controlStore = join(daemonShaped, CONTROL_MODULE_ID, "store.db");
    const overrideStore = join(astrocyteDataHome, "cortexkit", MODULE_ID, "store.db");

    const deadline = Date.now() + 15_000;
    while ((!existsSync(controlStore) || !existsSync(overrideStore)) && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 50));
    }

    const daemonSide = existsSync(daemonShaped) ? readdirSync(daemonShaped) : [];
    expect(existsSync(controlStore), `control store missing; daemon-shaped dir holds: ${daemonSide.join(", ")}`).toBe(
      true,
    );
    expect(existsSync(overrideStore), `no store at the override path ${overrideStore}`).toBe(true);
    expect(daemonSide, `astrocyte materialised a store under the daemon-shaped path`).not.toContain(MODULE_ID);
  }, { timeout: 30_000 });
});
