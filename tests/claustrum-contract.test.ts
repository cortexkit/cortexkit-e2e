// The claustrum credential-vault module's contract through the real production
// spine: real ck-subc daemon -> supervised claustrum. Covers what the module owes
// the daemon on the seam only a consumer can see -- spawn, registration identity,
// and the managed storage the daemon assigns from the id it claimed.
//
// Deliberately NOT covered: vault semantics (encryption, refresh, admin surface,
// capability handles). Those are claustrum's to test, and it does so in its own
// workspace (including a real-daemon e2e that is #[ignore]d by default). What no
// single repository can check from inside itself is whether the built binary still
// speaks the supervision protocol the deployed daemon expects.
//
// Reserved-namespace enforcement is also NOT covered here. The module's HELLO
// comment and its own e2e mark the id reserved, but the live fleet subc.jsonc
// entry for `claustrum` does not set reserved:true today (callosum is the only
// reserved module in that config). Asserting protection the fleet does not
// configure would pass because the guard is absent -- a green test about nothing.
// That gap is a finding for claustrum's owners, not something this suite papers over.

import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { SubcClient } from "@cortexkit/subc-client";

import { binExists, claustrumBin } from "../src/bin.js";
import { Rig, subcCoreBin } from "../src/rig.js";
import { settleCleanup } from "./helpers/cleanup.js";

const CLAUSTRUM_BIN = claustrumBin();
const SUBC_CORE_BIN = subcCoreBin();

// Production identity, mirrored from the deployed subc.jsonc entry: id `claustrum`,
// no arguments, and NOT reserved. Marking it reserved here would prove registration
// over a configuration production does not use.
const MODULE_ID = "claustrum";

const dependencies = [
  ["ck-claustrum", CLAUSTRUM_BIN, binExists(CLAUSTRUM_BIN)],
  ["ck-subc", SUBC_CORE_BIN, binExists(SUBC_CORE_BIN)],
] as const;
const requireDependencies = !!process.env.CKE2E_REQUIRE_BINS || process.env.CI === "true" || process.env.CI === "1";
const missing = dependencies.filter(([, , present]) => !present);

/**
 * Run the suite, or fail loudly when its binaries are absent and the environment
 * demands them. A plain skip is right on a laptop that has not built claustrum and
 * wrong in CI, where a missing binary means the build step regressed and the
 * suite would otherwise vanish while the run stayed green.
 *
 * (There is no shared `assertBinsAvailableOrSkip` helper in this repository; the
 * sibling contract suites use this same local gate. `requiredBinsAvailable` in
 * tests/helpers/required-bins.ts is the closest shared form and only consults
 * CKE2E_REQUIRE_BINS, not CI.)
 */
function gated(body: () => void): void {
  if (missing.length === 0) {
    describe("Claustrum module contract", body);
    return;
  }
  const details = missing.map(([dependency, path]) => `${dependency} @ ${path}`).join(", ");
  const name = `Claustrum module contract [missing: ${missing.map(([dependency]) => dependency).join(", ")}]`;
  if (requireDependencies) {
    describe(name, () => {
      test("required dependencies are available", () => {
        throw new Error(
          `[claustrum-contract] required dependencies missing: ${details}. ` +
            `Build them: (cd claustrum && cargo build --locked -p credentials-module --bins).`,
        );
      });
    });
    return;
  }
  // eslint-disable-next-line no-console
  console.warn(`[claustrum-contract] skipping locally: ${name}`);
  describe.skip(name, body);
}

gated(() => {
  let rig: Rig;
  // Operator key path lives OUTSIDE the vault data tree (resolver fails closed if
  // the key sits under the data dir). Owned by this suite rather than derived from
  // rig.dir, which does not exist until Rig.start returns.
  let secretsRoot: string;
  let masterKeyPath: string;

  beforeAll(async () => {
    secretsRoot = mkdtempSync(join(tmpdir(), "cke2e-claustrum-secrets-"));
    // 32-byte master key as 64 hex chars -- the OperatorPath format the module
    // reads from CK_MASTER_KEY_PATH. Live fleet uses the keychain backend and
    // leaves env empty; CI has no keychain, so the headless path is required here
    // the same way thalamus overrides AIPROXY_LISTEN away from the production port.
    masterKeyPath = join(secretsRoot, "master.key");
    writeFileSync(masterKeyPath, randomBytes(32).toString("hex"), { mode: 0o600 });

    // claustrum derives vault_id via ProjectRootId::from_path BEFORE open_sqlite
    // creates the store directory (credentials-module build_surface). from_path
    // canonicalizes and fails closed on a missing path, so a brand-new rig whose
    // data tree the daemon has not materialised yet dies immediately after HELLO
    // with "cannot derive vault id from data dir". claustrum's own real-daemon e2e
    // pre-creates the same directory for the same reason. Rig lays out
    // `$TMPDIR/cke2e-<pid>-<tag>/data/...` and wipes the tag root on start, so the
    // directory is re-ensured for the duration of start() rather than only once
    // beforehand (a single mkdir would lose to that wipe).
    const tag = "claustrum-contract";
    const vaultDataDir = join(tmpdir(), `cke2e-${process.pid}-${tag}`, "data", "cortexkit", MODULE_ID);
    const ensureVaultDataDir = setInterval(() => {
      try {
        mkdirSync(vaultDataDir, { recursive: true });
      } catch {
        // Parent may not exist yet, or Rig may be mid-wipe; the next tick retries.
      }
    }, 10);

    try {
      rig = await Rig.start({
        tag,
        modules: [
          {
            moduleId: MODULE_ID,
            program: CLAUSTRUM_BIN,
            env: { CK_MASTER_KEY_PATH: masterKeyPath },
          },
        ],
      });
    } finally {
      clearInterval(ensureVaultDataDir);
    }
    // 30s, matching the other rig suites. Bun's 5s default is not enough: starting a rig
    // execs freshly-copied binaries, and on macOS the first exec of a new inode pays a
    // security-assessment cost of roughly a second per binary (CONSTRAINTS #10657).
  }, 30_000);

  afterAll(async () => {
    await settleCleanup([
      async () => {
        if (rig) await rig.stop();
      },
      () => {
        if (secretsRoot) rmSync(secretsRoot, { recursive: true, force: true });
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
      // infers it later: claustrum's compiled default is `claustrum` itself
      // (credentials-core/src/contract.rs MODULE_ID, re-exported as DEFAULT_MODULE_ID
      // in credentials-module/src/main.rs), identical to its configured id, so a
      // module that never received SUBC_MODULE_ID falls back to exactly the string
      // this asserts. Identity RESOLUTION is therefore untested for claustrum, and
      // untestable in a production-shaped config -- proving it would need claustrum
      // configured under some other id, which would prove registration over a
      // configuration production does not use. What this does prove is ADMISSION
      // ONLY: the module reached HELLO and was admitted. It does not prove the
      // daemon delivered SUBC_MODULE_ID (or any other descriptor field).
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
    // claustrum declares owns_schema: true (credentials-module manifest), so unlike
    // insula it must materialise a store -- the same shape as engram.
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
    // what comes after. claustrum's boot gate (resolve master key -> open store ->
    // migrate -> reconcile) runs AFTER HELLO_ACK, so a module that registers and
    // then dies on a missing key would satisfy the catalog check above. Spend a
    // settle window and look again. The store assertion covers the descriptor path
    // specifically; this covers everything after it.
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
