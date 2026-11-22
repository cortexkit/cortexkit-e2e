// The prefrontal modules' contract through the real production spine: real ck-subc
// daemon -> supervised prefrontal core (module id prefrontal) AND routing (module id striatum), together.
//
// TWO MODULES, ONE REPOSITORY, ONE RIG. They ship from the same checkout and are
// deployed side by side, so supervising them together tests the arrangement
// production actually runs -- and it is the only way to catch the two claiming or
// colliding on each other's identity or store, which separate rigs could not see.
//
// Deliberately NOT covered: what either module does (routing decisions, core
// orchestration). Those are prefrontal's to test in its own workspace. What no
// single repository can check from inside itself is whether the built binaries
// still speak the supervision protocol the deployed daemon expects.

import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { SubcClient } from "@cortexkit/subc-client";

import { binExists, prefrontalCoreBin, striatumBin } from "../src/bin.js";
import { Rig, subcCoreBin, RIG_STOP_TIMEOUT_MS } from "../src/rig.js";
import { settleCleanup } from "./helpers/cleanup.js";

const CORE_BIN = prefrontalCoreBin();
const ROUTING_BIN = striatumBin();
const SUBC_CORE_BIN = subcCoreBin();

// Production identities, mirrored from the deployed subc.jsonc entries. Neither is
// reserved there, so neither is marked reserved here -- doing so would prove
// registration over a configuration production does not use.
//
// Both declare owns_schema: true (crates/*/src/main.rs), so unlike insula and
// subc-mcp both must materialise a managed store. That makes each module the
// other's positive control for the storage assertion: two stores must appear, and
// neither test needs a third module supervised purely to prove the root exists.
const CORE_MODULE_ID = "prefrontal";
const ROUTING_MODULE_ID = "striatum";

const dependencies = [
  ["ck-prefrontal", CORE_BIN, binExists(CORE_BIN)],
  ["ck-striatum", ROUTING_BIN, binExists(ROUTING_BIN)],
  ["ck-subc", SUBC_CORE_BIN, binExists(SUBC_CORE_BIN)],
] as const;
const requireDependencies = !!process.env.CKE2E_REQUIRE_BINS || process.env.CI === "true" || process.env.CI === "1";
const missing = dependencies.filter(([, , present]) => !present);

/**
 * Run the suite, or fail loudly when its binaries are absent and the environment
 * demands them. A plain skip is right on a laptop that has not built prefrontal
 * and wrong in CI, where a missing binary means the build step regressed and the
 * suite would otherwise vanish while the run stayed green.
 */
function gated(body: () => void): void {
  if (missing.length === 0) {
    describe("Prefrontal module contract", body);
    return;
  }
  const details = missing.map(([dependency, path]) => `${dependency} @ ${path}`).join(", ");
  const name = `Prefrontal module contract [missing: ${missing.map(([dependency]) => dependency).join(", ")}]`;
  if (requireDependencies) {
    describe(name, () => {
      test("required dependencies are available", () => {
        throw new Error(
          `[prefrontal-contract] required dependencies missing: ${details}. ` +
            `Build them: (cd prefrontal && cargo build --locked -p prefrontal-core-module --bin ck-prefrontal) and ` +
            `(cd striatum && cargo build --locked -p striatum-module --bins).`,
        );
      });
    });
    return;
  }
  // eslint-disable-next-line no-console
  console.warn(`[prefrontal-contract] skipping locally: ${name}`);
  describe.skip(name, body);
}

gated(() => {
  let rig: Rig;

  beforeAll(async () => {
    rig = await Rig.start({
      tag: "prefrontal-contract",
      modules: [
        { moduleId: CORE_MODULE_ID, program: CORE_BIN },
        { moduleId: ROUTING_MODULE_ID, program: ROUTING_BIN },
      ],
      beforeStart(paths) {
        // Production core refuses to open a store that has no operator verifier
        // attestation, fresh ones included (verifier_not_attested), and after two
        // refused boots it comes up read-only without its store. An operator records
        // the attestation before first boot; prefrontal's own rig harness does it the
        // same way (prefrontal tests/docker/lib/attest-core-store.ts).
        const store = join(paths.dataHome, "cortexkit", CORE_MODULE_ID, "store.db");
        mkdirSync(dirname(store), { recursive: true });
        const attested = spawnSync(
          CORE_BIN,
          ["--attest-identity-verifier", store, "cortexkit-e2e rig", `cortexkit-e2e prefrontal-contract rig ${paths.dataHome}`],
          { encoding: "utf8", env: process.env, timeout: 30_000 },
        );
        if (attested.status !== 0) {
          throw new Error(`core store attestation failed (${attested.status}): ${attested.stderr} ${attested.error ?? ""}`);
        }
      },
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
  }, RIG_STOP_TIMEOUT_MS);

  test("both modules register under their own ids in one catalog", async () => {
    const client = await SubcClient.connect({ connectionFile: rig.connectionFile });
    try {
      const catalog = await client.catalogList();
      const ids = catalog.map((module) => module.module_id);
      // NOTE this proves ADMISSION, not identity resolution. Both compiled defaults
      // equal their configured ids (DEFAULT_MODULE_ID in prefrontal's
      // crates/prefrontal-core-module/src/main.rs and in striatum's
      // crates/striatum-module/src/main.rs), so a module that never
      // received SUBC_MODULE_ID would fall back to exactly the string asserted here.
      // Only callosum, whose compiled default differs from its configured id, can
      // prove the variable arrived. Stated so a later reader does not infer coverage
      // that is not present.
      expect(ids, `catalog: ${ids.join(", ")}`).toContain(CORE_MODULE_ID);
      expect(ids, `catalog: ${ids.join(", ")}`).toContain(ROUTING_MODULE_ID);
      // The pair is the point: one registration each, no collision, no module
      // adopting the other's name. Two sibling binaries from one repository is
      // exactly the arrangement where a shared constant could produce one id twice.
      expect(ids.filter((id) => id === CORE_MODULE_ID)).toHaveLength(1);
      expect(ids.filter((id) => id === ROUTING_MODULE_ID)).toHaveLength(1);
    } finally {
      client.close();
    }
  });

  test("each opens its own managed store, keyed to its own id", async () => {
    // Both declare owns_schema: true, so both must materialise a store, and the
    // daemon derives each path from the id that module CLAIMED. Two distinct stores
    // therefore prove the descriptors arrived AND were keyed separately -- a shared
    // or mis-keyed identity would land both modules in one database, which presents
    // as an empty store for one of them rather than as a misconfiguration.
    //
    // Each module is the other's positive control here: an absence is only evidence
    // if a present case would have been detectable the same way, and with two
    // required stores neither assertion can pass merely because the rig materialises
    // no storage at all.
    //
    // Waited for rather than asserted once: a module registers BEFORE it awaits its
    // descriptor and opens the store, so the rig's registration gate does not imply
    // the files exist yet.
    const moduleStores = join(rig.dir, "data", "cortexkit");
    const coreStore = join(moduleStores, CORE_MODULE_ID, "store.db");
    const routingStore = join(moduleStores, ROUTING_MODULE_ID, "store.db");
    const deadline = Date.now() + 15_000;
    while ((!existsSync(coreStore) || !existsSync(routingStore)) && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    const present = existsSync(moduleStores) ? readdirSync(moduleStores).sort() : [];
    expect(existsSync(coreStore), `stores present: ${present.join(", ")}`).toBe(true);
    expect(existsSync(routingStore), `stores present: ${present.join(", ")}`).toBe(true);
  }, { timeout: 30_000 });

  test("both stay registered rather than registering and exiting", async () => {
    // Registration proves each module reached HELLO; it does not prove either
    // survived what comes after. A module that registers and then dies would satisfy
    // the catalog check above, so spend a settle window and look again.
    await new Promise((resolve) => setTimeout(resolve, 2_000));
    const client = await SubcClient.connect({ connectionFile: rig.connectionFile });
    try {
      const ids = (await client.catalogList()).map((module) => module.module_id);
      expect(ids).toContain(CORE_MODULE_ID);
      expect(ids).toContain(ROUTING_MODULE_ID);
    } finally {
      client.close();
    }
  }, { timeout: 30_000 });

  test("neither module panicked and was restarted on its fresh store", () => {
    // The catalog checks above can't see a crash loop that settles: a module registers,
    // panics, and the supervisor restarts it until a start stays up. A catalog read
    // between attempts misses the module, but one after the settle finds it, so a
    // module that panics twice on a fresh store still passes "stays registered". The
    // daemon captures each module's stderr in run/logs/<id>.stderr.log, and a Rust
    // panic always writes "panicked at" there, so this reads the attempts directly.
    for (const id of [CORE_MODULE_ID, ROUTING_MODULE_ID]) {
      const log = join(rig.dir, "data", "cortexkit", "run", "logs", `${id}.stderr.log`);
      // The log must exist; otherwise an empty read would pass for the wrong reason.
      expect(existsSync(log), `${id} stderr log missing at ${log}`).toBe(true);
      const panics = readFileSync(log, "utf8").split("\n").filter((line) => line.includes("panicked at") || line.includes("boot failed"));
      expect(panics, `${id} panicked during startup:\n${panics.join("\n")}`).toEqual([]);
    }
  });

  test("core opened its store rather than falling back to read-only", () => {
    // The store file exists even when core refuses to open it, so its presence proves
    // nothing. Core's own tables do: its read-only fail-safe never creates them, and it
    // logs "no such table: ask_owner_lease" when it falls back. That table appears only
    // once core has opened and migrated the store. (This also checked provider_registry
    // until prefrontal deleted that table along with the plugin host provider registry.)
    const store = join(rig.dir, "data", "cortexkit", CORE_MODULE_ID, "store.db");
    const db = new Database(store, { readonly: true });
    try {
      const tables = db
        .query<{ name: string }, []>("SELECT name FROM sqlite_master WHERE type='table'")
        .all()
        .map((row) => row.name);
      expect(tables, `core store tables: ${tables.join(", ")}`).toContain("ask_owner_lease");
    } finally {
      db.close();
    }
  });
});
