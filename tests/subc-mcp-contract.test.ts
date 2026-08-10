// The subc-mcp gateway's module contract through the real production spine: real
// ck-subc daemon -> supervised ck-subc-mcp. Covers what the module owes the daemon
// on the supervision path -- spawn, registration identity, and the storage
// declaration it makes.
//
// WHY THIS SUITE EXISTS AT ALL, since subc-mcp already has upstream integration
// tests: ck-subc-mcp is the only binary in the reviewed subconscious pin that
// nothing on our side compiles. CI builds `-p subc-core --bins`, which
// transitively compiles subc-control, subc-jsonc, subc-protocol and subc-transport,
// so those are exercised; this binary was neither built nor run here. A pinned
// member no consumer builds is unfalsified rather than verified, which is exactly
// how the callosum pin reached a state where it could not compile against its own
// reviewed counterpart. The BUILD is most of the value; the assertions below are
// the part that proves the built thing still speaks the protocol.
//
// Deliberately NOT covered: the MCP protocol surface itself (tools, prompts,
// resources) and the shim transport. Those are subc-mcp's own to test and it does,
// with a stdio harness this repository has no reason to duplicate. What only this
// repository can see is the seam: a real daemon supervising a real gateway.

import { mkdtempSync, existsSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { SubcClient } from "@cortexkit/subc-client";

import { binExists, callosumBin, subcMcpBin } from "../src/bin.js";
import { Rig, subcCoreBin } from "../src/rig.js";
import { settleCleanup } from "./helpers/cleanup.js";

const SUBC_MCP_BIN = subcMcpBin();
const SUBC_CORE_BIN = subcCoreBin();
// A module that DOES own managed storage, supervised alongside subc-mcp purely as the
// positive control for the storage assertion below. See the comment there: without a
// module that materialises a store in the same rig, "subc-mcp has no store" is satisfied
// by a rig that materialises no stores at all.
const CALLOSUM_BIN = callosumBin();

// Production identity, mirrored exactly: the module id is the deployed subc.jsonc
// key, and module mode is the subcommand that entry passes. Verified against the
// live fleet, where `ck module list` reports subc-mcp running under this id.
const MODULE_ID = "subc-mcp";
const MODULE_ARGS = ["module"] as const;
// The control module for the storage assertion. Its own contract is covered by
// tests/callosum-contract.test.ts; here it exists only to prove a store CAN appear.
const CONTROL_MODULE_ID = "callosum";

const dependencies = [
  ["ck-subc-mcp", SUBC_MCP_BIN, binExists(SUBC_MCP_BIN)],
  ["ck-subc", SUBC_CORE_BIN, binExists(SUBC_CORE_BIN)],
  ["ck-callosum", CALLOSUM_BIN, binExists(CALLOSUM_BIN)],
] as const;
const requireDependencies = !!process.env.CKE2E_REQUIRE_BINS || process.env.CI === "true" || process.env.CI === "1";
const missing = dependencies.filter(([, , present]) => !present);

/**
 * Run the suite, or fail loudly when its binaries are absent and the environment
 * says they are required. A suite that quietly skips in CI is the masking defect
 * this repository already fixed once: the build step regresses, the suite
 * vanishes, and the run stays green because nothing failed.
 */
function gated(body: () => void): void {
  if (missing.length === 0) {
    describe("subc-mcp module contract", body);
    return;
  }
  const details = missing.map(([dependency, path]) => `${dependency} @ ${path}`).join(", ");
  const name = `subc-mcp module contract [missing: ${missing.map(([dependency]) => dependency).join(", ")}]`;
  if (requireDependencies) {
    describe(name, () => {
      test("required dependencies are available", () => {
        throw new Error(
          `[subc-mcp-contract] required dependencies missing: ${details}. ` +
            `Build them: (cd subconscious && cargo build -p subc-core -p subc-mcp --bins).`,
        );
      });
    });
    return;
  }
  // eslint-disable-next-line no-console
  console.warn(`[subc-mcp-contract] skipping locally: ${name}`);
  describe.skip(name, body);
}

const roots: string[] = [];

/**
 * The smallest profile callosum will start with: only a device key is required.
 *
 * FED_PROFILE is a PATH to a profile file, not the profile's contents -- passing the
 * JSON inline makes the module report "could not read profile '<the json>'", which
 * reads like a malformed profile rather than a wrong argument kind.
 */
function callosumProfile(): string {
  const root = mkdtempSync(join(tmpdir(), "cke2e-mcp-control-"));
  roots.push(root);
  const keyPath = join(root, "device-key.json");
  const keygen = spawnSync(CALLOSUM_BIN, ["keygen", keyPath], { encoding: "utf8" });
  if (keygen.status === null) {
    throw new Error(
      `callosum keygen was killed before exiting (signal ${String(keygen.signal)}). ` +
        `On macOS the first exec of a newly built binary can block in the security scan; ` +
        `run ${CALLOSUM_BIN} keygen once by hand to warm it.`,
    );
  }
  if (keygen.status !== 0) throw new Error(`callosum keygen failed: ${keygen.stderr}`);
  const profilePath = join(root, "profile.json");
  writeFileSync(profilePath, JSON.stringify({ device_key_path: keyPath }, null, 2));
  return profilePath;
}

gated(() => {
  let rig: Rig;

  beforeAll(async () => {
    rig = await Rig.start({
      tag: "subc-mcp-contract",
      modules: [
        {
          moduleId: MODULE_ID,
          program: SUBC_MCP_BIN,
          args: [...MODULE_ARGS],
          // NOT reserved, matching the deployed configuration. subc-mcp holds no
          // reserved entry in the live subc.jsonc, so marking it reserved here
          // would prove registration over a configuration production does not use.
        },
        {
          moduleId: CONTROL_MODULE_ID,
          program: CALLOSUM_BIN,
          env: { FED_PROFILE: callosumProfile() },
        },
      ],
    });
    // 30s, matching the other rig suites. Bun's 5s default is not enough: starting a
    // rig execs freshly-pinned binaries, and on macOS the first exec of a new inode
    // pays a security-assessment cost (CONSTRAINTS #10657).
  }, 30_000);

  afterAll(async () => {
    await settleCleanup([
      async () => {
        if (rig) await rig.stop();
      },
      () => {
        for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
      },
    ]);
  });

  test("registers under the configured id and is reachable in the catalog", async () => {
    const client = await SubcClient.connect({ connectionFile: rig.connectionFile });
    try {
      const catalog = await client.catalogList();
      const entry = catalog.find((module) => module.module_id === MODULE_ID);
      // The catalog reports the id the module CLAIMED in its HELLO rather than the
      // config key (subc-core control.rs builds the entry from the HELLO manifest).
      //
      // WHAT THAT DOES AND DOES NOT ESTABLISH, since the obvious reading is too
      // strong. subc-mcp has NO compiled-in default id, and module mode refuses to
      // start at all without SUBC_MODULE_ID: require_spawn_attestation demands both
      // it and SUBC_LAUNCH_NONCE, exiting non-zero otherwise (subconscious
      // crates/subc-mcp/src/main.rs:2217-2233), because an unattested facade would
      // bind as the trusted `direct` principal instead of `reserved:<module_id>`.
      // Verified by running the binary with the variable unset: it exits 1 naming
      // that requirement.
      //
      // So finding it here does prove the variable arrived -- but by a different
      // mechanism than callosum, where a module missing the variable registers under
      // a DIFFERENT name. Here it would not start, so the rig's registration gate
      // fails before this test runs.
      //
      // Stated because the sibling suites (engram, insula) look identical and prove
      // strictly less: their compiled defaults equal their configured ids, so a
      // module that never received the variable falls back to exactly the string
      // asserted. Same assertion, three different strengths.
      expect(entry, `catalog: ${catalog.map((module) => module.module_id).join(", ")}`).toBeDefined();
    } finally {
      client.close();
    }
  });

  test("declines managed storage and so opens no store", async () => {
    // subc-mcp is a gateway: its supervision manifest sets owns_schema false and
    // every grant empty (subconscious crates/subc-mcp/src/main.rs supervision_bindings),
    // because per-call identity is supplied when a route is opened rather than held
    // by the registration. So unlike callosum it must NOT materialise a store.
    //
    // This is the assertion that would catch the gateway quietly acquiring managed
    // storage -- a change in what it owns, not merely how it is configured. Verified
    // against the live fleet, which has no subc-mcp store directory while callosum,
    // engram, thalamus and others do.
    //
    // THE CONTROL IS THE LOAD-BEARING PART. An absence is only evidence if a present
    // case would have been detectable the same way, and the first version of this test
    // was vacuous for exactly that reason: measured, the store root did not exist at
    // all (`store root exists: false, entries: []`), so "no subc-mcp store" was true
    // because the rig had materialised no stores whatsoever. It would have passed
    // against a subc-mcp that acquired storage, had the layout moved.
    //
    // So callosum is supervised in this same rig purely to make the negative legible:
    // it owns managed storage, its store must appear, and only once it HAS appeared is
    // subc-mcp's absence a statement about subc-mcp. Waiting on the control also
    // removes the timing hazard -- the daemon materialises a store shortly AFTER
    // registration, so an immediate check would report absence for a module that opens
    // one a moment later.
    const moduleStores = join(rig.dir, "data", "cortexkit");
    const controlStore = join(moduleStores, CONTROL_MODULE_ID, "store.db");
    const store = join(moduleStores, MODULE_ID, "store.db");
    const deadline = Date.now() + 10_000;
    while (!existsSync(controlStore) && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 50));

    const present = existsSync(moduleStores) ? readdirSync(moduleStores) : [];
    expect(existsSync(controlStore), `control store missing; stores present: ${present.join(", ")}`).toBe(true);
    expect(existsSync(store), `stores present: ${present.join(", ")}`).toBe(false);
  }, { timeout: 15_000 });

  test("stays live in the catalog after registration rather than exiting", async () => {
    // Registration proves the module got as far as HELLO. It does not prove the
    // module survived what follows -- subc-mcp awaits HELLO_ACK and then serves, and
    // a gateway that registered and immediately died would still be in the catalog
    // from this test's first assertion. Reading liveness after a settle window is
    // what separates "started" from "running".
    await new Promise((resolve) => setTimeout(resolve, 1_000));
    const client = await SubcClient.connect({ connectionFile: rig.connectionFile });
    try {
      const catalog = await client.catalogList();
      const entry = catalog.find((module) => module.module_id === MODULE_ID);
      expect(entry, `catalog: ${catalog.map((module) => module.module_id).join(", ")}`).toBeDefined();
    } finally {
      client.close();
    }
  }, { timeout: 15_000 });
});
