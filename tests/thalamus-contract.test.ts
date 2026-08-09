// The thalamus proxy module's contract through the real production spine: real
// ck-subc daemon -> supervised thalamus -> a management route carrying proxy.status.
//
// THIS SUITE PROVES SOMETHING NONE OF THE OTHERS CAN. Every other module here is
// asserted against by looking at where its store landed, which tests the daemon's
// half only because those modules derive the path from the id they claimed -- a
// self-keying module would land correctly by AGREEING WITH THE CONVENTION rather
// than by reading what the daemon sent, and the assertion could not tell the
// difference. thalamus resolves its descriptor from the HELLO_ACK and PUBLISHES
// which source it used (`daemon` or `dev-fallback`, crates/thalamus-module/src/main.rs
// resolve_descriptor), so consumption is directly observable rather than inferred.
//
// Deliberately NOT covered: proxy forwarding, capture, and the compaction transform.
// thalamus tests those hermetically in its own workspace. Note that its real-daemon
// suite is #[ignore]d and nothing in its CI passes --ignored, so the supervision path
// it covers runs nowhere on its side -- which is the gap this file closes.

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { SubcClient } from "@cortexkit/subc-client";

import { binExists, thalamusBin } from "../src/bin.js";
import { Rig, subcCoreBin } from "../src/rig.js";
import { routeOpenWithRetry } from "../src/route.js";
import { settleCleanup } from "./helpers/cleanup.js";

const THALAMUS_BIN = thalamusBin();
const SUBC_CORE_BIN = subcCoreBin();

// Production identity, mirrored from the deployed subc.jsonc entry: id `thalamus`,
// no args, not reserved.
const MODULE_ID = "thalamus";

const dependencies = [
  ["ck-thalamus", THALAMUS_BIN, binExists(THALAMUS_BIN)],
  ["ck-subc", SUBC_CORE_BIN, binExists(SUBC_CORE_BIN)],
] as const;
const requireDependencies = !!process.env.CKE2E_REQUIRE_BINS || process.env.CI === "true" || process.env.CI === "1";
const missing = dependencies.filter(([, , present]) => !present);

/**
 * Run the suite, or fail loudly when its binaries are absent and the environment
 * demands them. A plain skip is right on a laptop that has not built thalamus and
 * wrong in CI, where a missing binary means the build step regressed and the suite
 * would otherwise vanish while the run stayed green.
 */
function gated(body: () => void): void {
  if (missing.length === 0) {
    describe("Thalamus module contract", body);
    return;
  }
  const details = missing.map(([dependency, path]) => `${dependency} @ ${path}`).join(", ");
  const name = `Thalamus module contract [missing: ${missing.map(([dependency]) => dependency).join(", ")}]`;
  if (requireDependencies) {
    describe(name, () => {
      test("required dependencies are available", () => {
        throw new Error(
          `[thalamus-contract] required dependencies missing: ${details}. ` +
            `Build it: (cd thalamus && cargo build --locked -p thalamus-module --bins).`,
        );
      });
    });
    return;
  }
  // eslint-disable-next-line no-console
  console.warn(`[thalamus-contract] skipping locally: ${name}`);
  describe.skip(name, body);
}

gated(() => {
  let rig: Rig;
  let proxyRoot: string;

  beforeAll(async () => {
    // Owned by this suite rather than derived from rig.dir, which does not exist until
    // Rig.start returns -- and these paths are needed as spawn environment, so they
    // have to be decided first.
    proxyRoot = mkdtempSync(join(tmpdir(), "cke2e-thalamus-"));
    rig = await Rig.start({
      tag: "thalamus-contract",
      modules: [
        {
          moduleId: MODULE_ID,
          program: THALAMUS_BIN,
          env: {
            // PORT ZERO IS LOAD-BEARING, not tidiness: the deployed config binds
            // 127.0.0.1:8378 and the developer fleet holds it, so reusing the
            // production value would make this suite fail on any machine running
            // thalamus while passing in CI -- the worst combination, because the
            // failure would look like a defect only on the machine that could
            // debug it. thalamus's own e2e binds :0 for the same reason.
            AIPROXY_LISTEN: "127.0.0.1:0",
            // Kept in a suite-owned temp root so nothing lands in the developer's
            // real capture directories. AIPROXY_STATE_DIR matters most: it defaults
            // to a shared temp path keyed only by module id, so two rigs running
            // concurrently would collide on it.
            AIPROXY_CAPTURE_DIR: join(proxyRoot, "capture"),
            AIPROXY_STATE_DIR: join(proxyRoot, "state"),
            AIPROXY_RESPONSE_DUMP_DIR: join(proxyRoot, "response-dump"),
          },
        },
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
      () => {
        if (proxyRoot) rmSync(proxyRoot, { recursive: true, force: true });
      },
    ]);
  });

  test("registers under the configured id and is reachable in the catalog", async () => {
    const client = await SubcClient.connect({ connectionFile: rig.connectionFile });
    try {
      const catalog = await client.catalogList();
      const entry = catalog.find((module) => module.module_id === MODULE_ID);
      // NOTE this proves ADMISSION, not identity resolution: thalamus's compiled
      // default is `thalamus` (main.rs:85), identical to its configured id, so a
      // module that never received SUBC_MODULE_ID would fall back to exactly the
      // string asserted here. Only callosum, whose compiled default differs, and
      // subc-mcp, which refuses to start without the variable, can prove delivery.
      expect(entry, `catalog: ${catalog.map((module) => module.module_id).join(", ")}`).toBeDefined();
    } finally {
      client.close();
    }
  });

  test("consumes the daemon's storage descriptor rather than falling back", async () => {
    // THE ONE ASSERTION IN THIS REPOSITORY THAT DIRECTLY PROVES DESCRIPTOR DELIVERY.
    // resolve_descriptor returns `daemon` when the HELLO_ACK carried a usable
    // descriptor and `dev-fallback` when it did not, and proxy.status publishes the
    // choice -- so a daemon that stopped sending descriptors, or a module that
    // stopped reading them, flips this value instead of silently landing on the
    // conventional path. Everywhere else that failure is invisible.
    const client = await SubcClient.connect({ connectionFile: rig.connectionFile });
    try {
      const channel = await routeOpenWithRetry(
        client,
        { kind: "management_surface", module_id: MODULE_ID },
        { project_root: rig.dir, harness: "cke2e", session: "thalamus-contract" },
      );
      const status = await client.request(channel, { method: "proxy.status" });
      const result = (status as { result?: Record<string, unknown> }).result ?? status;
      const storage = (result as Record<string, unknown>).storage as Record<string, unknown> | undefined;
      expect(storage, `proxy.status: ${JSON.stringify(result)}`).toBeDefined();
      expect(storage?.descriptor_source, `storage: ${JSON.stringify(storage)}`).toBe("daemon");
      expect(storage?.ok, `storage: ${JSON.stringify(storage)}`).toBe(true);
    } finally {
      client.close();
    }
  }, { timeout: 30_000 });

  test("stays registered rather than registering and exiting", async () => {
    // Registration proves the module reached HELLO; it does not prove it survived
    // what comes after. A module that registers and then dies would satisfy the
    // catalog check above, so spend a settle window and look again.
    await new Promise((resolve) => setTimeout(resolve, 2_000));
    const client = await SubcClient.connect({ connectionFile: rig.connectionFile });
    try {
      const ids = (await client.catalogList()).map((module) => module.module_id);
      expect(ids).toContain(MODULE_ID);
    } finally {
      client.close();
    }
  }, { timeout: 30_000 });
});
