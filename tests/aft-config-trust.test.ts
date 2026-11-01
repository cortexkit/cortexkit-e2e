// Config trust through the real spine, file-based model (config unification).
//
// AFT now reads its config ONLY from the on-disk CortexKit files, never from the
// route.open wire — so a front (runner or mcp:*) cannot push config. Trust is
// per-TIER FILE and harness-independent:
//   USER file    ($XDG_CONFIG_HOME/cortexkit/aft.jsonc)  = trusted   -> privileged field HONORED
//   PROJECT file (<root>/.cortexkit/aft.jsonc, in-repo)  = untrusted -> privileged field DROPPED
// and the result is IDENTICAL whether the binding harness is "runner" (first
// party) or "mcp:generic" (third-party front) — harness identity no longer
// affects config at all. This is the structural close that eliminates the whole
// cross-bind escalation class (it replaces the old wire-tier trust-cap +
// inheritance-escalation tests, which exercised a wire path that no longer exists).
//
// Observable: url_fetch_allow_private is a privileged field. With it honored, an
// `outline` of a private loopback URL reaches the server (real fetch); dropped,
// it is blocked. A real loopback server makes "reached" unambiguous.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { SubcClient } from "@cortexkit/subc-client";

import { Rig } from "../src/rig.js";
import { routeOpenWithRetry } from "../src/route.js";
import { aftBin } from "../src/bin.js";
import { settleCleanup } from './helpers/cleanup.js';
import { requiredBinsAvailable } from './helpers/required-bins.js';

const AFT_BIN = aftBin();
const available = requiredBinsAvailable(
  "aft-config-trust",
  [["aft", AFT_BIN]],
  "Build it: (cd aft && cargo build --bin aft).",
);

const PRIVATE_MARKER = "PRIVATE-CONFIG-MARKER";
const PRIVILEGED = JSON.stringify({ url_fetch_allow_private: true });

describe.if(available)("AFT config trust: per-tier file, harness-independent", () => {
  let server: ReturnType<typeof Bun.serve>;
  let privateUrl: string;

  beforeAll(async () => {
    server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch: () => new Response(`# ${PRIVATE_MARKER}\n`, { headers: { "content-type": "text/markdown" } }),
    });
    privateUrl = `http://127.0.0.1:${server.port}/doc.md`;
  }, 30_000);

  afterAll(async () => {
    await server?.stop(true);
  });

  function setProjectPrivileged(root: string): void {
    const dir = join(root, ".cortexkit");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "aft.jsonc"), PRIVILEGED);
  }

  // Each config world gets a fresh scope and root: AFT caches resolved config
  // per-root, and a scope's workdir must not change between harnesses or calls.
  async function reachesPrivate(harness: string, tier?: "user" | "project"): Promise<boolean> {
    const root = mkdtempSync(join(tmpdir(), "cke2e-cfg-"));
    let rig: Rig | undefined;
    let client: SubcClient | undefined;
    try {
      if (tier === "project") setProjectPrivileged(root);
      rig = await Rig.start({
        tag: "config-trust",
        modules: [{ moduleId: "aft", program: AFT_BIN }],
        scopeOwner: { workdir: root, targets: ["aft"] },
        beforeStart: ({ configHome }) => {
          if (tier === "user") writeFileSync(join(configHome, "cortexkit", "aft.jsonc"), PRIVILEGED);
        },
      });
      client = await SubcClient.connect({ connectionFile: rig.connectionFile });
      const ch = await routeOpenWithRetry(client, { kind: "tool_provider", module_id: "aft" }, {
        project_root: root,
        harness,
        session: `${harness}-${root.slice(-6)}`,
      }, { scope: rig.scope });
      // AFT refuses a tool call on a scoped route unless it names its catalog preset. "head"
      // is what AFT gives an unscoped call by default, so the trust results stay comparable.
      const res = await client.request(ch, { name: "outline", arguments: { target: privateUrl }, preset: "head" });
      return JSON.stringify(res).includes(PRIVATE_MARKER);
    } finally {
      await settleCleanup([() => client?.close(), () => rig?.stop()]);
      rmSync(root, { recursive: true, force: true });
    }
  }

  test("baseline: no config anywhere -> capability off (blocked)", async () => {
    expect(await reachesPrivate("runner")).toBe(false);
  }, 120_000);

  test("USER file privileged field is HONORED — for runner AND mcp:generic", async () => {
    // The user's own trusted config is honored regardless of which harness binds —
    // even a third-party mcp front, because it came from the user's disk, not the wire.
    expect(await reachesPrivate("runner", "user")).toBe(true);
    expect(await reachesPrivate("mcp:generic", "user")).toBe(true);
  }, 240_000);

  test("PROJECT file privileged field is DROPPED — for runner AND mcp:generic", async () => {
    // An in-repo project file is untrusted: privileged fields are dropped no matter
    // who binds. The first-party runner gets no special pass either.
    expect(await reachesPrivate("runner", "project")).toBe(false);
    expect(await reachesPrivate("mcp:generic", "project")).toBe(false);
  }, 240_000);
});
