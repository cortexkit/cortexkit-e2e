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

import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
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
  let rig: Rig;
  let client: SubcClient;
  let server: ReturnType<typeof Bun.serve>;
  let privateUrl: string;
  const roots: string[] = [];

  beforeAll(async () => {
    server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch: () => new Response(`# ${PRIVATE_MARKER}\n`, { headers: { "content-type": "text/markdown" } }),
    });
    privateUrl = `http://127.0.0.1:${server.port}/doc.md`;

    rig = await Rig.start({ tag: "config-trust", modules: [{ moduleId: "aft", program: AFT_BIN }] });
    client = await SubcClient.connect({ connectionFile: rig.connectionFile });
    const deadline = Date.now() + 10_000;
    while (Date.now() < deadline) {
      if ((await client.catalogList()).some((e) => e.module_id === "aft")) break;
      await new Promise((r) => setTimeout(r, 100));
    }
  }, 30_000);

  afterEach(() => {
    // The user file is shared across the rig; clear it so each test fully
    // specifies its own config world (no leakage between tiers/tests).
    rmSync(rig.userAftConfigPath, { force: true });
  });

  afterAll(async () => {
    await settleCleanup([() => client?.close(), () => rig?.stop(), () => server?.stop(true)]);
    for (const root of roots) rmSync(root, { recursive: true, force: true });
  });

  // Each scenario uses a FRESH root: AFT caches resolved config per-root, so a
  // fresh root forces a fresh resolve reading the current file state.
  function freshRoot(): string {
    const r = mkdtempSync(join(tmpdir(), "cke2e-cfg-"));
    roots.push(r);
    return r;
  }

  function setUserPrivileged(): void {
    mkdirSync(join(rig.configHome, "cortexkit"), { recursive: true });
    writeFileSync(rig.userAftConfigPath, PRIVILEGED);
  }

  function setProjectPrivileged(root: string): void {
    const dir = join(root, ".cortexkit");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "aft.jsonc"), PRIVILEGED);
  }

  // Bind the root for `harness` (NO wire config — config is file-sourced now) and
  // report whether an outline of the private URL reached the loopback server.
  async function reachesPrivate(harness: string, root: string): Promise<boolean> {
    const ch = await routeOpenWithRetry(client, { kind: "tool_provider", module_id: "aft" }, {
      project_root: root,
      harness,
      session: `${harness}-${root.slice(-6)}`,
    });
    const res = await client.request(ch, { name: "outline", arguments: { target: privateUrl } });
    return JSON.stringify(res).includes(PRIVATE_MARKER);
  }

  test("baseline: no config anywhere -> capability off (blocked)", async () => {
    expect(await reachesPrivate("runner", freshRoot())).toBe(false);
  });

  test("USER file privileged field is HONORED — for runner AND mcp:generic", async () => {
    setUserPrivileged();
    // The user's own trusted config is honored regardless of which harness binds —
    // even a third-party mcp front, because it came from the user's disk, not the wire.
    expect(await reachesPrivate("runner", freshRoot())).toBe(true);
    expect(await reachesPrivate("mcp:generic", freshRoot())).toBe(true);
  });

  test("PROJECT file privileged field is DROPPED — for runner AND mcp:generic", async () => {
    // An in-repo project file is untrusted: privileged fields are dropped no matter
    // who binds. The first-party runner gets no special pass either.
    const r1 = freshRoot();
    setProjectPrivileged(r1);
    expect(await reachesPrivate("runner", r1)).toBe(false);

    const r2 = freshRoot();
    setProjectPrivileged(r2);
    expect(await reachesPrivate("mcp:generic", r2)).toBe(false);
  });
});
