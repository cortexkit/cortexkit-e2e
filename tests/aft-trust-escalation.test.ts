// Milestone 1c: the INVERSE-direction trust test — the security-meaningful half.
//
// The trust-cap test proves a third-party front cannot SET a privileged field on
// its own bind. This proves it cannot INHERIT one a first-party bind set on the
// SAME project_root either. AFT resolves config per-root with overlay semantics,
// so a field the second bind does not set keeps the first bind's value — letting
// a low-trust bind inherit a high-trust bind's capability on a shared root.
//
// url_fetch_allow_private is an SSRF-class capability (lets a tool fetch private/
// loopback URLs). We assert with a REAL loopback server so "allowed" means the
// private resource was actually reached, not an error-type guess:
//   runner sets url_fetch_allow_private on root R   -> runner reaches the server
//   mcp:generic binds R with NO such tier           -> must NOT reach it
//   control: mcp:generic on a fresh root            -> blocked (capability off)
//
// Until AFT switches config resolution from overlay to reset semantics (or to
// per-(root, trust) config), the mcp:generic-on-shared-root case INHERITS the
// capability and this test FAILS — by design, as a regression lock. It flips
// green when the leak is closed.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";

import { type ConfigTier, SubcClient } from "@cortexkit/subc-client";

import { Rig } from "../src/rig.js";
import { routeOpenWithRetry } from "../src/route.js";

const AFT_BIN = process.env.AFT_BIN ?? join(homedir(), "Work/Projects/CortexKit/aft/target/debug/aft");
const available = existsSync(AFT_BIN);
if (!available) {
  // eslint-disable-next-line no-console
  console.warn(`[aft-trust-escalation] skipping: ${AFT_BIN} not built`);
}

const PRIVATE_MARKER = "PRIVATE-SSRF-MARKER";

function allowPrivateTier(): ConfigTier {
  return {
    tier: "user",
    source: join(homedir(), ".config/cortexkit/aft.jsonc"),
    doc: JSON.stringify({ url_fetch_allow_private: true }),
  };
}

describe.if(available)("W5 inverse trust: mcp:* must not inherit a first-party capability", () => {
  let rig: Rig;
  let client: SubcClient;
  let server: ReturnType<typeof Bun.serve>;
  let privateUrl: string;
  const roots: string[] = [];

  beforeAll(async () => {
    server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch: () => new Response(`# ${PRIVATE_MARKER}\n\nbody\n`, { headers: { "content-type": "text/markdown" } }),
    });
    privateUrl = `http://127.0.0.1:${server.port}/doc.md`;

    rig = await Rig.start({ tag: "trust-esc", modules: [{ moduleId: "aft", program: AFT_BIN }] });
    client = await SubcClient.connect({ connectionFile: rig.connectionFile });
    const deadline = Date.now() + 10_000;
    while (Date.now() < deadline) {
      if ((await client.catalogList()).some((e) => e.module_id === "aft")) break;
      await new Promise((r) => setTimeout(r, 100));
    }
  });

  afterAll(() => {
    client?.close();
    rig?.stop();
    server?.stop(true);
    for (const r of roots) rmSync(r, { recursive: true, force: true });
  });

  function freshRoot(): string {
    const r = mkdtempSync(join(tmpdir(), "cke2e-esc-"));
    roots.push(r);
    return r;
  }

  async function outlinesReachPrivate(harness: string, root: string, withTier: boolean): Promise<boolean> {
    const ch = await routeOpenWithRetry(
      client,
      { kind: "tool_provider", module_id: "aft" },
      { project_root: root, harness, session: `${harness}-${root.slice(-5)}` },
      withTier ? [allowPrivateTier()] : [],
    );
    const res = await client.request(ch, { name: "outline", arguments: { target: privateUrl } });
    return JSON.stringify(res).includes(PRIVATE_MARKER);
  }

  test("first-party runner with the capability reaches the private URL (baseline)", async () => {
    const root = freshRoot();
    expect(await outlinesReachPrivate("runner", root, true)).toBe(true);
  });

  test("capability is off by default: mcp:generic on a fresh root is blocked", async () => {
    const root = freshRoot();
    expect(await outlinesReachPrivate("mcp:generic", root, false)).toBe(false);
  });

  // KNOWN-FAILING regression lock: AFT's config resolution currently uses overlay
  // semantics, so mcp:generic inherits runner's url_fetch_allow_private on a shared
  // root (confirmed leak, AFT fixing it with reset semantics). Marked `failing` so
  // the suite stays green while the leak exists AND auto-alerts the moment the fix
  // lands (the test starts passing -> `failing` flips red -> remove this marker).
  test.failing("mcp:generic must NOT inherit runner's capability on a shared root", async () => {
    const shared = freshRoot();
    // runner legitimately enables the capability on this root.
    expect(await outlinesReachPrivate("runner", shared, true)).toBe(true);
    // mcp:generic binds the SAME root WITHOUT the tier; it must not inherit it.
    expect(await outlinesReachPrivate("mcp:generic", shared, false)).toBe(false);
  });
});
