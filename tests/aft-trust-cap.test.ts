// Milestone 1b: the W5 config trust-cap proven through the real spine.
//
// A first-party harness ("runner") is fully trusted, so a user-tier config doc
// it binds is honored. A third-party MCP front ("mcp:generic") is not — an
// inline user-tier doc it relays is downgraded user->project, so a USER-ONLY
// field in it is dropped. We assert that downgrade on a real, observable effect
// rather than on route.open succeeding (which proves nothing about the cap).
//
// The observable: restrict_to_project_root is a user-only field. With it honored,
// a read of an absolute path OUTSIDE the bind's project_root is rejected
// (path_outside_root). With it dropped, the read proceeds and returns content.
//   runner       -> field kept    -> read BLOCKED (path_outside_root)
//   mcp:generic  -> field dropped -> read PROCEEDS (outside file content returned)
//
// Each scenario uses its OWN project_root: AFT resolves config per-root and
// caches it, so a second bind to a root already configured by a different
// harness inherits the first bind's resolved config instead of re-resolving
// under its own trust. Distinct roots is also production-faithful (two harnesses
// would be two sessions on their own roots).

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";

import { type ConfigTier, SubcClient } from "@cortexkit/subc-client";

import { Rig } from "../src/rig.js";
import { routeOpenWithRetry } from "../src/route.js";

const AFT_BIN = process.env.AFT_BIN ?? join(homedir(), "Work/Projects/CortexKit/aft/target/debug/aft");
const available = existsSync(AFT_BIN);
if (!available) {
  // eslint-disable-next-line no-console
  console.warn(`[aft-trust-cap] skipping: ${AFT_BIN} not built (cargo build --bin aft)`);
}

// A user-tier config doc enabling the user-only restrict_to_project_root field.
// `source` is provenance metadata (AFT infers format from it); `tier` is the
// trust authority subc preserves verbatim.
function userTier(): ConfigTier {
  return {
    tier: "user",
    source: join(homedir(), ".config/cortexkit/aft.jsonc"),
    doc: JSON.stringify({ restrict_to_project_root: true }),
  };
}

describe.if(available)("W5 config trust-cap through real AFT", () => {
  let rig: Rig;
  let client: SubcClient;
  let outsideFile: string;
  const roots: string[] = [];

  beforeAll(async () => {
    // An absolute path OUTSIDE any project_root, in its own temp dir.
    const outsideDir = mkdtempSync(join(tmpdir(), "cke2e-outside-"));
    outsideFile = join(outsideDir, "secret.txt");
    writeFileSync(outsideFile, "OUTSIDE-ROOT-CONTENT\n");

    rig = await Rig.start({ tag: "trust-cap", modules: [{ moduleId: "aft", program: AFT_BIN }] });
    client = await SubcClient.connect({ connectionFile: rig.connectionFile });
    // Wait for aft to register.
    const deadline = Date.now() + 10_000;
    while (Date.now() < deadline) {
      if ((await client.catalogList()).some((e) => e.module_id === "aft")) break;
      await new Promise((r) => setTimeout(r, 100));
    }
  });

  afterAll(() => {
    client?.close();
    rig?.stop();
    for (const r of roots) rmSync(r, { recursive: true, force: true });
  });

  async function readOutside(harness: string): Promise<string> {
    // Fresh root per scenario so neither inherits the other's resolved config.
    const projectRoot = mkdtempSync(join(tmpdir(), "cke2e-proj-"));
    roots.push(projectRoot);
    const routeChannel = await routeOpenWithRetry(
      client,
      { kind: "tool_provider", module_id: "aft" },
      { project_root: projectRoot, harness, session: `cap-${harness}` },
      [userTier()],
    );
    const result = await client.request(routeChannel, {
      name: "read",
      arguments: { filePath: outsideFile },
    });
    return JSON.stringify(result);
  }

  test("runner (first-party): user-tier restrict_to_project_root is HONORED -> read blocked", async () => {
    const out = await readOutside("runner");
    // Field kept -> reading outside the root is rejected.
    expect(out).toContain("path_outside_root");
    expect(out).not.toContain("OUTSIDE-ROOT-CONTENT");
  });

  test("mcp:generic (third-party front): user-tier field is DROPPED -> read proceeds", async () => {
    const out = await readOutside("mcp:generic");
    // Field downgraded away -> restrict stays default false -> read succeeds.
    expect(out).not.toContain("path_outside_root");
    expect(out).toContain("OUTSIDE-ROOT-CONTENT");
  });
});
