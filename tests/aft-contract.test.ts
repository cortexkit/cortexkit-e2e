// Milestone 1: the #294 contract proven through the REAL spine —
// subc-client -> real subc daemon -> real aft binary (supervised via --subc).
//
// These assertions are request/response facts that need no LLM in the loop:
// the manifest (8 tools, real schemas, execution_mode), arg translation (read:
// agent-facing filePath -> AFT's native param), and 1:N command selection
// (edit: oldString/newString -> edit_match). The agentic-loop fidelity (aimock +
// the Broca loop) is a separate milestone.
//
// Skips when the aft binary isn't built (the CI lane builds it first).

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";

import { SubcClient, type RouteHandle } from "@cortexkit/subc-client";

import { Rig } from "../src/rig.js";
import { routeOpenWithRetry } from "../src/route.js";
import { aftBin, binExists } from "../src/bin.js";
import { settleCleanup } from './helpers/cleanup.js';

const AFT_BIN = aftBin();
const available = binExists(AFT_BIN);
if (!available) {
  // eslint-disable-next-line no-console
  console.warn(`[aft-contract] skipping: ${AFT_BIN} not built (cargo build --bin aft)`);
}

const ROUTE_API_METHODS = ["request", "subscribe", "closeRoute", "closeManagedRoute"] as const satisfies readonly (keyof SubcClient)[];
const ROUTE_HANDLE_TYPE_ASSERTIONS: readonly [
  RouteHandle extends { channel: number; epoch: number } ? true : false,
  Parameters<SubcClient["request"]>[0] extends RouteHandle ? true : false,
  Parameters<SubcClient["subscribe"]>[0] extends RouteHandle ? true : false,
  Parameters<SubcClient["closeRoute"]>[0] extends RouteHandle ? true : false,
] = [true, true, true, true];

function resolvedSubcClientVersion(): string {
  const packagePath = join(import.meta.dir, "../node_modules/@cortexkit/subc-client/package.json");
  const parsed: unknown = JSON.parse(readFileSync(packagePath, "utf8"));
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed) || typeof (parsed as { version?: unknown }).version !== "string") {
    throw new Error(`resolved @cortexkit/subc-client package is missing a string version: ${packagePath}`);
  }
  return (parsed as { version: string }).version;
}

test("resolved sibling subc-client is wire-v2 and exposes handle-based routes", () => {
  expect(resolvedSubcClientVersion()).toBe("0.5.0");
  for (const method of ROUTE_API_METHODS) expect(typeof SubcClient.prototype[method]).toBe("function");
  expect(ROUTE_HANDLE_TYPE_ASSERTIONS).toEqual([true, true, true, true]);
});

interface ManifestTool {
  name: string;
  execution_mode: string;
  schema: Record<string, unknown>;
}

async function waitForAft(client: SubcClient, timeoutMs: number): Promise<ManifestTool[]> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const catalog = await client.catalogList();
    const aft = catalog.find((e) => e.module_id === "aft");
    if (aft) {
      const role = (aft.roles as Array<{ role: string; tools?: ManifestTool[] }>).find(
        (r) => r.role === "tool_provider",
      );
      if (role?.tools?.length) return role.tools;
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("aft never registered a tool_provider role");
}

describe.if(available)("real AFT #294 contract through subc", () => {
  let rig: Rig;
  let client: SubcClient;
  let projectRoot: string;
  let tools: ManifestTool[];

  let routeChannel: Awaited<ReturnType<SubcClient["routeOpen"]>>;

  beforeAll(async () => {
    projectRoot = mkdtempSync(join(tmpdir(), "cke2e-proj-"));
    rig = await Rig.start({ tag: "aft-contract", modules: [{ moduleId: "aft", program: AFT_BIN }] });
    client = await SubcClient.connect({ connectionFile: rig.connectionFile });
    tools = await waitForAft(client, 10_000);
    // One bind per session, reused across tool calls — how a real consumer works
    // (bind once, issue many tool calls on the channel), and it avoids repeatedly
    // re-triggering AFT's configure on the same root, which can exceed subc's
    // route.bind relay timeout under load.
    routeChannel = await routeOpenWithRetry(
      client,
      { kind: "tool_provider", module_id: "aft" },
      { project_root: projectRoot, harness: "runner", session: "contract" },
    );
  }, 30_000);

  afterAll(async () => {
    await settleCleanup([() => client?.close(), () => rig?.stop()]);
    if (projectRoot) rmSync(projectRoot, { recursive: true, force: true });
  });

  test("manifest: core tools present with real schemas and execution_mode", () => {
    const byName = new Map(tools.map((t) => [t.name, t]));
    // The gate floats to the latest aft release, whose tool surface GROWS over
    // time (8 → 21 with the full-manifest expansion). Growth is not a contract
    // break, so assert the core set is PRESENT rather than pinning the exact
    // list; the per-tool schema/execution_mode checks below are the contract.
    for (const name of ["edit", "grep", "inspect", "outline", "read", "search", "status", "write"]) {
      expect(byName.has(name), `core tool '${name}' in manifest`).toBe(true);
    }
    // execution_mode per AFT's mapping: 6 readers pure, edit/write mutating.
    for (const name of ["status", "read", "grep", "search", "outline", "inspect"]) {
      expect(byName.get(name)!.execution_mode).toBe("pure");
    }
    expect(byName.get("edit")!.execution_mode).toBe("mutating");
    expect(byName.get("write")!.execution_mode).toBe("mutating");
    // Real object schemas, not a bare {"type":"object"} placeholder: read exposes
    // its named params with descriptions.
    const readProps = byName.get("read")!.schema.properties as Record<string, unknown>;
    expect(readProps.filePath).toBeDefined();
  });

  test("read (Pure): agent-facing filePath arg-translates and returns content", async () => {
    const file = join(projectRoot, "hello.txt");
    const content = "the quick brown fox\njumps over the lazy dog\n";
    writeFileSync(file, content);

    const result = await client.request(routeChannel, {
      name: "read",
      arguments: { filePath: file },
    });
    // AFT received agent-facing `filePath`, translated to its native param, read
    // the file, and returned the content — somewhere in the rendered result.
    expect(JSON.stringify(result)).toContain("the quick brown fox");
  });

  test("edit (Mutating): oldString/newString selects edit_match and applies", async () => {
    const file = join(projectRoot, "edit-me.txt");
    writeFileSync(file, "alpha BEFORE omega\n");

    const result = await client.request(routeChannel, {
      name: "edit",
      arguments: { filePath: file, oldString: "BEFORE", newString: "AFTER" },
    });
    expect(JSON.stringify(result)).not.toContain('"isError":true');
    // The mutation actually landed on disk.
    expect(readFileSync(file, "utf8")).toBe("alpha AFTER omega\n");
  });
});
