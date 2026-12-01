// Milestone 1: the #294 contract proven through the REAL spine —
// subc-client -> real subc daemon -> real aft binary (supervised via --subc).
//
// These assertions are request/response facts that need no LLM in the loop:
// the manifest (8 tools, real schemas, execution_mode), the read tool's agent-facing
// `path` argument, and 1:N command selection (edit: oldString/newString -> edit_match). The agentic-loop fidelity (aimock +
// the Broca loop) is a separate milestone.
//
// Skips when the aft binary isn't built (the CI lane builds it first).

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";

import { SubcClient, type RouteHandle } from "@cortexkit/subc-client";

import { Rig, RIG_STOP_TIMEOUT_MS } from "../src/rig.js";
import { routeOpenWithRetry } from "../src/route.js";
import { aftBin } from "../src/bin.js";
import { settleCleanup } from './helpers/cleanup.js';
import { requiredBinsAvailable } from './helpers/required-bins.js';

const AFT_BIN = aftBin();
const available = requiredBinsAvailable(
  "aft-contract",
  [["aft", AFT_BIN]],
  "Build it: (cd aft && cargo build --bin aft).",
);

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

/** Wire-v2 floor: below this, handle-based routes did not exist. */
const MINIMUM_WIRE_V2_SUBC_CLIENT = [0, 5, 0] as const;

/** True when `version` is at or above the wire-v2 floor. */
function atOrAboveWireV2Floor(version: string): boolean {
  const parts = version.split(".").map((piece) => Number.parseInt(piece, 10));
  if (parts.length !== 3 || !parts.every((piece) => Number.isInteger(piece))) {
    throw new Error(`unparseable subc-client version: ${version}`);
  }
  const [major, minor, patch] = parts as [number, number, number];
  const [floorMajor, floorMinor, floorPatch] = MINIMUM_WIRE_V2_SUBC_CLIENT;
  if (major !== floorMajor) return major > floorMajor;
  if (minor !== floorMinor) return minor > floorMinor;
  return patch >= floorPatch;
}

test("resolved subc-client is wire-v2 and exposes handle-based routes", () => {
  // This checks a minimum version, not an exact one. The suite takes subc-client from npm
  // at whatever version bun.lock records, which changes each time the lock is refreshed
  // onto a new subconscious release; an exact version here would fail on every refresh
  // and need a hand edit to clear.
  //
  // "Wire-v2" is the client generation in which routes are addressed by a RouteHandle
  // (a channel plus an epoch) instead of a bare route id. The type assertions above check
  // that directly: RouteHandle has both fields, and request, subscribe and closeRoute
  // take a RouteHandle. They're compile-time checks, so losing wire-v2 fails `tsc`.
  //
  //
  // The minimum version stays as well, so that a lock that goes back below wire-v2 fails
  // here with a message naming the version, not as a confusing import error elsewhere.
  const resolved = resolvedSubcClientVersion();
  expect(
    atOrAboveWireV2Floor(resolved),
    `subc-client ${resolved} is below the wire-v2 floor ${MINIMUM_WIRE_V2_SUBC_CLIENT.join(".")}`,
  ).toBe(true);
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

// AFT refuses a tool call on a scoped route unless it names its catalog preset, because a
// scoped session normally has a plan that names one. "head" is the preset AFT gives an unscoped
// call by default, so naming it keeps these calls on the behaviour they had before scopes.
const TOOL_PRESET = "head";

describe.if(available)("real AFT #294 contract through subc", () => {
  let rig: Rig;
  let client: SubcClient;
  let projectRoot: string;
  let tools: ManifestTool[];

  let routeChannel: Awaited<ReturnType<SubcClient["routeOpen"]>>;

  beforeAll(async () => {
    projectRoot = mkdtempSync(join(tmpdir(), "cke2e-proj-"));
    rig = await Rig.start({
      tag: "aft-contract",
      modules: [{ moduleId: "aft", program: AFT_BIN }],
      scopeOwner: { workdir: projectRoot, targets: ["aft"] },
    });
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
      { scope: rig.scope },
    );
  }, 120_000);

  afterAll(async () => {
    await settleCleanup([() => client?.close(), () => rig?.stop()]);
    if (projectRoot) rmSync(projectRoot, { recursive: true, force: true });
  }, RIG_STOP_TIMEOUT_MS);

  test("manifest: core tools present with real schemas and execution_mode", () => {
    const byName = new Map(tools.map((t) => [t.name, t]));
    // Checks that AFT's manifest, as subc serves it, exposes every required core tool
    // with the expected schemas and execution modes. AFT's source of truth for these
    // schemas is crates/aft/src/subc_tool_schemas.json in the aft repository.
    // `status` is not required: AFT stopped listing it (aft 617ea713a1, Nov 2026) and only
    // honours sessions already pinned to it. The AFT release CI pins may still list it.
    for (const name of ["edit", "grep", "inspect", "outline", "read", "search", "write"]) {
      expect(byName.has(name), `core tool '${name}' in manifest`).toBe(true);
    }
    // execution_mode per AFT's mapping: the readers are pure, edit/write mutating.
    for (const name of ["read", "grep", "search", "outline", "inspect"]) {
      expect(byName.get(name)!.execution_mode).toBe("pure");
    }
    expect(byName.get("edit")!.execution_mode).toBe("mutating");
    expect(byName.get("write")!.execution_mode).toBe("mutating");
    // Real object schemas, not a bare {"type":"object"} placeholder: read exposes
    // its named params with descriptions.
    // AFT names the file argument `path` (aft 0.62.0 stopped advertising `filePath`, which
    // it still accepts quietly for older callers).
    const readSchema = byName.get("read")!.schema as { properties: Record<string, unknown>; required?: string[] };
    expect(readSchema.properties.path).toBeDefined();
    expect(readSchema.required).toEqual(["path"]);
  });

  test("scope workdir wins over a conflicting bind folder for relative reads", async () => {
    const bindRoot = mkdtempSync(join(tmpdir(), "cke2e-bind-decoy-"));
    const path = "scope-source.txt";
    writeFileSync(join(projectRoot, path), "scope-workdir-content\n");
    writeFileSync(join(bindRoot, path), "bind-folder-decoy\n");
    let route: RouteHandle | undefined;
    try {
      // Both folders contain the same relative path. Reading the scope's content
      // proves that the scope's workdir, not the legacy bind folder, chose the root.
      route = await routeOpenWithRetry(client,
        { kind: "tool_provider", module_id: "aft" },
        { project_root: bindRoot, harness: "runner", session: "scope-precedence" },
        { scope: rig.scope },
      );
      const result = JSON.stringify(await client.request(route, { name: "read", arguments: { path }, preset: TOOL_PRESET }));
      expect(result).toContain("scope-workdir-content");
      expect(result).not.toContain("bind-folder-decoy");
    } finally {
      if (route) await client.closeRoute(route);
      rmSync(bindRoot, { recursive: true, force: true });
    }
  }, 90_000);

  test("a direct carrier cannot open the scope without its private proof", async () => {
    const { bindProof: _proof, ...scope } = rig.scope;
    await expect(client.routeOpen(
      { kind: "tool_provider", module_id: "aft" },
      { project_root: projectRoot, harness: "runner", session: "missing-proof" },
      { scope },
    )).rejects.toMatchObject({ code: "scope_bind_proof_required" });
  });

  test("a direct carrier cannot open the scope with a different proof", async () => {
    await expect(client.routeOpen(
      { kind: "tool_provider", module_id: "aft" },
      { project_root: projectRoot, harness: "runner", session: "wrong-proof" },
      { scope: { ...rig.scope, bindProof: Buffer.alloc(32).toString("base64url") } },
    )).rejects.toMatchObject({ code: "scope_bind_proof_mismatch" });
  });

  test("read (Pure): the agent-facing path argument reads the file and returns its content", async () => {
    const file = join(projectRoot, "hello.txt");
    const content = "the quick brown fox\njumps over the lazy dog\n";
    writeFileSync(file, content);

    const result = await client.request(routeChannel, {
      name: "read",
      arguments: { path: file },
      preset: TOOL_PRESET,
    });
    // AFT took the agent-facing `path`, read the file, and returned the content
    // somewhere in the rendered result.
    expect(JSON.stringify(result)).toContain("the quick brown fox");
  });

  test("edit (Mutating): oldString/newString selects edit_match and applies", async () => {
    const file = join(projectRoot, "edit-me.txt");
    writeFileSync(file, "alpha BEFORE omega\n");

    const result = await client.request(routeChannel, {
      name: "edit",
      arguments: { path: file, oldString: "BEFORE", newString: "AFTER" },
      preset: TOOL_PRESET,
    });
    expect(JSON.stringify(result)).not.toContain('"isError":true');
    // The mutation actually landed on disk.
    expect(readFileSync(file, "utf8")).toBe("alpha AFTER omega\n");
  });
});
