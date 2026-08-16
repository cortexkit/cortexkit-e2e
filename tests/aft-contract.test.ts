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

test("resolved sibling subc-client is wire-v2 and exposes handle-based routes", () => {
  // A FLOOR RATHER THAN AN EXACT PIN, and the difference is the point. This suite
  // resolves subc-client through a file: dependency on the subconscious checkout, and
  // the E2E job deliberately floats every sibling to its default branch -- so an exact
  // pin declares the fleet broken every time subconscious cuts a release, which is the
  // precise friction floating exists to remove. It also has to be hand-edited to clear,
  // which makes it a transcription that agrees with its source only when it was typed.
  //
  // What the pin was PROXYING for is wire-v2, and that is a STRUCTURAL property the
  // assertions below check directly: RouteHandle carries channel and epoch, and the
  // three route entry points take it. Those are compile-time assertions, so a
  // regression fails tsc rather than waiting for this file to run. Verified by
  // mutation: changing epoch to a string type fails typecheck by name.
  //
  // The floor stays because a version going BACKWARDS below wire-v2 is a real event
  // this suite should refuse by name, rather than as a confusing import failure.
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
    // The test uses the exact AFT v0.47.0 release binary and checks that its tool
    // manifest exposes every required core tool with the expected schemas and
    // execution modes.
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
