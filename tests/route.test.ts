import { expect, mock, test } from "bun:test";

import { type RouteOpenOptions, type RouteScope, SubcClient, SubcError } from "@cortexkit/subc-client";

import { routeOpenWithRetry } from "../src/route.js";

const target = { kind: "tool_provider", module_id: "aft" } as const;
const identity = { project_root: "/fixture", harness: "runner", session: "scope-unit" };

test("preserves the scope and private proof across route-open retries", async () => {
  const scope: RouteScope = {
    owner: { kind: "reserved", module_id: "scope-owner" },
    ref: "fixture",
    scopeEpoch: 1,
    bindProof: Buffer.alloc(32, 7).toString("base64url"),
  };
  const received: (RouteOpenOptions | undefined)[] = [];
  const handle = { channel: 4, epoch: 1, onRequest: mock(() => {}) };
  const routeOpen = mock(async (_target, _identity, options?: RouteOpenOptions) => {
    received.push(options);
    if (received.length === 1) throw new SubcError("warming", "module_warming");
    return handle;
  });
  const client = { routeOpen } as unknown as SubcClient;
  const result = await routeOpenWithRetry(client, target, identity, {
    scope, consumerIdentity: null, deadlineMs: 1_000, delayMs: 0,
  });
  expect(result).toBe(handle);
  expect(routeOpen).toHaveBeenCalledTimes(2);
  expect(routeOpen.mock.calls[0]?.slice(0, 2)).toEqual([target, identity]);
  expect(received).toEqual([
    { scope, consumerIdentity: null },
    { scope, consumerIdentity: null },
  ]);
});

test("does not retry a scope proof refusal", async () => {
  const refusal = new SubcError("proof required", "scope_bind_proof_required");
  const routeOpen = mock(async () => { throw refusal; });
  await expect(routeOpenWithRetry({ routeOpen } as unknown as SubcClient, target, identity, {
    delayMs: 0,
  })).rejects.toBe(refusal);
  expect(routeOpen).toHaveBeenCalledTimes(1);
});
