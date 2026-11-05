import { afterEach, describe, expect, mock, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import type { ProviderRequestContext, RouteHandle, ScopeCarrier, ScopeSyncReply, SubcProviderConnectOptions } from "@cortexkit/subc-client";

import { prepareRigScope, RIG_SCOPE_OWNER_ID, serveRigScope } from "../src/rig-scope-owner.js";

const roots: string[] = [];

function fixture(additionalCarriers: readonly ScopeCarrier[] = []) {
  const root = mkdtempSync(join(tmpdir(), "cke2e-scope-unit-"));
  roots.push(root);
  return prepareRigScope(root, ["aft"], join(root, "connection.json"), join(root, "ready.json"), additionalCarriers);
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe("rig scope owner", () => {
  test("keeps a fresh 32-byte proof private and grants Direct only the requested target", () => {
    const { selector, config } = fixture();
    expect(selector.owner).toEqual({ kind: "reserved", module_id: RIG_SCOPE_OWNER_ID });
    expect(selector.ref).toBe("rig");
    expect(selector.scopeEpoch).toBe(1);
    expect(selector.bindProof).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const proof = Buffer.from(selector.bindProof!, "base64url");
    expect(proof.length).toBe(32);
    expect(config.record).toEqual({
      scope_ref: selector.ref,
      scope_epoch: selector.scopeEpoch,
      kind: "head",
      workdir: realpathSync(roots[0]!),
      bind_proof_sha256: createHash("sha256").update(proof).digest("hex"),
      carriers: [{ principal: { kind: "direct" }, targets: ["aft"] }],
    });
    expect(JSON.stringify(config)).not.toContain(selector.bindProof!);
    expect(fixture().selector.bindProof).not.toBe(selector.bindProof);
  });

  test("adds configured module carriers without widening the Direct carrier's targets", () => {
    const { selector, config } = fixture([
      { principal: { kind: "reserved", module_id: "broca" }, targets: ["aft"] },
    ]);
    expect(config.record.carriers).toEqual([
      { principal: { kind: "direct" }, targets: ["aft"] },
      { principal: { kind: "reserved", module_id: "broca" }, targets: ["aft"] },
    ]);
    expect(JSON.stringify(config)).not.toContain(selector.bindProof!);
  });

  test("publishes readiness after sync, then stays connected until the provider closes", async () => {
    const { config } = fixture();
    const sync = deferred<ScopeSyncReply>();
    const closed = deferred<void>();
    const scopeSync = mock(() => sync.promise);
    const close = mock(async () => {});
    let options: SubcProviderConnectOptions | undefined;
    let finished = false;
    const serving = serveRigScope(config, async (input) => {
      options = input;
      return { scopeSync, closed: closed.promise, close };
    }).finally(() => { finished = true; });
    await Promise.resolve();
    expect(options?.connectionFile).toBe(config.connectionFile);
    expect(options?.manifest.module_id).toBe(RIG_SCOPE_OWNER_ID);
    expect(scopeSync).toHaveBeenCalledWith(1, [config.record]);
    expect(existsSync(config.readyFile)).toBe(false);
    expect(close).not.toHaveBeenCalled();

    const result = { ref: "rig", scope_epoch: 1, outcome: "created" as const };
    sync.resolve({ generation: 1, results: [result], ended: [] });
    await Promise.resolve();
    expect(JSON.parse(readFileSync(config.readyFile, "utf8"))).toEqual(result);
    expect(statSync(config.readyFile).mode & 0o777).toBe(0o600);
    expect(existsSync(`${config.readyFile}.tmp`)).toBe(false);
    expect(finished).toBe(false);
    expect(close).not.toHaveBeenCalled();
    closed.resolve();
    await serving;
    expect(close).toHaveBeenCalledTimes(1);
  });

  test("relays session.send with the owner's scope and the caller's session identity without unwrapping replies", async () => {
    const { config } = fixture();
    const closed = deferred<void>();
    const close = mock(async () => {});
    const clientClose = mock(async () => {});
    const replies = [
      { result: { state: "active", run_id: "run-1", extra: { preserved: true } } },
      { error: { code: "send_refused", message: "broca's reply" } },
    ];
    let replyIndex = 0;
    const call = mock(async () => replies[replyIndex++]);
    const connectClient = mock(async () => ({ call, close: clientClose }));
    let options!: SubcProviderConnectOptions;
    const serving = serveRigScope(config, async (input) => {
      options = input;
      return {
        scopeSync: async () => ({ generation: 1, results: [{ ref: "rig", scope_epoch: 1, outcome: "created" }], ended: [] }),
        closed: closed.promise,
        close,
      };
    }, connectClient);
    await Promise.resolve();
    const handle = { channel: 1, epoch: 1 } as RouteHandle;
    const identity = { project_root: roots[0]!, harness: "runner", session: "multiturn" };
    const context: ProviderRequestContext = {
      handle, signal: new AbortController().signal, emit: async () => {}, currentEpoch: () => 1,
    };
    try {
      expect(options.manifest.provides).toMatchObject([
        { role: "management_surface", operations: [{ name: "session.send", kind: "mutate" }] },
      ]);
      expect(await options.onBind!({ handle, identity, target: { kind: "management_surface", module_id: RIG_SCOPE_OWNER_ID } })).toBe(true);
      for (let index = 0; index < replies.length; index++) {
        const params = { send_id: `send-${index}`, prompt: `EP${index}`, model: { provider: "mock", model: "mock-model" }, tools: [] };
        const response = await options.handler(handle, new TextEncoder().encode(JSON.stringify({ method: "session.send", params })), context);
        expect(JSON.parse(new TextDecoder().decode(response!))).toEqual(replies[index]);
        expect(call).toHaveBeenLastCalledWith("broca", "session.send", params, {
          identity,
          scope: { owner: { kind: "reserved", module_id: RIG_SCOPE_OWNER_ID }, ref: "rig", scopeEpoch: 1 },
          signal: context.signal,
          timeoutMs: 30_000,
        });
      }
      expect(connectClient).toHaveBeenCalledTimes(1);
      expect(connectClient).toHaveBeenCalledWith({ connectionFile: config.connectionFile });
      expect(clientClose).not.toHaveBeenCalled();
      await options.onRouteGone!(handle);
      await expect(Promise.resolve().then(() => options.handler(handle,
        new TextEncoder().encode(JSON.stringify({ method: "session.send", params: {} })), context,
      ))).rejects.toThrow("requires a bound session identity");
      expect(call).toHaveBeenCalledTimes(2);
    } finally {
      closed.resolve();
      await serving;
    }
    expect(clientClose).toHaveBeenCalledTimes(1);
    expect(close).toHaveBeenCalledTimes(1);
  });

  test("does not replay an ambiguous send and keeps the managed client available for a later send", async () => {
    const { config } = fixture();
    const closed = deferred<void>();
    const clientClose = mock(async () => {});
    const routeClosed = new Error("route closed by subc (GOODBYE)");
    const reply = { result: { state: "active", run_id: "replacement-run" } };
    const call = mock(async () => {
      if (call.mock.calls.length === 1) throw routeClosed;
      return reply;
    });
    const connectClient = mock(async () => ({ call, close: clientClose }));
    let options!: SubcProviderConnectOptions;
    const serving = serveRigScope(config, async (input) => {
      options = input;
      return {
        scopeSync: async () => ({ generation: 1, results: [{ ref: "rig", scope_epoch: 1, outcome: "created" }], ended: [] }),
        closed: closed.promise,
        close: async () => {},
      };
    }, connectClient);
    await Promise.resolve();
    const handle = { channel: 1, epoch: 1 } as RouteHandle;
    const identity = { project_root: roots[0]!, harness: "runner", session: "recovery" };
    const context: ProviderRequestContext = {
      handle, signal: new AbortController().signal, emit: async () => {}, currentEpoch: () => 1,
    };
    const send = (sendId: string) => options.handler(handle, new TextEncoder().encode(JSON.stringify({
      method: "session.send", params: { send_id: sendId, plan: { composition_digest: "scoped-catalog" } },
    })), context);
    try {
      options.onBind!({ handle, identity, target: { kind: "management_surface", module_id: RIG_SCOPE_OWNER_ID } });
      // An in-flight close does not prove the send was unexecuted. The relay must
      // surface it without retrying; later calls let the SDK reopen a managed route.
      await expect(Promise.resolve().then(() => send("before-crash"))).rejects.toBe(routeClosed);
      expect(call).toHaveBeenCalledTimes(1);
      expect(clientClose).not.toHaveBeenCalled();
      const response = await send("after-restart");
      expect(JSON.parse(new TextDecoder().decode(response!))).toEqual(reply);
      expect(call).toHaveBeenCalledTimes(2);
      expect(call).toHaveBeenLastCalledWith("broca", "session.send", {
        send_id: "after-restart", plan: { composition_digest: "scoped-catalog" },
      }, {
        identity,
        scope: { owner: { kind: "reserved", module_id: RIG_SCOPE_OWNER_ID }, ref: "rig", scopeEpoch: 1 },
        signal: context.signal, timeoutMs: 30_000,
      });
      expect(connectClient).toHaveBeenCalledTimes(1);
    } finally {
      closed.resolve();
      await serving;
    }
    expect(clientClose).toHaveBeenCalledTimes(1);
  });

  test.each(["session.subscribe", "run.stop", "tools.call"])("refuses unlisted management operation %s before opening a broca client", async (method) => {
    const { config } = fixture();
    const closed = deferred<void>();
    const connectClient = mock(async () => ({ call: mock(async () => ({})), close: async () => {} }));
    let options!: SubcProviderConnectOptions;
    const serving = serveRigScope(config, async (input) => {
      options = input;
      return {
        scopeSync: async () => ({ generation: 1, results: [{ ref: "rig", scope_epoch: 1, outcome: "created" }], ended: [] }),
        closed: closed.promise,
        close: async () => {},
      };
    }, connectClient);
    await Promise.resolve();
    const handle = { channel: 1, epoch: 1 } as RouteHandle;
    const context: ProviderRequestContext = {
      handle, signal: new AbortController().signal, emit: async () => {}, currentEpoch: () => 1,
    };
    try {
      await expect(Promise.resolve().then(() => options.handler(handle,
        new TextEncoder().encode(JSON.stringify({ method, params: {} })), context,
      ))).rejects.toThrow(`refuses management operation: ${method}`);
      expect(connectClient).not.toHaveBeenCalled();
    } finally {
      closed.resolve();
      await serving;
    }
  });

  test.each([
    [{ ref: "rig", scope_epoch: 1, outcome: "refused" as const, code: "scope_owner_not_authorized" }],
    [],
    [{ ref: "other", scope_epoch: 1, outcome: "created" as const }],
    [{ ref: "rig", scope_epoch: 2, outcome: "created" as const }],
  ])("does not publish readiness for an unaccepted scope: %j", async (...results) => {
    const { config } = fixture();
    const close = mock(async () => {});
    await expect(serveRigScope(config, async () => ({
      scopeSync: async () => ({ generation: 1, results, ended: [] }),
      closed: Promise.resolve(),
      close,
    }))).rejects.toThrow("rig scope sync failed");
    expect(existsSync(config.readyFile)).toBe(false);
    expect(close).toHaveBeenCalledTimes(1);
  });

  test("closes the provider and propagates whole-call sync refusals", async () => {
    const { config } = fixture();
    const close = mock(async () => {});
    await expect(serveRigScope(config, async () => ({
      scopeSync: async () => { throw new Error("scope sync refused"); },
      closed: Promise.resolve(),
      close,
    }))).rejects.toThrow("scope sync refused");
    expect(existsSync(config.readyFile)).toBe(false);
    expect(close).toHaveBeenCalledTimes(1);
  });
});
