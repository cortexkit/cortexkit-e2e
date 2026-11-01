import { afterEach, describe, expect, mock, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import type { ScopeSyncReply, SubcProviderConnectOptions } from "@cortexkit/subc-client";

import { prepareRigScope, RIG_SCOPE_OWNER_ID, serveRigScope } from "../src/rig-scope-owner.js";

const roots: string[] = [];

function fixture() {
  const root = mkdtempSync(join(tmpdir(), "cke2e-scope-unit-"));
  roots.push(root);
  return prepareRigScope(root, ["aft"], join(root, "connection.json"), join(root, "ready.json"));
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
