import { describe, expect, test } from "bun:test";

import { startMultiTurnReadMock, type ModuleMockHandle } from "../src/aimock-module.js";

function startMock(): Promise<ModuleMockHandle> {
  return startMultiTurnReadMock({ markers: ["EP0"] });
}

function requestUserTurn(mock: ModuleMockHandle): Promise<Response> {
  return fetch(`${mock.baseUrl}/chat/completions`, {
    method: "POST",
    headers: { "content-type": "application/json", connection: "close" },
    body: JSON.stringify({
      model: "mock-model",
      messages: [{ role: "user", content: "EP0 read hello.txt" }],
    }),
  });
}

describe("module aimock user-turn gate", () => {
  test("rejects unknown markers and duplicate armed gates while release stays idempotent", async () => {
    const mock = await startMock();
    try {
      expect(() => mock.holdNextUserTurn("EP1")).toThrow("unknown module-mock marker");
      const gate = mock.holdNextUserTurn("EP0");
      expect(() => mock.holdNextUserTurn("EP0")).toThrow("already active");
      expect(() => {
        gate.release();
        gate.release();
      }).not.toThrow();
    } finally {
      await mock.stop();
    }
  });

  test("releasing an unconsumed gate frees its marker after a failed send", async () => {
    const mock = await startMock();
    try {
      const abandoned = mock.holdNextUserTurn("EP0");
      abandoned.release();
      const replacement = mock.holdNextUserTurn("EP0");
      await expect(abandoned.held).rejects.toThrow("released before EP0");
      // Repeated cleanup of the old gate must not release or remove its replacement.
      abandoned.release();
      const response = requestUserTurn(mock);
      await replacement.held;
      expect(() => mock.holdNextUserTurn("EP0")).toThrow("already active");
      replacement.release();
      expect((await response).ok).toBe(true);
    } finally {
      await mock.stop();
    }
  });

  test("keeps a consumed marker occupied until its held response completes", async () => {
    const mock = await startMock();
    try {
      const gate = mock.holdNextUserTurn("EP0");
      let firstResponseResolved = false;
      const firstResponse = requestUserTurn(mock).then((response) => {
        firstResponseResolved = true;
        return response;
      });

      await gate.held;
      expect(firstResponseResolved, "the provider response remains held before release").toBe(false);
      expect(() => mock.holdNextUserTurn("EP0")).toThrow("already active");

      // A second matching request must not consume or re-resolve the held gate.
      const secondWhileHeld = await requestUserTurn(mock);
      expect(secondWhileHeld.ok).toBe(true);
      expect(firstResponseResolved, "the original provider response remains held").toBe(false);

      gate.release();
      expect(() => mock.holdNextUserTurn("EP0")).toThrow("already active");
      const first = await firstResponse;
      expect(first.ok).toBe(true);
      const firstBody = (await first.json()) as { choices?: Array<{ message?: { tool_calls?: unknown[] } }> };
      expect(firstBody.choices?.[0]?.message?.tool_calls).toHaveLength(1);

      const nextGate = mock.holdNextUserTurn("EP0");
      const nextResponse = requestUserTurn(mock);
      await nextGate.held;
      nextGate.release();
      expect((await nextResponse).ok).toBe(true);

      const later = await requestUserTurn(mock);
      expect(later.ok, "the consumed one-shot gate does not block a later user turn").toBe(true);
    } finally {
      await mock.stop();
    }
  });

  test("stop rejects an unconsumed gate", async () => {
    const mock = await startMock();
    const gate = mock.holdNextUserTurn("EP0");
    const heldRejection = gate.held.then(
      () => new Error("expected an unconsumed gate to reject"),
      (error: unknown) => error,
    );
    await mock.stop();
    const error = await heldRejection;
    expect(error).toBeInstanceOf(Error);
    expect((error as Error).message).toContain("stopped before EP0's user-turn request");
  });

  test("stop releases a consumed held request", async () => {
    const heldMock = await startMock();
    const heldGate = heldMock.holdNextUserTurn("EP0");
    const request = requestUserTurn(heldMock);
    await heldGate.held;
    const stopped = heldMock.stop();
    const response = await request;
    await response.text();
    await stopped;
  });
});
