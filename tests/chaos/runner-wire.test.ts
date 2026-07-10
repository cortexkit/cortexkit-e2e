import { describe, expect, test } from "bun:test";

import { buildRunnerSendParams, unwrapRunnerResult } from "../../src/chaos/runner-wire.js";

describe("deployed Broca wire contract", () => {
  test("builds the deployed session.send shape without legacy aliases", () => {
    const params = buildRunnerSendParams("send-1", "read the marker", [
      { name: "read", description: "Read a file.", input_schema: { type: "object" } },
    ]);
    expect(params).toEqual({
      send_id: "send-1",
      prompt: "read the marker",
      model: { provider: "mock", model: "mock-model" },
      tools: [{ name: "read", description: "Read a file.", input_schema: { type: "object" } }],
    });
    expect(params).not.toHaveProperty("text");
  });

  test("unwraps module responses and rejects a missing result envelope", () => {
    expect(unwrapRunnerResult<{ state: string }>({ result: { state: "active" } })).toEqual({ state: "active" });
    expect(() => unwrapRunnerResult({ state: "active" })).toThrow("missing its result envelope");
  });
});
