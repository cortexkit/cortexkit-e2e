import { describe, expect, test } from "bun:test";

import { unwrapRunnerResult } from "../../src/chaos/runner-wire.js";

describe("deployed Broca wire contract", () => {
  test("unwraps module responses and rejects a missing result envelope", () => {
    expect(unwrapRunnerResult<{ state: string }>({ result: { state: "active" } })).toEqual({ state: "active" });
    expect(() => unwrapRunnerResult({ state: "active" })).toThrow("missing its result envelope");
  });
});
