import { afterEach, describe, expect, test } from "bun:test";

import { brocaContract } from "../src/bin.js";

const managed = ["BROCA_RUN_BIN", "BROCA_MODULE_BIN", "BROCA_SESSION_BIN"] as const;
const original = Object.fromEntries(managed.map((name) => [name, process.env[name]]));

afterEach(() => {
  for (const name of managed) {
    const value = original[name];
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

describe("Broca contract", () => {
  test("resolves the frozen post-cut names and environment", () => {
    process.env.BROCA_RUN_BIN = "/cut/broca-run";
    process.env.BROCA_MODULE_BIN = "/cut/ck-broca";
    process.env.BROCA_SESSION_BIN = "/cut/broca-session";
    expect(brocaContract()).toEqual({
      moduleId: "broca",
      cargoPackage: "broca-module-serve",
      runBinaryName: "broca-run",
      moduleBinaryName: "ck-broca",
      sessionBinaryName: "broca-session",
      runBin: "/cut/broca-run",
      moduleBin: "/cut/ck-broca",
      sessionBin: "/cut/broca-session",
      providerBaseUrlEnv: "BROCA_PROVIDER_BASE_URL",
      toolModuleEnv: "BROCA_TOOL_MODULE",
      transformModuleEnv: "BROCA_TRANSFORM_MODULE",
      idleTtlEnv: "BROCA_IDLE_TTL_MS",
      stateRootEnv: "BROCA_STATE_ROOT",
      observeVerb: "subscribe",
    });
  });
});
