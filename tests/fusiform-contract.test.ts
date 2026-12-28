// Fusiform (Model Catalog) on a new computer: an empty store, the real daemon and the published
// catalog. Every module that needs a model waits for this first load, so a build that never
// finishes it leaves a fresh install unable to run anything, while computers that already hold a
// store never notice.
//
// The load runs once per Fusiform build, and the other suites use the store it leaves
// (tests/helpers/fusiform-store.ts). When one of them ran first, this reports that same load.

import { describe, expect, test } from "bun:test";
import { cpus } from "node:os";

import { fusiformBin } from "../src/bin.js";
import { ensureFusiformStore, FIRST_CATALOG_WAIT_MS, FUSIFORM_VAULT_BINS, WARM_STORE_HOOK_TIMEOUT_MS } from "./helpers/fusiform-store.js";
import { requiredBinsAvailable } from "./helpers/required-bins.js";

const FUSIFORM_BIN = fusiformBin();
const available = requiredBinsAvailable(
  "fusiform",
  [["ck-fusiform", FUSIFORM_BIN], ...FUSIFORM_VAULT_BINS],
  "Build them: (cd fusiform && cargo build --locked -p fusiform-module --bins), (cd claustrum && cargo build --locked --bins).",
);

describe.if(available)("Fusiform on a new computer", () => {
  test("an empty store downloads the published catalog and serves it", async () => {
    // Fails unless Fusiform served models for today and for a moment in the past.
    const { currentMs, pastMs, load } = await ensureFusiformStore(FUSIFORM_BIN);
    console.log(
      `[fusiform-contract] empty store: today's catalog after ${currentMs}ms, last week's after ${pastMs}ms ` +
      `(load ${load.toFixed(1)} on ${cpus().length} CPUs)`,
    );
    expect(currentMs).toBeLessThan(FIRST_CATALOG_WAIT_MS);
  }, WARM_STORE_HOOK_TIMEOUT_MS);
});
