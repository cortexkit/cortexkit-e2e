import { createHash, randomUUID } from "node:crypto";
import { constants, copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { loadavg } from "node:os";
import { basename, dirname, join } from "node:path";

import { SubcClient } from "@cortexkit/subc-client";

import { Rig } from "../../src/rig.js";

// Fusiform (Model Catalog) starts with an empty store and downloads every published release
// before it serves anything: 125 s and 155 MB on a loaded Mac in December 2026. A rig is a new
// computer each time, so every suite that needs a model would pay that, and more than five
// minutes on a busy machine. These helpers load the catalog once per Fusiform build and copy the
// finished store into the other rigs, where Fusiform only fetches what was published since.

/** How long an empty store may take to load its first catalog on a slow runner. */
export const FIRST_CATALOG_WAIT_MS = 1_200_000;

/** A timeout for a hook that may have to build the shared store before it starts its own rig. */
export const WARM_STORE_HOOK_TIMEOUT_MS = FIRST_CATALOG_WAIT_MS + 120_000;

const MODULE_ID = "fusiform";

/**
 * Copy a stopped Fusiform's folder: the store, its write-ahead log if one is left, and the
 * records of which signed catalog it holds. The lease stays behind because it belongs to one
 * running copy, and SQLite rebuilds `-shm`. Folders stay behind too: `logs/`, and the scratch
 * folder that a stop during a download leaves; Fusiform fetches that release again.
 */
function copyStore(source: string, target: string): void {
  mkdirSync(target, { recursive: true, mode: 0o700 });
  for (const entry of readdirSync(source, { withFileTypes: true })) {
    if (!entry.isFile() || entry.name.endsWith(".lease") || entry.name.endsWith("-shm")) continue;
    // A file-system clone where that is supported (APFS, Btrfs, XFS), a plain copy elsewhere.
    copyFileSync(join(source, entry.name), join(target, entry.name), constants.COPYFILE_FICLONE);
  }
}

/** Beside the snapshot folders the rig runs binaries from, named by the Fusiform build. */
function cacheDir(fusiformBin: string): string {
  const digest = createHash("sha256").update(readFileSync(fusiformBin)).digest("hex");
  return join(dirname(dirname(fusiformBin)), "fusiform-stores", digest);
}

/**
 * Wait until a rig's Fusiform serves models. It registers before its store is open, so a call
 * right after `Rig.start` can still be refused. `atMs` asks for the catalog of a past moment.
 */
export async function waitForCatalog(rig: Rig, timeoutMs = 60_000, atMs?: number): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  const client = await SubcClient.connect({ connectionFile: rig.connectionFile });
  try {
    for (;;) {
      try {
        const route = await client.routeOpen({ kind: "tool_provider", module_id: MODULE_ID }, {
          project_root: rig.dir, harness: "runner", session: "fusiform-store",
        });
        try {
          const reply = await client.request(route, { name: "catalog.get", arguments: { provider_id: "openai", ...(atMs === undefined ? {} : { at_ms: atMs }) } }) as { models?: object };
          if (Object.keys(reply.models ?? {}).length > 0) return;
          throw new Error("catalog.get returned no openai models");
        } finally {
          await client.closeRoute(route);
        }
      } catch (error) {
        if (Date.now() > deadline) {
          const last = error instanceof Error ? error.message : String(error);
          throw new Error(`Fusiform served no catalog within ${timeoutMs}ms: ${last}`);
        }
        await new Promise((resolve) => setTimeout(resolve, 500));
      }
    }
  } finally {
    client.close();
  }
}

/**
 * How long an empty Fusiform took to serve today's catalog, and one of the past (Astrocyte prices
 * old usage with it), because Fusiform may load its history after the models. `load` is the
 * machine's load average at the end, without which the times mean little.
 */
export interface FirstLoad {
  currentMs: number;
  pastMs: number;
  load: number;
}

function firstLoadFile(fusiformBin: string): string {
  return `${cacheDir(fusiformBin)}.first-load.json`;
}

/** Start Fusiform on an empty store, wait for its first catalog and publish the finished store. */
async function buildFusiformStore(fusiformBin: string): Promise<void> {
  const rig = await Rig.start({ tag: "fusiform-store", modules: [{ moduleId: MODULE_ID, program: fusiformBin }] });
  const startedAt = Date.now();
  try {
    await waitForCatalog(rig, FIRST_CATALOG_WAIT_MS);
    const currentMs = Date.now() - startedAt;
    await waitForCatalog(rig, FIRST_CATALOG_WAIT_MS, startedAt - 7 * 24 * 60 * 60 * 1000);
    const pastMs = Date.now() - startedAt;
    // Only a stopped module's files are consistent with each other.
    await rig.stop({ removeFiles: false });
    const firstLoad: FirstLoad = { currentMs, pastMs, load: loadavg()[0]! };
    mkdirSync(dirname(cacheDir(fusiformBin)), { recursive: true });
    writeFileSync(firstLoadFile(fusiformBin), JSON.stringify(firstLoad));
    publish(join(rig.dir, "data", "cortexkit", MODULE_ID), cacheDir(fusiformBin));
  } finally {
    await rig.stop();
  }
}

function publish(source: string, target: string): void {
  const staging = join(dirname(target), `.staging-${basename(target)}-${randomUUID()}`);
  copyStore(source, staging);
  try {
    renameSync(staging, target);
  } catch (error) {
    // Another test process published the same build first; its store is as good as this one.
    rmSync(staging, { recursive: true, force: true });
    if (!existsSync(join(target, "store.db"))) throw error;
  }
}

/**
 * Make sure the shared store for this Fusiform build exists, and return how its first load went.
 * Call it before `Rig.start`.
 */
export async function ensureFusiformStore(fusiformBin: string): Promise<FirstLoad> {
  if (!existsSync(join(cacheDir(fusiformBin), "store.db"))) await buildFusiformStore(fusiformBin);
  return JSON.parse(readFileSync(firstLoadFile(fusiformBin), "utf8")) as FirstLoad;
}

/** Copy the shared store into a rig's data home. Call it from the rig's `beforeStart`. */
export function seedFusiformStore(fusiformBin: string, dataHome: string): void {
  copyStore(cacheDir(fusiformBin), join(dataHome, "cortexkit", MODULE_ID));
}
