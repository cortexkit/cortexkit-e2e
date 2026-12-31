import { spawnSync } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { constants, copyFileSync, existsSync, linkSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { loadavg } from "node:os";
import { basename, dirname, join } from "node:path";

import { SubcClient } from "@cortexkit/subc-client";

import { ckAuthBin, claustrumBin } from "../../src/bin.js";
import { Rig, type ModuleSpec } from "../../src/rig.js";
import type { RequiredBin } from "./required-bins.js";

// Fusiform (Model Catalog) starts with an empty store and downloads every published release
// before it serves anything: 125 s and 155 MB on a loaded Mac in December 2026. A rig is a new
// computer each time, so every suite that needs a model would pay that, and more than five
// minutes on a busy machine. These helpers load the catalog once per Fusiform build and copy the
// finished store into the other rigs, where Fusiform only fetches what was published since.
//
// Fusiform keeps the record of which stored catalog it has checked in the credential vault
// (claustrum) and serves nothing until the vault answers. So every rig with Fusiform also runs
// claustrum, and a store is only ever copied together with the vault that holds its record: next
// to another vault, Fusiform refuses the copied store and downloads everything again.

/** How long an empty store may take to load its first catalog on a slow runner. */
export const FIRST_CATALOG_WAIT_MS = 1_200_000;

/** A timeout for a hook that may have to build the shared store before it starts its own rig. */
export const WARM_STORE_HOOK_TIMEOUT_MS = FIRST_CATALOG_WAIT_MS + 120_000;

const MODULE_ID = "fusiform";
const VAULT_MODULE_ID = "claustrum";

/** What a rig with Fusiform needs besides `ck-fusiform` and `ck-subc`. */
export const FUSIFORM_VAULT_BINS: readonly RequiredBin[] = [["ck-claustrum", claustrumBin()], ["ck-auth", ckAuthBin()]];

/** Beside the snapshot folders the rig runs binaries from. */
function storesDir(): string {
  return join(dirname(dirname(claustrumBin())), "fusiform-stores");
}

/**
 * The master key of every rig vault made here, one file for all of them: a vault records the path
 * of its key and refuses any other, so a copied vault opens only while the key stays where it was.
 * It protects nothing but test credentials. Two test processes may ask for it at once; the link
 * lets the first one win.
 */
export function rigVaultKey(): string {
  const path = join(storesDir(), "vault-master.key");
  if (existsSync(path)) return path;
  mkdirSync(storesDir(), { recursive: true });
  const mine = `${path}.${randomUUID()}`;
  writeFileSync(mine, randomBytes(32).toString("hex"), { mode: 0o600 });
  try {
    linkSync(mine, path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
  } finally {
    rmSync(mine, { force: true });
  }
  return path;
}

/** The claustrum entry for the `modules` of a rig whose vault `seedFusiformStore` puts in place. */
export function rigVaultModule(): ModuleSpec {
  return {
    moduleId: VAULT_MODULE_ID,
    program: claustrumBin(),
    reserved: true,
    env: { CK_MASTER_KEY_PATH: rigVaultKey() },
  };
}

/**
 * Copy a stopped module's folder: the store, its write-ahead log if one is left, and the small
 * files beside it. The lease stays behind because it belongs to one running copy, and SQLite
 * rebuilds `-shm`. Folders stay behind too: `logs/`, and the scratch folder that a stop during a
 * download leaves; Fusiform fetches that release again.
 */
function copyFolder(source: string, target: string): void {
  mkdirSync(target, { recursive: true, mode: 0o700 });
  for (const entry of readdirSync(source, { withFileTypes: true })) {
    if (!entry.isFile() || entry.name.endsWith(".lease") || entry.name.endsWith("-shm")) continue;
    // A file-system clone where that is supported (APFS, Btrfs, XFS), a plain copy elsewhere.
    copyFileSync(join(source, entry.name), join(target, entry.name), constants.COPYFILE_FICLONE);
  }
}

/** Copy a stopped rig's Fusiform store and vault into another data home. */
function copyStoreAndVault(source: string, target: string): void {
  for (const id of [MODULE_ID, VAULT_MODULE_ID]) copyFolder(join(source, "cortexkit", id), join(target, "cortexkit", id));
}

/** Named by the builds of Fusiform and claustrum: an older claustrum can't open a newer one's vault. */
function cacheDir(fusiformBin: string): string {
  const digest = createHash("sha256").update(readFileSync(fusiformBin)).update(readFileSync(claustrumBin())).digest("hex");
  return join(storesDir(), digest);
}

/** Make an empty vault for a rig that has none yet. */
function bootstrapVault(dataHome: string): void {
  const vault = join(dataHome, "cortexkit", VAULT_MODULE_ID);
  mkdirSync(vault, { recursive: true, mode: 0o700 });
  const run = spawnSync(ckAuthBin(), ["--data-dir", vault, "--key-path", rigVaultKey(), "bootstrap"], { encoding: "utf8", env: process.env });
  if (run.status !== 0) throw new Error(`ck-auth bootstrap failed (${run.error?.message ?? `exit ${run.status}`}): ${run.stderr}`);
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

/** Start Fusiform on an empty store and an empty vault, wait for its first catalog and publish both. */
async function buildFusiformStore(fusiformBin: string): Promise<void> {
  const rig = await Rig.start({
    tag: "fusiform-store",
    modules: [rigVaultModule(), { moduleId: MODULE_ID, program: fusiformBin }],
    beforeStart: ({ dataHome }) => bootstrapVault(dataHome),
  });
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
    publish(join(rig.dir, "data"), cacheDir(fusiformBin));
  } finally {
    await rig.stop();
  }
}

function publish(source: string, target: string): void {
  const staging = join(dirname(target), `.staging-${basename(target)}-${randomUUID()}`);
  mkdirSync(staging, { recursive: true, mode: 0o700 });
  copyStoreAndVault(source, staging);
  try {
    renameSync(staging, target);
  } catch (error) {
    // Another test process published the same build first; its store is as good as this one.
    rmSync(staging, { recursive: true, force: true });
    if (!hasStore(target)) throw error;
  }
}

function hasStore(cache: string): boolean {
  return existsSync(join(cache, "cortexkit", MODULE_ID, "store.db"));
}

/**
 * Make sure the shared store for this Fusiform build exists, and return how its first load went.
 * Call it before `Rig.start`.
 */
export async function ensureFusiformStore(fusiformBin: string): Promise<FirstLoad> {
  if (!hasStore(cacheDir(fusiformBin))) await buildFusiformStore(fusiformBin);
  return JSON.parse(readFileSync(firstLoadFile(fusiformBin), "utf8")) as FirstLoad;
}

/**
 * Copy the shared store and its vault into a rig's data home. Call it from the rig's
 * `beforeStart`, and give the rig `rigVaultModule()`. A suite that needs credentials adds them to
 * this vault with `ck-auth` afterwards.
 */
export function seedFusiformStore(fusiformBin: string, dataHome: string): void {
  copyStoreAndVault(cacheDir(fusiformBin), dataHome);
}

/**
 * Send to broca, and send the same request again while broca has no model list it may use.
 *
 * Since 0.4.302 broca refuses every message until fusiform has given it a list with a confirmed
 * trust record. It asks fusiform at its start and then only every few seconds, so in a rig, where
 * both start together, the first message can come too early. The refusal means that nothing was
 * sent. Any other error is thrown at once.
 */
export async function sendWhenListed<T>(send: () => Promise<T>, timeoutMs = 60_000): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try {
      return await send();
    } catch (error) {
      const tooEarly = /could not start a run for your message right now|model list could not be checked/.test(String(error));
      if (!tooEarly || Date.now() >= deadline) throw error;
      await Bun.sleep(500);
    }
  }
}
