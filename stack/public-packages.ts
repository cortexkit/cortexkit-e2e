#!/usr/bin/env bun
/**
 * Fetches the public packages into a folder that `run.ts` takes as `--packages`.
 *
 *   bun stack/public-packages.ts <folder> [linux-x64 | linux-arm64]
 *
 * It reads the list that every customer's `ck` installs from, so the run tests what a new customer
 * gets today. It prints the version of the CortexKit service, because the test builds of `ck` and
 * of the service have to come from that version's source.
 */
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

import components from "./components.json" with { type: "json" };
import { programsFor, type Target } from "./release-list.js";

const LIST = "https://cortexkit.io/releases/v1/index.json";
const DOWNLOADS_AT_ONCE = 6;

interface Asset {
  url: string;
  sha256: string;
}
interface Listed {
  version: string;
  assets: Record<string, Record<string, Asset>>;
}

const [folder, target = "linux-x64"] = Bun.argv.slice(2) as [string, Target];
if (!folder) throw new Error("name the folder to fill");
const into = resolve(folder);
mkdirSync(into, { recursive: true });

async function fetched(url: string): Promise<Uint8Array> {
  for (let attempt = 1; ; attempt += 1) {
    try {
      const response = await fetch(url);
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      return new Uint8Array(await response.arrayBuffer());
    } catch (error) {
      if (attempt === 4) throw new Error(`${url}: ${String(error)}`);
      await Bun.sleep(attempt * 5_000);
    }
  }
}

const list = JSON.parse(new TextDecoder().decode(await fetched(LIST))) as { components: Record<string, Listed> };
const assets = new Map<string, Asset>();
for (const listed of Object.values(list.components)) {
  for (const [name, asset] of Object.entries(listed.assets[target] ?? {})) assets.set(name, asset);
}

// Setup installs these still packed.
const packed = new Set(Object.values(components as Record<string, { archives?: string[] }>).flatMap((c) => c.archives ?? []));
const wanted = [...programsFor(target), ...packed];
const missing = wanted.filter((name) => !assets.has(name));
if (missing.length > 0) throw new Error(`not in the public list for ${target}: ${missing.join(", ")}`);

async function take(name: string): Promise<void> {
  const asset = assets.get(name)!;
  const bytes = await fetched(asset.url);
  const digest = createHash("sha256").update(bytes).digest("hex");
  if (digest !== asset.sha256) throw new Error(`${asset.url} has sha256 ${digest}, the list says ${asset.sha256}`);
  if (packed.has(name)) return writeFileSync(join(into, `${name}-${target}.zip`), bytes);
  const scratch = join(into, `.${name}`);
  mkdirSync(scratch, { recursive: true });
  writeFileSync(join(scratch, "package.zip"), bytes);
  const unzip = Bun.spawnSync(["unzip", "-q", "-o", "package.zip"], { cwd: scratch, env: process.env });
  if (unzip.exitCode !== 0) throw new Error(`${name}: ${unzip.stderr.toString()}`);
  if (!existsSync(join(scratch, name))) throw new Error(`${asset.url} holds no file called ${name}`);
  renameSync(join(scratch, name), join(into, name));
  rmSync(scratch, { recursive: true });
}

const waiting = [...wanted];
await Promise.all(Array.from({ length: DOWNLOADS_AT_ONCE }, async () => {
  for (let name = waiting.shift(); name !== undefined; name = waiting.shift()) await take(name);
}));

for (const [id, listed] of Object.entries(list.components)) console.error(`${id} ${listed.version}`);
console.log(list.components["core"]!.version);
