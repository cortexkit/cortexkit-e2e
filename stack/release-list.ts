/**
 * The signed list of packages that `ck setup` installs from, made from a folder of programs.
 *
 * Setup accepts only packages named in a list that carries the release key's signature. A `ck`
 * built with subconscious's `test-support` feature also accepts a list signed with the key below,
 * which is the public fixture key of that repository's own tests. So a test can install programs
 * that aren't released, through the same Setup a customer runs.
 */
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";

import components from "./components.json" with { type: "json" };

export type Target = "linux-x64" | "linux-arm64";

interface Component {
  programs: string[];
  /** Programs that only some systems have, by target. */
  extra?: Partial<Record<Target, string[]>>;
  /** Files installed as they are, still packed. */
  archives?: string[];
  stores?: Record<string, number>;
}

const FIXTURE_SEED = Buffer.alloc(32, 0x42);
// PKCS#8 framing of a raw Ed25519 seed, which node can't import directly.
const KEY = createPrivateKey({
  key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), FIXTURE_SEED]),
  format: "der",
  type: "pkcs8",
});
/** What `CK_TEST_RELEASE_INDEX_PUBKEY` must hold for Setup to accept the list. */
export const LIST_PUBLIC_KEY = createPublicKey(KEY).export({ format: "der", type: "spki" }).subarray(-32).toString("base64");

export function programsFor(target: Target): string[] {
  return Object.values(components as Record<string, Component>)
    .flatMap((component) => [...component.programs, ...(component.extra?.[target] ?? [])]);
}

function sha256(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export interface PackageSource {
  target: Target;
  /** A folder with one file per program, plus the packed archives. */
  packages: string;
  /** The `test-support` build of `ck`. Setup installs it as the computer's own `ck`. */
  ck: string;
  /** Programs to take from somewhere else than `packages`, by name: the builds under test. */
  replacements: Record<string, string>;
  /** Alfonso, still packed, with its version, because the program doesn't print it. */
  desktop?: { archive: string; version: string };
}

/** Pack every program into `directory` and return the list, refusing when a program is missing. */
export function packAll(source: PackageSource, directory: string, baseUrl: string): object {
  mkdirSync(directory, { recursive: true });
  const known = new Set(programsFor(source.target));
  const unknown = Object.keys(source.replacements).filter((name) => !known.has(name));
  if (unknown.length > 0) throw new Error(`no module has a program called ${unknown.join(", ")}`);
  const pathOf = (name: string): string =>
    source.replacements[name] ?? (name === "ck" ? source.ck : join(source.packages, name));

  const missing = [...known].filter((name) => !existsSync(pathOf(name)));
  if (missing.length > 0) throw new Error(`programs missing from ${source.packages}: ${missing.join(", ")}`);

  const entries: Record<string, object> = {};
  for (const [label, component] of Object.entries(components as Record<string, Component>)) {
    const assets: Record<string, object> = {};
    for (const name of [...component.programs, ...(component.extra?.[source.target] ?? [])]) {
      const file = `${name}-${source.target}.zip`;
      pack(pathOf(name), name, join(directory, file));
      // The daemon recognizes a running program as ours by this checksum.
      assets[name] = { ...describe(join(directory, file), baseUrl), executable_sha256: sha256(readFileSync(pathOf(name))) };
    }
    for (const name of component.archives ?? []) {
      const file = `${name}-${source.target}.zip`;
      const bytes = readFileSync(join(source.packages, file));
      writeFileSync(join(directory, file), bytes);
      assets[name] = describe(join(directory, file), baseUrl);
    }
    const version = versionOf(pathOf(component.programs[0]!));
    entries[label] = {
      repository: label === "core" ? "cortexkit/subconscious" : `local/${label}`,
      // Alfonso Setup, which fetches `ck` from the list itself, takes the core only under its public release's name.
      release: label === "core" ? `subc-core-v${version}` : `test-${label}`,
      version,
      requires_core: null,
      published_at_ms: Date.now(),
      assets: { [source.target]: assets },
      ...(component.stores ? { stores: component.stores } : {}),
    };
  }
  if (source.desktop) {
    const file = `alfonso-desktop-${source.target}.zip`;
    writeFileSync(join(directory, file), readFileSync(source.desktop.archive));
    const program = Bun.spawnSync(["unzip", "-p", source.desktop.archive, "alfonso-desktop"], { env: process.env, maxBuffer: 1024 * 1024 * 1024 }).stdout;
    entries["alfonso-desktop"] = {
      repository: "cortexkit/alfonso-desktop",
      release: "test-alfonso-desktop",
      version: source.desktop.version,
      requires_core: null,
      published_at_ms: Date.now(),
      assets: { [source.target]: { "alfonso-desktop": { ...describe(join(directory, file), baseUrl), executable_sha256: sha256(program) } } },
    };
  }
  return { schema: 1, channel: "alpha", components: entries };
}

/**
 * The version a program names itself, or null for the ones that only name a commit. Setup reads it
 * for the parts that others need at a minimum version, such as the vault.
 */
function versionOf(program: string): string | null {
  const result = Bun.spawnSync([program, "--version"], { env: process.env, stdout: "pipe", stderr: "ignore", timeout: 20_000 });
  return /\b\d+\.\d+\.\d+\b/.exec(result.stdout.toString())?.[0] ?? null;
}

function pack(program: string, name: string, archive: string): void {
  // Python's zipfile takes the name inside the archive as an argument. A build under test may
  // have another file name, and Setup looks for the installed one.
  const result = Bun.spawnSync(
    ["python3", "-c", "import sys,zipfile\nz=zipfile.ZipFile(sys.argv[3],'w',zipfile.ZIP_DEFLATED,compresslevel=1)\nz.write(sys.argv[1],sys.argv[2])\nz.close()", program, name, archive],
    { env: process.env, stderr: "pipe" },
  );
  if (result.exitCode !== 0) throw new Error(`could not pack ${program}: ${result.stderr.toString()}`);
}

function describe(archive: string, baseUrl: string): object {
  return { url: `${baseUrl}/${basename(archive)}`, sha256: sha256(readFileSync(archive)), bytes: statSync(archive).size, reports: null };
}

/** Serve the list and its packages on this computer only. */
export function serveList(list: object, directory: string, port: number): { stop(): void } {
  const body = Buffer.from(`${JSON.stringify({ ...list, generated_at_ms: Date.now() }, null, 2)}\n`);
  const signature = sign(null, body, KEY).toString("base64");
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port,
    fetch(request) {
      const path = new URL(request.url).pathname;
      if (path === "/index.json") {
        return new Response(body, { headers: { "Content-Type": "application/json", "X-CortexKit-Signature-Ed25519": signature } });
      }
      if (path === "/index.json.sig") return new Response(`${signature}\n`);
      const file = join(directory, basename(path));
      return existsSync(file) ? new Response(Bun.file(file)) : new Response("not found", { status: 404 });
    },
  });
  return { stop: () => void server.stop(true) };
}
