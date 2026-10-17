import { cpSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";

export const authoritySplitRoot = resolve(import.meta.dir, "../..");
export function authoritySplitScratch(): { path: string; remove(): void } {
  const path = mkdtempSync(join(tmpdir(), "authority-split-control-"));
  const archive = spawnSync("git", ["archive", "HEAD"], { cwd: authoritySplitRoot, maxBuffer: 256 * 1024 * 1024 });
  if (archive.status !== 0) throw new Error("scratch control could not archive HEAD");
  const extract = spawnSync("tar", ["-x", "-C", path], { input: archive.stdout });
  if (extract.status !== 0) throw new Error("scratch control could not extract HEAD");
  for (const relative of ["native/chaos-wire/src", "scripts/probes"]) cpSync(join(authoritySplitRoot, relative), join(path, relative), { recursive: true });
  cpSync(join(authoritySplitRoot, "native/chaos-wire/authority-reachability-baseline.txt"), join(path, "native/chaos-wire/authority-reachability-baseline.txt"));
  cpSync(join(authoritySplitRoot, "mutations.toml"), join(path, "mutations.toml"));
  cpSync(join(authoritySplitRoot, "scripts/verify-authority-split.ts"), join(path, "scripts/verify-authority-split.ts"));
  mkdirSync(join(path, ".cortexkit/internal-docs/investigations"), { recursive: true });
  return { path, remove() { rmSync(path, { recursive: true, force: true }); } };
}
