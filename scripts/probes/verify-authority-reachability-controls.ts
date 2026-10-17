import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { authoritySplitRoot as root, authoritySplitScratch } from "./authority-split-scratch.js";

const command = ["scripts/probes/verify-authority-reachability-baseline.ts"];
try {
  const baseline = spawnSync("bun", command, { cwd: root, encoding: "utf8", maxBuffer: 8 * 1024 * 1024 });
  if (baseline.status !== 0) throw new Error(`reachability control baseline failed: ${baseline.stdout}\n${baseline.stderr}`);
  console.log(baseline.stdout);
  const scratch = authoritySplitScratch();
  try {
    const path = join(scratch.path, "native/chaos-wire/src/aimock_v3_authority.rs");
    const original = readFileSync(path, "utf8");
    const saved = join(scratch.path, ".cortexkit/internal-docs/investigations/authority-original.rs");
    writeFileSync(saved, original);
    const mutant = original.replace("fn canonical_bytes(", "// NON-VACUITY BREAK: rename a tracked declaration\nfn canonical_bytes_renamed(");
    if (mutant === original) throw new Error("tracked declaration rename anchor missing");
    writeFileSync(path, mutant);
    const stat = (): string => {
      const result = spawnSync("git", ["diff", "--no-index", "--stat", saved, path], { encoding: "utf8" });
      if (result.status !== 0 && result.status !== 1) throw new Error("scratch rename diff failed");
      return result.stdout.trim();
    };
    const applied = stat();
    if (!applied) throw new Error("scratch rename did not apply");
    console.log(`NON-VACUITY BREAK rename diff --stat:\n${applied}`);
    const result = spawnSync("bun", command, { cwd: scratch.path, encoding: "utf8", maxBuffer: 8 * 1024 * 1024 });
    const expected = "tracked non-retired declaration missing: aimock_v3_authority.rs::canonical_bytes";
    if (result.status === 0 || !(result.stdout + result.stderr).includes(expected)) throw new Error(`tracked rename was not caught by name: ${result.stdout}\n${result.stderr}`);
    console.log(`CONTROL reachability declaration inventory: sole red: ${expected}`);
    writeFileSync(path, original);
    if (stat()) throw new Error("scratch rename was not restored");
    console.log("CONTROL rename restore diff --stat: empty");
  } finally { scratch.remove(); }
} catch (error) { console.error(`BROKEN INSTRUMENT: ${String(error)}`); process.exitCode = 3; }
