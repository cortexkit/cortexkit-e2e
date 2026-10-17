import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, symlinkSync } from "node:fs";
import { join } from "node:path";
import { authoritySplitRoot as root, authoritySplitScratch } from "./authority-split-scratch.js";

try {
  const runner = process.env.AUTHORITY_MUTATION_RUNNER ?? join(root, "target/authority-split-tools/bin/ckdev-mutate");
  const version = spawnSync(runner, ["--version"], { encoding: "utf8" });
  if (version.status !== 0 || version.stdout.trim() !== "ckdev-mutate 0.12.0") throw new Error(`wrong mutation runner: ${version.stdout} ${version.stderr}`);
  console.log(version.stdout.trim());
  const scratch = authoritySplitScratch();
  try {
    symlinkSync(join(root, ".git"), join(scratch.path, ".git"));
    const report = join(scratch.path, ".cortexkit/internal-docs/investigations/mutation-pilot.json");
    mkdirSync(join(scratch.path, ".cortexkit/internal-docs/investigations"), { recursive: true });
    const result = spawnSync(runner, ["run", "--only", "branch-witness-07-delete-rejection-code-emitter", "--allow-dirty", "--report", report], { cwd: scratch.path, encoding: "utf8", maxBuffer: 16 * 1024 * 1024, env: { ...process.env, RUSTC_WRAPPER: "", CARGO_BUILD_RUSTC_WRAPPER: "", CARGO_BUILD_JOBS: "1" } });
    console.log(result.stdout, result.stderr);
    console.log(readFileSync(report, "utf8"));
    process.exitCode = result.status ?? 3;
  } finally { scratch.remove(); }
} catch (error) { console.error(`BROKEN INSTRUMENT: ${String(error)}`); process.exitCode = 3; }
