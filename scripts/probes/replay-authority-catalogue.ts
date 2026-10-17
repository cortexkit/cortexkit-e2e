import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { authoritySplitRoot as root, authoritySplitScratch } from "./authority-split-scratch.js";

async function main(): Promise<void> {
  const runner = process.env.AUTHORITY_MUTATION_RUNNER ?? join(root, "target/authority-split-tools/bin/ckdev-mutate");
  const version = spawnSync(runner, ["--version"], { encoding: "utf8" });
  if (version.status !== 0 || version.stdout.trim() !== "ckdev-mutate 0.12.0") throw new Error(`wrong mutation runner: ${version.stdout} ${version.stderr}`);
  console.log(version.stdout.trim());
  const evidence = join(root, ".cortexkit/internal-docs/investigations/authority-split");
  mkdirSync(evidence, { recursive: true });
  const statuses = await Promise.all(Array.from({ length: 8 }, async (_, index) => {
    const shard = index + 1;
    const scratch = authoritySplitScratch();
    try {
      symlinkSync(join(root, ".git"), join(scratch.path, ".git"));
      const report = join(evidence, `replay-${shard}.json`);
      // Each replay edits a separate source copy and uses its own build directory.
      const child = Bun.spawn([runner, "run", "--all", "--shard", `${shard}/8`, "--allow-dirty", "--report", report], {
        cwd: scratch.path,
        stdout: "inherit",
        stderr: "inherit",
        env: { ...process.env, RUSTC_WRAPPER: "", CARGO_BUILD_RUSTC_WRAPPER: "", CARGO_BUILD_JOBS: "1", RUST_TEST_THREADS: "1", CARGO_TARGET_DIR: join(root, `target/authority-split-replay-${shard}`) },
      });
      const status = await child.exited;
      if (!Number.isInteger(status) || !readFileSync(report, "utf8").startsWith("[")) throw new Error(`shard ${shard} produced no report`);
      console.log(`SHARD ${shard}/8 exit ${status}`);
      return status;
    } finally { scratch.remove(); }
  }));
  const rows = Array.from({ length: 8 }, (_, index) => JSON.parse(readFileSync(join(evidence, `replay-${index + 1}.json`), "utf8")) as { id: string; outcome: string; red: string[]; green: string[] }[]).flat();
  writeFileSync(join(evidence, "replay-all.json"), JSON.stringify(rows, null, 2) + "\n");
  for (const row of rows) console.log(`ROW ${row.id}: ${row.outcome}; red=${row.red.join(",")}; green=${row.green.length}`);
  console.log(`REPLAY REPORT BASE64 ${Buffer.from(JSON.stringify(rows)).toString("base64")}`);
  console.log(`replay: ${rows.length} rows; outcomes ${JSON.stringify(rows.reduce<Record<string, number>>((counts, row) => { counts[row.outcome] = (counts[row.outcome] ?? 0) + 1; return counts; }, {}))}`);
  process.exitCode = statuses.some((status) => status !== 0) ? 1 : 0;
}

if (import.meta.main) await main().catch((error: unknown) => { console.error(`BROKEN INSTRUMENT: ${String(error)}`); process.exitCode = 3; });
