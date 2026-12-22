import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { resolveCommit } from "../commit-aliases.js";
import { DEFAULT_BASE } from "../verify-authority-split.js";
import { authoritySplitRoot as root } from "./authority-split-scratch.js";

try {
  // The default base is pinned, so it goes through the alias table. A --base the caller typed
  // names a commit in the current history and is used as given.
  const requested = process.argv.find((argument) => argument.startsWith("--base="))?.slice(7);
  const base = requested === undefined ? resolveCommit(DEFAULT_BASE) : { resolved: requested, label: requested };
  const scratch = mkdtempSync(join(tmpdir(), "authority-test-names-"));
  try {
    const archive = spawnSync("git", ["archive", base.resolved], { cwd: root, maxBuffer: 256 * 1024 * 1024 });
    if (archive.status !== 0 || spawnSync("tar", ["-x", "-C", scratch], { input: archive.stdout }).status !== 0) throw new Error("test-name baseline archive failed");
    const list = (cwd: string, ignored = false): string[] => {
      const result = spawnSync("cargo", ["test", "--locked", "-p", "chaos-wire", "--", "--list", ...(ignored ? ["--ignored"] : [])], { cwd, encoding: "utf8", maxBuffer: 16 * 1024 * 1024, env: { ...process.env, RUSTC_WRAPPER: "", CARGO_BUILD_RUSTC_WRAPPER: "" } });
      if (result.status !== 0) throw new Error(`cargo test listing failed: ${result.stderr}`);
      const names = result.stdout.split("\n").filter((line) => /^.+: (test|benchmark)$/.test(line)).sort();
      if (names.length < (ignored ? 1 : 1000)) throw new Error(`test listing positive control failed: ${names.length} names`);
      return names;
    };
    const before = list(scratch), after = list(root);
    const evidence = join(root, ".cortexkit/internal-docs/investigations");
    mkdirSync(evidence, { recursive: true });
    const beforePath = join(evidence, "authority-tests-before.txt"), afterPath = join(evidence, "authority-tests-after.txt");
    writeFileSync(beforePath, before.join("\n") + "\n"); writeFileSync(afterPath, after.join("\n") + "\n");
    const diff = spawnSync("diff", ["-u", beforePath, afterPath], { encoding: "utf8" });
    console.log(`test names: ${before.length} before (${base.label}); ${after.length} after; ${diff.status === 0 ? 0 : diff.stdout.split("\n").filter((line) => /^[+-][^+-]/.test(line)).length} differences`);
    console.log(`test-name set sha256: ${createHash("sha256").update(after.join("\n")).digest("hex")}`);
    if (diff.status !== 0) { console.error(diff.stdout, diff.stderr); process.exitCode = 1; }
    const ignoredBefore = list(scratch, true), ignoredAfter = list(root, true);
    writeFileSync(join(evidence, "authority-ignored-before.txt"), ignoredBefore.join("\n") + "\n");
    writeFileSync(join(evidence, "authority-ignored-after.txt"), ignoredAfter.join("\n") + "\n");
    const ignoredDiff = spawnSync("diff", ["-u", join(evidence, "authority-ignored-before.txt"), join(evidence, "authority-ignored-after.txt")], { encoding: "utf8" });
    console.log(`ignored test names: ${ignoredBefore.length} before; ${ignoredAfter.length} after; ${ignoredDiff.status === 0 ? 0 : ignoredDiff.stdout.split("\n").filter((line) => /^[+-][^+-]/.test(line)).length} differences`);
    if (ignoredDiff.status !== 0) { console.error(ignoredDiff.stdout, ignoredDiff.stderr); process.exitCode = 1; }
  } finally { rmSync(scratch, { recursive: true, force: true }); }
} catch (error) { console.error(`BROKEN INSTRUMENT: ${String(error)}`); process.exitCode = 3; }
