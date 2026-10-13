import { afterEach, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import "./support/checkout-origin-alias.test.js";

const roots: string[] = [];
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }); });
// Every spawn passes `env: process.env`, which tests/setup.ts has cleaned of injected
// git config. Without it, Bun.spawnSync uses the environment the process started
// with, so in an agent shell the fixture's git commands would run that shell's
// configured git hooks: slow enough to time this test out under load
// (src/ambient-git-config.ts).
const spawn = (cmd: string[]) => Bun.spawnSync(cmd, { env: process.env });
const git = (root: string, ...args: string[]) => spawn(["git", "-C", root, ...args]);

function aliasCheckout(): { root: string; head: string; output: string } {
  const root = mkdtempSync(join(tmpdir(), "checkout-alias-")); roots.push(root);
  expect(spawn(["git", "init", "--quiet", root]).exitCode).toBe(0);
  for (const args of [["config", "user.name", "Fixture"], ["config", "user.email", "fixture@example.invalid"], ["remote", "add", "origin", "https://github.com/cortexkit/broca-private"]]) expect(git(root, ...args).exitCode).toBe(0);
  writeFileSync(join(root, "source"), "source\n"); expect(git(root, "add", "source").exitCode).toBe(0); expect(git(root, "commit", "--quiet", "-m", "fixture").exitCode).toBe(0);
  const head = git(root, "rev-parse", "HEAD").stdout.toString().trim();
  expect(git(root, "checkout", "--quiet", "--detach", head).exitCode).toBe(0);
  return { root, head, output: join(root, "record.json") };
}

test("recorder preserves the pinned repository and records the exact alias fetch location", () => {
  const { root, head, output } = aliasCheckout();
  const result = spawn(["bun", "scripts/record-checkout-provenance.ts", output, `https://github.com/cortexkit/broca,${head},${root}`]);
  expect(result.exitCode).toBe(0);
  const record = JSON.parse(readFileSync(output, "utf8"));
  expect(record.checkouts[0]).toMatchObject({ sourceRepository: "https://github.com/cortexkit/broca", originUrl: "https://github.com/cortexkit/broca-private", expectedGitSha: head, observedGitSha: head });
});

test("recorder refuses an unlisted origin", () => {
  const { root, head, output } = aliasCheckout();
  expect(git(root, "remote", "set-url", "origin", "https://github.com/cortexkit/unlisted").exitCode).toBe(0);
  const result = spawn(["bun", "scripts/record-checkout-provenance.ts", output, `https://github.com/cortexkit/broca,${head},${root}`]);
  expect(result.exitCode).not.toBe(0); expect(result.stderr.toString()).toContain("checkout origin mismatch for https://github.com/cortexkit/broca");
});

test("recorder refuses the alias at a different SHA", () => {
  const { root, output } = aliasCheckout();
  const result = spawn(["bun", "scripts/record-checkout-provenance.ts", output, `https://github.com/cortexkit/broca,${"f".repeat(40)},${root}`]);
  expect(result.exitCode).not.toBe(0); expect(result.stderr.toString()).toContain("checkout SHA mismatch for https://github.com/cortexkit/broca");
});

test("records exact origin, detached HEAD, tree, and clean checkout", () => {
  const root = mkdtempSync(join(tmpdir(), "checkout-record-")); roots.push(root); const repository = "https://github.com/cortexkit/fixture";
  expect(spawn(["git", "init", "--quiet", root]).exitCode).toBe(0);
  for (const args of [["config", "user.name", "Fixture"], ["config", "user.email", "fixture@example.invalid"], ["remote", "add", "origin", repository]]) expect(git(root, ...args).exitCode).toBe(0);
  writeFileSync(join(root, "source"), "source\n"); expect(git(root, "add", "source").exitCode).toBe(0); expect(git(root, "commit", "--quiet", "-m", "fixture").exitCode).toBe(0);
  const head = git(root, "rev-parse", "HEAD").stdout.toString().trim(); expect(git(root, "tag", "v0.1.0", head).exitCode).toBe(0); expect(git(root, "checkout", "--quiet", "--detach", head).exitCode).toBe(0);
  const output = join(root, "record.json"); const result = spawn(["bun", "scripts/record-checkout-provenance.ts", output, `${repository},${head},${root},v0.1.0`]); expect(result.exitCode).toBe(0);
  const record = JSON.parse(readFileSync(output, "utf8")) as { checkouts: Array<Record<string, unknown>> }; expect(record.checkouts[0]).toMatchObject({ originUrl: repository, observedGitSha: head, detachedHead: true, cleanTrackedAndUntracked: true, recursiveSubmodulesClean: true, declaredTag: "v0.1.0", observedTagCommitSha: head });
  rmSync(output); writeFileSync(join(root, "untracked"), "dirty\n"); const dirty = spawn(["bun", "scripts/record-checkout-provenance.ts", output, `${repository},${head},${root}`]); expect(dirty.exitCode).not.toBe(0); expect(dirty.stderr.toString()).toContain("not clean");
  rmSync(join(root, "untracked")); writeFileSync(join(root, ".git", "info", "exclude"), "ignored\n"); writeFileSync(join(root, "ignored"), "dirty\n"); const ignored = spawn(["bun", "scripts/record-checkout-provenance.ts", output, `${repository},${head},${root}`]); expect(ignored.exitCode).not.toBe(0); expect(ignored.stderr.toString()).toContain("not clean");
});
