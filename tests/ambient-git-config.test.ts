import { expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { stripAmbientGitConfig } from "../src/ambient-git-config.js";

test("removes environment-injected git config and nothing else", () => {
  const env = stripAmbientGitConfig({
    GIT_CONFIG_COUNT: "2",
    GIT_CONFIG_KEY_0: "core.hooksPath",
    GIT_CONFIG_VALUE_0: "/hooks",
    GIT_CONFIG_KEY_1: "user.name",
    GIT_CONFIG_VALUE_1: "x",
    GIT_CONFIG_PARAMETERS: "'core.hooksPath'='/hooks'",
    GIT_DIR: "/repo/.git",
    GIT_CONFIG_GLOBAL: "/dev/null",
    PATH: "/bin",
  });
  expect(env).toEqual({ GIT_DIR: "/repo/.git", GIT_CONFIG_GLOBAL: "/dev/null", PATH: "/bin" });
});

// The preload (tests/setup.ts, wired by bunfig.toml) is what protects fixtures, so
// check it end to end: a child `bun test`, run from this repository so bunfig.toml
// applies, starts WITH an injected core.hooksPath. Its process.env must not carry it,
// and git spawned the way fixtures must spawn it (`env: process.env`) must not read it.
test("the test preload strips injected git config before any test runs", () => {
  const dir = mkdtempSync(join(tmpdir(), "cke2e-ambient-git-"));
  try {
    const probe = join(dir, "probe.test.ts");
    writeFileSync(
      probe,
      [
        'import { expect, test } from "bun:test";',
        'test("probe", () => {',
        "  expect(process.env.GIT_CONFIG_COUNT).toBeUndefined();",
        '  const r = Bun.spawnSync(["git", "config", "--get", "core.hooksPath"], { env: process.env });',
        "  expect(r.stdout.toString()).not.toContain('/injected-hooks');",
        "  // Control: the same query with the injected value restored must find it, so the",
        "  // assertion above can fail.",
        "  const c = Bun.spawnSync(['git', 'config', '--get', 'core.hooksPath'], { env: { ...process.env, GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'core.hooksPath', GIT_CONFIG_VALUE_0: '/injected-hooks' } });",
        "  expect(c.stdout.toString()).toContain('/injected-hooks');",
        "});",
      ].join("\n"),
    );
    const run = spawnSync(process.execPath, ["test", probe], {
      cwd: process.cwd(),
      env: {
        ...process.env,
        GIT_CONFIG_COUNT: "1",
        GIT_CONFIG_KEY_0: "core.hooksPath",
        GIT_CONFIG_VALUE_0: "/injected-hooks",
      },
      encoding: "utf8",
    });
    expect(`${run.stdout}${run.stderr}`).toContain("1 pass");
    expect(run.status).toBe(0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}, 30_000);
