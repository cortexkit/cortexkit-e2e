import { expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import ts from "typescript";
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

// The preload's cleanup reaches a Bun child only through an explicit `env`, so every
// Bun.spawn / Bun.spawnSync that runs inside a test process (tests/ and the src/ code
// they import) must pass one. This also covers tests/setup.ts's supervised-identity
// strip, which has the same dependency. scripts/ is excluded: a script runs as its own
// process, whose startup environment is already the cleaned one its spawner passed.
// The scan parses each file with the TypeScript compiler, so a call split across
// lines is still seen.
function envlessBunSpawns(fileName: string, text: string): string[] {
  const source = ts.createSourceFile(fileName, text, ts.ScriptTarget.Latest, true);
  const found: string[] = [];
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node)) {
      const callee = node.expression.getText(source);
      if (callee === "Bun.spawn" || callee === "Bun.spawnSync") {
        // Bun accepts (cmd, options) or a single options object carrying `cmd`. A lone
        // array argument is a command with no options at all.
        const [first, second] = node.arguments;
        const options = second ?? (first !== undefined && ts.isObjectLiteralExpression(first) ? first : undefined);
        const hasEnv =
          options !== undefined &&
          (!ts.isObjectLiteralExpression(options) ||
            options.properties.some(
              (p) => ts.isSpreadAssignment(p) || (p.name !== undefined && p.name.getText(source) === "env"),
            ));
        if (!hasEnv) {
          const { line } = source.getLineAndCharacterOfPosition(node.getStart(source));
          found.push(`${fileName}:${line + 1}`);
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return found;
}

test("every Bun.spawn and Bun.spawnSync in the repository passes an env", () => {
  const files = [
    ...new Bun.Glob("{src,tests}/**/*.ts").scanSync({ cwd: process.cwd() }),
  ].filter((file) => !file.includes("node_modules"));
  // The scan must actually see the repository's Bun spawns, or an empty result means nothing.
  const spawning = files.filter((file) => readFileSync(file, "utf8").includes("Bun.spawn"));
  expect(spawning.length).toBeGreaterThan(3);
  expect(files.flatMap((file) => envlessBunSpawns(file, readFileSync(file, "utf8")))).toEqual([]);
});

test("the env-less spawn scan catches each call shape", () => {
  const sample = [
    'Bun.spawnSync(["git", "init"]);',
    "Bun.spawn(",
    '  ["mkfifo", path],',
    ");",
    'Bun.spawnSync(["git"], { stdout: "pipe" });',
    'Bun.spawn({ cmd: ["git"] });',
    'Bun.spawnSync(["git"], { env: process.env });',
    'Bun.spawn({ cmd: ["git"], env: clean });',
    'Bun.spawnSync(["git"], { ...base });',
    'Bun.spawnSync(["git"], options);',
  ].join("\n");
  expect(envlessBunSpawns("sample.ts", sample)).toEqual(["sample.ts:1", "sample.ts:2", "sample.ts:5", "sample.ts:6"]);
});
