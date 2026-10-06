// Git configuration injected through the environment must not reach test fixtures.
//
// Git reads `GIT_CONFIG_COUNT` with `GIT_CONFIG_KEY_<n>`/`GIT_CONFIG_VALUE_<n>`, and
// `GIT_CONFIG_PARAMETERS`, as configuration for every command. The shells this
// repository's agents run commands in (provided by AFT, the agents' file and shell
// tool) set them to point `core.hooksPath` at a shared directory of git hooks, the
// pre-commit and similar checks every CortexKit repository runs. So every
// `git commit` or `git checkout` a test made in a throwaway repository ran them.
// Measured on 2026-10-07, that took tests/chaos/checkout-provenance.test.ts from
// about 0.6 s to 3-3.7 s, and under machine load past Bun's 5 s test timeout.
// CI sets these variables only on its build steps, never on the test step, so
// removing them makes a local run match CI.
//
// Only environment-injected configuration is removed. Repository, global and system
// config files are untouched, and so is every other GIT_ variable.
//
// tests/setup.ts applies this to process.env before any test runs, but that alone
// does not reach Bun's own spawns: Bun.spawn and Bun.spawnSync called without an
// `env` option pass the environment the process STARTED with, not the current
// process.env (measured with Bun 1.4.2). A test that runs git through Bun.spawn must
// pass `env: process.env`. node:child_process reads process.env at call time.

export function stripAmbientGitConfig(env: Record<string, string | undefined>): Record<string, string | undefined> {
  for (const name of Object.keys(env)) {
    if (name === "GIT_CONFIG_COUNT" || name === "GIT_CONFIG_PARAMETERS" || /^GIT_CONFIG_(KEY|VALUE)_\d+$/.test(name)) {
      delete env[name];
    }
  }
  return env;
}
