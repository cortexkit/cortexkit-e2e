import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = join(fileURLToPath(new URL(".", import.meta.url)), "../..");
const sidecarExitPath = join(repositoryRoot, "native/chaos-wire/src/sidecar_exit.rs");
const driftTest = "readiness_blocked_refusal_uses_sidecar_exit_prefix";

interface Mutation {
  readonly label: string;
  readonly pattern: string;
  readonly replacement: string;
  readonly expectedFailure: string;
}

const mutations: readonly Mutation[] = [
  {
    label: "change the owned readiness-blocked prefix",
    pattern:
      'pub(crate) const READINESS_BLOCKED_BY_DESIGN_PREFIX: &str = "READINESS_BLOCKED_BY_DESIGN:";',
    replacement:
      'pub(crate) const READINESS_BLOCKED_BY_DESIGN_PREFIX: &str = "READINESS_BLOCKED_BY_DESIGN_MUTATED:";',
    expectedFailure: driftTest,
  },
];

function occurrences(haystack: string, needle: string): number {
  return haystack.split(needle).length - 1;
}

function byteDelta(
  before: Uint8Array,
  after: Uint8Array,
): { readonly removed: number; readonly added: number } {
  let prefix = 0;
  while (prefix < before.length && prefix < after.length && before[prefix] === after[prefix]) {
    prefix += 1;
  }
  let suffix = 0;
  while (
    suffix < before.length - prefix &&
    suffix < after.length - prefix &&
    before[before.length - suffix - 1] === after[after.length - suffix - 1]
  ) {
    suffix += 1;
  }
  return {
    removed: before.length - prefix - suffix,
    added: after.length - prefix - suffix,
  };
}

function testNames(output: string, result: "ok" | "FAILED"): string[] {
  return [...output.matchAll(new RegExp(`^test (.+) \\.\\.\\. ${result}$`, "gm"))].map(
    (match) => match[1]?.split("::").at(-1) ?? "",
  );
}

function runDriftTest(): {
  readonly success: boolean;
  readonly passed: readonly string[];
  readonly failed: readonly string[];
  readonly output: string;
  readonly exitCode: number;
} {
  const child = Bun.spawnSync(
    [
      "cargo",
      "test",
      "--locked",
      "-p",
      "chaos-wire",
      "--lib",
      driftTest,
      "--",
      "--test-threads=1",
    ],
    { cwd: repositoryRoot, env: process.env, stdout: "pipe", stderr: "pipe" },
  );
  const output = `${child.stdout.toString()}\n${child.stderr.toString()}`;
  return {
    success: child.success,
    passed: testNames(output, "ok"),
    failed: testNames(output, "FAILED"),
    output,
    exitCode: child.exitCode,
  };
}

const originalBytes = await Bun.file(sidecarExitPath).bytes();
const originalText = new TextDecoder().decode(originalBytes);
const baseline = runDriftTest();
if (
  !baseline.success ||
  baseline.failed.length !== 0 ||
  baseline.passed.length !== 1 ||
  !baseline.passed.includes(driftTest)
) {
  throw new Error(`readiness-prefix drift baseline is not exactly one green test\n${baseline.output}`);
}

const filter = process.env.READINESS_BLOCKED_PREFIX_MUTATION_FILTER;
const selected =
  filter === undefined ? mutations : mutations.filter((mutation) => mutation.label.includes(filter));
if (selected.length === 0) throw new Error(`mutation filter matched no mutation: ${filter}`);

let restored = false;
try {
  for (const [index, configured] of selected.entries()) {
    const mutation =
      process.env.READINESS_BLOCKED_PREFIX_MUTATION_PATTERN_MISS === "1" && index === 0
        ? { ...configured, pattern: `${configured.pattern} pattern-miss` }
        : configured;
    const matchCount = occurrences(originalText, mutation.pattern);
    if (matchCount !== 1) {
      console.error(
        `${mutation.label}: expected exactly one mutation pattern, found ${matchCount}; byte delta -0/+0`,
      );
      process.exitCode = 3;
      break;
    }
    const mutatedBytes = new TextEncoder().encode(
      originalText.replace(mutation.pattern, mutation.replacement),
    );
    const delta = byteDelta(originalBytes, mutatedBytes);
    console.log(`${mutation.label}: byte delta -${delta.removed}/+${delta.added}`);
    await Bun.write(sidecarExitPath, mutatedBytes);

    const result = runDriftTest();
    if (!result.success && result.failed.length === 0) {
      throw new Error(
        `${mutation.label}: mutation did not produce a red test (cargo exit ${result.exitCode})\n${result.output}`,
      );
    }
    if (
      result.success ||
      !result.failed.includes(mutation.expectedFailure) ||
      result.passed.length !== 0
    ) {
      throw new Error(
        `${mutation.label}: expected only red test ${mutation.expectedFailure}\n${result.output}`,
      );
    }
    console.log(`${mutation.label}: red ${result.failed.join(", ")}; no green survivors`);
    await Bun.write(sidecarExitPath, originalBytes);
  }
} finally {
  await Bun.write(sidecarExitPath, originalBytes);
  const restoredBytes = await Bun.file(sidecarExitPath).bytes();
  restored =
    restoredBytes.length === originalBytes.length &&
    restoredBytes.every((byte, index) => byte === originalBytes[index]);
  console.log(`source restored byte-identical: ${restored}`);
}
if (!restored) throw new Error("readiness-prefix mutation source did not restore byte-identical");
