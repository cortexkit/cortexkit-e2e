import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = join(fileURLToPath(new URL(".", import.meta.url)), "../..");
const libPath = join(repositoryRoot, "native/chaos-wire/src/lib.rs");
const wiringPath = join(
  repositoryRoot,
  "native/chaos-wire/src/aimock_v3_authority/sidecar_authority.rs",
);

interface Mutation {
  readonly label: string;
  readonly path: string;
  readonly pattern: string;
  readonly replacement: string;
  readonly expectedFailure: string;
}

const mutations: readonly Mutation[] = [
  {
    label: "constant accept production sidecar entry",
    path: libPath,
    pattern: `pub fn run_sidecar() -> Result<(), String> {
    aimock_v3_authority::run_sidecar()
}`,
    replacement: `pub fn run_sidecar() -> Result<(), String> {
    Ok(())
}`,
    expectedFailure: "run_sidecar_drives_authority_layer_end_to_end",
  },
  {
    label: "collapse exchange rejection into accepted-missing",
    path: wiringPath,
    pattern:
      ".map_err(SidecarAuthorityRejection::BootstrapExchange)?;",
    replacement: ".map_err(|_| SidecarAuthorityRejection::AcceptedEpochMissing)?;",
    expectedFailure: "run_sidecar_drives_authority_layer_end_to_end",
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

function testResultNames(output: string, result: "ok" | "FAILED"): string[] {
  const expression = new RegExp(`^test (.+) \\.\\.\\. ${result}$`, "gm");
  return [...output.matchAll(expression)]
    .map((match) => match[1]?.split("::").at(-1) ?? "")
    .filter((name) => name === "run_sidecar_drives_authority_layer_end_to_end");
}

function runTests(): {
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
      "run_sidecar_drives_authority_layer_end_to_end",
      "--",
      "--test-threads=1",
    ],
    {
      cwd: repositoryRoot,
      env: process.env,
      stdout: "pipe",
      stderr: "pipe",
    },
  );
  const output = `${child.stdout.toString()}\n${child.stderr.toString()}`;
  return {
    success: child.success,
    passed: testResultNames(output, "ok"),
    failed: testResultNames(output, "FAILED"),
    output,
    exitCode: child.exitCode,
  };
}

const originals = new Map<string, Uint8Array>();
for (const path of [libPath, wiringPath]) {
  originals.set(path, await Bun.file(path).bytes());
}

const baseline = runTests();
if (!baseline.success || baseline.failed.length !== 0 || baseline.passed.length !== 1) {
  throw new Error(`sidecar authority wiring baseline is not exactly one green test\n${baseline.output}`);
}

const filter = process.env.SIDECAR_AUTHORITY_WIRING_MUTATION_FILTER;
const selected =
  filter === undefined ? mutations : mutations.filter((mutation) => mutation.label.includes(filter));
if (selected.length === 0) throw new Error(`mutation filter matched no mutation: ${filter}`);

let restored = false;
try {
  for (const [index, configured] of selected.entries()) {
    const originalBytes = originals.get(configured.path);
    if (originalBytes === undefined) throw new Error(`missing original bytes for ${configured.path}`);
    const originalText = new TextDecoder().decode(originalBytes);
    const mutation =
      process.env.SIDECAR_AUTHORITY_WIRING_MUTATION_PATTERN_MISS === "1" && index === 0
        ? { ...configured, pattern: `${configured.pattern} pattern-miss` }
        : process.env.SIDECAR_AUTHORITY_WIRING_MUTATION_COMPILE_FAILURE === "1" && index === 0
          ? {
              ...configured,
              replacement: `        // ${["NON-VACUITY", "BREAK"].join(" ")}\n        let compile_failure = ;`,
            }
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
    await Bun.write(mutation.path, mutatedBytes);

    const result = runTests();
    if (!result.success && result.failed.length === 0) {
      throw new Error(
        `${mutation.label}: mutation did not compile (cargo exit ${result.exitCode}); a green run exits 0\n${result.output}`,
      );
    }
    if (result.success || !result.failed.includes(mutation.expectedFailure)) {
      throw new Error(
        `${mutation.label}: expected red test ${mutation.expectedFailure}\n${result.output}`,
      );
    }
    console.log(`${mutation.label}: red ${result.failed.join(", ")}`);
    await Bun.write(mutation.path, originalBytes);
  }
} finally {
  for (const [path, bytes] of originals) {
    await Bun.write(path, bytes);
  }
  restored = true;
  // Verify restoration by re-reading every mutated source file.
  for (const [path, bytes] of originals) {
    const restoredBytes = await Bun.file(path).bytes();
    if (
      restoredBytes.length !== bytes.length ||
      restoredBytes.some((byte, index) => byte !== bytes[index])
    ) {
      restored = false;
    }
  }
  console.log(`source restored byte-identical: ${restored}`);
}
if (!restored) throw new Error("mutation harness did not restore source bytes");
