import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = join(fileURLToPath(new URL(".", import.meta.url)), "../..");
const sourcePath = join(
  repositoryRoot,
  "native/chaos-wire/src/aimock_v3_authority.rs",
);
const originalBytes = await Bun.file(sourcePath).bytes();
const originalText = new TextDecoder().decode(originalBytes);

interface Mutation {
  readonly label: string;
  readonly direction:
    | "rejection-check deletion"
    | "constant accept"
    | "constant reject";
  readonly pattern: string;
  readonly replacement: string;
  readonly expectedSoleFailure?: string;
}

const verdictBody = `        match resolve_runner_carrier(pointer, replay) {
            Ok(_) => RunnerCarrierResolverTestVerdict::Resolved,
            Err(error) => RunnerCarrierResolverTestVerdict::Rejected(error.code),
        }`;

const mutations: readonly Mutation[] = [
  {
    label: "delete missing-witness rejection",
    direction: "rejection-check deletion",
    pattern: `        let candidates = replay
            .retained_carriers_by_sha256
            .get(&lookup_key)
            .ok_or_else(|| {
                runner_carrier_resolution_rejection(
                    RunnerCarrierResolutionRejectionCode::MissingWitness,
                    "runner-carrier pointer has no retained full witness",
                )
            })?;`,
    replacement: `        let candidates = replay
            .retained_carriers_by_sha256
            .get(&lookup_key)
            .unwrap_or_else(|| {
                replay
                    .retained_carriers_by_sha256
                    .values()
                    .next()
                    .expect("verified replay retains a carrier")
            });`,
    expectedSoleFailure:
      "runner_carrier_resolver_falsification_rejects_pointer_without_witness",
  },
  {
    label: "delete duplicate-alias rejection",
    direction: "rejection-check deletion",
    pattern: "        if candidates.len() > 1 {",
    replacement: "        if false {",
    expectedSoleFailure:
      "runner_carrier_resolver_falsification_rejects_duplicate_digest_only_alias",
  },
  {
    label: "delete exact-object digest rejection",
    direction: "rejection-check deletion",
    pattern: "        if recomputed_sha256 != pointer.carrier_sha256.0 {",
    replacement: "        if false {",
    expectedSoleFailure:
      "runner_carrier_resolver_falsification_hashes_object_after_pointer_is_written",
  },
  {
    label: "delete receipt cross-join rejection",
    direction: "rejection-check deletion",
    pattern: "        if candidate.receipt != pointer.receipt {",
    replacement: "        if false {",
    expectedSoleFailure:
      "runner_carrier_resolver_falsification_rejects_pointer_receipt_substitution",
  },
  {
    label: "delete head cross-join rejection",
    direction: "rejection-check deletion",
    pattern: "        if candidate.head != pointer.head {",
    replacement: "        if false {",
    expectedSoleFailure:
      "runner_carrier_resolver_falsification_rejects_pointer_head_substitution",
  },
  {
    label: "constant accept verdict",
    direction: "constant accept",
    pattern: verdictBody,
    replacement: `        let _ = (pointer, replay);
        RunnerCarrierResolverTestVerdict::Resolved`,
  },
  {
    label: "constant reject verdict",
    direction: "constant reject",
    pattern: verdictBody,
    replacement: `        let _ = (pointer, replay);
        RunnerCarrierResolverTestVerdict::Rejected(
            RunnerCarrierResolutionRejectionCode::MissingWitness,
        )`,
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
  while (
    prefix < before.length &&
    prefix < after.length &&
    before[prefix] === after[prefix]
  ) {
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

function shortTestName(name: string): string {
  return name.split("::").at(-1) ?? name;
}

function resultNames(output: string, result: "ok" | "FAILED"): string[] {
  const expression = new RegExp(`^test (.+) \\.\\.\\. ${result}$`, "gm");
  return [...output.matchAll(expression)].map((match) =>
    shortTestName(match[1] ?? ""),
  );
}

function runResolverTests(): {
  readonly success: boolean;
  readonly passed: string[];
  readonly failed: string[];
  readonly output: string;
} {
  const child = Bun.spawnSync(
    [
      "cargo",
      "test",
      "--locked",
      "-p",
      "chaos-wire",
      "runner_carrier_resolver_",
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
    passed: resultNames(output, "ok"),
    failed: resultNames(output, "FAILED"),
    output,
  };
}

const baseline = runResolverTests();
if (!baseline.success || baseline.failed.length !== 0) {
  throw new Error(`runner-carrier-resolver baseline is not green\n${baseline.output}`);
}
const baselineTests = baseline.passed;
if (baselineTests.length !== 7) {
  throw new Error(
    `runner-carrier-resolver baseline discovered ${baselineTests.length} tests, expected 7`,
  );
}
console.log(`resolver vectors: ${baselineTests.length}/7`);
console.log("isolated rejection arms: 5/5");

const filter = process.env.RUNNER_CARRIER_RESOLVER_MUTATION_FILTER;
const selectedMutations =
  filter === undefined
    ? mutations
    : mutations.filter((mutation) => mutation.label.includes(filter));
if (selectedMutations.length === 0) {
  throw new Error(`mutation filter matched no mutation: ${filter}`);
}

let restored = false;
const tableRows: string[] = [];
console.log("| Direction | Mutation | Red tests | Green tests / named survivors |");
console.log("| --- | --- | --- | --- |");
try {
  for (const [index, configuredMutation] of selectedMutations.entries()) {
    const mutation =
      process.env.RUNNER_CARRIER_RESOLVER_MUTATION_PATTERN_MISS === "1" &&
      index === 0
        ? {
            ...configuredMutation,
            pattern: `${configuredMutation.pattern} pattern-miss`,
          }
        : configuredMutation;
    const matchCount = occurrences(originalText, mutation.pattern);
    if (matchCount !== 1) {
      throw new Error(
        `${mutation.label}: expected exactly one mutation pattern, found ${matchCount}; byte delta -0/+0`,
      );
    }
    const mutatedText = originalText.replace(
      mutation.pattern,
      mutation.replacement,
    );
    const mutatedBytes = new TextEncoder().encode(mutatedText);
    const delta = byteDelta(originalBytes, mutatedBytes);
    console.log(`${mutation.label}: byte delta -${delta.removed}/+${delta.added}`);
    await Bun.write(sourcePath, mutatedBytes);

    const result = runResolverTests();
    if (result.success || result.failed.length === 0) {
      throw new Error(
        `${mutation.label}: mutation produced no named red test\n${result.output}`,
      );
    }
    const survivors = baselineTests.filter((name) => result.passed.includes(name));
    if (mutation.expectedSoleFailure !== undefined) {
      if (
        result.failed.length !== 1 ||
        result.failed[0] !== mutation.expectedSoleFailure
      ) {
        throw new Error(
          `${mutation.label}: expected only ${mutation.expectedSoleFailure} red; observed ${result.failed.join(", ")}\n${result.output}`,
        );
      }
      const expectedSurvivors = baselineTests.filter(
        (name) => name !== mutation.expectedSoleFailure,
      );
      const missingGreen = expectedSurvivors.filter(
        (name) => !survivors.includes(name),
      );
      if (missingGreen.length !== 0) {
        throw new Error(
          `${mutation.label}: other matrix tests did not stay green: ${missingGreen.join(", ")}`,
        );
      }
    } else if (survivors.length === 0) {
      throw new Error(`${mutation.label}: constant verdict has no named survivor`);
    }
    const row = `| ${mutation.direction} | ${mutation.label} | ${result.failed.join(", ")} | ${survivors.join(", ")} |`;
    tableRows.push(row);
    console.log(row);
    await Bun.write(sourcePath, originalBytes);
  }
} finally {
  await Bun.write(sourcePath, originalBytes);
  const restoredBytes = await Bun.file(sourcePath).bytes();
  restored =
    restoredBytes.length === originalBytes.length &&
    restoredBytes.every((byte, index) => byte === originalBytes[index]);
  console.log(`source restored byte-identical: ${restored}`);
}

if (!restored) throw new Error("mutation harness did not restore source bytes");
console.log(`mutation rows completed: ${tableRows.length}`);
