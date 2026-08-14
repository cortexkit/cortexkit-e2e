import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = join(fileURLToPath(new URL(".", import.meta.url)), "../..");
const sourcePath = join(
  repositoryRoot,
  "native/chaos-wire/src/aimock_v3_authority/sidecar_bootstrap_exchange.rs",
);
const originalBytes = await Bun.file(sourcePath).bytes();
const originalText = new TextDecoder().decode(originalBytes);

interface Mutation {
  readonly label: string;
  readonly pattern: string;
  readonly replacement: string;
  readonly expectedFailure: string;
}

const mutations: readonly Mutation[] = [
  {
    label: "combine the two entropy operations",
    pattern: `    let connection_attempt = fill_entropy(entropy, "connectionAttemptId")?;
    let challenge_bytes = fill_entropy(entropy, "challenge")?;`,
    replacement: `    let connection_attempt = fill_entropy(entropy, "connectionAttemptId")?;
    let challenge_bytes = connection_attempt;`,
    expectedFailure:
      "bootstrap_exchange_emits_exact_length_prefixed_v2_challenge_from_two_entropy_calls",
  },
  {
    label: "delete challenge expiry guard",
    pattern:
      "        if now < self.issued_at_boottime || now >= self.expires_at_boottime {",
    replacement: "        if false {",
    expectedFailure: "bootstrap_exchange_rejects_expired_response",
  },
  {
    label: "delete exact post-append framed-byte guard",
    pattern: "        || bytes != expected_framed_bytes",
    replacement: "        || false",
    expectedFailure:
      "bootstrap_exchange_session_acceptance_post_append_carrier_mismatch_fails_before_projection",
  },
  {
    label: "delete exact response observation guard",
    pattern: `        if returned_observation.as_deref() != Some(self.observation_bytes.as_slice())
            || response
                .get("sidecarLocalObservationSha256")
                .and_then(Value::as_str)
                != Some(self.observation_digest.as_str())
        {`,
    replacement: "        if false {",
    expectedFailure: "bootstrap_exchange_rejects_response_with_other_sidecar_observation",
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

function testResultNames(output: string, result: "ok" | "FAILED"): string[] {
  const expression = new RegExp(`^test (.+) \\.\\.\\. ${result}$`, "gm");
  return [...output.matchAll(expression)]
    .map((match) => match[1]?.split("::").at(-1) ?? "")
    .filter((name) =>
      name.startsWith("bootstrap_exchange_") ||
      name === "sidecar_bootstrap_exchange_rejection_code_emitter_audit_is_complete",
    );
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
      "bootstrap_exchange_",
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

const baseline = runTests();
if (!baseline.success || baseline.failed.length !== 0 || baseline.passed.length !== 15) {
  throw new Error(`sidecar bootstrap exchange baseline is not exactly fifteen green tests\n${baseline.output}`);
}

const filter = process.env.SIDECAR_BOOTSTRAP_EXCHANGE_MUTATION_FILTER;
const selected = filter === undefined
  ? mutations
  : mutations.filter((mutation) => mutation.label.includes(filter));
if (selected.length === 0) throw new Error(`mutation filter matched no mutation: ${filter}`);

let restored = false;
try {
  for (const [index, configured] of selected.entries()) {
    const mutation =
      process.env.SIDECAR_BOOTSTRAP_EXCHANGE_MUTATION_PATTERN_MISS === "1" && index === 0
        ? { ...configured, pattern: `${configured.pattern} pattern-miss` }
        : process.env.SIDECAR_BOOTSTRAP_EXCHANGE_MUTATION_COMPILE_FAILURE === "1" && index === 0
          ? {
              ...configured,
              replacement: `        // ${["NON-VACUITY", "BREAK"].join(" ")}\n        let compile_failure = ;`,
            }
          : configured;
    const matchCount = occurrences(originalText, mutation.pattern);
    if (matchCount !== 1) {
      console.error(`${mutation.label}: expected exactly one mutation pattern, found ${matchCount}; byte delta -0/+0`);
      process.exitCode = 3;
      break;
    }
    const mutatedBytes = new TextEncoder().encode(
      originalText.replace(mutation.pattern, mutation.replacement),
    );
    const delta = byteDelta(originalBytes, mutatedBytes);
    console.log(`${mutation.label}: byte delta -${delta.removed}/+${delta.added}`);
    await Bun.write(sourcePath, mutatedBytes);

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
    const survivors = baseline.passed.filter((name) => result.passed.includes(name));
    if (survivors.length === 0) {
      throw new Error(`${mutation.label}: compile failure or constant verdict left no green survivor\n${result.output}`);
    }
    console.log(`${mutation.label}: red ${result.failed.join(", ")}; green survivors ${survivors.join(", ")}`);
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
