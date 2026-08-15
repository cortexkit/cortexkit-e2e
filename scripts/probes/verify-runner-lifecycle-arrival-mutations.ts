import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = join(fileURLToPath(new URL(".", import.meta.url)), "../..");
const sourcePath = join(
  repositoryRoot,
  "native/chaos-wire/src/aimock_v3_authority.rs",
);
const originalBytes = await Bun.file(sourcePath).bytes();
const originalText = new TextDecoder().decode(originalBytes);
const testFilter = "arrival_has_named_refusal_vectors";

interface TestResult {
  readonly success: boolean;
  readonly passed: readonly string[];
  readonly failed: readonly string[];
  readonly output: string;
}

interface Mutation {
  readonly label: string;
  readonly pattern: string;
  readonly expectedFailures: readonly string[];
}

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

function runTests(): TestResult {
  const child = Bun.spawnSync(
    [
      "cargo",
      "test",
      "--locked",
      "-p",
      "chaos-wire",
      "--lib",
      testFilter,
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

async function restoreSource(): Promise<void> {
  await Bun.write(sourcePath, originalBytes);
  const restored = await Bun.file(sourcePath).bytes();
  const byteIdentical =
    restored.length === originalBytes.length &&
    restored.every((byte, index) => byte === originalBytes[index]);
  console.log(`source restored byte-identical: ${byteIdentical}`);
  if (!byteIdentical) throw new Error("mutation harness did not restore source bytes");
}

const volumeTest = "volume_head_arrival_has_named_refusal_vectors";
const activationTest = "process_activation_arrival_has_named_refusal_vectors";
const freshnessTest = "freshness_head_arrival_has_named_refusal_vectors";
const supersessionTest =
  "receiver_supersession_arrival_has_named_refusal_vectors";
const revocationTest =
  "post_readiness_revocation_arrival_has_named_refusal_vectors";
const mutations: readonly Mutation[] = [
  {
    label: "delete single-signer arrival verification",
    pattern: `            verify_single_signer_envelope_against_trusted_keys(
                envelope,
                kind.schema(),
                kind.tag(),
                role,
                domain,
                &keys,
            )?;`,
    expectedFailures: [volumeTest, activationTest, freshnessTest],
  },
  {
    label: "delete volume phase guard",
    pattern: `        if self.lifecycle.phase != LifecyclePhase::ReplayAttested {
            return Err(runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::VolumeHeadPhaseIllegalArrival,
                "VolumeEnrollmentHead is admissible only after Store replay attestation",
            ));
        }`,
    expectedFailures: [volumeTest],
  },
  {
    label: "delete volume sequence and prior-digest guard",
    pattern: `        if observed_sequence != expected_sequence
            || text(&payload, "priorDigest").ok()
                != Some(self.roots.volume_enrollment_head_digest())
        {
            return Err(runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::VolumeHeadSequenceOrPriorDigestViolation,
                format!(
                    "expected volume sequence {expected_sequence} and prior digest {}, received sequence {observed_sequence}",
                    self.roots.volume_enrollment_head_digest()
                ),
            ));
        }`,
    expectedFailures: [volumeTest],
  },
  {
    label: "delete volume receipt-regression guard",
    pattern: `        if supplied_sequence < floor_sequence {
            return Err(failure(format!(
                "volume head {axis} receipt regresses below the replay-attested prefix"
            )));
        }`,
    expectedFailures: [volumeTest],
  },
  {
    label: "delete process activation phase guard",
    pattern: `        if self.lifecycle.phase != LifecyclePhase::VolumeAcknowledged {
            return Err(runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::ProcessActivationPhaseIllegalArrival,
                "ProcessActivation is admissible only after the runner volume acknowledgement",
            ));
        }`,
    expectedFailures: [activationTest],
  },
  {
    label: "delete process activation enrollment digest and receipt guard",
    pattern: `        if text(payload, "receiverEnrollmentDigest")? != digest(enrollment_envelope)
            || field(payload, "receiverEnrollmentReceipt")?
                != &enrollment_receipt.to_embedded_value()
        {
            return Err(failure(
                "process activation receiver enrollment digest or receipt mismatch",
            ));
        }`,
    expectedFailures: [activationTest],
  },
  {
    label: "delete freshness phase guard",
    pattern: `        if !matches!(
            self.lifecycle.phase,
            LifecyclePhase::Activated | LifecyclePhase::Fresh
        ) {
            return Err(runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::FreshnessHeadPhaseIllegalArrival,
                "FreshnessHead is admissible only for an activated, unrevoked receiver",
            ));
        }`,
    expectedFailures: [freshnessTest],
  },
  {
    label: "delete freshness sequence and prior-digest guard",
    pattern: `        if observed_sequence != expected_sequence
            || text(&payload, "priorFreshnessHeadDigest").ok()
                != Some(expected_prior_digest.as_str())
        {
            return Err(runner_lifecycle_rejection(
                RunnerLifecycleAdmissionRejectionCode::FreshnessHeadSequenceOrPriorDigestViolation,
                format!(
                    "expected freshness sequence {expected_sequence} and prior digest {expected_prior_digest}, received sequence {observed_sequence}"
                ),
            ));
        }`,
    expectedFailures: [freshnessTest],
  },
  {
    label: "delete freshness activation digest and receipt guard",
    pattern: `        if text(payload, "processActivationDigest")? != digest(activation_envelope)
            || field(payload, "processActivationReceipt")?
                != &activation_receipt.to_embedded_value()
        {
            return Err(failure(
                "freshness process activation digest or receipt mismatch",
            ));
        }`,
    expectedFailures: [freshnessTest],
  },
  {
    label: "delete authoritative supersession dispatcher admission",
    pattern: `            adapter
                .append_host_lifecycle_envelope(
                    AuthorityRecordKind::ReceiverSuperseded,
                    &event.payload_bytes,
                )
                .map_err(lifecycle_record_admission_rejection)?;`,
    expectedFailures: [supersessionTest],
  },
  {
    label: "delete post-readiness revocation dispatcher admission",
    pattern: `            adapter
                .append_host_lifecycle_envelope(
                    AuthorityRecordKind::Revocation,
                    &event.payload_bytes,
                )
                .map_err(lifecycle_record_admission_rejection)?;`,
    expectedFailures: [revocationTest],
  },
];

const baseline = runTests();
if (
  !baseline.success ||
  baseline.passed.length !== 5 ||
  baseline.failed.length !== 0
) {
  throw new Error(`runner lifecycle mutation baseline is not 5/5 green\n${baseline.output}`);
}

const filter = process.env.RUNNER_LIFECYCLE_ARRIVAL_MUTATION_FILTER;
const selected =
  filter === undefined
    ? mutations
    : mutations.filter((mutation) => mutation.label.includes(filter));
if (selected.length === 0) {
  throw new Error(`mutation filter matched no mutation: ${filter}`);
}

let completed = false;
try {
  for (const [index, configured] of selected.entries()) {
    const mutation =
      process.env.RUNNER_LIFECYCLE_ARRIVAL_MUTATION_PATTERN_MISS === "1" &&
      index === 0
        ? { ...configured, pattern: `${configured.pattern} pattern-miss` }
        : configured;
    const matchCount = occurrences(originalText, mutation.pattern);
    if (matchCount !== 1) {
      console.error(
        `${mutation.label}: expected exactly one mutation pattern, found ${matchCount}; byte delta -0/+0`,
      );
      process.exit(3);
    }
    const mutatedText = originalText.replace(
      mutation.pattern,
      "        /* NON-VACUITY BREAK: guard deleted by mutation probe. */",
    );
    const mutatedBytes = new TextEncoder().encode(mutatedText);
    const delta = byteDelta(originalBytes, mutatedBytes);
    if (delta.removed === 0 && delta.added === 0) {
      console.error(`${mutation.label}: zero byte delta`);
      process.exit(3);
    }
    console.log(`${mutation.label}: byte delta -${delta.removed}/+${delta.added}`);
    await Bun.write(sourcePath, mutatedBytes);
    const result = runTests();
    const expected = [...mutation.expectedFailures].sort();
    const observed = [...result.failed].sort();
    if (
      result.success ||
      expected.length !== observed.length ||
      expected.some((name, failureIndex) => name !== observed[failureIndex])
    ) {
      throw new Error(
        `${mutation.label}: expected red=${expected.join(",")}; observed red=${observed.join(",")}\n${result.output}`,
      );
    }
    const unexpectedMissingGreen = baseline.passed.filter(
      (name) => !expected.includes(name) && !result.passed.includes(name),
    );
    if (unexpectedMissingGreen.length !== 0) {
      throw new Error(
        `${mutation.label}: unrelated vectors did not remain green: ${unexpectedMissingGreen.join(",")}`,
      );
    }
    console.log(
      `guard deletion red: ${mutation.label}; red=${observed.join(",")}; survivors=${result.passed.join(",")}`,
    );
    await Bun.write(sourcePath, originalBytes);
  }
  completed = true;
} finally {
  await restoreSource();
}

if (!completed) throw new Error("runner lifecycle arrival mutations did not complete");
