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
  readonly expectedFailures?: readonly string[];
}

const verdictBody = `        match verify_runner_ledger(
            &fixture.path,
            fixture.ledger_id,
            &fixture.records,
            &fixture.observed_head,
        ) {
            Ok(_) => RunnerSessionLedgerTestVerdict::Accepted,
            Err(error) => RunnerSessionLedgerTestVerdict::Rejected(error.code),
        }`;

const mutations: readonly Mutation[] = [
  {
    label: "delete physical EOF guard",
    direction: "rejection-check deletion",
    pattern: "    if claimed_end_offset != physical_end_offset {",
    replacement: "    if false {",
    expectedSoleFailure:
      "runner_session_ledger_falsification_rejects_physical_eof_mismatch",
  },
  {
    label: "delete receipt-derived file-identity digest guard",
    direction: "rejection-check deletion",
    pattern:
      "        if runner_ledger_text(resulting_head, \"fileIdentitySha256\")? != receipt_identity_digest {",
    replacement: "        if false {",
    expectedSoleFailure:
      "runner_session_ledger_falsification_rejects_file_identity_digest_not_from_receipt",
  },
  {
    label: "delete replayed head-digest guard",
    direction: "rejection-check deletion",
    pattern: `        if claimed_head_sha256 != expected_head_sha256
            || resulting_head.get("sequence") != receipt.get("sequence")
            || resulting_head.get("endOffset") != receipt.get("endOffset")
            || resulting_head.get("headSha256") != receipt.get("headSha256")
        {`,
    replacement: "        if false {",
    expectedSoleFailure:
      "runner_session_ledger_falsification_rejects_head_digest_not_from_replay",
  },
  {
    label: "delete sequence-gap guard",
    direction: "rejection-check deletion",
    pattern: "        if sequence > next_sequence {",
    replacement: "        if false {",
    expectedSoleFailure:
      "runner_session_ledger_falsification_rejects_sequence_gap",
  },
  {
    label: "delete duplicate-sequence guard",
    direction: "rejection-check deletion",
    pattern: `        if sequence == previous_sequence {
            return Err(runner_ledger_rejection(
                RunnerLedgerRejectionCode::SequenceDuplicate,`,
    replacement: `        if false {
            return Err(runner_ledger_rejection(
                RunnerLedgerRejectionCode::SequenceDuplicate,`,
    expectedSoleFailure:
      "runner_session_ledger_falsification_rejects_sequence_duplicate",
  },
  {
    label: "delete sequence-regression guard",
    direction: "rejection-check deletion",
    pattern: `        if sequence < previous_sequence {
            return Err(runner_ledger_rejection(
                RunnerLedgerRejectionCode::SequenceRegression,`,
    replacement: `        if false {
            return Err(runner_ledger_rejection(
                RunnerLedgerRejectionCode::SequenceRegression,`,
    expectedSoleFailure:
      "runner_session_ledger_falsification_rejects_sequence_regression",
  },
  {
    label: "delete record-kind ledger-selection guard",
    direction: "rejection-check deletion",
    pattern: `        if record_kind.ledger_id() != ledger_id
            || runner_ledger_text(receipt, "ledgerId")? != ledger_id.as_str()
            || runner_ledger_text(resulting_head, "ledgerId")? != ledger_id.as_str()
        {`,
    replacement: "        if false {",
    expectedSoleFailure:
      "runner_session_ledger_falsification_rejects_wrong_ledger_for_record_kind",
  },
  {
    label: "delete opened-file identity guard",
    direction: "rejection-check deletion",
    pattern: `        if receipt_identity != &actual_file_identity
            || receipt.pointer("/fileObservationBefore/stableIdentity")
                != Some(&actual_file_identity)
            || receipt.pointer("/fileObservationAfter/stableIdentity")
                != Some(&actual_file_identity)
        {`,
    replacement: "        if false {",
    expectedFailures: [
      "runner_session_ledger_falsification_rejects_opened_file_identity_mismatch",
      "runner_session_ledger_rejects_runner_records_that_disagree_with_the_opened_file",
    ],
  },
  {
    label: "delete closed record-kind guard",
    direction: "rejection-check deletion",
    pattern: "        if parsed_record_kind.is_none() {",
    replacement: "        if false {",
    expectedSoleFailure:
      "runner_session_ledger_falsification_rejects_unknown_record_kind",
  },
  {
    label: "constant accept verdict",
    direction: "constant accept",
    pattern: verdictBody,
    replacement: `        let _ = fixture;
        RunnerSessionLedgerTestVerdict::Accepted`,
  },
  {
    label: "constant reject verdict",
    direction: "constant reject",
    pattern: verdictBody,
    replacement: `        let _ = fixture;
        RunnerSessionLedgerTestVerdict::Rejected(
            RunnerLedgerRejectionCode::PhysicalEndOffsetMismatch,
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
  return [...output.matchAll(expression)]
    .map((match) => shortTestName(match[1] ?? ""))
    .filter((name) => name.startsWith("runner_session_ledger_"));
}

function runLedgerTests(): {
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
      "--lib",
      "runner_session_ledger_",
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

const baseline = runLedgerTests();
if (!baseline.success || baseline.failed.length !== 0) {
  throw new Error(`runner-session-ledger baseline is not green\n${baseline.output}`);
}
const baselineTests = baseline.passed;
if (baselineTests.length !== 14) {
  throw new Error(
    `runner-session-ledger baseline discovered ${baselineTests.length} tests, expected 14`,
  );
}

const filter = process.env.RUNNER_SESSION_LEDGER_MUTATION_FILTER;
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
      process.env.RUNNER_SESSION_LEDGER_MUTATION_PATTERN_MISS === "1" && index === 0
        ? {
            ...configuredMutation,
            pattern: `${configuredMutation.pattern} pattern-miss`,
          }
        : configuredMutation;
    const matchCount = occurrences(originalText, mutation.pattern);
    if (matchCount !== 1) {
      console.error(
        `${mutation.label}: expected exactly one mutation pattern, found ${matchCount}; byte delta -0/+0`,
      );
      process.exitCode = 3;
      break;
    }
    const mutatedText = originalText.replace(mutation.pattern, mutation.replacement);
    const mutatedBytes = new TextEncoder().encode(mutatedText);
    const delta = byteDelta(originalBytes, mutatedBytes);
    console.log(`${mutation.label}: byte delta -${delta.removed}/+${delta.added}`);
    await Bun.write(sourcePath, mutatedBytes);

    const result = runLedgerTests();
    if (result.success || result.failed.length === 0) {
      throw new Error(
        `${mutation.label}: mutation produced no named red test\n${result.output}`,
      );
    }
    const survivors = baselineTests.filter((name) => result.passed.includes(name));
    if (mutation.expectedFailures !== undefined) {
      const expected = [...mutation.expectedFailures].sort();
      const observed = [...result.failed].sort();
      if (
        expected.length !== observed.length ||
        expected.some((name, failureIndex) => name !== observed[failureIndex])
      ) {
        throw new Error(
          `${mutation.label}: expected red tests ${expected.join(", ")}; observed ${observed.join(", ")}\n${result.output}`,
        );
      }
    } else if (mutation.expectedSoleFailure !== undefined) {
      if (
        result.failed.length !== 1 ||
        result.failed[0] !== mutation.expectedSoleFailure
      ) {
        throw new Error(
          `${mutation.label}: expected only ${mutation.expectedSoleFailure} red; observed ${result.failed.join(", ")}\n${result.output}`,
        );
      }
      const missingGreen = baselineTests.filter(
        (name) => name !== mutation.expectedSoleFailure && !survivors.includes(name),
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
