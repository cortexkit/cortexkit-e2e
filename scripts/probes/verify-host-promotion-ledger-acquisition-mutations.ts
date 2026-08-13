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
  readonly pattern: string;
  readonly replacement: string;
  readonly expectedSoleFailure: string;
}

const mutations: readonly Mutation[] = [
  {
    label: "reorder fixed Runner and Machine acquisition slots",
    pattern: `        read_one_host_promotion_ledger_replay(LongLivedRecipeKind::Machine)?,
        read_one_host_promotion_ledger_replay(LongLivedRecipeKind::Runner)?,`,
    replacement: `        read_one_host_promotion_ledger_replay(LongLivedRecipeKind::Runner)?,
        read_one_host_promotion_ledger_replay(LongLivedRecipeKind::Machine)?,`,
    expectedSoleFailure:
      "promotion_ledger_acquisition_root_reader_has_no_path_input_and_fixed_order",
  },
  {
    label: "delete metadata-stability rejection",
    pattern: `    if before != after {
        return Err(host_promotion_ledger_acquisition_rejection(
            HostPromotionLedgerAcquisitionRejectionCode::MetadataChanged,
            "host-promotion ledger metadata changed across its single descriptor read",
        ));
    }`,
    replacement: `    let _ = (
        before,
        after,
        HostPromotionLedgerAcquisitionRejectionCode::MetadataChanged,
    );
    if false {}`,
    expectedSoleFailure:
      "promotion_ledger_acquisition_rejects_metadata_drift_across_read",
  },
  {
    label: "delete byte-count versus EOF rejection",
    pattern: `    if u64::try_from(byte_count).ok() != Some(descriptor_end) {
        return Err(host_promotion_ledger_acquisition_rejection(
            HostPromotionLedgerAcquisitionRejectionCode::ByteCountEofMismatch,
            "host-promotion ledger byte count differs from retained-descriptor EOF",
        ));
    }`,
    replacement: `    let _ = (
        byte_count,
        HostPromotionLedgerAcquisitionRejectionCode::ByteCountEofMismatch,
    );
    if false {}`,
    expectedSoleFailure:
      "promotion_ledger_acquisition_rejects_byte_count_different_from_eof",
  },
  {
    label: "misclassify malformed JSONL as a kind mismatch",
    pattern:
      "                HostPromotionLedgerAcquisitionRejectionCode::MalformedJsonlLine,\n                format!(\n                    \"{} host-promotion ledger line {} is malformed: {}\"",
    replacement:
      "                HostPromotionLedgerAcquisitionRejectionCode::KindPathMismatch,\n                format!(\n                    \"{} host-promotion ledger line {} is malformed: {}\"",
    expectedSoleFailure:
      "promotion_ledger_acquisition_rejects_malformed_jsonl_line",
  },
  {
    label: "delete fixed-path record-kind rejection",
    pattern: `        if ledger_value_text(&recipe, "kind") != Some(kind.kind()) {
            return Err(host_promotion_ledger_acquisition_rejection(
                HostPromotionLedgerAcquisitionRejectionCode::KindPathMismatch,
                format!(
                    "{} fixed ledger path contains a different recipe kind at line {}",
                    kind.kind(),
                    index + 1
                ),
            ));
        }`,
    replacement: `        let _ = HostPromotionLedgerAcquisitionRejectionCode::KindPathMismatch;
        if false {}`,
    expectedSoleFailure:
      "promotion_ledger_acquisition_rejects_wrong_kind_for_fixed_path",
  },
  {
    label: "replace opened descriptor identity during record reconstruction",
    pattern: `            line,
            actual_file_identity,
            &actual_file_identity_sha256,`,
    replacement: `            line,
            &Value::Null,
            &actual_file_identity_sha256,`,
    expectedSoleFailure:
      "promotion_ledger_acquisition_reconstructs_opened_file_identity_receipts",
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

function runAcquisitionTests(): {
  readonly success: boolean;
  readonly exitCode: number;
  readonly compiled: boolean;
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
      "promotion_ledger_acquisition_",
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
    exitCode: child.exitCode,
    compiled: output.includes("running 13 tests"),
    passed: resultNames(output, "ok"),
    failed: resultNames(output, "FAILED"),
    output,
  };
}

const baseline = runAcquisitionTests();
if (!baseline.success || !baseline.compiled || baseline.failed.length !== 0) {
  throw new Error(
    `host-promotion-ledger acquisition baseline is not green\n${baseline.output}`,
  );
}
if (baseline.passed.length !== 13) {
  throw new Error(
    `host-promotion-ledger acquisition baseline discovered ${baseline.passed.length} tests, expected 13`,
  );
}

const filter = process.env.HOST_PROMOTION_LEDGER_ACQUISITION_MUTATION_FILTER;
const selectedMutations =
  filter === undefined
    ? mutations
    : mutations.filter((mutation) => mutation.label.includes(filter));
if (selectedMutations.length === 0) {
  throw new Error(`mutation filter matched no mutation: ${filter}`);
}

let restored = false;
try {
  for (const [index, configuredMutation] of selectedMutations.entries()) {
    const mutation =
      process.env.HOST_PROMOTION_LEDGER_ACQUISITION_MUTATION_PATTERN_MISS ===
        "1" && index === 0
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
      const bytes = await Bun.file(sourcePath).bytes();
      restored =
        bytes.length === originalBytes.length &&
        bytes.every((byte, byteIndex) => byte === originalBytes[byteIndex]);
      console.log(`source restored byte-identical: ${restored}`);
      process.exit(3);
    }

    const mutatedText = originalText.replace(
      mutation.pattern,
      mutation.replacement,
    );
    const mutatedBytes = new TextEncoder().encode(mutatedText);
    const delta = byteDelta(originalBytes, mutatedBytes);
    console.log(`${mutation.label}: byte delta -${delta.removed}/+${delta.added}`);
    await Bun.write(sourcePath, mutatedBytes);

    const result = runAcquisitionTests();
    if (!result.compiled) {
      throw new Error(
        `${mutation.label}: mutation did not compile (exit ${result.exitCode}); compile failure is not a green run\n${result.output}`,
      );
    }
    if (result.success || result.failed.length === 0) {
      throw new Error(
        `${mutation.label}: mutation produced no named red test (exit ${result.exitCode})\n${result.output}`,
      );
    }
    if (
      result.failed.length !== 1 ||
      result.failed[0] !== mutation.expectedSoleFailure
    ) {
      throw new Error(
        `${mutation.label}: expected only ${mutation.expectedSoleFailure} red; observed ${result.failed.join(", ")}\n${result.output}`,
      );
    }
    console.log(
      `${mutation.label}: red ${result.failed[0]}; exit ${result.exitCode}`,
    );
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
console.log(`mutation rows completed: ${selectedMutations.length}`);
