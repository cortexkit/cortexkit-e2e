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

const verdictBody = `            match verify_host_promotion_enrollment_ledgers(root, &self.replays) {
                Ok(_) => HostPromotionLedgerVerdict::Accepted,
                Err(error) => HostPromotionLedgerVerdict::Rejected(error.code),
            }`;

const mutations: readonly Mutation[] = [
  {
    label: "delete kind-selected ledger guard",
    direction: "rejection-check deletion",
    pattern: `        if receipt_ledger != Some(kind.ledger_id())
            || ledger_value_text(&record.resulting_head, "ledgerId") != Some(kind.ledger_id())
        {`,
    replacement: "        if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_wrong_kind_selected_ledger",
  },
  {
    label: "delete ledger file-identity guard",
    direction: "rejection-check deletion",
    pattern: `        if record.receipt.get("fileIdentity") != binding.get("fileIdentity")
            || record.resulting_head.get("fileIdentitySha256") != binding.get("fileIdentitySha256")
        {`,
    replacement: "        if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_wrong_file_identity",
  },
  {
    label: "delete cross-ledger replay guard",
    direction: "rejection-check deletion",
    pattern: "    if replay.kind != kind {",
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_cross_ledger_replay",
  },
  {
    label: "delete cross-anchor replay guard",
    direction: "rejection-check deletion",
    pattern: `        if ledger_value_text(&record.recipe, "provisioningAnchorSha256")
            != Some(enrollment.root.local_anchor.anchor_digest.as_str())
            || record.recipe.get("provisioningAnchorId") != anchor.get("anchorId")
            || record.recipe.get("provisioningAnchorGeneration") != anchor.get("anchorGeneration")
        {`,
    replacement: "        if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_cross_anchor_replay",
  },
  {
    label: "delete runner-bootstrap substitution guard",
    direction: "rejection-check deletion",
    pattern: `        if receipt_schema == Some("chaos.runner-ledger-receipt/v2")
            || receipt_ledger.is_some_and(|ledger| ledger.starts_with("bootstrap-"))
        {`,
    replacement: "        if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_runner_bootstrap_ledger_substitution",
  },
  {
    label: "delete missing recipe guard",
    direction: "rejection-check deletion",
    pattern: "    if wrapper.is_null() {",
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_missing_enrollment_recipe",
  },
  {
    label: "delete forged recipe guard",
    direction: "rejection-check deletion",
    pattern: `        if !verify_host_promotion_record_recipe(
            record,
            kind,
            &anchor,
            &enrollment.root.local_anchor,
        ) {`,
    replacement: "        if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_forged_enrollment_recipe",
  },
  {
    label: "delete reordered recipe guard",
    direction: "rejection-check deletion",
    pattern: `    if reordered_permutation(&recipe_sequences)
        && receipt_sequences
            == (1..=records.len())
                .filter_map(|n| u64::try_from(n).ok())
                .collect::<Vec<_>>()
        && head_sequences == receipt_sequences
    {`,
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_reordered_enrollment_recipe",
  },
  {
    label: "delete missing record guard",
    direction: "rejection-check deletion",
    pattern: "    if replay.record_bytes.is_empty() {",
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_missing_enrollment_record",
  },
  {
    label: "delete forged record guard",
    direction: "rejection-check deletion",
    pattern: "        if host_promotion_record_is_forged(record, kind) {",
    replacement: "        if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_forged_enrollment_record",
  },
  {
    label: "delete reordered record guard",
    direction: "rejection-check deletion",
    pattern: `    if recipe_sequences == receipt_sequences
        && receipt_sequences == head_sequences
        && reordered_permutation(&receipt_sequences)
    {`,
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_reordered_enrollment_record",
  },
  {
    label: "delete missing root guard",
    direction: "rejection-check deletion",
    pattern: `        let root = witness
            .get("longLivedEnrollmentRoot")
            .filter(|root| !root.is_null())`,
    replacement: `        let root = witness
            .get("longLivedEnrollmentRoot")
            .filter(|_| true)`,
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_missing_enrollment_root",
  },
  {
    label: "delete forged root guard",
    direction: "rejection-check deletion",
    pattern: `    if host_promotion_root_is_forged(
        current_root,
        current_record,
        kind,
        &enrollment.root.local_anchor.anchor_digest,
    ) {`,
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_forged_enrollment_root",
  },
  {
    label: "delete reordered root guard",
    direction: "rejection-check deletion",
    pattern: `    if root_kinds.len() == 3
        && root_kinds.iter().copied().collect::<BTreeSet<_>>()
            == ["Machine", "Runner", "HostWitness"].into_iter().collect()
        && root_kinds != ["Machine", "Runner", "HostWitness"]
    {`,
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_reordered_enrollment_root",
  },
  {
    label: "delete missing receipt guard",
    direction: "rejection-check deletion",
    pattern: `    let receipt = object
        .get("receipt")
        .filter(|value| !value.is_null())`,
    replacement: `    let receipt = object
        .get("receipt")
        .filter(|_| true)`,
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_missing_enrollment_receipt",
  },
  {
    label: "delete forged receipt guard",
    direction: "rejection-check deletion",
    pattern: "        if host_promotion_receipt_is_forged(record, binding, &previous_head) {",
    replacement: "        if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_forged_enrollment_receipt",
  },
  {
    label: "delete reordered receipt guard",
    direction: "rejection-check deletion",
    pattern: `    if reordered_permutation(&receipt_sequences)
        && recipe_sequences
            == (1..=records.len())
                .filter_map(|n| u64::try_from(n).ok())
                .collect::<Vec<_>>()
        && head_sequences == recipe_sequences
    {`,
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_reordered_enrollment_receipt",
  },
  {
    label: "delete missing head guard",
    direction: "rejection-check deletion",
    pattern: `    let resulting_head = object
        .get("resultingHead")
        .filter(|value| !value.is_null())`,
    replacement: `    let resulting_head = object
        .get("resultingHead")
        .filter(|_| true)`,
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_missing_enrollment_head",
  },
  {
    label: "delete forged head guard",
    direction: "rejection-check deletion",
    pattern:
      "        if host_promotion_head_is_forged(&record.resulting_head, &record.receipt, binding, kind) {",
    replacement: "        if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_forged_enrollment_head",
  },
  {
    label: "delete reordered head guard",
    direction: "rejection-check deletion",
    pattern: `    if reordered_permutation(&head_sequences)
        && recipe_sequences
            == (1..=records.len())
                .filter_map(|n| u64::try_from(n).ok())
                .collect::<Vec<_>>()
        && receipt_sequences == recipe_sequences
    {`,
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_reordered_enrollment_head",
  },
  {
    label: "delete successor gap guard",
    direction: "rejection-check deletion",
    pattern: "        if start > prior_end {",
    replacement: "        if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_successor_gap",
  },
  {
    label: "delete duplicate successor guard",
    direction: "rejection-check deletion",
    pattern: `    if records
        .windows(2)
        .any(|pair| pair[0].bytes == pair[1].bytes)
    {`,
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_duplicate_successor",
  },
  {
    label: "delete omitted successor guard",
    direction: "rejection-check deletion",
    pattern: "    if observed_sequence > final_sequence {",
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_omitted_successor",
  },
  {
    label: "delete stale root guard",
    direction: "rejection-check deletion",
    pattern: "    if root_sequence < final_sequence || root_sequence < observed_sequence {",
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_stale_non_current_root",
  },
  {
    label: "delete null post-genesis receipt guard",
    direction: "rejection-check deletion",
    pattern: "        if index > 0 && prior_receipt.is_none_or(Value::is_null) {",
    replacement: "        if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_null_prior_receipt_after_genesis",
  },
  {
    label: "delete non-null genesis receipt guard",
    direction: "rejection-check deletion",
    pattern:
      "        if index == 0 && prior_receipt.is_some_and(|receipt| !receipt.is_null()) {",
    replacement: "        if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_non_null_genesis_receipt",
  },
  {
    label: "delete skipped enrollment epoch guard",
    direction: "rejection-check deletion",
    pattern: "        if enrollment_epoch > expected_sequence {",
    replacement: "        if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_skipped_enrollment_epoch",
  },
  {
    label: "delete regressed enrollment epoch guard",
    direction: "rejection-check deletion",
    pattern: "        if enrollment_epoch < expected_sequence {",
    replacement: "        if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_regressed_enrollment_epoch",
  },
  {
    label: "delete skipped receipt sequence guard",
    direction: "rejection-check deletion",
    pattern: "        if receipt_sequence > expected_sequence {",
    replacement: "        if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_skipped_receipt_sequence",
  },
  {
    label: "delete regressed receipt sequence guard",
    direction: "rejection-check deletion",
    pattern: "        if receipt_sequence < expected_sequence {",
    replacement: "        if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_regressed_receipt_sequence",
  },
  {
    label: "delete own receipt-or-head guard",
    direction: "rejection-check deletion",
    pattern: `        if prior_receipt_sequence == current_receipt_sequence
            || prior_head_sequence == current_receipt_sequence
        {`,
    replacement: "        if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_recipe_carrying_own_receipt_or_head",
  },
  {
    label: "delete future receipt-or-head guard",
    direction: "rejection-check deletion",
    pattern: `        if prior_receipt_sequence
            .zip(current_receipt_sequence)
            .is_some_and(|(prior, current)| prior > current)
            || prior_head_sequence
                .zip(current_receipt_sequence)
                .is_some_and(|(prior, current)| prior > current)
        {`,
    replacement: "        if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_recipe_carrying_future_receipt_or_head",
  },
  {
    label: "delete runner-ledger domain-substitution guard",
    direction: "rejection-check deletion",
    pattern:
      "        if runner_domain_head.is_some() && claimed_receipt_head == runner_domain_head {",
    replacement: "        if false {",
    expectedSoleFailure:
      "host_promotion_ledger_falsification_rejects_runner_ledger_domain_substitution",
  },
  {
    label: "constant accept verdict",
    direction: "constant accept",
    pattern: verdictBody,
    replacement: `            let _ = (root, &self.replays);
            HostPromotionLedgerVerdict::Accepted`,
  },
  {
    label: "constant reject verdict",
    direction: "constant reject",
    pattern: verdictBody,
    replacement: `            let _ = (root, &self.replays);
            HostPromotionLedgerVerdict::Rejected(
                HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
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
      "host_promotion_ledger_",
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
  throw new Error(`host-promotion-ledger baseline is not green\n${baseline.output}`);
}
const baselineTests = baseline.passed;
if (baselineTests.length !== 36) {
  throw new Error(
    `host-promotion-ledger baseline discovered ${baselineTests.length} tests, expected 36`,
  );
}

const filter = process.env.HOST_PROMOTION_LEDGER_MUTATION_FILTER;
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
      process.env.HOST_PROMOTION_LEDGER_MUTATION_PATTERN_MISS === "1" &&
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

    const result = runLedgerTests();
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
