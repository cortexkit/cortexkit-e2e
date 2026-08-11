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

const verdictBody = `            match self.verify() {
                Ok(_) => HostPromotionAuthorityTestVerdict::Accepted,
                Err(HostPromotionAuthorityVerificationRejection::Authority(error)) => {
                    HostPromotionAuthorityTestVerdict::AuthorityRejected(error.code)
                }
                Err(HostPromotionAuthorityVerificationRejection::ProvisioningAnchor(error)) => {
                    HostPromotionAuthorityTestVerdict::ProvisioningRejected(error.code)
                }
                Err(HostPromotionAuthorityVerificationRejection::EnrollmentLedger(error)) => {
                    HostPromotionAuthorityTestVerdict::LedgerRejected(error.code)
                }
                Err(HostPromotionAuthorityVerificationRejection::TrustedClock(_)) => {
                    HostPromotionAuthorityTestVerdict::ClockRejected
                }
            }`;

const mutations: readonly Mutation[] = [
  {
    label: "delete mandatory Runner signature guard",
    direction: "rejection-check deletion",
    pattern: '    if !authority.contains_key("runnerSignature") {',
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_authority_falsification_rejects_missing_runner_signature",
  },
  {
    label: "delete mandatory HostWitness signature guard",
    direction: "rejection-check deletion",
    pattern: '    if !authority.contains_key("hostWitnessSignature") {',
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_authority_falsification_rejects_missing_host_witness_signature",
  },
  {
    label: "delete authority-signature role-separation guard",
    direction: "rejection-check deletion",
    pattern: `    if authority
        .get("runnerSignature")
        .and_then(|signature| signature.get("role"))
        .and_then(Value::as_str)
        != Some("Runner")
        || authority
            .get("hostWitnessSignature")
            .and_then(|signature| signature.get("role"))
            .and_then(Value::as_str)
            != Some("HostWitness")
    {`,
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_authority_falsification_rejects_runner_host_witness_role_substitution",
  },
  {
    label: "delete AdmissionAuthority subject-role guard",
    direction: "rejection-check deletion",
    pattern: `    if authority
        .get("admissionAuthority")
        .and_then(|subject| subject.get("role"))
        .and_then(Value::as_str)
        != Some("AdmissionAuthority")
    {`,
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_authority_falsification_rejects_admission_authority_role_substitution",
  },
  {
    label: "delete AdmissionAuthority key-role guard",
    direction: "rejection-check deletion",
    pattern: `    if authority
        .get("admissionAuthorityKey")
        .and_then(|key| key.get("role"))
        .and_then(Value::as_str)
        != Some("AdmissionAuthority")
    {`,
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_authority_falsification_rejects_admission_authority_key_role_substitution",
  },
  {
    label: "delete AdmissionAuthority key-proof-role guard",
    direction: "rejection-check deletion",
    pattern: `    if authority
        .get("admissionAuthorityKeyProof")
        .and_then(|signature| signature.get("role"))
        .and_then(Value::as_str)
        != Some("AdmissionAuthority")
    {`,
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_authority_falsification_rejects_admission_authority_key_proof_role_substitution",
  },
  {
    label: "delete provisioning-anchor domain-digest guard",
    direction: "rejection-check deletion",
    pattern: `    if authority
        .get("provisioningAnchorSha256")
        .and_then(Value::as_str)
        != Some(local_anchor.anchor_digest.as_str())
    {`,
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_authority_falsification_rejects_plain_hash_anchor_digest_alias",
  },
  {
    label: "delete Runner enrolled-key provenance guard",
    direction: "rejection-check deletion",
    pattern: "    if !authority_signature_joins_enrolled_key(signature, key) {",
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_authority_falsification_rejects_perfect_runner_signature_from_unenrolled_key",
  },
  {
    label: "delete HostWitness enrolled-key provenance guard",
    direction: "rejection-check deletion",
    pattern: "    if !authority_signature_joins_enrolled_key(signature, key) {",
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_authority_falsification_rejects_perfect_host_witness_signature_from_unenrolled_key",
  },
  {
    label: "delete inverted-validity guard",
    direction: "rejection-check deletion",
    pattern: `    if not_before >= expires_at {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::ValidityWindowInverted,`,
    replacement: `    if false {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::ValidityWindowInverted,`,
    expectedSoleFailure:
      "host_promotion_authority_falsification_rejects_inverted_validity_window",
  },
  {
    label: "delete not-yet-valid guard",
    direction: "rejection-check deletion",
    pattern: "    if now_boottime < not_before {",
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_authority_falsification_rejects_not_yet_valid_window",
  },
  {
    label: "delete expiry guard",
    direction: "rejection-check deletion",
    pattern: "    if now_boottime >= expires_at {",
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_authority_falsification_rejects_expired_window_at_equality",
  },
  {
    label: "delete exact authority-digest field-set guard",
    direction: "rejection-check deletion",
    pattern: `    if authority
        .get("hostPromotionAuthoritySha256")
        .and_then(Value::as_str)
        != Some(expected_digest.as_str())
    {`,
    replacement: "    if false {",
    expectedSoleFailure:
      "host_promotion_authority_falsification_rejects_digest_over_wrong_field_set",
  },
  {
    label: "delete Runner authority-signature crypto guard",
    direction: "rejection-check deletion",
    pattern: `    verify_subject_signature_crypto(signature, key, &preimage).map_err(|error| {
        host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::RunnerSignatureInvalid,
            format!(
                "Runner authority signature does not verify: {}",
                error.detail
            ),
        )
    })`,
    replacement: "    Ok(())",
    expectedSoleFailure:
      "host_promotion_authority_falsification_rejects_runner_signature_over_different_digest",
  },
  {
    label: "delete HostWitness authority-signature crypto guard",
    direction: "rejection-check deletion",
    pattern: `    verify_subject_signature_crypto(signature, key, &preimage).map_err(|error| {
        host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::HostWitnessSignatureInvalid,
            format!(
                "HostWitness authority signature does not verify: {}",
                error.detail
            ),
        )
    })`,
    replacement: "    Ok(())",
    expectedSoleFailure:
      "host_promotion_authority_falsification_rejects_invalid_host_witness_signature",
  },
  {
    label: "constant accept verdict",
    direction: "constant accept",
    pattern: verdictBody,
    replacement: "            HostPromotionAuthorityTestVerdict::Accepted",
  },
  {
    label: "constant reject verdict",
    direction: "constant reject",
    pattern: verdictBody,
    replacement: `            HostPromotionAuthorityTestVerdict::AuthorityRejected(
                HostPromotionAuthorityRejectionCode::AuthorityDigestMismatch,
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
    .filter((name) => name.startsWith("host_promotion_authority_falsification_"));
}

function runAuthorityTests(): {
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
      "host_promotion_authority_falsification_",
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

const baseline = runAuthorityTests();
if (!baseline.success || baseline.failed.length !== 0) {
  throw new Error(`HostPromotionAuthority baseline is not green\n${baseline.output}`);
}
const baselineTests = baseline.passed;
if (baselineTests.length !== 20) {
  throw new Error(
    `HostPromotionAuthority baseline discovered ${baselineTests.length} tests, expected 20`,
  );
}

const filter = process.env.HOST_PROMOTION_AUTHORITY_MUTATION_FILTER;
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
      process.env.HOST_PROMOTION_AUTHORITY_MUTATION_PATTERN_MISS === "1" &&
      index === 0
        ? {
            ...configuredMutation,
            pattern: `${configuredMutation.pattern} pattern-miss`,
          }
        : configuredMutation;
    let mutationText = originalText;
    let matchCount = occurrences(mutationText, mutation.pattern);
    if (mutation.label === "delete HostWitness enrolled-key provenance guard") {
      if (matchCount !== 2) {
        throw new Error(
          `${mutation.label}: expected exactly two shared guard patterns, found ${matchCount}; byte delta -0/+0`,
        );
      }
      const first = mutationText.indexOf(mutation.pattern);
      const second = mutationText.indexOf(mutation.pattern, first + mutation.pattern.length);
      mutationText = `${mutationText.slice(0, second)}${mutation.replacement}${mutationText.slice(second + mutation.pattern.length)}`;
      matchCount = 1;
    } else if (mutation.label === "delete Runner enrolled-key provenance guard") {
      if (matchCount !== 2) {
        throw new Error(
          `${mutation.label}: expected exactly two shared guard patterns, found ${matchCount}; byte delta -0/+0`,
        );
      }
      mutationText = mutationText.replace(mutation.pattern, mutation.replacement);
      matchCount = 1;
    }
    if (matchCount !== 1) {
      throw new Error(
        `${mutation.label}: expected exactly one mutation pattern, found ${matchCount}; byte delta -0/+0`,
      );
    }
    if (
      mutation.label !== "delete Runner enrolled-key provenance guard" &&
      mutation.label !== "delete HostWitness enrolled-key provenance guard"
    ) {
      mutationText = mutationText.replace(mutation.pattern, mutation.replacement);
    }
    const mutatedBytes = new TextEncoder().encode(mutationText);
    const delta = byteDelta(originalBytes, mutatedBytes);
    console.log(`${mutation.label}: byte delta -${delta.removed}/+${delta.added}`);
    await Bun.write(sourcePath, mutatedBytes);

    const result = runAuthorityTests();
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
