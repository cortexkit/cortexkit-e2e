import { fileURLToPath } from "node:url";
import { join } from "node:path";

const repositoryRoot = join(fileURLToPath(new URL(".", import.meta.url)), "../..");
const sourcePath = join(
  repositoryRoot,
  "native/chaos-wire/src/aimock_v3_authority.rs",
);
const originalBytes = await Bun.file(sourcePath).bytes();
const originalText = new TextDecoder().decode(originalBytes);

const positiveTests = [
  "trust_roster_genesis_accepts_marker_anchored_ed25519_two_of_two",
  "trust_roster_genesis_accepts_p256_low_s_strict_der_signature",
  "trust_roster_genesis_accepts_rsa_pss_sha256_salt32_modulus_3072_signature",
] as const;
const qualifierTests = [
  "trust_roster_p256_rejects_high_s_signature",
  "trust_roster_p256_rejects_permissive_der_signature",
  "trust_roster_rsa_pss_rejects_wrong_salt_length",
  "trust_roster_rsa_pss_rejects_modulus_below_3072_bits",
] as const;
const matrixTests = [...positiveTests, ...qualifierTests];

interface Mutation {
  readonly label: string;
  readonly direction: "reject-to-accept" | "accept-to-reject";
  readonly pattern: string;
  readonly replacement: string;
  readonly expectedSoleFailure?: (typeof qualifierTests)[number];
}

const verdictBody = `    match verify_bootstrap_trust_roster(accumulated, local_anchors) {
        Ok(_) => BootstrapTrustRosterVerdict::Accepted,
        Err(error) => BootstrapTrustRosterVerdict::Rejected(error.code),
    }`;
const mutations: Mutation[] = [
  {
    label: "delete high-S guard",
    direction: "reject-to-accept",
    pattern: "            if signature.normalize_s() != signature {",
    replacement: "            if false {",
    expectedSoleFailure: "trust_roster_p256_rejects_high_s_signature",
  },
  {
    label: "delete strict-DER guard",
    direction: "reject-to-accept",
    pattern:
      "            if signature.to_der().as_bytes() != signature_bytes {",
    replacement: "            if false {",
    expectedSoleFailure:
      "trust_roster_p256_rejects_permissive_der_signature",
  },
  {
    label: "delete RSA-PSS salt32 guard",
    direction: "reject-to-accept",
    pattern: "            if salt_length != 32 {",
    replacement: "            if false {",
    expectedSoleFailure: "trust_roster_rsa_pss_rejects_wrong_salt_length",
  },
  {
    label: "delete RSA modulus guard",
    direction: "reject-to-accept",
    pattern: "            if key.n().bits() < 3072 {",
    replacement: "            if false {",
    expectedSoleFailure:
      "trust_roster_rsa_pss_rejects_modulus_below_3072_bits",
  },
  {
    label: "constant accept verdict",
    direction: "reject-to-accept",
    pattern: verdictBody,
    replacement: `    let _ = (accumulated, local_anchors);
    BootstrapTrustRosterVerdict::Accepted`,
  },
  {
    label: "constant reject verdict",
    direction: "accept-to-reject",
    pattern: verdictBody,
    replacement: `    let _ = (accumulated, local_anchors);
    BootstrapTrustRosterVerdict::Rejected(
        BootstrapTrustRosterRejectionCode::P256SignatureHighS,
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

function testName(fullName: string): string {
  return fullName.split("::").at(-1) ?? fullName;
}

function resultNames(output: string, result: "ok" | "FAILED"): string[] {
  const expression = new RegExp(`^test (.+) \\.\\.\\. ${result}$`, "gm");
  return [...output.matchAll(expression)].map((match) => testName(match[1] ?? ""));
}

function runRosterTests(): {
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
      "trust_roster_",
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

const filter = process.env.TRUST_ROSTER_MUTATION_FILTER;
const selectedMutations =
  filter === undefined
    ? mutations
    : mutations.filter((mutation) => mutation.label.includes(filter));
if (selectedMutations.length === 0) {
  throw new Error(`mutation filter matched no mutation: ${filter}`);
}

const tableRows: string[] = [];
let restored = false;
console.log("| Direction | Mutation | Red tests | Green tests / named survivors |");
console.log("| --- | --- | --- | --- |");
try {
  for (const [index, configuredMutation] of selectedMutations.entries()) {
    const mutation =
      process.env.TRUST_ROSTER_MUTATION_PATTERN_MISS === "1" && index === 0
        ? { ...configuredMutation, pattern: `${configuredMutation.pattern} pattern-miss` }
        : configuredMutation;
    const matchCount = occurrences(originalText, mutation.pattern);
    if (matchCount !== 1) {
      throw new Error(
        `${mutation.label}: expected exactly one mutation pattern, found ${matchCount}`,
      );
    }
    const mutatedText = originalText.replace(
      mutation.pattern,
      mutation.replacement,
    );
    const mutatedBytes = new TextEncoder().encode(mutatedText);
    const delta = byteDelta(originalBytes, mutatedBytes);
    console.log(
      `${mutation.label}: byte delta -${delta.removed}/+${delta.added}`,
    );
    await Bun.write(sourcePath, mutatedBytes);

    const result = runRosterTests();
    if (result.success) {
      throw new Error(`${mutation.label}: mutation survived every roster test`);
    }
    if (result.failed.length === 0) {
      throw new Error(
        `${mutation.label}: cargo failed without a named red test\n${result.output}`,
      );
    }

    if (mutation.expectedSoleFailure !== undefined) {
      if (
        result.failed.length !== 1 ||
        result.failed[0] !== mutation.expectedSoleFailure
      ) {
        throw new Error(
          `${mutation.label}: expected only ${mutation.expectedSoleFailure} red; observed ${result.failed.join(", ")}`,
        );
      }
      const otherMatrixTests = matrixTests.filter(
        (name) => name !== mutation.expectedSoleFailure,
      );
      const missingGreen = otherMatrixTests.filter(
        (name) => !result.passed.includes(name),
      );
      if (missingGreen.length !== 0) {
        throw new Error(
          `${mutation.label}: matrix tests did not stay green: ${missingGreen.join(", ")}`,
        );
      }
      const row = `| ${mutation.direction} | ${mutation.label} | ${mutation.expectedSoleFailure} | ${otherMatrixTests.join(", ")} |`;
      tableRows.push(row);
      console.log(row);
    } else {
      const survivors = result.passed.filter((name) =>
        matrixTests.includes(name as (typeof matrixTests)[number]),
      );
      if (survivors.length === 0) {
        throw new Error(`${mutation.label}: no named matrix survivor`);
      }
      const row = `| ${mutation.direction} | ${mutation.label} | ${result.failed.join(", ")} | survivors: ${survivors.join(", ")} |`;
      tableRows.push(row);
      console.log(row);
    }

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

if (!restored) throw new Error("mutation harness did not restore the source bytes");
console.log(`mutation rows completed: ${tableRows.length}`);
