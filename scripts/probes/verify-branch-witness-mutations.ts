import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = join(fileURLToPath(new URL(".", import.meta.url)), "../..");
const sourcePath = join(
  repositoryRoot,
  "native/chaos-wire/src/aimock_v3_authority.rs",
);
const originalBytes = await Bun.file(sourcePath).bytes();
const originalText = new TextDecoder().decode(originalBytes);

interface TestResult {
  readonly success: boolean;
  readonly passed: readonly string[];
  readonly failed: readonly string[];
  readonly output: string;
}

interface Mutation {
  readonly label: string;
  readonly direction:
    | "rejection-check deletion"
    | "constant accept verdict"
    | "constant reject verdict";
  readonly pattern: string;
  readonly replacement: string;
  readonly expectedSoleFailure?: string;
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

function runTests(filter: string): TestResult {
  const child = Bun.spawnSync(
    [
      "cargo",
      "test",
      "--locked",
      "-p",
      "chaos-wire",
      filter,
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

const testFilter = "branch_witness_mutation_vector_";
const baseline = runTests(testFilter);
if (
  !baseline.success ||
  baseline.passed.length !== 6 ||
  baseline.failed.length !== 0
) {
  throw new Error(`branch-witness mutation baseline is not 6/6 green\n${baseline.output}`);
}

const verdictBody = `    match verify_bootstrap_branch_witnesses(
        selected,
        status,
        status_replay,
        admission_replay,
        roster,
    ) {
        Ok(_) => BootstrapBranchWitnessVerdict::Accepted,
        Err(error) => BootstrapBranchWitnessVerdict::Rejected(error.code),
    }`;
const digestPattern = `    if branch.get("branchSha256").and_then(Value::as_str) != Some(expected_digest.as_str()) {
        return Err(branch_witness_rejection(`;
const runnerSignaturePattern = `    verify_branch_role_signature(
        &branch,
        status,
        "runnerSignature",
        "Runner",
        HOST_BOOTSTRAP_BRANCH_WITNESS_RUNNER_SIGNATURE_DOMAIN,
        BootstrapBranchWitnessRejectionCode::RunnerKeyNotEnrolledOrWrongRole,
        BootstrapBranchWitnessRejectionCode::RunnerSignatureInvalid,
    )?;`;
const hostSignaturePattern = `    verify_branch_role_signature(
        &branch,
        status,
        "hostWitnessSignature",
        "HostWitness",
        HOST_BOOTSTRAP_BRANCH_WITNESS_HOST_SIGNATURE_DOMAIN,
        BootstrapBranchWitnessRejectionCode::HostWitnessKeyNotEnrolledOrWrongRole,
        BootstrapBranchWitnessRejectionCode::HostWitnessSignatureInvalid,
    )?;`;
const authorityPattern = `    match kind {
        BootstrapBranchKind::Genesis => assert_genesis_branch_authority(
            &branch,
            status,
            status_replay,
            admission_replay,
            roster,
        )?,
        BootstrapBranchKind::Supersession => assert_supersession_branch_authority(
            &branch,
            status,
            status_replay,
            admission_replay,
            roster,
        )?,
    }`;
const mutations: readonly Mutation[] = [
  {
    label: "delete branch digest rejection",
    direction: "rejection-check deletion",
    pattern: digestPattern,
    replacement: `    if false {
        return Err(branch_witness_rejection(`,
    expectedSoleFailure:
      "branch_witness_mutation_vector_digest_recomputation_reddens_alone",
  },
  {
    label: "delete runner signature verification",
    direction: "rejection-check deletion",
    pattern: runnerSignaturePattern,
    replacement: "    let _runner_signature_check_deleted = status;",
    expectedSoleFailure:
      "branch_witness_mutation_vector_runner_signature_reddens_alone",
  },
  {
    label: "delete host-witness signature verification",
    direction: "rejection-check deletion",
    pattern: hostSignaturePattern,
    replacement: "    let _host_signature_check_deleted = status;",
    expectedSoleFailure:
      "branch_witness_mutation_vector_host_signature_reddens_alone",
  },
  {
    label: "delete branch authority resolution",
    direction: "rejection-check deletion",
    pattern: authorityPattern,
    replacement:
      "    let _authority_resolution_deleted = (kind, status_replay, admission_replay, roster);",
    expectedSoleFailure:
      "branch_witness_mutation_vector_authority_resolution_reddens_alone",
  },
  {
    label: "constant accept verdict",
    direction: "constant accept verdict",
    pattern: verdictBody,
    replacement: `    let _ = (selected, status, status_replay, admission_replay, roster);
    BootstrapBranchWitnessVerdict::Accepted`,
  },
  {
    label: "constant reject verdict",
    direction: "constant reject verdict",
    pattern: verdictBody,
    replacement: `    let _ = (selected, status, status_replay, admission_replay, roster);
    BootstrapBranchWitnessVerdict::Rejected(
        BootstrapBranchWitnessRejectionCode::BranchDigestMismatch,
    )`,
  },
];

let completed = false;
try {
  for (const [index, configuredMutation] of mutations.entries()) {
    const mutation =
      process.env.BRANCH_WITNESS_MUTATION_PATTERN_MISS === "1" && index === 0
        ? { ...configuredMutation, pattern: `${configuredMutation.pattern} miss` }
        : configuredMutation;
    const matchCount = occurrences(originalText, mutation.pattern);
    if (matchCount !== 1) {
      console.error(
        `${mutation.label}: expected exactly one mutation pattern, found ${matchCount}; byte delta -0/+0`,
      );
      process.exit(3);
    }
    const mutatedBytes = new TextEncoder().encode(
      originalText.replace(mutation.pattern, mutation.replacement),
    );
    const delta = byteDelta(originalBytes, mutatedBytes);
    console.log(`${mutation.label}: byte delta -${delta.removed}/+${delta.added}`);
    await Bun.write(sourcePath, mutatedBytes);
    const result = runTests(testFilter);
    if (result.success || result.failed.length === 0) {
      throw new Error(
        `${mutation.label}: mutation produced no named red test; a compile failure is not a red test\n${result.output}`,
      );
    }
    const survivors = baseline.passed.filter((name) => result.passed.includes(name));
    if (mutation.expectedSoleFailure !== undefined) {
      if (
        result.failed.length !== 1 ||
        result.failed[0] !== mutation.expectedSoleFailure
      ) {
        throw new Error(
          `${mutation.label}: expected only ${mutation.expectedSoleFailure} red; observed ${result.failed.join(", ")}\n${result.output}`,
        );
      }
      const missingGreen = baseline.passed.filter(
        (name) => name !== mutation.expectedSoleFailure && !survivors.includes(name),
      );
      if (missingGreen.length !== 0) {
        throw new Error(
          `${mutation.label}: other named vectors did not stay green: ${missingGreen.join(", ")}`,
        );
      }
    } else if (survivors.length === 0) {
      throw new Error(`${mutation.label}: constant verdict has no named survivor`);
    }
    console.log(
      `${mutation.direction}: ${mutation.label}; red=${result.failed.join(",")}; survivors=${survivors.join(",")}`,
    );
    await Bun.write(sourcePath, originalBytes);
  }

  const emitterTest =
    "branch_witness_rejection_code_emitter_audit_reports_twenty_two_emitters";
  const emitterBaseline = runTests(emitterTest);
  if (
    !emitterBaseline.success ||
    emitterBaseline.passed.length !== 1 ||
    emitterBaseline.failed.length !== 0
  ) {
    throw new Error(`branch emitter baseline is not green\n${emitterBaseline.output}`);
  }
  const emitterPattern = `        return Err(branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::EncodingMismatch,
            "branch witness is not CanonicalJson",
        ));`;
  const emitterDeletion = `        return Err(branch_witness_rejection(
            BootstrapBranchWitnessRejectionCode::SchemaRouteMismatch,
            "branch witness is not CanonicalJson",
        ));`;
  if (occurrences(originalText, emitterPattern) !== 1) {
    console.error("emitter deletion mutation pattern miss; byte delta -0/+0");
    process.exit(3);
  }
  const emitterBytes = new TextEncoder().encode(
    originalText.replace(emitterPattern, emitterDeletion),
  );
  const emitterDelta = byteDelta(originalBytes, emitterBytes);
  console.log(
    `emitter deletion mutation: byte delta -${emitterDelta.removed}/+${emitterDelta.added}`,
  );
  await Bun.write(sourcePath, emitterBytes);
  const emitterResult = runTests(emitterTest);
  if (
    emitterResult.success ||
    emitterResult.failed.length !== 1 ||
    emitterResult.failed[0] !== emitterTest
  ) {
    throw new Error(
      `emitter deletion mutation did not red the named audit; a compile failure is not a red test\n${emitterResult.output}`,
    );
  }
  console.log(`emitter deletion mutation red: ${emitterResult.failed[0]}`);
  await Bun.write(sourcePath, originalBytes);
  completed = true;
} finally {
  await restoreSource();
}

if (!completed) throw new Error("branch-witness mutations did not complete");
