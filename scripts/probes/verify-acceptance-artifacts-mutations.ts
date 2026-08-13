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
    | "dominated-check deletion"
    | "constant accept"
    | "constant reject";
  readonly pattern: string;
  readonly replacement: string;
  readonly expectedFailures?: readonly string[];
  readonly expectGreen?: boolean;
  readonly condition?: string;
  readonly arm?: string;
}

const verdictBody = `        match verified_acceptance_artifacts::verify_acceptance_artifacts(
            &canonical(&fixture.recipe),
            &fixture.replay,
            &fixture.marker,
        ) {
            Ok(_) => AcceptanceArtifactsTestVerdict::Accepted,
            Err(error) => AcceptanceArtifactsTestVerdict::Rejected(error.code),
        }`;

const mutations: readonly Mutation[] = [
  {
    label: "delete wrapper field-set arm",
    direction: "rejection-check deletion",
    condition: "observation wrapper metadata",
    arm: "field set",
    pattern: "        if actual_fields != expected_fields",
    replacement: "        if false",
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_observation_wrapper_field_set_arm",
    ],
  },
  {
    label: "delete wrapper schema-version arm",
    direction: "rejection-check deletion",
    condition: "observation wrapper metadata",
    arm: "schemaVersion",
    pattern: `            || wrapper.get("schemaVersion").and_then(Value::as_str)
                != Some("chaos.canonical-bytes/v2")`,
    replacement: "            || false",
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_observation_wrapper_schema_version_arm",
    ],
  },
  {
    label: "delete wrapper schema-id arm",
    direction: "rejection-check deletion",
    condition: "observation wrapper metadata",
    arm: "schemaId",
    pattern:
      `            || wrapper.get("schemaId").and_then(Value::as_str) != Some(expected_schema)`,
    replacement: "            || false",
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_observation_wrapper_schema_id_arm",
    ],
  },
  {
    label: "delete wrapper encoding arm",
    direction: "rejection-check deletion",
    condition: "observation wrapper metadata",
    arm: "encoding",
    pattern: `            || wrapper.get("schemaId").and_then(Value::as_str) != Some(expected_schema)
            || wrapper.get("encoding").and_then(Value::as_str) != Some("CanonicalJson")`,
    replacement: `            || wrapper.get("schemaId").and_then(Value::as_str) != Some(expected_schema)
            || false`,
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_observation_wrapper_encoding_arm",
    ],
  },
  {
    label: "delete dominated wrapper canonical-base64 arm",
    direction: "dominated-check deletion",
    condition: "observation wrapper bytes",
    arm: "canonical base64 (dominated)",
    pattern: `        // arm. Length, declared length, and digest remain independently reachable.
        if BASE64.encode(&bytes) != encoded`,
    replacement: `        // arm. Length, declared length, and digest remain independently reachable.
        if false`,
    expectGreen: true,
  },
  {
    label: "delete wrapper cap arm",
    direction: "rejection-check deletion",
    condition: "observation wrapper bytes",
    arm: "16 KiB cap",
    pattern: "            || bytes.len() > MAX_OBSERVATION_BYTES",
    replacement: "            || false",
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_observation_wrapper_cap_arm",
    ],
  },
  {
    label: "delete wrapper byte-length arm",
    direction: "rejection-check deletion",
    condition: "observation wrapper bytes",
    arm: "byteLength",
    pattern:
      `            || wrapper.get("byteLength").and_then(Value::as_u64) != u64::try_from(bytes.len()).ok()`,
    replacement: "            || false",
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_observation_wrapper_byte_length_arm",
    ],
  },
  {
    label: "delete wrapper sha256 arm",
    direction: "rejection-check deletion",
    condition: "observation wrapper bytes",
    arm: "sha256",
    pattern: `            || wrapper.get("byteLength").and_then(Value::as_u64) != u64::try_from(bytes.len()).ok()
            || wrapper.get("sha256").and_then(Value::as_str) != Some(digest(&bytes).as_str())`,
    replacement: `            || wrapper.get("byteLength").and_then(Value::as_u64) != u64::try_from(bytes.len()).ok()
            || false`,
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_runner_wrapper_digest",
      "acceptance_artifacts_falsification_rejects_sidecar_wrapper_digest",
    ],
  },
  {
    label: "delete nested observation trailing-digest guard",
    direction: "rejection-check deletion",
    pattern:
      "        if claimed_nested_digest.as_deref() != Some(expected_nested_digest.as_str()) {",
    replacement: "        if false {",
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_runner_nested_digest",
      "acceptance_artifacts_falsification_rejects_sidecar_nested_digest",
    ],
  },
  {
    label: "delete outer-to-nested observation digest guard",
    direction: "rejection-check deletion",
    pattern: `        if recipe.get(outer_digest_field).and_then(Value::as_str)
            != claimed_nested_digest.as_deref()
        {`,
    replacement: "        if false {",
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_runner_outer_digest",
      "acceptance_artifacts_falsification_rejects_sidecar_outer_digest",
    ],
  },
  {
    label: "delete campaign active-marker arm",
    direction: "rejection-check deletion",
    condition: "active marker cross-check",
    arm: "campaign",
    pattern: `        if recipe
            .pointer("/campaign/activeMarkerDigest")
            .and_then(Value::as_str)
            != Some(local_marker_digest)`,
    replacement: "        if false",
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_local_active_marker_mismatch",
    ],
  },
  {
    label: "delete sidecar active-marker arm",
    direction: "rejection-check deletion",
    condition: "active marker cross-check",
    arm: "sidecar observation",
    pattern: `            || sidecar_observation
                .get("activeMarkerDigest")
                .and_then(Value::as_str)
                != Some(local_marker_digest)`,
    replacement: "            || false",
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_sidecar_active_marker_mismatch",
    ],
  },
  {
    label: "delete runner active-marker arm",
    direction: "rejection-check deletion",
    condition: "active marker cross-check",
    arm: "runner observation",
    pattern: `            || runner_observation
                .get("activeMarkerDigest")
                .and_then(Value::as_str)
                != Some(local_marker_digest)`,
    replacement: "            || false",
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_runner_active_marker_mismatch",
    ],
  },
  {
    label: "delete sidecar connection-attempt arm",
    direction: "rejection-check deletion",
    condition: "observation connection binding",
    arm: "sidecar observation",
    pattern: `        if sidecar_observation
            .get("connectionAttemptId")
            .and_then(Value::as_str)
            != connection_attempt_id`,
    replacement: "        if false",
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_observation_binding_mismatch",
    ],
  },
  {
    label: "delete runner connection-attempt arm",
    direction: "rejection-check deletion",
    condition: "observation connection binding",
    arm: "runner observation",
    pattern: `            || runner_observation
                .get("connectionAttemptId")
                .and_then(Value::as_str)
                != connection_attempt_id`,
    replacement: "            || false",
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_runner_observation_binding_mismatch",
    ],
  },
  {
    label: "delete challenge length arm",
    direction: "rejection-check deletion",
    condition: "challenge bytes",
    arm: "32-byte length",
    pattern: "        if challenge.len() != 32",
    replacement: "        if false",
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_challenge_length_arm",
    ],
  },
  {
    label: "delete dominated challenge canonical-base64 arm",
    direction: "dominated-check deletion",
    condition: "challenge bytes",
    arm: "canonical base64 (dominated)",
    pattern: "            || BASE64.encode(&challenge) != encoded",
    replacement: "            || false",
    expectGreen: true,
  },
  {
    label: "delete challenge digest arm",
    direction: "rejection-check deletion",
    condition: "challenge bytes",
    arm: "challengeSha256",
    pattern:
      `            || recipe.get("challengeSha256").and_then(Value::as_str) != Some(expected.as_str())`,
    replacement: "            || false",
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_challenge_digest",
    ],
  },
  {
    label: "delete verified replay-head guard",
    direction: "rejection-check deletion",
    pattern:
      '        if recipe.get("observedPriorSessionHead") != Some(&replay.current_head) {',
    replacement: "        if false {",
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_post_append_head_as_observed_prior",
    ],
  },
  {
    label: "trust caller-carried uniqueness digest",
    direction: "rejection-check deletion",
    pattern: `        let stable_binding = runner_stable_binding(&recipe)?;
        let uniqueness_key =
            expected_uniqueness_key(local_marker_digest, &stable_binding, &challenge_sha256)?;
        if recipe.get("challengeUniquenessKey").and_then(Value::as_str)
            != Some(uniqueness_key.as_str())
        {
            return Err(rejection(
                AcceptanceArtifactsRejectionCode::ChallengeUniquenessKeyMismatch,
                "challengeUniquenessKey is not recomputed from marker, stable Runner binding, and challenge",
            ));
        }`,
    replacement: `        let uniqueness_key = recipe
            .get("challengeUniquenessKey")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();`,
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_challenge_uniqueness_key",
      "acceptance_artifacts_recomputes_uniqueness_from_runner_authority_and_exact_challenge",
      "acceptance_artifacts_falsification_rejects_stable_subject_change_without_new_key",
    ],
  },
  {
    label: "delete uniqueness recomputation guard",
    direction: "rejection-check deletion",
    pattern: `        if recipe.get("challengeUniquenessKey").and_then(Value::as_str)
            != Some(uniqueness_key.as_str())
        {`,
    replacement: "        if false {",
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_challenge_uniqueness_key",
      "acceptance_artifacts_falsification_rejects_stable_subject_change_without_new_key",
      "acceptance_artifacts_recomputes_uniqueness_from_runner_authority_and_exact_challenge",
    ],
  },
  {
    label: "delete bootstrap epoch-id recomputation guard",
    direction: "rejection-check deletion",
    pattern: `                if recipe.get("bootstrapEpochId").and_then(Value::as_str) != Some(epoch_id.as_str())
                {`,
    replacement: "                if false {",
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_bootstrap_epoch_id",
    ],
  },
  {
    label: "delete response recipe trailing-digest guard",
    direction: "rejection-check deletion",
    pattern: "        if claimed.as_deref() != Some(expected.as_str()) {",
    replacement: "        if false {",
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_acceptance_recipe_digest",
      "acceptance_artifacts_falsification_rejects_refusal_recipe_digest",
    ],
  },
  {
    label: "delete duplicate-acceptance prohibition",
    direction: "rejection-check deletion",
    pattern: "                if first_accepted.is_some() {",
    replacement: "                if false {",
    expectedFailures: [
      "acceptance_artifacts_falsification_forbids_duplicate_acceptance",
    ],
  },
  {
    label: "delete first-accepted epoch citation guard",
    direction: "rejection-check deletion",
    pattern: `                if recipe
                    .get("duplicateOfBootstrapEpochId")
                    .and_then(Value::as_str)
                    != Some(first.bootstrap_epoch_id.as_str())
                {`,
    replacement: "                if false {",
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_wrong_first_epoch_citation",
    ],
  },
  {
    label: "delete exact first-accepted carrier citation guard",
    direction: "rejection-check deletion",
    pattern:
      '                if recipe.get("priorAccepted") != Some(&expected_prior_accepted(first)) {',
    replacement: "                if false {",
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_wrong_first_carrier_citation",
    ],
  },
  {
    label: "delete dominated signature-role arm",
    direction: "dominated-check deletion",
    condition: "signature metadata",
    arm: "role (dominated)",
    pattern:
      `        if signature.get("role").and_then(Value::as_str) != Some(expected_role)`,
    replacement: "        if false",
    expectGreen: true,
  },
  {
    label: "delete signature key-join arm",
    direction: "rejection-check deletion",
    condition: "signature metadata",
    arm: "subjectKey join",
    pattern: "            || !authority_signature_joins_enrolled_key(signature, key)",
    replacement: "            || false",
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_signature_key_join_arm",
    ],
  },
  {
    label: "delete dual-signature crypto guard",
    direction: "rejection-check deletion",
    pattern: `        verify_subject_signature_crypto(signature, key, &preimage)
            .map_err(|error| rejection(code, error.detail))`,
    replacement: "        Ok(())",
    expectedFailures: [
      "acceptance_artifacts_falsification_rejects_invalid_host_signature",
      "acceptance_artifacts_falsification_rejects_invalid_runner_signature",
    ],
  },
  {
    label: "constant accept verdict",
    direction: "constant accept",
    pattern: verdictBody,
    replacement: `        let _ = fixture;
        AcceptanceArtifactsTestVerdict::Accepted`,
  },
  {
    label: "constant reject verdict",
    direction: "constant reject",
    pattern: verdictBody,
    replacement: `        let _ = fixture;
        AcceptanceArtifactsTestVerdict::Rejected(
            verified_acceptance_artifacts::AcceptanceArtifactsRejectionCode::ChallengeDigestMismatch,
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
    .filter((name) => name.startsWith("acceptance_artifacts_"));
}

function runAcceptanceTests(): {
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
      "acceptance_artifacts_",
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

const baseline = runAcceptanceTests();
if (!baseline.success || baseline.failed.length !== 0) {
  throw new Error(`acceptance-artifacts baseline is not green\n${baseline.output}`);
}
const baselineTests = baseline.passed;
if (baselineTests.length !== 41) {
  throw new Error(
    `acceptance-artifacts baseline discovered ${baselineTests.length} tests, expected 41`,
  );
}

const filter = process.env.ACCEPTANCE_ARTIFACTS_MUTATION_FILTER;
const selectedMutations =
  filter === undefined
    ? mutations
    : mutations.filter((mutation) => mutation.label.includes(filter));
if (selectedMutations.length === 0) {
  throw new Error(`mutation filter matched no mutation: ${filter}`);
}

let restored = false;
const tableRows: string[] = [];
const armResults = new Map<
  string,
  { readonly failed: readonly string[]; readonly passed: readonly string[] }
>();
console.log("| Direction | Mutation | Red tests | Green tests / named survivors |");
console.log("| --- | --- | --- | --- |");
try {
  for (const [index, configuredMutation] of selectedMutations.entries()) {
    const mutation =
      process.env.ACCEPTANCE_ARTIFACTS_MUTATION_PATTERN_MISS === "1" &&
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

    const result = runAcceptanceTests();
    const survivors = baselineTests.filter((name) => result.passed.includes(name));
    if (mutation.expectGreen === true) {
      if (!result.success || result.failed.length !== 0 || survivors.length !== baselineTests.length) {
        throw new Error(
          `${mutation.label}: dominated deletion did not leave every vector green\n${result.output}`,
        );
      }
    } else {
      if (result.success || result.failed.length === 0) {
        throw new Error(
          `${mutation.label}: mutation produced no named red test\n${result.output}`,
        );
      }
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
        const missingGreen = baselineTests.filter(
          (name) => !expected.includes(name) && !survivors.includes(name),
        );
        if (missingGreen.length !== 0) {
          throw new Error(
            `${mutation.label}: other matrix tests did not stay green: ${missingGreen.join(", ")}`,
          );
        }
      } else if (survivors.length === 0) {
        throw new Error(`${mutation.label}: constant verdict has no named survivor`);
      }
    }
    armResults.set(mutation.label, {
      failed: result.failed,
      passed: result.passed,
    });
    const row = `| ${mutation.direction} | ${mutation.label} | ${result.failed.join(", ") || "none"} | ${survivors.join(", ")} |`;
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

interface IsolationMatrix {
  readonly condition: string;
  readonly columns: readonly { readonly arm: string; readonly mutation: string }[];
  readonly rows: readonly {
    readonly arm: string;
    readonly vector: string;
    readonly redOn: string;
  }[];
}

const isolationMatrices: readonly IsolationMatrix[] = [
  {
    condition: "observation wrapper metadata",
    columns: [
      { arm: "field set", mutation: "delete wrapper field-set arm" },
      { arm: "schemaVersion", mutation: "delete wrapper schema-version arm" },
      { arm: "schemaId", mutation: "delete wrapper schema-id arm" },
      { arm: "encoding", mutation: "delete wrapper encoding arm" },
    ],
    rows: [
      { arm: "field set", vector: "acceptance_artifacts_falsification_rejects_observation_wrapper_field_set_arm", redOn: "delete wrapper field-set arm" },
      { arm: "schemaVersion", vector: "acceptance_artifacts_falsification_rejects_observation_wrapper_schema_version_arm", redOn: "delete wrapper schema-version arm" },
      { arm: "schemaId", vector: "acceptance_artifacts_falsification_rejects_observation_wrapper_schema_id_arm", redOn: "delete wrapper schema-id arm" },
      { arm: "encoding", vector: "acceptance_artifacts_falsification_rejects_observation_wrapper_encoding_arm", redOn: "delete wrapper encoding arm" },
    ],
  },
  {
    condition: "observation wrapper bytes",
    columns: [
      { arm: "cap", mutation: "delete wrapper cap arm" },
      { arm: "byteLength", mutation: "delete wrapper byte-length arm" },
      { arm: "sha256", mutation: "delete wrapper sha256 arm" },
    ],
    rows: [
      { arm: "cap", vector: "acceptance_artifacts_falsification_rejects_observation_wrapper_cap_arm", redOn: "delete wrapper cap arm" },
      { arm: "byteLength", vector: "acceptance_artifacts_falsification_rejects_observation_wrapper_byte_length_arm", redOn: "delete wrapper byte-length arm" },
      { arm: "sidecar sha256", vector: "acceptance_artifacts_falsification_rejects_sidecar_wrapper_digest", redOn: "delete wrapper sha256 arm" },
      { arm: "runner sha256", vector: "acceptance_artifacts_falsification_rejects_runner_wrapper_digest", redOn: "delete wrapper sha256 arm" },
    ],
  },
  {
    condition: "challenge bytes",
    columns: [
      { arm: "length", mutation: "delete challenge length arm" },
      { arm: "sha256", mutation: "delete challenge digest arm" },
    ],
    rows: [
      { arm: "length", vector: "acceptance_artifacts_falsification_rejects_challenge_length_arm", redOn: "delete challenge length arm" },
      { arm: "sha256", vector: "acceptance_artifacts_falsification_rejects_challenge_digest", redOn: "delete challenge digest arm" },
    ],
  },
  {
    condition: "signature metadata",
    columns: [
      { arm: "subjectKey join", mutation: "delete signature key-join arm" },
    ],
    rows: [
      { arm: "subjectKey join", vector: "acceptance_artifacts_falsification_rejects_signature_key_join_arm", redOn: "delete signature key-join arm" },
    ],
  },
  {
    condition: "active marker cross-check",
    columns: [
      { arm: "campaign", mutation: "delete campaign active-marker arm" },
      { arm: "sidecar", mutation: "delete sidecar active-marker arm" },
      { arm: "runner", mutation: "delete runner active-marker arm" },
    ],
    rows: [
      { arm: "campaign", vector: "acceptance_artifacts_falsification_rejects_local_active_marker_mismatch", redOn: "delete campaign active-marker arm" },
      { arm: "sidecar", vector: "acceptance_artifacts_falsification_rejects_sidecar_active_marker_mismatch", redOn: "delete sidecar active-marker arm" },
      { arm: "runner", vector: "acceptance_artifacts_falsification_rejects_runner_active_marker_mismatch", redOn: "delete runner active-marker arm" },
    ],
  },
  {
    condition: "observation connection binding",
    columns: [
      { arm: "sidecar", mutation: "delete sidecar connection-attempt arm" },
      { arm: "runner", mutation: "delete runner connection-attempt arm" },
    ],
    rows: [
      { arm: "sidecar", vector: "acceptance_artifacts_falsification_rejects_observation_binding_mismatch", redOn: "delete sidecar connection-attempt arm" },
      { arm: "runner", vector: "acceptance_artifacts_falsification_rejects_runner_observation_binding_mismatch", redOn: "delete runner connection-attempt arm" },
    ],
  },
];

function reportIsolationMatrix(matrix: IsolationMatrix): void {
  console.log(`\n${matrix.condition}`);
  console.log(`| Vector \\ Deleted arm | ${matrix.columns.map((column) => column.arm).join(" | ")} |`);
  console.log(`| --- | ${matrix.columns.map(() => "---").join(" | ")} |`);
  for (const row of matrix.rows) {
    const cells = matrix.columns.map((column) => {
      const result = armResults.get(column.mutation);
      if (result === undefined) {
        throw new Error(`${matrix.condition}: no result for ${column.mutation}`);
      }
      const red = result.failed.includes(row.vector);
      const expectedRed = column.mutation === row.redOn;
      if (red !== expectedRed) {
        throw new Error(
          `${matrix.condition}: vector ${row.vector} under ${column.arm} was ${red ? "RED" : "GREEN"}, expected ${expectedRed ? "RED" : "GREEN"}`,
        );
      }
      return red ? "RED" : "GREEN";
    });
    console.log(`| ${row.arm} | ${cells.join(" | ")} |`);
  }
}

if (filter === undefined) {
  console.log("\n| Multi-arm condition | Total arms | Observed | Dominated |");
  console.log("| --- | ---: | ---: | ---: |");
  console.log("| observation wrapper metadata | 4 | 4 | 0 |");
  console.log("| observation wrapper bytes | 4 | 3 | 1 |");
  console.log("| challenge bytes | 3 | 2 | 1 |");
  console.log("| signature metadata | 2 | 1 | 1 |");
  console.log("| active marker cross-check | 3 | 3 | 0 |");
  console.log("| observation connection binding | 2 | 2 | 0 |");
  console.log("multi-arm audit: 6 conditions, 18 arms, 15 observed, 3 dominated");
  for (const matrix of isolationMatrices) reportIsolationMatrix(matrix);
  for (const dominated of [
    "delete dominated wrapper canonical-base64 arm",
    "delete dominated challenge canonical-base64 arm",
    "delete dominated signature-role arm",
  ]) {
    const result = armResults.get(dominated);
    if (result === undefined || result.failed.length !== 0) {
      throw new Error(`${dominated}: dominated deletion did not leave the suite green`);
    }
  }
}
console.log(`mutation rows completed: ${tableRows.length}`);
