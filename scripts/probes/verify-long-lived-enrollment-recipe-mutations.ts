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
  readonly expectedFailures?: readonly string[];
}

const verdictBody = `        match verify_long_lived_enrollment_recipes(root) {
            Ok(_) => LongLivedRecipeVerdict::Accepted,
            Err(error) => LongLivedRecipeVerdict::Rejected(error.code),
        }`;

const mutations: readonly Mutation[] = [
  {
    label: "delete exact recipe schema-version guard",
    direction: "rejection-check deletion",
    pattern:
      '    if object.get("schemaVersion").and_then(Value::as_str) != Some(kind.schema_version()) {',
    replacement: "    if false {",
    expectedFailures: [
      "enrollment_recipe_falsification_rejects_wrong_schema_version",
    ],
  },
  {
    label: "delete exact recipe tag guard",
    direction: "rejection-check deletion",
    pattern:
      '    if object.get("tag").and_then(Value::as_str) != Some(kind.tag()) {',
    replacement: "    if false {",
    expectedFailures: ["enrollment_recipe_falsification_rejects_wrong_tag"],
  },
  {
    label: "delete exact recipe kind guard",
    direction: "rejection-check deletion",
    pattern:
      '    if object.get("kind").and_then(Value::as_str) != Some(kind.kind()) {',
    replacement: "    if false {",
    expectedFailures: ["enrollment_recipe_falsification_rejects_wrong_kind"],
  },
  {
    label: "delete signedRecipe alias rejection",
    direction: "rejection-check deletion",
    pattern: '    if carrier.contains_key("signedRecipe") {',
    replacement: "    if false {",
    expectedFailures: [
      "enrollment_recipe_falsification_rejects_unsigned_signed_recipe_alias",
    ],
  },
  {
    label: "delete recipe field-closure guard",
    direction: "rejection-check deletion",
    pattern: `    if actual != expected {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::FieldClosureMismatch,`,
    replacement: `    if false {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::FieldClosureMismatch,`,
    expectedFailures: ["enrollment_recipe_falsification_rejects_open_field_set"],
  },
  {
    label: "delete provisioner role guard",
    direction: "rejection-check deletion",
    pattern: `    if signature.get("role").and_then(Value::as_str) != Some("HostPromotionProvisioner") {`,
    replacement: "    if false {",
    expectedFailures: [
      "enrollment_recipe_falsification_rejects_wrong_provisioner_role",
    ],
  },
  {
    label: "delete anchor generation join",
    direction: "rejection-check deletion",
    pattern: `    if recipe.get("provisioningAnchorGeneration") != anchor.get("anchorGeneration") {`,
    replacement: "    if false {",
    expectedFailures: [
      "enrollment_recipe_falsification_rejects_wrong_anchor_generation",
    ],
  },
  {
    label: "delete all-zero challenge rejection",
    direction: "rejection-check deletion",
    pattern: "    if challenge.iter().all(|byte| *byte == 0) {",
    replacement: "    if false {",
    expectedFailures: [
      "enrollment_recipe_falsification_rejects_all_zero_subject_challenge",
    ],
  },
  {
    label: "delete cross-role challenge reuse rejection",
    direction: "rejection-check deletion",
    pattern: "    if runner_challenge == host_witness_challenge {",
    replacement: "    if false {",
    expectedFailures: [
      "enrollment_recipe_falsification_rejects_reused_subject_challenge",
    ],
  },
  {
    label: "delete legacy ordering and domain rejection",
    direction: "rejection-check deletion",
    pattern: "    if supplied == legacy || supplied == old_domain {",
    replacement: "    if false {",
    expectedFailures: [
      "enrollment_recipe_falsification_rejects_legacy_digest_before_subject_signature",
      "enrollment_recipe_falsification_rejects_old_recipe_digest_domain",
    ],
  },
  {
    label: "delete exact subject-signature byte inclusion rejection",
    direction: "rejection-check deletion",
    pattern: "    if supplied == excluded {",
    replacement: "    if false {",
    expectedFailures: [
      "enrollment_recipe_falsification_rejects_digest_excluding_signature_bytes",
    ],
  },
  {
    label: "constant accept verdict",
    direction: "constant accept",
    pattern: verdictBody,
    replacement: `        let _ = root;
        LongLivedRecipeVerdict::Accepted`,
  },
  {
    label: "constant reject verdict",
    direction: "constant reject",
    pattern: verdictBody,
    replacement: `        let _ = root;
        LongLivedRecipeVerdict::Rejected(
            LongLivedRecipeRejectionCode::RecipeDigestMismatch,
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
    .filter((name) => name.startsWith("enrollment_recipe_"));
}

function runRecipeTests(): {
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
      "enrollment_recipe_",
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

const baseline = runRecipeTests();
if (!baseline.success || baseline.failed.length !== 0) {
  throw new Error(`long-lived enrollment recipe baseline is not green\n${baseline.output}`);
}
if (baseline.passed.length < 40) {
  throw new Error(
    `long-lived enrollment recipe baseline discovered only ${baseline.passed.length} tests`,
  );
}

const filter = process.env.LONG_LIVED_RECIPE_MUTATION_FILTER;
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
      process.env.LONG_LIVED_RECIPE_MUTATION_PATTERN_MISS === "1" && index === 0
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

    const result = runRecipeTests();
    if (result.success || result.failed.length === 0) {
      throw new Error(
        `${mutation.label}: mutation produced no named red test\n${result.output}`,
      );
    }
    const survivors = baseline.passed.filter((name) => result.passed.includes(name));
    if (mutation.expectedFailures !== undefined) {
      const expected = [...mutation.expectedFailures].sort();
      const observed = [...result.failed].sort();
      if (JSON.stringify(observed) !== JSON.stringify(expected)) {
        throw new Error(
          `${mutation.label}: expected red ${expected.join(", ")}; observed ${observed.join(", ")}`,
        );
      }
      const missingGreen = baseline.passed.filter(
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
