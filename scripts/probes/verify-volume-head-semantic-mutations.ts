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

const partitionTest =
  "bootstrap_epoch_semantic_vector_partition_is_exhaustive_and_disjoint";
const volumeTestFilter = "volume_head_mutation_vector_";
const partitionBaseline = runTests(partitionTest);
if (
  !partitionBaseline.success ||
  partitionBaseline.passed.length !== 1 ||
  partitionBaseline.failed.length !== 0
) {
  throw new Error(`semantic partition baseline is not green\n${partitionBaseline.output}`);
}
const volumeBaseline = runTests(volumeTestFilter);
if (
  !volumeBaseline.success ||
  volumeBaseline.passed.length !== 5 ||
  volumeBaseline.failed.length !== 0
) {
  throw new Error(`volume-head mutation baseline is not 5/5 green\n${volumeBaseline.output}`);
}

const verdictBody = `    match verify_bootstrap_volume_head_vectors(selected, hello_coverage) {
        Ok(_) => BootstrapVolumeHeadVectorVerdict::Accepted,
        Err(error) => BootstrapVolumeHeadVectorVerdict::Rejected(error.code),
    }`;
const mutations: readonly Mutation[] = [
  {
    label: "delete campaign invariant rejection",
    direction: "rejection-check deletion",
    pattern: `    if first.get(field_name) != current.get(field_name) {
        return Err(volume_head_vector_rejection(`,
    replacement: `    if false {
        return Err(volume_head_vector_rejection(`,
    expectedSoleFailure: "volume_head_mutation_vector_campaign_invariant_reddens_alone",
  },
  {
    label: "delete prior-digest rejection",
    direction: "rejection-check deletion",
    pattern: `            if prior_digest != previous_digest {
                return Err(volume_head_vector_rejection(`,
    replacement: `            if false {
                return Err(volume_head_vector_rejection(`,
    expectedSoleFailure: "volume_head_mutation_vector_prior_digest_reddens_alone",
  },
  {
    label: "delete generation-regression rejection",
    direction: "rejection-check deletion",
    pattern: `        if prior_generation.is_some_and(|previous| generation < previous) {
            return Err(volume_head_vector_rejection(`,
    replacement: `        if false {
            return Err(volume_head_vector_rejection(`,
    expectedSoleFailure: "volume_head_mutation_vector_generation_regression_reddens_alone",
  },
  {
    label: "constant accept verdict",
    direction: "constant accept verdict",
    pattern: verdictBody,
    replacement: `    let _ = (selected, hello_coverage);
    BootstrapVolumeHeadVectorVerdict::Accepted`,
  },
  {
    label: "constant reject verdict",
    direction: "constant reject verdict",
    pattern: verdictBody,
    replacement: `    let _ = (selected, hello_coverage);
    BootstrapVolumeHeadVectorVerdict::Rejected(
        BootstrapVolumeHeadVectorRejectionCode::PriorDigestMismatch,
    )`,
  },
];

const enumPattern = `enum BootstrapEpochSemanticVectorFamily {
    Roster,
    Status,
    Ead,
    VolumeHead,
}`;
const enumMutation = `enum BootstrapEpochSemanticVectorFamily {
    Roster,
    Status,
    Ead,
    VolumeHead,
    UnclassifiedProbe,
}`;
if (occurrences(originalText, enumPattern) !== 1) {
  console.error("partition mutation pattern miss; byte delta -0/+0");
  process.exit(3);
}

let completed = false;
try {
  const partitionBytes = new TextEncoder().encode(
    originalText.replace(enumPattern, enumMutation),
  );
  const partitionDelta = byteDelta(originalBytes, partitionBytes);
  console.log(
    `unclassified-family mutation: byte delta -${partitionDelta.removed}/+${partitionDelta.added}`,
  );
  await Bun.write(sourcePath, partitionBytes);
  const partitionResult = runTests(partitionTest);
  if (
    partitionResult.success ||
    partitionResult.failed.length !== 1 ||
    partitionResult.failed[0] !== partitionTest ||
    !partitionResult.output.includes(
      "classification rows must preserve the declared family denominator",
    )
  ) {
    throw new Error(
      `partition mutation did not produce the named test failure; a compile failure is not a red test\n${partitionResult.output}`,
    );
  }
  console.log(`partition mutation red: ${partitionResult.failed[0]}`);
  await Bun.write(sourcePath, originalBytes);

  for (const [index, configuredMutation] of mutations.entries()) {
    const mutation =
      process.env.VOLUME_HEAD_MUTATION_PATTERN_MISS === "1" && index === 0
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
    const result = runTests(volumeTestFilter);
    if (result.success || result.failed.length === 0) {
      throw new Error(
        `${mutation.label}: mutation produced no named red test; an empty test result is the compile-failure shape\n${result.output}`,
      );
    }
    const survivors = volumeBaseline.passed.filter((name) =>
      result.passed.includes(name),
    );
    if (mutation.expectedSoleFailure !== undefined) {
      if (
        result.failed.length !== 1 ||
        result.failed[0] !== mutation.expectedSoleFailure
      ) {
        throw new Error(
          `${mutation.label}: expected only ${mutation.expectedSoleFailure} red; observed ${result.failed.join(", ")}\n${result.output}`,
        );
      }
      const missingGreen = volumeBaseline.passed.filter(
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
    "volume_head_rejection_code_emitter_audit_reports_thirty_two_emitters";
  const emitterBaseline = runTests(emitterTest);
  if (
    !emitterBaseline.success ||
    emitterBaseline.passed.length !== 1 ||
    emitterBaseline.failed.length !== 0
  ) {
    throw new Error(`volume-head emitter baseline is not green\n${emitterBaseline.output}`);
  }
  const emitterPattern = `        (
            "campaignId",
            BootstrapVolumeHeadVectorRejectionCode::CampaignIdMismatch,
        ),`;
  const emitterDeletion = `        (
            "campaignId",
            BootstrapVolumeHeadVectorRejectionCode::ScenarioIdMismatch,
        ),`;
  if (occurrences(originalText, emitterPattern) !== 1) {
    console.error("emitter deletion pattern miss; byte delta -0/+0");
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
      `emitter deletion mutation did not red the named audit; an empty test result is the compile-failure shape\n${emitterResult.output}`,
    );
  }
  console.log(`emitter deletion mutation red: ${emitterResult.failed[0]}`);
  await Bun.write(sourcePath, originalBytes);
  completed = true;
} finally {
  await restoreSource();
}

if (!completed) throw new Error("volume-head mutations did not complete");
