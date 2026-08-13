import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = join(fileURLToPath(new URL(".", import.meta.url)), "../..");
const sourcePath = join(
  repositoryRoot,
  "native/chaos-wire/src/aimock_v3_authority.rs",
);
const originalBytes = await Bun.file(sourcePath).bytes();
const originalText = new TextDecoder().decode(originalBytes);
const testFilter = "verified_bootstrap_epoch_mint_verdict_has_named_both_direction_mutation_survivors";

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
  )
    prefix += 1;
  let suffix = 0;
  while (
    suffix < before.length - prefix &&
    suffix < after.length - prefix &&
    before[before.length - suffix - 1] === after[after.length - suffix - 1]
  )
    suffix += 1;
  return {
    removed: before.length - prefix - suffix,
    added: after.length - prefix - suffix,
  };
}

function runTest(): { readonly success: boolean; readonly output: string } {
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
    { cwd: repositoryRoot, stdout: "pipe", stderr: "pipe" },
  );
  return {
    success: child.success,
    output: `${child.stdout.toString()}\n${child.stderr.toString()}`,
  };
}

async function restore(): Promise<void> {
  await Bun.write(sourcePath, originalBytes);
  const restored = await Bun.file(sourcePath).bytes();
  const identical =
    restored.length === originalBytes.length &&
    restored.every((byte, index) => byte === originalBytes[index]);
  console.log(`source restored byte-identical: ${identical}`);
  if (!identical) throw new Error("epoch mutation source did not restore byte-identical");
}

const baseline = runTest();
if (!baseline.success) throw new Error(`epoch mutation baseline is not green\n${baseline.output}`);

const verdictBody = `    if authority_bearing_rows == 25 {
            VerifiedBootstrapEpochMintVerdict::Accepted
        } else {
            VerifiedBootstrapEpochMintVerdict::Rejected
        }`;
const configured = [
  {
    label: "constant accept verdict",
    replacement: "    let _ = authority_bearing_rows;\n        VerifiedBootstrapEpochMintVerdict::Accepted",
    survivor: "rejected-input assertion",
  },
  {
    label: "constant reject verdict",
    replacement: "    let _ = authority_bearing_rows;\n        VerifiedBootstrapEpochMintVerdict::Rejected",
    survivor: "accepted-input assertion",
  },
] as const;

let complete = false;
try {
  for (const [index, mutation] of configured.entries()) {
    const pattern =
      process.env.BOOTSTRAP_EPOCH_MUTATION_PATTERN_MISS === "1" && index === 0
        ? `${verdictBody} NON-VACUITY BREAK pattern miss`
        : verdictBody;
    const matches = occurrences(originalText, pattern);
    if (matches !== 1) {
      console.error(
        `${mutation.label}: expected one pattern, found ${matches}; byte delta -0/+0`,
      );
      process.exit(3);
    }
    const mutatedBytes = new TextEncoder().encode(
      originalText.replace(pattern, mutation.replacement),
    );
    const delta = byteDelta(originalBytes, mutatedBytes);
    console.log(`${mutation.label}: byte delta -${delta.removed}/+${delta.added}`);
    await Bun.write(sourcePath, mutatedBytes);
    const result = runTest();
    if (result.success) {
      throw new Error(`${mutation.label}: mutation stayed green\n${result.output}`);
    }
    if (!result.output.includes(`::${testFilter} ... FAILED`)) {
      throw new Error(
        `${mutation.label}: compile failure is not the named red test\n${result.output}`,
      );
    }
    console.log(`${mutation.label}: red=${testFilter}; survivor=${mutation.survivor}`);
    await Bun.write(sourcePath, originalBytes);
  }
  complete = true;
} finally {
  await restore();
}

if (!complete) throw new Error("epoch mutations did not complete");
