import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = join(fileURLToPath(new URL(".", import.meta.url)), "../..");
const sourcePath = join(
  repositoryRoot,
  "native/chaos-wire/src/aimock_v3_authority/sidecar_authority.rs",
);
const originalBytes = await Bun.file(sourcePath).bytes();
const originalText = new TextDecoder().decode(originalBytes);

interface Mutation {
  readonly label: string;
  readonly pattern: string;
  readonly replacement: string;
  readonly expectedFailure: string;
}

const mutations: readonly Mutation[] = [
  {
    label: "continue after the refusal post-append carrier",
    pattern: `                response_post_append_carrier = Some(payload);
                refused = true;
                break;`,
    replacement: `                response_post_append_carrier = Some(payload);
                refused = false;
                break;`,
    expectedFailure: "sidecar_runner_channel_refusal_is_terminal_after_post_append_evidence",
  },
  {
    label: "drop admission post-append frames from the epoch vector",
    pattern: `                    frame_bytes.push(frame);
                }
            }
            BootstrapV2IngressKind::AdmissionAppend => {`,
    replacement: `                }
            }
            BootstrapV2IngressKind::AdmissionAppend => {`,
    expectedFailure: "sidecar_runner_channel_acceptance_continues_through_the_epoch_manifest",
  },
  {
    label: "reconcile disagreeing wire and signed admission recipes",
    pattern: "    if signed_recipe != canonical(wire_recipe) {",
    replacement: "    if signed_recipe != canonical(wire_recipe) && false {",
    expectedFailure: "runner_channel_admission_disagreement_is_distinguishable",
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

function runTests(): {
  readonly success: boolean;
  readonly passed: readonly string[];
  readonly failed: readonly string[];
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
      "runner_channel_tests",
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
  const names = (result: "ok" | "FAILED"): string[] => [
    ...output.matchAll(new RegExp(`^test (.+) \\.\\.\\. ${result}$`, "gm")),
  ].map((match) => match[1]?.split("::").at(-1) ?? "");
  return {
    success: child.success,
    passed: names("ok"),
    failed: names("FAILED"),
    output,
  };
}

const baseline = runTests();
if (!baseline.success || baseline.failed.length !== 0 || baseline.passed.length !== 11) {
  throw new Error(`runner-channel baseline is not exactly eleven green tests\n${baseline.output}`);
}

let restored = false;
try {
  for (const [index, configured] of mutations.entries()) {
    const mutation =
      process.env.SIDECAR_RUNNER_CHANNEL_MUTATION_PATTERN_MISS === "1" && index === 0
        ? { ...configured, pattern: `${configured.pattern} pattern-miss` }
        : configured;
    const matchCount = occurrences(originalText, mutation.pattern);
    if (matchCount !== 1) {
      console.error(
        `${mutation.label}: expected exactly one mutation pattern, found ${matchCount}; byte delta -0/+0`,
      );
      process.exitCode = 3;
      break;
    }
    const mutatedBytes = new TextEncoder().encode(
      originalText.replace(mutation.pattern, mutation.replacement),
    );
    const delta = byteDelta(originalBytes, mutatedBytes);
    console.log(`${mutation.label}: byte delta -${delta.removed}/+${delta.added}`);
    await Bun.write(sourcePath, mutatedBytes);

    const result = runTests();
    if (result.success || !result.failed.includes(mutation.expectedFailure)) {
      throw new Error(
        `${mutation.label}: expected red test ${mutation.expectedFailure}\n${result.output}`,
      );
    }
    const survivors = baseline.passed.filter((name) => result.passed.includes(name));
    if (survivors.length === 0) {
      throw new Error(`${mutation.label}: mutation left no green survivor\n${result.output}`);
    }
    console.log(
      `${mutation.label}: red ${result.failed.join(", ")}; green survivors ${survivors.join(", ")}`,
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
if (!restored) throw new Error("runner-channel mutation source did not restore byte-identical");
