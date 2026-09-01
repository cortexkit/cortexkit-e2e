import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = join(fileURLToPath(new URL(".", import.meta.url)), "../..");
const libPath = join(repositoryRoot, "native/chaos-wire/src/lib.rs");
const probePath = join(repositoryRoot, "native/chaos-wire/src/authority_probe.rs");

interface Mutation {
  readonly label: string;
  readonly path: string;
  readonly pattern: string;
  readonly expectedFailure: string;
}

const mutations: readonly Mutation[] = [
  {
    label: "delete unknown argv refusal guard",
    path: libPath,
    pattern: `    if !accepted {
        return Err(AuthorityCliError {
            message: format!(
                "unknown chaos-aimock-authority arguments {arguments:?}; expected no arguments, readiness, or liveness"
            ),
            exit_code: 64,
        });
    }
`,
    expectedFailure: "unknown_argv_exits_64_without_starting_a_second_sidecar",
  },
  {
    label: "delete liveness answer shortcut",
    path: probePath,
    pattern: `    if kind == AuthorityProbeKind::Liveness {
        return Ok(());
    }
`,
    expectedFailure: "unready_sidecar_is_readiness_red_and_liveness_green",
  },
  {
    label: "delete readiness verdict guard",
    path: probePath,
    pattern: `    if reply != READY_REPLY.as_bytes() {
        return Err(format!(
            "authority readiness probe received {:?}; expected {READY_REPLY:?}",
            String::from_utf8_lossy(&reply)
        ));
    }
`,
    expectedFailure: "unready_sidecar_is_readiness_red_and_liveness_green",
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
  while (prefix < before.length && prefix < after.length && before[prefix] === after[prefix]) {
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

function runFullLibTarget(): {
  readonly success: boolean;
  readonly output: string;
  readonly failed: readonly string[];
} {
  const child = Bun.spawnSync(
    ["cargo", "test", "--locked", "-p", "chaos-wire", "--lib"],
    {
      cwd: repositoryRoot,
      env: process.env,
      stdout: "pipe",
      stderr: "pipe",
    },
  );
  const output = `${child.stdout.toString()}\n${child.stderr.toString()}`;
  const failed = [...output.matchAll(/^test (.+) \.\.\. FAILED$/gm)].map(
    (match) => match[1]?.split("::").at(-1) ?? "",
  );
  return { success: child.success, output, failed };
}

const originals = new Map<string, Uint8Array>();
for (const path of [libPath, probePath]) originals.set(path, await Bun.file(path).bytes());

const baseline = runFullLibTarget();
if (!baseline.success) throw new Error(`sidecar probe mutation baseline failed\n${baseline.output}`);

const filter = process.env.SIDECAR_PROBE_MUTATION_FILTER;
const selected =
  filter === undefined ? mutations : mutations.filter((mutation) => mutation.label.includes(filter));
if (selected.length === 0) throw new Error(`mutation filter matched no mutation: ${filter}`);

let restored = false;
try {
  for (const [index, configured] of selected.entries()) {
    const originalBytes = originals.get(configured.path);
    if (originalBytes === undefined) throw new Error(`missing original bytes for ${configured.path}`);
    const originalText = new TextDecoder().decode(originalBytes);
    const mutation =
      process.env.SIDECAR_PROBE_MUTATION_PATTERN_MISS === "1" && index === 0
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

    const mutatedBytes = new TextEncoder().encode(originalText.replace(mutation.pattern, ""));
    const delta = byteDelta(originalBytes, mutatedBytes);
    console.log(`${mutation.label}: byte delta -${delta.removed}/+${delta.added}`);
    await Bun.write(mutation.path, mutatedBytes);
    const written = await Bun.file(mutation.path).bytes();
    if (
      written.length !== mutatedBytes.length ||
      written.some((byte, byteIndex) => byte !== mutatedBytes[byteIndex])
    ) {
      throw new Error(`${mutation.label}: mutation write was not byte-identical`);
    }

    const result = runFullLibTarget();
    if (result.success || !result.failed.includes(mutation.expectedFailure)) {
      throw new Error(
        `${mutation.label}: expected red test ${mutation.expectedFailure}\n${result.output}`,
      );
    }
    console.log(`${mutation.label}: red ${result.failed.join(", ")}`);
    await Bun.write(mutation.path, originalBytes);
  }
} finally {
  for (const [path, bytes] of originals) await Bun.write(path, bytes);
  restored = true;
  for (const [path, bytes] of originals) {
    const restoredBytes = await Bun.file(path).bytes();
    if (
      restoredBytes.length !== bytes.length ||
      restoredBytes.some((byte, index) => byte !== bytes[index])
    ) {
      restored = false;
    }
  }
  console.log(`source restored byte-identical: ${restored}`);
}
if (!restored) throw new Error("mutation harness did not restore source bytes");
