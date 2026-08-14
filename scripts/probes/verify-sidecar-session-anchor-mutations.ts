import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = join(fileURLToPath(new URL(".", import.meta.url)), "../..");
const sourcePath = join(
  repositoryRoot,
  "native/chaos-wire/src/aimock_v3_authority.rs",
);

interface Mutation {
  readonly label: string;
  readonly pattern: string;
  readonly replacement: string;
  readonly expectedFailure: string;
}

const mutations: readonly Mutation[] = [
  {
    label: "downgrade established connection to genesis",
    pattern: `            ReceiverConnectionHistory::Established => self
                .session_anchor_store
                .load_retained(local_marker, authority),`,
    replacement: `            ReceiverConnectionHistory::Established => {
                let _ = authority;
                self.session_anchor_store.begin_explicit_genesis(
                    ExplicitSessionGenesisCeremony::from_local_marker(local_marker),
                )
            }`,
    expectedFailure:
      "sidecar_session_anchor_deleted_after_connection_one_is_named_missing_refusal_not_genesis",
  },
  {
    label: "rename missing retained anchor refusal",
    pattern: `            let code = if error.raw_os_error() == Some(libc::ENOENT) {
                SidecarSessionAnchorRejectionCode::MissingRetainedAnchor
            } else {`,
    replacement: `            let code = if error.raw_os_error() == Some(libc::ENOENT) {
                SidecarSessionAnchorRejectionCode::StorageInvalid
            } else {`,
    expectedFailure:
      "sidecar_session_anchor_deleted_after_connection_one_is_named_missing_refusal_not_genesis",
  },
  {
    label: "delete retained campaign binding",
    pattern: `        if campaign_id != expected_campaign_id {
            return Err(sidecar_session_anchor_rejection(`,
    replacement: `        if false {
            return Err(sidecar_session_anchor_rejection(`,
    expectedFailure:
      "sidecar_session_anchor_from_different_campaign_is_rejected",
  },
  {
    label: "delete anchor countersignature verification",
    pattern: `        verify_trusted_bootstrap_signature(trusted_signing_key, &preimage, &signature).map_err(
            |error| {
                sidecar_session_anchor_rejection(
                    SidecarSessionAnchorRejectionCode::CountersignatureInvalid,
                    format!("retained session anchor countersignature failed: {error:?}"),
                )
            },
        )?;`,
    replacement: `        let _ = (trusted_signing_key, &preimage, &signature);`,
    expectedFailure:
      "sidecar_session_anchor_with_failed_countersignature_is_rejected",
  },
  {
    label: "ack interrupted session before anchor rename",
    pattern: `            if interrupt_before_rename {
                return Err(sidecar_session_anchor_rejection(`,
    replacement: `            if false {
                return Err(sidecar_session_anchor_rejection(`,
    expectedFailure:
      "sidecar_session_anchor_write_then_ack_closes_the_crash_window",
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

function resultNames(output: string, result: "ok" | "FAILED"): string[] {
  const expression = new RegExp(`^test (.+) \\.\\.\\. ${result}$`, "gm");
  return [
    ...new Set(
      [...output.matchAll(expression)]
        .map((match) => match[1]?.split("::").at(-1) ?? "")
        .filter((name) => name.startsWith("sidecar_session_anchor_")),
    ),
  ];
}

function runTests(): {
  readonly success: boolean;
  readonly passed: readonly string[];
  readonly failed: readonly string[];
  readonly output: string;
  readonly exitCode: number;
} {
  const child = Bun.spawnSync(
    [
      "cargo",
      "test",
      "--locked",
      "-p",
      "chaos-wire",
      "--lib",
      "sidecar_session_anchor_",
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
    exitCode: child.exitCode,
  };
}

const originalBytes = await Bun.file(sourcePath).bytes();
const originalText = new TextDecoder().decode(originalBytes);
const baseline = runTests();
if (!baseline.success || baseline.failed.length !== 0 || baseline.passed.length !== 22) {
  throw new Error(
    `sidecar session-anchor baseline is not exactly twenty-two green tests\n${baseline.output}`,
  );
}

const filter = process.env.SIDECAR_SESSION_ANCHOR_MUTATION_FILTER;
const selected =
  filter === undefined
    ? mutations
    : mutations.filter((mutation) => mutation.label.includes(filter));
if (selected.length === 0) {
  throw new Error(`mutation filter matched no mutation: ${filter}`);
}

let restored = false;
let patternMiss = false;
try {
  for (const [index, configured] of selected.entries()) {
    const mutation =
      process.env.SIDECAR_SESSION_ANCHOR_MUTATION_PATTERN_MISS === "1" &&
      index === 0
        ? { ...configured, pattern: `${configured.pattern} pattern-miss` }
        : configured;
    const matchCount = occurrences(originalText, mutation.pattern);
    if (matchCount !== 1) {
      console.error(
        `${mutation.label}: expected exactly one mutation pattern, found ${matchCount}; byte delta -0/+0`,
      );
      patternMiss = true;
      break;
    }
    const mutatedBytes = new TextEncoder().encode(
      originalText.replace(mutation.pattern, mutation.replacement),
    );
    const delta = byteDelta(originalBytes, mutatedBytes);
    console.log(
      `${mutation.label}: byte delta -${delta.removed}/+${delta.added}`,
    );
    await Bun.write(sourcePath, mutatedBytes);

    const result = runTests();
    if (!result.success && result.failed.length === 0) {
      throw new Error(
        `${mutation.label}: mutation did not compile (cargo exit ${result.exitCode})\n${result.output}`,
      );
    }
    if (result.success || !result.failed.includes(mutation.expectedFailure)) {
      throw new Error(
        `${mutation.label}: expected red test ${mutation.expectedFailure}\n${result.output}`,
      );
    }
    console.log(`${mutation.label}: red ${result.failed.join(", ")}`);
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
if (patternMiss) process.exitCode = 3;
