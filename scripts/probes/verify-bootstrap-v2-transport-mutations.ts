import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = join(fileURLToPath(new URL(".", import.meta.url)), "../..");
const sourcePath = join(repositoryRoot, "native/chaos-wire/src/aimock_v3_transport.rs");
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
    label: "raise v2 aggregate connection cap",
    pattern: "const BOOTSTRAP_V2_AGGREGATE_CONNECTION_LIMIT: usize = 24 * 1024 * 1024;",
    replacement: "const BOOTSTRAP_V2_AGGREGATE_CONNECTION_LIMIT: usize = 25 * 1024 * 1024;",
    expectedFailure:
      "v2_aggregate_wire_budget_accepts_exactly_24_mib_and_rejects_the_next_frame",
  },
  {
    label: "accept decoded payload at cap plus one",
    pattern: "    if payload.len() > decoded_payload_limit {",
    replacement: "    if payload.len() > decoded_payload_limit + 1 {",
    expectedFailure: "every_v2_dispatch_class_accepts_its_cap_and_rejects_cap_plus_one",
  },
  {
    label: "restore stale maximum inbound frame count",
    pattern: "const BOOTSTRAP_V2_MAX_CONNECTION_INBOUND_FRAMES: usize = 71;",
    replacement: "const BOOTSTRAP_V2_MAX_CONNECTION_INBOUND_FRAMES: usize = 70;",
    expectedFailure: "v2_71_frame_connection_succeeds",
  },
  {
    label: "open the epoch before acceptance append evidence",
    pattern: "self.state = BootstrapV2ConnectionState::AwaitingAcceptanceCarrier;",
    replacement: "self.state = BootstrapV2ConnectionState::ReceivingEpoch;",
    expectedFailure: "v2_acceptance_requires_its_post_append_carrier_before_epoch_frames",
  },
  {
    label: "close refusal before refusal append evidence",
    pattern: "self.state = BootstrapV2ConnectionState::AwaitingRefusalCarrier;",
    replacement: "self.state = BootstrapV2ConnectionState::Refused;",
    expectedFailure: "v2_refusal_post_append_carrier_is_terminal_and_must_precede_closed_state",
  },
  {
    label: "continue the epoch before admission append evidence",
    pattern: "self.state = BootstrapV2ConnectionState::AwaitingAdmissionCarrier;",
    replacement: "self.state = BootstrapV2ConnectionState::ReceivingEpoch;",
    expectedFailure: "v2_t2_t9_and_t12_each_require_an_immediate_post_append_carrier",
  },
  {
    label: "admit predecessor on genesis connection",
    pattern: "if self.replay_mode != BootstrapV2ReplayMode::Retained {",
    replacement: "if self.replay_mode != BootstrapV2ReplayMode::Retained && false {",
    expectedFailure: "v2_genesis_mode_refuses_predecessor_carrier",
  },
  {
    label: "admit duplicate predecessor carrier",
    pattern: "if self.predecessor_seen {",
    replacement: "if self.predecessor_seen && false {",
    expectedFailure: "v2_retained_mode_accepts_predecessor_then_current_handshake",
  },
  {
    label: "restrict predecessor routing to the accepted arm",
    pattern:
      "route_frame_kind\n                .and_then(BootstrapV2PredecessorArm::from_catalog_frame_kind)\n                .is_some()",
    replacement: 'route_frame_kind == Some("ChallengeAccepted")',
    expectedFailure: "v2_refused_predecessor_routes_to_refusal_schema_and_cap",
  },
  {
    label: "erase typed predecessor ingress",
    pattern: "BootstrapV2IngressKind::Predecessor(predecessor_arm)",
    replacement: "BootstrapV2IngressKind::ChallengeAccepted",
    expectedFailure: "v2_retained_mode_accepts_predecessor_then_current_handshake",
  },
  {
    label: "ignore replay mode challenge contradiction",
    pattern: "if !checkpoint_matches_mode {",
    replacement: "if !checkpoint_matches_mode && false {",
    expectedFailure: "v2_channel_mode_and_challenge_checkpoint_must_agree",
  },
  {
    label: "raise unchanged v1 connection cap",
    pattern: "pub const CONNECTION_BUFFER_LIMIT: usize = 16 * 1024 * 1024;",
    replacement: "pub const CONNECTION_BUFFER_LIMIT: usize = 24 * 1024 * 1024;",
    expectedFailure: "v1_rejects_bootstrap_epoch_and_retains_its_16_mib_connection_budget",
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

function testResultNames(output: string, result: "ok" | "FAILED"): string[] {
  const expression = new RegExp(`^test (.+) \\.\\.\\. ${result}$`, "gm");
  return [...output.matchAll(expression)]
    .map((match) => match[1]?.split("::").at(-1) ?? "")
    .filter((name) => name.startsWith("v2_") || name.startsWith("every_v2_") || name.startsWith("v1_"));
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
      "bootstrap_v2_transport_tests",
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
    passed: testResultNames(output, "ok"),
    failed: testResultNames(output, "FAILED"),
    output,
    exitCode: child.exitCode,
  };
}

const baseline = runTests();
if (!baseline.success || baseline.failed.length !== 0 || baseline.passed.length !== 16) {
  throw new Error(`bootstrap-v2 transport baseline is not exactly sixteen green tests\n${baseline.output}`);
}

const filter = process.env.BOOTSTRAP_V2_TRANSPORT_MUTATION_FILTER;
const selected =
  filter === undefined ? mutations : mutations.filter((mutation) => mutation.label.includes(filter));
if (selected.length === 0) throw new Error(`mutation filter matched no mutation: ${filter}`);

let restored = false;
try {
  for (const [index, configured] of selected.entries()) {
    const mutation =
      process.env.BOOTSTRAP_V2_TRANSPORT_MUTATION_PATTERN_MISS === "1" && index === 0
        ? { ...configured, pattern: `${configured.pattern} pattern-miss` }
        : process.env.BOOTSTRAP_V2_TRANSPORT_MUTATION_COMPILE_FAILURE === "1" && index === 0
          ? {
              ...configured,
              replacement: `    // ${["NON-VACUITY", "BREAK"].join(" ")}\n    let compile_failure = ;`,
            }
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
    if (!result.success && result.failed.length === 0) {
      throw new Error(
        `${mutation.label}: mutation did not compile (cargo exit ${result.exitCode}); a green run exits 0\n${result.output}`,
      );
    }
    if (result.success || !result.failed.includes(mutation.expectedFailure)) {
      throw new Error(
        `${mutation.label}: expected red test ${mutation.expectedFailure}\n${result.output}`,
      );
    }
    const survivors = baseline.passed.filter((name) => result.passed.includes(name));
    if (survivors.length === 0) {
      throw new Error(
        `${mutation.label}: compile failure or constant verdict left no green survivor\n${result.output}`,
      );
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
if (!restored) throw new Error("bootstrap-v2 transport mutation source did not restore byte-identical");
