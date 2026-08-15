import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(fileURLToPath(new URL(".", import.meta.url)), "../..");
const authority = join(root, "native/chaos-wire/src/aimock_v3_authority.rs");
const transport = join(root, "native/chaos-wire/src/aimock_v3_transport.rs");

interface Mutation {
  readonly name: string;
  readonly path: string;
  readonly pattern: string;
  readonly replacement: string;
  readonly expectedRed: string;
}

const mutations: readonly Mutation[] = [
  {
    name: "reclaim transport before Complete",
    path: transport,
    pattern: "state == BootstrapV2ConnectionState::Complete",
    replacement: "state != BootstrapV2ConnectionState::Complete",
    expectedRed: "receiver_key_publication_transport_is_reclaimed_only_from_complete",
  },
  {
    name: "route genesis to supersession",
    path: authority,
    pattern: `AuthorityRecordKind::NoPriorEnrollment,
                    &event.payload_bytes,`,
    replacement: `AuthorityRecordKind::ReceiverSuperseded,
                    &event.payload_bytes,`,
    expectedRed: "runner_event_genesis_arrival_emits_schema_valid_receiver_key_publication_on_wire",
  },
  {
    name: "accept a gapped event sequence",
    path: authority,
    pattern: `if sequence != expected_sequence {
        return Err(runner_lifecycle_rejection(
            RunnerLifecycleAdmissionRejectionCode::SequenceMismatch,`,
    replacement: `if sequence == expected_sequence {
        return Err(runner_lifecycle_rejection(
            RunnerLifecycleAdmissionRejectionCode::SequenceMismatch,`,
    expectedRed: "runner_event_parser_has_named_vectors_for_each_framing_failure",
  },
  {
    name: "omit the connection attempt from the possession preimage",
    path: authority,
    pattern: `        "connectionAttemptId": connection_attempt_id,
        "challengeBase64": challenge_base64,`,
    replacement: `        "challengeBase64": challenge_base64,`,
    expectedRed: "receiver_key_publication_pop_rejects_rebinding_to_another_connection",
  },
  {
    name: "allow a second publication on one connection",
    path: authority,
    pattern: "        if self.receiver_key_publication_emitted {",
    replacement: "        if false && self.receiver_key_publication_emitted {",
    expectedRed: "receiver_key_publication_refuses_a_second_key_on_one_connection_before_store_effect",
  },
  {
    name: "erase the post-enrollment refusal classification",
    path: authority,
    pattern: "            let code = if self.lifecycle.enrollment.is_some() {",
    replacement: "            let code = if false && self.lifecycle.enrollment.is_some() {",
    expectedRed: "receiver_key_publication_refuses_byte_identical_publication_after_enrollment",
  },
  {
    name: "skip possession signature verification",
    path: authority,
    pattern: "    verifying_key.verify(&preimage, &signature).map_err(|_| {",
    replacement: "    Ok(()).map_err(|_: ed25519_dalek::SignatureError| {",
    expectedRed: "receiver_key_publication_rejects_an_unpossessed_key_before_enrollment",
  },
];

function count(haystack: string, needle: string): number {
  return haystack.split(needle).length - 1;
}

function delta(before: Uint8Array, after: Uint8Array): { removed: number; added: number } {
  let prefix = 0;
  while (prefix < before.length && prefix < after.length && before[prefix] === after[prefix]) prefix++;
  let suffix = 0;
  while (
    suffix < before.length - prefix &&
    suffix < after.length - prefix &&
    before[before.length - suffix - 1] === after[after.length - suffix - 1]
  ) suffix++;
  return { removed: before.length - prefix - suffix, added: after.length - prefix - suffix };
}

function testNames(output: string, result: "ok" | "FAILED"): string[] {
  return [...output.matchAll(new RegExp(`^test (.+) \\.\\.\\. ${result}$`, "gm"))].map(
    (match) => match[1]?.split("::").at(-1) ?? "",
  );
}

function runTests(): { success: boolean; failed: string[]; output: string; exitCode: number } {
  const children = [
    ["cargo", "test", "--locked", "-p", "chaos-wire", "runner_event_", "--", "--test-threads=1"],
    [
      "cargo",
      "test",
      "--locked",
      "-p",
      "chaos-wire",
      "receiver_key_publication",
      "--",
      "--test-threads=1",
    ],
  ].map((command) =>
    Bun.spawnSync(command, { cwd: root, env: process.env, stdout: "pipe", stderr: "pipe" }),
  );
  const output = children
    .map((child) => `${child.stdout.toString()}\n${child.stderr.toString()}`)
    .join("\n");
  return {
    success: children.every((child) => child.success),
    failed: testNames(output, "FAILED"),
    output,
    exitCode: children.find((child) => !child.success)?.exitCode ?? 0,
  };
}

const originals = new Map<string, Uint8Array>();
for (const path of [authority, transport]) originals.set(path, await Bun.file(path).bytes());

const baseline = runTests();
if (!baseline.success) throw new Error(`lifecycle admission mutation baseline is red\n${baseline.output}`);

const filter = process.env.LIFECYCLE_ADMISSION_MUTATION_FILTER;
const selected = filter === undefined ? mutations : mutations.filter((item) => item.name.includes(filter));
if (selected.length === 0) throw new Error(`mutation filter matched no mutation: ${filter}`);

let restored = false;
try {
  for (const [index, configured] of selected.entries()) {
    const original = originals.get(configured.path)!;
    const originalText = new TextDecoder().decode(original);
    const mutation =
      process.env.LIFECYCLE_ADMISSION_MUTATION_PATTERN_MISS === "1" && index === 0
        ? { ...configured, pattern: `${configured.pattern} pattern-miss` }
        : process.env.LIFECYCLE_ADMISSION_MUTATION_COMPILE_FAILURE === "1" && index === 0
          ? { ...configured, replacement: `// NON-VACUITY BREAK\nlet compile_failure = ;` }
          : configured;
    const matches = count(originalText, mutation.pattern);
    if (matches !== 1) {
      console.error(`${mutation.name}: expected exactly one mutation pattern, found ${matches}; byte delta -0/+0`);
      process.exitCode = 3;
      break;
    }
    const mutated = new TextEncoder().encode(originalText.replace(mutation.pattern, mutation.replacement));
    const change = delta(original, mutated);
    console.log(`${mutation.name}: byte delta -${change.removed}/+${change.added}`);
    await Bun.write(mutation.path, mutated);
    const result = runTests();
    if (!result.success && result.failed.length === 0) {
      throw new Error(`${mutation.name}: compile failure is not a red test (exit ${result.exitCode})\n${result.output}`);
    }
    if (result.success || !result.failed.includes(mutation.expectedRed)) {
      throw new Error(`${mutation.name}: expected red ${mutation.expectedRed}\n${result.output}`);
    }
    console.log(`${mutation.name}: red ${result.failed.join(", ")}`);
    await Bun.write(mutation.path, original);
  }
} finally {
  for (const [path, bytes] of originals) await Bun.write(path, bytes);
  restored = true;
  for (const [path, bytes] of originals) {
    const current = await Bun.file(path).bytes();
    if (current.length !== bytes.length || current.some((byte, index) => byte !== bytes[index])) restored = false;
  }
  console.log(`source restored byte-identical: ${restored}`);
}
if (!restored) throw new Error("mutation harness did not restore source bytes");
