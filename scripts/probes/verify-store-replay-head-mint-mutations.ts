import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = join(fileURLToPath(new URL(".", import.meta.url)), "../..");
const authorityPath = join(
  repositoryRoot,
  "native/chaos-wire/src/aimock_v3_authority.rs",
);

interface Mutation {
  readonly label: string;
  readonly pattern: string;
  readonly replacement: string;
  readonly expectedFailure: string;
  readonly expectedMatches?: number;
}

const roundTrip =
  "receiver_key_publication_round_trip_admits_enrollment_and_mints_store_replay_head_receipt";
const mutations: readonly Mutation[] = [
  {
    label: "remove production replay-head mint after enrollment",
    pattern: `            adapter
                .mint_store_replay_head_receipt()
                .map_err(lifecycle_record_admission_rejection)?;`,
    replacement: "",
    expectedFailure: roundTrip,
  },
  {
    label: "assert replay completion without completing descriptor replay",
    pattern: `            let snapshot = self
                .journal_mut(journal_id)
                .and_then(NativeStoreJournal::descriptor_replay_snapshot)
                .map_err(CompletedStoreReplayRejection::ReplayIncomplete)?;
            let replay = journal_replay(journal_id, snapshot)
                .map_err(CompletedStoreReplayRejection::ReplayIncomplete)?;`,
    replacement: `            let replay = self
                .replay(journal_id)
                .map_err(CompletedStoreReplayRejection::ReplayIncomplete)?
                .clone();`,
    expectedFailure: "store_replay_head_mint_refuses_when_descriptor_replay_does_not_complete",
  },
  {
    label: "ignore disagreement between descriptor and retained replay heads",
    pattern: `            if self
                .replay(journal_id)
                .map_err(CompletedStoreReplayRejection::ReplayIncomplete)?
                != &replay
            {
                return Err(CompletedStoreReplayRejection::HeadVectorMismatch(
                    journal_id,
                ));
            }`,
    replacement: "",
    expectedFailure: "store_replay_head_mint_refuses_a_head_vector_not_observed_by_replay",
  },
  {
    label: "skip live receiver-lock observation at both mint cuts",
    pattern: `        self.receiver_lock
            .assert_identity_and_locks_held()
            .map_err(|error| {
                store_replay_head_mint_rejection(
                    StoreReplayHeadMintRejectionCode::ReceiverLockNotHeld,
                    error.to_string(),
                )
            })?;`,
    replacement: "",
    expectedFailure: "store_replay_head_mint_refuses_when_receiver_lock_is_not_held",
    expectedMatches: 2,
  },
  {
    label: "skip signer equality with receiver enrollment",
    pattern: `        if secret.key_id != signer_key_id
            || secret.spki_sha256 != signer_spki_sha256
            || enrolled_key.key_id != signer_key_id
            || enrolled_key.spki_sha256 != signer_spki_sha256
            || enrolled_key.spki_der != signer_spki
            || text(&enrollment, "receiverId").ok() != Some(secret.receiver_id.as_str())
            || text(&enrollment, "receiverIncarnation").ok()
                != Some(secret.receiver_incarnation.as_str())
            || text(&enrollment, "enrollmentId").ok() != Some(secret.enrollment_id.as_str())
            || text(&enrollment, "receiverKeyId").ok() != Some(signer_key_id.as_str())
            || text(&enrollment, "receiverSpkiSha256").ok() != Some(signer_spki_sha256.as_str())
        {
            return Err(store_replay_head_mint_rejection(
                StoreReplayHeadMintRejectionCode::SignerDoesNotMatchEnrollment,
                "the live signing seed does not equal the admitted receiver enrollment",
            ));
        }`,
    replacement: "",
    expectedFailure:
      "store_replay_head_mint_refuses_a_signer_other_than_the_enrolled_receiver",
  },
  {
    label: "skip enrollment digest and receipt equality with replay",
    pattern: `        if observed_enrollment.receipt != enrollment_receipt
            || observed_enrollment_bytes != enrollment_bytes
            || text(&observed_enrollment.value, "recordKind").ok()
                != Some(AuthorityRecordKind::ReceiverEnrollment.wire_name())
        {
            return Err(store_replay_head_mint_rejection(
                StoreReplayHeadMintRejectionCode::EnrollmentBindingMismatch,
                "enrollment digest or receipt differs from the completed authority replay",
            ));
        }`,
    replacement: "",
    expectedFailure:
      "store_replay_head_mint_refuses_enrollment_digest_and_receipt_mismatches",
  },
  {
    label: "write replayCompleted false into minted payload",
    pattern: `            "replayCompleted": true,`,
    replacement: `            "replayCompleted": false,`,
    expectedFailure: roundTrip,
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
    .filter((name) => name.length > 0);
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
      "store_replay_head",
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

const originalBytes = await Bun.file(authorityPath).bytes();
const originalText = new TextDecoder().decode(originalBytes);
const baseline = runTests();
if (!baseline.success || baseline.failed.length !== 0 || baseline.passed.length < 8) {
  throw new Error(
    `Store replay head mint mutation baseline is not green\n${baseline.output}`,
  );
}

const filter = process.env.STORE_REPLAY_HEAD_MINT_MUTATION_FILTER;
const selected =
  filter === undefined
    ? mutations
    : mutations.filter((mutation) => mutation.label.includes(filter));
if (selected.length === 0) {
  throw new Error(`mutation filter matched no mutation: ${filter}`);
}

let restored = false;
try {
  for (const [index, configured] of selected.entries()) {
    const mutation =
      process.env.STORE_REPLAY_HEAD_MINT_MUTATION_PATTERN_MISS === "1" && index === 0
        ? { ...configured, pattern: `${configured.pattern} pattern-miss` }
        : process.env.STORE_REPLAY_HEAD_MINT_MUTATION_COMPILE_FAILURE === "1" &&
            index === 0
          ? {
              ...configured,
              replacement: `        // ${["NON-VACUITY", "BREAK"].join(" ")}\n        let compile_failure: MissingStoreReplayMintType = ();`,
            }
          : configured;
    const expectedMatches = mutation.expectedMatches ?? 1;
    const matchCount = occurrences(originalText, mutation.pattern);
    if (matchCount !== expectedMatches) {
      console.error(
        `${mutation.label}: expected exactly ${expectedMatches} mutation pattern(s), found ${matchCount}; byte delta -0/+0`,
      );
      process.exitCode = 3;
      break;
    }
    const mutatedText = originalText.split(mutation.pattern).join(mutation.replacement);
    const mutatedBytes = new TextEncoder().encode(mutatedText);
    const delta = byteDelta(originalBytes, mutatedBytes);
    console.log(`${mutation.label}: byte delta -${delta.removed}/+${delta.added}`);
    await Bun.write(authorityPath, mutatedBytes);

    const result = runTests();
    if (!result.success && result.failed.length === 0) {
      throw new Error(
        `${mutation.label}: mutation did not compile (cargo exit ${result.exitCode}); compile failure is not a red test\n${result.output}`,
      );
    }
    if (result.success || !result.failed.includes(mutation.expectedFailure)) {
      throw new Error(
        `${mutation.label}: expected red test ${mutation.expectedFailure}\n${result.output}`,
      );
    }
    console.log(`${mutation.label}: red ${result.failed.join(", ")}`);
    await Bun.write(authorityPath, originalBytes);
  }
} finally {
  await Bun.write(authorityPath, originalBytes);
  const restoredBytes = await Bun.file(authorityPath).bytes();
  restored =
    restoredBytes.length === originalBytes.length &&
    restoredBytes.every((byte, index) => byte === originalBytes[index]);
  console.log(`source restored byte-identical: ${restored}`);
}
if (!restored) throw new Error("mutation harness did not restore source bytes");
