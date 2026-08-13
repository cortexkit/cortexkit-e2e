import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = join(fileURLToPath(new URL(".", import.meta.url)), "../..");
const sourcePath = join(
  repositoryRoot,
  "native/chaos-wire/src/aimock_v3_authority.rs",
);
const originalBytes = await Bun.file(sourcePath).bytes();
const originalText = new TextDecoder().decode(originalBytes);

interface Replacement {
  readonly pattern: string;
  readonly replacement: string;
}

interface Mutation {
  readonly label: string;
  readonly direction:
    | "bundle rejection-check deletion"
    | "fence rejection-check deletion"
    | "admission replay pointer substitution"
    | "constant accept"
    | "constant reject";
  readonly replacements: readonly Replacement[];
  readonly expectedSoleFailure?: string;
}

const verdictBody = `            match self.verify() {
                Ok(_) => PreMarkerAuthorityTestVerdict::Accepted,
                Err(PreMarkerAuthorityVerificationRejection::Bundle(error)) => {
                    PreMarkerAuthorityTestVerdict::BundleRejected(error.code)
                }
                Err(PreMarkerAuthorityVerificationRejection::Fence(error)) => {
                    PreMarkerAuthorityTestVerdict::FenceRejected(error.code)
                }
                Err(PreMarkerAuthorityVerificationRejection::HostPromotionAuthority(_)) => {
                    PreMarkerAuthorityTestVerdict::HostAuthorityRejected
                }
                Err(PreMarkerAuthorityVerificationRejection::HostPromotionLedgerAcquisition(_)) => {
                    PreMarkerAuthorityTestVerdict::LedgerAcquisitionRejected
                }
                Err(PreMarkerAuthorityVerificationRejection::ActiveCampaignMarker(_)) => {
                    PreMarkerAuthorityTestVerdict::MarkerRejected
                }
            }`;

const one = (
  label: string,
  direction: Mutation["direction"],
  pattern: string,
  replacement: string,
  expectedSoleFailure: string,
): Mutation => ({
  label,
  direction,
  replacements: [{ pattern, replacement }],
  expectedSoleFailure,
});

const mutations: readonly Mutation[] = [
  one(
    "delete exact epoch-frame binding guard",
    "bundle rejection-check deletion",
    `        if frame.frame_kind != "PreMarkerAuthorityBundle"
            || frame.registration_id != "schema.pre-marker-authority-bundle"
            || frame.schema_id != "chaos.pre-marker-authority-bundle/v2"
            || frame.encoding != "CanonicalJson"
        {`,
    "        if false {",
    "pre_marker_authority_falsification_rejects_wrong_frame_binding",
  ),
  one(
    "delete decoded 1 MiB cap guard",
    "bundle rejection-check deletion",
    `        if bytes.is_empty() || bytes.len() > MAX_PRE_MARKER_AUTHORITY_BUNDLE_BYTES {`,
    "        if false {",
    "pre_marker_authority_falsification_rejects_decoded_payload_over_one_mibibyte",
  ),
  one(
    "delete CanonicalJson byte-equality guard",
    "bundle rejection-check deletion",
    `                if canonical_bytes != bytes {
                    return Err(bundle_rejection(
                        PreMarkerAuthorityBundleRejectionCode::CanonicalJsonMismatch,`,
    `                if false {
                    return Err(bundle_rejection(
                        PreMarkerAuthorityBundleRejectionCode::CanonicalJsonMismatch,`,
    "pre_marker_authority_falsification_rejects_noncanonical_bundle_json",
  ),
  one(
    "delete exact schemaVersion guard",
    "bundle rejection-check deletion",
    `        if bundle.get("schemaVersion").and_then(Value::as_str)
            != Some("chaos.pre-marker-authority-bundle/v2")
        {`,
    "        if false {",
    "pre_marker_authority_falsification_rejects_wrong_schema_version",
  ),
  one(
    "delete exact tag guard",
    "bundle rejection-check deletion",
    `        if bundle.get("tag").and_then(Value::as_str) != Some("PreMarkerAuthorityBundle") {`,
    "        if false {",
    "pre_marker_authority_falsification_rejects_wrong_tag",
  ),
  one(
    "delete closed bundle-schema validation",
    "bundle rejection-check deletion",
    `        assert_closed_schema(
            &bundle,
            PRE_MARKER_AUTHORITY_BUNDLE_SCHEMA,
            PreMarkerAuthorityBundleRejectionCode::SchemaViolation,
            "PreMarkerAuthorityBundle",
        )
        .map_err(PreMarkerAuthorityVerificationRejection::Bundle)?;`,
    "        let _closed_bundle_schema_deleted = &bundle;",
    "pre_marker_authority_falsification_rejects_open_bundle_schema",
  ),
  one(
    "delete independent local-marker digest join",
    "bundle rejection-check deletion",
    `        if bundle.get("activeMarkerDigest").and_then(Value::as_str)
            != Some(local_marker.active_marker_digest.as_str())
        {`,
    "        if false {",
    "pre_marker_authority_falsification_rejects_local_marker_digest_mismatch",
  ),
  one(
    "delete CanonicalBytes length and digest join",
    "bundle rejection-check deletion",
    `        if wrapper.get("byteLength").and_then(Value::as_u64) != u64::try_from(bytes.len()).ok()
            || wrapper.get("sha256").and_then(Value::as_str) != Some(digest(&bytes).as_str())
        {`,
    "        if false {",
    "pre_marker_authority_falsification_rejects_host_authority_wrapper_drift",
  ),
  {
    label: "delete campaign-intent joins",
    direction: "bundle rejection-check deletion",
    expectedSoleFailure:
      "pre_marker_authority_falsification_rejects_campaign_intent_mismatch",
    replacements: [
      {
        pattern: `        if bundle
            .get("campaignPromotionIntentSha256")
            .and_then(Value::as_str)
            != host_authority_bytes
                .value
                .get("campaignPromotionIntentSha256")
                .and_then(Value::as_str)
        {`,
        replacement: "        if false {",
      },
      {
        pattern: `            if parsed
                .signed_recipe
                .get("campaignPromotionIntentSha256")
                .and_then(Value::as_str)
                != bundle
                    .get("campaignPromotionIntentSha256")
                    .and_then(Value::as_str)
            {`,
        replacement: "            if false {",
      },
    ],
  },
  {
    label: "delete admission-record kind restrictions",
    direction: "bundle rejection-check deletion",
    expectedSoleFailure:
      "pre_marker_authority_falsification_rejects_record_kind_substitution",
    replacements: [
      {
        pattern: `        if record.value.get("recordKind").and_then(Value::as_str) != Some(expected_kind) {`,
        replacement: "        if false {",
      },
      {
        pattern: `        if signed_frame.value.get("recordKind").and_then(Value::as_str) != Some(expected_kind) {`,
        replacement: "        if false {",
      },
    ],
  },
  one(
    "delete exact position-vector join",
    "bundle rejection-check deletion",
    `        if position_vector.len() != parsed_records.len()
            || position_vector
                .iter()
                .zip(&parsed_records)
                .any(|(entry, record)| entry.get("position") != Some(&record.reference.position))
        {`,
    "        if false {",
    "pre_marker_authority_falsification_rejects_position_vector_drift",
  ),
  one(
    "delete local-marker position join",
    "bundle rejection-check deletion",
    `        if parsed_records[1..]
            .iter()
            .map(|record| &record.reference.position)
            .ne(marker_positions.iter())
        {`,
    "        if false {",
    "pre_marker_authority_falsification_rejects_marker_position_mismatch",
  ),
  one(
    "delete common authority source-file-term join",
    "bundle rejection-check deletion",
    `        if first_scope.0 != "chaos-admission-authority"
            || scopes.iter().any(|scope| {
                scope.0 != first_scope.0 || scope.1 != first_scope.1 || scope.2 != first_scope.2
            })
        {`,
    "        if false {",
    "pre_marker_authority_falsification_rejects_authority_scope_drift",
  ),
  one(
    "delete strict seven-record ordering guard",
    "bundle rejection-check deletion",
    `        if scopes
            .windows(2)
            .any(|pair| pair[0].3 >= pair[1].3 || pair[0].4 >= pair[1].4)
        {`,
    "        if false {",
    "pre_marker_authority_falsification_rejects_record_position_reordering",
  ),
  one(
    "delete declared-lifecycle and admission-head join",
    "bundle rejection-check deletion",
    `        if entries.is_none_or(|entries| {
            entries.len() != 1
                || entries[0].get("state").and_then(Value::as_str) != Some("Declared")
                || entries[0].get("eadEvidenceSha256") != Some(&Value::Null)
                || entries[0].get("position") != Some(&campaign_declared.position)
        }) || lifecycle.value.get("admissionHeadSha256")
            != campaign_declared.head.get("headSha256")
            || marker_value
                .get("admissionPosition")
                .and_then(|position| position.get("recordSha256"))
                != campaign_declared.head.get("headSha256")
        {`,
    "        if false {",
    "pre_marker_authority_falsification_rejects_declared_lifecycle_drift",
  ),
  one(
    "delete bundle trailing-digest guard",
    "bundle rejection-check deletion",
    `        if bundle
            .get("preMarkerAuthorityBundleSha256")
            .and_then(Value::as_str)
            != Some(expected_bundle_digest.as_str())
        {`,
    "        if false {",
    "pre_marker_authority_falsification_rejects_bundle_digest_drift",
  ),
  one(
    "delete fence recipe-digest guard",
    "fence rejection-check deletion",
    `        if recipe
            .get("fenceAcquisitionRecipeSha256")
            .and_then(Value::as_str)
            != Some(expected_recipe_digest.as_str())
        {`,
    "        if false {",
    "pre_marker_authority_falsification_rejects_fence_recipe_digest_drift",
  ),
  one(
    "delete AdmissionAuthority holder-role guard",
    "fence rejection-check deletion",
    `        if holder.get("role").and_then(Value::as_str) != Some("AdmissionAuthority") {`,
    "        if false {",
    "pre_marker_authority_falsification_rejects_fence_holder_role_substitution",
  ),
  one(
    "delete AdmissionAuthority holder-key-role guard",
    "fence rejection-check deletion",
    `        if holder_key.get("role").and_then(Value::as_str) != Some("AdmissionAuthority") {`,
    "        if false {",
    "pre_marker_authority_falsification_rejects_fence_holder_key_role_substitution",
  ),
  one(
    "delete fence-to-HostPromotionAuthority join",
    "fence rejection-check deletion",
    `        if host_authority_value.get("admissionAuthority") != Some(holder)
            || host_authority_value.get("admissionAuthorityKey") != Some(holder_key)
            || recipe
                .get("hostPromotionAuthoritySha256")
                .and_then(Value::as_str)
                != Some(host_authority.authority_digest.as_str())
            || recipe.get("campaignPromotionIntentSha256")
                != host_authority_value.get("campaignPromotionIntentSha256")
        {`,
    "        if false {",
    "pre_marker_authority_falsification_rejects_fence_authority_join_drift",
  ),
  one(
    "delete live fence-validity guard",
    "fence rejection-check deletion",
    `        if not_before_boottime >= expires_at_boottime
            || now < not_before_boottime
            || now >= expires_at_boottime
            || parsed.reference.receipt.get("executorTerm")
                != parsed.reference.head.get("executorTerm")
        {`,
    "        if false {",
    "pre_marker_authority_falsification_rejects_expired_fence_validity",
  ),
  one(
    "delete ordered two-signature guard",
    "fence rejection-check deletion",
    `        if signatures.len() != 2
            || signatures[0].get("role").and_then(Value::as_str) != Some("Runner")
            || signatures[1].get("role").and_then(Value::as_str) != Some("HostWitness")
        {`,
    "        if false {",
    "pre_marker_authority_falsification_rejects_fence_signature_set_drift",
  ),
  one(
    "delete enrolled signature-key provenance guard",
    "fence rejection-check deletion",
    `        if signatures
            .iter()
            .zip(keys)
            .any(|(signature, key)| !authority_signature_joins_enrolled_key(signature, key))
        {`,
    "        if false {",
    "pre_marker_authority_falsification_rejects_unenrolled_fence_signature_key",
  ),
  one(
    "delete fence signature cryptographic guard",
    "fence rejection-check deletion",
    `            verify_subject_signature_crypto(signature, key, &preimage).map_err(|error| {
                fence_rejection(
                    VerifiedFenceRejectionCode::SignatureInvalid,
                    format!(
                        "FenceAcquisition signature does not verify: {}",
                        error.detail
                    ),
                )
            })?;`,
    "            let _signature_crypto_guard_deleted = (signature, key, preimage);",
    "pre_marker_authority_falsification_rejects_invalid_fence_signature",
  ),
  one(
    "substitute another replay-retained admission pointer",
    "admission replay pointer substitution",
    "            resolve_admission_record(&pointer, replay)",
    `            let (record_sha256, retained) = replay
                .retained_records_by_sha256
                .iter()
                .next()
                .and_then(|(digest, records)| records.first().map(|record| (digest, record)))
                .expect("mutant requires one retained record");
            resolve_admission_record(
                &AdmissionRecordPointerV2 {
                    record_sha256: hex::decode(record_sha256)
                        .ok()
                        .and_then(|bytes| bytes.try_into().ok())
                        .map(Sha256)
                        .expect("mutant retained record digest"),
                    receipt: retained.receipt.clone(),
                    head: retained.head.clone(),
                    position: retained.position.clone(),
                },
                replay,
            )`,
    "pre_marker_authority_falsification_campaign_declared_replay_resolution_rejects_missing_record",
  ),
  {
    label: "constant accept verdict",
    direction: "constant accept",
    replacements: [
      {
        pattern: verdictBody,
        replacement: "            PreMarkerAuthorityTestVerdict::Accepted",
      },
    ],
  },
  {
    label: "constant reject verdict",
    direction: "constant reject",
    replacements: [
      {
        pattern: verdictBody,
        replacement: `            PreMarkerAuthorityTestVerdict::BundleRejected(
                PreMarkerAuthorityBundleRejectionCode::BundleDigestMismatch,
            )`,
      },
    ],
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
    .filter((name) => name.startsWith("pre_marker_authority_falsification_"));
}

function runMatrixTests(): {
  readonly success: boolean;
  readonly passed: string[];
  readonly failed: string[];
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
      "pre_marker_authority_falsification_",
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
    exitCode: child.exitCode,
    passed: resultNames(output, "ok"),
    failed: resultNames(output, "FAILED"),
    output,
  };
}

const baseline = runMatrixTests();
if (baseline.exitCode !== 0 || !baseline.success || baseline.failed.length !== 0) {
  throw new Error(`PreMarker authority baseline is not green\n${baseline.output}`);
}
const baselineTests = baseline.passed;
if (baselineTests.length !== 27) {
  throw new Error(
    `PreMarker authority baseline discovered ${baselineTests.length} tests, expected 27`,
  );
}

const filter = process.env.PRE_MARKER_AUTHORITY_MUTATION_FILTER;
const selectedMutations =
  filter === undefined
    ? mutations
    : mutations.filter((mutation) => mutation.label.includes(filter));
if (selectedMutations.length === 0) {
  throw new Error(`mutation filter matched no mutation: ${filter}`);
}

class MutationPatternMiss extends Error {}

let restored = false;
let patternMiss: MutationPatternMiss | undefined;
const tableRows: string[] = [];
console.log("| Direction | Mutation | Red tests | Green tests / named survivors |");
console.log("| --- | --- | --- | --- |");
try {
  for (const [index, configuredMutation] of selectedMutations.entries()) {
    const mutation =
      process.env.PRE_MARKER_AUTHORITY_MUTATION_PATTERN_MISS === "1" && index === 0
        ? {
            ...configuredMutation,
            replacements: configuredMutation.replacements.map((replacement, replacementIndex) =>
              replacementIndex === 0
                ? { ...replacement, pattern: `${replacement.pattern} pattern-miss` }
                : replacement,
            ),
          }
        : process.env.PRE_MARKER_AUTHORITY_MUTATION_COMPILE_FAILURE === "1" && index === 0
          ? {
              ...configuredMutation,
              replacements: configuredMutation.replacements.map((replacement, replacementIndex) =>
                replacementIndex === 0
                  ? {
                      ...replacement,
                      replacement: `${replacement.replacement}\n${["NON-VACUITY", "BREAK"].join(" ")}`,
                    }
                  : replacement,
              ),
            }
          : configuredMutation;
    let mutationText = originalText;
    for (const replacement of mutation.replacements) {
      const matchCount = occurrences(mutationText, replacement.pattern);
      if (matchCount !== 1) {
        throw new MutationPatternMiss(
          `${mutation.label}: expected exactly one mutation pattern, found ${matchCount}; byte delta -0/+0`,
        );
      }
      mutationText = mutationText.replace(replacement.pattern, replacement.replacement);
    }
    const mutatedBytes = new TextEncoder().encode(mutationText);
    const delta = byteDelta(originalBytes, mutatedBytes);
    console.log(`${mutation.label}: byte delta -${delta.removed}/+${delta.added}`);
    await Bun.write(sourcePath, mutatedBytes);

    const result = runMatrixTests();
    if (result.exitCode === 0 || result.success) {
      throw new Error(
        `${mutation.label}: mutation command stayed green with exit code ${result.exitCode}\n${result.output}`,
      );
    }
    if (result.failed.length === 0) {
      throw new Error(
        `${mutation.label}: mutation command exited ${result.exitCode} without a named red test (compile or harness failure)\n${result.output}`,
      );
    }
    const survivors = baselineTests.filter((name) => result.passed.includes(name));
    if (mutation.expectedSoleFailure !== undefined) {
      if (
        result.failed.length !== 1 ||
        result.failed[0] !== mutation.expectedSoleFailure
      ) {
        throw new Error(
          `${mutation.label}: expected only ${mutation.expectedSoleFailure} red; observed ${result.failed.join(", ")}\n${result.output}`,
        );
      }
      const missingGreen = baselineTests.filter(
        (name) =>
          name !== mutation.expectedSoleFailure && !survivors.includes(name),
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
} catch (error) {
  if (error instanceof MutationPatternMiss) patternMiss = error;
  else throw error;
} finally {
  await Bun.write(sourcePath, originalBytes);
  const restoredBytes = await Bun.file(sourcePath).bytes();
  restored =
    restoredBytes.length === originalBytes.length &&
    restoredBytes.every((byte, index) => byte === originalBytes[index]);
  console.log(`source restored byte-identical: ${restored}`);
}

if (!restored) throw new Error("mutation harness did not restore source bytes");
if (patternMiss !== undefined) {
  console.error(patternMiss.message);
  process.exit(3);
}
console.log(`mutation rows completed: ${tableRows.length}`);
