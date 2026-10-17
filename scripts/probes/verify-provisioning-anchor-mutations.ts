import { authorityProbeSources } from "./authority-probe-sources.js";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = join(fileURLToPath(new URL(".", import.meta.url)), "../..");
const sourceFiles = authorityProbeSources(repositoryRoot);
const originalBytes = await sourceFiles.bytes();
const originalText = new TextDecoder().decode(originalBytes);

interface Mutation {
  readonly label: string;
  readonly direction:
    | "rejection-check deletion"
    | "structural boundary breach"
    | "constant accept"
    | "constant reject";
  readonly pattern: string;
  readonly replacement: string;
  readonly expectedSoleFailure?: string;
}

const verdictBody = `        match verify_provisioning_anchor_convergence(local_anchor, authority_bytes) {
            Ok(_) => ProvisioningAnchorVerdict::Accepted,
            Err(error) => ProvisioningAnchorVerdict::Rejected(error.code),
        }`;

const mutations: readonly Mutation[] = [
  {
    label: "add promotion input to zero-input root reader",
    direction: "structural boundary breach",
    pattern: `fn read_local_provisioning_anchor_before_promotion()
-> Result<VerifiedLocalProvisioningAnchor, ProvisioningAnchorRejection> {`,
    replacement: `fn read_local_provisioning_anchor_before_promotion(
    _promotion_input: Option<&[u8]>,
) -> Result<VerifiedLocalProvisioningAnchor, ProvisioningAnchorRejection> {`,
    expectedSoleFailure:
      "provisioning_anchor_falsification_root_reader_accepts_no_promotion_input",
  },
  {
    label: "delete fixed-path guard",
    direction: "rejection-check deletion",
    pattern: "    if path != Path::new(LOCAL_PROVISIONING_ANCHOR_PATH) {",
    replacement: "    if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_alternate_path",
  },
  {
    label: "delete O_NOFOLLOW open flag",
    direction: "rejection-check deletion",
    pattern: `        libc::open(
            path_bytes.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )`,
    replacement: `        libc::open(
            path_bytes.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )`,
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_symlink_without_following",
  },
  {
    label: "delete O_RDONLY descriptor guard",
    direction: "rejection-check deletion",
    pattern:
      "    if status_flags & libc::O_ACCMODE != libc::O_RDONLY {",
    replacement: "    if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_descriptor_not_read_only",
  },
  {
    label: "delete O_CLOEXEC descriptor guard",
    direction: "rejection-check deletion",
    pattern: "    if descriptor_flags & libc::FD_CLOEXEC == 0 {",
    replacement: "    if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_descriptor_without_cloexec",
  },
  {
    label: "delete root-owner guard",
    direction: "rejection-check deletion",
    pattern: "    if (metadata.uid, metadata.gid) != required_owner {",
    replacement: "    if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_non_root_owner",
  },
  {
    label: "delete regular-file guard",
    direction: "rejection-check deletion",
    pattern: "    if metadata.node_type != u32::from(libc::S_IFREG) {",
    replacement: "    if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_non_regular_file",
  },
  {
    label: "delete exact-0444 guard",
    direction: "rejection-check deletion",
    pattern: "    if metadata.permissions != 0o444 {",
    replacement: "    if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_mode_other_than_0444",
  },
  {
    label: "delete no-special-bits guard",
    direction: "rejection-check deletion",
    pattern: "    if metadata.special_bits != 0 {",
    replacement: "    if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_special_mode_bits",
  },
  {
    label: "delete nlink-one guard",
    direction: "rejection-check deletion",
    pattern: "    if metadata.nlink != 1 {",
    replacement: "    if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_link_count_other_than_one",
  },
  {
    label: "delete 8-KiB metadata cap",
    direction: "rejection-check deletion",
    pattern:
      "    if metadata.size > MAX_LOCAL_PROVISIONING_ANCHOR_BYTES as u64 {",
    replacement: "    if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_more_than_eight_kibibytes",
  },
  {
    label: "delete metadata-stability guard",
    direction: "rejection-check deletion",
    pattern: "    if before != after {",
    replacement: "    if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_metadata_drift_across_read",
  },
  {
    label: "delete byte-stability guard",
    direction: "rejection-check deletion",
    pattern: "    if first_read != second_read {",
    replacement: "    if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_byte_drift_across_read",
  },
  {
    label: "delete duplicate-key fatal verdict",
    direction: "rejection-check deletion",
    pattern: `                BootstrapV2ParityErrorCode::DuplicateJsonKey => {
                    ProvisioningAnchorRejectionCode::DuplicateJsonKey
                }`,
    replacement: `                BootstrapV2ParityErrorCode::DuplicateJsonKey => {
                    let _ = ProvisioningAnchorRejectionCode::DuplicateJsonKey;
                    return Ok(Value::Null);
                }`,
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_duplicate_json_keys",
  },
  {
    label: "delete lone-surrogate fatal verdict",
    direction: "rejection-check deletion",
    pattern: `                BootstrapV2ParityErrorCode::JsonForbiddenLoneSurrogate => {
                    ProvisioningAnchorRejectionCode::LoneSurrogate
                }`,
    replacement: `                BootstrapV2ParityErrorCode::JsonForbiddenLoneSurrogate => {
                    let _ = ProvisioningAnchorRejectionCode::LoneSurrogate;
                    return Ok(Value::Null);
                }`,
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_lone_surrogate",
  },
  {
    label: "delete CanonicalJsonV2 byte-equality guard",
    direction: "rejection-check deletion",
    pattern: "            if canonical_bytes != bytes {",
    replacement: "            if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_noncanonical_json_bytes",
  },
  {
    label: "delete closed local-anchor schema guard",
    direction: "rejection-check deletion",
    pattern: `    assert_closed_provisioning_schema(
        value,
        HOST_PROMOTION_PROVISIONING_ANCHOR_SCHEMA,
        ProvisioningAnchorRejectionCode::SchemaViolation,
        "local provisioning anchor",
    )?;`,
    replacement: "    let _ = value;",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_second_raw_public_key_encoding",
  },
  {
    label: "delete HostPromotionProvisioner role guard",
    direction: "rejection-check deletion",
    pattern: `    if role != "HostPromotionProvisioner" {`,
    replacement: "    if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_wrong_provisioner_role",
  },
  {
    label: "delete Ed25519 algorithm guard",
    direction: "rejection-check deletion",
    pattern: `    if algorithm != "Ed25519" {`,
    replacement: "    if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_non_ed25519_algorithm",
  },
  {
    label: "delete provisioner key-ID guard",
    direction: "rejection-check deletion",
    pattern: "    if key_id.is_empty() {",
    replacement: "    if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_empty_provisioner_key_id",
  },
  {
    label: "delete canonical Ed25519 SPKI guard",
    direction: "rejection-check deletion",
    pattern: `        .strip_prefix(SPKI_PREFIX)
        .and_then(|bytes| bytes.try_into().ok())`,
    replacement: `        .strip_prefix(SPKI_PREFIX)
        .or_else(|| Some(spki_der.as_slice()))
        .and_then(|bytes| bytes.try_into().ok())`,
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_noncanonical_ed25519_spki",
  },
  {
    label: "delete SPKI digest guard",
    direction: "rejection-check deletion",
    pattern: "    if digest(&spki_der) != spki_sha256 {",
    replacement: "    if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_spki_digest_mismatch",
  },
  {
    label: "delete provisioner-key domain-digest guard",
    direction: "rejection-check deletion",
    pattern: `    if value.get("provisionerKeyDigest").and_then(Value::as_str)
        != Some(expected_key_digest.as_str())
    {`,
    replacement: "    if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_provisioner_key_digest_mismatch",
  },
  {
    label: "delete anchor domain-digest guard",
    direction: "rejection-check deletion",
    pattern: `    if value
        .get("hostPromotionProvisioningAnchorSha256")
        .and_then(Value::as_str)
        != Some(expected_anchor_digest.as_str())
    {`,
    replacement: "    if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_anchor_domain_digest_mismatch",
  },
  {
    label: "delete caller-keyring guard",
    direction: "rejection-check deletion",
    pattern: `    if authority_object.contains_key("callerKeyring") {`,
    replacement: "    if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_caller_supplied_keyring",
  },
  {
    label: "delete complete-anchor-not-digest guard",
    direction: "rejection-check deletion",
    pattern: `    if !authority_object
        .get("provisioningAnchor")
        .is_some_and(Value::is_object)
    {`,
    replacement: "    if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_digest_only_anchor",
  },
  {
    label: "delete second-full-anchor guard",
    direction: "rejection-check deletion",
    pattern: `    if authority_object.contains_key("secondProvisioningAnchor")
        || authority_object.contains_key("provisioningAnchors")
    {`,
    replacement: "    if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_second_full_anchor",
  },
  {
    label: "delete closed HostPromotionAuthority schema guard",
    direction: "rejection-check deletion",
    pattern: `    assert_closed_provisioning_schema(
        &authority,
        HOST_PROMOTION_AUTHORITY_SCHEMA,
        ProvisioningAnchorRejectionCode::AuthoritySchemaViolation,
        "HostPromotionAuthority",
    )?;`,
    replacement: "    let _ = &authority;",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_unknown_authority_shape",
  },
  {
    label: "delete CanonicalBytesV2 wrapper guard",
    direction: "rejection-check deletion",
    pattern: `    if BASE64.encode(&transmitted_anchor) != encoded
        || transmitted_anchor.len() > MAX_LOCAL_PROVISIONING_ANCHOR_BYTES
        || u64::try_from(transmitted_anchor.len()).ok() != Some(wrapper_length)
        || digest(&transmitted_anchor) != wrapper_sha256
    {`,
    replacement: "    if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_authority_anchor_wrapper_drift",
  },
  {
    label: "delete independent-source byte-identity comparison",
    direction: "rejection-check deletion",
    pattern: "    if transmitted_anchor != local_anchor.descriptor.bytes {",
    replacement: "    if false {",
    expectedSoleFailure:
      "provisioning_anchor_falsification_rejects_alternate_spki_by_byte_identity",
  },
  {
    label: "constant accept verdict",
    direction: "constant accept",
    pattern: verdictBody,
    replacement: `        let _ = (local_anchor, authority_bytes);
        ProvisioningAnchorVerdict::Accepted`,
  },
  {
    label: "constant reject verdict",
    direction: "constant reject",
    pattern: verdictBody,
    replacement: `        let _ = (local_anchor, authority_bytes);
        ProvisioningAnchorVerdict::Rejected(
            ProvisioningAnchorRejectionCode::AuthorityAnchorBytesMismatch,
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
  return [...output.matchAll(expression)].map((match) =>
    shortTestName(match[1] ?? ""),
  );
}

function runAnchorTests(): {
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
      "provisioning_anchor_",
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

const baseline = runAnchorTests();
if (!baseline.success || baseline.failed.length !== 0) {
  throw new Error(`provisioning-anchor baseline is not green\n${baseline.output}`);
}
const baselineTests = baseline.passed;
if (baselineTests.length < 30) {
  throw new Error(
    `provisioning-anchor baseline discovered only ${baselineTests.length} tests`,
  );
}

const filter = process.env.PROVISIONING_ANCHOR_MUTATION_FILTER;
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
      process.env.PROVISIONING_ANCHOR_MUTATION_PATTERN_MISS === "1" &&
      index === 0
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
    await sourceFiles.write(mutatedBytes);

    const result = runAnchorTests();
    if (result.success || result.failed.length === 0) {
      throw new Error(
        `${mutation.label}: mutation produced no named red test\n${result.output}`,
      );
    }
    const survivors = baselineTests.filter((name) => result.passed.includes(name));
    if (mutation.expectedSoleFailure !== undefined) {
      if (
        result.failed.length !== 1 ||
        result.failed[0] !== mutation.expectedSoleFailure
      ) {
        throw new Error(
          `${mutation.label}: expected only ${mutation.expectedSoleFailure} red; observed ${result.failed.join(", ")}`,
        );
      }
      const expectedSurvivors = baselineTests.filter(
        (name) => name !== mutation.expectedSoleFailure,
      );
      const missingGreen = expectedSurvivors.filter(
        (name) => !survivors.includes(name),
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
    await sourceFiles.write(originalBytes);
  }
} finally {
  await sourceFiles.write(originalBytes);
  const restoredBytes = await sourceFiles.bytes();
  restored =
    restoredBytes.length === originalBytes.length &&
    restoredBytes.every((byte, index) => byte === originalBytes[index]);
  console.log(`source restored byte-identical: ${restored}`);
}

if (!restored) throw new Error("mutation harness did not restore source bytes");
console.log(`mutation rows completed: ${tableRows.length}`);
