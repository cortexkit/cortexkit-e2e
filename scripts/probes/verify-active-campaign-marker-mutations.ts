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

const verdictBody = `        match result {
            Ok(_) => ActiveCampaignMarkerVerdict::Accepted,
            Err(error) => ActiveCampaignMarkerVerdict::Rejected(error.code),
        }`;

const mutations: readonly Mutation[] = [
  {
    label: "add promotion input to zero-input marker reader",
    direction: "structural boundary breach",
    pattern: `fn read_local_active_campaign_marker_before_bootstrap()
-> Result<VerifiedLocalActiveCampaignMarker, ActiveCampaignMarkerRejection> {`,
    replacement: `fn read_local_active_campaign_marker_before_bootstrap(
    _promotion_input: Option<&[u8]>,
) -> Result<VerifiedLocalActiveCampaignMarker, ActiveCampaignMarkerRejection> {`,
    expectedSoleFailure:
      "active_campaign_marker_falsification_root_reader_accepts_no_input",
  },
  {
    label: "substitute the fixed active-campaign path",
    direction: "structural boundary breach",
    pattern:
      'const LOCAL_ACTIVE_CAMPAIGN_MARKER_PATH: &str = "/var/lib/cortexkit-chaos/active-campaign.json";',
    replacement:
      'const LOCAL_ACTIVE_CAMPAIGN_MARKER_PATH: &str = "/tmp/active-campaign.json";',
    expectedSoleFailure:
      "active_campaign_marker_falsification_binds_fixed_path_root_owner_and_one_mib_cap",
  },
  {
    label: "weaken the active-campaign cap to 2 MiB",
    direction: "structural boundary breach",
    pattern:
      "const MAX_LOCAL_ACTIVE_CAMPAIGN_MARKER_BYTES: usize = 1024 * 1024;",
    replacement:
      "const MAX_LOCAL_ACTIVE_CAMPAIGN_MARKER_BYTES: usize = 2 * 1024 * 1024;",
    expectedSoleFailure:
      "active_campaign_marker_falsification_binds_fixed_path_root_owner_and_one_mib_cap",
  },
  {
    label: "substitute the production root owner",
    direction: "structural boundary breach",
    pattern: "    verify_opened_local_active_campaign_marker(file, (0, 0))",
    replacement: "    verify_opened_local_active_campaign_marker(file, (1, 1))",
    expectedSoleFailure:
      "active_campaign_marker_falsification_binds_fixed_path_root_owner_and_one_mib_cap",
  },
  {
    label: "add a second descriptor content read",
    direction: "structural boundary breach",
    pattern: `    let exact_fixed_bytes = read_active_campaign_marker_descriptor_bytes(&mut file)?;
    let after = ActiveCampaignMarkerMetadata::from_file(&file)?;`,
    replacement: `    let exact_fixed_bytes = read_active_campaign_marker_descriptor_bytes(&mut file)?;
    let _second_read = read_active_campaign_marker_descriptor_bytes(&mut file)?;
    let after = ActiveCampaignMarkerMetadata::from_file(&file)?;`,
    expectedSoleFailure:
      "active_campaign_marker_falsification_opens_and_reads_one_descriptor_once",
  },
  {
    label: "delete fixed active-campaign path guard",
    direction: "rejection-check deletion",
    pattern: "    if path != Path::new(LOCAL_ACTIVE_CAMPAIGN_MARKER_PATH) {",
    replacement: "    if false {",
    expectedSoleFailure:
      "active_campaign_marker_falsification_rejects_alternate_path",
  },
  {
    label: "delete active-campaign O_NOFOLLOW open flag",
    direction: "rejection-check deletion",
    pattern: `fn open_active_campaign_marker_descriptor(
    path: &Path,
) -> Result<File, ActiveCampaignMarkerRejection> {
    let path_bytes = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::OpenFailed,
            "local active-campaign marker path contains NUL",
        )
    })?;
    let descriptor = unsafe {
        libc::open(
            path_bytes.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )`,
    replacement: `fn open_active_campaign_marker_descriptor(
    path: &Path,
) -> Result<File, ActiveCampaignMarkerRejection> {
    let path_bytes = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::OpenFailed,
            "local active-campaign marker path contains NUL",
        )
    })?;
    let descriptor = unsafe {
        libc::open(
            path_bytes.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )`,
    expectedSoleFailure:
      "active_campaign_marker_falsification_rejects_symlink_without_following",
  },
  {
    label: "delete active-campaign O_RDONLY descriptor guard",
    direction: "rejection-check deletion",
    pattern: `    if status_flags & libc::O_ACCMODE != libc::O_RDONLY {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::DescriptorNotReadOnly,`,
    replacement: `    if false {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::DescriptorNotReadOnly,`,
    expectedSoleFailure:
      "active_campaign_marker_falsification_rejects_descriptor_not_read_only",
  },
  {
    label: "delete active-campaign O_CLOEXEC descriptor guard",
    direction: "rejection-check deletion",
    pattern: `    if descriptor_flags & libc::FD_CLOEXEC == 0 {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::DescriptorNotCloseOnExec,`,
    replacement: `    if false {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::DescriptorNotCloseOnExec,`,
    expectedSoleFailure:
      "active_campaign_marker_falsification_rejects_descriptor_without_cloexec",
  },
  {
    label: "delete active-campaign root-owner guard",
    direction: "rejection-check deletion",
    pattern: `    if (metadata.uid, metadata.gid) != required_owner {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::OwnerMismatch,`,
    replacement: `    if false {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::OwnerMismatch,`,
    expectedSoleFailure:
      "active_campaign_marker_falsification_rejects_non_root_owner",
  },
  {
    label: "delete active-campaign regular-file guard",
    direction: "rejection-check deletion",
    pattern: `    if metadata.node_type != REGULAR_FILE_TYPE {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::RegularFileRequired,`,
    replacement: `    if false {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::RegularFileRequired,`,
    expectedSoleFailure:
      "active_campaign_marker_falsification_rejects_non_regular_file",
  },
  {
    label: "delete active-campaign exact-0444 guard",
    direction: "rejection-check deletion",
    pattern: `    if metadata.permissions != 0o444 {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::ModeMismatch,`,
    replacement: `    if false {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::ModeMismatch,`,
    expectedSoleFailure:
      "active_campaign_marker_falsification_rejects_mode_other_than_0444",
  },
  {
    label: "delete active-campaign no-special-bits guard",
    direction: "rejection-check deletion",
    pattern: `    if metadata.special_bits != 0 {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::SpecialBitsPresent,`,
    replacement: `    if false {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::SpecialBitsPresent,`,
    expectedSoleFailure:
      "active_campaign_marker_falsification_rejects_special_mode_bits",
  },
  {
    label: "delete active-campaign nlink-one guard",
    direction: "rejection-check deletion",
    pattern: `    if metadata.nlink != 1 {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::LinkCountMismatch,`,
    replacement: `    if false {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::LinkCountMismatch,`,
    expectedSoleFailure:
      "active_campaign_marker_falsification_rejects_link_count_other_than_one",
  },
  {
    label: "delete active-campaign 1-MiB metadata cap",
    direction: "rejection-check deletion",
    pattern:
      "    if metadata.size > MAX_LOCAL_ACTIVE_CAMPAIGN_MARKER_BYTES as u64 {",
    replacement: "    if false {",
    expectedSoleFailure:
      "active_campaign_marker_falsification_rejects_oversize_metadata",
  },
  {
    label: "delete active-campaign bounded-read cap",
    direction: "rejection-check deletion",
    pattern:
      "    if exact_fixed_bytes.len() > MAX_LOCAL_ACTIVE_CAMPAIGN_MARKER_BYTES {",
    replacement: "    if false {",
    expectedSoleFailure:
      "active_campaign_marker_falsification_rejects_oversize_descriptor_read",
  },
  {
    label: "delete active-campaign metadata-stability guard",
    direction: "rejection-check deletion",
    pattern: `    if before != after {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::MetadataChanged,`,
    replacement: `    if false {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::MetadataChanged,`,
    expectedSoleFailure:
      "active_campaign_marker_falsification_rejects_metadata_drift_across_read",
  },
  {
    label: "delete active-campaign duplicate-key fatal verdict",
    direction: "rejection-check deletion",
    pattern: `                BootstrapV2ParityErrorCode::DuplicateJsonKey => {
                    ActiveCampaignMarkerRejectionCode::DuplicateJsonKey
                }`,
    replacement: `                BootstrapV2ParityErrorCode::DuplicateJsonKey => {
                    let _ = ActiveCampaignMarkerRejectionCode::DuplicateJsonKey;
                    return Ok(Value::Null);
                }`,
    expectedSoleFailure:
      "active_campaign_marker_falsification_rejects_duplicate_json_keys",
  },
  {
    label: "delete active-campaign lone-surrogate fatal verdict",
    direction: "rejection-check deletion",
    pattern: `                BootstrapV2ParityErrorCode::JsonForbiddenLoneSurrogate => {
                    ActiveCampaignMarkerRejectionCode::LoneSurrogate
                }`,
    replacement: `                BootstrapV2ParityErrorCode::JsonForbiddenLoneSurrogate => {
                    let _ = ActiveCampaignMarkerRejectionCode::LoneSurrogate;
                    return Ok(Value::Null);
                }`,
    expectedSoleFailure:
      "active_campaign_marker_falsification_rejects_lone_surrogate",
  },
  {
    label: "substitute active-campaign invalid-JSON verdict",
    direction: "rejection-check deletion",
    pattern: "                _ => ActiveCampaignMarkerRejectionCode::InvalidJson,",
    replacement:
      "                _ => ActiveCampaignMarkerRejectionCode::DuplicateJsonKey,",
    expectedSoleFailure:
      "active_campaign_marker_falsification_rejects_invalid_json",
  },
  {
    label: "delete closed active-campaign schema guard",
    direction: "rejection-check deletion",
    pattern: "    assert_active_campaign_marker_schema(&value)?;",
    replacement: "    let _ = &value;",
    expectedSoleFailure:
      "active_campaign_marker_falsification_rejects_schema_violation",
  },
  {
    label: "constant accept marker verdict",
    direction: "constant accept",
    pattern: verdictBody,
    replacement: `        let _ = result;
        ActiveCampaignMarkerVerdict::Accepted`,
  },
  {
    label: "constant reject marker verdict",
    direction: "constant reject",
    pattern: verdictBody,
    replacement: `        let _ = result;
        ActiveCampaignMarkerVerdict::Rejected(
            ActiveCampaignMarkerRejectionCode::OpenFailed,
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
    shortTestName(match[1]!),
  );
}

function runMarkerTests(): {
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
      "active_campaign_marker_",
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

const baseline = runMarkerTests();
if (!baseline.success || baseline.failed.length !== 0) {
  throw new Error(`active-campaign marker baseline is not green\n${baseline.output}`);
}
const baselineTests = baseline.passed;
if (baselineTests.length !== 22) {
  throw new Error(
    `active-campaign marker baseline discovered ${baselineTests.length} tests, expected 22`,
  );
}

const filter = process.env.ACTIVE_CAMPAIGN_MARKER_MUTATION_FILTER;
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
      process.env.ACTIVE_CAMPAIGN_MARKER_MUTATION_PATTERN_MISS === "1" &&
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

    const result = runMarkerTests();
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
