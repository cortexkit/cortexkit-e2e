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
  readonly test: string;
}

const mutations: readonly Mutation[] = [
  {
    label: "restore receiver-compatible anchor signature domain",
    pattern:
      '"cortexkit-chaos-aimock-sidecar-anchor-signing-key-session-checkpoint/v2"',
    replacement: '"cortexkit-chaos-aimock-sidecar-session-checkpoint/v2"',
    test: "sidecar_session_anchor_rejects_a_well_formed_signature_from_the_old_domain",
  },
  {
    label: "remove split-delivery secret-to-public join",
    pattern: `if current_key.spki_der != spki_der
        || current_key.spki_sha256 != digest(&spki_der)
        || current_key.key_id != format!("sidecar-anchor:{}", digest(&spki_der))
    {`,
    replacement: "if false {",
    test: "sidecar_signing_key_refuses_a_secret_that_does_not_join_the_attested_public_key",
  },
  {
    label: "accept group-readable secret file",
    pattern: "before.permissions != 0o600",
    replacement: "before.permissions != 0o640",
    test: "sidecar_signing_key_refuses_the_wrong_secret_file_mode",
  },
  {
    label: "downgrade revoked anchor signer to superseded",
    pattern: `return Err(sidecar_session_anchor_rejection(
                SidecarSessionAnchorRejectionCode::RevokedSigningKey,
                "retained session anchor was signed by a revoked sidecar signing key",
            ));`,
    replacement: `return Ok((
                key,
                SidecarSigningKeyDisposition::SupersededWithProvenance,
            ));`,
    test: "sidecar_session_anchor_signed_by_a_revoked_key_is_tampering_equivalent",
  },
  {
    label: "admit a non-provisioner issuer role",
    pattern: `if signature.get("role").and_then(Value::as_str) != Some("HostPromotionProvisioner") {
        let enrolled_non_issuer = signing_metadata_matches_key(signature, &enrollment.runner_key)`,
    replacement: `if signature.get("role").and_then(Value::as_str) == Some("HostPromotionProvisioner") {
        let enrolled_non_issuer = signing_metadata_matches_key(signature, &enrollment.runner_key)`,
    test: "sidecar_signing_key_refuses_an_enrolled_key_from_the_wrong_signer_class",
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

function runTest(test: string): { readonly success: boolean; readonly output: string } {
  const child = Bun.spawnSync(
    ["cargo", "test", "--locked", "-p", "chaos-wire", "--lib", test],
    {
      cwd: repositoryRoot,
      env: process.env,
      stdout: "pipe",
      stderr: "pipe",
    },
  );
  return {
    success: child.success,
    output: `${child.stdout.toString()}\n${child.stderr.toString()}`,
  };
}

const originalBytes = await Bun.file(authorityPath).bytes();
const originalText = new TextDecoder().decode(originalBytes);
const filter = process.env.SIDECAR_SIGNING_KEY_MUTATION_FILTER;
const selected =
  filter === undefined ? mutations : mutations.filter((mutation) => mutation.label.includes(filter));
if (selected.length === 0) throw new Error(`mutation filter matched no mutation: ${filter}`);

let restored = false;
try {
  for (const [index, configured] of selected.entries()) {
    const baseline = runTest(configured.test);
    if (!baseline.success) {
      throw new Error(`${configured.label}: baseline test is not green\n${baseline.output}`);
    }
    const mutation =
      process.env.SIDECAR_SIGNING_KEY_MUTATION_PATTERN_MISS === "1" && index === 0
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
    await Bun.write(authorityPath, mutatedBytes);
    const result = runTest(mutation.test);
    if (result.success || !result.output.includes(`${mutation.test} ... FAILED`)) {
      throw new Error(`${mutation.label}: expected named test to go red\n${result.output}`);
    }
    console.log(`${mutation.label}: red ${mutation.test}`);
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
