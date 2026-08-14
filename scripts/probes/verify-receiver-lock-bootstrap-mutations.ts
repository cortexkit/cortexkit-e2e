import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = join(fileURLToPath(new URL(".", import.meta.url)), "../..");
const authorityPath = join(
  repositoryRoot,
  "native/chaos-wire/src/aimock_v3_authority.rs",
);
const wiringPath = join(
  repositoryRoot,
  "native/chaos-wire/src/aimock_v3_authority/sidecar_authority.rs",
);
const proofTest =
  "receiver_lock_precedes_authority_anchors_and_the_same_guard_survives_bootstrap";

interface Mutation {
  readonly label: string;
  readonly path: string;
  readonly pattern: string;
  readonly replacement: string;
}

const mutations: readonly Mutation[] = [
  {
    label: "acquire a second receiver guard before bootstrap",
    path: authorityPath,
    pattern: `        let receiver_lock = ReceiverLockGuard::acquire(&store_root, owner)?;
        let session_anchor_store = SidecarSessionAnchorStore::under_receiver_lock(&receiver_lock)`,
    replacement: `        let receiver_lock = ReceiverLockGuard::acquire(&store_root, owner)?;
        let _second_receiver_lock = ReceiverLockGuard::acquire(&store_root, owner)?;
        let session_anchor_store = SidecarSessionAnchorStore::under_receiver_lock(&receiver_lock)`,
  },
  {
    label: "replace receiver entry fstatat with root fstat",
    path: authorityPath,
    pattern: `            libc::fstatat(
                self.root_directory.as_raw_fd(),
                name.as_ptr(),
                &mut enrolled,
                libc::AT_SYMLINK_NOFOLLOW,
            )`,
    replacement: `            libc::fstat(self.root_directory.as_raw_fd(), &mut enrolled)`,
  },
  {
    label: "read the first authority anchor before acquiring the receiver store",
    path: wiringPath,
    pattern: `    let pre_bootstrap = PreBootstrapReceiverStore::acquire(
        Path::new(STORE_ROOT),
        RequiredStoreOwner {
            uid: SIDECAR_UID,
            gid: SIDECAR_GID,
        },
    )
    .map_err(SidecarAuthorityRejection::ReceiverStore)?;

    // Two independent descriptor reads: the pre-marker verifier consumes one anchor, and the mint
    // consumes another. Deriving the mint input from the first read would collapse that check.
    let pre_marker_anchor = read_local_provisioning_anchor_before_promotion()
        .map_err(SidecarAuthorityRejection::ProvisioningAnchor)?;`,
    replacement: `    // Two independent descriptor reads: the pre-marker verifier consumes one anchor, and the mint
    // consumes another. Deriving the mint input from the first read would collapse that check.
    let pre_marker_anchor = read_local_provisioning_anchor_before_promotion()
        .map_err(SidecarAuthorityRejection::ProvisioningAnchor)?;
    let pre_bootstrap = PreBootstrapReceiverStore::acquire(
        Path::new(STORE_ROOT),
        RequiredStoreOwner {
            uid: SIDECAR_UID,
            gid: SIDECAR_GID,
        },
    )
    .map_err(SidecarAuthorityRejection::ReceiverStore)?;`,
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
    .filter((name) => name.includes("receiver_lock"));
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
      "receiver_lock_",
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

const originals = new Map<string, Uint8Array>();
for (const path of [authorityPath, wiringPath]) {
  originals.set(path, await Bun.file(path).bytes());
}
const baseline = runTests();
if (
  !baseline.success ||
  baseline.failed.length !== 0 ||
  baseline.passed.length !== 4 ||
  !baseline.output.includes("test result: ok. 5 passed; 0 failed")
) {
  throw new Error(
    `receiver-lock baseline is not exactly five green tests\n${baseline.output}`,
  );
}

const filter = process.env.RECEIVER_LOCK_BOOTSTRAP_MUTATION_FILTER;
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
    const originalBytes = originals.get(configured.path);
    if (originalBytes === undefined) {
      throw new Error(`missing original bytes for ${configured.path}`);
    }
    const originalText = new TextDecoder().decode(originalBytes);
    const mutation =
      process.env.RECEIVER_LOCK_BOOTSTRAP_MUTATION_PATTERN_MISS === "1" &&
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
    await Bun.write(configured.path, mutatedBytes);

    const result = runTests();
    if (!result.success && result.failed.length === 0) {
      throw new Error(
        `${mutation.label}: mutation did not compile (cargo exit ${result.exitCode})\n${result.output}`,
      );
    }
    if (result.success || !result.failed.includes(proofTest)) {
      throw new Error(
        `${mutation.label}: expected red test ${proofTest}\n${result.output}`,
      );
    }
    console.log(`${mutation.label}: red ${result.failed.join(", ")}`);
    await Bun.write(configured.path, originalBytes);
  }
} finally {
  for (const [path, bytes] of originals) {
    await Bun.write(path, bytes);
  }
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
if (!restored) {
  throw new Error("receiver-lock mutation source did not restore byte-identically");
}
if (patternMiss) process.exitCode = 3;
