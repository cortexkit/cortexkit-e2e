import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = join(fileURLToPath(new URL(".", import.meta.url)), "../..");
const baselinePath = join(
  repositoryRoot,
  "native/chaos-wire/authority-reachability-baseline.txt",
);
const authoritySourceSuffix = "native/chaos-wire/src/aimock_v3_authority.rs";
const recoveryCompilerSourceSuffix =
  "native/chaos-wire/src/aimock_v3_recovery_compiler.rs";
const authorityPath = join(repositoryRoot, authoritySourceSuffix);
const transportPath = join(repositoryRoot, "native/chaos-wire/src/aimock_v3_transport.rs");
const libPath = join(repositoryRoot, "native/chaos-wire/src/lib.rs");
const reachablePrefix = "# reachable ";
const recoveryCompilerPrefix = "recovery_compiler::";
const moduleAllowance = "#[allow(dead_code)]\nmod aimock_v3_authority;";
const recoveryCompilerAllowance =
  '#[allow(dead_code)]\n#[path = "aimock_v3_recovery_compiler.rs"]\nmod recovery_compiler;';
const recoveryCompilerModule =
  '#[path = "aimock_v3_recovery_compiler.rs"]\nmod recovery_compiler;';

function difference(left: ReadonlySet<string>, right: ReadonlySet<string>): string[] {
  return [...left].filter((value) => !right.has(value)).sort();
}

function requireUnique(label: string, values: readonly string[]): Set<string> {
  const unique = new Set(values);
  if (unique.size !== values.length) {
    throw new Error(`${label} contains duplicate symbols`);
  }
  return unique;
}

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  return (
    left.length === right.length && left.every((byte, index) => byte === right[index])
  );
}

const baselineLines = (await Bun.file(baselinePath).text()).split("\n");
const baselineDead = baselineLines.filter(
  (line) => line.length > 0 && !line.startsWith("#"),
);
const expectedAuthorityDead = requireUnique(
  "authority dead baseline",
  baselineDead.filter((line) => !line.startsWith(recoveryCompilerPrefix)),
);
const expectedRecoveryCompilerDead = requireUnique(
  "recovery compiler dead baseline",
  baselineDead
    .filter((line) => line.startsWith(recoveryCompilerPrefix))
    .map((line) => line.slice(recoveryCompilerPrefix.length)),
);
const expectedReachable = requireUnique(
  "authority reachable departures",
  baselineLines
    .filter((line) => line.startsWith(reachablePrefix))
    .map((line) => line.slice(reachablePrefix.length)),
);
const trackedAuthorityUniverse = new Set([
  ...expectedAuthorityDead,
  ...expectedReachable,
]);
if (
  expectedAuthorityDead.size !== 0 ||
  expectedReachable.size !== 116 ||
  trackedAuthorityUniverse.size !== 116
) {
  throw new Error(
    `authority baseline shape drifted: ${expectedAuthorityDead.size} dead + ${expectedReachable.size} reachable = ${trackedAuthorityUniverse.size} tracked`,
  );
}

// The test-only directory seam must not make a runtime-selected directory reachable in production.
const transport = await Bun.file(transportPath).text();
const platformBeforeTests = transport.split("    #[cfg(test)]\n    mod tests {")[0];
if (platformBeforeTests === undefined || platformBeforeTests === transport) {
  throw new Error("transport platform test boundary is missing");
}
const productionBind =
  /pub\(super\) fn bind_bun_authority_socket\(\) -> Result<SecureBunListener, TransportError> \{\s*bind_bun_authority_socket_in\(Path::new\(BUN_AUTHORITY_DIRECTORY\)\)\s*\}/g;
if ([...platformBeforeTests.matchAll(productionBind)].length !== 1) {
  throw new Error("production bind must pass only the compiled-in directory");
}
const testEntry =
  /#\[cfg\(test\)\]\s*fn bind_bun_authority_socket_in_test\(dir: &Path\) -> Result<SecureBunListener, TransportError> \{\s*bind_bun_authority_socket_in\(dir\)\s*\}/g;
if ([...platformBeforeTests.matchAll(testEntry)].length !== 1) {
  throw new Error("bind directory seam must remain cfg(test)-only");
}
const nonTestPlatform = platformBeforeTests.replace(testEntry, "");
const callSites = [...nonTestPlatform.matchAll(/bind_bun_authority_socket_in\(/g)];
// One declaration and one fixed-directory call; all test invocations are excluded above.
if (callSites.length !== 2) {
  throw new Error(`guard-bearing bind has ${callSites.length - 1} non-test call sites, expected one`);
}

const originalLibBytes = await Bun.file(libPath).bytes();
const originalLibText = new TextDecoder().decode(originalLibBytes);
if (originalLibText.split(moduleAllowance).length !== 2) {
  throw new Error("authority module dead-code allowance pattern must occur exactly once");
}
const originalAuthorityBytes = await Bun.file(authorityPath).bytes();
const originalAuthorityText = new TextDecoder().decode(originalAuthorityBytes);
if (originalAuthorityText.split(recoveryCompilerAllowance).length !== 2) {
  throw new Error("recovery compiler dead-code allowance pattern must occur exactly once");
}

let cargo: ReturnType<typeof Bun.spawnSync> | undefined;
try {
  await Bun.write(libPath, originalLibText.replace(moduleAllowance, "mod aimock_v3_authority;"));
  await Bun.write(
    authorityPath,
    originalAuthorityText.replace(recoveryCompilerAllowance, recoveryCompilerModule),
  );
  cargo = Bun.spawnSync(
    [
      "cargo",
      "check",
      "--locked",
      "-p",
      "chaos-wire",
      "--lib",
      "--message-format=json",
    ],
    {
      cwd: repositoryRoot,
      env: { ...process.env, CARGO_TERM_COLOR: "never" },
      stdout: "pipe",
      stderr: "pipe",
    },
  );
} finally {
  await Promise.all([
    Bun.write(authorityPath, originalAuthorityBytes),
    Bun.write(libPath, originalLibBytes),
  ]);
}
const restoredLibBytes = await Bun.file(libPath).bytes();
if (!bytesEqual(restoredLibBytes, originalLibBytes)) {
  throw new Error("authority reachability enumeration did not restore lib.rs byte-identically");
}
const restoredAuthorityBytes = await Bun.file(authorityPath).bytes();
if (!bytesEqual(restoredAuthorityBytes, originalAuthorityBytes)) {
  throw new Error(
    "authority reachability enumeration did not restore aimock_v3_authority.rs byte-identically",
  );
}
if (cargo === undefined) {
  throw new Error("authority reachability enumeration did not run cargo");
}
if (!cargo.success) {
  throw new Error(
    `authority reachability enumeration failed with cargo exit ${cargo.exitCode}\n${cargo.stderr?.toString() ?? ""}`,
  );
}

const authorityCompilerDead = new Set<string>();
const recoveryCompilerDead = new Set<string>();
for (const line of (cargo.stdout?.toString() ?? "").split("\n")) {
  if (line.length === 0) continue;
  const message = JSON.parse(line) as {
    readonly reason?: string;
    readonly message?: {
      readonly code?: { readonly code?: string } | null;
      readonly spans?: readonly {
        readonly file_name?: string;
        readonly is_primary?: boolean;
        readonly column_start?: number;
        readonly column_end?: number;
        readonly text?: readonly { readonly text: string }[];
      }[];
    };
  };
  if (message.reason !== "compiler-message" || message.message?.code?.code !== "dead_code") {
    continue;
  }
  for (const span of message.message.spans ?? []) {
    if (
      span.is_primary !== true ||
      span.column_start === undefined ||
      span.column_end === undefined ||
      span.text?.length !== 1
    ) {
      continue;
    }
    const sourceLine = span.text[0]?.text;
    if (sourceLine === undefined) continue;
    const symbol = sourceLine.slice(span.column_start - 1, span.column_end - 1).trim();
    if (symbol.length === 0) continue;
    if (span.file_name?.endsWith(authoritySourceSuffix)) {
      authorityCompilerDead.add(symbol);
    } else if (span.file_name?.endsWith(recoveryCompilerSourceSuffix)) {
      recoveryCompilerDead.add(symbol);
    }
  }
}

// Built-in positive control for the authority half. The tracked baseline is 0 dead, so if this
// parse went blind for the authority file (a renamed file, a changed span shape, a different
// lint code) it would read 0 tracked dead and pass for the wrong reason. rustc reports dozens of
// UNtracked dead items in that file (rejection-struct `code`/`detail` fields, see below), so an
// empty unfiltered set means the instrument saw nothing, not that the code is clean. The
// recovery-compiler half needs no separate control: its baseline expects a dead symbol, so a
// blind parse fails it already.
if (authorityCompilerDead.size === 0) {
  console.error(
    "authority reachability probe is blind: rustc reported no dead_code item in " +
      `${authoritySourceSuffix}, where it reports many untracked ones; refusing to trust a clean result`,
  );
  process.exit(3);
}

const actualTrackedAuthorityDead = new Set(
  [...authorityCompilerDead].filter((symbol) => trackedAuthorityUniverse.has(symbol)),
);
const unexpectedlyReachableAuthority = difference(
  expectedAuthorityDead,
  actualTrackedAuthorityDead,
);
const becameDeadAuthority = [...expectedReachable]
  .filter((symbol) => actualTrackedAuthorityDead.has(symbol))
  .sort();
if (unexpectedlyReachableAuthority.length > 0 || becameDeadAuthority.length > 0) {
  throw new Error(
    [
      "authority reachability baseline drifted",
      `newly reachable: ${unexpectedlyReachableAuthority.join(", ") || "none"}`,
      `newly dead: ${becameDeadAuthority.join(", ") || "none"}`,
    ].join("\n"),
  );
}

const compilerBaselineEntriesNotDead = difference(
  expectedRecoveryCompilerDead,
  recoveryCompilerDead,
);
const compilerDeadMissingFromBaseline = difference(
  recoveryCompilerDead,
  expectedRecoveryCompilerDead,
);
if (
  compilerBaselineEntriesNotDead.length > 0 ||
  compilerDeadMissingFromBaseline.length > 0
) {
  throw new Error(
    [
      "recovery compiler dead baseline drifted",
      `baseline entries not dead: ${compilerBaselineEntriesNotDead.join(", ") || "none"}`,
      `dead symbols absent from baseline: ${compilerDeadMissingFromBaseline.join(", ") || "none"}`,
    ].join("\n"),
  );
}

// STATE THE SCOPE BESIDE THE NUMBER, because the two halves of this probe are NOT equally
// strong and the difference is invisible from a bare count.
//
// The recovery-compiler half is exact-set over EVERY dead symbol rustc reports in that file:
// a newly-dead symbol fails, in both directions. The authority half is filtered to a tracked
// universe of named authority-chain symbols, so a dead symbol OUTSIDE that list is not
// tracked at all -- and there are currently ~75 of them in the authority file, mostly `code`
// and `detail` fields on rejection structs that are carried as diagnostic payload rather than
// read programmatically. Tracking those would be churn, so the filtering is deliberate.
//
// What was NOT deliberate is how the old line read. "0 dead, 116 reachable" was quoted in a
// delivery artifact as evidence the authority module had no dead code; it means only that
// none of 116 NAMED symbols is dead, while rustc reports 86 dead items across the two files.
// An enumeration has to carry its key next to its result or the number travels without it.
console.log(
  [
    `authority reachability baseline matches: ${actualTrackedAuthorityDead.size} dead, ` +
      `${expectedReachable.size} reachable, across ${trackedAuthorityUniverse.size} TRACKED ` +
      `authority-chain symbols (dead items outside this set are not tracked)`,
    `recovery compiler dead baseline matches: ${recoveryCompilerDead.size} dead ` +
      `(exact set over every dead symbol in that file, both directions)`,
  ].join("\n"),
);
