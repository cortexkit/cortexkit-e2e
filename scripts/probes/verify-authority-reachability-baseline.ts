import { analyze } from "../verify-authority-split.js";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = join(fileURLToPath(new URL(".", import.meta.url)), "../..");
const baselinePath = join(
  repositoryRoot,
  "native/chaos-wire/authority-reachability-baseline.txt",
);
const authoritySourceSuffix = "native/chaos-wire/src/aimock_v3_authority.rs";
const sourcePrefix = "native/chaos-wire/src/";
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
  expectedReachable.size !== 112 ||
  trackedAuthorityUniverse.size !== 112
) {
  throw new Error(
    `authority baseline shape drifted: ${expectedAuthorityDead.size} dead + ${expectedReachable.size} reachable = ${trackedAuthorityUniverse.size} tracked`,
  );
}

// Every tracked symbol names its physical owner, including the two descriptor
// types already owned by aimock_v3.rs before this extraction.
const retiredNames = baselineLines.filter((line) => line.startsWith("# retired ")).map((line) => line.slice(10).split(" — ")[0]);
if (retiredNames.length !== 4 || !["VerifiedHostBootstrapRootValues", "VerifiedHostBootstrapRoots", "path", "supplied_keys"].every((name) => retiredNames.includes(name))) throw new Error("historical retirement inventory drifted");
function productionOwners(directory: string): string[] {
  return readdirSync(join(repositoryRoot, sourcePrefix, directory), { withFileTypes: true }).flatMap((entry) => {
    if (entry.isDirectory()) return entry.name === "tests" ? [] : productionOwners(`${directory}/${entry.name}`);
    return entry.name.endsWith(".rs") && entry.name !== "receiver_fdinfo_tests.rs" ? [`${directory}/${entry.name}`] : [];
  });
}
// Instrument every compiled authority source, not only files with tracked names.
// Otherwise a newly moved owner's diagnostics could disappear from the probe.
const trackedOwners = new Set([
  ...[...trackedAuthorityUniverse].map((entry) => entry.slice(0, entry.lastIndexOf("::"))),
  ...productionOwners("aimock_v3_authority"),
]);
const ownerOriginals = new Map([...trackedOwners].map((owner) => [join(repositoryRoot, sourcePrefix, owner), readFileSync(join(repositoryRoot, sourcePrefix, owner))]));
const positiveControl = "authority_reachability_instrument_control";
for (const entry of trackedAuthorityUniverse) {
  const split = entry.lastIndexOf("::"), owner = entry.slice(0, split), symbol = entry.slice(split + 2);
  const declarations = analyze(join(repositoryRoot, sourcePrefix, owner)).rows;
  if (!declarations.some((row) => row.kind !== "field" && row.key.split("::").at(-1) === symbol)) throw new Error("tracked non-retired declaration missing: " + entry);
}
console.log("authority declaration positive controls: " + trackedAuthorityUniverse.size + " live; " + retiredNames.length + " retired; historical universe " + (trackedAuthorityUniverse.size + retiredNames.length));
const observedOwnerControls = new Set<string>();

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

const originalLibText = readFileSync(libPath, "utf8");
if (originalLibText.split(moduleAllowance).length !== 2) {
  throw new Error("authority module dead-code allowance pattern must occur exactly once");
}
const originalAuthorityText = readFileSync(authorityPath, "utf8");
if (originalAuthorityText.split(recoveryCompilerAllowance).length !== 2) {
  throw new Error("recovery compiler dead-code allowance pattern must occur exactly once");
}

// The instrumented build needs the dead-code allowances removed and a control function
// added to every owner. Those edits go into a scratch copy of the tracked files, never the
// checkout: tracked files are read-only in Linux build-server jobs, and an edit there could
// be left behind if this process died before restoring it. The crate reads files outside
// native/ (schemas under src/chaos/schema, docs), so the copy is every tracked file, taken
// from the working tree so uncommitted edits are checked too.
const scratch = mkdtempSync(join(tmpdir(), "cke2e-reachability-"));
const inScratch = (path: string) => join(scratch, relative(repositoryRoot, path));
let cargo: ReturnType<typeof Bun.spawnSync>;
try {
  const listed = Bun.spawnSync(["git", "ls-files", "-z"], { cwd: repositoryRoot, env: process.env, stdout: "pipe", stderr: "pipe" });
  if (!listed.success) throw new Error(`git ls-files failed: ${listed.stderr.toString()}`);
  const tracked = listed.stdout.toString().split("\0").filter((path) => path.length > 0);
  if (!tracked.includes(authoritySourceSuffix)) throw new Error("git ls-files did not list the authority source");
  for (const path of tracked) {
    const from = join(repositoryRoot, path);
    if (!existsSync(from)) continue; // deleted in the working tree
    mkdirSync(dirname(join(scratch, path)), { recursive: true });
    copyFileSync(from, join(scratch, path));
  }
  writeFileSync(inScratch(libPath), originalLibText.replace(moduleAllowance, "mod aimock_v3_authority;"));
  for (const [path, bytes] of ownerOriginals) {
    const source = path === authorityPath ? originalAuthorityText.replace(recoveryCompilerAllowance, recoveryCompilerModule) : new TextDecoder().decode(bytes);
    const owner = relative(join(repositoryRoot, sourcePrefix), path);
    writeFileSync(inScratch(path), source + "\nfn " + positiveControl + "_" + owner.replace(/[^a-zA-Z0-9]/g, "_") + "() {}\n");
  }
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
      cwd: scratch,
      env: {
        ...process.env,
        CARGO_TERM_COLOR: "never",
        RUSTC_WRAPPER: "",
        CARGO_BUILD_RUSTC_WRAPPER: "",
        // The checkout's own target, so registry dependencies are reused and only the
        // scratch copy of chaos-wire is rebuilt.
        CARGO_TARGET_DIR: process.env.CARGO_TARGET_DIR ?? join(repositoryRoot, "target"),
      },
      stdout: "pipe",
      stderr: "pipe",
    },
  );
} finally {
  rmSync(scratch, { recursive: true, force: true });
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
    const owner = [...trackedOwners].find((owner) => span.file_name?.endsWith(sourcePrefix + owner));
    if (owner !== undefined) {
      if (symbol === positiveControl + "_" + owner.replace(/[^a-zA-Z0-9]/g, "_")) observedOwnerControls.add(owner);
      else authorityCompilerDead.add(owner + "::" + symbol);
    } else if (span.file_name?.endsWith(recoveryCompilerSourceSuffix)) {
      recoveryCompilerDead.add(symbol);
    }
  }
}

// Each physical owner must emit its own deliberately unused function. The
// tracked dead set is empty, so seeing no diagnostics is not a positive result:
// it could mean the file path or diagnostic parser stopped matching rustc.
if (authorityCompilerDead.size === 0 || observedOwnerControls.size !== trackedOwners.size) {
  console.error(
    "authority reachability probe is blind: rustc reported no dead_code item in " +
      `${authoritySourceSuffix} owners (${observedOwnerControls.size}/${trackedOwners.size} controls); refusing to trust a clean result`,
  );
  process.exit(3);
}

console.log(`authority instrumentation positive controls: ${observedOwnerControls.size}/${trackedOwners.size} physical owners`);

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

// Report the scope with the counts: authority liveness covers only the named
// declarations; the recovery compiler comparison covers every dead symbol rustc
// reports in its file. Unlisted authority fields are not evidence of a regression.
console.log(
  [
    `authority reachability baseline matches: ${actualTrackedAuthorityDead.size} dead, ` +
      `${expectedReachable.size} reachable, across ${trackedAuthorityUniverse.size} TRACKED ` +
      `authority-chain symbols (dead items outside this set are not tracked)`,
    `recovery compiler dead baseline matches: ${recoveryCompilerDead.size} dead ` +
      `(exact set over every dead symbol in that file, both directions)`,
  ].join("\n"),
);
