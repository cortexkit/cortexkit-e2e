import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { spawnSync } from "node:child_process";

// The normative verifier in verify-chaos-aimock-bootstrap-v2-contract-foundation.ts
// also builds an offline syn visitor. This inventory uses its pinned parser and
// extends that visitor to retain field visibility and physical source ranges.
const manifest = `[package]\nname = "authority-split-syn"\nversion = "0.0.0"\nedition = "2021"\n[workspace]\n[dependencies]\nsyn = { version = "=2.0.118", features = ["full", "visit"] }\nquote = "1"\nproc-macro2 = { version = "1", features = ["span-locations"] }\n`;
const root = resolve(import.meta.dir, "..");
const authority = "native/chaos-wire/src/aimock_v3_authority.rs";
const directory = authority.slice(0, -3);
const seals: Readonly<Record<string, string>> = {
  verified_runner_carrier_ref: "RunnerCarrierRefV2",
  verified_admission_record_ref: "VerifiedAdmissionRecordRefV2",
  verified_pre_marker_authority: "PreMarkerAuthorityBundleV2",
  verified_bounded_vectors: "VerifiedBoundedVector",
  verified_bootstrap_epoch: "VerifiedBootstrapEpoch",
  verified_acceptance_artifacts: "VerifiedAcceptanceArtifacts",
  projected_authority_anchors: "VerifiedAuthorityAnchors",
};

// Entries identify individual items callable by other descendants of the private
// authority module. A name may be imported without exposing a token's fields.
export const visibilityAllowlist: Readonly<Record<string, string>> = {
};

type Row = { key: string; kind: string; visibility: string; line: number; column: number; endColumn: number };
type Item = { kind: string; name: string; start: number; end: number };
type Analysis = { rows: Row[]; top: Item[] };
function run(command: string, args: string[], cwd = root): string {
  const result = spawnSync(command, args, { cwd, encoding: "utf8", maxBuffer: 128 * 1024 * 1024, env: { ...process.env, RUSTC_WRAPPER: "", CARGO_BUILD_RUSTC_WRAPPER: "" } });
  if (result.status !== 0) throw new Error(`${command} ${args.join(" ")} failed (${result.status}, ${result.signal}, ${String(result.error)}):\n${result.stderr}\n${result.stdout}`);
  return result.stdout;
}
export function analyzerBinary(): string {
  const source = readFileSync(join(root, "scripts/probes/authority-split-syn.rs"), "utf8");
  const hash = createHash("sha256").update(source).update(manifest).digest("hex");
  const cache = join(tmpdir(), `authority-split-syn-${hash}`);
  const binary = join(cache, "target/debug/authority-split-syn");
  if (!existsSync(binary)) {
    mkdirSync(join(cache, "src"), { recursive: true });
    writeFileSync(join(cache, "Cargo.toml"), manifest);
    writeFileSync(join(cache, "src/main.rs"), source);
    process.stdout.write(run("cargo", ["build", "--offline", "--target-dir", join(cache, "target"), "--manifest-path", join(cache, "Cargo.toml")], cache));
  }
  return binary;
}
export function analyze(path: string): Analysis {
  const parsed = JSON.parse(run(analyzerBinary(), [path])) as Analysis;
  if (!Array.isArray(parsed.rows) || !Array.isArray(parsed.top) || parsed.top.length === 0) throw new Error(`incomplete syn inventory: ${path}`);
  return parsed;
}
function filesUnder(path: string): string[] {
  return readdirSync(path, { withFileTypes: true }).flatMap((entry) => entry.isDirectory() ? filesUnder(join(path, entry.name)) : entry.name.endsWith(".rs") ? [join(path, entry.name)] : []);
}
function logicalKey(key: string): string {
  // These files contain implementations for data still owned by the authority
  // root. Omit only their routing namespaces when matching relocated items.
  const parts = key.split("::");
  return parts.filter((part) => !implementationModules.has(part)).join("::");
}
const implementationModules = new Set([
  "provisioning", "enrollment", "session_anchor", "promotion_ledger", "host_promotion", "runner_ledger", "admission_stream", "bootstrap_accumulator", "active_marker", "manifest_members", "trust_roster", "volume_heads", "ead", "status_carriers", "runtime_observations", "branch_witness", "session_hello", "receiver_store", "clock", "journals", "filesystem", "recovery", "lifecycle", "lifecycle_records", "receiver", "runner_events", "transitions", "current", "lifecycle_evidence", "bun_authority",
]);
function normalized(source: string): Map<string, number> {
  const counts = new Map<string, number>();
  // Routing statements may span several physical lines. All other code is counted.
  const routed = source.replace(/^\s*(?:pub(?:\([^)]*\))?\s+)?use\s[\s\S]*?;[ \t]*$/gm, "").replace(/^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*;[ \t]*$/gm, "").replace(/^\s*include!\([^;]+;[ \t]*$/gm, "");
  for (let line of routed.split("\n")) {
    line = line.trim();
    if (!line || line.startsWith("//!")) continue;
    line = line.replace(/\bpub(?:\([^)]*\))?\s+/g, "").replace(/\b(?:super::|self::|crate::aimock_v3_authority::)/g, "");
    counts.set(line, (counts.get(line) ?? 0) + 1);
  }
  return counts;
}
function differences(before: Map<string, number>, after: Map<string, number>): string[] {
  return [...new Set([...before.keys(), ...after.keys()])].sort().flatMap((line) => {
    const delta = (after.get(line) ?? 0) - (before.get(line) ?? 0);
    return delta ? [`${delta > 0 ? "added" : "missing"} ${Math.abs(delta)}: ${line}`] : [];
  });
}
function inventories(paths: string[], base: string): { source: string; rows: Row[] } {
  let source = "";
  const rows: Row[] = [];
  for (const path of paths) {
    const text = readFileSync(path, "utf8");
    const ast = analyze(path);
    // Inline module wrappers disappear when their bodies become physical files.
    const lines = text.split("\n");
    for (const item of ast.top) {
      if (item.kind === "mod" && lines[item.start - 1]?.includes("{") && !lines[item.start - 1]?.includes("include!")) {
        const opening = lines.findIndex((line, index) => index >= item.start - 1 && /^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{\s*$/.test(line));
        if (opening < 0 || opening >= item.end) throw new Error(`module wrapper not found: ${path}:${item.name}`);
        lines[opening] = "";
        lines[item.end - 1] = "";
      }
    }
    source += `${lines.join("\n")}\n`;
    const rel = relative(base, path).replaceAll("\\", "/");
    let scope = "";
    if (rel.startsWith(`${directory}/tests/`)) scope = "tests::";
    else if (rel.startsWith(`${directory}/`) && !/\/(?:model|execution_model|bootstrap_model)\.rs$/.test(rel)) {
      const owner = rel.slice(directory.length + 1, -3).split("/").filter((part) => part !== "mod").join("::");
      scope = `${owner}::`;
    }
    rows.push(...ast.rows.filter((row) => row.kind !== "mod").map((row) => ({ ...row, key: logicalKey(scope + row.key) })));
  }
  return { source, rows };
}
function visibilityDiff(before: Row[], after: Row[]): string[] {
  const groups = (rows: Row[]): Map<string, string[]> => {
    const result = new Map<string, string[]>();
    for (const row of rows) {
      const key = `${row.kind}:${row.key}`;
      const entries = result.get(key) ?? [];
      entries.push(row.visibility);
      result.set(key, entries);
    }
    for (const entries of result.values()) entries.sort();
    return result;
  };
  const left = groups(before), right = groups(after);
  const failures: string[] = [];
  for (const [key, values] of left) {
    const actual = right.get(key);
    if (!actual || actual.length !== values.length) { failures.push(`visibility inventory missing/ambiguous ${key}`); continue; }
    for (let index = 0; index < values.length; index++) {
      if (values[index] === actual[index]) continue;
      console.log(`visibility ${key}: ${values[index]} -> ${actual[index]}`);
      if (key.startsWith("field:") || !visibilityAllowlist[key]) failures.push(`unapproved visibility change ${key}: ${values[index]} -> ${actual[index]}`);
    }
  }
  for (const key of right.keys()) if (!left.has(key)) failures.push(`new item/field ${key}`);
  return failures;
}
function e0451(scratch: string, paths: string[]): string[] {
  const probes: string[] = [];
  for (const [seal, type] of Object.entries(seals)) {
    const path = paths.find((path) => path.endsWith(`/${seal}.rs`)) ?? join(scratch, authority);
    const ast = analyze(path);
    const fields = ast.rows.filter((row) => row.kind === "field" && row.key.startsWith(`${path.endsWith(`/${seal}.rs`) ? "" : `${seal}::`}${type}::`));
    if (fields.length === 0) throw new Error(`E0451 instrument cannot see fields for ${seal}::${type}`);
    const generic = seal === "verified_bounded_vectors" ? "::<(), 0, 1>" : "";
    probes.push(`#[allow(unreachable_code, unused)] fn seal_probe_${seal}() { let _ = super::${seal}::${type}${generic} { ${fields[0]?.key.split("::").at(-1)}: loop {}, ..loop {} }; }`);
  }
  const path = join(scratch, authority);
  writeFileSync(path, `${readFileSync(path, "utf8")}\n#[cfg(test)] mod authority_split_sibling_probes { ${probes.join("\n")} }\n`);
  const result = spawnSync("cargo", ["check", "--locked", "-p", "chaos-wire", "--lib", "--tests", "--message-format=json"], { cwd: scratch, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, env: { ...process.env, RUSTC_WRAPPER: "", CARGO_BUILD_RUSTC_WRAPPER: "", CARGO_TARGET_DIR: join(root, "target/authority-split-e0451") } });
  const messages = result.stdout.split("\n").filter((line) => line.startsWith("{")).map((line) => JSON.parse(line) as { reason?: string; message?: { code?: { code: string }; rendered?: string } }).filter((row) => row.reason === "compiler-message" && row.message?.code?.code === "E0451");
  if (result.status === 0 || messages.length === 0) throw new Error(`E0451 instrument produced no privacy diagnostics (${result.status}): ${result.stderr}\n${result.stdout.slice(-10000)}`);
  return Object.keys(seals).flatMap((seal) => {
    const found = messages.some((row) => row.message?.rendered?.includes(seals[seal] ?? "<missing>"));
    console.log(`E0451 ${seal}: ${found ? "sealed" : "NOT SEALED"}`);
    return found ? [] : [`E0451 missing for ${seal}`];
  });
}
export function main(): void {
  const base = process.argv.find((arg) => arg.startsWith("--base="))?.slice(7) ?? "f2fea4a";
  const scratch = mkdtempSync(join(tmpdir(), "authority-split-verify-"));
  try {
    const baseRoot = join(scratch, "base"), current = join(scratch, "current");
    mkdirSync(baseRoot); mkdirSync(current);
    const basePaths = run("git", ["ls-tree", "-r", "--name-only", base, "--", authority, `${directory}/`]).trim().split("\n").filter((path) => path.endsWith(".rs"));
    if (!basePaths.includes(authority)) throw new Error(`base authority missing at ${base}`);
    for (const path of basePaths) { mkdirSync(dirname(join(baseRoot, path)), { recursive: true }); writeFileSync(join(baseRoot, path), run("git", ["show", `${base}:${path}`])); }
    const paths = [join(root, authority), ...filesUnder(join(root, directory))];
    const before = inventories(basePaths.map((path) => join(baseRoot, path)), baseRoot), after = inventories(paths, root);
    if (!before.rows.some((row) => row.key === "verified_bootstrap_epoch::VerifiedBootstrapEpoch") || !after.rows.some((row) => row.key === "verified_bootstrap_epoch::VerifiedBootstrapEpoch")) throw new Error("positive control: epoch declaration missing from AST inventory");
    const failures = [...differences(normalized(before.source), normalized(after.source)), ...visibilityDiff(before.rows, after.rows)];
    console.log(`moved-lines: ${basePaths.length} base / ${paths.length} current files; ${before.rows.length} base / ${after.rows.length} current AST rows; epoch positive control found`);
    if (process.argv.includes("--self-test")) {
      const controlRoot = join(scratch, "controls");
      mkdirSync(controlRoot);
      for (const path of paths) { const destination = join(controlRoot, relative(root, path)); mkdirSync(dirname(destination), { recursive: true }); cpSync(path, destination); }
      const controlPaths = paths.map((path) => join(controlRoot, relative(root, path)));
      const clean = inventories(controlPaths, controlRoot);
      const logicPath = join(controlRoot, authority);
      const original = readFileSync(logicPath, "utf8");
      const logic = original.replace("const MAX_LIFECYCLE_BYTES: usize = 1024 * 1024;", "const MAX_LIFECYCLE_BYTES: usize = 1023 * 1024; // NON-VACUITY BREAK");
      if (logic === original) throw new Error("logic control anchor missing");
      const saved = join(scratch, "control-original.rs");
      const stat = (path: string, expected: boolean): void => {
        const result = spawnSync("git", ["diff", "--no-index", "--stat", saved, path], { encoding: "utf8" });
        if ((result.status === 1) !== expected || (!!result.stdout.trim()) !== expected) throw new Error("scratch diff evidence does not match mutation state");
        console.log(`CONTROL diff --stat ${relative(controlRoot, path)}: ${result.stdout.trim() || "empty"}`);
      };
      writeFileSync(saved, original);
      writeFileSync(logicPath, logic);
      stat(logicPath, true);
      const logicRed = differences(normalized(clean.source), normalized(inventories(controlPaths, controlRoot).source));
      writeFileSync(logicPath, original);
      stat(logicPath, false);
      if (!logicRed.some((line) => line.includes("1023 * 1024"))) throw new Error("moved-lines control did not redden");
      console.log("CONTROL moved-lines rejects changed logic: red; visibility and E0451 unchanged");
      const sealedPath = controlPaths.find((path) => path.endsWith("/verified_bounded_vectors.rs")) ?? logicPath;
      const sealedOriginal = readFileSync(sealedPath, "utf8");
      for (const visibility of ["pub(crate)", "pub(super)"]) {
        const mutant = sealedOriginal.replace("values: Vec<T>", `${visibility} values: Vec<T>`);
        if (mutant === sealedOriginal) throw new Error("sealed field control anchor missing");
        writeFileSync(saved, sealedOriginal);
        writeFileSync(sealedPath, mutant);
        stat(sealedPath, true);
        const red = visibilityDiff(clean.rows, inventories(controlPaths, controlRoot).rows);
        if (!red.some((line) => line.includes("field:verified_bounded_vectors::VerifiedBoundedVector::values"))) throw new Error("visibility control did not redden");
        writeFileSync(sealedPath, sealedOriginal);
        stat(sealedPath, false);
        console.log(`CONTROL visibility rejects ${visibility} sealed field: red; moved-lines unchanged`);
      }
      if (differences(normalized(clean.source), normalized(inventories(controlPaths, controlRoot).source)).length) throw new Error("control restore differs");
      console.log("CONTROL all scratch mutations restored byte-identically");
    }
    if (!process.argv.includes("--skip-e0451")) {
      const archive = spawnSync("git", ["archive", "HEAD"], { cwd: root, maxBuffer: 256 * 1024 * 1024 });
      if (archive.status !== 0) throw new Error("git archive failed");
      const extracted = spawnSync("tar", ["-x", "-C", current], { input: archive.stdout });
      if (extracted.status !== 0) throw new Error("archive extraction failed");
      for (const path of paths) { mkdirSync(dirname(join(current, relative(root, path))), { recursive: true }); cpSync(path, join(current, relative(root, path))); }
      for (const path of filesUnder(join(root, "scripts/probes"))) { mkdirSync(dirname(join(current, relative(root, path))), { recursive: true }); cpSync(path, join(current, relative(root, path))); }
      failures.push(...e0451(current, paths.map((path) => join(current, relative(root, path)))));
      if (process.argv.includes("--self-test")) {
        const sealedPath = existsSync(join(current, directory, "verified_bounded_vectors.rs")) ? join(current, directory, "verified_bounded_vectors.rs") : join(current, authority);
        // e0451 appends a test module to the scratch authority source. Start from
        // the real source again so this run contains just one set of literals.
        const authorityPath = join(current, authority);
        writeFileSync(authorityPath, readFileSync(join(root, authority), "utf8"));
        const original = readFileSync(sealedPath, "utf8");
        writeFileSync(sealedPath, original.replace("values: Vec<T>", "pub(super) values: Vec<T>"));
        const red = e0451(current, paths.map((path) => join(current, relative(root, path))));
        writeFileSync(sealedPath, original);
        if (red.length !== 1 || red[0] !== "E0451 missing for verified_bounded_vectors") throw new Error(`E0451 control failed: ${red.join(", ")}`);
        console.log("CONTROL E0451 rejects unsealed bounded vector: red; other six seals remain defended; scratch restored");
      }
    }
    for (const finding of failures) console.error(finding);
    console.log(`authority split: ${failures.length} findings`);
    process.exitCode = failures.length ? 1 : 0;
  } finally { rmSync(scratch, { recursive: true, force: true }); }
}
if (import.meta.main) { try { main(); } catch (error) { console.error(`BROKEN INSTRUMENT: ${String(error)}`); process.exitCode = 3; } }
