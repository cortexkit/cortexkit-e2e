import { spawnSync } from "node:child_process";
import { cpSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { authoritySplitRoot as root, authoritySplitScratch } from "./authority-split-scratch.js";

const testDirectory = "native/chaos-wire/src/aimock_v3_authority/tests";
const tests: string[] = [];
const declarations = new Set<string>();
for (const name of readdirSync(join(root, testDirectory)).filter((name) => name.endsWith(".rs"))) {
  const text = readFileSync(join(root, testDirectory, name), "utf8");
  for (const match of text.matchAll(/#\[test\]\s*fn (\w+)\([^]*?(?=\n#\[test\]|$)/g)) {
    if (!match[0].includes("audited_authority_source!(")) continue;
    tests.push(`aimock_v3_authority::tests::${match[1]}`);
    const declaration = match[0].match(/audited_authority_source!\((?:@module )?"([^"]+)"/u)?.[1];
    if (!declaration) throw new Error(`audit target missing: ${match[1]}`);
    declarations.add(declaration);
  }
}
if (tests.length !== 57) throw new Error(`self-source audit inventory: ${tests.length}, expected 57`);
tests.push("aimock_v3_authority::tests::receiver_fdinfo_tests::receiver_fdinfo_rejections_have_production_emitters");
declarations.add("fn read_receiver_fdinfo_from(");
function build(cwd: string): string {
  const result = spawnSync("cargo", ["test", "--locked", "-p", "chaos-wire", "--lib", "--no-run", "--message-format=json"], { cwd, encoding: "utf8", maxBuffer: 16 * 1024 * 1024, env: { ...process.env, RUSTC_WRAPPER: "", CARGO_BUILD_RUSTC_WRAPPER: "" } });
  const rows = result.stdout.split("\n").filter((line) => line.startsWith("{")).map((line) => JSON.parse(line) as { reason?: string; executable?: string; target?: { name?: string }; message?: { rendered?: string } });
  if (result.status !== 0) throw new Error(rows.map((row) => row.message?.rendered ?? "").join("") + result.stderr);
  const binary = rows.find((row) => row.reason === "compiler-artifact" && row.target?.name === "chaos_wire" && row.executable)?.executable;
  if (!binary) throw new Error("cargo returned no chaos_wire test binary");
  return binary;
}
function run(binary: string, cwd: string, names = tests) {
  return spawnSync(binary, ["--exact", ...names, "--test-threads=8"], { cwd, encoding: "utf8", maxBuffer: 16 * 1024 * 1024 });
}
function files(path: string): string[] {
  return readdirSync(path, { withFileTypes: true }).flatMap((entry) => entry.isDirectory() ? files(join(path, entry.name)) : [join(path, entry.name)]);
}
function selfTest(): void {
  const scratch = authoritySplitScratch();
  try {
    const packageRoot = join(scratch.path, "native/chaos-wire");
    const inputs = join(packageRoot, "audit-input");
    const originalInputs = join(packageRoot, "audit-input-original");
    cpSync(join(packageRoot, "src"), join(inputs, "src"), { recursive: true });
    cpSync(inputs, originalInputs, { recursive: true });
    const routingPath = join(scratch.path, testDirectory, "source_audits.rs");
    const routing = readFileSync(routingPath, "utf8").replace(/include_str!\(([^)]+)\)/g, 'include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/audit-input/src/aimock_v3_authority/tests/", $1))');
    writeFileSync(routingPath, routing);
    const fdinfo = join(packageRoot, "src/aimock_v3_authority/receiver_fdinfo_tests.rs");
    writeFileSync(fdinfo, readFileSync(fdinfo, "utf8").replace('include_str!("receiver_store.rs")', 'include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/audit-input/src/aimock_v3_authority/receiver_store.rs"))'));
    // These copies are read only by include_str!: deleting a declaration cannot
    // turn this audit proof into an unrelated Rust name-resolution failure.
    const baseline = run(build(scratch.path), scratch.path);
    if (baseline.status !== 0 || !baseline.stdout.includes(`${tests.length} passed; 0 failed`)) throw new Error(`scratch source-input baseline failed:\n${baseline.stdout}\n${baseline.stderr}`);
    console.log(`source-audit scratch input positive control: ${tests.length} passed`);
    for (const path of files(inputs).filter((path) => path.endsWith(".rs"))) {
      let text = readFileSync(path, "utf8");
      for (const declaration of declarations) text = text.replaceAll(declaration, "/* NON-VACUITY BREAK: guarded declaration deleted */");
      writeFileSync(path, text);
    }
    const stat = (): string => {
      const result = spawnSync("git", ["diff", "--no-index", "--stat", originalInputs, inputs], { encoding: "utf8" });
      if (result.status !== 0 && result.status !== 1) throw new Error("scratch source diff failed");
      return result.stdout.trim();
    };
    const applied = stat();
    if (!applied) throw new Error("source-audit mutant has no applied diff");
    console.log(`NON-VACUITY BREAK source input diff --stat:\n${applied}`);
    const green = "aimock_v3_authority::tests::verified_bootstrap_epoch_mint_verdict_has_named_both_direction_mutation_survivors";
    const binary = build(scratch.path);
    let failures = 0;
    for (const test of tests) {
      const mutant = run(binary, scratch.path, [test, green]);
      const failed = [...mutant.stdout.matchAll(/^test (.+) \.\.\. FAILED$/gm)].map((match) => match[1]);
      if (mutant.status !== 101 || failed.length !== 1 || failed[0] !== test || !mutant.stdout.includes(`test ${green} ... ok`)) throw new Error(`source-audit control red set drifted:\n${mutant.stdout}\n${mutant.stderr}`);
      failures++;
      console.log(`CONTROL ${test}: sole red after deleting its guarded declaration; ${green}: green`);
    }
    cpSync(originalInputs, inputs, { recursive: true });
    if (stat()) throw new Error("source-audit inputs did not restore byte-identically");
    console.log(`source-audit mutation proof: ${failures} separate sole-red runs, each with 1 named green; restore diff --stat: empty`);
  } finally { scratch.remove(); }
}
try {
  const result = run(build(root), root);
  console.log(result.stdout, result.stderr);
  if (result.status !== 0) process.exitCode = result.status ?? 3;
  else if (process.argv.includes("--self-test")) selfTest();
} catch (error) { console.error(`BROKEN INSTRUMENT: ${String(error)}`); process.exitCode = 3; }
