import { authorityProbeEdit } from "./authority-probe-sources.js";
import { mkdtemp, rm } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(fileURLToPath(new URL(".", import.meta.url)), "../..");
const authority = join(root, "native/chaos-wire/src/aimock_v3_authority.rs");
const transport = join(root, "native/chaos-wire/src/aimock_v3_transport.rs");
const session = join(root, "native/chaos-wire/src/aimock_v3_bun_session.rs");

interface Mutation {
  readonly label: string;
  readonly path: string;
  readonly pattern: string;
  readonly expectedFailure: string;
  readonly replacement?: string;
}

// The named tests live in chaos-wire's library target, so each probe run filters that target by test name.
const mutations: readonly Mutation[] = [
  { label: "post-readiness freshness admission", path: authority,
    pattern: " | LifecyclePhase::AuthorityReady\n        ) {", replacement: "\n        ) {",
    expectedFailure: "post_readiness_freshness_head_keeps_driver_journaling_revocation" },
  { label: "bind hardening guard", path: transport,
    pattern: "        verify_process_hardening()?;\n        verify_sidecar_ids()?;\n        bind_secure_listener(dir, SocketPolicy::PRODUCTION)",
    replacement: "        verify_sidecar_ids()?;\n        bind_secure_listener(dir, SocketPolicy::PRODUCTION)",
    expectedFailure: "bun_bind_shared_guards_refuse_unhardened_and_wrong_ids" },
  { label: "bind sidecar ID guard", path: transport,
    pattern: "        verify_process_hardening()?;\n        verify_sidecar_ids()?;\n        bind_secure_listener(dir, SocketPolicy::PRODUCTION)",
    replacement: "        verify_process_hardening()?;\n        bind_secure_listener(dir, SocketPolicy::PRODUCTION)",
    expectedFailure: "bun_bind_shared_guards_refuse_unhardened_and_wrong_ids" },
  { label: "expected peer credential guard", path: transport,
    pattern: "            if let Err(error) = verify_expected_peer(transport.peer, expected_peer) {\n                transport.poison();\n                return Err(error);\n            }\n",
    expectedFailure: "bun_expected_peer_mismatch_closes_before_challenge_without_episode" },
  { label: "per-connection challenge freshness", path: session,
    pattern: "        getrandom::fill(&mut challenge).map_err(|_| TransportError::AuthenticationState)?;\n",
    expectedFailure: "bun_session_challenges_and_session_ids_are_fresh_and_inspect_runs" },
  { label: "per-connection session ID freshness", path: session,
    pattern: "        getrandom::fill(&mut session_id).map_err(|_| TransportError::AuthenticationState)?;\n",
    expectedFailure: "bun_session_challenges_and_session_ids_are_fresh_and_inspect_runs" },
  { label: "Hello extra-field refusal", path: session,
    pattern: "object.len() != 3\n            || ",
    expectedFailure: "bun_hello_extra_field_closes_without_episode" },
  { label: "Hello wrong challenge refusal", path: session,
    pattern: "            || value[\"challenge\"] != hex::encode(challenge)\n",
    expectedFailure: "bun_hello_wrong_challenge_closes_without_episode" },
  { label: "Hello reused challenge refusal", path: session,
    pattern: "            || value[\"challenge\"] != hex::encode(challenge)\n",
    expectedFailure: "bun_hello_replayed_challenge_closes_without_episode" },
  { label: "request ID sequencing", path: transport,
    pattern: "            if metadata.exchange.request_id != self.next_request_id {",
    replacement: "            if false {",
    expectedFailure: "bun_gapped_request_id_closes_without_side_effects" },
  { label: "request prefix binding", path: transport,
    pattern: "            if !metadata.matches(&self.bindings) {", replacement: "            if false {",
    expectedFailure: "bun_prefix_digest_mismatch_closes_without_episode" },
  { label: "under-lock freshness recheck", path: authority,
    pattern: "        freshness\n            .2\n            .assert_live(adapter.clock.as_ref())\n            .map_err(|_| BunAuthorityError::FreshnessExpired)?;\n",
    expectedFailure: "bun_freshness_window_advances_and_expires_at_equality" },
  { label: "unmatched ingress no-episode arm", path: authority,
    pattern: "        self.write_unmatched_ingress(request, body)\n            .map_err(|_| BunAuthorityError::AuthorityUnavailable)",
    replacement: "        Err(BunAuthorityError::AuthorityUnavailable)",
    expectedFailure: "bun_unmatched_ingress_spools_body_then_appends_one_audit_record" },
  { label: "pre-write ingress body cap", path: authority,
    pattern: "        if body.len() > 4 * 1024 * 1024 {\n            return Err(failure(\"ingress body exceeds the 4 MiB pre-write cap\"));\n        }\n",
    expectedFailure: "bun_oversize_provider_ingress_authority_prewrite_guard_has_no_store_effects" },
];

function occurrences(text: string, needle: string): number {
  return text.split(needle).length - 1;
}
function identical(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((byte, index) => byte === right[index]);
}
function diffStat(originalPath: string, path: string): string {
  // --no-index compares the real source bytes even when Linux cannot resolve a macOS worktree's .git pointer.
  const child = Bun.spawnSync(["git", "diff", "--no-index", "--stat", "--", originalPath, path],
    { cwd: root, env: { ...process.env, GIT_DIR: "/dev/null" }, stdout: "pipe", stderr: "pipe" });
  if (child.exitCode !== 0 && child.exitCode !== 1) {
    throw new Error(`git diff --no-index --stat failed: ${child.stderr.toString()}`);
  }
  return child.stdout.toString().trim();
}
function run(name: string): { readonly started: boolean; readonly success: boolean; readonly failed: string[]; readonly output: string } {
  try {
    const child = Bun.spawnSync(
      ["cargo", "test", "--locked", "-j", "2", "-p", "chaos-wire", "--lib", name, "--", "--test-threads=2"],
      { cwd: root, env: process.env, stdout: "pipe", stderr: "pipe" },
    );
    const output = `${child.stdout.toString()}\n${child.stderr.toString()}`;
    const failed = [...output.matchAll(/^test (.+) \.\.\. FAILED$/gm)].map(
      (match) => match[1]?.split("::").at(-1) ?? "",
    );
    return { started: /running 1 test\b/.test(output), success: child.success, failed, output };
  } catch (error) {
    return { started: false, success: false, failed: [], output: String(error) };
  }
}

const filter = process.env.BUN_OPERATION_MUTATION_FILTER;
const selected = (filter === undefined ? mutations : mutations.filter((row) => row.label.includes(filter))).map((row) => row.path === authority ? { ...row, ...authorityProbeEdit(root, row.pattern, row.replacement ?? "") } : row);
if (selected.length === 0) {
  console.error(`instrument error: no row matches ${filter}`);
  process.exit(3);
}
let verdict = 0;
const baselineDirectory = await mkdtemp(join(root, "scripts/probes/.bun-operation-baseline-"));
const baselinePath = join(baselineDirectory, "original");
try {
for (const row of selected) {
  const original = await Bun.file(row.path).bytes();
  await Bun.write(baselinePath, original);
  if (diffStat(baselinePath, row.path)) { console.error(`${row.label}: baseline bytes differ`); verdict = 3; break; }
  const text = new TextDecoder().decode(original);
  const found = occurrences(text, row.pattern);
  console.log(`${row.label}: positive control pattern matches=${found}`);
  if (found !== 1) { verdict = 3; break; }
  const replacement = row.replacement ?? "";
  if (row.pattern === replacement) { console.error(`${row.label}: zero-delta mutation`); verdict = 3; break; }
  const baseline = run(row.expectedFailure);
  if (!baseline.started || !baseline.success) {
    console.error(`${row.label}: baseline could not run cleanly\n${baseline.output}`);
    verdict = 3; break;
  }
  const mutant = new TextEncoder().encode(text.replace(row.pattern, replacement));
  try {
    await Bun.write(row.path, mutant);
    if (!identical(await Bun.file(row.path).bytes(), mutant)) throw new Error("mutation write differs");
    const changed = diffStat(baselinePath, row.path);
    if (!changed) throw new Error("mutant has empty git diff --stat");
    console.log(`${row.label}: byte delta -${original.length}/+${mutant.length}; mutated git diff --stat: ${changed}`);
    const result = run(row.expectedFailure);
    if (!result.started) {
      console.error(`${row.label}: mutated test could not start\n${result.output}`);
      verdict = 3;
    } else if (result.success || result.failed.length !== 1 || result.failed[0] !== row.expectedFailure) {
      console.error(`${row.label}: survived or unexpected failures: ${result.failed.join(", ")}\n${result.output}`);
      verdict = 1;
    } else {
      console.log(`${row.label}: red ${row.expectedFailure}; other failures: none`);
    }
  } catch (error) {
    console.error(`${row.label}: broken instrument: ${String(error)}`);
    verdict = 3;
  } finally {
    try {
      await Bun.write(row.path, original);
      const restored = identical(await Bun.file(row.path).bytes(), original);
      const cleanStat = diffStat(baselinePath, row.path);
      console.log(`${row.label}: source restored byte-identical=${restored}; restored git diff --stat=${cleanStat || "(empty)"}`);
      if (!restored || cleanStat) verdict = 3;
    } catch (error) {
      console.error(`${row.label}: restore failed: ${String(error)}`);
      verdict = 3;
    }
  }
  if (verdict !== 0) break;
}
} finally {
  await rm(baselineDirectory, { recursive: true, force: true });
}
process.exitCode = verdict;
