// Resolve + PIN the external binaries the suite drives.
//
// The suite spawns the real `aft` and `llmr-run` binaries from sibling checkouts'
// target/debug. Those checkouts are actively developed, so target/debug/aft can
// be mid-rebuild (or a broken intermediate) while the suite runs. To stay
// deterministic, snapshot each binary to a process-stable path ONCE at first use:
// every rig in a run then spawns that frozen copy, immune to a concurrent rebuild.
// A fresh run re-snapshots, so we still test the current build — just never a
// half-written one. Override with AFT_BIN / LLMR_RUN_BIN (e.g. CI pins explicitly).

import { copyFileSync, existsSync, mkdirSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";

const DEFAULT_AFT = join(homedir(), "Work/Projects/CortexKit/aft/target/debug/aft");
const LLM_RUNNER_TARGET = join(homedir(), "Work/Projects/CortexKit/llm-runner/target/debug");
const DEFAULT_LLMR_RUN = join(LLM_RUNNER_TARGET, "llmr-run");
// The llm-runner subc MODULE binary (the dual-subc-role coordinator subc supervises) and the
// management-surface CLIENT driver. The Phase-4 ship gate supervises the module + drives it
// with >=1 client, the same sibling-target/debug discovery as llmr-run.
const DEFAULT_LLMR_MODULE_SERVE = join(LLM_RUNNER_TARGET, "llmr-module-serve");
const DEFAULT_LLMR_SESSION = join(LLM_RUNNER_TARGET, "llmr-session");

const pinDir = join(tmpdir(), `cke2e-pinned-${process.pid}`);
const pinned = new Map<string, string>();

/** Snapshot `src` to a process-stable path once; return the frozen copy. */
function pin(src: string, name: string): string {
  if (!existsSync(src)) return src; // caller checks existence + skips
  const cached = pinned.get(name);
  if (cached) return cached;
  mkdirSync(pinDir, { recursive: true });
  const dest = join(pinDir, name);
  copyFileSync(src, dest);
  pinned.set(name, dest);
  return dest;
}

/** The aft binary path, pinned (env AFT_BIN wins, taken as already-stable). */
export function aftBin(): string {
  const env = process.env.AFT_BIN;
  if (env) return env;
  return pin(DEFAULT_AFT, "aft");
}

/** The llmr-run binary path, pinned (env LLMR_RUN_BIN wins). */
export function llmrRunBin(): string {
  const env = process.env.LLMR_RUN_BIN;
  if (env) return env;
  return pin(DEFAULT_LLMR_RUN, "llmr-run");
}

/** The llm-runner module-serve binary path, pinned (env LLMR_MODULE_SERVE_BIN wins). */
export function llmrModuleServeBin(): string {
  const env = process.env.LLMR_MODULE_SERVE_BIN;
  if (env) return env;
  return pin(DEFAULT_LLMR_MODULE_SERVE, "llmr-module-serve");
}

/** The llmr-session client driver path, pinned (env LLMR_SESSION_BIN wins). */
export function llmrSessionBin(): string {
  const env = process.env.LLMR_SESSION_BIN;
  if (env) return env;
  return pin(DEFAULT_LLMR_SESSION, "llmr-session");
}

/** Whether a resolved binary exists (for describe.if skip-gating). */
export function binExists(path: string): boolean {
  return existsSync(path);
}
