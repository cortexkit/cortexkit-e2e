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
const DEFAULT_LLMR_RUN = join(homedir(), "Work/Projects/CortexKit/llm-runner/target/debug/llmr-run");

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

/** Whether a resolved binary exists (for describe.if skip-gating). */
export function binExists(path: string): boolean {
  return existsSync(path);
}
