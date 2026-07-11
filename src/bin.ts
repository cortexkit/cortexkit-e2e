// Resolve + PIN the external binaries the suite drives.
//
// The suite spawns real module binaries from sibling checkouts' target trees
// (debug for the regular spine, release for Synapse). Those checkouts are actively developed, so target/debug/aft can
// be mid-rebuild (or a broken intermediate) while the suite runs. To stay
// deterministic, snapshot each binary to a process-stable path ONCE at first use:
// every rig in a run then spawns that frozen copy, immune to a concurrent rebuild.
// A fresh run re-snapshots, so we still test the current build — just never a
// half-written one. Environment overrides let CI pin every binary explicitly.

import { copyFileSync, existsSync, mkdirSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";

const DEFAULT_AFT = join(homedir(), "Work/Projects/CortexKit/aft/target/debug/aft");
const SUBCONSCIOUS_TARGET = join(homedir(), "Work/Projects/CortexKit/subconscious/target/debug");
const DEFAULT_SUBC_CORE = join(SUBCONSCIOUS_TARGET, "subc-core");
const DEFAULT_CK = join(SUBCONSCIOUS_TARGET, "ck");
const BROCA_TARGET = join(homedir(), "Work/Projects/CortexKit/llm-runner/target/debug");
// The supervised Broca module and its management-surface clients all come from one target tree.
const DEFAULT_BROCA_RUN = join(BROCA_TARGET, "broca-run");
const DEFAULT_BROCA_MODULE = join(BROCA_TARGET, "ck-broca");
const DEFAULT_BROCA_SESSION = join(BROCA_TARGET, "broca-session");
const SYNAPSE_TARGET = join(homedir(), "Work/Projects/CortexKit/synapse/target/release");
// Fleet ck-* binary naming: the synapse module builds as ck-synapse, its llama
// worker as ck-synapse-worker-llama (module_id stays "synapse").
const DEFAULT_SYNAPSE = join(SYNAPSE_TARGET, "ck-synapse");
const DEFAULT_SYNAPSE_WORKER_LLAMA = join(SYNAPSE_TARGET, "ck-synapse-worker-llama");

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

/** The subc-core daemon path, pinned (env SUBC_CORE_BIN wins). */
export function subcCoreBin(): string {
  const env = process.env.SUBC_CORE_BIN;
  if (env) return env;
  return pin(DEFAULT_SUBC_CORE, "subc-core");
}

/** The operator CLI path, pinned (env CK_BIN wins). */
export function ckBin(): string {
  const env = process.env.CK_BIN;
  if (env) return env;
  return pin(DEFAULT_CK, "ck");
}

/** The aft binary path, pinned (env AFT_BIN wins, taken as already-stable). */
export function aftBin(): string {
  const env = process.env.AFT_BIN;
  if (env) return env;
  return pin(DEFAULT_AFT, "aft");
}

export interface BrocaContract {
  moduleId: "broca";
  cargoPackage: "broca-module-serve";
  runBinaryName: "broca-run";
  moduleBinaryName: "ck-broca";
  sessionBinaryName: "broca-session";
  runBin: string;
  moduleBin: string;
  sessionBin: string;
  providerBaseUrlEnv: "BROCA_PROVIDER_BASE_URL";
  toolModuleEnv: "BROCA_TOOL_MODULE";
  transformModuleEnv: "BROCA_TRANSFORM_MODULE";
  idleTtlEnv: "BROCA_IDLE_TTL_MS";
  stateDirName: "broca-state";
  observeVerb: "subscribe";
}

/** Resolve the active Broca contract after the coordinated clean cut. */
export function brocaContract(): BrocaContract {
  return {
    moduleId: "broca",
    cargoPackage: "broca-module-serve",
    runBinaryName: "broca-run",
    moduleBinaryName: "ck-broca",
    sessionBinaryName: "broca-session",
    runBin: process.env.BROCA_RUN_BIN ?? pin(DEFAULT_BROCA_RUN, "broca-run"),
    moduleBin: process.env.BROCA_MODULE_BIN ?? pin(DEFAULT_BROCA_MODULE, "ck-broca"),
    sessionBin: process.env.BROCA_SESSION_BIN ?? pin(DEFAULT_BROCA_SESSION, "broca-session"),
    providerBaseUrlEnv: "BROCA_PROVIDER_BASE_URL",
    toolModuleEnv: "BROCA_TOOL_MODULE",
    transformModuleEnv: "BROCA_TRANSFORM_MODULE",
    idleTtlEnv: "BROCA_IDLE_TTL_MS",
    stateDirName: "broca-state",
    observeVerb: "subscribe",
  };
}

/** The ck-synapse module binary path, pinned (env SYNAPSE_BIN wins). */
export function synapseBin(): string {
  const env = process.env.SYNAPSE_BIN;
  if (env) return env;
  return pin(DEFAULT_SYNAPSE, "ck-synapse");
}

/** The ck-synapse-worker-llama worker binary path, pinned (env SYNAPSE_LLAMA_WORKER_BIN_SRC wins). */
export function synapseLlamaWorkerBin(): string {
  const env = process.env.SYNAPSE_LLAMA_WORKER_BIN_SRC;
  if (env) return env;
  return pin(DEFAULT_SYNAPSE_WORKER_LLAMA, "ck-synapse-worker-llama");
}

/** Whether a resolved binary exists (for describe.if skip-gating). */
export function binExists(path: string): boolean {
  return existsSync(path);
}
