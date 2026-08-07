// Resolve + PIN the external binaries the suite drives.
//
// The suite spawns real module binaries from sibling checkouts' target trees
// (debug for the regular spine, release for Synapse). Those checkouts are actively developed, so target/debug/aft can
// be mid-rebuild (or a broken intermediate) while the suite runs. To stay
// deterministic, snapshot each binary to a process-stable path ONCE at first use:
// every rig in a run then spawns that frozen copy, immune to a concurrent rebuild.
// A fresh run re-snapshots, so we still test the current build — just never a
// half-written one. Environment overrides let CI pin every binary explicitly.

import { createHash } from "node:crypto";
import { constants, copyFileSync, existsSync, mkdirSync, mkdtempSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";

const DEFAULT_AFT = join(homedir(), "Work/Projects/CortexKit/aft/target/debug/aft");
const SUBCONSCIOUS_TARGET = join(homedir(), "Work/Projects/CortexKit/subconscious/target/debug");
const DEFAULT_SUBC_CORE = join(SUBCONSCIOUS_TARGET, "ck-subc");
const DEFAULT_CK = join(SUBCONSCIOUS_TARGET, "ck");
const BROCA_TARGET = join(homedir(), "Work/Projects/CortexKit/broca/target/debug");
// The supervised Broca module and its management-surface clients all come from one target tree.
const DEFAULT_BROCA_RUN = join(BROCA_TARGET, "broca-run");
const DEFAULT_BROCA_MODULE = join(BROCA_TARGET, "ck-broca");
const DEFAULT_BROCA_SESSION = join(BROCA_TARGET, "broca-session");
// The federation module. Its repository and crate are still named subc-federation
// and fed-module; the fleet renamed the MODULE and its deployed binary to
// callosum/ck-callosum, and the crate's own [[bin]] is still fed-module, so the
// built artifact carries the old name while the module id is the new one.
const CALLOSUM_TARGET = join(homedir(), "Work/Projects/CortexKit/callosum/target/debug");
const DEFAULT_CALLOSUM = join(CALLOSUM_TARGET, "fed-module");
const SYNAPSE_TARGET = join(homedir(), "Work/Projects/CortexKit/synapse/target/release");
// Fleet ck-* binary naming: the synapse module builds as ck-synapse, its llama
// worker as ck-synapse-worker-llama (module_id stays "synapse").
const DEFAULT_SYNAPSE = join(SYNAPSE_TARGET, "ck-synapse");
const DEFAULT_SYNAPSE_WORKER_LLAMA = join(SYNAPSE_TARGET, "ck-synapse-worker-llama");

const pinDir = mkdtempSync(join(tmpdir(), "cke2e-pinned-"));
const pinned = new Map<string, string>();

/** Snapshot `src` to a process-stable, single-link path once; return the frozen copy. */
function pin(src: string, name: string): string {
  if (!existsSync(src)) return src; // caller checks existence + skips
  const source = resolve(src);
  const key = `${name}\0${source}`;
  const cached = pinned.get(key);
  if (cached) return cached;
  const sourceDir = createHash("sha256").update(key).digest("hex").slice(0, 16);
  const destinationDir = join(pinDir, sourceDir);
  const destination = join(destinationDir, name);
  mkdirSync(destinationDir);
  copyFileSync(source, destination, constants.COPYFILE_EXCL);
  pinned.set(key, destination);
  return destination;
}

/** The ck-subc daemon path, selected by SUBC_CORE_BIN when set and then pinned. */
export function subcCoreBin(): string {
  return pin(process.env.SUBC_CORE_BIN ?? DEFAULT_SUBC_CORE, "ck-subc");
}

/** The operator CLI path, selected by CK_BIN when set and then pinned. */
export function ckBin(): string {
  return pin(process.env.CK_BIN ?? DEFAULT_CK, "ck");
}

/** The AFT path, selected by AFT_BIN when set and then pinned. */
export function aftBin(): string {
  return pin(process.env.AFT_BIN ?? DEFAULT_AFT, "aft");
}

/** The callosum federation module path, selected by CALLOSUM_BIN when set and then pinned. */
export function callosumBin(): string {
  return pin(process.env.CALLOSUM_BIN ?? DEFAULT_CALLOSUM, "fed-module");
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
    runBin: pin(process.env.BROCA_RUN_BIN ?? DEFAULT_BROCA_RUN, "broca-run"),
    moduleBin: pin(process.env.BROCA_MODULE_BIN ?? DEFAULT_BROCA_MODULE, "ck-broca"),
    sessionBin: pin(process.env.BROCA_SESSION_BIN ?? DEFAULT_BROCA_SESSION, "broca-session"),
    providerBaseUrlEnv: "BROCA_PROVIDER_BASE_URL",
    toolModuleEnv: "BROCA_TOOL_MODULE",
    transformModuleEnv: "BROCA_TRANSFORM_MODULE",
    idleTtlEnv: "BROCA_IDLE_TTL_MS",
    stateDirName: "broca-state",
    observeVerb: "subscribe",
  };
}

/** The ck-synapse path, selected by SYNAPSE_BIN when set and then pinned. */
export function synapseBin(): string {
  return pin(process.env.SYNAPSE_BIN ?? DEFAULT_SYNAPSE, "ck-synapse");
}

/** The llama worker path, selected by SYNAPSE_LLAMA_WORKER_BIN when set and then pinned. */
export function synapseLlamaWorkerBin(): string {
  return pin(process.env.SYNAPSE_LLAMA_WORKER_BIN ?? DEFAULT_SYNAPSE_WORKER_LLAMA, "ck-synapse-worker-llama");
}

/** Whether a resolved binary exists (for describe.if skip-gating). */
export function binExists(path: string): boolean {
  return existsSync(path);
}
