/**
 * Appends one line per gate run to a durable file outside the repository.
 *
 * WHY THIS EXISTS: without it, nothing on the machine can answer "when did a gate last pass
 * here?". That question comes up whenever the host itself is suspect — a toolchain change, a
 * security policy that starts blocking process launches, a disk that filled — and answering
 * it by hand means guessing from whatever files happen to be lying around.
 *
 * Those files cannot answer it. SETUP ARTEFACTS ARE A BYPRODUCT, VERDICTS ARE NOT. A build
 * output, a copied binary, a temp directory all fall out of doing the work, so they survive
 * by accident and are tempting to reason from — but each proves only that something STARTED.
 * The pinned-binary directories this harness creates (see pin() in src/bin.ts) prove a copy
 * happened, one call before the spawn that would have proved the binary actually ran. An
 * OUTCOME exists only if something deliberately writes it down. Worse, cleanup destroys the
 * best witnesses: teardown is written by someone optimising for a tidy temp directory, with
 * no reason to imagine a later investigation, so the one file that proves a run succeeded is
 * usually the first thing deleted.
 *
 * Second consumer, and the reason the host fields are here: deciding whether an intermittent
 * failure is a regression or an unhealthy machine needs to know what else that machine was
 * doing at the time. Without a record, that can only be reconstructed while the condition
 * still holds — which is exactly when nobody has time to do it.
 *
 * DELIBERATELY OUTSIDE THE REPOSITORY: a record inside the tree would be deleted by the
 * clean-tree checks the gates rely on, reintroducing the same problem it exists to solve.
 */

import { appendFileSync, mkdirSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

/** One appended record. Field names are stable; readers may match on them. */
export interface RunLedgerEntry {
  /** RFC3339 UTC, when the run finished. */
  readonly finishedAt: string;
  /** Which gate ran, e.g. "Cross-module Bun test". */
  readonly label: string;
  readonly outcome: "pass" | "fail";
  /** Files the caller asked for, and how many completed successfully. */
  readonly expectedFiles: number;
  readonly completedFiles: number;
  readonly durationMs: number;
  /**
   * Wall time of each file that ran, in the order it ran, including a failing file. Kept so
   * "what makes this gate slow" is answered from history, not guessed: a file that grows
   * from 2 s to 40 s shows up here before anyone notices the gate got slower.
   */
  readonly fileDurationsMs?: Readonly<Record<string, number>>;
  /** Present only on failure: the first file that failed, and its exit code. */
  readonly failedFile?: string;
  readonly exitCode?: number;
  /** Enough host identity to tell one machine's history from another's. */
  readonly host: { readonly platform: string; readonly hostname: string };
}

/**
 * Resolves the ledger path, honouring XDG_STATE_HOME so a test can point it somewhere
 * disposable. Kept out of the repository tree on purpose.
 */
export function runLedgerPath(env: NodeJS.ProcessEnv = process.env): string {
  const stateHome = env.XDG_STATE_HOME?.trim();
  const base = stateHome !== undefined && stateHome !== "" ? stateHome : join(homedir(), ".local", "state");
  return join(base, "cortexkit", "cke2e-run-ledger.jsonl");
}

/**
 * Appends one record, returning whether it was written.
 *
 * A failure here NEVER changes a run's verdict: refusing to report a green suite because a
 * log line could not be appended would make a full disk look like a test failure. But it is
 * not swallowed either — an unwritable ledger prints its real error, because a record that
 * quietly stops being kept is worse than no record at all: the gap is invisible precisely
 * when someone later relies on the history being complete.
 */
export function appendRunLedgerEntry(entry: RunLedgerEntry, env: NodeJS.ProcessEnv = process.env): boolean {
  const path = runLedgerPath(env);
  try {
    mkdirSync(dirname(path), { recursive: true });
    appendFileSync(path, `${JSON.stringify(entry)}\n`, { encoding: "utf8", mode: 0o600 });
    return true;
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    console.error(`run ledger: could not append to ${path}: ${detail}`);
    return false;
  }
}
