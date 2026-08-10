#!/usr/bin/env bun

/**
 * Records the floating sibling commits as durable material for a rollback experiment.
 *
 * WHY THIS EXISTS: the nightly's ten default-branch checkouts are deliberately allowed to
 * move independently. A failing run can therefore name several plausible changes, but it
 * cannot reconstruct the previous inputs after those branches have moved again. This ledger
 * is a substrate, not a diagnosis report: the last-green set lets an investigator rerun the
 * suite while pinning one sibling back at a time and converge on the cause. It is especially
 * important for siblings that have no reviewed pin coverage anywhere else.
 *
 * Only a green run writes the last-green baseline. A failure reads that baseline, reports
 * movement when the two repository sets agree, and explicitly refuses to guess when the
 * baseline is absent, unreadable, or disagrees with the current set.
 */

import { appendFileSync, existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { spawnSync } from "node:child_process";

export const SIBLING_COMMIT_SNAPSHOT_SCHEMA = "cortexkit.e2e-sibling-commits/v1" as const;
export const LAST_GREEN_SIBLING_COMMIT_SCHEMA = "cortexkit.e2e-sibling-commits-last-green/v1" as const;

export interface SiblingCommit {
  readonly repository: string;
  readonly sha: string;
  readonly committedAt: string;
}

export interface SiblingCommitSnapshot {
  readonly schemaVersion: typeof SIBLING_COMMIT_SNAPSHOT_SCHEMA;
  readonly recordedAt: string;
  readonly commits: readonly SiblingCommit[];
}

export interface LastGreenSiblingCommitBaseline {
  readonly schemaVersion: typeof LAST_GREEN_SIBLING_COMMIT_SCHEMA;
  /** When the last green run wrote this baseline, not when its commits were authored. */
  readonly baselineRecordedAt: string;
  readonly commits: readonly SiblingCommit[];
}

type FinalizeOutcome = "success" | "failure" | "cancelled";

interface FinalizeOptions {
  readonly currentPath: string;
  readonly baselinePath: string;
  readonly outcome: FinalizeOutcome;
  readonly summaryPath?: string;
  readonly outputPath?: string;
  readonly now?: Date;
}

function usage(): never {
  throw new Error(
    "usage: bun scripts/sibling-commit-ledger.ts record --root <workspace> --output <snapshot.json> [--exclude <directory>] [--summary <path>] | " +
      "finalize --current <snapshot.json> --baseline <last-green.json> --outcome <success|failure|cancelled>",
  );
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function requiredString(value: unknown, label: string): string {
  if (typeof value !== "string" || value.length === 0) throw new Error(`${label} must be a non-empty string`);
  return value;
}

function validIsoDate(value: unknown, label: string): string {
  const text = requiredString(value, label);
  if (Number.isNaN(Date.parse(text))) throw new Error(`${label} must be an ISO date`);
  return text;
}

function parseCommits(value: unknown, label: string): SiblingCommit[] {
  if (!Array.isArray(value) || value.length === 0) throw new Error(`${label}.commits must be a non-empty array`);
  const commits: SiblingCommit[] = [];
  const names = new Set<string>();
  for (const [index, entry] of value.entries()) {
    if (!isRecord(entry)) throw new Error(`${label}.commits[${index}] must be an object`);
    const repository = requiredString(entry.repository, `${label}.commits[${index}].repository`);
    if (!/^[A-Za-z0-9._-]+$/.test(repository)) throw new Error(`${label}.commits[${index}].repository is malformed`);
    if (names.has(repository)) throw new Error(`${label}.commits contains duplicate repository ${repository}`);
    names.add(repository);
    const sha = requiredString(entry.sha, `${label}.commits[${index}].sha`);
    if (!/^[a-f0-9]{40}$/.test(sha)) throw new Error(`${label}.commits[${index}].sha must be a lowercase full Git SHA`);
    commits.push({ repository, sha, committedAt: validIsoDate(entry.committedAt, `${label}.commits[${index}].committedAt`) });
  }
  return commits.sort((left, right) => left.repository.localeCompare(right.repository));
}

function parseSnapshot(value: unknown, path: string): SiblingCommitSnapshot {
  if (!isRecord(value) || value.schemaVersion !== SIBLING_COMMIT_SNAPSHOT_SCHEMA) throw new Error(`${path} is not a sibling commit snapshot`);
  return {
    schemaVersion: SIBLING_COMMIT_SNAPSHOT_SCHEMA,
    recordedAt: validIsoDate(value.recordedAt, `${path}.recordedAt`),
    commits: parseCommits(value.commits, path),
  };
}

function parseBaseline(value: unknown, path: string): LastGreenSiblingCommitBaseline {
  if (!isRecord(value) || value.schemaVersion !== LAST_GREEN_SIBLING_COMMIT_SCHEMA) throw new Error(`${path} is not a last-green sibling commit baseline`);
  return {
    schemaVersion: LAST_GREEN_SIBLING_COMMIT_SCHEMA,
    baselineRecordedAt: validIsoDate(value.baselineRecordedAt, `${path}.baselineRecordedAt`),
    commits: parseCommits(value.commits, path),
  };
}

function readJson(path: string): unknown {
  return JSON.parse(readFileSync(path, "utf8")) as unknown;
}

export function readSiblingCommitSnapshot(path: string): SiblingCommitSnapshot {
  return parseSnapshot(readJson(path), path);
}

export function readLastGreenSiblingCommitBaseline(path: string): LastGreenSiblingCommitBaseline {
  return parseBaseline(readJson(path), path);
}

function command(cwd: string, args: string[], label: string): string {
  const result = spawnSync("git", ["-C", cwd, ...args], { encoding: "utf8" });
  if (result.error !== undefined || result.status !== 0) throw new Error(`cannot resolve ${label} in ${cwd}`);
  return result.stdout.trim();
}

function discoverSiblingCheckouts(rootInput: string, excludedInputs: readonly string[]): string[] {
  const root = realpathSync(resolve(rootInput));
  const excluded = new Set(excludedInputs.map((path) => realpathSync(resolve(root, path))));
  const checkouts: string[] = [];
  for (const entry of readdirSync(root, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const checkout = realpathSync(join(root, entry.name));
    if (excluded.has(checkout)) continue;
    // actions/checkout uses either a .git directory or a .git file for worktrees.
    if (!existsSync(join(checkout, ".git"))) continue;
    if (command(checkout, ["rev-parse", "--show-toplevel"], "repository root") !== checkout) continue;
    checkouts.push(checkout);
  }
  if (checkouts.length === 0) throw new Error(`no sibling Git checkouts found under ${root}`);
  return checkouts.sort((left, right) => basename(left).localeCompare(basename(right)));
}

function writeJsonAtomically(path: string, value: unknown): void {
  mkdirSync(dirname(path), { recursive: true });
  const temporary = join(dirname(path), `.${basename(path)}.${process.pid}.tmp`);
  try {
    writeFileSync(temporary, `${JSON.stringify(value, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
    renameSync(temporary, path);
  } catch (error) {
    try {
      unlinkSync(temporary);
    } catch {
      // Preserve the original write error; cleanup is only best effort.
    }
    throw error;
  }
}

function appendSummary(path: string | undefined, content: string): void {
  if (path === undefined || path === "") return;
  try {
    appendFileSync(path, `${content}\n`, { encoding: "utf8" });
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    console.error(`sibling commit ledger: could not write report to ${path}: ${detail}`);
  }
}

function setOutput(path: string | undefined, name: string, value: string): void {
  if (path === undefined || path === "") return;
  try {
    appendFileSync(path, `${name}=${value}\n`, { encoding: "utf8" });
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    console.error(`sibling commit ledger: could not write workflow output to ${path}: ${detail}`);
  }
}

function formatAge(when: string, now: Date): string {
  const elapsedMs = Math.max(0, now.getTime() - Date.parse(when));
  const nights = Math.floor(elapsedMs / (24 * 60 * 60 * 1000));
  if (nights === 0) return "less than one night ago";
  return `${nights} night${nights === 1 ? "" : "s"} ago`;
}

function commitMap(commits: readonly SiblingCommit[]): Map<string, SiblingCommit> {
  return new Map(commits.map((commit) => [commit.repository, commit]));
}

function names(commits: readonly SiblingCommit[]): string[] {
  return commits.map((commit) => commit.repository).sort((left, right) => left.localeCompare(right));
}

function sameNames(left: readonly SiblingCommit[], right: readonly SiblingCommit[]): boolean {
  const leftNames = names(left);
  const rightNames = names(right);
  return leftNames.length === rightNames.length && leftNames.every((name, index) => name === rightNames[index]);
}

export function recordSiblingCommits(root: string, outputPath: string, excluded: readonly string[] = [], summaryPath?: string, now = new Date()): SiblingCommitSnapshot {
  const checkouts = discoverSiblingCheckouts(root, excluded);
  const commits: SiblingCommit[] = checkouts.map((checkout) => ({
    repository: basename(checkout),
    sha: command(checkout, ["rev-parse", "HEAD"], "HEAD"),
    committedAt: command(checkout, ["show", "-s", "--format=%cI", "HEAD"], "commit date"),
  }));
  for (const commit of commits) {
    if (!/^[a-f0-9]{40}$/.test(commit.sha)) throw new Error(`resolved SHA is malformed for ${commit.repository}`);
    validIsoDate(commit.committedAt, `commit date for ${commit.repository}`);
  }
  const snapshot: SiblingCommitSnapshot = {
    schemaVersion: SIBLING_COMMIT_SNAPSHOT_SCHEMA,
    recordedAt: now.toISOString(),
    commits: commits.sort((left, right) => left.repository.localeCompare(right.repository)),
  };
  writeJsonAtomically(outputPath, snapshot);
  appendSummary(
    summaryPath,
    [
      "### Sibling commits under test",
      "",
      "| repository | commit | committed |",
      "| --- | --- | --- |",
      ...snapshot.commits.map((commit) => `| ${commit.repository} | \`${commit.sha}\` | ${commit.committedAt} |`),
    ].join("\n"),
  );
  return snapshot;
}

function readBaselineForReport(path: string): { baseline?: LastGreenSiblingCommitBaseline; reason?: string } {
  try {
    return { baseline: readLastGreenSiblingCommitBaseline(path) };
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return { reason: detail };
  }
}

function reportMovement(current: SiblingCommitSnapshot, baseline: LastGreenSiblingCommitBaseline, now: Date): string {
  const header = [
    "### Sibling commit movement since last green run",
    `Last green: ${baseline.baselineRecordedAt} (${formatAge(baseline.baselineRecordedAt, now)}).`,
  ];
  if (!sameNames(current.commits, baseline.commits)) {
    const currentNames = new Set(names(current.commits));
    const baselineNames = new Set(names(baseline.commits));
    const missing = names(baseline.commits).filter((name) => !currentNames.has(name));
    const unexpected = names(current.commits).filter((name) => !baselineNames.has(name));
    return [
      ...header,
      "",
      "BASELINE DISAGREEMENT: the repository sets differ; movement was not calculated.",
      `Missing from current run: ${missing.length === 0 ? "none" : missing.join(", ")}.`,
      `Unexpected in current run: ${unexpected.length === 0 ? "none" : unexpected.join(", ")}.`,
    ].join("\n");
  }

  const currentByName = commitMap(current.commits);
  const baselineByName = commitMap(baseline.commits);
  const moved = names(current.commits).filter((repository) => currentByName.get(repository)?.sha !== baselineByName.get(repository)?.sha);
  if (moved.length === 0) return [...header, "", "No repositories moved since the last green run.", ""].join("\n");
  return [
    ...header,
    "",
    "Repositories moved since the last green run:",
    ...moved.map((repository) => `- **${repository}**: \`${baselineByName.get(repository)!.sha}\` -> \`${currentByName.get(repository)!.sha}\``),
  ].join("\n");
}

export function finalizeSiblingCommitLedger(options: FinalizeOptions): { baselineUpdated: boolean; report: string } {
  const now = options.now ?? new Date();
  if (options.outcome === "success") {
    let current: SiblingCommitSnapshot;
    try {
      current = readSiblingCommitSnapshot(options.currentPath);
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      const report = `### Sibling commit baseline\n\nERROR: could not read the current sibling commit set; last-green baseline was not changed.\n\n${detail}`;
      appendSummary(options.summaryPath, report);
      setOutput(options.outputPath, "baseline-updated", "false");
      return { baselineUpdated: false, report };
    }
    const baseline: LastGreenSiblingCommitBaseline = {
      schemaVersion: LAST_GREEN_SIBLING_COMMIT_SCHEMA,
      baselineRecordedAt: now.toISOString(),
      commits: current.commits,
    };
    try {
      writeJsonAtomically(options.baselinePath, baseline);
    } catch (error) {
      const detail = error instanceof Error ? error.message : String(error);
      console.error(`sibling commit ledger: could not update ${options.baselinePath}: ${detail}`);
      const report = `### Sibling commit baseline\n\nERROR: could not update the last-green baseline; it remains unchanged.\n\n${detail}`;
      appendSummary(options.summaryPath, report);
      setOutput(options.outputPath, "baseline-updated", "false");
      return { baselineUpdated: false, report };
    }
    const report = `### Sibling commit baseline\n\nLast green baseline updated at ${baseline.baselineRecordedAt} for ${baseline.commits.length} repositories.`;
    appendSummary(options.summaryPath, report);
    setOutput(options.outputPath, "baseline-updated", "true");
    return { baselineUpdated: true, report };
  }

  const loaded = readBaselineForReport(options.baselinePath);
  if (loaded.baseline === undefined) {
    const report = [
      "### Sibling commit movement since last green run",
      "",
      `NO BASELINE: no usable last-green sibling commit baseline is available; movement cannot be determined. (${loaded.reason})`,
    ].join("\n");
    appendSummary(options.summaryPath, report);
    setOutput(options.outputPath, "baseline-updated", "false");
    return { baselineUpdated: false, report };
  }

  let current: SiblingCommitSnapshot;
  try {
    current = readSiblingCommitSnapshot(options.currentPath);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    const report = [
      "### Sibling commit movement since last green run",
      `Last green: ${loaded.baseline.baselineRecordedAt} (${formatAge(loaded.baseline.baselineRecordedAt, now)}).`,
      "",
      `CURRENT SET UNAVAILABLE: movement cannot be determined. (${detail})`,
    ].join("\n");
    appendSummary(options.summaryPath, report);
    setOutput(options.outputPath, "baseline-updated", "false");
    return { baselineUpdated: false, report };
  }

  const report = reportMovement(current, loaded.baseline, now);
  appendSummary(options.summaryPath, report);
  setOutput(options.outputPath, "baseline-updated", "false");
  return { baselineUpdated: false, report };
}

function parseRecordArguments(args: readonly string[]): { root: string; output: string; excludes: string[]; summary?: string } {
  let root: string | undefined;
  let output: string | undefined;
  let summary: string | undefined;
  const excludes: string[] = [];
  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index];
    const value = args[index + 1];
    if ((argument === "--root" || argument === "--output" || argument === "--summary" || argument === "--exclude") && value !== undefined) {
      if (argument === "--root") root = value;
      else if (argument === "--output") output = value;
      else if (argument === "--summary") summary = value;
      else excludes.push(value);
      index += 1;
      continue;
    }
    usage();
  }
  if (root === undefined || output === undefined) usage();
  return { root, output, excludes, ...(summary === undefined ? {} : { summary }) };
}

function parseFinalizeArguments(args: readonly string[]): { current: string; baseline: string; outcome: FinalizeOutcome; summary?: string; output?: string } {
  let current: string | undefined;
  let baseline: string | undefined;
  let outcome: FinalizeOutcome | undefined;
  let summary: string | undefined;
  let output: string | undefined;
  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index];
    const value = args[index + 1];
    if ((argument === "--current" || argument === "--baseline" || argument === "--outcome" || argument === "--summary" || argument === "--output") && value !== undefined) {
      if (argument === "--current") current = value;
      else if (argument === "--baseline") baseline = value;
      else if (argument === "--outcome") outcome = value as FinalizeOutcome;
      else if (argument === "--summary") summary = value;
      else output = value;
      index += 1;
      continue;
    }
    usage();
  }
  if (current === undefined || baseline === undefined || outcome === undefined || !["success", "failure", "cancelled"].includes(outcome)) usage();
  return { current, baseline, outcome, ...(summary === undefined ? {} : { summary }), ...(output === undefined ? {} : { output }) };
}

async function main(): Promise<void> {
  const [mode, ...args] = process.argv.slice(2);
  if (mode === "record") {
    const parsed = parseRecordArguments(args);
    const snapshot = recordSiblingCommits(parsed.root, parsed.output, parsed.excludes, parsed.summary ?? process.env.GITHUB_STEP_SUMMARY);
    console.log(`Recorded ${snapshot.commits.length} sibling commits at ${parsed.output}.`);
    return;
  }
  if (mode === "finalize") {
    const parsed = parseFinalizeArguments(args);
    const result = finalizeSiblingCommitLedger({
      currentPath: parsed.current,
      baselinePath: parsed.baseline,
      outcome: parsed.outcome,
      summaryPath: parsed.summary ?? process.env.GITHUB_STEP_SUMMARY,
      outputPath: parsed.output ?? process.env.GITHUB_OUTPUT,
    });
    console.log(result.report);
    return;
  }
  usage();
}

if (import.meta.main) {
  try {
    await main();
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
