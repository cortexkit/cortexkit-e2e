// Finds this repository's own old commits by the id that tracked files record for them.
//
// Several files name commits of this repository by id. Some of them can't be edited, because
// docs/chaos-aimock-bootstrap-v2-normative/normative-index.v1.json pins their SHA-256. Rewriting
// history gives every commit a new id, so the recorded ids stop existing in git.
// chaos/commit-aliases.json maps each recorded id to the commit that holds the same content in
// the current history.
//
// Use a resolved id only to read from git. Comparisons, reports and evidence keep the original
// id, because that is the one the hashed files contain. A caller that checks what it read
// against a pinned hash must keep doing so: the table says where to look, not what is correct.
import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import commitAliasesJson from "../chaos/commit-aliases.json" with { type: "json" };

export type CommitAliases = Readonly<Record<string, string>>;

export type ResolvedCommit = {
  /** The id tracked files record. */
  readonly original: string;
  /** The id to hand to git. */
  readonly resolved: string;
  /** How to name the commit in output: both ids when they differ, otherwise just the one. */
  readonly label: string;
};

export const COMMIT_ALIASES_PATH = "chaos/commit-aliases.json";
export const commitAliases: CommitAliases = Object.freeze(commitAliasesJson);

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const COMMIT_ID = /^[0-9a-f]{40}$/;

function refuse(message: string): never {
  throw new Error(`commit alias refused: ${message}`);
}

function assertTableShape(aliases: CommitAliases): void {
  const originalByTarget = new Map<string, string>();
  for (const [original, target] of Object.entries(aliases)) {
    if (!COMMIT_ID.test(original)) refuse(`key ${original} is not a full commit id`);
    if (typeof target !== "string" || !COMMIT_ID.test(target)) refuse(`${original} maps to ${String(target)}, which is not a full commit id`);
    const other = originalByTarget.get(target);
    if (other !== undefined) refuse(`${other} and ${original} both map to ${target}`);
    originalByTarget.set(target, original);
  }
}

export function resolveCommit(original: string, aliases: CommitAliases = commitAliases, root: string = ROOT): ResolvedCommit {
  assertTableShape(aliases);
  // hasOwn, so a name such as "constructor" can't be answered by the object's prototype.
  const resolved = Object.hasOwn(aliases, original) ? aliases[original] : undefined;
  if (resolved === undefined) refuse(`${original} is not in ${COMMIT_ALIASES_PATH}`);
  const label = resolved === original ? original : `${original} (read from ${resolved})`;

  const git = (...args: string[]) => {
    const result = spawnSync("git", args, { cwd: root, encoding: "utf8" });
    if (result.error !== undefined) refuse(`cannot run git to check ${label}: ${result.error.message}`);
    return result;
  };
  const type = git("cat-file", "-t", resolved);
  if (type.status !== 0) refuse(`${label} does not exist in this checkout: ${type.stderr.trim()}`);
  if (type.stdout.trim() !== "commit") refuse(`${label} is a ${type.stdout.trim()}, not a commit`);
  const ancestry = git("merge-base", "--is-ancestor", resolved, "HEAD");
  if (ancestry.status === 1) refuse(`${label} is not an ancestor of HEAD`);
  if (ancestry.status !== 0) refuse(`cannot check that ${label} is an ancestor of HEAD: ${ancestry.stderr.trim()}`);
  return { original, resolved, label };
}
