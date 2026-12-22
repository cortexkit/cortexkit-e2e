import { afterEach, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { COMMIT_ALIASES_PATH, commitAliases, resolveCommit } from "../../scripts/commit-aliases.js";
import { verifyImmutableInputs } from "../../scripts/verify-chaos-aimock-bootstrap-v2-normative-inputs.js";

const ROOT = resolve(import.meta.dir, "../..");
const CAMPAIGN_BASE = "3cd333305918da3cffb5def7e10ea9756b589f72";
const REGATE_PATH = "docs/chaos-aimock-bootstrap-v2-regate.md";

// The one commit of this repository that tracked files name and the table leaves out.
// docs/chaos-aimock-bootstrap-v2-normative/normative-index.v1.json records it as
// designContentCommit, and it is only ever compared as a string.
// It is not in this history: the design landed again as DESIGN_LANDED, whose tree differs, so
// that commit can't be its alias. What the id stands for is the design document, and the test
// below checks that DESIGN_LANDED holds those exact bytes.
const DESIGN_CONTENT_COMMIT = "a00428d697c093e5c8deb61fb4aa2d1dec5e4f74";
const DESIGN_CONTENT_BLOB = "c4f2ce25176b30fc2f374d545e639e55d159e1bd";
const DESIGN_LANDED = "8778d0c5d5c6f827df8bcb5f6f0743e7817320ee";

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function git(cwd: string, args: string[], stdin = ""): string {
  const result = Bun.spawnSync(["git", ...args], { cwd, env: process.env, stdin: Buffer.from(stdin) });
  if (result.exitCode !== 0) throw new Error(`git ${args.join(" ")}: ${result.stderr.toString()}`);
  return result.stdout.toString().trim();
}

/** Which of these ids, full or abbreviated, name a commit that git can find in this checkout. */
function existingCommits(ids: readonly string[]): Set<string> {
  const lines = git(ROOT, ["cat-file", "--batch-check=%(objecttype)"], ids.map((id) => `${id}^{commit}\n`).join("")).split("\n");
  expect(lines).toHaveLength(ids.length);
  return new Set(ids.filter((_id, index) => lines[index] === "commit"));
}

function trackedIds(pattern: RegExp, paths: string[] = []): Map<string, string> {
  const pathById = new Map<string, string>();
  for (const path of git(ROOT, ["ls-files", "-z", "--", ...paths]).split("\0").filter(Boolean)) {
    // The table can't be evidence for its own entries.
    if (path === COMMIT_ALIASES_PATH) continue;
    for (const [id] of readFileSync(join(ROOT, path), "latin1").matchAll(pattern)) pathById.set(id, path);
  }
  expect(pathById.size).toBeGreaterThan(0);
  return pathById;
}

/** A repository with two commits on the current branch and one on a side branch. */
function fixture(): { root: string; first: string; second: string; side: string } {
  const root = mkdtempSync(join(tmpdir(), "commit-aliases-"));
  roots.push(root);
  git(root, ["init", "--quiet", "--initial-branch=main"]);
  const commit = (content: string): string => {
    writeFileSync(join(root, "file"), content);
    git(root, ["add", "file"]);
    git(root, ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--quiet", "-m", content]);
    return git(root, ["rev-parse", "HEAD"]);
  };
  const first = commit("first");
  git(root, ["checkout", "--quiet", "-b", "side"]);
  const side = commit("side");
  git(root, ["checkout", "--quiet", "main"]);
  return { root, first, second: commit("second"), side };
}

test("every entry resolves to a commit in this history", () => {
  for (const original of Object.keys(commitAliases)) expect(resolveCommit(original).resolved).toBe(commitAliases[original]!);
});

test("an id outside the table is refused by name", () => {
  const { root, first, second } = fixture();
  expect(() => resolveCommit(second, { [first]: first }, root)).toThrow(`${second} is not in ${COMMIT_ALIASES_PATH}`);
  expect(() => resolveCommit("constructor", { [first]: first }, root)).toThrow(`constructor is not in ${COMMIT_ALIASES_PATH}`);
});

test("a target that is not a commit in the current branch's history is refused", () => {
  const { root, first, side } = fixture();
  const original = "1".repeat(40);
  const absent = "2".repeat(40);
  const tree = git(root, ["rev-parse", "HEAD^{tree}"]);
  expect(() => resolveCommit(original, { [original]: side }, root)).toThrow(`${original} (read from ${side}) is not an ancestor of HEAD`);
  expect(() => resolveCommit(original, { [original]: absent }, root)).toThrow(`${original} (read from ${absent}) does not exist`);
  expect(() => resolveCommit(original, { [original]: tree }, root)).toThrow("is a tree, not a commit");
  expect(() => resolveCommit(original, { [original]: "HEAD" }, root)).toThrow("not a full commit id");
  expect(() => resolveCommit(original, { [original]: first, [absent]: first }, root)).toThrow(`${original} and ${absent} both map to ${first}`);
});

test("a moved commit is reported with both ids, an unmoved one with its own", () => {
  const { root, first } = fixture();
  const original = "1".repeat(40);
  expect(resolveCommit(original, { [original]: first }, root)).toEqual({ original, resolved: first, label: `${original} (read from ${first})` });
  expect(resolveCommit(first, { [first]: first }, root)).toEqual({ original: first, resolved: first, label: first });
});

test("a wrong target that exists fails on the pinned hash and names the file", async () => {
  // The oldest version of this schema differs from the pinned one, and the commit that added it
  // is an ancestor of HEAD, so everything except the hash accepts it.
  const path = "src/chaos/schema/aimock-freshness-lease.v1.schema.json";
  const wrong = git(ROOT, ["log", "--format=%H", "--reverse", "HEAD", "--", path]).split("\n")[0]!;
  await expect(verifyImmutableInputs({ ...commitAliases, [CAMPAIGN_BASE]: wrong })).rejects.toThrow(
    `existing v1 binding at ${CAMPAIGN_BASE} (read from ${wrong}) does not match its pinned SHA-256: ${path}`,
  );
}, 30_000);

test("the table holds exactly this repository's own commits that tracked files name", () => {
  const named = [...trackedIds(/(?<![0-9A-Za-z])[0-9a-f]{40}(?![0-9A-Za-z])/g).keys()];
  const existing = existingCommits(named);
  // After a history rewrite the recorded ids no longer exist, so being a key also counts. An id
  // that exists but isn't a key is a new pin without an entry; a key nothing names is left over.
  const own = named.filter((id) => existing.has(id) || Object.hasOwn(commitAliases, id));
  expect(own.filter((id) => id !== DESIGN_CONTENT_COMMIT).sort()).toEqual(Object.keys(commitAliases).sort());
});

test("the design content commit stays outside the table and its document is in this history", () => {
  expect(() => resolveCommit(DESIGN_CONTENT_COMMIT)).toThrow(`${DESIGN_CONTENT_COMMIT} is not in ${COMMIT_ALIASES_PATH}`);
  expect(git(ROOT, ["rev-parse", `${resolveCommit(DESIGN_LANDED).resolved}:${REGATE_PATH}`])).toBe(DESIGN_CONTENT_BLOB);
});

// An abbreviated id can't be looked up in the table, so code that reads git with one breaks
// silently when history is rewritten. Prose under docs/ may still abbreviate.
test("no code names one of this repository's commits by an abbreviated id", () => {
  const pathById = trackedIds(/(?<![0-9A-Za-z_])(?=[0-9]*[a-f])(?=[a-f]*[0-9])[0-9a-f]{7,39}(?![0-9A-Za-z_])/g, ["scripts", "src", "tests", "chaos", ".github"]);
  const ids = [...pathById.keys()];
  const existing = existingCommits(ids);
  const own = ids.filter((id) => existing.has(id) || Object.keys(commitAliases).some((original) => original.startsWith(id)));
  expect(own.map((id) => `${pathById.get(id)}: ${id}`)).toEqual([]);
});
