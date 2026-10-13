#!/usr/bin/env bun
import { spawnSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { checkoutOriginMatchesPin } from "../src/chaos/checkout-origin-alias.js";

interface CheckoutRecord {
  sourceRepository: string;
  expectedGitSha: string;
  observedGitSha: string;
  originUrl: string;
  headTreeSha: string;
  detachedHead: true;
  cleanTrackedAndUntracked: true;
  recursiveSubmodulesClean: true;
  checkoutPath: string;
  declaredTag?: string;
  observedTagCommitSha?: string;
}

function usage(): never {
  throw new Error("usage: bun scripts/record-checkout-provenance.ts <output.json> <https-repository,full-sha,path[,reviewed-tag]>...");
}

const outputPath = process.argv[2];
const specifications = process.argv.slice(3);
if (outputPath === undefined || specifications.length === 0) usage();
const records: CheckoutRecord[] = [];
const repositories = new Set<string>();
const paths = new Set<string>();
for (const specification of specifications) {
  const [sourceRepository, expectedGitSha, checkoutPathInput, reviewedTag, extra] = specification.split(",");
  if (sourceRepository === undefined || expectedGitSha === undefined || checkoutPathInput === undefined || extra !== undefined) usage();
  if (!/^https:\/\/[^\s]+$/.test(sourceRepository)) throw new Error(`invalid source repository: ${sourceRepository}`);
  if (!/^[a-f0-9]{40}$/.test(expectedGitSha)) throw new Error(`expected full lowercase Git SHA for ${sourceRepository}`);
  const checkoutPath = resolve(checkoutPathInput);
  if (repositories.has(sourceRepository)) throw new Error(`duplicate source repository: ${sourceRepository}`);
  if (paths.has(checkoutPath)) throw new Error(`duplicate checkout path: ${checkoutPath}`);
  repositories.add(sourceRepository);
  paths.add(checkoutPath);

  const result = spawnSync("git", ["-C", checkoutPath, "rev-parse", "HEAD"], { encoding: "utf8" });
  if (result.error !== undefined || result.status !== 0) throw new Error(`cannot observe checkout HEAD for ${sourceRepository}`);
  const observedGitSha = result.stdout.trim();
  if (observedGitSha !== expectedGitSha) {
    throw new Error(`checkout SHA mismatch for ${sourceRepository}: expected ${expectedGitSha}, observed ${observedGitSha}`);
  }
  const observe = (args: string[], label: string): string => { const observed = spawnSync("git", ["-C", checkoutPath, ...args], { encoding: "utf8" }); if (observed.error !== undefined || observed.status !== 0) throw new Error(`cannot observe checkout ${label} for ${sourceRepository}`); return observed.stdout.trim(); };
  const originUrl = observe(["remote", "get-url", "origin"], "origin");
  if (!checkoutOriginMatchesPin(sourceRepository, expectedGitSha, { sourceRepository, originUrl, observedGitSha })) throw new Error(`checkout origin mismatch for ${sourceRepository}`);
  const symbolic = spawnSync("git", ["-C", checkoutPath, "symbolic-ref", "-q", "HEAD"], { encoding: "utf8" });
  if (symbolic.status === 0) throw new Error(`checkout HEAD is not detached for ${sourceRepository}`);
  const headTreeSha = observe(["rev-parse", "HEAD^{tree}"], "HEAD tree");
  if (!/^[a-f0-9]{40}$/.test(headTreeSha)) throw new Error(`checkout tree SHA is malformed for ${sourceRepository}`);
  if (observe(["status", "--porcelain=v1", "--untracked-files=all", "--ignored=matching"], "clean tracked, untracked, and ignored state") !== "") throw new Error(`checkout is not clean for ${sourceRepository}`);
  const submodules = observe(["submodule", "status", "--recursive"], "recursive submodules"); if (submodules.split("\n").some((line) => /^[-+U]/.test(line))) throw new Error(`checkout has uninitialized or divergent recursive submodule for ${sourceRepository}`);
  let tagCommitSha: string | undefined;
  if (reviewedTag !== undefined && reviewedTag !== "") { if (!/^v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?$/.test(reviewedTag)) throw new Error(`reviewed tag is malformed for ${sourceRepository}`); tagCommitSha = observe(["rev-list", "-n", "1", `refs/tags/${reviewedTag}`], "reviewed tag"); if (tagCommitSha !== expectedGitSha) throw new Error(`reviewed tag ${reviewedTag} does not resolve to expected commit`); }
  records.push({ sourceRepository, expectedGitSha, observedGitSha, originUrl, headTreeSha, detachedHead: true, cleanTrackedAndUntracked: true, recursiveSubmodulesClean: true, checkoutPath, ...(reviewedTag === undefined || reviewedTag === "" ? {} : { declaredTag: reviewedTag, observedTagCommitSha: tagCommitSha }) });
}
records.sort((left, right) => left.sourceRepository.localeCompare(right.sourceRepository));
writeFileSync(resolve(outputPath), `${JSON.stringify({ schemaVersion: "chaos.checkout-record/v1", checkouts: records }, null, 2)}\n`, {
  flag: "wx",
  mode: 0o600,
});
