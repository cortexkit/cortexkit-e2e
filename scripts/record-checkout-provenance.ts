#!/usr/bin/env bun
import { spawnSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";

interface CheckoutRecord {
  sourceRepository: string;
  expectedGitSha: string;
  observedGitSha: string;
  checkoutPath: string;
}

function usage(): never {
  throw new Error("usage: bun scripts/record-checkout-provenance.ts <output.json> <https-repository,full-sha,path>...");
}

const outputPath = process.argv[2];
const specifications = process.argv.slice(3);
if (outputPath === undefined || specifications.length === 0) usage();
const records: CheckoutRecord[] = [];
const repositories = new Set<string>();
const paths = new Set<string>();
for (const specification of specifications) {
  const [sourceRepository, expectedGitSha, checkoutPathInput, extra] = specification.split(",");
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
  records.push({ sourceRepository, expectedGitSha, observedGitSha, checkoutPath });
}
records.sort((left, right) => left.sourceRepository.localeCompare(right.sourceRepository));
writeFileSync(resolve(outputPath), `${JSON.stringify({ schemaVersion: "chaos.checkout-record/v1", checkouts: records }, null, 2)}\n`, {
  flag: "wx",
  mode: 0o600,
});
