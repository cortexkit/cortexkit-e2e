#!/usr/bin/env bun
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";

interface CheckoutRecord {
  sourceRepository: string;
  observedRevision: { kind: "gitSha"; value: string };
  checkoutAttestationSha256: string;
}

function usage(): never {
  throw new Error("usage: bun scripts/record-checkout-provenance.ts <output.json> <https-repository,full-sha,path>...");
}

const outputPath = process.argv[2];
const specifications = process.argv.slice(3);
if (outputPath === undefined || specifications.length === 0) usage();
const records: CheckoutRecord[] = [];
for (const specification of specifications) {
  const [sourceRepository, expectedGitSha, checkoutPath, extra] = specification.split(",");
  if (sourceRepository === undefined || expectedGitSha === undefined || checkoutPath === undefined || extra !== undefined) usage();
  if (!/^https:\/\/[^\s]+$/.test(sourceRepository)) throw new Error(`invalid source repository: ${sourceRepository}`);
  if (!/^[a-f0-9]{40}$/.test(expectedGitSha)) throw new Error(`expected full lowercase Git SHA for ${sourceRepository}`);
  const result = spawnSync("git", ["-C", resolve(checkoutPath), "rev-parse", "HEAD"], { encoding: "utf8" });
  if (result.error !== undefined || result.status !== 0) throw new Error(`cannot observe checkout HEAD for ${sourceRepository}`);
  const observedGitSha = result.stdout.trim();
  if (observedGitSha !== expectedGitSha) {
    throw new Error(`checkout SHA mismatch for ${sourceRepository}: expected ${expectedGitSha}, observed ${observedGitSha}`);
  }
  const attestationBytes = `chaos-checkout-attestation/v1\0${sourceRepository}\0${observedGitSha}`;
  records.push({
    sourceRepository,
    observedRevision: { kind: "gitSha", value: observedGitSha },
    checkoutAttestationSha256: createHash("sha256").update(attestationBytes).digest("hex"),
  });
}
records.sort((left, right) => left.sourceRepository.localeCompare(right.sourceRepository));
writeFileSync(resolve(outputPath), `${JSON.stringify({ schemaVersion: "chaos.checkout-provenance/v1", sourceCheckouts: records }, null, 2)}\n`, {
  flag: "wx",
  mode: 0o600,
});
