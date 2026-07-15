import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { parse as parseYaml } from "yaml";

import { validateVersionedDocument } from "../../src/chaos/schema.js";

const BUN_PIN = {
  version: "1.3.14",
  revision: "1.3.14+0d9b296af",
  target: "linux-x64",
  archiveUrl: "https://github.com/oven-sh/bun/releases/download/bun-v1.3.14/bun-linux-x64.zip",
  archiveSha256: "951ee2aee855f08595aeec6225226a298d3fea83a3dcd6465c09cbccdf7e848f",
  archiveMember: "bun-linux-x64/bun",
  binarySha256: "9fd36f87e4b90b07632b987a2e4ec81ca15a62c81bf983190cea6d715be2ad74",
  maxArchiveBytes: 67_108_864,
  maxBinaryBytes: 134_217_728,
} as const;

function record(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error(`${label} must be an object`);
  return value as Record<string, unknown>;
}

function workflowSteps(path: string): Array<Record<string, unknown>> {
  const workflow = record(parseYaml(readFileSync(path, "utf8")), path);
  return Object.values(record(workflow.jobs, `${path} jobs`)).flatMap((job, index) => {
    const steps = record(job, `${path} job ${index}`).steps;
    return Array.isArray(steps) ? steps as Array<Record<string, unknown>> : [];
  });
}

test("commits the exact reviewed Bun identity and byte bounds", () => {
  const policy = JSON.parse(readFileSync("chaos/reviewed-toolchain-pins.json", "utf8")) as Record<string, unknown>;
  expect(() => validateVersionedDocument(policy, "chaos.reviewed-toolchain-pins/v1")).not.toThrow();
  expect(policy).toEqual({ schemaVersion: "chaos.reviewed-toolchain-pins/v1", bun: BUN_PIN });
  expect(JSON.parse(readFileSync("package.json", "utf8")).packageManager).toBe("bun@1.3.14");
  expect(JSON.parse(readFileSync(".github/chaos-foundation/package.json", "utf8")).packageManager).toBe("bun@1.3.14");
});

test("verifies the bounded archive and binary before publishing Bun to PATH", () => {
  const installer = readFileSync(".github/actions/setup-reviewed-bun/install.sh", "utf8");
  const archiveVerification = installer.indexOf("$archive_sha256\" \"$archive_path\" | sha256sum --check --strict");
  const archiveInspection = installer.indexOf("unzip -Z1");
  const extraction = installer.indexOf("timeout 30s unzip -p");
  const binaryVerification = installer.indexOf("$binary_sha256\" \"$candidate_path\" | sha256sum --check --strict");
  const publication = installer.indexOf(">>\"$GITHUB_PATH\"");
  expect([archiveVerification, archiveInspection, extraction, binaryVerification, publication].every((offset) => offset >= 0)).toBe(true);
  expect(archiveVerification).toBeLessThan(archiveInspection);
  expect(archiveInspection).toBeLessThan(extraction);
  expect(extraction).toBeLessThan(binaryVerification);
  expect(binaryVerification).toBeLessThan(publication);
  expect(installer).toContain("--connect-timeout 15 --max-time 120 --max-filesize \"$max_archive_bytes\"");
  expect(installer).toContain("ulimit -f \"$file_blocks\"");
  expect(installer).toContain("\"$candidate_path\" --revision");
});

test("both workflows use only the local reviewed Bun installer", () => {
  const e2eSteps = workflowSteps(".github/workflows/e2e.yml");
  const foundationSteps = workflowSteps(".github/workflows/chaos-foundation.yml");
  expect(e2eSteps.filter((step) => String(step.uses).includes("setup-reviewed-bun")).map((step) => step.uses)).toEqual(["./cortexkit-e2e/.github/actions/setup-reviewed-bun"]);
  expect(foundationSteps.filter((step) => String(step.uses).includes("setup-reviewed-bun")).map((step) => step.uses)).toEqual(["./.github/actions/setup-reviewed-bun", "./cortexkit-e2e/.github/actions/setup-reviewed-bun"]);
  expect([...e2eSteps, ...foundationSteps].some((step) => String(step.uses).includes("setup-bun"))).toBe(false);
});
