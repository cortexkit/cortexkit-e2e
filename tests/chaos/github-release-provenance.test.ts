import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import {
  compileSourceLock,
  inspectVerifiedGitHubRelease,
  retrieveVerifiedGitHubRelease,
  type GitHubReleaseEvidence,
  type RuntimeImagePolicy,
  type SourceLock,
} from "../../src/chaos/provenance.js";
import { validateReviewedSourcePins, type ReviewedSourcePins } from "../../src/chaos/schema.js";

const HARNESS_REPOSITORY = "https://github.com/cortexkit/cortexkit-e2e";
const HARNESS_HEAD = "b".repeat(40);
const WORKFLOW_BYTES = Buffer.from("name: chaos release\non: workflow_dispatch\n");
const BROCA_PROVENANCE_BYTES = readFileSync("chaos/broca-provenance.yaml");
const SCENARIO_IDS = ["C01", "C02I", "C02T", "C03", "C04", "C05", "C06", "C07", "C08D", "C08C", "C09", "C10", "C11", "C12", "C12F", "C13", "C14", "C15N", "C15R", "C15O", "C16", "C17", "C18"];

function sha256(bytes: Uint8Array | string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function reviewedSourcePins(): ReviewedSourcePins {
  return validateReviewedSourcePins(JSON.parse(readFileSync("chaos/reviewed-source-pins.json", "utf8")));
}

function sourceLockFromReviewedPins(pins: ReviewedSourcePins): SourceLock {
  return {
    schemaVersion: "chaos.source-lock/v1",
    runtimeImagePolicySha256: "a".repeat(64),
    recipeSha256: "b".repeat(64),
    checkoutRecordSha256: "c".repeat(64),
    sourceProvenance: structuredClone(pins),
    repositories: [
      { repository: HARNESS_REPOSITORY, headSha: HARNESS_HEAD, treeSha: "d".repeat(40), clean: true },
      ...pins.repositories.map((pin) => ({
        repository: pin.repository,
        headSha: pin.headSha,
        treeSha: "e".repeat(40),
        clean: true as const,
        ...(pin.tag === undefined ? {} : { tag: pin.tag, tagCommitSha: pin.headSha }),
      })),
    ],
    toolchains: { bun: "1.3.14", rustc: "1.96.0" },
  };
}

function releasePolicy(pins: ReviewedSourcePins): RuntimeImagePolicy {
  const digest = "a".repeat(64);
  return {
    schemaVersion: "chaos.runtime-image-policy/v1",
    release: {
      repository: "cortexkit/cortexkit-e2e",
      workflowPath: ".github/workflows/chaos-image-release.yml",
      workflowBlobSha256: sha256(WORKFLOW_BYTES),
      environment: "chaos-release",
      artifactName: "chaos-release-bundle",
      allowedHeadRefs: ["refs/heads/full-chaos-suite"],
    },
    platform: "linux/amd64",
    recipeSha256: digest,
    sourceRepositories: [
      { kind: "harness-self", repository: HARNESS_REPOSITORY },
      ...pins.repositories.map((pin) => ({ kind: "dependency" as const, ...pin })),
    ],
    toolchains: { bun: "1.3.14", rustc: "1.96.0" },
    runtimeArtifacts: [{ id: "fixture-model", kind: "model", runtimeRelativePath: "models/fixture.onnx", maxBytes: 1024, probe: null, join: { originUrl: "https://example.invalid/fixture.onnx", originSha256: digest, format: "onnx" } }],
    archiveMembers: {
      runtimePolicy: "chaos/runtime-image.v1.json",
      releaseManifest: "release-manifest.json",
      sourceLock: "opt/source-lock.json",
      checkoutProvenance: "opt/checkout-record.json",
      brocaProvenance: "opt/broca-provenance.yaml",
      artifacts: "opt/artifacts.json",
      chart: "chart.tgz",
      valuesVariants: { deterministic: "values/deterministic.yaml" },
      valuesDescriptors: { deterministic: "values/deterministic.descriptor.json" },
      capability: "chaos/capabilities.yaml",
      scenario: "chaos/scenarios.json",
      scenarioTemplates: Object.fromEntries(SCENARIO_IDS.map((id) => [id, `scenarios/${id}.template.json`])),
      workload: "chaos/workload.json",
      workloadCommands: { fixture: "workloads/fixture.command" },
      hostWitnessBundle: "host-witness/bundle.tar",
    },
    archiveMediaTypes: ["application/zip", "application/octet-stream"],
    archiveLimits: { maxArchiveBytes: 1024 * 1024, maxEntries: 100, maxExpandedBytes: 1024 * 1024, maxCompressionRatio: 20 },
    contentDigests: {
      chartSha256: digest,
      brocaProvenanceSha256: digest,
      valuesVariants: { deterministic: digest },
      valuesDescriptors: { deterministic: digest },
      capabilitySha256: digest,
      scenarioSha256: digest,
      workloadSha256: digest,
      hostWitnessBundleSha256: digest,
    },
  };
}

function retainedResponse(url: string, value: unknown): GitHubReleaseEvidence["apiResponses"]["run"] {
  const bytes = Buffer.from(JSON.stringify(value));
  return {
    method: "GET",
    url,
    status: 200,
    requestHeaders: { accept: "application/vnd.github+json", "x-github-api-version": "2022-11-28" },
    responseHeaders: { "content-type": "application/vnd.github+json", "x-github-api-version-selected": "2022-11-28", etag: `"${sha256(bytes)}"` },
    bodyBase64: bytes.toString("base64"),
    bodySha256: sha256(bytes),
  };
}

function releaseEvidence(policy: RuntimeImagePolicy, archive: Uint8Array): GitHubReleaseEvidence {
  const api = `https://api.github.com/repos/${policy.release.repository}`;
  const branch = "full-chaos-suite";
  const digest = sha256(archive);
  return {
    schemaVersion: "chaos.github-release-evidence/v1",
    repository: policy.release.repository,
    workflowPath: policy.release.workflowPath,
    workflowBlobSha256: policy.release.workflowBlobSha256,
    event: "workflow_dispatch",
    runId: 42,
    runAttempt: 1,
    headSha: HARNESS_HEAD,
    headRef: `refs/heads/${branch}`,
    conclusion: "success",
    environmentApproval: { environment: "chaos-release", approved: true, reviewerLogin: "reviewer", reviewerType: "User" },
    deploymentId: 77,
    artifact: { id: 99, name: policy.release.artifactName, runId: 42, expired: false, apiDigest: `sha256:${digest}` },
    downloadedArchiveSha256: digest,
    archiveDownload: { apiEndpoint: `${api}/actions/artifacts/99/zip`, redirectStatus: 302, redirectOrigin: "https://blob.example", locationHeaderSha256: sha256("https://blob.example/archive"), blobStatus: 200, blobContentType: "application/zip", responseSha256: digest, size: archive.byteLength },
    apiResponses: {
      run: retainedResponse(`${api}/actions/runs/42`, { id: 42, run_attempt: 1, event: "workflow_dispatch", head_sha: HARNESS_HEAD, head_branch: branch, head_repository: { full_name: policy.release.repository }, path: policy.release.workflowPath, conclusion: "success" }),
      attempt: retainedResponse(`${api}/actions/runs/42/attempts/1`, { id: 42, run_attempt: 1, event: "workflow_dispatch", head_sha: HARNESS_HEAD, head_branch: branch, head_repository: { full_name: policy.release.repository }, path: policy.release.workflowPath, conclusion: "success" }),
      workflowBlob: retainedResponse(`${api}/contents/${policy.release.workflowPath}?ref=${HARNESS_HEAD}`, { type: "file", encoding: "base64", content: WORKFLOW_BYTES.toString("base64"), path: policy.release.workflowPath, sha: "git-blob-sha" }),
      deployment: retainedResponse(`${api}/deployments/77`, { id: 77, ref: branch, sha: HARNESS_HEAD, environment: "chaos-release", performed_via_github_app: { slug: "github-actions" }, payload: {} }),
      deploymentStatus: retainedResponse(`${api}/deployments/77/statuses?per_page=100`, [{ id: 701, state: "success", environment: "chaos-release", deployment_url: `${api}/deployments/77` }]),
      approval: retainedResponse(`${api}/actions/runs/42/approvals`, [{ environments: [{ id: 9, name: "chaos-release" }], state: "approved", user: { login: "reviewer", type: "User" }, comment: "approved" }]),
      artifact: retainedResponse(`${api}/actions/artifacts/99`, { id: 99, name: policy.release.artifactName, expired: false, digest: `sha256:${digest}`, workflow_run: { id: 42, head_sha: HARNESS_HEAD, head_branch: branch } }),
    },
  };
}

async function retrieveFixture(policy: RuntimeImagePolicy, evidence: GitHubReleaseEvidence, archive: Uint8Array) {
  const priorFetch = globalThis.fetch;
  let authenticatedArchiveRequest = false;
  let unauthenticatedBlobRequest = false;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const headers = new Headers(init?.headers);
    if (url.endsWith("/actions/artifacts/99/zip")) {
      authenticatedArchiveRequest = headers.get("authorization") === "Bearer fixture-token";
      return new Response(null, { status: 302, headers: { location: "https://blob.example/archive" } });
    }
    if (url === "https://blob.example/archive") {
      unauthenticatedBlobRequest = !headers.has("authorization");
      return new Response(archive, { status: 200, headers: { "content-type": "application/zip", "content-length": String(archive.byteLength) } });
    }
    if (headers.get("authorization") !== "Bearer fixture-token") throw new Error("GitHub API request is not authenticated");
    const exchange = Object.values(evidence.apiResponses).find((candidate) => candidate.url === url);
    if (exchange === undefined) return new Response("not found", { status: 404 });
    return new Response(Buffer.from(exchange.bodyBase64, "base64"), {
      status: exchange.status,
      headers: { "content-type": exchange.responseHeaders["content-type"], "x-github-api-version-selected": exchange.responseHeaders["x-github-api-version-selected"], etag: exchange.responseHeaders.etag },
    });
  }) as typeof fetch;
  try {
    const verified = await retrieveVerifiedGitHubRelease(policy, { runId: 42, artifactId: 99, deploymentId: 77, token: "fixture-token" });
    return { verified, authenticatedArchiveRequest, unauthenticatedBlobRequest };
  } finally {
    globalThis.fetch = priorFetch;
  }
}

test("verifies GitHub API evidence, blob retrieval, approval policy, and authenticated artifact bytes", async () => {
  const pins = reviewedSourcePins();
  const sourceLock = compileSourceLock(sourceLockFromReviewedPins(pins), pins, BROCA_PROVENANCE_BYTES);
  const policy = releasePolicy(pins);
  const archive = Buffer.from("authenticated release artifact bytes");
  const evidence = releaseEvidence(policy, archive);
  const { verified, authenticatedArchiveRequest, unauthenticatedBlobRequest } = await retrieveFixture(policy, evidence, archive);
  const inspection = inspectVerifiedGitHubRelease(verified);

  expect(sourceLock.repositories.map((repository) => repository.repository)).toEqual([HARNESS_REPOSITORY, ...pins.repositories.map((pin) => pin.repository)]);
  expect(inspection.evidence.environmentApproval).toEqual({ environment: "chaos-release", approved: true, reviewerLogin: "reviewer", reviewerType: "User" });
  expect(Buffer.from(inspection.archiveBytes)).toEqual(archive);
  expect(inspection.archiveSha256).toBe(sha256(archive));
  expect(Object.keys(inspection.apiResponseSha256)).toHaveLength(7);
  expect(authenticatedArchiveRequest).toBe(true);
  expect(unauthenticatedBlobRequest).toBe(true);
});

test("a reviewed repin cannot leave the GitHub-release fixture repository records stale", () => {
  const originalPins = reviewedSourcePins();
  const changedPins = structuredClone(originalPins);
  changedPins.repositories[2]!.headSha = "f".repeat(40);

  const derived = sourceLockFromReviewedPins(changedPins);
  expect(() => compileSourceLock(derived, changedPins, BROCA_PROVENANCE_BYTES)).not.toThrow();
  expect(derived.repositories[3]!.headSha).toBe(changedPins.repositories[2]!.headSha);

  const stale = sourceLockFromReviewedPins(originalPins);
  stale.sourceProvenance = structuredClone(changedPins);
  expect(() => compileSourceLock(stale, changedPins, BROCA_PROVENANCE_BYTES)).toThrow("does not match the reviewed source pin");
});

test("source locks must join the exact reviewed Broca-Subconscious pair", () => {
  const changedPins = reviewedSourcePins();
  changedPins.repositories[0]!.headSha = "f".repeat(40);
  const mismatched = sourceLockFromReviewedPins(changedPins);

  expect(() => compileSourceLock(mismatched, changedPins, BROCA_PROVENANCE_BYTES)).toThrow("Subconscious repository/head does not match reviewed Broca compatibility");
});

test("source-lock compilation verifies canonical Broca provenance bytes before compiling", () => {
  const pins = reviewedSourcePins();
  const sourceLock = sourceLockFromReviewedPins(pins);
  const wrongCompatibility = Buffer.from(BROCA_PROVENANCE_BYTES.toString("utf8").replace("headSha: bc84e46661622fd2cbca35678567bc6620097e94", `headSha: ${"f".repeat(40)}`));
  const rejected: Array<{ bytes: Uint8Array; error: string }> = [
    { bytes: Buffer.from("schemaVersion: chaos.reviewed-dependency-provenance/v1\nsubconsciousCompatibility: [\n"), error: "document parsing failed" },
    { bytes: Buffer.concat([Buffer.from("\n"), BROCA_PROVENANCE_BYTES]), error: "canonically encoded" },
    { bytes: wrongCompatibility, error: "validation failed" },
  ];

  for (const { bytes, error } of rejected) {
    expect(() => compileSourceLock(sourceLock, pins, bytes)).toThrow(error);
  }
});
