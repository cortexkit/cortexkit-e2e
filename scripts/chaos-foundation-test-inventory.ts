// Every tests/chaos file belongs to the foundation gate unless it is listed here with a
// reason. Membership is therefore decided by an explicit rule rather than by absence from
// a list: a file nobody classified is reported as unclassified instead of quietly leaving
// the gate. The runner and tests/chaos/foundation-workflow.test.ts both check this list
// and the inventory against the directory itself, so the three cannot drift apart.
export const foundationExcludedTests: Readonly<Record<string, string>> = {
  "tests/chaos/local-c03.linux.test.ts":
    "drives a real ck-subc rig with built sibling binaries, which the secret-free foundation job has no access to",
  "tests/chaos/runtime-image-build.test.ts":
    "docker build cannot resolve the node_modules COPY paths in this job: the foundation job replaces node_modules with a symlink to .github/chaos-foundation/node_modules for dependency isolation, and BuildKit refuses to checksum a symlinked context directory (failed to calculate checksum of ref). The cross-module gate discovers this file by directory scan and runs it there against a real node_modules, so it stays gated; CKE2E_REQUIRE_DOCKER is set on that job so its absence fails loudly rather than skipping",
  "tests/chaos/authority-image-build.test.ts":
    "docker build of the repository context cannot run in this job: the foundation job replaces node_modules with a symlink to .github/chaos-foundation/node_modules for dependency isolation, and BuildKit refuses to checksum a symlinked context directory (failed to calculate checksum of ref). The cross-module gate discovers this file by directory scan and runs it there against a real node_modules, so it stays gated; CKE2E_REQUIRE_DOCKER is set on that job so its absence fails loudly rather than skipping",
  "tests/chaos/authority-run-init-image-build.test.ts":
    "docker build of the repository context cannot run in this job: the foundation job replaces node_modules with a symlink to .github/chaos-foundation/node_modules for dependency isolation, and BuildKit refuses to checksum a symlinked context directory (failed to calculate checksum of ref). The cross-module gate discovers this file by directory scan and runs it there against a real node_modules, so it stays gated; CKE2E_REQUIRE_DOCKER is set on that job so its absence fails loudly rather than skipping",
  "tests/chaos/fleet-manifest-coverage.test.ts":
    "reads subconscious's docs/fleet-manifest.json from the sibling checkout, which the secret-free foundation job has no access to; it runs in the cross-module gate, where every sibling is present",
};

export const foundationTestInventory = [
  "tests/chaos/schema.test.ts",
  "tests/chaos/aimock-bootstrap-v2-normative.test.ts",
  "tests/chaos/aimock-bootstrap-v2-generation.test.ts",
  "tests/chaos/aimock-bootstrap-v2-schema.test.ts",
  "tests/chaos/aimock-bootstrap-v2-frame-materializer.test.ts",
  "tests/chaos/schema-authority-chain.test.ts",
  "tests/chaos/schema-authority-parity.test.ts",
  "tests/chaos/aimock-authority-v2.test.ts",
  "tests/chaos/aimock-authority-v3.test.ts",
  "tests/chaos/aimock-freshness-lease-parity.test.ts",
  "tests/chaos/aimock-reducer.test.ts",
  "tests/chaos/aimock-production-store.test.ts",
  "tests/chaos/aimock-legacy.test.ts",
  "tests/chaos/aft-release-acquisition.test.ts",
  "tests/chaos/provenance.test.ts",
  "tests/chaos/github-release-provenance.test.ts",
  "tests/chaos/reviewed-source-pins.test.ts",
  "tests/chaos/reviewed-toolchain-pins.test.ts",
  "tests/chaos/checkout-provenance.test.ts",
  "tests/chaos/foundation-workflow.test.ts",
  "tests/chaos/k3s-acquisition.test.ts",
  "tests/chaos/network-compiler.test.ts",
  "tests/chaos/durable.test.ts",
  "tests/chaos/evidence.test.ts",
  "tests/chaos/aimock.test.ts",
  "tests/chaos/preflight.test.ts",
  "tests/chaos/runner-wire.test.ts",
  "tests/chaos/local-c03-template.test.ts",
  "tests/chaos/linux-process.test.ts",
  "tests/chaos/injection-guard.linux.test.ts",
  "tests/chaos/aimock-helm.test.ts",
  "tests/chaos/aimock-recovery-schema.test.ts",
  "tests/chaos/foundation-test-runner.test.ts",
  "tests/chaos/bounded-network.test.ts",
  "tests/chaos/aimock-listener-http-provider.test.ts",
  "tests/chaos/aimock-listener-authority-client.test.ts",
  "tests/chaos/commit-aliases.test.ts",
] as const;
