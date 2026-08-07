// Anti-masking gate for suites that need built sibling binaries.
//
// A suite that skips when its binaries are absent is correct locally and
// dangerous in CI: a build-step regression removes the binary, the suite
// vanishes, and the run stays green because nothing failed. That defect was
// live in this repository -- three suites silently stopped exercising Broca
// when a rename moved its target directory, and the gate reported success for
// weeks.
//
// So: skip locally with a warning naming what to build, and THROW when the
// environment says the binaries must be there. CI sets CKE2E_REQUIRE_BINS, so
// in CI the absence is a loud failure that names each missing path.
import { binExists } from "../../src/bin.js";

/** A binary a suite needs, as [display name, absolute path]. */
export type RequiredBin = readonly [name: string, path: string];

// Deliberately not `process.env.CI`: a developer running the suite by hand with
// binaries built should not be forced into the throwing path, and CI sets the
// explicit variable. Callers wanting a stricter rule pass `require` themselves.
function requireByDefault(): boolean {
  return !!process.env.CKE2E_REQUIRE_BINS;
}

/**
 * Resolve whether a suite's binaries are present, throwing instead of skipping
 * when they are required. Returns true when the suite should run.
 *
 * `buildHint` is the command that produces the missing binaries; it goes in
 * both the warning and the error, because the reader of either is usually
 * someone who does not know which sibling repository owns them.
 */
export function requiredBinsAvailable(
  suite: string,
  bins: readonly RequiredBin[],
  buildHint: string,
  require: boolean = requireByDefault(),
): boolean {
  const missing = bins.filter(([, path]) => !binExists(path));
  if (missing.length === 0) return true;
  const detail = missing.map(([name, path]) => `${name} @ ${path}`).join(", ");
  if (require) {
    throw new Error(`[${suite}] REQUIRED binaries missing (CKE2E_REQUIRE_BINS set): ${detail}. ${buildHint}`);
  }
  // eslint-disable-next-line no-console
  console.warn(`[${suite}] skipping: missing ${detail}. ${buildHint}`);
  return false;
}
