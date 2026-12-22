// Is this gate's sibling checkout set complete with respect to the FLEET, rather than merely
// self-consistent?
//
// WHY THIS LIVES IN ITS OWN FILE, excluded from the foundation inventory: the denominator is
// subconscious's docs/fleet-manifest.json, read from the sibling checkout. The secret-free
// foundation job deliberately checks out nothing but this repository, so it cannot satisfy that
// and must not be asked to. The cross-module gate, which checks out every sibling, is where this
// belongs. Weakening the check to skip when the manifest is absent would have kept it in both
// gates and made it vacuous in the one that runs first.

import { expect, test } from "bun:test";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { parse as parseYaml } from "yaml";

function record(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error(`${label} must be an object`);
  return value as Record<string, unknown>;
}

// Repositories the fleet manifest lists that this gate deliberately does not check out.
// EVERY ENTRY IS A DECISION WITH A COST, so each carries the reason and what would reverse it.
// The map exists so the divergence is stated rather than invisible: before it, six supervised
// modules were missing from the workflow and nothing in the repository said so -- fusiform among
// them, which then broke the agentic loop the moment an unrelated failure stopped masking it.
const FLEET_REPOS_NOT_CHECKED_OUT: Record<string, string> = {
  cerebellum:
    "No suite here drives it and nothing resolves its binary, so building it would only prove it " +
    "compiles -- which its own CI does. Add it when a suite needs it, as fusiform was added.",
  entorhinal:
    "Same: undriven here. Its lock staleness -- which once hid an uncompilable tree -- is covered " +
    "by subconscious's fleet lock checker, which runs where the deployed state lives.",
  wernicke: "Same: undriven here, no consumer in this harness.",
  prefrontal:
    "Its repository isn't public, and the workflow holds no credential to read it. The maintainer " +
    "runs its suite locally. Check it out here once the repository is public.",
  plexus:
    "BLOCKED, not merely undriven. Its manifests pin dependencies by ABSOLUTE path into a " +
    "developer home directory, and cargo resolves manifest paths BEFORE applying .cargo/config " +
    "[paths] or [patch] overrides, so only a symlink at that exact path works. Adding it needs " +
    "the sudo-mkdir+symlink step its own CI uses, or a manifest change upstream.",
};

// THE DENOMINATOR FOR THIS GATE'S CHECKOUT SET LIVES OUTSIDE THIS REPOSITORY, and that is the
// point. A list of repositories checked against itself proves no-duplicates and no-shrinkage; it
// is structurally incapable of proving COMPLETENESS, because completeness is a claim about the
// fleet and the list is a claim about the list. subconscious publishes docs/fleet-manifest.json as
// the machine-readable roster -- every supervised module with its repo and how its binary is
// acquired, plus the build-only dependencies that are not modules at all.
//
// Reading it from the sibling checkout rather than vendoring a copy is deliberate: a vendored
// roster is a transcription, and a transcription agrees with its source only at the moment it was
// typed. The cost is that a fleet change can redden this gate, which is the intended behaviour of
// a suite that floats every sibling.
//
// Absence follows this repo's established shape (tests/helpers/required-bins.ts): a hard failure
// where the environment says the sibling MUST be there, a warning where it need not be. An
// unconditional failure was wrong for a reason worth recording -- worker worktrees have no sibling
// checkouts, so it made the whole cross-module gate unrunnable for every delegated slice, which is
// how a well-meant strictness becomes a reason to stop running the suite at all.
function manifestRequired(): boolean {
  return !!process.env.CKE2E_REQUIRE_BINS;
}
test("the checkout set is answerable to the fleet manifest", () => {
  const manifestPath = join(import.meta.dir, "..", "..", "..", "subconscious", "docs", "fleet-manifest.json");
  // An absent manifest means this check COULD NOT RUN, which is not the same as passing.
  if (!existsSync(manifestPath)) {
    if (manifestRequired()) {
      throw new Error(
        `[fleet-manifest-coverage] REQUIRED fleet manifest missing (CKE2E_REQUIRE_BINS set): ${manifestPath}`,
      );
    }
    console.warn(`[fleet-manifest-coverage] skipped: no fleet manifest at ${manifestPath}; check out subconscious`);
    return;
  }
  const manifest = record(JSON.parse(readFileSync(manifestPath, "utf8")), "fleet manifest");
  const modules = record(manifest.modules, "fleet manifest modules");
  const buildDependencies = record(manifest.build_dependencies ?? {}, "fleet manifest build_dependencies");

  // Both sections, because the modules alone are not the whole requirement: commons is nobody's
  // supervised module and every Rust sibling path-depends on it, so deriving from modules only
  // would drop it and break every build.
  const expected = new Set<string>();
  for (const [id, row] of Object.entries(modules)) {
    const entry = record(row, `fleet manifest module ${id}`);
    if (entry.acquisition !== "source") continue;
    expected.add(String(entry.repo).replace(/^cortexkit\//, ""));
  }
  for (const [id, row] of Object.entries(buildDependencies)) {
    expected.add(String(record(row, `fleet manifest build dependency ${id}`).repo ?? id).replace(/^cortexkit\//, ""));
  }
  // A manifest that parsed but yielded nothing would make every assertion below vacuously true.
  expect(expected.size, "fleet manifest produced no source repositories").toBeGreaterThan(10);

  const e2ePath = join(import.meta.dir, "..", "..", ".github", "workflows", "e2e.yml");
  const e2e = record(parseYaml(readFileSync(e2ePath, "utf8")), e2ePath);
  const jobs = record(e2e.jobs, "e2e jobs");
  const shipGate = record(jobs["ship-gate"], "ship-gate job");
  const actual = new Set<string>();
  for (const step of shipGate.steps as Record<string, unknown>[]) {
    const repository = record(step.with ?? {}, `${String(step.name)} inputs`).repository;
    if (typeof repository === "string") actual.add(repository.replace(/^cortexkit\//, ""));
  }
  expect(actual.size, "no checkouts parsed from e2e.yml").toBeGreaterThan(10);

  // Direction 1: nothing the fleet lists may be silently absent. An omission must be a recorded
  // decision carrying its reason, never a gap.
  const unexplained = [...expected].filter((repo) => !actual.has(repo) && !(repo in FLEET_REPOS_NOT_CHECKED_OUT));
  expect(unexplained, `fleet repositories neither checked out nor explained: ${unexplained.join(", ")}`).toEqual([]);

  // Direction 2: an exclusion for a repository we DO check out is a stale reason that will mislead
  // whoever reads it next, and an exclusion naming a repository the fleet does not list is a
  // phantom. Both are the map drifting from the thing it describes.
  const contradicted = Object.keys(FLEET_REPOS_NOT_CHECKED_OUT).filter((repo) => actual.has(repo));
  expect(contradicted, `excluded but checked out anyway: ${contradicted.join(", ")}`).toEqual([]);
  const phantom = Object.keys(FLEET_REPOS_NOT_CHECKED_OUT).filter((repo) => !expected.has(repo));
  expect(phantom, `excluded repositories the fleet manifest does not list: ${phantom.join(", ")}`).toEqual([]);

  // Direction 3: a checkout the fleet does not list at all. Not necessarily wrong -- but it means
  // this gate builds something the fleet roster has no row for, which is worth failing over.
  const unlisted = [...actual].filter((repo) => !expected.has(repo));
  expect(unlisted, `checked out but absent from the fleet manifest: ${unlisted.join(", ")}`).toEqual([]);
});

// WHY A VOCABULARY CHECK EARNS ITS KEEP HERE, and it is not tidiness about a string field.
//
// Lock refresh is becoming opt-in per repository, so from the next wave onward a count of stale
// siblings SUMS TWO POPULATIONS WITH OPPOSITE MEANINGS: repositories where the refresh mechanism
// ran and failed to keep up, and repositories where no mechanism exists at all. A metric that
// cannot separate "the treatment failed" from "the subject was untreated" scores nothing -- and it
// fails in the direction that DISCREDITS A MECHANISM THAT IS ACTUALLY WORKING, because the
// untreated majority drifts while the treated set converges and the sum still rises.
//
// The split is only sound if the field is TOTAL. One row with the field missing, or carrying a
// value outside the vocabulary, silently lands in neither bucket -- so the denominators stop
// summing to the population and every ratio derived from them is quietly wrong. Assign every
// member and confirm the remainder is empty, or do not report a split at all.
test("every fleet module declares a lock-refresh tier from the closed vocabulary", () => {
  const manifestPath = join(import.meta.dir, "..", "..", "..", "subconscious", "docs", "fleet-manifest.json");
  if (!existsSync(manifestPath)) {
    if (manifestRequired()) {
      throw new Error(
        `[fleet-manifest-coverage] REQUIRED fleet manifest missing (CKE2E_REQUIRE_BINS set): ${manifestPath}`,
      );
    }
    console.warn(`[fleet-manifest-coverage] skipped: no fleet manifest at ${manifestPath}; check out subconscious`);
    return;
  }
  const manifest = record(JSON.parse(readFileSync(manifestPath, "utf8")), "fleet manifest");
  const modules = record(manifest.modules, "fleet manifest modules");

  const tiers = new Set(["manual", "auto"]);
  const rows = Object.entries(modules);
  // A manifest that parsed but yielded no rows would make the loop below vacuously true.
  expect(rows.length, "fleet manifest declares no modules").toBeGreaterThan(10);

  const offenders = rows
    .filter(([, row]) => !tiers.has(String(record(row, "module row").lock_refresh)))
    .map(([id, row]) => `${id}=${String(record(row, "module row").lock_refresh)}`);
  expect(offenders, `modules with no legal lock_refresh tier: ${offenders.join(", ")}`).toEqual([]);

  // NO SEPARATE "THE TIERS PARTITION THE POPULATION" ASSERTION, deliberately. I wrote one and
  // removed it: with `offenders` empty, every row already carries manual or auto, so the sum of
  // the two buckets equals the row count BY CONSTRUCTION and the assertion could never fail. A
  // check that cannot fail is worse than no check, because it reads as coverage -- and adding a
  // vacuous one to a test whose whole subject is metric soundness would be the joke telling
  // itself. The vocabulary check above IS the partition proof; a third tier appearing without
  // this gate being taught about it lands in `offenders` and fails there, by name.
});
