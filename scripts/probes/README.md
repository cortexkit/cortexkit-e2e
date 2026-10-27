# Probes

One-off verification scripts, kept as files rather than written inline.

What is here:

- `dep-purity.ts`: reports the `Cargo.lock` entries for `p256`, `rsa` and their helper crates,
  and checks that no Rust file under `native/chaos-wire/src/` references `p256` or `rsa` yet.
- `repin-diff-audit.ts`: audits the unstaged diff of a normative repin (CONTRIBUTING.md, section
  2.1). Outside `Cargo.lock` and `Cargo.toml`, every changed line must carry a digest it derives
  from the pinned files.
- `admission-stream-pin.ts`: derives the set of wire-format rows that must carry the
  admission-stream ledger pin and checks each one has it.
- `verify-authority-reachability-baseline.ts`: compares the authority reachability analysis in
  `scripts/verify-authority-split.ts` with `native/chaos-wire/authority-reachability-baseline.txt`.
  CI runs it in the chaos foundation job.
- `verify-authority-reachability-controls.ts` and `verify-authority-source-audits.ts`: break a
  copy of the sources in a scratch checkout and confirm the authority-split checks catch it. The
  source-audits probe does this only when run with `--self-test`.
- `verify-authority-test-names.ts`: compares the `chaos-wire` test names, ignored tests included,
  with those at a base commit (`--base=<rev>`).
- `authority-split-scratch.ts`: the shared helper that builds the scratch checkout for those
  probes.
- `authority-split-syn.rs`: the syn visitor that `scripts/verify-authority-split.ts` builds and runs
  to read item and field visibility.

## Why this directory exists

An inline probe (`bun -e '...'`) with nested quotes is a construction hazard, and its failure
mode is silent in the worst possible direction: **a probe that fails to parse prints nothing,
and in an absence check — "is anything unexpected here?", "does any source reference this
crate?", "did the mutation apply?" — printing nothing reads as a clean result.**

That happened three times in one night on this repo. Each time the shell reported success, the
probe had produced no output because it never ran, and the empty output was indistinguishable
from the answer being sought. Once, a mutation was recorded as "did not apply" when the probe
had simply died; once, a scan for forbidden usages returned "none" without executing.

The fix is structural rather than vigilance: **write absence checks as files here.** A file gets
syntax-checked as a unit, survives review, and can carry its own controls.

## Conventions

- **Exit non-zero on a broken instrument**, distinct from a failed check. Convention here is
  exit 3 for "this probe could not run correctly, no verdict", separate from exit 1 for "the
  check ran and failed". A caller must be able to tell those apart.
- **Carry a positive control**: a probe that reports absence must prove it can see presence.
  `dep-purity.ts` looks for `p256::` and `rsa::` and expects zero — so it also looks for
  `ed25519_dalek::` and requires a non-zero count, failing loudly if the control finds nothing.
- **Print the evidence, not just the verdict.** Counts, byte deltas, and the values compared,
  so a reader can check the reasoning rather than trusting the conclusion.
- Probes are not part of any gate. They answer a question at a moment; a property worth keeping
  becomes a test.
