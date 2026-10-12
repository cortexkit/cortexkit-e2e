# Probes

One-off verification scripts, kept as files rather than written inline.

Mutation proofs that can preserve their original selection contract now live in
[`mutations.toml`](../../mutations.toml) and run through `ckdev-mutate` in CI.
[`docs/mutation-catalogue.md`](../../docs/mutation-catalogue.md) records the pinned runner,
per-probe conversion counts, replay evidence, and the reasons other probes remain here.
The sidecar-signing-key mutation script has been removed after every row was replayed;
partially converted scripts remain intact until their remaining rows are proved.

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
