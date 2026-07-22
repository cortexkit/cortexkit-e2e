# Bootstrap v2 implementation-gate authorization

## Decision

The bootstrap-transitive-authority v2 design in `docs/chaos-aimock-bootstrap-v2-regate.md` passed the formal design gate for content commit `a00428d697c093e5c8deb61fb4aa2d1dec5e4f74` (SUBCONSCIOUS decision `pm_c222366a`, 2026-07-22).

That design approval does not authorize integration. A follow-up scope decision (`pm_091499ae`, 2026-07-22) authorizes building the implementation-gate artifacts only in isolated, unintegrated worktrees and audit branches. This limited authorization exists so generated schemas, parsers, producers, tests, and evidence can be built and adjudicated before integration.

## Authorized work

- Build generated schemas, catalogs, strict parsers, native authority producers, compiler adapters, cap proofs, corpus fixtures, and tests on isolated audit branches.
- Compile and run those artifacts in their isolated worktrees.
- Produce immutable candidate commits and evidence bundles for implementation-gate review.
- Split the work into sequential campaigns. Each later campaign starts only from the immutable candidate and explicit gate decision of its predecessor.

## Frozen work

Until the implementation gate returns GO:

- Do not merge, cherry-pick, or rebase implementation artifacts into `full-chaos-suite`.
- Do not add v2 imports, exports, binaries, tests, workflows, or generated files to the integration branch.
- Do not make a v2 producer reachable from the production suite or CI integration path.
- Do not enable a listener, provider delivery, handler side effect, Helm rollout, Kubernetes campaign, or host deployment.

The remote `full-chaos-suite` branch remains at approved source `13f9aea86ab3f1d8a5faf63188cf4511a9e99eb9` while the implementation gate is open.

## Mandatory implementation-gate proofs

- The TypeScript and Rust RFC 8785/JCS corpus, including BMP, non-BMP, and lone-surrogate cases, must byte-match before any producer campaign begins.
- The intervening-fence negative must be mutation-sensitive: removing the no-intervening-fence check from a temporary source copy makes the invariant test fail.
- The volatile-only challenge-index negative must be mutation-sensitive: removing durable session-ledger replay/index reconstruction from a temporary source copy makes the invariant test fail.
- External blind audit and final SUBCONSCIOUS adjudication consume an immutable build candidate. They are not source-build outputs and do not rewrite the audited commit.
