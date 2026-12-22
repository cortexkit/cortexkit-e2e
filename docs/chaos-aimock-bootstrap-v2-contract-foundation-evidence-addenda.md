# Contract-foundation evidence — addenda

Supersession records for `chaos-aimock-bootstrap-v2-contract-foundation-evidence.md`.

That document is sealed. It records what eleven verification scripts observed when they ran at
candidate commit `07af48a61de3a42db5f9bb9c98454ae2725f8165`, and it is never edited — its claims
are past-tense and anchored to that commit, so they cannot become false. An artifact it measured
may nevertheless move afterwards, and when it does the divergence is recorded here rather than
by rewriting the record.

Read this file alongside the evidence, not instead of it. A hash below that differs from the
evidence's is not a correction: both are true, of different moments.

---

## 2026-08-11 — `schema-definitions.v1.json` amended

**Commit** `d75f43b` (admission-authority stream path pin)

**Artifact** `docs/chaos-aimock-bootstrap-v2-normative/schema-definitions.v1.json`

**Evidence records** `blobSha256: c0ea478ee9d2edc40199edb680d3aac02ec65c518b9f113bb5d93ff0572d32b1`

That value remains correct for the appendix as it stood at `07af48a6`, which is what the
evidence claims and all it claims.

**What changed** One field: the `normativeRule` of
`authority.pre-marker.pointer-retained-bundle-crossjoin`. That rule quotes design line 188
verbatim — the rule text *is* the table row, 698 bytes from leading pipe to trailing pipe — so
adding the `ledgerFile` pin to the row and to the rule is a single edit expressed in two files.
No schema, registration, cap, or validation identifier moved.

**Why the seal was not touched** Editing the evidence would convert a true past-tense record
into a false one: the eleven scripts never ran against the amended appendix, and saying they did
would be the only falsehood available here. The seal exists to make that impossible.

---

## 2026-10-14 — Broca reviewed sources relocated

The original `cortexkit/broca` repository was renamed to `cortexkit/broca-private`,
preserving its history, the reviewed commit
`5595cb4916838f60d6d5aabf1320f71097c0e801`, and the `v0.3.0` tag. The newly
created public `cortexkit/broca` repository starts from a snapshot and does not
contain that reviewed commit. Substituting the snapshot would change the reviewed
source identity, not merely its fetch location.

`chaos/source-fetch-aliases.json` therefore maps the exact pinned repository URL
`https://github.com/cortexkit/broca` to the exact fetch URL
`https://github.com/cortexkit/broca-private`. The pins, schemas, generated registries,
and hashed normative inputs remain unchanged. The alias table is outside that
hashed set; the normative index and schema generators do not list this addenda
document as an input either.

The existing checkout record still stores the pinned identity in `sourceRepository`
and the observed fetch location in `originUrl`; no field is added to the frozen v1
binding. TypeScript and Rust accept only the pin's URL or its own exact listed
alias (each optionally suffixed with `.git`), at the exact reviewed HEAD SHA.
The privileged foundation checkout uses the App token to fetch the reviewed SHA
from `broca-private`. If that fetch fails, the Broca checkout fails the job; there
is no fallback to the public snapshot. The separate E2E checkout still follows
public Broca's default branch and no longer uses the private App token.

---

## 2026-12-22 — Repository history rewritten for publication

This repository's history was rewritten before it became public. The rewrite removed internal
working files and changed commit authors, committers and messages. It changed no other file at
any commit, but every commit got a new id. The hashed normative inputs, the generated catalogs
and registries, and the sealed evidence name commits by their original ids, and those files
stay byte-identical.

`chaos/commit-aliases.json` maps each original id to the commit that holds the same files in
the published history. Code uses the mapped id only to read from git. Comparisons, reports and
evidence keep the original id, and the bytes read are still checked against the pinned
SHA-256 values, so a wrong mapping fails by file name. An id that is not in the table is
refused. `a00428d697c093e5c8deb61fb4aa2d1dec5e4f74`, the design content commit, is not in it:
it was never part of this branch's history, and code only compares it as a string. The design
document it stands for is byte-identical at `8778d0c5d5c6f827df8bcb5f6f0743e7817320ee`.

The same change removed the privileged foundation job, because a public workflow holds no
credential. The entry of 2026-10-14 describes that job as it was. The maintainer now builds
the reviewed pins together with `CKE2E_GATE_PRIVATE_SOURCES=1 bun run gate`.
