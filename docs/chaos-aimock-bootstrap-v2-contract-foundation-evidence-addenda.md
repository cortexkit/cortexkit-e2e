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
