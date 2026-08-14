# Amendment draft: post-append record carriage

Status: **draft, awaiting design gate.** No implementation before approval.

Base: `2bbad9c`. Scope: one amendment, two instances — the session ledger and the admission stream.

## The defect

`docs/chaos-aimock-bootstrap-v2-regate.md` mandates full-carrier transmission at three places:

```
L212  the successor "transmits and verifies that predecessor's exact full carrier"
L216  Runner "compare-and-appends exactly one acceptance ... and returns its full carrier"
L218  Runner "appends and fsyncs only this refusal ... then returns the refusal carrier"
```

**Full carrier** is now defined (Terminology, `2bbad9c`) as the exact framed durable-record bytes as
appended — the unit `verify_runner_ledger` compares byte-for-byte against the physical byte range of
the independently opened file:

```rust
L5568  let mut framed_bytes = recipe_bytes.clone();
L5569  framed_bytes.push(b'\n');
L5574  .and_then(|(start, end)| file_bytes.get(start..end))
L5575      == Some(framed_bytes.as_slice());
```

**No frame carries those bytes for the connection's own appended record.** The mandate exists; the
representation does not; and nothing has failed because nothing has ever tried.

## What the wire carries today — measured, not assumed

Sweep of all 78 schemas for inlined `chaos.canonical-bytes/v2` slots: 95 total, 14 named for a
session or durable record. The relevant two:

| path | carries | why |
|---|---|---|
| `chaos.bootstrap-challenge-refusal-recipe/v2` | `ChallengeAcceptedRunnerDurableRecordBytesV2` | proving a duplicate requires the original acceptance record |
| `chaos.bootstrap-challenge-acceptance-recipe/v2` | nothing but the two observation blobs | — |

So the refusal path already carries a **whole durable record as bytes**, with the exact discipline
this amendment needs:

```
required: schemaVersion, schemaId, encoding, bytesBase64, byteLength, sha256
  schemaVersion const chaos.canonical-bytes/v2
  schemaId      const chaos.runner-durable-record/v2
  encoding      const CanonicalJson
```

## Why the precedent's placement does not transfer

**A record cannot carry itself.** The refusal recipe can embed the acceptance record because that
record is *someone else's, already appended*. A recipe is the thing that gets appended, so it cannot
contain its own appended form — the acyclic-receipt constraint settled in the v3 redesign, and
correct.

Therefore the pattern transfers and the placement does not: each path's own record bytes must ride a
frame that **follows** its append.

## The correction this supersedes

An earlier reading of this deficit held that "the refusal path accumulates deficits". The sweep
refutes it, and the precise form matters for the remedy:

> **Refusal is under-specified for its own result and over-delivers on prior state.**

The refusal path carries the strongest record evidence in the protocol while lacking a head for
itself. The deficit was never that refusal is thin — it is that **each path lacks its own post-append
evidence**, symmetrically. The remedy must therefore favour neither arm.

## Proposed remedy

A post-append frame per path, carrying the exact framed record bytes, using the precedent's field
discipline verbatim (`schemaVersion` / `schemaId` / `encoding` / `bytesBase64` / `byteLength` /
`sha256`, all const-pinned where the precedent pins them).

Two instances of one deficit:
- **session**: the connection's own appended `ChallengeAccepted` **or** `ChallengeRefused` record
- **admission**: T2, T9, T12 — one carrier-shape deficit in three instances (recipe sent, pointer
  later, signed frame never)

Open for the gate: whether one frame kind with a path discriminant, or one per path. I have no
measurement favouring either and will not guess.

## Refusal-first design obligation

Every frame, head, and verifier-ordering question is answered for the **refusal** arm before the
acceptance arm. This is not stylistic: a success path is exercised into correctness continuously
while a refusal path is specified once and visited never, which is how this deficit survived.

In scope for the same amendment, since ordering is contract: `verify_sidecar_bootstrap_authority`
accumulates epoch frames before verifying the response carrier, so a valid refusal reaches
`TerminalManifestMissing` before refusal verification can run.

## Conformance arm

**Every prose mandate over the wire gets a named test that TRIES it.** Three defects this cycle came
from mandates nothing exercised:

| defect | shape |
|---|---|
| cap drift 66 vs 67 | a number disagreeing with a constant |
| predecessor refused arm | a case the state machine could not express |
| this | a mandate with no carrier field at all |

The class escalates from wrong-value through unrepresentable-case to unrepresentable-behaviour, and
every layer stayed green because nothing ever tried. The conformance arm closes all three: for each
mandate sentence, a test that attempts the mandated behaviour and fails loudly when the wire cannot
represent it.

## Editing note

This document is new and not line-cited. `regate.md` **is** line-cited (181 citations from
`schema-definitions.v1.json`) and is effectively append-only; amendments to it must append or verify
that no citation covers the edited line.
