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

### One frame kind or two — decided by measurement

The discriminator: **one kind if and only if both arms have identical frame-sequencing rules after
their append; two kinds if the arms sequence differently.** The transport enforces sequence legality
**by kind** and parses no payloads, so if the two arms may legally be followed by different frames,
the kind must carry the arm — otherwise the state machine would have to parse bytes to know what may
come next, which is the layering hole this design already refused.

Measured at `aimock_v3_transport.rs`:

```
L611  ChallengeAccepted => self.state = ReceivingEpoch
L614  ChallengeRefused  => self.state = Refused
L485  Refused | Complete => Err(SuccessorFrame,
                               "received a frame after its terminal frame")
```

**The arms sequence differently, decisively.** An accepted handshake moves the connection to
`ReceivingEpoch`, where 41..65 epoch frames and a terminal manifest are legal. A refusal moves it to
`Refused`, where **any** further frame is rejected as `SuccessorFrame`.

So: **two kinds.** A post-append acceptance frame is followed by the epoch stream; a post-append
refusal frame is terminal. One kind could not express that difference without the transport reading
payloads.

This also settles the refusal frame's position: it must be the **last** frame on a refused
connection, since `Refused` admits no successor. The refusal arm therefore needs its append-evidence
frame emitted before the state transition that closes the connection — a sequencing question the
acceptance arm does not have, and the clearest instance of why refusal-first is mechanism rather than
style.

## Refusal-first design obligation

Every frame, head, and verifier-ordering question is answered for the **refusal** arm before the
acceptance arm. This is not stylistic: a success path is exercised into correctness continuously
while a refusal path is specified once and visited never, which is how this deficit survived.

In scope for the same amendment, since ordering is contract: `verify_sidecar_bootstrap_authority`
accumulates epoch frames before verifying the response carrier, so a valid refusal reaches
`TerminalManifestMissing` before refusal verification can run.

## Conformance arm

**Every prose mandate over the wire gets a named test that TRIES it**, and the mandate inventory is
**derived by extraction from `regate.md`** — every sentence containing a wire obligation (`MUST`,
"transmits", "returns", "appends and returns") — never hand-listed. A hand-listed mandate set is the
transcribed-allowlist defect one level up: it agrees with its source at the moment it is typed and
decays silently thereafter. State the extraction rule in the arm so the inventory can be regenerated
and diffed. Three defects this cycle came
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

## Interaction with the 42..67 inbound-frame bound

The post-append frames are new inbound wire surface, and this amendment **must not mint a second
cap-drift scar**. The bound is `cap.count.connection-inbound-frames {42, 67}`, adjudicated, with the
+1 already spoken for as the predecessor-replay term.

Two admissible answers, and the gate must pick one explicitly rather than leaving it derivable:

- **The new frames fit inside the existing envelope** — preferred, and the amendment should show the
  arithmetic per arm rather than asserting it.
- **The bound widens** — permitted only with the enforcement constant, the normative row, and the
  fixture arithmetic moving in the same change, because `BOOTSTRAP_V2_MAX_CONNECTION_INBOUND_FRAMES`
  and `caps-counts.v1.json` drifting apart is exactly the defect this cycle already paid for.

Either way the conformance arm covers it: a connection at the boundary, per arm, that fails loudly if
the enforcement and the normative row disagree.

## Editing note

This document is new and not line-cited. `regate.md` **is** line-cited (181 citations from
`schema-definitions.v1.json`) and is effectively append-only; amendments to it must append or verify
that no citation covers the edited line.
