# Bootstrap v2 admission action-kind amendment

## Authority and lineage

This docs-only successor preserves the shared admission-event taxonomy defined by design content commit `a00428d697c093e5c8deb61fb4aa2d1dec5e4f74` in `docs/chaos-aimock-bootstrap-v2-regate.md` and the schema-definition successor commit `f9e81bceadcde2a10ecb520c4325994682c10508`; ruling `pm_250235f6` authorizes this action-kind successor only. It creates no runtime or authority producer, makes no promotion claim, and leaves F0, F1, and F2 blocked.

## Intended design semantic

`AdmissionAuthoritySignedFrameV2` and its decoded `AdmissionControlActionRecipeV2` name the same admission event twice: outer `recordKind` and child `actionKind` are redundant names for one event. This is the real a004 shared-taxonomy intent, not a prototype-fitting invention.

## Normative action-kind equality rule

After the child `CanonicalBytesV2` digest, canonical-base64, decoded-byte parse, route order, and child closed-schema checks pass, `artifact.admission-signed-frame.action-kind-equality` SHALL require byte-for-byte `decoded.actionKind === outer.recordKind`; the relevant outer `recordKind` range and child `actionKind` are each exactly the byte-for-value closed set `{EnrollmentActivated,SubjectReplaced,SubjectRevoked,CampaignClosed,PolicyRotation}`, with no extra, missing, renamed, or alias arm, and no aliasing, coercion, normalization, fallback, or unreachable arm is permitted; a divergence (for example, outer `EnrollmentActivated` with child `SubjectRevoked`) is authority confusion and SHALL reject with `EncodedInnerDiscriminatorMismatch` at `/payload` before parity parse success and before authority promotion.

The validation is `ArtifactLocalParity` because it compares the current decoded child bytes with immutable closed-schema taxonomy after the child is valid. Its sole registration home is `schema.admission-authority-signed-frame`; it is not a child-schema validator and it is not an authority-join or promotion rule.

## Graph and unchanged scope

A graph narrowing may use this rule only when the exact semantic ID, this exact normative quote, and the current source pin for this Markdown file are all present. The separate Draft-07 ChallengeRefusal narrowing rule remains unchanged. This amendment authorizes neither a runtime/authority producer nor promotion.

## Rationale

Comparing the two independently encoded names prevents a signed outer admission frame from describing one admission event while its valid decoded action recipe performs another. Locating the equality after the child canonical-byte and closed-schema work preserves deterministic recursive-inner precedence while rejecting the confusion before any successful parity result can be used by later authority work.
