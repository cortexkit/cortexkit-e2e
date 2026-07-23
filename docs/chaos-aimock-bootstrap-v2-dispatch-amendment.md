# Bootstrap v2 exact-triple dispatch amendment

## Status and scope

This docs-only amendment is a static normative source for Bootstrap-v2 contract data. It does not implement or authorize runtime behavior, Campaign F1 schema generation, Campaign F2 graph work, or any authority claim.

## Normative exact-triple dispatch rule

`BootstrapFrame` dispatch MUST derive exclusively from the exact ordered triple `(frameKind, schemaId, encoding)`. There MUST be exactly one dispatch row for each permitted triple: zero matching rows MUST reject, and more than one matching row MUST reject. `frameKind` alone MUST NEVER select or disambiguate a payload schema or encoding. One `frameKind` may admit multiple `schemaId`/`encoding` combinations, so frameKind-only selection is ambiguous and could widen dispatch. This amendment supersedes the applicability of the conflicting frameKind-only clause in a004 line 567; this rule is self-contained and does not require reading that line.
