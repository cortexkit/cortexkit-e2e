# cortexkit-e2e

Cross-module end-to-end tests for the CortexKit stack: a real consumer driving a
real **subc** daemon that supervises a real **AFT** provider module, with a
deterministic LLM driving the agent loop.

This repo is **neutral** — it orchestrates built **binaries** from each product
(the subc daemon, the `aft` binary, a consumer driver), never source path-deps.
That keeps every product independently testable and avoids a circular repo
dependency (AFT consumes subc as published crates; subc must not need AFT to test
itself). It is the system-level "the whole spine works together" suite that is
nobody's product repo because it tests everybody's.

## What it proves (the gap it closes)

Every integration test in the individual repos terminates at a `fake-aft-stub`.
Nothing exercises **real AFT behind subc**, repeatably. This suite does:

```
consumer/driver → subc daemon (real, loopback TCP + auth) → real AFT (aft --subc <file>) → LLM (aimock)
```

## Status

- **Scaffold phase**: built against the `fake-aft-stub` first (proves the harness,
  the driver, the aimock wiring, the assertions).
- **Real-AFT flip**: gated on AFT's #294 (subc-mode manifest gaining real param
  schemas + arg→param translation + the `runner`/`mcp:*` harness-identity widen).
  AFT signals "cutover ready" when it lands. Until then a real-AFT smoke path runs
  only `status`/`read`-style calls using AFT's native Rust param names.

See `docs/e2e-design.md` for the full locked design and the non-negotiable
harness constraints.
