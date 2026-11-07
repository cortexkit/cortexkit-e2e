# Standing rules for workers in cortexkit-e2e

- Implement the change. Before delivery run `bun run gate --phase-1` and only the touched
  area's filtered tests; phase 1 includes the root and foundation typechecks. Do not run full
  suites or repeat a passing run. The head (the coordinating repository agent) runs the full
  gate once per batch from its session: worker sandboxes cannot reach the daemon connection
  file used by `ck motor run`.
- Build and run your filtered tests on the Linux build server (`runon: "linux"`, or
  `"linux,4c"` for a cargo build). Never run a whole package or crate suite, and never wait
  on a remote job in a loop: a filtered run that takes over about 15 minutes is too broad.
  If a failure looks unrelated, rerun that one test by name on the base commit. Phase 1
  runs locally. Heavy local work is allowed only 01:00–08:00 Europe/Madrid; the gate enforces
  this for local suites unless the operator sets `CKE2E_GATE_ANY_HOUR=1`.
- For a bug fix, add one regression test and show once that it fails without the fix. Do not
  write break proofs or mutation rows (scripts or catalogue entries deliberately breaking a
  guard to turn a test red).
- On macOS, signal processes only through the test rig. Ordinary `Rig.start` and `Rig.stop`
  are fine: every signal they send goes through the kill guard (`src/kill-guard.ts`), which
  kills only processes it can prove belong to that rig and refuses otherwise. Never send a
  signal any other way (`kill`, `pkill`, `process.kill`), and never run the rig-teardown and
  rig-orphan-reaper suites on macOS: they test killing itself and run only on Linux, on the
  build server.
- Pre-approved: regenerate pinned schema catalogs, registries, corpus and manifests with
  their own generators when all differences follow from the cause described in delivery notes;
  report moved digests. Changes to `docs/chaos-aimock-bootstrap-v2-normative/`, its index-pinned
  Markdown sources, or `docs/chaos-aimock-bootstrap-v2-contract-foundation-evidence.md` (the
  sealed observations) require the head's ruling, not routine regeneration approval.
- Pre-approved: read sibling checkouts under `../` read-only. Build from a remote snapshot;
  never edit a sibling checkout to make this repository pass.
- Pre-approved sibling recipes (run in that sibling, preserve CI's `--locked`):
  `cargo build --locked -p subc-core -p subc-mcp --bins` (subconscious),
  `-p broca-run -p broca-module-serve --bins` (broca), `-p engram-module --bins` (engram),
  `-p quota-module --bins` (insula), `-p astrocyte-module --bins` (astrocyte),
  `-p prefrontal-core-module -p prefrontal-routing-module --bins` (prefrontal),
  `-p thalamus-harness-module --bin ck-thalamus-harness` (thalamus), `-p fed-module --bins` (callosum),
  `-p credentials-module --bins` (claustrum), `-p fusiform-module --bins` (fusiform).
  Release variants: `cargo build --locked --release -p basal-module -p basal-worker --bin
  ck-basal --bin ck-basal-worker`, `cargo build --locked --release -p synapse-module -p
  synapse-worker-llama --bins`, `cargo build --locked --release -p mc-module --bin ck-mc`.
  Use the workflow's step-scoped Git transport/auth environment for astrocyte/thalamus,
  never global Git rewrites. Acquire the AFT tool module with `bun scripts/acquire-aft.ts --pin
  chaos/aft-release-pin.json --output aft-bin` rather than building an unreviewed binary.
- Pre-approved Synapse fixtures: set `CKE2E_ARTIFACT_CACHE`, then run
  `bash scripts/provision-synapse-fixtures.sh`; it verifies hashes, including cache hits,
  and publishes read-only sidecars. Do not substitute hand-written fixture files.
