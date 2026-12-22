# cortexkit-e2e

> [!WARNING]
> **Alpha.** cortexkit-e2e is in early development and is not yet released for general use.
> Breaking changes will happen between versions, including changes to its settings,
> stored data and interfaces. Pin an exact version if you depend on it.

cortexkit-e2e is the CortexKit fleet's cross-module end-to-end gate and the verification engine
for its chaos suite. The cross-module suite boots the real `ck-subc` daemon from built sibling
binaries, lets it supervise the real modules (AFT, Broca, Engram, Synapse and the rest), and
drives them through the production path with a scripted LLM, so it proves what no single product
repository can: that the components work together as released. The chaos side defines the chaos
suite's wire contracts as hashed normative inputs, generates schemas and registries from them,
and implements the authority sidecar and its verifiers in Rust, with a secret-free foundation
gate that checks all of it on every push.

## Components

| Path | What it holds |
|---|---|
| `src/` | The cross-module harness: the daemon rig (`rig.ts`), binary resolution and pinning (`bin.ts`), the aimock LLM drivers, route retry, and the environment scrubbers. |
| `src/chaos/` | The chaos suite in TypeScript: schemas (`schema/`), generated schema registries, evidence and provenance records, the runner wire, the supervisor, and the Bun listener (`aimock/production/listener/`). |
| `native/chaos-wire/` | The Rust crate (the workspace's only member): the aimock authority sidecar, bootstrap-v2 and v3 wire validation, generated registries and schema catalogs, and the `chaos-aimock-authority` and `cortexkit-authority-run-init` binaries. |
| `scripts/` | Test runners, generators, verifiers and CI helpers. `scripts/probes/` holds one-off verification scripts. |
| `stack/` | All modules at once: installs everything with the real `ck setup` on an empty Linux computer and checks that the modules work together ([stack/README.md](stack/README.md)). |
| `tests/` | The cross-module suite: one `<module>-contract.test.ts` per sibling module, plus the agentic-loop and ship-gate tests. `tests/chaos/` holds the chaos foundation suite. |
| `chaos/` | Reviewed pins (sibling sources, toolchains, the AFT release), platform versions, capabilities, and the chaos container Dockerfiles. |

## Build and test

These need only Bun and the Rust toolchain pinned in `rust-toolchain.toml`:

```sh
bun install --frozen-lockfile
bun run typecheck
bun scripts/run-chaos-foundation-bun-tests.ts
cargo test -p chaos-wire
```

`bun run test:chaos:foundation` is the full foundation gate CI runs: the foundation Bun suite,
then `cargo metadata --locked`, `cargo fmt --check`, `cargo clippy` with `-D warnings`,
`cargo test --locked --workspace --profile full-suite` and the v3 corpus test. The `full-suite`
profile compiles tests at opt-level 1, which cuts the Rust run from about 11 minutes to about 3;
`Cargo.toml` explains why it's a separate profile. The ignored listener and transport tests run
only on Linux, as root: they switch user IDs, and the listener harness binds fixed paths and ports.

The cross-module suite needs the sibling binaries, either released and installed in
`~/.local/share/cortexkit/bin` or built from source. Builds are looked up in sibling checkouts
under `~/Work/Projects/CortexKit/`, the maintainer's layout. If yours are elsewhere, set the
`*_BIN` variables instead; the "Cross-module E2E suite" step of
[.github/workflows/e2e.yml](.github/workflows/e2e.yml) lists them:

```sh
CKE2E_REQUIRE_BINS=1 bun run test
CKE2E_BIN_SOURCE=source CKE2E_REQUIRE_BINS=1 bun run test
```

`CKE2E_BIN_SOURCE` chooses where a binary comes from when its `*_BIN` variable is unset:
`published` uses the installed released binary, `source` uses the sibling build, and unset prefers
the released binary when one is installed. `CKE2E_REQUIRE_BINS=1` turns a missing binary into a failure instead of a
skip; leave it unset when you have only some of the modules.

Platforms: the cross-module suite runs on Linux and macOS. It doesn't run on Windows yet: the
rig tears down each module through its POSIX process group. Windows needs the equivalent
process-tree containment, assigning the daemon to a Job Object as it starts so teardown can stop it
and every child together, and the harness doesn't implement that. The rig fails at once on Windows
rather than leaving processes behind. The chaos-wire crate targets Linux, where the chaos suite
deploys; the checked-in workflows build and test it on Linux only, and it hasn't been built on
Windows. The
listener and transport tests marked as root-only are Linux-only.

## Documentation

- [CONTRIBUTING.md](CONTRIBUTING.md): the gates, the rules a change must keep, and where new code
  goes.
- [docs/cross-module-suite.md](docs/cross-module-suite.md): how the cross-module suite is built and
  run.
- [docs/chaos-suite-design.md](docs/chaos-suite-design.md): the chaos suite design that the code
  implements and cites by line.
- [docs/chaos-aimock-bootstrap-v2-normative/](docs/chaos-aimock-bootstrap-v2-normative/README.md):
  the hashed bootstrap-v2 normative inputs. The bootstrap-v2 design they derive from is
  `docs/chaos-aimock-bootstrap-v2-regate.md`, amended by the
  `chaos-aimock-bootstrap-v2-*` documents beside it.
- [docs/chaos-aimock-bootstrap-v2-contract-foundation-evidence.md](docs/chaos-aimock-bootstrap-v2-contract-foundation-evidence.md)
  and its [addenda](docs/chaos-aimock-bootstrap-v2-contract-foundation-evidence-addenda.md): the
  sealed contract-foundation evidence.
- [SECURITY.md](SECURITY.md): how to report a vulnerability.

Some of these documents name commits of this repository. Its history was rewritten when it became
public, which gave every commit a new id, and the hashed documents keep the old ones.
[chaos/commit-aliases.json](chaos/commit-aliases.json) maps each old id that code or a hashed
document gives in full to the commit that holds the same content now.

## License

[MIT](LICENSE)
