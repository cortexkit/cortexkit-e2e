# Chaos runtime image build fixture

This directory is a test-only named Docker build context for `chaos/runtime-image.Dockerfile`. It is not reviewed runtime-image policy and must not be promoted or renamed to `chaos/runtime-image.v1.yaml`.

The three files under `opt/cortexkit/bin/` are tiny static Linux amd64 ELF fixtures. Each performs only `write(2)` and `exit(2)` and emits the Broca `--version` output required by `chaos/broca-provenance.yaml`. They are deliberately not production Broca binaries. Their synthetic release URLs use the reserved `.invalid` domain so the fixture cannot be mistaken for release evidence.

`runtime-image-policy.yaml` and `artifact-measurements.yaml` contain JSON because the manifest compiler requires the policy's exact bytes to be JSON. The policy, source lock, measurements, file modes, and executable bytes are committed together so this directory can be passed directly as `--build-context runtime-input=fixtures/chaos-runtime-image-build-input`.
