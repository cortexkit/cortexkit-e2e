# syntax=docker/dockerfile:1.7

# Build with --platform=linux/amd64. The chart runs this binary as uid/gid 65532
# with a read-only root filesystem, so the final stage must not write to its own
# filesystem at startup and must not carry source, a cargo registry, or a toolchain.
#
# rust-toolchain.toml is intentionally not copied: it requests clippy and rustfmt,
# which this image does not need, and would make rustup download extra components
# during the build. The builder image is already Rust 1.96.0, matching rust-version.
#
# There is no ENTRYPOINT. Kubernetes replaces command with the binary path and empty
# extra argv, which is the sidecar dispatch. An ENTRYPOINT of the binary would make
# `docker run <image> chaos-aimock-authority liveness` pass two arguments and exit 64
# instead of probing.
#
# The seccomp profile is not part of this image: localhostProfile names a file on the
# node under the kubelet's seccomp root.

ARG RUST_IMAGE=rust:1.96.0-bookworm@sha256:c993d32d95cc146bd12c84d66f0b924a6a96f3988325f39c144f2f9893dea120
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian12:nonroot@sha256:777e96cf322c46bc32aca926c263624c4dc8d7cf37e2fa65ba2c7e697318ebbb

FROM --platform=linux/amd64 ${RUST_IMAGE} AS builder
ARG TARGETPLATFORM
RUN test "${TARGETPLATFORM}" = "linux/amd64"
WORKDIR /build
# The library crate embeds these trees at compile time via include_str!. They
# stay in the builder; the final stage copies only the stripped binary.
COPY Cargo.toml Cargo.lock ./
COPY native/chaos-wire ./native/chaos-wire
COPY src ./src
COPY chaos ./chaos
COPY fixtures ./fixtures
COPY docs ./docs
COPY scripts/probes ./scripts/probes
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/build/target \
    cargo build --locked --release -p chaos-wire --bin chaos-aimock-authority \
    && install -m 0755 /build/target/release/chaos-aimock-authority /chaos-aimock-authority \
    && strip /chaos-aimock-authority

FROM --platform=linux/amd64 ${RUNTIME_IMAGE}
COPY --from=builder --chmod=0755 /chaos-aimock-authority /usr/local/bin/chaos-aimock-authority
USER 65532:65532
CMD ["/usr/local/bin/chaos-aimock-authority"]
