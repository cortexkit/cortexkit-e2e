# syntax=docker/dockerfile:1.7

# Build with --platform=linux/amd64. This is the image of the chaos-aimock Pod's terminating
# `authority-run-init` container. The chart runs it as root with only CAP_CHOWN and a read-only
# root filesystem; its one writable mount is the authority-run emptyDir the binary prepares.
# The final stage carries only the stripped binary: no source, cargo registry, or toolchain.
#
# The builder and runtime base images are the same digest-pinned images as
# chaos/authority-image.Dockerfile. rust-toolchain.toml is intentionally not copied, for the
# same reason given there: the builder is already Rust 1.96.0 and the extra components it
# requests are not needed to build.
#
# ENTRYPOINT is the binary, and there is no CMD. The binary takes no arguments, so an image
# invoked with any argument (`docker run <image> --nonsense`) must reach the binary and be
# refused with exit 64 rather than having Docker try to execute the argument as a command.
# Kubernetes replaces ENTRYPOINT with the chart's `command`, which is the same path alone.
#
# USER is root because the chart runs this container as 0:0: only root with CAP_CHOWN can hand
# the directory to 65532:65531. The runtime base's default user is 65532 and is overridden here.
#
# The seccomp profile is not part of this image: the chart's localhostProfile names a file on
# the node under the kubelet's seccomp root.

ARG RUST_IMAGE=rust:1.96.0-bookworm@sha256:c993d32d95cc146bd12c84d66f0b924a6a96f3988325f39c144f2f9893dea120
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian12:nonroot@sha256:777e96cf322c46bc32aca926c263624c4dc8d7cf37e2fa65ba2c7e697318ebbb

FROM --platform=linux/amd64 ${RUST_IMAGE} AS builder
ARG TARGETPLATFORM
RUN test "${TARGETPLATFORM}" = "linux/amd64"
WORKDIR /build
# The binary links the chaos-wire library crate for its fixed path, IDs, and mode, and that
# crate embeds these trees at compile time via include_str!. They stay in the builder; the
# final stage copies only the stripped binary.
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
    cargo build --locked --release -p chaos-wire --bin cortexkit-authority-run-init \
    && install -m 0755 /build/target/release/cortexkit-authority-run-init /cortexkit-authority-run-init \
    && strip /cortexkit-authority-run-init

FROM --platform=linux/amd64 ${RUNTIME_IMAGE}
COPY --from=builder --chmod=0755 /cortexkit-authority-run-init /usr/local/bin/cortexkit-authority-run-init
USER 0:0
ENTRYPOINT ["/usr/local/bin/cortexkit-authority-run-init"]
