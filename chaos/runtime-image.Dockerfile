# syntax=docker/dockerfile:1.7

# Build with --platform=linux/amd64, --provenance=false,
# --build-arg BASE_IMAGE=<reviewed-runtime-base>, and
# --build-context runtime-input=<staged-input-directory>. The named context
# must contain runtime-image-policy.yaml, source-lock.json,
# artifact-measurements.yaml, and every artifact at its reviewed runtime path.
ARG BASE_IMAGE
ARG BUN_IMAGE=oven/bun:1.3.14-debian

FROM --platform=linux/amd64 ${BUN_IMAGE} AS manifest-toolchain
WORKDIR /opt/cortexkit-build
COPY package.json ./
COPY node_modules/ajv ./node_modules/ajv
COPY node_modules/fast-deep-equal ./node_modules/fast-deep-equal
COPY node_modules/fast-uri ./node_modules/fast-uri
COPY node_modules/json-schema-traverse ./node_modules/json-schema-traverse
COPY node_modules/require-from-string ./node_modules/require-from-string
COPY node_modules/yaml ./node_modules/yaml
COPY src/chaos ./src/chaos
COPY scripts/compile-chaos-manifest.ts scripts/mint-chaos-sandbox-probes.ts scripts/assemble-chaos-runtime-root.ts ./scripts/
COPY chaos/broca-provenance.yaml ./chaos/broca-provenance.yaml
# src/chaos/checkout-origin-alias.ts imports this table, and provenance.ts imports that
# module, so every script above needs the file to load.
COPY chaos/source-fetch-aliases.json ./chaos/source-fetch-aliases.json

FROM --platform=linux/amd64 ${BASE_IMAGE} AS staged-artifacts
ARG TARGETPLATFORM
RUN test "${TARGETPLATFORM}" = "linux/amd64"
COPY --from=manifest-toolchain /usr/local/bin/bun /usr/local/bin/bun
COPY --from=manifest-toolchain /opt/cortexkit-build /opt/cortexkit-build
COPY --from=runtime-input / /staging/
WORKDIR /staging
RUN bun /opt/cortexkit-build/scripts/mint-chaos-sandbox-probes.ts \
      runtime-image-policy.yaml \
      /tmp/sandbox-probe-results.json
RUN bun /opt/cortexkit-build/scripts/compile-chaos-manifest.ts \
      runtime-image-policy.yaml \
      source-lock.json \
      artifact-measurements.yaml \
      /tmp/sandbox-probe-results.json \
      /tmp/artifacts.json
RUN bun /opt/cortexkit-build/scripts/assemble-chaos-runtime-root.ts \
      /staging \
      /staging/source-lock.json \
      /tmp/artifacts.json \
      /runtime-root

FROM --platform=linux/amd64 ${BASE_IMAGE} AS runtime
COPY --from=staged-artifacts /runtime-root/ /
