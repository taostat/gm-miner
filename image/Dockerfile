## gm miner image — multi-stage, digest-pinned, reproducible build.
##
## Reproducibility status (see docs/reproducibility.md):
##   - Base image is pinned by SHA256 digest: fully reproducible given
##     the same Rust toolchain and dependency lock.
##   - Rust binaries are built with RUSTFLAGS="-C codegen-units=1
##     -C debuginfo=0" which eliminates the most common sources of
##     non-determinism (parallel codegen, DWARF timestamps).
##   - SOURCE_DATE_EPOCH is set to a fixed epoch so embedded build
##     timestamps are constant.
##   - Remaining non-determinism: Docker layer timestamps (so a rebuild
##     does not reproduce the published image digest, which the
##     compose-hash pins) and any platform-dependent entropy in LLVM's
##     code layout. Fully reproducible Docker is post-v1 per Phala docs.

## ── Stage 1: Rust builder ──────────────────────────────────────────────
## Pinned to the rust:1.96-slim-bookworm multi-arch index digest. It must
## be at least the highest `rust-version` in the workspace's Cargo.toml
## files.
## Update the pin via: docker buildx imagetools inspect rust:1.96-slim-bookworm
FROM rust:1.96-slim-bookworm@sha256:b5f842fac1e3b4ff718a652a8e0173b62d9403ec826ef4998880b9347db30684 AS builder

## Reproducibility: fixed build timestamp, single codegen unit.
ENV SOURCE_DATE_EPOCH=1700000000
ENV RUSTFLAGS="-C codegen-units=1 -C debuginfo=0"
ENV CARGO_INCREMENTAL=0

WORKDIR /build

## Copy workspace manifests first for layer caching.
COPY Cargo.toml Cargo.lock ./
COPY cli/Cargo.toml ./cli/
COPY attestd/Cargo.toml ./attestd/
COPY azure-verify/Cargo.toml ./azure-verify/
COPY bedrock-verify/Cargo.toml ./bedrock-verify/

## Copy dstack assets required by include_str! at compile time.
COPY dstack/ ./dstack/

## Pre-build a dummy workspace to cache dependencies. The attestd crate
## ships a lib and seven bins (gm-miner-attestd, gm-miner-ratls, and the
## NEAR, Chutes, KubeTEE, Bedrock Mantle and Bedrock Runtime proxies), so the dummy tree
## needs an entry file for each declared target.
RUN mkdir -p cli/src attestd/src/bin azure-verify/src bedrock-verify/src \
  && echo "fn main() {}" > cli/src/main.rs \
  && echo "fn main() {}" > attestd/src/main.rs \
  && echo "fn main() {}" > attestd/src/bin/ratls.rs \
  && echo "fn main() {}" > attestd/src/bin/near_verify_proxy.rs \
  && echo "fn main() {}" > attestd/src/bin/chutes_verify_proxy.rs \
  && echo "fn main() {}" > attestd/src/bin/kubetee_verify_proxy.rs \
  && echo "fn main() {}" > attestd/src/bin/bedrock_mantle_proxy.rs \
  && echo "fn main() {}" > attestd/src/bin/bedrock_runtime_proxy.rs \
  && echo "" > attestd/src/lib.rs \
  && echo "" > azure-verify/src/lib.rs \
  && echo "" > bedrock-verify/src/lib.rs \
  && cargo build --release --workspace 2>/dev/null || true \
  && rm -rf cli/src attestd/src azure-verify/src bedrock-verify/src

## Copy real sources.
COPY cli/ ./cli/
COPY attestd/ ./attestd/
COPY azure-verify/ ./azure-verify/
COPY bedrock-verify/ ./bedrock-verify/

## Build the workspace. Touch the entry points to invalidate the dummy
## build cache so the real sources compile.
RUN touch cli/src/main.rs attestd/src/main.rs attestd/src/lib.rs \
    attestd/src/bin/ratls.rs attestd/src/bin/near_verify_proxy.rs \
    attestd/src/bin/chutes_verify_proxy.rs attestd/src/bin/kubetee_verify_proxy.rs \
    attestd/src/bin/bedrock_mantle_proxy.rs attestd/src/bin/bedrock_runtime_proxy.rs \
    azure-verify/src/lib.rs bedrock-verify/src/lib.rs \
  && cargo build --release --workspace \
  && strip target/release/gmcli target/release/gm-miner-attestd \
    target/release/gm-miner-ratls target/release/gm-near-verify-proxy \
    target/release/gm-chutes-verify-proxy target/release/gm-kubetee-verify-proxy \
    target/release/gm-bedrock-mantle-proxy target/release/gm-bedrock-runtime-proxy

## ── Stage 2: Anthropic forwarder ──────────────────────────────────────
## Pin the Go toolchain because its net/http defaults define the upstream
## transport used for Anthropic requests.
FROM golang:1.25-bookworm@sha256:3b4a11519ad929d1e1d261a12cff056f0c85b735253d7d861346b9c6f8b36437 AS forwarder

ENV GOTOOLCHAIN=local
ENV CGO_ENABLED=0

WORKDIR /build
COPY image/anthropic-forwarder/go.mod ./go.mod
COPY image/anthropic-forwarder/*.go ./
RUN test "$(go env GOVERSION)" = "go1.25.14" \
  && mkdir -p /out \
  && go build -trimpath -ldflags "-s -w -buildid=" -o /out/gm-anthropic-forwarder . \
  && readelf -l /out/gm-anthropic-forwarder > /tmp/gm-anthropic-forwarder.program-headers \
  && ! grep -q ' INTERP ' /tmp/gm-anthropic-forwarder.program-headers \
  && rm /tmp/gm-anthropic-forwarder.program-headers

## ── Stage 3: Runtime image ────────────────────────────────────────────
## Pin the base by digest so a mutable tag cannot change the attested runtime.
FROM envoyproxy/envoy:v1.38-latest@sha256:b1f389c3a6148e85e9de364cb867aa2e5802153abb37ad80f1f2241d693da32a

## Every Envoy upstream cluster validates against the system bundle
## /etc/ssl/certs/ca-certificates.crt. The base image ships
## ca-certificates 20240203~22.04.1; pin the jammy-security release that
## carries Mozilla's 2.90 root store. Its postinst drops the roots that
## release removed, including AAA Certificate Services and emSign ECC
## Root CA - G3. The check after it fails the build if either root remains
## in the bundle or any certificate file under /etc/ssl/certs/. The SHA-256
## certificate digests are AAA Certificate Services D7:A7:A0:FB... and
## emSign ECC Root CA - G3 86:A1:EC:BA..., independent of later package changes.
## The forwarder is statically linked, so it adds no runtime package
## dependencies. The attestation server talks to the dstack guest agent
## over a unix socket and is reached by Envoy over loopback.
## Update the pin via: apt-cache policy ca-certificates (in this base image)
RUN apt-get update \
  && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates=20260816ubuntu0.22.04.1 \
  && rm -rf /var/lib/apt/lists/* \
  && grep -q '^-----BEGIN CERTIFICATE-----' /etc/ssl/certs/ca-certificates.crt \
  && : > /tmp/ca-digests \
  && for cert_file in /etc/ssl/certs/* /etc/ssl/certs/.*; do \
    if [ -f "${cert_file}" ]; then \
      awk -v digest='bash -o pipefail -c "openssl x509 -outform DER | sha256sum"' \
        '/^-----BEGIN CERTIFICATE-----/ { if (pem != "") exit 1; pem = $0 "\n"; next } \
         pem != "" { pem = pem $0 "\n" } \
         /^-----END CERTIFICATE-----/ { printf "%s", pem | digest; if (close(digest) != 0) exit 1; pem = "" } \
         END { if (pem != "") exit 1 }' \
        "${cert_file}" >> /tmp/ca-digests || exit 1; \
    fi; \
  done \
  && { \
    grep -i \
      -e 'd7a7a0fb5d7e2731d771e9484ebcdef71d5f0c3e0a2948782bc83ee0ea699ef4' \
      -e '86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b' \
      /tmp/ca-digests; \
    test "$?" -eq 1; \
  } \
  && rm /tmp/ca-digests

## Image version — set at build time by the build pipeline.
ARG GM_IMAGE_VERSION=dev
ENV GM_IMAGE_VERSION=${GM_IMAGE_VERSION}

## start.sh depends on gmcli slot-env to derive key slots inside the TEE.
COPY --from=builder /build/target/release/gmcli /usr/local/bin/gmcli

## Copy the attestation server. start.sh launches it alongside envoy;
## envoy routes GET /attestation/info to it on loopback.
COPY --from=builder /build/target/release/gm-miner-attestd /usr/local/bin/gm-miner-attestd

## Copy the RA-TLS provisioner. start.sh runs it once before envoy to
## mint the data-plane TLS cert via the dstack guest agent.
COPY --from=builder /build/target/release/gm-miner-ratls /usr/local/bin/gm-miner-ratls

## The measured verifier owns the encrypted NEAR connection.
COPY --from=builder /build/target/release/gm-near-verify-proxy /usr/local/bin/gm-near-verify-proxy

## Copy the Chutes verifier. It admits Chutes instances on verified evidence
## and carries confidential requests end to end encrypted to them.
COPY --from=builder /build/target/release/gm-chutes-verify-proxy /usr/local/bin/gm-chutes-verify-proxy

## Copy the KubeTEE verifier. It attests each connection to llm.kubetee.ai
## before sending chat, media or model discovery requests on it.
COPY --from=builder /build/target/release/gm-kubetee-verify-proxy /usr/local/bin/gm-kubetee-verify-proxy

## Copy the fixed Bedrock Mantle adapter; start.sh runs it only for the
## registry-authorized dynamic model bindings.
COPY --from=builder /build/target/release/gm-bedrock-mantle-proxy /usr/local/bin/gm-bedrock-mantle-proxy

## Copy the Bedrock Runtime adapter; start.sh runs it when Bedrock Runtime
## credentials are configured. It refuses each region until that region's
## account checks pass.
COPY --from=builder /build/target/release/gm-bedrock-runtime-proxy /usr/local/bin/gm-bedrock-runtime-proxy

## Copy the statically linked Go forwarder used by the direct Anthropic route.
COPY --from=forwarder /out/gm-anthropic-forwarder /usr/local/bin/gm-anthropic-forwarder

## Copy the Envoy config templates; start.sh renders them with gmcli render-envoy.
COPY image/envoy/ /etc/envoy/

## Copy startup script.
COPY image/start.sh /usr/local/bin/start.sh
RUN chmod +x /usr/local/bin/start.sh

## Envoy data-plane port: RA-TLS-terminated upstream request proxying
## AND the registry's GET /attestation/info probes (envoy routes that
## path to the loopback-bound attestation server). TLS is terminated
## with the dstack-minted RA-TLS certificate (see start.sh / image/envoy/).
EXPOSE 8080
## Envoy admin port — runtime config introspection, `/quitquitquit`, and
## the raw `/stats/prometheus`. Bound to localhost via the admin block
## in image/envoy/base.yaml; the EXPOSE is informational only and the port is never
## published to the host.
EXPOSE 9901
## Envoy Prometheus metrics port. The `metrics` listener in image/envoy/base.yaml
## serves ONLY `/stats/prometheus` (gated on x-gm-node-key) and proxies
## it to the loopback admin port; the rest of the admin surface stays
## unreachable. Published by dstack/docker-compose.yaml so scrapers can
## reach it; the EXPOSE itself is informational.
EXPOSE 9902

## Private directories for the KubeTEE document head and the forwarder socket.
RUN install -d -m 0700 -o envoy -g envoy \
    /var/lib/gm-miner/kubetee \
    /var/lib/gm-miner/anthropic-forwarder

## Drop to the base image's non-root envoy user.
## The Go forwarder, RA-TLS provisioner and attestation server run as
## the same user; the latter two need read access to the bind-mounted
## /var/run/dstack.sock and write access to /tmp for the RA-TLS PEM files.
USER envoy
RUN test -w /var/lib/gm-miner/kubetee && test -x /var/lib/gm-miner/kubetee \
  && test "$(stat -c '%a:%U' /var/lib/gm-miner/anthropic-forwarder)" = "700:envoy"

## gmcli start-env checks every compose variable against its value rule and
## runs start.sh with only those and the image's own, so bash never starts
## with anything else. start.sh provisions the RA-TLS cert, launches the
## attestation server in the background, then runs envoy.
ENTRYPOINT ["/usr/local/bin/gmcli", "start-env", "--", "/usr/local/bin/start.sh", "--env-checked"]
