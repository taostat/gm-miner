# gm miner image — build reproducibility

## Status

**Partially reproducible.** The Rust binaries inside the image are
deterministic given the same toolchain and dependency lock. The Docker
layer structure is *not* bit-for-bit reproducible due to filesystem
timestamp embedding — a known gap in Docker's build toolchain that is
post-v1 (see Phala's own documentation on this topic).

What matters for attestation: the **compose-hash** is the SHA-256 of the
app-compose JSON that Phala Cloud boots — the rendered
`docker-compose.yaml` text plus `allowed_envs`, the pre-launch script, the
KMS root, the port policy and the remaining manifest flags (see
`cli/src/compose_hash.rs`). The compose text pins the miner image by
digest, so the compose-hash changes whenever the workload definition or the
image changes. The TEE measures the compose-hash at boot and binds it to
the attestation quote.

Because the image digest is not reproducible (below), rebuilding the image
from source does not yield the approved digest, and so cannot reproduce the
approved compose-hash. The image digest is anchored by the release pipeline
that builds and publishes it; a rebuild can check the Rust binaries, not
the published image as a whole.

## Sources of determinism (what we control)

| Layer | Deterministic? | How |
|---|---|---|
| Envoy base image | Yes | Pinned by `@sha256:…` digest |
| Rust builder base | Yes | Pinned by `@sha256:…` digest |
| `ca-certificates` (the bundle Envoy's upstream clusters trust) | Yes | Installed at an exact Ubuntu package version; the build fails if that version is no longer in the archive index, or if the bundle contains a root the Dockerfile excludes by fingerprint |
| Rust binaries: `gmcli`, `gm-miner-attestd`, `gm-miner-ratls`, `gm-near-verify-proxy`, `gm-chutes-verify-proxy`, `gm-kubetee-verify-proxy`, `gm-bedrock-mantle-proxy` | Yes, given same toolchain | `RUSTFLAGS="-C codegen-units=1 -C debuginfo=0"`, `CARGO_INCREMENTAL=0`, `SOURCE_DATE_EPOCH` set |
| `image/envoy/` templates | Yes | Static config, version-controlled; rendered at start by `gmcli render-envoy` |
| `start.sh` | Yes | Static script, version-controlled |

## Sources of remaining non-determinism

| Source | Impact | Mitigation |
|---|---|---|
| Docker layer timestamps | Image digest changes across rebuilds from identical source | None in v1. The published digest is pinned in the compose text, so the release pipeline is its root of trust |
| Rust toolchain version | Different `rustc` versions produce different binaries | Pinned by the Rust builder image digest in `image/Dockerfile`; `rust-version` in `Cargo.toml` is only a minimum |
| System library versions in the Envoy base image | If the base image tag is updated (not the digest), binaries change | Always pin `@sha256:…` — never use a mutable tag in production |
| LLVM code layout (ASLR/entropy in LLVM) | Negligible; eliminated by `codegen-units=1` | Already done |

## Re-pinning base images

When updating the Envoy or Rust builder base:

```bash
# Get the current digest for the envoy image:
docker manifest inspect envoyproxy/envoy:v1.38-latest \
  | jq -r '.manifests[] | select(.platform.architecture=="amd64") | .digest'

# Get the current digest for the Rust builder:
docker manifest inspect rust:1.96-slim-bookworm \
  | jq -r '.manifests[] | select(.platform.architecture=="amd64") | .digest'
```

Update both `FROM` lines in `image/Dockerfile` with the new digest.
Commit the change; the CI pipeline will rebuild and produce a new image
digest that the registry operator must add to the supported image
versions list.

## Fully reproducible builds (post-v1)

For truly bit-for-bit reproducible Docker images, the path forward is:

1. **Nix-based builds** — Nix can produce identical layer tarballs given
   the same Nix expression and pinned nixpkgs.
2. **`--source-date-epoch` in Docker BuildKit** — Docker BuildKit 0.12+
   supports `SOURCE_DATE_EPOCH` to strip timestamps from layers; not yet
   reliable for all base image combinations as of May 2026.

Neither is required for v1. The registry's image versioning tracks
compose-hash + os-image-hash, not a binary hash of the Docker image
layers. Operators can recompute the compose-hash for the published image
offline (`gmcli publish-image-version` does this for the release
pipeline) and compare it with the deployed CVM's measurement; they cannot
reproduce the published image digest by rebuilding.
