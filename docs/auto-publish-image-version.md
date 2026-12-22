# Publishing release `ImageVersion` rows

The release workflow publishes an image measurement for each non-expiring KMS
root returned by `GET /kms-roots`. Each row contains the compose hash for that
root's CA public key and the pinned OS image hash. The registry upsert key is
`(compose_hash, os_image_hash)`.

## Measured compose shape

New deployments use OS image `dstack-0.6.5` and the Phala manifest v3 shape.
The measured `app_compose` includes:

- `manifest_version: "3"` and the pinned automatic `user_config_verify`
  init script (version 1);
- `key_provider: "kms"` and `key_provider_id` set to the selected root's
  `ca_pubkey` from `GET /kms-roots`;
- `requirements: {"ephemeral_data_disk": true}`;
- `secure_time: false` and `storage_fs: "zfs"`;
- the rendered Docker Compose bytes, pre-launch script bytes, declared
  environment names, and the remaining Phala runtime fields.

The compose hash serializes the normalized object as compact UTF-8 JSON with
lexicographically sorted keys, then computes lowercase SHA-256. Phala removes
the runner-inapplicable script field and omits its null and empty optional
fields before hashing. `cli/src/compose_hash.rs` implements the same
normalization and serialization.

The live v3 fixture records the exact Docker Compose and pre-launch script
bytes from a 0.6.5 deployment. Its test reproduces compose hash
`0d75dcd1311506ec717f9bac9628e4edfed8023115ea7e78aa0a1086a8b67a79`. A
separate frozen v2 JSON fixture preserves the historical hash check. The
candidate test uses the current bundled template and does not change that
historical fixture.

`PINNED_OS_IMAGE_HASH` is
`4771a29e03e93f0e2d5e37174cd8bb1112942c9689deb36b16c5df9e183d8623`, paired
with `DEFAULT_OS_IMAGE = "dstack-0.6.5"`.

## Publishing

`gmcli publish-image-version` accepts:

- `--network testnet|mainnet` to select the registry;
- `--image-ref <repo@sha256:…>` for the released image;
- `--output <file>` to write the computed request bodies as a JSON array
  without publishing;
- `--registry-admin-key <key>` or `REGISTRY_ADMIN_KEY` when publishing;
- `--api-url <url>` to override the network's registry URL;
- `--git-tag`, `--git-commit`, and `--git-repo` for release metadata.

The command must read the approved KMS roots from the selected network and
compute one root-specific compose hash per root. It must upsert corresponding
rows only when `--output` is not supplied, and it must not create a Phala CVM.

## Release CI

`.github/workflows/publish-image-version.yml` must meet these requirements:

- The tag must match the workspace version in `Cargo.toml` and its commit must
  be an ancestor of `origin/main`.
- Tag verification and each publishing job after environment approval must
  compare Phala's automatic init scripts with the pinned script and stop on
  drift or lookup failure. Only the checked-in bytes enter the compose.
- The `compute-testnet` and `compute-mainnet` jobs must build `gmcli` with
  `cargo build --locked`, write their network's request JSON, and upload it as
  an artifact.
- The network compute jobs must run independently, and mainnet computation
  must be skipped for prerelease tags.
- The network compute jobs must not receive registry admin credentials.
- The compute artifacts must contain request JSON only; publishing jobs must
  read that artifact as data and must not execute files from it.
- Preview and publishing jobs must validate requests with checked-in
  publisher-side scripts from trusted source at the verified tag SHA,
  independent of the compute artifact. Their credential-less sparse checkout
  must include those scripts, the request validator, the compose template and
  pre-launch script used by `gmcli`, and the source defining
  `PINNED_OS_IMAGE_HASH`.
- The `publish-testnet` job must use the `registry-testnet` environment and
  only `REGISTRY_ADMIN_KEY_TESTNET`.
- The `publish-mainnet` job must use the `registry-mainnet` environment and
  only `REGISTRY_ADMIN_KEY_MAINNET`.
- The `registry-mainnet` environment must require a reviewer.
- Each publishing job must validate its complete downloaded request schema
  with `jq` before posting any request body to its network's registry. It must
  require one JSON document, require `docker_compose_file` to byte-match the
  trusted tag template rendered with only the build image digest and network,
  require every other `app_compose` field to match the expected release values,
  require each `key_provider_id` to match exactly one non-expiring root from
  that network's `/kms-roots` response and require one request per such root,
  bind every request to the image digest produced by the build job, and check
  capability responses as one JSON document. The publisher-side checks must
  run from the checked-in scripts so CI and release publication use the same
  arguments and behavior.
- The publisher-side checks must require `compose_hash` to equal the SHA-256 of
  the canonical compact UTF-8 bytes in `app_compose`, reject duplicate keys in
  its JSON, and require `os_image_hash` to equal the
  `PINNED_OS_IMAGE_HASH` declared in `cli/src/compose_hash.rs` at the verified
  tag SHA.
- A mainnet preview must validate the request data and summarize the image
  digest, per-KMS-root compose hash, OS image hash, and features before the
  environment-gated publication job can start. It must include the complete
  validated request JSON in its step summary, record the request file's
  SHA-256 and artifact ID as job outputs, and require publication to download
  that artifact ID and verify the same SHA-256 before posting.
- Testnet publication must download the artifact ID recorded by its compute
  job and verify the request file's SHA-256 before posting.
- Negative validator tests must distinguish a valid rejection (`jq` exit 1
  and output `false`) from operational or validator errors.
- Registry calls must have bounded connect and total timeouts.
- Every tag, including prerelease tags, must publish to testnet. Mainnet
  publication must be limited to stable SemVer tags.
- PR CI must run `scripts/test-image-version-request.sh` against `gmcli`
  output for testnet and mainnet, prerelease and stable tags, using a fixture
  registry with two non-expiring KMS roots. It must call the same
  publisher-side scripts with the same argument shape as the workflow and
  reject malformed requests, arbitrary compose and OS image hashes, duplicate
  `app_compose` keys, and malformed capability documents.

The repository owner must create the `registry-testnet` and
`registry-mainnet` GitHub environments, add the correspondingly named secret
to each environment, and configure a required reviewer for
`registry-mainnet`. Define the admin keys only as environment secrets and
remove any organization or repository scoped copies. Keep these existing
secret names; no rename is required.
