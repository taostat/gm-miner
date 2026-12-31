#!/usr/bin/env bash
# Build the same committed tree twice, without publishing or trusting a cached target/.
set -euo pipefail

target=lab
if [[ ${1:-} == --testnet ]]; then
  target=testnet
  shift
fi
if [[ $# != 1 || $1 == -* || -e $1 || -L $1 ]]; then
  echo "usage: $0 [--testnet] NEW_OUTPUT_DIRECTORY" >&2
  exit 2
fi
umask 077
mkdir -- "$1"
out=$(cd "$1" && pwd)
cd "$(dirname "$0")/.."
commit=$(git rev-parse --verify HEAD)
docker buildx version >"$out/builder.txt"
docker buildx inspect >>"$out/builder.txt"
for attempt in 1 2; do
  git -c tar.umask=0022 archive "$commit" -- Cargo.toml Cargo.lock cli/Cargo.toml cli/build.rs cli/src \
    attestd/Cargo.toml azure-verify/Cargo.toml azure-verify/src bedrock-verify/Cargo.toml bedrock-verify/src \
    dstack/docker-compose.yaml dstack/prelaunch.sh image/Dockerfile.hippius image/Dockerfile.hippius.dockerignore \
    image/hippius-testnet.rs image/envoy |
    docker buildx build --target "$target" --platform linux/amd64 --no-cache --provenance=false --sbom=false \
      --build-arg SOURCE_DATE_EPOCH=0 --output type=oci,rewrite-timestamp=true,dest=- \
      -f image/Dockerfile.hippius - >"$out/$attempt.tar"
done
python3 - "$out" "$commit" "$target" <<'PY'
import hashlib
import json
import sys
import tarfile
from pathlib import Path

root = Path(sys.argv[1])
target = sys.argv[3]
mode = {"testnet": "testnet-canary", "lab": "local-lab"}[target]


def inspect(path):
    with tarfile.open(path) as archive:
        def read(ref):
            name = ref["digest"]
            alg, value = name.split(":")
            if alg != "sha256" or len(value) != 64:
                raise ValueError("Expected SHA-256 descriptor")
            data = archive.extractfile("blobs/sha256/" + value).read()
            if len(data) != ref["size"] or hashlib.sha256(data).hexdigest() != value:
                raise ValueError("Damaged OCI object")
            return data

        (manifest,) = json.load(archive.extractfile("index.json"))["manifests"]
        image = json.loads(read(manifest))
        config = json.loads(read(image["config"]))
        if (config["os"], config["architecture"]) != ("linux", "amd64"):
            raise ValueError("Unexpected target platform")
        if config["config"]["Entrypoint"] != ["/usr/local/bin/gmcli", "hippius-start"] or config["config"]["User"] != "envoy":
            raise ValueError("Unexpected startup policy")
        if config["config"].get("Cmd") or config["config"]["Labels"]["com.saygm.hippius.mode"] != mode:
            raise ValueError("Unexpected image mode or default arguments")
        for layer in image["layers"]:
            read(layer)
        return {"manifest": manifest["digest"], "config": image["config"]["digest"]}


first, second = [inspect(root / name) for name in ("1.tar", "2.tar")]
if first != second:
    raise SystemExit(f"Image mismatch: {first} != {second}")
receipt = json.dumps({"commit": sys.argv[2], "target": target, **first}, indent=2)
(root / "verified.json").write_text(receipt + "\n")
print(receipt)
PY
