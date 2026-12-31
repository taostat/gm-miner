#!/usr/bin/env bash
# Run without arguments to build and check the disabled default entrypoint.
# Pass the directory containing h2_lab.py and h2_mock.py for the isolated transport test.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
target=lab
image=gm-miner-hippius:local
lab_image=gm-miner-hippius-lab:local
if [[ ${1:-} == --testnet ]]; then
  target=testnet
  image=gm-miner-hippius:testnet
  shift
  if (($#)); then
    if [[ $# -gt 2 || ! $1 =~ ^sha256:[0-9a-f]{64}$ || ($# == 2 && ! $2 =~ ^sha256:[0-9a-f]{64}$) ]]; then
      echo "usage: $0 --testnet [miner-id [lab-id]]" >&2
      exit 2
    fi
    image="$1"
    lab_image="${2:-$lab_image}"
    shift "$#"
  fi
elif [[ ${1:-} == --cached && ($# == 4 || $# == 5) && $2 =~ ^sha256:[0-9a-f]{64}$ && $3 =~ ^sha256:[0-9a-f]{64}$ ]]; then
  image="$2"
  lab_image="$3"
  shift 3
elif [[ ${1:-} == -* || $# -gt 1 ]]; then
  echo "usage: $0 [--testnet [miner-id [lab-id]] | lab-directory | --cached miner-id lab-id lab-directory [gateway-test-binary]]" >&2
  exit 2
fi
work="$(mktemp -d)"
network=
miner=
mock=
cleanup() {
  local container status=$?
  for container in "$miner" "$mock"; do
    if [[ -n "$container" ]]; then
      docker rm -f "$container" >/dev/null || status=1
    fi
  done
  if [[ -n "$network" ]]; then
    docker network rm "$network" >/dev/null || status=1
  fi
  rm -rf -- "${work:?}"
  exit "$status"
}
trap cleanup EXIT

if (($#)); then
  mkdir -m 755 "$work/lab"
  for script in h2_mock.py h2_lab.py; do
    install -m 444 "$1/$script" "$work/lab/$script"
  done
fi
mkdir -m 711 "$work/secrets"
printf %s synthetic-hippius-node >"$work/secrets/GM_NODE_SECRET"
printf %s synthetic-other-key >"$work/secrets/OPENAI_API_KEY"
chmod 444 "$work/secrets/"*

if [[ $image != sha256:* ]]; then
  docker buildx build --target "$target" --platform linux/amd64 --provenance=false --load -t "$image" \
    -f "$root/image/Dockerfile.hippius" "$root"
fi

[[ "$(docker image inspect -f '{{.Os}}/{{.Architecture}} {{.Config.User}} {{join .Config.Entrypoint " "}}' "$image")" == 'linux/amd64 envoy /usr/local/bin/gmcli hippius-start' ]] || {
  echo "Unexpected platform, user or entrypoint for $image" >&2
  exit 1
}

if [[ $target == testnet && "$(docker image inspect -f '{{index .Config.Labels "com.saygm.hippius.mode"}}' "$image")" != testnet-canary ]]; then
  echo "Expected the dedicated testnet image" >&2
  exit 1
fi

# Rosetta on Apple Silicon needs a writable temporary directory.
common=(--platform linux/amd64 --pull never --read-only --cap-drop ALL
  --security-opt no-new-privileges --tmpfs "/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777")
guest=(--env GM_NETWORK=testnet --env "GM_HIPPIUS_SECRET_NAMES=GM_NODE_SECRET,OPENAI_API_KEY"
  --mount "type=bind,src=$work/secrets,dst=/run/secrets,readonly"
  --tmpfs "/run/gm-preview:rw,noexec,nosuid,nodev,size=2m,mode=0700,uid=101,gid=101")

expect_refusal() {
  local expected="$1" output
  shift
  miner="$(docker run -d "${common[@]}" --network none "${guest[@]}" "$image" "$@")"
  for _ in {1..50}; do
    [[ "$(docker inspect -f '{{.State.Running}}' "$miner")" == false ]] && break
    sleep 0.2
  done
  output="$(docker logs "$miner" 2>&1)"
  if [[ "$(docker inspect -f '{{.State.ExitCode}}' "$miner")" != 1 ||
  "$output" != *"$expected"* || "$output" == *synthetic-* ]]; then
    echo "Expected startup to fail with '$expected' without revealing credentials" >&2
    exit 1
  fi
  docker rm "$miner" >/dev/null
  miner=
}

if [[ $target == testnet ]]; then
  expect_refusal 'expected hippius-start --testnet-canary'
  expect_refusal 'expected hippius-start --testnet-canary' --local-test
  expect_refusal 'expected hippius-start --testnet-canary' --pilot-test
  expect_refusal 'expected hippius-start --testnet-canary' --testnet-canary --help
  guest+=(--env GM_NETWORK=mainnet)
  expect_refusal 'testnet is required' --testnet-canary
  guest+=(--env GM_NETWORK=testnet)
  expect_refusal 'expected synthetic node fixture' --testnet-canary
  unlink "$work/secrets/GM_NODE_SECRET"
  printf 'gm-pilot-%064d' 1 >"$work/secrets/GM_NODE_SECRET"
  chmod 444 "$work/secrets/GM_NODE_SECRET"
  mode=--testnet-canary
else
  mode=--local-test
fi
expect_refusal 'expected synthetic key fixture' "$mode"
unlink "$work/secrets/OPENAI_API_KEY"
expect_refusal 'missing OPENAI_API_KEY' "$mode"
printf %s synthetic-hippius-openai >"$work/secrets/OPENAI_API_KEY"
chmod 444 "$work/secrets/OPENAI_API_KEY"
if [[ $target == lab ]]; then
  expect_refusal 'Hippius serving disabled'
  expect_refusal 'expected synthetic node fixture' --testnet-canary
  (($#)) || exit 0
fi
echo "Verified $image startup refusals and synthetic credential checks." >&2

if [[ $lab_image != sha256:* ]]; then
  docker buildx build --platform linux/amd64 --load -t "$lab_image" - <<'DOCKERFILE'
FROM python@sha256:1284ed9f6807edb3fb05db99bce501971395b964ea445bc6d19d4eb5712ffeb6
RUN python -m pip install --no-cache-dir --only-binary=:all: h2==4.3.0 cryptography==48.0.1
WORKDIR /lab
USER 65534:65534
ENTRYPOINT ["python", "-B"]
DOCKERFILE
fi
network="$(docker network create --internal "gm-hippius-${work##*/}")"
common+=(--network "$network")
lab=("$lab_image")
if [[ $target == lab ]]; then
  lab=(--mount "type=bind,src=$work/lab,dst=/lab,readonly" "$lab_image")
  mock="$(docker run -d "${common[@]}" --network-alias mock "${lab[@]}" h2_mock.py --docker)"
  miner="$(docker run -d "${common[@]}" --network-alias miner "${guest[@]}" "$image" --local-test)"

  # Wait for the listeners without retrying a failed stream.
  if ! docker run --rm "${common[@]}" "${lab[@]}" -c '
import socket, time
for address in [("mock", 8081), ("miner", 8080)]:
    for attempt in range(50):
        try:
            socket.create_connection(address, timeout=1).close()
            break
        except OSError:
            if attempt == 49:
                raise
            time.sleep(0.2)
' || ! docker run --rm "${common[@]}" "${lab[@]}" h2_lab.py --docker-miner; then
    echo "Isolated miner lab failed" >&2
    exit 1
  fi

  if (($# == 2)); then
    "${PYTHON:-python3}" "$1/gateway_probe.py" --gateway-test "$2" --mock "$mock"
  fi

  # Test the measured testnet entrypoint without the upstream mock.
  docker rm -f "$miner" "$mock" >/dev/null
  miner=
  mock=
  unlink "$work/secrets/GM_NODE_SECRET"
  printf 'gm-pilot-%064d' 1 >"$work/secrets/GM_NODE_SECRET"
  chmod 444 "$work/secrets/GM_NODE_SECRET"
fi
miner="$(docker run -d "${common[@]}" --network-alias canary "${guest[@]}" "$image" --testnet-canary)"
docker run --rm "${common[@]}" "${lab[@]}" -c '
import base64, hmac, socket, sys, time
from h2.connection import H2Connection
from h2.events import DataReceived, ResponseReceived, StreamEnded

for attempt in range(50):
    try:
        conn = socket.create_connection(("canary", 8080), timeout=5)
        break
    except OSError:
        if attempt == 49:
            raise
        time.sleep(0.2)
node = "gm-pilot-" + str(1).zfill(64)
slot = base64.b32encode(hmac.digest(node.encode(), b"openai:synthetic-hippius-openai", "sha256")).decode()[:12]
h = H2Connection()
h.initiate_connection()
provider = ("x-gm-provider","openai")
selector = ("x-gm-upstream-slot",slot)
for key, routing, expected in [
    ("",[provider,selector],401),
    (node,[provider,("x-gm-upstream-slot","AAAAAAAAAAAA")],421),
    (node,[provider],421),(node,[selector],421),(node,[],421),
    (node,[("x-gm-provider","other"),selector],421),
    (node,[provider,provider,selector],421),
    (node,[provider,selector,selector],421),
    (node,[provider,selector],200),
]:
    stream = h.get_next_available_stream_id()
    headers = [(":method","POST"),(":scheme","https"),(":authority","canary"),
               (":path","/v1/chat/completions"),*routing]
    if key:
        headers.append(("x-gm-node-key",key))
    h.send_headers(stream,headers)
    h.send_data(stream,b"{}",end_stream=True)
    conn.sendall(h.data_to_send())
    done, body, status = False, b"", None
    while not done:
        buf = conn.recv(65536)
        assert buf
        for event in h.receive_data(buf):
            if isinstance(event,ResponseReceived):
                status = int(dict(event.headers)[b":status"])
                if status == 200:
                    assert [v for k,v in event.headers if k == b"content-type"] == [b"text/event-stream"]
            if isinstance(event,DataReceived):
                body += event.data
            if isinstance(event,StreamEnded):
                done = True
        conn.sendall(h.data_to_send())
    assert status == expected and (status != 200 or body == b"data: [DONE]\n\n")
    print("Native H2 canary",status, file=sys.stderr)
conn.close()
'
