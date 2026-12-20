#!/usr/bin/env bash
# Send requests through the image's own Envoy and record what an upstream receives.
#
# Each rendered variant has its provider clusters pointed at local recorders.
# Direct Anthropic keeps its unix socket and reaches a local TLS stub through
# the real forwarder. The check fails when an upstream receives a header
# outside the forwarded set, misses a header a provider needs, or receives a
# request whose path should have been refused.
#
#   scripts/check-envoy-upstream-headers.sh                  # uses target/release/gmcli
#   GMCLI_BIN=path/to/gmcli scripts/check-envoy-upstream-headers.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GMCLI_BIN="${GMCLI_BIN:-${ROOT}/target/release/gmcli}"

die() {
  echo "error: $*" >&2
  exit 1
}

[[ -x "${GMCLI_BIN}" ]] || die "gmcli not found at ${GMCLI_BIN}; build it or set GMCLI_BIN"
GMCLI_BIN="$(realpath "${GMCLI_BIN}")"

ENVOY_IMAGE="$(awk '$1 == "FROM" && $2 ~ /^envoyproxy\/envoy:/ { print $2 }' "${ROOT}/image/Dockerfile")"
[[ -n "${ENVOY_IMAGE}" ]] || die "no envoyproxy/envoy FROM line in image/Dockerfile"
FORWARDER_GO_IMAGE="$(awk '$1 == "FROM" && $3 == "AS" && $4 == "forwarder" { print $2; exit }' "${ROOT}/image/Dockerfile")"
[[ -n "${FORWARDER_GO_IMAGE}" ]] || die "no pinned forwarder build image in image/Dockerfile"
FORWARDER_GO_VERSION="$(awk -F '"' '/go env GOVERSION/ { print $4; exit }' "${ROOT}/image/Dockerfile")"
[[ -n "${FORWARDER_GO_VERSION}" ]] || die "no forwarder Go version check in image/Dockerfile"

WORK="$(mktemp -d)"
CONTAINER="gm-upstream-headers-$$"
UPSTREAM_PID=""
cleanup() {
  docker rm -f "${CONTAINER}" >/dev/null 2>&1 || true
  [[ -z "${UPSTREAM_PID}" ]] || kill "${UPSTREAM_PID}" 2>/dev/null || true
  rm -r "${WORK}"
}
trap cleanup EXIT
mkdir "${WORK}/ratls"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj "/CN=upstream-headers" \
  -keyout "${WORK}/ratls/key.pem" -out "${WORK}/ratls/cert.pem" 2>/dev/null
chmod 644 "${WORK}/ratls/key.pem"

# Build both test binaries with the exact Go image and production build flags.
docker run --rm \
  -v "${ROOT}/image/anthropic-forwarder:/src:ro" \
  -v "${ROOT}/scripts/testdata:/testdata:ro" \
  -v "${WORK}:/out" \
  -w /src \
  -e GOTOOLCHAIN=local -e CGO_ENABLED=0 \
  "${FORWARDER_GO_IMAGE}" sh -ec '
    test "$(go env GOVERSION)" = "$1"
    go build -trimpath -ldflags "-s -w -buildid=" -o /out/gm-anthropic-forwarder .
    go build -trimpath -o /out/anthropic-upstream-stub /testdata/anthropic-upstream-stub.go
  ' go-build "${FORWARDER_GO_VERSION}"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj "/CN=upstream-test-root" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout "${WORK}/upstream-ca.key" -out "${WORK}/upstream-ca.pem" 2>/dev/null
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj "/CN=api.anthropic.com" \
  -keyout "${WORK}/upstream-server.key" -out "${WORK}/upstream-server.csr" 2>/dev/null
printf 'subjectAltName=DNS:api.anthropic.com\nextendedKeyUsage=serverAuth\n' >"${WORK}/upstream-server.ext"
openssl x509 -req -in "${WORK}/upstream-server.csr" \
  -CA "${WORK}/upstream-ca.pem" -CAkey "${WORK}/upstream-ca.key" -CAcreateserial \
  -days 1 -extfile "${WORK}/upstream-server.ext" \
  -out "${WORK}/upstream-server.pem" 2>/dev/null
chmod 644 "${WORK}/upstream-ca.pem" "${WORK}/upstream-server.key" "${WORK}/upstream-server.pem"

SECRET=check-node-secret-0001

python3 -I - "${WORK}" <<'PY' &
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

work = sys.argv[1]
log = open(f"{work}/upstream.jsonl", "a")

class Recorder(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def record(self):
        length = int(self.headers.get("content-length") or 0)
        self.rfile.read(length)
        headers = [[name.lower(), value] for name, value in self.headers.items()]
        log.write(json.dumps({"path": self.path, "headers": headers}) + "\n")
        log.flush()
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = record

    def log_message(self, *args):
        pass

server = ThreadingHTTPServer(("0.0.0.0", 0), Recorder)
with open(f"{work}/upstream.port.tmp", "w") as port:
    port.write(str(server.server_port))
import os
os.rename(f"{work}/upstream.port.tmp", f"{work}/upstream.port")
server.serve_forever()
PY
UPSTREAM_PID=$!
for _ in $(seq 50); do
  [[ -s "${WORK}/upstream.port" ]] && break
  sleep 0.1
done
[[ -s "${WORK}/upstream.port" ]] || die "recording upstream did not start"
UPSTREAM_PORT="$(cat "${WORK}/upstream.port")"

# render <name> <VAR=value>...: render a variant, point its provider clusters
# at the recording upstream, and print each provider's first key slot.
render() {
  local name="$1"
  shift
  env -i PATH="${PATH}" \
    GM_START_RENDER_ONLY=1 \
    GMCLI_BIN="${GMCLI_BIN}" \
    GM_ENVOY_TEMPLATE_DIR="${ROOT}/image/envoy" \
    GM_RENDERED_CONFIG="${WORK}/${name}.rendered.json" \
    GM_NETWORK=testnet GM_NODE_SECRET="${SECRET}" \
    "$@" \
    bash "${ROOT}/image/start.sh" >"${WORK}/${name}.render.log" 2>&1 || {
    cat "${WORK}/${name}.render.log" >&2
    die "start.sh failed to render the ${name} variant"
  }
  python3 -I - "${WORK}/${name}.rendered.json" "${WORK}/${name}.json" "${UPSTREAM_PORT}" \
    >"${WORK}/${name}.slots" <<'PY'
import json, re, sys

config = json.load(open(sys.argv[1]))
for cluster in config["static_resources"]["clusters"]:
    address = cluster["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]["address"]
    if cluster["name"] == "anthropic" and "pipe" in address:
        continue
    if address.get("socket_address", {}).get("address") in ("127.0.0.1", "localhost"):
        continue
    address.clear()
    address["socket_address"] = {"address": "host.docker.internal", "port_value": int(sys.argv[3])}
    cluster["type"] = "STRICT_DNS"
    cluster["dns_lookup_family"] = "V4_ONLY"
    cluster.pop("transport_socket", None)
    cluster.pop("typed_extension_protocol_options", None)
json.dump(config, open(sys.argv[2], "w"))
lua = json.dumps(config)
for provider, slot in re.findall(r'\\"([a-z]+)\\"\] = \{[^}]*?slots = \{\[\\"([A-Z0-9]+)\\"', lua):
    print(provider, slot)
PY
}

# serve <name> <VAR=value>...: run the variant's Envoy with the given keys.
serve() {
  local name="$1"
  shift
  local env_args=()
  for pair in "$@"; do env_args+=(-e "${pair}"); done
  docker rm -f "${CONTAINER}" >/dev/null 2>&1 || true
  docker run -d --name "${CONTAINER}" --add-host host.docker.internal:host-gateway \
    -p 127.0.0.1::8080 "${env_args[@]}" \
    -v "${WORK}/ratls:/tmp/gm-ratls:ro" -v "${WORK}/${name}.json:/etc/envoy/envoy.json:ro" \
    "${ENVOY_IMAGE}" envoy -c /etc/envoy/envoy.json --log-level warn >/dev/null
  ENVOY_URL="https://$(docker port "${CONTAINER}" 8080/tcp | head -n1)"
  for _ in $(seq 50); do
    curl -sk --max-time 2 -o /dev/null "${ENVOY_URL}/attestation/info" && return
    sleep 0.2
  done
  docker logs "${CONTAINER}" >&2
  die "Envoy did not start for the ${name} variant"
}

serve_direct() {
  local name=direct
  local env_args=()
  local pair
  for pair in "$@"; do env_args+=(-e "${pair}"); done
  docker rm -f "${CONTAINER}" >/dev/null 2>&1 || true
  docker run -d --name "${CONTAINER}" --user 0:0 \
    --add-host host.docker.internal:host-gateway \
    --add-host api.anthropic.com:127.0.0.1 \
    -p 127.0.0.1::8080 "${env_args[@]}" \
    -v "${WORK}:/test" \
    -v "${WORK}/gm-anthropic-forwarder:/tmp/gm-anthropic-forwarder:ro" \
    -v "${WORK}/anthropic-upstream-stub:/tmp/anthropic-upstream-stub:ro" \
    -v "${WORK}/upstream-ca.pem:/tmp/upstream-ca.pem:ro" \
    -v "${WORK}/upstream-server.pem:/tmp/upstream-server.pem:ro" \
    -v "${WORK}/upstream-server.key:/tmp/upstream-server.key:ro" \
    -v "${WORK}/ratls:/tmp/gm-ratls:ro" \
    -v "${WORK}/${name}.json:/etc/envoy/envoy.json:ro" \
    --entrypoint /bin/sh "${ENVOY_IMAGE}" -c '
      set -eu
      socket=/var/lib/gm-miner/anthropic-forwarder/forwarder.sock
      mkdir -p -m 0700 /var/lib/gm-miner/anthropic-forwarder
      /tmp/anthropic-upstream-stub -dir /test -cert /tmp/upstream-server.pem -key /tmp/upstream-server.key &
      stub_pid=$!
      for _ in $(seq 50); do
        [ -s /test/upstream-ready ] && break
        kill -0 "$stub_pid" 2>/dev/null || exit 1
        sleep 0.1
      done
      [ -s /test/upstream-ready ] || exit 1
      # As in gmcli start-env, exclude Docker proxy settings so the
      # forwarder resolves api.anthropic.com inside this container.
      env -i SSL_CERT_FILE=/tmp/upstream-ca.pem /tmp/gm-anthropic-forwarder &
      forwarder_pid=$!
      echo "$forwarder_pid" >/tmp/forwarder.pid
      for _ in $(seq 50); do
        [ -S "$socket" ] && break
        kill -0 "$forwarder_pid" 2>/dev/null || exit 1
        sleep 0.1
      done
      [ -S "$socket" ] || exit 1
      if grep -zqE '^[A-Za-z_][A-Za-z0-9_]*_API_KEY=' "/proc/$forwarder_pid/environ"; then
        echo "forwarder inherited a provider key" >&2
        exit 1
      fi
      exec envoy -c /etc/envoy/envoy.json --log-level warn
    ' >/dev/null
  ENVOY_URL="https://$(docker port "${CONTAINER}" 8080/tcp | head -n1)"
  for _ in $(seq 50); do
    curl -sk --max-time 2 -o /dev/null "${ENVOY_URL}/attestation/info" && return
    sleep 0.2
  done
  docker logs "${CONTAINER}" >&2
  die "Envoy with the direct forwarder did not start"
}

wait_for_marker() {
  local marker="$1"
  local message="$2"
  for _ in $(seq 120); do
    [[ -e "${marker}" ]] && return
    sleep 0.05
  done
  die "${message}"
}

# send <variant> <provider> <path> <expected status>: one request per HTTP
# version, carrying the headers providers need alongside ones they must not get.
send() {
  local variant="$1" provider="$2" path="$3" expected="$4" slot proto code
  slot="$(awk -v p="${provider}" '$1 == p { print $2; exit }' "${WORK}/${variant}.slots")"
  [[ -n "${slot}" ]] || die "${variant}: no key slot rendered for ${provider}"
  for proto in --http1.1 --http2; do
    code="$(curl -sk --max-time 10 --path-as-is "${proto}" -o /dev/null -w '%{http_code}' -X POST \
      "${ENVOY_URL}${path}" \
      -H "x-gm-provider: ${provider}" -H "x-gm-node-key: ${SECRET}" \
      -H "x-gm-upstream-slot: ${slot}" -H 'x-gm-request-id: request-1' \
      -H 'content-type: application/json' -H 'anthropic-version: 2023-06-01' \
      -H 'anthropic-beta: beta-one' -H 'anthropic-beta: beta-two' \
      -H 'traceparent: 00-00000000000000000000000000000001-0000000000000001-00' \
      -H 'cookie: session=1' -H 'openai-organization: org-1' \
      -H 'x-forwarded-for: 192.0.2.1' -H 'x-request-id: caller' \
      -H 'x-envoy-original-path: /other' -d '{}')"
    if [[ "${code}" != "${expected}" ]]; then
      docker logs "${CONTAINER}" >&2 || true
      die "${variant}: ${provider} ${path} ${proto} answered ${code}, expected ${expected}"
    fi
  done
}

send_connection_nominated() {
  local slot code
  slot="$(awk '$1 == "anthropic" { print $2; exit }' "${WORK}/direct.slots")"
  [[ -n "${slot}" ]] || die "direct: no Anthropic key slot rendered"
  code="$(curl -sk --max-time 10 --path-as-is --http1.1 -o /dev/null -w '%{http_code}' -X POST \
    "${ENVOY_URL}/v1/messages?connection-nominated=true" \
    -H "x-gm-provider: anthropic" -H "x-gm-node-key: ${SECRET}" \
    -H "x-gm-upstream-slot: ${slot}" -H 'x-gm-request-id: request-connection' \
    -H 'content-type: application/json' -H 'anthropic-version: 2023-06-01' \
    -H 'anthropic-beta: beta-one' -H 'anthropic-beta: beta-two' \
    -H 'traceparent: 00-00000000000000000000000000000001-0000000000000001-00' \
    -H 'Connection: traceparent, anthropic-beta' -d '{}')"
  if [[ "${code}" != "200" ]]; then
    docker logs "${CONTAINER}" >&2 || true
    die "direct: connection-nominated request answered ${code}, expected 200"
  fi
}

exercise_anthropic_streams() {
  local slot
  slot="$(awk '$1 == "anthropic" { print $2; exit }' "${WORK}/direct.slots")"
  [[ -n "${slot}" ]] || die "direct: no Anthropic key slot rendered"
  python3 -I - "${ENVOY_URL}" "${SECRET}" "${slot}" "${WORK}" <<'PY'
import http.client, json, pathlib, ssl, sys, time
from urllib.parse import urlsplit

url = urlsplit(sys.argv[1])
secret, slot, work = sys.argv[2], sys.argv[3], pathlib.Path(sys.argv[4])
trace = "00-00000000000000000000000000000001-0000000000000001-00"

def start(case):
    connection = http.client.HTTPSConnection(
        url.hostname, url.port, timeout=8, context=ssl._create_unverified_context()
    )
    connection.putrequest("POST", "/v1/messages")
    for name, value in [
        ("x-gm-provider", "anthropic"),
        ("x-gm-node-key", secret),
        ("x-gm-upstream-slot", slot),
        ("x-gm-request-id", "stream-test"),
        ("content-type", "application/json"),
        ("anthropic-version", "2023-06-01"),
        ("anthropic-beta", "beta-one"),
        ("anthropic-beta", "beta-two"),
        ("traceparent", trace),
    ]:
        connection.putheader(name, value)
    body = json.dumps({"stream": True, "case": case}).encode()
    connection.putheader("content-length", str(len(body)))
    connection.endheaders(body)
    response = connection.getresponse()
    if response.status != 200:
        raise SystemExit(f"{case}: Envoy answered {response.status}")
    return connection, response

def read_event(response):
    lines = []
    while True:
        line = response.readline()
        if not line:
            markers = sorted(path.name for path in work.iterdir())
            raise SystemExit(f"stream ended before the expected event; markers: {markers}")
        lines.append(line)
        if line.strip() == b"":
            return lines

connection, response = start("flush")
first = read_event(response)
if not first or first[0] != b"event: first\n":
    raise SystemExit(f"unexpected first event: {first}")
client_first_ns = time.time_ns()
(work / "flush-client-first").write_text(f"{client_first_ns}\n")
second = read_event(response)
if not second or second[0] != b"event: second\n":
    raise SystemExit(f"unexpected second event: {second}")
connection.close()

connection, response = start("disconnect")
first = read_event(response)
if not first or first[0] != b"event: first\n":
    raise SystemExit(f"unexpected disconnect event: {first}")
client_disconnect_ns = time.time_ns()
(work / "disconnect-client-first").write_text(f"{client_disconnect_ns}\n")
connection.close()

print(f"client received first SSE events at {client_first_ns} and {client_disconnect_ns}")
PY

  wait_for_marker "${WORK}/flush-second" "stub did not send the second SSE event"
  [[ ! -e "${WORK}/flush-timeout" ]] || die "client did not receive the first SSE event before the stub timeout"
  [[ -s "${WORK}/flush-client-first" ]] || die "client did not timestamp the first SSE event"

  wait_for_marker "${WORK}/disconnect-cancelled" "stub did not observe upstream cancellation"
  [[ ! -e "${WORK}/disconnect-end" ]] || die "stub reached the end after the client disconnected"
}

render direct OPENAI_API_KEY=o ZAI_API_KEY=z ANTHROPIC_API_KEY=a DEEPINFRA_API_KEY=d
serve_direct OPENAI_API_KEY=o GM_OPENAI_KEY_SLOT_1=o ZAI_API_KEY=z GM_ZAI_KEY_SLOT_1=z \
  ANTHROPIC_API_KEY=a GM_ANTHROPIC_KEY_SLOT_1=a DEEPINFRA_API_KEY=d GM_DEEPINFRA_KEY_SLOT_1=d
send direct openai /v1/responses 200
send direct zai /v1/chat/completions 200
send direct anthropic /v1/messages 200
send_connection_nominated
exercise_anthropic_streams
send direct anthropic /v1//refused 400

# Keep the TLS stub running. Loss of the socket must affect only Anthropic.
docker exec "${CONTAINER}" sh -ec '
  kill -TERM "$(cat /tmp/forwarder.pid)"
  for _ in $(seq 50); do
    [ -S /var/lib/gm-miner/anthropic-forwarder/forwarder.sock ] || exit 0
    sleep 0.1
  done
  exit 1
'
send direct anthropic /v1/messages 503
send direct deepinfra /v1/inference/black-forest-labs/FLUX.1-dev 200
send direct zai /v1/../../refused 400
send direct deepinfra /v1/./inference/refused 400
send direct deepinfra /v1/inference%2frefused 400

render clouds OPENAI_UPSTREAM=azure \
  AZURE_OPENAI_ENDPOINT=https://gm-resource.openai.azure.com/ AZURE_OPENAI_API_KEY=az \
  ANTHROPIC_UPSTREAM=foundry \
  AZURE_FOUNDRY_ENDPOINT=https://gm-resource.services.ai.azure.com/ AZURE_FOUNDRY_API_KEY=f
serve clouds AZURE_OPENAI_API_KEY=az GM_OPENAI_KEY_SLOT_1=az \
  AZURE_FOUNDRY_API_KEY=f GM_ANTHROPIC_KEY_SLOT_1=f
send clouds openai /v1/chat/completions 200
send clouds anthropic /v1/messages 200

python3 -I - "${WORK}/upstream.jsonl" "${WORK}/anthropic-requests.jsonl" <<'PY'
import json, sys
from operator import itemgetter

# Each successful send was issued over h1 and h2. Append the TLS records last.
expected = [
    ("/v1/responses", "api.openai.com", "authorization", "Bearer o"),
    ("/api/paas/v4/chat/completions", "api.z.ai", "authorization", "Bearer z"),
    ("/v1/inference/black-forest-labs/FLUX.1-dev", "api.deepinfra.com", "authorization",
     "Bearer d"),
    ("/openai/v1/chat/completions", "gm-resource.openai.azure.com", "api-key", "az"),
    ("/anthropic/v1/messages", "gm-resource.services.ai.azure.com", "x-api-key", "f"),
    ("/v1/messages", "api.anthropic.com", "x-api-key", "a"),
]
forwarded = [
    ("accept", "*/*"),
    ("anthropic-beta", "beta-one"),
    ("anthropic-beta", "beta-two"),
    ("anthropic-version", "2023-06-01"),
    ("content-length", "2"),
    ("content-type", "application/json"),
    ("traceparent", "00-00000000000000000000000000000001-0000000000000001-00"),
]
records = [json.loads(line) for line in open(sys.argv[1])]
direct = [json.loads(line) for line in open(sys.argv[2])]
failures = []
nominated_path = "/v1/messages?connection-nominated=true"
nominated = [record for record in direct if record["path"] == nominated_path]
if len(nominated) != 1:
    failures.append(f"expected one connection-nominated Anthropic request, recorded {len(nominated)}")
else:
    headers = nominated[0]["headers"]
    for name in ("connection", "traceparent", "anthropic-beta"):
        if name in headers:
            failures.append(f"connection-nominated {name} reached the Anthropic upstream: {headers[name]}")
direct = [record for record in direct if record["path"] != nominated_path]
if len(direct) != 2:
    failures.append(f"expected two standard direct Anthropic requests, recorded {len(direct)}")
for record in direct:
    record["headers"] = [("host", record["host"])] + [
        (name, value) for name, values in record["headers"].items() for value in values
    ]
records.extend(direct)
if len(records) != 2 * len(expected):
    failures.append(f"expected {2 * len(expected)} upstream requests, recorded {len(records)}")
for index, record in enumerate(records[: 2 * len(expected)]):
    path, host, credential, key = expected[index // 2]
    # Ignore cross-header order, but keep repeated values in wire order.
    headers = sorted(
        [(name, value) for name, value in record["headers"] if name != "user-agent"],
        key=itemgetter(0),
    )
    want = forwarded + [("host", host), (credential, key)]
    if host == "api.anthropic.com":
        # DefaultTransport requests gzip when curl sent no Accept-Encoding.
        want.append(("accept-encoding", "gzip"))
    want.sort(key=itemgetter(0))
    agents = [value for name, value in record["headers"] if name == "user-agent"]
    if record["path"] != path:
        failures.append(f"request {index}: reached {record['path']}, expected {path}")
    if headers != want:
        failures.append(f"{record['path']}: received {headers}, expected {want}")
    if len(agents) != 1 or not agents[0].startswith("curl/"):
        failures.append(f"{record['path']}: user-agent {agents}")
if failures:
    sys.exit("\n".join(failures))
print(f"ok: {len(records)} upstream requests carried exactly the forwarded headers")
PY
