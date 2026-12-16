#!/usr/bin/env bash
# Send requests through the image's own Envoy and record what an upstream receives.
#
# Each rendered variant has its provider clusters pointed at a local plaintext
# server that logs every request's path and headers. The check fails when an
# upstream receives a header outside the forwarded set, misses a header a
# provider needs, or receives a request whose path should have been refused.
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
        # A retryable failure makes a replay visible in the request count.
        self.send_response(503 if self.path.startswith("/v1/openai/images/") else 200)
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
    address = cluster["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"][
        "address"]["socket_address"]
    if address["address"] in ("127.0.0.1", "localhost"):
        continue
    address["address"] = "host.docker.internal"
    address["port_value"] = int(sys.argv[3])
    cluster["type"] = "STRICT_DNS"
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
    curl -sk -o /dev/null "${ENVOY_URL}/attestation/info" && return
    sleep 0.2
  done
  docker logs "${CONTAINER}" >&2
  die "Envoy did not start for the ${name} variant"
}

# send <variant> <provider> <path> <expected status>: one request per HTTP
# version, carrying the headers providers need alongside ones they must not get.
send() {
  local variant="$1" provider="$2" path="$3" expected="$4" slot proto code
  slot="$(awk -v p="${provider}" '$1 == p { print $2; exit }' "${WORK}/${variant}.slots")"
  [[ -n "${slot}" ]] || die "${variant}: no key slot rendered for ${provider}"
  for proto in --http1.1 --http2; do
    code="$(curl -sk --path-as-is "${proto}" -o /dev/null -w '%{http_code}' -X POST \
      "${ENVOY_URL}${path}" \
      -H "x-gm-provider: ${provider}" -H "x-gm-node-key: ${SECRET}" \
      -H "x-gm-upstream-slot: ${slot}" -H 'x-gm-request-id: request-1' \
      -H 'content-type: application/json' -H 'anthropic-version: 2023-06-01' \
      -H 'anthropic-beta: beta-one' -H 'anthropic-beta: beta-two' \
      -H 'traceparent: 00-00000000000000000000000000000001-0000000000000001-00' \
      -H 'cookie: session=1' -H 'openai-organization: org-1' \
      -H 'x-forwarded-for: 192.0.2.1' -H 'x-request-id: caller' \
      -H 'x-envoy-retry-on: 5xx' -H 'x-envoy-max-retries: 3' \
      -H 'x-envoy-original-path: /other' -d '{}')"
    [[ "${code}" == "${expected}" ]] ||
      die "${variant}: ${provider} ${path} ${proto} answered ${code}, expected ${expected}"
  done
}

render direct OPENAI_API_KEY=o ZAI_API_KEY=z ANTHROPIC_API_KEY=a DEEPINFRA_API_KEY=d
serve direct OPENAI_API_KEY=o GM_OPENAI_KEY_SLOT_1=o ZAI_API_KEY=z GM_ZAI_KEY_SLOT_1=z \
  ANTHROPIC_API_KEY=a GM_ANTHROPIC_KEY_SLOT_1=a DEEPINFRA_API_KEY=d GM_DEEPINFRA_KEY_SLOT_1=d
send direct openai /v1/responses 200
send direct zai /v1/chat/completions 200
send direct anthropic /v1/messages 200
send direct deepinfra /v1/inference/black-forest-labs/FLUX.1-dev 200
send direct deepinfra /v1/images/generations 503
send direct deepinfra '/v1/images/generations?client=a%20b' 503
send direct deepinfra '/v1/images/generations/?client=test' 503
# A child path keeps its suffix and the catch-all's one retry on 503.
send direct deepinfra /v1/images/generations/extra 503
send direct openai /v1/images/generations 200
send direct zai /v1/../../refused 400
send direct deepinfra /v1/./inference/refused 400
send direct anthropic /v1//refused 400
send direct deepinfra /v1/inference%2frefused 400

render clouds OPENAI_UPSTREAM=azure \
  AZURE_OPENAI_ENDPOINT=https://gm-resource.openai.azure.com/ AZURE_OPENAI_API_KEY=az \
  ANTHROPIC_UPSTREAM=foundry \
  AZURE_FOUNDRY_ENDPOINT=https://gm-resource.services.ai.azure.com/ AZURE_FOUNDRY_API_KEY=f
serve clouds AZURE_OPENAI_API_KEY=az GM_OPENAI_KEY_SLOT_1=az \
  AZURE_FOUNDRY_API_KEY=f GM_ANTHROPIC_KEY_SLOT_1=f
send clouds openai /v1/chat/completions 200
send clouds anthropic /v1/messages 200

python3 -I - "${WORK}/upstream.jsonl" <<'PY'
import json, sys

# Each row accounts for two upstream dispatches (h1 and h2).
expected = [
    ("/v1/responses", "api.openai.com", "authorization", "Bearer o"),
    ("/api/paas/v4/chat/completions", "api.z.ai", "authorization", "Bearer z"),
    ("/v1/messages", "api.anthropic.com", "x-api-key", "a"),
    ("/v1/inference/black-forest-labs/FLUX.1-dev", "api.deepinfra.com", "authorization",
     "Bearer d"),
    ("/v1/openai/images/generations", "api.deepinfra.com", "authorization", "Bearer d"),
    ("/v1/openai/images/generations?client=a%20b", "api.deepinfra.com", "authorization", "Bearer d"),
    ("/v1/openai/images/generations?client=test", "api.deepinfra.com", "authorization", "Bearer d"),
    # Each request to the child path makes two attempts.
    ("/v1/openai/images/generations/extra", "api.deepinfra.com", "authorization", "Bearer d"),
    ("/v1/openai/images/generations/extra", "api.deepinfra.com", "authorization", "Bearer d"),
    ("/v1/images/generations", "api.openai.com", "authorization", "Bearer o"),
    ("/openai/v1/chat/completions", "gm-resource.openai.azure.com", "api-key", "az"),
    ("/anthropic/v1/messages", "gm-resource.services.ai.azure.com", "x-api-key", "f"),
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
failures = []
if len(records) != 2 * len(expected):
    failures.append(f"expected {2 * len(expected)} upstream requests, recorded {len(records)}")
for index, record in enumerate(records[: 2 * len(expected)]):
    path, host, credential, key = expected[index // 2]
    headers = sorted((name, value) for name, value in record["headers"] if name != "user-agent")
    want = sorted(forwarded + [("host", host), (credential, key)])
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
