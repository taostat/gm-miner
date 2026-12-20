#!/usr/bin/env bash
# Load every rendered Envoy config variant into the image's own Envoy.
#
# The render tests parse start.sh's output as YAML and assert on its shape, but
# nothing else hands it to Envoy before a CVM boots. A misspelt field, a wrong
# `@type`, or a Lua syntax error passes those tests and only fails at container
# start. `envoy --mode validate` builds the full server config (listeners, TLS
# contexts, Lua filters, clusters) without binding ports or resolving DNS.
#
# The Envoy image is read from image/Dockerfile's runtime stage, so this checks
# against exactly the pinned digest the miner ships.
#
#   scripts/validate-envoy.sh                  # uses target/release/gmcli
#   GMCLI_BIN=path/to/gmcli scripts/validate-envoy.sh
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
trap 'rm -r "${WORK}"' EXIT
mkdir "${WORK}/configs" "${WORK}/ratls"

# The ingress listener loads /tmp/gm-ratls/{cert,key}.pem, which gm-miner-ratls
# mints from the dstack guest agent at container start. Validation only needs
# a loadable P-256 pair at that path.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj "/CN=validate-envoy" \
  -keyout "${WORK}/ratls/key.pem" -out "${WORK}/ratls/cert.pem" 2>/dev/null

SECRET=validate-node-secret-0001

render() {
  local name="$1"
  shift
  env -i PATH="${PATH}" \
    GM_START_RENDER_ONLY=1 \
    GMCLI_BIN="${GMCLI_BIN}" \
    GM_ENVOY_TEMPLATE_DIR="${ROOT}/image/envoy" \
    GM_RENDERED_CONFIG="${WORK}/configs/${name}.yaml" \
    "$@" \
    bash "${ROOT}/image/start.sh" >"${WORK}/${name}.render.log" 2>&1 || {
    cat "${WORK}/${name}.render.log" >&2
    die "start.sh failed to render the ${name} variant"
  }
}

# One variant per sentinel-block combination start.sh can produce.
render direct-all GM_NETWORK=testnet GM_NODE_SECRET="${SECRET}" \
  ANTHROPIC_API_KEY=a OPENAI_API_KEY="o1;o2" GOOGLE_API_KEY=g CHUTES_API_KEY=c \
  ZAI_API_KEY=z MOONSHOT_API_KEY=m DEEPINFRA_API_KEY=d KUBETEE_API_KEY=k \
  ENGY_API_KEY=e MOONMATH_API_KEY=mm NEAR_API_KEY=n
render chutes-slots GM_NETWORK=testnet GM_NODE_SECRET="${SECRET}" CHUTES_API_KEY="c1;c2"
render chutes-runtime GM_NETWORK=testnet CHUTES_API_KEY=c
render kubetee-runtime GM_NETWORK=testnet KUBETEE_API_KEY=k
render mainnet GM_NETWORK=mainnet GM_NODE_SECRET="${SECRET}" ANTHROPIC_API_KEY=a
render no-node-secret GM_NETWORK=testnet OPENAI_API_KEY=o
render azure-clouds GM_NETWORK=testnet GM_NODE_SECRET="${SECRET}" \
  ANTHROPIC_UPSTREAM=foundry \
  AZURE_FOUNDRY_ENDPOINT=https://gm-resource.services.ai.azure.com/ \
  AZURE_FOUNDRY_API_KEY=f \
  OPENAI_UPSTREAM=azure \
  AZURE_OPENAI_ENDPOINT=https://gm-resource.openai.azure.com/ \
  AZURE_OPENAI_API_KEY=az
render bedrock-mantle GM_NETWORK=testnet GM_NODE_SECRET="${SECRET}" \
  ANTHROPIC_UPSTREAM=bedrock BEDROCK_REGION=us-east-1 BEDROCK_API_KEY=b
render bedrock-runtime GM_NETWORK=testnet GM_NODE_SECRET="${SECRET}" \
  ANTHROPIC_UPSTREAM=bedrock \
  BEDROCK_RUNTIME_ACCESS_KEY_ID=AKIAEXAMPLE BEDROCK_RUNTIME_SECRET_ACCESS_KEY=r
render bedrock GM_NETWORK=testnet GM_NODE_SECRET="${SECRET}" \
  ANTHROPIC_UPSTREAM=bedrock BEDROCK_REGION=us-east-1 BEDROCK_API_KEY=b \
  BEDROCK_RUNTIME_ACCESS_KEY_ID=AKIAEXAMPLE BEDROCK_RUNTIME_SECRET_ACCESS_KEY=r

python3 - "${WORK}/configs/kubetee-runtime.yaml" "${WORK}/configs/direct-all.yaml" <<'PY'
import json
import sys

def provider_config(path):
    with open(path, encoding="utf-8") as config_file:
        config = json.load(config_file)
    host = config["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0][
        "typed_config"
    ]["route_config"]["virtual_hosts"][0]
    return host, config["static_resources"]["clusters"]

def provider(route):
    for header in route.get("match", {}).get("headers", []):
        if header.get("name") == "x-gm-provider":
            return header.get("string_match", {}).get("exact")
    return None

def route_for(items, name, path_key, path):
    for item in items:
        if provider(item) == name and item.get("match", {}).get(path_key) == path:
            return item
    raise AssertionError(f"missing {name} route with {path_key} {path}")

def check_kubetee(host, clusters):
    routes = [item for item in host["routes"] if provider(item) == "kubetee"]
    chat = route_for(routes, "kubetee", "path", "/v1/chat/completions")
    models = route_for(routes, "kubetee", "path", "/v1/models")
    media = [
        route_for(routes, "kubetee", "path", "/v1/images/generations"),
        route_for(routes, "kubetee", "path", "/v1/videos"),
        route_for(routes, "kubetee", "prefix", "/v1/videos/"),
    ]
    unsupported = route_for(routes, "kubetee", "prefix", "/")
    forwarded = [chat, models, *media]
    assert len(routes) == len(forwarded) + 1 and routes[-1] == unsupported
    assert unsupported["direct_response"]["status"] == 400
    assert all(cluster["name"] != "kubetee" for cluster in clusters)
    assert "x-gm-session-id" not in chat["request_headers_to_remove"]
    for item in [models, *media]:
        assert "x-gm-session-id" in item["request_headers_to_remove"]
    for item in forwarded:
        assert item["route"]["cluster"] == "kubetee_verify_proxy"
        for policy in ("retry_policy", "retry_policy_typed_config", "hedge_policy"):
            assert policy not in host and policy not in item["route"], policy

def check_anthropic_direct(host, clusters):
    route = route_for(host["routes"], "anthropic", "prefix", "/")
    assert route["route"]["cluster"] == "anthropic"
    assert route["route"]["host_rewrite_literal"] == "api.anthropic.com"
    assert route["route"]["timeout"] == "1800s"
    assert route["route"]["retry_policy"]["num_retries"] == 1
    upstream = next(cluster for cluster in clusters if cluster["name"] == "anthropic")
    assert upstream["type"] == "STATIC"
    assert "transport_socket" not in upstream
    address = upstream["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]["address"]
    assert address["pipe"]["path"] == "/var/lib/gm-miner/anthropic-forwarder/forwarder.sock"
    protocols = upstream["typed_extension_protocol_options"][
        "envoy.extensions.upstreams.http.v3.HttpProtocolOptions"
    ]
    assert protocols["explicit_http_config"] == {"http_protocol_options": {}}
    assert protocols["common_http_protocol_options"]["idle_timeout"] == "60s"

check_kubetee(*provider_config(sys.argv[1]))
direct, clusters = provider_config(sys.argv[2])
check_kubetee(direct, clusters)
check_anthropic_direct(direct, clusters)
openai = route_for(direct["routes"], "openai", "prefix", "/")
assert "x-gm-session-id" in openai["request_headers_to_remove"]
print("ok: session header survives only on the KubeTEE chat route")
print("ok: KubeTEE media routes use only the verifier without retries")
PY

# The rendered files are 0600 under a 0700 temp dir; ENVOY_UID=0 stops the
# image entrypoint dropping to the unprivileged envoy user, which could not
# read them.
failed=0
for config in "${WORK}"/configs/*.yaml; do
  name="$(basename "${config}" .yaml)"
  if docker run --rm -e ENVOY_UID=0 \
    -v "${WORK}/configs:/configs:ro" \
    -v "${WORK}/ratls:/tmp/gm-ratls:ro" \
    "${ENVOY_IMAGE}" --mode validate -c "/configs/${name}.yaml" >"${WORK}/${name}.log" 2>&1; then
    echo "ok: ${name}"
  else
    echo "FAIL: ${name}" >&2
    cat "${WORK}/${name}.log" >&2
    failed=1
  fi
done
# Runtime checks of the Chutes and KubeTEE routes in the pinned Envoy image,
# with no verifier listening on 127.0.0.1:8083 or 127.0.0.1:8084.
# serve <config> <key env> <key> [Envoy args...] starts the named rendered config.
serve() {
  local config="$1" key_env="$2" key="$3" container
  shift 3
  container="$(docker run -d --rm -e ENVOY_UID=0 -e "${key_env}=${key}" \
    --add-host llm.chutes.ai:127.0.0.1 \
    -v "${WORK}/configs:/configs:ro" \
    -v "${WORK}/ratls:/tmp/gm-ratls:ro" \
    -p 127.0.0.1::8080 \
    "${ENVOY_IMAGE}" -c "/configs/${config}.yaml" "$@")"
  echo "${container}"
}

port_of() {
  docker port "$1" 8080/tcp | head -n 1 | sed 's/.*://'
}

# Prints "<status> <body>" for one request to the served config.
# PROVIDER names the x-gm-provider the request carries (default chutes).
request() {
  local port="$1" method="$2" path="$3"
  shift 3
  local body status
  body="$(mktemp)"
  status="$(curl -sk --max-time 5 -o "${body}" -X "${method}" -w '%{http_code}' \
    -H "x-gm-provider: ${PROVIDER:-chutes}" "$@" "https://127.0.0.1:${port}${path}" || true)"
  echo "${status:-000} $(tr '\n' ' ' <"${body}")"
  rm "${body}"
}

expect() {
  local label="$1" want_status="$2" want_body="$3" got="$4"
  if [[ "${got%% *}" == "${want_status}" && "${got}" == *"${want_body}"* ]]; then
    echo "ok: ${PROVIDER:-chutes}-runtime ${label}"
  else
    echo "FAIL: ${PROVIDER:-chutes}-runtime ${label}: got '${got}', expected ${want_status} with ${want_body}" >&2
    return 1
  fi
}

# Waits for the access-log line of the request tagged `id` and checks it
# contains every given `"field":value` fragment.
expect_log() {
  local container="$1" id="$2" line="" fragment
  shift 2
  for _ in $(seq 50); do
    line="$(docker logs "${container}" 2>/dev/null | grep -F "\"request_id\":\"${id}\"" | tail -n 1)"
    [[ -n "${line}" ]] && break
    sleep 0.2
  done
  for fragment in "$@"; do
    if [[ "${line}" != *"${fragment}"* ]]; then
      echo "FAIL: ${PROVIDER:-chutes}-runtime ${id}: access log lacks ${fragment}: '${line}'" >&2
      return 1
    fi
  done
  echo "ok: ${PROVIDER:-chutes}-runtime ${id} access log"
}

expect_kubetee_upstream_failure() {
  local label="$1" container="$2" port="$3" request_id="$4" ok=0
  shift 4
  expect "${label}" 502 "envoy_upstream_error" \
    "$(request "${port}" "$@" -H "x-gm-request-id: ${request_id}")" || ok=1
  expect_log "${container}" "${request_id}" \
    '"upstream_cluster":"kubetee_verify_proxy"' '"response_flags":"UF"' || ok=1
  return "${ok}"
}

# An unknown provider gets a local 501, so readiness never waits on an upstream.
await_listener() {
  local port="$1"
  for _ in $(seq 50); do
    [[ "$(PROVIDER=unconfigured request "${port}" GET /v1/models)" == 501* ]] && return 0
    sleep 0.2
  done
  echo "FAIL: listener on port ${port} did not become ready" >&2
  return 1
}

chutes_runtime() {
  local keyed empty port empty_port got ok=0 tee='x-gm-upstream-model: zai-org/GLM-5.2-TEE'
  keyed="$(serve chutes-runtime CHUTES_API_KEY c)"
  empty="$(serve chutes-runtime CHUTES_API_KEY '')"
  port="$(port_of "${keyed}")"
  empty_port="$(port_of "${empty}")"
  await_listener "${port}" || ok=1
  await_listener "${empty_port}" || ok=1
  expect "empty selector" 400 "empty Chutes source model" \
    "$(request "${port}" POST /v1/chat/completions -H 'x-gm-upstream-model;')" || ok=1
  expect "repeated selector" 400 "ambiguous Chutes source model" \
    "$(request "${port}" POST /v1/chat/completions -H "${tee}" \
      -H 'x-gm-upstream-model: zai-org/GLM-5.2')" || ok=1
  expect "comma-joined selector" 400 "ambiguous Chutes source model" \
    "$(request "${port}" POST /v1/chat/completions \
      -H 'x-gm-upstream-model: zai-org/GLM-5.2, zai-org/GLM-5.2-TEE')" || ok=1
  expect "unreachable verifier" 503 "gm_chutes_verifier_unavailable" \
    "$(request "${port}" POST /v1/chat/completions -H "${tee}" \
      -H 'x-gm-request-id: unreachable')" || ok=1
  expect_log "${keyed}" unreachable '"upstream_cluster":"chutes_verify_proxy"' \
    '"response_flags":"UF"' || ok=1
  expect "-TEE model list" 503 "gm_chutes_verifier_unavailable" \
    "$(request "${port}" GET /v1/models -H "${tee}" -H 'x-gm-request-id: tee-models')" || ok=1
  expect_log "${keyed}" tee-models '"upstream_cluster":"chutes_verify_proxy"' \
    '"response_flags":"UF"' || ok=1
  got="$(request "${empty_port}" POST /v1/chat/completions -H "${tee}" \
    -H 'x-gm-request-id: empty-key')"
  if [[ "${got}" == '503 {"error":"Chutes verifier unavailable"}' ]]; then
    echo "ok: chutes-runtime empty key"
  else
    echo "FAIL: chutes-runtime empty key: got '${got}'" >&2
    ok=1
  fi
  # Answered by the Lua guard: no upstream connection was attempted.
  expect_log "${empty}" empty-key '"response_code_details":"lua_response"' \
    '"response_flags":"-"' || ok=1
  docker stop "${keyed}" "${empty}" >/dev/null
  return "${ok}"
}
chutes_runtime || failed=1

kubetee_runtime() {
  local container port ok=0 target='x-gm-upstream-model: moonshotai/kimi-k3.1-pro-tee' \
    image='x-gm-upstream-model: minimaxai/minimax-h3-image-tee' \
    video='x-gm-upstream-model: minimaxai/minimax-h3-tee'
  container="$(serve kubetee-runtime KUBETEE_API_KEY k)"
  port="$(port_of "${container}")"
  await_listener "${port}" || ok=1
  expect "off-list selector" 400 "missing or unsupported KubeTEE source model" \
    "$(request "${port}" POST /v1/chat/completions -H 'x-gm-upstream-model: mistralai/mistral-large-4')" || ok=1
  expect "retired gateway name" 400 "missing or unsupported KubeTEE source model" \
    "$(request "${port}" POST /v1/chat/completions -H 'x-gm-upstream-model: z-ai/glm-5.3')" || ok=1
  expect "missing selector" 400 "missing or unsupported KubeTEE source model" \
    "$(request "${port}" POST /v1/chat/completions)" || ok=1
  expect_kubetee_upstream_failure "unreachable verifier" "${container}" "${port}" \
    kt-unreachable POST /v1/chat/completions -H "${target}" || ok=1
  expect "unsupported path" 400 "unsupported KubeTEE request path" \
    "$(request "${port}" POST /v1/completions -H "${target}")" || ok=1
  expect "image selector mismatch" 400 "missing or unsupported KubeTEE source model" \
    "$(request "${port}" POST /v1/images/generations -H "${target}")" || ok=1
  expect_kubetee_upstream_failure "image generation uses verifier" "${container}" "${port}" \
    kt-image-unreachable POST /v1/images/generations -H "${image}" || ok=1
  expect_kubetee_upstream_failure "video creation uses verifier" "${container}" "${port}" \
    kt-video-create-unreachable POST /v1/videos -H "${video}" \
    -F 'model=minimaxai/minimax-h3-tee' -F 'prompt=test' || ok=1
  expect_kubetee_upstream_failure "video status uses verifier" "${container}" "${port}" \
    kt-video-status-unreachable GET /v1/videos/video-id -H "${video}" || ok=1
  expect_kubetee_upstream_failure "video content uses verifier" "${container}" "${port}" \
    kt-video-content-unreachable GET /v1/videos/video-id/content -H "${video}" || ok=1
  docker stop "${container}" >/dev/null
  return "${ok}"
}
PROVIDER=kubetee kubetee_runtime || failed=1

# Both cases set UO. Only a full request pool should signal saturation.
overflow_runtime() {
  local container port ok=0
  container="$(serve chutes-runtime CHUTES_API_KEY test-key --config-yaml "
layered_runtime:
  layers:
  - name: overflow_test
    static_layer:
      circuit_breakers.chutes.default.max_pending_requests: 0
      upstream.maintenance_mode.chutes_verify_proxy: 100
")"
  port="$(port_of "${container}")"
  await_listener "${port}" || ok=1
  expect "circuit-breaker overflow" 429 '{"error":"miner saturated: concurrent request limit reached"}' \
    "$(request "${port}" POST /v1/chat/completions \
      -H 'x-gm-upstream-model: zai-org/GLM-5.2' -H 'x-gm-request-id: overflow')" || ok=1
  expect_log "${container}" overflow '"upstream_cluster":"chutes"' \
    '"response_flags":"UO"' || ok=1
  expect "cluster maintenance" 503 "maintenance mode" \
    "$(request "${port}" POST /v1/chat/completions \
      -H 'x-gm-upstream-model: zai-org/GLM-5.2-TEE' -H 'x-gm-request-id: maintenance')" || ok=1
  expect_log "${container}" maintenance '"response_code_details":"maintenance_mode"' \
    '"response_flags":"UO"' || ok=1
  docker stop "${container}" >/dev/null
  return "${ok}"
}
PROVIDER=chutes overflow_runtime || failed=1

# Counts what reaches a fake Gemini upstream that reads each request in full,
# records "<method> <path>", then resets the connection before any response
# byte. A POST must be dispatched exactly once; the GET proves the harness
# observes a retry when the route allows one.
gemini_runtime() {
  local upstream container port dispatches ok=0
  dispatches="${WORK}/gemini-dispatches.log"
  : >"${dispatches}"
  python3 - "${WORK}/gemini-upstream.port" "${dispatches}" <<'PY' &
import socket
import struct
import sys

port_file, log_file = sys.argv[1], sys.argv[2]
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("0.0.0.0", 0))
server.listen(16)
# Exit on its own if this script dies before stopping it.
server.settimeout(120)
with open(port_file, "w", encoding="utf-8") as handle:
    handle.write(str(server.getsockname()[1]))
while True:
    conn, _ = server.accept()
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(65536)
        if not chunk:
            break
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    length = 0
    for line in lines[1:]:
        name, _, value = line.partition(":")
        if name.strip().lower() == "content-length":
            length = int(value.strip())
    while len(body) < length:
        chunk = conn.recv(65536)
        if not chunk:
            break
        body += chunk
    method, path = lines[0].split(" ")[:2]
    with open(log_file, "a", encoding="utf-8") as handle:
        handle.write(f"{method} {path}\n")
    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    conn.close()
PY
  upstream=$!
  for _ in $(seq 50); do
    [[ -s "${WORK}/gemini-upstream.port" ]] && break
    sleep 0.1
  done
  render gemini-runtime GM_NETWORK=testnet GOOGLE_API_KEY=g
  python3 - "${WORK}/configs/gemini-runtime.yaml" "$(cat "${WORK}/gemini-upstream.port")" <<'PY'
import json
import sys

path, port = sys.argv[1], int(sys.argv[2])
with open(path, encoding="utf-8") as config_file:
    config = json.load(config_file)
for cluster in config["static_resources"]["clusters"]:
    if cluster["name"] == "gemini":
        cluster.pop("transport_socket")
        cluster["typed_extension_protocol_options"][
            "envoy.extensions.upstreams.http.v3.HttpProtocolOptions"
        ]["explicit_http_config"] = {"http_protocol_options": {}}
        address = cluster["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"][
            "address"
        ]["socket_address"]
        address["address"] = "host.docker.internal"
        address["port_value"] = port
with open(path, "w", encoding="utf-8") as config_file:
    json.dump(config, config_file)
PY
  container="$(docker run -d --rm -e ENVOY_UID=0 -e GOOGLE_API_KEY=g \
    --add-host host.docker.internal:host-gateway \
    -v "${WORK}/configs:/configs:ro" \
    -v "${WORK}/ratls:/tmp/gm-ratls:ro" \
    -p 127.0.0.1::8080 \
    "${ENVOY_IMAGE}" -c /configs/gemini-runtime.yaml)"
  port="$(port_of "${container}")"
  await_listener "${port}" || ok=1
  : >"${dispatches}"
  expect "generation reset" 502 "envoy_upstream_error" \
    "$(request "${port}" POST /v1beta/models/gemini-3.1-flash-image:generateContent \
      -H 'content-type: application/json' -H 'x-envoy-retry-on: reset,5xx' \
      -H 'x-envoy-max-retries: 3' --data '{"contents":[]}')" || ok=1
  expect "model list reset" 502 "envoy_upstream_error" \
    "$(request "${port}" GET /v1beta/models)" || ok=1
  local posts gets
  posts="$(grep -c '^POST /v1beta/models/gemini-3.1-flash-image:generateContent$' \
    "${dispatches}" || true)"
  gets="$(grep -c '^GET /v1beta/models$' "${dispatches}" || true)"
  if [[ "${posts}" == 1 && "${gets}" == 2 ]]; then
    echo "ok: gemini-runtime POST dispatched once, GET retried once"
  else
    echo "FAIL: gemini-runtime dispatches: POST ${posts} (want 1), GET ${gets} (want 2)" >&2
    cat "${dispatches}" >&2
    ok=1
  fi
  docker stop "${container}" >/dev/null
  kill "${upstream}" 2>/dev/null || true
  return "${ok}"
}
PROVIDER=gemini gemini_runtime || failed=1

exit "${failed}"
