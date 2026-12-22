#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <gmcli-binary>" >&2
  exit 2
fi

gmcli_bin="$1"
if [[ ! -x "${gmcli_bin}" ]]; then
  echo "gmcli binary is not executable: ${gmcli_bin}" >&2
  exit 2
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
validator="${script_dir}/validate-image-version-publication.sh"
managed_init_script_file="${script_dir}/../cli/src/user_config_verify_v1.sh"
tmp_dir="$(mktemp -d)"
port_file="${tmp_dir}/fixture-port"
fixture_log="${tmp_dir}/fixture.log"
fixture_pid=""

cleanup() {
  if [[ -n "${fixture_pid}" ]]; then
    kill "${fixture_pid}" 2>/dev/null || true
    wait "${fixture_pid}" 2>/dev/null || true
  fi
  rm -rf "${tmp_dir}"
}
trap cleanup EXIT

# Exercise the release guard offline. The fixture only replaces curl for
# these calls, so the guard reads the same pinned bytes as it does on a tag.
check_managed_scripts() {
  PATH="${tmp_dir}:${PATH}" "${script_dir}/check-managed-init-scripts.sh"
}
cat >"${tmp_dir}/curl" <<'SH'
#!/usr/bin/env bash
set -eu
while [[ "$1" != --output ]]; do shift; done
cat >"$2"
printf 200
SH
chmod +x "${tmp_dir}/curl"
jq -n --rawfile script "${managed_init_script_file}" \
  --arg hash "$(sha256sum "${managed_init_script_file}" | awk '{print $1}')" \
  '{items: [{automatic: true, name: "user_config_verify", version: "1",
             hash: $hash, script: $script, min_os_version: "0.6.0", request_field: ""},
            {automatic: false}]}' >"${tmp_dir}/managed.json"
check_managed_scripts <"${tmp_dir}/managed.json"
for change in 'del(.items[0].script)' '.items[0].script |= rtrimstr("\n")' \
  '.items[0].min_os_version = "0.7.0"' '.items[0].version = "2"' \
  '.items[0].hash = "changed"' '.items[1].automatic = true' \
  'del(.items[1].automatic)' '.items = []' '., .'; do
  jq "${change}" "${tmp_dir}/managed.json" >"${tmp_dir}/drift.json"
  if check_managed_scripts <"${tmp_dir}/drift.json" >/dev/null 2>&1; then
    echo "::error::managed init-script guard accepted ${change}" >&2
    exit 1
  fi
done

python3 -u - "${port_file}" >"${fixture_log}" 2>&1 <<'PY' &
import json
import pathlib
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.endswith("/kms-roots"):
            payload = {
                "roots": [
                    {
                        "ca_pubkey": "fixture-kms-root-1",
                        "kms_contract_id": "fixture-contract-1",
                        "allowed_until": None,
                        "is_default": True,
                    },
                    {
                        "ca_pubkey": "fixture-kms-root-2",
                        "kms_contract_id": "fixture-contract-2",
                        "allowed_until": None,
                        "is_default": False,
                    },
                    {
                        "ca_pubkey": "expired-kms-root",
                        "kms_contract_id": "expired-contract",
                        "allowed_until": "2020-01-01T00:00:00Z",
                        "is_default": False,
                    },
                ]
            }
            if self.path == "/duplicate-root/kms-roots":
                payload["roots"].append(
                    dict(payload["roots"][0], kms_contract_id="another-contract", is_default=False)
                )
        elif self.path in (
            "/capabilities",
            "/duplicate-root/capabilities",
            "/malformed-multiple/capabilities",
            "/malformed-entry/capabilities",
        ):
            if self.path == "/malformed-multiple/capabilities":
                body = b'{"capabilities":["upstream-model-echo"]}\n{"capabilities":[]}\n'
            elif self.path == "/malformed-entry/capabilities":
                body = b'{"capabilities":["upstream-model-echo",7]}\n'
            else:
                body = json.dumps({"capabilities": ["upstream-model-echo"]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        else:
            self.send_error(404)
            return

        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format, *_args):
        return


server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
pathlib.Path(sys.argv[1]).write_text(str(server.server_address[1]), encoding="ascii")
server.serve_forever()
PY
fixture_pid=$!

for _ in $(seq 1 100); do
  if [[ -s "${port_file}" ]]; then
    break
  fi
  if ! kill -0 "${fixture_pid}" 2>/dev/null; then
    cat "${fixture_log}" >&2
    echo "fixture registry exited before it was ready" >&2
    exit 1
  fi
  sleep 0.1
done
if [[ ! -s "${port_file}" ]]; then
  cat "${fixture_log}" >&2
  echo "fixture registry did not start" >&2
  exit 1
fi

registry_url="http://127.0.0.1:$(cat "${port_file}")"
image_digest="sha256:$(printf 'a%.0s' {1..64})"
image_ref="ghcr.io/taostat/gm-miner@${image_digest}"
git_commit="$(printf 'b%.0s' {1..40})"
git_repo="taostat/gm-miner"
testnet_prerelease_tag="v1.2.3-rc.1"
arbitrary_hash_a="$(printf 'a%.0s' {1..64})"
arbitrary_hash_b="$(printf 'b%.0s' {1..64})"
key_provider_ids='["fixture-kms-root-1","fixture-kms-root-2"]'
artifact_id=1000
testnet_prerelease_file=""
mainnet_stable_file=""

for git_tag in v1.2.3-rc.1 v1.2.3; do
  for network in testnet mainnet; do
    tag_kind=stable
    if [[ "${git_tag}" == *-* ]]; then
      tag_kind=prerelease
    fi
    request_file="${tmp_dir}/image-version-${network}-${tag_kind}.json"
    "${gmcli_bin}" \
      --network "${network}" \
      --api-url "${registry_url}" \
      publish-image-version \
      --image-ref "${image_ref}" \
      --git-tag "${git_tag}" \
      --git-commit "${git_commit}" \
      --output "${request_file}"

    [[ "$(jq 'length' "${request_file}")" == 2 ]]
    jq --exit-status --argjson key_provider_ids "${key_provider_ids}" --arg git_tag "${git_tag}" \
      --rawfile managed_init_script "${managed_init_script_file}" \
      '([.[].app_compose | fromjson | .key_provider_id] | sort) == ($key_provider_ids | sort) and
       all(.[]; .git_tag == $git_tag and
         (.app_compose | fromjson | .init_script) == [$managed_init_script])' \
      "${request_file}" >/dev/null

    request_sha256="$(sha256sum "${request_file}" | awk '{print $1}')"
    "${validator}" "${network}" "${registry_url}" "${image_digest}" \
      "${request_file}" "${artifact_id}" "${request_sha256}" \
      "${git_commit}" "${git_tag}" "${git_repo}" >/dev/null

    if [[ "${network}" == testnet && "${tag_kind}" == prerelease ]]; then
      testnet_prerelease_file="${request_file}"
    fi
    if [[ "${network}" == mainnet && "${tag_kind}" == stable ]]; then
      mainnet_stable_file="${request_file}"
    fi
    artifact_id=$((artifact_id + 1))
  done
done

expect_rejection() {
  local case_name="$1"
  local network="$2"
  local request_file="$3"
  local expected_sha256="${4:-$(sha256sum "${request_file}" | awk '{print $1}')}"
  local registry_url_override="${5:-${registry_url}}"
  local stderr_file="${tmp_dir}/negative.stderr"
  local status

  if "${validator}" "${network}" "${registry_url_override}" "${image_digest}" \
    "${request_file}" 9999 "${expected_sha256}" \
    "${git_commit}" "${testnet_prerelease_tag}" "${git_repo}" >/dev/null 2>"${stderr_file}"; then
    status=0
  else
    status=$?
  fi
  if [[ "${status}" -eq 0 ]]; then
    echo "::error::${case_name}: invalid request was accepted" >&2
    exit 1
  fi
  if grep -Fq 'validator error (jq exit' "${stderr_file}"; then
    echo "::error::${case_name}: jq failed operationally instead of rejecting the input" >&2
    cat "${stderr_file}" >&2
    exit 1
  fi
}

jq '.[0] += {status: "supported"}' "${testnet_prerelease_file}" >"${tmp_dir}/extra-field.json"
jq --arg hash "${arbitrary_hash_a}" '.[0].compose_hash = $hash' \
  "${testnet_prerelease_file}" >"${tmp_dir}/arbitrary-compose-hash.json"
jq --arg hash "${arbitrary_hash_b}" '.[0].os_image_hash = $hash' \
  "${testnet_prerelease_file}" >"${tmp_dir}/arbitrary-os-image-hash.json"
jq '.[0].compose_hash = "not-a-sha256"' "${testnet_prerelease_file}" >"${tmp_dir}/bad-compose-hash.json"
jq '.[0].compose_hash = (.[0].compose_hash[0:63] + "\n")' "${testnet_prerelease_file}" >"${tmp_dir}/newline-compose-hash.json"
jq '.[0].os_image_hash = (.[0].os_image_hash[0:63] + "\n")' "${testnet_prerelease_file}" >"${tmp_dir}/newline-os-image-hash.json"
jq '.[0].git_commit = (.[0].git_commit[0:39] + "\n")' "${testnet_prerelease_file}" >"${tmp_dir}/newline-git-commit.json"
jq --arg wrong "$(printf 'c%.0s' {1..40})" '.[0].git_commit = $wrong' \
  "${testnet_prerelease_file}" >"${tmp_dir}/wrong-git-commit.json"
jq --arg wrong "v9.8.7" '.[0].git_tag = $wrong' \
  "${testnet_prerelease_file}" >"${tmp_dir}/wrong-git-tag.json"
jq --arg wrong "wrong/repository" '.[0].git_repo = $wrong' \
  "${testnet_prerelease_file}" >"${tmp_dir}/wrong-git-repo.json"
jq '.[0].image_ref += "\n"' "${testnet_prerelease_file}" >"${tmp_dir}/newline-image-ref.json"
jq '.[0].app_compose = "not-json"' "${testnet_prerelease_file}" >"${tmp_dir}/bad-app-compose.json"
jq '.[0].image_ref = "https://registry.invalid/miner"' "${testnet_prerelease_file}" >"${tmp_dir}/bad-image-ref.json"
jq --arg expected "${image_ref}" --arg wrong "ghcr.io/taostat/gm-miner@sha256:$(printf 'c%.0s' {1..64})" \
  '.[0].app_compose |= (fromjson | .docker_compose_file |= (split($expected) | join($wrong)) | tojson)' \
  "${testnet_prerelease_file}" >"${tmp_dir}/wrong-compose-image.json"
jq '.[0].features |= map(select(. != "upstream-model-hop"))' \
  "${testnet_prerelease_file}" >"${tmp_dir}/missing-feature.json"
jq '.[0].app_compose |= (fromjson | .allowed_envs += ["UNEXPECTED_ENV"] | tojson)' \
  "${testnet_prerelease_file}" >"${tmp_dir}/unexpected-app-compose-field.json"
jq '.[0].app_compose |= (fromjson | .key_provider_id = "unapproved-kms-root" | tojson)' \
  "${testnet_prerelease_file}" >"${tmp_dir}/unapproved-key-provider.json"
jq '.[0] as $first | . + [$first]' \
  "${testnet_prerelease_file}" >"${tmp_dir}/duplicate-kms-root.json"
jq '.[0].app_compose |= (fromjson | .docker_compose_file += "\n  injected: {image: \"alpine:latest\", environment: {GM_NETWORK: \"mainnet\"}}\n" | tojson)' \
  "${testnet_prerelease_file}" >"${tmp_dir}/injected-inline-service.json"
jq '.[0].app_compose |= (fromjson | .docker_compose_file += "\n  injected-quoted:\n    \"image\": \"alpine:latest\"\n    environment:\n      GM_NETWORK: mainnet\n" | tojson)' \
  "${testnet_prerelease_file}" >"${tmp_dir}/injected-quoted-image-key.json"
jq --arg image_ref "${image_ref}" '.[0].app_compose |= (fromjson | .docker_compose_file = ("x-decoy: |\n  image: " + $image_ref + "\n  - GM_NETWORK=testnet\nservices:\n  gm-miner:\n    \"image\": \"alpine:latest\"\n    environment:\n      GM_NETWORK: mainnet\n") | tojson)' \
  "${testnet_prerelease_file}" >"${tmp_dir}/decoy-compose-content.json"
cat "${testnet_prerelease_file}" "${testnet_prerelease_file}" >"${tmp_dir}/two-documents.json"

python3 - "${testnet_prerelease_file}" "${tmp_dir}" <<'PY'
import hashlib
import json
import pathlib
import sys

source = pathlib.Path(sys.argv[1])
target = pathlib.Path(sys.argv[2])
requests = json.loads(source.read_text(encoding="utf-8"))
app_compose = requests[0]["app_compose"]

# Keep the hashes consistent so only the expected release bytes can reject these.
def write_variant(name, compose):
    text = compose if isinstance(compose, str) else json.dumps(
        compose, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    )
    requests[0]["app_compose"] = text
    requests[0]["compose_hash"] = hashlib.sha256(text.encode()).hexdigest()
    (target / name).write_text(json.dumps(requests), encoding="utf-8")

scripts = json.loads(app_compose)["init_script"]
for name, variant in [
    ("empty-init-script.json", []),
    ("changed-init-script.json", [scripts[0].rstrip("\n")]),
    ("extra-init-script.json", scripts * 2),
]:
    compose = json.loads(app_compose)
    compose["init_script"] = variant
    write_variant(name, compose)

compose = json.loads(app_compose)
first_port = compose["port_policy"]["ports"][0]
first_port["port"] = float(first_port["port"])
write_variant("float-port.json", compose)

key = '"key_provider_id":"fixture-kms-root-1"'
replacement = '"key_provider_id":"unapproved-root",' + key
if key not in app_compose:
    raise SystemExit("fixture app_compose key not found")
write_variant("duplicate-app-compose-key.json", app_compose.replace(key, replacement, 1))
PY

expect_rejection "an extra request field" testnet "${tmp_dir}/extra-field.json"
expect_rejection "an arbitrary compose hash" testnet "${tmp_dir}/arbitrary-compose-hash.json"
expect_rejection "an arbitrary OS image hash" testnet "${tmp_dir}/arbitrary-os-image-hash.json"
expect_rejection "a malformed compose hash" testnet "${tmp_dir}/bad-compose-hash.json"
expect_rejection "a trailing newline in compose hash" testnet "${tmp_dir}/newline-compose-hash.json"
expect_rejection "a trailing newline in OS image hash" testnet "${tmp_dir}/newline-os-image-hash.json"
expect_rejection "a trailing newline in git commit hash" testnet "${tmp_dir}/newline-git-commit.json"
expect_rejection "a different Git commit" testnet "${tmp_dir}/wrong-git-commit.json"
expect_rejection "a different Git tag" testnet "${tmp_dir}/wrong-git-tag.json"
expect_rejection "a different Git repository" testnet "${tmp_dir}/wrong-git-repo.json"
expect_rejection "a trailing newline in image digest reference" testnet "${tmp_dir}/newline-image-ref.json"
expect_rejection "invalid app_compose JSON" testnet "${tmp_dir}/bad-app-compose.json"
expect_rejection "duplicate keys in app_compose JSON" testnet "${tmp_dir}/duplicate-app-compose-key.json"
expect_rejection "an invalid image reference" testnet "${tmp_dir}/bad-image-ref.json"
expect_rejection "an app_compose image with a different digest" testnet "${tmp_dir}/wrong-compose-image.json"
expect_rejection "a missing image feature" testnet "${tmp_dir}/missing-feature.json"
expect_rejection "an unexpected app_compose field value" testnet "${tmp_dir}/unexpected-app-compose-field.json"
expect_rejection "an unapproved KMS key provider" testnet "${tmp_dir}/unapproved-key-provider.json"
expect_rejection "an empty managed init script" testnet "${tmp_dir}/empty-init-script.json"
expect_rejection "a changed managed init script" testnet "${tmp_dir}/changed-init-script.json"
expect_rejection "an extra managed init script" testnet "${tmp_dir}/extra-init-script.json"
expect_rejection "a numerically equal port with different compose bytes" testnet "${tmp_dir}/float-port.json"
expect_rejection "multiple rows for one KMS root" testnet "${tmp_dir}/duplicate-kms-root.json"
expect_rejection "two non-expiring roots with the same CA public key" testnet "${testnet_prerelease_file}" \
  "$(sha256sum "${testnet_prerelease_file}" | awk '{print $1}')" "${registry_url}/duplicate-root"
if "${gmcli_bin}" --network testnet --api-url "${registry_url}/duplicate-root" publish-image-version \
  --image-ref "${image_ref}" --git-tag "${testnet_prerelease_tag}" --git-commit "${git_commit}" \
  --output "${tmp_dir}/duplicate-root-output.json" >"${tmp_dir}/duplicate-root.log" 2>&1; then
  echo "::error::gmcli emitted duplicate requests for one CA public key" >&2
  exit 1
fi
grep -Fq 'repeated a non-expiring KMS root CA public key' "${tmp_dir}/duplicate-root.log"
expect_rejection "an injected inline service" testnet "${tmp_dir}/injected-inline-service.json"
expect_rejection "an injected service with a quoted image key" testnet "${tmp_dir}/injected-quoted-image-key.json"
expect_rejection "expected values confined to an unused YAML decoy" testnet "${tmp_dir}/decoy-compose-content.json"
expect_rejection "two concatenated request documents" testnet "${tmp_dir}/two-documents.json"
expect_rejection "a request generated for the wrong network" testnet "${mainnet_stable_file}"
expect_rejection "an incorrect artifact SHA-256" testnet "${testnet_prerelease_file}" "$(printf 'c%.0s' {1..64})"
expect_rejection "multiple registry capability documents" testnet "${testnet_prerelease_file}" \
  "$(sha256sum "${testnet_prerelease_file}" | awk '{print $1}')" "${registry_url}/malformed-multiple"
expect_rejection "a non-string registry capability" testnet "${testnet_prerelease_file}" \
  "$(sha256sum "${testnet_prerelease_file}" | awk '{print $1}')" "${registry_url}/malformed-entry"

check_hash_decoy_rejected() {
  local case_name="$1"
  local decoy_source="$2"
  local case_root="${tmp_dir}/${case_name}"
  local checker="${case_root}/scripts/verify-image-version-hashes.py"
  local source="${case_root}/cli/src/compose_hash.rs"
  local decoy_hash
  decoy_hash="$(printf 'c%.0s' {1..64})"
  local request_file="${case_root}/decoy-request.json"
  local stderr_file="${case_root}/checker.stderr"

  mkdir -p "${case_root}/scripts" "${case_root}/cli/src"
  cp "${script_dir}/verify-image-version-hashes.py" "${checker}"
  cp "${script_dir}/../cli/src/compose_hash.rs" "${source}"
  python3 - "${source}" "${decoy_source}" "${decoy_hash}" <<'PY'
import pathlib
import sys

source = pathlib.Path(sys.argv[1])
decoy_source = sys.argv[2]
decoy_hash = sys.argv[3]
contents = source.read_text(encoding="utf-8")
declaration = f'pub const PINNED_OS_IMAGE_HASH: &str = "{decoy_hash}";'
pin_declaration = "pub const PINNED_OS_IMAGE_HASH: &str ="
pin_index = contents.index(pin_declaration)
line_start = contents.rfind("\n", 0, pin_index) + 1
if decoy_source == "comment":
    decoy = f"// {declaration}\n"
else:
    decoy = f"#[cfg(test)]\nmod fixture {{ {declaration} }}\n"
contents = contents[:line_start] + decoy + contents[line_start:]
source.write_text(contents, encoding="utf-8")
PY
  jq --arg hash "${decoy_hash}" 'map(.os_image_hash = $hash)' \
    "${testnet_prerelease_file}" >"${request_file}"

  if python3 "${checker}" "${request_file}" >/dev/null 2>"${stderr_file}"; then
    echo "::error::${case_name}: request using the decoy pin was accepted" >&2
    exit 1
  fi
}

check_hash_decoy_rejected "commented-hash-decoy" comment
check_hash_decoy_rejected "test-only-hash-decoy" test-only

echo "ImageVersion publication checks passed for testnet and mainnet, prerelease and stable tags"
