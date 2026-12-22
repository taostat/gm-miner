#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 9 ]]; then
  echo "usage: $0 <network> <registry-base-url> <image-digest> <request-json> <artifact-id> <expected-request-sha256> <expected-git-commit> <expected-git-tag> <expected-git-repo>" >&2
  exit 2
fi

network="$1"
registry_base_url="${2%/}"
image_digest="$3"
request_file="$4"
artifact_id="$5"
expected_request_sha256="$6"
expected_git_commit="$7"
expected_git_tag="$8"
expected_git_repo="$9"

if [[ "${network}" != testnet && "${network}" != mainnet ]]; then
  echo "unsupported network: ${network}" >&2
  exit 2
fi
if [[ ! "${image_digest}" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "invalid image digest: ${image_digest}" >&2
  exit 2
fi
if [[ ! "${artifact_id}" =~ ^[1-9][0-9]*$ ]]; then
  echo "a positive request artifact ID is required" >&2
  exit 2
fi
if [[ ! "${expected_request_sha256}" =~ ^[0-9a-f]{64}$ ]]; then
  echo "a lowercase request artifact SHA-256 is required" >&2
  exit 2
fi
if [[ ! "${expected_git_commit}" =~ ^[0-9a-f]{40}$ ]]; then
  echo "a lowercase expected Git commit is required" >&2
  exit 2
fi
if [[ ! "${expected_git_tag}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]]; then
  echo "a versioned expected Git tag is required" >&2
  exit 2
fi
if [[ ! "${expected_git_repo}" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
  echo "an expected Git repository slug is required" >&2
  exit 2
fi
if [[ ! -r "${request_file}" ]]; then
  echo "request JSON is not readable: ${request_file}" >&2
  exit 2
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${script_dir}/.." && pwd)"
validator="${script_dir}/validate-image-version-request.jq"
hash_checker="${script_dir}/verify-image-version-hashes.py"
compose_template="${repo_root}/dstack/docker-compose.yaml"
pre_launch_script="${repo_root}/dstack/prelaunch.sh"
managed_init_script="${repo_root}/cli/src/user_config_verify_v1.sh"
tmp_dir="$(mktemp -d)"
trap 'rm -rf "${tmp_dir}"' EXIT

check_jq_result() {
  local label="$1"
  shift
  local stdout_file="${tmp_dir}/jq.stdout"
  local stderr_file="${tmp_dir}/jq.stderr"
  local output
  local status

  if "$@" >"${stdout_file}" 2>"${stderr_file}"; then
    status=0
  else
    status=$?
  fi
  output="$(cat "${stdout_file}")"

  if [[ "${status}" -eq 0 && "${output}" == true ]]; then
    return 0
  fi
  if [[ "${status}" -eq 1 && "${output}" == false ]]; then
    echo "${label} validation returned false" >&2
    return 1
  fi

  echo "${label} validator error (jq exit ${status})" >&2
  cat "${stderr_file}" >&2
  return 2
}

actual_request_sha256="$(sha256sum "${request_file}" | awk '{print $1}')"
if [[ "${actual_request_sha256}" != "${expected_request_sha256}" ]]; then
  echo "downloaded ${network} request does not match artifact ${artifact_id}" >&2
  exit 1
fi

image_ref="ghcr.io/taostat/gm-miner@${image_digest}"
roots_file="${tmp_dir}/kms-roots.json"
if ! roots_status="$(curl --silent --show-error --connect-timeout 10 --max-time 30 \
  --output "${roots_file}" \
  --write-out '%{http_code}' "${registry_base_url}/kms-roots")"; then
  echo "${network} KMS roots request failed" >&2
  exit 1
fi
if [[ ! "${roots_status}" =~ ^2[0-9][0-9]$ ]]; then
  echo "${network} KMS roots request returned HTTP ${roots_status}" >&2
  exit 1
fi
if ! check_jq_result "${network} KMS roots" jq --slurp --exit-status '
  def valid_root:
    type == "object" and has("allowed_until") and
    (.allowed_until == null or (.allowed_until | type == "string")) and
    (.kms_contract_id | type == "string" and length > 0) and
    (.ca_pubkey | type == "string" and length > 0);
  length == 1 and (.[0] | type == "object" and
    (.roots | type == "array" and length > 0 and all(.[]; valid_root)))
' "${roots_file}" >/dev/null; then
  echo "${network} KMS roots response is not one valid JSON document" >&2
  exit 1
fi

key_provider_ids="$(jq --compact-output '.roots | map(select(.allowed_until == null) | .ca_pubkey)' \
  "${roots_file}")"
if [[ "${key_provider_ids}" == '[]' ]]; then
  echo "${network} has no non-expiring KMS roots" >&2
  exit 1
fi

if ! check_jq_result "${network} ImageVersion request schema" jq --slurp --exit-status \
  --arg document_kind requests \
  --arg image_ref "${image_ref}" \
  --arg image_digest "${image_digest}" \
  --arg network "${network}" \
  --arg expected_git_commit "${expected_git_commit}" \
  --arg expected_git_tag "${expected_git_tag}" \
  --arg expected_git_repo "${expected_git_repo}" \
  --arg capability '' \
  --argjson key_provider_ids "${key_provider_ids}" \
  --rawfile compose_template "${compose_template}" \
  --rawfile pre_launch_script "${pre_launch_script}" \
  --rawfile managed_init_script "${managed_init_script}" \
  --from-file "${validator}" \
  "${request_file}"; then
  echo "${network} ImageVersion request schema validation failed" >&2
  exit 1
fi

if ! python3 "${hash_checker}" "${request_file}"; then
  echo "${network} ImageVersion request hash validation failed" >&2
  exit 1
fi

requires_echo="$(jq --raw-output --slurp \
  'length == 1 and (.[0] | any(.[]; (.features | index("upstream-model-hop")) != null))' \
  "${request_file}")"
if [[ "${requires_echo}" == true ]]; then
  capabilities_file="${tmp_dir}/capabilities.json"
  if ! capabilities_status="$(curl --silent --show-error --connect-timeout 10 --max-time 30 \
    --output "${capabilities_file}" \
    --write-out '%{http_code}' "${registry_base_url}/capabilities")"; then
    echo "${network} registry capability request failed" >&2
    exit 1
  fi
  if [[ ! "${capabilities_status}" =~ ^2[0-9][0-9]$ ]]; then
    echo "${network} registry capability request returned HTTP ${capabilities_status}" >&2
    exit 1
  fi
  if ! check_jq_result "${network} registry capability" jq --slurp --exit-status \
    --arg document_kind capabilities \
    --arg capability upstream-model-echo \
    --arg image_ref "${image_ref}" \
    --arg image_digest "${image_digest}" \
    --arg network "${network}" \
    --arg expected_git_commit "${expected_git_commit}" \
    --arg expected_git_tag "${expected_git_tag}" \
    --arg expected_git_repo "${expected_git_repo}" \
    --argjson key_provider_ids "${key_provider_ids}" \
    --rawfile compose_template "${compose_template}" \
    --rawfile pre_launch_script "${pre_launch_script}" \
    --rawfile managed_init_script "${managed_init_script}" \
    --from-file "${validator}" \
    "${capabilities_file}"; then
    echo "${network} registry does not advertise upstream-model-echo in one valid JSON document" >&2
    exit 1
  fi
fi

printf '%s\n' "${actual_request_sha256}"
