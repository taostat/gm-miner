#!/usr/bin/env bash
set -euo pipefail

endpoint="https://cloud-api.phala.com/api/v1/managed-init-scripts"
expected_hash="31bdb7e71f97cdfdbb9360976dfc7bc30edfb4cce58cbfe43e9481db6a5dd605"
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
script_file="${script_dir}/../cli/src/user_config_verify_v1.sh"
actual_hash="$(sha256sum "${script_file}" | awk '{print $1}')"
if [[ "${actual_hash}" != "${expected_hash}" ]]; then
  echo "Checked-in Phala managed init script does not match its pinned hash" >&2
  exit 1
fi

response_file="$(mktemp)"
trap 'rm -f "${response_file}"' EXIT

if ! status="$(curl --silent --show-error --connect-timeout 10 --max-time 30 \
  --output "${response_file}" --write-out '%{http_code}' "${endpoint}")"; then
  echo "Phala managed init-script request failed" >&2
  exit 1
fi
if [[ ! "${status}" =~ ^2[0-9][0-9]$ ]]; then
  echo "Phala managed init-script request returned HTTP ${status}" >&2
  exit 1
fi

# Read live data only for comparison. Reject ambiguous JSON before selecting
# automatic items, so a repeated key cannot hide a change to the list.
python3 - "${response_file}" "${script_file}" "${expected_hash}" <<'PYTHON'
import json
import sys
from pathlib import Path


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise SystemExit("Duplicate key in Phala managed init-script response")
    return obj


def invalid_number(_):
    raise SystemExit("Invalid number in Phala managed init-script response")


response = json.loads(
    Path(sys.argv[1]).read_bytes().decode("utf-8"),
    object_pairs_hook=unique_object,
    parse_constant=invalid_number,
)
items = response.get("items") if isinstance(response, dict) else None
if not isinstance(items, list) or not all(
    isinstance(item, dict) and isinstance(item.get("automatic"), bool) for item in items
):
    raise SystemExit("Invalid Phala managed init-script list")

# A change in OS eligibility can also change what gets injected on dstack-0.6.5.
expected = {
    "name": "user_config_verify",
    "version": "1",
    "hash": sys.argv[3],
    "script": Path(sys.argv[2]).read_bytes().decode("utf-8"),
    "min_os_version": "0.6.0",
    "request_field": "",
}
automatic = [item for item in items if item["automatic"]]
if len(automatic) != 1 or any(automatic[0].get(k) != v for k, v in expected.items()):
    raise SystemExit("Phala automatic managed init scripts differ from the pinned release script")
PYTHON

echo "Phala managed init-script list matches the pinned release script"
