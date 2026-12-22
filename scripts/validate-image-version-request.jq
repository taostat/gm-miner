def valid_hex_hash($size):
  type == "string" and length == $size and test("^[0-9a-f]+\\z");

def valid_nonempty_string:
  type == "string" and length > 0;

def valid_app_compose($image_ref; $network; $compose_template; $pre_launch_script; $key_provider_ids; $managed_init_script):
  if type != "string" then
    false
  else
    (try fromjson catch null) as $compose
    | ($compose | type == "object") and
      ($compose.key_provider_id | valid_nonempty_string) and
      ($key_provider_ids | index($compose.key_provider_id) != null) and
      ($compose_template | contains("${GM_IMAGE_REF") and contains("__GM_NETWORK__")) and
      # Compare the exact gmcli render. Object equality treats 8080 and 8080.0
      # as equal even though they produce different measured hashes.
      (. == ({
        "allowed_envs": [
          "ANTHROPIC_API_KEY",
          "ANTHROPIC_UPSTREAM",
          "BEDROCK_REGION",
          "BEDROCK_API_KEY",
          "BEDROCK_RUNTIME_ACCESS_KEY_ID",
          "BEDROCK_RUNTIME_SECRET_ACCESS_KEY",
          "AZURE_FOUNDRY_ENDPOINT",
          "AZURE_FOUNDRY_API_KEY",
          "AZURE_FOUNDRY_TENANT_ID",
          "AZURE_FOUNDRY_SUBSCRIPTION_ID",
          "AZURE_FOUNDRY_RESOURCE_GROUP",
          "AZURE_FOUNDRY_CLIENT_ID",
          "AZURE_FOUNDRY_CLIENT_SECRET",
          "OPENAI_API_KEY",
          "OPENAI_UPSTREAM",
          "AZURE_OPENAI_ENDPOINT",
          "AZURE_OPENAI_API_KEY",
          "AZURE_TENANT_ID",
          "AZURE_SUBSCRIPTION_ID",
          "AZURE_RESOURCE_GROUP",
          "AZURE_CLIENT_ID",
          "AZURE_CLIENT_SECRET",
          "GOOGLE_API_KEY",
          "CHUTES_API_KEY",
          "ZAI_API_KEY",
          "MOONSHOT_API_KEY",
          "DEEPINFRA_API_KEY",
          "KUBETEE_API_KEY",
          "ENGY_API_KEY",
          "MOONMATH_API_KEY",
          "NEAR_API_KEY",
          "GM_NODE_SECRET"
        ],
        "docker_compose_file": (
          $compose_template
          | gsub("\\$\\{GM_IMAGE_REF[^}]*\\}"; $image_ref)
          | gsub("__GM_NETWORK__"; $network)
        ),
        "features": ["kms", "tproxy-net"],
        "gateway_enabled": true,
        "init_script": [$managed_init_script],
        "key_provider": "kms",
        "key_provider_id": $compose.key_provider_id,
        "kms_enabled": true,
        "local_key_provider_enabled": false,
        "manifest_version": "3",
        "name": "",
        "no_instance_id": false,
        "port_policy": {
          "ports": [
            {"port": 8080, "pp": false},
            {"port": 8090, "pp": false},
            {"port": 9902, "pp": false}
          ],
          "restrict_mode": true
        },
        "pre_launch_script": $pre_launch_script,
        "public_logs": true,
        "public_sysinfo": true,
        "public_tcbinfo": true,
        "requirements": {"ephemeral_data_disk": true},
        "runner": "docker-compose",
        "secure_time": false,
        "storage_fs": "zfs",
        "tproxy_enabled": true
      } | tojson))
  end;

def expected_features:
  [
    "bedrock-mantle-model-bindings-v1",
    "bedrock-runtime-bindings-v1",
    "chutes-verified-chat",
    "deepinfra-native-images",
    "engy-video-v2",
    "kubetee-attested-chat",
    "kubetee-no-retry-images",
    "upstream-key-slots",
    "upstream-model-hop",
    "video-jobs-v1"
  ] | sort;

def valid_request($image_ref; $image_digest; $network; $compose_template; $pre_launch_script; $key_provider_ids; $managed_init_script; $expected_git_commit; $expected_git_tag; $expected_git_repo):
  type == "object" and
  (keys | sort) == [
    "app_compose",
    "compose_hash",
    "features",
    "git_commit",
    "git_repo",
    "git_tag",
    "image_ref",
    "notes",
    "os_image_hash"
  ] and
  (.compose_hash | valid_hex_hash(64)) and
  (.os_image_hash | valid_hex_hash(64)) and
  (.git_commit == $expected_git_commit) and
  (.git_commit | valid_hex_hash(40)) and
  (.app_compose | valid_app_compose($image_ref; $network; $compose_template; $pre_launch_script; $key_provider_ids; $managed_init_script)) and
  (.features | type == "array" and all(.[]; valid_nonempty_string) and sort == expected_features) and
  (.git_repo == $expected_git_repo) and
  (.git_repo | type == "string" and test("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\\z")) and
  (.git_tag == $expected_git_tag) and
  (.git_tag | type == "string" and test("^v[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?(\\+[0-9A-Za-z.-]+)?\\z")) and
  (.image_ref == $image_ref) and
  ($image_digest | type == "string" and length == 71 and startswith("sha256:") and (.[7:] | valid_hex_hash(64))) and
  ($image_ref == ("ghcr.io/taostat/gm-miner@" + $image_digest)) and
  (.notes | valid_nonempty_string);

length == 1 and
if $document_kind == "capabilities" then
  (.[0] | type == "object" and
    (.capabilities | type == "array" and all(.[]; type == "string") and any(.[]; . == $capability)))
elif $document_kind == "requests" then
  ($image_ref | type == "string" and length == 96 and startswith("ghcr.io/taostat/gm-miner@sha256:")) and
  ($image_digest | type == "string" and length == 71 and startswith("sha256:") and (.[7:] | valid_hex_hash(64))) and
  ($network == "testnet" or $network == "mainnet") and
  ($key_provider_ids | type == "array" and length > 0 and all(.[]; valid_nonempty_string)) and
  ($key_provider_ids | length == (unique | length)) and
  (.[0] | type == "array" and length > 0 and
    all(.[]; valid_request($image_ref; $image_digest; $network; $compose_template; $pre_launch_script; $key_provider_ids; $managed_init_script; $expected_git_commit; $expected_git_tag; $expected_git_repo)) and
    ([.[] | .app_compose | fromjson | .key_provider_id] | sort) == ($key_provider_ids | sort))
else
  false
end
